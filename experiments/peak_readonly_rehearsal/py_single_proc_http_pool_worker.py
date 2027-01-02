#!/usr/bin/env -S python3 -B
"""Single-process persistent-pool HTTP/1.1 Range experiment worker (v3).
Wire- and CLI-compatible with go_reuse_client/main.go (v3), including:
- Exact `lastPacketTs` recorded on every body chunk read for traffic-cessation milestone accounting.
- Strict rejection of split boolean flags (`--loopback-only true`) and extra positional arguments (rc=2).
- Strict TLS certificate verification (`CERT_REQUIRED`, never skipping TLS verification).
- Synchronous post-warmup gate (`--gate-after-warmup=true`: waits for `PROCEED [formal_ms]` or `ABORT <reason>`).
- Instant `<5 ms` cancellation via active socket shutdown on `ABORT` or `SIGTERM`/`SIGINT`.
"""
import argparse
import json
import os
import platform
import queue
import re
import signal
import socket
import ssl
import sys
import threading
import time
from urllib.parse import urlparse


def now_sec() -> float:
    return round(time.time(), 6)


def is_loopback_url(raw: str) -> bool:
    if not raw or not raw.strip():
        return True
    u = urlparse(raw)
    return (u.hostname or '').lower() in ('127.0.0.1', '::1', 'localhost')


def parse_strict_bool_flag(raw: str, flag_name: str) -> bool:
    v = raw.strip().lower()
    if v in ('true', '1'):
        return True
    if v in ('false', '0'):
        return False
    raise ValueError(f'invalid boolean value for {flag_name}: {raw!r}')


class SingleConnPool:
    """Isolated 1-socket HTTP/1.1 connection pool with dial registry & trace capture."""

    def __init__(
        self,
        *,
        target_url: str,
        proxy_url: str = '',
        ca_cert_file: str = '',
        tls_server_name: str = '',
        connect_timeout: float = 6.0,
    ):
        self.pid = os.getpid()
        self.target = urlparse(target_url)
        self.proxy = urlparse(proxy_url) if proxy_url else None
        self.ca_cert_file = ca_cert_file
        self.tls_server_name = tls_server_name
        self.connect_timeout = connect_timeout

        self.dial_counter = 0
        self.idle_sock: socket.socket | None = None
        self.idle_conn_id: str = ''
        self.idle_dial_seq: int = 0
        self.idle_local_addr: str = ''
        self.idle_remote_addr: str = ''
        self.idle_since_mono: float = 0.0
        self.disable_keep_alives: bool = False
        self._active_sock_lock = threading.Lock()
        self._active_sock: socket.socket | None = None

    def abort_active_socket(self) -> None:
        with self._active_sock_lock:
            s = self._active_sock
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
        self.close_idle_connections()

    def close_idle_connections(self) -> None:
        s = self.idle_sock
        self.idle_sock = None
        self.idle_conn_id = ''
        self.idle_dial_seq = 0
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def _dial_new_connection(self, timeout_sec: float, trace: dict) -> tuple[socket.socket, int, str, str, str]:
        t_c0 = time.monotonic()
        trace['connectCount'] += 1
        if not trace.get('connectStartTs'):
            trace['connectStartTs'] = now_sec()

        dial_host = self.proxy.hostname if self.proxy else self.target.hostname
        dial_port = (self.proxy.port or 80) if self.proxy else (self.target.port or (443 if self.target.scheme == 'https' else 80))

        raw_sock = socket.create_connection((dial_host, int(dial_port)), timeout=min(self.connect_timeout, timeout_sec))
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw_sock.settimeout(timeout_sec)
        with self._active_sock_lock:
            self._active_sock = raw_sock

        trace['connectDoneTs'] = now_sec()
        trace['connectMs'] = round(trace.get('connectMs', 0.0) + (time.monotonic() - t_c0) * 1000.0, 3)

        self.dial_counter += 1
        d_seq = self.dial_counter
        la = f"{raw_sock.getsockname()[0]}:{raw_sock.getsockname()[1]}"
        ra = f"{raw_sock.getpeername()[0]}:{raw_sock.getpeername()[1]}"
        cid = f"pid{self.pid}-dial#{d_seq}:{la}->{ra}"

        if self.proxy and self.target.scheme == 'https':
            orig_host = self.target.hostname
            orig_port = self.target.port or 443
            connect_req = (
                f"CONNECT {orig_host}:{orig_port} HTTP/1.1\r\n"
                f"Host: {orig_host}:{orig_port}\r\n"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            ).encode('ascii')
            raw_sock.sendall(connect_req)
            hdr_buf = bytearray()
            while b'\r\n\r\n' not in hdr_buf:
                chunk = raw_sock.recv(1024)
                if not chunk:
                    raw_sock.close()
                    raise ConnectionError('proxy_connect_unexpected_eof')
                hdr_buf.extend(chunk)
                if len(hdr_buf) > 16384:
                    raw_sock.close()
                    raise ConnectionError('proxy_connect_header_too_large')
            status_line = hdr_buf.split(b'\r\n', 1)[0].decode('latin1', 'replace')
            if ' 200 ' not in status_line and not status_line.endswith(' 200'):
                raw_sock.close()
                raise ConnectionError(f'proxy_connect_rejected:{status_line}')

        sock_out: socket.socket = raw_sock
        if self.target.scheme == 'https':
            t_tls0 = time.monotonic()
            trace['tlsHandshakeCount'] += 1
            if not trace.get('tlsStartTs'):
                trace['tlsStartTs'] = now_sec()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(['http/1.1'])
            if self.ca_cert_file:
                ctx.load_verify_locations(cafile=self.ca_cert_file)
            else:
                ctx.load_default_certs()
            sni = self.tls_server_name or self.target.hostname or 'localhost'
            try:
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni)
            except Exception as exc:
                trace['tlsErr'] = str(exc)
                try:
                    raw_sock.close()
                except OSError:
                    pass
                raise
            tls_sock.settimeout(timeout_sec)
            with self._active_sock_lock:
                self._active_sock = tls_sock
            trace['tlsDoneTs'] = now_sec()
            trace['tlsHandshakeMs'] = round(trace.get('tlsHandshakeMs', 0.0) + (time.monotonic() - t_tls0) * 1000.0, 3)
            raw_ver = tls_sock.version() or ''
            trace['tlsVersion'] = raw_ver.replace('TLSv', 'TLS')
            trace['tlsAlpn'] = tls_sock.selected_alpn_protocol() or ''
            pcert = tls_sock.getpeercert() or {}
            if pcert.get('subject'):
                trace['tlsPeerSubject'] = str(pcert['subject'])
            sock_out = tls_sock

        return sock_out, d_seq, cid, la, ra


def validate_206_headers(status_code: int, proto_str: str, headers: dict[str, str], expected_bytes: int, expected_proto: str) -> tuple[bool, str]:
    if expected_proto and proto_str.upper() != expected_proto.upper():
        return False, f'protocol_mismatch:got_{proto_str}_want_{expected_proto}'
    if status_code == 200:
        return False, 'range_contract_violation:http_200_whole_file_fallback'
    if status_code != 206:
        return False, f'unexpected_http_status_{status_code}'
    enc = (headers.get('content-encoding') or '').strip()
    if enc and enc.lower() != 'identity':
        return False, f'range_contract_violation:unexpected_content_encoding_{enc}'
    cr = (headers.get('content-range') or '').strip()
    want_prefix = f'bytes 0-{expected_bytes - 1}/'
    if not cr.startswith(want_prefix):
        return False, f'range_contract_violation:bad_content_range_{cr!r}'
    tot_str = cr[len(want_prefix):].strip()
    if not tot_str:
        return False, 'range_contract_violation:missing_content_range_total'
    if tot_str != '*':
        if not tot_str.isdigit() or int(tot_str) < expected_bytes:
            return False, f'range_contract_violation:invalid_total_{tot_str!r}'
    cl = (headers.get('content-length') or '').strip()
    if cl:
        if not cl.isdigit() or int(cl) != expected_bytes:
            return False, f'range_contract_violation:content_length_{cl}_want_{expected_bytes}'
    return True, ''


def execute_range_phase(
    pool: SingleConnPool,
    *,
    phase: str,
    arm: str,
    req_bytes: int,
    timeout_sec: float,
    expected_proto: str,
    abort_evt: threading.Event,
    abort_reason_box: list[str],
) -> dict:
    py_ver = f'python{platform.python_version()}'
    t_task_start = now_sec()
    start_mono = time.monotonic()
    dl_start_wall = now_sec()

    host_hdr = pool.target.netloc
    if pool.proxy and pool.target.scheme == 'http':
        req_target = pool.target.geturl()
    else:
        path = pool.target.path or '/'
        if pool.target.query:
            path += '?' + pool.target.query
        req_target = path

    trace = {
        'getConnHostPort': host_hdr,
        'getConnTs': dl_start_wall,
        'gotConnTs': 0.0,
        'gotConnFired': False,
        'reused': False,
        'wasIdle': False,
        'idleTimeMs': 0.0,
        'connId': '',
        'dialSeq': 0,
        'localAddr': '',
        'remoteAddr': '',
        'proxyConfigured': pool.proxy is not None,
        'proxyAddr': pool.proxy.netloc if pool.proxy else '',
        'caCertConfigured': bool(pool.ca_cert_file),
        'tlsServerName': pool.tls_server_name or (pool.target.hostname or ''),
        'connectCount': 0,
        'connectStartTs': 0.0,
        'connectDoneTs': 0.0,
        'connectMs': 0.0,
        'connectErr': '',
        'tlsHandshakeCount': 0,
        'tlsStartTs': 0.0,
        'tlsDoneTs': 0.0,
        'tlsHandshakeMs': 0.0,
        'tlsVersion': '',
        'tlsAlpn': '',
        'tlsPeerSubject': '',
        'tlsErr': '',
        'wroteRequestCount': 0,
        'retriedInTransport': False,
        'wroteRequestErr': '',
        'firstByteTs': 0.0,
        'putIdleConnFired': False,
        'putIdleConnErr': '',
    }

    res = {
        'phase': phase,
        'arm': arm,
        'workerKind': 'python',
        'goVersion': py_ver,
        'goPid': pool.pid,
        'taskStartTs': t_task_start,
        'taskEndTs': t_task_start,
        'downloadStartTs': dl_start_wall,
        'firstByteTs': None,
        'lastPacketTs': None,
        'downloadEndTs': None,
        'requestedBytes': req_bytes,
        'receivedBytes': 0,
        'httpStatus': 0,
        'httpProto': '',
        'contentRange': '',
        'contentEncoding': '',
        'status': 'failed',
        'failureReason': '',
        'abortedExternally': False,
        'ttfbMs': 0.0,
        'ttfbSec': 0.0,
        'fullSec': 0.0,
        'bodySec': 0.0,
        'fullMbps': 0.0,
        'bodyMbps': 0.0,
        'trace': trace,
    }

    if timeout_sec <= 0.001:
        res['taskEndTs'] = now_sec()
        res['abortedExternally'] = True
        res['status'] = 'aborted_external'
        res['failureReason'] = 'zero_remaining_phase_budget'
        return res

    conn_hdr_val = 'close' if pool.disable_keep_alives else 'keep-alive'
    raw_req = (
        f"GET {req_target} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"Range: bytes=0-{req_bytes - 1}\r\n"
        f"Accept-Encoding: identity\r\n"
        f"Connection: {conn_hdr_val}\r\n\r\n"
    ).encode('ascii')

    sock: socket.socket | None = None
    attempted_reused_idle = False

    def _ab_rsn(default: str) -> str:
        return abort_reason_box[0] if abort_reason_box[0] else default

    for attempt_idx in range(2):
        rem_timeout = timeout_sec - (time.monotonic() - start_mono)
        if abort_evt.is_set() or rem_timeout <= 0.001:
            if rem_timeout <= 0.001 and not abort_evt.is_set():
                dl_end = max(dl_start_wall, now_sec())
                res.update({
                    'downloadEndTs': dl_end, 'taskEndTs': dl_end,
                    'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                    'status': 'timeout', 'failureReason': 'request_timeout_before_headers',
                })
                return res
            break

        if attempt_idx == 0 and pool.idle_sock is not None:
            attempted_reused_idle = True
            sock = pool.idle_sock
            d_seq = pool.idle_dial_seq
            cid = pool.idle_conn_id
            la = pool.idle_local_addr
            ra = pool.idle_remote_addr
            idle_ms = round((time.monotonic() - pool.idle_since_mono) * 1000.0, 3)
            pool.idle_sock = None
            sock.settimeout(rem_timeout)
            with pool._active_sock_lock:
                pool._active_sock = sock
            trace.update({
                'gotConnFired': True,
                'gotConnTs': now_sec(),
                'reused': True,
                'wasIdle': True,
                'idleTimeMs': idle_ms,
                'connId': cid,
                'dialSeq': d_seq,
                'localAddr': la,
                'remoteAddr': ra,
            })
        else:
            try:
                sock, d_seq, cid, la, ra = pool._dial_new_connection(rem_timeout, trace)
            except Exception as exc:
                trace['connectErr'] = str(exc)
                dl_end = max(dl_start_wall, now_sec())
                res.update({
                    'downloadEndTs': dl_end,
                    'taskEndTs': dl_end,
                    'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                    'abortedExternally': abort_evt.is_set(),
                })
                trace['retriedInTransport'] = (trace['wroteRequestCount'] > 1 or trace['connectCount'] > 1)
                if abort_evt.is_set():
                    res['status'] = 'aborted_external'
                    res['failureReason'] = _ab_rsn('aborted_by_coordinator_signal')
                elif isinstance(exc, TimeoutError | socket.timeout):
                    res['status'] = 'timeout'
                    res['failureReason'] = 'request_timeout_before_headers'
                else:
                    res['status'] = 'failed'
                    res['failureReason'] = f'do_error:{exc}'
                return res

            trace.update({
                'gotConnFired': True,
                'gotConnTs': now_sec(),
                'reused': False,
                'wasIdle': False,
                'idleTimeMs': 0.0,
                'connId': cid,
                'dialSeq': d_seq,
                'localAddr': la,
                'remoteAddr': ra,
            })

        try:
            sock.sendall(raw_req)
            trace['wroteRequestCount'] += 1
        except OSError as exc:
            trace['wroteRequestErr'] = str(exc)
            try:
                sock.close()
            except OSError:
                pass
            sock = None
            if attempted_reused_idle and attempt_idx == 0 and not abort_evt.is_set():
                continue
            dl_end = max(dl_start_wall, now_sec())
            res.update({
                'downloadEndTs': dl_end,
                'taskEndTs': dl_end,
                'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                'abortedExternally': abort_evt.is_set(),
                'status': 'aborted_external' if abort_evt.is_set() else 'failed',
                'failureReason': _ab_rsn('aborted_by_coordinator_signal') if abort_evt.is_set() else f'write_error:{exc}',
            })
            trace['retriedInTransport'] = (trace['wroteRequestCount'] > 1 or trace['connectCount'] > 1)
            return res

        hdr_buf = bytearray()
        first_byte_mono: float | None = None
        first_byte_wall: float | None = None
        last_chunk_hdr_wall: float | None = None
        stale_idle_clean_eof = False
        header_err: Exception | None = None

        while b'\r\n\r\n' not in hdr_buf:
            if abort_evt.is_set():
                break
            rem_h = timeout_sec - (time.monotonic() - start_mono)
            if rem_h <= 0.001:
                header_err = TimeoutError('header_deadline_exceeded')
                break
            sock.settimeout(rem_h)
            try:
                chunk = sock.recv(4096)
            except Exception as exc:
                header_err = exc
                break
            if not chunk:
                if len(hdr_buf) == 0 and attempted_reused_idle and attempt_idx == 0:
                    stale_idle_clean_eof = True
                else:
                    header_err = ConnectionError('eof_before_response_headers')
                break
            t_ch = now_sec()
            if first_byte_mono is None:
                first_byte_mono = time.monotonic()
                first_byte_wall = t_ch
            last_chunk_hdr_wall = t_ch
            hdr_buf.extend(chunk)
            if len(hdr_buf) > 65536:
                header_err = ValueError('response_headers_too_large')
                break

        if stale_idle_clean_eof and not abort_evt.is_set():
            try:
                sock.close()
            except OSError:
                pass
            sock = None
            continue

        if abort_evt.is_set() or header_err is not None:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            dl_end = max(dl_start_wall, now_sec())
            res.update({
                'downloadEndTs': dl_end,
                'taskEndTs': dl_end,
                'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                'abortedExternally': abort_evt.is_set(),
            })
            trace['retriedInTransport'] = (trace['wroteRequestCount'] > 1 or trace['connectCount'] > 1)
            if abort_evt.is_set():
                res['status'] = 'aborted_external'
                res['failureReason'] = _ab_rsn('aborted_by_coordinator_signal')
            elif isinstance(header_err, TimeoutError | socket.timeout):
                res['status'] = 'timeout'
                res['failureReason'] = 'request_timeout_before_headers'
            else:
                res['status'] = 'failed'
                res['failureReason'] = f'do_error:{header_err}'
            return res

        ttfb_sec = max(1e-6, (first_byte_mono or time.monotonic()) - start_mono)
        fb_wall = first_byte_wall or now_sec()
        res['firstByteTs'] = fb_wall
        res['ttfbSec'] = round(ttfb_sec, 6)
        res['ttfbMs'] = round(ttfb_sec * 1000.0, 3)
        trace['firstByteTs'] = fb_wall

        sep_idx = hdr_buf.index(b'\r\n\r\n')
        raw_hdr_block = bytes(hdr_buf[:sep_idx]).decode('latin1', 'replace')
        leftover_body = bytes(hdr_buf[sep_idx + 4:])

        hdr_lines = raw_hdr_block.split('\r\n')
        status_line = hdr_lines[0].strip()
        m_st = re.match(r'^(HTTP/\d\.\d)\s+(\d{3})\b', status_line)
        if not m_st:
            sock.close()
            dl_end = max(dl_start_wall, now_sec())
            res.update({
                'downloadEndTs': dl_end,
                'taskEndTs': dl_end,
                'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                'status': 'failed',
                'failureReason': f'malformed_status_line:{status_line[:80]}',
            })
            return res

        proto_str = m_st.group(1)
        status_code = int(m_st.group(2))
        hdr_map: dict[str, str] = {}
        for hln in hdr_lines[1:]:
            if ':' in hln:
                hk, hv = hln.split(':', 1)
                hdr_map[hk.strip().lower()] = hv.strip()

        res['httpProto'] = proto_str
        res['httpStatus'] = status_code
        res['contentRange'] = hdr_map.get('content-range', '')
        res['contentEncoding'] = hdr_map.get('content-encoding', '')

        ok_hdr, hdr_reason = validate_206_headers(status_code, proto_str, hdr_map, req_bytes, expected_proto)
        if not ok_hdr:
            try:
                sock.close()
            except OSError:
                pass
            dl_end = max(dl_start_wall, now_sec())
            res.update({
                'downloadEndTs': dl_end,
                'taskEndTs': dl_end,
                'fullSec': round(max(1e-6, time.monotonic() - start_mono), 6),
                'status': 'failed',
                'failureReason': hdr_reason,
            })
            trace['retriedInTransport'] = (trace['wroteRequestCount'] > 1 or trace['connectCount'] > 1)
            return res

        rx = len(leftover_body)
        last_pkt_wall: float | None = (last_chunk_hdr_wall or fb_wall) if rx > 0 else None
        read_err: Exception | None = None
        while rx < req_bytes:
            if abort_evt.is_set():
                break
            rem_t = timeout_sec - (time.monotonic() - start_mono)
            if rem_t <= 0.001:
                read_err = TimeoutError('body_deadline_exceeded')
                break
            sock.settimeout(rem_t)
            try:
                chunk = sock.recv(min(16384, req_bytes - rx + 1))
            except Exception as exc:
                read_err = exc
                break
            if not chunk:
                break
            rx += len(chunk)
            last_pkt_wall = now_sec()

        full_dur = max(1e-6, time.monotonic() - start_mono)
        dl_end = max(dl_start_wall, now_sec())
        body_dur = max(1e-6, full_dur - ttfb_sec) if full_dur > ttfb_sec else full_dur
        peer_conn_hdr = (hdr_map.get('connection') or '').lower()

        can_return_idle = (
            not abort_evt.is_set()
            and read_err is None
            and rx == req_bytes
            and not pool.disable_keep_alives
            and 'close' not in peer_conn_hdr
        )
        if can_return_idle:
            pool.idle_sock = sock
            pool.idle_conn_id = trace['connId']
            pool.idle_dial_seq = trace['dialSeq']
            pool.idle_local_addr = trace['localAddr']
            pool.idle_remote_addr = trace['remoteAddr']
            pool.idle_since_mono = time.monotonic()
            trace['putIdleConnFired'] = True
        else:
            try:
                sock.close()
            except OSError:
                pass
            if not pool.disable_keep_alives:
                trace['putIdleConnFired'] = True
                trace['putIdleConnErr'] = 'conn_closed_or_incomplete'

        with pool._active_sock_lock:
            pool._active_sock = None

        trace['retriedInTransport'] = (trace['wroteRequestCount'] > 1 or trace['connectCount'] > 1)
        res.update({
            'lastPacketTs': last_pkt_wall,
            'downloadEndTs': dl_end,
            'taskEndTs': dl_end,
            'receivedBytes': rx,
            'fullSec': round(full_dur, 6),
            'bodySec': round(body_dur, 6),
            'fullMbps': round(rx * 8.0 / 1e6 / full_dur, 4) if rx > 0 else 0.0,
            'bodyMbps': round(rx * 8.0 / 1e6 / body_dur, 4) if rx > 0 else 0.0,
            'abortedExternally': abort_evt.is_set(),
        })

        if abort_evt.is_set():
            res['status'] = 'aborted_external'
            res['failureReason'] = f"{_ab_rsn('aborted_by_coordinator')}_after_{rx}_bytes"
        elif read_err is not None:
            if 0 < rx < req_bytes:
                res['status'] = 'partial'
                res['failureReason'] = f'incomplete_{rx}_of_{req_bytes}:{read_err}'
            elif isinstance(read_err, TimeoutError | socket.timeout):
                res['status'] = 'timeout'
                res['failureReason'] = 'body_read_timeout'
            else:
                res['status'] = 'failed'
                res['failureReason'] = f'body_read_error:{read_err}'
        elif rx != req_bytes:
            if 0 < rx < req_bytes:
                res['status'] = 'partial'
                res['failureReason'] = f'incomplete_{rx}_of_{req_bytes}_eof'
            else:
                res['status'] = 'failed'
                res['failureReason'] = f'byte_count_mismatch:got_{rx}_want_{req_bytes}'
        else:
            res['status'] = 'ok'
            res['failureReason'] = ''
        return res

    dl_end = max(dl_start_wall, now_sec())
    res.update({
        'downloadEndTs': dl_end,
        'taskEndTs': dl_end,
        'abortedExternally': abort_evt.is_set(),
        'status': 'aborted_external' if abort_evt.is_set() else 'failed',
        'failureReason': _ab_rsn('aborted_by_coordinator_signal') if abort_evt.is_set() else 'exhausted_transport_attempts',
    })
    return res


def evaluate_reuse_expectation(arm: str, warmup: dict, formal: dict) -> tuple[bool, str]:
    if warmup['status'] != 'ok':
        return False, f"warmup_not_ok:{warmup['status']}"
    ft = formal['trace']
    wt = warmup['trace']
    if arm == 'B':
        if not ft['gotConnFired']:
            return false_reason('arm_b_formal_never_got_conn')
        if not ft['reused']:
            if ft['connectCount'] > 0:
                return False, 'arm_b_transparent_reconnect_new_conn'
            return False, 'arm_b_got_conn_not_marked_reused'
        if not wt['connId'] or ft['connId'] != wt['connId']:
            return False, 'arm_b_conn_id_mismatch_with_warmup'
        if ft['connectCount'] != 0:
            return False, 'arm_b_unexpected_new_tcp_dial'
        if formal['status'] != 'ok':
            return False, f"arm_b_reused_conn_formal_not_ok:{formal['status']}"
        return True, ''
    else:
        if ft['reused']:
            return False, 'arm_a_unexpected_conn_reused_flag'
        if wt['connId'] and ft['connId'] == wt['connId']:
            return False, 'arm_a_reused_same_conn_id_as_warmup'
        if ft['connectCount'] < 1:
            return False, 'arm_a_missing_new_tcp_dial'
        if formal['status'] != 'ok':
            return False, f"arm_a_new_conn_formal_not_ok:{formal['status']}"
        return True, ''


def false_reason(r: str) -> tuple[bool, str]:
    return False, r


def emit_json_line(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else list(argv)

    for bool_flag in ('--loopback-only', '--gate-after-warmup', '--version'):
        for i, tok in enumerate(raw_args):
            if tok == bool_flag and i + 1 < len(raw_args) and not raw_args[i + 1].startswith('-'):
                sys.stderr.write(
                    f'error: unexpected positional argument after {bool_flag} (use {bool_flag}=true|false): {raw_args[i + 1:]}\n'
                )
                return 2

    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--version', nargs='?', const='true', default='false')
    ap.add_argument('--arm', default='A')
    ap.add_argument('--url', default='')
    ap.add_argument('--proxy-url', default='')
    ap.add_argument('--warmup-bytes', type=int, default=4096)
    ap.add_argument('--formal-bytes', type=int, default=50000000)
    ap.add_argument('--gap-ms', type=int, default=200)
    ap.add_argument('--warmup-timeout-sec', type=float, default=6.0)
    ap.add_argument('--formal-timeout-sec', type=float, default=15.0)
    ap.add_argument('--expect-proto', default='HTTP/1.1')
    ap.add_argument('--transport-path', default='http1.1->loopback-proxy->loopback-tls-origin')
    ap.add_argument('--endpoint', default='EP-loopback')
    ap.add_argument('--generation', default='G-offline')
    ap.add_argument('--block-index', type=int, default=1)
    ap.add_argument('--slot-in-block', type=int, default=1)
    ap.add_argument('--ca-cert-file', default='')
    ap.add_argument('--tls-server-name', default='')
    ap.add_argument('--gate-after-warmup', nargs='?', const='true', default='false')
    ap.add_argument('--loopback-only', nargs='?', const='true', default='true')

    ns, extras = ap.parse_known_args(raw_args)
    if extras:
        sys.stderr.write(f'error: unexpected positional or unknown arguments: {extras}\n')
        return 2

    try:
        is_ver = parse_strict_bool_flag(str(ns.version), '--version')
        gate_after = parse_strict_bool_flag(str(ns.gate_after_warmup), '--gate-after-warmup')
        loopback_only = parse_strict_bool_flag(str(ns.loopback_only), '--loopback-only')
    except ValueError as exc:
        sys.stderr.write(f'error: {exc}\n')
        return 2

    py_ver = f'python{platform.python_version()}'
    if is_ver:
        emit_json_line({
            'workerKind': 'python',
            'goVersion': py_ver,
            'goos': sys.platform,
            'goarch': platform.machine(),
        })
        return 0

    arm = ns.arm.strip().upper()
    if arm not in ('A', 'B') or not ns.url.strip() or ns.warmup_bytes <= 0 or ns.formal_bytes <= 0:
        sys.stderr.write('invalid --arm, missing --url, or invalid byte sizes\n')
        return 2

    if loopback_only:
        if not is_loopback_url(ns.url) or not is_loopback_url(ns.proxy_url):
            sys.stderr.write('SAFETY FENCE: --loopback-only=true forbids non-loopback target or proxy\n')
            return 4

    pool = SingleConnPool(
        target_url=ns.url,
        proxy_url=ns.proxy_url,
        ca_cert_file=ns.ca_cert_file,
        tls_server_name=ns.tls_server_name,
    )
    abort_evt = threading.Event()
    abort_reason_box = ['']
    proceed_q: queue.Queue[float] = queue.Queue()

    def _on_sig(_signum, _frame):
        if not abort_reason_box[0]:
            abort_reason_box[0] = 'aborted_by_os_signal'
        abort_evt.set()
        proceed_q.put(-1.0)
        pool.abort_active_socket()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    def _stdin_watcher():
        try:
            for ln in sys.stdin:
                txt = ln.strip()
                if not txt:
                    continue
                up = txt.upper()
                if up.startswith('ABORT'):
                    rsn = txt[len('ABORT'):].strip() or 'aborted_by_coordinator_stdin'
                    abort_reason_box[0] = rsn
                    abort_evt.set()
                    proceed_q.put(-1.0)
                    pool.abort_active_socket()
                    return
                if up.startswith('PROCEED'):
                    arg = txt[len('PROCEED'):].strip()
                    rem_s = -1.0
                    if arg:
                        try:
                            ms = float(arg)
                            if ms > 0:
                                rem_s = ms / 1000.0
                        except ValueError:
                            pass
                    proceed_q.put(rem_s)
        except Exception:
            pass

    threading.Thread(target=_stdin_watcher, daemon=True).start()

    warm_res = execute_range_phase(
        pool,
        phase='warmup',
        arm=arm,
        req_bytes=ns.warmup_bytes,
        timeout_sec=ns.warmup_timeout_sec,
        expected_proto=ns.expect_proto,
        abort_evt=abort_evt,
        abort_reason_box=abort_reason_box,
    )
    emit_json_line({
        'event': 'warmup_done',
        'workerKind': 'python',
        'goVersion': py_ver,
        'arm': arm,
        'blockIndex': ns.block_index,
        'slotInBlock': ns.slot_in_block,
        'goPid': pool.pid,
        'warmup': warm_res,
    })

    idle_closed = False
    gap_actual_ms = 0.0
    eff_formal_timeout = float(ns.formal_timeout_sec)

    def _ab_rsn(default: str) -> str:
        return abort_reason_box[0] if abort_reason_box[0] else default

    def _empty_formal(st: str, rsn: str, ext: bool) -> dict:
        t_n = now_sec()
        return {
            'phase': 'formal',
            'arm': arm,
            'workerKind': 'python',
            'goVersion': py_ver,
            'goPid': pool.pid,
            'taskStartTs': t_n,
            'taskEndTs': t_n,
            'downloadStartTs': None,
            'firstByteTs': None,
            'lastPacketTs': None,
            'downloadEndTs': None,
            'requestedBytes': ns.formal_bytes,
            'receivedBytes': 0,
            'httpStatus': 0,
            'httpProto': '',
            'contentRange': '',
            'contentEncoding': '',
            'status': st,
            'failureReason': rsn,
            'abortedExternally': ext,
            'ttfbMs': 0.0,
            'ttfbSec': 0.0,
            'fullSec': 0.0,
            'bodySec': 0.0,
            'fullMbps': 0.0,
            'bodyMbps': 0.0,
            'trace': {
                'gotConnFired': False,
                'reused': False,
                'wasIdle': False,
                'idleTimeMs': 0.0,
                'connId': '',
                'dialSeq': 0,
                'localAddr': '',
                'remoteAddr': '',
                'proxyConfigured': pool.proxy is not None,
                'proxyAddr': pool.proxy.netloc if pool.proxy else '',
                'caCertConfigured': bool(pool.ca_cert_file),
                'tlsServerName': pool.tls_server_name or (pool.target.hostname or ''),
                'connectCount': 0,
                'tlsHandshakeCount': 0,
                'tlsVersion': '',
                'tlsAlpn': '',
                'tlsPeerSubject': '',
                'wroteRequestCount': 0,
                'retriedInTransport': False,
            },
        }

    if abort_evt.is_set():
        form_res = _empty_formal('aborted_before_formal', _ab_rsn('aborted_during_warmup'), True)
    elif warm_res['status'] != 'ok':
        form_res = _empty_formal('skipped_warmup_failed', f"warmup_failed:{warm_res['failureReason']}", False)
    else:
        if gate_after:
            rem_s = proceed_q.get()
            if rem_s > 0 and rem_s < eff_formal_timeout:
                eff_formal_timeout = rem_s

        if abort_evt.is_set():
            form_res = _empty_formal('aborted_before_formal', _ab_rsn('aborted_at_post_warmup_gate'), True)
        else:
            t_g0 = time.monotonic()
            if ns.gap_ms > 0:
                abort_evt.wait(timeout=ns.gap_ms / 1000.0)
            gap_actual_ms = round((time.monotonic() - t_g0) * 1000.0, 3)

            if abort_evt.is_set():
                form_res = _empty_formal('aborted_before_formal', _ab_rsn('aborted_during_inter_request_gap'), True)
            else:
                if arm == 'A':
                    pool.close_idle_connections()
                    pool.disable_keep_alives = True
                    idle_closed = True
                form_res = execute_range_phase(
                    pool,
                    phase='formal',
                    arm=arm,
                    req_bytes=ns.formal_bytes,
                    timeout_sec=eff_formal_timeout,
                    expected_proto=ns.expect_proto,
                    abort_evt=abort_evt,
                    abort_reason_box=abort_reason_box,
                )

    pool.close_idle_connections()
    met, mismatch = evaluate_reuse_expectation(arm, warm_res, form_res)
    emit_json_line({
        'event': 'trial_complete',
        'workerKind': 'python',
        'goVersion': py_ver,
        'arm': arm,
        'blockIndex': ns.block_index,
        'slotInBlock': ns.slot_in_block,
        'goPid': pool.pid,
        'transportPath': ns.transport_path,
        'expectedHttpProto': ns.expect_proto,
        'pinnedEndpoint': ns.endpoint,
        'generation': ns.generation,
        'gapConfiguredMs': ns.gap_ms,
        'gapActualMs': gap_actual_ms,
        'idleClosedBeforeFormal': idle_closed,
        'warmup': warm_res,
        'formal': form_res,
        'reuseExpectationMet': met,
        'reuseMismatchReason': mismatch,
    })
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
