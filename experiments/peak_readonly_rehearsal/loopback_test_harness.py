#!/usr/bin/env -S python3 -B
"""Synthetic loopback fixtures, TLS Range origin, mock dual-host read-only harness,
and optional real-Xray/compiled-Go E2E helpers for clean-checkout offline verification."""
from __future__ import annotations

import os
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Any

PKG_DIR = Path(__file__).resolve().parent
REPO_ROOT = PKG_DIR.parents[1]
REPO_HAPROXY_DIR = REPO_ROOT / 'ops' / 'haproxy'

for _p in (str(PKG_DIR), str(REPO_HAPROXY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import cf_busy  # noqa: E402
import cf_controlled_probe  # noqa: E402
import readonly_route_admission_adapter as rev5  # noqa: E402
import recalculate_rehearsal_metrics as recalc_mod  # noqa: E402
import reuse_experiment_coordinator as v3_rec  # noqa: E402
import run_live_zero_download_rehearsal as reh_mod  # noqa: E402

rev4 = rev5
rev3 = rev5
rev2 = rev5

CST = timezone(timedelta(hours=8))
SYNTH_GEN_INT = 1798742779
SYNTH_GEN_NEXT_INT = 1798746379
SYNTH_VLESS_UUID = '11111111-2222-3333-4444-555555555555'


def assert_loopback_only_namespace() -> dict[str, Any]:
    ifaces = sorted(n for _, n in socket.if_nameindex())
    if ifaces != ['lo']:
        raise RuntimeError(f'SAFETY FENCE: Must run inside unshare -Urn with ONLY lo enabled (got {ifaces})')
    return {
        'visibleNetIfaces': ifaces,
        'forbidProdPathsEnv': os.environ.get('CFDATA_FORBID_PROD_PATHS') == '1',
    }


def stage_executable_xray_binary(work_dir: Path) -> Path:
    """Stage external read-only `Xray` ELF binary into `/tmp` work_dir (`0o755`) strictly inside `unshare -Urn`."""
    assert_loopback_only_namespace()
    candidates: list[Path] = []
    for env_key in ('CF_REHEARSAL_XRAY_BIN', 'CFDATA_XRAY_BIN'):
        env_bin = os.environ.get(env_key, '').strip()
        if env_bin:
            candidates.append(Path(env_bin))
    which_xray = shutil.which('xray')
    if which_xray:
        candidates.append(Path(which_xray))

    dst = work_dir / 'xray'
    src = next((c for c in candidates if c.is_file()), None)
    if src is None:
        raise RuntimeError('Missing Xray binary (set CF_REHEARSAL_XRAY_BIN or place xray on PATH)')
    shutil.copy2(src, dst)
    dst.chmod(0o755)
    ver_p = subprocess.run([str(dst), 'version'], capture_output=True, text=True, timeout=5.0, check=True)
    if 'Xray ' not in ver_p.stdout:
        raise RuntimeError(f'Unexpected xray version output: {ver_p.stdout[:120]}')
    return dst


def alloc_free_loopback_port(bind_ip: str = '127.0.0.1') -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((bind_ip, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def generate_loopback_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_path = cert_dir / 'loopback_cert.pem'
    key_path = cert_dir / 'loopback_key.pem'
    cfg_path = cert_dir / 'openssl.cnf'
    cfg_path.write_text(
        '[req]\n'
        'distinguished_name = dn\n'
        'x509_extensions = v3_req\n'
        'prompt = no\n'
        '[dn]\n'
        'CN = localhost\n'
        '[v3_req]\n'
        'subjectAltName = IP:127.0.0.1,IP:127.0.0.11,IP:127.0.0.22,DNS:localhost,DNS:worker.loopback\n'
        'basicConstraints = CA:TRUE\n'
        'keyUsage = digitalSignature,keyEncipherment,keyCertSign\n'
        'extendedKeyUsage = serverAuth\n',
        encoding='utf-8',
    )
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path),
            '-out', str(cert_path),
            '-days', '2',
            '-config', str(cfg_path),
        ],
        check=True,
        capture_output=True,
    )
    return cert_path, key_path


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadedUnixStreamServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class LoopbackRangeTlsOrigin:
    """Loopback TLS HTTP/1.1 Range-206 origin bound to `127.0.0.11` (`cf01`) or `127.0.0.22` (`cf02`).

    `v4_rev4` P1 race-free design:
    - Isolates counters by attempt epoch (`begin_attempt` / `reset_counts` increments `_current_epoch_id`).
      Each accepted TCP connection binds its `conn_epoch` at `handle()` start under `self._cond`; a late close
      from a prior attempt updates ONLY its original epoch bucket and can NEVER pollute a newer attempt!
    - Tracks live connection handler threads (`active_handlers` with `phase`, `requestsSoFar`, `peerAddr`,
      `startedMono`). `wait_for_handlers_and_snapshot(...)` waits on `self._cond` until all handler threads
      for that epoch have exited `handle()` before reading an immutable deep-copied snapshot under `self.lock`.
      If the wait times out, the snapshot preserves `tlsHandshakes`, `httpRequests`, `requestsPerConnection`,
      `activeConnectionsCount`, `activeConnections`, and `unfinishedReasons`.
    """

    @staticmethod
    def _new_epoch_bucket(epoch_id: int, label: str) -> dict[str, Any]:
        return {
            'epochId': epoch_id,
            'label': label,
            'createdMono': time.monotonic(),
            'tcpAccepts': 0,
            'tlsHandshakes': 0,
            'httpRequests': 0,
            'completedConnReqs': [],
            'activeHandlers': {},
        }

    def __init__(self, bind_ip: str, cert_path: Path, key_path: Path, total_size: int = 262144) -> None:
        self.bind_ip = bind_ip
        self.cert_path = cert_path
        self.key_path = key_path
        self.payload = (b'CFDATA-V4REV4-LOOPBACK-' * ((total_size // 23) + 2))[:total_size]
        self.total_size = total_size
        self.lock = threading.Lock()
        self._cond = threading.Condition(self.lock)
        self._current_epoch_id = 0
        self._next_conn_id = 0
        self._epochs: dict[int, dict[str, Any]] = {0: self._new_epoch_bucket(0, 'initial')}
        self._srv: _ThreadedTCPServer | None = None
        self.port = 0

    @property
    def current_epoch_id(self) -> int:
        with self.lock:
            return self._current_epoch_id

    @property
    def tcp_accepts(self) -> int:
        with self.lock:
            return int(self._epochs[self._current_epoch_id]['tcpAccepts'])

    @property
    def tls_handshakes(self) -> int:
        with self.lock:
            return int(self._epochs[self._current_epoch_id]['tlsHandshakes'])

    @property
    def http_requests(self) -> int:
        with self.lock:
            return int(self._epochs[self._current_epoch_id]['httpRequests'])

    @property
    def reqs_per_tls_conn(self) -> list[int]:
        with self.lock:
            return list(self._epochs[self._current_epoch_id]['completedConnReqs'])

    def start(self) -> int:
        outer = self
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                now_m0 = time.monotonic()
                peer_str = f'{self.client_address[0]}:{self.client_address[1]}'
                with outer._cond:
                    conn_epoch = outer._current_epoch_id
                    outer._next_conn_id += 1
                    conn_id = outer._next_conn_id
                    ep_b = outer._epochs[conn_epoch]
                    ep_b['tcpAccepts'] += 1
                    ep_b['activeHandlers'][conn_id] = {
                        'connId': conn_id,
                        'epochId': conn_epoch,
                        'peerAddr': peer_str,
                        'phase': 'tls_handshaking',
                        'requestsSoFar': 0,
                        'startedMono': now_m0,
                        'lastActivityMono': now_m0,
                    }

                tls_conn = None
                reqs_this_conn = 0
                exit_note = 'eof_or_client_close'
                try:
                    try:
                        tls_conn = ctx.wrap_socket(self.request, server_side=True)
                    except (ssl.SSLError, OSError) as exc:
                        exit_note = f'tls_handshake_failed:{type(exc).__name__}'
                        return

                    with outer._cond:
                        ep_b = outer._epochs[conn_epoch]
                        ep_b['tlsHandshakes'] += 1
                        if conn_id in ep_b['activeHandlers']:
                            ep_b['activeHandlers'][conn_id]['phase'] = 'waiting_http_request'
                            ep_b['activeHandlers'][conn_id]['lastActivityMono'] = time.monotonic()
                        outer._cond.notify_all()

                    while True:
                        hdr = bytearray()
                        while b'\r\n\r\n' not in hdr:
                            ch = tls_conn.recv(1024)
                            if not ch:
                                exit_note = 'clean_eof_between_requests' if len(hdr) == 0 else 'partial_header_eof'
                                return
                            hdr.extend(ch)
                        lines = hdr.decode('latin1', 'replace').split('\r\n')
                        rng_hdr = ''
                        want_close = False
                        for ln in lines[1:]:
                            low = ln.lower()
                            if low.startswith('range:'):
                                rng_hdr = ln.split(':', 1)[1].strip()
                            elif low.startswith('connection:') and 'close' in low:
                                want_close = True
                        reqs_this_conn += 1
                        with outer._cond:
                            ep_b = outer._epochs[conn_epoch]
                            ep_b['httpRequests'] += 1
                            if conn_id in ep_b['activeHandlers']:
                                ep_b['activeHandlers'][conn_id]['requestsSoFar'] = reqs_this_conn
                                ep_b['activeHandlers'][conn_id]['phase'] = 'sending_http_206'
                                ep_b['activeHandlers'][conn_id]['lastActivityMono'] = time.monotonic()
                            outer._cond.notify_all()
                        if not rng_hdr.startswith('bytes='):
                            tls_conn.sendall(b'HTTP/1.1 400 Bad Range\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                            exit_note = 'bad_range_400'
                            return
                        s_str, e_str = rng_hdr[len('bytes='):].split('-', 1)
                        s_i, e_i = int(s_str), int(e_str)
                        chunk = outer.payload[s_i:e_i + 1]
                        resp = (
                            f'HTTP/1.1 206 Partial Content\r\n'
                            f'Content-Type: application/octet-stream\r\n'
                            f'Accept-Ranges: bytes\r\n'
                            f'Content-Range: bytes {s_i}-{e_i}/{outer.total_size}\r\n'
                            f'Content-Length: {len(chunk)}\r\n'
                            f'Connection: {"close" if want_close else "keep-alive"}\r\n\r\n'
                        ).encode('ascii')
                        tls_conn.sendall(resp + chunk)
                        if want_close:
                            exit_note = 'connection_close_header'
                            return
                        with outer._cond:
                            ep_b = outer._epochs[conn_epoch]
                            if conn_id in ep_b['activeHandlers']:
                                ep_b['activeHandlers'][conn_id]['phase'] = 'waiting_http_request'
                                ep_b['activeHandlers'][conn_id]['lastActivityMono'] = time.monotonic()
                except OSError as exc:
                    exit_note = f'socket_error:{type(exc).__name__}'
                    return
                finally:
                    if tls_conn is not None:
                        try:
                            tls_conn.close()
                        except OSError:
                            pass
                    with outer._cond:
                        ep_b = outer._epochs[conn_epoch]
                        if reqs_this_conn > 0:
                            ep_b['completedConnReqs'].append(reqs_this_conn)
                        ep_b['activeHandlers'].pop(conn_id, None)
                        ep_b['lastExitNote'] = exit_note
                        outer._cond.notify_all()

        self._srv = _ThreadedTCPServer((self.bind_ip, 0), Handler)
        self.port = self._srv.server_address[1]
        threading.Thread(target=self._srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()
        return self.port

    def begin_attempt(self, label: str = 'attempt') -> int:
        with self._cond:
            self._current_epoch_id += 1
            ep_id = self._current_epoch_id
            self._epochs[ep_id] = self._new_epoch_bucket(ep_id, label)
            self._cond.notify_all()
            return ep_id

    def reset_counts(self) -> int:
        return self.begin_attempt('reset')

    def _build_locked_snapshot(self, ep_b: dict[str, Any], *, timed_out: bool, wait_ms: float) -> dict[str, Any]:
        now_m = time.monotonic()
        act_list = []
        unfinished_reasons = []
        for cid, h in sorted(ep_b['activeHandlers'].items()):
            age_ms = round((now_m - float(h['startedMono'])) * 1000.0, 2)
            idle_ms = round((now_m - float(h['lastActivityMono'])) * 1000.0, 2)
            item = {
                'connId': cid,
                'epochId': h['epochId'],
                'peerAddr': h['peerAddr'],
                'phase': h['phase'],
                'requestsSoFar': h['requestsSoFar'],
                'ageMs': age_ms,
                'idleMs': idle_ms,
            }
            act_list.append(item)
            unfinished_reasons.append(
                f"conn#{cid}:phase={h['phase']},reqsSoFar={h['requestsSoFar']},ageMs={age_ms},idleMs={idle_ms}"
            )
        reqs_copy = list(ep_b['completedConnReqs'])
        return {
            'epochId': ep_b['epochId'],
            'label': ep_b['label'],
            'allHandlersCompleted': (len(act_list) == 0),
            'timedOut': timed_out,
            'waitElapsedMs': round(wait_ms, 2),
            'tcpAccepts': int(ep_b['tcpAccepts']),
            'tlsHandshakes': int(ep_b['tlsHandshakes']),
            'httpRequests': int(ep_b['httpRequests']),
            'requestsPerConnection': reqs_copy,
            'requestsPerConnectionSorted': sorted(reqs_copy),
            'activeConnectionsCount': len(act_list),
            'activeConnections': act_list,
            'unfinishedReasons': unfinished_reasons,
        }

    def snapshot(self, epoch_id: int | None = None) -> dict[str, Any]:
        with self.lock:
            eid = self._current_epoch_id if epoch_id is None else int(epoch_id)
            return self._build_locked_snapshot(self._epochs[eid], timed_out=False, wait_ms=0.0)

    def wait_for_handlers_and_snapshot(
        self,
        *,
        epoch_id: int | None = None,
        expected_handshakes: int | None = None,
        timeout_sec: float = 3.0,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        deadline = t0 + max(0.0, float(timeout_sec))
        with self._cond:
            eid = self._current_epoch_id if epoch_id is None else int(epoch_id)
            ep_b = self._epochs[eid]
            while True:
                hs_ready = (expected_handshakes is None or ep_b['tlsHandshakes'] >= int(expected_handshakes))
                no_active = (len(ep_b['activeHandlers']) == 0)
                if hs_ready and no_active:
                    return self._build_locked_snapshot(ep_b, timed_out=False, wait_ms=(time.monotonic() - t0) * 1000.0)
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    return self._build_locked_snapshot(ep_b, timed_out=True, wait_ms=(time.monotonic() - t0) * 1000.0)
                self._cond.wait(timeout=min(rem, 0.05))

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=1.5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=1.0)


def _wait_pid_owns_listen_socket(pid: int, expected_listen_ep: str, proc: subprocess.Popen, timeout_sec: float = 4.0) -> None:
    """Wait for `pid` to own `LISTEN` socket `expected_listen_ep` in `/proc/<pid>/fd` + `/proc/net/tcp`
    WITHOUT making any readiness TCP connection (keeping Xray `access.log` at 0 bytes!)."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ''
            out = proc.stdout.read() if proc.stdout else ''
            raise RuntimeError(f'xray exited early rc={proc.returncode}: out={out[:200]} err={err[:200]}')
        ok, _, socks = rev2._inspect_pid_sockets_from_proc(pid)
        if ok and any(s['isListen'] and s['localAddr'] == expected_listen_ep for s in socks):
            return
        time.sleep(0.02)
    stop_proc(proc)
    raise RuntimeError(f'xray listen readiness timeout on {expected_listen_ep}')


def start_real_xray_vless_edge_server(
    *,
    xray_bin: Path,
    work_dir: Path,
    bind_ip: str,
    origin_ip: str,
    origin_port: int,
    cert_path: Path,
    key_path: Path,
) -> tuple[int, subprocess.Popen]:
    """Start a REAL `Xray 26.3.27` VLESS+WS+TLS server on `bind_ip` (`127.0.0.11` or `127.0.0.22`)
    forwarding decrypted streams to that slot's dedicated `origin_ip:origin_port`."""
    assert_loopback_only_namespace()
    work_dir.mkdir(parents=True, exist_ok=True)
    vnext_port = alloc_free_loopback_port(bind_ip)
    srv_cfg_path = work_dir / 'xray_edge_server.json'
    srv_cfg = {
        'log': {'loglevel': 'warning'},
        'inbounds': [{
            'tag': 'vless_edge_in',
            'listen': bind_ip,
            'port': vnext_port,
            'protocol': 'vless',
            'settings': {
                'clients': [{'id': SYNTH_VLESS_UUID}],
                'decryption': 'none',
            },
            'streamSettings': {
                'network': 'ws',
                'security': 'tls',
                'tlsSettings': {
                    'certificates': [{'certificateFile': str(cert_path), 'keyFile': str(key_path)}],
                },
                'wsSettings': {'path': '/ws'},
            },
        }],
        'outbounds': [{
            'tag': 'to_slot_origin',
            'protocol': 'freedom',
            'settings': {'redirect': f'{origin_ip}:{origin_port}'},
        }],
    }
    srv_cfg_path.write_text(json.dumps(srv_cfg, indent=2) + '\n', encoding='utf-8')
    proc = subprocess.Popen(
        [str(xray_bin), 'run', '-c', str(srv_cfg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    _wait_pid_owns_listen_socket(proc.pid, f'{bind_ip}:{vnext_port}', proc)
    return vnext_port, proc


def start_real_xray_pinned_http_client(
    *,
    xray_bin: Path,
    work_dir: Path,
    target_ip: str,
    target_port: int,
    cert_path: Path,
    bound_generation: str,
    listen_port: int | None = None,
    loglevel: str = 'info',
    with_log_files: bool = True,
    mux_enabled: bool = False,
    extra_vnext: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Start a REAL `Xray 26.3.27` client (`http` inbound on `127.0.0.1:<port>` -> single `vless+ws+tls`
    outbound to `target_ip:target_port`, `mux.enabled: false`, native `access.log` + `error.log`)."""
    assert_loopback_only_namespace()
    work_dir.mkdir(parents=True, exist_ok=True)
    in_port = listen_port if listen_port is not None else alloc_free_loopback_port('127.0.0.1')
    acc_log = work_dir / 'xray_access.log'
    err_log = work_dir / 'xray_error.log'
    cfg_path = work_dir / 'xray_client_pinned.json'

    vnext_list = [{
        'address': target_ip,
        'port': target_port,
        'users': [{'id': SYNTH_VLESS_UUID, 'encryption': 'none'}],
    }]
    if extra_vnext:
        vnext_list.extend(extra_vnext)

    log_cfg: dict[str, Any] = {'loglevel': loglevel}
    if with_log_files:
        log_cfg['access'] = str(acc_log)
        log_cfg['error'] = str(err_log)

    cfg_doc = {
        'log': log_cfg,
        'inbounds': [{
            'tag': 'http_in',
            'listen': '127.0.0.1',
            'port': in_port,
            'protocol': 'http',
            'settings': {},
        }],
        'outbounds': [{
            'tag': 'vless_pin',
            'protocol': 'vless',
            'mux': {'enabled': mux_enabled},
            'settings': {'vnext': vnext_list},
            'streamSettings': {
                'network': 'ws',
                'security': 'tls',
                'tlsSettings': {
                    'serverName': 'worker.loopback',
                    'alpn': ['http/1.1'],
                },
                'wsSettings': {
                    'path': '/ws',
                    'headers': {'Host': 'worker.loopback'},
                },
            },
        }],
    }
    raw_bytes = (json.dumps(cfg_doc, indent=2) + '\n').encode('utf-8')
    cfg_path.write_bytes(raw_bytes)
    cfg_sha = hashlib.sha256(raw_bytes).hexdigest().upper()

    env = dict(os.environ, SSL_CERT_FILE=str(cert_path))
    proc = subprocess.Popen(
        [str(xray_bin), 'run', '-c', str(cfg_path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    _wait_pid_owns_listen_socket(proc.pid, f'127.0.0.1:{in_port}', proc)
    pinfo = rev2.get_process_identity_info(proc.pid)
    proxy_url = f'http://127.0.0.1:{in_port}'
    ev_spec: dict[str, Any] = {
        'pid': proc.pid,
        'expectedProcessIdentityToken': pinfo.get('processIdentityToken'),
        'loadedConfigPath': str(cfg_path),
        'expectedConfigSha256': cfg_sha,
        'clientProxyUrl': proxy_url,
        'boundGeneration': bound_generation,
    }
    if with_log_files:
        # Wait up to 0.5s for Xray startup log initialization so both files exist on disk
        dl = time.monotonic() + 0.5
        while time.monotonic() < dl and not (acc_log.is_file() and err_log.is_file()):
            time.sleep(0.01)
        ev_spec['xrayAccessLogPath'] = str(acc_log)
        ev_spec['xrayErrorLogPath'] = str(err_log)
        if acc_log.is_file():
            ast = acc_log.stat()
            ev_spec['expectedAccessLogInode'] = [ast.st_dev, ast.st_ino]
        if err_log.is_file():
            est = err_log.stat()
            ev_spec['expectedErrorLogInode'] = [est.st_dev, est.st_ino]
    return {
        'proc': proc,
        'listenPort': in_port,
        'clientProxyUrl': proxy_url,
        'configPath': cfg_path,
        'configSha256': cfg_sha,
        'accessLogPath': acc_log,
        'errorLogPath': err_log,
        'evidenceSpec': ev_spec,
    }


def write_legacy_fixture_config(
    cfg_path: Path,
    *,
    listen_port: int,
    target_ip: str,
    target_port: int,
) -> tuple[bytes, str]:
    doc = {
        'log': {'loglevel': 'none'},
        'inbounds': [{'listen': '127.0.0.1', 'port': listen_port, 'protocol': 'http', 'settings': {}}],
        'outbounds': [{
            'protocol': 'vless',
            'mux': {'enabled': False},
            'settings': {'vnext': [{'address': target_ip, 'port': target_port, 'users': [{'id': SYNTH_VLESS_UUID, 'encryption': 'none'}]}]},
        }],
    }
    raw = (json.dumps(doc, indent=2) + '\n').encode('utf-8')
    cfg_path.write_bytes(raw)
    return raw, hashlib.sha256(raw).hexdigest().upper()


def start_legacy_fixture_proxy_proc(cfg_path: Path, audit_path: Path, ready_path: Path) -> subprocess.Popen:
    proc = subprocess.Popen(
        [
            sys.executable, '-B',
            str(PKG_DIR / 'loopback_single_vnext_proxy.py'),
            '--config', str(cfg_path),
            '--audit-log', str(audit_path),
            '--ready-file', str(ready_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if ready_path.is_file() and ready_path.stat().st_size > 0:
            return proc
        if proc.poll() is not None:
            raise RuntimeError('fixture proxy exited early')
        time.sleep(0.02)
    stop_proc(proc)
    raise RuntimeError('fixture proxy ready timeout')


def make_clean_clock_brackets(
    now_wall: float,
    now_mono: float,
    *,
    proxy_offset_sec: float = 0.004,
    meas_offset_sec: float = 0.003,
    net_transit_sec: float = 0.012,
    remote_exec_sec: float = 0.040,
) -> tuple[dict[str, float], dict[str, float], float, float]:
    total_call = remote_exec_sec + net_transit_sec
    t0 = now_wall - total_call
    m0 = now_mono - total_call
    t3 = now_wall
    m3 = now_mono
    half_net = 0.5 * net_transit_sec

    def _leg(offset_s: float) -> tuple[dict[str, float], float]:
        r0 = t0 + half_net + offset_s
        r1 = r0 + 0.002
        r2 = r1 + (remote_exec_sec - 0.002)
        obs = r0 + 0.005
        return {
            'clientSendWallTs': round(t0, 6),
            'clientSendMonoTs': round(m0, 6),
            'clientRecvWallTs': round(t3, 6),
            'clientRecvMonoTs': round(m3, 6),
            'remoteEnterWallTs': round(r0, 6),
            'remotePyStartWallTs': round(r1, 6),
            'remoteExitWallTs': round(r2, 6),
            'remotePyMonoSec': round(r2 - r1, 6),
        }, round(obs, 6)

    p_brk, p_obs = _leg(proxy_offset_sec)
    m_brk, m_obs = _leg(meas_offset_sec)
    return p_brk, m_brk, p_obs, m_obs


def _most_recent_nsb_slot(ref_wall_ts: float) -> tuple[str, int]:
    best_ts = 0.0
    best_lbl = '2027-01-01 02:30'
    d0 = datetime.fromtimestamp(ref_wall_ts - 86400.0, CST).date()
    d1 = datetime.fromtimestamp(ref_wall_ts, CST).date()
    cd = d0
    while cd <= d1:
        for t_s in ('02:30', '12:30', '19:25', '20:10', '21:30'):
            hh, mm = [int(x) for x in t_s.split(':')]
            ts = datetime(cd.year, cd.month, cd.day, hh, mm, 0, tzinfo=CST).timestamp()
            if ts <= ref_wall_ts and ts >= best_ts:
                best_ts = ts
                best_lbl = f'{cd.isoformat()} {t_s}'
        cd += timedelta(days=1)
    return best_lbl, int(best_ts)


def make_live_like_dynamic_schedule(ref_wall_ts: float, gen_int: int = SYNTH_GEN_INT) -> tuple[dict[str, Any], dict[str, Any]]:
    recent_slot_lbl, recent_slot_unix = _most_recent_nsb_slot(ref_wall_ts)
    hk_rules = [
        {'onCalendar': '*-*-* 21:18:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 19:58:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 19:13:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 02,12:18:00 Asia/Shanghai', 'nextElapseTs': None},
    ]
    p_part = {
        'ok': True,
        'proxyTimers': {
            'cf-haproxy-watchdog.timer': {'id': 'cf-haproxy-watchdog.timer', 'active': True, 'activeState': 'active', 'subState': 'waiting', 'randomizedDelaySec': 5.0},
            'cf-haproxy-watchdog.service': {'id': 'cf-haproxy-watchdog.service', 'active': False, 'activeState': 'inactive', 'subState': 'dead', 'randomizedDelaySec': 0.0},
            'cf-haproxy-update.timer': {'id': 'cf-haproxy-update.timer', 'active': True, 'activeState': 'active', 'subState': 'waiting', 'randomizedDelaySec': 10.0, 'monotonicPeriodSec': 900.0},
        },
        'refreshStatus': {'ok': True, 'inProgress': False, 'anonGen': rev2.anon_generation(gen_int)},
        'proxyLedgerTailByCategory': {},
    }
    m_part = {
        'ok': True,
        'measurementTimers': {
            'cfdata-hk-watch.timer': {
                'id': 'cfdata-hk-watch.timer',
                'active': True,
                'activeState': 'active',
                'subState': 'waiting',
                'nextElapseRealtimeTs': None,
                'randomizedDelaySec': 0.0,
                'calendarRules': hk_rules,
            },
            'cfdata-retest.timer': {
                'id': 'cfdata-retest.timer',
                'active': True,
                'activeState': 'active',
                'subState': 'waiting',
                'randomizedDelaySec': 0.0,
                'calendarRules': [{'onCalendar': '*-*-* *:*:37', 'nextElapseTs': round(ref_wall_ts + 30.0, 3)}],
            },
        },
        'nsbScheduleConfig': {
            'enabled': True,
            'times': ['02:30', '12:30', '19:25', '20:10', '21:30'],
            'timezone': 'Asia/Shanghai',
            'mode': 'nsb',
        },
        'nsbScheduleState': {
            'slotKey': recent_slot_lbl,
            'slotUnix': recent_slot_unix,
            'status': 'published',
            'phase': 'complete',
            'publishedAnonGen': rev2.anon_generation(gen_int),
            'hasPublishedGen': True,
        },
        'proxyQualityMeta': {
            'generatedAt': gen_int,
            'anonGen': rev2.anon_generation(gen_int),
            'scheduleSlot': recent_slot_lbl,
            'nodeCount': 22,
        },
        'retestPending': None,
        'retestActive': {
            'generatedAt': gen_int,
            'anonGen': rev2.anon_generation(gen_int),
            'hasCandidateReview': True,
            'reviewStartedAt': gen_int,
            'reviewFinishedAt': gen_int + 750,
        },
        'measLedgerTailByCategory': {},
    }
    return p_part, m_part


def make_two_origin_bundle(
    ep_cf01: str,
    ep_cf02: str,
    *,
    now_wall: float,
    now_mono: float = 5000.0,
    wd_period_sec: int = 120,
    proxy_offset_sec: float = 0.004,
    meas_offset_sec: float = 0.003,
    net_transit_sec: float = 0.012,
) -> dict[str, Any]:
    bk1, bk2, bk3 = '203.0.113.41:443', '203.0.113.42:443', '203.0.113.91:443'
    all_eps = [
        (ep_cf01, False, True),
        (ep_cf02, False, True),
        (bk1, False, True),
        (bk2, False, True),
        (bk3, True, False),
    ]
    status_doc = {
        'schema': 3,
        'ok': True,
        'sourceOK': True,
        'producer': 'CFData-WEB',
        'sourceGeneratedAt': SYNTH_GEN_INT,
        'healthyCount': len(all_eps),
        'selected': [
            {'endpoint': ep, 'hkWatch': hkw, 'primaryEligible': pel, 'dc': 'HKG', 'wsAttempts': 3, 'wsAverageMilliseconds': 850.0}
            for ep, hkw, pel in all_eps
        ],
    }
    watchdog_doc = {
        'schema': 1,
        'ok': True,
        'sourceGeneratedAt': SYNTH_GEN_INT,
        'upPrimariesAfter': ['cf01', 'cf02'],
        'backupDecision': {'reason': 'primary', 'active': None, 'switched': False},
        'upBackups': 4,
        'nodes': [
            {'name': 'cf01', 'endpoint': ep_cf01, 'statusBefore': 'UP', 'action': 'none'},
            {'name': 'cf02', 'endpoint': ep_cf02, 'statusBefore': 'UP', 'action': 'none'},
        ],
    }
    cfg_text = '\n'.join([
        'backend cloudflare_nodes',
        '    mode tcp',
        '    balance leastconn',
        f'    server cf01 {ep_cf01} check weight 100',
        f'    server cf02 {ep_cf02} check weight 100',
        f'    server cfbk01 {bk1} check backup weight 99',
        f'    server cfbk02 {bk2} check backup weight 95',
        f'    server cfbk03 {bk3} check backup weight 76',
        '    server cf-fallback fallback.invalid:443 check backup weight 10',
        '',
    ])
    stat_csv = '\n'.join([
        '# pxname,svname,scur,smax,stot,bin,bout,status,weight,act,bck,chkfail,lastchg,check_status,addr,',
        f'cloudflare_nodes,cf01,3,5,800,1000,2000,UP,100,1,0,0,3600,L6OK,{ep_cf01},',
        f'cloudflare_nodes,cf02,2,5,790,1000,2000,UP,100,1,0,0,3600,L6OK,{ep_cf02},',
        f'cloudflare_nodes,cfbk01,0,0,0,0,0,UP,99,0,1,0,3600,L6OK,{bk1},',
        f'cloudflare_nodes,cfbk02,0,0,0,0,0,UP,95,0,1,0,3600,L6OK,{bk2},',
        f'cloudflare_nodes,cfbk03,0,0,0,0,0,UP,76,0,1,0,3600,L6OK,{bk3},',
        'cloudflare_nodes,cf-fallback,0,0,0,0,0,UP,10,0,1,0,3600,L6OK,203.0.113.250:443,',
        'cloudflare_nodes,BACKEND,5,10,1590,2000,4000,UP,200,2,4,0,3600,,',
        '',
    ])
    fence = {
        'statusDoc': status_doc,
        'watchdogDoc': watchdog_doc,
        'cfgText': cfg_text,
        'showStatCsv': stat_csv,
    }

    slot_start = float((int(now_wall) // wd_period_sec) * wd_period_sec)
    next_tick = slot_start + float(wd_period_sec)
    p_brk, m_brk, p_obs, m_obs = make_clean_clock_brackets(
        now_wall, now_mono,
        proxy_offset_sec=proxy_offset_sec,
        meas_offset_sec=meas_offset_sec,
        net_transit_sec=net_transit_sec,
    )
    p_sched, m_sched = make_live_like_dynamic_schedule(now_wall, SYNTH_GEN_INT)

    body_dump = {
        'ok': True,
        'hostRole': 'proxy',
        'observedAt': p_obs,
        'watchdogBeaconPresent': True,
        'watchdogBeaconFresh': True,
        'watchdogActive': False,
        'watchdogLastStartedTs': round(slot_start + 1.0, 3),
        'watchdogLastFinishedTs': round(slot_start + 4.2, 3),
        'updaterStateKnown': True,
        'updaterActive': False,
        'updaterLastRunTs': round(now_wall - 300.0, 3),
        'proxyLedgerReadable': True,
        'proxyLedgerHealthy': True,
        'proxyLedgerSeq': 880,
        'proxyLedgerSnapshotConsistent': True,
        'proxyLedgerWatermarkTs': round(slot_start + 4.2, 3),
        'linkRateKnown': True,
        'linkDeltaBytes1s': 1500.0,
        'watchdogTimerStateKnown': True,
        'nextWatchdogTimerTs': next_tick,
        'watchdogTimerPeriodSec': wd_period_sec,
        'watchdogRandomizedDelaySec': 5.0,
        'proxySchedulePart': p_sched,
    }
    meas_dump = {
        'ok': True,
        'hostRole': 'measurement',
        'observedAt': m_obs,
        'measurementBusy': False,
        'measurementBusyReason': '',
        'measLedgerReadable': True,
        'measLedgerHealthy': True,
        'measLedgerSeq': 540,
        'measLedgerSnapshotConsistent': True,
        'measLedgerWatermarkTs': round(now_wall - 12.0, 3),
        'measSchedulePart': m_sched,
    }
    return {
        'nowWall': now_wall,
        'nowMono': now_mono,
        'preRaw': copy.deepcopy(fence),
        'bodyDump': body_dump,
        'postRaw': copy.deepcopy(fence),
        'measDump': meas_dump,
        'proxyBracket': p_brk,
        'measBracket': m_brk,
    }


def evaluate_rev2_via_remote_sandwich_and_local_merge(
    b: dict[str, Any],
    *,
    local_evidence_spec: dict[str, Any] | None = None,
    call_elapsed_sec: float = 0.06,
    pinned_gen: str | None = None,
    pinned_slot: str | None = None,
    pinned_ep: str | None = None,
    session_anchor: dict[str, float] | None = None,
    require_session_anchor: bool = True,
    session_elapsed_sec: float = 0.0,
    remaining_blocks: int = 5,
    proc_root: Path = Path('/proc'),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Mirrors the EXACT production dual-SSH division of responsibility:
    1) Remote proxy evaluates `evaluate_proxy_readonly_sandwich(..., fixed_target_evidence_spec=None)`,
       returning `fixedPathConfirmed=False` over SSH;
    2) Executor host merges `proxy_bundle` + `meas_dump` in `merge_dual_host_and_map_route(...,
       local_fixed_target_evidence_spec=...)` to verify local `Xray 26.3.27` against remote slot table!"""
    p_remote = rev2.evaluate_proxy_readonly_sandwich(
        b['preRaw'],
        b['bodyDump'],
        b['postRaw'],
        current_manifest_exists=False,
        fixed_target_evidence_spec=None,
    )
    assert p_remote.get('fixedPathConfirmed') is False, 'Remote proxy bundle alone must never claim fixedPathConfirmed!'
    if 'proxySchedulePart' in b['bodyDump']:
        p_remote['proxySchedulePart'] = b['bodyDump']['proxySchedulePart']

    merged = rev2.merge_dual_host_and_map_route(
        p_remote,
        b['measDump'],
        arrival_wall_ts=b['nowWall'],
        arrival_mono_ts=b['nowMono'],
        call_elapsed_sec=call_elapsed_sec,
        proxy_clock_bracket=b['proxyBracket'],
        meas_clock_bracket=b['measBracket'],
        session_clock_anchor=session_anchor,
        require_session_clock_anchor=require_session_anchor,
        local_fixed_target_evidence_spec=local_evidence_spec,
        proc_root=proc_root,
        require_real_xray_evidence=True,
    )
    gates = rev2.evaluate_three_gate_admission(
        merged,
        arrival_wall_ts=b['nowWall'],
        v3_coordinator_mod=v3_rec,
        cf_controlled_probe_mod=cf_controlled_probe,
        pinned_generation=pinned_gen,
        pinned_primary_slot=pinned_slot,
        pinned_endpoint=pinned_ep,
        session_elapsed_mono_sec=session_elapsed_sec,
        remaining_blocks_needed=remaining_blocks,
    )
    return merged, gates


evaluate_rev3_via_remote_sandwich_and_local_merge = evaluate_rev2_via_remote_sandwich_and_local_merge


class LoopbackDualSshHarness:
    """Sets up authentic proxy + measurement state directories, a UNIX domain HAProxy admin socket,
    v3 hash-chained download ledgers, and a mock `systemctl` binary inside `/tmp` so
    `rev2.execute_readonly_dual_ssh_sample` runs its 100% unmodified remote Python payloads
    end-to-end inside `unshare -Urn`!"""

    def __init__(self, root_dir: Path, ep_cf01: str, ep_cf02: str) -> None:
        self.root = root_dir / 'dual_ssh_loopback_env'
        self.proxy_state = self.root / 'proxy_state'
        self.meas_rt = self.root / 'meas_runtime'
        self.meas_lease = self.meas_rt / '.cfdata-leases'
        self.meas_retest = self.root / 'meas_retest'
        self.mock_bin = self.root / 'bin'
        for d in (self.proxy_state, self.meas_rt, self.meas_lease, self.meas_retest, self.mock_bin):
            d.mkdir(parents=True, exist_ok=True)

        self.ep_cf01 = ep_cf01
        self.ep_cf02 = ep_cf02
        self.haproxy_cfg_path = self.root / 'haproxy.cfg'
        self.admin_sock_path = self.root / 'admin.sock'
        self._unix_srv: _ThreadedUnixStreamServer | None = None
        self._stat_csv = ''
        self._setup_files()

    def _setup_files(self) -> None:
        now_w = time.time()
        b = make_two_origin_bundle(self.ep_cf01, self.ep_cf02, now_wall=now_w, wd_period_sec=120)
        (self.proxy_state / 'status.json').write_text(json.dumps(b['preRaw']['statusDoc']), encoding='utf-8')
        (self.proxy_state / 'watchdog.json').write_text(json.dumps(b['preRaw']['watchdogDoc']), encoding='utf-8')
        (self.proxy_state / 'refresh-status.json').write_text(
            json.dumps({'ok': True, 'inProgress': False, 'sourceGeneratedAt': SYNTH_GEN_INT, 'checkedAt': int(now_w)}),
            encoding='utf-8',
        )
        # Watchdog beacon, timer, and staged `/proc/net/dev` expected by `cf_controlled_probe.collect_single_host_state('proxy', ...)`
        slot_start = (int(now_w) // 120) * 120
        (self.proxy_state / 'watchdog-active.json').write_text(
            json.dumps({
                'active': False,
                'pid': 0,
                'startedAt': round(slot_start + 1.0, 3),
                'lastFinishedAt': round(slot_start + 3.5, 3),
                'updatedAt': round(now_w - 0.5, 3),
            }),
            encoding='utf-8',
        )
        (self.proxy_state / 'watchdog-timer.json').write_text(
            json.dumps({
                'nextWatchdogTimerTs': round(now_w + 95.0, 3),
                'watchdogTimerPeriodSec': 120,
                'watchdogRandomizedDelaySec': 5.0,
            }),
            encoding='utf-8',
        )
        (self.proxy_state / 'update-active.json').write_text(
            json.dumps({'active': False, 'pid': 0, 'startedAt': round(now_w - 300.0, 3), 'expiresAt': round(now_w - 298.0, 3)}),
            encoding='utf-8',
        )
        (self.proxy_state / 'proc_net_dev').write_text(
            'Inter-|   Receive                                                |  Transmit\n'
            ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
            '    lo:   16384     128    0    0    0     0          0         0    16384     128    0    0    0     0       0          0\n'
            '  eth0: 1048576    1024    0    0    0     0          0         0   524288     512    0    0    0     0       0          0\n',
            encoding='utf-8',
        )
        self.haproxy_cfg_path.write_text(b['preRaw']['cfgText'], encoding='utf-8')
        self._stat_csv = b['preRaw']['showStatCsv']

        # Initialize authentic v3 hash-chained ledgers on both simulated hosts with verified entrypoints
        wd_ep = self.proxy_state / 'cf-haproxy-watchdog'
        wd_ep.write_text('#!/bin/sh\n', encoding='utf-8')
        wd_ep.chmod(0o755)
        for ep_fn in ('cfdata', 'cfdata-hk-watch', 'cfdata-retest', 'cfdata-challenge'):
            ep_p = self.meas_rt / ep_fn
            ep_p.write_text('#!/bin/sh\n', encoding='utf-8')
            ep_p.chmod(0o755)

        prev_forbid = os.environ.pop('CFDATA_FORBID_PROD_PATHS', None)
        try:
            cf_busy.init_or_touch_ledger_source(
                self.proxy_state, host_scope='proxy', sources=None,
                entrypoint_path=wd_ep, now_ts=round(now_w - 20.0, 3),
            )
            cf_busy.append_download_record(
                self.proxy_state, category='watchdog-direct',
                task_start_ts=round(slot_start + 1.0, 3), task_end_ts=round(slot_start + 3.5, 3),
                download_start_ts=round(slot_start + 1.1, 3), first_byte_ts=round(slot_start + 1.3, 3),
                download_end_ts=round(slot_start + 3.4, 3), requested_bytes=1048576, received_bytes=1048576,
                http_status=206, exit_code=0, status='ok', failure_reason='', preempted=False,
                endpoint=self.ep_cf02, generation=SYNTH_GEN_INT, round_index=1, host_scope='proxy',
            )

            cf_busy.init_or_touch_ledger_source(
                self.meas_lease, host_scope='measurement', sources=None,
                now_ts=round(now_w - 20.0, 3), runtime_dir=self.meas_rt,
            )
            cf_busy.append_download_record(
                self.meas_lease, category='hk-watch',
                task_start_ts=round(now_w - 600.0, 3), task_end_ts=round(now_w - 580.0, 3),
                download_start_ts=round(now_w - 599.0, 3), first_byte_ts=round(now_w - 598.5, 3),
                download_end_ts=round(now_w - 580.5, 3), requested_bytes=2097152, received_bytes=2097152,
                http_status=206, exit_code=0, status='ok', failure_reason='', preempted=False,
                endpoint=self.ep_cf01, generation=SYNTH_GEN_INT, round_index=1, host_scope='measurement',
            )
        finally:
            if prev_forbid is not None:
                os.environ['CFDATA_FORBID_PROD_PATHS'] = prev_forbid

        recent_lbl, recent_u = _most_recent_nsb_slot(now_w)
        (self.meas_rt / 'cfdata-schedule.json').write_text(
            json.dumps({'enabled': True, 'times': ['02:30', '12:30', '19:25', '20:10', '21:30'], 'timezone': 'Asia/Shanghai', 'mode': 'nsb'}),
            encoding='utf-8',
        )
        (self.meas_rt / 'cfdata-schedule-state.json').write_text(
            json.dumps({'slotKey': recent_lbl, 'slotUnix': recent_u, 'status': 'published', 'phase': 'complete', 'publishedGeneration': SYNTH_GEN_INT}),
            encoding='utf-8',
        )
        (self.meas_rt / 'cfdata-proxy-quality.json').write_text(
            json.dumps({'generatedAt': SYNTH_GEN_INT, 'scheduleSlot': recent_lbl, 'nodes': [{'endpoint': self.ep_cf01}, {'endpoint': self.ep_cf02}]}),
            encoding='utf-8',
        )
        (self.meas_retest / 'active.json').write_text(
            json.dumps({'generatedAt': SYNTH_GEN_INT, 'candidateReview': {'startedAt': SYNTH_GEN_INT, 'finishedAt': SYNTH_GEN_INT + 600}}),
            encoding='utf-8',
        )

        # Stage vendor `cf_busy.py` & `cf_controlled_probe.py` for remote payload import
        shutil.copy2(REPO_HAPROXY_DIR / 'cf_busy.py', self.mock_bin / 'cf_busy.py')
        shutil.copy2(REPO_HAPROXY_DIR / 'cf_controlled_probe.py', self.mock_bin / 'cf_controlled_probe.py')

        # Mock `systemctl` in `self.mock_bin/systemctl` returning dynamic evening-peak 120s watchdog & clean hk-watch rules!
        # Note: avoids tomorrow's scheduled hk-watch/NSB within 900s by shifting dynamic schedule rules relative to current OS wall time!
        dt_future_hk = datetime.fromtimestamp(now_w + 3600.0, CST)
        hk_hh_mm = f'{dt_future_hk.hour:02d}:{dt_future_hk.minute:02d}:00'
        # Update cfdata-schedule.json times so none fall inside `[now_w - 2700, now_w + 930]` regardless of real wall clock!
        safe_nsb_dt = datetime.fromtimestamp(now_w + 7200.0, CST)
        past_settled_dt = datetime.fromtimestamp(now_w - 3600.0, CST)
        past_lbl = f"{past_settled_dt.date().isoformat()} {past_settled_dt.hour:02d}:{past_settled_dt.minute:02d}"
        (self.meas_rt / 'cfdata-schedule.json').write_text(
            json.dumps({
                'enabled': True,
                'times': [
                    f'{past_settled_dt.hour:02d}:{past_settled_dt.minute:02d}',
                    f'{safe_nsb_dt.hour:02d}:{safe_nsb_dt.minute:02d}',
                ],
                'timezone': 'Asia/Shanghai',
                'mode': 'nsb',
            }),
            encoding='utf-8',
        )
        (self.meas_rt / 'cfdata-schedule-state.json').write_text(
            json.dumps({'slotKey': past_lbl, 'slotUnix': int(now_w - 3600), 'status': 'published', 'phase': 'complete', 'publishedGeneration': SYNTH_GEN_INT}),
            encoding='utf-8',
        )

        systemctl_py = self.mock_bin / 'systemctl'
        systemctl_py.write_text(
            '#!/usr/bin/python3 -B\n'
            'import sys, time\n'
            'from datetime import datetime, timezone, timedelta\n'
            'CST = timezone(timedelta(hours=8))\n'
            'args = sys.argv[1:]\n'
            'now = time.time()\n'
            'nxt_wd = datetime.fromtimestamp(now + 95.0, timezone.utc).strftime("%a %Y-%m-%d %H:%M:%S UTC")\n'
            'nxt_hk = datetime.fromtimestamp(now + 3600.0, timezone.utc).strftime("%a %Y-%m-%d %H:%M:%S UTC")\n'
            'nxt_rt = datetime.fromtimestamp(now + 45.0, timezone.utc).strftime("%a %Y-%m-%d %H:%M:%S UTC")\n'
            'units = [a for a in args if a.endswith((".timer", ".service"))]\n'
            'blocks = []\n'
            'for u in units:\n'
            '    if u == "cf-haproxy-watchdog.timer":\n'
            '        blocks.append(f"Id={u}\\nLoadState=loaded\\nActiveState=active\\nSubState=waiting\\nNextElapseUSecRealtime={nxt_wd}\\nRandomizedDelayUSec=5s\\nTimersCalendar={{ OnCalendar=*-*-* *:*:00 ; next_elapse={nxt_wd} }}\\nTimersMonotonic={{ OnUnitActiveUSec=2min }}")\n'
            '    elif u.endswith(".service"):\n'
            '        blocks.append(f"Id={u}\\nLoadState=loaded\\nActiveState=inactive\\nSubState=dead")\n'
            '    elif u == "cf-haproxy-update.timer":\n'
            '        blocks.append(f"Id={u}\\nLoadState=loaded\\nActiveState=active\\nSubState=waiting\\nNextElapseUSecRealtime={nxt_hk}\\nRandomizedDelayUSec=10s\\nTimersMonotonic={{ OnUnitActiveUSec=15min }}")\n'
            '    elif u == "cfdata-hk-watch.timer":\n'
            f'        blocks.append(f"Id={{u}}\\nLoadState=loaded\\nActiveState=active\\nSubState=waiting\\nNextElapseUSecRealtime={{nxt_hk}}\\nRandomizedDelayUSec=0\\nTimersCalendar={{{{ OnCalendar=*-*-* {hk_hh_mm} Asia/Shanghai ; next_elapse={{nxt_hk}} }}}}")\n'
            '    elif u == "cfdata-retest.timer":\n'
            '        blocks.append(f"Id={u}\\nLoadState=loaded\\nActiveState=active\\nSubState=waiting\\nNextElapseUSecRealtime={nxt_rt}\\nRandomizedDelayUSec=0\\nTimersCalendar={{ OnCalendar=*-*-* *:*:37 ; next_elapse={nxt_rt} }}")\n'
            'print("\\n\\n".join(blocks))\n',
            encoding='utf-8',
        )
        systemctl_py.chmod(0o755)

    def start(self) -> None:
        outer = self

        class SockHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    _ = self.request.recv(256)
                    self.request.sendall(outer._stat_csv.encode('utf-8'))
                except OSError:
                    pass

        if self.admin_sock_path.exists():
            self.admin_sock_path.unlink()
        self._unix_srv = _ThreadedUnixStreamServer(str(self.admin_sock_path), SockHandler)
        threading.Thread(target=self._unix_srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()

    def stop(self) -> None:
        if self._unix_srv is not None:
            self._unix_srv.shutdown()
            self._unix_srv.server_close()
        if self.admin_sock_path.exists():
            self.admin_sock_path.unlink(missing_ok=True)

    def ssh_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env['PATH'] = f"{self.mock_bin}:{env.get('PATH', '')}"
        # Allow temporary loopback state dirs inside `/tmp` without touching production paths
        env.pop('CFDATA_FORBID_PROD_PATHS', None)
        return env

    def proxy_kwargs(self) -> dict[str, Any]:
        return {
            'state_dir': str(self.proxy_state),
            'cfg_path': str(self.haproxy_cfg_path),
            'admin_sock': str(self.admin_sock_path),
            'probe_script': str(self.mock_bin / 'cf_controlled_probe.py'),
        }

    def meas_kwargs(self) -> dict[str, Any]:
        return {
            'lease_dir': str(self.meas_lease),
            'runtime_dir': str(self.meas_rt),
            'retest_dir': str(self.meas_retest),
            'probe_script': str(self.mock_bin / 'cf_controlled_probe.py'),
        }

    def append_live_watchdog_record(self) -> None:
        now_w = round(time.time(), 3)
        cf_busy.append_download_record(
            self.proxy_state, category='watchdog-direct',
            task_start_ts=round(now_w - 0.5, 3), task_end_ts=now_w,
            download_start_ts=round(now_w - 0.4, 3), first_byte_ts=round(now_w - 0.3, 3),
            download_end_ts=round(now_w - 0.1, 3), requested_bytes=1048576, received_bytes=1048576,
            http_status=206, exit_code=0, status='ok', failure_reason='', preempted=False,
            endpoint=self.ep_cf02, generation=SYNTH_GEN_INT, round_index=1, host_scope='proxy',
        )


def _extract_frozen_trial_diagnostics(exp_out: dict[str, Any] | None, runner: Any) -> dict[str, Any]:
    """Freeze per-trial exit status, abort kind, failure reason, post-transfer path confirmation, and
    post-warmup checkpoint counts BEFORE any outer statistical or connection-count assertion executes."""
    if not isinstance(exp_out, dict):
        return {
            'sessionExitReason': 'missing_exp_out',
            'blockExitReason': 'missing_exp_out',
            'trialsExecutedCount': 0,
            'perTrialExitDiagnostics': [],
        }
    blk0 = (exp_out.get('blocks') or [{}])[0]
    rid = getattr(runner, '_active_round_id', None) if runner is not None else None
    reg_trials = {}
    if rid and rid in rev5.DEFAULT_VERIFIER_ROUND_REGISTRY._rounds:
        for rt in rev5.DEFAULT_VERIFIER_ROUND_REGISTRY._rounds[rid].get('recordedTrials', []):
            reg_trials[rt.get('trialKey')] = rt

    per_trial = []
    for tr in (blk0.get('trials') or []):
        pc = tr.get('postTransferPathConfirmation') if isinstance(tr.get('postTransferPathConfirmation'), dict) else {}
        pre_b = tr.get('preDispatchBudget') if isinstance(tr.get('preDispatchBudget'), dict) else {}
        t_key = f"B{tr.get('blockIndex', 1)}_S{tr.get('slotInBlock')}"
        rt_entry = reg_trials.get(t_key) or {}
        cp_list = rt_entry.get('postWarmupCheckpoints') or []
        per_trial.append({
            'slotInBlock': tr.get('slotInBlock'),
            'assignedArm': tr.get('assignedArm'),
            'status': tr.get('status'),
            'abortKind': tr.get('abortKind'),
            'failureReason': tr.get('failureReason'),
            'warmupStatus': tr.get('warmupStatus'),
            'warmupHttpStatus': tr.get('warmupHttpStatus'),
            'formalHttpStatus': tr.get('formalHttpStatus'),
            'formalBytesReceived': tr.get('formalBytesReceived'),
            'trialElapsedMonoSec': tr.get('trialElapsedMonoSec'),
            'preDispatchUsableClearSec': pre_b.get('usableClearAfterExitOverheadSec'),
            'preDispatchLimitingBoundary': pre_b.get('limitingBoundary'),
            'postTransferConfirmed': pc.get('confirmed'),
            'postTransferReason': pc.get('reason'),
            'postWarmupCheckpointsCount': len(cp_list),
            'postWarmupAccessDeltas': [c.get('accessDeltaBytes') for c in cp_list if isinstance(c, dict)],
        })
    return {
        'sessionExitReason': exp_out.get('sessionExitReason'),
        'blockExitReason': blk0.get('blockExitReason'),
        'trialsExecutedCount': len(per_trial),
        'perTrialExitDiagnostics': per_trial,
    }


def verify_p1_python_4hs_6req_bidirectional_clock_step_repro(
    *,
    td: Path,
    orig1: LoopbackRangeTlsOrigin,
    orig2: LoopbackRangeTlsOrigin,
    cli2: dict[str, Any],
    ssh_h: LoopbackDualSshHarness,
    unified_binding: dict[str, Any],
    cert: Path,
) -> dict[str, Any]:
    """Deterministic P1 root-cause proof:
    Simulates a transient WSL2 Hyper-V bidirectional wall-clock step (`+85 ms` at Python Trial 3 `post_run`,
    reverting `-85 ms` back to near `0 ms` net drift before `run_experiment()` returns).
    Tracks real `time.time()` prior to step injection and retries cleanly if an exogenous host OS clock jump
    interrupts Trials 1-2 before `httpRequests == 6` is reached.
    """
    w_meta = v3_rec.verify_and_describe_worker(
        python_worker_script=(PKG_DIR / 'py_single_proc_http_pool_worker.py'),
    )
    prev_e1: int | None = None
    prev_e2: int | None = None
    exog_repro_retries = 0
    s1: dict[str, Any] = {}
    s2: dict[str, Any] = {}
    frozen: dict[str, Any] = {}
    end_net_drift_ms = 0.0
    intra_drifts_ms: list[float] = []

    for rep_try in range(1, 5):
        if prev_e1 is not None:
            _ = orig1.wait_for_handlers_and_snapshot(epoch_id=prev_e1, timeout_sec=2.0)
        if prev_e2 is not None:
            _ = orig2.wait_for_handlers_and_snapshot(epoch_id=prev_e2, timeout_sec=2.0)

        ssh_h._setup_files()
        ep1_id = orig1.begin_attempt(f'p1_repro_py_cf01_try{rep_try}')
        ep2_id = orig2.begin_attempt(f'p1_repro_py_cf02_try{rep_try}')
        prev_e1, prev_e2 = ep1_id, ep2_id

        base_wall = time.time()
        base_mono = time.monotonic()
        step_fired = [False]
        post_step_obs_completed = [0]
        post_obs_clock_reads = [0]
        step_reverted = [False]
        intra_drifts_ms = []

        def _sim_clock() -> float:
            real_w = time.time()
            snap_now = orig2.snapshot(ep2_id)
            if snap_now['httpRequests'] >= 6 and not step_fired[0]:
                step_fired[0] = True
                return real_w + 0.085
            if step_fired[0] and not step_reverted[0]:
                if post_step_obs_completed[0] >= 1:
                    post_obs_clock_reads[0] += 1
                    if post_obs_clock_reads[0] >= 3:
                        step_reverted[0] = True
                        return real_w
                return real_w + 0.085
            return real_w

        run_anchor = {'anchorWallTs': base_wall, 'anchorMonoTs': base_mono}

        def _obs_repro() -> dict[str, Any]:
            cw = _sim_clock()
            was_fired_at_obs_start = step_fired[0]
            cm = time.monotonic()
            d_ms = round(((cw - run_anchor['anchorWallTs']) - (cm - run_anchor['anchorMonoTs'])) * 1000.0, 3)
            intra_drifts_ms.append(d_ms)
            res = rev5.execute_readonly_dual_ssh_sample(
                proxy_ssh_argv=['sh', '-c'],
                meas_ssh_argv=['sh', '-c'],
                ssh_env=ssh_h.ssh_env(),
                session_clock_anchor=run_anchor,
                local_fixed_target_evidence_spec=cli2['evidenceSpec'],
                proxy_script_kwargs=ssh_h.proxy_kwargs(),
                meas_script_kwargs=ssh_h.meas_kwargs(),
                clock_fn=_sim_clock,
                mono_fn=time.monotonic,
            )
            if was_fired_at_obs_start:
                post_step_obs_completed[0] += 1
            return res

        runner = rev5.make_v4_rev5_experiment_runner(
            v3_rec,
            unified_worker_binding=unified_binding,
            exp_ledger_dir=td / f'p1_repro_4hs_6req_ledger_{rep_try}',
            observer_fn=_obs_repro,
            fetch_new_ledger_records_fn=lambda _p, _m: [],
            worker_cmd_prefix=w_meta['execCmdPrefix'],
            worker_metadata=w_meta,
            target_url='https://localhost:8443/synthetic-50m-eq.bin',
            ca_cert_file=str(cert),
            tls_server_name='localhost',
            warmup_bytes=1024,
            formal_bytes=32768,
            gap_ms=35,
            block_schedule=(('A', 'B', 'B', 'A'),),
            clock_fn=_sim_clock,
            mono_fn=time.monotonic,
        )
        exp_out = runner.run_experiment()
        end_w = _sim_clock()
        end_m = time.monotonic()
        end_net_drift_ms = round(((end_w - run_anchor['anchorWallTs']) - (end_m - run_anchor['anchorMonoTs'])) * 1000.0, 3)

        s1 = orig1.wait_for_handlers_and_snapshot(epoch_id=ep1_id, timeout_sec=1.5)
        s2 = orig2.wait_for_handlers_and_snapshot(epoch_id=ep2_id, timeout_sec=1.5)
        frozen = _extract_frozen_trial_diagnostics(exp_out, runner)

        # If an exogenous WSL2 host OS clock step interrupted before Trial 3 finished (`not step_fired[0]`), retry!
        if not step_fired[0] and (
            'clock_200ms_or_50ms_drift_violation' in json.dumps(exp_out)
            or 'invalid_post_transfer_time_window_inversion' in json.dumps(exp_out)
        ) and rep_try < 4:
            exog_repro_retries += 1
            continue
        # If an exogenous WSL2 host OS clock step persisted after `step_reverted[0]` so `abs(end_net_drift_ms) >= 50.0`, retry!
        if abs(end_net_drift_ms) >= 50.0 and rep_try < 4:
            exog_repro_retries += 1
            continue
        break

    assert s1['httpRequests'] == 0
    assert s2['tlsHandshakes'] == 4 and s2['httpRequests'] == 6, (s2, frozen)
    assert s2['requestsPerConnection'] == [1, 1, 2, 2] and s2['activeConnectionsCount'] == 0, s2
    assert abs(end_net_drift_ms) < 50.0, f'Expected reverted net drift within 50ms, got {end_net_drift_ms}'
    assert max(abs(x) for x in intra_drifts_ms) >= 75.0, intra_drifts_ms
    assert frozen['trialsExecutedCount'] == 3, frozen
    assert frozen['perTrialExitDiagnostics'][2]['status'] == 'aborted_untrusted_state', frozen
    assert 'clock_200ms_or_50ms_drift_violation' in str(frozen['perTrialExitDiagnostics'][2]['failureReason']), frozen

    return {
        'reproducedExact4Handshakes6Requests': True,
        'exogenousHostClockRetriesDuringRepro': exog_repro_retries,
        'cf02TlsHandshakes': s2['tlsHandshakes'],
        'cf02HttpRequests': s2['httpRequests'],
        'cf02CompletedConnectionRequests': s2['requestsPerConnection'],
        'cf02ActiveConnections': s2['activeConnectionsCount'],
        'endNetDriftMs': end_net_drift_ms,
        'rev4EndNetDriftRetryConditionWouldMiss': (abs(end_net_drift_ms) <= 50.0),
        'maxAbsIntraAttemptDriftMs': round(max(abs(x) for x in intra_drifts_ms), 3),
        'frozenDiagnosticsBeforeAssertion': frozen,
    }


def verify_p1_python_4hs_6req_backward_readback_step_repro(
    *,
    td: Path,
    orig1: LoopbackRangeTlsOrigin,
    orig2: LoopbackRangeTlsOrigin,
    cli2: dict[str, Any],
    ssh_h: LoopbackDualSshHarness,
    unified_binding: dict[str, Any],
    cert: Path,
) -> dict[str, Any]:
    """Deterministic P1 root-cause proof #2 (empirically captured live at `-5302.506 ms`):
    Simulates a `-5.302 s` backward WSL2 Hyper-V `CLOCK_REALTIME` step occurring during Python Trial 3 (`B`)
    `fetch_new_ledger_records_fn` (`_ssh_readback`), AFTER `post_run` `_ssh_obs` succeeded and RIGHT BEFORE
    `complete_trial()` checks `end_os_wall < start_os_wall - 0.5`.
    Proves:
      1) Python Trials 1 (`A`), 2 (`B`), and 3 (`B`) complete all 6 HTTP 206 transfers over 4 TLS handshakes `[1, 1, 2, 2]`,
      2) `complete_trial` marks Trial 3 `aborted_untrusted_state` with `invalid_post_transfer_time_window_inversion`,
         halting the block before Trial 4 (`A`),
      3) `rev4` line 1377's `'clock_200ms_or_50ms_drift_violation' in json.dumps(exp_out)` string check MISSED this
         `-5.302 s` backward clock step (`rev4StringMatchRetryConditionWouldMiss == True`), falling straight into
         line 1411 (`assert snap2['httpRequests'] == 8`) with `4` handshakes and `6` requests!
    """
    w_meta = v3_rec.verify_and_describe_worker(
        python_worker_script=(PKG_DIR / 'py_single_proc_http_pool_worker.py'),
    )
    prev_e1: int | None = None
    prev_e2: int | None = None
    exog_repro_retries = 0
    s1: dict[str, Any] = {}
    s2: dict[str, Any] = {}
    frozen: dict[str, Any] = {}
    end_net_drift_ms = 0.0
    exp_blob = ''

    for rep_try in range(1, 5):
        if prev_e1 is not None:
            _ = orig1.wait_for_handlers_and_snapshot(epoch_id=prev_e1, timeout_sec=2.0)
        if prev_e2 is not None:
            _ = orig2.wait_for_handlers_and_snapshot(epoch_id=prev_e2, timeout_sec=2.0)

        ssh_h._setup_files()
        ep1_id = orig1.begin_attempt(f'p1_bw_repro_py_cf01_try{rep_try}')
        ep2_id = orig2.begin_attempt(f'p1_bw_repro_py_cf02_try{rep_try}')
        prev_e1, prev_e2 = ep1_id, ep2_id

        base_wall = time.time()
        base_mono = time.monotonic()
        bw_step_active = [False]

        def _sim_clock() -> float:
            real_w = time.time()
            return (real_w - 5.302) if bw_step_active[0] else real_w

        run_anchor = {'anchorWallTs': base_wall, 'anchorMonoTs': base_mono}

        def _obs_repro() -> dict[str, Any]:
            return rev5.execute_readonly_dual_ssh_sample(
                proxy_ssh_argv=['sh', '-c'],
                meas_ssh_argv=['sh', '-c'],
                ssh_env=ssh_h.ssh_env(),
                session_clock_anchor=run_anchor,
                local_fixed_target_evidence_spec=cli2['evidenceSpec'],
                proxy_script_kwargs=ssh_h.proxy_kwargs(),
                meas_script_kwargs=ssh_h.meas_kwargs(),
                clock_fn=_sim_clock,
                mono_fn=time.monotonic,
            )

        def _readback_repro(_p_seq: int, _m_seq: int) -> list[dict[str, Any]]:
            if orig2.snapshot(ep2_id)['httpRequests'] >= 6:
                bw_step_active[0] = True
            return []

        runner = rev5.make_v4_rev5_experiment_runner(
            v3_rec,
            unified_worker_binding=unified_binding,
            exp_ledger_dir=td / f'p1_bw_repro_4hs_6req_ledger_{rep_try}',
            observer_fn=_obs_repro,
            fetch_new_ledger_records_fn=_readback_repro,
            worker_cmd_prefix=w_meta['execCmdPrefix'],
            worker_metadata=w_meta,
            target_url='https://localhost:8443/synthetic-50m-eq.bin',
            ca_cert_file=str(cert),
            tls_server_name='localhost',
            warmup_bytes=1024,
            formal_bytes=32768,
            gap_ms=35,
            block_schedule=(('A', 'B', 'B', 'A'),),
            clock_fn=_sim_clock,
            mono_fn=time.monotonic,
        )
        exp_out = runner.run_experiment()
        exp_blob = json.dumps(exp_out)
        end_w = _sim_clock()
        end_m = time.monotonic()
        end_net_drift_ms = round(((end_w - run_anchor['anchorWallTs']) - (end_m - run_anchor['anchorMonoTs'])) * 1000.0, 3)

        s1 = orig1.wait_for_handlers_and_snapshot(epoch_id=ep1_id, timeout_sec=1.5)
        s2 = orig2.wait_for_handlers_and_snapshot(epoch_id=ep2_id, timeout_sec=1.5)
        frozen = _extract_frozen_trial_diagnostics(exp_out, runner)

        if not bw_step_active[0] and (
            'clock_200ms_or_50ms_drift_violation' in exp_blob
            or 'invalid_post_transfer_time_window_inversion' in exp_blob
        ) and rep_try < 4:
            exog_repro_retries += 1
            continue
        break

    assert s1['httpRequests'] == 0
    assert s2['tlsHandshakes'] == 4 and s2['httpRequests'] == 6, (s2, frozen)
    assert s2['requestsPerConnection'] == [1, 1, 2, 2] and s2['activeConnectionsCount'] == 0, s2
    assert frozen['trialsExecutedCount'] == 3, frozen
    tr3 = frozen['perTrialExitDiagnostics'][2]
    assert tr3['warmupHttpStatus'] == 206 and tr3['formalHttpStatus'] == 206 and tr3['formalBytesReceived'] == 32768, tr3
    assert tr3['status'] == 'aborted_untrusted_state', tr3
    assert 'invalid_post_transfer_time_window_inversion' in str(tr3['failureReason']), tr3
    assert 'clock_200ms_or_50ms_drift_violation' not in exp_blob

    return {
        'reproducedExact4Handshakes6Requests': True,
        'exogenousHostClockRetriesDuringRepro': exog_repro_retries,
        'cf02TlsHandshakes': s2['tlsHandshakes'],
        'cf02HttpRequests': s2['httpRequests'],
        'cf02CompletedConnectionRequests': s2['requestsPerConnection'],
        'cf02ActiveConnections': s2['activeConnectionsCount'],
        'endNetDriftMs': end_net_drift_ms,
        'rev4StringMatchRetryConditionWouldMiss': ('clock_200ms_or_50ms_drift_violation' not in exp_blob),
        'frozenDiagnosticsBeforeAssertion': frozen,
    }


def _run_p1_separate_worker_e2e_suite_once() -> dict[str, Any]:
    """P1 Separate Verification: Unified dual-SSH + local real `Xray 26.3.27` Go & Python E2E with
    UNCHANGED timeouts (`0.75s / 75s / 90s / 900s / 18s / 16s / 200ms / 50ms`), UNCHANGED statistical
    assertions (`[0, 8]`, `6` handshakes, `[1, 1, 1, 1, 2, 2]`, `verifiedBlocks == 1`, `6` dials), and
    mandatory PRE-ASSERTION freezing of per-trial exit reasons, intra-attempt clock telemetry, and
    same-round locked connection snapshots (retaining all failures and retries)."""
    import re as _re

    with tempfile.TemporaryDirectory(prefix='.cf-v4rev5-p1-e2e-') as td_s:
        td = Path(td_s)
        xray_bin = stage_executable_xray_binary(td)
        cert, key = generate_loopback_cert(td)
        gen = rev5.anon_generation(SYNTH_GEN_INT)

        orig1 = LoopbackRangeTlsOrigin('127.0.0.11', cert, key)
        orig2 = LoopbackRangeTlsOrigin('127.0.0.22', cert, key)
        p1, p2 = orig1.start(), orig2.start()

        vp1, srv1 = start_real_xray_vless_edge_server(
            xray_bin=xray_bin, work_dir=td / 'e1', bind_ip='127.0.0.11',
            origin_ip='127.0.0.11', origin_port=p1, cert_path=cert, key_path=key,
        )
        vp2, srv2 = start_real_xray_vless_edge_server(
            xray_bin=xray_bin, work_dir=td / 'e2', bind_ip='127.0.0.22',
            origin_ip='127.0.0.22', origin_port=p2, cert_path=cert, key_path=key,
        )
        ep1, ep2 = f'127.0.0.11:{vp1}', f'127.0.0.22:{vp2}'
        ep2_anon = rev5.anon_endpoint(ep2)

        cli2 = start_real_xray_pinned_http_client(
            xray_bin=xray_bin, work_dir=td / 'c2', target_ip='127.0.0.22',
            target_port=vp2, cert_path=cert, bound_generation=gen,
        )
        cli_no_log = start_real_xray_pinned_http_client(
            xray_bin=xray_bin, work_dir=td / 'c_nolog', target_ip='127.0.0.22',
            target_port=vp2, cert_path=cert, bound_generation=gen,
            loglevel='none', with_log_files=False,
        )
        ssh_h = LoopbackDualSshHarness(td, ep1, ep2)
        ssh_h.start()
        try:
            anchor = {'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()}

            obs_unpinned = rev5.execute_readonly_dual_ssh_sample(
                proxy_ssh_argv=['sh', '-c'],
                meas_ssh_argv=['sh', '-c'],
                ssh_env=ssh_h.ssh_env(),
                session_clock_anchor=anchor,
                local_fixed_target_evidence_spec=None,
                proxy_script_kwargs=ssh_h.proxy_kwargs(),
                meas_script_kwargs=ssh_h.meas_kwargs(),
            )
            assert obs_unpinned['ok'] is True
            assert obs_unpinned['proxyLedgerSnapshotConsistent'] is True and obs_unpinned['measLedgerSnapshotConsistent'] is True
            assert obs_unpinned['fixedPathConfirmed'] is False
            assert obs_unpinned['activePrimarySlot'] is None

            obs_nolog = rev5.execute_readonly_dual_ssh_sample(
                proxy_ssh_argv=['sh', '-c'],
                meas_ssh_argv=['sh', '-c'],
                ssh_env=ssh_h.ssh_env(),
                session_clock_anchor=anchor,
                local_fixed_target_evidence_spec=cli_no_log['evidenceSpec'],
                proxy_script_kwargs=ssh_h.proxy_kwargs(),
                meas_script_kwargs=ssh_h.meas_kwargs(),
            )
            assert obs_nolog['fixedPathConfirmed'] is False
            assert 'loglevel_must_be_info_or_debug' in obs_nolog['fixedPathReason']

            obs_pinned = rev5.execute_readonly_dual_ssh_sample(
                proxy_ssh_argv=['sh', '-c'],
                meas_ssh_argv=['sh', '-c'],
                ssh_env=ssh_h.ssh_env(),
                session_clock_anchor=anchor,
                local_fixed_target_evidence_spec=cli2['evidenceSpec'],
                proxy_script_kwargs=ssh_h.proxy_kwargs(),
                meas_script_kwargs=ssh_h.meas_kwargs(),
            )
            assert obs_pinned['ok'] is True
            assert obs_pinned['fixedPathConfirmed'] is True
            assert obs_pinned['activePrimarySlot'] == 'cf02'
            assert obs_pinned['activePrimaryEndpoint'] == ep2_anon
            assert obs_pinned['fixedTargetEvidenceChain']['realXrayVerified'] is True
            assert obs_pinned['fixedTargetEvidenceChain']['postTransferConfirmed'] is False

            unified_binding = rev5.build_unified_worker_binding(
                obs_pinned['fixedTargetEvidenceChain'],
                target_url='https://localhost:8443/synthetic-50m-eq.bin',
            )

            p1_repro_evidence = verify_p1_python_4hs_6req_bidirectional_clock_step_repro(
                td=td,
                orig1=orig1,
                orig2=orig2,
                cli2=cli2,
                ssh_h=ssh_h,
                unified_binding=unified_binding,
                cert=cert,
            )
            p1_backward_readback_repro = verify_p1_python_4hs_6req_backward_readback_step_repro(
                td=td,
                orig1=orig1,
                orig2=orig2,
                cli2=cli2,
                ssh_h=ssh_h,
                unified_binding=unified_binding,
                cert=cert,
            )
            ssh_h._setup_files()

            e2e_workers: dict[str, Any] = {}
            worker_attempt_disclosures: list[dict[str, Any]] = []
            prev_ep1: int | None = None
            prev_ep2: int | None = None
            jump_num_re = _re.compile(r'clock_jump[^:]*:(-?\d+(?:\.\d+)?)ms')

            for w_lbl in ('go', 'python'):
                w_meta = v3_rec.verify_and_describe_worker(
                    worker_bin=(Path(os.environ['CF_INTERNAL_COMPILED_GO_WORKER'])) if w_lbl == 'go' else None,
                    python_worker_script=(PKG_DIR / 'py_single_proc_http_pool_worker.py') if w_lbl == 'python' else None,
                )
                exp_out = None
                runner = None
                snap1 = None
                snap2 = None

                for attempt in range(1, 5):
                    if prev_ep1 is not None:
                        _ = orig1.wait_for_handlers_and_snapshot(epoch_id=prev_ep1, timeout_sec=3.0)
                    if prev_ep2 is not None:
                        _ = orig2.wait_for_handlers_and_snapshot(epoch_id=prev_ep2, timeout_sec=3.0)

                    ep1_id = orig1.begin_attempt(f'{w_lbl}_try{attempt}_cf01')
                    ep2_id = orig2.begin_attempt(f'{w_lbl}_try{attempt}_cf02')
                    prev_ep1, prev_ep2 = ep1_id, ep2_id

                    ssh_h._setup_files()
                    run_anchor = {'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()}
                    sample_drifts_ms: list[float] = [0.0]
                    call_jumps_ms: list[float] = [0.0]

                    def _record_clk_obs(doc_s: dict[str, Any], _anc=run_anchor) -> None:
                        d_now = round(((time.time() - _anc['anchorWallTs']) - (time.monotonic() - _anc['anchorMonoTs'])) * 1000.0, 3)
                        sample_drifts_ms.append(d_now)
                        cb = doc_s.get('clockBoundsCheck') if isinstance(doc_s, dict) else None
                        if isinstance(cb, dict):
                            if isinstance(cb.get('sessionLocalDriftMs'), (int, float)):
                                sample_drifts_ms.append(float(cb['sessionLocalDriftMs']))
                            for rsn_s in (cb.get('reasons') or []):
                                m_j = jump_num_re.search(str(rsn_s))
                                if m_j:
                                    call_jumps_ms.append(abs(float(m_j.group(1))))

                    def _ssh_obs(_anc=run_anchor) -> dict[str, Any]:
                        st_o = rev5.execute_readonly_dual_ssh_sample(
                            proxy_ssh_argv=['sh', '-c'],
                            meas_ssh_argv=['sh', '-c'],
                            ssh_env=ssh_h.ssh_env(),
                            session_clock_anchor=_anc,
                            local_fixed_target_evidence_spec=cli2['evidenceSpec'],
                            proxy_script_kwargs=ssh_h.proxy_kwargs(),
                            meas_script_kwargs=ssh_h.meas_kwargs(),
                        )
                        _record_clk_obs(st_o, _anc)
                        return st_o

                    def _ssh_readback(p_seq: int, m_seq: int, _anc=run_anchor) -> list[dict[str, Any]]:
                        rb = rev5.execute_readonly_dual_ssh_sample(
                            proxy_ssh_argv=['sh', '-c'],
                            meas_ssh_argv=['sh', '-c'],
                            ssh_env=ssh_h.ssh_env(),
                            since_proxy_seq=p_seq,
                            since_meas_seq=m_seq,
                            session_clock_anchor=_anc,
                            local_fixed_target_evidence_spec=cli2['evidenceSpec'],
                            proxy_script_kwargs=ssh_h.proxy_kwargs(),
                            meas_script_kwargs=ssh_h.meas_kwargs(),
                        )
                        _record_clk_obs(rb, _anc)
                        return list(rb.get('newProxyRecords') or []) + list(rb.get('newMeasRecords') or [])

                    runner = rev5.make_v4_rev5_experiment_runner(
                        v3_rec,
                        unified_worker_binding=unified_binding,
                        exp_ledger_dir=td / f'e2e_ledger_{w_lbl}_{attempt}',
                        observer_fn=_ssh_obs,
                        fetch_new_ledger_records_fn=_ssh_readback,
                        worker_cmd_prefix=w_meta['execCmdPrefix'],
                        worker_metadata=w_meta,
                        target_url='https://localhost:8443/synthetic-50m-eq.bin',
                        ca_cert_file=str(cert),
                        tls_server_name='localhost',
                        warmup_bytes=1024,
                        formal_bytes=32768,
                        gap_ms=35,
                        block_schedule=(('A', 'B', 'B', 'A'),),
                    )
                    exp_out = runner.run_experiment()
                    end_net_drift_ms = round(
                        ((time.time() - run_anchor['anchorWallTs']) - (time.monotonic() - run_anchor['anchorMonoTs'])) * 1000.0,
                        3,
                    )
                    sample_drifts_ms.append(end_net_drift_ms)
                    max_abs_intra_drift_ms = round(max(abs(x) for x in sample_drifts_ms), 3)
                    max_single_call_jump_ms = round(max(call_jumps_ms), 3)

                    frozen_trials = _extract_frozen_trial_diagnostics(exp_out, runner)
                    exp_blob = json.dumps(exp_out)
                    exog_clock_hit = (
                        (
                            'clock_200ms_or_50ms_drift_violation' in exp_blob
                            or 'invalid_post_transfer_time_window_inversion' in exp_blob
                        )
                        and (abs(end_net_drift_ms) > 50.0 or max_abs_intra_drift_ms > 50.0 or max_single_call_jump_ms > 50.0)
                    )

                    all_4_trials_ok = (
                        frozen_trials['trialsExecutedCount'] == 4
                        and all(t['status'] == 'ok' for t in frozen_trials['perTrialExitDiagnostics'])
                    )
                    snap1 = orig1.wait_for_handlers_and_snapshot(
                        epoch_id=ep1_id,
                        expected_handshakes=0,
                        timeout_sec=3.0 if all_4_trials_ok else 1.0,
                    )
                    snap2 = orig2.wait_for_handlers_and_snapshot(
                        epoch_id=ep2_id,
                        expected_handshakes=6 if all_4_trials_ok else None,
                        timeout_sec=3.0 if all_4_trials_ok else 1.0,
                    )

                    attempt_record = {
                        'worker': w_lbl,
                        'attemptNumber': attempt,
                        'epochIds': [ep1_id, ep2_id],
                        'outcome': 'retried_due_to_exogenous_host_os_wall_clock_step' if (exog_clock_hit and attempt < 4) else 'final_attempt_evaluated',
                        'attemptClockTelemetry': {
                            'endNetDriftMs': end_net_drift_ms,
                            'minSampleDriftMs': round(min(sample_drifts_ms), 3),
                            'maxSampleDriftMs': round(max(sample_drifts_ms), 3),
                            'maxAbsIntraAttemptDriftMs': max_abs_intra_drift_ms,
                            'maxSingleCallClockJumpMs': max_single_call_jump_ms,
                            'exogenousClockViolationObserved': exog_clock_hit,
                        },
                        'frozenTrialExitDiagnostics': frozen_trials,
                        'cf01ConnectionSnapshot': snap1,
                        'cf02ConnectionSnapshot': snap2,
                    }
                    worker_attempt_disclosures.append(attempt_record)

                    if exog_clock_hit and attempt < 4:
                        continue

                    attempt_record['outcome'] = 'completed'
                    break

                try:
                    assert snap1 is not None and snap2 is not None
                    assert snap1['allHandlersCompleted'] is True and snap2['allHandlersCompleted'] is True, (snap1, snap2)
                    assert snap1['httpRequests'] == 0 and snap2['httpRequests'] == 8, (snap1, snap2)
                    assert snap2['tlsHandshakes'] == 6 and snap2['requestsPerConnectionSorted'] == [1, 1, 1, 1, 2, 2], snap2
                    assert exp_out['statisticalAnalysis']['estimand1_PerProtocolVerifiedReuseBlocks']['completeVerifiedBlockCount'] == 1
                    assert runner.last_run_path_confirmation['allTrialsPostTransferConfirmed'] is True
                    assert runner.last_run_path_confirmation['newCorrelatedOutboundDialsCount'] == 6
                    assert runner.last_run_path_confirmation['realXrayVerified'] is True
                except AssertionError as exc:
                    worker_attempt_disclosures[-1]['outcome'] = f'assertion_failed:{str(exc)[:240]}'
                    fail_dump = Path(tempfile.gettempdir()) / 'cf_rehearsal_p1_last_assertion_failure_frozen_dump.json'
                    fail_dump.write_text(json.dumps(worker_attempt_disclosures, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
                    raise

                e2e_workers[w_lbl] = {
                    'requestsCf01Cf02': [snap1['httpRequests'], snap2['httpRequests']],
                    'cf02TlsHandshakes': snap2['tlsHandshakes'],
                    'reqsPerTlsConnSorted': snap2['requestsPerConnectionSorted'],
                    'cf02HandlerDrainMs': snap2['waitElapsedMs'],
                    'verifiedBlocks': 1,
                    'newCorrelatedOutboundDials': 6,
                    'postTransferAllConfirmed': True,
                    'realXrayVerified': True,
                }

            return {
                'passed': True,
                'reportScope': 'P1_separate_from_zero_download_collector_acceptance',
                'formalTimeoutsModified': False,
                'statisticalAssertionsModified': False,
                'p1BidirectionalClockStep4Hs6ReqRepro': p1_repro_evidence,
                'p1BackwardReadbackStep4Hs6ReqRepro': p1_backward_readback_repro,
                'dualWorkerUnifiedEntryPointE2E': e2e_workers,
                'workerAttemptDisclosures': worker_attempt_disclosures,
                'retriesTriggeredCount': sum(1 for x in worker_attempt_disclosures if x['outcome'] != 'completed'),
            }
        finally:
            ssh_h.stop()
            stop_proc(cli_no_log['proc'])
            stop_proc(cli2['proc'])
            stop_proc(srv1)
            stop_proc(srv2)
            orig1.stop()
            orig2.stop()


