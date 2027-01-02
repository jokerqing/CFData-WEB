#!/usr/bin/env -S python3 -B
"""Loopback-only single-vnext HTTP CONNECT proxy fixture for isolated `unshare -Urn` offline verification.

SAFETY & OPSEC INVARIANTS:
- Strictly refuses to bind or connect to any address outside `127.0.0.0/8` IPv4 loopback.
- Loads an Xray-compatible JSON configuration file from disk (`--config <path>`) so the independent
  `v4_rev1` admission adapter can inspect `/proc/<pid>/cmdline`, recompute the loaded file's SHA-256
  byte-for-byte, verify `inbounds` / `outbounds[0].settings.vnext[0]` / `mux.enabled == false`, verify
  live kernel `LISTEN` and outbound TCP sockets in `/proc/<pid>/fd` + `/proc/net/tcp`, and cross-check
  the JSONL outbound dial audit log (`--audit-log <path>`).
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import sys
import threading
import time
from typing import Any

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
os.environ['CFDATA_FORBID_PROD_PATHS'] = '1'


def anon_endpoint(endpoint: str | None) -> str:
    ep = (endpoint or '').strip()
    if not ep:
        return 'EP-none'
    if ep.startswith('EP-'):
        return ep
    return 'EP-' + hashlib.sha256(f'cfdata-ep-v1:{ep}'.encode('utf-8')).hexdigest()[:12]


def _assert_loopback_ipv4(host: str) -> str:
    ip = ipaddress.ip_address(host.strip())
    if ip.version != 4 or not ip.is_loopback:
        raise ValueError(f'FORBIDDEN non-loopback address in isolated fixture: {host}')
    return str(ip)


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    ap = argparse.ArgumentParser(description='Isolated 127.0.0.0/8 single-vnext HTTP CONNECT proxy fixture')
    ap.add_argument('--config', type=Path, required=True, help='Path to Xray-schema JSON configuration file')
    ap.add_argument('--audit-log', type=Path, required=True, help='Path to outbound dial audit JSONL file')
    ap.add_argument('--ready-file', type=Path, default=None, help='Optional file written once LISTEN is ready')
    ap.add_argument('--simulate-second-conn-drift-to', type=str, default='',
                    help='Negative-test flag ONLY: divert connection >=2 to another 127.0.0.x:port target')
    ns = ap.parse_args()

    cfg_bytes = ns.config.read_bytes()
    cfg = json.loads(cfg_bytes.decode('utf-8'))

    inb = cfg['inbounds'][0]
    listen_ip = _assert_loopback_ipv4(str(inb['listen']))
    listen_port = int(inb['port'])

    vnext = cfg['outbounds'][0]['settings']['vnext'][0]
    target_ip = _assert_loopback_ipv4(str(vnext['address']))
    target_port = int(vnext['port'])

    drift_target: tuple[str, int] | None = None
    if ns.simulate_second_conn_drift_to.strip():
        d_h, d_p = ns.simulate_second_conn_drift_to.strip().rsplit(':', 1)
        drift_target = (_assert_loopback_ipv4(d_h), int(d_p))

    ns.audit_log.parent.mkdir(parents=True, exist_ok=True)
    ns.audit_log.write_text('', encoding='utf-8')

    lock = threading.Lock()
    dial_seq = [0]
    my_pid = os.getpid()

    def _append_audit(rec: dict[str, Any]) -> None:
        line = json.dumps(rec, separators=(',', ':')) + '\n'
        with lock:
            with ns.audit_log.open('a', encoding='utf-8') as f:
                f.write(line)
                f.flush()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            cli = self.request
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            cli_peer = f'{self.client_address[0]}:{self.client_address[1]}'
            hdr = bytearray()
            while b'\r\n\r\n' not in hdr:
                ch = cli.recv(1024)
                if not ch:
                    return
                hdr.extend(ch)
                if len(hdr) > 16384:
                    return
            first = hdr.split(b'\r\n', 1)[0].decode('latin1', 'replace').split()
            if len(first) < 2 or first[0].upper() != 'CONNECT':
                cli.sendall(b'HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n')
                return

            with lock:
                dial_seq[0] += 1
                cur_seq = dial_seq[0]

            dial_ip, dial_port = target_ip, target_port
            if drift_target is not None and cur_seq >= 2:
                dial_ip, dial_port = drift_target

            dial_ep = f'{dial_ip}:{dial_port}'
            t_open = round(time.time(), 6)
            try:
                up = socket.create_connection((dial_ip, dial_port), timeout=4.0)
                up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError as exc:
                _append_audit({
                    'dialSeq': cur_seq,
                    'pid': my_pid,
                    'event': 'dial_failed',
                    'clientPeer': cli_peer,
                    'outboundRemoteEndpoint': dial_ep,
                    'outboundRemoteAnonEndpoint': anon_endpoint(dial_ep),
                    'ts': t_open,
                    'error': type(exc).__name__,
                })
                cli.sendall(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
                return

            out_local = f'{up.getsockname()[0]}:{up.getsockname()[1]}'
            out_remote = f'{up.getpeername()[0]}:{up.getpeername()[1]}'
            _append_audit({
                'dialSeq': cur_seq,
                'pid': my_pid,
                'event': 'dial_established',
                'clientPeer': cli_peer,
                'outboundLocalAddr': out_local,
                'outboundRemoteEndpoint': out_remote,
                'outboundRemoteAnonEndpoint': anon_endpoint(out_remote),
                'openedTs': t_open,
            })

            cli.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            bytes_up = [0]
            bytes_down = [0]

            def _pump(src: socket.socket, dst: socket.socket, counter: list[int]) -> None:
                try:
                    while True:
                        buf = src.recv(32768)
                        if not buf:
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            return
                        counter[0] += len(buf)
                        dst.sendall(buf)
                except OSError:
                    pass

            t1 = threading.Thread(target=_pump, args=(cli, up, bytes_up), daemon=True)
            t2 = threading.Thread(target=_pump, args=(up, cli, bytes_down), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            try:
                up.close()
            except OSError:
                pass
            _append_audit({
                'dialSeq': cur_seq,
                'pid': my_pid,
                'event': 'dial_closed',
                'clientPeer': cli_peer,
                'outboundLocalAddr': out_local,
                'outboundRemoteEndpoint': out_remote,
                'outboundRemoteAnonEndpoint': anon_endpoint(out_remote),
                'openedTs': t_open,
                'closedTs': round(time.time(), 6),
                'bytesUp': bytes_up[0],
                'bytesDown': bytes_down[0],
            })

    srv = _ThreadedTCPServer((listen_ip, listen_port), Handler)
    stop_evt = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()
    if ns.ready_file is not None:
        ns.ready_file.write_text(json.dumps({'pid': my_pid, 'listen': f'{listen_ip}:{listen_port}'}), encoding='utf-8')

    while not stop_evt.is_set():
        stop_evt.wait(0.05)

    srv.shutdown()
    srv.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
