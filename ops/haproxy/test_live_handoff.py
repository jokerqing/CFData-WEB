"""Exercise the installed HAProxy binary using only private sockets and loopback."""
import contextlib
import io
import json
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from test_pipeline import load, manifest


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        while self.request.recv(32):
            self.request.sendall(self.server.tag)


@unittest.skipUnless(shutil.which("haproxy"), "HAProxy binary required")
class LiveHandoff(unittest.TestCase):
    def test_existing_sessions_survive_primary_and_backup_changes(self):
        w = load("cf-haproxy-watchdog")
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            w.DIR = root
            w.CONFIG = root / "lab.cfg"
            w.STATUS_FILE = root / "status"
            w.STATE_FILE = root / "state"
            w.REPORT_FILE = root / "report"
            w.LOCK_FILE = root / "lock"
            w.ADMIN_SOCK = str(root / "admin")
            ports = {}
            for name in ("cf01", "cfbk01", "cfbk02"):
                srv = stack.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo))
                srv.daemon_threads = True
                srv.tag = name.encode()
                ports[name] = srv.server_address[1]
                threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
                stack.callback(srv.shutdown)
            w.CONFIG.write_text(f"""global
    stats socket {w.ADMIN_SOCK} level admin mode 600
    nbthread 1
defaults
    mode tcp
    timeout connect 1s
    timeout client 30s
    timeout server 30s
frontend lab
    bind {root}/frontend
    default_backend cloudflare_nodes
backend cloudflare_nodes
    default-server inter 100ms fall 1 rise 1
    server cf01 127.0.0.1:{ports['cf01']} check
    server cfbk01 127.0.0.1:{ports['cfbk01']} check backup
    server cfbk02 127.0.0.1:{ports['cfbk02']} check backup
""")
            proc = subprocess.Popen(["haproxy", "-db", "-f", str(w.CONFIG)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(proc.wait, timeout=5)
            stack.callback(proc.terminate)
            for _ in range(50):
                if Path(w.ADMIN_SOCK).exists() and len(w.get_haproxy_statuses()) == 3:
                    break
                time.sleep(.1)
            else:
                self.fail("isolated HAProxy did not become ready")

            def connect():
                s = stack.enter_context(socket.socket(socket.AF_UNIX))
                s.settimeout(3)
                s.connect(str(root / "frontend"))
                return s

            def check(s, name):
                s.sendall(b"ping")
                self.assertEqual(s.recv(len(name), socket.MSG_WAITALL), name.encode())

            def step(primary, first, second):
                speeds = dict(zip(ports.values(), (primary, first, second)))

                def probe(ip, port):
                    return dict(rc=0, httpCode=200, sizeBytes=4000000, ttfbSec=.2,
                                pureSpeedBps=speeds[port] * 125000, pureMbps=speeds[port])

                w.probe_node = probe
                with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, "sleep"):
                    self.assertEqual(w.main(), 0)
                return json.loads(w.REPORT_FILE.read_text())["backupDecision"]

            old = connect()
            check(old, "cf01")
            # Only the primary and first backup have recent proxy proofs.
            data = manifest()
            proofs = data["nodes"][:2]
            for node, name in zip(proofs, ("cf01", "cfbk01")):
                node["endpoint"] = f"127.0.0.1:{ports[name]}"
            w.STATUS_FILE.write_text(json.dumps(dict(
                ok=True, sourceOK=True, sourceGeneratedAt=data["generatedAt"], selected=proofs)))
            self.assertEqual(step(15, 38, 40)["reason"], "primary")
            report = json.loads(w.REPORT_FILE.read_text())
            self.assertEqual(report["proxyAssist"]["grace"], ["cf01"])
            check(connect(), "cf01")
            # The same proof cannot defer twice. A 5% direct gap is a near tie.
            self.assertEqual(step(15, 38, 40)["active"], "cfbk01")
            report = json.loads(w.REPORT_FILE.read_text())
            self.assertEqual(report["proxyAssist"]["initialPreference"], "cfbk01")
            a = connect()
            check(a, "cfbk01")
            check(old, "cf01")
            self.assertEqual(step(8, 20, 40)["reason"], "minimum_dwell")
            check(connect(), "cfbk01")
            # Advance the private timestamps, never the machine clock.
            state = json.loads(w.STATE_FILE.read_text())
            state["backupGuard"]["since"] -= 365
            state["backupGuard"]["observed"] -= 120
            w.STATE_FILE.write_text(json.dumps(state))
            self.assertEqual(step(8, 20, 40)["reason"], "confirmed_gain")
            b = connect()
            check(b, "cfbk02")
            check(a, "cfbk01")
            self.assertEqual(step(8, 35, 9)["reason"], "emergency")
            check(connect(), "cfbk01")
            check(b, "cfbk02")
            step(40, 35, 20)
            step(40, 35, 20)
            check(connect(), "cf01")
            check(old, "cf01")
            check(a, "cfbk01")
            check(b, "cfbk02")
