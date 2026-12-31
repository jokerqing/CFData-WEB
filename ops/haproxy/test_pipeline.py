"""Offline tests for both hosts. Fixtures use reserved documentation networks."""
import atexit
import contextlib
import importlib.machinery
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
_UNIT_SANDBOX_DIR = Path(tempfile.mkdtemp(prefix="cfdata-unit-sandbox-"))
atexit.register(shutil.rmtree, _UNIT_SANDBOX_DIR, True)


def load(name):
    module = types.ModuleType(name)
    importlib.machinery.SourceFileLoader(name, str(ROOT / name)).exec_module(module)
    if name == "cf-haproxy-watchdog":
        wd_root = _UNIT_SANDBOX_DIR / "watchdog-default"
        wd_root.mkdir(parents=True, exist_ok=True)
        module.DIR = wd_root
        module.CONFIG = wd_root / "haproxy.cfg"
        module.STATUS_FILE = wd_root / "status.json"
        module.STATE_FILE = wd_root / "watchdog-state.json"
        module.REPORT_FILE = wd_root / "watchdog.json"
        module.LOCK_FILE = wd_root / "watchdog.lock"
        module.ADMIN_SOCK = str(wd_root / "admin.sock")
    elif name == "cf-haproxy-update":
        up_root = _UNIT_SANDBOX_DIR / "update-default"
        up_root.mkdir(parents=True, exist_ok=True)
        module.DIR = up_root
        module.CONFIG = up_root / "haproxy.cfg"
        module.LOCK_FILE = up_root / "update.lock"
    return module


update = load("cf-haproxy-update")
exporter = load("cfdata-export-haproxy")
watch = load("cf-haproxy-watchdog")
TEMPLATE = (ROOT / "haproxy.cfg.template").read_text()


def manifest():
    now = int(time.time())
    nodes = []
    for ip, speed in zip(("192.0.2.1", "192.0.2.2", "198.51.100.1"), (120, 110, 60)):
        rows = [dict(seconds=400 / s, mbps=s, status=206, bytes=50_000_000)
                for s in (speed + 5, speed, speed + 10)]
        nodes.append(dict(endpoint=ip + ":443", checkedAt=now, minimumMbps=speed,
                          rows=rows, wsAttempts=3, wsAverageMilliseconds=500))
    return dict(schema=3, producer="CFData-WEB", sourceIP="192.0.2.10",
                generatedAt=now, speedURL=update.URL, thresholdMbps=update.MIN_MBPS,
                wsMaxLatencyMs=1200, bytesPerRound=50_000_000, rounds=3, nodes=nodes)


def allow_fixtures():
    # Only the offline test process may accept TEST-NET as routable.
    return patch.object(ipaddress.IPv4Address, "is_global", True)


class Pipeline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, CFDATA_SOURCE_IP="192.0.2.10", CF_HAPROXY_MAX_NODES="10")
        env.start()
        self.addCleanup(env.stop)

    def test_export_validate_render(self):
        (self.root / "cfdata-proxy-quality.json").write_text(json.dumps(manifest()))
        (self.root / "scheduled-nsb-results.txt").write_text("192.0.2.1:443#HKG-HK\n")
        data = json.loads(exporter.export(self.root))
        with allow_fixtures():
            nodes, apac = update.validate_source(data)
            rendered = update.build(TEMPLATE, nodes, apac)
        self.assertEqual(len(apac), 1)
        self.assertIn("server cf02 198.51.100.1:443 check", rendered)
        self.assertIn("server cfbk01 192.0.2.2:443 check backup", rendered)
        self.assertEqual([len(a) for a in watch.parse_backend_servers(rendered)], [2, 1, 1])

    def test_export_prefers_non_official_and_fills_to_six(self):
        data = manifest()
        for i in range(10):
            data["nodes"].append(dict(data["nodes"][0], endpoint=f"203.0.113.{i}:443"))
        (self.root / "cfdata-proxy-quality.json").write_text(json.dumps(data))
        with patch.object(exporter, "CF_OFFICIAL_V4", [ipaddress.ip_network("203.0.113.0/24")]):
            nodes = json.loads(exporter.export(self.root))["nodes"]
        self.assertEqual(len(nodes), 6)
        self.assertEqual(sum(n["endpoint"].startswith("203.") for n in nodes), 3)

    def test_reject_invalid_evidence(self):
        for field, value in (("status", 200), ("bytes", 49999999), ("seconds", 0),
                             ("mbps", 300), ("mbps", float("nan"))):
            data = manifest()
            data["nodes"][0]["rows"][0][field] = value
            with self.subTest(field=field), allow_fixtures(), self.assertRaises(ValueError):
                update.validate_source(data)
        for field, value in (("minimumMbps", 121), ("wsAttempts", 2),
                             ("wsAverageMilliseconds", 1201), ("checkedAt", 0),
                             ("endpoint", "192.0.2.2:8443")):
            data = manifest()
            data["nodes"][0][field] = value
            with self.subTest(field=field), allow_fixtures(), self.assertRaises(ValueError):
                update.validate_source(data)

    def test_reject_wrong_origin_stale_and_nonpublic(self):
        for field, value in (("sourceIP", ""), ("generatedAt", 0), ("rounds", 1),
                             ("thresholdMbps", 20), ("wsMaxLatencyMs", 0)):
            with self.subTest(field=field), allow_fixtures(), self.assertRaises(ValueError):
                update.validate_source(dict(manifest(), **{field: value}))
        with self.assertRaises(ValueError):
            update.endpoint("127.0.0.1:443")

    def test_candidate_failure_and_reload_rollback(self):
        config = self.root / "haproxy.cfg"
        config.write_text("old")
        ok = subprocess.CompletedProcess([], 0)
        fail = subprocess.CompletedProcess([], 1, stderr="invalid")
        with patch.object(update, "CONFIG", config), patch.object(subprocess, "run") as run:
            self.assertFalse(update.apply("old"))
            run.assert_not_called()
            run.return_value = fail
            with self.assertRaises(RuntimeError):
                update.apply("bad")
            self.assertEqual(config.read_text(), "old")
            run.side_effect = [ok, subprocess.CalledProcessError(1, "reload"), ok]
            with self.assertRaises(subprocess.CalledProcessError):
                update.apply("new")
            self.assertEqual(config.read_text(), "old")

    def test_watchdog_units_and_first_byte(self):
        response = subprocess.CompletedProcess([], 0, "200 1500000 6000000 2 4", "")
        with patch.object(subprocess, "run", return_value=response):
            result = watch.probe_node("192.0.2.1", 8443)
        self.assertEqual((result["pureMbps"], result["apparentMbps"]), (24, 12))
        self.assertTrue(watch.is_pass(result, watch.TRIP_MIN_SPEED))
        self.assertFalse(watch.is_pass(result, watch.RECOVER_MIN_SPEED))

    def simulate(self, statuses, speeds, generation=1):
        config = self.root / "haproxy.cfg"
        config.write_text("backend cloudflare_nodes\n server cf01 192.0.2.1:443 check\n"
                          " server cfbk01 198.51.100.1:443 check backup\n")
        status = self.root / "status.json"
        status.write_text(json.dumps({"sourceGeneratedAt": generation}))
        def probe(ip, port):
            return dict(httpCode=200, sizeBytes=6000000, ttfbSec=1,
                        pureSpeedBps=speeds[ip] * 125000)
        with patch.multiple(watch, DIR=self.root, CONFIG=config, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=probe,
                            get_haproxy_statuses=lambda failures=None: statuses), \
                patch.object(watch, "hap_cmd") as command, patch.object(time, "sleep"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            return [c.args[0] for c in command.call_args_list]

    def test_last_primary_and_recovery_across_manifest_refresh(self):
        commands = self.simulate({"cf01": "UP", "cfbk01": "UP"},
                                 {"192.0.2.1": 10, "198.51.100.1": 40})
        self.assertIn("set server cloudflare_nodes/cf01 state maint", commands)
        self.assertFalse(any(cmd.startswith("shutdown sessions") for cmd in commands))
        args = ({"cf01": "MAINT", "cfbk01": "UP"}, {"192.0.2.1": 35, "198.51.100.1": 40})
        self.assertEqual(self.simulate(*args, generation=2), [])
        self.assertIn("set server cloudflare_nodes/cf01 state ready", self.simulate(*args, generation=2))

    def test_do_not_trip_last_primary_for_unavailable_backup(self):
        for status in ("DOWN", "MAINT", "UNKNOWN"):
            with self.subTest(status=status):
                self.assertEqual(self.simulate({"cf01": "UP", "cfbk01": status},
                                               {"192.0.2.1": 10}), [])


if __name__ == "__main__":
    unittest.main()
