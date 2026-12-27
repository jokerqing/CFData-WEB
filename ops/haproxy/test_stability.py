"""Deterministic checks of the production history, ranking, and watchdog code."""
from datetime import datetime
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cf_stability as history
from test_pipeline import allow_fixtures, manifest, update, watch


def at(hour, minute=0):
    return int(datetime(2026, 1, 12, hour, minute, tzinfo=history.LOCAL).timestamp())


class Stability(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ep = "192.0.2.1:443"

    def record(self, ts, mbps, failures=0, tripped=False, name="cf01", status="UP"):
        probe = dict(pureSpeedBps=(mbps or 0) * 125000, httpCode=200)
        entries = [dict(name=name, probe=dict(probe, pureSpeedBps=1), retryProbe=probe)] if mbps else []
        history.record(self.root, ts, [dict(name=name, endpoint=self.ep)], {name: status},
                       {name: failures}, entries, [name] if tripped else [])

    def score(self, ts):
        return history.scores(self.root, ts, [self.ep])[self.ep]

    def test_calendar_and_download_budget(self):
        for ts, size in [(at(18, 59), 6000000), (at(19), 4000000),
                         (at(22, 59), 4000000), (at(23), 6000000)]:
            with patch.object(watch.time, "time", return_value=ts), patch.object(
                watch.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")
            ) as run:
                watch.probe_node("192.0.2.1", 443)
                self.assertTrue(run.call_args.args[0][-1].endswith(f"bytes={size}"))

    def test_history_tracks_endpoint_and_counter_resets(self):
        self.record(at(19), 50, 20)
        self.record(at(19, 2), 10, 21, True)
        self.record(at(19, 4), 45, 0, name="cf02")
        self.record(at(19, 6), None, 0, status="DOWN")
        self.record(at(19, 8), None, 0, status="MAINT")
        s = self.score(at(20))
        self.assertEqual((s["samples"], s["probes"], s["slow"], s["unhealthy"], s["trips"]),
                         (4, 3, 1, 2, 1))
        self.assertEqual((self.root / "stability.sqlite3").stat().st_mode & 0o777, 0o600)

    def test_neutral_expiry_and_peak_degradation(self):
        self.assertEqual(self.score(at(8))["factor"], 1)
        for i in range(6):
            self.record(at(10, i * 5), 80)
            self.record(at(19, i * 2), 40)
        s = self.score(at(20))
        self.assertEqual(s["peakDrop"], 0.5)
        self.assertLess(s["factor"], 1)
        self.assertEqual(self.score(at(23))["factor"], 1)
        self.assertEqual(self.score(at(20) + history.WEEK + 1)["samples"], 0)

    def test_freeze_until_next_generation(self):
        self.record(at(19), 10)
        frozen = self.score(at(20))
        self.record(at(19, 58), 8, tripped=True)
        self.assertEqual(self.score(at(20)), frozen)
        self.assertLess(self.score(at(21))["factor"], frozen["factor"])

    def test_historical_penalty_and_untrusted_manifest(self):
        data = manifest()
        data["nodes"][2]["stability"] = {"factor": 999}
        gen = at(21)
        data["generatedAt"] = gen
        for node in data["nodes"]:
            node["checkedAt"] = gen
        for i in range(30):
            self.record(at(19, i * 2), 5, i, True)
        with allow_fixtures(), patch.dict(os.environ, CFDATA_SOURCE_IP=data["sourceIP"]):
            nodes, _ = update.validate_source(data, gen, self.root)
            self.assertEqual(nodes[0]["endpoint"], "192.0.2.2:443")
            self.assertGreaterEqual(nodes[1]["stability"]["factor"], 0.70)
            self.assertEqual(nodes[-1]["stability"]["factor"], 1)
            broken = self.root / "missing"
            with patch('sys.stderr', new_callable=io.StringIO) as log:
                neutral, _ = update.validate_source(data, gen, broken)
                self.assertIn('History unavailable', log.getvalue())
            self.assertEqual(neutral[0]["endpoint"], self.ep)
            self.assertFalse(any("stability" in n for n in neutral))

    def test_penalty_cannot_bypass_raw_floor(self):
        a, b, c = manifest()["nodes"]
        a["minimumMbps"] = 150
        a["stability"] = {"factor": 0.7}
        b["minimumMbps"] = 100
        self.assertEqual(update.select_primary_tier([a, b, c]), ([a, b], [c]))

    def test_failed_health_counter_parsing(self):
        raw = "# pxname,svname,status,chkfail\ncloudflare_nodes,cf01,UP,3\n"
        counters = {}
        with patch.object(watch, "hap_cmd", return_value=raw):
            self.assertEqual(watch.get_haproxy_statuses(counters), {"cf01": "UP"})
        self.assertEqual(counters, {"cf01": 3})


if __name__ == "__main__":
    unittest.main()
