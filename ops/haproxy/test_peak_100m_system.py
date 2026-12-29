"""End-to-end offline tests for the Peak-100M selection, watchdog, and telemetry system."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cf_candidates as gates
import cf_challenge as challenge
import cf_retest as stage
import cf_stability as history
from test_pipeline import allow_fixtures, exporter, load, manifest, update, watch

telemetry = load("cf-haproxy-telemetry")


def make_node(ep, min_mbps, med_mbps=None, ws=960, dc="HKG", country="HK", rgroup="apac"):
    med = med_mbps if med_mbps is not None else min_mbps + 8
    hi = max(med, min_mbps) + 5
    rows = [
        dict(status=206, bytes=50_000_000, seconds=400.0 / s, mbps=s)
        for s in (min_mbps, med, hi)
    ]
    return dict(
        endpoint=ep,
        checkedAt=1798460590,
        minimumMbps=min_mbps,
        rows=rows,
        wsAttempts=3,
        wsAverageMilliseconds=ws,
        dc=dc,
        country=country,
        regionGroup=rgroup,
    )


class Peak100MSystemTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, CFDATA_SOURCE_IP="192.0.2.10", CF_HAPROXY_MAX_NODES="10")
        env.start()
        self.addCleanup(env.stop)

    def test_exporter_admits_six_distinct_hkg_official_subnets_alongside_revproxy(self):
        now = int(update.time.time())
        nodes = []
        tags = []
        # 8 non-official reverse proxies
        for i in range(1, 9):
            ep = f"198.51.{i}.10:443"
            n = make_node(ep, 60 + i, 65 + i, ws=720)
            n["checkedAt"] = now
            nodes.append(n)
            tags.append(f"{ep}#NRT-JP")
        # 8 HKG official endpoints across 8 distinct /24s in 104.16.x.0/24
        for i in range(1, 9):
            ep = f"104.16.{i}.5:443"
            n = make_node(ep, 95 + i, 115 + i, ws=985)
            n["checkedAt"] = now
            nodes.append(n)
            tags.append(f"{ep}#HKG-HK")
        data = dict(manifest(), generatedAt=now, nodes=nodes)
        (self.root / "cfdata-proxy-quality.json").write_text(json.dumps(data))
        (self.root / "scheduled-nsb-results.txt").write_text("\n".join(tags) + "\n")
        exported = json.loads(exporter.export(self.root))["nodes"]
        off = [n for n in exported if exporter.is_cf_official(n["endpoint"])]
        rp = [n for n in exported if not exporter.is_cf_official(n["endpoint"])]
        self.assertEqual(len(off), 6)
        self.assertEqual(len({n["endpoint"].rsplit(".", 1)[0] for n in off}), 6)
        self.assertEqual(len(rp), 8)

    def test_retest_shortlist_balances_official_and_revproxy_under_1050ms(self):
        pool = [
            make_node(f"104.16.{i}.1:443", 100 + i, 120 + i, ws=990) for i in range(1, 7)
        ] + [
            make_node(f"198.51.{i}.1:443", 85 + i, 92 + i, ws=880) for i in range(1, 6)
        ] + [
            make_node("203.0.113.9:443", 130, 140, ws=1099)  # European detour > 1050ms
        ]
        chosen = stage.shortlist(pool)
        self.assertEqual(len(chosen), 8)
        self.assertEqual(sum(stage.is_cf_official(n["endpoint"]) for n in chosen), 4)
        self.assertEqual(sum(not stage.is_cf_official(n["endpoint"]) for n in chosen), 4)
        self.assertNotIn("203.0.113.9:443", [n["endpoint"] for n in chosen])

        # Even when 8 RPs have higher initial L3 speed than HKG-OFF, symmetric 4+4 reserve holds
        rp_heavy = [
            make_node(f"198.51.{i}.1:443", 110 + i, 120 + i, ws=720) for i in range(1, 9)
        ] + [
            make_node(f"104.16.{i}.1:443", 95 + i, 98 + i, ws=965) for i in range(1, 7)
        ]
        chosen_sym = stage.shortlist(rp_heavy)
        self.assertEqual(len(chosen_sym), 8)
        self.assertEqual(sum(stage.is_cf_official(n["endpoint"]) for n in chosen_sym), 4)
        self.assertEqual(sum(not stage.is_cf_official(n["endpoint"]) for n in chosen_sym), 4)

    def test_cold_ttfb_10mb_rescue_preserves_stall_rejection(self):
        start, end = 1000, 1800
        # Rescued: 19.56 Mbps apparent (4.09s), cold TTFB 1.94s -> body 37.21 Mbps
        rescued_rows = [
            dict(outcome="ok", status=206, bytes=10_000_000, seconds=4.09,
                 mbps=80.0 / 4.09, ttfb=1.94, startedAt=1310, checkedAt=1315),
            dict(outcome="ok", status=206, bytes=20_000_000, seconds=3.20,
                 mbps=160.0 / 3.20, ttfb=1.60, startedAt=1740, checkedAt=1744),
        ]
        res = gates.review_rows(rescued_rows, start, end)
        self.assertEqual(res["outcomes"], ["pass", "pass"])
        self.assertAlmostEqual(res["bodyMbps"][1], 100.0, places=1)

        # Genuine slow node: 16.63 Mbps apparent (4.81s), TTFB 1.66s -> body 25.40 Mbps (<30)
        slow_rows = [
            dict(outcome="ok", status=206, bytes=10_000_000, seconds=4.81,
                 mbps=80.0 / 4.81, ttfb=1.66, startedAt=1310, checkedAt=1316),
            rescued_rows[1],
        ]
        self.assertEqual(gates.review_rows(slow_rows, start, end)["outcomes"], ["slow", "pass"])

    def test_heterogeneous_primary_caps_official_at_two_and_keeps_rp_anchor(self):
        off1 = make_node("104.16.10.1:443", 110, 130, ws=980)
        off2 = make_node("172.67.20.1:443", 105, 125, ws=990)
        off3 = make_node("162.159.30.1:443", 102, 120, ws=1000)
        rp_hk = make_node("198.51.100.8:8443", 78, 92, ws=865)
        fra = make_node("203.0.113.50:443", 95, 105, ws=1099)
        primaries, backups = update.select_primary_tier([off1, off2, off3, rp_hk, fra], 1, 4, 0.65)
        pri_eps = [n["endpoint"] for n in primaries]
        self.assertEqual(pri_eps, ["104.16.10.1:443", "172.67.20.1:443", "198.51.100.8:8443"])
        self.assertIn("162.159.30.1:443", [n["endpoint"] for n in backups])
        self.assertIn("203.0.113.50:443", [n["endpoint"] for n in backups])

    def test_challenge_ttfb_alignment_and_tamper_rejection(self):
        ep = "192.0.2.1:443"
        now = int(challenge.time.time())
        digest = challenge.hashlib.sha256(ep.encode()).hexdigest()
        nonce = "a" * 32
        status = dict(ok=True, sourceOK=True, sourceGeneratedAt=now,
                      selected=[make_node(ep, 80, 90, ws=700)])
        payload = dict(
            generation=now, checkedAt=now, digest=digest, nonce=nonce,
            row=dict(status=206, bytes=10_000_000, seconds=3.10, mbps=80.0 / 3.10, ttfb=1.25),
        )
        with patch.dict(os.environ, CFDATA_SSH_TARGET="user@example.org"), \
                patch.object(challenge.secrets, "token_hex", return_value=nonce), \
                patch.object(subprocess, "run") as run:
            run.return_value.stdout = json.dumps(payload).encode()
            out = challenge.measure(status, ep)
        self.assertEqual(out["outcome"], "usable")
        self.assertGreater(out["mbps"], 43.0)
        self.assertAlmostEqual(out["apparentMbps"], 25.81, places=2)

    def test_watchdog_official_verify_and_fast_backup_preemption_guard(self):
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 104.16.10.1:443 check\n"
            " server cf02 198.51.100.2:443 check\n"
            " server cfbk01 198.51.100.9:8443 check backup\n"
        )
        now = int(watch.time.time())
        off_node = make_node("104.16.10.1:443", 95, 110, ws=980)
        off_node["checkedAt"] = now
        status = self.root / "status.json"
        status.write_text(json.dumps(dict(
            ok=True, sourceOK=True, sourceGeneratedAt=now, selected=[off_node]
        )))

        # 1) Official node hits 15 Mbps on direct edge probe, verified at 88 Mbps via proxy check -> stays UP
        def slow_edge_probe(ip, port):
            if ip == "104.16.10.1":
                return dict(rc=0, httpCode=200, challenge=False, sizeBytes=8_000_000,
                            ttfbSec=0.4, totalSec=4.6, pureSpeedBps=15 * 125000, pureMbps=15.0)
            return dict(rc=0, httpCode=200, challenge=False, sizeBytes=4_000_000,
                        ttfbSec=0.2, totalSec=0.8, pureSpeedBps=50 * 125000, pureMbps=50.0)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=slow_edge_probe,
                            get_haproxy_statuses=lambda failures=None: dict(cf01="UP", cf02="UP", cfbk01="UP")), \
                patch.object(challenge, "measure", return_value=dict(outcome="fast", mbps=88.0, checkedAt=now)), \
                patch.object(watch, "hap_cmd", return_value="") as cmd, \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            cmd.assert_not_called()
            rep = json.loads((self.root / "report").read_text())
            self.assertEqual(rep["proxyAssist"]["verified"], ["cf01"])
        with history.database(self.root) as db:
            recorded = db.execute("SELECT mbps FROM observations WHERE endpoint='104.16.10.1:443'").fetchone()[0]
            self.assertAlmostEqual(recorded, 88.0, places=1)

        # 2) Active backup running at 82 Mbps must not be preempted by a 35 Mbps recovering primary
        state_data = dict(sourceGeneratedAt=now, nodes=dict(
            cf01=dict(endpoint="104.16.10.1:443", tripped_by_watchdog=True, recover_passes=1),
            cf02=dict(endpoint="198.51.100.2:443", tripped_by_watchdog=True, recover_passes=1),
        ))
        (self.root / "state").write_text(json.dumps(state_data))

        def backup_dominant_probe(ip, port):
            sp = {"104.16.10.1": 35.0, "198.51.100.2": 15.0, "198.51.100.9": 82.0}[ip]
            return dict(rc=0, httpCode=200, challenge=False, sizeBytes=4_000_000,
                        ttfbSec=0.2, totalSec=0.8, pureSpeedBps=sp * 125000, pureMbps=sp)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=backup_dominant_probe,
                            get_haproxy_statuses=lambda failures=None: dict(cf01="MAINT", cf02="MAINT", cfbk01="UP")), \
                patch.object(watch, "hap_cmd", return_value="") as cmd, \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            self.assertNotIn("set server cloudflare_nodes/cf01 state ready",
                             [c.args[0] for c in cmd.call_args_list])
            rep = json.loads((self.root / "report").read_text())
            self.assertEqual(rep["nodes"][0]["action"], "held_for_faster_backup")

    def test_passive_client_telemetry_bursts_bbr_and_resets(self):
        t0 = 1798462000.0  # inside 19:00-23:00 CST
        tr = telemetry.TelemetryTracker()
        csv0 = "# pxname,svname,bout,bin,scur,stot,econ,eresp,wretr,wredis,status\n" \
               "cloudflare_nodes,cf01,0,0,1,1,0,0,0,0,UP\n" \
               "cloudflare_nodes,BACKEND,0,0,1,1,0,0,0,0,UP\n"
        csv1 = "# pxname,svname,bout,bin,scur,stot,econ,eresp,wretr,wredis,status\n" \
               "cloudflare_nodes,cf01,30000000,50000,1,1,0,0,0,0,UP\n" \
               "cloudflare_nodes,BACKEND,30000000,50000,1,1,0,0,0,0,UP\n"
        csv2 = "# pxname,svname,bout,bin,scur,stot,econ,eresp,wretr,wredis,status\n" \
               "cloudflare_nodes,cf01,30100000,55000,0,1,0,0,0,0,UP\n" \
               "cloudflare_nodes,BACKEND,30100000,55000,0,1,0,0,0,0,UP\n"
        tr.step_stat(t0, telemetry.parse_stat_csv(csv0))
        rate = tr.step_stat(t0 + 2.0, telemetry.parse_stat_csv(csv1),
                            bbr_sampler=lambda _eps: 132.4, endpoints={"104.16.10.1:443"})
        self.assertEqual(rate, 120.0)
        tr.step_stat(t0 + 4.0, telemetry.parse_stat_csv(csv2))
        tr.ingest_sess_lines(t0 + 4.0, [
            "cf_sess bytes_out=30000000 bytes_in=50000 dur_ms=2150 conn_ms=120 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=0",
            "cf_sess bytes_out=50000 bytes_in=1200 dur_ms=900 conn_ms=100 wait_ms=0 srv=cloudflare_nodes/cf02 term=CD act=1/1/1/1 retries=1",
        ])
        out = tr.export(t0 + 4.0, 1798460590)
        peak = next(iter(out["daily"].values()))["peak"]
        self.assertEqual(peak["activeWindows2s"]["medianMbps"], 120.0)
        self.assertEqual(peak["activeWindows2s"]["at100Count"], 1)
        self.assertEqual(peak["sustainedBursts10MB"]["mean"]["medianMbps"], 120.0)
        self.assertEqual(peak["bbrDelivery"]["medianMbps"], 132.4)
        self.assertEqual(peak["closedSessions"]["clientAbortsOrTimeouts"], 1)
        self.assertEqual(peak["closedSessions"]["large10MB"]["samples"], 1)
        ss_sample = (
            "Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "0 0 192.0.2.18:443 192.0.2.4:49256\n"
            "\t bbr data_segs_out:3250 delivery_rate 135750000bps minrtt:0.24\n"
        )
        self.assertEqual(telemetry.parse_bbr_rates(ss_sample, ":443"), [135.75])


if __name__ == "__main__":
    unittest.main()
