"""TDD regression suite reproducing all P0, P1, and P2 edge cases and counter-examples."""
import contextlib
from datetime import datetime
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
    med = med_mbps if med_mbps is not None else min_mbps + 4
    hi = max(med, min_mbps) + 4
    rows = [
        dict(status=206, bytes=50_000_000, seconds=400.0 / s, mbps=s)
        for s in (min_mbps, med, hi)
    ]
    return dict(
        endpoint=ep,
        checkedAt=1798520131,
        minimumMbps=min_mbps,
        rows=rows,
        wsAttempts=3,
        wsAverageMilliseconds=ws,
        dc=dc,
        country=country,
        regionGroup=rgroup,
    )


class P0WatchdogAndUpdaterSafetyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, CFDATA_SOURCE_IP="192.0.2.10", CF_HAPROXY_MAX_NODES="10")
        env.start()
        self.addCleanup(env.stop)

    def test_p0_two_slow_primaries_16_and_5_with_backups_down_keeps_best_primary_up(self):
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 192.0.2.1:443 check\n"
            " server cf02 192.0.2.2:443 check\n"
            " server cfbk01 198.51.100.1:443 check backup\n"
            " server cfbk02 198.51.100.2:443 check backup\n"
        )
        live = {"cf01": "UP", "cf02": "UP", "cfbk01": "DOWN", "cfbk02": "DOWN"}
        cmds = []

        def fake_hap(cmd):
            cmds.append(cmd)
            parts = cmd.split()
            if len(parts) == 5 and parts[:2] == ["set", "server"] and parts[3] == "state":
                srv = parts[2].split("/")[1]
                if parts[4] == "maint":
                    live[srv] = "MAINT"
                elif parts[4] == "ready" and live[srv] != "DOWN":
                    live[srv] = "UP"
            return ""

        def fake_probe(ip, port):
            sp = {"192.0.2.1": 16.0, "192.0.2.2": 5.0}[ip]
            return dict(rc=0, httpCode=200, expectedBytes=4_000_000, sizeBytes=4_000_000,
                        ttfbSec=0.2, totalSec=1.0, pureSpeedBps=sp * 125000, pureMbps=sp)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=self.root / "status",
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=fake_probe,
                            get_haproxy_statuses=lambda failures=None: dict(live),
                            hap_cmd=fake_hap), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)

        # Must NEVER leave both cf01 and cf02 in MAINT when all IPv4 backups are DOWN!
        self.assertEqual(live["cf01"], "UP")
        self.assertFalse(any("shutdown sessions" in c for c in cmds))

    def test_p0_old_8mbps_primary_not_tripped_when_45mbps_recover_candidate_stays_down_and_manual_maint_untouched(self):
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 192.0.2.1:443 check\n"
            " server cf02 192.0.2.2:443 check\n"
            " server cf03 192.0.2.3:443 check\n"
            " server cfbk01 198.51.100.1:443 check backup\n"
        )
        now = int(watch.time.time())
        # cf01 was tripped by watchdog and has 1 prior recover pass; cf03 is operator MAINT (not watchdog-owned!)
        (self.root / "state").write_text(json.dumps({
            "sourceGeneratedAt": 1,
            "nodes": {
                "cf01": {"endpoint": "192.0.2.1:443", "tripped_by_watchdog": True,
                         "recover_passes": 1, "recover_observed": now - 120},
                "cf02": {"endpoint": "192.0.2.2:443", "tripped_by_watchdog": False, "recover_passes": 0},
                "cf03": {"endpoint": "192.0.2.3:443", "tripped_by_watchdog": False, "recover_passes": 0},
            },
        }))
        live = {"cf01": "MAINT", "cf02": "UP", "cf03": "MAINT", "cfbk01": "DOWN"}
        cmds = []

        def fake_hap(cmd):
            cmds.append(cmd)
            parts = cmd.split()
            if len(parts) == 5 and parts[:2] == ["set", "server"] and parts[3] == "state":
                srv = parts[2].split("/")[1]
                if srv == "cf01" and parts[4] == "ready":
                    # Simulate HAProxy health check failing right as server exits MAINT
                    live["cf01"] = "DOWN"
                elif parts[4] == "maint":
                    live[srv] = "MAINT"
            return ""

        def fake_probe(ip, port):
            sp = {"192.0.2.1": 45.0, "192.0.2.2": 8.0, "192.0.2.3": 90.0}[ip]
            return dict(rc=0, httpCode=200, expectedBytes=4_000_000, sizeBytes=4_000_000,
                        ttfbSec=0.2, totalSec=1.0, pureSpeedBps=sp * 125000, pureMbps=sp)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=self.root / "status",
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=fake_probe,
                            get_haproxy_statuses=lambda failures=None: dict(live),
                            hap_cmd=fake_hap), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)

        # cf01 went DOWN after ready, so cf02 (8 Mbps) MUST stay UP as last working path!
        self.assertEqual(live["cf02"], "UP")
        # Operator-disabled cf03 MUST NEVER be touched!
        self.assertNotIn("set server cloudflare_nodes/cf03 state ready", cmds)

    def test_p0_held_for_faster_backup_65_35_65_against_82_backup_cannot_preempt_on_round_3(self):
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 192.0.2.1:443 check\n"
            " server cfbk01 198.51.100.1:443 check backup\n"
        )
        t0 = 1798542000
        (self.root / "state").write_text(json.dumps({
            "sourceGeneratedAt": 1,
            "nodes": {
                "cf01": {"endpoint": "192.0.2.1:443", "tripped_by_watchdog": True, "recover_passes": 0},
            },
        }))
        live = {"cf01": "MAINT", "cfbk01": "UP"}

        def run_round(ts, pri_mbps, bk_mbps=82.0):
            cmds = []

            def fake_hap(cmd):
                cmds.append(cmd)
                if cmd == "set server cloudflare_nodes/cf01 state ready":
                    live["cf01"] = "UP"
                return ""

            def fake_probe(ip, port):
                sp = pri_mbps if ip == "192.0.2.1" else bk_mbps
                return dict(rc=0, httpCode=200, expectedBytes=4_000_000, sizeBytes=4_000_000,
                            ttfbSec=0.2, totalSec=1.0, pureSpeedBps=sp * 125000, pureMbps=sp)

            with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=self.root / "status",
                                LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                                REPORT_FILE=self.root / "report", probe_node=fake_probe,
                                get_haproxy_statuses=lambda failures=None: dict(live),
                                hap_cmd=fake_hap), \
                    patch.object(watch.time, "time", return_value=ts), \
                    patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.main(), 0)
            return cmds

        self.assertEqual(run_round(t0, 65.0), [])
        self.assertEqual(run_round(t0 + 120, 35.0), [])
        # Round 3 is 65 Mbps after a 35 Mbps dip: MUST NOT preempt on Round 3!
        self.assertEqual(run_round(t0 + 240, 65.0), [])
        self.assertEqual(live["cf01"], "MAINT")
        # Round 4 is consecutive second 65 Mbps: NOW it may recover!
        self.assertIn("set server cloudflare_nodes/cf01 state ready", run_round(t0 + 360, 65.0))

    def test_p0_partial_http200_curl_rc18_or_56_3_2mb_of_4mb_rejected(self):
        for rc in (18, 56, 0):
            # Requested 4,000,000 bytes (peak), only received 3,200,000 bytes
            resp = subprocess.CompletedProcess([], rc, "200 4000000 3200000 0.2 0.8 ", "partial")
            with patch.object(watch.time, "time", return_value=1798542000), \
                    patch.object(watch.subprocess, "run", return_value=resp):
                p = watch.probe_node("192.0.2.1", 443)
            self.assertFalse(watch.is_pass(p, watch.RECOVER_MIN_SPEED))
            self.assertFalse(watch.is_pass(p, watch.TRIP_MIN_SPEED))
            self.assertFalse(watch.is_usable(p))

    def test_p0_challenge_unavailable_no_mass_trip_and_failed_official_verify_blocks_grace_without_overwriting_direct(self):
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 104.16.10.1:443 check\n"
            " server cf02 198.51.100.2:443 check\n"
        )
        now = 1798542000
        off_node = make_node("104.16.10.1:443", 95, 110, ws=980)
        off_node["checkedAt"] = now
        rp_node = make_node("198.51.100.2:443", 85, 90, ws=720)
        rp_node["checkedAt"] = now
        status = self.root / "status.json"
        status.write_text(json.dumps(dict(
            ok=True, sourceOK=True, sourceGeneratedAt=now, selected=[off_node, rp_node]
        )))

        # A) Both primaries hit 403 Challenge while SSH check is unavailable -> zero trips!
        def chal_probe(ip, port):
            return dict(rc=0, httpCode=403, challenge=True, expectedBytes=4_000_000,
                        sizeBytes=5000, ttfbSec=0.2, totalSec=0.3, pureSpeedBps=100, pureMbps=0.0)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=chal_probe,
                            get_haproxy_statuses=lambda failures=None: dict(cf01="UP", cf02="UP")), \
                patch.object(challenge, "measure", return_value=dict(outcome="unavailable")), \
                patch.object(watch, "hap_cmd", return_value="") as cmd, \
                patch.object(watch.time, "time", return_value=now), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            cmd.assert_not_called()

        # B) Official primary hits 15 Mbps direct; live proxy verify explicitly returns 'slow' (14 Mbps) -> NO proxy_grace!
        def slow_direct(ip, port):
            if ip == "104.16.10.1":
                return dict(rc=0, httpCode=200, challenge=False, expectedBytes=8_000_000,
                            sizeBytes=8_000_000, ttfbSec=0.4, totalSec=4.6,
                            pureSpeedBps=15 * 125000, pureMbps=15.0)
            return dict(rc=0, httpCode=200, challenge=False, expectedBytes=4_000_000,
                        sizeBytes=4_000_000, ttfbSec=0.2, totalSec=0.8,
                        pureSpeedBps=60 * 125000, pureMbps=60.0)

        live = {"cf01": "UP", "cf02": "UP"}

        def apply_hap(c):
            if c == "set server cloudflare_nodes/cf01 state maint":
                live["cf01"] = "MAINT"
            return ""

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=slow_direct,
                            get_haproxy_statuses=lambda failures=None: dict(live),
                            hap_cmd=apply_hap), \
                patch.object(challenge, "measure", return_value=dict(outcome="slow", mbps=14.0, fullMbps=11.0, bodyMbps=14.0, ttfbSec=1.5, checkedAt=now)), \
                patch.object(watch.time, "time", return_value=now), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            rep = json.loads((self.root / "report").read_text())
            self.assertEqual(rep["proxyAssist"]["grace"], [])
            self.assertEqual(rep["tripped"], ["cf01"])

        # C) When official_proxy_verify succeeds, direct pureMbps MUST NOT be overwritten!
        live = {"cf01": "UP", "cf02": "UP"}
        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=status,
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=slow_direct,
                            get_haproxy_statuses=lambda failures=None: dict(live),
                            hap_cmd=lambda _c: ""), \
                patch.object(challenge, "measure", return_value=dict(outcome="fast", mbps=85.0, fullMbps=42.0, bodyMbps=85.0, ttfbSec=1.1, checkedAt=now)), \
                patch.object(watch.time, "time", return_value=now + 120), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
            rep = json.loads((self.root / "report").read_text())
            rp = rep["nodes"][0]["retryProbe"]
            self.assertEqual(rp["pureMbps"], 15.0)
            self.assertIn("proxyVerify", rp)

    def test_p0_updater_pull_failure_preserves_active_manifest_and_blocks_generation_rollback(self):
        now = int(update.time.time())
        good = dict(manifest(), generatedAt=now - 300)
        for n in good["nodes"]:
            n["checkedAt"] = now - 300
        status_path = self.root / "status.json"
        prior_status = {
            "schema": 3, "ok": True, "degraded": False, "sourceOK": True,
            "sourceGeneratedAt": good["generatedAt"], "selected": good["nodes"],
        }
        status_path.write_text(json.dumps(prior_status))

        # 1) Pull failure preserves active status.json binding for Challenge checks
        with patch.multiple(update, DIR=self.root, LOCK_FILE=self.root / "update.lock", CONFIG=self.root / "haproxy.cfg"), \
                patch.object(update, "fetch_source", side_effect=RuntimeError("SSH timeout")), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = update.main()
        self.assertEqual(rc, 1)
        preserved = json.loads(status_path.read_text())
        self.assertTrue(preserved["ok"])
        self.assertEqual(preserved["sourceGeneratedAt"], good["generatedAt"])
        self.assertEqual(len(preserved["selected"]), len(good["nodes"]))
        self.assertFalse(preserved.get("lastRefreshOK", True))

        # 2) Generation rollback (older generatedAt than active status.json) is rejected!
        older = dict(good, generatedAt=good["generatedAt"] - 60)
        for n in older["nodes"]:
            n["checkedAt"] = older["generatedAt"]
        with allow_fixtures(), patch.multiple(update, DIR=self.root, LOCK_FILE=self.root / "update.lock", CONFIG=self.root / "haproxy.cfg"), \
                patch.object(update, "fetch_source", return_value=older), \
                contextlib.redirect_stdout(io.StringIO()):
            rc2 = update.main()
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(status_path.read_text())["sourceGeneratedAt"], good["generatedAt"])


class P1PipelineScoringAndHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, CFDATA_SOURCE_IP="192.0.2.10", CF_HAPROXY_MAX_NODES="10")
        env.start()
        self.addCleanup(env.stop)

    def test_p1_twenty_faster_revproxies_never_crowd_out_six_hkg_official_and_regular_proof_beats_watch(self):
        now = int(update.time.time())
        nodes, tags = [], []
        # 20 faster non-official reverse proxies (120..139 Mbps)
        for i in range(1, 21):
            ep = f"198.18.{i}.10:443"
            rgroup = "apac" if i <= 15 else "us"
            dc = "NRT" if i <= 15 else "LAX"
            n = make_node(ep, 120 + i, 125 + i, ws=700, dc=dc, country="JP" if dc == "NRT" else "US", rgroup=rgroup)
            n["checkedAt"] = now
            nodes.append(n)
            tags.append(f"{ep}#{dc}-{'JP' if dc == 'NRT' else 'US'}")
        # 6 HKG official candidates (95..100 Mbps) across 6 distinct /24s
        watch_ips = []
        for i in range(1, 7):
            ip = f"104.16.{i}.10"
            ep = f"{ip}:443"
            n = make_node(ep, 95 + i, 100 + i, ws=970, dc="HKG", country="HK", rgroup="apac")
            n["checkedAt"] = now
            nodes.append(n)
            tags.append(f"{ep}#HKG-HK")
            if i <= 2:
                watch_ips.append(ip)  # These 2 ALREADY have regular 3-round proofs!
        # Plus 2 watch-only HKG official IPs
        extra_watch_ips = ["104.16.91.10", "104.16.92.10"]
        all_watch = watch_ips + extra_watch_ips
        (self.root / "cfdata-hk-watch.json").write_text(json.dumps(all_watch))
        hk_dir = self.root / "cfdata-hk-history"
        hk_dir.mkdir()
        samples = []
        for ip in all_watch:
            p = make_node(f"{ip}:443", 92, 96, ws=980)
            p["checkedAt"] = now - 30
            samples.append(dict(endpoint=f"{ip}:443", outcome="qualified", colo="HKG", proof=p))
        (hk_dir / "20261229T120000Z.json").write_text(json.dumps(dict(
            startedAt=now - 60, finishedAt=now - 10, samples=samples
        )))
        data = dict(manifest(), generatedAt=now, nodes=nodes)
        (self.root / "cfdata-proxy-quality.json").write_text(json.dumps(data))
        (self.root / "scheduled-nsb-results.txt").write_text("\n".join(tags) + "\n")

        exported = json.loads(exporter.export(self.root))["nodes"]
        self.assertEqual(len(exported), 20)
        reg_off = [n for n in exported if exporter.is_cf_official(n["endpoint"]) and not n.get("hkWatch")]
        watch_off = [n for n in exported if n.get("hkWatch")]
        self.assertEqual(len(reg_off), 6)
        self.assertEqual(len(watch_off), 2)
        # The 2 IPs with regular proofs MUST remain regular (not hkWatch backup_only)!
        for ip in watch_ips:
            entry = next(n for n in exported if n["endpoint"] == f"{ip}:443")
            self.assertFalse(entry.get("hkWatch"))

    def test_p1_ws_all_above_1050_records_degradation_and_challenge_5_5s_ttfb_3_5s_cannot_recover(self):
        # 1) WS > 1050ms explicit degradation tracking
        nodes = [make_node(f"198.51.{i}.1:443", 90 + i, 95 + i, ws=1080 + i * 10) for i in range(1, 4)]
        meta = {}
        pri, _ = update.select_primary_tier(nodes, meta=meta)
        self.assertTrue(pri)
        self.assertTrue(meta.get("wsDegraded"))
        self.assertEqual(meta.get("wsDegradedReason"), "all_eligible_exceed_1050ms")
        self.assertEqual(meta.get("wsPolicy", {}).get("fallbackMaxMs"), 1200)

        # 2) 10 MB taking 5.5s with TTFB 3.5s -> full 14.55 Mbps, body 40.0 Mbps -> CANNOT recover!
        ep = "192.0.2.1:443"
        now = int(challenge.time.time())
        digest = challenge.hashlib.sha256(ep.encode()).hexdigest()
        nonce = "b" * 32
        status = dict(ok=True, sourceOK=True, sourceGeneratedAt=now, selected=[make_node(ep, 80, 90, ws=700)])
        payload = dict(
            generation=now, checkedAt=now, digest=digest, nonce=nonce,
            row=dict(status=206, bytes=10_000_000, seconds=5.5, mbps=80.0 / 5.5, ttfb=3.5),
        )
        with patch.dict(os.environ, CFDATA_SSH_TARGET="user@example.org"), \
                patch.object(challenge.secrets, "token_hex", return_value=nonce), \
                patch.object(subprocess, "run") as run:
            run.return_value.stdout = json.dumps(payload).encode()
            out = challenge.measure(status, ep)
        self.assertAlmostEqual(out["fullMbps"], 80.0 / 5.5, places=2)
        self.assertAlmostEqual(out["bodyMbps"], 40.0, places=2)
        p = dict(httpCode=403, rc=0, challenge=True, challengeCheck=out)
        self.assertFalse(watch.is_pass(p, watch.RECOVER_MIN_SPEED))

    def test_p1_anti_burst_20mb_cap_zero_probe_samples_unverified_and_strategic_yield_not_fault_trip(self):
        now = int(update.time.time())
        # Node A: L3 52/55/58 Mbps, 20 MB short burst body 140 Mbps, samples=8 but probes=0!
        a = make_node("198.51.1.1:443", 52, 55, ws=750)
        # Node B: L3 88/92/96 Mbps, 20 MB steady body 90 Mbps, samples=8 and probes=8!
        b = make_node("198.51.2.1:443", 88, 92, ws=850)
        c = make_node("198.51.3.1:443", 60, 64, ws=780)
        for n in (a, b, c):
            n["checkedAt"] = now
        with history.database(self.root) as db:
            for i in range(8):
                # Node A sat as unprobed backup (mbps is None -> probes=0, samples=8)
                db.execute("INSERT INTO observations VALUES (?,?,?,?,?,?,?)",
                           (a["endpoint"], now - 300 + i * 10, 1, None, 0, 0, 0))
                # Node B has 8 real speed probes >= 85 Mbps
                db.execute("INSERT INTO observations VALUES (?,?,?,?,?,?,?)",
                           (b["endpoint"], now - 300 + i * 10, 1, 90.0, 0, 0, 0))
        data = dict(manifest(), generatedAt=now, nodes=[a, b, c], candidateReview=dict(
            generation=now, startedAt=now, finishedAt=now + 760,
            rounds={
                a["endpoint"]: [
                    dict(outcome="ok", status=206, bytes=10_000_000, seconds=2.5, mbps=32.0, ttfb=1.0, startedAt=now+310, checkedAt=now+313),
                    dict(outcome="ok", status=206, bytes=20_000_000, seconds=2.142857, mbps=160.0/2.142857, ttfb=1.0, startedAt=now+740, checkedAt=now+743),
                ],
                b["endpoint"]: [
                    dict(outcome="ok", status=206, bytes=10_000_000, seconds=2.5, mbps=32.0, ttfb=1.0, startedAt=now+310, checkedAt=now+313),
                    dict(outcome="ok", status=206, bytes=20_000_000, seconds=2.777778, mbps=160.0/2.777778, ttfb=1.0, startedAt=now+740, checkedAt=now+743),
                ],
                c["endpoint"]: [
                    dict(outcome="ok", status=206, bytes=10_000_000, seconds=3.2, mbps=25.0, ttfb=1.0, startedAt=now+310, checkedAt=now+314),
                    dict(outcome="ok", status=206, bytes=20_000_000, seconds=4.0, mbps=40.0, ttfb=1.0, startedAt=now+740, checkedAt=now+744),
                ],
            },
        ))
        with allow_fixtures(), patch.object(history, "peak", return_value=True):
            ordered, _ = update.validate_source(data, now=now + 770, history_dir=self.root, audit={})
        by_ep = {n["endpoint"]: n for n in ordered}
        # 20 MB burst (140 Mbps) MUST NOT inflate Node A's effectiveMbps above ~60 Mbps, and B must beat A!
        self.assertEqual(ordered[0]["endpoint"], b["endpoint"])
        self.assertLessEqual(by_ep[a["endpoint"]]["effectiveMbps"], 62.0)
        # Node A had samples=8, probes=0 -> MUST receive untested speed prior (< 1.0)!
        self.assertLess(by_ep[a["endpoint"]]["stability"].get("priorFactor", 1.0), 1.0)

        # Strategic backup yield: cfbk01 (45 Mbps, healthy >=20) yields to faster cfbk02 (75 Mbps) -> NOT a fault trip!
        cfg = self.root / "haproxy.cfg"
        cfg.write_text(
            "backend cloudflare_nodes\n"
            " server cf01 192.0.2.1:443 check\n"
            " server cfbk01 198.51.100.1:443 check backup\n"
            " server cfbk02 198.51.100.2:443 check backup\n"
        )
        live = {"cf01": "UP", "cfbk01": "UP", "cfbk02": "UP"}

        def fake_hap(cmd):
            parts = cmd.split()
            if len(parts) == 5 and parts[3] == "state":
                live[parts[2].split("/")[1]] = "MAINT" if parts[4] == "maint" else "UP"
            return ""

        def bk_probe(ip, port):
            sp = {"192.0.2.1": 5.0, "198.51.100.1": 45.0, "198.51.100.2": 75.0}[ip]
            return dict(rc=0, httpCode=200, expectedBytes=4_000_000, sizeBytes=4_000_000,
                        ttfbSec=0.2, totalSec=1.0, pureSpeedBps=sp * 125000, pureMbps=sp)

        with patch.multiple(watch, DIR=self.root, CONFIG=cfg, STATUS_FILE=self.root / "status",
                            LOCK_FILE=self.root / "lock", STATE_FILE=self.root / "state",
                            REPORT_FILE=self.root / "report", probe_node=bk_probe,
                            get_haproxy_statuses=lambda failures=None: dict(live),
                            hap_cmd=fake_hap), \
                patch.object(watch.time, "time", return_value=now + 900), \
                patch.object(watch.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(), 0)
        with history.database(self.root) as db:
            bk1_trip = db.execute("SELECT tripped FROM observations WHERE endpoint='198.51.100.1:443'").fetchone()[0]
            pri_trip = db.execute("SELECT tripped FROM observations WHERE endpoint='192.0.2.1:443'").fetchone()[0]
        self.assertEqual(pri_trip, 1)
        self.assertEqual(bk1_trip, 0)

    def test_p1_cross_process_busy_coordination_prioritizes_fault_check_and_defers_or_flags_overlap(self):
        import cf_busy
        lease_dir = self.root / ".cfdata-leases"
        now = 1798544000
        # 1) When nsb-scan is active, retest sees busy=True and defers without failing candidate
        with cf_busy.acquire_lease(lease_dir, "nsb-scan", ttl=30, now=now):
            self.assertTrue(cf_busy.is_busy_for(lease_dir, "retest", now=now + 5))
            self.assertTrue(cf_busy.is_busy_for(lease_dir, "hk-watch", now=now + 5))
            # Production fault-check requests priority preemption signal
            cf_busy.request_fault_priority(lease_dir, ttl=15, now=now + 5)
            self.assertTrue(cf_busy.fault_priority_requested(lease_dir, now=now + 6))

        # 2) Overlap interval detection: retest probe [100, 108] overlapped by fault-check [104, 107]
        cf_busy.record_transfer_window(lease_dir, "fault-check", 104, 107)
        self.assertTrue(cf_busy.window_overlapped(lease_dir, "retest", 100, 108))
        self.assertFalse(cf_busy.window_overlapped(lease_dir, "retest", 110, 115))


class P2TelemetryAccuracyTests(unittest.TestCase):
    def test_p2_three_exact_math_invariants_and_anomaly_flags(self):
        t0 = int(datetime(2026, 12, 29, 20, 0, 0, tzinfo=telemetry.LOCAL).timestamp())
        tr = telemetry.TelemetryTracker()

        def mk_stat(bout, scur=1, cf01=None, cf02=0):
            c1 = bout if cf01 is None else cf01
            raw = (
                "# pxname,svname,bout,bin,scur,stot,econ,eresp,wretr,wredis,status\n"
                f"cloudflare_nodes,cf01,{c1},1000,{1 if scur >= 1 else 0},1,0,0,0,0,UP\n"
                f"cloudflare_nodes,cf02,{cf02},1000,{1 if scur >= 2 else 0},1,0,0,0,0,UP\n"
                f"cloudflare_nodes,BACKEND,{bout},2000,{scur},2,0,0,0,0,UP\n"
            )
            return telemetry.parse_stat_csv(raw)

        # 1) 8 Mbps sustained for 12s (6 x 2s = 12,000,000 bytes = 12 MB) MUST NOT be omitted!
        bout = 0
        tr.step_stat(t0, mk_stat(bout, scur=1))
        for step in range(1, 7):
            bout += 2_000_000  # 2 MB per 2s = 8.0 Mbps
            tr.step_stat(t0 + step * 2.0, mk_stat(bout, scur=1))
        # Idle window closes episode 1
        tr.step_stat(t0 + 14.0, mk_stat(bout, scur=0))

        # 2) Five equal 2s windows [8, 8, 100, 8, 8] Mbps -> full episode mean MUST be 26.4 Mbps!
        for idx, rate in enumerate([8, 8, 100, 8, 8], 1):
            bout += int(rate * 1_000_000 / 8 * 2)
            tr.step_stat(t0 + 14.0 + idx * 2.0, mk_stat(bout, scur=1))
        tr.step_stat(t0 + 26.0, mk_stat(bout, scur=0))

        # 3) Two concurrent 60 Mbps streams (120 Mbps aggregate, scur=2) MUST NOT count as single-conn 120 Mbps!
        c1_base, c2_base = bout, 0
        for idx in range(1, 4):
            c1_base += 15_000_000  # 60 Mbps on cf01
            c2_base += 15_000_000  # 60 Mbps on cf02
            bout = c1_base + c2_base
            tr.step_stat(t0 + 26.0 + idx * 2.0, mk_stat(bout, scur=2, cf01=c1_base, cf02=c2_base))
        tr.step_stat(t0 + 34.0, mk_stat(bout, scur=0, cf01=c1_base, cf02=c2_base))
        tr.ingest_sess_lines(t0 + 34.0, [
            "cf_sess bytes_out=45000000 bytes_in=2000 dur_ms=6100 conn_ms=100 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=2/2/2/1 retries=0",
            "cf_sess bytes_out=45000000 bytes_in=2000 dur_ms=6100 conn_ms=100 wait_ms=0 srv=cloudflare_nodes/cf02 term=-- act=2/2/2/1 retries=0",
        ])

        # 4) Counter reset + generation change + missed poll gap
        tr.note_generation(t0 + 34.0, 1001)
        tr.note_generation(t0 + 36.0, 1002)
        tr.step_stat(t0 + 36.0, mk_stat(500, scur=0, cf01=500, cf02=0))  # counter reset!
        tr.step_stat(t0 + 96.0, mk_stat(500, scur=0, cf01=500, cf02=0))  # 60s missed gap!
        tr.note_collection_error(t0 + 98.0, "stat")

        exported = tr.export(t0 + 98.0, 1002)
        self.assertIn("limitations", exported)
        peak = exported["daily"]["2026-12-29"]["peak"]

        # Verify separate 3-layer metrics
        episodes = peak["singleTransferEpisodes10MB"]["mean"]
        # Episodes 1 & 2 were single-connection: 8.0 Mbps and 26.4 Mbps!
        self.assertEqual(episodes["samples"], 2)
        self.assertEqual(episodes["below20Count"], 1)
        self.assertEqual(episodes["at100Count"], 0)
        self.assertAlmostEqual(episodes["medianMbps"], (8.0 + 26.4) / 2, places=2)
        self.assertAlmostEqual(episodes["maxMbps"], 26.4, places=2)

        single_sess = peak["singleConnectionSessions"]["large10MB"]
        self.assertEqual(single_sess["samples"], 2)
        self.assertAlmostEqual(single_sess["medianMbps"], 60.0, places=2)
        self.assertEqual(single_sess["at100Count"], 0)

        agg = peak["backendAggregateActive"]
        self.assertGreaterEqual(agg["at100Count"], 1)

        quality = peak["dataQuality"]
        self.assertEqual(quality["counterResets"], 1)
        self.assertEqual(quality["generationChanges"], 1)
        self.assertGreaterEqual(quality["missingGaps"], 1)
        self.assertGreaterEqual(quality["collectionFailures"], 1)


if __name__ == "__main__":
    unittest.main()
