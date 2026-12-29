"""Unit tests for multi-entrypoint version parity, safe-window / interrupt-and-recover upgrade,
mid-retest restart recovery, and simultaneous hk-watch + fault-check preemption."""
import hashlib
import io
import json
import os
from pathlib import Path
import contextlib
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import cf_busy
import cf_retest
from test_pipeline import allow_fixtures, exporter, load, manifest

upgrader = load('cfdata-safe-upgrade.py')


def _fake_protocol_script(sha_label: str, proto: int = 2) -> bytes:
    return (
        '#!/usr/bin/env python3\n'
        'import json, sys\n'
        f'if len(sys.argv) == 2 and sys.argv[1] == "--protocol-info":\n'
        f'    print(json.dumps({{"appVersion":"{sha_label}","leaseProtocol":{proto}}}))\n'
        '    sys.exit(0)\n'
        'sys.exit(0)\n'
    ).encode('utf-8')


class UpgradeAndInFlightConsistencyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = self.root / 'runtime'
        self.libexec = self.root / 'libexec'
        self.retest = self.root / 'retest'
        self.src_libexec = self.root / 'src_libexec'
        for d in (self.runtime, self.libexec, self.retest, self.src_libexec):
            d.mkdir(parents=True)
        hap_dir = Path(__file__).resolve().parent
        for name in cf_busy.ACTIVE_LIBEXEC_FILES:
            data = (hap_dir / name).read_bytes()
            (self.src_libexec / name).write_bytes(data)
            (self.libexec / name).write_bytes(data)

    def test_component_parity_detects_stale_hk_watch_and_safe_upgrade_fixes_all_four_entrypoints(self):
        # Reproduce live mismatch: cfdata & cfdata-retest on v4.1, cfdata-hk-watch & cfdata-challenge left on v4.0
        v40 = _fake_protocol_script('v4.0', proto=0)
        v41 = _fake_protocol_script('v4.1', proto=1)
        for name, content in (
            ('cfdata', v41),
            ('cfdata-retest', v41),
            ('cfdata-hk-watch', v40),
            ('cfdata-challenge', v40),
        ):
            p = self.runtime / name
            p.write_bytes(content)
            os.chmod(p, 0o755)

        skew = cf_busy.verify_component_parity(self.runtime)
        self.assertFalse(skew['ok'])
        self.assertTrue(any('binary_sha256_skew' in e for e in skew['errors']))

        # Upgrade to v4.2 candidate binary: all 4 entrypoints must become identical and speak protocol 2
        cand = self.root / 'cfdata-v42'
        cand.write_bytes(_fake_protocol_script('v4.2', proto=2))
        os.chmod(cand, 0o755)
        backup_dir = self.root / 'backup-pre-v42'
        restarted = []
        res = upgrader.upgrade_pipeline(
            binary_src=cand,
            libexec_src_dir=self.src_libexec,
            runtime_dir=self.runtime,
            libexec_dir=self.libexec,
            retest_dir=self.retest,
            backup_dir=backup_dir,
            max_wait_sec=1.0,
            on_busy='abort',
            restart_hook=lambda: restarted.append('restart'),
        )
        self.assertTrue(res['ok'])
        self.assertEqual(restarted, ['restart'])
        post = cf_busy.verify_component_parity(self.runtime)
        self.assertTrue(post['ok'], post)
        self.assertEqual(len(set(post['digests'].values())), 1)

        # Rollback from backup must ALSO unify all 4 entrypoints (even though pre-v42 backup had mixed binaries!)
        rb = upgrader.rollback_from_backup(
            backup_dir, self.runtime, self.libexec, self.retest,
            restart_hook=lambda: restarted.append('rollback_restart'),
            check_exec=False,
        )
        self.assertTrue(rb['ok'])
        self.assertFalse(rb['trialRestored'])
        rb_parity = cf_busy.verify_component_parity(self.runtime, check_exec=False, expected_protocol=None)
        self.assertTrue(rb_parity['ok'], rb_parity)

    def test_safe_upgrade_waits_or_aborts_when_scan_inflight_and_never_blocks_fault_check(self):
        cand = self.root / 'cfdata-v42'
        cand.write_bytes(_fake_protocol_script('v4.2', proto=2))
        os.chmod(cand, 0o755)
        for name in cf_busy.ACTIVE_GO_ENTRYPOINTS:
            p = self.runtime / name
            p.write_bytes(_fake_protocol_script('v4.1', proto=2))
            os.chmod(p, 0o755)

        now = time.time()
        (self.runtime / 'cfdata-schedule-state.json').write_text(json.dumps({
            'schema': 1, 'slotKey': '2026-12-29 21:30', 'slotUnix': int(now) - 60,
            'status': 'in_flight', 'phase': 'l3_speed', 'startedAt': int(now) - 60, 'updatedAt': int(now),
        }))
        # 1) Default --on-busy abort refuses to kill in-flight scan
        res_abort = upgrader.upgrade_pipeline(
            binary_src=cand, libexec_src_dir=self.src_libexec,
            runtime_dir=self.runtime, libexec_dir=self.libexec, retest_dir=self.retest,
            backup_dir=self.root / 'bak1', max_wait_sec=0.15, on_busy='abort', poll_sec=0.05,
        )
        self.assertFalse(res_abort['ok'])
        self.assertTrue(res_abort['deferred'])

        # 2) While upgrade-pending window is requested, fault-check is NEVER marked busy!
        lease_dir = self.runtime / '.cfdata-leases'
        tok = cf_busy.request_upgrade_window(lease_dir, ttl=30.0)
        try:
            self.assertFalse(cf_busy.is_busy_for(lease_dir, 'fault-check'))
            self.assertTrue(cf_busy.is_busy_for(lease_dir, 'hk-watch'))
            self.assertTrue(cf_busy.is_busy_for(lease_dir, 'retest'))
        finally:
            cf_busy.clear_upgrade_window(lease_dir, tok)

        # 3) Safe-window wait succeeds as soon as in-flight scan finishes
        def finish_scan_soon():
            time.sleep(0.18)
            (self.runtime / 'cfdata-schedule-state.json').write_text(json.dumps({
                'schema': 1, 'slotKey': '2026-12-29 21:30', 'slotUnix': int(now) - 60,
                'status': 'published', 'publishedGeneration': int(now), 'updatedAt': int(now) + 1,
            }))

        t = threading.Thread(target=finish_scan_soon, daemon=True)
        t.start()
        res_waited = upgrader.upgrade_pipeline(
            binary_src=cand, libexec_src_dir=self.src_libexec,
            runtime_dir=self.runtime, libexec_dir=self.libexec, retest_dir=self.retest,
            backup_dir=self.root / 'bak2', max_wait_sec=1.5, on_busy='abort', poll_sec=0.05,
        )
        t.join(timeout=2)
        self.assertTrue(res_waited['ok'])
        self.assertFalse(res_waited['interruptedInFlight'])

    def test_retest_survives_mid_round_container_restart_and_fault_preemption_with_single_publication(self):
        data = manifest()
        gen = int(data['generatedAt'])
        nodes = [dict(data['nodes'][idx % len(data['nodes'])]) for idx in range(4)]
        for idx, n in enumerate(nodes):
            n['endpoint'] = f'198.51.{idx+1}.10:443'
            n['checkedAt'] = gen
        data['nodes'] = nodes
        lease_dir = self.runtime / '.cfdata-leases'

        calls = []
        clock_val = [float(gen + 310)]

        def fake_clock():
            return clock_val[0]

        # Simulate:
        # - Candidate 1 & 2 succeed R1
        # - Candidate 3 hits 'preempted' (fault-check arrived!), then on resume hits 'transient_restart' (container restarted!), then succeeds!
        state_c3 = [0]

        def fake_measure(ep, size):
            calls.append((ep, size))
            clock_val[0] += 1.0
            if ep == '198.51.3.10:443' and size == 10_000_000 and state_c3[0] < 2:
                state_c3[0] += 1
                return {'outcome': 'preempted'} if state_c3[0] == 1 else {'outcome': 'transient_restart'}
            mbps = 64.0
            sec = size * 8.0 / 1e6 / mbps
            return {'outcome': 'ok', 'status': 206, 'bytes': size, 'seconds': sec,
                    'mbps': mbps, 'fullMbps': mbps, 'ttfb': 0.5, 'bodyMbps': round(size * 8.0 / 1e6 / (sec - 0.5), 4)}

        with contextlib.redirect_stdout(io.StringIO()):
            # Pass 1: aborts at candidate 3 due to fault-check preemption (preserving candidates 1 & 2!)
            self.assertFalse(cf_retest.advance(self.retest, data, measure=fake_measure, clock=fake_clock, lease_dir=lease_dir))
            pending_doc = json.loads((self.retest / 'pending.json').read_text())
            self.assertEqual(len(pending_doc['rounds']['198.51.1.10:443']), 1)
            self.assertEqual(len(pending_doc['rounds']['198.51.2.10:443']), 1)
            self.assertEqual(pending_doc['rounds']['198.51.3.10:443'], [])
            self.assertEqual(pending_doc['lastInterrupt']['reason'], 'preempted_by_fault_check')

            # Pass 2: hits container transient_restart on candidate 3 (still NOT marked failed!)
            self.assertFalse(cf_retest.advance(self.retest, data, measure=fake_measure, clock=fake_clock, lease_dir=lease_dir))
            pending_doc2 = json.loads((self.retest / 'pending.json').read_text())
            self.assertEqual(pending_doc2['rounds']['198.51.3.10:443'], [])
            self.assertEqual(pending_doc2['lastInterrupt']['reason'], 'transient_restart')

            # Pass 3: finishes R1 for candidates 3 & 4, then waits for R2 (+420s)
            self.assertFalse(cf_retest.advance(self.retest, data, measure=fake_measure, clock=fake_clock, lease_dir=lease_dir))
            clock_val[0] = float(gen + 760)
            # Pass 4: finishes R2 and publishes active.json ONCE!
            self.assertTrue(cf_retest.advance(self.retest, data, measure=fake_measure, clock=fake_clock, lease_dir=lease_dir))
            # Pass 5 (duplicate tick): must return False and NEVER re-publish!
            self.assertFalse(cf_retest.advance(self.retest, data, measure=fake_measure, clock=fake_clock, lease_dir=lease_dir))

        active_doc = json.loads((self.retest / 'active.json').read_text())
        self.assertEqual(active_doc['generatedAt'], gen)
        for ep in ('198.51.1.10:443', '198.51.2.10:443', '198.51.3.10:443', '198.51.4.10:443'):
            self.assertEqual([r['outcome'] for r in active_doc['candidateReview']['rounds'][ep]], ['ok', 'ok'])

    def test_simultaneous_hk_watch_and_fault_check_yields_zero_overlap_and_unblocked_fault_check(self):
        lease_dir = self.runtime / '.cfdata-leases'
        data = manifest()
        gen = int(data['generatedAt'])
        ep = data['nodes'][0]['endpoint']
        digest = hashlib.sha256(ep.encode()).hexdigest()
        nonce = 'c' * 32
        (self.runtime / 'cfdata-proxy-quality.json').write_text(json.dumps(data))

        active_downloads = []
        wire_lock = threading.Lock()
        overlaps = []
        hk_preempted = threading.Event()
        hk_started = threading.Event()

        def simulated_hk_watch():
            # Starts 30ms before fault-check arrives, checks fault-priority every 20ms and aborts immediately
            with cf_busy.acquire_lease(lease_dir, 'hk-watch', ttl=30.0):
                with wire_lock:
                    if active_downloads:
                        overlaps.append(('hk_start', list(active_downloads)))
                    active_downloads.append('hk-watch')
                hk_started.set()
                t0 = time.time()
                aborted = False
                while time.time() - t0 < 0.5:
                    if cf_busy.fault_priority_requested(lease_dir) or cf_busy.lease_active(lease_dir, 'fault-check'):
                        aborted = True
                        break
                    time.sleep(0.015)
                with wire_lock:
                    active_downloads.remove('hk-watch')
                if aborted:
                    hk_preempted.set()
            # Wait for fault-check to finish, then retry cleanly
            while cf_busy.is_busy_for(lease_dir, 'hk-watch'):
                time.sleep(0.02)
            with cf_busy.acquire_lease(lease_dir, 'hk-watch', ttl=30.0):
                s = time.time()
                with wire_lock:
                    if active_downloads:
                        overlaps.append(('hk_retry', list(active_downloads)))
                    active_downloads.append('hk-watch-retry')
                time.sleep(0.06)
                with wire_lock:
                    active_downloads.remove('hk-watch-retry')
                cf_busy.record_transfer_window(lease_dir, 'hk-watch', s, time.time())

        def fake_challenge_exec(_rt, _ep, _env=None):
            with wire_lock:
                if active_downloads:
                    overlaps.append(('fault_check', list(active_downloads)))
                active_downloads.append('fault-check')
            time.sleep(0.08)
            with wire_lock:
                active_downloads.remove('fault-check')
            row = {'status': 206, 'bytes': 10_000_000, 'seconds': 1.0, 'mbps': 80.0, 'ttfb': 0.2}
            return subprocess.CompletedProcess([], 0, json.dumps(row).encode(), b'')

        t_hk = threading.Thread(target=simulated_hk_watch, daemon=True)
        t_hk.start()
        self.assertTrue(hk_started.wait(timeout=1.0))

        t_fc_start = time.time()
        with allow_fixtures(), patch.object(exporter, 'run_challenge_exec', side_effect=fake_challenge_exec):
            out = json.loads(exporter.dispatch(self.runtime, f'cf-proxy-check {gen} {digest} {nonce}'))
        fc_elapsed = time.time() - t_fc_start
        t_hk.join(timeout=2.0)

        self.assertTrue(hk_preempted.is_set())
        self.assertEqual(overlaps, [])
        self.assertLess(fc_elapsed, 0.5)
        self.assertEqual(out['row']['status'], 206)


if __name__ == '__main__':
    unittest.main()
