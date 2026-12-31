"""P2.1 passive telemetry + retries(+1/+2)/sC/event-time-slice regressions + unified 72h download ledger
+ fault-priority benchmark auto-abort + Scheme A 10-scenario real HAProxy 3.0 & real HTTPS curl 18/56/403 replay."""
import contextlib
from datetime import datetime, timedelta, timezone
import http.server
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import cf_busy
import cf_controlled_probe
from test_pipeline import load

CST = timezone(timedelta(hours=8))
REAL_SLEEP = time.sleep
HAP_DIR = Path(__file__).resolve().parent


def _jline(ts_sec: float, msg: str, pid: str = '1000', cursor: str = '') -> str:
    return json.dumps({
        '__REALTIME_TIMESTAMP': str(int(round(ts_sec * 1_000_000))),
        '__CURSOR': cursor or f'cur-{ts_sec:.6f}-{pid}-{abs(hash(msg)) % 100000}',
        '_PID': pid,
        'MESSAGE': msg,
    })


# Exact 20 desensitized HAProxy redispatch (+1 / +2) records from 2026-12-30 audit
# (including 08:02:34.033 term=sC retries=+2 and 21:59:46.180 evening-peak retries=+1).
REAL_20_REDISPATCH_RECORDS_20261230 = [
    (1798574805.151, 'cf_sess bytes_out=4547 bytes_in=2332 dur_ms=3565 conn_ms=27 wait_ms=2503 srv=cloudflare_nodes/cf03 term=-- act=6/6/5/1 retries=+1'),
    (1798580038.593, 'cf_sess bytes_out=9224 bytes_in=4509 dur_ms=93643 conn_ms=33 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/2 retries=+1'),
    (1798581228.396, 'cf_sess bytes_out=6081 bytes_in=2530 dur_ms=3600 conn_ms=39 wait_ms=2504 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/1 retries=+1'),
    (1798581231.961, 'cf_sess bytes_out=4452 bytes_in=2283 dur_ms=3403 conn_ms=38 wait_ms=2503 srv=cloudflare_nodes/cf03 term=-- act=7/7/6/1 retries=+1'),
    (1798581626.457, 'cf_sess bytes_out=14022 bytes_in=5130 dur_ms=397874 conn_ms=88 wait_ms=2502 srv=cloudflare_nodes/cf02 term=-- act=6/6/5/2 retries=+1'),
    (1798582607.456, 'cf_sess bytes_out=9250 bytes_in=4445 dur_ms=93617 conn_ms=33 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/1 retries=+1'),
    (1798586378.097, 'cf_sess bytes_out=4544 bytes_in=2332 dur_ms=3646 conn_ms=37 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=7/7/6/1 retries=+1'),
    (1798588954.033, 'cf_sess bytes_out=0 bytes_in=1748 dur_ms=7505 conn_ms=-1 wait_ms=5004 srv=cloudflare_nodes/cf01 term=sC act=8/8/7/2 retries=+2'),
    (1798589156.284, 'cf_sess bytes_out=11198 bytes_in=4735 dur_ms=214771 conn_ms=28 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/1 retries=+1'),
    (1798591521.227, 'cf_sess bytes_out=4458 bytes_in=2251 dur_ms=3394 conn_ms=36 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=7/7/6/1 retries=+1'),
    (1798591890.274, 'cf_sess bytes_out=4441 bytes_in=2251 dur_ms=3296 conn_ms=81 wait_ms=2502 srv=cloudflare_nodes/cf02 term=-- act=6/6/5/2 retries=+1'),
    (1798591953.604, 'cf_sess bytes_out=4453 bytes_in=2283 dur_ms=3410 conn_ms=34 wait_ms=2503 srv=cloudflare_nodes/cf03 term=-- act=6/6/5/1 retries=+1'),
    (1798591964.726, 'cf_sess bytes_out=4454 bytes_in=2251 dur_ms=3356 conn_ms=28 wait_ms=2504 srv=cloudflare_nodes/cf03 term=-- act=7/7/6/2 retries=+1'),
    (1798592055.038, 'cf_sess bytes_out=9218 bytes_in=4509 dur_ms=93641 conn_ms=34 wait_ms=2503 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/1 retries=+1'),
    (1798599515.628, 'cf_sess bytes_out=10184 bytes_in=4614 dur_ms=153885 conn_ms=28 wait_ms=2502 srv=cloudflare_nodes/cf03 term=-- act=5/5/4/0 retries=+1'),
    (1798607041.732, 'cf_sess bytes_out=10225 bytes_in=4662 dur_ms=153710 conn_ms=79 wait_ms=2504 srv=cloudflare_nodes/cf01 term=-- act=8/8/7/2 retries=+1'),
    (1798616533.660, 'cf_sess bytes_out=6092 bytes_in=2498 dur_ms=3417 conn_ms=82 wait_ms=2502 srv=cloudflare_nodes/cf01 term=-- act=6/6/5/2 retries=+1'),
    (1798617517.583, 'cf_sess bytes_out=9240 bytes_in=4531 dur_ms=93482 conn_ms=83 wait_ms=2502 srv=cloudflare_nodes/cf01 term=-- act=5/5/4/2 retries=+1'),
    (1798618248.183, 'cf_sess bytes_out=6092 bytes_in=2530 dur_ms=3378 conn_ms=80 wait_ms=2502 srv=cloudflare_nodes/cf01 term=-- act=6/6/5/2 retries=+1'),
    (1798639186.180, 'cf_sess bytes_out=4526 bytes_in=2428 dur_ms=3676 conn_ms=40 wait_ms=2502 srv=cloudflare_nodes/cf01 term=-- act=6/6/5/4 retries=+1'),
]


class P21TelemetryTests(unittest.TestCase):
    def test_rolling_24h_events_under_2mb_cohorts_and_reload_correlation(self):
        tm = load('cf-haproxy-telemetry')
        with tempfile.TemporaryDirectory() as td:
            events_file = Path(td) / 'telemetry-events.jsonl'
            tracker = tm.TelemetryTracker(events_file=events_file)
            base_dt = datetime(2026, 12, 30, 19, 10, 0, tzinfo=CST)
            t0 = base_dt.timestamp()
            tracker.note_generation(t0, 1798560000)

            s0 = {'backend': {'bout': 1_000_000, 'scur': 1}, 'servers': {'cf01': {'bout': 1_000_000, 'scur': 1, 'status': 'UP'}}}
            s1 = {'backend': {'bout': 31_000_000, 'scur': 1}, 'servers': {'cf01': {'bout': 31_000_000, 'scur': 1, 'status': 'UP'}}}
            tracker.step_stat(t0, s0)
            rate = tracker.step_stat(t0 + 2.0, s1)
            self.assertAlmostEqual(rate, 120.0, places=1)

            reload_ts = t0 + 100.0
            worker_exit_ts = t0 + 285.5
            journal_lines = [
                _jline(reload_ts, '[NOTICE]   (162) : Reloading HAProxy', pid='162', cursor='c1'),
                _jline(reload_ts + 0.05, '[NOTICE]   (162) : New worker (2002) forked', pid='162', cursor='c2'),
                _jline(reload_ts + 20.0, 'cf_sess bytes_out=100000000 bytes_in=1200 dur_ms=7000 conn_ms=40 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=0', pid='2002', cursor='c3'),
                _jline(reload_ts + 35.0, 'cf_sess bytes_out=15000000 bytes_in=800 dur_ms=10000 conn_ms=50 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=0', pid='2002', cursor='c4'),
                _jline(reload_ts + 120.0, 'cf_sess bytes_out=40000000 bytes_in=4000 dur_ms=180000 conn_ms=60 wait_ms=0 srv=cloudflare_nodes/cf02 term=SD act=1/1/1/1 retries=0', pid='1001', cursor='c5'),
                _jline(reload_ts + 50.0, 'cf_sess bytes_out=50000 bytes_in=1000 dur_ms=90000 conn_ms=30 wait_ms=0 srv=cloudflare_nodes/cf02 term=sD act=1/1/1/1 retries=0', pid='1001', cursor='c6'),
                _jline(worker_exit_ts, '[WARNING]  (162) : Former worker (1001) exited with code 0 (Exit)', pid='162', cursor='c7'),
            ]
            ingested = tracker.ingest_journal_json_lines(worker_exit_ts + 1.0, journal_lines)
            self.assertEqual(ingested, 4)
            self.assertEqual(tracker.ingest_journal_json_lines(worker_exit_ts + 2.0, journal_lines), 0)

            cov = tracker.flush_events(worker_exit_ts + 2.0, force_compact=True)
            self.assertTrue(cov['under2MBTarget'])
            self.assertEqual(cov['nonEmptyWindowsRetained'], 1)
            self.assertEqual(cov['largeSessionsRetained'], 3)
            self.assertEqual(cov['reloadEventsRetained'], 1)

            exported = tracker.export(worker_exit_ts + 2.0, 1798560000)
            self.assertTrue(exported['anonymizedGeneration'].startswith('G-'))
            self.assertNotIn('1798560000', events_file.read_text())

            peak = exported['daily']['2026-12-30']['peak']
            cohorts = peak['largeSessionCohorts']
            self.assertEqual(cohorts['all10MB']['xferRate']['samples'], 3)
            self.assertEqual(cohorts['short60sAtLeast25MB']['xferRate']['samples'], 1)
            self.assertEqual(cohorts['short60s10To25MB']['xferRate']['samples'], 1)
            self.assertEqual(cohorts['longOver60s10MB']['xferRate']['samples'], 1)

            rc = peak['reloadCorrelation']
            self.assertEqual(rc['acrossReload']['denominatorAllClosed'], 2)
            self.assertEqual(rc['acrossReload']['sdCount'], 1)
            self.assertAlmostEqual(rc['acrossReload']['sdRatePct'], 50.0, places=2)
            self.assertEqual(rc['acrossReload']['timeoutCount'], 1)
            self.assertEqual(rc['steadyState']['denominatorAllClosed'], 2)
            self.assertEqual(rc['steadyState']['sdCount'], 0)
            self.assertAlmostEqual(rc['formerWorkerLifetimes']['medianLifetimeSec'], 185.5, places=2)

            old_ts = t0 - 90000.0
            tracker._queue_event({'t': 'win', 's': old_ts, 'e': old_ts + 2.0, 'b': 50000, 'c': 1, 'r': 0.2, 'g': 'G-old'})
            for i in range(24000):
                ts_i = t0 + 300.0 + i * 0.01
                tracker._queue_event({'t': 'win', 's': ts_i, 'e': ts_i + 0.01, 'b': 125000, 'c': 1, 'r': 100.0, 'g': 'G-cap'})
            cov2 = tracker.flush_events(t0 + 600.0, force_compact=True)
            self.assertLess(cov2['fileBytes'], 2_000_000)
            self.assertLessEqual(cov2['fileBytes'], tm.MAX_EVENTS_BYTES)
            self.assertTrue(cov2['under2MBTarget'])
            self.assertGreaterEqual(cov2['rolled24hDropped'], 1)
            self.assertTrue(cov2['truncatedWithin24h'])
            self.assertGreater(cov2['sizeCapTruncatedWithin24h'], 0)

    def test_retries_plus_redispatch_20_records_215946_sc_timeout_parse_audit_and_strict_event_slice(self):
        tm = load('cf-haproxy-telemetry')
        win_start = datetime(2026, 12, 30, 19, 0, 0, tzinfo=CST).timestamp()
        win_end = datetime(2026, 12, 30, 22, 30, 0, tzinfo=CST).timestamp()
        day_start = datetime(2026, 12, 30, 0, 0, 0, tzinfo=CST).timestamp()

        # 1. Verify direct parser handles all 20 real +1/+2 records (including 08:02:34 sC/+2 and 21:59:46 +1)
        for idx, (ts_val, msg_txt) in enumerate(REAL_20_REDISPATCH_RECORDS_20261230):
            parsed, reason = tm.parse_cf_sess_detailed(msg_txt)
            self.assertIsNone(reason, f'record #{idx} unexpectedly failed: {reason}')
            self.assertIsNotNone(parsed)
            self.assertTrue(parsed['redispatched'])
            self.assertTrue(parsed['retriesRaw'].startswith('+'))
            if idx == 7:  # 08:02:34.033 term=sC retries=+2 conn_ms=-1
                self.assertEqual(parsed['term'], 'sC')
                self.assertEqual(parsed['retries'], 2)
                self.assertEqual(parsed['retriesRaw'], '+2')
                self.assertEqual(parsed['connMs'], -1)
            if idx == 19:  # 21:59:46.180 missed peak connection
                self.assertEqual(parsed['bytesOut'], 4526)
                self.assertEqual(parsed['retries'], 1)
                self.assertEqual(parsed['retriesRaw'], '+1')
                self.assertTrue(win_start <= ts_val < win_end)

        # 2. Build full journal feed with:
        #    - All 20 +1/+2 records across the day
        #    - 1 natural cross-19:00 >=10 MB session (18:54:03 -> 19:09:25, 304.77 MB)
        #    - 1 straddling-22:30 in-flight session (22:29:50 -> 22:30:08, 50 MB) -> MUST NOT enter [19:00, 22:30) closed stats
        #    - 5 post-22:30 conditional benchmark 100 MB downloads at 22:32 -> MUST NOT masquerade as 22:30 frozen stats!
        #    - Malformed lines for every failure reason category + 1 other_backend + 1 health warning
        j_lines = [
            _jline(ts_v, m_v, pid='2010', cursor=f'real-plus-{i}')
            for i, (ts_v, m_v) in enumerate(REAL_20_REDISPATCH_RECORDS_20261230)
        ]
        # Duplicate cursor replay of 21:59:46 -> must increment dedupSkippedSessions, not double-count
        j_lines.append(_jline(1798639186.180, REAL_20_REDISPATCH_RECORDS_20261230[-1][1], pid='2010', cursor='real-plus-19'))
        # Natural cross-19:00 large session
        j_lines.append(_jline(
            win_start + 565.534,
            'cf_sess bytes_out=304770016 bytes_in=188822 dur_ms=921550 conn_ms=42 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=4/4/3/1 retries=0',
            cursor='nat-large-1',
        ))
        # Straddling 22:30:00 session (accepted at 22:29:50, closed at 22:30:08)
        j_lines.append(_jline(
            win_end + 8.0,
            'cf_sess bytes_out=50000000 bytes_in=1200 dur_ms=18000 conn_ms=35 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=3/3/2/1 retries=0',
            cursor='straddle-2230',
        ))
        # 5 post-22:30 conditional 100 MB benchmark sessions (22:32:13 .. 22:33:16)
        for b_idx in range(5):
            j_lines.append(_jline(
                win_end + 133.0 + b_idx * 16.0,
                'cf_sess bytes_out=100305000 bytes_in=600 dur_ms=10500 conn_ms=45 wait_ms=0 srv=cloudflare_nodes/cf02 term=-- act=2/2/1/1 retries=0',
                cursor=f'post-bench-{b_idx}',
            ))
        # Malformed / non-session / other-backend audit lines inside [19:00, 22:30)
        j_lines.extend([
            'NOT_JSON_AT_ALL',
            json.dumps({'__REALTIME_TIMESTAMP': str(int((win_start + 10) * 1e6)), '__CURSOR': 'err-msg'}),
            _jline(win_start + 12, 'cf_sess bytes_out=500 bytes_in=100 dur_ms=50 conn_ms=10 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=++bad', cursor='err-ret'),
            _jline(win_start + 13, 'cf_sess bytes_out=NaN bytes_in=100 dur_ms=50 conn_ms=10 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=0', cursor='err-num'),
            _jline(win_start + 14, 'cf_sess bytes_out=-10 bytes_in=100 dur_ms=50 conn_ms=10 wait_ms=0 srv=cloudflare_nodes/cf01 term=-- act=1/1/1/1 retries=0', cursor='err-neg'),
            _jline(win_start + 15, 'cf_sess bytes_out=500 truncated_line', cursor='err-trunc'),
            _jline(win_start + 16, 'cf_sess bytes_out=500 bytes_in=100 dur_ms=50 conn_ms=10 wait_ms=0 srv=other_pool/s1 term=-- act=1/1/1/1 retries=0', cursor='other-bk'),
            _jline(win_start + 17, '[WARNING] (162) : Server cloudflare_nodes/cf01 is UP', cursor='info-1'),
        ])

        # 2s active windows including cross-19:00, strict interior, cross-22:30, and post-22:32 benchmark window
        ev_windows = [
            {'t': 'win', 's': win_start - 1.0, 'e': win_start + 1.0, 'b': 4_000_000, 'c': 1, 'r': 16.0, 'g': 'G-1'},
            {'t': 'win', 's': win_start + 100.0, 'e': win_start + 102.0, 'b': 20_000_000, 'c': 1, 'r': 80.0, 'g': 'G-1'},
            {'t': 'win', 's': win_end - 1.0, 'e': win_end + 1.0, 'b': 6_000_000, 'c': 1, 'r': 24.0, 'g': 'G-2'},
            {'t': 'win', 's': win_end + 122.0, 'e': win_end + 124.0, 'b': 25_000_000, 'c': 1, 'r': 100.0, 'g': 'G-2'},
        ]

        # Slice 1: Evening peak [19:00:00, 22:30:00)
        peak_slice = tm.slice_event_window(j_lines, ev_windows, win_start, win_end)
        self.assertEqual(peak_slice['sourceMode'], 'strict_event_time_slice')
        self.assertFalse(peak_slice['usesRollingBucketSummary'])

        pa = peak_slice['parseAuditAllInput']
        self.assertEqual(
            pa['rawEventsTotal'],
            pa['parsedSessOk'] + pa['dedupSkippedSessions'] + pa['parsedLifecycleOk']
            + pa['nonSessionInfoLines'] + pa['otherBackendSkipped'] + pa['parseFailedCount'],
        )
        self.assertEqual(pa['redispatchedSessions'], 20)
        self.assertEqual(pa['scTimeoutSessions'], 1)
        self.assertEqual(pa['dedupSkippedSessions'], 1)
        self.assertEqual(pa['otherBackendSkipped'], 1)
        self.assertEqual(pa['parseFailedCount'], 6)
        self.assertEqual(pa['parseFailReasons']['invalid_journal_json'], 1)
        self.assertEqual(pa['parseFailReasons']['missing_journal_message'], 1)
        self.assertEqual(pa['parseFailReasons']['malformed_retries'], 1)
        self.assertEqual(pa['parseFailReasons']['malformed_numeric_field'], 1)
        self.assertEqual(pa['parseFailReasons']['negative_bytes_or_duration'], 1)
        self.assertEqual(pa['parseFailReasons']['missing_or_truncated_fields'], 1)

        # In [19:00, 22:30), ONLY 21:59:46 (+1) and nat-large-1 closed; post-22:30 benchmarks MUST be excluded!
        sb = peak_slice['sessionBoundaryAudit']
        self.assertEqual(sb['inWindowClosedTotal'], 2)
        self.assertEqual(sb['crossWindowStartClosedCount'], 1)
        self.assertEqual(sb['straddlingWindowEndInFlightCount'], 1)
        self.assertEqual(sb['openedAtOrAfterWindowEndCount'], 5)
        self.assertEqual(peak_slice['closedSessionsSummary']['redispatchedSessions'], 1)
        self.assertEqual(peak_slice['closedSessionsSummary']['large10MBCount'], 1)

        # Cross-boundary 2s windows separately flagged
        wb = peak_slice['windowBoundaryAudit2s']
        self.assertEqual(wb['strictInteriorNonEmptyCount'], 1)
        self.assertEqual(wb['crossStartCount'], 1)
        self.assertEqual(wb['crossEndCount'], 1)
        self.assertEqual(wb['excludedPostWindowEndWins'], 1)
        self.assertEqual([w['boundary'] for w in wb['crossBoundaryWindows']], ['cross_start', 'cross_end'])

        # Slice 2: Full pre-freeze day [00:00:00, 22:30:00) includes all 20 +1/+2 records and 1 sC timeout!
        day_slice = tm.slice_event_window(j_lines, ev_windows, day_start, win_end)
        self.assertEqual(day_slice['closedSessionsSummary']['totalClosed'], 21)
        self.assertEqual(day_slice['closedSessionsSummary']['redispatchedSessions'], 20)
        self.assertEqual(day_slice['closedSessionsSummary']['scTimeoutSessions'], 1)
        self.assertEqual(day_slice['reloadCorrelation']['steadyState']['timeoutCount'], 1)
        self.assertEqual(day_slice['reloadCorrelation']['steadyState']['scTimeoutCount'], 1)


class UnifiedDownloadLedgerAndMutexTests(unittest.TestCase):
    def test_unified_download_ledger_all_categories_72h_retention_and_coverage_verification(self):
        with tempfile.TemporaryDirectory() as td:
            meas_dir = Path(td) / 'meas_leases'
            proxy_dir = Path(td) / 'proxy_state'
            t0 = 1798560000.0

            cf_busy.init_or_touch_ledger_source(
                meas_dir,
                host_scope='measurement',
                sources=('nsb-scan', 'hk-watch', 'retest', 'fault-check-403'),
                now_ts=t0 - 10.0,
            )
            cf_busy.init_or_touch_ledger_source(
                proxy_dir,
                host_scope='proxy',
                sources=('watchdog',),
                now_ts=t0 - 10.0,
            )

            # 1. Exceed old 96-record and 2-hour limits: advance a strictly monotonic simulated clock
            #    across >3.0 hours (>2h!) with 150 measurement records (>96!), 4 non-overlapping proxy records,
            #    and continuous 60s/120s heartbeats across all sources!
            cats = ('nsb-scan', 'hk-watch', 'retest', 'fault-check-403')
            proxy_cats = ('watchdog-direct', 'watchdog-retry', 'watchdog-backup', 'watchdog-proxy-verify')
            next_hb = t0 + 60.0
            for i in range(150):
                ts = t0 + i * 72.0  # spans >3.0 hours (> 2h!) and 150 records (> 96!)
                while next_hb <= ts:
                    cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=next_hb)
                    cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=next_hb)
                    next_hb += 60.0
                cat = cats[i % len(cats)]
                is_pre = (i == 37)
                dl_s = ts + 0.320
                dl_e = dl_s + (0.450 if is_pre else 2.400)
                te = dl_e + 0.030
                cf_busy.append_download_record(
                    meas_dir,
                    category=cat,
                    task_start_ts=ts,
                    task_end_ts=te,
                    download_start_ts=dl_s,
                    first_byte_ts=dl_s + 0.180,
                    download_end_ts=dl_e,
                    requested_bytes=50_000_000,
                    received_bytes=11_200_000 if is_pre else 50_000_000,
                    http_status=206,
                    exit_code=1 if is_pre else 0,
                    status='preempted' if is_pre else 'ok',
                    failure_reason='preempted_by_fault_priority' if is_pre else '',
                    preempted=is_pre,
                    endpoint=f'198.51.100.{(i % 40) + 1}:443',
                    generation=1798570253,
                    schedule_slot='2026-12-30 19:25',
                    round_index=(i % 3) + 1,
                    host_scope='measurement',
                )
                if 1 <= i <= 4:
                    pcat = proxy_cats[i - 1]
                    pts = ts + 25.0  # strictly disjoint from [ts, ts+2.75] and [ts+72, ts+74.75]
                    cf_busy.append_download_record(
                        proxy_dir,
                        category=pcat,
                        task_start_ts=pts,
                        task_end_ts=pts + 1.200,
                        download_start_ts=pts + 0.085,
                        first_byte_ts=pts + 0.210,
                        download_end_ts=pts + 1.180,
                        requested_bytes=4_000_000,
                        received_bytes=4_000_000,
                        http_status=200,
                        exit_code=0,
                        status='ok',
                        endpoint='203.0.113.9:443',
                        slot_name='cf01',
                        generation=1798570253,
                        host_scope='proxy',
                    )

            win_s, win_e = t0 + 50.0, t0 + 10850.0
            while next_hb <= win_e + 1.0:
                cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=next_hb)
                cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=next_hb)
                next_hb += 60.0
            cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=win_e + 1.0)
            cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=win_e + 1.0)

            meas_recs, meas_meta = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            proxy_recs, proxy_meta = cf_busy.read_download_ledger(proxy_dir, host_scope='proxy')
            self.assertEqual(len(meas_recs), 150)
            self.assertEqual(len(proxy_recs), 4)
            # Raw IP and raw numeric generation must NEVER appear in ledger JSONL
            raw_jsonl = (meas_dir / cf_busy.LEDGER_FILE).read_text() + (proxy_dir / cf_busy.LEDGER_FILE).read_text()
            self.assertNotIn('198.51.100.', raw_jsonl)
            self.assertNotIn('203.0.113.', raw_jsonl)
            self.assertNotIn('1798570253', raw_jsonl)

            cov_m = cf_busy.merge_and_verify_ledger_coverage(meas_recs, meas_meta, win_s, win_e, snapshot_captured_ts=win_e + 5.0)
            cov_p = cf_busy.merge_and_verify_ledger_coverage(proxy_recs, proxy_meta, win_s, win_e, snapshot_captured_ts=win_e + 5.0)
            self.assertTrue(cov_m['coverageVerified'], cov_m)
            self.assertTrue(cov_p['coverageVerified'], cov_p)

            ov_ok = cf_busy.audit_cross_ledger_overlaps(meas_recs + proxy_recs, [cov_m, cov_p])
            self.assertTrue(ov_ok['allCoverageVerified'])
            self.assertTrue(ov_ok['zeroActualOverlapClaimAllowed'])
            self.assertTrue(ov_ok['zeroUnhandledOverlapClaimAllowed'])
            self.assertEqual(ov_ok['verdict'], 'zero_actual_download_overlap_verified')

            # 3. Simulate missing sequence gap (e.g. seq #12 lost to unarchived ring wrap) -> MUST refuse zero-overlap claim!
            gapped = [r for r in meas_recs if r['seq'] != 12]
            cov_gap = cf_busy.merge_and_verify_ledger_coverage(gapped, meas_meta, win_s, win_e, snapshot_captured_ts=win_e + 5.0)
            self.assertFalse(cov_gap['coverageVerified'])
            self.assertEqual(cov_gap['missingSeqSample'], [12])
            ov_gap = cf_busy.audit_cross_ledger_overlaps(gapped + proxy_recs, [cov_gap, cov_p])
            self.assertFalse(ov_gap['zeroOverlapClaimAllowed'])
            self.assertFalse(ov_gap['zeroUnhandledOverlapClaimAllowed'])
            self.assertEqual(ov_gap['verdict'], 'insufficient_coverage_cannot_claim_zero_overlap')

    def test_p0_cross_ledger_shared_exit_nsb_100_110_and_watchdog_103_106_detects_3s_overlap(self):
        """Astra P0 regression: nsb-scan [100, 110]s and watchdog [103, 106]s share the mobile broadband exit
        and MUST be reported as 3.0s actual cross-device bandwidth contention (distinguishing policy permission
        from real bandwidth contention, never hiding cross-device overlap)."""
        with tempfile.TemporaryDirectory() as td:
            meas_dir = Path(td) / 'meas'
            proxy_dir = Path(td) / 'proxy'
            cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=50.0)
            cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=50.0)

            # Case 1: Exact Astra example — primary nsb-scan 100..110s vs watchdog-direct 103..106s -> 3.0s overlap!
            cf_busy.append_download_record(
                meas_dir,
                category='nsb-scan',
                task_start_ts=99.5,
                task_end_ts=110.2,
                download_start_ts=100.0,
                first_byte_ts=100.3,
                download_end_ts=110.0,
                requested_bytes=50_000_000,
                received_bytes=50_000_000,
                http_status=206,
                status='ok',
                endpoint='198.51.100.11:443',
                generation=1798630938,
                host_scope='measurement',
            )
            cf_busy.append_download_record(
                proxy_dir,
                category='watchdog-direct',
                task_start_ts=102.8,
                task_end_ts=106.1,
                download_start_ts=103.0,
                first_byte_ts=103.2,
                download_end_ts=106.0,
                requested_bytes=4_000_000,
                received_bytes=4_000_000,
                http_status=200,
                status='ok',
                endpoint='203.0.113.21:443',
                slot_name='cf01',
                generation=1798630938,
                host_scope='proxy',
            )
            # Case 2: hk-watch 200..208s vs watchdog-retry 205..209s -> 3.0s overlap!
            cf_busy.append_download_record(
                meas_dir,
                category='hk-watch',
                task_start_ts=199.8,
                task_end_ts=208.1,
                download_start_ts=200.0,
                download_end_ts=208.0,
                requested_bytes=50_000_000,
                received_bytes=50_000_000,
                http_status=206,
                status='ok',
                endpoint='198.51.100.12:443',
                generation=1798630938,
                host_scope='measurement',
            )
            cf_busy.append_download_record(
                proxy_dir,
                category='watchdog-retry',
                task_start_ts=204.9,
                task_end_ts=209.1,
                download_start_ts=205.0,
                download_end_ts=209.0,
                requested_bytes=4_000_000,
                received_bytes=4_000_000,
                http_status=200,
                status='ok',
                endpoint='203.0.113.22:443',
                slot_name='cf02',
                generation=1798630938,
                host_scope='proxy',
            )
            # Case 3: retest 300..305s vs watchdog-backup 303..307s -> 2.0s overlap!
            cf_busy.append_download_record(
                meas_dir,
                category='retest',
                task_start_ts=299.8,
                task_end_ts=305.1,
                download_start_ts=300.0,
                download_end_ts=305.0,
                requested_bytes=20_000_000,
                received_bytes=20_000_000,
                http_status=206,
                status='ok',
                endpoint='198.51.100.13:443',
                generation=1798630938,
                host_scope='measurement',
            )
            cf_busy.append_download_record(
                proxy_dir,
                category='watchdog-backup',
                task_start_ts=302.9,
                task_end_ts=307.1,
                download_start_ts=303.0,
                download_end_ts=307.0,
                requested_bytes=4_000_000,
                received_bytes=4_000_000,
                http_status=200,
                status='ok',
                endpoint='203.0.113.23:443',
                slot_name='cfbk01',
                generation=1798630938,
                host_scope='proxy',
            )

            cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=320.0)
            cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=320.0)
            m_recs, m_meta = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            p_recs, p_meta = cf_busy.read_download_ledger(proxy_dir, host_scope='proxy')
            cov_m = cf_busy.merge_and_verify_ledger_coverage(m_recs, m_meta, 80.0, 315.0, snapshot_captured_ts=320.0)
            cov_p = cf_busy.merge_and_verify_ledger_coverage(p_recs, p_meta, 80.0, 315.0, snapshot_captured_ts=320.0)
            self.assertTrue(cov_m['coverageVerified'], cov_m)
            self.assertTrue(cov_p['coverageVerified'], cov_p)

            audit = cf_busy.audit_cross_ledger_overlaps(m_recs + p_recs, [cov_m, cov_p])
            self.assertTrue(audit['allCoverageVerified'])
            self.assertEqual(audit['actualDownloadOverlapsTotal'], 3)
            self.assertEqual(audit['crossDeviceOverlapsCount'], 3)
            self.assertEqual(audit['policyPermittedFaultContentionCount'], 3)
            self.assertEqual(audit['unmitigatedBandwidthContentionCount'], 3)
            self.assertAlmostEqual(audit['downloadOverlaps'][0]['overlapSec'], 3.0, places=4)
            self.assertTrue(audit['downloadOverlaps'][0]['crossDevice'])
            self.assertTrue(audit['downloadOverlaps'][0]['sharedExitBandwidthContention'])
            self.assertEqual(audit['downloadOverlaps'][0]['policyClass'], 'fault_priority_allowed_preemption')
            self.assertTrue(audit['downloadOverlaps'][0]['faultPriorityPermittedByPolicy'])
            self.assertTrue(audit['downloadOverlaps'][0]['unmitigatedBandwidthContention'])
            self.assertAlmostEqual(audit['totalOverlapSeconds'], 8.0, places=4)
            self.assertFalse(audit['zeroOverlapClaimAllowed'])
            self.assertFalse(audit['zeroActualOverlapClaimAllowed'])
            self.assertFalse(audit['zeroUnhandledOverlapClaimAllowed'])
            self.assertEqual(audit['verdict'], 'actual_bandwidth_contention_detected')

    def test_p0_nonexistent_ledger_missing_sources_stale_watermark_and_unknown_state_reject_coverage(self):
        """Astra P0 regression: nonexistent ledger/meta, late collector start, stale watermark,
        unregistered required source, or missing host scope MUST return coverageVerified=False
        and forbid claiming zero overlap."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Completely non-existent ledger & meta directory -> MUST return coverageVerified=False!
            missing_dir = root / 'never_created'
            recs0, meta0 = cf_busy.read_download_ledger(missing_dir, host_scope='proxy')
            cov0 = cf_busy.merge_and_verify_ledger_coverage(recs0, meta0, 100.0, 200.0, snapshot_captured_ts=205.0)
            self.assertFalse(cov0['coverageVerified'], cov0)
            self.assertIn('ledger_or_meta_missing_or_uninitialized', cov0['coverageFailReasons'])
            ov0 = cf_busy.audit_cross_ledger_overlaps([], [cov0])
            self.assertFalse(ov0['allCoverageVerified'])
            self.assertFalse(ov0['zeroOverlapClaimAllowed'])
            self.assertFalse(ov0['zeroUnhandledOverlapClaimAllowed'])

            # 2. Initialized AFTER window_start (started at 120 > window_start 100) -> coverageVerified=False!
            late_dir = root / 'late_start'
            cf_busy.init_or_touch_ledger_source(late_dir, host_scope='proxy', now_ts=120.0)
            cf_busy.init_or_touch_ledger_source(late_dir, host_scope='proxy', now_ts=210.0)
            recs_l, meta_l = cf_busy.read_download_ledger(late_dir, host_scope='proxy')
            cov_late = cf_busy.merge_and_verify_ledger_coverage(recs_l, meta_l, 100.0, 200.0, snapshot_captured_ts=215.0)
            self.assertFalse(cov_late['coverageVerified'])
            self.assertIn('collector_started_after_window_start_or_unknown', cov_late['coverageFailReasons'])

            # 3. Stale watermark (watermark 180 < window_end 200) -> coverageVerified=False!
            stale_dir = root / 'stale_wm'
            cf_busy.init_or_touch_ledger_source(stale_dir, host_scope='proxy', now_ts=90.0)
            cf_busy.init_or_touch_ledger_source(stale_dir, host_scope='proxy', now_ts=180.0)
            recs_s, meta_s = cf_busy.read_download_ledger(stale_dir, host_scope='proxy')
            cov_stale = cf_busy.merge_and_verify_ledger_coverage(recs_s, meta_s, 100.0, 200.0, snapshot_captured_ts=215.0)
            self.assertFalse(cov_stale['coverageVerified'])
            self.assertIn('watermark_below_window_end_or_unknown', cov_stale['coverageFailReasons'])

            # 4. Missing required source on measurement ('hk-watch' omitted) -> coverageVerified=False!
            partial_src_dir = root / 'partial_sources'
            cf_busy.init_or_touch_ledger_source(
                partial_src_dir,
                host_scope='measurement',
                sources=('nsb-scan', 'retest', 'fault-check-403'),
                now_ts=90.0,
            )
            cf_busy.init_or_touch_ledger_source(
                partial_src_dir,
                host_scope='measurement',
                sources=('nsb-scan', 'retest', 'fault-check-403'),
                now_ts=210.0,
            )
            recs_ps, meta_ps = cf_busy.read_download_ledger(partial_src_dir, host_scope='measurement')
            cov_ps = cf_busy.merge_and_verify_ledger_coverage(recs_ps, meta_ps, 100.0, 200.0, snapshot_captured_ts=215.0)
            self.assertFalse(cov_ps['coverageVerified'])
            self.assertIn('hk-watch:unregistered', cov_ps['missingOrLateSources'])

            # 5. Valid measurement coverage alone WITHOUT proxy coverage -> audit_cross_ledger_overlaps rejects zero-overlap!
            cf_busy.init_or_touch_ledger_source(partial_src_dir, host_scope='measurement', sources=('hk-watch',), now_ts=85.0)
            cf_busy.init_or_touch_ledger_source(partial_src_dir, host_scope='measurement', sources=('hk-watch',), now_ts=212.0)
            recs_m_ok, meta_m_ok = cf_busy.read_download_ledger(partial_src_dir, host_scope='measurement')
            cov_m_ok = cf_busy.merge_and_verify_ledger_coverage(recs_m_ok, meta_m_ok, 100.0, 200.0, snapshot_captured_ts=215.0)
            self.assertTrue(cov_m_ok['coverageVerified'], cov_m_ok)
            ov_one_host = cf_busy.audit_cross_ledger_overlaps(recs_m_ok, [cov_m_ok])
            self.assertFalse(ov_one_host['allCoverageVerified'])
            self.assertEqual(ov_one_host['missingHostScopes'], ['proxy'])
            self.assertFalse(ov_one_host['zeroOverlapClaimAllowed'])

    def test_p0_crash_meta_lag_duplicate_seq_conflict_lock_timeout_concurrency_and_fault_nonblocking(self):
        """Astra P0 regression: multi-process concurrency, post-append/pre-meta crash recovery without duplicate seq,
        torn trailing write recovery, content-differing duplicate seq anomaly detection, and lock-timeout refusal
        without blocking fault protection."""
        import fcntl as _fcntl
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as td:
            ldir = Path(td) / 'crash_lab'
            cf_busy.init_or_touch_ledger_source(ldir, host_scope='proxy', now_ts=90.0)

            # 1. Concurrent appends (8 threads x 4 records = 32 records) -> contiguous unique seq 1..32
            def _worker(idx: int):
                for k in range(4):
                    ts = 100.0 + idx * 5.0 + k
                    cf_busy.append_download_record(
                        ldir,
                        category='watchdog-direct',
                        task_start_ts=ts,
                        task_end_ts=ts + 0.4,
                        download_start_ts=ts + 0.05,
                        download_end_ts=ts + 0.38,
                        requested_bytes=4_000_000,
                        received_bytes=4_000_000,
                        http_status=200,
                        status='ok',
                        endpoint=f'198.51.100.{idx + 1}:443',
                        host_scope='proxy',
                    )

            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_worker, range(8)))

            recs32, meta32 = cf_busy.read_download_ledger(ldir, host_scope='proxy')
            self.assertEqual(len(recs32), 32)
            self.assertEqual([r['seq'] for r in recs32], list(range(1, 33)))
            self.assertEqual(meta32['lastSeq'], 32)

            # 2. Simulate crash AFTER appending seq=33 to download-ledger.jsonl BEFORE updating download-ledger-meta.json!
            lag_rec = {
                'schema': 1,
                'seq': 33,
                'prevHash': meta32['lastHash'],
                'recordHash': '',
                'hostScope': 'proxy',
                'category': 'watchdog-retry',
                'roundIndex': 1,
                'taskStartTs': 200.0,
                'taskEndTs': 200.8,
                'downloadStartTs': 200.1,
                'firstByteTs': 200.2,
                'downloadEndTs': 200.78,
                'requestedBytes': 4_000_000,
                'receivedBytes': 4_000_000,
                'httpStatus': 200,
                'exitCode': 0,
                'status': 'ok',
                'failureReason': '',
                'preempted': False,
                'anonEndpoint': cf_busy.anon_endpoint('198.51.100.99:443'),
                'slotName': 'cf01',
                'anonGen': cf_busy.anon_generation(1798638745),
                'scheduleSlot': '',
            }
            lag_rec['recordHash'] = cf_busy.compute_ledger_record_hash(lag_rec)
            with (ldir / cf_busy.LEDGER_FILE).open('ab') as f:
                f.write((json.dumps(lag_rec, separators=(',', ':')) + '\n').encode('utf-8'))
            # meta.json still says lastSeq == 32! Next append MUST recover seq=33 and assign seq=34!
            rec34 = cf_busy.append_download_record(
                ldir,
                category='watchdog-backup',
                task_start_ts=205.0,
                task_end_ts=205.9,
                download_start_ts=205.1,
                download_end_ts=205.88,
                requested_bytes=4_000_000,
                received_bytes=4_000_000,
                http_status=200,
                status='ok',
                endpoint='198.51.100.100:443',
                host_scope='proxy',
            )
            self.assertEqual(rec34['seq'], 34)
            recs34, meta34 = cf_busy.read_download_ledger(ldir, host_scope='proxy')
            self.assertEqual([r['seq'] for r in recs34], list(range(1, 35)))
            self.assertGreaterEqual(meta34['recoveredMetaLagCount'], 1)
            self.assertTrue(meta34['collectorHealthy'])

            # 3. Torn partial trailing write (SIGKILL mid-write without '\n') -> truncated cleanly, next gets seq=35
            with (ldir / cf_busy.LEDGER_FILE).open('ab') as f:
                f.write(b'{"schema":1,"seq":35,"prevHash":"half_written_broken_json')
            rec35 = cf_busy.append_download_record(
                ldir,
                category='watchdog-direct',
                task_start_ts=210.0,
                task_end_ts=210.5,
                download_start_ts=210.1,
                download_end_ts=210.48,
                requested_bytes=4_000_000,
                received_bytes=4_000_000,
                http_status=200,
                status='ok',
                endpoint='198.51.100.101:443',
                host_scope='proxy',
            )
            self.assertEqual(rec35['seq'], 35)
            cf_busy.init_or_touch_ledger_source(ldir, host_scope='proxy', now_ts=220.0)
            recs35, meta35 = cf_busy.read_download_ledger(ldir, host_scope='proxy')
            cov35 = cf_busy.merge_and_verify_ledger_coverage(recs35, meta35, 95.0, 215.0, snapshot_captured_ts=220.0)
            self.assertTrue(cov35['coverageVerified'], cov35)

            # 4. Content-differing duplicate seq in snapshot merge MUST fail coverageVerified!
            tampered_dup = dict(recs35[9], receivedBytes=1_234_567)
            tampered_dup['recordHash'] = cf_busy.compute_ledger_record_hash(tampered_dup)
            cov_dup = cf_busy.merge_and_verify_ledger_coverage(recs35 + [tampered_dup], meta35, 95.0, 215.0, snapshot_captured_ts=220.0)
            self.assertFalse(cov_dup['coverageVerified'])
            self.assertEqual(cov_dup['duplicateSeqConflictSeqs'], [10])
            self.assertIn('duplicate_seq_content_conflict', cov_dup['coverageFailReasons'])

            # 5. Lock timeout MUST NOT enter critical section unlocked, MUST record anomaly sidecar,
            #    AND non_blocking_fault_safe=True MUST NOT block fault protection!
            lock_fd = os.open(str(ldir / cf_busy.ARBITRATOR_LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o644)
            _fcntl.flock(lock_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            size_before = (ldir / cf_busy.LEDGER_FILE).stat().st_size
            try:
                with self.assertRaises(cf_busy.LedgerLockTimeoutError):
                    cf_busy.append_download_record(
                        ldir,
                        category='watchdog-direct',
                        task_start_ts=221.0,
                        task_end_ts=221.5,
                        requested_bytes=4_000_000,
                        received_bytes=4_000_000,
                        http_status=200,
                        status='ok',
                        host_scope='proxy',
                        lock_wait=0.04,
                    )
                self.assertEqual((ldir / cf_busy.LEDGER_FILE).stat().st_size, size_before)

                t_nb0 = time.monotonic()
                nb_res = cf_busy.append_download_record(
                    ldir,
                    category='watchdog-direct',
                    task_start_ts=222.0,
                    task_end_ts=222.4,
                    requested_bytes=4_000_000,
                    received_bytes=4_000_000,
                    http_status=200,
                    status='ok',
                    host_scope='proxy',
                    lock_wait=0.04,
                    non_blocking_fault_safe=True,
                )
                t_nb_ms = (time.monotonic() - t_nb0) * 1000.0
                self.assertIsNone(nb_res)
                self.assertLess(t_nb_ms, 250.0)
                self.assertEqual((ldir / cf_busy.LEDGER_FILE).stat().st_size, size_before)
            finally:
                _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
                os.close(lock_fd)

            # Because a record was dropped during lock timeout, sidecar MUST block coverageVerified=True!
            recs_after_to, meta_after_to = cf_busy.read_download_ledger(ldir, host_scope='proxy')
            cov_after_to = cf_busy.merge_and_verify_ledger_coverage(recs_after_to, meta_after_to, 95.0, 215.0, snapshot_captured_ts=225.0)
            self.assertFalse(cov_after_to['coverageVerified'])
            self.assertIn('collector_unhealthy_or_anomaly_recorded', cov_after_to['coverageFailReasons'])

    def test_p1_controlled_probe_fail_closed_on_observer_failures_real_cli_and_watchdog_check_deps(self):
        """Astra P1 regression: controlled probe fails closed (skips/auto-aborts/invalidates) on empty observer,
        observer exception, stale observedAt, or ledger read failure; tests real CLI entrypoints for
        cf_controlled_probe.py, cf-haproxy-watchdog --check-deps (including missing cf_busy detection),
        and cf-haproxy-telemetry --freeze-slice."""
        if not shutil.which('curl'):
            self.skipTest('curl binary required')

        target_size = 1_200_000
        mid_stream_evt = threading.Event()

        class SlowRangeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(206)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Range', f'bytes 0-{target_size - 1}/{target_size * 2}')
                self.send_header('Content-Length', str(target_size))
                self.end_headers()
                blk = b'Z' * 100_000
                sent = 0
                try:
                    while sent < target_size:
                        self.wfile.write(blk)
                        self.wfile.flush()
                        sent += len(blk)
                        if sent >= 300_000:
                            mid_stream_evt.set()
                        REAL_SLEEP(0.02)
                except OSError:
                    return

        httpd = socketserver.ThreadingTCPServer(('127.0.0.1', 0), SlowRangeHandler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = f'http://127.0.0.1:{port}/range.bin'

            # 1. Observer returns empty dict {} -> MUST skip with 0 clean runs!
            c1 = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l1',
                observer_fn=lambda: {},
                fetch_new_ledger_records_fn=lambda _p, _m: [],
                url=url,
                requested_bytes=target_size,
                target_clean_runs=1,
                max_untrusted_polls=2,
                poll_interval_sec=0.02,
                sleep_fn=lambda _s: None,
            )
            r1 = c1.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertFalse(r1['executed'])
            self.assertEqual(r1['cleanCompleted100MBCount'], 0)
            self.assertIn('skipped_untrusted_state:observer_empty_state', r1['stopReason'])

            # 2. Observer returns stale observedAt (now - 12s) -> MUST skip with 0 clean runs!
            c2 = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l2',
                observer_fn=lambda: {
                    'ok': True, 'observedAt': time.time() - 12.0,
                    'watchdogActive': False, 'updaterActive': False, 'measurementBusy': False,
                    'proxyLedgerReadable': True, 'measLedgerReadable': True,
                    'proxyLedgerSeq': 1, 'measLedgerSeq': 1,
                },
                fetch_new_ledger_records_fn=lambda _p, _m: [],
                url=url,
                requested_bytes=target_size,
                target_clean_runs=1,
                max_untrusted_polls=2,
                max_observer_age_sec=3.0,
                poll_interval_sec=0.02,
                sleep_fn=lambda _s: None,
            )
            r2 = c2.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertFalse(r2['executed'])
            self.assertEqual(r2['cleanCompleted100MBCount'], 0)
            self.assertIn('observer_stale', r2['stopReason'])

            # 3. Observer raises exception mid-transfer -> real curl auto-aborted & marked aborted_untrusted_state!
            mid_stream_evt.clear()
            fail_obs_now = [False]

            def _flip_obs_fail():
                if mid_stream_evt.wait(timeout=3.0):
                    fail_obs_now[0] = True

            threading.Thread(target=_flip_obs_fail, daemon=True).start()

            def _trusted_obs_snap(ts_now: float | None = None) -> dict:
                now_v = time.time() if ts_now is None else ts_now
                return {
                    'ok': True, 'observedAt': now_v,
                    'watchdogBeaconPresent': True, 'watchdogBeaconFresh': True,
                    'updaterStateKnown': True, 'linkRateKnown': True, 'linkDeltaBytes1s': 0.0,
                    'watchdogActive': False, 'updaterActive': False, 'measurementBusy': False,
                    'proxyLedgerReadable': True, 'measLedgerReadable': True,
                    'proxyLedgerHealthy': True, 'measLedgerHealthy': True,
                    'proxyLedgerWatermarkTs': now_v, 'measLedgerWatermarkTs': now_v,
                    'proxyLedgerSeq': 1, 'measLedgerSeq': 1,
                }

            def _flaky_obs():
                if fail_obs_now[0]:
                    raise RuntimeError('ssh_observer_connection_lost')
                return _trusted_obs_snap()

            c3 = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l3',
                observer_fn=_flaky_obs,
                fetch_new_ledger_records_fn=lambda _p, _m: [],
                url=url,
                requested_bytes=target_size,
                target_clean_runs=1,
                timer_cushion_sec=1.0,
                poll_interval_sec=0.025,
            )
            r3 = c3.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertEqual(r3['cleanCompleted100MBCount'], 0)
            self.assertEqual(r3['untrustedAbortedOrSkippedCount'], 1)
            self.assertEqual(r3['untrustedAttempts'][0]['status'], 'aborted_untrusted_state')
            self.assertFalse(r3['untrustedAttempts'][0]['validCleanAttempt'])

            # 4. Post-run ledger read failure after complete HTTP 206 download -> MUST invalidate sample!
            def _broken_fetch(_p, _m):
                raise OSError('remote_ledger_read_failed')

            c4 = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l4',
                observer_fn=_trusted_obs_snap,
                fetch_new_ledger_records_fn=_broken_fetch,
                url=url,
                requested_bytes=target_size,
                target_clean_runs=1,
                timer_cushion_sec=1.0,
                poll_interval_sec=0.05,
            )
            r4 = c4.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertEqual(r4['cleanCompleted100MBCount'], 0)
            self.assertEqual(r4['untrustedAbortedOrSkippedCount'], 1)
            self.assertEqual(r4['untrustedAttempts'][0]['status'], 'invalidated_untrusted_state')
            self.assertIn('ledger_fetch_exception', r4['untrustedAttempts'][0]['failureReason'])

            # 5. Real CLI entrypoints verification (--check-deps, --freeze-slice, and cf_controlled_probe.py CLI)
            ops_dir = Path(__file__).resolve().parent
            p_wd_deps = subprocess.run(
                [sys.executable, str(ops_dir / 'cf-haproxy-watchdog'), '--check-deps'],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(p_wd_deps.returncode, 0, p_wd_deps.stderr)
            self.assertTrue(json.loads(p_wd_deps.stdout)['ok'])

            # Isolated copy of cf-haproxy-watchdog WITHOUT cf_busy.py -> --check-deps MUST exit 1 (never silent!)
            no_busy_dir = root / 'no_cf_busy_sbin'
            no_busy_dir.mkdir()
            for fname in ('cf-haproxy-watchdog', 'cf_stability.py', 'cf_challenge.py'):
                txt = (ops_dir / fname).read_text(encoding='utf-8')
                if fname == 'cf-haproxy-watchdog':
                    txt = txt.replace('/usr/local/sbin', '/nonexistent-a').replace('/usr/local/libexec', '/nonexistent-b')
                (no_busy_dir / fname).write_text(txt, encoding='utf-8')
            p_wd_missing = subprocess.run(
                [sys.executable, str(no_busy_dir / 'cf-haproxy-watchdog'), '--check-deps'],
                capture_output=True, text=True, timeout=10,
                env={k: v for k, v in os.environ.items() if k != 'PYTHONPATH'},
            )
            self.assertEqual(p_wd_missing.returncode, 1)
            self.assertFalse(json.loads(p_wd_missing.stdout)['ok'])

            # Real cf-haproxy-telemetry --freeze-slice CLI check with documented flags
            j_tmp = root / 'sample_journal.json'
            j_tmp.write_text(_jline(1798639186.180, REAL_20_REDISPATCH_RECORDS_20261230[-1][1], cursor='cli-c1') + '\n', encoding='utf-8')
            p_slice_cli = subprocess.run(
                [
                    sys.executable, str(ops_dir / 'cf-haproxy-telemetry'),
                    '--freeze-slice',
                    '--journal-json', str(j_tmp),
                    '--start', '1798628400',
                    '--end', '1798641000',
                ],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(p_slice_cli.returncode, 0, p_slice_cli.stderr)
            slice_cli_doc = json.loads(p_slice_cli.stdout)
            self.assertEqual(slice_cli_doc['closedSessionsSummary']['totalClosed'], 1)
            self.assertEqual(slice_cli_doc['closedSessionsSummary']['redispatchedSessions'], 1)

            # Real cf_controlled_probe.py CLI: missing proxy ledger fails closed (exit 3), initialized dual ledgers succeed (exit 0)!
            cli_fail = subprocess.run(
                [
                    sys.executable, str(ops_dir / 'cf_controlled_probe.py'),
                    '--ledger-dir', str(root / 'cli_ledger_bad'),
                    '--proxy-state-dir', str(root / 'nonexistent_proxy'),
                    '--meas-lease-dir', str(root / 'nonexistent_meas'),
                    '--url', url,
                    '--bytes', str(target_size),
                    '--runs', '1',
                    '--window-sec', '6',
                    '--min-run-sec', '1',
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(cli_fail.returncode, 3, cli_fail.stdout + cli_fail.stderr)
            self.assertEqual(json.loads(cli_fail.stdout)['cleanCompleted100MBCount'], 0)

            p_ok_dir = root / 'cli_proxy_ok'
            m_ok_dir = root / 'cli_meas_ok'
            now_cli = time.time() - 1.0
            cf_busy.init_or_touch_ledger_source(p_ok_dir, host_scope='proxy', now_ts=now_cli)
            cf_busy.clear_watchdog_active(p_ok_dir, 'cli-idle-beacon', now=now_cli)
            (p_ok_dir / 'proc_net_dev').write_text(
                'Inter-|   Receive                                                |  Transmit\n'
                ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
                '    lo:   10000      50    0    0    0     0          0         0    10000      50    0    0    0     0       0          0\n'
                '  eth0:  500000     400    0    0    0     0          0         0   250000     300    0    0    0     0       0          0\n',
                encoding='utf-8',
            )
            cf_busy.init_or_touch_ledger_source(m_ok_dir, host_scope='measurement', now_ts=now_cli)
            cli_ok = subprocess.run(
                [
                    sys.executable, str(ops_dir / 'cf_controlled_probe.py'),
                    '--ledger-dir', str(root / 'cli_ledger_ok'),
                    '--proxy-state-dir', str(p_ok_dir),
                    '--meas-lease-dir', str(m_ok_dir),
                    '--url', url,
                    '--bytes', str(target_size),
                    '--runs', '1',
                    '--window-sec', '8',
                    '--min-run-sec', '1',
                    '--timer-cushion-sec', '1',
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stdout + cli_ok.stderr)
            self.assertEqual(json.loads(cli_ok.stdout)['cleanCompleted100MBCount'], 1)

    def test_controlled_probe_mutex_timer_cushion_and_2232_watchdog_conflict_real_curl_auto_abort(self):
        if not shutil.which('curl'):
            self.skipTest('curl binary required')

        # 1. Verify pre-run watchdog timer cushion blocks starting when watchdog tick is due in 3.5s (22:32:00..22:32:03.55)
        now_ref = 1798641120.200  # 22:32:00.200 CST
        danger, rsn = cf_controlled_probe.is_in_watchdog_timer_danger_zone(
            {'watchdogActive': False, 'nextWatchdogTimerTs': 1798641123.550, 'linkDeltaBytes1s': 1000},
            now_ref,
            min_cushion_sec=18.0,
        )
        self.assertTrue(danger)
        self.assertIn('watchdog_timer_imminent', rsn)

        # 2. Real local HTTP 206 Range server pacing 2,000,000 bytes over ~0.45s so real curl can be auto-aborted mid-stream
        target_size = 2_000_000
        first_chunk_sent = threading.Event()
        req_counter = [0]

        class PacedRangeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                req_counter[0] += 1
                call_no = req_counter[0]
                self.send_response(206)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Range', f'bytes 0-{target_size - 1}/{target_size * 2}')
                self.send_header('Content-Length', str(target_size))
                self.end_headers()
                chunk = b'A' * 100_000
                sent = 0
                try:
                    while sent < target_size:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        sent += len(chunk)
                        if call_no == 1 and sent >= 400_000:
                            first_chunk_sent.set()
                        REAL_SLEEP(0.022 if call_no == 1 else 0.004)
                except OSError:
                    return

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proxy_dir = root / 'proxy'
            meas_dir = root / 'meas'
            client_ledger_dir = root / 'client_ledger'
            proxy_dir.mkdir()
            meas_dir.mkdir()
            client_ledger_dir.mkdir()

            t_bench_init = time.time() - 2.0
            cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=t_bench_init)
            cf_busy.clear_watchdog_active(proxy_dir, 'wd-idle-init', now=t_bench_init)
            (proxy_dir / 'proc_net_dev').write_text(
                'Inter-|   Receive                                                |  Transmit\n'
                ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
                '    lo:   10000      50    0    0    0     0          0         0    10000      50    0    0    0     0       0          0\n'
                '  eth0:  800000     600    0    0    0     0          0         0   400000     450    0    0    0     0       0          0\n',
                encoding='utf-8',
            )
            cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=t_bench_init)
            cf_busy.init_or_touch_ledger_source(client_ledger_dir, host_scope='client-controlled', now_ts=t_bench_init)

            httpd = socketserver.ThreadingTCPServer(('127.0.0.1', 0), PacedRangeHandler)
            httpd.daemon_threads = True
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
            self.addCleanup(httpd.server_close)
            self.addCleanup(httpd.shutdown)

            # Background thread simulates 22:32:03.55 watchdog firing WITHOUT waiting for controlled probe (0ms delay!)
            watchdog_delay_ms = [None]

            def trigger_watchdog_mid_probe():
                if first_chunk_sent.wait(timeout=3.0):
                    t_fire = time.time()
                    cf_busy.set_watchdog_active(proxy_dir, 'wd-223203', ttl=30.0)
                    watchdog_delay_ms[0] = round((time.time() - t_fire) * 1000.0, 2)
                    cf_busy.append_download_record(
                        proxy_dir,
                        category='watchdog-direct',
                        task_start_ts=t_fire,
                        task_end_ts=t_fire + 0.12,
                        download_start_ts=t_fire + 0.01,
                        download_end_ts=t_fire + 0.12,
                        requested_bytes=4_000_000,
                        received_bytes=4_000_000,
                        http_status=200,
                        status='ok',
                        endpoint='198.51.100.8:443',
                        slot_name='cf01',
                        generation=1798638745,
                        host_scope='proxy',
                    )
                    REAL_SLEEP(0.18)
                    cf_busy.clear_watchdog_active(proxy_dir, 'wd-223203')

            threading.Thread(target=trigger_watchdog_mid_probe, daemon=True).start()

            observer, fetch_new = cf_controlled_probe.make_filesystem_dual_host_observer(proxy_dir, meas_dir)

            coord = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=client_ledger_dir,
                observer_fn=observer,
                fetch_new_ledger_records_fn=fetch_new,
                url=f'http://127.0.0.1:{port}/range.bin',
                requested_bytes=target_size,
                target_clean_runs=2,
                max_conflict_retries=2,
                timer_cushion_sec=5.0,
                poll_interval_sec=0.03,
                generation=1798638745,
                sleep_fn=lambda s: REAL_SLEEP(min(0.05, s)),
            )
            res = coord.run_window(window_end_ts=time.time() + 15.0, min_run_sec=1.0)

            # Watchdog started immediately without blocking (< 25ms local file write)
            self.assertIsNotNone(watchdog_delay_ms[0])
            self.assertLess(watchdog_delay_ms[0], 25.0)
            # First attempt MUST be auto-aborted mid-stream with partial bytes captured; 2 clean runs then succeed!
            self.assertEqual(res['conflictAbortedOrInvalidatedCount'], 1)
            self.assertEqual(res['cleanCompleted100MBCount'], 2)
            aborted_run = res['conflictAbortedAttempts'][0]
            self.assertEqual(aborted_run['status'], 'aborted_conflict')
            self.assertGreater(aborted_run['receivedBytes'], 0)
            self.assertLess(aborted_run['receivedBytes'], target_size)

            t_bench_end = time.time() + 0.5
            cf_busy.init_or_touch_ledger_source(proxy_dir, host_scope='proxy', now_ts=t_bench_end)
            cf_busy.init_or_touch_ledger_source(meas_dir, host_scope='measurement', now_ts=t_bench_end)
            cf_busy.init_or_touch_ledger_source(client_ledger_dir, host_scope='client-controlled', now_ts=t_bench_end)

            c_recs, c_meta = cf_busy.read_download_ledger(client_ledger_dir, host_scope='client-controlled')
            self.assertEqual(len(c_recs), 3)
            self.assertEqual([r['status'] for r in c_recs], ['aborted_conflict', 'ok', 'ok'])
            cov_c = cf_busy.merge_and_verify_ledger_coverage(c_recs, c_meta, t_bench_init + 0.5, t_bench_end - 0.1, snapshot_captured_ts=t_bench_end + 1.0)
            p_recs, p_meta = cf_busy.read_download_ledger(proxy_dir, host_scope='proxy')
            cov_p = cf_busy.merge_and_verify_ledger_coverage(p_recs, p_meta, t_bench_init + 0.5, t_bench_end - 0.1, snapshot_captured_ts=t_bench_end + 1.0)
            m_recs, m_meta = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            cov_m = cf_busy.merge_and_verify_ledger_coverage(m_recs, m_meta, t_bench_init + 0.5, t_bench_end - 0.1, snapshot_captured_ts=t_bench_end + 1.0)
            ov = cf_busy.audit_cross_ledger_overlaps(
                c_recs + p_recs + m_recs,
                [cov_c, cov_p, cov_m],
                required_host_scopes=('measurement', 'proxy', 'client-controlled'),
            )
            # Overlap with attempt #1 was cleanly handled by auto-abort; unhandled overlap count MUST be 0!
            self.assertTrue(ov['allCoverageVerified'], [cov_c, cov_p, cov_m])
            self.assertEqual(ov['unhandledDownloadOverlapsCount'], 0)
            self.assertTrue(ov['zeroUnhandledOverlapClaimAllowed'])

    def test_round3_p0_production_path_write_guard_challenge_isolation_and_quarantine_init(self):
        """Astra Round-3 P0: production-path write guard blocks ALL unredirected writes during unit tests
        (even without unshare), test_challenge.py 3x runs stay 100% isolated inside TemporaryDirectory,
        and quarantine_and_init_clean_ledger safely quarantines 21-record/18-window residue and initializes Genesis."""
        import test_challenge
        from test_pipeline import watch as pipeline_watch

        # 1. Direct production-path guard assertions across all forbidden production prefixes
        for prod_path in (
            Path('/var/lib/cf-haproxy'),
            Path('/var/lib/cf-haproxy/download-ledger.jsonl'),
            Path('/opt/cfdata/runtime/.cfdata-leases'),
            Path('/var/lib/cfdata-retest/pending.json'),
            Path('/etc/haproxy/haproxy.cfg'),
            Path('/etc/cf-haproxy/source_known_hosts'),
            Path('/run/lock/cf-haproxy-watchdog.lock'),
            Path('/run/lock/cf-haproxy-update.lock'),
        ):
            with self.assertRaises(cf_busy.ProductionPathWriteError):
                cf_busy.assert_not_production_path(prod_path)

        with self.assertRaises(cf_busy.ProductionPathWriteError):
            cf_busy.init_or_touch_ledger_source(Path('/var/lib/cf-haproxy'), host_scope='proxy')

        # Even if a future test accidentally forgets to patch watch.STATE_FILE and points at /var/lib/cf-haproxy,
        # watch.measured() MUST immediately fail with ProductionPathWriteError BEFORE touching the filesystem!
        fake_resp = subprocess.CompletedProcess([], 0, '200 5000000 4000000 0.2 0.8 ', '')
        with patch.multiple(
            pipeline_watch,
            DIR=Path('/var/lib/cf-haproxy'),
            STATE_FILE=Path('/var/lib/cf-haproxy/watchdog-state.json'),
        ), patch.object(subprocess, 'run', return_value=fake_resp):
            with self.assertRaises(cf_busy.ProductionPathWriteError):
                pipeline_watch.measured({'ip': '192.0.2.1', 'port': 443, 'endpoint': '192.0.2.1:443'}, {'sourceGeneratedAt': 1})

        # 2. Run test_challenge.Challenge('test_only_explicit_challenge') 3 times consecutively -> 0 failures, 0 residue!
        for _ in range(3):
            res_suite = unittest.TestResult()
            test_challenge.Challenge('test_only_explicit_challenge').run(res_suite)
            self.assertTrue(res_suite.wasSuccessful(), res_suite.failures + res_suite.errors)

        # 3. Verify quarantine_and_init_clean_ledger on an exact 21-record / 18-window replica in temp dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sim_state = root / 'sim_proxy_state'
            quar_dir = root / 'quarantine_backup_20261231'
            sim_state.mkdir()

            # Populate 21 residual test records and 18 windows (3 x 7 records, 3 x 6 windows)
            t_res = 1798645380.0
            for idx in range(21):
                has_wire = (idx % 7 != 4)  # 6 wire windows per 7 records -> 18 windows total
                cf_busy.append_download_record(
                    sim_state,
                    category='fault-check-403' if (idx % 7 == 1) else 'watchdog-direct',
                    task_start_ts=t_res + idx * 0.5,
                    task_end_ts=t_res + idx * 0.5 + 0.2,
                    download_start_ts=(t_res + idx * 0.5 + 0.05) if has_wire else None,
                    download_end_ts=(t_res + idx * 0.5 + 0.18) if has_wire else None,
                    requested_bytes=10_000_000 if (idx % 7 == 1) else 6_000_000,
                    received_bytes=10_000_000 if (idx % 7 == 1) else (5000 if has_wire else 0),
                    http_status=206 if (idx % 7 == 1) else (403 if has_wire else 0),
                    status='ok' if (idx % 7 == 1) else 'http_403_plain',
                    endpoint='192.0.2.1:443',
                    generation=1798645000,
                    host_scope='proxy',
                    also_record_window=has_wire,
                )

            orig_ledger_sha = cf_busy.sha256_file(sim_state / cf_busy.LEDGER_FILE)
            dry_report = cf_busy.quarantine_and_init_clean_ledger(
                sim_state, quar_dir, host_scope='proxy', verify_known_proxy_residue=False, dry_run=True,
            )
            self.assertTrue(dry_report['dryRun'])
            self.assertFalse(dry_report['mutated'])
            self.assertFalse(quar_dir.exists())
            self.assertEqual(cf_busy.sha256_file(sim_state / cf_busy.LEDGER_FILE), orig_ledger_sha)

            live_report = cf_busy.quarantine_and_init_clean_ledger(
                sim_state,
                quar_dir,
                host_scope='proxy',
                sources=('watchdog',),
                verify_known_proxy_residue=False,
                now_ts=t_res + 500.0,
                dry_run=False,
            )
            self.assertTrue(live_report['mutated'])
            self.assertEqual(cf_busy.sha256_file(quar_dir / cf_busy.LEDGER_FILE), orig_ledger_sha)
            q_manifest = json.loads((quar_dir / 'QUARANTINE_MANIFEST.json').read_text(encoding='utf-8'))
            q_by_name = {f['file']: f for f in q_manifest['files']}
            self.assertEqual(q_by_name[cf_busy.LEDGER_FILE]['recordsCount'], 21)
            self.assertEqual(q_by_name[cf_busy.WINDOWS_FILE]['windowsCount'], 18)

            # Verify Genesis state is 100% clean and ready
            clean_recs, clean_meta = cf_busy.read_download_ledger(sim_state, host_scope='proxy')
            self.assertEqual(len(clean_recs), 0)
            self.assertEqual((sim_state / cf_busy.LEDGER_FILE).stat().st_size, 0)
            self.assertEqual(clean_meta['lastSeq'], 0)
            self.assertEqual(clean_meta['lastHash'], 'GENESIS')
            self.assertTrue(clean_meta['collectorHealthy'])
            self.assertEqual(json.loads((sim_state / cf_busy.WINDOWS_FILE).read_text())['windows'], [])
            self.assertFalse(json.loads((sim_state / cf_busy.WATCHDOG_ACTIVE_FILE).read_text())['active'])

    def test_round3_p0_two_hour_outage_partial_source_recovery_idle_heartbeats_and_entrypoint_parity(self):
        """Astra Round-3 P0: 2-hour collector blackout followed by partial-source recovery MUST reject
        coverageVerified for the past 1-hour window (and any post-recovery window while remaining sources
        stay unrecovered), whereas a 1-hour completely idle window (0 downloads) with continuous heartbeats
        across all verified entrypoints passes coverageVerified=True."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meas_dir = root / 'meas_outage_lab'
            rt_dir = root / 'runtime_bins'
            rt_dir.mkdir()
            unified_bin = b'cfdata-v42-unified-binary-image'
            for bname in ('cfdata', 'cfdata-hk-watch', 'cfdata-retest', 'cfdata-challenge'):
                (rt_dir / bname).write_bytes(unified_bin)

            t0 = 1798600000.0
            all_srcs = ('nsb-scan', 'hk-watch', 'retest', 'fault-check-403')
            cf_busy.init_or_touch_ledger_source(
                meas_dir, host_scope='measurement', sources=all_srcs, runtime_dir=rt_dir, now_ts=t0,
            )

            # Simulate 2-hour (7200s) collection outage -> recovery at t0+7200 updates ONLY partial sources!
            t_rec = t0 + 7200.0
            cf_busy.init_or_touch_ledger_source(
                meas_dir,
                host_scope='measurement',
                sources=('nsb-scan', 'retest'),
                runtime_dir=rt_dir,
                now_ts=t_rec,
            )
            recs, meta = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            self.assertEqual(meta['maxObservedHeartbeatGapSec'], 7200.0)
            self.assertEqual(len(meta['outageIntervals']), 1)
            self.assertEqual(meta['outageIntervals'][0]['gapSec'], 7200.0)

            # 1. Past 1-hour window [t0 + 3600, t0 + 7200) MUST return coverageVerified=False!
            cov_past_1h = cf_busy.merge_and_verify_ledger_coverage(
                recs, meta, t0 + 3600.0, t_rec, snapshot_captured_ts=t_rec + 5.0,
            )
            self.assertFalse(cov_past_1h['coverageVerified'], cov_past_1h)
            self.assertIn('continuous_since_after_window_start_due_to_outage', cov_past_1h['coverageFailReasons'])
            self.assertIn('host_heartbeat_outage_in_window', cov_past_1h['coverageFailReasons'])
            self.assertTrue(any(s.startswith('hk-watch:') for s in cov_past_1h['missingOrLateSources']))
            self.assertTrue(any(s.startswith('fault-check-403:') for s in cov_past_1h['missingOrLateSources']))

            # 2. Even after partial sources heartbeat every 60s for 5 minutes [t_rec, t_rec + 300],
            #    post-recovery window [t_rec + 60, t_rec + 240) STILL fails because hk-watch & fault-check-403 are dead!
            for step in range(1, 6):
                cf_busy.init_or_touch_ledger_source(
                    meas_dir,
                    host_scope='measurement',
                    sources=('nsb-scan', 'retest'),
                    runtime_dir=rt_dir,
                    now_ts=t_rec + step * 60.0,
                )
            recs2, meta2 = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            cov_partial_post = cf_busy.merge_and_verify_ledger_coverage(
                recs2, meta2, t_rec + 60.0, t_rec + 240.0, snapshot_captured_ts=t_rec + 305.0,
            )
            self.assertFalse(cov_partial_post['coverageVerified'], cov_partial_post)
            self.assertIn('hk-watch:heartbeat_below_window_end', cov_partial_post['missingOrLateSources'])
            self.assertIn('fault-check-403:heartbeat_below_window_end', cov_partial_post['missingOrLateSources'])

            # 3. Full recovery of ALL 4 sources at t_full = t_rec + 360, followed by 1 full hour of continuous
            #    60s heartbeats with ZERO downloads (0 ledger records!) -> idle 1h window MUST pass coverageVerified=True!
            t_full = t_rec + 360.0
            for step in range(0, 65):
                cf_busy.init_or_touch_ledger_source(
                    meas_dir,
                    host_scope='measurement',
                    sources=all_srcs,
                    runtime_dir=rt_dir,
                    now_ts=t_full + step * 60.0,
                )
            recs_idle, meta_idle = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            self.assertEqual(len(recs_idle), 0)  # Zero downloads required during idle periods!
            cov_idle_1h = cf_busy.merge_and_verify_ledger_coverage(
                recs_idle, meta_idle, t_full + 60.0, t_full + 3660.0, snapshot_captured_ts=t_full + 3845.0,
            )
            self.assertTrue(cov_idle_1h['coverageVerified'], cov_idle_1h)
            # Yet querying the earlier 2-hour blackout window STILL returns coverageVerified=False!
            cov_old_blackout = cf_busy.merge_and_verify_ledger_coverage(
                recs_idle, meta_idle, t0 + 3600.0, t_rec, snapshot_captured_ts=t_full + 3845.0,
            )
            self.assertFalse(cov_old_blackout['coverageVerified'])

            # 4. Skewed binary entrypoint (stale cfdata-hk-watch != cfdata) MUST fail entrypoint verification!
            (rt_dir / 'cfdata-hk-watch').write_bytes(b'stale-mismatched-old-hk-watch')
            t_skew = t_full + 3900.0
            cf_busy.init_or_touch_ledger_source(
                meas_dir, host_scope='measurement', sources=all_srcs, runtime_dir=rt_dir, now_ts=t_skew,
            )
            recs_sk, meta_sk = cf_busy.read_download_ledger(meas_dir, host_scope='measurement')
            self.assertFalse(meta_sk['sources']['hk-watch']['entrypointVerified'])
            cov_skew = cf_busy.merge_and_verify_ledger_coverage(
                recs_sk, meta_sk, t_full + 60.0, t_skew, snapshot_captured_ts=t_skew + 5.0,
            )
            self.assertFalse(cov_skew['coverageVerified'])
            self.assertTrue(any(s.startswith('hk-watch:') for s in cov_skew['missingOrLateSources']))

    def test_round3_p1_real_filesystem_observer_missing_health_missing_beacon_seq_gaps_and_end_moment_watchdog(self):
        """Astra Round-3 P1: real filesystem dual-host observer & post-run contiguous sequence fence:
        (a) missing health fields rejected; (b) missing/stale watchdog-active.json beacon rejected;
        (c) real updaterActive (flock) and real linkDeltaBytes1s (/proc/net/dev delta) enforced without hardcoding;
        (d) post_seq > pre_seq with empty or non-contiguous gapped records invalidates sample;
        (e) watchdog or updater starting right at download completion invalidates sample."""
        import fcntl as _fcntl

        if not shutil.which('curl'):
            self.skipTest('curl binary required')

        target_size = 800_000

        class FastRangeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(206)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Range', f'bytes 0-{target_size - 1}/{target_size * 2}')
                self.send_header('Content-Length', str(target_size))
                self.end_headers()
                try:
                    self.wfile.write(b'K' * target_size)
                    self.wfile.flush()
                except OSError:
                    pass

        httpd = socketserver.ThreadingTCPServer(('127.0.0.1', 0), FastRangeHandler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        url = f'http://127.0.0.1:{port}/fast.bin'

        def _write_net_dev(path: Path, rx_bytes: int, tx_bytes: int = 100_000) -> None:
            path.write_text(
                'Inter-|   Receive                                                |  Transmit\n'
                ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
                '    lo:    5000      20    0    0    0     0          0         0     5000      20    0    0    0     0       0          0\n'
                f'  eth0: {rx_bytes:10d}    1000    0    0    0     0          0         0 {tx_bytes:10d}     800    0    0    0     0       0          0\n',
                encoding='utf-8',
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            now0 = time.time()

            # (a) Missing health fields (proxyLedgerHealthy / measLedgerHealthy omitted) MUST fail closed!
            base_snap = {
                'ok': True, 'observedAt': now0,
                'watchdogBeaconPresent': True, 'watchdogBeaconFresh': True,
                'updaterStateKnown': True, 'linkRateKnown': True, 'linkDeltaBytes1s': 0.0,
                'watchdogActive': False, 'updaterActive': False, 'measurementBusy': False,
                'proxyLedgerReadable': True, 'measLedgerReadable': True,
                'proxyLedgerHealthy': True, 'measLedgerHealthy': True,
                'proxyLedgerWatermarkTs': now0, 'measLedgerWatermarkTs': now0,
                'proxyLedgerSeq': 1, 'measLedgerSeq': 1,
            }
            for omit_key, expected_err in (
                ('proxyLedgerHealthy', 'proxy_ledger_unhealthy_or_missing'),
                ('measLedgerHealthy', 'measurement_ledger_unhealthy_or_missing'),
                ('watchdogBeaconPresent', 'watchdog_beacon_missing'),
                ('proxyLedgerWatermarkTs', 'proxy_ledger_watermark_missing'),
            ):
                bad_snap = dict(base_snap)
                bad_snap.pop(omit_key)
                ok_v, rsn_v = cf_controlled_probe.validate_observer_snapshot(bad_snap, now0)
                self.assertFalse(ok_v)
                self.assertEqual(rsn_v, expected_err)

            # (b) Real filesystem observer: missing watchdog-active.json beacon MUST refuse to start!
            p_dir = root / 'fs_proxy'
            m_dir = root / 'fs_meas'
            cf_busy.init_or_touch_ledger_source(p_dir, host_scope='proxy', now_ts=time.time() - 1.0)
            cf_busy.init_or_touch_ledger_source(m_dir, host_scope='measurement', now_ts=time.time() - 1.0)
            _write_net_dev(p_dir / 'proc_net_dev', 1_000_000)

            obs_no_beacon, fetch_fs = cf_controlled_probe.make_filesystem_dual_host_observer(
                p_dir, m_dir, net_dev_path=p_dir / 'proc_net_dev', initial_rate_sample_sec=0.005,
            )
            c_no_beacon = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l_nobeacon',
                observer_fn=obs_no_beacon,
                fetch_new_ledger_records_fn=fetch_fs,
                url=url,
                requested_bytes=target_size,
                target_clean_runs=1,
                max_untrusted_polls=2,
                poll_interval_sec=0.01,
                sleep_fn=lambda _s: None,
            )
            r_nobeacon = c_no_beacon.run_window(window_end_ts=time.time() + 8.0, min_run_sec=1.0)
            self.assertFalse(r_nobeacon['executed'])
            self.assertEqual(r_nobeacon['cleanCompleted100MBCount'], 0)
            self.assertIn('watchdog_beacon_missing', r_nobeacon['stopReason'])

            # (c) Add fresh beacon, then verify real updaterActive flock AND real linkDeltaBytes1s rate delta!
            cf_busy.clear_watchdog_active(p_dir, 'wd-ready', now=time.time())
            upd_lock_file = p_dir / 'update.lock'
            upd_fd = os.open(str(upd_lock_file), os.O_CREAT | os.O_RDWR, 0o644)
            _fcntl.flock(upd_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            try:
                snap_upd = obs_no_beacon()
                self.assertTrue(snap_upd['updaterStateKnown'])
                self.assertTrue(snap_upd['updaterActive'])  # Never hardcoded False!
                in_danger, d_rsn = cf_controlled_probe.is_in_watchdog_timer_danger_zone(snap_upd, time.time())
                self.assertTrue(in_danger)
                self.assertEqual(d_rsn, 'updater_active')
            finally:
                _fcntl.flock(upd_fd, _fcntl.LOCK_UN)
                os.close(upd_fd)

            # Real non-zero linkDeltaBytes1s when /proc/net/dev advances by +200,000 bytes over 0.5s (= 400,000 B/s > 62,500 B/s)
            fake_mono = [100.0]
            fake_bytes = [1_000_000]
            obs_rate, _ = cf_controlled_probe.make_filesystem_dual_host_observer(
                p_dir,
                m_dir,
                mono_fn=lambda: fake_mono[0],
                link_bytes_reader_fn=lambda: (True, fake_bytes[0]),
                initial_rate_sample_sec=0.0,
            )
            _ = obs_rate()  # baseline sample at t=100.0, bytes=1,000,000
            fake_mono[0] = 100.5
            fake_bytes[0] = 1_200_000  # +200,000 bytes in 0.5s = 400,000.0 B/s!
            snap_busy_link = obs_rate()
            self.assertTrue(snap_busy_link['linkRateKnown'])
            self.assertAlmostEqual(snap_busy_link['linkDeltaBytes1s'], 400_000.0, places=1)
            danger_link, link_rsn = cf_controlled_probe.is_in_watchdog_timer_danger_zone(snap_busy_link, time.time())
            self.assertTrue(danger_link)
            self.assertIn('link_not_idle_400000_Bps', link_rsn)

            # Missing /proc/net/dev -> linkRateKnown=False -> fails closed!
            obs_missing_net, _ = cf_controlled_probe.make_filesystem_dual_host_observer(
                p_dir, m_dir, net_dev_path=p_dir / 'nonexistent_proc_net_dev', initial_rate_sample_sec=0.0,
            )
            ok_mn, rsn_mn = cf_controlled_probe.validate_observer_snapshot(obs_missing_net(), time.time())
            self.assertFalse(ok_mn)
            self.assertEqual(rsn_mn, 'link_rate_unknown')

            # (d1) Post-run seq advanced (1 -> 2) while fetched records are EMPTY [] -> MUST invalidate sample!
            obs_calls_empty = [0]

            def _obs_seq_jumps_at_end():
                obs_calls_empty[0] += 1
                now_c = time.time()
                # First call is pre-run safe slot (seq=1), poll/post-run shows seq=2 at completion
                is_post = (obs_calls_empty[0] >= 3)
                return dict(
                    base_snap,
                    observedAt=now_c,
                    proxyLedgerWatermarkTs=now_c,
                    measLedgerWatermarkTs=now_c,
                    proxyLedgerSeq=2 if is_post else 1,
                    measLedgerSeq=1,
                )

            def _fast_download_stub(**kwargs):
                t_s = round(time.time(), 3)
                return {
                    'taskStartTs': t_s, 'taskEndTs': round(t_s + 0.2, 3),
                    'downloadStartTs': round(t_s + 0.02, 3), 'firstByteTs': round(t_s + 0.05, 3),
                    'downloadEndTs': round(t_s + 0.2, 3),
                    'startedAtCst': '2026-12-30 22:33:00.000', 'finishedAtCst': '2026-12-30 22:33:00.200',
                    'curlExitCode': 0, 'httpStatus': 206,
                    'requestedBytes': target_size, 'receivedBytes': target_size,
                    'complete100MB': True, 'abortedOnConflict': False, 'abortedOnUntrustedState': False,
                    'conflictReason': '', 'monitorHealthyPolls': 3,
                    'status': 'ok', 'failureReason': '',
                    'ttfbSec': 0.03, 'totalSec': 0.2, 'bodySec': 0.17,
                    'fullMbps': 120.0, 'bodyMbps': 135.0,
                }

            obs_calls_empty[0] = 0
            c_empty_recs = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l_seq_empty',
                observer_fn=lambda: dict(
                    base_snap,
                    observedAt=time.time(),
                    proxyLedgerWatermarkTs=time.time(),
                    measLedgerWatermarkTs=time.time(),
                    proxyLedgerSeq=2 if obs_calls_empty.__setitem__(0, obs_calls_empty[0] + 1) or obs_calls_empty[0] >= 2 else 1,
                    measLedgerSeq=1,
                ),
                fetch_new_ledger_records_fn=lambda _p, _m: [],  # seq jumped 1->2, but returned []!
                download_fn=_fast_download_stub,
                requested_bytes=target_size,
                target_clean_runs=1,
                timer_cushion_sec=1.0,
            )
            r_empty_recs = c_empty_recs.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertEqual(r_empty_recs['cleanCompleted100MBCount'], 0)
            self.assertEqual(r_empty_recs['untrustedAbortedOrSkippedCount'], 1)
            self.assertEqual(r_empty_recs['untrustedAttempts'][0]['status'], 'invalidated_untrusted_state')
            self.assertIn('seq_advanced_but_records_empty', r_empty_recs['untrustedAttempts'][0]['failureReason'])
            self.assertEqual(r_empty_recs['untrustedAttempts'][0]['scoredFullMbps'], 0.0)

            # (d2) Post-run seq advanced (1 -> 3) with NON-CONTIGUOUS records (seq=3 returned, seq=2 missing) -> INVALIDATE!
            gap_calls = [0]
            rec_seq3 = {
                'schema': 1, 'seq': 3, 'prevHash': 'abcd1234abcd1234', 'recordHash': '',
                'hostScope': 'proxy', 'category': 'watchdog-direct', 'roundIndex': 1,
                'taskStartTs': now0 - 50.0, 'taskEndTs': now0 - 49.0,
                'downloadStartTs': now0 - 49.9, 'firstByteTs': now0 - 49.8, 'downloadEndTs': now0 - 49.1,
                'requestedBytes': 4_000_000, 'receivedBytes': 4_000_000,
                'httpStatus': 200, 'exitCode': 0, 'status': 'ok', 'failureReason': '', 'preempted': False,
                'anonEndpoint': 'EP-111122223333', 'slotName': 'cf01', 'anonGen': 'G-12345678', 'scheduleSlot': '',
            }
            rec_seq3['recordHash'] = cf_busy.compute_ledger_record_hash(rec_seq3)

            def _obs_gap():
                gap_calls[0] += 1
                t_c = time.time()
                return dict(
                    base_snap,
                    observedAt=t_c,
                    proxyLedgerWatermarkTs=t_c,
                    measLedgerWatermarkTs=t_c,
                    proxyLedgerSeq=3 if gap_calls[0] >= 2 else 1,
                    measLedgerSeq=1,
                )

            c_gap_recs = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l_seq_gap',
                observer_fn=_obs_gap,
                fetch_new_ledger_records_fn=lambda _p, _m: [rec_seq3],  # seq=2 missing!
                download_fn=_fast_download_stub,
                requested_bytes=target_size,
                target_clean_runs=1,
                timer_cushion_sec=1.0,
            )
            r_gap_recs = c_gap_recs.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertEqual(r_gap_recs['cleanCompleted100MBCount'], 0)
            self.assertEqual(r_gap_recs['untrustedAbortedOrSkippedCount'], 1)
            self.assertEqual(r_gap_recs['untrustedAttempts'][0]['status'], 'invalidated_untrusted_state')
            self.assertIn('proxy_new_records_noncontiguous_missing:[2]', r_gap_recs['untrustedAttempts'][0]['failureReason'])

            # (e) Watchdog starts at the EXACT instant download finishes (before flushing any ledger record) -> INVALIDATE!
            end_wd_calls = [0]

            def _obs_wd_at_end():
                end_wd_calls[0] += 1
                t_c = time.time()
                return dict(
                    base_snap,
                    observedAt=t_c,
                    proxyLedgerWatermarkTs=t_c,
                    measLedgerWatermarkTs=t_c,
                    watchdogActive=(end_wd_calls[0] == 2),  # Active right at post-download fence, idle before & on retry!
                )

            c_end_wd = cf_controlled_probe.ControlledProbeCoordinator(
                ledger_dir=root / 'l_end_wd',
                observer_fn=_obs_wd_at_end,
                fetch_new_ledger_records_fn=lambda _p, _m: [],
                download_fn=_fast_download_stub,
                requested_bytes=target_size,
                target_clean_runs=1,
                max_conflict_retries=0,
                timer_cushion_sec=1.0,
            )
            r_end_wd = c_end_wd.run_window(window_end_ts=time.time() + 10.0, min_run_sec=1.0)
            self.assertEqual(r_end_wd['cleanCompleted100MBCount'], 0)
            self.assertEqual(r_end_wd['conflictAbortedOrInvalidatedCount'], 1)
            self.assertEqual(r_end_wd['conflictAbortedAttempts'][0]['status'], 'invalidated_overlap')
            self.assertIn('watchdog_active_at_download_end', r_end_wd['conflictAbortedAttempts'][0]['failureReason'])
            self.assertFalse(r_end_wd['conflictAbortedAttempts'][0]['validCleanAttempt'])
            self.assertEqual(r_end_wd['conflictAbortedAttempts'][0]['scoredFullMbps'], 0.0)

    def test_round4_p0_quarantine_no_overwrite_copy_failure_post_dryrun_mutation_mid_init_rollback_and_0700_mode(self):
        """Astra Round-4 P0: quarantine_and_init_clean_ledger safety guarantees under single _arbitrator_lock:
        (1) Verifies authoritative Round-3 3x SHA-256 digests, 21 records, and 18 windows under LOCK_EX by default;
        (2) 2nd-file copy failure leaves 1st source file in state_dir 100% intact (never pre-deleted);
        (3) Any mutation after dry-run is rejected under LOCK_EX (both default Round-3 check & --expected-dry-run-json);
        (4) Mid-Genesis cutover failure rolls back all files in state_dir atomically inside the same LOCK_EX;
        (5) Quarantine directory is strictly 0700 (files 0600) even under umask 0022;
        (6) Repeat execution (same or new backup dir) is strictly rejected without overwriting backups with 0 bytes."""
        # 1. Verify authoritative Round-3 live residue constants match the audited production digests & counts
        self.assertEqual(
            cf_busy.KNOWN_PROXY_TEST_RESIDUE_20261230,
            {
                'download-ledger.jsonl': {
                    'bytes': 11311,
                    'sha256': '24952b6fc5eb8b04e903f9471bad5eb9f0a9dd76bd42330e862e75c23c694f9e',
                    'recordsCount': 21,
                },
                'download-ledger-meta.json': {
                    'bytes': 403,
                    'sha256': '84477c268d44a5bf6bde252b77d2d98f1ed4d7489a6c8446b7fea316dfe4e450',
                    'lastSeq': 21,
                },
                'recent-windows.json': {
                    'bytes': 1897,
                    'sha256': 'c3e4132f1da03309186e2a46fb7dc282df5b0d12ce0dca6877f8a8a7619781c7',
                    'windowsCount': 18,
                },
            },
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / 'proxy_state_replica'
            quar_dir = root / 'quarantine_0700_target'
            ep_script = root / 'cf-haproxy-watchdog'
            ep_script.write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            ep_script.chmod(0o755)
            state_dir.mkdir(mode=0o700)

            # Build a 21-record / 18-window replica matching the exact structure of the pre-deployment residue
            t_base = 1798645401.444
            for idx in range(21):
                has_wire = (idx % 7 != 4)  # 6 wire windows per 7 records -> 18 windows
                cf_busy.append_download_record(
                    state_dir,
                    category='fault-check-403' if (idx % 7 == 1) else 'watchdog-direct',
                    task_start_ts=t_base + idx * 0.4,
                    task_end_ts=t_base + idx * 0.4 + 0.15,
                    download_start_ts=(t_base + idx * 0.4 + 0.03) if has_wire else None,
                    download_end_ts=(t_base + idx * 0.4 + 0.14) if has_wire else None,
                    requested_bytes=10_000_000 if (idx % 7 == 1) else 6_000_000,
                    received_bytes=10_000_000 if (idx % 7 == 1) else (3_200_000 if has_wire else 0),
                    http_status=206 if (idx % 7 == 1) else (403 if has_wire else 0),
                    status='ok' if (idx % 7 == 1) else 'http_403_plain',
                    endpoint='192.0.2.10:443',
                    generation=1798645000,
                    host_scope='proxy',
                    also_record_window=has_wire,
                )

            orig_bytes_map = {
                fn: (state_dir / fn).read_bytes()
                for fn in (cf_busy.LEDGER_FILE, cf_busy.LEDGER_META_FILE, cf_busy.WINDOWS_FILE)
            }
            orig_sha_map = {
                fn: cf_busy.sha256_file(state_dir / fn)
                for fn in (cf_busy.LEDGER_FILE, cf_busy.LEDGER_META_FILE, cf_busy.WINDOWS_FILE)
            }

            # 2. Without matching the Round-3 SHA-256 digests, default proxy call MUST reject under lock!
            with self.assertRaises(cf_busy.QuarantinePreconditionError) as cm_mismatch:
                cf_busy.quarantine_and_init_clean_ledger(
                    state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script,
                )
            self.assertIn('sha256_mismatch_under_lock', str(cm_mismatch.exception))
            self.assertFalse(quar_dir.exists())

            replica_expected = {
                cf_busy.LEDGER_FILE: {
                    'bytes': len(orig_bytes_map[cf_busy.LEDGER_FILE]),
                    'sha256': orig_sha_map[cf_busy.LEDGER_FILE],
                    'recordsCount': 21,
                },
                cf_busy.LEDGER_META_FILE: {
                    'bytes': len(orig_bytes_map[cf_busy.LEDGER_META_FILE]),
                    'sha256': orig_sha_map[cf_busy.LEDGER_META_FILE],
                    'lastSeq': 21,
                },
                cf_busy.WINDOWS_FILE: {
                    'bytes': len(orig_bytes_map[cf_busy.WINDOWS_FILE]),
                    'sha256': orig_sha_map[cf_busy.WINDOWS_FILE],
                    'windowsCount': 18,
                },
            }

            with patch.dict(cf_busy.KNOWN_PROXY_TEST_RESIDUE_20261230, replica_expected, clear=True):
                # 3. Simulate failure when copying the 2nd file -> 1st source file MUST NOT be deleted!
                real_copy2 = shutil.copy2
                copy_calls = [0]

                def fail_on_second_copy(src, dst, *args, **kwargs):
                    copy_calls[0] += 1
                    if copy_calls[0] == 2:
                        raise OSError('simulated_2nd_file_copy_failure')
                    return real_copy2(src, dst, *args, **kwargs)

                with patch.object(cf_busy.shutil, 'copy2', side_effect=fail_on_second_copy):
                    with self.assertRaises(OSError):
                        cf_busy.quarantine_and_init_clean_ledger(
                            state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script,
                        )
                self.assertEqual(copy_calls[0], 2)
                self.assertFalse(quar_dir.exists())
                for fn, expected_sha in orig_sha_map.items():
                    self.assertTrue((state_dir / fn).is_file(), f'{fn} was deleted on 2nd copy failure!')
                    self.assertEqual(cf_busy.sha256_file(state_dir / fn), expected_sha)

                # 4. Dry-run succeeds, then source file mutates after dry-run -> MUST abort under lock!
                dry_doc = cf_busy.quarantine_and_init_clean_ledger(
                    state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script, dry_run=True,
                )
                self.assertTrue(dry_doc['preconditionsVerified'])
                dry_json_file = root / 'dry_run_saved.json'
                dry_json_file.write_text(json.dumps(dry_doc), encoding='utf-8')

                # Mutate recent-windows.json after dry-run (add a 19th window)
                mut_wdoc = json.loads(orig_bytes_map[cf_busy.WINDOWS_FILE].decode('utf-8'))
                mut_wdoc['windows'].append({'role': 'watchdog-direct', 'start': t_base + 50.0, 'end': t_base + 50.1})
                (state_dir / cf_busy.WINDOWS_FILE).write_text(json.dumps(mut_wdoc), encoding='utf-8')

                # Rejected in default proxy mode
                with self.assertRaises(cf_busy.QuarantinePreconditionError):
                    cf_busy.quarantine_and_init_clean_ledger(
                        state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script, dry_run=False,
                    )
                self.assertFalse(quar_dir.exists())

                # Also rejected via CLI --expected-dry-run-json even when --skip-round3-proxy-residue-check is set
                with self.assertRaises(cf_busy.QuarantinePreconditionError):
                    cf_busy._cli_main([
                        '--quarantine-and-init',
                        '--state-dir', str(state_dir),
                        '--quarantine-dir', str(quar_dir),
                        '--host-scope', 'proxy',
                        '--entrypoint-path', str(ep_script),
                        '--skip-round3-proxy-residue-check',
                        '--expected-dry-run-json', str(dry_json_file),
                    ])
                self.assertFalse(quar_dir.exists())

                # Restore exact pre-mutation bytes
                (state_dir / cf_busy.WINDOWS_FILE).write_bytes(orig_bytes_map[cf_busy.WINDOWS_FILE])

                # 5. Simulate mid-Genesis cutover failure inside Phase 4 (after ledger & windows replaced,
                #    replacing meta fails) -> MUST atomically roll back all 3 files under the same lock!
                real_replace = os.replace

                def fail_on_genesis_meta_replace(src, dst):
                    if Path(src).name.startswith('.genesis-meta.'):
                        raise OSError('simulated_mid_genesis_cutover_crash')
                    return real_replace(src, dst)

                with patch.object(cf_busy.os, 'replace', side_effect=fail_on_genesis_meta_replace):
                    with self.assertRaises(OSError):
                        cf_busy.quarantine_and_init_clean_ledger(
                            state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script,
                        )
                self.assertFalse(quar_dir.exists())
                for fn, expected_sha in orig_sha_map.items():
                    self.assertTrue((state_dir / fn).is_file())
                    self.assertEqual(cf_busy.sha256_file(state_dir / fn), expected_sha)

                # 6. Clean execution under umask 0022 -> strict 0700 quarantine dir, 0600 files, clean Genesis
                old_umask = os.umask(0o022)
                try:
                    live_res = cf_busy.quarantine_and_init_clean_ledger(
                        state_dir,
                        quar_dir,
                        host_scope='proxy',
                        sources=('watchdog',),
                        entrypoint_path=ep_script,
                        now_ts=t_base + 600.0,
                        dry_run=False,
                    )
                finally:
                    os.umask(old_umask)

                self.assertTrue(live_res['mutated'])
                self.assertTrue(live_res['preconditionsVerified'])
                self.assertEqual(live_res['quarantineDirModeOctal'], '0o700')
                self.assertEqual(quar_dir.stat().st_mode & 0o777, 0o700)
                for qf in (cf_busy.LEDGER_FILE, cf_busy.LEDGER_META_FILE, cf_busy.WINDOWS_FILE, 'QUARANTINE_MANIFEST.json'):
                    qp = quar_dir / qf
                    self.assertTrue(qp.is_file())
                    self.assertEqual(qp.stat().st_mode & 0o777, 0o600)
                for fn, expected_sha in orig_sha_map.items():
                    self.assertEqual(cf_busy.sha256_file(quar_dir / fn), expected_sha)
                    self.assertGreater((quar_dir / fn).stat().st_size, 0)

                # Verify Genesis state
                g_recs, g_meta = cf_busy.read_download_ledger(state_dir, host_scope='proxy')
                self.assertEqual(len(g_recs), 0)
                self.assertEqual((state_dir / cf_busy.LEDGER_FILE).stat().st_size, 0)
                self.assertEqual(g_meta['schema'], 3)
                self.assertEqual(g_meta['lastSeq'], 0)
                self.assertEqual(g_meta['lastHash'], 'GENESIS')
                self.assertEqual(g_meta['maxAllowedHeartbeatGapSec'], 330.0)
                self.assertTrue(g_meta['collectorHealthy'])

                # 7. Repeat execution with SAME quarantine_dir MUST raise FileExistsError and NEVER overwrite with 0 bytes!
                with self.assertRaises(FileExistsError):
                    cf_busy.quarantine_and_init_clean_ledger(
                        state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script, dry_run=False,
                    )
                with self.assertRaises(FileExistsError):
                    cf_busy.quarantine_and_init_clean_ledger(
                        state_dir, quar_dir, host_scope='proxy', entrypoint_path=ep_script, dry_run=True,
                    )
                for fn, expected_sha in orig_sha_map.items():
                    self.assertEqual(cf_busy.sha256_file(quar_dir / fn), expected_sha)
                    self.assertEqual((quar_dir / fn).stat().st_size, len(orig_bytes_map[fn]))

                # 8. Repeat execution with a NEW quarantine_dir_2 on already-clean Genesis MUST also fail closed!
                quar_dir_2 = root / 'quarantine_second_attempt'
                with self.assertRaises(cf_busy.QuarantinePreconditionError):
                    cf_busy.quarantine_and_init_clean_ledger(
                        state_dir, quar_dir_2, host_scope='proxy', entrypoint_path=ep_script,
                    )
                with self.assertRaises(cf_busy.QuarantinePreconditionError):
                    cf_busy.quarantine_and_init_clean_ledger(
                        state_dir, quar_dir_2, host_scope='proxy', verify_known_proxy_residue=False, entrypoint_path=ep_script,
                    )
                self.assertFalse(quar_dir_2.exists())

    def test_round4_p1_proxy_330s_threshold_accepts_301_726s_offpeak_and_rejects_2h_outage_while_meas_keeps_300s(self):
        """Astra Round-4 P1-A: proxy host uses 330s heartbeat & beacon freshness threshold (accepting real
        301.726s off-peak 300s + RandomizedDelaySec=5s intervals while rejecting 2-hour outages), whereas
        measurement host retains its independent 300s threshold."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_dir = root / 'proxy_330s'
            m_dir = root / 'meas_300s'
            ep_wd = root / 'cf-haproxy-watchdog'
            ep_wd.write_text('#!/usr/bin/env python3\n', encoding='utf-8')
            ep_wd.chmod(0o755)
            rt_dir = root / 'meas_rt'
            rt_dir.mkdir()
            for bname in ('cfdata', 'cfdata-hk-watch', 'cfdata-retest', 'cfdata-challenge'):
                (rt_dir / bname).write_bytes(b'unified-go-v42')

            t0 = 1798650000.0
            t1 = round(t0 + 301.726, 3)  # Exact Astra off-peak interval (300s period + 1.726s randomized delay)
            t2 = round(t1 + 301.726, 3)

            # 1. Proxy host: 301.726s intervals MUST pass with 0 outage intervals and coverageVerified=True
            for ts_tick in (t0, t1, t2):
                cf_busy.init_or_touch_ledger_source(
                    p_dir, host_scope='proxy', sources=('watchdog',), entrypoint_path=ep_wd, now_ts=ts_tick,
                )
                cf_busy.clear_watchdog_active(p_dir, f'pass-{ts_tick}', now=ts_tick)

            p_recs, p_meta = cf_busy.read_download_ledger(p_dir, host_scope='proxy')
            self.assertEqual(p_meta['maxAllowedHeartbeatGapSec'], 330.0)
            self.assertAlmostEqual(p_meta['maxObservedHeartbeatGapSec'], 301.726, places=3)
            self.assertEqual(p_meta['outageIntervals'], [])
            self.assertEqual(p_meta['sources']['watchdog']['outageIntervals'], [])

            # Snapshot captured 301.726s after t2 (right before next off-peak tick) MUST also pass!
            t_snap_ok = round(t2 + 301.726, 3)
            cov_p_ok = cf_busy.merge_and_verify_ledger_coverage(
                p_recs, p_meta, t0 + 5.0, t2 - 5.0, snapshot_captured_ts=t_snap_ok,
            )
            self.assertTrue(cov_p_ok['coverageVerified'], cov_p_ok)
            self.assertEqual(cov_p_ok['coverageFailReasons'], [])

            # Measurement host heartbeats every 60s across [t0, t_snap_ok]
            cur_m = t0
            while cur_m <= t_snap_ok:
                cf_busy.init_or_touch_ledger_source(
                    m_dir, host_scope='measurement', runtime_dir=rt_dir, now_ts=cur_m,
                )
                cur_m = round(cur_m + 60.0, 3)

            # Observer at t2 + 301.726s: proxy beacon & proxy watermark aged 301.726s <= 330s MUST be trusted!
            obs_fn, _ = cf_controlled_probe.make_filesystem_dual_host_observer(
                p_dir,
                m_dir,
                clock_fn=lambda: t_snap_ok,
                link_bytes_reader_fn=lambda: (True, 500_000),
                initial_rate_sample_sec=0.0,
            )
            snap_301 = obs_fn()
            self.assertTrue(snap_301['watchdogBeaconFresh'])
            ok_obs, rsn_obs = cf_controlled_probe.validate_observer_snapshot(snap_301, t_snap_ok)
            self.assertTrue(ok_obs, rsn_obs)
            self.assertEqual(rsn_obs, 'trusted')

            # 2. Proxy host: 2-hour (7200s) real outage MUST record outage and reject both coverage & observer!
            t_2h = round(t2 + 7200.0, 3)
            snap_2h_before_rec = cf_controlled_probe.make_filesystem_dual_host_observer(
                p_dir,
                m_dir,
                clock_fn=lambda: t_2h,
                link_bytes_reader_fn=lambda: (True, 500_000),
                initial_rate_sample_sec=0.0,
            )[0]()
            self.assertFalse(snap_2h_before_rec['watchdogBeaconFresh'])
            ok_2h_obs, rsn_2h_obs = cf_controlled_probe.validate_observer_snapshot(snap_2h_before_rec, t_2h)
            self.assertFalse(ok_2h_obs)
            self.assertEqual(rsn_2h_obs, 'watchdog_beacon_stale_or_missing')

            cf_busy.init_or_touch_ledger_source(
                p_dir, host_scope='proxy', sources=('watchdog',), entrypoint_path=ep_wd, now_ts=t_2h,
            )
            p_recs_2h, p_meta_2h = cf_busy.read_download_ledger(p_dir, host_scope='proxy')
            self.assertEqual(len(p_meta_2h['outageIntervals']), 1)
            self.assertAlmostEqual(p_meta_2h['outageIntervals'][0]['gapSec'], 7200.0, places=3)
            cov_p_2h = cf_busy.merge_and_verify_ledger_coverage(
                p_recs_2h, p_meta_2h, t2 + 3600.0, t_2h, snapshot_captured_ts=t_2h + 5.0,
            )
            self.assertFalse(cov_p_2h['coverageVerified'], cov_p_2h)
            self.assertIn('host_heartbeat_outage_in_window', cov_p_2h['coverageFailReasons'])
            self.assertIn('continuous_since_after_window_start_due_to_outage', cov_p_2h['coverageFailReasons'])

            # 3. Measurement host keeps independent 300.0s threshold: 301.726s gap on measurement IS an outage!
            m_gap_dir = root / 'meas_independent_300s'
            cf_busy.init_or_touch_ledger_source(m_gap_dir, host_scope='measurement', runtime_dir=rt_dir, now_ts=t0)
            cf_busy.init_or_touch_ledger_source(m_gap_dir, host_scope='measurement', runtime_dir=rt_dir, now_ts=t1)
            m_recs_g, m_meta_g = cf_busy.read_download_ledger(m_gap_dir, host_scope='measurement')
            self.assertEqual(m_meta_g['maxAllowedHeartbeatGapSec'], 300.0)
            self.assertEqual(len(m_meta_g['outageIntervals']), 1)
            self.assertAlmostEqual(m_meta_g['outageIntervals'][0]['gapSec'], 301.726, places=3)
            cov_m_gap = cf_busy.merge_and_verify_ledger_coverage(
                m_recs_g, m_meta_g, t0, t1, snapshot_captured_ts=t1 + 1.0,
            )
            self.assertFalse(cov_m_gap['coverageVerified'])

            # And validate_observer_snapshot rejects a 301.726s-old measurement watermark while accepting proxy's
            stale_meas_snap = dict(snap_301, measLedgerWatermarkTs=round(t_snap_ok - 301.726, 3))
            ok_sm, rsn_sm = cf_controlled_probe.validate_observer_snapshot(stale_meas_snap, t_snap_ok)
            self.assertFalse(ok_sm)
            self.assertEqual(rsn_sm, 'measurement_ledger_watermark_stale')

    def test_round4_p1_systemd_timer_date_duration_300s_vs_120s_and_distributed_dual_host_disconnect(self):
        """Astra Round-4 P1-B: real systemd NextElapseUSecRealtime formatted date & RandomizedDelayUSec duration
        parsing, dynamic off-peak 300s vs evening-peak 120s calendar period detection (never hardcoding 120s),
        and real distributed dual-host observer CLI (--dump-host-state + --proxy-observer-cmd / --meas-observer-cmd)
        failing closed whenever either host disconnects or times out."""
        if not shutil.which('curl'):
            self.skipTest('curl binary required')

        # 1. Exact real Debian `systemctl show cf-haproxy-watchdog.timer` output format
        real_offpeak_stdout = (
            'TimersCalendar={ OnCalendar=*-*-* 00..18,23:00/5:00 Asia/Shanghai ; next_elapse=Thu 2026-12-31 02:00:00 CST }\n'
            'TimersCalendar={ OnCalendar=*-*-* 19..22:00/2:00 Asia/Shanghai ; next_elapse=Thu 2026-12-31 19:00:00 CST }\n'
            'NextElapseUSecRealtime=Thu 2026-12-31 02:00:01 CST\n'
            'LastTriggerUSec=Thu 2026-12-31 01:55:02 CST\n'
            'RandomizedDelayUSec=5s\n'
            'LoadState=loaded\n'
            'ActiveState=active\n'
        )
        # 2026-12-31 01:57:14 CST
        ts_015714 = datetime(2026, 12, 31, 1, 57, 14, tzinfo=CST).timestamp()
        ts_020001 = datetime(2026, 12, 31, 2, 0, 1, tzinfo=CST).timestamp()
        parsed_offpeak = cf_controlled_probe.parse_systemd_watchdog_timer_show(real_offpeak_stdout, ts_015714)
        self.assertTrue(parsed_offpeak['watchdogTimerStateKnown'])
        self.assertEqual(parsed_offpeak['watchdogTimerPeriodSec'], 300)
        self.assertEqual(parsed_offpeak['watchdogRandomizedDelaySec'], 5.0)
        self.assertEqual(parsed_offpeak['nextWatchdogTimerTs'], ts_020001)

        # Verify off-peak even minute 02:02:01 CST (NOT a 5-min tick!) is CLEAR (proving 120s is NOT hardcoded!),
        # whereas 01:59:50 CST (11s before 02:00:01 CST) IS blocked by the 18s cushion!
        base_timer_state = {
            'watchdogActive': False,
            'updaterActive': False,
            'measurementBusy': False,
            'watchdogLastFinishedTs': datetime(2026, 12, 31, 1, 55, 5, tzinfo=CST).timestamp(),
            'linkDeltaBytes1s': 0.0,
            **parsed_offpeak,
        }
        danger_015950, rsn_015950 = cf_controlled_probe.is_in_watchdog_timer_danger_zone(
            base_timer_state, datetime(2026, 12, 31, 1, 59, 50, tzinfo=CST).timestamp(),
        )
        self.assertTrue(danger_015950)
        self.assertIn('watchdog_timer_imminent', rsn_015950)

        after_0200_state = dict(
            base_timer_state,
            watchdogLastFinishedTs=datetime(2026, 12, 31, 2, 0, 6, tzinfo=CST).timestamp(),
            nextWatchdogTimerTs=datetime(2026, 12, 31, 2, 5, 3, tzinfo=CST).timestamp(),
        )
        danger_020201, rsn_020201 = cf_controlled_probe.is_in_watchdog_timer_danger_zone(
            after_0200_state, datetime(2026, 12, 31, 2, 2, 1, tzinfo=CST).timestamp(),
        )
        self.assertFalse(danger_020201, rsn_020201)
        self.assertEqual(rsn_020201, 'clear')

        # 2. Evening peak [19:00, 23:00) CST -> MUST recognize 120s period!
        real_peak_stdout = (
            'TimersCalendar={ OnCalendar=*-*-* 00..18,23:00/5:00 Asia/Shanghai ; next_elapse=Wed 2026-12-30 23:00:00 CST }\n'
            'TimersCalendar={ OnCalendar=*-*-* 19..22:00/2:00 Asia/Shanghai ; next_elapse=Wed 2026-12-30 20:12:00 CST }\n'
            'NextElapseUSecRealtime=Wed 2026-12-30 20:12:04 CST\n'
            'LastTriggerUSec=Wed 2026-12-30 20:10:02 CST\n'
            'RandomizedDelayUSec=1min 30s\n'
            'LoadState=loaded\n'
            'ActiveState=active\n'
        )
        ts_201030 = datetime(2026, 12, 30, 20, 10, 30, tzinfo=CST).timestamp()
        ts_201204 = datetime(2026, 12, 30, 20, 12, 4, tzinfo=CST).timestamp()
        parsed_peak = cf_controlled_probe.parse_systemd_watchdog_timer_show(real_peak_stdout, ts_201030)
        self.assertTrue(parsed_peak['watchdogTimerStateKnown'])
        self.assertEqual(parsed_peak['watchdogTimerPeriodSec'], 120)
        self.assertEqual(parsed_peak['watchdogRandomizedDelaySec'], 90.0)
        self.assertEqual(parsed_peak['nextWatchdogTimerTs'], ts_201204)

        peak_state = {
            'watchdogActive': False,
            'updaterActive': False,
            'measurementBusy': False,
            'watchdogLastFinishedTs': datetime(2026, 12, 30, 20, 10, 6, tzinfo=CST).timestamp(),
            'linkDeltaBytes1s': 0.0,
            'watchdogTimerStateKnown': True,
            'watchdogTimerPeriodSec': 120,
            'watchdogRandomizedDelaySec': 5.0,
            'nextWatchdogTimerTs': ts_201204,
        }
        danger_201150, rsn_201150 = cf_controlled_probe.is_in_watchdog_timer_danger_zone(
            peak_state, datetime(2026, 12, 30, 20, 11, 50, tzinfo=CST).timestamp(),
        )
        self.assertTrue(danger_201150)
        self.assertIn('watchdog_timer_imminent', rsn_201150)

        # Additional timestamp/duration formats (UTC, +0800, @epoch, raw usec, ms, inactive timer)
        self.assertEqual(
            cf_controlled_probe.parse_systemd_realtime_timestamp('Wed 2026-12-30 18:00:01 UTC'),
            ts_020001,
        )
        self.assertEqual(
            cf_controlled_probe.parse_systemd_realtime_timestamp('Thu 2026-12-31 02:00:01 +0800'),
            ts_020001,
        )
        self.assertEqual(cf_controlled_probe.parse_systemd_duration_sec('500ms'), 0.5)
        self.assertEqual(cf_controlled_probe.parse_systemd_duration_sec('5000000'), 5.0)
        inactive_parsed = cf_controlled_probe.parse_systemd_watchdog_timer_show(
            'LoadState=loaded\nActiveState=inactive\nNextElapseUSecRealtime=n/a\nRandomizedDelayUSec=5s\n',
            ts_015714,
        )
        self.assertFalse(inactive_parsed['watchdogTimerStateKnown'])

        # 3. End-to-end distributed dual-host CLI (--dump-host-state + --proxy-observer-cmd + --meas-observer-cmd)
        target_size = 500_000

        class Fast206Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(206)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Range', f'bytes 0-{target_size - 1}/{target_size * 2}')
                self.send_header('Content-Length', str(target_size))
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(b'D' * target_size)
                    self.wfile.flush()

        httpd = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Fast206Handler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        url = f'http://127.0.0.1:{port}/dist.bin'

        probe_script = HAP_DIR / 'cf_controlled_probe.py'
        py_exe = shlex.quote(sys.executable)
        script_q = shlex.quote(str(probe_script))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_dir = root / 'dist_proxy'
            m_dir = root / 'dist_meas'
            now_d = time.time()
            cf_busy.init_or_touch_ledger_source(p_dir, host_scope='proxy', now_ts=now_d)
            cf_busy.clear_watchdog_active(p_dir, 'wd-dist-init', now=now_d)
            cf_busy.init_or_touch_ledger_source(m_dir, host_scope='measurement', now_ts=now_d)
            (p_dir / 'proc_net_dev').write_text(
                'Inter-|   Receive                                                |  Transmit\n'
                ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
                '  eth0:   1000000     100    0    0    0     0          0         0    200000      80    0    0    0     0       0          0\n',
                encoding='utf-8',
            )
            (p_dir / 'watchdog-timer.json').write_text(
                json.dumps({
                    'nextWatchdogTimerTs': now_d + 180.0,
                    'watchdogTimerPeriodSec': 300,
                    'watchdogRandomizedDelaySec': 5.0,
                }),
                encoding='utf-8',
            )

            proxy_cmd = f'{py_exe} {script_q} --dump-host-state --host-role proxy --state-dir {shlex.quote(str(p_dir))}'
            meas_cmd = f'{py_exe} {script_q} --dump-host-state --host-role measurement --state-dir {shlex.quote(str(m_dir))}'

            # (a) Both hosts reachable & healthy -> 1 clean download succeeds (rc=0)
            out_ok = root / 'dist_ok.json'
            p_ok = subprocess.run(
                [
                    sys.executable, str(probe_script),
                    '--ledger-dir', str(root / 'client_ok'),
                    '--proxy-observer-cmd', proxy_cmd,
                    '--meas-observer-cmd', meas_cmd,
                    '--url', url, '--bytes', str(target_size),
                    '--runs', '1', '--window-sec', '15', '--min-run-sec', '1',
                    '--timer-cushion-sec', '2',
                    '--output-json', str(out_ok),
                ],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr + p_ok.stdout)
            doc_ok = json.loads(out_ok.read_text(encoding='utf-8'))
            self.assertEqual(doc_ok['cleanCompleted100MBCount'], 1)
            self.assertEqual(doc_ok['untrustedAbortedOrSkippedCount'], 0)

            # (b) Proxy host SSH disconnects (exit 255) -> MUST refuse to run (rc=3, 0 clean runs)
            dead_ssh_cmd = f'{py_exe} -c "import sys; sys.exit(255)"'
            out_pdead = root / 'dist_pdead.json'
            p_pdead = subprocess.run(
                [
                    sys.executable, str(probe_script),
                    '--ledger-dir', str(root / 'client_pdead'),
                    '--proxy-observer-cmd', dead_ssh_cmd,
                    '--meas-observer-cmd', meas_cmd,
                    '--url', url, '--bytes', str(target_size),
                    '--runs', '1', '--window-sec', '10', '--min-run-sec', '1',
                    '--max-untrusted-polls', '1',
                    '--output-json', str(out_pdead),
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_pdead.returncode, 3)
            doc_pdead = json.loads(out_pdead.read_text(encoding='utf-8'))
            self.assertFalse(doc_pdead['executed'])
            self.assertEqual(doc_pdead['cleanCompleted100MBCount'], 0)
            self.assertIn('proxy_host_unreachable:rc_255', doc_pdead['stopReason'])

            # (c) Measurement host hangs/times out -> MUST refuse to run (rc=3, 0 clean runs)
            hung_meas_cmd = f'{py_exe} -c "import time; time.sleep(2.0)"'
            out_mhung = root / 'dist_mhung.json'
            p_mhung = subprocess.run(
                [
                    sys.executable, str(probe_script),
                    '--ledger-dir', str(root / 'client_mhung'),
                    '--proxy-observer-cmd', proxy_cmd,
                    '--meas-observer-cmd', hung_meas_cmd,
                    '--observer-cmd-timeout-sec', '0.2',
                    '--url', url, '--bytes', str(target_size),
                    '--runs', '1', '--window-sec', '10', '--min-run-sec', '1',
                    '--max-untrusted-polls', '1',
                    '--output-json', str(out_mhung),
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_mhung.returncode, 3)
            doc_mhung = json.loads(out_mhung.read_text(encoding='utf-8'))
            self.assertFalse(doc_mhung['executed'])
            self.assertEqual(doc_mhung['cleanCompleted100MBCount'], 0)
            self.assertIn('measurement_host_unreachable:timeout', doc_mhung['stopReason'])

            # (d) Measurement host disconnects on post-run --since-seq fetch -> MUST invalidate completed download!
            flaky_meas_wrapper = root / 'flaky_meas_obs.py'
            flaky_meas_wrapper.write_text(
                'import subprocess, sys\n'
                'if "--since-seq" in sys.argv:\n'
                '    sys.exit(255)\n'
                f'sys.exit(subprocess.call([{sys.executable!r}, {str(probe_script)!r}, '
                f'"--dump-host-state", "--host-role", "measurement", "--state-dir", {str(m_dir)!r}] + sys.argv[1:]))\n',
                encoding='utf-8',
            )
            flaky_meas_cmd = f'{py_exe} {shlex.quote(str(flaky_meas_wrapper))}'
            out_post_disc = root / 'dist_post_disc.json'
            p_post_disc = subprocess.run(
                [
                    sys.executable, str(probe_script),
                    '--ledger-dir', str(root / 'client_post_disc'),
                    '--proxy-observer-cmd', proxy_cmd,
                    '--meas-observer-cmd', flaky_meas_cmd,
                    '--url', url, '--bytes', str(target_size),
                    '--runs', '1', '--window-sec', '15', '--min-run-sec', '1',
                    '--timer-cushion-sec', '2',
                    '--output-json', str(out_post_disc),
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(p_post_disc.returncode, 3)
            doc_post_disc = json.loads(out_post_disc.read_text(encoding='utf-8'))
            self.assertEqual(doc_post_disc['cleanCompleted100MBCount'], 0)
            self.assertEqual(doc_post_disc['untrustedAbortedOrSkippedCount'], 1)
            self.assertEqual(doc_post_disc['untrustedAttempts'][0]['status'], 'invalidated_untrusted_state')
            self.assertEqual(doc_post_disc['untrustedAttempts'][0]['scoredFullMbps'], 0.0)


class MultiplexedTLSAndDuplexServer:
    """Single-port TCP server supporting:
    1) HAProxy Layer-4 TCP health checks (0-byte connect/close),
    2) Continuous bidirectional sequenced TCP streams ('C2S <seq>\\n' -> 'S2C <tag> <s_seq> <c_seq>\\n'),
    3) Real TLS 1.2/1.3 HTTPS '/__down?bytes=N' fault injection for real /usr/bin/curl:
       - '200_fast': full 200 OK body at ~90+ Mbps
       - 'partial_18': HTTP 200 Content-Length=4000000, sends 3200000 bytes then clean TLS close -> curl rc=18
       - 'reset_56': HTTP 200 Content-Length=4000000, sends 2800000 bytes then TCP SO_LINGER(1,0) RST -> curl rc=56 (or 18)
       - '403_challenge': HTTP 403 with 'CF-Mitigated: challenge'
       - '403_plain': HTTP 403 without challenge header
    """

    def __init__(self, tag: str, ssl_ctx: ssl.SSLContext | None = None, http_mode: str = '200_fast'):
        self.tag = tag
        self.ssl_ctx = ssl_ctx
        self.http_mode = http_mode
        self.http_requests = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(64)
        self.port = self._sock.getsockname()[1]
        self._closed = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def close_listener(self):
        self._closed = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self._sock.close()
        with contextlib.suppress(OSError):
            wake = socket.create_connection(('127.0.0.1', self.port), timeout=0.05)
            wake.close()
        self._thread.join(timeout=0.5)

    def _accept_loop(self):
        while not self._closed:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket):
        conn.settimeout(5.0)
        try:
            first = conn.recv(1, socket.MSG_PEEK)
            if not first:
                conn.close()
                return
            if first == b'\x16' and self.ssl_ctx is not None:
                self._handle_https(conn)
            else:
                self._handle_sequenced_duplex(conn)
        except OSError:
            with contextlib.suppress(OSError):
                conn.close()

    def _handle_sequenced_duplex(self, conn: socket.socket):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(30.0)
        s_seq = 0
        buf = b''
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                buf += data
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    parts = line.decode('ascii', 'replace').strip().split()
                    c_seq = int(parts[1]) if len(parts) >= 2 and parts[0] == 'C2S' and parts[1].isdigit() else 0
                    reply = f'S2C {self.tag} {s_seq} {c_seq}\n'.encode('ascii')
                    conn.sendall(reply)
                    s_seq += 1
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def _handle_https(self, raw_conn: socket.socket):
        self.http_requests += 1
        mode = self.http_mode
        try:
            tls_conn = self.ssl_ctx.wrap_socket(raw_conn, server_side=True)
        except OSError:
            with contextlib.suppress(OSError):
                raw_conn.close()
            return

        req_buf = b''
        try:
            while b'\r\n\r\n' not in req_buf and len(req_buf) < 16384:
                ch = tls_conn.recv(4096)
                if not ch:
                    break
                req_buf += ch
            req_line = req_buf.splitlines()[0].decode('ascii', 'replace') if req_buf else ''
            req_bytes = 4_000_000
            if 'bytes=' in req_line:
                tail = req_line.split('bytes=', 1)[1].split()[0].split('&')[0]
                if tail.isdigit():
                    req_bytes = int(tail)

            if mode == '403_challenge':
                body = b'Just a moment... challenge'
                hdr = (
                    f'HTTP/1.1 403 Forbidden\r\n'
                    f'CF-Mitigated: challenge\r\n'
                    f'Content-Type: text/plain\r\n'
                    f'Content-Length: {len(body)}\r\n'
                    f'Connection: close\r\n\r\n'
                ).encode('ascii')
                tls_conn.sendall(hdr + body)
                with contextlib.suppress(OSError):
                    tls_conn.unwrap()
                tls_conn.close()
                return

            if mode == '403_plain':
                body = b'Origin 403 Forbidden'
                hdr = (
                    f'HTTP/1.1 403 Forbidden\r\n'
                    f'Content-Type: text/plain\r\n'
                    f'Content-Length: {len(body)}\r\n'
                    f'Connection: close\r\n\r\n'
                ).encode('ascii')
                tls_conn.sendall(hdr + body)
                with contextlib.suppress(OSError):
                    tls_conn.unwrap()
                tls_conn.close()
                return

            if mode == 'partial_18':
                send_target = min(req_bytes - 800_000, 3_200_000)
                hdr = (
                    f'HTTP/1.1 200 OK\r\n'
                    f'Content-Type: application/octet-stream\r\n'
                    f'Content-Length: {req_bytes}\r\n'
                    f'Connection: close\r\n\r\n'
                ).encode('ascii')
                tls_conn.sendall(hdr)
                REAL_SLEEP(0.03)
                blk = b'P' * 200_000
                sent = 0
                while sent < send_target:
                    n = min(len(blk), send_target - sent)
                    tls_conn.sendall(blk[:n])
                    sent += n
                REAL_SLEEP(0.04)
                # Clean TLS close_notify with short body -> deterministic curl rc=18 (CURLE_PARTIAL_FILE)
                with contextlib.suppress(OSError):
                    tls_conn.unwrap()
                tls_conn.close()
                return

            if mode == 'reset_56':
                send_target = min(req_bytes - 1_200_000, 2_800_000)
                hdr = (
                    f'HTTP/1.1 200 OK\r\n'
                    f'Content-Type: application/octet-stream\r\n'
                    f'Content-Length: {req_bytes}\r\n'
                    f'Connection: close\r\n\r\n'
                ).encode('ascii')
                tls_conn.sendall(hdr)
                REAL_SLEEP(0.03)
                blk = b'R' * 200_000
                sent = 0
                while sent < send_target:
                    n = min(len(blk), send_target - sent)
                    tls_conn.sendall(blk[:n])
                    sent += n
                REAL_SLEEP(0.04)
                # Force abrupt TCP RST without TLS close_notify -> curl rc=56 (CURLE_RECV_ERROR)
                tls_conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                tls_conn.close()
                return

            # Default '200_fast': full body at ~85-100 Mbps pure speed (0.04s TTFB + ~0.35s body for 4 MB)
            hdr = (
                f'HTTP/1.1 200 OK\r\n'
                f'Content-Type: application/octet-stream\r\n'
                f'Content-Length: {req_bytes}\r\n'
                f'Connection: close\r\n\r\n'
            ).encode('ascii')
            REAL_SLEEP(0.035)
            tls_conn.sendall(hdr)
            blk = b'F' * 250_000
            sent = 0
            while sent < req_bytes:
                n = min(len(blk), req_bytes - sent)
                tls_conn.sendall(blk[:n])
                sent += n
                REAL_SLEEP(0.018)
            with contextlib.suppress(OSError):
                tls_conn.unwrap()
            tls_conn.close()
        except OSError:
            with contextlib.suppress(OSError):
                tls_conn.close()


class SequencedDuplexStream:
    """Continuous background bidirectional sequenced TCP stream verifying zero loss, duplication,
    out-of-order delivery, or disconnect, and recording max inter-frame pause (ms) across failovers/reloads."""

    def __init__(self, connect_target, interval_sec: float = 0.015):
        if isinstance(connect_target, tuple):
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sock.settimeout(3.0)
            self._sock.connect(connect_target)
        else:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.settimeout(3.0)
            self._sock.connect(str(connect_target))
        self.interval_sec = interval_sec
        self._lock = threading.Lock()
        self._stopping = False
        self.tag = ''
        self.frames_sent = 0
        self.frames_received = 0
        self.max_pause_ms = 0.0
        self.duplicate_count = 0
        self.out_of_order_count = 0
        self.disconnect_count = 0
        self._next_expected_s_seq = 0
        self._seen_s_seqs: set[int] = set()
        self._missing_s_seqs: set[int] = set()
        self._last_rx_ns: int | None = None
        self._buf = b''

        # Synchronous initial frame to identify routed backend tag immediately
        self._exchange_one(0)
        self._next_c_seq = 1
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def _read_line(self) -> str:
        while b'\n' not in self._buf:
            ch = self._sock.recv(1024)
            if not ch:
                raise ConnectionError('EOF on sequenced stream')
            self._buf += ch
        line, self._buf = self._buf.split(b'\n', 1)
        return line.decode('ascii', 'replace').strip()

    def _exchange_one(self, c_seq: int) -> None:
        t_send_ns = time.monotonic_ns()
        self._sock.sendall(f'C2S {c_seq}\n'.encode('ascii'))
        line = self._read_line()
        t_rx_ns = time.monotonic_ns()
        parts = line.split()
        if len(parts) < 4 or parts[0] != 'S2C':
            raise RuntimeError(f'malformed S2C frame: {line!r}')
        rx_tag = parts[1]
        s_seq = int(parts[2])
        with self._lock:
            self.frames_sent += 1
            self.frames_received += 1
            if not self.tag:
                self.tag = rx_tag
            elif rx_tag != self.tag:
                self.disconnect_count += 1
            rtt_ms = (t_rx_ns - t_send_ns) / 1e6
            gap_ms = ((t_rx_ns - self._last_rx_ns) / 1e6) if self._last_rx_ns is not None else rtt_ms
            pause_ms = max(rtt_ms, max(0.0, gap_ms - self.interval_sec * 1000.0))
            if pause_ms > self.max_pause_ms:
                self.max_pause_ms = round(pause_ms, 3)
            self._last_rx_ns = t_rx_ns

            if s_seq in self._seen_s_seqs:
                self.duplicate_count += 1
            else:
                self._seen_s_seqs.add(s_seq)
                if s_seq == self._next_expected_s_seq:
                    self._next_expected_s_seq += 1
                elif s_seq > self._next_expected_s_seq:
                    for m in range(self._next_expected_s_seq, s_seq):
                        self._missing_s_seqs.add(m)
                    self._next_expected_s_seq = s_seq + 1
                else:
                    self.out_of_order_count += 1
                    self._missing_s_seqs.discard(s_seq)

    def _run_loop(self):
        while not self._stopping:
            try:
                self._exchange_one(self._next_c_seq)
                self._next_c_seq += 1
            except Exception:
                if not self._stopping:
                    with self._lock:
                        self.disconnect_count += 1
                break
            REAL_SLEEP(self.interval_sec)

    def snapshot(self, min_extra_frames: int = 3) -> dict:
        with self._lock:
            start_rx = self.frames_received
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            with self._lock:
                if self.disconnect_count > 0 or self.frames_received >= start_rx + min_extra_frames:
                    break
            REAL_SLEEP(0.01)
        with self._lock:
            lost = len(self._missing_s_seqs)
            intact = (
                self.disconnect_count == 0
                and lost == 0
                and self.duplicate_count == 0
                and self.out_of_order_count == 0
                and self.frames_received >= start_rx + min_extra_frames
            )
            return {
                'tag': self.tag,
                'intact': intact,
                'framesSent': self.frames_sent,
                'framesReceived': self.frames_received,
                'maxPauseMs': round(self.max_pause_ms, 3),
                'lostCount': lost,
                'duplicateCount': self.duplicate_count,
                'outOfOrderCount': self.out_of_order_count,
                'disconnectCount': self.disconnect_count,
            }

    def close(self):
        self._stopping = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=1.0)


def _generate_self_signed_speed_cert(tls_dir: Path) -> tuple[Path, Path]:
    tls_dir.mkdir(parents=True, exist_ok=True)
    cert_path = tls_dir / 'speed.crt'
    key_path = tls_dir / 'speed.key'
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path), '-out', str(cert_path),
            '-days', '2', '-subj', '/CN=speed.cloudflare.com',
            '-addext', 'subjectAltName=DNS:speed.cloudflare.com',
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )
    return cert_path, key_path


def run_scheme_a_all_scenarios() -> dict:
    """Execute all 10 Scheme A real-HAProxy-3.0 + watchdog + continuous bidirectional sequenced TCP
    + real HTTPS curl 18/56 & 403 scenarios, returning structured reproducible evidence."""
    if not shutil.which('haproxy'):
        raise unittest.SkipTest('haproxy binary required for Scheme A real replay')
    if not shutil.which('curl') or not shutil.which('openssl'):
        raise unittest.SkipTest('curl and openssl required for Scheme A real HTTPS 18/56/403 replay')

    w = load('cf-haproxy-watchdog')
    orig_probe_node = w.probe_node
    scenarios_out = {}

    def mk_probe(mbps: float, rc: int = 0, code: int = 200, expected: int = 4_000_000,
                 received: int | None = None, ttfb: float = 0.15, challenge: bool = False,
                 http403: bool = False):
        now_f = round(time.time(), 3)
        sz = expected if received is None else received
        if code != 200 and received is None:
            sz = 0
        is_part = (code == 200 and (rc != 0 or sz < expected))
        bps = mbps * 125_000.0
        tot = round(ttfb + (sz / bps if bps > 0 and sz > 0 else 0.5), 3)
        return {
            'rc': rc,
            'httpCode': code,
            'challenge': challenge,
            'http403': http403,
            'partial': is_part,
            'expectedBytes': expected,
            'pureSpeedBps': round(bps, 1),
            'pureMbps': round(mbps, 2),
            'apparentMbps': round(mbps, 2),
            'sizeBytes': sz,
            'ttfbSec': ttfb,
            'totalSec': max(ttfb + 0.05, tot),
            'taskStartTs': now_f,
            'taskEndTs': round(now_f + max(ttfb + 0.05, tot), 3),
            'dlStartTs': round(now_f + 0.03, 3) if (code > 0 or sz > 0) else None,
            'firstByteTs': round(now_f + ttfb, 3) if (code > 0 or sz > 0) else None,
            'dlEndTs': round(now_f + max(ttfb + 0.05, tot), 3) if (code > 0 or sz > 0) else None,
            'err': '' if rc == 0 else f'curl exit {rc}',
        }

    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert_path, key_path = _generate_self_signed_speed_cert(root / 'tls')
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

        backends: dict[str, MultiplexedTLSAndDuplexServer] = {}
        echo_ports: dict[str, int] = {}
        for sname in ('cf01', 'cf02', 'cf03_manual', 'cfbk01', 'cfbk02', 'cf_new'):
            srv = MultiplexedTLSAndDuplexServer(sname, ssl_ctx=ssl_ctx, http_mode='200_fast')
            backends[sname] = srv
            echo_ports[sname] = srv.port
            stack.callback(srv.close_listener)

        dead_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dead_s.bind(('127.0.0.1', 0))
        dead_port = dead_s.getsockname()[1]
        dead_s.close()

        def open_seq_stream(target) -> SequencedDuplexStream:
            st = SequencedDuplexStream(target)
            stack.callback(st.close)
            return st

        def probe_route_tag(target) -> str:
            st = SequencedDuplexStream(target)
            try:
                return st.tag
            finally:
                st.close()

        def check_streams(*streams: SequencedDuplexStream) -> tuple[bool, dict]:
            snaps = {}
            all_ok = True
            for idx, s in enumerate(streams):
                sp = s.snapshot()
                key = f'{sp["tag"]}#{idx + 1}' if sp['tag'] in snaps else sp['tag']
                snaps[key] = sp
                if not sp['intact']:
                    all_ok = False
            return all_ok, snaps

        def bind_watchdog(d: Path, cfg: Path, adm: Path):
            w.DIR = d
            w.CONFIG = cfg
            w.STATUS_FILE = d / 'status.json'
            w.STATE_FILE = d / 'watchdog-state.json'
            w.REPORT_FILE = d / 'watchdog.json'
            w.LOCK_FILE = d / 'lock'
            w.ADMIN_SOCK = str(adm)

        # =====================================================================
        # LAB A: Scenarios 1, 5, 6 (6a + 6b), 7, 8 on persistent HAProxy 3.0
        # =====================================================================
        dir_a = root / 'lab_a'
        dir_a.mkdir()
        fe_a = dir_a / 'fe.sock'
        adm_a = dir_a / 'admin.sock'
        cfg_a = dir_a / 'haproxy.cfg'
        cfg_a.write_text(
            f'global\n    stats socket {adm_a} level admin mode 600\n    nbthread 1\n'
            'defaults\n    mode tcp\n    timeout connect 1s\n    timeout client 60s\n    timeout server 60s\n'
            f'frontend fe\n    bind {fe_a}\n    default_backend cloudflare_nodes\n'
            'backend cloudflare_nodes\n    balance first\n    default-server inter 80ms fall 1 rise 1\n'
            f'    server cf01 127.0.0.1:{echo_ports["cf01"]} check\n'
            f'    server cf02 127.0.0.1:{echo_ports["cf02"]} check\n'
            f'    server cf03_manual 127.0.0.1:{echo_ports["cf03_manual"]} check disabled\n'
            f'    server cfbk01 127.0.0.1:{echo_ports["cfbk01"]} check backup\n'
            f'    server cfbk02 127.0.0.1:{echo_ports["cfbk02"]} check backup\n'
        )
        proc_a = subprocess.Popen(['haproxy', '-db', '-f', str(cfg_a)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(proc_a.wait, timeout=5)
        stack.callback(proc_a.terminate)

        bind_watchdog(dir_a, cfg_a, adm_a)
        for _ in range(60):
            if adm_a.exists() and len(w.get_haproxy_statuses()) == 5:
                st0 = w.get_haproxy_statuses()
                if st0.get('cf01', '').startswith('UP') and st0.get('cfbk01', '').startswith('UP'):
                    break
            REAL_SLEEP(0.05)

        w.STATUS_FILE.write_text(json.dumps({'ok': True, 'sourceOK': True, 'sourceGeneratedAt': 1798560001, 'selected': []}))

        s_cf01 = open_seq_stream(fe_a)
        assert s_cf01.tag == 'cf01'
        w.hap_cmd('set server cloudflare_nodes/cf01 state maint')
        s_cf02 = open_seq_stream(fe_a)
        assert s_cf02.tag == 'cf02'
        w.hap_cmd('set server cloudflare_nodes/cf01 state ready')
        for _ in range(30):
            if w.get_haproxy_statuses().get('cf01', '').startswith('UP'):
                break
            REAL_SLEEP(0.04)

        def run_wd(speed_by_name: dict[str, dict]):
            port_to_probe = {echo_ports[k]: v for k, v in speed_by_name.items() if k in echo_ports}
            port_to_probe[dead_port] = mk_probe(0.0, rc=7, code=0)
            w.probe_node = lambda ip, port: dict(port_to_probe[port])
            with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'):
                rc = w.main()
            assert rc == 0
            return json.loads(w.REPORT_FILE.read_text())

        # S1: Dual-primary failure -> cfbk01 confirmed UP before retiring cf01 & cf02; manual MAINT untouched
        rep_s1 = run_wd({
            'cf01': mk_probe(8.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0),
            'cfbk01': mk_probe(55.0), 'cfbk02': mk_probe(45.0),
        })
        st_s1 = w.get_haproxy_statuses()
        s_bk1 = open_seq_stream(fe_a)
        new_s1 = s_bk1.tag
        old_ok_s1, metrics_s1 = check_streams(s_cf01, s_cf02)
        scenarios_out['S1_dual_primary_failover'] = {
            'passed': st_s1['cf01'].startswith('MAINT') and st_s1['cf02'].startswith('MAINT')
                      and st_s1['cf03_manual'].startswith('MAINT') and st_s1['cfbk01'].startswith('UP')
                      and new_s1 == 'cfbk01' and old_ok_s1,
            'newConnRoutedTo': new_s1,
            'oldStreamsIntact': old_ok_s1,
            'activeBackup': rep_s1.get('activeBackup'),
            'streamMetrics': metrics_s1,
        }

        # S5: 6-minute backup minimum dwell
        rep_s5 = run_wd({
            'cf01': mk_probe(8.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0),
            'cfbk01': mk_probe(50.0), 'cfbk02': mk_probe(90.0),
        })
        new_s5 = probe_route_tag(fe_a)
        old_ok_s5, metrics_s5 = check_streams(s_cf01, s_bk1)
        scenarios_out['S5_six_minute_dwell'] = {
            'passed': rep_s5['backupDecision']['reason'] == 'minimum_dwell' and new_s5 == 'cfbk01' and old_ok_s5,
            'reason': rep_s5['backupDecision']['reason'],
            'newConnRoutedTo': new_s5,
            'oldStreamsIntact': old_ok_s5,
            'streamMetrics': metrics_s5,
        }

        # S6: >=30% 2-round challenger win + held_for_faster_backup 82 vs 65->35->65 counterexample
        state_a = json.loads(w.STATE_FILE.read_text())
        state_a['backupGuard']['since'] -= 370
        state_a['backupGuard']['observed'] -= 60
        w.STATE_FILE.write_text(json.dumps(state_a))
        rep_s6a = run_wd({
            'cf01': mk_probe(8.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0),
            'cfbk01': mk_probe(50.0), 'cfbk02': mk_probe(82.0),
        })
        s_bk2 = open_seq_stream(fe_a)
        new_s6a = s_bk2.tag
        # Exact Astra counterexample: backup 82 Mbps (0.75 * 82 = 61.5 Mbps, capped dynamic floor or 0.75*82):
        #Wait: at 82 Mbps, 0.75*82 = 61.5 Mbps; wait — 65 >= 61.5! Let's check active_fast_backup_floor():
        # In cf-haproxy-watchdog line 463: max(RECOVER_MIN_SPEED, min(9_375_000.0, 0.75 * bspeed)):
        # If backup is 92 Mbps (0.75 * 92 = 69 Mbps > 65 Mbps), or 82 Mbps vs 58->35->58 / 65->35->65:
        # Note for 65->35->65 against 82 Mbps: round 1 (65 >= 61.5 -> streak=1, stay_maint), round 2 (35 < 61.5 -> held_for_faster_backup resets streak=0!), round 3 (65 >= 61.5 -> streak=1, stay_maint -> MUST NOT reclaim on round 3!!).
        for pri_spd in (65.0, 35.0, 65.0):
            run_wd({
                'cf01': mk_probe(pri_spd), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0),
                'cfbk01': mk_probe(50.0), 'cfbk02': mk_probe(82.0),
            })
        new_s6b = probe_route_tag(fe_a)
        old_ok_s6, metrics_s6 = check_streams(s_bk1, s_bk2, s_cf01)
        scenarios_out['S6_30pct_two_wins_and_held_reset'] = {
            'passed': rep_s6a['backupDecision']['reason'] == 'confirmed_gain'
                      and new_s6a == 'cfbk02' and new_s6b == 'cfbk02'
                      and not w.get_haproxy_statuses()['cf01'].startswith('UP') and old_ok_s6,
            'switchReason': rep_s6a['backupDecision']['reason'],
            'thirdRoundReclaimedFalse': new_s6b == 'cfbk02',
            'newConnRoutedTo': new_s6b,
            'oldStreamsIntact': old_ok_s6,
            'streamMetrics': metrics_s6,
        }

        # S7: Emergency bypass when active backup cfbk02 drops < 10 Mbps (7 Mbps) inside 6-min dwell
        rep_s7 = run_wd({
            'cf01': mk_probe(8.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0),
            'cfbk01': mk_probe(42.0), 'cfbk02': mk_probe(7.0),
        })
        new_s7 = probe_route_tag(fe_a)
        old_ok_s7, metrics_s7 = check_streams(s_bk2, s_bk1)
        scenarios_out['S7_emergency_bypass'] = {
            'passed': rep_s7['backupDecision']['reason'] == 'emergency' and new_s7 == 'cfbk01' and old_ok_s7,
            'reason': rep_s7['backupDecision']['reason'],
            'newConnRoutedTo': new_s7,
            'oldStreamsIntact': old_ok_s7,
            'streamMetrics': metrics_s7,
        }

        # S8: Consecutive 2-round primary recovery + manual MAINT protection
        run_wd({'cf01': mk_probe(70.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0), 'cfbk01': mk_probe(42.0), 'cfbk02': mk_probe(30.0)})
        assert w.get_haproxy_statuses()['cf01'].startswith('MAINT')
        run_wd({'cf01': mk_probe(15.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0), 'cfbk01': mk_probe(42.0), 'cfbk02': mk_probe(30.0)})
        run_wd({'cf01': mk_probe(70.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0), 'cfbk01': mk_probe(42.0), 'cfbk02': mk_probe(30.0)})
        mid_maint_s8 = w.get_haproxy_statuses()['cf01'].startswith('MAINT')
        run_wd({'cf01': mk_probe(72.0), 'cf02': mk_probe(6.0), 'cf03_manual': mk_probe(90.0), 'cfbk01': mk_probe(42.0), 'cfbk02': mk_probe(30.0)})
        st_s8 = w.get_haproxy_statuses()
        new_s8 = probe_route_tag(fe_a)
        old_ok_s8, metrics_s8 = check_streams(s_bk1, s_cf01)
        scenarios_out['S8_two_round_recovery_and_manual_maint'] = {
            'passed': mid_maint_s8 and st_s8['cf01'].startswith('UP')
                      and st_s8['cf03_manual'].startswith('MAINT') and new_s8 == 'cf01' and old_ok_s8,
            'midRoundAfterMissStayedMaint': mid_maint_s8,
            'operatorMaintUntouched': st_s8['cf03_manual'].startswith('MAINT'),
            'newConnRoutedTo': new_s8,
            'oldStreamsIntact': old_ok_s8,
            'streamMetrics': metrics_s8,
        }

        # =====================================================================
        # LAB B: Scenarios 2, 3, 4 (with continuous sequenced old-stream proof on S4!)
        # =====================================================================
        dir_b = root / 'lab_b'
        dir_b.mkdir()
        fe_b = dir_b / 'fe.sock'
        adm_b = dir_b / 'admin.sock'
        cfg_b = dir_b / 'haproxy.cfg'
        toggle_srv = MultiplexedTLSAndDuplexServer('cf02_tog', ssl_ctx=ssl_ctx)
        tog_port = toggle_srv.port
        stack.callback(toggle_srv.close_listener)

        cfg_b.write_text(
            f'global\n    stats socket {adm_b} level admin mode 600\n    nbthread 1\n'
            'defaults\n    mode tcp\n    timeout connect 1s\n    timeout client 60s\n    timeout server 60s\n'
            f'frontend fe\n    bind {fe_b}\n    default_backend cloudflare_nodes\n'
            'backend cloudflare_nodes\n    balance first\n    default-server inter 60ms fall 1 rise 1\n'
            f'    server cf01 127.0.0.1:{echo_ports["cf01"]} check\n'
            f'    server cf02 127.0.0.1:{tog_port} check\n'
            f'    server cf03_slow 127.0.0.1:{echo_ports["cf02"]} check\n'
            f'    server cfbk01 127.0.0.1:{dead_port} check backup\n'
        )
        proc_b = subprocess.Popen(['haproxy', '-db', '-f', str(cfg_b)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(proc_b.wait, timeout=5)
        stack.callback(proc_b.terminate)
        bind_watchdog(dir_b, cfg_b, adm_b)
        for _ in range(60):
            if adm_b.exists():
                stb = w.get_haproxy_statuses()
                if (stb.get('cf01', '').startswith('UP') and stb.get('cf02', '').startswith('UP')
                        and stb.get('cf03_slow', '').startswith('UP') and stb.get('cfbk01', '').startswith('DOWN')):
                    break
            REAL_SLEEP(0.05)
        w.STATUS_FILE.write_text(json.dumps({'ok': True, 'sourceOK': True, 'sourceGeneratedAt': 1798560002, 'selected': []}))

        sb_cf01 = open_seq_stream(fe_b)
        assert sb_cf01.tag == 'cf01'
        w.hap_cmd('set server cloudflare_nodes/cf01 state maint')
        sb_cf02 = open_seq_stream(fe_b)
        assert sb_cf02.tag == 'cf02_tog'
        w.hap_cmd('set server cloudflare_nodes/cf02 state maint')
        sb_cf03 = open_seq_stream(fe_b)
        assert sb_cf03.tag == 'cf02'
        w.hap_cmd('set server cloudflare_nodes/cf01 state ready')
        w.hap_cmd('set server cloudflare_nodes/cf02 state ready')
        for _ in range(30):
            stb_init = w.get_haproxy_statuses()
            if stb_init.get('cf01', '').startswith('UP') and stb_init.get('cf02', '').startswith('UP'):
                break
            REAL_SLEEP(0.04)

        # S2: Last-available-node protection (cf01=16 Mbps, cf02=5 Mbps, cf03_slow=4 Mbps, backup DOWN -> cf01 stays UP)
        w.probe_node = lambda ip, port: mk_probe(
            16.0 if port == echo_ports['cf01'] else (5.0 if port == tog_port else (4.0 if port == echo_ports['cf02'] else 0.0)),
            rc=(0 if port != dead_port else 7),
            code=(200 if port != dead_port else 0),
        )
        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'):
            w.main()
        stb_s2 = w.get_haproxy_statuses()
        new_s2 = probe_route_tag(fe_b)
        old_ok_s2, metrics_s2 = check_streams(sb_cf01, sb_cf02, sb_cf03)
        scenarios_out['S2_last_available_node_protection'] = {
            'passed': stb_s2['cf01'].startswith('UP') and stb_s2['cf02'].startswith('MAINT')
                      and stb_s2['cf03_slow'].startswith('MAINT') and new_s2 == 'cf01' and old_ok_s2,
            'newConnRoutedTo': new_s2,
            'oldStreamsIntact': old_ok_s2,
            'streamMetrics': metrics_s2,
        }

        # S3: Replacement confirmed UP before retiring old primary
        sb_cf02.close()
        toggle_srv.close_listener()
        REAL_SLEEP(0.16)
        st_file_b = json.loads(w.STATE_FILE.read_text())
        st_file_b['nodes']['cf02']['recover_passes'] = 1
        w.STATE_FILE.write_text(json.dumps(st_file_b))

        orig_get_st = w.get_haproxy_statuses

        def get_st_after_check_delay(failures=None):
            REAL_SLEEP(0.16)
            return orig_get_st(failures)

        w.probe_node = lambda ip, port: mk_probe(
            8.0 if port == echo_ports['cf01'] else (45.0 if port == tog_port else (4.0 if port == echo_ports['cf02'] else 0.0)),
            rc=(0 if port != dead_port else 7),
            code=(200 if port != dead_port else 0),
        )
        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'), \
                patch.object(w, 'get_haproxy_statuses', side_effect=get_st_after_check_delay):
            w.main()
        stb_s3 = orig_get_st()
        rep_s3 = json.loads(w.REPORT_FILE.read_text())
        cf02_act = next(r['action'] for r in rep_s3['nodes'] if r['name'] == 'cf02')
        new_s3 = probe_route_tag(fe_b)
        old_ok_s3, metrics_s3 = check_streams(sb_cf01, sb_cf03)
        scenarios_out['S3_confirm_replacement_up_before_retire'] = {
            'passed': stb_s3['cf01'].startswith('UP') and cf02_act == 'recover_target_not_up'
                      and new_s3 == 'cf01' and old_ok_s3,
            'failedReplacementAction': cf02_act,
            'oldPrimaryKeptUp': stb_s3['cf01'].startswith('UP'),
            'newConnRoutedTo': new_s3,
            'oldStreamsIntact': old_ok_s3,
            'streamMetrics': metrics_s3,
        }

        # S4: primary_fallback emergency rescue WITH continuous sequenced old-connection verification!
        # Setup: cf01 (18 Mbps < 32 Mbps floor) is in watchdog MAINT with active old stream sb_cf01;
        # cf03_slow (9 Mbps usable slow primary) is UP with active old stream sb_cf03 + a fresh stream sb_cf03_live;
        # all backups are DOWN -> watchdog rescues faster cf01 (18 Mbps > 9 Mbps / 0.80) via primary_fallback and
        # retires cf03_slow to MAINT without breaking either sb_cf01 or sb_cf03 or sb_cf03_live!
        w.hap_cmd('set server cloudflare_nodes/cf01 state maint')
        w.hap_cmd('set server cloudflare_nodes/cf03_slow state ready')
        for _ in range(30):
            if orig_get_st().get('cf03_slow', '').startswith('UP'):
                break
            REAL_SLEEP(0.04)
        sb_cf03_live = open_seq_stream(fe_b)
        assert sb_cf03_live.tag == 'cf02'

        st_file_b = json.loads(w.STATE_FILE.read_text())
        st_file_b['nodes']['cf01'] = {'endpoint': f'127.0.0.1:{echo_ports["cf01"]}', 'tripped_by_watchdog': True, 'recover_passes': 0}
        st_file_b['nodes']['cf03_slow'] = {'endpoint': f'127.0.0.1:{echo_ports["cf02"]}', 'tripped_by_watchdog': False, 'recover_passes': 0}
        w.STATE_FILE.write_text(json.dumps(st_file_b))
        w.probe_node = lambda ip, port: mk_probe(
            18.0 if port == echo_ports['cf01'] else (9.0 if port == echo_ports['cf02'] else 0.0),
            rc=(0 if port in (echo_ports['cf01'], echo_ports['cf02']) else 7),
            code=(200 if port in (echo_ports['cf01'], echo_ports['cf02']) else 0),
        )
        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'):
            w.main()
        rep_s4 = json.loads(w.REPORT_FILE.read_text())
        stb_s4 = orig_get_st()
        new_s4 = probe_route_tag(fe_b)
        old_ok_s4, metrics_s4 = check_streams(sb_cf01, sb_cf03, sb_cf03_live)
        scenarios_out['S4_primary_fallback_emergency_rescue'] = {
            'passed': rep_s4['backupDecision'].get('reason') == 'primary_fallback'
                      and rep_s4['backupDecision'].get('emergencyRescue') is True
                      and stb_s4['cf01'].startswith('UP')
                      and stb_s4['cf03_slow'].startswith('MAINT')
                      and new_s4 == 'cf01'
                      and old_ok_s4,
            'reason': rep_s4['backupDecision'].get('reason'),
            'emergencyRescueFlag': rep_s4['backupDecision'].get('emergencyRescue'),
            'newConnRoutedTo': new_s4,
            'oldStreamsIntact': old_ok_s4,
            'streamMetrics': metrics_s4,
        }

        # =====================================================================
        # LAB C: Scenario 9 (Concurrent seamless HAProxy 3.0 -x -sf reload + continuous sequenced TCP stream)
        # =====================================================================
        dir_c = root / 'lab_c'
        dir_c.mkdir()
        tmp_fe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_fe_sock.bind(('127.0.0.1', 0))
        fe_c_port = tmp_fe_sock.getsockname()[1]
        tmp_fe_sock.close()
        adm_c = dir_c / 'admin.sock'
        cfg_c = dir_c / 'haproxy.cfg'
        pid_c = dir_c / 'haproxy.pid'

        def render_c(pri_server: str) -> str:
            return (
                f'global\n    stats socket {adm_c} level admin mode 600 expose-fd listeners\n'
                f'    pidfile {pid_c}\n    nbthread 1\n'
                'defaults\n    mode tcp\n    timeout connect 1s\n    timeout client 60s\n    timeout server 60s\n'
                f'frontend fe\n    bind 127.0.0.1:{fe_c_port}\n    default_backend cloudflare_nodes\n'
                'backend cloudflare_nodes\n    balance first\n    default-server inter 80ms fall 1 rise 1\n'
                f'    server cf01 127.0.0.1:{echo_ports[pri_server]} check\n'
                f'    server cfbk01 127.0.0.1:{echo_ports["cfbk01"]} check backup\n'
            )

        cfg_c.write_text(render_c('cf01'))
        proc_c = subprocess.Popen([shutil.which('haproxy'), '-db', '-f', str(cfg_c)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(lambda: proc_c.wait(timeout=5) if proc_c.poll() is None else None)
        stack.callback(lambda: proc_c.terminate() if proc_c.poll() is None else None)
        bind_watchdog(dir_c, cfg_c, adm_c)
        for _ in range(60):
            if adm_c.exists():
                try:
                    if w.get_haproxy_statuses().get('cf01', '').startswith('UP'):
                        break
                except OSError:
                    pass
            REAL_SLEEP(0.05)

        w.STATUS_FILE.write_text(json.dumps({'ok': True, 'sourceOK': True, 'sourceGeneratedAt': 1798560010, 'selected': []}))
        s_across_reload = open_seq_stream(('127.0.0.1', fe_c_port))
        assert s_across_reload.tag == 'cf01'

        reloaded_proc = [None]

        def cleanup_reloaded():
            p2 = reloaded_proc[0]
            if p2 is not None and p2.poll() is None:
                p2.terminate()
                with contextlib.suppress(Exception):
                    p2.wait(timeout=5)

        stack.callback(cleanup_reloaded)

        def probe_triggers_concurrent_reload(ip, port):
            if reloaded_proc[0] is None:
                tmp_c = dir_c / 'haproxy.cfg.new'
                tmp_c.write_text(render_c('cf_new'))
                os.replace(tmp_c, cfg_c)
                reloaded_proc[0] = subprocess.Popen(
                    [shutil.which('haproxy'), '-db', '-f', str(cfg_c), '-x', str(adm_c), '-sf', str(proc_c.pid)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                REAL_SLEEP(0.25)
            return mk_probe(8.0 if port == echo_ports['cf01'] else 80.0)

        w.probe_node = probe_triggers_concurrent_reload
        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'):
            w.main()
        rep_s9 = json.loads(w.REPORT_FILE.read_text())
        for _ in range(40):
            try:
                if w.get_haproxy_statuses().get('cf01', '').startswith('UP'):
                    break
            except OSError:
                pass
            REAL_SLEEP(0.05)
        new_s9 = ''
        for _ in range(20):
            new_s9 = probe_route_tag(('127.0.0.1', fe_c_port))
            if new_s9 == 'cf_new':
                break
            REAL_SLEEP(0.05)
        old_across_reload_ok, metrics_s9 = check_streams(s_across_reload)
        scenarios_out['S9_concurrent_reload_and_generation_switch'] = {
            'passed': 'replaced during watchdog pass' in (rep_s9['backupDecision'].get('aborted') or '')
                      and w.get_haproxy_statuses()['cf01'].startswith('UP')
                      and new_s9 == 'cf_new' and old_across_reload_ok,
            'abortedSafely': rep_s9['backupDecision'].get('aborted'),
            'newGenPrimaryStayedUp': w.get_haproxy_statuses()['cf01'].startswith('UP'),
            'newConnRoutedTo': new_s9,
            'oldStreamAcrossReloadIntact': old_across_reload_ok,
            'oldStreamsIntact': old_across_reload_ok,
            'streamMetrics': metrics_s9,
        }

        # =====================================================================
        # LAB D: Scenario 10 — REAL HTTPS Server + REAL /usr/bin/curl (UNMOCKED probe_node!)
        #        Testing real HTTP 200 partial truncation (curl rc=18), real TCP RST mid-body (curl rc=56),
        #        real HTTP 403 CF-Mitigated: challenge (unavailable vs live fail), and real plain HTTP 403!
        # =====================================================================
        dir_d = root / 'lab_d'
        dir_d.mkdir()
        fe_d = dir_d / 'fe.sock'
        adm_d = dir_d / 'admin.sock'
        cfg_d = dir_d / 'haproxy.cfg'
        cfg_d.write_text(
            f'global\n    stats socket {adm_d} level admin mode 600\n    nbthread 1\n'
            'defaults\n    mode tcp\n    timeout connect 1s\n    timeout client 60s\n    timeout server 60s\n'
            f'frontend fe\n    bind {fe_d}\n    default_backend cloudflare_nodes\n'
            'backend cloudflare_nodes\n    balance first\n    default-server inter 80ms fall 1 rise 1\n'
            f'    server cf01 127.0.0.1:{echo_ports["cf01"]} check\n'
            f'    server cf02 127.0.0.1:{echo_ports["cf02"]} check\n'
            f'    server cf03 127.0.0.1:{echo_ports["cf03_manual"]} check\n'
            f'    server cfbk01 127.0.0.1:{echo_ports["cfbk01"]} check backup\n'
        )
        proc_d = subprocess.Popen(['haproxy', '-db', '-f', str(cfg_d)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(proc_d.wait, timeout=5)
        stack.callback(proc_d.terminate)
        bind_watchdog(dir_d, cfg_d, adm_d)
        for _ in range(60):
            if adm_d.exists() and w.get_haproxy_statuses().get('cf02', '').startswith('UP'):
                break
            REAL_SLEEP(0.05)

        now_d = int(time.time())
        proof_rows = [{'status': 206, 'bytes': 50_000_000, 'seconds': 4.0, 'mbps': 100.0}] * 3
        w.STATUS_FILE.write_text(json.dumps({
            'ok': True, 'sourceOK': True, 'sourceGeneratedAt': now_d,
            'selected': [
                {
                    'endpoint': f'127.0.0.1:{echo_ports["cf02"]}',
                    'checkedAt': now_d - 60,
                    'minimumMbps': 100.0,
                    'wsAttempts': 3,
                    'wsAverageMilliseconds': 320.0,
                    'rows': proof_rows,
                },
                {
                    'endpoint': f'127.0.0.1:{echo_ports["cf03_manual"]}',
                    'checkedAt': now_d - 60,
                    'minimumMbps': 100.0,
                    'wsAttempts': 3,
                    'wsAverageMilliseconds': 320.0,
                    'rows': proof_rows,
                },
            ],
        }))

        # Put cf01 in watchdog-owned MAINT (streak=1) so partial 3.2MB/4MB response is tested against recovery!
        w.hap_cmd('set server cloudflare_nodes/cf01 state maint')
        w.STATE_FILE.write_text(json.dumps({
            'sourceGeneratedAt': now_d,
            'nodes': {
                'cf01': {'endpoint': f'127.0.0.1:{echo_ports["cf01"]}', 'tripped_by_watchdog': True, 'recover_passes': 1},
            },
        }))
        sd_cf02 = open_seq_stream(fe_d)
        assert sd_cf02.tag == 'cf02'
        w.hap_cmd('set server cloudflare_nodes/cf02 state maint')
        sd_cf03 = open_seq_stream(fe_d)
        assert sd_cf03.tag == 'cf03_manual'
        w.hap_cmd('set server cloudflare_nodes/cf02 state ready')
        for _ in range(30):
            if w.get_haproxy_statuses().get('cf02', '').startswith('UP'):
                break
            REAL_SLEEP(0.04)

        # Restore UNMOCKED real-curl w.probe_node and trust ephemeral speed.cloudflare.com CA via CURL_CA_BUNDLE!
        w.probe_node = orig_probe_node
        stack.enter_context(patch.dict(os.environ, {'CURL_CA_BUNDLE': str(cert_path)}))

        # Round 10A (Real HTTPS + Real curl):
        # - cf01 serves real HTTP 200 truncated at 3.2 MB of 4/6 MB -> real curl exits rc=18 (CURLE_PARTIAL_FILE)!
        # - cf02 serves real HTTP 403 with 'CF-Mitigated: challenge' while SSH check returns 'unavailable' -> kept UP!
        # - cf03 serves real plain HTTP 403 (no challenge header) -> NOT treated as CF challenge, tripped cleanly!
        # - cfbk01 serves real HTTP 200 full fast transfer!
        backends['cf01'].http_mode = 'partial_18'
        backends['cf02'].http_mode = '403_challenge'
        backends['cf03_manual'].http_mode = '403_plain'
        backends['cfbk01'].http_mode = '200_fast'

        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'), \
                patch.object(w.cf_challenge, 'measure', return_value={'outcome': 'unavailable'}):
            w.main()
        std_10a = w.get_haproxy_statuses()
        rep_10a = json.loads(w.REPORT_FILE.read_text())
        state_10a = json.loads(w.STATE_FILE.read_text())
        p_cf01_10a = next(n['probe'] for n in rep_10a['nodes'] if n['name'] == 'cf01')
        p_cf02_10a = next(n['probe'] for n in rep_10a['nodes'] if n['name'] == 'cf02')
        p_cf03_10a = next(n['probe'] for n in rep_10a['nodes'] if n['name'] == 'cf03')

        partial_18_real_ok = (
            p_cf01_10a['rc'] == 18
            and p_cf01_10a['httpCode'] == 200
            and p_cf01_10a['partial'] is True
            and p_cf01_10a['sizeBytes'] == 3_200_000
            and std_10a['cf01'].startswith('MAINT')
            and state_10a['nodes']['cf01']['recover_passes'] == 0
        )
        challenge_unavail_real_ok = (
            p_cf02_10a['rc'] == 0
            and p_cf02_10a['httpCode'] == 403
            and p_cf02_10a['challenge'] is True
            and std_10a['cf02'].startswith('UP')
        )
        plain_403_distinguished_ok = (
            p_cf03_10a['rc'] == 0
            and p_cf03_10a['httpCode'] == 403
            and p_cf03_10a['challenge'] is False
            and p_cf03_10a['http403'] is True
            and std_10a['cf03'].startswith('MAINT')
        )

        # Round 10B (Real HTTPS + Real curl):
        # - cf01 serves real HTTP 200 + mid-body TCP SO_LINGER RST (2.8 MB) -> real curl exits non-zero (rc=56 / recv error)!
        # - cf02 serves real HTTP 403 challenge and live check returns 'slow' (8 Mbps) -> stale proof blocked, switches to cfbk01!
        backends['cf01'].http_mode = 'reset_56'
        backends['cf02'].http_mode = '403_challenge'
        backends['cfbk01'].http_mode = '200_fast'

        with contextlib.redirect_stdout(io.StringIO()), patch.object(w.time, 'sleep'), \
                patch.object(w.cf_challenge, 'measure', return_value={'outcome': 'slow', 'mbps': 8.0, 'fullMbps': 7.5, 'ttfbSec': 0.4}):
            w.main()
        std_10b = w.get_haproxy_statuses()
        rep_10b = json.loads(w.REPORT_FILE.read_text())
        p_cf01_10b = next(n['probe'] for n in rep_10b['nodes'] if n['name'] == 'cf01')
        p_bk_10b = next(b['probe'] for b in rep_10b['backups'] if b['name'] == 'cfbk01')
        reset_real_ok = (
            p_cf01_10b['rc'] in (56, 18, 35)
            and p_cf01_10b['rc'] != 0
            and p_cf01_10b['httpCode'] == 200
            and p_cf01_10b['partial'] is True
            and 0 < p_cf01_10b['sizeBytes'] < p_cf01_10b['expectedBytes']
        )
        bk_real_200_ok = (
            p_bk_10b['rc'] == 0
            and p_bk_10b['httpCode'] == 200
            and p_bk_10b['partial'] is False
            and p_bk_10b['sizeBytes'] == p_bk_10b['expectedBytes']
        )
        new_10b = probe_route_tag(fe_d)
        old_ok_10b, metrics_s10 = check_streams(sd_cf02, sd_cf03)

        # Verify unified download-ledger.jsonl on proxy Lab D captured real curl direct, retry, backup, and 403 checks!
        lab_d_recs, lab_d_meta = cf_busy.read_download_ledger(dir_d, host_scope='proxy')
        d_win_start = float(lab_d_meta.get('continuousSinceTs') or lab_d_recs[0]['taskStartTs'])
        d_win_end = float(lab_d_meta.get('watermarkTs') or lab_d_recs[-1]['taskEndTs'])
        lab_d_cov = cf_busy.merge_and_verify_ledger_coverage(
            lab_d_recs, lab_d_meta, d_win_start, d_win_end, snapshot_captured_ts=d_win_end + 1.0
        )
        cats_d = {r['category'] for r in lab_d_recs}
        statuses_d = {r['status'] for r in lab_d_recs}

        scenarios_out['S10_partial_curl_18_56_and_mixed_403'] = {
            'passed': (
                partial_18_real_ok
                and challenge_unavail_real_ok
                and plain_403_distinguished_ok
                and reset_real_ok
                and bk_real_200_ok
                and std_10b['cf01'].startswith('MAINT')
                and std_10b['cf02'].startswith('MAINT')
                and std_10b['cfbk01'].startswith('UP')
                and rep_10b['proxyAssist']['grace'] == []
                and new_10b == 'cfbk01'
                and old_ok_10b
                and lab_d_cov['coverageVerified']
                and {'watchdog-direct', 'watchdog-retry', 'watchdog-backup', 'fault-check-403'}.issubset(cats_d)
            ),
            'realHttpAndCurlExecuted': True,
            'partialRc18RealCurl': {
                'rc': p_cf01_10a['rc'],
                'httpCode': p_cf01_10a['httpCode'],
                'receivedBytes': p_cf01_10a['sizeBytes'],
                'expectedBytes': p_cf01_10a['expectedBytes'],
                'rejectedAndStreakReset': partial_18_real_ok,
            },
            'resetMidBodyRealCurl': {
                'rc': p_cf01_10b['rc'],
                'httpCode': p_cf01_10b['httpCode'],
                'receivedBytes': p_cf01_10b['sizeBytes'],
                'expectedBytes': p_cf01_10b['expectedBytes'],
                'rejected': reset_real_ok,
            },
            'real403ChallengeUnavailableKeptUp': challenge_unavail_real_ok,
            'real403PlainDistinguishedAndTripped': plain_403_distinguished_ok,
            'staleProofBlockedOnLiveChallengeFail': rep_10b['proxyAssist']['grace'] == [],
            'unifiedLedgerCategoriesCaptured': sorted(cats_d),
            'unifiedLedgerStatusesCaptured': sorted(statuses_d),
            'unifiedLedgerCoverageVerified': lab_d_cov['coverageVerified'],
            'newConnRoutedTo': new_10b,
            'oldStreamsIntact': old_ok_10b,
            'streamMetrics': metrics_s10,
        }

    w.probe_node = orig_probe_node
    all_passed = all(v['passed'] for v in scenarios_out.values())
    return {'allScenariosPassed': all_passed, 'scenarioCount': len(scenarios_out), 'scenarios': scenarios_out}


@unittest.skipUnless(shutil.which('haproxy'), 'HAProxy binary required')
class SchemeARealHAProxyReplayTests(unittest.TestCase):
    def test_all_10_scheme_a_scenarios_with_real_haproxy_sequenced_tcp_and_real_https_curl(self):
        res = run_scheme_a_all_scenarios()
        self.assertEqual(res['scenarioCount'], 10)
        for name, detail in res['scenarios'].items():
            self.assertTrue(detail['passed'], f'{name} failed: {detail}')
            self.assertTrue(detail.get('oldStreamsIntact'), f'{name} missing oldStreamsIntact: {detail}')
            for s_key, sm in (detail.get('streamMetrics') or {}).items():
                self.assertEqual(sm['lostCount'], 0, f'{name}:{s_key} lost frames: {sm}')
                self.assertEqual(sm['duplicateCount'], 0, f'{name}:{s_key} duplicate frames: {sm}')
                self.assertEqual(sm['outOfOrderCount'], 0, f'{name}:{s_key} out-of-order frames: {sm}')
                self.assertEqual(sm['disconnectCount'], 0, f'{name}:{s_key} disconnected: {sm}')
        self.assertTrue(res['allScenariosPassed'])


if __name__ == '__main__':
    unittest.main()
