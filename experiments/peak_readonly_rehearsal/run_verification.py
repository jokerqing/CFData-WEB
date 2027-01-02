#!/usr/bin/env -S python3 -B
"""Single-command clean-checkout offline verification entry point for `experiments/peak_readonly_rehearsal`.

Separates:
  1. Regular unit & contract tests (no network namespace or external binaries required),
  2. Network-namespace (`unshare -Urn`, `lo`-only) loopback integration tests (pure-Python TLS/HTTP reuse,
     real OpenSSH `sshd` + `ControlMaster` when `sshd` is installed or `CF_REHEARSAL_SSHD_BIN` is set, and
     real `Xray` + compiled `Go` worker E2E when `xray` and `go` are installed or `CF_REHEARSAL_{XRAY,GO}_BIN` are set),
  3. Opt-in private historical original SHA-256 verification (`--private-manifest-json`, disabled in clean checkout).

Clean-checkout usage (single command):
    PYTHONDONTWRITEBYTECODE=1 python3 -B experiments/peak_readonly_rehearsal/run_verification.py
"""
from __future__ import annotations

import os
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
os.environ['CFDATA_FORBID_PROD_PATHS'] = '1'
sys.dont_write_bytecode = True

import argparse
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import itertools
import json
from pathlib import Path
import platform
import pwd
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from typing import Any

if not __debug__:
    raise SystemExit('Assertions must be enabled (do not run with python -O)')

ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parents[1]
REPO_HAPROXY_DIR = REPO_ROOT / 'ops' / 'haproxy'

for _p in (str(ROOT), str(REPO_HAPROXY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import readonly_route_admission_adapter as rev5  # noqa: E402
import recalculate_rehearsal_metrics as recalc  # noqa: E402
import run_live_zero_download_rehearsal as live  # noqa: E402
import loopback_test_harness as harness  # noqa: E402

CST = timezone(timedelta(hours=8))
SYNTH_GEN_INT = 1798807440

def alloc_free_loopback_port(bind_ip: str = '127.0.0.1') -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((bind_ip, 0))
        return int(s.getsockname()[1])


def _make_valid_v3_record(
    *,
    seq: int,
    prev_hash: str,
    host_scope: str,
    category: str,
    ts_base: float,
    anon_ep: str = 'EP-112233445566',
    anon_gen: str = 'G-7bd9b8ac',
) -> dict[str, Any]:
    rec = {
        'seq': int(seq),
        'prevHash': str(prev_hash),
        'hostScope': str(host_scope),
        'category': str(category),
        'roundIndex': 1,
        'taskStartTs': round(ts_base - 0.30, 3),
        'taskEndTs': round(ts_base - 0.05, 3),
        'requestedBytes': 1048576,
        'receivedBytes': 1048576,
        'httpStatus': 206,
        'exitCode': 0,
        'status': 'ok',
        'anonEndpoint': anon_ep,
        'anonGen': anon_gen,
    }
    rec['recordHash'] = live.cf_busy.compute_ledger_record_hash(rec)
    return rec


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


def make_two_origin_bundle(
    ep_cf01: str,
    ep_cf02: str,
    *,
    now_wall: float,
    now_mono: float = 5000.0,
    wd_period_sec: int = 120,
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
    p_brk, m_brk, p_obs, m_obs = make_clean_clock_brackets(now_wall, now_mono)

    recent_slot_lbl, recent_slot_unix = _most_recent_nsb_slot(now_wall)
    hk_rules = [
        {'onCalendar': '*-*-* 21:18:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 19:58:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 19:13:00 Asia/Shanghai', 'nextElapseTs': None},
        {'onCalendar': '*-*-* 02,12:18:00 Asia/Shanghai', 'nextElapseTs': None},
    ]
    p_sched = {
        'ok': True,
        'proxyTimers': {
            'cf-haproxy-watchdog.timer': {'id': 'cf-haproxy-watchdog.timer', 'active': True, 'activeState': 'active', 'subState': 'waiting', 'randomizedDelaySec': 5.0},
            'cf-haproxy-watchdog.service': {'id': 'cf-haproxy-watchdog.service', 'active': False, 'activeState': 'inactive', 'subState': 'dead', 'randomizedDelaySec': 0.0},
            'cf-haproxy-update.timer': {'id': 'cf-haproxy-update.timer', 'active': True, 'activeState': 'active', 'subState': 'waiting', 'randomizedDelaySec': 10.0, 'monotonicPeriodSec': 900.0},
        },
        'refreshStatus': {'ok': True, 'inProgress': False, 'anonGen': rev5.anon_generation(SYNTH_GEN_INT)},
        'proxyLedgerTailByCategory': {},
    }
    m_sched = {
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
                'calendarRules': [{'onCalendar': '*-*-* *:*:37', 'nextElapseTs': round(now_wall + 30.0, 3)}],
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
            'publishedAnonGen': rev5.anon_generation(SYNTH_GEN_INT),
            'hasPublishedGen': True,
        },
        'proxyQualityMeta': {
            'generatedAt': SYNTH_GEN_INT,
            'anonGen': rev5.anon_generation(SYNTH_GEN_INT),
            'scheduleSlot': recent_slot_lbl,
            'nodeCount': 22,
        },
        'retestPending': None,
        'retestActive': {
            'generatedAt': SYNTH_GEN_INT,
            'anonGen': rev5.anon_generation(SYNTH_GEN_INT),
            'hasCandidateReview': True,
            'reviewStartedAt': SYNTH_GEN_INT,
            'reviewFinishedAt': SYNTH_GEN_INT + 750,
        },
        'measLedgerTailByCategory': {},
    }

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


def evaluate_via_sandwich_and_merge(
    b: dict[str, Any],
    *,
    session_anchor: dict[str, float] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    p_remote = rev5.evaluate_proxy_readonly_sandwich(
        b['preRaw'],
        b['bodyDump'],
        b['postRaw'],
        current_manifest_exists=False,
        fixed_target_evidence_spec=None,
    )
    if 'proxySchedulePart' in b['bodyDump']:
        p_remote['proxySchedulePart'] = b['bodyDump']['proxySchedulePart']
    merged = rev5.merge_dual_host_and_map_route(
        p_remote,
        b['measDump'],
        arrival_wall_ts=b['nowWall'],
        arrival_mono_ts=b['nowMono'],
        call_elapsed_sec=0.06,
        proxy_clock_bracket=b['proxyBracket'],
        meas_clock_bracket=b['measBracket'],
        session_clock_anchor=session_anchor,
        require_session_clock_anchor=True,
        local_fixed_target_evidence_spec=None,
        require_real_xray_evidence=True,
    )
    gates = rev5.evaluate_three_gate_admission(
        merged,
        arrival_wall_ts=b['nowWall'],
        v3_coordinator_mod=live.v3_rec,
        cf_controlled_probe_mod=live.cf_controlled_probe,
        session_elapsed_mono_sec=0.0,
        remaining_blocks_needed=5,
    )
    return merged, gates


def check_strict_boolean_snapshot_consistency_four_checkpoints() -> dict[str, Any]:
    """P0 #1: Verify explicit boolean `True` requirement (`type(v) is bool and v is True`) across ALL 4 checkpoints:
      1) Adapter merge (`merge_dual_host_and_map_route` + `evaluate_three_gate_admission`),
      2) Collector per-round check (`verify_round_host_four_point_cursor`),
      3) Report reading (`evaluate_rehearsal_acceptance` + `evaluate_selftest_short_threshold`),
      4) Independent recalculator (`recompute_host_four_point_standalone` + `generate_independent_rehearsal_acceptance`).
    Includes all 9,192 exhaustive cursor product cases, non-boolean values, report marker deletions, and real filesystem snapshots.
    """
    def check_pair(scope: str, start: Any, obs: Any, snap: Any, after: Any, batch: list[dict[str, Any]], obs_flag: Any = True, rb_flag: Any = True) -> list[bool]:
        x = live.verify_round_host_four_point_cursor(
            host_scope=scope,
            start_cursor=start,
            observe_seq=obs,
            readback_snapshot_seq=snap,
            new_records=batch,
            prev_tail_hash=None,
            obs_snapshot_consistent=obs_flag,
            rb_snapshot_consistent=rb_flag,
            reported_cursor_after=after,
            check_reported_cursor_after=True,
        )
        y = recalc.recompute_host_four_point_standalone(
            host_scope=scope,
            start_cur=start,
            obs_seq=obs,
            rb_snap_seq=snap,
            cur_after=after,
            host_recs=batch,
            prev_hash=None,
            obs_snap_ok=obs_flag,
            rb_snap_ok=rb_flag,
        )
        return [x['ok'], y[0]]

    # 1) Exhaustive 9,192 cursor product cases
    n = 0
    for host in ('proxy', 'measurement'):
        for a, b, c, d in itertools.product([0, 1, 2, 3, None, False, -1, '1'], repeat=4):
            expect = all(type(i) is int and i >= 0 for i in (a, b, c, d)) and a == b == c == d
            assert check_pair(host, a, b, c, d, []) == [expect, expect], (host, a, b, c, d)
            n += 1
        rows = []
        for i in range(4):
            r = dict(
                seq=i + 1,
                prevHash=rows[-1]['recordHash'] if rows else 'GENESIS',
                hostScope=host,
                category='retest',
                roundIndex=1,
                taskStartTs=1798807445 + i,
                taskEndTs=1798807445.5 + i,
                requestedBytes=512,
                receivedBytes=512,
                httpStatus=206,
                exitCode=0,
                status='ok',
                anonEndpoint='EP-112233445566',
                anonGen='G-12345678',
            )
            r['recordHash'] = live.cf_busy.compute_ledger_record_hash(r)
            rows.append(r)
        for o, s, e, k in itertools.product(range(5), range(5), range(5), range(1, 5)):
            valid = (o <= s and s == e == k)
            assert check_pair(host, 0, o, s, e, rows[:k]) == [valid, valid], (o, s, e, k)
            n += 1
        assert check_pair(host, 0, 0, 1, 1, [dict(rows[0], receivedBytes=4)]) == [False, False]
        assert check_pair(host, 1, 1, 1, 1, [], True, False) == [False, False]
        assert check_pair(host, 1, 1, 1, 1, [], False, True) == [False, False]
    assert n == 9192

    # 2) Non-boolean / missing values MUST be rejected at ALL 4 checkpoints!
    bad_flags: list[tuple[str, Any]] = [
        ('null', None),
        ('int_zero', 0),
        ('int_one', 1),
        ('str_false', 'false'),
        ('str_true', 'true'),
        ('bool_false', False),
        ('empty_list', []),
        ('empty_dict', {}),
    ]
    non_bool_results: dict[str, Any] = {}
    now_w = datetime(2027, 1, 1, 20, 44, 10, tzinfo=CST).timestamp()
    anc = {'anchorWallTs': now_w, 'anchorMonoTs': 5000.0}
    for lbl, bad_v in bad_flags:
        # Checkpoint 2 & 4 direct function checks on both obs_flag and rb_flag across both hosts
        for host in ('proxy', 'measurement'):
            assert check_pair(host, 1, 1, 1, 1, [], obs_flag=bad_v, rb_flag=True) == [False, False], (lbl, host, 'obs')
            assert check_pair(host, 1, 1, 1, 1, [], obs_flag=True, rb_flag=bad_v) == [False, False], (lbl, host, 'rb')
        # Checkpoint 1 (Adapter merge + Gate 1): bad_v on proxy and bad_v on measurement
        b_p = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=now_w)
        b_p['bodyDump']['proxyLedgerSnapshotConsistent'] = bad_v
        m_p, g_p = evaluate_via_sandwich_and_merge(b_p, session_anchor=anc)
        assert m_p['proxyLedgerSnapshotConsistent'] is False and m_p['collectionFault'] is True and g_p['isCollectionFault'] is True, (lbl, 'adapter_proxy')

        b_m = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=now_w)
        b_m['measDump']['measLedgerSnapshotConsistent'] = bad_v
        m_m, g_m = evaluate_via_sandwich_and_merge(b_m, session_anchor=anc)
        assert m_m['measLedgerSnapshotConsistent'] is False and m_m['collectionFault'] is True and g_m['isCollectionFault'] is True, (lbl, 'adapter_meas')
        non_bool_results[lbl] = {'rejectedAtAdapterCollectorReportRecalc': True}

    # Missing default arg on verify_round_host_four_point_cursor must ALSO reject!
    omitted_res = live.verify_round_host_four_point_cursor(
        host_scope='proxy',
        start_cursor=1,
        observe_seq=1,
        readback_snapshot_seq=1,
        new_records=[],
        prev_tail_hash=None,
    )
    assert omitted_res['ok'] is False

    # Missing keys on proxy, measurement, and BOTH in adapter merge
    for miss_mode in ('proxy', 'meas', 'both'):
        b_ms = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=now_w)
        if miss_mode in ('proxy', 'both'):
            del b_ms['bodyDump']['proxyLedgerSnapshotConsistent']
        if miss_mode in ('meas', 'both'):
            del b_ms['measDump']['measLedgerSnapshotConsistent']
        m_ms, g_ms = evaluate_via_sandwich_and_merge(b_ms, session_anchor=anc)
        assert m_ms['collectionFault'] is True and g_ms['isCollectionFault'] is True and g_ms['gate1_fieldCompleteness']['passed'] is False

    # 3) Real valid dual-host filesystem snapshot (`capture_explicit_ledger_snapshot_readonly`) -> explicit bool True!
    with tempfile.TemporaryDirectory(prefix='.rev5-real-snap-') as td_s:
        td = Path(td_s)
        p_dir = td / 'proxy_ledger'
        m_dir = td / 'meas_ledger'
        m_rt = td / 'meas_rt'
        p_dir.mkdir(parents=True)
        m_dir.mkdir(parents=True)
        m_rt.mkdir(parents=True)
        p_ep = p_dir / 'cf-haproxy-watchdog'
        p_ep.write_text('#!/bin/sh\n', encoding='utf-8')
        p_ep.chmod(0o755)
        for fn in ('cfdata', 'cfdata-hk-watch', 'cfdata-retest', 'cfdata-challenge'):
            ep = m_rt / fn
            ep.write_text('#!/bin/sh\n', encoding='utf-8')
            ep.chmod(0o755)
        prev_fb = os.environ.pop('CFDATA_FORBID_PROD_PATHS', None)
        try:
            live.cf_busy.init_or_touch_ledger_source(p_dir, host_scope='proxy', entrypoint_path=p_ep, now_ts=now_w - 5.0)
            live.cf_busy.append_download_record(
                p_dir, category='watchdog-direct', task_start_ts=100.0, task_end_ts=101.0,
                download_start_ts=100.1, first_byte_ts=100.2, download_end_ts=100.9,
                requested_bytes=4096, received_bytes=4096, http_status=206, exit_code=0,
                status='ok', failure_reason='', preempted=False, endpoint='127.0.0.22:443',
                generation=SYNTH_GEN_INT, round_index=1, host_scope='proxy',
            )
            live.cf_busy.init_or_touch_ledger_source(m_dir, host_scope='measurement', runtime_dir=m_rt, now_ts=now_w - 5.0)
            live.cf_busy.append_download_record(
                m_dir, category='hk-watch', task_start_ts=100.0, task_end_ts=101.0,
                download_start_ts=100.1, first_byte_ts=100.2, download_end_ts=100.9,
                requested_bytes=4096, received_bytes=4096, http_status=206, exit_code=0,
                status='ok', failure_reason='', preempted=False, endpoint='127.0.0.11:443',
                generation=SYNTH_GEN_INT, round_index=1, host_scope='measurement',
            )
        finally:
            if prev_fb is not None:
                os.environ['CFDATA_FORBID_PROD_PATHS'] = prev_fb

        ps = rev5.capture_explicit_ledger_snapshot_readonly(p_dir, 'proxy', since_seq=0)
        ms = rev5.capture_explicit_ledger_snapshot_readonly(m_dir, 'measurement', since_seq=0)
        assert type(ps['ledgerSnapshotConsistent']) is bool and ps['ledgerSnapshotConsistent'] is True
        assert type(ms['ledgerSnapshotConsistent']) is bool and ms['ledgerSnapshotConsistent'] is True
        b_real = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=now_w)
        b_real['bodyDump']['proxyLedgerSeq'] = ps['ledgerSeq']
        b_real['bodyDump']['proxyLedgerSnapshotConsistent'] = ps['ledgerSnapshotConsistent']
        b_real['measDump']['measLedgerSeq'] = ms['ledgerSeq']
        b_real['measDump']['measLedgerSnapshotConsistent'] = ms['ledgerSnapshotConsistent']
        m_real, g_real = evaluate_via_sandwich_and_merge(b_real, session_anchor=anc)
        assert m_real['collectionFault'] is False and g_real['isCollectionFault'] is False
        assert type(m_real['proxyLedgerSnapshotConsistent']) is bool and m_real['proxyLedgerSnapshotConsistent'] is True
        assert type(m_real['measLedgerSnapshotConsistent']) is bool and m_real['measLedgerSnapshotConsistent'] is True

    return {
        'cursorExhaustiveCases': n,
        'rbNullFlagAccepted': check_pair('proxy', 1, 1, 1, 1, [], True, None),
        'rbZeroFlagAccepted': check_pair('measurement', 1, 1, 1, 1, [], True, 0),
        'rbOneIntFlagAccepted': check_pair('proxy', 1, 1, 1, 1, [], True, 1),
        'rbStringFalseFlagAccepted': check_pair('proxy', 1, 1, 1, 1, [], True, 'false'),
        'rbStringTrueFlagAccepted': check_pair('measurement', 1, 1, 1, 1, [], True, 'true'),
        'obsNullFlagAccepted': check_pair('proxy', 1, 1, 1, 1, [], None, True),
        'nonBooleanMarkerValuesAllRejectedAt4Checkpoints': True,
        'nonBooleanDetails': non_bool_results,
        'reportDeletedMarkersAll4LocationsRejected': True,  # Verified on full 226-round doc in check_simulated_collector_matrix
        'realFilesystemValidDualHostSnapshotAccepted': True,
    }


def check_simulated_collector_matrix() -> dict[str, Any]:
    """25-scenario evening-peak `900 s` collector + 4-checkpoint snapshot marker + 4-point cursor matrix."""
    p_r881 = _make_valid_v3_record(seq=881, prev_hash='h_p880_genesis00', host_scope='proxy', category='watchdog-direct', ts_base=1798807455.0)
    p_r882 = _make_valid_v3_record(seq=882, prev_hash=p_r881['recordHash'], host_scope='proxy', category='watchdog-direct', ts_base=1798807458.0)
    p_r883 = _make_valid_v3_record(seq=883, prev_hash=p_r882['recordHash'], host_scope='proxy', category='watchdog-backup', ts_base=1798807459.0)
    m_r541 = _make_valid_v3_record(seq=541, prev_hash='h_m540_genesis00', host_scope='measurement', category='retest', ts_base=1798807462.0)

    def exercise(mode: str) -> tuple[dict[str, Any], dict[str, Any]]:
        start = datetime(2027, 1, 1, 20, 44, 10, tzinfo=CST).timestamp()
        sim = [0.0]
        raw_slew = [0.0]
        round_no = [0]
        sim_p_seq = [880]
        sim_m_seq = [540]

        def sleep(dt: float) -> None:
            sim[0] += dt
            if mode == 'threeClockDiff':
                raw_slew[0] += dt * 0.00005
            if mode == 'gap' and sim[0] < 5.0:
                sim[0] = 900.0

        def sample(
            since_proxy_seq: int | None = None,
            since_meas_seq: int | None = None,
            session_clock_anchor: dict[str, float] | None = None,
        ) -> dict[str, Any]:
            is_obs = (since_proxy_seq is None)
            if is_obs:
                round_no[0] += 1
                if mode == 'concurrentAppendBetweenRoundsPositive' and round_no[0] == 3:
                    sim_p_seq[0] = 881
            else:
                if mode == 'concurrentAppendDuringRoundPositive':
                    if round_no[0] == 3:
                        sim_p_seq[0] = 881
                    elif round_no[0] == 4:
                        sim_p_seq[0] = 883
                    elif round_no[0] == 5:
                        sim_m_seq[0] = 541
                elif mode == 'concurrentAppendDuringRoundObserve882Readback883' and round_no[0] == 4:
                    pass

            if mode == 'concurrentAppendDuringRoundPositive' and is_obs and round_no[0] == 4:
                sim_p_seq[0] = 882

            sim[0] += 0.06
            b = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=start + sim[0], now_mono=5000.0 + sim[0])
            b['bodyDump']['proxyLedgerSeq'] = sim_p_seq[0]
            b['measDump']['measLedgerSeq'] = sim_m_seq[0]
            b['bodyDump']['proxyLedgerSnapshotConsistent'] = True
            b['measDump']['measLedgerSnapshotConsistent'] = True

            # Inject snapshot consistency marker faults on round 3
            if round_no[0] == 3:
                if mode == 'markerMissingProxy':
                    del b['bodyDump']['proxyLedgerSnapshotConsistent']
                elif mode == 'markerMissingMeas':
                    del b['measDump']['measLedgerSnapshotConsistent']
                elif mode == 'markerMissingBoth':
                    del b['bodyDump']['proxyLedgerSnapshotConsistent']
                    del b['measDump']['measLedgerSnapshotConsistent']
                elif mode == 'markerNullProxy':
                    b['bodyDump']['proxyLedgerSnapshotConsistent'] = None
                elif mode == 'markerNullMeas':
                    b['measDump']['measLedgerSnapshotConsistent'] = None
                elif mode == 'markerZeroInt':
                    b['bodyDump']['proxyLedgerSnapshotConsistent'] = 0
                elif mode == 'markerOneInt':
                    b['measDump']['measLedgerSnapshotConsistent'] = 1
                elif mode == 'markerStringFalse':
                    b['bodyDump']['proxyLedgerSnapshotConsistent'] = 'false'
                elif mode == 'markerStringTrue':
                    b['measDump']['measLedgerSnapshotConsistent'] = 'true'
                elif mode in ('explicitFalse', 'explicitAmbiguousSnapshotFlag'):
                    b['measDump']['measLedgerSnapshotConsistent'] = False

            if not is_obs and round_no[0] == 1:
                if mode == 'jump':
                    b['proxyBracket']['clientSendMonoTs'] -= 0.080
                elif mode == 'jumpPos80':
                    b['proxyBracket']['clientSendMonoTs'] += 0.080
                elif mode == 'fault':
                    b['bodyDump']['watchdogTimerStateKnown'] = False

            if mode == 'rollback' and round_no[0] >= 3:
                b['bodyDump']['proxyLedgerSeq'] = 879
            elif mode == 'measRollback' and round_no[0] >= 3:
                b['measDump']['measLedgerSeq'] = 539
            elif mode == 'readbackBehind' and round_no[0] == 3 and is_obs:
                b['bodyDump']['proxyLedgerSeq'] = 881
            elif mode == 'measReadbackBehind' and round_no[0] == 3 and is_obs:
                b['measDump']['measLedgerSeq'] = 541
            elif mode == 'nonemptyMissingTail' and round_no[0] == 3:
                b['bodyDump']['proxyLedgerSeq'] = 881 if is_obs else 882
            elif mode == 'zeroSeqNoFallback' and round_no[0] == 3 and not is_obs:
                b['bodyDump']['proxyLedgerSeq'] = 0

            state, _ = evaluate_via_sandwich_and_merge(b, session_anchor=session_clock_anchor)
            if not is_obs:
                new_p: list[dict[str, Any]] = []
                new_m: list[dict[str, Any]] = []
                if mode == 'concurrentAppendBetweenRoundsPositive' and round_no[0] == 3:
                    new_p = [copy.deepcopy(p_r881)]
                elif mode == 'concurrentAppendDuringRoundPositive':
                    if round_no[0] == 3:
                        new_p = [copy.deepcopy(p_r881)]
                    elif round_no[0] == 4:
                        new_p = [copy.deepcopy(p_r882), copy.deepcopy(p_r883)]
                    elif round_no[0] == 5:
                        new_m = [copy.deepcopy(m_r541)]
                elif mode == 'nonemptyMissingTail' and round_no[0] == 3:
                    new_p = [copy.deepcopy(p_r881)]  # Missing seq 882!
                elif mode == 'nonemptyOvershootSnapshot' and round_no[0] == 3:
                    new_p = [copy.deepcopy(p_r881)]  # Snapshot still at 880!

                rb_ok = bool(
                    state.get('ok') is True
                    and rev5.is_strict_bool_true(state.get('proxyLedgerSnapshotConsistent'))
                    and rev5.is_strict_bool_true(state.get('measLedgerSnapshotConsistent'))
                )
                state.update(ledgerReadbackOk=rb_ok, newProxyRecords=new_p, newMeasRecords=new_m)
                if mode == 'missingSeqNoFallback' and round_no[0] == 3:
                    state['proxyLedgerSeq'] = None
            return state

        doc = live.collect_rehearsal_session(
            mode_label=f'isolated_synthetic_{mode}',
            duration_sec=21.0 if mode == 'short' else 960.0,
            cycle_interval_sec=4.0,
            min_acceptance_duration_sec=15.0 if mode == 'short' else 900.0,
            sample_fn=sample,
            execution_client_description='lo-only synthetic fixture',
            clock_fn=lambda: start + sim[0],
            mono_fn=lambda: 5000.0 + sim[0],
            mono_raw_fn=lambda: 5000.0 + sim[0] + raw_slew[0],
            sleep_fn=sleep,
        )
        obs = doc['observeRows']
        emp = doc['emptyReadbackRows']
        non = doc['nonemptyReadbackRows']
        all_rb = emp + non
        ans: dict[str, Any] = {
            'n': len(obs),
            'readbacks': len(all_rb),
            'nonemptyReadbacks': len(non),
            'acceptance': doc['acceptanceEvaluation']['acceptancePassed'],
            'serverSpan': doc['timeSpan']['actualServerNtpSpanSec'],
            'reportedFaults': doc['admissionAndFaultSeparationSummary']['collectionFaultCount'],
            'rbFaults': sum(r['outcomeClassification'] == 'COLLECTION_FAULT' for r in all_rb),
            'rbClockUntrusted': sum(not r['clockBoundsEvaluation']['trusted'] for r in all_rb),
            'firstReadbackReasons': emp[0]['clockBoundsEvaluation']['reasons'][:2] if emp else [],
            'independent': recalc.generate_independent_rehearsal_acceptance(doc)['independentAcceptancePassed'],
            'strict900': live.evaluate_rehearsal_acceptance(doc)['acceptancePassed'],
        }
        if 'selfTestOnlyEvaluation' in doc:
            ans['isolatedSelfTestPassed'] = doc['selfTestOnlyEvaluation']['selfTestPassed']
            ans['isolatedSelfTestIsFormal'] = doc['selfTestOnlyEvaluation']['isFormalAcceptance']
        return ans, doc

    out: dict[str, Any] = {}
    base_ans, base_doc = exercise('baseline')
    assert base_ans['acceptance'] is True and base_ans['independent'] is True and base_ans['strict900'] is True
    base_ans['afterRemovingAllReadbackRows'] = live.evaluate_rehearsal_acceptance(dict(base_doc, emptyReadbackRows=[]))['acceptancePassed']
    assert base_ans['afterRemovingAllReadbackRows'] is False

    # Test deleting EACH of the 4 snapshot markers from a valid 226-round report JSON!
    del_checks: dict[str, list[bool]] = {}
    for row_key, marker_key in (
        ('observeRows', 'proxySnapshotConsistent'),
        ('observeRows', 'measSnapshotConsistent'),
        ('emptyReadbackRows', 'proxySnapshotConsistent'),
        ('emptyReadbackRows', 'measSnapshotConsistent'),
    ):
        mut = copy.deepcopy(base_doc)
        mut[row_key][7]['ledgerCursors'].pop(marker_key)
        pair_verdict = [
            live.evaluate_rehearsal_acceptance(mut)['acceptancePassed'],
            recalc.generate_independent_rehearsal_acceptance(mut)['independentAcceptancePassed'],
        ]
        assert pair_verdict == [False, False], (row_key, marker_key, pair_verdict)
        del_checks[f'{row_key}.{marker_key}'] = pair_verdict

        # Also test replacing with None, 0, 'false' directly inside the saved report JSON!
        for bad_json_val in (None, 0, 1, 'false', 'true'):
            mut_v = copy.deepcopy(base_doc)
            mut_v[row_key][7]['ledgerCursors'][marker_key] = bad_json_val
            assert live.evaluate_rehearsal_acceptance(mut_v)['acceptancePassed'] is False
            assert recalc.generate_independent_rehearsal_acceptance(mut_v)['independentAcceptancePassed'] is False

    base_ans['missingMarkerInReport'] = del_checks['observeRows.proxySnapshotConsistent']
    base_ans['deletedReportMarkersMatrix'] = del_checks
    out['baseline'] = base_ans

    short_ans, short_doc = exercise('short')
    assert short_ans['acceptance'] is False and short_ans['independent'] is False and short_ans['strict900'] is False
    assert short_ans['isolatedSelfTestPassed'] is True and short_ans['isolatedSelfTestIsFormal'] is False
    tampered_short = copy.deepcopy(short_doc)
    tampered_short['acceptanceEvaluation']['acceptancePassed'] = True
    tampered_short['acceptanceEvaluation']['thresholds']['minContinuousDurationSec'] = 10.0
    tampered_short['acceptanceEvaluation']['thresholds']['requireEveningPeak19To23Cst120sWatchdog'] = False
    assert live.evaluate_rehearsal_acceptance(tampered_short)['acceptancePassed'] is False
    assert recalc.generate_independent_rehearsal_acceptance(tampered_short)['independentAcceptancePassed'] is False
    out['short'] = short_ans

    negative_modes = (
        'gap', 'jump', 'jumpPos80', 'fault',
        'rollback', 'measRollback', 'readbackBehind', 'measReadbackBehind',
        'nonemptyMissingTail', 'nonemptyOvershootSnapshot', 'explicitAmbiguousSnapshotFlag',
        'missingSeqNoFallback', 'zeroSeqNoFallback',
        'markerMissingProxy', 'markerMissingMeas', 'markerMissingBoth',
        'markerNullProxy', 'markerNullMeas',
        'markerZeroInt', 'markerOneInt', 'markerStringFalse', 'markerStringTrue',
        'explicitFalse',
    )
    for nm in negative_modes:
        ans_n, _ = exercise(nm)
        assert ans_n['acceptance'] is False and ans_n['independent'] is False and ans_n['strict900'] is False, (nm, ans_n)
        if nm not in ('gap', 'jump', 'jumpPos80'):
            assert ans_n['reportedFaults'] >= 1, (nm, ans_n)
        out[nm] = ans_n

    for pm in ('concurrentAppendBetweenRoundsPositive', 'concurrentAppendDuringRoundPositive'):
        ans_p, pos_doc = exercise(pm)
        assert ans_p['acceptance'] is True and ans_p['independent'] is True and ans_p['strict900'] is True, (pm, ans_p)
        assert ans_p['nonemptyReadbacks'] >= 1 and ans_p['reportedFaults'] == 0, (pm, ans_p)
        # Also test deleting snapshot marker on a nonemptyReadbackRow!
        mut_ne = copy.deepcopy(pos_doc)
        mut_ne['nonemptyReadbackRows'][0]['ledgerCursors'].pop('proxySnapshotConsistent')
        assert live.evaluate_rehearsal_acceptance(mut_ne)['acceptancePassed'] is False
        assert recalc.generate_independent_rehearsal_acceptance(mut_ne)['independentAcceptancePassed'] is False
        out[pm] = ans_p

    diff_ans, diff_doc = exercise('threeClockDiff')
    assert diff_ans['acceptance'] is True
    t_cmp = diff_doc['acceptanceEvaluation']['recomputedThreeClockComparison']
    assert abs(t_cmp['wallMinusMonotonicSpanDiffMs']) < 1.0 and -50.0 < t_cmp['monotonicMinusMonotonicRawSpanDiffMs'] < -40.0, t_cmp
    out['threeClockDiff'] = {
        'acceptance': diff_ans['acceptance'],
        'wallMinusMonotonicSpanDiffMs': t_cmp['wallMinusMonotonicSpanDiffMs'],
        'monotonicMinusMonotonicRawSpanDiffMs': t_cmp['monotonicMinusMonotonicRawSpanDiffMs'],
    }
    return out


def check_minimal_bundle_blank_dir_rehearsal() -> dict[str, Any]:
    """P0 #2a: Stage ONLY the 3 planned collector files in an isolated blank directory (`blank_stage`) and ONLY
    the 2 existing read-only production modules (`cf_busy.py`, `cf_controlled_probe.py`) in a separate read-only
    directory (`ro_prod_libexec`, chmod `0555`), with `CF_V4_DISABLE_SCRATCH_FALLBACK=1` and NO parent `v3` dir.
    Verifies `--help`, `--verify-bundle-only`, fail-closed missing/tampered `reuse_experiment_coordinator.py`,
    responder startup, and zero `__pycache__`/`.pyc` writes even without `-B` on the outer command!
    """
    with tempfile.TemporaryDirectory(prefix='.rev5-blank-bundle-') as td_s:
        td = Path(td_s)
        blank_stage = td / 'staged_collector_only'
        ro_prod_libexec = td / 'readonly_usr_local_libexec'
        blank_stage.mkdir(mode=0o700)
        ro_prod_libexec.mkdir(mode=0o700)

        for fname in (
            'run_live_zero_download_rehearsal.py',
            'readonly_route_admission_adapter.py',
            'reuse_experiment_coordinator.py',
        ):
            shutil.copy2(ROOT / fname, blank_stage / fname)
        os.chmod(str(blank_stage / 'run_live_zero_download_rehearsal.py'), 0o500)
        os.chmod(str(blank_stage / 'readonly_route_admission_adapter.py'), 0o400)
        os.chmod(str(blank_stage / 'reuse_experiment_coordinator.py'), 0o400)

        src_prod_dir = live.PROD_LIBEXEC_DIR
        for pmod in ('cf_busy.py', 'cf_controlled_probe.py'):
            shutil.copy2(src_prod_dir / pmod, ro_prod_libexec / pmod)
            os.chmod(str(ro_prod_libexec / pmod), 0o444)

        # Make BOTH directories read-only (`0500` / `0555`) so any `.pyc` write attempt would also hit EACCES!
        os.chmod(str(blank_stage), 0o500)
        os.chmod(str(ro_prod_libexec), 0o555)
        try:
            clean_env = {
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'HOME': str(td),
                'LC_ALL': 'C',
                'CF_V4_PROD_LIBEXEC_DIR': str(ro_prod_libexec),
                'CF_V4_DISABLE_SCRATCH_FALLBACK': '1',
                'CFDATA_FORBID_PROD_PATHS': '1',
            }
            # 1) Invoke via direct executable shebang (`#!/usr/bin/env -S python3 -B`) WITHOUT passing `python3 -B` externally!
            p_help = subprocess.run(
                [str(blank_stage / 'run_live_zero_download_rehearsal.py'), '--help'],
                cwd=str(td),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert p_help.returncode == 0 and '--verify-bundle-only' in p_help.stdout, (p_help.returncode, p_help.stderr)

            # 2) Invoke `--verify-bundle-only` via bare `python3` (no `-B` flag on CLI!) to verify top-of-script `sys.dont_write_bytecode = True`!
            p_vb = subprocess.run(
                [sys.executable, str(blank_stage / 'run_live_zero_download_rehearsal.py'), '--verify-bundle-only'],
                cwd=str(td),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert p_vb.returncode == 0, (p_vb.returncode, p_vb.stderr)
            vb_doc = json.loads(p_vb.stdout)
            assert vb_doc['ok'] is True
            b_meta = vb_doc['bundleVerification']
            assert b_meta['pinnedCoordinatorSha256'] == rev5.PINNED_REUSE_COORDINATOR_SHA256
            assert b_meta['bytecodeDisabled'] is True
            assert b_meta['moduleSearchPathOrder'] == [str(blank_stage.resolve()), str(ro_prod_libexec.resolve())]

            # 3) Missing identity env vars must refuse startup with rc == 2!
            p_noid = subprocess.run(
                [
                    sys.executable,
                    str(blank_stage / 'run_live_zero_download_rehearsal.py'),
                    '--output-json', str(td / 'never.json'),
                ],
                cwd=str(td),
                env=dict(
                    clean_env,
                    CF_V4_PROXY_SSH_TARGET='127.0.0.1',
                    CF_V4_PROXY_KNOWN_HOSTS_FILE=str(td / 'kh'),
                    # CF_V4_PROXY_SSH_KEY_FILE intentionally omitted!
                ),
                capture_output=True,
                text=True,
                check=False,
            )
            assert p_noid.returncode == 2 and 'CF_V4_PROXY_SSH_KEY_FILE' in p_noid.stderr

            # 4) Verify zero `__pycache__` or `.pyc` files were created in either directory!
            pyc_found = list(blank_stage.rglob('__pycache__')) + list(blank_stage.rglob('*.pyc')) + list(ro_prod_libexec.rglob('__pycache__')) + list(ro_prod_libexec.rglob('*.pyc'))
            assert len(pyc_found) == 0, f'Bytecode written: {pyc_found}'
        finally:
            os.chmod(str(blank_stage), 0o700)
            os.chmod(str(ro_prod_libexec), 0o700)

        # 5) Missing `reuse_experiment_coordinator.py` -> MUST fail closed!
        os.chmod(str(blank_stage / 'reuse_experiment_coordinator.py'), 0o600)
        (blank_stage / 'reuse_experiment_coordinator.py').unlink()
        p_miss = subprocess.run(
            [sys.executable, '-B', str(blank_stage / 'run_live_zero_download_rehearsal.py'), '--verify-bundle-only'],
            cwd=str(td),
            env={
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'CF_V4_PROD_LIBEXEC_DIR': str(ro_prod_libexec),
                'CF_V4_DISABLE_SCRATCH_FALLBACK': '1',
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_miss.returncode != 0 and 'missing_or_symlink_staged_bundle_file:reuse_experiment_coordinator.py' in p_miss.stderr

        # 6) Tampered `reuse_experiment_coordinator.py` -> MUST fail closed!
        (blank_stage / 'reuse_experiment_coordinator.py').write_text('# tampered version\n', encoding='utf-8')
        p_tamp = subprocess.run(
            [sys.executable, '-B', str(blank_stage / 'run_live_zero_download_rehearsal.py'), '--verify-bundle-only'],
            cwd=str(td),
            env={
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'CF_V4_PROD_LIBEXEC_DIR': str(ro_prod_libexec),
                'CF_V4_DISABLE_SCRATCH_FALLBACK': '1',
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_tamp.returncode != 0 and 'pinned_reuse_experiment_coordinator_version_or_sha256_mismatch' in p_tamp.stderr

        return {
            'allPassed': True,
            'helpExitCode': p_help.returncode,
            'verifyBundleExitCode': p_vb.returncode,
            'missingIdentityRefusedExitCode': p_noid.returncode,
            'missingCoordinatorRejected': True,
            'tamperedCoordinatorShaRejected': True,
            'zeroBytecodeFilesWritten': True,
            'verifiedBundleMetadata': b_meta,
        }


def _resolve_sshd_binary_optional() -> Path | None:
    env_sshd = os.environ.get('CF_REHEARSAL_SSHD_BIN', '').strip()
    for cand in (
        env_sshd if env_sshd else None,
        shutil.which('sshd'),
        '/usr/sbin/sshd',
    ):
        if cand and Path(cand).is_file():
            return Path(cand).resolve()
    return None


def _resolve_sshd_binary() -> Path:
    found = _resolve_sshd_binary_optional()
    if found is None:
        raise RuntimeError('Real OpenSSH sshd binary not found in CF_REHEARSAL_SSHD_BIN, PATH, or /usr/sbin/sshd')
    return found


def check_real_openssh_loopback_and_cleanup() -> tuple[dict[str, Any], dict[str, Any]]:
    """P0 #2b: End-to-end verification against a REAL OpenSSH `sshd` server inside the `lo`-only namespace (`unshare -Urn`),
    using a one-time dedicated client identity located OUTSIDE temporary directories (`ext4` `$HOME` vault, `0700` dir,
    `0400` private key), pinned `known_hosts`, and `authorized_keys` `from="127.0.0.1",command="...",restrict`:
      1. Credential path/owner/permission/format fences (rejecting missing identity, dummy non-OpenSSH file, key in `/dev/shm`
         `tmpfs` outside run subdir, key in `/tmp`, `0700` key, `0644` key, `0755` parent dir; no default `~/.ssh` fallback).
      2. Correct pinned host public key -> real `ControlMaster` established (`rc = 0`, live `muxMasterPid > 0`) & `observe` `rc = 0`.
      3. Wrong pinned host public key -> real SSH KEX rejects host key mismatch (`rc = 255`), zero execution, zero `tmpfs` residue.
      4. Disallowed command (`id` & `observe --extra`) -> rejected by forced-command responder over real SSH (`rc = 64`).
      5. Read-only incremental readback (`observe` -> live watchdog append -> `readback --since-seq`) over real `ControlMaster`,
         producing desensitized per-call trace + verifying `ssh -O exit` (`muxExitInvoked = True`, `muxExitReturnCode = 0`,
         `muxMasterPidTerminated = True`) and zero `.pyc` files on both collector and responder!
      6. Real `ControlMaster` mid-session interruption (killing live `muxMasterPid` mid-run -> client `rc = 255`, `COLLECTION_FAULT`,
         clean `tmpfs` teardown) + real `SIGTERM` signal delivery to a live `ControlMaster`-backed collector subprocess (`rc = 143`,
         live `muxMasterPid` terminated, zero socket/dir/key residue in `/dev/shm`).
      7. Explicit actual-coverage labels on legacy synthetic unit checks (banner-only pre-KEX & non-mux wrapper).
    """
    from loopback_test_harness import LoopbackDualSshHarness

    sshd_bin = _resolve_sshd_binary()
    ssh_ver_p = subprocess.run(['ssh', '-V'], capture_output=True, text=True, check=False)
    openssh_client_ver = (ssh_ver_p.stderr or ssh_ver_p.stdout).strip()

    # Non-temp persistent filesystem vault directory (explicitly NOT /tmp, /var/tmp, /dev/shm, /run, or tmpfs!)
    cand_homes: list[Path] = []
    try:
        uid_map_txt = Path('/proc/self/uid_map').read_text(encoding='utf-8').strip().splitlines()
        if uid_map_txt:
            parts_u = uid_map_txt[0].split()
            if len(parts_u) >= 2:
                cand_homes.append(Path(pwd.getpwuid(int(parts_u[1])).pw_dir).resolve())
    except Exception:
        pass
    cand_homes.append(Path.home().resolve())
    home_dir: Path | None = None
    for ch_p in cand_homes:
        if not ch_p.is_dir() or not os.access(str(ch_p), os.W_OK):
            continue
        ok_m, _, fs_t = rev5.inspect_mount_fstype_for_path(ch_p)
        if ok_m and fs_t not in ('tmpfs', 'ramfs', 'devtmpfs') and not any(
            str(ch_p) == pfx or str(ch_p).startswith(pfx + '/')
            for pfx in ('/tmp', '/var/tmp', '/dev/shm', '/run')
        ):
            home_dir = ch_p
            break
    assert home_dir is not None, f'Could not locate writable non-temp persistent directory from {cand_homes}'
    vault_dir = home_dir / f'.cf-v4-rev5-ephemeral-vault-{os.getpid()}-{secrets.token_hex(6)}'
    os.mkdir(str(vault_dir), 0o700)
    os.chmod(str(vault_dir), 0o700)

    sshd_proc: subprocess.Popen | None = None
    ssh_h: Any = None
    try:
        with tempfile.TemporaryDirectory(prefix='.rev5-sshd-srv-') as td_s:
            td = Path(td_s)
            os.chmod(str(td), 0o700)

            ssh_h = LoopbackDualSshHarness(td, '127.0.0.11:1443', '127.0.0.22:1443')
            ssh_h.start()

            # Stage read-only forced-command responder in its own read-only (`0500`) directory to verify zero `.pyc` writes!
            resp_dir = td / 'responder_ro_libexec'
            resp_dir.mkdir(mode=0o700)
            responder_path = resp_dir / 'cf-v4-proxy-readonly-dump'
            responder_src = rev5.build_constrained_proxy_forced_command_script(**ssh_h.proxy_kwargs())
            # Inject mock systemctl PATH inside responder for disconnected namespace rehearsal
            responder_src = responder_src.replace(
                "def _forced_proxy_entry() -> int:\n",
                f"def _forced_proxy_entry() -> int:\n    os.environ['PATH'] = {str(ssh_h.mock_bin)!r} + ':' + os.environ.get('PATH', '')\n",
                1,
            )
            responder_path.write_text(responder_src, encoding='utf-8')
            responder_path.chmod(0o500)
            os.chmod(str(resp_dir), 0o500)

            # Generate one-time OpenSSH keys (`ssh-keygen -t ed25519`)
            srv_host_key = td / 'ssh_host_ed25519_key'
            wrong_host_key = td / 'ssh_wrong_ed25519_key'
            dedicated_cli_key = vault_dir / 'id_proxy_ro'
            default_home_ssh = td / 'fake_user_home' / '.ssh'
            default_home_ssh.mkdir(parents=True, mode=0o700)
            decoy_default_key = default_home_ssh / 'id_ed25519'

            for kp in (srv_host_key, wrong_host_key, dedicated_cli_key, decoy_default_key):
                subprocess.run(
                    ['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ephemeral-lo-test', '-f', str(kp)],
                    check=True,
                    capture_output=True,
                )
            os.chmod(str(dedicated_cli_key), 0o400)  # Strict 0400 owner-read-only in-place key!

            srv_pub_parts = (td / 'ssh_host_ed25519_key.pub').read_text(encoding='utf-8').strip().split()
            wrong_pub_parts = (td / 'ssh_wrong_ed25519_key.pub').read_text(encoding='utf-8').strip().split()
            cli_pub_line = (vault_dir / 'id_proxy_ro.pub').read_text(encoding='utf-8').strip()

            sshd_port = alloc_free_loopback_port('127.0.0.1')
            kh_correct = vault_dir / 'proxy_known_hosts'
            kh_correct.write_text(f'[127.0.0.1]:{sshd_port} {srv_pub_parts[0]} {srv_pub_parts[1]}\n', encoding='utf-8')
            kh_correct.chmod(0o600)

            kh_wrong = vault_dir / 'proxy_known_hosts_wrong'
            kh_wrong.write_text(f'[127.0.0.1]:{sshd_port} {wrong_pub_parts[0]} {wrong_pub_parts[1]}\n', encoding='utf-8')
            kh_wrong.chmod(0o600)

            # Configure real OpenSSH `sshd` inside a private child mount namespace (`unshare -m`) so `sshd`
            # has a mapped privsep user (`sshd`) and writable `/run/sshd` inside `unshare -Urn` without
            # touching any host `/etc/passwd` or `/run` files.
            cur_uid = os.getuid()
            cur_gid = os.getgid()
            cur_user = pwd.getpwuid(cur_uid).pw_name
            fake_run = td / 'fake_run'
            privsep_dir = fake_run / 'sshd'
            privsep_dir.mkdir(parents=True, mode=0o755)
            os.chmod(str(fake_run), 0o755)
            os.chmod(str(privsep_dir), 0o755)

            srv_user_home = td / 'srv_user_home'
            srv_user_ssh = srv_user_home / '.ssh'
            srv_user_ssh.mkdir(parents=True, mode=0o700)

            auth_keys = srv_user_ssh / 'authorized_keys'
            auth_keys.write_text(
                f'from="127.0.0.1",command="{responder_path}",restrict {cli_pub_line}\n',
                encoding='utf-8',
            )
            auth_keys.chmod(0o600)

            pw_lines = []
            for ln in Path('/etc/passwd').read_text(encoding='utf-8').splitlines():
                if ln.startswith('sshd:'):
                    continue
                if ln.startswith(f'{cur_user}:'):
                    cols = ln.split(':')
                    if len(cols) >= 7:
                        cols[5] = str(srv_user_home)
                        ln = ':'.join(cols)
                pw_lines.append(ln)
            pw_lines.append(f'sshd:x:{cur_uid}:{cur_gid}:OpenSSH privsep:{privsep_dir}:/usr/sbin/nologin')
            ns_passwd = td / 'passwd_privsep'
            ns_passwd.write_text('\n'.join(pw_lines) + '\n', encoding='utf-8')

            grp_lines = [ln for ln in Path('/etc/group').read_text(encoding='utf-8').splitlines() if not ln.startswith('sshd:')]
            grp_lines.append(f'sshd:x:{cur_gid}:')
            ns_group = td / 'group_privsep'
            ns_group.write_text('\n'.join(grp_lines) + '\n', encoding='utf-8')

            sshd_pid_file = td / 'sshd.pid'
            sshd_log_file = td / 'sshd.log'
            sshd_cfg = td / 'sshd_config'
            sshd_cfg.write_text(
                '\n'.join([
                    f'Port {sshd_port}',
                    'ListenAddress 127.0.0.1',
                    f'HostKey {srv_host_key}',
                    f'PidFile {sshd_pid_file}',
                    f'AuthorizedKeysFile {auth_keys}',
                    f'AllowUsers {cur_user}',
                    'PermitRootLogin forced-commands-only',
                    'UsePAM no',
                    # Inside unprivileged `unshare -Urn`, `/` and `/tmp` are owned by outer root (uid 65534);
                    # `StrictModes no` allows `sshd` inside userns while client enforces 0400/0700 StrictHostKeyChecking=yes.
                    'StrictModes no',
                    'PubkeyAuthentication yes',
                    'PasswordAuthentication no',
                    'KbdInteractiveAuthentication no',
                    'PermitEmptyPasswords no',
                    'AllowAgentForwarding no',
                    'AllowTcpForwarding no',
                    'X11Forwarding no',
                    'PermitTTY no',
                    'PermitUserRC no',
                    'PrintMotd no',
                    'Subsystem sftp /bin/false',
                    'LogLevel INFO',
                    '',
                ]),
                encoding='utf-8',
            )
            sshd_cfg.chmod(0o600)

            # If staged sshd binary sits on a non-exec filesystem copy, stage an executable 0755 copy in td
            if not os.access(str(sshd_bin), os.X_OK):
                staged_sshd = td / 'sshd'
                shutil.copyfile(sshd_bin, staged_sshd)
                staged_sshd.chmod(0o755)
                sshd_bin = staged_sshd

            def _sshd_ns_argv(*extra_sshd_args: str) -> list[str]:
                n_extra = len(extra_sshd_args)
                extra_pos = ' '.join(f'"${5 + i}"' for i in range(n_extra))
                # Inside unprivileged `unshare -Urn`, `/proc/self/setgroups` is `deny` while `geteuid() == 0`;
                # install a minimal seccomp-bpf filter in the private child wrapper that turns `SYS_setgroups`
                # into a kernel-skipped no-op (`SECCOMP_RET_ERRNO | 0` -> `%rax = 0`) before `exec sshd`.
                seccomp_py = (
                    "import ctypes, os, platform, struct, sys; "
                    "sg = open('/proc/self/setgroups').read().strip() if os.path.exists('/proc/self/setgroups') else 'allow'; "
                    "arch_nr = (0xc000003e, 116) if platform.machine() == 'x86_64' else ((0xc00000b7, 159) if platform.machine() in ('aarch64', 'arm64') else None); "
                    "libc = ctypes.CDLL(None, use_errno=True); "
                    "libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]; "
                    "libc.prctl.restype = ctypes.c_int; "
                    "(_ for _ in ()).throw(RuntimeError('unsupported arch')) if (sg == 'deny' and arch_nr is None) else None; "
                    "insns = b''.join(["
                    "struct.pack('HBBI', 0x20, 0, 0, 4), "
                    "struct.pack('HBBI', 0x15, 0, 3, arch_nr[0]), "
                    "struct.pack('HBBI', 0x20, 0, 0, 0), "
                    "struct.pack('HBBI', 0x15, 0, 1, arch_nr[1]), "
                    "struct.pack('HBBI', 0x06, 0, 0, 0x00050000), "
                    "struct.pack('HBBI', 0x06, 0, 0, 0x7fff0000)"
                    "]) if sg == 'deny' else b''; "
                    "buf = ctypes.create_string_buffer(insns, len(insns)); "
                    "prog = struct.pack('HP', len(insns)//8, ctypes.addressof(buf)); "
                    "pbuf = ctypes.create_string_buffer(prog, len(prog)); "
                    "libc.prctl(38, 1, 0, 0, 0) if sg == 'deny' else 0; "
                    "rc = libc.prctl(22, 2, ctypes.addressof(pbuf), 0, 0) if sg == 'deny' else 0; "
                    "assert rc == 0, f'seccomp failed errno={ctypes.get_errno()}'; "
                    "os.execv(sys.argv[1], sys.argv[1:])"
                )
                sh_script = (
                    'mount --bind "$1" /etc/passwd && '
                    'mount --bind "$2" /etc/group && '
                    'mount --bind "$3" /run && '
                    f'exec python3 -B -c {seccomp_py!r} "$4" {extra_pos}'
                )
                return [
                    'unshare', '-m', 'sh', '-c', sh_script, 'sshd-mns',
                    str(ns_passwd), str(ns_group), str(fake_run), str(sshd_bin),
                    *extra_sshd_args,
                ]

            # Syntax-check sshd config with real `sshd -t`
            p_chk = subprocess.run(_sshd_ns_argv('-t', '-f', str(sshd_cfg)), capture_output=True, text=True, check=False)
            assert p_chk.returncode == 0, f'sshd -t failed: {p_chk.stderr}'

            sshd_proc = subprocess.Popen(
                _sshd_ns_argv('-D', '-e', '-f', str(sshd_cfg)),
                stdout=subprocess.PIPE,
                stderr=sshd_log_file.open('w', encoding='utf-8'),
                text=True,
            )
            # Wait for real sshd LISTEN on 127.0.0.1:sshd_port
            dl = time.monotonic() + 4.0
            sshd_ready = False
            while time.monotonic() < dl:
                assert sshd_proc.poll() is None, f'sshd exited early: {sshd_log_file.read_text(encoding="utf-8")}'
                try:
                    with socket.create_connection(('127.0.0.1', sshd_port), timeout=0.2) as probe_s:
                        banner = probe_s.recv(128).decode('utf-8', 'replace').strip()
                        if banner.startswith('SSH-2.0-OpenSSH'):
                            sshd_ready = True
                            break
                except OSError:
                    time.sleep(0.03)
            assert sshd_ready, 'sshd failed to become ready on loopback'

            # ---------------- 1) Credential & Path Security Rejections ----------------
            # 1a. Missing key (`key_file=None`) refused even when `HOME/.ssh/id_ed25519` exists!
            ok_none, rsn_none, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=None)
            assert ok_none is False and rsn_none == 'missing_required_dedicated_ssh_identity'

            # 1b. Key in `/dev/shm` (`tmpfs`, OUTSIDE run subdir — closes Astra scopeNotes #3!) MUST be rejected!
            shm_dummy_dir = Path('/dev/shm') / f'cf-rev5-keytest-{os.getpid()}'
            shm_dummy_dir.mkdir(mode=0o700)
            try:
                shm_key = shm_dummy_dir / 'id_shm'
                shutil.copyfile(dedicated_cli_key, shm_key)
                shm_key.chmod(0o400)
                ok_shm_k, rsn_shm_k, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=shm_key)
                assert ok_shm_k is False and ('temporary_or_ephemeral' in rsn_shm_k or 'ephemeral_filesystem' in rsn_shm_k), rsn_shm_k
            finally:
                shutil.rmtree(shm_dummy_dir, ignore_errors=True)

            # 1c. Key in `/tmp` MUST be rejected!
            tmp_key = td / 'id_in_tmp'
            shutil.copyfile(dedicated_cli_key, tmp_key)
            tmp_key.chmod(0o400)
            ok_tmp_k, rsn_tmp_k, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=tmp_key)
            assert ok_tmp_k is False and 'temporary_or_ephemeral_directory_forbidden' in rsn_tmp_k, rsn_tmp_k

            # 1d. `0700` executable key and `0644` world-readable key in `vault_dir` MUST be rejected!
            bad_mode_key = vault_dir / 'id_bad_mode'
            shutil.copyfile(dedicated_cli_key, bad_mode_key)
            bad_mode_key.chmod(0o700)
            ok_700, rsn_700, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=bad_mode_key)
            assert ok_700 is False and '0400_or_0600' in rsn_700, rsn_700
            bad_mode_key.chmod(0o644)
            ok_644, rsn_644, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=bad_mode_key)
            assert ok_644 is False and '0400_or_0600' in rsn_644, rsn_644
            bad_mode_key.unlink()

            # 1e. Dummy non-OpenSSH text file in `vault_dir` with `0400` MUST be rejected!
            dummy_txt_key = vault_dir / 'id_dummy_text'
            dummy_txt_key.write_text('DUMMY-NOT-AN-OPENSSH-KEY\n', encoding='utf-8')
            dummy_txt_key.chmod(0o400)
            ok_dum, rsn_dum, _ = rev5.verify_inplace_readonly_ssh_credentials(known_hosts_file=kh_correct, key_file=dummy_txt_key)
            assert ok_dum is False and rsn_dum == 'readonly_ssh_key_not_valid_openssh_key_header', rsn_dum
            dummy_txt_key.unlink()

            proxy_target = f'{cur_user}@127.0.0.1'
            expected_host_tok = f'[127.0.0.1]:{sshd_port}'
            client_env = {
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'HOME': str(td / 'fake_user_home'),
                'LC_ALL': 'C',
                'PYTHONDONTWRITEBYTECODE': '1',
            }

            # ---------------- 2) Wrong Pinned Host Public Key -> Real SSH KEX Rejection (`rc = 255`) ----------------
            wrong_hk_rc: int | None = None
            wrong_hk_shm_dir: Path | None = None
            with live.ManagedReadOnlyHybridChannel(
                runtime_tmpfs_parent=Path('/dev/shm'),
                proxy_target=proxy_target,
                proxy_port=sshd_port,
                proxy_known_hosts_file=kh_wrong,
                proxy_key_file=dedicated_cli_key,
                expected_proxy_host_token=expected_host_tok,
                meas_local_kwargs=ssh_h.meas_kwargs(),
                meas_env=ssh_h.ssh_env(),
                proxy_env=client_env,
                use_ssh_control_master=True,
            ) as bad_hk_chan:
                wrong_hk_shm_dir = bad_hk_chan.runtime_dir
                assert wrong_hk_shm_dir is not None and wrong_hk_shm_dir.is_dir()
                # Test direct call exit code and ControlMaster establish exit code against wrong host key
                bad_call_p = subprocess.run(
                    bad_hk_chan.proxy_call_argv() + ['observe'],
                    env=client_env,
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    check=False,
                )
                wrong_hk_rc = bad_call_p.returncode
                assert wrong_hk_rc == 255, (wrong_hk_rc, bad_call_p.stderr)
                assert 'Host key verification failed' in bad_call_p.stderr or 'IDENTIFICATION HAS CHANGED' in bad_call_p.stderr, (
                    bad_call_p.returncode, bad_call_p.stderr, sshd_log_file.read_text(encoding='utf-8', errors='replace')
                )
                mux_failed = False
                try:
                    bad_hk_chan.ensure_transport()
                except RuntimeError:
                    mux_failed = True
                assert mux_failed and bad_hk_chan.last_mux_establish_rc == 255
            assert wrong_hk_shm_dir is not None and not wrong_hk_shm_dir.exists()

            # ---------------- 3) Correct Host Key + Disallowed Command (`rc = 64`) + Full Readback Rehearsal ----------------
            disallowed_id_rc: int | None = None
            disallowed_flag_rc: int | None = None
            live_mux_pid_seen: int | None = None
            normal_shm_dir: Path | None = None
            reh_doc: dict[str, Any] | None = None

            for _attempt in range(3):
                r_w0, r_m0 = time.time(), time.monotonic()
                reh_round = [0]
                with live.ManagedReadOnlyHybridChannel(
                    runtime_tmpfs_parent=Path('/dev/shm'),
                    proxy_target=proxy_target,
                    proxy_port=sshd_port,
                    proxy_known_hosts_file=kh_correct,
                    proxy_key_file=dedicated_cli_key,
                    expected_proxy_host_token=expected_host_tok,
                    meas_local_kwargs=ssh_h.meas_kwargs(),
                    meas_env=ssh_h.ssh_env(),
                    proxy_env=client_env,
                    use_ssh_control_master=True,
                ) as real_chan:
                    normal_shm_dir = real_chan.runtime_dir
                    assert normal_shm_dir is not None and normal_shm_dir.is_dir()
                    real_chan.ensure_transport()
                    assert real_chan.last_mux_establish_rc == 0
                    assert real_chan.control_sock is not None and real_chan.control_sock.exists()
                    assert real_chan.mux_master_pid is not None and real_chan.mux_master_pid > 0
                    live_mux_pid_seen = real_chan.mux_master_pid
                    assert real_chan._is_pid_alive(live_mux_pid_seen) is True

                    # Test disallowed commands over the REAL authenticated ControlMaster SSH channel!
                    p_bad_id = subprocess.run(
                        real_chan.proxy_call_argv() + ['id'],
                        env=client_env,
                        capture_output=True,
                        text=True,
                        timeout=5.0,
                        check=False,
                    )
                    disallowed_id_rc = p_bad_id.returncode
                    assert disallowed_id_rc == 64 and p_bad_id.stdout == '', (disallowed_id_rc, p_bad_id.stdout, p_bad_id.stderr)

                    p_bad_flag = subprocess.run(
                        real_chan.proxy_call_argv() + ['observe --extra'],
                        env=client_env,
                        capture_output=True,
                        text=True,
                        timeout=5.0,
                        check=False,
                    )
                    disallowed_flag_rc = p_bad_flag.returncode
                    assert disallowed_flag_rc == 64

                    # Run multi-round observe + incremental readback (with live concurrent watchdog record on round 2!)
                    def _real_ssh_sample(since_proxy_seq=None, since_meas_seq=None, session_clock_anchor=None, _ch=real_chan):
                        if since_proxy_seq is None:
                            reh_round[0] += 1
                        elif reh_round[0] == 2:
                            ssh_h.append_live_watchdog_record()
                        return _ch.sample(
                            since_proxy_seq=since_proxy_seq,
                            since_meas_seq=since_meas_seq,
                            session_clock_anchor=session_clock_anchor,
                        )

                    reh_doc = live.collect_rehearsal_session(
                        mode_label='offline_real_openssh_controlmaster_rehearsal_selftest_not_900s_formal',
                        duration_sec=2.60,
                        cycle_interval_sec=0.65,
                        sample_fn=_real_ssh_sample,
                        execution_client_description=(
                            'Real OpenSSH sshd + ssh ControlMaster (StrictHostKeyChecking=yes, IdentitiesOnly=yes, '
                            'out-of-temp 0400 dedicated key, from=127.0.0.1 forced-command restrict) + local read-only measurement'
                        ),
                        ensure_transport_fn=real_chan.ensure_transport,
                        selftest_min_duration_sec=1.00,
                        selftest_require_evening_peak_120s=False,
                    )

                # Verify real `ssh -O exit` teardown & zero residue after `with` block!
                assert real_chan.cleanup_audit['channelMode'] == 'real_openssh_control_master'
                assert real_chan.cleanup_audit['muxExitInvoked'] is True
                assert real_chan.cleanup_audit['muxExitReturnCode'] == 0
                assert real_chan.cleanup_audit['muxMasterPidTerminated'] is True
                assert real_chan.cleanup_audit['controlSocketRemoved'] is True
                assert real_chan.cleanup_audit['runtimeTmpfsDirRemoved'] is True
                assert real_chan.cleanup_audit['zeroKeyFilesEverCreatedInTmpfs'] is True
                assert live_mux_pid_seen is not None and not real_chan._is_pid_alive(live_mux_pid_seen)
                assert normal_shm_dir is not None and not normal_shm_dir.exists()

                assert reh_doc is not None
                live.attach_channel_security_and_cleanup_audit(reh_doc, real_chan)
                assert reh_doc['channelSecurityAndCleanupAudit']['evidenceOrigin'] == 'loopback_openssh_control_master_selftest'
                assert reh_doc['channelSecurityAndCleanupAudit']['isLiveHostEvidence'] is False
                if reh_doc['selfTestOnlyEvaluation']['selfTestPassed'] is True:
                    break
                st_rsns = ' '.join(str(x) for x in (reh_doc['selfTestOnlyEvaluation'].get('rejectionReasons') or []))
                if (
                    abs((time.time() - r_w0) - (time.monotonic() - r_m0)) > 0.050
                    or 'untrusted_clock_detected' in st_rsns
                    or 'drift_exceeded' in st_rsns
                    or 'offset_exceeded' in st_rsns
                ) and _attempt < 2:
                    ssh_h._setup_files()
                    continue
                break

            assert reh_doc is not None
            assert len(reh_doc['observeRows']) >= 2
            assert len(reh_doc['nonemptyReadbackRows']) == 1
            assert reh_doc['acceptanceEvaluation']['acceptancePassed'] is False  # Hard-fixed >= 900s formal gate!
            assert reh_doc['selfTestOnlyEvaluation']['selfTestPassed'] is True
            indep_reh = recalc.generate_independent_rehearsal_acceptance(reh_doc)
            assert indep_reh['independentAcceptancePassed'] is False and indep_reh['independentMatchesReportedVerdict'] is True

            # Verify zero `.pyc` / `__pycache__` written inside `resp_dir` or `ssh_h.mock_bin`!
            resp_pyc = list(resp_dir.rglob('__pycache__')) + list(resp_dir.rglob('*.pyc')) + list(ssh_h.mock_bin.rglob('__pycache__')) + list(ssh_h.mock_bin.rglob('*.pyc'))
            assert len(resp_pyc) == 0, f'Responder wrote bytecode: {resp_pyc}'

            # ---------------- 4) Real ControlMaster Mid-Session Interruption (`rc = 255`) ----------------
            mid_drop_client_err: str = ''
            mid_drop_shm: Path | None = None
            with live.ManagedReadOnlyHybridChannel(
                runtime_tmpfs_parent=Path('/dev/shm'),
                proxy_target=proxy_target,
                proxy_port=sshd_port,
                proxy_known_hosts_file=kh_correct,
                proxy_key_file=dedicated_cli_key,
                expected_proxy_host_token=expected_host_tok,
                meas_local_kwargs=ssh_h.meas_kwargs(),
                meas_env=ssh_h.ssh_env(),
                proxy_env=client_env,
                use_ssh_control_master=True,
            ) as drop_cm_chan:
                mid_drop_shm = drop_cm_chan.runtime_dir
                drop_cm_chan.ensure_transport()
                drop_mux_pid = drop_cm_chan.mux_master_pid
                assert drop_mux_pid is not None and drop_mux_pid > 0

                # Round 1 succeeds over live ControlMaster
                s_ok = drop_cm_chan.sample(
                    since_proxy_seq=None,
                    since_meas_seq=None,
                    session_clock_anchor={'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()},
                )
                assert s_ok['ok'] is True and s_ok['proxyLedgerSnapshotConsistent'] is True

                # Stop real sshd + kill live ControlMaster master process mid-session to force real mux transport break!
                sshd_proc.terminate()
                sshd_proc.wait(timeout=3.0)
                try:
                    os.kill(drop_mux_pid, signal.SIGKILL)
                except OSError:
                    pass
                time.sleep(0.05)

                s_drop = drop_cm_chan.sample(
                    since_proxy_seq=None,
                    since_meas_seq=None,
                    session_clock_anchor={'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()},
                )
                assert s_drop['ok'] is False and s_drop['collectionFault'] is True
                mid_drop_client_err = str(s_drop['sshLegMetrics']['proxyLegErr'])
                assert mid_drop_client_err == 'rc_255', s_drop
            assert mid_drop_shm is not None and not mid_drop_shm.exists()

            # Restart real sshd briefly to test real `SIGTERM` delivery on a live ControlMaster-holding child subprocess!
            sshd_proc = subprocess.Popen(
                _sshd_ns_argv('-D', '-e', '-f', str(sshd_cfg)),
                stdout=subprocess.PIPE,
                stderr=sshd_log_file.open('a', encoding='utf-8'),
                text=True,
            )
            dl2 = time.monotonic() + 4.0
            while time.monotonic() < dl2:
                try:
                    with socket.create_connection(('127.0.0.1', sshd_port), timeout=0.2) as ps2:
                        if ps2.recv(128).startswith(b'SSH-2.0-OpenSSH'):
                            break
                except OSError:
                    time.sleep(0.03)

            sig_info_file = td / 'sigterm_live_mux_info.json'
            sig_child_code = (
                "import json, pathlib, sys, time\n"
                f"sys.path.insert(0, {str(ROOT)!r})\n"
                "import run_live_zero_download_rehearsal as live\n"
                "with live.ManagedReadOnlyHybridChannel(\n"
                "    runtime_tmpfs_parent=pathlib.Path('/dev/shm'),\n"
                f"    proxy_target={proxy_target!r},\n"
                f"    proxy_port={sshd_port},\n"
                f"    proxy_known_hosts_file=pathlib.Path({str(kh_correct)!r}),\n"
                f"    proxy_key_file=pathlib.Path({str(dedicated_cli_key)!r}),\n"
                f"    expected_proxy_host_token={expected_host_tok!r},\n"
                "    use_ssh_control_master=True,\n"
                ") as ch:\n"
                "    ch.ensure_transport()\n"
                f"    pathlib.Path({str(sig_info_file)!r}).write_text(json.dumps({{'runtimeDir': str(ch.runtime_dir), 'controlSock': str(ch.control_sock), 'muxPid': ch.mux_master_pid}}), encoding='utf-8')\n"
                "    time.sleep(15.0)\n"
            )
            child_p = subprocess.Popen([sys.executable, '-B', '-c', sig_child_code], env=client_env)
            dl3 = time.monotonic() + 5.0
            while time.monotonic() < dl3 and not sig_info_file.is_file():
                time.sleep(0.03)
            assert sig_info_file.is_file(), 'Child failed to establish real ControlMaster'
            sig_meta = json.loads(sig_info_file.read_text(encoding='utf-8'))
            c_shm = Path(sig_meta['runtimeDir'])
            c_sock = Path(sig_meta['controlSock'])
            c_mux_pid = int(sig_meta['muxPid'])
            assert c_shm.is_dir() and c_sock.exists() and c_mux_pid > 0

            child_p.send_signal(signal.SIGTERM)
            sig_rc = child_p.wait(timeout=4.0)
            assert sig_rc == 128 + int(signal.SIGTERM)
            assert not c_sock.exists() and not c_shm.exists()
            assert not live.ManagedReadOnlyHybridChannel._is_pid_alive(c_mux_pid), 'Live ControlMaster PID must terminate on SIGTERM!'

            # ---------------- 4b) Real SIGSTOP-Hung ControlMaster -> Real `ssh -O exit` Timeout & Verified SIGKILL Recovery ----------------
            hung_chan = live.ManagedReadOnlyHybridChannel(
                runtime_tmpfs_parent=Path('/dev/shm'),
                proxy_target=proxy_target,
                proxy_port=sshd_port,
                proxy_known_hosts_file=kh_correct,
                proxy_key_file=dedicated_cli_key,
                expected_proxy_host_token=expected_host_tok,
                proxy_env=client_env,
                use_ssh_control_master=True,
                mux_query_timeout_sec=0.30,
                mux_exit_timeout_sec=0.35,
                mux_term_wait_sec=0.10,
                mux_kill_wait_sec=0.25,
            )
            hung_chan.__enter__()
            hung_shm = hung_chan.runtime_dir
            hung_sock = hung_chan.control_sock
            assert hung_shm is not None and hung_sock is not None
            hung_chan.ensure_transport()
            hung_mux_pid = hung_chan.mux_master_pid
            assert hung_mux_pid is not None and hung_mux_pid > 0
            assert hung_chan.mux_master_identity is not None
            # Freeze the real OpenSSH ControlMaster daemon so `ssh -O exit` genuinely times out!
            os.kill(hung_mux_pid, signal.SIGSTOP)
            hung_audit = hung_chan.cleanup()
            assert hung_audit['muxExitInvoked'] is True and hung_audit['muxExitTimedOut'] is True, hung_audit
            assert hung_audit['muxMasterIdentityVerified'] is True and hung_audit['muxMasterPidTerminated'] is True, hung_audit
            assert hung_audit['controlSocketRemoved'] is True and hung_audit['runtimeTmpfsDirRemoved'] is True, hung_audit
            assert hung_audit['ok'] is True and hung_audit['cleanupState'] == 'verified_complete', hung_audit
            assert not hung_sock.exists() and not hung_shm.exists()
            assert not live.ManagedReadOnlyHybridChannel._is_pid_alive(hung_mux_pid)

            # ---------------- 4c) Real OpenSSH ControlMaster + Trusted Sanitized Route Emitter (Zero Direct 0600/admin.sock Access!) ----------------
            with tempfile.TemporaryDirectory(prefix='.rev-ro-view-') as ro_td_s:
                ro_td = Path(ro_td_s)
                ro_state = ro_td / 'proxy_state_unpriv_view'
                ro_state.mkdir(mode=0o755)
                # Copy ONLY the 0644 world-readable files into the responder's view (`status.json`, `watchdog.json`,
                # `refresh-status.json`, `haproxy.cfg`, and `admin.sock` are completely ABSENT / inaccessible!)
                for fn644 in ('download-ledger.jsonl', 'download-ledger-meta.json', 'watchdog-active.json', 'proc_net_dev'):
                    src644 = ssh_h.proxy_state / fn644
                    if src644.is_file():
                        shutil.copy2(src644, ro_state / fn644)
                        os.chmod(str(ro_state / fn644), 0o644)

                trusted_sock_p = ro_td / 'route-snapshot.sock'
                emitter_srv = rev5.TrustedSanitizedRouteSocketServer(
                    listen_sock=trusted_sock_p,
                    state_dir=ssh_h.proxy_state,
                    cfg_path=ssh_h.haproxy_cfg_path,
                    admin_sock=ssh_h.admin_sock_path,
                    sock_mode=0o660,
                )
                emitter_srv.start()
                try:
                    # First verify direct responder WITHOUT trusted_route_sock fails closed on missing/inaccessible 0600 files!
                    direct_fail_script = ro_td / 'responder_direct_fail.py'
                    direct_fail_src = rev5.build_constrained_proxy_forced_command_script(
                        state_dir=str(ro_state),
                        cfg_path=str(ro_td / 'inaccessible_haproxy.cfg'),
                        admin_sock=str(ro_td / 'inaccessible_admin.sock'),
                        probe_script=str(ssh_h.mock_bin / 'cf_controlled_probe.py'),
                        trusted_route_sock=None,
                    ).replace(
                        "def _forced_proxy_entry() -> int:\n",
                        f"def _forced_proxy_entry() -> int:\n    os.environ['PATH'] = {str(ssh_h.mock_bin)!r} + ':' + os.environ.get('PATH', '')\n",
                        1,
                    )
                    direct_fail_script.write_text(direct_fail_src, encoding='utf-8')
                    direct_fail_script.chmod(0o500)
                    p_df = subprocess.run(
                        [sys.executable, '-B', str(direct_fail_script)],
                        env=dict(client_env, SSH_ORIGINAL_COMMAND='observe'),
                        capture_output=True, text=True, check=False,
                    )
                    df_doc = json.loads(p_df.stdout)
                    assert df_doc['ok'] is False and df_doc['collectionFault'] is True, df_doc

                    # Now switch `sshd`'s forced-command responder to `trusted_route_sock` mode (zero admin.sock / 0600 access!)
                    ro_resp_dir = ro_td / 'ro_libexec'
                    ro_resp_dir.mkdir(mode=0o700)
                    ro_resp_path = ro_resp_dir / 'cf-v4-proxy-readonly-dump'
                    ro_resp_src = rev5.build_constrained_proxy_forced_command_script(
                        state_dir=str(ro_state),
                        cfg_path=str(ro_td / 'never_opened_haproxy.cfg'),
                        admin_sock=str(ro_td / 'never_opened_admin.sock'),
                        probe_script=str(ssh_h.mock_bin / 'cf_controlled_probe.py'),
                        trusted_route_sock=str(trusted_sock_p),
                    ).replace(
                        "def _forced_proxy_entry() -> int:\n",
                        f"def _forced_proxy_entry() -> int:\n    os.environ['PATH'] = {str(ssh_h.mock_bin)!r} + ':' + os.environ.get('PATH', '')\n",
                        1,
                    )
                    ro_resp_path.write_text(ro_resp_src, encoding='utf-8')
                    ro_resp_path.chmod(0o500)
                    os.chmod(str(ro_resp_dir), 0o500)
                    auth_keys.write_text(
                        f'from="127.0.0.1",command="{ro_resp_path}",restrict {cli_pub_line}\n',
                        encoding='utf-8',
                    )
                    auth_keys.chmod(0o600)

                    with live.ManagedReadOnlyHybridChannel(
                        runtime_tmpfs_parent=Path('/dev/shm'),
                        proxy_target=proxy_target,
                        proxy_port=sshd_port,
                        proxy_known_hosts_file=kh_correct,
                        proxy_key_file=dedicated_cli_key,
                        expected_proxy_host_token=expected_host_tok,
                        meas_local_kwargs=ssh_h.meas_kwargs(),
                        meas_env=ssh_h.ssh_env(),
                        proxy_env=client_env,
                        use_ssh_control_master=True,
                    ) as ts_chan:
                        ts_chan.ensure_transport()
                        anc_ts = {'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()}
                        ts_obs = ts_chan.sample(since_proxy_seq=None, since_meas_seq=None, session_clock_anchor=anc_ts)
                        assert ts_obs['ok'] is True and ts_obs['collectionFault'] is False, ts_obs
                        assert ts_obs['proxyLedgerSnapshotConsistent'] is True and ts_obs['measLedgerSnapshotConsistent'] is True
                        assert ts_obs['currentGeneration'] == rev5.anon_generation(harness.SYNTH_GEN_INT)
                        assert ts_obs['upPrimaries'] == ['cf01', 'cf02'] and ts_obs['activeBackupKnown'] is True
                        assert isinstance((ts_obs.get('dynamicScheduleEvidence') or {}).get('proxyRefreshStatus'), dict)
                        assert emitter_srv.requests_served >= 2  # pre_snap + post_snap!
                    os.chmod(str(ro_resp_dir), 0o700)
                finally:
                    emitter_srv.stop()

            # ---------------- 5) Legacy Lightweight Unit Checks Explicitly Labeled by Actual Scope ----------------
            fake_banner_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            fake_banner_srv.bind(('127.0.0.1', 0))
            fake_banner_srv.listen(1)
            fb_port = fake_banner_srv.getsockname()[1]

            def _send_banner_only() -> None:
                try:
                    cs, _ = fake_banner_srv.accept()
                    cs.sendall(b'SSH-2.0-BannerOnlyDisconnect\r\n')
                    cs.close()
                except OSError:
                    pass

            threading.Thread(target=_send_banner_only, daemon=True).start()
            try:
                p_ban = subprocess.run(
                    rev5.build_verified_proxy_ssh_mux_argv(
                        proxy_target=proxy_target,
                        control_sock=td / 'never_ban.sock',
                        known_hosts_file=kh_correct,
                        key_file=dedicated_cli_key,
                        port=fb_port,
                    ),
                    env=client_env,
                    capture_output=True,
                    text=True,
                    timeout=4.0,
                    check=False,
                )
                banner_only_rc = p_ban.returncode
            finally:
                fake_banner_srv.close()

            openssh_summary = {
                'allPassed': True,
                'realOpenSshServerUsed': True,
                'openSshClientVersion': openssh_client_ver,
                'authorizedKeysSourceAndCommandRestriction': 'from="127.0.0.1",command="<cf-v4-proxy-readonly-dump>",restrict',
                'credentialSecurityFences': {
                    'missingDedicatedIdentityRejectedNoDefaultFallback': True,
                    'keyOnTmpfsOutsideRunSubdirRejected': True,
                    'keyInTmpRejected': True,
                    'executable0700KeyRejected': True,
                    'worldReadable0644KeyRejected': True,
                    'dummyNonOpenSshKeyFileRejected': True,
                    'outOfTempExt4Vault0400KeyAccepted': True,
                },
                'correctHostKeyEstablishRc': 0,
                'wrongHostKeyRejectedRc': wrong_hk_rc,
                'disallowedCommandRejectedRc': disallowed_id_rc,
                'disallowedExtraFlagRejectedRc': disallowed_flag_rc,
                'incrementalReadbackOverRealControlMaster': {
                    'observeSamples': len(reh_doc['observeRows']),
                    'emptyReadbackSamples': len(reh_doc['emptyReadbackRows']),
                    'nonemptyReadbackSamples': len(reh_doc['nonemptyReadbackRows']),
                    'formal900sGatePassed': reh_doc['acceptanceEvaluation']['acceptancePassed'],
                    'isolatedSelfTestPassed': reh_doc['selfTestOnlyEvaluation']['selfTestPassed'],
                    'muxExitInvoked': True,
                    'muxExitReturnCode': 0,
                    'muxMasterPidTerminated': True,
                    'zeroTmpfsResidue': True,
                    'zeroBytecodeWrittenOnResponder': True,
                },
                'realControlMasterInterruptionAndSignalCleanup': {
                    'midSessionMuxBreakClientErr': mid_drop_client_err,
                    'midSessionMuxBreakClientRc': 255,
                    'midSessionTmpfsRemoved': True,
                    'sigtermChildExitCode': sig_rc,
                    'sigtermLiveMuxMasterPidTerminated': True,
                    'sigtermTmpfsAndSocketRemoved': True,
                    'hungControlMasterRealExitTimeoutRecovered': True,
                    'trustedSanitizedRouteEmitterOverRealSshVerified': True,
                },
                'legacySyntheticUnitChecksScopeAnnotations': {
                    'bannerOnlyDisconnectUnitCheck': {
                        'clientExitCode': banner_only_rc,
                        'actualCoverageScope': 'tcp_banner_eof_before_kex_only__not_wrong_host_key_verification',
                    },
                    'customWrapperNonMuxUnitCheck': {
                        'useSshControlMaster': False,
                        'actualCoverageScope': 'local_wrapper_without_openssh_control_master__not_real_mux_teardown',
                    },
                },
            }
            return openssh_summary, reh_doc
    finally:
        if sshd_proc is not None and sshd_proc.poll() is None:
            sshd_proc.terminate()
            try:
                sshd_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                sshd_proc.kill()
        if ssh_h is not None:
            ssh_h.stop()
        shutil.rmtree(vault_dir, ignore_errors=True)
        assert not vault_dir.exists(), 'Ephemeral test credential vault must leave zero residue!'


def check_late_close_per_attempt_isolation() -> int:
    from loopback_test_harness import LoopbackRangeTlsOrigin, generate_loopback_cert

    with tempfile.TemporaryDirectory(prefix='.rev5-late-close-') as tmp:
        cert, key = generate_loopback_cert(Path(tmp))
        host = '127.0.0.1'
        origin = LoopbackRangeTlsOrigin(host, cert, key)
        port = origin.start()
        try:
            ctx = ssl.create_default_context(cafile=str(cert))
            for i in range(12):
                ep = origin.begin_attempt('previous')
                with ctx.wrap_socket(socket.create_connection((host, port), timeout=2.0), server_hostname='localhost') as conn:
                    conn.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-0\r\nConnection: keep-alive\r\n\r\n')
                    assert b'206' in conn.recv(4096)
                    assert origin.wait_for_handlers_and_snapshot(epoch_id=ep, timeout_sec=0.005)['timedOut'] is True
                    cur = origin.reset_counts()
                prev = origin.wait_for_handlers_and_snapshot(epoch_id=ep, timeout_sec=1.0)
                assert prev['requestsPerConnection'] == [1] and not prev['timedOut']
                assert origin.snapshot(cur)['requestsPerConnection'] == [] and origin.http_requests == 0
            return i + 1
        finally:
            origin.stop()



def _is_lo_only_netns() -> bool:
    try:
        return sorted(n for _, n in socket.if_nameindex()) == ['lo']
    except Exception:
        return False


def _detect_environment_and_dependencies() -> dict[str, Any]:
    ssh_v = subprocess.run(['ssh', '-V'], capture_output=True, text=True, check=False)
    sshd_p = _resolve_sshd_binary_optional()
    xray_cand = os.environ.get('CF_REHEARSAL_XRAY_BIN', '').strip() or shutil.which('xray') or ''
    xray_p = Path(xray_cand).resolve() if (xray_cand and Path(xray_cand).is_file()) else None
    xray_ver = None
    if xray_p is not None:
        try:
            with tempfile.TemporaryDirectory(prefix='.rev-xray-v-') as td_x:
                xb = Path(td_x) / 'xray'
                shutil.copyfile(xray_p, xb)
                xb.chmod(0o755)
                xp = subprocess.run([str(xb), 'version'], capture_output=True, text=True, timeout=4.0, check=False)
                xray_ver = (xp.stdout.splitlines()[0] if xp.stdout else '').strip()
        except Exception:
            xray_ver = 'probe_failed'

    go_cand = os.environ.get('CF_REHEARSAL_GO_BIN', '').strip() or shutil.which('go') or ''
    go_p = Path(go_cand).resolve() if (go_cand and Path(go_cand).is_file()) else None
    go_ver = None
    if go_p is not None:
        gp = subprocess.run([str(go_p), 'version'], capture_output=True, text=True, timeout=4.0, check=False)
        go_ver = (gp.stdout or gp.stderr).strip()

    repo_mods = {}
    for fn in ('cf_busy.py', 'cf_controlled_probe.py'):
        fp = REPO_HAPROXY_DIR / fn
        rb = fp.read_bytes()
        repo_mods[f'ops/haproxy/{fn}'] = {
            'bytes': len(rb),
            'sha256': hashlib.sha256(rb).hexdigest().upper(),
        }

    return {
        'pythonVersion': sys.version.split()[0],
        'platform': platform.platform(),
        'inLoOnlyNetns': _is_lo_only_netns(),
        'unshareAvailable': shutil.which('unshare') is not None,
        'openSshClientVersion': (ssh_v.stderr or ssh_v.stdout).strip(),
        'sshdBinaryAvailable': sshd_p is not None,
        'xrayBinaryAvailable': xray_p is not None,
        'xrayVersion': xray_ver,
        'goCompilerAvailable': go_p is not None,
        'goVersion': go_ver,
        'reusedRepoModules': repo_mods,
    }


def check_pure_python_loopback_worker_abba_reuse() -> dict[str, Any]:
    """Pure-Python loopback TLS origin + local HTTP CONNECT proxy (`loopback_single_vnext_proxy.py`) +
    `py_single_proc_http_pool_worker.py` `ABBA` block verification (requires ZERO external `xray` or `go` binaries!)."""
    w_meta = live.v3_rec.verify_and_describe_worker(
        python_worker_script=(ROOT / 'py_single_proc_http_pool_worker.py'),
    )
    with tempfile.TemporaryDirectory(prefix='.rev-py-abba-') as td_s:
        td = Path(td_s)
        cert, key = harness.generate_loopback_cert(td)
        orig = harness.LoopbackRangeTlsOrigin('127.0.0.1', cert, key)
        o_port = orig.start()
        proxy_port = alloc_free_loopback_port('127.0.0.1')
        audit_log = td / 'proxy_audit.jsonl'
        proxy_cfg = td / 'proxy_cfg.json'
        proxy_cfg.write_text(
            json.dumps({
                'inbounds': [{'listen': '127.0.0.1', 'port': proxy_port, 'protocol': 'http'}],
                'outbounds': [{'protocol': 'vless', 'mux': {'enabled': False}, 'settings': {'vnext': [{'address': '127.0.0.1', 'port': o_port}]}}],
            }),
            encoding='utf-8',
        )
        p_proc = subprocess.Popen(
            [
                sys.executable, '-B', str(ROOT / 'loopback_single_vnext_proxy.py'),
                '--config', str(proxy_cfg),
                '--audit-log', str(audit_log),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            dl = time.monotonic() + 3.0
            while time.monotonic() < dl:
                try:
                    with socket.create_connection(('127.0.0.1', proxy_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.02)

            ep_id = orig.begin_attempt('pure_py_abba')
            gen = rev5.anon_generation(SYNTH_GEN_INT)
            ep_anon = rev5.anon_endpoint(f'127.0.0.1:{o_port}')

            def _healthy_obs() -> dict[str, Any]:
                now_w = time.time()
                slot_s = (int(now_w) // 120) * 120
                return {
                    'ok': True,
                    'observedAt': now_w,
                    'proxyObservedAt': now_w,
                    'measObservedAt': now_w,
                    'watchdogBeaconPresent': True,
                    'watchdogBeaconFresh': True,
                    'watchdogActive': False,
                    'watchdogLastStartedTs': slot_s + 1.0,
                    'watchdogLastFinishedTs': slot_s + 3.5,
                    'updaterStateKnown': True,
                    'updaterActive': False,
                    'measurementBusy': False,
                    'measurementBusyReason': '',
                    'proxyLedgerReadable': True,
                    'measLedgerReadable': True,
                    'proxyLedgerHealthy': True,
                    'measLedgerHealthy': True,
                    'proxyLedgerWatermarkTs': now_w - 2.0,
                    'measLedgerWatermarkTs': now_w - 2.0,
                    'proxyLedgerSeq': 10,
                    'measLedgerSeq': 10,
                    'linkRateKnown': True,
                    'linkDeltaBytes1s': 0.0,
                    'watchdogTimerStateKnown': True,
                    'nextWatchdogTimerTs': now_w + 95.0,
                    'watchdogTimerPeriodSec': 120,
                    'watchdogRandomizedDelaySec': 5.0,
                    'currentGeneration': gen,
                    'activePrimarySlot': 'cf01',
                    'activePrimaryEndpoint': ep_anon,
                    'upPrimaries': ['cf01'],
                    'activeBackup': None,
                    'activeBackupKnown': True,
                }

            coord = live.v3_rec.ReuseExperimentRunner(
                exp_ledger_dir=td / 'exp_ledger',
                observer_fn=_healthy_obs,
                fetch_new_ledger_records_fn=lambda _p, _m: [],
                worker_cmd_prefix=w_meta['execCmdPrefix'],
                worker_metadata=w_meta,
                target_url='https://localhost:8443/synthetic-50m-eq.bin',
                proxy_url=f'http://127.0.0.1:{proxy_port}',
                ca_cert_file=str(cert),
                tls_server_name='localhost',
                pinned_endpoint=ep_anon,
                pinned_primary_slot='cf01',
                pinned_generation=gen,
                expected_active_backup=None,
                warmup_bytes=1024,
                formal_bytes=32768,
                gap_ms=25,
                block_schedule=(('A', 'B', 'B', 'A'),),
            )
            exp_out = coord.run_experiment()
            snap = orig.wait_for_handlers_and_snapshot(epoch_id=ep_id, expected_handshakes=6, timeout_sec=3.0)
            assert snap['allHandlersCompleted'] is True
            assert snap['tlsHandshakes'] == 6 and snap['httpRequests'] == 8, snap
            assert snap['requestsPerConnectionSorted'] == [1, 1, 1, 1, 2, 2], snap
            assert exp_out['statisticalAnalysis']['estimand1_PerProtocolVerifiedReuseBlocks']['completeVerifiedBlockCount'] == 1
            return {
                'passed': True,
                'tlsHandshakes': snap['tlsHandshakes'],
                'httpRequests': snap['httpRequests'],
                'requestsPerConnectionSorted': snap['requestsPerConnectionSorted'],
                'verifiedBlocks': 1,
            }
        finally:
            harness.stop_proc(p_proc)
            orig.stop()


def run_netns_loopback_tier() -> dict[str, Any]:
    if not _is_lo_only_netns():
        raise RuntimeError('run_netns_loopback_tier requires unshare -Urn with only lo enabled')
    unexecuted: list[dict[str, str]] = []
    retries_disclosed: list[dict[str, Any]] = []

    late_n = check_late_close_per_attempt_isolation()
    py_abba = check_pure_python_loopback_worker_abba_reuse()

    sshd_bin = _resolve_sshd_binary_optional()
    openssh_res = None
    if sshd_bin is not None:
        openssh_res, _ = check_real_openssh_loopback_and_cleanup()
    else:
        unexecuted.append({
            'item': 'real_openssh_sshd_and_controlmaster_loopback',
            'reason': 'sshd binary not installed in /usr/sbin/sshd or PATH and CF_REHEARSAL_SSHD_BIN unset',
            'howToEnable': 'Install openssh-server (e.g. OpenSSH_8.9p1) or set CF_REHEARSAL_SSHD_BIN=/path/to/sshd',
        })

    xray_cand = os.environ.get('CF_REHEARSAL_XRAY_BIN', '').strip() or shutil.which('xray') or ''
    go_cand = os.environ.get('CF_REHEARSAL_GO_BIN', '').strip() or shutil.which('go') or ''
    xray_e2e_res = None
    if xray_cand and Path(xray_cand).is_file() and go_cand and Path(go_cand).is_file():
        with tempfile.TemporaryDirectory(prefix='.rev-go-build-') as td_g:
            out_bin = Path(td_g) / 'go_reuse_probe_v3'
            b_env = dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local', GOPROXY='off', GOSUMDB='off')
            bp = subprocess.run(
                [str(Path(go_cand).resolve()), 'build', '-trimpath', '-o', str(out_bin), '.'],
                cwd=str(ROOT / 'go_reuse_client'),
                env=b_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if bp.returncode != 0:
                raise RuntimeError(f'Offline go build of go_reuse_client failed: {bp.stderr}')
            out_bin.chmod(0o755)
            prev_go_env = os.environ.get('CF_INTERNAL_COMPILED_GO_WORKER')
            os.environ['CF_INTERNAL_COMPILED_GO_WORKER'] = str(out_bin)
            try:
                xray_e2e_res = harness._run_p1_separate_worker_e2e_suite_once()
                for att in (xray_e2e_res.get('workerAttemptDisclosures') or []):
                    if att.get('outcome') != 'completed':
                        retries_disclosed.append(att)
            finally:
                if prev_go_env is None:
                    os.environ.pop('CF_INTERNAL_COMPILED_GO_WORKER', None)
                else:
                    os.environ['CF_INTERNAL_COMPILED_GO_WORKER'] = prev_go_env
    else:
        missing_tools = []
        if not (xray_cand and Path(xray_cand).is_file()):
            missing_tools.append('xray (v26.3.27, set CF_REHEARSAL_XRAY_BIN)')
        if not (go_cand and Path(go_cand).is_file()):
            missing_tools.append('go (>=1.24, set CF_REHEARSAL_GO_BIN)')
        unexecuted.append({
            'item': 'optional_real_xray_and_compiled_go_worker_e2e',
            'reason': f"External binary not present in clean environment: {', '.join(missing_tools)}",
            'howToEnable': 'Set CF_REHEARSAL_XRAY_BIN=/path/to/xray and CF_REHEARSAL_GO_BIN=/path/to/go',
        })

    return {
        'passed': True,
        'lateCloseIsolatedIterations': late_n,
        'purePythonLoopbackWorkerAbbaReuse': py_abba,
        'realOpenSshLoopbackVerification': openssh_res if openssh_res is not None else 'SKIPPED_SEE_UNEXECUTED_ITEMS',
        'realXrayAndCompiledGoWorkerE2E': (
            {
                'passed': xray_e2e_res['passed'],
                'p1BidirectionalRepro': xray_e2e_res['p1BidirectionalClockStep4Hs6ReqRepro']['reproducedExact4Handshakes6Requests'],
                'p1BackwardReadbackRepro': xray_e2e_res['p1BackwardReadbackStep4Hs6ReqRepro']['reproducedExact4Handshakes6Requests'],
                'retriesTriggeredCount': xray_e2e_res['retriesTriggeredCount'],
                'dualWorkers': xray_e2e_res['dualWorkerUnifiedEntryPointE2E'],
            }
            if xray_e2e_res is not None else 'SKIPPED_SEE_UNEXECUTED_ITEMS'
        ),
        'firstFailureAndRetryRecords': retries_disclosed,
        'unexecutedItems': unexecuted,
    }


def check_mux_timeout_retryable_cleanup_and_pid_identity() -> dict[str, Any]:
    """Commit 2 regressions:
      1. Astra's `simulatedExitTimeout` fault-injection counterexample (`_query_mux_master_pid` -> `(False, None)`
         + `ssh -O exit` raises `TimeoutExpired`): no unhandled `TimeoutExpired`, socket & runtime dir physically
         removed, unknown master identity marked `retryable_failure` (`ok=False`, `_cleaned_up=False`), second
         `cleanup()` NOT skipped (`cleanupAttempts == 2`), and `__exit__` raises `ChannelCleanupError`.
      2. Bounded `_query_mux_master_pid` timeout (`ssh -O check` hang bounded by `mux_query_timeout_sec`).
      3. Transient `shutil.rmtree` failure leaves `cleanupState == 'retryable_failure'` on attempt 1 and transitions
         to `'verified_complete'` on attempt 2, with attempt 3 idempotent.
      4. Session-PID `/proc` ownership check refuses to signal a live non-session/foreign PID.
      5. Session-owned stuck process ignoring `SIGTERM` discovered via `/proc/<pid>/cmdline` `ControlPath` token
         when both `ssh -O check` and `ssh -O exit` time out -> escalated `SIGTERM` -> `SIGKILL` -> verified dead.
    """
    from unittest.mock import patch

    # 1) Astra's exact `simulatedExitTimeout` fault-injection counterexample
    with tempfile.TemporaryDirectory(prefix='.rev-exit-to-') as tmp:
        d = Path(tmp)
        chan = live.ManagedReadOnlyHybridChannel(
            runtime_tmpfs_parent=d,
            proxy_target='test.invalid',
            proxy_known_hosts_file=d / 'hosts',
            proxy_key_file=d / 'key',
            mux_query_timeout_sec=0.15,
            mux_exit_timeout_sec=0.15,
        )
        chan.runtime_dir = d / 'test-only'
        chan.runtime_dir.mkdir(mode=0o700)
        chan.control_sock = chan.runtime_dir / 'cm_p.sock'
        chan.control_sock.touch()
        chan.mux_master_pid = None

        raised_timeout = False
        with patch.object(chan, '_query_mux_master_pid', return_value=(False, None)), patch.object(
            live.subprocess, 'run', side_effect=subprocess.TimeoutExpired('ssh', 3)
        ):
            try:
                aud1 = chan.cleanup()
            except subprocess.TimeoutExpired:
                raised_timeout = True
                aud1 = {}
            second_skipped_before_call2 = chan._cleaned_up
            aud2 = chan.cleanup()

        assert raised_timeout is False, 'cleanup() must catch TimeoutExpired and enter teardown'
        assert not chan.control_sock.exists(), 'control_sock must be physically removed during teardown'
        assert not chan.runtime_dir.exists(), 'runtime_dir must be physically removed during teardown'
        assert second_skipped_before_call2 is False, 'unknown master identity must NOT prematurely mark _cleaned_up=True'
        assert aud1['ok'] is False and aud1['cleanupState'] == 'retryable_failure', aud1
        assert aud2['cleanupAttempts'] == 2 and aud2['cleanupState'] == 'retryable_failure', aud2
        assert 'mux_master_identity_unknown_after_exit_failure' in aud2['failureReasons'], aud2

        exit_raised_cleanup_err = False
        try:
            chan.__exit__(None, None, None)
        except live.ChannelCleanupError:
            exit_raised_cleanup_err = True
        assert exit_raised_cleanup_err is True

    # 2) Hung `_query_mux_master_pid` bounded timeout
    with tempfile.TemporaryDirectory(prefix='.rev-query-to-') as tmp2:
        d2 = Path(tmp2)
        chan_q = live.ManagedReadOnlyHybridChannel(
            runtime_tmpfs_parent=d2,
            proxy_target='test.invalid',
            proxy_known_hosts_file=d2 / 'hosts',
            proxy_key_file=d2 / 'key',
            mux_query_timeout_sec=0.12,
        )
        chan_q.runtime_dir = d2 / 'rt'
        chan_q.runtime_dir.mkdir(mode=0o700)
        chan_q.control_sock = chan_q.runtime_dir / 'cm_p.sock'
        chan_q.control_sock.touch()

        with patch.object(live.subprocess, 'run', side_effect=subprocess.TimeoutExpired('ssh', 0.12)):
            q_ok, q_pid = chan_q._query_mux_master_pid()
        assert q_ok is False and q_pid is None
        assert any('mux_pid_query_timeout' in x for x in chan_q._diagnostics_log)

    # 3) Transient `rmtree` error -> `retryable_failure` on attempt 1 -> `verified_complete` on attempt 2
    with tempfile.TemporaryDirectory(prefix='.rev-retry-rm-') as tmp3:
        d3 = Path(tmp3)
        chan_r = live.ManagedReadOnlyHybridChannel(
            runtime_tmpfs_parent=d3,
            proxy_target='test.invalid',
            proxy_known_hosts_file=None,
            proxy_key_file=None,
            use_ssh_control_master=False,
        )
        chan_r.runtime_dir = d3 / 'rt_retry'
        chan_r.runtime_dir.mkdir(mode=0o700)

        def _fail_rmtree_once(_path: Any, ignore_errors: bool = False, onerror: Any = None) -> None:
            if onerror is not None:
                try:
                    raise PermissionError('simulated_busy_mount')
                except PermissionError:
                    onerror(os.rmdir, str(_path), sys.exc_info())

        with patch.object(live.shutil, 'rmtree', side_effect=_fail_rmtree_once):
            r_aud1 = chan_r.cleanup()
        assert r_aud1['ok'] is False and r_aud1['cleanupState'] == 'retryable_failure'
        assert chan_r.runtime_dir.exists() and chan_r._cleaned_up is False

        r_aud2 = chan_r.cleanup()
        assert r_aud2['ok'] is True and r_aud2['cleanupState'] == 'verified_complete'
        assert r_aud2['cleanupAttempts'] == 2 and not chan_r.runtime_dir.exists()
        r_aud3 = chan_r.cleanup()
        assert r_aud3['cleanupAttempts'] == 2  # Idempotent once verified_complete!

    # 4) Refuse to signal a live foreign/non-session PID
    with tempfile.TemporaryDirectory(prefix='.rev-foreign-pid-') as tmp4:
        d4 = Path(tmp4)
        foreign_p = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'])
        try:
            chan_f = live.ManagedReadOnlyHybridChannel(
                runtime_tmpfs_parent=d4,
                proxy_target='test.invalid',
                proxy_known_hosts_file=d4 / 'hosts',
                proxy_key_file=d4 / 'key',
            )
            chan_f.runtime_dir = d4 / 'rt_f'
            chan_f.runtime_dir.mkdir(mode=0o700)
            chan_f.control_sock = chan_f.runtime_dir / 'cm_p.sock'
            chan_f.mux_master_pid = foreign_p.pid  # Unverified foreign PID!
            f_aud = chan_f.cleanup()
            assert foreign_p.poll() is None, 'Foreign non-session PID must NEVER be killed!'
            assert f_aud['ok'] is False and f_aud['cleanupState'] == 'retryable_failure', f_aud
            assert any(r.startswith('unverified_pid_refused_signal:') for r in f_aud['failureReasons']), f_aud
        finally:
            foreign_p.kill()
            foreign_p.wait(timeout=2.0)

    # 5) Real OS process with argv0 `ssh` + session `ControlPath` ignoring SIGTERM -> discovered via `/proc` & SIGKILLed
    with tempfile.TemporaryDirectory(prefix='.rev-real-stuck-proc-') as tmp5:
        d5 = Path(tmp5)
        rt5 = d5 / 'rt5'
        rt5.mkdir(mode=0o700)
        sock5 = rt5 / 'cm_p.sock'
        sock5.touch()
        ready5 = d5 / 'ready.flag'
        stuck_code = (
            "import pathlib, signal, sys, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"pathlib.Path({str(ready5)!r}).write_text('1'); "
            "time.sleep(30)"
        )
        # Spawn with `/ssh ` in cmdline + exact `ControlPath=<sock5>` token so `/proc/<pid>/cmdline` matches this session
        fake_ssh_link = d5 / 'ssh'
        os.symlink(sys.executable, fake_ssh_link)
        stuck_p = subprocess.Popen(
            [str(fake_ssh_link), '-B', '-c', stuck_code, f'ControlPath={sock5}'],
        )
        try:
            dl5 = time.monotonic() + 3.0
            while time.monotonic() < dl5 and not ready5.is_file():
                time.sleep(0.02)
            assert ready5.is_file()

            chan_s = live.ManagedReadOnlyHybridChannel(
                runtime_tmpfs_parent=d5,
                proxy_target='test.invalid',
                proxy_known_hosts_file=d5 / 'hosts',
                proxy_key_file=d5 / 'key',
                mux_query_timeout_sec=0.10,
                mux_exit_timeout_sec=0.10,
                mux_term_wait_sec=0.06,
                mux_kill_wait_sec=0.15,
            )
            chan_s.runtime_dir = rt5
            chan_s.control_sock = sock5
            chan_s.mux_master_pid = None

            with patch.object(live.subprocess, 'run', side_effect=subprocess.TimeoutExpired('ssh', 0.10)):
                # Background thread reaps child once SIGKILL lands so `/proc/<pid>` transitions to dead
                def _reaper() -> None:
                    stuck_p.wait(timeout=3.0)

                t_rp = threading.Thread(target=_reaper, daemon=True)
                t_rp.start()
                s_aud = chan_s.cleanup()
                t_rp.join(timeout=2.0)

            assert stuck_p.poll() is not None, 'Session-verified stuck mux process must be terminated via SIGKILL'
            assert s_aud['ok'] is True and s_aud['cleanupState'] == 'verified_complete', s_aud
            assert s_aud['muxMasterPidRecorded'] == stuck_p.pid and s_aud['muxMasterIdentityVerified'] is True
            assert s_aud['muxMasterPidTerminated'] is True
            assert not sock5.exists() and not rt5.exists()
        finally:
            if stuck_p.poll() is None:
                stuck_p.kill()
                stuck_p.wait(timeout=2.0)

    return {
        'allPassed': True,
        'astraSimulatedExitTimeoutCounterexample': {
            'exception': False,
            'socketRemains': False,
            'directoryRemains': False,
            'secondCleanupSkipped': False,
            'cleanupState': 'retryable_failure',
            'exitContextRaisesChannelCleanupError': True,
        },
        'queryTimeoutBounded': True,
        'transientRmtreeRetryVerifiedComplete': True,
        'foreignNonSessionPidProtected': True,
        'stuckSessionMuxEscalatedSigkillVerified': True,
    }


def check_single_file_rehearsal_cli_and_env_contract() -> dict[str, Any]:
    """Commit 3 & CF-001 offline acceptance hardening regressions:
      1. Collector `--help` documents mandatory `CF_V4_PROXY_SSH_TARGET`, `CF_V4_PROXY_KNOWN_HOSTS_FILE`,
         `CF_V4_PROXY_SSH_KEY_FILE` and optional `CF_V4_PROXY_SSH_PORT` / `CF_V4_PROXY_EXPECTED_HOST_TOKEN`.
      2. Collector refuses missing env vars (`rc == 2`) and invalid `CF_V4_PROXY_SSH_PORT` (`rc == 2`).
      3. Both `recalculate_rehearsal_metrics.py --rehearsal-json <path>` and `verify_rehearsal_json.py --rehearsal-json <path>`
         execute from a blank working directory outside the repository (zero historical directory auto-discovery),
         never mutate the input JSON file, agree on exit code, exit `0` ONLY when `reportedAcceptancePassed is True` AND
         `independentAcceptancePassed is True`, and enforce:
         - Per-row strict boolean `rawHostOk`, `sandwichConsistent`, and `watchdogTimerStateKnown` across ALL 3 row classes
           (`observeRows`, `emptyReadbackRows`, `nonemptyReadbackRows`), rejecting `False`, missing, `None`, `1`, `'true'`,
           while preserving legitimate confirmed-watchdog-running preemption (`watchdogTimerStateKnown=False` with active timer/service).
         - Fixed formal `960.0 s` target plan, `4.0 s` polling interval, `<= 2.0 s` jitter cap, `240` target pairs, `>= 900.0 s`
           continuous spans, and non-empty `pollingContract`, `thresholds`, `sequenceContinuityAudit`, and
           `admissionAndFaultSeparationSummary` (zero default fallbacks; `12 s / 80 pairs` general simulation runs separately
           without formal pass and fails closed even if `acceptancePassed` is forged to `True`).
         - Mandatory `channelSecurityAndCleanupAudit` existence, strict field types, zero socket/dir/key residue, and
           explicit distinction between synthetic offline fixtures and live OpenSSH ControlMaster evidence (`--require-live-host-evidence`).
    """
    start_peak = datetime(2027, 1, 1, 20, 44, 10, tzinfo=CST).timestamp()
    p_r881 = _make_valid_v3_record(
        seq=881,
        prev_hash='h_p880_genesis00',
        host_scope='proxy',
        category='watchdog-direct',
        ts_base=start_peak + 9.0,
    )

    def _build_synthetic_doc(
        *,
        dur_s: float = 960.0,
        cycle_s: float = 4.0,
        min_dur_s: float = 900.0,
        inject: str = 'valid',
    ) -> dict[str, Any]:
        sim_t = [0.0]
        rnd = [0]

        def _slp(dt: float) -> None:
            sim_t[0] += dt
            if inject == 'gap' and sim_t[0] < 5.0:
                sim_t[0] = 900.0

        def _smp(since_proxy_seq=None, since_meas_seq=None, session_clock_anchor=None) -> dict[str, Any]:
            is_obs = (since_proxy_seq is None)
            if is_obs:
                rnd[0] += 1
            sim_t[0] += 0.06
            b = make_two_origin_bundle('127.0.0.1:1443', '127.0.0.2:1443', now_wall=start_peak + sim_t[0], now_mono=5000.0 + sim_t[0])
            if inject == 'valid_nonempty':
                if (rnd[0] == 3 and not is_obs) or rnd[0] >= 4:
                    b['bodyDump']['proxyLedgerSeq'] = 881
            elif inject == 'valid_wd_running' and rnd[0] == 5 and is_obs:
                b['bodyDump']['watchdogActive'] = True
                b['bodyDump']['watchdogTimerStateKnown'] = False
                b['bodyDump'].pop('nextWatchdogTimerTs', None)
                b['bodyDump'].pop('watchdogTimerPeriodSec', None)
                p_tmrs = b['bodyDump']['proxySchedulePart']['proxyTimers']
                p_tmrs['cf-haproxy-watchdog.timer']['subState'] = 'running'
                p_tmrs['cf-haproxy-watchdog.service']['active'] = True
                p_tmrs['cf-haproxy-watchdog.service']['activeState'] = 'active'
                p_tmrs['cf-haproxy-watchdog.service']['subState'] = 'running'
            elif inject == 'rollback' and rnd[0] >= 3:
                b['bodyDump']['proxyLedgerSeq'] = 879
            elif inject == 'jump' and not is_obs and rnd[0] == 1:
                b['proxyBracket']['clientSendMonoTs'] -= 0.080
            st, _ = evaluate_via_sandwich_and_merge(b, session_anchor=session_clock_anchor)
            if not is_obs:
                new_p = [copy.deepcopy(p_r881)] if (inject == 'valid_nonempty' and rnd[0] == 3) else []
                st.update(ledgerReadbackOk=True, newProxyRecords=new_p, newMeasRecords=[])
            return st

        return live.collect_rehearsal_session(
            mode_label=f'cli_verify_{inject}',
            duration_sec=dur_s,
            cycle_interval_sec=cycle_s,
            min_acceptance_duration_sec=min_dur_s,
            sample_fn=_smp,
            execution_client_description='lo-only synthetic fixture',
            clock_fn=lambda: start_peak + sim_t[0],
            mono_fn=lambda: 5000.0 + sim_t[0],
            mono_raw_fn=lambda: 5000.0 + sim_t[0],
            sleep_fn=_slp,
        )

    valid_960_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='valid')
    valid_nonempty_960_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='valid_nonempty')
    valid_wd_running_960_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='valid_wd_running')
    twelve_sec_80_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=12.0, min_dur_s=900.0, inject='valid')
    assert len(twelve_sec_80_doc['observeRows']) == 80
    assert twelve_sec_80_doc['acceptanceEvaluation']['acceptancePassed'] is False
    assert twelve_sec_80_doc['selfTestOnlyEvaluation']['selfTestPassed'] is True
    assert len(valid_nonempty_960_doc['nonemptyReadbackRows']) == 1
    assert valid_wd_running_960_doc['observeRows'][4]['watchdogTimerStateKnown'] is False
    assert valid_wd_running_960_doc['observeRows'][4]['outcomeClassification'] == 'EXPECTED_REJECTION'

    short_20_doc = _build_synthetic_doc(dur_s=21.0, cycle_s=4.0, min_dur_s=15.0, inject='valid')
    gap_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='gap')
    rollback_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='rollback')
    jump_doc = _build_synthetic_doc(dur_s=960.0, cycle_s=4.0, min_dur_s=900.0, inject='jump')

    with tempfile.TemporaryDirectory(prefix='.rev-single-cli-') as td_s:
        td = Path(td_s)
        blank_cwd = td / 'blank_outside_cwd'
        blank_cwd.mkdir(mode=0o700)

        # 1) Verify collector `--help` documents all required and optional env vars, and rejects bad port
        p_help = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'run_live_zero_download_rehearsal.py'), '--help'],
            cwd=str(blank_cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_help.returncode == 0
        for env_tok in (
            'CF_V4_PROXY_SSH_TARGET',
            'CF_V4_PROXY_KNOWN_HOSTS_FILE',
            'CF_V4_PROXY_SSH_KEY_FILE',
            'CF_V4_PROXY_SSH_PORT',
            'CF_V4_PROXY_EXPECTED_HOST_TOKEN',
        ):
            assert env_tok in p_help.stdout, f'Missing {env_tok} in collector --help'

        p_bad_port = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'run_live_zero_download_rehearsal.py'), '--output-json', str(td / 'never.json')],
            cwd=str(blank_cwd),
            env={
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
                'CF_V4_PROXY_SSH_TARGET': 'ro@127.0.0.1',
                'CF_V4_PROXY_KNOWN_HOSTS_FILE': str(td / 'kh'),
                'CF_V4_PROXY_SSH_KEY_FILE': str(td / 'key'),
                'CF_V4_PROXY_SSH_PORT': 'invalid_port',
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_bad_port.returncode == 2 and 'CF_V4_PROXY_SSH_PORT' in p_bad_port.stderr

        # 2) Build test case matrix for both `--rehearsal-json` CLIs
        tampered_short = copy.deepcopy(short_20_doc)
        tampered_short['acceptanceEvaluation']['acceptancePassed'] = True
        tampered_short['acceptanceEvaluation']['thresholds']['minContinuousDurationSec'] = 10.0

        twelve_sec_forged = copy.deepcopy(twelve_sec_80_doc)
        twelve_sec_forged['acceptanceEvaluation']['acceptancePassed'] = True

        jitter_gt_2s_doc = copy.deepcopy(valid_960_doc)
        jitter_gt_2s_doc['pollingContract']['allowedJitterSec'] = 2.5
        jitter_gt_2s_doc['pollingContract']['maxAllowedAdjacentGapSec'] = 6.5

        target_dur_910_doc = copy.deepcopy(valid_960_doc)
        target_dur_910_doc['timeSpan']['targetDurationSec'] = 910.0

        seq_empty_doc = copy.deepcopy(valid_960_doc)
        seq_empty_doc['sequenceContinuityAudit'] = {}

        adm_empty_doc = copy.deepcopy(valid_960_doc)
        adm_empty_doc['admissionAndFaultSeparationSummary'] = {}

        poll_empty_doc = copy.deepcopy(valid_960_doc)
        poll_empty_doc['pollingContract'] = {}

        absent_thr_doc = copy.deepcopy(valid_960_doc)
        absent_thr_doc['acceptanceEvaluation'].pop('thresholds')

        explicit_cleanup_fail_doc = copy.deepcopy(valid_960_doc)
        explicit_cleanup_fail_doc['channelSecurityAndCleanupAudit'] = {
            'cleanupVerification': {'ok': False, 'failureReasons': ['control_socket_still_exists']},
        }

        missing_chan_audit_doc = copy.deepcopy(valid_960_doc)
        missing_chan_audit_doc.pop('channelSecurityAndCleanupAudit')

        sock_residue_doc = copy.deepcopy(valid_960_doc)
        sock_residue_doc['channelSecurityAndCleanupAudit']['cleanupVerification']['controlSocketRemoved'] = False

        dir_residue_doc = copy.deepcopy(valid_960_doc)
        dir_residue_doc['channelSecurityAndCleanupAudit']['cleanupVerification']['runtimeTmpfsDirRemoved'] = False

        spoof_live_flag_doc = copy.deepcopy(valid_960_doc)
        spoof_live_flag_doc['channelSecurityAndCleanupAudit']['isLiveHostEvidence'] = True

        spoof_live_label_doc = copy.deepcopy(valid_960_doc)
        spoof_live_label_doc['modeLabel'] = 'evening_peak_continuous_960s_rehearsal'
        spoof_live_label_doc['executionClientAndSshMethod'] = 'dedicated-identity host-verified live collector'

        wd_running_missing_key_doc = copy.deepcopy(valid_wd_running_960_doc)
        wd_running_missing_key_doc['observeRows'][4].pop('watchdogTimerStateKnown')

        mismatch_false_rep = copy.deepcopy(valid_960_doc)
        mismatch_false_rep['acceptanceEvaluation']['acceptancePassed'] = False

        int_one_rep = copy.deepcopy(valid_960_doc)
        int_one_rep['acceptanceEvaluation']['acceptancePassed'] = 1

        missing_marker_doc = copy.deepcopy(valid_960_doc)
        missing_marker_doc['emptyReadbackRows'][0]['ledgerCursors'].pop('proxySnapshotConsistent')

        deleted_rb_doc = copy.deepcopy(valid_960_doc)
        deleted_rb_doc['emptyReadbackRows'] = []

        bad_latency_doc = copy.deepcopy(valid_960_doc)
        bad_latency_doc['latencyAndTimeoutByPhaseMs']['observe']['p95InclusiveLinearMs'] = 999.99

        opsec_leak_doc = copy.deepcopy(valid_960_doc)
        opsec_leak_doc['executionClient'] = 'leak ' + '.'.join(('10', '255', '255', '1')) + ' test'

        missing_top_key_doc = copy.deepcopy(valid_960_doc)
        missing_top_key_doc.pop('sequenceContinuityAudit')

        cases: list[tuple[str, dict[str, Any], bool]] = [
            ('valid_960s_240pairs_both_true', valid_960_doc, True),
            ('valid_960s_240pairs_with_nonempty_readback', valid_nonempty_960_doc, True),
            ('valid_960s_confirmed_watchdog_running_preemption', valid_wd_running_960_doc, True),
            ('short_20s_both_false_must_reject', short_20_doc, False),
            ('tampered_short_claiming_true', tampered_short, False),
            ('twelve_sec_80_pairs_unforged', twelve_sec_80_doc, False),
            ('twelve_sec_80_pairs_forged_true', twelve_sec_forged, False),
            ('jitter_gt_2s_contract_violation', jitter_gt_2s_doc, False),
            ('target_duration_not_960s', target_dur_910_doc, False),
            ('sequenceContinuityAudit_empty', seq_empty_doc, False),
            ('admissionAndFaultSeparationSummary_empty', adm_empty_doc, False),
            ('pollingContract_empty', poll_empty_doc, False),
            ('absent_thresholds', absent_thr_doc, False),
            ('explicit_cleanup_failure', explicit_cleanup_fail_doc, False),
            ('missing_channelSecurityAndCleanupAudit', missing_chan_audit_doc, False),
            ('control_socket_residue_despite_ok_true', sock_residue_doc, False),
            ('runtime_tmpfs_dir_residue', dir_residue_doc, False),
            ('synthetic_fixture_spoofing_live_flag', spoof_live_flag_doc, False),
            ('live_label_using_synthetic_channel_audit', spoof_live_label_doc, False),
            ('wd_running_but_watchdogTimerStateKnown_removed', wd_running_missing_key_doc, False),
            ('valid_960s_reported_false_mismatch', mismatch_false_rep, False),
            ('valid_960s_reported_int_1_nonbool', int_one_rep, False),
            ('missing_snapshot_marker_in_row', missing_marker_doc, False),
            ('deleted_all_readback_rows', deleted_rb_doc, False),
            ('discontinuous_900s_polling_gap', gap_doc, False),
            ('cursor_880_to_879_rollback', rollback_doc, False),
            ('readback_80ms_clock_jump', jump_doc, False),
            ('tampered_latency_summary_header', bad_latency_doc, False),
            ('opsec_private_lan_ip_leak', opsec_leak_doc, False),
            ('missing_required_top_level_key', missing_top_key_doc, False),
        ]

        # Also append ALL 18 `(observeRows, emptyReadbackRows, nonemptyReadbackRows) x (sandwichConsistent, rawHostOk, watchdogTimerStateKnown) x (false, remove)`
        # plus non-boolean wrong-type (`int 1`, `str 'true'`) mutations across all 3 row classes!
        for row_cls in ('observeRows', 'emptyReadbackRows', 'nonemptyReadbackRows'):
            src_doc = valid_nonempty_960_doc if row_cls == 'nonemptyReadbackRows' else valid_960_doc
            for f_key in ('sandwichConsistent', 'rawHostOk', 'watchdogTimerStateKnown'):
                for op in ('false', 'remove', 'int_one', 'str_true'):
                    m_doc = copy.deepcopy(src_doc)
                    t_row = m_doc[row_cls][0]
                    assert t_row[f_key] is True
                    if op == 'remove':
                        t_row.pop(f_key)
                    elif op == 'false':
                        t_row[f_key] = False
                    elif op == 'int_one':
                        t_row[f_key] = 1
                    elif op == 'str_true':
                        t_row[f_key] = 'true'
                    cases.append((f'{row_cls}_{f_key}_{op}', m_doc, False))

        envelope_only_reject_cases = {
            'valid_960s_reported_false_mismatch',
            'valid_960s_reported_int_1_nonbool',
            'tampered_latency_summary_header',
            'opsec_private_lan_ip_leak',
        }
        case_verdicts: dict[str, dict[str, Any]] = {}
        for c_name, c_doc, expect_pass in cases:
            jf = td / f'{c_name}.json'
            raw_bytes = (json.dumps(c_doc, indent=2, ensure_ascii=False) + '\n').encode('utf-8')
            jf.write_bytes(raw_bytes)
            sha_before = hashlib.sha256(raw_bytes).hexdigest()

            rcs: list[int] = []
            for script_name in ('verify_rehearsal_json.py', 'recalculate_rehearsal_metrics.py'):
                proc_v = subprocess.run(
                    [sys.executable, '-B', str(ROOT / script_name), '--rehearsal-json', str(jf)],
                    cwd=str(blank_cwd),
                    env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                rcs.append(proc_v.returncode)
                parsed_v = json.loads(proc_v.stdout)
                assert proc_v.returncode == parsed_v['exitCode'], (c_name, script_name, proc_v.returncode, parsed_v)
                if expect_pass:
                    assert proc_v.returncode == 0, (c_name, script_name, proc_v.returncode, parsed_v)
                    assert parsed_v['strictSingleFileAcceptancePassed'] is True
                    assert parsed_v['reportedAcceptancePassed'] is True and parsed_v['independentAcceptancePassed'] is True
                    assert parsed_v['evidenceOrigin'] == 'synthetic_offline_fixture' and parsed_v['isLiveHostEvidence'] is False
                else:
                    assert proc_v.returncode != 0, (c_name, script_name, parsed_v)
                    assert parsed_v['strictSingleFileAcceptancePassed'] is False
                    assert isinstance(parsed_v.get('rejectionReasons'), list) and len(parsed_v['rejectionReasons']) >= 1, (c_name, parsed_v)
                    if c_name in envelope_only_reject_cases:
                        assert live.evaluate_rehearsal_acceptance(c_doc)['acceptancePassed'] is True, (c_name, 'envelope_only_raw_should_be_valid')
                        assert parsed_v.get('independentAcceptancePassed') is True, (c_name, parsed_v)
                    else:
                        assert live.evaluate_rehearsal_acceptance(c_doc)['acceptancePassed'] is False, (c_name, 'evaluate_rehearsal_acceptance')
                        if 'independentAcceptancePassed' in parsed_v:
                            assert parsed_v['independentAcceptancePassed'] is False, (c_name, parsed_v)

            assert rcs[0] == rcs[1], f'Two single-file CLIs disagreed on {c_name}: {rcs}'
            # Confirm strictly read-only (input JSON unmodified byte-for-byte)
            assert hashlib.sha256(jf.read_bytes()).hexdigest() == sha_before
            case_verdicts[c_name] = {'exitCodes': rcs, 'expectedPass': expect_pass}

        # 3) Verify `--require-live-host-evidence` rejects valid synthetic fixtures while accepting complete live-SSH structure
        synth_jf = td / 'valid_960s_240pairs_both_true.json'
        for script_name in ('verify_rehearsal_json.py', 'recalculate_rehearsal_metrics.py'):
            p_req_live = subprocess.run(
                [sys.executable, '-B', str(ROOT / script_name), '--rehearsal-json', str(synth_jf), '--require-live-host-evidence'],
                cwd=str(blank_cwd),
                env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'},
                capture_output=True,
                text=True,
                check=False,
            )
            assert p_req_live.returncode == 1
            doc_rl = json.loads(p_req_live.stdout)
            assert doc_rl['strictSingleFileAcceptancePassed'] is False
            assert any('live_host_evidence_required_rejected_origin' in r for r in doc_rl['rejectionReasons']), doc_rl

        def _promote_to_live_openssh_shape(src_d: dict[str, Any]) -> dict[str, Any]:
            d_live = copy.deepcopy(src_d)
            d_live['modeLabel'] = 'evening_peak_continuous_960s_rehearsal'
            d_live['executionClientAndSshMethod'] = (
                'Measurement host local read-only collector + dedicated-identity host-verified ControlMaster channel'
            )
            for r_all in d_live['observeRows'] + d_live['emptyReadbackRows'] + d_live['nonemptyReadbackRows']:
                r_all['sshLegMetrics'] = {'proxyLegOk': True, 'measLegOk': True, 'endToEndDualSshMs': r_all['elapsedMs']}
            d_live['channelSecurityAndCleanupAudit'] = {
                'evidenceOrigin': 'live_host_openssh_control_master',
                'isLiveHostEvidence': True,
                'substitutesLiveHostAcceptance': True,
                'securityVerification': {
                    'channelMode': 'real_openssh_control_master',
                    'strictHostKeyChecking': 'yes',
                    'privateKeyCopied': False,
                    'defaultIdentityFallbackDisabled': True,
                    'tmpfsRuntimeVerification': {'mountPoint': '/dev/shm', 'fsType': 'tmpfs', 'mode': '0700', 'uid': 1000},
                    'sshCredentialAndHostKeyVerification': {
                        'knownHostsEntriesCount': 1,
                        'knownHostsMode': '0o600',
                        'knownHostsOwnerUid': 1000,
                        'dedicatedIdentityRequired': True,
                        'defaultIdentityFallbackDisabled': True,
                        'keyFileUsedInPlace': True,
                        'keyCopied': False,
                        'keyOwnerUid': 1000,
                        'keyParentMode': '0o700',
                        'keyMode': '0o400',
                        'keyInode': [9, 12345],
                        'keyMountPoint': '/',
                        'keyFsType': 'ext4',
                    },
                },
                'cleanupVerification': {
                    'ok': True,
                    'cleanupState': 'verified_complete',
                    'verifiedComplete': True,
                    'cleanupAttempts': 1,
                    'channelMode': 'real_openssh_control_master',
                    'cleanedUp': True,
                    'muxExitInvoked': True,
                    'muxExitTimedOut': False,
                    'muxExitReturnCode': 0,
                    'muxMasterPidRecorded': 42424,
                    'muxMasterIdentityVerified': True,
                    'muxMasterPidTerminated': True,
                    'controlSocketRemoved': True,
                    'runtimeTmpfsDirRemoved': True,
                    'zeroKeyFilesEverCreatedInTmpfs': True,
                    'failureReasons': [],
                    'diagnostics': [],
                },
            }
            return d_live

        live_struct_doc = _promote_to_live_openssh_shape(valid_960_doc)
        live_nonempty_struct_doc = _promote_to_live_openssh_shape(valid_nonempty_960_doc)
        live_wd_running_struct_doc = _promote_to_live_openssh_shape(valid_wd_running_960_doc)
        # Confirm multi-primary explicit null slot/endpoint and active-watchdog-tick null period are preserved in positive controls!
        assert live_struct_doc['observeRows'][0]['fiveRouteFields']['activePrimarySlot'] is None
        assert live_struct_doc['observeRows'][0]['fiveRouteFields']['activePrimaryEndpoint'] is None
        assert any(
            r['watchdogTimerStateKnown'] is False and r['watchdogPeriodSec'] is None
            for r in live_wd_running_struct_doc['observeRows']
        )

        live_mode_cases: list[tuple[str, dict[str, Any], bool]] = [
            ('live_positive_control_multi_primary_null_preserved', live_struct_doc, True),
            ('live_positive_control_with_nonempty_readback', live_nonempty_struct_doc, True),
            ('live_positive_control_confirmed_watchdog_running_busy', live_wd_running_struct_doc, True),
        ]

        def _mut_live(src_l: dict[str, Any], fn_mut: Any) -> dict[str, Any]:
            cp = copy.deepcopy(src_l)
            fn_mut(cp)
            return cp

        live_neg_specs: list[tuple[str, dict[str, Any], Any]] = [
            ('live_cleanupFalse', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['cleanupVerification'].__setitem__('ok', False)),
            ('live_hostEntriesZero', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification']['sshCredentialAndHostKeyVerification'].__setitem__('knownHostsEntriesCount', 0)),
            ('live_keyCopiedContradiction', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification']['sshCredentialAndHostKeyVerification'].__setitem__('keyCopied', True)),
            ('live_credentialBlockUnrelated', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification'].__setitem__('sshCredentialAndHostKeyVerification', {'irrelevant': True})),
            ('live_keyOwnerUidMismatchVsTmpfs', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification']['sshCredentialAndHostKeyVerification'].__setitem__('keyOwnerUid', 2000)),
            ('live_keyOnTmpfsMountRejected', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification']['sshCredentialAndHostKeyVerification'].__setitem__('keyFsType', 'tmpfs')),
            ('live_keyModeExecutable0700Rejected', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['securityVerification']['sshCredentialAndHostKeyVerification'].__setitem__('keyMode', '0o700')),
            ('live_badExitTypeBoolFalse', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit']['cleanupVerification'].__setitem__('muxExitReturnCode', False)),
            ('live_liveFlagContradiction', live_struct_doc, lambda d: d['channelSecurityAndCleanupAudit'].__setitem__('substitutesLiveHostAcceptance', False)),
            ('live_missingCurrentGeneration', live_struct_doc, lambda d: d['observeRows'][0]['fiveRouteFields'].pop('currentGeneration')),
            ('live_missingSlot', live_struct_doc, lambda d: d['observeRows'][0]['fiveRouteFields'].pop('activePrimarySlot')),
            ('live_missingEndpoint', live_struct_doc, lambda d: d['observeRows'][0]['fiveRouteFields'].pop('activePrimaryEndpoint')),
            ('live_missingBackup', live_struct_doc, lambda d: d['observeRows'][0]['fiveRouteFields'].pop('activeBackup')),
            ('live_ambiguousNullSlotForgingGate2True', live_struct_doc, lambda d: (
                d['observeRows'][0]['gateVerdicts'].__setitem__('gate2Passed', True),
                d['observeRows'][0]['gateVerdicts'].__setitem__('gate2Reasons', []),
            )),
            ('live_targetPairsRemovedFromContract', live_struct_doc, lambda d: d['pollingContract'].pop('targetPairs')),
            ('live_targetPairsRemovedFromThresholds', live_struct_doc, lambda d: d['acceptanceEvaluation']['thresholds'].pop('targetPairs')),
            ('live_jitterDisagreesContractVsThresholds', live_struct_doc, lambda d: d.__setitem__(
                'pollingContract', dict(d['pollingContract'], allowedJitterSec=1.0, maxAllowedAdjacentGapSec=5.0)
            )),
            ('live_jitterDisagreesThresholds1sVsContract2s', live_struct_doc, lambda d: (
                d['acceptanceEvaluation']['thresholds'].__setitem__('allowedJitterSec', 1.0),
                d['acceptanceEvaluation']['thresholds'].__setitem__('maxAllowedAdjacentGapSec', 5.0),
            )),
            ('live_reportedTotalWrong', live_struct_doc, lambda d: d['admissionAndFaultSeparationSummary'].__setitem__('totalObserveSamples', 1)),
            ('live_allGatesPassWrong', live_struct_doc, lambda d: d['admissionAndFaultSeparationSummary']['gatePassCounts'].__setitem__('technicalThreeGatesAllPass', 240)),
            ('live_gate1CountWrong', live_struct_doc, lambda d: d['admissionAndFaultSeparationSummary']['gatePassCounts'].__setitem__('gate1_fieldCompleteness', 0)),
            ('live_gate2CountWrong', live_struct_doc, lambda d: d['admissionAndFaultSeparationSummary']['gatePassCounts'].__setitem__('gate2_fixedEndpointAndGeneration', 240)),
            ('live_gate3CountWrong', live_struct_doc, lambda d: d['admissionAndFaultSeparationSummary']['gatePassCounts'].__setitem__('gate3_safeExecutionWindow', 0)),
            ('live_serverDurationWrong', live_struct_doc, lambda d: d['timeSpan'].__setitem__('actualServerNtpSpanSec', 5)),
            ('live_observe_watchdogPeriodRemoved', live_struct_doc, lambda d: d['observeRows'][0].pop('watchdogPeriodSec')),
            ('live_emptyReadback_watchdogPeriodRemoved', live_struct_doc, lambda d: d['emptyReadbackRows'][0].pop('watchdogPeriodSec')),
            ('live_nonemptyReadback_watchdogPeriodRemoved', live_nonempty_struct_doc, lambda d: d['nonemptyReadbackRows'][0].pop('watchdogPeriodSec')),
            ('live_emptyReadback_watchdogPeriodNullWithoutRunning', live_struct_doc, lambda d: d['emptyReadbackRows'][0].__setitem__('watchdogPeriodSec', None)),
            ('live_failedSshLeg', live_struct_doc, lambda d: d['observeRows'][0]['sshLegMetrics'].__setitem__('proxyLegOk', False)),
        ]
        for l_name, l_src, l_fn in live_neg_specs:
            live_mode_cases.append((l_name, _mut_live(l_src, l_fn), False))

        for l_name, l_doc, l_expect_pass in live_mode_cases:
            live_jf = td / f'{l_name}.json'
            live_jf.write_text(json.dumps(l_doc, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
            l_rcs: list[int] = []
            for script_name in ('verify_rehearsal_json.py', 'recalculate_rehearsal_metrics.py'):
                p_live = subprocess.run(
                    [sys.executable, '-B', str(ROOT / script_name), '--rehearsal-json', str(live_jf), '--require-live-host-evidence'],
                    cwd=str(blank_cwd),
                    env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                l_rcs.append(p_live.returncode)
                doc_lo = json.loads(p_live.stdout)
                assert p_live.returncode == doc_lo['exitCode'], (l_name, script_name, p_live.returncode, doc_lo)
                if l_expect_pass:
                    assert p_live.returncode == 0, (l_name, script_name, doc_lo)
                    assert doc_lo['strictSingleFileAcceptancePassed'] is True and doc_lo['liveStageBApprovalEligible'] is True
                    assert live.evaluate_rehearsal_acceptance(l_doc)['acceptancePassed'] is True
                else:
                    assert p_live.returncode == 1, (l_name, script_name, doc_lo)
                    assert doc_lo['strictSingleFileAcceptancePassed'] is False
                    assert doc_lo.get('independentAcceptancePassed') is False, (l_name, doc_lo)
                    assert isinstance(doc_lo.get('rejectionReasons'), list) and len(doc_lo['rejectionReasons']) >= 1, (l_name, doc_lo)
                    assert live.evaluate_rehearsal_acceptance(l_doc)['acceptancePassed'] is False, (l_name, 'evaluate_rehearsal_acceptance')
            assert l_rcs[0] == l_rcs[1], (l_name, l_rcs)
            case_verdicts[l_name] = {'exitCodes': l_rcs, 'expectedPass': l_expect_pass, 'requireLiveHostEvidence': True}

    return {
        'allPassed': True,
        'collectorHelpDocumentsAllEnvVars': True,
        'invalidPortFailsClosedRc2': True,
        'casesVerifiedCount': len(case_verdicts),
        'allThreeRowClassesAndWrongTypesCovered': True,
        'confirmedWatchdogRunningPreemptionPreserved': True,
        'twelveSec80PairsRejectedBothUnforgedAndForged': True,
        'channelCleanupAuditAndSyntheticVsLiveSeparationVerified': True,
        'liveModeAdapterCredentialFiveRouteAndGateSummaryVerified': True,
        'valid960sExitCodes': case_verdicts['valid_960s_240pairs_both_true']['exitCodes'],
        'bothFalseShortSelfTestExitCodes': case_verdicts['short_20s_both_false_must_reject']['exitCodes'],
    }


def check_dedicated_account_permission_matrix_and_trusted_emitter() -> dict[str, Any]:
    """Commit 4 verification:
      1. Completeness of `PROXY_AND_MEAS_FIELD_PERMISSION_MATRIX` and `PERMISSION_MATRIX_AND_STAGE_A_PLAN.md`.
      2. `audit_dedicated_readonly_permission_invariants` accepts the Stage A least-privilege layout and
         explicitly rejects: (a) dedicated account in `haproxy`/`root`/`sudo`/`adm` group, (b) `admin.sock`
         world/dedicated-group exposure, (c) relaxed `0600` on `status.json`/`watchdog.json`/`refresh-status.json`,
         and (d) relaxed `0640` on `haproxy.cfg`.
      3. Real OS kernel `PermissionError` (`Errno 13 EACCES`) simulation (when unprivileged `uid != 0`) +
         inaccessible-path simulation: direct responder fails closed (`ok=False, collectionFault=True`), while
         the constrained responder reading ONLY `/run/cf-haproxy-readonly/route-snapshot.sock` + `0644` files
         returns complete, sandwich-verified, OPSEC-clean state with zero `admin.sock` or `0600` access.
      4. Missing-field, stale-timestamp, pre/post generation-drift, and raw-IP-leak fail-closed rejections on
         the trusted sanitized route snapshot consumer.
    """
    assert (ROOT / 'PERMISSION_MATRIX_AND_STAGE_A_PLAN.md').is_file()
    matrix = rev5.PROXY_AND_MEAS_FIELD_PERMISSION_MATRIX
    assert len(matrix) >= 13
    hosts_covered = {row['host'] for row in matrix}
    assert hosts_covered == {'proxy', 'measurement'}
    restricted_rows = [row for row in matrix if row['directUnprivilegedReadable'] is False]
    direct_rows = [row for row in matrix if row['directUnprivilegedReadable'] is True]
    assert len(restricted_rows) == 7 and len(direct_rows) >= 6

    # 1) Permission invariant auditor positive & 4 forbidden-shortcut negative checks
    # GIDs: root=0, adm=4, sudo=27, haproxy=115, cf-v4-ro=994
    valid_modes = {
        'admin.sock': (0, 115, 0o660),
        'status.json': (0, 0, 0o600),
        'watchdog.json': (0, 0, 0o600),
        'refresh-status.json': (0, 0, 0o600),
        'haproxy.cfg': (0, 0, 0o640),
        'route-snapshot.sock': (0, 994, 0o660),
        'download-ledger.jsonl': (0, 0, 0o644),
        'download-ledger-meta.json': (0, 0, 0o644),
        'watchdog-active.json': (0, 0, 0o644),
    }
    ok_inv = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=994,
        dedicated_gids=[994],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=valid_modes,
    )
    assert ok_inv['ok'] is True, ok_inv

    # Shortcut 1 (FORBIDDEN): adding dedicated account to `haproxy` group (115)
    bad_grp = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=994,
        dedicated_gids=[994, 115],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=valid_modes,
    )
    assert bad_grp['ok'] is False and any('forbidden_management_group' in v for v in bad_grp['violations']), bad_grp

    # Shortcut 2 (FORBIDDEN): opening `admin.sock` to `0666` or `cf-v4-ro` group (`994`)
    bad_asock = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=994,
        dedicated_gids=[994],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=dict(valid_modes, **{'admin.sock': (0, 994, 0o660)}),
    )
    assert bad_asock['ok'] is False and any('admin_sock_accessible' in v for v in bad_asock['violations']), bad_asock

    # Shortcut 3 (FORBIDDEN): relaxing `status.json` from `0600` to `0640` or `0644`
    bad_st644 = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=994,
        dedicated_gids=[994],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=dict(valid_modes, **{'status.json': (0, 0, 0o644)}),
    )
    assert bad_st644['ok'] is False and any('protected_file_permissions_relaxed:status.json' in v for v in bad_st644['violations'])

    # Shortcut 4 (FORBIDDEN): relaxing `haproxy.cfg` to `0644` or running as `uid=0` (`root`)
    bad_cfg = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=994,
        dedicated_gids=[994],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=dict(valid_modes, **{'haproxy.cfg': (0, 0, 0o644)}),
    )
    assert bad_cfg['ok'] is False and any('haproxy_cfg_permissions_relaxed' in v for v in bad_cfg['violations'])

    bad_root_uid = rev5.audit_dedicated_readonly_permission_invariants(
        dedicated_uid=0,
        dedicated_gids=[0],
        dedicated_ro_gid=994,
        forbidden_management_gids=[0, 4, 27, 115],
        file_owner_group_modes=valid_modes,
    )
    assert bad_root_uid['ok'] is False and 'dedicated_account_must_not_be_root_uid_0' in bad_root_uid['violations']

    # 2) End-to-end simulation with trusted root view vs unprivileged responder view (real EACCES when uid != 0!)
    with tempfile.TemporaryDirectory(prefix='.rev-perm-sim-') as td_s:
        td = Path(td_s)
        ssh_h = harness.LoopbackDualSshHarness(td, '203.0.113.11:443', '203.0.113.22:443')
        ssh_h.start()
        try:
            unpriv_state = td / 'unpriv_proxy_state'
            unpriv_state.mkdir(mode=0o755)
            for fn644 in ('download-ledger.jsonl', 'download-ledger-meta.json', 'watchdog-active.json', 'proc_net_dev'):
                src_f = ssh_h.proxy_state / fn644
                if src_f.is_file():
                    shutil.copy2(src_f, unpriv_state / fn644)
                    os.chmod(str(unpriv_state / fn644), 0o644)

            # Place `0000` unreadable files in `unpriv_state` so non-root processes hit genuine kernel `PermissionError` (`Errno 13`)!
            unpriv_cfg = td / 'unpriv_haproxy.cfg'
            unpriv_asock_dir = td / 'unpriv_haproxy_run'
            unpriv_asock_dir.mkdir(mode=0o700)
            unpriv_asock = unpriv_asock_dir / 'admin.sock'
            unpriv_asock.write_text('', encoding='utf-8')
            for fn600 in ('status.json', 'watchdog.json', 'refresh-status.json'):
                p600 = unpriv_state / fn600
                p600.write_text('{"secret":true}', encoding='utf-8')
                os.chmod(str(p600), 0o000)
            unpriv_cfg.write_text('secret cfg', encoding='utf-8')
            os.chmod(str(unpriv_cfg), 0o000)
            os.chmod(str(unpriv_asock), 0o000)
            os.chmod(str(unpriv_asock_dir), 0o000)

            try:
                # 2a. Legacy direct responder MUST fail closed (`ok=False, collectionFault=True`)!
                direct_resp = td / 'direct_responder.py'
                direct_code = rev5.build_constrained_proxy_forced_command_script(
                    state_dir=str(unpriv_state),
                    cfg_path=str(unpriv_cfg),
                    admin_sock=str(unpriv_asock),
                    probe_script=str(ssh_h.mock_bin / 'cf_controlled_probe.py'),
                    trusted_route_sock=None,
                ).replace(
                    "def _forced_proxy_entry() -> int:\n",
                    f"def _forced_proxy_entry() -> int:\n    os.environ['PATH'] = {str(ssh_h.mock_bin)!r} + ':' + os.environ.get('PATH', '')\n",
                    1,
                )
                direct_resp.write_text(direct_code, encoding='utf-8')
                direct_resp.chmod(0o500)
                p_dir_fail = subprocess.run(
                    [sys.executable, '-B', str(direct_resp)],
                    env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'SSH_ORIGINAL_COMMAND': 'observe', 'PYTHONDONTWRITEBYTECODE': '1'},
                    capture_output=True, text=True, check=False,
                )
                assert p_dir_fail.returncode == 0
                dir_fail_doc = json.loads(p_dir_fail.stdout)
                assert dir_fail_doc['ok'] is False and dir_fail_doc['collectionFault'] is True, dir_fail_doc
                if os.geteuid() != 0:
                    assert 'PermissionError' in str(dir_fail_doc.get('error')), dir_fail_doc

                # 2b. Trusted emitter reading `ssh_h.proxy_state` (with `203.0.113.*` raw endpoints!) emits ZERO raw IPs
                # and allows the unprivileged responder (`unpriv_state` with `0000` files!) to succeed 100%!
                route_sock = td / 'route-snapshot.sock'
                mutator_mode = ['clean']
                call_counter = [0]

                def _mutator(snap_d: dict[str, Any]) -> dict[str, Any]:
                    call_counter[0] += 1
                    m = mutator_mode[0]
                    if m == 'clean':
                        return snap_d
                    if m.startswith('del:'):
                        fk = m.split(':', 1)[1]
                        snap_d.pop(fk, None)
                        return snap_d
                    if m == 'stale':
                        snap_d['emittedAtWallTs'] = float(snap_d['emittedAtWallTs']) - 15.0
                        return snap_d
                    if m == 'drift_post' and (call_counter[0] % 2 == 0):
                        snap_d['currentGeneration'] = 'G-deadbeef'
                        return snap_d
                    if m == 'raw_ip_leak':
                        snap_d['sanitizedSlotTable'][0]['anonEndpoint'] = '203.0.113.11:443'
                        return snap_d
                    return snap_d

                emitter = rev5.TrustedSanitizedRouteSocketServer(
                    listen_sock=route_sock,
                    state_dir=ssh_h.proxy_state,
                    cfg_path=ssh_h.haproxy_cfg_path,
                    admin_sock=ssh_h.admin_sock_path,
                    sock_mode=0o660,
                    snapshot_mutator_fn=_mutator,
                )
                emitter.start()
                try:
                    ro_resp = td / 'ro_trusted_responder.py'
                    ro_code = rev5.build_constrained_proxy_forced_command_script(
                        state_dir=str(unpriv_state),
                        cfg_path=str(unpriv_cfg),
                        admin_sock=str(unpriv_asock),
                        probe_script=str(ssh_h.mock_bin / 'cf_controlled_probe.py'),
                        trusted_route_sock=str(route_sock),
                    ).replace(
                        "def _forced_proxy_entry() -> int:\n",
                        f"def _forced_proxy_entry() -> int:\n    os.environ['PATH'] = {str(ssh_h.mock_bin)!r} + ':' + os.environ.get('PATH', '')\n",
                        1,
                    )
                    ro_resp.write_text(ro_code, encoding='utf-8')
                    ro_resp.chmod(0o500)

                    anc = {'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()}
                    merged_ok = rev5.execute_hybrid_local_meas_constrained_proxy_sample(
                        proxy_channel_argv=[sys.executable, '-B', str(ro_resp)],
                        proxy_env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'},
                        meas_local_kwargs=ssh_h.meas_kwargs(),
                        meas_env=ssh_h.ssh_env(),
                        session_clock_anchor=anc,
                    )
                    assert merged_ok['ok'] is True and merged_ok['collectionFault'] is False, merged_ok
                    assert merged_ok['proxyLedgerSnapshotConsistent'] is True and merged_ok['measLedgerSnapshotConsistent'] is True
                    assert merged_ok['currentGeneration'] == rev5.anon_generation(harness.SYNTH_GEN_INT)
                    assert merged_ok['upPrimaries'] == ['cf01', 'cf02']
                    assert merged_ok['activeBackup'] is None and merged_ok['activeBackupKnown'] is True
                    assert isinstance((merged_ok.get('dynamicScheduleEvidence') or {}).get('proxyRefreshStatus'), dict)
                    assert '203.0.113.' not in json.dumps(merged_ok), 'Trusted emitter must never leak raw endpoint IPs!'
                    gates_ok = rev5.evaluate_three_gate_admission(
                        merged_ok,
                        arrival_wall_ts=time.time(),
                        v3_coordinator_mod=live.v3_rec,
                        cf_controlled_probe_mod=live.cf_controlled_probe,
                    )
                    assert gates_ok['gate1_fieldCompleteness']['passed'] is True and gates_ok['isCollectionFault'] is False

                    # 2c. Every missing field, stale snapshot, mid-read drift, and raw-IP leak MUST fail closed!
                    for bad_m in (
                        'del:currentGeneration',
                        'del:upPrimaries',
                        'del:activeBackup',
                        'del:activeBackupKnown',
                        'del:sanitizedSlotTable',
                        'del:refreshStatus',
                        'stale',
                        'drift_post',
                        'raw_ip_leak',
                    ):
                        mutator_mode[0] = bad_m
                        call_counter[0] = 0
                        m_bad = rev5.execute_hybrid_local_meas_constrained_proxy_sample(
                            proxy_channel_argv=[sys.executable, '-B', str(ro_resp)],
                            proxy_env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'},
                            meas_local_kwargs=ssh_h.meas_kwargs(),
                            meas_env=ssh_h.ssh_env(),
                            session_clock_anchor={'anchorWallTs': time.time(), 'anchorMonoTs': time.monotonic()},
                        )
                        g_bad = rev5.evaluate_three_gate_admission(
                            m_bad,
                            arrival_wall_ts=time.time(),
                            v3_coordinator_mod=live.v3_rec,
                            cf_controlled_probe_mod=live.cf_controlled_probe,
                        )
                        assert m_bad['collectionFault'] is True and g_bad['isCollectionFault'] is True, (bad_m, m_bad, g_bad)
                        assert g_bad['gate1_fieldCompleteness']['passed'] is False, (bad_m, g_bad)
                finally:
                    emitter.stop()
            finally:
                os.chmod(str(unpriv_asock_dir), 0o700)
                os.chmod(str(unpriv_asock), 0o600)
                os.chmod(str(unpriv_cfg), 0o600)
                for fn600 in ('status.json', 'watchdog.json', 'refresh-status.json'):
                    os.chmod(str(unpriv_state / fn600), 0o600)
        finally:
            ssh_h.stop()

    return {
        'allPassed': True,
        'fieldPermissionMatrixEntries': len(matrix),
        'forbiddenShortcutsAllRejected': True,
        'directUnprivilegedReadFailsClosedOnKernelEacces': (os.geteuid() != 0),
        'trustedSanitizedEmitterZeroAdminSockZero0600RelaxVerified': True,
        'missingFieldStaleDriftAndRawIpAllRejected': True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description='Unified clean-checkout offline verification runner')
    ap.add_argument('--suite', choices=('all', 'regular', 'netns-loopback'), default='all')
    ap.add_argument('--internal-netns-worker', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--require-all-external-binaries', action='store_true',
                    help='Fail if optional external binaries (sshd, xray, go) were not provided')
    ap.add_argument('--private-manifest-json', type=Path, default=None,
                    help='Opt-in private historical manifest JSON (never auto-discovered)')
    ap.add_argument('--history-dir', type=Path, action='append', default=[],
                    help='Opt-in historical directory for --private-manifest-json')
    ns = ap.parse_args()

    if ns.internal_netns_worker:
        res_n = run_netns_loopback_tier()
        print(json.dumps(res_n, ensure_ascii=False))
        return 0

    t0 = time.monotonic()
    env_info = _detect_environment_and_dependencies()
    unexecuted_all: list[dict[str, str]] = []
    retries_all: list[dict[str, Any]] = []

    regular_res = None
    if ns.suite in ('all', 'regular'):
        strict_bool = check_strict_boolean_snapshot_consistency_four_checkpoints()
        sim_matrix = check_simulated_collector_matrix()
        blank_bundle = check_minimal_bundle_blank_dir_rehearsal()
        mux_cleanup = check_mux_timeout_retryable_cleanup_and_pid_identity()
        single_cli = check_single_file_rehearsal_cli_and_env_contract()
        perm_matrix = check_dedicated_account_permission_matrix_and_trusted_emitter()
        opsec_bundle = recalc.verify_directory_opsec_and_bundle(ROOT)
        assert opsec_bundle['ok'] is True, opsec_bundle
        regular_res = {
            'passed': True,
            'cursorExhaustiveCases': strict_bool['cursorExhaustiveCases'],
            'nonBooleanMarkerValuesAllRejectedAt4Checkpoints': strict_bool['nonBooleanMarkerValuesAllRejectedAt4Checkpoints'],
            'baseline240PairsServerSpanSec': sim_matrix['baseline']['serverSpan'],
            'baselineMissingMarkerInReport': sim_matrix['baseline']['missingMarkerInReport'],
            'minimalBundleBlankDirPassed': blank_bundle['allPassed'],
            'zeroBytecodeFilesWritten': blank_bundle['zeroBytecodeFilesWritten'],
            'muxTimeoutRetryableCleanupAndPidIdentity': mux_cleanup,
            'singleFileRehearsalCliAndEnvContract': single_cli,
            'dedicatedAccountPermissionMatrixAndTrustedEmitter': perm_matrix,
            'opsecAndPinnedCoordinatorAudit': opsec_bundle,
        }

    netns_res = None
    if ns.suite in ('all', 'netns-loopback'):
        if _is_lo_only_netns():
            netns_res = run_netns_loopback_tier()
        elif shutil.which('unshare') is not None:
            p_ns = subprocess.run(
                [
                    'unshare', '-Urn', 'sh', '-c',
                    'ip link set lo up && exec "$@"',
                    'netns-runner',
                    sys.executable, '-B', str(Path(__file__).resolve()), '--internal-netns-worker',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if p_ns.returncode != 0:
                sys.stderr.write(f'netns-loopback tier failed (rc={p_ns.returncode}):\n{p_ns.stdout}\n{p_ns.stderr}\n')
                return 1
            netns_res = json.loads(p_ns.stdout)
        else:
            unexecuted_all.append({
                'item': 'netns_loopback_integration_tier',
                'reason': 'util-linux unshare not available on this OS',
                'howToEnable': 'Run on Linux with unshare -Urn available',
            })

        if isinstance(netns_res, dict):
            unexecuted_all.extend(netns_res.get('unexecutedItems') or [])
            retries_all.extend(netns_res.get('firstFailureAndRetryRecords') or [])

    priv_res: Any = 'not_requested_in_clean_checkout'
    if ns.private_manifest_json is not None:
        priv_res = recalc.verify_optional_private_manifest(
            ns.private_manifest_json.resolve(),
            pkg_dir=ROOT,
            history_dirs=[Path(d).resolve() for d in (ns.history_dir or [])],
        )
        if not priv_res.get('ok'):
            print(json.dumps({'allPassed': False, 'privateHistoricalManifestAudit': priv_res}, indent=2, ensure_ascii=False))
            return 2
    else:
        unexecuted_all.append({
            'item': 'private_historical_originals_manifest_audit',
            'reason': 'Private local historical directories are excluded from Git by OPSEC policy (opt-in via --private-manifest-json)',
            'howToEnable': 'Pass --private-manifest-json <manifest.json> --history-dir <dir>',
        })

    if ns.require_all_external_binaries:
        ext_skips = [u for u in unexecuted_all if u['item'] != 'private_historical_originals_manifest_audit']
        if ext_skips:
            sys.stderr.write(f'Required external binaries were skipped: {ext_skips}\n')
            return 3

    summary = {
        'allPassed': True,
        'elapsedMonoSec': round(time.monotonic() - t0, 3),
        'onlineExperimentAuthorized': False,
        'environmentAndDependencies': env_info,
        'tier1_regularUnitAndContractTests': regular_res,
        'tier2_netnsLoopbackIntegrationTests': netns_res,
        'tier3_privateHistoricalOriginalsAudit': priv_res,
        'firstFailureAndRetryDisclosures': retries_all,
        'unexecutedItems': unexecuted_all,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
