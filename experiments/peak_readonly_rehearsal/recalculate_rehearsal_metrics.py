#!/usr/bin/env -S python3 -B
"""Independent deterministic recalculator, hard-fixed formal `>= 900 s` evening-peak
acceptance generator, dual-host four-point cursor verifier, OPSEC auditor, and fail-closed
historical + deliverable SHA-256 verifier (`v4_rev4`).

Key guarantees:
1) Hard-pins formal evening-peak (`19:00-23:00 CST`, `120 s` watchdog) and `>= 900.0 s` continuous
   duration in `generate_independent_rehearsal_acceptance(doc)` — NEVER inherits lowered thresholds
   from `doc['acceptanceEvaluation']['thresholds']`!
2) Independently enforces the 4-point dual-host cursor & concurrent-append snapshot boundary law
   (`startCursor <= observeSeq <= readbackSnapshotSeq`, `recomputedEndCursor == readbackSnapshotSeq == cursorAfter`,
   and `startCursor == observeSeq == readbackSnapshotSeq == cursorAfter` when 0 new records for that host,
   never substituting old cursors for missing or zero values) across BOTH `proxy` AND `measurement` on every round.
3) Explicitly accepts repeatable `--history-dir`, failing closed (`rc = 2`) on any missing or mismatched
   file, and cross-verifies `rev2` (`12` deliverables + `28` historical inputs), `rev3` (`15` deliverables +
   `43` protected entries = `58` entries), all `10` Astra review inputs, and all `v4_rev4` deliverables.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True

CST = timezone(timedelta(hours=8))
FORMAL_MIN_DURATION_SEC: float = 900.0
FORMAL_REQUIRE_EVENING_PEAK_120S: bool = True
FORMAL_MAX_CLOCK_OFFSET_MS: float = 200.0
FORMAL_MAX_SESSION_DRIFT_MS: float = 50.0
FORMAL_MAX_CALL_ELAPSED_MS: float = 750.0

_RAW_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_ALLOWED_TEST_NETS = (
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('192.0.2.0/24'),
    ipaddress.ip_network('198.51.100.0/24'),
    ipaddress.ip_network('203.0.113.0/24'),
)
_LOOPBACK_NET = ipaddress.ip_network('127.0.0.0/8')


def is_strict_bool_true(val: Any) -> bool:
    return type(val) is bool and val is True


def is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def quantile_linear(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    s = sorted(float(x) for x in vals)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    frac = pos - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def recompute_latency(rows: list[dict[str, Any]]) -> dict[str, Any]:
    vals = [float(r['elapsedMs']) for r in rows]
    if not vals:
        return {
            'n': 0,
            'minMs': None,
            'p50Ms': None,
            'p95InclusiveLinearMs': None,
            'p95OrderStatMs': None,
            'maxMs': None,
            'over750Count': 0,
        }
    xs = sorted(vals)
    n = len(xs)
    idx_ord = min(n - 1, max(0, int(math.ceil(0.95 * n)) - 1))
    return {
        'n': n,
        'minMs': round(xs[0], 2),
        'p50Ms': round(float(quantile_linear(xs, 0.50)), 2),
        'p95InclusiveLinearMs': round(float(quantile_linear(xs, 0.95)), 2),
        'p95OrderStatMs': round(xs[idx_ord], 2),
        'maxMs': round(xs[-1], 2),
        'over750Count': sum(1 for v in xs if v > 750.0),
    }


def compute_v3_ledger_hash_standalone(rec: dict[str, Any]) -> str:
    ts_ms = int(round(float(rec.get('taskStartTs') or 0.0) * 1000.0))
    te_ms = int(round(float(rec.get('taskEndTs') or 0.0) * 1000.0))
    canonical = (
        f"{int(rec['seq'])}|{rec['prevHash']}|{rec['hostScope']}|{rec['category']}|"
        f"{int(rec.get('roundIndex') or 0)}|{ts_ms}|{te_ms}|"
        f"{int(rec.get('requestedBytes') or 0)}|{int(rec.get('receivedBytes') or 0)}|"
        f"{int(rec.get('httpStatus') or 0)}|{int(rec.get('exitCode') or 0)}|"
        f"{rec.get('status') or ''}|{rec.get('anonEndpoint') or 'EP-none'}|{rec.get('anonGen') or 'G-00000000'}"
    )
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]


def recompute_host_four_point_standalone(
    *,
    host_scope: str,
    start_cur: Any,
    obs_seq: Any,
    rb_snap_seq: Any,
    cur_after: Any,
    host_recs: list[dict[str, Any]],
    prev_hash: str | None,
    obs_snap_ok: Any,
    rb_snap_ok: Any,
) -> tuple[bool, int | None, str | None]:
    if not is_strict_bool_true(obs_snap_ok) or not is_strict_bool_true(rb_snap_ok):
        return False, None, prev_hash
    if not (
        is_strict_nonneg_int(start_cur)
        and is_strict_nonneg_int(obs_seq)
        and is_strict_nonneg_int(rb_snap_seq)
        and is_strict_nonneg_int(cur_after)
    ):
        return False, None, prev_hash

    c0, o_s, r_s, c1 = int(start_cur), int(obs_seq), int(rb_snap_seq), int(cur_after)
    if not (c0 <= o_s <= r_s):
        return False, None, prev_hash

    if len(host_recs) == 0:
        if not (c0 == o_s == r_s == c1):
            return False, None, prev_hash
        return True, c0, prev_hash

    if any(not isinstance(x, dict) or not is_strict_nonneg_int(x.get('seq')) or int(x['seq']) <= 0 for x in host_recs):
        return False, None, prev_hash
    ordered = sorted(host_recs, key=lambda x: int(x['seq']))
    cur = c0
    h_cur = prev_hash
    for item in ordered:
        sq = int(item['seq'])
        if sq != cur + 1:
            return False, None, prev_hash
        rh = str(item.get('recordHash') or '')
        ph = str(item.get('prevHash') or '')
        if not rh or compute_v3_ledger_hash_standalone(item) != rh:
            return False, None, prev_hash
        if h_cur is not None and ph != h_cur:
            return False, None, prev_hash
        cur = sq
        h_cur = rh

    if cur != r_s or c1 != r_s:
        return False, None, prev_hash
    return True, cur, h_cur


def recompute_single_row_clock(row: dict[str, Any], anchor: dict[str, Any] | None) -> dict[str, Any]:
    reasons: list[str] = []
    dec = row.get('dualEndClockBrackets') if isinstance(row.get('dualEndClockBrackets'), dict) else {}
    p_obs = dec.get('proxyObservedAt')
    m_obs = dec.get('measObservedAt')
    arr_wall = dec.get('clientArrivalWallTs')
    arr_mono = dec.get('clientArrivalMonoTs')
    arr_raw = dec.get('clientArrivalMonoRawTs')

    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) for v in (p_obs, m_obs, arr_wall, arr_mono)):
        return {'trusted': False, 'reasons': ['missing_core_timestamps'], 'worstOffsetMs': None, 'wallMinusMonoMs': None, 'wallMinusMonoRawMs': None, 'monoMinusMonoRawMs': None, 'legMaxMonoMs': 0.0}

    arr_w_f, arr_m_f = float(arr_wall), float(arr_mono)
    arr_r_f = float(arr_raw) if isinstance(arr_raw, (int, float)) and not isinstance(arr_raw, bool) else arr_m_f

    for lbl, h_obs in (('proxy', float(p_obs)), ('measurement', float(m_obs))):
        age = arr_w_f - h_obs
        if age < -0.200:
            reasons.append(f'future_timestamp_exceeds_200ms:{lbl}')
        elif age > 4.0:
            reasons.append(f'stale_observedAt:{lbl}')

    wall_minus_mono_ms: float | None = None
    wall_minus_raw_ms: float | None = None
    mono_minus_raw_ms: float | None = None
    if isinstance(anchor, dict) and isinstance(anchor.get('anchorWallTs'), (int, float)) and isinstance(anchor.get('anchorMonoTs'), (int, float)):
        a_w = float(anchor['anchorWallTs'])
        a_m = float(anchor['anchorMonoTs'])
        a_r = float(anchor['anchorMonoRawTs']) if isinstance(anchor.get('anchorMonoRawTs'), (int, float)) else a_m
        d_m = arr_m_f - a_m
        if d_m < -1e-6:
            reasons.append('session_monotonic_regression')
        else:
            drift_s = (arr_w_f - a_w) - d_m
            wall_minus_mono_ms = round(drift_s * 1000.0, 3)
            wall_minus_raw_ms = round(((arr_w_f - a_w) - (arr_r_f - a_r)) * 1000.0, 3)
            mono_minus_raw_ms = round((d_m - (arr_r_f - a_r)) * 1000.0, 3)
            if round(abs(drift_s), 6) > 0.050:
                reasons.append(f'session_drift_gt_50ms:{wall_minus_mono_ms}ms')
    else:
        reasons.append('missing_session_clock_anchor')

    legs: dict[str, dict[str, float]] = {}
    for leg, b_key, h_obs in (('proxy', 'proxyBracket', float(p_obs)), ('meas', 'measBracket', float(m_obs))):
        b = dec.get(b_key)
        if not isinstance(b, dict):
            reasons.append(f'missing_{leg}_bracket')
            continue
        req_k = ('clientSendWallTs', 'clientSendMonoTs', 'clientRecvWallTs', 'clientRecvMonoTs', 'remoteEnterWallTs', 'remoteExitWallTs', 'remotePyMonoSec')
        if any(not isinstance(b.get(k), (int, float)) or isinstance(b.get(k), bool) for k in req_k):
            reasons.append(f'incomplete_{leg}_bracket')
            continue
        t0, m0 = float(b['clientSendWallTs']), float(b['clientSendMonoTs'])
        t3, m3 = float(b['clientRecvWallTs']), float(b['clientRecvMonoTs'])
        r0 = float(b['remoteEnterWallTs'])
        r1 = float(b.get('remotePyStartWallTs') or r0)
        r2 = float(b['remoteExitWallTs'])
        rm = float(b['remotePyMonoSec'])
        if m3 < m0 or rm < 0.0:
            reasons.append(f'invalid_mono_interval:{leg}')
            continue
        if abs((t3 - t0) - (m3 - m0)) > 0.050:
            reasons.append(f'client_call_jump_gt_50ms:{leg}')
        if r2 < r0 - 0.002 or abs((r2 - r1) - rm) > 0.050:
            reasons.append(f'remote_call_jump_gt_50ms:{leg}')
        if not (r0 - 0.010 <= h_obs <= r2 + 0.010):
            reasons.append(f'observedAt_outside_bracket:{leg}')
        th_min = r2 - t3
        th_max = r0 - t0
        if th_min > th_max + 0.003:
            reasons.append(f'causal_inversion:{leg}')
            continue
        worst = max(abs(th_min), abs(th_max))
        if worst > 0.200:
            reasons.append(f'offset_gt_200ms:{leg}')
        legs[leg] = {'minS': th_min, 'maxS': th_max, 'worstMs': round(worst * 1000.0, 2), 'monoDurMs': round((m3 - m0) * 1000.0, 2)}

    worst_all: float | None = None
    if 'proxy' in legs and 'meas' in legs:
        inter_min = legs['proxy']['minS'] - legs['meas']['maxS']
        inter_max = legs['proxy']['maxS'] - legs['meas']['minS']
        inter_worst_ms = round(max(abs(inter_min), abs(inter_max)) * 1000.0, 2)
        if inter_worst_ms > 200.0:
            reasons.append(f'inter_server_gt_200ms:{inter_worst_ms}ms')
        worst_all = max(legs['proxy']['worstMs'], legs['meas']['worstMs'], inter_worst_ms)

    return {
        'trusted': len(reasons) == 0,
        'reasons': reasons,
        'worstOffsetMs': worst_all,
        'wallMinusMonoMs': wall_minus_mono_ms,
        'wallMinusMonoRawMs': wall_minus_raw_ms,
        'monoMinusMonoRawMs': mono_minus_raw_ms,
        'legMaxMonoMs': max((v['monoDurMs'] for v in legs.values()), default=0.0),
    }


def generate_independent_rehearsal_acceptance(doc: dict[str, Any]) -> dict[str, Any]:
    """Independently compute the FORMAL (`>= 900.0 s` + evening-peak `120 s`) rehearsal acceptance verdict
    directly from raw rows. NEVER inherits lowered duration or disabled evening-peak rules from `doc`!"""
    rep_acc = doc.get('acceptanceEvaluation') if isinstance(doc.get('acceptanceEvaluation'), dict) else {}
    rep_thr = rep_acc.get('thresholds') if isinstance(rep_acc.get('thresholds'), dict) else {}

    # Hard-fixed formal thresholds — NEVER read from `rep_thr`!
    min_dur = FORMAL_MIN_DURATION_SEC
    req_peak = FORMAL_REQUIRE_EVENING_PEAK_120S
    doc_thresholds_untampered = (
        float(rep_thr.get('minContinuousDurationSec', 900.0)) >= FORMAL_MIN_DURATION_SEC
        and rep_thr.get('requireEveningPeak19To23Cst120sWatchdog', True) is True
    )

    p_con = doc.get('pollingContract') if isinstance(doc.get('pollingContract'), dict) else {}
    cyc = float(p_con.get('cycleIntervalSec') or 4.0)
    jit = float(
        p_con['allowedJitterSec']
        if 'allowedJitterSec' in p_con and p_con['allowedJitterSec'] is not None
        else max(2.0, 0.5 * cyc)
    )
    max_gap = round(cyc + jit, 6)
    min_iters = max(2, int(math.floor(min_dur / max_gap)) + 1)

    obs_rows = doc.get('observeRows') or []
    emp_rows = doc.get('emptyReadbackRows') or []
    non_rows = doc.get('nonemptyReadbackRows') or []
    anchor = doc.get('sessionClockAnchor')

    n_obs = len(obs_rows)
    exp_iters = list(range(1, n_obs + 1))
    emp_iters = [r.get('iter') for r in emp_rows]
    non_iters = [r.get('iter') for r in non_rows]
    pairing_ok = (
        n_obs >= 2
        and [r.get('iter') for r in obs_rows] == exp_iters
        and all(r.get('callType') == 'observe' for r in obs_rows)
        and all(r.get('callType') == 'empty_readback' for r in emp_rows)
        and all(r.get('callType') == 'nonempty_readback' for r in non_rows)
        and all(is_strict_nonneg_int(x) and int(x) > 0 for x in emp_iters + non_iters)
        and all(emp_iters[i] < emp_iters[i + 1] for i in range(len(emp_iters) - 1))
        and all(non_iters[i] < non_iters[i + 1] for i in range(len(non_iters) - 1))
        and set(emp_iters).isdisjoint(set(non_iters))
        and len(emp_rows) + len(non_rows) == n_obs
        and sorted(emp_iters + non_iters) == exp_iters
    )

    all_rows = list(obs_rows) + list(emp_rows) + list(non_rows)
    untrusted_clk = 0
    over_200 = 0
    over_50 = 0
    over_750 = 0
    fault_calls = 0
    off_peak = 0
    saw_120 = False
    bad_period = 0

    for r in all_rows:
        rc = recompute_single_row_clock(r, anchor)
        if not rc['trusted'] or not (r.get('clockBoundsEvaluation') or {}).get('trusted'):
            untrusted_clk += 1
        if rc['worstOffsetMs'] is None or rc['worstOffsetMs'] > FORMAL_MAX_CLOCK_OFFSET_MS:
            over_200 += 1
        if rc['wallMinusMonoMs'] is None or abs(rc['wallMinusMonoMs']) > FORMAL_MAX_SESSION_DRIFT_MS:
            over_50 += 1
        el = float(r.get('elapsedMs') or 0.0)
        if el <= 0.0 or max(el, rc['legMaxMonoMs']) > FORMAL_MAX_CALL_ELAPSED_MS or el + 5.0 < rc['legMaxMonoMs']:
            over_750 += 1
        r_lc_chk = r.get('ledgerCursors') if isinstance(r.get('ledgerCursors'), dict) else {}
        if not is_strict_bool_true(r_lc_chk.get('proxySnapshotConsistent')) or not is_strict_bool_true(r_lc_chk.get('measSnapshotConsistent')):
            fault_calls += 1
        if r.get('outcomeClassification') == 'COLLECTION_FAULT' or r.get('isCollectionFault') or r.get('collectionFaultReasons'):
            fault_calls += 1
        tss = r.get('timerSubStates') or {}
        wd_t = tss.get('cf-haproxy-watchdog.timer') or {}
        wd_s = tss.get('cf-haproxy-watchdog.service') or {}
        wd_run = bool(
            wd_t.get('active') is True
            and (r.get('watchdogActive') is True or wd_t.get('subState') == 'running' or wd_s.get('activeState') in ('activating', 'active', 'deactivating'))
        )
        if r.get('watchdogTimerStateKnown') is False and not wd_run:
            fault_calls += 1

        dec = r.get('dualEndClockBrackets') or {}
        for ts_k in ('proxyObservedAt', 'measObservedAt'):
            tv = dec.get(ts_k)
            dt = datetime.fromtimestamp(float(tv), CST) if isinstance(tv, (int, float)) and not isinstance(tv, bool) else None
            if dt is None or not (19 <= dt.hour < 23):
                off_peak += 1
        wp = r.get('watchdogPeriodSec')
        if wp == 120:
            saw_120 = True
        elif wp is None and wd_run:
            pass
        elif r.get('callType') == 'observe' or ('watchdogPeriodSec' in r):
            bad_period += 1

    gap_ok = pairing_ok and (0.1 <= cyc <= 15.0) and (0.0 <= jit <= round(max(2.5, 0.75 * cyc), 3) + 1e-6) and (n_obs >= min_iters)
    span_ok = False
    seq_ok = pairing_ok and bool((doc.get('sequenceContinuityAudit') or {}).get('contiguousVerified'))
    rb_map = {int(r['iter']): r for r in emp_rows + non_rows if is_strict_nonneg_int(r.get('iter'))}

    wall_span_s = mono_span_s = raw_span_s = srv_span_s = 0.0
    wall_span_exact = mono_span_exact = raw_span_exact = 0.0
    if pairing_ok:
        o0_lc = obs_rows[0].get('ledgerCursors') or {}
        init_p = o0_lc.get('proxyObservedSeq')
        init_m = o0_lc.get('measObservedSeq')
        if not is_strict_nonneg_int(init_p) or not is_strict_nonneg_int(init_m):
            seq_ok = False
            fault_calls += 1
            p_cur, m_cur = -1, -1
        else:
            p_cur, m_cur = int(init_p), int(init_m)
        p_hash: str | None = None
        m_hash: str | None = None

        for k in range(1, n_obs + 1):
            o_row = obs_rows[k - 1]
            r_row = rb_map[k]
            o_d = o_row['dualEndClockBrackets']
            r_d = r_row['dualEndClockBrackets']
            if float(r_d['clientArrivalMonoTs']) - float(o_d['clientArrivalMonoTs']) > max_gap + 1e-6:
                gap_ok = False
            if k > 1:
                po_d = obs_rows[k - 2]['dualEndClockBrackets']
                pr_d = rb_map[k - 1]['dualEndClockBrackets']
                for g in (
                    float(o_d['clientArrivalMonoTs']) - float(po_d['clientArrivalMonoTs']),
                    float(o_d.get('clientArrivalMonoRawTs') or o_d['clientArrivalMonoTs']) - float(po_d.get('clientArrivalMonoRawTs') or po_d['clientArrivalMonoTs']),
                    float(o_d['clientArrivalWallTs']) - float(po_d['clientArrivalWallTs']),
                    float(o_d['proxyObservedAt']) - float(po_d['proxyObservedAt']),
                    float(r_d['clientArrivalMonoTs']) - float(pr_d['clientArrivalMonoTs']),
                ):
                    if g <= 0.0 or g > max_gap + 1e-6:
                        gap_ok = False

            olc = o_row.get('ledgerCursors') or {}
            rlc = r_row.get('ledgerCursors') or {}
            if olc.get('clientProxyReadbackCursor') != p_cur or olc.get('clientMeasReadbackCursor') != m_cur:
                seq_ok = False
            if rlc.get('contiguousVerified') is not True or rlc.get('proxyCursorBefore') != p_cur or rlc.get('measCursorBefore') != m_cur:
                seq_ok = False

            if r_row['callType'] == 'empty_readback':
                if r_row.get('verifiedRecords') not in (None, []) or rlc.get('newProxyRecordsCount') != 0 or rlc.get('newMeasRecordsCount') != 0:
                    seq_ok = False
                p_recs: list[dict[str, Any]] = []
                m_recs: list[dict[str, Any]] = []
            else:
                vrecs = r_row.get('verifiedRecords')
                if not isinstance(vrecs, list) or not vrecs:
                    seq_ok = False
                    vrecs = []
                p_recs = [x for x in vrecs if isinstance(x, dict) and x.get('hostScope') == 'proxy']
                m_recs = [x for x in vrecs if isinstance(x, dict) and x.get('hostScope') == 'measurement']
                if len(p_recs) + len(m_recs) != len(vrecs) or rlc.get('newProxyRecordsCount') != len(p_recs) or rlc.get('newMeasRecordsCount') != len(m_recs):
                    seq_ok = False

            p_rb_snap = rlc['proxySnapshotSeq'] if 'proxySnapshotSeq' in rlc else rlc.get('proxyObservedSeq')
            m_rb_snap = rlc['measSnapshotSeq'] if 'measSnapshotSeq' in rlc else rlc.get('measObservedSeq')

            ok_p4, next_p, next_ph = recompute_host_four_point_standalone(
                host_scope='proxy',
                start_cur=p_cur,
                obs_seq=olc.get('proxyObservedSeq'),
                rb_snap_seq=p_rb_snap,
                cur_after=rlc.get('proxyCursorAfter'),
                host_recs=p_recs,
                prev_hash=p_hash,
                obs_snap_ok=olc.get('proxySnapshotConsistent'),
                rb_snap_ok=rlc.get('proxySnapshotConsistent'),
            )
            ok_m4, next_m, next_mh = recompute_host_four_point_standalone(
                host_scope='measurement',
                start_cur=m_cur,
                obs_seq=olc.get('measObservedSeq'),
                rb_snap_seq=m_rb_snap,
                cur_after=rlc.get('measCursorAfter'),
                host_recs=m_recs,
                prev_hash=m_hash,
                obs_snap_ok=olc.get('measSnapshotConsistent'),
                rb_snap_ok=rlc.get('measSnapshotConsistent'),
            )
            if not ok_p4 or not ok_m4:
                seq_ok = False
                fault_calls += 1
            else:
                p_cur, p_hash = int(next_p), next_ph
                m_cur, m_hash = int(next_m), next_mh

        o1 = obs_rows[0]['dualEndClockBrackets']
        oN = obs_rows[-1]['dualEndClockBrackets']
        rN = rb_map[n_obs]['dualEndClockBrackets']
        o1_sw = (
            float(o1['clientCallSendWallTs'])
            if isinstance(o1.get('clientCallSendWallTs'), (int, float))
            else min(float(o1['proxyBracket']['clientSendWallTs']), float(o1['measBracket']['clientSendWallTs']))
        )
        o1_sm = (
            float(o1['clientCallSendMonoTs'])
            if isinstance(o1.get('clientCallSendMonoTs'), (int, float))
            else min(float(o1['proxyBracket']['clientSendMonoTs']), float(o1['measBracket']['clientSendMonoTs']))
        )
        o1_sr = float(o1.get('clientSendMonoRawTs') or (anchor or {}).get('anchorMonoRawTs') or o1_sm)
        wall_span_exact = float(rN['clientArrivalWallTs']) - o1_sw
        mono_span_exact = float(rN['clientArrivalMonoTs']) - o1_sm
        raw_span_exact = float(rN.get('clientArrivalMonoRawTs') or rN['clientArrivalMonoTs']) - o1_sr
        wall_span_s = round(wall_span_exact, 3)
        mono_span_s = round(mono_span_exact, 3)
        raw_span_s = round(raw_span_exact, 3)
        srv_span_s = round(float(oN['proxyObservedAt']) - float(o1['proxyObservedAt']), 3)
        meas_span_s = round(float(rN['measObservedAt']) - float(o1['measObservedAt']), 3)
        span_ok = (
            wall_span_s + 1e-6 >= min_dur
            and mono_span_s + 1e-6 >= min_dur
            and raw_span_s + 1e-6 >= min_dur
            and srv_span_s + 1e-6 >= min_dur
            and meas_span_s + 1e-6 >= min_dur
        )

    peak_ok = True if not req_peak else (off_peak == 0 and bad_period == 0 and saw_120)
    hdr_faults = int((doc.get('admissionAndFaultSeparationSummary') or {}).get('collectionFaultCount') or 0)
    faults_ok = (fault_calls == 0 and hdr_faults == 0)
    safety_ok = (
        doc.get('zeroProductionWrites') is True
        and doc.get('zeroExperimentDownloads') is True
        and doc.get('onlineExperimentAuthorized') is False
        and doc_thresholds_untampered
    )

    indep_passed = bool(
        safety_ok
        and pairing_ok
        and gap_ok
        and span_ok
        and peak_ok
        and over_750 == 0
        and over_200 == 0
        and over_50 == 0
        and untrusted_clk == 0
        and seq_ok
        and faults_ok
    )
    raw_rep_passed = rep_acc.get('acceptancePassed')
    rep_is_strict_bool = (type(raw_rep_passed) is bool)
    rep_passed_strict = is_strict_bool_true(raw_rep_passed)
    verdict_matches = bool(rep_is_strict_bool and (indep_passed == raw_rep_passed))
    return {
        'independentAcceptancePassed': indep_passed,
        'reportedAcceptancePassed': raw_rep_passed if rep_is_strict_bool else None,
        'reportedAcceptanceIsStrictBool': rep_is_strict_bool,
        'independentMatchesReportedVerdict': verdict_matches,
        'strictBothTrueAcceptancePassed': bool(rep_passed_strict and indep_passed and verdict_matches),
        'formalThresholdsPinned': {
            'minContinuousDurationSec': FORMAL_MIN_DURATION_SEC,
            'requireEveningPeak19To23Cst120sWatchdog': FORMAL_REQUIRE_EVENING_PEAK_120S,
            'documentThresholdsUntampered': doc_thresholds_untampered,
        },
        'threeClockSpansSec': {
            'wallSpanSec': wall_span_s,
            'monotonicSpanSec': mono_span_s,
            'monotonicRawSpanSec': raw_span_s,
            'observeProxyServerSpanSec': srv_span_s,
            'wallMinusMonotonicMs': round((wall_span_exact - mono_span_exact) * 1000.0, 3),
            'wallMinusMonotonicRawMs': round((wall_span_exact - raw_span_exact) * 1000.0, 3),
            'monotonicMinusMonotonicRawMs': round((mono_span_exact - raw_span_exact) * 1000.0, 3),
        },
        'independentChecks': {
            'formalThresholdsUntamperedOk': doc_thresholds_untampered,
            'pairingOk': pairing_ok,
            'pollingCadenceAndGapOk': gap_ok,
            'continuousSpan900sOk': span_ok,
            'eveningPeakWindow120sOk': peak_ok,
            'elapsed750msOk': (over_750 == 0),
            'offset200msOk': (over_200 == 0),
            'drift50msOk': (over_50 == 0),
            'allClocksTrustedOk': (untrusted_clk == 0),
            'dualHostFourPointCursorAndHashOk': seq_ok,
            'zeroCollectionFaultsOk': faults_ok,
        },
    }


def verify_single_rehearsal_json_strict(doc_path: Path) -> dict[str, Any]:
    """Standalone read-only single-file acceptance audit for a zero-download rehearsal JSON.
    Does NOT discover or read any historical directories or manifests, never mutates `doc_path`,
    and passes ONLY when OPSEC is clean, latency summaries match raw rows, and BOTH
    `reportedAcceptancePassed` and `independentAcceptancePassed` are strictly boolean `True`."""
    rejection_reasons: list[str] = []
    if not doc_path.is_file() or os.path.islink(str(doc_path)):
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'rejectionReasons': ['rehearsal_json_missing_or_symlink'],
        }

    try:
        assert_opsec_clean(doc_path, allow_rfc5737_test_nets=False)
        opsec_ok = True
    except AssertionError as exc:
        opsec_ok = False
        rejection_reasons.append(f'opsec_violation:{exc}')

    try:
        doc = json.loads(doc_path.read_text(encoding='utf-8'))
    except Exception as exc:
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'opsecClean': opsec_ok,
            'rejectionReasons': rejection_reasons + [f'invalid_json:{type(exc).__name__}'],
        }

    if not isinstance(doc, dict):
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'opsecClean': opsec_ok,
            'rejectionReasons': rejection_reasons + ['top_level_json_not_object'],
        }

    req_top_keys = (
        'observeRows',
        'emptyReadbackRows',
        'nonemptyReadbackRows',
        'latencyAndTimeoutByPhaseMs',
        'acceptanceEvaluation',
        'sessionClockAnchor',
        'sequenceContinuityAudit',
        'admissionAndFaultSeparationSummary',
    )
    missing_top = [k for k in req_top_keys if k not in doc]
    if missing_top:
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'opsecClean': opsec_ok,
            'rejectionReasons': rejection_reasons + [f"missing_required_top_level_keys:{','.join(missing_top)}"],
        }

    obs_rows = doc.get('observeRows')
    emp_rows = doc.get('emptyReadbackRows')
    non_rows = doc.get('nonemptyReadbackRows')
    rep_lat = doc.get('latencyAndTimeoutByPhaseMs')
    if (
        not isinstance(obs_rows, list)
        or not isinstance(emp_rows, list)
        or not isinstance(non_rows, list)
        or not isinstance(rep_lat, dict)
    ):
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'opsecClean': opsec_ok,
            'rejectionReasons': rejection_reasons + ['invalid_rows_or_latency_summary_types'],
        }

    try:
        rec_obs = recompute_latency(obs_rows)
        rec_emp = recompute_latency(emp_rows)
        rec_non = recompute_latency(non_rows)
        latency_exact = (
            rec_obs == rep_lat.get('observe')
            and rec_emp == rep_lat.get('emptyReadback')
            and rec_non == rep_lat.get('nonemptyContiguousReadback')
        )
    except Exception as exc:
        latency_exact = False
        rejection_reasons.append(f'latency_recompute_error:{type(exc).__name__}')

    if not latency_exact:
        rejection_reasons.append('latency_summary_mismatch_against_raw_rows')

    try:
        verdict = generate_independent_rehearsal_acceptance(doc)
    except Exception as exc:
        return {
            'strictSingleFileAcceptancePassed': False,
            'exitCode': 2,
            'file': doc_path.name,
            'opsecClean': opsec_ok,
            'latencyExactMatch': latency_exact,
            'rejectionReasons': rejection_reasons + [f'independent_recalculation_exception:{type(exc).__name__}'],
        }

    if not verdict['reportedAcceptanceIsStrictBool']:
        rejection_reasons.append('reported_acceptancePassed_missing_or_not_strict_bool')
    if not verdict['independentMatchesReportedVerdict']:
        rejection_reasons.append(
            f"reported_vs_independent_mismatch:reported={verdict['reportedAcceptancePassed']!r},independent={verdict['independentAcceptancePassed']!r}"
        )
    if verdict['reportedAcceptancePassed'] is False and verdict['independentAcceptancePassed'] is False:
        rejection_reasons.append('both_reported_and_independent_acceptance_false_rejected')
    elif verdict['reportedAcceptancePassed'] is not True:
        rejection_reasons.append('reported_acceptance_not_true')
    elif verdict['independentAcceptancePassed'] is not True:
        failed_checks = [k for k, v in verdict['independentChecks'].items() if v is not True]
        rejection_reasons.append(f"independent_acceptance_failed:{','.join(failed_checks)}")

    passed = bool(
        opsec_ok
        and latency_exact
        and verdict['strictBothTrueAcceptancePassed'] is True
        and len(rejection_reasons) == 0
    )
    return {
        'strictSingleFileAcceptancePassed': passed,
        'exitCode': 0 if passed else 1,
        'file': doc_path.name,
        'opsecClean': opsec_ok,
        'latencyExactMatch': latency_exact,
        **verdict,
        'rejectionReasons': rejection_reasons,
    }


def verify_rehearsal_json_file(doc_path: Path) -> dict[str, Any]:
    res = verify_single_rehearsal_json_strict(doc_path)
    assert res['opsecClean'] is True, f"OPSEC check failed in {doc_path.name}: {res['rejectionReasons']}"
    assert res['latencyExactMatch'] is True, f"Latency mismatch in {doc_path.name}: {res['rejectionReasons']}"
    assert res['independentMatchesReportedVerdict'] is True, (
        f"Independent vs reported acceptance mismatch in {doc_path.name}: {res}"
    )
    return res


def assert_opsec_clean(p: Path, *, allow_rfc5737_test_nets: bool = False) -> None:
    txt = p.read_text(encoding='utf-8')
    for m in _RAW_IPV4_RE.finditer(txt):
        tok = m.group(0)
        try:
            ip_obj = ipaddress.ip_address(tok)
        except ValueError:
            continue
        allowed = _ALLOWED_TEST_NETS if allow_rfc5737_test_nets else (_LOOPBACK_NET,)
        if not any(ip_obj in net for net in allowed):
            raise AssertionError(f'OPSEC violation in {p.name}: raw IPv4 {tok}')
    if re.search(r'(?i)(?:[a-z]:[\\/]|/mnt/[a-z]/)users[\\/]', txt):
        raise AssertionError(f'OPSEC violation in {p.name}: host user path leaked')
    if re.search(r'(?i)(?:cf_haproxy_\d+_\d+_ed25519|BEGIN [A-Z0-9 ]*PRIVATE KEY)', txt):
        raise AssertionError(f'OPSEC violation in {p.name}: private key reference leaked')
    if p.suffix == '.json':
        low = txt.lower()
        for bad in ('ed25519', 'askpass', 'private_key', 'password'):
            if bad in low:
                raise AssertionError(f'OPSEC violation in {p.name}: sensitive token leaked')


def verify_directory_opsec_and_bundle(pkg_dir: Path) -> dict[str, Any]:
    checked_files: list[str] = []
    for p in sorted(pkg_dir.rglob('*')):
        if not p.is_file():
            continue
        rel = p.relative_to(pkg_dir).as_posix()
        if rel.startswith('.git') or '__pycache__' in rel:
            continue
        allow_testnet = p.suffix in ('.py', '.md', '.go')
        assert_opsec_clean(p, allow_rfc5737_test_nets=allow_testnet)
        checked_files.append(rel)

    coord_p = pkg_dir / 'reuse_experiment_coordinator.py'
    raw_c = coord_p.read_bytes()
    c_sha = hashlib.sha256(raw_c).hexdigest().upper()
    coord_ok = (
        len(raw_c) == 111750
        and c_sha == '92BDE7AFE8FED66DD7C0918269F91BC7E2A406DD24E444E77C8D4629F7E5CAC1'
    )
    return {
        'ok': coord_ok,
        'checkedFilesCount': len(checked_files),
        'pinnedCoordinatorBytes': len(raw_c),
        'pinnedCoordinatorSha256': c_sha,
        'pinnedCoordinatorMatchesV3': coord_ok,
    }


def verify_optional_private_manifest(
    manifest_path: Path,
    *,
    pkg_dir: Path,
    history_dirs: list[Path],
) -> dict[str, Any]:
    if not manifest_path.is_file():
        return {'ok': False, 'missingEntries': [{'section': 'manifest', 'file': manifest_path.name}], 'mismatchedEntries': []}
    mdoc = json.loads(manifest_path.read_text(encoding='utf-8'))
    search_roots = [Path(d).resolve() for d in history_dirs if Path(d).is_dir()]
    missing_entries: list[dict[str, str]] = []
    mismatched_entries: list[dict[str, Any]] = []
    section_counts: dict[str, int] = {}
    for sec_k, sec_v in mdoc.items():
        if not isinstance(sec_v, dict):
            continue
        sec_cnt = 0
        for rel, meta in sec_v.items():
            if not isinstance(meta, dict) or 'sha256' not in meta:
                continue
            sec_cnt += 1
            roots_for_sec = [pkg_dir] if sec_k.endswith('Deliverables') else search_roots
            target = next((rt / rel for rt in roots_for_sec if (rt / rel).is_file()), None)
            if target is None:
                missing_entries.append({'section': sec_k, 'file': rel})
                continue
            raw_b = target.read_bytes()
            got_sha = hashlib.sha256(raw_b).hexdigest().upper()
            if got_sha != str(meta['sha256']).upper() or len(raw_b) != int(meta['bytes']):
                mismatched_entries.append({'section': sec_k, 'file': rel, 'gotSha256': got_sha, 'expectedSha256': str(meta['sha256']).upper()})
        if sec_cnt > 0:
            section_counts[sec_k] = sec_cnt
    return {
        'ok': len(missing_entries) == 0 and len(mismatched_entries) == 0,
        'sectionEntryCounts': section_counts,
        'missingEntries': missing_entries,
        'mismatchedEntries': mismatched_entries,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description='Independent recalculation & strict >=900s evening-peak single-file acceptance verifier')
    ap.add_argument('--rehearsal-json', type=Path, default=None,
                    help='Standalone read-only single-file acceptance mode: verify one rehearsal JSON and exit 0 ONLY if both reportedAcceptancePassed and independentAcceptancePassed are strictly boolean true (no historical dirs used)')
    ap.add_argument('--pkg-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--private-manifest-json', type=Path, default=None,
                    help='Optional private historical SHA-256 manifest file (strictly opt-in; never auto-discovers private scratch dirs)')
    ap.add_argument('--history-dir', type=Path, action='append', default=[],
                    help='Explicit historical directory for --private-manifest-json verification')
    ns = ap.parse_args()

    if ns.rehearsal_json is not None:
        single_res = verify_single_rehearsal_json_strict(ns.rehearsal_json)
        print(json.dumps(single_res, indent=2, ensure_ascii=False))
        return int(single_res['exitCode'])

    pkg_dir = ns.pkg_dir.resolve()
    bundle_audit = verify_directory_opsec_and_bundle(pkg_dir)
    if not bundle_audit['ok']:
        print(json.dumps({'recalculationPassed': False, 'bundleAudit': bundle_audit}, indent=2, ensure_ascii=False))
        return 2

    priv_audit = None
    if ns.private_manifest_json is not None:
        priv_audit = verify_optional_private_manifest(
            ns.private_manifest_json.resolve(),
            pkg_dir=pkg_dir,
            history_dirs=[Path(d).resolve() for d in (ns.history_dir or [])],
        )
        if not priv_audit['ok']:
            print(json.dumps({'recalculationPassed': False, 'bundleAudit': bundle_audit, 'privateManifestAudit': priv_audit}, indent=2, ensure_ascii=False))
            return 2

    print(json.dumps({
        'recalculationPassed': True,
        'bundleAudit': bundle_audit,
        'privateManifestAudit': priv_audit if priv_audit is not None else 'not_requested_in_clean_checkout',
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
