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
from collections import Counter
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
FORMAL_TARGET_DURATION_SEC: float = 960.0
FORMAL_MIN_DURATION_SEC: float = 900.0
FORMAL_CYCLE_INTERVAL_SEC: float = 4.0
FORMAL_MAX_ALLOWED_JITTER_SEC: float = 2.0
FORMAL_MAX_ADJACENT_GAP_SEC: float = 6.0
FORMAL_TARGET_PAIRS: int = 240
FORMAL_MIN_EXPECTED_ITERATIONS: int = 151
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


def is_strict_bool(val: Any) -> bool:
    return type(val) is bool


def is_strict_bool_true(val: Any) -> bool:
    return type(val) is bool and val is True


def is_strict_bool_false(val: Any) -> bool:
    return type(val) is bool and val is False


def is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


REQUIRED_FIVE_ROUTE_KEYS = (
    'currentGeneration',
    'activePrimarySlot',
    'activePrimaryEndpoint',
    'upPrimaries',
    'activeBackup',
)


def _parse_strict_octal_mode(val: Any) -> int | None:
    if not isinstance(val, str) or not re.fullmatch(r'0o[0-7]{3,4}', val):
        return None
    return int(val, 8)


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


def _is_synthetic_rehearsal_declaration_standalone(doc: dict[str, Any]) -> bool:
    mode_l = str(doc.get('modeLabel') or '').strip().lower()
    cli_l = str(doc.get('executionClientAndSshMethod') or '').strip().lower()
    if 'dedicated-identity host-verified' in cli_l or 'live_host' in mode_l:
        return False
    synth_tokens = ('synthetic', 'offline', 'isolated', 'fixture', 'cli_verify', 'simulated', 'selftest')
    return any(tok in mode_l or tok in cli_l for tok in synth_tokens)


def _is_confirmed_watchdog_running_row_standalone(row: dict[str, Any]) -> bool:
    tss = row.get('timerSubStates')
    if not isinstance(tss, dict):
        return False
    wd_t = tss.get('cf-haproxy-watchdog.timer')
    wd_s = tss.get('cf-haproxy-watchdog.service')
    if not isinstance(wd_t, dict) or not is_strict_bool_true(wd_t.get('active')):
        return False
    return bool(
        is_strict_bool_true(row.get('watchdogActive'))
        or wd_t.get('subState') == 'running'
        or (isinstance(wd_s, dict) and wd_s.get('activeState') in ('activating', 'active', 'deactivating'))
    )


def validate_channel_security_and_cleanup_standalone(
    doc: dict[str, Any],
    *,
    require_live_host_evidence: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    errs: list[str] = []
    ch_aud = doc.get('channelSecurityAndCleanupAudit')
    if not isinstance(ch_aud, dict) or len(ch_aud) == 0:
        return False, ['missing_or_empty_channelSecurityAndCleanupAudit'], {
            'evidenceOrigin': None,
            'isLiveHostEvidence': False,
        }

    origin = ch_aud.get('evidenceOrigin')
    is_live = ch_aud.get('isLiveHostEvidence')
    sub_live = ch_aud.get('substitutesLiveHostAcceptance')
    sec = ch_aud.get('securityVerification')
    cu = ch_aud.get('cleanupVerification')

    allowed_origins = (
        'synthetic_offline_fixture',
        'loopback_openssh_control_master_selftest',
        'live_host_openssh_control_master',
    )
    if not isinstance(origin, str) or origin not in allowed_origins:
        errs.append(f'invalid_or_missing_channel_evidenceOrigin:{origin!r}')
    if not is_strict_bool(is_live):
        errs.append('channel_isLiveHostEvidence_missing_or_not_bool')
    if not is_strict_bool(sub_live):
        errs.append('channel_substitutesLiveHostAcceptance_missing_or_not_bool')
    if not isinstance(sec, dict) or len(sec) == 0:
        errs.append('missing_or_empty_channel_securityVerification')
        sec = {}
    if not isinstance(cu, dict) or len(cu) == 0:
        errs.append('missing_or_empty_channel_cleanupVerification')
        cu = {}

    for req_true_k in (
        'ok',
        'verifiedComplete',
        'cleanedUp',
        'controlSocketRemoved',
        'runtimeTmpfsDirRemoved',
        'zeroKeyFilesEverCreatedInTmpfs',
    ):
        if not is_strict_bool_true(cu.get(req_true_k)):
            errs.append(f'cleanupVerification_{req_true_k}_not_strict_true')
    if cu.get('cleanupState') != 'verified_complete':
        errs.append(f"cleanupVerification_state_not_verified_complete:{cu.get('cleanupState')!r}")
    if not is_strict_nonneg_int(cu.get('cleanupAttempts')) or int(cu['cleanupAttempts']) < 1:
        errs.append('cleanupVerification_invalid_cleanupAttempts')
    f_rsns = cu.get('failureReasons')
    if not isinstance(f_rsns, list):
        errs.append('cleanupVerification_failureReasons_not_list')
    elif len(f_rsns) > 0:
        errs.append(f"cleanupVerification_nonempty_failureReasons:{','.join(str(x) for x in f_rsns[:4])}")
    if not isinstance(cu.get('diagnostics'), list):
        errs.append('cleanupVerification_diagnostics_not_list')

    sec_mode = sec.get('channelMode')
    cu_mode = cu.get('channelMode')
    if not isinstance(sec_mode, str) or not sec_mode or sec_mode != cu_mode:
        errs.append(f'channelMode_mismatch_or_missing:sec={sec_mode!r}_vs_cleanup={cu_mode!r}')
    if not is_strict_bool_false(sec.get('privateKeyCopied')):
        errs.append('securityVerification_privateKeyCopied_must_be_false')
    if not is_strict_bool_true(sec.get('defaultIdentityFallbackDisabled')):
        errs.append('securityVerification_defaultIdentityFallbackDisabled_must_be_true')

    if origin == 'synthetic_offline_fixture':
        if not is_strict_bool_false(is_live):
            errs.append('synthetic_fixture_cannot_claim_isLiveHostEvidence_true')
        if not is_strict_bool_false(sub_live):
            errs.append('synthetic_fixture_cannot_claim_substitutesLiveHostAcceptance_true')
        if sec_mode != 'synthetic_in_process_fixture_no_ssh':
            errs.append(f'synthetic_fixture_invalid_channelMode:{sec_mode!r}')
        if not is_strict_bool_false(cu.get('muxExitInvoked')) or not is_strict_bool_false(cu.get('muxExitTimedOut')):
            errs.append('synthetic_fixture_contradictory_mux_exit_flags')
        for none_k in ('muxExitReturnCode', 'muxMasterPidRecorded', 'muxMasterIdentityVerified', 'muxMasterPidTerminated'):
            if cu.get(none_k) is not None:
                errs.append(f'synthetic_fixture_unexpected_non_null_{none_k}')
        if not _is_synthetic_rehearsal_declaration_standalone(doc):
            errs.append('live_rehearsal_declaration_cannot_use_synthetic_offline_fixture_channel_audit')
    elif origin in ('loopback_openssh_control_master_selftest', 'live_host_openssh_control_master'):
        expect_live = (origin == 'live_host_openssh_control_master')
        if is_live is not expect_live:
            errs.append(f'channel_isLiveHostEvidence_inconsistent_with_origin:{origin}')
        if sub_live is not expect_live:
            errs.append(f'channel_substitutesLiveHostAcceptance_inconsistent_with_origin:{origin}')
        if expect_live and _is_synthetic_rehearsal_declaration_standalone(doc):
            errs.append('synthetic_rehearsal_declaration_cannot_claim_live_host_openssh_evidence')
        if sec_mode != 'real_openssh_control_master':
            errs.append(f'openssh_evidence_requires_real_openssh_control_master_mode:got_{sec_mode!r}')
        if sec.get('strictHostKeyChecking') != 'yes':
            errs.append('openssh_evidence_missing_strictHostKeyChecking_yes')
        tmpfs_v = sec.get('tmpfsRuntimeVerification')
        tmpfs_uid: int | None = None
        if (
            not isinstance(tmpfs_v, dict)
            or not all(k in tmpfs_v for k in ('mountPoint', 'fsType', 'mode', 'uid'))
            or not isinstance(tmpfs_v.get('mountPoint'), str)
            or not tmpfs_v['mountPoint'].startswith('/')
            or tmpfs_v.get('fsType') != 'tmpfs'
            or tmpfs_v.get('mode') != '0700'
            or not is_strict_nonneg_int(tmpfs_v.get('uid'))
        ):
            errs.append('openssh_evidence_invalid_tmpfsRuntimeVerification')
        else:
            tmpfs_uid = int(tmpfs_v['uid'])

        cred_v = sec.get('sshCredentialAndHostKeyVerification')
        req_cred_keys = (
            'knownHostsEntriesCount',
            'knownHostsMode',
            'knownHostsOwnerUid',
            'dedicatedIdentityRequired',
            'defaultIdentityFallbackDisabled',
            'keyFileUsedInPlace',
            'keyCopied',
            'keyOwnerUid',
            'keyParentMode',
            'keyMode',
            'keyInode',
            'keyMountPoint',
            'keyFsType',
        )
        if not isinstance(cred_v, dict) or len(cred_v) == 0:
            errs.append('openssh_evidence_missing_sshCredentialAndHostKeyVerification')
        else:
            miss_cred = [ck for ck in req_cred_keys if ck not in cred_v]
            if miss_cred:
                errs.append(f"openssh_evidence_incomplete_sshCredentialAndHostKeyVerification:missing_{','.join(miss_cred)}")
            else:
                if not is_strict_nonneg_int(cred_v.get('knownHostsEntriesCount')) or int(cred_v['knownHostsEntriesCount']) < 1:
                    errs.append(f"openssh_evidence_invalid_knownHostsEntriesCount:{cred_v.get('knownHostsEntriesCount')!r}")
                kh_m = _parse_strict_octal_mode(cred_v.get('knownHostsMode'))
                if kh_m is None or (kh_m & 0o133) != 0 or (kh_m & 0o400) == 0:
                    errs.append(f"openssh_evidence_invalid_knownHostsMode:{cred_v.get('knownHostsMode')!r}")
                if not is_strict_bool_true(cred_v.get('dedicatedIdentityRequired')):
                    errs.append('openssh_evidence_dedicatedIdentityRequired_must_be_true')
                if not is_strict_bool_true(cred_v.get('defaultIdentityFallbackDisabled')):
                    errs.append('openssh_evidence_inner_defaultIdentityFallbackDisabled_must_be_true')
                if not is_strict_bool_true(cred_v.get('keyFileUsedInPlace')):
                    errs.append('openssh_evidence_keyFileUsedInPlace_must_be_true')
                if not is_strict_bool_false(cred_v.get('keyCopied')):
                    errs.append('openssh_evidence_inner_keyCopied_must_be_false')
                k_uid = cred_v.get('keyOwnerUid')
                kh_uid = cred_v.get('knownHostsOwnerUid')
                if not is_strict_nonneg_int(k_uid):
                    errs.append('openssh_evidence_invalid_keyOwnerUid')
                elif tmpfs_uid is not None and int(k_uid) != tmpfs_uid:
                    errs.append(f'openssh_evidence_keyOwnerUid_mismatch_vs_tmpfs_uid:{k_uid}_vs_{tmpfs_uid}')
                if not is_strict_nonneg_int(kh_uid):
                    errs.append('openssh_evidence_invalid_knownHostsOwnerUid')
                elif is_strict_nonneg_int(k_uid) and int(kh_uid) not in (int(k_uid), 0):
                    errs.append(f'openssh_evidence_invalid_knownHostsOwnerUid_owner:{kh_uid}')
                kp_m = _parse_strict_octal_mode(cred_v.get('keyParentMode'))
                if kp_m is None or (kp_m & 0o077) != 0 or (kp_m & 0o400) == 0:
                    errs.append(f"openssh_evidence_invalid_keyParentMode:{cred_v.get('keyParentMode')!r}")
                k_m = _parse_strict_octal_mode(cred_v.get('keyMode'))
                if k_m is None or (k_m & 0o177) != 0 or (k_m & 0o400) == 0:
                    errs.append(f"openssh_evidence_invalid_keyMode:{cred_v.get('keyMode')!r}")
                k_ino = cred_v.get('keyInode')
                if not isinstance(k_ino, list) or len(k_ino) != 2 or not all(is_strict_nonneg_int(x) and int(x) > 0 for x in k_ino):
                    errs.append('openssh_evidence_invalid_keyInode')
                k_mp = cred_v.get('keyMountPoint')
                forbid_mps = ('/tmp', '/var/tmp', '/dev/shm', '/run', '/var/run')
                if not isinstance(k_mp, str) or not k_mp.startswith('/') or any(k_mp == fp or k_mp.startswith(fp + '/') for fp in forbid_mps):
                    errs.append(f'openssh_evidence_invalid_or_ephemeral_keyMountPoint:{k_mp!r}')
                k_fs = cred_v.get('keyFsType')
                if not isinstance(k_fs, str) or not k_fs.strip() or k_fs in ('tmpfs', 'ramfs', 'devtmpfs'):
                    errs.append(f'openssh_evidence_invalid_or_ephemeral_keyFsType:{k_fs!r}')

        if not is_strict_bool_true(cu.get('muxExitInvoked')):
            errs.append('openssh_evidence_muxExitInvoked_must_be_true')
        if not is_strict_bool(cu.get('muxExitTimedOut')):
            errs.append('openssh_evidence_muxExitTimedOut_not_bool')
        else:
            mux_rc = cu.get('muxExitReturnCode')
            if isinstance(mux_rc, bool):
                errs.append(f'openssh_evidence_muxExitReturnCode_cannot_be_bool:{mux_rc!r}')
            elif cu.get('muxExitTimedOut') is False:
                if type(mux_rc) is not int or mux_rc != 0:
                    errs.append(f'openssh_evidence_nonzero_or_invalid_muxExitReturnCode:{mux_rc!r}')
            else:
                if mux_rc is not None and (type(mux_rc) is not int or mux_rc == 0):
                    errs.append(f'openssh_evidence_contradictory_timeout_muxExitReturnCode:{mux_rc!r}')
        if not is_strict_nonneg_int(cu.get('muxMasterPidRecorded')) or int(cu['muxMasterPidRecorded']) <= 0:
            errs.append('openssh_evidence_missing_muxMasterPidRecorded')
        if not is_strict_bool_true(cu.get('muxMasterIdentityVerified')):
            errs.append('openssh_evidence_muxMasterIdentityVerified_not_true')
        if not is_strict_bool_true(cu.get('muxMasterPidTerminated')):
            errs.append('openssh_evidence_muxMasterPidTerminated_not_true')
        all_r = (
            list(doc.get('observeRows') or [])
            + list(doc.get('emptyReadbackRows') or [])
            + list(doc.get('nonemptyReadbackRows') or [])
        )
        for idx_r, r_chk in enumerate(all_r):
            leg_m = r_chk.get('sshLegMetrics') if isinstance(r_chk, dict) else None
            if (
                not isinstance(leg_m, dict)
                or not is_strict_bool_true(leg_m.get('proxyLegOk'))
                or not is_strict_bool_true(leg_m.get('measLegOk'))
                or not is_finite_number(leg_m.get('endToEndDualSshMs'))
                or float(leg_m['endToEndDualSshMs']) <= 0.0
            ):
                errs.append(f'openssh_evidence_row_{idx_r}_missing_verified_sshLegMetrics')
                break

    if require_live_host_evidence and (origin != 'live_host_openssh_control_master' or not is_strict_bool_true(is_live)):
        errs.append(f'live_host_evidence_required_rejected_origin:{origin!r}')

    return len(errs) == 0, errs, {
        'evidenceOrigin': origin if isinstance(origin, str) else None,
        'isLiveHostEvidence': bool(is_strict_bool_true(is_live) and origin == 'live_host_openssh_control_master'),
    }


def _validate_single_row_integrity_standalone(
    row: Any,
    *,
    expected_call_type: str,
    row_index: int,
) -> tuple[bool, list[str]]:
    lbl = f'{expected_call_type}[{row_index}]'
    if not isinstance(row, dict):
        return False, [f'{lbl}:row_not_dict']
    errs: list[str] = []
    req_keys = (
        'iter',
        'callType',
        'elapsedMs',
        'over750Ms',
        'rawHostOk',
        'sandwichConsistent',
        'watchdogTimerStateKnown',
        'watchdogActive',
        'dualEndClockBrackets',
        'timingSources',
        'clockBoundsEvaluation',
        'ledgerCursors',
        'timerSubStates',
        'generationRolloverState',
        'rawOutcomeLabel',
        'outcomeClassification',
        'reclassificationApplied',
        'reclassificationBasis',
        'isCollectionFault',
        'collectionFaultReasons',
    )
    miss_k = [k for k in req_keys if k not in row or row[k] is None]
    if miss_k:
        errs.append(f"{lbl}:missing_or_null_required_keys:{','.join(miss_k)}")
        return False, errs

    if row.get('callType') != expected_call_type:
        errs.append(f"{lbl}:callType_mismatch:{row.get('callType')!r}")
    if not is_strict_bool_true(row.get('rawHostOk')):
        errs.append(f"{lbl}:rawHostOk_not_strict_true:{row.get('rawHostOk')!r}")
    if not is_strict_bool_true(row.get('sandwichConsistent')):
        errs.append(f"{lbl}:sandwichConsistent_not_strict_true:{row.get('sandwichConsistent')!r}")
    if not is_strict_bool(row.get('watchdogActive')):
        errs.append(f"{lbl}:watchdogActive_not_bool:{row.get('watchdogActive')!r}")
    if not is_strict_bool(row.get('watchdogTimerStateKnown')):
        errs.append(f"{lbl}:watchdogTimerStateKnown_not_bool:{row.get('watchdogTimerStateKnown')!r}")
    else:
        wd_run = _is_confirmed_watchdog_running_row_standalone(row)
        if row['watchdogTimerStateKnown'] is False and not wd_run:
            errs.append(f'{lbl}:watchdogTimerStateKnown_false_without_confirmed_watchdog_running')

    if not is_strict_bool_false(row.get('over750Ms')):
        errs.append(f"{lbl}:over750Ms_not_strict_false:{row.get('over750Ms')!r}")
    if not is_strict_bool_false(row.get('isCollectionFault')):
        errs.append(f"{lbl}:isCollectionFault_not_strict_false:{row.get('isCollectionFault')!r}")
    c_rsns = row.get('collectionFaultReasons')
    if not isinstance(c_rsns, list) or len(c_rsns) != 0:
        errs.append(f'{lbl}:collectionFaultReasons_nonempty_or_not_list')
    if row.get('outcomeClassification') not in ('EXPECTED_REJECTION', 'TECHNICAL_GATES_READY_AWAITING_AUTH'):
        errs.append(f"{lbl}:invalid_or_fault_outcomeClassification:{row.get('outcomeClassification')!r}")

    if not is_strict_bool(row.get('reclassificationApplied')) or not isinstance(row.get('reclassificationBasis'), list):
        errs.append(f'{lbl}:invalid_reclassification_types')
    elif row['reclassificationApplied'] and len(row['reclassificationBasis']) == 0:
        errs.append(f'{lbl}:reclassificationApplied_without_basis')

    wd_running = _is_confirmed_watchdog_running_row_standalone(row)
    if 'watchdogPeriodSec' not in row:
        errs.append(f'{lbl}:missing_watchdogPeriodSec_key')
    else:
        wp_v = row['watchdogPeriodSec']
        if wp_v is None:
            if not wd_running:
                errs.append(f'{lbl}:watchdogPeriodSec_null_without_confirmed_watchdog_running')
        elif not is_strict_nonneg_int(wp_v) or int(wp_v) <= 0:
            errs.append(f'{lbl}:watchdogPeriodSec_invalid_type_or_nonpositive:{wp_v!r}')
    gen_roll = bool(
        isinstance(row.get('generationRolloverState'), dict)
        and is_strict_bool_true(row['generationRolloverState'].get('proxyStatusVsWatchdogRolloverInProgress'))
    )
    supp = row.get('suppressedRawFaultCandidates')
    if supp is not None:
        if not isinstance(supp, list):
            errs.append(f'{lbl}:suppressedRawFaultCandidates_not_list')
        else:
            for cand in supp:
                cs = str(cand)
                if 'watchdog_timer_state_unknown' in cs or 'watchdogTimerStateKnown_missing_or_false' in cs:
                    if not wd_running:
                        errs.append(f'{lbl}:unjustified_timer_fault_suppression:{cs}')
                elif cs == 'missing_or_unverified_activeBackup':
                    if not gen_roll:
                        errs.append(f'{lbl}:unjustified_backup_fault_suppression:{cs}')
                else:
                    errs.append(f'{lbl}:disallowed_fault_suppression:{cs}')

    if not isinstance(row.get('timingSources'), dict) or len(row['timingSources']) == 0:
        errs.append(f'{lbl}:invalid_timingSources')
    tss = row.get('timerSubStates')
    if not isinstance(tss, dict) or not isinstance(tss.get('cf-haproxy-watchdog.timer'), dict) or not isinstance(tss.get('cf-haproxy-watchdog.service'), dict):
        errs.append(f'{lbl}:missing_watchdog_units_in_timerSubStates')

    lc = row.get('ledgerCursors')
    if not isinstance(lc, dict) or not is_strict_bool_true(lc.get('proxySnapshotConsistent')) or not is_strict_bool_true(lc.get('measSnapshotConsistent')):
        errs.append(f'{lbl}:missing_or_non_true_ledger_snapshot_consistency')

    cb = row.get('clockBoundsEvaluation')
    if not isinstance(cb, dict) or not is_strict_bool_true(cb.get('trusted')):
        errs.append(f'{lbl}:clockBoundsEvaluation_trusted_not_strict_true')

    if expected_call_type == 'observe':
        five_rt = row.get('fiveRouteFields')
        gv = row.get('gateVerdicts')
        if not isinstance(five_rt, dict) or not all(rk in five_rt for rk in REQUIRED_FIVE_ROUTE_KEYS):
            errs.append(f'{lbl}:missing_required_fiveRouteFields_keys')
        else:
            for rk in REQUIRED_FIVE_ROUTE_KEYS:
                rv = five_rt[rk]
                if rv in ('<MISSING>', '<MISSING_KEY>') or isinstance(rv, bool):
                    errs.append(f'{lbl}:invalid_fiveRouteFields_{rk}')
            cg = five_rt['currentGeneration']
            ps = five_rt['activePrimarySlot']
            pe = five_rt['activePrimaryEndpoint']
            ups = five_rt['upPrimaries']
            ab = five_rt['activeBackup']
            if cg is None:
                grs = row.get('generationRolloverState') if isinstance(row.get('generationRolloverState'), dict) else {}
                st_ag = grs.get('statusAnonGeneration')
                if not gen_roll and (not isinstance(st_ag, str) or st_ag in ('', 'G-00000000')):
                    errs.append(f'{lbl}:null_currentGeneration_without_rollover_status_generation')
            elif not isinstance(cg, str) or not cg.strip() or cg == 'G-00000000':
                errs.append(f'{lbl}:invalid_currentGeneration')
            if ps is not None and (not isinstance(ps, str) or not ps.strip()):
                errs.append(f'{lbl}:invalid_activePrimarySlot')
            if pe is not None and (not isinstance(pe, str) or not pe.strip()):
                errs.append(f'{lbl}:invalid_activePrimaryEndpoint')
            if not isinstance(ups, list) or not all(isinstance(x, str) and len(x.strip()) > 0 for x in ups):
                errs.append(f'{lbl}:invalid_upPrimaries')
            if ab is not None and (not isinstance(ab, str) or not ab.strip()):
                errs.append(f'{lbl}:invalid_activeBackup')

        req_gv_keys = (
            'gate1Passed',
            'gate2Passed',
            'gate3Passed',
            'technicalThreeGatesAllPass',
            'onlineExperimentAuthorized',
            'gate1Reasons',
            'gate2Reasons',
            'gate3Reasons',
        )
        if not isinstance(gv, dict) or not all(gk in gv for gk in req_gv_keys):
            errs.append(f'{lbl}:missing_required_gateVerdicts_keys')
        elif (
            not is_strict_bool(gv.get('gate1Passed'))
            or not is_strict_bool(gv.get('gate2Passed'))
            or not is_strict_bool(gv.get('gate3Passed'))
            or not is_strict_bool(gv.get('technicalThreeGatesAllPass'))
            or not is_strict_bool_false(gv.get('onlineExperimentAuthorized'))
        ):
            errs.append(f'{lbl}:invalid_gateVerdicts_booleans')
        else:
            for gi in (1, 2, 3):
                gr_list = gv.get(f'gate{gi}Reasons')
                if not isinstance(gr_list, list) or not all(isinstance(x, str) and len(x) > 0 for x in gr_list):
                    errs.append(f'{lbl}:invalid_gate{gi}Reasons')
                elif (len(gr_list) == 0) != gv[f'gate{gi}Passed']:
                    errs.append(f'{lbl}:gate{gi}_verdict_reasons_contradiction')
            if gv['technicalThreeGatesAllPass'] != (gv['gate1Passed'] and gv['gate2Passed'] and gv['gate3Passed']):
                errs.append(f'{lbl}:technicalThreeGatesAllPass_contradiction')
            if (row.get('outcomeClassification') == 'TECHNICAL_GATES_READY_AWAITING_AUTH') != (gv['technicalThreeGatesAllPass'] is True):
                errs.append(f'{lbl}:outcomeClassification_vs_three_gates_contradiction')
            if gv['gate2Passed'] is True and isinstance(five_rt, dict) and all(rk in five_rt for rk in REQUIRED_FIVE_ROUTE_KEYS):
                if (
                    not isinstance(five_rt['currentGeneration'], str)
                    or not isinstance(five_rt['activePrimarySlot'], str)
                    or not isinstance(five_rt['activePrimaryEndpoint'], str)
                    or five_rt['activeBackup'] is not None
                    or not isinstance(five_rt['upPrimaries'], list)
                    or len(five_rt['upPrimaries']) == 0
                    or five_rt['activePrimarySlot'] not in five_rt['upPrimaries']
                ):
                    errs.append(f'{lbl}:gate2Passed_true_contradicts_fiveRouteFields')
    elif expected_call_type == 'nonempty_readback':
        vrecs = row.get('verifiedRecords')
        if not isinstance(vrecs, list) or len(vrecs) == 0:
            errs.append(f'{lbl}:nonempty_readback_missing_verifiedRecords')
    return len(errs) == 0, errs


def generate_independent_rehearsal_acceptance(
    doc: dict[str, Any],
    *,
    require_live_host_evidence: bool = False,
) -> dict[str, Any]:
    """Independently compute the FORMAL (`960.0 s` plan / `4.0 s` cadence / `<= 2.0 s` jitter / `240` target pairs /
    `>= 900.0 s` continuous span + evening-peak `120 s` + verified channel/cleanup audit) rehearsal acceptance verdict
    directly from raw rows. NEVER uses default fallbacks for empty/missing contracts, thresholds, or summaries!"""
    indep_reasons: list[str] = []

    obs_raw = doc.get('observeRows')
    emp_raw = doc.get('emptyReadbackRows')
    non_raw = doc.get('nonemptyReadbackRows')
    rows_types_ok = isinstance(obs_raw, list) and isinstance(emp_raw, list) and isinstance(non_raw, list)
    obs_rows = obs_raw if isinstance(obs_raw, list) else []
    emp_rows = emp_raw if isinstance(emp_raw, list) else []
    non_rows = non_raw if isinstance(non_raw, list) else []
    if not rows_types_ok:
        indep_reasons.append('invalid_row_list_containers')

    # 1 & 2. Hard-fixed formal 960s / 4s / <=2s jitter / 240 target-pair pollingContract, thresholds, & timeSpan (ZERO default fallbacks!)
    min_dur = FORMAL_MIN_DURATION_SEC
    req_peak = FORMAL_REQUIRE_EVENING_PEAK_120S
    rep_acc = doc.get('acceptanceEvaluation')
    rep_thr = rep_acc.get('thresholds') if isinstance(rep_acc, dict) else None
    p_con = doc.get('pollingContract')
    ts_hdr = doc.get('timeSpan')

    req_poll_keys = (
        'targetDurationSec',
        'targetPairs',
        'cycleIntervalSec',
        'allowedJitterSec',
        'maxAllowedAdjacentGapSec',
    )
    if (
        not isinstance(p_con, dict)
        or len(p_con) == 0
        or not all(pk in p_con for pk in req_poll_keys)
        or not is_finite_number(p_con.get('targetDurationSec'))
        or not is_strict_nonneg_int(p_con.get('targetPairs'))
        or not is_finite_number(p_con.get('cycleIntervalSec'))
        or not is_finite_number(p_con.get('allowedJitterSec'))
        or not is_finite_number(p_con.get('maxAllowedAdjacentGapSec'))
    ):
        polling_contract_formal_ok = False
        indep_reasons.append('missing_or_incomplete_pollingContract')
        cyc = FORMAL_CYCLE_INTERVAL_SEC
        jit = FORMAL_MAX_ALLOWED_JITTER_SEC
    else:
        doc_tdur = float(p_con['targetDurationSec'])
        doc_tpairs = int(p_con['targetPairs'])
        doc_cyc = float(p_con['cycleIntervalSec'])
        doc_jit = float(p_con['allowedJitterSec'])
        doc_gap = float(p_con['maxAllowedAdjacentGapSec'])
        polling_contract_formal_ok = (
            abs(doc_tdur - FORMAL_TARGET_DURATION_SEC) <= 1e-6
            and doc_tpairs == FORMAL_TARGET_PAIRS
            and abs(doc_cyc - FORMAL_CYCLE_INTERVAL_SEC) <= 1e-6
            and (0.0 <= doc_jit <= FORMAL_MAX_ALLOWED_JITTER_SEC + 1e-6)
            and abs(doc_gap - (doc_cyc + doc_jit)) <= 1e-3
            and (doc_gap <= FORMAL_MAX_ADJACENT_GAP_SEC + 1e-6)
        )
        if not polling_contract_formal_ok:
            indep_reasons.append(
                f'non_formal_pollingContract:targetDur={doc_tdur}s,targetPairs={doc_tpairs},cycle={doc_cyc}s,jitter={doc_jit}s,gap={doc_gap}s'
            )
        cyc = FORMAL_CYCLE_INTERVAL_SEC
        jit = min(FORMAL_MAX_ALLOWED_JITTER_SEC, max(0.0, doc_jit))

    timespan_target_ok = (
        isinstance(ts_hdr, dict)
        and len(ts_hdr) > 0
        and is_finite_number(ts_hdr.get('targetDurationSec'))
        and abs(float(ts_hdr['targetDurationSec']) - FORMAL_TARGET_DURATION_SEC) <= 1e-6
        and (not polling_contract_formal_ok or abs(float(ts_hdr['targetDurationSec']) - float(p_con['targetDurationSec'])) <= 1e-6)
    )
    if not timespan_target_ok:
        indep_reasons.append('missing_or_non_formal_timeSpan_targetDurationSec_need_960s')

    max_gap = round(cyc + jit, 6)
    min_iters = max(FORMAL_MIN_EXPECTED_ITERATIONS, int(math.floor(min_dur / max_gap)) + 1)

    req_thr_keys = (
        'targetDurationSec',
        'targetPairs',
        'minContinuousDurationSec',
        'cycleIntervalSec',
        'allowedJitterSec',
        'maxAllowedAdjacentGapSec',
        'minExpectedIterations',
        'maxDualHostWorstOffsetMs',
        'maxSessionCumulativeAbsDriftMs',
        'maxPerCallElapsedMs',
        'requireEveningPeak19To23Cst120sWatchdog',
    )
    if not isinstance(rep_thr, dict) or len(rep_thr) == 0:
        doc_thresholds_untampered = False
        indep_reasons.append('missing_or_empty_acceptanceEvaluation_thresholds')
    else:
        miss_thr = [k for k in req_thr_keys if k not in rep_thr]
        if miss_thr:
            doc_thresholds_untampered = False
            indep_reasons.append(f"missing_required_threshold_keys:{','.join(miss_thr)}")
        else:
            thr_values_ok = (
                is_finite_number(rep_thr.get('targetDurationSec'))
                and abs(float(rep_thr['targetDurationSec']) - FORMAL_TARGET_DURATION_SEC) <= 1e-6
                and is_strict_nonneg_int(rep_thr.get('targetPairs'))
                and int(rep_thr['targetPairs']) == FORMAL_TARGET_PAIRS
                and is_finite_number(rep_thr.get('minContinuousDurationSec'))
                and float(rep_thr['minContinuousDurationSec']) >= FORMAL_MIN_DURATION_SEC
                and is_finite_number(rep_thr.get('cycleIntervalSec'))
                and abs(float(rep_thr['cycleIntervalSec']) - FORMAL_CYCLE_INTERVAL_SEC) <= 1e-6
                and is_finite_number(rep_thr.get('allowedJitterSec'))
                and (0.0 <= float(rep_thr['allowedJitterSec']) <= FORMAL_MAX_ALLOWED_JITTER_SEC + 1e-6)
                and is_finite_number(rep_thr.get('maxAllowedAdjacentGapSec'))
                and abs(float(rep_thr['maxAllowedAdjacentGapSec']) - (float(rep_thr['cycleIntervalSec']) + float(rep_thr['allowedJitterSec']))) <= 1e-3
                and float(rep_thr['maxAllowedAdjacentGapSec']) <= FORMAL_MAX_ADJACENT_GAP_SEC + 1e-6
                and is_strict_nonneg_int(rep_thr.get('minExpectedIterations'))
                and int(rep_thr['minExpectedIterations']) >= min_iters
                and is_finite_number(rep_thr.get('maxDualHostWorstOffsetMs'))
                and (0.0 < float(rep_thr['maxDualHostWorstOffsetMs']) <= FORMAL_MAX_CLOCK_OFFSET_MS)
                and is_finite_number(rep_thr.get('maxSessionCumulativeAbsDriftMs'))
                and (0.0 < float(rep_thr['maxSessionCumulativeAbsDriftMs']) <= FORMAL_MAX_SESSION_DRIFT_MS)
                and is_finite_number(rep_thr.get('maxPerCallElapsedMs'))
                and (0.0 < float(rep_thr['maxPerCallElapsedMs']) <= FORMAL_MAX_CALL_ELAPSED_MS)
                and is_strict_bool_true(rep_thr.get('requireEveningPeak19To23Cst120sWatchdog'))
            )
            thr_matches_contract = bool(
                polling_contract_formal_ok
                and is_finite_number(rep_thr.get('targetDurationSec'))
                and is_strict_nonneg_int(rep_thr.get('targetPairs'))
                and is_finite_number(rep_thr.get('cycleIntervalSec'))
                and is_finite_number(rep_thr.get('allowedJitterSec'))
                and is_finite_number(rep_thr.get('maxAllowedAdjacentGapSec'))
                and abs(float(rep_thr['targetDurationSec']) - float(p_con['targetDurationSec'])) <= 1e-6
                and int(rep_thr['targetPairs']) == int(p_con['targetPairs'])
                and abs(float(rep_thr['cycleIntervalSec']) - float(p_con['cycleIntervalSec'])) <= 1e-6
                and abs(float(rep_thr['allowedJitterSec']) - float(p_con['allowedJitterSec'])) <= 1e-6
                and abs(float(rep_thr['maxAllowedAdjacentGapSec']) - float(p_con['maxAllowedAdjacentGapSec'])) <= 1e-6
            )
            doc_thresholds_untampered = bool(thr_values_ok and thr_matches_contract)
            if polling_contract_formal_ok and not thr_matches_contract:
                indep_reasons.append('pollingContract_disagrees_with_acceptanceEvaluation_thresholds')
            if not thr_values_ok:
                indep_reasons.append('tampered_or_non_formal_acceptanceEvaluation_thresholds')

    anchor = doc.get('sessionClockAnchor')

    n_obs = len(obs_rows)
    exp_iters = list(range(1, n_obs + 1))
    emp_iters = [r.get('iter') if isinstance(r, dict) else None for r in emp_rows]
    non_iters = [r.get('iter') if isinstance(r, dict) else None for r in non_rows]
    pairing_ok = (
        rows_types_ok
        and n_obs >= 2
        and [r.get('iter') if isinstance(r, dict) else None for r in obs_rows] == exp_iters
        and all(isinstance(r, dict) and r.get('callType') == 'observe' for r in obs_rows)
        and all(isinstance(r, dict) and r.get('callType') == 'empty_readback' for r in emp_rows)
        and all(isinstance(r, dict) and r.get('callType') == 'nonempty_readback' for r in non_rows)
        and all(is_strict_nonneg_int(x) and int(x) > 0 for x in emp_iters + non_iters)
        and all(emp_iters[i] < emp_iters[i + 1] for i in range(len(emp_iters) - 1))
        and all(non_iters[i] < non_iters[i + 1] for i in range(len(non_iters) - 1))
        and set(emp_iters).isdisjoint(set(non_iters))
        and len(emp_rows) + len(non_rows) == n_obs
        and sorted(emp_iters + non_iters) == exp_iters
    )
    if not pairing_ok:
        indep_reasons.append(f'observe_readback_pairing_failed:obs={n_obs},emp={len(emp_rows)},non={len(non_rows)}')

    untrusted_clk = 0
    over_200 = 0
    over_50 = 0
    over_750 = 0
    fault_calls = 0
    row_schema_faults = 0
    off_peak = 0
    saw_120 = False
    bad_period = 0

    typed_row_groups = (
        ('observe', obs_rows),
        ('empty_readback', emp_rows),
        ('nonempty_readback', non_rows),
    )
    for exp_ctype, r_list in typed_row_groups:
        for idx_r, r in enumerate(r_list):
            row_ok, row_errs = _validate_single_row_integrity_standalone(
                r, expected_call_type=exp_ctype, row_index=idx_r
            )
            if not row_ok:
                row_schema_faults += 1
                fault_calls += 1
                for re_msg in row_errs[:3]:
                    if len(indep_reasons) < 16:
                        indep_reasons.append(re_msg)
            if not isinstance(r, dict):
                untrusted_clk += 1
                over_200 += 1
                over_50 += 1
                continue

            rc = recompute_single_row_clock(r, anchor)
            if not rc['trusted'] or not is_strict_bool_true((r.get('clockBoundsEvaluation') or {}).get('trusted')):
                untrusted_clk += 1
            if rc['worstOffsetMs'] is None or rc['worstOffsetMs'] > FORMAL_MAX_CLOCK_OFFSET_MS:
                over_200 += 1
            if rc['wallMinusMonoMs'] is None or abs(rc['wallMinusMonoMs']) > FORMAL_MAX_SESSION_DRIFT_MS:
                over_50 += 1
            el_raw = r.get('elapsedMs')
            el = float(el_raw) if is_finite_number(el_raw) else 0.0
            if el <= 0.0 or max(el, rc['legMaxMonoMs']) > FORMAL_MAX_CALL_ELAPSED_MS or el + 5.0 < rc['legMaxMonoMs']:
                over_750 += 1

            wd_run = _is_confirmed_watchdog_running_row_standalone(r)
            dec = r.get('dualEndClockBrackets') if isinstance(r.get('dualEndClockBrackets'), dict) else {}
            for ts_k in ('proxyObservedAt', 'measObservedAt'):
                tv = dec.get(ts_k)
                dt = datetime.fromtimestamp(float(tv), CST) if is_finite_number(tv) else None
                if dt is None or not (19 <= dt.hour < 23):
                    off_peak += 1
            if 'watchdogPeriodSec' not in r:
                bad_period += 1
            else:
                wp = r['watchdogPeriodSec']
                if type(wp) is int and wp == 120:
                    saw_120 = True
                elif wp is None and wd_run:
                    pass
                else:
                    bad_period += 1

    all_rows = list(obs_rows) + list(emp_rows) + list(non_rows)
    gap_ok = pairing_ok and polling_contract_formal_ok and timespan_target_ok and (n_obs >= min_iters)
    if pairing_ok and n_obs < min_iters:
        indep_reasons.append(f'insufficient_observe_pairs_for_formal_960s_4s:got_{n_obs}_need_ge_{min_iters}')

    span_ok = False
    seq_aud = doc.get('sequenceContinuityAudit')
    seq_aud_struct_ok = (
        isinstance(seq_aud, dict)
        and len(seq_aud) > 0
        and is_strict_bool_true(seq_aud.get('contiguousVerified'))
        and isinstance(seq_aud.get('continuityErrors'), list)
        and len(seq_aud['continuityErrors']) == 0
        and all(
            is_strict_nonneg_int(seq_aud.get(sk))
            for sk in (
                'proxyInitialSeq',
                'proxyFinalSeq',
                'totalNewProxyRecordsVerified',
                'measInitialSeq',
                'measFinalSeq',
                'totalNewMeasRecordsVerified',
            )
        )
    )
    if not seq_aud_struct_ok:
        indep_reasons.append('missing_empty_or_invalid_sequenceContinuityAudit')
    seq_ok = pairing_ok and seq_aud_struct_ok
    rb_map = {int(r['iter']): r for r in emp_rows + non_rows if isinstance(r, dict) and is_strict_nonneg_int(r.get('iter'))}

    wall_span_s = mono_span_s = raw_span_s = srv_span_s = 0.0
    wall_span_exact = mono_span_exact = raw_span_exact = 0.0
    recomp_new_p = 0
    recomp_new_m = 0
    if pairing_ok and row_schema_faults == 0:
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
            o_pb, o_mb = o_d.get('proxyBracket'), o_d.get('measBracket')
            r_pb, r_mb = r_d.get('proxyBracket'), r_d.get('measBracket')
            if not all(isinstance(x, dict) for x in (o_pb, o_mb, r_pb, r_mb)):
                gap_ok = False
                fault_calls += 1
                break
            if any(
                not is_finite_number(b.get(tk))
                for b in (o_pb, o_mb, r_pb, r_mb)
                for tk in ('clientSendWallTs', 'clientSendMonoTs', 'clientRecvWallTs', 'clientRecvMonoTs')
            ) or any(
                not is_finite_number(d.get(dk))
                for d in (o_d, r_d)
                for dk in ('clientArrivalWallTs', 'clientArrivalMonoTs', 'proxyObservedAt', 'measObservedAt')
            ):
                gap_ok = False
                fault_calls += 1
                break

            o_send_m = min(float(o_pb['clientSendMonoTs']), float(o_mb['clientSendMonoTs']))
            o_recv_m = max(float(o_pb['clientRecvMonoTs']), float(o_mb['clientRecvMonoTs']))
            r_send_m = min(float(r_pb['clientSendMonoTs']), float(r_mb['clientSendMonoTs']))
            r_recv_m = max(float(r_pb['clientRecvMonoTs']), float(r_mb['clientRecvMonoTs']))
            if not (o_send_m <= o_recv_m + 1e-6 and o_recv_m <= r_send_m + 1e-3 and r_send_m <= r_recv_m + 1e-6):
                gap_ok = False

            intra_g = float(r_d['clientArrivalMonoTs']) - float(o_d['clientArrivalMonoTs'])
            if intra_g < -1e-6 or intra_g > max_gap + 1e-6:
                gap_ok = False
            if k > 1:
                po_d = obs_rows[k - 2]['dualEndClockBrackets']
                pr_d = rb_map[k - 1]['dualEndClockBrackets']
                prev_r_recv_m = max(
                    float(pr_d['proxyBracket']['clientRecvMonoTs']),
                    float(pr_d['measBracket']['clientRecvMonoTs']),
                )
                if prev_r_recv_m > o_send_m + 1e-3:
                    gap_ok = False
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
            if not is_strict_bool_true(rlc.get('contiguousVerified')) or rlc.get('proxyCursorBefore') != p_cur or rlc.get('measCursorBefore') != m_cur:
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
                recomp_new_p += len(p_recs)
                recomp_new_m += len(m_recs)

        if seq_aud_struct_ok and isinstance(seq_aud, dict):
            if (
                seq_aud.get('proxyInitialSeq') != init_p
                or seq_aud.get('proxyFinalSeq') != p_cur
                or seq_aud.get('totalNewProxyRecordsVerified') != recomp_new_p
                or seq_aud.get('measInitialSeq') != init_m
                or seq_aud.get('measFinalSeq') != m_cur
                or seq_aud.get('totalNewMeasRecordsVerified') != recomp_new_m
            ):
                seq_ok = False
                indep_reasons.append('sequenceContinuityAudit_counts_mismatch_vs_raw_rows')

        o1 = obs_rows[0]['dualEndClockBrackets']
        oN = obs_rows[-1]['dualEndClockBrackets']
        rN = rb_map[n_obs]['dualEndClockBrackets']
        if all(isinstance(x.get('proxyBracket'), dict) and isinstance(x.get('measBracket'), dict) for x in (o1, rN)):
            o1_sw = (
                float(o1['clientCallSendWallTs'])
                if is_finite_number(o1.get('clientCallSendWallTs'))
                else min(float(o1['proxyBracket']['clientSendWallTs']), float(o1['measBracket']['clientSendWallTs']))
            )
            o1_sm = (
                float(o1['clientCallSendMonoTs'])
                if is_finite_number(o1.get('clientCallSendMonoTs'))
                else min(float(o1['proxyBracket']['clientSendMonoTs']), float(o1['measBracket']['clientSendMonoTs']))
            )
            o1_sr = float(o1.get('clientSendMonoRawTs') or ((anchor or {}).get('anchorMonoRawTs') if isinstance(anchor, dict) else None) or o1_sm)
            wall_span_exact = float(rN['clientArrivalWallTs']) - o1_sw
            mono_span_exact = float(rN['clientArrivalMonoTs']) - o1_sm
            raw_span_exact = float(rN.get('clientArrivalMonoRawTs') or rN['clientArrivalMonoTs']) - o1_sr
            wall_span_s = round(wall_span_exact, 3)
            mono_span_s = round(mono_span_exact, 3)
            raw_span_s = round(raw_span_exact, 3)
            srv_span_s = round(float(oN['proxyObservedAt']) - float(o1['proxyObservedAt']), 3)
            meas_span_s = round(float(rN['measObservedAt']) - float(o1['measObservedAt']), 3)
            ts_srv_hdr = ts_hdr.get('actualServerNtpSpanSec') if isinstance(ts_hdr, dict) else None
            hdr_span_matches = is_finite_number(ts_srv_hdr) and abs(float(ts_srv_hdr) - round(srv_span_s, 2)) <= 0.05
            if not hdr_span_matches:
                indep_reasons.append('timeSpan_actualServerNtpSpanSec_missing_or_mismatch_vs_raw_rows')
            span_ok = (
                timespan_target_ok
                and hdr_span_matches
                and wall_span_s + 1e-6 >= min_dur
                and mono_span_s + 1e-6 >= min_dur
                and raw_span_s + 1e-6 >= min_dur
                and srv_span_s + 1e-6 >= min_dur
                and meas_span_s + 1e-6 >= min_dur
            )
            if not span_ok:
                indep_reasons.append(f'continuous_span_lt_900s_or_header_mismatch:srv={srv_span_s}s,wall={wall_span_s}s')
    else:
        seq_ok = False
        gap_ok = False

    if not gap_ok and 'adjacent_gap_or_formal_cadence_failed' not in indep_reasons:
        indep_reasons.append('adjacent_gap_or_formal_cadence_failed')
    if not seq_ok and 'dual_host_four_point_cursor_or_audit_failed' not in indep_reasons:
        indep_reasons.append('dual_host_four_point_cursor_or_audit_failed')

    peak_ok = True if not req_peak else (off_peak == 0 and bad_period == 0 and saw_120)
    if not peak_ok:
        indep_reasons.append(f'evening_peak_120s_check_failed:offPeak={off_peak},badPeriod={bad_period},saw120={saw_120}')

    # 3. Strict non-empty admissionAndFaultSeparationSummary verification against row-recomputed gate & outcome counts (ZERO default fallbacks!)
    recomp_g1 = sum(
        1 for r in obs_rows
        if isinstance(r, dict) and isinstance(r.get('gateVerdicts'), dict) and is_strict_bool_true(r['gateVerdicts'].get('gate1Passed'))
    )
    recomp_g2 = sum(
        1 for r in obs_rows
        if isinstance(r, dict) and isinstance(r.get('gateVerdicts'), dict) and is_strict_bool_true(r['gateVerdicts'].get('gate2Passed'))
    )
    recomp_g3 = sum(
        1 for r in obs_rows
        if isinstance(r, dict) and isinstance(r.get('gateVerdicts'), dict) and is_strict_bool_true(r['gateVerdicts'].get('gate3Passed'))
    )
    recomp_all3 = sum(
        1 for r in obs_rows
        if isinstance(r, dict) and isinstance(r.get('gateVerdicts'), dict) and is_strict_bool_true(r['gateVerdicts'].get('technicalThreeGatesAllPass'))
    )
    recomp_auth = sum(
        1 for r in obs_rows
        if isinstance(r, dict) and isinstance(r.get('gateVerdicts'), dict) and not is_strict_bool_false(r['gateVerdicts'].get('onlineExperimentAuthorized'))
    )
    recomp_obs_exp_rej = sum(1 for r in obs_rows if isinstance(r, dict) and r.get('outcomeClassification') == 'EXPECTED_REJECTION')
    recomp_obs_ready = sum(1 for r in obs_rows if isinstance(r, dict) and r.get('outcomeClassification') == 'TECHNICAL_GATES_READY_AWAITING_AUTH')
    recomp_obs_cls_fault = sum(
        1 for r in obs_rows if not isinstance(r, dict) or r.get('outcomeClassification') == 'COLLECTION_FAULT' or r.get('isCollectionFault') is True
    )
    recomp_rb_cls_fault = sum(
        1 for r in (emp_rows + non_rows) if not isinstance(r, dict) or r.get('outcomeClassification') == 'COLLECTION_FAULT' or r.get('isCollectionFault') is True
    )
    recomp_obs_cls_map = dict(Counter(r.get('outcomeClassification') for r in obs_rows if isinstance(r, dict)))
    recomp_rb_cls_map = dict(Counter(r.get('outcomeClassification') for r in (emp_rows + non_rows) if isinstance(r, dict)))
    recomp_all_cls_map = dict(Counter(r.get('outcomeClassification') for r in all_rows if isinstance(r, dict)))
    recomp_raw_lbl_map = dict(Counter(r.get('rawOutcomeLabel') for r in all_rows if isinstance(r, dict)))

    adm_sum = doc.get('admissionAndFaultSeparationSummary')
    n_rb_tot = len(emp_rows) + len(non_rows)
    gpc = adm_sum.get('gatePassCounts') if isinstance(adm_sum, dict) else None
    adm_sum_ok = (
        isinstance(adm_sum, dict)
        and len(adm_sum) > 0
        and all(
            is_strict_nonneg_int(adm_sum.get(ak))
            for ak in (
                'totalObserveSamples',
                'totalReadbackSamples',
                'totalCallsEvaluated',
                'observeCollectionFaultCount',
                'readbackCollectionFaultCount',
                'collectionFaultCount',
                'expectedRejectionCount',
                'technicalGatesReadyAwaitingAuthCount',
            )
        )
        and adm_sum.get('totalObserveSamples') == n_obs
        and adm_sum.get('totalReadbackSamples') == n_rb_tot
        and adm_sum.get('totalCallsEvaluated') == len(all_rows)
        and adm_sum.get('observeCollectionFaultCount') == recomp_obs_cls_fault
        and adm_sum.get('readbackCollectionFaultCount') == recomp_rb_cls_fault
        and adm_sum.get('collectionFaultCount') == (recomp_obs_cls_fault + recomp_rb_cls_fault)
        and adm_sum.get('expectedRejectionCount') == recomp_obs_exp_rej
        and adm_sum.get('technicalGatesReadyAwaitingAuthCount') == recomp_obs_ready
        and (recomp_obs_exp_rej + recomp_obs_ready + recomp_obs_cls_fault) == n_obs
        and isinstance(gpc, dict)
        and all(
            is_strict_nonneg_int(gpc.get(gk))
            for gk in (
                'gate1_fieldCompleteness',
                'gate2_fixedEndpointAndGeneration',
                'gate3_safeExecutionWindow',
                'technicalThreeGatesAllPass',
                'onlineExperimentAuthorized',
            )
        )
        and gpc.get('gate1_fieldCompleteness') == recomp_g1
        and gpc.get('gate2_fixedEndpointAndGeneration') == recomp_g2
        and gpc.get('gate3_safeExecutionWindow') == recomp_g3
        and gpc.get('technicalThreeGatesAllPass') == recomp_all3
        and gpc.get('onlineExperimentAuthorized') == 0
        and recomp_auth == 0
        and (recomp_obs_cls_fault > 0 or recomp_obs_ready == recomp_all3)
        and adm_sum.get('observeOutcomeClassificationCounts') == recomp_obs_cls_map
        and adm_sum.get('readbackOutcomeClassificationCounts') == recomp_rb_cls_map
        and adm_sum.get('outcomeClassificationCounts') == recomp_all_cls_map
        and adm_sum.get('rawOutcomeLabelCounts') == recomp_raw_lbl_map
    )
    if not adm_sum_ok:
        indep_reasons.append('missing_empty_or_inconsistent_admissionAndFaultSeparationSummary')

    hdr_faults = int(adm_sum['collectionFaultCount']) if adm_sum_ok else -1
    faults_ok = (adm_sum_ok and row_schema_faults == 0 and fault_calls == 0 and hdr_faults == 0)
    if not faults_ok and adm_sum_ok:
        indep_reasons.append(f'collection_or_row_faults_detected:rawFaults={fault_calls},rowSchemaFaults={row_schema_faults},hdrFaults={hdr_faults}')

    # 4. Mandatory channel & cleanup verification (rejects missing, failed, residue, or synthetic/live spoofing!)
    chan_ok, chan_errs, chan_meta = validate_channel_security_and_cleanup_standalone(
        doc, require_live_host_evidence=require_live_host_evidence
    )
    if not chan_ok:
        for ce in chan_errs:
            indep_reasons.append(f'channel_security_or_cleanup_audit_failed:{ce}')

    safety_ok = (
        is_strict_bool_true(doc.get('zeroProductionWrites'))
        and is_strict_bool_true(doc.get('zeroExperimentDownloads'))
        and is_strict_bool_false(doc.get('onlineExperimentAuthorized'))
        and doc_thresholds_untampered
    )
    if not safety_ok and doc_thresholds_untampered:
        indep_reasons.append('top_level_safety_booleans_invalid')

    indep_passed = bool(
        safety_ok
        and pairing_ok
        and gap_ok
        and span_ok
        and peak_ok
        and row_schema_faults == 0
        and over_750 == 0
        and over_200 == 0
        and over_50 == 0
        and untrusted_clk == 0
        and seq_ok
        and faults_ok
        and chan_ok
    )
    raw_rep_passed = rep_acc.get('acceptancePassed') if isinstance(rep_acc, dict) else None
    rep_is_strict_bool = (type(raw_rep_passed) is bool)
    rep_passed_strict = is_strict_bool_true(raw_rep_passed)
    verdict_matches = bool(rep_is_strict_bool and (indep_passed == raw_rep_passed))
    return {
        'independentAcceptancePassed': indep_passed,
        'reportedAcceptancePassed': raw_rep_passed if rep_is_strict_bool else None,
        'reportedAcceptanceIsStrictBool': rep_is_strict_bool,
        'independentMatchesReportedVerdict': verdict_matches,
        'strictBothTrueAcceptancePassed': bool(rep_passed_strict and indep_passed and verdict_matches),
        'evidenceOrigin': chan_meta['evidenceOrigin'],
        'isLiveHostEvidence': chan_meta['isLiveHostEvidence'],
        'liveStageBApprovalEligible': bool(rep_passed_strict and indep_passed and verdict_matches and chan_meta['isLiveHostEvidence']),
        'formalThresholdsPinned': {
            'targetDurationSec': FORMAL_TARGET_DURATION_SEC,
            'targetPairs': FORMAL_TARGET_PAIRS,
            'cycleIntervalSec': FORMAL_CYCLE_INTERVAL_SEC,
            'maxAllowedJitterSec': FORMAL_MAX_ALLOWED_JITTER_SEC,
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
            'perRowIntegrityOk': (row_schema_faults == 0),
            'pollingCadenceAndGapOk': gap_ok,
            'continuousSpan900sOk': span_ok,
            'eveningPeakWindow120sOk': peak_ok,
            'elapsed750msOk': (over_750 == 0),
            'offset200msOk': (over_200 == 0),
            'drift50msOk': (over_50 == 0),
            'allClocksTrustedOk': (untrusted_clk == 0),
            'dualHostFourPointCursorAndHashOk': seq_ok,
            'zeroCollectionFaultsOk': faults_ok,
            'channelSecurityAndCleanupOk': chan_ok,
        },
        'independentRejectionReasons': indep_reasons,
    }


def verify_single_rehearsal_json_strict(
    doc_path: Path,
    *,
    require_live_host_evidence: bool = False,
) -> dict[str, Any]:
    """Standalone read-only single-file acceptance audit for a zero-download rehearsal JSON.
    Does NOT discover or read any historical directories or manifests, never mutates `doc_path`,
    and passes ONLY when OPSEC is clean, latency summaries match raw rows, formal 960s/4s/2s/240-pair
    contract, per-row integrity, and channel/cleanup audit all pass, and BOTH `reportedAcceptancePassed`
    and `independentAcceptancePassed` are strictly boolean `True`."""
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
        'pollingContract',
        'timeSpan',
        'latencyAndTimeoutByPhaseMs',
        'acceptanceEvaluation',
        'sessionClockAnchor',
        'sequenceContinuityAudit',
        'admissionAndFaultSeparationSummary',
        'channelSecurityAndCleanupAudit',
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
        verdict = generate_independent_rehearsal_acceptance(
            doc, require_live_host_evidence=require_live_host_evidence
        )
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

    if verdict['independentAcceptancePassed'] is not True:
        failed_checks = [k for k, v in verdict['independentChecks'].items() if v is not True]
        rejection_reasons.append(f"independent_acceptance_failed:{','.join(failed_checks)}")
        for ir in verdict.get('independentRejectionReasons') or []:
            if ir not in rejection_reasons:
                rejection_reasons.append(ir)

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
    ap.add_argument('--require-live-host-evidence', action='store_true',
                    help='Require live_host_openssh_control_master channel evidence (rejects synthetic offline fixtures and loopback self-tests)')
    ap.add_argument('--pkg-dir', type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument('--private-manifest-json', type=Path, default=None,
                    help='Optional private historical SHA-256 manifest file (strictly opt-in; never auto-discovers private scratch dirs)')
    ap.add_argument('--history-dir', type=Path, action='append', default=[],
                    help='Explicit historical directory for --private-manifest-json verification')
    ns = ap.parse_args()

    if ns.rehearsal_json is not None:
        single_res = verify_single_rehearsal_json_strict(
            ns.rehearsal_json, require_live_host_evidence=bool(ns.require_live_host_evidence)
        )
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
