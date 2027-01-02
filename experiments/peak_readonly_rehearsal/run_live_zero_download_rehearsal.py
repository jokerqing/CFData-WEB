#!/usr/bin/env -S python3 -B
"""Read-only zero-download continuous rehearsal, four-point dual-host ledger cursor verifier,
hard-fixed evening-peak >= 900 s formal acceptance evaluator, and offline-rehearsable
local-measurement + host-identity-verified constrained-proxy channel launcher (`v4_rev4`).

Key `v4_rev4` improvements over `v4_rev3`:
1) P0 Dual-host 4-point ledger cursor & snapshot boundary verification on BOTH `proxy` and `measurement`:
   - Checks `(startCursor, observeSeq, readbackSnapshotSeq, cursorAfter)` independently on each host every round:
     `startCursor <= observeSeq <= readbackSnapshotSeq`, recomputed end cursor from contiguous hash-verified
     records `== readbackSnapshotSeq == cursorAfter`, and on empty readback for that host all four MUST be equal
     (`startCursor == observeSeq == readbackSnapshotSeq == cursorAfter`).
   - Rejects ambiguous concurrent-append snapshot boundaries (`SnapshotConsistent is False`), never substitutes
     old cursors or `0` for missing/`None` values, rejects `880 -> 879` rollback, `observe=881 / readback=880`
     lag, non-empty readback missing tail, and measurement-side rollback, while preserving legitimate concurrent
     append positive cases.
2) P0 Hard-fixed formal `>= 900.0 s` + evening-peak (`19:00-23:00 CST`, `120 s` watchdog) acceptance:
   - `evaluate_rehearsal_acceptance` and `out_doc['acceptanceEvaluation']` ALWAYS enforce `>= 900.0 s` and
     evening-peak `120 s` unconditionally. Short self-test thresholds are strictly isolated to a separate
     `selfTestOnlyEvaluation` block (`isFormalAcceptance=False`) and can never lower formal acceptance.
3) Execution-endpoint launcher security & filesystem hardening (`ManagedReadOnlyHybridChannel`):
   - Default hybrid mode reads measurement state locally read-only on `Host-Meas-DockerHost` and queries proxy
     state over a host-identity-verified (`StrictHostKeyChecking=yes` + pinned `UserKnownHostsFile`) constrained
     read-only channel.
   - Never copies private key files, never disables host-key checking, verifies `/dev/shm` (`tmpfs`) via
     `/proc/mounts` (rejecting `ext4` `/tmp`), and guarantees deterministic mux + `tmpfs` cleanup on interruption.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from typing import Any, Callable

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.dont_write_bytecode = True

COLLECTOR_BUNDLE_VERSION = 'v4_rev5_20270102'
REV5_DIR = Path(__file__).resolve().parent
REV4_DIR = REV5_DIR


def resolve_production_libexec_dir(explicit_dir: str | Path | None = None) -> Path:
    """Resolve the read-only production module directory (`cf_busy.py`, `cf_controlled_probe.py`)
    using explicit search priority:
      1. `explicit_dir` or `CF_V4_PROD_LIBEXEC_DIR` environment variable;
      2. `/usr/local/libexec` (standard `Host-Meas-DockerHost` location);
      3. `/usr/local/sbin` (standard `Host-Proxy-CT` location);
      4. Repository `<repo_root>/ops/haproxy` ONLY when `CF_V4_DISABLE_SCRATCH_FALLBACK != '1'`."""
    env_override = str(explicit_dir or os.environ.get('CF_V4_PROD_LIBEXEC_DIR') or '').strip()
    if env_override:
        return Path(env_override).resolve()
    for sys_cand in (Path('/usr/local/libexec'), Path('/usr/local/sbin')):
        if (sys_cand / 'cf_busy.py').is_file() and (sys_cand / 'cf_controlled_probe.py').is_file():
            return sys_cand
    if os.environ.get('CF_V4_DISABLE_SCRATCH_FALLBACK', '').strip() != '1':
        repo_haproxy = REV5_DIR.parents[1] / 'ops' / 'haproxy'
        if (repo_haproxy / 'cf_busy.py').is_file() and (repo_haproxy / 'cf_controlled_probe.py').is_file():
            return repo_haproxy
    return Path('/usr/local/libexec')


PROD_LIBEXEC_DIR = resolve_production_libexec_dir()
ACTIVE_MODULE_SEARCH_PATHS: list[str] = []
for _p in (str(REV5_DIR), str(PROD_LIBEXEC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
    ACTIVE_MODULE_SEARCH_PATHS.append(_p)

import readonly_route_admission_adapter as rev5  # noqa: E402
rev4 = rev5

_ok_bundle, _rsn_bundle, BUNDLE_VERIFICATION_META = rev5.verify_minimal_execution_bundle(
    collector_dir=REV5_DIR,
    prod_libexec_dir=PROD_LIBEXEC_DIR,
    collector_script_name=Path(__file__).name,
)
if not _ok_bundle:
    raise RuntimeError(f'MINIMAL_EXECUTION_BUNDLE_VERIFICATION_FAILED:{_rsn_bundle}')

import cf_busy  # noqa: E402
import cf_controlled_probe  # noqa: E402
import reuse_experiment_coordinator as v3_rec  # noqa: E402

CST = timezone(timedelta(hours=8))
_RAW_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# Immutable formal acceptance constants (NEVER overridden by CLI flags or untrusted document fields!)
FORMAL_TARGET_DURATION_SEC: float = 960.0
FORMAL_MIN_CONTINUOUS_DURATION_SEC: float = 900.0
FORMAL_CYCLE_INTERVAL_SEC: float = 4.0
FORMAL_MAX_ALLOWED_JITTER_SEC: float = 2.0
FORMAL_MAX_ADJACENT_GAP_SEC: float = 6.0
FORMAL_TARGET_PAIRS: int = 240
FORMAL_MIN_EXPECTED_ITERATIONS: int = 151
FORMAL_MAX_CLOCK_OFFSET_MS: float = 200.0
FORMAL_MAX_SESSION_DRIFT_MS: float = 50.0
FORMAL_MAX_CALL_ELAPSED_MS: float = 750.0
FORMAL_REQUIRE_EVENING_PEAK_120S: bool = True

TIMING_SOURCES_SPEC: dict[str, str] = {
    'clientWallClockSource': 'python3 time.time (CLOCK_REALTIME, unshifted)',
    'clientMonoClockSource': 'python3 time.monotonic (CLOCK_MONOTONIC, kernel NTP adjtimex)',
    'clientMonoRawClockSource': 'python3 time.clock_gettime(CLOCK_MONOTONIC_RAW, hardware unadjusted)',
    'remoteShellEnterClockSource': 'POSIX sh date +%s.%6N / constrained responder entry wall clock',
    'remotePythonClockSource': 'host python3 time.time (CLOCK_REALTIME) + time.monotonic (CLOCK_MONOTONIC)',
}

REQUIRED_ROW_KEYS: tuple[str, ...] = (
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


def is_strict_bool(val: Any) -> bool:
    return type(val) is bool


def is_strict_bool_false(val: Any) -> bool:
    return type(val) is bool and val is False


def is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def is_strict_bool_true(val: Any) -> bool:
    """Return True ONLY when `val` is explicitly boolean `True`."""
    return type(val) is bool and val is True


def is_strict_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _fmt_cst(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), CST).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


def _is_evening_peak_cst(ts: float | None) -> bool:
    if ts is None or isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(float(ts)):
        return False
    dt = datetime.fromtimestamp(float(ts), CST)
    return 19 <= dt.hour < 23


def default_allowed_jitter_sec(cycle_interval_sec: float) -> float:
    return round(max(2.0, 0.5 * float(cycle_interval_sec)), 3)


def summarize_latency_ms(vals: list[float]) -> dict[str, Any]:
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
    xs = sorted(float(v) for v in vals)
    n = len(xs)
    p50 = v3_rec.quantile_linear(xs, 0.50)
    p95_lin = v3_rec.quantile_linear(xs, 0.95)
    idx_ord = min(n - 1, max(0, int(math.ceil(0.95 * n)) - 1))
    return {
        'n': n,
        'minMs': round(xs[0], 2),
        'p50Ms': round(float(p50), 2) if p50 is not None else None,
        'p95OrderStatMs': round(xs[idx_ord], 2),
        'p95InclusiveLinearMs': round(float(p95_lin), 2) if p95_lin is not None else None,
        'maxMs': round(xs[-1], 2),
        'over750Count': sum(1 for v in xs if v > 750.0),
    }


def assert_desensitized_output(txt: str) -> None:
    for m in _RAW_IPV4_RE.finditer(txt):
        tok = m.group(0)
        if tok != '127.0.0.1':
            raise AssertionError(f'OPSEC violation: raw IPv4 detected in output: {tok}')
    if re.search(r'(?i)(?:[a-z]:[\\/]|/mnt/[a-z]/)users[\\/]', txt):
        raise AssertionError('OPSEC violation: host user path detected in output')
    low = txt.lower()
    for bad in ('ed25519', 'askpass', 'private_key', 'password'):
        if bad in low:
            raise AssertionError(f'OPSEC violation: sensitive token in output: {bad}')


def _recompute_v3_ledger_record_hash(rec: dict[str, Any]) -> bool:
    r_hash = str(rec.get('recordHash') or '')
    if not r_hash:
        return False
    if hasattr(cf_busy, 'compute_ledger_record_hash'):
        try:
            return str(cf_busy.compute_ledger_record_hash(rec)) == r_hash
        except Exception:
            return False
    return False


def _extract_canonical_sanitized_record(r: dict[str, Any]) -> dict[str, Any]:
    seq_v = r.get('seq')
    return {
        'seq': seq_v if is_strict_nonneg_int(seq_v) else -1,
        'prevHash': str(r.get('prevHash') or ''),
        'recordHash': str(r.get('recordHash') or ''),
        'hostScope': str(r.get('hostScope') or ''),
        'category': str(r.get('category') or ''),
        'roundIndex': int(r.get('roundIndex') or 0),
        'taskStartTs': r.get('taskStartTs'),
        'taskEndTs': r.get('taskEndTs'),
        'requestedBytes': int(r.get('requestedBytes') or 0),
        'receivedBytes': int(r.get('receivedBytes') or 0),
        'httpStatus': int(r.get('httpStatus') or 0),
        'exitCode': int(r.get('exitCode') or 0),
        'status': str(r.get('status') or ''),
        'anonEndpoint': str(r.get('anonEndpoint') or 'EP-none'),
        'anonGen': str(r.get('anonGen') or 'G-00000000'),
    }


def verify_contiguous_batch(
    records: list[dict[str, Any]],
    prev_cursor: int,
    prev_tail_hash: str | None,
) -> tuple[bool, str, int, str | None, list[dict[str, Any]]]:
    """Verify `--since-seq` returned contiguous `seq == prev_cursor + 1 .. prev_cursor + len(records)`
    with intact `prevHash` linkage and recomputed `recordHash` integrity (never substituting 0 for bad seq)."""
    if not is_strict_nonneg_int(prev_cursor):
        return False, 'invalid_prev_cursor', -1, prev_tail_hash, []
    if not records:
        return True, 'empty', prev_cursor, prev_tail_hash, []
    if any(not isinstance(r, dict) or not is_strict_nonneg_int(r.get('seq')) or int(r['seq']) <= 0 for r in records):
        return False, 'record_missing_or_invalid_positive_seq', prev_cursor, prev_tail_hash, []
    ordered = sorted(records, key=lambda r: int(r['seq']))
    cur_seq = prev_cursor
    cur_hash = prev_tail_hash
    summaries: list[dict[str, Any]] = []
    for r in ordered:
        r_seq = int(r['seq'])
        if r_seq != cur_seq + 1:
            return False, f'seq_gap_or_dup:expected_{cur_seq + 1}_got_{r_seq}', cur_seq, cur_hash, summaries
        r_hash = str(r.get('recordHash') or '')
        r_prev = str(r.get('prevHash') or '')
        if not r_hash:
            return False, f'missing_recordHash_at_seq_{r_seq}', cur_seq, cur_hash, summaries
        if cur_hash is not None and r_prev != cur_hash:
            return False, f'hash_chain_break_at_seq_{r_seq}', cur_seq, cur_hash, summaries
        canon_rec = _extract_canonical_sanitized_record(r)
        if not _recompute_v3_ledger_record_hash(canon_rec):
            return False, f'record_hash_recompute_mismatch_at_seq_{r_seq}', cur_seq, cur_hash, summaries
        canon_rec['recordHashRecomputedOk'] = True
        summaries.append(canon_rec)
        cur_seq = r_seq
        cur_hash = r_hash
    return True, 'contiguous_and_recomputed_ok', cur_seq, cur_hash, summaries


def verify_round_host_four_point_cursor(
    *,
    host_scope: str,
    start_cursor: Any,
    observe_seq: Any,
    readback_snapshot_seq: Any,
    new_records: list[dict[str, Any]],
    prev_tail_hash: str | None,
    obs_snapshot_consistent: Any = None,
    rb_snapshot_consistent: Any = None,
    reported_cursor_after: Any = _SENTINEL_UNSET if '_SENTINEL_UNSET' in globals() else None,
    check_reported_cursor_after: bool = False,
) -> dict[str, Any]:
    """Enforce the 4-point dual-host cursor & concurrent-append snapshot boundary law for `host_scope`:
      1. Snapshot boundary on both `observe` and `readback` must be unambiguous (`SnapshotConsistent is not False`).
      2. `start_cursor`, `observe_seq`, `readback_snapshot_seq` (and `reported_cursor_after` when re-verifying)
         must all be strict non-negative integers (`isinstance(x, int) and not isinstance(x, bool) and x >= 0`),
         NEVER substituting old cursors for missing/`None` or zero values.
      3. `start_cursor <= observe_seq <= readback_snapshot_seq`.
      4. Recomputed end cursor from `new_records` (`start_cursor + len(new_records)` with contiguous `seq` and
         recomputed `recordHash`/`prevHash`) MUST equal `readback_snapshot_seq` (and `reported_cursor_after`).
      5. When `len(new_records) == 0` (empty readback for this host), all four MUST be equal:
         `start_cursor == observe_seq == readback_snapshot_seq == cursor_after`.
    """
    if not is_strict_bool_true(obs_snapshot_consistent):
        return {
            'ok': False,
            'reason': f'{host_scope}_observe_snapshot_consistency_not_strict_true',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }
    if not is_strict_bool_true(rb_snapshot_consistent):
        return {
            'ok': False,
            'reason': f'{host_scope}_readback_snapshot_consistency_not_strict_true',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }

    if not is_strict_nonneg_int(start_cursor):
        return {
            'ok': False,
            'reason': f'{host_scope}_missing_or_invalid_start_cursor',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }
    if not is_strict_nonneg_int(observe_seq):
        return {
            'ok': False,
            'reason': f'{host_scope}_missing_or_invalid_observe_seq',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }
    if not is_strict_nonneg_int(readback_snapshot_seq):
        return {
            'ok': False,
            'reason': f'{host_scope}_missing_or_invalid_readback_snapshot_seq',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }
    if check_reported_cursor_after and not is_strict_nonneg_int(reported_cursor_after):
        return {
            'ok': False,
            'reason': f'{host_scope}_missing_or_invalid_cursor_after',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }

    c0 = int(start_cursor)
    obs_s = int(observe_seq)
    rb_s = int(readback_snapshot_seq)

    if obs_s < c0:
        return {
            'ok': False,
            'reason': f'{host_scope}_observe_seq_rollback:start={c0}>observe={obs_s}',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }
    if rb_s < obs_s:
        return {
            'ok': False,
            'reason': f'{host_scope}_readback_snapshot_behind_observe:observe={obs_s}>readback={rb_s}',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }

    if not isinstance(new_records, list):
        return {
            'ok': False,
            'reason': f'{host_scope}_new_records_not_list',
            'recomputedEndCursor': None,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }

    if len(new_records) == 0:
        recomp_end = c0
        if not (c0 == obs_s == rb_s == recomp_end):
            return {
                'ok': False,
                'reason': f'{host_scope}_empty_readback_four_point_mismatch:start={c0},obs={obs_s},rbSnap={rb_s},recomp={recomp_end}',
                'recomputedEndCursor': recomp_end,
                'newTailHash': prev_tail_hash,
                'verifiedSummaries': [],
            }
        if check_reported_cursor_after and int(reported_cursor_after) != rb_s:
            return {
                'ok': False,
                'reason': f'{host_scope}_empty_readback_cursor_after_mismatch:after={reported_cursor_after},rbSnap={rb_s}',
                'recomputedEndCursor': recomp_end,
                'newTailHash': prev_tail_hash,
                'verifiedSummaries': [],
            }
        return {
            'ok': True,
            'reason': 'empty_four_equal_ok',
            'recomputedEndCursor': recomp_end,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': [],
        }

    ok_b, rsn_b, recomp_end, new_hash, summaries = verify_contiguous_batch(new_records, c0, prev_tail_hash)
    if not ok_b:
        return {
            'ok': False,
            'reason': f'{host_scope}_nonempty_batch_invalid:{rsn_b}',
            'recomputedEndCursor': recomp_end,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': summaries,
        }
    if recomp_end != rb_s:
        kind = 'missing_tail' if recomp_end < rb_s else 'overshot_unclosed_snapshot_boundary'
        return {
            'ok': False,
            'reason': f'{host_scope}_recomputed_end_{recomp_end}_ne_readback_snapshot_{rb_s}_{kind}',
            'recomputedEndCursor': recomp_end,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': summaries,
        }
    if check_reported_cursor_after and int(reported_cursor_after) != rb_s:
        return {
            'ok': False,
            'reason': f'{host_scope}_nonempty_cursor_after_{reported_cursor_after}_ne_snapshot_{rb_s}',
            'recomputedEndCursor': recomp_end,
            'newTailHash': prev_tail_hash,
            'verifiedSummaries': summaries,
        }
    return {
        'ok': True,
        'reason': 'nonempty_four_point_and_hash_ok',
        'recomputedEndCursor': recomp_end,
        'newTailHash': new_hash,
        'verifiedSummaries': summaries,
    }


def _sanitize_bracket(brk: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(brk, dict):
        return None
    out: dict[str, Any] = {}
    for k in (
        'clientSendWallTs',
        'clientSendMonoTs',
        'remoteEnterWallTs',
        'remotePyStartWallTs',
        'remoteExitWallTs',
        'remotePyMonoSec',
        'clientRecvWallTs',
        'clientRecvMonoTs',
    ):
        v = brk.get(k)
        out[k] = round(float(v), 6) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    return out


def _is_wd_tick_in_progress_from_row(row: dict[str, Any]) -> bool:
    tss = row.get('timerSubStates') if isinstance(row.get('timerSubStates'), dict) else {}
    wd_t = tss.get('cf-haproxy-watchdog.timer') if isinstance(tss, dict) else None
    wd_s = tss.get('cf-haproxy-watchdog.service') if isinstance(tss, dict) else None
    if not isinstance(wd_t, dict) or not is_strict_bool_true(wd_t.get('active')):
        return False
    return bool(
        is_strict_bool_true(row.get('watchdogActive'))
        or wd_t.get('subState') == 'running'
        or (isinstance(wd_s, dict) and wd_s.get('activeState') in ('activating', 'active', 'deactivating'))
    )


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


def _is_synthetic_rehearsal_declaration(report_doc: dict[str, Any]) -> bool:
    mode_l = str(report_doc.get('modeLabel') or '').strip().lower()
    cli_l = str(report_doc.get('executionClientAndSshMethod') or '').strip().lower()
    if 'dedicated-identity host-verified' in cli_l or 'live_host' in mode_l:
        return False
    synth_tokens = ('synthetic', 'offline', 'isolated', 'fixture', 'cli_verify', 'simulated', 'selftest')
    return any(tok in mode_l or tok in cli_l for tok in synth_tokens)


def build_synthetic_fixture_channel_audit() -> dict[str, Any]:
    return {
        'evidenceOrigin': 'synthetic_offline_fixture',
        'isLiveHostEvidence': False,
        'substitutesLiveHostAcceptance': False,
        'securityVerification': {
            'channelMode': 'synthetic_in_process_fixture_no_ssh',
            'strictHostKeyChecking': 'not_applicable_synthetic_fixture',
            'privateKeyCopied': False,
            'defaultIdentityFallbackDisabled': True,
        },
        'cleanupVerification': {
            'ok': True,
            'cleanupState': 'verified_complete',
            'verifiedComplete': True,
            'cleanupAttempts': 1,
            'channelMode': 'synthetic_in_process_fixture_no_ssh',
            'cleanedUp': True,
            'muxExitInvoked': False,
            'muxExitTimedOut': False,
            'muxExitReturnCode': None,
            'muxMasterPidRecorded': None,
            'muxMasterIdentityVerified': None,
            'muxMasterPidTerminated': None,
            'controlSocketRemoved': True,
            'runtimeTmpfsDirRemoved': True,
            'zeroKeyFilesEverCreatedInTmpfs': True,
            'failureReasons': [],
            'diagnostics': [],
        },
    }


def validate_channel_security_and_cleanup_audit(
    report_doc: dict[str, Any],
    *,
    require_live_host_evidence: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly validate `channelSecurityAndCleanupAudit` presence, schema, self-consistency, zero residue,
    and explicit distinction between synthetic offline fixtures and live OpenSSH ControlMaster evidence."""
    errs: list[str] = []
    ch_aud = report_doc.get('channelSecurityAndCleanupAudit')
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

    # Strict cleanup invariants across ALL modes (zero failure, zero socket/dir/key residue)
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
        if not _is_synthetic_rehearsal_declaration(report_doc):
            errs.append('live_rehearsal_declaration_cannot_use_synthetic_offline_fixture_channel_audit')
    elif origin in ('loopback_openssh_control_master_selftest', 'live_host_openssh_control_master'):
        expect_live = (origin == 'live_host_openssh_control_master')
        if is_live is not expect_live:
            errs.append(f'channel_isLiveHostEvidence_inconsistent_with_origin:{origin}')
        if sub_live is not expect_live:
            errs.append(f'channel_substitutesLiveHostAcceptance_inconsistent_with_origin:{origin}')
        if expect_live and _is_synthetic_rehearsal_declaration(report_doc):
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
            list(report_doc.get('observeRows') or [])
            + list(report_doc.get('emptyReadbackRows') or [])
            + list(report_doc.get('nonemptyReadbackRows') or [])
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


def _verify_row_reclassification_legitimacy(row: dict[str, Any]) -> tuple[bool, str]:
    if not is_strict_bool_false(row.get('isCollectionFault')):
        return False, f"row_isCollectionFault_not_strict_false:{row.get('isCollectionFault')!r}"
    if row.get('outcomeClassification') not in ('EXPECTED_REJECTION', 'TECHNICAL_GATES_READY_AWAITING_AUTH'):
        return False, f"row_invalid_or_fault_outcomeClassification:{row.get('outcomeClassification')!r}"
    c_rsns = row.get('collectionFaultReasons')
    if not isinstance(c_rsns, list) or len(c_rsns) != 0:
        return False, f'row_collectionFaultReasons_invalid_or_nonempty:{c_rsns!r}'
    if not is_strict_bool_false(row.get('over750Ms')):
        return False, f"row_over750Ms_not_strict_false:{row.get('over750Ms')!r}"
    if not is_strict_bool_true(row.get('rawHostOk')):
        return False, f"rawHostOk_missing_or_not_strict_true:{row.get('rawHostOk')!r}"
    if not is_strict_bool_true(row.get('sandwichConsistent')):
        return False, f"sandwichConsistent_missing_or_not_strict_true:{row.get('sandwichConsistent')!r}"
    if not is_strict_bool(row.get('watchdogActive')):
        return False, f"watchdogActive_missing_or_not_bool:{row.get('watchdogActive')!r}"
    if 'watchdogTimerStateKnown' not in row or not is_strict_bool(row.get('watchdogTimerStateKnown')):
        return False, f"watchdogTimerStateKnown_missing_or_not_bool:{row.get('watchdogTimerStateKnown')!r}"

    wd_running = _is_wd_tick_in_progress_from_row(row)
    if row.get('watchdogTimerStateKnown') is False and not wd_running:
        return False, 'watchdog_timer_state_unknown_while_timer_not_running'
    if 'watchdogPeriodSec' not in row:
        return False, 'missing_watchdogPeriodSec_key'
    wp_val = row['watchdogPeriodSec']
    if wp_val is None:
        if not wd_running:
            return False, 'watchdogPeriodSec_null_without_confirmed_watchdog_running'
    elif not is_strict_nonneg_int(wp_val) or int(wp_val) <= 0:
        return False, f'watchdogPeriodSec_invalid_type_or_nonpositive:{wp_val!r}'

    if not is_strict_bool(row.get('reclassificationApplied')):
        return False, 'reclassificationApplied_not_bool'
    if not isinstance(row.get('reclassificationBasis'), list):
        return False, 'reclassificationBasis_not_list'

    gen_roll = bool(
        isinstance(row.get('generationRolloverState'), dict)
        and is_strict_bool_true(row['generationRolloverState'].get('proxyStatusVsWatchdogRolloverInProgress'))
    )
    suppressed = row.get('suppressedRawFaultCandidates')
    if suppressed is not None and not isinstance(suppressed, list):
        return False, 'suppressedRawFaultCandidates_not_list'
    for cand in (suppressed or []):
        cs = str(cand)
        if 'watchdog_timer_state_unknown' in cs or 'watchdogTimerStateKnown_missing_or_false' in cs:
            if not wd_running:
                return False, f'unjustified_timer_fault_suppression:{cs}'
        elif cs == 'missing_or_unverified_activeBackup':
            if not gen_roll:
                return False, f'unjustified_backup_fault_suppression:{cs}'
        else:
            return False, f'disallowed_fault_suppression_in_strict_acceptance:{cs}'

    lc_chk = row.get('ledgerCursors')
    if not isinstance(lc_chk, dict):
        return False, 'missing_ledgerCursors_dict'
    if not is_strict_bool_true(lc_chk.get('proxySnapshotConsistent')) or not is_strict_bool_true(lc_chk.get('measSnapshotConsistent')):
        return False, 'missing_or_non_true_row_snapshot_consistency_marker'
    if row.get('reclassificationApplied') and len(row['reclassificationBasis']) == 0:
        return False, 'reclassification_applied_without_basis'

    ctype = row.get('callType')
    if ctype == 'observe':
        five_rt = row.get('fiveRouteFields')
        gv = row.get('gateVerdicts')
        if not isinstance(five_rt, dict) or not all(rk in five_rt for rk in REQUIRED_FIVE_ROUTE_KEYS):
            return False, 'observe_row_missing_required_fiveRouteFields_keys'
        for rk in REQUIRED_FIVE_ROUTE_KEYS:
            rv = five_rt[rk]
            if rv in ('<MISSING>', '<MISSING_KEY>') or isinstance(rv, bool):
                return False, f'observe_row_invalid_fiveRouteFields_{rk}'
        cg = five_rt['currentGeneration']
        ps = five_rt['activePrimarySlot']
        pe = five_rt['activePrimaryEndpoint']
        ups = five_rt['upPrimaries']
        ab = five_rt['activeBackup']
        if cg is None:
            grs = row.get('generationRolloverState') if isinstance(row.get('generationRolloverState'), dict) else {}
            st_ag = grs.get('statusAnonGeneration')
            if not gen_roll and (not isinstance(st_ag, str) or st_ag in ('', 'G-00000000')):
                return False, 'observe_row_null_currentGeneration_without_rollover_status_generation'
        elif not isinstance(cg, str) or not cg.strip() or cg == 'G-00000000':
            return False, 'observe_row_invalid_currentGeneration'
        if ps is not None and (not isinstance(ps, str) or not ps.strip()):
            return False, 'observe_row_invalid_activePrimarySlot'
        if pe is not None and (not isinstance(pe, str) or not pe.strip()):
            return False, 'observe_row_invalid_activePrimaryEndpoint'
        if not isinstance(ups, list) or not all(isinstance(x, str) and len(x.strip()) > 0 for x in ups):
            return False, 'observe_row_invalid_upPrimaries'
        if ab is not None and (not isinstance(ab, str) or not ab.strip()):
            return False, 'observe_row_invalid_activeBackup'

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
            return False, 'observe_row_missing_required_gateVerdicts_keys'
        if (
            not is_strict_bool(gv.get('gate1Passed'))
            or not is_strict_bool(gv.get('gate2Passed'))
            or not is_strict_bool(gv.get('gate3Passed'))
            or not is_strict_bool(gv.get('technicalThreeGatesAllPass'))
            or not is_strict_bool_false(gv.get('onlineExperimentAuthorized'))
        ):
            return False, 'observe_row_invalid_gateVerdicts_booleans'
        for gi in (1, 2, 3):
            gr_list = gv.get(f'gate{gi}Reasons')
            if not isinstance(gr_list, list) or not all(isinstance(x, str) and len(x) > 0 for x in gr_list):
                return False, f'observe_row_invalid_gate{gi}Reasons'
            if (len(gr_list) == 0) != gv[f'gate{gi}Passed']:
                return False, f'observe_row_gate{gi}_verdict_reasons_contradiction'
        if gv['technicalThreeGatesAllPass'] != (gv['gate1Passed'] and gv['gate2Passed'] and gv['gate3Passed']):
            return False, 'observe_row_technicalThreeGatesAllPass_contradiction'
        if (row.get('outcomeClassification') == 'TECHNICAL_GATES_READY_AWAITING_AUTH') != (gv['technicalThreeGatesAllPass'] is True):
            return False, 'observe_row_outcomeClassification_vs_three_gates_contradiction'
        if gv['gate2Passed'] is True:
            if (
                not isinstance(cg, str)
                or not isinstance(ps, str)
                or not isinstance(pe, str)
                or ab is not None
                or len(ups) == 0
                or ps not in ups
            ):
                return False, 'observe_row_gate2Passed_true_contradicts_fiveRouteFields'
    elif ctype == 'nonempty_readback':
        vrecs = row.get('verifiedRecords')
        if not isinstance(vrecs, list) or len(vrecs) == 0:
            return False, 'nonempty_readback_row_missing_verifiedRecords'
    return True, 'ok'


def _evaluate_raw_rows_with_fixed_rules(
    report_doc: dict[str, Any],
    *,
    min_duration_sec: float,
    require_evening_peak_120s: bool,
    max_clock_offset_ms: float,
    max_session_drift_ms: float,
    max_call_elapsed_ms: float,
    cycle_interval_sec: float | None = None,
    allowed_jitter_sec: float | None = None,
    enforce_untampered_doc_thresholds: bool = True,
) -> dict[str, Any]:
    """Internal raw-row engine shared only by the hard-fixed formal acceptance gate (`evaluate_rehearsal_acceptance`,
    which locks `min_duration_sec=900.0` and `require_evening_peak_120s=True`) and the explicitly separated
    non-formal `evaluate_selftest_short_threshold` helper."""
    reasons: list[str] = []

    obs_raw = report_doc.get('observeRows')
    emp_raw = report_doc.get('emptyReadbackRows')
    non_raw = report_doc.get('nonemptyReadbackRows')
    obs_rows = obs_raw if isinstance(obs_raw, list) else []
    emp_rows = emp_raw if isinstance(emp_raw, list) else []
    non_rows = non_raw if isinstance(non_raw, list) else []
    all_rows = list(obs_rows) + list(emp_rows) + list(non_rows)

    # 1. Safety & anti-downgrade invariants
    if report_doc.get('zeroProductionWrites') is not True or report_doc.get('zeroExperimentDownloads') is not True:
        reasons.append('zero_write_or_zero_download_invariant_violated')
    if report_doc.get('onlineExperimentAuthorized') is not False:
        reasons.append('onlineExperimentAuthorized_must_be_false')

    # 2. Polling contract, thresholds, & allowed jitter bounds (NEVER rely on fallback defaults when contract is empty/missing!)
    p_contract_raw = report_doc.get('pollingContract')
    p_contract_present = isinstance(p_contract_raw, dict) and len(p_contract_raw) > 0
    p_contract = p_contract_raw if p_contract_present else {}
    req_poll_keys = (
        'targetDurationSec',
        'targetPairs',
        'cycleIntervalSec',
        'allowedJitterSec',
        'maxAllowedAdjacentGapSec',
    )
    if enforce_untampered_doc_thresholds:
        if (
            not p_contract_present
            or not all(pk in p_contract for pk in req_poll_keys)
            or not is_finite_number(p_contract.get('targetDurationSec'))
            or not is_strict_nonneg_int(p_contract.get('targetPairs'))
            or not is_finite_number(p_contract.get('cycleIntervalSec'))
            or not is_finite_number(p_contract.get('allowedJitterSec'))
            or not is_finite_number(p_contract.get('maxAllowedAdjacentGapSec'))
        ):
            reasons.append('missing_or_incomplete_pollingContract')
            polling_contract_ok = False
            eff_cycle = FORMAL_CYCLE_INTERVAL_SEC
            eff_jitter = FORMAL_MAX_ALLOWED_JITTER_SEC
        else:
            doc_tdur = float(p_contract['targetDurationSec'])
            doc_tpairs = int(p_contract['targetPairs'])
            doc_cyc = float(p_contract['cycleIntervalSec'])
            doc_jit = float(p_contract['allowedJitterSec'])
            doc_gap = float(p_contract['maxAllowedAdjacentGapSec'])
            eff_cycle = FORMAL_CYCLE_INTERVAL_SEC
            eff_jitter = min(FORMAL_MAX_ALLOWED_JITTER_SEC, max(0.0, doc_jit))
            polling_contract_ok = (
                abs(doc_tdur - FORMAL_TARGET_DURATION_SEC) <= 1e-6
                and doc_tpairs == FORMAL_TARGET_PAIRS
                and abs(doc_cyc - FORMAL_CYCLE_INTERVAL_SEC) <= 1e-6
                and 0.0 <= doc_jit <= FORMAL_MAX_ALLOWED_JITTER_SEC + 1e-6
                and abs(doc_gap - (doc_cyc + doc_jit)) <= 1e-3
                and doc_gap <= FORMAL_MAX_ADJACENT_GAP_SEC + 1e-6
            )
            if not polling_contract_ok:
                reasons.append(
                    f'non_formal_polling_contract:targetDur={doc_tdur}s,targetPairs={doc_tpairs},cycle={doc_cyc}s(need_4.0s),jitter={doc_jit}s(need_<=2.0s),gap={doc_gap}s'
                )
        ts_top = report_doc.get('timeSpan')
        if not isinstance(ts_top, dict) or not is_finite_number(ts_top.get('targetDurationSec')) or abs(float(ts_top['targetDurationSec']) - FORMAL_TARGET_DURATION_SEC) > 1e-6:
            reasons.append(f"non_formal_or_missing_targetDurationSec:{(ts_top or {}).get('targetDurationSec') if isinstance(ts_top, dict) else None}_need_960.0s")
            polling_contract_ok = False
        elif polling_contract_ok and abs(float(ts_top['targetDurationSec']) - float(p_contract['targetDurationSec'])) > 1e-6:
            reasons.append('timeSpan_targetDurationSec_disagrees_with_pollingContract')
            polling_contract_ok = False

        if 'acceptanceEvaluation' in report_doc:
            doc_acc = report_doc.get('acceptanceEvaluation')
            if not isinstance(doc_acc, dict) or not isinstance(doc_acc.get('thresholds'), dict) or len(doc_acc['thresholds']) == 0:
                reasons.append('missing_or_empty_acceptanceEvaluation_thresholds')
            else:
                d_thr = doc_acc['thresholds']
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
                miss_thr = [k for k in req_thr_keys if k not in d_thr]
                if miss_thr:
                    reasons.append(f"missing_required_threshold_keys:{','.join(miss_thr)}")
                else:
                    if not is_finite_number(d_thr.get('targetDurationSec')) or abs(float(d_thr['targetDurationSec']) - FORMAL_TARGET_DURATION_SEC) > 1e-6:
                        reasons.append(f"non_formal_targetDurationSec_threshold:{d_thr.get('targetDurationSec')}")
                    if not is_strict_nonneg_int(d_thr.get('targetPairs')) or int(d_thr['targetPairs']) != FORMAL_TARGET_PAIRS:
                        reasons.append(f"non_formal_targetPairs_threshold:{d_thr.get('targetPairs')}")
                    if not is_finite_number(d_thr.get('minContinuousDurationSec')) or float(d_thr['minContinuousDurationSec']) < FORMAL_MIN_CONTINUOUS_DURATION_SEC:
                        reasons.append(f"lowered_formal_duration_threshold_in_document:{d_thr.get('minContinuousDurationSec')}s_lt_900.0s")
                    if not is_finite_number(d_thr.get('cycleIntervalSec')) or abs(float(d_thr['cycleIntervalSec']) - FORMAL_CYCLE_INTERVAL_SEC) > 1e-6:
                        reasons.append(f"non_formal_cycleIntervalSec_threshold_in_document:{d_thr.get('cycleIntervalSec')}")
                    if not is_finite_number(d_thr.get('allowedJitterSec')) or not (0.0 <= float(d_thr['allowedJitterSec']) <= FORMAL_MAX_ALLOWED_JITTER_SEC + 1e-6):
                        reasons.append(f"non_formal_allowedJitterSec_threshold_in_document:{d_thr.get('allowedJitterSec')}")
                    if (
                        not is_finite_number(d_thr.get('maxAllowedAdjacentGapSec'))
                        or float(d_thr['maxAllowedAdjacentGapSec']) > FORMAL_MAX_ADJACENT_GAP_SEC + 1e-6
                        or (
                            is_finite_number(d_thr.get('cycleIntervalSec'))
                            and is_finite_number(d_thr.get('allowedJitterSec'))
                            and abs(float(d_thr['maxAllowedAdjacentGapSec']) - (float(d_thr['cycleIntervalSec']) + float(d_thr['allowedJitterSec']))) > 1e-3
                        )
                    ):
                        reasons.append(f"non_formal_maxAllowedAdjacentGapSec_threshold_in_document:{d_thr.get('maxAllowedAdjacentGapSec')}")
                    exp_min_iters_for_thr = max(
                        FORMAL_MIN_EXPECTED_ITERATIONS,
                        int(math.floor(FORMAL_MIN_CONTINUOUS_DURATION_SEC / round(eff_cycle + eff_jitter, 6))) + 1,
                    )
                    if not is_strict_nonneg_int(d_thr.get('minExpectedIterations')) or int(d_thr['minExpectedIterations']) < exp_min_iters_for_thr:
                        reasons.append(f"lowered_minExpectedIterations_threshold_in_document:{d_thr.get('minExpectedIterations')}")
                    if not is_finite_number(d_thr.get('maxDualHostWorstOffsetMs')) or not (0.0 < float(d_thr['maxDualHostWorstOffsetMs']) <= FORMAL_MAX_CLOCK_OFFSET_MS):
                        reasons.append('invalid_maxDualHostWorstOffsetMs_threshold')
                    if not is_finite_number(d_thr.get('maxSessionCumulativeAbsDriftMs')) or not (0.0 < float(d_thr['maxSessionCumulativeAbsDriftMs']) <= FORMAL_MAX_SESSION_DRIFT_MS):
                        reasons.append('invalid_maxSessionCumulativeAbsDriftMs_threshold')
                    if not is_finite_number(d_thr.get('maxPerCallElapsedMs')) or not (0.0 < float(d_thr['maxPerCallElapsedMs']) <= FORMAL_MAX_CALL_ELAPSED_MS):
                        reasons.append('invalid_maxPerCallElapsedMs_threshold')
                    if not is_strict_bool_true(d_thr.get('requireEveningPeak19To23Cst120sWatchdog')):
                        reasons.append('disabled_formal_evening_peak_requirement_in_document')
                    if polling_contract_ok and all(is_finite_number(d_thr.get(k)) for k in ('targetDurationSec', 'cycleIntervalSec', 'allowedJitterSec', 'maxAllowedAdjacentGapSec')) and is_strict_nonneg_int(d_thr.get('targetPairs')):
                        if (
                            abs(float(d_thr['targetDurationSec']) - float(p_contract['targetDurationSec'])) > 1e-6
                            or int(d_thr['targetPairs']) != int(p_contract['targetPairs'])
                            or abs(float(d_thr['cycleIntervalSec']) - float(p_contract['cycleIntervalSec'])) > 1e-6
                            or abs(float(d_thr['allowedJitterSec']) - float(p_contract['allowedJitterSec'])) > 1e-6
                            or abs(float(d_thr['maxAllowedAdjacentGapSec']) - float(p_contract['maxAllowedAdjacentGapSec'])) > 1e-6
                        ):
                            reasons.append('pollingContract_disagrees_with_acceptanceEvaluation_thresholds')
                            polling_contract_ok = False
    else:
        eff_cycle = (
            float(cycle_interval_sec)
            if cycle_interval_sec is not None
            else (float(p_contract['cycleIntervalSec']) if is_finite_number(p_contract.get('cycleIntervalSec')) else 4.0)
        )
        eff_jitter = (
            float(allowed_jitter_sec)
            if allowed_jitter_sec is not None
            else (
                float(p_contract['allowedJitterSec'])
                if is_finite_number(p_contract.get('allowedJitterSec'))
                else default_allowed_jitter_sec(eff_cycle)
            )
        )
        max_legal_jitter = round(max(2.5, 0.75 * max(0.1, eff_cycle)), 3)
        polling_contract_ok = (
            p_contract_present
            and math.isfinite(eff_cycle)
            and 0.1 <= eff_cycle <= 15.0
            and math.isfinite(eff_jitter)
            and 0.0 <= eff_jitter <= max_legal_jitter + 1e-6
        )
        if not polling_contract_ok:
            reasons.append(f'invalid_polling_contract:cycle={eff_cycle}s,jitter={eff_jitter}s')
    max_allowed_gap_sec = round(max(0.2, eff_cycle + eff_jitter), 6)

    # 3. Strict 1-to-1 Observe <-> Readback pairing & ordering
    n_obs = len(obs_rows)
    n_rb_total = len(emp_rows) + len(non_rows)
    pairing_errors: list[str] = []
    if n_obs < 2:
        pairing_errors.append(f'insufficient_observe_rows:got_{n_obs}_need_ge_2')

    expected_iters = list(range(1, n_obs + 1))
    obs_iters = [r.get('iter') if isinstance(r, dict) else None for r in obs_rows]
    if obs_iters != expected_iters:
        pairing_errors.append('observe_iters_not_strictly_1_to_N_in_order')
    if any(not isinstance(r, dict) or r.get('callType') != 'observe' for r in obs_rows):
        pairing_errors.append('observe_rows_contain_invalid_callType')

    emp_iters = [r.get('iter') if isinstance(r, dict) else None for r in emp_rows]
    non_iters = [r.get('iter') if isinstance(r, dict) else None for r in non_rows]
    if any(not isinstance(r, dict) or r.get('callType') != 'empty_readback' for r in emp_rows):
        pairing_errors.append('emptyReadbackRows_contain_invalid_callType')
    if any(not isinstance(r, dict) or r.get('callType') != 'nonempty_readback' for r in non_rows):
        pairing_errors.append('nonemptyReadbackRows_contain_invalid_callType')

    if any(not is_strict_nonneg_int(x) or int(x) <= 0 for x in emp_iters + non_iters):
        pairing_errors.append('readback_rows_contain_non_positive_integer_iter')
    else:
        if any(emp_iters[i] >= emp_iters[i + 1] for i in range(len(emp_iters) - 1)):
            pairing_errors.append('emptyReadbackRows_out_of_order_or_duplicate_iter')
        if any(non_iters[i] >= non_iters[i + 1] for i in range(len(non_iters) - 1)):
            pairing_errors.append('nonemptyReadbackRows_out_of_order_or_duplicate_iter')
        if not set(emp_iters).isdisjoint(set(non_iters)):
            pairing_errors.append('duplicate_readback_iter_across_empty_and_nonempty')
        if n_rb_total != n_obs or sorted(emp_iters + non_iters) != expected_iters:
            pairing_errors.append(f'observe_readback_1to1_mismatch:observe={n_obs},readbacks={n_rb_total}')

    pairing_ok = (len(pairing_errors) == 0)
    for pe in pairing_errors:
        reasons.append(f'pairing_violation:{pe}')

    rb_by_iter: dict[int, dict[str, Any]] = {}
    for r in emp_rows + non_rows:
        if isinstance(r, dict) and is_strict_nonneg_int(r.get('iter')) and int(r['iter']) > 0:
            rb_by_iter[int(r['iter'])] = r

    # 4. Raw-row recomputation of schema, elapsed <= 750ms, 200ms clock offset, 50ms drift, & per-call clock trust
    anchor_raw = report_doc.get('sessionClockAnchor') if isinstance(report_doc.get('sessionClockAnchor'), dict) else None
    missing_schema_rows = 0
    over_750_calls = 0
    untrusted_clock_obs_calls = 0
    untrusted_clock_rb_calls = 0
    over_200_offset_calls = 0
    over_50_drift_calls = 0
    fault_obs_calls = 0
    fault_rb_calls = 0
    non_peak_calls = 0
    bad_wd_period_calls = 0
    saw_120s_wd_period = False

    max_worst_offset_seen = 0.0
    max_abs_drift_seen = 0.0
    max_abs_raw_drift_seen = 0.0
    max_abs_mono_vs_raw_slew_seen = 0.0
    max_elapsed_seen = 0.0
    wall_minus_mono_series: list[float] = []
    wall_minus_raw_series: list[float] = []
    mono_minus_raw_series: list[float] = []

    a_wall_f = float(anchor_raw['anchorWallTs']) if isinstance(anchor_raw, dict) and isinstance(anchor_raw.get('anchorWallTs'), (int, float)) else None
    a_mono_f = float(anchor_raw['anchorMonoTs']) if isinstance(anchor_raw, dict) and isinstance(anchor_raw.get('anchorMonoTs'), (int, float)) else None
    a_raw_f = (
        float(anchor_raw['anchorMonoRawTs'])
        if isinstance(anchor_raw, dict) and isinstance(anchor_raw.get('anchorMonoRawTs'), (int, float))
        else a_mono_f
    )

    for row in all_rows:
        is_obs_row = isinstance(row, dict) and row.get('callType') == 'observe'
        if not isinstance(row, dict) or any(k not in row or row[k] is None for k in REQUIRED_ROW_KEYS):
            missing_schema_rows += 1
            if is_obs_row:
                untrusted_clock_obs_calls += 1
                fault_obs_calls += 1
            else:
                untrusted_clock_rb_calls += 1
                fault_rb_calls += 1
            continue

        brks = row.get('dualEndClockBrackets')
        p_brk = brks.get('proxyBracket') if isinstance(brks, dict) else None
        m_brk = brks.get('measBracket') if isinstance(brks, dict) else None
        if not isinstance(brks, dict) or not isinstance(p_brk, dict) or not isinstance(m_brk, dict):
            missing_schema_rows += 1
            if is_obs_row:
                untrusted_clock_obs_calls += 1
                fault_obs_calls += 1
            else:
                untrusted_clock_rb_calls += 1
                fault_rb_calls += 1
            continue

        p_obs_ts = brks.get('proxyObservedAt')
        m_obs_ts = brks.get('measObservedAt')
        arr_w = brks.get('clientArrivalWallTs')
        arr_m = brks.get('clientArrivalMonoTs')
        arr_r = brks.get('clientArrivalMonoRawTs')
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) for v in (p_obs_ts, m_obs_ts, arr_w, arr_m)):
            missing_schema_rows += 1
            if is_obs_row:
                untrusted_clock_obs_calls += 1
            else:
                untrusted_clock_rb_calls += 1
            continue

        arr_r_f = float(arr_r) if isinstance(arr_r, (int, float)) and not isinstance(arr_r, bool) else float(arr_m)
        if a_wall_f is not None and a_mono_f is not None and a_raw_f is not None:
            w_m_ms = round(((float(arr_w) - a_wall_f) - (float(arr_m) - a_mono_f)) * 1000.0, 3)
            w_r_ms = round(((float(arr_w) - a_wall_f) - (arr_r_f - a_raw_f)) * 1000.0, 3)
            m_r_ms = round(((float(arr_m) - a_mono_f) - (arr_r_f - a_raw_f)) * 1000.0, 3)
            wall_minus_mono_series.append(w_m_ms)
            wall_minus_raw_series.append(w_r_ms)
            mono_minus_raw_series.append(m_r_ms)
            max_abs_raw_drift_seen = max(max_abs_raw_drift_seen, abs(w_r_ms))
            max_abs_mono_vs_raw_slew_seen = max(max_abs_mono_vs_raw_slew_seen, abs(m_r_ms))

        el_ms = float(row.get('elapsedMs') or 0.0)
        p_leg_ms = (float(p_brk.get('clientRecvMonoTs') or 0.0) - float(p_brk.get('clientSendMonoTs') or 0.0)) * 1000.0
        m_leg_ms = (float(m_brk.get('clientRecvMonoTs') or 0.0) - float(m_brk.get('clientSendMonoTs') or 0.0)) * 1000.0
        eff_el_ms = max(el_ms, p_leg_ms, m_leg_ms)
        max_elapsed_seen = max(max_elapsed_seen, eff_el_ms)
        if el_ms <= 0.0 or eff_el_ms > float(max_call_elapsed_ms) or (el_ms + 5.0 < max(p_leg_ms, m_leg_ms)):
            over_750_calls += 1

        rc_clk = rev4.verify_dual_host_clock_bounds(
            proxy_clock_bracket=p_brk,
            meas_clock_bracket=m_brk,
            proxy_observed_at=p_obs_ts,
            meas_observed_at=m_obs_ts,
            arrival_wall_ts=float(arr_w),
            arrival_mono_ts=float(arr_m),
            session_clock_anchor=anchor_raw,
            clock_limit_sec=float(max_clock_offset_ms) / 1000.0,
            max_call_jump_sec=float(max_session_drift_ms) / 1000.0,
            max_session_jump_sec=float(max_session_drift_ms) / 1000.0,
            require_session_clock_anchor=True,
        )
        rec_cb = row.get('clockBoundsEvaluation') if isinstance(row.get('clockBoundsEvaluation'), dict) else {}
        p_vs = rc_clk.get('proxyVsClient') or {}
        m_vs = rc_clk.get('measurementVsClient') or {}
        i_vs = rc_clk.get('interServerBounds') or {}
        pw = p_vs.get('worstCaseAbsOffsetMs')
        mw = m_vs.get('worstCaseAbsOffsetMs')
        iw = i_vs.get('worstCaseAbsServerDiffMs')
        if pw is None or mw is None or iw is None:
            over_200_offset_calls += 1
        else:
            w_max = max(float(pw), float(mw), float(iw))
            max_worst_offset_seen = max(max_worst_offset_seen, w_max)
            if w_max > float(max_clock_offset_ms):
                over_200_offset_calls += 1

        dr = rc_clk.get('sessionLocalDriftMs')
        if rc_clk.get('sessionAnchorPresent') is not True or dr is None:
            over_50_drift_calls += 1
        else:
            max_abs_drift_seen = max(max_abs_drift_seen, abs(float(dr)))
            if round(abs(float(dr)), 3) > round(float(max_session_drift_ms), 3):
                over_50_drift_calls += 1

        if rc_clk.get('trusted') is not True or rec_cb.get('trusted') is not True:
            if is_obs_row:
                untrusted_clock_obs_calls += 1
            else:
                untrusted_clock_rb_calls += 1

        if not (_is_evening_peak_cst(p_obs_ts) and _is_evening_peak_cst(m_obs_ts)):
            non_peak_calls += 1
        if 'watchdogPeriodSec' not in row:
            missing_schema_rows += 1
            bad_wd_period_calls += 1
        else:
            wd_p = row['watchdogPeriodSec']
            if type(wd_p) is int and wd_p == 120:
                saw_120s_wd_period = True
            elif wd_p is None and _is_wd_tick_in_progress_from_row(row):
                pass
            else:
                bad_wd_period_calls += 1

        f_ok, _ = _verify_row_reclassification_legitimacy(row)
        if not f_ok:
            if is_obs_row:
                fault_obs_calls += 1
            else:
                fault_rb_calls += 1

    # 5 & 6. Raw-row chronology, max adjacent sample gap, 3-clock spans, AND 4-point dual-host cursor walk!
    max_obs_gap_mono_s = 0.0
    max_obs_gap_raw_s = 0.0
    max_obs_gap_wall_s = 0.0
    max_obs_gap_srv_s = 0.0
    max_rb_gap_mono_s = 0.0
    max_intra_pair_gap_s = 0.0
    gap_violations = 0
    chronology_violations = 0

    raw_wall_span_s = 0.0
    raw_mono_span_s = 0.0
    raw_mono_raw_span_s = 0.0
    raw_obs_proxy_srv_span_s = 0.0
    raw_all_proxy_srv_span_s = 0.0
    raw_all_meas_srv_span_s = 0.0
    wall_span_exact = 0.0
    mono_span_exact = 0.0
    mono_raw_span_exact = 0.0

    seq_walk_errors: list[str] = []
    recomputed_proxy_new_recs = 0
    recomputed_meas_new_recs = 0
    initial_p_cur: int | None = None
    initial_m_cur: int | None = None
    running_p_cur: int | None = None
    running_m_cur: int | None = None
    running_p_hash: str | None = None
    running_m_hash: str | None = None

    if pairing_ok and missing_schema_rows == 0 and n_obs >= 2:
        prev_obs_dec: dict[str, Any] | None = None
        prev_rb_dec: dict[str, Any] | None = None

        for k_idx in range(1, n_obs + 1):
            o_row = obs_rows[k_idx - 1]
            r_row = rb_by_iter[k_idx]
            o_dec = o_row['dualEndClockBrackets']
            r_dec = r_row['dualEndClockBrackets']
            o_p_b, o_m_b = o_dec['proxyBracket'], o_dec['measBracket']
            r_p_b, r_m_b = r_dec['proxyBracket'], r_dec['measBracket']

            o_send_m = min(float(o_p_b['clientSendMonoTs']), float(o_m_b['clientSendMonoTs']))
            o_recv_m = max(float(o_p_b['clientRecvMonoTs']), float(o_m_b['clientRecvMonoTs']))
            o_arr_m = float(o_dec['clientArrivalMonoTs'])
            r_send_m = min(float(r_p_b['clientSendMonoTs']), float(r_m_b['clientSendMonoTs']))
            r_recv_m = max(float(r_p_b['clientRecvMonoTs']), float(r_m_b['clientRecvMonoTs']))
            r_arr_m = float(r_dec['clientArrivalMonoTs'])

            if not (o_send_m <= o_recv_m + 1e-6 and o_recv_m <= r_send_m + 1e-3 and r_send_m <= r_recv_m + 1e-6):
                chronology_violations += 1

            intra_m = r_arr_m - o_arr_m
            max_intra_pair_gap_s = max(max_intra_pair_gap_s, intra_m)
            if intra_m < -1e-6 or intra_m > max_allowed_gap_sec + 1e-6:
                gap_violations += 1

            if prev_obs_dec is not None and prev_rb_dec is not None:
                prev_r_recv_m = max(
                    float(prev_rb_dec['proxyBracket']['clientRecvMonoTs']),
                    float(prev_rb_dec['measBracket']['clientRecvMonoTs']),
                )
                if prev_r_recv_m > o_send_m + 1e-3:
                    chronology_violations += 1

                g_om = o_arr_m - float(prev_obs_dec['clientArrivalMonoTs'])
                g_or = float(o_dec.get('clientArrivalMonoRawTs') or o_arr_m) - float(
                    prev_obs_dec.get('clientArrivalMonoRawTs') or prev_obs_dec['clientArrivalMonoTs']
                )
                g_ow = float(o_dec['clientArrivalWallTs']) - float(prev_obs_dec['clientArrivalWallTs'])
                g_os = float(o_dec['proxyObservedAt']) - float(prev_obs_dec['proxyObservedAt'])
                g_rm = r_arr_m - float(prev_rb_dec['clientArrivalMonoTs'])

                max_obs_gap_mono_s = max(max_obs_gap_mono_s, g_om)
                max_obs_gap_raw_s = max(max_obs_gap_raw_s, g_or)
                max_obs_gap_wall_s = max(max_obs_gap_wall_s, g_ow)
                max_obs_gap_srv_s = max(max_obs_gap_srv_s, g_os)
                max_rb_gap_mono_s = max(max_rb_gap_mono_s, g_rm)

                for gv in (g_om, g_or, g_ow, g_os, g_rm):
                    if gv <= 0.0 or gv > max_allowed_gap_sec + 1e-6:
                        gap_violations += 1
                        break

            prev_obs_dec = o_dec
            prev_rb_dec = r_dec

            # Four-point dual-host ledger cursor verification directly from raw `observe` & `readback` rows!
            o_lc = o_row.get('ledgerCursors') if isinstance(o_row.get('ledgerCursors'), dict) else {}
            r_lc = r_row.get('ledgerCursors') if isinstance(r_row.get('ledgerCursors'), dict) else {}
            p_obs_seq = o_lc.get('proxyObservedSeq')
            m_obs_seq = o_lc.get('measObservedSeq')

            if k_idx == 1:
                if not is_strict_nonneg_int(p_obs_seq) or not is_strict_nonneg_int(m_obs_seq):
                    seq_walk_errors.append('iter_1_missing_or_invalid_initial_observed_seq')
                    fault_rb_calls += 1
                    continue
                initial_p_cur = int(p_obs_seq)
                initial_m_cur = int(m_obs_seq)
                running_p_cur = int(p_obs_seq)
                running_m_cur = int(m_obs_seq)

            if o_lc.get('clientProxyReadbackCursor') != running_p_cur or o_lc.get('clientMeasReadbackCursor') != running_m_cur:
                seq_walk_errors.append(f'iter_{k_idx}:observe_client_cursor_mismatch')

            if r_lc.get('proxyCursorBefore') != running_p_cur or r_lc.get('measCursorBefore') != running_m_cur:
                seq_walk_errors.append(f'iter_{k_idx}:readback_cursor_before_mismatch')

            p_rb_snap = r_lc['proxySnapshotSeq'] if 'proxySnapshotSeq' in r_lc else r_lc.get('proxyObservedSeq')
            m_rb_snap = r_lc['measSnapshotSeq'] if 'measSnapshotSeq' in r_lc else r_lc.get('measObservedSeq')

            if r_row['callType'] == 'empty_readback':
                if r_row.get('verifiedRecords') not in (None, []):
                    seq_walk_errors.append(f'iter_{k_idx}:empty_readback_has_unexpected_records')
                if r_lc.get('newProxyRecordsCount') != 0 or r_lc.get('newMeasRecordsCount') != 0:
                    seq_walk_errors.append(f'iter_{k_idx}:empty_readback_nonzero_count_field')
                p_batch: list[dict[str, Any]] = []
                m_batch: list[dict[str, Any]] = []
            else:
                v_recs = r_row.get('verifiedRecords')
                if not isinstance(v_recs, list) or len(v_recs) == 0:
                    seq_walk_errors.append(f'iter_{k_idx}:nonempty_readback_missing_verifiedRecords')
                    v_recs = []
                p_batch = [x for x in v_recs if isinstance(x, dict) and x.get('hostScope') == 'proxy']
                m_batch = [x for x in v_recs if isinstance(x, dict) and x.get('hostScope') == 'measurement']
                if len(p_batch) + len(m_batch) != len(v_recs):
                    seq_walk_errors.append(f'iter_{k_idx}:verifiedRecords_unknown_hostScope')
                if r_lc.get('newProxyRecordsCount') != len(p_batch) or r_lc.get('newMeasRecordsCount') != len(m_batch):
                    seq_walk_errors.append(f'iter_{k_idx}:verifiedRecords_count_mismatch')

            p_4pt = verify_round_host_four_point_cursor(
                host_scope='proxy',
                start_cursor=running_p_cur,
                observe_seq=p_obs_seq,
                readback_snapshot_seq=p_rb_snap,
                new_records=p_batch,
                prev_tail_hash=running_p_hash,
                obs_snapshot_consistent=o_lc.get('proxySnapshotConsistent'),
                rb_snapshot_consistent=r_lc.get('proxySnapshotConsistent'),
                reported_cursor_after=r_lc.get('proxyCursorAfter'),
                check_reported_cursor_after=True,
            )
            m_4pt = verify_round_host_four_point_cursor(
                host_scope='measurement',
                start_cursor=running_m_cur,
                observe_seq=m_obs_seq,
                readback_snapshot_seq=m_rb_snap,
                new_records=m_batch,
                prev_tail_hash=running_m_hash,
                obs_snapshot_consistent=o_lc.get('measSnapshotConsistent'),
                rb_snapshot_consistent=r_lc.get('measSnapshotConsistent'),
                reported_cursor_after=r_lc.get('measCursorAfter'),
                check_reported_cursor_after=True,
            )
            if not p_4pt['ok']:
                seq_walk_errors.append(f"iter_{k_idx}:{p_4pt['reason']}")
            else:
                running_p_cur = int(p_4pt['recomputedEndCursor'])
                running_p_hash = p_4pt['newTailHash']
                recomputed_proxy_new_recs += len(p_batch)

            if not m_4pt['ok']:
                seq_walk_errors.append(f"iter_{k_idx}:{m_4pt['reason']}")
            else:
                running_m_cur = int(m_4pt['recomputedEndCursor'])
                running_m_hash = m_4pt['newTailHash']
                recomputed_meas_new_recs += len(m_batch)

            if r_lc.get('contiguousVerified') is not True:
                seq_walk_errors.append(f"iter_{k_idx}:readback_flagged_noncontiguous:{r_lc.get('continuityDetail')}")

            # Any 4-point violation not already counted as a readback fault must also count as an unexplained fault!
            if (not p_4pt['ok'] or not m_4pt['ok']) and not r_row.get('isCollectionFault'):
                fault_rb_calls += 1

        o1_dec = obs_rows[0]['dualEndClockBrackets']
        rN_dec = rb_by_iter[n_obs]['dualEndClockBrackets']
        oN_dec = obs_rows[-1]['dualEndClockBrackets']
        o1_send_w = (
            float(o1_dec['clientCallSendWallTs'])
            if isinstance(o1_dec.get('clientCallSendWallTs'), (int, float))
            else min(float(o1_dec['proxyBracket']['clientSendWallTs']), float(o1_dec['measBracket']['clientSendWallTs']))
        )
        o1_send_m = (
            float(o1_dec['clientCallSendMonoTs'])
            if isinstance(o1_dec.get('clientCallSendMonoTs'), (int, float))
            else min(float(o1_dec['proxyBracket']['clientSendMonoTs']), float(o1_dec['measBracket']['clientSendMonoTs']))
        )
        o1_send_r = float(
            o1_dec['clientSendMonoRawTs']
            if isinstance(o1_dec.get('clientSendMonoRawTs'), (int, float))
            else (a_raw_f if a_raw_f is not None else o1_dec.get('clientArrivalMonoRawTs') or o1_send_m)
        )
        rN_arr_w = float(rN_dec['clientArrivalWallTs'])
        rN_arr_m = float(rN_dec['clientArrivalMonoTs'])
        rN_arr_r = float(rN_dec.get('clientArrivalMonoRawTs') or rN_arr_m)

        wall_span_exact = rN_arr_w - o1_send_w
        mono_span_exact = rN_arr_m - o1_send_m
        mono_raw_span_exact = rN_arr_r - o1_send_r
        raw_wall_span_s = round(wall_span_exact, 3)
        raw_mono_span_s = round(mono_span_exact, 3)
        raw_mono_raw_span_s = round(mono_raw_span_exact, 3)
        raw_obs_proxy_srv_span_s = round(float(oN_dec['proxyObservedAt']) - float(o1_dec['proxyObservedAt']), 3)
        raw_all_proxy_srv_span_s = round(float(rN_dec['proxyObservedAt']) - float(o1_dec['proxyObservedAt']), 3)
        raw_all_meas_srv_span_s = round(float(rN_dec['measObservedAt']) - float(o1_dec['measObservedAt']), 3)

        ts_hdr = report_doc.get('timeSpan') if isinstance(report_doc.get('timeSpan'), dict) else {}
        hdr_srv = ts_hdr.get('actualServerNtpSpanSec')
        if not isinstance(hdr_srv, (int, float)) or abs(float(hdr_srv) - round(raw_obs_proxy_srv_span_s, 2)) > 0.05:
            reasons.append(f'timeSpan_header_mismatch_vs_raw_rows:hdr_srv={hdr_srv}_vs_raw={round(raw_obs_proxy_srv_span_s,2)}')

    min_expected_iters = (
        max(2, int(math.floor(float(min_duration_sec) / max_allowed_gap_sec)) + 1)
        if float(min_duration_sec) > 0.0
        else 2
    )
    sample_count_ok = (n_obs >= min_expected_iters and n_rb_total == n_obs)
    if not sample_count_ok:
        reasons.append(f'insufficient_sample_count_for_continuous_coverage:got_{n_obs}_need_ge_{min_expected_iters}')

    adjacent_gap_ok = (
        pairing_ok
        and polling_contract_ok
        and gap_violations == 0
        and chronology_violations == 0
        and sample_count_ok
    )
    if chronology_violations > 0:
        reasons.append(f'call_chronology_inversion_or_overlap_violations:{chronology_violations}')
    if gap_violations > 0:
        reasons.append(
            f'adjacent_sample_gap_exceeded_limit:violations={gap_violations},maxObsMonoGap={round(max_obs_gap_mono_s,3)}s,'
            f'maxObsSrvGap={round(max_obs_gap_srv_s,3)}s,limit={round(max_allowed_gap_sec,3)}s'
        )

    span_ok = bool(
        pairing_ok
        and raw_wall_span_s + 1e-6 >= float(min_duration_sec)
        and raw_mono_span_s + 1e-6 >= float(min_duration_sec)
        and raw_mono_raw_span_s + 1e-6 >= float(min_duration_sec)
        and raw_obs_proxy_srv_span_s + 1e-6 >= float(min_duration_sec)
        and raw_all_meas_srv_span_s + 1e-6 >= float(min_duration_sec)
    )
    if not span_ok:
        reasons.append(
            f'insufficient_raw_row_continuous_duration:wall={raw_wall_span_s}s,mono={raw_mono_span_s}s,'
            f'monoRaw={raw_mono_raw_span_s}s,obsProxySrv={raw_obs_proxy_srv_span_s}s,need>={min_duration_sec}s'
        )

    peak_ok = True
    if require_evening_peak_120s and (non_peak_calls > 0 or bad_wd_period_calls > 0 or not saw_120s_wd_period):
        peak_ok = False
        reasons.append(
            f'not_in_evening_peak_19_to_23_cst_120s_window:offPeakCalls={non_peak_calls},'
            f'badPeriodCalls={bad_wd_period_calls},saw120s={saw_120s_wd_period}'
        )

    if missing_schema_rows > 0:
        reasons.append(f'per_call_required_fields_missing_in_{missing_schema_rows}_rows')
    if over_750_calls > 0:
        reasons.append(f'per_call_elapsed_exceeded_{max_call_elapsed_ms}ms_in_{over_750_calls}_calls')
    if over_200_offset_calls > 0:
        reasons.append(f'dual_host_worst_offset_exceeded_{max_clock_offset_ms}ms_in_{over_200_offset_calls}_calls')
    if over_50_drift_calls > 0:
        reasons.append(f'session_cumulative_drift_exceeded_{max_session_drift_ms}ms_in_{over_50_drift_calls}_calls')

    total_untrusted_clock_calls = untrusted_clock_obs_calls + untrusted_clock_rb_calls
    if total_untrusted_clock_calls > 0:
        reasons.append(
            f'untrusted_clock_detected_in_raw_rows:observe={untrusted_clock_obs_calls},readback={untrusted_clock_rb_calls}'
        )

    seq_aud = report_doc.get('sequenceContinuityAudit')
    seq_aud_fields_ok = (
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
        and (running_p_cur is None or (
            seq_aud.get('proxyInitialSeq') == initial_p_cur
            and seq_aud.get('proxyFinalSeq') == running_p_cur
            and seq_aud.get('totalNewProxyRecordsVerified') == recomputed_proxy_new_recs
        ))
        and (running_m_cur is None or (
            seq_aud.get('measInitialSeq') == initial_m_cur
            and seq_aud.get('measFinalSeq') == running_m_cur
            and seq_aud.get('totalNewMeasRecordsVerified') == recomputed_meas_new_recs
        ))
    )
    seq_ok = bool(
        pairing_ok
        and len(seq_walk_errors) == 0
        and seq_aud_fields_ok
    )
    if not seq_ok:
        reasons.append(f"ledger_four_point_or_hash_continuity_failed:{';'.join(seq_walk_errors[:4]) or 'audit_missing_or_mismatch'}")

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

    adm_sum = report_doc.get('admissionAndFaultSeparationSummary')
    gpc = adm_sum.get('gatePassCounts') if isinstance(adm_sum, dict) else None
    adm_summary_ok = (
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
        and adm_sum.get('totalReadbackSamples') == n_rb_total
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
    if not adm_summary_ok:
        reasons.append('missing_empty_or_inconsistent_admissionAndFaultSeparationSummary')

    hdr_fault_cnt = int(adm_sum['collectionFaultCount']) if adm_summary_ok else -1
    total_raw_fault_calls = fault_obs_calls + fault_rb_calls
    faults_ok = (adm_summary_ok and total_raw_fault_calls == 0 and hdr_fault_cnt == 0)
    if not faults_ok and adm_summary_ok:
        reasons.append(
            f'collection_faults_present:observeFaults={fault_obs_calls},readbackFaults={fault_rb_calls},headerFaults={hdr_fault_cnt}'
        )

    chan_ok, chan_errs, chan_meta = validate_channel_security_and_cleanup_audit(report_doc)
    if not chan_ok:
        for ce in chan_errs:
            reasons.append(f'channel_security_or_cleanup_audit_failed:{ce}')

    three_clock_diff = {
        'rawRowWallSpanSec': raw_wall_span_s,
        'rawRowMonotonicSpanSec': raw_mono_span_s,
        'rawRowMonotonicRawSpanSec': raw_mono_raw_span_s,
        'rawRowObserveProxyServerSpanSec': raw_obs_proxy_srv_span_s,
        'rawRowAllCallsProxyServerSpanSec': raw_all_proxy_srv_span_s,
        'rawRowAllCallsMeasServerSpanSec': raw_all_meas_srv_span_s,
        'wallMinusMonotonicSpanDiffMs': round((wall_span_exact - mono_span_exact) * 1000.0, 3),
        'wallMinusMonotonicRawSpanDiffMs': round((wall_span_exact - mono_raw_span_exact) * 1000.0, 3),
        'monotonicMinusMonotonicRawSpanDiffMs': round((mono_span_exact - mono_raw_span_exact) * 1000.0, 3),
        'perCallWallMinusMonoRangeMs': (
            [round(min(wall_minus_mono_series), 3), round(max(wall_minus_mono_series), 3)]
            if wall_minus_mono_series else None
        ),
        'perCallWallMinusMonoRawRangeMs': (
            [round(min(wall_minus_raw_series), 3), round(max(wall_minus_raw_series), 3)]
            if wall_minus_raw_series else None
        ),
        'perCallMonoMinusMonoRawRangeMs': (
            [round(min(mono_minus_raw_series), 3), round(max(mono_minus_raw_series), 3)]
            if mono_minus_raw_series else None
        ),
    }

    return {
        'acceptancePassed': len(reasons) == 0,
        'evidenceOrigin': chan_meta['evidenceOrigin'],
        'isLiveHostEvidence': chan_meta['isLiveHostEvidence'],
        'thresholds': {
            'targetDurationSec': FORMAL_TARGET_DURATION_SEC if enforce_untampered_doc_thresholds else float((report_doc.get('timeSpan') or {}).get('targetDurationSec') or min_duration_sec),
            'targetPairs': FORMAL_TARGET_PAIRS if enforce_untampered_doc_thresholds else int((report_doc.get('pollingContract') or {}).get('targetPairs') or min_expected_iters),
            'minContinuousDurationSec': min_duration_sec,
            'cycleIntervalSec': eff_cycle,
            'allowedJitterSec': eff_jitter,
            'maxAllowedAdjacentGapSec': round(max_allowed_gap_sec, 3),
            'minExpectedIterations': min_expected_iters,
            'maxDualHostWorstOffsetMs': max_clock_offset_ms,
            'maxSessionCumulativeAbsDriftMs': max_session_drift_ms,
            'maxPerCallElapsedMs': max_call_elapsed_ms,
            'requireEveningPeak19To23Cst120sWatchdog': require_evening_peak_120s,
        },
        'checks': {
            'observeReadbackOneToOnePairingOk': pairing_ok,
            'pollingCadenceAndMaxAdjacentGapOk': adjacent_gap_ok,
            'continuousSpanOk': span_ok,
            'eveningPeakWindowOk': peak_ok,
            'perCallSchemaCompleteOk': (missing_schema_rows == 0),
            'perCallElapsed750msOk': (over_750_calls == 0),
            'dualHostClockOffset200msOk': (over_200_offset_calls == 0),
            'sessionCumulativeDrift50msOk': (over_50_drift_calls == 0),
            'allObserveAndReadbackClocksTrustedOk': (total_untrusted_clock_calls == 0),
            'dualHostFourPointCursorAndHashContinuityOk': seq_ok,
            'ledgerSequenceContinuityOk': seq_ok,
            'zeroCollectionFaultsAcrossObserveAndReadbackOk': faults_ok,
            'channelSecurityAndCleanupVerifiedOk': chan_ok,
        },
        'recomputedThreeClockComparison': three_clock_diff,
        'observedExtrema': {
            'totalCallsEvaluated': len(all_rows),
            'observeCalls': n_obs,
            'emptyReadbackCalls': len(emp_rows),
            'nonemptyReadbackCalls': len(non_rows),
            'maxAdjacentObserveMonoGapSec': round(max_obs_gap_mono_s, 3),
            'maxAdjacentObserveMonoRawGapSec': round(max_obs_gap_raw_s, 3),
            'maxAdjacentObserveWallGapSec': round(max_obs_gap_wall_s, 3),
            'maxAdjacentObserveServerGapSec': round(max_obs_gap_srv_s, 3),
            'maxAdjacentReadbackMonoGapSec': round(max_rb_gap_mono_s, 3),
            'maxIntraIterationObsToReadbackGapSec': round(max_intra_pair_gap_s, 3),
            'maxCallElapsedMs': round(max_elapsed_seen, 2),
            'maxWorstCaseDualEndOffsetMs': round(max_worst_offset_seen, 2),
            'maxAbsSessionCumulativeDriftMs': round(max_abs_drift_seen, 3),
            'maxAbsSessionWallMinusMonoRawMs': round(max_abs_raw_drift_seen, 3),
            'maxAbsSessionMonoMinusMonoRawSlewMs': round(max_abs_mono_vs_raw_slew_seen, 3),
            'untrustedClockObserveCalls': untrusted_clock_obs_calls,
            'untrustedClockReadbackCalls': untrusted_clock_rb_calls,
            'collectionFaultObserveCalls': fault_obs_calls,
            'collectionFaultReadbackCalls': fault_rb_calls,
            'recomputedNewProxyLedgerRecords': recomputed_proxy_new_recs,
            'recomputedNewMeasLedgerRecords': recomputed_meas_new_recs,
        },
        'rejectionReasons': reasons,
    }


def evaluate_rehearsal_acceptance(
    report_doc: dict[str, Any],
    *,
    cycle_interval_sec: float | None = None,
    allowed_jitter_sec: float | None = None,
) -> dict[str, Any]:
    """FORMAL evening-peak continuous acceptance gate.
    Unconditionally pins `target_duration_sec = 960.0`, `cycle_interval_sec = 4.0`, `allowed_jitter_sec <= 2.0`,
    `target_pairs = 240`, `min_duration_sec = 900.0`, `require_evening_peak_120s = True`,
    `200.0 ms` clock offset, `50.0 ms` session drift, `750.0 ms` per-call budget, and verified channel/cleanup audit.
    NEVER inherits lowered thresholds or loosened polling intervals from caller kwargs or document fields!"""
    _ = (cycle_interval_sec, allowed_jitter_sec)
    return _evaluate_raw_rows_with_fixed_rules(
        report_doc,
        min_duration_sec=FORMAL_MIN_CONTINUOUS_DURATION_SEC,
        require_evening_peak_120s=FORMAL_REQUIRE_EVENING_PEAK_120S,
        max_clock_offset_ms=FORMAL_MAX_CLOCK_OFFSET_MS,
        max_session_drift_ms=FORMAL_MAX_SESSION_DRIFT_MS,
        max_call_elapsed_ms=FORMAL_MAX_CALL_ELAPSED_MS,
        cycle_interval_sec=FORMAL_CYCLE_INTERVAL_SEC,
        allowed_jitter_sec=FORMAL_MAX_ALLOWED_JITTER_SEC,
        enforce_untampered_doc_thresholds=True,
    )


def evaluate_selftest_short_threshold(
    report_doc: dict[str, Any],
    *,
    selftest_min_duration_sec: float,
    selftest_require_evening_peak_120s: bool = False,
    cycle_interval_sec: float | None = None,
    allowed_jitter_sec: float | None = None,
) -> dict[str, Any]:
    """Explicitly isolated, NON-FORMAL loopback self-test evaluator.
    Never writes to `acceptanceEvaluation` and never substitutes for formal evening-peak `>= 900 s` acceptance."""
    raw_eval = _evaluate_raw_rows_with_fixed_rules(
        report_doc,
        min_duration_sec=float(selftest_min_duration_sec),
        require_evening_peak_120s=bool(selftest_require_evening_peak_120s),
        max_clock_offset_ms=FORMAL_MAX_CLOCK_OFFSET_MS,
        max_session_drift_ms=FORMAL_MAX_SESSION_DRIFT_MS,
        max_call_elapsed_ms=FORMAL_MAX_CALL_ELAPSED_MS,
        cycle_interval_sec=cycle_interval_sec,
        allowed_jitter_sec=allowed_jitter_sec,
        enforce_untampered_doc_thresholds=False,
    )
    return {
        'isFormalAcceptance': False,
        'substitutesFormalEveningPeak900sAcceptance': False,
        'selfTestPassed': raw_eval['acceptancePassed'],
        'selfTestMinDurationSec': float(selftest_min_duration_sec),
        'selfTestRequireEveningPeak120s': bool(selftest_require_evening_peak_120s),
        'checks': raw_eval['checks'],
        'rejectionReasons': raw_eval['rejectionReasons'],
    }


def collect_rehearsal_session(
    *,
    mode_label: str,
    duration_sec: float,
    cycle_interval_sec: float,
    sample_fn: Callable[..., dict[str, Any]],
    execution_client_description: str,
    clock_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
    mono_raw_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    ensure_transport_fn: Callable[[], None] | None = None,
    selftest_min_duration_sec: float | None = None,
    selftest_require_evening_peak_120s: bool = False,
    min_acceptance_duration_sec: float | None = None,
    allowed_jitter_sec: float | None = None,
    require_evening_peak_120s: bool = True,
) -> dict[str, Any]:
    """Core rehearsal loop shared between live read-only sampling and disconnected loopback verification.

    Formal `out_doc['acceptanceEvaluation']` is ALWAYS evaluated with hard-fixed `>= 900.0 s` and
    evening-peak (`19:00-23:00 CST`, `120 s` watchdog). Any lowered duration or non-evening-peak flag
    (`selftest_min_duration_sec` or legacy `min_acceptance_duration_sec < 900` / `require_evening_peak_120s=False`)
    is strictly confined to `out_doc['selfTestOnlyEvaluation']`!"""
    if mono_raw_fn is None:
        if hasattr(time, 'CLOCK_MONOTONIC_RAW') and mono_fn is time.monotonic:
            mono_raw_fn = lambda: time.clock_gettime(time.CLOCK_MONOTONIC_RAW)
        else:
            mono_raw_fn = mono_fn

    eff_jitter = float(allowed_jitter_sec) if allowed_jitter_sec is not None else default_allowed_jitter_sec(cycle_interval_sec)

    t_start_wall = float(clock_fn())
    t_start_mono = float(mono_fn())
    t_start_mono_raw = float(mono_raw_fn())
    session_anchor = {'anchorWallTs': t_start_wall, 'anchorMonoTs': t_start_mono}
    target_dur = float(duration_sec)

    first_server_obs_ts: float | None = None
    last_server_obs_ts: float | None = None

    observe_rows: list[dict[str, Any]] = []
    empty_readback_rows: list[dict[str, Any]] = []
    nonempty_readback_rows: list[dict[str, Any]] = []

    observe_ms_list: list[float] = []
    empty_rb_ms_list: list[float] = []
    nonempty_rb_ms_list: list[float] = []

    inter_srv_min_bounds: list[float] = []
    inter_srv_midpoints: list[float] = []
    inter_srv_max_bounds: list[float] = []
    client_proxy_midpoints: list[float] = []
    client_meas_midpoints: list[float] = []
    client_proxy_worst_abs: list[float] = []
    client_meas_worst_abs: list[float] = []
    session_drift_values_ms: list[float] = []
    session_raw_drift_values_ms: list[float] = []
    session_mono_vs_raw_values_ms: list[float] = []
    obs_clock_trusted_pass_count = 0
    rb_clock_trusted_pass_count = 0

    proxy_cursor: int | None = None
    meas_cursor: int | None = None
    proxy_initial_seq: int | None = None
    meas_initial_seq: int | None = None
    proxy_tail_hash: str | None = None
    meas_tail_hash: str | None = None
    total_proxy_new_records = 0
    total_meas_new_records = 0
    new_categories_counter: Counter[str] = Counter()
    seq_continuity_errors: list[str] = []

    watchdog_ticks_seen: set[float] = set()
    generations_seen: list[str] = []

    obs_outcome_counts: Counter[str] = Counter()
    rb_outcome_counts: Counter[str] = Counter()
    all_outcome_counts: Counter[str] = Counter()
    raw_label_counts: Counter[str] = Counter()
    reclass_basis_counts: Counter[str] = Counter()
    g1_pass = 0
    g2_pass = 0
    g3_pass = 0
    all3_pass = 0
    g1_reason_counts: Counter[str] = Counter()
    g2_reason_counts: Counter[str] = Counter()
    g3_reason_counts: Counter[str] = Counter()

    iter_idx = 0
    while True:
        iter_start_mono = float(mono_fn())
        iter_start_raw = float(mono_raw_fn())
        if iter_idx > 0 and (iter_start_mono - t_start_mono) >= target_dur and (iter_start_raw - t_start_mono_raw) >= target_dur:
            break
        iter_idx += 1

        if ensure_transport_fn is not None:
            try:
                ensure_transport_fn()
            except Exception:
                pass

        # ---------------- A. Observation Sample ----------------
        obs_send_wall = float(clock_fn())
        obs_send_mono = float(mono_fn())
        obs_send_raw = float(mono_raw_fn())
        obs = sample_fn(
            since_proxy_seq=None,
            since_meas_seq=None,
            session_clock_anchor=session_anchor,
        )
        arr_wall = float(obs['arrivalWallTs'])
        arr_mono = float(obs['arrivalMonoTs']) if obs.get('arrivalMonoTs') is not None else float(mono_fn())
        arr_mono_raw = float(mono_raw_fn())
        raw_mono_drift_ms = round(((arr_wall - t_start_wall) - (arr_mono_raw - t_start_mono_raw)) * 1000.0, 3)
        mono_vs_raw_ms = round(((arr_mono - t_start_mono) - (arr_mono_raw - t_start_mono_raw)) * 1000.0, 3)

        obs_ms = float((obs.get('sshLegMetrics') or {}).get('endToEndDualSshMs') or obs.get('observerCallElapsedMs') or 0.0)
        observe_ms_list.append(obs_ms)

        gates = rev4.evaluate_three_gate_admission(
            obs,
            arrival_wall_ts=arr_wall,
            v3_coordinator_mod=v3_rec,
            cf_controlled_probe_mod=cf_controlled_probe,
            session_elapsed_mono_sec=0.0,
            remaining_blocks_needed=5,
        )

        outcome_cls = gates['outcomeClassification']
        raw_lbl = gates['rawOutcomeLabel']
        obs_outcome_counts[outcome_cls] += 1
        all_outcome_counts[outcome_cls] += 1
        raw_label_counts[raw_lbl] += 1
        for rb_item in (gates.get('reclassificationBasis') or []):
            reclass_basis_counts[rb_item] += 1

        if gates['gate1_fieldCompleteness']['passed']:
            g1_pass += 1
        else:
            for r in gates['gate1_fieldCompleteness']['reasons']:
                g1_reason_counts[r.split(':', 1)[0]] += 1
        if gates['gate2_fixedEndpointAndGeneration']['passed']:
            g2_pass += 1
        else:
            for r in gates['gate2_fixedEndpointAndGeneration']['reasons']:
                g2_reason_counts[r.split(':', 1)[0]] += 1
        if gates['gate3_safeExecutionWindow']['passed']:
            g3_pass += 1
        else:
            for r in gates['gate3_safeExecutionWindow']['reasons']:
                g3_reason_counts[r.split(':', 1)[0]] += 1
        if gates['technicalThreeGatesAllPass']:
            all3_pass += 1

        clk = dict(obs.get('clockBoundsCheck') or {})
        clk['wallMinusMonoMs'] = clk.get('sessionLocalDriftMs')
        clk['sessionRawMonoDriftMs'] = raw_mono_drift_ms
        clk['wallMinusMonoRawMs'] = raw_mono_drift_ms
        clk['monoMinusMonoRawMs'] = mono_vs_raw_ms
        clk['within50msSessionDrift'] = (
            clk.get('sessionLocalDriftMs') is not None and round(abs(float(clk['sessionLocalDriftMs'])), 3) <= 50.0
        )
        if clk.get('trusted') is True:
            obs_clock_trusted_pass_count += 1
        if clk.get('sessionLocalDriftMs') is not None:
            session_drift_values_ms.append(float(clk['sessionLocalDriftMs']))
        session_raw_drift_values_ms.append(raw_mono_drift_ms)
        session_mono_vs_raw_values_ms.append(mono_vs_raw_ms)

        if isinstance(clk.get('interServerBounds'), dict):
            ib = clk['interServerBounds']
            inter_srv_min_bounds.append(float(ib['proxyMinusMeasMinMs']))
            inter_srv_midpoints.append(float(ib['proxyMinusMeasMidpointMs']))
            inter_srv_max_bounds.append(float(ib['proxyMinusMeasMaxMs']))
        if isinstance(clk.get('proxyVsClient'), dict):
            client_proxy_midpoints.append(float(clk['proxyVsClient']['offsetMidpointMs']))
            client_proxy_worst_abs.append(float(clk['proxyVsClient']['worstCaseAbsOffsetMs']))
        if isinstance(clk.get('measurementVsClient'), dict):
            client_meas_midpoints.append(float(clk['measurementVsClient']['offsetMidpointMs']))
            client_meas_worst_abs.append(float(clk['measurementVsClient']['worstCaseAbsOffsetMs']))

        wd_last_fin = obs.get('watchdogLastFinishedTs')
        if isinstance(wd_last_fin, (int, float)) and float(wd_last_fin) > 0:
            watchdog_ticks_seen.add(round(float(wd_last_fin), 3))
        c_gen = obs.get('currentGeneration') or obs.get('statusAnonGeneration')
        if isinstance(c_gen, str) and c_gen and (not generations_seen or generations_seen[-1] != c_gen):
            generations_seen.append(c_gen)

        obs_p_seq = obs.get('proxyLedgerSeq')
        obs_m_seq = obs.get('measLedgerSeq')
        obs_p_snap_ok = (is_strict_bool_true(obs.get('proxyLedgerSnapshotConsistent')) and is_strict_nonneg_int(obs_p_seq))
        obs_m_snap_ok = (is_strict_bool_true(obs.get('measLedgerSnapshotConsistent')) and is_strict_nonneg_int(obs_m_seq))
        obs_raw_ok_strict = is_strict_bool_true(obs.get('ok'))
        obs_sw_strict = is_strict_bool_true(obs.get('sandwichConsistent'))
        obs_tmr_bool_ok = is_strict_bool(obs.get('watchdogTimerStateKnown'))
        if (not obs_p_snap_ok or not obs_m_snap_ok or not obs_raw_ok_strict or not obs_sw_strict or not obs_tmr_bool_ok) and outcome_cls != 'COLLECTION_FAULT':
            obs_outcome_counts[outcome_cls] -= 1
            all_outcome_counts[outcome_cls] -= 1
            outcome_cls = 'COLLECTION_FAULT'
            raw_lbl = 'RAW_COLLECTION_FAULT_CANDIDATE'
            obs_outcome_counts[outcome_cls] += 1
            all_outcome_counts[outcome_cls] += 1
            gates['isCollectionFault'] = True
            gates['outcomeClassification'] = 'COLLECTION_FAULT'
            gates['collectionFaultReasons'] = list(gates['collectionFaultReasons']) + ['observe_required_strict_boolean_marker_failed']

        if iter_idx == 1:
            if obs_p_snap_ok:
                proxy_cursor = int(obs_p_seq)
                proxy_initial_seq = proxy_cursor
            if obs_m_snap_ok:
                meas_cursor = int(obs_m_seq)
                meas_initial_seq = meas_cursor

        p_obs_raw = obs.get('proxyObservedAt')
        if isinstance(p_obs_raw, (int, float)) and float(p_obs_raw) > 0:
            if first_server_obs_ts is None:
                first_server_obs_ts = float(p_obs_raw)
            last_server_obs_ts = float(p_obs_raw)

        b_acc = gates['gate3_safeExecutionWindow']['budgetAccounting']
        nxt_wd_raw = obs.get('nextWatchdogTimerTs')
        srv_rem_wd = (
            round(float(nxt_wd_raw) - float(p_obs_raw), 3)
            if isinstance(nxt_wd_raw, (int, float)) and isinstance(p_obs_raw, (int, float))
            else None
        )

        observe_rows.append({
            'iter': iter_idx,
            'callType': 'observe',
            'clientArrivalCst': _fmt_cst(arr_wall),
            'proxyServerCst': _fmt_cst(obs.get('proxyObservedAt')),
            'measServerCst': _fmt_cst(obs.get('measObservedAt')),
            'elapsedMs': round(obs_ms, 2),
            'over750Ms': obs_ms > 750.0,
            'rawHostOk': obs_raw_ok_strict,
            'sandwichConsistent': obs.get('sandwichConsistent'),
            'watchdogTimerStateKnown': obs.get('watchdogTimerStateKnown'),
            'sshLegMetrics': obs.get('sshLegMetrics'),
            'dualEndClockBrackets': {
                'proxyObservedAt': obs.get('proxyObservedAt'),
                'measObservedAt': obs.get('measObservedAt'),
                'clientCallSendWallTs': round(obs_send_wall, 6),
                'clientCallSendMonoTs': round(obs_send_mono, 6),
                'clientSendMonoRawTs': round(obs_send_raw, 6),
                'clientArrivalWallTs': round(arr_wall, 6),
                'clientArrivalMonoTs': round(arr_mono, 6),
                'clientArrivalMonoRawTs': round(arr_mono_raw, 6),
                'proxyBracket': _sanitize_bracket(obs.get('_proxyClockBracket')),
                'measBracket': _sanitize_bracket(obs.get('_measClockBracket')),
            },
            'timingSources': dict(TIMING_SOURCES_SPEC),
            'clockBoundsEvaluation': clk,
            'ledgerCursors': {
                'proxyObservedSeq': obs_p_seq,
                'measObservedSeq': obs_m_seq,
                'proxySnapshotConsistent': obs_p_snap_ok,
                'measSnapshotConsistent': obs_m_snap_ok,
                'clientProxyReadbackCursor': proxy_cursor,
                'clientMeasReadbackCursor': meas_cursor,
            },
            'timerSubStates': gates['timerSubStates'],
            'generationRolloverState': gates['generationRolloverState'],
            'rawOutcomeLabel': raw_lbl,
            'outcomeClassification': outcome_cls,
            'reclassificationApplied': gates['reclassificationApplied'],
            'reclassificationBasis': gates['reclassificationBasis'],
            'suppressedRawFaultCandidates': gates['suppressedRawFaultCandidates'],
            'isCollectionFault': gates['isCollectionFault'],
            'collectionFaultReasons': gates['collectionFaultReasons'],
            'fiveRouteFields': {
                rk: (obs[rk] if rk in obs else '<MISSING>')
                for rk in REQUIRED_FIVE_ROUTE_KEYS
            },
            'standbyUpBackupsCount': obs.get('standbyUpBackupsCount'),
            'watchdogActive': obs.get('watchdogActive'),
            'updaterActive': obs.get('updaterActive'),
            'measurementBusy': obs.get('measurementBusy'),
            'measurementBusyReason': obs.get('measurementBusyReason'),
            'linkDeltaBytes1s': obs.get('linkDeltaBytes1s'),
            'watchdogPeriodSec': b_acc.get('watchdogTimerPeriodSec'),
            'serverSelfRemToWatchdogTickSec': srv_rem_wd,
            'usableWatchdogClearSec': b_acc.get('usableWatchdogClearSecNow'),
            'effectiveBlockSoftSec': b_acc.get('effectiveBlockSoftBudgetNowSec'),
            'full75sBlockFitsCurrentCycle': b_acc.get('full75sSoftBlockFitsCurrentCycle'),
            'horizonClear900s': gates['gate3_safeExecutionWindow']['horizonClear900s'],
            'gateVerdicts': {
                'gate1Passed': gates['gate1_fieldCompleteness']['passed'],
                'gate2Passed': gates['gate2_fixedEndpointAndGeneration']['passed'],
                'gate3Passed': gates['gate3_safeExecutionWindow']['passed'],
                'technicalThreeGatesAllPass': gates['technicalThreeGatesAllPass'],
                'onlineExperimentAuthorized': gates['onlineExperimentAuthorized'],
                'gate1Reasons': gates['gate1_fieldCompleteness']['reasons'],
                'gate2Reasons': gates['gate2_fixedEndpointAndGeneration']['reasons'],
                'gate3Reasons': gates['gate3_safeExecutionWindow']['reasons'],
            },
        })

        # ---------------- B. Paired Incremental `--since-seq` Readback Sample (ALWAYS 1 per Observe!) ----------------
        # NEVER substitute 0 if initial cursor failed to establish!
        p_cur_before = proxy_cursor
        m_cur_before = meas_cursor
        rb_send_wall = float(clock_fn())
        rb_send_mono = float(mono_fn())
        rb_send_raw = float(mono_raw_fn())
        rb = sample_fn(
            since_proxy_seq=p_cur_before if p_cur_before is not None else 0,
            since_meas_seq=m_cur_before if m_cur_before is not None else 0,
            session_clock_anchor=session_anchor,
        )
        rb_arr_wall = float(rb['arrivalWallTs'])
        rb_arr_mono = float(rb['arrivalMonoTs']) if rb.get('arrivalMonoTs') is not None else float(mono_fn())
        rb_arr_raw = float(mono_raw_fn())
        rb_raw_drift_ms = round(((rb_arr_wall - t_start_wall) - (rb_arr_raw - t_start_mono_raw)) * 1000.0, 3)
        rb_mono_vs_raw_ms = round(((rb_arr_mono - t_start_mono) - (rb_arr_raw - t_start_mono_raw)) * 1000.0, 3)

        rb_ms = float((rb.get('sshLegMetrics') or {}).get('endToEndDualSshMs') or rb.get('observerCallElapsedMs') or 0.0)
        rb_gates = rev4.evaluate_three_gate_admission(
            rb,
            arrival_wall_ts=rb_arr_wall,
            v3_coordinator_mod=v3_rec,
            cf_controlled_probe_mod=cf_controlled_probe,
            session_elapsed_mono_sec=0.0,
            remaining_blocks_needed=5,
        )
        rb_clk = dict(rb.get('clockBoundsCheck') or {})
        rb_clk['wallMinusMonoMs'] = rb_clk.get('sessionLocalDriftMs')
        rb_clk['sessionRawMonoDriftMs'] = rb_raw_drift_ms
        rb_clk['wallMinusMonoRawMs'] = rb_raw_drift_ms
        rb_clk['monoMinusMonoRawMs'] = rb_mono_vs_raw_ms
        rb_clk['within50msSessionDrift'] = (
            rb_clk.get('sessionLocalDriftMs') is not None and round(abs(float(rb_clk['sessionLocalDriftMs'])), 3) <= 50.0
        )
        if rb_clk.get('trusted') is True:
            rb_clock_trusted_pass_count += 1
        if rb_clk.get('sessionLocalDriftMs') is not None:
            session_drift_values_ms.append(float(rb_clk['sessionLocalDriftMs']))
        session_raw_drift_values_ms.append(rb_raw_drift_ms)
        session_mono_vs_raw_values_ms.append(rb_mono_vs_raw_ms)

        p_new_raw = rb.get('newProxyRecords')
        m_new_raw = rb.get('newMeasRecords')
        p_new = p_new_raw if isinstance(p_new_raw, list) else []
        m_new = m_new_raw if isinstance(m_new_raw, list) else []
        rb_p_seq = rb.get('proxyLedgerSeq')
        rb_m_seq = rb.get('measLedgerSeq')
        rb_p_snap_ok = (is_strict_bool_true(rb.get('proxyLedgerSnapshotConsistent')) and rb.get('ok') is True and rb.get('ledgerReadbackOk') is True)
        rb_m_snap_ok = (is_strict_bool_true(rb.get('measLedgerSnapshotConsistent')) and rb.get('ok') is True and rb.get('ledgerReadbackOk') is True)

        p_4pt = verify_round_host_four_point_cursor(
            host_scope='proxy',
            start_cursor=p_cur_before,
            observe_seq=obs_p_seq,
            readback_snapshot_seq=rb_p_seq,
            new_records=p_new,
            prev_tail_hash=proxy_tail_hash,
            obs_snapshot_consistent=obs_p_snap_ok,
            rb_snapshot_consistent=rb_p_snap_ok,
        )
        m_4pt = verify_round_host_four_point_cursor(
            host_scope='measurement',
            start_cursor=m_cur_before,
            observe_seq=obs_m_seq,
            readback_snapshot_seq=rb_m_seq,
            new_records=m_new,
            prev_tail_hash=meas_tail_hash,
            obs_snapshot_consistent=obs_m_snap_ok,
            rb_snapshot_consistent=rb_m_snap_ok,
        )

        cont_ok = bool(p_4pt['ok'] and m_4pt['ok'])
        verified_summaries = list(p_4pt['verifiedSummaries']) + list(m_4pt['verifiedSummaries'])
        if p_4pt['ok']:
            proxy_cursor = int(p_4pt['recomputedEndCursor'])
            proxy_tail_hash = p_4pt['newTailHash']
            total_proxy_new_records += len(p_new)
        else:
            seq_continuity_errors.append(f"iter_{iter_idx}:{p_4pt['reason']}")

        if m_4pt['ok']:
            meas_cursor = int(m_4pt['recomputedEndCursor'])
            meas_tail_hash = m_4pt['newTailHash']
            total_meas_new_records += len(m_new)
        else:
            seq_continuity_errors.append(f"iter_{iter_idx}:{m_4pt['reason']}")

        if cont_ok:
            for r in p_new + m_new:
                new_categories_counter[f"{r.get('hostScope')}:{r.get('category')}"] += 1
        cont_detail = f"proxy:{p_4pt['reason']};meas:{m_4pt['reason']}"

        rb_fault_reasons = list(rb_gates['collectionFaultReasons'])
        if not cont_ok:
            rb_fault_reasons.append(f'ledger_four_point_continuity_fault:{cont_detail}')
        rb_raw_ok_strict = is_strict_bool_true(rb.get('ok'))
        rb_sw_strict = is_strict_bool_true(rb.get('sandwichConsistent'))
        rb_tmr_bool_ok = is_strict_bool(rb.get('watchdogTimerStateKnown'))
        if not rb_raw_ok_strict or not rb_sw_strict or not rb_tmr_bool_ok:
            rb_fault_reasons.append('readback_required_strict_boolean_marker_failed')
        rb_is_fault = bool(rb_gates['isCollectionFault'] or not cont_ok or not rb_raw_ok_strict or not rb_sw_strict or not rb_tmr_bool_ok)
        rb_outcome_cls = 'COLLECTION_FAULT' if rb_is_fault else rb_gates['outcomeClassification']
        rb_raw_lbl = 'RAW_COLLECTION_FAULT_CANDIDATE' if rb_is_fault else rb_gates['rawOutcomeLabel']

        rb_outcome_counts[rb_outcome_cls] += 1
        all_outcome_counts[rb_outcome_cls] += 1
        raw_label_counts[rb_raw_lbl] += 1
        for rb_item in (rb_gates.get('reclassificationBasis') or []):
            reclass_basis_counts[rb_item] += 1

        rb_b_acc = rb_gates['gate3_safeExecutionWindow']['budgetAccounting']
        n_tot_new = len(p_new) + len(m_new)
        is_nonempty = (n_tot_new > 0 and cont_ok)
        rb_row = {
            'iter': iter_idx,
            'callType': 'nonempty_readback' if is_nonempty else 'empty_readback',
            'clientArrivalCst': _fmt_cst(rb_arr_wall),
            'proxyServerCst': _fmt_cst(rb.get('proxyObservedAt')),
            'measServerCst': _fmt_cst(rb.get('measObservedAt')),
            'elapsedMs': round(rb_ms, 2),
            'over750Ms': rb_ms > 750.0,
            'rawHostOk': rb_raw_ok_strict,
            'sandwichConsistent': rb.get('sandwichConsistent'),
            'watchdogTimerStateKnown': rb.get('watchdogTimerStateKnown'),
            'watchdogActive': rb.get('watchdogActive'),
            'watchdogPeriodSec': rb_b_acc.get('watchdogTimerPeriodSec'),
            'sshLegMetrics': rb.get('sshLegMetrics'),
            'dualEndClockBrackets': {
                'proxyObservedAt': rb.get('proxyObservedAt'),
                'measObservedAt': rb.get('measObservedAt'),
                'clientCallSendWallTs': round(rb_send_wall, 6),
                'clientCallSendMonoTs': round(rb_send_mono, 6),
                'clientSendMonoRawTs': round(rb_send_raw, 6),
                'clientArrivalWallTs': round(rb_arr_wall, 6),
                'clientArrivalMonoTs': round(rb_arr_mono, 6),
                'clientArrivalMonoRawTs': round(rb_arr_raw, 6),
                'proxyBracket': _sanitize_bracket(rb.get('_proxyClockBracket')),
                'measBracket': _sanitize_bracket(rb.get('_measClockBracket')),
            },
            'timingSources': dict(TIMING_SOURCES_SPEC),
            'clockBoundsEvaluation': rb_clk,
            'ledgerCursors': {
                'proxyCursorBefore': p_cur_before,
                'proxyObserveSeq': obs_p_seq,
                'proxySnapshotSeq': rb_p_seq,
                'proxyObservedSeq': rb_p_seq,
                'proxyRecomputedEndCursor': p_4pt['recomputedEndCursor'],
                'proxyCursorAfter': proxy_cursor if p_4pt['ok'] else None,
                'proxySnapshotConsistent': rb_p_snap_ok,
                'proxyFourPointOk': p_4pt['ok'],
                'newProxyRecordsCount': len(p_new),
                'measCursorBefore': m_cur_before,
                'measObserveSeq': obs_m_seq,
                'measSnapshotSeq': rb_m_seq,
                'measObservedSeq': rb_m_seq,
                'measRecomputedEndCursor': m_4pt['recomputedEndCursor'],
                'measCursorAfter': meas_cursor if m_4pt['ok'] else None,
                'measSnapshotConsistent': rb_m_snap_ok,
                'measFourPointOk': m_4pt['ok'],
                'newMeasRecordsCount': len(m_new),
                'contiguousVerified': cont_ok,
                'continuityDetail': cont_detail,
            },
            'timerSubStates': rb_gates['timerSubStates'],
            'generationRolloverState': rb_gates['generationRolloverState'],
            'rawOutcomeLabel': rb_raw_lbl,
            'outcomeClassification': rb_outcome_cls,
            'reclassificationApplied': (not rb_is_fault) and rb_gates['reclassificationApplied'],
            'reclassificationBasis': [] if rb_is_fault else rb_gates['reclassificationBasis'],
            'suppressedRawFaultCandidates': rb_gates['suppressedRawFaultCandidates'],
            'isCollectionFault': rb_is_fault,
            'collectionFaultReasons': rb_fault_reasons,
        }
        if is_nonempty:
            rb_row['verifiedRecords'] = verified_summaries
            nonempty_rb_ms_list.append(rb_ms)
            nonempty_readback_rows.append(rb_row)
        else:
            empty_rb_ms_list.append(rb_ms)
            empty_readback_rows.append(rb_row)

        elapsed_iter = float(mono_fn()) - iter_start_mono
        sleep_rem = max(0.05, float(cycle_interval_sec) - elapsed_iter)
        rem_mono = target_dur - (float(mono_fn()) - t_start_mono)
        rem_raw = target_dur - (float(mono_raw_fn()) - t_start_mono_raw)
        rem_req = max(rem_mono, rem_raw)
        if rem_req <= 0.0:
            break
        sleep_fn(min(sleep_rem, max(0.05, rem_req)))

    t_end_wall = float(clock_fn())
    t_end_mono = float(mono_fn())
    t_end_mono_raw = float(mono_raw_fn())
    actual_wall_span = round(t_end_wall - t_start_wall, 2)
    actual_mono_span = round(t_end_mono - t_start_mono, 2)
    actual_mono_raw_span = round(t_end_mono_raw - t_start_mono_raw, 2)
    actual_srv_span = (
        round(last_server_obs_ts - first_server_obs_ts, 2)
        if (first_server_obs_ts is not None and last_server_obs_ts is not None)
        else None
    )

    obs_faults = int(obs_outcome_counts.get('COLLECTION_FAULT', 0))
    rb_faults = int(rb_outcome_counts.get('COLLECTION_FAULT', 0))

    out_doc: dict[str, Any] = {
        'rehearsalVersion': 'v4_rev5_live_zero_download_rehearsal',
        'modeLabel': mode_label,
        'executionClientAndSshMethod': execution_client_description,
        'zeroProductionWrites': True,
        'zeroExperimentDownloads': True,
        'onlineExperimentAuthorized': False,
        'timingSources': dict(TIMING_SOURCES_SPEC),
        'pollingContract': {
            'targetDurationSec': round(target_dur, 3),
            'targetPairs': int(round(target_dur / float(cycle_interval_sec))) if float(cycle_interval_sec) > 0.0 else 0,
            'cycleIntervalSec': round(float(cycle_interval_sec), 3),
            'allowedJitterSec': round(eff_jitter, 3),
            'maxAllowedAdjacentGapSec': round(float(cycle_interval_sec) + eff_jitter, 3),
        },
        'sessionClockAnchor': {
            'anchorWallTs': round(t_start_wall, 6),
            'anchorMonoTs': round(t_start_mono, 6),
            'anchorMonoRawTs': round(t_start_mono_raw, 6),
        },
        'timeSpan': {
            'targetDurationSec': target_dur,
            'actualContinuousWallSec': actual_wall_span,
            'actualContinuousMonoSec': actual_mono_span,
            'actualContinuousMonoRawSec': actual_mono_raw_span,
            'actualServerNtpSpanSec': actual_srv_span,
            'wallMinusMonotonicSessionMs': round(((t_end_wall - t_start_wall) - (t_end_mono - t_start_mono)) * 1000.0, 3),
            'wallMinusMonotonicRawSessionMs': round(((t_end_wall - t_start_wall) - (t_end_mono_raw - t_start_mono_raw)) * 1000.0, 3),
            'monotonicMinusMonotonicRawSessionMs': round(((t_end_mono - t_start_mono) - (t_end_mono_raw - t_start_mono_raw)) * 1000.0, 3),
            'clientStartCst': _fmt_cst(t_start_wall),
            'clientEndCst': _fmt_cst(t_end_wall),
            'firstServerCst': observe_rows[0]['proxyServerCst'] if observe_rows else None,
            'lastServerCst': observe_rows[-1]['proxyServerCst'] if observe_rows else None,
            'distinctWatchdogCompletionsObserved': len(watchdog_ticks_seen),
            'generationsObserved': generations_seen,
        },
        'latencyAndTimeoutByPhaseMs': {
            'percentileMethod': 'inclusive linear (order-statistic P95 also reported)',
            'observe': summarize_latency_ms(observe_ms_list),
            'emptyReadback': summarize_latency_ms(empty_rb_ms_list),
            'nonemptyContiguousReadback': summarize_latency_ms(nonempty_rb_ms_list),
        },
        'clockAndSessionDriftAuditMs': {
            'clockOffsetLimitMs': 200.0,
            'sessionCumulativeDriftLimitMs': 50.0,
            'timestampsShiftedExPostFacto': False,
            'observeSamplesClockTrustedCount': obs_clock_trusted_pass_count,
            'readbackSamplesClockTrustedCount': rb_clock_trusted_pass_count,
            'totalObserveSamples': len(observe_rows),
            'totalReadbackSamples': len(empty_readback_rows) + len(nonempty_readback_rows),
            'sessionCumulativeDriftRangeMs': (
                [round(min(session_drift_values_ms), 3), round(max(session_drift_values_ms), 3)]
                if session_drift_values_ms else None
            ),
            'sessionMaxAbsDriftMs': (
                round(max(abs(x) for x in session_drift_values_ms), 3)
                if session_drift_values_ms else None
            ),
            'threeClockSourceDifferentialMs': {
                'wallMinusMonotonicRangeMs': (
                    [round(min(session_drift_values_ms), 3), round(max(session_drift_values_ms), 3)]
                    if session_drift_values_ms else None
                ),
                'wallMinusMonotonicRawRangeMs': (
                    [round(min(session_raw_drift_values_ms), 3), round(max(session_raw_drift_values_ms), 3)]
                    if session_raw_drift_values_ms else None
                ),
                'monotonicMinusMonotonicRawRangeMs': (
                    [round(min(session_mono_vs_raw_values_ms), 3), round(max(session_mono_vs_raw_values_ms), 3)]
                    if session_mono_vs_raw_values_ms else None
                ),
            },
            'interServerProxyMinusMeasBoundsMs': {
                'globalMinLowerBoundMs': round(min(inter_srv_min_bounds), 2) if inter_srv_min_bounds else None,
                'midpointP50Ms': summarize_latency_ms([abs(x) for x in inter_srv_midpoints])['p50Ms'],
                'midpointMaxAbsMs': round(max(abs(x) for x in inter_srv_midpoints), 2) if inter_srv_midpoints else None,
                'globalMaxUpperBoundMs': round(max(inter_srv_max_bounds), 2) if inter_srv_max_bounds else None,
            },
            'proxyMinusClientOffsetMs': {
                'midpointSignedRangeMs': (
                    [round(min(client_proxy_midpoints), 2), round(max(client_proxy_midpoints), 2)]
                    if client_proxy_midpoints else None
                ),
                'worstCaseAbsSummary': summarize_latency_ms(client_proxy_worst_abs),
            },
            'measMinusClientOffsetMs': {
                'midpointSignedRangeMs': (
                    [round(min(client_meas_midpoints), 2), round(max(client_meas_midpoints), 2)]
                    if client_meas_midpoints else None
                ),
                'worstCaseAbsSummary': summarize_latency_ms(client_meas_worst_abs),
            },
        },
        'sequenceContinuityAudit': {
            'contiguousVerified': len(seq_continuity_errors) == 0,
            'continuityErrors': seq_continuity_errors,
            'proxyInitialSeq': proxy_initial_seq,
            'proxyFinalSeq': proxy_cursor,
            'totalNewProxyRecordsVerified': total_proxy_new_records,
            'measInitialSeq': meas_initial_seq,
            'measFinalSeq': meas_cursor,
            'totalNewMeasRecordsVerified': total_meas_new_records,
            'newRecordsByScopeAndCategory': dict(new_categories_counter),
        },
        'admissionAndFaultSeparationSummary': {
            'totalObserveSamples': len(observe_rows),
            'totalReadbackSamples': len(empty_readback_rows) + len(nonempty_readback_rows),
            'totalCallsEvaluated': len(observe_rows) + len(empty_readback_rows) + len(nonempty_readback_rows),
            'rawOutcomeLabelCounts': dict(raw_label_counts),
            'observeOutcomeClassificationCounts': dict(obs_outcome_counts),
            'readbackOutcomeClassificationCounts': dict(rb_outcome_counts),
            'outcomeClassificationCounts': dict(all_outcome_counts),
            'reclassificationBasisCounts': dict(reclass_basis_counts),
            'observeCollectionFaultCount': obs_faults,
            'readbackCollectionFaultCount': rb_faults,
            'collectionFaultCount': obs_faults + rb_faults,
            'expectedRejectionCount': int(obs_outcome_counts.get('EXPECTED_REJECTION', 0)),
            'technicalGatesReadyAwaitingAuthCount': int(obs_outcome_counts.get('TECHNICAL_GATES_READY_AWAITING_AUTH', 0)),
            'gatePassCounts': {
                'gate1_fieldCompleteness': g1_pass,
                'gate2_fixedEndpointAndGeneration': g2_pass,
                'gate3_safeExecutionWindow': g3_pass,
                'technicalThreeGatesAllPass': all3_pass,
                'onlineExperimentAuthorized': 0,
            },
            'rejectionReasonPrefixFrequency': {
                'gate1_fieldCompleteness': dict(g1_reason_counts),
                'gate2_fixedEndpointAndGeneration': dict(g2_reason_counts),
                'gate3_safeExecutionWindow': dict(g3_reason_counts),
            },
        },
        'observeRows': observe_rows,
        'emptyReadbackRows': empty_readback_rows,
        'nonemptyReadbackRows': nonempty_readback_rows,
        'channelSecurityAndCleanupAudit': build_synthetic_fixture_channel_audit(),
    }

    # FORMAL acceptance is ALWAYS hard-fixed to 960.0s plan / 4.0s interval / <=2.0s jitter / 240 target pairs / >=900.0s + evening-peak 120s!
    out_doc['acceptanceEvaluation'] = evaluate_rehearsal_acceptance(out_doc)

    # Separate, non-formal self-test evaluation ONLY when short/non-formal simulation parameters are supplied
    eff_selftest_dur = selftest_min_duration_sec
    eff_selftest_peak = selftest_require_evening_peak_120s
    if eff_selftest_dur is None and (
        (min_acceptance_duration_sec is not None and float(min_acceptance_duration_sec) < FORMAL_MIN_CONTINUOUS_DURATION_SEC)
        or (require_evening_peak_120s is False)
        or abs(target_dur - FORMAL_TARGET_DURATION_SEC) > 1e-6
        or abs(float(cycle_interval_sec) - FORMAL_CYCLE_INTERVAL_SEC) > 1e-6
        or eff_jitter > FORMAL_MAX_ALLOWED_JITTER_SEC + 1e-6
    ):
        eff_selftest_dur = float(min_acceptance_duration_sec) if min_acceptance_duration_sec is not None else min(target_dur, FORMAL_MIN_CONTINUOUS_DURATION_SEC)
        eff_selftest_peak = bool(require_evening_peak_120s)

    if eff_selftest_dur is not None:
        out_doc['selfTestOnlyEvaluation'] = evaluate_selftest_short_threshold(
            out_doc,
            selftest_min_duration_sec=float(eff_selftest_dur),
            selftest_require_evening_peak_120s=bool(eff_selftest_peak),
            cycle_interval_sec=float(cycle_interval_sec),
            allowed_jitter_sec=eff_jitter,
        )

    return out_doc


def _is_loopback_proxy_ssh_target(proxy_target: str) -> bool:
    host_part = (proxy_target or '').strip().rsplit('@', 1)[-1].strip().strip('[]')
    if not host_part or host_part.lower() == 'localhost':
        return True
    try:
        import ipaddress as _ipaddress
        return _ipaddress.ip_address(host_part).is_loopback
    except ValueError:
        return False


def attach_channel_security_and_cleanup_audit(
    out_doc: dict[str, Any],
    channel: 'ManagedReadOnlyHybridChannel',
) -> dict[str, Any]:
    """Attach the post-teardown `channelSecurityAndCleanupAudit` from a `ManagedReadOnlyHybridChannel`
    and re-evaluate formal `acceptanceEvaluation` (and `selfTestOnlyEvaluation` if present) against it."""
    if not channel.use_ssh_control_master:
        ev_origin = 'custom_argv_non_ssh_simulation'
        is_live = False
    elif _is_loopback_proxy_ssh_target(channel.proxy_target):
        ev_origin = 'loopback_openssh_control_master_selftest'
        is_live = False
    else:
        ev_origin = 'live_host_openssh_control_master'
        is_live = True

    out_doc['channelSecurityAndCleanupAudit'] = {
        'evidenceOrigin': ev_origin,
        'isLiveHostEvidence': is_live,
        'substitutesLiveHostAcceptance': is_live,
        'securityVerification': copy.deepcopy(channel.security_audit),
        'cleanupVerification': copy.deepcopy(channel.cleanup_audit),
    }
    prev_st = out_doc.get('selfTestOnlyEvaluation')
    out_doc.pop('acceptanceEvaluation', None)
    out_doc['acceptanceEvaluation'] = evaluate_rehearsal_acceptance(out_doc)
    if isinstance(prev_st, dict):
        p_con = out_doc.get('pollingContract') or {}
        out_doc['selfTestOnlyEvaluation'] = evaluate_selftest_short_threshold(
            out_doc,
            selftest_min_duration_sec=float(prev_st.get('selfTestMinDurationSec', 1.0)),
            selftest_require_evening_peak_120s=bool(prev_st.get('selfTestRequireEveningPeak120s', False)),
            cycle_interval_sec=float(p_con.get('cycleIntervalSec', 4.0)),
            allowed_jitter_sec=float(p_con.get('allowedJitterSec', 2.0)),
        )
    return out_doc


class ChannelCleanupError(RuntimeError):
    """Raised when ManagedReadOnlyHybridChannel teardown cannot verify process, socket, and tmpfs disappearance."""

    def __init__(self, message: str, *, audit: dict[str, Any]) -> None:
        super().__init__(message)
        self.audit = audit


class ManagedReadOnlyHybridChannel:
    """Execution-endpoint runtime & real OpenSSH ControlMaster lifecycle manager:
    1. Creates `0700` ephemeral runtime directory strictly on `/proc/mounts`-verified `tmpfs` (`/dev/shm`),
       rejecting `ext4` `/tmp` or non-tmpfs mounts.
    2. Requires a MANDATORY pre-approved dedicated SSH identity (`proxy_key_file`) and pinned `proxy_known_hosts_file`
       located OUTSIDE temporary directories (`/tmp`, `/var/tmp`, `/dev/shm`, `/run`) and NOT on `tmpfs`, verifying
       owner UID, parent permissions, and `0400`/`0600` mode, with zero key copying and zero default-identity fallback.
    3. Establishes real OpenSSH `ControlMaster` (`-F /dev/null -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes`),
       binding `(pid, uid, starttimeTicks, controlSockPath)` from `/proc/<pid>` with bounded query timeouts.
    4. Implements an explicit retryable cleanup state machine (`idle` -> `cleaning` -> `verified_complete` |
       `retryable_failure`): bounded `ssh -O check` and `ssh -O exit` timeouts ALWAYS proceed into teardown,
       verifying session ownership before signaling any PID, physically verifying disappearance of process, socket,
       and `tmpfs` directory, and failing closed with retained diagnostics on unknown identity or lingering residue.
    """

    def __init__(
        self,
        *,
        runtime_tmpfs_parent: Path = Path('/dev/shm'),
        mounts_file: Path = Path('/proc/mounts'),
        proxy_target: str,
        proxy_known_hosts_file: Path | None,
        proxy_key_file: Path | None,
        proxy_port: int | None = None,
        expected_proxy_host_token: str | None = None,
        meas_local_kwargs: dict[str, Any] | None = None,
        meas_env: dict[str, str] | None = None,
        proxy_env: dict[str, str] | None = None,
        custom_proxy_channel_argv: list[str] | None = None,
        use_ssh_control_master: bool = True,
        mux_query_timeout_sec: float = 2.0,
        mux_exit_timeout_sec: float = 3.0,
        mux_term_wait_sec: float = 0.5,
        mux_kill_wait_sec: float = 0.3,
        proc_root: Path = Path('/proc'),
    ) -> None:
        self.runtime_tmpfs_parent = Path(runtime_tmpfs_parent)
        self.mounts_file = Path(mounts_file)
        self.proxy_target = proxy_target.strip()
        self.proxy_known_hosts_file = Path(proxy_known_hosts_file) if proxy_known_hosts_file is not None and str(proxy_known_hosts_file).strip() else None
        self.proxy_key_file = Path(proxy_key_file) if proxy_key_file is not None and str(proxy_key_file).strip() else None
        self.proxy_port = proxy_port
        self.expected_proxy_host_token = expected_proxy_host_token
        self.meas_local_kwargs = dict(meas_local_kwargs or {})
        self.meas_env = meas_env
        self.proxy_env = proxy_env
        self.custom_proxy_channel_argv = list(custom_proxy_channel_argv) if custom_proxy_channel_argv is not None else None
        self.use_ssh_control_master = bool(use_ssh_control_master and custom_proxy_channel_argv is None)
        self.mux_query_timeout_sec = max(0.05, float(mux_query_timeout_sec))
        self.mux_exit_timeout_sec = max(0.05, float(mux_exit_timeout_sec))
        self.mux_term_wait_sec = max(0.02, float(mux_term_wait_sec))
        self.mux_kill_wait_sec = max(0.02, float(mux_kill_wait_sec))
        self.proc_root = Path(proc_root)

        self.runtime_dir: Path | None = None
        self.control_sock: Path | None = None
        self.mux_master_pid: int | None = None
        self.mux_master_identity: dict[str, Any] | None = None
        self.last_mux_establish_rc: int | None = None
        self._had_active_control_sock = False
        self._unidentified_mux_exit_failure = False
        self._prev_sigterm: Any = None
        self._prev_sigint: Any = None
        self._signals_installed = False
        self.cleanup_state: str = 'idle'
        self.cleanup_attempts: int = 0
        self._diagnostics_log: list[str] = []
        self.security_audit: dict[str, Any] = {}
        self.cleanup_audit: dict[str, Any] = {
            'ok': False,
            'cleanupState': 'idle',
            'verifiedComplete': False,
            'cleanupAttempts': 0,
            'channelMode': 'real_openssh_control_master' if self.use_ssh_control_master else 'custom_argv_non_ssh_simulation_no_control_master',
            'cleanedUp': False,
            'muxExitInvoked': False,
            'muxExitTimedOut': False,
            'muxExitReturnCode': None,
            'muxMasterPidRecorded': None,
            'muxMasterIdentityVerified': None,
            'muxMasterPidTerminated': None,
            'controlSocketRemoved': False,
            'runtimeTmpfsDirRemoved': False,
            'zeroKeyFilesEverCreatedInTmpfs': True,
            'failureReasons': [],
            'diagnostics': [],
        }

    @property
    def _cleaned_up(self) -> bool:
        return self.cleanup_state == 'verified_complete'

    def __enter__(self) -> 'ManagedReadOnlyHybridChannel':
        if not self.runtime_tmpfs_parent.is_dir():
            raise RuntimeError(f'tmpfs_parent_missing:{self.runtime_tmpfs_parent}')
        run_dir = self.runtime_tmpfs_parent / f"cf-v4-rev5-ro-{os.getuid()}-{secrets.token_hex(8)}"
        os.mkdir(str(run_dir), 0o700)
        os.chmod(str(run_dir), 0o700)
        self.runtime_dir = run_dir

        ok_fs, rsn_fs, meta_fs = rev5.verify_tmpfs_runtime_directory(run_dir, mounts_file=self.mounts_file)
        if not ok_fs:
            shutil.rmtree(run_dir, ignore_errors=True)
            self.runtime_dir = None
            raise RuntimeError(rsn_fs)

        ok_cr, rsn_cr, meta_cr = rev5.verify_inplace_readonly_ssh_credentials(
            known_hosts_file=self.proxy_known_hosts_file,
            key_file=self.proxy_key_file,
            expected_host_token=self.expected_proxy_host_token,
            forbid_inside_dirs=[run_dir, self.runtime_tmpfs_parent],
            mounts_file=self.mounts_file,
        )
        if not ok_cr:
            shutil.rmtree(run_dir, ignore_errors=True)
            self.runtime_dir = None
            raise RuntimeError(rsn_cr)

        self.control_sock = run_dir / 'cm_p.sock'
        self.security_audit = {
            'channelMode': 'real_openssh_control_master' if self.use_ssh_control_master else 'custom_argv_non_ssh_simulation_no_control_master',
            'tmpfsRuntimeVerification': meta_fs,
            'sshCredentialAndHostKeyVerification': meta_cr,
            'strictHostKeyChecking': 'yes',
            'privateKeyCopied': False,
            'defaultIdentityFallbackDisabled': True,
        }

        def _sig_cleanup(signum: int, _frame: Any) -> None:
            self.cleanup(raise_on_failure=False)
            raise SystemExit(128 + int(signum))

        self._prev_sigterm = signal.getsignal(signal.SIGTERM)
        self._prev_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGTERM, _sig_cleanup)
        signal.signal(signal.SIGINT, _sig_cleanup)
        self._signals_installed = True
        return self

    def _restore_signal_handlers(self) -> None:
        if not self._signals_installed:
            return
        if self._prev_sigterm is not None:
            signal.signal(signal.SIGTERM, self._prev_sigterm)
        if self._prev_sigint is not None:
            signal.signal(signal.SIGINT, self._prev_sigint)
        self._signals_installed = False

    def _read_proc_mux_snapshot(self, pid: int) -> dict[str, Any] | None:
        if pid <= 0:
            return None
        pdir = self.proc_root / str(int(pid))
        try:
            pst = os.stat(str(pdir))
            stat_txt = (pdir / 'stat').read_text(encoding='utf-8', errors='replace')
            rparen = stat_txt.rfind(')')
            if rparen <= 0:
                return None
            comm = stat_txt[stat_txt.find('(') + 1:rparen]
            after_fields = stat_txt[rparen + 2:].split()
            if len(after_fields) < 20:
                return None
            state_ch = after_fields[0]
            starttime_ticks = int(after_fields[19])
            raw_cmd = (pdir / 'cmdline').read_bytes()
            cmd_tokens = [t.decode('utf-8', errors='replace') for t in raw_cmd.split(b'\x00') if t]
            cmd_joined = ' '.join(cmd_tokens)
            return {
                'pid': int(pid),
                'uid': int(pst.st_uid),
                'comm': comm,
                'state': state_ch,
                'starttimeTicks': starttime_ticks,
                'cmdlineJoined': cmd_joined,
            }
        except (OSError, ValueError):
            return None

    def _probe_control_sock_kernel_owner_pid(self) -> int | None:
        """Identify the exact local process bound to `self.control_sock` via Linux kernel `SO_PEERCRED`
        or `/proc/net/unix` + `/proc/<pid>/fd` socket inode matching (succeeds even if master is SIGSTOPped)."""
        if self.control_sock is None or not os.path.lexists(str(self.control_sock)):
            return None
        sock_path_str = str(self.control_sock)
        # Method 1: Kernel SO_PEERCRED on AF_UNIX stream socket
        if hasattr(socket, 'SO_PEERCRED'):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(0.15)
                s.connect(sock_path_str)
                import struct as _struct
                creds = s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _struct.calcsize('3i'))
                peer_pid, peer_uid, _ = _struct.unpack('3i', creds)
                if peer_pid > 0 and peer_uid == os.geteuid():
                    return int(peer_pid)
            except OSError:
                pass
            finally:
                try:
                    s.close()
                except OSError:
                    pass

        # Method 2: Match socket inode in `/proc/net/unix` against `/proc/<pid>/fd/*`
        net_unix = self.proc_root / 'net' / 'unix'
        target_inodes: set[str] = set()
        if net_unix.is_file():
            try:
                for ln in net_unix.read_text(encoding='utf-8', errors='replace').splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) >= 8 and parts[7] == sock_path_str and parts[6].isdigit() and int(parts[6]) > 0:
                        target_inodes.add(f'socket:[{parts[6]}]')
            except OSError:
                pass
        if target_inodes and self.proc_root.is_dir():
            try:
                for ent in self.proc_root.iterdir():
                    if not ent.name.isdigit():
                        continue
                    cpid = int(ent.name)
                    if cpid == os.getpid():
                        continue
                    fd_dir = ent / 'fd'
                    try:
                        if os.stat(str(ent)).st_uid != os.geteuid():
                            continue
                        for fd_ent in fd_dir.iterdir():
                            try:
                                if os.readlink(str(fd_ent)) in target_inodes:
                                    return cpid
                            except OSError:
                                continue
                    except OSError:
                        continue
            except OSError:
                pass
        return None

    def _pid_holds_session_control_sock(self, pid: int) -> bool:
        if self.control_sock is None:
            return False
        k_pid = self._probe_control_sock_kernel_owner_pid()
        if k_pid is not None and k_pid == int(pid):
            return True
        sock_path_str = str(self.control_sock)
        net_unix = self.proc_root / 'net' / 'unix'
        inodes: set[str] = set()
        if net_unix.is_file():
            try:
                for ln in net_unix.read_text(encoding='utf-8', errors='replace').splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) >= 8 and parts[7] == sock_path_str and parts[6].isdigit() and int(parts[6]) > 0:
                        inodes.add(f'socket:[{parts[6]}]')
            except OSError:
                pass
        if inodes:
            fd_dir = self.proc_root / str(int(pid)) / 'fd'
            try:
                for fd_ent in fd_dir.iterdir():
                    try:
                        if os.readlink(str(fd_ent)) in inodes:
                            return True
                    except OSError:
                        continue
            except OSError:
                pass
        return False

    def _matches_this_session_mux(self, snap: dict[str, Any] | None, *, trusted_from_control_sock: bool = False) -> tuple[bool, str]:
        if snap is None:
            return False, 'proc_entry_missing_or_unreadable'
        if self.control_sock is None:
            return False, 'control_sock_unset'
        if snap['uid'] != os.geteuid():
            return False, f"uid_mismatch:proc={snap['uid']}_want={os.geteuid()}"
        sock_str = str(self.control_sock)
        comm_l = snap['comm'].lower()
        cmd_j = snap['cmdlineJoined']
        is_ssh_proc = (
            comm_l == 'ssh'
            or cmd_j.startswith('ssh ')
            or cmd_j.startswith('ssh:')
            or '/ssh ' in cmd_j
        )
        if not is_ssh_proc:
            return False, f"not_ssh_process:comm={snap['comm']}"

        if self.mux_master_identity is not None:
            exp_pid = self.mux_master_identity.get('pid')
            exp_ticks = self.mux_master_identity.get('starttimeTicks')
            if exp_pid == snap['pid'] and exp_ticks is not None:
                if snap['starttimeTicks'] != exp_ticks:
                    return False, f"pid_reused_starttime_mismatch:got={snap['starttimeTicks']}_want={exp_ticks}"
                return True, 'verified_by_bound_pid_and_starttime_ticks'

        if sock_str in cmd_j:
            return True, 'verified_by_control_sock_in_cmdline'
        if trusted_from_control_sock or self._pid_holds_session_control_sock(int(snap['pid'])):
            return True, 'verified_by_kernel_control_socket_ownership'
        return False, 'control_sock_not_matched_in_cmdline_or_kernel_socket'

    def _bind_verified_mux_pid(self, pid: int, *, trusted_from_control_sock: bool = False) -> bool:
        snap = self._read_proc_mux_snapshot(pid)
        ok_m, rsn_m = self._matches_this_session_mux(snap, trusted_from_control_sock=trusted_from_control_sock)
        if ok_m and snap is not None:
            self.mux_master_pid = int(pid)
            self.mux_master_identity = {
                'pid': int(pid),
                'uid': snap['uid'],
                'starttimeTicks': snap['starttimeTicks'],
                'controlSock': str(self.control_sock),
                'verificationBasis': rsn_m,
            }
            return True
        self._diagnostics_log.append(f'bind_mux_pid_unverified:pid={pid}:{rsn_m}')
        return False

    def _discover_session_mux_pid_from_proc(self) -> int | None:
        if self.control_sock is None or not self.proc_root.is_dir():
            return None
        k_pid = self._probe_control_sock_kernel_owner_pid()
        if k_pid is not None and self._bind_verified_mux_pid(k_pid, trusted_from_control_sock=True):
            self._diagnostics_log.append(f'discovered_session_mux_pid_from_kernel_sock:{k_pid}')
            return k_pid
        try:
            entries = list(self.proc_root.iterdir())
        except OSError:
            return None
        for ent in entries:
            nm = ent.name
            if not nm.isdigit():
                continue
            cand_pid = int(nm)
            if cand_pid == os.getpid():
                continue
            snap = self._read_proc_mux_snapshot(cand_pid)
            ok_m, rsn_m = self._matches_this_session_mux(snap)
            if ok_m and snap is not None:
                self.mux_master_pid = cand_pid
                self.mux_master_identity = {
                    'pid': cand_pid,
                    'uid': snap['uid'],
                    'starttimeTicks': snap['starttimeTicks'],
                    'controlSock': str(self.control_sock),
                    'verificationBasis': rsn_m,
                }
                self._diagnostics_log.append(f'discovered_session_mux_pid_from_proc:{cand_pid}')
                return cand_pid
        return None

    def _query_mux_master_pid(self) -> tuple[bool, int | None]:
        if not self.use_ssh_control_master or self.control_sock is None or not self.control_sock.exists():
            return False, None
        chk_argv = [
            'ssh', '-F', '/dev/null', '-O', 'check',
            '-o', f'ControlPath={self.control_sock}',
            self.proxy_target,
        ]
        try:
            chk = subprocess.run(
                chk_argv,
                env=self.proxy_env,
                capture_output=True,
                text=True,
                timeout=self.mux_query_timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self._diagnostics_log.append(f'mux_pid_query_timeout:{self.mux_query_timeout_sec}s')
            return False, None
        except OSError as exc:
            self._diagnostics_log.append(f'mux_pid_query_oserror:{type(exc).__name__}')
            return False, None

        if chk.returncode != 0:
            return False, None
        combined = f'{chk.stdout}\n{chk.stderr}'
        m = re.search(r'pid=(\d+)', combined)
        pid_val = int(m.group(1)) if m else None
        if pid_val is not None:
            if not self._bind_verified_mux_pid(pid_val, trusted_from_control_sock=True):
                self.mux_master_pid = pid_val
        return True, pid_val

    def ensure_transport(self) -> None:
        if not self.use_ssh_control_master or self.control_sock is None:
            return
        alive, _ = self._query_mux_master_pid()
        if alive:
            self._had_active_control_sock = True
            return
        assert self.proxy_known_hosts_file is not None and self.proxy_key_file is not None
        mux_argv = rev5.build_verified_proxy_ssh_mux_argv(
            proxy_target=self.proxy_target,
            control_sock=self.control_sock,
            known_hosts_file=self.proxy_known_hosts_file,
            key_file=self.proxy_key_file,
            port=self.proxy_port,
        )
        p_mux = subprocess.run(mux_argv, env=self.proxy_env, capture_output=True, text=True, timeout=8.0, check=False)
        self.last_mux_establish_rc = p_mux.returncode
        if p_mux.returncode != 0:
            raise RuntimeError(f'ssh_control_master_establish_failed:rc={p_mux.returncode}')
        self._had_active_control_sock = True
        _, q_pid = self._query_mux_master_pid()
        if q_pid is None and self.mux_master_pid is None:
            self._discover_session_mux_pid_from_proc()

    def proxy_call_argv(self) -> list[str]:
        if self.custom_proxy_channel_argv is not None:
            return list(self.custom_proxy_channel_argv)
        assert self.control_sock is not None and self.proxy_known_hosts_file is not None and self.proxy_key_file is not None
        return rev5.build_verified_proxy_ssh_call_argv(
            proxy_target=self.proxy_target,
            control_sock=self.control_sock,
            known_hosts_file=self.proxy_known_hosts_file,
            key_file=self.proxy_key_file,
            port=self.proxy_port,
        )

    def sample(
        self,
        *,
        since_proxy_seq: int | None = None,
        since_meas_seq: int | None = None,
        session_clock_anchor: dict[str, float] | None = None,
        clock_fn: Callable[[], float] = time.time,
        mono_fn: Callable[[], float] = time.monotonic,
    ) -> dict[str, Any]:
        return rev5.execute_hybrid_local_meas_constrained_proxy_sample(
            proxy_channel_argv=self.proxy_call_argv(),
            proxy_env=self.proxy_env,
            meas_local_kwargs=self.meas_local_kwargs,
            meas_env=self.meas_env,
            since_proxy_seq=since_proxy_seq,
            since_meas_seq=since_meas_seq,
            session_clock_anchor=session_clock_anchor,
            clock_fn=clock_fn,
            mono_fn=mono_fn,
        )

    @staticmethod
    def _is_pid_alive(pid: int | None) -> bool:
        if pid is None or pid <= 0:
            return False
        try:
            os.kill(pid, 0)
            # Reap check for zombie processes (`Z`) in `/proc/<pid>/stat` so exited children don't masquerade as alive
            stat_p = Path(f'/proc/{int(pid)}/stat')
            if stat_p.is_file():
                st_txt = stat_p.read_text(encoding='utf-8', errors='replace')
                rp = st_txt.rfind(')')
                if rp > 0:
                    flds = st_txt[rp + 2:].split()
                    if flds and flds[0] == 'Z':
                        return False
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    def _is_bound_session_process_alive(self) -> tuple[bool, bool, str]:
        """Returns `(is_alive, identity_verified, detail)` for `self.mux_master_pid`."""
        pid = self.mux_master_pid
        if pid is None or pid <= 0:
            return False, True, 'no_pid_recorded'
        if not self._is_pid_alive(pid):
            return False, True, 'pid_not_alive'
        snap = self._read_proc_mux_snapshot(pid)
        if snap is None:
            if not self._is_pid_alive(pid):
                return False, True, 'pid_exited_during_proc_read'
            return True, False, 'pid_alive_but_proc_unreadable'
        if self.mux_master_identity is not None:
            exp_ticks = self.mux_master_identity.get('starttimeTicks')
            if exp_ticks is not None and snap['starttimeTicks'] != exp_ticks:
                # Original session process already exited; OS reused PID for a newer process
                return False, True, 'original_session_process_exited_pid_reused_by_newer_process'
        ok_m, rsn_m = self._matches_this_session_mux(snap)
        if not ok_m:
            return True, False, f'unverified_live_pid:{rsn_m}'
        return True, True, 'session_mux_alive_and_verified'

    def cleanup(self, *, raise_on_failure: bool = False) -> dict[str, Any]:
        sock_present_now = (self.control_sock is not None and os.path.lexists(str(self.control_sock)))
        dir_present_now = (self.runtime_dir is not None and os.path.lexists(str(self.runtime_dir)))
        sess_alive_now, _, _ = self._is_bound_session_process_alive()

        if (
            self.cleanup_state == 'verified_complete'
            and not sock_present_now
            and not dir_present_now
            and not sess_alive_now
        ):
            return self.cleanup_audit

        self.cleanup_state = 'cleaning'
        self.cleanup_attempts += 1
        failure_reasons: list[str] = []

        zero_keys = bool(self.cleanup_audit.get('zeroKeyFilesEverCreatedInTmpfs', True))
        if self.runtime_dir is not None and self.runtime_dir.is_dir():
            try:
                for child in self.runtime_dir.rglob('*'):
                    if child.is_file() and child.name != 'cm_p.sock':
                        zero_keys = False
            except OSError as exc:
                self._diagnostics_log.append(f'runtime_dir_scan_oserror:{type(exc).__name__}')

        mux_invoked = bool(self.cleanup_audit.get('muxExitInvoked', False))
        mux_timed_out = bool(self.cleanup_audit.get('muxExitTimedOut', False))
        mux_exit_rc: int | None = self.cleanup_audit.get('muxExitReturnCode')
        pid_identity_verified: bool | None = self.mux_master_identity is not None

        try:
            # 1. Bounded `ssh -O check` / `/proc` discovery & bounded `ssh -O exit`
            if self.use_ssh_control_master and self.control_sock is not None and os.path.lexists(str(self.control_sock)):
                self._had_active_control_sock = True
                if self.mux_master_pid is None:
                    self._query_mux_master_pid()
                if self.mux_master_pid is None:
                    self._discover_session_mux_pid_from_proc()

                mux_invoked = True
                try:
                    p_ex = subprocess.run(
                        ['ssh', '-F', '/dev/null', '-O', 'exit', '-o', f'ControlPath={self.control_sock}', self.proxy_target],
                        env=self.proxy_env,
                        capture_output=True,
                        text=True,
                        timeout=self.mux_exit_timeout_sec,
                        check=False,
                    )
                    mux_exit_rc = p_ex.returncode
                    mux_timed_out = False
                    if mux_exit_rc == 0:
                        self._unidentified_mux_exit_failure = False
                    elif self.mux_master_pid is None:
                        self._discover_session_mux_pid_from_proc()
                        if self.mux_master_pid is None and self.last_mux_establish_rc == 0:
                            self._unidentified_mux_exit_failure = True
                            self._diagnostics_log.append(f'mux_exit_nonzero_rc_{mux_exit_rc}_without_identified_pid')
                except subprocess.TimeoutExpired:
                    mux_timed_out = True
                    self._diagnostics_log.append(f'mux_exit_timeout:{self.mux_exit_timeout_sec}s')
                    if self.mux_master_pid is None:
                        self._discover_session_mux_pid_from_proc()
                    if self.mux_master_pid is None:
                        self._unidentified_mux_exit_failure = True
                except OSError as exc:
                    self._diagnostics_log.append(f'mux_exit_oserror:{type(exc).__name__}')
                    if self.mux_master_pid is None:
                        self._discover_session_mux_pid_from_proc()
                    if self.mux_master_pid is None:
                        self._unidentified_mux_exit_failure = True

            # 2. Terminate master process ONLY after verifying it belongs to THIS session!
            if self.mux_master_pid is not None:
                alive1, ver1, det1 = self._is_bound_session_process_alive()
                pid_identity_verified = ver1
                if alive1 and not ver1:
                    self._diagnostics_log.append(f'refused_signal_unverified_pid:{self.mux_master_pid}:{det1}')
                    failure_reasons.append(f'unverified_pid_refused_signal:{self.mux_master_pid}:{det1}')
                elif alive1 and ver1:
                    dl = time.monotonic() + self.mux_term_wait_sec
                    while time.monotonic() < dl:
                        al_w, _, _ = self._is_bound_session_process_alive()
                        if not al_w:
                            break
                        time.sleep(0.02)

                    al2, ver2, _ = self._is_bound_session_process_alive()
                    if al2 and ver2:
                        try:
                            os.kill(self.mux_master_pid, signal.SIGTERM)
                            self._diagnostics_log.append(f'sent_sigterm_to_verified_mux_pid:{self.mux_master_pid}')
                        except OSError as exc:
                            self._diagnostics_log.append(f'sigterm_oserror:{type(exc).__name__}')
                        dl2 = time.monotonic() + self.mux_kill_wait_sec
                        while time.monotonic() < dl2:
                            al_w2, _, _ = self._is_bound_session_process_alive()
                            if not al_w2:
                                break
                            time.sleep(0.02)

                    al3, ver3, _ = self._is_bound_session_process_alive()
                    if al3 and ver3:
                        try:
                            os.kill(self.mux_master_pid, signal.SIGKILL)
                            self._diagnostics_log.append(f'sent_sigkill_to_verified_mux_pid:{self.mux_master_pid}')
                        except OSError as exc:
                            self._diagnostics_log.append(f'sigkill_oserror:{type(exc).__name__}')
                        dl3 = time.monotonic() + self.mux_kill_wait_sec
                        while time.monotonic() < dl3:
                            al_w3, _, _ = self._is_bound_session_process_alive()
                            if not al_w3:
                                break
                            time.sleep(0.02)

                # Once a verified session PID is confirmed dead, clear any earlier unidentified-exit latch
                al_fin, ver_fin, _ = self._is_bound_session_process_alive()
                if not al_fin and ver_fin and self.mux_master_identity is not None:
                    self._unidentified_mux_exit_failure = False

            # 3. Remove control socket & runtime tmpfs directory even if step 1/2 timed out or failed
            if self.control_sock is not None and os.path.lexists(str(self.control_sock)):
                try:
                    self.control_sock.unlink()
                except OSError as exc:
                    self._diagnostics_log.append(f'control_sock_unlink_failed:{type(exc).__name__}')

            if self.runtime_dir is not None and os.path.lexists(str(self.runtime_dir)):
                rmtree_errs: list[str] = []

                def _on_rm_err(_fn: Any, _path: Any, exc_info: Any) -> None:
                    et = exc_info[0].__name__ if exc_info and exc_info[0] else 'OSError'
                    rmtree_errs.append(et)

                shutil.rmtree(self.runtime_dir, ignore_errors=False, onerror=_on_rm_err)
                if rmtree_errs:
                    self._diagnostics_log.append(f"runtime_dir_rmtree_errors:{','.join(rmtree_errs[:3])}")
        finally:
            # 4. Physical post-cleanup verification of process, socket, and tmpfs directory disappearance
            sock_removed = (self.control_sock is None or not os.path.lexists(str(self.control_sock)))
            dir_removed = (self.runtime_dir is None or not os.path.lexists(str(self.runtime_dir)))
            if not sock_removed:
                failure_reasons.append('control_socket_still_exists')
            if not dir_removed:
                failure_reasons.append('runtime_tmpfs_dir_still_exists')
            if not zero_keys:
                failure_reasons.append('unexpected_non_socket_file_detected_in_tmpfs')

            pid_dead: bool | None = None
            if self.mux_master_pid is not None:
                al_end, ver_end, det_end = self._is_bound_session_process_alive()
                pid_identity_verified = ver_end
                if al_end:
                    pid_dead = False
                    if ver_end:
                        failure_reasons.append(f'mux_master_pid_still_alive:{self.mux_master_pid}')
                    elif not any(r.startswith('unverified_pid_refused_signal:') for r in failure_reasons):
                        failure_reasons.append(f'unverified_pid_refused_signal:{self.mux_master_pid}:{det_end}')
                else:
                    pid_dead = True
            elif self._unidentified_mux_exit_failure:
                # Re-check `/proc` one last time in case a late-discovered session mux process is still running
                late_pid = self._discover_session_mux_pid_from_proc()
                if late_pid is not None:
                    pid_dead = False
                    failure_reasons.append(f'late_discovered_mux_master_still_alive:{late_pid}')
                else:
                    pid_identity_verified = False
                    failure_reasons.append('mux_master_identity_unknown_after_exit_failure')

            ok_all = (len(failure_reasons) == 0 and sock_removed and dir_removed and zero_keys)
            self.cleanup_state = 'verified_complete' if ok_all else 'retryable_failure'
            if ok_all:
                self._restore_signal_handlers()

            self.cleanup_audit = {
                'ok': ok_all,
                'cleanupState': self.cleanup_state,
                'verifiedComplete': ok_all,
                'cleanupAttempts': self.cleanup_attempts,
                'channelMode': 'real_openssh_control_master' if self.use_ssh_control_master else 'custom_argv_non_ssh_simulation_no_control_master',
                'cleanedUp': ok_all,
                'muxExitInvoked': mux_invoked,
                'muxExitTimedOut': mux_timed_out,
                'muxExitReturnCode': mux_exit_rc,
                'muxMasterPidRecorded': self.mux_master_pid,
                'muxMasterIdentityVerified': pid_identity_verified,
                'muxMasterPidTerminated': pid_dead,
                'controlSocketRemoved': sock_removed,
                'runtimeTmpfsDirRemoved': dir_removed,
                'zeroKeyFilesEverCreatedInTmpfs': zero_keys,
                'failureReasons': failure_reasons,
                'diagnostics': list(self._diagnostics_log),
            }

        if raise_on_failure and not self.cleanup_audit['ok']:
            raise ChannelCleanupError(
                f"hybrid_channel_cleanup_failed:{';'.join(self.cleanup_audit['failureReasons'])}",
                audit=self.cleanup_audit,
            )
        return self.cleanup_audit

    def __exit__(self, _exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        try:
            audit = self.cleanup(raise_on_failure=False)
        finally:
            self._restore_signal_handlers()
        if not audit['ok'] and _exc_type is None:
            raise ChannelCleanupError(
                f"hybrid_channel_cleanup_unverified_or_residue:{';'.join(audit['failureReasons'])}",
                audit=audit,
            )


def main() -> int:
    env_epilog = """Required environment variables (placeholders only; never falls back to default ~/.ssh keys or SSH agent):
  CF_V4_PROXY_SSH_TARGET="<dedicated-ro-user>@<Host-Proxy-LAN-IP>"
  CF_V4_PROXY_KNOWN_HOSTS_FILE="/etc/cf-v4-rehearsal/proxy_known_hosts"
  CF_V4_PROXY_SSH_KEY_FILE="/etc/cf-v4-rehearsal/id_proxy_ro"

Optional environment variables:
  CF_V4_PROXY_SSH_PORT="<tcp-port>"                     # Optional SSH TCP port (1..65535; invalid value fails closed)
  CF_V4_PROXY_EXPECTED_HOST_TOKEN="<host-or-[host]:p>"  # Optional explicit host token required in proxy_known_hosts
  CF_V4_PROD_LIBEXEC_DIR="/usr/local/libexec"           # Read-only directory holding cf_busy.py & cf_controlled_probe.py
  CF_V4_DISABLE_SCRATCH_FALLBACK="1"                    # Forbid repository fallback when staged on execution host
"""
    ap = argparse.ArgumentParser(
        description='Read-only zero-download continuous rehearsal & formal >=900s verifier',
        epilog=env_epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument('--verify-bundle-only', action='store_true',
                    help='Verify minimal execution bundle, pinned reuse_experiment_coordinator.py SHA-256, search paths, and bytecode prohibition, then exit 0')
    ap.add_argument('--mode-label', type=str, default='evening_peak_continuous_900s_rehearsal',
                    help='Run label, e.g. evening_peak_continuous_960s_rehearsal')
    ap.add_argument('--duration-sec', type=float, default=960.0,
                    help='Target continuous run duration in seconds (default 960s for >=900s formal evening-peak acceptance)')
    ap.add_argument('--cycle-interval-sec', type=float, default=4.0,
                    help='Agreed polling period between each (observe + readback) pair in seconds')
    ap.add_argument('--allowed-jitter-sec', type=float, default=None,
                    help='Allowed per-cycle jitter above cycle-interval-sec (defaults to max(2.0, 0.5*cycle))')
    ap.add_argument('--runtime-tmpfs-parent', type=Path, default=Path('/dev/shm'),
                    help='Verified tmpfs parent directory for 0700 ControlMaster socket workspace (must be tmpfs, never ext4 /tmp)')
    ap.add_argument('--output-json', type=Path, default=None, help='Output JSON path (required unless --verify-bundle-only)')
    ap.add_argument('--selftest-min-duration-sec', type=float, default=None,
                    help='Optional non-formal short self-test threshold (never alters formal >=900s evening-peak acceptanceEvaluation)')
    ns = ap.parse_args()

    if ns.verify_bundle_only:
        print(json.dumps({
            'ok': True,
            'collectorVersion': COLLECTOR_BUNDLE_VERSION,
            'bundleVerification': BUNDLE_VERIFICATION_META,
        }, indent=2, ensure_ascii=False))
        return 0

    if ns.output_json is None:
        sys.stderr.write('error: --output-json is required unless --verify-bundle-only is specified\n')
        return 2

    proxy_target = os.environ.get('CF_V4_PROXY_SSH_TARGET', '').strip()
    proxy_kh_raw = os.environ.get('CF_V4_PROXY_KNOWN_HOSTS_FILE', '').strip()
    proxy_key_raw = os.environ.get('CF_V4_PROXY_SSH_KEY_FILE', '').strip()
    proxy_port_raw = os.environ.get('CF_V4_PROXY_SSH_PORT', '').strip()
    expected_host_tok = os.environ.get('CF_V4_PROXY_EXPECTED_HOST_TOKEN', '').strip() or None

    proxy_port: int | None = None
    if proxy_port_raw:
        if not proxy_port_raw.isdigit() or not (1 <= int(proxy_port_raw) <= 65535):
            sys.stderr.write('error: CF_V4_PROXY_SSH_PORT must be an integer TCP port in 1..65535\n')
            return 2
        proxy_port = int(proxy_port_raw)

    if not (proxy_target and proxy_kh_raw and proxy_key_raw):
        sys.stderr.write(
            'error: CF_V4_PROXY_SSH_TARGET, pinned CF_V4_PROXY_KNOWN_HOSTS_FILE, and dedicated CF_V4_PROXY_SSH_KEY_FILE '
            'are ALL mandatory (no default SSH identity fallback)\n'
        )
        return 2

    with ManagedReadOnlyHybridChannel(
        runtime_tmpfs_parent=ns.runtime_tmpfs_parent,
        proxy_target=proxy_target,
        proxy_known_hosts_file=Path(proxy_kh_raw),
        proxy_key_file=Path(proxy_key_raw),
        proxy_port=proxy_port,
        expected_proxy_host_token=expected_host_tok,
        proxy_env=dict(os.environ, LC_ALL='C', PYTHONDONTWRITEBYTECODE='1'),
        meas_env=dict(os.environ, LC_ALL='C', PYTHONDONTWRITEBYTECODE='1'),
    ) as channel:
        out_doc = collect_rehearsal_session(
            mode_label=ns.mode_label,
            duration_sec=float(ns.duration_sec),
            cycle_interval_sec=float(ns.cycle_interval_sec),
            allowed_jitter_sec=ns.allowed_jitter_sec,
            sample_fn=channel.sample,
            execution_client_description=(
                'Measurement host local read-only collector + dedicated-identity host-verified (StrictHostKeyChecking=yes, '
                'IdentitiesOnly=yes) constrained read-only proxy ControlMaster channel with /dev/shm tmpfs runtime '
                '(zero key copy; zero bytecode; zero writes; zero downloads)'
            ),
            ensure_transport_fn=channel.ensure_transport,
            selftest_min_duration_sec=ns.selftest_min_duration_sec,
        )
    attach_channel_security_and_cleanup_audit(out_doc, channel)
    txt = json.dumps(out_doc, indent=2, ensure_ascii=False) + '\n'
    assert_desensitized_output(txt)
    ns.output_json.parent.mkdir(parents=True, exist_ok=True)
    ns.output_json.write_text(txt, encoding='utf-8')
    print(json.dumps({
        'outputFile': ns.output_json.name,
        'observeSamples': len(out_doc['observeRows']),
        'emptyReadbacks': len(out_doc['emptyReadbackRows']),
        'nonemptyReadbacks': len(out_doc['nonemptyReadbackRows']),
        'acceptancePassed': out_doc['acceptanceEvaluation']['acceptancePassed'],
        'collectionFaultCount': out_doc['admissionAndFaultSeparationSummary']['collectionFaultCount'],
    }, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
