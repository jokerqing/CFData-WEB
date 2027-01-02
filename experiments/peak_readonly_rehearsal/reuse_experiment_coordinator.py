#!/usr/bin/env python3
"""Isolated HTTP/1.1 connection-reuse 5-block (ABBA/BAAB) experiment coordinator & statistical analyzer (v3).

Key v3 revisions:
1. Fail-closed observer completeness, fixed-primary route/generation invariants, & timer-horizon validation:
   - `check_route_and_generation_invariants` NEVER fills missing `currentGeneration` with `pinned_generation`,
     NEVER skips `activePrimarySlot`, `activePrimaryEndpoint`, `upPrimaries`, or `activeBackup` verification,
     and strictly distinguishes a missing `'activeBackup'` key (`untrusted_route_state`) from explicit `None`
     (confirmed no active backup).
   - `validate_and_compute_watchdog_clear_time_sec` NEVER treats unknown timers, `watchdogTimerStateKnown=True`
     without a usable trigger/period horizon, expired `nextWatchdogTimerTs`, or invalid values as infinite clear
     time (`1e9` fallback removed); period-only derivation requires a valid period AND a fresh watchdog anchor.
   - Enforced uniformly across all 4 phases (`pre_dispatch`, `post_warmup`, `in_flight`, `post_run`): pre-dispatch
     untrusted/mismatched state issues ZERO requests, in-flight untrusted/mismatched state aborts immediately,
     post-run untrusted/mismatched state invalidates the sample, and zero untrusted/mismatched samples ever
     enter Per-Protocol or Intent-to-Treat valid paired blocks.
   - Exposes `evaluate_observer_experiment_contract` to audit raw read-only `cf_controlled_probe.py` observer
     outputs without modifying production modules, explicitly disabling the experiment when required route/timer
     mappings are absent.
2. Asynchronous isolation of `observer_fn` and `fetch_new_ledger_records_fn` blocking + 4-milestone timing split:
   - Single-flight background async probe (`_SingleFlightAsyncProbe`) and bounded ledger-fetch executor prevent
     slow or permanently hung synchronous observer/ledger calls from blocking the independent `5 ms` monotonic
     deadline & abort supervisor.
   - Upon every observer return, re-samples `(mono_fn(), clock_fn())` to re-verify snapshot freshness and
     remaining usable clear time; late-arriving results NEVER retroactively grant an expired dispatch permit.
   - Separately records `lastPacketReceivedTs` / `lastPacketRelMonoSec`, `abortIssuedTs` / `abortIssuedRelMonoSec`,
     `workerExitTs` / `workerExitRelMonoSec`, and `ledgerFinalizedTs` / `ledgerFinalizedRelMonoSec` (plus
     `transferFinishedRelMonoSec` & `closeoutDurationMonoSec`), proving both timely wire-traffic cessation and
     bounded coordinator exit without misclassifying post-transfer closeout time as a transfer timeout.
3. Canonical worker executable path resolution (`verify_and_describe_worker`):
   - Resolves explicit `worker_bin` (e.g. `./go_reuse_probe_v3` or relative paths) to a canonical absolute path
     FIRST, using that exact same resolved file for `SHA-256` hashing, `--version=true` probing, and trial
     `subprocess.Popen` execution (zero dependency on `.` being in `PATH`), while keeping sanitized relative
     paths strictly for display.
"""
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import statistics
import subprocess
import sys
import threading
import time
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
VENDOR_DIR = SCRIPT_DIR / 'vendor_readonly'

EXPERIMENT_REQUIRED_ROUTE_FIELDS: tuple[str, ...] = (
    'currentGeneration',
    'activePrimarySlot',
    'activePrimaryEndpoint',
    'upPrimaries',
    'activeBackup',
)


def stage_readonly_vendor_modules(repo_haproxy_dir: Path) -> dict[str, dict]:
    """Copy cf_busy.py and cf_controlled_probe.py into isolated vendor_readonly/ without touching the git repo."""
    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, dict] = {}
    for fname in ('cf_busy.py', 'cf_controlled_probe.py'):
        src = repo_haproxy_dir / fname
        dst = VENDOR_DIR / fname
        raw = src.read_bytes()
        dst.write_bytes(raw)
        hashes[fname] = {
            'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest().upper(),
        }
    if str(VENDOR_DIR) not in sys.path:
        sys.path.insert(0, str(VENDOR_DIR))
    return hashes


def verify_and_describe_worker(
    *,
    worker_bin: Path | str | None = None,
    python_worker_script: Path | str | None = None,
    require_go_when_worker_bin: bool = True,
) -> dict:
    """Resolve `worker_bin` to a canonical absolute path FIRST so existence check, SHA-256 hash,
    `--version=true` probe, and trial `subprocess.Popen` execution all operate on the exact same file
    without ever relying on `.` in `PATH`. Retains relative path strictly for sanitized display."""
    if worker_bin is not None:
        raw_arg = str(worker_bin)
        raw_name = Path(raw_arg).name or raw_arg
        wb_resolved = Path(raw_arg).expanduser().resolve(strict=False)
        if not wb_resolved.exists():
            raise RuntimeError(f'explicit_worker_bin_missing:{raw_name}')
        if not wb_resolved.is_file():
            raise RuntimeError(f'explicit_worker_bin_not_regular_file:{raw_name}')
        if not os.access(str(wb_resolved), os.X_OK):
            raise RuntimeError(f'explicit_worker_bin_not_executable:{raw_name}')
        raw_bytes = wb_resolved.read_bytes()
        if len(raw_bytes) == 0:
            raise RuntimeError(f'explicit_worker_bin_empty:{raw_name}')
        sha = hashlib.sha256(raw_bytes).hexdigest().upper()
        exec_cmd_prefix = [str(wb_resolved)]
        display_cmd_prefix = [f'./{wb_resolved.name}']
        target_resolved_str = str(wb_resolved)
    else:
        pw_cand = Path(python_worker_script) if python_worker_script is not None else (SCRIPT_DIR / 'py_single_proc_http_pool_worker.py')
        pw_name = pw_cand.name or str(pw_cand)
        pw_resolved = pw_cand.expanduser().resolve(strict=False)
        if not pw_resolved.exists() or not pw_resolved.is_file():
            raise RuntimeError(f'python_worker_script_missing:{pw_name}')
        raw_bytes = pw_resolved.read_bytes()
        if len(raw_bytes) == 0:
            raise RuntimeError(f'python_worker_script_empty:{pw_name}')
        sha = hashlib.sha256(raw_bytes).hexdigest().upper()
        py_resolved = Path(sys.executable).expanduser().resolve(strict=False)
        exec_cmd_prefix = [str(py_resolved), str(pw_resolved)]
        display_cmd_prefix = [py_resolved.name, f'./{pw_resolved.name}']
        target_resolved_str = str(pw_resolved)

    assert os.path.isabs(target_resolved_str), f'Resolved worker path must be absolute: {target_resolved_str}'

    try:
        p = subprocess.run(
            exec_cmd_prefix + ['--version=true'],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except Exception as exc:
        raise RuntimeError(f'worker_version_probe_exception:{type(exc).__name__}:{exc}') from exc

    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f'worker_version_probe_failed:rc={p.returncode}:stderr={(p.stderr or "").strip()[:160]}')
    try:
        vdoc = json.loads(p.stdout.strip().splitlines()[-1])
    except ValueError as exc:
        raise RuntimeError(f'worker_version_probe_invalid_json:{p.stdout.strip()[:120]}') from exc

    w_kind = str(vdoc.get('workerKind') or '')
    if worker_bin is not None and require_go_when_worker_bin and w_kind != 'go':
        raise RuntimeError(f'explicit_worker_bin_unexpected_kind:got_{w_kind}_want_go')

    # Re-verify byte identity right after version probe so hash/probe/exec target identity is proven
    recheck_sha = hashlib.sha256(Path(target_resolved_str).read_bytes()).hexdigest().upper()
    if recheck_sha != sha:
        raise RuntimeError('explicit_worker_bin_changed_during_probe')

    return {
        'execCmdPrefix': exec_cmd_prefix,
        'cmdPrefix': display_cmd_prefix,
        'workerKind': w_kind,
        'compilerOrRuntimeVersion': str(vdoc.get('goVersion') or ''),
        'goos': str(vdoc.get('goos') or ''),
        'goarch': str(vdoc.get('goarch') or ''),
        'binaryBytes': len(raw_bytes),
        'binarySha256': sha,
        'binaryBasename': Path(target_resolved_str).name,
        'resolvedExecPathIsAbsolute': os.path.isabs(exec_cmd_prefix[-1]),
        'sameCanonicalFileForHashProbeExec': True,
    }


def sanitize_worker_metadata(meta: dict | None) -> dict:
    if not meta:
        return {}
    return {k: v for k, v in meta.items() if k != 'execCmdPrefix'}


DEFAULT_5BLOCK_SCHEDULE: tuple[tuple[str, str, str, str], ...] = (
    ('A', 'B', 'B', 'A'),
    ('B', 'A', 'A', 'B'),
    ('A', 'B', 'B', 'A'),
    ('B', 'A', 'A', 'B'),
    ('A', 'B', 'B', 'A'),
)

ONLINE_BUDGET_SPEC = {
    'blocks': 5,
    'trialsPerBlock': 4,
    'blockOrders': ['ABBA', 'BAAB', 'ABBA', 'BAAB', 'ABBA'],
    'totalFormalDownloads': 20,
    'armAFormalDownloads': 10,
    'armBFormalDownloads': 10,
    'formalRequestBytesEach': 50_000_000,
    'totalNominalFormalBytes': 1_000_000_000,
    'warmupRequestBytesEach': 4_096,
    'totalNominalWarmupBytes': 81_920,
    'warmupToFormalGapMs': 200,
    'warmupTimeoutSec': 6.0,
    'formalTimeoutSec': 15.0,
    'exitOverheadSec': 0.15,
    'interTrialCooldownSec': 0.5,
    'watchdogEveningPeakPeriodSec': 120,
    'watchdogProtectionCushionSec': 18.0,
    'minClearSecBeforeDispatch': 16.0,
    'minPostWarmupFormalClearSec': 4.0,
    'blockSoftWallBudgetSec': 75.0,
    'blockHardWallBudgetSec': 90.0,
    'sessionMaxWallBudgetSec': 900.0,
    'observerCallTimeoutSec': 0.75,
    'ledgerFetchTimeoutSec': 0.75,
    'maxConflictAbortsPerSession': 3,
    'maxConsecutiveUntrustedPolls': 2,
    'purposeScope': (
        '5-block feasibility pilot only (online timing config used strictly for offline simulation here); '
        'answers HTTP connection reuse effect on single 50 MB download full duration along identical path; '
        'does NOT infer WS tunnel multiplexing or real end-user throughput.'
    ),
}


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


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and val.strip() != ''


def _opt_finite_nonneg_float(state: dict, key: str) -> tuple[bool, float]:
    if key not in state or state[key] is None:
        return True, 0.0
    v = state[key]
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False, 0.0
    vf = float(v)
    if not math.isfinite(vf) or vf < 0.0:
        return False, 0.0
    return True, vf


def validate_route_generation_schema(obs_state: dict | None) -> tuple[bool, str, list[str]]:
    """Fail-closed completeness & schema validation for fixed-primary route, generation, and backup state.
    - NEVER substitutes expected/pinned generation or route defaults when observed fields are missing.
    - Strictly distinguishes a missing `'activeBackup'` key (`missing_activeBackup`) from explicit `None`
      (verified no active backup).
    Returns (ok, reason, missing_or_invalid_fields).
    """
    if not isinstance(obs_state, dict):
        return False, 'untrusted_route_state:non_dict_state', list(EXPERIMENT_REQUIRED_ROUTE_FIELDS)

    bad_fields: list[str] = []
    reasons: list[str] = []

    if 'currentGeneration' not in obs_state or not _is_nonempty_str(obs_state.get('currentGeneration')):
        bad_fields.append('currentGeneration')
        reasons.append('missing_or_empty_currentGeneration')

    if 'activePrimarySlot' not in obs_state or not _is_nonempty_str(obs_state.get('activePrimarySlot')):
        bad_fields.append('activePrimarySlot')
        reasons.append('missing_or_empty_activePrimarySlot')

    if 'activePrimaryEndpoint' not in obs_state or not _is_nonempty_str(obs_state.get('activePrimaryEndpoint')):
        bad_fields.append('activePrimaryEndpoint')
        reasons.append('missing_or_empty_activePrimaryEndpoint')

    up_p = obs_state.get('upPrimaries') if 'upPrimaries' in obs_state else None
    if (
        'upPrimaries' not in obs_state
        or not isinstance(up_p, list)
        or len(up_p) == 0
        or any(not _is_nonempty_str(x) for x in up_p)
    ):
        bad_fields.append('upPrimaries')
        reasons.append('missing_or_invalid_upPrimaries')

    if 'activeBackup' not in obs_state:
        bad_fields.append('activeBackup')
        reasons.append('missing_activeBackup_field')
    elif 'activeBackupKnown' in obs_state and obs_state.get('activeBackupKnown') is not True:
        bad_fields.append('activeBackup')
        reasons.append('activeBackupKnown_false')
    else:
        bk = obs_state['activeBackup']
        if bk is not None and not _is_nonempty_str(bk):
            bad_fields.append('activeBackup')
            reasons.append('invalid_activeBackup_value')

    if bad_fields:
        return False, f"untrusted_route_state:{','.join(reasons)}", bad_fields
    return True, 'route_schema_ok', []


def check_route_and_generation_invariants(
    obs_state: dict,
    *,
    pinned_generation: str,
    pinned_primary_slot: str,
    pinned_endpoint: str,
    expected_active_backup: str | None = None,
) -> tuple[bool, str]:
    """Verify fixed-primary route & generation completeness and exact match against pinned target.
    - Missing or malformed fields fail closed with `untrusted_route_state:...` (classified as `untrusted_state`).
    - Complete fields that diverge from the pinned primary/generation/backup fail with `generation_replaced:...`
      or `active_route_switched:...` (classified as `topology_changed`).
    """
    if not _is_nonempty_str(pinned_generation) or not _is_nonempty_str(pinned_primary_slot) or not _is_nonempty_str(pinned_endpoint):
        return False, 'untrusted_route_state:invalid_pinned_experiment_target'

    schema_ok, schema_rsn, _ = validate_route_generation_schema(obs_state)
    if not schema_ok:
        return False, schema_rsn

    cur_gen = obs_state['currentGeneration'].strip()
    if cur_gen != pinned_generation.strip():
        return False, f'generation_replaced:{pinned_generation}->{cur_gen}'

    cur_bk = obs_state['activeBackup'].strip() if isinstance(obs_state['activeBackup'], str) else None
    exp_bk = expected_active_backup.strip() if isinstance(expected_active_backup, str) else None
    if cur_bk != exp_bk:
        return False, f'active_route_switched:activeBackup_{exp_bk}->{cur_bk}'

    cur_slot = obs_state['activePrimarySlot'].strip()
    if cur_slot != pinned_primary_slot.strip():
        return False, f'active_route_switched:primarySlot_{pinned_primary_slot}->{cur_slot}'

    up_primaries = [x.strip() for x in obs_state['upPrimaries']]
    if pinned_primary_slot.strip() not in up_primaries:
        return False, f'active_route_switched:pinned_primary_{pinned_primary_slot}_not_in_upPrimaries_{up_primaries}'

    cur_ep = obs_state['activePrimaryEndpoint'].strip()
    if cur_ep != pinned_endpoint.strip():
        return False, f'active_route_switched:endpoint_{pinned_endpoint}->{cur_ep}'

    return True, 'invariant_ok'


def validate_and_compute_watchdog_clear_time_sec(
    obs_state: dict,
    wall_now: float,
    timer_cushion_sec: float,
) -> tuple[bool, float, float, bool, str]:
    """Fail-closed watchdog timer horizon validator & clear-time calculator.
    Returns (timer_trusted, wd_clear_sec, rem_to_watchdog_tick_sec, in_protection_zone_now, detail_reason).
    NEVER treats unknown timer state, missing horizon (`watchdogTimerStateKnown=True` with no trigger/period),
    expired trigger timestamps, or invalid values as infinite clear time!
    """
    if not isinstance(obs_state, dict) or not obs_state:
        return False, -1.0, 0.0, True, 'untrusted_timer_state:empty_state'

    if obs_state.get('watchdogTimerStateKnown') is not True:
        return False, -1.0, 0.0, True, 'untrusted_timer_state:watchdogTimerStateKnown_missing_or_false'

    max_rand = 5.0
    if 'watchdogRandomizedDelaySec' in obs_state and obs_state['watchdogRandomizedDelaySec'] is not None:
        rv = obs_state['watchdogRandomizedDelaySec']
        if isinstance(rv, bool) or not isinstance(rv, (int, float)) or not math.isfinite(float(rv)) or float(rv) < 0.0 or float(rv) > 300.0:
            return False, -1.0, 0.0, True, 'untrusted_timer_state:invalid_watchdogRandomizedDelaySec'
        max_rand = float(rv)

    ok_ls, last_start = _opt_finite_nonneg_float(obs_state, 'watchdogLastStartedTs')
    ok_lf, last_fin = _opt_finite_nonneg_float(obs_state, 'watchdogLastFinishedTs')
    if not ok_ls or not ok_lf:
        return False, -1.0, 0.0, True, 'untrusted_timer_state:invalid_watchdog_last_timestamps'

    rem_candidates: list[float] = []
    in_randomized_wait = False
    rand_reason = ''

    has_next_wd = ('nextWatchdogTimerTs' in obs_state and obs_state['nextWatchdogTimerTs'] is not None)
    if has_next_wd:
        nw = obs_state['nextWatchdogTimerTs']
        if isinstance(nw, bool) or not isinstance(nw, (int, float)) or not math.isfinite(float(nw)) or float(nw) <= 0.0:
            return False, -1.0, 0.0, True, 'untrusted_timer_state:invalid_nextWatchdogTimerTs'
        nxt_f = float(nw)
        rem_next = nxt_f - wall_now
        firing_grace = max(8.0, max_rand + 3.0)
        if rem_next < -firing_grace or (rem_next < 0.0 and last_fin >= nxt_f):
            return False, -1.0, 0.0, True, f'untrusted_timer_state:expired_nextWatchdogTimerTs_{round(rem_next, 2)}s'
        if rem_next < 0.0:
            in_randomized_wait = True
            rand_reason = f'watchdog_timer_firing_window_{round(rem_next, 2)}s'
            rem_candidates.append(0.0)
        else:
            rem_candidates.append(rem_next)

    has_period = ('watchdogTimerPeriodSec' in obs_state and obs_state['watchdogTimerPeriodSec'] is not None)
    if has_period:
        pv = obs_state['watchdogTimerPeriodSec']
        if (
            isinstance(pv, bool)
            or not isinstance(pv, (int, float))
            or not math.isfinite(float(pv))
            or float(pv) < 30.0
            or float(pv) > 86400.0
            or int(pv) != float(pv)
        ):
            return False, -1.0, 0.0, True, 'untrusted_timer_state:invalid_watchdogTimerPeriodSec'
        p = int(pv)
        if not has_next_wd:
            anchor_ts = max(last_start, last_fin)
            if anchor_ts <= 0.0 or (wall_now - anchor_ts) < -2.0 or (wall_now - anchor_ts) > (p + max_rand + 30.0):
                return False, -1.0, 0.0, True, 'untrusted_timer_state:missing_next_trigger_and_unanchored_period'
        slot_start = (int(wall_now) // p) * p
        offset = wall_now - slot_start
        next_slot_rem = (slot_start + p) - wall_now
        if offset <= max_rand + 2.0 and last_fin < slot_start:
            in_randomized_wait = True
            rand_reason = f'awaiting_randomized_timer_tick_at_+{round(offset, 2)}s'
            rem_candidates.append(0.0)
        rem_candidates.append(next_slot_rem)
        if not has_next_wd and last_fin > 0.0:
            rem_from_last_fin = (last_fin + p) - wall_now
            if rem_from_last_fin <= 0.0:
                in_randomized_wait = True
                rand_reason = f'period_elapsed_since_last_finish_{round(rem_from_last_fin, 2)}s'
                rem_candidates.append(0.0)
            else:
                rem_candidates.append(rem_from_last_fin)

    if not has_next_wd and not has_period:
        return False, -1.0, 0.0, True, 'untrusted_timer_state:known_flag_without_trigger_or_period_horizon'

    if in_randomized_wait:
        return True, -1.0, 0.0, True, rand_reason

    if not rem_candidates:
        return False, -1.0, 0.0, True, 'untrusted_timer_state:no_valid_timer_horizon'

    rem_to_tick = min(rem_candidates)
    if not math.isfinite(rem_to_tick):
        return False, -1.0, 0.0, True, 'untrusted_timer_state:nonfinite_timer_horizon'

    wd_clear_sec = rem_to_tick - float(timer_cushion_sec)
    if wd_clear_sec <= 0.0:
        return (
            True,
            wd_clear_sec,
            rem_to_tick,
            True,
            f'in_watchdog_protection_zone:rem_{round(rem_to_tick, 2)}s_le_cushion_{round(timer_cushion_sec, 2)}s',
        )
    return True, wd_clear_sec, rem_to_tick, False, 'outside_protection_zone'


def compute_watchdog_clear_time_sec(
    obs_state: dict,
    wall_now: float,
    timer_cushion_sec: float,
) -> tuple[float, float, bool, str]:
    """Fail-closed wrapper returning (wd_clear_sec, rem_to_tick_sec, in_protection_zone, detail).
    Untrusted/missing timer state returns (-1.0, 0.0, True, reason) — NEVER `1e9`!"""
    t_ok, wd_clear, rem_tick, in_prot, rsn = validate_and_compute_watchdog_clear_time_sec(
        obs_state, wall_now, timer_cushion_sec
    )
    if not t_ok:
        return -1.0, 0.0, True, rsn
    return wd_clear, rem_tick, in_prot, rsn


def evaluate_observer_experiment_contract(
    obs_state: dict | None,
    *,
    wall_now: float,
    timer_cushion_sec: float = 18.0,
    max_observer_age_sec: float = 4.0,
) -> dict:
    """Offline contract auditor mapping read-only `cf_controlled_probe.py` observer output to all fields
    required by the fixed-primary HTTP connection-reuse experiment (without modifying production modules).
    If ANY required route/generation/backup or timer-horizon mapping is absent or invalid, explicitly marks
    `experimentAllowed=False`, `explicitlyDisabled=True`, and lists all missing fields."""
    import cf_controlled_probe

    base_ok, base_rsn = cf_controlled_probe.validate_observer_snapshot(obs_state, wall_now, max_observer_age_sec)
    t_ok, wd_clear, rem_tick, in_prot, t_rsn = validate_and_compute_watchdog_clear_time_sec(
        obs_state if isinstance(obs_state, dict) else {}, wall_now, timer_cushion_sec
    )
    r_ok, r_rsn, missing_route = validate_route_generation_schema(obs_state)

    missing_timer: list[str] = []
    if not isinstance(obs_state, dict) or obs_state.get('watchdogTimerStateKnown') is not True:
        missing_timer.append('watchdogTimerStateKnown')
    if not t_ok and 'watchdogTimerStateKnown' not in missing_timer:
        missing_timer.append('nextWatchdogTimerTs_or_anchored_watchdogTimerPeriodSec')

    allowed = bool(base_ok and t_ok and r_ok)
    reasons: list[str] = []
    if not base_ok:
        reasons.append(f'base_observer:{base_rsn}')
    if not t_ok:
        reasons.append(t_rsn)
    if not r_ok:
        reasons.append(r_rsn)

    return {
        'experimentAllowed': allowed,
        'explicitlyDisabled': not allowed,
        'baseObserverValid': base_ok,
        'baseObserverReason': base_rsn,
        'timerContractValid': t_ok,
        'timerContractReason': t_rsn,
        'watchdogClearSecIfValid': round(wd_clear, 4) if t_ok else None,
        'remToWatchdogTickSecIfValid': round(rem_tick, 4) if t_ok else None,
        'inWatchdogProtectionZoneIfValid': in_prot if t_ok else None,
        'routeContractValid': r_ok,
        'routeContractReason': r_rsn,
        'missingOrInvalidRouteMappingFields': sorted(missing_route),
        'missingOrInvalidTimerFields': missing_timer,
        'disableReason': '' if allowed else f"experiment_disabled_missing_or_invalid_mapping:{';'.join(reasons)}",
    }


class _SingleFlightAsyncProbe:
    """Executes a potentially blocking observer callable in at most ONE background daemon thread at a time,
    isolating synchronous observation latency/hangs from the independent monotonic deadline & abort supervisor."""

    def __init__(self, fn: Callable[[], dict], *, mono_fn: Callable[[], float] = time.monotonic):
        self._fn = fn
        self._mono_fn = mono_fn
        self._lock = threading.Lock()
        self._in_flight = False
        self._call_id = 0
        self._started_mono = 0.0
        self._done_evt = threading.Event()
        self._done_evt.set()
        self._last_completed_id = 0
        self._consumed_id = 0
        self._last_completed_started_mono = 0.0
        self._last_completed_finished_mono = 0.0
        self._last_result: Any = None
        self._last_exc: BaseException | None = None
        self._notify_fn: Callable[[], None] | None = None

    def set_notify_callback(self, cb: Callable[[], None] | None) -> None:
        with self._lock:
            self._notify_fn = cb

    def _start_locked(self) -> tuple[int, float, threading.Event]:
        self._call_id += 1
        cid = self._call_id
        s_mono = self._mono_fn()
        evt = threading.Event()
        self._in_flight = True
        self._started_mono = s_mono
        self._done_evt = evt

        def _runner():
            res = None
            exc: BaseException | None = None
            try:
                res = self._fn()
            except BaseException as e:  # noqa: BLE001
                exc = e
            f_mono = self._mono_fn()
            cb = None
            with self._lock:
                self._last_result = res
                self._last_exc = exc
                self._last_completed_id = cid
                self._last_completed_started_mono = s_mono
                self._last_completed_finished_mono = f_mono
                self._in_flight = False
                evt.set()
                cb = self._notify_fn
            if cb is not None:
                try:
                    cb()
                except Exception:
                    pass

        threading.Thread(target=_runner, daemon=True).start()
        return cid, s_mono, evt

    def wait_fresh(
        self,
        *,
        min_start_mono: float,
        max_call_timeout_sec: float,
        hard_deadline_mono: float | None = None,
    ) -> tuple[str, Any, BaseException | None]:
        """Wait boundedly for an observation that started >= `min_start_mono`.
        Returns (outcome, result_dict_or_none, exception_or_none), where outcome is one of:
        'ok', 'call_timeout', 'hard_deadline_expired'. Never blocks past `max_call_timeout_sec` or `hard_deadline_mono`."""
        wait_enter_mono = self._mono_fn()
        overall_timeout_deadline = wait_enter_mono + max(0.005, float(max_call_timeout_sec))

        while True:
            now_m = self._mono_fn()
            if hard_deadline_mono is not None and now_m >= hard_deadline_mono:
                return 'hard_deadline_expired', None, None
            if now_m >= overall_timeout_deadline:
                return 'call_timeout', None, None

            with self._lock:
                if self._in_flight:
                    in_age = now_m - self._started_mono
                    if in_age >= float(max_call_timeout_sec):
                        return 'call_timeout', None, None
                    cid = self._call_id
                    c_start = self._started_mono
                    evt = self._done_evt
                else:
                    if self._last_completed_id > self._consumed_id and self._last_completed_started_mono >= min_start_mono:
                        self._consumed_id = self._last_completed_id
                        return 'ok', self._last_result, self._last_exc
                    cid, c_start, evt = self._start_locked()

            # Compute exact bounded wait slice
            now_m = self._mono_fn()
            rem_call = min(overall_timeout_deadline - now_m, (c_start + float(max_call_timeout_sec)) - now_m)
            if hard_deadline_mono is not None:
                rem_hard = hard_deadline_mono - now_m
                if rem_hard <= 0.0:
                    return 'hard_deadline_expired', None, None
                wait_s = min(rem_call, rem_hard)
            else:
                wait_s = rem_call

            if wait_s <= 0.0:
                if hard_deadline_mono is not None and self._mono_fn() >= hard_deadline_mono:
                    return 'hard_deadline_expired', None, None
                return 'call_timeout', None, None

            finished = evt.wait(timeout=wait_s)
            if not finished:
                if hard_deadline_mono is not None and self._mono_fn() >= hard_deadline_mono:
                    return 'hard_deadline_expired', None, None
                return 'call_timeout', None, None

            with self._lock:
                if self._last_completed_id >= cid and c_start >= min_start_mono:
                    self._consumed_id = max(self._consumed_id, cid)
                    return 'ok', self._last_result, self._last_exc
                # Previous call had started before `min_start_mono` and just finished; loop once to kick off fresh call!

    def poll_nonblocking(
        self,
        *,
        poll_interval_sec: float,
        max_call_timeout_sec: float,
    ) -> tuple[str, Any, BaseException | None, float]:
        """Non-blocking `O(1)` check used inside the `5 ms` in-flight supervisor loop.
        Returns (state_tag, result, exc, inflight_age_sec) where `state_tag` is one of:
        'completed', 'timeout', 'pending', 'started', 'cooldown'."""
        now_m = self._mono_fn()
        with self._lock:
            if self._last_completed_id > self._consumed_id:
                self._consumed_id = self._last_completed_id
                return 'completed', self._last_result, self._last_exc, 0.0
            if self._in_flight:
                age = now_m - self._started_mono
                if age >= float(max_call_timeout_sec):
                    return 'timeout', None, None, age
                return 'pending', None, None, age
            if (now_m - self._last_completed_finished_mono) >= float(poll_interval_sec):
                self._start_locked()
                return 'started', None, None, 0.0
            return 'cooldown', None, None, 0.0


def _call_isolated_with_timeout(
    fn: Callable[[], Any],
    *,
    timeout_sec: float,
    mono_fn: Callable[[], float] = time.monotonic,
    hard_deadline_mono: float | None = None,
) -> tuple[str, Any, BaseException | None]:
    """Run a synchronous callable (e.g. `fetch_new_ledger_records_fn`) in a daemon thread with a strict timeout."""
    now_m = mono_fn()
    eff_timeout = max(0.005, float(timeout_sec))
    if hard_deadline_mono is not None:
        rem_h = hard_deadline_mono - now_m
        if rem_h <= 0.0:
            return 'hard_deadline_expired', None, None
        eff_timeout = min(eff_timeout, rem_h)

    box: list[Any] = [None, None]
    evt = threading.Event()

    def _target():
        try:
            box[0] = fn()
        except BaseException as e:  # noqa: BLE001
            box[1] = e
        finally:
            evt.set()

    threading.Thread(target=_target, daemon=True).start()
    if not evt.wait(timeout=eff_timeout):
        if hard_deadline_mono is not None and mono_fn() >= hard_deadline_mono:
            return 'hard_deadline_expired', None, None
        return 'call_timeout', None, None
    return 'ok', box[0], box[1]


class ReuseExperimentRunner:
    """Runs counterbalanced (ABBA/BAAB) blocks under unified monotonic deadlines, strict fail-closed observer
    completeness/route/timer contracts, and non-blocking async observation/ledger isolation."""

    def __init__(
        self,
        *,
        exp_ledger_dir: Path,
        observer_fn: Callable[[], dict],
        fetch_new_ledger_records_fn: Callable[[int, int], list[dict]],
        worker_cmd_prefix: list[str],
        worker_metadata: dict | None = None,
        target_url: str,
        proxy_url: str,
        ca_cert_file: str,
        tls_server_name: str,
        warmup_bytes: int,
        formal_bytes: int,
        gap_ms: int = 200,
        pinned_endpoint: str,
        pinned_primary_slot: str,
        pinned_generation: str,
        expected_active_backup: str | None = None,
        expected_http_proto: str = 'HTTP/1.1',
        transport_path: str = 'go-http1.1->local-xray-http-inbound->loopback-tls-origin',
        block_schedule: tuple[tuple[str, ...], ...] = DEFAULT_5BLOCK_SCHEDULE,
        timer_cushion_sec: float = 18.0,
        min_clear_sec: float = 16.0,
        min_post_warmup_formal_sec: float = 0.05,
        exit_overhead_sec: float = 0.15,
        block_soft_wall_sec: float = 75.0,
        block_hard_wall_sec: float = 90.0,
        session_max_wall_sec: float = 900.0,
        warmup_timeout_sec: float = 6.0,
        formal_timeout_sec: float = 15.0,
        poll_interval_sec: float = 0.02,
        max_observer_age_sec: float = 4.0,
        observer_call_timeout_sec: float = 0.75,
        ledger_fetch_timeout_sec: float = 0.75,
        inter_trial_sleep_sec: float = 0.02,
        max_conflict_aborts_session: int = 3,
        max_untrusted_polls: int = 2,
        loopback_only: bool = True,
        clock_fn: Callable[[], float] = time.time,
        mono_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        import cf_busy
        import cf_controlled_probe

        self.cf_busy = cf_busy
        self.cf_controlled_probe = cf_controlled_probe
        self.exp_ledger_dir = exp_ledger_dir
        self.observer_fn = observer_fn
        self.fetch_new_ledger_records_fn = fetch_new_ledger_records_fn
        self.worker_cmd_prefix = list(worker_cmd_prefix)
        self.worker_metadata = worker_metadata or {}
        self.target_url = target_url
        self.proxy_url = proxy_url
        self.ca_cert_file = ca_cert_file
        self.tls_server_name = tls_server_name
        self.warmup_bytes = int(warmup_bytes)
        self.formal_bytes = int(formal_bytes)
        self.gap_ms = int(gap_ms)
        self.gap_sec = self.gap_ms / 1000.0
        self.pinned_endpoint = pinned_endpoint
        self.pinned_primary_slot = pinned_primary_slot
        self.pinned_generation = pinned_generation
        self.expected_active_backup = expected_active_backup
        self.expected_http_proto = expected_http_proto
        self.transport_path = transport_path
        self.block_schedule = block_schedule
        self.timer_cushion_sec = float(timer_cushion_sec)
        self.min_clear_sec = float(min_clear_sec)
        self.min_post_warmup_formal_sec = float(min_post_warmup_formal_sec)
        self.exit_overhead_sec = float(exit_overhead_sec)
        self.block_soft_wall_sec = float(block_soft_wall_sec)
        self.block_hard_wall_sec = float(block_hard_wall_sec)
        self.session_max_wall_sec = float(session_max_wall_sec)
        self.warmup_timeout_sec = float(warmup_timeout_sec)
        self.formal_timeout_sec = float(formal_timeout_sec)
        self.poll_interval_sec = float(poll_interval_sec)
        self.max_observer_age_sec = float(max_observer_age_sec)
        self.observer_call_timeout_sec = max(0.02, float(observer_call_timeout_sec))
        self.ledger_fetch_timeout_sec = max(0.02, float(ledger_fetch_timeout_sec))
        self.inter_trial_sleep_sec = float(inter_trial_sleep_sec)
        self.max_conflict_aborts_session = int(max_conflict_aborts_session)
        self.max_untrusted_polls = max(1, int(max_untrusted_polls))
        self.loopback_only = bool(loopback_only)
        self.clock_fn = clock_fn
        self.mono_fn = mono_fn
        self.sleep_fn = sleep_fn

        self._obs_probe = _SingleFlightAsyncProbe(self.observer_fn, mono_fn=self.mono_fn)

        self.exp_ledger_dir.mkdir(parents=True, exist_ok=True)
        self.trials_jsonl_path = self.exp_ledger_dir / 'experiment-trials.jsonl'
        t_init = round(self.clock_fn(), 3)
        self.cf_busy.init_or_touch_ledger_source(
            self.exp_ledger_dir,
            host_scope='client-controlled',
            sources=('controlled-probe',),
            entrypoint_path=Path(__file__).resolve(),
            now_ts=t_init,
        )
        self._ledger_init_ts = t_init
        (self.exp_ledger_dir / self.cf_busy.LEDGER_FILE).touch(exist_ok=True)

    def _validate_completed_observation(
        self,
        raw_st: Any,
        exc: BaseException | None,
        *,
        wall_after: float,
    ) -> tuple[bool, str, str, dict]:
        """Validate a completed observation against FRESH post-return `wall_after` across:
        1) base observer freshness/beacon/ledgers (`validate_observer_snapshot`),
        2) fail-closed watchdog timer horizon (`validate_and_compute_watchdog_clear_time_sec`),
        3) fixed-primary route/generation/backup completeness & pinned match (`check_route_and_generation_invariants`).
        Returns (ok, fail_kind, reason, dict_state)."""
        if exc is not None:
            return False, 'untrusted_state', f'observer_exception:{type(exc).__name__}', {}
        st = raw_st if isinstance(raw_st, dict) else {}
        ok_base, base_rsn = self.cf_controlled_probe.validate_observer_snapshot(st, wall_after, self.max_observer_age_sec)
        if not ok_base:
            return False, 'untrusted_state', base_rsn, st

        t_ok, _, _, _, t_rsn = validate_and_compute_watchdog_clear_time_sec(st, wall_after, self.timer_cushion_sec)
        if not t_ok:
            return False, 'untrusted_state', t_rsn, st

        inv_ok, inv_rsn = check_route_and_generation_invariants(
            st,
            pinned_generation=self.pinned_generation,
            pinned_primary_slot=self.pinned_primary_slot,
            pinned_endpoint=self.pinned_endpoint,
            expected_active_backup=self.expected_active_backup,
        )
        if not inv_ok:
            if inv_rsn.startswith('untrusted_'):
                return False, 'untrusted_state', inv_rsn, st
            return False, 'topology_changed', inv_rsn, st

        return True, 'ok', 'trusted', st

    def _observe_fresh_isolated(
        self,
        *,
        min_start_mono: float,
        hard_deadline_mono: float | None = None,
    ) -> tuple[bool, str, str, dict, float, float]:
        """Non-blocking bounded fresh observation that re-samples `(mono_after, wall_after)` AFTER return."""
        outcome, raw_st, exc = self._obs_probe.wait_fresh(
            min_start_mono=min_start_mono,
            max_call_timeout_sec=self.observer_call_timeout_sec,
            hard_deadline_mono=hard_deadline_mono,
        )
        m_after = self.mono_fn()
        w_after = self.clock_fn()
        if outcome == 'hard_deadline_expired':
            return False, 'deadline_during_observe', 'hard_deadline_expired_during_observation', {}, m_after, w_after
        if outcome == 'call_timeout':
            return (
                False,
                'untrusted_state',
                f'observer_unresponsive_timeout_{round(self.observer_call_timeout_sec, 3)}s',
                {},
                m_after,
                w_after,
            )
        ok, fk, rsn, st = self._validate_completed_observation(raw_st, exc, wall_after=w_after)
        return ok, fk, rsn, st, m_after, w_after

    def _evaluate_monotonic_available_time(
        self,
        *,
        mono_now: float,
        wall_now: float,
        obs_state: dict,
        block_soft_deadline_mono: float,
        block_hard_deadline_mono: float,
        session_hard_deadline_mono: float,
    ) -> dict:
        """Unified monotonic-clock usable clear time calculation, deducting watchdog 18s protection zone AND exit overhead."""
        t_ok, wd_clear_sec, rem_to_tick, in_prot_zone, wd_detail = validate_and_compute_watchdog_clear_time_sec(
            obs_state, wall_now, self.timer_cushion_sec
        )
        rem_block_soft = block_soft_deadline_mono - mono_now
        rem_block_hard = block_hard_deadline_mono - mono_now
        rem_session_hard = session_hard_deadline_mono - mono_now

        if not t_ok:
            wd_clear_sec = -1.0
            rem_to_tick = 0.0
            in_prot_zone = True

        raw_min = min(rem_block_hard, rem_session_hard, wd_clear_sec)
        usable_clear_sec = raw_min - self.exit_overhead_sec

        if not t_ok:
            lim = f'untrusted_timer:{wd_detail}'
        elif rem_session_hard <= 0.0:
            lim = 'session_hard_deadline_expired'
        elif rem_block_hard <= 0.0:
            lim = 'block_hard_deadline_expired'
        elif in_prot_zone:
            lim = f'watchdog_protection_zone:{wd_detail}'
        elif rem_session_hard <= min(rem_block_hard, wd_clear_sec):
            lim = 'session_hard_deadline'
        elif rem_block_hard <= wd_clear_sec:
            lim = 'block_hard_deadline'
        else:
            lim = 'watchdog_protection_zone'

        return {
            'timerHorizonTrusted': t_ok,
            'remBlockSoftSec': round(rem_block_soft, 4),
            'remBlockHardSec': round(rem_block_hard, 4),
            'remSessionHardSec': round(rem_session_hard, 4),
            'remToWatchdogTickSec': round(rem_to_tick, 4),
            'watchdogClearBeforeProtectionSec': round(wd_clear_sec, 4),
            'inWatchdogProtectionZone': in_prot_zone,
            'watchdogDetail': wd_detail,
            'usableClearAfterExitOverheadSec': round(usable_clear_sec, 4),
            'limitingBoundary': lim,
        }

    def _append_client_ledger(
        self,
        *,
        task_start_ts: float,
        task_end_ts: float,
        download_start_ts: float | None,
        first_byte_ts: float | None,
        download_end_ts: float | None,
        requested_bytes: int,
        received_bytes: int,
        http_status: int,
        exit_code: int,
        status: str,
        failure_reason: str,
        preempted: bool,
        round_index: int,
    ) -> int:
        t_s = round(float(task_start_ts), 3)
        t_e = round(max(t_s, float(task_end_ts)), 3)
        dl_s = round(float(download_start_ts), 3) if download_start_ts is not None else None
        fb_s = round(float(first_byte_ts), 3) if first_byte_ts is not None else None
        dl_e = round(max(dl_s or t_s, float(download_end_ts)), 3) if download_end_ts is not None else None
        rec = self.cf_busy.append_download_record(
            self.exp_ledger_dir,
            category='controlled-probe',
            task_start_ts=t_s,
            task_end_ts=t_e,
            download_start_ts=dl_s,
            first_byte_ts=fb_s,
            download_end_ts=dl_e,
            requested_bytes=int(requested_bytes),
            received_bytes=int(received_bytes),
            http_status=int(http_status),
            exit_code=int(exit_code),
            status=str(status),
            failure_reason=str(failure_reason)[:220],
            preempted=bool(preempted),
            endpoint=self.pinned_endpoint,
            generation=self.pinned_generation,
            round_index=int(round_index),
            host_scope='client-controlled',
            also_record_window=not bool(preempted),
        )
        return int(rec['seq']) if isinstance(rec, dict) and rec.get('seq') else 0

    def _wait_pre_dispatch_slot(
        self,
        *,
        block_soft_deadline_mono: float,
        block_hard_deadline_mono: float,
        session_hard_deadline_mono: float,
    ) -> tuple[bool, str, str, dict, dict]:
        """Wait for a safe, trusted pre-dispatch slot with >= `min_clear_sec` available monotonic clear time.
        Isolates `observer_fn()` blocking and re-checks freshness & remaining clear time AFTER `observer_fn()`
        returns so late-arriving observations NEVER retroactively grant an expired dispatch permit."""
        consecutive_untrusted = 0
        req_clear = max(self.min_clear_sec, self.gap_sec + self.min_post_warmup_formal_sec)

        while True:
            mono_before = self.mono_fn()

            if mono_before >= session_hard_deadline_mono or (session_hard_deadline_mono - mono_before - self.exit_overhead_sec) <= 0.0:
                return False, 'session_budget', 'session_wall_budget_exceeded', {}, {}

            if mono_before >= block_soft_deadline_mono:
                return False, 'block_soft_deadline', 'block_soft_deadline_reached', {}, {}

            if (block_hard_deadline_mono - mono_before - self.exit_overhead_sec) < req_clear:
                return (
                    False,
                    'block_budget',
                    f'insufficient_block_clear_time:avail_{round(block_hard_deadline_mono - mono_before - self.exit_overhead_sec, 3)}s_need_{round(req_clear, 3)}s',
                    {},
                    {},
                )
            if (session_hard_deadline_mono - mono_before - self.exit_overhead_sec) < req_clear:
                return (
                    False,
                    'session_budget',
                    f'insufficient_session_clear_time:avail_{round(session_hard_deadline_mono - mono_before - self.exit_overhead_sec, 3)}s_need_{round(req_clear, 3)}s',
                    {},
                    {},
                )

            # Latest monotonic instant at which a pre-dispatch permit remains valid
            permit_expiry_mono = min(
                block_soft_deadline_mono,
                block_hard_deadline_mono - self.exit_overhead_sec - req_clear,
                session_hard_deadline_mono - self.exit_overhead_sec - req_clear,
            )

            obs_ok, obs_kind, obs_rsn, st, mono_after, wall_after = self._observe_fresh_isolated(
                min_start_mono=mono_before,
                hard_deadline_mono=permit_expiry_mono,
            )

            if not obs_ok:
                if obs_kind == 'deadline_during_observe':
                    # Classify accurately which deadline expired while observer_fn was blocking
                    if mono_after >= session_hard_deadline_mono or (session_hard_deadline_mono - mono_after - self.exit_overhead_sec) < req_clear:
                        return False, 'session_budget', 'late_observer_expired_session_dispatch_permit', {}, {}
                    if mono_after >= block_soft_deadline_mono:
                        return False, 'block_soft_deadline', 'late_observer_expired_block_soft_deadline', {}, {}
                    return False, 'block_budget', 'late_observer_expired_block_clear_permit', {}, {}

                if obs_kind == 'topology_changed':
                    return False, 'topology_changed', obs_rsn, st, {}

                # Fail closed immediately on structural contract/schema/timer/timeout failures
                is_structural_or_timeout = (
                    obs_rsn.startswith(('untrusted_route_state:', 'untrusted_timer_state:', 'observer_unresponsive_timeout'))
                )
                consecutive_untrusted += 1
                if is_structural_or_timeout or consecutive_untrusted >= self.max_untrusted_polls:
                    return False, 'untrusted_state', f'skipped_untrusted_state:{obs_rsn}', st, {}
                sleep_rem = max(0.0, permit_expiry_mono - self.mono_fn())
                if sleep_rem <= 0.0:
                    return False, 'untrusted_state', f'skipped_untrusted_state:{obs_rsn}', st, {}
                self.sleep_fn(min(0.08, max(0.01, self.poll_interval_sec), sleep_rem))
                continue

            consecutive_untrusted = 0

            # Re-verify monotonic deadlines & remaining clear time AFTER observer_fn returned!
            if mono_after >= session_hard_deadline_mono or (session_hard_deadline_mono - mono_after - self.exit_overhead_sec) < req_clear:
                return False, 'session_budget', 'late_observer_return_expired_session_permit', st, {}
            if mono_after >= block_soft_deadline_mono:
                return False, 'block_soft_deadline', 'late_observer_return_past_block_soft_deadline', st, {}
            if (block_hard_deadline_mono - mono_after - self.exit_overhead_sec) < req_clear:
                return False, 'block_budget', 'late_observer_return_expired_block_clear_permit', st, {}

            b_snap = self._evaluate_monotonic_available_time(
                mono_now=mono_after,
                wall_now=wall_after,
                obs_state=st,
                block_soft_deadline_mono=block_soft_deadline_mono,
                block_hard_deadline_mono=block_hard_deadline_mono,
                session_hard_deadline_mono=session_hard_deadline_mono,
            )
            if not b_snap['timerHorizonTrusted']:
                return False, 'untrusted_state', f"skipped_untrusted_state:{b_snap['watchdogDetail']}", st, b_snap

            busy_reason = ''
            if st.get('watchdogActive'):
                busy_reason = 'watchdog_active'
            elif st.get('updaterActive'):
                busy_reason = 'updater_active'
            elif st.get('measurementBusy'):
                busy_reason = f"measurement_busy:{st.get('measurementBusyReason') or 'lease'}"
            elif float(st.get('linkDeltaBytes1s') or 0.0) > self.cf_controlled_probe.DEFAULT_LINK_IDLE_MAX_BPS:
                busy_reason = f"link_not_idle_{int(st['linkDeltaBytes1s'])}_Bps"

            if not busy_reason and not b_snap['inWatchdogProtectionZone'] and b_snap['usableClearAfterExitOverheadSec'] >= req_clear:
                return True, 'ok', 'safe', st, b_snap

            rem_to_tick = b_snap['remToWatchdogTickSec']
            max_wait_horizon = min(
                block_soft_deadline_mono - mono_after,
                block_hard_deadline_mono - mono_after - self.exit_overhead_sec - req_clear,
                session_hard_deadline_mono - mono_after - self.exit_overhead_sec - req_clear,
            )
            if not busy_reason and b_snap['usableClearAfterExitOverheadSec'] < req_clear:
                if rem_to_tick >= max_wait_horizon:
                    return (
                        False,
                        'watchdog_cushion',
                        (
                            f"insufficient_clear_time_before_watchdog_protection_zone:"
                            f"usable_{round(b_snap['usableClearAfterExitOverheadSec'], 3)}s_need_{round(req_clear, 3)}s_"
                            f"nextTick_{round(rem_to_tick, 2)}s_cushion_{round(self.timer_cushion_sec, 2)}s"
                        ),
                        st,
                        b_snap,
                    )

            if max_wait_horizon <= 0.0:
                return (
                    False,
                    'watchdog_cushion' if b_snap['inWatchdogProtectionZone'] else 'block_budget',
                    busy_reason or b_snap['limitingBoundary'],
                    st,
                    b_snap,
                )

            self.sleep_fn(min(0.10, max(0.02, max_wait_horizon / 2.0)))

    def _run_single_trial(
        self,
        *,
        block_idx: int,
        slot_idx: int,
        arm: str,
        block_soft_deadline_mono: float,
        block_hard_deadline_mono: float,
        session_hard_deadline_mono: float,
    ) -> dict:
        round_base = block_idx * 100 + slot_idx * 10
        can_go, pre_kind, pre_rsn, pre_state, pre_budget = self._wait_pre_dispatch_slot(
            block_soft_deadline_mono=block_soft_deadline_mono,
            block_hard_deadline_mono=block_hard_deadline_mono,
            session_hard_deadline_mono=session_hard_deadline_mono,
        )
        if not can_go:
            now_exact = self.clock_fn()
            now_t = round(now_exact, 3)
            status_map = {
                'untrusted_state': 'skipped_untrusted_state',
                'topology_changed': 'skipped_topology_changed',
                'session_budget': 'skipped_session_deadline',
                'block_soft_deadline': 'skipped_block_soft_deadline',
                'block_budget': 'skipped_block_deadline',
                'watchdog_cushion': 'skipped_watchdog_protection_zone',
            }
            st_code = status_map.get(pre_kind, 'skipped_deadline_or_cushion')
            f_seq = self._append_client_ledger(
                task_start_ts=now_t,
                task_end_ts=now_t,
                download_start_ts=None,
                first_byte_ts=None,
                download_end_ts=None,
                requested_bytes=self.formal_bytes,
                received_bytes=0,
                http_status=0,
                exit_code=3 if pre_kind == 'untrusted_state' else 130,
                status=st_code,
                failure_reason=pre_rsn,
                preempted=True,
                round_index=round_base + 2,
            )
            fin_exact = self.clock_fn()
            t_rec = {
                'blockIndex': block_idx,
                'slotInBlock': slot_idx,
                'assignedArm': arm,
                'status': st_code,
                'failureReason': pre_rsn,
                'abortKind': pre_kind,
                'killedWithSigkill': False,
                'topologyAbortReason': pre_rsn if pre_kind == 'topology_changed' else '',
                'validCleanAttempt': False,
                'completeFormal206': False,
                'reuseExpectationMet': False,
                'reuseMismatchReason': f'{st_code}:{pre_rsn}',
                'trialElapsedMonoSec': 0.0,
                'transferElapsedMonoSec': 0.0,
                'closeoutDurationMonoSec': round(max(0.0, fin_exact - now_exact), 6),
                'lastPacketReceivedTs': None,
                'lastPacketRelMonoSec': None,
                'transferFinishedTs': None,
                'transferFinishedRelMonoSec': None,
                'abortIssuedTs': None,
                'abortIssuedRelMonoSec': None,
                'workerExitTs': None,
                'workerExitRelMonoSec': None,
                'ledgerFinalizedTs': round(fin_exact, 6),
                'ledgerFinalizedRelMonoSec': round(max(0.0, fin_exact - now_exact), 6),
                'monitorHealthyPolls': 0,
                'warmupLedgerSeq': 0,
                'formalLedgerSeq': f_seq,
                'warmupStatus': None,
                'warmupHttpStatus': None,
                'warmupBytesReceived': 0,
                'formalHttpStatus': None,
                'formalHttpProto': None,
                'formalContentRange': None,
                'formalBytesReceived': 0,
                'workerKind': self.worker_metadata.get('workerKind'),
                'workerVersion': self.worker_metadata.get('compilerOrRuntimeVersion'),
                'goPidWarmup': None,
                'goPidFormal': None,
                'sameGoProcessVerified': False,
                'warmupConnId': '',
                'formalConnId': '',
                'formalGotConnReused': False,
                'formalConnectCount': 0,
                'formalTlsHandshakeCount': 0,
                'formalTlsVersion': '',
                'formalTlsAlpn': '',
                'formalTlsPeerSubject': '',
                'formalProxyConfigured': False,
                'formalCaCertConfigured': False,
                'formalRetriedInTransport': False,
                'gapActualMs': None,
                'ttfbSec': None,
                'fullSec': None,
                'bodySec': None,
                'fullMbps': 0.0,
                'bodyMbps': None,
                'rawFormalMbpsObserved': 0.0,
                'preDispatchBudget': pre_budget,
                'postWarmupBudget': None,
            }
            with self.trials_jsonl_path.open('a', encoding='utf-8') as f:
                f.write(json.dumps(t_rec, ensure_ascii=False) + '\n')
            return t_rec

        pre_proxy_seq = int(pre_state['proxyLedgerSeq'])
        pre_meas_seq = int(pre_state['measLedgerSeq'])
        last_trusted_obs_state = dict(pre_state)

        avail_start = max(0.05, float(pre_budget['usableClearAfterExitOverheadSec']))
        # Give coordinator's 5 ms supervisor a 35 ms lead ahead of worker internal timeout so `abortIssuedTs` is authoritative
        eff_warmup_timeout = max(0.05, min(self.warmup_timeout_sec, avail_start + 0.035))
        eff_formal_timeout = max(0.05, min(self.formal_timeout_sec, max(0.05, avail_start - self.gap_sec + 0.035)))

        loopback_flag = f"--loopback-only={'true' if self.loopback_only else 'false'}"
        cmd = list(self.worker_cmd_prefix) + [
            '--arm', arm,
            '--url', self.target_url,
            '--warmup-bytes', str(self.warmup_bytes),
            '--formal-bytes', str(self.formal_bytes),
            '--gap-ms', str(self.gap_ms),
            '--warmup-timeout-sec', f'{eff_warmup_timeout:.4f}',
            '--formal-timeout-sec', f'{eff_formal_timeout:.4f}',
            '--expect-proto', self.expected_http_proto,
            '--transport-path', self.transport_path,
            '--endpoint', self.pinned_endpoint,
            '--generation', self.pinned_generation,
            '--block-index', str(block_idx),
            '--slot-in-block', str(slot_idx),
            '--gate-after-warmup=true',
            loopback_flag,
        ]
        if self.proxy_url:
            cmd.extend(['--proxy-url', self.proxy_url])
        if self.ca_cert_file:
            cmd.extend(['--ca-cert-file', self.ca_cert_file])
        if self.tls_server_name:
            cmd.extend(['--tls-server-name', self.tls_server_name])

        t_spawn_wall_exact = self.clock_fn()
        t_spawn_wall = round(t_spawn_wall_exact, 3)
        t_spawn_mono = self.mono_fn()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        out_q: queue.Queue[tuple[str, str | None]] = queue.Queue()
        stderr_chunks: list[str] = []

        def _stdout_reader():
            try:
                assert proc.stdout is not None
                for raw_ln in proc.stdout:
                    out_q.put(('line', raw_ln.strip()))
            except Exception:
                pass
            finally:
                out_q.put(('eof', None))

        def _stderr_reader():
            try:
                assert proc.stderr is not None
                txt = proc.stderr.read()
                if txt:
                    stderr_chunks.append(txt)
            except Exception:
                pass

        self._obs_probe.set_notify_callback(lambda: out_q.put(('obs_ready', None)))
        t_out = threading.Thread(target=_stdout_reader, daemon=True)
        t_err = threading.Thread(target=_stderr_reader, daemon=True)
        t_out.start()
        t_err.start()

        warmup_event: dict | None = None
        warmup_ledger_seq = 0
        trial_complete_event: dict | None = None
        t_transfer_done_mono: float | None = None
        t_transfer_done_wall_exact: float | None = None
        post_warmup_budget_snap: dict | None = None
        abort_info: dict[str, Any] = {
            'aborted': False,
            'kind': '',
            'reason': '',
            'abortWallTs': None,
            'abortMonoTs': None,
            'killedWithSigkill': False,
        }
        stdout_eof = False
        healthy_polls = 0

        def _terminate_worker_bounded(kind: str, reason: str) -> None:
            if not abort_info['aborted']:
                abort_info['aborted'] = True
                abort_info['kind'] = kind
                abort_info['reason'] = reason
                abort_info['abortWallTs'] = round(self.clock_fn(), 6)
                abort_info['abortMonoTs'] = self.mono_fn()
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.write(f'ABORT {reason}\n')
                    proc.stdin.flush()
            except OSError:
                pass
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=0.10)
            except subprocess.TimeoutExpired:
                abort_info['killedWithSigkill'] = True
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=0.50)
                except subprocess.TimeoutExpired:
                    pass

        def _check_independent_deadlines_now() -> tuple[bool, str, str, dict]:
            """100% independent of `observer_fn()` returning: enforces monotonic block/session hard deadlines
            AND known watchdog protection-zone entry using `last_trusted_obs_state`!"""
            m_now = self.mono_fn()
            w_now = self.clock_fn()
            if m_now >= session_hard_deadline_mono:
                return True, 'session_budget', 'session_wall_budget_exceeded', {}
            if m_now >= block_hard_deadline_mono:
                return True, 'block_budget', 'block_hard_wall_budget_exceeded', {}

            b_ind = self._evaluate_monotonic_available_time(
                mono_now=m_now,
                wall_now=w_now,
                obs_state=last_trusted_obs_state,
                block_soft_deadline_mono=block_soft_deadline_mono,
                block_hard_deadline_mono=block_hard_deadline_mono,
                session_hard_deadline_mono=session_hard_deadline_mono,
            )
            if not b_ind['timerHorizonTrusted']:
                return True, 'untrusted_state', f"untrusted_state:{b_ind['watchdogDetail']}", b_ind
            if b_ind['inWatchdogProtectionZone']:
                return True, 'watchdog_cushion', f"entered_watchdog_protection_zone:{b_ind['watchdogDetail']}", b_ind
            if b_ind['usableClearAfterExitOverheadSec'] <= 0.0:
                lim = b_ind['limitingBoundary']
                k = 'session_budget' if 'session' in lim else ('watchdog_cushion' if 'watchdog' in lim else 'block_budget')
                return True, k, f'usable_clear_time_exhausted:{lim}', b_ind
            return False, '', '', b_ind

        def _evaluate_observed_snapshot_inflight(raw_st: Any, exc: BaseException | None) -> tuple[bool, str, str, dict, dict]:
            m_after = self.mono_fn()
            w_after = self.clock_fn()
            ok_obs, fk, obs_rsn, cur_st = self._validate_completed_observation(raw_st, exc, wall_after=w_after)
            if not ok_obs:
                pref = f'untrusted_state:{obs_rsn}' if fk == 'untrusted_state' and not obs_rsn.startswith('untrusted_state:') else obs_rsn
                return True, fk, pref, cur_st, {}

            if cur_st.get('watchdogActive'):
                return True, 'conflict', 'watchdog_started_mid_download', cur_st, {}
            if cur_st.get('updaterActive'):
                return True, 'conflict', 'updater_started_mid_download', cur_st, {}
            if cur_st.get('measurementBusy'):
                return True, 'conflict', f"measurement_busy_mid_download:{cur_st.get('measurementBusyReason') or 'lease'}", cur_st, {}

            c_p_seq = int(cur_st['proxyLedgerSeq'])
            c_m_seq = int(cur_st['measLedgerSeq'])
            if c_p_seq < pre_proxy_seq or c_m_seq < pre_meas_seq:
                return True, 'untrusted_state', 'untrusted_state:ledger_seq_regressed_mid_download', cur_st, {}
            if c_p_seq > pre_proxy_seq:
                return True, 'conflict', 'proxy_ledger_advanced_mid_download', cur_st, {}
            if c_m_seq > pre_meas_seq:
                return True, 'conflict', 'measurement_ledger_advanced_mid_download', cur_st, {}

            b_cur = self._evaluate_monotonic_available_time(
                mono_now=m_after,
                wall_now=w_after,
                obs_state=cur_st,
                block_soft_deadline_mono=block_soft_deadline_mono,
                block_hard_deadline_mono=block_hard_deadline_mono,
                session_hard_deadline_mono=session_hard_deadline_mono,
            )
            if not b_cur['timerHorizonTrusted']:
                return True, 'untrusted_state', f"untrusted_state:{b_cur['watchdogDetail']}", cur_st, b_cur
            if b_cur['inWatchdogProtectionZone']:
                return True, 'watchdog_cushion', f"entered_watchdog_protection_zone:{b_cur['watchdogDetail']}", cur_st, b_cur
            if b_cur['usableClearAfterExitOverheadSec'] <= 0.0:
                lim = b_cur['limitingBoundary']
                k = 'session_budget' if 'session' in lim else ('watchdog_cushion' if 'watchdog' in lim else 'block_budget')
                return True, k, f'usable_clear_time_exhausted:{lim}', cur_st, b_cur

            return False, '', '', cur_st, b_cur

        try:
            while not stdout_eof:
                # 1. Independent monotonic & watchdog cutoff check (NEVER blocked by `observer_fn`!)
                sh_ind, ind_k, ind_r, b_ind_now = _check_independent_deadlines_now()
                if sh_ind:
                    _terminate_worker_bounded(ind_k, ind_r)
                    break

                # Compute exact sleep slice bounded by `usableClearAfterExitOverheadSec` and `5 ms` supervisor cadence
                rem_usable = max(0.001, float(b_ind_now.get('usableClearAfterExitOverheadSec', 0.01)))
                wait_slice = min(0.006, max(0.002, self.poll_interval_sec / 2.0), rem_usable)

                try:
                    ev_kind, payload = out_q.get(timeout=wait_slice)
                except queue.Empty:
                    ev_kind, payload = ('tick', None)

                if ev_kind == 'eof':
                    stdout_eof = True
                    if t_transfer_done_mono is None:
                        t_transfer_done_mono = self.mono_fn()
                        t_transfer_done_wall_exact = self.clock_fn()
                    break

                if ev_kind == 'line' and payload:
                    try:
                        ev = json.loads(payload)
                    except ValueError:
                        ev = None
                    if isinstance(ev, dict):
                        if ev.get('event') == 'warmup_done':
                            warmup_event = ev
                            pw_gate_enter_mono = self.mono_fn()
                            w_doc = ev.get('warmup') or {}
                            w_st = str(w_doc.get('status') or 'failed')
                            w_ab = w_st.startswith('aborted')
                            warmup_ledger_seq = self._append_client_ledger(
                                task_start_ts=float(w_doc.get('taskStartTs') or t_spawn_wall),
                                task_end_ts=float(w_doc.get('taskEndTs') or self.clock_fn()),
                                download_start_ts=w_doc.get('downloadStartTs'),
                                first_byte_ts=w_doc.get('firstByteTs'),
                                download_end_ts=w_doc.get('downloadEndTs'),
                                requested_bytes=int(w_doc.get('requestedBytes') or self.warmup_bytes),
                                received_bytes=int(w_doc.get('receivedBytes') or 0),
                                http_status=int(w_doc.get('httpStatus') or 0),
                                exit_code=0 if w_st == 'ok' else (130 if w_ab else 1),
                                status='aborted_conflict' if w_ab else w_st,
                                failure_reason=(f"warmup:{w_doc.get('failureReason')}" if w_doc.get('failureReason') else 'phase:warmup'),
                                preempted=w_ab,
                                round_index=round_base + 1,
                            )
                            # Mandatory Checkpoint B (post_warmup): isolated bounded fresh observation + re-timed clear check!
                            if w_st == 'ok':
                                need_pw = self.gap_sec + self.min_post_warmup_formal_sec
                                pw_permit_deadline_mono = min(
                                    block_hard_deadline_mono - self.exit_overhead_sec - need_pw,
                                    session_hard_deadline_mono - self.exit_overhead_sec - need_pw,
                                )
                                if self.mono_fn() >= pw_permit_deadline_mono:
                                    k_exp = (
                                        'session_budget'
                                        if (session_hard_deadline_mono - self.mono_fn() - self.exit_overhead_sec) < need_pw
                                        else 'block_budget'
                                    )
                                    _terminate_worker_bounded(k_exp, 'post_warmup_insufficient_clear_time_before_observe')
                                    break

                                pw_ok, pw_fk, pw_rsn, pw_st, pw_m_after, pw_w_after = self._observe_fresh_isolated(
                                    min_start_mono=pw_gate_enter_mono,
                                    hard_deadline_mono=pw_permit_deadline_mono,
                                )
                                if not pw_ok:
                                    if pw_fk == 'deadline_during_observe':
                                        k_dl = (
                                            'session_budget'
                                            if (session_hard_deadline_mono - pw_m_after - self.exit_overhead_sec) < need_pw
                                            else 'block_budget'
                                        )
                                        _terminate_worker_bounded(k_dl, 'post_warmup_late_observer_expired_permit')
                                        break
                                    pref_rsn = (
                                        f'untrusted_state:{pw_rsn}'
                                        if pw_fk == 'untrusted_state' and not pw_rsn.startswith('untrusted_state:')
                                        else pw_rsn
                                    )
                                    _terminate_worker_bounded(pw_fk, f'post_warmup_gate:{pref_rsn}')
                                    break

                                # Re-check busy, ledger seq, and remaining clear time at fresh `(pw_m_after, pw_w_after)`!
                                sh_pw, ab_pw_k, ab_pw_r, valid_pw_st, b_pw = _evaluate_observed_snapshot_inflight(pw_st, None)
                                post_warmup_budget_snap = b_pw
                                if sh_pw:
                                    _terminate_worker_bounded(ab_pw_k, f'post_warmup_gate:{ab_pw_r}')
                                    break
                                last_trusted_obs_state = dict(valid_pw_st)
                                if b_pw['usableClearAfterExitOverheadSec'] < need_pw:
                                    lim = b_pw['limitingBoundary']
                                    k_pw = 'session_budget' if 'session' in lim else ('watchdog_cushion' if 'watchdog' in lim else 'block_budget')
                                    _terminate_worker_bounded(
                                        k_pw,
                                        f"post_warmup_insufficient_clear_time:avail_{round(b_pw['usableClearAfterExitOverheadSec'], 3)}s_need_{round(need_pw, 3)}s_{lim}",
                                    )
                                    break
                                rem_formal_ms = max(
                                    20.0,
                                    min(self.formal_timeout_sec, b_pw['usableClearAfterExitOverheadSec'] - self.gap_sec + 0.035) * 1000.0,
                                )
                                try:
                                    if proc.stdin and not proc.stdin.closed:
                                        proc.stdin.write(f'PROCEED {rem_formal_ms:.1f}\n')
                                        proc.stdin.flush()
                                except OSError:
                                    pass
                        elif ev.get('event') == 'trial_complete':
                            trial_complete_event = ev
                            t_transfer_done_mono = self.mono_fn()
                            t_transfer_done_wall_exact = self.clock_fn()

                # 2. Non-blocking check of async observer poller + independent deadlines
                if not abort_info['aborted'] and trial_complete_event is None and proc.poll() is None:
                    sh_ind2, ind_k2, ind_r2, _ = _check_independent_deadlines_now()
                    if sh_ind2:
                        _terminate_worker_bounded(ind_k2, ind_r2)
                        break

                    p_tag, p_res, p_exc, p_age = self._obs_probe.poll_nonblocking(
                        poll_interval_sec=self.poll_interval_sec,
                        max_call_timeout_sec=self.observer_call_timeout_sec,
                    )
                    if p_tag == 'timeout':
                        _terminate_worker_bounded(
                            'untrusted_state',
                            f'untrusted_state:observer_unresponsive_timeout_{round(p_age, 3)}s',
                        )
                        break
                    if p_tag == 'completed':
                        sh_ab, ab_k, ab_r, cur_st, _ = _evaluate_observed_snapshot_inflight(p_res, p_exc)
                        if sh_ab:
                            _terminate_worker_bounded(ab_k, ab_r)
                            break
                        last_trusted_obs_state = dict(cur_st)
                        healthy_polls += 1
        finally:
            self._obs_probe.set_notify_callback(None)

        # Wait boundedly for child process exit & record exact process-exit timestamp (`workerExitTs`)
        try:
            proc.wait(timeout=0.15)
        except subprocess.TimeoutExpired:
            _terminate_worker_bounded('block_budget', 'worker_exit_timeout_after_stdout')

        t_worker_exit_mono = self.mono_fn()
        t_worker_exit_wall_exact = self.clock_fn()
        if t_transfer_done_mono is None:
            t_transfer_done_mono = t_worker_exit_mono
            t_transfer_done_wall_exact = t_worker_exit_wall_exact

        # Drain any buffered lines emitted right before process exit (non-blocking)
        while True:
            try:
                ev_k, pl = out_q.get_nowait()
            except queue.Empty:
                break
            if ev_k == 'line' and pl:
                try:
                    ev = json.loads(pl)
                except ValueError:
                    ev = None
                if isinstance(ev, dict):
                    if ev.get('event') == 'warmup_done' and warmup_event is None:
                        warmup_event = ev
                        w_doc = ev.get('warmup') or {}
                        w_st = str(w_doc.get('status') or 'failed')
                        warmup_ledger_seq = self._append_client_ledger(
                            task_start_ts=float(w_doc.get('taskStartTs') or t_spawn_wall),
                            task_end_ts=float(w_doc.get('taskEndTs') or t_worker_exit_wall_exact),
                            download_start_ts=w_doc.get('downloadStartTs'),
                            first_byte_ts=w_doc.get('firstByteTs'),
                            download_end_ts=w_doc.get('downloadEndTs'),
                            requested_bytes=int(w_doc.get('requestedBytes') or self.warmup_bytes),
                            received_bytes=int(w_doc.get('receivedBytes') or 0),
                            http_status=int(w_doc.get('httpStatus') or 0),
                            exit_code=0 if w_st == 'ok' else 130,
                            status='aborted_conflict' if w_st.startswith('aborted') else w_st,
                            failure_reason=(f"warmup:{w_doc.get('failureReason')}" if w_doc.get('failureReason') else 'phase:warmup'),
                            preempted=w_st.startswith('aborted') or bool(abort_info['aborted']),
                            round_index=round_base + 1,
                        )
                    elif ev.get('event') == 'trial_complete' and trial_complete_event is None:
                        trial_complete_event = ev

        if proc.stdin and not proc.stdin.closed:
            try:
                proc.stdin.close()
            except OSError:
                pass
        t_out.join(timeout=0.10)
        t_err.join(timeout=0.10)

        rc = proc.returncode if proc.returncode is not None else -9
        stderr_txt = ''.join(stderr_chunks).strip()

        if not abort_info['aborted'] and (rc != 0 or trial_complete_event is None):
            raise RuntimeError(
                f'worker_abnormal_exit_or_missing_output:rc={rc}:hasTrialComplete={trial_complete_event is not None}:stderr={stderr_txt[:200]}'
            )

        if warmup_ledger_seq == 0:
            warmup_ledger_seq = self._append_client_ledger(
                task_start_ts=t_spawn_wall,
                task_end_ts=round(max(t_spawn_wall, t_worker_exit_wall_exact), 3),
                download_start_ts=None,
                first_byte_ts=None,
                download_end_ts=None,
                requested_bytes=self.warmup_bytes,
                received_bytes=0,
                http_status=0,
                exit_code=137 if abort_info['killedWithSigkill'] else (rc or 130),
                status='aborted_budget_exceeded' if 'budget' in str(abort_info['kind']) else 'aborted_conflict',
                failure_reason=f"warmup_uncompleted:{abort_info['reason'] or 'worker_aborted'}",
                preempted=True,
                round_index=round_base + 1,
            )

        warm_doc = (trial_complete_event or {}).get('warmup') or (warmup_event or {}).get('warmup') or {}
        form_doc = (trial_complete_event or {}).get('formal') or {}
        f_rx = int(form_doc.get('receivedBytes') or 0)
        f_http = int(form_doc.get('httpStatus') or 0)
        dl_s = float(form_doc['downloadStartTs']) if form_doc.get('downloadStartTs') is not None else t_spawn_wall_exact
        dl_e = float(form_doc['downloadEndTs']) if form_doc.get('downloadEndTs') is not None else t_transfer_done_wall_exact
        fb_ts = float(form_doc['firstByteTs']) if form_doc.get('firstByteTs') is not None else None

        raw_last_pkt = form_doc.get('lastPacketTs')
        if raw_last_pkt is None and f_rx == 0:
            raw_last_pkt = warm_doc.get('lastPacketTs')
        last_pkt_ts = round(float(raw_last_pkt), 6) if raw_last_pkt is not None else None
        last_pkt_rel_mono: float | None = None
        if last_pkt_ts is not None:
            est_rel = max(0.0, float(last_pkt_ts) - t_spawn_wall_exact)
            last_pkt_rel_mono = round(min(est_rel, max(0.0, t_worker_exit_mono - t_spawn_mono)), 6)

        # Post-run transfer deadline fence checks `t_transfer_done_mono` (NEVER misclassifying closeout I/O as transfer timeout!)
        if not abort_info['aborted']:
            if t_transfer_done_mono > session_hard_deadline_mono:
                abort_info.update({
                    'aborted': True,
                    'kind': 'session_budget',
                    'reason': 'post_fence_session_transfer_budget_exceeded',
                    'abortWallTs': round(t_transfer_done_wall_exact, 6),
                    'abortMonoTs': t_transfer_done_mono,
                })
            elif t_transfer_done_mono > block_hard_deadline_mono:
                abort_info.update({
                    'aborted': True,
                    'kind': 'block_budget',
                    'reason': 'post_fence_block_transfer_budget_exceeded',
                    'abortWallTs': round(t_transfer_done_wall_exact, 6),
                    'abortMonoTs': t_transfer_done_mono,
                })

        # Post-run Checkpoint D (`post_run`): isolated bounded fresh observation & isolated bounded ledger readback!
        fenced_overlaps: list[dict] = []
        if not abort_info['aborted']:
            post_ok, post_fk, post_rsn, post_st, _, post_w_after = self._observe_fresh_isolated(
                min_start_mono=t_transfer_done_mono,
                hard_deadline_mono=None,
            )
            if not post_ok:
                abort_info.update({
                    'aborted': True,
                    'kind': post_fk if post_fk in ('untrusted_state', 'topology_changed') else 'untrusted_state',
                    'reason': f'post_run_{post_rsn}',
                })
            else:
                # Verify transfer completion did not intrude into watchdog 18s protection zone
                t_ok_end, _, _, in_prot_end, wd_end_detail = validate_and_compute_watchdog_clear_time_sec(
                    post_st, min(post_w_after, t_transfer_done_wall_exact), self.timer_cushion_sec
                )
                if not t_ok_end:
                    abort_info.update({
                        'aborted': True,
                        'kind': 'untrusted_state',
                        'reason': f'post_run_{wd_end_detail}',
                    })
                elif in_prot_end:
                    abort_info.update({
                        'aborted': True,
                        'kind': 'watchdog_cushion',
                        'reason': f'post_run_entered_watchdog_protection_zone:{wd_end_detail}',
                    })
                elif int(post_st['proxyLedgerSeq']) < pre_proxy_seq or int(post_st['measLedgerSeq']) < pre_meas_seq:
                    abort_info.update({'aborted': True, 'kind': 'untrusted_state', 'reason': 'post_run_ledger_seq_regressed'})
                elif post_st.get('watchdogActive') or post_st.get('updaterActive') or post_st.get('measurementBusy'):
                    abort_info.update({'aborted': True, 'kind': 'conflict', 'reason': 'post_run_priority_task_active'})
                else:
                    lf_outcome, new_recs, lf_exc = _call_isolated_with_timeout(
                        lambda: self.fetch_new_ledger_records_fn(pre_proxy_seq, pre_meas_seq),
                        timeout_sec=self.ledger_fetch_timeout_sec,
                        mono_fn=self.mono_fn,
                    )
                    if lf_outcome != 'ok':
                        abort_info.update({
                            'aborted': True,
                            'kind': 'untrusted_state',
                            'reason': f'post_run_ledger_fetch_timeout_{round(self.ledger_fetch_timeout_sec, 3)}s',
                        })
                    elif lf_exc is not None:
                        abort_info.update({
                            'aborted': True,
                            'kind': 'untrusted_state',
                            'reason': f'ledger_fetch_exception:{type(lf_exc).__name__}',
                        })
                    elif not isinstance(new_recs, list):
                        abort_info.update({'aborted': True, 'kind': 'untrusted_state', 'reason': 'ledger_fetch_non_list'})
                    else:
                        p_seen = {
                            int(r['seq'])
                            for r in new_recs
                            if isinstance(r, dict) and r.get('hostScope') == 'proxy' and int(r.get('seq') or 0) > pre_proxy_seq
                        }
                        m_seen = {
                            int(r['seq'])
                            for r in new_recs
                            if isinstance(r, dict) and r.get('hostScope') == 'measurement' and int(r.get('seq') or 0) > pre_meas_seq
                        }
                        exp_p = set(range(pre_proxy_seq + 1, max([int(post_st['proxyLedgerSeq'])] + list(p_seen)) + 1))
                        exp_m = set(range(pre_meas_seq + 1, max([int(post_st['measLedgerSeq'])] + list(m_seen)) + 1))
                        if exp_p != p_seen or exp_m != m_seen:
                            abort_info.update({
                                'aborted': True,
                                'kind': 'untrusted_state',
                                'reason': 'post_run_new_ledger_records_missing_or_noncontiguous',
                            })
                        else:
                            for cr in new_recs:
                                cs = cr.get('downloadStartTs') if cr.get('downloadStartTs') is not None else cr.get('taskStartTs')
                                ce = cr.get('downloadEndTs') if cr.get('downloadEndTs') is not None else cr.get('taskEndTs')
                                if cs is not None and ce is not None and (min(dl_e, float(ce)) - max(dl_s, float(cs))) > 0.0:
                                    fenced_overlaps.append({'category': cr.get('category'), 'seq': cr.get('seq')})
                            if fenced_overlaps or exp_p or exp_m:
                                abort_info.update({'aborted': True, 'kind': 'conflict', 'reason': 'post_fence_dual_host_ledger_advanced'})

        # Authoritative trial status classification
        is_preempted_or_sys = False
        if abort_info['aborted']:
            ak = str(abort_info['kind'])
            ar = str(abort_info['reason'])
            status_by_kind = {
                'session_budget': 'aborted_budget_exceeded',
                'block_budget': 'aborted_budget_exceeded',
                'watchdog_cushion': 'aborted_watchdog_protection_zone',
                'untrusted_state': 'aborted_untrusted_state',
                'topology_changed': 'aborted_topology_changed',
                'conflict': 'aborted_conflict',
            }
            final_status = status_by_kind.get(ak, 'aborted_conflict')
            final_reason = ar
            is_preempted_or_sys = True
        else:
            raw_f_st = str(form_doc.get('status') or 'failed')
            if raw_f_st == 'ok' and f_rx == self.formal_bytes and f_http == 206:
                final_status = 'ok'
                final_reason = ''
                is_preempted_or_sys = False
            elif raw_f_st == 'skipped_warmup_failed':
                final_status = 'failed'
                final_reason = str(form_doc.get('failureReason') or raw_f_st)
                is_preempted_or_sys = False
            elif raw_f_st in ('partial', 'timeout', 'failed'):
                if raw_f_st == 'timeout' and (
                    (block_hard_deadline_mono - t_transfer_done_mono) <= (self.exit_overhead_sec + 0.08)
                    or (session_hard_deadline_mono - t_transfer_done_mono) <= (self.exit_overhead_sec + 0.08)
                ):
                    final_status = 'aborted_budget_exceeded'
                    final_reason = (
                        'session_wall_budget_exceeded'
                        if (session_hard_deadline_mono - t_transfer_done_mono) <= (self.exit_overhead_sec + 0.08)
                        else 'block_hard_wall_budget_exceeded'
                    )
                    abort_info.update({
                        'aborted': True,
                        'kind': 'session_budget' if 'session' in final_reason else 'block_budget',
                        'reason': final_reason,
                        'abortWallTs': round(t_transfer_done_wall_exact, 6),
                        'abortMonoTs': t_transfer_done_mono,
                    })
                    is_preempted_or_sys = True
                else:
                    final_status = raw_f_st
                    final_reason = str(form_doc.get('failureReason') or raw_f_st)
                    is_preempted_or_sys = False
            else:
                final_status = 'failed'
                final_reason = str(form_doc.get('failureReason') or raw_f_st)
                is_preempted_or_sys = False

        if final_status == 'ok':
            is_preempted_or_sys = False

        t_worker_exit_wall_round = round(max(t_spawn_wall, t_worker_exit_wall_exact), 3)
        formal_ledger_seq = self._append_client_ledger(
            task_start_ts=float(form_doc.get('taskStartTs') or t_spawn_wall),
            task_end_ts=max(float(form_doc.get('taskEndTs') or t_worker_exit_wall_round), t_worker_exit_wall_round),
            download_start_ts=form_doc.get('downloadStartTs'),
            first_byte_ts=fb_ts,
            download_end_ts=form_doc.get('downloadEndTs'),
            requested_bytes=self.formal_bytes,
            received_bytes=f_rx,
            http_status=f_http,
            exit_code=0 if final_status == 'ok' else (137 if abort_info['killedWithSigkill'] else 130 if is_preempted_or_sys else 1),
            status=final_status,
            failure_reason=final_reason,
            preempted=is_preempted_or_sys,
            round_index=round_base + 2,
        )

        t_ledger_finalized_mono = self.mono_fn()
        t_ledger_finalized_wall_exact = self.clock_fn()

        valid_clean = not is_preempted_or_sys
        pid_w = warm_doc.get('goPid')
        pid_f = form_doc.get('goPid')
        same_pid = (pid_w is not None and pid_w == pid_f)
        complete_206 = (valid_clean and final_status == 'ok' and f_rx == self.formal_bytes and f_http == 206)
        reuse_met = bool(trial_complete_event and trial_complete_event.get('reuseExpectationMet') and complete_206 and same_pid)
        reuse_mismatch = ''
        if not reuse_met:
            reuse_mismatch = (
                (trial_complete_event.get('reuseMismatchReason') if trial_complete_event else '')
                or ('' if same_pid else 'worker_pid_missing_or_changed')
                or final_reason
                or final_status
            )

        f_trace = form_doc.get('trace') or {}
        w_trace = warm_doc.get('trace') or {}

        abort_rel_mono = (
            round(max(0.0, float(abort_info['abortMonoTs']) - t_spawn_mono), 6)
            if abort_info.get('abortMonoTs') is not None
            else None
        )
        transfer_rel_mono = round(max(0.0, t_transfer_done_mono - t_spawn_mono), 6)
        worker_exit_rel_mono = round(max(0.0, t_worker_exit_mono - t_spawn_mono), 6)
        ledger_fin_rel_mono = round(max(0.0, t_ledger_finalized_mono - t_spawn_mono), 6)
        closeout_dur_mono = round(max(0.0, t_ledger_finalized_mono - t_worker_exit_mono), 6)

        t_rec = {
            'blockIndex': block_idx,
            'slotInBlock': slot_idx,
            'assignedArm': arm,
            'status': final_status,
            'failureReason': final_reason,
            'abortKind': str(abort_info['kind'] or ''),
            'killedWithSigkill': bool(abort_info['killedWithSigkill']),
            'topologyAbortReason': final_reason if str(abort_info['kind']) == 'topology_changed' else '',
            'validCleanAttempt': valid_clean,
            'completeFormal206': complete_206,
            'reuseExpectationMet': reuse_met,
            'reuseMismatchReason': reuse_mismatch,
            'trialElapsedMonoSec': ledger_fin_rel_mono,
            'transferElapsedMonoSec': transfer_rel_mono,
            'closeoutDurationMonoSec': closeout_dur_mono,
            'lastPacketReceivedTs': last_pkt_ts,
            'lastPacketRelMonoSec': last_pkt_rel_mono,
            'transferFinishedTs': round(t_transfer_done_wall_exact, 6),
            'transferFinishedRelMonoSec': transfer_rel_mono,
            'abortIssuedTs': abort_info.get('abortWallTs'),
            'abortIssuedRelMonoSec': abort_rel_mono,
            'workerExitTs': round(t_worker_exit_wall_exact, 6),
            'workerExitRelMonoSec': worker_exit_rel_mono,
            'ledgerFinalizedTs': round(t_ledger_finalized_wall_exact, 6),
            'ledgerFinalizedRelMonoSec': ledger_fin_rel_mono,
            'monitorHealthyPolls': healthy_polls,
            'warmupLedgerSeq': warmup_ledger_seq,
            'formalLedgerSeq': formal_ledger_seq,
            'warmupStatus': warm_doc.get('status'),
            'warmupHttpStatus': warm_doc.get('httpStatus'),
            'warmupBytesReceived': int(warm_doc.get('receivedBytes') or 0),
            'formalHttpStatus': form_doc.get('httpStatus'),
            'formalHttpProto': form_doc.get('httpProto'),
            'formalContentRange': form_doc.get('contentRange'),
            'formalBytesReceived': f_rx,
            'workerKind': (trial_complete_event or {}).get('workerKind') or self.worker_metadata.get('workerKind'),
            'workerVersion': (trial_complete_event or {}).get('goVersion') or self.worker_metadata.get('compilerOrRuntimeVersion'),
            'goPidWarmup': pid_w,
            'goPidFormal': pid_f,
            'sameGoProcessVerified': same_pid,
            'warmupConnId': w_trace.get('connId', ''),
            'formalConnId': f_trace.get('connId', ''),
            'formalLocalAddr': f_trace.get('localAddr', ''),
            'formalRemoteAddr': f_trace.get('remoteAddr', ''),
            'formalProxyConfigured': bool(f_trace.get('proxyConfigured')),
            'formalProxyAddr': f_trace.get('proxyAddr', ''),
            'formalCaCertConfigured': bool(f_trace.get('caCertConfigured')),
            'formalGotConnReused': bool(f_trace.get('reused')),
            'formalConnectCount': int(f_trace.get('connectCount') or 0),
            'formalTlsHandshakeCount': int(f_trace.get('tlsHandshakeCount') or 0),
            'formalTlsVersion': f_trace.get('tlsVersion', ''),
            'formalTlsAlpn': f_trace.get('tlsAlpn', ''),
            'formalTlsPeerSubject': f_trace.get('tlsPeerSubject', ''),
            'formalRetriedInTransport': bool(f_trace.get('retriedInTransport')),
            'gapActualMs': trial_complete_event.get('gapActualMs') if trial_complete_event else None,
            'ttfbSec': form_doc.get('ttfbSec') if form_doc.get('firstByteTs') is not None else None,
            'fullSec': form_doc.get('fullSec') if form_doc.get('fullSec') else None,
            'bodySec': form_doc.get('bodySec') if form_doc.get('bodySec') else None,
            'fullMbps': float(form_doc.get('fullMbps') or 0.0) if valid_clean else 0.0,
            'bodyMbps': float(form_doc.get('bodyMbps') or 0.0) if complete_206 else None,
            'rawFormalMbpsObserved': float(form_doc.get('fullMbps') or 0.0),
            'preDispatchBudget': pre_budget,
            'postWarmupBudget': post_warmup_budget_snap,
        }
        with self.trials_jsonl_path.open('a', encoding='utf-8') as f:
            f.write(json.dumps(t_rec, ensure_ascii=False) + '\n')
        return t_rec

    def run_experiment(self) -> dict:
        t_sess_start_wall = max(self._ledger_init_ts, round(self.clock_fn(), 3))
        t_sess_start_mono = self.mono_fn()
        session_hard_deadline_mono = t_sess_start_mono + self.session_max_wall_sec

        blocks_out: list[dict] = []
        all_trials: list[dict] = []
        conflict_aborts_total = 0
        session_exit_reason = 'completed_all_scheduled_blocks'

        for b_idx, arm_order in enumerate(self.block_schedule, start=1):
            if self.mono_fn() >= session_hard_deadline_mono:
                session_exit_reason = 'halted_session_wall_budget_exceeded'
                break

            b_start_wall = round(self.clock_fn(), 3)
            b_start_mono = self.mono_fn()
            block_soft_deadline_mono = b_start_mono + self.block_soft_wall_sec
            block_hard_deadline_mono = min(session_hard_deadline_mono, b_start_mono + self.block_hard_wall_sec)

            b_trials: list[dict] = []
            b_exit_reason = 'completed_block_all_slots'
            halt_session = False

            for s_idx, arm in enumerate(arm_order, start=1):
                now_m = self.mono_fn()
                if now_m >= session_hard_deadline_mono:
                    b_exit_reason = 'halted_session_wall_budget_exceeded'
                    session_exit_reason = b_exit_reason
                    halt_session = True
                    break
                if now_m >= block_soft_deadline_mono:
                    b_exit_reason = 'block_soft_deadline_reached'
                    break

                tr = self._run_single_trial(
                    block_idx=b_idx,
                    slot_idx=s_idx,
                    arm=arm,
                    block_soft_deadline_mono=block_soft_deadline_mono,
                    block_hard_deadline_mono=block_hard_deadline_mono,
                    session_hard_deadline_mono=session_hard_deadline_mono,
                )
                b_trials.append(tr)
                all_trials.append(tr)

                st = tr['status']
                ak = tr.get('abortKind', '')

                if ak == 'session_budget' or st == 'skipped_session_deadline':
                    b_exit_reason = f"halted_session_wall_budget:{tr['failureReason']}"
                    session_exit_reason = b_exit_reason
                    halt_session = True
                    break
                if ak == 'topology_changed' or st in ('skipped_topology_changed', 'aborted_topology_changed'):
                    b_exit_reason = f"halted_topology_or_generation:{tr['failureReason']}"
                    session_exit_reason = b_exit_reason
                    halt_session = True
                    break
                if ak == 'untrusted_state' or 'untrusted' in st:
                    b_exit_reason = f"halted_untrusted_observer:{tr['failureReason']}"
                    session_exit_reason = b_exit_reason
                    halt_session = True
                    break
                if st == 'skipped_block_soft_deadline':
                    b_exit_reason = 'block_soft_deadline_reached'
                    break
                if ak in ('block_budget', 'watchdog_cushion') or st in (
                    'aborted_budget_exceeded',
                    'aborted_watchdog_protection_zone',
                    'skipped_block_deadline',
                    'skipped_watchdog_protection_zone',
                    'skipped_deadline_or_cushion',
                ):
                    b_exit_reason = f"block_stopped_time_or_protection:{tr['failureReason']}"
                    break
                if ak == 'conflict' or st in ('aborted_conflict', 'invalidated_overlap'):
                    conflict_aborts_total += 1
                    b_exit_reason = f"block_aborted_on_production_conflict:{tr['failureReason']}"
                    if conflict_aborts_total > self.max_conflict_aborts_session:
                        session_exit_reason = 'max_session_conflict_aborts_exceeded'
                        halt_session = True
                    break

                if s_idx < len(arm_order) and self.inter_trial_sleep_sec > 0:
                    rem_soft = block_soft_deadline_mono - self.mono_fn()
                    if rem_soft > 0:
                        self.sleep_fn(min(self.inter_trial_sleep_sec, rem_soft))

            blocks_out.append({
                'blockIndex': b_idx,
                'armOrder': ''.join(arm_order),
                'blockStartTs': b_start_wall,
                'blockEndTs': round(self.clock_fn(), 3),
                'blockElapsedMonoSec': round(self.mono_fn() - b_start_mono, 4),
                'blockExitReason': b_exit_reason,
                'trialsExecuted': len(b_trials),
                'trials': b_trials,
            })
            if halt_session:
                break

        t_sess_end_wall = max(t_sess_start_wall, round(self.clock_fn(), 3))
        t_sess_elapsed_mono = round(self.mono_fn() - t_sess_start_mono, 4)

        self.cf_busy.init_or_touch_ledger_source(
            self.exp_ledger_dir,
            host_scope='client-controlled',
            sources=('controlled-probe',),
            entrypoint_path=Path(__file__).resolve(),
            now_ts=t_sess_end_wall,
        )
        l_recs, l_meta = self.cf_busy.read_download_ledger(self.exp_ledger_dir, host_scope='client-controlled')
        cov = self.cf_busy.merge_and_verify_ledger_coverage(
            l_recs,
            l_meta,
            window_start_ts=t_sess_start_wall,
            window_end_ts=t_sess_end_wall,
            snapshot_captured_ts=t_sess_end_wall,
        )

        stats = analyze_experiment_results(blocks_out, all_trials, self.warmup_bytes, self.formal_bytes)
        return {
            'sessionStartTs': t_sess_start_wall,
            'sessionEndTs': t_sess_end_wall,
            'sessionElapsedMonoSec': t_sess_elapsed_mono,
            'sessionExitReason': session_exit_reason,
            'workerVerified': sanitize_worker_metadata(self.worker_metadata),
            'timingBoundariesConfigured': {
                'blockSoftWallSec': self.block_soft_wall_sec,
                'blockHardWallSec': self.block_hard_wall_sec,
                'sessionMaxWallSec': self.session_max_wall_sec,
                'minClearSecBeforeDispatch': self.min_clear_sec,
                'minPostWarmupFormalSec': self.min_post_warmup_formal_sec,
                'watchdogProtectionCushionSec': self.timer_cushion_sec,
                'exitOverheadSec': self.exit_overhead_sec,
                'observerCallTimeoutSec': self.observer_call_timeout_sec,
                'ledgerFetchTimeoutSec': self.ledger_fetch_timeout_sec,
                'warmupTimeoutSec': self.warmup_timeout_sec,
                'formalTimeoutSec': self.formal_timeout_sec,
                'gapMs': self.gap_ms,
            },
            'invariantsPinned': {
                'expectedHttpProto': self.expected_http_proto,
                'transportPath': self.transport_path,
                'pinnedEndpoint': self.pinned_endpoint,
                'pinnedPrimarySlot': self.pinned_primary_slot,
                'pinnedGeneration': self.pinned_generation,
                'expectedActiveBackup': self.expected_active_backup,
                'warmupBytes': self.warmup_bytes,
                'formalBytes': self.formal_bytes,
                'gapMs': self.gap_ms,
                'loopbackOnly': self.loopback_only,
            },
            'clientControlledLedgerVerification': {
                'totalLedgerRecords': len(l_recs),
                'lastSeq': l_meta.get('lastSeq'),
                'coverageVerified': cov.get('coverageVerified'),
                'hashChainValid': cov.get('hashChainValid'),
                'missingSeqCount': cov.get('missingSeqCount'),
                'failReasons': cov.get('failReasons'),
            },
            'blocks': blocks_out,
            'statisticalAnalysis': stats,
        }


def analyze_experiment_results(
    blocks: list[dict],
    all_trials: list[dict],
    expected_warmup_bytes: int,
    expected_formal_bytes: int,
) -> dict:
    pp_blocks: list[dict] = []
    pp_trials_a: list[dict] = []
    pp_trials_b: list[dict] = []
    itt_blocks: list[dict] = []

    for b in blocks:
        trs = b['trials']
        a_trs = [t for t in trs if t['assignedArm'] == 'A']
        b_trs = [t for t in trs if t['assignedArm'] == 'B']

        is_pp_complete = (
            len(trs) == 4
            and len(a_trs) == 2
            and len(b_trs) == 2
            and all(t['validCleanAttempt'] and t['completeFormal206'] and t['reuseExpectationMet'] for t in trs)
        )
        if is_pp_complete:
            pp_trials_a.extend(a_trs)
            pp_trials_b.extend(b_trs)
            a_full_mean = statistics.mean(t['fullMbps'] for t in a_trs)
            b_full_mean = statistics.mean(t['fullMbps'] for t in b_trs)
            a_body_mean = statistics.mean(t['bodyMbps'] for t in a_trs)
            b_body_mean = statistics.mean(t['bodyMbps'] for t in b_trs)
            a_ttfb_mean = statistics.mean(t['ttfbSec'] for t in a_trs)
            b_ttfb_mean = statistics.mean(t['ttfbSec'] for t in b_trs)
            a_fsec_mean = statistics.mean(t['fullSec'] for t in a_trs)
            b_fsec_mean = statistics.mean(t['fullSec'] for t in b_trs)
            pp_blocks.append({
                'blockIndex': b['blockIndex'],
                'armOrder': b['armOrder'],
                'meanFullMbpsA': round(a_full_mean, 4),
                'meanFullMbpsB': round(b_full_mean, 4),
                'deltaFullMbps_B_minus_A': round(b_full_mean - a_full_mean, 4),
                'meanBodyMbpsA': round(a_body_mean, 4),
                'meanBodyMbpsB': round(b_body_mean, 4),
                'deltaBodyMbps_B_minus_A': round(b_body_mean - a_body_mean, 4),
                'meanTtfbSecA': round(a_ttfb_mean, 6),
                'meanTtfbSecB': round(b_ttfb_mean, 6),
                'deltaTtfbSec_B_minus_A': round(b_ttfb_mean - a_ttfb_mean, 6),
                'deltaFullSec_B_minus_A': round(b_fsec_mean - a_fsec_mean, 6),
            })

        is_itt_4slot = (
            len(trs) == 4
            and len(a_trs) == 2
            and len(b_trs) == 2
            and all(t['validCleanAttempt'] for t in trs)
        )
        if is_itt_4slot:
            a_eff = statistics.mean(t['fullMbps'] for t in a_trs)
            b_eff = statistics.mean(t['fullMbps'] for t in b_trs)
            itt_blocks.append({
                'blockIndex': b['blockIndex'],
                'armOrder': b['armOrder'],
                'anyReuseMismatchInBlock': any(not t['reuseExpectationMet'] for t in trs),
                'meanEffectiveFullMbpsA': round(a_eff, 4),
                'meanEffectiveFullMbpsB': round(b_eff, 4),
                'deltaEffectiveFullMbps_B_minus_A': round(b_eff - a_eff, 4),
            })

    def _summarize_arm_itt(arm_name: str) -> dict:
        assigned = [t for t in all_trials if t['assignedArm'] == arm_name]
        non_preempted = [t for t in assigned if t['validCleanAttempt']]
        preempted_or_sys = [t for t in assigned if not t['validCleanAttempt']]
        comp_206 = [t for t in non_preempted if t['completeFormal206']]
        verified = [t for t in non_preempted if t['reuseExpectationMet']]
        mismatched = [t for t in non_preempted if not t['reuseExpectationMet']]

        eff_rates = [float(t['fullMbps']) for t in non_preempted]
        c206_full = [float(t['fullMbps']) for t in comp_206]
        c206_body = [float(t['bodyMbps']) for t in comp_206 if t['bodyMbps'] is not None]
        c206_ttfb = [float(t['ttfbSec']) for t in comp_206 if t['ttfbSec'] is not None]

        return {
            'assignedArm': arm_name,
            'totalAssignedTrials': len(assigned),
            'nonPreemptedPolicyTrials': len(non_preempted),
            'preemptedOrSystemAbortedTrials': len(preempted_or_sys),
            'completed206Count': len(comp_206),
            'verifiedExpectationMetCount': len(verified),
            'expectationMismatchCountInNonPreempted': len(mismatched),
            'expectationComplianceRatePct': round(100.0 * len(verified) / len(non_preempted), 2) if non_preempted else None,
            'mismatchReasonCounts': dict(Counter(t['reuseMismatchReason'] for t in mismatched if t['reuseMismatchReason'])),
            'statusBreakdownAllAssigned': dict(Counter(t['status'] for t in assigned)),
            'intentToTreatEffectiveFullMbps': {
                'denom': len(eff_rates),
                'median': round(quantile_linear(eff_rates, 0.5), 4) if eff_rates else None,
                'p90': round(quantile_linear(eff_rates, 0.9), 4) if eff_rates else None,
                'min': round(min(eff_rates), 4) if eff_rates else None,
                'max': round(max(eff_rates), 4) if eff_rates else None,
            },
            'completed206IgnoreReuseMismatch': {
                'denom': len(c206_full),
                'fullMbpsMedian': round(quantile_linear(c206_full, 0.5), 4) if c206_full else None,
                'bodyMbpsMedian': round(quantile_linear(c206_body, 0.5), 4) if c206_body else None,
                'ttfbSecMedian': round(quantile_linear(c206_ttfb, 0.5), 6) if c206_ttfb else None,
            },
        }

    formal_valid_verified_bytes = sum(
        t['formalBytesReceived'] for t in all_trials
        if t['validCleanAttempt'] and t['completeFormal206'] and t['reuseExpectationMet']
    )
    formal_mismatched_206_bytes = sum(
        t['formalBytesReceived'] for t in all_trials
        if t['validCleanAttempt'] and t['completeFormal206'] and not t['reuseExpectationMet']
    )
    formal_failed_or_aborted_bytes = sum(
        t['formalBytesReceived'] for t in all_trials
        if not (t['validCleanAttempt'] and t['completeFormal206'])
    )
    warmup_ok_bytes = sum(t['warmupBytesReceived'] for t in all_trials if t.get('warmupStatus') == 'ok')
    warmup_failed_or_aborted_bytes = sum(t['warmupBytesReceived'] for t in all_trials if t.get('warmupStatus') != 'ok')

    pp_d_full = [b['deltaFullMbps_B_minus_A'] for b in pp_blocks]
    pp_d_body = [b['deltaBodyMbps_B_minus_A'] for b in pp_blocks]
    pp_d_ttfb = [b['deltaTtfbSec_B_minus_A'] for b in pp_blocks]
    pp_d_fsec = [b['deltaFullSec_B_minus_A'] for b in pp_blocks]
    itt_d_full = [b['deltaEffectiveFullMbps_B_minus_A'] for b in itt_blocks]

    return {
        'syntheticDataDisclaimer': 'All duration and Mbps gains in offline verification reflect synthetic loopback delays only.',
        'estimand1_PerProtocolVerifiedReuseBlocks': {
            'description': 'Performance conditional on verified connection reuse (B reused warm-up connId, A dialed fresh connId, all 4 block slots 206 complete & conflict-free).',
            'scheduledBlocks': len(blocks),
            'completeVerifiedBlockCount': len(pp_blocks),
            'pooledVerifiedArmAMedianFullMbps': round(quantile_linear([t['fullMbps'] for t in pp_trials_a], 0.5), 4) if pp_trials_a else None,
            'pooledVerifiedArmBMedianFullMbps': round(quantile_linear([t['fullMbps'] for t in pp_trials_b], 0.5), 4) if pp_trials_b else None,
            'pooledVerifiedArmAMedianBodyMbps': round(quantile_linear([t['bodyMbps'] for t in pp_trials_a], 0.5), 4) if pp_trials_a else None,
            'pooledVerifiedArmBMedianBodyMbps': round(quantile_linear([t['bodyMbps'] for t in pp_trials_b], 0.5), 4) if pp_trials_b else None,
            'pooledVerifiedArmAMedianTtfbSec': round(quantile_linear([t['ttfbSec'] for t in pp_trials_a], 0.5), 6) if pp_trials_a else None,
            'pooledVerifiedArmBMedianTtfbSec': round(quantile_linear([t['ttfbSec'] for t in pp_trials_b], 0.5), 6) if pp_trials_b else None,
            'withinBlockDeltaFullMbpsMedian': round(quantile_linear(pp_d_full, 0.5), 4) if pp_d_full else None,
            'withinBlockDeltaBodyMbpsMedian': round(quantile_linear(pp_d_body, 0.5), 4) if pp_d_body else None,
            'withinBlockDeltaTtfbSecMedian': round(quantile_linear(pp_d_ttfb, 0.5), 6) if pp_d_ttfb else None,
            'withinBlockDeltaFullSecMedian': round(quantile_linear(pp_d_fsec, 0.5), 6) if pp_d_fsec else None,
            'perBlockDetails': pp_blocks,
        },
        'estimand2_IntentToTreatOverallPolicyBenefit': {
            'description': 'Overall realized policy throughput retaining ALL non-preempted trials in their originally assigned arm (excluding all untrusted-observer and topology/conflict-preempted trials).',
            'armA': _summarize_arm_itt('A'),
            'armB': _summarize_arm_itt('B'),
            'completeNonPreemptedBlockCount': len(itt_blocks),
            'withinBlockEffectiveDeltaFullMbpsMedian': round(quantile_linear(itt_d_full, 0.5), 4) if itt_d_full else None,
            'perBlockIntentToTreatDetails': itt_blocks,
        },
        'trafficAndAbortAudit': {
            'totalTrialsExecuted': len(all_trials),
            'sameSingleProcessVerifiedCount': sum(1 for t in all_trials if t['sameGoProcessVerified']),
            'statusCounts': dict(Counter(t['status'] for t in all_trials)),
            'abortAndFailureReasons': dict(Counter(t['failureReason'] for t in all_trials if t['failureReason'])),
            'trafficBytesSeparated': {
                'formalValidVerifiedBytes': formal_valid_verified_bytes,
                'formalCompletedButReuseMismatchedBytes': formal_mismatched_206_bytes,
                'formalFailedOrAbortedPartialBytes': formal_failed_or_aborted_bytes,
                'warmupOkBytes': warmup_ok_bytes,
                'warmupFailedOrAbortedBytes': warmup_failed_or_aborted_bytes,
                'expectedSingleFormalBytes': expected_formal_bytes,
                'expectedSingleWarmupBytes': expected_warmup_bytes,
            },
        },
    }
