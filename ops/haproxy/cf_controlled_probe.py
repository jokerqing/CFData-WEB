#!/usr/bin/env python3
"""Fault-priority-preserving, fail-closed controlled benchmark coordinator with real-time conflict
and monitor-health auto-abort.

Design invariants:
1. Production fault protection (cf-haproxy-watchdog and 403 fault-check) NEVER waits for or yields to
   a controlled benchmark (0 ms delay to fault checks).
2. Strict fail-closed observation: if the dual-host observer returns empty state, raises an exception,
   reports stale timestamps, or fails to read/verify either host's download ledger before, during, or
   after a download, the benchmark MUST skip, auto-abort in-flight curl, or invalidate the sample
   ('skipped_untrusted_state' / 'aborted_untrusted_state' / 'invalidated_untrusted_state') — NEVER
   admitting an unverified transfer as a clean benchmark sample.
3. Pre-run timer cushion: checks watchdog-active.json, systemd timer NextElapseUSecRealtime / even-minute
   RandomizedDelaySec window, measurement-host busy state, and background link idle (< 0.5 Mbps) BEFORE
   opening a controlled download.
4. In-flight conflict & monitor-failure auto-abort: polls conflict + observer health continuously while
   curl runs; immediately terminates curl (SIGTERM -> SIGKILL) on any conflict or untrusted state,
   capturing exact partial receivedBytes into download-ledger.jsonl.
5. Post-run atomic sequence & interval fence: cross-checks fresh post-run observer state and both hosts'
   download-ledger.jsonl (seq > preSeq) so any concurrent overlap or ledger read error invalidates the sample.
"""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
from statistics import median
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable
from zoneinfo import ZoneInfo

_SELF_FILE = globals().get('__file__')
for _cand_dir in (
    p for p in (
        (Path(_SELF_FILE).resolve().parent if _SELF_FILE else None),
        Path('/usr/local/sbin'),
        Path('/usr/local/libexec'),
    )
    if p is not None
):
    _s = str(_cand_dir)
    if _cand_dir.is_dir() and _s not in sys.path:
        sys.path.insert(0, _s)

CF_BUSY_IMPORT_ERROR: str | None = None
try:
    import cf_busy  # noqa: E402
except Exception as _exc:
    cf_busy = None
    CF_BUSY_IMPORT_ERROR = f'{type(_exc).__name__}:{_exc}'

CST = timezone(timedelta(hours=8))
DEFAULT_100MB_URL = 'https://dl.google.com/android/repository/android-ndk-r27c-linux.zip'
DEFAULT_100MB_BYTES = 100_000_000
DEFAULT_TIMER_CUSHION_SEC = 18.0
DEFAULT_LINK_IDLE_MAX_BPS = 62_500  # 0.5 Mbps
DEFAULT_MAX_OBSERVER_AGE_SEC = 4.0
# Proxy watchdog runs every 300s off-peak (+ 5s RandomizedDelaySec) and every 120s at evening peak [19:00, 23:00) CST;
# measurement daemon & retest heartbeat independently every 60s.
DEFAULT_PROXY_BEACON_STALENESS_SEC = 330.0
DEFAULT_PROXY_LEDGER_STALENESS_SEC = 330.0
DEFAULT_MEAS_LEDGER_STALENESS_SEC = 300.0
DEFAULT_MAX_BEACON_STALENESS_SEC = DEFAULT_PROXY_BEACON_STALENESS_SEC
DEFAULT_MAX_LEDGER_STALENESS_SEC = DEFAULT_PROXY_LEDGER_STALENESS_SEC


def check_dependencies() -> dict:
    curl_bin = shutil.which('curl')
    errors = []
    if cf_busy is None or CF_BUSY_IMPORT_ERROR:
        errors.append(f'cf_busy_unavailable:{CF_BUSY_IMPORT_ERROR or "not_imported"}')
    else:
        for sym in ('append_download_record', 'init_or_touch_ledger_source', 'read_download_ledger', 'is_watchdog_active'):
            if not hasattr(cf_busy, sym):
                errors.append(f'cf_busy_missing_symbol:{sym}')
    if not curl_bin:
        errors.append('curl_binary_missing')
    return {
        'ok': len(errors) == 0,
        'pythonVersion': sys.version.split()[0],
        'cfBusyLoaded': cf_busy is not None,
        'cfBusyPath': getattr(cf_busy, '__file__', None) if cf_busy is not None else None,
        'cfBusyImportError': CF_BUSY_IMPORT_ERROR,
        'curlPath': curl_bin,
        'errors': errors,
    }


def fmt_cst(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), CST).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


def p90_index_value(sorted_vals: list[float]) -> float | None:
    if not sorted_vals:
        return None
    idx = min(len(sorted_vals) - 1, max(0, int(round((len(sorted_vals) - 1) * 0.9))))
    return round(sorted_vals[idx], 2)


def summarize_benchmark_rates(values: list[float], judge_100m: bool = True) -> dict:
    n = len(values)
    if n == 0:
        return {
            'samples': 0, 'medianMbps': None, 'p90Mbps': None,
            'at100Count': 0, 'at100Pct': 0.0,
            'at50Count': 0, 'at50Pct': 0.0,
            'below20Count': 0, 'below20Pct': 0.0,
            'medianReached100Mbps': False if judge_100m else None,
        }
    xs = sorted(float(v) for v in values)
    med = round(median(xs), 2)
    c100 = sum(1 for v in xs if v >= 100.0)
    c50 = sum(1 for v in xs if v >= 50.0)
    c20 = sum(1 for v in xs if v < 20.0)
    return {
        'samples': n,
        'medianMbps': med,
        'p90Mbps': p90_index_value(xs),
        'at100Count': c100, 'at100Pct': round(c100 * 100.0 / n, 1),
        'at50Count': c50, 'at50Pct': round(c50 * 100.0 / n, 1),
        'below20Count': c20, 'below20Pct': round(c20 * 100.0 / n, 1),
        'medianReached100Mbps': (med >= 100.0) if judge_100m else 'descriptive_only',
    }


def _parse_last_http_status(hdr_path: Path) -> int:
    if not hdr_path.is_file():
        return 0
    code = 0
    for ln in hdr_path.read_text(encoding='utf-8', errors='replace').splitlines():
        m = re.match(r'^HTTP/\d(?:\.\d)?\s+(\d{3})\b', ln.strip())
        if m:
            code = int(m.group(1))
    return code


def validate_observer_snapshot(
    state: dict | None,
    now_ts: float,
    max_age_sec: float = DEFAULT_MAX_OBSERVER_AGE_SEC,
    max_proxy_ledger_staleness_sec: float = DEFAULT_PROXY_LEDGER_STALENESS_SEC,
    max_meas_ledger_staleness_sec: float = DEFAULT_MEAS_LEDGER_STALENESS_SEC,
) -> tuple[bool, str]:
    """Fail-closed validation of observer snapshot completeness, freshness, activity beacons,
    systemd timer state, updater/link state trust, and dual-host ledger health & watermark freshness."""
    if not isinstance(state, dict) or len(state) == 0:
        return False, 'observer_empty_state'
    if state.get('ok') is not True or state.get('error'):
        return False, f"observer_reported_error:{state.get('error') or 'not_ok'}"

    obs_ts = state.get('observedAt')
    if obs_ts is None or isinstance(obs_ts, bool):
        return False, 'observer_missing_observedAt'
    try:
        obs_f = float(obs_ts)
    except (TypeError, ValueError):
        return False, 'observer_invalid_observedAt'
    if not math.isfinite(obs_f):
        return False, 'observer_nonfinite_observedAt'
    age = float(now_ts) - obs_f
    if age > float(max_age_sec):
        return False, f'observer_stale_{round(age, 2)}s'
    if age < -2.0:
        return False, f'observer_clock_skew_{round(age, 2)}s'

    if state.get('watchdogBeaconPresent') is not True:
        return False, 'watchdog_beacon_missing'
    if state.get('watchdogBeaconFresh') is not True:
        return False, 'watchdog_beacon_stale_or_missing'
    if 'watchdogTimerStateKnown' in state and state.get('watchdogTimerStateKnown') is not True:
        return False, 'watchdog_timer_state_unknown'
    if state.get('updaterStateKnown') is not True:
        return False, 'updater_state_unknown'
    if state.get('linkRateKnown') is not True:
        return False, 'link_rate_unknown'

    link_bps = state.get('linkDeltaBytes1s')
    if isinstance(link_bps, bool) or not isinstance(link_bps, (int, float)) or not math.isfinite(float(link_bps)) or float(link_bps) < 0.0:
        return False, 'observer_invalid_linkDeltaBytes1s'

    for bool_key in ('watchdogActive', 'updaterActive', 'measurementBusy'):
        if not isinstance(state.get(bool_key), bool):
            return False, f'observer_missing_bool:{bool_key}'

    if state.get('proxyLedgerReadable') is not True:
        return False, 'proxy_ledger_read_failed'
    if state.get('measLedgerReadable') is not True:
        return False, 'measurement_ledger_read_failed'
    if state.get('proxyLedgerHealthy') is not True:
        return False, 'proxy_ledger_unhealthy_or_missing'
    if state.get('measLedgerHealthy') is not True:
        return False, 'measurement_ledger_unhealthy_or_missing'

    for wm_key, label, max_stale in (
        ('proxyLedgerWatermarkTs', 'proxy_ledger_watermark', max_proxy_ledger_staleness_sec),
        ('measLedgerWatermarkTs', 'measurement_ledger_watermark', max_meas_ledger_staleness_sec),
    ):
        wm_val = state.get(wm_key)
        if wm_val is None or isinstance(wm_val, bool):
            return False, f'{label}_missing'
        try:
            wm_f = float(wm_val)
        except (TypeError, ValueError):
            return False, f'{label}_invalid'
        if not math.isfinite(wm_f) or (float(now_ts) - wm_f) > float(max_stale):
            return False, f'{label}_stale'

    for seq_key in ('proxyLedgerSeq', 'measLedgerSeq'):
        val = state.get(seq_key)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            return False, f'observer_invalid_{seq_key}'

    return True, 'trusted'


def is_in_watchdog_timer_danger_zone(
    state: dict,
    now_ts: float,
    min_cushion_sec: float = DEFAULT_TIMER_CUSHION_SEC,
) -> tuple[bool, str]:
    """Check whether proxy watchdog or updater is active or imminent within min_cushion_sec
    (including systemd even-minute RandomizedDelaySec 0..8s firing window)."""
    if not isinstance(state, dict) or not state:
        return True, 'untrusted_empty_state'
    if state.get('watchdogActive'):
        return True, 'watchdog_active'
    if state.get('updaterActive'):
        return True, 'updater_active'
    if state.get('measurementBusy'):
        return True, f"measurement_busy:{state.get('measurementBusyReason') or 'lease'}"

    next_wd = state.get('nextWatchdogTimerTs')
    if next_wd is not None:
        rem = float(next_wd) - now_ts
        if -8.0 <= rem < min_cushion_sec:
            last_fin = float(state.get('watchdogLastFinishedTs') or 0.0)
            if rem >= 0.0 or last_fin < float(next_wd):
                return True, f'watchdog_timer_imminent_{round(rem, 2)}s'

    period = state.get('watchdogTimerPeriodSec')
    if period and int(period) > 0:
        p = int(period)
        slot_start = (int(now_ts) // p) * p
        offset = now_ts - slot_start
        next_slot_rem = (slot_start + p) - now_ts
        last_fin = float(state.get('watchdogLastFinishedTs') or 0.0)
        rand_raw = state.get('watchdogRandomizedDelaySec')
        max_rand = float(rand_raw) if rand_raw is not None else 5.0
        if offset <= max_rand + 2.0 and last_fin < slot_start:
            return True, f'awaiting_randomized_timer_tick_at_+{round(offset, 2)}s'
        if next_slot_rem < min_cushion_sec:
            return True, f'next_watchdog_slot_in_{round(next_slot_rem, 2)}s'

    delta_bps = state.get('linkDeltaBytes1s')
    if delta_bps is not None and float(delta_bps) > DEFAULT_LINK_IDLE_MAX_BPS:
        return True, f'link_not_idle_{int(delta_bps)}_Bps'

    return False, 'clear'


def execute_monitored_curl_download(
    *,
    url: str,
    requested_bytes: int,
    max_time_sec: int,
    poll_conflict_fn: Callable[[], tuple[bool, str]],
    poll_interval_sec: float = 0.08,
    curl_extra_args: list[str] | None = None,
    clock_fn: Callable[[], float] = time.time,
) -> dict:
    """Run one single-connection Range download via curl while polling poll_conflict_fn() in real time.
    Immediately terminates curl on conflict OR monitor/observer failure without delaying fault checks,
    capturing exact partial receivedBytes."""
    shm_root = Path('/dev/shm') if Path('/dev/shm').is_dir() else None
    with tempfile.TemporaryDirectory(prefix='.cf-cprobe-', dir=shm_root) as tmp_str:
        tmp_dir = Path(tmp_str)
        body_file = tmp_dir / 'body.bin'
        hdr_file = tmp_dir / 'headers.txt'

        cmd = [
            'curl', '-4', '--http1.1', '--no-keepalive',
            '-H', 'Connection: close',
            '-H', f'Range: bytes=0-{requested_bytes - 1}',
            '-H', 'Accept-Encoding: identity',
            '-D', str(hdr_file),
            '-o', str(body_file),
            '-sS',
            '-w', '%{http_code} %{size_download} %{time_pretransfer} %{time_starttransfer} %{time_total}',
            '--connect-timeout', '6',
            '--max-time', str(max(2, int(max_time_sec))),
        ]
        if curl_extra_args:
            cmd.extend(curl_extra_args)
        cmd.append(url)

        task_start = round(clock_fn(), 3)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        abort_info = {'aborted': False, 'kind': '', 'reason': '', 'abortTs': None}
        monitor_health = {'healthyPolls': 0, 'lastHealthyPollTs': None, 'watcherException': ''}
        first_seen_ts = [None]
        stop_evt = threading.Event()

        def _terminate_curl_now():
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=0.12)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except OSError:
                pass

        def _watcher():
            while not stop_evt.is_set():
                if proc.poll() is not None:
                    return
                if first_seen_ts[0] is None and body_file.is_file():
                    try:
                        if body_file.stat().st_size > 0:
                            first_seen_ts[0] = round(clock_fn(), 3)
                    except OSError:
                        pass
                try:
                    should_abort, reason = poll_conflict_fn()
                except Exception as exc:
                    should_abort = True
                    reason = f'untrusted_state:monitor_exception:{type(exc).__name__}'
                    monitor_health['watcherException'] = reason
                if should_abort:
                    abort_info['aborted'] = True
                    abort_info['kind'] = (
                        'untrusted_state' if str(reason).startswith('untrusted_state:') else 'conflict'
                    )
                    abort_info['reason'] = str(reason)
                    abort_info['abortTs'] = round(clock_fn(), 3)
                    _terminate_curl_now()
                    return
                monitor_health['healthyPolls'] += 1
                monitor_health['lastHealthyPollTs'] = round(clock_fn(), 3)
                stop_evt.wait(poll_interval_sec)

        wt = threading.Thread(target=_watcher, daemon=True)
        wt.start()
        try:
            stdout_txt, stderr_txt = proc.communicate(timeout=max_time_sec + 10)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout_txt, stderr_txt = proc.communicate()
        finally:
            stop_evt.set()
            wt.join(timeout=1.0)

        task_end = round(max(task_start, clock_fn()), 3)
        rc = proc.returncode

        partial_disk_bytes = body_file.stat().st_size if body_file.is_file() else 0
        hdr_code = _parse_last_http_status(hdr_file)

        parts = (stdout_txt or '').strip().split()
        code, sz, pre_s, ttfb_s, tot_s = hdr_code, partial_disk_bytes, 0.0, 0.0, round(task_end - task_start, 3)
        if len(parts) >= 5:
            try:
                code = int(parts[0]) or hdr_code
                sz = max(partial_disk_bytes, int(float(parts[1])))
                pre_s = float(parts[2])
                ttfb_s = float(parts[3])
                tot_s = float(parts[4])
            except ValueError:
                pass

        has_wire = (code > 0 or sz > 0 or pre_s > 0.0 or first_seen_ts[0] is not None)
        dl_start = None
        dl_end = None
        fb_ts = None
        if has_wire:
            dl_start = round(min(task_end, task_start + (pre_s if pre_s > 0 else 0.0)), 3)
            dl_end = round(max(dl_start, abort_info['abortTs'] or (min(task_end, task_start + tot_s) if tot_s > 0 else task_end)), 3)
            if ttfb_s > 0:
                fb_ts = round(min(dl_end, task_start + ttfb_s), 3)
            elif first_seen_ts[0] is not None:
                fb_ts = round(min(dl_end, max(dl_start, first_seen_ts[0])), 3)
                ttfb_s = round(max(0.001, fb_ts - task_start), 3)

        aborted = bool(abort_info['aborted'])
        # Fail closed if the background monitor thread stalled or never completed a healthy poll on a multi-poll transfer
        monitor_stalled = (
            not aborted
            and (task_end - task_start) > max(0.35, poll_interval_sec * 3.0)
            and (
                monitor_health['healthyPolls'] == 0
                or (
                    monitor_health['lastHealthyPollTs'] is not None
                    and (task_end - float(monitor_health['lastHealthyPollTs'])) > max(2.0, poll_interval_sec * 15.0)
                )
            )
        )
        complete = (
            not aborted
            and not monitor_stalled
            and rc == 0
            and code == 206
            and sz == requested_bytes
            and tot_s > 0
            and 0 < ttfb_s < tot_s
        )
        body_sec = max(0.001, tot_s - ttfb_s) if tot_s > ttfb_s else max(0.001, tot_s)
        full_mbps = round(sz * 8.0 / 1e6 / max(0.001, tot_s), 2) if sz > 0 else 0.0
        body_mbps = round(sz * 8.0 / 1e6 / body_sec, 2) if sz > 0 else 0.0

        if aborted and abort_info['kind'] == 'untrusted_state':
            status = 'aborted_untrusted_state'
            fail_reason = abort_info['reason']
        elif aborted:
            status = 'aborted_conflict'
            fail_reason = f"aborted_for_priority_task:{abort_info['reason']}"
        elif monitor_stalled:
            status = 'invalidated_untrusted_state'
            fail_reason = 'untrusted_state:monitor_thread_stalled_or_unpolled'
        elif complete:
            status = 'ok'
            fail_reason = ''
        elif code in (200, 206) and 0 < sz < requested_bytes:
            status = 'partial'
            fail_reason = f'incomplete_rc_{rc}_bytes_{sz}_of_{requested_bytes}'
        elif rc == 28:
            status = 'timeout'
            fail_reason = 'curl_timeout'
        else:
            status = 'failed'
            fail_reason = (stderr_txt or '').strip()[:160] or f'curl_rc_{rc}_http_{code}'

        return {
            'taskStartTs': task_start,
            'taskEndTs': task_end,
            'downloadStartTs': dl_start,
            'firstByteTs': fb_ts,
            'downloadEndTs': dl_end,
            'startedAtCst': fmt_cst(task_start),
            'finishedAtCst': fmt_cst(task_end),
            'curlExitCode': rc,
            'httpStatus': code,
            'requestedBytes': requested_bytes,
            'receivedBytes': sz,
            'complete100MB': complete,
            'abortedOnConflict': aborted and abort_info['kind'] == 'conflict',
            'abortedOnUntrustedState': (aborted and abort_info['kind'] == 'untrusted_state') or monitor_stalled,
            'conflictReason': abort_info['reason'] if aborted else '',
            'monitorHealthyPolls': monitor_health['healthyPolls'],
            'status': status,
            'failureReason': fail_reason,
            'ttfbSec': round(ttfb_s, 3),
            'totalSec': round(tot_s, 3),
            'bodySec': round(body_sec, 3),
            'fullMbps': full_mbps,
            'bodyMbps': body_mbps,
        }


class ControlledProbeCoordinator:
    """Serial controlled benchmark runner with pre-run timer cushion, fail-closed observer & ledger health
    verification, in-flight conflict/untrusted auto-abort, and post-run dual-host ledger sequence fence."""

    def __init__(
        self,
        *,
        ledger_dir: Path,
        observer_fn: Callable[[], dict],
        fetch_new_ledger_records_fn: Callable[[int, int], list[dict]],
        url: str = DEFAULT_100MB_URL,
        requested_bytes: int = DEFAULT_100MB_BYTES,
        target_clean_runs: int = 5,
        max_conflict_retries: int = 3,
        max_untrusted_polls: int = 2,
        max_observer_age_sec: float = DEFAULT_MAX_OBSERVER_AGE_SEC,
        timer_cushion_sec: float = DEFAULT_TIMER_CUSHION_SEC,
        poll_interval_sec: float = 0.08,
        curl_extra_args: list[str] | None = None,
        endpoint_label: str = 'business-entrypoint',
        generation: int | str = 0,
        download_fn: Callable[..., dict] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.time,
    ):
        self.ledger_dir = ledger_dir
        self.observer_fn = observer_fn
        self.fetch_new_ledger_records_fn = fetch_new_ledger_records_fn
        self.url = url
        self.requested_bytes = requested_bytes
        self.target_clean_runs = target_clean_runs
        self.max_conflict_retries = max_conflict_retries
        self.max_untrusted_polls = max(1, int(max_untrusted_polls))
        self.max_observer_age_sec = float(max_observer_age_sec)
        self.timer_cushion_sec = timer_cushion_sec
        self.poll_interval_sec = poll_interval_sec
        self.curl_extra_args = curl_extra_args
        self.endpoint_label = endpoint_label
        self.generation = generation
        self.download_fn = download_fn or execute_monitored_curl_download
        self.sleep_fn = sleep_fn
        self.clock_fn = clock_fn

    def _safe_observe(self) -> tuple[bool, str, dict]:
        now = self.clock_fn()
        try:
            st = self.observer_fn()
        except Exception as exc:
            return False, f'observer_exception:{type(exc).__name__}', {}
        ok, reason = validate_observer_snapshot(st, now, self.max_observer_age_sec)
        if not ok:
            return False, reason, st if isinstance(st, dict) else {}
        return True, 'trusted', st

    def _record_local_ledger(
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
        also_record_window: bool,
    ) -> tuple[bool, int, str]:
        if cf_busy is None:
            return False, 0, f'cf_busy_unavailable:{CF_BUSY_IMPORT_ERROR or "not_imported"}'
        if hasattr(cf_busy, 'assert_not_production_path'):
            cf_busy.assert_not_production_path(self.ledger_dir, op='controlled_probe_ledger')
        try:
            rec = cf_busy.append_download_record(
                self.ledger_dir,
                category='controlled-probe',
                task_start_ts=task_start_ts,
                task_end_ts=task_end_ts,
                download_start_ts=download_start_ts,
                first_byte_ts=first_byte_ts,
                download_end_ts=download_end_ts,
                requested_bytes=requested_bytes,
                received_bytes=received_bytes,
                http_status=http_status,
                exit_code=exit_code,
                status=status,
                failure_reason=failure_reason,
                preempted=preempted,
                endpoint=self.endpoint_label,
                generation=self.generation,
                round_index=round_index,
                host_scope='client-controlled',
                also_record_window=also_record_window,
            )
            if not isinstance(rec, dict) or int(rec.get('seq') or 0) <= 0:
                return False, 0, 'local_ledger_write_returned_empty'
            return True, int(rec['seq']), ''
        except Exception as exc:
            return False, 0, f'local_ledger_write_failed:{type(exc).__name__}'

    def _wait_for_safe_slot(self, deadline_ts: float, min_run_sec: float = 12.0) -> tuple[bool, str, dict]:
        consecutive_untrusted = 0
        while True:
            now = self.clock_fn()
            if deadline_ts - now < min_run_sec:
                return False, 'window_deadline_reached_while_waiting_safe_slot', {}
            trusted, obs_reason, st = self._safe_observe()
            if not trusted:
                consecutive_untrusted += 1
                if consecutive_untrusted >= self.max_untrusted_polls or (deadline_ts - self.clock_fn()) < min_run_sec:
                    return False, f'skipped_untrusted_state:{obs_reason}', {}
                self.sleep_fn(min(0.3, max(0.04, self.poll_interval_sec)))
                continue
            consecutive_untrusted = 0
            danger, reason = is_in_watchdog_timer_danger_zone(st, now, self.timer_cushion_sec)
            if not danger:
                return True, 'safe', st
            self.sleep_fn(min(0.5, max(0.05, (deadline_ts - now - min_run_sec) / 4.0)))

    def run_window(self, window_end_ts: float, min_run_sec: float = 10.0) -> dict:
        if cf_busy is None:
            return {
                'executed': False,
                'stopReason': f'skipped_untrusted_state:cf_busy_unavailable:{CF_BUSY_IMPORT_ERROR or "not_imported"}',
                'cleanAttemptedCount': 0,
                'cleanCompleted100MBCount': 0,
                'cleanFailedCount': 0,
                'conflictAbortedOrInvalidatedCount': 0,
                'untrustedAbortedOrSkippedCount': 1,
                'tableCleanAttemptedFullRate': summarize_benchmark_rates([]),
                'tableCleanAttemptedBodyRate': summarize_benchmark_rates([]),
                'cleanRuns': [],
                'conflictAbortedAttempts': [],
                'untrustedAttempts': [],
                'allAttempts': [],
            }

        clean_runs: list[dict] = []
        conflict_attempts: list[dict] = []
        untrusted_attempts: list[dict] = []
        all_attempts: list[dict] = []
        stop_reason = None
        conflict_retries_used = 0
        attempt_no = 0

        while len(clean_runs) < self.target_clean_runs:
            ok_slot, slot_msg, pre_state = self._wait_for_safe_slot(window_end_ts, min_run_sec=min_run_sec)
            if not ok_slot:
                stop_reason = slot_msg
                if slot_msg.startswith('skipped_untrusted_state:'):
                    ts_skip = round(self.clock_fn(), 3)
                    _, lseq, _ = self._record_local_ledger(
                        task_start_ts=ts_skip,
                        task_end_ts=ts_skip,
                        download_start_ts=None,
                        first_byte_ts=None,
                        download_end_ts=None,
                        requested_bytes=self.requested_bytes,
                        received_bytes=0,
                        http_status=0,
                        exit_code=3,
                        status='skipped_untrusted_state',
                        failure_reason=slot_msg,
                        preempted=False,
                        round_index=attempt_no + 1,
                        also_record_window=False,
                    )
                    untrusted_attempts.append({
                        'attemptIndex': attempt_no + 1,
                        'status': 'skipped_untrusted_state',
                        'failureReason': slot_msg,
                        'receivedBytes': 0,
                        'validCleanAttempt': False,
                        'ledgerSeq': lseq,
                    })
                break

            now = self.clock_fn()
            rem_sec = window_end_ts - now
            if rem_sec < min_run_sec:
                stop_reason = f'deadline_reached_before_clean_run_{len(clean_runs) + 1}'
                break

            attempt_no += 1
            pre_proxy_seq = int(pre_state['proxyLedgerSeq'])
            pre_meas_seq = int(pre_state['measLedgerSeq'])

            def _poll_conflict() -> tuple[bool, str]:
                trusted_cur, cur_reason, cur = self._safe_observe()
                if not trusted_cur:
                    return True, f'untrusted_state:{cur_reason}'
                if cur.get('watchdogActive'):
                    return True, 'watchdog_started_mid_download'
                if cur.get('updaterActive'):
                    return True, 'updater_started_mid_download'
                if cur.get('measurementBusy'):
                    return True, f"measurement_busy_mid_download:{cur.get('measurementBusyReason') or 'lease'}"
                if int(cur['proxyLedgerSeq']) < pre_proxy_seq or int(cur['measLedgerSeq']) < pre_meas_seq:
                    return True, 'untrusted_state:ledger_seq_regressed_mid_download'
                if int(cur['proxyLedgerSeq']) > pre_proxy_seq:
                    return True, 'proxy_ledger_advanced_mid_download'
                if int(cur['measLedgerSeq']) > pre_meas_seq:
                    return True, 'measurement_ledger_advanced_mid_download'
                return False, ''

            res = self.download_fn(
                url=self.url,
                requested_bytes=self.requested_bytes,
                max_time_sec=min(55, max(5, int(rem_sec) - 1)),
                poll_conflict_fn=_poll_conflict,
                poll_interval_sec=self.poll_interval_sec,
                curl_extra_args=self.curl_extra_args,
                clock_fn=self.clock_fn,
            )

            # Post-run fail-closed observer check, end-of-download active task check,
            # and strict contiguous dual-host sequence/record verification!
            fenced_overlaps = []
            post_untrusted_reason = ''
            end_active_conflict_reason = ''
            post_proxy_seq = pre_proxy_seq
            post_meas_seq = pre_meas_seq
            dl_s = float(res.get('downloadStartTs') if res.get('downloadStartTs') is not None else res['taskStartTs'])
            dl_e = float(res.get('downloadEndTs') if res.get('downloadEndTs') is not None else res['taskEndTs'])

            if res['status'] not in ('aborted_untrusted_state', 'invalidated_untrusted_state'):
                post_ok, post_obs_reason, post_state = self._safe_observe()
                if not post_ok:
                    post_untrusted_reason = f'post_run_observer_untrusted:{post_obs_reason}'
                else:
                    post_proxy_seq = int(post_state['proxyLedgerSeq'])
                    post_meas_seq = int(post_state['measLedgerSeq'])
                    if post_proxy_seq < pre_proxy_seq or post_meas_seq < pre_meas_seq:
                        post_untrusted_reason = 'post_run_ledger_seq_regressed'
                    elif post_state.get('watchdogActive'):
                        end_active_conflict_reason = 'watchdog_active_at_download_end'
                    elif post_state.get('updaterActive'):
                        end_active_conflict_reason = 'updater_active_at_download_end'
                    elif post_state.get('measurementBusy'):
                        end_active_conflict_reason = f"measurement_busy_at_download_end:{post_state.get('measurementBusyReason') or 'lease'}"
                    elif float(post_state.get('updaterLastRunTs') or 0.0) >= dl_s:
                        end_active_conflict_reason = 'updater_ran_during_download'
                    elif (
                        max(
                            float(post_state.get('watchdogLastStartedTs') or 0.0),
                            float(post_state.get('watchdogLastFinishedTs') or 0.0),
                        ) >= dl_s
                        and post_proxy_seq == pre_proxy_seq
                    ):
                        end_active_conflict_reason = 'watchdog_ran_at_download_end_without_flushed_record'

            concurrent_records: list[dict] = []
            if not post_untrusted_reason and res['status'] not in ('aborted_untrusted_state', 'invalidated_untrusted_state'):
                try:
                    fetched = self.fetch_new_ledger_records_fn(pre_proxy_seq, pre_meas_seq)
                    if not isinstance(fetched, list):
                        post_untrusted_reason = 'ledger_fetch_returned_non_list'
                    else:
                        concurrent_records = fetched
                except Exception as exc:
                    post_untrusted_reason = f'ledger_fetch_exception:{type(exc).__name__}'

            if not post_untrusted_reason and res['status'] not in ('aborted_untrusted_state', 'invalidated_untrusted_state'):
                proxy_new_by_seq: dict[int, dict] = {}
                meas_new_by_seq: dict[int, dict] = {}
                for cr in concurrent_records:
                    if not isinstance(cr, dict):
                        post_untrusted_reason = 'ledger_fetch_corrupt_record_entry'
                        break
                    r_scope = str(cr.get('hostScope') or '')
                    r_seq = cr.get('seq')
                    if isinstance(r_seq, bool) or not isinstance(r_seq, int) or r_seq <= 0:
                        post_untrusted_reason = 'ledger_fetch_invalid_record_seq'
                        break
                    if cf_busy is not None and cr.get('recordHash') and cf_busy.compute_ledger_record_hash(cr) != cr.get('recordHash'):
                        post_untrusted_reason = f'ledger_fetch_hash_mismatch_seq_{r_seq}'
                        break
                    if cr.get('taskStartTs') is None or cr.get('taskEndTs') is None:
                        post_untrusted_reason = f'ledger_fetch_missing_timestamps_seq_{r_seq}'
                        break
                    if r_scope == 'proxy' and r_seq > pre_proxy_seq:
                        proxy_new_by_seq[r_seq] = cr
                    elif r_scope == 'measurement' and r_seq > pre_meas_seq:
                        meas_new_by_seq[r_seq] = cr

                if not post_untrusted_reason:
                    max_expected_p = max([post_proxy_seq] + list(proxy_new_by_seq.keys()))
                    max_expected_m = max([post_meas_seq] + list(meas_new_by_seq.keys()))
                    expected_p_seqs = list(range(pre_proxy_seq + 1, max_expected_p + 1))
                    expected_m_seqs = list(range(pre_meas_seq + 1, max_expected_m + 1))
                    if (expected_p_seqs or expected_m_seqs) and not concurrent_records:
                        post_untrusted_reason = (
                            f'seq_advanced_but_records_empty:proxy_{pre_proxy_seq}->{post_proxy_seq},'
                            f'meas_{pre_meas_seq}->{post_meas_seq}'
                        )
                    else:
                        missing_p = [sq for sq in expected_p_seqs if sq not in proxy_new_by_seq]
                        missing_m = [sq for sq in expected_m_seqs if sq not in meas_new_by_seq]
                        if missing_p:
                            post_untrusted_reason = f'proxy_new_records_noncontiguous_missing:{missing_p}'
                        elif missing_m:
                            post_untrusted_reason = f'meas_new_records_noncontiguous_missing:{missing_m}'

            if not post_untrusted_reason and res['status'] not in ('aborted_untrusted_state', 'invalidated_untrusted_state'):
                for cr in concurrent_records:
                    cs = cr.get('downloadStartTs') if cr.get('downloadStartTs') is not None else cr.get('taskStartTs')
                    ce = cr.get('downloadEndTs') if cr.get('downloadEndTs') is not None else cr.get('taskEndTs')
                    if cs is not None and ce is not None:
                        ov = min(dl_e, float(ce)) - max(dl_s, float(cs))
                        if ov > 0.0:
                            fenced_overlaps.append({
                                'category': cr.get('category'),
                                'hostScope': cr.get('hostScope'),
                                'seq': cr.get('seq'),
                                'overlapSec': round(ov, 4),
                            })

            if post_untrusted_reason and res['status'] not in ('aborted_conflict', 'aborted_untrusted_state'):
                res['status'] = 'invalidated_untrusted_state'
                res['failureReason'] = f'untrusted_state:{post_untrusted_reason}'
                res['complete100MB'] = False
            elif not res.get('abortedOnConflict') and not res.get('abortedOnUntrustedState') and end_active_conflict_reason:
                res['status'] = 'invalidated_overlap'
                res['failureReason'] = f'post_fence_active_at_end:{end_active_conflict_reason}'
                res['complete100MB'] = False
            elif not res.get('abortedOnConflict') and not res.get('abortedOnUntrustedState') and fenced_overlaps:
                res['status'] = 'invalidated_overlap'
                res['failureReason'] = f"post_fence_overlap:{fenced_overlaps[0]['category']}"
                res['complete100MB'] = False

            res['attemptIndex'] = attempt_no
            res['fencedOverlaps'] = fenced_overlaps
            is_conflict_discard = res['status'] in ('aborted_conflict', 'invalidated_overlap')
            is_untrusted_discard = res['status'] in ('aborted_untrusted_state', 'invalidated_untrusted_state')

            ledger_ok, l_seq, l_err = self._record_local_ledger(
                task_start_ts=res['taskStartTs'],
                task_end_ts=res['taskEndTs'],
                download_start_ts=res['downloadStartTs'],
                first_byte_ts=res['firstByteTs'],
                download_end_ts=res['downloadEndTs'],
                requested_bytes=res['requestedBytes'],
                received_bytes=res['receivedBytes'],
                http_status=res['httpStatus'],
                exit_code=res['curlExitCode'],
                status=res['status'],
                failure_reason=res['failureReason'],
                preempted=(is_conflict_discard or is_untrusted_discard),
                round_index=attempt_no,
                also_record_window=not (is_conflict_discard or is_untrusted_discard),
            )
            if not ledger_ok:
                is_untrusted_discard = True
                res['status'] = 'invalidated_untrusted_state'
                res['failureReason'] = f'untrusted_state:{l_err}'
                res['complete100MB'] = False

            is_discarded = is_conflict_discard or is_untrusted_discard
            res['ledgerSeq'] = l_seq
            res['validCleanAttempt'] = not is_discarded
            res['scoredFullMbps'] = res['fullMbps'] if (not is_discarded and res['complete100MB']) else 0.0
            res['scoredBodyMbps'] = res['bodyMbps'] if (not is_discarded and res['complete100MB']) else 0.0
            all_attempts.append(res)

            if is_untrusted_discard:
                untrusted_attempts.append(res)
                stop_reason = f"aborted_on_untrusted_state:{res['failureReason']}"
                break

            if is_conflict_discard:
                conflict_attempts.append(res)
                conflict_retries_used += 1
                if conflict_retries_used > self.max_conflict_retries:
                    stop_reason = 'max_conflict_auto_aborts_exceeded'
                    break
                continue

            res['cleanRunIndex'] = len(clean_runs) + 1
            clean_runs.append(res)
            if len(clean_runs) < self.target_clean_runs and self.clock_fn() + 2.5 < window_end_ts:
                self.sleep_fn(1.5)

        completed_clean = [r for r in clean_runs if r['complete100MB']]
        return {
            'executed': len(all_attempts) > 0,
            'stopReason': stop_reason,
            'cleanAttemptedCount': len(clean_runs),
            'cleanCompleted100MBCount': len(completed_clean),
            'cleanFailedCount': len(clean_runs) - len(completed_clean),
            'conflictAbortedOrInvalidatedCount': len(conflict_attempts),
            'untrustedAbortedOrSkippedCount': len(untrusted_attempts),
            'tableCleanAttemptedFullRate': summarize_benchmark_rates([r['scoredFullMbps'] for r in clean_runs]),
            'tableCleanAttemptedBodyRate': summarize_benchmark_rates([r['scoredBodyMbps'] for r in clean_runs]),
            'cleanRuns': clean_runs,
            'conflictAbortedAttempts': conflict_attempts,
            'untrustedAttempts': untrusted_attempts,
            'allAttempts': all_attempts,
        }


def _read_local_ledger_strict(state_dir: Path, host_scope: str) -> tuple[bool, bool, int, float | None, list[dict]]:
    """Strictly read an existing host ledger directory; missing or corrupt meta/ledger returns readable=False."""
    if cf_busy is None or not state_dir.is_dir():
        return False, False, 0, None, []
    meta_path = state_dir / cf_busy.LEDGER_META_FILE
    ledger_path = state_dir / cf_busy.LEDGER_FILE
    if not meta_path.is_file() or not ledger_path.is_file():
        return False, False, 0, None, []
    recs, meta = cf_busy.read_download_ledger(state_dir, host_scope=host_scope)
    if not meta.get('initialized'):
        return False, False, 0, None, []
    healthy = (
        meta.get('collectorHealthy') is True
        and int(meta.get('liveReadCorruptLines') or 0) == 0
        and not meta.get('anomalySidecar')
    )
    wm = meta.get('lastHeartbeatTs') if meta.get('lastHeartbeatTs') is not None else meta.get('watermarkTs')
    wm_f = float(wm) if wm is not None else None
    return True, healthy, int(meta.get('lastSeq') or 0), wm_f, recs


def _probe_flock_held_readonly(lock_path: Path) -> tuple[bool, bool]:
    """Read-only non-blocking probe of an existing lock file without creating any new file.
    Returns (probe_succeeded, lock_currently_held_by_other_process)."""
    if not lock_path.exists():
        return True, False
    try:
        fd = os.open(str(lock_path), os.O_RDONLY)
    except OSError:
        return False, False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True, True
        except OSError:
            return False, False
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            return True, False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def read_proc_net_dev_nonloopback_bytes(net_dev_path: Path = Path('/proc/net/dev'), iface: str | None = None) -> tuple[bool, int]:
    """Read total (rx_bytes + tx_bytes) across real non-loopback network interfaces from /proc/net/dev."""
    if not net_dev_path.is_file():
        return False, 0
    try:
        lines = net_dev_path.read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        return False, 0
    total = 0
    matched = 0
    for ln in lines[2:]:
        if ':' not in ln:
            continue
        ifname, rest = ln.split(':', 1)
        ifname = ifname.strip()
        if not ifname or ifname == 'lo':
            continue
        if iface and ifname != iface:
            continue
        cols = rest.split()
        if len(cols) < 9:
            continue
        try:
            rx_b = int(cols[0])
            tx_b = int(cols[8])
        except ValueError:
            continue
        if rx_b < 0 or tx_b < 0:
            continue
        total += rx_b + tx_b
        matched += 1
    if matched == 0:
        return False, 0
    return True, total


_SYSTEMD_DURATION_UNITS_SEC: dict[str, float] = {
    'usec': 1e-6, 'us': 1e-6, 'µs': 1e-6,
    'msec': 1e-3, 'ms': 1e-3,
    'seconds': 1.0, 'second': 1.0, 'sec': 1.0, 's': 1.0,
    'minutes': 60.0, 'minute': 60.0, 'min': 60.0, 'm': 60.0,
    'hours': 3600.0, 'hour': 3600.0, 'hr': 3600.0, 'h': 3600.0,
    'days': 86400.0, 'day': 86400.0, 'd': 86400.0,
}
_SYSTEMD_DURATION_TOKEN_RE = re.compile(
    r'(\d+(?:\.\d+)?)\s*(usec|us|µs|msec|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h|days|day|d)\b',
    re.IGNORECASE,
)
_SYSTEMD_REALTIME_RE = re.compile(
    r'^(?:[A-Za-z]{3,9}\s+)?(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*([A-Za-z0-9_:/+-]+)?$'
)


def _resolve_systemd_tz(tz_token: str | None) -> timezone | ZoneInfo | None:
    tok = (tz_token or '').strip()
    if not tok:
        return CST
    up = tok.upper()
    if up in ('CST', 'HKT', 'CCT') or tok == 'Asia/Shanghai':
        return CST
    if up in ('UTC', 'GMT', 'Z'):
        return timezone.utc
    m_off = re.match(r'^([+-])(\d{2}):?(\d{2})?$', tok)
    if m_off:
        sign = 1 if m_off.group(1) == '+' else -1
        hh = int(m_off.group(2))
        mm = int(m_off.group(3) or '0')
        if hh <= 23 and mm <= 59:
            return timezone(sign * timedelta(hours=hh, minutes=mm))
        return None
    try:
        return ZoneInfo(tok)
    except Exception:
        return None


def parse_systemd_realtime_timestamp(raw: str | None) -> float | None:
    """Parse real systemd `systemctl show` timestamps including formatted date strings
    (e.g. 'Thu 2026-12-31 02:00:01 CST', 'Wed 2026-12-30 20:12:04.250000 UTC', '+0800'),
    '@<epoch>' unix timestamps, or raw D-Bus integer microseconds."""
    s = (raw or '').strip()
    if not s or s.lower() in ('n/a', '0', 'infinity', 'never', '-'):
        return None
    if s.startswith('@'):
        try:
            val = float(s[1:])
            return round(val, 3) if math.isfinite(val) and val > 0 else None
        except ValueError:
            return None
    if s.isdigit():
        ival = int(s)
        if ival <= 0:
            return None
        return round(ival / 1_000_000.0, 3) if ival >= 100_000_000_000 else float(ival)
    m = _SYSTEMD_REALTIME_RE.match(s)
    if not m:
        return None
    date_part, time_part, tz_tok = m.group(1), m.group(2), m.group(3)
    tz_obj = _resolve_systemd_tz(tz_tok)
    if tz_obj is None:
        return None
    fmt = '%Y-%m-%d %H:%M:%S.%f' if '.' in time_part else '%Y-%m-%d %H:%M:%S'
    try:
        dt = datetime.strptime(f'{date_part} {time_part}', fmt).replace(tzinfo=tz_obj)
        return round(dt.timestamp(), 3)
    except ValueError:
        return None


def parse_systemd_duration_sec(raw: str | None) -> float | None:
    """Parse real systemd duration properties such as '5s', '5s 500ms', '5000000us', '1min 30s', '0', or raw usec."""
    s = (raw or '').strip()
    if not s:
        return None
    if s in ('0', '0s', '0us', '0ms'):
        return 0.0
    if s.lower() in ('n/a', 'infinity'):
        return None
    if s.isdigit():
        return round(int(s) / 1_000_000.0, 3)
    total = 0.0
    pos = 0
    matched_any = False
    for m in _SYSTEMD_DURATION_TOKEN_RE.finditer(s):
        if s[pos:m.start()].strip():
            return None
        val = float(m.group(1))
        unit = m.group(2).lower()
        mult = _SYSTEMD_DURATION_UNITS_SEC.get(unit)
        if mult is None:
            return None
        total += val * mult
        pos = m.end()
        matched_any = True
    if not matched_any or s[pos:].strip():
        return None
    return round(total, 3)


def _expand_oncalendar_hours(hour_expr: str) -> set[int] | None:
    expr = hour_expr.strip()
    if expr == '*':
        return set(range(24))
    hours: set[int] = set()
    for part in expr.split(','):
        part = part.strip()
        if not part:
            return None
        step = 1
        if '/' in part:
            base, step_s = part.split('/', 1)
            if not step_s.isdigit() or int(step_s) <= 0:
                return None
            step = int(step_s)
        else:
            base = part
        if base == '*':
            lo, hi = 0, 23
        elif '..' in base:
            a_s, b_s = base.split('..', 1)
            if not (a_s.isdigit() and b_s.isdigit()):
                return None
            lo, hi = int(a_s), int(b_s)
        elif base.isdigit():
            lo = int(base)
            hi = 23 if '/' in part else lo
        else:
            return None
        if not (0 <= lo <= 23 and 0 <= hi <= 23 and lo <= hi):
            return None
        hours.update(range(lo, hi + 1, step))
    return hours if hours else None


def _parse_oncalendar_period_and_hours(oncal_spec: str) -> tuple[int | None, set[int] | None, timezone | ZoneInfo]:
    """Parse an OnCalendar spec like '*-*-* 19..22:00/2:00 Asia/Shanghai' or '*-*-* 00..18,23:00/5:00 Asia/Shanghai'
    into (period_sec, active_hours_set, tz)."""
    tokens = oncal_spec.strip().split()
    if not tokens:
        return None, None, CST
    # Strip optional leading weekday token (e.g. 'Mon..Fri')
    idx = 0
    if idx < len(tokens) and re.match(r'^[A-Za-z,.*]+$', tokens[idx]) and ':' not in tokens[idx] and '-' not in tokens[idx]:
        idx += 1
    # Optional date token YYYY-MM-DD / *-*-*
    if idx < len(tokens) and '-' in tokens[idx] and ':' not in tokens[idx]:
        idx += 1
    if idx >= len(tokens):
        return None, None, CST
    time_tok = tokens[idx]
    tz_tok = ' '.join(tokens[idx + 1:]).strip() if idx + 1 < len(tokens) else ''
    tz_obj = _resolve_systemd_tz(tz_tok) or CST

    t_parts = time_tok.split(':')
    if len(t_parts) < 2:
        return None, None, tz_obj
    hh_expr, mm_expr = t_parts[0], t_parts[1]
    ss_expr = t_parts[2] if len(t_parts) >= 3 else '00'
    hours = _expand_oncalendar_hours(hh_expr)

    period_sec: int | None = None
    m_min_step = re.match(r'^(?:\*|\d+(?:\.\.\d+)?)/(\d+)$', mm_expr)
    if m_min_step:
        period_sec = int(m_min_step.group(1)) * 60
    elif ',' in mm_expr and all(x.isdigit() for x in mm_expr.split(',')):
        mins = sorted({int(x) for x in mm_expr.split(',')})
        if len(mins) >= 2:
            diffs = [mins[i] - mins[i - 1] for i in range(1, len(mins))] + [(mins[0] + 60) - mins[-1]]
            if len(set(diffs)) == 1 and diffs[0] > 0:
                period_sec = diffs[0] * 60
    elif mm_expr == '*':
        m_sec_step = re.match(r'^(?:\*|\d+(?:\.\.\d+)?)/(\d+)$', ss_expr)
        period_sec = int(m_sec_step.group(1)) if m_sec_step else 60
    elif mm_expr.isdigit() and '/' in hh_expr:
        step_h = hh_expr.split('/', 1)[1]
        if step_h.isdigit() and int(step_h) > 0:
            period_sec = int(step_h) * 3600
    return period_sec, hours, tz_obj


def parse_systemd_watchdog_timer_show(stdout_txt: str, now_ts: float) -> dict:
    """Parse real `systemctl show cf-haproxy-watchdog.timer` output without assuming a fixed 120s period.
    Accurately distinguishes off-peak 300s (00..18,23:00/5:00) from evening-peak 120s (19..22:00/2:00),
    parses formatted date strings in NextElapseUSecRealtime, and parses duration units in RandomizedDelayUSec."""
    kv: dict[str, str] = {}
    cal_lines: list[str] = []
    for ln in (stdout_txt or '').splitlines():
        if '=' not in ln:
            continue
        k, v = ln.split('=', 1)
        k = k.strip()
        v = v.strip()
        if k == 'TimersCalendar':
            cal_lines.append(v)
        else:
            kv[k] = v

    if kv.get('LoadState') == 'not-found':
        return {'watchdogTimerStateKnown': False}
    active_state = kv.get('ActiveState', '')
    if active_state != 'active':
        return {'watchdogTimerStateKnown': False, 'watchdogTimerActiveState': active_state}

    nxt_ts = parse_systemd_realtime_timestamp(kv.get('NextElapseUSecRealtime'))
    last_trig_ts = parse_systemd_realtime_timestamp(kv.get('LastTriggerUSec'))
    rand_sec = parse_systemd_duration_sec(kv.get('RandomizedDelayUSec'))

    parsed_rules: list[dict] = []
    for raw_cal in cal_lines:
        body = raw_cal.strip().strip('{}').strip()
        on_cal = None
        rule_next_ts = None
        for seg in body.split(';'):
            seg = seg.strip()
            if seg.startswith('OnCalendar='):
                on_cal = seg.split('=', 1)[1].strip()
            elif seg.startswith('next_elapse='):
                rule_next_ts = parse_systemd_realtime_timestamp(seg.split('=', 1)[1].strip())
        if on_cal:
            p_sec, hrs, tz_obj = _parse_oncalendar_period_and_hours(on_cal)
            if p_sec and p_sec > 0:
                parsed_rules.append({
                    'onCalendar': on_cal,
                    'periodSec': p_sec,
                    'hours': hrs,
                    'tz': tz_obj,
                    'nextElapseTs': rule_next_ts,
                })

    active_period: int | None = None
    matching_hour_periods: list[int] = []
    for r in parsed_rules:
        dt_now = datetime.fromtimestamp(float(now_ts), r['tz'])
        if r['hours'] is not None and dt_now.hour in r['hours']:
            matching_hour_periods.append(int(r['periodSec']))
    if matching_hour_periods:
        active_period = min(matching_hour_periods)
    elif parsed_rules:
        with_next = [r for r in parsed_rules if r['nextElapseTs'] is not None]
        if with_next:
            nearest = min(with_next, key=lambda r: float(r['nextElapseTs']))
            active_period = int(nearest['periodSec'])
        elif len(parsed_rules) == 1:
            active_period = int(parsed_rules[0]['periodSec'])
    elif nxt_ts is not None and last_trig_ts is not None and 30.0 <= (nxt_ts - last_trig_ts) <= 3600.0:
        # Fallback only if TimersCalendar was omitted: snap to closest standard minute multiple without assuming 120s
        approx = nxt_ts - last_trig_ts
        active_period = int(max(60, round(approx / 60.0) * 60))

    if nxt_ts is None or rand_sec is None or active_period is None:
        return {'watchdogTimerStateKnown': False, 'watchdogTimerActiveState': active_state}

    return {
        'watchdogTimerStateKnown': True,
        'watchdogTimerActiveState': active_state,
        'nextWatchdogTimerTs': nxt_ts,
        'watchdogTimerPeriodSec': active_period,
        'watchdogRandomizedDelaySec': rand_sec,
    }


def _query_systemd_watchdog_timer(now_ts: float | None = None) -> dict:
    """Read real systemd timer schedule for cf-haproxy-watchdog.timer when running on the live Linux host."""
    ref_ts = time.time() if now_ts is None else float(now_ts)
    try:
        p = subprocess.run(
            [
                'systemctl', 'show', 'cf-haproxy-watchdog.timer',
                '-p', 'LoadState',
                '-p', 'ActiveState',
                '-p', 'NextElapseUSecRealtime',
                '-p', 'LastTriggerUSec',
                '-p', 'RandomizedDelayUSec',
                '-p', 'TimersCalendar',
            ],
            capture_output=True, text=True, timeout=1.5, check=False,
        )
        if p.returncode != 0:
            return {'watchdogTimerStateKnown': False}
        return parse_systemd_watchdog_timer_show(p.stdout, ref_ts)
    except (OSError, subprocess.SubprocessError):
        return {'watchdogTimerStateKnown': False}


def _query_systemd_service_active(unit_name: str) -> tuple[bool, bool]:
    """Return (known, is_active_or_activating) for a systemd service unit."""
    try:
        p = subprocess.run(
            ['systemctl', 'show', unit_name, '-p', 'LoadState', '-p', 'ActiveState'],
            capture_output=True, text=True, timeout=1.5, check=False,
        )
        if p.returncode != 0:
            return False, False
        kv = {}
        for ln in p.stdout.splitlines():
            if '=' in ln:
                k, v = ln.split('=', 1)
                kv[k.strip()] = v.strip()
        if kv.get('LoadState') == 'not-found':
            return True, False
        return True, kv.get('ActiveState') in ('activating', 'active', 'reloading')
    except (OSError, subprocess.SubprocessError):
        return False, False


def make_filesystem_dual_host_observer(
    proxy_state_dir: Path,
    meas_lease_dir: Path,
    *,
    clock_fn: Callable[[], float] = time.time,
    mono_fn: Callable[[], float] = time.monotonic,
    update_lock_path: Path | None = None,
    watchdog_lock_path: Path | None = None,
    net_dev_path: Path | None = None,
    net_iface: str | None = None,
    link_bytes_reader_fn: Callable[[], tuple[bool, int]] | None = None,
    initial_rate_sample_sec: float = 0.03,
    max_beacon_staleness_sec: float = DEFAULT_MAX_BEACON_STALENESS_SEC,
    query_systemd: bool | None = None,
) -> tuple[Callable[[], dict], Callable[[int, int], list[dict]]]:
    """Build real fail-closed observer_fn and fetch_new_ledger_records_fn backed by proxy & measurement directories,
    real lock/beacon/timer checks, and real network interface byte-counter deltas (never hardcoding updaterActive
    or linkDeltaBytes1s)."""
    is_live_proxy_dir = (proxy_state_dir.as_posix().rstrip('/') == '/var/lib/cf-haproxy')
    use_systemd = is_live_proxy_dir if query_systemd is None else bool(query_systemd)
    resolved_upd_lock = update_lock_path or (
        Path('/run/lock/cf-haproxy-update.lock') if is_live_proxy_dir else (proxy_state_dir / 'update.lock')
    )
    resolved_wd_lock = watchdog_lock_path or (
        Path('/run/lock/cf-haproxy-watchdog.lock') if is_live_proxy_dir else (proxy_state_dir / 'watchdog.lock')
    )
    link_sample_state: dict[str, float | int | None] = {'mono': None, 'bytes': None}

    def _read_link_total_bytes() -> tuple[bool, int]:
        if link_bytes_reader_fn is not None:
            return link_bytes_reader_fn()
        cand_net_dev = net_dev_path
        if cand_net_dev is None:
            staged = proxy_state_dir / 'proc_net_dev'
            cand_net_dev = staged if staged.is_file() else Path('/proc/net/dev')
        return read_proc_net_dev_nonloopback_bytes(cand_net_dev, iface=net_iface)

    def _sample_link_rate_bps(now_wall: float) -> tuple[bool, float | None]:
        ok0, b0 = _read_link_total_bytes()
        if not ok0:
            return False, None
        t0 = float(mono_fn())
        prev_t = link_sample_state['mono']
        prev_b = link_sample_state['bytes']
        if prev_t is None or prev_b is None or (t0 - float(prev_t)) <= 1e-4 or (t0 - float(prev_t)) > 15.0:
            if initial_rate_sample_sec > 0:
                time.sleep(initial_rate_sample_sec)
            ok1, b1 = _read_link_total_bytes()
            t1 = float(mono_fn())
            if not ok1 or b1 < b0:
                link_sample_state['mono'] = t1
                link_sample_state['bytes'] = b1 if ok1 else None
                return False, None
            dt = max(1e-3, t1 - t0)
            rate_bps = (b1 - b0) / dt
            link_sample_state['mono'] = t1
            link_sample_state['bytes'] = b1
        else:
            if b0 < int(prev_b):
                link_sample_state['mono'] = t0
                link_sample_state['bytes'] = b0
                return False, None
            dt = max(1e-3, t0 - float(prev_t))
            rate_bps = (b0 - int(prev_b)) / dt
            link_sample_state['mono'] = t0
            link_sample_state['bytes'] = b0

        # Also incorporate fresh telemetry-events.jsonl 2s window rate if present within last 3 seconds
        ev_path = proxy_state_dir / 'telemetry-events.jsonl'
        if ev_path.is_file() and cf_busy is not None:
            tail_ln = cf_busy._read_tail_line(ev_path)
            if tail_ln:
                try:
                    ev = json.loads(tail_ln)
                    if ev.get('t') == 'win' and (now_wall - float(ev.get('e') or 0.0)) <= 3.0:
                        win_dur = max(0.1, float(ev.get('e') or 0.0) - float(ev.get('s') or 0.0))
                        win_bps = float(ev.get('b') or 0.0) / win_dur
                        rate_bps = max(rate_bps, win_bps)
                except Exception:
                    pass
        return True, round(max(0.0, float(rate_bps)), 1)

    def _observe() -> dict:
        now = round(clock_fn(), 3)
        p_read, p_healthy, p_seq, p_wm, _ = _read_local_ledger_strict(proxy_state_dir, 'proxy')
        m_read, m_healthy, m_seq, m_wm, _ = _read_local_ledger_strict(meas_lease_dir, 'measurement')

        beacon_path = proxy_state_dir / cf_busy.WATCHDOG_ACTIVE_FILE if cf_busy else (proxy_state_dir / 'watchdog-active.json')
        wd_doc = cf_busy._read_json(beacon_path) if (cf_busy and beacon_path.is_file()) else None
        beacon_present = isinstance(wd_doc, dict) and isinstance(wd_doc.get('active'), bool)
        wd_last_start = float((wd_doc or {}).get('startedAt') or (wd_doc or {}).get('lastStartedAt') or 0.0)
        wd_last_fin = float((wd_doc or {}).get('lastFinishedAt') or 0.0)
        beacon_ref_ts = max(wd_last_start, wd_last_fin)
        beacon_fresh = bool(
            beacon_present
            and beacon_ref_ts > 0.0
            and -2.0 <= (now - beacon_ref_ts) <= float(max_beacon_staleness_sec)
        )
        wd_lock_ok, wd_lock_held = _probe_flock_held_readonly(resolved_wd_lock)
        wd_active = bool(
            (cf_busy.is_watchdog_active(proxy_state_dir, now=now) if cf_busy else False)
            or wd_lock_held
        )
        if not wd_lock_ok:
            beacon_fresh = False

        # Real updater state check: lock probe + update-active.json / refresh-status.json + optional systemd check
        upd_known = proxy_state_dir.is_dir()
        upd_lock_ok, upd_lock_held = _probe_flock_held_readonly(resolved_upd_lock)
        if not upd_lock_ok:
            upd_known = False
        upd_beacon = cf_busy._read_json(proxy_state_dir / 'update-active.json') if cf_busy else None
        upd_beacon_active = bool(
            isinstance(upd_beacon, dict)
            and upd_beacon.get('active') is True
            and float(upd_beacon.get('expiresAt') or 0.0) > now
        )
        refresh_path = proxy_state_dir / 'refresh-status.json'
        upd_last_run_ts = 0.0
        refresh_in_prog = False
        if refresh_path.is_file():
            try:
                upd_last_run_ts = round(refresh_path.stat().st_mtime, 3)
                rdoc = cf_busy._read_json(refresh_path) if cf_busy else None
                if isinstance(rdoc, dict) and rdoc.get('inProgress') is True:
                    refresh_in_prog = (now - upd_last_run_ts) <= 60.0
            except OSError:
                upd_known = False
        upd_sys_active = False
        if use_systemd:
            sys_ok, sys_act = _query_systemd_service_active('cf-haproxy-update.service')
            if not sys_ok:
                upd_known = False
            upd_sys_active = sys_act
        updater_active = bool(upd_lock_held or upd_beacon_active or refresh_in_prog or upd_sys_active)

        # Timer schedule metadata (from watchdog-timer.json if staged, or real systemd timer on live host)
        timer_meta: dict = {}
        timer_file = proxy_state_dir / 'watchdog-timer.json'
        if timer_file.is_file() and cf_busy is not None:
            tdoc = cf_busy._read_json(timer_file)
            if isinstance(tdoc, dict):
                timer_meta['watchdogTimerStateKnown'] = True
                if tdoc.get('nextWatchdogTimerTs') is not None:
                    timer_meta['nextWatchdogTimerTs'] = float(tdoc['nextWatchdogTimerTs'])
                if tdoc.get('watchdogTimerPeriodSec') is not None:
                    timer_meta['watchdogTimerPeriodSec'] = int(tdoc['watchdogTimerPeriodSec'])
                if tdoc.get('watchdogRandomizedDelaySec') is not None:
                    timer_meta['watchdogRandomizedDelaySec'] = float(tdoc['watchdogRandomizedDelaySec'])
            else:
                timer_meta['watchdogTimerStateKnown'] = False
        elif use_systemd:
            timer_meta.update(_query_systemd_watchdog_timer(now))

        link_known, link_bps = _sample_link_rate_bps(now)

        meas_busy = False
        meas_reason = ''
        if cf_busy and meas_lease_dir.is_dir():
            if cf_busy.fault_priority_requested(meas_lease_dir, now=now):
                meas_busy = True
                meas_reason = 'fault-priority'
            else:
                for role in ('fault-check', 'retest', 'hk-watch', 'nsb-scan'):
                    if cf_busy.lease_active(meas_lease_dir, role, now=now):
                        meas_busy = True
                        meas_reason = role
                        break

        out = {
            'ok': True,
            'observedAt': now,
            'watchdogBeaconPresent': beacon_present,
            'watchdogBeaconFresh': beacon_fresh,
            'watchdogActive': wd_active,
            'watchdogLastStartedTs': wd_last_start,
            'watchdogLastFinishedTs': wd_last_fin,
            'updaterStateKnown': upd_known,
            'updaterActive': updater_active,
            'updaterLastRunTs': upd_last_run_ts,
            'measurementBusy': meas_busy,
            'measurementBusyReason': meas_reason,
            'proxyLedgerReadable': p_read,
            'proxyLedgerHealthy': p_healthy,
            'proxyLedgerSeq': p_seq,
            'proxyLedgerWatermarkTs': p_wm,
            'measLedgerReadable': m_read,
            'measLedgerHealthy': m_healthy,
            'measLedgerSeq': m_seq,
            'measLedgerWatermarkTs': m_wm,
            'linkRateKnown': link_known,
            'linkDeltaBytes1s': link_bps,
        }
        out.update(timer_meta)
        return out

    def _fetch_new(pre_p_seq: int, pre_m_seq: int) -> list[dict]:
        p_read, p_healthy, _, _, p_recs = _read_local_ledger_strict(proxy_state_dir, 'proxy')
        m_read, m_healthy, _, _, m_recs = _read_local_ledger_strict(meas_lease_dir, 'measurement')
        if not p_read or not m_read or not p_healthy or not m_healthy:
            raise RuntimeError('dual_host_ledger_read_or_health_failed')
        out = [r for r in p_recs if int(r.get('seq') or 0) > pre_p_seq]
        out.extend(r for r in m_recs if int(r.get('seq') or 0) > pre_m_seq)
        return out

    return _observe, _fetch_new


def collect_single_host_state(
    host_role: str,
    state_dir: Path,
    *,
    since_seq: int | None = None,
    net_iface: str | None = None,
    net_dev_path: Path | None = None,
    query_systemd: bool | None = None,
    clock_fn: Callable[[], float] = time.time,
) -> dict:
    """Read-only single-host state snapshot for real distributed dual-host SSH observation
    (`--dump-host-state --host-role {proxy|measurement} --state-dir <path> [--since-seq N]`)."""
    now = round(clock_fn(), 3)
    if host_role == 'proxy':
        obs_fn, _ = make_filesystem_dual_host_observer(
            state_dir,
            Path('/nonexistent-unused-meas-dir'),
            clock_fn=clock_fn,
            net_dev_path=net_dev_path,
            net_iface=net_iface,
            query_systemd=query_systemd,
        )
        snap = obs_fn()
        p_read, p_healthy, p_seq, p_wm, p_recs = _read_local_ledger_strict(state_dir, 'proxy')
        out = {
            'ok': True,
            'hostRole': 'proxy',
            'observedAt': snap['observedAt'],
            'watchdogBeaconPresent': snap['watchdogBeaconPresent'],
            'watchdogBeaconFresh': snap['watchdogBeaconFresh'],
            'watchdogActive': snap['watchdogActive'],
            'watchdogLastStartedTs': snap['watchdogLastStartedTs'],
            'watchdogLastFinishedTs': snap['watchdogLastFinishedTs'],
            'updaterStateKnown': snap['updaterStateKnown'],
            'updaterActive': snap['updaterActive'],
            'updaterLastRunTs': snap['updaterLastRunTs'],
            'proxyLedgerReadable': p_read,
            'proxyLedgerHealthy': p_healthy,
            'proxyLedgerSeq': p_seq,
            'proxyLedgerWatermarkTs': p_wm,
            'linkRateKnown': snap['linkRateKnown'],
            'linkDeltaBytes1s': snap['linkDeltaBytes1s'],
        }
        for opt_k in ('watchdogTimerStateKnown', 'nextWatchdogTimerTs', 'watchdogTimerPeriodSec', 'watchdogRandomizedDelaySec'):
            if opt_k in snap:
                out[opt_k] = snap[opt_k]
        if since_seq is not None:
            if not p_read or not p_healthy:
                out['ok'] = False
                out['error'] = 'proxy_ledger_unreadable_or_unhealthy_on_fetch'
            else:
                out['newLedgerRecords'] = [r for r in p_recs if int(r.get('seq') or 0) > int(since_seq)]
        return out

    if host_role == 'measurement':
        m_read, m_healthy, m_seq, m_wm, m_recs = _read_local_ledger_strict(state_dir, 'measurement')
        meas_busy = False
        meas_reason = ''
        if cf_busy and state_dir.is_dir():
            if cf_busy.fault_priority_requested(state_dir, now=now):
                meas_busy = True
                meas_reason = 'fault-priority'
            else:
                for role in ('fault-check', 'retest', 'hk-watch', 'nsb-scan'):
                    if cf_busy.lease_active(state_dir, role, now=now):
                        meas_busy = True
                        meas_reason = role
                        break
        out = {
            'ok': True,
            'hostRole': 'measurement',
            'observedAt': now,
            'measurementBusy': meas_busy,
            'measurementBusyReason': meas_reason,
            'measLedgerReadable': m_read,
            'measLedgerHealthy': m_healthy,
            'measLedgerSeq': m_seq,
            'measLedgerWatermarkTs': m_wm,
        }
        if since_seq is not None:
            if not m_read or not m_healthy:
                out['ok'] = False
                out['error'] = 'meas_ledger_unreadable_or_unhealthy_on_fetch'
            else:
                out['newLedgerRecords'] = [r for r in m_recs if int(r.get('seq') or 0) > int(since_seq)]
        return out

    return {'ok': False, 'error': f'invalid_host_role:{host_role}'}


def _exec_host_probe_cmd(cmd: str | list[str], extra_args: list[str] | None, timeout_sec: float) -> tuple[bool, str, dict]:
    argv = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
    if extra_args:
        if len(argv) >= 3 and Path(argv[0]).name in ('sh', 'bash', 'dash') and argv[1] in ('-c', '-lc'):
            argv = list(argv)
            argv[2] = argv[2] + ' ' + ' '.join(shlex.quote(str(x)) for x in extra_args)
        else:
            argv.extend(str(x) for x in extra_args)
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_sec, check=False)
    except subprocess.TimeoutExpired:
        return False, 'timeout', {}
    except OSError as exc:
        return False, f'os_error:{type(exc).__name__}', {}
    if p.returncode != 0 or not p.stdout.strip():
        return False, f'rc_{p.returncode}', {}
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        return False, 'invalid_json', {}
    if not isinstance(doc, dict) or doc.get('ok') is not True:
        return False, str((doc if isinstance(doc, dict) else {}).get('error') or 'not_ok'), {}
    return True, 'ok', doc


def make_dual_endpoint_cmd_observer(
    proxy_observer_cmd: str | list[str],
    meas_observer_cmd: str | list[str],
    *,
    cmd_timeout_sec: float = 3.5,
    max_inter_host_skew_sec: float = 4.0,
) -> tuple[Callable[[], dict], Callable[[int, int], list[dict]]]:
    """Production distributed dual-host observer executing separate read-only JSON probes on the proxy host
    and measurement host (e.g. via restricted SSH `--dump-host-state --host-role proxy` and
    `--dump-host-state --host-role measurement`). Fails closed immediately if EITHER host disconnects,
    times out, returns invalid JSON, or reports clock/state skew."""
    def _run_pair(p_extra: list[str] | None = None, m_extra: list[str] | None = None) -> tuple[tuple[bool, str, dict], tuple[bool, str, dict]]:
        results: list[tuple[bool, str, dict] | None] = [None, None]

        def _t_proxy():
            results[0] = _exec_host_probe_cmd(proxy_observer_cmd, p_extra, cmd_timeout_sec)

        def _t_meas():
            results[1] = _exec_host_probe_cmd(meas_observer_cmd, m_extra, cmd_timeout_sec)

        tp = threading.Thread(target=_t_proxy, daemon=True)
        tm = threading.Thread(target=_t_meas, daemon=True)
        tp.start()
        tm.start()
        tp.join(timeout=cmd_timeout_sec + 0.5)
        tm.join(timeout=cmd_timeout_sec + 0.5)
        r_p = results[0] if results[0] is not None else (False, 'thread_timeout', {})
        r_m = results[1] if results[1] is not None else (False, 'thread_timeout', {})
        return r_p, r_m

    def _observe() -> dict:
        (p_ok, p_err, p_doc), (m_ok, m_err, m_doc) = _run_pair()
        if not p_ok:
            return {'ok': False, 'error': f'proxy_host_unreachable:{p_err}'}
        if not m_ok:
            return {'ok': False, 'error': f'measurement_host_unreachable:{m_err}'}
        if p_doc.get('hostRole') not in (None, 'proxy') or m_doc.get('hostRole') not in (None, 'measurement'):
            return {'ok': False, 'error': 'host_role_mismatch'}
        try:
            p_obs = float(p_doc['observedAt'])
            m_obs = float(m_doc['observedAt'])
        except (KeyError, TypeError, ValueError):
            return {'ok': False, 'error': 'missing_host_observedAt'}
        if abs(p_obs - m_obs) > float(max_inter_host_skew_sec):
            return {'ok': False, 'error': f'inter_host_clock_or_poll_skew_{round(abs(p_obs - m_obs), 2)}s'}

        merged = dict(p_doc)
        merged.update({
            'ok': True,
            'observedAt': min(p_obs, m_obs),
            'measurementBusy': m_doc.get('measurementBusy'),
            'measurementBusyReason': m_doc.get('measurementBusyReason', ''),
            'measLedgerReadable': m_doc.get('measLedgerReadable'),
            'measLedgerHealthy': m_doc.get('measLedgerHealthy'),
            'measLedgerSeq': m_doc.get('measLedgerSeq'),
            'measLedgerWatermarkTs': m_doc.get('measLedgerWatermarkTs'),
        })
        merged.pop('hostRole', None)
        merged.pop('newLedgerRecords', None)
        return merged

    def _fetch_new(pre_p_seq: int, pre_m_seq: int) -> list[dict]:
        (p_ok, p_err, p_doc), (m_ok, m_err, m_doc) = _run_pair(
            ['--since-seq', str(int(pre_p_seq))],
            ['--since-seq', str(int(pre_m_seq))],
        )
        if not p_ok:
            raise RuntimeError(f'proxy_fetch_unreachable:{p_err}')
        if not m_ok:
            raise RuntimeError(f'measurement_fetch_unreachable:{m_err}')
        p_recs = p_doc.get('newLedgerRecords')
        m_recs = m_doc.get('newLedgerRecords')
        if not isinstance(p_recs, list) or not isinstance(m_recs, list):
            raise RuntimeError('missing_newLedgerRecords_payload')
        return list(p_recs) + list(m_recs)

    return _observe, _fetch_new


def make_cmd_observer(
    observer_cmd: str,
    proxy_state_dir: Path | None = None,
    meas_lease_dir: Path | None = None,
) -> tuple[Callable[[], dict], Callable[[int, int], list[dict]]]:
    """Run an external JSON command (e.g. combined snapshot helper) as the fail-closed observer."""
    def _observe() -> dict:
        try:
            p = subprocess.run(observer_cmd, shell=True, capture_output=True, text=True, timeout=4.0)
        except (OSError, subprocess.SubprocessError) as exc:
            return {'ok': False, 'error': f'observer_cmd_exc:{type(exc).__name__}'}
        if p.returncode != 0 or not p.stdout.strip():
            return {'ok': False, 'error': f'observer_cmd_rc_{p.returncode}'}
        try:
            return json.loads(p.stdout)
        except ValueError:
            return {'ok': False, 'error': 'observer_cmd_invalid_json'}

    def _fetch_new(pre_p_seq: int, pre_m_seq: int) -> list[dict]:
        if proxy_state_dir is not None and meas_lease_dir is not None:
            _, fn = make_filesystem_dual_host_observer(proxy_state_dir, meas_lease_dir)
            return fn(pre_p_seq, pre_m_seq)
        st = _observe()
        ok, rsn = validate_observer_snapshot(st, time.time())
        if not ok:
            raise RuntimeError(f'post_fetch_observer_untrusted:{rsn}')
        new_recs = st.get('newLedgerRecords')
        if isinstance(new_recs, list):
            return new_recs
        if int(st['proxyLedgerSeq']) > pre_p_seq or int(st['measLedgerSeq']) > pre_m_seq:
            raise RuntimeError('ledger_advanced_without_record_payload')
        return []

    return _observe, _fetch_new


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    if '--check-deps' in args_list:
        dep = check_dependencies()
        print(json.dumps(dep, indent=2), flush=True)
        return 0 if dep['ok'] else 1

    ap = argparse.ArgumentParser(description='Fault-priority fail-closed controlled benchmark runner & host state probe')
    ap.add_argument('--dump-host-state', action='store_true',
                    help='Read-only single-host JSON state dump for distributed dual-host SSH observation')
    ap.add_argument('--host-role', type=str, choices=('proxy', 'measurement'), default=None)
    ap.add_argument('--state-dir', type=Path, default=None, help='Host state/lease directory for --dump-host-state')
    ap.add_argument('--since-seq', type=int, default=None, help='Include ledger records with seq > since-seq')
    ap.add_argument('--ledger-dir', type=Path, default=None, help='Directory for client controlled-probe ledger')
    ap.add_argument('--proxy-state-dir', type=Path, default=None, help='Proxy host /var/lib/cf-haproxy state dir')
    ap.add_argument('--meas-lease-dir', type=Path, default=None, help='Measurement host .cfdata-leases dir')
    ap.add_argument('--proxy-observer-cmd', type=str, default=None,
                    help='Read-only command (e.g. SSH) returning proxy --dump-host-state JSON')
    ap.add_argument('--meas-observer-cmd', type=str, default=None,
                    help='Read-only command (e.g. SSH) returning measurement --dump-host-state JSON')
    ap.add_argument('--observer-cmd', type=str, default=None, help='Command outputting combined dual-host observer JSON')
    ap.add_argument('--url', type=str, default=DEFAULT_100MB_URL)
    ap.add_argument('--bytes', type=int, default=DEFAULT_100MB_BYTES)
    ap.add_argument('--runs', type=int, default=5)
    ap.add_argument('--window-sec', type=float, default=360.0)
    ap.add_argument('--min-run-sec', type=float, default=10.0)
    ap.add_argument('--timer-cushion-sec', type=float, default=DEFAULT_TIMER_CUSHION_SEC)
    ap.add_argument('--max-observer-age-sec', type=float, default=DEFAULT_MAX_OBSERVER_AGE_SEC)
    ap.add_argument('--poll-interval-sec', type=float, default=0.08)
    ap.add_argument('--max-untrusted-polls', type=int, default=2)
    ap.add_argument('--observer-cmd-timeout-sec', type=float, default=3.5,
                    help='Timeout in seconds for each remote/local observer command call')
    ap.add_argument('--query-systemd', action='store_true', default=False,
                    help='Explicitly query systemd timer/service units even on non-default staged proxy directories')
    ap.add_argument('--curl-arg', action='append', default=[], help='Extra argument forwarded to curl (repeatable)')
    ap.add_argument('--generation', type=str, default='0')
    ap.add_argument('--net-iface', type=str, default=None, help='Specific network interface name for link rate check')
    ap.add_argument('--output-json', type=Path, default=None)
    ns = ap.parse_args(args_list)

    q_sys = True if ns.query_systemd else None

    if ns.dump_host_state:
        if not ns.host_role or ns.state_dir is None:
            sys.stderr.write('error: --dump-host-state requires --host-role {proxy|measurement} and --state-dir\n')
            return 2
        snap = collect_single_host_state(
            ns.host_role,
            ns.state_dir,
            since_seq=ns.since_seq,
            net_iface=ns.net_iface,
            query_systemd=q_sys,
        )
        print(json.dumps(snap, separators=(',', ':')), flush=True)
        return 0 if snap.get('ok') is True else 1

    if ns.ledger_dir is None:
        sys.stderr.write('error: --ledger-dir is required unless running --dump-host-state or --check-deps\n')
        return 2

    if cf_busy is not None and hasattr(cf_busy, 'assert_not_production_path'):
        cf_busy.assert_not_production_path(ns.ledger_dir, op='controlled_probe_cli_ledger')
        if ns.output_json is not None:
            cf_busy.assert_not_production_path(ns.output_json, op='controlled_probe_cli_output')

    if ns.proxy_observer_cmd and ns.meas_observer_cmd:
        obs_fn, fetch_fn = make_dual_endpoint_cmd_observer(
            ns.proxy_observer_cmd,
            ns.meas_observer_cmd,
            cmd_timeout_sec=float(ns.observer_cmd_timeout_sec),
        )
    elif ns.observer_cmd:
        obs_fn, fetch_fn = make_cmd_observer(ns.observer_cmd, ns.proxy_state_dir, ns.meas_lease_dir)
    elif ns.proxy_state_dir is not None and ns.meas_lease_dir is not None:
        obs_fn, fetch_fn = make_filesystem_dual_host_observer(
            ns.proxy_state_dir,
            ns.meas_lease_dir,
            net_iface=ns.net_iface,
            query_systemd=q_sys,
        )
    else:
        sys.stderr.write(
            'error: provide (--proxy-observer-cmd and --meas-observer-cmd), --observer-cmd, '
            'or (--proxy-state-dir and --meas-lease-dir)\n'
        )
        return 2

    coord = ControlledProbeCoordinator(
        ledger_dir=ns.ledger_dir,
        observer_fn=obs_fn,
        fetch_new_ledger_records_fn=fetch_fn,
        url=ns.url,
        requested_bytes=ns.bytes,
        target_clean_runs=ns.runs,
        max_untrusted_polls=ns.max_untrusted_polls,
        max_observer_age_sec=ns.max_observer_age_sec,
        timer_cushion_sec=ns.timer_cushion_sec,
        poll_interval_sec=ns.poll_interval_sec,
        curl_extra_args=list(ns.curl_arg) if ns.curl_arg else None,
        generation=ns.generation,
    )
    res = coord.run_window(window_end_ts=time.time() + float(ns.window_sec), min_run_sec=float(ns.min_run_sec))
    out_txt = json.dumps(res, indent=2)
    if ns.output_json is not None:
        ns.output_json.parent.mkdir(parents=True, exist_ok=True)
        ns.output_json.write_text(out_txt + '\n', encoding='utf-8')
    print(out_txt, flush=True)
    if res.get('untrustedAbortedOrSkippedCount', 0) > 0 or str(res.get('stopReason') or '').startswith(('skipped_untrusted_state:', 'aborted_on_untrusted_state:')):
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
