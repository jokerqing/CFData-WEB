"""Shared cross-process busy arbitration, 40ms fault-check preemption, component parity verification,
crash-safe unified download ledger accounting, and shared-exit bandwidth contention auditing (Protocol v2)."""
from contextlib import contextmanager, suppress
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

LEASE_PROTOCOL_VERSION = 2
LEDGER_SCHEMA_VERSION = 3
DEFAULT_LEASE_DIR = Path('/opt/cfdata/runtime/.cfdata-leases')
MEASUREMENT_MAX_HEARTBEAT_GAP_SEC = 300.0
PROXY_MAX_HEARTBEAT_GAP_SEC = 330.0
DEFAULT_MAX_HEARTBEAT_GAP_SEC = MEASUREMENT_MAX_HEARTBEAT_GAP_SEC
DEFAULT_MAX_HEARTBEAT_GAP_BY_SCOPE: dict[str, float] = {
    'measurement': MEASUREMENT_MAX_HEARTBEAT_GAP_SEC,
    'proxy': PROXY_MAX_HEARTBEAT_GAP_SEC,
    'client-controlled': PROXY_MAX_HEARTBEAT_GAP_SEC,
}
MAX_OUTAGE_INTERVALS_RETAINED = 128
MAX_SOURCE_OUTAGE_INTERVALS_RETAINED = 32


def default_max_heartbeat_gap_for_scope(host_scope: str | None) -> float:
    return float(DEFAULT_MAX_HEARTBEAT_GAP_BY_SCOPE.get(str(host_scope or ''), MEASUREMENT_MAX_HEARTBEAT_GAP_SEC))

FORBIDDEN_PRODUCTION_PATH_PREFIXES = (
    '/var/lib/cf-haproxy',
    '/opt/cfdata',
    '/var/lib/cfdata-retest',
    '/etc/haproxy',
    '/etc/cf-haproxy',
    '/run/lock/cf-haproxy',
    '/run/haproxy',
)

MEASUREMENT_SOURCE_ENTRYPOINTS: dict[str, str] = {
    'nsb-scan': 'cfdata',
    'hk-watch': 'cfdata-hk-watch',
    'retest': 'cfdata-retest',
    'fault-check-403': 'cfdata-challenge',
}
PROXY_SOURCE_ENTRYPOINTS: dict[str, str] = {
    'watchdog': 'cf-haproxy-watchdog',
}
WINDOWS_FILE = 'recent-windows.json'
LEDGER_FILE = 'download-ledger.jsonl'
LEDGER_META_FILE = 'download-ledger-meta.json'
LEDGER_ANOMALY_FILE = 'download-ledger-anomaly.json'
WATCHDOG_ACTIVE_FILE = 'watchdog-active.json'
FAULT_PRIORITY_FILE = 'fault-priority.json'
UPGRADE_PENDING_FILE = 'upgrade-pending.json'
ARBITRATOR_LOCK_FILE = '.arbitrator.lock'
MAX_WINDOWS = 2048
WINDOWS_RETENTION_SEC = 86400.0
LEDGER_RETENTION_SEC = 72 * 3600.0
LEDGER_MAX_RECORDS = 25000
LEDGER_MAX_BYTES = 8_000_000
LEDGER_COMPACT_TARGET_RECORDS = 22000
LEDGER_COMPACT_TARGET_BYTES = 7_000_000

# Active Go binary entrypoints in /opt/cfdata/runtime (mounted at /app inside cfdata container).
# Retired cfdata-trial is intentionally excluded and never re-enabled.
ACTIVE_GO_ENTRYPOINTS = (
    'cfdata',
    'cfdata-retest',
    'cfdata-hk-watch',
    'cfdata-challenge',
)
ACTIVE_LIBEXEC_FILES = (
    'cf_busy.py',
    'cf_retest.py',
    'cfdata-export-haproxy',
    'cf_trial_export.py',
)

REQUIRED_SOURCES_BY_SCOPE: dict[str, tuple[str, ...]] = {
    'measurement': ('nsb-scan', 'hk-watch', 'retest', 'fault-check-403'),
    'proxy': ('watchdog',),
    'client-controlled': ('controlled-probe',),
}

FAULT_PROTECTION_CATEGORIES = frozenset({
    'watchdog-direct',
    'watchdog-retry',
    'watchdog-backup',
    'watchdog-proxy-verify',
    'fault-check-403',
    'fault-check',
})
MEASUREMENT_BACKGROUND_CATEGORIES = frozenset({
    'nsb-scan',
    'hk-watch',
    'retest',
    'trial-probe',
})
PROXY_WATCHDOG_CATEGORIES = frozenset({
    'watchdog-direct',
    'watchdog-retry',
    'watchdog-backup',
    'watchdog-proxy-verify',
    'fault-check-403',
})

# Scheduling priority policy: fault checks never wait for background scans/probes (0 ms delay),
# whereas background scans yield to fault checks and controlled-probe yields to everything.
# NOTE: Physical bandwidth contention auditing (audit_cross_ledger_overlaps) NEVER filters by CONFLICTS_FOR;
# it measures ALL intersecting wire intervals across the shared mobile broadband exit!
CONFLICTS_FOR = {
    'fault-check': (),
    'fault-check-403': (),
    'watchdog-direct': (),
    'watchdog-retry': (),
    'watchdog-backup': (),
    'watchdog-proxy-verify': (),
    'retest': ('fault-check', 'fault-check-403', 'nsb-scan', 'hk-watch'),
    'hk-watch': ('fault-check', 'fault-check-403', 'retest', 'nsb-scan'),
    'nsb-scan': ('fault-check', 'fault-check-403'),
    'controlled-probe': (
        'fault-check', 'fault-check-403', 'watchdog-direct', 'watchdog-retry',
        'watchdog-backup', 'watchdog-proxy-verify', 'nsb-scan', 'retest', 'hk-watch',
    ),
}


class LedgerLockTimeoutError(TimeoutError):
    """Raised when exclusive file lock cannot be acquired within max_wait.
    Callers MUST NOT enter the critical section unlocked."""


class ProductionPathWriteError(AssertionError):
    """Raised immediately whenever unit tests attempt to create, lock, or write any production path,
    even if executed outside unshare/tmpfs isolation."""


class QuarantinePreconditionError(RuntimeError):
    """Raised under exclusive lock when residual state files do not match expected SHA-256 / record / window
    preconditions or when attempting to re-quarantine an already-initialized clean Genesis ledger."""


# Authoritative Round-3 read-only fingerprint of the pre-deployment unit-test residue in proxy /var/lib/cf-haproxy
KNOWN_PROXY_TEST_RESIDUE_20261230: dict[str, dict] = {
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
}
_LAST_DRY_RUN_SNAPSHOTS: dict[tuple[str, str], list[dict]] = {}


def is_test_environment_active() -> bool:
    if os.environ.get('CFDATA_FORBID_PROD_PATHS') == '1':
        return True
    if 'unittest' in sys.modules or 'pytest' in sys.modules:
        return True
    argv0 = Path(sys.argv[0]).name if sys.argv else ''
    return argv0.startswith('test_') or argv0 in ('pytest', 'unittest')


def _matches_forbidden_prod_prefix(posix_path: str) -> str | None:
    norm = posix_path.rstrip('/') or '/'
    for pref in FORBIDDEN_PRODUCTION_PATH_PREFIXES:
        if pref == '/run/lock/cf-haproxy':
            if norm == pref or norm.startswith(pref):
                return pref
        elif norm == pref or norm.startswith(pref + '/'):
            return pref
    return None


def assert_not_production_path(path: Path | str, op: str = 'write') -> None:
    if not is_test_environment_active():
        return
    p = Path(path)
    candidates = {
        p.as_posix(),
        Path(os.path.abspath(str(p))).as_posix(),
    }
    try:
        candidates.add(p.resolve(strict=False).as_posix())
    except OSError:
        pass
    for cand in candidates:
        matched = _matches_forbidden_prod_prefix(cand)
        if matched is not None:
            raise ProductionPathWriteError(
                f'FORBIDDEN production path {op} during test execution: {path} (matched {matched})'
            )


def _sync_parent_owner(path: Path, parent: Path) -> None:
    try:
        if hasattr(os, 'geteuid') and os.geteuid() == 0 and parent.exists():
            st = parent.stat()
            os.chown(path, st.st_uid, st.st_gid)
    except OSError:
        pass


def _fsync_dir(dir_path: Path) -> None:
    if not hasattr(os, 'O_DIRECTORY'):
        return
    try:
        dfd = os.open(str(dir_path), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        with suppress(OSError):
            os.close(dfd)


def _ensure_dir(lease_dir: Path, mode: int = 0o755) -> None:
    assert_not_production_path(lease_dir, op='mkdir')
    already_existed = lease_dir.is_dir()
    lease_dir.mkdir(parents=True, mode=mode, exist_ok=True)
    if not already_existed:
        try:
            os.chmod(lease_dir, mode)
        except OSError:
            pass
        _sync_parent_owner(lease_dir, lease_dir.parent)


@contextmanager
def _arbitrator_lock(lease_dir: Path, max_wait: float = 2.5):
    """Kernel-enforced exclusive flock shared identically with Go syscall.Flock on .arbitrator.lock.
    - Never unlinks the lock inode (preventing split-inode races).
    - Automatically released by the kernel in 0 ms if a holder crashes with SIGKILL.
    - Strictly raises LedgerLockTimeoutError on timeout; NEVER yields unlocked!
    """
    assert_not_production_path(lease_dir, op='lock')
    _ensure_dir(lease_dir)
    lock_path = lease_dir / ARBITRATOR_LOCK_FILE
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    _sync_parent_owner(lock_path, lease_dir.parent)
    deadline = time.monotonic() + max(0.01, float(max_wait))
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except (BlockingIOError, PermissionError, OSError) as exc:
                if time.monotonic() >= deadline:
                    raise LedgerLockTimeoutError(
                        f'exclusive lock timeout after {max_wait}s on {lock_path}: {exc}'
                    ) from exc
                time.sleep(0.005)
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def _atomic_json(path: Path, payload: dict, *, file_mode: int = 0o644) -> None:
    assert_not_production_path(path, op='atomic_json')
    if not path.parent.is_dir():
        _ensure_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(payload, f, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, file_mode)
        _sync_parent_owner(Path(tmp), path.parent)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return None


def record_ledger_anomaly_sidecar(
    lease_dir: Path,
    reason: str,
    *,
    category: str = '',
    now_ts: float | None = None,
) -> None:
    """Lock-free atomic sidecar written when lock timeout, I/O failure, or missing dependency prevents
    safe ledger accounting. Ensures coverage verification fails closed without blocking fault protection."""
    assert_not_production_path(lease_dir, op='anomaly_sidecar')
    ts = round(time.time() if now_ts is None else float(now_ts), 3)
    path = lease_dir / LEDGER_ANOMALY_FILE
    prev = _read_json(path)
    if not isinstance(prev, dict):
        prev = {'healthy': False, 'firstAnomalyTs': ts, 'dropCount': 0, 'reasons': []}
    reasons = list(prev.get('reasons') or [])
    tag = f'{reason}:{category}' if category else str(reason)
    if tag not in reasons:
        reasons.append(tag)
    payload = {
        'healthy': False,
        'firstAnomalyTs': prev.get('firstAnomalyTs') or ts,
        'lastAnomalyTs': ts,
        'dropCount': int(prev.get('dropCount') or 0) + 1,
        'reasons': reasons[-32:],
    }
    try:
        _atomic_json(path, payload)
    except OSError:
        pass


def lease_active(lease_dir: Path, role: str, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    doc = _read_json(lease_dir / f'{role}.json')
    if not doc:
        return False
    return float(doc.get('startedAt', 0)) <= ts + 2 and float(doc.get('expiresAt', 0)) > ts


def request_fault_priority(lease_dir: Path, ttl: float = 18.0, now: float | None = None) -> str:
    ts = time.time() if now is None else now
    token = f'{os.getpid()}-{ts:.6f}'
    _atomic_json(lease_dir / FAULT_PRIORITY_FILE, {
        'role': 'fault-check',
        'protocol': LEASE_PROTOCOL_VERSION,
        'token': token,
        'requestedAt': ts,
        'expiresAt': ts + ttl,
    })
    return token


def clear_fault_priority(lease_dir: Path, token: str | None = None) -> None:
    assert_not_production_path(lease_dir, op='clear_fault_priority')
    path = lease_dir / FAULT_PRIORITY_FILE
    if token is not None:
        cur = _read_json(path)
        if cur and cur.get('token') not in (None, '', token):
            return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def fault_priority_requested(lease_dir: Path, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    doc = _read_json(lease_dir / FAULT_PRIORITY_FILE)
    if not doc:
        return False
    return float(doc.get('expiresAt', 0)) > ts


def request_upgrade_window(lease_dir: Path, ttl: float = 60.0, now: float | None = None) -> str:
    ts = time.time() if now is None else now
    token = f'{os.getpid()}-{ts:.6f}'
    _atomic_json(lease_dir / UPGRADE_PENDING_FILE, {
        'role': 'upgrade',
        'protocol': LEASE_PROTOCOL_VERSION,
        'token': token,
        'requestedAt': ts,
        'expiresAt': ts + ttl,
    })
    return token


def clear_upgrade_window(lease_dir: Path, token: str | None = None) -> None:
    assert_not_production_path(lease_dir, op='clear_upgrade_window')
    path = lease_dir / UPGRADE_PENDING_FILE
    if token is not None:
        cur = _read_json(path)
        if cur and cur.get('token') not in (None, '', token):
            return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def upgrade_window_requested(lease_dir: Path, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    doc = _read_json(lease_dir / UPGRADE_PENDING_FILE)
    if not doc:
        return False
    return float(doc.get('expiresAt', 0)) > ts


def wait_for_background_yield(
    lease_dir: Path,
    roles: tuple[str, ...] = ('retest', 'hk-watch', 'nsb-scan'),
    max_wait: float = 0.8,
    poll: float = 0.03,
) -> bool:
    """Wait briefly after posting fault-priority so any in-flight background socket aborts (<=40ms)
    and clears its lease before fault-check opens its own download stream."""
    deadline = time.time() + max_wait
    saw_busy = False
    while time.time() < deadline:
        now_ts = time.time()
        if not any(lease_active(lease_dir, r, now=now_ts) for r in roles):
            if saw_busy:
                time.sleep(0.06)
            return True
        saw_busy = True
        time.sleep(poll)
    now_ts = time.time()
    return not any(lease_active(lease_dir, r, now=now_ts) for r in roles)


def is_busy_for(lease_dir: Path, role: str, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    if role != 'fault-check' and fault_priority_requested(lease_dir, now=ts):
        return True
    if role in ('hk-watch', 'retest') and upgrade_window_requested(lease_dir, now=ts):
        return True
    for other in CONFLICTS_FOR.get(role, ()):
        if lease_active(lease_dir, other, now=ts):
            return True
    return False


@contextmanager
def acquire_lease(lease_dir: Path, role: str, ttl: float = 35.0, now: float | None = None, lock_wait: float = 2.0):
    ts = time.time() if now is None else now
    lease_path = lease_dir / f'{role}.json'
    token = f'{os.getpid()}-{ts:.6f}'
    if role in ('fault-check', 'fault-check-403'):
        # Fault protection NEVER blocks on lock timeouts
        try:
            with _arbitrator_lock(lease_dir, max_wait=min(0.25, lock_wait)):
                _atomic_json(lease_path, {
                    'role': role,
                    'protocol': LEASE_PROTOCOL_VERSION,
                    'token': token,
                    'startedAt': ts,
                    'expiresAt': ts + ttl,
                })
        except LedgerLockTimeoutError:
            _atomic_json(lease_path, {
                'role': role,
                'protocol': LEASE_PROTOCOL_VERSION,
                'token': token,
                'startedAt': ts,
                'expiresAt': ts + ttl,
            })
    else:
        with _arbitrator_lock(lease_dir, max_wait=lock_wait):
            _atomic_json(lease_path, {
                'role': role,
                'protocol': LEASE_PROTOCOL_VERSION,
                'token': token,
                'startedAt': ts,
                'expiresAt': ts + ttl,
            })
    try:
        yield lease_path
    finally:
        try:
            with _arbitrator_lock(lease_dir, max_wait=min(0.5, lock_wait)):
                cur = _read_json(lease_path)
                if cur and cur.get('token') == token:
                    lease_path.unlink(missing_ok=True)
        except (LedgerLockTimeoutError, OSError):
            cur = _read_json(lease_path)
            if cur and cur.get('token') == token:
                try:
                    lease_path.unlink(missing_ok=True)
                except OSError:
                    pass


def anon_endpoint(endpoint: str | None) -> str:
    ep = (endpoint or '').strip()
    if not ep:
        return 'EP-none'
    if ep.startswith('EP-'):
        return ep
    return 'EP-' + hashlib.sha256(f'cfdata-ep-v1:{ep}'.encode('utf-8')).hexdigest()[:12]


def anon_generation(gen: int | str | None) -> str:
    if isinstance(gen, str) and gen.startswith('G-'):
        return gen
    try:
        g = int(gen or 0)
    except (TypeError, ValueError):
        g = 0
    if g <= 0:
        return 'G-00000000'
    return 'G-' + hashlib.sha256(f'cfdata-gen:{g}'.encode('utf-8')).hexdigest()[:8]


def compute_ledger_record_hash(rec: dict) -> str:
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


def _records_content_equal(a: dict, b: dict) -> bool:
    if a.get('recordHash') != b.get('recordHash'):
        return False
    for key in (
        'seq', 'prevHash', 'hostScope', 'category', 'roundIndex',
        'requestedBytes', 'receivedBytes', 'httpStatus', 'exitCode',
        'status', 'failureReason', 'preempted', 'anonEndpoint', 'slotName', 'anonGen', 'scheduleSlot',
    ):
        if a.get(key) != b.get(key):
            return False
    for fkey in ('taskStartTs', 'taskEndTs', 'downloadStartTs', 'firstByteTs', 'downloadEndTs'):
        va, vb = a.get(fkey), b.get(fkey)
        if (va is None) != (vb is None):
            return False
        if va is not None and abs(float(va) - float(vb)) > 1e-3:
            return False
    return True


def _default_ledger_meta(host_scope: str = 'measurement') -> dict:
    return {
        'schema': LEDGER_SCHEMA_VERSION,
        'initialized': False,
        'metaFileExists': False,
        'ledgerFileExists': False,
        'hostScope': host_scope,
        'collectorStartedAt': None,
        'continuousSinceTs': None,
        'lastHeartbeatTs': None,
        'watermarkTs': None,
        'heartbeatCount': 0,
        'maxAllowedHeartbeatGapSec': default_max_heartbeat_gap_for_scope(host_scope),
        'maxObservedHeartbeatGapSec': 0.0,
        'outageIntervals': [],
        'collectorHealthy': False,
        'anomalyReasons': [],
        'sources': {},
        'retentionSeconds': int(LEDGER_RETENTION_SEC),
        'maxRecords': LEDGER_MAX_RECORDS,
        'maxBytes': LEDGER_MAX_BYTES,
        'lastSeq': 0,
        'lastHash': 'GENESIS',
        'firstRetainedSeq': 0,
        'anchorPrevHash': 'GENESIS',
        'retainedCount': 0,
        'fileBytes': 0,
        'firstRetainedTs': None,
        'lastRetainedTs': None,
        'evictedByAgeCount': 0,
        'evictedByAgeMaxSeq': 0,
        'evictedByCapCount': 0,
        'evictedByCapMaxSeq': 0,
        'corruptDroppedCount': 0,
        'recoveredMetaLagCount': 0,
        'tornTailRecoveredCount': 0,
        'duplicateSeqConflictCount': 0,
    }


def _add_anomaly(meta: dict, reason: str) -> None:
    meta['collectorHealthy'] = False
    reasons = list(meta.get('anomalyReasons') or [])
    if reason not in reasons:
        reasons.append(reason)
    meta['anomalyReasons'] = reasons[-32:]


def _source_keys_for_category(host_scope: str, category: str) -> tuple[str, ...]:
    if host_scope == 'proxy' and category in PROXY_WATCHDOG_CATEGORIES:
        return ('watchdog', category) if category != 'watchdog' else ('watchdog',)
    return (category,) if category else ()


def _record_host_heartbeat(meta: dict, start_ts: float, end_ts: float) -> None:
    scope_default_gap = default_max_heartbeat_gap_for_scope(meta.get('hostScope'))
    max_gap = float(meta.get('maxAllowedHeartbeatGapSec') or scope_default_gap)
    s_ts = round(float(start_ts), 3)
    e_ts = round(max(s_ts, float(end_ts)), 3)
    prev_hb = meta.get('lastHeartbeatTs')
    if prev_hb is None:
        prev_hb = meta.get('watermarkTs')
    if prev_hb is not None:
        prev_f = round(float(prev_hb), 3)
        gap = round(s_ts - prev_f, 3)
        if gap > float(meta.get('maxObservedHeartbeatGapSec') or 0.0):
            meta['maxObservedHeartbeatGapSec'] = gap
        if gap > max_gap:
            outages = list(meta.get('outageIntervals') or [])
            if not outages or outages[-1].get('startTs') != prev_f or outages[-1].get('endTs') != s_ts:
                outages.append({
                    'startTs': prev_f,
                    'endTs': s_ts,
                    'gapSec': gap,
                    'reason': 'heartbeat_gap_exceeded',
                })
            meta['outageIntervals'] = outages[-MAX_OUTAGE_INTERVALS_RETAINED:]
            meta['continuousSinceTs'] = s_ts
    else:
        if meta.get('collectorStartedAt') is None:
            meta['collectorStartedAt'] = s_ts
        if meta.get('continuousSinceTs') is None:
            meta['continuousSinceTs'] = s_ts
    new_hb = round(max(float(prev_hb), e_ts), 3) if prev_hb is not None else e_ts
    meta['lastHeartbeatTs'] = new_hb
    prev_wm = meta.get('watermarkTs')
    meta['watermarkTs'] = round(max(float(prev_wm or 0.0), new_hb), 3)
    meta['heartbeatCount'] = int(meta.get('heartbeatCount') or 0) + 1


def verify_source_entrypoint(
    host_scope: str,
    source_key: str,
    runtime_dir: Path | None = None,
    entrypoint_path: Path | None = None,
) -> tuple[bool, str, str]:
    default_name = (
        MEASUREMENT_SOURCE_ENTRYPOINTS.get(source_key)
        if host_scope == 'measurement'
        else PROXY_SOURCE_ENTRYPOINTS.get(source_key)
    ) or source_key
    if entrypoint_path is not None:
        if entrypoint_path.is_file() and os.access(entrypoint_path, os.R_OK):
            return True, sha256_file(entrypoint_path)[:16], entrypoint_path.name
        return False, '', entrypoint_path.name
    if runtime_dir is not None:
        ep_name = (
            MEASUREMENT_SOURCE_ENTRYPOINTS.get(source_key)
            if host_scope == 'measurement'
            else PROXY_SOURCE_ENTRYPOINTS.get(source_key)
        )
        if ep_name:
            cand = runtime_dir / ep_name
            if not cand.is_file() or not os.access(cand, os.R_OK):
                return False, '', ep_name
            digest = sha256_file(cand)
            if host_scope == 'measurement' and (runtime_dir / 'cfdata').is_file():
                if digest != sha256_file(runtime_dir / 'cfdata'):
                    return False, digest[:16], ep_name
            return True, digest[:16], ep_name
    return True, '', default_name


def _update_source_meta(
    meta: dict,
    source_key: str,
    start_ts: float,
    end_ts: float,
    inc_record: bool,
    *,
    entrypoint_verified: bool = True,
    entrypoint_sha: str = '',
    entrypoint_name: str = '',
) -> None:
    if not source_key:
        return
    scope_default_gap = default_max_heartbeat_gap_for_scope(meta.get('hostScope'))
    max_gap = float(meta.get('maxAllowedHeartbeatGapSec') or scope_default_gap)
    s_ts = round(float(start_ts), 3)
    e_ts = round(max(s_ts, float(end_ts)), 3)
    sources = meta.get('sources')
    if not isinstance(sources, dict):
        sources = {}
        meta['sources'] = sources
    cur = sources.get(source_key)
    if not isinstance(cur, dict):
        cur = {
            'registeredAt': s_ts,
            'continuousSinceTs': s_ts,
            'lastHeartbeatTs': e_ts if entrypoint_verified else 0.0,
            'heartbeatCount': 1 if entrypoint_verified else 0,
            'maxHeartbeatGapSec': 0.0,
            'outageIntervals': [],
            'recordsWritten': 1 if inc_record else 0,
            'entrypointVerified': bool(entrypoint_verified),
            'entrypointSha256': entrypoint_sha,
            'entrypointName': entrypoint_name or source_key,
            'healthy': bool(entrypoint_verified),
        }
    else:
        prev_reg = cur.get('registeredAt')
        cur['registeredAt'] = round(min(float(prev_reg), s_ts), 3) if (prev_reg is not None and float(prev_reg) > 0) else s_ts
        if cur.get('continuousSinceTs') is None or float(cur.get('continuousSinceTs') or 0.0) <= 0:
            cur['continuousSinceTs'] = cur['registeredAt']
        if entrypoint_verified:
            prev_hb = cur.get('lastHeartbeatTs')
            if prev_hb is not None and float(prev_hb) > 0:
                prev_f = round(float(prev_hb), 3)
                gap = round(s_ts - prev_f, 3)
                if gap > float(cur.get('maxHeartbeatGapSec') or 0.0):
                    cur['maxHeartbeatGapSec'] = gap
                if gap > max_gap:
                    s_outages = list(cur.get('outageIntervals') or [])
                    if not s_outages or s_outages[-1].get('startTs') != prev_f or s_outages[-1].get('endTs') != s_ts:
                        s_outages.append({'startTs': prev_f, 'endTs': s_ts, 'gapSec': gap})
                    cur['outageIntervals'] = s_outages[-MAX_SOURCE_OUTAGE_INTERVALS_RETAINED:]
                    cur['continuousSinceTs'] = s_ts
            cur['lastHeartbeatTs'] = round(max(float(prev_hb or 0.0), e_ts), 3)
            cur['heartbeatCount'] = int(cur.get('heartbeatCount') or 0) + 1
        if inc_record:
            cur['recordsWritten'] = int(cur.get('recordsWritten') or 0) + 1
        cur['entrypointVerified'] = bool(entrypoint_verified)
        if entrypoint_sha:
            cur['entrypointSha256'] = entrypoint_sha
        if entrypoint_name:
            cur['entrypointName'] = entrypoint_name
        cur['healthy'] = bool(entrypoint_verified)
    sources[source_key] = cur


def read_ledger_meta(lease_dir: Path, host_scope: str = 'measurement') -> dict:
    meta_path = lease_dir / LEDGER_META_FILE
    ledger_path = lease_dir / LEDGER_FILE
    anomaly_path = lease_dir / LEDGER_ANOMALY_FILE
    base = _default_ledger_meta(host_scope)
    meta_exists = meta_path.is_file()
    ledger_exists = ledger_path.is_file()
    if meta_exists:
        doc = _read_json(meta_path)
        if doc is None:
            base['metaFileExists'] = True
            base['ledgerFileExists'] = ledger_exists
            _add_anomaly(base, 'corrupt_meta_json')
            return base
        if isinstance(doc, dict):
            base.update(doc)
            if 'initialized' not in doc:
                base['initialized'] = True
            if 'collectorHealthy' not in doc:
                base['collectorHealthy'] = (int(base.get('corruptDroppedCount') or 0) == 0 and not base.get('anomalyReasons'))
    base['metaFileExists'] = meta_exists
    base['ledgerFileExists'] = ledger_exists
    if anomaly_path.is_file():
        anom = _read_json(anomaly_path) or {'healthy': False, 'reasons': ['unreadable_anomaly_sidecar']}
        base['anomalySidecar'] = anom
        _add_anomaly(base, 'anomaly_sidecar_present')
    if meta_exists and not ledger_exists and int(base.get('lastSeq') or 0) > 0:
        _add_anomaly(base, 'ledger_file_missing_with_nonzero_meta')
    return base


def read_download_ledger(lease_dir: Path, host_scope: str = 'measurement') -> tuple[list[dict], dict]:
    meta = read_ledger_meta(lease_dir, host_scope=host_scope)
    path = lease_dir / LEDGER_FILE
    records = []
    corrupt = 0
    if path.is_file():
        raw_bytes = path.read_bytes()
        if raw_bytes and not raw_bytes.endswith(b'\n'):
            # Detect unterminated trailing line even on read-only snapshot
            last_nl = raw_bytes.rfind(b'\n')
            frag = raw_bytes[last_nl + 1:].decode('utf-8', errors='replace').strip()
            body_txt = raw_bytes[:last_nl + 1].decode('utf-8', errors='replace') if last_nl >= 0 else ''
            for raw in body_txt.splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    records.append(json.loads(raw))
                except Exception:
                    corrupt += 1
            if frag:
                try:
                    obj = json.loads(frag)
                    if compute_ledger_record_hash(obj) == obj.get('recordHash'):
                        records.append(obj)
                    else:
                        corrupt += 1
                except Exception:
                    corrupt += 1
        else:
            for raw in raw_bytes.decode('utf-8', errors='replace').splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    records.append(json.loads(raw))
                except Exception:
                    corrupt += 1
    if corrupt:
        meta = dict(meta, liveReadCorruptLines=corrupt)
        _add_anomaly(meta, f'live_read_corrupt_lines:{corrupt}')
    return records, meta


def _read_tail_line(path: Path, max_probe: int = 8192) -> str | None:
    try:
        size = path.stat().st_size
        if size <= 0:
            return None
        with path.open('rb') as f:
            if size > max_probe:
                f.seek(size - max_probe)
            chunk = f.read()
        if not chunk.endswith(b'\n'):
            return None
        lines = [ln for ln in chunk.splitlines() if ln.strip()]
        if not lines:
            return None
        return lines[-1].decode('utf-8', errors='strict')
    except Exception:
        return None


def _reconcile_ledger_and_meta_locked(
    lease_dir: Path,
    host_scope: str,
    now_ts: float,
) -> tuple[dict, bool]:
    """Verify persisted download-ledger.jsonl tail consistency against download-ledger-meta.json under LOCK_EX.
    Safely recovers from:
    1. Torn partial trailing write (SIGKILL mid-write before '\\n') -> truncates torn tail cleanly;
    2. Crash after ledger append/fsync before meta update (metadata lag) -> advances meta cleanly without
       producing duplicate seq numbers when hash chain is unbroken;
    3. Flags collectorHealthy=False on content-differing duplicate seq, corrupt mid-file JSON/hashes,
       or ledger truncation behind committed meta.
    Returns (reconciled_meta, meta_dirty).
    """
    ledger_path = lease_dir / LEDGER_FILE
    meta_path = lease_dir / LEDGER_META_FILE
    meta_exists = meta_path.is_file()
    ledger_exists = ledger_path.is_file()

    meta = _default_ledger_meta(host_scope)
    dirty = False
    had_corrupt_meta = False
    if meta_exists:
        raw_doc = _read_json(meta_path)
        if isinstance(raw_doc, dict):
            meta.update(raw_doc)
            if 'initialized' not in raw_doc:
                meta['initialized'] = True
            if 'collectorHealthy' not in raw_doc:
                meta['collectorHealthy'] = (int(meta.get('corruptDroppedCount') or 0) == 0 and not meta.get('anomalyReasons'))
        else:
            had_corrupt_meta = True
            _add_anomaly(meta, 'corrupt_meta_json')
            dirty = True

    meta['schema'] = LEDGER_SCHEMA_VERSION
    meta['hostScope'] = host_scope
    if not meta.get('maxAllowedHeartbeatGapSec') or (
        host_scope == 'proxy'
        and meta_exists
        and float(meta.get('maxAllowedHeartbeatGapSec') or 0.0) == MEASUREMENT_MAX_HEARTBEAT_GAP_SEC
    ):
        meta['maxAllowedHeartbeatGapSec'] = default_max_heartbeat_gap_for_scope(host_scope)
        dirty = True
    if (lease_dir / LEDGER_ANOMALY_FILE).is_file():
        _add_anomaly(meta, 'anomaly_sidecar_present')

    if not ledger_exists:
        # Create empty ledger file if initializing fresh, UNLESS meta says records were already committed!
        if meta_exists and int(meta.get('lastSeq') or 0) > max(int(meta.get('evictedByAgeMaxSeq') or 0), int(meta.get('evictedByCapMaxSeq') or 0)):
            _add_anomaly(meta, 'ledger_file_deleted_with_nonzero_meta')
            dirty = True
        fd = os.open(str(ledger_path), os.O_CREAT | os.O_WRONLY, 0o644)
        os.fsync(fd)
        os.close(fd)
        _sync_parent_owner(ledger_path, lease_dir.parent)
        ledger_exists = True
        if not meta.get('initialized') and not had_corrupt_meta and not meta.get('anomalyReasons'):
            meta['initialized'] = True
            meta['collectorHealthy'] = True
            meta['collectorStartedAt'] = round(now_ts, 3)
            meta['continuousSinceTs'] = round(now_ts, 3)
            meta['lastHeartbeatTs'] = round(now_ts, 3)
            meta['watermarkTs'] = round(now_ts, 3)
            dirty = True
        meta['metaFileExists'] = meta_exists
        meta['ledgerFileExists'] = True
        return meta, dirty

    actual_size = ledger_path.stat().st_size
    if actual_size == 0:
        if meta_exists and int(meta.get('lastSeq') or 0) > 0 and int(meta.get('retainedCount') or 0) > 0:
            _add_anomaly(meta, 'ledger_truncated_to_zero_behind_meta')
            meta['retainedCount'] = 0
            meta['fileBytes'] = 0
            dirty = True
        elif not meta.get('initialized') and not had_corrupt_meta and not meta.get('anomalyReasons'):
            meta['initialized'] = True
            meta['collectorHealthy'] = True
            meta['collectorStartedAt'] = round(now_ts, 3)
            meta['continuousSinceTs'] = round(now_ts, 3)
            meta['lastHeartbeatTs'] = round(now_ts, 3)
            meta['watermarkTs'] = round(now_ts, 3)
            dirty = True
        meta['metaFileExists'] = meta_exists
        meta['ledgerFileExists'] = True
        return meta, dirty

    # Fast-path O(1) tail verification when file ends with '\n', byte size matches meta, and tail seq+hash match meta!
    if (
        meta_exists
        and not had_corrupt_meta
        and meta.get('initialized')
        and int(meta.get('fileBytes') or -1) == actual_size
        and int(meta.get('lastSeq') or 0) > 0
    ):
        tail_str = _read_tail_line(ledger_path)
        if tail_str is not None:
            try:
                t_obj = json.loads(tail_str)
                t_seq = int(t_obj.get('seq') or 0)
                t_hash = str(t_obj.get('recordHash') or '')
                if (
                    t_seq == int(meta['lastSeq'])
                    and t_hash == str(meta.get('lastHash') or '')
                    and compute_ledger_record_hash(t_obj) == t_hash
                ):
                    meta['metaFileExists'] = True
                    meta['ledgerFileExists'] = True
                    return meta, dirty
            except Exception:
                pass

    # Slow-path full reconciliation & recovery scan
    raw_bytes = ledger_path.read_bytes()
    dirty = True
    if not raw_bytes.endswith(b'\n'):
        last_nl = raw_bytes.rfind(b'\n')
        frag_bytes = raw_bytes[last_nl + 1:]
        keep_prefix = raw_bytes[:last_nl + 1] if last_nl >= 0 else b''
        repaired_frag = False
        try:
            frag_obj = json.loads(frag_bytes.decode('utf-8', errors='strict').strip())
            if int(frag_obj.get('seq') or 0) > 0 and compute_ledger_record_hash(frag_obj) == frag_obj.get('recordHash'):
                raw_bytes = keep_prefix + json.dumps(frag_obj, separators=(',', ':')).encode('utf-8') + b'\n'
                repaired_frag = True
        except Exception:
            repaired_frag = False
        if not repaired_frag:
            raw_bytes = keep_prefix
            meta['tornTailRecoveredCount'] = int(meta.get('tornTailRecoveredCount') or 0) + 1
        with ledger_path.open('wb') as wf:
            wf.write(raw_bytes)
            wf.flush()
            os.fsync(wf.fileno())
        actual_size = len(raw_bytes)

    by_seq: dict[int, dict] = {}
    corrupt_found = 0
    dup_conflicts = 0
    exact_dups = 0
    for ln in raw_bytes.decode('utf-8', errors='replace').splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
            r_seq = int(rec.get('seq') or 0)
            if r_seq <= 0 or compute_ledger_record_hash(rec) != rec.get('recordHash'):
                corrupt_found += 1
                continue
        except Exception:
            corrupt_found += 1
            continue
        if r_seq in by_seq:
            if _records_content_equal(by_seq[r_seq], rec):
                exact_dups += 1
            else:
                dup_conflicts += 1
                _add_anomaly(meta, f'duplicate_seq_conflict:{r_seq}')
            continue
        by_seq[r_seq] = rec

    if corrupt_found > 0:
        meta['corruptDroppedCount'] = int(meta.get('corruptDroppedCount') or 0) + corrupt_found
        _add_anomaly(meta, f'corrupt_or_tampered_records:{corrupt_found}')
    if dup_conflicts > 0:
        meta['duplicateSeqConflictCount'] = int(meta.get('duplicateSeqConflictCount') or 0) + dup_conflicts

    ordered = [by_seq[k] for k in sorted(by_seq)]
    chain_broken = False
    for idx in range(1, len(ordered)):
        prev_r, cur_r = ordered[idx - 1], ordered[idx]
        if int(cur_r['seq']) != int(prev_r['seq']) + 1 or cur_r.get('prevHash') != prev_r.get('recordHash'):
            chain_broken = True
            break
    if ordered and int(ordered[0]['seq']) == 1 and ordered[0].get('prevHash') != 'GENESIS':
        chain_broken = True
    if chain_broken:
        _add_anomaly(meta, 'broken_seq_or_prev_hash_chain')

    prev_meta_seq = int(meta.get('lastSeq') or 0)
    prev_meta_hash = str(meta.get('lastHash') or 'GENESIS')
    evicted_floor = max(int(meta.get('evictedByAgeMaxSeq') or 0), int(meta.get('evictedByCapMaxSeq') or 0))

    if not ordered:
        if prev_meta_seq > evicted_floor:
            _add_anomaly(meta, 'ledger_records_lost_below_meta_seq')
        meta['retainedCount'] = 0
        meta['fileBytes'] = actual_size
        meta['firstRetainedSeq'] = 0
        meta['firstRetainedTs'] = None
        meta['lastRetainedTs'] = None
    else:
        tail_rec = ordered[-1]
        tail_seq = int(tail_rec['seq'])
        tail_hash = str(tail_rec['recordHash'])

        if not meta_exists and not had_corrupt_meta:
            # Rebuilding meta when meta file had never been written yet (crash on very first record!)
            if corrupt_found == 0 and dup_conflicts == 0 and not chain_broken and int(ordered[0]['seq']) == 1:
                meta['initialized'] = True
                meta['collectorHealthy'] = not bool(meta.get('anomalyReasons'))
                first_ts = float(ordered[0].get('taskStartTs') or now_ts)
                last_ts = float(tail_rec.get('taskEndTs') or now_ts)
                meta['collectorStartedAt'] = round(first_ts, 3)
                meta['continuousSinceTs'] = round(first_ts, 3)
                meta['watermarkTs'] = round(max(last_ts, now_ts), 3)
                meta['recoveredMetaLagCount'] = int(meta.get('recoveredMetaLagCount') or 0) + 1
            else:
                meta['initialized'] = True
                _add_anomaly(meta, 'unclean_initial_meta_rebuild')
        elif tail_seq > prev_meta_seq:
            # Metadata lag: ledger has newer committed record(s) than meta.json!
            anchor_ok = (
                (prev_meta_seq == 0 and int(ordered[0]['seq']) == 1 and ordered[0].get('prevHash') == 'GENESIS')
                or (prev_meta_seq in by_seq and by_seq[prev_meta_seq].get('recordHash') == prev_meta_hash)
            )
            if anchor_ok and corrupt_found == 0 and dup_conflicts == 0 and not chain_broken:
                meta['recoveredMetaLagCount'] = int(meta.get('recoveredMetaLagCount') or 0) + 1
                if not meta.get('anomalyReasons') and not had_corrupt_meta:
                    meta['collectorHealthy'] = True
            else:
                _add_anomaly(meta, 'tail_ahead_chain_mismatch_with_meta')
        elif tail_seq < prev_meta_seq:
            _add_anomaly(meta, 'ledger_behind_meta_seq')
        elif tail_hash != prev_meta_hash:
            _add_anomaly(meta, 'tail_hash_mismatch_with_meta')

        # If exact duplicates were found (and no conflicts/corruption), rewrite clean deduplicated file
        if exact_dups > 0 and dup_conflicts == 0 and corrupt_found == 0:
            clean_txt = ''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in ordered).encode('utf-8')
            fd_c, tmp_c = tempfile.mkstemp(prefix='.download-ledger-dedup.', dir=lease_dir)
            try:
                with os.fdopen(fd_c, 'wb') as f:
                    f.write(clean_txt)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp_c, 0o644)
                _sync_parent_owner(Path(tmp_c), lease_dir.parent)
                os.replace(tmp_c, ledger_path)
                actual_size = len(clean_txt)
            finally:
                if os.path.exists(tmp_c):
                    try:
                        os.unlink(tmp_c)
                    except OSError:
                        pass

        # Update meta pointers so next append NEVER reuses an already-used sequence number
        if tail_seq >= prev_meta_seq:
            meta['lastSeq'] = tail_seq
            meta['lastHash'] = tail_hash
        meta['firstRetainedSeq'] = int(ordered[0]['seq'])
        meta['anchorPrevHash'] = str(ordered[0].get('prevHash') or 'GENESIS')
        meta['retainedCount'] = len(ordered)
        meta['firstRetainedTs'] = round(float(ordered[0].get('taskStartTs') or 0.0), 3)
        meta['lastRetainedTs'] = round(float(tail_rec.get('taskEndTs') or 0.0), 3)
        meta['fileBytes'] = actual_size
        for r in ordered:
            if not meta_exists or int(r['seq']) > prev_meta_seq:
                r_ts_s = float(r.get('taskStartTs') or now_ts)
                r_ts_e = float(r.get('taskEndTs') or r_ts_s)
                _record_host_heartbeat(meta, r_ts_s, r_ts_e)
                for sk in _source_keys_for_category(host_scope, str(r.get('category') or '')):
                    _update_source_meta(meta, sk, r_ts_s, r_ts_e, inc_record=(int(r['seq']) > prev_meta_seq))
        prev_wm = meta.get('watermarkTs')
        meta['watermarkTs'] = round(max(float(prev_wm or 0.0), float(meta['lastRetainedTs'] or 0.0)), 3)
        if meta.get('lastHeartbeatTs') is None:
            meta['lastHeartbeatTs'] = meta['watermarkTs']
        if meta.get('collectorStartedAt') is None:
            meta['collectorStartedAt'] = meta['firstRetainedTs']
        if meta.get('continuousSinceTs') is None:
            meta['continuousSinceTs'] = meta['firstRetainedTs']
        meta['initialized'] = True

    meta['metaFileExists'] = True
    meta['ledgerFileExists'] = True
    return meta, dirty


def init_or_touch_ledger_source(
    lease_dir: Path,
    *,
    host_scope: str = 'measurement',
    sources: tuple[str, ...] | list[str] = (),
    now_ts: float | None = None,
    max_allowed_gap_sec: float | None = None,
    runtime_dir: Path | None = None,
    entrypoint_path: Path | None = None,
    lock_wait: float = 2.0,
) -> dict:
    """Initialize ledger & metadata if needed, verify runtime entrypoints, record collection heartbeats
    (and any heartbeat outage intervals), and advance continuous watermarkTs."""
    assert_not_production_path(lease_dir, op='init_or_touch_ledger_source')
    ts = round(time.time() if now_ts is None else float(now_ts), 3)
    _ensure_dir(lease_dir)
    meta_path = lease_dir / LEDGER_META_FILE
    with _arbitrator_lock(lease_dir, max_wait=lock_wait):
        meta, _ = _reconcile_ledger_and_meta_locked(lease_dir, host_scope=host_scope, now_ts=ts)
        if max_allowed_gap_sec is not None and float(max_allowed_gap_sec) > 0:
            meta['maxAllowedHeartbeatGapSec'] = float(max_allowed_gap_sec)
        if meta.get('collectorStartedAt') is None or float(ts) < float(meta['collectorStartedAt']):
            if int(meta.get('lastSeq') or 0) == 0:
                meta['collectorStartedAt'] = ts
                meta['continuousSinceTs'] = ts
        _record_host_heartbeat(meta, ts, ts)
        src_list = tuple(sources) if sources else REQUIRED_SOURCES_BY_SCOPE.get(host_scope, ())
        all_ep_ok = True
        for sk in src_list:
            ep_ok, ep_sha, ep_name = verify_source_entrypoint(
                host_scope,
                str(sk),
                runtime_dir=runtime_dir,
                entrypoint_path=entrypoint_path,
            )
            if not ep_ok:
                all_ep_ok = False
            _update_source_meta(
                meta,
                str(sk),
                ts,
                ts,
                inc_record=False,
                entrypoint_verified=ep_ok,
                entrypoint_sha=ep_sha,
                entrypoint_name=ep_name,
            )
        meta['initialized'] = True
        if (
            all_ep_ok
            and not meta.get('anomalyReasons')
            and int(meta.get('corruptDroppedCount') or 0) == 0
            and int(meta.get('duplicateSeqConflictCount') or 0) == 0
        ):
            meta['collectorHealthy'] = True
        persist_doc = {k: v for k, v in meta.items() if k not in ('metaFileExists', 'ledgerFileExists', 'anomalySidecar')}
        _atomic_json(meta_path, persist_doc)
        return read_ledger_meta(lease_dir, host_scope=host_scope)


def _compact_download_ledger_locked(lease_dir: Path, meta: dict, now_ts: float) -> dict:
    path = lease_dir / LEDGER_FILE
    if not path.is_file():
        return meta
    cutoff = now_ts - LEDGER_RETENTION_SEC
    kept: list[tuple[dict, str]] = []
    corrupt_add = 0
    age_dropped = 0
    age_max_seq = int(meta.get('evictedByAgeMaxSeq') or 0)

    for raw in path.read_text(encoding='utf-8', errors='replace').splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
            if int(rec.get('seq') or 0) <= 0 or compute_ledger_record_hash(rec) != rec.get('recordHash'):
                corrupt_add += 1
                continue
        except Exception:
            corrupt_add += 1
            continue
        end_ref = float(rec.get('downloadEndTs') or rec.get('taskEndTs') or 0.0)
        rseq = int(rec.get('seq') or 0)
        if end_ref > 0 and end_ref < cutoff:
            age_dropped += 1
            if rseq > age_max_seq:
                age_max_seq = rseq
            continue
        kept.append((rec, json.dumps(rec, separators=(',', ':')) + '\n'))

    total_bytes = sum(len(s.encode('utf-8')) for _, s in kept)
    cap_dropped = 0
    cap_max_seq = int(meta.get('evictedByCapMaxSeq') or 0)
    if len(kept) > LEDGER_MAX_RECORDS or total_bytes > LEDGER_MAX_BYTES:
        while kept and (len(kept) > LEDGER_COMPACT_TARGET_RECORDS or total_bytes > LEDGER_COMPACT_TARGET_BYTES):
            dropped_rec, dropped_s = kept.pop(0)
            total_bytes -= len(dropped_s.encode('utf-8'))
            cap_dropped += 1
            dseq = int(dropped_rec.get('seq') or 0)
            if dseq > cap_max_seq:
                cap_max_seq = dseq

    fd, tmp = tempfile.mkstemp(prefix='.download-ledger.', dir=lease_dir)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(''.join(s for _, s in kept))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        _sync_parent_owner(Path(tmp), lease_dir.parent)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass

    if corrupt_add > 0:
        meta['corruptDroppedCount'] = int(meta.get('corruptDroppedCount') or 0) + corrupt_add
        _add_anomaly(meta, f'corrupt_dropped_during_compact:{corrupt_add}')
    meta['evictedByAgeCount'] = int(meta.get('evictedByAgeCount') or 0) + age_dropped
    meta['evictedByAgeMaxSeq'] = age_max_seq
    meta['evictedByCapCount'] = int(meta.get('evictedByCapCount') or 0) + cap_dropped
    meta['evictedByCapMaxSeq'] = cap_max_seq
    meta['retainedCount'] = len(kept)
    meta['fileBytes'] = total_bytes
    if kept:
        meta['firstRetainedSeq'] = int(kept[0][0]['seq'])
        meta['anchorPrevHash'] = str(kept[0][0].get('prevHash') or 'GENESIS')
        meta['firstRetainedTs'] = round(float(kept[0][0].get('taskStartTs') or 0.0), 3)
        meta['lastRetainedTs'] = round(float(kept[-1][0].get('taskEndTs') or 0.0), 3)
    else:
        meta['firstRetainedSeq'] = 0
        meta['anchorPrevHash'] = str(meta.get('lastHash') or 'GENESIS')
        meta['firstRetainedTs'] = None
        meta['lastRetainedTs'] = None
    return meta


def append_download_record(
    lease_dir: Path,
    *,
    category: str,
    task_start_ts: float,
    task_end_ts: float,
    download_start_ts: float | None = None,
    first_byte_ts: float | None = None,
    download_end_ts: float | None = None,
    requested_bytes: int = 0,
    received_bytes: int = 0,
    http_status: int = 0,
    exit_code: int = 0,
    status: str = 'ok',
    failure_reason: str = '',
    preempted: bool = False,
    endpoint: str | None = None,
    slot_name: str = '',
    generation: int | str | None = None,
    schedule_slot: str = '',
    round_index: int = 1,
    host_scope: str = 'measurement',
    delegated_remote: bool = False,
    also_record_window: bool = True,
    lock_wait: float = 2.5,
    non_blocking_fault_safe: bool = False,
) -> dict | None:
    """Atomically append an auditable transfer record with monotonic seq and cryptographic hash chain.
    - Reconciles persisted tail vs metadata BEFORE choosing seq (recovering cleanly from post-append crashes).
    - NEVER enters the critical section unlocked on lock timeout; records lock-free anomaly sidecar instead.
    - When non_blocking_fault_safe=True (used by production fault protection), swallows lock/IO errors after
      writing the anomaly sidecar so fault protection is never delayed or aborted.
    """
    assert_not_production_path(lease_dir, op='append_download_record')
    t_start = round(float(task_start_ts), 3)
    t_end = round(max(t_start, float(task_end_ts)), 3)
    d_start = round(float(download_start_ts), 3) if download_start_ts is not None else None
    d_end = round(max(d_start if d_start is not None else 0.0, float(download_end_ts)), 3) if download_end_ts is not None else None
    fb_ts = round(float(first_byte_ts), 3) if first_byte_ts is not None else None

    try:
        _ensure_dir(lease_dir)
        ledger_path = lease_dir / LEDGER_FILE
        meta_path = lease_dir / LEDGER_META_FILE

        with _arbitrator_lock(lease_dir, max_wait=lock_wait):
            meta, _ = _reconcile_ledger_and_meta_locked(lease_dir, host_scope=host_scope, now_ts=t_end)
            seq = int(meta.get('lastSeq') or 0) + 1
            prev_hash = str(meta.get('lastHash') or 'GENESIS')
            rec = {
                'schema': 1,
                'seq': seq,
                'prevHash': prev_hash,
                'recordHash': '',
                'hostScope': host_scope,
                'category': category,
                'roundIndex': int(round_index),
                'taskStartTs': t_start,
                'taskEndTs': t_end,
                'downloadStartTs': d_start,
                'firstByteTs': fb_ts,
                'downloadEndTs': d_end,
                'requestedBytes': int(requested_bytes),
                'receivedBytes': int(received_bytes),
                'httpStatus': int(http_status),
                'exitCode': int(exit_code),
                'status': str(status),
                'failureReason': str(failure_reason or ''),
                'preempted': bool(preempted),
                'anonEndpoint': anon_endpoint(endpoint),
                'slotName': str(slot_name or ''),
                'anonGen': anon_generation(generation),
                'scheduleSlot': str(schedule_slot or ''),
            }
            if delegated_remote:
                rec['delegatedRemote'] = True
            rec['recordHash'] = compute_ledger_record_hash(rec)
            line_bytes = (json.dumps(rec, separators=(',', ':')) + '\n').encode('utf-8')

            fd = os.open(str(ledger_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, line_bytes)
                os.fsync(fd)
            finally:
                os.close(fd)
            _sync_parent_owner(ledger_path, lease_dir.parent)

            cur_bytes = ledger_path.stat().st_size
            meta['initialized'] = True
            if meta.get('collectorStartedAt') is None or (seq == 1 and t_start < float(meta['collectorStartedAt'])):
                meta['collectorStartedAt'] = t_start
            if meta.get('continuousSinceTs') is None or (seq == 1 and t_start < float(meta['continuousSinceTs'])):
                meta['continuousSinceTs'] = t_start
            _record_host_heartbeat(meta, t_start, t_end)
            for sk in _source_keys_for_category(host_scope, category):
                _update_source_meta(meta, sk, t_start, t_end, inc_record=True)

            meta['lastSeq'] = seq
            meta['lastHash'] = rec['recordHash']
            if int(meta.get('firstRetainedSeq') or 0) == 0:
                meta['firstRetainedSeq'] = seq
                meta['anchorPrevHash'] = prev_hash
                meta['firstRetainedTs'] = t_start
            meta['retainedCount'] = int(meta.get('retainedCount') or 0) + 1
            meta['lastRetainedTs'] = t_end
            meta['fileBytes'] = cur_bytes

            if (meta['retainedCount'] > LEDGER_MAX_RECORDS
                    or cur_bytes > LEDGER_MAX_BYTES
                    or (meta.get('firstRetainedTs') and t_end - float(meta['firstRetainedTs']) > LEDGER_RETENTION_SEC + 600)):
                meta = _compact_download_ledger_locked(lease_dir, meta, t_end)

            persist_doc = {k: v for k, v in meta.items() if k not in ('metaFileExists', 'ledgerFileExists', 'anomalySidecar')}
            _atomic_json(meta_path, persist_doc)

            if also_record_window and d_start is not None and d_end is not None:
                w_path = lease_dir / WINDOWS_FILE
                existing = _read_json(w_path)
                items = list((existing or {}).get('windows') or [])
                cutoff = d_end - WINDOWS_RETENTION_SEC
                items = [w for w in items if float(w.get('end', 0)) >= cutoff]
                win_role = 'fault-check' if category == 'fault-check-403' else category
                items.append({'role': win_role, 'start': d_start, 'end': d_end, 'seq': seq, 'status': status})
                if len(items) > MAX_WINDOWS:
                    items = items[-MAX_WINDOWS:]
                _atomic_json(w_path, {'protocol': LEASE_PROTOCOL_VERSION, 'windows': items})

        return rec
    except (LedgerLockTimeoutError, OSError) as exc:
        err_kind = 'ledger_lock_timeout' if isinstance(exc, LedgerLockTimeoutError) else f'ledger_io_error:{type(exc).__name__}'
        record_ledger_anomaly_sidecar(lease_dir, err_kind, category=category, now_ts=t_end)
        if non_blocking_fault_safe:
            return None
        raise


def merge_and_verify_ledger_coverage(
    records: list[dict],
    meta: dict | None,
    window_start_ts: float,
    window_end_ts: float,
    snapshot_captured_ts: float | None = None,
    required_sources: tuple[str, ...] | list[str] | None = None,
    max_heartbeat_gap_sec: float | None = None,
) -> dict:
    """Deduplicate archived ledger records by seq, strictly detect content-differing duplicate seq anomalies,
    verify contiguous seq + hash chain, and verify explicit collector initialization, start time, continuous
    download-independent heartbeats, zero outage intervals overlapping the window, collector health, and
    required-source continuous health & runtime entrypoints across [window_start_ts, window_end_ts).
    Missing ledger/metadata, heartbeat gaps/outages, or partial-source recovery ALWAYS returns coverageVerified=False."""
    fail_reasons: list[str] = []
    if not isinstance(meta, dict):
        meta = {}
        fail_reasons.append('missing_meta_dict')

    host_scope = meta.get('hostScope')
    meta_exists = meta.get('metaFileExists', bool(meta.get('initialized')))
    ledger_exists = meta.get('ledgerFileExists', bool(meta.get('initialized')))
    initialized = bool(meta.get('initialized'))
    if not initialized or not meta_exists or not ledger_exists:
        fail_reasons.append('ledger_or_meta_missing_or_uninitialized')

    collector_healthy = bool(meta.get('collectorHealthy'))
    anomaly_reasons = list(meta.get('anomalyReasons') or [])
    if not collector_healthy or anomaly_reasons or meta.get('anomalySidecar'):
        fail_reasons.append('collector_unhealthy_or_anomaly_recorded')

    by_seq: dict[int, dict] = {}
    duplicate_exact_count = 0
    duplicate_conflict_seqs: list[int] = []
    hash_mismatch_seqs: list[int] = []
    invalid_seq_records = 0

    for r in records or []:
        if not isinstance(r, dict):
            invalid_seq_records += 1
            continue
        seq = int(r.get('seq') or 0)
        if seq <= 0:
            invalid_seq_records += 1
            continue
        expected_h = compute_ledger_record_hash(r)
        if r.get('recordHash') != expected_h:
            hash_mismatch_seqs.append(seq)
        if seq in by_seq:
            if _records_content_equal(by_seq[seq], r):
                duplicate_exact_count += 1
            else:
                if seq not in duplicate_conflict_seqs:
                    duplicate_conflict_seqs.append(seq)
            continue
        by_seq[seq] = r

    if invalid_seq_records > 0:
        fail_reasons.append(f'invalid_records:{invalid_seq_records}')

    meta_dup_conflicts = int(meta.get('duplicateSeqConflictCount') or 0)
    if duplicate_conflict_seqs or meta_dup_conflicts > 0:
        fail_reasons.append('duplicate_seq_content_conflict')

    ordered = [by_seq[s] for s in sorted(by_seq)]
    missing_seqs: list[int] = []
    chain_breaks: list[int] = []
    if ordered:
        first_seq = int(ordered[0]['seq'])
        last_seq = int(ordered[-1]['seq'])
        for idx in range(1, len(ordered)):
            prev_r = ordered[idx - 1]
            cur_r = ordered[idx]
            p_seq, c_seq = int(prev_r['seq']), int(cur_r['seq'])
            if c_seq != p_seq + 1:
                missing_seqs.extend(range(p_seq + 1, c_seq))
            elif cur_r.get('prevHash') != prev_r.get('recordHash'):
                chain_breaks.append(c_seq)
        if first_seq == 1 and ordered[0].get('prevHash') != 'GENESIS':
            chain_breaks.append(1)
        elif first_seq == int(meta.get('firstRetainedSeq') or -1) and ordered[0].get('prevHash') != meta.get('anchorPrevHash'):
            chain_breaks.append(first_seq)
    else:
        first_seq = 0
        last_seq = 0

    meta_last_seq = int(meta.get('lastSeq') or 0)
    meta_last_hash = str(meta.get('lastHash') or 'GENESIS')
    evicted_cap_max = int(meta.get('evictedByCapMaxSeq') or 0)
    evicted_age_max = int(meta.get('evictedByAgeMaxSeq') or 0)
    corrupt_dropped = int(meta.get('corruptDroppedCount') or 0) + int(meta.get('liveReadCorruptLines') or 0)

    if corrupt_dropped > 0:
        fail_reasons.append(f'corrupt_records_dropped:{corrupt_dropped}')
    if missing_seqs:
        fail_reasons.append('missing_seq_gap')
    if hash_mismatch_seqs or chain_breaks:
        fail_reasons.append('hash_chain_invalid')
    if ordered and last_seq == meta_last_seq and str(ordered[-1].get('recordHash') or '') != meta_last_hash:
        chain_breaks.append(last_seq)
        fail_reasons.append('tail_record_hash_mismatch_with_meta')

    # Verify explicit collector start time, continuous heartbeats, outage intervals, and required sources!
    scope_default_gap = default_max_heartbeat_gap_for_scope(host_scope)
    max_allowed_gap = float(
        max_heartbeat_gap_sec
        if max_heartbeat_gap_sec is not None
        else (meta.get('maxAllowedHeartbeatGapSec') or scope_default_gap)
    )
    collector_started = meta.get('collectorStartedAt')
    cont_since = meta.get('continuousSinceTs')
    if cont_since is None:
        cont_since = collector_started
    watermark_ts = meta.get('watermarkTs')
    last_hb_ts = meta.get('lastHeartbeatTs')
    if last_hb_ts is None:
        last_hb_ts = watermark_ts

    started_before_window = (collector_started is not None and float(collector_started) <= float(window_start_ts))
    start_covered_by_lifecycle = (
        started_before_window
        and cont_since is not None
        and float(cont_since) <= float(window_start_ts)
    )
    if not started_before_window:
        fail_reasons.append('collector_started_after_window_start_or_unknown')
    elif not start_covered_by_lifecycle:
        fail_reasons.append('continuous_since_after_window_start_due_to_outage')

    end_covered_by_watermark = (
        watermark_ts is not None
        and last_hb_ts is not None
        and float(watermark_ts) >= float(window_end_ts)
        and float(last_hb_ts) >= float(window_end_ts)
    )
    if not end_covered_by_watermark:
        fail_reasons.append('watermark_below_window_end_or_unknown')

    if snapshot_captured_ts is not None:
        if float(snapshot_captured_ts) < float(window_end_ts):
            fail_reasons.append('snapshot_captured_before_window_end')
        elif last_hb_ts is not None and (float(snapshot_captured_ts) - float(last_hb_ts)) > max_allowed_gap:
            fail_reasons.append('host_heartbeat_stale_at_snapshot_capture')

    host_outages_in_window = [
        iv for iv in (meta.get('outageIntervals') or [])
        if isinstance(iv, dict)
        and min(float(window_end_ts), float(iv.get('endTs') or 0.0)) > max(float(window_start_ts), float(iv.get('startTs') or 0.0))
    ]
    if host_outages_in_window:
        fail_reasons.append('host_heartbeat_outage_in_window')

    req_srcs = (
        tuple(required_sources)
        if required_sources is not None
        else REQUIRED_SOURCES_BY_SCOPE.get(str(host_scope or ''), ())
    )
    sources_map = meta.get('sources') if isinstance(meta.get('sources'), dict) else {}
    missing_or_late_sources: list[str] = []
    source_heartbeat_summary: dict[str, dict] = {}
    for src in req_srcs:
        s_info = sources_map.get(src)
        if not isinstance(s_info, dict):
            missing_or_late_sources.append(f'{src}:unregistered')
            continue
        if s_info.get('healthy') is not True:
            missing_or_late_sources.append(f'{src}:unhealthy')
            continue
        if s_info.get('entrypointVerified') is not True:
            missing_or_late_sources.append(f'{src}:entrypoint_unverified')
            continue
        reg_ts = s_info.get('registeredAt')
        if reg_ts is None or float(reg_ts) > float(window_start_ts):
            missing_or_late_sources.append(f'{src}:registered_after_window_start')
            continue
        s_cont = s_info.get('continuousSinceTs', reg_ts)
        if s_cont is None or float(s_cont) > float(window_start_ts):
            missing_or_late_sources.append(f'{src}:continuous_since_after_window_start')
            continue
        s_hb = s_info.get('lastHeartbeatTs')
        if s_hb is None or float(s_hb) < float(window_end_ts):
            missing_or_late_sources.append(f'{src}:heartbeat_below_window_end')
            continue
        if snapshot_captured_ts is not None and (float(snapshot_captured_ts) - float(s_hb)) > max_allowed_gap:
            missing_or_late_sources.append(f'{src}:heartbeat_stale_at_snapshot')
            continue
        s_outages = [
            iv for iv in (s_info.get('outageIntervals') or [])
            if isinstance(iv, dict)
            and min(float(window_end_ts), float(iv.get('endTs') or 0.0)) > max(float(window_start_ts), float(iv.get('startTs') or 0.0))
        ]
        if s_outages:
            missing_or_late_sources.append(f'{src}:outage_in_window')
            continue
        source_heartbeat_summary[src] = {
            'registeredAt': reg_ts,
            'continuousSinceTs': s_cont,
            'lastHeartbeatTs': s_hb,
            'maxHeartbeatGapSec': float(s_info.get('maxHeartbeatGapSec') or 0.0),
            'recordsWritten': int(s_info.get('recordsWritten') or 0),
            'entrypointVerified': True,
            'entrypointName': s_info.get('entrypointName') or src,
        }
    if missing_or_late_sources:
        fail_reasons.append('required_sources_incomplete:' + ','.join(missing_or_late_sources))

    in_window = [
        r for r in ordered
        if float(r.get('taskEndTs') or 0.0) > window_start_ts and float(r.get('taskStartTs') or 0.0) < window_end_ts
    ]

    if meta_last_seq == 0 and not ordered:
        head_covered = initialized and meta_exists and ledger_exists and start_covered_by_lifecycle
        tail_covered = (
            initialized
            and meta_exists
            and ledger_exists
            and end_covered_by_watermark
            and (snapshot_captured_ts is None or float(snapshot_captured_ts) >= float(window_end_ts))
        )
    elif not ordered:
        head_covered = False
        tail_covered = False
        fail_reasons.append('records_empty_with_nonzero_meta_seq')
    else:
        head_covered = start_covered_by_lifecycle and (
            first_seq == 1
            or float(ordered[0].get('taskEndTs') or 0.0) <= window_start_ts
        )
        if first_seq > 1 and max(evicted_cap_max, evicted_age_max) >= first_seq - 1 and float(ordered[0].get('taskStartTs') or 0.0) > window_start_ts:
            head_covered = False
        tail_covered = end_covered_by_watermark and (
            last_seq >= meta_last_seq
            or float(ordered[-1].get('taskStartTs') or 0.0) >= window_end_ts
        )
        if snapshot_captured_ts is not None and float(snapshot_captured_ts) < float(window_end_ts):
            tail_covered = False

    if not head_covered and 'head_not_covered' not in fail_reasons:
        fail_reasons.append('head_not_covered')
    if not tail_covered and 'tail_not_covered' not in fail_reasons:
        fail_reasons.append('tail_not_covered')

    hash_chain_valid = (not hash_mismatch_seqs) and (not chain_breaks) and (not duplicate_conflict_seqs) and meta_dup_conflicts == 0
    coverage_verified = (
        len(fail_reasons) == 0
        and hash_chain_valid
        and len(missing_seqs) == 0
        and head_covered
        and tail_covered
        and corrupt_dropped == 0
    )
    return {
        'hostScope': host_scope,
        'coverageVerified': coverage_verified,
        'coverageFailReasons': fail_reasons,
        'initialized': initialized,
        'collectorHealthy': collector_healthy,
        'collectorStartedAt': collector_started,
        'continuousSinceTs': cont_since,
        'lastHeartbeatTs': last_hb_ts,
        'watermarkTs': watermark_ts,
        'maxAllowedHeartbeatGapSec': max_allowed_gap,
        'maxObservedHeartbeatGapSec': float(meta.get('maxObservedHeartbeatGapSec') or 0.0),
        'hostOutagesInWindow': host_outages_in_window,
        'requiredSources': list(req_srcs),
        'missingOrLateSources': missing_or_late_sources,
        'sourceHeartbeatSummary': source_heartbeat_summary,
        'hashChainValid': hash_chain_valid,
        'headCovered': head_covered,
        'tailCovered': tail_covered,
        'firstArchivedSeq': first_seq,
        'lastArchivedSeq': last_seq,
        'metaLastSeq': meta_last_seq,
        'totalMergedRecords': len(ordered),
        'inWindowRecordsCount': len(in_window),
        'duplicateSnapshotsMerged': duplicate_exact_count,
        'duplicateSeqConflictSeqs': duplicate_conflict_seqs[:16],
        'missingSeqCount': len(missing_seqs),
        'missingSeqSample': missing_seqs[:32],
        'hashMismatchSeqs': hash_mismatch_seqs[:16],
        'chainBreakSeqs': chain_breaks[:16],
        'evictedByAgeMaxSeq': evicted_age_max,
        'evictedByCapMaxSeq': evicted_cap_max,
        'corruptDroppedCount': corrupt_dropped,
        'recoveredMetaLagCount': int(meta.get('recoveredMetaLagCount') or 0),
        'recordsInWindow': in_window,
    }


def _is_delegated_rpc_mirror_pair(ra: dict, rb: dict) -> bool:
    """Detect when proxy watchdog logs its outer RPC caller record (delegatedRemote=True, category=fault-check-403)
    for the exact same single 10 MB measurement-host execution record, so one RPC transfer does not self-collide."""
    if not (bool(ra.get('delegatedRemote')) ^ bool(rb.get('delegatedRemote'))):
        return False
    caller = ra if ra.get('delegatedRemote') else rb
    worker = rb if ra.get('delegatedRemote') else ra
    if caller.get('hostScope') != 'proxy' or worker.get('hostScope') != 'measurement':
        return False
    if caller.get('anonEndpoint') != worker.get('anonEndpoint'):
        return False
    if caller.get('category') not in ('fault-check-403', 'watchdog-proxy-verify'):
        return False
    if worker.get('category') != 'fault-check-403':
        return False
    cs, ce = float(caller.get('taskStartTs') or 0.0), float(caller.get('taskEndTs') or 0.0)
    ws, we = float(worker.get('downloadStartTs') or 0.0), float(worker.get('downloadEndTs') or 0.0)
    return (cs - 1.0) <= ws and we <= (ce + 1.0)


def _classify_overlap_policy(ra: dict, rb: dict, handled_by_abort: bool) -> str:
    ca, cb = str(ra.get('category') or ''), str(rb.get('category') or '')
    cats = {ca, cb}
    if 'controlled-probe' in cats:
        return 'controlled_probe_preempted_by_priority' if handled_by_abort else 'mutex_violation_controlled_probe'
    if (ca in FAULT_PROTECTION_CATEGORIES and cb in MEASUREMENT_BACKGROUND_CATEGORIES) or (
        cb in FAULT_PROTECTION_CATEGORIES and ca in MEASUREMENT_BACKGROUND_CATEGORIES
    ):
        return 'fault_priority_allowed_preemption'
    if ca in FAULT_PROTECTION_CATEGORIES and cb in FAULT_PROTECTION_CATEGORIES:
        return 'concurrent_fault_checks'
    return 'mutex_violation_background_tasks'


def audit_cross_ledger_overlaps(
    records: list[dict],
    coverage_reports: list[dict],
    required_host_scopes: tuple[str, ...] = ('measurement', 'proxy'),
) -> dict:
    """Audit ALL physical wire-download interval intersections across the shared mobile broadband exit
    (including proxy watchdog-direct / watchdog-retry / watchdog-backup vs measurement nsb-scan / hk-watch / retest,
    fault-check-403, and controlled-probe), explicitly separating:
    1) Policy permission (fault-priority allowed not to wait) vs actual physical bandwidth contention;
    2) Preempted/aborted brief intersections vs unmitigated full-duration bandwidth contention;
    3) Missing/unverified host coverage (state unknown -> NEVER allowed to claim zero overlap).
    """
    present_scopes = {str(c.get('hostScope') or '') for c in (coverage_reports or []) if isinstance(c, dict)}
    missing_scopes = [sc for sc in required_host_scopes if sc not in present_scopes]
    all_cov_ok = (
        bool(coverage_reports)
        and len(missing_scopes) == 0
        and all(isinstance(c, dict) and bool(c.get('coverageVerified')) for c in coverage_reports)
    )

    dl_items = [
        r for r in (records or [])
        if isinstance(r, dict) and r.get('downloadStartTs') is not None and r.get('downloadEndTs') is not None
    ]
    # Deduplicate identical (hostScope, seq) records in case caller passed overlapping snapshots directly
    unique_dl: list[dict] = []
    seen_keys: set[tuple[str, int, str]] = set()
    for r in dl_items:
        k = (str(r.get('hostScope') or ''), int(r.get('seq') or 0), str(r.get('recordHash') or ''))
        if k[1] > 0 and k in seen_keys:
            continue
        if k[1] > 0:
            seen_keys.add(k)
        unique_dl.append(r)

    unique_dl.sort(key=lambda r: (float(r['downloadStartTs']), float(r['downloadEndTs']), str(r.get('hostScope') or ''), int(r.get('seq') or 0)))

    # If a proxy delegatedRemote RPC wrapper has its matching measurement executor record present,
    # exclude the wrapper from wire-pair scanning so the single 10 MB transfer is counted once via its executor record.
    suppressed_rpc_wrappers: set[int] = set()
    for idx_a, ra in enumerate(unique_dl):
        if not ra.get('delegatedRemote'):
            continue
        for rb in unique_dl:
            if ra is not rb and _is_delegated_rpc_mirror_pair(ra, rb):
                suppressed_rpc_wrappers.add(idx_a)
                break

    wire_items = [r for idx, r in enumerate(unique_dl) if idx not in suppressed_rpc_wrappers]

    download_overlaps = []
    abort_statuses = ('preempted', 'aborted_conflict', 'aborted_untrusted_state', 'invalidated_overlap', 'invalidated_untrusted_state')
    for i in range(len(wire_items)):
        ra = wire_items[i]
        sa, ea = float(ra['downloadStartTs']), float(ra['downloadEndTs'])
        for j in range(i + 1, len(wire_items)):
            rb = wire_items[j]
            sb, eb = float(rb['downloadStartTs']), float(rb['downloadEndTs'])
            if sb >= ea:
                break
            ov = min(ea, eb) - max(sa, sb)
            if ov > 0.0:
                cross_dev = (str(ra.get('hostScope') or '') != str(rb.get('hostScope') or ''))
                handled = (
                    bool(ra.get('preempted'))
                    or bool(rb.get('preempted'))
                    or ra.get('status') in abort_statuses
                    or rb.get('status') in abort_statuses
                )
                p_class = _classify_overlap_policy(ra, rb, handled)
                download_overlaps.append({
                    'seqA': ra.get('seq'), 'scopeA': ra.get('hostScope'), 'catA': ra.get('category'),
                    'statusA': ra.get('status'), 'dlStartA': sa, 'dlEndA': ea,
                    'seqB': rb.get('seq'), 'scopeB': rb.get('hostScope'), 'catB': rb.get('category'),
                    'statusB': rb.get('status'), 'dlStartB': sb, 'dlEndB': eb,
                    'overlapSec': round(ov, 4),
                    'crossDevice': cross_dev,
                    'sharedExitBandwidthContention': True,
                    'policyClass': p_class,
                    'faultPriorityPermittedByPolicy': (p_class in ('fault_priority_allowed_preemption', 'controlled_probe_preempted_by_priority')),
                    'handledByPreemptOrAbort': handled,
                    'unmitigatedBandwidthContention': not handled,
                })

    unmitigated_overlaps = [x for x in download_overlaps if x['unmitigatedBandwidthContention']]
    cross_device_overlaps = [x for x in download_overlaps if x['crossDevice']]
    policy_fault_overlaps = [x for x in download_overlaps if x['policyClass'] == 'fault_priority_allowed_preemption']
    mutex_violation_overlaps = [x for x in download_overlaps if x['policyClass'].startswith('mutex_violation')]
    total_overlap_sec = round(sum(float(x['overlapSec']) for x in download_overlaps), 4)

    task_items = [
        r for idx, r in enumerate(records or [])
        if isinstance(r, dict) and not r.get('delegatedRemote')
    ]
    task_items.sort(key=lambda r: (float(r.get('taskStartTs') or 0.0), float(r.get('taskEndTs') or 0.0)))
    task_overlaps_count = 0
    for i in range(len(task_items)):
        ra = task_items[i]
        sa, ea = float(ra.get('taskStartTs') or 0.0), float(ra.get('taskEndTs') or 0.0)
        for j in range(i + 1, len(task_items)):
            rb = task_items[j]
            sb, eb = float(rb.get('taskStartTs') or 0.0), float(rb.get('taskEndTs') or 0.0)
            if sb >= ea:
                break
            if min(ea, eb) - max(sa, sb) > 0.0:
                task_overlaps_count += 1

    if not all_cov_ok:
        verdict = 'insufficient_coverage_cannot_claim_zero_overlap'
    elif len(download_overlaps) == 0:
        verdict = 'zero_actual_download_overlap_verified'
    elif len(unmitigated_overlaps) == 0:
        verdict = 'preempted_or_aborted_intersection_only_bandwidth_contended_briefly'
    else:
        verdict = 'actual_bandwidth_contention_detected'

    return {
        'allCoverageVerified': all_cov_ok,
        'requiredHostScopes': list(required_host_scopes),
        'missingHostScopes': missing_scopes,
        'zeroOverlapClaimAllowed': all_cov_ok and len(download_overlaps) == 0,
        'zeroActualOverlapClaimAllowed': all_cov_ok and len(download_overlaps) == 0,
        'zeroUnhandledOverlapClaimAllowed': all_cov_ok and len(unmitigated_overlaps) == 0,
        'zeroMutexViolationClaimAllowed': all_cov_ok and len(mutex_violation_overlaps) == 0,
        'verdict': verdict,
        'actualDownloadOverlapsTotal': len(download_overlaps),
        'totalOverlapSeconds': total_overlap_sec,
        'crossDeviceOverlapsCount': len(cross_device_overlaps),
        'sameDeviceOverlapsCount': len(download_overlaps) - len(cross_device_overlaps),
        'policyPermittedFaultContentionCount': len(policy_fault_overlaps),
        'unhandledDownloadOverlapsCount': len(unmitigated_overlaps),
        'unmitigatedBandwidthContentionCount': len(unmitigated_overlaps),
        'preemptedOrAbortedOverlapsCount': len(download_overlaps) - len(unmitigated_overlaps),
        'mutexViolationOverlapsCount': len(mutex_violation_overlaps),
        'taskEnvelopeOverlapsCount': task_overlaps_count,
        'downloadOverlaps': download_overlaps,
    }


def set_watchdog_active(lease_dir: Path, pass_id: str, ttl: float = 90.0, now: float | None = None) -> None:
    assert_not_production_path(lease_dir, op='set_watchdog_active')
    ts = time.time() if now is None else now
    prev = _read_json(lease_dir / WATCHDOG_ACTIVE_FILE) or {}
    _atomic_json(lease_dir / WATCHDOG_ACTIVE_FILE, {
        'role': 'watchdog',
        'active': True,
        'passId': pass_id,
        'pid': os.getpid(),
        'startedAt': round(ts, 3),
        'lastFinishedAt': prev.get('lastFinishedAt'),
        'expiresAt': round(ts + ttl, 3),
    })


def clear_watchdog_active(lease_dir: Path, pass_id: str | None = None, now: float | None = None) -> None:
    assert_not_production_path(lease_dir, op='clear_watchdog_active')
    ts = time.time() if now is None else now
    path = lease_dir / WATCHDOG_ACTIVE_FILE
    cur = _read_json(path)
    if pass_id is not None and cur and cur.get('passId') not in (None, '', pass_id):
        return
    _atomic_json(path, {
        'role': 'watchdog',
        'active': False,
        'lastPassId': pass_id or (cur or {}).get('passId'),
        'lastStartedAt': (cur or {}).get('startedAt'),
        'lastFinishedAt': round(ts, 3),
        'expiresAt': 0.0,
    })


def is_watchdog_active(lease_dir: Path, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    doc = _read_json(lease_dir / WATCHDOG_ACTIVE_FILE)
    if not doc or not doc.get('active'):
        return False
    return float(doc.get('expiresAt') or 0.0) > ts


def record_transfer_window(lease_dir: Path, role: str, start_ts: float, end_ts: float) -> None:
    assert_not_production_path(lease_dir, op='record_transfer_window')
    if end_ts < start_ts:
        end_ts = start_ts
    path = lease_dir / WINDOWS_FILE
    with _arbitrator_lock(lease_dir):
        existing = _read_json(path)
        items = list((existing or {}).get('windows') or [])
        cutoff = end_ts - WINDOWS_RETENTION_SEC
        items = [w for w in items if float(w.get('end', 0)) >= cutoff]
        items.append({'role': role, 'start': float(start_ts), 'end': float(end_ts)})
        if len(items) > MAX_WINDOWS:
            items = items[-MAX_WINDOWS:]
        _atomic_json(path, {'protocol': LEASE_PROTOCOL_VERSION, 'windows': items})


def window_overlapped(lease_dir: Path, role: str, start_ts: float, end_ts: float) -> bool:
    doc = _read_json(lease_dir / WINDOWS_FILE)
    if not doc:
        return False
    conflicts = set(CONFLICTS_FOR.get(role, ()))
    if not conflicts:
        conflicts = {'nsb-scan', 'hk-watch', 'retest', 'fault-check'} - {role}
    for w in doc.get('windows') or []:
        if w.get('role') not in conflicts:
            continue
        ws, we = float(w.get('start', 0)), float(w.get('end', 0))
        if ws <= float(end_ts) and we >= float(start_ts) and min(we, float(end_ts)) - max(ws, float(start_ts)) >= 0:
            return True
    return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            chunk = f.read(131072)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_component_parity(
    runtime_dir: Path,
    entrypoints: tuple[str, ...] = ACTIVE_GO_ENTRYPOINTS,
    check_exec: bool = True,
    expected_protocol: int | None = LEASE_PROTOCOL_VERSION,
) -> dict:
    """Verify all active Go entrypoints exist, share one identical SHA-256, and speak the expected lease protocol."""
    digests = {}
    protocols = {}
    missing = []
    errors = []
    for name in entrypoints:
        p = runtime_dir / name
        if not p.is_file():
            missing.append(name)
            continue
        digests[name] = sha256_file(p)
        if check_exec:
            try:
                proc = subprocess.run([str(p), '--protocol-info'], capture_output=True, text=True, timeout=5)
                if proc.returncode == 0 and proc.stdout.strip():
                    info = json.loads(proc.stdout)
                    protocols[name] = int(info.get('leaseProtocol') or 0)
                else:
                    protocols[name] = 0
            except (OSError, subprocess.SubprocessError, ValueError):
                protocols[name] = 0

    if missing:
        errors.append(f'missing_entrypoints:{",".join(missing)}')
    unique_shas = sorted(set(digests.values()))
    if len(unique_shas) > 1:
        errors.append(f'binary_sha256_skew:{len(unique_shas)}_distinct_versions')
    if check_exec and expected_protocol is not None:
        bad_proto = [k for k, v in protocols.items() if v != expected_protocol]
        if bad_proto:
            errors.append(f'protocol_mismatch:{",".join(bad_proto)}')

    return {
        'ok': not errors and len(digests) == len(entrypoints),
        'expectedProtocol': expected_protocol,
        'unifiedSha256': unique_shas[0] if len(unique_shas) == 1 else None,
        'digests': digests,
        'protocols': protocols,
        'missing': missing,
        'errors': errors,
    }


def _inspect_ledger_state_artifacts(state_dir: Path, artifact_names: tuple[str, ...]) -> list[dict]:
    inspected: list[dict] = []
    for fname in artifact_names:
        fpath = state_dir / fname
        if not fpath.is_file():
            continue
        raw = fpath.read_bytes()
        st = fpath.stat()
        info: dict = {
            'file': fname,
            'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest(),
            'mtime': round(st.st_mtime, 3),
        }
        if fname == LEDGER_FILE:
            lines = [ln for ln in raw.decode('utf-8', errors='replace').splitlines() if ln.strip()]
            info['recordsCount'] = len(lines)
        elif fname == LEDGER_META_FILE:
            try:
                mdoc = json.loads(raw.decode('utf-8'))
                if isinstance(mdoc, dict):
                    info['lastSeq'] = int(mdoc.get('lastSeq') or 0)
            except Exception:
                info['lastSeq'] = -1
        elif fname == WINDOWS_FILE:
            try:
                wdoc = json.loads(raw.decode('utf-8'))
                info['windowsCount'] = len((wdoc if isinstance(wdoc, dict) else {}).get('windows') or [])
            except Exception:
                info['windowsCount'] = -1
        inspected.append(info)
    return inspected


def _normalize_expected_artifacts(
    expected_artifacts: dict | list[dict] | None,
    verify_known_proxy_residue: bool,
) -> dict[str, dict] | None:
    if verify_known_proxy_residue:
        return {k: dict(v) for k, v in KNOWN_PROXY_TEST_RESIDUE_20261230.items()}
    if expected_artifacts is None:
        return None
    if isinstance(expected_artifacts, list):
        return {
            str(item['file']): dict(item)
            for item in expected_artifacts
            if isinstance(item, dict) and item.get('file')
        }
    if isinstance(expected_artifacts, dict):
        if isinstance(expected_artifacts.get('inspectedArtifacts'), list):
            return {
                str(item['file']): dict(item)
                for item in expected_artifacts['inspectedArtifacts']
                if isinstance(item, dict) and item.get('file')
            }
        return {str(k): dict(v) for k, v in expected_artifacts.items() if isinstance(v, dict)}
    raise QuarantinePreconditionError('invalid_expected_artifacts_specification')


def _verify_quarantine_preconditions_locked(
    live_inspected: list[dict],
    expected_map: dict[str, dict] | None,
) -> None:
    live_by_name = {item['file']: item for item in live_inspected}
    if not live_by_name:
        raise QuarantinePreconditionError('no_residual_artifacts_found_in_state_dir')

    # Never allow re-quarantining an already-clean Genesis ledger (prevents 0-byte backup overwrite or spurious re-init)
    ledger_info = live_by_name.get(LEDGER_FILE)
    meta_info = live_by_name.get(LEDGER_META_FILE)
    win_info = live_by_name.get(WINDOWS_FILE)
    if (
        expected_map is None
        and ledger_info is not None
        and ledger_info.get('bytes') == 0
        and ledger_info.get('recordsCount', 0) == 0
        and (meta_info is None or meta_info.get('lastSeq', 0) == 0)
        and (win_info is None or win_info.get('windowsCount', 0) == 0)
        and LEDGER_ANOMALY_FILE not in live_by_name
    ):
        raise QuarantinePreconditionError('state_dir_already_clean_genesis_refusing_repeat_quarantine')

    if expected_map is not None:
        unexpected = sorted(set(live_by_name.keys()) - set(expected_map.keys()))
        missing = sorted(set(expected_map.keys()) - set(live_by_name.keys()))
        if missing or unexpected:
            raise QuarantinePreconditionError(
                f'artifact_set_changed_under_lock:missing={missing},unexpected={unexpected}'
            )
        for fname, exp in expected_map.items():
            act = live_by_name[fname]
            if exp.get('sha256') and act['sha256'] != str(exp['sha256']):
                raise QuarantinePreconditionError(
                    f'sha256_mismatch_under_lock:{fname}:actual={act["sha256"]}!=expected={exp["sha256"]}'
                )
            if exp.get('bytes') is not None and int(act['bytes']) != int(exp['bytes']):
                raise QuarantinePreconditionError(
                    f'bytes_mismatch_under_lock:{fname}:actual={act["bytes"]}!=expected={exp["bytes"]}'
                )
            if exp.get('recordsCount') is not None and int(act.get('recordsCount', -1)) != int(exp['recordsCount']):
                raise QuarantinePreconditionError(
                    f'records_count_mismatch_under_lock:{fname}:actual={act.get("recordsCount")}!=expected={exp["recordsCount"]}'
                )
            if exp.get('lastSeq') is not None and int(act.get('lastSeq', -1)) != int(exp['lastSeq']):
                raise QuarantinePreconditionError(
                    f'last_seq_mismatch_under_lock:{fname}:actual={act.get("lastSeq")}!=expected={exp["lastSeq"]}'
                )
            if exp.get('windowsCount') is not None and int(act.get('windowsCount', -1)) != int(exp['windowsCount']):
                raise QuarantinePreconditionError(
                    f'windows_count_mismatch_under_lock:{fname}:actual={act.get("windowsCount")}!=expected={exp["windowsCount"]}'
                )


def _write_staged_temp_bytes(target_dir: Path, prefix: str, data: bytes, mode: int = 0o644) -> Path:
    fd, tmp_str = tempfile.mkstemp(prefix=prefix, dir=target_dir)
    tmp_path = Path(tmp_str)
    try:
        with os.fdopen(fd, 'wb') as wf:
            if data:
                wf.write(data)
            wf.flush()
            os.fsync(wf.fileno())
        os.chmod(tmp_path, mode)
        _sync_parent_owner(tmp_path, target_dir)
        return tmp_path
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def quarantine_and_init_clean_ledger(
    state_dir: Path,
    quarantine_dir: Path,
    *,
    host_scope: str = 'proxy',
    sources: tuple[str, ...] | list[str] = (),
    runtime_dir: Path | None = None,
    entrypoint_path: Path | None = None,
    expected_artifacts: dict | list[dict] | None = None,
    verify_known_proxy_residue: bool | None = None,
    reason: str = 'quarantine_pre_deployment_unit_test_residue',
    now_ts: float | None = None,
    dry_run: bool = False,
    lock_wait: float = 5.0,
) -> dict:
    """Atomically quarantine residual pre-deployment test ledger/window artifacts and initialize a clean
    Genesis production ledger under ONE continuous exclusive arbitrator lock:
    1. Refuses to overwrite any existing quarantine_dir (FileExistsError), enforcing strict 0700 permissions.
    2. Re-verifies expected SHA-256 digests, byte sizes, record count (21), and window count (18) AFTER
       acquiring LOCK_EX so post-dry-run mutations abort safely before touching any file.
       For host_scope='proxy', verifies the Round-3 audited 21-record / 18-window digests by default unless
       explicit expected_artifacts are supplied or verify_known_proxy_residue=False is explicitly set.
    3. Copies, fsyncs, re-hashes ALL residual files and persists QUARANTINE_MANIFEST.json + stages all
       Genesis temp files BEFORE replacing or deleting a single production file.
    4. Completes the entire Genesis cutover inside the SAME LOCK_EX critical section; if any interruption
       occurs mid-cutover, automatically rolls back state_dir from the verified backup before releasing LOCK_EX.
    """
    ts = round(time.time() if now_ts is None else float(now_ts), 3)
    artifact_names = (
        LEDGER_FILE,
        LEDGER_META_FILE,
        WINDOWS_FILE,
        LEDGER_ANOMALY_FILE,
        WATCHDOG_ACTIVE_FILE,
    )
    state_resolved = state_dir.resolve(strict=False)
    quar_resolved = quarantine_dir.resolve(strict=False)
    if quar_resolved == state_resolved or state_resolved in quar_resolved.parents or quar_resolved in state_resolved.parents:
        raise ValueError(f'quarantine_dir_must_be_disjoint_from_state_dir:{quarantine_dir}')
    if quarantine_dir.exists():
        raise FileExistsError(f'quarantine_dir_already_exists_refusing_overwrite:{quarantine_dir}')
    if not state_dir.is_dir():
        raise QuarantinePreconditionError(f'state_dir_does_not_exist:{state_dir}')

    use_known_proxy = (
        (host_scope == 'proxy' and expected_artifacts is None)
        if verify_known_proxy_residue is None
        else bool(verify_known_proxy_residue)
    )
    dry_cache_key = (state_resolved.as_posix(), quar_resolved.as_posix())
    effective_expected = expected_artifacts
    if effective_expected is None and not use_known_proxy and not dry_run and dry_cache_key in _LAST_DRY_RUN_SNAPSHOTS:
        effective_expected = _LAST_DRY_RUN_SNAPSHOTS[dry_cache_key]
    expected_map = _normalize_expected_artifacts(effective_expected, use_known_proxy)

    if dry_run:
        inspected = _inspect_ledger_state_artifacts(state_dir, artifact_names)
        _verify_quarantine_preconditions_locked(inspected, expected_map)
        _LAST_DRY_RUN_SNAPSHOTS[dry_cache_key] = [dict(x) for x in inspected]
        return {
            'dryRun': True,
            'mutated': False,
            'hostScope': host_scope,
            'stateDir': str(state_dir),
            'quarantineDir': str(quarantine_dir),
            'quarantineDirAlreadyExists': False,
            'preconditionsVerified': expected_map is not None,
            'inspectedArtifacts': inspected,
        }

    assert_not_production_path(state_dir, op='quarantine_and_init_clean_ledger')
    assert_not_production_path(quarantine_dir, op='quarantine_and_init_clean_ledger')

    with _arbitrator_lock(state_dir, max_wait=lock_wait):
        if quarantine_dir.exists():
            raise FileExistsError(f'quarantine_dir_already_exists_refusing_overwrite:{quarantine_dir}')

        # Phase 1: Under LOCK_EX, re-inspect all source artifacts and enforce exact SHA-256/record/window preconditions
        live_inspected = _inspect_ledger_state_artifacts(state_dir, artifact_names)
        _verify_quarantine_preconditions_locked(live_inspected, expected_map)

        src_list = tuple(sources) if sources else REQUIRED_SOURCES_BY_SCOPE.get(host_scope, ())
        genesis_meta = _default_ledger_meta(host_scope)
        genesis_meta['initialized'] = True
        genesis_meta['collectorStartedAt'] = ts
        genesis_meta['continuousSinceTs'] = ts
        genesis_meta['lastHeartbeatTs'] = ts
        genesis_meta['watermarkTs'] = ts
        genesis_meta['heartbeatCount'] = 1
        all_ep_ok = True
        for sk in src_list:
            ep_ok, ep_sha, ep_name = verify_source_entrypoint(
                host_scope,
                str(sk),
                runtime_dir=runtime_dir,
                entrypoint_path=entrypoint_path,
            )
            if not ep_ok:
                all_ep_ok = False
            _update_source_meta(
                genesis_meta,
                str(sk),
                ts,
                ts,
                inc_record=False,
                entrypoint_verified=ep_ok,
                entrypoint_sha=ep_sha,
                entrypoint_name=ep_name,
            )
        if not all_ep_ok:
            raise QuarantinePreconditionError('genesis_entrypoint_verification_failed')
        genesis_meta['collectorHealthy'] = True
        persist_genesis_meta = {
            k: v for k, v in genesis_meta.items()
            if k not in ('metaFileExists', 'ledgerFileExists', 'anomalySidecar')
        }

        # Phase 2: Create strict 0700 quarantine_dir (exist_ok=False) and copy + fsync + verify ALL files
        #          WITHOUT deleting or modifying any file in state_dir!
        if not quarantine_dir.parent.is_dir():
            quarantine_dir.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.mkdir(quarantine_dir, 0o700)
        os.chmod(quarantine_dir, 0o700)

        staged_tmps: list[Path] = []
        quarantined_files: list[dict] = []
        try:
            for item in live_inspected:
                fname = item['file']
                src = state_dir / fname
                dst = quarantine_dir / fname
                shutil.copy2(src, dst)
                os.chmod(dst, 0o600)
                with dst.open('rb') as df:
                    os.fsync(df.fileno())
                dst_sha = sha256_file(dst)
                dst_size = dst.stat().st_size
                if dst_sha != item['sha256'] or dst_size != item['bytes']:
                    raise RuntimeError(
                        f'quarantine_copy_verification_failed:{fname}:{dst_sha}!={item["sha256"]}'
                    )
                q_entry = {'file': fname, 'bytes': dst_size, 'sha256': dst_sha}
                if 'recordsCount' in item:
                    q_entry['recordsCount'] = item['recordsCount']
                if 'windowsCount' in item:
                    q_entry['windowsCount'] = item['windowsCount']
                quarantined_files.append(q_entry)

            manifest_doc = {
                'schema': 2,
                'quarantinedAtTs': ts,
                'reason': reason,
                'hostScope': host_scope,
                'preconditionsVerified': expected_map is not None,
                'sourceStateDir': str(state_dir),
                'quarantineDir': str(quarantine_dir),
                'files': quarantined_files,
            }
            manifest_bytes = (json.dumps(manifest_doc, indent=2) + '\n').encode('utf-8')
            tmp_manifest = _write_staged_temp_bytes(quarantine_dir, '.quarantine-manifest.', manifest_bytes, mode=0o600)
            os.replace(tmp_manifest, quarantine_dir / 'QUARANTINE_MANIFEST.json')
            os.chmod(quarantine_dir, 0o700)
            _fsync_dir(quarantine_dir)
            if (quarantine_dir.stat().st_mode & 0o777) != 0o700:
                raise RuntimeError(f'quarantine_dir_mode_not_0700:{oct(quarantine_dir.stat().st_mode & 0o777)}')

            # Phase 3: Stage & fsync ALL Genesis files in state_dir BEFORE modifying any live file
            tmp_ledger = _write_staged_temp_bytes(state_dir, '.genesis-ledger.', b'', mode=0o644)
            staged_tmps.append(tmp_ledger)

            win_bytes = json.dumps({'protocol': LEASE_PROTOCOL_VERSION, 'windows': []}, separators=(',', ':')).encode('utf-8')
            tmp_windows = _write_staged_temp_bytes(state_dir, '.genesis-windows.', win_bytes, mode=0o644)
            staged_tmps.append(tmp_windows)

            tmp_beacon: Path | None = None
            if host_scope == 'proxy':
                beacon_bytes = json.dumps({
                    'role': 'watchdog',
                    'active': False,
                    'lastPassId': 'genesis-init',
                    'lastStartedAt': None,
                    'lastFinishedAt': ts,
                    'expiresAt': 0.0,
                }, separators=(',', ':')).encode('utf-8')
                tmp_beacon = _write_staged_temp_bytes(state_dir, '.genesis-beacon.', beacon_bytes, mode=0o644)
                staged_tmps.append(tmp_beacon)

            meta_bytes = json.dumps(persist_genesis_meta, separators=(',', ':')).encode('utf-8')
            tmp_meta = _write_staged_temp_bytes(state_dir, '.genesis-meta.', meta_bytes, mode=0o644)
            staged_tmps.append(tmp_meta)
        except BaseException:
            for tp in staged_tmps:
                with suppress(OSError):
                    tp.unlink(missing_ok=True)
            shutil.rmtree(quarantine_dir, ignore_errors=True)
            raise

        # Phase 4: Atomic production cutover under the SAME LOCK_EX with full automatic rollback on interruption
        try:
            os.replace(tmp_ledger, state_dir / LEDGER_FILE)
            os.replace(tmp_windows, state_dir / WINDOWS_FILE)
            if tmp_beacon is not None:
                os.replace(tmp_beacon, state_dir / WATCHDOG_ACTIVE_FILE)
            elif (state_dir / WATCHDOG_ACTIVE_FILE).exists():
                (state_dir / WATCHDOG_ACTIVE_FILE).unlink()
            if (state_dir / LEDGER_ANOMALY_FILE).exists():
                (state_dir / LEDGER_ANOMALY_FILE).unlink()
            os.replace(tmp_meta, state_dir / LEDGER_META_FILE)
            _fsync_dir(state_dir)
        except BaseException:
            for tp in staged_tmps:
                with suppress(OSError):
                    tp.unlink(missing_ok=True)
            rollback_complete = True
            try:
                for fname in artifact_names:
                    q_src = quarantine_dir / fname
                    s_dst = state_dir / fname
                    if q_src.is_file():
                        rb_tmp = _write_staged_temp_bytes(state_dir, f'.rollback-{fname}.', q_src.read_bytes(), mode=0o644)
                        os.replace(rb_tmp, s_dst)
                    else:
                        with suppress(OSError):
                            s_dst.unlink(missing_ok=True)
                _fsync_dir(state_dir)
                for q_item in quarantined_files:
                    restored_p = state_dir / q_item['file']
                    if not restored_p.is_file() or sha256_file(restored_p) != q_item['sha256']:
                        rollback_complete = False
                        break
            except BaseException:
                rollback_complete = False
            if rollback_complete:
                shutil.rmtree(quarantine_dir, ignore_errors=True)
            raise

        _LAST_DRY_RUN_SNAPSHOTS.pop(dry_cache_key, None)
        fresh_meta = read_ledger_meta(state_dir, host_scope=host_scope)

    return {
        'dryRun': False,
        'mutated': True,
        'hostScope': host_scope,
        'quarantineDirModeOctal': oct(quarantine_dir.stat().st_mode & 0o777),
        'preconditionsVerified': expected_map is not None,
        'quarantineManifestPath': str(quarantine_dir / 'QUARANTINE_MANIFEST.json'),
        'quarantinedFiles': quarantined_files,
        'genesisMeta': {
            'schema': fresh_meta.get('schema'),
            'initialized': fresh_meta.get('initialized'),
            'collectorHealthy': fresh_meta.get('collectorHealthy'),
            'lastSeq': fresh_meta.get('lastSeq'),
            'lastHash': fresh_meta.get('lastHash'),
            'collectorStartedAt': fresh_meta.get('collectorStartedAt'),
            'continuousSinceTs': fresh_meta.get('continuousSinceTs'),
            'lastHeartbeatTs': fresh_meta.get('lastHeartbeatTs'),
            'watermarkTs': fresh_meta.get('watermarkTs'),
            'maxAllowedHeartbeatGapSec': fresh_meta.get('maxAllowedHeartbeatGapSec'),
            'sources': list((fresh_meta.get('sources') or {}).keys()),
        },
    }


def _cli_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description='CFData shared busy arbitrator & unified download ledger helper')
    ap.add_argument('--quarantine-and-init', action='store_true', help='Quarantine residual test ledger and init Genesis')
    ap.add_argument('--touch-heartbeat', action='store_true', help='Touch download-independent source heartbeat')
    ap.add_argument('--state-dir', type=Path, default=None, help='Target ledger/lease directory')
    ap.add_argument('--quarantine-dir', type=Path, default=None, help='Backup quarantine destination directory')
    ap.add_argument('--host-scope', type=str, default='proxy', choices=('proxy', 'measurement', 'client-controlled'))
    ap.add_argument('--source', action='append', default=[], help='Source name (repeatable)')
    ap.add_argument('--runtime-dir', type=Path, default=None)
    ap.add_argument('--entrypoint-path', type=Path, default=None)
    ap.add_argument('--verify-round3-proxy-residue', action='store_true', default=None,
                    help='Require exact match with Round-3 audited 21-record / 18-window SHA-256 digests under lock (default on proxy)')
    ap.add_argument('--skip-round3-proxy-residue-check', action='store_true',
                    help='Explicitly opt out of built-in Round-3 proxy residue SHA-256 check (for custom non-Round-3 directories)')
    ap.add_argument('--expected-dry-run-json', type=Path, default=None,
                    help='Path to saved --dry-run JSON output to re-verify under lock before cutover')
    ap.add_argument('--reason', type=str, default='quarantine_pre_deployment_unit_test_residue')
    ap.add_argument('--dry-run', action='store_true')
    ns = ap.parse_args(argv)

    if ns.quarantine_and_init:
        if ns.state_dir is None or ns.quarantine_dir is None:
            sys.stderr.write('error: --quarantine-and-init requires --state-dir and --quarantine-dir\n')
            return 2
        exp_doc = None
        if ns.expected_dry_run_json is not None:
            exp_doc = json.loads(ns.expected_dry_run_json.read_text(encoding='utf-8'))
        verify_known = (
            False
            if ns.skip_round3_proxy_residue_check
            else (True if ns.verify_round3_proxy_residue else None)
        )
        res = quarantine_and_init_clean_ledger(
            ns.state_dir,
            ns.quarantine_dir,
            host_scope=ns.host_scope,
            sources=tuple(ns.source),
            runtime_dir=ns.runtime_dir,
            entrypoint_path=ns.entrypoint_path,
            expected_artifacts=exp_doc,
            verify_known_proxy_residue=verify_known,
            reason=ns.reason,
            dry_run=ns.dry_run,
        )
        print(json.dumps(res, indent=2), flush=True)
        return 0

    if ns.touch_heartbeat:
        if ns.state_dir is None:
            sys.stderr.write('error: --touch-heartbeat requires --state-dir\n')
            return 2
        meta = init_or_touch_ledger_source(
            ns.state_dir,
            host_scope=ns.host_scope,
            sources=tuple(ns.source),
            runtime_dir=ns.runtime_dir,
            entrypoint_path=ns.entrypoint_path,
        )
        print(json.dumps(meta, indent=2), flush=True)
        return 0

    ap.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(_cli_main())
