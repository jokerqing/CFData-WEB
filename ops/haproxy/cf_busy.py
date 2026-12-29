"""Shared cross-process busy arbitration, 40ms fault-check preemption, component parity verification,
and download window overlap tracking (Protocol v2)."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

LEASE_PROTOCOL_VERSION = 2
DEFAULT_LEASE_DIR = Path('/opt/cfdata/runtime/.cfdata-leases')
WINDOWS_FILE = 'recent-windows.json'
FAULT_PRIORITY_FILE = 'fault-priority.json'
UPGRADE_PENDING_FILE = 'upgrade-pending.json'
ARBITRATOR_LOCK_FILE = '.arbitrator.lock'
MAX_WINDOWS = 96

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

# Higher priority tasks check only equal/higher-priority or active conflicting transfer tasks.
CONFLICTS_FOR = {
    'fault-check': (),
    'retest': ('fault-check', 'nsb-scan', 'hk-watch'),
    'hk-watch': ('fault-check', 'retest', 'nsb-scan'),
    'nsb-scan': ('fault-check',),
}


def _sync_parent_owner(path: Path, parent: Path) -> None:
    try:
        if hasattr(os, 'geteuid') and os.geteuid() == 0 and parent.exists():
            st = parent.stat()
            os.chown(path, st.st_uid, st.st_gid)
    except OSError:
        pass


def _ensure_dir(lease_dir: Path) -> None:
    lease_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
    try:
        os.chmod(lease_dir, 0o755)
    except OSError:
        pass
    _sync_parent_owner(lease_dir, lease_dir.parent)


@contextmanager
def _arbitrator_lock(lease_dir: Path, stale_ttl: float = 5.0, max_wait: float = 2.0):
    """Portable atomic O_CREAT|O_EXCL lock shared identically with Go withExclusiveLockFile."""
    _ensure_dir(lease_dir)
    lock_path = lease_dir / ARBITRATOR_LOCK_FILE
    deadline = time.time() + max_wait
    acquired = False
    while time.time() < deadline:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            try:
                os.write(fd, f'{os.getpid()}\n'.encode('ascii'))
            finally:
                os.close(fd)
            _sync_parent_owner(lock_path, lease_dir.parent)
            acquired = True
            break
        except FileExistsError:
            try:
                if time.time() - lock_path.stat().st_mtime > stale_ttl:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.008)
        except OSError:
            break
    try:
        yield
    finally:
        if acquired:
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _atomic_json(path: Path, payload: dict) -> None:
    _ensure_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(payload, f, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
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
def acquire_lease(lease_dir: Path, role: str, ttl: float = 35.0, now: float | None = None):
    ts = time.time() if now is None else now
    lease_path = lease_dir / f'{role}.json'
    token = f'{os.getpid()}-{ts:.6f}'
    with _arbitrator_lock(lease_dir):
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
        with _arbitrator_lock(lease_dir):
            cur = _read_json(lease_path)
            if cur and cur.get('token') == token:
                try:
                    lease_path.unlink(missing_ok=True)
                except OSError:
                    pass


def record_transfer_window(lease_dir: Path, role: str, start_ts: float, end_ts: float) -> None:
    if end_ts < start_ts:
        end_ts = start_ts
    path = lease_dir / WINDOWS_FILE
    with _arbitrator_lock(lease_dir):
        existing = _read_json(path)
        items = list((existing or {}).get('windows') or [])
        cutoff = end_ts - 7200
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
