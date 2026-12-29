"""Shared cross-process busy arbitration, fault-check preemption, and download window overlap tracking."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import time

DEFAULT_LEASE_DIR = Path('/opt/cfdata/runtime/.cfdata-leases')
WINDOWS_FILE = 'recent-windows.json'
FAULT_PRIORITY_FILE = 'fault-priority.json'
MAX_WINDOWS = 96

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


def request_fault_priority(lease_dir: Path, ttl: float = 18.0, now: float | None = None) -> None:
    ts = time.time() if now is None else now
    _atomic_json(lease_dir / FAULT_PRIORITY_FILE, {
        'role': 'fault-check',
        'requestedAt': ts,
        'expiresAt': ts + ttl,
    })


def clear_fault_priority(lease_dir: Path) -> None:
    try:
        (lease_dir / FAULT_PRIORITY_FILE).unlink(missing_ok=True)
    except OSError:
        pass


def fault_priority_requested(lease_dir: Path, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    doc = _read_json(lease_dir / FAULT_PRIORITY_FILE)
    if not doc:
        return False
    return float(doc.get('expiresAt', 0)) > ts


def is_busy_for(lease_dir: Path, role: str, now: float | None = None) -> bool:
    ts = time.time() if now is None else now
    if role != 'fault-check' and fault_priority_requested(lease_dir, now=ts):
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
    _atomic_json(lease_path, {
        'role': role,
        'token': token,
        'startedAt': ts,
        'expiresAt': ts + ttl,
    })
    try:
        yield lease_path
    finally:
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
    existing = _read_json(path)
    items = list((existing or {}).get('windows') or [])
    cutoff = end_ts - 7200
    items = [w for w in items if float(w.get('end', 0)) >= cutoff]
    items.append({'role': role, 'start': float(start_ts), 'end': float(end_ts)})
    if len(items) > MAX_WINDOWS:
        items = items[-MAX_WINDOWS:]
    _atomic_json(path, {'windows': items})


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
