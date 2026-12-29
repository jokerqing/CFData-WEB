#!/usr/bin/env python3
"""Safe atomic multi-entrypoint upgrader and matched-version rollback tool for CFData-WEB measurement host.

Guarantees:
1. All 4 active Go entrypoints (cfdata, cfdata-retest, cfdata-hk-watch, cfdata-challenge) and all 4 libexec
   Python files are upgraded or rolled back as one matched unit (retired cfdata-trial is never re-enabled).
2. Waits for a safe quiescent window before touching active binaries/container, OR explicitly stops with
   SIGTERM so cfdata records cfdata-schedule-state.json ('interrupted') for deduplicated post-boot recovery.
3. Never blocks production 403 fault checks (cf-proxy-check) while waiting for a safe window.
4. Verifies post-install 4-binary SHA-256 and --protocol-info parity; rolls back automatically on mismatch.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import cf_busy

EX_TEMPFAIL = 75
RUNTIME_STATE_FILES = (
    'cfdata-proxy-quality.json',
    'cfdata-schedule.json',
    'cfdata-schedule-state.json',
    'scheduled-nsb-results.txt',
)
RETEST_STATE_FILES = (
    'active.json',
    'previous.json',
    'pending.json',
)


def _atomic_install_bytes(dest: Path, data: bytes, mode: int, uid: int = -1, gid: int = -1) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f'.{dest.name}.staging-{os.getpid()}'
    try:
        with tmp.open('wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if uid >= 0 and gid >= 0 and hasattr(os, 'geteuid') and os.geteuid() == 0:
            os.chown(tmp, uid, gid)
        os.replace(tmp, dest)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def pipeline_busy_reasons(runtime_dir: Path, retest_dir: Path, now: float | None = None) -> list[str]:
    ts = time.time() if now is None else now
    lease_dir = runtime_dir / '.cfdata-leases'
    reasons = []
    if cf_busy.fault_priority_requested(lease_dir, now=ts):
        reasons.append('fault_priority_active')
    for role in ('fault-check', 'nsb-scan', 'retest', 'hk-watch'):
        if cf_busy.lease_active(lease_dir, role, now=ts):
            reasons.append(f'lease_active:{role}')
    sched_state = runtime_dir / 'cfdata-schedule-state.json'
    if sched_state.is_file():
        try:
            st = json.loads(sched_state.read_text(encoding='utf-8'))
            if st.get('status') == 'in_flight' and ts - float(st.get('updatedAt') or st.get('startedAt') or 0) < 2400:
                reasons.append(f"schedule_in_flight:{st.get('slotKey')}:{st.get('phase')}")
        except Exception:
            pass
    pending = retest_dir / 'pending.json'
    if pending.is_file():
        try:
            work = json.loads(pending.read_text(encoding='utf-8'))
            started = float(work.get('startedAt') or 0)
            if 0 < ts - started < 2100:
                reasons.append(f'retest_pending_generation:{int(started)}')
        except Exception:
            pass
    return reasons


def create_backup(runtime_dir: Path, libexec_dir: Path, retest_dir: Path, backup_dir: Path) -> dict:
    backup_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    (backup_dir / 'runtime').mkdir(mode=0o700, exist_ok=True)
    (backup_dir / 'libexec').mkdir(mode=0o700, exist_ok=True)
    (backup_dir / 'retest').mkdir(mode=0o700, exist_ok=True)

    manifest_lines = []
    for name in cf_busy.ACTIVE_GO_ENTRYPOINTS + RUNTIME_STATE_FILES:
        src = runtime_dir / name
        if src.is_file():
            dst = backup_dir / 'runtime' / name
            shutil.copy2(src, dst)
            manifest_lines.append(f'{cf_busy.sha256_file(dst)}  runtime/{name}')
    for name in cf_busy.ACTIVE_LIBEXEC_FILES:
        src = libexec_dir / name
        if src.is_file():
            dst = backup_dir / 'libexec' / name
            shutil.copy2(src, dst)
            manifest_lines.append(f'{cf_busy.sha256_file(dst)}  libexec/{name}')
    for name in RETEST_STATE_FILES:
        src = retest_dir / name
        if src.is_file():
            dst = backup_dir / 'retest' / name
            shutil.copy2(src, dst)
            manifest_lines.append(f'{cf_busy.sha256_file(dst)}  retest/{name}')

    manifest_text = '\n'.join(sorted(manifest_lines)) + ('\n' if manifest_lines else '')
    _atomic_install_bytes(backup_dir / 'MANIFEST.sha256', manifest_text.encode('utf-8'), 0o600)
    return {'backupDir': str(backup_dir), 'filesBackedUp': len(manifest_lines)}


def verify_backup_manifest(backup_dir: Path) -> None:
    mfile = backup_dir / 'MANIFEST.sha256'
    if not mfile.is_file():
        raise RuntimeError(f'missing MANIFEST.sha256 in {backup_dir}')
    for line in mfile.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line:
            continue
        expected_sha, rel = line.split(None, 1)
        target = backup_dir / rel.strip()
        if not target.is_file() or cf_busy.sha256_file(target) != expected_sha:
            raise RuntimeError(f'backup checksum mismatch for {rel}')


def default_container_hooks(container_name: str):
    def stop_fn():
        subprocess.run(['docker', 'stop', '--time', '8', container_name], check=True, capture_output=True, timeout=25)

    def start_fn():
        subprocess.run(['docker', 'start', container_name], check=True, capture_output=True, timeout=25)

    def restart_fn():
        subprocess.run(['docker', 'restart', '--time', '8', container_name], check=True, capture_output=True, timeout=30)

    return stop_fn, start_fn, restart_fn


def rollback_from_backup(
    backup_dir: Path,
    runtime_dir: Path,
    libexec_dir: Path,
    retest_dir: Path,
    restart_hook=None,
    check_exec: bool = True,
) -> dict:
    """Restore matched binary and libexec versions from backup without rolling back active generations
    or re-enabling the retired 3-night trial."""
    verify_backup_manifest(backup_dir)
    rt_uid, rt_gid = -1, -1
    ref = runtime_dir / 'cfdata'
    if ref.exists():
        st = ref.stat()
        rt_uid, rt_gid = st.st_uid, st.st_gid

    # Pick authoritative binary from backup; if legacy backup lacked cfdata-hk-watch or cfdata-challenge,
    # populate all 4 active entrypoints from the backup's cfdata binary so version skew cannot recur!
    primary_bak = backup_dir / 'runtime' / 'cfdata'
    if not primary_bak.is_file():
        raise RuntimeError('backup missing runtime/cfdata binary')
    primary_bytes = primary_bak.read_bytes()

    for name in cf_busy.ACTIVE_LIBEXEC_FILES:
        src = backup_dir / 'libexec' / name
        if src.is_file():
            mode = 0o755 if name == 'cfdata-export-haproxy' else 0o644
            _atomic_install_bytes(libexec_dir / name, src.read_bytes().replace(b'\r\n', b'\n'), mode)
        elif name == 'cf_busy.py':
            # Pre-v4.1 backup did not have cf_busy.py
            (libexec_dir / 'cf_busy.py').unlink(missing_ok=True)

    backed_up_shas = {
        cf_busy.sha256_file(backup_dir / 'runtime' / name)
        for name in cf_busy.ACTIVE_GO_ENTRYPOINTS
        if (backup_dir / 'runtime' / name).is_file()
    }
    for name in cf_busy.ACTIVE_GO_ENTRYPOINTS:
        # Always unify all 4 active entrypoints to primary_bak (runtime/cfdata) so rollback
        # strictly restores a matched version across Go binaries and backed-up libexec scripts.
        _atomic_install_bytes(runtime_dir / name, primary_bytes, 0o755, rt_uid, rt_gid)

    if restart_hook is not None:
        restart_hook()

    parity = cf_busy.verify_component_parity(
        runtime_dir, cf_busy.ACTIVE_GO_ENTRYPOINTS, check_exec=check_exec, expected_protocol=None
    )
    if not parity['ok']:
        raise RuntimeError(f"post-rollback parity check failed: {parity['errors']}")
    return {
        'ok': True,
        'rolledBackFrom': str(backup_dir),
        'unifiedSha256': parity['unifiedSha256'],
        'skewUnifiedOnRollback': len(backed_up_shas) > 1,
        'trialRestored': False,
    }


def upgrade_pipeline(
    binary_src: Path,
    libexec_src_dir: Path,
    runtime_dir: Path,
    libexec_dir: Path,
    retest_dir: Path,
    backup_dir: Path,
    max_wait_sec: float = 30.0,
    on_busy: str = 'abort',
    poll_sec: float = 0.25,
    stop_hook=None,
    start_hook=None,
    restart_hook=None,
    check_exec: bool = True,
) -> dict:
    if on_busy not in ('abort', 'interrupt-and-recover'):
        raise ValueError(f'unsupported on_busy policy: {on_busy}')
    if not binary_src.is_file():
        raise RuntimeError(f'missing candidate Go binary: {binary_src}')
    for name in cf_busy.ACTIVE_LIBEXEC_FILES:
        if not (libexec_src_dir / name).is_file():
            raise RuntimeError(f'missing candidate libexec script: {name}')

    if check_exec:
        proc = subprocess.run([str(binary_src), '--protocol-info'], capture_output=True, text=True, timeout=5)
        if proc.returncode != 0:
            raise RuntimeError('candidate binary failed --protocol-info preflight')
        info = json.loads(proc.stdout)
        if int(info.get('leaseProtocol') or 0) != cf_busy.LEASE_PROTOCOL_VERSION:
            raise RuntimeError(f"candidate binary protocol mismatch: {info.get('leaseProtocol')}")

    lease_dir = runtime_dir / '.cfdata-leases'
    upg_token = cf_busy.request_upgrade_window(lease_dir, ttl=max(15.0, max_wait_sec + 20.0))
    interrupted_inflight = False
    try:
        deadline = time.time() + max(0.0, max_wait_sec)
        reasons = pipeline_busy_reasons(runtime_dir, retest_dir)
        while reasons and time.time() < deadline:
            time.sleep(poll_sec)
            reasons = pipeline_busy_reasons(runtime_dir, retest_dir)

        if reasons:
            # Never interrupt an active production 403 fault check; wait briefly for it to finish.
            if any('fault' in r for r in reasons):
                fc_deadline = time.time() + 16.0
                while any('fault' in r for r in reasons) and time.time() < fc_deadline:
                    time.sleep(0.1)
                    reasons = pipeline_busy_reasons(runtime_dir, retest_dir)
            if reasons and on_busy == 'abort':
                return {
                    'ok': False,
                    'deferred': True,
                    'exitCode': EX_TEMPFAIL,
                    'busyReasons': reasons,
                }

        binfo = create_backup(runtime_dir, libexec_dir, retest_dir, backup_dir)
        verify_backup_manifest(backup_dir)
        rt_uid, rt_gid = -1, -1
        ref = runtime_dir / 'cfdata'
        if ref.exists():
            st = ref.stat()
            rt_uid, rt_gid = st.st_uid, st.st_gid
        elif runtime_dir.exists():
            st = runtime_dir.stat()
            rt_uid, rt_gid = st.st_uid, st.st_gid

        try:
            if reasons and on_busy == 'interrupt-and-recover' and stop_hook is not None:
                stop_hook()
                interrupted_inflight = True

            bin_bytes = binary_src.read_bytes()
            for name in cf_busy.ACTIVE_LIBEXEC_FILES:
                mode = 0o755 if name == 'cfdata-export-haproxy' else 0o644
                raw = (libexec_src_dir / name).read_bytes().replace(b'\r\n', b'\n')
                _atomic_install_bytes(libexec_dir / name, raw, mode)
            self_upgrader = libexec_src_dir / 'cfdata-safe-upgrade.py'
            if self_upgrader.is_file():
                _atomic_install_bytes(
                    libexec_dir / 'cfdata-safe-upgrade.py',
                    self_upgrader.read_bytes().replace(b'\r\n', b'\n'),
                    0o755,
                )

            for name in cf_busy.ACTIVE_GO_ENTRYPOINTS:
                _atomic_install_bytes(runtime_dir / name, bin_bytes, 0o755, rt_uid, rt_gid)

            cf_busy._ensure_dir(lease_dir)
            if rt_uid >= 0 and rt_gid >= 0 and hasattr(os, 'geteuid') and os.geteuid() == 0:
                try:
                    os.chown(lease_dir, rt_uid, rt_gid)
                except OSError:
                    pass

            parity = cf_busy.verify_component_parity(
                runtime_dir, cf_busy.ACTIVE_GO_ENTRYPOINTS,
                check_exec=check_exec, expected_protocol=cf_busy.LEASE_PROTOCOL_VERSION,
            )
            if not parity['ok']:
                raise RuntimeError(f"post-install parity check failed: {parity['errors']}")

            if interrupted_inflight and start_hook is not None:
                start_hook()
            elif restart_hook is not None:
                restart_hook()

            return {
                'ok': True,
                'deferred': False,
                'interruptedInFlight': interrupted_inflight,
                'backupDir': binfo['backupDir'],
                'unifiedSha256': parity['unifiedSha256'],
                'entrypointsUpdated': list(cf_busy.ACTIVE_GO_ENTRYPOINTS),
                'libexecUpdated': list(cf_busy.ACTIVE_LIBEXEC_FILES),
                'trialRestored': False,
            }
        except Exception as exc:
            rb = rollback_from_backup(
                backup_dir, runtime_dir, libexec_dir, retest_dir,
                restart_hook=(start_hook if interrupted_inflight and start_hook else restart_hook),
                check_exec=False,
            )
            raise RuntimeError(f'upgrade failed ({exc}); automatically rolled back: {rb}') from exc
    finally:
        cf_busy.clear_upgrade_window(lease_dir, upg_token)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Safe atomic multi-entrypoint upgrader & rollback for CFData-WEB')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_up = sub.add_parser('upgrade')
    p_up.add_argument('--binary', type=Path, required=True)
    p_up.add_argument('--libexec-src', type=Path, required=True)
    p_up.add_argument('--runtime-dir', type=Path, default=Path('/opt/cfdata/runtime'))
    p_up.add_argument('--libexec-dir', type=Path, default=Path('/usr/local/libexec'))
    p_up.add_argument('--retest-dir', type=Path, default=Path('/var/lib/cfdata-retest'))
    p_up.add_argument('--backup-dir', type=Path, required=True)
    p_up.add_argument('--container', default='cfdata')
    p_up.add_argument('--max-wait', type=float, default=180.0)
    p_up.add_argument('--on-busy', choices=('abort', 'interrupt-and-recover'), default='abort')
    p_up.add_argument('--no-docker', action='store_true')

    p_rb = sub.add_parser('rollback')
    p_rb.add_argument('--backup-dir', type=Path, required=True)
    p_rb.add_argument('--runtime-dir', type=Path, default=Path('/opt/cfdata/runtime'))
    p_rb.add_argument('--libexec-dir', type=Path, default=Path('/usr/local/libexec'))
    p_rb.add_argument('--retest-dir', type=Path, default=Path('/var/lib/cfdata-retest'))
    p_rb.add_argument('--container', default='cfdata')
    p_rb.add_argument('--no-docker', action='store_true')

    p_chk = sub.add_parser('verify-parity')
    p_chk.add_argument('--runtime-dir', type=Path, default=Path('/opt/cfdata/runtime'))

    p_st = sub.add_parser('status')
    p_st.add_argument('--runtime-dir', type=Path, default=Path('/opt/cfdata/runtime'))
    p_st.add_argument('--retest-dir', type=Path, default=Path('/var/lib/cfdata-retest'))

    args = parser.parse_args(argv)
    if args.cmd == 'verify-parity':
        res = cf_busy.verify_component_parity(args.runtime_dir)
        print(json.dumps(res, indent=2))
        return 0 if res['ok'] else 1

    if args.cmd == 'status':
        reasons = pipeline_busy_reasons(args.runtime_dir, args.retest_dir)
        parity = cf_busy.verify_component_parity(args.runtime_dir)
        sched = cf_busy._read_json(args.runtime_dir / 'cfdata-schedule-state.json')
        out = {
            'busy': bool(reasons),
            'busyReasons': reasons,
            'parity': parity,
            'scheduleState': sched,
        }
        print(json.dumps(out, indent=2))
        return 0

    stop_h = start_h = restart_h = None
    if not args.no_docker:
        stop_h, start_h, restart_h = default_container_hooks(args.container)

    if args.cmd == 'rollback':
        res = rollback_from_backup(
            args.backup_dir, args.runtime_dir, args.libexec_dir, args.retest_dir,
            restart_hook=restart_h,
        )
        print(json.dumps(res, indent=2))
        return 0

    res = upgrade_pipeline(
        binary_src=args.binary,
        libexec_src_dir=args.libexec_src,
        runtime_dir=args.runtime_dir,
        libexec_dir=args.libexec_dir,
        retest_dir=args.retest_dir,
        backup_dir=args.backup_dir,
        max_wait_sec=args.max_wait,
        on_busy=args.on_busy,
        stop_hook=stop_h,
        start_hook=start_h,
        restart_hook=restart_h,
    )
    print(json.dumps(res, indent=2))
    return 0 if res['ok'] else int(res.get('exitCode', 1))


if __name__ == '__main__':
    sys.exit(main())
