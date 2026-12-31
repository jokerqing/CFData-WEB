#!/usr/bin/env python3
"""Stage a new publication while the previous, validated export stays available."""
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import runpy
import signal
import subprocess
import tempfile
import time

try:
    import cf_busy
except ImportError:
    cf_busy = None

STATE = Path('/var/lib/cfdata-retest')
RUNTIME = Path('/opt/cfdata/runtime')
LIMIT = 8
PRIMARY_MAX_WS_MS = 1050
MAX_OFFICIAL_SHORTLIST = 4
MAX_REVPROXY_SHORTLIST = 4
MAX_DEFER_AGE_SEC = 2100
MAX_TRANSIENT_RETRIES = 3


class RetestInterrupted(Exception):
    """Raised on SIGTERM/SIGINT so leases release cleanly without corrupting checkpoints."""


CF_OFFICIAL_V4 = [
    ipaddress.ip_network(c) for c in (
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    )
]


def is_cf_official(ep):
    try:
        ip = ipaddress.ip_address(ep.split(':')[0])
        return any(ip in net for net in CF_OFFICIAL_V4)
    except Exception:
        return False


def save(path, value):
    if cf_busy is not None and hasattr(cf_busy, 'assert_not_production_path'):
        cf_busy.assert_not_production_path(path, op='cf_retest_save')
    raw = json.dumps(value, separators=(',', ':'), allow_nan=False)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def l3_speed(n):
    rows = n.get('rows') or []
    med = sorted(float(r['mbps']) for r in rows)[len(rows) // 2] if rows else float(n['minimumMbps'])
    return 0.65 * med + 0.35 * float(n['minimumMbps'])


def shortlist(nodes):
    def key(n):
        ws = float(n['wsAverageMilliseconds'])
        return (ws > PRIMARY_MAX_WS_MS, -l3_speed(n) / (max(100.0, ws) ** 0.22), n['endpoint'])

    ordered = sorted((n for n in nodes if not n.get('hkWatch')), key=key)
    chosen, nets = [], set()
    off_count = 0
    rp_count = 0
    for n in ordered:
        if len(chosen) >= LIMIT:
            break
        ep = n['endpoint']
        subnet = ep.split(':')[0].rsplit('.', 1)[0]
        is_off = is_cf_official(ep)
        if subnet in nets:
            continue
        if is_off and off_count >= MAX_OFFICIAL_SHORTLIST:
            continue
        if not is_off and rp_count >= MAX_REVPROXY_SHORTLIST:
            continue
        chosen.append(n)
        nets.add(subnet)
        if is_off:
            off_count += 1
        else:
            rp_count += 1
    for n in ordered:
        if len(chosen) >= LIMIT:
            break
        subnet = n['endpoint'].split(':')[0].rsplit('.', 1)[0]
        if n not in chosen and subnet not in nets:
            chosen.append(n)
            nets.add(subnet)
    for n in ordered:
        if len(chosen) >= LIMIT:
            break
        if n not in chosen:
            chosen.append(n)
    return chosen


def _is_container_restart_error(returncode: int, stderr_bytes: bytes) -> bool:
    if returncode < 0 or returncode in (125, 126, 137, 143):
        return True
    err_txt = (stderr_bytes or b'').decode('utf-8', 'replace').lower()
    return any(tok in err_txt for tok in (
        'is not running', 'restarting', 'no such container', 'container is paused', 'signal: terminated', 'signal: killed'
    ))


def probe(endpoint, size, generation=0):
    host, port = endpoint.split(':')
    addr = ipaddress.IPv4Address(host)
    if not addr.is_global or addr.is_multicast or not 1 <= int(port) <= 65535:
        raise ValueError('invalid probe destination')
    flag = {10_000_000: '--challenge-probe', 20_000_000: '--candidate-probe'}[size]
    local_bin = os.environ.get('CFDATA_RETEST_BIN')
    gen_str = str(int(generation or 0))
    cmd = ([local_bin, flag] if local_bin else
           ['docker', 'exec', '-i', '-e', 'CFDATA_PROBE_ROLE=retest',
            '-e', f'CFDATA_GENERATION={gen_str}',
            '--user', '65532:65532', 'cfdata', '/app/cfdata-retest', flag])
    env = dict(os.environ, CFDATA_PROBE_ROLE='retest', CFDATA_GENERATION=gen_str)
    try:
        p = subprocess.run(cmd, input=endpoint.encode(), timeout=24,
                           capture_output=True, check=False, env=env)
        if p.returncode != 0:
            if _is_container_restart_error(p.returncode, p.stderr):
                return {'outcome': 'transient_restart', 'rc': p.returncode}
            return {'outcome': 'unavailable', 'rc': p.returncode}
        row = json.loads(p.stdout)
        if row.get('preempted') is True:
            return {
                'outcome': 'preempted',
                'receivedBytes': int(row.get('bytes') or 0),
                'seconds': float(row.get('seconds') or 0.0),
                'httpStatus': int(row.get('status') or 0),
                'dlStartTs': row.get('dlStartTs'),
                'dlEndTs': row.get('dlEndTs'),
            }
        if row == dict(status=0, bytes=0, seconds=0, mbps=0) or (row.get('status') == 0 and row.get('bytes') == 0):
            return {
                'outcome': 'failed',
                'receivedBytes': int(row.get('bytes') or 0),
                'httpStatus': int(row.get('status') or 0),
                'dlStartTs': row.get('dlStartTs'),
                'dlEndTs': row.get('dlEndTs'),
            }
        if (row['status'] == 206 and row['bytes'] == size
                and 0 < row['seconds'] <= size * 8 / 1e7
                and math.isclose(size * 8 / 1e6 / row['seconds'], row['mbps'], rel_tol=1e-6)):
            full_mbps = size * 8 / 1e6 / row['seconds']
            out = dict(outcome='ok', status=206, bytes=size,
                       seconds=row['seconds'], mbps=row['mbps'],
                       fullMbps=round(full_mbps, 4))
            if row.get('dlStartTs'):
                out['dlStartTs'] = float(row['dlStartTs'])
            if row.get('dlEndTs'):
                out['dlEndTs'] = float(row['dlEndTs'])
            ttfb = row.get('ttfb')
            if isinstance(ttfb, (int, float)) and not isinstance(ttfb, bool) and math.isfinite(ttfb) and 0 < ttfb < row['seconds']:
                out['ttfb'] = round(float(ttfb), 4)
                out['bodyMbps'] = round(size * 8 / 1e6 / max(0.05, row['seconds'] - float(ttfb)), 4)
            return out
    except RetestInterrupted:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, ArithmeticError):
        pass
    return {'outcome': 'unavailable'}


def advance(state, manifest, measure=probe, clock=time.time, lease_dir=None, runtime_dir=None):
    """Checkpoint individual checks, surviving mid-retest restarts and fault-check preemption without duplicate publication."""
    if lease_dir is not None and cf_busy is not None:
        cf_busy.init_or_touch_ledger_source(
            lease_dir,
            host_scope='measurement',
            sources=('retest',),
            now_ts=clock(),
            runtime_dir=runtime_dir,
        )
    pending = state / 'pending.json'
    active = state / 'active.json'
    generation = int(manifest['generatedAt'])
    review_path = state / f'review-{generation}.json'
    old = json.loads(active.read_bytes()) if active.exists() else {}
    if int(old.get('generatedAt', 0)) > generation:
        raise ValueError('generation rollback')
    if (int(old.get('generatedAt', 0)) == generation and old.get('candidateReview')) or review_path.exists():
        pending.unlink(missing_ok=True)
        return False
    work = json.loads(pending.read_bytes()) if pending.exists() else {}
    if work.get('manifest', {}).get('generatedAt') != generation:
        work = dict(manifest=manifest, startedAt=generation, rounds={}, overlapRetries={}, transientRetries={})
        save(pending, work)
    frozen = work['manifest']
    start, rounds = work['startedAt'], work['rounds']
    overlap_retries = work.setdefault('overlapRetries', {})
    transient_retries = work.setdefault('transientRetries', {})
    candidates = shortlist(frozen['nodes'])
    if not candidates:
        raise ValueError('empty shortlist')
    try:
        for stage, (delay, size) in enumerate(((300, 10_000_000), (720, 20_000_000))):
            if clock() < start + delay:
                return False
            for node in candidates:
                ep = node['endpoint']
                rows = rounds.setdefault(ep, [])
                if len(rows) > stage:
                    continue
                if stage and clock() < rows[0]['startedAt'] + 420:
                    return False
                now_ts = clock()
                if (lease_dir is not None and cf_busy is not None
                        and cf_busy.is_busy_for(lease_dir, 'retest', now=now_ts)):
                    if now_ts - start < MAX_DEFER_AGE_SEC:
                        work['lastInterrupt'] = {'ep': ep, 'stage': stage, 'reason': 'deferred_busy', 'at': int(now_ts)}
                        save(pending, work)
                        return False
                retry_key = f'{ep}:{stage}'
                if lease_dir is not None and cf_busy is not None:
                    pre_seq = int(cf_busy.read_ledger_meta(lease_dir).get('lastSeq') or 0)
                    with cf_busy.acquire_lease(lease_dir, 'retest', ttl=28.0, now=now_ts):
                        begin_f = clock()
                        result = measure(ep, size, generation) if measure is probe else measure(ep, size)
                        end_f = clock()
                    post_seq = int(cf_busy.read_ledger_meta(lease_dir).get('lastSeq') or 0)
                    outcome_raw = str(result.get('outcome') or 'unavailable')
                    if post_seq == pre_seq:
                        # Subprocess did not write ledger directly (e.g. mock or container restart before binary exec)
                        sec_val = float(result.get('seconds') or 0.0)
                        dl_s = result.get('dlStartTs')
                        dl_e = result.get('dlEndTs')
                        if dl_s is None and outcome_raw in ('ok', 'preempted', 'failed'):
                            dl_e = end_f
                            dl_s = max(begin_f, end_f - sec_val) if sec_val > 0 else begin_f
                        ttfb_v = result.get('ttfb')
                        fb_ts = (float(dl_s) + float(ttfb_v)) if (dl_s is not None and ttfb_v) else None
                        rx_b = int(result.get('bytes') or result.get('receivedBytes') or 0)
                        http_st = int(result.get('status') or result.get('httpStatus') or 0)
                        cf_busy.append_download_record(
                            lease_dir,
                            category='retest',
                            task_start_ts=begin_f,
                            task_end_ts=end_f,
                            download_start_ts=dl_s,
                            first_byte_ts=fb_ts,
                            download_end_ts=dl_e,
                            requested_bytes=size,
                            received_bytes=rx_b,
                            http_status=http_st,
                            exit_code=int(result.get('rc') or 0),
                            status=outcome_raw,
                            failure_reason='' if outcome_raw == 'ok' else f'retest_{outcome_raw}',
                            preempted=(outcome_raw == 'preempted'),
                            endpoint=ep,
                            generation=generation,
                            schedule_slot=str(frozen.get('scheduleSlot') or ''),
                            round_index=stage + 1,
                            host_scope='measurement',
                            also_record_window=(outcome_raw not in ('preempted', 'transient_restart')),
                        )
                    if outcome_raw == 'preempted':
                        if end_f - start < MAX_DEFER_AGE_SEC:
                            work['lastInterrupt'] = {'ep': ep, 'stage': stage, 'reason': 'preempted_by_fault_check', 'at': int(end_f)}
                            save(pending, work)
                            return False
                        result = {'outcome': 'unavailable'}
                    elif outcome_raw == 'transient_restart':
                        tries = int(transient_retries.get(retry_key, 0))
                        if tries < MAX_TRANSIENT_RETRIES and end_f - start < MAX_DEFER_AGE_SEC:
                            transient_retries[retry_key] = tries + 1
                            work['lastInterrupt'] = {'ep': ep, 'stage': stage, 'reason': 'transient_restart', 'attempt': tries + 1, 'at': int(end_f)}
                            save(pending, work)
                            return False
                        result = {'outcome': 'unavailable'}
                    else:
                        if post_seq > pre_seq:
                            cf_busy.record_transfer_window(lease_dir, 'retest', begin_f, end_f)
                        if cf_busy.window_overlapped(lease_dir, 'retest', begin_f, end_f):
                            if overlap_retries.get(retry_key, 0) < 1 and end_f - start < MAX_DEFER_AGE_SEC:
                                overlap_retries[retry_key] = overlap_retries.get(retry_key, 0) + 1
                                work['lastInterrupt'] = {'ep': ep, 'stage': stage, 'reason': 'window_overlap_retry', 'at': int(end_f)}
                                save(pending, work)
                                return False
                            result = {'outcome': 'overlap', 'overlap': True}
                    begin, end = int(begin_f), int(end_f)
                else:
                    begin = int(now_ts)
                    result = measure(ep, size)
                    end = int(clock())
                    if result.get('outcome') in ('preempted', 'transient_restart'):
                        tries = int(transient_retries.get(retry_key, 0))
                        if tries < MAX_TRANSIENT_RETRIES and end - start < MAX_DEFER_AGE_SEC:
                            transient_retries[retry_key] = tries + 1
                            work['lastInterrupt'] = {'ep': ep, 'stage': stage, 'reason': result['outcome'], 'attempt': tries + 1, 'at': end}
                            save(pending, work)
                            return False
                        result = {'outcome': 'unavailable'}
                rows.append(dict(result, startedAt=begin, checkedAt=end))
                save(pending, work)
                print('candidate', candidates.index(node)+1, 'round', stage+1,
                      result['outcome'], round(result.get('mbps', 0), 2), flush=True)
    except RetestInterrupted:
        work['lastInterrupt'] = {'reason': 'sigterm_during_retest', 'at': int(clock())}
        save(pending, work)
        return False

    # Re-verify under state lock right before atomic publication to prevent rollback or duplicate publication
    latest_old = json.loads(active.read_bytes()) if active.exists() else {}
    if int(latest_old.get('generatedAt', 0)) > generation:
        raise ValueError('generation rollback')
    if (int(latest_old.get('generatedAt', 0)) == generation and latest_old.get('candidateReview')) or review_path.exists():
        pending.unlink(missing_ok=True)
        return False

    review = dict(generation=generation, startedAt=start, finishedAt=int(clock()), rounds=rounds)
    reviewed = dict(frozen, candidateReview=review)
    if len(json.dumps(reviewed, separators=(',', ':')).encode()) > 40000:
        raise ValueError('review exceeds export limit')
    save(review_path, reviewed)
    if latest_old and latest_old.get('generatedAt') != generation:
        save(state / 'previous.json', latest_old)
    save(active, reviewed)
    pending.unlink(missing_ok=True)
    for path in state.glob('review-*.json'):
        if path.stat().st_mtime < clock() - 7 * 86400:
            path.unlink()
    return True


def published(generation=None):
    for name in ('active.json', 'previous.json'):
        path = STATE / name
        if path.exists():
            raw = path.read_bytes()
            stamp = json.loads(raw)['generatedAt']
            if (generation is None or stamp == generation) and time.time() - 57600 <= stamp <= time.time() + 60:
                return raw
    raise ValueError('no eligible export')


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, exist_ok=True)

    def _handle_stop(_sig, _frame):
        raise RetestInterrupted()

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    with (STATE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        export = runpy.run_path('/usr/local/libexec/cfdata-export-haproxy')['export']
        manifest = json.loads(export(RUNTIME))
        lease_dir = RUNTIME / '.cfdata-leases'
        if advance(STATE, manifest, lease_dir=lease_dir, runtime_dir=RUNTIME):
            subprocess.run(['systemctl', 'start', '--no-block', 'cfdata-push.service'], check=True)


if __name__ == '__main__':
    main()
