#!/usr/bin/env python3
"""Stage a new publication while the previous, validated export stays available."""
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import runpy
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


def probe(endpoint, size):
    host, port = endpoint.split(':')
    addr = ipaddress.IPv4Address(host)
    if not addr.is_global or addr.is_multicast or not 1 <= int(port) <= 65535:
        raise ValueError('invalid probe destination')
    flag = {10_000_000: '--challenge-probe', 20_000_000: '--candidate-probe'}[size]
    try:
        p = subprocess.run(['docker', 'exec', '-i', '--user', '65532:65532', 'cfdata',
                            '/app/cfdata-retest', flag], input=endpoint.encode(),
                           timeout=24, capture_output=True, check=True)
        row = json.loads(p.stdout)
        if row == dict(status=0, bytes=0, seconds=0, mbps=0):
            return {'outcome': 'failed'}
        if (row['status'] == 206 and row['bytes'] == size
                and 0 < row['seconds'] <= size * 8 / 1e7
                and math.isclose(size * 8 / 1e6 / row['seconds'], row['mbps'], rel_tol=1e-6)):
            full_mbps = size * 8 / 1e6 / row['seconds']
            out = dict(outcome='ok', status=206, bytes=size,
                       seconds=row['seconds'], mbps=row['mbps'],
                       fullMbps=round(full_mbps, 4))
            ttfb = row.get('ttfb')
            if isinstance(ttfb, (int, float)) and not isinstance(ttfb, bool) and math.isfinite(ttfb) and 0 < ttfb < row['seconds']:
                out['ttfb'] = round(float(ttfb), 4)
                out['bodyMbps'] = round(size * 8 / 1e6 / max(0.05, row['seconds'] - float(ttfb)), 4)
            return out
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, ArithmeticError):
        pass
    return {'outcome': 'unavailable'}


def advance(state, manifest, measure=probe, clock=time.time, lease_dir=None):
    """Checkpoint individual checks, deferring or flagging cross-process download contention."""
    pending = state / 'pending.json'
    active = state / 'active.json'
    generation = manifest['generatedAt']
    old = json.loads(active.read_bytes()) if active.exists() else {}
    if old.get('generatedAt', 0) > generation:
        raise ValueError('generation rollback')
    if old.get('generatedAt') == generation and old.get('candidateReview'):
        return False
    work = json.loads(pending.read_bytes()) if pending.exists() else {}
    if work.get('manifest', {}).get('generatedAt') != generation:
        work = dict(manifest=manifest, startedAt=generation, rounds={}, overlapRetries={})
        save(pending, work)
    frozen = work['manifest']
    start, rounds = work['startedAt'], work['rounds']
    overlap_retries = work.setdefault('overlapRetries', {})
    candidates = shortlist(frozen['nodes'])
    if not candidates:
        raise ValueError('empty shortlist')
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
                    return False
            if lease_dir is not None and cf_busy is not None:
                with cf_busy.acquire_lease(lease_dir, 'retest', ttl=28.0, now=now_ts):
                    begin_f = clock()
                    result = measure(ep, size)
                    end_f = clock()
                cf_busy.record_transfer_window(lease_dir, 'retest', begin_f, end_f)
                if cf_busy.window_overlapped(lease_dir, 'retest', begin_f, end_f):
                    retry_key = f'{ep}:{stage}'
                    if overlap_retries.get(retry_key, 0) < 1 and end_f - start < MAX_DEFER_AGE_SEC:
                        overlap_retries[retry_key] = overlap_retries.get(retry_key, 0) + 1
                        save(pending, work)
                        return False
                    result = {'outcome': 'overlap', 'overlap': True}
                begin, end = int(begin_f), int(end_f)
            else:
                begin = int(now_ts)
                result = measure(ep, size)
                end = int(clock())
            rows.append(dict(result, startedAt=begin, checkedAt=end))
            save(pending, work)
            print('candidate', candidates.index(node)+1, 'round', stage+1,
                  result['outcome'], round(result.get('mbps', 0), 2), flush=True)
    review = dict(generation=generation, startedAt=start, finishedAt=int(clock()), rounds=rounds)
    reviewed = dict(frozen, candidateReview=review)
    if len(json.dumps(reviewed, separators=(',', ':')).encode()) > 40000:
        raise ValueError('review exceeds export limit')
    save(state / f'review-{generation}.json', reviewed)
    if old and old.get('generatedAt') != generation:
        save(state / 'previous.json', old)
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
    with (STATE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        export = runpy.run_path('/usr/local/libexec/cfdata-export-haproxy')['export']
        manifest = json.loads(export(RUNTIME))
        lease_dir = RUNTIME / '.cfdata-leases'
        if advance(STATE, manifest, lease_dir=lease_dir):
            subprocess.run(['systemctl', 'start', '--no-block', 'cfdata-push.service'], check=True)


if __name__ == '__main__':
    main()
