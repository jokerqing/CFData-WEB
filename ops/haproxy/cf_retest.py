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

STATE = Path('/var/lib/cfdata-retest')
RUNTIME = Path('/opt/cfdata/runtime')
LIMIT = 8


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


def shortlist(nodes):
    def key(n):
        ws = n['wsAverageMilliseconds']
        return (ws > 800, -n['minimumMbps'] / max(100, ws)**0.35, n['endpoint'])
    return sorted((n for n in nodes if not n.get('hkWatch')), key=key)[:LIMIT]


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
            return dict(outcome='ok', status=206, bytes=size,
                        seconds=row['seconds'], mbps=row['mbps'])
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, ArithmeticError):
        pass
    return {'outcome': 'unavailable'}


def advance(state, manifest, measure=probe, clock=time.time):
    """Checkpoint individual checks, including failures, without replaying completed rounds."""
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
        work = dict(manifest=manifest, startedAt=generation, rounds={})
        save(pending, work)
    frozen = work['manifest']
    start, rounds = work['startedAt'], work['rounds']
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
            begin = int(clock())
            result = measure(ep, size)
            rows.append(dict(result, startedAt=begin, checkedAt=int(clock())))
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
        if path.stat().st_mtime < clock()-7*86400:
            path.unlink()
    return True


def published(generation=None):
    for name in ('active.json', 'previous.json'):
        path = STATE / name
        if path.exists():
            raw = path.read_bytes()
            stamp = json.loads(raw)['generatedAt']
            if (generation is None or stamp == generation) and time.time()-57600 <= stamp <= time.time()+60:
                return raw
    raise ValueError('no eligible export')


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        export = runpy.run_path('/usr/local/libexec/cfdata-export-haproxy')['export']
        manifest = json.loads(export(RUNTIME))
        if advance(STATE, manifest):
            subprocess.run(['systemctl', 'start', '--no-block', 'cfdata-push.service'], check=True)


if __name__ == '__main__':
    main()
