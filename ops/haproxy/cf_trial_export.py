"""Bounded, read-only trial commands for the existing forced SSH exporter."""
import fcntl
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from statistics import median
import subprocess
import time

ROOT = Path('/var/lib/cfdata-retest')
WINDOW = Path('/etc/cf-haproxy/peak-trial-start')


def rank(n):
    return (-median(r['mbps'] for r in n['rows']), -n['minimumMbps'],
            n['wsAverageMilliseconds'], n['endpoint'])


def trial_pool(nodes, watched, official, expand=False):
    ordinary = []
    for n in nodes:
        ep = n['endpoint']
        clean = dict(n, hkWatch=False, hkOfficial=n.get('dc') == 'HKG' and official(ep))
        ordinary.append(clean)
    ordinary.sort(key=rank)
    ip = lambda n: n['endpoint'].split(':')[0]
    regular_ips = {ip(n) for n in ordinary}
    reserves = [dict(n, hkWatch=True, hkOfficial=True) for n in watched
                if ip(n) not in regular_ips][:2]
    hk = [n for n in ordinary if n['hkOfficial']]
    chosen = list(reserves)
    seen = {ip(n) for n in chosen}
    nets = set()
    for group, limit in [(hk, 6), (ordinary, 20)]:
        for distinct in (True, False):
            for n in group:
                if len(chosen) >= limit:
                    break
                net = ip(n).rsplit('.', 1)[0]
                if ip(n) in seen or (distinct and net in nets):
                    continue
                if n['hkOfficial'] and sum(a['hkOfficial'] for a in chosen) >= 6:
                    continue
                chosen.append(n)
                nets.add(net)
                seen.add(ip(n))
    if expand:
        # Keep every baseline entry. Sample up to six additional official networks.
        for n in hk:
            net = ip(n).rsplit(".", 1)[0]
            if len(chosen) >= 26:
                break
            if ip(n) not in seen and net not in nets:
                chosen.append(n)
                seen.add(ip(n))
                nets.add(net)
    return chosen


def production(gen):
    for file in ('pending.json', 'active.json'):
        path = ROOT / file
        try:
            work = json.loads(path.read_bytes())
        except FileNotFoundError:
            continue
        data = work.get('manifest', work)
        if data['generatedAt'] == gen:
            return data['nodes'], work.get('candidateReview', work).get('rounds', {})
    return [], {}


def running():
    # Type=oneshot remains 'activating' for the whole download.
    # Ignore <0.1s empty wakeups of cfdata-retest.timer when no pending work exists.
    output = subprocess.check_output(
        ['systemctl','show','--value','-p','ActiveState',
         'cfdata-retest.service','cfdata-hk-watch.service'], text=True, timeout=3)
    states = output.split()
    if len(states) != 2:
        return True
    retest_busy = states[0] not in ('inactive', 'failed') and (ROOT / 'pending.json').exists()
    hk_busy = states[1] not in ('inactive', 'failed')
    return retest_busy or hk_busy


def near_scan(runtime, now, guard=32, gen=None):
    # The HK timer currently leads the scheduled scan by twelve minutes.
    plan = json.loads((runtime/'cfdata-schedule.json').read_bytes())
    for stamp in plan['times']:
        hour, minute = map(int,stamp.split(':'))
        start = time.mktime(time.localtime(now)[:3]+(hour,minute,0,0,0,-1))
        if gen is not None and gen < start <= now:
            return True  # A scheduled run has not published its replacement yet.
        if any(0 <= event-now <= guard for event in (start-720,start)):
            return True
    return False


def hk_epoch():
    return subprocess.check_output(['systemctl','show','--value',
                                    '-p','ExecMainStartTimestampMonotonic',
                                    'cfdata-hk-watch.service'],text=True,timeout=3).strip()


def busy(runtime, gen, guard=32):
    if running() or near_scan(runtime,time.time(),guard,gen):
        return True
    # A new scheduled scan can start before its replacement manifest is ready.
    for path in runtime.glob('cfdata-nsb-*.txt'):
        try:
            if path.stat().st_mtime > gen:
                return True
        except FileNotFoundError:
            continue
    return False


def changed(runtime, gen):
    return (json.loads((runtime/'cfdata-proxy-quality.json').read_bytes())['generatedAt'] != gen
            or any(f.stat().st_mtime > gen for f in runtime.glob('cfdata-nsb-*.txt') if f.exists()))


def slot(runtime, gen, size, timeout):
    now = time.time()
    # The watchdog starts every even minute. Never reserve across that boundary.
    if not 20 <= now % 120 <= 115-timeout or changed(runtime,gen):
        return False
    if size == '10':
        # Extra probes only fit between the production five and twelve minute checks.
        return 360 <= now-gen <= 645
    active = ROOT/'active.json'
    return (not (ROOT/'pending.json').exists() and active.exists()
            and json.loads(active.read_bytes())['generatedAt'] == gen)


def dispatch_trial(runtime, command, export):
    start = int(WINDOW.read_text().strip())
    now = int(time.time())
    if not start <= now < start+3*86400 or not 19 <= time.localtime(now).tm_hour < 23:
        raise ValueError('trial disabled')
    long = command.startswith('cf-trial-long')
    data = json.loads(export(runtime, trial='sustain' if long else True))
    gen = data['generatedAt']
    old, rounds = production(gen)
    if command in ('cf-trial-list','cf-trial-long-list'):
        shared = {ep: rows[0] for ep, rows in rounds.items() if rows and
                  any(n['endpoint'] == ep for n in data['nodes'])}
        return json.dumps(dict(version=2, manifest=data, shared=shared),
                          separators=(',', ':')).encode()
    verb = r'cf-trial-long ([0-9]{1,12}) (10|50|100|200)' if long else r'cf-trial-check ([0-9]{1,12}) (10|50)'
    match = re.fullmatch(verb + r' ([0-9a-f]{64}) ([0-9a-f]{32})', command)
    if not match:
        raise ValueError('unsupported command')
    stamp, size, digest, nonce = match.groups()
    delay = {'10':300,'50':720,'100':1200,'200':1200}[size]
    if int(stamp) != gen or not delay <= now-gen <= 3600:
        raise ValueError('stale or early probe')
    allowed = data['nodes'] + (old if now-gen >= 1200 and size in ('50','100','200') else [])
    ep = next(n['endpoint'] for n in allowed if not n.get('hkWatch') and
              hashlib.sha256(n['endpoint'].encode()).hexdigest() == digest)
    ip, port = ep.split(':')
    addr = ipaddress.IPv4Address(ip)
    if not addr.is_global or addr.is_multicast or not 1 <= int(port) <= 65535:
        raise ValueError('invalid trial endpoint')
    reply = dict(version=2, generation=gen, digest=digest, nonce=nonce, size=int(size))
    # Use a separate lock so a trial never rejects a production Challenge request.
    with WINDOW.open('rb') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return json.dumps(dict(reply, busy=True)).encode()
        timeout = {'10':15,'50':27,'100':32,'200':47}[size]
        if busy(runtime, gen, max(32,timeout+6)) or (long and not slot(runtime,gen,size,timeout)):
            return json.dumps(dict(reply, busy=True)).encode()
        epoch = hk_epoch()
        started = int(time.time())
        result = subprocess.run(['docker','exec','-i','--user','65532:65532','cfdata',
                                 '/app/cfdata-trial','--trial-'+size],
                                input=ep.encode(), capture_output=True, timeout=timeout)
        row = json.loads(result.stdout) if not result.returncode else None
        end = int(time.time())
        overlap = epoch != hk_epoch() or running()
        if long:
            overlap |= (started//120 != end//120 or
                        changed(runtime,gen) or (size != '10' and (ROOT/'pending.json').exists()))
        return json.dumps(dict(reply, startedAt=started, checkedAt=end,
                               overlap=overlap, row=row)).encode()
