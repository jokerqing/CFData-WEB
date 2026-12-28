#!/usr/bin/env python3
"""Read-only HAProxy comparison. Only private trial artifacts are writable."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import secrets
import sqlite3
from statistics import median
import subprocess
import sys
import time

import cf_candidates
import cf_stability

LIVE = Path('/var/lib/cf-haproxy')
STATE = LIVE / 'trial'
LOCAL = timezone(timedelta(hours=8))
MAX_MB = 630


def in_window(now, start):
    return start <= now < start+3*86400 and 19 <= datetime.fromtimestamp(now, LOCAL).hour < 23


def save(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, allow_nan=False, separators=(',', ':')))
    os.replace(temp, path)


def fetch(command):
    target = os.environ['CFDATA_SSH_TARGET']
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*', target):
        raise ValueError('invalid host')
    proc = subprocess.run(['ssh', '-T', '-i', '/etc/cf-haproxy/source_ed25519',
                           '-o','BatchMode=yes','-o','IdentitiesOnly=yes',
                           '-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',
                           '-o','UserKnownHostsFile=/etc/cf-haproxy/source_known_hosts',
                           '-o','LogLevel=ERROR',target,command],
                          capture_output=True, timeout=56 if command.startswith("cf-trial-long ") else 34, check=True)
    if not 0 < len(proc.stdout) <= 40000:
        raise ValueError('unexpected trial response')
    response = json.loads(proc.stdout)
    if response.get('version') != 2:
        raise ValueError('invalid trial protocol')
    return response


def validated(row, size):
    if row is None or row.get('outcome') == 'unavailable':
        return dict(outcome='unavailable')
    if row.get('outcome') == 'failed':
        return dict(outcome='failed')
    elapsed = row['seconds']
    status, received = row['status'], row['bytes']
    first = row.get('ttfb')
    if not 0 <= elapsed <= (46 if size >= 100 else 26) or not 0 <= received <= size*1_000_000+1:
        raise ValueError('invalid probe counters')
    if first is not None and not 0 <= first <= elapsed:
        raise ValueError('invalid first byte')
    sample = dict(status=status, bytes=received, seconds=elapsed, ttfb=first)
    if row.get('failure'):
        if row['failure'] not in ('http','range_or_body','timeout','connect'):
            raise ValueError('invalid failure')
        return dict(sample, outcome='failed', reason=row['failure'])
    if (status != 206 or received != size*1_000_000 or not 0 < elapsed <= {10:8,50:20,100:25,200:40}[size]
            or not math.isclose(8*size/elapsed, row['mbps'], rel_tol=1e-6)):
        raise ValueError('invalid download evidence')
    if size >= 100:
        mid = row['midpoint']
        if first is None or not 0 < first < mid < elapsed:
            raise ValueError('invalid sustained timing')
        sample.update(midpoint=mid, bodyMbps=8*size/(elapsed-first), tailMbps=4*size/(elapsed-mid))
    return dict(sample, outcome='ok', mbps=8*size/elapsed)


def measure(gen, ep, size, sustained=False):
    digest = hashlib.sha256(ep.encode()).hexdigest()
    nonce = secrets.token_hex(16)
    now = int(time.time())
    verb = 'cf-trial-long' if sustained else 'cf-trial-check'
    data = fetch(f'{verb} {gen} {size} {digest} {nonce}')
    if (data['generation'], data['digest'], data['nonce'], data['size']) != (gen, digest, nonce, size):
        raise ValueError('wrong trial binding')
    if data.get('busy'):
        return None
    if not now-5 <= data['startedAt'] <= data['checkedAt'] <= time.time()+5:
        raise ValueError('expired trial response')
    row = dict(validated(data['row'], size), startedAt=data['startedAt'], checkedAt=data['checkedAt'])
    if data.get('overlap'):
        row.update(overlap=True, outcome='overlap')
    return row


def read_history(nodes, gen, now):
    db = sqlite3.connect('file:'+str(LIVE/'stability.sqlite3')+'?mode=ro', uri=True, timeout=2)
    try:
        result = {}
        for n in nodes:
            ep = n['endpoint']
            rows = db.execute("""SELECT observed,peak,mbps,unhealthy,tripped,outcome
                FROM observations LEFT JOIN challenge_checks USING(endpoint,observed)
                WHERE endpoint=? AND observed BETWEEN ? AND ? ORDER BY observed""",
                              (ep,gen-cf_stability.WEEK,now)).fetchall()
            score = cf_stability.summarize([r[1:5] for r in rows if r[0]<gen], True)
            severity = cf_candidates.severity([(r[0],r[2],r[4],r[5]) for r in rows],now)
            result[ep] = dict(score, blocked=severity['reasons'])
        return result
    finally:
        db.close()


def incumbent():
    watch = runpy.run_path('/usr/local/sbin/cf-haproxy-watchdog')
    pri, bk, _ = watch['parse_backend_servers'](watch['CONFIG'].read_text())
    status = watch['get_haproxy_statuses']()
    up = [n['endpoint'] for n in pri if status.get(n['name'],'').startswith('UP')]
    offline = [n['endpoint'] for n in pri+bk if not status.get(n['name'],'').startswith('UP')]
    return up, offline


def initial(n):
    return median(r['mbps'] for r in n['rows'])


def shortlist(nodes, history, up, offline):
    pool = sorted([n for n in nodes if not n.get('hkWatch') and n['endpoint'] not in offline
                   and not history[n['endpoint']]['blocked']],
                  key=lambda n:(-initial(n),-n['minimumMbps'],n['wsAverageMilliseconds'],n['endpoint']))
    chosen, nets = [], set()
    def take(group, count, allow_repeat=False):
        for n in group:
            if not count:
                break
            ep = n['endpoint']
            subnet = ep.rsplit('.',1)[0]
            if ep in chosen or (not allow_repeat and subnet in nets):
                continue
            chosen.append(ep)
            nets.add(subnet)
            count -= 1
    regular = [n for n in pool if n['wsAverageMilliseconds']<=1050]
    take([n for n in regular if n['endpoint'] in up],1)
    take(regular,4-len(chosen))
    take([n for n in regular if n.get('hkOfficial')],3)
    take(sorted(pool,key=lambda n:(n['wsAverageMilliseconds']<=1050,
                                    history[n['endpoint']]['probes'])),1)
    take(pool,8-len(chosen))
    take(pool,8-len(chosen),True)
    return chosen


def passed(row):
    return row.get('outcome') == 'ok' and row['mbps'] >= 20


def select(state, up, offline):
    scores, pool = {}, []
    for n in state['manifest']['nodes']:
        ep = n['endpoint']
        first, second = (state[phase].get(ep,{}) for phase in ('small','large'))
        history = state['history'][ep]
        if (n.get('hkWatch') or ep in offline or history['blocked']
                or n['wsAverageMilliseconds']>1050 or not passed(first) or not passed(second)):
            continue
        scores[ep] = (.60*second['mbps']+.25*initial(n)+.15*n['minimumMbps'])*history['factor']
        pool.append(n)
    chosen = []
    while pool and len(chosen) < 3:
        top = max(scores[n['endpoint']] for n in pool)
        near = [n for n in pool if scores[n['endpoint']]>=.95*top]
        n = min(near,key=lambda n:(n['wsAverageMilliseconds'],n['endpoint'] not in up,-scores[n['endpoint']]))
        ep = n['endpoint']
        chosen.append(ep)
        pool = [m for m in pool if m['endpoint'].rsplit('.',1)[0]!=ep.rsplit('.',1)[0]]
    return chosen, scores


def grade(first, repeat):
    # Statistics only. No grades are consulted by select().
    if first.get('overlap'):
        return 'missing'
    if repeat.get('overlap'):
        repeat = {}
    if first.get('outcome') != 'ok':
        return 'missing' if first.get('outcome') != 'failed' else 'D'
    v = first['mbps']
    if repeat.get('outcome') == 'failed':
        return 'D'
    if repeat.get('outcome') == 'ok':
        v = min(v, repeat['mbps'])
    elif v >= 100:
        return 'unconfirmed'
    return next(label for threshold,label in [(150,'S+'),(100,'S'),(80,'A'),(50,'B'),(20,'C'),(0,'D')] if v>=threshold)


def comparison(state):
    # Only independent follow-up transfers are comparable. Never score on the training downloads.
    result = {}
    for arm in ('old','new'):
        eps = state[arm]
        rows = [state['follow'].get(ep,{}) for ep in eps]
        speeds = [r['mbps'] for r in rows if r.get('outcome')=='ok' and not r.get('overlap')]
        failed = sum(r.get('outcome')=='failed' for r in rows)
        overlap = sum(bool(r.get('overlap')) for r in rows)
        result[arm] = dict(planned=len(eps), complete=len(speeds), failed=failed, overlap=overlap,
                           missing=len(eps)-len(speeds)-failed-overlap,
                           medianMbps=round(median(speeds),2) if speeds else None,
                           at100=sum(v>=100 for v in speeds), below20=sum(v<20 for v in speeds))
    result['shared'] = len(set(state['old']) & set(state['new']))
    # Preselect the first distinct pair before any holdout transfers. This is
    # a replacement comparison, not an estimate of the whole pool's median.
    pair = distinct_pair(state['old'], state['new'])
    if pair:
        a,b = [state['follow'].get(ep,{}) for ep in pair]
        matched = dict(old=a.get('outcome','missing'), new=b.get('outcome','missing'))
        if a.get('overlap') or b.get('overlap'):
            matched['excluded'] = 'overlap'
        elif (a.get('outcome')==b.get('outcome')=='ok' and 'startedAt' in a and 'startedAt' in b
                and abs(a['startedAt']-b['startedAt'])<=120):
            matched.update(oldMbps=round(a['mbps'],2), newMbps=round(b['mbps'],2),
                           changePct=round(100*(b['mbps']/a['mbps']-1),2))
        result['replacement'] = matched
    times = [r['startedAt'] for r in state['follow'].values() if 'startedAt' in r]
    result['spanSec'] = max(times)-min(times) if times else None
    result['independent'] = bool(state['old'] and state['new'] and set(state['old'])!=set(state['new'])
                                 and not any(result[k]['missing'] or result[k]['overlap'] for k in ('old','new'))
                                 and times and result['spanSec'] <= 300)
    return result

def interleave(old, new, reverse):
    first, second = (new,old) if reverse else (old,new)
    queue = []
    for i in range(max(len(first),len(second))):
        for side in (first,second):
            if i<len(side) and side[i] not in queue:
                queue.append(side[i])
    return queue


def distinct_pair(old, new):
    a = next((e for e in old if e not in new),None)
    b = next((e for e in new if e not in old),None)
    return [a,b] if a and b else []


def follow_queue(old, new, reserve_mb, reverse):
    # A matched control is more useful than a third unpaired measurement.
    slots = (MAX_MB-reserve_mb)//50
    controls = [e for e in old if e not in new]
    paired = distinct_pair(old,new)
    if reverse:
        paired.reverse()
    order = paired + interleave(controls[:1],new,reverse) + controls[1:]
    return list(dict.fromkeys(order))[:slots]


def write_summary():
    batches, nightly = [], {}
    for path in sorted(STATE.glob('v2-*.json')):
        data = json.loads(path.read_bytes())
        local = datetime.fromtimestamp(data['manifest']['generatedAt'], LOCAL)
        key = local.date().isoformat()
        night = nightly.setdefault(key, dict(batches=0, closed=0, pairedPct=[], replacementPct=[],
                                              measuredMB=0, reservedMB=0))
        night['batches'] += 1
        night['reservedMB'] += data['reservedMB']
        measured = sum(r.get('bytes',0) for phase in ('small','large','follow')
                       for r in data[phase].values() if not r.get('shared'))
        night['measuredMB'] += measured/1e6
        entry = dict(generatedAt=local.isoformat(), closed=bool(data.get('closed')),
                     reservedMB=data['reservedMB'], measuredMB=measured/1e6)
        if data.get('closed'):
            night['closed'] += 1
            evaluation = comparison(data)
            entry['comparison'] = evaluation
            if 'changePct' in evaluation.get('replacement',{}):
                night['replacementPct'].append(evaluation['replacement']['changePct'])
            old, new = evaluation['old'], evaluation['new']
            if (evaluation['independent'] and old['medianMbps'] and new['medianMbps']
                    and old['failed']==new['failed']==0):
                change = round(100*(new['medianMbps']/old['medianMbps']-1),2)
                entry['pairedPct'] = change
                night['pairedPct'].append(change)
        batches.append(entry)
    for night in nightly.values():
        swaps = night.pop('replacementPct')
        night.update(replacements=len(swaps),medianReplacementPct=median(swaps) if swaps else None)
        values = night.pop('pairedPct')
        night.update(paired=len(values),medianChangePct=median(values) if values else None)
    save(STATE/'summary.json', dict(version=2,nightly=nightly,batches=batches))


def run():
    now = int(time.time())
    start = int(os.environ['CF_TRIAL_START'])
    if not in_window(now,start):
        return
    STATE.mkdir(mode=0o700,exist_ok=True)
    packet = fetch('cf-trial-list')
    data = packet['manifest']
    gen = data['generatedAt']
    if not in_window(gen,start) or not 0 <= now-gen <= 3600:
        return
    update = runpy.run_path('/usr/local/sbin/cf-haproxy-update')
    update['validate_source'](data, now=now)
    path = STATE / f'v2-{gen}.json'
    if path.exists():
        s = json.loads(path.read_bytes())
        if s.get('closed'):
            return
        if s['manifest'] != data:
            raise ValueError('trial manifest changed')
    else:
        history = read_history(data['nodes'],gen,now)
        up, offline = incumbent()
        s = dict(version=2, manifest=data, history=history, startedAt=now,
                 shortlist=shortlist(data['nodes'],history,up,offline), small={}, large={},
                 follow={}, reservedMB=0, initialActive=up, initialOffline=offline)
        save(path,s)
    def execute(group, ep, size):
        if ep in s[group]:
            return True
        current = int(time.time())
        if not in_window(current,start) or current-gen>3530:
            return False
        if s['reservedMB']+size>MAX_MB:
            s[group][ep] = dict(outcome='budget')
            save(path,s)
            return True
        # Reserve first. A lost SSH reply cannot cause an unbounded replay.
        s['reservedMB'] += size
        s[group][ep] = dict(outcome='unavailable')
        save(path,s)
        try:
            result = measure(gen,ep,size)
        except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
            result = dict(outcome='unavailable')
        if result is None:
            s['reservedMB'] -= size
            del s[group][ep]
            save(path,s)
            return False
        s[group][ep] = result
        save(path,s)
        return True

    if now-gen < 360:
        return
    for ep in s['shortlist']:
        row = packet['shared'].get(ep)
        if ep not in s['small'] and row and gen+300 <= row['startedAt'] <= row['checkedAt'] <= now+5:
            s['small'][ep] = dict(validated(row,10), shared=True, startedAt=row['startedAt'],
                                  checkedAt=row['checkedAt'])
            save(path,s)
        if not execute('small',ep,10):
            return
    if now-gen<720:
        return
    gate_path = LIVE / f'candidates-{gen}.json'
    if not gate_path.exists() and now-gen<1020:
        return
    if 'new' not in s:
        for ep in s['shortlist']:
            first = s['small'][ep]
            if not passed(first):
                continue
            if time.time()<first['startedAt']+420:
                return
            if not execute('large',ep,50):
                return
        current = json.loads((LIVE/'status.json').read_bytes())
        up, offline = incumbent()
        s['oldGeneration'] = current.get('sourceGeneratedAt')
        s['old'] = up if current.get('ok') and s['oldGeneration']==gen else []
        s['history'] = read_history(data['nodes'],gen,int(time.time()))
        s['new'],s['scores'] = select(s,up,offline)
        s['selectedAt'] = int(time.time())
        s['offline'] = offline
        s['queue'] = follow_queue(s['old'],s['new'],s['reservedMB'],bool((gen//86400+datetime.fromtimestamp(gen,LOCAL).hour)%2))
        s['priority100'] = [n['endpoint'] for n in data['nodes']
                            if n['endpoint'] in s['scores'] and n['minimumMbps']>=80
                            and s['large'][n['endpoint']]['mbps']>=100]
        s['comparison'] = comparison(s)
        save(path,s)
        print('Trial selections',len(s['old']),len(s['new']),flush=True)
    if time.time()<max(gen+1200,s['selectedAt']+180):
        return
    for ep in s['queue']:
        if not execute('follow',ep,50):
            return
    s['comparison'] = comparison(s)
    s['grades'] = {ep:grade(s['large'].get(ep,{}),s['follow'].get(ep,{})) for ep in s['shortlist']}
    s['closed'] = int(time.time())
    save(path,s)
    print(json.dumps(dict(generation=gen,comparison=s['comparison'],reservedMB=s['reservedMB'])))


if __name__ == '__main__':
    try:
        run()
        write_summary()
        if os.environ.get('CF_SUSTAIN_START'):
            import cf_sustain
            cf_sustain.run(sys.modules[__name__], int(os.environ['CF_SUSTAIN_START']))
    except Exception as exc:
        print('Trial deferred:',type(exc).__name__,file=sys.stderr)
        sys.exit(1)
