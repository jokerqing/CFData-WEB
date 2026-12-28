"""Three-night shadow ranking. No access to configuration or runtime write commands."""
from datetime import datetime
import os
import json
import subprocess
from statistics import median
import time

CAP_MB = 2720  # 2*(10+50), six 100, three 200, up to ten control 100 and two control 200
PHASES = dict(extra10=10, extra50=50, train100=100, train200=200, follow100=100, follow200=200)


def clean(row):
    return row.get('outcome') == 'ok' and not row.get('overlap')


def eligible(node, history, offline, decisions):
    ep = node['endpoint']
    gate = decisions.get(ep, {})
    return (not node.get('hkWatch') and node['wsAverageMilliseconds'] <= 1050
            and not history[ep]['blocked'] and ep not in offline
            and gate.get('decision') not in ('severe', 'retest_failed')
            and not gate.get('reasons'))


def extras(nodes, base, history, offline, index):
    # Rotate only among validated additional HKG prefixes. No address generation.
    existing = {n['endpoint'] for n in base['manifest']['nodes']}
    pool = [n['endpoint'] for n in nodes if n.get('hkOfficial') and n['endpoint'] not in existing
            and eligible(n, history, offline, {})]
    if not pool:
        return []
    k = (2*index) % len(pool)
    return (pool[k:]+pool[:k])[:2]


def shortlist(api, state, base, allowed):
    ranks = {}
    for node in state['manifest']['nodes']:
        ep = node['endpoint']
        if ep not in allowed:
            continue
        first = state['extra10'].get(ep, base['small'].get(ep, {}))
        second = state['extra50'].get(ep, base['large'].get(ep, {}))
        if not all(clean(r) and api.passed(r) for r in (first,second)):
            continue
        ranks[ep] = (.60*second['mbps']+.25*api.initial(node)+.15*node['minimumMbps'])*state['history'][ep]['factor']
    state['preScores'] = ranks
    return sorted(ranks, key=ranks.get, reverse=True)[:6]


def finalists(state, allowed):
    chosen, nets = [], set()
    for ep in sorted(state['train100'], key=lambda e: -state['train100'][e].get('mbps',0)):
        row = state['train100'][ep]
        subnet = ep.rsplit('.',1)[0]
        if ep in allowed and clean(row) and row['mbps'] >= 20 and subnet not in nets:
            nets.add(subnet)
            chosen.append(ep)
    return chosen[:3]


def score(a, b, h):
    # Bounded components. A fast tail alone cannot compensate for a failed transfer.
    if not all(clean(r) and r['mbps'] >= 20 for r in (a,b)):
        return None
    parts = dict(full100=35*min(1,a['mbps']/200),
                 sustained200=30*min(1,b['bodyMbps']/300),
                 stability=20*h['factor'],
                 reliability=10*(1-h['slow']/(h['probes']+5)),
                 startup=5*max(0,1-(a['ttfb']+b['ttfb'])/10))
    return dict(total=round(sum(parts.values()),4), components=parts)


def guard():
    # Skip a running watchdog even if its start was delayed beyond its usual window.
    out = subprocess.check_output(['systemctl','show','cf-haproxy-watchdog.service',
                                   '-p','ActiveState','-p','ExecMainStartTimestampMonotonic'],
                                  text=True, timeout=3)
    return out if 'ActiveState=inactive' in out else None


def advance(api, path, s, group, ep):
    if ep in s[group]:
        return True
    size = PHASES[group]
    now = time.time()
    limit = {10:15,50:27,100:32,200:47}[size]
    if (not 20 <= now % 120 <= 115-limit or now-s['generation'] > 3530
            or datetime.fromtimestamp(now+limit+5,api.LOCAL).hour >= 23):
        return False
    before = guard()
    if not before:
        return False
    if s['reservedMB'] + size > CAP_MB:
        s[group][ep] = dict(outcome='budget')
        api.save(path,s)
        return True
    # Never repeat a transfer after an interrupted or ambiguous SSH reply.
    s[group][ep] = dict(outcome='unavailable')
    s['reservedMB'] += size
    api.save(path,s)
    try:
        row = api.measure(s['generation'],ep,size,sustained=True)
        if row is not None and guard() != before:
            row.update(outcome='overlap',overlap=True)
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
        row = dict(outcome='unavailable')
    if row is None:
        del s[group][ep]
        s['reservedMB'] -= size
        s['deferred'] += 1
    else:
        s[group][ep] = row
    api.save(path,s)
    return row is not None


def compare(api, s, baseline):
    result = api.comparison(dict(old=s[baseline],new=s['new'],follow={
        e:s['follow100'][e] for e in set(s[baseline]+s['new']) if e in s['follow100']}))
    if (result['independent'] and not result['old']['failed'] and not result['new']['failed']
            and result['old']['medianMbps'] and result['new']['medianMbps']):
        result['changePct'] = round(100*(result['new']['medianMbps']/result['old']['medianMbps']-1),2)
    # Ranking also matters when two strategies choose the same set.
    heads = [s[k][0] for k in (baseline,'new') if s[k]]
    if len(heads) == 2 and heads[0] != heads[1]:
        result['firstChoice'] = api.comparison(dict(old=heads[:1],new=heads[1:],
                                                     follow=s['follow100']))['replacement']
    return result


def summarize(api):
    nights = {}
    for path in sorted(api.STATE.glob('v3-*.json')):
        s = json.loads(path.read_bytes())
        key = datetime.fromtimestamp(s['generation'],api.LOCAL).date().isoformat()
        night = nights.setdefault(key,dict(batches=[],reservedMB=0,measuredMB=0))
        night['reservedMB'] += s['reservedMB']
        rows = [r for phase in PHASES for r in s[phase].values()]
        night['measuredMB'] += sum(r.get('bytes',0) for r in rows)/1e6
        night['batches'].append(dict(generation=s['generation'],closed=bool(s.get('closed')),
            deferred=s['deferred'],overlap=sum(bool(r.get('overlap')) for r in rows),
            comparison=s.get('comparison',{}), pair200=s.get('pair200',{})))
    for night in nights.values():
        for arm in ('old','v2'):
            values = [b['comparison'][arm]['changePct'] for b in night['batches']
                      if b['closed'] and 'changePct' in b['comparison'].get(arm,{})]
            night[arm] = dict(paired=len(values),medianChangePct=median(values) if values else None)
    api.save(api.STATE/'sustained-summary.json',dict(version=3,nightly=nights))


def run(api, enabled):
    start = int(os.environ['CF_TRIAL_START'])
    now = int(time.time())
    if not api.in_window(now,start):
        return
    paths = sorted(api.STATE.glob('v2-*.json'))
    if not paths:
        return
    base = json.loads(paths[-1].read_bytes())
    gen = base['manifest']['generatedAt']
    if not api.in_window(gen,start) or gen < enabled or not 360 <= now-gen <= 3530:
        return
    path = api.STATE/f'v3-{gen}.json'
    if path.exists():
        s = json.loads(path.read_bytes())
        if s.get('closed'):
            return
    else:
        data = api.fetch('cf-trial-long-list')['manifest']
        if data['generatedAt'] != gen or data['nodes'][:len(base['manifest']['nodes'])] != base['manifest']['nodes']:
            raise ValueError('unmatched baseline')
        api.runpy.run_path('/usr/local/sbin/cf-haproxy-update')['validate_source'](data,now=now)
        history = api.read_history(data['nodes'],gen,now)
        index = ((gen-start)//86400)*3 + datetime.fromtimestamp(gen,api.LOCAL).hour-19
        s = dict(version=3,generation=gen,startedAt=now,manifest=data,
                 extra=extras(data['nodes'],base,history,api.incumbent()[1],index),
                 reservedMB=0,deferred=0,**{k:{} for k in PHASES})
        api.save(path,s)
    try:
        step(api, path, s, base)
    finally:
        summarize(api)


def step(api, path, s, base):
    gen = s['generation']
    if time.time()-gen < 625:
        for ep in s['extra']:
            if not advance(api,path,s,'extra10',ep):
                return
    if not base.get('closed'):
        return
    audit = api.LIVE/f'candidates-{gen}.json'
    if not audit.exists():
        return
    checks = json.loads(audit.read_bytes())
    if checks['generation'] != gen or checks['outcome'] != 'accepted':
        return
    def allowed():
        up, offline = api.incumbent()
        history = api.read_history(s['manifest']['nodes'],gen,int(time.time()))
        s.update(history=history, offline=offline)
        return {n['endpoint'] for n in s['manifest']['nodes']
                if eligible(n,history,offline,checks['candidates'])}
    if 'top6' not in s:
        good = allowed()
        for ep, r in s['extra10'].items():
            if (ep in good and clean(r) and api.passed(r) and time.time()>=r['startedAt']+420
                    and not advance(api,path,s,'extra50',ep)):
                return
        s['top6'] = shortlist(api,s,base,good)
        api.save(path,s)
    for ep in s['top6']:
        if not advance(api,path,s,'train100',ep):
            return
    if 'top3' not in s:
        s['top3'] = finalists(s,allowed())
        api.save(path,s)
    for ep in s['top3']:
        if not advance(api,path,s,'train200',ep):
            return
    if 'selectedAt' not in s:
        good = allowed()
        scores = {}
        for ep in s['top3']:
            value = score(s['train100'][ep],s['train200'][ep],s['history'][ep])
            if ep in good and value:
                scores[ep] = value
        current = json.loads((api.LIVE/'status.json').read_bytes())
        old = api.incumbent()[0] if current.get('ok') and current.get('sourceGeneratedAt') == gen else []
        new = sorted(scores,key=lambda e:-scores[e]['total'])
        reverse = bool((gen//86400+datetime.fromtimestamp(gen,api.LOCAL).hour)%2)
        pair = api.distinct_pair(old,new)
        if reverse:
            pair.reverse()
        queue = list(dict.fromkeys(pair+api.interleave(old,new,reverse)+base['new']))
        s.update(selectedAt=int(time.time()),old=old,new=new,v2=base['new'],scores=scores,
                 queue=queue, control200=pair[::-1])
        api.save(path,s)
    if time.time() < s['selectedAt']+60:
        return
    for group, queue in [('follow100',s['queue']),('follow200',s['control200'])]:
        for ep in queue:
            if not advance(api,path,s,group,ep):
                return
    s['comparison'] = {k:compare(api,s,k) for k in ('old','v2')}
    s['pair200'] = api.comparison(dict(old=s['old'],new=s['new'],follow=s['follow200'])).get('replacement',{})
    s['closed'] = int(time.time())
    api.save(path,s)
    print(json.dumps(dict(version=3,generation=gen,comparison=s['comparison'],reservedMB=s['reservedMB'])))
