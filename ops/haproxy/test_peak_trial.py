"""Offline fixtures for independent peak measurements and selection."""
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cf_peak_trial as trial
import cf_trial_export as source
from test_pipeline import manifest, exporter, allow_fixtures


def node(i, speed=100, ws=900, hk=False, watch=False):
    return dict(endpoint=f'198.18.{i}.1:443', wsAverageMilliseconds=ws,
                minimumMbps=speed-1, hkWatch=watch, hkOfficial=hk,
                rows=[dict(mbps=v) for v in (speed-1,speed,speed+1)])


def history(nodes):
    return {n['endpoint']:dict(blocked=[],factor=1,probes=2) for n in nodes}


def ok(v):
    return dict(outcome='ok',mbps=v)


class Trial(unittest.TestCase):
    def test_calendar_boundaries(self):
        t = int(datetime(2026,1,2,tzinfo=trial.LOCAL).timestamp())
        for day in range(4):
            for hour in (18,19,21,22,23):
                self.assertEqual(trial.in_window(t+day*86400+hour*3600,t),
                                 day<3 and 19<=hour<23)

    def test_competing_hk_and_dedup(self):
        nodes = [dict(node(i,120-i), dc='HKG' if i<12 else 'NRT') for i in range(30)]
        reserves = [node(1,watch=True),node(31,watch=True),node(32,watch=True)]
        pool = source.trial_pool(nodes,reserves,lambda _:True)
        self.assertEqual(len(pool),20)
        self.assertEqual(len(set(n['endpoint'] for n in pool)),20)
        self.assertEqual(sum(n['hkOfficial'] for n in pool),6)
        self.assertEqual(sum(n['hkWatch'] for n in pool),2)
        self.assertFalse(next(n for n in pool if n['endpoint']==nodes[1]['endpoint'])['hkWatch'])

    def test_slots_and_exploration(self):
        nodes = [node(i,130-i,990,hk=5<=i<=9) for i in range(12)]
        nodes.append(node(12,150,1100))
        hist = history(nodes)
        hist[nodes[0]['endpoint']]['blocked'] = ['daily_slow']
        up = [nodes[11]['endpoint']]
        chosen = trial.shortlist(nodes,hist,up,[nodes[1]['endpoint']])
        self.assertEqual(len(chosen),8)
        self.assertIn(up[0],chosen)
        self.assertIn(nodes[12]['endpoint'],chosen)
        self.assertEqual(sum(n['hkOfficial'] and n['endpoint'] in chosen for n in nodes),3)
        self.assertNotIn(nodes[0]['endpoint'],chosen)
        self.assertNotIn(nodes[1]['endpoint'],chosen)

    def test_scores_and_observation_only(self):
        nodes = [node(1,120,990),node(2,140,1051),node(3,80,750),node(4,160,995)]
        eps = [n['endpoint'] for n in nodes]
        h = history(nodes)
        h[eps[3]]['factor'] = .7
        s = dict(manifest=dict(nodes=nodes),history=h,small={e:ok(30) for e in eps},
                 large={e:ok(100) for e in eps})
        selected,scores = trial.select(s,[],[])
        self.assertEqual(selected[0],eps[0])
        self.assertAlmostEqual(scores[eps[0]],107.85)
        self.assertNotIn(eps[1],scores)
        s['grades'] = {eps[0]:'D',eps[1]:'S+'}
        self.assertEqual(trial.select(s,[],[])[0],selected)
        h[eps[0]]['blocked'] = ['recent_severe']
        s['small'][eps[2]]=ok(12)
        self.assertEqual(trial.select(s,[],[eps[3]])[0],[])

    def test_observation_and_matching(self):
        self.assertEqual(trial.grade(ok(120),{}),'unconfirmed')
        self.assertEqual(trial.grade(ok(155),ok(125)),'S')
        self.assertEqual(trial.grade(ok(165),ok(155)),'S+')
        self.assertEqual(trial.grade(ok(110),ok(85)),'A')
        s = dict(old=['a','b'],new=['b','c'],large={'c':ok(199)},
                 follow={'a':ok(60),'b':ok(80)})
        result = trial.comparison(s)
        self.assertFalse(result['independent'])
        self.assertEqual(result['new']['medianMbps'],80)
        self.assertEqual(result['old']['medianMbps'],70)
        self.assertEqual(result['shared'],1)
        self.assertEqual(trial.interleave(['a','b'],['b','c'],False),['a','b','c'])

    def test_reject_invalid_range(self):
        good = dict(status=206,bytes=50_000_000,seconds=4,mbps=100,ttfb=.4)
        self.assertTrue(trial.passed(trial.validated(good,50)))
        for row in (dict(bytes=20_000_000),dict(ttfb=6),dict(status=200),
                    dict(mbps=101),dict(seconds=21)):
            with self.assertRaises(ValueError):
                trial.validated(dict(good,**row),50)
        self.assertFalse(trial.passed(trial.validated(dict(good,failure='timeout'),50)))
        self.assertFalse(trial.passed(trial.validated(None,50)))

    def test_cannot_substitute_nonce(self):
        with patch.object(trial,'fetch',return_value=dict(generation=42,digest='x',nonce='x',size=50)):
            with self.assertRaises(ValueError):
                trial.measure(42,node(1)['endpoint'],50)

    def test_legacy_export_is_unchanged(self):
        with tempfile.TemporaryDirectory() as directory, allow_fixtures():
            root = Path(directory)
            (root/'cfdata-proxy-quality.json').write_text(json.dumps(manifest()))
            raw = exporter.export(root)
            self.assertEqual(exporter.dispatch(root,'cfdata-export'),raw)
            self.assertNotIn('hkOfficial',json.loads(raw)['nodes'][0])
            self.assertIn('hkOfficial',json.loads(exporter.export(root,trial=True))['nodes'][0])

    def test_follow_budget_prioritizes_a_control(self):
        for reverse in (False,True):
            q=trial.follow_queue(['a','b'],['c','d','e'],480,reverse)
            self.assertEqual(len(q),3)
            self.assertIn('a',q)
            self.assertIn('c',q)
            self.assertEqual(len(q),len(set(q)))
        self.assertEqual(trial.follow_queue(['a'],['a','b'],480,False),['a','b'])

    def test_only_comparable_followups_enter_nightly_change(self):
        data = dict(manifest=dict(generatedAt=1800000000), reservedMB=140,
                    small={}, large={}, follow={'a':dict(ok(50),startedAt=100),
                    'b':dict(ok(100),startedAt=120)},old=['a'],new=['b'],closed=123)
        with tempfile.TemporaryDirectory() as folder, patch.object(trial, 'STATE', Path(folder)):
            trial.save(trial.STATE/'v2-1.json',data)
            data['follow']['b']['startedAt'] = 600
            trial.save(trial.STATE/'v2-2.json',data)
            data['follow']['b']=dict(outcome='failed',startedAt=120)
            trial.save(trial.STATE/'v2-3.json',data)
            trial.write_summary()
            report = json.loads((trial.STATE/'summary.json').read_bytes())
            night = next(iter(report['nightly'].values()))
            self.assertEqual((night['batches'],night['paired'],night['medianChangePct']),(3,1,100))

    def test_timer_round_trip_without_production_writes(self):
        midnight = int(datetime(2026,1,3,tzinfo=trial.LOCAL).timestamp())
        gen = midnight + 19*3600
        nodes = [node(i,120-i,980,hk=i<4) for i in range(8)]
        data = dict(generatedAt=gen,nodes=nodes)
        packet = dict(version=2,manifest=data,shared={})
        up = [nodes[0]['endpoint'],nodes[1]['endpoint']]
        clock = [gen]
        calls = []
        def transfer(g,e,size):
            calls.append((g,e,size))
            return dict(ok(105),startedAt=clock[0],checkedAt=clock[0]+1,bytes=size*1_000_000)
        validator = {'validate_source':lambda *_args,**_kwargs:None}
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,CF_TRIAL_START=str(midnight)), \
                patch.object(trial,'LIVE',Path(root)), patch.object(trial,'STATE',Path(root)/'trial'), \
                patch.object(trial.runpy,'run_path',return_value=validator), \
                patch.object(trial,'fetch',return_value=packet), patch.object(trial,'measure',side_effect=transfer), \
                patch.object(trial,'incumbent',return_value=(up,[])), \
                patch.object(trial,'read_history',return_value=history(nodes)), \
                patch.object(trial.time,'time',side_effect=lambda:clock[0]):
            prod = Path(root)/'status.json'
            original = json.dumps(dict(ok=True,sourceGeneratedAt=gen))
            prod.write_text(original)
            (Path(root)/f'candidates-{gen}.json').write_text('{}')
            for delay,count in [(120,0),(360,8),(727,8),(781,16),(1210,19),(1300,19)]:
                clock[0] = gen+delay
                trial.run()
                self.assertEqual(len(calls),count)
            state = json.loads((trial.STATE/f'v2-{gen}.json').read_bytes())
            self.assertEqual(state['reservedMB'],630)
            self.assertEqual(len(state['new']),3)
            self.assertTrue(state['closed'])
            self.assertEqual(prod.read_text(),original)
            self.assertTrue(all(x[2]==50 for x in calls[8:]))

    def test_control_is_selected_before_followup_and_reported_separately(self):
        old,new = ['a','b'],['a','c','d']
        self.assertEqual(trial.follow_queue(old,new,450,False),['b','c','a'])
        self.assertEqual(trial.follow_queue(old,new,450,True),['c','b','a'])
        s = dict(old=old,new=new,follow={'b':dict(ok(60),startedAt=101),
                                          'c':dict(ok(90),startedAt=125)})
        stats = trial.comparison(s)
        self.assertFalse(stats['independent'])
        self.assertEqual(stats['replacement']['changePct'],50)
        s['follow']['c']['startedAt']=240
        self.assertNotIn('changePct',trial.comparison(s)['replacement'])

    def test_oneshot_busy_and_pending_start(self):
        with patch.object(source.subprocess, 'check_output', return_value='inactive\n\nactivating\n'):
            self.assertTrue(source.running())
        with patch.object(source.subprocess, 'check_output', return_value='inactive\n\ninactive\n'):
            self.assertFalse(source.running())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'cfdata-schedule.json').write_text(json.dumps(dict(times=['20:10'])))
            event = datetime(2026,2,1,20,10).timestamp()
            self.assertTrue(source.near_scan(root,event-720-12))
            self.assertTrue(source.near_scan(root,event-15))
            self.assertFalse(source.near_scan(root,event-100))

    def test_overlap_cannot_confirm_speed_or_improvement(self):
        sample = dict(ok(112), startedAt=101, overlap=True)
        s = dict(old=['a'],new=['b'],follow={'a':dict(ok(60),startedAt=100),'b':sample})
        c = trial.comparison(s)
        self.assertFalse(c['independent'])
        self.assertEqual(c['new']['overlap'],1)
        self.assertIsNone(c['new']['medianMbps'])
        self.assertNotIn('changePct',c['replacement'])
        self.assertEqual(trial.grade(ok(106),sample),'unconfirmed')
