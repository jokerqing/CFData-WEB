"""Synthetic, offline verification of the sustained trial."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cf_sustain as long
from test_peak_trial import node, ok, history, source, trial

START = 1767369600  # local midnight
GEN = START + 20*3600


class Sustained(unittest.TestCase):
    def test_exact_evidence(self):
        for size in (100,200):
            raw = dict(status=206,bytes=size*1_000_000,seconds=10,ttfb=2,midpoint=7,mbps=.8*size)
            row = trial.validated(raw,size)
            self.assertEqual(row['bodyMbps'],size)
            self.assertEqual(row['tailMbps'],size*4/3)
            for bad in (dict(ttfb=0),dict(midpoint=2),dict(bytes=99),dict(status=200),
                        dict(mbps=1000),dict(ttfb=float('nan')),dict(midpoint=10)):
                with self.assertRaises(ValueError):
                    trial.validated(dict(raw,**bad),size)
            self.assertFalse(long.clean(trial.validated(dict(raw,failure='timeout'),size)))

    def test_selection_safety_and_weights(self):
        n = node(1)
        ep = n['endpoint']
        h = history([n])
        for gate in ('severe','retest_failed'):
            self.assertFalse(long.eligible(n,h,[],{ep:dict(decision=gate)}))
        self.assertFalse(long.eligible(n,h,[ep],{}))
        self.assertFalse(long.eligible(dict(n,hkWatch=True),h,[],{}))
        h[ep]['blocked'] = ['recent_severe']
        self.assertFalse(long.eligible(n,h,[],{}))
        a,b = dict(ok(100),ttfb=1),dict(ok(150),bodyMbps=150,ttfb=1)
        stats = dict(factor=.8,probes=5,slow=2)
        self.assertEqual(long.score(a,b,stats)['total'],17.5+15+16+8+4)
        self.assertIsNone(long.score(a,dict(b,overlap=True),stats))
        self.assertIsNone(long.score(a,dict(b,mbps=19),stats))

    def test_hk_expansion_preserves_baseline(self):
        nodes = [dict(node(i),dc='HKG' if i<18 else 'NRT') for i in range(35)]
        baseline = source.trial_pool(nodes,[],lambda _:True)
        more = source.trial_pool(nodes,[],lambda _:True,expand=True)
        self.assertEqual(more[:20],baseline)
        self.assertEqual(len(more),26)
        batch = dict(manifest=dict(nodes=baseline))
        rotated = [long.extras(more,batch,history(more),[],i) for i in range(3)]
        self.assertEqual(len(set(sum(rotated,[]))),6)

    def test_busy_guard_and_overlap(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'state.json'
            s = dict(train200={},generation=GEN,reservedMB=0,deferred=0)
            with patch.object(long.time,'time',return_value=GEN+1290), patch.object(trial,'measure') as probe:
                self.assertFalse(long.advance(trial,path,s,'train200','a'))
                probe.assert_not_called()
            with patch.object(long.time,'time',return_value=GEN+1225), \
                    patch.object(long,'guard',side_effect=['up','up','different']), \
                    patch.object(trial,'measure',side_effect=[None,ok(200)]) as probe:
                self.assertFalse(long.advance(trial,path,s,'train200','a'))
                self.assertEqual(s['reservedMB'],0)
                self.assertTrue(long.advance(trial,path,s,'train200','a'))
                self.assertTrue(long.advance(trial,path,s,'train200','a'))
                self.assertEqual(probe.call_count,2)
                self.assertEqual(s['train200']['a']['outcome'],'overlap')
                self.assertEqual(s['reservedMB'],200)

    def test_source_reservation(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(source,'ROOT',Path(folder)):
            p = Path(folder)
            for name in ('cfdata-proxy-quality','active'):
                (p/(name+'.json')).write_text(json.dumps(dict(generatedAt=GEN)))
            with patch.object(source.time,'time',return_value=GEN+1222):
                self.assertTrue(source.slot(p,GEN,'200',47))
                (p/'pending.json').touch()
                self.assertFalse(source.slot(p,GEN,'200',47))
            with patch.object(source.time,'time',return_value=GEN+1295):
                self.assertFalse(source.slot(p,GEN,'100',32))
            (p/'cfdata-schedule.json').write_text(json.dumps(dict(times=['20:10'])))
            from datetime import datetime
            scan = datetime(2026,1,1,20,10).timestamp()
            self.assertTrue(source.near_scan(p,scan+55,53,scan-600))
            self.assertTrue(source.near_scan(p,scan-720-50,53,scan-1600))

    def test_roundtrip(self):
        nodes = [node(i,100+i,hk=True) for i in range(10)]
        eps = [n['endpoint'] for n in nodes]
        h = {e:dict(v,slow=0) for e,v in history(nodes).items()}
        base = dict(manifest=dict(generatedAt=GEN,nodes=nodes[:8]),new=eps[:3],closed=False,
                    small={e:ok(90) for e in eps[:8]},large={e:ok(95) for e in eps[:8]})
        data = dict(generatedAt=GEN,nodes=nodes)
        clock = [GEN+382]
        calls = []
        def probe(gen,ep,size,sustained):
            calls.append((ep,size))
            return dict(ok(75 if clock[0]>GEN+1300 else 120+eps.index(ep)),ttfb=2,bodyMbps=180,
                        startedAt=clock[0],checkedAt=clock[0]+1,bytes=size*1_000_000)
        validator = {'validate_source':lambda *_a,**_kw:None}
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,CF_TRIAL_START=str(START)), \
                patch.object(trial,'LIVE',Path(root)), patch.object(trial,'STATE',Path(root)/'trial'), \
                patch.object(trial.runpy,'run_path',return_value=validator),patch.object(long,'guard',return_value='ok'), \
                patch.object(trial,'fetch',return_value=dict(manifest=data)),patch.object(trial,'measure',side_effect=probe), \
                patch.object(trial,'incumbent',return_value=(eps[:2],[])),patch.object(trial,'read_history',return_value=h), \
                patch.object(long.time,'time',side_effect=lambda:clock[0]):
            trial.STATE.mkdir()
            trial.save(trial.LIVE/'status.json',dict(ok=True,sourceGeneratedAt=GEN))
            trial.save(trial.LIVE/f'candidates-{GEN}.json',dict(generation=GEN,outcome='accepted',candidates={}))
            trial.save(trial.STATE/f'v2-{GEN}.json',base)
            long.run(trial,GEN+1)
            self.assertFalse(calls)
            long.run(trial,GEN)
            self.assertEqual(len(calls),2)
            base['closed'] = True
            trial.save(trial.STATE/f'v2-{GEN}.json',base)
            clock[0] = GEN+1222
            long.run(trial,GEN)
            self.assertEqual([n for _,n in calls],[10]*2+[50]*2+[100]*6+[200]*3)
            clock[0] = GEN+1342
            long.run(trial,GEN)
            count = len(calls)
            long.run(trial,GEN)
            self.assertEqual(len(calls),count)
            d = json.loads((trial.STATE/f'v3-{GEN}.json').read_bytes())
            self.assertEqual(d['comparison']['old']['new']['medianMbps'],75)
            self.assertEqual(d['comparison']['old']['changePct'],0)
            self.assertEqual(len(d['follow200']),2)
            self.assertLessEqual(d['reservedMB'],long.CAP_MB)
            self.assertEqual(d['reservedMB'],sum(n for _,n in calls))
            self.assertEqual(len(d['scores']),3)
            self.assertEqual(json.loads((trial.STATE/f'v2-{GEN}.json').read_bytes()),base)
