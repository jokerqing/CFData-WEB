"""Synthetic candidate histories and staged publication. No production destinations."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import cf_candidates as gates
import cf_retest as stage
from test_pipeline import allow_fixtures, exporter, manifest, update, TEMPLATE, watch


def download(ep, size):
    return dict(outcome='ok', status=206, bytes=size, seconds=size*8/40_000_000, mbps=40)


class Candidates(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.dir = Path(root.name)
        self.data = manifest()
        self.now = int(time.time())-900
        self.data['generatedAt'] = self.now
        for n in self.data['nodes']:
            n['checkedAt'] = self.now
        self.ep = self.data['nodes'][0]['endpoint']
        for ctx in (allow_fixtures(), patch.dict(os.environ, CFDATA_SOURCE_IP=self.data['sourceIP'],
                                                CF_HAPROXY_MAX_NODES='10')):
            ctx.start()
            self.addCleanup(ctx.stop)

    def tick(self, delay, probe=download):
        return stage.advance(self.dir, self.data, probe, lambda: self.now+delay)

    def reviewed(self):
        self.tick(300)
        self.assertTrue(self.tick(720))
        return json.loads((self.dir/'active.json').read_bytes())

    def test_windows_cross_peak_and_ignore_missing_probes(self):
        at = self.now
        rows = [(at-10+i, v, 0, None) for i, v in enumerate([2, 3, 5, 8, 99, 99])]
        rows.append((at, None, 1, 'unavailable'))
        self.assertEqual(gates.severity(rows, at)['reasons'], ['recent_severe'])
        self.assertEqual(gates.severity(rows, at+86500)['reasons'], [])
        rows = [(at-300, 0, 1, None), (at, 0, 1, None)]
        self.assertFalse(gates.severity(rows, at)['reasons'])
        rows = [(at-300, 0, 1, 'failed'), (at, .8, 1, None)]
        self.assertEqual(gates.severity(rows, at)['reasons'], ['repeated_trips'])
        self.assertFalse(gates.severity(rows, at+21600)['reasons'])
        rows = [(at-20+i, 19 if i<6 else 20, 0, None) for i in range(12)]
        self.assertFalse(gates.severity(rows, at)['reasons'])
        rows.append((at, 19, 0, None))
        self.assertEqual(gates.severity(rows, at)['reasons'], ['daily_slow'])

    def test_delays_and_restart(self):
        calls = []
        def check(ep, size):
            calls.append(size)
            return download(ep, size)
        self.assertFalse(self.tick(299, check))
        self.assertEqual(calls, [])
        self.assertFalse(self.tick(350, check))
        self.assertFalse(self.tick(720, check))
        self.assertFalse((self.dir/'active.json').exists())
        self.assertTrue(self.tick(770, check))
        self.assertFalse(self.tick(780, check))
        self.assertEqual(calls, [10_000_000]*3+[20_000_000]*3)

    def test_reject_replay_and_incomplete_proofs(self):
        payload = self.reviewed()
        def validate():
            update.validate_source(payload, history_dir=self.dir, audit={})
        validate()
        review = payload['candidateReview']
        for key, value in [('generation', 1), ('finishedAt', self.now+400)]:
            with patch.dict(review, {key:value}), self.assertRaises(ValueError):
                validate()
        second = review['rounds'][self.ep][1]
        for field, value in [('status', 200), ('bytes', 10_000_000), ('mbps', 99),
                             ('seconds', float('nan')), ('startedAt', self.now+700)]:
            with patch.dict(second, {field:value}), self.assertRaises(ValueError):
                validate()

    def test_missing_or_failed_review_preserves_pool(self):
        with self.assertRaises(gates.KeepCurrent):
            update.validate_source(self.data, history_dir=self.dir, audit={})
        d = self.reviewed()
        for rows in d['candidateReview']['rounds'].values():
            rows[1]['outcome'] = 'failed'
        with self.assertRaises(gates.KeepCurrent):
            update.validate_source(d, history_dir=self.dir, audit={})

    def test_blocked_node_never_reenters_via_diversity(self):
        for i in range(2, 12):
            self.data['nodes'].append(dict(self.data['nodes'][0], endpoint=f'203.0.113.{i}:443',
                                           minimumMbps=self.data['nodes'][0]['minimumMbps']))
        self.data['nodes'][-1].update(hkWatch=True, dc='HKG')
        d = self.reviewed()
        review = d['candidateReview']['rounds']
        self.assertEqual(len(review), 8)
        self.assertNotIn(self.data['nodes'][-1]['endpoint'], review)
        with gates.cf_stability.database(self.dir) as db:
            for i in range(6):
                db.execute('INSERT INTO observations VALUES (?,?,?,?,?,?,?)',
                           (self.ep, self.now-i, i%2, 1, 0, 0, 0))
        other = next(e for e in review if e != self.ep)
        review[other][0]['outcome'] = 'unavailable'
        audit = {}
        nodes, apac = update.validate_source(d, history_dir=self.dir, audit=audit)
        primary, backup, _ = watch.parse_backend_servers(update.build(TEMPLATE, nodes, apac))
        self.assertEqual(audit[self.ep]['decision'], 'severe')
        self.assertEqual(audit[other]['decision'], 'backup_only')
        self.assertNotIn(self.ep, [n['endpoint'] for n in primary+backup])
        self.assertTrue(primary)
        self.assertTrue(all(audit[n['endpoint']]['decision']=='eligible' for n in primary))
        self.assertTrue(any(n['hkWatch'] for n in nodes))

    def test_review_cannot_bypass_checks_when_audit_is_omitted(self):
        d = self.reviewed()
        with self.assertRaises(gates.KeepCurrent):
            update.validate_source(d)
        d['candidateReview']['rounds'][self.ep][1]['status'] = 200
        with self.assertRaises(gates.InvalidReview):
            update.validate_source(d, history_dir=self.dir)

    def test_challenge_speeds_do_not_inherit_html_zeroes(self):
        with gates.cf_stability.database(self.dir) as db:
            for i in range(6):
                db.execute('INSERT INTO observations VALUES (?,?,?,?,?,?,?)',
                           (self.ep, self.now-i, i%2, 36.5, 0, 0, 0))
                db.execute('INSERT INTO challenge_checks VALUES (?,?,?,?)',
                           (self.ep, self.now-i, 'usable', self.now-i))
        result = gates.history(self.dir, [self.ep], self.now)[self.ep]
        self.assertEqual((result['lastSixSevere'], result['slow24h'], result['reasons']), (0,0,[]))

    def test_unavailable_is_not_a_failed_download(self):
        d = self.reviewed()
        rows = d['candidateReview']['rounds'][self.ep]
        rows[0]['outcome'] = 'unavailable'
        nodes, audit = gates.screen(d['nodes'], d, self.dir, time.time())
        self.assertEqual(audit[self.ep]['decision'], 'backup_only')
        rows[0]['outcome'] = 'failed'
        nodes, audit = gates.screen(d['nodes'], d, self.dir, time.time())
        self.assertEqual(audit[self.ep]['decision'], 'retest_failed')
        rows[0].update(outcome='ok', seconds=5, mbps=16)
        nodes, audit = gates.screen(d['nodes'], d, self.dir, time.time())
        self.assertEqual(audit[self.ep]['decision'], 'retest_failed')

    def test_keep_previous_challenge_target_while_pending(self):
        previous = self.reviewed()
        self.now += 60
        self.data['generatedAt'] = self.now
        with patch.object(stage, 'STATE', self.dir):
            self.assertFalse(self.tick(300))
            self.assertEqual(json.loads(stage.published()), previous)
            self.assertTrue(self.tick(720))
            self.assertEqual(json.loads(stage.published(previous['generatedAt'])), previous)
            self.assertEqual(json.loads(exporter.dispatch(self.dir,'cfdata-export',stage.published))
                             ['generatedAt'], self.now)
            with self.assertRaises(ValueError):
                stage.published(123)
