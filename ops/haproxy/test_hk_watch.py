"""Offline checks for optional private observations and watchdog advice."""
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_pipeline import allow_fixtures, exporter, manifest, update, watch, TEMPLATE


class Observations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = manifest()
        self.now = self.base['generatedAt']
        for i in range(20):
            self.base['nodes'].append(dict(self.base['nodes'][0], endpoint=f'198.18.{i}.1:443'))
        (self.root / 'cfdata-proxy-quality.json').write_text(json.dumps(self.base))
        self.ips = [f'203.0.113.{i+1}' for i in range(6)]
        (self.root / 'cfdata-hk-watch.json').write_text(json.dumps(self.ips))
        directory = self.root / 'cfdata-hk-history'
        directory.mkdir()
        self.path = directory / '20260101T000000Z.json'
        self.report = dict(startedAt=self.now-90, finishedAt=self.now, samples=[])
        for ip in self.ips:
            node = dict(self.base['nodes'][2], endpoint=ip+':443')
            self.report['samples'].append(dict(endpoint=node['endpoint'], outcome='qualified',
                                               colo='HKG', proof=node))
        mocks = [allow_fixtures(), patch.dict(os.environ, CFDATA_SOURCE_IP=self.base['sourceIP'],
                                             CF_HAPROXY_MAX_NODES='10'),
                 patch.object(exporter, 'CF_OFFICIAL_V4', [ipaddress.ip_network('203.0.113.0/24')])]
        for mock in mocks:
            mock.start()
            self.addCleanup(mock.stop)

    def exported(self):
        self.path.write_text(json.dumps(self.report))
        return json.loads(exporter.export(self.root))

    def test_reserve_survives_both_caps_and_is_backup_only(self):
        payload = self.exported()
        self.assertEqual(len(payload['nodes']), 20)
        selected, apac = update.validate_source(payload)
        self.assertEqual(len(selected), 10)
        self.assertEqual(sum(bool(n.get('hkWatch')) for n in selected), 2)
        rendered = update.build(TEMPLATE, selected, apac)
        lines = [s for s in rendered.splitlines() if '203.0.113.' in s]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(' check backup' in s for s in lines))
        self.assertEqual(len({n['endpoint'] for n in selected}), 10)

    def test_optional_samples_fail_closed_without_displacing_regular_nodes(self):
        for item in self.report['samples']:
            item['colo'] = 'NRT'
        self.assertFalse(any(n.get('hkWatch') for n in self.exported()['nodes']))
        for item in self.report['samples']:
            item['colo'] = 'HKG'
            item['proof']['rows'][0]['status'] = 200
        self.assertEqual(len(self.exported()['nodes']), 20)
        self.assertFalse(any(n.get('hkWatch') for n in self.exported()['nodes']))

    def test_future_or_stale_observations_never_mix_generations(self):
        for start, end in ((-3601, -3500), (-10, 1)):
            self.report.update(startedAt=self.now+start, finishedAt=self.now+end)
            self.assertFalse(any(n.get('hkWatch') for n in self.exported()['nodes']))


class Advice(unittest.TestCase):
    def test_only_recent_verified_evidence(self):
        data = manifest()
        now = data['generatedAt']
        status = dict(ok=True, sourceOK=True, sourceGeneratedAt=now, selected=data['nodes'])
        self.assertEqual(len(watch.proxy_evidence(status, now)), 3)
        self.assertFalse(watch.proxy_evidence(status, now+2701))
        self.assertFalse(watch.proxy_evidence(status, now-1))
        data['nodes'][0]['rows'][0]['bytes'] -= 1
        self.assertEqual(len(watch.proxy_evidence(status, now)), 2)
        status['ok'] = False
        self.assertFalse(watch.proxy_evidence(status, now))

    def test_once_per_proof_and_never_on_faults(self):
        state = {}
        proof = (1000, 65)
        good = dict(rc=0, httpCode=200, sizeBytes=4000000, ttfbSec=1, pureSpeedBps=15*125000)
        for change in (dict(rc=28), dict(sizeBytes=500000), dict(httpCode=503),
                       dict(ttfbSec=5), dict(pureSpeedBps=9*125000)):
            self.assertFalse(watch.proxy_grace(state, proof, good, dict(good, **change)))
        self.assertFalse(watch.proxy_grace(state, None, good, good))
        self.assertTrue(watch.proxy_grace(state, proof, good, good))
        self.assertFalse(watch.proxy_grace(state, proof, good, good))

    def test_initial_tie_only_above_floor(self):
        def entry(i, rate):
            return dict(name=f'cfbk{i:02}', endpoint=f'192.0.2.{i}:443', probe=dict(pureSpeedBps=rate*125000))
        a, b, c = entry(1, 30), entry(2, 27), entry(3, 26)
        evidence = {b['endpoint']: (1, 65), c['endpoint']: (1, 90)}
        self.assertIs(watch.initial_backup([a, b, c], a, evidence), b)
        self.assertIs(watch.initial_backup([a, c], a, evidence), a)
        self.assertIs(watch.initial_backup([a, b], a, {}), a)
        self.assertEqual(watch.choose_backup({}, None, a, 101)[1]['reason'], 'initial')
