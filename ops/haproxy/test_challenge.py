"""No external network, real credentials, or production state."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cf_challenge as challenge
import cf_stability as history
from test_pipeline import allow_fixtures, exporter, manifest, watch


class Challenge(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        wd_patch = patch.multiple(
            watch,
            DIR=self.root,
            CONFIG=self.root / 'haproxy.cfg',
            STATUS_FILE=self.root / 'status.json',
            STATE_FILE=self.root / 'watchdog-state.json',
            REPORT_FILE=self.root / 'watchdog.json',
            LOCK_FILE=self.root / 'watchdog.lock',
            ADMIN_SOCK=str(self.root / 'admin.sock'),
        )
        wd_patch.start()
        self.addCleanup(wd_patch.stop)
        self.data = manifest()
        self.node = self.data['nodes'][0]
        self.ep = self.node['endpoint']
        self.now = self.data['generatedAt']
        self.digest = hashlib.sha256(self.ep.encode()).hexdigest()
        self.nonce = '1'*32
        self.status = dict(ok=True, sourceOK=True, selected=[self.node], sourceGeneratedAt=self.now)

    def test_restricted_export(self):
        (self.root / 'cfdata-proxy-quality.json').write_text(json.dumps(self.data))
        cmd = f'cf-proxy-check {self.now} {self.digest} {self.nonce}'
        with allow_fixtures(), patch.object(subprocess, 'run') as run:
            for bad in [cmd.replace(str(self.now), '1', 1), cmd.replace(self.digest, '0'*64), cmd+' extra']:
                with self.assertRaises((ValueError, StopIteration)):
                    exporter.dispatch(self.root, bad)
            run.assert_not_called()
            run.return_value.stdout = b'{}'
            self.assertEqual(json.loads(exporter.dispatch(self.root, cmd))['nonce'], self.nonce)
            self.assertEqual(run.call_args.kwargs['input'], self.ep.encode())

    def test_binding_age_and_range(self):
        def request(**changes):
            data = dict(generation=self.now, checkedAt=self.now, digest=self.digest, nonce=self.nonce,
                        row=dict(status=206, bytes=10_000_000, seconds=1.6, mbps=50))
            data.update(changes)
            with patch.dict(os.environ, CFDATA_SSH_TARGET='user@example.org'), \
                    patch.object(challenge.secrets, 'token_hex', return_value=self.nonce), \
                    patch.object(subprocess, 'run') as run:
                run.return_value.stdout = json.dumps(data).encode()
                return challenge.measure(self.status, self.ep)['outcome']
        self.assertEqual(request(), 'fast')
        self.assertEqual(request(row=dict(status=0, bytes=0, seconds=0, mbps=0)), 'failed')
        for change in [dict(checkedAt=self.now-301), dict(checkedAt=self.now+60), dict(generation=0),
                       dict(nonce=''), dict(digest=''), dict(row={})]:
            self.assertEqual(request(**change), 'unavailable')
        for change in [dict(status=200), dict(bytes=9999999), dict(seconds=9), dict(mbps=99)]:
            row = dict(status=206, bytes=10_000_000, seconds=1.6, mbps=50)
            row.update(change)
            self.assertEqual(request(row=row), 'unavailable')

    def test_only_explicit_challenge(self):
        for rc, code, marker, trigger in [(0, 403, 'challenge', True), (0, 403, '', False),
                                          (28, 403, 'challenge', False), (0, 403, 'other', False),
                                          (28, 200, '', False), (0, 200, 'challenge', False)]:
            response = subprocess.CompletedProcess([], rc, f'{code} 1000 5000 1 2 {marker}', '')
            with patch.object(subprocess, 'run', return_value=response), \
                    patch.object(challenge, 'measure', return_value=dict(outcome='fast', mbps=60)) as m:
                p = watch.measured(dict(ip='192.0.2.1', port=443, endpoint=self.ep), self.status)
            self.assertEqual(m.called, trigger)
            self.assertEqual(watch.is_pass(p, watch.TRIP_MIN_SPEED), trigger)
            self.assertEqual(watch.is_usable(p), trigger)
            if trigger:
                self.assertEqual(watch.probe_speed(dict(probe=p)), 60*125000)
                self.assertFalse(watch.proxy_grace({}, (self.now, 60), p, p))

    def test_slow_active_backup_keeps_dwell_but_failure_does_not(self):
        active = dict(name='a', endpoint='a', probe=dict(httpCode=403, rc=0, challenge=True,
                      challengeCheck=dict(outcome='slow', mbps=15)))
        best = dict(name='b', endpoint='b', probe=dict(httpCode=200, pureSpeedBps=5000000))
        self.assertFalse(watch.is_pass(active['probe'], watch.TRIP_MIN_SPEED))
        selected, result = watch.choose_backup({}, active, best, self.now)
        self.assertEqual((selected, result['reason']), (active, 'minimum_dwell'))
        active['probe']['challengeCheck'] = dict(outcome='failed')
        selected, result = watch.choose_backup({}, active, best, self.now)
        self.assertEqual((selected, result['reason']), (best, 'emergency'))

    def test_history_and_thresholds(self):
        server = dict(name='cf01', endpoint=self.ep)
        self.now -= self.now % 60
        for i, (outcome, mbps, expected) in enumerate([
                ('fast', 62, 62), ('usable', 32, 32), ('usable', 20, 20),
                ('slow', 19, 19), ('failed', None, 0), ('unavailable', None, None)]):
            check = dict(outcome=outcome)
            if mbps:
                check['mbps'] = mbps
            p = dict(httpCode=403, rc=0, challenge=True, challengeCheck=check, pureSpeedBps=1)
            self.assertEqual(watch.is_pass(p, watch.RECOVER_MIN_SPEED), i < 2)
            self.assertEqual(watch.is_pass(p, watch.TRIP_MIN_SPEED), i < 3)
            history.record(self.root, self.now+i, [server], {'cf01':'UP'}, {},
                           [dict(name='cf01', retryProbe=p)], ['cf01'] if i >= 3 else [])
            with history.database(self.root) as db:
                self.assertEqual(db.execute('SELECT mbps FROM observations WHERE observed=?',
                                            (self.now+i,)).fetchone()[0], expected)
        with patch.object(history, 'peak', return_value=history.peak(self.now)):
            score = history.scores(self.root, self.now+7, [self.ep])[self.ep]
        self.assertEqual((score['probes'], score['slow'], score['trips']), (5, 2, 2))

    def test_recovery_is_fresh_and_only_watchdog_owned(self):
        config = self.root / 'cfg'
        config.write_text('backend cloudflare_nodes\n server cf01 192.0.2.1:443 check\n'
                          ' server cf02 192.0.2.2:443 check\n server cf03 192.0.2.3:443 check\n')
        state = self.root / 'state'
        state.write_text(json.dumps(dict(nodes=dict(cf01=dict(endpoint=self.ep, tripped_by_watchdog=True)))))
        def probe(ip, port):
            if ip == '192.0.2.1':
                return dict(httpCode=403, rc=0, challenge=True, pureSpeedBps=100)
            return dict(httpCode=200, ttfbSec=1, sizeBytes=6000000, pureSpeedBps=8000000)
        with patch.multiple(watch, DIR=self.root, CONFIG=config, STATUS_FILE=self.root/'status',
                            LOCK_FILE=self.root/'lock', STATE_FILE=state, REPORT_FILE=self.root/'report',
                            probe_node=probe, get_haproxy_statuses=lambda failures=None:
                            dict(cf01='MAINT', cf02='UP', cf03='MAINT')), \
                patch.object(watch, 'hap_cmd', return_value='') as cmd, \
                patch.object(challenge, 'measure') as m, contextlib.redirect_stdout(io.StringIO()):
            good = dict(outcome='usable', mbps=35)
            m.side_effect = [good, dict(outcome='failed'), good, good]
            for _ in range(3):
                self.assertEqual(watch.main(), 0)
                cmd.assert_not_called()
            self.assertEqual(watch.main(), 0)
            cmd.assert_called_once_with('set server cloudflare_nodes/cf01 state ready')
            self.assertEqual(m.call_count, 4)
