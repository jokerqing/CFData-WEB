"""One fresh, manifest-bound proxy transfer for a confirmed challenge page."""
import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import time


def measure(status, endpoint):
    unavailable = {'outcome': 'unavailable'}
    try:
        target = os.environ['CFDATA_SSH_TARGET']
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*', target):
            return unavailable
        if status.get('ok') is not True or not status.get('sourceOK'):
            return unavailable
        node = next(n for n in status['selected'] if n['endpoint'] == endpoint)
        if node['wsAttempts'] != 3 or not 0 < node['wsAverageMilliseconds'] <= 1200:
            return unavailable
        generation = int(status['sourceGeneratedAt'])
        digest = hashlib.sha256(endpoint.encode()).hexdigest()
        nonce = secrets.token_hex(16)
        args = ['ssh', '-T', '-i', '/etc/cf-haproxy/source_ed25519',
                '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=/etc/cf-haproxy/source_known_hosts',
                '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
                target, f'cf-proxy-check {generation} {digest} {nonce}']
        result = subprocess.run(args, capture_output=True, timeout=18, check=True)
        if len(result.stdout) > 1024:
            return unavailable
        data = json.loads(result.stdout)
        now = int(time.time())
        if (data['generation'] != generation or data['digest'] != digest
                or data['nonce'] != nonce or not now-300 <= data['checkedAt'] <= now+5):
            return unavailable
        row = data['row']
        if row == dict(status=0, bytes=0, seconds=0, mbps=0):
            return dict(outcome='failed', checkedAt=data['checkedAt'])
        if (row['status'] != 206 or row['bytes'] != 10_000_000
                or not 0 < row['seconds'] <= 8 or not math.isfinite(row['mbps'])
                or not math.isclose(80 / row['seconds'], row['mbps'], rel_tol=1e-6)):
            return unavailable
        speed = 80 / row['seconds']
        return dict(outcome='fast' if speed >= 50 else 'usable' if speed >= 20 else 'slow',
                    checkedAt=data['checkedAt'], mbps=speed, seconds=row['seconds'])
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError,
            StopIteration, AttributeError, ArithmeticError):
        return unavailable


def fallback(probe):
    if (probe and probe.get('httpCode') == 403 and probe.get('rc') == 0
            and probe.get('challenge') is True):
        return probe.get('challengeCheck') or {'outcome': 'unavailable'}
    return None
