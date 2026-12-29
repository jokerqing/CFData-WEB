"""One fresh, manifest-bound proxy transfer for a confirmed challenge page."""
import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import time

BINDING_MAX_AGE = 14400
MAX_COLD_TTFB_SEC = 2.5
MIN_FULL_MBPS_FOR_BODY_CREDIT = 16.0


def measure(status, endpoint):
    unavailable = {'outcome': 'unavailable'}
    try:
        target = os.environ['CFDATA_SSH_TARGET']
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*', target):
            return unavailable
        if status.get('ok') is not True or not status.get('sourceOK'):
            return unavailable
        now_pre = int(time.time())
        generation = int(status['sourceGeneratedAt'])
        if not now_pre - BINDING_MAX_AGE <= generation <= now_pre + 60:
            return unavailable
        node = next(n for n in status['selected'] if n['endpoint'] == endpoint)
        if node['wsAttempts'] != 3 or not 0 < node['wsAverageMilliseconds'] <= 1200:
            return unavailable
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
                or data['nonce'] != nonce or not now - 300 <= data['checkedAt'] <= now + 5):
            return unavailable
        row = data['row']
        if row == dict(status=0, bytes=0, seconds=0, mbps=0):
            return dict(outcome='failed', checkedAt=data['checkedAt'])
        if (row['status'] != 206 or row['bytes'] != 10_000_000
                or not 0 < row['seconds'] <= 8 or not math.isfinite(row['mbps'])
                or not math.isclose(80 / row['seconds'], row['mbps'], rel_tol=1e-6)):
            return unavailable
        full_mbps = 80.0 / row['seconds']
        speed = full_mbps
        extra = {'fullMbps': round(full_mbps, 4), 'apparentMbps': round(full_mbps, 2)}
        ttfb = row.get('ttfb')
        if ttfb is not None:
            if (not isinstance(ttfb, (int, float)) or isinstance(ttfb, bool)
                    or not math.isfinite(ttfb) or not 0 < float(ttfb) < row['seconds']):
                return unavailable
            ttfb_f = float(ttfb)
            body_mbps = 80.0 / max(0.20, row['seconds'] - ttfb_f)
            extra['ttfbSec'] = round(ttfb_f, 3)
            extra['bodyMbps'] = round(body_mbps, 4)
            # Only credit body throughput when cold TTFB is bounded and full transfer is healthy.
            if ttfb_f <= MAX_COLD_TTFB_SEC and full_mbps >= MIN_FULL_MBPS_FOR_BODY_CREDIT:
                speed = min(body_mbps, full_mbps * 2.2)
        outcome = (
            'fast' if (speed >= 50 and (ttfb is None or full_mbps >= 22.0))
            else 'usable' if speed >= 20
            else 'slow'
        )
        return dict(outcome=outcome, checkedAt=data['checkedAt'], mbps=round(speed, 4),
                    seconds=row['seconds'], **extra)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError,
            StopIteration, AttributeError, ArithmeticError):
        return unavailable


def fallback(probe):
    if (probe and probe.get('httpCode') == 403 and probe.get('rc') == 0
            and probe.get('challenge') is True):
        return probe.get('challengeCheck') or {'outcome': 'unavailable'}
    return None
