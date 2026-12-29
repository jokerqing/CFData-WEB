"""Evaluate recent endpoint failures across peak boundaries and verify delayed downloads."""
import math
import cf_stability


class InvalidReview(ValueError):
    """Corrupt checks cannot displace active evidence or advance a generation."""


class KeepCurrent(Exception):
    """A pending or insufficient shortlist must not replace a working publication."""


def severity(rows, at):
    # Missing measuring infrastructure has no speed. Never turn it into a zero.
    valid = [(t, speed, trip, outcome) for t, speed, trip, outcome in rows
             if at - 86400 <= t <= at and speed is not None and outcome != 'unavailable']
    recent = valid[-6:]
    six_hours = [row for row in valid if row[0] >= at - 21600]
    trips = sum(row[2] for row in six_hours)
    # Legacy zeroes may be HTML or transport failures without supporting evidence.
    corroborated = sum(0 < v < 10 or outcome == 'failed' for _, v, _, outcome in six_hours)
    severe = sum(row[1] < 10 for row in recent)
    slow = sum(row[1] < 20 for row in valid)
    reasons = []
    if len(recent) == 6 and severe >= 4:
        reasons.append('recent_severe')
    if trips >= 2 and corroborated >= 2:
        reasons.append('repeated_trips')
    if len(valid) >= 12 and slow * 2 > len(valid):
        reasons.append('daily_slow')
    return dict(reasons=reasons, lastSixSevere=severe, trips6h=trips,
                samples24h=len(valid), slow24h=slow)


def history(directory, endpoints, at):
    result = {}
    with cf_stability.database(directory) as db:
        for ep in endpoints:
            rows = db.execute("""SELECT observed, mbps, tripped, outcome
                FROM observations LEFT JOIN challenge_checks USING(endpoint, observed)
                WHERE endpoint=? AND observed BETWEEN ? AND ? ORDER BY observed""",
                              (ep, at - 86400, at)).fetchall()
            result[ep] = severity(rows, at)
    return result


MAX_COLD_TTFB_SEC = 2.5
MIN_10MB_APPARENT_MBPS = 16.0
MIN_10MB_BODY_MBPS = 30.0


def review_rows(rows, start, end):
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError('incomplete delayed checks')
    speeds = []
    body_speeds = []
    ttfbs = []
    intervals = []
    outcomes = []
    for i, (r, size) in enumerate(zip(rows, (10_000_000, 20_000_000))):
        begin, checked = r['startedAt'], r['checkedAt']
        due = start + 300 if i == 0 else max(start + 720, rows[0]['startedAt'] + 420)
        if not due <= begin <= checked <= end or checked - begin > 30:
            raise ValueError('invalid delayed check timing')
        intervals.append([begin, checked])
        outcome = r['outcome']
        if outcome == 'ok':
            seconds = r['seconds']
            if (r['status'] != 206 or r['bytes'] != size or not 0 < seconds <= size * 8 / 1e7
                    or not math.isclose(size * 8 / 1e6 / seconds, r['mbps'], rel_tol=1e-6)):
                raise ValueError('invalid delayed download')
            speed = size * 8 / 1e6 / seconds
            ttfb = r.get('ttfb')
            body_speed = None
            if ttfb is not None:
                if (not isinstance(ttfb, (int, float)) or isinstance(ttfb, bool)
                        or not math.isfinite(ttfb) or not 0 < float(ttfb) < seconds):
                    raise ValueError('invalid delayed ttfb')
                body_speed = size * 8 / 1e6 / max(0.05, seconds - float(ttfb))
            speeds.append(speed)
            body_speeds.append(round(body_speed, 2) if body_speed is not None else None)
            ttfbs.append(round(float(ttfb), 4) if ttfb is not None else None)
            if speed >= 20:
                outcomes.append('pass')
            elif (i == 0 and body_speed is not None and float(ttfb) <= MAX_COLD_TTFB_SEC
                  and speed >= MIN_10MB_APPARENT_MBPS and body_speed >= MIN_10MB_BODY_MBPS):
                outcomes.append('pass')
            else:
                outcomes.append('slow')
        elif outcome in ('failed', 'unavailable', 'overlap'):
            speeds.append(None)
            body_speeds.append(None)
            ttfbs.append(None)
            outcomes.append('unavailable' if outcome == 'overlap' else outcome)
        else:
            raise ValueError('invalid check outcome')
    out = dict(outcomes=outcomes, mbps=speeds, fullMbps=speeds, intervals=intervals)
    if any(v is not None for v in body_speeds):
        out['bodyMbps'] = body_speeds
    if any(v is not None for v in ttfbs):
        out['ttfbSec'] = ttfbs
    return out


def screen(nodes, payload, directory, now):
    review = payload.get('candidateReview')
    if not review:
        raise KeepCurrent('waiting_for_review')
    start, end = review['startedAt'], review['finishedAt']
    gen = payload['generatedAt']
    if (review['generation'] != gen or not gen <= start <= end <= now + 60
            or not 1 <= len(review['rounds']) <= 8):
        raise ValueError('invalid review generation')
    endpoints = {n['endpoint'] for n in nodes}
    if not set(review['rounds']).issubset(endpoints):
        raise ValueError('unexpected reviewed endpoint')
    results = {ep: review_rows(rows, start, end) for ep, rows in review['rounds'].items()}
    try:
        records = history(directory, endpoints, end)
    except (OSError, cf_stability.sqlite3.Error) as exc:
        raise KeepCurrent('history_unavailable') from exc
    accepted = []
    for n in nodes:
        ep = n['endpoint']
        gate = records[ep]
        info = results.get(ep)
        gate['review'] = info
        outcomes = (info or {}).get('outcomes', [])
        if gate['reasons']:
            gate['decision'] = 'severe'
        elif 'failed' in outcomes or 'slow' in outcomes:
            gate['decision'] = 'retest_failed'
        else:
            eligible = outcomes == ['pass', 'pass'] and not n.get('hkWatch')
            gate['decision'] = 'eligible' if eligible else 'backup_only'
            item = dict(n, primaryEligible=eligible)
            if eligible and info:
                r2_full = info['mbps'][1]
                r2_body = (info.get('bodyMbps') or [None, None])[1]
                r2_ttfb = (info.get('ttfbSec') or [None, None])[1]
                if r2_full is not None:
                    item['retestFullMbps'] = round(r2_full, 2)
                if r2_body is not None:
                    item['retestBodyMbps'] = round(r2_body, 2)
                    item['retestMbps'] = round(r2_body, 2)
                    item['retestHasBody'] = True
                elif r2_full is not None:
                    item['retestMbps'] = round(r2_full, 2)
                    item['retestHasBody'] = False
                if r2_ttfb is not None:
                    item['retestTtfbSec'] = r2_ttfb
            accepted.append(item)
    return accepted, records
