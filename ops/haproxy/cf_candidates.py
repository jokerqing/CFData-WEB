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
             if at-86400 <= t <= at and speed is not None and outcome != 'unavailable']
    recent = valid[-6:]
    six_hours = [row for row in valid if row[0] >= at-21600]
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
                              (ep, at-86400, at)).fetchall()
            result[ep] = severity(rows, at)
    return result


def review_rows(rows, start, end):
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError('incomplete delayed checks')
    speeds = []
    outcomes = []
    for i, (r, size) in enumerate(zip(rows, (10_000_000, 20_000_000))):
        begin, checked = r['startedAt'], r['checkedAt']
        due = start+300 if i == 0 else max(start+720, rows[0]['startedAt']+420)
        if not due <= begin <= checked <= end or checked-begin > 30:
            raise ValueError('invalid delayed check timing')
        outcome = r['outcome']
        if outcome == 'ok':
            seconds = r['seconds']
            if (r['status'] != 206 or r['bytes'] != size or not 0 < seconds <= size*8/1e7
                    or not math.isclose(size*8/1e6/seconds, r['mbps'], rel_tol=1e-6)):
                raise ValueError('invalid delayed download')
            speed = size*8/1e6/seconds
            speeds.append(speed)
            outcomes.append('pass' if speed >= 20 else 'slow')
        elif outcome in ('failed', 'unavailable'):
            speeds.append(None)
            outcomes.append(outcome)
        else:
            raise ValueError('invalid check outcome')
    return dict(outcomes=outcomes, mbps=speeds)


def screen(nodes, payload, directory, now):
    review = payload.get('candidateReview')
    if not review:
        raise KeepCurrent('waiting_for_review')
    start, end = review['startedAt'], review['finishedAt']
    gen = payload['generatedAt']
    if (review['generation'] != gen or not gen <= start <= end <= now+60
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
        gate['review'] = results.get(ep)
        outcomes = results.get(ep, {}).get('outcomes', [])
        if gate['reasons']:
            gate['decision'] = 'severe'
        elif 'failed' in outcomes or 'slow' in outcomes:
            gate['decision'] = 'retest_failed'
        else:
            eligible = outcomes == ['pass', 'pass'] and not n.get('hkWatch')
            gate['decision'] = 'eligible' if eligible else 'backup_only'
            accepted.append(dict(n, primaryEligible=eligible))
    return accepted, records
