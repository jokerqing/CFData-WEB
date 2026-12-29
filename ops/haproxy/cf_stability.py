"""Local, bounded endpoint history. Neither source data nor server names supply scores."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
from statistics import median

import cf_challenge

WEEK = 7 * 86400
LOCAL = timezone(timedelta(hours=8))


def peak(ts):
    return 19 <= datetime.fromtimestamp(ts, LOCAL).hour < 23


@contextmanager
def database(directory):
    path = directory / "stability.sqlite3"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    db = sqlite3.connect(path, timeout=2)
    try:
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS observations (
                endpoint TEXT, observed INTEGER, peak INTEGER, mbps REAL,
                unhealthy INTEGER, tripped INTEGER, failures INTEGER,
                PRIMARY KEY(endpoint, observed))""")
            db.execute("""CREATE TABLE IF NOT EXISTS snapshot (
                id INTEGER PRIMARY KEY, generation INTEGER, scores TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS challenge_checks (
                endpoint TEXT, observed INTEGER, outcome TEXT, checked INTEGER,
                PRIMARY KEY(endpoint, observed))""")
            db.execute("""CREATE TABLE IF NOT EXISTS probe_details (
                endpoint TEXT, observed INTEGER, kind TEXT,
                direct_mbps REAL, proxy_mbps REAL, full_mbps REAL,
                body_mbps REAL, ttfb_sec REAL,
                PRIMARY KEY(endpoint, observed))""")
            yield db
    finally:
        db.close()


def _direct_valid(probe):
    if not probe or probe.get("rc", 0) != 0 or probe.get("httpCode") != 200 or probe.get("partial"):
        return False
    expected = int(probe.get("expectedBytes") or 0)
    size = int(probe.get("sizeBytes") or 0)
    if expected and size < expected:
        return False
    return True


def record(directory, ts, servers, statuses, failures, entries, tripped):
    """Use at most one observation per endpoint per poll, preserving direct and proxy values separately."""
    probes = {row["name"]: row.get("retryProbe") or row.get("probe") for row in entries}
    with database(directory) as db:
        db.execute("DELETE FROM observations WHERE observed < ?", (ts - WEEK,))
        db.execute("DELETE FROM challenge_checks WHERE observed < ?", (ts - WEEK,))
        db.execute("DELETE FROM probe_details WHERE observed < ?", (ts - WEEK,))
        for server in servers:
            name, ep = server["name"], server["endpoint"]
            status = statuses.get(name, "")
            probe = probes.get(name)
            if not status.startswith(("UP", "DOWN")) and not probe:
                continue  # No observation for operator maintenance or missing stats.
            speed = None
            kind = "status_only"
            direct_mbps = None
            proxy_mbps = None
            full_mbps = None
            body_mbps = None
            ttfb_sec = None

            check = cf_challenge.fallback(probe)
            if check:
                kind = "challenge"
                # A failed download is evidence. A missing measuring service is not.
                if check["outcome"] == "unavailable":
                    speed = None
                elif check["outcome"] == "failed":
                    speed = 0
                    proxy_mbps = 0.0
                else:
                    speed = check.get("mbps")
                    proxy_mbps = check.get("mbps")
                    full_mbps = check.get("fullMbps")
                    body_mbps = check.get("bodyMbps")
                    ttfb_sec = check.get("ttfbSec")
                db.execute("INSERT OR REPLACE INTO challenge_checks VALUES (?,?,?,?)",
                           (ep, ts, check["outcome"], check.get("checkedAt")))
            elif probe:
                ttfb_sec = probe.get("ttfbSec")
                if _direct_valid(probe):
                    direct_mbps = probe["pureSpeedBps"] * 8 / 1e6
                    full_mbps = probe.get("apparentMbps")
                    body_mbps = direct_mbps
                    speed = direct_mbps
                    kind = "direct_ok"
                elif probe.get("http403"):
                    direct_mbps = 0.0
                    speed = 0
                    kind = "http_403"
                elif probe.get("partial"):
                    direct_mbps = 0.0
                    speed = 0
                    kind = "partial"
                else:
                    direct_mbps = 0.0
                    speed = 0
                    kind = "transport_error"

                pv = probe.get("proxyVerify")
                if pv and pv.get("outcome") in ("fast", "usable", "slow", "failed"):
                    kind = "proxy_verify"
                    proxy_mbps = 0.0 if pv["outcome"] == "failed" else pv.get("mbps")
                    if pv.get("fullMbps") is not None:
                        full_mbps = pv.get("fullMbps")
                    if pv.get("bodyMbps") is not None:
                        body_mbps = pv.get("bodyMbps")
                    speed = proxy_mbps

            count = failures.get(name)
            prior = db.execute("""SELECT failures FROM observations WHERE endpoint = ?
                AND observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT 1""",
                               (ep, ts - 600, ts - 1)).fetchone()
            # A counter reset (reload) or long absence is not a failed check.
            unhealthy = status.startswith("DOWN") or (
                count is not None and prior is not None and prior[0] is not None and count > prior[0])
            trip = name in tripped and not (check and check["outcome"] == "unavailable")
            db.execute("INSERT OR REPLACE INTO observations VALUES (?,?,?,?,?,?,?)",
                       (ep, ts, peak(ts), speed, unhealthy, trip, count))
            if probe is not None:
                db.execute("INSERT OR REPLACE INTO probe_details VALUES (?,?,?,?,?,?,?,?)",
                           (ep, ts, kind, direct_mbps, proxy_mbps, full_mbps, body_mbps, ttfb_sec))


def summarize(rows, high):
    current = [r for r in rows if r[0] == high]
    speeds = [r[1] for r in current if r[1] is not None]
    base = [r[1] for r in rows if not r[0] and r[1] is not None]
    bad = sum(r[2] for r in current)
    trips = sum(r[3] for r in current)
    # Separate confidence denominators: speed penalties scale by valid speed probes;
    # health and fault-trip penalties scale by health observation count.
    speed_conf = len(speeds) / (len(speeds) + 5.0)
    health_conf = len(current) / (len(current) + 5.0)
    slow = (sum(v < 20 for v in speeds) / len(speeds) * speed_conf) if speeds else 0.0
    health = (bad / len(current) * health_conf) if current else 0.0
    trip_rate = min(1, 10 * trips / (len(current) + 10))
    drop = 0
    if high and len(speeds) >= 5 and len(base) >= 5:
        drop = max(0, 1 - median(speeds) / max(1, median(base)))
    factor = max(0.70, 1 - 0.14 * slow - 0.10 * health - 0.08 * trip_rate - 0.08 * drop)
    return dict(
        factor=round(factor, 4),
        samples=len(current),
        probes=len(speeds),
        speedConfidence=round(speed_conf, 4),
        healthConfidence=round(health_conf, 4),
        slow=sum(v < 20 for v in speeds),
        unhealthy=bad,
        trips=trips,
        peakDrop=round(drop, 4),
    )


def scores(directory, generation, endpoints):
    """Freeze weights per publication so periodic pulls cannot cause reload churn."""
    with database(directory) as db:
        db.execute("BEGIN IMMEDIATE")
        cached = db.execute("SELECT scores FROM snapshot WHERE id=1 AND generation=?",
                            (generation,)).fetchone()
        if cached:
            return json.loads(cached[0])
        result = {}
        for ep in endpoints:
            rows = db.execute("""SELECT peak, mbps, unhealthy, tripped FROM observations
                WHERE endpoint=? AND observed >= ? AND observed < ?""",
                              (ep, generation - WEEK, generation)).fetchall()
            result[ep] = summarize(rows, peak(generation))
        db.execute("INSERT OR REPLACE INTO snapshot VALUES (1,?,?)",
                   (generation, json.dumps(result)))
        return result
