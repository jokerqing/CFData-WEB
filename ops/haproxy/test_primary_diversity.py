"""Exercise the distributed patch with an isolated, pre-patch selector."""
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path

PATCH = Path(__file__).resolve().with_name("primary-diversity.patch")
BASELINE = """PRIMARY_MAX_WS_MS = 800


def node_score(n):
    return float(n['minimumMbps']) / (max(100.0, float(n.get('wsAverageMilliseconds', 500.0))) ** 0.35)


def select_primary_tier(nodes, min_count=1, max_count=4, ratio=0.65, max_ws_ms=PRIMARY_MAX_WS_MS):
    if not nodes:
        return [], []
    eligible = [n for n in nodes if float(n.get('wsAverageMilliseconds', 500.0)) <= max_ws_ms]
    pool = eligible if eligible else list(nodes)
    top_score = max(node_score(n) for n in pool)
    cutoff = top_score * ratio
    primary = list(pool[:min_count])
    for n in pool[min_count:max_count]:
        if node_score(n) >= cutoff:
            primary.append(n)
        else:
            break
    primary_eps = {n['endpoint'] for n in primary}
    backups = [n for n in nodes if n['endpoint'] not in primary_eps]
    return primary, backups
"""


def candidate(octets, speed, latency=500):
    return dict(endpoint=octets + ":443", minimumMbps=speed,
                wsAverageMilliseconds=latency)


class SelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "cf-haproxy-update"
            source.write_bytes(BASELINE.encode())
            cmd = ["git", "-c", "core.autocrlf=false", "apply", str(PATCH)]
            subprocess.run(cmd, cwd=tmp, check=True)
            cls.select = staticmethod(runpy.run_path(str(source))["select_primary_tier"])
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--reverse", str(PATCH)], cwd=tmp, check=True)
            assert source.read_bytes() == BASELINE.encode()

    def setUp(self):
        self.a = candidate("192.0.2.1", 120)
        self.b = candidate("192.0.2.2", 110)
        self.c = candidate("198.51.100.1", 60)

    def test_exact_threshold_splits_prefixes(self):
        a, b, c = self.a, self.b, self.c
        self.assertEqual(self.select([a, b, c]), ([a, c], [b]))

    def test_too_slow_or_high_latency(self):
        for speed, ms in [(59.99, 500), (99, 801), (60, 800)]:
            c = candidate("198.51.100.1", speed, ms)
            self.assertEqual(self.select([self.a, self.b, c]), ([self.a, self.b], [c]))

    def test_score_floor_even_when_throughput_passes(self):
        self.a["minimumMbps"] = 130
        self.assertEqual(self.select([self.a, self.b, self.c])[0], [self.a, self.b])

    def test_diverse_normal_tier_does_not_add_weak_candidate(self):
        d = candidate("203.0.113.1", 100)
        self.assertEqual(self.select([self.a, self.b, d, self.c]),
                         ([self.a, d], [self.b, self.c]))

    def test_duplicate_prefix_does_not_consume_slot(self):
        self.c["minimumMbps"] = 95
        self.assertEqual(self.select([self.a, self.b, self.c], max_count=2)[0],
                         [self.a, self.c])

    def test_empty_and_single_slot(self):
        self.assertEqual(self.select([]), ([], []))
        self.assertEqual(self.select([self.a, self.b, self.c], max_count=1),
                         ([self.a], [self.b, self.c]))

    def test_slow_handshakes_keep_original_fallback(self):
        for n in (self.a, self.b, self.c):
            n["wsAverageMilliseconds"] = 950
        self.assertEqual(self.select([self.a, self.b, self.c]),
                         ([self.a, self.b], [self.c]))


if __name__ == "__main__":
    unittest.main()
