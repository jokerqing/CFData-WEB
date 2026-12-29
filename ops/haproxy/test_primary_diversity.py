"""Load the actual updater without contacting either host."""
import runpy
import unittest
from pathlib import Path

UPDATE = runpy.run_path(str(Path(__file__).with_name("cf-haproxy-update")))


def candidate(octets, speed, latency=500):
    return dict(endpoint=octets + ":443", minimumMbps=speed,
                wsAverageMilliseconds=latency)


class SelectionTests(unittest.TestCase):
    select = staticmethod(UPDATE["select_primary_tier"])

    def setUp(self):
        self.a = candidate("192.0.2.1", 120)
        self.b = candidate("192.0.2.2", 110)
        self.c = candidate("198.51.100.1", 60)

    def test_exact_threshold_splits_prefixes(self):
        a, b, c = self.a, self.b, self.c
        self.assertEqual(self.select([a, b, c]), ([a, c], [b]))

    def test_too_slow_or_high_latency(self):
        for speed, ms in [(59.99, 500), (99, 1051), (60, 800)]:
            c = candidate("198.51.100.1", speed, ms)
            self.assertEqual(self.select([self.a, self.b, c]), ([self.a, self.b], [c]))
        hk = candidate("198.51.100.1", 105, 1020)
        self.assertEqual(self.select([self.a, self.b, hk]), ([self.a, hk], [self.b]))

    def test_slow_handshakes_keep_original_fallback(self):
        for n in (self.a, self.b, self.c):
            n["wsAverageMilliseconds"] = 1150
        self.assertEqual(self.select([self.a, self.b, self.c]),
                         ([self.a, self.b], [self.c]))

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


if __name__ == "__main__":
    unittest.main()
