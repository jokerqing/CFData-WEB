"""Backup handoff boundaries without any live network traffic."""
import unittest

from test_pipeline import watch


def entry(index, speed):
    return dict(name=f"cfbk{index:02}", endpoint=f"192.0.2.{index}:443",
                probe=dict(httpCode=200, ttfbSec=.2, sizeBytes=4000000,
                           pureSpeedBps=speed * 125000))


class BackupGuard(unittest.TestCase):
    def setUp(self):
        self.active = entry(1, 20)
        self.challenger = entry(2, 26)
        self.state = {"backupGuard": {"since": 1000, "endpoint": self.active["endpoint"]}}

    def choose(self, now, best=None):
        return watch.choose_backup(self.state, self.active, best or self.challenger, now)

    def test_exact_gain_dwell_and_two_consecutive_wins(self):
        self.assertEqual(self.choose(1239)[1]["reason"], "minimum_dwell")
        winner, decision = self.choose(1359)
        self.assertIs(winner, self.active)
        self.assertEqual(decision["wins"], 2)
        self.assertIs(self.choose(1360)[0], self.challenger)

    def test_gain_below_threshold_and_interrupted_streak(self):
        self.assertEqual(self.choose(1360)[1]["reason"], "await_confirmation")
        self.assertEqual(self.choose(1480, entry(2, 25.99))[1]["reason"], "insufficient_gain")
        self.assertIs(self.choose(1600)[0], self.active)
        self.assertIs(self.choose(1720)[0], self.challenger)

    def test_same_slot_different_endpoint_or_stale_vote(self):
        self.choose(1360)
        self.challenger["endpoint"] = "198.51.100.2:443"
        self.assertEqual(self.choose(1480)[1]["wins"], 1)
        self.assertEqual(self.choose(2080)[1]["wins"], 1)
        self.active["endpoint"] = "198.51.100.1:443"
        self.assertEqual(self.choose(2200)[1]["dwellSec"], 0)

    def test_emergency_and_boundary(self):
        self.active = entry(1, 10)
        self.assertIs(self.choose(1010)[0], self.active)
        self.active = entry(1, 9.99)
        self.assertEqual(self.choose(1020)[1]["reason"], "emergency")
        self.active = entry(1, 30)
        self.active["probe"]["httpCode"] = 503
        self.assertIs(self.choose(1030)[0], self.challenger)

    def test_no_candidate_can_inherit_a_previous_vote(self):
        self.choose(1360)
        self.assertIs(self.choose(1480, self.active)[0], self.active)
        self.assertEqual(self.choose(1600)[1]["wins"], 1)
        self.assertEqual(self.choose(1720, entry(3, 30))[1]["wins"], 1)

    def test_first_failover_never_waits(self):
        self.active = None
        self.assertIs(self.choose(1001)[0], self.challenger)
        self.assertNotIn("backupGuard", self.state)
