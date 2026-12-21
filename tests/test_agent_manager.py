"""Per-incident state is isolated, bounded and independent of a model."""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from mirage.agents.manager import Admission, AgentManager
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES


HOSTILE = Verdict(True, 0.9, "injection", ())
MARGINAL = Verdict(True, 0.5, "recon", ())
CLEAN = Verdict(False, 0.1, "none", ())
FEATURES = dict.fromkeys(FEATURE_NAMES, 1.0)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class AgentManagerTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.manager = AgentManager(max_active=2, idle_seconds=10, clock=self.clock)

    def admit(self, incident="incident-a", verdict=HOSTILE, vector=FEATURES):
        return self.manager.admit(incident, verdict, vector)

    def test_only_confidently_hostile_detection_creates_context(self):
        for verdict in (CLEAN, MARGINAL, Verdict(False, 0.9, "injection", ()),
                        Verdict(True, float("nan"), "injection", ())):
            self.assertEqual(self.admit(verdict=verdict).state, Admission.NOT_HOSTILE)
        self.assertEqual(self.manager.active(), ())
        self.assertEqual(self.admit().state, Admission.CREATED)

    def test_same_incident_updates_existing_context(self):
        first = self.admit().context
        self.clock.now += 3
        vector = dict.fromkeys(FEATURE_NAMES, 2.0)
        second = self.admit(vector=vector)
        self.assertEqual(second.state, Admission.UPDATED)
        self.assertEqual(second.context.id, first.id)
        self.assertEqual(second.context.created_at, first.created_at)
        self.assertEqual(second.context.last_seen_at, self.clock.now)
        self.assertEqual(second.context.fingerprint, (2.0,) * len(FEATURE_NAMES))
        self.assertEqual(first.fingerprint, (1.0,) * len(FEATURE_NAMES))

    def test_matching_fingerprints_are_not_identity_proof(self):
        a = self.admit("incident-a").context
        b = self.admit("incident-b").context
        self.assertNotEqual(a.id, b.id)
        self.assertEqual(a.fingerprint, b.fingerprint)

    def test_context_does_not_hold_mutable_vector(self):
        vector = dict(FEATURES)
        context = self.admit(vector=vector).context
        vector[FEATURE_NAMES[0]] = 99
        self.assertEqual(context.fingerprint[0], 1.0)

    def test_active_contexts_are_not_evicted_to_admit_more(self):
        a = self.admit("incident-a").context
        self.admit("incident-b")
        result = self.admit("incident-c")
        self.assertEqual(result.state, Admission.AT_CAPACITY)
        self.assertIsNone(result.context)
        self.assertEqual(self.manager.get("incident-a"), a)
        self.assertEqual(len(self.manager.active()), 2)
        self.assertEqual(self.admit("incident-a").state, Admission.UPDATED)

    def test_expired_contexts_free_capacity_and_stale_finish_cannot_close_replacement(self):
        first = self.admit().context
        self.clock.now += 10
        self.assertEqual(self.manager.expire(), 1)
        second = self.admit().context
        self.assertNotEqual(first.id, second.id)
        self.assertFalse(self.manager.finish("incident-a", first.id))
        self.assertEqual(self.manager.get("incident-a"), second)
        self.assertTrue(self.manager.finish("incident-a", second.id))
        self.assertIsNone(self.manager.get("incident-a"))

    def test_read_and_benign_detection_do_not_renew_idle_time(self):
        first = self.admit().context
        self.clock.now += 9
        self.assertEqual(self.manager.get("incident-a"), first)
        self.assertEqual(self.admit(verdict=MARGINAL).state, Admission.NOT_HOSTILE)
        self.clock.now += 1
        self.assertEqual(self.manager.active(), ())

    def test_hostile_activity_renews_timeout(self):
        self.admit()
        self.clock.now += 9
        self.admit()
        self.clock.now += 9
        self.assertIsNotNone(self.manager.get("incident-a"))
        self.clock.now += 1
        self.assertIsNone(self.manager.get("incident-a"))

    def test_concurrent_same_incident_has_one_context(self):
        barrier = threading.Barrier(12)

        def start():
            barrier.wait(timeout=10)
            return self.admit()

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda _: start(), range(12)))
        self.assertEqual(sum(r.state is Admission.CREATED for r in results), 1)
        self.assertEqual(len({r.context.id for r in results}), 1)

    def test_concurrent_distinct_incidents_respect_capacity(self):
        barrier = threading.Barrier(12)

        def start(i):
            barrier.wait(timeout=10)
            return self.admit(f"incident-{i}")

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(start, range(12)))
        self.assertEqual(sum(r.state is Admission.CREATED for r in results), 2)
        self.assertEqual(sum(r.state is Admission.AT_CAPACITY for r in results), 10)

    def test_invalid_fingerprint_and_limits_are_rejected(self):
        for vector in ({}, {**FEATURES, "extra": 1},
                       {**FEATURES, FEATURE_NAMES[0]: float("inf")},
                       {**FEATURES, FEATURE_NAMES[0]: True},
                       {**FEATURES, FEATURE_NAMES[0]: -1}):
            with self.assertRaises(ValueError):
                self.admit(vector=vector)
        for capacity in (0, 4097, True):
            with self.assertRaises(ValueError):
                AgentManager(max_active=capacity)
        for idle in (0, 86401, float("nan")):
            with self.assertRaises(ValueError):
                AgentManager(idle_seconds=idle)
        with self.assertRaises(ValueError):
            self.admit(incident="actor 01")


if __name__ == "__main__":
    unittest.main()
