"""Agent context histories are typed, bounded and generation-scoped."""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from mirage.agents.manager import AgentManager
from mirage.agents.workers import AnalysisPool, WorkState
from mirage.agents.memory import (
    ActionRef, ActionState, DetectionMode, FindingRef, FindingState, MemoryLimits, Observation,
)
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES


HOSTILE = Verdict(True, 0.9, "injection", ())
FEATURES = dict.fromkeys(FEATURE_NAMES, 1.0)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def observation(revision):
    return Observation(revision, 1, DetectionMode.INJECTION, 0.9)


class MemoryTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.manager = AgentManager(max_active=2, idle_seconds=10, clock=self.clock,
                                    memory_limits=MemoryLimits(2, 2, 2))

    def context(self, name="incident-a"):
        return self.manager.admit(name, HOSTILE, FEATURES).context

    def test_histories_are_isolated_by_incident(self):
        first = self.context("incident-a")
        second = self.context("incident-b")
        updated = self.manager.remember(first, observation(1))
        self.assertEqual(updated.memory.observations, (observation(1),))
        self.assertEqual(self.manager.get(second.incident).memory.observations, ())
        self.assertEqual(first.memory.observations, ())

    def test_observation_flood_does_not_evict_findings_or_actions(self):
        context = self.context()
        finding = FindingRef("finding-a", FindingState.SUSPECTED)
        action = ActionRef("action-a", ActionState.PROPOSED)
        context = self.manager.remember(context, finding)
        context = self.manager.remember(context, action)
        for i in range(1, 21):
            context = self.manager.remember(context, observation(i))
        self.assertEqual(context.memory.observations, (observation(19), observation(20)))
        self.assertEqual(context.memory.findings, (finding,))
        self.assertEqual(context.memory.actions, (action,))

    def test_finding_and_action_lanes_are_independently_bounded(self):
        context = self.context()
        for i in range(5):
            context = self.manager.remember(context, FindingRef(f"finding-{i}", FindingState.SUSPECTED))
            context = self.manager.remember(context, ActionRef(f"action-{i}", ActionState.PROPOSED))
        self.assertEqual([f.reference for f in context.memory.findings], ["finding-3", "finding-4"])
        self.assertEqual([a.reference for a in context.memory.actions], ["action-3", "action-4"])

    def test_refs_keep_latest_status_without_duplicates(self):
        context = self.context()
        context = self.manager.remember(context, FindingRef("f1", FindingState.SUSPECTED))
        confirmed = FindingRef("f1", FindingState.CONFIRMED)
        context = self.manager.remember(context, confirmed)
        self.assertEqual(context.memory.findings, (confirmed,))
        self.assertIs(self.manager.remember(context, confirmed), context)
        context = self.manager.remember(context, ActionRef("a1", ActionState.PROPOSED))
        failed = ActionRef("a1", ActionState.FAILED)
        context = self.manager.remember(context, failed)
        self.assertEqual(context.memory.actions, (failed,))

    def test_duplicate_and_out_of_order_observations_are_ignored(self):
        context = self.context()
        for i in (1, 2, 3):
            context = self.manager.remember(context, observation(i))
        self.assertIs(self.manager.remember(context, observation(3)), context)
        self.assertIs(self.manager.remember(context, observation(1)), context)
        self.assertEqual(context.memory.observations, (observation(2), observation(3)))

    def test_stale_snapshot_cannot_write_after_refresh_or_other_write(self):
        first = self.context()
        newer = self.manager.remember(first, observation(1))
        self.assertIsNone(self.manager.remember(first, observation(2)))
        self.clock.now += 1
        current = self.context()
        self.assertIsNone(self.manager.remember(newer, observation(2)))
        self.assertEqual(current.memory.observations, (observation(1),))

    def test_return_to_previous_memory_state_does_not_revalidate_stale_snapshot(self):
        suspected = FindingRef("f1", FindingState.SUSPECTED)
        first = self.manager.remember(self.context(), suspected)
        confirmed = self.manager.remember(first, FindingRef("f1", FindingState.CONFIRMED))
        current = self.manager.remember(confirmed, suspected)
        self.assertEqual(current.memory, first.memory)
        self.assertNotEqual(current.version, first.version)
        self.assertIsNone(self.manager.remember(first, observation(1)))

    def test_concurrent_writes_to_same_snapshot_have_one_winner(self):
        context = self.context()
        barrier = threading.Barrier(8)

        def write(i):
            barrier.wait(timeout=5)
            return self.manager.remember(context, observation(i + 1))

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(write, range(8)))
        self.assertEqual(sum(r is not None for r in results), 1)
        self.assertEqual(len(self.manager.get(context.incident).memory.observations), 1)

    def test_worker_result_is_discarded_after_memory_change(self):
        started = threading.Event()
        release = threading.Event()

        def analyze(context):
            started.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return context.memory

        initial = self.context()
        pool = AnalysisPool(self.manager, analyze)
        self.addCleanup(pool.shutdown)
        self.addCleanup(release.set)
        job = pool.submit(initial)
        self.assertTrue(started.wait(5))
        current = self.manager.remember(initial, observation(1))
        release.set()
        self.assertEqual(job.handle.result(5).state, WorkState.STALE)
        result = pool.submit(current).handle.result(5)
        self.assertEqual(result.state, WorkState.COMPLETED)
        self.assertEqual(result.value.observations, (observation(1),))

    def test_expiry_and_finish_do_not_inherit_history(self):
        first = self.manager.remember(self.context(), observation(1))
        self.assertTrue(self.manager.finish(first.incident, first.id))
        second = self.context()
        self.assertEqual(second.memory.observations, ())
        self.assertIsNone(self.manager.remember(first, observation(2)))
        second = self.manager.remember(second, observation(3))
        self.clock.now += 10
        third = self.context()
        self.assertEqual(third.memory.observations, ())
        self.assertIsNone(self.manager.remember(second, observation(4)))

    def test_memory_write_does_not_refresh_idle_time(self):
        context = self.context()
        self.clock.now += 9
        updated = self.manager.remember(context, observation(1))
        self.assertEqual(updated.last_seen_at, context.last_seen_at)
        self.clock.now += 1
        self.assertIsNone(self.manager.get(context.incident))

    def test_invalid_entries_and_limits_are_rejected(self):
        for count in (0, 129, True):
            with self.assertRaises(ValueError):
                MemoryLimits(observations=count)
        with self.assertRaises(ValueError):
            Observation(1, 0, DetectionMode.INJECTION, 0.9)
        with self.assertRaises(ValueError):
            Observation(1, 2, DetectionMode.INJECTION, 0.9)
        with self.assertRaises(ValueError):
            Observation(1, 1, DetectionMode.INJECTION, float("nan"))
        with self.assertRaises(ValueError):
            FindingRef("https://example.test", FindingState.SUSPECTED)
        with self.assertRaises(ValueError):
            ActionRef("action-a", "verified")
        with self.assertRaises(ValueError):
            self.manager.remember(self.context(), {"raw": "untrusted text"})


if __name__ == "__main__":
    unittest.main()
