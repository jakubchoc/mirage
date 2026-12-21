"""Bound model scheduling and reject results from stale agent contexts."""
import threading
import unittest
from unittest.mock import patch

from mirage.agents.manager import AgentManager
from mirage.agents.workers import AnalysisPool, SubmissionState, WorkState
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES


HOSTILE = Verdict(True, 0.9, "injection", ())
FEATURES = dict.fromkeys(FEATURE_NAMES, 1.0)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class AnalysisPoolTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.manager = AgentManager(max_active=10, idle_seconds=100, clock=self.clock)

    def context(self, name):
        return self.manager.admit(name, HOSTILE, FEATURES).context

    def pool(self, analyze, **kwargs):
        pool = AnalysisPool(self.manager, analyze, clock=self.clock, **kwargs)
        self.addCleanup(pool.shutdown)
        return pool

    def blocking_analyzer(self):
        started = threading.Event()
        release = threading.Event()

        def call(context):
            started.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return context.incident

        return call, started, release

    def test_capacity_single_flight_and_distinct_contexts(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call, max_workers=1, max_pending=1)
        self.addCleanup(release.set)
        a, b, c = [self.context(name) for name in ("incident-a", "incident-b", "incident-c")]
        one = pool.submit(a)
        self.assertEqual(one.state, SubmissionState.ACCEPTED)
        self.assertTrue(started.wait(5))
        self.assertEqual(pool.submit(a).state, SubmissionState.BUSY)
        two = pool.submit(b)
        self.assertEqual(two.state, SubmissionState.ACCEPTED)
        self.assertEqual(pool.submit(c).state, SubmissionState.AT_CAPACITY)
        release.set()
        self.assertEqual(one.handle.result(5).value, a.incident)
        self.assertEqual(two.handle.result(5).value, b.incident)
        self.assertEqual(pool.submit(c).handle.result(5).value, c.incident)

    def test_expired_queue_item_never_calls_analyzer(self):
        call, started, release = self.blocking_analyzer()
        seen = []

        def analyze(context):
            seen.append(context.incident)
            return call(context)

        pool = self.pool(analyze, max_workers=1, max_pending=1, max_queue_age=5)
        self.addCleanup(release.set)
        first = pool.submit(self.context("incident-a"))
        self.assertTrue(started.wait(5))
        second = pool.submit(self.context("incident-b"))
        self.clock.now += 5
        release.set()
        self.assertEqual(first.handle.result(5).state, WorkState.COMPLETED)
        self.assertEqual(second.handle.result(5).state, WorkState.QUEUE_EXPIRED)
        self.assertEqual(seen, ["incident-a"])

    def test_old_context_cannot_publish_or_overlap_successor(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call, max_workers=2, max_pending=0)
        self.addCleanup(release.set)
        first = self.context("incident-a")
        work = pool.submit(first)
        self.assertTrue(started.wait(5))
        self.assertTrue(self.manager.finish(first.incident, first.id))
        successor = self.context(first.incident)
        self.assertEqual(pool.submit(successor).state, SubmissionState.BUSY)
        release.set()
        self.assertEqual(work.handle.result(5).state, WorkState.STALE)
        self.assertEqual(pool.submit(first).state, SubmissionState.STALE)
        self.assertEqual(pool.submit(successor).handle.result(5).value, successor.incident)

    def test_updated_context_discards_stale_result(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call)
        self.addCleanup(release.set)
        first = self.context("incident-a")
        work = pool.submit(first)
        self.assertTrue(started.wait(5))
        self.clock.now += 1
        self.context(first.incident)
        release.set()
        self.assertEqual(work.handle.result(5).state, WorkState.STALE)

    def test_queued_closed_context_is_not_analyzed(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call, max_workers=1, max_pending=1)
        self.addCleanup(release.set)
        first = pool.submit(self.context("incident-a"))
        self.assertTrue(started.wait(5))
        queued = self.context("incident-b")
        second = pool.submit(queued)
        self.assertTrue(self.manager.finish(queued.incident, queued.id))
        release.set()
        self.assertEqual(first.handle.result(5).state, WorkState.COMPLETED)
        self.assertEqual(second.handle.result(5).state, WorkState.STALE)

    def test_backend_exception_is_sanitized_and_reservation_released(self):
        def analyze(_):
            raise RuntimeError("synthetic-secret")

        pool = self.pool(analyze, max_workers=1, max_pending=0)
        context = self.context("incident-a")
        result = pool.submit(context).handle.result(5)
        self.assertEqual(result.state, WorkState.FAILED)
        self.assertNotIn("synthetic-secret", repr(result))
        self.assertEqual(pool.submit(context).state, SubmissionState.ACCEPTED)

    def test_shutdown_cancels_waiting_jobs_and_refuses_new_work(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call, max_workers=1, max_pending=1)
        self.addCleanup(release.set)
        first = pool.submit(self.context("incident-a"))
        self.assertTrue(started.wait(5))
        queued = pool.submit(self.context("incident-b"))
        pool.shutdown(wait=False)
        self.assertEqual(queued.handle.result(5).state, WorkState.CANCELLED)
        self.assertEqual(pool.submit(self.context("incident-c")).state, SubmissionState.CLOSED)
        release.set()
        self.assertEqual(first.handle.result(5).state, WorkState.COMPLETED)

    def test_executor_submission_failure_closes_pool_without_deadlock(self):
        call, started, release = self.blocking_analyzer()
        pool = self.pool(call, max_workers=1, max_pending=2)
        self.addCleanup(release.set)
        first = pool.submit(self.context("incident-a"))
        self.assertTrue(started.wait(5))
        queued = pool.submit(self.context("incident-b"))
        with patch.object(pool._executor, "submit", side_effect=RuntimeError("test failure")):
            failed = pool.submit(self.context("incident-c"))
        self.assertEqual(failed.state, SubmissionState.CLOSED)
        self.assertEqual(queued.handle.result(5).state, WorkState.CANCELLED)
        release.set()
        self.assertEqual(first.handle.result(5).state, WorkState.COMPLETED)

    def test_parallelism_is_limited_to_worker_count(self):
        barrier = threading.Barrier(3)
        release = threading.Event()
        lock = threading.Lock()
        active = 0
        peak = 0

        def analyze(context):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                first_batch = context.incident in ("incident-0", "incident-1")
            if first_batch:
                barrier.wait(timeout=5)
            if not release.wait(5):
                raise RuntimeError("test timed out")
            with lock:
                active -= 1
            return context.incident

        pool = self.pool(analyze, max_workers=2, max_pending=3)
        self.addCleanup(release.set)
        work = [pool.submit(self.context(f"incident-{i}")) for i in range(5)]
        barrier.wait(timeout=5)
        self.assertEqual(pool.submit(self.context("incident-extra")).state, SubmissionState.AT_CAPACITY)
        release.set()
        self.assertTrue(all(w.handle.result(5).state is WorkState.COMPLETED for w in work))
        self.assertEqual(peak, 2)

    def test_invalid_limits_are_rejected(self):
        for config in ({"max_workers": 0}, {"max_pending": -1},
                       {"max_queue_age": float("inf")}, {"max_workers": 33}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                AnalysisPool(self.manager, lambda c: c, **config)


if __name__ == "__main__":
    unittest.main()
