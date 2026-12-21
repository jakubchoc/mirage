"""Candidate continuity follows server-issued event overlap, not identity."""
import unittest
from concurrent.futures import ThreadPoolExecutor

from mirage.agents.correlation import Continuity, IncidentTracker
from mirage.engine import Engine


class TrackerTest(unittest.TestCase):
    def setUp(self):
        self.tracker = IncidentTracker(max_events=12)

    def test_one_to_one_overlap_survives_label_order_changes(self):
        first = self.tracker.correlate(6, [(1, 2, 3), (4, 5, 6)])
        second = self.tracker.correlate(8, [(5, 6, 8), (2, 3, 7)])
        self.assertEqual(second.assignments[0].incident_id, first.assignments[1].incident_id)
        self.assertEqual(second.assignments[1].incident_id, first.assignments[0].incident_id)
        self.assertEqual([a.fresh_events for a in second.assignments], [1, 1])
        self.assertEqual(second.retired, ())

    def test_same_revision_is_idempotent_even_for_single_event(self):
        first = self.tracker.correlate(2, [(1,), (2,)])
        again = self.tracker.correlate(2, [(2,), (1,)])
        self.assertEqual(again.assignments[0].incident_id, first.assignments[1].incident_id)
        self.assertEqual(again.assignments[1].incident_id, first.assignments[0].incident_id)
        self.assertTrue(all(a.fresh_events == 0 for a in again.assignments))

    def test_split_retires_old_context_and_allocates_two_new_ids(self):
        old = self.tracker.correlate(4, [(1, 2, 3, 4)]).assignments[0].incident_id
        split = self.tracker.correlate(5, [(1, 2), (3, 4, 5)])
        self.assertEqual(split.retired, (old,))
        self.assertEqual(len({a.incident_id for a in split.assignments} | {old}), 3)
        self.assertTrue(all(a.continuity is Continuity.AMBIGUOUS for a in split.assignments))
        self.assertEqual([a.fresh_events for a in split.assignments], [0, 1])

    def test_merge_never_inherits_either_context(self):
        old = self.tracker.correlate(4, [(1, 2), (3, 4)])
        ids = {a.incident_id for a in old.assignments}
        merged = self.tracker.correlate(5, [(1, 2, 3, 4, 5)])
        self.assertEqual(set(merged.retired), ids)
        self.assertNotIn(merged.assignments[0].incident_id, ids)
        self.assertEqual(merged.assignments[0].continuity, Continuity.AMBIGUOUS)

    def test_weak_overlap_starts_new_context(self):
        old = self.tracker.correlate(4, [(1, 2, 3, 4)]).assignments[0].incident_id
        weak = self.tracker.correlate(7, [(4, 5, 6, 7)])
        self.assertEqual(weak.retired, (old,))
        self.assertEqual(weak.assignments[0].continuity, Continuity.INSUFFICIENT_OVERLAP)
        self.assertNotEqual(weak.assignments[0].incident_id, old)

    def test_no_overlap_never_reuses_id(self):
        old = self.tracker.correlate(3, [(1, 2, 3)]).assignments[0].incident_id
        new = self.tracker.correlate(6, [(4, 5, 6)])
        self.assertNotEqual(new.assignments[0].incident_id, old)
        self.assertEqual(new.retired, (old,))
        empty = self.tracker.correlate(7, [])
        self.assertEqual(empty.retired, (new.assignments[0].incident_id,))

    def test_out_of_order_or_invalid_partitions_are_rejected_without_state_change(self):
        original = self.tracker.correlate(3, [(1, 2, 3)]).assignments[0].incident_id
        for revision, groups in ((2, [(1, 2)]), (3, [(1,), (2, 3)]),
                                 (4, [(1, 2), (2, 3)]), (4, [(5,)]),
                                 (4, [(True,)]), (4, [()]), (20, [tuple(range(1, 14))])):
            with self.subTest(revision=revision, groups=groups), self.assertRaises(ValueError):
                self.tracker.correlate(revision, groups)
        self.assertEqual(self.tracker.correlate(3, [(1, 2, 3)]).assignments[0].incident_id,
                         original)


class EngineCorrelationTest(unittest.TestCase):
    def test_engine_assigns_ids_and_does_not_trust_log_values(self):
        engine = Engine(window=3)
        record = {"path": "/x", "status": 404, "ts": 1.0, "_mirage_event_id": 999}
        engine.add(record)
        record["path"] = "/changed"
        for ts in (2.0, 3.0):
            engine.add({"path": "/x", "status": 404, "ts": ts, "_mirage_event_id": 999})
        first = engine.correlated_detections()
        self.assertEqual(first.revision, 3)
        self.assertEqual(first.detections[0].assignment.fresh_events, 3)
        self.assertEqual([r.event_id for r in first.detections[0].detection.requests], [1, 2, 3])
        self.assertEqual(first.detections[0].detection.requests[0].path, "/x")
        self.assertEqual(record["_mirage_event_id"], 999)
        engine.add({"path": "/x", "status": 404, "ts": 4.0})
        second = engine.correlated_detections()
        self.assertEqual(second.detections[0].assignment.incident_id,
                         first.detections[0].assignment.incident_id)
        self.assertEqual(second.detections[0].assignment.fresh_events, 1)
        self.assertEqual(engine.correlated_detections().detections[0].assignment.fresh_events, 0)
        self.assertEqual(engine.detections()[0].actor, "actor 01")

    def test_concurrent_reads_do_not_count_the_same_events_twice(self):
        engine = Engine(window=3)
        for ts in (1.0, 2.0, 3.0):
            engine.add({"path": "/x", "status": 404, "ts": ts})
        with ThreadPoolExecutor(max_workers=8) as pool:
            batches = list(pool.map(lambda _: engine.correlated_detections(), range(8)))
        assignments = [batch.detections[0].assignment for batch in batches]
        self.assertEqual(len({a.incident_id for a in assignments}), 1)
        self.assertEqual(sum(a.fresh_events for a in assignments), 3)

    def test_identical_requests_from_separately_grouped_sources_keep_separate_ids(self):
        engine = Engine(window=10, group_by="src")
        for source in ("source-a", "source-b"):
            for ts in (1.0, 2.0, 3.0):
                engine.add({"path": "/x", "status": 404, "ts": ts, "src": source})
        batch = engine.correlated_detections()
        self.assertEqual(len(batch.detections), 2)
        self.assertEqual(len({item.assignment.incident_id for item in batch.detections}), 2)


if __name__ == "__main__":
    unittest.main()
