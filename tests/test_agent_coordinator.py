import unittest
from unittest.mock import Mock
from mirage.engine import Engine, CorrelatedDetections, CorrelatedDetection, Detection
from mirage.agents.correlation import Assignment, Continuity
from mirage.agents.coordinator import Coordinator
from mirage.agents.model import AgentAnalyst, AnalysisBudget
from mirage.detector import Verdict
from mirage.fingerprint import Request


class CoordinatorTest(unittest.TestCase):
    def test_fresh_activity_only_and_retirement(self):
        engine = Mock(spec=Engine)
        detection = Detection("actor 01", [Request("/test", 500, 1.0)],
                              Verdict(True, 0.9, "injection", ()))
        def batch(fresh):
            return CorrelatedDetections(1, (CorrelatedDetection(
                detection, Assignment("incident", Continuity.NEW, fresh)),), ())
        engine.correlated_detections.return_value = batch(1)
        coordinator = Coordinator(engine, AgentAnalyst(None, AnalysisBudget()))
        self.addCleanup(coordinator.close)
        coordinator.tick()
        context, = coordinator.manager.active()
        self.assertEqual(len(context.memory.observations), 1)
        engine.correlated_detections.return_value = batch(0)
        coordinator.tick()
        self.assertEqual(coordinator.manager.active(), (context,))
        engine.correlated_detections.return_value = CorrelatedDetections(2, (), ("incident",))
        coordinator.tick()
        self.assertEqual(coordinator.manager.active(), ())
        self.assertEqual(coordinator.results(), {})
