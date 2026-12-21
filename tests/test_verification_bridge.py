import unittest
from dataclasses import replace
from mirage.agents.coordinator import AdvisoryResult
from mirage.agents.manager import AgentManager
from mirage.agents.memory import Observation, DetectionMode
from mirage.agents.model import Advice, Recommendation, Confidence, Source
from mirage.agents.verification import IndependentVerifier, Evidence, Outcome
from mirage.agents.evidence import EvidenceRegistry
from mirage.agents.verification_bridge import VerificationBridge, Target
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES


class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.manager = AgentManager()
        c = self.manager.admit("incident", Verdict(True, .9, "injection", ()),
                               dict.fromkeys(FEATURE_NAMES, 1)).context
        self.context = self.manager.remember(c, Observation(1, 1, DetectionMode.INJECTION, .9))
        self.result = AdvisoryResult(self.context.id, self.context.version,
                                     Advice(Recommendation.SEEK_VERIFICATION, Confidence.HIGH, Source.MODEL))
        self.calls = []
        def check(candidate):
            self.calls.append(candidate)
            return Evidence(candidate, "trusted-capture", Outcome.INCONCLUSIVE)
        self.bridge = VerificationBridge(self.manager, EvidenceRegistry(
            IndependentVerifier({("service", "check"): check})), Target("service", "check"))

    def test_exact_target_and_once_per_version(self):
        record = self.bridge.verify("incident", self.result)
        self.assertEqual(record.evidence.outcome, Outcome.INCONCLUSIVE)
        self.assertEqual(record.evidence.candidate.resource, "service")
        self.assertEqual(record.evidence.candidate.revision, 1)
        self.assertIsNone(self.bridge.verify("incident", self.result))
        self.assertEqual(len(self.calls), 1)

    def test_stale_and_monitor_do_not_dispatch(self):
        self.assertIsNone(self.bridge.verify("incident", replace(self.result, version=999)))
        monitor = replace(self.result, advice=replace(self.result.advice, recommendation=Recommendation.MONITOR))
        self.assertIsNone(self.bridge.verify("incident", monitor))
        self.assertEqual(self.calls, [])

    def test_retired_context_does_not_dispatch(self):
        self.manager.finish("incident", self.context.id)
        self.assertIsNone(self.bridge.verify("incident", self.result))
        self.assertEqual(self.calls, [])
