import unittest
from dataclasses import replace
from mirage.actions.gateway import ActionGateway, Scope, Operation, Decision
from mirage.actions.planner import MitigationPlanner, Rule
from mirage.agents.manager import AgentManager
from mirage.agents.memory import Observation, DetectionMode
from mirage.agents.verification import Candidate, Evidence, IndependentVerifier, Outcome
from mirage.agents.evidence import EvidenceRegistry
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES


class PlannerTest(unittest.TestCase):
    def setUp(self):
        self.manager = AgentManager()
        c = self.manager.admit("incident", Verdict(True, .9, "injection", ()),
                               dict.fromkeys(FEATURE_NAMES, 1)).context
        self.context = self.manager.remember(c, Observation(1, 1, DetectionMode.INJECTION, .9))
        self.candidate = Candidate("incident", c.id, "endpoint", "check", 1)
        self.outcome = Outcome.CONFIRMED
        self.registry = EvidenceRegistry(IndependentVerifier({
            ("endpoint", "check"): lambda c: Evidence(c, "capture", self.outcome)}))
        self.scope = Scope("proxy", "endpoint", Operation.BLOCK_ENDPOINT)
        self.planner = MitigationPlanner(self.manager, self.registry, ActionGateway(),
                                         (Rule("endpoint", "check", self.scope),))

    def test_confirmed_evidence_does_not_grant_permission(self):
        record = self.registry.verify_and_record(self.candidate)
        proposal, = self.planner.propose(record.id, self.candidate)
        self.assertEqual(proposal.policy, Decision.NOT_PERMITTED)
        self.assertEqual(proposal.scope, self.scope)

    def test_inconclusive_and_rejected_evidence(self):
        for outcome in (Outcome.INCONCLUSIVE, Outcome.REJECTED):
            self.outcome = outcome
            record = self.registry.verify_and_record(self.candidate)
            self.assertEqual(self.planner.propose(record.id, self.candidate), ())

    def test_stale_revision(self):
        record = self.registry.verify_and_record(self.candidate)
        self.manager.remember(self.context, Observation(2, 1, DetectionMode.INJECTION, .9))
        self.assertEqual(self.planner.propose(record.id, self.candidate), ())

    def test_cross_resource_and_isolation_rules_rejected(self):
        for scope in (replace(self.scope, resource="other"),
                      replace(self.scope, operation=Operation.ISOLATE_SERVICE)):
            with self.assertRaises(ValueError):
                Rule("endpoint", "check", scope)
