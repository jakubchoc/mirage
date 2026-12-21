import unittest
from dataclasses import replace
from mirage.actions.plan import Plan
from mirage.actions.planner import Proposal
from mirage.actions.gateway import Scope, Operation, Decision
from mirage.agents.verification import Candidate


class PlanTest(unittest.TestCase):
    def test_digest_binds_lifetime_and_evidence(self):
        p = Proposal("evidence", Candidate("incident", "context", "endpoint", "check", 1),
                     2, Scope("proxy", "endpoint", Operation.BLOCK_ENDPOINT), Decision.APPROVAL_REQUIRED)
        plan = Plan(p, 60)
        self.assertEqual(plan.intent(), Plan(p, 60).intent())
        self.assertNotEqual(plan.intent(), Plan(p, 61).intent())
        self.assertNotEqual(plan.intent(), Plan(replace(p, evidence_id="other"), 60).intent())
        with self.assertRaises(ValueError):
            Plan(p, 301)
