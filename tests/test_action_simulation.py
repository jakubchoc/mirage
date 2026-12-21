import unittest
from unittest.mock import Mock
from mirage.actions.simulation import Simulator, Result
from mirage.actions.plan import Plan
from mirage.actions.planner import Proposal
from mirage.actions.gateway import Scope, Operation, Decision, ActionGateway, Mode
from mirage.agents.verification import Candidate


class SimulationTest(unittest.TestCase):
    def test_policy_and_replay(self):
        scope = Scope("proxy", "endpoint", Operation.BLOCK_ENDPOINT)
        p = Proposal("evidence", Candidate("incident", "context", "endpoint", "check", 1),
                     2, scope, Decision.ALLOWED_BY_POLICY)
        planner = Mock()
        planner.propose.return_value = (p,)
        plan = Plan(p, 60)
        self.assertEqual(Simulator(planner, ActionGateway(), Mock()).dispatch(plan), Result.DENIED)
        gateway = ActionGateway({scope: Mode.AUTONOMOUS}, capabilities=(scope,))
        simulator = Simulator(planner, gateway, Mock())
        self.assertEqual(simulator.dispatch(plan), Result.SIMULATED)
        self.assertEqual(simulator.dispatch(plan), Result.DENIED)
