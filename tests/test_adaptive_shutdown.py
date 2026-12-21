import unittest
from unittest.mock import Mock
from mirage.agents.manager import AgentManager
from mirage.agents.workers import AnalysisPool, WorkState


class ShutdownTest(unittest.TestCase):
    def test_closed_pool_never_invokes_callback(self):
        callback = Mock()
        pool = AnalysisPool(AgentManager(), callback)
        pool.shutdown()
        self.assertEqual(pool._run("incident", "context", 0).state, WorkState.CANCELLED)
        callback.assert_not_called()
