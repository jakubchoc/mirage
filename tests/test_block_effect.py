import unittest
from mirage.actions.blocks import BlockStore
from mirage.actions.effect import inspect, State


class EffectTest(unittest.TestCase):
    def test_local_state_is_not_network_verification(self):
        store = BlockStore()
        old = store.install("endpoint", 60)
        self.assertEqual(inspect(store, old).state, State.LOCAL_STATE_PRESENT)
        store.rollback(old)
        self.assertEqual(inspect(store, old).state, State.LOCAL_STATE_ABSENT)
        store.install("endpoint", 60)
        self.assertEqual(inspect(store, old).state, State.REPLACED)
