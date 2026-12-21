import unittest
from mirage.actions.blocks import BlockStore


class BlockTest(unittest.TestCase):
    def test_expiry_capacity_and_exact_rollback(self):
        now = [0]
        store = BlockStore(capacity=1, clock=lambda: now[0])
        old = store.install("endpoint", 5)
        self.assertIsNone(store.install("other", 5))
        now[0] = 5
        self.assertIsNone(store.get("endpoint"))
        new = store.install("endpoint", 5)
        self.assertFalse(store.rollback(old))
        self.assertEqual(store.get("endpoint"), new)
        self.assertTrue(store.rollback(new))
        self.assertIsNone(store.get("endpoint"))
