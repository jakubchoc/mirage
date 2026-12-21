import unittest
from unittest.mock import patch
from mirage.edge import Edge, Proxied
from mirage.actions.blocks import BlockStore


class EdgeBlockTest(unittest.TestCase):
    def test_exact_route_and_rollback(self):
        store = BlockStore()
        edge = Edge("http://127.0.0.1:1", block_store=store,
                    block_routes=(("/private", "endpoint"),))
        block = store.install("endpoint", 60)
        with patch.object(edge, "_forward", return_value=Proxied(200, [], b"ok")) as forward:
            self.assertEqual(edge.handle({"path": "/private"}, "GET", {}, b"").status, 503)
            forward.assert_not_called()
            self.assertEqual(edge.handle({"path": "/other"}, "GET", {}, b"").status, 200)
            store.rollback(block)
            self.assertEqual(edge.handle({"path": "/private"}, "GET", {}, b"").status, 200)
