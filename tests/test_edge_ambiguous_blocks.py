import unittest
from unittest.mock import patch
from mirage.edge import Edge, Proxied
from mirage.actions.blocks import BlockStore


class AmbiguousBlockTest(unittest.TestCase):
    def test_ambiguous_paths_during_active_protection(self):
        store = BlockStore()
        edge = Edge("http://127.0.0.1:1", block_store=store,
                    block_routes=(("/private", "endpoint"),))
        block = store.install("endpoint", 60)
        with patch.object(edge, "_forward", return_value=Proxied(200, [], b"ok")) as forward:
            for path in ("/%70rivate", "/a/../private", "//private", "/private;param"):
                self.assertEqual(edge.handle({"path": path}, "GET", {}, b"").status, 503)
            forward.assert_not_called()
            store.rollback(block)
            self.assertEqual(edge.handle({"path": "/file.txt"}, "GET", {}, b"").status, 200)
