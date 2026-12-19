"""An AI agent marks itself by following a line a human and a browser never act on.

The beacon is embedded invisibly in a served response; a GET of it carrying a
token we minted is the signal "this caller is an automated agent". A benign
request never trips it, and the token ties the agent back to the session it was
served to — even from a different identity.
"""
import tempfile
import unittest
from pathlib import Path

from mirage.agentbait import BEACON_ROOT, AgentBait
from mirage.watermark import LinkageStore

SECRET = b"\x11" * 32
OTHER_SECRET = b"\x22" * 32


class AgentBaitTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.store = LinkageStore(Path(self._dir.name) / "agentbait.db")
        self.bait = AgentBait(SECRET, self.store)

    def tearDown(self):
        self.store.close()
        self._dir.cleanup()

    def test_snippet_is_an_invisible_comment_carrying_the_beacon(self):
        snippet = self.bait.snippet_for("A")
        self.assertTrue(snippet.startswith("<!--") and snippet.endswith("-->"))
        self.assertIn(BEACON_ROOT, snippet)

    def test_following_the_beacon_marks_the_caller_as_an_agent(self):
        self.bait.snippet_for("A")
        beacon = self.bait.beacon_path(self.bait._token("A"))
        signal = self.bait.inspect({"path": beacon}, session="A")
        self.assertIsNotNone(signal)
        self.assertEqual(signal.session_served, "A")

    def test_following_from_a_new_identity_is_also_a_cross_identity_link(self):
        self.bait.snippet_for("recon-A")
        beacon = self.bait.beacon_path(self.bait._token("recon-A"))
        signal = self.bait.inspect({"path": beacon}, session="exploit-B")
        self.assertTrue(signal.cross_identity)
        self.assertEqual(signal.session_served, "recon-A")

    def test_benign_request_is_not_an_agent_signal(self):
        self.bait.snippet_for("A")
        self.assertIsNone(self.bait.inspect({"path": "/api/products"}, session="Z"))

    def test_beacon_does_not_carry_across_installs(self):
        self.bait.snippet_for("A")
        other = AgentBait(OTHER_SECRET, self.store)
        self.assertNotEqual(self.bait._token("A"), other._token("A"))


if __name__ == "__main__":
    unittest.main()
