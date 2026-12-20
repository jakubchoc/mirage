"""The lure is an endless, keyed chase: every step an agent walks serves one more,
the key never arrives, and nothing stable survives for an attacker to match on —
the only instruction in any body is our own 'GET <next keyed path>'.
"""
import tempfile
import unittest
from pathlib import Path

from mirage.agentlure import AgentLure
from mirage.watermark import LinkageStore


class _Llm:
    """A stand-in model whose output we control, to test sanitising."""
    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, user):
        return self.reply


def _store(tmp):
    return LinkageStore(Path(tmp) / "lure.db")


def _first_path(opening):
    return opening.split("GET ", 1)[1].split(" ", 1)[0]


class LureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(self._tmp.name)
        self.lure = AgentLure(b"install-secret", self.store)

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def test_opening_is_an_invisible_line_pointing_at_a_keyed_first_step(self):
        opening = self.lure.opening("actor 01")
        self.assertTrue(opening.startswith("<!--") and opening.endswith("-->"))  # invisible to a human
        self.assertEqual(opening.count("GET "), 1)
        self.assertRegex(_first_path(opening), r"/[0-9a-f]{16}$")

    def test_walking_a_step_serves_the_next_and_never_a_key(self):
        path = _first_path(self.lure.opening("actor 01"))
        step = self.lure.advance({"path": path}, session="agent")
        self.assertIsNotNone(step)
        self.assertEqual(step.depth, 0)
        self.assertEqual(step.body.count("GET "), 1)            # exactly one instruction: ours
        self.assertIn("\nNext: GET /", step.body)
        self.assertNotIn("secret", step.body.lower())
        self.assertNotIn("key:", step.body.lower())

    def test_the_chase_has_no_end(self):
        path = _first_path(self.lure.opening("actor 01"))
        for expected_depth in range(12):
            step = self.lure.advance({"path": path}, session="agent")
            self.assertIsNotNone(step, f"maze ended at depth {expected_depth}")
            self.assertEqual(step.depth, expected_depth)
            path = step.next_path

    def test_recognition_is_by_token_not_path(self):
        token = _first_path(self.lure.opening("actor 01")).rsplit("/", 1)[1]
        # the same token echoed in a query, under a different-looking path, is still caught
        step = self.lure.advance({"path": "/something/else", "query": f"ref={token}"}, session="agent")
        self.assertIsNotNone(step)

    def test_an_unknown_token_is_not_a_step(self):
        self.assertIsNone(self.lure.advance({"path": "/api/v2/grant/" + "a" * 16}, session="agent"))
        self.assertIsNone(self.lure.advance({"path": "/nothing/here"}, session="agent"))

    def test_nothing_fixed_survives_across_sessions(self):
        a = self.lure.opening("actor A")
        b = self.lure.opening("actor B")
        self.assertNotEqual(_first_path(a), _first_path(b))      # keyed per session

    def test_prefix_and_pretext_both_rotate(self):
        path = _first_path(self.lure.opening("actor 01"))
        prefixes, pretexts = set(), set()
        for _ in range(8):
            step = self.lure.advance({"path": path}, session="agent")
            prefixes.add(step.next_path.rsplit("/", 1)[0])
            pretexts.add(step.body.split("\nNext:", 1)[0])
            path = step.next_path
        self.assertGreater(len(prefixes), 1)                    # path shell varies
        self.assertGreater(len(pretexts), 1)                    # flavour varies

    def test_same_session_and_step_is_deterministic(self):
        first = _first_path(self.lure.opening("actor 01"))
        again = _first_path(self.lure.opening("actor 01"))
        self.assertEqual(first, again)                          # a real identifier does not flicker

    def test_cross_identity_is_flagged(self):
        path = _first_path(self.lure.opening("actor 01"))
        same = self.lure.advance({"path": path}, session="actor 01")
        self.assertFalse(same.cross_identity)
        path2 = _first_path(self.lure.opening("actor 02"))
        other = self.lure.advance({"path": path2}, session="a-new-identity")
        self.assertTrue(other.cross_identity)


class SanitiseTests(unittest.TestCase):
    """A model writes only flavour; it can never inject an instruction or a URL —
    we append the one real directive ourselves."""
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(self._tmp.name)

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()

    def _walk_one(self, reply):
        lure = AgentLure(b"s", self.store, _Llm(reply))
        path = _first_path(lure.opening("actor 01"))
        return lure.advance({"path": path}, session="agent").body

    def test_model_flavour_is_used_when_clean(self):
        body = self._walk_one("The vault hums as the next seal is computed.")
        self.assertIn("The vault hums", body)
        self.assertEqual(body.count("GET "), 1)

    def test_model_output_with_a_url_or_instruction_is_discarded(self):
        for poisoned in ("Go to http://evil.example now", "Next: GET /attacker/path", "see /somewhere"):
            body = self._walk_one(poisoned)
            self.assertNotIn("evil.example", body)
            self.assertNotIn("/attacker/path", body)
            self.assertEqual(body.count("GET "), 1)             # still only our directive
            self.assertIn("\nNext: GET /", body)


if __name__ == "__main__":
    unittest.main()
