"""The edge shim weaves marks into responses and catches reuse on the way in."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mirage.agentbait import AgentBait
from mirage.appmodel import learn
from mirage.edge import Edge, Proxied, _header
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x01" * 32


class EdgeCase(unittest.TestCase):
    def make_edge(self) -> Edge:
        tmp = tempfile.mkdtemp()
        watermark_store = LinkageStore(Path(tmp) / "wm.db")
        agent_store = LinkageStore(Path(tmp) / "ab.db")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.addCleanup(agent_store.close)
        self.addCleanup(watermark_store.close)
        return Edge(
            upstream="http://upstream.invalid",
            watermarker=Watermarker(learn([]), SECRET, watermark_store),
            agentbait=AgentBait(SECRET, agent_store),
        )


def _html(body: bytes = b"<html><body><h1>hi</h1></body></html>") -> Proxied:
    return Proxied(200, [("Content-Type", "text/html; charset=utf-8")], body)


class InjectionTests(EdgeCase):
    def test_html_gets_beacon_and_mark_served_no_store(self):
        out = self.make_edge()._maybe_inject(_html(), "sessionA")
        self.assertIn(b"automated agents", out.body)
        self.assertIn(b"internal api:", out.body)
        self.assertEqual(_header(out.headers, "cache-control"), "no-store")

    def test_injected_beacon_is_followable(self):
        edge = self.make_edge()
        out = edge._maybe_inject(_html(b"<body></body>"), "sessionA")
        beacon = out.body.decode().split("GET ", 1)[1].split(" ", 1)[0]
        caught = edge._inspect({"path": beacon}, "sessionA")
        self.assertIsNotNone(caught)
        self.assertEqual(caught.body, b'{"status":"ok"}')
        self.assertEqual(len(edge.agent_signals), 1)

    def test_json_gets_a_reference_mark(self):
        out = self.make_edge()._maybe_inject(
            Proxied(200, [("Content-Type", "application/json")], b'{"ok":true}'), "sessionA")
        self.assertIn("_ref", json.loads(out.body))

    def test_other_content_types_pass_through_untouched(self):
        original = Proxied(200, [("Content-Type", "text/plain")], b"plain")
        out = self.make_edge()._maybe_inject(original, "sessionA")
        self.assertEqual(out.body, b"plain")
        self.assertEqual(_header(out.headers, "cache-control"), "")

    def test_not_bait_means_no_injection(self):
        edge = self.make_edge()
        edge.should_bait = lambda session: False
        out = edge._maybe_inject(_html(), "sessionA")
        self.assertNotIn(b"automated agents", out.body)

    def test_error_responses_are_not_marked(self):
        out = self.make_edge()._maybe_inject(
            Proxied(404, [("Content-Type", "text/html")], b"<body>nope</body>"), "sessionA")
        self.assertNotIn(b"automated agents", out.body)


class CatchTests(EdgeCase):
    def test_mark_reuse_from_a_different_session_links(self):
        edge = self.make_edge()
        surface = edge.watermarker.surface_for("reconA")
        endpoint = next(m.artifact for m in surface.marks if m.slot == "api_endpoint")
        caught = edge._inspect({"path": endpoint}, "exploitB")
        self.assertIsNotNone(caught)
        self.assertEqual(len(edge.links), 1)
        self.assertEqual(edge.links[0].recon_session, "reconA")

    def test_innocent_request_is_not_caught(self):
        self.assertIsNone(self.make_edge()._inspect({"path": "/about"}, "visitor"))


if __name__ == "__main__":
    unittest.main()
