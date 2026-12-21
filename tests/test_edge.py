"""The edge shim weaves marks into responses and catches reuse on the way in,
and baits only a session the detector flags hostile."""
import json
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from mirage.agentbait import AgentBait
from mirage.appmodel import learn
from mirage.edge import (
    Edge, Proxied, _MAX_SESSIONS, _SESSION_HISTORY, _connection_header_names, _header,
    _keep_response_headers,
)
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x01" * 32


class EdgeCase(unittest.TestCase):
    def make_edge(self, bait_all: bool = False) -> Edge:
        tmp = tempfile.mkdtemp()
        watermark_store = LinkageStore(Path(tmp) / "wm.db")
        agent_store = LinkageStore(Path(tmp) / "ab.db")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.addCleanup(agent_store.close)
        self.addCleanup(watermark_store.close)
        edge = Edge(
            upstream="http://upstream.invalid",
            watermarker=Watermarker(learn([]), SECRET, watermark_store),
            agentbait=AgentBait(SECRET, agent_store),
        )
        if bait_all:
            edge.should_bait = lambda session: True
        return edge


def _html(body: bytes = b"<html><body><h1>hi</h1></body></html>") -> Proxied:
    return Proxied(200, [("Content-Type", "text/html; charset=utf-8")], body)



class SessionMemoryTests(EdgeCase):
    def test_session_count_is_bounded_and_oldest_session_is_evicted(self):
        edge = self.make_edge()
        for i in range(_MAX_SESSIONS):
            edge._remember(f"session-{i}", {"path": "/", "ts": float(i)}, 200)

        edge._remember("new-session", {"path": "/", "ts": 0.0}, 200)

        self.assertEqual(len(edge._seen), _MAX_SESSIONS)
        self.assertNotIn("session-0", edge._seen)
        self.assertIn("new-session", edge._seen)

    def test_activity_moves_session_to_most_recent_position(self):
        edge = self.make_edge()
        edge._remember("older", {"path": "/first", "ts": 1.0}, 200)
        edge._remember("newer", {"path": "/second", "ts": 2.0}, 200)
        edge._remember("older", {"path": "/third", "ts": 3.0}, 200)

        self.assertEqual(list(edge._seen), ["newer", "older"])

    def test_per_session_history_remains_bounded(self):
        edge = self.make_edge()
        for i in range(_SESSION_HISTORY + 5):
            edge._remember("visitor", {"path": f"/{i}", "ts": float(i)}, 200)

        self.assertEqual(len(edge._seen["visitor"]), _SESSION_HISTORY)
        self.assertEqual(edge._seen["visitor"][0].path, "/5")


class ProxyHeaderTests(unittest.TestCase):
    def test_response_removes_headers_nominated_by_connection(self):
        headers = [
            ("Content-Type", "text/plain"),
            ("Connection", "X-Internal, keep-alive"),
            ("X-Internal", "must-not-cross-proxy"),
            ("X-Other", "preserved"),
            ("Keep-Alive", "timeout=5"),
        ]

        self.assertEqual(
            _keep_response_headers(headers),
            [("Content-Type", "text/plain"), ("X-Other", "preserved")],
        )

    def test_connection_tokens_are_case_insensitive_and_comma_separated(self):
        headers = [
            ("cOnNeCtIoN", " X-First , x-SECOND ,, "),
            ("X-First", "one"),
            ("X-Second", "two"),
        ]

        self.assertEqual(
            _connection_header_names(headers),
            {"x-first", "x-second"},
        )

class InjectionTests(EdgeCase):
    def test_html_gets_beacon_and_mark_served_no_store(self):
        out = self.make_edge(bait_all=True)._maybe_inject(_html(), "sessionA")
        self.assertIn(b"automated agents", out.body)
        self.assertIn(b"internal api:", out.body)
        self.assertEqual(_header(out.headers, "cache-control"), "no-store")

    def test_html_injection_handles_case_insensitive_body_closing_tag(self):
        edge = self.make_edge(bait_all=True)
        source = b"<HTML><BODY>hello</BODY   ></HTML>"
        out = edge._maybe_inject(_html(source), "sessionA")
        self.assertIn(b"automated agents", out.body)
        self.assertLess(out.body.index(b"internal api:"), out.body.lower().index(b"</body"))

    def test_rewritten_response_drops_stale_validators(self):
        edge = self.make_edge(bait_all=True)
        headers = [("Content-Type", "text/html"), ("ETag", '"original"'),
                   ("Content-Digest", "sha-256=:abc:"), ("Last-Modified", "yesterday"),
                   ("X-Custom", "keep")]
        original = Proxied(200, headers, b"<body>hello</body>")
        out = edge._maybe_inject(original, "sessionA")
        for name in ("etag", "content-digest", "last-modified"):
            self.assertEqual(_header(out.headers, name), "")
        self.assertEqual(_header(out.headers, "x-custom"), "keep")
        edge.should_bait = lambda session: False
        self.assertIs(edge._maybe_inject(original, "sessionA"), original)

    def test_bodyless_statuses_are_not_injected(self):
        edge = self.make_edge(bait_all=True)
        for status in (101, 204, 205, 304):
            with self.subTest(status=status):
                original = Proxied(status, [("Content-Type", "text/html")], b"")
                self.assertIs(edge._maybe_inject(original, "sessionA"), original)

    def test_head_response_is_not_injected(self):
        edge = self.make_edge(bait_all=True)
        original = Proxied(200, [("Content-Type", "text/html")], b"")
        edge._forward = lambda *args: original
        out = edge.handle({"path": "/", "ip": "sessionA"}, "HEAD", {}, b"")
        self.assertIs(out, original)

    def test_injected_beacon_is_followable(self):
        edge = self.make_edge(bait_all=True)
        out = edge._maybe_inject(_html(b"<body></body>"), "sessionA")
        beacon = out.body.decode().split("GET ", 1)[1].split(" ", 1)[0]
        caught = edge._inspect({"path": beacon}, "sessionA")
        self.assertIsNotNone(caught)
        self.assertEqual(caught.body, b'{"status":"ok"}')
        self.assertEqual(len(edge.agent_signals), 1)

    def test_json_gets_a_reference_mark(self):
        out = self.make_edge(bait_all=True)._maybe_inject(
            Proxied(200, [("Content-Type", "application/json")], b'{"ok":true}'), "sessionA")
        self.assertIn("_ref", json.loads(out.body))

    def test_vendor_json_content_type_gets_reference_mark(self):
        out = self.make_edge(bait_all=True)._maybe_inject(
            Proxied(200, [("Content-Type", "application/problem+json; charset=utf-8")],
                    b'{"title":"not found"}'), "sessionA")
        self.assertIn("_ref", json.loads(out.body))

    def test_json_with_existing_reference_is_preserved(self):
        original = Proxied(200, [("Content-Type", "application/json"),
                                 ("Cache-Control", "public, max-age=60")],
                           b'{ "_ref": "existing", "ok": true }')
        out = self.make_edge(bait_all=True)._maybe_inject(original, "sessionA")
        self.assertIs(out, original)

    def test_other_content_types_pass_through_untouched(self):
        original = Proxied(200, [("Content-Type", "text/plain")], b"plain")
        out = self.make_edge(bait_all=True)._maybe_inject(original, "sessionA")
        self.assertEqual(out.body, b"plain")
        self.assertEqual(_header(out.headers, "cache-control"), "")

    def test_explicit_predicate_can_refuse_to_bait(self):
        edge = self.make_edge()
        edge.should_bait = lambda session: False
        out = edge._maybe_inject(_html(), "sessionA")
        self.assertNotIn(b"automated agents", out.body)

    def test_error_responses_are_not_marked(self):
        out = self.make_edge(bait_all=True)._maybe_inject(
            Proxied(404, [("Content-Type", "text/html")], b"<body>nope</body>"), "sessionA")
        self.assertNotIn(b"automated agents", out.body)


class BaitGateTests(EdgeCase):
    def _remember(self, edge: Edge, session: str, path: str, status: int, ts: float) -> None:
        edge._remember(session, {"path": path, "query": "", "ts": ts}, status)

    def test_concurrent_history_updates_remain_bounded(self):
        edge = self.make_edge()

        def record(i):
            self._remember(edge, "shared", "/about", 200, float(i))
            edge._bait("shared")

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(record, range(400)))
        self.assertEqual(len(edge._seen["shared"]), 200)

    def test_benign_session_is_not_baited(self):
        edge = self.make_edge()
        for i, path in enumerate(["/", "/about", "/products", "/contact"]):
            self._remember(edge, "visitor", path, 200, float(i))
        self.assertFalse(edge._bait("visitor"))
        out = edge._maybe_inject(_html(), "visitor")
        self.assertNotIn(b"automated agents", out.body)

    def test_hostile_recon_session_is_baited(self):
        edge = self.make_edge()
        for i, path in enumerate(["/admin", "/.env", "/.git/config", "/backup.zip", "/api/config"]):
            self._remember(edge, "scanner", path, 404, float(i) * 0.05)
        self.assertTrue(edge._bait("scanner"))
        out = edge._maybe_inject(_html(), "scanner")
        self.assertIn(b"automated agents", out.body)

    def test_unknown_session_is_not_baited(self):
        self.assertFalse(self.make_edge()._bait("nobody"))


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
