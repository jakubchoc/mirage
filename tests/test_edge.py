"""The edge shim weaves marks into responses and catches reuse on the way in,
and baits only a session the detector flags hostile."""
import http.client
import io
import json
import urllib.error
import shutil
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mirage.agentbait import AgentBait
from mirage.agents.capture import ResponseOrigin
from mirage.appmodel import learn
from mirage.edge import (
    Edge, Proxied, _MAX_SESSIONS, _SESSION_HISTORY, _connection_header_names, _header,
    _keep_response_headers, _make_handler,
)
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x01" * 32


class EdgeCase(unittest.TestCase):
    def make_edge(self, bait_all: bool = False, capture_resource=None) -> Edge:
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
            capture_resource=capture_resource,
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


class ResponseCaptureTests(EdgeCase):
    def setUp(self):
        self.request = {"path": "/test", "ip": "127.0.0.1", "ts": 1.0,
                        "cookie": "private-cookie", "authorization": "private-token"}
        self.edge = self.make_edge(capture_resource="service")

    def forward(self, edge=None, *, status=200, data=b"private-body",
                final_url="http://upstream.invalid/test", content_type="text/plain"):
        edge = edge or self.edge
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = status
        response.read.return_value = data
        response.getheaders.return_value = [
            ("Content-Type", content_type), ("X-Mirage-Origin", "decoy"),
        ]
        response.geturl.return_value = final_url
        with patch("mirage.edge.urllib.request.urlopen", return_value=response):
            return edge.handle(self.request, "GET", {"X-Mirage-Origin": "decoy"}, b"")

    def test_upstream_metadata_is_internal_and_content_is_unchanged(self):
        response = self.forward()
        captures = self.edge.response_capture.snapshot()
        self.assertEqual(len(captures), 1)
        record = captures[0]
        self.assertIs(record.origin, ResponseOrigin.UPSTREAM)
        self.assertEqual(record.resource, "service")
        self.assertEqual(record.status, 200)
        for value in ("private-body", "private-cookie", "private-token"):
            self.assertNotIn(value, repr(record))
        self.assertEqual(response.body, b"private-body")
        self.assertNotIn(record.reference, repr(response.headers))
        self.assertNotIn(record.reference.encode(), response.body)

    def test_disabled_by_default(self):
        edge = self.make_edge()
        self.assertEqual(self.forward(edge).body, b"private-body")
        self.assertIsNone(edge.response_capture)

    def test_proxy_network_failure_is_not_upstream_evidence(self):
        with patch("mirage.edge.urllib.request.urlopen", side_effect=urllib.error.URLError("failure")):
            response = self.edge.handle(self.request, "GET", {}, b"")
        self.assertEqual(response.status, 502)
        record, = self.edge.response_capture.snapshot()
        self.assertIs(record.origin, ResponseOrigin.PROXY_ERROR)
        self.assertIsNone(self.edge.response_capture.upstream(record.reference, "service"))

    def test_http_error_from_upstream_is_captured(self):
        headers = Message()
        headers["Content-Type"] = "text/plain"
        error = urllib.error.HTTPError("http://upstream.invalid/test", 500, "error",
                                       headers, io.BytesIO(b"server error"))
        with patch("mirage.edge.urllib.request.urlopen", side_effect=error):
            response = self.edge.handle(self.request, "GET", {}, b"")
        self.assertEqual(response.status, 500)
        self.assertEqual(response.body, b"server error")
        record, = self.edge.response_capture.snapshot()
        self.assertIs(record.origin, ResponseOrigin.UPSTREAM)
        self.assertEqual(record.status, 500)

    def test_changed_effective_url_is_not_captured_as_upstream(self):
        self.assertEqual(self.forward(final_url="http://other.invalid/test").status, 200)
        self.assertEqual(self.edge.response_capture.snapshot(), ())

    def test_modified_bait_response_and_caught_request_are_excluded(self):
        self.edge.should_bait = lambda _: True
        response = self.forward(data=b"<body>hi</body>", content_type="text/html")
        self.assertNotEqual(response.body, b"<body>hi</body>")
        with patch.object(self.edge, "_inspect", return_value=self.edge._bland()):
            self.edge.handle(self.request, "GET", {}, b"")
        records = self.edge.response_capture.snapshot()
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertIs(record.origin, ResponseOrigin.DECOY)
            self.assertIsNone(self.edge.response_capture.upstream(record.reference, "service"))

    def test_capture_exception_does_not_change_response(self):
        with patch.object(self.edge.response_capture, "record", side_effect=RuntimeError("private")):
            response = self.forward()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"private-body")

    def test_live_loopback_proxy_captures_metadata_without_altering_response(self):
        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"ordinary response"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        def start(handler):
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01},
                                      daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(thread.join, 2)
            self.addCleanup(server.shutdown)
            return server

        upstream = start(Upstream)
        edge = Edge(f"http://127.0.0.1:{upstream.server_port}", capture_resource="service")
        proxy = start(_make_handler(edge))
        conn = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=2)
        self.addCleanup(conn.close)
        conn.request("GET", "/hello")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"ordinary response")
        record, = edge.response_capture.snapshot()
        self.assertIs(record.origin, ResponseOrigin.UPSTREAM)
        self.assertEqual(record.status, 200)

    def test_invalid_resource_fails_at_configuration(self):
        with self.assertRaises(ValueError):
            Edge("http://upstream.invalid", capture_resource="not a resource ID")


if __name__ == "__main__":
    unittest.main()
