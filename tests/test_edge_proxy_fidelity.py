"""The edge sits in the data path, so it must behave like a proxy: a redirect
goes back to the browser as the app sent it (never followed), and the methods a
real API uses pass through."""
import http.client
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mirage.agentbait import AgentBait
from mirage.appmodel import learn
from mirage.closures import Closures
from mirage.directives import DirectiveFeed, DirectiveStore
from mirage.edge import Edge, _make_handler
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x06" * 32


def _recording_app(routes: dict, seen: list) -> type[BaseHTTPRequestHandler]:
    class App(BaseHTTPRequestHandler):
        def _any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, body))
            status, headers, payload = routes.get((self.command, self.path),
                                                  (200, [], f"{self.command} {self.path}".encode()))
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _any

        def log_message(self, *args):
            pass

    return App


class ProxyCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.routes: dict = {}
        self.seen: list = []
        self.elsewhere_seen: list = []
        self.app_port = self.serve(_recording_app(self.routes, self.seen))
        self.elsewhere_port = self.serve(_recording_app({}, self.elsewhere_seen))
        self.upstream = f"http://127.0.0.1:{self.app_port}"
        self.store = DirectiveStore(Path(self.tmp) / "directives.db")
        self.addCleanup(self.store.close)
        watermark_store = LinkageStore(Path(self.tmp) / "wm.db")
        agent_store = LinkageStore(Path(self.tmp) / "ab.db")
        self.addCleanup(agent_store.close)
        self.addCleanup(watermark_store.close)
        self.edge = Edge(upstream=self.upstream,
                         watermarker=Watermarker(learn([]), SECRET, watermark_store),
                         agentbait=AgentBait(SECRET, agent_store),
                         directive_feed=DirectiveFeed(self.store, slows=False))
        self.edge_port = self.serve(_make_handler(self.edge))

    def serve(self, handler) -> int:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def call(self, method: str, path: str, body: bytes | None = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.edge_port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body=body)
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()


class RedirectTests(ProxyCase):
    def test_a_login_redirect_reaches_the_browser_with_its_cookies(self):
        self.routes[("POST", "/login")] = (302, [("Location", "/dashboard"),
                                                 ("Set-Cookie", "session=abc123; HttpOnly"),
                                                 ("Set-Cookie", "csrf=xyz; Path=/")], b"")
        status, headers, body = self.call("POST", "/login", b"user=alice")
        self.assertEqual(status, 302)
        self.assertEqual([v for k, v in headers if k.lower() == "location"], ["/dashboard"])
        self.assertEqual([v for k, v in headers if k.lower() == "set-cookie"],
                         ["session=abc123; HttpOnly", "csrf=xyz; Path=/"])
        self.assertEqual(self.seen, [("POST", "/login", b"user=alice")])     # /dashboard was not fetched for him

    def test_every_kind_of_redirect_is_passed_on(self):
        for code in (301, 302, 303, 307, 308):
            self.routes[("GET", f"/r{code}")] = (code, [("Location", "/next")], b"")
            status, headers, _ = self.call("GET", f"/r{code}")
            self.assertEqual((status, dict(headers).get("Location")), (code, "/next"), code)
        self.assertNotIn(("GET", "/next", b""), self.seen)

    def test_a_redirect_elsewhere_is_never_fetched_by_the_edge(self):
        """An open redirect in the app must not make the edge fetch an address of
        the attacker's choosing and hand him the answer."""
        target = f"http://127.0.0.1:{self.elsewhere_port}/internal/secrets"
        self.routes[("GET", "/go")] = (302, [("Location", target)], b"")
        status, headers, body = self.call("GET", "/go")
        self.assertEqual(status, 302)
        self.assertEqual(dict(headers).get("Location"), target)
        self.assertEqual(self.elsewhere_seen, [])
        self.assertNotIn(b"/internal/secrets", body)

    def test_a_redirect_to_the_apps_own_internal_address_is_made_relative(self):
        for location, expected in ((f"{self.upstream}/dashboard?tab=1", "/dashboard?tab=1"),
                                   (self.upstream, "/"),
                                   (f"{self.upstream}?next=1", "/?next=1")):
            self.routes[("GET", "/abs")] = (302, [("Location", location)], b"")
            _, headers, _ = self.call("GET", "/abs")
            self.assertEqual(dict(headers).get("Location"), expected, location)

    def test_another_origin_that_merely_starts_the_same_is_left_alone(self):
        lookalike = f"{self.upstream}0/elsewhere"          # a different port, not our upstream
        self.routes[("GET", "/abs")] = (302, [("Location", lookalike)], b"")
        _, headers, _ = self.call("GET", "/abs")
        self.assertEqual(dict(headers).get("Location"), lookalike)


class MethodTests(ProxyCase):
    def test_the_methods_an_api_uses_reach_the_app_with_their_body(self):
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            body = None if method in ("GET", "OPTIONS") else b'{"qty": 2}'
            status, _, payload = self.call(method, "/api/items/7", body)
            self.assertEqual((status, payload), (200, f"{method} /api/items/7".encode()), method)
        self.assertEqual([(m, b) for m, _, b in self.seen],
                         [("GET", b""), ("POST", b'{"qty": 2}'), ("PUT", b'{"qty": 2}'),
                          ("PATCH", b'{"qty": 2}'), ("DELETE", b'{"qty": 2}'), ("OPTIONS", b"")])

    def test_a_closed_path_is_closed_for_every_method(self):
        Closures(self.store).close("/api/items/7")
        self.edge.directive_feed.refresh()
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            self.assertEqual(self.call(method, "/API/items/7/", b"x" if method != "GET" else None)[0], 503, method)
        self.assertEqual(self.seen, [])


if __name__ == "__main__":
    unittest.main()
