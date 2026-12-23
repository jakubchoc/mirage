"""Closing a path at the edge: the closed path answers 503 for everyone, under
any spelling; every other path is untouched; it reopens by itself; and it needs
no knowledge of who the client is."""
import shutil
import tempfile
import unittest
from pathlib import Path

from mirage.actions.blocks import BlockStore
from mirage.agentbait import AgentBait
from mirage.appmodel import learn
from mirage.closures import MAX_MINUTES, Closures, ClosureRefused
from mirage.directives import (
    MARK_BLOCKED, MAX_CLOSED_PATHS, DirectiveFeed, DirectiveStore, Kind,
)
from mirage.edge import Edge, Proxied, trusted_proxies
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x03" * 32
ATTACKER, VISITOR = "203.0.113.9", "198.51.100.7"
SECOND, PROXY = "203.0.113.40", "10.0.0.2"       # the attacker's other address; our own nginx


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _request(path: str, ip: str = VISITOR) -> dict:
    return {"path": path, "query": "", "host": "app.test", "cookie": "", "authorization": "",
            "body": "", "ip": ip, "cf_ip": "", "ua": "test", "ts": 1_000_000.0}


class ClosureCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.clock = Clock()
        self.store = DirectiveStore(Path(self.tmp) / "directives.db", clock=self.clock)
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store)
        self.forwarded: list[str] = []
        self.logged: list[dict] = []
        self.edge = self.make_edge()

    def make_edge(self, **options) -> Edge:
        index = len(getattr(self, "_edges", []))
        watermark_store = LinkageStore(Path(self.tmp) / f"wm{index}.db")
        agent_store = LinkageStore(Path(self.tmp) / f"ab{index}.db")
        self.addCleanup(agent_store.close)
        self.addCleanup(watermark_store.close)
        options.setdefault("directive_feed", DirectiveFeed(self.store, clock=self.clock, slows=False))
        edge = Edge(upstream="http://upstream.invalid",
                    watermarker=Watermarker(learn([]), SECRET, watermark_store),
                    agentbait=AgentBait(SECRET, agent_store),
                    on_request=self.logged.append, **options)

        def forward(method, request, headers, body):
            self.forwarded.append(request["path"])
            return Proxied(200, [("Content-Type", "text/plain")], b"ok")

        edge._forward = forward
        self._edges = getattr(self, "_edges", []) + [edge]
        return edge

    def close(self, path: str, **options) -> None:
        self.closures.close(path, **options)
        self.edge.directive_feed.refresh()

    def status(self, path: str, ip: str = VISITOR, method: str = "GET") -> int:
        return self.edge.handle(_request(path, ip), method, {}, b"").status


class ClosedPathTests(ClosureCase):
    def test_the_closed_path_is_refused_before_it_reaches_the_app(self):
        self.close("/api/orders")
        response = self.edge.handle(_request("/api/orders"), "GET", {}, b"")
        self.assertEqual(response.status, 503)
        self.assertEqual(response.body, b"service temporarily unavailable")
        self.assertIn(("Cache-Control", "no-store"), response.headers)
        self.assertEqual(self.forwarded, [])

    def test_it_is_closed_for_everyone_and_every_method(self):
        self.close("/api/orders")
        for ip in (ATTACKER, VISITOR):
            for method in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
                self.assertEqual(self.status("/api/orders", ip, method), 503, (ip, method))
        self.assertEqual(self.forwarded, [])

    def test_nothing_else_is_touched(self):
        """The bug this replaces: one closed route used to 503 /static/app.js,
        /favicon.ico and /index.html for every visitor."""
        self.close("/api/orders")
        others = ["/", "/index.html", "/static/app.js", "/favicon.ico", "/styles/site.css",
                  "/api/products", "/api/orders/123", "/api/orders.json", "/search%20results",
                  "/images/logo@2x.png", "/user/~bob", "/a+b", "/caf%C3%A9"]
        for path in others:
            self.assertEqual(self.status(path), 200, path)
        self.assertEqual(self.forwarded, others)

    def test_no_spelling_gets_around_it(self):
        """The other bug this replaces: /api/orders/ and /API/orders walked past."""
        self.close("/api/orders")
        for path in ("/api/orders/", "/API/orders", "/Api/Orders/", "//api/orders", "/api//orders",
                     "/api/./orders", "/x/../api/orders", "/%61pi/orders", "/api%2forders",
                     "/%2561pi/orders", "/api/orders;x=1", "/api\\orders", "/api/orders%00.css",
                     "/api/orders%20", "/api/orders.", "/api/orders/x/..", "/api/orders#x"):
            self.assertEqual(self.status(path, ATTACKER), 503, path)
        self.assertEqual(self.forwarded, [])

    def test_a_subtree_closes_what_lies_beneath_and_not_its_neighbours(self):
        self.close("/admin", subtree=True)
        for path in ("/admin", "/admin/", "/Admin/users", "/admin/users/7/edit", "/x/..%2fadmin/a"):
            self.assertEqual(self.status(path), 503, path)
        for path in ("/administrator", "/admin2", "/api/admin", "/"):
            self.assertEqual(self.status(path), 200, path)

    def test_a_refused_request_is_logged_with_our_mark(self):
        self.close("/api/orders")
        self.status("/API/orders/", ATTACKER)
        self.status("/static/app.js", VISITOR)
        self.assertEqual([(entry["path"], entry.get("enforced")) for entry in self.logged],
                         [("/API/orders/", MARK_BLOCKED), ("/static/app.js", None)])


class LifetimeTests(ClosureCase):
    def test_reopening_takes_effect_on_the_next_refresh(self):
        self.close("/api/orders")
        self.assertEqual(self.status("/api/orders"), 503)
        self.assertEqual(self.closures.reopen("/API/orders/"), 1)
        self.edge.directive_feed.refresh()
        self.assertEqual(self.status("/api/orders"), 200)

    def test_it_reopens_by_itself_when_its_time_is_up(self):
        self.close("/api/orders", minutes=5)
        self.clock.now += 5 * 60 - 1
        self.assertEqual(self.status("/api/orders"), 503)
        self.clock.now += 2                      # no refresh: the edge checks expiry itself
        self.assertEqual(self.status("/api/orders"), 200)

    def test_closing_again_extends_it(self):
        self.close("/api/orders", minutes=5)
        self.clock.now += 4 * 60
        self.close("/api/orders", minutes=5)
        self.clock.now += 4 * 60
        self.assertEqual(self.status("/api/orders"), 503)
        self.assertEqual(len(self.closures.active()), 1)

    def test_an_edge_that_stops_hearing_from_the_store_still_reopens_on_time(self):
        self.close("/api/orders", minutes=5)
        self.store.close()                       # the file goes away under the edge
        self.edge.directive_feed.refresh()       # tolerated: the last snapshot stays
        self.assertEqual(self.status("/api/orders"), 503)
        self.clock.now += 5 * 60 + 1
        self.assertEqual(self.status("/api/orders"), 200)


class ClosuresApiTests(ClosureCase):
    def test_a_closure_reports_what_was_closed_and_until_when(self):
        closure = self.closures.close("/API/Orders/", minutes=10, reason="sqli in id")
        self.assertEqual((closure.path, closure.subtree, closure.reason), ("/api/orders", False, "sqli in id"))
        self.assertEqual(closure.until - closure.since, 600.0)
        self.assertTrue(closure.covers("/api/orders"))
        self.assertFalse(closure.covers("/api/orders/7"))

    def test_the_root_and_non_paths_cannot_be_closed(self):
        for bad in ("/", "//", "/.", "/a/..", "orders", "/x?id=1", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.closures.close(bad)
        with self.assertRaises(ValueError):
            self.closures.close("/", subtree=True)     # never the whole site
        self.assertEqual(self.closures.active(), ())

    def test_a_closure_is_always_bounded_in_time(self):
        for minutes in (0, -1, MAX_MINUTES + 1, float("inf"), float("nan"), "15", None, True):
            with self.assertRaises(ValueError, msg=repr(minutes)):
                self.closures.close("/api/orders", minutes=minutes)

    def test_too_many_closures_is_an_explicit_refusal(self):
        for index in range(MAX_CLOSED_PATHS):
            self.closures.close(f"/p/{index}")
        with self.assertRaises(ClosureRefused):
            self.closures.close("/one/too/many")
        self.assertEqual(len(self.closures.active()), MAX_CLOSED_PATHS)

    def test_reopening_lifts_both_forms_and_reports_what_it_did(self):
        self.closures.close("/admin")
        self.closures.close("/admin", subtree=True)
        self.assertEqual(self.closures.reopen("/admin"), 2)
        self.assertEqual(self.closures.reopen("/admin"), 0)
        self.assertEqual(self.closures.reopen("not a path"), 0)

    def test_a_closure_is_only_called_enforced_while_an_edge_listens(self):
        self.assertFalse(self.closures.enforced())
        self.edge.directive_feed.refresh()
        self.assertTrue(self.closures.enforced())
        self.clock.now += 60
        self.assertFalse(self.closures.enforced())

    def test_holds_are_not_listed_as_closures(self):
        self.store.issue(Kind.SLOW_CLIENT, ATTACKER, 8.0, 600.0)
        self.assertEqual(self.closures.active(), ())


class TrustTests(ClosureCase):
    def test_closing_a_path_needs_no_trust_declaration(self):
        """Whose request it is does not matter for a closure, so an edge that was
        never told who may speak for a client can still close a path."""
        self.assertIsNone(self.edge.trusted_proxies)
        self.close("/api/orders")
        self.assertEqual(self.status("/api/orders"), 503)

    def test_but_slowing_a_client_still_does(self):
        with self.assertRaises(ValueError):
            self.make_edge(directive_feed=DirectiveFeed(self.store, clock=self.clock))
        self.store.issue(Kind.SLOW_CLIENT, VISITOR, 8.0, 600.0)
        self.edge.directive_feed.refresh()
        slept: list[float] = []
        self.edge.sleep = slept.append
        self.assertEqual(self.status("/"), 200)
        self.assertEqual(slept, [])


class AttackerOnlyTests(ClosureCase):
    """A path closed to one attacker: every address of his gets the 503, and
    nobody else notices anything."""

    def setUp(self):
        super().setUp()
        self.edge = self.identifying()

    def identifying(self, trusted: str = "none") -> Edge:
        return self.make_edge(trusted_proxies=trusted_proxies(trusted),
                              directive_feed=DirectiveFeed(self.store, clock=self.clock))

    def close_to(self, path: str, *addresses: str, **options) -> None:
        self.closures.close(path, addresses=addresses, **options)
        self.edge.directive_feed.refresh()

    def test_only_the_attacker_is_refused(self):
        self.close_to("/api/orders", ATTACKER)
        self.assertEqual(self.status("/api/orders", ATTACKER), 503)
        self.assertEqual(self.status("/api/orders", VISITOR), 200)
        self.assertEqual(self.forwarded, ["/api/orders"])            # the visitor's; his never reached the app

    def test_on_every_address_of_his_and_under_every_spelling(self):
        self.close_to("/api/orders", ATTACKER, SECOND)
        for ip in (ATTACKER, SECOND):
            for path in ("/api/orders", "/API/orders/", "/%61pi/orders", "/api//orders",
                         "/x/../api/orders", "/api/orders;v=2"):
                for method in ("GET", "POST", "DELETE"):
                    self.assertEqual(self.status(path, ip, method), 503, (ip, path, method))
        self.assertEqual(self.forwarded, [])

    def test_the_rest_of_the_app_stays_open_to_him(self):
        self.close_to("/api/orders", ATTACKER)
        for path in ("/", "/api/products", "/api/orders/123", "/static/app.js"):
            self.assertEqual(self.status(path, ATTACKER), 200, path)

    def test_a_whole_subtree_can_be_closed_to_him(self):
        self.close_to("/admin", ATTACKER, subtree=True)
        self.assertEqual(self.status("/admin/users/7", ATTACKER), 503)
        self.assertEqual(self.status("/admin/users/7", VISITOR), 200)
        self.assertEqual(self.status("/administrator", ATTACKER), 200)

    def test_the_refusal_is_marked_in_the_log_like_any_closure(self):
        self.close_to("/api/orders", ATTACKER)
        self.status("/api/orders", ATTACKER)
        self.status("/api/orders", VISITOR)
        self.assertEqual([entry.get("enforced") for entry in self.logged], [MARK_BLOCKED, None])

    def test_it_ends_by_itself_and_when_reopened(self):
        self.close_to("/api/orders", ATTACKER, minutes=1)
        self.clock.now += 61
        self.assertEqual(self.status("/api/orders", ATTACKER), 200)   # expiry is checked on every lookup
        self.close_to("/api/orders", ATTACKER)
        self.assertEqual(self.status("/api/orders", ATTACKER), 503)
        self.closures.reopen("/api/orders")
        self.edge.directive_feed.refresh()
        self.assertEqual(self.status("/api/orders", ATTACKER), 200)

    def test_it_follows_him_to_an_address_linked_to_him_later(self):
        self.close_to("/api/orders", ATTACKER)
        self.assertEqual(self.status("/api/orders", SECOND), 200)
        closure, = self.closures.active()
        self.closures.widen(closure, [SECOND])
        self.edge.directive_feed.refresh()
        self.assertEqual(self.status("/api/orders", SECOND), 503)
        self.assertEqual(self.status("/api/orders", VISITOR), 200)

    def test_closed_for_everyone_and_closed_to_him_do_not_undo_each_other(self):
        self.close_to("/api/orders", ATTACKER)
        self.close("/api/orders")
        self.assertEqual(self.status("/api/orders", VISITOR), 503)
        self.closures.reopen("/api/orders", scope="")                 # only the closure for everyone
        self.edge.directive_feed.refresh()
        self.assertEqual(self.status("/api/orders", VISITOR), 200)
        self.assertEqual(self.status("/api/orders", ATTACKER), 503)

    def test_a_header_cannot_point_the_closure_at_someone_else_or_away_from_him(self):
        """Clients connect directly here, so nobody may speak for another client."""
        self.close_to("/api/orders", ATTACKER)
        framed = dict(_request("/api/orders", VISITOR), cf_ip=ATTACKER)
        self.assertEqual(self.edge.handle(framed, "GET", {}, b"").status, 200)
        disguised = dict(_request("/api/orders", ATTACKER), cf_ip=VISITOR)
        self.assertEqual(self.edge.handle(disguised, "GET", {}, b"").status, 503)

    def test_behind_our_own_proxy_the_address_it_reports_is_the_client(self):
        self.edge = self.identifying(trusted=PROXY)
        self.close_to("/api/orders", ATTACKER)
        his = dict(_request("/api/orders", PROXY), cf_ip=ATTACKER)
        theirs = dict(_request("/api/orders", PROXY), cf_ip=VISITOR)
        self.assertEqual(self.edge.handle(his, "GET", {}, b"").status, 503)
        self.assertEqual(self.edge.handle(theirs, "GET", {}, b"").status, 200)


class ClosedWhileHeldTests(ClosureCase):
    """A request the edge is holding (a slowed attacker) when the closure arrives."""

    def setUp(self):
        super().setUp()
        self.edge = self.make_edge(trusted_proxies=trusted_proxies("none"),
                                   directive_feed=DirectiveFeed(self.store, clock=self.clock))
        self.store.issue(Kind.SLOW_CLIENT, ATTACKER, 8.0, 600.0)
        self.edge.directive_feed.refresh()

    def held_then(self, close) -> int:
        def sleep(seconds: float) -> None:      # the closure lands while the request waits
            close()
            self.edge.directive_feed.refresh()
        self.edge.sleep = sleep
        return self.status("/api/orders", ATTACKER)

    def test_it_does_not_reach_the_app_when_the_path_was_closed_to_him_meanwhile(self):
        self.assertEqual(self.held_then(lambda: self.closures.close("/api/orders", addresses=ATTACKER)), 503)
        self.assertEqual(self.forwarded, [])
        self.assertEqual(self.logged[-1].get("enforced"), MARK_BLOCKED)

    def test_nor_when_it_was_closed_for_everyone_meanwhile(self):
        self.assertEqual(self.held_then(lambda: self.closures.close("/api/orders")), 503)
        self.assertEqual(self.forwarded, [])

    def test_a_closure_of_another_path_leaves_the_held_request_alone(self):
        self.assertEqual(self.held_then(lambda: self.closures.close("/admin")), 200)
        self.assertEqual(self.forwarded, ["/api/orders"])


class AttackerOnlyNeedsIdentityTests(ClosureCase):
    def test_an_edge_never_told_who_speaks_for_clients_acts_on_no_address(self):
        """It cannot tell clients apart, so it must not pretend to: the closure is
        reported as not enforced rather than applied to the wrong people."""
        self.closures.close("/api/orders", addresses=ATTACKER)
        self.edge.directive_feed.refresh()
        self.assertEqual(self.status("/api/orders", ATTACKER), 200)
        self.assertTrue(self.closures.enforced())
        self.assertFalse(self.closures.enforced(for_attacker=True))


class ConfiguredRouteTests(ClosureCase):
    """Routes named in the edge's own configuration (BlockStore) follow the same
    reading of a path as closures issued at run time."""

    def setUp(self):
        super().setUp()
        self.blocks = BlockStore()
        self.edge = self.make_edge(directive_feed=None, block_store=self.blocks,
                                   block_routes=(("/private", "endpoint"),))

    def test_an_active_block_no_longer_takes_static_files_with_it(self):
        self.blocks.install("endpoint", 60)
        self.assertEqual(self.status("/private"), 503)
        for path in ("/static/app.js", "/favicon.ico", "/index.html", "/file.txt", "/a%20b"):
            self.assertEqual(self.status(path), 200, path)

    def test_and_cannot_be_walked_around(self):
        self.blocks.install("endpoint", 60)
        for path in ("/private/", "/PRIVATE", "/%70rivate", "/a/../private", "//private", "/private;param"):
            self.assertEqual(self.status(path), 503, path)

    def test_routes_that_fold_to_the_same_path_are_refused_at_startup(self):
        with self.assertRaises(ValueError):
            self.make_edge(directive_feed=None, block_store=self.blocks,
                           block_routes=(("/private", "a"), ("/Private", "b")))


if __name__ == "__main__":
    unittest.main()
