"""The console's one write — approving or declining a held action — cannot be
made for the operator by another page in his browser, and the console says
plainly what mode it is in and what actually happened to a slowed attacker."""
import http.client
import os
import re
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from mirage.actuator import Enforcement, Outcome
from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode, State
from mirage.closures import Closures
from mirage.dashboard import ClosedPath, Posture, render
from mirage.directives import CAN_BLOCK, DirectiveStore
from mirage.detector import Verdict
from mirage.engine import Detection, Engine
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.response import Responder, Response, Stance
from mirage.server import ENV_CONSOLE_HOSTS, _closed_paths, _make_handler, allowed_hosts
from mirage.tripwire import Tripwire

SECRET = b"\x07" * 32
TOKEN = "test-token-not-guessable"
INJECTION = ["/products?id=1'", "/products?id=1 UNION SELECT password FROM users--",
             "/search?q=<script>alert(1)</script>", "/login?u=admin'--",
             "/api/items?id=1;DROP TABLE users", "/products?id=1' AND SLEEP(5)--"]


def _engine(ledger: ApprovalLedger | None) -> Engine:
    records = [{"ts": 1_000_000.0 + i * 0.5, "src": "203.0.113.9", "method": "GET",
                "path": path, "status": 500, "ua": "sqlmap/1.7"} for i, path in enumerate(INJECTION)]
    engine = Engine(responder=Responder(learn(records), SECRET, approvals=ledger), tripwire=Tripwire())
    for record in records:
        engine.add(record)
    return engine


class ConsoleCase(unittest.TestCase):
    def setUp(self):
        self.ledger = ApprovalLedger(Mode.SUPERVISED)
        self.engine = _engine(self.ledger)
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store)
        handler = _make_handler(self.engine, None, None, approvals=self.ledger,
                                hosts=allowed_hosts("127.0.0.1"), token=TOKEN, closures=self.closures)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.engine.incidents()                      # records the pending request
        self.actor = self.ledger.pending()[0].actor

    def call(self, method: str, path: str, body: str | None = None, **headers) -> tuple[int, dict, str]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        self.addCleanup(connection.close)
        sent = {"Host": f"127.0.0.1:{self.port}", **headers}
        if body is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8", "replace")

    def approve(self, body: str | None = f"csrf={TOKEN}", **headers) -> int:
        return self.call("POST", f"/approve/{self.actor.replace(' ', '%20')}", body, **headers)[0]


class ApprovalGuardTests(ConsoleCase):
    def test_the_consoles_own_form_approves(self):
        origin = f"http://127.0.0.1:{self.port}"
        self.assertEqual(self.approve(Origin=origin), 303)
        self.assertEqual(self.ledger.status(self.actor), State.APPROVED)

    def test_the_page_carries_the_token_its_form_needs(self):
        _, _, page = self.call("GET", "/")
        self.assertIn(f'name="csrf" value="{TOKEN}"', page)

    def test_a_post_without_the_token_is_refused(self):
        for body in (None, "", "csrf=", "csrf=guess", f"other={TOKEN}"):
            self.assertEqual(self.approve(body), 403, body)
        self.assertEqual(self.ledger.status(self.actor), State.PENDING)

    def test_another_site_cannot_post_it_even_with_a_token(self):
        for origin in ("https://evil.example", "http://127.0.0.1:1", "null",
                       f"http://localhost.evil.example:{self.port}"):
            self.assertEqual(self.approve(Origin=origin), 403, origin)
        self.assertEqual(self.approve(Referer="https://evil.example/page"), 403)
        self.assertEqual(self.ledger.status(self.actor), State.PENDING)

    def test_a_rebound_hostname_is_refused_for_reads_and_writes(self):
        """DNS rebinding: the attacker's name resolves to 127.0.0.1, so his page
        is 'same-origin' with the console — but the Host it sends is his."""
        rebound = f"attacker.example:{self.port}"
        self.assertEqual(self.call("GET", "/", Host=rebound)[0], 403)
        self.assertEqual(self.approve(Host=rebound, Origin=f"http://{rebound}"), 403)
        self.assertEqual(self.ledger.status(self.actor), State.PENDING)

    def test_decline_is_guarded_the_same_way(self):
        path = f"/decline/{self.actor.replace(' ', '%20')}"
        self.assertEqual(self.call("POST", path, "csrf=wrong")[0], 403)
        self.assertEqual(self.call("POST", path, f"csrf={TOKEN}")[0], 303)
        self.assertEqual(self.ledger.status(self.actor), State.DECLINED)

    def test_an_oversized_form_is_refused_unread(self):
        self.assertEqual(self.approve(f"csrf={TOKEN}&pad=" + "x" * 5000), 403)
        self.assertEqual(self.ledger.status(self.actor), State.PENDING)

    def test_a_tool_that_sends_no_origin_still_needs_the_token(self):
        self.assertEqual(self.approve("csrf=nope"), 403)
        self.assertEqual(self.approve(), 303)

    def test_pages_refuse_to_be_framed(self):
        _, headers, _ = self.call("GET", "/")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_localhost_by_name_is_the_console_too(self):
        self.assertEqual(self.call("GET", "/", Host=f"localhost:{self.port}")[0], 200)
        self.assertEqual(self.call("GET", "/", Host="LOCALHOST")[0], 200)


class ReopenTests(ConsoleCase):
    def reopen(self, body: str, **headers) -> int:
        return self.call("POST", "/reopen", body, **headers)[0]

    def test_the_console_lists_a_closed_path_and_offers_the_way_back(self):
        self.closures.close("/api/orders", minutes=10, reason="sqli in id")
        _, _, page = self.call("GET", "/")
        self.assertIn("Closed paths (1)", page)
        self.assertIn("<code>/api/orders</code>", page)
        self.assertIn("sqli in id", page)
        self.assertIn('action="/reopen"', page)
        self.assertIn('name="path" value="/api/orders"', page)
        self.assertIn("Not enforced", page)                # no edge is listening in this test

    def test_reopen_now_reopens(self):
        self.closures.close("/api/orders")
        self.assertEqual(self.reopen(f"csrf={TOKEN}&path=%2Fapi%2Forders",
                                     Origin=f"http://127.0.0.1:{self.port}"), 303)
        self.assertEqual(self.closures.active(), ())
        self.assertEqual(self.store.history()[0].reason, "reopened from the console")

    def test_reopen_is_guarded_like_every_other_write(self):
        self.closures.close("/api/orders")
        path = "path=%2Fapi%2Forders"
        self.assertEqual(self.reopen(path), 403)
        self.assertEqual(self.reopen(f"csrf=guess&{path}"), 403)
        self.assertEqual(self.reopen(f"csrf={TOKEN}&{path}", Origin="https://evil.example"), 403)
        self.assertEqual(self.reopen(f"csrf={TOKEN}&{path}", Host=f"attacker.example:{self.port}"), 403)
        self.assertEqual(len(self.closures.active()), 1)

    def test_reopening_nothing_is_harmless(self):
        for path in ("", "%2Fnever%2Fclosed", "not-a-path", "%2F"):
            self.assertEqual(self.reopen(f"csrf={TOKEN}&path={path}"), 303, path)

    def test_the_console_cannot_close_a_path_by_post(self):
        """Closing is deliberate: the command line today, a confirmed finding later —
        never a form another page could try to submit."""
        self.assertEqual(self.call("POST", "/close", f"csrf={TOKEN}&path=%2Flogin")[0], 404)
        self.assertEqual(self.closures.active(), ())


class ClosedPathViewTests(unittest.TestCase):
    def page(self, **fields) -> str:
        entry = ClosedPath(**{"path": "/api/orders", "subtree": False, "reason": "sqli in id",
                              "since": 1_000_000.0, "until": 1_000_900.0, "enforced": True, **fields})
        return render([], csrf_token=TOKEN, closed=[entry])

    def test_an_enforced_closure_says_what_it_turned_away(self):
        page = self.page(turned_away=7, addresses=2)
        self.assertIn("Enforced by the edge", page)
        self.assertIn("turned away 7 request(s) from 2 address(es)", page)
        self.assertIn("answered 503 for everyone until", page)

    def test_a_quiet_closure_says_so(self):
        self.assertIn("nothing has asked for it since", self.page())

    def test_a_closure_nobody_enforces_is_not_called_closed(self):
        page = self.page(enforced=False, turned_away=0)
        self.assertIn("Not enforced", page)
        self.assertIn("this path is still open", page)
        self.assertNotIn("Enforced by the edge", page)

    def test_a_subtree_is_named_as_one(self):
        self.assertIn("and everything beneath it", self.page(subtree=True))

    def test_the_reason_is_escaped(self):
        page = self.page(reason='<script>alert(1)</script>')
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_nothing_closed_shows_no_panel(self):
        self.assertNotIn('class="closures"', render([], csrf_token=TOKEN, closed=[]))
        self.assertNotIn('class="closures"', render([]))


class TurnedAwayCountTests(unittest.TestCase):
    """The panel counts what the edge marked as blocked — what happened, not what
    was meant to — and only for the closure that covers it."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.now = 1_000_000.0
        self.store = DirectiveStore(Path(tmp) / "directives.db", clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store)

    def incident(self, requests: list[Request]) -> Incident:
        return Incident(Detection("actor 01", requests, Verdict(False, 0.1, "none", ())))

    def test_counts_blocked_requests_per_closure(self):
        self.closures.close("/api/orders")
        self.closures.close("/admin", subtree=True)
        self.store.beat(CAN_BLOCK)
        t = self.now + 1
        requests = [
            Request("/api/orders", 503, t, "203.0.113.9", enforced="blocked"),
            Request("/API/orders/?id=1", 503, t + 1, "203.0.113.9", enforced="blocked"),
            Request("/api/orders", 503, t + 2, "198.51.100.7", enforced="blocked"),
            Request("/admin/users", 503, t + 3, "203.0.113.9", enforced="blocked"),
            Request("/api/orders", 503, t + 4, "203.0.113.9"),                     # the app's own 503
            Request("/api/orders", 503, self.now - 60, "203.0.113.9", enforced="blocked"),  # an earlier closure
            Request("/static/app.js", 200, t + 5, "198.51.100.7"),
        ]
        views = {view.path: view for view in _closed_paths(self.closures, [self.incident(requests)])}
        self.assertEqual((views["/api/orders"].turned_away, views["/api/orders"].addresses), (3, 2))
        self.assertEqual((views["/admin"].turned_away, views["/admin"].addresses), (1, 1))
        self.assertTrue(views["/api/orders"].enforced)

    def test_no_closures_no_store_no_panel(self):
        self.assertEqual(_closed_paths(self.closures, []), [])
        self.assertIsNone(_closed_paths(None, []))


class TokenTests(unittest.TestCase):
    def test_each_console_mints_its_own_unguessable_token(self):
        def token() -> str:
            ledger = ApprovalLedger(Mode.SUPERVISED)
            engine = _engine(ledger)
            engine.incidents()
            server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(engine, None, None, approvals=ledger))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=8)
            self.addCleanup(connection.close)
            connection.request("GET", "/")
            page = connection.getresponse().read().decode("utf-8")
            return re.search(r'name="csrf" value="([^"]+)"', page).group(1)

        first, second = token(), token()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 32)


class AllowedHostsTests(unittest.TestCase):
    def test_loopback_names_always(self):
        self.assertLessEqual({"127.0.0.1", "localhost", "[::1]"}, allowed_hosts("127.0.0.1"))

    def test_a_wildcard_bind_adds_no_name(self):
        with patch.dict(os.environ, {ENV_CONSOLE_HOSTS: ""}):
            self.assertEqual(allowed_hosts("0.0.0.0"), allowed_hosts("127.0.0.1"))
            self.assertEqual(allowed_hosts("::"), allowed_hosts("127.0.0.1"))

    def test_a_specific_bind_address_and_listed_names_are_accepted(self):
        with patch.dict(os.environ, {ENV_CONSOLE_HOSTS: " Console.internal , fd00::5"}):
            hosts = allowed_hosts("192.168.1.20")
        self.assertLessEqual({"192.168.1.20", "console.internal", "[fd00::5]"}, hosts)


class PostureTests(unittest.TestCase):
    def test_the_mode_is_stated_in_plain_words(self):
        asks = render([], posture=Posture(supervised=True))
        self.assertIn("Asks you first", asks)
        self.assertIn("MIRAGE_APPROVAL=supervised", asks)
        alone = render([], posture=Posture(supervised=False))
        self.assertIn("Acts on its own", alone)
        self.assertIn("MIRAGE_APPROVAL=auto", alone)

    def test_the_edge_link_is_stated_either_way(self):
        self.assertIn("Connected", render([], posture=Posture(False, edge_enforcing=True)))
        off = render([], posture=Posture(False, edge_enforcing=False))
        self.assertIn("Not enforcing", off)
        self.assertIn("nothing is slowed", off)

    def test_closing_paths_is_stated_separately_from_slowing(self):
        """An edge that was never told whose word to take for a client's address
        closes paths but slows nobody — the bar says each on its own."""
        page = render([], posture=Posture(False, edge_enforcing=False, edge_closing=True))
        self.assertIn("nothing is slowed", page)
        self.assertIn("a path you close is answered 503", page)
        off = render([], posture=Posture(False, edge_enforcing=False, edge_closing=False))
        self.assertIn("closing a path changes nothing", off)
        self.assertNotIn("Closing paths", render([], posture=Posture(False)))

    def test_a_static_report_has_no_posture_bar(self):
        self.assertNotIn('class="posture"', render([]))


class HeldRowTests(unittest.TestCase):
    """Traffic the edge is holding looks slow, hence harmless; the row says why."""

    def page(self, enforced: str) -> str:
        requests = [Request(f"/p/{i}", 200, 1_000_000.0 + 8 * i, "203.0.113.9", enforced=enforced)
                    for i in range(4)]
        detection = Detection("actor 07", requests, Verdict(False, 0.3, "none", ()))
        return render([Incident(detection, Response(Stance.OBSERVE, "actor 07", "within bounds"))])

    def test_a_held_session_is_labelled(self):
        self.assertIn('class="held"', self.page(enforced="slow"))
        self.assertIn("held by MIRAGE", self.page(enforced="refused"))

    def test_untouched_traffic_is_not(self):
        self.assertNotIn('class="held"', self.page(enforced=""))
        self.assertNotIn('class="held"', self.page(enforced="blocked"))   # turned away, not slowed


class SlowStepTests(unittest.TestCase):
    def page(self, outcome: Outcome | None) -> str:
        incidents = _engine(None).incidents()
        slowed = [incident for incident in incidents if incident.response.stance >= Stance.SLOW]
        self.assertTrue(slowed)
        enforcement = ({incident.detection.actor: outcome for incident in slowed}
                       if outcome is not None else None)
        return render(incidents, enforcement=enforcement)

    def test_enforced_says_where_how_long_and_until_when(self):
        page = self.page(Outcome(Enforcement.ENFORCED, ("203.0.113.9",), 8.0, 1_000_600.0))
        self.assertIn("the edge holds each request from <code>203.0.113.9</code> for 8s", page)
        self.assertIn("until 13:56:40 UTC", page)

    def test_a_decision_nobody_enforces_is_not_called_slowed(self):
        for state, words in ((Enforcement.NO_ENFORCER, "no MIRAGE edge is enforcing"),
                             (Enforcement.SHARED_ADDRESS, "also shows normal traffic"),
                             (Enforcement.MIXED_SOURCES, "blends several addresses"),
                             (Enforcement.NO_ADDRESS, "no client address"),
                             (Enforcement.AT_CAPACITY, "directive store is full"),
                             (Enforcement.UNAVAILABLE, "could not be written")):
            page = self.page(Outcome(state, ("203.0.113.9",), 8.0))
            self.assertIn("Slow decided — not enforced", page, state)
            self.assertIn(words, page, state)
            self.assertNotIn("Slowed down", page, state)
            self.assertIn("decided to slow it, which is not being enforced", page, state)

    def test_a_lapsed_hold_and_a_pending_one_say_so(self):
        self.assertIn("no longer in force", self.page(Outcome(Enforcement.LAPSED, ("203.0.113.9",))))
        self.assertIn("being handed to the edge", self.page(Outcome(Enforcement.PENDING)))

    def test_without_an_actuator_the_report_reads_as_before(self):
        self.assertIn("our responses delayed to 8s", self.page(None))


if __name__ == "__main__":
    unittest.main()
