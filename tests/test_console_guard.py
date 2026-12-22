"""The console's one write — approving or declining a held action — cannot be
made for the operator by another page in his browser, and the console says
plainly what mode it is in and what actually happened to a slowed attacker."""
import http.client
import os
import re
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from mirage.actuator import Enforcement, Outcome
from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode, State
from mirage.dashboard import Posture, render
from mirage.detector import Verdict
from mirage.engine import Detection, Engine
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.response import Responder, Response, Stance
from mirage.server import ENV_CONSOLE_HOSTS, _make_handler, allowed_hosts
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
        handler = _make_handler(self.engine, None, None, approvals=self.ledger,
                                hosts=allowed_hosts("127.0.0.1"), token=TOKEN)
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

    def test_a_static_report_has_no_posture_bar(self):
        self.assertNotIn('class="posture"', render([]))


class HeldRowTests(unittest.TestCase):
    """Traffic the edge is holding looks slow, hence harmless; the row says why."""

    def page(self, enforced: bool) -> str:
        requests = [Request(f"/p/{i}", 200, 1_000_000.0 + 8 * i, "203.0.113.9", enforced=enforced)
                    for i in range(4)]
        detection = Detection("actor 07", requests, Verdict(False, 0.3, "none", ()))
        return render([Incident(detection, Response(Stance.OBSERVE, "actor 07", "within bounds"))])

    def test_a_held_session_is_labelled(self):
        self.assertIn('class="held"', self.page(enforced=True))
        self.assertIn("held by MIRAGE", self.page(enforced=True))

    def test_untouched_traffic_is_not(self):
        self.assertNotIn('class="held"', self.page(enforced=False))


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
