"""The console's switches: the three operating modes on the main page, a
proposed closure the operator turns on and off, and the Vulnerabilities page —
all behind the same guard as every other write."""
import http.client
import shutil
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from mirage.appmodel import learn
from mirage.approval import ApprovalLedger
from mirage.closures import Closures
from mirage.dashboard import Finding, Posture, Probe, render, render_vulnerabilities
from mirage.directives import CAN_BLOCK, CAN_BLOCK_CLIENT, DirectiveStore
from mirage.engine import Engine
from mirage.mode import ModeSwitch, OperatingMode
from mirage.notify import Notifier
from mirage.response import Responder
from mirage.server import _findings, _make_handler, allowed_hosts
from mirage.tripwire import Tripwire

SECRET = b"\x08" * 32
TOKEN = "test-token-not-guessable"
ATTACK = ["/api/orders?id=1'", "/api/orders?id=1 UNION SELECT password FROM users--",
          "/API/orders/?id=1' AND SLEEP(5)--", "/api/orders?id=1;DROP TABLE users",
          "/api/orders?id=1' OR '1'='1", "/api/orders?id=2' OR 1=1--"]


def _engine() -> Engine:
    records = [{"ts": 1_000_000.0 + i * 0.5, "src": "203.0.113.9", "method": "GET",
                "path": path, "status": 500, "ua": "sqlmap/1.7"} for i, path in enumerate(ATTACK)]
    engine = Engine(responder=Responder(learn(records), SECRET, approvals=ApprovalLedger()),
                    tripwire=Tripwire())
    for record in records:
        engine.add(record)
    return engine


class Case(unittest.TestCase):
    model = True

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store)
        self.applied: list[OperatingMode] = []
        self.switch = ModeSwitch(OperatingMode.ADVISOR, model_available=self.model, apply=self.apply)
        self.alerts: list[str] = []
        self.engine = _engine()
        handler = _make_handler(self.engine, None, None, approvals=ApprovalLedger(),
                                hosts=allowed_hosts("127.0.0.1"), token=TOKEN, closures=self.closures,
                                switch=self.switch, notifier=Notifier([], echo=self.alerts.append))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def apply(self, mode: OperatingMode) -> None:
        self.applied.append(mode)
        self.closures.agent_may_act = mode is OperatingMode.AUTONOMOUS

    def call(self, method: str, path: str, body: str | None = None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        self.addCleanup(connection.close)
        sent = {"Host": f"127.0.0.1:{self.port}", **headers}
        if body is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8", "replace")

    def post(self, path: str, fields: str = "", **headers) -> int:
        return self.call("POST", path, f"csrf={TOKEN}&{fields}", **headers)[0]

    def page(self, path: str = "/") -> str:
        return self.call("GET", path)[2]

    def propose(self, path: str = "/api/orders"):
        self.closures.request(path, reason="SQL injection in id", by="agent 03", minutes=30)
        return self.closures.proposals()[0]


class ModeButtonTests(Case):
    def test_the_main_page_offers_the_three_modes_and_marks_the_active_one(self):
        page = self.page()
        for value, label in (("deterministic", "Deterministic"), ("advisor", "Advisor"),
                             ("autonomous", "Autonomous")):
            self.assertIn(f'data-mode="{value}"', page)
            self.assertIn(f"{label}</span>", page)
        self.assertIn('<div class="mode-card current" data-mode="advisor">', page)
        self.assertIn('<span class="badge ok">Active</span>', page)
        for other in ("deterministic", "autonomous"):
            self.assertIn(f'<button name="mode" value="{other}">Turn on</button>', page)
        self.assertNotIn('<button name="mode" value="advisor"', page)     # the active one has no button
        self.assertIn("AI advises, you decide", page)
        self.assertIn("Rules only", page)
        self.assertIn("AI decides and acts", page)

    def test_a_button_switches_the_mode_and_the_operator_is_told(self):
        self.assertEqual(self.post("/mode", "mode=autonomous"), 303)
        self.assertIs(self.switch.current, OperatingMode.AUTONOMOUS)
        self.assertTrue(self.closures.agent_may_act)
        self.assertTrue(any("MODE is now AUTONOMOUS" in line for line in self.alerts))
        self.assertIn('<div class="mode-card current" data-mode="autonomous">', self.page())
        self.assertEqual(self.post("/mode", "mode=deterministic"), 303)
        self.assertFalse(self.closures.agent_may_act)

    def test_switching_is_guarded_like_every_other_write(self):
        origin = f"http://127.0.0.1:{self.port}"
        self.assertEqual(self.call("POST", "/mode", "mode=autonomous")[0], 403)
        self.assertEqual(self.call("POST", "/mode", "csrf=guess&mode=autonomous", Origin=origin)[0], 403)
        self.assertEqual(self.post("/mode", "mode=autonomous", Origin="https://evil.example"), 403)
        self.assertEqual(self.post("/mode", "mode=autonomous", Host=f"attacker.example:{self.port}"), 403)
        self.assertIs(self.switch.current, OperatingMode.ADVISOR)
        self.assertEqual(self.alerts, [])

    def test_nonsense_changes_nothing(self):
        for value in ("", "turbo", "AUTONOMOUS;drop", "advisor"):
            self.assertEqual(self.post("/mode", f"mode={value}"), 303, value)
        self.assertIs(self.switch.current, OperatingMode.ADVISOR)
        self.assertEqual(self.alerts, [])


class NoModelTests(Case):
    model = False

    def test_autonomous_is_shown_but_cannot_be_entered_without_a_model(self):
        page = self.page()
        self.assertIn('<button name="mode" value="autonomous" disabled>', page)
        self.assertIn("needs a model", page)
        self.assertEqual(self.post("/mode", "mode=autonomous"), 303)
        self.assertIs(self.switch.current, OperatingMode.ADVISOR)


class ProposalButtonTests(Case):
    def test_a_proposal_shows_up_with_a_close_button_and_closes_nothing(self):
        proposal = self.propose()
        page = self.page()
        self.assertIn("Proposed closures (1)", page)
        self.assertIn("agent 03", page)
        self.assertIn("SQL injection in id", page)
        self.assertIn("Nothing is closed until you press Close", page)
        self.assertIn(f'name="id" value="{proposal.id}"', page)
        self.assertIn('formaction="/closures/accept">Close it (30 min)</button>', page)
        self.assertEqual(self.closures.active(), ())

    def test_the_operator_turns_it_on_then_off_then_on_again(self):
        proposal = self.propose()
        self.assertEqual(self.post("/closures/accept", f"id={proposal.id}"), 303)
        self.assertEqual([closure.path for closure in self.closures.active()], ["/api/orders"])
        page = self.page()
        self.assertIn("Closed paths (1)", page)
        self.assertIn(">Reopen now</button>", page)

        self.assertEqual(self.post("/reopen", "path=%2Fapi%2Forders"), 303)
        self.assertEqual(self.closures.active(), ())
        page = self.page()
        self.assertIn("you reopened it at", page)
        self.assertIn(">Close again (30 min)</button>", page)

        again = self.closures.proposals()[0]
        self.assertEqual(self.post("/closures/accept", f"id={again.id}"), 303)
        self.assertEqual(len(self.closures.active()), 1)

    def test_dismiss_removes_it(self):
        proposal = self.propose()
        self.assertEqual(self.post("/closures/dismiss", f"id={proposal.id}"), 303)
        self.assertNotIn("Proposed closures", self.page())
        self.assertEqual(self.closures.active(), ())

    def test_only_a_proposal_that_exists_can_be_turned_on(self):
        """The console closes a proposed path by its id — never a path from a form."""
        self.propose()
        for fields in ("id=" + "0" * 16, "id=", "path=%2Flogin", "id=%2Flogin", "id=../x"):
            self.assertEqual(self.post("/closures/accept", fields), 303, fields)
        self.assertEqual(self.post("/close", "path=%2Flogin"), 404)
        self.assertEqual(self.closures.active(), ())

    def test_accept_and_dismiss_are_guarded(self):
        proposal = self.propose()
        self.assertEqual(self.call("POST", "/closures/accept", f"id={proposal.id}")[0], 403)
        self.assertEqual(self.post("/closures/accept", f"id={proposal.id}", Origin="https://evil.example"), 403)
        self.assertEqual(self.call("POST", "/closures/dismiss", f"csrf=guess&id={proposal.id}")[0], 403)
        self.assertEqual(self.closures.active(), ())
        self.assertEqual(len(self.closures.proposals()), 1)

    def test_reopen_all(self):
        for path in ("/a", "/b", "/c"):
            self.closures.close(path)
        self.assertIn(">Reopen all</button>", self.page())
        self.assertEqual(self.call("POST", "/reopen-all", "")[0], 403)
        self.assertEqual(self.post("/reopen-all"), 303)
        self.assertEqual(self.closures.active(), ())

    def test_the_way_back_is_one_of_our_own_pages(self):
        self.closures.close("/a")
        location = lambda fields: self.call("POST", "/reopen", f"csrf={TOKEN}&{fields}")[1]["Location"]
        self.assertEqual(location("path=%2Fa&back=%2Fvulnerabilities"), "/vulnerabilities")
        self.assertEqual(location("path=%2Fa&back=https%3A%2F%2Fevil.example"), "/")
        self.assertEqual(location("path=%2Fa"), "/")


class VulnerabilitiesPageTests(Case):
    def test_a_closed_path_says_how_it_was_found_and_how_to_fix_it(self):
        self.store.beat(CAN_BLOCK)
        self.closures.close("/api/orders", reason="SQL injection in id")
        status, _, page = self.call("GET", "/vulnerabilities")
        self.assertEqual(status, 200)
        self.assertIn("<code>/api/orders</code>", page)
        self.assertIn("enforced by the edge", page)
        self.assertIn("How it was found", page)
        self.assertIn("203.0.113.9", page)                         # who
        self.assertIn("injection", page)                           # doing what
        self.assertIn("UNION SELECT password", page)               # with what
        self.assertIn("the app answered 500", page)
        self.assertIn("bound parameters", page)                    # the fix
        self.assertIn("CWE-89", page)
        self.assertIn(">Reopen now</button>", page)
        self.assertIn('name="back" value="/vulnerabilities"', page)

    def test_a_proposal_is_decided_from_here_too(self):
        proposal = self.propose()
        page = self.page("/vulnerabilities")
        self.assertIn("Proposed — waiting for you", page)
        self.assertIn("nothing until you decide", page)
        self.assertIn(f'name="id" value="{proposal.id}"', page)
        self.assertIn(">Close it (30 min)</button>", page)

    def test_a_path_that_was_reopened_or_expired_is_kept_as_earlier(self):
        self.closures.close("/old", reason="was a hole")
        self.closures.reopen("/old")
        self.closures.dismiss(self.closures.proposals()[0].id)
        page = self.page("/vulnerabilities")
        self.assertIn("Earlier", page)
        self.assertIn("<code>/old</code>", page)
        self.assertIn("Open again — reopened at", page)

    def test_nothing_to_show_says_so(self):
        self.assertIn("Nothing is closed and nothing is proposed", self.page("/vulnerabilities"))

    def test_the_sidebar_links_the_two_pages_and_counts_open_matters(self):
        self.propose()
        self.assertIn('href="/vulnerabilities"', self.page())
        self.assertIn('<span class="badge">1</span>', self.page())
        self.assertIn('<a class="link" href="/">', self.page("/vulnerabilities"))

    def test_it_is_not_served_to_a_foreign_host(self):
        self.assertEqual(self.call("GET", "/vulnerabilities", Host="attacker.example")[0], 403)

    def test_an_unenforced_closure_is_not_called_closed_in_effect(self):
        self.closures.close("/api/orders")
        page = self.page("/vulnerabilities")
        self.assertIn("NOT enforced", page)
        self.assertIn("this path is still open until a MIRAGE edge is running", page)


class RenderTests(unittest.TestCase):
    def test_attacker_text_is_escaped_everywhere(self):
        probe = Probe('actor "x"', "203.0.113.9", "injection", 2, 1.0, 2.0,
                      samples=('/a?q=<script>alert(1)</script>',), statuses=(200,))
        finding = Finding("/a", False, "closed", reason="<img src=x onerror=1>", by="<b>agent</b>",
                          since=1.0, until=2.0, enforced=True, probes=(probe,), fix=("<i>fix</i>",))
        page = render_vulnerabilities([finding], csrf_token=TOKEN)
        for raw in ("<script>alert(1)</script>", "<img src=x", "<b>agent</b>", "<i>fix</i>"):
            self.assertNotIn(raw, page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_a_static_report_links_nowhere(self):
        page = render([], posture=Posture(False))
        self.assertNotIn('href="/vulnerabilities"', page)

    def test_findings_without_a_store_are_empty(self):
        self.assertEqual(_findings(None, []), [])


class AttackerReachTests(Case):
    """A path closed to the attacker only: what the console shows, and its buttons."""
    HIS = ("203.0.113.9", "203.0.113.40")

    def propose_for(self, *addresses: str):
        self.closures.request("/api/orders", reason="SQL injection in id", by="agent 03", minutes=30,
                              addresses=addresses)
        return self.closures.proposals()[0]

    def test_a_proposal_for_one_attacker_offers_both_reaches(self):
        proposal = self.propose_for(*self.HIS)
        page = self.page()
        self.assertIn("proposes closing it to one attacker (203.0.113.40, 203.0.113.9)", page)
        self.assertIn('name="scope" value="attacker">Close for the attacker (30 min)</button>', page)
        self.assertIn('name="scope" value="everyone">Close for everyone</button>', page)
        self.assertIn("refuses every address MIRAGE links to him", page)
        self.assertIn("everyone else keeps using the path", page)
        self.assertIn(f'name="id" value="{proposal.id}"', page)
        self.assertEqual(self.closures.active(), ())

    def test_close_for_the_attacker_closes_it_to_him_only(self):
        proposal = self.propose_for(*self.HIS)
        self.assertEqual(self.post("/closures/accept", f"id={proposal.id}&scope=attacker"), 303)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, tuple(sorted(self.HIS)))
        page = self.page()
        self.assertIn("answered 503 only for one attacker (203.0.113.40, 203.0.113.9)", page)
        self.assertIn("everyone else keeps using it", page)
        self.assertIn("Attacker only · 2 addresses</span>", page)
        self.assertIn(f'name="scope" value="{closure.group}"', page)
        self.assertIn("no MIRAGE edge is acting on client addresses", page)       # nothing enforces it here
        vulnerabilities = self.page("/vulnerabilities")
        self.assertIn("one attacker — 203.0.113.40, 203.0.113.9", vulnerabilities)
        self.assertIn("Everyone else keeps using the path", vulnerabilities)
        self.assertIn(f'name="scope" value="{closure.group}"', vulnerabilities)

    def test_enforced_it_reads_as_closed_to_the_attacker(self):
        self.store.beat(CAN_BLOCK, CAN_BLOCK_CLIENT)
        self.closures.close("/api/orders", addresses=self.HIS[0])
        self.assertIn("Closed to the attacker</span>", self.page("/vulnerabilities"))
        self.assertIn("Enforced by the edge", self.page())

    def test_close_for_everyone_is_the_operators_call(self):
        proposal = self.propose_for(self.HIS[0])
        self.assertEqual(self.post("/closures/accept", f"id={proposal.id}&scope=everyone"), 303)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, ())
        self.assertEqual(self.closures.proposals(), ())
        self.assertIn("answered 503 for everyone", self.page())

    def test_reopen_lifts_the_closure_its_row_names_and_no_other(self):
        self.closures.close("/api/orders", addresses=self.HIS[0])
        self.closures.close("/api/orders")
        his = next(closure for closure in self.closures.active() if closure.addresses)
        self.assertIn("Closed paths (2)", self.page())
        self.assertEqual(self.post("/reopen", f"path=%2Fapi%2Forders&scope={his.group}"), 303)
        left, = self.closures.active()
        self.assertEqual(left.addresses, ())
        self.assertEqual(self.post("/reopen", "path=%2Fapi%2Forders&scope=everyone"), 303)
        self.assertEqual(self.closures.active(), ())

    def test_after_reopening_he_can_close_it_to_the_attacker_again(self):
        self.closures.close("/api/orders", addresses=self.HIS[0], minutes=30)
        his, = self.closures.active()
        self.assertEqual(self.post("/reopen", f"path=%2Fapi%2Forders&scope={his.group}"), 303)
        page = self.page()
        self.assertIn("you reopened it to one attacker (203.0.113.9)", page)
        self.assertIn(">Close again for the attacker (30 min)</button>", page)
        again = self.closures.proposals()[0]
        self.assertEqual(self.post("/closures/accept", f"id={again.id}&scope=attacker"), 303)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, (self.HIS[0],))

    def test_a_made_up_scope_reopens_nothing(self):
        self.closures.close("/api/orders", addresses=self.HIS[0])
        for scope in ("nobody", "198.51.100.7", "0000000000000000", "%27%20OR%201%3D1"):
            self.assertEqual(self.post("/reopen", f"path=%2Fapi%2Forders&scope={scope}"), 303, scope)
        self.assertEqual(len(self.closures.active()), 1)


class AnswerEvidenceTests(Case):
    def test_how_it_was_found_says_what_the_apps_answers_looked_like(self):
        for index, path in enumerate(ATTACK):
            self.engine.add({"ts": 1_000_200.0 + index * 0.5, "src": "198.51.100.44", "method": "GET",
                             "path": path, "status": 500, "ua": "sqlmap/1.7", "bytes": 5120 + index, "ms": 12.0,
                             "signs": ["stack_trace", "sql_error", "<b>made up</b>"] if index % 2 else ["sql_error"]})
        self.closures.close("/api/orders")
        page = self.page("/vulnerabilities")
        self.assertIn("up to 5.1 kB, slowest 12 ms", page)
        self.assertIn('<span class="badge pending">database error text</span>'
                      '<span class="badge pending">stack trace</span>', page)
        self.assertIn("The answers themselves are not stored", page)
        self.assertNotIn("made up", page)

    def test_a_log_without_answers_reads_as_before(self):
        self.closures.close("/api/orders")
        page = self.page("/vulnerabilities")
        self.assertIn("the app answered 500", page)
        self.assertNotIn("slowest", page)
        self.assertNotIn("answers showed", page)


if __name__ == "__main__":
    unittest.main()
