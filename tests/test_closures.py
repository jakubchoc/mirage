"""Who may close a path, and whose word stands.

An agent closes a path by itself only in the fully autonomous mode; otherwise it
proposes and the operator presses the button. Either way the operator can undo
it at once, and what he undid stays undone."""
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mirage.closures import (
    MAX_REQUESTS, STANDING_SECONDS, Announcer, ClosureRefused, Closures, Outcome, State,
)
from mirage.directives import CAN_BLOCK, MAX_CLOSED_PATHS, DirectiveStore

PATH = "/api/orders"


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class Case(unittest.TestCase):
    autonomous = False

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.clock = Clock()
        self.path = Path(self.tmp) / "directives.db"
        self.store = DirectiveStore(self.path, clock=self.clock)
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store, agent_may_act=self.autonomous)

    def ask(self, path: str = PATH, **options) -> Outcome:
        options.setdefault("reason", "SQL injection in id")
        options.setdefault("by", "agent 03")
        return self.closures.request(path, **options).outcome

    def closed(self) -> list[str]:
        return [closure.path for closure in self.closures.active()]

    def waiting(self) -> list[tuple[str, State]]:
        return [(proposal.path, proposal.state) for proposal in self.closures.proposals()]


class AdvisorTests(Case):
    def test_an_agent_only_proposes(self):
        self.assertEqual(self.ask(), Outcome.PROPOSED)
        self.assertEqual(self.closed(), [])
        proposal, = self.closures.proposals()
        self.assertEqual((proposal.path, proposal.by, proposal.reason, proposal.state),
                         (PATH, "agent 03", "SQL injection in id", State.PROPOSED))

    def test_asking_again_is_still_one_proposal(self):
        self.ask()
        first, = self.closures.proposals()
        self.clock.now += 60
        self.ask("/API/Orders/")
        again, = self.closures.proposals()
        self.assertEqual(again.id, first.id)

    def test_the_operators_button_closes_it(self):
        self.ask(minutes=30)
        proposal, = self.closures.proposals()
        closure = self.closures.accept(proposal.id)
        self.assertEqual((closure.path, closure.until - closure.since), (PATH, 1800.0))
        self.assertEqual(self.closed(), [PATH])
        self.assertEqual(self.waiting(), [])

    def test_once_he_closed_it_the_agent_may_keep_it_closed(self):
        self.ask(minutes=30)
        self.closures.accept(self.closures.proposals()[0].id)
        until = self.closures.active()[0].until
        self.clock.now += 600
        self.assertEqual(self.ask(minutes=30), Outcome.CLOSED)
        self.assertGreater(self.closures.active()[0].until, until)

    def test_a_dismissed_proposal_is_not_made_again_for_a_day(self):
        self.ask()
        self.assertTrue(self.closures.dismiss(self.closures.proposals()[0].id))
        self.assertEqual(self.waiting(), [])
        self.assertEqual(self.ask(), Outcome.OVERRULED)
        self.assertEqual((self.closed(), self.waiting()), ([], []))
        self.clock.now += STANDING_SECONDS + 1
        self.assertEqual(self.ask(), Outcome.PROPOSED)

    def test_only_a_real_undecided_proposal_can_be_accepted(self):
        for bogus in ("", "nope", "0" * 16, "../../etc", None, 7):
            with self.assertRaises(ClosureRefused, msg=repr(bogus)):
                self.closures.accept(bogus)
        self.ask()
        identifier = self.closures.proposals()[0].id
        self.closures.dismiss(identifier)
        with self.assertRaises(ClosureRefused):
            self.closures.accept(identifier)
        self.assertEqual(self.closed(), [])

    def test_a_proposal_lapses_if_nobody_decides(self):
        self.ask()
        self.clock.now += STANDING_SECONDS + 1
        self.assertEqual(self.waiting(), [])

    def test_what_cannot_be_closed_cannot_be_proposed(self):
        for bad in ("/", "orders", "/x?id=1", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.ask(bad)
        for minutes in (0, 61, "15", None):
            with self.assertRaises(ValueError, msg=repr(minutes)):
                self.ask(minutes=minutes)
        self.assertEqual(self.waiting(), [])

    def test_proposals_are_bounded(self):
        for index in range(MAX_REQUESTS):
            self.assertEqual(self.ask(f"/p/{index}"), Outcome.PROPOSED)
        self.assertEqual(self.ask("/one/too/many"), Outcome.REFUSED)
        self.assertEqual(len(self.closures.proposals()), MAX_REQUESTS)

    def test_a_planted_row_is_validated_not_obeyed(self):
        raw = sqlite3.connect(str(self.path))
        with raw:
            for index, (path, state, minutes) in enumerate(
                    [("/", "proposed", 15), ("/Not/Canonical/", "proposed", 15),
                     ("/ok", "no-such-state", 15), ("/ok2", "proposed", 6000)]):
                raw.execute("INSERT INTO closure_requests VALUES (?, ?, 0, ?, 'r', 'x', ?, ?, ?)",
                            (f"{index:016x}", path, state, minutes, self.clock.now, self.clock.now + 900))
        raw.close()
        self.assertEqual(self.waiting(), [])


class AutonomousTests(Case):
    autonomous = True

    def test_an_agent_closes_by_itself(self):
        self.assertEqual(self.ask(), Outcome.CLOSED)
        closure, = self.closures.active()
        self.assertEqual(closure.path, PATH)
        self.assertIn("closed by agent 03", closure.reason)
        self.assertEqual(self.waiting(), [])

    def test_what_the_operator_reopened_stays_open(self):
        """The undo has to stick: the agent still sees the attack and would close
        the path again a moment later."""
        self.ask()
        self.assertEqual(self.closures.reopen(PATH), 1)
        self.assertEqual(self.ask(), Outcome.OVERRULED)
        self.assertEqual(self.closed(), [])
        self.assertEqual(self.waiting(), [(PATH, State.REOPENED)])

    def test_he_can_close_it_again_and_then_the_agent_may_keep_it(self):
        self.ask()
        self.closures.reopen(PATH)
        self.closures.accept(self.closures.proposals()[0].id)
        self.assertEqual(self.closed(), [PATH])
        self.assertEqual(self.ask(), Outcome.CLOSED)

    def test_his_word_lapses_after_a_day(self):
        self.ask()
        self.closures.reopen(PATH)
        self.clock.now += STANDING_SECONDS + 1
        self.assertEqual(self.ask(), Outcome.CLOSED)

    def test_no_room_is_a_refusal_not_an_eviction(self):
        for index in range(MAX_CLOSED_PATHS):
            self.assertEqual(self.ask(f"/p/{index}"), Outcome.CLOSED)
        self.assertEqual(self.ask("/one/too/many"), Outcome.REFUSED)
        self.assertEqual(len(self.closed()), MAX_CLOSED_PATHS)

    def test_switching_to_autonomous_lets_a_waiting_proposal_through(self):
        self.closures.agent_may_act = False
        self.assertEqual(self.ask(), Outcome.PROPOSED)
        self.closures.agent_may_act = True
        self.assertEqual(self.ask(), Outcome.CLOSED)
        self.assertEqual(self.waiting(), [])

    def test_switching_back_makes_it_propose_again(self):
        self.closures.agent_may_act = False
        self.assertEqual(self.ask("/other"), Outcome.PROPOSED)
        self.assertEqual(self.closed(), [])


class OperatorTests(Case):
    def test_closing_it_himself_settles_a_waiting_proposal(self):
        self.ask()
        self.closures.close(PATH, minutes=10)
        self.assertEqual((self.closed(), self.waiting()), ([PATH], []))

    def test_reopen_all_lifts_everything_at_once(self):
        for path in ("/a", "/b", "/c"):
            self.closures.close(path)
        self.closures.close("/c", subtree=True)
        self.assertEqual(self.closures.reopen_all(), 4)
        self.assertEqual(self.closed(), [])
        self.assertEqual(len(self.closures.proposals()), 4)       # each can be closed again

    def test_reopening_what_is_not_closed_does_nothing(self):
        self.assertEqual(self.closures.reopen("/never"), 0)
        self.assertEqual(self.closures.reopen("not a path"), 0)
        self.assertEqual(self.waiting(), [])

    def test_his_decisions_always_find_room(self):
        for index in range(MAX_REQUESTS):
            self.ask(f"/p/{index}")
        self.closures.close("/mine")
        self.assertEqual(self.closures.reopen("/mine"), 1)
        self.assertIn(("/mine", State.REOPENED), self.waiting())

    def test_history_keeps_what_happened_to_paths(self):
        self.closures.close("/a", reason="why")
        self.closures.reopen("/a", reason="fixed")
        actions = [(event.action, event.target) for event in self.closures.history()]
        self.assertEqual(actions, [("revoked", "/a"), ("issued", "/a")])


class AnnouncerTests(Case):
    def setUp(self):
        super().setUp()
        self.told: list[tuple[str, str]] = []
        self.announcer = Announcer(self.closures, lambda message, kind, **fields: self.told.append((kind, message)))

    def kinds(self) -> list[str]:
        return [kind for kind, _ in self.told]

    def test_every_closure_is_announced_once_and_so_is_its_end(self):
        self.store.beat(CAN_BLOCK)
        self.closures.close(PATH, reason="SQL injection in id")
        self.announcer.poll()
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed"])
        message = self.told[0][1]
        for part in ("PATH CLOSED /api/orders", "503 for everyone until", "SQL injection in id",
                     "python -m mirage reopen /api/orders"):
            self.assertIn(part, message)
        self.assertNotIn("NOT ENFORCED", message)
        self.closures.reopen(PATH)
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed", "path_reopened"])

    def test_a_closure_nobody_enforces_is_announced_as_such(self):
        self.closures.close(PATH)
        self.announcer.poll()
        self.assertIn("NOT ENFORCED", self.told[0][1])

    def test_a_proposal_is_announced_and_says_nothing_is_closed(self):
        self.ask()
        self.announcer.poll()
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["close_proposed"])
        self.assertIn("Nothing is closed", self.told[0][1])
        self.assertIn("agent 03", self.told[0][1])

    def test_it_sees_what_another_process_did(self):
        """Nothing can close a path without passing here: the announcer reads the
        store, not the code that wrote to it."""
        other = DirectiveStore(self.path, clock=self.clock)
        self.addCleanup(other.close)
        Closures(other, agent_may_act=True).request(PATH, reason="r", by="agent 09")
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed"])

    def test_expiry_is_announced_too(self):
        self.closures.close(PATH, minutes=1)
        self.announcer.poll()
        self.clock.now += 61
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed", "path_reopened"])


if __name__ == "__main__":
    unittest.main()
