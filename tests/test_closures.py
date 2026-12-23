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
    EVERYONE, MAX_ADDRESSES, MAX_REQUESTS, STANDING_SECONDS, Announcer, ClosureRefused, Closures, Outcome,
    State,
)
from mirage.directives import (
    CAN_BLOCK, CAN_BLOCK_CLIENT, MAX_CLIENT_CLOSURES, MAX_CLOSED_PATHS, DirectiveStore, Kind,
)

PATH = "/api/orders"
ATTACKER, SECOND, OTHER = "203.0.113.9", "203.0.113.40", "198.51.100.7"
BOTH = tuple(sorted((ATTACKER, SECOND)))


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class Case(unittest.TestCase):
    autonomous = False
    everyone = False      # may an acting agent close a path for everyone, not just for the attacker?

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.clock = Clock()
        self.path = Path(self.tmp) / "directives.db"
        self.store = DirectiveStore(self.path, clock=self.clock)
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store, agent_may_act=self.autonomous,
                                 agent_closes_everyone=self.everyone)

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
                raw.execute("INSERT INTO closure_requests (id, path, subtree, state, reason, by, minutes,"
                            " created_at, expires_at) VALUES (?, ?, 0, ?, 'r', 'x', ?, ?, ?)",
                            (f"{index:016x}", path, state, minutes, self.clock.now, self.clock.now + 900))
        raw.close()
        self.assertEqual(self.waiting(), [])


class AutonomousTests(Case):
    """An agent the operator has allowed to close a path for everyone."""
    autonomous = True
    everyone = True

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


class AttackerReachTests(Case):
    """Autonomous with the default reach: an agent closes a path to the attacker
    by itself — on all his addresses — and only asks to close it for everyone."""
    autonomous = True

    def test_an_agent_closes_it_to_the_attacker_on_all_his_addresses(self):
        asked = self.closures.request(PATH, reason="SQL injection in id", by="agent 03",
                                      addresses=[ATTACKER, SECOND])
        self.assertEqual(asked.outcome, Outcome.CLOSED)
        closure, = self.closures.active()
        self.assertEqual((closure.path, closure.addresses), (PATH, BOTH))
        self.assertEqual([directive.kind for directive in self.store.active()], [Kind.BLOCK_CLIENT_PATH] * 2)
        self.assertEqual(self.waiting(), [])

    def test_closing_it_for_everyone_still_waits_for_the_operator(self):
        self.assertEqual(self.ask(), Outcome.PROPOSED)
        self.assertEqual(self.closed(), [])
        self.assertFalse(self.closures.agent_closes_everyone)

    def test_it_takes_none_of_the_room_kept_for_closures_for_everyone(self):
        for index in range(MAX_CLOSED_PATHS):
            self.closures.close(f"/p/{index}")
        self.assertEqual(self.ask(addresses=ATTACKER), Outcome.CLOSED)

    def test_the_closure_follows_him_to_another_address_for_the_time_it_has_left(self):
        self.ask(addresses=ATTACKER, minutes=10)
        closure, = self.closures.active()
        self.clock.now += 120
        self.assertEqual(self.closures.widen(closure, [SECOND, "not an address", ATTACKER]), (SECOND,))
        wider, = self.closures.active()
        self.assertEqual((wider.addresses, wider.group, wider.until), (BOTH, closure.group, closure.until))

    def test_a_closure_for_everyone_has_nobody_to_follow(self):
        closure = self.closures.close(PATH)
        self.assertEqual(self.closures.widen(closure, [SECOND]), ())

    def test_reopening_lifts_it_from_all_his_addresses_and_it_stays_open(self):
        self.ask(addresses=[ATTACKER, SECOND])
        self.assertEqual(self.closures.reopen(PATH, scope=SECOND), 1)
        self.assertEqual(self.store.active(), ())
        self.assertEqual(self.ask(addresses=ATTACKER), Outcome.OVERRULED)
        self.assertEqual(self.ask(addresses=[SECOND, OTHER]), Outcome.OVERRULED)
        self.assertEqual(self.closed(), [])

    def test_his_no_to_one_attacker_also_stands_against_closing_it_for_everyone(self):
        self.closures = Closures(self.store, agent_may_act=True, agent_closes_everyone=True)
        self.ask(addresses=ATTACKER)
        self.closures.reopen(PATH)
        self.assertEqual(self.ask(), Outcome.OVERRULED)

    def test_but_another_attacker_on_the_same_path_is_a_separate_matter(self):
        self.ask(addresses=ATTACKER)
        self.closures.reopen(PATH)
        self.assertEqual(self.ask(addresses=OTHER), Outcome.CLOSED)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, (OTHER,))

    def test_his_no_to_everyone_does_not_forbid_the_gentler_reach(self):
        self.closures.close(PATH)
        self.closures.reopen(PATH)
        self.assertEqual(self.ask(addresses=ATTACKER), Outcome.CLOSED)

    def test_following_skips_an_address_the_operator_spared(self):
        self.ask(addresses=ATTACKER)
        self.closures.reopen(PATH)
        self.ask(addresses=OTHER)
        closure, = self.closures.active()
        self.assertEqual(self.closures.widen(closure, [ATTACKER, SECOND]), (SECOND,))

    def test_two_attackers_on_one_path_are_two_closures(self):
        self.ask(addresses=ATTACKER)
        self.ask(addresses=OTHER)
        self.assertEqual(sorted(closure.addresses for closure in self.closures.active()),
                         [(OTHER,), (ATTACKER,)])
        self.assertEqual(self.closures.reopen(PATH, scope=ATTACKER), 1)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, (OTHER,))

    def test_asking_again_with_one_more_address_is_the_same_closure(self):
        self.ask(addresses=ATTACKER)
        first, = self.closures.active()
        self.ask(addresses=[ATTACKER, SECOND])
        again, = self.closures.active()
        self.assertEqual((again.group, again.addresses), (first.group, BOTH))

    def test_all_of_him_or_none_when_there_is_no_room(self):
        many = [f"10.0.{block}.{host}" for block in range(2) for host in range(1, MAX_ADDRESSES + 1)]
        self.assertEqual(self.ask("/a", addresses=many[:MAX_ADDRESSES]), Outcome.CLOSED)
        self.assertEqual(self.ask("/b", addresses=many[MAX_ADDRESSES:MAX_CLIENT_CLOSURES - 1]), Outcome.CLOSED)
        self.assertEqual(len(self.store.active()), MAX_CLIENT_CLOSURES - 1)
        self.assertEqual(self.ask("/c", addresses=[ATTACKER, SECOND]), Outcome.REFUSED)
        self.assertEqual(len(self.store.active()), MAX_CLIENT_CLOSURES - 1)
        self.assertEqual(sorted(self.closed()), ["/a", "/b"])

    def test_what_is_not_an_address_is_refused(self):
        for bad in ("not-an-ip", "203.0.113.9; DROP", ["203.0.113.9", "/api"]):
            with self.assertRaises(ValueError, msg=bad):
                self.closures.request(PATH, reason="r", by="agent 03", addresses=bad)
        with self.assertRaises(ValueError):
            self.closures.close(PATH, addresses=[f"10.1.0.{host}" for host in range(1, MAX_ADDRESSES + 2)])
        self.assertEqual(self.store.active(), ())
        self.assertEqual(self.waiting(), [])


class AttackerAdvisorTests(Case):
    """Not autonomous: even the gentle reach is only proposed."""

    def test_an_agent_proposes_and_the_proposal_names_the_attacker(self):
        asked = self.closures.request(PATH, reason="SQL injection in id", by="agent 03", addresses=ATTACKER)
        self.assertEqual(asked.outcome, Outcome.PROPOSED)
        self.assertEqual(self.store.active(), ())
        proposal, = self.closures.proposals()
        self.assertEqual(proposal.addresses, (ATTACKER,))

    def test_the_operator_closes_it_to_the_attacker(self):
        self.ask(addresses=[ATTACKER, SECOND])
        closure = self.closures.accept(self.closures.proposals()[0].id)
        self.assertEqual(closure.addresses, BOTH)
        self.assertEqual(self.waiting(), [])
        self.assertEqual(self.ask(addresses=ATTACKER), Outcome.CLOSED)       # the agent may keep it closed
        self.assertEqual(len(self.closures.active()), 1)

    def test_or_closes_it_for_everyone_instead(self):
        self.ask(addresses=ATTACKER)
        closure = self.closures.accept(self.closures.proposals()[0].id, everyone=True)
        self.assertEqual(closure.addresses, ())
        self.assertEqual([directive.kind for directive in self.store.active()], [Kind.BLOCK_PATH])
        self.assertEqual(self.waiting(), [])

    def test_a_proposal_for_the_attacker_and_one_for_everyone_stand_side_by_side(self):
        self.ask(addresses=ATTACKER)
        self.ask()
        self.assertEqual(sorted(proposal.addresses for proposal in self.closures.proposals()),
                         [(), (ATTACKER,)])

    def test_asking_again_from_one_more_address_is_still_one_proposal(self):
        self.ask(addresses=ATTACKER)
        first, = self.closures.proposals()
        self.ask(addresses=[ATTACKER, SECOND])
        again, = self.closures.proposals()
        self.assertEqual((again.id, again.addresses), (first.id, BOTH))

    def test_dismissing_it_stands(self):
        self.ask(addresses=ATTACKER)
        self.assertTrue(self.closures.dismiss(self.closures.proposals()[0].id))
        self.assertEqual(self.ask(addresses=ATTACKER), Outcome.OVERRULED)
        self.assertEqual(self.store.active(), ())

    def test_the_operator_names_his_addresses_himself(self):
        closure = self.closures.close(PATH, addresses=f"{ATTACKER}, {SECOND}", minutes=5)
        self.assertEqual((closure.addresses, closure.until - closure.since), (BOTH, 300.0))
        self.assertEqual(self.closures.reopen(PATH, scope=EVERYONE), 0)      # that is another closure
        self.assertEqual(self.closures.reopen(PATH, scope=OTHER), 0)         # and so is another attacker's
        self.assertEqual(self.closures.reopen(PATH, scope=closure.group), 1)
        self.assertEqual(self.store.active(), ())
        reopened, = self.closures.proposals()
        self.assertEqual((reopened.state, reopened.addresses), (State.REOPENED, BOTH))

    def test_reopen_all_lifts_both_reaches(self):
        self.closures.close(PATH)
        self.closures.close(PATH, addresses=ATTACKER)
        self.closures.close("/admin", addresses=OTHER, subtree=True)
        self.assertEqual(self.closures.reopen_all(), 3)
        self.assertEqual(self.store.active(), ())

    def test_a_planted_row_with_bad_addresses_is_ignored(self):
        with self.store.session() as db:
            for index, addresses in enumerate(("nonsense", "203.0.113.9 203.0.113.9", "203.0.113.9 10.0.0.1")):
                db.execute("INSERT INTO closure_requests VALUES (?, ?, 0, 'proposed', 'r', 'x', 15, ?, ?, ?)",
                           (f"{index:016x}", f"/planted/{index}", self.clock.now, self.clock.now + 600, addresses))
        self.assertEqual(self.closures.proposals(), ())

    def test_a_store_from_before_reaches_keeps_its_rows(self):
        raw = sqlite3.connect(str(self.path))
        with raw:
            raw.execute("DROP TABLE closure_requests")
            raw.execute("CREATE TABLE closure_requests (id TEXT PRIMARY KEY, path TEXT NOT NULL,"
                        " subtree INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, by TEXT NOT NULL,"
                        " minutes REAL NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,"
                        " UNIQUE (path, subtree))")
            raw.execute("INSERT INTO closure_requests VALUES ('00000000000000aa', '/old', 0, 'proposed', 'r',"
                        " 'agent 01', 15, ?, ?)", (self.clock.now, self.clock.now + 600))
        raw.close()
        closures = Closures(self.store)
        proposal, = closures.proposals()
        self.assertEqual((proposal.path, proposal.addresses), ("/old", ()))
        closures.request("/old", reason="r", by="agent 01", addresses=ATTACKER)   # the old UNIQUE is gone
        self.assertEqual(len(closures.proposals()), 2)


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
        Closures(other, agent_may_act=True, agent_closes_everyone=True).request(PATH, reason="r", by="agent 09")
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed"])

    def test_a_closure_for_one_attacker_says_who_and_that_nobody_else_is_affected(self):
        self.store.beat(CAN_BLOCK_CLIENT)
        self.closures.close(PATH, addresses=ATTACKER, reason="SQL injection in id")
        self.announcer.poll()
        message = self.told[0][1]
        for part in ("PATH CLOSED /api/orders to one attacker (203.0.113.9)", "everyone else is unaffected",
                     "SQL injection in id", "python -m mirage reopen /api/orders --attacker 203.0.113.9"):
            self.assertIn(part, message)
        self.assertNotIn("NOT ENFORCED", message)

    def test_an_edge_that_does_not_know_clients_is_not_enforcing_it(self):
        self.store.beat(CAN_BLOCK)
        self.closures.close(PATH, addresses=ATTACKER)
        self.announcer.poll()
        self.assertIn("NOT ENFORCED", self.told[0][1])
        self.assertIn("MIRAGE_TRUSTED_PROXIES", self.told[0][1])

    def test_following_him_to_a_new_address_is_announced(self):
        """Nothing is closed unseen — not even one more address of an attacker
        the path is already closed to."""
        closure = self.closures.close(PATH, addresses=ATTACKER)
        self.announcer.poll()
        self.closures.widen(closure, [SECOND])
        self.announcer.poll()
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed", "path_closure_widened"])
        self.assertIn(SECOND, self.told[1][1])
        self.closures.reopen(PATH)
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed", "path_closure_widened", "path_reopened"])

    def test_a_proposal_for_one_attacker_names_him(self):
        self.ask(addresses=[ATTACKER, SECOND])
        self.announcer.poll()
        self.assertIn(f"to one attacker ({', '.join(BOTH)})", self.told[0][1])
        self.assertIn("Nothing is closed", self.told[0][1])

    def test_expiry_is_announced_too(self):
        self.closures.close(PATH, minutes=1)
        self.announcer.poll()
        self.clock.now += 61
        self.announcer.poll()
        self.assertEqual(self.kinds(), ["path_closed", "path_reopened"])


if __name__ == "__main__":
    unittest.main()
