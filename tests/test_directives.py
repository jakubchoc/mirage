"""The directive store is the seam between the deciding process (watch) and the
enforcing one (edge): bounded, expiring, validated on both sides."""
import os
import shutil
import sqlite3
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mirage import directives
from mirage.directives import (
    CAN_BLOCK, CAN_BLOCK_CLIENT, CAN_SLOW, MARK_BLOCKED, MARK_SLOW, MAX_CLIENT_CLOSURES, MAX_CLOSED_PATHS,
    MAX_DELAY_SECONDS, MAX_TTL_SECONDS, DirectiveFeed, DirectiveStore, Kind, client_target, following,
    mark_of, normalize_client, split_client_target,
)


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.path = Path(self.tmp) / "directives.db"
        self.clock = Clock()
        self.store = self.open()

    def open(self) -> DirectiveStore:
        store = DirectiveStore(self.path, clock=self.clock)
        self.addCleanup(store.close)
        return store


class NormalizeTests(unittest.TestCase):
    def test_one_spelling_per_address(self):
        self.assertEqual(normalize_client(" 203.0.113.9 "), "203.0.113.9")
        self.assertEqual(normalize_client("2001:DB8:0:0:0:0:0:1"), "2001:db8::1")
        self.assertEqual(normalize_client("::ffff:203.0.113.9"), "203.0.113.9")

    def test_anything_else_is_not_an_address(self):
        for junk in ("", "localhost", "203.0.113.9:443", "203.0.113.0/24", "1.2.3.4, 5.6.7.8", "' OR 1=1"):
            self.assertIsNone(normalize_client(junk), junk)


class IssueTests(StoreCase):
    def test_an_issued_directive_reads_back(self):
        issued = self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0, "SLOW actor 01")
        (active,) = self.store.active()
        self.assertEqual(active, issued)
        self.assertEqual((active.target, active.value, active.reason), ("203.0.113.9", 8.0, "SLOW actor 01"))
        self.assertEqual(active.expires_at, self.clock.now + 600.0)

    def test_the_target_must_be_a_client_address(self):
        for target in ("", "example.com", "203.0.113.0/24", "*"):
            with self.assertRaises(ValueError):
                self.store.issue(Kind.SLOW_CLIENT, target, 8.0, 600.0)
        self.assertEqual(self.store.active(), ())

    def test_delay_and_lifetime_are_bounded(self):
        for delay in (0, -1, MAX_DELAY_SECONDS + 1, float("nan"), float("inf"), "8", True):
            with self.assertRaises(ValueError):
                self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", delay, 600.0)
        for lifetime in (0, -5, MAX_TTL_SECONDS + 1, float("nan"), float("inf"), None):
            with self.assertRaises(ValueError):
                self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, lifetime)
        self.assertEqual(self.store.active(), ())

    def test_issuing_again_keeps_one_row_and_moves_the_expiry(self):
        first = self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        self.clock.now += 100
        second = self.store.issue(Kind.SLOW_CLIENT, "::ffff:203.0.113.9", 8.0, 600.0)
        self.assertEqual(len(self.store.active()), 1)
        self.assertEqual((second.id, second.issued_at), (first.id, first.issued_at))
        self.assertEqual(second.expires_at, first.expires_at + 100)

    def test_a_directive_expires_on_its_own(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        self.clock.now += 599
        self.assertEqual(len(self.store.active()), 1)
        self.clock.now += 1
        self.assertEqual(self.store.active(), ())

    def test_a_full_store_refuses_instead_of_evicting(self):
        with patch.object(directives, "MAX_ACTIVE", 2):
            self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.1", 8.0, 600.0))
            self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.2", 8.0, 600.0))
            self.assertIsNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.3", 8.0, 600.0))
            # renewing one already held is not a new directive
            self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.1", 8.0, 600.0))
            # and an expired one frees its place
            self.clock.now += 601
            self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.3", 8.0, 600.0))
        self.assertEqual([d.target for d in self.store.active()], ["203.0.113.3"])

    def test_revoke_withdraws_now(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        self.assertTrue(self.store.revoke(Kind.SLOW_CLIENT, "203.0.113.9"))
        self.assertFalse(self.store.revoke(Kind.SLOW_CLIENT, "203.0.113.9"))
        self.assertFalse(self.store.revoke(Kind.SLOW_CLIENT, "not an address"))
        self.assertEqual(self.store.active(), ())

    def test_a_second_process_sees_the_same_file(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        other = self.open()
        self.assertEqual([d.target for d in other.active()], ["203.0.113.9"])
        other.revoke(Kind.SLOW_CLIENT, "203.0.113.9")
        self.assertEqual(self.store.active(), ())


@unittest.skipUnless(os.name == "posix", "POSIX ownership and mode bits")
class PrivateFileTests(StoreCase):
    def test_the_store_is_created_private(self):
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_a_lax_file_is_tightened(self):
        self.store.close()
        os.chmod(self.path, 0o666)
        self.open()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_a_symlinked_store_is_refused(self):
        target = Path(self.tmp) / "elsewhere.db"
        target.write_bytes(b"")
        link = Path(self.tmp) / "link.db"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            DirectiveStore(link, clock=self.clock)


class UntrustedRowTests(StoreCase):
    """The reader validates what it reads: the file is input, not authority."""

    def plant(self, kind="slow_client", target="203.0.113.9", value=8.0, lifetime=600.0):
        raw = sqlite3.connect(str(self.path))
        with raw:
            raw.execute("INSERT INTO directives (id, kind, target, value, issued_at, expires_at, reason)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (f"x{target}{kind}{value}{lifetime}", kind, target, value,
                         self.clock.now, self.clock.now + lifetime, "planted"))
        raw.close()

    def test_a_well_formed_row_is_read(self):
        self.plant()
        self.assertEqual(len(self.store.active()), 1)

    def test_malformed_rows_are_ignored_not_obeyed(self):
        self.plant(kind="block_everything")
        self.plant(target="0.0.0.0/0")
        self.plant(target="everyone")
        self.plant(target="203.0.113.10", value=3600.0)
        self.plant(target="203.0.113.11", value=-1.0)
        self.plant(target="203.0.113.12", value="forever")
        self.plant(target="203.0.113.13", lifetime=10 * MAX_TTL_SECONDS)
        self.assertEqual(self.store.active(), ())
        self.assertEqual(DirectiveFeedTests.fed(self.store, self.clock).slow_seconds("203.0.113.10"), 0.0)


class EnforcerTests(StoreCase):
    def test_no_enforcer_until_one_beats(self):
        self.assertFalse(self.store.enforcer_seen(CAN_SLOW))
        self.open().beat(CAN_SLOW)
        self.assertTrue(self.store.enforcer_seen(CAN_SLOW))

    def test_a_silent_enforcer_goes_stale(self):
        self.store.beat(CAN_SLOW)
        self.clock.now += directives.ENFORCER_FRESH_SECONDS + 1
        self.assertFalse(self.store.enforcer_seen(CAN_SLOW))

    def test_an_edge_that_only_closes_paths_is_not_a_slowing_one(self):
        DirectiveFeed(self.open(), clock=self.clock, slows=False).refresh()
        self.assertTrue(self.store.enforcer_seen(CAN_BLOCK))
        self.assertFalse(self.store.enforcer_seen(CAN_SLOW))


class DirectiveFeedTests(StoreCase):
    @staticmethod
    def fed(store, clock) -> DirectiveFeed:
        feed = DirectiveFeed(store, clock=clock)
        feed.refresh()
        return feed

    def test_only_the_directed_client_is_held(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = self.fed(self.store, self.clock)
        self.assertEqual(feed.slow_seconds("203.0.113.9"), 8.0)
        self.assertEqual(feed.slow_seconds("::ffff:203.0.113.9"), 8.0)
        self.assertEqual(feed.slow_seconds("203.0.113.10"), 0.0)
        self.assertEqual(feed.slow_seconds(""), 0.0)
        self.assertEqual(feed.slow_seconds("garbage"), 0.0)

    def test_nothing_is_held_before_a_refresh_or_without_directives(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        self.assertEqual(DirectiveFeed(self.store, clock=self.clock).slow_seconds("203.0.113.9"), 0.0)

    def test_a_stalled_feed_stops_enforcing_at_expiry(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = self.fed(self.store, self.clock)
        self.clock.now += 601          # no refresh in between
        self.assertEqual(feed.slow_seconds("203.0.113.9"), 0.0)

    def test_a_revoked_directive_is_dropped_on_the_next_refresh(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = self.fed(self.store, self.clock)
        self.store.revoke(Kind.SLOW_CLIENT, "203.0.113.9")
        feed.refresh()
        self.assertEqual(feed.slow_seconds("203.0.113.9"), 0.0)

    def test_an_unreadable_store_keeps_the_last_snapshot(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = self.fed(self.store, self.clock)
        with patch.object(self.store, "active", side_effect=sqlite3.OperationalError("locked")):
            feed.refresh()
        self.assertEqual(feed.slow_seconds("203.0.113.9"), 8.0)

    def test_refreshing_marks_the_enforcer_alive(self):
        self.assertFalse(self.store.enforcer_seen(CAN_SLOW))
        self.fed(self.open(), self.clock)
        self.assertTrue(self.store.enforcer_seen(CAN_SLOW))
        self.assertTrue(self.store.enforcer_seen(CAN_BLOCK))

    def test_a_feed_that_may_not_slow_never_does(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = DirectiveFeed(self.store, clock=self.clock, slows=False)
        feed.refresh()
        self.assertEqual(feed.slow_seconds("203.0.113.9"), 0.0)

    def test_following_refreshes_at_once_and_stops_its_worker(self):
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0)
        feed = DirectiveFeed(self.store, clock=self.clock)
        with following(feed, interval=0.01):
            self.assertEqual(feed.slow_seconds("203.0.113.9"), 8.0)
            self.store.revoke(Kind.SLOW_CLIENT, "203.0.113.9")
            for _ in range(200):
                if feed.slow_seconds("203.0.113.9") == 0.0:
                    break
                time.sleep(0.01)
            self.assertEqual(feed.slow_seconds("203.0.113.9"), 0.0)


class ClosureDirectiveTests(StoreCase):
    def close(self, path: str, kind: Kind = Kind.BLOCK_PATH, lifetime: float = 900.0):
        return self.store.issue(kind, path, 0, lifetime, "why")

    def test_a_closure_is_stored_in_its_canonical_spelling(self):
        self.assertEqual(self.close("/API/Orders/").target, "/api/orders")
        self.assertEqual(self.close("/%61dmin", Kind.BLOCK_SUBTREE).target, "/admin")
        self.assertEqual({d.target for d in self.store.active()}, {"/api/orders", "/admin"})

    def test_respelling_the_same_path_extends_the_one_closure(self):
        first = self.close("/api/orders")
        self.clock.now += 60
        second = self.close("/API/orders/")
        self.assertEqual(second.id, first.id)
        self.assertEqual(len(self.store.active()), 1)

    def test_what_is_not_a_closable_path_is_refused(self):
        for bad in ("/", "api/orders", "/x?id=1", "/a/..", "203.0.113.9", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.close(bad)
        with self.assertRaises(ValueError):
            self.store.issue(Kind.BLOCK_PATH, "/api/orders", 8.0, 900.0)        # a closure carries no value
        with self.assertRaises(ValueError):
            self.close("/api/orders", lifetime=MAX_TTL_SECONDS + 1)
        self.assertEqual(self.store.active(), ())

    def test_only_a_handful_of_paths_can_be_closed_at_once(self):
        for index in range(MAX_CLOSED_PATHS):
            self.assertIsNotNone(self.close(f"/p/{index}", Kind.BLOCK_SUBTREE if index % 2 else Kind.BLOCK_PATH))
        self.assertIsNone(self.close("/one/too/many"))
        self.assertIsNotNone(self.close("/p/0"))                                  # extending is not a new one
        self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 600.0))  # holds are separate
        self.store.revoke(Kind.BLOCK_PATH, "/p/0")
        self.assertIsNotNone(self.close("/one/too/many"))

    def test_reopening_accepts_any_spelling(self):
        self.close("/api/orders")
        self.assertTrue(self.store.revoke(Kind.BLOCK_PATH, "/API/Orders/"))
        self.assertFalse(self.store.revoke(Kind.BLOCK_PATH, "/"))
        self.assertEqual(self.store.active(), ())

    def test_planted_closures_are_validated_and_capped_on_read(self):
        raw = sqlite3.connect(str(self.path))
        with raw:
            for index, (kind, target) in enumerate(
                    [("block_path", "/"), ("block_subtree", "/"), ("block_path", "/Not/Canonical/"),
                     ("block_path", "no-slash"), ("block_subtree", "/a/..")]
                    + [("block_path", f"/flood/{n}") for n in range(MAX_CLOSED_PATHS + 5)]):
                raw.execute("INSERT INTO directives (id, kind, target, value, issued_at, expires_at, reason)"
                            " VALUES (?, ?, ?, 0, ?, ?, 'planted')",
                            (f"x{index}", kind, target, self.clock.now + index, self.clock.now + 900))
        raw.close()
        active = self.store.active()
        self.assertEqual(len(active), MAX_CLOSED_PATHS)
        self.assertTrue(all(d.target.startswith("/flood/") for d in active))

    def test_the_feed_closes_exact_paths_and_subtrees(self):
        self.close("/api/orders")
        self.close("/admin", Kind.BLOCK_SUBTREE)
        feed = DirectiveFeed(self.store, clock=self.clock, slows=False)
        self.assertFalse(feed.closing())
        feed.refresh()
        self.assertTrue(feed.closing())
        self.assertEqual(feed.closed(["/api/orders"]), "/api/orders")
        self.assertIsNone(feed.closed(["/api/orders/7"]))
        self.assertEqual(feed.closed(["/admin/users/7"]), "/admin")
        self.assertIsNone(feed.closed(["/administrator", "/static/app.js"]))

    def test_a_stalled_feed_reopens_at_expiry(self):
        self.close("/api/orders", lifetime=60.0)
        feed = DirectiveFeed(self.store, clock=self.clock, slows=False)
        feed.refresh()
        self.clock.now += 61
        self.assertIsNone(feed.closed(["/api/orders"]))


class HistoryTests(StoreCase):
    def test_issue_revoke_and_expiry_are_remembered(self):
        self.store.issue(Kind.BLOCK_PATH, "/api/orders", 0, 60.0, "sqli in id")
        self.store.issue(Kind.BLOCK_PATH, "/api/orders", 0, 60.0, "sqli in id")     # an extension, not an event
        self.store.issue(Kind.SLOW_CLIENT, "203.0.113.9", 8.0, 30.0, "SLOW actor 02")
        self.clock.now += 10
        self.store.revoke(Kind.BLOCK_PATH, "/api/orders", "fixed")
        self.clock.now += 100                                                       # the hold runs out
        self.store.issue(Kind.BLOCK_PATH, "/x", 0, 60.0)                           # ...noticed on the next write
        events = [(e.action, e.kind, e.target, e.reason) for e in reversed(self.store.history())]
        self.assertEqual(events, [
            ("issued", "block_path", "/api/orders", "sqli in id"),
            ("issued", "slow_client", "203.0.113.9", "SLOW actor 02"),
            ("revoked", "block_path", "/api/orders", "fixed"),
            ("expired", "slow_client", "203.0.113.9", "SLOW actor 02"),
            ("issued", "block_path", "/x", ""),
        ])
        expired = next(e for e in self.store.history() if e.action == "expired")
        self.assertEqual(expired.at, 1_000_000.0 + 30.0)                            # when it fell due

    def test_history_is_bounded(self):
        with patch.object(directives, "_MAX_HISTORY", 5):
            for index in range(12):
                self.store.issue(Kind.BLOCK_PATH, f"/p/{index}", 0, 60.0)
                self.store.revoke(Kind.BLOCK_PATH, f"/p/{index}")
            self.assertLessEqual(len(self.store.history(limit=1000)), 6)


class MarkTests(unittest.TestCase):
    def test_only_the_edges_own_marks_are_read(self):
        self.assertEqual(mark_of({"enforced": "slow"}), MARK_SLOW)
        self.assertEqual(mark_of({"enforced": "blocked"}), MARK_BLOCKED)
        for junk in ({}, {"enforced": True}, {"enforced": "anything"}, {"enforced": ["slow"]}, {"enforced": None}):
            self.assertEqual(mark_of(junk), "")


class ClientClosureDirectiveTests(StoreCase):
    """A path closed to one client address — the row an attacker's closure is made of."""

    def close(self, address: str, path: str, kind: Kind = Kind.BLOCK_CLIENT_PATH, tag: str = ""):
        return self.store.issue(kind, client_target(address, path), 0, 900.0, "why", tag)

    def test_it_names_one_address_and_one_path_each_in_its_one_spelling(self):
        directive = self.close(" 203.0.113.9 ", "/API/Orders/")
        self.assertEqual(directive.target, "203.0.113.9 /api/orders")
        self.assertEqual(split_client_target(directive.target), ("203.0.113.9", "/api/orders"))
        six = self.close("2001:DB8:0:0:0:0:0:1", "/admin", Kind.BLOCK_CLIENT_SUBTREE)
        self.assertEqual(split_client_target(six.target), ("2001:db8::1", "/admin"))

    def test_anything_else_is_refused(self):
        for target in ("/api/orders", "203.0.113.9", "203.0.113.9 /", "nobody /api/orders",
                       "203.0.113.9 api/orders", "203.0.113.9 /a/..", ""):
            with self.assertRaises(ValueError, msg=target):
                self.store.issue(Kind.BLOCK_CLIENT_PATH, target, 0, 900.0)
        with self.assertRaises(ValueError):
            self.store.issue(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders", 8.0, 900.0)
        with self.assertRaises(ValueError):
            client_target("not an address", "/api/orders")
        self.assertEqual(self.store.active(), ())

    def test_respelling_extends_the_one_row(self):
        first = self.close("203.0.113.9", "/api/orders")
        self.clock.now += 60
        again = self.close("203.0.113.9", "/API/orders/")
        self.assertEqual(again.id, first.id)
        self.assertEqual(len(self.store.active()), 1)
        self.assertTrue(self.store.revoke(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders"))
        self.assertEqual(self.store.active(), ())

    def test_they_have_room_of_their_own_and_it_is_bounded(self):
        for index in range(MAX_CLOSED_PATHS):
            self.assertIsNotNone(self.store.issue(Kind.BLOCK_PATH, f"/p/{index}", 0, 900.0))
        for index in range(MAX_CLIENT_CLOSURES):
            self.assertIsNotNone(self.close(f"10.0.0.{index + 1}", "/api/orders"))
        self.assertIsNone(self.close("10.0.1.1", "/api/orders"))
        self.assertIsNotNone(self.close("10.0.0.1", "/api/orders"))                  # extending is not a new one
        self.assertIsNotNone(self.store.issue(Kind.SLOW_CLIENT, "10.0.1.1", 8.0, 600.0))   # holds are separate

    def test_a_tag_groups_an_attackers_rows_and_survives_an_extension(self):
        self.close("203.0.113.9", "/api/orders", tag="00000000000000ab")
        again = self.close("203.0.113.9", "/api/orders")
        self.assertEqual(again.tag, "00000000000000ab")
        self.assertEqual(self.store.active()[0].tag, "00000000000000ab")
        for bad in ("not-a-tag", "AB", 7):
            with self.assertRaises(ValueError, msg=bad):
                self.close("203.0.113.9", "/x", tag=bad)

    def test_planted_rows_are_validated_on_read(self):
        raw = sqlite3.connect(str(self.path))
        with raw:
            for index, (target, tag) in enumerate(
                    [("203.0.113.9 /", ""), ("nobody /api/orders", ""), ("203.0.113.9 /Not/Canonical/", ""),
                     ("/api/orders", ""), ("203.0.113.9 /ok", "<script>")]):
                raw.execute("INSERT INTO directives (id, kind, target, value, issued_at, expires_at, reason, tag)"
                            " VALUES (?, 'block_client_path', ?, 0, ?, ?, 'planted', ?)",
                            (f"planted{index}", target, self.clock.now, self.clock.now + 600, tag))
        raw.close()
        active = self.store.active()
        self.assertEqual([(directive.target, directive.tag) for directive in active], [("203.0.113.9 /ok", "")])

    def test_a_store_from_before_tags_is_upgraded_in_place(self):
        self.store.close()
        raw = sqlite3.connect(str(self.path))
        with raw:
            raw.execute("DROP TABLE directives")
            raw.execute("CREATE TABLE directives (id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,"
                        " value REAL NOT NULL, issued_at REAL NOT NULL, expires_at REAL NOT NULL,"
                        " reason TEXT NOT NULL, UNIQUE (kind, target))")
            raw.execute("INSERT INTO directives VALUES ('old', 'block_path', '/old', 0, ?, ?, 'r')",
                        (self.clock.now, self.clock.now + 600))
        raw.close()
        store = self.open()
        self.assertEqual([(directive.target, directive.tag) for directive in store.active()], [("/old", "")])
        self.assertIsNotNone(store.issue(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders", 0, 900.0, "r",
                                         "00000000000000ab"))


class ClientClosureFeedTests(StoreCase):
    def test_the_feed_answers_for_that_client_only(self):
        self.store.issue(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders", 0, 900.0)
        self.store.issue(Kind.BLOCK_CLIENT_SUBTREE, "203.0.113.9 /admin", 0, 900.0)
        feed = DirectiveFeed(self.store, clock=self.clock)
        feed.refresh()
        self.assertTrue(feed.closing_for_clients())
        self.assertEqual(feed.closed_for("203.0.113.9", ["/api/orders"]), "/api/orders")
        self.assertEqual(feed.closed_for("203.0.113.9", ["/admin/users"]), "/admin")
        self.assertIsNone(feed.closed_for("203.0.113.9", ["/api/products"]))
        self.assertIsNone(feed.closed_for("198.51.100.7", ["/api/orders"]))
        self.assertIsNone(feed.closed_for("", ["/api/orders"]))
        self.assertIsNone(feed.closed(["/api/orders"]))                # it is not closed for everyone
        self.assertTrue(self.store.enforcer_seen(CAN_BLOCK_CLIENT))

    def test_it_stops_at_expiry_without_a_refresh(self):
        self.store.issue(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders", 0, 60.0)
        feed = DirectiveFeed(self.store, clock=self.clock)
        feed.refresh()
        self.clock.now += 61
        self.assertIsNone(feed.closed_for("203.0.113.9", ["/api/orders"]))

    def test_an_edge_that_may_not_act_on_addresses_ignores_it_and_says_so(self):
        self.store.issue(Kind.BLOCK_CLIENT_PATH, "203.0.113.9 /api/orders", 0, 900.0)
        feed = DirectiveFeed(self.store, clock=self.clock, slows=False)
        feed.refresh()
        self.assertFalse(feed.closing_for_clients())
        self.assertIsNone(feed.closed_for("203.0.113.9", ["/api/orders"]))
        self.assertTrue(self.store.enforcer_seen(CAN_BLOCK))
        self.assertFalse(self.store.enforcer_seen(CAN_BLOCK_CLIENT))


if __name__ == "__main__":
    unittest.main()
