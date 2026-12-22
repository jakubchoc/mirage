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
    MAX_DELAY_SECONDS, MAX_TTL_SECONDS, DirectiveFeed, DirectiveStore, Kind, following,
    normalize_client,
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
            raw.execute("INSERT INTO directives VALUES (?, ?, ?, ?, ?, ?, ?)",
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
        self.assertFalse(self.store.enforcer_seen())
        self.open().beat()
        self.assertTrue(self.store.enforcer_seen())

    def test_a_silent_enforcer_goes_stale(self):
        self.store.beat()
        self.clock.now += directives.ENFORCER_FRESH_SECONDS + 1
        self.assertFalse(self.store.enforcer_seen())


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
        self.assertFalse(self.store.enforcer_seen())
        self.fed(self.open(), self.clock)
        self.assertTrue(self.store.enforcer_seen())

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


if __name__ == "__main__":
    unittest.main()
