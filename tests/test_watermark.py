"""Knowledge watermarking links an exploit back to the recon that leaked the mark.

The proof the design turns on (docs/watermarking.md): a mark minted for recon
session A, reused by a different session B, links B to A — while the same session
reusing its own mark, or benign traffic carrying no mark, never links.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from mirage.appmodel import learn
from mirage.watermark import (
    LinkageStore, Watermarker, _retention_loop, maintain_retention,
    retention_days_from_env,
)

SECRET = b"\x01" * 32
OTHER_SECRET = b"\x02" * 32


def app_model():
    records = [
        {"path": "/api/products", "status": 200},
        {"path": "/api/orders", "status": 200},
        {"path": "/internal/health", "status": 200},
    ]
    return learn(records)


class WatermarkTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.store = LinkageStore(Path(self._dir.name) / "watermarks.db")
        self.marker = Watermarker(app_model(), SECRET, self.store)

    def tearDown(self):
        self.store.close()
        self._dir.cleanup()

    def test_concurrent_store_records_and_reads(self):
        def record_and_read(i):
            token = f"{i:016x}"
            session = f"session-{i}"
            self.store.record(token, session, "api_param", float(i))
            return token, session, self.store.origin(token)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(record_and_read, range(128)))

        for token, session, origin in results:
            with self.subTest(token=token):
                self.assertIsNotNone(origin)
                self.assertEqual(origin.session, session)
                self.assertEqual(origin.slot, "api_param")
                self.assertEqual(self.store.origin(token), origin)

    def test_prune_removes_only_expired_marks(self):
        self.store.record("old", "A", "api_param", 10.0)
        self.store.record("boundary", "B", "api_param", 20.0)
        self.store.record("refreshed", "C", "api_param", 5.0)
        self.store.record("refreshed", "C", "api_param", 30.0)

        self.assertEqual(self.store.prune(before=20.0), 1)
        self.assertIsNone(self.store.origin("old"))
        self.assertIsNotNone(self.store.origin("boundary"))
        self.assertIsNotNone(self.store.origin("refreshed"))
        self.assertEqual(self.store.prune(before=20.0), 0)

    def test_surface_is_deterministic_per_session(self):
        self.assertEqual(self.marker.surface_for("A").tokens(),
                         self.marker.surface_for("A").tokens())

    def test_different_sessions_get_disjoint_marks(self):
        self.assertTrue(self.marker.surface_for("A").tokens().isdisjoint(
                        self.marker.surface_for("B").tokens()))

    def test_exploit_reusing_recon_mark_links_back(self):
        recon = self.marker.surface_for("recon-A")
        endpoint = next(m for m in recon.marks if m.slot == "api_endpoint")
        exploit = {"path": endpoint.artifact, "host": "tor-exit.example"}
        link = self.marker.inspect(exploit, session="exploit-B")
        self.assertIsNotNone(link)
        self.assertEqual(link.recon_session, "recon-A")
        self.assertEqual(link.exploit_session, "exploit-B")
        self.assertEqual(link.slot, "api_endpoint")

    def test_same_session_reusing_its_own_mark_is_not_a_link(self):
        recon = self.marker.surface_for("A")
        token = next(iter(recon.tokens()))
        self.assertIsNone(self.marker.inspect({"path": f"/x/{token}"}, session="A"))

    def test_benign_request_without_a_mark_does_not_link(self):
        self.marker.surface_for("A")
        self.assertIsNone(self.marker.inspect({"path": "/api/products?page=2"}, session="Z"))

    def test_marks_do_not_carry_across_installs(self):
        other = Watermarker(app_model(), OTHER_SECRET, self.store)
        self.assertTrue(self.marker.surface_for("A").tokens().isdisjoint(
                        other.surface_for("A").tokens()))


class RetentionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = LinkageStore(Path(directory.name) / "watermarks.db")
        self.addCleanup(self.store.close)

    def test_retention_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(retention_days_from_env(), 90)
            for raw, expected in (("30", 30), ("0", 0)):
                os.environ["MIRAGE_WATERMARK_TTL_DAYS"] = raw
                self.assertEqual(retention_days_from_env(), expected)
            for raw in ("-1", "abc", "1.5", ""):
                os.environ["MIRAGE_WATERMARK_TTL_DAYS"] = raw
                with self.assertRaisesRegex(ValueError, "MIRAGE_WATERMARK_TTL_DAYS"):
                    retention_days_from_env()

    def test_startup_prunes_and_exit_stops_worker(self):
        self.store.record("old", "A", "api_param", 1.0)
        self.store.record("boundary", "B", "api_param", 10.0)
        with patch("mirage.watermark.time.time", return_value=86410.0):
            with maintain_retention(self.store, days=1):
                self.assertIsNone(self.store.origin("old"))
                self.assertIsNotNone(self.store.origin("boundary"))
                worker = next(t for t in threading.enumerate()
                              if t.name == "watermark-retention")
        self.assertFalse(worker.is_alive())

    def test_disabled_retention_keeps_old_marks(self):
        self.store.record("old", "A", "api_param", 1.0)
        with patch("mirage.watermark.threading.Thread") as thread:
            with maintain_retention(self.store, days=0):
                self.assertIsNotNone(self.store.origin("old"))
            thread.assert_not_called()

    def test_hourly_cleanup_retries_after_database_error(self):
        stop = Mock()
        stop.wait.side_effect = [False, False, True]
        store = Mock(spec=LinkageStore)
        store.prune.side_effect = [sqlite3.OperationalError("busy"), 1]
        with patch("mirage.watermark.time", **{"time.side_effect": [86410.0, 90010.0]}), \
                self.assertLogs("mirage.watermark", level="ERROR"):
            _retention_loop(store, days=1, stop=stop)
        self.assertEqual([c.kwargs["before"] for c in store.prune.call_args_list],
                         [10.0, 3610.0])
        self.assertEqual([c.args for c in stop.wait.call_args_list],
                         [(3600,), (3600,), (3600,)])



if __name__ == "__main__":
    unittest.main()
