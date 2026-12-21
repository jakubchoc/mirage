import unittest
from mirage.agents.capture import ResponseCapture, ResponseOrigin


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.capture = ResponseCapture(capacity=3, ttl=5, clock=lambda: self.now)

    def test_only_exact_upstream_resource_is_returned(self):
        for origin in ResponseOrigin:
            record = self.capture.record("service", origin, 500)
            expected = record if origin is ResponseOrigin.UPSTREAM else None
            self.assertEqual(self.capture.upstream(record.reference, "service"), expected)
            self.assertIsNone(self.capture.upstream(record.reference, "other"))

    def test_expiry_and_capacity(self):
        for _ in range(3):
            record = self.capture.record("service", ResponseOrigin.UPSTREAM, 200)
        self.assertIsNone(self.capture.record("service", ResponseOrigin.UPSTREAM, 200))
        self.now += 5
        self.assertIsNone(self.capture.upstream(record.reference, "service"))
        self.assertIsNotNone(self.capture.record("service", ResponseOrigin.UPSTREAM, 200))

    def test_invalid_metadata(self):
        for origin, status in (("upstream", 200), (ResponseOrigin.UPSTREAM, True),
                               (ResponseOrigin.UPSTREAM, 600)):
            with self.assertRaises(ValueError):
                self.capture.record("service", origin, status)

    def test_contention_drops_capture(self):
        with self.capture._lock:
            self.assertIsNone(self.capture.record("service", ResponseOrigin.UPSTREAM, 200))

    def test_snapshot_expires_only_old_records(self):
        first = self.capture.record("service", ResponseOrigin.UPSTREAM, 200)
        self.now += 3
        second = self.capture.record("service", ResponseOrigin.UPSTREAM, 500)
        self.now += 2
        self.assertEqual(self.capture.snapshot(), (second,))
        self.assertIsNone(self.capture.upstream(first.reference, "service"))
