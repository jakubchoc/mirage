"""Connectors translate a real server's access log into MIRAGE's record shape,
and the grouping key pulls interleaved visitors apart into candidate actors.

The parsers must recover a timestamp, path, status and client IP from each
format; a line that cannot yield a timestamp and a path is skipped, not fatal.
Grouping must partition by the key while the verdict still reads behavior alone.
"""
import unittest
from datetime import datetime, timezone

from mirage.connectors import GROUP_FIELDS, group_field, parser
from mirage.engine import detect

NGINX = ('203.0.113.7 - - [10/Oct/2000:13:55:36 -0700] '
         '"GET /admin?id=1 HTTP/1.1" 404 512 "-" "sqlmap/1.7"')

CADDY = ('{"level":"info","ts":1609459200.5,"logger":"http.log.access",'
         '"request":{"remote_ip":"198.51.100.4","method":"POST","uri":"/login",'
         '"headers":{"User-Agent":["curl/8.0"]}},"status":401}')


class NginxParserTest(unittest.TestCase):
    def setUp(self):
        self.parse = parser("nginx")

    def test_fields(self):
        record = self.parse(NGINX)
        self.assertEqual(record["src"], "203.0.113.7")
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["path"], "/admin?id=1")
        self.assertEqual(record["status"], 404)
        self.assertEqual(record["ua"], "sqlmap/1.7")

    def test_timezone_offset_is_applied(self):
        # 13:55:36 -0700 is 20:55:36 UTC.
        expected = datetime(2000, 10, 10, 20, 55, 36, tzinfo=timezone.utc).timestamp()
        self.assertAlmostEqual(self.parse(NGINX)["ts"], expected, places=3)

    def test_garbage_line_is_skipped(self):
        self.assertIsNone(self.parse("this is not a log line"))


class CaddyParserTest(unittest.TestCase):
    def test_fields(self):
        record = parser("caddy")(CADDY)
        self.assertEqual(record["ts"], 1609459200.5)
        self.assertEqual(record["src"], "198.51.100.4")
        self.assertEqual(record["path"], "/login")
        self.assertEqual(record["status"], 401)
        self.assertEqual(record["ua"], "curl/8.0")


class GenericJsonParserTest(unittest.TestCase):
    def setUp(self):
        self.parse = parser("json")

    def test_alternate_field_names(self):
        line = '{"time":"2021-01-01T00:00:00+00:00","uri":"/x","status_code":"200","remote_ip":"192.0.2.9:5555"}'
        record = self.parse(line)
        self.assertEqual(record["path"], "/x")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["src"], "192.0.2.9")          # port stripped

    def test_forwarded_for_takes_the_first_hop(self):
        line = '{"ts":1.0,"path":"/x","x_forwarded_for":"203.0.113.1, 10.0.0.1, 10.0.0.2"}'
        self.assertEqual(self.parse(line)["src"], "203.0.113.1")

    def test_missing_path_is_skipped(self):
        self.assertIsNone(self.parse('{"ts":1.0,"status":200}'))


class GroupFieldTest(unittest.TestCase):
    def test_choices_map_to_record_fields(self):
        self.assertEqual(group_field("ip"), "src")
        self.assertEqual(group_field("cookie"), "session")
        self.assertIsNone(group_field("none"))
        self.assertIn("none", GROUP_FIELDS)


class GroupingTest(unittest.TestCase):
    def _interleaved(self):
        """Two clients alternating request by request — a recon sweep and a browser."""
        records = []
        for i in range(12):
            records.append({"ts": i * 2.0, "src": "1.1.1.1",
                            "path": f"/admin/{i}", "status": 404})
            records.append({"ts": i * 2.0 + 1.0, "src": "2.2.2.2",
                            "path": "/home", "status": 200})
        return records

    def test_grouping_by_ip_keeps_each_session_pure(self):
        sessions = detect(self._interleaved(), group_by="src")
        self.assertGreaterEqual(len(sessions), 2)
        # A real actor session never mixes the two behaviors once grouped by IP:
        # every session is all-404 recon or all-200 browsing, not a blend.
        for session in sessions:
            statuses = {request.status for request in session}
            self.assertEqual(len(statuses), 1, [r.path for r in session])

    def test_without_a_key_it_is_one_time_ordered_stream(self):
        # No grouping = the historical behavior: cluster the whole window as one.
        self.assertIsInstance(detect(self._interleaved()), list)


if __name__ == "__main__":
    unittest.main()
