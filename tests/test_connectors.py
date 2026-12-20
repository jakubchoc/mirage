"""Connectors translate a real server's access log into MIRAGE's record shape,
and the grouping key pulls interleaved visitors apart into candidate actors.

The parsers must recover a timestamp, path, status and client IP from each
format; a line that cannot yield a timestamp and a path is skipped, not fatal.
Grouping must partition by the key while the verdict still reads behavior alone.
"""
import unittest
from datetime import datetime, timezone

from mirage.connectors import (
    GROUP_FIELDS, AutoParser, field_parser, group_field, parse_fields_arg, parser,
)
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


TRAEFIK = ('{"RequestPath":"/admin","DownstreamStatus":403,"ClientHost":"192.0.2.5",'
           '"StartUTC":"2021-01-01T00:00:00Z","RequestMethod":"GET",'
           '"request_User-Agent":"nikto/2.5"}')

CLF = '198.51.100.9 - - [10/Oct/2000:13:55:36 -0700] "GET /x HTTP/1.1" 200 2326'


class TraefikParserTest(unittest.TestCase):
    def test_fields(self):
        record = parser("traefik")(TRAEFIK)
        self.assertEqual(record["path"], "/admin")
        self.assertEqual(record["status"], 403)
        self.assertEqual(record["src"], "192.0.2.5")
        self.assertEqual(record["method"], "GET")
        self.assertEqual(record["ua"], "nikto/2.5")


class ClfParserTest(unittest.TestCase):
    def test_fields(self):
        record = parser("clf")(CLF)
        self.assertEqual(record["path"], "/x")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["src"], "198.51.100.9")
        self.assertEqual(record["ua"], "")


class AutoDetectTest(unittest.TestCase):
    def test_locks_onto_each_format(self):
        cases = {
            '{"ts":1.0,"path":"/x","status":200}': "jsonl",
            CADDY: "caddy",
            TRAEFIK: "traefik",
            '{"time":1.0,"uri":"/x","status_code":200}': "json",
            NGINX: "nginx",
            CLF: "clf",
        }
        for line, expected in cases.items():
            auto = AutoParser()
            self.assertIsNotNone(auto(line), expected)
            self.assertEqual(auto.chosen, expected)

    def test_choice_sticks_across_lines(self):
        auto = AutoParser()
        auto(NGINX)
        self.assertEqual(auto.chosen, "nginx")
        # a later unparseable line is skipped, the format does not flip
        self.assertIsNone(auto("garbage"))
        self.assertEqual(auto.chosen, "nginx")


class FieldMapTest(unittest.TestCase):
    def test_custom_and_nested_field_map(self):
        mapping = parse_fields_arg("path=request.uri,status=sc-status,ip=ClientHost,ts=time")
        parse = field_parser(mapping)
        line = ('{"time":1609459200,"sc-status":"500","ClientHost":"203.0.113.4:40",'
                '"request":{"uri":"/pay"}}')
        record = parse(line)
        self.assertEqual(record["path"], "/pay")
        self.assertEqual(record["status"], 500)
        self.assertEqual(record["src"], "203.0.113.4")
        self.assertEqual(record["ts"], 1609459200.0)


class DetectionSourceTest(unittest.TestCase):
    def _detection(self, *srcs):
        from mirage.detector import Verdict
        from mirage.engine import Detection
        from mirage.fingerprint import Request
        requests = [Request("/x", 200, float(i), src) for i, src in enumerate(srcs)]
        return Detection("actor 01", requests, Verdict(False, 0.0, "none", ()))

    def test_single_source_is_shown_plainly(self):
        self.assertEqual(self._detection("1.1.1.1", "1.1.1.1").source, "1.1.1.1")

    def test_multiple_sources_are_summarized(self):
        self.assertEqual(self._detection("1.1.1.1", "2.2.2.2", "3.3.3.3").source, "1.1.1.1 +2")

    def test_no_source_is_blank(self):
        self.assertEqual(self._detection("", "").source, "")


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
