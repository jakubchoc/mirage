"""What MIRAGE keeps of the app's answers: a size, a time and the names of what
the body showed — enough to tell an attack got somewhere, and never the body."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mirage.__main__ import _request_logger
from mirage.agentbait import AgentBait
from mirage.answers import (
    ASKED_BYTES, MAX_MS, SCAN_BYTES, SIGNS, Answer, answer_of, describe, observe, said, signs_in,
)
from mirage.appmodel import learn
from mirage.closures import Closures
from mirage.cluster import cluster
from mirage.directives import MARK_BLOCKED, DirectiveFeed, DirectiveStore
from mirage.edge import Edge, Proxied
from mirage.watermark import LinkageStore, Watermarker

HTML = [("Content-Type", "text/html; charset=utf-8")]
SHOWS = {
    "sql_error": [
        b"<b>Warning</b>: You have an error in your SQL syntax; check the manual near ''1''' at line 1",
        b"SQLSTATE[42000]: Syntax error or access violation",
        b"ORA-00933: SQL command not properly ended",
        b"sqlite3.OperationalError: unrecognized token: \"'\"",
        b"ERROR:  syntax error at or near \"'\" at character 31",
        b"Unclosed quotation mark after the character string ''.",
    ],
    "stack_trace": [
        b"Traceback (most recent call last):\n  File \"app.py\", line 12, in orders",
        b"java.lang.NullPointerException\n\tat com.shop.OrderController.get(OrderController.java:42)",
        b"TypeError: x is undefined\n    at getOrder (/srv/shop/routes/orders.js:17:9)",
        b"PHP Fatal error:  Uncaught Error: Call to undefined function",
        b"goroutine 1 [running]:\nmain.main()",
    ],
    "debug_page": [b"<title>Werkzeug Debugger</title>", b"<title>phpinfo()</title>"],
    "file_content": [b"root:x:0:0:root:/root:/bin/bash\n", b"[fonts]\n; for 16-bit app support\n"],
    "secret_material": [b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn", b"key=AKIAIOSFODNN7EXAMPLE&x=1"],
    "command_output": [b"uid=33(www-data) gid=33(www-data) groups=33(www-data)"],
    "directory_listing": [b"<html><head><title>Index of /backup</title>"],
    "path_disclosure": [b"failed to open stream in /var/www/html/shop/orders.php on line 9",
                        b"File C:\\inetpub\\wwwroot\\shop\\orders.aspx not found"],
}
ORDINARY = [
    b"<html><body><h1>Our products</h1><p>SQL for beginners, a book about syntax errors.</p></body></html>",
    b'{"orders": [{"id": 1, "item": "coffee", "qty": 2}], "error": null}',
    b"Order 1: 2x coffee (alice). Thank you for shopping at the root of all flavours.",
    b"body { color: #333 } /* trace amounts of style */",
    b"",
]


class SignTests(unittest.TestCase):
    def test_every_sign_is_recognised_in_what_real_software_prints(self):
        self.assertEqual(set(SHOWS), set(SIGNS))
        for sign, bodies in SHOWS.items():
            for body in bodies:
                self.assertIn(sign, signs_in(body), body[:50])

    def test_ordinary_pages_show_nothing(self):
        for body in ORDINARY:
            self.assertEqual(signs_in(body), (), body[:50])

    def test_one_answer_can_show_several_in_a_fixed_order(self):
        body = SHOWS["path_disclosure"][0] + b"\n" + SHOWS["stack_trace"][0] + b"\n" + SHOWS["sql_error"][0]
        self.assertEqual(signs_in(body), ("sql_error", "stack_trace", "path_disclosure"))
        self.assertEqual(describe(["path_disclosure", "sql_error", "made_up"]),
                         ("database error text", "server file paths"))

    def test_only_the_start_of_a_body_is_searched(self):
        self.assertEqual(signs_in(b" " * SCAN_BYTES + SHOWS["sql_error"][0]), ())
        self.assertEqual(signs_in(b" " * (SCAN_BYTES - 200) + SHOWS["sql_error"][0]), ("sql_error",))

    def test_a_body_built_to_be_slow_to_search_is_not(self):
        import time
        hostile = (b"at " + b"a" * 119 + b"(") * 600 + b'near "' * 8000 + b"/home/" + b"x/" * 20000
        started = time.perf_counter()
        signs_in(hostile)
        self.assertLess(time.perf_counter() - started, 2.0)


class ObserveTests(unittest.TestCase):
    def test_it_keeps_a_size_a_time_and_names_and_nothing_of_the_body(self):
        secret = b"card 4111 1111 1111 1111 for alice; " + SHOWS["sql_error"][0]
        answer = observe(HTML, secret, 0.01234)
        self.assertEqual(answer, Answer(len(secret), 12.3, ("sql_error",)))
        self.assertEqual(answer.fields(), {"bytes": len(secret), "ms": 12.3, "signs": ["sql_error"]})
        self.assertNotIn("4111", json.dumps(answer.fields()))
        self.assertEqual(observe(HTML, b"ok", 0.001).fields(), {"bytes": 2, "ms": 1.0})

    def test_what_is_not_text_is_measured_but_not_searched(self):
        body = SHOWS["sql_error"][0]
        for headers in ([("Content-Type", "image/png")], [("content-type", "Application/Zip")],
                        [("Content-Type", "text/html"), ("Content-Encoding", "gzip")]):
            self.assertEqual(observe(headers, body, 0.0), Answer(len(body), 0.0), headers)
        self.assertEqual(observe([], body, 0.0).signs, ("sql_error",))       # an error page with no type at all

    def test_a_nonsense_duration_is_bounded(self):
        self.assertEqual(observe(HTML, b"", -5.0).ms, 0.0)
        self.assertEqual(observe(HTML, b"", 1e12).ms, MAX_MS)


class EchoTests(unittest.TestCase):
    """An app that repeats its input can be made to print an error on demand. The
    edge marks a sign whose text the request itself carried — and keeps it."""
    TRACE = b"You searched for: Traceback (most recent call last)"

    def test_text_the_request_carried_is_marked_however_it_was_sent(self):
        for asked in (said("/search?q=Traceback+%28most+recent+call+last%29"),
                      said("/search?q=Traceback%2520%2528most%2520recent%2520call%2520last%2529"),
                      said("/search", ["Mozilla/5.0", "Traceback (most recent call last)"]),
                      said("/search", (), b"q=Traceback+(most+recent+call+last)")):
            answer = observe(HTML, self.TRACE, 0.01, asked)
            self.assertEqual((answer.signs, answer.echoed), (("stack_trace",), ("stack_trace",)), asked)

    def test_an_error_the_request_did_not_carry_is_not_an_echo(self):
        answer = observe(HTML, SHOWS["sql_error"][0], 0.01, said("/api/orders?id=1%27", ["sqlmap/1.7"]))
        self.assertEqual((answer.signs, answer.echoed), (("sql_error",), ()))

    def test_only_the_sign_that_was_sent_is_marked(self):
        body = SHOWS["sql_error"][0] + b"\n" + self.TRACE
        answer = observe(HTML, body, 0.01, said("/search?q=Traceback+(most+recent+call+last)"))
        self.assertEqual((answer.signs, answer.echoed), (("sql_error", "stack_trace"), ("stack_trace",)))

    def test_only_the_start_of_what_was_sent_is_compared(self):
        padded = said("/search?q=" + "a" * ASKED_BYTES + "Traceback (most recent call last)")
        self.assertEqual(observe(HTML, self.TRACE, 0.01, padded).echoed, ())
        self.assertTrue(all(len(reading) <= ASKED_BYTES for reading in padded))

    def test_the_log_carries_it_and_a_planted_line_cannot_invent_one(self):
        answer = Answer(10, 1.0, ("sql_error",), ("sql_error",))
        self.assertEqual(answer.fields(), {"bytes": 10, "ms": 1.0, "signs": ["sql_error"], "echo": ["sql_error"]})
        self.assertEqual(answer_of(answer.fields()), answer)
        planted = {"bytes": 1, "ms": 1, "signs": ["sql_error"], "echo": ["stack_trace", "nope", 7]}
        self.assertEqual(answer_of(planted), Answer(1, 1.0, ("sql_error",)))


class LogLineTests(unittest.TestCase):
    def test_a_line_from_the_edge_is_read_back(self):
        self.assertEqual(answer_of({"bytes": 512, "ms": 3.5, "signs": ["stack_trace", "sql_error"]}),
                         Answer(512, 3.5, ("sql_error", "stack_trace")))
        self.assertEqual(answer_of({"bytes": 0, "ms": 0}), Answer(0, 0.0))

    def test_a_log_without_answers_has_none(self):
        self.assertIsNone(answer_of({"path": "/", "status": 200}))

    def test_a_planted_line_cannot_invent_signs_or_sizes(self):
        self.assertEqual(answer_of({"bytes": 1, "ms": 1, "signs": ["<script>", "sql_error", 7, ["x"]]}).signs,
                         ("sql_error",))
        self.assertEqual(answer_of({"bytes": 1, "ms": 1, "signs": "sql_error"}).signs, ())
        for bad in ({"bytes": -1, "ms": 1}, {"bytes": "12", "ms": 1}, {"bytes": True, "ms": 1},
                    {"bytes": 2 ** 50, "ms": 1}, {"bytes": 1, "ms": -1}, {"bytes": 1, "ms": "fast"},
                    {"bytes": 1, "ms": float("nan")}, {"bytes": 1}):
            self.assertIsNone(answer_of(bad), bad)


class EdgeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.store = DirectiveStore(Path(self.tmp) / "directives.db")
        self.addCleanup(self.store.close)
        self.logged: list[dict] = []
        self.ticks = iter(range(0, 10_000, 2))
        stores = [LinkageStore(Path(self.tmp) / name) for name in ("wm.db", "ab.db")]
        for store in stores:
            self.addCleanup(store.close)
        self.edge = Edge(upstream="http://upstream.invalid", watermarker=Watermarker(learn([]), b"\x05" * 32, stores[0]),
                         agentbait=AgentBait(b"\x05" * 32, stores[1]), on_request=self.logged.append,
                         directive_feed=DirectiveFeed(self.store, slows=False),
                         timer=lambda: next(self.ticks) / 100.0)
        self.app = Proxied(200, list(HTML), b"<html><body>ok</body></html>")
        self.edge._forward = lambda method, request, headers, body: self.app

    def get(self, path: str = "/api/orders", query: str = "") -> Proxied:
        request = {"path": path, "query": query, "host": "app.test", "cookie": "", "authorization": "",
                   "body": "", "ip": "203.0.113.9", "cf_ip": "", "ua": "test", "ts": 1_000_000.0}
        return self.edge.handle(request, "GET", {}, b"")


class EdgeTests(EdgeCase):
    def test_what_the_app_answered_is_logged_with_the_request(self):
        self.app = Proxied(500, list(HTML), SHOWS["sql_error"][0])
        self.get(query="id=1%27")
        self.assertEqual(self.logged[0]["answer"], Answer(len(SHOWS["sql_error"][0]), 20.0, ("sql_error",)))
        self.assertEqual(self.logged[0]["status"], 500)

    def test_a_sign_whose_text_was_in_the_request_is_logged_as_an_echo(self):
        self.app = Proxied(200, list(HTML), b"No results for: sqlite3.OperationalError")
        self.get("/search", query="q=sqlite3.OperationalError")
        self.assertEqual(self.logged[0]["answer"], Answer(40, 20.0, ("sql_error",), ("sql_error",)))

    def test_the_body_goes_to_the_client_untouched_and_into_no_log(self):
        self.app = Proxied(500, list(HTML), b"card 4111 1111 1111 1111 " + SHOWS["sql_error"][0])
        response = self.get()
        self.assertEqual(response.body, self.app.body)
        self.assertNotIn("4111", repr(self.logged))

    def test_a_path_the_edge_refused_has_no_answer_from_the_app(self):
        Closures(self.store).close("/api/orders")
        self.edge.directive_feed.refresh()
        self.get()
        self.assertEqual(self.logged[0].get("enforced"), MARK_BLOCKED)
        self.assertNotIn("answer", self.logged[0])

    def test_nor_has_an_app_that_could_not_be_reached(self):
        del self.edge._forward                    # the real forwarder; nothing listens upstream
        self.edge.upstream = "http://127.0.0.1:9"
        self.assertEqual(self.get().status, 502)
        self.assertNotIn("answer", self.logged[0])


class RoundTripTests(EdgeCase):
    def test_from_the_edge_through_the_log_file_to_the_request_the_console_reads(self):
        path = Path(self.tmp) / "requests.jsonl"
        self.edge.on_request = _request_logger(str(path))
        self.app = Proxied(500, list(HTML), SHOWS["stack_trace"][0])
        self.get(query="id=1%27")
        self.app = Proxied(200, [("Content-Type", "image/png")], b"\x89PNG" + b"\x00" * 2000)
        self.get("/logo.png")
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(line["path"], line["status"], line["bytes"], line.get("signs")) for line in lines],
                         [("/api/orders?id=1%27", 500, len(SHOWS["stack_trace"][0]), ["stack_trace"]),
                          ("/logo.png", 200, 2004, None)])
        self.assertEqual(set(lines[0]) - {"ts", "src", "method", "path", "status", "ua"}, {"bytes", "ms", "signs"})
        requests = [request for session in cluster(lines) for request in session]
        by_path = {request.path: request.answer for request in requests}
        self.assertEqual(by_path["/api/orders?id=1%27"].signs, ("stack_trace",))
        self.assertEqual(by_path["/logo.png"], Answer(2004, 20.0))


if __name__ == "__main__":
    unittest.main()
