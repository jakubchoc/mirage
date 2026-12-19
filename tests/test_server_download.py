"""The served console offers a working signed-package download per flagged actor."""
import json
import re
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from mirage.appmodel import learn
from mirage.engine import Engine
from mirage.response import Responder
from mirage.server import _make_handler
from mirage.tripwire import Tripwire

SECRET = b"\x06" * 32
INJECTION = ["/products?id=1'", "/products?id=1 UNION SELECT password FROM users--",
             "/search?q=<script>alert(1)</script>", "/login?u=admin'--",
             "/api/items?id=1;DROP TABLE users", "/products?id=1' AND SLEEP(5)--"]


def _records() -> list[dict]:
    return [{"ts": 1_000_000.0 + i * 0.5, "src": "203.0.113.9", "method": "GET",
             "path": path, "status": 500, "ua": "sqlmap/1.7"} for i, path in enumerate(INJECTION)]


class ServerDownloadTests(unittest.TestCase):
    def setUp(self):
        records = _records()
        app = learn(records)
        engine = Engine(responder=Responder(app, SECRET), tripwire=Tripwire())
        for record in records:
            engine.add(record)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(engine, None, app))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _get(self, path: str):
        return urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=8)

    def test_console_shows_a_download_link_and_decoy_preview(self):
        page = self._get("/").read().decode("utf-8")
        self.assertIn('class="dl"', page)
        self.assertIn("Decoy served (preview)", page)

    def test_the_link_downloads_a_signed_json_package(self):
        page = self._get("/").read().decode("utf-8")
        href = re.search(r'/evidence/[^"]+\.json', page).group(0)
        response = self._get(href)
        self.assertEqual(response.status, 200)
        self.assertIn("application/json", response.headers["Content-Type"])
        self.assertIn("attachment", response.headers["Content-Disposition"])
        document = json.loads(response.read())
        self.assertLessEqual({"facts", "inference", "integrity"}, document.keys())

    def test_an_unknown_actor_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self._get("/evidence/nobody.json")
        self.assertEqual(caught.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
