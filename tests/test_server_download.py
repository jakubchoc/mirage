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
from mirage.server import _DECOY_CACHE, _console_previews, _make_handler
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

    def _get_text(self, path: str) -> str:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=8) as response:
            return response.read().decode("utf-8")

    def test_console_shows_a_download_link_and_decoy_preview(self):
        page = self._get_text("/")
        self.assertIn('class="dl"', page)
        self.assertIn("Decoy served (preview)", page)

    def test_the_link_downloads_a_signed_json_package(self):
        href = re.search(r'/evidence/[^"]+\.json', self._get_text("/")).group(0)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{href}", timeout=8) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("application/json", response.headers["Content-Type"])
            self.assertIn("attachment", response.headers["Content-Disposition"])
            document = json.loads(response.read())
        self.assertLessEqual({"facts", "inference", "integrity"}, document.keys())

    def test_an_unknown_actor_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/evidence/nobody.json", timeout=8)
        self.assertEqual(caught.exception.code, 404)
        caught.exception.close()


class ConsolePreviewCacheTests(unittest.TestCase):
    def setUp(self):
        records = _records()
        self.app = learn(records)
        engine = Engine(responder=Responder(self.app, SECRET), tripwire=Tripwire())
        for record in records:
            engine.add(record)
        self.incidents = engine.incidents()
        self.decoys = [incident.response.decoy for incident in self.incidents
                       if incident.response is not None and incident.response.decoy is not None]
        self.assertTrue(self.decoys, "injection traffic should escalate to a decoy")
        self.addCleanup(_DECOY_CACHE.clear)

    def test_uses_the_warmed_llm_body_when_cached(self):
        _DECOY_CACHE[self.decoys[0].token] = "LLM-WRITTEN DECOY BODY marker-xyz"
        bodies = [body for _, body in _console_previews(self.incidents, self.app).values()]
        self.assertTrue(any("marker-xyz" in body for body in bodies))

    def test_falls_back_to_a_deterministic_body(self):
        previews = _console_previews(self.incidents, self.app)
        self.assertTrue(previews)
        self.assertTrue(all(body for _, body in previews.values()))


if __name__ == "__main__":
    unittest.main()
