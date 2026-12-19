"""The live surface serves a per-session recon watermark and catches the link.

Delivery for watermarking (docs/watermarking.md): the trap serves a session its
marked recon surface, and a later request from a different session that reuses a
mark is recorded as a recon->exploit link — while the attacker is shown a bland,
normal response (silence is power), not a taunt.
"""
import tempfile
import unittest
from pathlib import Path

from mirage.appmodel import learn
from mirage.trap import RECON_SURFACE_PATH, Trap, _NEUTRAL_BODY
from mirage.tripwire import Tripwire
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x07" * 32


def app_model():
    return learn([{"path": "/api/products", "status": 200},
                  {"path": "/internal/health", "status": 200}])


class TrapWatermarkTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.store = LinkageStore(Path(self._dir.name) / "watermarks.db")
        self.marker = Watermarker(app_model(), SECRET, self.store)
        self.trap = Trap(tripwire=Tripwire(), watermarker=self.marker)

    def tearDown(self):
        self.store.close()
        self._dir.cleanup()

    def _endpoint_mark(self, session: str) -> str:
        surface = self.marker.surface_for(session)
        return next(m for m in surface.marks if m.slot == "api_endpoint").artifact

    def test_recon_surface_is_served_per_session_and_not_cached(self):
        served = self.trap.respond({"path": RECON_SURFACE_PATH, "cookie": "sid=A"})
        self.assertEqual(served.status, 200)
        self.assertTrue(served.no_store)
        self.assertIn(self._endpoint_mark("sid=A"), served.body)

    def test_new_session_reusing_a_mark_is_linked_back_to_recon(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=B"})
        self.assertEqual(served.status, 200)
        self.assertEqual(len(self.trap.links), 1)
        self.assertEqual(self.trap.links[0].recon_session, "sid=A")
        self.assertEqual(self.trap.links[0].exploit_session, "sid=B")

    def test_caught_attacker_is_shown_nothing_no_taunt(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=B"})
        self.assertEqual(served.body, _NEUTRAL_BODY)
        self.assertGreater(served.delay_seconds, 0.0)

    def test_same_session_reusing_its_own_mark_is_not_a_link(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=A"})
        self.assertEqual(served.status, 404)
        self.assertEqual(self.trap.links, [])

    def test_benign_request_is_a_plain_404(self):
        self.marker.surface_for("sid=A")
        served = self.trap.respond({"path": "/", "cookie": "sid=Z"})
        self.assertEqual(served.status, 404)
        self.assertEqual(self.trap.links, [])


if __name__ == "__main__":
    unittest.main()
