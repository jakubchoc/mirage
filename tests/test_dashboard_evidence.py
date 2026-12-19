"""The console previews the forensic package for a flagged actor."""
import unittest

from mirage.brain import Assessment
from mirage.dashboard import render
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.evidence import build
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, Touch
from mirage.verifier import Verification

SECRET = b"\x05" * 32


def _flagged() -> Incident:
    requests = [Request("/admin", 404, 1.0), Request("/.env", 404, 1.1), Request("/.git/config", 404, 1.2)]
    verdict = Verdict(True, 0.7, "recon", (Signal("recon", 0.8, "blind path guessing"),))
    touch = Touch("actor 01", "tok0123456789ab", TIER_CREDENTIAL, "/about/backup", "203.0.113.5", "curl/8", 2.0)
    return Incident(Detection("actor 01", requests, verdict, None), None, (touch,))


def _clean() -> Incident:
    requests = [Request("/", 200, 1.0), Request("/about", 200, 3.0)]
    return Incident(Detection("actor 02", requests, Verdict(False, 0.1, "none", ()), None), None, ())


class DashboardEvidenceTests(unittest.TestCase):
    def test_the_card_previews_the_signed_package(self):
        incident = _flagged()
        page = render([incident], evidence={"actor 01": build(incident, SECRET)})
        self.assertIn("Evidence (for a report)", page)
        self.assertIn("hash-chained", page)
        self.assertIn("HMAC-SHA256 signed", page)
        self.assertIn("203.0.113.5", page)
        self.assertIn("lead, not an identity", page)

    def test_no_package_means_no_evidence_section(self):
        self.assertNotIn("Evidence (for a report)", render([_flagged()]))

    def test_a_clean_actor_shows_no_evidence_section(self):
        self.assertNotIn("Evidence (for a report)", render([_clean()], evidence={}))


class ExportTests(unittest.TestCase):
    def test_live_console_offers_a_download_link(self):
        incident = _flagged()
        page = render([incident], evidence={"actor 01": build(incident, SECRET)}, live=True)
        self.assertIn('class="dl"', page)
        self.assertIn("/evidence/actor%2001.json", page)

    def test_static_report_points_at_the_cli_instead(self):
        incident = _flagged()
        page = render([incident], evidence={"actor 01": build(incident, SECRET)}, live=False)
        self.assertNotIn('class="dl"', page)
        self.assertIn("python -m mirage evidence", page)


class ReasoningTests(unittest.TestCase):
    def test_card_shows_a_plain_step_by_step_trail(self):
        page = render([_flagged()])
        self.assertIn("How MIRAGE reached this", page)
        self.assertIn("Watched 3 request(s)", page)
        self.assertIn("Noticed:", page)
        self.assertIn("past the 0.50 line", page)

    def test_the_trail_includes_a_revealed_origin(self):
        self.assertIn("credentials from 203.0.113.5", render([_flagged()]))


class VerificationRenderTests(unittest.TestCase):
    _ASSESSMENT = Assessment("recon run", "mapping the app", "hold at warn", "high", "WARN", "heuristic")

    def test_an_upheld_flag_shows_verified(self):
        page = render([_flagged()], assessments={"actor 01": self._ASSESSMENT},
                      verifications={"actor 01": Verification(True, "none", "high", "heuristic")})
        self.assertIn("flag verified", page)
        self.assertIn("tried to explain it away", page)

    def test_a_possible_false_positive_shows_and_explains(self):
        verification = Verification(False, "an uptime monitor probing links", "medium", "heuristic")
        page = render([_flagged()], assessments={"actor 01": self._ASSESSMENT},
                      verifications={"actor 01": verification})
        self.assertIn("possible false positive", page)
        self.assertIn("an uptime monitor probing links", page)


class DecoyPreviewTests(unittest.TestCase):
    def test_the_card_previews_the_decoy_body(self):
        incident = _flagged()
        preview = {"actor 01": ("/products/credentials.bak", "db_password=hunter2 # token abc123")}
        page = render([incident], decoy_previews=preview)
        self.assertIn("Decoy served (preview)", page)
        self.assertIn("/products/credentials.bak", page)
        self.assertIn("db_password=hunter2", page)

    def test_no_decoy_means_no_preview(self):
        self.assertNotIn("Decoy served (preview)", render([_flagged()]))


if __name__ == "__main__":
    unittest.main()
