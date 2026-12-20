"""The incident report is the deliverable for a human. It states proof strength
honestly — an unverified, behaviour-only flag says so — and keeps fact apart from
opinion, mirroring ARTEX's report/quality.go rule that a gap is printed, not hidden.
"""
import unittest

from mirage import evidence, report
from mirage.detector import classify
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, Touch
from mirage.verifier import Verification

SECRET = b"report-test-key"


def _entry(paths, touches=(), verification=None):
    requests = [Request(path, 200, float(i) * 0.3) for i, path in enumerate(paths)]
    detection = Detection(actor="actor-7", requests=tuple(requests), verdict=classify(requests))
    incident = Incident(detection=detection, touches=tuple(touches))
    package = evidence.build(incident, SECRET)
    return report.Entry(incident, package, assessment=None, verification=verification)


class ProofStrengthTest(unittest.TestCase):
    def test_behavioural_only_when_no_decoy_interaction(self):
        strength = report.proof_strength(_entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)]))
        self.assertEqual(strength.reach, "behavioural only")

    def test_credential_reuse_reveals_origin(self):
        touch = Touch("actor-7", "tok", TIER_CREDENTIAL, "/admin", "203.0.113.9", "curl/8", 9.0)
        strength = report.proof_strength(
            _entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)], touches=[touch]))
        self.assertEqual(strength.reach, "real origin revealed")

    def test_review_reflects_a_false_positive_verdict(self):
        fp = Verification(upheld=False, benign_explanation="an ordinary crawler", confidence="low", source="gpt-x")
        strength = report.proof_strength(_entry(["/", "/about", "/contact"], verification=fp))
        self.assertIn("FALSE POSITIVE", strength.review)


class RenderTest(unittest.TestCase):
    def test_header_and_honest_limits_are_always_present(self):
        text = report.render([_entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)])])
        self.assertIn("# MIRAGE incident report", text)
        self.assertIn("lead a court can subpoena", text)
        self.assertIn("Proof strength", text)
        self.assertIn("Honest limits", text)

    def test_classification_is_cited_with_links(self):
        text = report.render([_entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)])])
        self.assertIn("CWE-89", text)
        self.assertIn("https://cwe.mitre.org/data/definitions/89.html", text)
        self.assertNotIn("CWE CWE-89", text)   # label must not double the scheme

    def test_real_origin_section_only_when_revealed(self):
        clean = report.render([_entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)])])
        self.assertNotIn("Real origin (lead)", clean)
        touch = Touch("actor-7", "tok", TIER_CREDENTIAL, "/admin", "203.0.113.9", "curl/8", 9.0)
        revealed = report.render(
            [_entry([f"/x?id=1'+OR+1=1--#{i}" for i in range(5)], touches=[touch])])
        self.assertIn("Real origin (lead)", revealed)
        self.assertIn("203.0.113.9", revealed)

    def test_empty_report_still_renders_a_header(self):
        text = report.render([])
        self.assertIn("0 flagged actors", text)


if __name__ == "__main__":
    unittest.main()
