"""The notifier raises an alert when the responder acts — once per (source,
stance), to the terminal always and to a webhook when one is configured, and a
failing webhook never propagates.
"""
import unittest
from unittest import mock

from mirage.detector import Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.notify import Notifier, _mask, notifier_from_env
from mirage.response import Response, Stance


def _incident(stance: Stance, source: str = "203.0.113.9", actor: str = "actor 01") -> Incident:
    requests = [Request("/admin", 404, 1.0, source), Request("/.env", 404, 1.1, source)]
    detection = Detection(actor, requests, Verdict(True, 0.8, "injection", ()))
    response = Response(stance, actor, "flagged as injection attacker")
    return Incident(detection, response)


class Harness:
    def __init__(self, webhooks=("https://hooks.example/abc",)):
        self.posts, self.lines = [], []
        self.notifier = Notifier(list(webhooks),
                                 post=lambda url, payload: self.posts.append((url, payload)),
                                 echo=self.lines.append)


class AlertTests(unittest.TestCase):
    def test_acting_stance_alerts_once_to_terminal_and_webhook(self):
        h = Harness()
        h.notifier.announce([_incident(Stance.WARN)])
        self.assertEqual(len(h.posts), 1)
        self.assertTrue(any(line.startswith("ALERT") for line in h.lines))

    def test_observe_does_not_alert(self):
        h = Harness()
        h.notifier.announce([_incident(Stance.OBSERVE)])
        self.assertEqual(h.posts, [])
        self.assertEqual(h.lines, [])

    def test_same_source_and_stance_fires_once(self):
        h = Harness()
        incident = _incident(Stance.SLOW)
        h.notifier.announce([incident])
        h.notifier.announce([incident])            # a later recompute of the same window
        self.assertEqual(len(h.posts), 1)

    def test_escalation_alerts_again(self):
        h = Harness()
        h.notifier.announce([_incident(Stance.WARN)])
        h.notifier.announce([_incident(Stance.DECOY)])   # same source, escalated
        self.assertEqual(len(h.posts), 2)

    def test_terminal_only_without_a_webhook(self):
        h = Harness(webhooks=())
        self.assertFalse(h.notifier.enabled)
        h.notifier.announce([_incident(Stance.DECOY)])
        self.assertEqual(h.posts, [])
        self.assertTrue(any(line.startswith("ALERT") for line in h.lines))

    def test_a_failing_webhook_never_raises(self):
        def boom(url, payload):
            raise OSError("connection refused")
        lines = []
        notifier = Notifier(["https://hooks.example/x"], post=boom, echo=lines.append)
        notifier.announce([_incident(Stance.DECOY)])     # must not raise
        self.assertTrue(any("failed" in line for line in lines))

    def test_payload_carries_the_facts_and_both_render_keys(self):
        h = Harness()
        h.notifier.announce([_incident(Stance.DECOY, source="198.51.100.5")])
        _, payload = h.posts[0]
        self.assertEqual(payload["source"], "198.51.100.5")
        self.assertEqual(payload["text"], payload["content"])
        self.assertIn("198.51.100.5", payload["text"])


class EnvAndMaskTests(unittest.TestCase):
    def test_env_parses_comma_separated_webhooks(self):
        with mock.patch.dict("os.environ", {"MIRAGE_NOTIFY_WEBHOOK": "https://a/x, https://b/y"}):
            notifier = notifier_from_env()
        self.assertTrue(notifier.enabled)

    def test_env_absent_is_terminal_only(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertFalse(notifier_from_env().enabled)

    def test_mask_hides_the_token_path(self):
        masked = _mask("https://discord.com/api/webhooks/123/SECRET")
        self.assertIn("discord.com", masked)
        self.assertNotIn("SECRET", masked)


if __name__ == "__main__":
    unittest.main()
