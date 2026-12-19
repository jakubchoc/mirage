"""Campaign correlation reaches the brain: a linked actor is assessed as part of
an operation, and the analyst recomputes when that membership appears."""
import unittest

from mirage.brain import Analyst, assess
from mirage.campaign import context_by_actor
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident

RECON = [("/admin", 404, 1.0), ("/.env", 404, 1.1), ("/.git/config", 404, 1.2), ("/backup.zip", 404, 1.3)]
INJECT = [("/p?id=1'", 500, 1.0), ("/p?id=2'", 500, 2.4), ("/s?q=<script>", 200, 4.9), ("/p?id=3'", 500, 7.1)]


def _incident(actor: str, specs: list) -> Incident:
    requests = [Request(path, status, ts) for path, status, ts in specs]
    verdict = Verdict(True, 0.7, "recon", (Signal("recon", 0.8, "blind path guessing"),))
    return Incident(Detection(actor, requests, verdict, None), None, ())


class CorrelationTests(unittest.TestCase):
    def test_near_identical_actors_are_one_campaign_the_outlier_is_alone(self):
        a, b = _incident("actor 01", RECON), _incident("actor 02", RECON)
        c = _incident("actor 03", INJECT)
        contexts = context_by_actor([a, b, c])
        self.assertIn("actor 01", contexts)
        self.assertIn("actor 02", contexts)
        self.assertEqual(contexts["actor 01"].peers, ("actor 02",))
        self.assertEqual(contexts["actor 01"].label, contexts["actor 02"].label)
        self.assertNotIn("actor 03", contexts)

    def test_a_lone_actor_has_no_campaign(self):
        self.assertEqual(context_by_actor([_incident("actor 01", RECON)]), {})


class BrainAwarenessTests(unittest.TestCase):
    def test_campaign_context_enters_the_heuristic_assessment(self):
        incident = _incident("actor 01", RECON)
        context = context_by_actor([incident, _incident("actor 02", RECON)])["actor 01"]
        with_campaign = assess(incident, None, context)
        without = assess(incident, None)
        self.assertIn(context.label, with_campaign.summary)
        self.assertIn("2-actor campaign", with_campaign.summary)
        self.assertIn("one operation", with_campaign.recommendation)
        self.assertNotIn("campaign", without.summary.lower())

    def test_analyst_recomputes_when_the_campaign_appears(self):
        incident = _incident("actor 01", RECON)
        context = context_by_actor([incident, _incident("actor 02", RECON)])["actor 01"]
        analyst = Analyst(None)
        alone = analyst.assess(incident)
        linked = analyst.assess(incident, context)
        self.assertNotIn("campaign", alone.summary.lower())
        self.assertIn("campaign", linked.summary.lower())


if __name__ == "__main__":
    unittest.main()
