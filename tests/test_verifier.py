"""The second, skeptical pass that gates false positives before MIRAGE acts."""
import unittest
from unittest import mock

from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, Touch
from mirage.verifier import Verifier, verifier_from_env, verify


def _incident(mode: str, score: float, evidence: str = "blind path guessing",
              is_attacker: bool = True, with_touch: bool = False) -> Incident:
    requests = [Request("/admin", 404, 1.0), Request("/.env", 404, 1.1)]
    verdict = Verdict(is_attacker, score, mode, (Signal(mode, 0.8, evidence),))
    touches = ()
    if with_touch:
        touches = (Touch("a", "tok0123456789ab", TIER_CREDENTIAL, "/about/backup", "203.0.113.5", "curl/8", 2.0),)
    return Incident(Detection("a", requests, verdict, None), None, touches)


class _FakeLlm:
    def __init__(self, reply: str, model: str = "fake-verifier"):
        self.reply, self.model, self.calls = reply, model, 0

    def complete_bounded(self, system: str, user: str) -> str:
        self.prompt = user
        self.calls += 1
        return self.reply


class HeuristicGateTests(unittest.TestCase):
    def test_injection_is_upheld(self):
        self.assertTrue(verify(_incident("injection", 0.55, "sqli payload in query"), None, None).upheld)

    def test_a_decoy_touch_is_upheld(self):
        result = verify(_incident("recon", 0.55, with_touch=True), None, None)
        self.assertTrue(result.upheld)
        self.assertIn("decoy", result.benign_explanation.lower())

    def test_strong_behaviour_is_upheld(self):
        self.assertTrue(verify(_incident("recon", 0.82), None, None).upheld)

    def test_marginal_recon_is_a_possible_false_positive(self):
        result = verify(_incident("recon", 0.60), None, None)
        self.assertFalse(result.upheld)
        self.assertTrue(result.benign_explanation)
        self.assertEqual(result.source, "heuristic")

    def test_a_clean_verdict_is_never_upheld(self):
        self.assertFalse(verify(_incident("none", 0.1, is_attacker=False), None, None).upheld)


class ModelGateTests(unittest.TestCase):
    def test_the_model_can_overturn_a_flag_as_benign(self):
        llm = _FakeLlm('{"verdict":"false_positive","benign_explanation":"an uptime monitor","confidence":"high"}')
        result = verify(_incident("recon", 0.82), None, llm)  # heuristic alone would uphold
        self.assertFalse(result.upheld)
        self.assertEqual(result.benign_explanation, "an uptime monitor")
        self.assertEqual(result.source, "fake-verifier")

    def test_a_confirmed_reply_upholds(self):
        llm = _FakeLlm('{"verdict":"confirmed","benign_explanation":"none","confidence":"medium"}')
        self.assertTrue(verify(_incident("recon", 0.82), None, llm).upheld)

    def test_unparseable_reply_holds_even_a_strong_flag(self):
        llm = _FakeLlm("I cannot answer that.")
        result = verify(_incident("injection", 0.55, "sqli payload"), None, llm)
        self.assertFalse(result.upheld)
        self.assertEqual(result.source, "unverified")

    def test_model_cannot_upgrade_marginal_flag(self):
        llm = _FakeLlm('{"verdict":"confirmed","benign_explanation":"none","confidence":"high"}')
        self.assertFalse(verify(_incident("recon", 0.60), None, llm).upheld)

    def test_malformed_or_ambiguous_reviews_never_uphold(self):
        for reply in (
            '{"verdict":"unknown","benign_explanation":"none","confidence":"high"}',
            '{"verdict":"confirmed","verdict":"false_positive","benign_explanation":"none","confidence":"high"}',
            '{"verdict":"confirmed","benign_explanation":"none","confidence":"low"}',
            '{"verdict":"confirmed","benign_explanation":"possible monitor","confidence":"high"}',
            '{"verdict":"confirmed","confidence":"high"}',
            None,
        ):
            with self.subTest(reply=reply):
                self.assertFalse(verify(_incident("recon", 0.82), None, _FakeLlm(reply)).upheld)

    def test_backend_exception_does_not_confirm(self):
        llm = _FakeLlm("")
        with mock.patch.object(llm, "complete_bounded", side_effect=RuntimeError("private diagnostic")):
            result = verify(_incident("recon", 0.82), None, llm)
        self.assertFalse(result.upheld)
        self.assertNotIn("private diagnostic", result.benign_explanation)

    def test_independent_review_does_not_receive_analyst_or_evidence_text(self):
        from mirage.brain import Assessment
        llm = _FakeLlm('{"verdict":"confirmed","benign_explanation":"none","confidence":"high"}')
        assessment = Assessment("private instruction", "private intent", "private advice",
                                "high", "DECOY", "fake")
        verify(_incident("recon", 0.82, "private evidence", with_touch=True), assessment, llm)
        for text in ("private", "203.0.113.5", "curl/8", "/about/backup", "/admin"):
            self.assertNotIn(text, llm.prompt)


class VerifierCacheTests(unittest.TestCase):
    def test_the_second_opinion_is_computed_once(self):
        llm = _FakeLlm('{"verdict":"confirmed","benign_explanation":"none","confidence":"high"}')
        verifier = Verifier(llm)
        incident = _incident("recon", 0.60)
        verifier.review(incident)
        verifier.review(incident)
        self.assertEqual(llm.calls, 1)
        self.assertIsNotNone(verifier.cached(incident))

    def test_changed_evidence_does_not_reuse_previous_review(self):
        llm = _FakeLlm('{"verdict":"confirmed","benign_explanation":"none","confidence":"high"}')
        verifier = Verifier(llm)
        verifier.review(_incident("recon", 0.82))
        self.assertFalse(verifier.review(_incident("recon", 0.60)).upheld)
        self.assertEqual(llm.calls, 2)


class VerifierEnvTests(unittest.TestCase):
    def test_none_when_unconfigured(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(verifier_from_env())

    def test_a_distinct_model_over_the_main_backend(self):
        env = {"MIRAGE_LLM_BASE": "http://localhost:1234/v1", "MIRAGE_VERIFIER_MODEL": "a-second-model"}
        with mock.patch.dict("os.environ", env, clear=True):
            llm = verifier_from_env()
        self.assertEqual(llm.base_url, "http://localhost:1234/v1")
        self.assertEqual(llm.model, "a-second-model")


if __name__ == "__main__":
    unittest.main()
