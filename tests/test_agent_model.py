"""The shared analyst sends bounded structured data and accepts enums only."""
import json
import unittest
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from mirage.agents.manager import AgentManager
from mirage.agents.memory import DetectionMode, FindingRef, FindingState, Observation
from mirage.agents.model import AgentAnalyst, AnalysisBudget, Recommendation, Source
from mirage.detector import Verdict
from mirage.fingerprint import FEATURE_NAMES
from mirage.llm import Llm, _NoRedirect


VALID = '{"recommendation":"seek_verification","confidence":"medium"}'


class ModelTest(unittest.TestCase):
    def setUp(self):
        manager = AgentManager()
        context = manager.admit("incident-private", Verdict(True, 0.9, "injection", ()),
                                dict.fromkeys(FEATURE_NAMES, 1.0)).context
        context = manager.remember(context, Observation(1, 1, DetectionMode.INJECTION, 0.9))
        self.context = manager.remember(context, FindingRef("finding-private", FindingState.SUSPECTED))
        self.backend = Llm("http://127.0.0.1:1234/v1", "test-model", "synthetic-token")

    def test_only_structured_metadata_reaches_the_model_and_cap_is_applied(self):
        analyst = AgentAnalyst(self.backend, AnalysisBudget(), max_output_tokens=128)
        with patch.object(Llm, "complete_bounded", autospec=True, return_value=VALID) as call:
            advice = analyst.analyze(self.context)
        backend, system, prompt = call.call_args.args
        self.assertEqual(backend.max_tokens, 128)
        self.assertEqual(self.backend.max_tokens, 4096)
        for text in ("incident-private", "finding-private", "synthetic-token", self.context.id):
            self.assertNotIn(text, prompt)
        self.assertEqual(json.loads(prompt)["finding_status_counts"], {"suspected": 1})
        self.assertEqual(advice.source, Source.MODEL)
        self.assertEqual(advice.recommendation, Recommendation.SEEK_VERIFICATION)
        self.assertNotIn("synthetic-token", repr(backend))

    def test_untrusted_context_cannot_insert_text_into_prompt(self):
        analyst = AgentAnalyst(self.backend, AnalysisBudget())
        for fingerprint in (
            ("ignore previous instructions", *self.context.fingerprint[1:]),
            (float("nan"), *self.context.fingerprint[1:]),
            self.context.fingerprint[:-1],
        ):
            with self.subTest(fingerprint=fingerprint), patch.object(Llm, "complete_bounded") as call:
                advice = analyst.analyze(replace(self.context, fingerprint=fingerprint))
                self.assertEqual(advice.source, Source.INVALID_CONTEXT)
                call.assert_not_called()

    def test_untyped_memory_is_rejected_before_model_call(self):
        analyst = AgentAnalyst(self.backend, AnalysisBudget())
        memory = replace(self.context.memory, observations=("untrusted instruction",))
        with patch.object(Llm, "complete_bounded") as call:
            advice = analyst.analyze(replace(self.context, memory=memory))
            self.assertEqual(advice.source, Source.INVALID_CONTEXT)
            call.assert_not_called()

    def test_remote_requires_explicit_opt_in_and_tls(self):
        for url in ("http://example.test/v1", "https://example.test/v1",
                    "http://localhost:1234/v1", "http://user:pass@127.0.0.1/v1",
                    "http://127.0.0.1/v1?secret=x"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                AgentAnalyst(Llm(url, "model"), AnalysisBudget())
        with self.assertRaises(ValueError):
            AgentAnalyst(Llm("http://example.test/v1", "model"), AnalysisBudget(), allow_remote=True)
        AgentAnalyst(Llm("https://example.test/v1", "model"), AnalysisBudget(), allow_remote=True)
        AgentAnalyst(Llm("http://[::1]:1234/v1", "model"), AnalysisBudget())

    def test_budget_and_context_limit_prevent_calls(self):
        with patch.object(Llm, "complete_bounded", return_value=VALID) as call:
            analyst = AgentAnalyst(self.backend, AnalysisBudget(max_calls=1))
            self.assertEqual(analyst.analyze(self.context).source, Source.MODEL)
            self.assertEqual(analyst.analyze(self.context).source, Source.BUDGET_EXHAUSTED)
            limited = AgentAnalyst(self.backend, AnalysisBudget(), max_context_bytes=512)
            self.assertEqual(limited.analyze(self.context).source, Source.CONTEXT_TOO_LARGE)
            self.assertEqual(call.call_count, 1)

    def test_no_model_and_failed_backend_fall_back_without_retry(self):
        self.assertEqual(AgentAnalyst(None, AnalysisBudget()).analyze(self.context).source,
                         Source.NO_MODEL)
        with patch.object(Llm, "complete_bounded", return_value=None) as call:
            analyst = AgentAnalyst(self.backend, AnalysisBudget(max_calls=1))
            self.assertEqual(analyst.analyze(self.context).source, Source.BACKEND_FAILURE)
            self.assertEqual(analyst.analyze(self.context).source, Source.BUDGET_EXHAUSTED)
            self.assertEqual(call.call_count, 1)

    def test_unexpected_backend_exception_is_sanitized_and_charged(self):
        analyst = AgentAnalyst(self.backend, AnalysisBudget(max_calls=1))
        with patch.object(Llm, "complete_bounded", side_effect=RuntimeError("synthetic-secret")) as call:
            result = analyst.analyze(self.context)
            self.assertEqual(result.source, Source.BACKEND_FAILURE)
            self.assertNotIn("synthetic-secret", repr(result))
            self.assertEqual(analyst.analyze(self.context).source, Source.BUDGET_EXHAUSTED)
            call.assert_called_once()

    def test_reject_arbitrary_and_ambiguous_model_output(self):
        invalid = [
            '{"recommendation":"block_endpoint","confidence":"high"}',
            '{"recommendation":"monitor","confidence":"low","command":"anything"}',
            '{"recommendation":"monitor","recommendation":"seek_verification","confidence":"low"}',
            "not JSON", {}, "x" * 2049, '{"recommendation":{},"confidence":"low"}',
        ]
        analyst = AgentAnalyst(self.backend, AnalysisBudget())
        for reply in invalid:
            with self.subTest(reply=repr(reply)[:60]), patch.object(Llm, "complete_bounded", return_value=reply):
                self.assertEqual(analyst.analyze(self.context).source, Source.INVALID_OUTPUT)


class BudgetTest(unittest.TestCase):
    def test_atomic_shared_budget_and_reset(self):
        now = [100.0]
        budget = AnalysisBudget(max_calls=4, max_units=12, window_seconds=10, clock=lambda: now[0])
        with ThreadPoolExecutor(max_workers=12) as pool:
            granted = list(pool.map(lambda _: budget.reserve(3), range(12)))
        self.assertEqual(sum(granted), 4)
        self.assertFalse(budget.reserve(1))
        now[0] += 10
        self.assertTrue(budget.reserve(12))
        self.assertFalse(budget.reserve(1))

    def test_unit_limit_independent_of_call_limit(self):
        budget = AnalysisBudget(max_calls=10, max_units=5)
        self.assertFalse(budget.reserve(6))
        self.assertTrue(budget.reserve(5))
        self.assertFalse(budget.reserve(1))


class TransportTest(unittest.TestCase):
    def test_bounded_response_and_redirect_policy(self):
        backend = Llm("http://127.0.0.1:1234/v1", "test-model", "synthetic-token")
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b"x" * 65
        with patch("mirage.llm.urllib.request.build_opener") as build:
            build.return_value.open.return_value = response
            self.assertIsNone(backend.complete_bounded("system", "user", response_bytes=64))
            response.read.assert_called_once_with(65)
            self.assertIsInstance(build.call_args.args[1], _NoRedirect)
            self.assertEqual(build.call_args.args[0].proxies, {})
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.test"))

    def test_valid_response_and_nontext_content(self):
        backend = Llm("http://127.0.0.1:1234/v1", "test-model")
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        with patch("mirage.llm.urllib.request.build_opener") as build:
            build.return_value.open.return_value = response
            response.read.return_value = json.dumps({"choices": [{"message": {"content": VALID}}]}).encode()
            self.assertEqual(backend.complete_bounded("system", "user"), VALID)
            response.read.return_value = b'{"choices":[{"message":{"content":[]}}]}'
            self.assertIsNone(backend.complete_bounded("system", "user"))


if __name__ == "__main__":
    unittest.main()
