import unittest
from dataclasses import replace
from unittest.mock import Mock

from mirage.agents.verification import Candidate, Evidence, IndependentVerifier, Outcome


class VerificationTest(unittest.TestCase):
    def setUp(self):
        self.candidate = Candidate("incident", "context", "service", "check", 1)
        self.evidence = Evidence(self.candidate, "evidence-1", Outcome.CONFIRMED)

    def test_exact_registered_check(self):
        callback = Mock(return_value=self.evidence)
        verifier = IndependentVerifier({("service", "check"): callback})
        self.assertEqual(verifier.verify(self.candidate), self.evidence)
        callback.assert_called_once_with(self.candidate)

    def test_unknown_resource_or_check_never_dispatches(self):
        callback = Mock()
        verifier = IndependentVerifier({("service", "check"): callback})
        for candidate in (replace(self.candidate, resource="other"),
                          replace(self.candidate, check="other")):
            self.assertIsNone(verifier.verify(candidate))
        callback.assert_not_called()

    def test_wrong_incident_context_or_revision_is_rejected(self):
        for field, value in (("incident", "other"), ("context_id", "other"),
                             ("revision", 2), ("resource", "other"), ("check", "other")):
            evidence = replace(self.evidence, candidate=replace(self.candidate, **{field: value}))
            verifier = IndependentVerifier({("service", "check"): lambda _: evidence})
            self.assertIsNone(verifier.verify(self.candidate))

    def test_model_like_output_and_failure_are_not_evidence(self):
        for callback in (lambda _: {"outcome": "confirmed"}, Mock(side_effect=RuntimeError("secret"))):
            verifier = IndependentVerifier({("service", "check"): callback})
            self.assertIsNone(verifier.verify(self.candidate))

    def test_negative_and_inconclusive_results_remain_distinct(self):
        for outcome in (Outcome.REJECTED, Outcome.INCONCLUSIVE):
            evidence = replace(self.evidence, outcome=outcome)
            verifier = IndependentVerifier({("service", "check"): lambda _: evidence})
            self.assertEqual(verifier.verify(self.candidate).outcome, outcome)
