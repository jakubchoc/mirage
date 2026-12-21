import unittest
from dataclasses import replace
from unittest.mock import Mock

from mirage.agents.verification import Candidate, IndependentVerifier, Outcome
from mirage.agents.passive_errors import CHECK, ErrorObservation, ErrorDisclosureCheck, Origin


class PassiveErrorTest(unittest.TestCase):
    def setUp(self):
        self.candidate = Candidate("incident", "context", "service", CHECK, 1)
        self.observation = ErrorObservation(self.candidate, "capture", Origin.SERVER_DIAGNOSTIC,
                                            True, True)

    def verify(self, observation):
        check = ErrorDisclosureCheck(lambda _: observation)
        return IndependentVerifier({("service", CHECK): check}).verify(self.candidate)

    def test_confirmed_visible_server_diagnostic(self):
        result = self.verify(self.observation)
        self.assertEqual(result.outcome, Outcome.CONFIRMED)
        self.assertEqual(result.reference, "capture")

    def test_unknown_origin_or_visibility_is_inconclusive(self):
        for observation in (replace(self.observation, origin=Origin.UNKNOWN),
                            replace(self.observation, client_visible=False),
                            replace(self.observation, internal_diagnostic=False)):
            self.assertEqual(self.verify(observation).outcome, Outcome.INCONCLUSIVE)

    def test_missing_or_untyped_observation(self):
        for observation in (None, {"internal_diagnostic": True}, "stack trace"):
            self.assertIsNone(self.verify(observation))

    def test_stale_or_other_incident_observation(self):
        for candidate in (replace(self.candidate, revision=2),
                          replace(self.candidate, incident="other")):
            self.assertIsNone(self.verify(replace(self.observation, candidate=candidate)))

    def test_wrong_check_does_not_call_lookup(self):
        lookup = Mock()
        self.assertIsNone(ErrorDisclosureCheck(lookup)(replace(self.candidate, check="other")))
        lookup.assert_not_called()

    def test_flags_are_strict_booleans(self):
        with self.assertRaises(ValueError):
            replace(self.observation, client_visible="true")
