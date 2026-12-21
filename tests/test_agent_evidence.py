import unittest
from dataclasses import replace
from mirage.agents.verification import Candidate, Evidence, IndependentVerifier, Outcome
from mirage.agents.evidence import EvidenceRegistry


class RegistryTest(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.candidate = Candidate("incident", "context", "service", "check", 1)
        verifier = IndependentVerifier({("service", "check"): lambda c:
            Evidence(c, "source-record", Outcome.CONFIRMED)})
        self.registry = EvidenceRegistry(verifier, capacity=1, ttl=10, clock=lambda: self.now)

    def test_exact_binding(self):
        record = self.registry.verify_and_record(self.candidate)
        self.assertEqual(self.registry.get(record.id, self.candidate), record)
        self.assertIsNone(self.registry.get(record.id, replace(self.candidate, revision=2)))

    def test_capacity_and_expiry(self):
        record = self.registry.verify_and_record(self.candidate)
        self.assertIsNone(self.registry.verify_and_record(self.candidate))
        self.now += 10
        self.assertIsNone(self.registry.get(record.id, self.candidate))
        self.assertIsNotNone(self.registry.verify_and_record(self.candidate))

    def test_unregistered_check(self):
        self.assertIsNone(self.registry.verify_and_record(replace(self.candidate, check="unknown")))

    def test_slow_verification_is_not_fresh(self):
        def check(c):
            self.now += 10
            return Evidence(c, "source-record", Outcome.CONFIRMED)
        registry = EvidenceRegistry(IndependentVerifier({("service", "check"): check}),
                                    ttl=10, clock=lambda: self.now)
        self.assertIsNone(registry.verify_and_record(self.candidate))
