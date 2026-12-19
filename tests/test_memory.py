"""Recognition must be population-independent — the fix for the core memory bug.

The old distance standardized over {known actors + query}, so with one known actor
every differing feature collapsed to a ±1 z-score and the distance exploded past
the threshold: a returning attacker always looked new. These tests pin the fixed
behavior — one known actor is enough to recognize a return, and the reported
distance is the real one, not a hardcoded zero.
"""
import tempfile
import unittest
from pathlib import Path

from mirage.fingerprint import FEATURE_NAMES
from mirage.memory import ActorMemory


def vector(**overrides) -> dict:
    base = {
        "request_count": 30.0,
        "sensitive_ratio": 0.5,
        "not_found_ratio": 0.6,
        "median_gap": 0.1,
        "burstiness": 0.5,
        "mean_depth": 2.0,
    }
    base.update(overrides)
    return {name: base[name] for name in FEATURE_NAMES}


class RecognitionTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.memory = ActorMemory(Path(self._dir.name) / "actors.db")

    def tearDown(self):
        self.memory.close()
        self._dir.cleanup()

    def test_returning_actor_recognized_with_a_single_known_actor(self):
        """The exact case the old standardization broke."""
        self.memory.recognize(vector())
        again = self.memory.identify(vector(request_count=34.0, not_found_ratio=0.55))
        self.assertIsNotNone(again)
        self.assertTrue(again.is_returning)

    def test_distinct_actor_not_mistaken_for_the_known_one(self):
        self.memory.recognize(vector())
        stranger = vector(request_count=8.0, sensitive_ratio=0.0, not_found_ratio=0.0,
                          median_gap=2.0, burstiness=0.1, mean_depth=1.0)
        self.assertIsNone(self.memory.identify(stranger))

    def test_recognition_does_not_depend_on_population_size(self):
        self.memory.recognize(vector())
        near = vector(request_count=33.0)
        one_known = self.memory.identify(near).nearest_distance
        for shift in range(1, 6):
            self.memory.recognize(vector(request_count=8.0 + shift, sensitive_ratio=0.0,
                                         not_found_ratio=0.0, median_gap=2.0 + shift,
                                         burstiness=0.1, mean_depth=1.0))
        many_known = self.memory.identify(near).nearest_distance
        self.assertAlmostEqual(one_known, many_known, places=6)

    def test_identify_reports_the_real_distance_not_zero(self):
        self.memory.recognize(vector())
        recognition = self.memory.identify(vector(request_count=34.0))
        self.assertGreater(recognition.nearest_distance, 0.0)


if __name__ == "__main__":
    unittest.main()
