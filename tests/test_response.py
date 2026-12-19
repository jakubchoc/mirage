"""One stray payload must not route a user to a decoy — the fix for eager DECOY.

The old rule escalated to DECOY on any injection hit at all. These tests pin that
a single stray payload stays below DECOY while a systematic injection run reaches it.
"""
import unittest

from mirage.detector import Signal, Verdict
from mirage.response import _committed_hostile_act


def injection_verdict(payload_ratio: float, score: float = 0.5) -> Verdict:
    signals = (
        Signal("injection_payloads", payload_ratio, "payloads"),
        Signal("automation_pace", 0.5, "pace"),
    )
    return Verdict(is_attacker=True, score=score, mode="injection", signals=signals)


class CommittedActTest(unittest.TestCase):
    def test_single_stray_payload_is_not_committed(self):
        self.assertFalse(_committed_hostile_act(injection_verdict(payload_ratio=0.05)))

    def test_systematic_injection_run_is_committed(self):
        self.assertTrue(_committed_hostile_act(injection_verdict(payload_ratio=0.8)))

    def test_overwhelming_score_is_committed_regardless_of_mode(self):
        recon = Verdict(True, 0.9, "recon", (Signal("volume", 1.0, "lots"),))
        self.assertTrue(_committed_hostile_act(recon))


if __name__ == "__main__":
    unittest.main()
