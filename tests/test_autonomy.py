"""The brain's gear selector. In ADVISE (default) the deterministic rule decides
and the analyst only annotates. In AUTONOMOUS the analyst's stance drives the
response — but the deterministic safety floor is never removed: the brain may
de-escalate freely, yet can never escalate past a confidently-hostile verdict,
and supervised approval still gates a consequential action.
"""
import unittest

from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.response import Autonomy, Responder, Stance, autonomy_from_env


def _detection(score, mode, payload_strength=0.0, actor="actor-1"):
    signals = [Signal("automation_pace", 0.6, "machine pace")]
    if mode == "injection":
        signals.insert(0, Signal("injection_payloads", payload_strength, "payloads"))
    else:
        signals.insert(0, Signal("path_guessing", score, "404s"))
    requests = [Request(f"/p{i}", 404, float(i)) for i in range(8)]
    return Detection(actor=actor, requests=requests,
                     verdict=Verdict(is_attacker=True, score=score, mode=mode, signals=tuple(signals)))


def _responder(autonomy, stance_source, approvals=None):
    return Responder(app=learn([]), secret=b"autonomy-test-key", approvals=approvals,
                     autonomy=autonomy, stance_source=stance_source)


class AdviseModeTest(unittest.TestCase):
    def test_rule_decides_and_brain_is_ignored(self):
        # brain would say DECOY, but ADVISE keeps the rule's call
        responder = _responder(Autonomy.ADVISE, lambda actor: Stance.DECOY)
        response = responder.respond(_detection(0.72, "recon"))  # rule: SLOW (sustained, confidently hostile)
        self.assertEqual(response.stance, Stance.SLOW)
        self.assertNotIn("analyst-driven", response.reason)


class AutonomousModeTest(unittest.TestCase):
    def test_brain_drives_when_confidently_hostile(self):
        # committed injection -> confidently hostile; brain says DECOY -> it drives
        responder = _responder(Autonomy.AUTONOMOUS, lambda actor: Stance.DECOY)
        response = responder.respond(_detection(0.95, "injection", payload_strength=0.9))
        self.assertEqual(response.stance, Stance.DECOY)
        self.assertIsNotNone(response.decoy)
        self.assertIn("analyst-driven", response.reason)

    def test_brain_cannot_escalate_past_the_safety_floor(self):
        # recon 0.55 is not confidently hostile; brain's DECOY is clamped to WARN
        responder = _responder(Autonomy.AUTONOMOUS, lambda actor: Stance.DECOY)
        response = responder.respond(_detection(0.55, "recon"))
        self.assertEqual(response.stance, Stance.WARN)
        self.assertIsNone(response.decoy)
        self.assertEqual(response.delay_seconds, 0.0)

    def test_brain_may_de_escalate(self):
        # rule would DECOY (committed injection); brain says WARN -> we back off
        responder = _responder(Autonomy.AUTONOMOUS, lambda actor: Stance.WARN)
        response = responder.respond(_detection(0.95, "injection", payload_strength=0.9))
        self.assertEqual(response.stance, Stance.WARN)
        self.assertIn("rule said DECOY", response.reason)

    def test_falls_back_to_the_rule_before_the_brain_has_assessed(self):
        responder = _responder(Autonomy.AUTONOMOUS, lambda actor: None)  # not assessed yet
        response = responder.respond(_detection(0.95, "injection", payload_strength=0.9))
        self.assertEqual(response.stance, Stance.DECOY)        # rule's call
        self.assertNotIn("analyst-driven", response.reason)

    def test_approval_still_gates_a_brain_driven_action(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        responder = _responder(Autonomy.AUTONOMOUS, lambda actor: Stance.DECOY, approvals=ledger)
        response = responder.respond(_detection(0.95, "injection", payload_strength=0.9))
        self.assertEqual(response.stance, Stance.WARN)         # held for approval
        self.assertEqual(response.awaiting, Stance.DECOY)
        self.assertIsNone(response.decoy)


class FromEnvTest(unittest.TestCase):
    def test_default_is_advise(self):
        self.assertEqual(autonomy_from_env(), Autonomy.ADVISE)


if __name__ == "__main__":
    unittest.main()
