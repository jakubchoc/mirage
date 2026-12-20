"""Supervised mode holds a consequential response at WARN until the operator
approves it — the blue mirror of ARTEX's ask_operator pause. AUTO mode keeps the
old autonomous behaviour. A held action never touches the attacker (no decoy, no
tarpit), so nothing is tipped off while the operator decides.
"""
import unittest

from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode, State, from_env, requires_approval
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.response import Responder, Stance


def _committed_detection(actor: str = "actor-1") -> Detection:
    verdict = Verdict(is_attacker=True, score=0.95, mode="injection",
                      signals=(Signal("injection_payloads", 0.9, "payloads carried"),
                               Signal("automation_pace", 0.6, "machine pace")))
    requests = [Request(f"/x?id=1'+OR+1=1--#{i}", 200, float(i)) for i in range(6)]
    return Detection(actor=actor, requests=requests, verdict=verdict)


def _responder(ledger: ApprovalLedger | None) -> Responder:
    return Responder(app=learn([]), secret=b"approval-test-key", approvals=ledger)


class PolicyTest(unittest.TestCase):
    def test_only_consequential_stances_need_approval(self):
        self.assertFalse(requires_approval(Stance.OBSERVE))
        self.assertFalse(requires_approval(Stance.WARN))
        self.assertTrue(requires_approval(Stance.SLOW))
        self.assertTrue(requires_approval(Stance.DECOY))

    def test_auto_mode_clears_everything(self):
        ledger = ApprovalLedger(Mode.AUTO)
        self.assertTrue(ledger.clear_for("a", Stance.DECOY, "why"))
        self.assertEqual(ledger.pending(), [])


class LedgerTest(unittest.TestCase):
    def test_first_ask_is_pending_and_not_cleared(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        self.assertFalse(ledger.clear_for("a", Stance.DECOY, "committed act"))
        self.assertEqual(ledger.status("a"), State.PENDING)
        self.assertEqual(len(ledger.pending()), 1)

    def test_approve_then_clears(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.DECOY, "committed act")
        self.assertTrue(ledger.approve("a"))
        self.assertTrue(ledger.clear_for("a", Stance.DECOY, "committed act"))
        self.assertEqual(ledger.pending(), [])

    def test_decline_stays_held(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.SLOW, "sustained")
        ledger.decline("a")
        self.assertFalse(ledger.clear_for("a", Stance.SLOW, "sustained"))

    def test_escalation_past_an_approval_asks_again(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.SLOW, "sustained")
        ledger.approve("a")
        self.assertTrue(ledger.clear_for("a", Stance.SLOW, "sustained"))
        # now the proposal rises to DECOY — a new decision is required
        self.assertFalse(ledger.clear_for("a", Stance.DECOY, "committed act"))
        self.assertEqual(ledger.status("a"), State.PENDING)

    def test_approve_unknown_actor_is_a_no_op(self):
        self.assertFalse(ApprovalLedger(Mode.SUPERVISED).approve("ghost"))


class ResponderGateTest(unittest.TestCase):
    def test_auto_responder_routes_to_decoy_immediately(self):
        response = _responder(ApprovalLedger(Mode.AUTO)).respond(_committed_detection())
        self.assertEqual(response.stance, Stance.DECOY)
        self.assertIsNotNone(response.decoy)
        self.assertFalse(response.awaiting_approval)

    def test_supervised_responder_holds_at_warn_without_acting(self):
        response = _responder(ApprovalLedger(Mode.SUPERVISED)).respond(_committed_detection())
        self.assertEqual(response.stance, Stance.WARN)
        self.assertEqual(response.awaiting, Stance.DECOY)
        self.assertIsNone(response.decoy)             # nothing minted
        self.assertEqual(response.delay_seconds, 0.0) # no tarpit
        self.assertIn("awaiting operator approval", response.reason)

    def test_after_approval_the_responder_acts(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        responder = _responder(ledger)
        responder.respond(_committed_detection())   # raises the pending request
        ledger.approve("actor-1")
        response = responder.respond(_committed_detection())
        self.assertEqual(response.stance, Stance.DECOY)
        self.assertIsNotNone(response.decoy)

    def test_no_ledger_is_unchanged_autonomy(self):
        response = _responder(None).respond(_committed_detection())
        self.assertEqual(response.stance, Stance.DECOY)


class BannerTest(unittest.TestCase):
    def test_banner_lists_pending_and_url_encodes_the_actor(self):
        from mirage.dashboard import _approvals_banner
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("actor 03", Stance.DECOY, "committed a hostile act")
        html = _approvals_banner(ledger.pending())
        self.assertIn("Awaiting your approval (1)", html)
        self.assertIn("/approve/actor%2003", html)   # space URL-encoded for the form action
        self.assertIn("/decline/actor%2003", html)
        self.assertIn("DECOY", html)

    def test_no_banner_when_nothing_pending(self):
        from mirage.dashboard import _approvals_banner
        self.assertEqual(_approvals_banner([]), "")


class FromEnvTest(unittest.TestCase):
    def test_default_is_auto(self):
        self.assertEqual(from_env().mode, Mode.AUTO)


if __name__ == "__main__":
    unittest.main()
