"""Supervised mode holds a consequential response at WARN until the operator
approves it — the blue mirror of ARTEX's ask_operator pause. AUTO mode keeps the
old autonomous behaviour. A held action never touches the attacker (no decoy, no
tarpit), so nothing is tipped off while the operator decides.
"""
import unittest

from mirage.appmodel import learn
from mirage.approval import (
    APPROVAL_LIFETIME_SECONDS, MAX_SUBJECTS, ApprovalLedger, Mode, State, from_env, requires_approval,
)
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.response import Responder, Stance, subject_of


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

    def test_an_approval_covers_every_stance_up_to_it(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.DECOY, "committed act")
        ledger.approve("a")
        self.assertTrue(ledger.clear_for("a", Stance.SLOW, "sustained"))
        self.assertTrue(ledger.clear_for("a", Stance.DECOY, "committed act"))

    def test_a_lower_proposal_does_not_reset_a_pending_higher_one(self):
        """One attacker cut into several sessions proposes several stances at
        once; that is one question for the operator, at the highest of them."""
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.DECOY, "committed act")
        ledger.clear_for("a", Stance.SLOW, "sustained")
        (pending,) = ledger.pending()
        self.assertEqual(pending.proposed, Stance.DECOY)

    def test_a_pending_escalation_keeps_what_was_already_cleared(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.SLOW, "sustained")
        ledger.approve("a")
        self.assertFalse(ledger.clear_for("a", Stance.DECOY, "committed act"))
        self.assertTrue(ledger.clear_for("a", Stance.SLOW, "sustained"))    # still slowed while you decide
        ledger.decline("a")                                                 # no to the decoy
        self.assertTrue(ledger.clear_for("a", Stance.SLOW, "sustained"))
        self.assertFalse(ledger.clear_for("a", Stance.DECOY, "committed act"))

    def test_declining_with_nothing_pending_withdraws_the_approval(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.SLOW, "sustained")
        ledger.approve("a")
        ledger.decline("a")
        self.assertFalse(ledger.clear_for("a", Stance.SLOW, "sustained"))

    def test_an_approval_lapses_and_asks_again(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        ledger.clear_for("a", Stance.SLOW, "sustained", now=0.0)
        ledger.approve("a", now=10.0)
        self.assertTrue(ledger.clear_for("a", Stance.SLOW, "sustained", now=10.0 + APPROVAL_LIFETIME_SECONDS))
        later = 11.0 + APPROVAL_LIFETIME_SECONDS
        self.assertFalse(ledger.clear_for("a", Stance.SLOW, "sustained", now=later))
        self.assertEqual(ledger.status("a"), State.PENDING)

    def test_the_ledger_is_bounded(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        for index in range(MAX_SUBJECTS + 50):
            ledger.clear_for(f"198.51.100.{index}", Stance.SLOW, "sustained", now=float(index))
        self.assertEqual(len(ledger.pending()), MAX_SUBJECTS)
        self.assertIsNone(ledger.status("198.51.100.0"))                     # oldest dropped
        self.assertEqual(ledger.status(f"198.51.100.{MAX_SUBJECTS + 49}"), State.PENDING)


class SubjectTest(unittest.TestCase):
    """An approval follows the attacker, not the row label he happens to have."""

    def detection(self, actor: str, src: str) -> Detection:
        verdict = Verdict(is_attacker=True, score=0.95, mode="injection",
                          signals=(Signal("injection_payloads", 0.9, "payloads carried"),))
        return Detection(actor, [Request(f"/x?id=1'+OR+1=1--#{i}", 200, float(i), src) for i in range(6)], verdict)

    def test_one_address_is_one_decision_however_it_is_labelled(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        responder = _responder(ledger)
        responder.respond(self.detection("actor 02", "203.0.113.9"))
        responder.respond(self.detection("actor 05", "203.0.113.9"))
        (pending,) = ledger.pending()
        self.assertEqual(pending.actor, "203.0.113.9")
        ledger.approve("203.0.113.9")
        # the window moved and the same attacker is now "actor 09": still cleared
        self.assertEqual(responder.respond(self.detection("actor 09", "203.0.113.9")).stance, Stance.DECOY)

    def test_a_label_reused_by_someone_else_inherits_nothing(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        responder = _responder(ledger)
        responder.respond(self.detection("actor 02", "203.0.113.9"))
        ledger.approve("203.0.113.9")
        other = responder.respond(self.detection("actor 02", "198.51.100.7"))
        self.assertEqual(other.stance, Stance.WARN)
        self.assertEqual(other.awaiting, Stance.DECOY)

    def test_without_an_address_the_label_is_the_subject(self):
        self.assertEqual(subject_of(self.detection("actor 04", "")), "actor 04")
        mixed = Detection("actor 06", [Request("/a", 200, 0.0, "203.0.113.9"),
                                       Request("/b", 200, 1.0, "198.51.100.7")],
                          Verdict(True, 0.9, "recon", ()))
        self.assertEqual(subject_of(mixed), "actor 06")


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
