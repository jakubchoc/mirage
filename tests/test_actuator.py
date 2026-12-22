"""The actuator turns a cleared SLOW into a real, expiring hold at the edge — on
exactly the address that earned it, for as long as the attack lasts, and never
on the strength of what its own hold did to the traffic."""
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mirage import directives
from mirage.actuator import HOLD_SECONDS, LEAD_IN_SECONDS, Actuator, Enforcement
from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode
from mirage.detector import Signal, Verdict
from mirage.directives import CAN_BLOCK, CAN_SLOW, MARK_BLOCKED, MARK_SLOW, DirectiveStore, Kind
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.response import Responder, Response, Stance

NOW = 1_000_000.0
ATTACKER, OFFICE = "203.0.113.9", "198.51.100.7"


class Clock:
    def __init__(self, now: float = NOW):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _requests(src: str, start: float, count: int = 6, enforced: str = "") -> list[Request]:
    return [Request(f"/p/{i}", 404, start + i, src, enforced=enforced) for i in range(count)]


def _hostile(src: str = ATTACKER, stance: Stance = Stance.SLOW, start: float = NOW - 30,
             actor: str = "actor 01", requests: list[Request] | None = None) -> Incident:
    verdict = Verdict(True, 0.9, "recon", (Signal("path_guessing", 1.0, "blind path guessing"),))
    detection = Detection(actor, _requests(src, start) if requests is None else requests, verdict)
    delay = 8.0 if stance >= Stance.SLOW else 0.0
    return Incident(detection, Response(stance, actor, "why", delay_seconds=delay))


def _benign(src: str, start: float, actor: str = "actor 02", enforced: str = "") -> Incident:
    detection = Detection(actor, _requests(src, start, enforced=enforced),
                          Verdict(False, 0.1, "none", ()))
    return Incident(detection, Response(Stance.OBSERVE, actor, "behaves within normal bounds"))


class ActuatorCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.clock = Clock()
        self.store = DirectiveStore(Path(tmp) / "directives.db", clock=self.clock)
        self.addCleanup(self.store.close)
        self.actuator = Actuator(self.store, clock=self.clock)

    def held(self) -> dict[str, float]:
        return {directive.target: directive.value for directive in self.store.active()}

    def state(self, incident: Incident) -> Enforcement | None:
        outcome = self.actuator.outcome(incident)
        return outcome.state if outcome is not None else None


class IssueTests(ActuatorCase):
    def test_a_cleared_slow_becomes_a_hold_on_the_actors_address(self):
        incident = _hostile()
        self.actuator.apply([incident])
        self.assertEqual(self.held(), {ATTACKER: 8.0})
        self.assertEqual(self.actuator.outcome(incident).addresses, (ATTACKER,))

    def test_decoy_holds_too_and_a_warning_does_not(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY)])
        self.assertEqual(self.held(), {ATTACKER: 8.0})
        warned = _hostile(src=OFFICE, stance=Stance.WARN)
        self.actuator.apply([warned])
        self.assertNotIn(OFFICE, self.held())
        self.assertIsNone(self.actuator.outcome(warned))

    def test_deciding_is_not_enforcing_until_an_edge_listens(self):
        incident = _hostile()
        self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.NO_ENFORCER)
        self.store.beat(CAN_BLOCK)                      # an edge that only closes paths does not count
        self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.NO_ENFORCER)
        self.store.beat(CAN_SLOW)
        self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.ENFORCED)

    def test_a_log_without_addresses_has_nothing_to_hold(self):
        incident = _hostile(src="")
        self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.NO_ADDRESS)
        self.assertEqual(self.held(), {})

    def test_a_session_blending_addresses_holds_none_of_them(self):
        mixed = _hostile(requests=_requests(ATTACKER, NOW - 30) + _requests(OFFICE, NOW - 29))
        self.actuator.apply([mixed])
        self.assertEqual(self.state(mixed), Enforcement.MIXED_SOURCES)
        self.assertEqual(self.held(), {})


class LifetimeTests(ActuatorCase):
    def test_the_hold_ends_a_fixed_time_after_the_last_hostile_request(self):
        incident = _hostile(start=NOW - 30)                # last request at NOW - 25
        self.actuator.apply([incident])
        expected = NOW - 25 + HOLD_SECONDS
        self.assertEqual(self.actuator.outcome(incident).until, expected)
        # passing again later does not push the end out: nothing new was seen
        self.clock.now += 200
        self.actuator.apply([incident])
        self.assertEqual(self.store.active()[0].expires_at, expected)

    def test_a_continuing_attack_keeps_the_hold_alive(self):
        self.actuator.apply([_hostile(start=NOW - 30)])
        self.clock.now += 300
        still = _hostile(requests=_requests(ATTACKER, NOW - 30) + _requests(ATTACKER, NOW + 290))
        self.actuator.apply([still])
        self.assertEqual(self.store.active()[0].expires_at, NOW + 295 + HOLD_SECONDS)

    def test_an_old_attack_in_the_log_holds_nobody(self):
        old = _hostile(start=NOW - 3600)
        self.actuator.apply([old])
        self.assertEqual(self.state(old), Enforcement.LAPSED)
        self.assertEqual(self.held(), {})

    def test_timestamps_from_the_future_cannot_stretch_a_hold(self):
        self.actuator.apply([_hostile(start=NOW + 86_400)])
        self.assertLessEqual(self.store.active()[0].expires_at, NOW + HOLD_SECONDS)


class SharedAddressTests(ActuatorCase):
    def test_normal_traffic_from_the_same_address_is_protected(self):
        incident = _hostile()
        self.actuator.apply([incident, _benign(ATTACKER, start=NOW - 3000)])
        self.assertEqual(self.state(incident), Enforcement.SHARED_ADDRESS)
        self.assertEqual(self.held(), {})

    def test_normal_traffic_after_the_attack_began_counts_too(self):
        incident = _hostile(start=NOW - 30)
        self.actuator.apply([incident, _benign(ATTACKER, start=NOW - 20)])
        self.assertEqual(self.state(incident), Enforcement.SHARED_ADDRESS)

    def test_the_attackers_own_lead_in_does_not_shield_him(self):
        incident = _hostile(start=NOW - 30)
        lead_in = _benign(ATTACKER, start=NOW - 30 - LEAD_IN_SECONDS + 10)   # ends before the attack
        self.actuator.apply([incident, lead_in])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_someone_elses_normal_traffic_is_irrelevant(self):
        self.actuator.apply([_hostile(), _benign(OFFICE, start=NOW - 20)])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_traffic_we_slowed_ourselves_is_not_evidence_of_innocence(self):
        """Held requests look slow, hence human. They must not lift the hold."""
        incident = _hostile(start=NOW - 30)
        self.actuator.apply([incident])
        slowed = _benign(ATTACKER, start=NOW - 10, enforced=MARK_SLOW)
        self.actuator.apply([incident, slowed])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_knocking_on_a_closed_path_does_not_talk_a_hold_away(self):
        """A closed path answers at once even for a held client. If those requests
        counted as normal traffic, he could lift his own hold with them."""
        incident = _hostile(start=NOW - 30)
        knocking = _benign(ATTACKER, start=NOW - 10, enforced=MARK_BLOCKED)
        self.actuator.apply([incident, knocking])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_a_neighbour_who_also_met_a_closed_path_still_counts(self):
        incident = _hostile(start=NOW - 30)
        requests = _requests(ATTACKER, NOW - 10)
        requests[2] = Request(requests[2].path, 503, requests[2].timestamp, ATTACKER, enforced=MARK_BLOCKED)
        neighbour = Incident(Detection("actor 02", requests, Verdict(False, 0.1, "none", ())),
                             Response(Stance.OBSERVE, "actor 02", "behaves within normal bounds"))
        self.actuator.apply([incident, neighbour])
        self.assertEqual(self.state(incident), Enforcement.SHARED_ADDRESS)

    def test_a_shared_address_found_later_lifts_the_hold_at_once(self):
        incident = _hostile()
        self.actuator.apply([incident])
        self.actuator.apply([incident, _benign(ATTACKER, start=NOW - 5)])
        self.assertEqual(self.held(), {})


class WithdrawalTests(ActuatorCase):
    def test_a_stance_that_drops_withdraws_the_hold(self):
        self.actuator.apply([_hostile()])
        self.actuator.apply([_hostile(stance=Stance.WARN)])
        self.assertEqual(self.held(), {})

    def test_an_address_out_of_view_is_left_to_expire(self):
        self.actuator.apply([_hostile()])
        self.actuator.apply([])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_other_holds_are_untouched_by_one_withdrawal(self):
        first, second = _hostile(), _hostile(src=OFFICE, actor="actor 02")
        self.actuator.apply([first, second])
        self.actuator.apply([_hostile(stance=Stance.WARN), second])
        self.assertEqual(self.held(), {OFFICE: 8.0})


class FailureTests(ActuatorCase):
    def test_a_full_store_is_reported_not_raised(self):
        incident = _hostile()
        with patch.object(directives, "MAX_ACTIVE", 0):
            self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.AT_CAPACITY)

    def test_an_unwritable_store_is_reported_not_raised(self):
        incident = _hostile()
        with patch.object(self.store, "issue", side_effect=sqlite3.OperationalError("locked")):
            self.actuator.apply([incident])
        self.assertEqual(self.state(incident), Enforcement.UNAVAILABLE)

    def test_a_failed_withdrawal_does_not_stop_the_pass(self):
        self.actuator.apply([_hostile()])
        with patch.object(self.store, "revoke", side_effect=sqlite3.OperationalError("locked")):
            self.actuator.apply([_hostile(stance=Stance.WARN)])


class SupervisedTests(ActuatorCase):
    """Wired to the real responder and ledger: nothing is held until the operator says so."""

    def detection(self) -> Detection:
        verdict = Verdict(True, 0.95, "injection", (Signal("injection_payloads", 0.9, "payloads carried"),))
        requests = [Request(f"/x?id=1'+OR+1=1--#{i}", 200, NOW - 30 + i, ATTACKER) for i in range(6)]
        return Detection("actor 01", requests, verdict)

    def incident(self, ledger: ApprovalLedger) -> Incident:
        responder = Responder(app=learn([]), secret=b"actuator-test-key", approvals=ledger)
        detection = self.detection()
        return Incident(detection, responder.respond(detection))

    def test_supervised_holds_nothing_until_approved(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        self.actuator.apply([self.incident(ledger)])
        self.assertEqual(self.held(), {})
        ledger.approve(ATTACKER)
        self.actuator.apply([self.incident(ledger)])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_declining_after_approval_withdraws_the_hold(self):
        ledger = ApprovalLedger(Mode.SUPERVISED)
        self.incident(ledger)
        ledger.approve(ATTACKER)
        self.actuator.apply([self.incident(ledger)])
        ledger.decline(ATTACKER)
        self.actuator.apply([self.incident(ledger)])
        self.assertEqual(self.held(), {})

    def test_auto_mode_holds_on_its_own(self):
        self.actuator.apply([self.incident(ApprovalLedger(Mode.AUTO))])
        self.assertEqual(self.held(), {ATTACKER: 8.0})


if __name__ == "__main__":
    unittest.main()
