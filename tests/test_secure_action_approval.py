"""Approvals are bound to an immutable intent and consumed only once."""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from mirage.actions.approval import ActionApprovals, ApprovalError, Intent, State
from mirage.actions.gateway import ActionGateway, Mode, Operation, Scope


SCOPE = Scope("proxy-prod", "products", Operation.BLOCK_ENDPOINT)
INTENT = Intent.from_plan("incident-1", SCOPE, b"canonical-plan-v1")
SUPERVISED = ActionGateway({SCOPE: Mode.SUPERVISED}, capabilities=[SCOPE])


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class ApprovalTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.ledger = ActionApprovals(ttl_seconds=10, clock=self.clock)

    def approved(self):
        record = self.ledger.request(INTENT, SUPERVISED)
        self.assertTrue(self.ledger.decide(record.id, INTENT, operator="operator-1", approve=True))
        return record.id

    def test_pending_then_approved_then_consumed(self):
        record = self.ledger.request(INTENT, SUPERVISED)
        self.assertEqual(record.state, State.PENDING)
        self.assertFalse(self.ledger.consume(record.id, INTENT, SUPERVISED))
        self.assertTrue(self.ledger.decide(record.id, INTENT, operator="operator-1", approve=True))
        self.assertEqual(self.ledger.get(record.id).operator, "operator-1")
        self.assertTrue(self.ledger.consume(record.id, INTENT, SUPERVISED))
        self.assertFalse(self.ledger.consume(record.id, INTENT, SUPERVISED))
        self.assertEqual(self.ledger.get(record.id).state, State.CONSUMED)

    def test_declined_request_cannot_be_approved_or_consumed(self):
        record = self.ledger.request(INTENT, SUPERVISED)
        self.assertTrue(self.ledger.decide(record.id, INTENT, operator="operator-1", approve=False))
        self.assertFalse(self.ledger.decide(record.id, INTENT, operator="operator-1", approve=True))
        self.assertFalse(self.ledger.consume(record.id, INTENT, SUPERVISED))

    def test_changed_incident_scope_or_plan_does_not_match(self):
        record = self.ledger.request(INTENT, SUPERVISED)
        others = [
            Intent.from_plan("incident-2", SCOPE, b"canonical-plan-v1"),
            Intent.from_plan("incident-1", Scope("proxy-staging", "products", SCOPE.operation),
                             b"canonical-plan-v1"),
            Intent.from_plan("incident-1", Scope("proxy-prod", "orders", SCOPE.operation),
                             b"canonical-plan-v1"),
            Intent.from_plan("incident-1", Scope("proxy-prod", "products", Operation.ISOLATE_SERVICE),
                             b"canonical-plan-v1"),
            Intent.from_plan("incident-1", SCOPE, b"canonical-plan-v2"),
        ]
        for other in others:
            self.assertFalse(self.ledger.decide(record.id, other, operator="operator-1", approve=True))
        self.assertTrue(self.ledger.decide(record.id, INTENT, operator="operator-1", approve=True))
        for other in others:
            self.assertFalse(self.ledger.consume(record.id, other, SUPERVISED))
        self.assertTrue(self.ledger.consume(record.id, INTENT, SUPERVISED))

    def test_expiry_applies_to_pending_and_approved_records(self):
        pending = self.ledger.request(INTENT, SUPERVISED)
        other = Intent.from_plan("incident-2", SCOPE, b"canonical-plan-v1")
        approved = self.ledger.request(other, SUPERVISED)
        self.assertTrue(self.ledger.decide(approved.id, other, operator="operator-1", approve=True))
        self.clock.now = pending.expires_at
        self.assertFalse(self.ledger.decide(pending.id, INTENT, operator="operator-1", approve=True))
        self.assertFalse(self.ledger.consume(approved.id, other, SUPERVISED))
        self.assertEqual(self.ledger.get(approved.id).state, State.EXPIRED)

    def test_current_policy_revocation_invalidates_approval(self):
        key = self.approved()
        self.assertFalse(self.ledger.consume(key, INTENT, ActionGateway()))
        self.assertEqual(self.ledger.get(key).state, State.REVOKED)
        self.assertFalse(self.ledger.consume(key, INTENT, SUPERVISED))

    def test_lost_connector_capability_invalidates_approval(self):
        key = self.approved()
        unavailable = ActionGateway({SCOPE: Mode.SUPERVISED})
        self.assertFalse(self.ledger.consume(key, INTENT, unavailable))
        self.assertEqual(self.ledger.get(key).state, State.REVOKED)

    def test_operator_revocation_invalidates_approval(self):
        key = self.approved()
        self.assertTrue(self.ledger.revoke(key, INTENT, operator="operator-2"))
        self.assertFalse(self.ledger.consume(key, INTENT, SUPERVISED))
        self.assertFalse(self.ledger.revoke(key, INTENT, operator="operator-2"))

    def test_unknown_id_and_restart_fail_closed(self):
        key = self.approved()
        self.assertFalse(self.ledger.consume("unknown", INTENT, SUPERVISED))
        self.assertFalse(ActionApprovals(clock=self.clock).consume(key, INTENT, SUPERVISED))

    def test_only_one_concurrent_attempt_consumes_approval(self):
        key = self.approved()
        barrier = threading.Barrier(12)

        def consume():
            barrier.wait(timeout=10)
            return self.ledger.consume(key, INTENT, SUPERVISED)

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda _: consume(), range(12)))
        self.assertEqual(sum(results), 1)

    def test_duplicate_pending_requests_do_not_fill_ledger_or_extend_expiry(self):
        ledger = ActionApprovals(ttl_seconds=10, max_entries=1, clock=self.clock)
        first = ledger.request(INTENT, SUPERVISED)
        self.clock.now += 3
        self.assertEqual(ledger.request(INTENT, SUPERVISED), first)
        other = Intent.from_plan("incident-2", SCOPE, b"canonical-plan-v1")
        with self.assertRaises(ApprovalError):
            ledger.request(other, SUPERVISED)
        self.clock.now = first.expires_at
        second = ledger.request(other, SUPERVISED)
        self.assertNotEqual(second.id, first.id)
        self.assertIsNone(ledger.get(first.id))

    def test_policy_must_require_approval_to_create_request(self):
        for gateway in (ActionGateway(), ActionGateway({SCOPE: Mode.SUPERVISED}),
                        ActionGateway({SCOPE: Mode.AUTONOMOUS}, capabilities=[SCOPE])):
            with self.assertRaises(ApprovalError):
                self.ledger.request(INTENT, gateway)

    def test_invalid_inputs_are_rejected(self):
        for ttl in (0, -1, float("inf"), float("nan"), True, 3601, 10**400):
            with self.assertRaises(ValueError):
                ActionApprovals(ttl_seconds=ttl)
        with self.assertRaises(ValueError):
            ActionApprovals(max_entries=0)
        with self.assertRaises(ValueError):
            Intent("incident-1", SCOPE, "not-a-digest")
        record = self.ledger.request(INTENT, SUPERVISED)
        with self.assertRaises(ValueError):
            self.ledger.decide(record.id, INTENT, operator="operator-1", approve="yes")
        self.assertEqual(self.ledger.get(record.id).state, State.PENDING)


if __name__ == "__main__":
    unittest.main()
