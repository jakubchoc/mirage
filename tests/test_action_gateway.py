"""The future infrastructure-action boundary is default-deny and exact-scope."""
import unittest

from mirage.actions.gateway import ActionGateway, Decision, Mode, Operation, Scope


READ = Scope("proxy-prod", "products", Operation.READ_STATUS)
BLOCK = Scope("proxy-prod", "products", Operation.BLOCK_ENDPOINT)
ISOLATE = Scope("proxy-prod", "products", Operation.ISOLATE_SERVICE)
FIX = Scope("github-prod", "shop-repo", Operation.CREATE_FIX_PR)


class ActionGatewayTest(unittest.TestCase):
    def evaluate(self, scope, mode):
        return ActionGateway({scope: mode}, capabilities=[scope]).evaluate(scope)

    def test_default_deny_even_when_connector_is_available(self):
        self.assertEqual(ActionGateway(capabilities=[BLOCK]).evaluate(BLOCK),
                         Decision.NOT_PERMITTED)

    def test_explicit_disabled_grant_is_denied(self):
        self.assertEqual(self.evaluate(BLOCK, Mode.DISABLED), Decision.NOT_PERMITTED)

    def test_read_only_permits_only_status(self):
        self.assertEqual(self.evaluate(READ, Mode.READ_ONLY), Decision.ALLOWED_BY_POLICY)
        self.assertEqual(self.evaluate(BLOCK, Mode.READ_ONLY), Decision.READ_ONLY)
        self.assertEqual(self.evaluate(FIX, Mode.READ_ONLY), Decision.READ_ONLY)

    def test_supervised_read_does_not_require_approval(self):
        self.assertEqual(self.evaluate(READ, Mode.SUPERVISED), Decision.ALLOWED_BY_POLICY)

    def test_supervised_write_requires_approval(self):
        self.assertEqual(self.evaluate(BLOCK, Mode.SUPERVISED), Decision.APPROVAL_REQUIRED)
        self.assertEqual(self.evaluate(FIX, Mode.SUPERVISED), Decision.APPROVAL_REQUIRED)

    def test_autonomous_scoped_write_is_policy_eligible(self):
        self.assertEqual(self.evaluate(BLOCK, Mode.AUTONOMOUS), Decision.ALLOWED_BY_POLICY)
        self.assertEqual(self.evaluate(FIX, Mode.AUTONOMOUS), Decision.ALLOWED_BY_POLICY)

    def test_service_isolation_requires_approval_even_if_autonomous(self):
        self.assertEqual(self.evaluate(ISOLATE, Mode.AUTONOMOUS), Decision.APPROVAL_REQUIRED)

    def test_missing_capability_is_not_an_authorization(self):
        gateway = ActionGateway({BLOCK: Mode.AUTONOMOUS}, capabilities=[READ])
        self.assertEqual(gateway.evaluate(BLOCK), Decision.UNAVAILABLE)

    def test_grants_do_not_leak_across_connector_resource_or_operation(self):
        others = [
            Scope("proxy-staging", "products", Operation.BLOCK_ENDPOINT),
            Scope("proxy-prod", "orders", Operation.BLOCK_ENDPOINT),
            READ,
            ISOLATE,
        ]
        gateway = ActionGateway({BLOCK: Mode.AUTONOMOUS}, capabilities=[BLOCK, *others])
        self.assertEqual(gateway.evaluate(BLOCK), Decision.ALLOWED_BY_POLICY)
        for scope in others:
            with self.subTest(scope=scope):
                self.assertEqual(gateway.evaluate(scope), Decision.NOT_PERMITTED)

    def test_capability_is_also_exact_scope(self):
        other = Scope("proxy-staging", "products", Operation.BLOCK_ENDPOINT)
        gateway = ActionGateway({BLOCK: Mode.AUTONOMOUS}, capabilities=[other])
        self.assertEqual(gateway.evaluate(BLOCK), Decision.UNAVAILABLE)

    def test_gateway_snapshots_trusted_configuration(self):
        grants = {BLOCK: Mode.DISABLED, READ: Mode.READ_ONLY}
        capabilities = [BLOCK]
        gateway = ActionGateway(grants, capabilities=capabilities)
        grants[BLOCK] = Mode.AUTONOMOUS
        capabilities.append(READ)
        self.assertEqual(gateway.evaluate(BLOCK), Decision.NOT_PERMITTED)
        self.assertEqual(gateway.evaluate(READ), Decision.UNAVAILABLE)

    def test_unknown_operations_and_unsafe_ids_are_rejected(self):
        for value in ("*", "", "https://example.test", "some;command", "../resource"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Scope("proxy-prod", value, Operation.BLOCK_ENDPOINT)
            with self.subTest(value=value), self.assertRaises(ValueError):
                Scope(value, "products", Operation.BLOCK_ENDPOINT)
        with self.assertRaises(ValueError):
            Scope("proxy-prod", "products", "anything")

    def test_invalid_configuration_fails_closed(self):
        with self.assertRaises(ValueError):
            ActionGateway({BLOCK: "autonomous"}, capabilities=[BLOCK])
        with self.assertRaises(ValueError):
            ActionGateway({"anything": Mode.AUTONOMOUS})
        with self.assertRaises(ValueError):
            ActionGateway(capabilities=["anything"])
        self.assertEqual(ActionGateway().evaluate({"operation": "block_endpoint"}),
                         Decision.NOT_PERMITTED)


if __name__ == "__main__":
    unittest.main()
