"""Connector configuration and availability never imply authorization."""
import unittest

from mirage.actions.gateway import Decision, Mode, Operation, Scope
from mirage.integrations.registry import Availability, ConnectorManifest, ConnectorRegistry


READ = Scope("proxy-prod", "products", Operation.READ_STATUS)
BLOCK = Scope("proxy-prod", "products", Operation.BLOCK_ENDPOINT)
OTHER = Scope("nginx-prod", "products", Operation.BLOCK_ENDPOINT)
PROXY = ConnectorManifest("proxy-prod", (READ, BLOCK))
NGINX = ConnectorManifest("nginx-prod", (OTHER,))


class RegistryTest(unittest.TestCase):
    def test_empty_registry_denies_configured_grant(self):
        registry = ConnectorRegistry()
        self.assertEqual(registry.availability(BLOCK), Availability.NOT_CONFIGURED)
        self.assertEqual(registry.gateway({BLOCK: Mode.AUTONOMOUS}).evaluate(BLOCK),
                         Decision.UNAVAILABLE)

    def test_manifest_without_observation_is_unknown(self):
        registry = ConnectorRegistry([PROXY])
        self.assertEqual(registry.availability(BLOCK), Availability.UNKNOWN)
        self.assertEqual(registry.gateway({BLOCK: Mode.AUTONOMOUS}).evaluate(BLOCK),
                         Decision.UNAVAILABLE)

    def test_unavailable_capability_cannot_pass_policy(self):
        registry = ConnectorRegistry([PROXY], observations={BLOCK: Availability.UNAVAILABLE})
        self.assertEqual(registry.gateway({BLOCK: Mode.AUTONOMOUS}).evaluate(BLOCK),
                         Decision.UNAVAILABLE)

    def test_available_capability_still_requires_exact_grant(self):
        registry = ConnectorRegistry([PROXY], observations={BLOCK: Availability.AVAILABLE})
        self.assertEqual(registry.gateway().evaluate(BLOCK), Decision.NOT_PERMITTED)
        self.assertEqual(registry.gateway({BLOCK: Mode.READ_ONLY}).evaluate(BLOCK),
                         Decision.READ_ONLY)
        self.assertEqual(registry.gateway({BLOCK: Mode.SUPERVISED}).evaluate(BLOCK),
                         Decision.APPROVAL_REQUIRED)
        self.assertEqual(registry.gateway({BLOCK: Mode.AUTONOMOUS}).evaluate(BLOCK),
                         Decision.ALLOWED_BY_POLICY)

    def test_availability_is_per_scope_not_per_connector(self):
        registry = ConnectorRegistry([PROXY, NGINX],
                                     observations={READ: Availability.AVAILABLE})
        gateway = registry.gateway({scope: Mode.AUTONOMOUS for scope in (READ, BLOCK, OTHER)})
        self.assertEqual(gateway.evaluate(READ), Decision.ALLOWED_BY_POLICY)
        self.assertEqual(gateway.evaluate(BLOCK), Decision.UNAVAILABLE)
        self.assertEqual(gateway.evaluate(OTHER), Decision.UNAVAILABLE)

    def test_inventory_is_deterministic_and_has_only_typed_metadata(self):
        registry = ConnectorRegistry([PROXY, NGINX],
                                     observations={BLOCK: Availability.UNAVAILABLE})
        self.assertEqual(registry.manifests(), (NGINX, PROXY))
        self.assertEqual([(c.scope, c.availability) for c in registry.inventory()],
                         [(OTHER, Availability.UNKNOWN), (BLOCK, Availability.UNAVAILABLE),
                          (READ, Availability.UNKNOWN)])

    def test_registry_copies_configuration_and_observations(self):
        scopes = [BLOCK]
        manifest = ConnectorManifest("proxy-prod", scopes)
        manifests = [manifest]
        observations = {BLOCK: Availability.UNAVAILABLE}
        registry = ConnectorRegistry(manifests, observations=observations)
        scopes.append(READ)
        manifests.append(NGINX)
        observations[BLOCK] = Availability.AVAILABLE
        self.assertEqual(registry.availability(BLOCK), Availability.UNAVAILABLE)
        self.assertEqual(registry.availability(READ), Availability.NOT_CONFIGURED)
        self.assertEqual(registry.availability(OTHER), Availability.NOT_CONFIGURED)

    def test_reject_duplicate_connector_and_scope(self):
        with self.assertRaises(ValueError):
            ConnectorRegistry([PROXY, PROXY])
        with self.assertRaises(ValueError):
            ConnectorManifest("proxy-prod", (BLOCK, BLOCK))

    def test_connector_manifest_cannot_claim_another_connector_scope(self):
        with self.assertRaises(ValueError):
            ConnectorManifest("proxy-prod", (OTHER,))

    def test_reject_unknown_or_forged_observations(self):
        with self.assertRaises(ValueError):
            ConnectorRegistry([PROXY], observations={OTHER: Availability.AVAILABLE})
        with self.assertRaises(ValueError):
            ConnectorRegistry([PROXY], observations={BLOCK: "available"})
        with self.assertRaises(ValueError):
            ConnectorRegistry([PROXY], observations={BLOCK: Availability.NOT_CONFIGURED})

    def test_reject_raw_manifest_and_non_opaque_connector_id(self):
        with self.assertRaises(ValueError):
            ConnectorRegistry([{"connector": "proxy-prod", "password": "example"}])
        with self.assertRaises(ValueError):
            ConnectorManifest("https://example.test", ())
        self.assertEqual(ConnectorRegistry().availability("anything"), Availability.NOT_CONFIGURED)


if __name__ == "__main__":
    unittest.main()
