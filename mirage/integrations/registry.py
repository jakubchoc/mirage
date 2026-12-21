"""Credential-free inventory of operator-configured connector capabilities.

The registry is a snapshot of trusted local configuration and observations.
It does not contact a remote service, accept arbitrary connector metadata,
discover network destinations, load plugins, or expose an execution interface.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum

from ..actions.gateway import ActionGateway, Mode, Scope, validate_id


class Availability(Enum):
    NOT_CONFIGURED = "not_configured"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"
    AVAILABLE = "available"


@dataclass(frozen=True)
class ConnectorManifest:
    """One configured connector instance and its exact supported scopes.

    Only opaque, non-secret IDs belong here. Connection addresses and
    credentials must remain in a separate trusted adapter configuration.
    """

    connector: str
    scopes: tuple[Scope, ...]

    def __post_init__(self) -> None:
        validate_id(self.connector)
        scopes = tuple(self.scopes)
        if any(type(scope) is not Scope or scope.connector != self.connector
               for scope in scopes):
            raise ValueError("manifest scope does not belong to connector")
        if len(set(scopes)) != len(scopes):
            raise ValueError("duplicate manifest scope")
        object.__setattr__(self, "scopes", scopes)


@dataclass(frozen=True)
class Capability:
    scope: Scope
    availability: Availability


class ConnectorRegistry:
    """Inventory separate from authorization and from remote credentials.

    Only the trusted control plane constructs this snapshot. Observations must
    originate in connector-specific diagnostics, never the agent or traffic.
    The initial version does not implement these probes: an absent observation
    deliberately remains unknown, even when the scope is configured.
    """

    def __init__(
        self,
        manifests: Iterable[ConnectorManifest] = (),
        *,
        observations: Mapping[Scope, Availability] | None = None,
    ):
        connectors: dict[str, ConnectorManifest] = {}
        configured: set[Scope] = set()
        for manifest in manifests:
            if type(manifest) is not ConnectorManifest:
                raise ValueError("invalid connector manifest")
            if manifest.connector in connectors:
                raise ValueError("duplicate connector ID")
            connectors[manifest.connector] = manifest
            configured.update(manifest.scopes)

        states = dict(observations) if observations is not None else {}
        for scope, state in states.items():
            if type(scope) is not Scope or scope not in configured:
                raise ValueError("observation outside configured scopes")
            if type(state) is not Availability or state is Availability.NOT_CONFIGURED:
                raise ValueError("invalid availability observation")

        self._manifests = tuple(connectors[key] for key in sorted(connectors))
        self._configured = frozenset(configured)
        self._states = states

    def manifests(self) -> tuple[ConnectorManifest, ...]:
        """Safe inventory for the control plane; no secrets or raw diagnostics."""
        return self._manifests

    def availability(self, scope: Scope) -> Availability:
        if type(scope) is not Scope or scope not in self._configured:
            return Availability.NOT_CONFIGURED
        return self._states.get(scope, Availability.UNKNOWN)

    def inventory(self) -> tuple[Capability, ...]:
        """Deterministic, credential-free view for a future operator console."""
        scopes = sorted(self._configured, key=lambda s: (s.connector, s.resource,
                                                         s.operation.value))
        return tuple(Capability(scope, self.availability(scope)) for scope in scopes)

    def gateway(self, grants: Mapping[Scope, Mode] | None = None) -> ActionGateway:
        """Policy evaluation only: unknown or unavailable scopes cannot pass.

        Positive observations are not durable execution authorization. Future
        execution must re-check current policy, adapter permissions and evidence
        before making any change.
        """
        available = (scope for scope in self._configured
                     if self.availability(scope) is Availability.AVAILABLE)
        return ActionGateway(grants, capabilities=available)
