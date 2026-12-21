"""Determine whether a proposed defensive action is within operator policy.

This is a policy-only gateway: it never invokes a connector or grants execution.
Only the trusted control plane may configure grants and connector capabilities.
An agent can propose a scope, but cannot expand its own policy.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum


class Mode(Enum):
    DISABLED = "disabled"
    READ_ONLY = "read_only"
    SUPERVISED = "supervised"
    AUTONOMOUS = "autonomous"


class Operation(Enum):
    READ_STATUS = "read_status"
    BLOCK_ENDPOINT = "block_endpoint"
    ISOLATE_SERVICE = "isolate_service"
    CREATE_FIX_PR = "create_fix_pr"


class Decision(Enum):
    NOT_PERMITTED = "not_permitted"
    READ_ONLY = "read_only"
    UNAVAILABLE = "unavailable"
    APPROVAL_REQUIRED = "approval_required"
    ALLOWED_BY_POLICY = "allowed_by_policy"


# Opaque operator-defined IDs, not URLs, commands, SQL, or glob patterns.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def validate_id(value: str) -> None:
    """Validate an opaque ID; it must never be treated as a destination."""
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ValueError("connector and resource must be configured IDs")


@dataclass(frozen=True)
class Scope:
    """One exact connector instance, managed resource and operation.

    Future connectors must resolve these IDs through a trusted resource registry,
    not interpret them as commands or destinations supplied by an agent.
    """
    connector: str
    resource: str
    operation: Operation

    def __post_init__(self) -> None:
        validate_id(self.connector)
        validate_id(self.resource)
        if type(self.operation) is not Operation:
            raise ValueError("unknown defensive operation")


class ActionGateway:
    """Immutable snapshot of operator grants and configured capabilities.

    Absence of either an exact grant or a capability prevents an action. A
    positive policy decision is NOT proof of permissions at the remote system,
    incident confirmation, human approval, or successful mitigation.
    """

    def __init__(
        self,
        grants: Mapping[Scope, Mode] | None = None,
        *,
        capabilities: Iterable[Scope] = (),
    ):
        self._grants = dict(grants) if grants is not None else {}
        self._capabilities = frozenset(capabilities)
        if any(type(scope) is not Scope or type(mode) is not Mode
               for scope, mode in self._grants.items()):
            raise ValueError("invalid action grant")
        if any(type(scope) is not Scope for scope in self._capabilities):
            raise ValueError("invalid connector capability")

    def evaluate(self, scope: Scope) -> Decision:
        """Check configuration only; never execute or record a mitigation."""
        if type(scope) is not Scope:
            return Decision.NOT_PERMITTED
        mode = self._grants.get(scope, Mode.DISABLED)
        if mode is Mode.DISABLED:
            return Decision.NOT_PERMITTED

        read = scope.operation is Operation.READ_STATUS
        if mode is Mode.READ_ONLY and not read:
            return Decision.READ_ONLY
        if scope not in self._capabilities:
            return Decision.UNAVAILABLE

        if not read:
            # Service-wide isolation has a wider blast radius than one scoped
            # endpoint. Require a human even in autonomous mode for now.
            if mode is Mode.SUPERVISED or scope.operation is Operation.ISOLATE_SERVICE:
                return Decision.APPROVAL_REQUIRED
        return Decision.ALLOWED_BY_POLICY
