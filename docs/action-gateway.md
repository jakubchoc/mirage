# Adaptive defense: the action authorization boundary

The existing responder controls MIRAGE's own deception surface. The next phase
adds optional infrastructure connectors without handing an AI agent root access,
remote credentials, a shell, or an arbitrary SQL execution tool.

## Policy

An operator configures a grant for one exact connector instance, resource ID
and operation. A configured connector must also explicitly advertise that same
capability. Missing grants are denied; missing capabilities are unavailable.
IDs refer to operator-managed resources, not agent-supplied network destinations.

| Mode | Status reads | Changes |
| --- | --- | --- |
| Disabled (default) | Denied | Denied |
| Read only | Policy eligible | Denied |
| Supervised | Policy eligible | Await operator approval |
| Autonomous | Policy eligible | Policy eligible within exact grant |

Service-wide isolation always requires operator approval in this initial policy.
A grant does not imply the downstream service has granted real credentials.

The gateway returns a policy decision, not an execution result. It never invokes
a connector. It cannot mark a vulnerability as mitigated. Existing response
modes and behavior are unchanged.

## Before enabling execution

Further PRs must introduce trusted capability discovery and resource resolution,
independent incident evidence and verification, action-specific parameter
validation, authenticated approvals bound to the exact action and incident,
execution-time policy rechecks, bounded actions, audit records, verification of
the effect, and rollback where supported. The existing deterministic safety
floor must not be bypassed. Credentials belong to narrowly scoped connector
identities, not the model or the model's prompts.

If direct mitigation is unavailable, the orchestrator can consider other
explicitly authorized connectors, or report the incident as unmitigated and
notify the operator. The first release intentionally does not implement these
runtime integrations or change the current UI.
