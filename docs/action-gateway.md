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

## Connector inventory

A connector manifest declares only a configured instance ID and exact supported
scopes. The registry tracks status per scope: not configured, unknown,
unavailable, or available. Missing observations remain unknown. Only an
explicit available observation makes a scope eligible for the separate
authorization policy; an available connector never grants permission itself.

The registry has no credential fields and performs no network calls. Its schema
accepts only typed scopes and availability states, not arbitrary metadata or raw
diagnostic responses. Operators must use non-secret IDs; syntax validation cannot
detect a credential accidentally used as an ID.
Real availability probes and their freshness checks are future work. The
registry snapshot must never be used as evidence that an action succeeded or
that downstream permissions are still valid.

Before adding adapters, keep secrets out of manifests, prompts, model output,
UI, audit records, exceptions, and request logs. Use separate connector service
identities with minimal privileges, inject credentials through trusted runtime
configuration or a secret manager, support revocation and rotation, and restrict
network access to explicitly configured resources. No agent may install a
connector, change a grant, choose an arbitrary destination or obtain credentials.
The gateway and registry alone cannot guarantee credential security: these
requirements must be enforced and tested in each real adapter before use.

## Private credential files (optional adapter-side provider)

`FileCredentials` is an initial read-only provider for trusted adapters on
POSIX. It takes an absolute operator-configured private directory and a mapping
from exact scopes to opaque file IDs. The directory and regular credential
files must be owned by the connector process's effective user, with no group
or other permission bits. Symlinks at the directory or file entry, multiply
linked files, non-regular files, oversized files and missing bindings are
rejected. The operator must also secure the directory's ancestors. Shared file
IDs across connector instances are rejected. The provider does not read
environment variables or scan for secrets.

Provision files outside the repository and outside logs, with owner-only
permissions before writing the credential. For rotation, atomically replace
the file with another private file; removal prevents subsequent loads. Remote
revocation is a separate operator/issuer action. File contents are read as
bytes without trimming, and failure messages omit file paths and contents.
No cached secret is retained by the provider. Default Docker secret mounts or
Windows ACLs are not assumed to satisfy these checks: use a compatible private
mount on POSIX or a future platform-specific provider.

Do not expose the provider to the AI or UI. A redacted wrapper reduces accidental
string-formatting disclosure but is not encryption or a sandbox: trusted
transport code can extract bytes and arbitrary in-process code can access them.
Do not enable real connectors without separate least-privilege process/service
isolation, controlled egress, live authorization checks, and redaction of
transport diagnostics. This PR does not provision secrets, implement a vault,
change the existing per-install watermark key, or enable any live connector.

## Single-use infrastructure approvals

The internal action approval ledger associates an opaque request ID with one
incident, exact scope, and SHA-256 digest of a complete validated canonical
action plan. It stores no plan body or credentials. The trusted control plane
must compute this digest from all effect-bearing parameters and resource
configuration shown to the operator, and from the exact immutable plan at
dispatch. A digest supplied by an agent is not a trusted approval binding.

A request is pending until explicitly approved by the operator path. It expires
after five minutes by default (maximum one hour), measured from creation using
a monotonic clock.
Repeated pending requests for the same intent do not renew expiry. Decline,
revocation, expiry and consumption prevent reuse. A lock makes consumption
single-use within the process, and the gateway must still require approval
under current policy. A rejected current policy invalidates the approval.
The ledger is memory-bounded and a restart discards all outstanding approvals;
distributed or persistent execution is not supported.

This is not authentication or an execution mechanism. Approval IDs are lookup
keys, not bearer tokens. Only an authenticated, authorized operator endpoint
(with CSRF protection where applicable) may invoke decisions or revocations;
the agent must not have access to those methods. That endpoint, action-specific
plan validation, audit records, incident evidence checks, execution-time policy
freshness and coordination with the actual dispatcher remain prerequisites.
The existing deception approval flow is unchanged. No infrastructure action
is executed or marked mitigated by this ledger.
