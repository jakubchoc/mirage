# Evidence-bound mitigation proposals

Trusted rules map exact resource/check pairs to endpoint blocking or fix PR
scopes. Only current confirmed registry evidence produces proposals. The policy
snapshot is informational, including denied decisions. No execution, approval,
credentials, rollback or effect verification is implemented. Resource IDs must
be configured at the actual affected endpoint granularity; service evidence
must not be mapped to an arbitrary endpoint. The planner cannot establish that
provenance itself. Consumers must revalidate evidence, context and policy at
execution time. No default rules or live integration are provided.
