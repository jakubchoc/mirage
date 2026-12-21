# Adaptive defense agents: lifecycle before execution

Each active candidate incident can have a dedicated logical agent context. An
agent is not a Claude Code agent, a dedicated model instance, an OS process,
or a per-attacker thread. The context records a generated ID, stable incident
ID, fixed-size snapshot of the latest behavioral fingerprint, and monotonic
lifetime metadata. Matching fingerprints are not proof of a shared identity.

The existing `mirage.llm.Llm` supplies an optional OpenAI-compatible chat
backend. Future workers can share a locally hosted model or an operator-chosen
hosted endpoint; analysis and independent verification can use separate
backends. Deterministic behavior remains available without an LLM. No model is
loaded or invoked by this lifecycle module, and no new provider dependency,
subprocess or external service is introduced.

## Admission

The trusted detection control plane must supply a stable, opaque incident ID
and a confidently hostile verdict. Existing rolling-window labels (e.g.
`actor 01`) can change as the window is recomputed; they must never be treated
as durable IDs. Raw IP addresses, model suggestions and fingerprint similarity
alone must not allocate or merge agent contexts. Stable correlation and
integration with the live engine are separate future work.

The default maximum is 128 active contexts, with a 15-minute idle expiry.
These are configurable constructor values, not measured capacity estimates.
The manager is thread-safe, stores only a bounded fingerprint vector, and
does not evict an active agent to make room for a new one. At capacity, it
explicitly refuses admission; detection and operator alerts must continue
independently. Reads and marginal detections do not extend lifetimes.
The caller must supply fresh observations, not repeatedly refresh the same
historical detection. A scheduler must call expiry during idle periods.
Restart discards contexts; persistent history and multi-instance coordination
are not implemented.

## Before enabling model work

Use a bounded shared worker pool, per-incident single-flight, deadlines,
request/token/cost budgets, retry limits, and rate-limited admission. Isolate
context data and avoid copying credentials, raw sensitive requests, or
untrusted instructions into prompts. Hosted analysis must be explicitly opted
into by the operator with suitable data minimization. A local model reduces
external data exposure only when its deployment and egress are controlled.

Model outputs remain untrusted recommendations; the deterministic detection
floor, independent verification, authorization gateway and approval checks
must remain outside the agent. Do not mount connector credentials into its
runtime. This lifecycle PR neither creates executable jobs nor changes existing
MIRAGE behavior.
