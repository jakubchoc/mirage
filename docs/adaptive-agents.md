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

## Shared analysis worker pool

The optional internal `AnalysisPool` accepts a single trusted analysis callback.
By default it allows four workers, 32 additional outstanding jobs and a
60-second maximum queue age. A bounded reservation covers running and queued
jobs even though the underlying executor has an unbounded internal queue.
Submission is nonblocking and reports busy, capacity, stale context or shutdown
explicitly; duplicate submissions for the same incident are refused, including
when a replacement context exists while an older job is still running.

At dequeue, the pool checks the current context generation and queue age.
After analysis it discards results if that immutable context has changed,
expired or been closed. The returned context identifies the evaluated snapshot,
but consumers must still check freshness. Failed callbacks are reported without
raw exception details, and there are no automatic retries. Shutdown refuses
new submissions, cancels queued work and optionally waits for in-flight calls.

This is a FIFO scheduling primitive, not a fully integrated model client.
Python threads cannot be forcibly terminated safely, so a running callback
must have its own bounded I/O and processing deadlines; timing out while waiting
for a result does not cancel the underlying work. Prioritization, per-incident
cooldowns, token/request budgets, output-size limits, cancellation-aware model
transports, stable correlation and live engine wiring remain future work.
The caller must avoid retaining unlimited result handles. No model/API key is
configured by or passed to this pool, and no credentials or action tools should
be exposed through the analysis callback.

## Stable candidate correlation

The engine now assigns a monotonically increasing, process-local event ID at
ingestion, replacing any similarly named field from the log. This metadata is
carried through segmentation without changing the behavioral feature vector or
the existing actor display labels.

The opt-in `Engine.correlated_detections()` method returns opaque incident IDs,
the number of newly ingested events per candidate, and retired IDs. It
reconciles consecutive rolling-window partitions by actual shared event IDs.
An unchanged event set (even one event) keeps its ID. A changed set requires
one-to-one overlap, at least two common events and at least half of each set
in common. A split, merge, disappearance or weak overlap retires the old
context rather than inheriting ambiguous history. The overlap thresholds are
conservative initial heuristics, not empirically validated identity guarantees.

Repeated reads of the same snapshot do not count as fresh activity, and
out-of-order or overlapping partitions are rejected. Only the previous
partition is held, bounded by the engine window size; request content is not
retained by the tracker. Use a single orchestration consumer for this method:
fresh-event and retirement notifications are incremental, not a durable queue
or UI refresh API. The existing detection/response path is unchanged.

This tracks continuity of observed candidate clusters, not attackers across
arbitrary new sessions or changes of IP. If the underlying segmentation
misgroups two unseen actors, shared events cannot repair that mistake.
Replaying a log or restarting an engine creates new local event IDs; historical
replay must be distinguished from actual new traffic before scheduling online
analysis. Cross-process continuity, event deduplication at the ingestion source,
stable archival IDs and wiring to AgentManager remain future work.

## Bounded per-context memory

Each active agent now owns an immutable memory snapshot with three separate
lanes: recent structured observations (32 by default), latest finding
references (16), and latest action references (16). Limits can be configured
from 1 to 128 per lane. Heavy observation traffic cannot evict finding/action
references merely by filling the observation lane. Each lane still evicts its
own oldest entry at capacity; this is working context, not an audit or evidence
archive. Finding and action references report states from future authoritative
registries; neither a confirmed finding reference nor an effect-verified action
reference is itself evidence, permission or proof of mitigation.

Only typed numeric observation metadata, enums and opaque non-secret reference
IDs are stored. No payloads, headers, arbitrary model text, prompts or
credentials are needed. Operators must not use a secret as a reference ID;
syntax validation cannot detect that mistake. Repeated or out-of-order
observation revisions are ignored. The manager changes an immutable snapshot
only if the submitted expected context still matches, including a monotonically
increasing version to prevent stale writes even if the contents return to an
earlier value. Memory writes do not extend the idle lifetime. Context expiry,
finish or restart discards memory; replacement contexts do not inherit it.

Memory ingestion is an internal trusted-control-plane API, not an agent tool.
The orchestrator must supply fresh observations, independently confirmed
findings and actually verified action states; the model must not be allowed to
assert those states directly. Durable evidence storage, validated model-output
parsing, prompt construction, token budgeting and live orchestration remain
future work. The memory can be used without any model backend.

## Bounded model analysis

`AgentAnalyst.analyze` is an optional callback for the shared worker pool.
It accepts the existing operator-configured `Llm` backend, or works without a
model through a conservative deterministic fallback. Use one shared
`AnalysisBudget` for all agent calls to the same backend. Defaults are 30
calls and 100,000 budget units per 60-second fixed window. A unit here is a
UTF-8 prompt byte or a requested output token, not a measured model token,
a rate-limit provider guarantee or a monetary cap. Reservation is atomic and
failures consume the reservation to prevent unbounded retries. Fixed windows
can burst across a boundary; restart resets these process-local counters.

The prompt includes only fingerprint numbers, observation counts and scores,
and aggregated finding/action states. It excludes opaque reference IDs,
raw requests, headers, payloads, credentials and free-form prior model output.
Default limits are 8192 UTF-8 prompt bytes and 512 requested output tokens
(or the configured backend's smaller maximum). Oversized context is refused
rather than silently truncated. The model may return only a two-field JSON
recommendation/confidence enum object; duplicate fields, unknown fields,
malformed or oversized output are rejected. No model result can authorize
a change or establish that a vulnerability exists.

For this new path only, the default destination policy allows literal
loopback HTTP/HTTPS addresses (e.g. `127.0.0.1` or `::1`). Remote HTTPS
requires explicit trusted configuration via `allow_remote=True`; remote
HTTP, URL userinfo, query strings and fragments are rejected. Docker bridges
or other non-loopback local networks need an explicitly permitted HTTPS
endpoint. The bounded transport disables redirects and environment proxies,
uses a 30-second socket timeout and rejects responses larger than 64 KiB.
The API key is omitted from ordinary LLM object representations. Credentials
and egress must still be protected by deployment controls; a socket timeout
does not guarantee an end-to-end deadline, and a backend may ignore its
requested token cap. Provider token accounting and hard cost/egress controls
must be implemented separately.

The existing legacy LLM callers keep their original transport behavior; this
PR does not claim to secure all of them. No live engine wiring, model credentials,
provider-specific API validation or external calls are added to the test suite.

## Independent evidence verification

The experimental IndependentVerifier dispatches only operator-registered exact
resource/check pairs. Evidence must match the candidate incident, context,
revision, resource and check. Missing checks, malformed results and callback
failures return no evidence. Confirmed, rejected and inconclusive outcomes
are distinct. Model agreement is not evidence.

This is a contract for trusted read-only check implementations, not a live
vulnerability scanner or proof of independence. No checks are registered by
default. The caller must enforce callback isolation, deadlines, evidence
provenance and current context freshness before using results. Evidence
references are not durable records or authorization. The action gateway and
approval checks remain separate. No model may register checks or submit
trusted evidence directly.
