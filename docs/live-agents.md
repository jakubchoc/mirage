# Live advisory agents

Run `python -m mirage watch traffic.jsonl --adaptive-agents` to opt in.
A background consumer ticks every five seconds, correlates rolling detections,
admits confidently hostile candidates with fresh events, and submits versioned
contexts to the bounded shared worker pool. No HTTP request waits for AI.
Contexts retire when no longer eligible. Repeated snapshots do not refresh
idle time. Capacity refusals can lose observations; no durable queue exists.
Results are in-process advisory metadata only, not displayed in the console.
The existing legacy analyst and response behavior remain unchanged.
The new analyst accepts literal loopback model destinations only in this CLI;
other destinations fall back to deterministic advice. No new credentials,
verification, mitigation or action permissions are introduced.
Running model calls cannot be interrupted by shutdown. No performance benchmark.
