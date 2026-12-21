# Response capture metadata

Response capture is opt-in. Set an opaque, operator-defined resource ID:

```bash
python -m mirage edge --upstream http://127.0.0.1:8099 --capture-resource app
```

Without this flag, no response capture store is allocated. The store is
separate from the existing request log; this option does not change or sanitize
that log. The proxy assigns origin from its own forwarding and deception
paths, not request or response headers. A forwarded response with a matching
effective URL is eligible for upstream lookup. Proxy-generated errors, caught
requests and responses modified by MIRAGE's deception are excluded; a different
or missing effective URL is not attributed to the configured resource.

Capture records contain only a generated reference, opaque resource ID,
origin, HTTP status and monotonic timestamp. No raw body, path, headers,
cookies, IP, credentials or model input are stored by this component. Nothing
is added to the HTTP response or existing log. Storage is process-local,
with a default capacity of 1024 and TTL of 300 seconds. A full or contended
store drops new captures instead of delaying for space or a lock. Expiry is
lazy; the monotonic insertion order allows inspection of only the expired
prefix. Capture exceptions do not change HTTP response handling. There is no
LLM, probe, or verifier call in the request path.

Trusted in-process code can read `edge.response_capture.snapshot()` (when enabled)
and perform exact-resource, upstream-only lookup. There is no UI, external API,
or durable retention for these records yet. Collection is before HTTP delivery,
so a record does not establish client receipt.

Origin describes the forwarding path and effective URL, not authenticated
diagnostic provenance. The existing HTTP transport's redirects/proxies are
unchanged; matching the final URL does not establish the entire redirect chain
or exclude reflected attacker text. Future integration must independently bind
observations to the incident, verify actual client visibility and diagnostic
origin, and check authorization context. No evidence confirmation or mitigation
follows from capture, even for an HTTP 500. Source code is public; no security
claim relies on hiding the capture rules. Performance has not been benchmarked.
