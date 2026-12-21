# Response capture metadata

The optional process-local capture store accepts only typed origin, status and
operator-defined resource ID from trusted proxy code. Upstream lookup excludes
decoys and proxy errors and requires an exact resource match. Capacity and TTL
are bounded; contended writes are dropped rather than waiting on the lock.
No raw body, headers, cookies or model input are stored.

This is a storage primitive, not live proxy integration. Origin is asserted by
trusted callers, not authenticated by this module. The proxy must assign origin
from control flow, never HTTP headers, and separately establish delivery,
incident binding, diagnostic provenance and authorization context. Upstream
origin alone does not distinguish reflected attacker text from genuine errors.
No evidence confirmation or mitigation follows from a capture. Expiry is lazy;
cleanup scans the bounded store and has not been performance benchmarked.
