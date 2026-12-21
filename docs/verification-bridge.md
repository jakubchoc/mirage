# Advisory verification bridge

Trusted background callers may pass a current coordinator advisory result to
VerificationBridge. Only SEEK_VERIFICATION triggers a check; the resource and
check are fixed by trusted configuration. One attempt per context version is
allowed, including failures. Results are returned only if the context remains
current after verification. A stale record may remain in the expiring registry;
consumers must revalidate context and evidence freshness before use.

This is not registered in the CLI by default. Callbacks need independent
provenance, deadlines and a bounded scheduling policy; use a single background
consumer, never the HTTP path. No actual diagnostic capture adapter, automatic
mitigation, durable audit or action authorization is introduced. Model advice
is not evidence, and no confidence threshold can replace verification.
