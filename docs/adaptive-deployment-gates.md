# Adaptive defense deployment gates

Do not enable autonomous infrastructure actions in production on the basis of
these components alone. The simulator does not execute actions. A path closed
at the edge (`mirage close`, see the README) is refused under every spelling of
that path the edge can read (`mirage/paths.py`), but that does not establish
containment of upstream aliases or alternate routing: a different path that
reaches the same handler (a rewrite rule, `/api/orders.json`, a versioned copy)
stays open until it is closed too.

Required before release:
- Run the full suite on a clean combined branch and review all stacked changes.
- Establish trusted diagnostic provenance, delivery and incident binding.
- Wire verification with bounded scheduling and deadlines.
- Bind authenticated approvals to resolved immutable execution parameters.
- Implement isolated connectors with least privilege and revocation.
- Verify actual HTTP effects and rollback independently.
- Provide authenticated dashboard views and durable audit.
- Test concurrency, restart, expiry, availability and upstream routing.
- Keep external writes disabled until explicitly configured and validated.

No claim of production readiness or verified mitigation follows from local
state, model confidence or a successful dry run.
