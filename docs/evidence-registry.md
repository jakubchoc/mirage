# Evidence registry

Trusted control-plane callers can record results only through a configured IndependentVerifier. Records bind the exact candidate and check identifier, with a generated reference and monotonic verification start time. Default capacity is 1024 and TTL 300 seconds; full registries refuse new records. Expired records cannot be retrieved. No raw payloads or credentials are required.

This is process-local working storage, not a durable audit log. Check identifiers are not authenticated provenance. The TTL bounds registry residence, not the age of underlying evidence. Callers must validate source freshness, current incident revision and policy independently. No actual passive check, process isolation, callback deadline, live integration or action execution is implemented. Only trusted code may access the registry. Repeated verification is not rate-limited by this module.
