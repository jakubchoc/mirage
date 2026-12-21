# Passive internal error disclosure verification

The optional ErrorDisclosureCheck evaluates a typed observation from a trusted
capture adapter. Confirmation requires independently established server diagnostic
origin, client visibility and internal diagnostic content, bound to the exact
candidate. Missing or mismatched observations return no evidence; ambiguous
observations remain inconclusive. No raw text, network probes or model outputs
are consumed. A negative observation does not establish absence of vulnerability.

This is a deterministic check contract, not an automatic stack trace detector.
The capture adapter must independently establish the flags and source freshness,
exclude reflected attacker text and decoys, and verify that the response was
actually delivered to an unauthorized client. No such adapter is implemented
or registered by default. A confirmed result is not authorization for mitigation.
Public source and prompts are not security secrets; trusted capture provenance
and deployment isolation are required. No live engine integration is included.
