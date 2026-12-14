"""Generate the believable content served at a decoy path (invariant 3).

A decoy is only convincing if what sits behind it looks like the defended app's
own output. This module mints that body from the learned app context — with an
LLM when one is configured, deterministically otherwise — and it is the AI layer
pillar 3 powers.

Whichever path produces the text, two guarantees hold:
  - the keyed token is always present, or attribution would break (a generated
    body that drops it is repaired, not served),
  - the embedded credentials and URL point only at a placeholder host under the
    reserved `.invalid` TLD, never at anything real, until the operator wires a
    genuine fake service at delivery time.

The bait is designed to be *used*, not merely opened: a credential pair and an
"internal" URL, both carrying the token, so that when the attacker tries them —
typically from a real machine, outside his opsec bubble — he reveals his origin
and tags himself as the original actor.
"""
from __future__ import annotations

import json
import os

from .appmodel import AppModel
from .decoy import Decoy

ENV_DECOY_HOST = "MIRAGE_DECOY_HOST"
_DEFAULT_HOST = "decoy.invalid"  # RFC 2606 reserved — never resolves to a real host
_MAX_BODY_CHARS = 4000


def body_for(app: AppModel, decoy: Decoy, llm=None) -> str:
    """Return the decoy's response body, LLM-generated when available."""
    bait = _bait(app, decoy)
    if llm is not None:
        generated = llm.complete(_SYSTEM, _prompt(app, decoy, bait))
        body = _sanitize(generated, decoy.token, bait)
        if body is not None:
            return body
    return _fallback(decoy, bait)


class _Bait:
    def __init__(self, app: AppModel, decoy: Decoy, host: str):
        self.username = f"svc_{(app.vocabulary[0][0] if app.vocabulary else 'app')}"
        self.password = decoy.token
        self.url = f"https://{decoy.token}.{host}/internal"


def _bait(app: AppModel, decoy: Decoy) -> _Bait:
    return _Bait(app, decoy, os.environ.get(ENV_DECOY_HOST, _DEFAULT_HOST))


_SYSTEM = (
    "You forge believable decoy files for a defensive deception system. "
    "Given an application's style, output ONLY the raw file content that would "
    "plausibly sit at the given path — no explanation, no code fences. It must "
    "read like a real internal artifact of that app and must embed, verbatim, "
    "the credentials and URL you are given."
)


def _prompt(app: AppModel, decoy: Decoy, bait: _Bait) -> str:
    return (
        f"App naming convention: {app.naming}\n"
        f"App stack: {', '.join(app.stack_hints) or 'unknown'}\n"
        f"Real endpoints: {', '.join(app.known_paths) or 'unknown'}\n"
        f"Decoy path to fill: {decoy.path}\n"
        f"Embed these verbatim — username {bait.username}, password {bait.password}, "
        f"internal URL {bait.url}\n"
        "Output the file content only."
    )


def _sanitize(generated: str | None, token: str, bait: _Bait) -> str | None:
    if not generated:
        return None
    body = generated.strip().strip("`").strip()
    body = body[:_MAX_BODY_CHARS]
    if token not in body:
        body += f"\n# internal access: {bait.url}\n"
    return body or None


def _fallback(decoy: Decoy, bait: _Bait) -> str:
    if decoy.path.endswith(".json"):
        return json.dumps({
            "service_account": bait.username,
            "secret": bait.password,
            "internal_url": bait.url,
        }, indent=2)
    return (
        f"# service configuration\n"
        f"SERVICE_USER={bait.username}\n"
        f"SERVICE_SECRET={bait.password}\n"
        f"INTERNAL_URL={bait.url}\n"
    )
