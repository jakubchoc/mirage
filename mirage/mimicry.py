"""Generate the believable content served at a decoy path (invariant 3).

A decoy is only convincing if what sits behind it looks like the defended app's
own output. This module mints that body from the learned app context — with an
LLM when one is configured, deterministically otherwise — and it is the AI layer
pillar 3 powers.

What a model is told to write it is deliberately little: the naming convention,
the stack, and a file name from a fixed list. The app's real paths stay here (they
name the site, and may carry a token or an address), and so does the bait — the
model writes around placeholders that are filled in after it has answered, so the
per-actor token is never sent anywhere.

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
from typing import TYPE_CHECKING

from .appmodel import NAMINGS, STACK_NAMES, AppModel
from .decoy import LURE_LEAVES, Decoy

if TYPE_CHECKING:
    from .incident import Incident

ENV_DECOY_HOST = "MIRAGE_DECOY_HOST"
_DEFAULT_HOST = "decoy.invalid"  # RFC 2606 reserved — never resolves to a real host
_MAX_BODY_CHARS = 4000

# The model writes around these; the real values are put in here, after it has
# answered. So the per-actor token — the thing that makes a touch attributable —
# is never sent to a model.
_USER, _SECRET, _URL = "{{SERVICE_USER}}", "{{SERVICE_SECRET}}", "{{INTERNAL_URL}}"
_EXTENSIONS = (".json", ".php")


def body_for(app: AppModel, decoy: Decoy, llm=None) -> str:
    """Return the decoy's response body, LLM-generated when available."""
    bait = _bait(app, decoy)
    if llm is not None:
        body = _fill(llm.complete(_SYSTEM, _prompt(app, decoy)), bait)
        if body is not None:
            return body
    return _fallback(decoy, bait)


def previews_for(app: AppModel, incidents: list[Incident], llm=None) -> dict[str, tuple[str, str]]:
    """Map each actor that has a decoy to its (path, body) — for the console preview.
    Deterministic by default (llm=None): instant and safe to compute off the request path."""
    previews = {}
    for incident in incidents:
        decoy = incident.response.decoy if incident.response is not None else None
        if decoy is not None:
            previews[incident.detection.actor] = (decoy.path, body_for(app, decoy, llm))
    return previews


class _Bait:
    def __init__(self, app: AppModel, decoy: Decoy, host: str):
        self.username = f"svc_{(app.vocabulary[0][0] if app.vocabulary else 'app')}"
        self.password = decoy.token
        self.url = f"https://{decoy.token}.{host}/internal"


def _bait(app: AppModel, decoy: Decoy) -> _Bait:
    return _Bait(app, decoy, os.environ.get(ENV_DECOY_HOST, _DEFAULT_HOST))


_SYSTEM = (
    "You forge believable decoy files for a defensive deception system. "
    "Given an application's style and the name of a file, output ONLY the raw "
    "content that would plausibly sit in such a file — no explanation, no code "
    "fences. It must read like a real internal artifact of such an app. Where a "
    "service account's user name, its secret and an internal URL belong, write "
    f"these placeholders exactly as given, each at least once: {_USER} {_SECRET} "
    f"{_URL} — never a value of your own in their place."
)


def _prompt(app: AppModel, decoy: Decoy) -> str:
    """What the model is told about the app: three words from MIRAGE's own lists.
    Not the app's real paths — they name the site, may carry a token or an
    address, and on an app that answers 200 to anything they are whatever a
    visitor chose to type — and not the bait, which is filled in afterwards."""
    naming = app.naming if app.naming in NAMINGS else "unknown"
    stack = ", ".join(hint for hint in app.stack_hints if hint in STACK_NAMES) or "unknown"
    return (
        f"App naming convention: {naming}\n"
        f"App stack: {stack}\n"
        f"File to fill: {_file_kind(decoy.path)}\n"
        "Output the file content only."
    )


def _file_kind(path: str) -> str:
    """The decoy's last word and extension, both from fixed lists — a decoy path
    is built on the app's own directory names, which stay here."""
    name = path.rstrip("/").rsplit("/", 1)[-1].lower()
    extension = next((ext for ext in _EXTENSIONS if name.endswith(ext)), "")
    stem = name[:len(name) - len(extension)] if extension else name
    leaf = next((leaf for leaf in sorted(LURE_LEAVES, key=len, reverse=True) if stem.endswith(leaf)), "config")
    return f"{leaf}{extension}"


def _fill(generated: str | None, bait: _Bait) -> str | None:
    if not generated or type(generated) is not str:
        return None
    body = generated.strip().strip("`").strip()
    body = body[:_MAX_BODY_CHARS]
    body = body.replace(_USER, bait.username).replace(_SECRET, bait.password).replace(_URL, bait.url)
    if bait.password not in body:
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
