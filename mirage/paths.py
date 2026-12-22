"""One spelling for a request path — for deciding whether it is a closed one.

A closure names a path. The attacker chooses how to spell it: percent-encoded
once or twice, with a trailing slash, in another case, through `..`, with a
doubled slash, a `;parameter`, a backslash, a fragment our own forwarder would
strip. Routers disagree about which of these are the same route, and MIRAGE does
not know which router is behind it.

So the comparison folds in the safe direction. A request is treated as a closed
path if *any* plausible reading of it is that path: every spelling a router
might accept reaches the closure, at the cost of also refusing a few odd
spellings a strict router would have answered 404 anyway. Nothing else is
touched — a closure on /api/orders says nothing about /static/app.js.

What this deliberately does not fold: a different path that happens to route to
the same handler (/api/orders.json, /api/orders/123, a rewrite rule). An exact
closure is exact; `subtree` covers what lies beneath a path.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote

MAX_PATH = 512
# A request is read undecoded and after one, two and three rounds of decoding —
# however many the app behind us applies, one of those is what it sees.
_DECODE_ROUNDS = 3
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*")


def interpretations(raw: str) -> frozenset[str]:
    """Every folded reading of a raw request path (no query string)."""
    if not raw.startswith("/"):
        raw = _ABSOLUTE.sub("", raw, count=1)     # absolute-form request target
    readings: set[str] = set()
    # Our own forwarder drops a raw fragment, so the app would see the part before it.
    for variant in {raw, raw.split("#", 1)[0]}:
        current = variant
        for _ in range(_DECODE_ROUNDS + 1):
            readings.add(_fold(current))
            for stop in ("\x00", "?"):            # a consumer that stops at NUL, or that
                if stop in current:               # splits the query off after decoding
                    readings.add(_fold(current.split(stop, 1)[0]))
            decoded = unquote(current, errors="replace")
            if decoded == current:
                break
            current = decoded
    return frozenset(readings)


def canonical(path: str) -> str:
    """The single stored spelling of a path: fully decoded, then folded."""
    current = path
    for _ in range(16):
        decoded = unquote(current, errors="replace")
        if decoded == current:
            return _fold(current)
        current = decoded
    raise ValueError("path is encoded too deeply to name a route")


def closable(path: str) -> str:
    """The canonical form of a path someone asked to close, or ValueError."""
    if type(path) is not str or not path.startswith("/") or len(path) > MAX_PATH:
        raise ValueError(f"a path to close starts with / and is at most {MAX_PATH} characters")
    if "?" in path or "#" in path:
        raise ValueError("give the path alone, without a query string or fragment")
    folded = canonical(path)
    if folded == "/":
        raise ValueError("the root cannot be closed — that is taking the site down, not closing a path")
    return folded


def covering(readings: Iterable[str], exact: Iterable[str], subtrees: Iterable[str]) -> str | None:
    """The closed path that covers one of these readings, if any."""
    readings = tuple(readings)
    for path in exact:
        if path in readings:
            return path
    for path in subtrees:
        prefix = path + "/"
        if any(reading == path or reading.startswith(prefix) for reading in readings):
            return path
    return None


def _fold(path: str) -> str:
    path = path.replace("\\", "/")
    path = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", path).casefold())
    path = _CONTROL.sub("", path)
    segments: list[str] = []
    for segment in path.split("/"):
        segment = segment.split(";", 1)[0].strip(" ")
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segment = segment.rstrip(". ")
        if segment:
            segments.append(segment)
    return "/" + "/".join(segments)
