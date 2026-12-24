"""Mint a keyed, app-native decoy for a flagged actor (pillar 2, skeleton).

This is the deterministic core of deception generation. Given the learned app
model and a flagged actor, it mints a decoy endpoint and a per-actor token:

    decoy = select( install_secret, actor, nonce ) over app-native candidates

The secret and nonce drive only the *selection* among candidates — never their
*appearance*. Every candidate is built from the defended app's own grammar
(vocabulary, naming convention, stack, depth), so whichever one is chosen looks
like a believable sibling of a real endpoint, not a random string (invariant 3).

Properties this guarantees:
  - deterministic for a given (secret, actor, nonce): the decoy is stable if the
    attacker returns — a real endpoint does not appear and vanish,
  - unpredictable without the secret: no outsider can recognize or forge it,
  - different across installs: another deployment's secret selects differently,
    so there is no signature portable across targets.

The lure vocabulary below (`_LURE_LEAVES`) is a deterministic placeholder. The
AI layer (pillar 3) supersedes it: it invents context-fitting leaves and response
bodies from the app model instead of drawing from a fixed list. The keyed
selection and token machinery here stay unchanged when that layer lands.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from hashlib import sha256

from .appmodel import AppModel

# Universal developer-mistake concepts, rendered into the app's own grammar — not
# hardcoded paths. A placeholder until the AI layer invents app-specific leaves.
_LURE_LEAVES = (
    "backup", "backups", "dump", "export", "config", "settings",
    "internal", "admin", "private", "old", "credentials", "keys",
)

LURE_LEAVES = _LURE_LEAVES      # the fixed list a decoy's last word is drawn from
_TOKEN_HEX = 16


@dataclass(frozen=True)
class Decoy:
    path: str     # the app-native endpoint planted for this actor
    token: str    # keyed per-actor tag; the attacker carries it once he bites
    actor: str    # the flagged actor this decoy belongs to

    def summary(self) -> str:
        return f"decoy for {self.actor}: {self.path}  (token {self.token})"


def mint(app: AppModel, actor: str, secret: bytes, nonce: str = "") -> Decoy:
    """Select one app-native decoy for an actor, keyed by the install secret."""
    candidates = _candidates(app)
    chosen = candidates[_selection_index(secret, actor, nonce, len(candidates))]
    return Decoy(path=chosen, token=token_for(secret, actor, chosen), actor=actor)


def token_for(secret: bytes, actor: str, path: str) -> str:
    """The keyed token binding this actor to this decoy path."""
    return _hmac(secret, f"token:{actor}:{path}")[:_TOKEN_HEX]


def _selection_index(secret: bytes, actor: str, nonce: str, count: int) -> int:
    digest = _hmac(secret, f"select:{actor}:{nonce}")
    return int(digest, 16) % count


def _hmac(secret: bytes, message: str) -> str:
    return hmac.new(secret, message.encode(), sha256).hexdigest()


def _candidates(app: AppModel) -> list[str]:
    """Build believable sibling endpoints from the app's own grammar."""
    prefixes = _prefixes(app)
    extension = _extension(app)
    paths = {
        _render(f"{prefix}/{leaf}", app.naming) + extension
        for prefix in prefixes
        for leaf in _LURE_LEAVES
    }
    return sorted(paths)


def _prefixes(app: AppModel) -> list[str]:
    """Real directory stems the app exposes — the decoy hides among them.

    File-like segments (robots.txt, index.php) are excluded: a believable decoy
    never nests a path under what is plainly a file.
    """
    stems = {path.rstrip("/").rsplit("/", 1)[0] for path in app.known_paths if "/" in path.strip("/")}
    stems.update(f"/{segment}" for segment, _ in app.vocabulary if "." not in segment)
    stems.discard("")
    return sorted(stems) or ["/"]


def _extension(app: AppModel) -> str:
    if "JSON API" in app.stack_hints:
        return ".json"
    if "PHP" in app.stack_hints:
        return ".php"
    return ""


def _render(path: str, naming: str) -> str:
    segments = [segment for segment in path.split("/") if segment]
    joiner = {"snake_case": "_", "kebab-case": "-"}.get(naming, "/")
    if joiner == "/":
        return "/" + "/".join(segments)
    return "/" + joiner.join(segments)
