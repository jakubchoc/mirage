"""The per-install secret key (Kerckhoffs's principle, invariant 2).

Every MIRAGE deployment holds one secret, generated on first use and stored only
on the operator's own infrastructure — never committed, never shared. The repo is
public and the decoy algorithm is readable; security comes entirely from this
key. Reading the code reveals how decoys are minted, never what this instance
produces, because every selection is keyed by this secret.

Breaking one installation therefore says nothing about any other: there is no
shared secret across the fleet to attack.
"""
from __future__ import annotations

import os
from pathlib import Path

_KEY_BYTES = 32
_DEFAULT_HOME = Path.home() / ".mirage"
_KEY_NAME = "secret.key"


def load_or_create(home: Path = _DEFAULT_HOME) -> bytes:
    """Return this install's secret, minting and persisting one on first use."""
    key_path = home / _KEY_NAME
    if key_path.exists():
        return bytes.fromhex(key_path.read_text().strip())

    home.mkdir(parents=True, exist_ok=True)
    secret = os.urandom(_KEY_BYTES)
    key_path.write_text(secret.hex())
    _restrict_permissions(key_path)
    return secret


def _restrict_permissions(key_path: Path) -> None:
    """Lock the key to the owner where the OS honors it (POSIX); a no-op on Windows."""
    try:
        key_path.chmod(0o600)
    except (OSError, NotImplementedError):
        pass
