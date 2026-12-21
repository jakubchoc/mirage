"""Private, read-only credential loading for trusted connector adapters.

Never give this loader or its returned values to an agent, prompt, console, or
audit sink. This is not an execution authorization mechanism or a vault. It reads
operator-provisioned files; the adapter must enforce policy before loading.
"""
from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from pathlib import Path

from ..actions.gateway import Scope, validate_id

_MAX_BYTES = 16 * 1024


class CredentialError(RuntimeError):
    """A deliberately sanitized credential loading failure."""


class SecretValue:
    """Reduce accidental disclosure in ordinary string formatting.

    Explicit extraction is reserved for the trusted adapter. Python cannot
    protect this value from arbitrary code in the same process or erase all
    copies from memory. It must not be included in application data structures.
    """
    __slots__ = ("_value",)

    def __init__(self, value: bytes):
        self._value = value

    def __repr__(self) -> str:
        return "<SecretValue redacted>"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: int):
        raise TypeError("secret serialization is not supported")

    def reveal(self) -> bytes:
        """For the trusted connector transport only; never log the result."""
        return self._value


class FileCredentials:
    """Exact-scope bindings to files in a private POSIX directory.

    Configuration is trusted and uses opaque file IDs, not user-supplied paths.
    There is no secret cache, so replacing or removing a file takes effect on
    the next load. This does not revoke a credential at its remote issuer.
    """

    def __init__(self, directory: Path, bindings: Mapping[Scope, str]):
        self._directory = Path(directory)
        self._bindings = dict(bindings)
        if not self._directory.is_absolute():
            raise ValueError("credential directory must be absolute")
        owners: dict[str, str] = {}
        for scope, name in self._bindings.items():
            if type(scope) is not Scope:
                raise ValueError("invalid credential scope")
            validate_id(name)
            if owners.setdefault(name, scope.connector) != scope.connector:
                raise ValueError("credential file cannot be shared across connectors")

    def load(self, scope: Scope) -> SecretValue:
        """Load the exact binding or fail closed with no path or secret in errors."""
        if type(scope) is not Scope or scope not in self._bindings:
            raise CredentialError("credential is not configured for this scope")
        if (os.name != "posix" or not hasattr(os, "O_NOFOLLOW")
                or not hasattr(os, "O_DIRECTORY") or os.open not in os.supports_dir_fd):
            raise CredentialError("private credential files are unsupported on this platform")

        directory_fd = None
        file_fd = None
        try:
            directory_fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            directory_stat = os.fstat(directory_fd)
            if not _private_to_owner(directory_stat):
                raise CredentialError("credential directory is not private")

            # The parent fd and O_NOFOLLOW avoid a separate path check/open race.
            # Nonblocking open avoids waiting on a substituted FIFO.
            file_fd = os.open(self._bindings[scope],
                              os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                              dir_fd=directory_fd)
            file_stat = os.fstat(file_fd)
            if (not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1
                    or not _private_to_owner(file_stat)):
                raise CredentialError("credential file is not a private regular file")
            if file_stat.st_size > _MAX_BYTES:
                raise CredentialError("credential file is too large")

            data = bytearray()
            while len(data) <= _MAX_BYTES:
                chunk = os.read(file_fd, min(4096, _MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if not data or len(data) > _MAX_BYTES:
                raise CredentialError("credential file is empty or too large")
            return SecretValue(bytes(data))
        except OSError:
            # Raw filesystem exception messages may contain operator paths.
            raise CredentialError("credential file could not be loaded") from None
        finally:
            if file_fd is not None:
                os.close(file_fd)
            if directory_fd is not None:
                os.close(directory_fd)


def _private_to_owner(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0
