"""Per-install key used for decoys, watermarks and signed evidence.

Publish a fully written key without overwriting an existing installation key.
The operator must keep the key and its directory private and backed up.
"""
from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

_KEY_BYTES = 32
_DEFAULT_HOME = Path.home() / ".mirage"
_KEY_NAME = "secret.key"
_MAX_KEY_FILE = 256


class SecretKeyError(RuntimeError):
    """Invalid or inaccessible installation key; never silently rotate it."""


def load_or_create(home: Path = _DEFAULT_HOME) -> bytes:
    """Load a 32-byte key, or publish a private new key on first use."""
    home = Path(home)
    directory_fd = None
    try:
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
                raise SecretKeyError("safe key loading is unsupported on this platform")
            directory_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(directory_fd)
            # Older installs used 0755 for the directory. Read/traverse access
            # alone does not expose a 0600 key, but other users must not write it.
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
                raise SecretKeyError("installation key directory has unsafe ownership or permissions")
            key_path = Path(_KEY_NAME)
        else:
            # Windows ACLs are outside the stdlib's portable permission checks.
            # The operator must provision a private directory on that platform.
            info = home.lstat()
            if not stat.S_ISDIR(info.st_mode) or _is_reparse_point(info):
                raise SecretKeyError("installation key directory must be a real directory")
            key_path = home / _KEY_NAME

        try:
            return _read_key(key_path, directory_fd)
        except FileNotFoundError:
            _publish_key(key_path, directory_fd)
            # Another process may have won the publication race.
            return _read_key(key_path, directory_fd)
    except OSError:
        raise SecretKeyError("installation key could not be loaded or created") from None
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def _is_reparse_point(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _read_key(path: Path, directory_fd: int | None) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    before = None
    if directory_fd is not None:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    else:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
            raise SecretKeyError("installation key must be a regular file")

    fd = os.open(path, flags, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SecretKeyError("installation key must be a regular file")
        if directory_fd is not None:
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise SecretKeyError("installation key has unsafe ownership or permissions")
        elif before is not None and not os.path.samestat(before, info):
            raise SecretKeyError("installation key changed while opening")
        raw = bytearray()
        while len(raw) <= _MAX_KEY_FILE:
            chunk = os.read(fd, _MAX_KEY_FILE + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
    finally:
        os.close(fd)

    if len(raw) > _MAX_KEY_FILE:
        raise SecretKeyError("installation key is invalid")
    encoded = raw.strip()
    try:
        key = bytes.fromhex(encoded.decode("ascii"))
    except (ValueError, UnicodeError):
        raise SecretKeyError("installation key is invalid") from None
    if len(encoded) != _KEY_BYTES * 2 or len(key) != _KEY_BYTES:
        raise SecretKeyError("installation key is invalid")
    return key


def _publish_key(path: Path, directory_fd: int | None) -> None:
    """Create a private temporary file, then atomically link without clobbering."""
    temp = path.with_name(".secret-" + secrets.token_hex(16) + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(temp, flags, 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "wb") as handle:
            if directory_fd is not None:
                os.fchmod(handle.fileno(), 0o600)
            handle.write(os.urandom(_KEY_BYTES).hex().encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())

        try:
            if directory_fd is not None:
                os.link(temp, path, src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                        follow_symlinks=False)
                os.fsync(directory_fd)
            else:
                os.link(temp, path)
        except FileExistsError:
            # A concurrent initializer published its complete key first.
            pass
    finally:
        os.unlink(temp, dir_fd=directory_fd)
