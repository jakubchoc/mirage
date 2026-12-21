"""Private credential files fail closed and never become policy or agent data."""
import json
import os
import pickle
import tempfile
import unittest
from pathlib import Path

from mirage.actions.gateway import Operation, Scope
from mirage.integrations.credentials import CredentialError, FileCredentials, SecretValue


BLOCK = Scope("proxy-prod", "products", Operation.BLOCK_ENDPOINT)
READ = Scope("proxy-prod", "products", Operation.READ_STATUS)
OTHER = Scope("nginx-prod", "products", Operation.BLOCK_ENDPOINT)
POSIX_FILES = (os.name == "posix" and hasattr(os, "O_NOFOLLOW")
               and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd)


class CredentialContractTest(unittest.TestCase):
    def test_secret_value_redacts_format_and_rejects_serialization(self):
        value = SecretValue(b"synthetic-token")
        self.assertNotIn("synthetic-token", str(value))
        self.assertNotIn("synthetic-token", repr(value))
        self.assertNotIn("synthetic-token", f"{value}")
        self.assertEqual(value.reveal(), b"synthetic-token")
        with self.assertRaises(TypeError):
            pickle.dumps(value)
        with self.assertRaises(TypeError):
            json.dumps(value)

    def test_bindings_reject_path_traversal_and_cross_connector_file_reuse(self):
        directory = Path.cwd()
        for name in ("../secret", "/secret", "*", "https://example.test"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                FileCredentials(directory, {BLOCK: name})
        with self.assertRaises(ValueError):
            FileCredentials(directory, {BLOCK: "private-token", OTHER: "private-token"})
        with self.assertRaises(ValueError):
            FileCredentials(Path("relative"), {BLOCK: "private-token"})


@unittest.skipUnless(POSIX_FILES, "private POSIX file support required")
class CredentialFileTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.root.chmod(0o700)
        self.file = self.root / "proxy-token"
        self.file.write_bytes(b"synthetic-token")
        self.file.chmod(0o600)
        self.source = FileCredentials(self.root, {BLOCK: self.file.name})

    def test_load_exact_scope_only(self):
        self.assertEqual(self.source.load(BLOCK).reveal(), b"synthetic-token")
        for scope in (READ, OTHER, {"operation": "block_endpoint"}):
            with self.subTest(scope=scope), self.assertRaises(CredentialError):
                self.source.load(scope)

    def test_atomic_rotation_and_removal_are_seen_on_next_load(self):
        self.assertEqual(self.source.load(BLOCK).reveal(), b"synthetic-token")
        replacement = self.root / "replacement"
        replacement.write_bytes(b"rotated-token")
        replacement.chmod(0o600)
        replacement.replace(self.file)
        self.assertEqual(self.source.load(BLOCK).reveal(), b"rotated-token")
        self.file.unlink()
        with self.assertRaises(CredentialError) as raised:
            self.source.load(BLOCK)
        self.assertNotIn(str(self.root), str(raised.exception))
        self.assertNotIn(self.file.name, str(raised.exception))

    def test_insecure_file_or_directory_permissions_are_denied(self):
        self.file.chmod(0o644)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)
        self.file.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)

    def test_symlink_and_hardlink_files_are_denied(self):
        target = self.root / "target"
        self.file.rename(target)
        self.file.symlink_to(target)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)
        self.file.unlink()
        os.link(target, self.file)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)

    def test_symlink_directory_is_denied(self):
        real = self.root / "actual"
        real.mkdir(mode=0o700)
        self.file.rename(real / self.file.name)
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        with self.assertRaises(CredentialError):
            FileCredentials(alias, {BLOCK: self.file.name}).load(BLOCK)

    def test_fifo_and_directory_are_denied(self):
        self.file.unlink()
        os.mkfifo(self.file, 0o600)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)
        self.file.unlink()
        self.file.mkdir(mode=0o700)
        with self.assertRaises(CredentialError):
            self.source.load(BLOCK)

    def test_empty_and_oversized_files_are_denied(self):
        for value in (b"", b"x" * (16 * 1024 + 1)):
            with self.subTest(size=len(value)), self.assertRaises(CredentialError):
                self.file.write_bytes(value)
                self.source.load(BLOCK)

    def test_binding_snapshot_cannot_be_extended_by_caller(self):
        bindings = {BLOCK: self.file.name}
        source = FileCredentials(self.root, bindings)
        bindings[READ] = self.file.name
        with self.assertRaises(CredentialError):
            source.load(READ)


if __name__ == "__main__":
    unittest.main()
