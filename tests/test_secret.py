"""The installation key is never silently replaced or partially published."""
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from mirage.secret import SecretKeyError, load_or_create


class SecretKeyTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name) / "mirage"
        self.key_path = self.home / "secret.key"

    def test_create_and_reload_same_key(self):
        key = load_or_create(self.home)
        self.assertEqual(len(key), 32)
        self.assertEqual(load_or_create(self.home), key)
        self.assertEqual(self.key_path.read_text(), key.hex())
        self.assertEqual(list(self.home.iterdir()), [self.key_path])

    def test_preserve_existing_valid_key(self):
        self.home.mkdir(mode=0o700)
        key = b"\x05" * 32
        self.key_path.write_text(key.hex().upper() + "\n")
        if os.name == "posix":
            self.key_path.chmod(0o600)
        self.assertEqual(load_or_create(self.home), key)

    def test_corrupt_key_is_not_replaced(self):
        self.home.mkdir(mode=0o700)
        for value in (b"", b"bad", b"ab" * 31, b"ab" * 33, b"\xff", b"x" * 300):
            with self.subTest(length=len(value)):
                self.key_path.write_bytes(value)
                if os.name == "posix":
                    self.key_path.chmod(0o600)
                with self.assertRaises(SecretKeyError):
                    load_or_create(self.home)
                self.assertEqual(self.key_path.read_bytes(), value)

    def test_concurrent_initialization_returns_identical_key(self):
        barrier = threading.Barrier(12)

        def start():
            barrier.wait(timeout=10)
            return load_or_create(self.home)

        with ThreadPoolExecutor(max_workers=12) as pool:
            keys = list(pool.map(lambda _: start(), range(12)))
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual(load_or_create(self.home), keys[0])
        self.assertEqual(list(self.home.iterdir()), [self.key_path])

    def test_separate_processes_share_one_key(self):
        script = ("import hashlib, sys; from pathlib import Path; "
                  "from mirage.secret import load_or_create; "
                  "print(hashlib.sha256(load_or_create(Path(sys.argv[1]))).hexdigest())")

        def start():
            return subprocess.run([sys.executable, "-c", script, str(self.home)],
                                  check=True, capture_output=True, timeout=15).stdout

        with ThreadPoolExecutor(max_workers=6) as pool:
            digests = list(pool.map(lambda _: start(), range(6)))
        self.assertEqual(len(set(digests)), 1)
        self.assertEqual(list(self.home.iterdir()), [self.key_path])

    def test_failed_publication_does_not_leave_partial_key(self):
        with patch("mirage.secret.os.link", side_effect=OSError("test failure")):
            with self.assertRaises(SecretKeyError):
                load_or_create(self.home)
        self.assertFalse(self.key_path.exists())
        self.assertEqual(list(self.home.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_permissions_are_private_on_creation(self):
        load_or_create(self.home)
        self.assertEqual(stat.S_IMODE(self.home.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.key_path.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_insecure_existing_key_or_directory_is_rejected(self):
        key = load_or_create(self.home)
        self.home.chmod(0o755)
        self.assertEqual(load_or_create(self.home), key)
        self.key_path.chmod(0o644)
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.key_path.chmod(0o600)
        self.home.chmod(0o777)
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.assertEqual(self.key_path.read_text(), key.hex())

    @unittest.skipUnless(os.name == "posix", "POSIX symlink and FIFO checks")
    def test_symlink_fifo_and_directory_key_are_rejected(self):
        self.home.mkdir(mode=0o700)
        target = self.home / "target"
        target.write_text("11" * 32)
        target.chmod(0o600)
        self.key_path.symlink_to(target)
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.key_path.unlink()
        os.mkfifo(self.key_path, 0o600)
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.key_path.unlink()
        self.key_path.mkdir()
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.assertEqual(target.read_text(), "11" * 32)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink checks")
    def test_symlink_home_is_rejected(self):
        target = self.home.parent / "actual"
        target.mkdir(mode=0o700)
        self.home.symlink_to(target, target_is_directory=True)
        with self.assertRaises(SecretKeyError):
            load_or_create(self.home)
        self.assertEqual(list(target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
