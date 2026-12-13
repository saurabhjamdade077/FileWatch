import hashlib
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from filewatch import hash_file, main


class HashFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "sample.bin"

    def test_matches_hashlib_for_large_file(self):
        data = b"x" * 10_000  # larger than one chunk
        self.file.write_bytes(data)
        self.assertEqual(hash_file(self.file), hashlib.sha256(data).hexdigest())

    def test_empty_file_matches_hashlib(self):
        self.file.write_bytes(b"")
        self.assertEqual(hash_file(self.file), hashlib.sha256(b"").hexdigest())

    def test_sha1_algorithm(self):
        data = b"FileWatch SHA-1 check"
        self.file.write_bytes(data)
        self.assertEqual(hash_file(self.file, algorithm="sha1"), hashlib.sha1(data).hexdigest())

    def test_one_character_changes_hash(self):
        self.file.write_text("Hello")
        before = hash_file(self.file)
        self.file.write_text("Jello")
        self.assertNotEqual(before, hash_file(self.file))

    def test_missing_file_returns_none(self):
        self.assertIsNone(hash_file(self.file))

    def test_cli_returns_zero_for_folder_and_one_for_missing_file(self):
        self.file.write_bytes(b"abc")
        out = io.StringIO()
        with patch.object(sys, "argv", ["filewatch.py", str(self.tmp.name)]), redirect_stdout(out):
            self.assertEqual(main(), 0)
        self.assertIn(hashlib.sha256(b"abc").hexdigest(), out.getvalue())

        missing = Path(self.tmp.name) / "missing.txt"
        err_out = io.StringIO()
        with patch.object(sys, "argv", ["filewatch.py", str(missing)]), redirect_stdout(err_out):
            self.assertEqual(main(), 1)
        self.assertIn("[ERROR]", err_out.getvalue())


if __name__ == "__main__":
    unittest.main()
