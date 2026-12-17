import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from filewatch import (
    build_snapshot,
    compare_snapshots,
    hash_file,
    main,
    save_baseline,
)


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


def test_baseline_includes_subfolders_and_relative_paths(tmp_path):
    (tmp_path / "top.txt").write_text("top", encoding="utf-8")
    nested = tmp_path / "sub" / "deep"
    nested.mkdir(parents=True)
    (nested / "inner.txt").write_text("inner", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    assert save_baseline(tmp_path, baseline_path=baseline_file)

    data = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert data["algorithm"] == "sha256"
    assert set(data["files"].keys()) == {"top.txt", "sub/deep/inner.txt"}
    assert data["files"]["sub/deep/inner.txt"]["hash"] == hashlib.sha256(b"inner").hexdigest()
    assert data["files"]["sub/deep/inner.txt"]["size"] == 5
    assert "mtime" in data["files"]["sub/deep/inner.txt"]


def test_check_unchanged_folder_reports_no_changes(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "a.txt").write_text("alpha", encoding="utf-8")
    (folder / "nested").mkdir()
    (folder / "nested" / "b.txt").write_text("beta", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(folder), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    assert main(["check", str(folder), "-b", str(baseline_file)]) == 0
    output = capsys.readouterr().out
    assert "No changes detected." in output


def test_check_detects_added_modified_and_deleted_files(tmp_path, capsys):
    folder = tmp_path / "watched"
    (folder / "sub").mkdir(parents=True)
    (folder / "keep.txt").write_text("same", encoding="utf-8")
    (folder / "edit.txt").write_text("before", encoding="utf-8")
    (folder / "sub" / "remove.txt").write_text("bye", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(folder), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    (folder / "edit.txt").write_text("after-edit", encoding="utf-8")
    (folder / "sub" / "remove.txt").unlink()
    (folder / "sub" / "new.txt").write_text("hello", encoding="utf-8")

    assert main(["check", str(folder), "-b", str(baseline_file)]) == 0
    output = capsys.readouterr().out

    assert "Added (1):" in output
    assert "sub/new.txt" in output
    assert "5 bytes" in output

    assert "Modified (1):" in output
    assert "edit.txt" in output
    assert "6 -> 10 bytes" in output

    assert "Deleted (1):" in output
    assert "sub/remove.txt" in output
    assert "keep.txt" not in output


def test_baseline_works_after_folder_is_moved(tmp_path, capsys):
    original = tmp_path / "before_move"
    (original / "sub").mkdir(parents=True)
    (original / "sub" / "notes.txt").write_text("portable", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(original), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    moved = tmp_path / "after_move"
    original.rename(moved)

    assert main(["check", str(moved), "-b", str(baseline_file)]) == 0
    output = capsys.readouterr().out
    assert "No changes detected." in output


def test_check_missing_or_invalid_baseline_returns_error(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    missing_baseline = tmp_path / "missing.json"

    assert main(["check", str(folder), "-b", str(missing_baseline)]) == 1
    assert "[ERROR]" in capsys.readouterr().out

    bad_baseline = tmp_path / "bad.json"
    bad_baseline.write_text("{not valid json", encoding="utf-8")
    assert main(["check", str(folder), "-b", str(bad_baseline)]) == 1
    assert "[ERROR]" in capsys.readouterr().out


def test_baseline_and_check_use_stored_algorithm(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    target = folder / "data.txt"
    target.write_text("v1", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(folder), "-b", str(baseline_file), "-a", "sha1"]) == 0
    capsys.readouterr()

    data = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert data["algorithm"] == "sha1"
    assert data["files"]["data.txt"]["hash"] == hashlib.sha1(b"v1").hexdigest()

    target.write_text("v2", encoding="utf-8")
    assert main(["check", str(folder), "-b", str(baseline_file)]) == 0
    output = capsys.readouterr().out
    assert "Modified (1):" in output
    assert "data.txt" in output


def test_compare_snapshots_and_missing_folder(tmp_path, capsys):
    missing_dir = tmp_path / "does_not_exist"
    assert build_snapshot(missing_dir) is None
    assert "[ERROR]" in capsys.readouterr().out

    changes = compare_snapshots(
        {"a.txt": {"hash": "1"}, "b.txt": {"hash": "2"}},
        {"a.txt": {"hash": "1"}, "b.txt": {"hash": "3"}, "c.txt": {"hash": "4"}},
    )
    assert changes == {"added": ["c.txt"], "modified": ["b.txt"], "deleted": []}


def test_check_rejects_mismatched_algorithm(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "file.txt").write_text("hello", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(folder), "-b", str(baseline_file), "-a", "sha256"]) == 0
    capsys.readouterr()

    assert main(["check", str(folder), "-b", str(baseline_file), "-a", "sha1"]) == 1
    assert "[ERROR]" in capsys.readouterr().out


def test_check_rejects_malformed_baseline_entries(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "a.txt").write_text("abc", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"

    for payload in [
        {"files": "not-a-dict"},
        {"algorithm": "sha256", "files": {"a.txt": {"size": 3}}},
        {"algorithm": "md5", "files": {}},
    ]:
        baseline_file.write_text(json.dumps(payload), encoding="utf-8")
        assert main(["check", str(folder), "-b", str(baseline_file)]) == 1
        assert "[ERROR]" in capsys.readouterr().out


def test_empty_folder_and_invalid_mtime_formatting(tmp_path, capsys):
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    baseline_file = tmp_path / "baseline.json"

    assert main(["baseline", str(empty_dir), "-b", str(baseline_file)]) == 0
    assert "0 files" in capsys.readouterr().out

    assert main(["check", str(empty_dir), "-b", str(baseline_file)]) == 0
    assert "No changes detected." in capsys.readouterr().out

    # Invalid mtime in baseline entry should not crash change reporting
    baseline_file.write_text(
        json.dumps({"algorithm": "sha256", "files": {"gone.txt": {"hash": "abc", "size": True, "mtime": -1e20}}}),
        encoding="utf-8",
    )
    assert main(["check", str(empty_dir), "-b", str(baseline_file)]) == 0
    output = capsys.readouterr().out
    assert "Deleted (1):" in output
    assert "gone.txt" in output


if __name__ == "__main__":
    unittest.main()
