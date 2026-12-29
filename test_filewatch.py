import errno
import hashlib
import io
import json
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import filewatch
from filewatch import (
    build_snapshot,
    compare_snapshots,
    hash_file,
    load_ignore_patterns,
    main,
    save_baseline,
    watch_folder,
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


def test_watch_detects_changes_logs_and_alerts(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    target = folder / "notes.txt"
    target.write_text("v1", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"
    log_file = tmp_path / "filewatch.log"

    assert main(["baseline", str(folder), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    # Edit file before cycle 1, then leave unchanged for cycle 2
    target.write_text("v2-updated", encoding="utf-8")
    sleep_calls = []

    def fake_sleep(seconds):
        sleep_calls.append(seconds)

    rc = watch_folder(
        folder,
        baseline_path=baseline_file,
        interval=0.5,
        log_path=log_file,
        sleep_fn=fake_sleep,
        max_cycles=2,
        use_color=True,
    )
    assert rc == 0
    assert sleep_calls == [0.5]

    out = capsys.readouterr().out
    assert out.count("[ALERT ") == 1
    assert "\033[" in out
    assert "notes.txt" in out

    log_text = log_file.read_text(encoding="utf-8")
    assert "MODIFIED notes.txt" in log_text
    assert "2 -> 10 bytes" in log_text


def test_watch_ignores_patterns_from_config(tmp_path, capsys):
    folder = tmp_path / "watched"
    (folder / ".git").mkdir(parents=True)
    (folder / "keep.txt").write_text("ok", encoding="utf-8")
    (folder / "scratch.tmp").write_text("temp1", encoding="utf-8")
    (folder / ".git" / "HEAD").write_text("ref: main", encoding="utf-8")

    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps({"ignore": ["*.tmp", ".git"]}), encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"
    log_file = tmp_path / "filewatch.log"

    assert main(["baseline", str(folder), "-b", str(baseline_file), "-c", str(config_file)]) == 0
    capsys.readouterr()

    # Modify ignored files and add a new ignored file; watch should not alert
    (folder / "scratch.tmp").write_text("temp2", encoding="utf-8")
    (folder / "another.tmp").write_text("ignored", encoding="utf-8")
    (folder / ".git" / "index").write_text("ignored", encoding="utf-8")

    patterns = load_ignore_patterns(config_file)
    rc = watch_folder(
        folder,
        baseline_path=baseline_file,
        interval=1.0,
        ignore_patterns=patterns,
        log_path=log_file,
        sleep_fn=lambda _: None,
        max_cycles=1,
        use_color=False,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "[ALERT" not in out
    assert "ADDED" not in log_file.read_text(encoding="utf-8")


def test_watch_handles_permission_error_and_disappeared_file(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "keep.txt").write_text("safe", encoding="utf-8")
    locked = folder / "locked.txt"
    locked.write_text("secret", encoding="utf-8")
    vanished = folder / "vanished.txt"
    vanished.write_text("gone-mid-scan", encoding="utf-8")

    baseline_file = tmp_path / "baseline.json"
    log_file = tmp_path / "filewatch.log"
    assert main(["baseline", str(folder), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    real_hash = filewatch._hash_file_with_error

    def flaky_hash(path, algorithm="sha256"):
        if Path(path).name == "locked.txt":
            return None, PermissionError(errno.EACCES, "Permission denied", str(path))
        if Path(path).name == "vanished.txt":
            return None, FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_hash(path, algorithm)

    monkeypatch.setattr(filewatch, "_hash_file_with_error", flaky_hash)

    rc = watch_folder(
        folder,
        baseline_path=baseline_file,
        interval=1.0,
        log_path=log_file,
        sleep_fn=lambda _: None,
        max_cycles=1,
        use_color=False,
    )
    assert rc == 0

    out = capsys.readouterr().out
    # locked.txt must NOT be falsely reported as deleted, whereas vanished.txt was deleted
    assert "locked.txt" not in out
    assert "vanished.txt" in out

    log_text = log_file.read_text(encoding="utf-8")
    assert "Cannot read locked.txt" in log_text
    assert "File disappeared during scan: vanished.txt" in log_text
    assert "DELETED vanished.txt" in log_text


def test_watch_exits_cleanly_on_ctrl_c(tmp_path, capsys, monkeypatch):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "a.txt").write_text("hello", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"
    log_file = tmp_path / "filewatch.log"

    assert main(["baseline", str(folder), "-b", str(baseline_file)]) == 0
    capsys.readouterr()

    def raise_ctrl_c(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(time, "sleep", raise_ctrl_c)

    rc = main(["watch", str(folder), "-b", str(baseline_file), "-l", str(log_file), "-i", "1"])
    assert rc == 0

    out = capsys.readouterr().out
    assert "Monitor stopped cleanly." in out
    assert "stopped by user" in log_file.read_text(encoding="utf-8")


def test_hmac_signed_baseline_detects_tampering(tmp_path, capsys):
    folder = tmp_path / "watched"
    folder.mkdir()
    (folder / "a.txt").write_text("trusted", encoding="utf-8")
    baseline_file = tmp_path / "baseline.json"
    key_file = tmp_path / "filewatch.key"
    key_file.write_text("super-secret-signing-key", encoding="utf-8")
    log_file = tmp_path / "filewatch.log"

    assert main(["baseline", str(folder), "-b", str(baseline_file), "--key-file", str(key_file)]) == 0
    assert "HMAC-signed" in capsys.readouterr().out

    assert main(["check", str(folder), "-b", str(baseline_file), "--key-file", str(key_file)]) == 0
    assert "No changes detected." in capsys.readouterr().out

    # Tamper with the stored hash inside baseline.json
    tampered = json.loads(baseline_file.read_text(encoding="utf-8"))
    tampered["files"]["a.txt"]["hash"] = "0" * 64
    baseline_file.write_text(json.dumps(tampered), encoding="utf-8")

    assert main(["check", str(folder), "-b", str(baseline_file), "--key-file", str(key_file)]) == 1
    assert "tampering detected" in capsys.readouterr().out.lower()

    rc = watch_folder(
        folder,
        baseline_path=baseline_file,
        log_path=log_file,
        hmac_key=b"super-secret-signing-key",
        sleep_fn=lambda _: None,
        max_cycles=1,
        use_color=False,
    )
    assert rc == 1
    assert "tampering detected" in capsys.readouterr().out.lower()


if __name__ == "__main__":
    unittest.main()
