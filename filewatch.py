"""FileWatch: hash files, save baselines, check changes, and monitor folders continuously."""
import argparse
import ctypes
from datetime import datetime
import errno
import fnmatch
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import sys
import time

CHUNK_SIZE = 4096
PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_FOLDER = PROJECT_DIR / "test_folder"
DEFAULT_BASELINE = PROJECT_DIR / "baseline.json"
DEFAULT_CONFIG = PROJECT_DIR / "config.json"
DEFAULT_LOG = PROJECT_DIR / "filewatch.log"
DEFAULT_INTERVAL = 5.0
ALGORITHMS = ["sha256", "sha1"]
HMAC_ENV_VAR = "FILEWATCH_HMAC_KEY"
DEFAULT_IGNORE_PATTERNS = [
    "*.tmp",
    "*.swp",
    "*.pyc",
    "__pycache__",
    ".git",
    ".pytest_cache",
    "filewatch.log",
    "baseline.json",
    "config.json",
]

ANSI_RESET = "\033[0m"
ANSI_BOLD_RED = "\033[1;91m"
ANSI_RED = "\033[91m"
ANSI_GREEN = "\033[92m"
ANSI_YELLOW = "\033[93m"
ANSI_CYAN = "\033[96m"


def _enable_windows_ansi():
    """Enable ANSI escape processing on Windows consoles when available."""
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _should_use_color():
    """Return True when terminal color output should be used."""
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _colorize(text, code, use_color):
    """Wrap text in ANSI color codes when enabled."""
    if not use_color:
        return text
    return f"{code}{text}{ANSI_RESET}"


def hash_file(path, algorithm="sha256", quiet=False):
    """Return the file's hex digest, or None if it cannot be read."""
    hasher = hashlib.new(algorithm)
    try:
        with open(path, "rb") as f:  # binary mode works for any file type
            while chunk := f.read(CHUNK_SIZE):
                hasher.update(chunk)
    except OSError as error:  # missing file, no permission, etc.
        if not quiet:
            detail = error.strerror or str(error)
            print(f"[ERROR] Cannot read {path}: {detail}")
        return None
    return hasher.hexdigest()


def _hash_file_with_error(path, algorithm="sha256"):
    """Return (digest, error) so callers can distinguish missing vs. locked files."""
    hasher = hashlib.new(algorithm)
    try:
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                hasher.update(chunk)
    except OSError as error:
        return None, error
    return hasher.hexdigest(), None


def _entry_hash(entry):
    """Extract the hash string from either a metadata dict or a raw hash string."""
    return entry["hash"] if isinstance(entry, dict) else entry


def _format_mtime(mtime):
    """Format a POSIX timestamp as a readable local date/time, or None if invalid."""
    if isinstance(mtime, bool) or not isinstance(mtime, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return None


def _format_entry_details(entry):
    """Format optional file size and modified time metadata for display."""
    if not isinstance(entry, dict):
        return ""
    parts = []
    size = entry.get("size")
    if isinstance(size, int) and not isinstance(size, bool):
        parts.append(f"{size} bytes")
    timestamp = _format_mtime(entry.get("mtime"))
    if timestamp is not None:
        parts.append(f"modified {timestamp}")
    return f" ({', '.join(parts)})" if parts else ""


def _format_modified_details(old_entry, new_entry):
    """Format old vs. new size and modified time for a changed file."""
    if not isinstance(new_entry, dict):
        return ""
    parts = []
    old_size = old_entry.get("size") if isinstance(old_entry, dict) else None
    new_size = new_entry.get("size")
    if (
        isinstance(old_size, int)
        and not isinstance(old_size, bool)
        and isinstance(new_size, int)
        and not isinstance(new_size, bool)
    ):
        parts.append(f"{old_size} -> {new_size} bytes")
    elif isinstance(new_size, int) and not isinstance(new_size, bool):
        parts.append(f"{new_size} bytes")
    timestamp = _format_mtime(new_entry.get("mtime"))
    if timestamp is not None:
        parts.append(f"modified {timestamp}")
    return f" ({', '.join(parts)})" if parts else ""


def load_ignore_patterns(config_path=None):
    """Load ignore patterns from JSON config, or return None on error."""
    if config_path is None:
        if not DEFAULT_CONFIG.exists():
            return list(DEFAULT_IGNORE_PATTERNS)
        config_path = DEFAULT_CONFIG

    config_path = Path(config_path)
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as error:
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot read config {config_path}: {detail}")
        return None
    except json.JSONDecodeError as error:
        print(f"[ERROR] Invalid config JSON in {config_path}: {error}")
        return None

    if not isinstance(data, dict) or not isinstance(data.get("ignore", []), list):
        print(f"[ERROR] Invalid config format in {config_path}: 'ignore' must be a list.")
        return None

    patterns = data.get("ignore", [])
    if not all(isinstance(p, str) for p in patterns):
        print(f"[ERROR] Invalid config format in {config_path}: all ignore patterns must be strings.")
        return None

    return patterns


def is_ignored(rel_path, patterns):
    """Return True if rel_path or any of its path segments matches an ignore pattern."""
    if not patterns:
        return False
    posix_path = Path(rel_path).as_posix().strip("/")
    if not posix_path or posix_path == ".":
        return False
    parts = posix_path.split("/")
    for raw_pattern in patterns:
        pattern = raw_pattern.strip().replace("\\", "/").strip("/")
        if not pattern:
            continue
        if fnmatch.fnmatch(posix_path, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def _resolve_optional_paths(paths):
    """Resolve a collection of paths safely for exclusion matching."""
    resolved = set()
    for path in paths or ():
        if path is None:
            continue
        try:
            resolved.add(Path(path).resolve())
        except OSError:
            resolved.add(Path(os.path.abspath(path)))
    return resolved


def scan_folder(
    folder,
    algorithm="sha256",
    exclude=None,
    exclude_paths=None,
    ignore_patterns=(),
    ignore_errors=False,
    logger=None,
):
    """Walk folder recursively and return (snapshot, locked_files, locked_dirs), or (None, set(), set()) on fatal error."""
    folder = Path(folder)
    if not folder.is_dir():
        msg = f"Folder not found: {folder}"
        if logger is not None:
            logger.error(msg)
        else:
            print(f"[ERROR] {msg}")
        return None, set(), set()

    to_exclude = list(exclude_paths or ())
    if exclude is not None:
        to_exclude.append(exclude)
    excluded = _resolve_optional_paths(to_exclude)

    walk_errors = []

    def on_walk_error(error):
        walk_errors.append(error)

    snapshot = {}
    locked_files = set()
    locked_dirs = set()

    for root, dirs, files in os.walk(folder, onerror=on_walk_error):
        root_path = Path(root)
        rel_dir = root_path.relative_to(folder).as_posix()

        kept_dirs = []
        for dirname in sorted(dirs):
            dir_rel = dirname if rel_dir == "." else f"{rel_dir}/{dirname}"
            if not is_ignored(dir_rel, ignore_patterns):
                kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for filename in sorted(files):
            file_rel = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            if is_ignored(file_rel, ignore_patterns):
                continue

            file_path = root_path / filename
            try:
                resolved_file = file_path.resolve()
            except OSError:
                resolved_file = Path(os.path.abspath(file_path))
            if resolved_file in excluded:
                continue

            digest, read_err = _hash_file_with_error(file_path, algorithm)
            if read_err is not None:
                if not ignore_errors:
                    detail = read_err.strerror or str(read_err)
                    print(f"[ERROR] Cannot read {file_path}: {detail}")
                    return None, set(), set()
                if read_err.errno == errno.ENOENT:
                    msg = f"File disappeared during scan: {file_rel}"
                    if logger is not None:
                        logger.warning(msg)
                    continue
                detail = read_err.strerror or str(read_err)
                msg = f"Cannot read {file_rel}: {detail}"
                if logger is not None:
                    logger.warning(msg)
                else:
                    print(f"[WARNING] {msg}")
                locked_files.add(file_rel)
                continue

            try:
                stat = file_path.stat()
            except OSError as stat_err:
                if not ignore_errors:
                    detail = stat_err.strerror or str(stat_err)
                    print(f"[ERROR] Cannot stat {file_path}: {detail}")
                    return None, set(), set()
                if stat_err.errno == errno.ENOENT:
                    if logger is not None:
                        logger.warning("File disappeared during scan: %s", file_rel)
                    continue
                detail = stat_err.strerror or str(stat_err)
                if logger is not None:
                    logger.warning("Cannot stat %s: %s", file_rel, detail)
                locked_files.add(file_rel)
                continue

            snapshot[file_rel] = {
                "hash": digest,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }

    if walk_errors:
        if not ignore_errors:
            error = walk_errors[0]
            detail = error.strerror or str(error)
            print(f"[ERROR] Cannot open folder {error.filename or folder}: {detail}")
            return None, set(), set()

        for error in walk_errors:
            failed_path = Path(error.filename) if error.filename else folder
            try:
                rel_failed = failed_path.relative_to(folder).as_posix()
            except ValueError:
                rel_failed = str(failed_path)
            if rel_failed != "." and is_ignored(rel_failed, ignore_patterns):
                continue
            detail = error.strerror or str(error)
            msg = f"Cannot access folder {rel_failed}: {detail}"
            if logger is not None:
                logger.warning(msg)
            else:
                print(f"[WARNING] {msg}")
            if error.errno != errno.ENOENT:
                locked_dirs.add(rel_failed)

    return snapshot, locked_files, locked_dirs


def build_snapshot(folder, algorithm="sha256", exclude=None, ignore_patterns=()):
    """Walk folder (including subfolders) and map relative paths to file metadata."""
    snapshot, _, _ = scan_folder(
        folder,
        algorithm=algorithm,
        exclude=exclude,
        ignore_patterns=ignore_patterns,
        ignore_errors=False,
    )
    return snapshot


def resolve_hmac_key(hmac_key=None, key_file=None):
    """Resolve optional HMAC key bytes from explicit value, key file, or environment."""
    if hmac_key is not None:
        return hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key

    if key_file is not None:
        key_path = Path(key_file)
        try:
            raw = key_path.read_text(encoding="utf-8").strip()
        except OSError as error:
            detail = error.strerror or str(error)
            print(f"[ERROR] Cannot read HMAC key file {key_path}: {detail}")
            return False
        if not raw:
            print(f"[ERROR] HMAC key file {key_path} is empty.")
            return False
        return raw.encode("utf-8")

    env_val = os.environ.get(HMAC_ENV_VAR)
    if env_val:
        return env_val.encode("utf-8")
    return None


def compute_baseline_hmac(algorithm, files, key_bytes):
    """Compute hex HMAC-SHA256 over canonical baseline contents."""
    canonical = json.dumps(
        {"algorithm": algorithm, "files": files},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()


def _create_and_write_baseline(
    folder,
    baseline_path=DEFAULT_BASELINE,
    algorithm="sha256",
    ignore_patterns=(),
    hmac_key=None,
):
    """Create a snapshot of folder, write baseline_path, and return file count or None."""
    baseline_path = Path(baseline_path)
    snapshot = build_snapshot(
        folder,
        algorithm=algorithm,
        exclude=baseline_path,
        ignore_patterns=ignore_patterns,
    )
    if snapshot is None:
        return None

    payload = {
        "algorithm": algorithm,
        "files": snapshot,
    }
    if hmac_key is not None:
        payload["hmac"] = compute_baseline_hmac(algorithm, snapshot, hmac_key)

    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with open(baseline_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
    except OSError as error:
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot write baseline {baseline_path}: {detail}")
        return None

    return len(snapshot)


def save_baseline(
    folder,
    baseline_path=DEFAULT_BASELINE,
    algorithm="sha256",
    ignore_patterns=(),
    hmac_key=None,
):
    """Create a snapshot of folder and save it to baseline_path as JSON."""
    return (
        _create_and_write_baseline(
            folder,
            baseline_path=baseline_path,
            algorithm=algorithm,
            ignore_patterns=ignore_patterns,
            hmac_key=hmac_key,
        )
        is not None
    )


def _is_valid_snapshot_map(files):
    """Return True if files maps string paths to hash strings or dicts containing a string hash."""
    if not isinstance(files, dict):
        return False
    for path, entry in files.items():
        if not isinstance(path, str):
            return False
        if isinstance(entry, str):
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("hash"), str):
            return False
    return True


def load_baseline(baseline_path=DEFAULT_BASELINE, hmac_key=None):
    """Load baseline JSON and return (files_dict, algorithm_or_none), or None on error."""
    baseline_path = Path(baseline_path)
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as error:
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot read baseline {baseline_path}: {detail}")
        return None
    except json.JSONDecodeError as error:
        print(f"[ERROR] Invalid baseline JSON in {baseline_path}: {error}")
        return None

    if not isinstance(data, dict):
        print(f"[ERROR] Invalid baseline format in {baseline_path}.")
        return None

    if "files" in data or "algorithm" in data or "hmac" in data:
        files = data.get("files")
        algorithm = data.get("algorithm", "sha256")
        if algorithm not in ALGORITHMS:
            print(f"[ERROR] Unsupported algorithm '{algorithm}' in {baseline_path}.")
            return None
        if not _is_valid_snapshot_map(files):
            print(f"[ERROR] Invalid baseline entries in {baseline_path}.")
            return None

        stored_hmac = data.get("hmac")
        if stored_hmac is not None:
            if not isinstance(stored_hmac, str):
                print(f"[ERROR] Invalid HMAC signature in {baseline_path}.")
                return None
            if hmac_key is None:
                print(
                    f"[ERROR] Baseline {baseline_path} is HMAC-signed. "
                    f"Provide --key-file or set {HMAC_ENV_VAR} to verify it."
                )
                return None
            expected = compute_baseline_hmac(algorithm, files, hmac_key)
            if not hmac.compare_digest(stored_hmac, expected):
                print(f"[ALERT] Baseline tampering detected! HMAC verification failed for {baseline_path}.")
                return None
        elif hmac_key is not None:
            print(f"[ALERT] Baseline tampering or missing signature: {baseline_path} has no HMAC.")
            return None

        return files, algorithm

    if hmac_key is not None:
        print(f"[ALERT] Baseline tampering or missing signature: {baseline_path} has no HMAC.")
        return None

    if not _is_valid_snapshot_map(data):
        print(f"[ERROR] Invalid baseline entries in {baseline_path}.")
        return None
    return data, None


def compare_snapshots(baseline_files, current_files):
    """Compare two path-to-metadata snapshots and return added, modified, and deleted lists."""
    baseline_paths = set(baseline_files.keys())
    current_paths = set(current_files.keys())

    added = sorted(current_paths - baseline_paths)
    deleted = sorted(baseline_paths - current_paths)
    modified = sorted(
        path for path in (baseline_paths & current_paths)
        if _entry_hash(current_files[path]) != _entry_hash(baseline_files[path])
    )
    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
    }


def _preserve_locked_entries(previous_files, current_files, locked_files, locked_dirs):
    """Keep previous entries for locked files/dirs so temporary permission errors don't look like deletions."""
    if not locked_files and not locked_dirs:
        return current_files

    merged = dict(current_files)
    dir_prefixes = [f"{d}/" for d in locked_dirs if d != "."]
    include_root = "." in locked_dirs

    for rel_path, entry in previous_files.items():
        if rel_path in merged:
            continue
        if (
            include_root
            or rel_path in locked_files
            or any(rel_path.startswith(prefix) for prefix in dir_prefixes)
        ):
            merged[rel_path] = entry
    return merged


def print_change_report(changes, baseline_files, current_files, use_color=False):
    """Print added, modified, and deleted files in separate sections."""
    added = changes["added"]
    modified = changes["modified"]
    deleted = changes["deleted"]

    if not added and not modified and not deleted:
        print("No changes detected.")
        return

    sections = [
        ("Added", ANSI_GREEN, added, lambda p: f"  + {p}{_format_entry_details(current_files[p])}"),
        ("Modified", ANSI_YELLOW, modified, lambda p: f"  ~ {p}{_format_modified_details(baseline_files[p], current_files[p])}"),
        ("Deleted", ANSI_RED, deleted, lambda p: f"  - {p}{_format_entry_details(baseline_files[p])}"),
    ]
    for title, color, items, formatter in sections:
        print(_colorize(f"{title} ({len(items)}):", color, use_color))
        if items:
            for item in items:
                print(_colorize(formatter(item), color, use_color))
        else:
            print("  (none)")


def setup_logger(log_path=DEFAULT_LOG):
    """Configure a dedicated FileWatch logger writing timestamped entries to log_path."""
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("filewatch")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    return logger, handler


def _close_logger(logger, handler):
    """Close and detach a file handler cleanly."""
    if logger is not None and handler is not None:
        logger.removeHandler(handler)
        handler.close()


def _log_changes(logger, changes, previous_files, current_files):
    """Write structured log lines for each detected change."""
    for path in changes["added"]:
        logger.warning("ADDED %s%s", path, _format_entry_details(current_files[path]))
    for path in changes["modified"]:
        logger.warning("MODIFIED %s%s", path, _format_modified_details(previous_files[path], current_files[path]))
    for path in changes["deleted"]:
        logger.warning("DELETED %s%s", path, _format_entry_details(previous_files[path]))


def _print_alert_banner(changes, previous_files, current_files, use_color):
    """Display a clear coloured terminal alert when changes are detected."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(changes["added"]) + len(changes["modified"]) + len(changes["deleted"])
    banner = f"[ALERT {timestamp}] {total} change(s) detected!"
    print(_colorize(banner, ANSI_BOLD_RED, use_color))
    print_change_report(changes, previous_files, current_files, use_color=use_color)


def watch_folder(
    folder,
    baseline_path=DEFAULT_BASELINE,
    interval=DEFAULT_INTERVAL,
    algorithm=None,
    ignore_patterns=(),
    log_path=DEFAULT_LOG,
    hmac_key=None,
    sleep_fn=None,
    max_cycles=None,
    use_color=None,
):
    """Continuously monitor folder against baseline_path every interval seconds."""
    if interval <= 0:
        print("[ERROR] Interval must be greater than 0 seconds.")
        return 1

    sleep = time.sleep if sleep_fn is None else sleep_fn

    folder = Path(folder)
    baseline_path = Path(baseline_path)
    log_path = Path(log_path)
    if not folder.is_dir():
        print(f"[ERROR] Folder not found: {folder}")
        return 1

    loaded = load_baseline(baseline_path, hmac_key=hmac_key)
    if loaded is None:
        return 1
    baseline_files, baseline_algo = loaded
    if baseline_algo is not None and algorithm is not None and algorithm != baseline_algo:
        print(f"[ERROR] Baseline uses {baseline_algo}; cannot watch with {algorithm}.")
        return 1
    effective_algo = algorithm or baseline_algo or "sha256"

    _enable_windows_ansi()
    color_enabled = _should_use_color() if use_color is None else use_color

    try:
        logger, handler = setup_logger(log_path)
    except OSError as error:
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot open log file {log_path}: {detail}")
        return 1

    previous_files = dict(baseline_files)
    exclude_paths = [baseline_path, log_path]
    logger.info(
        "Started watching %s (interval=%ss, algorithm=%s, baseline=%s)",
        folder,
        interval,
        effective_algo,
        baseline_path,
    )
    print(
        _colorize(
            f"Watching {folder} every {interval}s (logging to {log_path}). Press Ctrl+C to stop.",
            ANSI_CYAN,
            color_enabled,
        ),
        flush=True,
    )

    cycles = 0
    try:
        while max_cycles is None or cycles < max_cycles:
            if hmac_key is not None and load_baseline(baseline_path, hmac_key=hmac_key) is None:
                logger.critical("Baseline tampering detected in %s", baseline_path)
                print(_colorize("[ALERT] Baseline integrity check failed! Stopping monitor.", ANSI_BOLD_RED, color_enabled))
                return 1

            current_files, locked_files, locked_dirs = scan_folder(
                folder,
                algorithm=effective_algo,
                exclude_paths=exclude_paths,
                ignore_patterns=ignore_patterns,
                ignore_errors=True,
                logger=logger,
            )
            if current_files is not None:
                effective_current = _preserve_locked_entries(
                    previous_files,
                    current_files,
                    locked_files,
                    locked_dirs,
                )
                changes = compare_snapshots(previous_files, effective_current)
                if changes["added"] or changes["modified"] or changes["deleted"]:
                    _log_changes(logger, changes, previous_files, effective_current)
                    _print_alert_banner(changes, previous_files, effective_current, color_enabled)
                    sys.stdout.flush()
                previous_files = effective_current

            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            sleep(interval)
    except KeyboardInterrupt:
        logger.info("Monitor stopped by user (Ctrl+C).")
        print("\nMonitor stopped cleanly.")
        return 0
    finally:
        _close_logger(logger, handler)

    return 0


def run_hash_command(path, algorithm):
    """Hash a single file or all files directly inside a folder (Week 1 mode)."""
    if path.is_dir():
        try:
            files = sorted(p for p in path.iterdir() if p.is_file())
        except OSError as error:
            detail = error.strerror or str(error)
            print(f"[ERROR] Cannot open folder {path}: {detail}")
            return 1
    else:
        files = [path]  # a missing path is reported by hash_file

    if not files:
        print("No files found.")

    failed = False
    for file_path in files:
        digest = hash_file(file_path, algorithm)
        if digest is not None:
            print(f"{digest}  {file_path.name}")
        else:
            failed = True
    return 1 if failed else 0


def run_baseline_command(folder, baseline_path, algorithm, config_path=None, hmac_key=None):
    """Handle the 'baseline' subcommand."""
    ignore_patterns = load_ignore_patterns(config_path)
    if ignore_patterns is None:
        return 1
    count = _create_and_write_baseline(
        folder,
        baseline_path=baseline_path,
        algorithm=algorithm,
        ignore_patterns=ignore_patterns,
        hmac_key=hmac_key,
    )
    if count is None:
        return 1
    signed_note = ", HMAC-signed" if hmac_key is not None else ""
    print(f"Baseline saved to {baseline_path} ({count} files, {algorithm}{signed_note}).")
    return 0


def run_check_command(folder, baseline_path, algorithm=None, config_path=None, hmac_key=None):
    """Handle the 'check' subcommand."""
    ignore_patterns = load_ignore_patterns(config_path)
    if ignore_patterns is None:
        return 1
    loaded = load_baseline(baseline_path, hmac_key=hmac_key)
    if loaded is None:
        return 1
    baseline_files, baseline_algo = loaded
    if baseline_algo is not None and algorithm is not None and algorithm != baseline_algo:
        print(f"[ERROR] Baseline uses {baseline_algo}; cannot check with {algorithm}.")
        return 1
    effective_algo = algorithm or baseline_algo or "sha256"

    current_files = build_snapshot(
        folder,
        algorithm=effective_algo,
        exclude=baseline_path,
        ignore_patterns=ignore_patterns,
    )
    if current_files is None:
        return 1

    changes = compare_snapshots(baseline_files, current_files)
    _enable_windows_ansi()
    print_change_report(changes, baseline_files, current_files, use_color=_should_use_color())
    return 0


def _add_security_and_config_args(subparser):
    """Attach shared config and optional HMAC arguments to a subcommand parser."""
    subparser.add_argument(
        "-c", "--config", type=Path, default=None,
        help="path to JSON ignore config (default: config.json if present)",
    )
    subparser.add_argument(
        "--key-file", type=Path, default=None,
        help=f"path to HMAC secret key file (or set {HMAC_ENV_VAR})",
    )
    subparser.add_argument(
        "--hmac-key", default=None,
        help=f"HMAC secret key string (prefer --key-file or {HMAC_ENV_VAR})",
    )


def _build_subcommand_parser():
    """Build parser for 'baseline', 'check', and 'watch' subcommands."""
    parser = argparse.ArgumentParser(
        prog="filewatch.py",
        description="Hash files, save baselines, check changes, and monitor folders.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="walk folder (including subfolders) and save hashes to baseline.json",
    )
    baseline_parser.add_argument(
        "path", nargs="?", type=Path, default=DEFAULT_FOLDER,
        help="folder to snapshot (default: test_folder)",
    )
    baseline_parser.add_argument(
        "-b", "--baseline", type=Path, default=DEFAULT_BASELINE,
        help="path to baseline JSON file (default: baseline.json)",
    )
    baseline_parser.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256")
    _add_security_and_config_args(baseline_parser)

    check_parser = subparsers.add_parser(
        "check",
        help="compare folder against baseline.json and report changes",
    )
    check_parser.add_argument(
        "path", nargs="?", type=Path, default=DEFAULT_FOLDER,
        help="folder to check (default: test_folder)",
    )
    check_parser.add_argument(
        "-b", "--baseline", type=Path, default=DEFAULT_BASELINE,
        help="path to baseline JSON file (default: baseline.json)",
    )
    check_parser.add_argument("-a", "--algorithm", choices=ALGORITHMS, default=None)
    _add_security_and_config_args(check_parser)

    watch_parser = subparsers.add_parser(
        "watch",
        help="continuously monitor folder, log changes, and print alerts",
    )
    watch_parser.add_argument(
        "path", nargs="?", type=Path, default=DEFAULT_FOLDER,
        help="folder to monitor (default: test_folder)",
    )
    watch_parser.add_argument(
        "-b", "--baseline", type=Path, default=DEFAULT_BASELINE,
        help="path to baseline JSON file (default: baseline.json)",
    )
    watch_parser.add_argument(
        "-i", "--interval", type=float, default=DEFAULT_INTERVAL,
        help="seconds between scans (default: 5)",
    )
    watch_parser.add_argument(
        "-l", "--log", type=Path, default=DEFAULT_LOG,
        help="path to log file (default: filewatch.log)",
    )
    watch_parser.add_argument("-a", "--algorithm", choices=ALGORITHMS, default=None)
    _add_security_and_config_args(watch_parser)
    return parser


def _build_hash_parser():
    """Build parser for Week 1 default hash mode."""
    parser = argparse.ArgumentParser(
        prog="filewatch.py",
        description="Hash a file or folder, or run 'baseline' / 'check' / 'watch' subcommands.",
        epilog=(
            "Subcommands:\n"
            "  baseline   save folder snapshot to baseline.json\n"
            "  check      compare folder against baseline.json\n"
            "  watch      continuously monitor folder, log changes, and alert"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "path", nargs="?", type=Path, default=DEFAULT_FOLDER,
        help="file or folder (default: test_folder)",
    )
    parser.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256")
    return parser


def main(argv=None):
    """Run FileWatch CLI. Return 0 on success, 1 on error."""
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if raw_args and raw_args[0] in ("baseline", "check", "watch"):
        args = _build_subcommand_parser().parse_args(raw_args)
        hmac_key = resolve_hmac_key(args.hmac_key, args.key_file)
        if hmac_key is False:
            return 1
        if args.command == "baseline":
            return run_baseline_command(
                args.path,
                args.baseline,
                args.algorithm,
                config_path=args.config,
                hmac_key=hmac_key,
            )
        if args.command == "check":
            return run_check_command(
                args.path,
                args.baseline,
                args.algorithm,
                config_path=args.config,
                hmac_key=hmac_key,
            )
        ignore_patterns = load_ignore_patterns(args.config)
        if ignore_patterns is None:
            return 1
        return watch_folder(
            args.path,
            baseline_path=args.baseline,
            interval=args.interval,
            algorithm=args.algorithm,
            ignore_patterns=ignore_patterns,
            log_path=args.log,
            hmac_key=hmac_key,
        )

    args = _build_hash_parser().parse_args(raw_args)
    return run_hash_command(args.path, args.algorithm)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nMonitor stopped cleanly.")
        raise SystemExit(0)
