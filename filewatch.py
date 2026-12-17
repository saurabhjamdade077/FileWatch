"""FileWatch: hash files, save baselines, and detect added/modified/deleted changes."""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sys

CHUNK_SIZE = 4096
PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_FOLDER = PROJECT_DIR / "test_folder"
DEFAULT_BASELINE = PROJECT_DIR / "baseline.json"
ALGORITHMS = ["sha256", "sha1"]


def hash_file(path, algorithm="sha256"):
    """Return the file's hex digest, or None if it cannot be read."""
    hasher = hashlib.new(algorithm)
    try:
        with open(path, "rb") as f:  # binary mode works for any file type
            while chunk := f.read(CHUNK_SIZE):
                hasher.update(chunk)
    except OSError as error:  # missing file, no permission, etc.
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot read {path}: {detail}")
        return None
    return hasher.hexdigest()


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


def build_snapshot(folder, algorithm="sha256", exclude=None):
    """Walk folder (including subfolders) and map relative paths to file metadata."""
    folder = Path(folder)
    if not folder.is_dir():
        print(f"[ERROR] Folder not found: {folder}")
        return None

    exclude_resolved = Path(exclude).resolve() if exclude is not None else None
    walk_errors = []

    def on_walk_error(error):
        walk_errors.append(error)

    snapshot = {}
    for root, dirs, files in os.walk(folder, onerror=on_walk_error):
        dirs.sort()
        for filename in sorted(files):
            file_path = Path(root) / filename
            if exclude_resolved is not None and file_path.resolve() == exclude_resolved:
                continue
            digest = hash_file(file_path, algorithm)
            if digest is None:
                return None
            try:
                stat = file_path.stat()
            except OSError as error:
                detail = error.strerror or str(error)
                print(f"[ERROR] Cannot stat {file_path}: {detail}")
                return None
            rel_path = file_path.relative_to(folder).as_posix()
            snapshot[rel_path] = {
                "hash": digest,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }

    if walk_errors:
        error = walk_errors[0]
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot open folder {error.filename or folder}: {detail}")
        return None

    return snapshot


def _create_and_write_baseline(folder, baseline_path=DEFAULT_BASELINE, algorithm="sha256"):
    """Create a snapshot of folder, write baseline_path, and return file count or None."""
    baseline_path = Path(baseline_path)
    snapshot = build_snapshot(folder, algorithm=algorithm, exclude=baseline_path)
    if snapshot is None:
        return None

    payload = {
        "algorithm": algorithm,
        "files": snapshot,
    }
    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with open(baseline_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
    except OSError as error:
        detail = error.strerror or str(error)
        print(f"[ERROR] Cannot write baseline {baseline_path}: {detail}")
        return None

    return len(snapshot)


def save_baseline(folder, baseline_path=DEFAULT_BASELINE, algorithm="sha256"):
    """Create a snapshot of folder and save it to baseline_path as JSON."""
    return _create_and_write_baseline(folder, baseline_path=baseline_path, algorithm=algorithm) is not None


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


def load_baseline(baseline_path=DEFAULT_BASELINE):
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

    if "files" in data or "algorithm" in data:
        files = data.get("files")
        algorithm = data.get("algorithm", "sha256")
        if algorithm not in ALGORITHMS:
            print(f"[ERROR] Unsupported algorithm '{algorithm}' in {baseline_path}.")
            return None
        if not _is_valid_snapshot_map(files):
            print(f"[ERROR] Invalid baseline entries in {baseline_path}.")
            return None
        return files, algorithm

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


def print_change_report(changes, baseline_files, current_files):
    """Print added, modified, and deleted files in separate sections."""
    added = changes["added"]
    modified = changes["modified"]
    deleted = changes["deleted"]

    if not added and not modified and not deleted:
        print("No changes detected.")
        return

    sections = [
        ("Added", added, lambda p: f"  + {p}{_format_entry_details(current_files[p])}"),
        ("Modified", modified, lambda p: f"  ~ {p}{_format_modified_details(baseline_files[p], current_files[p])}"),
        ("Deleted", deleted, lambda p: f"  - {p}{_format_entry_details(baseline_files[p])}"),
    ]
    for title, items, formatter in sections:
        print(f"{title} ({len(items)}):")
        if items:
            for item in items:
                print(formatter(item))
        else:
            print("  (none)")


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


def run_baseline_command(folder, baseline_path, algorithm):
    """Handle the 'baseline' subcommand."""
    count = _create_and_write_baseline(folder, baseline_path=baseline_path, algorithm=algorithm)
    if count is None:
        return 1
    print(f"Baseline saved to {baseline_path} ({count} files, {algorithm}).")
    return 0


def run_check_command(folder, baseline_path, algorithm=None):
    """Handle the 'check' subcommand."""
    loaded = load_baseline(baseline_path)
    if loaded is None:
        return 1
    baseline_files, baseline_algo = loaded
    if baseline_algo is not None and algorithm is not None and algorithm != baseline_algo:
        print(f"[ERROR] Baseline uses {baseline_algo}; cannot check with {algorithm}.")
        return 1
    effective_algo = algorithm or baseline_algo or "sha256"

    current_files = build_snapshot(folder, algorithm=effective_algo, exclude=baseline_path)
    if current_files is None:
        return 1

    changes = compare_snapshots(baseline_files, current_files)
    print_change_report(changes, baseline_files, current_files)
    return 0


def _build_subcommand_parser():
    """Build parser for 'baseline' and 'check' subcommands."""
    parser = argparse.ArgumentParser(
        prog="filewatch.py",
        description="Hash files, save baselines, and detect folder changes.",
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
    return parser


def _build_hash_parser():
    """Build parser for Week 1 default hash mode."""
    parser = argparse.ArgumentParser(
        prog="filewatch.py",
        description="Hash a file or folder, or run 'baseline' / 'check' subcommands.",
        epilog="Subcommands:\n  baseline   save folder snapshot to baseline.json\n  check      compare folder against baseline.json",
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

    if raw_args and raw_args[0] in ("baseline", "check"):
        args = _build_subcommand_parser().parse_args(raw_args)
        if args.command == "baseline":
            return run_baseline_command(args.path, args.baseline, args.algorithm)
        return run_check_command(args.path, args.baseline, args.algorithm)

    args = _build_hash_parser().parse_args(raw_args)
    return run_hash_command(args.path, args.algorithm)


if __name__ == "__main__":
    raise SystemExit(main())
