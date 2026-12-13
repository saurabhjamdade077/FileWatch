"""FileWatch, Week 1: print the hash of files you own or may monitor."""
import argparse
import hashlib
from pathlib import Path

CHUNK_SIZE = 4096
DEFAULT_FOLDER = Path(__file__).resolve().parent / "test_folder"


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


def main():
    """Hash the requested file or folder. Return 1 if anything failed."""
    parser = argparse.ArgumentParser(description="Hash a file or every file in a folder.")
    parser.add_argument("path", nargs="?", type=Path, default=DEFAULT_FOLDER,
                        help="file or folder (default: test_folder)")
    parser.add_argument("-a", "--algorithm", choices=["sha256", "sha1"], default="sha256")
    args = parser.parse_args()

    if args.path.is_dir():
        try:
            files = sorted(p for p in args.path.iterdir() if p.is_file())
        except OSError as error:
            detail = error.strerror or str(error)
            print(f"[ERROR] Cannot open folder {args.path}: {detail}")
            return 1
    else:
        files = [args.path]  # a missing path is reported by hash_file

    if not files:
        print("No files found.")

    failed = False
    for path in files:
        digest = hash_file(path, args.algorithm)
        if digest is not None:
            print(f"{digest}  {path.name}")
        else:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
