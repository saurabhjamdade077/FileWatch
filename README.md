# FileWatch: File Integrity Monitor

## Legal and ethical note
Scanning or attacking systems you do not own, or do not have written permission to test,
is illegal. This tool is only for monitoring my own test folder.

## What it does
- **Hash mode (Week 1):** Calculates the SHA-256 (or SHA-1) hash of a file or folder.
- **Baseline & check mode (Week 2):** Walks a folder recursively (including subfolders), saves relative file paths, SHA-256 hashes, file sizes, and modified times to `baseline.json`, and compares later snapshots to report **Added**, **Modified**, and **Deleted** files.
- **Continuous monitor & alerts (Week 3):** Runs `watch` on a configurable interval, ignores patterns from `config.json` (such as `*.tmp` and `.git`), logs timestamped changes and permission/missing-file warnings to `filewatch.log`, displays coloured terminal alerts, exits cleanly on `Ctrl+C`, and optionally signs/verifies `baseline.json` with HMAC-SHA256.

## Usage
Requires Python 3.8+ (uses only the Python standard library; `pytest` is used for running tests).

### Save a baseline and monitor continuously
    python filewatch.py baseline                           # snapshot test_folder into baseline.json
    python filewatch.py check                              # compare test_folder against baseline.json
    python filewatch.py watch                              # monitor test_folder every 5 seconds
    python filewatch.py watch -i 2                         # monitor every 2 seconds
    python filewatch.py watch path\to\dir -b out.json -i 3 # custom folder, baseline, and interval

Press **Ctrl+C** to stop monitoring cleanly without a traceback.

### Ignore rules (`config.json`)
`config.json` defines `fnmatch` patterns excluded from snapshots and alerts:

```json
{
  "ignore": [
    "*.tmp",
    "*.swp",
    "*.pyc",
    "__pycache__",
    ".git",
    ".pytest_cache",
    "filewatch.log",
    "baseline.json",
    "config.json"
  ]
}
```

### Optional HMAC baseline signing
Protect `baseline.json` against tampering using a key file (or the `FILEWATCH_HMAC_KEY` environment variable):

    python filewatch.py baseline --key-file filewatch.key
    python filewatch.py check --key-file filewatch.key
    python filewatch.py watch --key-file filewatch.key

### Hash files directly (Week 1 mode)
    python filewatch.py                                    # hash everything in test_folder
    python filewatch.py test_folder/file1.txt              # hash a single file
    python filewatch.py missing.txt                        # shows an error without crashing
    python filewatch.py -a sha1                            # use SHA-1 instead

## Sample check / watch output
    [ALERT 2026-12-29 14:35:00] 2 change(s) detected!
    Added (1):
      + subfolder/new.txt (12 bytes, modified 2026-12-29 14:34:58)
    Modified (1):
      ~ file1.txt (16 -> 24 bytes, modified 2026-12-29 14:34:59)
    Deleted (0):
      (none)

## Run the tests
    python -m pytest -v

## Project structure
    filewatch.py        main script
    config.json         ignore pattern configuration
    baseline.json       saved snapshot of test_folder
    test_filewatch.py   automated pytest and unittest tests
    test_folder/        sample files

## Verify the output
    Windows: certutil -hashfile test_folder\file1.txt SHA256
    Linux:   sha256sum test_folder/file1.txt
