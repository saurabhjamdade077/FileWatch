# FileWatch: Hashing, Baselines, and Change Detection

## Legal and ethical note
Scanning or attacking systems you do not own, or do not have written permission to test,
is illegal. This tool is only for monitoring my own test folder.

## What it does
- **Hash mode (Week 1):** Calculates the SHA-256 (or SHA-1) hash of a file or folder.
- **Baseline & check mode (Week 2):** Walks a folder recursively (including subfolders), saves relative file paths, SHA-256 hashes, file sizes, and modified times to `baseline.json`, and compares later snapshots to report **Added**, **Modified**, and **Deleted** files.

## Usage
Requires Python 3.8+ (uses only the Python standard library; `pytest` is used for running tests).

### Save a baseline and check for changes
    python filewatch.py baseline                         # snapshot test_folder into baseline.json
    python filewatch.py check                            # compare test_folder against baseline.json
    python filewatch.py baseline path\to\dir -b out.json # custom folder and baseline file
    python filewatch.py check path\to\dir -b out.json    # check custom folder against out.json

### Hash files directly (Week 1 mode)
    python filewatch.py                                  # hash everything in test_folder
    python filewatch.py test_folder/file1.txt            # hash a single file
    python filewatch.py missing.txt                      # shows an error without crashing
    python filewatch.py -a sha1                          # use SHA-1 instead

## Sample check output
    Added (1):
      + subfolder/new.txt (12 bytes, modified 2026-12-17 23:15:00)

    Modified (1):
      ~ file1.txt (16 -> 24 bytes, modified 2026-12-17 23:15:10)

    Deleted (1):
      - file2.txt (25 bytes, modified 2026-12-13 14:50:00)

## Run the tests
    python -m pytest -v

## Project structure
    filewatch.py        main script
    test_filewatch.py   automated pytest and unittest tests
    test_folder/        sample files

## Verify the output
    Windows: certutil -hashfile test_folder\file1.txt SHA256
    Linux:   sha256sum test_folder/file1.txt
