# FileWatch: Week 1, Hashing Files in Python

## Legal and ethical note
Scanning or attacking systems you do not own, or do not have written permission to test,
is illegal. This tool is only for monitoring my own test folder.

## What it does
Calculates the SHA-256 hash of every file in `test_folder`. A hash is a fixed-length
fingerprint of a file's contents, so changing even one character produces a very different
hash. Comparing hashes therefore shows whether a file has changed.

## Usage
Requires Python 3.8+. No extra packages. On Linux or macOS, use `python3` if `python` is not found.

    python filewatch.py                      # hash everything in test_folder
    python filewatch.py test_folder/file1.txt
    python filewatch.py missing.txt          # shows an error without crashing
    python filewatch.py -a sha1              # use SHA-1 instead

## Sample output

    54545973cd6ce5f46b89336ef5044d17f6ae7b3cf88978ed6533743161d69ef8  file1.txt
    2f797dac1019c591f4d1c99eba0ef9fa03f6bb3c9d7130be755b873aeafd27ba  file2.txt
    61e1e47d533ca197c872c00f81fb0bd3db78cc264ca1d9b3b1734113f1ce6c00  file3.txt
    3aad4569081f0e0c0dc7b414cd7da8f3c1e313334a5bfb2bf7407e4ae8909f1a  file4.txt
    f13235a8608530adb18c62238b51f8007442a65a5578775008ef0e2622c42d6e  file5.txt
    35fb7cc2337d10d618a1bad35c7a9e957c213f00d0ed32f2454b2a99a971c0d8  file6.txt

## Run the tests

    python -m unittest -v

## Project structure

    filewatch.py        main script
    test_filewatch.py   automated tests
    test_folder/        sample files

## Try the change detection
1. Run the script and note the hash of `file1.txt`.
2. Change one character in `file1.txt` and save.
3. Run again. Only that file's hash is different.

## Why SHA-256 over SHA-1
SHA-1 is broken for collision resistance: researchers have produced two different files
with the same SHA-1 hash (the SHAttered attack, 2017). No practical SHA-256 collision is
known. SHA-1 is included here only for comparison.

## Verify the output
    Windows: certutil -hashfile test_folder\file1.txt SHA256
    Linux:   sha256sum test_folder/file1.txt
