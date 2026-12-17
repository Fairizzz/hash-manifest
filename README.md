# Hash Manifest

A small, dependency-free SHA-256 manifest tool for release folders and backups.
Works on Windows, Linux and macOS with Python 3.12+.

```console
python hash_manifest.py create ./release -o manifest.json
python hash_manifest.py verify ./release manifest.json
python -m unittest -v
```

Files are read in 1 MiB chunks. The manifest stores relative paths, exact sizes
and SHA-256 digests, with stable ordering for readable Git diffs.
Symbolic links, junctions and `.git` directories are skipped during creation.
The output manifest itself is excluded if it is inside the scanned directory.
Verification rejects traversal paths and linked paths. No files are executed.

Exit codes: `0` success, `1` changed or missing files, `2` invalid input/read error.
Additional unlisted files do not fail verification. A manifest is not a digital
signature: keep the original manifest in a trusted location. Use a stable folder
while creating or verifying a snapshot; concurrent file changes are unsupported.

Built with Python's standard library. No network access or installed packages needed.
