#!/usr/bin/env python3
"""Prove that vendor/uniffi_core and vendor/uniffi_macros are the crates.io packages plus their PRODUCT.patch.

For each crate the published archive (from the local cargo cache, else downloaded) must have the SHA-256 in PROVENANCE.json,
PRODUCT.patch must have its recorded SHA-256, and the archive with the patch applied (no fuzz) must equal the vendored tree
file for file. Standard library and `patch` only; the vendored trees are read, never written.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Dict, List

CRATES = ('uniffi_core', 'uniffi_macros')
OWN_FILES = {'PRODUCT.patch', 'PROVENANCE.json'}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree(root: Path) -> Dict[str, str]:
    """Relative path -> SHA-256 of every file. A symlink is reported as such, so it can never match."""
    return {p.relative_to(root).as_posix(): 'symlink' if p.is_symlink() else sha256(p.read_bytes())
            for p in sorted(root.rglob('*')) if p.is_symlink() or p.is_file()}


def archive_bytes(name: str, version: str, checksum: str) -> bytes:
    cached = sorted((Path.home() / '.cargo/registry/cache').glob(f'index.crates.io-*/{name}-{version}.crate'))
    if cached and sha256(cached[0].read_bytes()) == checksum:
        return cached[0].read_bytes()
    url = f'https://static.crates.io/crates/{name}/{name}-{version}.crate'
    request = urllib.request.Request(url, headers={'User-Agent': 'vendored-crate-check'})
    with urllib.request.urlopen(request, timeout=60) as response:  # the URL is https and fixed above
        return bytes(response.read())


def check(crate: Path, archive: bytes) -> List[str]:
    """The problems found in one vendored crate; empty when it is exactly the archive plus the patch."""
    record = json.loads((crate / 'PROVENANCE.json').read_text(encoding='utf-8'))
    patch = (crate / 'PRODUCT.patch').read_bytes()
    if sha256(archive) != record['archive_checksum']:
        return [f'{crate.name}: the archive is not the recorded crates.io package']
    if sha256(patch) != record['product_patch']['sha256']:
        return [f'{crate.name}: PRODUCT.patch differs from its record']
    with tempfile.TemporaryDirectory() as temp:
        with tarfile.open(fileobj=io.BytesIO(archive)) as package:
            package.extractall(temp, filter='data')
        root = Path(temp) / f"{record['package']}-{record['version']}"
        for name in record['removed_upstream_files']:
            (root / name).unlink()
        done = subprocess.run(['patch', '-p1', '-s', '-F0', '--no-backup-if-mismatch'], cwd=root, input=patch,
                              capture_output=True, check=False)
        if done.returncode != 0:
            return [f'{crate.name}: PRODUCT.patch does not apply to the published package']
        expected = tree(root)
    actual = {path: digest for path, digest in tree(crate).items() if path not in OWN_FILES}
    return [f'{crate.name}: {path} is not the published file plus the patch'
            for path in sorted(expected.keys() | actual.keys()) if expected.get(path) != actual.get(path)]


def main() -> int:
    vendor = Path(__file__).resolve().parents[2] / 'vendor'
    problems: List[str] = []
    for name in CRATES:
        record = json.loads((vendor / name / 'PROVENANCE.json').read_text(encoding='utf-8'))
        problems += check(vendor / name, archive_bytes(name, record['version'], record['archive_checksum']))
    for problem in problems:
        print(f'error: {problem}', file=sys.stderr)
    if not problems:
        print('vendored UniFFI crates: published package plus patch, verified')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
