"""Tests for check_vendored_uniffi.py: a synthetic crate, archive and patch, then each way they can disagree."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'check_vendored_uniffi.py'
_spec = importlib.util.spec_from_file_location('check_vendored_uniffi', SCRIPT)
assert _spec is not None and _spec.loader is not None
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)

PATCH = b'--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n one\n+two\n'


def archive() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as package:
        for name, data in (('Cargo.lock', b'lock\n'), ('src/lib.rs', b'one\n'), ('src/same.rs', b'same\n')):
            info = tarfile.TarInfo(f'demo-1.0.0/{name}')
            info.size = len(data)
            package.addfile(info, io.BytesIO(data))
    return out.getvalue()


class VendoredCrate(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix='vendored-crate-')
        self.addCleanup(temp.cleanup)
        self.crate = Path(temp.name) / 'demo'
        (self.crate / 'src').mkdir(parents=True)
        self.archive = archive()
        (self.crate / 'src/lib.rs').write_bytes(b'one\ntwo\n')
        (self.crate / 'src/same.rs').write_bytes(b'same\n')
        (self.crate / 'PRODUCT.patch').write_bytes(PATCH)
        self.record = {'package': 'demo', 'version': '1.0.0', 'archive_checksum': hashlib.sha256(self.archive).hexdigest(),
                       'removed_upstream_files': ['Cargo.lock'], 'product_patch': {'sha256': hashlib.sha256(PATCH).hexdigest()}}
        self.write_record()

    def write_record(self) -> None:
        (self.crate / 'PROVENANCE.json').write_text(json.dumps(self.record), encoding='utf-8')

    def problems(self) -> list[str]:
        return list(C.check(self.crate, self.archive))

    def test_the_package_plus_its_patch_passes(self) -> None:
        self.assertEqual(self.problems(), [])

    def test_an_edit_outside_the_patch_is_named(self) -> None:
        (self.crate / 'src/same.rs').write_bytes(b'changed\n')
        self.assertEqual(self.problems(), ['demo: src/same.rs is not the published file plus the patch'])

    def test_an_added_or_missing_file_is_named(self) -> None:
        (self.crate / 'src/extra.rs').write_bytes(b'x')
        (self.crate / 'src/same.rs').unlink()
        self.assertEqual([p.split()[1] for p in self.problems()], ['src/extra.rs', 'src/same.rs'])

    def test_a_symlink_never_matches(self) -> None:
        (self.crate / 'src/same.rs').unlink()
        (self.crate / 'src/same.rs').symlink_to('lib.rs')
        self.assertEqual(len(self.problems()), 1)

    def test_a_patch_that_is_not_the_recorded_one_refuses(self) -> None:
        (self.crate / 'PRODUCT.patch').write_bytes(PATCH + b'\n')
        self.assertEqual(self.problems(), ['demo: PRODUCT.patch differs from its record'])

    def test_a_patch_that_does_not_apply_refuses(self) -> None:
        wrong = PATCH.replace(b' one', b' uno')
        (self.crate / 'PRODUCT.patch').write_bytes(wrong)
        self.record['product_patch'] = {'sha256': hashlib.sha256(wrong).hexdigest()}
        self.write_record()
        self.assertEqual(self.problems(), ['demo: PRODUCT.patch does not apply to the published package'])

    def test_another_archive_refuses(self) -> None:
        self.record['archive_checksum'] = '0' * 64
        self.write_record()
        self.assertEqual(self.problems(), ['demo: the archive is not the recorded crates.io package'])

    def test_the_repository_carries_a_licence_for_the_vendored_code(self) -> None:
        text = (SCRIPT.parents[2] / 'vendor/LICENSE-MPL-2.0').read_text(encoding='utf-8')
        self.assertTrue(text.startswith('Mozilla Public License Version 2.0'))


if __name__ == '__main__':
    unittest.main()
