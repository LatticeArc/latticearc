#!/usr/bin/env python3
"""Tests for scripts/ffi/ffi_cleanup.py on the synthetic fixture in scripts/ffi/tests/fixture.

Each test starts from the checked-in raw bindings, policy, inventory and reviewed diffs of the fixture and changes one
thing; the engine must refuse every change that is not the reviewed cleanup, and write nothing when it refuses.

    python3 -m unittest discover -s scripts/ffi/tests -p 'test_*.py'
"""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Dict, Iterator

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
FIXTURE = HERE / 'fixture'
POLICY_PATH = FIXTURE / 'policy.json'
INVENTORY_PATH = FIXTURE / 'inventory.json'
RAW = {'swift': FIXTURE / 'raw/ffi_cleanup_fixture.swift', 'kotlin': FIXTURE / 'raw/ffi_cleanup_fixture.kt'}
FN = 'uniffi_ffi_cleanup_fixture_fn_'


def _engine() -> ModuleType:
    spec = importlib.util.spec_from_file_location('ffi_cleanup', HERE.parent / 'ffi_cleanup.py')
    if spec is None or spec.loader is None:
        raise ImportError('ffi_cleanup.py not found')
    module = importlib.util.module_from_spec(spec)
    sys.modules['ffi_cleanup'] = module
    spec.loader.exec_module(module)
    return module


E = _engine()


def policy() -> Dict[str, Any]:
    return copy.deepcopy(E.load_policy(POLICY_PATH))


def inventory() -> Dict[str, Any]:
    return copy.deepcopy(E.load_inventory(INVENTORY_PATH))


def raw(output: str) -> str:
    return RAW[output].read_text()


def entry(inv: Dict[str, Any], lang: str, key: str) -> Dict[str, Any]:
    found = [e for e in inv['exports'][lang] if e['symbol'] == FN + key]
    if len(found) != 1:
        raise KeyError(key)
    return found[0]


class Tree:
    """A temporary copy of the policy directory, so a test can edit policy, inventory or reviewed diff files."""

    def __init__(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix='ffi-cleanup-test-')
        self.root = Path(self._temp.name)
        self.dir = self.root / 'policy'
        shutil.copytree(FIXTURE / 'reviewed', self.dir / 'reviewed')
        self.policy_path = self.dir / 'policy.json'
        self.inventory_path = self.dir / 'inventory.json'
        self.write(policy(), inventory())

    def write(self, pol: Dict[str, Any], inv: Dict[str, Any]) -> None:
        self.policy_path.write_text(json.dumps(pol))
        self.inventory_path.write_text(json.dumps(inv))

    def run(self, output: str, text: str, observer: bool = False) -> Path:
        source = self.root / f'in-{output}'
        source.write_text(text)
        out = self.root / ('observer' if observer else 'out') / output
        E.run_transform(self.policy_path, self.inventory_path, REPO, output, source, out, self.root / f'{output}.receipt.json',
                        source, observer)
        return out

    def close(self) -> None:
        self._temp.cleanup()


class EngineTestCase(unittest.TestCase):
    def refuses(self, text: str, call: Callable[[], Any]) -> None:
        with self.assertRaises(E.Refusal) as caught:
            call()
        self.assertIn(text, str(caught.exception))

    def gate(self, output: str, text: str, pol: Dict[str, Any] | None = None, inv: Dict[str, Any] | None = None) -> str:
        pol = policy() if pol is None else pol
        inv = inventory() if inv is None else inv
        return E._gate(text, pol, inv, output, POLICY_PATH, False)[0]


class FixtureGateTests(EngineTestCase):
    def test_both_outputs_pass_and_the_final_is_idempotent(self) -> None:
        for output in RAW:
            with self.subTest(output=output):
                final = self.gate(output, raw(output))
                self.assertNotEqual(final, raw(output))
                self.assertEqual(E.transform(final, policy(), output, inventory()), final)
                self.assertEqual(self.gate(output, final), final)

    def test_the_reviewed_diff_reproduces_the_final(self) -> None:
        for output in RAW:
            with self.subTest(output=output):
                reviewed = (FIXTURE / policy()['outputs'][output]['reviewed_diff']).read_text()
                self.assertEqual(E.apply_diff(raw(output), reviewed), self.gate(output, raw(output)))

    def test_every_secret_item_is_treated_and_every_wipe_named(self) -> None:
        self.assertEqual(E.treated_exports(policy(), inventory(), 'swift'),
                         sorted(FN + k for k in ('constructor_secret_from_bytes', 'method_secret_reveal', 'func_join', 'func_seal',
                                                 'func_split')))
        self.assertEqual(E.treated_exports(policy(), inventory(), 'kotlin'), sorted(FN + k for k in ('method_secret_reveal', 'func_split')))

    def test_the_observer_build_strips_to_the_shipping_build(self) -> None:
        for output in RAW:
            with self.subTest(output=output):
                shipping, observed, _ = E._gate(raw(output), policy(), inventory(), output, POLICY_PATH, True)
                self.assertIn(policy()['observer']['marker'], observed)
                self.assertNotIn(policy()['observer']['marker'], shipping)
                self.assertEqual(E.strip_observer(observed, policy()['observer']['marker']), shipping)


class ShapeTests(EngineTestCase):
    def test_a_new_export_refuses(self) -> None:
        text = raw('swift')
        wrapper = text[text.index('public func checksum('):]
        wrapper = wrapper[:wrapper.index('\n}\n') + 3]
        added = text.replace(wrapper, wrapper + '\n' + wrapper.replace('checksum', 'checksumTwo').replace('func_checksum', 'func_checksum_two'), 1)
        self.refuses('export inventory differs', lambda: self.gate('swift', added))

    def test_a_changed_signature_refuses(self) -> None:
        for output, old, new in (('swift', 'public func checksum(data: Data)', 'public func checksum(data: Data?)'),
                                 ('kotlin', 'fun `checksum`(`data`: kotlin.ByteArray)', 'fun `checksum`(`data`: kotlin.ByteArray?)')):
            with self.subTest(output=output):
                self.assertEqual(raw(output).count(old), 1)
                self.refuses('args is', lambda: self.gate(output, raw(output).replace(old, new, 1)))

    def test_a_new_record_field_refuses(self) -> None:
        text = raw('swift')
        old = '    public var secretKey: Data\n'
        self.assertEqual(text.count(old), 1)
        self.refuses('record KeyParts: fields', lambda: self.gate('swift', text.replace(old, old + '    public var extra: Data\n', 1)))

    def test_a_wrapper_with_two_scaffolding_calls_refuses(self) -> None:
        text = raw('kotlin')
        call = 'UniffiLib.uniffi_ffi_cleanup_fixture_fn_func_checksum('
        self.assertEqual(text.count(call), 1)
        doubled = text.replace(call, 'UniffiLib.uniffi_ffi_cleanup_fixture_fn_method_secret_size(0L, _status)\n    ' + call, 1)
        self.refuses('exactly one scaffolding function', lambda: self.gate('kotlin', doubled))

    def test_an_unknown_parameter_shape_refuses(self) -> None:
        text = raw('swift').replace('public func checksum(data: Data)', 'public func checksum(_ data: Data)', 1)
        self.refuses('unknown parameter shape', lambda: self.gate('swift', text))

    def test_an_export_the_call_site_scan_misses_refuses_by_its_checksum(self) -> None:
        # A wrapper whose scaffolding call has a shape the call-site scan does not match, and which the inventory does not
        # list either: only its checksum symbol shows that the export exists.
        call = '    uniffi_ffi_cleanup_fixture_fn_func_checksum('
        text = raw('swift')
        self.assertEqual(text.count(call), 1)
        hidden = text.replace(call, '    UniffiLib.uniffi_ffi_cleanup_fixture_fn_func_checksum(', 1)
        inv = inventory()
        inv['exports']['swift'] = [e for e in inv['exports']['swift'] if not e['symbol'].endswith('func_checksum')]
        self.refuses('checksum symbols and exports differ', lambda: self.gate('swift', hidden, inv=inv))

    def test_a_checksum_without_an_export_refuses(self) -> None:
        text = raw('kotlin')
        line = '    external fun uniffi_ffi_cleanup_fixture_checksum_func_seal(\n'
        self.assertEqual(text.count(line), 1)
        extra = text.replace(line, '    external fun uniffi_ffi_cleanup_fixture_checksum_func_ghost(\n    ): Int\n' + line, 1)
        self.refuses('checksum symbols and exports differ', lambda: self.gate('kotlin', extra))

    def test_zero_callbacks_needs_the_declaration_and_no_vtable(self) -> None:
        pol = policy()
        del pol['totals']
        self.refuses('no swift callback interfaces found', lambda: self.gate('swift', raw('swift'), pol))
        marked = raw('swift') + '\n// UniffiVTableCallbackInterfaceExtra\n'
        self.refuses('no swift callback interfaces found', lambda: self.gate('swift', marked))


class ClassificationTests(EngineTestCase):
    def test_an_unclassified_byte_argument_refuses(self) -> None:
        inv = inventory()
        entry(inv, 'swift', 'func_checksum')['public_args'] = []
        self.refuses('must be listed once', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_byte_argument_listed_twice_refuses(self) -> None:
        inv = inventory()
        entry(inv, 'swift', 'func_checksum')['secret_args'] = ['data']
        self.refuses('must be listed once', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_secret_without_its_treatment_refuses(self) -> None:
        for lang, key in (('swift', 'method_secret_reveal'), ('kotlin', 'func_split'), ('swift', 'func_join')):
            with self.subTest(lang=lang, key=key):
                inv = inventory()
                entry(inv, lang, key)['treatments'] = {}
                self.refuses('without the required treatments', lambda: self.gate(lang, raw(lang), inv=inv))

    def test_a_second_secret_argument_without_its_own_region_refuses(self) -> None:
        # seal(key, message): the policy treats key only; calling message secret must not pass on key's region.
        inv = inventory()
        seal = entry(inv, 'swift', 'func_seal')
        seal['secret_args'], seal['public_args'] = ['key', 'message'], []
        self.refuses('secret argument message has no swift:secret_arg_lower region',
                     lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_second_secret_field_without_its_own_region_refuses(self) -> None:
        # KeyParts: the policy treats secretKey only; calling publicKey secret must not pass on secretKey's region.
        inv = inventory()
        parts = next(r for r in inv['records']['swift'] if r['name'] == 'KeyParts')
        parts['secret_fields'], parts['public_fields'] = ['publicKey', 'secretKey'], []
        self.refuses('secret field publicKey has no swift:secret_field_read region',
                     lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_region_must_treat_the_name_it_is_listed_for(self) -> None:
        # The region exists and lies in the wrapper, but its final no longer hands key to the secret lowering.
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'swift-arg-func_seal-key')
        region['final'] = region['final'].replace('uniffiLowerSecret(FfiConverterData.self, key, size: 4 + key.count)',
                                                  'uniffiLowerPlain(FfiConverterData.self, key)', 1)
        self.refuses('secret argument key has no swift:secret_arg_lower region', lambda: self.gate('swift', raw('swift'), pol))

    def test_the_name_patterns_are_required_for_every_required_kind(self) -> None:
        pol = policy()
        del pol['exports']['names']['swift']['secret_field']
        self.refuses('policy.exports.names.swift', lambda: self.gate('swift', raw('swift'), pol))

    def test_a_record_with_secret_fields_forces_a_secret_return_and_argument(self) -> None:
        inv = inventory()
        split = entry(inv, 'swift', 'func_split')
        split['secret_return'] = False
        split['treatments'] = {}
        self.refuses('must be secret', lambda: self.gate('swift', raw('swift'), inv=inv))
        inv = inventory()
        join = entry(inv, 'kotlin', 'func_join')
        join['secret_args'], join['public_args'] = [], ['parts']
        self.refuses('must be secret', lambda: self.gate('kotlin', raw('kotlin'), inv=inv))

    def test_a_secret_return_on_a_handle_refuses(self) -> None:
        inv = inventory()
        entry(inv, 'swift', 'constructor_secret_from_bytes')['secret_return'] = True
        self.refuses('true only for a byte-carrying return', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_region_that_lies_in_another_item_refuses(self) -> None:
        inv = inventory()
        reveal = entry(inv, 'swift', 'method_secret_reveal')
        split = entry(inv, 'swift', 'func_split')
        reveal['treatments'], split['treatments'] = split['treatments'], reveal['treatments']
        self.refuses('does not lie inside this item', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_a_wipe_region_no_item_names_refuses(self) -> None:
        inv = inventory()
        split = entry(inv, 'swift', 'func_split')
        split['secret_return'] = True
        split['treatments'] = {'swift:secret_return_lift': ['swift-return-func_split', 'swift-return-method_secret_reveal']}
        self.refuses('does not lie inside this item', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_an_unknown_inventory_key_refuses(self) -> None:
        inv = inventory()
        entry(inv, 'swift', 'func_checksum')['note'] = 'x'
        self.refuses('entries must have exactly', lambda: self.gate('swift', raw('swift'), inv=inv))

    def test_export_rules_must_name_registered_global_treatments(self) -> None:
        pol = policy()
        pol['exports']['require']['swift']['secret_return'] = ['swift:unknown']
        self.refuses('must list registered treatments', lambda: self.gate('swift', raw('swift'), pol))


class StateTests(EngineTestCase):
    def test_a_partially_applied_cleanup_refuses(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'swift-return-method_secret_reveal')
        half = raw('swift').replace(region['raw'], E.strip_observer(region['final'], pol['observer']['marker']), 1)
        self.refuses('mixed states', lambda: self.gate('swift', half))

    def test_template_drift_inside_a_region_refuses(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'kotlin-return-func_split')
        drifted = raw('kotlin').replace(region['raw'], region['raw'].replace('lift(', 'lift (', 1), 1)
        self.refuses('template changed', lambda: self.gate('kotlin', drifted))

    def test_a_duplicated_region_refuses(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'swift-secret-helpers')
        doubled = raw('swift') + '\n' + region['raw'] + '\n'
        self.refuses('template changed', lambda: self.gate('swift', doubled))

    def test_a_region_that_contains_its_own_raw_refuses(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'swift-read-KeyParts')
        region['final'] = region['raw'] + '// extra\n'
        self.refuses('neither may contain the other', lambda: E.transform(raw('swift'), pol, 'swift', inventory()))


class ReviewTests(EngineTestCase):
    def setUp(self) -> None:
        self.tree = Tree()

    def tearDown(self) -> None:
        self.tree.close()

    def test_a_reviewed_diff_that_differs_refuses_and_writes_nothing(self) -> None:
        diff = self.tree.dir / 'reviewed/swift.diff'
        diff.write_text(diff.read_text().replace('uniffiLiftSecret', 'uniffiLiftSecreT', 1))
        self.refuses('', lambda: self.tree.run('swift', raw('swift')))
        self.assertFalse((self.tree.root / 'out/swift').exists())
        self.assertFalse((self.tree.root / 'swift.receipt.json').exists())

    def test_a_new_ffi_symbol_refuses(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'swift-secret-helpers')
        region['final'] = region['final'].replace('    buf.deallocate()\n', '    buf.deallocate()\n    _ = uniffi_ffi_cleanup_fixture_fn_func_extra\n', 1)
        self.refuses('FFI symbol', lambda: E._gate(raw('swift'), pol, inventory(), 'swift', POLICY_PATH, False))

    def test_a_checksum_or_contract_edit_refuses(self) -> None:
        for output in RAW:
            text = raw(output)
            for needle in ('checksum_func_checksum()', 'contract_version()'):
                with self.subTest(output=output, line=needle):
                    line = next(l for l in text.splitlines() if needle in l)
                    edited = text.replace(line, line + ' // edited', 1)
                    self.refuses('', lambda: E.check_interface(text, edited, policy(), output))

    def test_receipts_verify_and_detect_tampering(self) -> None:
        final = self.tree.run('swift', raw('swift'))
        receipt = self.tree.root / 'swift.receipt.json'
        E.verify_receipt(receipt, self.tree.policy_path, self.tree.inventory_path, REPO, 'swift')
        record = json.loads(receipt.read_text())
        self.assertEqual(record['engine_sha256'], E.sha256_file(E.ENGINE))
        final.write_text(final.read_text() + '// edited\n')
        self.refuses('', lambda: E.verify_receipt(receipt, self.tree.policy_path, self.tree.inventory_path, REPO, 'swift'))
        final.write_text(final.read_text().replace('// edited\n', ''))
        record['engine_sha256'] = '0' * 64
        receipt.write_text(json.dumps(record))
        self.refuses('', lambda: E.verify_receipt(receipt, self.tree.policy_path, self.tree.inventory_path, REPO, 'swift'))

    def test_an_observer_output_outside_an_observer_directory_refuses(self) -> None:
        source = self.tree.root / 'in.swift'
        source.write_text(raw('swift'))
        self.refuses('observer output directory', lambda: E.run_transform(
            self.tree.policy_path, self.tree.inventory_path, REPO, 'swift', source, self.tree.root / 'out/final.swift',
            self.tree.root / 'r.json', None, True))

    def test_an_observer_hook_may_take_only_the_admitted_names(self) -> None:
        pol = policy()
        region = next(r for r in pol['regions'] if r['id'] == 'kotlin-secret-helpers')
        marker = pol['observer']['marker']
        region['final'] = region['final'].replace(f'ffiCleanupObserveAfterWipe(buffer, count) {marker}',
                                                  f'ffiCleanupObserveAfterWipe(buffer, rbuf) {marker}', 1)
        self.refuses('an observer hook may only take', lambda: E.transform(raw('kotlin'), pol, 'kotlin', inventory()))


class PinTests(EngineTestCase):
    def lock(self) -> str:
        return (FIXTURE / 'Cargo.lock').read_text()

    def with_lock(self, text: str) -> Iterator[Path]:
        temp = tempfile.TemporaryDirectory(prefix='ffi-cleanup-pins-')
        root = Path(temp.name)
        workspace = root / 'scripts/ffi/tests/fixture'
        workspace.mkdir(parents=True)
        shutil.copy(FIXTURE / 'Cargo.toml', workspace / 'Cargo.toml')
        (workspace / 'Cargo.lock').write_text(text)
        try:
            yield root
        finally:
            temp.cleanup()

    def check(self, text: str, pol: Dict[str, Any] | None = None) -> None:
        for root in self.with_lock(text):
            E.check_pins(root, policy() if pol is None else pol)

    def test_the_fixture_pins_hold(self) -> None:
        self.check(self.lock())

    def test_registry_drift_refuses(self) -> None:
        pin = next(p for p in policy()['pins']['registry'] if p['package'] == 'uniffi_core')
        block = self.lock().split('name = "uniffi_core"\n', 1)[1].split('\n\n', 1)[0]
        for old, new in ((f'version = "{pin["version"]}"', 'version = "0.33.1"'),
                         (pin['checksum'], '0' * 64),
                         ('registry+https://github.com/rust-lang/crates.io-index', 'git+https://example.invalid/uniffi')):
            with self.subTest(change=new):
                drifted = self.lock().replace(block, block.replace(old, new, 1), 1)
                self.assertNotEqual(drifted, self.lock())
                self.refuses('uniffi_core', lambda: self.check(drifted))

    def test_generator_drift_refuses(self) -> None:
        checksum = policy()['pins']['generator']['checksum']
        self.refuses('uniffi_bindgen checksum', lambda: self.check(self.lock().replace(checksum, '1' * 64, 1)))

    def test_a_malformed_or_duplicated_registry_pin_refuses(self) -> None:
        for change in ('extra-key', 'duplicate', 'bad-checksum'):
            with self.subTest(change=change):
                pol = policy()
                registry = pol['pins']['registry']
                if change == 'extra-key':
                    registry[0]['source'] = 'crates.io'
                elif change == 'duplicate':
                    registry.append(dict(registry[0]))
                else:
                    registry[0]['checksum'] = 'abc'
                self.refuses('registry pin', lambda: self.check(self.lock(), pol))

    def test_a_patch_table_refuses(self) -> None:
        for root in self.with_lock(self.lock()):
            manifest = root / 'scripts/ffi/tests/fixture/Cargo.toml'
            manifest.write_text(manifest.read_text() + '\n[patch.crates-io]\nuniffi_core = { path = "x" }\n')
            self.refuses('differs from the pinned trees', lambda: E.check_pins(root, policy()))


class ProfileTests(EngineTestCase):
    def test_profile_errors_refuse(self) -> None:
        cases = {
            'missing key': lambda p: p['profile'].pop('workspace'),
            'unknown key': lambda p: p['profile'].update(extra=1),
            'bad namespace': lambda p: p['profile'].update(namespace='Bad-Name'),
            'escaping workspace': lambda p: p['profile'].update(workspace='../elsewhere'),
            'bad hook prefix': lambda p: p['profile'].update(observer_hook_prefix='not an identifier'),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                pol = policy()
                change(pol)
                self.refuses('profile', lambda: E.profile_of(pol))

    def test_a_policy_cannot_activate_its_own_testing_scope(self) -> None:
        tree = Tree()
        try:
            pol = policy()
            pol[E.ACTIVE_SCOPE_KEY] = {}
            tree.write(pol, inventory())
            self.refuses('cannot activate', lambda: E.load_policy(tree.policy_path))
        finally:
            tree.close()


SCHEMA_PATH = HERE.parent / 'ffi-cleanup/policy.schema.json'
SHIPPED_POLICY = HERE.parent / 'ffi-cleanup/latticearc-ffi/policy.json'


def schema_errors(value: Any, schema: Dict[str, Any], root: Dict[str, Any], where: str = '$') -> list[str]:
    """A small validator for the JSON Schema keywords policy.schema.json uses (no third-party dependency)."""
    import re
    if '$ref' in schema:
        target: Any = root
        for part in schema['$ref'].removeprefix('#/').split('/'):
            target = target[part]
        return schema_errors(value, target, root, where)
    if 'oneOf' in schema:
        passing = [s for s in schema['oneOf'] if not schema_errors(value, s, root, where)]
        return [] if len(passing) == 1 else [f'{where}: matches {len(passing)} oneOf branches']
    if 'const' in schema and value != schema['const']:
        return [f'{where}: expected {schema["const"]!r}']
    if 'enum' in schema and value not in schema['enum']:
        return [f'{where}: {value!r} not in {schema["enum"]}']
    kinds = {'object': dict, 'array': list, 'string': str, 'boolean': bool, 'null': type(None)}
    kind = schema.get('type')
    if kind == 'integer':
        if isinstance(value, bool) or not isinstance(value, int):
            return [f'{where}: expected integer']
    elif kind is not None and not isinstance(value, kinds[kind]):
        return [f'{where}: expected {kind}']
    errors: list[str] = []
    if isinstance(value, dict):
        props = schema.get('properties', {})
        errors += [f'{where}: missing {k}' for k in schema.get('required', []) if k not in value]
        if len(value) < schema.get('minProperties', 0):
            errors.append(f'{where}: too few properties')
        for key, item in value.items():
            if key in props:
                errors += schema_errors(item, props[key], root, f'{where}.{key}')
            elif schema.get('additionalProperties') is False:
                errors.append(f'{where}: unknown key {key}')
            elif isinstance(schema.get('additionalProperties'), dict):
                errors += schema_errors(item, schema['additionalProperties'], root, f'{where}.{key}')
    if isinstance(value, list):
        if len(value) < schema.get('minItems', 0):
            errors.append(f'{where}: too few items')
        for index, item in enumerate(value):
            if 'items' in schema:
                errors += schema_errors(item, schema['items'], root, f'{where}[{index}]')
    if isinstance(value, str):
        if len(value) < schema.get('minLength', 0):
            errors.append(f'{where}: too short')
        if 'pattern' in schema and not re.search(schema['pattern'], value):
            errors.append(f'{where}: does not match {schema["pattern"]}')
    if isinstance(value, int) and not isinstance(value, bool) and value < schema.get('minimum', value):
        errors.append(f'{where}: below minimum')
    return errors


class SchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))

    def test_shipped_policies_match_the_schema(self) -> None:
        for path in (POLICY_PATH, SHIPPED_POLICY):
            with self.subTest(policy=path.name, parent=path.parent.name):
                self.assertEqual(schema_errors(json.loads(path.read_text(encoding='utf-8')), self.schema, self.schema), [])

    def test_schema_rejects_an_unknown_key_and_a_bad_checksum(self) -> None:
        bad = policy()
        bad['extra'] = True
        bad['pins']['generator']['checksum'] = 'not-a-sha'
        errors = schema_errors(bad, self.schema, self.schema)
        self.assertIn('$: unknown key extra', errors)
        self.assertTrue(any(e.startswith('$.pins.generator.checksum') for e in errors), errors)


class DiffCommandTests(unittest.TestCase):
    def test_diff_prints_the_reviewed_diff(self) -> None:
        import contextlib
        import io
        for lang in ('swift', 'kotlin'):
            with self.subTest(lang=lang):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    E.main(['diff', '--policy', str(POLICY_PATH), '--inventory', str(INVENTORY_PATH),
                            '--output', lang, '--input', str(RAW[lang])])
                self.assertEqual(out.getvalue(), (FIXTURE / 'reviewed' / f'{lang}.diff').read_text(encoding='utf-8'))


class PackagingWiringTests(unittest.TestCase):
    """common.sh's ffi_cleanup is the one step every packaging script uses to write a shipped binding. It must check the
    file it wrote against its receipt (`verify --shipped`), and must not do so for an observer build."""

    def calls(self, *extra: str) -> list[list[str]]:
        import os
        import subprocess
        with tempfile.TemporaryDirectory(prefix='ffi-cleanup-wiring-') as temp:
            shim, log = Path(temp) / 'bin', Path(temp) / 'calls.jsonl'
            shim.mkdir()
            (shim / 'python3').write_text('#!/bin/sh\n'
                                          f'exec "{sys.executable}" -I -c "import json,sys; open(sys.argv[1], \'a\').write('
                                          'json.dumps(sys.argv[2:]) + chr(10))" "$FFI_TEST_LOG" "$@"\n')
            (shim / 'python3').chmod(0o755)
            env = dict(os.environ, PATH=f'{shim}:{os.environ["PATH"]}', FFI_TEST_LOG=str(log))
            script = (f'source "{HERE.parent / "common.sh"}"; '
                      'ffi_cleanup swift-generic /in/raw.swift /out/final.swift /out/receipt.json "$@"')
            subprocess.run(['bash', '-c', script, 'wiring', *extra], env=env, check=True)
            return [json.loads(line) for line in log.read_text().splitlines()]

    def test_a_shipping_transform_is_verified_against_its_receipt(self) -> None:
        calls = self.calls()
        self.assertEqual([c[2] for c in calls], ['transform', 'verify'])
        verify = calls[1]
        for flag, value in (('--receipt', '/out/receipt.json'), ('--expect-output', 'swift-generic'),
                            ('--shipped', '/out/final.swift')):
            self.assertEqual(verify[verify.index(flag) + 1], value)

    def test_an_observer_transform_is_not_verified(self) -> None:
        self.assertEqual([c[2] for c in self.calls('--observer')], ['transform'])


if __name__ == '__main__':
    unittest.main()
