#!/usr/bin/env python3
"""Pinned, fail-closed raw -> final cleanup transform for UniFFI-generated Swift and Kotlin bindings.

Copyright 2026 LatticeArc contributors. Licensed under the Apache License, Version 2.0 (see LICENSE).

The engine carries no cleanup of its own. Policy regions are exact raw/final replacements, either global or expanded over a
named callback inventory. Everything is checked before anything is written:

  pins       the generator package version and registry checksum in the workspace Cargo.lock, and every vendored
             (patched) crate the build uses: a whole-tree digest, or a patch file whose hash is also its provenance record
  inventory  every generated callback, by trait and method, compared entry by entry (not by totals)
  regions    exactly one coherent state (all raw or all final); anything else refuses
  gates      final == transform(input); transform(final) == final; the input -> final diff equals the
             checked-in reviewed diff hunk for hunk; the FFI symbol set and checksum lines are unchanged

The generator template the parser accepts is a closed set: UniFFI 0.33 callback interfaces (Swift `@Sendable` makeCall
closures, Kotlin `internal object` vtables), exported functions, constructors and methods (keyed by their scaffolding symbol)
and records (`FfiConverterType<Name>: FfiConverterRustBuffer`). Any other shape refuses; supporting a new generator release is a
reviewed change of this file, never a policy edit.

Exports: the policy's `exports` names the byte types and, per language, the treatments every secret argument, secret return
and secret record field must carry. Each region of such a treatment must lie inside the wrapper it treats, and each secret
argument and field needs its own region, matched by name through the policy's `exports.names` patterns. The export and record
inventory is compared entry by entry, and the exports found from their scaffolding calls must match UniFFI's checksum symbols,
so a new secret-carrying export without its treatment refuses.

Product settings (FFI namespace, workspace directory, observer hook prefix, testing feature and marker, the Rust source root
of test-only items, external covers and the raw -> input prestep) come from the policy's `profile`, which is validated
strictly: an unknown or missing key refuses.

Testing scope: a generation whose host features include the profile's testing feature may carry the named test-only callbacks
listed in the policy's `testing_scope`. They are checked for their exact shape, must be cfg(feature = ...)-gated in the Rust
source, pass through byte-identical, and mark the output (and its receipt) as never installable. Every other callback is still
inventory-exact and transformed; a production generation refuses the scoped items like any unknown one.

Subcommands: pins, inventory, transform, verify, treated-exports, diff (prints the input -> final diff a reviewer checks in).
No subcommand compiles or runs generated code.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Optional, Sequence, Tuple

ENGINE = Path(__file__).resolve()
TOOL = 'ffi_cleanup/1'
LANGUAGES = ('swift', 'kotlin')
HANDLE_ARG = {'swift': 'UInt64', 'kotlin': 'Long'}
ACTIVE_SCOPE_KEY = '_active_testing_scope'  # set only by activate_testing_scope; a policy file that carries it is refused
SECRET_BUFFER = 'RustBuffer'
_IGNORED_NAMES = ('.cargo-ok', '.DS_Store')
WIPE_TREATMENT = 'kotlin:wipe_earlier_secret_on_lift_failure'
# The Kotlin pending-slot family. The declaration region gives every RustBuffer.ByValue callback input a pending slot
# freed by one `uniffiFreePending(...)` in a finally. Each input is then in exactly one of three lists: TAKE (plain take at its
# lift), KEEP (= WIPE_TREATMENT: taken and remembered by the guard, so an earlier secret array is zeroed if a LATER lift throws)
# or DISARM (taken, and disarms the guard: it is the LAST buffer lift, after which the provider owns every array).
KOTLIN_OWNERSHIP = 'kotlin:pending_input_ownership'
KOTLIN_TAKE = 'kotlin:pending_take_lift'
KOTLIN_KEEP = WIPE_TREATMENT
KOTLIN_GUARD = 'kotlin:wipe_earlier_secret_guard'
KOTLIN_DISARM = 'kotlin:lift_guard_disarm'
# The Swift pending-slot family. The declaration region gives every RustBuffer callback input a pending slot; the
# slot must be taken exactly once, by the lift (TAKE) or by the hoisted wipe (WIPE_HOIST + WIPE, same targets).
SWIFT_OWNERSHIP = 'swift:pending_input_ownership'
SWIFT_TAKE = 'swift:pending_take_lift'
SWIFT_WIPE = 'swift:wipe_lifted_input'
SWIFT_WIPE_HOIST = 'swift:wipe_lifted_input_hoist'
# Object-handle arguments. Rust lowers each one with Arc::into_raw (+1 strong count); a callback lifts it only when its argument
# expression runs, so a stale handle or an earlier failed lift would leak it. A handle argument is one a FfiConverterType* lifts.
# Each is TAKEN exactly once (then the converter lifts it and the object frees it) or RELEASED exactly once (lifted by that same
# converter and dropped, which is also right for a foreign-owned trait-object handle that has no Rust free function), never both.
# Swift keeps the two handle tags together (HANDLE_OWN is the callback-scope tag whose targets are the handles); Kotlin widens
# KOTLIN_OWNERSHIP to 'owns buffers or handles' and adds one arg-scope tag.
SWIFT_HANDLE_OWN = 'swift:pending_handle_ownership'
SWIFT_HANDLE_TAKE = 'swift:pending_handle_take'
KOTLIN_HANDLE_TAKE = 'kotlin:pending_handle_take'
# Coverage that is not a policy region but a build step whose result the engine can check: declared in the profile's
# `external_covers` (name -> treatment, outputs, call text, definition text).


class Refusal(ValueError):
    """A pin, shape or gate failed. Nothing has been written."""


@dataclass(frozen=True)
class Callback:
    lang: str
    trait: str
    method: str
    args: Tuple[Tuple[str, str], ...]
    out: str
    ret: str
    err: str
    span: Tuple[int, int] = field(compare=False, default=(0, 0))

    def entry(self) -> Dict[str, Any]:
        return {'trait': self.trait, 'method': self.method, 'args': [list(a) for a in self.args],
                'out': self.out, 'ret': self.ret, 'err': self.err}


# --------------------------------------------------------------------------------------- files

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def require_regular(path: Path, what: str) -> None:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise Refusal(f'cannot read {what}: {error.strerror}') from error
    if path.is_symlink() or not path.is_file() or getattr(metadata, 'st_flags', 0) & 0x40000000:
        raise Refusal(f'expected a resident regular file for {what}')


def load_json(path: Path, what: str) -> Any:
    require_regular(path, what)
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except ValueError as error:
        raise Refusal(f'{what} is not valid JSON') from error


# ------------------------------------------------------------------------------------- profile

PROFILE_KEYS = {'namespace', 'workspace', 'observer_hook_prefix', 'testing', 'raw_relation', 'external_covers'}
_IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_FILE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')


@dataclass(frozen=True)
class Profile:
    """The product settings of one policy. Every field is required; `profile_of` refuses any other shape."""
    namespace: str
    workspace: str
    hook_prefix: str
    testing_feature: str
    testing_marker_prefix: str
    source_root: str
    raw_relation: Dict[str, Dict[str, Any]]
    external_covers: Dict[str, Dict[str, Any]]


def _relative_dir(value: Any, what: str) -> str:
    """A relative, normalised directory spelling without `..` (or `.` for the repository root)."""
    if (not isinstance(value, str) or not value or value.startswith('/') or '\\' in value
            or '..' in value.split('/') or posixpath.normpath(value) != value):
        raise Refusal(f'profile {what} must be a normalised relative path without ..')
    return value


def profile_of(policy: Dict[str, Any]) -> Profile:
    raw = policy.get('profile')
    if not isinstance(raw, dict) or set(raw) != PROFILE_KEYS:
        raise Refusal(f'policy profile must have exactly {sorted(PROFILE_KEYS)}')
    namespace = raw['namespace']
    if not isinstance(namespace, str) or not re.fullmatch(r'[a-z][a-z0-9_]*', namespace):
        raise Refusal('profile namespace must be a lower-case UniFFI namespace')
    workspace = _relative_dir(raw['workspace'], 'workspace')
    prefix = raw['observer_hook_prefix']
    if not isinstance(prefix, str) or not _IDENT.fullmatch(prefix):
        raise Refusal('profile observer_hook_prefix must be an identifier')
    testing = raw['testing']
    if not isinstance(testing, dict) or set(testing) != {'feature', 'marker_prefix', 'source_root'}:
        raise Refusal('profile testing must have exactly feature, marker_prefix and source_root')
    if not isinstance(testing['feature'], str) or not re.fullmatch(r'[A-Za-z0-9_-]+', testing['feature']):
        raise Refusal('profile testing feature must be a cargo feature name')
    marker = testing['marker_prefix']
    if not isinstance(marker, str) or not marker.startswith('// ') or len(marker) < 6 or '\n' in marker or '\r' in marker:
        raise Refusal('profile testing marker_prefix must be one `// ` comment prefix on one line')
    source_root = _relative_dir(testing['source_root'], 'testing source_root')
    relation = raw['raw_relation']
    if not isinstance(relation, dict) or set(relation) - set(LANGUAGES):
        raise Refusal(f'profile raw_relation must map languages from {list(LANGUAGES)} to a prestep')
    for lang, step in relation.items():
        if (not isinstance(step, dict) or set(step) != {'module', 'inputs'} or not isinstance(step['module'], str)
                or not _FILE_NAME.fullmatch(step['module']) or not step['module'].endswith('.py')
                or not isinstance(step['inputs'], list)
                or any(not isinstance(n, str) or not _FILE_NAME.fullmatch(n) for n in step['inputs'])
                or len(set(step['inputs'])) != len(step['inputs'])):
            raise Refusal(f'profile raw_relation {lang} must name a .py module and its input files, next to the policy')
    covers = raw['external_covers']
    if not isinstance(covers, dict):
        raise Refusal('profile external_covers must be an object')
    for name, spec in covers.items():
        if (not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]*', name) or not isinstance(spec, dict)
                or set(spec) != {'treatment', 'outputs', 'call', 'definition'}
                or not isinstance(spec['treatment'], str) or not spec['treatment']
                or not isinstance(spec['outputs'], list) or not spec['outputs']
                or any(not isinstance(o, str) for o in spec['outputs']) or len(set(spec['outputs'])) != len(spec['outputs'])
                or not isinstance(spec['call'], str) or not spec['call'].endswith('(')
                or not isinstance(spec['definition'], str) or spec['call'] not in spec['definition']):
            raise Refusal(f'profile external cover {name!r} must have treatment, outputs, call and a definition that contains the call')
    return Profile(namespace, workspace, prefix, testing['feature'], marker, source_root,
                   {k: dict(v) for k, v in relation.items()}, {k: dict(v) for k, v in covers.items()})


def load_policy(path: Path) -> Dict[str, Any]:
    policy = load_json(path, 'policy')
    if not isinstance(policy, dict):
        raise Refusal('policy is not an object')
    if ACTIVE_SCOPE_KEY in policy:
        raise Refusal('a policy file cannot activate its own testing scope')
    profile = profile_of(policy)
    if 'testing_scope' in policy:
        validate_testing_scope(policy['testing_scope'], profile)
    return policy


def load_inventory(path: Path) -> Dict[str, Any]:
    return load_json(path, 'inventory')


def read_bytes(path: Path, what: str) -> bytes:
    require_regular(path, what)
    try:
        return path.read_bytes()
    except OSError as error:
        raise Refusal(f'cannot read {what}: {error.strerror}') from error


def decode(data: bytes, what: str) -> str:
    """Strict UTF-8 without newline translation: str.encode() returns exactly the bytes that were read."""
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise Refusal(f'{what} is not UTF-8') from error


def read_text(path: Path, what: str) -> str:
    return decode(read_bytes(path, what), what)


# ---------------------------------------------------------------------------------------- pins

def tree_digest(root: Path) -> str:
    """sha256 over sorted 'relpath NUL file-sha256' lines; cache markers and AppleDouble files are ignored."""
    lines: List[bytes] = []
    for current, dirs, files in os.walk(root):
        dirs.sort()
        for name in dirs:
            if (Path(current) / name).is_symlink():
                raise Refusal(f'symlink inside a pinned tree: {(Path(current) / name).relative_to(root)}')
        for name in sorted(files):
            if name in _IGNORED_NAMES or name.startswith('._'):
                continue
            path = Path(current) / name
            if path.is_symlink():
                raise Refusal(f'symlink inside a pinned tree: {path.relative_to(root)}')
            rel = path.relative_to(root).as_posix()
            lines.append(rel.encode() + b'\0' + sha256_file(path).encode() + b'\n')
    return sha256_bytes(b''.join(lines))


def parse_lock(text: str) -> List[Dict[str, str]]:
    packages: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        if line == '[[package]]':
            current = {}
            packages.append(current)
        elif current is not None:
            match = re.match(r'^(name|version|source|checksum) = "([^"]*)"$', line)
            if match:
                current[match.group(1)] = match.group(2)
    return packages


def _lock_entry(packages: Sequence[Dict[str, str]], name: str, lock_name: str) -> Dict[str, str]:
    found = [p for p in packages if p.get('name') == name]
    if len(found) != 1:
        raise Refusal(f'{lock_name} must contain exactly one {name} entry (found {len(found)})')
    return found[0]


_PATCH_ENTRY = re.compile(r'^([A-Za-z0-9_-]+)\s*=\s*\{\s*path\s*=\s*"([^"]+)"\s*\}$')
_TOML_HEADER = re.compile(r'^\[\[?([^\]]+)\]\]?$')
_TREE_PIN = {'package', 'version', 'path', 'tree_sha256'}
_PATCH_PIN = {'package', 'version', 'path', 'patch', 'patch_sha256', 'provenance', 'provenance_key'}
_REGISTRY_PIN = {'package', 'version', 'checksum'}
CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index'
_SHA256 = re.compile(r'[0-9a-f]{64}')


def _inside(path: Any, base: str) -> bool:
    return (isinstance(path, str) and not path.startswith('/') and '..' not in path.split('/')
            and posixpath.normpath(path) == path and path.startswith(base + '/'))


def validate_pins(pins: Any) -> List[Dict[str, Any]]:
    """`pins` is {generator: {package, version, checksum}, vendored: [tree pin | patch pin, ...], registry?: [registry pin,
    ...]}; any other shape refuses. A tree pin fixes a whole vendored crate by digest. A patch pin fixes the crate's patch file
    by hash, and that hash must also be what the crate's own provenance record says at `provenance_key` (the record a
    vendoring check verifies against the tree). A registry pin fixes an unpatched crates.io dependency by version and lockfile
    checksum."""
    if not isinstance(pins, dict) or set(pins) not in ({'generator', 'vendored'}, {'generator', 'vendored', 'registry'}):
        raise Refusal('pins must have exactly generator and vendored, and optionally registry')
    generator = pins['generator']
    if (not isinstance(generator, dict) or set(generator) != {'package', 'version', 'checksum'}
            or not all(isinstance(generator[k], str) and generator[k] for k in generator)
            or not _SHA256.fullmatch(generator['checksum'])):
        raise Refusal('pins.generator must have exactly package, version and a sha256 checksum')
    vendored = pins['vendored']
    if not isinstance(vendored, list):
        raise Refusal('pins.vendored must be a list')
    names = set()
    for pin in vendored:
        if not isinstance(pin, dict) or set(pin) not in (_TREE_PIN, _PATCH_PIN):
            raise Refusal(f'a vendored pin must have exactly {sorted(_TREE_PIN)} or {sorted(_PATCH_PIN)}')
        name = pin['package']
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', name) or name in names:
            raise Refusal(f'vendored pin package {name!r} is malformed or duplicated')
        names.add(name)
        if not isinstance(pin['version'], str) or not pin['version']:
            raise Refusal(f'vendored pin {name}: version must be a string')
        _relative_dir(pin['path'], f'vendored {name} path')
        if set(pin) == _TREE_PIN:
            if not isinstance(pin['tree_sha256'], str) or not _SHA256.fullmatch(pin['tree_sha256']):
                raise Refusal(f'vendored pin {name}: tree_sha256 must be a sha256')
            continue
        if not _inside(pin['patch'], pin['path']) or not _inside(pin['provenance'], pin['path']):
            raise Refusal(f'vendored pin {name}: patch and provenance must be files inside the crate directory')
        if not isinstance(pin['patch_sha256'], str) or not _SHA256.fullmatch(pin['patch_sha256']):
            raise Refusal(f'vendored pin {name}: patch_sha256 must be a sha256')
        key = pin['provenance_key']
        if not isinstance(key, list) or not key or any(not isinstance(k, str) or not k for k in key):
            raise Refusal(f'vendored pin {name}: provenance_key must be a non-empty list of keys')
    registry = pins.get('registry', [])
    if not isinstance(registry, list):
        raise Refusal('pins.registry must be a list')
    for pin in registry:
        if (not isinstance(pin, dict) or set(pin) != _REGISTRY_PIN or not all(isinstance(pin[k], str) and pin[k] for k in pin)
                or not _SHA256.fullmatch(pin['checksum'])):
            raise Refusal('a registry pin must have exactly package, version and a sha256 checksum')
        name = pin['package']
        if not re.fullmatch(r'[A-Za-z0-9_-]+', name) or name in names or name == generator['package']:
            raise Refusal(f'registry pin package {name!r} is malformed or duplicated')
        names.add(name)
    return vendored


def registry_pins(pins: Dict[str, Any]) -> List[Dict[str, str]]:
    validate_pins(pins)
    return list(pins.get('registry', []))


def check_patch_table(repo: Path, policy: Dict[str, Any]) -> None:
    """The build must use exactly the pinned trees: the workspace Cargo.toml [patch.crates-io] names the path of every vendored
    pin and nothing else, and no other patch or replace table exists. Any unrecognised form refuses."""
    workspace = profile_of(policy).workspace
    name = posixpath.join(workspace, 'Cargo.toml') if workspace != '.' else 'Cargo.toml'
    manifest = read_text(repo / name, name)
    found: Dict[str, str] = {}
    section = ''
    for raw in manifest.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        header = _TOML_HEADER.match(line)
        if header:
            section = header.group(1).strip()
            if ('patch' in section or section.startswith('replace')) and section != 'patch.crates-io':
                raise Refusal(f'{name} has an unexpected [{section}] table')
            continue
        if section == 'patch.crates-io':
            entry = _PATCH_ENTRY.match(line)
            if not entry:
                raise Refusal(f'{name} [patch.crates-io] has an unrecognised entry: {line!r}')
            if entry.group(1) in found:
                raise Refusal(f'{name} [patch.crates-io] names {entry.group(1)} twice')
            found[entry.group(1)] = posixpath.normpath(posixpath.join(workspace, entry.group(2)))
    expected = {pin['package']: posixpath.normpath(pin['path']) for pin in validate_pins(policy['pins'])}
    if found != expected:
        raise Refusal(f'{name} [patch.crates-io] {found} differs from the pinned trees {expected}')


def check_pins(repo: Path, policy: Dict[str, Any]) -> None:
    pins = policy['pins']
    vendored = validate_pins(pins)
    check_patch_table(repo, policy)
    workspace = profile_of(policy).workspace
    lock_name = posixpath.join(workspace, 'Cargo.lock') if workspace != '.' else 'Cargo.lock'
    packages = parse_lock(read_text(repo / lock_name, lock_name))
    generator = pins['generator']
    entry = _lock_entry(packages, generator['package'], lock_name)
    if entry.get('version') != generator['version']:
        raise Refusal(f"{generator['package']} version {entry.get('version')} != pinned {generator['version']}")
    if entry.get('checksum') != generator['checksum']:
        raise Refusal(f"{generator['package']} checksum {entry.get('checksum')} != pinned {generator['checksum']}")
    if entry.get('source') != CRATES_IO:
        raise Refusal(f"{generator['package']} must come from crates.io")
    for pin in registry_pins(pins):
        entry = _lock_entry(packages, pin['package'], lock_name)
        if entry.get('version') != pin['version'] or entry.get('source') != CRATES_IO or entry.get('checksum') != pin['checksum']:
            raise Refusal(f"{pin['package']} version, source or checksum differs from its registry pin")
    for pin in vendored:
        crate = pin['package']
        entry = _lock_entry(packages, crate, lock_name)
        if entry.get('version') != pin['version'] or 'source' in entry or 'checksum' in entry:
            raise Refusal(f'{crate} version or source changed: the reviewed vendored path package is required')
        tree = repo / pin['path']
        if not tree.is_dir() or tree.is_symlink():
            raise Refusal(f'{crate} vendor tree is missing')
        if 'tree_sha256' in pin:
            if tree_digest(tree) != pin['tree_sha256']:
                raise Refusal(f'{crate} vendor tree digest differs from the pinned reviewed tree')
        else:
            _check_patch_pin(repo, pin)


def _check_patch_pin(repo: Path, pin: Dict[str, Any]) -> None:
    """The vendored crate's patch file must hash to the pin and to the value its own provenance record holds."""
    crate = pin['package']
    patch = repo / pin['patch']
    actual = ''
    if patch.is_file() and not patch.is_symlink():
        actual = sha256_file(patch)
    recorded: Any = None
    try:
        recorded = json.loads(read_text(repo / pin['provenance'], f'{crate} provenance'))
        for key in pin['provenance_key']:
            recorded = recorded[key]
    except (KeyError, TypeError, ValueError, Refusal):
        recorded = None
    if not actual or actual != pin['patch_sha256'] or actual != recorded:
        raise Refusal(f'{crate} patch hash differs from the pin or from its provenance record')


# ------------------------------------------------------------------------------------ parsing

def camel(name: str) -> str:
    head, *rest = name.split('_')
    return head + ''.join(part[:1].upper() + part[1:] for part in rest)


_SW_BLOCK = re.compile(r'^fileprivate struct UniffiCallbackInterface(\w+) \{$', re.M)
_SW_LABEL = re.compile(r'^        (\w+): \{ \(', re.M)
_SW_FIELD = re.compile(r'^        \w+\s*:', re.M)
# The header is strict. The body is searched, so a cleanup that adds lines inside the callback (final state)
# still parses to the same inventory entry.
_SW_METHOD = re.compile(
    r'^        (?P<m>\w+): \{ \(\n(?P<args>(?:            \w+: [^\n]+,\n)+)'
    r'            uniffiCallStatus: UnsafeMutablePointer<RustCallStatus>\n        \) in\n', re.M)
# UniFFI 0.33: `let makeCall: @Sendable () throws -> T = {` then `() throws -> T in` on the next line; both T must agree.
_SW_RETURN = re.compile(r'\n            let makeCall: @Sendable \(\) throws -> ([^\n]+) = \{\n                \(\) throws -> ([^\n]+) in\n')
_SW_GUARD = re.compile(r'guard let uniffiObj = try\? FfiConverterType(\w+)\.handleMap\.get\(handle: uniffiHandle\) else \{\s*'
                       r'throw UniffiInternalError\.unexpectedStaleHandle')
_SW_END = re.compile(r'\n        \}(?=,\n|\n    \))')
_SW_ARG = re.compile(r'            (\w+): ([^\n]+),\n')
_SW_ERROR = re.compile(r'lowerError: FfiConverterType(\w+)_lower')

_KT_BLOCK = re.compile(r'^internal object uniffiCallbackInterface(\w+) \{$', re.M)
_KT_LABEL = re.compile(r'^    internal object (\S+): (\w+) \{$', re.M)
_KT_METHOD = re.compile(
    r'^    internal object `(?P<m>\w+)`: UniffiCallbackInterface(?P<t>\w+)Method\d+ \{\n'
    r'        override fun callback\((?P<args>[^\n]*?)uniffiCallStatus: UniffiRustCallStatus,\) \{\n', re.M)
_KT_LOOKUP = re.compile(r'val uniffiObj = FfiConverterType(\w+)\.handleMap\.get\(uniffiHandle\)')
_KT_END = re.compile(r'\n    \}\n')
_KT_ARG = re.compile(r'`(\w+)`: ([^,`]+),')
_KT_RETURN = re.compile(r'val writeReturn = \{ (?:value|_): ([^\n]+?) ->')
_KT_ERROR = re.compile(r'\{ e: (\w+) ->')


def handle_types(lang: str, body: str, args: Sequence[Tuple[str, str]]) -> Dict[str, str]:
    """argument name -> converter type, for every object-handle argument a callback lifts through a FfiConverterType*, in its raw
    or its already-final (taken from the pending slot) form. A scalar lifted by a primitive converter is not a handle; two lifts
    of one argument refuse."""
    found: Dict[str, str] = {}
    for name, ffi in args:
        if ffi != HANDLE_ARG[lang]:
            continue
        n = re.escape(name)
        if lang == 'swift':
            pattern = rf'FfiConverterType(\w+)_lift\((?:{n}|try uniffiTakePendingHandle\(&uniffiPendingHandle_{n}\))\)'
        else:
            pattern = rf'FfiConverterType(\w+)\.lift\((?:`{n}`|uniffiPendingHandle_{n}\.take\(\))\)'
        matches = re.findall(pattern, body)
        if len(matches) > 1:
            raise Refusal(f'handle argument {name} is lifted {len(matches)} times')
        if matches:
            found[name] = matches[0]
    return found


def swift_handles_enabled(policy: Dict[str, Any]) -> bool:
    """Handle rules belong to the region family that creates handle slots; a toy policy without one is not held to them."""
    return any(r['language'] == 'swift' and r['treatment'] == SWIFT_HANDLE_OWN for r in policy.get('regions', []))


def kotlin_handles_enabled(policy: Dict[str, Any]) -> bool:
    return any(r['language'] == 'kotlin' and r['treatment'] == KOTLIN_HANDLE_TAKE for r in policy.get('regions', []))


def entry_handles(lang: str, entry: Dict[str, Any]) -> List[str]:
    return list(entry['treatments'].get(SWIFT_HANDLE_TAKE if lang == 'swift' else KOTLIN_HANDLE_TAKE, []))


def _check_types(lang: str, who: str, args: Sequence[Tuple[str, str]], out: str, policy: Optional[Dict[str, Any]]) -> None:
    if policy is None:
        return
    for name, ffi in args:
        if ffi not in policy['ffi_types'][lang]['args']:
            raise Refusal(f'{who}: unknown FFI argument type {ffi!r} for {name} (async, foreign future or new shape)')
    if out not in policy['ffi_types'][lang]['out']:
        raise Refusal(f'{who}: unknown FFI return slot type {out!r}')


def _split_handle_and_out(lang: str, who: str, pairs: List[Tuple[str, str]]) -> Tuple[Tuple[str, str], ...]:
    if len(pairs) < 2 or pairs[0] != ('uniffiHandle', HANDLE_ARG[lang]) or pairs[-1][0] != 'uniffiOutReturn':
        raise Refusal(f'{who}: callback arguments do not start with the handle and end with the out slot')
    return tuple(pairs[1:-1])


def _parse_all(lang: str, text: str, policy: Optional[Dict[str, Any]] = None) -> List[Callback]:
    if lang not in LANGUAGES:
        raise Refusal(f'unknown language {lang}')
    swift = lang == 'swift'
    blocks = list((_SW_BLOCK if swift else _KT_BLOCK).finditer(text))
    if not blocks:
        # Zero callbacks is accepted only when the policy says so (totals.<lang>.callbacks == 0) and the text carries no
        # callback vtable at all, so a parser miss can never pass as an interface without callbacks.
        declared = (policy or {}).get('totals', {}).get(lang, {}).get('callbacks')
        if declared == 0 and 'VTableCallbackInterface' not in text:
            return []
        raise Refusal(f'no {lang} callback interfaces found: generator output changed')
    seen_traits = set()
    result: List[Callback] = []
    for block in blocks:
        trait = block.group(1)
        if trait in seen_traits:
            raise Refusal(f'duplicate callback interface {trait}')
        seen_traits.add(trait)
        end = text.find('\n}\n', block.end())
        if end < 0:
            raise Refusal(f'{trait}: callback interface block is not closed')
        body_start, body_end = block.end(), end
        labels = list((_SW_LABEL if swift else _KT_LABEL).finditer(text, body_start, body_end))
        for label in labels:
            name = label.group(1) if swift else label.group(1).strip('`')
            who = f'{trait}.{name}'
            if name in ('uniffiFree', 'uniffiClone'):
                continue
            method = (_SW_METHOD if swift else _KT_METHOD).match(text, label.start())
            if not method:
                raise Refusal(f'{who}: unknown callback shape (async, foreign future or changed template)')
            span_end = (_SW_END if swift else _KT_END).search(text, method.end(), body_end + 1)
            if not span_end:
                raise Refusal(f'{who}: callback body is not closed')
            span = (label.start(), span_end.end())
            body = text[span[0]:span[1]]
            handles = (_SW_GUARD if swift else _KT_LOOKUP).findall(body)
            if handles != [trait] or (not swift and method.group('t') != trait):
                raise Refusal(f'{who}: expected exactly one stale-handle lookup on its own trait handle map')
            if swift:
                pairs = [(m.group(1), m.group(2)) for m in _SW_ARG.finditer(method.group('args'))]
                rets = _SW_RETURN.findall(body)
                if len(rets) != 1 or rets[0][0] != rets[0][1] or body.count('let makeCall') != 1:
                    raise Refusal(f'{who}: expected exactly one makeCall closure')
                ret = rets[0][0]
                plain, witherr = body.count('uniffiTraitInterfaceCall('), body.count('uniffiTraitInterfaceCallWithError(')
                errs = _SW_ERROR.findall(body)
                err = errs[0] if len(errs) == 1 else ''
                if len(errs) > 1:
                    raise Refusal(f'{who}: more than one error lowering')
            else:
                raw_args = method.group('args')
                if not re.fullmatch(r'(?:`\w+`: [^,`]+,)+', raw_args):
                    raise Refusal(f'{who}: callback argument list has an unknown form')
                pairs = [(m.group(1), m.group(2)) for m in _KT_ARG.finditer(raw_args)]
                rets = _KT_RETURN.findall(body)
                if len(rets) != 1:
                    raise Refusal(f'{who}: expected exactly one writeReturn')
                ret = rets[0]
                plain, witherr = body.count('uniffiTraitInterfaceCall('), body.count('uniffiTraitInterfaceCallWithError(')
                errs = _KT_ERROR.findall(body)
                err = errs[0] if len(errs) == 1 else ''
            if plain + witherr != 1 or (witherr == 1) != bool(err):
                raise Refusal(f'{who}: callback does not use exactly one trait-interface call helper with a consistent error type')
            args = _split_handle_and_out(lang, who, pairs)
            out = pairs[-1][1]
            _check_types(lang, who, args, out, policy)
            result.append(Callback(lang, trait, name, args, out, ret, err, span))
        # Every closure/object label in the block was either skipped (free, clone) or parsed above. Swift field lines are
        # matched loosely here so a closure with an unexpected form (attribute, spacing) refuses instead of being skipped.
        if swift and len(_SW_FIELD.findall(text, body_start, body_end)) != len(labels):
            raise Refusal(f'{trait}: a vtable closure has an unrecognised form')
    return result


# ------------------------------------------------------------------------------- testing scope

def _confined(path: str, root: str) -> bool:
    """A relative, normalised path equal to or below the profile's Rust source root."""
    norm = posixpath.normpath(path)
    return not path.startswith('/') and '..' not in path.split('/') and (norm == root or norm.startswith(root + '/'))


def validate_testing_scope(scope: Any, profile: Profile) -> None:
    """The reviewed shape of `testing_scope`; anything else refuses so a typo cannot widen the scope."""
    root = profile.source_root
    if not isinstance(scope, dict) or set(scope) != {'feature', 'marker', 'items'}:
        raise Refusal('testing_scope must have exactly feature, marker and items')
    if scope['feature'] != profile.testing_feature:
        raise Refusal(f'testing_scope feature must be {profile.testing_feature!r}')
    marker = scope['marker']
    if not isinstance(marker, str) or not marker.startswith(profile.testing_marker_prefix) or '\n' in marker or '\r' in marker:
        raise Refusal('testing_scope marker must be one comment line starting with the testing marker prefix')
    items = scope['items']
    if not isinstance(items, list) or not items:
        raise Refusal('testing_scope items must be a non-empty list')
    seen = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {'trait', 'method', 'shapes', 'source'}:
            raise Refusal('a testing_scope item must have exactly trait, method, shapes and source')
        key = (item['trait'], item['method'])
        if not all(isinstance(part, str) and part for part in key) or key in seen:
            raise Refusal(f'testing_scope item {key} is malformed or duplicated')
        seen.add(key)
        shapes = item['shapes']
        if not isinstance(shapes, dict) or set(shapes) != set(LANGUAGES):
            raise Refusal(f'testing_scope item {key}: shapes must cover exactly {list(LANGUAGES)}')
        for lang in LANGUAGES:
            shape = shapes[lang]
            if not isinstance(shape, dict) or set(shape) != {'args', 'out', 'ret', 'err'}:
                raise Refusal(f'testing_scope item {key}: {lang} shape must have exactly args, out, ret and err')
            if not isinstance(shape['args'], list) or not all(
                    isinstance(a, list) and len(a) == 2 and all(isinstance(x, str) and x for x in a) for a in shape['args']):
                raise Refusal(f'testing_scope item {key}: {lang} args must be a list of [name, type] string pairs')
            if not all(isinstance(shape[part], str) for part in ('out', 'ret', 'err')):
                raise Refusal(f'testing_scope item {key}: {lang} out, ret and err must be strings')
            if any(SECRET_BUFFER in str(value) for value in shape.values()):
                raise Refusal(f'testing_scope item {key}: {lang} shape carries a {SECRET_BUFFER}; an item that can carry a secret '
                              'must be transformed, never passed through')
        source = item['source']
        if not isinstance(source, dict) or set(source) != {'file', 'trait', 'method', 'module', 'references', 'trees'}:
            raise Refusal(f'testing_scope item {key}: source must name file, trait, method, module, references and trees')
        module = source['module']
        if not isinstance(module, dict) or set(module) != {'file', 'name', 'path_attr'}:
            raise Refusal(f'testing_scope item {key}: source.module must name file, name and path_attr')
        for part in ('trait', 'method'):
            if not isinstance(source[part], str) or not source[part]:
                raise Refusal(f'testing_scope item {key}: source.{part} must be a non-empty string')
        for part in ('name', 'path_attr'):
            if not isinstance(module[part], str) or not module[part]:
                raise Refusal(f'testing_scope item {key}: source.module.{part} must be a non-empty string')
        trees = source['trees']
        if not isinstance(trees, list) or not trees or not all(isinstance(t, str) for t in trees):
            raise Refusal(f'testing_scope item {key}: source.trees must be a non-empty list of strings')
        if any(not _confined(t, root) for t in trees) or root not in [posixpath.normpath(t) for t in trees]:
            raise Refusal(f'testing_scope item {key}: source.trees must stay inside {root} and include it whole')
        refs = source['references']
        if not isinstance(refs, list) or not refs or not all(isinstance(r, str) and r.endswith('.rs') for r in refs):
            raise Refusal(f'testing_scope item {key}: source.references must be a non-empty list of .rs paths')
        for path in [source['file'], module['file'], *refs]:
            if not isinstance(path, str) or not path.endswith('.rs') or not _confined(path, root):
                raise Refusal(f'testing_scope item {key}: source path {path!r} must be a .rs file inside {root}')


def scope_keys(scope: Optional[Dict[str, Any]]) -> List[Tuple[str, str]]:
    return [(item['trait'], item['method']) for item in (scope or {}).get('items', [])]


def host_features(spec: str) -> List[str]:
    return sorted({token for token in re.split(r'[,\s]+', spec or '') if token})


def activate_testing_scope(policy: Dict[str, Any], features: Sequence[str]) -> Dict[str, Any]:
    """The policy to use for one generation. Without the testing host feature it is the policy itself (no scope)."""
    if profile_of(policy).testing_feature not in features:
        return policy
    if 'testing_scope' not in policy:
        raise Refusal('the host features include the testing feature but the policy has no testing_scope')
    return {**policy, ACTIVE_SCOPE_KEY: policy['testing_scope']}


def active_scope(policy: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return policy.get(ACTIVE_SCOPE_KEY) if policy else None


def parse_callbacks(lang: str, text: str, policy: Optional[Dict[str, Any]] = None) -> List[Callback]:
    """The production callbacks. With an active testing scope the named test-only callbacks are verified (present exactly
    once, exact shape) and left out, so every later check and the transform see only production items."""
    callbacks = _parse_all(lang, text, policy)
    scope = active_scope(policy)
    if scope is None:
        return callbacks
    scoped = scoped_callbacks(lang, callbacks, scope)
    return [c for c in callbacks if c not in scoped]


def scoped_callbacks(lang: str, callbacks: Sequence[Callback], scope: Dict[str, Any]) -> List[Callback]:
    found: List[Callback] = []
    for item in scope['items']:
        key = (item['trait'], item['method'])
        matches = [c for c in callbacks if (c.trait, c.method) == key]
        if len(matches) != 1:
            raise Refusal(f'{lang} testing scope item {key[0]}.{key[1]} is present {len(matches)} times, expected exactly once')
        shape = item['shapes'][lang]
        entry = matches[0].entry()
        want = {'args': [list(a) for a in shape['args']], 'out': shape['out'], 'ret': shape['ret'], 'err': shape['err']}
        for part, value in want.items():
            if entry[part] != value:
                raise Refusal(f'{lang} testing scope item {key[0]}.{key[1]}: {part} is {entry[part]!r}, the reviewed scope says {value!r}')
        found.append(matches[0])
    return found


def trait_block(lang: str, text: str, trait: str) -> str:
    """The whole generated callback block of one trait (vtable struct / object), for the byte-identity proof."""
    pattern = _SW_BLOCK if lang == 'swift' else _KT_BLOCK
    blocks = [m for m in pattern.finditer(text) if m.group(1) == trait]
    if len(blocks) != 1:
        raise Refusal(f'{lang} callback block of {trait} occurs {len(blocks)} times, expected once')
    end = text.find('\n}\n', blocks[0].end())
    if end < 0:
        raise Refusal(f'{trait}: callback interface block is not closed')
    return text[blocks[0].start():end + 3]


_DECL_START = re.compile(r'^(?:public |private |internal |fileprivate |open |fun |class |object |interface |extension |typealias |@|#if|#endif)')


def trait_footprint(text: str, trait: str) -> Tuple[List[str], List[str]]:
    """Everything generated for one trait besides its callback block: (every line naming it, case-insensitively, in order;
    every top-level declaration that opens on such a line, through its closing column-0 brace). Swift: the protocol, the Impl
    class, the init function and the FfiConverterType* struct and helpers. Kotlin: the ...Method0 interface, the VTable struct,
    the converter object and the Impl class."""
    lines = text.splitlines()
    needle = trait.lower()
    naming = [line for line in lines if needle in line.lower()]
    blocks: List[str] = []
    for i, line in enumerate(lines):
        if needle not in line.lower() or line[:1] in (' ', '\t', '') or line.startswith('//') or not _DECL_START.match(line):
            continue
        end = i
        opens = line.rstrip().endswith(('{', '(')) or (i + 1 < len(lines) and lines[i + 1].strip() == '{')
        if opens:  # a declaration with a body runs to its closing column-0 brace
            while end + 1 < len(lines) and lines[end] != '}' and not _DECL_START.match(lines[end + 1]):
                end += 1
        blocks.append('\n'.join(lines[i:end + 1]))
    return naming, blocks


def check_scope_untouched(lang: str, text: str, shipping: str, scope: Dict[str, Any]) -> None:
    """Test-only callbacks pass through untouched: the callback block and every other generated line or declaration that
    names the trait are byte-identical before and after the transform."""
    for item in scope['items']:
        who = f'{lang} testing scope item {item["trait"]}.{item["method"]}'
        if trait_block(lang, text, item['trait']) != trait_block(lang, shipping, item['trait']):
            raise Refusal(f'{who} was changed by the transform')
        before, after = trait_footprint(text, item['trait']), trait_footprint(shipping, item['trait'])
        if before != after:
            raise Refusal(f'{who}: generated lines or declarations naming the trait were changed by the transform')


_RS_STATEMENT = re.compile(r'^(?:pub(?:\([^)]*\))?\s+)?(?:use|mod)\b')


def _rs_lines(root: Path, rel: str) -> List[str]:
    path = root / rel
    require_regular(path, f'Rust source {rel}')
    return decode(path.read_bytes(), f'Rust source {rel}').splitlines()


def _attrs_above(lines: Sequence[str], index: int) -> List[str]:
    attrs: List[str] = []
    i = index - 1
    while i >= 0 and (lines[i].lstrip().startswith('#[') or lines[i].lstrip().startswith('///')):
        if lines[i].lstrip().startswith('#['):
            attrs.append(lines[i].strip())
        i -= 1
    return attrs


def _code(line: str) -> str:
    return line.split('//', 1)[0].rstrip()


def _require_statement_covers(who: str, lines: Sequence[str], start: int, index: int) -> None:
    """The gated statement that opens on `start` must really contain the reference on `index`. A statement ends at its first line
    ending in `;`; a multi-line one is rustfmt-shaped (indented names, closing `};` at column 0, no nested statement), so an
    indented closer or an indented statement placed after it cannot make an ungated item look like part of the gated block."""
    close = start
    while close < len(lines) and not _code(lines[close]).endswith(';'):
        close += 1
    if close >= len(lines):
        raise Refusal(f'{who}: the use/mod statement is not closed')
    if close < index:
        raise Refusal(f'{who}: the reference lies after the gated statement closed, so it is not covered by its cfg')
    if close > start:
        if not lines[close].startswith('}'):
            raise Refusal(f'{who}: the gated statement does not close with a column-0 brace line')
        for i in range(start + 1, close):
            if lines[i][:1] not in (' ', '\t') or _RS_STATEMENT.match(lines[i].lstrip()):
                raise Refusal(f'{who}: line {i + 1} inside the gated statement is not an indented continuation')


def _require_testing_gate(who: str, lines: Sequence[str], index: int, feature: str) -> None:
    """The statement containing line `index` (a `use`/`mod` at column 0) sits under exactly #[cfg(feature = "<feature>")]."""
    start = index
    while start >= 0 and not _RS_STATEMENT.match(lines[start]):
        if not lines[start].strip() or lines[start][:1] not in (' ', '\t'):
            raise Refusal(f'{who}: the reference is not inside a reviewed use/mod statement')
        start -= 1
    if start < 0:
        raise Refusal(f'{who}: the reference is not inside a reviewed use/mod statement')
    _require_statement_covers(who, lines, start, index)
    cfgs = [a for a in _attrs_above(lines, start) if a.startswith(('#[cfg', '#[cfg_attr'))]
    gate = f'#[cfg(feature = "{feature}")]'
    if cfgs != [gate]:
        raise Refusal(f'{who}: the statement is not gated by exactly {gate} (found {cfgs})')


def check_testing_scope_source(repo: Path, scope: Dict[str, Any], feature: str) -> None:
    """Textual (not a Rust parser) proof that each scoped trait exists only under cfg(feature = <the testing feature>):
    one declaration with `#[uniffi::export(with_foreign)]`, one gated `mod` for its file, and no other file naming the
    trait or the module file except the reviewed references, each of which names it only inside a gated use/mod."""
    for item in scope['items']:
        source = item['source']
        trait, method = source['trait'], source['method']
        who = f'testing scope {item["trait"]}.{item["method"]}'
        lines = _rs_lines(repo, source['file'])
        decl = [i for i, line in enumerate(lines) if re.match(rf'^pub trait {re.escape(trait)}\b', line)]
        if len(decl) != 1:
            raise Refusal(f'{who}: {source["file"]} declares the trait {len(decl)} times, expected once')
        if '#[uniffi::export(with_foreign)]' not in _attrs_above(lines, decl[0]):
            raise Refusal(f'{who}: the trait is not exported with #[uniffi::export(with_foreign)]')
        end = next((i for i in range(decl[0], len(lines)) if lines[i].startswith('}')), None)
        if end is None or not any(re.search(rf'\bfn {re.escape(method)}\(', line) for line in lines[decl[0]:end]):
            raise Refusal(f'{who}: the trait has no method {method}')
        module = source['module']
        mod_lines = _rs_lines(repo, module['file'])
        mods = [i for i, line in enumerate(mod_lines) if re.match(rf'^(?:pub(?:\([^)]*\))?\s+)?mod {re.escape(module["name"])}\s*;', line)]
        if len(mods) != 1:
            raise Refusal(f'{who}: {module["file"]} declares module {module["name"]} {len(mods)} times, expected once')
        _require_testing_gate(f'{who}: module {module["name"]}', mod_lines, mods[0], feature)
        if f'#[path = "{module["path_attr"]}"]' not in _attrs_above(mod_lines, mods[0]):
            raise Refusal(f'{who}: the module is not declared with #[path = "{module["path_attr"]}"]')
        if posixpath.normpath(posixpath.join(posixpath.dirname(module['file']), module['path_attr'])) != posixpath.normpath(source['file']):
            raise Refusal(f'{who}: the module path does not lead to the declaring file')
        allowed = set(source['references'])
        for tree in source['trees']:
            base = repo / tree
            if not base.is_dir():
                raise Refusal(f'{who}: source tree {tree} is missing')
            for directory, names, files in os.walk(base):
                names.sort()
                for name in sorted(files):
                    if not name.endswith('.rs'):
                        continue
                    path = Path(directory) / name
                    rel = _rel(path, repo)
                    if rel == source['file']:
                        continue
                    if path.is_symlink():
                        raise Refusal(f'{who}: {rel} is a symbolic link')
                    file_lines = decode(path.read_bytes(), rel).splitlines()
                    for i, line in enumerate(file_lines):
                        if line.lstrip().startswith('//'):
                            continue
                        names_trait = re.search(rf'\b{re.escape(trait)}\b', line)
                        names_module = re.search(rf'\b{re.escape(module["name"])}\b', line) or module['path_attr'] in line
                        if not (names_trait or names_module):
                            continue
                        if rel not in allowed:
                            raise Refusal(f'{who}: {rel}:{i + 1} names the test-only trait or module outside the reviewed references')
                        while line.lstrip().startswith('#[') and i + 1 < len(file_lines):  # an attribute: check the item it decorates
                            i += 1
                            line = file_lines[i]
                        _require_testing_gate(f'{who}: {rel}:{i + 1}', file_lines, i, feature)


# ----------------------------------------------------------------------------------- inventory

def _key(entry: Dict[str, Any]) -> Tuple[str, str]:
    return entry['trait'], entry['method']


def totals(callbacks: Sequence[Callback]) -> Dict[str, int]:
    buffers = [c for c in callbacks if any(SECRET_BUFFER in t for _, t in c.args)]
    return {'callbacks': len(callbacks), 'buffer_methods': len(buffers),
            'buffer_inputs': sum(1 for c in buffers for _, t in c.args if SECRET_BUFFER in t)}


def compare_inventory(lang: str, derived: Sequence[Callback], expected: Sequence[Dict[str, Any]], policy: Dict[str, Any]) -> None:
    got: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for callback in derived:
        entry = callback.entry()
        if _key(entry) in got:
            raise Refusal(f'duplicate callback {entry["trait"]}.{entry["method"]} in generated text')
        got[_key(entry)] = entry
    want: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for entry in expected:
        if _key(entry) in want:
            raise Refusal(f'duplicate inventory entry {entry["trait"]}.{entry["method"]}')
        want[_key(entry)] = entry
    added, removed = sorted(set(got) - set(want)), sorted(set(want) - set(got))
    if added or removed:
        hint = ''
        named = [key for key in added if key in scope_keys(policy.get('testing_scope'))]
        if named:
            hint = f'; {named} are reviewed test-only items and are accepted only when the host features include testing'
        raise Refusal(f'{lang} callback inventory differs: new in generated text {added}, missing from generated text {removed}{hint}')
    for key in sorted(got):
        for part in ('args', 'out', 'ret', 'err'):
            if got[key][part] != want[key][part]:
                raise Refusal(f'{lang} callback {key[0]}.{key[1]}: {part} is {got[key][part]!r}, inventory says {want[key][part]!r}')
    expected_totals = policy.get('totals', {}).get(lang)
    if expected_totals is not None and totals(derived) != expected_totals:
        raise Refusal(f'{lang} callback totals {totals(derived)} differ from policy {expected_totals}')


def check_inventory_treatments(policy: Dict[str, Any], inventory: Dict[str, Any]) -> None:
    registry = policy['treatments']
    for lang in LANGUAGES:
        for entry in inventory.get(lang, []):
            who = f'{lang} {entry["trait"]}.{entry["method"]}'
            names = [a[0] for a in entry['args']]
            for secret in entry['secret_args']:
                if secret not in names:
                    raise Refusal(f'{who}: secret argument {secret} is not an argument')
            for tag, targets in entry['treatments'].items():
                spec = registry.get(tag)
                if spec is None or spec['language'] != lang or spec['scope'] == 'global':
                    raise Refusal(f'{who}: unknown or misplaced treatment {tag}')
                if spec['scope'] == 'arg' and not targets:
                    raise Refusal(f'{who}: treatment {tag} needs argument names')
                for target in targets:
                    if target not in names:
                        raise Refusal(f'{who}: treatment {tag} names unknown argument {target}')
                    if tag == WIPE_TREATMENT and target not in entry['secret_args']:
                        raise Refusal(f'{who}: treatment {tag} names {target}, which is not an opted secret argument')
            if lang == 'swift' and swift_ownership_enabled(policy):
                check_swift_partition(who, entry)
            if lang == 'swift' and swift_handles_enabled(policy):
                check_handle_partition(who, 'swift', entry)
            if lang == 'kotlin' and kotlin_ownership_enabled(policy):
                check_kotlin_partition(who, entry, kotlin_handles_enabled(policy))
            if lang == 'kotlin' and kotlin_handles_enabled(policy):
                check_handle_partition(who, 'kotlin', entry)


def swift_ownership_enabled(policy: Dict[str, Any]) -> bool:
    """The pending-slot invariants belong to the region family that creates the slots: a policy with no
    `swift:pending_input_ownership` region (a toy policy in a test) creates none and is not held to them."""
    return any(r['language'] == 'swift' and r['treatment'] == SWIFT_OWNERSHIP for r in policy.get('regions', []))


def check_swift_partition(who: str, entry: Dict[str, Any]) -> None:
    """An inventory slip must refuse here, not ship a double free. the pending-slot declaration region frees a pending slot for every
    RustBuffer input, so each input needs exactly one take: if it is in neither list the stock lift frees it and the
    pending defer frees it again; if it is in both, the second take throws on every call. The hoist half of a wiped input
    takes the slot at the hoist, so the hoist and the wipe must name the same targets or the callback either reads freed
    memory (hoist without wipe) or does not compile (wipe without hoist)."""
    treatments = entry['treatments']
    buffers = [name for name, ffi in entry['args'] if SECRET_BUFFER in ffi]
    if (SWIFT_OWNERSHIP in treatments) != bool(buffers):
        raise Refusal(f'{who}: {SWIFT_OWNERSHIP} must be present exactly when the callback has RustBuffer inputs')
    take, wipe = list(treatments.get(SWIFT_TAKE, [])), list(treatments.get(SWIFT_WIPE, []))
    if sorted(take + wipe) != sorted(buffers):
        raise Refusal(f'{who}: {SWIFT_TAKE} and {SWIFT_WIPE} must partition the buffer inputs {sorted(buffers)} exactly '
                      f'(take {sorted(take)}, wipe {sorted(wipe)}): an input in neither list is freed twice, one in both is taken twice')
    hoist = list(treatments.get(SWIFT_WIPE_HOIST, []))
    if (SWIFT_WIPE_HOIST in treatments) != (SWIFT_WIPE in treatments) or sorted(hoist) != sorted(wipe):
        raise Refusal(f'{who}: {SWIFT_WIPE_HOIST} and {SWIFT_WIPE} must both be present with the same targets '
                      f'(hoist {sorted(hoist)}, wipe {sorted(wipe)})')


def check_handle_partition(who: str, lang: str, entry: Dict[str, Any]) -> None:
    """An inventory slip must refuse here, not leak or double free a handle. Targets are handle-typed arguments, each named once.
    Swift: the callback-scope ownership tag and the arg-scope take tag come together with the same targets (the declare region
    expands over the first, the take region over the second; one without the other leaves a slot nobody takes or a take of no slot)."""
    treatments = entry['treatments']
    handle_args = [name for name, ffi in entry['args'] if ffi == HANDLE_ARG[lang]]
    take = entry_handles(lang, entry)
    if len(set(take)) != len(take) or any(name not in handle_args for name in take):
        raise Refusal(f'{who}: object-handle targets {sorted(take)} must be distinct {HANDLE_ARG[lang]} arguments of {handle_args}')
    if lang == 'swift':
        own = list(treatments.get(SWIFT_HANDLE_OWN, []))
        if (SWIFT_HANDLE_OWN in treatments) != (SWIFT_HANDLE_TAKE in treatments) or sorted(own) != sorted(take):
            raise Refusal(f'{who}: {SWIFT_HANDLE_OWN} and {SWIFT_HANDLE_TAKE} must be present together with the same targets '
                          f'(ownership {sorted(own)}, take {sorted(take)})')
    elif not take and KOTLIN_HANDLE_TAKE in treatments:
        raise Refusal(f'{who}: {KOTLIN_HANDLE_TAKE} needs argument names')


def check_handle_inventory(lang: str, callbacks: Sequence[Callback], text: str, entries: Sequence[Dict[str, Any]]) -> None:
    """The inventory's handle targets are exactly the arguments the text lifts through a FfiConverterType*: a handle the inventory
    forgot would keep leaking, a target that is not lifted by one would get a slot nobody can take."""
    by_key = {_key(e): e for e in entries}
    for callback in callbacks:
        who = f'{lang} {callback.trait}.{callback.method}'
        entry = by_key.get((callback.trait, callback.method))
        if entry is None:
            raise Refusal(f'{who}: not in the inventory')
        derived = sorted(handle_types(lang, text[callback.span[0]:callback.span[1]], callback.args))
        named = sorted(entry_handles(lang, entry))
        if derived != named:
            raise Refusal(f'{who}: the text lifts object handles {derived}, the inventory names {named}')


def kotlin_ownership_enabled(policy: Dict[str, Any]) -> bool:
    """Like swift_ownership_enabled: the Kotlin invariants belong to the region family that creates the slots."""
    return any(r['language'] == 'kotlin' and r['treatment'] == KOTLIN_OWNERSHIP for r in policy.get('regions', []))


def check_kotlin_partition(who: str, entry: Dict[str, Any], handles_enabled: bool = False) -> None:
    """An inventory slip must refuse here, not ship a double free or an armed guard. Every RustBuffer input has a pending
    slot, so each needs exactly one take: in no list the stock lift frees it and the pending finally frees it again, in two
    lists it is taken twice. The guard tags come together: KEEP names the earlier secrets, DISARM the last buffer input
    (disarmed earlier a later lift failure goes unguarded, disarmed later the provider's own input would be zeroed)."""
    treatments = entry['treatments']
    buffers = [name for name, ffi in entry['args'] if SECRET_BUFFER in ffi]
    owns = bool(buffers) or (handles_enabled and bool(entry_handles('kotlin', entry)))
    if (KOTLIN_OWNERSHIP in treatments) != owns:
        raise Refusal(f'{who}: {KOTLIN_OWNERSHIP} must be present exactly when the callback has RustBuffer inputs'
                      + (' or object handles' if handles_enabled else ''))
    take, keep, disarm = (list(treatments.get(tag, [])) for tag in (KOTLIN_TAKE, KOTLIN_KEEP, KOTLIN_DISARM))
    if sorted(take + keep + disarm) != sorted(buffers):
        raise Refusal(f'{who}: {KOTLIN_TAKE}, {KOTLIN_KEEP} and {KOTLIN_DISARM} must partition the buffer inputs {sorted(buffers)} '
                      f'exactly (take {sorted(take)}, keep {sorted(keep)}, disarm {sorted(disarm)}): an input in no list is freed '
                      'twice, one in two lists is taken twice')
    guarded = KOTLIN_KEEP in treatments
    if (KOTLIN_GUARD in treatments) != guarded or (KOTLIN_DISARM in treatments) != guarded or (guarded and not keep):
        raise Refusal(f'{who}: {KOTLIN_KEEP} (with targets), {KOTLIN_GUARD} and {KOTLIN_DISARM} must be present together or not at all')
    if guarded and disarm != [buffers[-1]]:
        raise Refusal(f'{who}: {KOTLIN_DISARM} must name exactly the last buffer input {buffers[-1]} (named {disarm})')


def check_secret_order(lang: str, entries: Sequence[Dict[str, Any]]) -> None:
    """Kotlin hands lifted arrays straight to the provider. An opted secret argument that is followed by another
    fallible buffer lift would stay unwiped if that later lift failed, so it needs the recorded
    wipe-on-later-failure treatment naming it."""
    if lang != 'kotlin':
        return
    for entry in entries:
        secrets = set(entry['secret_args'])
        buffers = [n for n, t in entry['args'] if SECRET_BUFFER in t]
        wiped = set(entry['treatments'].get(WIPE_TREATMENT, []))
        for index, name in enumerate(buffers[:-1]):
            if name in secrets and name not in wiped:
                raise Refusal(f'kotlin {entry["trait"]}.{entry["method"]}: secret argument {name} is followed by another lift '
                              f'and has no {WIPE_TREATMENT} treatment')


def coverage(policy: Dict[str, Any]) -> Dict[str, set]:
    """treatment -> the outputs where it is really applied. Every reference in `covered_by` is checked: a region must
    exist, carry that treatment (same language and scope) and apply to that output; an external cover must be one of
    the engine's known checks for that treatment and output. A reference is one string or a list of distinct strings,
    and every region that carries the treatment and applies to an output must be named for it, so deleting or narrowing
    one region of a multi-region treatment cannot pass unnoticed."""
    registry, outputs = policy['treatments'], policy['outputs']
    regions: Dict[str, Dict[str, Any]] = {}
    for region in policy.get('regions', []):
        if region['id'] in regions:
            raise Refusal(f'duplicate region id {region["id"]}')
        regions[region['id']] = region
    for region in regions.values():
        spec = registry.get(region['treatment'])
        if spec is None:
            raise Refusal(f'region {region["id"]} names the unregistered treatment {region["treatment"]}')
        if spec['language'] != region['language']:
            raise Refusal(f'region {region["id"]}: language {region["language"]} differs from its treatment ({spec["language"]})')
        if spec['scope'] != region['scope']:
            raise Refusal(f'region {region["id"]}: scope {region["scope"]} differs from its treatment ({spec["scope"]})')
    result: Dict[str, set] = {}
    named: Dict[Tuple[str, str], set] = {}
    for tag, spec in registry.items():
        declared = spec.get('covered_by')
        result[tag] = set()
        if declared is None:
            continue
        if not isinstance(declared, dict):
            raise Refusal(f'{tag}: covered_by must be null or a map of output -> region:<id> | external:<name> (or a list of them)')
        for output, value in declared.items():
            if output not in outputs or outputs[output]['language'] != spec['language']:
                raise Refusal(f'{tag}: covered_by names {output!r}, which is not an output of language {spec["language"]}')
            references = value if isinstance(value, list) else [value]
            if not references or len(set(map(repr, references))) != len(references):
                raise Refusal(f'{tag}: covered_by {output} must name at least one reference, each once')
            for reference in references:
                kind, _, name = reference.partition(':') if isinstance(reference, str) else ('', '', '')
                if kind == 'region':
                    region = regions.get(name)
                    if region is None or region['treatment'] != tag:
                        raise Refusal(f'{tag}: covered_by {output} -> {reference}: no such region for this treatment')
                    if output not in applicable_outputs(region, outputs):
                        raise Refusal(f'{tag}: covered_by {output} -> {reference}: the region does not apply to that output')
                    named.setdefault((tag, output), set()).add(name)
                elif kind == 'external':
                    known = profile_of(policy).external_covers.get(name)
                    if known is None or known['treatment'] != tag or output not in known['outputs']:
                        raise Refusal(f'{tag}: covered_by {output} -> {reference} is not a known external cover')
                else:
                    raise Refusal(f'{tag}: covered_by {output} -> {reference!r} is not region:<id> or external:<name>')
            result[tag].add(output)
    for region in regions.values():
        tag = region['treatment']
        undeclared = set(applicable_outputs(region, outputs)) - result[tag]
        if undeclared:
            raise Refusal(f'region {region["id"]} applies to {sorted(undeclared)} but covered_by of {tag} does not declare it')
        unnamed = [o for o in applicable_outputs(region, outputs) if region['id'] not in named.get((tag, o), set())]
        if unnamed:
            raise Refusal(f'region {region["id"]} carries {tag} on {sorted(unnamed)} but covered_by does not name it there '
                          '(name every region of the treatment, as a list)')
    return result


def applicable_outputs(region: Dict[str, Any], outputs: Dict[str, Any]) -> List[str]:
    names = region.get('outputs')
    if names is not None and set(names) - set(outputs):
        raise Refusal(f'region {region["id"]} names unknown outputs {sorted(set(names) - set(outputs))}')
    return [o for o, spec in outputs.items() if spec['language'] == region['language'] and (names is None or o in names)]


def check_ratchet(policy: Dict[str, Any], inventory: Dict[str, Any]) -> None:
    """Each treatment is either applied on every output of its language or listed unimplemented, never half and half:
    a treatment cannot drop off one shipping output (F1 stays unimplemented until all its outputs carry a region)."""
    registry, outputs = policy['treatments'], policy['outputs']
    covered = coverage(policy)
    listed = set(policy.get('unimplemented_treatments', []))
    if listed - set(registry):
        raise Refusal(f'unimplemented list names unknown treatments: {sorted(listed - set(registry))}')
    for tag, spec in sorted(registry.items()):
        wanted = {o for o, s in outputs.items() if s['language'] == spec['language']}
        have = covered[tag] & wanted
        if have and have != wanted:
            raise Refusal(f'{tag} is covered only on {sorted(have)}; it ships unchanged on {sorted(wanted - have)}')
        if have and tag in listed:
            raise Refusal(f'treatments are covered but still listed as unimplemented: {tag}')
        if not have and tag not in listed:
            raise Refusal(f'treatments neither implemented nor listed as unimplemented: {tag}')


def check_external_cover(name: str, spec: Dict[str, Any], lang: str, text: str, callbacks: Sequence[Callback],
                         inventory: Dict[str, Any]) -> None:
    """An external build step really ran: each callback the inventory tags with the cover's treatment has exactly one call of
    its helper, no other callback has one, and the helper is defined exactly once."""
    tagged = {_key(e) for e in inventory[lang] if spec['treatment'] in e['treatments']}
    call, definition = spec['call'], spec['definition']
    for callback in callbacks:
        want = 1 if (callback.trait, callback.method) in tagged else 0
        found = text[callback.span[0]:callback.span[1]].count(call)
        if found != want:
            raise Refusal(f'{lang} {callback.trait}.{callback.method}: {found} {name} call sites, expected {want} '
                          f'(did the {name} step run?)')
    if text.count(definition) != 1 or text.count(call) != len(tagged) + definition.count(call):
        raise Refusal(f'{name}: the helper definition or its call sites are not exactly the audited set')


def check_swift_pending_ownership(text: str, callbacks: Sequence[Callback]) -> None:
    """The transformed Swift, checked on its own (the inventory partition is the first layer, this is the second): in each
    callback every RustBuffer input has exactly one pending slot, one free of that slot and exactly one take, no raw
    `lift(<input>)` of it is left, and a callback without buffer inputs has no slot or take at all."""
    for callback in callbacks:
        who = f'swift {callback.trait}.{callback.method}'
        body = text[callback.span[0]:callback.span[1]]
        buffers = [name for name, ffi in callback.args if SECRET_BUFFER in ffi]
        if body.count('var uniffiPending_') != len(buffers) or body.count('uniffiTakePending(') != len(buffers):
            raise Refusal(f'{who}: expected {len(buffers)} pending slots and takes, found {body.count("var uniffiPending_")} '
                          f'slots and {body.count("uniffiTakePending(")} takes')
        for name in buffers:
            if body.count(f'var uniffiPending_{name}: RustBuffer? = {name}\n') != 1:
                raise Refusal(f'{who}: input {name} is not declared into exactly one pending slot')
            if body.count(f'uniffiPending_{name}?.deallocate()') != 1:
                raise Refusal(f'{who}: the pending slot of {name} is not freed exactly once')
            if body.count(f'&uniffiPending_{name})') != 1:
                raise Refusal(f'{who}: the pending slot of {name} is not taken exactly once')
            if re.search(r'lift\(\s*' + re.escape(name) + r'\s*\)', body):
                raise Refusal(f'{who}: input {name} is still lifted without its pending slot (the stock lift frees it a second time)')


def check_swift_handle_ownership(text: str, callbacks: Sequence[Callback], entries: Sequence[Dict[str, Any]]) -> None:
    """The transformed Swift, checked on its own (the inventory checks are the first layer): each object-handle argument has exactly
    one pending slot declared before the stale-handle guard, exactly one release naming the converter its take names, exactly one
    take, no raw lift and no other use of the raw parameter; a callback without handles has none of this text."""
    by_key = {_key(e): e for e in entries}
    for callback in callbacks:
        who = f'swift {callback.trait}.{callback.method}'
        entry = by_key.get((callback.trait, callback.method))
        if entry is None:
            raise Refusal(f'{who}: not in the inventory')
        body = text[callback.span[0]:callback.span[1]]
        handles = entry_handles('swift', entry)
        if not handles:
            if any(word in body for word in ('uniffiPendingHandle_', 'uniffiTakePendingHandle', 'uniffiReleasePendingHandle')):
                raise Refusal(f'{who}: a callback without object handles must have no handle slot text')
            continue
        types = handle_types('swift', body, callback.args)
        if (body.count('var uniffiPendingHandle_') != len(handles) or body.count('uniffiTakePendingHandle(') != len(handles)
                or body.count('uniffiReleasePendingHandle(') != len(handles) or sorted(types) != sorted(handles)):
            raise Refusal(f'{who}: expected {len(handles)} handle slots, takes and releases, each lifting its own argument '
                          f'(slots {body.count("var uniffiPendingHandle_")}, takes {body.count("uniffiTakePendingHandle(")}, '
                          f'releases {body.count("uniffiReleasePendingHandle(")}, lifted {sorted(types)})')
        guard = body.find('guard let uniffiObj')
        for name in handles:
            slot = f'uniffiPendingHandle_{name}'
            declaration = f'var {slot}: UInt64? = {name}\n'
            declared_at = body.find(declaration)
            if body.count(declaration) != 1 or not 0 <= declared_at < guard:
                raise Refusal(f'{who}: handle {name} is not declared into exactly one pending slot before the stale-handle guard')
            if body.count(f'uniffiReleasePendingHandle(&{slot}, FfiConverterType{types[name]}_lift)') != 1:
                raise Refusal(f'{who}: the pending slot of {name} is not released exactly once by the converter that lifts it')
            if body.count(f'_lift(try uniffiTakePendingHandle(&{slot}))') != 1:
                raise Refusal(f'{who}: the pending slot of {name} is not taken exactly once')
            if re.search(r'FfiConverterType\w+_lift\(\s*' + re.escape(name) + r'\s*\)', body):
                raise Refusal(f'{who}: handle {name} is still lifted without its pending slot (the object would free it a second time)')
            rest = body.replace(declaration, '', 1).replace(f'            {name}: {HANDLE_ARG["swift"]},\n', '', 1)
            if re.search(r'(?<![\w.])' + re.escape(name) + r'\b(?!\s*:)', rest):
                raise Refusal(f'{who}: the raw handle parameter {name} is used outside its pending slot declaration')


def _check_kotlin_handles(who: str, body: str, callback: Callback, handles: Sequence[str]) -> None:
    """Per object handle: one slot object built with the converter that lifts it, one take, no other use of the raw parameter."""
    types = handle_types('kotlin', body, callback.args)
    if (sorted(types) != sorted(handles) or body.count('UniffiPendingHandle(') != len(handles)
            or body.count('.take()') != len(handles) or body.count('val uniffiPendingHandle_') != len(handles)):
        raise Refusal(f'{who}: expected {len(handles)} handle slots and takes, each lifting its own argument '
                      f'(slots {body.count("val uniffiPendingHandle_")}, takes {body.count(".take()")}, lifted {sorted(types)})')
    for name in handles:
        declaration = f'val uniffiPendingHandle_{name} = UniffiPendingHandle(`{name}`, FfiConverterType{types[name]}::lift)\n'
        if body.count(declaration) != 1:
            raise Refusal(f'{who}: handle {name} is not declared into exactly one pending slot built with its own converter')
        if body.count(f'FfiConverterType{types[name]}.lift(uniffiPendingHandle_{name}.take())') != 1:
            raise Refusal(f'{who}: the pending slot of {name} is not taken exactly once')
        if body.count(f'`{name}`') != 2:  # the signature and the slot declaration; any other use could lift or free it a second time
            raise Refusal(f'{who}: raw handle parameter {name} must be named exactly twice (signature and pending slot), found '
                          f'{body.count(f"`{name}`")}')


def check_kotlin_pending_ownership(text: str, callbacks: Sequence[Callback], entries: Sequence[Dict[str, Any]],
                                   handles_enabled: bool = False) -> None:
    """The transformed Kotlin, checked on its own (the inventory partition is the first layer, this is the second): in each
    callback every RustBuffer input has exactly one pending slot, one entry in the single `uniffiFreePending(...)` call that
    sits in a finally around the lookup, exactly one take (in argument order) and no bare lift left; a guarded callback has one
    guard, one `wipeIfArmed()` in a finally inside the `makeCall` lambda, the named keeps and one disarm on the last take
    (takes are in argument order, so the disarm follows every other take); each raw buffer parameter is named exactly twice
    (signature and slot), so no other statement can free or reuse it;
    every other callback has no guard text."""
    by_key = {_key(e): e for e in entries}
    for callback in callbacks:
        who = f'kotlin {callback.trait}.{callback.method}'
        entry = by_key.get((callback.trait, callback.method))
        if entry is None:
            raise Refusal(f'{who}: not in the inventory')
        body = text[callback.span[0]:callback.span[1]]
        buffers = [name for name, ffi in callback.args if SECRET_BUFFER in ffi]
        treatments = entry['treatments']
        handles = entry_handles('kotlin', entry)
        if body.count('var uniffiPending_') != len(buffers):
            raise Refusal(f'{who}: expected {len(buffers)} pending slots, found {body.count("var uniffiPending_")}')
        frees = re.findall(r'uniffiFreePending\(([^)]*)\)', body)
        if not buffers and not handles:
            if frees or 'uniffiGuard' in body or 'uniffiPendingHandle_' in body or 'UniffiPendingHandle' in body:
                raise Refusal(f'{who}: a callback without buffer inputs or object handles must have no pending or guard text')
            continue
        slots = [f'uniffiPending_{n}' for n in buffers] + [f'uniffiPendingHandle_{n}' for n in handles]
        if len(frees) != 1 or [a.strip() for a in frees[0].split(',') if a.strip()] != slots:
            raise Refusal(f'{who}: uniffiFreePending must be called once and name every pending slot once, in order '
                          '(buffer slots, then handle slots)')
        if handles_enabled:
            _check_kotlin_handles(who, body, callback, handles)
        if len(re.findall(r'\} finally \{\s*uniffiFreePending\(', body)) != 1 or len(re.findall(r'try \{\s*val uniffiObj = ', body)) != 1:
            raise Refusal(f'{who}: the pending slots must be freed in a finally that wraps the handle lookup')
        positions = []
        for name in buffers:
            take = f'uniffiPending_{name}!!.also {{ uniffiPending_{name} = null }}'
            if body.count(f'var uniffiPending_{name}: RustBuffer.ByValue? = `{name}`\n') != 1:
                raise Refusal(f'{who}: input {name} is not declared into exactly one pending slot')
            if body.count(take) != 1 or body.count(f'uniffiPending_{name} = null') != 1:
                raise Refusal(f'{who}: the pending slot of {name} is not taken exactly once')
            if body.count(f'`{name}`') != 2:  # the signature and the slot declaration; any other use could free it a second time
                raise Refusal(f'{who}: raw buffer parameter {name} must be named exactly twice (signature and pending slot), found '
                              f'{body.count(f"`{name}`")}: a bare lift or an extra free of it would release the buffer a second time')
            positions.append(body.index(take))
        if positions != sorted(positions):
            raise Refusal(f'{who}: the inputs are not taken in argument order')
        guarded = KOTLIN_GUARD in treatments
        keep = list(treatments.get(KOTLIN_KEEP, []))
        if not guarded:
            if 'uniffiGuard' in body:
                raise Refusal(f'{who}: guard text in a callback that carries no guard tag')
            continue
        last = buffers[-1]
        take_last = f'uniffiPending_{last}!!.also {{ uniffiPending_{last} = null }}'
        if (body.count('val uniffiGuard = UniffiLiftGuard()') != 1
                or len(re.findall(r'\} finally \{\s*uniffiGuard\.wipeIfArmed\(\)\s*\}', body)) != 1
                or body.count('uniffiGuard.wipeIfArmed()') != 1):
            raise Refusal(f'{who}: expected one guard, wiped once in a finally')
        if not body.index('val makeCall') < body.index('uniffiGuard.wipeIfArmed()') < body.index('val writeReturn'):
            raise Refusal(f'{who}: the guard wipe must sit inside the makeCall lambda, around the provider call')
        if body.count('uniffiGuard.disarm()') != 1 or body.count(f'{take_last}).also {{ uniffiGuard.disarm() }}') != 1:
            raise Refusal(f'{who}: the guard must be disarmed exactly once, by the last buffer lift ({last})')
        if body.count('uniffiGuard.keep(') != len(keep):
            raise Refusal(f'{who}: expected {len(keep)} keeps, found {body.count("uniffiGuard.keep(")}')
        for name in keep:
            if body.count(f'uniffiPending_{name}!!.also {{ uniffiPending_{name} = null }}).also {{ uniffiGuard.keep(it) }}') != 1:
                raise Refusal(f'{who}: {name} is not kept by the guard at its lift')


# ------------------------------------------------------------------------------------ observer

def strip_observer(text: str, marker: str) -> str:
    return ''.join(line for line in text.splitlines(keepends=True) if not line.rstrip().endswith(marker))


def check_observer_hook(statement: str, allowed: Sequence[str], prefix: str) -> None:
    """An observer hook is one `<prefix>*(...)` call whose arguments are only names the policy admits for the region's
    language (for example raw spans, addresses and counts in Swift, a binding-owned scratch array in Kotlin). It never receives
    a provider's value or an inout reference, so a hook cannot copy or mutate what it observes."""
    match = re.fullmatch(r'\s*' + re.escape(prefix) + r'\w*\(([^()]*)\)\s*', statement)
    args = [a.strip() for a in match.group(1).split(',')] if match else None
    if args is None or any(a not in allowed for a in args):
        raise Refusal(f'an observer hook may only take {sorted(allowed)}: {statement.strip()!r}')


def _check_observer_lines(region: Dict[str, Any], policy: Dict[str, Any]) -> None:
    marker = policy.get('observer', {}).get('marker')
    allowed_by_language = policy.get('observer', {}).get('allowed_args')
    if marker and (not isinstance(allowed_by_language, dict) or set(allowed_by_language) != set(LANGUAGES)
                   or any(not isinstance(names, list) or any(not isinstance(n, str) for n in names)
                          for names in allowed_by_language.values())):
        raise Refusal(f'observer.allowed_args must list the argument names per language {sorted(LANGUAGES)}: '
                      'a name that is binding-owned memory in one language says nothing about another')
    allowed = allowed_by_language[region['language']] if marker else []
    prefix = profile_of(policy).hook_prefix
    for line in region['final'].splitlines():
        if prefix in line and not (marker and line.rstrip().endswith(marker)):
            raise Refusal(f'region {region["id"]}: an observer hook without the observer marker would ship: {line.strip()!r}')
    for part in ('anchor', 'raw'):
        if marker and marker in region.get(part, ''):
            raise Refusal(f'region {region["id"]}: observer marker inside {part}')
    if not marker:
        return
    final = region['final']
    if final.count(marker) != sum(1 for line in final.splitlines() if line.rstrip().endswith(marker)):
        raise Refusal(f'region {region["id"]}: observer marker not at the end of its line')
    for line in final.splitlines():
        if line.rstrip().endswith(marker):
            check_observer_hook(line.rstrip()[:-len(marker)], allowed, prefix)


# ------------------------------------------------------------------------- exported functions

@dataclass(frozen=True)
class Export:
    """One generated wrapper of an exported Rust function, method or constructor, keyed by the scaffolding symbol it calls."""
    lang: str
    symbol: str
    name: str
    args: Tuple[Tuple[str, str], ...]
    ret: str
    span: Tuple[int, int] = field(compare=False, default=(0, 0))

    def entry(self) -> Dict[str, Any]:
        return {'symbol': self.symbol, 'name': self.name, 'args': [list(a) for a in self.args], 'ret': self.ret}


@dataclass(frozen=True)
class Record:
    """One generated record (Swift struct, Kotlin data class) with its fields and the span of its converter."""
    lang: str
    name: str
    fields: Tuple[Tuple[str, str], ...]
    span: Tuple[int, int] = field(compare=False, default=(0, 0))

    def entry(self) -> Dict[str, Any]:
        return {'name': self.name, 'fields': [list(f) for f in self.fields]}


EXPORT_KINDS = ('func', 'method', 'constructor')
_SW_EXPORT_SIG = re.compile(r'^(?:public |open )(?:static )?(?:func `?(\w+)`?|convenience (init))\((.*)\)\s*(?:async\s*)?'
                            r'(?:throws\s*)?(?:->\s*(.+?))?\s*\{$', re.M)
_KT_EXPORT_SIG = re.compile(r'^(?:.*\*/)?[ \t]*(?:@Throws\([^)]*\)\s*)?(?:override )?(?:fun `(\w+)`\((.*)\)(?:\s*:\s*(.+?))?\s*\{'
                            r'|(constructor)\((.*)\) :)$', re.M)
_SW_RECORD = re.compile(r'^public struct (\w+)(?:: [^{\n]+)? \{\n', re.M)
_SW_RECORD_FIELD = re.compile(r'^    public (?:var|let) (\w+): ([^\n]+)$', re.M)
_KT_RECORD = re.compile(r'^data class (\w+) \(\n', re.M)
_KT_RECORD_FIELD = re.compile(r'^    va[lr] `(\w+)`: ([^\n]+?)\s*$', re.M)


def _split_params(who: str, params: str) -> List[str]:
    parts, depth, current = [], 0, ''
    for char in params:
        if char in '<[(':
            depth += 1
        elif char in '>])':
            depth -= 1
            if depth < 0:
                raise Refusal(f'{who}: unbalanced parameter list')
        if char == ',' and depth == 0:
            parts.append(current)
            current = ''
        else:
            current += char
    if depth != 0:
        raise Refusal(f'{who}: unbalanced parameter list')
    if current.strip():
        parts.append(current)
    return [p.strip() for p in parts]


def _export_args(lang: str, who: str, params: str) -> Tuple[Tuple[str, str], ...]:
    pattern = r'(\w+): (.+)' if lang == 'swift' else r'`(\w+)`: (.+)'
    args = []
    for part in _split_params(who, params):
        match = re.fullmatch(pattern, part)
        if not match:
            raise Refusal(f'{who}: unknown parameter shape {part!r}')
        args.append((match.group(1), match.group(2).strip()))
    return tuple(args)


def _call_sites(lang: str, text: str, namespace: str) -> List[Tuple[str, int]]:
    """Every call of an exported scaffolding function: `uniffi_<ns>_fn_<kind>_...(` outside a declaration."""
    prefix = r'UniffiLib\.' if lang == 'kotlin' else r'(?<![\w.])'
    pattern = re.compile(prefix + r'(uniffi_' + re.escape(namespace) + r'_fn_(' + '|'.join(EXPORT_KINDS) + r')_\w+)\(')
    return [(m.group(1), m.start()) for m in pattern.finditer(text)]


def parse_exports(lang: str, text: str, namespace: str) -> List[Export]:
    """Exported wrappers, found from their scaffolding calls: each call must sit in exactly one wrapper whose signature is the
    nearest one above it, and each wrapper calls exactly one scaffolding function. Any other arrangement refuses."""
    sig = _SW_EXPORT_SIG if lang == 'swift' else _KT_EXPORT_SIG
    signatures = list(sig.finditer(text))
    exports: List[Export] = []
    seen: Dict[str, int] = {}
    for symbol, at in _call_sites(lang, text, namespace):
        above = [m for m in signatures if m.start() < at]
        if not above:
            raise Refusal(f'{lang} {symbol}: no wrapper signature above the call')
        match = above[-1]
        close = re.compile(r'^\}[^\n]*\n', re.M).search(text, at)
        if close is None:
            raise Refusal(f'{lang} {symbol}: the wrapper call is not closed')
        span = (match.start(), close.end())
        if lang == 'swift':
            name = match.group(1) or match.group(2)
            params, ret = match.group(3), (match.group(4) or '').strip()
        else:
            name = match.group(1) or match.group(4)
            params = match.group(2) if match.group(1) else match.group(5)
            ret = (match.group(3) or '').strip() if match.group(1) else ''
        who = f'{lang} {symbol}'
        body = text[span[0]:span[1]]
        if len(_call_sites(lang, body, namespace)) != 1:
            raise Refusal(f'{who}: a wrapper must call exactly one scaffolding function')
        if symbol in seen:
            raise Refusal(f'{who}: called from more than one wrapper')
        seen[symbol] = at
        exports.append(Export(lang, symbol, name, _export_args(lang, who, params), ret, span))
    return exports


def check_export_checksums(lang: str, text: str, namespace: str, exports: Sequence[Export], callback_methods: int) -> None:
    """The call-site scan is cross-checked against UniFFI's own list: every `uniffi_<ns>_checksum_<item>` symbol must belong
    to an export found as `uniffi_<ns>_fn_<item>`, and every found export must have its checksum. The only other checksums
    are callback-interface methods, which have no scaffolding call: exactly one `method_` checksum per callback method."""
    sums = set(re.findall(r'\buniffi_' + re.escape(namespace) + r'_checksum_(\w+)', text))
    prefix = f'uniffi_{namespace}_fn_'
    found = {e.symbol[len(prefix):] for e in exports}
    without_checksum = sorted(found - sums)
    extra = sorted(sums - found)
    if without_checksum or len(extra) != callback_methods or any(not s.startswith('method_') for s in extra):
        raise Refusal(f'{lang}: checksum symbols and exports differ: exports without a checksum {without_checksum}, '
                      f'checksums without a found export {extra} ({callback_methods} callback methods account for '
                      f'method_ checksums)')


def parse_records(lang: str, text: str) -> List[Record]:
    """Generated records that have a RustBuffer converter, with the converter's span (where field-level treatments go)."""
    records: List[Record] = []
    head = _SW_RECORD if lang == 'swift' else _KT_RECORD
    for match in head.finditer(text):
        name = match.group(1)
        if lang == 'swift':
            converter = re.search(r'^public struct FfiConverterType' + re.escape(name) + r': FfiConverterRustBuffer \{\n', text, re.M)
            end = text.find('\n    // Default memberwise initializers', match.end())
            if converter is None or name.startswith('FfiConverter'):
                continue
            if end < 0:
                raise Refusal(f'swift record {name}: unknown declaration shape')
            fields = tuple((f.group(1), f.group(2).strip()) for f in _SW_RECORD_FIELD.finditer(text, match.end(), end))
        else:
            converter = re.search(r'^public object FfiConverterType' + re.escape(name) + r': FfiConverterRustBuffer<'
                                  + re.escape(name) + r'> \{\n', text, re.M)
            end = text.find('\n)', match.end())
            if converter is None or end < 0:
                raise Refusal(f'kotlin record {name}: unknown declaration shape')
            fields = tuple((f.group(1), f.group(2).strip()) for f in _KT_RECORD_FIELD.finditer(text, match.end(), end))
        close = text.find('\n}\n', converter.end())
        if close < 0:
            raise Refusal(f'{lang} record {name}: the converter is not closed')
        records.append(Record(lang, name, fields, (converter.start(), close + 3)))
    return records


def _tokens(type_text: str) -> List[str]:
    return re.findall(r'[A-Za-z_][\w.]*', type_text)


def byte_records(records: Sequence[Record], byte_types: Sequence[str]) -> Dict[str, Record]:
    """Records that carry bytes, directly or through another record (fixpoint)."""
    carrying: Dict[str, Record] = {}
    changed = True
    while changed:
        changed = False
        for record in records:
            if record.name not in carrying and any(t in byte_types or t in carrying for _, ty in record.fields for t in _tokens(ty)):
                carrying[record.name] = record
                changed = True
    return carrying


def _carries(type_text: str, byte_types: Sequence[str], carrying: Dict[str, Record]) -> bool:
    return any(t in byte_types or t in carrying for t in _tokens(type_text))


EXPORT_RULE_KINDS = ('secret_return', 'secret_arg', 'secret_field')


NAMED_RULE_KINDS = ('secret_arg', 'secret_field')


def name_pattern(template: str, name: str) -> 're.Pattern[str]':
    """A policy name pattern with its `{name}` placeholder replaced by the escaped argument or field name."""
    return re.compile(template.replace('{name}', re.escape(name)))


def _name_rules(spec: Any, lang: str, require: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    """policy.exports.names.<lang> = {secret_arg|secret_field: {raw, final}}, exactly for the kinds that require a
    treatment. Each pattern holds `{name}`: a region treats a secret name only if its raw matches the raw pattern and its
    final matches the final pattern for that name."""
    want = {k for k in NAMED_RULE_KINDS if require[k]}
    if not isinstance(spec, dict) or set(spec) != want:
        raise Refusal(f'policy.exports.names.{lang} must have exactly {sorted(want)} (the kinds with required treatments)')
    rules: Dict[str, Dict[str, str]] = {}
    for kind, pair in spec.items():
        if not isinstance(pair, dict) or set(pair) != {'raw', 'final'}:
            raise Refusal(f'policy.exports.names.{lang}.{kind} must have exactly raw and final')
        for part, template in pair.items():
            if not isinstance(template, str) or template.count('{name}') != 1:
                raise Refusal(f'policy.exports.names.{lang}.{kind}.{part} must be a pattern holding {{name}} once')
            try:
                name_pattern(template, 'x')
            except re.error as exc:
                raise Refusal(f'policy.exports.names.{lang}.{kind}.{part} is not a valid pattern: {exc}') from exc
        rules[kind] = {'raw': pair['raw'], 'final': pair['final']}
    return rules


def export_rules(policy: Dict[str, Any], lang: str) -> Optional[Dict[str, Any]]:
    """policy.exports = {byte_types: {lang: [type]}, require: {lang: {secret_return|secret_arg|secret_field: [treatment]}},
    names: {lang: {secret_arg|secret_field: {raw, final}}}}."""
    spec = policy.get('exports')
    if spec is None:
        return None
    if (not isinstance(spec, dict) or set(spec) != {'byte_types', 'require', 'names'}
            or any(not isinstance(spec[k], dict) or set(spec[k]) != set(LANGUAGES) for k in ('byte_types', 'require', 'names'))):
        raise Refusal('policy.exports must have exactly byte_types, require and names, each keyed by every language')
    types, require = spec['byte_types'][lang], spec['require'][lang]
    if not isinstance(types, list) or not types or any(not isinstance(t, str) or not t for t in types):
        raise Refusal(f'policy.exports.byte_types.{lang} must be a non-empty list of type names')
    if not isinstance(require, dict) or set(require) != set(EXPORT_RULE_KINDS):
        raise Refusal(f'policy.exports.require.{lang} must have exactly {list(EXPORT_RULE_KINDS)}')
    for kind, tags in require.items():
        if not isinstance(tags, list) or any(t not in policy['treatments'] for t in tags) or len(set(tags)) != len(tags):
            raise Refusal(f'policy.exports.require.{lang}.{kind} must list registered treatments, each once')
        if any(policy['treatments'][t]['language'] != lang or policy['treatments'][t]['scope'] != 'global' for t in tags):
            raise Refusal(f'policy.exports.require.{lang}.{kind}: export treatments are global-scope treatments of {lang}')
    return {'byte_types': list(types), 'require': {k: list(v) for k, v in require.items()},
            'names': _name_rules(spec['names'][lang], lang, require)}


_EXPORT_ENTRY = {'symbol', 'name', 'args', 'ret', 'secret_args', 'public_args', 'secret_return', 'treatments'}
_RECORD_ENTRY = {'name', 'fields', 'secret_fields', 'public_fields', 'treatments'}


def _exact(lang: str, what: str, got: Dict[str, Dict[str, Any]], want: Dict[str, Dict[str, Any]], parts: Sequence[str]) -> None:
    added, removed = sorted(set(got) - set(want)), sorted(set(want) - set(got))
    if added or removed:
        raise Refusal(f'{lang} {what} inventory differs: new in generated text {added}, missing from generated text {removed}')
    for key in sorted(got):
        for part in parts:
            if got[key][part] != want[key][part]:
                raise Refusal(f'{lang} {what} {key}: {part} is {got[key][part]!r}, inventory says {want[key][part]!r}')


def _index(lang: str, what: str, entries: Any, keys: set, key: str) -> Dict[str, Dict[str, Any]]:
    if not isinstance(entries, list):
        raise Refusal(f'inventory {what}.{lang} must be a list')
    result: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != keys:
            raise Refusal(f'inventory {what}.{lang} entries must have exactly {sorted(keys)}')
        if entry[key] in result:
            raise Refusal(f'duplicate inventory entry {what}.{lang} {entry[key]}')
        result[entry[key]] = entry
    return result


def _placed(region: Dict[str, Any], text: str, span: Tuple[int, int], marker: Optional[str]) -> bool:
    """Whether the region's raw (or final) text lies inside `span`; a region found nowhere refuses as drift."""
    for part in (region['raw'], region['final'] if not marker else strip_observer(region['final'], marker), region['final']):
        at = text.find(part)
        if at >= 0:
            return span[0] <= at and at + len(part) <= span[1]
    raise Refusal(f'region {region["id"]}: template changed, duplicated, drifted or partially applied')


def check_exports(lang: str, text: str, policy: Dict[str, Any], inventory: Dict[str, Any], output: str) -> None:
    """Every exported wrapper and every record is listed exactly; every byte-carrying argument, return and field is
    classified secret or public; a secret one carries each treatment the policy requires for its kind, through regions that
    lie inside that wrapper or that record's converter; and every region of an export treatment is named exactly once."""
    rules = export_rules(policy, lang)
    if rules is None:
        if 'exports' in inventory or 'records' in inventory:
            raise Refusal('the inventory lists exports or records but the policy has no exports rules')
        return
    for part in ('exports', 'records'):
        if not isinstance(inventory.get(part), dict) or set(inventory[part]) != set(LANGUAGES):
            raise Refusal(f'inventory {part} must be keyed by every language')
    namespace = profile_of(policy).namespace
    exports = parse_exports(lang, text, namespace)
    records = parse_records(lang, text)
    want_exports = _index(lang, 'exports', inventory['exports'][lang], _EXPORT_ENTRY, 'symbol')
    want_records = _index(lang, 'records', inventory['records'][lang], _RECORD_ENTRY, 'name')
    got_exports = {e.symbol: e.entry() for e in exports}
    if len(got_exports) != len(exports):
        raise Refusal(f'{lang}: an exported symbol appears twice')
    got_records = {r.name: r.entry() for r in records}
    if len(got_records) != len(records):
        raise Refusal(f'{lang}: a record appears twice')
    _exact(lang, 'export', got_exports, want_exports, ('name', 'args', 'ret'))
    _exact(lang, 'record', got_records, want_records, ('fields',))
    check_export_checksums(lang, text, namespace, exports, len(parse_callbacks(lang, text, policy)))
    types = rules['byte_types']
    carrying = byte_records(records, types)
    regions = {r['id']: r for r in policy.get('regions', [])
               if r['language'] == lang and output in applicable_outputs(r, policy['outputs'])}
    marker = policy.get('observer', {}).get('marker')
    export_tags = {t for tags in rules['require'].values() for t in tags}
    named: Dict[str, int] = {}

    def treated(who: str, entry: Dict[str, Any], span: Tuple[int, int], required: Sequence[str]) -> None:
        treatments = entry['treatments']
        if not isinstance(treatments, dict):
            raise Refusal(f'{who}: treatments must map a treatment to its region ids')
        missing = [t for t in required if t not in treatments]
        if missing:
            raise Refusal(f'{who}: secret item without the required treatments {missing}')
        for tag, ids in treatments.items():
            if tag not in export_tags or not isinstance(ids, list) or not ids:
                raise Refusal(f'{who}: {tag} is not an export treatment with region ids')
            for region_id in ids:
                region = regions.get(region_id)
                if region is None or region['treatment'] != tag:
                    raise Refusal(f'{who}: {tag} names {region_id}, which is not a region of that treatment')
                if not _placed(region, text, span, marker):
                    raise Refusal(f'{who}: region {region_id} does not lie inside this item')
                named[region_id] = named.get(region_id, 0) + 1

    def bound(who: str, entry: Dict[str, Any], kind: str, label: str, secret_names: Sequence[str]) -> None:
        """Each secret name has, for every treatment its kind requires, its own region: one whose raw lowers or reads that
        name and whose final hands that name to the treatment. A region of another name of the same item does not count."""
        if not rules['require'][kind]:
            return
        for name in secret_names:
            raw_pat = name_pattern(rules['names'][kind]['raw'], name)
            final_pat = name_pattern(rules['names'][kind]['final'], name)
            for tag in rules['require'][kind]:
                ids = entry['treatments'].get(tag, [])
                if not any(raw_pat.search(regions[rid]['raw'])
                           and final_pat.search(strip_observer(regions[rid]['final'], marker) if marker else regions[rid]['final'])
                           for rid in ids):
                    raise Refusal(f'{who}: secret {label} {name} has no {tag} region whose raw takes {name} and whose final '
                                  f'hands {name} to the treatment')

    for record in records:
        entry = want_records[record.name]
        who = f'{lang} record {record.name}'
        names = [f for f, _ in record.fields]
        secret, public = entry['secret_fields'], entry['public_fields']
        byte_fields = [f for f, ty in record.fields if _carries(ty, types, carrying)]
        if (not isinstance(secret, list) or not isinstance(public, list) or set(secret) & set(public)
                or sorted(secret + public) != sorted(byte_fields) or any(n not in names for n in secret + public)):
            raise Refusal(f'{who}: every byte-carrying field {byte_fields} must be listed once, secret or public')
        treated(who, entry, record.span, rules['require']['secret_field'] if secret else [])
        bound(who, entry, 'secret_field', 'field', secret)
    secret_records = {name for name, entry in want_records.items() if entry['secret_fields']}
    for export in exports:
        entry = want_exports[export.symbol]
        who = f'{lang} export {export.symbol}'
        secret, public = entry['secret_args'], entry['public_args']
        byte_args = [n for n, ty in export.args if _carries(ty, types, carrying)]
        if (not isinstance(secret, list) or not isinstance(public, list) or set(secret) & set(public)
                or sorted(secret + public) != sorted(byte_args)):
            raise Refusal(f'{who}: every byte-carrying argument {byte_args} must be listed once, secret or public')
        for name, ty in export.args:
            if set(_tokens(ty)) & secret_records and name not in secret:
                raise Refusal(f'{who}: argument {name} carries a record with secret fields and must be secret')
        returns = _carries(export.ret, types, carrying)
        if not isinstance(entry['secret_return'], bool) or (entry['secret_return'] and not returns):
            raise Refusal(f'{who}: secret_return must be a boolean, and true only for a byte-carrying return')
        if set(_tokens(export.ret)) & secret_records and not entry['secret_return']:
            raise Refusal(f'{who}: the return carries a record with secret fields and must be secret')
        required = (rules['require']['secret_return'] if entry['secret_return'] else []) + (
            rules['require']['secret_arg'] if secret else [])
        treated(who, entry, export.span, required)
        bound(who, entry, 'secret_arg', 'argument', secret)
    stray = sorted(rid for rid, r in regions.items() if r['treatment'] in export_tags and named.get(rid) != 1)
    if stray:
        raise Refusal(f'{lang}: export-treatment regions not named by exactly one inventory item: {stray}')


def treated_exports(policy: Dict[str, Any], inventory: Dict[str, Any], output: str) -> List[str]:
    """Scaffolding symbols of the exports that carry an export treatment on `output`, sorted: what a cleanup check program
    must show fired."""
    if output not in policy['outputs']:
        raise Refusal(f'unknown output {output}')
    lang = policy['outputs'][output]['language']
    if export_rules(policy, lang) is None:
        return []
    applies = {r['id'] for r in policy.get('regions', []) if output in applicable_outputs(r, policy['outputs'])}
    return sorted(e['symbol'] for e in inventory['exports'][lang]
                  if any(set(ids) & applies for ids in e['treatments'].values()))


# --------------------------------------------------------------------------------- transform

@dataclass
class _Instance:
    region_id: str
    span: Optional[Tuple[int, int]]
    anchor: str
    raw: str
    final: str


def _validate_region(region: Dict[str, Any], policy: Dict[str, Any]) -> None:
    for part in ('id', 'language', 'scope', 'treatment', 'raw', 'final'):
        if part not in region:
            raise Refusal(f'region is missing {part}')
    if region['scope'] not in ('global', 'callback', 'arg') or region['language'] not in LANGUAGES:
        raise Refusal(f'region {region["id"]}: bad scope or language')
    raw, final = region['raw'], region['final']
    if not raw or raw == final or raw in final or final in raw:
        raise Refusal(f'region {region["id"]}: raw and final must differ and neither may contain the other; add context')
    anchor = region.get('anchor')
    if anchor is not None and (anchor not in raw or anchor not in final):
        raise Refusal(f'region {region["id"]}: anchor must occur in both raw and final')
    _check_repeats(region)
    _check_allow_empty(region)
    _check_observer_lines(region, policy)


_REPEAT_TOKEN = re.compile(r'<<(/?)each-(\w+)>>')
_REPEAT_BLOCK = re.compile(r'<<each-(buffer|target|handle)>>(.*?)<</each-\1>>', re.S)
REPEAT_KINDS = ('buffer', 'target', 'handle')


def _check_repeats(region: Dict[str, Any]) -> None:
    """<<each-buffer>>..<</each-buffer>> and <<each-target>>..<</each-target>> exist only in callback-scoped regions:
    balanced, not nested, known names, none in the anchor, and <<arg>> only inside one."""
    who = f'region {region["id"]}'
    for part in ('anchor', 'raw', 'final'):
        text = region.get(part, '')
        depth, name = 0, ''
        for token in _REPEAT_TOKEN.finditer(text):
            closing, kind = token.group(1) == '/', token.group(2)
            if kind not in REPEAT_KINDS:
                raise Refusal(f'{who}: unknown repeat placeholder in {part}')
            if closing != (depth == 1) or (closing and kind != name):
                raise Refusal(f'{who}: repeat placeholders in {part} are unbalanced, nested or mismatched')
            depth, name = (0, '') if closing else (1, kind)
            if region['scope'] != 'callback' or part == 'anchor':
                raise Refusal(f'{who}: repeat placeholders are allowed only in callback-scoped raw and final')
        if depth:
            raise Refusal(f'{who}: repeat placeholder in {part} is not closed')
        if region['scope'] == 'callback' and '<<arg>>' in _REPEAT_BLOCK.sub('', text):
            raise Refusal(f'{who}: <<arg>> outside a repeat in a callback-scoped region ({part})')
        # <<type>> is the converter type of the argument <<arg>> names: it exists only where an argument does.
        outside = _REPEAT_BLOCK.sub('', text) if region['scope'] == 'callback' else text
        if '<<type>>' in outside and region['scope'] != 'arg':
            raise Refusal(f'{who}: <<type>> only inside a repeat of a callback-scoped region or in an arg-scoped region ({part})')


def _check_allow_empty(region: Dict[str, Any]) -> None:
    """`allow_empty` lists the repeat groups that may expand to nothing (a callback without buffers, or without handles). Every
    other empty group still refuses, so a typo in an inventory cannot silently drop a slot."""
    allowed = region.get('allow_empty')
    if allowed is None:
        return
    if (not isinstance(allowed, list) or any(not isinstance(a, str) or a not in REPEAT_KINDS for a in allowed)
            or len(set(allowed)) != len(allowed) or region['scope'] != 'callback'):
        raise Refusal(f'region {region["id"]}: allow_empty must be a list of distinct groups from {list(REPEAT_KINDS)} on a callback-scoped region')


def _type_of(who: str, types: Dict[str, str], item: str) -> str:
    if item not in types:
        raise Refusal(f'{who}: <<type>> of {item}: it is not lifted through a FfiConverterType* in this callback')
    return types[item]


def _expand_repeats(text: str, who: str, names: Dict[str, Sequence[str]], types: Dict[str, str],
                    allow_empty: Sequence[str] = ()) -> str:
    def expand(match: 're.Match[str]') -> str:
        items = names[match.group(1)]
        if not items:
            if match.group(1) in allow_empty:
                return ''
            raise Refusal(f'{who}: <<each-{match.group(1)}>> expands to nothing (empty)')
        return ''.join(match.group(2).replace('<<arg>>', item).replace(
            '<<type>>', _type_of(who, types, item) if '<<type>>' in match.group(2) else '') for item in items)
    return _REPEAT_BLOCK.sub(expand, text)


def _instances(region: Dict[str, Any], callbacks: Sequence[Callback], inventory: Dict[str, Any], marker: Optional[str],
               observer: bool, source: str) -> List[_Instance]:
    final = region['final'] if observer or not marker else strip_observer(region['final'], marker)
    scope, treatment, lang = region['scope'], region['treatment'], region['language']
    if scope == 'global':
        return [_Instance(region['id'], None, region.get('anchor', ''), region['raw'], final)]
    by_key = {(c.trait, c.method): c for c in callbacks}
    found: List[_Instance] = []
    for entry in inventory.get(lang, []):
        if treatment not in entry['treatments']:
            continue
        callback = by_key.get(_key(entry))
        if callback is None:
            raise Refusal(f'region {region["id"]}: inventory names {entry["trait"]}.{entry["method"]}, absent from the text')
        targets = entry['treatments'][treatment] if scope == 'arg' else [None]
        names = {'buffer': [n for n, t in callback.args if SECRET_BUFFER in t], 'target': entry['treatments'][treatment],
                 'handle': entry_handles(lang, entry)}
        types = handle_types(lang, source[callback.span[0]:callback.span[1]], callback.args)
        for target in targets:
            def fill(text: str, entry: Dict[str, Any] = entry, target: Optional[str] = target,
                     names: Dict[str, Sequence[str]] = names, types: Dict[str, str] = types) -> str:
                who = f'region {region["id"]} on {entry["trait"]}.{entry["method"]}'
                text = _expand_repeats(text, who, names, types, region.get('allow_empty', ()))
                text = text.replace('<<trait>>', entry['trait']).replace('<<method>>', entry['method'])
                if target is not None:
                    text = text.replace('<<type>>', _type_of(who, types, target) if '<<type>>' in text else '').replace('<<arg>>', target)
                return text
            found.append(_Instance(region['id'], callback.span, fill(region.get('anchor', '')), fill(region['raw']), fill(final)))
    if not found:
        raise Refusal(f'region {region["id"]}: no inventory entry carries treatment {treatment}')
    return found


def _scoped(text: str, instance: _Instance) -> str:
    return text if instance.span is None else text[instance.span[0]:instance.span[1]]


def transform(text: str, policy: Dict[str, Any], output: str, inventory: Dict[str, Any], observer: bool = False) -> str:
    lang = policy['outputs'][output]['language']
    marker = policy.get('observer', {}).get('marker')
    regions = [r for r in policy.get('regions', []) if r['language'] == lang and output in r.get('outputs', [output])]
    for region in regions:
        _validate_region(region, policy)
    callbacks = parse_callbacks(lang, text, policy)
    instances: List[_Instance] = []
    for region in regions:
        instances.extend(_instances(region, callbacks, inventory, marker, observer, text))
    states = set()
    for instance in instances:
        scope = _scoped(text, instance)
        raw_n, final_n = scope.count(instance.raw), scope.count(instance.final)
        if instance.anchor and scope.count(instance.anchor) != 1:
            raise Refusal(f'region {instance.region_id}: anchor cardinality is {scope.count(instance.anchor)}, expected 1')
        if raw_n == 1 and final_n == 0:
            states.add('raw')
        elif final_n == 1 and raw_n == 0:
            states.add('final')
        else:
            raise Refusal(f'region {instance.region_id}: template changed, duplicated, drifted or partially applied')
    if len(states) > 1:
        raise Refusal('regions are in mixed states (partially applied)')
    if not instances or states == {'final'}:
        result = text
    else:
        result = text
        # Callback-scoped replacements first: all instances of one span together (the window grows as they
        # apply), spans taken from the end of the file so earlier spans stay valid.
        spans: List[Tuple[int, int]] = sorted({sp for sp in (i.span for i in instances) if sp is not None}, reverse=True)
        for start, end in spans:
            window = result[start:end]
            for instance in (i for i in instances if i.span == (start, end)):
                window = window.replace(instance.raw, instance.final, 1)
            result = result[:start] + window + result[end:]
        for instance in (i for i in instances if i.span is None):
            result = result.replace(instance.raw, instance.final, 1)
    if result != text:
        after = parse_callbacks(lang, result, policy)
        if [c.entry() for c in after] != [c.entry() for c in callbacks]:
            raise Refusal('the callback inventory changed during the transform')
        if transform(result, policy, output, inventory, observer) != result:
            raise Refusal('the transform is not idempotent on its own output')
    return result


# ------------------------------------------------------------------------------ reviewed diff

def _lines(text: str) -> List[str]:
    return (text if text.endswith('\n') or not text else text + '\n').splitlines(keepends=True)


def _range(start: int, length: int) -> str:
    """A unified-diff range, spelled exactly as difflib.unified_diff spells it."""
    beginning = start + 1
    if length == 1:
        return f'{beginning}'
    if not length:
        beginning -= 1
    return f'{beginning},{length}'


def make_diff(raw: str, final: str) -> str:
    """The unified diff (3 lines of context, headers `a` and `b`) of raw -> final, in difflib's format but with the matcher's
    automatic junk heuristic switched off: with it on, lines that are frequent anywhere in a large file are skipped as
    anchors, so the same edit could be attributed differently in two generations that differ only far away (two flavours
    of one binding), and a reviewed diff would depend on unrelated text."""
    a, b = _lines(raw), _lines(final)
    out: List[str] = []
    for group in difflib.SequenceMatcher(None, a, b, autojunk=False).get_grouped_opcodes(3):
        if not out:
            out += ['--- a\n', '+++ b\n']
        first, last = group[0], group[-1]
        out.append(f'@@ -{_range(first[1], last[2] - first[1])} +{_range(first[3], last[4] - first[3])} @@\n')
        for tag, i1, i2, j1, j2 in group:
            if tag == 'equal':
                out += [' ' + line for line in a[i1:i2]]
                continue
            out += ['-' + line for line in a[i1:i2]]
            out += ['+' + line for line in b[j1:j2]]
    return ''.join(out)


def _parse_diff(diff: str) -> List[Tuple[int, List[str]]]:
    """(old start line from the @@ header, hunk lines). Header text and line numbers never take part in equality."""
    hunks: List[Tuple[int, List[str]]] = []
    for line in diff.split('\n'):
        header = re.match(r'^@@ -(\d+)', line)
        if header:
            hunks.append((int(header.group(1)), []))
        elif line.startswith('@@'):
            hunks.append((0, []))
        elif hunks and line.startswith((' ', '+', '-')):
            hunks[-1][1].append(line)
    return hunks


def _hunks(diff: str) -> List[List[str]]:
    return [lines for _, lines in _parse_diff(diff)]


def check_diff(raw: str, final: str, reviewed: str) -> None:
    if _hunks(make_diff(raw, final)) != _hunks(reviewed):
        raise Refusal('input -> final diff differs from the checked-in reviewed diff')


def reverse_diff(diff: str) -> str:
    flip = {'+': '-', '-': '+', ' ': ' '}
    return ''.join('@@\n' + ''.join(flip[line[0]] + line[1:] + '\n' for line in hunk) for hunk in _hunks(diff))


def apply_diff(text: str, diff: str) -> str:
    """Apply hunks in order, like patch: the old-block nearest to where the header hint says it should be.

    Generated bindings repeat boilerplate, so a hunk's context may match many places. The hint picks the right one, and
    the offset the previous hunk resolved (`drift`) is carried forward, so a regeneration that moved everything by the
    same number of lines still lands every later hunk on its own block. The caller compares the result with the
    expected final text, so a wrong pick is refused, never published."""
    shift = 0
    drift = 0
    for hint, hunk in _parse_diff(diff):
        old = ''.join(line[1:] + '\n' for line in hunk if line[0] in ' -')
        new = ''.join(line[1:] + '\n' for line in hunk if line[0] in ' +')
        starts: List[int] = []
        index = text.find(old)
        while index >= 0:
            starts.append(index)
            index = text.find(old, index + 1)
        if not starts:
            raise Refusal('a reviewed hunk does not apply')
        if hint:
            expected = hint - 1 + shift + drift
            index = min(starts, key=lambda i: abs(text.count('\n', 0, i) - expected))
            drift = text.count('\n', 0, index) - (hint - 1 + shift)
        else:
            index = starts[0]
        text = text[:index] + new + text[index + len(old):]
        shift += new.count('\n') - old.count('\n')
    return text


# --------------------------------------------------------------------------- interface gate

_CONTRACT = re.compile(r'^.*(?:checksum_\w+\(\).*!=|contract_version).*$', re.M)


def symbol_pattern(namespace: str) -> str:
    return r'\b(?:uniffi|ffi)_' + re.escape(namespace) + r'_\w+'


def interface_fingerprint(text: str, namespace: str) -> Tuple[List[str], List[str]]:
    """The FFI symbols a binding references and its checksum/contract lines: a cleanup transform must add none."""
    return sorted(set(re.findall(symbol_pattern(namespace), text))), _CONTRACT.findall(text)


def _interface_allowlist(policy: Dict[str, Any], lang: str) -> Dict[str, Dict[str, Any]]:
    """{symbol: {'regions': [ids], 'count': n}} for `lang`. Every entry names the regions that may introduce the symbol and how
    often it appears in the shipping text; `uniffi_<namespace>_fn_*` (callable object functions) is never an allowed addition."""
    namespace = profile_of(policy).namespace
    additions = policy.get('interface_additions', {})
    allowed = additions.get(lang, {}) if isinstance(additions, dict) else None
    if not isinstance(allowed, dict):
        raise Refusal('policy interface_additions is malformed')
    for symbol, spec in allowed.items():
        if (not isinstance(symbol, str) or not re.fullmatch(symbol_pattern(namespace)[2:], symbol)
                or symbol.startswith(f'uniffi_{namespace}_fn_')
                or not isinstance(spec, dict) or set(spec) != {'regions', 'count'}
                or not isinstance(spec['regions'], list) or not spec['regions']
                or any(not isinstance(r, str) for r in spec['regions']) or len(set(spec['regions'])) != len(spec['regions'])
                or isinstance(spec['count'], bool) or not isinstance(spec['count'], int) or spec['count'] < 1):
            raise Refusal('policy interface_additions is malformed')
    return allowed


def _occurrences(text: str, symbol: str) -> int:
    return len(re.findall(r'\b' + re.escape(symbol) + r'\b', text))


def check_interface(raw: str, final: str, policy: Dict[str, Any], lang: str) -> None:
    """A transform may not remove an FFI symbol, touch a checksum or contract line, or add a symbol that the policy has not
    allowlisted for this language. An allowlisted symbol is bound to its regions and a count: the listed regions
    exist for this language and use it, no other region of the language mentions it, and the shipping text uses it exactly `count`
    times (an addition is absent from unmodified generator text, so it is the regions' and nobody else's). It must already be
    declared by the unchanged header; the stub generator and the link step of the harness check that, not this text-level gate."""
    allowed = _interface_allowlist(policy, lang)
    regions = {r['id']: r for r in policy.get('regions', []) if r.get('language') == lang}
    namespace = profile_of(policy).namespace
    symbols_raw, contract_raw = interface_fingerprint(raw, namespace)
    symbols_final, contract_final = interface_fingerprint(final, namespace)
    if (contract_raw != contract_final or set(symbols_raw) - set(symbols_final)
            or set(symbols_final) - set(symbols_raw) - set(allowed)):
        raise Refusal('the transform changed the FFI symbol set or a checksum/contract line')
    for symbol, spec in allowed.items():
        for rid in spec['regions']:
            if rid not in regions or _occurrences(regions[rid].get('final', ''), symbol) < 1:
                raise Refusal(f'interface addition {symbol}: region {rid} does not exist for {lang} or does not use it')
        for rid, region in regions.items():
            if rid not in spec['regions'] and any(_occurrences(region.get(part, ''), symbol) for part in ('anchor', 'raw', 'final')):
                raise Refusal(f'interface addition {symbol}: region {rid} uses it but is not bound to it')
        if _occurrences(final, symbol) != spec['count'] or (final != raw and _occurrences(raw, symbol) != 0):
            raise Refusal(f'interface addition {symbol}: the shipping text uses it {_occurrences(final, symbol)} times '
                          f'(allowed count {spec["count"]}, in the generator text {_occurrences(raw, symbol)})')


# ---------------------------------------------------------------------------- pipeline steps

def _external_covers(policy: Dict[str, Any], output: str) -> List[str]:
    """Names of the external covers the registry declares for this output."""
    return sorted({reference.partition(':')[2] for spec in policy['treatments'].values()
                   for out, value in (spec.get('covered_by') or {}).items() if out == output
                   for reference in (value if isinstance(value, list) else [value])
                   if isinstance(reference, str) and reference.startswith('external:')})


def _gate(text: str, policy: Dict[str, Any], inventory: Dict[str, Any], output: str, policy_path: Path,
          observer: bool) -> Tuple[str, str, Path]:
    lang = policy['outputs'][output]['language']
    scope = active_scope(policy)
    if profile_of(policy).testing_marker_prefix in text:
        raise Refusal('the input already carries a testing-generation marker')
    if scope is not None and observer:
        raise Refusal('an observer output cannot be combined with a testing scope')
    named = set(scope_keys(policy.get('testing_scope')))
    if named & {_key(entry) for entry in inventory[lang]}:
        raise Refusal('a reviewed test-only item is also in the production inventory')
    compare_inventory(lang, parse_callbacks(lang, text, policy), inventory[lang], policy)
    check_inventory_treatments(policy, inventory)
    if (lang == 'swift' and swift_handles_enabled(policy)) or (lang == 'kotlin' and kotlin_handles_enabled(policy)):
        check_handle_inventory(lang, parse_callbacks(lang, text, policy), text, inventory[lang])
    check_secret_order(lang, inventory[lang])
    check_ratchet(policy, inventory)
    check_exports(lang, text, policy, inventory, output)
    covers = profile_of(policy).external_covers
    for name in _external_covers(policy, output):
        if name not in covers:
            raise Refusal(f'external cover {name} is not declared in the profile')
        check_external_cover(name, covers[name], lang, text, parse_callbacks(lang, text, policy), inventory)
    shipping = transform(text, policy, output, inventory, observer=False)
    result = transform(text, policy, output, inventory, observer=observer)
    marker = policy.get('observer', {}).get('marker')
    if observer and marker and strip_observer(result, marker) != shipping:
        raise Refusal('the observer output does not strip to the shipping output')
    if scope is not None:
        check_scope_untouched(lang, text, shipping, scope)
        result = (result if result.endswith('\n') else result + '\n') + scope['marker'] + '\n'
    check_interface(text, shipping, policy, lang)
    if lang == 'swift' and swift_ownership_enabled(policy):
        check_swift_pending_ownership(shipping, parse_callbacks(lang, shipping, policy))
    if lang == 'swift' and swift_handles_enabled(policy):
        check_swift_handle_ownership(shipping, parse_callbacks(lang, shipping, policy), inventory['swift'])
    if lang == 'kotlin' and kotlin_ownership_enabled(policy):
        check_kotlin_pending_ownership(shipping, parse_callbacks(lang, shipping, policy), inventory['kotlin'], kotlin_handles_enabled(policy))
    reviewed_path = policy_path.parent / policy['outputs'][output]['reviewed_diff']
    reviewed = read_text(reviewed_path, 'reviewed diff')
    before = text
    if shipping == text and _hunks(reviewed):
        # Already-final input: the reviewed diff must reverse-apply to the raw text it was made from.
        before = apply_diff(text, reverse_diff(reviewed))
        if transform(before, policy, output, inventory) != shipping:
            raise Refusal('the reviewed diff does not lead back to this final text')
    check_diff(before, shipping, reviewed)
    if apply_diff(before, reviewed) != shipping:
        raise Refusal('the reviewed diff does not reproduce final')
    return shipping, result, reviewed_path


def _rel(path: Path, base: Path) -> str:
    return os.path.relpath(path, base)


_PRESTEPS: Dict[Tuple[str, str], ModuleType] = {}


def prestep_files(policy: Dict[str, Any], policy_path: Path, lang: str) -> Optional[Dict[str, str]]:
    """{file name: sha256} of the raw -> input prestep of `lang` (its module first, then its inputs), or None without one."""
    step = profile_of(policy).raw_relation.get(lang)
    if step is None:
        return None
    base = policy_path.parent
    result: Dict[str, str] = {}
    for name in [step['module'], *step['inputs']]:
        require_regular(base / name, f'prestep file {name}')
        result[name] = sha256_file(base / name)
    return result


def _prestep_module(policy: Dict[str, Any], policy_path: Path, lang: str) -> ModuleType:
    step = profile_of(policy).raw_relation[lang]
    path = policy_path.parent / step['module']
    require_regular(path, f'prestep module {step["module"]}')
    key = (str(path.resolve()), sha256_file(path))
    if key not in _PRESTEPS:
        spec = importlib.util.spec_from_file_location(f'ffi_cleanup_prestep_{lang}', path)
        if spec is None or spec.loader is None:
            raise Refusal(f'prestep module {step["module"]} cannot be loaded')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if not callable(getattr(module, 'transform', None)):
            raise Refusal(f'prestep module {step["module"]} has no transform(text) function')
        _PRESTEPS[key] = module
    return _PRESTEPS[key]


def check_raw_relation(lang: str, raw: str, text: str, policy: Dict[str, Any], policy_path: Path) -> None:
    """The transform input must be what the build produced from the raw generator output and nothing else: the raw text
    itself, or, when the profile names a prestep for the language, exactly what the prestep's transform(raw) returns (so a
    skipped or no-op prestep, or an edit between the steps, cannot pass)."""
    step = profile_of(policy).raw_relation.get(lang)
    if step is None:
        if raw != text:
            raise Refusal(f'the {lang} input is not the raw generator output')
        return
    try:
        expected = _prestep_module(policy, policy_path, lang).transform(raw)
    except ValueError as error:
        raise Refusal(f'prestep {step["module"]} refuses the raw {lang}: {error}') from error
    if expected != text:
        raise Refusal(f'the {lang} input is not what prestep {step["module"]} makes of the raw generator output')


def _publish(items: Sequence[Tuple[Path, bytes]]) -> None:
    """Stage every file next to its destination, drop the old receipt (the last item) so a half-published pair can never
    verify, then rename in order. A failure removes the staged files and leaves no receipt."""
    staged: List[Tuple[Path, Path]] = [(path.with_name(path.name + '.partial'), path) for path, _ in items]
    try:
        for (temporary, _), (_, data) in zip(staged, items):
            temporary.write_bytes(data)
        try:
            items[-1][0].unlink()
        except FileNotFoundError:
            pass
        for temporary, path in staged:
            os.replace(temporary, path)
    except OSError as error:
        raise Refusal(f'cannot publish the final file and receipt: {error.strerror}') from error
    finally:
        for temporary, _ in staged:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def run_transform(policy_path: Path, inventory_path: Path, repo: Path, output: str, input_path: Path, final_path: Path,
                  receipt_path: Path, raw_path: Optional[Path] = None, observer: bool = False, features: Sequence[str] = ()) -> None:
    base_policy = load_policy(policy_path)
    policy = activate_testing_scope(base_policy, features)
    inventory = load_inventory(inventory_path)
    if output not in policy['outputs']:
        raise Refusal(f'unknown output {output}')
    if observer and not final_path.parent.name.startswith('observer'):
        raise Refusal('observer output directory must be named observer*; the pipeline never ships it')
    check_pins(repo, policy)
    testing = active_scope(policy) is not None
    if testing:
        check_testing_scope_source(repo, policy[ACTIVE_SCOPE_KEY], profile_of(policy).testing_feature)
    lang = policy['outputs'][output]['language']
    input_bytes = read_bytes(input_path, 'input')
    text = decode(input_bytes, 'input')
    raw_bytes = read_bytes(raw_path, 'raw input') if raw_path is not None else None
    if raw_bytes is not None:
        check_raw_relation(lang, decode(raw_bytes, 'raw input'), text, policy, policy_path)
    _, result, reviewed_path = _gate(text, policy, inventory, output, policy_path, observer)
    final_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    final_bytes = result.encode('utf-8')
    receipt = {
        'tool': TOOL, 'engine_sha256': sha256_file(ENGINE), 'prestep': prestep_files(policy, policy_path, lang),
        'status': 'PASS', 'output': output, 'observer': observer, 'language': lang,
        'input_path': _rel(input_path, receipt_path.parent), 'final_path': _rel(final_path, receipt_path.parent),
        'raw_path': _rel(raw_path, receipt_path.parent) if raw_path else None,
        'input_sha256': sha256_bytes(input_bytes), 'final_sha256': sha256_bytes(final_bytes),
        'raw_sha256': sha256_bytes(raw_bytes) if raw_bytes is not None else None,
        'policy_sha256': sha256_file(policy_path), 'inventory_sha256': sha256_file(inventory_path),
        'reviewed_diff_sha256': sha256_file(reviewed_path), 'pins': policy['pins'],
        'totals': {lang: totals(parse_callbacks(lang, text, policy))},
        'host_features': list(features), 'testing': testing, 'installable': not testing,
        'testing_scope': [{'trait': t, 'method': m} for t, m in scope_keys(policy.get(ACTIVE_SCOPE_KEY))],
    }
    _publish([(final_path, final_bytes), (receipt_path, (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode())])


def verify_receipt(receipt_path: Path, policy_path: Path, inventory_path: Path, repo: Path, expect_output: str,
                   shipped: Optional[Path] = None, allow_testing: bool = False) -> None:
    """Re-derive everything. `expect_output` is the slot the receipt must belong to; `shipped`, when given, is the file
    the build ships and must equal the receipt's final byte for byte."""
    receipt = load_json(receipt_path, 'receipt')
    policy = load_policy(policy_path)
    inventory = load_inventory(inventory_path)
    if not isinstance(receipt, dict) or receipt.get('tool') != TOOL or receipt.get('engine_sha256') != sha256_file(ENGINE):
        raise Refusal('receipt was not written by this engine (tool or engine hash differs)')
    if receipt.get('status') != 'PASS' or receipt.get('observer') is not False:
        raise Refusal('receipt is not a PASS receipt of a shipping build')
    testing = receipt.get('testing', False)
    if testing is not False and testing is not True:
        raise Refusal('receipt testing flag is malformed')
    features = receipt.get('host_features', [])
    if not isinstance(features, list) or (profile_of(policy).testing_feature in features) != testing:
        raise Refusal('receipt host features and testing flag disagree')
    if testing and receipt.get('installable') is not False:
        raise Refusal('a testing receipt must record installable:false')
    if testing and not allow_testing:
        raise Refusal('receipt is a testing generation (installable:false); it is not accepted as a shipping receipt')
    policy = activate_testing_scope(policy, features)
    output = receipt.get('output')
    if output not in policy['outputs'] or output != expect_output:
        raise Refusal(f'receipt belongs to {output!r}, expected {expect_output!r}')
    check_pins(repo, policy)  # before any generated text is read
    if testing:
        check_testing_scope_source(repo, policy[ACTIVE_SCOPE_KEY], profile_of(policy).testing_feature)
    reviewed_path = policy_path.parent / policy['outputs'][output]['reviewed_diff']
    for key, path in (('policy_sha256', policy_path), ('inventory_sha256', inventory_path), ('reviewed_diff_sha256', reviewed_path)):
        require_regular(path, key)
        if receipt.get(key) != sha256_file(path):
            raise Refusal(f'{key} differs: the receipt belongs to a different policy, inventory or reviewed diff')
    if receipt.get('prestep') != prestep_files(policy, policy_path, policy['outputs'][output]['language']):
        raise Refusal('prestep differs: the receipt belongs to a different raw -> input step')
    base = receipt_path.parent
    input_bytes = read_bytes(base / receipt['input_path'], 'input')
    final_bytes = read_bytes(base / receipt['final_path'], 'final')
    if sha256_bytes(input_bytes) != receipt['input_sha256'] or sha256_bytes(final_bytes) != receipt['final_sha256']:
        raise Refusal('input or final file differs from the receipt')
    if not receipt.get('raw_path'):
        raise Refusal('the receipt records no raw generator output: the raw -> input step cannot be verified')
    raw_bytes = read_bytes(base / receipt['raw_path'], 'raw input')
    if sha256_bytes(raw_bytes) != receipt['raw_sha256']:
        raise Refusal('raw input differs from the receipt')
    text, final = decode(input_bytes, 'input'), decode(final_bytes, 'final')
    check_raw_relation(policy['outputs'][output]['language'], decode(raw_bytes, 'raw input'), text, policy, policy_path)
    _, shipping, _ = _gate(text, policy, inventory, output, policy_path, False)
    if shipping != final:
        raise Refusal('final is not transform(input): the receipt was not produced by this engine and policy')
    if shipped is not None and read_bytes(shipped, 'shipped file') != final_bytes:
        raise Refusal('the shipped file differs from the receipt final')


# ------------------------------------------------------------------------------------- CLI

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('pins', 'inventory', 'transform', 'verify', 'treated-exports', 'diff'):
        p = sub.add_parser(name)
        p.add_argument('--policy', type=Path, required=True)
        if name != 'inventory':
            p.add_argument('--inventory-file', '--inventory', dest='inventory_file', type=Path, required=True)
        if name not in ('inventory', 'treated-exports', 'diff'):
            p.add_argument('--repo', type=Path, required=True, help='repository root the policy paths are relative to')
        if name == 'treated-exports':
            p.add_argument('--output', required=True)
        if name == 'diff':
            p.add_argument('--output', required=True)
            p.add_argument('--input', type=Path, required=True)
        if name == 'inventory':
            p.add_argument('--lang', choices=LANGUAGES, required=True)
            p.add_argument('file', type=Path)
        if name == 'transform':
            p.add_argument('--output', required=True)
            p.add_argument('--input', type=Path, required=True)
            p.add_argument('--final', type=Path, required=True)
            p.add_argument('--receipt', type=Path, required=True)
            p.add_argument('--raw', type=Path)
            p.add_argument('--observer', action='store_true')
            p.add_argument('--host-features', default='', help='cargo features of the host library the bindings were generated from')
        if name == 'verify':
            p.add_argument('--receipt', type=Path, required=True)
            p.add_argument('--expect-output', required=True)
            p.add_argument('--shipped', type=Path)
            p.add_argument('--allow-testing', action='store_true', help='accept a testing-generation receipt (never for shipping)')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> None:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == 'pins':
            check_pins(args.repo, load_policy(args.policy))
        elif args.command == 'inventory':
            policy = load_policy(args.policy)
            print(json.dumps([c.entry() for c in parse_callbacks(args.lang, read_text(args.file, 'input'), policy)], sort_keys=True))
        elif args.command == 'treated-exports':
            print('\n'.join(treated_exports(load_policy(args.policy), load_inventory(args.inventory_file), args.output)))
        elif args.command == 'diff':
            policy, text = load_policy(args.policy), read_text(args.input, 'input')
            if args.output not in policy['outputs']:
                raise Refusal(f'unknown output {args.output!r}')
            sys.stdout.write(make_diff(text, transform(text, policy, args.output, load_inventory(args.inventory_file))))
        elif args.command == 'transform':
            run_transform(args.policy, args.inventory_file, args.repo, args.output, args.input, args.final, args.receipt,
                          args.raw, args.observer, host_features(args.host_features))
        else:
            verify_receipt(args.receipt, args.policy, args.inventory_file, args.repo, args.expect_output, args.shipped, args.allow_testing)
    except Refusal as error:
        raise SystemExit(f'ffi_cleanup: refused: {error}') from error


if __name__ == '__main__':
    main()
