# ffi-cleanup: reviewed native cleanup for UniFFI bindings

`scripts/ffi/ffi_cleanup.py` takes the Swift and Kotlin files that `uniffi-bindgen`
generates and applies a fixed, reviewed set of edits that wipe the native buffers
holding secret bytes after use. The build ships only the edited files, and only after
every check below has passed. If a check fails, the engine writes nothing and the
build stops.

The engine has no cleanup code of its own. Each edit is an exact `raw -> final`
replacement listed in a policy, and each policy has a checked-in diff that a reviewer
has read.

## Layout

```
scripts/ffi/ffi_cleanup.py                  the engine (Python 3, standard library only)
scripts/ffi/ffi-cleanup/policy.schema.json  shape of a policy file
scripts/ffi/ffi-cleanup/latticearc-ffi/     policy, inventory and reviewed diffs of latticearc-ffi
scripts/ffi/ffi-cleanup/observer/           test-only hooks that record each wipe (samples only)
scripts/ffi/tests/                          unit tests and a synthetic UniFFI fixture crate
```

`scripts/ffi/common.sh` runs the engine for every binding flavour that
`generate-bindings.sh`, `build-xcframework.sh` and `build-android.sh` produce. The raw
generator output goes to a `*raw*` directory and the edited output takes the usual
place, with a receipt in `receipts/`.

## Checks

Every check runs before anything is written:

- **pins**: the generator (`uniffi_bindgen`) and the crates that shape its output are
  at the versions and crates.io checksums in the policy, as `Cargo.lock` records them.
  The engine also accepts vendored, patched crates, pinned by tree digest or patch hash.
- **inventory**: every exported function, constructor, method and record, and every
  callback method, is compared one by one with `inventory.json`. Each entry is
  classified as secret or public. A new export, a new field, or a changed signature
  refuses until someone classifies it. Exports are found from their scaffolding
  calls, and that list must equal UniFFI's own: every `uniffi_<namespace>_checksum_*`
  symbol belongs to a found export or, for `method_` checksums, to a callback method.
- **coverage**: each secret argument, secret return and secret record field must carry
  the treatments that `exports.require` names for its language. Each such region
  must sit inside the wrapper it treats. Every secret argument and every secret field
  needs its own region: its raw text must take that name and its final text must hand
  that name to the treatment, as the `exports.names` patterns of the policy say. A
  region for another argument or field of the same item does not count.
- **regions**: all regions of an output are found in their raw form, or all in their
  final form. A mixed or drifted file refuses.
- **gates**: `final == transform(input)`, `transform(final) == final`, the
  `input -> final` diff equals the reviewed diff hunk by hunk, and the FFI symbol set
  and checksum lines are unchanged.
- **receipt**: records the hashes of the input, final, policy, inventory and reviewed
  diff. `verify --shipped` re-derives every check from the files on disk and checks
  the shipped file against its receipt. `common.sh` runs it after every shipping
  transform, so `generate-bindings.sh`, `build-xcframework.sh` and `build-android.sh`
  verify each binding they write.

A new UniFFI release that changes the generated templates fails these checks. To
support it, update the regions, the inventory and the reviewed diffs, and have someone
review that change. A shape the parser does not know needs a reviewed change to the
engine.

## Updating a policy

1. Regenerate the bindings. The build refuses and names what changed.
2. Edit `policy.json` (regions, pins) and `inventory.json` (classify any new export or
   field as secret or public).
3. Write the new reviewed diff for each output and read it:

   ```bash
   python3 -I scripts/ffi/ffi_cleanup.py diff --policy scripts/ffi/ffi-cleanup/latticearc-ffi/policy.json \
       --inventory scripts/ffi/ffi-cleanup/latticearc-ffi/inventory.json \
       --output swift-generic --input target/ffi/bindings/raw/swift/LatticeArc.swift \
       > scripts/ffi/ffi-cleanup/latticearc-ffi/reviewed/swift-generic.diff
   ```

4. Run the unit tests and both sample scripts. The samples build an observer variant
   and assert that every listed wipe fired over the whole buffer.

```bash
python3 -m unittest discover -s scripts/ffi/tests -p 'test_*.py'
scripts/ffi/tests/fixture/regenerate.sh --check
```

## Observer build

`transform --observer` writes a variant in which each wipe also calls a hook
(`ffiCleanupObserve*`, defined in `observer/`). The hook records how many bytes were
wiped and whether they read back as zero. The sample check programs
(`latticearc-ffi/samples/*/cleanup_check.*`, `CleanupCheck.kt`) call every secret
entry point and fail unless each expected wipe fired over exactly the serialised
length of the value sent or returned, which the program computes itself. They print
the symbols they covered, and the sample script compares that list with
`treated-exports`. Each script then builds a mutant whose return-buffer wipe covers
only 4 bytes and requires the check to fail on it. Observer
output must sit in a directory named `observer*`, and `verify` refuses an observer
receipt, so an observer file can never pass as a shipping one.

## What this does not claim

The engine wipes the listed buffers after use. It does not claim that no copy can
remain. See the latticearc-ffi README for what is and is not wiped in its bindings.
