# Modified UniFFI crates

`latticearc-ffi` builds on [UniFFI](https://github.com/mozilla/uniffi-rs) 0.33.0 with
two crates changed. This directory holds their complete source.

| Crate | What we changed |
| --- | --- |
| `uniffi_core` | Every buffer that crosses the language boundary is wiped over its whole capacity before it is freed. A serialised argument is wiped after it is read, on success and on error. |
| `uniffi_macros` | Two opt-in attributes, `foreign_return_lift` and `owned_boundary`, wipe secret bytes in callback returns, method results and callback arguments. Code that does not use them expands as before. |

UniFFI itself is Mozilla's work. These copies are not endorsed by Mozilla.

## Use them

Name both crates in the workspace that builds your bindings:

```toml
[patch.crates-io]
uniffi_core = { path = "vendor/uniffi_core" }
uniffi_macros = { path = "vendor/uniffi_macros" }
```

`uniffi::ZEROIZING_RUSTBUFFER_PATCH` exists only in this copy, so a build can assert on
it and stop if the patch is missing.

## Check them

Each crate has a `PRODUCT.patch` with every change, and a `PROVENANCE.json` with the
SHA-256 of the crates.io package it applies to.

```bash
python3 -I scripts/ffi/check_vendored_uniffi.py   # tree == published package + patch
scripts/ffi/test-vendored-uniffi.sh               # the crates' own tests
```

## Licence

UniFFI and our changes to it are under the Mozilla Public License 2.0
([LICENSE-MPL-2.0](LICENSE-MPL-2.0)). The rest of this repository is Apache-2.0.
