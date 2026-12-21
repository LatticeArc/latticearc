#!/usr/bin/env bash
# Runs the tests of the modified UniFFI crates in vendor/. They are not workspace members, and Cargo would write a
# lockfile beside them, so this tests a temporary copy and leaves vendor/ untouched.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
cp -R "$root/vendor/uniffi_core" "$root/vendor/uniffi_macros" "$work/"
cat > "$work/Cargo.toml" <<'TOML'
[workspace]
members = ["uniffi_core", "uniffi_macros"]
resolver = "2"

[patch.crates-io]
uniffi_core = { path = "uniffi_core" }
uniffi_macros = { path = "uniffi_macros" }
TOML
cp "$root/Cargo.lock" "$work/Cargo.lock"
cp "$root/rust-toolchain.toml" "$work/"
cd "$work"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}/vendored-uniffi"
# Two upstream tests compare error texts exactly, and newer anyhow versions append a backtrace when this is set.
export RUST_BACKTRACE=0
# CI treats warnings as errors; do the same here so that a local run gives the same answer.
export RUSTFLAGS="${RUSTFLAGS:--D warnings}"
cargo test -p uniffi_core --features retire-observer,handle-ledger
# uniffi always enables scaffolding, so this is the macro crate that real builds use.
cargo test -p uniffi_macros --features scaffolding
