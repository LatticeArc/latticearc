#!/usr/bin/env bash
# Rebuilds the synthetic fixture crate and its raw Swift and Kotlin bindings into raw/. With --check, compares them with
# the checked-in files instead and fails on any difference (the CI job runs this).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${CARGO_TARGET_DIR:-$here/../../../../target}/ffi-cleanup-fixture"
case "$(uname -s)" in
    Darwin) lib="$target/release/libffi_cleanup_fixture.dylib" ;;
    Linux) lib="$target/release/libffi_cleanup_fixture.so" ;;
    *) echo "error: unsupported host $(uname -s)" >&2; exit 1 ;;
esac
out="$target/raw"
rm -rf "$out"
(cd "$here" && CARGO_TARGET_DIR="$target" CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked --release)
(cd "$here" && CARGO_TARGET_DIR="$target" cargo run --locked -q --release --bin uniffi-bindgen -- \
    generate --no-format --language swift --out-dir "$out/swift" "$lib")
(cd "$here" && CARGO_TARGET_DIR="$target" cargo run --locked -q --release --bin uniffi-bindgen -- \
    generate --no-format --language kotlin --out-dir "$out/kotlin" "$lib")
pairs="swift/ffi_cleanup_fixture.swift:ffi_cleanup_fixture.swift kotlin/uniffi/ffi_cleanup_fixture/ffi_cleanup_fixture.kt:ffi_cleanup_fixture.kt"
for pair in $pairs; do
    generated="$out/${pair%%:*}"
    checked="$here/raw/${pair##*:}"
    if [ "${1:-}" = "--check" ]; then
        cmp "$generated" "$checked" || { echo "error: $checked differs from the regenerated bindings" >&2; exit 1; }
    else
        mkdir -p "$here/raw"
        cp "$generated" "$checked"
    fi
done
if [ "${1:-}" = "--check" ]; then echo "fixture bindings checked"; else echo "fixture bindings written"; fi
