#!/usr/bin/env bash
# Shared helpers for the latticearc-ffi scripts. Source this file; do not run it.
#
# Every script builds the host `cdylib` with the exact `uniffi` version pinned
# in latticearc-ffi/Cargo.toml and generates bindings with the `uniffi-bindgen`
# binary compiled from that same crate, so the Swift and Kotlin sources can
# never drift from the Rust library they load.

set -euo pipefail

FFI_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FFI_CRATE="$FFI_REPO_ROOT/latticearc-ffi"
FFI_TARGET="${CARGO_TARGET_DIR:-$FFI_REPO_ROOT/target}"
# Generated bindings, sample binaries and packaged artifacts land here.
FFI_OUT="${FFI_OUT_DIR:-$FFI_TARGET/ffi}"
FFI_LIB_NAME="latticearc_ffi"
FFI_SWIFT_MODULE="LatticeArc"
FFI_SWIFT_FFI_MODULE="LatticeArcFFI"

# Path of the host cdylib produced by `ffi_build_host`.
ffi_host_cdylib() {
    case "$(uname -s)" in
        Darwin) echo "$FFI_TARGET/release/lib$FFI_LIB_NAME.dylib" ;;
        Linux) echo "$FFI_TARGET/release/lib$FFI_LIB_NAME.so" ;;
        *) echo "error: unsupported host $(uname -s)" >&2; return 1 ;;
    esac
}

# The host library is both the input for binding generation and the library
# the samples load. UniFFI's library mode reads its metadata from the symbol
# table, which the workspace release profile strips (`strip = true`): on
# Linux that leaves "No UniFFI metadata found", on macOS the exported symbols
# happen to survive. The host build therefore keeps its symbols; the shipped
# iOS and Android libraries are built separately and stay stripped.
ffi_build_host() {
    (cd "$FFI_REPO_ROOT" && CARGO_PROFILE_RELEASE_STRIP=none cargo build --locked -p latticearc-ffi --release)
}

# Runs the crate's own `uniffi-bindgen` (generic, Swift + Kotlin).
ffi_bindgen() {
    (cd "$FFI_REPO_ROOT" && cargo run --locked -q -p latticearc-ffi --release \
        --features bindgen --bin uniffi-bindgen -- "$@")
}

# Runs the crate's own `uniffi-bindgen-swift` (headers, modulemap, sources).
ffi_bindgen_swift() {
    (cd "$FFI_REPO_ROOT" && cargo run --locked -q -p latticearc-ffi --release \
        --features bindgen --bin uniffi-bindgen-swift -- "$@")
}

# The native-cleanup engine and latticearc-ffi's reviewed policy (see
# scripts/ffi/ffi-cleanup/README.md). Generated Swift and Kotlin sources are
# never used as generated: the engine checks them against the policy and writes
# the reviewed cleanup, or refuses and the build stops.
FFI_CLEANUP="$FFI_REPO_ROOT/scripts/ffi/ffi_cleanup.py"
FFI_CLEANUP_POLICY="$FFI_REPO_ROOT/scripts/ffi/ffi-cleanup/latticearc-ffi"
FFI_SWIFT_SOURCE="$FFI_SWIFT_MODULE.swift"
FFI_KOTLIN_SOURCE="com/latticearc/ffi/$FFI_LIB_NAME.kt"

# Runs the engine on one generated source: `$1` is the policy output
# (swift-generic, swift-xcframework, kotlin-jvm, kotlin-android), `$2` the raw
# generated file, `$3` the cleaned file to write, `$4` its receipt. Extra
# arguments (`--observer`) are passed through. A shipping file is then checked
# against its receipt (`verify --shipped`), which re-derives every check from the
# files on disk; an observer build has no shipping receipt and is not verified.
ffi_cleanup() {
    local output="$1" raw="$2" final="$3" receipt="$4"
    shift 4
    python3 -I "$FFI_CLEANUP" transform \
        --policy "$FFI_CLEANUP_POLICY/policy.json" \
        --inventory-file "$FFI_CLEANUP_POLICY/inventory.json" \
        --repo "$FFI_REPO_ROOT" --output "$output" \
        --input "$raw" --raw "$raw" --final "$final" --receipt "$receipt" "$@"
    local arg
    for arg in "$@"; do
        if [ "$arg" = "--observer" ]; then
            return 0
        fi
    done
    python3 -I "$FFI_CLEANUP" verify \
        --policy "$FFI_CLEANUP_POLICY/policy.json" \
        --inventory-file "$FFI_CLEANUP_POLICY/inventory.json" \
        --repo "$FFI_REPO_ROOT" --receipt "$receipt" --expect-output "$output" --shipped "$final"
}

# Generates Swift and Kotlin bindings from `$1` (a cdylib or staticlib) into
# `$2/raw`, then writes the reviewed cleanup of each source to `$2/swift` and
# `$2/kotlin` (receipts in `$2/receipts`). Pass `android` as `$3` for the
# Android flavour of the Kotlin bindings (uses android.system.SystemCleaner);
# the default flavour runs on a plain JVM.
ffi_generate_bindings() {
    local lib="$1" out="$2" flavour="${3:-jvm}"
    rm -rf "$out/raw" "$out/swift" "$out/kotlin" "$out/receipts"
    mkdir -p "$out/raw/swift" "$out/raw/kotlin" "$out/swift" "$out/kotlin"
    ffi_bindgen generate --no-format --language swift --out-dir "$out/raw/swift" "$lib"
    local config=()
    if [ "$flavour" = "android" ]; then
        config=(--config "$FFI_REPO_ROOT/scripts/ffi/uniffi-android.toml")
    fi
    ffi_bindgen generate --no-format --language kotlin --out-dir "$out/raw/kotlin" ${config[@]+"${config[@]}"} "$lib"
    cp "$out/raw/swift/$FFI_SWIFT_FFI_MODULE.h" "$out/raw/swift/$FFI_SWIFT_FFI_MODULE.modulemap" "$out/swift/"
    ffi_cleanup swift-generic "$out/raw/swift/$FFI_SWIFT_SOURCE" "$out/swift/$FFI_SWIFT_SOURCE" \
        "$out/receipts/swift-generic.json"
    ffi_cleanup "kotlin-$flavour" "$out/raw/kotlin/$FFI_KOTLIN_SOURCE" "$out/kotlin/$FFI_KOTLIN_SOURCE" \
        "$out/receipts/kotlin-$flavour.json"
}

# Writes the observer build of an already generated raw source to `$3`, whose
# directory must be named `observer*`: the reviewed cleanup plus the observer
# hooks that record each wipe. Only the cleanup checks of the samples use it; it
# is never shipped.
ffi_cleanup_observer() {
    local output="$1" raw="$2" final="$3"
    ffi_cleanup "$output" "$raw" "$final" "$(dirname "$final")/receipt.json" --observer
}

# Writes `$2`: the observer build `$1` with the exact text `$3` replaced by `$4`.
# Refuses unless `$3` occurs exactly once. The samples use it for a mutant
# control that their cleanup check must reject.
ffi_cleanup_mutate() {
    python3 -I -c '
import sys
from pathlib import Path
source, target, old, new = sys.argv[1:5]
text = Path(source).read_text(encoding="utf-8")
if text.count(old) != 1:
    sys.exit(f"error: the mutant anchor occurs {text.count(old)} times in {source}, expected once")
Path(target).write_text(text.replace(old, new, 1), encoding="utf-8")
' "$@"
}

# Fails unless the `covered <symbol>` lines a cleanup check printed to `$2` name
# exactly the exports that carry a cleanup treatment on output `$1`, and the
# check reported success.
ffi_cleanup_compare() {
    local output="$1" printed="$2"
    local expected covered
    expected="$(python3 -I "$FFI_CLEANUP" treated-exports --policy "$FFI_CLEANUP_POLICY/policy.json" \
        --inventory-file "$FFI_CLEANUP_POLICY/inventory.json" --output "$output")"
    covered="$(sed -n 's/^covered //p' "$printed" | sort)"
    if ! grep -qx 'cleanup check passed' "$printed"; then
        echo "error: the $output cleanup check did not pass" >&2
        return 1
    fi
    if [ "$covered" != "$expected" ]; then
        echo "error: the $output cleanup check covered a different set of exports than the inventory lists" >&2
        diff <(echo "$expected") <(echo "$covered") >&2 || true
        return 1
    fi
    echo "cleanup check: $(echo "$expected" | grep -c .) listed wipes fired ($output)"
}
