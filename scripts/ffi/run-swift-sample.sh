#!/usr/bin/env bash
# Builds the host library, generates the Swift bindings, compiles them into a
# `LatticeArc` module, builds latticearc-ffi/samples/swift/main.swift against
# it and runs the sample. macOS only (CryptoKit, Swift toolchain). Exit status
# is the sample's: non-zero if any check fails.
#
#   scripts/ffi/run-swift-sample.sh

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: the Swift sample needs macOS" >&2
    exit 1
fi

bindings="$FFI_OUT/bindings"
build="$FFI_OUT/swift-sample"
libdir="$(dirname "$(ffi_host_cdylib)")"

"$FFI_REPO_ROOT/scripts/ffi/generate-bindings.sh" "$bindings"
rm -rf "$build"
mkdir -p "$build"

modulemap="$bindings/swift/$FFI_SWIFT_FFI_MODULE.modulemap"

echo "compiling the $FFI_SWIFT_MODULE module"
(cd "$build" && swiftc \
    -module-cache-path "$build/ModuleCache" \
    -emit-module -emit-module-path "$build/$FFI_SWIFT_MODULE.swiftmodule" \
    -emit-library -o "$build/lib$FFI_SWIFT_MODULE.dylib" \
    -module-name "$FFI_SWIFT_MODULE" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$bindings/swift" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$bindings/swift/$FFI_SWIFT_MODULE.swift")

echo "compiling the sample"
(cd "$build" && swiftc \
    -module-cache-path "$build/ModuleCache" \
    -o "$build/sample" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$build" -I "$bindings/swift" \
    -L "$build" "-l$FFI_SWIFT_MODULE" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$FFI_CRATE/samples/swift/main.swift")

echo "running the sample"
DYLD_LIBRARY_PATH="$build:$libdir" "$build/sample"

# The cleanup check: the observer build of the same bindings (the reviewed cleanup plus hooks that record each wipe) and a
# program that calls every secret-carrying entry point. It fails unless each wipe the cleanup inventory lists fired.
check="$FFI_OUT/swift-cleanup-check"
rm -rf "$check"
mkdir -p "$check/observer"
ffi_cleanup_observer swift-generic "$bindings/raw/swift/$FFI_SWIFT_SOURCE" "$check/observer/$FFI_SWIFT_SOURCE"

echo "compiling the observer build and the cleanup check"
(cd "$check" && swiftc \
    -module-cache-path "$check/ModuleCache" \
    -emit-module -emit-module-path "$check/$FFI_SWIFT_MODULE.swiftmodule" \
    -emit-library -o "$check/lib$FFI_SWIFT_MODULE.dylib" \
    -module-name "$FFI_SWIFT_MODULE" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$bindings/swift" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$check/observer/$FFI_SWIFT_SOURCE" "$FFI_REPO_ROOT/scripts/ffi/ffi-cleanup/observer/Observer.swift")
(cd "$check" && swiftc \
    -module-cache-path "$check/ModuleCache" \
    -o "$check/cleanup-check" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$check" -I "$bindings/swift" \
    -L "$check" "-l$FFI_SWIFT_MODULE" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$FFI_CRATE/samples/swift/cleanup_check.swift")

echo "running the cleanup check"
DYLD_LIBRARY_PATH="$check:$libdir" "$check/cleanup-check" | tee "$check/output.txt"
ffi_cleanup_compare swift-generic "$check/output.txt"

# Mutant control: the same observer build with the return-buffer wipe cut to its first 4 bytes. The check must fail on
# it, so a pass above means every listed wipe covered the whole buffer, not just that some wipe ran.
mutant="$FFI_OUT/swift-cleanup-mutant"
rm -rf "$mutant"
mkdir -p "$mutant/observer"
ffi_cleanup_mutate "$check/observer/$FFI_SWIFT_SOURCE" "$mutant/observer/$FFI_SWIFT_SOURCE" \
    'uniffiWipeSecret(UnsafeMutableRawBufferPointer(start: data, count: Int(buf.len)), Int(buf.len))' \
    'uniffiWipeSecret(UnsafeMutableRawBufferPointer(start: data, count: 4), 4)'
echo "compiling the 4-byte-wipe mutant"
(cd "$mutant" && swiftc \
    -module-cache-path "$mutant/ModuleCache" \
    -emit-module -emit-module-path "$mutant/$FFI_SWIFT_MODULE.swiftmodule" \
    -emit-library -o "$mutant/lib$FFI_SWIFT_MODULE.dylib" \
    -module-name "$FFI_SWIFT_MODULE" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$bindings/swift" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$mutant/observer/$FFI_SWIFT_SOURCE" "$FFI_REPO_ROOT/scripts/ffi/ffi-cleanup/observer/Observer.swift")
(cd "$mutant" && swiftc \
    -module-cache-path "$mutant/ModuleCache" \
    -o "$mutant/cleanup-check" \
    -Xcc -fmodule-map-file="$modulemap" \
    -I "$mutant" -I "$bindings/swift" \
    -L "$mutant" "-l$FFI_SWIFT_MODULE" -L "$libdir" "-l$FFI_LIB_NAME" \
    "$FFI_CRATE/samples/swift/cleanup_check.swift")
echo "running the cleanup check on the mutant (it must fail)"
if DYLD_LIBRARY_PATH="$mutant:$libdir" "$mutant/cleanup-check" > "$mutant/output.txt"; then
    echo "error: the Swift cleanup check passed with a 4-byte return wipe" >&2
    exit 1
fi
grep '^FAIL ' "$mutant/output.txt"
echo "cleanup check: the 4-byte-wipe mutant is caught (swift-generic)"
