#!/usr/bin/env bash
# Builds the host library, generates the JVM flavour of the Kotlin bindings,
# compiles them with latticearc-ffi/samples/kotlin/Main.kt and runs the sample
# on the JVM through JNA. Exit status is the sample's: non-zero if any check
# fails.
#
#   JNA_JAR=/path/to/jna-5.19.1.jar scripts/ffi/run-kotlin-sample.sh
#
# Environment:
#   JNA_JAR   path to the JNA jar (required; net.java.dev.jna:jna)
#   KOTLINC   kotlinc binary (default: kotlinc on PATH)
#   JAVA      java binary (default: java on PATH)

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

: "${JNA_JAR:?set JNA_JAR to the path of the JNA jar}"
: "${KOTLINC:=kotlinc}"
: "${JAVA:=java}"
if [ ! -f "$JNA_JAR" ]; then
    echo "error: JNA_JAR=$JNA_JAR does not exist" >&2
    exit 1
fi

bindings="$FFI_OUT/bindings"
build="$FFI_OUT/kotlin-sample"
libdir="$(dirname "$(ffi_host_cdylib)")"

"$FFI_REPO_ROOT/scripts/ffi/generate-bindings.sh" "$bindings"
rm -rf "$build"
mkdir -p "$build"

echo "compiling the bindings and the sample"
"$KOTLINC" -Werror -include-runtime \
    -classpath "$JNA_JAR" \
    -d "$build/latticearc-sample.jar" \
    "$bindings"/kotlin/com/latticearc/ffi/*.kt \
    "$FFI_CRATE/samples/kotlin/Main.kt"

echo "running the sample"
"$JAVA" -ea --enable-native-access=ALL-UNNAMED -cp "$build/latticearc-sample.jar:$JNA_JAR" \
    "-Djna.library.path=$libdir" MainKt

# The cleanup check: the observer build of the same bindings (the reviewed cleanup plus hooks that record each wipe) and a
# program that calls every secret-carrying entry point. It fails unless each wipe the cleanup inventory lists fired.
check="$FFI_OUT/kotlin-cleanup-check"
rm -rf "$check"
mkdir -p "$check/observer"
ffi_cleanup_observer kotlin-jvm "$bindings/raw/kotlin/$FFI_KOTLIN_SOURCE" "$check/observer/$FFI_LIB_NAME.kt"

echo "compiling the observer build and the cleanup check"
"$KOTLINC" -Werror -include-runtime \
    -classpath "$JNA_JAR" \
    -d "$check/cleanup-check.jar" \
    "$check/observer/$FFI_LIB_NAME.kt" \
    "$FFI_REPO_ROOT/scripts/ffi/ffi-cleanup/observer/Observer.kt" \
    "$FFI_CRATE/samples/kotlin/CleanupCheck.kt"

echo "running the cleanup check"
"$JAVA" -ea --enable-native-access=ALL-UNNAMED -cp "$check/cleanup-check.jar:$JNA_JAR" \
    "-Djna.library.path=$libdir" CleanupCheckKt | tee "$check/output.txt"
ffi_cleanup_compare kotlin-jvm "$check/output.txt"

# Mutant control: the same observer build with the return-buffer wipe cut to its first 4 bytes. The check must fail on
# it, so a pass above means every listed wipe covered the whole buffer, not just that some wipe ran.
mutant="$FFI_OUT/kotlin-cleanup-mutant"
rm -rf "$mutant"
mkdir -p "$mutant/observer"
ffi_cleanup_mutate "$check/observer/$FFI_LIB_NAME.kt" "$mutant/observer/$FFI_LIB_NAME.kt" \
    'uniffiWipeSecret(data, rbuf.len)' 'uniffiWipeSecret(data, 4L)'
echo "compiling the 4-byte-wipe mutant"
"$KOTLINC" -Werror -include-runtime \
    -classpath "$JNA_JAR" \
    -d "$mutant/cleanup-check.jar" \
    "$mutant/observer/$FFI_LIB_NAME.kt" \
    "$FFI_REPO_ROOT/scripts/ffi/ffi-cleanup/observer/Observer.kt" \
    "$FFI_CRATE/samples/kotlin/CleanupCheck.kt"
echo "running the cleanup check on the mutant (it must fail)"
if "$JAVA" -ea --enable-native-access=ALL-UNNAMED -cp "$mutant/cleanup-check.jar:$JNA_JAR" \
    "-Djna.library.path=$libdir" CleanupCheckKt > "$mutant/output.txt"; then
    echo "error: the Kotlin cleanup check passed with a 4-byte return wipe" >&2
    exit 1
fi
grep '^FAIL ' "$mutant/output.txt"
echo "cleanup check: the 4-byte-wipe mutant is caught (kotlin-jvm)"
