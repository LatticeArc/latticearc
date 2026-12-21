# latticearc-ffi

Swift and Kotlin bindings for [LatticeArc](https://github.com/latticearc/latticearc),
generated with [UniFFI](https://mozilla.github.io/uniffi-rs/) from this crate.

The surface is the LatticeArc 0.13 mobile core: Argon2id, HKDF and SP 800-108
with required contexts, committing key wrap, streaming AEAD with random
access, hybrid ML-KEM + X25519 encapsulation and encryption, hybrid
ML-DSA + Ed25519 and plain ML-DSA signatures (context-bound, pre-hashed and
seed-derived), the LatticeArc wire format for public values, and the
memory-lock status.

Three rules hold everywhere: secrets are opaque handles that leave Rust only
through `export*` methods, every failure is a typed error (no panics cross the
boundary), and every domain-separation context is mandatory.

See [`docs/FFI.md`](../docs/FFI.md) for the API map, the build scripts and
the iOS / Android integration steps. `samples/swift/main.swift` and
`samples/kotlin/Main.kt` round-trip every function and double as the binding
tests in CI.

```bash
scripts/ffi/run-swift-sample.sh                                     # macOS
JNA_JAR=/path/to/jna.jar scripts/ffi/run-kotlin-sample.sh           # kotlinc + JDK
scripts/ffi/build-xcframework.sh                                    # Xcode
ANDROID_NDK_HOME=... scripts/ffi/build-android.sh                   # NDK
```

## Native buffer cleanup

The shipped Swift and Kotlin files are the UniFFI output plus a reviewed set of
edits applied by `scripts/ffi/ffi_cleanup.py`. The policy is in
`scripts/ffi/ffi-cleanup/latticearc-ffi/` and the engine is described in
`scripts/ffi/ffi-cleanup/README.md`. The build refuses output that differs from the
reviewed diffs. The bindings wipe the listed buffers after use. They do not claim
that no copy of a secret can remain.

Secret values here are the bytes passed to `SecretBytes.import`, the
`HybridKemSecretKeyParts` and `HybridSigningKeyParts` records, plaintext passed to
`StreamEncryptor.sealSegment`, `StreamEncryptor.finish` and `encryptHybrid`, and the
results of `exportBytes`, `exportParts`, `openSegment`, `openNext` and
`decryptHybrid`.

What is wiped:

- **Returned secrets (Swift and Kotlin).** The bindings copy the value out of the
  Rust-allocated return buffer, then zero that buffer before `rustbuffer_free`. This
  happens on the success path and when reading throws. Swift reads secret fields and
  byte values straight into the result, with no intermediate scratch array.
- **Secret arguments (Swift).** The bindings serialise the value into a scratch
  array sized exactly for it, so it never reallocates. They copy it into the
  Rust-allocated argument buffer and zero the scratch array afterwards.
- **Secret arguments (Kotlin).** No foreign copy exists to wipe: the bindings write
  straight into the Rust-allocated argument buffer.
- **Boundary buffers in UniFFI's Rust runtime.** This crate builds on the modified
  UniFFI in [`vendor/`](../vendor/README.md). It wipes a serialised argument once it
  is read, whether reading succeeds or fails, and wipes every buffer over its whole
  capacity before freeing it.
- **In Rust.** Every function and constructor that receives secret bytes takes
  ownership of them in a zeroizing container before anything can fail. They are
  wiped on every return path, success or error.

`scripts/ffi/run-swift-sample.sh` and `run-kotlin-sample.sh` build an observer
variant of the bindings. They call every secret entry point and fail unless each
listed wipe ran over the full buffer and left it reading as zero.

What is not wiped:

- **Your own values.** The bindings do not wipe the `Data` or `ByteArray` you pass
  in or get back. Wipe it yourself when you are done with it.
- **Partly read results.** If reading a returned secret fails partway, because a
  later field does not decode or bytes are left over after the value, the bindings
  still zero the return buffer. Secret bytes already copied into a Swift `Data` or a
  Kotlin `ByteArray` for that result are dropped without zeroing. It takes a buffer
  the bindings cannot decode, such as one from a library build that does not match
  them.
- **Growth while a result is serialised.** When UniFFI lowers a return value, it
  serialises into a growing `Vec`. Earlier allocations from that growth, and the
  plain `Vec<u8>` that the export returns, are freed without zeroing.
- **Runtime and OS copies.** This includes Swift copy-on-write, the Kotlin and JVM
  garbage collector, JNA, registers, swap, core dumps and hibernation images. Use
  the memory-lock status and platform controls where these matter.

License: Apache-2.0, like the rest of the workspace. UniFFI is MPL-2.0; the source of
our modified copy is in [`vendor/`](../vendor/README.md).
