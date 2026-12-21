# LatticeArc

[![crates.io](https://img.shields.io/crates/v/latticearc.svg)](https://crates.io/crates/latticearc)
[![docs.rs](https://docs.rs/latticearc/badge.svg)](https://docs.rs/latticearc)
[![CI](https://github.com/LatticeArc/latticearc/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/LatticeArc/latticearc/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![NIST PQC FIPS 203–206](https://img.shields.io/badge/NIST_PQC_FIPS_203--206-algorithms-blue)](docs/NIST_COMPLIANCE.md)
[![codecov](https://codecov.io/gh/LatticeArc/latticearc/branch/main/graph/badge.svg)](https://codecov.io/gh/LatticeArc/latticearc)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**Post-quantum cryptography for Rust.** You describe what you're protecting; LatticeArc picks the algorithm, security level, and compliance mode. Hybrid (PQ + classical) by default. One crate.

| What you'd normally wire up yourself | What can go wrong |
|--------------------------------------|-------------------|
| Pick from 4 NIST standards, 11 parameter sets | Wrong security level, wrong algorithm type |
| Combine ML-KEM + X25519 + HKDF + AES-GCM | Broken key combiner, missing domain separation |
| Zeroize secrets, constant-time comparisons | Leaks via `Debug`, timing side-channels |
| FIPS 140-3, CNSA 2.0 mode restrictions | Non-compliant algorithm silently selected |

```rust
use latticearc::{encrypt, decrypt, CryptoConfig, UseCase, EncryptKey, DecryptKey};
use latticearc::generate_hybrid_keypair_with_level;
use latticearc::primitives::kem::ml_kem::MlKemSecurityLevel;

// HealthcareRecords resolves to ML-KEM-1024 (NIST Level 5), so the keypair
// must be generated at the matching level — generate_hybrid_keypair() defaults
// to ML-KEM-768 and would be rejected by validate_key_matches_scheme.
let (pk, sk) = generate_hybrid_keypair_with_level(MlKemSecurityLevel::MlKem1024)?;
let encrypted = encrypt(b"patient records",
    EncryptKey::Hybrid(&pk),
    CryptoConfig::new().use_case(UseCase::HealthcareRecords))?;
let decrypted = decrypt(&encrypted, DecryptKey::Hybrid(&sk), CryptoConfig::new())?;
// ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM — selected automatically
```

---

## Quick Start

### Library

```toml
[dependencies]
latticearc = "0.20"
```

**Hybrid encryption** — PQ + classical, both must fail for an attacker to succeed:

```rust
use latticearc::{encrypt, decrypt, CryptoConfig, EncryptKey, DecryptKey};

let (pk, sk) = latticearc::generate_hybrid_keypair()?;
let encrypted = encrypt(b"secret data", EncryptKey::Hybrid(&pk), CryptoConfig::new())?;
let decrypted = decrypt(&encrypted, DecryptKey::Hybrid(&sk), CryptoConfig::new())?;
```

**Digital signatures** — ML-DSA-65 + Ed25519 hybrid:

```rust
use latticearc::{
    generate_signing_keypair, sign_with_key, verify_with_anchor, CryptoConfig,
};

let config = CryptoConfig::new();
let kp = generate_signing_keypair(config.clone())?;
let signed = sign_with_key(
    b"document",
    kp.expose_secret_key(),
    kp.public_key(),
    config.clone(),
)?;

// Production verify pins the trust anchor. Bare `verify(&signed, config)`
// also exists but trusts the public key the envelope itself carries —
// appropriate only when the embedded key IS the trust root. See
// `docs/SECURITY_GUIDE.md` for the embedded-key threat model.
assert!(verify_with_anchor(&signed, kp.public_key(), kp.scheme(), CryptoConfig::new())?);
```

### CLI

`latticearc-cli` exposes the same library for ops and CI workflows — no Rust required:

```bash
cargo install --git https://github.com/LatticeArc/latticearc latticearc-cli
# or, from a local checkout:  cargo install --path latticearc-cli
```

```bash
# Sign a legal document (ML-DSA-87 + Ed25519 hybrid, selected by use case)
latticearc-cli keygen --use-case legal-documents --output ./keys
latticearc-cli sign   --input contract.pdf \
  --key keys/hybrid-ml-dsa-87-ed25519.sec.json \
  --public-key keys/hybrid-ml-dsa-87-ed25519.pub.json
latticearc-cli verify --input contract.pdf \
  --signature contract.pdf.sig.json \
  --key keys/hybrid-ml-dsa-87-ed25519.pub.json

# Encrypt healthcare records (AES-256-GCM)
latticearc-cli keygen  --algorithm aes256 --output ./keys
latticearc-cli encrypt --use-case healthcare-records \
  --input patient.json --output patient.enc.json \
  --key keys/aes256.key.json
```

> 22 use cases · 12 algorithms · hybrid + PQ-only modes. Full reference: [`latticearc-cli/README.md`](latticearc-cli/README.md).

### Swift and Kotlin

`latticearc-ffi` ships the mobile core (Argon2id, streaming AEAD, committing key wrap, hybrid KEM and signatures, wire format) to iOS and Android through UniFFI-generated bindings. Secrets stay in Rust as opaque handles, every failure is a typed error, and every context is mandatory:

```swift
let key = try argon2id(password: SecretBytes.import(bytes: pw), salt: salt, params: argon2DefaultParams())
let enc = try StreamEncryptor(key: key, aad: Data("app/v1/file".utf8), segmentSize: 1 << 20)
```

```kotlin
val signer = HybridSigningKey.fromSeed(seed, MlDsaParameterSet.ML_DSA65)   // same key on every platform
val sig = signer.sign(manifest, "app/v1/manifest".toByteArray())
```

> `scripts/ffi/build-xcframework.sh` produces the XCFramework, `scripts/ffi/build-android.sh` the `jniLibs` layout. Guide: [`docs/FFI.md`](docs/FFI.md).

---

## When to Use

**Use LatticeArc when you want:**

- Hybrid PQ + classical encrypt/decrypt without wiring ML-KEM + X25519 + HKDF + AES-GCM yourself
- Use-case-driven algorithm selection (22 workloads, 3 compliance modes)
- A CLI that ops teams can use without writing Rust
- Opt-in FIPS routing with no code changes

**Reach for something else when you need:**

- A single low-level primitive — use `aws-lc-rs`, `fips204`, `fips205`, or `fn-dsa` directly
- End-to-end CMVP-certified module — no CMVP backend exists for PQ signatures yet
- Bindings beyond Swift and Kotlin — `liboqs` covers C, Python, Go, Java
- `no_std` / embedded — `wolfCrypt` leads for embedded PQ
- A TLS stack — use `rustls`, OpenSSL 3.5, or wolfSSL

> Detailed comparison: [Ecosystem Map](docs/ECOSYSTEM.md)

---

## How It Works

Plaintext, key type, and config flow through a policy engine that selects the algorithm pipeline at runtime:

```mermaid
flowchart LR
    subgraph "You provide"
        DATA["Plaintext"]
        KEY["Key type"]
        CFG["CryptoConfig"]
    end

    subgraph "LatticeArc decides"
        ENGINE["Policy\nEngine"]
    end

    subgraph "Hybrid mode"
        H_KEM["ML-KEM\nencapsulate"]
        H_ECDH["X25519\nkey exchange"]
        H_HKDF["HKDF\ncombine"]
        H_AES["AES-256-GCM\nencrypt"]
        H_KEM --> H_HKDF
        H_ECDH --> H_HKDF
        H_HKDF --> H_AES
    end

    subgraph "PQ-only mode"
        P_KEM["ML-KEM\nencapsulate"]
        P_HKDF["HKDF\nderive"]
        P_AES["AES-256-GCM\nencrypt"]
        P_KEM --> P_HKDF
        P_HKDF --> P_AES
    end

    DATA --> ENGINE
    KEY --> ENGINE
    CFG --> ENGINE
    ENGINE -->|"CryptoMode::Hybrid"| H_KEM
    ENGINE -->|"CryptoMode::PqOnly"| P_KEM

    style ENGINE fill:#8b5cf6,stroke:#6d28d9,color:#fff
    style H_AES fill:#10b981,stroke:#059669,color:#fff
    style P_AES fill:#3b82f6,stroke:#1d4ed8,color:#fff
```

### Algorithms & Backends

Algorithm conformance ≠ module validation. `--features fips` switches aws-lc-rs to its FIPS backend for the algorithms it covers. Module validation depends on the bundled AWS-LC version: the current 1.18+ line (LatticeArc 0.20 is tested with 1.20) bundles FIPS 4.x, whose certificate is in process; the earlier FIPS 3.x line holds issued certificates. See [FIPS Security Policy](docs/FIPS_SECURITY_POLICY.md). PQ signatures always use non-validated crates. LatticeArc itself is **not** a CMVP-certified module.

| Category | Algorithms | Backend |
|----------|-----------|---------|
| **PQ Key Encapsulation** | ML-KEM-512/768/1024 (FIPS 203) | aws-lc-rs — FIPS backend with `--features fips`; validation depends on module version |
| **PQ Signatures** | ML-DSA-44/65/87 (FIPS 204) | fips204 — NIST-conformant, not CMVP-validated |
| **PQ Hash Signatures** | SLH-DSA (FIPS 205) | fips205 — NIST-conformant, not CMVP-validated |
| **PQ Lattice Signatures** | FN-DSA-512/1024 (draft FIPS 206) | fn-dsa — NIST-conformant, not CMVP-validated |
| **Classical Signatures** | Ed25519 | ed25519-dalek — audited |
| **Classical Key Exchange** | X25519 | aws-lc-rs — FIPS backend with `--features fips`; validation depends on module version |
| **Symmetric Encryption** | AES-256-GCM | aws-lc-rs — FIPS backend with `--features fips`; validation depends on module version |
| **Symmetric Encryption** | ChaCha20-Poly1305 | chacha20poly1305 — non-FIPS |
| **Streaming AEAD** | AES-256-GCM-HKDF segments (Tink layout) + HMAC-SHA256 key-and-context commitment (CMT-4) | aws-lc-rs — same backend as AES-GCM; LatticeArc header, not Tink-interoperable |
| **Key Wrap** | AES-256-GCM + HMAC-SHA256 key-and-context commitment (CMT-4), fixed-size padded output | aws-lc-rs — same backend as AES-GCM |
| **Hash** | SHA-2 (256/384/512) | RustCrypto `sha2` — widely reviewed, NOT CMVP-validated. `--features fips` does NOT swap SHA-2 to aws-lc-rs. |
| **Hash** | SHA-3, BLAKE2 | sha3 / blake2 crates — non-FIPS |
| **KDF** | HKDF-SHA256 | aws-lc-rs — FIPS backend with `--features fips`; validation depends on module version |
| **Password KDF** | Argon2id (RFC 9106) | RustCrypto `argon2` — non-FIPS; use PBKDF2 where FIPS is required |

> Details: [Algorithm Selection Guide](docs/ALGORITHM_SELECTION.md) · [NIST Compliance](docs/NIST_COMPLIANCE.md)

### Architecture

The unified API sits over a small set of composite operations, which sit over the NIST primitives, which sit over their backends:

```mermaid
block-beta
    columns 3

    block:API["Unified API"]:3
        columns 3
        encrypt["encrypt()"] decrypt["decrypt()"] sign["sign_with_key()"]
    end

    block:CONFIG["Configuration"]:3
        columns 3
        cc["CryptoConfig"] mode["CryptoMode"] level["SecurityLevel"]
    end

    block:HYBRID["Hybrid & PQ-Only Encryption"]:2
        columns 2
        henc["hybrid\nML-KEM + X25519\n+ HKDF + AES-GCM"]
        pqenc["pq_only\nML-KEM\n+ HKDF + AES-GCM"]
    end

    block:SIG["Signatures"]:1
        columns 1
        hsig["ML-DSA + Ed25519\nSLH-DSA · FN-DSA"]
    end

    block:PRIM["Primitives"]:3
        columns 5
        kem["ML-KEM\nFIPS 203"] dsa["ML-DSA\nFIPS 204"] slh["SLH-DSA\nFIPS 205"] fn["FN-DSA\ndraft FIPS 206"] sym["AES-GCM\nX25519 · Ed25519"]
    end

    block:BACK["Backends"]:3
        columns 3
        awslc["aws-lc-rs\n(FIPS opt-in)"] fips204["fips204 · fips205"] fndsa["fn-dsa · ed25519-dalek"]
    end

    style API fill:#3b82f6,stroke:#1d4ed8,color:#fff
    style CONFIG fill:#e2e8f0,stroke:#64748b
    style HYBRID fill:#10b981,stroke:#059669,color:#fff
    style SIG fill:#f59e0b,stroke:#d97706,color:#fff
    style PRIM fill:#e2e8f0,stroke:#94a3b8
    style BACK fill:#374151,stroke:#1f2937,color:#fff
```

---

## Verification

Multi-layered — each tier catches what the tier below cannot.

### Proof-level

| Tool | What it proves | Scope |
|------|----------------|-------|
| [SAW](https://github.com/awslabs/aws-lc-verification) (via aws-lc-rs) | Machine-checked correctness of C primitives | AES-GCM, HMAC, HKDF, SHA-2, ECDSA, ECDH — see [aws-lc-verification](https://github.com/awslabs/aws-lc-verification) for the up-to-date proof inventory |
| [Kani](https://github.com/model-checking/kani) | Bounded model checking of Rust code | 29 proofs; 18 PR-blocking, full suite scheduled nightly |

### Property-based, differential, attacker-chosen

| Tool | What it catches |
|------|-----------------|
| [Proptest](https://proptest-rs.github.io/proptest/) | Roundtrip, non-malleability, single-bit rejection invariants (40+ properties × 256+ cases) |
| Cross-impl differential | ML-KEM (fips203 vs aws-lc-rs, 600 round-trips/run), ML-DSA (fips204 vs pqcrypto-mldsa), SLH-DSA (fips205 vs pqcrypto-sphincsplus) — 21 tests |
| [Wycheproof](https://github.com/nicholasblaskey/wycheproof-rs) | 555 attacker-chosen vectors through our AES-GCM, ChaCha20-Poly1305, HMAC, HKDF wrappers |

### Constant-time (3-way gate, weekly)

| Tool | Methodology |
|------|-------------|
| Criterion | Qualitative wall-clock divergence between input classes |
| [DudeCT](https://eprint.iacr.org/2016/1123) | Welch's t-test; per-bench gates — `\|max t\| < 10` for HMAC verify (PRIMARY CT gate), `\|max t\| < 50` for hybrid `ct_eq` (regression sentry — ctgrind is authoritative on this pure-Rust path). See [`.github/workflows/dudect.yml`](.github/workflows/dudect.yml) for rationale. |
| ctgrind (Valgrind memcheck) | Marks secret bytes as uninit; fails on any branch or index depending on them |

### DoS, fuzz, sanitizers

- **Allocation budgets** — per-API-call ceiling on every crypto op, regression-gated via `stats_alloc`
- **36 libfuzzer targets** — AEAD, KEM, signatures, KDF, serialization, the FFI surface, DoS; weekly matrix; OSS-Fuzz scaffold in [`fuzz/oss-fuzz/`](fuzz/oss-fuzz/)
- **`cargo-mutants --in-diff`** — 80% score floor, PR-blocking on changed crypto files
- **Sanitizers** — ASan / TSan / LSan run weekly (Rust-side coverage); C-side uninitialized-read coverage for `aws-lc` lives in the upstream library's own CI, matching aws-lc-rs / ring / rustls / RustCrypto practice
- **`#![forbid(unsafe_code)]`** enforced at workspace level

> Full proof inventory: [Formal Verification](docs/FORMAL_VERIFICATION.md)

---

## Security

Designed under the assumption that any single algorithm may be broken — hybrid mode ensures an attacker must defeat both components. Key material is zeroized on drop, tag comparisons run in constant time, secret types have manual `Debug` impls that redact contents.

### Limitations

- **Not a CMVP-certified cryptographic module.** No CMVP backend exists for PQ signatures. Use `--features fips` for the subset that routes through aws-lc-rs.
- **Not independently audited.** Security researchers welcome to review.
- **Pre-1.0.** API may change between minor versions; see [CHANGELOG.md](CHANGELOG.md). CLI environment variables documented in [`latticearc-cli/README.md`](latticearc-cli/README.md).

### Reporting & upstream

- Report security issues to **Security@LatticeArc.com** — see [SECURITY.md](SECURITY.md)
- Upstream contributions: [aws-lc-rs#1029](https://github.com/aws/aws-lc-rs/pull/1029) (ML-KEM `DecapsulationKey` serialization, shipped in v1.16.0) · [aws-lc-rs#1034](https://github.com/aws/aws-lc-rs/pull/1034) (ML-DSA seed-based deterministic keygen, shipped in v1.16.0)

---

## Build

Requires Rust 1.100+ and a C/C++ compiler. FIPS builds also need CMake and Go.

```bash
cargo build                       # default
brew install cmake go             # macOS, FIPS prerequisites
# sudo apt install cmake golang-go build-essential  # Ubuntu
cargo build --features fips       # FIPS-validated backend
```

| Error | Fix |
|-------|-----|
| `CMake not found` | Install CMake (FIPS only) |
| `Go not found` | Install Go 1.18+ (FIPS only) |
| `cc not found` (Linux) | `sudo apt install build-essential` |
| Long initial build | First build compiles AWS-LC from source (~2-3 min) |

### Platform support

| Target | CI coverage | FIPS |
|---|---|:---:|
| `x86_64-unknown-linux-gnu` | Built; full test matrix (`ci.yml`) | yes |
| `aarch64-apple-darwin`, `x86_64-pc-windows-msvc` | Built; integration and CLI tests (`ci.yml`) | yes |
| `aarch64-apple-ios-sim` | Built; unit, integration and KAT/CAVP tests run on an iOS simulator (`mobile.yml`) | no |
| `aarch64-apple-ios` | Built; test binaries linked, not executed (no device in CI) | no |
| `x86_64-linux-android` | Built; unit, integration and KAT/CAVP tests run on an API 28 emulator (`mobile.yml`) | no |
| `aarch64-linux-android` | Built; test binaries linked, not executed (no arm64 emulator in CI) | no |

The mobile targets are non-FIPS only: aws-lc-rs does not support its FIPS backend on iOS or
Android. Setup, environment variables and limits are in [docs/MOBILE.md](docs/MOBILE.md).

### Cargo features

| Feature | Default | Effect |
|---|:---:|---|
| `fips` | off | Routes AES-GCM, ML-KEM, X25519, HKDF through the aws-lc-rs FIPS backend (module validation is version-dependent; see above). Required for `ComplianceMode::Fips140_3` / `Cnsa2_0`. SHA-2 stays on RustCrypto `sha2`. Transitively enables `fips-self-test` and `fips-strict-integrity`. |
| `fips-self-test` | off | Power-up KAT self-tests for FIPS-boundary algorithms (ML-KEM, AES-GCM, ML-DSA, SLH-DSA). |
| `tracing-init` | off | Exposes `init_tracing[_with_file]` helpers. Libraries must NOT enable this — subscriber init belongs in the binary. Enabled by `latticearc-cli`. |
| `secret-mlock` | off | `mlock(2)` / `VirtualLock` for heap-backed `SecretVec` buffers — prevents swap and core-dump exposure. |
| `kat-test-vectors` | off | **Test-only.** Exposes `AeadCipher::new_allow_weak_key` to reproduce NIST AES-GCM Test Cases 1 & 2 (all-zero key). |
| `perf` | off | Benchmarking/metrics module (`latticearc::perf`) — bench scaffolding with no production consumer; enable only for perf tooling. |

### Migration

LatticeArc is pre-1.0; each minor version may ship breaking changes. See [CHANGELOG.md](CHANGELOG.md) for the authoritative per-release breaking-change list with rationale.

Stored data is treated differently from the API: the formats listed in [WIRE_FORMAT.md](docs/WIRE_FORMAT.md#stored-formats) stay readable in every later release.

---

## Documentation

| Document | Description |
|----------|-------------|
| [Algorithm Selection Guide](docs/ALGORITHM_SELECTION.md) | Use-case tables, security-level mapping, compliance modes |
| [Unified API Guide](docs/UNIFIED_API_GUIDE.md) | Zero-trust sessions, all 22 use cases, PQ-only mode |
| [Key Format Specification](docs/KEY_FORMAT.md) | LatticeArc Portable Key (LPK) schema, JSON + CBOR |
| [Binary Wire Format](docs/WIRE_FORMAT.md) | Versioned binary encoding for hybrid keys, ciphertexts and signatures; compatibility policy |
| [Encryption Formats](docs/ENCRYPTION_FORMATS.md) | Byte-level specification of the streaming AEAD, the committing key wrap, the hybrid KEM, hybrid ciphertexts, hybrid signatures and signing key seeds, with test vectors |
| [Ecosystem Map](docs/ECOSYSTEM.md) | Comparison with OpenSSL, aws-lc-rs, liboqs, RustCrypto, age, Sequoia |
| [NIST Compliance](docs/NIST_COMPLIANCE.md) | Per-algorithm FIPS conformance status |
| [Formal Verification](docs/FORMAL_VERIFICATION.md) | Complete Kani proof inventory |
| [Design & Architecture](docs/DESIGN.md) | Crate structure, module boundaries, design decisions |
| [Design Patterns](docs/DESIGN_PATTERNS.md) | Config, crypto safety, and testing patterns |
| [CLI Reference](latticearc-cli/README.md) | Full `latticearc-cli` command reference |
| [Swift and Kotlin Bindings](docs/FFI.md) | `latticearc-ffi` API map, XCFramework and Android packaging, API freeze |

## License & Contributing

Apache 2.0 — see [LICENSE](LICENSE). Contributions welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

The modified UniFFI crates in [`vendor/`](vendor/README.md) stay under the Mozilla Public License 2.0. They are
used by the Swift and Kotlin bindings only, not by the published `latticearc` crate.
