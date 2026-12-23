# Dependency Justification Document

**Project:** LatticeArc - Post-Quantum Cryptography Library
**Version:** 0.20.2
**Date:** 2026-12-18 (release commit)
**SBOM Format:** CycloneDX 1.5, SPDX 2.3

## Executive Summary

All dependencies vetted for security (audits, memory safety), licensing (Apache/MIT/BSD — no copyleft), standards compliance (FIPS 203–205, draft 206), and supply chain (crates.io only). **445 lockfile entries across 418 distinct crates** — the two numbers differ because several crates resolve at two major versions at once; see "Crates resolved at two major versions" below.

```mermaid
flowchart TB
    subgraph "latticearc"
        LA[LatticeArc 0.20.2 target]
    end

    subgraph "FIPS-Validated"
        AWSLC["aws-lc-rs 1.20.0\nML-KEM · AES-GCM · HKDF · X25519"]
    end

    subgraph "NIST PQ Signatures"
        F204["fips204 0.5.2\nML-DSA"]
        F205["fips205 0.5.0\nSLH-DSA"]
        FNDSA["fn-dsa 0.3.0\nFN-DSA"]
    end

    subgraph "Classical Crypto"
        DALEK["ed25519-dalek\nEd25519"]
        CHA["chacha20poly1305\nChaCha20-Poly1305"]
    end

    subgraph "Memory Safety"
        ZERO["zeroize · subtle"]
    end

    LA --> AWSLC
    LA --> F204
    LA --> F205
    LA --> FNDSA
    LA --> DALEK
    LA --> CHA
    LA --> ZERO

    classDef main fill:#8b5cf6,stroke:#6d28d9,color:#fff
    classDef fips fill:#10b981,stroke:#059669,color:#fff
    classDef nist fill:#3b82f6,stroke:#1d4ed8,color:#fff
    classDef cl fill:#f59e0b,stroke:#d97706,color:#fff
    classDef safety fill:#ef4444,stroke:#b91c1c,color:#fff

    class LA main
    class AWSLC fips
    class F204,F205,FNDSA nist
    class DALEK,CHA cl
    class ZERO safety
```

---

## Critical Cryptographic Dependencies

### Post-Quantum Cryptography (NIST Standards)

#### 1. aws-lc-rs (v1.20.0)
- **Purpose**: Core crypto backend — ML-KEM (FIPS 203), AES-GCM, HKDF, X25519
- **Justification**:
  - AWS's cryptographic library with FIPS 140-3 validation (with `--features fips`)
  - FIPS 203 ML-KEM for key encapsulation (Implementation: aws-lc-rs `kem`
    module, validated against CAVP test vectors in `tests/tests/fips_kat_*.rs`)
  - Provides AES-GCM, HKDF, and X25519 for symmetric/key-exchange operations
  - Industry-standard choice for regulated environments
  - Memory-safe Rust API over aws-lc (BoringSSL fork)
  - Always requires a C/C++ compiler; FIPS builds additionally require CMake + Go
- **License**: ISC AND (Apache-2.0 OR ISC)
- **Security Audit**: `fips` builds vendor the AWS-LC-FIPS 4.x module (lab
  validation complete, NIST certificate in process on the CMVP list); the
  3.x line (aws-lc-rs <1.18) holds issued certificates #5314/#5298
- **Usage**: `latticearc::primitives` (KEM, AEAD, HKDF), `latticearc::hybrid`, `latticearc::unified_api`

#### 2. aws-lc-sys (v0.44.0)
- **Purpose**: FFI bindings to AWS-LC native library
- **Justification**:
  - Required by aws-lc-rs for native cryptographic operations
  - Provides access to FIPS-validated implementations
  - Maintained by AWS with enterprise security guarantees
- **License**: ISC AND (Apache-2.0 OR ISC) AND OpenSSL
- **Security Audit**: Part of AWS-LC FIPS validation
- **Usage**: Transitive dependency via aws-lc-rs

#### 3. fips204 (=v0.5.2, exact pin)
- **Purpose**: ML-DSA (Module-Lattice Digital Signature Algorithm) - FIPS 204
- **Justification**:
  - Pure Rust implementation of ML-DSA (Dilithium)
  - Primary post-quantum signature scheme
  - Audited by cryptography experts
  - No unsafe code, constant-time operations
  - aws-lc-rs 1.18 stabilized its ML-DSA API (our PRs #1029/#1034 shipped in
    v1.16.0), but the stable API is empty-context-only; migration is blocked
    on FIPS 204 context-string support in the Rust wrapper (#17)
- **License**: MIT OR Apache-2.0
- **Security Audit**: Independent cryptographic review
- **Usage**: `latticearc::primitives` (signatures), `latticearc::unified_api`
- **Version pin policy**: Pinned with `=` (exact). The `0.x.y` series
  has shipped breaking API changes within minor bumps; a silent
  `cargo update` could regress signature verification for downstream
  consumers on a fresh resolve. Bump intentionally and re-run the FIPS
  validation suite when updating.
- **0.5.2 (LatticeArc 0.20.2)**: published less than 7 days before the
  release and taken early, as a single-crate exception to the registry
  cooldown, because it fixes RUSTSEC-2026-0707 / GHSA-p9j3-gfcv-m6fg. On
  some targets (Cortex-M0, M0+ and M23, some Cortex-M3 and M4 builds, RISC-V,
  s390x, big-endian PowerPC, i586) the compiler turned masks on secret
  coefficients into branches. The advisory lists x86_64 and aarch64 release
  builds as not affected. The published crate was compared file by file with
  the upstream git tag v0.5.2: only the files that `cargo package` writes or
  normalises differ. The source change is confined to three files and does not
  change any key or signature.
- **0.5.1 (LatticeArc 0.20.1)**: published less than 7 days before the
  release (LatticeArc 0.20.1 takes the newest version of every dependency,
  each checked as described in the CHANGELOG), for two security fixes in builds with `overflow-checks = true`: RUSTSEC-2026-0682 /
  GHSA-qm6h-6xvj-x26r (a possible 32-bit overflow when verifying a chosen key
  and signature) and GHSA-76g4-mq38-7mcv (signing compiled to branches on
  secret coefficients). The published crate was compared file by file with
  the upstream git tag v0.5.1: only the `Cargo.toml` normalisation,
  `.cargo_vcs_info.json` and the `Cargo.lock` that `cargo package` writes
  differ. HashML-DSA now goes through the crate's `try_hash_sign_with_seed` /
  `hash_verify`, which take the digest and the DER-encoded OID; the removed
  `_internal_sign` / `_internal_verify` hooks are no longer used. Keys and
  signatures are byte-for-byte unchanged against 0.4.6.

#### 4. fips205 (=v0.5.0, exact pin)
- **Purpose**: SLH-DSA (Stateless Hash-based Digital Signature Algorithm) - FIPS 205
- **Justification**:
  - Stateless hash-based signatures (SPHINCS+)
  - Conservative fallback option (hash-based = well-understood)
  - Required for high-assurance environments
  - Minimal assumption security (only hash function security)
- **License**: MIT OR Apache-2.0
- **Security Audit**: Audited implementation
- **Usage**: `latticearc::primitives` (signatures), hybrid schemes
- **0.5.0 (LatticeArc 0.20.1)**: `SerDes::try_from_bytes` takes the key array
  by value; LatticeArc's call sites changed accordingly, nothing else. Keys
  from fixed seeds and deterministic and hedged signatures (fixed RNG stream)
  for SHAKE-128s, -192s and -256s are byte-for-byte unchanged against 0.4.1,
  and signatures verify across the two versions in both directions. Signing
  time no longer depends on the message digest. LatticeArc does not use the
  HashSLH-DSA API, whose signature changed in this release.

#### 5. fips203 (=v0.5.0, exact pin, test-only)
- **Purpose**: ML-KEM (Module-Lattice Key Encapsulation Mechanism) - FIPS 203
- **Justification**:
  - Pure Rust ML-KEM implementation for fallback/verification
  - Complements aws-lc-rs for testing and validation
  - Used in `latticearc-tests` for CAVP test vectors
- **License**: MIT OR Apache-2.0
- **Security Audit**: Independent review
- **Usage**: `latticearc-tests` (test vectors)
- **0.5.0 (LatticeArc 0.20.1)**: public API unchanged. Decapsulation now rounds
  Decompress as FIPS 203 eq. 4.8 requires (0.4.x rounded up, which only a
  crafted key pair could observe) and a decapsulation key with a secret
  coefficient of q or more is refused. Keys, ciphertexts and shared secrets
  from fixed seeds for all three parameter sets are byte-for-byte unchanged
  against 0.4.3, including implicit rejection of altered ciphertexts.

#### 6. fn-dsa (v0.3.0)
- **Purpose**: FN-DSA (FFT-based Lattice Signatures) - draft FIPS 206
- **Justification**:
  - Falcon signature scheme implementation
  - Smallest signature size among PQC schemes
  - Critical for bandwidth-constrained environments
  - Partial FIPS validation (in progress)
- **License**: Unlicense (public domain)
- **Security Audit**: Partial validation
- **Usage**: `latticearc::primitives` (compact signatures)

---

## Symmetric Cryptography & AEAD

#### 7. aes-gcm (v0.11.0) — test-only
- **Purpose**: AES-GCM cross-library validation in tests
- **Justification**:
  - NIST SP 800-38D standard implementation (RustCrypto)
  - Used in `latticearc-tests` for cross-library AES-GCM validation against aws-lc-rs
  - NOT used in production — all production AES-GCM goes through `aws_lc_rs::aead`
- **License**: Apache-2.0 OR MIT
- **Security Audit**: RustCrypto audited
- **Usage**: `latticearc-tests` only (cross-library validation)

#### 8. chacha20poly1305 (v0.11.0)
- **Purpose**: ChaCha20-Poly1305 AEAD cipher
- **Justification**:
  - RFC 8439 standard
  - Better performance on platforms without AES-NI
  - Used in TLS 1.3 and modern protocols
  - Constant-time software implementation
- **License**: Apache-2.0 OR MIT
- **Security Audit**: RustCrypto audited
- **Usage**: `latticearc::primitives` (AEAD)

#### 9. aes (=v0.9.4, exact pin)
- **Purpose**: Low-level AES block cipher
- **Justification**:
  - Block cipher behind AES-CMAC (NIST SP 800-38B)
  - Hardware acceleration support
  - Constant-time implementation
- **License**: Apache-2.0 OR MIT
- **Security Audit**: RustCrypto
- **Usage**: `latticearc::primitives::mac::cmac` (direct); also via `aes-gcm` in `latticearc-tests`
- **0.9.4 (LatticeArc 0.20.1)**: smaller round-key layout in the software
  backend; no API change. The CMAC known-answer tests pass with the default
  backend and with the software backend forced (`--cfg aes_backend="soft"`).

#### 10. chacha20 (v0.10.1)
- **Purpose**: ChaCha20 stream cipher
- **Justification**:
  - Core of ChaCha20-Poly1305
  - RFC 8439 compliant
  - Software-friendly constant-time
- **License**: Apache-2.0 OR MIT
- **Security Audit**: RustCrypto
- **Usage**: Transitive via chacha20poly1305

---

## Cryptographic Primitives

#### 11. sha2 (=v0.11.3, v0.10.9 transitive)
- **Purpose**: SHA-256, SHA-384, SHA-512 hash functions
- **Justification**:
  - FIPS 180-4 standard
  - Required for FIPS compliance
  - Used in key derivation, signatures, MACs
  - Hardware acceleration (SHA extensions)
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: `latticearc::primitives` (hash, KDF)

#### 12. sha3 (v0.11.0, v0.10.9 transitive)
- **Purpose**: SHA-3 and SHAKE hash functions
- **Justification**:
  - FIPS 202 standard
  - Required for some PQC algorithms
  - Keccak-based (different from SHA-2)
  - Used in ML-KEM, ML-DSA internally
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: Transitive via PQC crates

#### 13. blake2 (v0.10.6)
- **Purpose**: BLAKE2b/2s hash functions
- **Justification**:
  - RFC 7693 standard
  - Faster than SHA-2 in software
  - Used in modern protocols (Zcash, Wireguard)
  - Keyed hashing support
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: `latticearc::primitives` (hash options)

#### 14. digest (v0.11.3, v0.10.7 transitive)
- **Purpose**: Common hash function traits
- **Justification**:
  - Unified interface for all hash functions
  - Enables algorithm-agnostic code
  - Required by RustCrypto ecosystem
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: All hash-using crates

#### 15. hkdf (v0.13.0)
- **Purpose**: HKDF key derivation function
- **Justification**:
  - RFC 5869 standard
  - Extract-then-Expand KDF pattern
  - Used in hybrid encryption, key agreement
  - Critical for TLS 1.3
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: `latticearc::primitives` (KDF), `latticearc::hybrid`

---

## Memory Safety & Side-Channel Protection

#### 17. zeroize (v1.9.0)
- **Purpose**: Secure memory zeroing
- **Justification**:
  - **Critical for security**: Prevents key material leakage
  - Compiler-barrier protection against optimization removal
  - Derive macros for automatic cleanup
  - Required by FIPS and security best practices
  - Used by all cryptographic types
- **License**: Apache-2.0 OR MIT
- **Security Audit**: Widely reviewed
- **Usage**: All cryptographic modules (keys, secrets)

#### 18. zeroize_derive (v1.5.0)
- **Purpose**: Derive macro for Zeroize trait
- **Justification**:
  - Automatic implementation for structs
  - Reduces human error in cleanup code
  - Ensures all fields are zeroized
- **License**: Apache-2.0 OR MIT
- **Security Audit**: Part of zeroize
- **Usage**: `latticearc::primitives`, `latticearc::unified_api`

#### 19. subtle (v2.6.1)
- **Purpose**: Constant-time operations
- **Justification**:
  - **Critical for security**: Side-channel resistance
  - Constant-time comparisons for keys/MACs
  - Conditional assignment without branching
  - Prevents timing attacks
  - Used by all signature verification
- **License**: BSD-3-Clause
- **Security Audit**: dalek-cryptography
- **Usage**: ALL cryptographic verification code

---

## Random Number Generation

#### 20. rand (v0.10.2, v0.9.5 dev-only)
- **Purpose**: Random number generation
- **Justification**:
  - Rust ecosystem standard RNG
  - Cryptographically secure sources (getrandom)
  - Required for key generation, nonces
  - The second version in the lockfile is dev-only; see "Crates resolved at
    two major versions" for why each version is present
- **License**: MIT OR Apache-2.0
- **Security Audit**: Widely used
- **Usage**: `latticearc`, `latticearc-cli`, `latticearc-tests` (0.10.2);
  `proptest` dev-dependency only (0.9.5)

#### 21. rand_core (v0.10.1, v0.6.4 bridge, v0.9.5 dev-transitive)
- **Purpose**: Core RNG traits
- **Justification**:
  - Minimal trait definitions
  - Used by all RNG implementations
  - Enables custom RNG sources
- **License**: MIT OR Apache-2.0
- **Security Audit**: Part of rand
- **Usage**: All RNG-using crates

#### 22. rand_chacha (v0.10.0, v0.9.0 dev-transitive)
- **Purpose**: ChaCha-based CSPRNG
- **Justification**:
  - Cryptographically secure PRNG
  - Fast and portable
  - Used internally by rand
- **License**: MIT OR Apache-2.0
- **Security Audit**: Part of rand
- **Usage**: Transitive via rand

#### 23. getrandom (v0.4.3, v0.3.4 and v0.2.17 transitive)
- **Purpose**: OS random number source
- **Justification**:
  - Access to OS CSPRNG (/dev/urandom, BCryptGenRandom, etc.)
  - Platform-independent interface
  - Required for secure key generation
- **License**: MIT OR Apache-2.0
- **Security Audit**: Part of rand ecosystem
- **Usage**: All key generation code

---

## Supporting Cryptographic Libraries

#### 24. crypto-bigint (v0.7.5)
- **Purpose**: Constant-time big integer arithmetic
- **Justification**:
  - Used by PQC implementations
  - Constant-time operations
  - No heap allocations
- **License**: Apache-2.0 OR MIT
- **Security Audit**: RustCrypto
- **Usage**: Transitive via PQC crates

#### 25. crypto-common (v0.1.7, v0.2.2 transitive)
- **Purpose**: Common cryptographic traits
- **Justification**:
  - Shared types across RustCrypto
  - Key/IV/Nonce abstractions
  - Algorithm parameter types
- **License**: MIT OR Apache-2.0
- **Security Audit**: RustCrypto
- **Usage**: Transitive via crypto crates

#### 26. fiat-crypto (v0.3.0)
- **Purpose**: Formally verified field arithmetic
- **Justification**:
  - **Formal verification**: Generated from Coq proofs
  - Used in curve25519-dalek
  - Mathematical correctness guarantees
- **License**: MIT OR Apache-2.0 OR BSD-1-Clause
- **Security Audit**: Formally verified
- **Usage**: Transitive via curve operations

#### 27. p256 (v0.14.0) and hash2curve (v0.14.0)
- **Purpose**: NIST P-256 field and group arithmetic for RFC 9380
  hash-to-curve (`primitives::ec::hash_to_curve`, suite
  `P256_XMD:SHA-256_SSWU_RO_`)
- **Justification**:
  - aws-lc-rs exposes no hash-to-curve API. The AWS-LC C library has
    `EC_hash_to_curve_p256_xmd_sha256_sswu`, but reaching it would need
    `unsafe` FFI, which the crate forbids
  - RustCrypto `elliptic-curves`, the same project as the `p384` and `k256`
    crates already in the tree, and the same 0.14 generation, so it shares
    `elliptic-curve`, `primeorder` and `primefield` with them (two new
    lockfile entries: `p256`, `hash2curve`)
  - Pure Rust: both crates declare `#![forbid(unsafe_code)]`
  - Built with `default-features = false, features = ["arithmetic",
    "hash2curve"]`: no ECDSA, PEM or precomputed tables. ECDSA over P-256
    goes through aws-lc-rs
  - Callers that hash secret inputs to the curve (for example an OPRF
    client's private input) should treat the timing behaviour as unaudited
  - Correctness pinned by the five RFC 9380 Appendix J.1.1 vectors
  - Pinned to the 0.14 minor line (`version = "0.14.0"`, caret within 0.14)
- **License**: Apache-2.0 OR MIT
- **Security Audit**: none. The `p256` README states that its elliptic
  curve arithmetic "has never been independently audited", and `hash2curve`
  has no published audit either. The exposure is limited: hash-to-curve here
  processes public inputs only (message and DST), so the constant-time
  properties the README cautions about do not protect any secret, and the
  output is checked against the RFC 9380 vectors and fuzzed
  (`fuzz_hash_to_curve`)
- **FIPS**: outside the aws-lc-rs module boundary; hash-to-curve is not an
  approved algorithm
- **Usage**: `latticearc::primitives::ec::hash_to_curve`

---

## Crates resolved at two major versions

`Cargo.lock` holds 445 entries across 418 distinct crates. The gap is a set of
crates that resolve at more than one major simultaneously. Every case below was
confirmed with `cargo tree -i <crate>@<version> --workspace --all-features`;
none is accidental, and none is resolvable from our own manifests alone.

### RustCrypto 0.10 generation

Our direct dependencies are all on the 0.11 generation (`sha2 0.11`,
`sha3 0.11`, `hmac 0.13`, `hkdf 0.13`, `digest 0.11`). The 0.10 generation is
held in the graph by dependencies that have not migrated:

| Retained version | Pulled in by |
|------------------|--------------|
| `sha2 0.10.9` | `fips205` |
| `sha3 0.10.9` | `fips203`, `fips204`, `fips205` |
| `digest 0.10.7` | `blake2`, `sha2 0.10`, `sha3 0.10` |
| `crypto-common 0.1.7` | `digest 0.10.7` |

The dalek crates and the RustCrypto elliptic-curve stack moved to the 0.11
generation in 0.11.0 (#46, dalek 3.0 / EC 0.14). The remaining holdouts are
`fips204`/`fips205` (and `blake2`); collapsing them is tracked in #17 (ML-DSA
via aws-lc-rs) and upstream fips205/blake2 releases.

### Random number generation

| Version | Why it is present |
|---------|-------------------|
| `rand 0.10.5` | workspace direct dependency |
| `rand 0.9.5` | dev-only, via `proptest` |
| `rand_core 0.10.1` | workspace direct dependency |
| `rand_core 0.6.4` | deliberate aliased bridge (`rand_core_0_6`) for `fn-dsa`, `fips204`, and `fips205`, whose latest stable releases pre-date the `rand_core 0.9` API |
| `rand_core 0.9.5` | dev-only, via `proptest` / `rand 0.9.5` |
| `rand_chacha 0.10.0` | workspace direct dependency |
| `rand_chacha 0.9.0` | dev-only, via `rand 0.9.5` |
| `getrandom 0.4.4` | workspace direct dependency (and via `rand_core 0.10.1`) |
| `getrandom 0.3.4` | via `rand_core 0.9.5` and `pqcrypto-internals` (dev) |
| `getrandom 0.2.17` | via `rand_core 0.6.4` |

`rand 0.8` is no longer present in the graph.

### parking_lot

| Version | Why it is present |
|---------|-------------------|
| `parking_lot 0.13.0` (`lock_api 0.5.0`, `parking_lot_core 0.10.0`, `redox_syscall 0.9.5`) | direct dependency of `latticearc` and `latticearc-tests` |
| `parking_lot 0.12.5` (`lock_api 0.4.14`, `parking_lot_core 0.9.12`, `redox_syscall 0.5.18`) | test graph only: `tokio` (`full` feature) has not moved to 0.13 |

The published `latticearc` crate resolves only `parking_lot 0.13`.

---

## Workspace Structure

The workspace contains 4 crates (consolidated from 11 in v0.1.0; `latticearc-ffi` added in 0.13.0):

#### latticearc (v0.20.2) — Single publishable crate
- **Purpose**: All cryptographic functionality in one crate
- **Modules**: `types`, `prelude`, `primitives`, `hybrid`, `unified_api`, `zkp`, `perf`
- **License**: Apache-2.0
- **Published to**: crates.io as `latticearc`

#### latticearc-cli (v0.20.2) — CLI binary (publish = false)
- **Purpose**: Command-line tool for key generation, signing, encryption, hashing
- **License**: Apache-2.0
- **Usage**: End-user binary, CI/CD pipelines

#### latticearc-tests (v0.20.2) — Test-only crate (publish = false)
- **Purpose**: CAVP validation, NIST KAT vectors, integration tests, FIPS compliance
- **License**: Apache-2.0
- **Usage**: CI/CD, development only

#### latticearc-ffi (v0.20.2) — Swift and Kotlin bindings (publish = false)
- **Purpose**: UniFFI-generated C ABI over the mobile core; shipped as an XCFramework and Android `jniLibs` built by `scripts/ffi/`
- **Added dependencies**: `uniffi` 0.33.0 (MPL-2.0, pinned) at runtime; `uniffi_bindgen` and its template engine only behind the optional `bindgen` feature (brings the allowed informational advisory RUSTSEC-2026-0374, `basic-toml`)
- **License**: Apache-2.0
- **Usage**: iOS and Android applications through the generated bindings

---

## Dependency Selection Criteria

### 1. Security First
- FIPS validation where required (ML-KEM, AES-GCM)
- Independent security audits (RustCrypto, dalek)
- Formal verification where available (fiat-crypto)
- Memory safety (pure Rust, zeroize, subtle)
- Active vulnerability response

### 2. Standards Compliance
- NIST FIPS 203/204/205/206 (PQC)
- NIST SP 800-38D, 800-132 (symmetric)
- RFC standards (8439, 5869, 7693, 8018)
- W3C DID (zero-trust)

### 3. Licensing Compatibility
- Apache 2.0 / MIT dual licensing preferred
- BSD, ISC acceptable
- No copyleft (GPL, LGPL, AGPL)
- Verified via cargo-deny

### 4. Supply Chain Security
- Only crates.io sources
- Dependency tree audited
- cargo-audit integration
- SBOM generation (CycloneDX, SPDX)

### 5. Maintenance & Support
- Active development
- Responsive maintainers
- Enterprise backing (AWS, RustCrypto)
- Long-term viability

---

## Risk Assessment

### High-Risk Dependencies (Require Monitoring)

1. **fips204, fips205, fn-dsa** (Pure Rust PQC)
   - **Risk**: Not yet FIPS-validated
   - **Mitigation**: Regular updates, tracking aws-lc-rs integration
   - **Timeline**: aws-lc-rs 1.18 (2026-08) stabilized ML-DSA, but without
     FIPS 204 context-string support; migration blocked on upstream Rust
     plumbing (#17)

2. **fn-dsa** (Unlicense)
   - **Risk**: Public domain may have patent concerns
   - **Mitigation**: Legal review, NIST draft FIPS 206 compliance
   - **Timeline**: Ongoing monitoring

### Medium-Risk Dependencies

1. **Multiple rand versions** (0.10.2 primary; 0.9.5 dev-only; rand_core 0.6 bridge)
   - **Risk**: Version fragmentation
   - **Mitigation**: primary stack unified on 0.10; the 0.6 bridge is a
     deliberate alias for fn-dsa/fips204/fips205 (see RNG table above)
   - **Timeline**: collapses when the PQ signature crates move off rand_core 0.6

2. **Transitive dependencies** (386 external crates)
   - **Risk**: Supply chain complexity
   - **Mitigation**: cargo-audit, cargo-deny, SBOM tracking
   - **Timeline**: Continuous monitoring

### Low-Risk Dependencies

All RustCrypto crates (sha2, blake2, aes-gcm, etc.) - well-audited, widely used, actively maintained.

---

## Compliance Mapping

| Standard | Dependencies | Status |
|----------|-------------|--------|
| FIPS 203 (ML-KEM) | aws-lc-rs, fips203 | ✅ AWS-LC FIPS module (4.x certificate in process) |
| FIPS 204 (ML-DSA) | fips204 | ⏳ aws-lc-rs stable API lacks context strings (#17) |
| FIPS 205 (SLH-DSA) | fips205 | ✅ Audited |
| draft FIPS 206 (FN-DSA) | fn-dsa | 🔄 Partial |
| FIPS 180-4 (SHA-2) | sha2, aws-lc-rs | ✅ Validated |
| FIPS 202 (SHA-3) | sha3 | ✅ Standard |
| SP 800-38D (AES-GCM) | aws-lc-rs (production), aes-gcm (tests only) | ✅ Validated |
| RFC 8439 (ChaCha20) | chacha20poly1305 | ✅ Standard |
| RFC 5869 (HKDF) | hkdf | ✅ Standard |

---

## Conclusion

All dependencies in the LatticeArc project have been carefully selected based on:
- **Security**: Cryptographic correctness, audits, memory safety
- **Standards**: NIST, FIPS, RFC compliance
- **Licensing**: Apache/MIT compatible, no copyleft
- **Maintenance**: Active development, enterprise backing
- **Supply Chain**: Verified sources, audit tools

The dependency tree is regularly monitored via:
- `cargo audit` (vulnerability scanning)
- `cargo deny` (license/source validation)
- SBOM generation (CycloneDX, SPDX)
- CI/CD security gates

For questions or concerns, contact: Security@LatticeArc.com

---

**Document Version:** 2.1
**Last Updated:** 2026-08-09
**Next Review:** 2026-11-09 (quarterly)
