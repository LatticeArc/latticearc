# LatticeArc API Documentation

**Version**: 0.11.0 | **License**: Apache 2.0

---

## Overview

LatticeArc provides three levels of API abstraction:

```mermaid
flowchart TB
    subgraph "Level 1 — Unified API"
        L1["encrypt() / decrypt()\nsign_with_key() / verify()"]
    end

    subgraph "Level 2 — Hybrid API"
        L2["encrypt(EncryptKey::Hybrid) / decrypt(DecryptKey::Hybrid)\nsign_hybrid() / verify_hybrid_signature()"]
    end

    subgraph "Level 3 — Primitives API"
        L3["MlKem::encapsulate()\nMlDsaSecretKey::sign()\nAesGcm256::encrypt()"]
    end

    subgraph "Audited Backends"
        L4["aws-lc-rs · fips204 · fips205 · fn-dsa · ed25519-dalek"]
    end

    L1 -->|"auto-selects"| L2
    L2 -->|"composes"| L3
    L3 -->|"calls"| L4

    classDef simple fill:#3b82f6,stroke:#1d4ed8,color:#fff
    classDef hybrid fill:#8b5cf6,stroke:#6d28d9,color:#fff
    classDef prim fill:#f59e0b,stroke:#d97706,color:#fff
    classDef backend fill:#6b7280,stroke:#374151,color:#fff

    class L1 simple
    class L2 hybrid
    class L3 prim
    class L4 backend
```

| API Level | Description | Use Case |
|-----------|-------------|----------|
| **Unified API** | Simple, high-level interface | Quick integration, developers new to crypto |
| **Hybrid API** | Mid-level, explicit PQ+classical | Production applications, custom configurations |
| **Primitives API** | Low-level, fine-grained control | Cryptographic experts, performance optimization |

---

## Migration Guide

### From OpenSSL

```c
// Before (OpenSSL — 8 lines, manual memory management)
EVP_PKEY *key = EVP_PKEY_new();
EVP_PKEY_assign_RSA(key, RSA_generate_key(2048, 65537, NULL, NULL));
unsigned char *encrypted = malloc(256);
int encrypted_len = RSA_public_encrypt(data_len, data, encrypted,
    EVP_PKEY_get0_RSA(key), RSA_PKCS1_OAEP_PADDING);
```

```rust
// After (LatticeArc — 2 lines, quantum-safe)
use latticearc::{CryptoConfig, CryptoScheme, EncryptKey, encrypt};

let key = latticearc::primitives::rand::random_bytes(32);
let encrypted = encrypt(data, EncryptKey::Symmetric(&key),
    CryptoConfig::new().force_scheme(CryptoScheme::Symmetric))?;
```

### From libsodium

```c
// Before (libsodium)
unsigned char pk[crypto_box_PUBLICKEYBYTES], sk[crypto_box_SECRETKEYBYTES];
crypto_box_keypair(pk, sk);
crypto_box_easy(encrypted, msg, msg_len, nonce, pk, sk);
```

```rust
// After (LatticeArc — hybrid PQ + classical)
let (pk, sk) = generate_hybrid_keypair()?;
let encrypted = encrypt(data, EncryptKey::Hybrid(&pk), CryptoConfig::new())?;
```

### From Bouncy Castle (Java)

```java
// Before (Bouncy Castle)
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
keyGen.initialize(256);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey);
byte[] encrypted = cipher.doFinal(plaintext);
```

```rust
// After (LatticeArc)
use latticearc::{CryptoConfig, CryptoScheme, EncryptKey, encrypt};

let key = latticearc::primitives::rand::random_bytes(32);
let encrypted = encrypt(data, EncryptKey::Symmetric(&key),
    CryptoConfig::new().force_scheme(CryptoScheme::Symmetric))?;
```

---

## Unified API

### Encryption

```rust
use latticearc::{encrypt, decrypt, CryptoConfig, CryptoScheme, UseCase, SecurityLevel,
                 EncryptKey, DecryptKey};

// Simple symmetric encryption
let key = latticearc::primitives::rand::random_bytes(32);
let config = CryptoConfig::new().force_scheme(CryptoScheme::Symmetric);
let encrypted = encrypt(data, EncryptKey::Symmetric(&key), config)?;

// Hybrid encryption with use case selection (recommended)
let (pk, sk) = latticearc::generate_hybrid_keypair()?;
let encrypted = encrypt(data, EncryptKey::Hybrid(&pk), CryptoConfig::new()
    .use_case(UseCase::FileStorage))?;

// Hybrid encryption with security level
let encrypted = encrypt(data, EncryptKey::Hybrid(&pk), CryptoConfig::new()
    .security_level(SecurityLevel::Maximum))?;

// Decryption
let decrypted = decrypt(&encrypted, DecryptKey::Hybrid(&sk), CryptoConfig::new())?;
```

### Signatures

```rust
use latticearc::{generate_signing_keypair, sign_with_key, verify, CryptoConfig};

let config = CryptoConfig::new();
let kp = generate_signing_keypair(config.clone())?;
let signed_data = sign_with_key(
    data,
    kp.expose_secret_key(),
    kp.public_key(),
    config.clone(),
)?;
// Embedded-key verify (see warning + `verify_with_anchor` below for
// production trust-anchor pinning).
let is_valid = verify(&signed_data, config)?;
```

> ⚠️ **Trust-anchor note (`verify` vs `verify_with_anchor`).**
> `verify(&signed, config)` checks the signature against the public key
> the envelope itself carries. For envelopes delivered over an untrusted
> channel, this is **not** the same as "the signature was made by the
> key I trust" — an attacker who forges a complete
> `(public_key, secret_key, signature)` triple under their own key would
> see `Ok(true)` from `verify`. Use [`verify_with_anchor`](#trust-anchor-verification)
> when the caller has an external trust anchor (CA pin, configured
> operator key, prior TOFU record). `verify` is appropriate when the
> envelope's embedded public key is itself the trust root (e.g.,
> content-addressed key distribution) or when the surrounding protocol
> pins the key by some other means.

#### Trust-anchor verification

```rust
use latticearc::{verify_with_anchor, CryptoConfig};

// `trust_anchor_pk` is the public key the OPERATOR pinned out-of-band
// (e.g., loaded from a CA bundle, a configured signer roster, or a
// prior TOFU record).
let is_valid = verify_with_anchor(
    &signed_data,
    trust_anchor_pk,         // &[u8] — operator-pinned
    "hybrid-ml-dsa-65-ed25519", // &str — the scheme the caller expects
    CryptoConfig::new(),
)?;
```

`verify_with_anchor` does three things atomically before delegating to the
cryptographic verify:

1. **Trust-anchor check.** Compares `trust_anchor_pk` against the
   envelope's `metadata.public_key` in constant time (length-prefixed —
   a length mismatch reveals only algorithm identity, never byte content).
2. **Scheme assertion.** Compares the caller-supplied `expected_scheme`
   against the envelope's `scheme` field after canonicalising both
   through the closed allowlist (so `"pq-ml-dsa-65"` and `"ml-dsa-65"`
   compare equal). Unknown scheme strings are rejected.
3. **Delegated verify.** Calls `verify(&signed, config)`, which runs the
   scheme-bound cryptographic verification.

Any mismatch returns `Ok(false)`, indistinguishable from a crypto reject.

#### Recognised signature schemes

The deserializer enforces a closed allowlist of canonical scheme strings.
Hand-rolled tags (e.g., `"ML-DSA-65"`, `"RSA-SHA256"`, `"ML-DSA-65+Ed25519"`)
are rejected at parse time. The accepted set, with their canonical
spellings and accepted aliases:

| Canonical | Aliases also accepted |
|---|---|
| `ml-dsa-44` | `pq-ml-dsa-44` |
| `ml-dsa-65` | `pq-ml-dsa-65` |
| `ml-dsa-87` | `pq-ml-dsa-87` |
| `slh-dsa-shake-128s` | — |
| `slh-dsa-shake-192s` | — |
| `slh-dsa-shake-256s` | — |
| `fn-dsa-512` | `fn-dsa` |
| `fn-dsa-1024` | — |
| `hybrid-ml-dsa-44-ed25519` | `ml-dsa-44-hybrid-ed25519` |
| `hybrid-ml-dsa-65-ed25519` | `ml-dsa-65-hybrid-ed25519` |
| `hybrid-ml-dsa-87-ed25519` | `ml-dsa-87-hybrid-ed25519` |
| `ed25519` | — |

Both `metadata.signature_algorithm` and `scheme` must map to the same
allowlist entry; mismatches between the two fields are rejected even when
each individually is canonical.

#### Hybrid signature example

```rust
use latticearc::{generate_signing_keypair, sign_with_key, verify_with_anchor, CryptoConfig};

let config = CryptoConfig::new();
let kp = generate_signing_keypair(config.clone())?;
let signed = sign_with_key(
    data,
    kp.expose_secret_key(),
    kp.public_key(),
    config.clone(),
)?;

// Production verify: pin the public key explicitly.
let is_valid = verify_with_anchor(
    &signed,
    kp.public_key(),
    kp.scheme(),
    CryptoConfig::new(),
)?;
```

### Key Generation

```rust
use latticearc::generate_keypair;

// Generate Ed25519 keypair
let (public_key, private_key) = generate_keypair()?;
```

### Zero-Trust Authentication

```rust
use latticearc::{VerifiedSession, generate_keypair, CryptoConfig};

let (pk, sk) = generate_keypair()?;
let session = VerifiedSession::establish(pk.as_slice(), sk.expose_secret())?;

// Use session for crypto operations
let config = CryptoConfig::new().session(&session);
```

### Auto-Selection Engine

> `latticearc::unified_api::selector` is not a stable public path;
> calling its `CryptoPolicyEngine` methods directly couples downstream
> code to internals that may move between minor releases. The supported
> way to drive scheme selection is to set `use_case()` or
> `security_level()` on `CryptoConfig` and let the unified API resolve
> the scheme — see the `encrypt` / `sign_with_key` examples above.

#### Reverse Level Mapping

> `ml_kem_level_to_security_level` lives under the same private-path
> umbrella as the auto-selector. If you need to map an
> `MlKemSecurityLevel` back to a `SecurityLevel`, do it with a two-line
> `match` in your own code; the library does not commit to a public
> conversion helper.

### Configuration

```mermaid
flowchart LR
    NEW[CryptoConfig::new] --> UC[.use_case]
    NEW --> SL[.security_level]
    NEW --> SS[.session]
    NEW --> CM[.crypto_mode]
    UC --> CFG[Configured CryptoConfig]
    SL --> CFG
    SS --> CFG
    CM --> CFG

    classDef builder fill:#3b82f6,stroke:#1d4ed8,color:#fff
    classDef result fill:#10b981,stroke:#059669,color:#fff

    class NEW,UC,SL,SS,CM builder
    class CFG result
```

| Option | Type | Default | Description |
|--------|------|----------|-------------|
| `security_level` | `SecurityLevel` | `High` | Security strength level |
| `crypto_mode` | `CryptoMode` | `Hybrid` | Hybrid (PQ + classical) or PqOnly mode |
| `performance_preference` | `PerformancePreference` | `Balanced` | Performance vs security trade-off |
| `compliance_mode` | `ComplianceMode` | `Default` | `Default`, `Fips140_3`, or `Cnsa2_0` |
| `enable_zeroization` | `bool` | `true` | Auto-zeroize sensitive data |
| `audit_logging` | `bool` | `false` | Enable audit logging |

---

## Hybrid API

### Hybrid Encryption

```rust
use latticearc::{generate_hybrid_keypair, encrypt, decrypt, CryptoConfig, EncryptKey, DecryptKey};

// Generate hybrid keypair (ML-KEM-768 + X25519)
let (pk, sk) = generate_hybrid_keypair()?;

// Hybrid encryption (ML-KEM + X25519 + HKDF + AES-256-GCM) via unified API
let encrypted = encrypt(b"Sensitive data", EncryptKey::Hybrid(&pk), CryptoConfig::new())?;
let decrypted = decrypt(&encrypted, DecryptKey::Hybrid(&sk), CryptoConfig::new())?;
```

### Hybrid Signatures

**Via Unified API** (returns `SignedData`):

```rust
use latticearc::{
    generate_signing_keypair, sign_with_key, verify_with_anchor,
    CryptoConfig, SecurityLevel,
};

let config = CryptoConfig::new().security_level(SecurityLevel::High);
let kp = generate_signing_keypair(config.clone())?;
let signed = sign_with_key(
    data,
    kp.expose_secret_key(),
    kp.public_key(),
    config.clone(),
)?;
// Production verify: pin the trust anchor (see the Signatures section
// for `verify` vs `verify_with_anchor` trade-offs).
let is_valid = verify_with_anchor(
    &signed,
    kp.public_key(),
    kp.scheme(),
    CryptoConfig::new(),
)?;
```

**Direct Hybrid Signature API** (ML-DSA-65 + Ed25519 AND-composition):

```rust
use latticearc::{generate_hybrid_signing_keypair, sign_hybrid, verify_hybrid_signature, SecurityMode};

let (pk, sk) = generate_hybrid_signing_keypair(SecurityMode::Unverified)?;
let signature = sign_hybrid(b"important message", &sk, SecurityMode::Unverified)?;
let valid = verify_hybrid_signature(b"important message", &signature, &pk, SecurityMode::Unverified)?;
```

**Context-bound, pre-hashed and seed-derived hybrid signatures (0.13):**

```rust
use latticearc::hybrid::sig_hybrid::{
    generate_keypair_from_seed, sign_prehashed, sign_with_context, verify_prehashed,
    verify_with_context,
};
use latticearc::primitives::sig::ml_dsa::MlDsaParameterSet;
use sha2::{Digest, Sha512};

// Same 32-byte seed -> same keypair on every platform (HKDF -> FIPS 204 Alg. 6 + RFC 8032).
let (pk, sk) = generate_keypair_from_seed(&seed, MlDsaParameterSet::MlDsa65)?;

// A non-empty context (<= MAX_HYBRID_SIG_CONTEXT_LEN bytes) is bound into both legs.
let sig = sign_with_context(&sk, b"log batch", b"vault/v1/inbox")?;
assert!(verify_with_context(&pk, b"log batch", &sig, b"vault/v1/inbox")?);

// Large content: hash it yourself (streaming), then sign the SHA-512 digest.
// ML-DSA leg = HashML-DSA (FIPS 204 Alg. 4), Ed25519 leg = Ed25519ph (RFC 8032 §5.1).
let digest: [u8; 64] = Sha512::digest(&large_manifest).into();
let sig = sign_prehashed(&sk, &digest, b"vault/v1/root-sig")?;
assert!(verify_prehashed(&pk, &digest, &sig, b"vault/v1/root-sig")?);
```

The plain `sign` / `verify`, context-mode and pre-hashed signatures use distinct transcript
labels, so a signature made in one mode never verifies in another. The context-less
`sig_hybrid::{sign, verify}` are planned for deprecation in 0.14.

**Hybrid KEM with a required context:**

```rust
use latticearc::hybrid::kem_hybrid::{decapsulate_with_context, encapsulate_with_context, generate_keypair};

let (pk, sk) = generate_keypair()?;
let enc = encapsulate_with_context(&pk, b"vault/v1/transfer")?;
let ss = decapsulate_with_context(&sk, &enc, b"vault/v1/transfer")?; // == enc.expose_secret()
```

The context is appended (length-prefixed) to the combiner's HKDF `info`, which already binds
both public keys and the ciphertext; an empty context is rejected. `hkdf_with_context` and
`counter_kdf_with_context` in `primitives::kdf` apply the same rule to the KDFs.

---

## Primitives API

### ML-KEM (Key Encapsulation)

```rust
use latticearc::primitives::kem::ml_kem::*;
let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem1024)?;
let (shared_secret, ciphertext) = MlKem::encapsulate(&pk)?;
let recovered = MlKem::decapsulate(&sk, &ciphertext)?;
// Secret types deliberately have no `==`; compare in constant time.
use subtle::ConstantTimeEq;
assert!(bool::from(shared_secret.ct_eq(&recovered)));
```

### ML-DSA (Digital Signatures)

```rust
use latticearc::primitives::sig::ml_dsa::*;

let (pk, sk) = generate_keypair(MlDsaParameterSet::MlDsa65)?;
let signature = sk.sign(b"Important message", b"")?;
let verified = pk.verify(b"Important message", &signature, b"")?;

// HashML-DSA (FIPS 204 Alg. 4/5): sign a caller-computed digest of content of any size.
// SHA-512 / SHAKE256 are allowed at every parameter set; SHA-256 / SHAKE128 only at ML-DSA-44
// (FIPS 204 §5.4 strength floor). The context must be non-empty and at most 255 bytes.
let digest: [u8; 64] = sha2::Sha512::digest(&huge_log).into();
let signature = sk.sign_prehashed(&digest, PrehashAlgorithm::Sha512, b"vault/v1/root-sig")?;
let verified = pk.verify_prehashed(&digest, PrehashAlgorithm::Sha512, &signature, b"vault/v1/root-sig")?;

// Deterministic keygen from a 32-byte seed (FIPS 204 Alg. 6, ACVP-validated).
let (pk, sk) = generate_keypair_from_seed(MlDsaParameterSet::MlDsa65, &seed)?;
```

### SLH-DSA (Hash-Based Signatures)

```rust
use latticearc::primitives::sig::slh_dsa::*;

let (signing_key, verifying_key) = SlhDsaSigningKey::generate(SlhDsaSecurityLevel::Shake128s)?;
let signature = signing_key.sign(message, &[])?;
let verified = verifying_key.verify(message, &signature, &[])?;
```

### AES-GCM (AEAD Encryption)

```rust
use latticearc::primitives::aead::aes_gcm::*;
use latticearc::primitives::aead::AeadCipher;

let key = AesGcm256::generate_key();
let cipher = AesGcm256::new(&*key)?;
let nonce = AesGcm256::generate_nonce();
let (ciphertext, tag) = cipher.encrypt(&nonce, plaintext, Some(aad))?;
let decrypted = cipher.decrypt(&nonce, &ciphertext, &tag, Some(aad))?;
```

#### Weak-key rejection (`AeadError::WeakKey`)

Since v0.8.0, `AeadCipher::new` rejects the all-zero key pattern with
`AeadError::WeakKey` as fail-closed defence in depth — an all-zero key is
overwhelmingly the signature of uninitialised memory or an unset configuration
field rather than a deliberate operational choice. Tests needing a
deterministic key should pick any non-zero pattern (e.g. `[0x42u8; 32]`).

For NIST KAT reproduction (Test Cases 1 and 2 of McGrew & Viega's AES-GCM
specification use the all-zero key), enable the `kat-test-vectors` Cargo
feature and call `AeadCipher::new_allow_weak_key`. Production builds must
not enable this feature.

```rust
// Production: rejects all-zero key
let result = AesGcm256::new(&[0u8; 32]);
assert!(matches!(result, Err(AeadError::WeakKey)));

// KAT reproduction (requires `--features kat-test-vectors` in Cargo.toml)
#[cfg(feature = "kat-test-vectors")]
let cipher = AesGcm256::new_allow_weak_key(&[0u8; 32])?;
```

### AES-GCM with AAD

For binding context metadata (headers, session IDs) to ciphertext:

```rust
use latticearc::{encrypt_aes_gcm_with_aad, decrypt_aes_gcm_with_aad, SecurityMode};

let key = [0x42u8; 32];  // any non-zero deterministic pattern; the all-zero
                         // key is rejected as `WeakKey` — see note above
let aad = b"session-id:abc123;timestamp:1700000000";
let encrypted = encrypt_aes_gcm_with_aad(b"payload", &key, aad, SecurityMode::Unverified)?;
let decrypted = decrypt_aes_gcm_with_aad(&encrypted, &key, aad, SecurityMode::Unverified)?;
```

### ChaCha20-Poly1305

```rust
use latticearc::primitives::aead::chacha20poly1305::*;
use latticearc::primitives::aead::AeadCipher;

let key = ChaCha20Poly1305Cipher::generate_key();
let cipher = ChaCha20Poly1305Cipher::new(&*key)?;
let nonce = ChaCha20Poly1305Cipher::generate_nonce();
let (ciphertext, tag) = cipher.encrypt(&nonce, plaintext, Some(aad))?;
let decrypted = cipher.decrypt(&nonce, &ciphertext, &tag, Some(aad))?;
```

### Streaming AEAD

AES-256-GCM-HKDF segments (Tink's nonce and HKDF layout) under a 78-byte
LatticeArc header that carries an HMAC-SHA256 commitment to the key and the
associated data (format 2, CMT-4). Segment sizes run from 64 bytes to 16 MiB;
the first segment carries 40 fewer plaintext bytes than the rest. A wrong key
or a wrong `aad` fails in `StreamDecryptor::new`, before any segment is
opened.

`StreamDecryptor::new` accepts format 2 only. Headers written by 0.13–0.15
(format 1, key-committing only) fail with `AeadError::LegacyFormatRejected`;
open them with `StreamDecryptor::new_with_policy(.., FormatPolicy::AllowV1)`,
check `format_version()`, and re-encrypt.

```rust
use latticearc::{StreamDecryptor, StreamEncryptor};

let mut enc = StreamEncryptor::new(&key, b"vault/v1/file", 1024 * 1024)?;
let header = enc.header().to_vec();          // store with the file
let seg0 = enc.seal_segment(&chunk0)?;       // exactly first_plaintext_segment_size()
let seg1 = enc.seal_segment(&chunk1)?;       // exactly plaintext_segment_size()
let seg2 = enc.finish(&tail)?;               // any length up to the segment capacity

let dec = StreamDecryptor::new(&key, b"vault/v1/file", &header)?;
let chunk1 = dec.open_segment(1, &seg1, false)?;   // random access
let tail = dec.open_segment(2, &seg2, true)?;

// Migrating a stream written before 0.16.0:
use latticearc::FormatPolicy;
let old = StreamDecryptor::new_with_policy(&key, b"vault/v1/file", &old_header, FormatPolicy::AllowV1)?;
assert_eq!(old.format_version(), 1);         // re-encrypt with StreamEncryptor
```

### Committing Key Wrap

AES-256-GCM plus an HMAC-SHA256 commitment to the KEK and the context
(format 2, CMT-4) for 16/32/64-byte keys under a 32-byte KEK. The non-empty
context is committed and also bound as associated data;
`wrap_key_padded` pads under the AEAD so the encoding is exactly `total_len`
bytes and looks random apart from the leading version byte.

```rust
use latticearc::{WrappedKey, unwrap_key, wrap_key, wrap_key_padded};

let wrapped = wrap_key(&kek, &file_key, b"vault/v1/file-key/locator-42")?;
let bytes = wrapped.to_bytes();              // version || nonce || commitment || ct || tag
let key = unwrap_key(&kek, &WrappedKey::from_bytes(&bytes)?, b"vault/v1/file-key/locator-42")?;

let root = wrap_key_padded(&kek, &master_key, b"vault/v1/root/epoch-1", 4096)?;
assert_eq!(root.len(), 4096);

// `unwrap_key` accepts format 2 only; a record wrapped by 0.13–0.15 (format 1)
// fails with `AeadError::LegacyFormatRejected`. Read it once and re-wrap it:
use latticearc::{FormatPolicy, unwrap_key_with_policy};
let old = WrappedKey::from_bytes(&old_bytes)?;
let key = unwrap_key_with_policy(&kek, &old, b"vault/v1/file-key/locator-42", FormatPolicy::AllowV1)?;
let rewrapped = wrap_key(&kek, &key, b"vault/v1/file-key/locator-42")?;
```

---

### Verifying third-party classical signatures

Verify-only functions for data signed outside this crate. None has a signing
counterpart. A malformed key, a signature of impossible length, or an
oversized message is an `Err`; a signature that does not verify is
`Ok(false)`.

| Function | Algorithm | Typical source | FIPS build |
|---|---|---|---|
| `primitives::ec::p256::verify_ecdsa_p256_sha256` | ECDSA P-256 / SHA-256, DER | X.509, CMS | yes |
| `primitives::ec::p256::verify_ecdsa_p256_sha256_fixed` | ECDSA P-256 / SHA-256, `r \|\| s` | JWS `ES256`, COSE | yes |
| `primitives::ec::p256::verify_ecdsa_p256_sha256_prehash{,_fixed}` | as above, over a SHA-256 digest | certificate TBS hash | yes (non-approved service) |
| `primitives::ec::p384::verify_ecdsa_p384_sha384{,_fixed,_prehash,_prehash_fixed}` | ECDSA P-384 / SHA-384 | X.509, JWS `ES384`, COSE | yes |
| `primitives::sig::rsa_legacy::verify_rsa_pkcs1_sha1` | RSA PKCS#1 v1.5 / SHA-1, 2048–8192-bit | legacy signed receipts | no (compiled out) |

```rust
use latticearc::primitives::ec::p256::verify_ecdsa_p256_sha256_fixed;

// `jwk_point` is the 65-byte uncompressed SEC1 key (0x04 || x || y) built
// from the JWK; `signing_input` is `base64url(header) "." base64url(payload)`;
// `sig` is the decoded 64-byte JWS signature.
let ok = verify_ecdsa_p256_sha256_fixed(&jwk_point, signing_input, &sig)?;
```

```rust
use latticearc::primitives::sig::rsa_legacy::{RsaPublicKeyEncoding, verify_rsa_pkcs1_sha1};

// `cert_spki` is the SubjectPublicKeyInfo DER taken from the signer's certificate.
let ok = verify_rsa_pkcs1_sha1(RsaPublicKeyEncoding::SpkiDer(&cert_spki), &signed_data, &sig)?;
```

### Hash-to-curve (RFC 9380)

`primitives::ec::hash_to_curve::p256_xmd_sha256_sswu_ro(msg, dst)` implements
the suite `P256_XMD:SHA-256_SSWU_RO_` and returns the point as 65-byte
uncompressed SEC1. `dst` must be 1 to 255 bytes. Backed by the RustCrypto
`p256` crate; not FIPS-approved.

```rust
use latticearc::primitives::ec::hash_to_curve::p256_xmd_sha256_sswu_ro;

let point = p256_xmd_sha256_sswu_ro(b"input", b"MYAPP-V01-CS01-with-P256_XMD:SHA-256_SSWU_RO_")?;
assert_eq!(point[0], 0x04);
```

## Error Handling

```rust
use latticearc::CoreError;

match operation() {
    Ok(result) => println!("Success: {:?}", result),
    Err(CoreError::InvalidKeyLength { expected, actual }) => {
        eprintln!("Invalid key length: expected {}, got {}", expected, actual);
    }
    Err(CoreError::EncryptionFailed(msg)) => {
        eprintln!("Encryption failed: {}", msg);
    }
    Err(CoreError::DecryptionFailed(msg)) => {
        eprintln!("Decryption failed: {}", msg);
    }
    Err(CoreError::VerificationFailed) => {
        eprintln!("Signature verification failed");
    }
    Err(e) => {
        eprintln!("Unexpected error: {}", e);
    }
}
```

| Error | Description | Common Causes |
|--------|-------------|----------------|
| `InvalidKeyLength` | Key length mismatch | Wrong key size for algorithm |
| `EncryptionFailed` | Encryption operation failed | Invalid input, algorithm error |
| `DecryptionFailed` | Decryption operation failed | Wrong key, corrupted ciphertext |
| `VerificationFailed` | Signature verification failed | Wrong key, tampered data |
| `InvalidInput` | Input validation failed | Empty input, invalid format |
| `ConfigurationError` | Invalid configuration | Conflicting settings |

---

## Type Reference

### Security Levels

All public enums in LatticeArc are `#[non_exhaustive]`. Match arms must include a `_` wildcard to remain compatible with future variants.

```rust
#[non_exhaustive]
pub enum SecurityLevel {
    Standard, // NIST Level 1 (128-bit equivalent), hybrid mode
    High,     // NIST Level 3 (192-bit equivalent), hybrid mode (default)
    Maximum,  // NIST Level 5 (256-bit equivalent), hybrid mode
}
```

The `Quantum` variant was deprecated in 0.6.0 and removed in 0.7.0. For
PQ-only Level 5, use `SecurityLevel::Maximum` with `CryptoMode::PqOnly`.

### CryptoMode

```rust
/// Cryptographic mode (new in 0.6.0)
#[non_exhaustive]
pub enum CryptoMode {
    Hybrid,  // PQ + classical (default)
    PqOnly,  // Pure post-quantum, no classical component
}
```

### Use Cases

```rust
#[non_exhaustive]
pub enum UseCase {
    SecureMessaging, EmailEncryption, VpnTunnel, ApiSecurity,
    FileStorage, DatabaseEncryption, CloudStorage, BackupArchive, ConfigSecrets,
    Authentication, SessionToken, DigitalCertificate, KeyExchange,
    FinancialTransactions, LegalDocuments, BlockchainTransaction,
    HealthcareRecords, GovernmentClassified, PaymentCard,
    IoTDevice, FirmwareSigning,
    AuditLog,
}
```

### Private Fields — Use Getter Methods

`HybridCiphertext`, `EncryptedOutput`, and `KeyPair` all have private fields. Access their contents through the provided getter methods:

```rust
// HybridCiphertext — use getters, not field access
let ct: &HybridCiphertext = ...;
let kem_bytes = ct.kem_ciphertext();        // &[u8]
let sym_bytes = ct.symmetric_ciphertext();  // &[u8]

// EncryptedOutput — use getters, not field access
let out: &EncryptedOutput = ...;
let scheme = out.scheme();     // &EncryptionScheme
let ciphertext = out.ciphertext(); // &[u8]
let nonce = out.nonce();       // &[u8]
let tag = out.tag();           // &[u8]
// Note: When constructing with `EncryptedOutput::new()`, PQ-only schemes require
// `hybrid_data` with an empty `ecdh_ephemeral_pk`. This invariant is enforced by
// `debug_assert!` in debug builds.

// KeyPair — use getters, not field access
let kp: &KeyPair = ...;
let pk = kp.public_key();   // &PublicKey
let sk = kp.private_key();  // &PrivateKey
```

#### PqOnlyCiphertext (0.6.0+)

```rust
let ct = encrypt_pq_only(&pk, plaintext)?;
ct.ml_kem_ciphertext();    // &[u8]
ct.symmetric_ciphertext(); // &[u8]
ct.nonce();                // &[u8; 12]
ct.tag();                  // &[u8; TAG_LEN]
// Or take ownership:
let (kem_ct, sym_ct, nonce, tag) = ct.into_parts();
```

### Sealed Traits

The `AeadCipher` trait (and the `EcKeyPair` / `EcSignature` EC traits) are sealed — they cannot be implemented outside of this crate. This prevents downstream code from bypassing the library's security invariants.

```rust
// AeadCipher is sealed: only AesGcm128, AesGcm256, and ChaCha20Poly1305Cipher implement it.
// You cannot add your own AeadCipher impl from outside the crate.
use latticearc::primitives::aead::AeadCipher;
```

### SignatureScheme Variants

The `SignatureScheme` enum uses specific variant names for FN-DSA:

```rust
#[non_exhaustive]
pub enum SignatureScheme {
    MlDsa44, MlDsa65, MlDsa87,
    SlhDsaShake128f, /* ... other SLH-DSA variants ... */
    FnDsa512,   // formerly FnDsa — maps to FN-DSA-512 (NIST Level 1)
    FnDsa1024,  // new in 0.5.0 — maps to FN-DSA-1024 (NIST Level 5)
    HybridMlDsa65Ed25519,
    /* ... */
}
```

Wire-format `"fn-dsa"` still parses to `FnDsa512` for backward compatibility.

### EncryptionScheme Variants

Names below match `latticearc::unified_api::types::EncryptionScheme` verbatim.

```rust
#[non_exhaustive]
pub enum EncryptionScheme {
    // Symmetric (AEAD with a caller-supplied key)
    Aes256Gcm,                  // AES-256-GCM
    ChaCha20Poly1305,           // ChaCha20-Poly1305 (RFC 8439)
    // Hybrid (PQ + classical KEM, AES-256-GCM AEAD)
    HybridMlKem512Aes256Gcm,    // ML-KEM-512 + X25519 + HKDF + AES-256-GCM
    HybridMlKem768Aes256Gcm,    // ML-KEM-768 + X25519 + HKDF + AES-256-GCM
    HybridMlKem1024Aes256Gcm,   // ML-KEM-1024 + X25519 + HKDF + AES-256-GCM
    // PQ-only (0.6.0+) — no classical component
    PqMlKem512Aes256Gcm,        // ML-KEM-512 + AES-256-GCM
    PqMlKem768Aes256Gcm,        // ML-KEM-768 + AES-256-GCM
    PqMlKem1024Aes256Gcm,       // ML-KEM-1024 + AES-256-GCM
}
```

#### `to_pq_equivalent()`

Converts a hybrid encryption scheme to its PQ-only counterpart at the same NIST level.
Returns `None` for symmetric or already-PQ-only schemes.

```rust
let hybrid = EncryptionScheme::HybridMlKem768Aes256Gcm;
let pq = hybrid.to_pq_equivalent();
// → Some(EncryptionScheme::PqMlKem768Aes256Gcm)
```

### EncryptKey / DecryptKey Variants

Real signatures match `crypto_types.rs:39-48` — slices and typed wrapper structs, not sized arrays.

```rust
#[non_exhaustive]
pub enum EncryptKey<'a> {
    Symmetric(&'a [u8]),                // AEAD symmetric key (length validated at use site)
    Hybrid(&'a HybridKemPublicKey),     // PQ + classical hybrid public key
    PqOnly(&'a PqOnlyPublicKey),        // Pure PQ public key (0.6.0+)
}

#[non_exhaustive]
pub enum DecryptKey<'a> {
    Symmetric(&'a [u8; 32]),          // AES-256-GCM symmetric key
    Hybrid(&'a HybridSecretKey),      // PQ + classical hybrid secret key
    PqOnly(&'a MlKemSecretKey),       // Pure PQ secret key (new in 0.6.0)
}
```

---

## Further Reading

- [Unified API Guide](UNIFIED_API_GUIDE.md) — algorithm selection, use cases, builder API
- [Security Guide](SECURITY_GUIDE.md) — threat model, secure usage patterns
- [NIST Compliance](NIST_COMPLIANCE.md) — FIPS 203–205, draft 206 conformance details
- [Key Format](KEY_FORMAT.md) — LatticeArc Portable Key (LPK) schema, JSON + CBOR
- [Binary Wire Format](WIRE_FORMAT.md) — versioned binary encoding for hybrid keys, ciphertexts and signatures, with its compatibility policy
- [Encryption Formats](ENCRYPTION_FORMATS.md) — byte-level specification of the streaming AEAD, the committing key wrap, the hybrid KEM, hybrid ciphertexts, hybrid signatures and signing key seeds
- [API Reference](https://docs.rs/latticearc) — generated docs on docs.rs

---

**Documentation**: https://docs.rs/latticearc | **Issues**: https://github.com/latticearc/latticearc/issues | **Security**: Security@LatticeArc.com
