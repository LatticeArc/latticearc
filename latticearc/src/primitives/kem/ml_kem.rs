#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]

//! ML-KEM (FIPS 203) Post-Quantum Key Encapsulation Mechanism
//!
//! This module provides ML-KEM implementations based on FIPS 203 standard.
//! The implementation uses aws-lc-rs with FIPS 140-3 validation for compliance.
//!
//! # Key Serialization
//!
//! Both public and secret keys support full serialization via aws-lc-rs v1.16.0:
//!
//! - **Public keys**: Serialize with [`MlKemPublicKey::to_bytes()`], restore with [`MlKemPublicKey::from_bytes()`]
//! - **Secret keys**: Serialize with [`MlKemSecretKey::expose_secret()`] (or
//!   [`MlKemSecretKey::to_bytes()`] for an owned `Zeroizing<Vec<u8>>` copy);
//!   restore with [`MlKemSecretKey::new()`]
//! - **Full round-trip**: Generate keypair, serialize both keys, restore and decapsulate
//!

//! # FIPS 203 Standard
//! FIPS 203 specifies the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM),
//! which provides post-quantum security against attacks from quantum computers.
//!
//! # FIPS 140-3 Certification
//! This implementation uses aws-lc-rs which provides FIPS 140-3 validated cryptography.
//! The aws-lc-rs library is the first cryptographic library to include ML-KEM in
//! FIPS 140-3 validation (Certificate #4631, #4759, #4816).
//!
//! # Security Levels
//! ML-KEM supports three security levels (parameter sets):
//! - **ML-KEM-512**: NIST Security Category 1 (AES-128 equivalent)
//!   - Public key: 800 bytes
//!   - Secret key: 1632 bytes
//!   - Ciphertext: 768 bytes
//!   - Shared secret: 32 bytes
//!
//! - **ML-KEM-768**: NIST Security Category 3 (AES-192 equivalent)
//!   - Public key: 1184 bytes
//!   - Secret key: 2400 bytes
//!   - Ciphertext: 1088 bytes
//!   - Shared secret: 32 bytes
//!
//! - **ML-KEM-1024**: NIST Security Category 5 (AES-256 equivalent)
//!   - Public key: 1568 bytes
//!   - Secret key: 3168 bytes
//!   - Ciphertext: 1568 bytes
//!   - Shared secret: 32 bytes
//!
//! # Security Properties
//! - **IND-CCA2**: All operations provide INDistinguishability under adaptive
//!   Chosen-Ciphertext Attack
//! - **Constant-time**: All secret-handling operations execute in constant time
//! - **Zeroization**: Secret keys are securely wiped when dropped
//!
//! # Example Usage
//!
//! ## Public Key Serialization (Supported)
//! ```no_run
//! use latticearc::primitives::kem::ml_kem::{MlKem, MlKemSecurityLevel, MlKemPublicKey};
//!
//! let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768).unwrap();
//!
//! // Serialize public key for storage or transmission
//! let pk_bytes = pk.to_bytes();
//!
//! // Later, restore public key from bytes
//! let restored_pk = MlKemPublicKey::from_bytes(&pk_bytes, MlKemSecurityLevel::MlKem768).unwrap();
//!
//! // Encapsulate using restored public key
//! let (shared_secret, ciphertext) = MlKem::encapsulate(&restored_pk).unwrap();
//! ```
//!
//! ## Full KEM Round-Trip
//! ```no_run
//! use latticearc::primitives::kem::ml_kem::{MlKem, MlKemSecurityLevel};
//!
//! // Generate keypair
//! let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768).unwrap();
//!
//! // Encapsulate shared secret
//! let (ss_enc, ciphertext) = MlKem::encapsulate(&pk).unwrap();
//!
//! // Decapsulate using secret key
//! let ss_dec = MlKem::decapsulate(&sk, &ciphertext).unwrap();
//! use subtle::ConstantTimeEq;
//! assert!(bool::from(ss_enc.expose_secret().ct_eq(ss_dec.expose_secret())));
//! ```

use aws_lc_rs::kem::{Algorithm as KemAlgorithm, DecapsulationKey, EncapsulationKey};
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use tracing::instrument;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::log_crypto_operation_error;
use crate::unified_api::logging::op;

use crate::primitives::resource_limits::{validate_decryption_size, validate_encryption_size};

/// Status of SIMD acceleration
#[derive(Debug, Clone, Copy)]
pub struct SimdStatus {
    /// Whether SIMD acceleration is available.
    /// aws-lc-rs uses SIMD internally when the target architecture supports it.
    pub acceleration_available: bool,
    /// Approximate performance multiplier vs scalar
    pub performance_multiplier: f64,
}

/// Error types for ML-KEM operations
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum MlKemError {
    /// Key generation failed
    #[error("Key generation failed: {0}")]
    KeyGenerationError(String),
    /// Encapsulation failed
    #[error("Encapsulation failed: {0}")]
    EncapsulationError(String),
    /// Decapsulation failed
    #[error("Decapsulation failed: {0}")]
    DecapsulationError(String),
    /// Invalid key length
    #[error(
        "Invalid key length: ML-KEM-{variant} requires {size}-byte {key_type}, got {actual} bytes"
    )]
    InvalidKeyLength {
        /// The ML-KEM variant name
        variant: String,
        /// Expected size in bytes
        size: usize,
        /// Actual size received
        actual: usize,
        /// Type of key (public/secret)
        key_type: String,
    },
    /// Key bytes are the correct length but failed structural
    /// validation (e.g. malformed encoding, off-curve points, or
    /// rejected by aws-lc-rs `EncapsulationKey::new`). Distinct from
    /// `InvalidKeyLength` so callers can tell "wrong size" from
    /// "right size, malformed bytes".
    ///
    /// Prefer the dedicated [`Self::InvalidPublicKeyFormat`] /
    /// [`Self::InvalidSecretKeyFormat`] variants when the call site
    /// knows whether the parsed key is public or secret — they map to
    /// distinct FIPS error codes (`0x010B` / `0x010C`) for audit-trail
    /// granularity. This variant remains for paths that don't have the
    /// distinction.
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),
    /// Public-key bytes failed structural validation. Maps to FIPS
    /// `InvalidPublicKey (0x010B)`.
    #[error("Invalid public key format: {0}")]
    InvalidPublicKeyFormat(String),
    /// Secret-key bytes failed structural validation. Maps to FIPS
    /// `InvalidSecretKey (0x010C)`.
    #[error("Invalid secret key format: {0}")]
    InvalidSecretKeyFormat(String),
    /// Invalid ciphertext length
    #[error("Invalid ciphertext length for {variant}: expected {expected}, got {actual}")]
    InvalidCiphertextLength {
        /// The ML-KEM variant name
        variant: String,
        /// Expected ciphertext size
        expected: usize,
        /// Actual ciphertext size
        actual: usize,
    },
    /// Unsupported security level
    #[error("Unsupported security level: {0}")]
    UnsupportedSecurityLevel(String),
    /// AWS-LC crypto error
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
}

/// ML-KEM security level (parameter set)
///
/// Each security level provides different security guarantees and performance
/// characteristics following the FIPS 203 specification.
// `#[repr(u8)]` with EXPLICIT discriminant values so the
// canonical `(self as u8).ct_eq(&(other as u8))` pattern from
// `docs/DESIGN_PATTERNS.md` (Constant-Time Equality section) is sound
// — and stays sound across future variant additions. Explicit values
// also future-proof on-wire serialization should we ever encode
// security level as a raw u8 (we don't today; routing goes via
// `KeyAlgorithm`).
#[non_exhaustive]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlKemSecurityLevel {
    /// ML-KEM-512: NIST Security Category 1
    /// Provides security comparable to AES-128
    MlKem512 = 1,
    /// ML-KEM-768: NIST Security Category 3
    /// Provides security comparable to AES-192
    MlKem768 = 3,
    /// ML-KEM-1024: NIST Security Category 5
    /// Provides security comparable to AES-256
    MlKem1024 = 5,
}

impl ConstantTimeEq for MlKemSecurityLevel {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Canonical CT-equality pattern (DESIGN_PATTERNS.md §Constant-
        // Time Equality / SlhDsa reference impl, line 793): cast the
        // discriminant to its `#[repr(u8)]` byte and compare via
        // `subtle::ConstantTimeEq`. Sound here because the enum has
        // explicit `#[repr(u8)]` discriminants (so `as u8` is
        // well-defined and stable across reorderings).
        //
        // The security level is a public parameter — a variable-time
        // bool compare would be security-irrelevant — but using the
        // canonical pattern keeps the call shape uniform with secret-
        // bearing ct_eq legs elsewhere in the workspace. Future
        // developers copying this shape into a secret context will
        // start from a CT-safe primitive instead of `==`.
        (*self as u8).ct_eq(&(*other as u8))
    }
}

impl MlKemSecurityLevel {
    /// Returns the public key size in bytes for this security level
    #[must_use]
    pub const fn public_key_size(&self) -> usize {
        match self {
            MlKemSecurityLevel::MlKem512 => 800,
            MlKemSecurityLevel::MlKem768 => 1184,
            MlKemSecurityLevel::MlKem1024 => 1568,
        }
    }

    /// Returns the secret key size in bytes for this security level
    #[must_use]
    pub const fn secret_key_size(&self) -> usize {
        match self {
            MlKemSecurityLevel::MlKem512 => 1632,
            MlKemSecurityLevel::MlKem768 => 2400,
            MlKemSecurityLevel::MlKem1024 => 3168,
        }
    }

    /// Returns the ciphertext size in bytes for this security level
    #[must_use]
    pub const fn ciphertext_size(&self) -> usize {
        match self {
            MlKemSecurityLevel::MlKem512 => 768,
            MlKemSecurityLevel::MlKem768 => 1088,
            MlKemSecurityLevel::MlKem1024 => 1568,
        }
    }

    /// Returns the shared secret size in bytes (32 bytes for all levels)
    #[must_use]
    pub const fn shared_secret_size(&self) -> usize {
        32
    }

    /// Returns the NIST security category
    #[must_use]
    pub const fn nist_security_category(&self) -> usize {
        match self {
            MlKemSecurityLevel::MlKem512 => 1,
            MlKemSecurityLevel::MlKem768 => 3,
            MlKemSecurityLevel::MlKem1024 => 5,
        }
    }

    /// Returns the name of the security level
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            MlKemSecurityLevel::MlKem512 => "ML-KEM-512",
            MlKemSecurityLevel::MlKem768 => "ML-KEM-768",
            MlKemSecurityLevel::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Returns the aws-lc-rs algorithm for this security level
    fn as_aws_algorithm(self) -> &'static KemAlgorithm {
        match self {
            MlKemSecurityLevel::MlKem512 => &aws_lc_rs::kem::ML_KEM_512,
            MlKemSecurityLevel::MlKem768 => &aws_lc_rs::kem::ML_KEM_768,
            MlKemSecurityLevel::MlKem1024 => &aws_lc_rs::kem::ML_KEM_1024,
        }
    }
}

/// ML-KEM public key
///
/// Contains the serialized encapsulation key for a specific security level.
#[derive(Debug, Clone)]
pub struct MlKemPublicKey {
    /// Security level of this key
    /// Consumer: security_level()
    security_level: MlKemSecurityLevel,
    /// Serialized public key bytes
    /// Consumer: as_bytes(), to_bytes(), into_bytes()
    data: Vec<u8>,
}

impl MlKemPublicKey {
    /// Creates a new public key from raw bytes.
    ///
    /// Validates BOTH length AND structural encoding: the bytes must
    /// match the parameter-set's expected size, AND aws-lc-rs must
    /// accept them as a parseable encapsulation key. An all-zeros (or
    /// otherwise malformed) PK is rejected here rather than at first
    /// encap.
    ///
    /// # Arguments
    /// * `security_level` - The security level of the key
    /// * `data` - Raw public key bytes
    ///
    /// # Errors
    /// Returns `MlKemError::InvalidKeyLength` if `data.len()` does not
    /// match `security_level.public_key_size()`.
    ///
    /// Returns `MlKemError::InvalidPublicKeyFormat` if the length is correct
    /// but the bytes fail aws-lc-rs structural validation.
    pub fn new(security_level: MlKemSecurityLevel, data: Vec<u8>) -> Result<Self, MlKemError> {
        let expected_size = security_level.public_key_size();
        if data.len() != expected_size {
            return Err(MlKemError::InvalidKeyLength {
                variant: security_level.name().to_string(),
                size: expected_size,
                actual: data.len(),
                key_type: "public key".to_string(),
            });
        }
        // Structural validation: ensure aws-lc-rs accepts these bytes
        // as a parseable encapsulation key. Without this, an all-zeros
        // (or otherwise malformed) PK loaded from a key file passes
        // here and only fails at first encap. Use `InvalidPublicKeyFormat`
        // (not `InvalidKeyLength`) — the length pre-check above
        // already passed, so a length-shaped error here would be
        // self-contradictory (`size == actual`).
        let algorithm = security_level.as_aws_algorithm();
        EncapsulationKey::new(algorithm, &data).map_err(|_e| {
            MlKemError::InvalidPublicKeyFormat(format!(
                "ML-KEM-{} public key bytes failed structural validation",
                security_level.name()
            ))
        })?;
        Ok(Self { security_level, data })
    }

    /// Deserialize a public key from bytes
    ///
    /// This is the recommended method for restoring a public key that was
    /// previously serialized using [`to_bytes`](Self::to_bytes).
    ///
    /// # Arguments
    /// * `bytes` - The serialized public key bytes
    /// * `security_level` - The security level of the key
    ///
    /// # Errors
    /// Returns error if the key length doesn't match the expected size for the
    /// security level.
    ///
    /// # Example
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use latticearc::primitives::kem::ml_kem::{MlKemPublicKey, MlKemSecurityLevel, MlKem};
    /// # let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
    /// // Serialize public key
    /// let pk_bytes = pk.to_bytes();
    /// # let store_public_key = |_: &[u8]| {};
    /// store_public_key(&pk_bytes);
    ///
    /// // Later, restore from storage
    /// # let load_public_key = || pk_bytes.clone();
    /// let stored_bytes = load_public_key();
    /// let pk = MlKemPublicKey::from_bytes(&stored_bytes, MlKemSecurityLevel::MlKem768)?;
    ///
    /// // Use for encapsulation
    /// let (ss, ct) = MlKem::encapsulate(&pk)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_bytes(
        bytes: &[u8],
        security_level: MlKemSecurityLevel,
    ) -> Result<Self, MlKemError> {
        Self::new(security_level, bytes.to_vec())
    }

    /// Serialize the public key to bytes for storage or transmission
    ///
    /// The returned bytes can be stored and later restored using
    /// [`from_bytes`](Self::from_bytes).
    ///
    /// # Note
    /// Unlike secret keys, public keys **can** be safely serialized and stored.
    /// This is one of the key operations that works correctly with aws-lc-rs.
    ///
    /// # Example
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # use latticearc::primitives::kem::ml_kem::{MlKem, MlKemSecurityLevel};
    /// # let level = MlKemSecurityLevel::MlKem768;
    /// let (pk, _sk) = MlKem::generate_keypair(level)?;
    ///
    /// // Serialize for storage
    /// let pk_bytes = pk.to_bytes();
    /// std::fs::write("public_key.bin", &pk_bytes)?;
    ///
    /// // Or transmit to peer
    /// # let send_to_peer = |_: &[u8]| {};
    /// send_to_peer(&pk_bytes);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Returns the security level
    #[must_use]
    pub const fn security_level(&self) -> MlKemSecurityLevel {
        self.security_level
    }

    /// Returns a reference to the raw public key bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the key and returns the raw bytes
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

/// ML-KEM secret key wrapper
///
/// Contains the serialized secret key bytes from aws-lc-rs `DecapsulationKey::key_bytes()`.
/// These bytes can be used to reconstruct a `DecapsulationKey` for decapsulation via
/// [`MlKem::decapsulate`].
///
/// # Security Note
/// - Clone is intentionally NOT implemented to prevent copies of secret key material
/// - Fields are private to prevent direct access; use provided methods
/// - Data is automatically zeroized on drop
pub struct MlKemSecretKey {
    /// Security level of this key (private)
    security_level: MlKemSecurityLevel,
    /// Serialized secret key bytes (zeroized on drop, private).
    ///
    /// wrapped in
    /// `Zeroizing<Vec<u8>>` so the moved-in `Vec` is wiped on
    /// `MlKemSecretKey::new()`'s length-validation error path too. The
    /// custom `impl Zeroize for MlKemSecretKey` + `impl ZeroizeOnDrop`
    /// below only fire on the success path (the struct is never
    /// constructed when `new()` returns `Err`). Same defect class as
    /// the prior fix on `MlDsaSecretKey`.
    data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MlKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemSecretKey")
            .field("security_level", &self.security_level)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl MlKemSecretKey {
    /// Creates a new secret key from raw bytes
    ///
    /// # Arguments
    /// * `security_level` - The security level of the key
    /// * `data` - Raw secret key bytes
    ///
    /// # Errors
    /// Returns `MlKemError::InvalidKeyLength` if `data.len()` does not
    /// match `security_level.secret_key_size()`.
    ///
    /// Returns `MlKemError::InvalidSecretKeyFormat` for both
    /// length-mismatch and structural-rejection paths. The two paths are
    /// deliberately collapsed to the same variant on the secret-bearing
    /// construction path — the asymmetry-vs-PK is intentional (see
    /// inline comment).
    pub fn new(security_level: MlKemSecurityLevel, data: Vec<u8>) -> Result<Self, MlKemError> {
        // wrap on entry so the
        // moved-in `Vec` is zeroized on the length-validation error
        // path too.
        let data = Zeroizing::new(data);
        let expected_size = security_level.secret_key_size();
        // Collapse the length-mismatch and structural-validation paths
        // to the SAME error variant (`InvalidSecretKeyFormat`).
        // Pattern-6 shape on the construction path of a *secret-bearing*
        // type: secret keys are not adversary-probed the way public keys
        // are (the caller already has the bytes), and there's no
        // diagnostic value in distinguishing the two paths at the type
        // level — one variant keeps the surface tighter; the
        // tracing::debug! captures the actual cause.
        if data.len() != expected_size {
            tracing::debug!(
                expected = expected_size,
                actual = data.len(),
                "MlKemSecretKey::new rejected: SK length mismatch"
            );
            return Err(MlKemError::InvalidSecretKeyFormat(format!(
                "ML-KEM-{} secret key bytes failed validation",
                security_level.name()
            )));
        }
        let algorithm = security_level.as_aws_algorithm();
        DecapsulationKey::new(algorithm, &data).map_err(|_e| {
            tracing::debug!("MlKemSecretKey::new rejected: aws-lc-rs SK parse failed");
            MlKemError::InvalidSecretKeyFormat(format!(
                "ML-KEM-{} secret key bytes failed validation",
                security_level.name()
            ))
        })?;
        Ok(Self { security_level, data })
    }

    /// Returns the security level
    #[must_use]
    pub const fn security_level(&self) -> MlKemSecurityLevel {
        self.security_level
    }

    /// Expose the secret key bytes.
    ///
    /// Sealed accessor per Secret Type Invariant I-8
    /// (`docs/SECRET_TYPE_INVARIANTS.md`).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.data
    }

    /// Clones the raw secret key bytes into a `Zeroizing<Vec<u8>>`.
    ///
    /// Prefer [`Self::expose_secret`] when a borrowed view is sufficient,
    /// and [`Self::into_bytes`] when consuming `self` is acceptable — both
    /// avoid the extra allocation. `to_bytes` exists for callers that need
    /// an owned copy without giving up the original key.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        // `self.data` is `Zeroizing<Vec<u8>>`; deref to the slice and
        // re-allocate into a fresh zeroizing copy.
        Zeroizing::new(self.data.to_vec())
    }

    /// Consumes the key and returns the raw bytes wrapped in `Zeroizing`.
    ///
    /// The returned `Zeroizing<Vec<u8>>` ensures the secret key bytes are
    /// automatically zeroized when dropped.
    #[must_use]
    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        // `self.data` is already `Zeroizing<Vec<u8>>`; just return it.
        self.data
    }

    /// Returns the public key (`ek`) bytes embedded in this secret key.
    ///
    /// Per FIPS 203 §6.1, the secret key (decapsulation key) layout is:
    /// `dk_pke || ek || H(ek) || z`, where:
    /// - `dk_pke` is the K-PKE decryption key (`384·k` bytes)
    /// - `ek` is the encapsulation (public) key (`384·k + 32` bytes)
    /// - `H(ek)` is a SHA3-256 hash of `ek` (32 bytes)
    /// - `z` is a 32-byte rejection-sampling seed
    ///
    /// This helper carves out the embedded `ek` slice so callers that need
    /// to bind the recipient public key into a KDF info string (RFC 9180
    /// §5.1 channel binding) can do so on the decrypt side without
    /// requiring the public key as a separate parameter. audit
    /// fix (H1) — convenience `pq_kem` decrypt now uses this helper to
    /// match the encrypt-side `hkdf_kem_info_with_pk` binding.
    ///
    /// The returned slice borrows from `self`, so it is zeroized when
    /// `self` drops.
    /// # Errors
    /// returns `MlKemError::InvalidKeyLength` when the SK
    /// buffer doesn't match the FIPS 203 layout for the configured
    /// security level. Previously a release build silently returned
    /// `&[]` on bounds failure, masking what should be an immediate
    /// "this SK was deserialized through a path that bypassed
    /// validation" signal. Callers feed this slice into HKDF info for
    /// channel binding; an empty slice would corrupt the binding
    /// silently rather than fail closed.
    pub fn embedded_public_key_bytes(&self) -> Result<&[u8], MlKemError> {
        // dk_pke length is 384·k, where 384·k = (sk_size − 96) / 2.
        // `saturating_sub` and `saturating_div` here are conservative;
        // the FIPS 203 SK sizes are constants well above 96, so the
        // arithmetic cannot underflow in practice — but the workspace
        // lint rejects raw `-`/`/` everywhere uniformly.
        let sk_size = self.security_level.secret_key_size();
        let dk_pke_len = sk_size.saturating_sub(96) / 2;
        let pk_size = self.security_level.public_key_size();
        let end = dk_pke_len.saturating_add(pk_size);
        // Bounds-checked slice — `dk_pke_len + pk_size` is exactly
        // `sk_size − 64` per the FIPS 203 layout, so this never panics
        // for a well-formed SK (length validated in `Self::new`).
        // `debug_assert!` makes the
        // well-formed-SK invariant visible at test time. L1
        // turns the release-mode silent-empty path into an explicit
        // error.
        debug_assert!(
            self.data.len() == sk_size && end <= self.data.len(),
            "MlKemSecretKey::embedded_public_key_bytes invariant violated: \
             data.len() = {}, expected sk_size = {}, slice end = {}",
            self.data.len(),
            sk_size,
            end
        );
        self.data.get(dk_pke_len..end).ok_or_else(|| MlKemError::InvalidKeyLength {
            variant: self.security_level.name().to_string(),
            size: sk_size,
            actual: self.data.len(),
            key_type: "embedded public key".to_string(),
        })
    }
}

impl ConstantTimeEq for MlKemSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.security_level.ct_eq(&other.security_level) & self.data.ct_eq(&other.data)
    }
}

// `PartialEq`/`Eq` are intentionally NOT implemented on `MlKemSecretKey`.
// See `docs/SECRET_TYPE_INVARIANTS.md` invariants I-5 and I-6: secret-key
// equality must go through `ConstantTimeEq::ct_eq` so that the returned
// `subtle::Choice` cannot be composed with short-circuiting operators.
// Enforced by `latticearc/tests/no_partial_eq_on_secret_types.rs`.

impl Zeroize for MlKemSecretKey {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl ZeroizeOnDrop for MlKemSecretKey {}

/// ML-KEM ciphertext
///
/// Contains the encapsulated shared secret for a specific security level.
#[derive(Debug, Clone)]
pub struct MlKemCiphertext {
    /// Security level used for encapsulation
    /// Consumer: security_level()
    security_level: MlKemSecurityLevel,
    /// Serialized ciphertext bytes
    /// Consumer: as_bytes(), into_bytes()
    data: Vec<u8>,
}

impl MlKemCiphertext {
    /// Creates a new ciphertext from raw bytes
    ///
    /// # Arguments
    /// * `security_level` - The security level used for encapsulation
    /// * `data` - Raw ciphertext bytes
    ///
    /// # Errors
    /// Returns error if the ciphertext length doesn't match the security level
    pub fn new(security_level: MlKemSecurityLevel, data: Vec<u8>) -> Result<Self, MlKemError> {
        let expected_size = security_level.ciphertext_size();
        if data.len() != expected_size {
            return Err(MlKemError::InvalidCiphertextLength {
                variant: security_level.name().to_string(),
                expected: expected_size,
                actual: data.len(),
            });
        }
        Ok(Self { security_level, data })
    }

    /// Returns the security level
    #[must_use]
    pub const fn security_level(&self) -> MlKemSecurityLevel {
        self.security_level
    }

    /// Returns a reference to the raw ciphertext bytes
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the ciphertext and returns the raw bytes
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

/// ML-KEM shared secret
///
/// Contains the 32-byte shared secret established through key encapsulation.
///
/// # Security Note
/// - Clone is intentionally NOT implemented to prevent copies of secret material
/// - Field is private to prevent direct access; use provided methods
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemSharedSecret {
    /// The 32-byte shared secret data (zeroized on drop, private)
    data: [u8; 32],
}

impl std::fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemSharedSecret").field("data", &"[REDACTED]").finish()
    }
}

impl MlKemSharedSecret {
    /// Creates a new shared secret from bytes
    #[must_use]
    pub fn new(data: [u8; 32]) -> Self {
        Self { data }
    }

    /// Creates a shared secret from a slice
    ///
    /// # Errors
    /// Returns error if the slice is not exactly 32 bytes
    pub fn from_slice(data: &[u8]) -> Result<Self, MlKemError> {
        if data.len() != 32 {
            return Err(MlKemError::InvalidKeyLength {
                variant: "ML-KEM".to_string(),
                size: 32,
                actual: data.len(),
                key_type: "shared secret".to_string(),
            });
        }
        // Copy straight into the zeroize-on-drop struct, so no separate named
        // stack copy of the shared secret is left behind.
        let mut ss = Self { data: [0u8; 32] };
        ss.data.copy_from_slice(data);
        Ok(ss)
    }

    /// Expose the shared secret bytes.
    ///
    /// Sealed accessor per Secret Type Invariant I-8
    /// (`docs/SECRET_TYPE_INVARIANTS.md`).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.data
    }

    /// Returns the shared secret as a fixed-size array reference.
    ///
    /// Typed view over the same bytes that [`Self::expose_secret`] returns;
    /// both are intentional duals (one slice-shaped, one array-shaped) and
    /// `MlKemSharedSecret` documents both as I-8 accessors in
    /// `docs/SECRET_TYPE_INVARIANTS.md`. The array form exists because the
    /// downstream KDF callers consume `&[u8; 32]` and the conversion would
    /// otherwise live at every callsite.
    #[must_use]
    pub const fn expose_secret_as_array(&self) -> &[u8; 32] {
        &self.data
    }
}

impl ConstantTimeEq for MlKemSharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.data.ct_eq(&other.data)
    }
}

// `PartialEq`/`Eq` are intentionally NOT implemented on `MlKemSharedSecret`.
// See invariants I-5/I-6 in `docs/SECRET_TYPE_INVARIANTS.md`. Use
// `ConstantTimeEq::ct_eq` for comparisons.

/// ML-KEM configuration
#[derive(Debug, Clone, Copy)]
pub struct MlKemConfig {
    /// Security level for the ML-KEM operations
    /// Consumer: generate_keypair_with_config()
    pub security_level: MlKemSecurityLevel,
}

impl Default for MlKemConfig {
    fn default() -> Self {
        Self { security_level: MlKemSecurityLevel::MlKem768 }
    }
}

/// ML-KEM keypair that holds the aws-lc-rs decapsulation key directly.
///
/// This type holds the in-memory `DecapsulationKey` object from aws-lc-rs,
/// avoiding the serialization/deserialization round-trip. Both this type and
/// [`MlKemSecretKey`] (with serialized bytes) support full decapsulation.
///
/// Use this type when the keypair stays in memory for the session lifetime.
/// Use [`MlKemSecretKey`] when keys need to be serialized for persistence.
///
/// # Zeroization
///
/// Zeroization of the inner `DecapsulationKey` is delegated to aws-lc-rs
/// (BoringSSL), which zeros key material on free. See SECURITY.md
/// ("aws-lc-rs-Wrapped Secret Types").
///
/// # Constant-Time Comparison
///
/// `ConstantTimeEq` is not implemented because the inner aws-lc-rs type
/// does not expose raw key bytes. `PartialEq` is also not implemented,
/// and a compile-time barrier in
/// `latticearc/tests/no_partial_eq_on_secret_types.rs` prevents one from
/// being added without removing the explicit assertion. See SECURITY.md
/// ("aws-lc-rs-Wrapped Secret Types").
pub struct MlKemDecapsulationKeyPair {
    /// The public key (serializable).
    public_key: MlKemPublicKey,
    /// The aws-lc-rs decapsulation key (not serializable).
    decaps_key: DecapsulationKey,
    /// Security level of this keypair.
    security_level: MlKemSecurityLevel,
}

impl MlKemDecapsulationKeyPair {
    /// Construct from the three component parts.
    ///
    /// `pub(crate)` so all three private fields stay encapsulated to
    /// the crate; production callers go through
    /// [`MlKem::generate_decapsulation_keypair`] and friends.
    pub(crate) fn new(
        public_key: MlKemPublicKey,
        decaps_key: DecapsulationKey,
        security_level: MlKemSecurityLevel,
    ) -> Self {
        Self { public_key, decaps_key, security_level }
    }

    /// Get the public key.
    #[must_use]
    pub fn public_key(&self) -> &MlKemPublicKey {
        &self.public_key
    }

    /// Get the public key bytes for transmission.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.public_key.as_bytes()
    }

    /// Get the security level.
    #[must_use]
    pub fn security_level(&self) -> MlKemSecurityLevel {
        self.security_level
    }

    /// Export the decapsulation (secret) key bytes for serialization.
    ///
    /// Uses `DecapsulationKey::key_bytes()` (available since aws-lc-rs v1.16.0).
    /// The returned bytes are wrapped in [`Zeroizing`] and will be wiped from
    /// memory when dropped.
    ///
    /// # Errors
    /// Returns an error if key serialization fails.
    pub fn decaps_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, MlKemError> {
        let sk_bytes = self.decaps_key.key_bytes().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Key serialization failed: {e}"))
        })?;
        Ok(Zeroizing::new(sk_bytes.as_ref().to_vec()))
    }

    /// Reconstruct a `MlKemDecapsulationKeyPair` from serialized secret key
    /// and public key bytes.
    ///
    /// This is the reverse of [`decaps_key_bytes()`](Self::decaps_key_bytes) —
    /// it takes the raw bytes from serialization and reconstructs the
    /// aws-lc-rs `DecapsulationKey` for decapsulation operations.
    ///
    /// # Arguments
    /// * `security_level` - ML-KEM security level (must match the original key)
    /// * `sk_bytes` - Secret key bytes from `decaps_key_bytes()`
    /// * `pk_bytes` - Public key bytes (needed to reconstruct the full keypair)
    ///
    /// # Errors
    /// Returns an error if the bytes are invalid or the wrong length.
    pub fn from_key_bytes(
        security_level: MlKemSecurityLevel,
        sk_bytes: &[u8],
        pk_bytes: &[u8],
    ) -> Result<Self, MlKemError> {
        let algorithm = security_level.as_aws_algorithm();
        let decaps_key = DecapsulationKey::new(algorithm, sk_bytes).map_err(|e| {
            MlKemError::KeyGenerationError(format!("Failed to reconstruct DecapsulationKey: {e}"))
        })?;

        let public_key = MlKemPublicKey::new(security_level, pk_bytes.to_vec())?;

        // FIPS 203 §6.1 SK/PK cross-check. ML-KEM secret keys embed
        // the public key at a known offset (`dk_pke_len = (sk_size −
        // 96) / 2`). Without this check, a caller who passes a
        // mismatched (sk, pk) pair from different keygens gets a
        // structurally valid keypair that silently produces wrong
        // decapsulation results — the only observable symptom is
        // opaque AEAD-layer decrypt failures, with no diagnostic
        // pointing at the keypair mismatch. Use constant-time compare:
        // the embedded PK is not itself secret, but the equality bit
        // gates further processing of secret material and a
        // variable-time leg would set a misuse precedent.
        let sk_size = security_level.secret_key_size();
        let dk_pke_len = sk_size.saturating_sub(96) / 2;
        let pk_size = security_level.public_key_size();
        let embedded_end = dk_pke_len.saturating_add(pk_size);
        let embedded_pk = sk_bytes.get(dk_pke_len..embedded_end).ok_or_else(|| {
            MlKemError::InvalidSecretKeyFormat(format!(
                "ML-KEM-{} secret key too short to embed public key",
                security_level.name()
            ))
        })?;
        let pk_match: bool = embedded_pk.ct_eq(pk_bytes).into();
        if !pk_match {
            return Err(MlKemError::InvalidSecretKeyFormat(format!(
                "ML-KEM-{} SK does not embed the supplied PK (FIPS 203 §6.1 mismatch)",
                security_level.name()
            )));
        }

        Ok(Self { public_key, decaps_key, security_level })
    }

    /// Decapsulate a ciphertext to recover the shared secret.
    ///
    /// This performs ML-KEM decapsulation using the in-memory aws-lc-rs
    /// `DecapsulationKey`, avoiding the serialization round-trip.
    ///
    /// # Errors
    /// Returns an error if decapsulation fails (e.g., invalid ciphertext).
    pub fn decapsulate(
        &self,
        ciphertext: &MlKemCiphertext,
    ) -> Result<MlKemSharedSecret, MlKemError> {
        // the keypair-method form skipped the
        // resource-limit pre-check the static helper enforces, leaving
        // an asymmetric defense surface. All adversary-reachable failure
        // paths (DoS-size rejection, parameter-set mismatch, and the
        // constant-time decap rejection itself) collapse to the same
        // opaque envelope so a chosen-ciphertext attacker cannot
        // distinguish them (FIPS 203 §6.3 implicit-rejection contract).
        if validate_decryption_size(ciphertext.as_bytes().len()).is_err()
            || ciphertext.security_level() != self.security_level
        {
            tracing::debug!(
                ct_len = ciphertext.as_bytes().len(),
                sk_level = ?self.security_level,
                ct_level = ?ciphertext.security_level(),
                "ML-KEM keypair decap rejected before key reconstruction"
            );
            return Err(MlKemError::DecapsulationError("decapsulation failed".to_string()));
        }

        let shared_secret = self
            .decaps_key
            .decapsulate(ciphertext.as_bytes().into())
            .map_err(|_e| MlKemError::DecapsulationError("decapsulation failed".to_string()))?;

        let ss_bytes = shared_secret.as_ref();
        MlKemSharedSecret::from_slice(ss_bytes)
    }
}

impl std::fmt::Debug for MlKemDecapsulationKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemDecapsulationKeyPair")
            .field("public_key", &self.public_key)
            .field("security_level", &self.security_level)
            .field("decaps_key", &"[REDACTED]")
            .finish()
    }
}

/// ML-KEM Key Encapsulation Mechanism
///
/// Implements FIPS 203 ML-KEM for all three security levels using aws-lc-rs
/// with FIPS 140-3 validation.
pub struct MlKem;

impl MlKem {
    /// Generate an ML-KEM keypair for the specified security level
    ///
    /// # Arguments
    /// * `security_level` - The security level (512, 768, or 1024)
    ///
    /// # Returns
    /// A tuple of (public_key, secret_key)
    ///
    /// # Errors
    /// Returns an error if key generation fails.
    ///
    /// # Example
    /// ```no_run
    /// use latticearc::primitives::kem::ml_kem::{MlKem, MlKemSecurityLevel};
    ///
    /// let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768).unwrap();
    /// ```
    ///
    /// # Entropy source
    /// aws-lc-rs uses its internal FIPS-approved DRBG — callers cannot supply
    /// an external RNG. Deterministic seed-based key generation is not supported
    /// by the current backend; tests requiring deterministic vectors must use
    /// the backend's own KAT interface directly.
    #[must_use = "generated keypair must be stored or used"]
    #[instrument(level = "debug", fields(security_level = ?security_level))]
    pub fn generate_keypair(
        security_level: MlKemSecurityLevel,
    ) -> Result<(MlKemPublicKey, MlKemSecretKey), MlKemError> {
        Self::generate_keypair_with_config(MlKemConfig { security_level })
    }

    /// Generate an ML-KEM keypair with SIMD configuration
    ///
    /// # Arguments
    /// * `config` - ML-KEM configuration including security level and SIMD settings
    ///
    /// # Returns
    /// A tuple of (public_key, secret_key)
    ///
    /// # Errors
    /// Returns an error if key generation or serialization fails.
    #[must_use = "generated keypair must be stored or used"]
    #[instrument(level = "debug", fields(security_level = ?config.security_level))]
    pub fn generate_keypair_with_config(
        config: MlKemConfig,
    ) -> Result<(MlKemPublicKey, MlKemSecretKey), MlKemError> {
        let algorithm = config.security_level.as_aws_algorithm();

        // Generate keypair using aws-lc-rs
        let decaps_key = DecapsulationKey::generate(algorithm).map_err(|e| {
            MlKemError::KeyGenerationError(format!("aws-lc-rs key generation failed: {e}"))
        })?;

        // Get the encapsulation (public) key
        let encaps_key = decaps_key.encapsulation_key().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Failed to derive encapsulation key: {e}"))
        })?;

        // Serialize public key
        let pk_bytes = encaps_key.key_bytes().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Failed to serialize public key: {e}"))
        })?;

        // Serialize secret key bytes via DecapsulationKey::key_bytes() (available since aws-lc-rs v1.16.0)
        let sk_bytes_obj = decaps_key.key_bytes().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Key serialization failed: {e}"))
        })?;

        let public_key = MlKemPublicKey::new(config.security_level, pk_bytes.as_ref().to_vec())?;
        let secret_key =
            MlKemSecretKey::new(config.security_level, sk_bytes_obj.as_ref().to_vec())?;

        // FIPS 140-3 §9.2 / IG 10.3.A: PCT runs on the just-generated
        // keypair. The `public_key` clone is structural — we need it
        // back as the return value after the PCT consumes the keypair
        // wrapper. NLL drops `pct_keypair` at its last use; no
        // explicit `drop` needed.
        let pct_keypair =
            MlKemDecapsulationKeyPair::new(public_key.clone(), decaps_key, config.security_level);
        crate::primitives::pct::pct_ml_kem(&pct_keypair).map_err(|e| {
            MlKemError::KeyGenerationError(format!(
                "Post-keygen PCT failed (FIPS 140-3 §9.2): {}",
                e
            ))
        })?;

        // The native PCT above only exercises the in-memory
        // `DecapsulationKey`. The production decap path that callers
        // actually run (key file load → `from_key_bytes` →
        // `decapsulate`) goes through serialization. Run a second
        // PCT on a keypair reconstructed from the serialized bytes
        // so a broken round-trip cannot escape keygen unnoticed.
        let roundtrip_keypair = MlKemDecapsulationKeyPair::from_key_bytes(
            config.security_level,
            sk_bytes_obj.as_ref(),
            pk_bytes.as_ref(),
        )?;
        crate::primitives::pct::pct_ml_kem(&roundtrip_keypair).map_err(|e| {
            MlKemError::KeyGenerationError(format!(
                "Post-keygen serialized-roundtrip PCT failed: {}",
                e
            ))
        })?;

        Ok((public_key, secret_key))
    }

    /// Generate an ML-KEM keypair that supports decapsulation.
    ///
    /// Unlike [`generate_keypair`](Self::generate_keypair), this returns an
    /// [`MlKemDecapsulationKeyPair`] that holds the aws-lc-rs `DecapsulationKey`
    /// directly, enabling actual decapsulation operations.
    ///
    /// This is the **correct** way to generate ML-KEM keys when you need to
    /// both encapsulate and decapsulate (e.g., in hybrid KEM).
    ///
    /// # Errors
    /// Returns an error if key generation or public key serialization fails.
    pub fn generate_decapsulation_keypair(
        security_level: MlKemSecurityLevel,
    ) -> Result<MlKemDecapsulationKeyPair, MlKemError> {
        let algorithm = security_level.as_aws_algorithm();

        let decaps_key = DecapsulationKey::generate(algorithm).map_err(|e| {
            MlKemError::KeyGenerationError(format!("aws-lc-rs key generation failed: {e}"))
        })?;

        let encaps_key = decaps_key.encapsulation_key().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Failed to derive encapsulation key: {e}"))
        })?;

        let pk_bytes = encaps_key.key_bytes().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Failed to serialize public key: {e}"))
        })?;

        let sk_bytes_obj = decaps_key.key_bytes().map_err(|e| {
            MlKemError::KeyGenerationError(format!("Key serialization failed: {e}"))
        })?;
        let public_key = MlKemPublicKey::new(security_level, pk_bytes.as_ref().to_vec())?;
        let keypair = MlKemDecapsulationKeyPair::new(public_key, decaps_key, security_level);

        // FIPS 140-3 IG 10.3.A: PCT on the just-generated keypair (the
        // hybrid-keygen path used by callers of this function).
        crate::primitives::pct::pct_ml_kem(&keypair).map_err(|e| {
            MlKemError::KeyGenerationError(format!(
                "Post-keygen PCT failed (FIPS 140-3 §9.2): {}",
                e
            ))
        })?;

        // Mirror of `generate_keypair_with_config`: callers that later
        // round-trip via `decaps_key_bytes` → `from_key_bytes` use a
        // path the in-memory PCT above does not exercise. Run a second
        // PCT on a reconstructed keypair so a broken serialization
        // cannot escape keygen.
        let roundtrip_keypair = MlKemDecapsulationKeyPair::from_key_bytes(
            security_level,
            sk_bytes_obj.as_ref(),
            pk_bytes.as_ref(),
        )?;
        crate::primitives::pct::pct_ml_kem(&roundtrip_keypair).map_err(|e| {
            MlKemError::KeyGenerationError(format!(
                "Post-keygen serialized-roundtrip PCT failed: {}",
                e
            ))
        })?;

        Ok(keypair)
    }

    /// Encapsulate a shared secret using the public key
    ///
    /// # Arguments
    /// * `public_key` - The public key to encapsulate to
    ///
    /// # Returns
    /// A tuple of (shared_secret, ciphertext)
    ///
    /// # Entropy source
    /// aws-lc-rs uses its internal FIPS-approved DRBG — callers cannot supply
    /// an external RNG. Deterministic seeded encapsulation is not supported by
    /// the current backend.
    ///
    /// # Errors
    /// Returns an error if the public key is invalid or encapsulation fails.
    #[instrument(level = "debug", skip(public_key), fields(pk_len = public_key.as_bytes().len(), security_level = ?public_key.security_level()))]
    pub fn encapsulate(
        public_key: &MlKemPublicKey,
    ) -> Result<(MlKemSharedSecret, MlKemCiphertext), MlKemError> {
        // the duplicate `validate_encryption_size`
        // pre-check here previously mapped failure via `e.to_string()`,
        // surfacing `requested=N, limit=M` from `ResourceError::Display`
        // — a structurally distinguishable error string that leaked the
        // configured cap to any caller. `encapsulate_with_config` now
        // owns the sole gate and emits an opaque error.
        Self::encapsulate_with_config(public_key)
    }

    /// Encapsulate a shared secret with SIMD configuration
    ///
    /// # Arguments
    /// * `public_key` - The public key to encapsulate to
    /// * `config` - SIMD configuration (currently informational; aws-lc-rs selects SIMD internally)
    ///
    /// # Returns
    /// A tuple of (shared_secret, ciphertext)
    ///
    /// # Errors
    /// Returns an error if the public key is invalid or encapsulation fails.
    #[instrument(level = "debug", skip(public_key), fields(pk_len = public_key.as_bytes().len(), security_level = ?public_key.security_level()))]
    pub fn encapsulate_with_config(
        public_key: &MlKemPublicKey,
    ) -> Result<(MlKemSharedSecret, MlKemCiphertext), MlKemError> {
        // map `validate_encryption_size`
        // failure to an opaque error string so the public-key length
        // and configured cap are not leaked through `Display`. The
        // upstream `requested=N, limit=M` detail is logged at
        // `tracing::debug!` for operators.
        if let Err(e) = validate_encryption_size(public_key.as_bytes().len()) {
            tracing::debug!(error = %e, pk_len = public_key.as_bytes().len(), "ML-KEM encap rejected: PK exceeds resource limit");
            return Err(MlKemError::EncapsulationError("encapsulation failed".to_string()));
        }

        let algorithm = public_key.security_level().as_aws_algorithm();

        // Create encapsulation key from public key bytes. Pattern-6:
        // collapse to the same opaque "encapsulation failed" message
        // siblings emit (lines above and below) so an attacker can't
        // string-match to distinguish "PK structurally invalid" from
        // "size cap exceeded" or "aws-lc-rs encapsulate failed". The
        // detail is logged via tracing::debug! for operators.
        let encaps_key = EncapsulationKey::new(algorithm, public_key.as_bytes()).map_err(|_e| {
            tracing::debug!("ML-KEM encap rejected: aws-lc-rs PK parse failed");
            MlKemError::EncapsulationError("encapsulation failed".to_string())
        })?;

        // Encapsulate to get ciphertext and shared secret. Encrypt-side
        // opacity (defense-in-depth per Pattern 6).
        let (ciphertext, shared_secret) = encaps_key.encapsulate().map_err(|_e| {
            log_crypto_operation_error!(op::ML_KEM_ENCAP, "aws-lc-rs encapsulate failed");
            MlKemError::EncapsulationError("encapsulation failed".to_string())
        })?;

        // Convert shared secret to our format
        let ss_bytes = shared_secret.as_ref();
        if ss_bytes.len() != 32 {
            return Err(MlKemError::EncapsulationError(format!(
                "Unexpected shared secret length: expected 32, got {}",
                ss_bytes.len()
            )));
        }

        // Length checked above; copy straight into the zeroize-on-drop struct.
        let mut ml_kem_ss = MlKemSharedSecret { data: [0u8; 32] };
        ml_kem_ss.data.copy_from_slice(ss_bytes);
        let ml_kem_ct =
            MlKemCiphertext::new(public_key.security_level(), ciphertext.as_ref().to_vec())?;

        Ok((ml_kem_ss, ml_kem_ct))
    }

    /// Decapsulate using the secret key and ciphertext
    ///
    /// # Arguments
    /// * `secret_key` - The ML-KEM secret key
    /// * `ciphertext` - The ciphertext to decapsulate
    ///
    /// # Returns
    /// The shared secret
    ///
    /// # Errors
    /// Returns an error if decapsulation fails or security levels mismatch.
    #[instrument(level = "debug", skip(secret_key, ciphertext), fields(ct_len = ciphertext.as_bytes().len(), security_level = ?ciphertext.security_level()))]
    pub fn decapsulate(
        secret_key: &MlKemSecretKey,
        ciphertext: &MlKemCiphertext,
    ) -> Result<MlKemSharedSecret, MlKemError> {
        // the duplicate `validate_decryption_size`
        // pre-check here previously mapped failure via `e.to_string()`,
        // surfacing `requested=N, limit=M` and breaking the FIPS 203
        // §6.3 implicit-rejection contract — a chosen-ciphertext
        // attacker could distinguish DoS-size rejection from the
        // constant-time decap rejection that all other paths produce.
        // `decapsulate_with_config` now owns the sole gate and emits an
        // opaque error.
        Self::decapsulate_with_config(secret_key, ciphertext)
    }

    /// Decapsulate with SIMD configuration
    ///
    /// # Arguments
    /// * `secret_key` - The ML-KEM secret key
    /// * `ciphertext` - The ciphertext to decapsulate
    /// * `config` - SIMD configuration
    ///
    /// # Returns
    /// The shared secret
    ///
    /// # Errors
    /// Returns an error if decapsulation fails or security levels mismatch.
    #[instrument(level = "debug", skip(secret_key, ciphertext), fields(ct_len = ciphertext.as_bytes().len(), security_level = ?ciphertext.security_level()))]
    pub fn decapsulate_with_config(
        secret_key: &MlKemSecretKey,
        ciphertext: &MlKemCiphertext,
    ) -> Result<MlKemSharedSecret, MlKemError> {
        // FIPS 203 §6.3 implicit-rejection contract: every failure path on
        // adversary-reachable input must surface the same opaque string so
        // a chosen-ciphertext attacker cannot distinguish (a) DoS-size
        // rejection, (b) parameter-set mismatch, (c) key-reconstruction
        // failure, or (d) the constant-time decap rejection itself. The
        // upstream cause is logged at `tracing::debug!` so operators with a
        // debug subscriber retain the detail. the
        // pre-checks below were previously distinguishable error strings.
        if validate_decryption_size(ciphertext.as_bytes().len()).is_err()
            || secret_key.security_level() != ciphertext.security_level()
        {
            tracing::debug!(
                ct_len = ciphertext.as_bytes().len(),
                sk_level = ?secret_key.security_level(),
                ct_level = ?ciphertext.security_level(),
                "ML-KEM decap rejected before key-reconstruction"
            );
            return Err(MlKemError::DecapsulationError("decapsulation failed".to_string()));
        }

        // Reconstruct DecapsulationKey from serialized bytes (available since aws-lc-rs v1.16.0).
        let algorithm = secret_key.security_level().as_aws_algorithm();
        let decaps_key =
            DecapsulationKey::new(algorithm, secret_key.expose_secret()).map_err(|e| {
                tracing::debug!(error = %e, "ML-KEM DecapsulationKey::new rejected secret key");
                MlKemError::DecapsulationError("decapsulation failed".to_string())
            })?;
        let shared_secret = decaps_key.decapsulate(ciphertext.as_bytes().into()).map_err(|e| {
            tracing::debug!(error = %e, "ML-KEM decapsulate rejected ciphertext");
            MlKemError::DecapsulationError("decapsulation failed".to_string())
        })?;
        let ss_bytes = shared_secret.as_ref();
        MlKemSharedSecret::from_slice(ss_bytes)
    }

    /// Get SIMD acceleration status for ML-KEM operations
    ///
    /// # Returns
    /// Current SIMD acceleration status including available CPU features
    /// and performance estimates
    ///
    /// # Note
    /// Reports compile-time capability. aws-lc-rs automatically selects the
    /// best SIMD path (AVX2/AVX-512/NEON) at runtime; this function cannot
    /// introspect which path was chosen.
    #[must_use]
    pub fn simd_status() -> SimdStatus {
        SimdStatus {
            acceleration_available: cfg!(any(target_arch = "x86_64", target_arch = "aarch64")),
            performance_multiplier: 1.0,
        }
    }
}

#[cfg(test)]
#[expect(clippy::panic_in_result_fn, reason = "Tests use assertions for verification")]
#[expect(clippy::expect_used, reason = "Tests use expect for simplicity")]
#[expect(clippy::unwrap_used, reason = "Tests use unwrap for simplicity")]
#[expect(clippy::explicit_iter_loop, reason = "Tests use iterator style")]
#[expect(clippy::indexing_slicing, reason = "Tests use direct indexing")]
mod tests {
    use super::*;

    #[test]
    fn test_shared_secret_constant_time_comparison_is_correct() {
        let ss1 = MlKemSharedSecret::new([1u8; 32]);
        let ss2 = MlKemSharedSecret::new([1u8; 32]);
        let ss3 = MlKemSharedSecret::new([2u8; 32]);

        // Secret comparison uses `ct_eq` (invariants I-5/I-6).
        assert!(bool::from(ss1.ct_eq(&ss2)));
        assert!(!bool::from(ss1.ct_eq(&ss3)));
    }

    #[test]
    fn test_key_generation_with_rng_succeeds() -> Result<(), MlKemError> {
        let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;

        // Verify keys were generated correctly
        assert!(!pk.as_bytes().iter().all(|&b| b == 0));
        assert!(!sk.expose_secret().iter().all(|&b| b == 0));
        assert_eq!(pk.as_bytes().len(), MlKemSecurityLevel::MlKem768.public_key_size());
        assert_eq!(sk.expose_secret().len(), MlKemSecurityLevel::MlKem768.secret_key_size());
        Ok(())
    }

    #[test]
    fn test_encapsulation_decapsulation_roundtrip() -> Result<(), MlKemError> {
        let security_levels = [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ];

        for sl in security_levels {
            let (pk, sk) = MlKem::generate_keypair(sl)?;
            let (ss_enc, ct) = MlKem::encapsulate(&pk)?;
            let ss_dec = MlKem::decapsulate(&sk, &ct)?;
            assert!(bool::from(ss_enc.ct_eq(&ss_dec)));
        }
        Ok(())
    }

    #[test]
    fn test_shared_secret_from_slice_roundtrip() -> Result<(), MlKemError> {
        let valid_bytes = vec![1u8; 32];
        let ss = MlKemSharedSecret::from_slice(&valid_bytes)?;
        assert_eq!(ss.expose_secret(), &valid_bytes[..]);

        let invalid_bytes = vec![1u8; 31];
        let result = MlKemSharedSecret::from_slice(&invalid_bytes);
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn test_ml_kem_secret_key_zeroization_succeeds() {
        let (_pk, mut sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)
            .expect("Key generation should succeed");

        let sk_bytes_before = sk.expose_secret().to_vec();
        assert!(
            !sk_bytes_before.iter().all(|&b| b == 0),
            "Secret key should contain non-zero data"
        );

        sk.zeroize();

        let sk_bytes_after = sk.expose_secret();
        assert!(sk_bytes_after.iter().all(|&b| b == 0), "Secret key should be zeroized");
    }

    #[test]
    fn test_ml_kem_shared_secret_zeroization_succeeds() {
        let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)
            .expect("Key generation should succeed");

        let (mut shared_secret, _ct) =
            MlKem::encapsulate(&pk).expect("Encapsulation should succeed");

        let ss_bytes_before = shared_secret.expose_secret().to_vec();
        assert!(
            !ss_bytes_before.iter().all(|&b| b == 0),
            "Shared secret should contain non-zero data"
        );

        shared_secret.zeroize();

        let ss_bytes_after = shared_secret.expose_secret();
        assert!(ss_bytes_after.iter().all(|&b| b == 0), "Shared secret should be zeroized");
    }

    #[test]
    fn test_public_key_conversions_has_correct_size() -> Result<(), MlKemError> {
        let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;

        // Test as_bytes
        let bytes = pk.as_bytes();
        assert_eq!(bytes.len(), 1184);

        // Test into_bytes
        let pk2 = MlKemPublicKey::new(pk.security_level(), vec![0u8; 1184])?;
        let bytes2 = pk2.into_bytes();
        assert_eq!(bytes2.len(), 1184);
        Ok(())
    }

    #[test]
    fn test_security_level_names_match_spec_is_correct() {
        assert_eq!(MlKemSecurityLevel::MlKem512.name(), "ML-KEM-512");
        assert_eq!(MlKemSecurityLevel::MlKem768.name(), "ML-KEM-768");
        assert_eq!(MlKemSecurityLevel::MlKem1024.name(), "ML-KEM-1024");
    }

    #[test]
    fn test_cross_security_level_keys_have_correct_sizes_has_correct_size() -> Result<(), MlKemError>
    {
        let (pk512, _sk512) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;
        let (pk768, _sk768) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
        let (pk1024, _sk1024) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem1024)?;

        // Ensure keys have correct sizes
        assert_eq!(pk512.as_bytes().len(), 800);
        assert_eq!(pk768.as_bytes().len(), 1184);
        assert_eq!(pk1024.as_bytes().len(), 1568);
        Ok(())
    }

    #[test]
    fn test_all_security_levels_zeroization_succeeds() {
        let levels = [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ];

        for level in levels.iter() {
            let (_pk, mut sk) =
                MlKem::generate_keypair(*level).expect("Key generation should succeed");

            let sk_bytes_before = sk.expose_secret().to_vec();
            assert!(
                !sk_bytes_before.iter().all(|&b| b == 0),
                "Secret key for {:?} should contain non-zero data",
                level
            );

            sk.zeroize();

            let sk_bytes_after = sk.expose_secret();
            assert!(
                sk_bytes_after.iter().all(|&b| b == 0),
                "Secret key for {:?} should be zeroized",
                level
            );
        }
    }

    #[test]
    fn test_public_key_serialization_roundtrip() -> Result<(), MlKemError> {
        let levels = [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ];

        for level in levels {
            let (pk, _sk) = MlKem::generate_keypair(level)?;

            // Serialize to bytes
            let pk_bytes = pk.to_bytes();
            assert_eq!(pk_bytes.len(), level.public_key_size());

            // Deserialize from bytes
            let restored_pk = MlKemPublicKey::from_bytes(&pk_bytes, level)?;
            assert_eq!(restored_pk.security_level(), level);
            assert_eq!(restored_pk.as_bytes(), pk.as_bytes());

            // Verify restored key can be used for encapsulation
            let (shared_secret, ciphertext) = MlKem::encapsulate(&restored_pk)?;
            assert_eq!(shared_secret.expose_secret().len(), 32);
            assert_eq!(ciphertext.as_bytes().len(), level.ciphertext_size());
        }
        Ok(())
    }

    #[test]
    fn test_public_key_from_bytes_invalid_length_fails() {
        // Test that from_bytes rejects invalid key lengths
        let invalid_bytes = vec![0u8; 100]; // Wrong size for any level

        let result = MlKemPublicKey::from_bytes(&invalid_bytes, MlKemSecurityLevel::MlKem512);
        assert!(result.is_err());

        let result = MlKemPublicKey::from_bytes(&invalid_bytes, MlKemSecurityLevel::MlKem768);
        assert!(result.is_err());

        let result = MlKemPublicKey::from_bytes(&invalid_bytes, MlKemSecurityLevel::MlKem1024);
        assert!(result.is_err());
    }

    #[test]
    fn test_decapsulate_succeeds_with_valid_key_succeeds() -> Result<(), MlKemError> {
        let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
        let (ss_enc, ct) = MlKem::encapsulate(&pk)?;

        // Decapsulation should succeed and produce matching shared secret
        let ss_dec = MlKem::decapsulate(&sk, &ct)?;
        assert!(bool::from(ss_enc.ct_eq(&ss_dec)));
        Ok(())
    }

    // Corrupted ciphertext tests
    #[test]
    fn test_corrupted_ciphertext_invalid_length_fails() -> Result<(), MlKemError> {
        let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;
        let (_ss, mut ct) = MlKem::encapsulate(&pk)?;

        // Truncate ciphertext to invalid length
        ct.data.truncate(ct.data.len() - 10);

        // Should fail due to length mismatch
        let result = MlKem::decapsulate(&sk, &ct);
        assert!(result.is_err(), "Decapsulation with truncated ciphertext should fail");
        Ok(())
    }

    #[test]
    fn test_corrupted_ciphertext_modified_bytes_fails() -> Result<(), MlKemError> {
        let (pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
        let (ss_enc, mut ct) = MlKem::encapsulate(&pk)?;

        // Corrupt first byte
        ct.data[0] ^= 0xFF;

        // ML-KEM uses implicit rejection (FIPS 203 §7.3): corrupted ciphertext
        // produces a different shared secret rather than an error
        let ss_dec = MlKem::decapsulate(&sk, &ct)?;
        assert!(
            !bool::from(ss_enc.ct_eq(&ss_dec)),
            "Corrupted ciphertext must yield different shared secret"
        );
        Ok(())
    }

    #[test]
    fn test_ciphertext_construction_invalid_length_fails() {
        // Test that ciphertext construction rejects invalid lengths
        let invalid_data = vec![0u8; 100]; // Wrong size for ML-KEM-512
        let result = MlKemCiphertext::new(MlKemSecurityLevel::MlKem512, invalid_data);
        assert!(result.is_err(), "Should reject ciphertext with wrong length");

        // Test for each security level
        let invalid_768 = vec![0u8; 500];
        let result = MlKemCiphertext::new(MlKemSecurityLevel::MlKem768, invalid_768);
        assert!(result.is_err());

        let invalid_1024 = vec![0u8; 600];
        let result = MlKemCiphertext::new(MlKemSecurityLevel::MlKem1024, invalid_1024);
        assert!(result.is_err());
    }

    // Deterministic key generation tests
    // aws-lc-rs uses an internal FIPS-approved DRBG that adds its own entropy.
    // External seeds do NOT produce deterministic output — this is correct FIPS behavior.
    // Invalid public key tests
    #[test]
    fn test_encapsulate_with_invalid_public_key_length_fails() {
        // Test with wrong-sized public key for ML-KEM-512
        let invalid_pk_data = vec![0u8; 100]; // Should be 800
        let result = MlKemPublicKey::new(MlKemSecurityLevel::MlKem512, invalid_pk_data);
        assert!(result.is_err(), "Should reject public key with invalid length");
    }

    #[test]
    fn test_public_key_validation_all_levels_accepts_valid_rejects_invalid_is_correct() {
        for (level, size) in [
            (MlKemSecurityLevel::MlKem512, 800),
            (MlKemSecurityLevel::MlKem768, 1184),
            (MlKemSecurityLevel::MlKem1024, 1568),
        ] {
            // Valid size should succeed
            let valid_pk = MlKemPublicKey::new(level, vec![0u8; size]);
            assert!(valid_pk.is_ok(), "Valid public key for {} should be accepted", level.name());

            // Invalid sizes should fail
            let too_small = MlKemPublicKey::new(level, vec![0u8; size - 1]);
            assert!(
                too_small.is_err(),
                "Too small public key for {} should be rejected",
                level.name()
            );

            let too_large = MlKemPublicKey::new(level, vec![0u8; size + 1]);
            assert!(
                too_large.is_err(),
                "Too large public key for {} should be rejected",
                level.name()
            );
        }
    }

    // Cross-parameter set tests
    #[test]
    fn test_decapsulate_with_mismatched_security_levels_fails() -> Result<(), MlKemError> {
        let (pk512, _sk512) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;
        let (_pk768, sk768) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;

        // Encapsulate with MlKem512
        let (_ss, ct512) = MlKem::encapsulate(&pk512)?;

        // Try to decapsulate with MlKem768 secret key (should fail).
        // FIPS 203 §6.3 implicit-rejection contract: the failure path must
        // surface the same opaque error as constant-time decap rejection,
        // so this test asserts only `is_err()`.
        let result = MlKem::decapsulate(&sk768, &ct512);
        assert!(result.is_err(), "Decapsulation with mismatched security levels should fail");

        Ok(())
    }

    #[test]
    fn test_ciphertext_security_level_accessor_returns_correct_level_succeeds()
    -> Result<(), MlKemError> {
        for level in [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ] {
            let (pk, _sk) = MlKem::generate_keypair(level)?;
            let (_ss, ct) = MlKem::encapsulate(&pk)?;

            assert_eq!(ct.security_level(), level, "Ciphertext should have correct security level");
            assert_eq!(ct.as_bytes().len(), level.ciphertext_size());
        }
        Ok(())
    }

    // Encapsulation determinism tests
    #[test]
    fn test_encapsulate_produces_different_ciphertexts_succeeds() -> Result<(), MlKemError> {
        let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;

        // Encapsulate twice with same public key
        let (ss1, ct1) = MlKem::encapsulate(&pk)?;
        let (ss2, ct2) = MlKem::encapsulate(&pk)?;

        // Ciphertexts should differ (randomized encapsulation)
        assert_ne!(
            ct1.as_bytes(),
            ct2.as_bytes(),
            "Randomized encapsulation should produce different ciphertexts"
        );

        // Shared secrets should also differ
        assert_ne!(
            ss1.expose_secret(),
            ss2.expose_secret(),
            "Different encapsulations should produce different shared secrets"
        );

        Ok(())
    }

    // Resource limit tests
    #[test]
    fn test_encapsulate_oversized_public_key_fails() {
        // Create a public key that's too large (exceeds resource limit)
        let oversized_pk = MlKemPublicKey::new(
            MlKemSecurityLevel::MlKem1024,
            vec![0u8; 101 * 1024 * 1024], // 101MB exceeds limit
        );

        // Construction should fail first due to size mismatch
        assert!(oversized_pk.is_err(), "Oversized public key should be rejected");
    }

    #[test]
    fn test_decapsulate_oversized_ciphertext_succeeds() -> Result<(), MlKemError> {
        let (_pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;

        // Create an oversized ciphertext (exceeds resource limit)
        let oversized_ct = MlKemCiphertext::new(
            MlKemSecurityLevel::MlKem512,
            vec![0u8; 101 * 1024 * 1024], // 101MB exceeds limit
        );

        // Construction should fail first due to size mismatch
        assert!(oversized_ct.is_err(), "Oversized ciphertext should be rejected");
        Ok(())
    }

    #[test]
    fn test_decapsulation_keypair_roundtrip() -> Result<(), MlKemError> {
        for level in [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ] {
            let keypair = MlKem::generate_decapsulation_keypair(level)?;
            assert_eq!(keypair.security_level(), level);
            assert_eq!(keypair.public_key_bytes().len(), level.public_key_size());

            // Encapsulate using the public key
            let (ss_enc, ct) = MlKem::encapsulate(keypair.public_key())?;

            // Decapsulate using the real decapsulation key
            let ss_dec = keypair.decapsulate(&ct)?;

            // Shared secrets must match
            assert_eq!(
                ss_enc.expose_secret(),
                ss_dec.expose_secret(),
                "Encapsulate/decapsulate roundtrip must produce matching shared secrets for {}",
                level.name()
            );
        }
        Ok(())
    }

    #[test]
    fn test_decapsulation_keypair_security_level_mismatch_fails() -> Result<(), MlKemError> {
        let keypair_512 = MlKem::generate_decapsulation_keypair(MlKemSecurityLevel::MlKem512)?;
        let (pk_768, _) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
        let (_, ct_768) = MlKem::encapsulate(&pk_768)?;

        // Decapsulating a 768 ciphertext with a 512 keypair should fail
        let result = keypair_512.decapsulate(&ct_768);
        assert!(result.is_err());
        Ok(())
    }

    // ========================================================================
    // Phase 4: Additional coverage tests for uncovered getters/methods
    // ========================================================================

    #[test]
    fn test_shared_secret_size_is_32_for_all_levels_has_correct_size() {
        // shared_secret_size() is 32 for all levels
        assert_eq!(MlKemSecurityLevel::MlKem512.shared_secret_size(), 32);
        assert_eq!(MlKemSecurityLevel::MlKem768.shared_secret_size(), 32);
        assert_eq!(MlKemSecurityLevel::MlKem1024.shared_secret_size(), 32);
    }

    #[test]
    fn test_nist_security_category_matches_spec_succeeds() {
        assert_eq!(MlKemSecurityLevel::MlKem512.nist_security_category(), 1);
        assert_eq!(MlKemSecurityLevel::MlKem768.nist_security_category(), 3);
        assert_eq!(MlKemSecurityLevel::MlKem1024.nist_security_category(), 5);
    }

    #[test]
    fn test_ml_kem_config_default_is_ml_kem_768_succeeds() {
        let config = MlKemConfig::default();
        assert!(matches!(config.security_level, MlKemSecurityLevel::MlKem768));
    }

    #[test]
    fn test_ml_kem_secret_key_security_level_getter_returns_correct_level_succeeds()
    -> Result<(), MlKemError> {
        for level in [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ] {
            let (_pk, sk) = MlKem::generate_keypair(level)?;
            assert_eq!(sk.security_level(), level);
        }
        Ok(())
    }

    #[test]
    fn test_decapsulation_keypair_debug_redacts_secret_succeeds() -> Result<(), MlKemError> {
        let keypair = MlKem::generate_decapsulation_keypair(MlKemSecurityLevel::MlKem768)?;
        let debug = format!("{:?}", keypair);
        assert!(debug.contains("MlKemDecapsulationKeyPair"));
        assert!(debug.contains("[REDACTED]"));
        // Verify secret key material is not leaked in Debug output
        assert!(debug.contains("decaps_key: \"[REDACTED]\""));
        Ok(())
    }

    // ========================================================================
    // Additional coverage: uncovered methods and error paths
    // ========================================================================

    #[test]
    fn test_secret_key_into_bytes_has_correct_length_has_correct_size() -> Result<(), MlKemError> {
        let (_pk, sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem768)?;
        let expected_len = MlKemSecurityLevel::MlKem768.secret_key_size();
        let bytes = sk.into_bytes();
        assert_eq!(bytes.len(), expected_len);
        Ok(())
    }

    #[test]
    fn test_secret_key_constant_time_eq_succeeds() -> Result<(), MlKemError> {
        let level = MlKemSecurityLevel::MlKem512;
        let sk1 = MlKemSecretKey::new(level, vec![0xAA; level.secret_key_size()])?;
        let sk2 = MlKemSecretKey::new(level, vec![0xAA; level.secret_key_size()])?;
        let sk3 = MlKemSecretKey::new(level, vec![0xBB; level.secret_key_size()])?;

        assert!(bool::from(sk1.ct_eq(&sk2)));
        assert!(!bool::from(sk1.ct_eq(&sk3)));
        Ok(())
    }

    #[test]
    fn test_secret_key_new_wrong_length_fails() {
        // SK::new returns the same variant for both length-mismatch
        // and structural-validation paths (Pattern-6 collapse).
        // `InvalidSecretKeyFormat` maps to FIPS 0x010C (vs PK's
        // 0x010B) for audit-trail granularity.
        let result = MlKemSecretKey::new(MlKemSecurityLevel::MlKem768, vec![0u8; 100]);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), MlKemError::InvalidSecretKeyFormat(_)),
            "wrong-length SK must return InvalidSecretKeyFormat (Pattern-6 collapse)"
        );
    }

    #[test]
    fn test_ciphertext_into_bytes_has_correct_length_has_correct_size() -> Result<(), MlKemError> {
        let (pk, _sk) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;
        let (_ss, ct) = MlKem::encapsulate(&pk)?;
        let expected_len = ct.as_bytes().len();
        let bytes = ct.into_bytes();
        assert_eq!(bytes.len(), expected_len);
        Ok(())
    }

    #[test]
    fn test_shared_secret_as_array_matches_original_succeeds() {
        let data = [0x42u8; 32];
        let ss = MlKemSharedSecret::new(data);
        let arr = ss.expose_secret_as_array();
        assert_eq!(*arr, data);
    }

    #[test]
    fn test_simd_status_reports_available_is_correct() {
        let status = MlKem::simd_status();
        assert!(status.acceleration_available);
        assert!((status.performance_multiplier - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_ml_kem_error_display_all_variants_are_non_empty_fails() {
        let errors: Vec<MlKemError> = vec![
            MlKemError::KeyGenerationError("kg fail".into()),
            MlKemError::EncapsulationError("enc fail".into()),
            MlKemError::DecapsulationError("dec fail".into()),
            MlKemError::InvalidKeyLength {
                variant: "ML-KEM-768".into(),
                size: 1184,
                actual: 100,
                key_type: "public key".into(),
            },
            MlKemError::InvalidCiphertextLength {
                variant: "ML-KEM-512".into(),
                expected: 768,
                actual: 100,
            },
            MlKemError::UnsupportedSecurityLevel("bad".into()),
            MlKemError::CryptoError("crypto fail".into()),
        ];
        for err in &errors {
            let msg = format!("{err}");
            assert!(!msg.is_empty(), "Display should not be empty for {:?}", err);
        }
    }

    #[test]
    fn test_ml_kem_security_level_secret_key_sizes_match_spec_is_correct() {
        assert_eq!(MlKemSecurityLevel::MlKem512.secret_key_size(), 1632);
        assert_eq!(MlKemSecurityLevel::MlKem768.secret_key_size(), 2400);
        assert_eq!(MlKemSecurityLevel::MlKem1024.secret_key_size(), 3168);
    }

    #[test]
    fn test_ml_kem_security_level_ciphertext_sizes_match_spec_is_correct() {
        assert_eq!(MlKemSecurityLevel::MlKem512.ciphertext_size(), 768);
        assert_eq!(MlKemSecurityLevel::MlKem768.ciphertext_size(), 1088);
        assert_eq!(MlKemSecurityLevel::MlKem1024.ciphertext_size(), 1568);
    }

    #[test]
    fn test_ml_kem_config_custom_stores_level_is_correct() {
        let config = MlKemConfig { security_level: MlKemSecurityLevel::MlKem1024 };
        assert!(matches!(config.security_level, MlKemSecurityLevel::MlKem1024));
    }

    /// Pattern 8 Rule 4: parameter-influence test —
    /// `MlKemConfig.security_level` influences `generate_keypair_with_config`
    /// (each level produces keys / ciphertexts of distinct sizes per FIPS
    /// 203). Existing tests only checked struct construction, not effect.
    #[test]
    fn test_security_level_influences_generate_keypair_with_config() -> Result<(), MlKemError> {
        for level in [
            MlKemSecurityLevel::MlKem512,
            MlKemSecurityLevel::MlKem768,
            MlKemSecurityLevel::MlKem1024,
        ] {
            let config = MlKemConfig { security_level: level };
            let (pk, sk) = MlKem::generate_keypair_with_config(config)?;
            assert_eq!(
                pk.security_level(),
                level,
                "config.security_level={:?} did not propagate to public key",
                level,
            );
            assert_eq!(
                sk.security_level(),
                level,
                "config.security_level={:?} did not propagate to secret key",
                level,
            );
            assert_eq!(
                pk.as_bytes().len(),
                level.public_key_size(),
                "config.security_level={:?} produced wrong public-key size",
                level,
            );
        }
        Ok(())
    }

    #[test]
    fn test_public_key_security_level_getter_returns_correct_level_succeeds()
    -> Result<(), MlKemError> {
        let (pk, _) = MlKem::generate_keypair(MlKemSecurityLevel::MlKem512)?;
        assert_eq!(pk.security_level(), MlKemSecurityLevel::MlKem512);
        Ok(())
    }

    #[test]
    fn test_security_level_constant_time_eq_is_correct() {
        assert!(bool::from(MlKemSecurityLevel::MlKem768.ct_eq(&MlKemSecurityLevel::MlKem768)));
        assert!(!bool::from(MlKemSecurityLevel::MlKem512.ct_eq(&MlKemSecurityLevel::MlKem1024)));
    }
}
