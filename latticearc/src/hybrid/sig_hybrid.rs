#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]

//! Hybrid Digital Signatures Module
//!
//! This module provides hybrid digital signatures that combine post-quantum
//! (ML-DSA) and classical (Ed25519) signature algorithms for enhanced security
//! during the quantum transition period.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │                    HYBRID SIGNATURE: Signing Flow                       │
//! ├─────────────────────────────────────────────────────────────────────────┤
//! │                                                                         │
//! │  ┌─────────────┐                                                        │
//! │  │   Message   │                                                        │
//! │  │     M       │                                                        │
//! │  └──────┬──────┘                                                        │
//! │         │                                                               │
//! │         ├────────────────────────────────────────┐                      │
//! │         │                                        │                      │
//! │         ▼                                        ▼                      │
//! │  ┌──────────────────────┐              ┌──────────────────────┐         │
//! │  │    ML-DSA-65 Sign    │              │   Ed25519 Sign       │         │
//! │  │                      │              │                      │         │
//! │  │  SK_pq + M ──► σ_pq  │              │  SK_ed + M ──► σ_ed  │         │
//! │  │    (3309 bytes)      │              │    (64 bytes)        │         │
//! │  └──────────┬───────────┘              └──────────┬───────────┘         │
//! │             │                                     │                     │
//! │             └────────────────┬────────────────────┘                     │
//! │                              │                                          │
//! │                              ▼                                          │
//! │                  ┌───────────────────────┐                              │
//! │                  │  Hybrid Signature     │                              │
//! │                  │  σ = σ_pq ║ σ_ed      │                              │
//! │                  │  (3309 + 64 = 3373 B) │                              │
//! │                  └───────────────────────┘                              │
//! │                                                                         │
//! └─────────────────────────────────────────────────────────────────────────┘
//!
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │                    HYBRID SIGNATURE: Verification Flow                  │
//! ├─────────────────────────────────────────────────────────────────────────┤
//! │                                                                         │
//! │  ┌─────────────┐         ┌───────────────────────┐                      │
//! │  │   Message   │         │  Hybrid Signature     │                      │
//! │  │     M       │         │  σ = σ_pq ║ σ_ed      │                      │
//! │  └──────┬──────┘         └───────────┬───────────┘                      │
//! │         │                            │                                  │
//! │         │  ┌─────────────────────────┴─────────────────────────┐        │
//! │         │  │                                                   │        │
//! │         │  │ Parse: first 3309 bytes = σ_pq, last 64 = σ_ed   │        │
//! │         │  │                                                   │        │
//! │         │  └──────────────────┬────────────────────────────────┘        │
//! │         │                     │                                         │
//! │         ├────────────────────┬┴───────────────────┐                     │
//! │         │                    │                    │                     │
//! │         ▼                    ▼                    ▼                     │
//! │  ┌────────────────┐   ┌────────────────┐   ┌────────────────┐           │
//! │  │ ML-DSA Verify  │   │                │   │ Ed25519 Verify │           │
//! │  │                │   │                │   │                │           │
//! │  │ PK_pq, M, σ_pq │   │     AND        │   │ PK_ed, M, σ_ed │           │
//! │  │       │        │   │                │   │       │        │           │
//! │  └───────┼────────┘   └───────┬────────┘   └───────┼────────┘           │
//! │          │                    │                    │                    │
//! │          ▼                    ▼                    ▼                    │
//! │       ┌─────┐             ┌──────┐             ┌─────┐                  │
//! │       │ OK? │─────────────┤ BOTH ├─────────────│ OK? │                  │
//! │       └─────┘             └──┬───┘             └─────┘                  │
//! │                              │                                          │
//! │                              ▼                                          │
//! │                     ┌────────────────┐                                  │
//! │                     │  Valid = true  │                                  │
//! │                     │  iff BOTH pass │                                  │
//! │                     └────────────────┘                                  │
//! │                                                                         │
//! └─────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Key Sizes Summary
//!
//! | Component   | Public Key | Secret Key | Signature  |
//! |-------------|------------|------------|------------|
//! | ML-DSA-65   | 1952 B     | 4032 B     | 3309 B     |
//! | Ed25519     | 32 B       | 32 B       | 64 B       |
//! | **Hybrid**  | **1984 B** | **4064 B** | **3373 B** |
//!
//! # Security Properties
//!
//! - **EUF-CMA** (Existential Unforgeability under Chosen Message Attack) security
//! - **AND-composition**: Requires breaking BOTH ML-DSA AND Ed25519 to forge
//! - Automatic memory zeroization for secret keys via [`ZeroizeOnDrop`]
//!
//! # Transcript modes
//!
//! Every hybrid signature binds a per-scheme label into both legs (the
//! "H1 / M1" transcript fix). 0.13 adds two further modes, each with its own
//! label family so no signature from one mode verifies under another, even
//! if one leg is broken:
//!
//! | Mode | Entry points | ML-DSA leg | Ed25519 leg |
//! |------|--------------|------------|-------------|
//! | plain | [`sign`] / [`verify`] | `ML-DSA.Sign(M, ctx = LABEL)` | `Ed25519(SHA-512(LABEL ‖ 0x00 ‖ M))` |
//! | context | [`sign_with_context`] / [`verify_with_context`] | `ML-DSA.Sign(M, ctx = LABEL-ctx ‖ 0x00 ‖ app_ctx)` | `Ed25519(SHA-512(LABEL-ctx ‖ 0x00 ‖ ‖app_ctx‖ ‖ app_ctx ‖ M))` |
//! | pre-hashed | [`sign_prehashed`] / [`verify_prehashed`] | `HashML-DSA.Sign(SHA-512(M), ctx = LABEL-ph ‖ 0x00 ‖ app_ctx)` | `Ed25519ph(SHA-512(M), ctx = LABEL-ph ‖ 0x00 ‖ app_ctx)` |
//!
//! `‖app_ctx‖` is the context length in one byte. The byte-level specification,
//! sufficient to write an independent verifier, is `docs/ENCRYPTION_FORMATS.md`.
//!
//! The context and pre-hashed modes require a non-empty application context
//! of at most [`MAX_HYBRID_SIG_CONTEXT_LEN`] bytes. The pre-hashed mode takes
//! a caller-computed SHA-512 digest, so content of any size can be signed
//! without the 64 KiB message cap that bounds the other two modes.
//! [`generate_keypair_from_seed`] derives both legs from one 32-byte seed.
//!
//! # Example
//!
//! ```rust,no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use latticearc::hybrid::sig_hybrid::{generate_keypair, sign, verify};
//!
//! // Generate hybrid keypair
//! let (pk, sk) = generate_keypair()?;
//!
//! // Sign a message (hedged: the ML-DSA leg draws fresh randomness, so two
//! // signatures of the same message differ; the Ed25519 leg is deterministic)
//! let message = b"Hello, hybrid signatures!";
//! let signature = sign(&sk, message)?;
//!
//! // Verify the signature
//! let is_valid = verify(&pk, message, &signature)?;
//! assert!(is_valid);
//! # Ok(())
//! # }
//! ```
//!
//! [`ZeroizeOnDrop`]: zeroize::ZeroizeOnDrop

use ed25519_dalek::Signature as DalekSignature;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::log_crypto_operation_error;
use crate::primitives::ec::ed25519::{Ed25519KeyPair, Ed25519Signature as Ed25519SignatureOps};
use crate::primitives::ec::traits::{EcKeyPair, EcSignature};
use crate::primitives::kdf::hkdf::hkdf;
use crate::primitives::sig::ml_dsa::{
    MlDsaError, MlDsaParameterSet, MlDsaPublicKey, MlDsaSecretKey, MlDsaSignature,
    PrehashAlgorithm, generate_keypair as ml_dsa_generate_keypair,
    generate_keypair_from_seed as ml_dsa_generate_keypair_from_seed,
};
use crate::types::domains::{
    HYBRID_SIG_SEED_ED25519_INFO, HYBRID_SIG_SEED_ML_DSA_INFO,
    SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_CTX, SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_PH,
    SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_CTX, SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_PH,
    SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_CTX, SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_PH,
    SigSchemeLabel, hash_with_context, hash_with_context_and_app_ctx, sig_context,
};
use crate::unified_api::logging::op;

/// Map the ML-DSA parameter set to the corresponding hybrid scheme label so
/// the sign and verify paths use the same domain-separation context (H1 fix).
///
/// Closed match — adding a new `MlDsaParameterSet` variant forces a compile
/// error here, which is the structural enforcement [`SigSchemeLabel`] needs.
const fn hybrid_scheme_label(parameter_set: MlDsaParameterSet) -> SigSchemeLabel {
    match parameter_set {
        MlDsaParameterSet::MlDsa44 => SigSchemeLabel::HybridMlDsa44Ed25519,
        MlDsaParameterSet::MlDsa65 => SigSchemeLabel::HybridMlDsa65Ed25519,
        MlDsaParameterSet::MlDsa87 => SigSchemeLabel::HybridMlDsa87Ed25519,
    }
}

/// Error types for hybrid signature operations.
///
/// This enum captures all possible error conditions that can occur during
/// hybrid signature generation and verification.
// PartialEq is intentionally not derived: crypto error types should be
// inspected by variant (`matches!`) rather than value-compared. The
// `String`-carrying variants would otherwise compare upstream error
// messages, which is too brittle.
#[non_exhaustive]
#[derive(Debug, Clone, Error)]
pub enum HybridSignatureError {
    /// Error during ML-DSA signature operations.
    ///
    /// Retained for keygen-side reporting where the failure is not
    /// adversary-reachable. The sign path now folds component failures
    /// into the opaque [`SigningFailed`](Self::SigningFailed) variant
    /// per Pattern 6 (DP-M3).
    #[error("ML-DSA error: {0}")]
    MlDsaError(String),
    /// Error during Ed25519 signature operations.
    ///
    /// Retained for keygen-side reporting where the failure is not
    /// adversary-reachable. The sign path now folds component failures
    /// into the opaque [`SigningFailed`](Self::SigningFailed) variant
    /// per Pattern 6 (DP-M3).
    #[error("Ed25519 error: {0}")]
    Ed25519Error(String),
    /// Hybrid sign failed (component-opaque).
    ///
    /// DP-M3: the sign path returns a single variant regardless of
    /// which leg rejected. Pattern 6 forbids per-component variant
    /// distinguishability on adversary-reachable paths — a remote
    /// caller able to influence sign inputs could otherwise match on
    /// `MlDsaError` vs `Ed25519Error` to fingerprint the failure
    /// stage. The actual cause is routed to `tracing::debug!` for
    /// operator-side correlation.
    #[error("Hybrid signing failed: {0}")]
    SigningFailed(String),
    /// Signature verification failed for one or both components.
    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),
    /// Invalid key material provided (wrong length, format, etc.).
    #[error("Invalid key material: {0}")]
    InvalidKeyMaterial(String),
    /// General cryptographic operation failure.
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
    /// The application context passed to a context-taking entry point is
    /// empty or longer than [`MAX_HYBRID_SIG_CONTEXT_LEN`] bytes. Caller-side
    /// configuration error, not adversary-reachable.
    #[error("Invalid signature context: {0}")]
    InvalidContext(String),
    /// The pre-hash digest passed to [`sign_prehashed`] / [`verify_prehashed`]
    /// is not the 64 bytes of a SHA-512 digest. Caller-side error.
    #[error("Invalid pre-hash digest length: expected {expected}, got {actual}")]
    InvalidDigestLength {
        /// Required digest length (64 for SHA-512).
        expected: usize,
        /// Length the caller supplied.
        actual: usize,
    },
}

/// Longest application context (bytes) accepted by [`sign_with_context`],
/// [`sign_prehashed`] and their verifiers.
///
/// Both legs carry `LABEL || 0x00 || context` in a context field whose
/// length is encoded in one byte (FIPS 204 §5.2 for ML-DSA, RFC 8032 §5.1
/// `dom2` for Ed25519ph), so the budget is `255 - longest_label - 1`.
pub const MAX_HYBRID_SIG_CONTEXT_LEN: usize = 208;

const fn const_max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// Longest of the six mode labels; the `MAX_HYBRID_SIG_CONTEXT_LEN` budget
/// is checked against it at compile time below.
const LONGEST_MODE_LABEL_LEN: usize = const_max(
    const_max(
        const_max(
            SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_CTX.len(),
            SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_CTX.len(),
        ),
        const_max(
            SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_CTX.len(),
            SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_PH.len(),
        ),
    ),
    const_max(
        SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_PH.len(),
        SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_PH.len(),
    ),
);

const _: () = assert!(
    LONGEST_MODE_LABEL_LEN.saturating_add(1).saturating_add(MAX_HYBRID_SIG_CONTEXT_LEN) <= 255,
    "mode label + separator + MAX_HYBRID_SIG_CONTEXT_LEN must fit a 255-byte context"
);

/// Which 0.13 transcript mode a signature was produced under. Selects the
/// per-scheme label family; see the module docs.
#[derive(Clone, Copy)]
enum HybridTranscriptMode {
    /// `sign_with_context` / `verify_with_context`.
    Context,
    /// `sign_prehashed` / `verify_prehashed`.
    Prehashed,
}

/// Mode label for `(parameter_set, mode)`. Closed match on both axes so a new
/// parameter set or mode is a compile error until a label is registered in
/// `types::domains`.
const fn hybrid_mode_label(
    parameter_set: MlDsaParameterSet,
    mode: HybridTranscriptMode,
) -> &'static [u8] {
    match (parameter_set, mode) {
        (MlDsaParameterSet::MlDsa44, HybridTranscriptMode::Context) => {
            SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_CTX
        }
        (MlDsaParameterSet::MlDsa65, HybridTranscriptMode::Context) => {
            SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_CTX
        }
        (MlDsaParameterSet::MlDsa87, HybridTranscriptMode::Context) => {
            SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_CTX
        }
        (MlDsaParameterSet::MlDsa44, HybridTranscriptMode::Prehashed) => {
            SIG_CONTEXT_HYBRID_ML_DSA_44_ED25519_PH
        }
        (MlDsaParameterSet::MlDsa65, HybridTranscriptMode::Prehashed) => {
            SIG_CONTEXT_HYBRID_ML_DSA_65_ED25519_PH
        }
        (MlDsaParameterSet::MlDsa87, HybridTranscriptMode::Prehashed) => {
            SIG_CONTEXT_HYBRID_ML_DSA_87_ED25519_PH
        }
    }
}

/// Reject an application context that is empty or over budget.
fn check_context(context: &[u8]) -> Result<(), HybridSignatureError> {
    if context.is_empty() {
        return Err(HybridSignatureError::InvalidContext(
            "context must not be empty (domain separation is required)".to_string(),
        ));
    }
    if context.len() > MAX_HYBRID_SIG_CONTEXT_LEN {
        return Err(HybridSignatureError::InvalidContext(format!(
            "context is {} bytes; maximum is {MAX_HYBRID_SIG_CONTEXT_LEN}",
            context.len()
        )));
    }
    Ok(())
}

/// Build the per-leg context string `LABEL || 0x00 || context` for the
/// context and pre-hashed modes. The label is NUL-free (checked in
/// `types::domains` tests), so the first `0x00` always delimits it.
fn build_mode_ctx(label: &'static [u8], context: &[u8]) -> Result<Vec<u8>, HybridSignatureError> {
    check_context(context)?;
    let mut ctx = Vec::with_capacity(label.len().saturating_add(1).saturating_add(context.len()));
    ctx.extend_from_slice(label);
    ctx.push(0x00);
    ctx.extend_from_slice(context);
    Ok(ctx)
}

/// Hybrid public key combining ML-DSA and Ed25519 public keys.
///
/// Carries the [`MlDsaParameterSet`] that the ML-DSA half was generated
/// at, so [`verify`] can reconstruct the right ML-DSA public-key shape.
/// Earlier revisions hardcoded `MlDsa65` in `verify`, which silently
/// rejected keys produced by [`generate_keypair_with_parameter_set`]
/// when that function was called with `MlDsa44` or `MlDsa87` — see the
/// `test_hybrid_sig_all_parameter_sets_roundtrip` regression.
///
/// Both component signatures must verify for the hybrid signature to be valid.
#[derive(Debug, Clone)]
pub struct HybridSigPublicKey {
    /// ML-DSA parameter set this PK was generated at.
    parameter_set: MlDsaParameterSet,
    /// ML-DSA public key bytes (size depends on `parameter_set`).
    ml_dsa_pk: Vec<u8>,
    /// Ed25519 public key bytes (32 bytes).
    ed25519_pk: Vec<u8>,
}

impl HybridSigPublicKey {
    /// Construct a `HybridSigPublicKey` from its components, validating
    /// that each PK matches its parameter set's expected length.
    ///
    /// # Errors
    /// Returns `LatticeArcError::InvalidParameter` if `ml_dsa_pk.len()`
    /// does not match `parameter_set.public_key_size()`, or if
    /// `ed25519_pk.len() != 32`.
    pub fn new(
        parameter_set: MlDsaParameterSet,
        ml_dsa_pk: Vec<u8>,
        ed25519_pk: Vec<u8>,
    ) -> Result<Self, crate::prelude::LatticeArcError> {
        let expected_ml_dsa = parameter_set.public_key_size();
        if ml_dsa_pk.len() != expected_ml_dsa {
            return Err(crate::prelude::LatticeArcError::InvalidParameter(format!(
                "ML-DSA public key for {:?}: expected {} bytes, got {}",
                parameter_set,
                expected_ml_dsa,
                ml_dsa_pk.len()
            )));
        }
        if ed25519_pk.len() != 32 {
            return Err(crate::prelude::LatticeArcError::InvalidParameter(format!(
                "Ed25519 public key: expected 32 bytes, got {}",
                ed25519_pk.len()
            )));
        }
        Ok(Self { parameter_set, ml_dsa_pk, ed25519_pk })
    }

    /// Returns the ML-DSA parameter set this public key was generated at.
    #[must_use]
    pub fn parameter_set(&self) -> MlDsaParameterSet {
        self.parameter_set
    }

    /// Returns the ML-DSA public key bytes.
    #[must_use]
    pub fn ml_dsa_pk(&self) -> &[u8] {
        &self.ml_dsa_pk
    }

    /// Returns the Ed25519 public key bytes (32 bytes).
    #[must_use]
    pub fn ed25519_pk(&self) -> &[u8] {
        &self.ed25519_pk
    }
}

/// Hybrid secret key combining ML-DSA and Ed25519
///
/// # Security Guarantees
///
/// This struct implements automatic memory zeroization via the [`ZeroizeOnDrop`] derive.
/// When a `HybridSigSecretKey` is dropped (goes out of scope), all secret
/// key material is immediately overwritten with zeros using constant-time volatile writes.
/// This prevents secret material from remaining in memory after use.
///
/// # Zeroization Implementation
///
/// The [`ZeroizeOnDrop`] derive automatically calls [`Zeroize::zeroize()`]
/// on all fields when the struct is dropped. This happens using volatile
/// operations that prevent compiler optimization and ensure constant-time execution.
///
/// # Cloning
///
/// **Important**: This type does NOT implement [`Clone`] to prevent accidental
/// copying of secret keys. If you need to clone, you must implement it
/// explicitly with proper security considerations, including zeroizing the copy.
///
/// # Memory Safety
///
/// - All secret fields are wrapped in `Zeroizing<Vec<u8>>` for explicit zeroization
/// - Drop implementation ensures zeroization even on panic
/// - Constant-time operations prevent timing side-channels
///
/// # Example
///
/// ```rust,no_run
/// use latticearc::hybrid::sig_hybrid::generate_keypair;
///
/// // Generate keypair
/// let (pk, sk) = generate_keypair().expect("keypair generation failed");
///
/// //.. use sk for cryptographic operations..
///
/// // Drop secret key - automatically zeroized
/// drop(sk);  // Secret material automatically zeroized
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSigSecretKey {
    /// ML-DSA parameter set this SK was generated at. Read by [`sign`]
    /// to construct the right-sized `MlDsaSecretKey`. `MlDsaParameterSet`
    /// is `Copy` and contains no secret material, so `#[zeroize(skip)]`.
    #[zeroize(skip)]
    parameter_set: MlDsaParameterSet,
    /// ML-DSA secret key bytes (size depends on parameter set), automatically zeroized on drop.
    ml_dsa_sk: Zeroizing<Vec<u8>>,
    /// Ed25519 secret key bytes (32 bytes), automatically zeroized on drop.
    ed25519_sk: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for HybridSigSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `parameter_set` is non-secret (algorithm identifier, identical to
        // what `HybridSigPublicKey`'s derived Debug surfaces). Surfacing it
        // is what makes parameter-set-mismatch debugging tractable — exactly
        // the bug class the v0.8.0 generic-over-MlDsaParameterSet break
        // was meant to make visible.
        f.debug_struct("HybridSigSecretKey")
            .field("parameter_set", &self.parameter_set)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl ConstantTimeEq for HybridSigSecretKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        // Parameter-set match is a precondition for equality. ML-DSA-44
        // SK bytes have a different length from ML-DSA-87 SK bytes, so a
        // length-mismatch slice ct_eq would already return Choice(0) —
        // but checking the parameter set explicitly fails earlier and
        // makes the contract loud.
        //
        // Use the canonical `(self as u8).ct_eq(...)` pattern (per
        // DESIGN_PATTERNS.md:793, Constant-Time Equality reference)
        // rather than `==`. The parameter set is a public parameter,
        // so the timing isn't security-sensitive HERE — but the
        // canonical pattern keeps the call shape uniform with the
        // secret-bearing legs below, so a future developer copying
        // this shape into a secret context starts from a CT-safe
        // primitive. `#[repr(u8)]` on MlDsaParameterSet makes the
        // cast well-defined.
        let param_eq = (self.parameter_set as u8).ct_eq(&(other.parameter_set as u8));
        param_eq
            & self.ml_dsa_sk.as_slice().ct_eq(other.ml_dsa_sk.as_slice())
            & self.ed25519_sk.as_slice().ct_eq(other.ed25519_sk.as_slice())
    }
}

impl HybridSigSecretKey {
    /// Construct a `HybridSigSecretKey` from its raw component bytes.
    ///
    /// `parameter_set` MUST match the ML-DSA strength used to generate
    /// `ml_dsa_sk`; [`sign`] reads it back to construct the right-sized
    /// `MlDsaSecretKey`. A mismatch surfaces at sign time as the opaque
    /// `MlDsaError` (no panic, no incorrect signing).
    ///
    /// Both component-byte arguments are wrapped in [`Zeroizing`] and
    /// will be wiped from memory when the returned [`HybridSigSecretKey`]
    /// is dropped.
    #[must_use]
    pub fn new(
        parameter_set: MlDsaParameterSet,
        ml_dsa_sk: Zeroizing<Vec<u8>>,
        ed25519_sk: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self { parameter_set, ml_dsa_sk, ed25519_sk }
    }

    /// Returns the ML-DSA parameter set this secret key was generated at.
    #[must_use]
    pub fn parameter_set(&self) -> MlDsaParameterSet {
        self.parameter_set
    }

    /// Returns the ML-DSA secret key bytes wrapped in `Zeroizing`.
    ///
    /// Prefer [`expose_ml_dsa_secret`](Self::expose_ml_dsa_secret) (a borrowed
    /// `&[u8]`) for read-only access — it avoids an allocation. This owned
    /// accessor exists for sign/serialize paths and for tests that need to
    /// call `.zeroize()` on a fresh buffer.
    #[must_use]
    pub fn ml_dsa_sk_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new((*self.ml_dsa_sk).clone())
    }

    /// Returns the Ed25519 secret key bytes wrapped in `Zeroizing`.
    ///
    /// Prefer [`expose_ed25519_secret`](Self::expose_ed25519_secret) (a
    /// borrowed `&[u8]`) for read-only access — it avoids an allocation.
    /// This owned accessor exists for sign/serialize paths and for tests
    /// that need to call `.zeroize()` on a fresh buffer.
    #[must_use]
    pub fn ed25519_sk_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new((*self.ed25519_sk).clone())
    }

    /// Expose the ML-DSA secret key bytes.
    ///
    /// Sealed accessor per Secret Type Invariant I-8
    /// (`docs/SECRET_TYPE_INVARIANTS.md`). For multi-secret composites like
    /// `HybridSigSecretKey`, each secret component gets its own `expose_*_secret()`
    /// method so every secret access is still grep-able. Prefer
    /// [`ml_dsa_sk_bytes`](Self::ml_dsa_sk_bytes) when you need an owned,
    /// zeroizing copy.
    #[must_use]
    pub fn expose_ml_dsa_secret(&self) -> &[u8] {
        &self.ml_dsa_sk
    }

    /// Expose the Ed25519 secret key bytes.
    ///
    /// Sealed accessor per Secret Type Invariant I-8
    /// (`docs/SECRET_TYPE_INVARIANTS.md`). Prefer
    /// [`ed25519_sk_bytes`](Self::ed25519_sk_bytes) when you need an owned,
    /// zeroizing copy.
    #[must_use]
    pub fn expose_ed25519_secret(&self) -> &[u8] {
        &self.ed25519_sk
    }
}

/// Hybrid signature combining ML-DSA and Ed25519 signatures.
///
/// Both component signatures must be present and verify against their
/// respective public keys for the hybrid signature to be considered valid.
/// The signature data can be manually zeroized using the [`Zeroize`] trait.
///
/// [`Zeroize`]: zeroize::Zeroize
#[derive(Debug, Clone, Zeroize)]
pub struct HybridSignature {
    /// ML-DSA signature bytes (size depends on parameter set).
    ml_dsa_sig: Vec<u8>,
    /// Ed25519 signature bytes (64 bytes).
    ed25519_sig: Vec<u8>,
}

impl HybridSignature {
    /// Construct a hybrid signature from its component byte slices.
    #[must_use]
    pub fn new(ml_dsa_sig: Vec<u8>, ed25519_sig: Vec<u8>) -> Self {
        Self { ml_dsa_sig, ed25519_sig }
    }

    /// Borrow the ML-DSA signature component.
    #[must_use]
    pub fn ml_dsa_sig(&self) -> &[u8] {
        &self.ml_dsa_sig
    }

    /// Borrow the Ed25519 signature component.
    #[must_use]
    pub fn ed25519_sig(&self) -> &[u8] {
        &self.ed25519_sig
    }
}

/// Generate hybrid keypair at the default ML-DSA parameter set (`MlDsa65`,
/// NIST Level 3 / 192-bit security).
///
/// For other parameter sets (NIST Level 1 / `MlDsa44`, or NIST Level 5 /
/// `MlDsa87` — the latter required for CNSA 2.0), use
/// [`generate_keypair_with_parameter_set`].
///
/// # Errors
///
/// Returns an error if ML-DSA keypair generation fails or Ed25519 keypair
/// generation (including its pairwise consistency test) fails.
///
/// # Entropy source
/// ML-DSA and Ed25519 key generation route through the primitives layer,
/// which uses the OS CSPRNG internally — callers cannot supply an external RNG.
#[must_use = "generated keypair must be stored or used"]
pub fn generate_keypair() -> Result<(HybridSigPublicKey, HybridSigSecretKey), HybridSignatureError>
{
    generate_keypair_with_parameter_set(MlDsaParameterSet::MlDsa65)
}

/// Generate a hybrid keypair at a specified ML-DSA parameter set.
///
/// `parameter_set` selects the ML-DSA strength of the post-quantum half of
/// the hybrid keypair. The Ed25519 half is unchanged across parameter sets
/// (Ed25519 has a single fixed strength).
///
/// | `parameter_set` | NIST level | Use case |
/// |-----------------|------------|----------|
/// | `MlDsa44`       | 1 (~128-bit) | size-constrained, lowest security tier |
/// | `MlDsa65`       | 3 (~192-bit) | default, balanced |
/// | `MlDsa87`       | 5 (~256-bit) | CNSA 2.0, highest security |
///
/// # Errors
///
/// Returns an error if ML-DSA keypair generation fails for the requested
/// parameter set, or if Ed25519 keypair generation (including its pairwise
/// consistency test) fails.
#[must_use = "generated keypair must be stored or used"]
pub fn generate_keypair_with_parameter_set(
    parameter_set: MlDsaParameterSet,
) -> Result<(HybridSigPublicKey, HybridSigSecretKey), HybridSignatureError> {
    // DP-H1 fix: opaque keygen errors. Pattern 6 SHOULD-be-opaque scope
    // covers sign-side keygen as well as the adversary-reachable verify
    // path — the upstream `fips204` and `ed25519-dalek` Display strings
    // are not contractually stable and could leak implementation detail
    // (KEM-fault category, RNG-failure reason, etc.) into the typed
    // error a remote caller can match on. Route the actual cause to
    // `tracing::debug!` for operator-side correlation.
    let (ml_dsa_pk, ml_dsa_sk) = ml_dsa_generate_keypair(parameter_set).map_err(|e| {
        tracing::debug!(error = %e, "hybrid sig keygen: ML-DSA keypair generation failed");
        HybridSignatureError::MlDsaError("keypair generation failed".to_string())
    })?;

    // Generate Ed25519 keypair through the primitives wrapper so all
    // Ed25519 operations go through a single entry point. The wrapper
    // performs a pairwise consistency test before returning.
    let ed25519_kp = Ed25519KeyPair::generate().map_err(|e| {
        tracing::debug!(error = %e, "hybrid sig keygen: Ed25519 keypair generation failed");
        HybridSignatureError::Ed25519Error("keypair generation failed".to_string())
    })?;

    let ed25519_pk = ed25519_kp.public_key_bytes();
    // secret_key_bytes() returns Zeroizing<Vec<u8>>; move the inner buffer
    // into the HybridSigSecretKey so the wrapping Zeroizing is preserved.
    let ed25519_sk_zeroizing = ed25519_kp.secret_key_bytes();

    assemble_keypair(parameter_set, &ml_dsa_pk, &ml_dsa_sk, ed25519_pk, ed25519_sk_zeroizing)
}

/// Build the hybrid `(pk, sk)` pair from freshly generated or derived legs.
///
/// Routes construction through the validating `HybridSigPublicKey::new`
/// instead of building the struct literal directly: the production keygen
/// is the most common construction path and must not be the only one that
/// skips the length validator. The bytes come from real keygen output so the
/// validator never rejects in practice; the error branch documents the
/// invariant.
fn assemble_keypair(
    parameter_set: MlDsaParameterSet,
    ml_dsa_pk: &MlDsaPublicKey,
    ml_dsa_sk: &MlDsaSecretKey,
    ed25519_pk: Vec<u8>,
    ed25519_sk: Zeroizing<Vec<u8>>,
) -> Result<(HybridSigPublicKey, HybridSigSecretKey), HybridSignatureError> {
    let pk = HybridSigPublicKey::new(parameter_set, ml_dsa_pk.as_bytes().to_vec(), ed25519_pk)
        .map_err(|e| {
            HybridSignatureError::InvalidKeyMaterial(format!(
                "internal invariant violated: keygen produced a PK that failed length validation: {e}"
            ))
        })?;

    let sk = HybridSigSecretKey {
        parameter_set,
        ml_dsa_sk: Zeroizing::new(ml_dsa_sk.expose_secret().to_vec()),
        ed25519_sk,
    };

    Ok((pk, sk))
}

/// The two per-leg seeds derived from one master seed: `(ξ, ed25519_seed)`.
type HybridSubSeeds = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Expand a 32-byte master seed into the two per-leg seeds with HKDF-SHA256:
/// `ξ = HKDF(seed, info = "latticearc/v1/ml-dsa-seed")` and
/// `ed25519_seed = HKDF(seed, info = "latticearc/v1/ed25519-seed")`.
///
/// HKDF's salt is the RFC 5869 default (`None`): the master seed is required
/// to be uniformly random (a 256-bit recovery secret), so Extract performs no
/// entropy conditioning and the two labels alone separate the legs. Each
/// sub-seed is a PRF output under a distinct label, so holding one leg's seed
/// reveals nothing about the other's.
fn derive_hybrid_sub_seeds(seed: &[u8; 32]) -> Result<HybridSubSeeds, HybridSignatureError> {
    let expand = |info: &[u8]| -> Result<Zeroizing<[u8; 32]>, HybridSignatureError> {
        let okm = hkdf(seed, None, Some(info), 32).map_err(|e| {
            tracing::debug!(error = %e, "hybrid sig seed keygen: HKDF sub-seed derivation failed");
            HybridSignatureError::CryptoError("seed derivation failed".to_string())
        })?;
        let mut out = Zeroizing::new([0u8; 32]);
        let okm_bytes = okm.expose_secret().get(..32).ok_or_else(|| {
            HybridSignatureError::CryptoError("seed derivation output length".to_string())
        })?;
        out.copy_from_slice(okm_bytes);
        Ok(out)
    };
    Ok((expand(HYBRID_SIG_SEED_ML_DSA_INFO)?, expand(HYBRID_SIG_SEED_ED25519_INFO)?))
}

/// Derive a hybrid signing keypair deterministically from a 32-byte seed.
///
/// One seed (for example a 256-bit secret held in a recovery phrase) yields
/// the same `(pk, sk)` on every platform and build: the seed is expanded by
/// HKDF-SHA256 under two fixed labels (see
/// [`HYBRID_SIG_SEED_ML_DSA_INFO`] / [`HYBRID_SIG_SEED_ED25519_INFO`]) into
/// the ML-DSA keygen seed `ξ` — fed to FIPS 204 Algorithm 6 via
/// [`generate_keypair_from_seed`](crate::primitives::sig::ml_dsa::generate_keypair_from_seed)
/// — and the Ed25519 private key (RFC 8032 §5.1.5). Both legs pass their
/// pairwise consistency tests before the pair is returned. The determinism
/// vectors in `tests/src/validation/nist_kat/hybrid_sig_seed_kat.rs` pin the
/// derivation for all three parameter sets. It is specified in
/// `docs/ENCRYPTION_FORMATS.md` and does not change in later releases
/// (`docs/WIRE_FORMAT.md`, rule 7), so the seed alone may be stored.
///
/// Signing keys only: ML-KEM keygen has no seed entry point in the
/// FIPS-validated backend, so hybrid KEM keys stay random.
///
/// # Security
/// The seed is the whole secret. Callers must keep their copy in a
/// zeroizing container and treat it like the private key it reproduces.
///
/// # Errors
/// Returns `InvalidKeyMaterial` for an all-zero seed, `CryptoError` if the
/// HKDF expansion fails, and the component keygen errors if either leg's
/// pairwise consistency test fails.
#[must_use = "generated keypair must be stored or used"]
pub fn generate_keypair_from_seed(
    seed: &[u8; 32],
    parameter_set: MlDsaParameterSet,
) -> Result<(HybridSigPublicKey, HybridSigSecretKey), HybridSignatureError> {
    // Constant time in the seed bytes (fixed 32-byte length), like every
    // other weak-key check in the crate.
    if crate::primitives::ct::is_all_zero(seed) {
        return Err(HybridSignatureError::InvalidKeyMaterial(
            "seed must not be all zero".to_string(),
        ));
    }
    let (xi, ed25519_seed) = derive_hybrid_sub_seeds(seed)?;

    let (ml_dsa_pk, ml_dsa_sk) =
        ml_dsa_generate_keypair_from_seed(parameter_set, &xi).map_err(|e| {
            tracing::debug!(error = %e, "hybrid sig seed keygen: ML-DSA keypair derivation failed");
            HybridSignatureError::MlDsaError("keypair generation failed".to_string())
        })?;

    let ed25519_kp = Ed25519KeyPair::from_secret_key(ed25519_seed.as_slice()).map_err(|e| {
        tracing::debug!(error = %e, "hybrid sig seed keygen: Ed25519 keypair derivation failed");
        HybridSignatureError::Ed25519Error("keypair generation failed".to_string())
    })?;

    let ed25519_pk = ed25519_kp.public_key_bytes();
    let ed25519_sk = ed25519_kp.secret_key_bytes();
    assemble_keypair(parameter_set, &ml_dsa_pk, &ml_dsa_sk, ed25519_pk, ed25519_sk)
}

/// Sign using hybrid signature scheme
///
/// The ML-DSA leg uses FIPS 204 *hedged* signing: it draws a fresh 32-byte
/// `rnd` from the operating-system RNG for every signature, so signing the
/// same message twice yields different ML-DSA signatures (both verify). Only
/// the Ed25519 leg (RFC 8032) is deterministic. Do not rely on signature
/// bytes being reproducible (for deduplication or fixed test vectors). An
/// RNG failure surfaces as an error, never a panic.
///
/// Planned deprecation (0.14): prefer [`sign_with_context`], which binds a
/// required application context into both legs. The attribute is not applied
/// in 0.13 because the crate's own callers (unified API) still route here.
///
/// # Errors
///
/// Returns an error if:
/// - The Ed25519 secret key is not exactly 32 bytes.
/// - ML-DSA secret key construction or signing fails.
/// - The Ed25519 secret key format is invalid for conversion.
pub fn sign(
    sk: &HybridSigSecretKey,
    message: &[u8],
) -> Result<HybridSignature, HybridSignatureError> {
    // H1 / M1 fix: bind the signed transcript to this specific hybrid scheme.
    // ML-DSA accepts a FIPS 204 §5.2 context parameter natively; the
    // previous empty `&[]` left the ML-DSA leg byte-identical to a standalone
    // ML-DSA signature, enabling the hybrid → PQ-only downgrade attack
    // (auditor H1). Ed25519 (RFC 8032) has no native context, so its leg
    // signs `SHA-512(scheme_ctx || 0x00 || message)` — the fixed 64-byte
    // digest also stays under the signature-size cap regardless of message
    // size (see `tests/hybrid_sig.rs::test_sign_verify_large_message_roundtrip`).
    let scheme_ctx = sig_context(hybrid_scheme_label(sk.parameter_set));
    sign_legs(
        sk,
        |ml_dsa_sk| ml_dsa_sk.sign(message, scheme_ctx),
        |ed25519_kp| ed25519_kp.sign(&hash_with_context(scheme_ctx, message)),
    )
}

/// Sign with a required application context bound into both legs.
///
/// `context` (1..=[`MAX_HYBRID_SIG_CONTEXT_LEN`] bytes, e.g.
/// `b"vault/v1/root-sig"`) separates signatures made for different purposes
/// under one key: the ML-DSA leg receives `LABEL-ctx || 0x00 || context` as
/// its FIPS 204 context string and the Ed25519 leg signs
/// `SHA-512(LABEL-ctx || 0x00 || |context| || context || message)`. A
/// signature verifies only under [`verify_with_context`] with the same
/// context — never under [`verify`] or [`verify_prehashed`].
///
/// The message is bounded by the configured signature resource limit
/// (64 KiB by default); use [`sign_prehashed`] for larger content.
///
/// # Errors
/// Returns `InvalidContext` if `context` is empty or over budget, otherwise
/// the same errors as [`sign`].
pub fn sign_with_context(
    sk: &HybridSigSecretKey,
    message: &[u8],
    context: &[u8],
) -> Result<HybridSignature, HybridSignatureError> {
    let label = hybrid_mode_label(sk.parameter_set, HybridTranscriptMode::Context);
    let ml_dsa_ctx = build_mode_ctx(label, context)?;
    let ed25519_input = hash_with_context_and_app_ctx(label, context, message)
        .ok_or_else(|| HybridSignatureError::InvalidContext("context over budget".to_string()))?;
    sign_legs(
        sk,
        |ml_dsa_sk| ml_dsa_sk.sign(message, &ml_dsa_ctx),
        |ed25519_kp| ed25519_kp.sign(&ed25519_input),
    )
}

/// Sign a caller-computed SHA-512 digest (pre-hashed mode).
///
/// `digest` is `SHA-512(M)` over content of any size, computed by the caller
/// (streaming); the signer never sees `M`, so the message resource limit
/// does not apply. `context` is required (1..=[`MAX_HYBRID_SIG_CONTEXT_LEN`]
/// bytes). Both legs use their standard pre-hash constructions with
/// `LABEL-ph || 0x00 || context` as the context string: HashML-DSA with the
/// SHA-512 OID (FIPS 204 Algorithm 4) and Ed25519ph (RFC 8032 §5.1). SHA-512
/// is the only pre-hash because Ed25519ph is defined over SHA-512 and SHA-512
/// meets the FIPS 204 §5.4 strength floor at every ML-DSA parameter set.
///
/// A pre-hashed signature verifies only under [`verify_prehashed`] with the
/// same context — never under [`verify`] or [`verify_with_context`].
///
/// # Errors
/// Returns `InvalidDigestLength` if `digest.len() != 64`, `InvalidContext`
/// if `context` is empty or over budget, otherwise the same errors as
/// [`sign`].
pub fn sign_prehashed(
    sk: &HybridSigSecretKey,
    digest: &[u8],
    context: &[u8],
) -> Result<HybridSignature, HybridSignatureError> {
    let digest: &[u8; 64] = digest.try_into().map_err(|_e| {
        HybridSignatureError::InvalidDigestLength { expected: 64, actual: digest.len() }
    })?;
    let label = hybrid_mode_label(sk.parameter_set, HybridTranscriptMode::Prehashed);
    let mode_ctx = build_mode_ctx(label, context)?;
    sign_legs(
        sk,
        |ml_dsa_sk| ml_dsa_sk.sign_prehashed(digest, PrehashAlgorithm::Sha512, &mode_ctx),
        |ed25519_kp| ed25519_kp.sign_prehashed(digest, &mode_ctx),
    )
}

/// Shared sign body: materialise both leg keys, run the mode-specific leg
/// closures, assemble the hybrid signature.
///
/// Sign-side opacity (defense-in-depth per Pattern 6): every component
/// failure folds into `SigningFailed` and the stage is routed to the
/// operation log.
fn sign_legs<M, E>(
    sk: &HybridSigSecretKey,
    ml_dsa_sign: M,
    ed25519_sign: E,
) -> Result<HybridSignature, HybridSignatureError>
where
    M: FnOnce(&MlDsaSecretKey) -> Result<MlDsaSignature, MlDsaError>,
    E: FnOnce(&Ed25519KeyPair) -> crate::prelude::error::Result<DalekSignature>,
{
    // Borrow for the length check instead of `ed25519_sk_bytes()` — the
    // latter allocates and zeroizes a fresh `Zeroizing<Vec<u8>>` on every
    // call just to read `.len()`, and this is the hot sign() path.
    if sk.expose_ed25519_secret().len() != 32 {
        return Err(HybridSignatureError::InvalidKeyMaterial(
            "Ed25519 secret key must be 32 bytes".to_string(),
        ));
    }

    // `MlDsaSecretKey::new()` wraps its `Vec<u8>` argument in `Zeroizing`
    // on entry, so this single bare clone is consumed-and-wiped on both the
    // success and the error path.
    let ml_dsa_sk_bytes = sk.ml_dsa_sk_bytes();
    let ml_dsa_sk_struct = MlDsaSecretKey::new(sk.parameter_set, (*ml_dsa_sk_bytes).clone())
        .map_err(|_e| {
            log_crypto_operation_error!(op::HYBRID_SIGN, "ML-DSA SK init failed");
            HybridSignatureError::SigningFailed("signing failed".to_string())
        })?;
    let ml_dsa_sig = ml_dsa_sign(&ml_dsa_sk_struct)
        .map_err(|_e| {
            log_crypto_operation_error!(op::HYBRID_SIGN, "ML-DSA sign failed");
            HybridSignatureError::SigningFailed("signing failed".to_string())
        })?
        .as_bytes()
        .to_vec();

    let ed25519_sk_zeroizing = sk.ed25519_sk_bytes();
    let ed25519_keypair = Ed25519KeyPair::from_secret_key(ed25519_sk_zeroizing.as_slice())
        .map_err(|_e| {
            log_crypto_operation_error!(op::HYBRID_SIGN, "Ed25519 SK init failed");
            HybridSignatureError::SigningFailed("signing failed".to_string())
        })?;
    let ed25519_signature = ed25519_sign(&ed25519_keypair).map_err(|_e| {
        log_crypto_operation_error!(op::HYBRID_SIGN, "Ed25519 sign rejected");
        HybridSignatureError::SigningFailed("signing failed".to_string())
    })?;
    let ed25519_sig = Ed25519SignatureOps::signature_bytes(&ed25519_signature);

    Ok(HybridSignature { ml_dsa_sig, ed25519_sig })
}

/// Verify using hybrid signature scheme
///
/// Planned deprecation (0.14): prefer [`verify_with_context`]. See [`sign`].
///
/// # Errors
///
/// Returns an error if:
/// - The Ed25519 public key is not exactly 32 bytes.
/// - The Ed25519 signature is not exactly 64 bytes.
/// - ML-DSA public key or signature construction fails.
/// - ML-DSA signature verification fails.
/// - The Ed25519 public key is invalid or signature verification fails.
pub fn verify(
    pk: &HybridSigPublicKey,
    message: &[u8],
    sig: &HybridSignature,
) -> Result<bool, HybridSignatureError> {
    // H1 / M1 fix: bind the verified transcript to this scheme. Must mirror
    // the sign-side context exactly — any mismatch produces a verify-false
    // for legitimate signatures. Old (pre-fix) hybrid signatures were
    // Ed25519 signatures over the raw message and will not verify here —
    // the deliberate wire-format break documented in CHANGELOG.
    let scheme_ctx = sig_context(hybrid_scheme_label(pk.parameter_set));
    let ed25519_input = hash_with_context(scheme_ctx, message);
    verify_legs(
        pk,
        sig,
        |ml_dsa_pk, ml_dsa_sig| ml_dsa_pk.verify(message, ml_dsa_sig, scheme_ctx),
        |ed25519_pk, ed25519_sig| {
            Ed25519SignatureOps::verify(ed25519_pk, &ed25519_input, ed25519_sig)
        },
    )
}

/// Verify a signature produced by [`sign_with_context`] under the same
/// `context`.
///
/// # Errors
/// Returns `InvalidContext` if `context` is empty or over budget (a
/// caller-side configuration error), otherwise the opaque
/// `VerificationFailed` whenever either leg rejects.
pub fn verify_with_context(
    pk: &HybridSigPublicKey,
    message: &[u8],
    sig: &HybridSignature,
    context: &[u8],
) -> Result<bool, HybridSignatureError> {
    let label = hybrid_mode_label(pk.parameter_set, HybridTranscriptMode::Context);
    let ml_dsa_ctx = build_mode_ctx(label, context)?;
    let ed25519_input = hash_with_context_and_app_ctx(label, context, message)
        .ok_or_else(|| HybridSignatureError::InvalidContext("context over budget".to_string()))?;
    verify_legs(
        pk,
        sig,
        |ml_dsa_pk, ml_dsa_sig| ml_dsa_pk.verify(message, ml_dsa_sig, &ml_dsa_ctx),
        |ed25519_pk, ed25519_sig| {
            Ed25519SignatureOps::verify(ed25519_pk, &ed25519_input, ed25519_sig)
        },
    )
}

/// Verify a signature produced by [`sign_prehashed`] over the same SHA-512
/// `digest` and `context`.
///
/// # Errors
/// Returns `InvalidDigestLength` if `digest.len() != 64`, `InvalidContext`
/// if `context` is empty or over budget (both caller-side), otherwise the
/// opaque `VerificationFailed` whenever either leg rejects.
pub fn verify_prehashed(
    pk: &HybridSigPublicKey,
    digest: &[u8],
    sig: &HybridSignature,
    context: &[u8],
) -> Result<bool, HybridSignatureError> {
    let digest: &[u8; 64] = digest.try_into().map_err(|_e| {
        HybridSignatureError::InvalidDigestLength { expected: 64, actual: digest.len() }
    })?;
    let label = hybrid_mode_label(pk.parameter_set, HybridTranscriptMode::Prehashed);
    let mode_ctx = build_mode_ctx(label, context)?;
    verify_legs(
        pk,
        sig,
        |ml_dsa_pk, ml_dsa_sig| {
            ml_dsa_pk.verify_prehashed(digest, PrehashAlgorithm::Sha512, ml_dsa_sig, &mode_ctx)
        },
        |ed25519_pk, ed25519_sig| {
            Ed25519SignatureOps::verify_prehashed(ed25519_pk, digest, &mode_ctx, ed25519_sig)
        },
    )
}

/// Shared verify body for every transcript mode.
///
/// SECURITY: Verify BOTH components unconditionally with bitwise AND combination.
/// This preserves AND-security: a partial break of one component must not leak which
/// one failed, because distinct error paths (or early exit) turn AND into OR.
///
/// Rules:
/// 1. No early return on a single component failure.
/// 2. No `&&` (short-circuit) — use `&` (bitwise) so both leg verifies always execute.
/// 3. A SINGLE opaque error string regardless of which component failed.
/// 4. Structural parse failures collapse to bit=0 (same as verify-fail),
///    matching FIPS 204 §5.3 Verify-returns-bool shape. This removes the
///    early-exit timing / variant oracle that would otherwise distinguish
///    "malformed ML-DSA" from "Ed25519 failed".
///
/// No length pre-checks are performed here. Earlier revisions had four
/// distinguishable `InvalidKeyMaterial` returns for the four buffer
/// lengths; that surface let an adversary varying wire-supplied PK/sig
/// bytes enumerate which length got rejected. The legs collapse parse
/// failures (which include length mismatches) to bit = 0, which is
/// indistinguishable from a verify failure — exactly what Pattern 6
/// §"adversary-reachable paths" requires.
///
/// Per-stage `tracing` was previously emitted under four distinct
/// sub-stage tags; that made the Pattern 6 returned-error opacity
/// reconstructable from the debug log. Operators still get a
/// single "verify failure occurred" event for alerting; the
/// granular sub-stage detail is intentionally dropped (see
/// `docs/DESIGN_PATTERNS.md` Pattern 6).
fn verify_legs<M, E>(
    pk: &HybridSigPublicKey,
    sig: &HybridSignature,
    ml_dsa_verify: M,
    ed25519_verify: E,
) -> Result<bool, HybridSignatureError>
where
    M: Fn(&MlDsaPublicKey, &MlDsaSignature) -> Result<bool, MlDsaError>,
    E: Fn(&[u8], &DalekSignature) -> crate::prelude::error::Result<()>,
{
    let ml_dsa_valid = verify_ml_dsa_leg(pk, sig, &ml_dsa_verify);
    let ed25519_valid = verify_ed25519_leg(pk, sig, &ed25519_verify);

    // One generic event on aggregate failure — preserves the "something
    // went wrong with hybrid verify" alerting signal without leaking
    // which component(s) failed.
    if (ml_dsa_valid & ed25519_valid) != 1 {
        log_crypto_operation_error!(op::HYBRID_VERIFY, "hybrid signature verification failed");
    }

    // The two component bits are combined via bitwise AND (not short-circuit
    // `&&`) so verification work is identical regardless of which component
    // failed first. The branch below on `both_valid` does not leak anything
    // the return value doesn't already carry — pass/fail is observable from
    // the caller either way.
    let both_valid: u8 = ml_dsa_valid & ed25519_valid;
    if both_valid != 1 {
        return Err(HybridSignatureError::VerificationFailed(
            "hybrid signature verification failed".to_string(),
        ));
    }

    // Both signatures verified successfully
    Ok(true)
}

/// ML-DSA leg of hybrid verify. Returns `1` iff the caller's bytes passed
/// shape-check AND both `from_bytes` parses AND the real verify
/// (`real_verify`, which closes over the mode-specific message / context).
///
/// Timing equalizer — see `crate::hybrid::verify_equalizer` for the full
/// rationale. Briefly: select shape-correct bytes (real or zero-byte dummy)
/// and run `from_bytes` + `verify` once on the selection so the wall-clock
/// cost is identical for shape-fail and verify-fail.
///
/// The dummy equalizer paths intentionally verify with `&[]` context because
/// they verify pre-generated material against fixed internal messages — that
/// material was produced with empty ctx, and its sole purpose is wall-clock
/// parity (results are discarded). The FIPS 204 §5.2 ctx parsing cost is
/// negligible relative to the polynomial arithmetic that dominates verify,
/// so equal cost holds; HashML-DSA verify runs the same `Verify_internal`
/// and so has the same cost profile as the pure dummy verify.
fn verify_ml_dsa_leg(
    pk: &HybridSigPublicKey,
    sig: &HybridSignature,
    real_verify: &dyn Fn(&MlDsaPublicKey, &MlDsaSignature) -> Result<bool, MlDsaError>,
) -> u8 {
    let dummy = crate::hybrid::verify_equalizer::hybrid_verify_dummy_material(pk.parameter_set);

    let pq_pk_len = pk.parameter_set.public_key_size();
    let pq_sig_len = pk.parameter_set.signature_size();
    let pq_shape_ok = pk.ml_dsa_pk.len() == pq_pk_len && sig.ml_dsa_sig.len() == pq_sig_len;
    let (pq_pk_bytes, pq_sig_bytes): (&[u8], &[u8]) = if pq_shape_ok {
        (&pk.ml_dsa_pk, &sig.ml_dsa_sig)
    } else {
        (dummy.pq_pk.as_slice(), dummy.pq_sig.as_slice())
    };
    // Match-on-parse, never `?`-propagate: if `from_bytes` ever fails
    // (today unreachable for our zero-byte dummies of correct length,
    // but a future `fips204` release adding content validation could
    // change that), we still want the verify pipeline to run so the
    // wall-clock cost stays equal between shape-fail and verify-fail.
    //
    // When parse fails on the substituted bytes, we DO still run a
    // real verify against the equalizer's pre-parsed valid material
    // (`dummy.parsed`). This guarantees verify-pipeline execution
    // regardless of whether `from_bytes` adds content validation
    // downstream. The pre-parsed PK + sig verify against an internal
    // test message — content-dependent verify timing is
    // content-independent of the caller, which is exactly the property
    // we want from the equalizer.
    //
    // If `dummy.parsed` is `None` (init keygen+sign failed at module
    // load — extremely rare RNG/PCT path), we fall back to the
    // legacy `Ok(false)` skip. The bit is then computed via the
    // shape-check AND parse-check AND verify-check, so a degraded
    // equalizer never affects correctness — only the strength of the
    // timing-oracle countermeasure for the degraded parameter set.
    let parse_ok =
        MlDsaPublicKey::from_bytes(pq_pk_bytes, pk.parameter_set).and_then(|parsed_pk| {
            MlDsaSignature::from_bytes(pq_sig_bytes, pk.parameter_set)
                .map(|parsed_sig| (parsed_pk, parsed_sig))
        });
    // `MlDsaPublicKey::verify` internally calls
    // `ml_dsa_NN::PublicKey::try_from_bytes`, which short-circuits with
    // `Err(VerificationError)` on structurally-invalid PKs (e.g.
    // all-zero) before any actual ML-DSA verify runs. So a shape-pass-
    // but-inner-parse-fail input would pay only the cheap parse-fail cost
    // while a shape-pass-and-inner-parse-pass input pays the full
    // ML-DSA verify cost — a measurable timing oracle on the difference.
    // ANY path that doesn't reach a successful real verify falls
    // through to the dummy verify so the wall-clock cost is equal
    // across all reject reasons.
    //
    // Pre-parsed material goes through `parsed_or_init()`, which retries
    // init when prior attempts produced None. The result is a clone
    // (cheap — public bytes only); we own it locally.
    let dummy_parsed = dummy.parsed_or_init();
    let ml_dsa_verify_result = match &parse_ok {
        Ok((parsed_pk, parsed_sig)) => {
            let inner = real_verify(parsed_pk, parsed_sig);
            match &inner {
                Ok(_) => inner,
                // Inner parse failed (structurally-invalid PK reached
                // the short-circuit in `try_from_bytes`). Run the
                // equalizer dummy verify to spend verify-time budget;
                // discard its result.
                Err(_) => match &dummy_parsed {
                    Some(parsed) => {
                        let _ = parsed.pq_pk.verify(&parsed.pq_test_message, &parsed.pq_sig, &[]);
                        // Bubble the original Err so `matches!(., Ok(true))`
                        // below still rejects the substituted input.
                        inner
                    }
                    None => inner,
                },
            }
        }
        Err(_) => match &dummy_parsed {
            // Equalizer fallback: run verify against pre-validated
            // material so the wall-clock cost stays equal between
            // shape-fail-then-parse-fail and shape-good-then-verify.
            // The result is discarded by the AND with `parse_ok.is_ok()`
            // below — its only purpose is to consume verify-time
            // wall-clock budget.
            Some(parsed) => parsed.pq_pk.verify(&parsed.pq_test_message, &parsed.pq_sig, &[]),
            // Init keygen failed (extremely rare; retries
            // on every call). Equalizer degraded; legacy fast-fail
            // behavior. Not a correctness regression because the bit
            // is computed below via AND with multiple guards.
            None => Ok(false),
        },
    };
    // Bit is 1 only when the real input passed shape-check, both
    // `from_bytes` calls succeeded, AND the verify returned Ok(true).
    // When shape failed, the verify still ran (against the dummy or
    // against pre-parsed material) for timing equalization; its
    // result is discarded by the bitwise AND below.
    //
    // DP-H3 fix: compute the bit via bitwise `&` (Anti-Pattern 3) so the
    // three predicates are always evaluated in identical order rather
    // than short-circuiting. The wall-clock parity is already preserved
    // by the timing equalizer (the dummy verify runs on the failure
    // path), but the explicit `u8 & u8 & u8` composition documents the
    // CT-discipline intent and prevents a future refactor from sliding
    // `&&` back in.
    let shape_bit: u8 = u8::from(pq_shape_ok);
    let parse_bit: u8 = u8::from(parse_ok.is_ok());
    let verify_bit: u8 = u8::from(matches!(ml_dsa_verify_result, Ok(true)));
    shape_bit & parse_bit & verify_bit
}

/// Ed25519 leg of hybrid verify. Returns `1` iff the caller's signature
/// parsed AND the real verify (`real_verify`, which closes over the
/// mode-specific digest / context) passed.
///
/// The Ed25519 leg has a real verify-time equalizer: parse is a 64-byte
/// length check while verify is one EC scalar mul (~3 orders of magnitude
/// apart), so on parse-fail we run verify against pre-parsed cached material
/// so the wall-clock cost matches a real verify, mirroring the ML-DSA
/// equalizer.
fn verify_ed25519_leg(
    pk: &HybridSigPublicKey,
    sig: &HybridSignature,
    real_verify: &dyn Fn(&[u8], &DalekSignature) -> crate::prelude::error::Result<()>,
) -> u8 {
    let ed_dummy = crate::hybrid::verify_equalizer::ed25519_verify_dummy_material();
    let ed_dummy_parsed = ed_dummy.parsed_or_init();
    if let Ok(ed25519_signature) =
        Ed25519SignatureOps::signature_from_bytes(sig.ed25519_sig.as_slice())
    {
        // Wrong-length PK short-circuits inside the real verify before any
        // scalar mul runs, distinguishing "32-byte PK, bad sig" from
        // "wrong-length PK" by wall-clock. Run the dummy verify against
        // parsed dummy material on that path so the wall-clock matches the
        // valid-PK code path.
        let pk_bytes = pk.ed25519_pk.as_slice();
        let result = real_verify(pk_bytes, &ed25519_signature);
        if pk_bytes.len() != 32
            && let Some(parsed) = &ed_dummy_parsed
            && let Ok(parsed_sig) =
                Ed25519SignatureOps::signature_from_bytes(parsed.ed_sig.as_slice())
        {
            // Discarded; runs the EC scalar mul.
            let _ = Ed25519SignatureOps::verify(
                parsed.ed_pk.as_slice(),
                parsed.ed_test_message.as_slice(),
                &parsed_sig,
            );
        }
        match result {
            Ok(()) => 1u8,
            _ => 0u8,
        }
    } else {
        // Parse failure on caller-supplied bytes: still spend a
        // verify-cost worth of cycles against the dummy material so
        // the wall-clock between parse-fail and verify-fail is equal.
        // Discard the result — `0u8` is the verdict because the
        // caller's input was structurally wrong.
        if let Some(parsed) = &ed_dummy_parsed
            && let Ok(parsed_sig) =
                Ed25519SignatureOps::signature_from_bytes(parsed.ed_sig.as_slice())
        {
            // Discarded; runs the EC scalar mul.
            let _ = Ed25519SignatureOps::verify(
                parsed.ed_pk.as_slice(),
                parsed.ed_test_message.as_slice(),
                &parsed_sig,
            );
        }
        // If `ed_dummy_parsed` is None (RNG/PCT init failure —
        // retries on every call), fall through to the
        // legacy fast-fail. Bit is computed by the caller via AND with
        // the ML-DSA leg, so a degraded equalizer cannot affect
        // correctness.
        0u8
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "Tests use unwrap for simplicity")]
#[expect(clippy::expect_used, reason = "Tests use expect for simplicity")]
#[expect(clippy::indexing_slicing, reason = "Tests use direct indexing for simplicity")]
#[expect(clippy::single_match, reason = "Match with comment is clearer than if-let in tests")]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_secret_key_zeroization_succeeds() {
        let (_pk, mut sk) = generate_keypair().unwrap();

        let ml_dsa_sk_before = sk.ml_dsa_sk_bytes().to_vec();
        let ed25519_sk_before = sk.ed25519_sk_bytes().to_vec();

        assert!(
            !ml_dsa_sk_before.iter().all(|&b| b == 0),
            "ML-DSA secret should contain non-zero data"
        );
        assert!(
            !ed25519_sk_before.iter().all(|&b| b == 0),
            "Ed25519 secret should contain non-zero data"
        );

        sk.zeroize();

        assert!(sk.ml_dsa_sk_bytes().iter().all(|&b| b == 0), "ML-DSA secret should be zeroized");
        assert!(sk.ed25519_sk_bytes().iter().all(|&b| b == 0), "Ed25519 secret should be zeroized");
    }

    #[test]
    fn test_hybrid_secret_key_drop_zeroization_succeeds() {
        let test_ml_data = vec![0x77; 4032];
        let test_ed25519_data = vec![0x66; 32];

        {
            let sk = HybridSigSecretKey {
                parameter_set: MlDsaParameterSet::MlDsa65,
                ml_dsa_sk: Zeroizing::new(test_ml_data),
                ed25519_sk: Zeroizing::new(test_ed25519_data),
            };

            assert!(
                !sk.ml_dsa_sk_bytes().iter().all(|&b| b == 0),
                "ML-DSA secret should contain non-zero data"
            );
            assert!(
                !sk.ed25519_sk_bytes().iter().all(|&b| b == 0),
                "Ed25519 secret should contain non-zero data"
            );
        }
    }

    #[test]
    fn test_hybrid_signature_after_zeroization_succeeds() {
        let (pk, mut sk) = generate_keypair().unwrap();
        let message = b"Test message";

        let signature_before = sign(&sk, message).expect("Should sign before zeroization");
        let valid_before =
            verify(&pk, message, &signature_before).expect("Should verify before zeroization");
        assert!(valid_before, "Signature should be valid before zeroization");

        sk.zeroize();

        let result = sign(&sk, message);
        assert!(result.is_err(), "Signing should fail after zeroization");
    }

    #[test]
    fn test_hybrid_signature_keypair_generation_succeeds() {
        let (pk, sk) = generate_keypair().unwrap();

        assert!(!pk.ml_dsa_pk.is_empty(), "ML-DSA public key should not be empty");
        assert_eq!(pk.ed25519_pk.len(), 32, "Ed25519 public key should be 32 bytes");
        assert!(!sk.ml_dsa_sk.is_empty(), "ML-DSA secret key should not be empty");
        assert_eq!(sk.ed25519_sk.len(), 32, "Ed25519 secret key should be 32 bytes");

        assert!(!pk.ml_dsa_pk.iter().all(|&x| x == 0), "ML-DSA PK should not be all zeros");
        assert!(!pk.ed25519_pk.iter().all(|&x| x == 0), "Ed25519 PK should not be all zeros");
    }

    #[test]
    fn test_hybrid_signature_signing_and_verification_succeeds() {
        let (pk, sk) = generate_keypair().unwrap();

        let message = b"Hello, hybrid signature!";
        let sig = sign(&sk, message);
        assert!(sig.is_ok(), "Signing should succeed");

        let sig = sig.unwrap();
        assert!(!sig.ml_dsa_sig.is_empty(), "ML-DSA signature should not be empty");
        assert_eq!(sig.ed25519_sig.len(), 64, "Ed25519 signature should be 64 bytes");

        let valid = verify(&pk, message, &sig);
        assert!(valid.is_ok(), "Verification should succeed");
        assert!(valid.unwrap(), "Signature should be valid");
    }

    #[test]
    fn test_invalid_key_and_signature_lengths_all_return_error_fails() {
        let (pk, _sk) = generate_keypair().unwrap();

        // Test with invalid Ed25519 public key length
        let mut invalid_pk = pk.clone();
        invalid_pk.ed25519_pk = vec![1u8; 31]; // Wrong length
        let sig = HybridSignature { ml_dsa_sig: vec![1u8; 100], ed25519_sig: vec![1u8; 64] };
        let result = verify(&invalid_pk, b"test", &sig);
        assert!(result.is_err(), "Should reject invalid public key length");

        // Test with invalid signature length
        let invalid_sig = HybridSignature {
            ml_dsa_sig: vec![1u8; 100],
            ed25519_sig: vec![1u8; 63], // Wrong length
        };
        let result = verify(&pk, b"test", &invalid_sig);
        assert!(result.is_err(), "Should reject invalid signature length");
    }

    #[test]
    fn test_ed25519_signature_properties_are_correct() {
        // Exercise the primitives-layer Ed25519 wrapper end-to-end to keep
        // this module's tests self-contained without reaching into dalek.
        let keypair = Ed25519KeyPair::generate().expect("keypair generation should succeed");
        let public_key_bytes = keypair.public_key_bytes();

        let message = b"Test message";
        let signature = keypair.sign(message).expect("sign should succeed");

        // Valid signature should verify
        let result = Ed25519SignatureOps::verify(&public_key_bytes, message, &signature);
        assert!(result.is_ok(), "Valid signature should verify");

        // Wrong message should not verify
        let wrong_message = b"Wrong message";
        let result = Ed25519SignatureOps::verify(&public_key_bytes, wrong_message, &signature);
        assert!(result.is_err(), "Wrong message should not verify");
    }

    #[test]
    fn test_hybrid_signature_zeroization_succeeds() {
        let ml_dsa_sig_data = vec![0x77; 2420];
        let ed25519_sig_data = vec![0x88; 64];

        let mut signature =
            HybridSignature { ml_dsa_sig: ml_dsa_sig_data, ed25519_sig: ed25519_sig_data };

        assert!(
            !signature.ml_dsa_sig.iter().all(|&b| b == 0),
            "ML-DSA signature should contain non-zero data"
        );
        assert!(
            !signature.ed25519_sig.iter().all(|&b| b == 0),
            "Ed25519 signature should contain non-zero data"
        );

        signature.zeroize();

        assert!(
            signature.ml_dsa_sig.iter().all(|&b| b == 0),
            "ML-DSA signature should be zeroized"
        );
        assert!(
            signature.ed25519_sig.iter().all(|&b| b == 0),
            "Ed25519 signature should be zeroized"
        );
    }

    #[test]
    fn test_hybrid_keypair_zeroization_succeeds() {
        let (_public_key, secret_key) = generate_keypair().expect("Should generate hybrid keypair");

        assert!(
            !secret_key.ml_dsa_sk.iter().all(|&b| b == 0),
            "Keypair ML-DSA secret should contain non-zero data"
        );
        assert!(
            !secret_key.ed25519_sk.iter().all(|&b| b == 0),
            "Keypair Ed25519 secret should contain non-zero data"
        );

        let mut secret_key_clone = HybridSigSecretKey {
            parameter_set: secret_key.parameter_set,
            ml_dsa_sk: secret_key.ml_dsa_sk_bytes(),
            ed25519_sk: secret_key.ed25519_sk_bytes(),
        };

        secret_key_clone.zeroize();

        assert!(
            secret_key_clone.ml_dsa_sk.iter().all(|&b| b == 0),
            "Cloned ML-DSA secret should be zeroized"
        );
        assert!(
            secret_key_clone.ed25519_sk.iter().all(|&b| b == 0),
            "Cloned Ed25519 secret should be zeroized"
        );
    }

    #[test]
    fn test_hybrid_zeroization_order_is_correct() {
        let mut secret_key1 = HybridSigSecretKey {
            parameter_set: MlDsaParameterSet::MlDsa44,
            ml_dsa_sk: Zeroizing::new(vec![0x11; 2560]),
            ed25519_sk: Zeroizing::new(vec![0x22; 32]),
        };

        let mut secret_key2 = HybridSigSecretKey {
            parameter_set: MlDsaParameterSet::MlDsa44,
            ml_dsa_sk: Zeroizing::new(vec![0x33; 2560]),
            ed25519_sk: Zeroizing::new(vec![0x44; 32]),
        };

        assert!(
            !secret_key1.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key1 ML-DSA secret should contain non-zero data"
        );
        assert!(
            !secret_key1.ed25519_sk.iter().all(|&b| b == 0),
            "Key1 Ed25519 secret should contain non-zero data"
        );
        assert!(
            !secret_key2.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key2 ML-DSA secret should contain non-zero data"
        );
        assert!(
            !secret_key2.ed25519_sk.iter().all(|&b| b == 0),
            "Key2 Ed25519 secret should contain non-zero data"
        );

        secret_key1.ml_dsa_sk.zeroize();

        assert!(
            secret_key1.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key1 ML-DSA secret should be zeroized first"
        );
        assert!(
            !secret_key1.ed25519_sk.iter().all(|&b| b == 0),
            "Key1 Ed25519 secret should still contain data"
        );
        assert!(
            !secret_key2.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key2 ML-DSA secret should still contain data"
        );

        secret_key1.ed25519_sk.zeroize();

        assert!(
            secret_key1.ed25519_sk.iter().all(|&b| b == 0),
            "Key1 Ed25519 secret should be zeroized second"
        );
        assert!(
            !secret_key2.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key2 ML-DSA secret should still contain data"
        );

        secret_key2.ml_dsa_sk.zeroize();
        secret_key2.ed25519_sk.zeroize();

        assert!(
            secret_key2.ml_dsa_sk.iter().all(|&b| b == 0),
            "Key2 ML-DSA secret should be zeroized"
        );
        assert!(
            secret_key2.ed25519_sk.iter().all(|&b| b == 0),
            "Key2 Ed25519 secret should be zeroized"
        );
    }

    #[test]
    fn test_hybrid_concurrent_zeroization_succeeds() {
        use std::sync::Arc;
        use std::thread;

        let ml_dsa_data = Arc::new(vec![0x99; 2560]);
        let ed25519_data = Arc::new(vec![0xAA; 32]);
        let mut handles = vec![];

        for i in 0..4 {
            let ml_dsa_clone = Arc::clone(&ml_dsa_data);
            let ed25519_clone = Arc::clone(&ed25519_data);

            let handle = thread::spawn(move || {
                let mut secret_key = HybridSigSecretKey {
                    parameter_set: MlDsaParameterSet::MlDsa65,
                    ml_dsa_sk: Zeroizing::new((*ml_dsa_clone).clone()),
                    ed25519_sk: Zeroizing::new((*ed25519_clone).clone()),
                };

                assert!(
                    !secret_key.ml_dsa_sk.iter().all(|&b| b == 0),
                    "Thread {} ML-DSA secret should contain non-zero data",
                    i
                );
                assert!(
                    !secret_key.ed25519_sk.iter().all(|&b| b == 0),
                    "Thread {} Ed25519 secret should contain non-zero data",
                    i
                );

                secret_key.zeroize();

                let ml_dsa_zeroized = secret_key.ml_dsa_sk.iter().all(|&b| b == 0);
                let ed25519_zeroized = secret_key.ed25519_sk.iter().all(|&b| b == 0);

                (i, ml_dsa_zeroized, ed25519_zeroized)
            });

            handles.push(handle);
        }

        for handle in handles {
            let (thread_id, ml_dsa_zeroized, ed25519_zeroized) =
                handle.join().expect("Thread should complete");
            assert!(ml_dsa_zeroized, "Thread {} ML-DSA secret should be zeroized", thread_id);
            assert!(ed25519_zeroized, "Thread {} Ed25519 secret should be zeroized", thread_id);
        }
    }

    // --- Additional coverage tests ---

    #[test]
    fn test_hybrid_verify_wrong_message_fails() {
        let (pk, sk) = generate_keypair().unwrap();

        let sig = sign(&sk, b"Original message").unwrap();
        let result = verify(&pk, b"Different message", &sig);
        // ML-DSA verify will return error for wrong message
        assert!(result.is_err(), "Wrong message should fail verification");
    }

    #[test]
    fn test_hybrid_verify_wrong_key_fails() {
        let (_pk1, sk1) = generate_keypair().unwrap();
        let (pk2, _sk2) = generate_keypair().unwrap();

        let sig = sign(&sk1, b"Test").unwrap();
        let result = verify(&pk2, b"Test", &sig);
        assert!(result.is_err(), "Wrong public key should fail verification");
    }

    #[test]
    fn test_hybrid_sign_invalid_ed25519_sk_length_returns_error() {
        let sk = HybridSigSecretKey {
            parameter_set: MlDsaParameterSet::MlDsa65,
            ml_dsa_sk: Zeroizing::new(vec![0u8; 4032]),
            ed25519_sk: Zeroizing::new(vec![0u8; 16]), // Wrong: should be 32
        };
        let result = sign(&sk, b"test");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, HybridSignatureError::InvalidKeyMaterial(_)));
    }

    #[test]
    fn test_hybrid_verify_invalid_ed25519_pk_length_returns_error() {
        let pk = HybridSigPublicKey {
            parameter_set: MlDsaParameterSet::MlDsa65,
            ml_dsa_pk: vec![0u8; 1952],
            ed25519_pk: vec![0u8; 16], // Wrong: should be 32
        };
        let sig = HybridSignature { ml_dsa_sig: vec![0u8; 3309], ed25519_sig: vec![0u8; 64] };
        let result = verify(&pk, b"test", &sig);
        // Pattern 6 (#52): verify no longer distinguishes length errors
        // from verify failures; both collapse to VerificationFailed via
        // the bit=0 path. Assert the surviving variant.
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, HybridSignatureError::VerificationFailed(_)));
    }

    #[test]
    fn test_hybrid_verify_invalid_ed25519_sig_length_returns_error() {
        let (pk, _sk) = generate_keypair().unwrap();

        let sig = HybridSignature {
            ml_dsa_sig: vec![0u8; 3309],
            ed25519_sig: vec![0u8; 32], // Wrong: should be 64
        };
        let result = verify(&pk, b"test", &sig);
        assert!(result.is_err());
        let err = result.unwrap_err();
        // Pattern 6 (#52): see test above — length mismatches collapse into
        // the bit=0 verify path, so the surviving variant is VerificationFailed.
        assert!(matches!(err, HybridSignatureError::VerificationFailed(_)));
    }

    #[test]
    fn test_hybrid_signature_error_display_all_variants_have_correct_format_fails() {
        let err1 = HybridSignatureError::MlDsaError("dsa fail".to_string());
        assert!(err1.to_string().contains("dsa fail"));

        let err2 = HybridSignatureError::Ed25519Error("ed fail".to_string());
        assert!(err2.to_string().contains("ed fail"));

        let err3 = HybridSignatureError::VerificationFailed("verify fail".to_string());
        assert!(err3.to_string().contains("verify fail"));

        let err4 = HybridSignatureError::InvalidKeyMaterial("bad key".to_string());
        assert!(err4.to_string().contains("bad key"));

        let err5 = HybridSignatureError::CryptoError("crypto fail".to_string());
        assert!(err5.to_string().contains("crypto fail"));
    }

    #[test]
    fn test_hybrid_signature_error_clone_round_trips() {
        let err1 = HybridSignatureError::MlDsaError("test".to_string());
        let err2 = err1.clone();
        assert_eq!(err1.to_string(), err2.to_string());
        assert!(matches!(err2, HybridSignatureError::MlDsaError(_)));
        assert!(!matches!(err1, HybridSignatureError::Ed25519Error(_)));
    }

    #[test]
    fn test_hybrid_public_key_clone_debug_succeeds() {
        let (pk, _sk) = generate_keypair().unwrap();

        let pk2 = pk.clone();
        assert_eq!(pk.ml_dsa_pk, pk2.ml_dsa_pk);
        assert_eq!(pk.ed25519_pk, pk2.ed25519_pk);

        let debug = format!("{:?}", pk);
        assert!(debug.contains("HybridSigPublicKey"));
    }

    #[test]
    fn test_hybrid_secret_key_debug_has_correct_format() {
        let (_pk, sk) = generate_keypair().unwrap();

        let debug = format!("{:?}", sk);
        assert!(debug.contains("HybridSigSecretKey"));
    }

    #[test]
    fn test_hybrid_signature_clone_debug_succeeds() {
        let sig = HybridSignature { ml_dsa_sig: vec![1, 2, 3], ed25519_sig: vec![4, 5, 6] };
        let sig2 = sig.clone();
        assert_eq!(sig.ml_dsa_sig, sig2.ml_dsa_sig);
        assert_eq!(sig.ed25519_sig, sig2.ed25519_sig);

        let debug = format!("{:?}", sig);
        assert!(debug.contains("HybridSignature"));
    }

    #[test]
    fn test_sign_same_key_consistent_ed25519_succeeds() {
        let (_pk, sk) = generate_keypair().unwrap();

        let message = b"Consistency test";
        let sig1 = sign(&sk, message).unwrap();
        let sig2 = sign(&sk, message).unwrap();

        // Ed25519 signing is deterministic (RFC 8032)
        assert_eq!(sig1.ed25519_sig, sig2.ed25519_sig, "Ed25519 sig should be deterministic");
        // ML-DSA uses hedged randomness (fresh 32-byte rnd per signature), so
        // two signatures of the same message differ except with probability
        // about 2^-256; both verify. This pins the documented behaviour.
        assert!(!sig1.ml_dsa_sig.is_empty());
        assert!(!sig2.ml_dsa_sig.is_empty());
        assert_ne!(
            sig1.ml_dsa_sig, sig2.ml_dsa_sig,
            "ML-DSA leg must be hedged, not deterministic"
        );
    }

    #[test]
    fn test_sign_different_messages_produces_unique_sigs_are_unique() {
        let (_pk, sk) = generate_keypair().unwrap();

        let sig1 = sign(&sk, b"Message A").unwrap();
        let sig2 = sign(&sk, b"Message B").unwrap();

        assert_ne!(sig1.ml_dsa_sig, sig2.ml_dsa_sig);
        assert_ne!(sig1.ed25519_sig, sig2.ed25519_sig);
    }

    #[test]
    fn test_sign_empty_message_succeeds() {
        let (pk, sk) = generate_keypair().unwrap();

        let sig = sign(&sk, b"").unwrap();
        let valid = verify(&pk, b"", &sig).unwrap();
        assert!(valid, "Empty message signature should verify");
    }

    #[test]
    fn test_sign_large_message_succeeds() {
        let (pk, sk) = generate_keypair().unwrap();

        // 50 KiB: large enough to exercise multi-block message handling,
        // below the default max_signature_size_bytes (64 KiB) resource cap
        // enforced by the primitive sign path.
        let large_message = vec![0xABu8; 50 * 1024];
        let sig = sign(&sk, &large_message).unwrap();
        let valid = verify(&pk, &large_message, &sig).unwrap();
        assert!(valid, "Large message signature should verify");
    }

    // ========================================================================
    // Additional coverage: verify error paths
    // ========================================================================

    #[test]
    fn test_verify_wrong_key_pair_ml_dsa_fails() {
        let (pk1, _sk1) = generate_keypair().unwrap();
        let (_pk2, sk2) = generate_keypair().unwrap();

        // Sign with sk2, verify with pk1 — ML-DSA component should fail
        let sig = sign(&sk2, b"test msg").unwrap();
        let result = verify(&pk1, b"test msg", &sig);
        // ML-DSA verify returns Err for wrong key pair
        assert!(result.is_err(), "Verification with wrong key pair must fail");
    }

    #[test]
    fn test_verify_corrupted_ed25519_signature_fails() {
        let (pk, sk) = generate_keypair().unwrap();
        let message = b"Test message";

        let mut sig = sign(&sk, message).unwrap();
        // Corrupt only the Ed25519 signature (leave ML-DSA intact)
        sig.ed25519_sig[0] ^= 0xFF;

        let result = verify(&pk, message, &sig);
        // Should fail: either error or false
        match result {
            Ok(valid) => assert!(!valid, "Corrupted Ed25519 sig must not verify"),
            Err(_) => {} // Error is also acceptable
        }
    }

    #[test]
    fn test_verify_invalid_ml_dsa_sig_length_returns_error() {
        let (pk, _sk) = generate_keypair().unwrap();

        let sig = HybridSignature {
            ml_dsa_sig: vec![0u8; 100], // Wrong length for MlDsa65
            ed25519_sig: vec![0u8; 64],
        };

        let result = verify(&pk, b"test", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn test_verify_invalid_ml_dsa_pk_length_returns_error() {
        let (_pk, sk) = generate_keypair().unwrap();
        let sig = sign(&sk, b"test").unwrap();

        let bad_pk = HybridSigPublicKey {
            parameter_set: MlDsaParameterSet::MlDsa65,
            ml_dsa_pk: vec![0u8; 100], // Wrong length
            ed25519_pk: vec![0u8; 32],
        };

        let result = verify(&bad_pk, b"test", &sig);
        assert!(result.is_err());
    }

    /// Regression test for the parameter-set propagation bug: prior to
    /// 0.8.0 the hardcoded `MlDsaParameterSet::MlDsa65` in `sign` and
    /// `verify` silently broke any keypair generated via
    /// `generate_keypair_with_parameter_set(MlDsa44)` or `(MlDsa87)` —
    /// the public API advertised three parameter sets but only one
    /// actually round-tripped. This test pins all three working.
    #[test]
    fn test_hybrid_sig_all_parameter_sets_roundtrip() {
        for param_set in
            [MlDsaParameterSet::MlDsa44, MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87]
        {
            let (pk, sk) = generate_keypair_with_parameter_set(param_set)
                .expect("keypair gen must succeed for every advertised parameter set");
            assert_eq!(pk.parameter_set(), param_set);
            assert_eq!(sk.parameter_set(), param_set);
            let message = b"parameter-set propagation regression";
            let sig = sign(&sk, message).expect("sign must succeed");
            let valid = verify(&pk, message, &sig).expect("verify must succeed");
            assert!(valid, "round-trip must verify for {param_set:?}");
        }
    }

    #[test]
    fn test_sign_verify_multiple_messages_same_key_succeeds() {
        let (pk, sk) = generate_keypair().unwrap();

        let messages: Vec<&[u8]> = vec![b"msg1", b"msg2", b"msg3"];
        let sigs: Vec<_> = messages.iter().map(|m| sign(&sk, m).unwrap()).collect();

        // Each signature should verify with its own message
        for (msg, sig) in messages.iter().zip(sigs.iter()) {
            assert!(verify(&pk, msg, sig).unwrap());
        }

        // Cross-verify should fail
        assert!(!verify(&pk, b"msg1", &sigs[1]).unwrap_or(false));
    }

    #[test]
    fn test_hybrid_signature_clone_succeeds() {
        let (_pk, sk) = generate_keypair().unwrap();
        let sig = sign(&sk, b"clone test").unwrap();
        let cloned = sig.clone();
        assert_eq!(sig.ml_dsa_sig, cloned.ml_dsa_sig);
        assert_eq!(sig.ed25519_sig, cloned.ed25519_sig);
    }

    #[test]
    fn test_hybrid_public_key_ml_dsa_has_correct_size() {
        let (pk, _sk) = generate_keypair().unwrap();
        assert_eq!(pk.ml_dsa_pk.len(), 1952); // MlDsa65 public key size
        assert_eq!(pk.ed25519_pk.len(), 32);
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests use unwrap on statically valid inputs")]
#[expect(clippy::expect_used, reason = "tests use expect for clarity")]
mod mode_tests {
    use super::*;
    use proptest::prelude::*;
    use sha2::{Digest, Sha512};

    const ALL_SETS: [MlDsaParameterSet; 3] =
        [MlDsaParameterSet::MlDsa44, MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87];
    const SEED: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    fn sha512(m: &[u8]) -> [u8; 64] {
        Sha512::digest(m).into()
    }

    #[test]
    fn with_context_roundtrip_all_parameter_sets() {
        for set in ALL_SETS {
            let (pk, sk) = generate_keypair_from_seed(&SEED, set).unwrap();
            let msg = b"log batch 17";
            let ctx = b"vault/v1/inbox";
            let sig = sign_with_context(&sk, msg, ctx).unwrap();
            assert!(verify_with_context(&pk, msg, &sig, ctx).unwrap(), "{set:?}");
            assert!(verify_with_context(&pk, msg, &sig, b"vault/v1/transfer").is_err());
            assert!(verify_with_context(&pk, b"log batch 18", &sig, ctx).is_err());
            // Never verifies under the plain or pre-hashed modes.
            assert!(verify(&pk, msg, &sig).is_err());
            assert!(verify_prehashed(&pk, &sha512(msg), &sig, ctx).is_err());
            // And a plain signature never verifies under the context mode.
            let plain = sign(&sk, msg).unwrap();
            assert!(verify_with_context(&pk, msg, &plain, ctx).is_err());
        }
    }

    #[test]
    fn prehashed_roundtrip_all_parameter_sets() {
        for set in ALL_SETS {
            let (pk, sk) = generate_keypair_from_seed(&SEED, set).unwrap();
            let digest = sha512(b"manifest");
            let ctx = b"vault/v1/root-sig";
            let sig = sign_prehashed(&sk, &digest, ctx).unwrap();
            assert!(verify_prehashed(&pk, &digest, &sig, ctx).unwrap(), "{set:?}");
            assert!(verify_prehashed(&pk, &digest, &sig, b"vault/v1/inbox").is_err());
            assert!(verify_prehashed(&pk, &sha512(b"other"), &sig, ctx).is_err());
            // Never verifies under the plain or context modes, with the
            // digest or with the original content as "message".
            assert!(verify(&pk, &digest, &sig).is_err());
            assert!(verify(&pk, b"manifest", &sig).is_err());
            assert!(verify_with_context(&pk, &digest, &sig, ctx).is_err());
            assert!(verify_with_context(&pk, b"manifest", &sig, ctx).is_err());
            let ctx_sig = sign_with_context(&sk, b"manifest", ctx).unwrap();
            assert!(verify_prehashed(&pk, &digest, &ctx_sig, ctx).is_err());
        }
    }

    #[test]
    fn prehashed_signs_content_beyond_the_message_cap() {
        let (pk, sk) = generate_keypair_from_seed(&SEED, MlDsaParameterSet::MlDsa65).unwrap();
        let big = vec![0xabu8; 1 << 20];
        let digest = sha512(&big);
        let sig = sign_prehashed(&sk, &digest, b"vault/v1/root-sig").unwrap();
        assert!(verify_prehashed(&pk, &digest, &sig, b"vault/v1/root-sig").unwrap());
        // The plain and context modes still enforce the cap.
        assert!(sign_with_context(&sk, &big, b"vault/v1/root-sig").is_err());
        assert!(sign(&sk, &big).is_err());
    }

    #[test]
    fn context_entry_points_reject_empty_and_oversized_context() {
        let (pk, sk) = generate_keypair_from_seed(&SEED, MlDsaParameterSet::MlDsa44).unwrap();
        let digest = sha512(b"m");
        let too_long = vec![0x41u8; MAX_HYBRID_SIG_CONTEXT_LEN.saturating_add(1)];
        for ctx in [&[][..], too_long.as_slice()] {
            let err = sign_with_context(&sk, b"m", ctx).unwrap_err();
            assert!(matches!(err, HybridSignatureError::InvalidContext(_)), "{err:?}");
            let err = sign_prehashed(&sk, &digest, ctx).unwrap_err();
            assert!(matches!(err, HybridSignatureError::InvalidContext(_)), "{err:?}");
        }
        let sig_ctx = sign_with_context(&sk, b"m", b"c").unwrap();
        let sig_ph = sign_prehashed(&sk, &digest, b"c").unwrap();
        for ctx in [&[][..], too_long.as_slice()] {
            let err = verify_with_context(&pk, b"m", &sig_ctx, ctx).unwrap_err();
            assert!(matches!(err, HybridSignatureError::InvalidContext(_)), "{err:?}");
            let err = verify_prehashed(&pk, &digest, &sig_ph, ctx).unwrap_err();
            assert!(matches!(err, HybridSignatureError::InvalidContext(_)), "{err:?}");
        }
        // Exactly the budget works in both modes.
        let max = vec![0x42u8; MAX_HYBRID_SIG_CONTEXT_LEN];
        let sig = sign_with_context(&sk, b"m", &max).unwrap();
        assert!(verify_with_context(&pk, b"m", &sig, &max).unwrap());
        let sig = sign_prehashed(&sk, &digest, &max).unwrap();
        assert!(verify_prehashed(&pk, &digest, &sig, &max).unwrap());
    }

    #[test]
    fn prehashed_rejects_wrong_digest_length() {
        let (pk, sk) = generate_keypair_from_seed(&SEED, MlDsaParameterSet::MlDsa44).unwrap();
        let err = sign_prehashed(&sk, &[0u8; 32], b"c").unwrap_err();
        assert!(matches!(
            err,
            HybridSignatureError::InvalidDigestLength { expected: 64, actual: 32 }
        ));
        let sig = sign_prehashed(&sk, &sha512(b"m"), b"c").unwrap();
        let err = verify_prehashed(&pk, &[0u8; 65], &sig, b"c").unwrap_err();
        assert!(matches!(
            err,
            HybridSignatureError::InvalidDigestLength { expected: 64, actual: 65 }
        ));
        assert!(err.to_string().contains("64"));
    }

    #[test]
    fn mode_entry_points_fold_component_failures_opaquely() {
        let (pk, _sk) = generate_keypair_from_seed(&SEED, MlDsaParameterSet::MlDsa44).unwrap();
        // A wrong-length ML-DSA leg fails `MlDsaSecretKey::new` inside the
        // shared sign body; the public error must stay the opaque fold.
        let bad_sk = HybridSigSecretKey::new(
            MlDsaParameterSet::MlDsa44,
            Zeroizing::new(vec![0u8; 2559]),
            Zeroizing::new(vec![0u8; 32]),
        );
        let err = sign_with_context(&bad_sk, b"m", b"c").unwrap_err();
        assert!(matches!(err, HybridSignatureError::SigningFailed(_)), "{err:?}");
        let err = sign_prehashed(&bad_sk, &sha512(b"m"), b"c").unwrap_err();
        assert!(matches!(err, HybridSignatureError::SigningFailed(_)), "{err:?}");
        let short_ed = HybridSigSecretKey::new(
            MlDsaParameterSet::MlDsa44,
            Zeroizing::new(vec![0u8; 2560]),
            Zeroizing::new(vec![0u8; 31]),
        );
        let err = sign_prehashed(&short_ed, &sha512(b"m"), b"c").unwrap_err();
        assert!(matches!(err, HybridSignatureError::InvalidKeyMaterial(_)), "{err:?}");
        let garbage = HybridSignature::new(vec![1u8; 2420], vec![1u8; 64]);
        let err = verify_with_context(&pk, b"m", &garbage, b"c").unwrap_err();
        assert!(matches!(err, HybridSignatureError::VerificationFailed(_)), "{err:?}");
        let err = verify_prehashed(&pk, &sha512(b"m"), &garbage, b"c").unwrap_err();
        assert!(matches!(err, HybridSignatureError::VerificationFailed(_)), "{err:?}");
    }

    #[test]
    fn from_seed_is_deterministic_per_level_and_rejects_zero_seed() {
        let mut ed_pks = Vec::new();
        for set in ALL_SETS {
            let (pk1, sk1) = generate_keypair_from_seed(&SEED, set).unwrap();
            let (pk2, sk2) = generate_keypair_from_seed(&SEED, set).unwrap();
            assert_eq!(pk1.ml_dsa_pk(), pk2.ml_dsa_pk());
            assert_eq!(pk1.ed25519_pk(), pk2.ed25519_pk());
            assert!(bool::from(sk1.ct_eq(&sk2)));
            assert_eq!(pk1.parameter_set(), set);
            assert_eq!(sk1.parameter_set(), set);
            let mut other = SEED;
            other[31] ^= 1;
            let (pk3, _) = generate_keypair_from_seed(&other, set).unwrap();
            assert_ne!(pk1.ml_dsa_pk(), pk3.ml_dsa_pk());
            assert_ne!(pk1.ed25519_pk(), pk3.ed25519_pk());
            // Seed-derived keys work in every mode.
            let sig = sign(&sk1, b"m").unwrap();
            assert!(verify(&pk1, b"m", &sig).unwrap());
            ed_pks.push(pk1.ed25519_pk().to_vec());
        }
        // The Ed25519 leg depends only on the seed (its HKDF label carries no
        // parameter set), so it is shared across levels; the ML-DSA leg is
        // separated by (k, ℓ) inside FIPS 204 Algorithm 6.
        assert!(ed_pks.windows(2).all(|w| w.first() == w.last()));
        assert_eq!(ed_pks.len(), 3);
        let err = generate_keypair_from_seed(&[0u8; 32], MlDsaParameterSet::MlDsa65).unwrap_err();
        assert!(matches!(err, HybridSignatureError::InvalidKeyMaterial(_)), "{err:?}");
    }

    #[test]
    fn sub_seed_derivation_matches_hkdf_labels_and_separates_legs() {
        let (xi, ed) = derive_hybrid_sub_seeds(&SEED).unwrap();
        let xi_ref = hkdf(&SEED, None, Some(HYBRID_SIG_SEED_ML_DSA_INFO), 32).unwrap();
        let ed_ref = hkdf(&SEED, None, Some(HYBRID_SIG_SEED_ED25519_INFO), 32).unwrap();
        assert_eq!(xi.as_slice(), xi_ref.expose_secret());
        assert_eq!(ed.as_slice(), ed_ref.expose_secret());
        assert_ne!(xi.as_slice(), ed.as_slice());
        assert_eq!(HYBRID_SIG_SEED_ML_DSA_INFO, b"latticearc/v1/ml-dsa-seed");
        assert_eq!(HYBRID_SIG_SEED_ED25519_INFO, b"latticearc/v1/ed25519-seed");
    }

    #[test]
    fn new_error_variants_display() {
        let e = HybridSignatureError::InvalidContext("x".to_string());
        assert!(e.to_string().contains("context"));
        let e = HybridSignatureError::InvalidDigestLength { expected: 64, actual: 1 };
        assert!(e.to_string().contains("expected 64"));
        assert!(format!("{e:?}").contains("InvalidDigestLength"));
    }

    #[test]
    fn mode_labels_fit_the_context_budget() {
        assert_eq!(LONGEST_MODE_LABEL_LEN, 46);
        assert_eq!(MAX_HYBRID_SIG_CONTEXT_LEN, 208);
        for set in ALL_SETS {
            for mode in [HybridTranscriptMode::Context, HybridTranscriptMode::Prehashed] {
                let label = hybrid_mode_label(set, mode);
                assert!(label.len() <= LONGEST_MODE_LABEL_LEN);
                let ctx = build_mode_ctx(label, &[0x55u8; MAX_HYBRID_SIG_CONTEXT_LEN]).unwrap();
                assert!(ctx.len() <= 255);
                assert_eq!(ctx.iter().position(|&b| b == 0), Some(label.len()));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn sub_seeds_are_deterministic_and_pairwise_distinct(
            seed1 in proptest::collection::vec(any::<u8>(), 32),
            seed2 in proptest::collection::vec(any::<u8>(), 32),
        ) {
            let s1: [u8; 32] = seed1.as_slice().try_into().expect("32 bytes");
            let s2: [u8; 32] = seed2.as_slice().try_into().expect("32 bytes");
            let (xi1, ed1) = derive_hybrid_sub_seeds(&s1).unwrap();
            let (xi1b, ed1b) = derive_hybrid_sub_seeds(&s1).unwrap();
            let (xi2, ed2) = derive_hybrid_sub_seeds(&s2).unwrap();
            prop_assert_eq!(xi1.as_slice(), xi1b.as_slice());
            prop_assert_eq!(ed1.as_slice(), ed1b.as_slice());
            prop_assert_ne!(xi1.as_slice(), ed1.as_slice());
            prop_assert_eq!(xi1.as_slice() == xi2.as_slice(), s1 == s2);
            prop_assert_eq!(ed1.as_slice() == ed2.as_slice(), s1 == s2);
        }

        #[test]
        fn build_mode_ctx_is_injective_in_context(
            ctx1 in proptest::collection::vec(any::<u8>(), 1..=MAX_HYBRID_SIG_CONTEXT_LEN),
            ctx2 in proptest::collection::vec(any::<u8>(), 1..=MAX_HYBRID_SIG_CONTEXT_LEN),
        ) {
            let label = hybrid_mode_label(MlDsaParameterSet::MlDsa65, HybridTranscriptMode::Context);
            let a = build_mode_ctx(label, &ctx1).unwrap();
            let b = build_mode_ctx(label, &ctx2).unwrap();
            prop_assert_eq!(a == b, ctx1 == ctx2);
            prop_assert!(a.len() <= 255);
        }
    }
}
