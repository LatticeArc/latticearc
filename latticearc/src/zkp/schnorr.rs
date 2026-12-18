//! Schnorr Zero-Knowledge Proofs
//!
//! Implements Schnorr's protocol for proving knowledge of a discrete logarithm
//! without revealing the secret. Uses the Fiat-Shamir heuristic for non-interactive
//! proofs.
//!
//! ## Protocol
//!
//! Given generator G and public key P = x*G, prove knowledge of x:
//!
//! 1. Prover picks random k, computes R = k*G
//! 2. Challenge c = H("arc-zkp/schnorr-v2" || "secp256k1" || P || R || ctx || counter_be)
//!    where the counter is incremented on rejection until the hash
//!    output is < q. Eliminates the modular bias of the prior
//!    `Reduce::reduce_bytes` form.
//! 3. Response s = k + c*x
//! 4. Verifier checks: s*G == R + c*P
//!
//! Note: G is fixed (the secp256k1 base point) so it isn't included
//! in the hash input; the curve identifier `"secp256k1"` plus the
//! domain label commits us to a single G implicitly. Earlier
//! revisions of this doc claimed `H(G || P || R || ctx)`, which
//! drifted from the actual hash construction.
//!
//! ## Security
//!
//! - Uses secp256k1 curve (same as Bitcoin/Ethereum)
//! - SHA-256 for Fiat-Shamir challenge
//! - Constant-time operations where possible
//! - **Nonce k is generated fresh from the OS CSPRNG on every call to `prove()`**
//!
//! # Warning: Nonce Reuse is Catastrophic
//!
//! If the same nonce `k` is ever used with the same secret key `x` for two
//! different challenges `c1` and `c2`, an attacker can recover `x`:
//!
//! ```text
//! s1 = k + c1*x,  s2 = k + c2*x
//! s1 - s2 = (c1 - c2)*x  →  x = (s1 - s2) / (c1 - c2)
//! ```
//!
//! This implementation prevents nonce reuse by generating `k` from the OS
//! CSPRNG on every proof. **Never modify `prove()` to accept an
//! external nonce or to cache/reuse nonces.**

use crate::zkp::ec_utils;
use crate::zkp::error::{Result, ZkpError};
use k256::{
    FieldBytes, ProjectivePoint, Scalar, SecretKey,
    elliptic_curve::{PrimeField, group::GroupEncoding},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Compute Fiat-Shamir challenge:
/// `H("arc-zkp/schnorr-v2" || "secp256k1" || pk || R || ctx || counter_be)`
/// with rejection sampling on `counter` until the SHA-256 output is
/// `< q` (the secp256k1 scalar field order). Both prover and verifier
/// run identical loops on identical inputs and converge on the same
/// scalar. The hash/reject/retry loop itself lives in
/// [`ec_utils::derive_challenge_bytes`] (shared with
/// `sigma::DlogEqualityProof::compute_challenge`); this function owns
/// only the Schnorr-specific transcript layout.
///
/// # Errors
/// Returns an error if the SHA-256 primitive fails (input exceeds 1
/// GB guard) or — astronomically rarely — if the rejection-sampling
/// counter overflows `u32::MAX` without finding a hash output `< q`.
///
/// # Domain bump
/// Label is `arc-zkp/schnorr-v2` because the hash input now includes a
/// 4-byte big-endian counter suffix; v1 proofs are not wire-compatible
/// with v2 verifiers.
fn fiat_shamir_challenge(
    public_key: &[u8; 33],
    r_bytes: &[u8; 33],
    context: &[u8],
) -> Result<Scalar> {
    let label = b"arc-zkp/schnorr-v2";
    let curve = b"secp256k1";
    let hash = ec_utils::derive_challenge_bytes(|counter, buf| {
        buf.reserve(
            label
                .len()
                .saturating_add(curve.len())
                .saturating_add(33 * 2)
                .saturating_add(context.len())
                .saturating_add(4),
        );
        buf.extend_from_slice(label);
        buf.extend_from_slice(curve);
        buf.extend_from_slice(public_key);
        buf.extend_from_slice(r_bytes);
        buf.extend_from_slice(context);
        buf.extend_from_slice(&counter.to_be_bytes());
    })?;
    // `derive_challenge_bytes` only ever returns hash bytes that already
    // parsed as a nonzero scalar `< q` inside its own rejection loop, so
    // `from_repr` below cannot observe `None` in practice. We still
    // thread the (unreachable) failure through `Result` rather than
    // assume infallibility — lints deny `.expect()`/`.unwrap()`.
    let scalar: Option<Scalar> = Scalar::from_repr(FieldBytes::from(hash)).into();
    scalar.ok_or(ZkpError::InvalidScalar)
}

/// Schnorr proof structure
///
/// # Security
///
/// The response scalar is derived from the prover's secret key. Although proofs
/// are shared with verifiers, the raw bytes are redacted in `Debug` output to
/// prevent accidental logging of proof material that could be correlated with
/// the prover's secret.
///
/// # Cloning
///
/// `SchnorrProof` deliberately does NOT implement `Clone`. Proofs contain
/// prover-derived material, and every copy extends that material's in-memory
/// lifetime. Use [`SchnorrProof::clone_for_transmission`] when duplication
/// is genuinely needed — each call is a deliberate, grep-able audit
/// checkpoint.
#[derive(Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "zkp-serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "zkp-serde", serde(crate = "serde"))]
pub struct SchnorrProof {
    /// Commitment point R = k*G
    /// Consumer: verify(), commitment()
    #[cfg_attr(feature = "zkp-serde", serde(with = "crate::zkp::serde_byte_array"))]
    commitment: [u8; 33],
    /// Response s = k + c*x
    /// Consumer: verify(), response()
    #[cfg_attr(feature = "zkp-serde", serde(with = "crate::zkp::serde_byte_array"))]
    response: [u8; 32],
}

impl std::fmt::Debug for SchnorrProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrProof")
            .field("commitment", &"[REDACTED]")
            .field("response", &"[REDACTED]")
            .finish()
    }
}

impl ConstantTimeEq for SchnorrProof {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.commitment.ct_eq(&other.commitment) & self.response.ct_eq(&other.response)
    }
}

impl SchnorrProof {
    /// Construct a proof from raw commitment and response bytes.
    ///
    /// This is intended for deserialization and testing. Callers are responsible
    /// for ensuring the bytes represent a valid proof.
    #[must_use]
    pub fn new(commitment: [u8; 33], response: [u8; 32]) -> Self {
        Self { commitment, response }
    }

    /// Make an independent copy of this proof for transmission to a verifier.
    #[must_use]
    pub fn clone_for_transmission(&self) -> Self {
        Self { commitment: self.commitment, response: self.response }
    }

    /// Return the commitment point bytes (compressed, 33 bytes).
    #[must_use]
    pub fn commitment(&self) -> &[u8; 33] {
        &self.commitment
    }

    /// Return the response scalar bytes (32 bytes).
    #[must_use]
    pub fn response(&self) -> &[u8; 32] {
        &self.response
    }
}

/// Schnorr prover (holds the secret)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SchnorrProver {
    /// Secret key x
    secret: [u8; 32],
    /// Public key P = x*G (not sensitive)
    #[zeroize(skip)]
    public_key: [u8; 33],
}

impl std::fmt::Debug for SchnorrProver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchnorrProver")
            .field("secret", &"[REDACTED]")
            .field("public_key", &"[public]")
            .finish()
    }
}

impl ConstantTimeEq for SchnorrProver {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.secret.ct_eq(&other.secret) & self.public_key.ct_eq(&other.public_key)
    }
}

impl SchnorrProver {
    /// Create a new Schnorr prover with a random secret key
    ///
    /// # Errors
    /// Returns an error if key serialization fails.
    pub fn new() -> Result<(Self, [u8; 33])> {
        // The k256 source `SecretKey` zeroizes its internal scalar on
        // drop, but `secret_key.to_bytes().into()` materialises a plain
        // `[u8; 32]` whose stack slot does not zero on shadowing/move.
        // Wrap that intermediate copy in `Zeroizing<[u8; 32]>` so when
        // the inner bytes are copied into `Self` the outer slot is wiped.
        let initial_bytes =
            zeroize::Zeroizing::new(crate::primitives::rand::csprng::random_bytes(32));
        let secret_key = SecretKey::from_slice(&initial_bytes)
            .map_err(|e| ZkpError::SerializationError(format!("Invalid secret key: {e}")))?;
        let public_key = secret_key.public_key();

        // `to_bytes()` returns a `FieldBytes` by value; hold it in
        // `Zeroizing` too, and copy from it, so that copy is wiped as well.
        let secret_field_bytes = zeroize::Zeroizing::new(secret_key.to_bytes());
        let mut secret_bytes_zeroizing = zeroize::Zeroizing::new([0u8; 32]);
        secret_bytes_zeroizing.copy_from_slice(&secret_field_bytes);
        let public_bytes: [u8; 33] = <[u8; 33]>::try_from(public_key.to_sec1_bytes().as_ref())
            .map_err(|e| {
                ZkpError::SerializationError(format!("Failed to serialize public key: {e}"))
            })?;

        let prover = Self { secret: *secret_bytes_zeroizing, public_key: public_bytes };

        Ok((prover, public_bytes))
    }

    /// Create a prover from an existing secret key
    ///
    /// # Errors
    /// Returns an error if the secret key is invalid or serialization fails.
    pub fn from_secret(secret: &[u8; 32]) -> Result<(Self, [u8; 33])> {
        let secret_key = SecretKey::from_bytes(secret.into())
            .map_err(|e| ZkpError::SerializationError(format!("Invalid secret key format: {e}")))?;
        let public_key = secret_key.public_key();

        let public_bytes: [u8; 33] = <[u8; 33]>::try_from(public_key.to_sec1_bytes().as_ref())
            .map_err(|e| {
                ZkpError::SerializationError(format!("Failed to serialize public key: {e}"))
            })?;

        let prover = Self { secret: *secret, public_key: public_bytes };

        Ok((prover, public_bytes))
    }

    /// Generate a Schnorr proof (non-interactive via Fiat-Shamir)
    ///
    /// # Errors
    /// Returns an error if the secret key is invalid or point serialization fails.
    ///
    /// # Elliptic Curve Arithmetic
    /// Uses secp256k1 scalar operations for Schnorr proof generation.
    /// These are modular arithmetic in a finite field.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "EC scalar math is modular, cannot overflow"
    )]
    pub fn prove(&self, context: &[u8]) -> Result<SchnorrProof> {
        // wrap scalars k, x, s in `Zeroizing`
        // so the stack-resident copies are scrubbed when the function
        // returns. Previously `k256::Scalar` left bare on the stack
        // would persist until overwritten by a later frame; leak of
        // the nonce `k` retroactively recovers `x = (s − k) / c`
        // (direct private-key compromise), and leak of `x` is direct.
        use zeroize::Zeroizing;

        // Parse secret key
        let x: Option<Scalar> = ec_utils::scalar_from_secret_bytes(&self.secret);
        let x = Zeroizing::new(x.ok_or(ZkpError::InvalidScalar)?);

        // Nonce sampling (rejection sampling, rejects k = 0) lives in
        // `ec_utils::sample_nonzero_scalar` — shared with
        // `sigma::DlogEqualityProof::prove`. See that function's doc
        // comment for why rejection sampling beats modular reduction
        // and why zero is rejected.
        let k = Zeroizing::new(ec_utils::sample_nonzero_scalar());

        // Compute commitment R = k*G
        let r_point = ProjectivePoint::GENERATOR * *k;
        let r_bytes: [u8; 33] = <[u8; 33]>::try_from(r_point.to_affine().to_bytes().as_slice())
            .map_err(|e| ZkpError::SerializationError(format!("Failed to serialize R: {e}")))?;

        // Compute challenge c = H(G || P || R || context)
        let c = fiat_shamir_challenge(&self.public_key, &r_bytes, context)?;

        // Compute response s = k + c*x. `s` is non-secret (verifier
        // sees it), but the intermediate `k + c*x` passes through
        // secret-laden registers; keep `s` in Zeroizing so any
        // residue is scrubbed on drop. The serialised byte form is
        // also held in Zeroizing and explicitly wiped before scope
        // exit. We cannot Zeroize `response` itself — it lives in the
        // returned `SchnorrProof` and is the value the verifier needs
        // — but we minimise the stack copy that briefly holds the
        // arithmetic intermediate.
        let s = Zeroizing::new(*k + c * *x);
        let mut tmp_bytes = Zeroizing::new(<[u8; 32]>::from(s.to_bytes()));
        let response: [u8; 32] = *tmp_bytes;
        tmp_bytes.zeroize();

        Ok(SchnorrProof { commitment: r_bytes, response })
    }

    /// Get the public key
    #[must_use]
    pub fn public_key(&self) -> &[u8; 33] {
        &self.public_key
    }
}

/// Schnorr verifier (only knows public key)
pub struct SchnorrVerifier {
    /// Public key P
    public_key: [u8; 33],
}

impl SchnorrVerifier {
    /// Create a new verifier for a given public key
    #[must_use]
    pub fn new(public_key: [u8; 33]) -> Self {
        Self { public_key }
    }

    /// Verify a Schnorr proof
    ///
    /// # Errors
    /// Returns an error if the public key, commitment, or response is invalid.
    ///
    /// # Elliptic Curve Arithmetic
    /// Uses secp256k1 scalar and point operations for verification.
    /// These are modular arithmetic in a finite field.
    #[expect(clippy::arithmetic_side_effects, reason = "EC math is modular, cannot overflow")]
    pub fn verify(&self, proof: &SchnorrProof, context: &[u8]) -> Result<bool> {
        // Parse public key P
        let p_point = ec_utils::parse_compressed_point(&self.public_key)?;

        // Parse commitment R
        let r_point = ec_utils::parse_compressed_point(proof.commitment())?;

        // Parse response s
        let s: Option<Scalar> = Scalar::from_repr(FieldBytes::from(*proof.response())).into();
        let s = s.ok_or(ZkpError::InvalidScalar)?;

        // Compute challenge c = H(G || P || R || context)
        let c = fiat_shamir_challenge(&self.public_key, proof.commitment(), context)?;

        // Verify: s*G == R + c*P (constant-time comparison)
        let lhs = ProjectivePoint::GENERATOR * s;
        let rhs = r_point + p_point * c;

        Ok(bool::from(lhs.ct_eq(&rhs)))
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test/bench code: unwrap is acceptable when inputs are statically known"
)]
mod tests {
    use super::*;

    #[test]
    fn test_schnorr_proof_valid_succeeds() {
        let (prover, public_key) = SchnorrProver::new().unwrap();
        let context = b"test challenge context";

        let proof = prover.prove(context).unwrap();

        let verifier = SchnorrVerifier::new(public_key);
        assert!(verifier.verify(&proof, context).unwrap());
    }

    #[test]
    fn test_schnorr_proof_wrong_context_fails() {
        let (prover, public_key) = SchnorrProver::new().unwrap();

        let proof = prover.prove(b"context 1").unwrap();

        let verifier = SchnorrVerifier::new(public_key);
        assert!(!verifier.verify(&proof, b"context 2").unwrap());
    }

    #[test]
    fn test_schnorr_proof_wrong_public_key_fails() {
        let (prover, _) = SchnorrProver::new().unwrap();
        let (_, other_public_key) = SchnorrProver::new().unwrap();

        let context = b"test";
        let proof = prover.prove(context).unwrap();

        let verifier = SchnorrVerifier::new(other_public_key);
        assert!(!verifier.verify(&proof, context).unwrap());
    }

    #[test]
    fn test_schnorr_from_secret_succeeds() {
        let secret = [42u8; 32];
        let (prover1, pk1) = SchnorrProver::from_secret(&secret).unwrap();
        let (_prover2, pk2) = SchnorrProver::from_secret(&secret).unwrap();

        assert_eq!(pk1, pk2);

        let proof = prover1.prove(b"test").unwrap();
        let verifier = SchnorrVerifier::new(pk2);
        assert!(verifier.verify(&proof, b"test").unwrap());
    }

    #[test]
    fn test_schnorr_proof_clone_for_transmission_independent_storage() {
        let proof = SchnorrProof::new([0xAA; 33], [0xBB; 32]);
        let mut cloned = proof.clone_for_transmission();
        Zeroize::zeroize(&mut cloned);
        assert_eq!(*proof.commitment(), [0xAA; 33]);
        assert_eq!(*proof.response(), [0xBB; 32]);
        assert_eq!(*cloned.commitment(), [0u8; 33]);
        assert_eq!(*cloned.response(), [0u8; 32]);
    }

    #[test]
    fn test_schnorr_proof_zeroize_wipes_all_fields() {
        let mut proof = SchnorrProof::new([0xAA; 33], [0xBB; 32]);
        Zeroize::zeroize(&mut proof);
        assert_eq!(*proof.commitment(), [0u8; 33]);
        assert_eq!(*proof.response(), [0u8; 32]);
    }
}
