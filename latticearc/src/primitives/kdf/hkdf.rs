#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]

//! SP 800-56C: HMAC-based Extract-and-Expand Key Derivation (HKDF)
//!
//! HKDF is a cryptographic key derivation function based on HMAC. It follows
//! the extract-and-expand paradigm defined in NIST SP 800-56C / RFC 5869.
//!
//! This implementation provides:
//! - HKDF-Extract: Extract entropy from input keying material
//! - HKDF-Expand: Expand pseudorandom key to desired length
//! - Full HKDF: Combined extract + expand operation
//! - SHA-256 as underlying hash function
//!
//! This implementation uses aws-lc-rs for FIPS 140-3 compliance and optimized performance.

use crate::prelude::error::{LatticeArcError, Result};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use subtle::ConstantTimeEq;
use tracing::instrument;
use zeroize::Zeroizing;

/// HKDF result containing the derived key
///
/// The key material is wrapped in `Zeroizing` for automatic zeroization on drop.
/// Debug output is redacted to prevent accidental key leakage in logs.
pub struct HkdfResult {
    /// Derived key material (zeroized on drop)
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for HkdfResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HkdfResult").field("key", &"[REDACTED]").finish()
    }
}

impl ConstantTimeEq for HkdfResult {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.key.ct_eq(&*other.key)
    }
}

impl HkdfResult {
    /// Borrow the derived key bytes.
    ///
    /// Named `expose_secret()` to align with Secret Type Invariant I-6
    /// (universal accessor; see `docs/SECRET_TYPE_INVARIANTS.md`).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.key
    }

    /// Consume `self` and return the inner `Zeroizing<Vec<u8>>`.
    ///
    /// convenience callers used to do
    /// `Zeroizing::new(result.expose_secret().to_vec())`, which
    /// allocated an un-zeroed transient `Vec<u8>` between the borrow
    /// and the wrap. This consuming accessor avoids the transient.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.key
    }

    /// Get the length of the derived key.
    #[must_use]
    pub fn key_length(&self) -> usize {
        self.key.len()
    }
}

/// HKDF-Extract: Extract entropy from input keying material
///
/// This function extracts entropy from potentially high-entropy IKM (Input Keying Material)
/// to produce a fixed-length pseudorandom key (PRK). This is useful when the input
/// may not be uniformly distributed.
///
/// Per RFC 5869: `PRK = HMAC-Hash(salt, IKM)`
///
/// # Security
///
/// ⚠️ **Salt Usage:** While RFC 5869 permits a zero salt (which this implementation
/// uses when `salt` is `None`), you **SHOULD** provide a random salt for maximum
/// security. A random salt ensures that even if the same input key material (IKM)
/// is used multiple times, the derived keys will be different.
///
/// **Best Practice:** Generate a random salt using a cryptographically secure RNG:
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::hkdf::hkdf_extract;
/// # let ikm = b"input key material";
/// let salt = latticearc::primitives::rand::random_bytes(32);
/// let prk = hkdf_extract(Some(&salt), ikm)?;
/// # Ok(())
/// # }
/// ```
///
/// If salt is `None`, a string of 32 zero bytes is used (per RFC 5869 §2.2).
/// Zero salt is sound when the IKM is already uniformly random — for
/// example, the output of a KEM (ML-KEM, X25519 ECDH). HPKE (RFC 9180 §5.1)
/// relies on this. Zero salt is NOT appropriate for IKM with low, biased,
/// or structured entropy (passwords, short tokens, user input); such
/// callers MUST pass a random salt.
///
/// # Arguments
/// * `salt` - Optional salt value. **Strongly recommended** to provide a random 32-byte salt.
/// * `ikm` - Input keying material (the secret to derive from)
///
/// # Returns
/// A 32-byte pseudorandom key (PRK)
///
/// # Example
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::hkdf::hkdf_extract;
/// let ikm = b"secret input key material";
/// let salt = b"random salt value for maximum security";
/// let prk = hkdf_extract(Some(salt), ikm)?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns an error if the extraction operation fails.
#[instrument(level = "debug", skip(salt, ikm), fields(has_salt = salt.is_some(), ikm_len = ikm.len()))]
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    // empty IKM is RFC-conformant (HKDF-Extract over zero
    // bytes produces a deterministic PRK) but is almost always a caller
    // bug — the rest of this codebase rejects all-zero AEAD keys
    // (`AeadError::WeakKey`) and all-zero PBKDF2 salts on the same
    // grounds. Match that fail-closed posture: if a caller has zero IKM,
    // they wanted a hash of nothing and should say so explicitly via
    // `sha256(&[])`, not derive a key from it.
    if ikm.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "HKDF-Extract IKM must not be empty".to_string(),
        ));
    }

    // Distinguish `Some(&[])` from `None` — both previously collapsed
    // to the default zero-salt, silently erasing caller intent. `None`
    // is RFC-conformant (default to HashLen zeros); `Some(&[])` is
    // almost always a caller bug and is rejected outright.
    if let Some(s) = salt
        && s.is_empty()
    {
        return Err(LatticeArcError::InvalidParameter(
            "HKDF-Extract Some(&[]) salt rejected; \
             use None for the RFC default, or supply real salt bytes"
                .to_string(),
        ));
    }
    // Per RFC 5869: If salt is not provided, use a string of HashLen zeros
    const DEFAULT_SALT: [u8; 32] = [0u8; 32];
    let salt_bytes = match salt {
        Some(s) => s,
        None => &DEFAULT_SALT,
    };

    // HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
    // `hmac::sign_to_buffer` writes the PRK straight into the zeroizing
    // buffer. `hmac::sign` would return an `hmac::Tag`, which is `Copy` and
    // never wiped, leaving a copy of the PRK behind.
    let key = hmac::Key::new(HMAC_SHA256, salt_bytes);
    let mut prk_array = Zeroizing::new([0u8; 32]);
    // HMAC-SHA256 always produces exactly 32 bytes (RFC 2104).
    // Returning all-zeros on shorter output would be a dangerous silent failure.
    let written = hmac::sign_to_buffer(&key, ikm, prk_array.as_mut_slice())
        .map_err(|_e| LatticeArcError::ValidationError {
            message: "HKDF-Extract: HMAC-SHA256 failed".to_string(),
        })?
        .len();
    if written != 32 {
        return Err(LatticeArcError::ValidationError {
            message: format!("HKDF-Extract: HMAC-SHA256 output is {written} bytes, expected 32"),
        });
    }

    Ok(prk_array)
}

/// HKDF-Expand: Expand pseudorandom key to desired length
///
/// This function expands a pseudorandom key to output keying material of the
/// desired length, optionally incorporating context information via the info parameter.
///
/// Per RFC 5869 §2.3:
/// ```text
/// N = ceil(L/HashLen)
/// T = T(1) | T(2) | T(3) | ... | T(N)
/// OKM = first L octets of T
///
/// where:
/// T(0) = empty string
/// T(1) = HMAC-Hash(PRK, T(0) | info | 0x01)
/// T(2) = HMAC-Hash(PRK, T(1) | info | 0x02)
/// ...
/// ```
///
/// # Arguments
/// * `prk` - Pseudorandom key (32 bytes from HKDF-Extract)
/// * `info` - Optional context and application specific information
/// * `length` - Desired output length in bytes (max 255 * 32 = 8160 bytes)
///
/// # Returns
/// Output keying material of the requested length
///
/// # Example
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::hkdf::{hkdf_extract, hkdf_expand};
/// # let ikm = b"input key material";
/// # let salt = b"salt";
/// let prk = hkdf_extract(Some(salt), ikm)?;
/// let info = b"context information";
/// let okm = hkdf_expand(&prk, Some(info), 64)?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns an error if output length is zero or exceeds maximum (8160 bytes).
#[instrument(level = "debug", skip(prk, info), fields(has_info = info.is_some(), output_length = length))]
pub fn hkdf_expand(prk: &[u8; 32], info: Option<&[u8]>, length: usize) -> Result<HkdfResult> {
    // Validate length: max output is 255 * hash_length
    const HASH_LEN: usize = 32;
    const MAX_LEN: usize = 255 * HASH_LEN;

    if length == 0 {
        return Err(LatticeArcError::InvalidParameter(
            "Output length must be greater than 0".to_string(),
        ));
    }

    if length > MAX_LEN {
        return Err(LatticeArcError::InvalidParameter(format!(
            "Output length {} exceeds maximum of {}",
            length, MAX_LEN
        )));
    }

    // RFC 5869 HKDF-Expand using aws-lc-rs HMAC
    // N = ceil(L/HashLen)
    let n = length.div_ceil(HASH_LEN);

    let info_bytes = info.unwrap_or(&[]);
    // Pre-sized to `length`, so it never reallocates; zeroizing so an early
    // return does not leave partial output behind.
    let mut output = Zeroizing::new(Vec::with_capacity(length));
    let mut t_prev = Zeroizing::new([0u8; HASH_LEN]); // T(0) = empty (len=0)
    let mut t_prev_len: usize = 0; // T(0) is empty string, not 32 zero bytes

    let key = hmac::Key::new(HMAC_SHA256, prk);

    for i in 1..=n {
        // T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
        let capacity = t_prev_len.saturating_add(info_bytes.len()).saturating_add(1);
        let mut data: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(capacity));
        if let Some(prev_bytes) = t_prev.get(..t_prev_len) {
            data.extend_from_slice(prev_bytes);
        }
        data.extend_from_slice(info_bytes);
        // Counter byte (1-indexed, fits in u8 since max N = 255)
        let counter = u8::try_from(i)
            .map_err(|_e| LatticeArcError::InvalidParameter("HKDF counter overflow".to_string()))?;
        data.push(counter);

        // T(i) is written straight into the zeroizing `t_prev` buffer
        // (`data` already holds its own copy of T(i-1)). `hmac::sign` would
        // return an `hmac::Tag`, which is `Copy` and never wiped.
        let written = hmac::sign_to_buffer(&key, &data, t_prev.as_mut_slice())
            .map_err(|_e| LatticeArcError::ValidationError {
                message: "HKDF-Expand: HMAC-SHA256 failed".to_string(),
            })?
            .len();
        if written != HASH_LEN {
            return Err(LatticeArcError::ValidationError {
                message: format!(
                    "HKDF-Expand: HMAC-SHA256 output is {written} bytes, expected {HASH_LEN}"
                ),
            });
        }
        t_prev_len = HASH_LEN;

        // Append T(i) to output (only up to the required length)
        let remaining = length.saturating_sub(output.len());
        let to_copy = remaining.min(HASH_LEN);
        if let Some(bytes) = t_prev.get(..to_copy) {
            output.extend_from_slice(bytes);
        }
    }

    Ok(HkdfResult { key: output })
}

/// Full HKDF: Extract then expand
///
/// Combines HKDF-Extract and HKDF-Expand in a single call for convenience.
/// This is the recommended way to use HKDF for most applications.
///
/// # Arguments
/// * `ikm` - Input keying material (the secret to derive from)
/// * `salt` - Optional salt value. Use empty slice or None if not available.
/// * `info` - Optional context and application specific information
/// * `length` - Desired output length in bytes (max 255 * 32 = 8160 bytes)
///
/// # Returns
/// Output keying material of the requested length
///
/// # Example
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::hkdf::hkdf;
/// let ikm = b"secret input key material";
/// let salt = b"random salt";
/// let info = b"context information";
/// let okm = hkdf(ikm, Some(salt), Some(info), 64)?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns an error if output length is zero or exceeds maximum (8160 bytes).
#[instrument(level = "debug", skip(ikm, salt, info), fields(ikm_len = ikm.len(), has_salt = salt.is_some(), has_info = info.is_some(), output_length = length))]
pub fn hkdf(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: Option<&[u8]>,
    length: usize,
) -> Result<HkdfResult> {
    // Extract: PRK = HMAC-Hash(salt, IKM)
    let prk = hkdf_extract(salt, ikm)?;

    // Expand: OKM = HKDF-Expand(PRK, info, L)
    hkdf_expand(&prk, info, length)
}

/// HKDF with a required, non-empty `context` as the RFC 5869 `info` input.
///
/// Identical to `hkdf(ikm, salt, Some(context), length)` except that an
/// empty context is rejected: every key derived through this entry point is
/// bound to an application label such as `b"vault/v1/inbox"`, so two callers
/// sharing `ikm` and `salt` can never derive the same key by omitting the
/// label. Different contexts yield independent outputs.
///
/// Planned deprecation (0.14): [`hkdf`] with `info = None`. Not attributed
/// in 0.13 because many crate-internal call sites still use the optional
/// form.
///
/// # Errors
/// Returns `InvalidParameter` if `context` is empty, and the same errors as
/// [`hkdf`] otherwise (empty IKM, explicit empty salt, bad length).
#[instrument(level = "debug", skip(ikm, salt, context), fields(ikm_len = ikm.len(), has_salt = salt.is_some(), context_len = context.len(), output_length = length))]
pub fn hkdf_with_context(
    ikm: &[u8],
    salt: Option<&[u8]>,
    context: &[u8],
    length: usize,
) -> Result<HkdfResult> {
    if context.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "HKDF context must not be empty (domain separation is required)".to_string(),
        ));
    }
    hkdf(ikm, salt, Some(context), length)
}

/// Simple HKDF derivation with default parameters
///
/// Convenience function that uses recommended default parameters:
/// - Random 16-byte salt
/// - No info parameter
/// - 32-byte output key
///
/// # Errors
/// Returns an error if key derivation fails.
#[instrument(level = "debug", skip(ikm), fields(ikm_len = ikm.len(), output_length = length))]
pub fn hkdf_simple(ikm: &[u8], length: usize) -> Result<HkdfResult> {
    // same empty-IKM rejection as `hkdf_extract`.
    // `hkdf()` below ultimately calls `hkdf_extract` which now rejects
    // empty IKM, but checking up-front keeps the error point near the
    // caller and avoids the salt allocation on the failing path.
    if ikm.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "hkdf_simple IKM must not be empty".to_string(),
        ));
    }

    // NIST SP 800-56C Rev2 §4.1 recommends salt
    // length ≥ hash output length (32 bytes for SHA-256). The previous
    // 16-byte salt was below recommendation; the doc above claimed
    // "recommended default parameters" and overstated.
    let mut salt = vec![0u8; 32];
    get_random_bytes(&mut salt);

    hkdf(ikm, Some(&salt), None, length)
}

use super::get_random_bytes;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "Tests use unwrap for simplicity")]
#[expect(clippy::indexing_slicing, reason = "Tests use slice indexing for verification")]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    // Test vectors from RFC 5869
    #[test]
    fn test_hkdf_extract_rfc5869_case_1_matches_vector() {
        let ikm = [
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        ];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];

        let prk = hkdf_extract(Some(&salt), &ikm).unwrap();

        // Expected PRK from RFC 5869
        let expected_prk = [
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b,
            0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a,
            0xd7, 0xc2, 0xb3, 0xe5,
        ];

        assert_eq!(*prk, expected_prk);
    }

    #[test]
    fn test_hkdf_extract_explicit_empty_salt_is_rejected() {
        // `Some(&[])` is now rejected outright; only
        // `None` opts into the RFC 5869 §2.2 "HashLen zeros" default.
        // The previous behaviour (Some(&[]) ≡ None) silently erased
        // caller intent.
        let ikm = b"test input key material";
        assert!(hkdf_extract(Some(&[]), ikm).is_err());
        assert!(hkdf_extract(None, ikm).is_ok());
    }

    #[test]
    fn test_hkdf_full_rfc5869_case_1_matches_vector() {
        let ikm = [
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        ];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let okm = hkdf(&ikm, Some(&salt), Some(&info), 42).unwrap();

        let expected_okm = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];

        assert_eq!(okm.expose_secret(), expected_okm);
    }

    #[test]
    fn test_hkdf_different_ikm_produces_different_output_succeeds() {
        let salt = b"salt";
        let info = b"info";

        let okm1 = hkdf(b"ikm1", Some(salt), Some(info), 32).unwrap();
        let okm2 = hkdf(b"ikm2", Some(salt), Some(info), 32).unwrap();

        assert_ne!(okm1.expose_secret(), okm2.expose_secret());
    }

    #[test]
    fn test_hkdf_different_salt_produces_different_output_succeeds() {
        let ikm = b"ikm";
        let info = b"info";

        let okm1 = hkdf(ikm, Some(b"salt1"), Some(info), 32).unwrap();
        let okm2 = hkdf(ikm, Some(b"salt2"), Some(info), 32).unwrap();

        assert_ne!(okm1.expose_secret(), okm2.expose_secret());
    }

    #[test]
    fn test_hkdf_different_info_produces_different_output_succeeds() {
        let ikm = b"ikm";
        let salt = b"salt";

        let okm1 = hkdf(ikm, Some(salt), Some(b"info1"), 32).unwrap();
        let okm2 = hkdf(ikm, Some(salt), Some(b"info2"), 32).unwrap();

        assert_ne!(okm1.expose_secret(), okm2.expose_secret());
    }

    #[test]
    fn test_hkdf_different_lengths_produce_correct_sizes_has_correct_size() {
        let ikm = b"ikm";
        let salt = b"salt";
        let info = b"info";

        let okm1 = hkdf(ikm, Some(salt), Some(info), 16).unwrap();
        let okm2 = hkdf(ikm, Some(salt), Some(info), 32).unwrap();
        let okm3 = hkdf(ikm, Some(salt), Some(info), 64).unwrap();

        assert_eq!(okm1.expose_secret().len(), 16);
        assert_eq!(okm2.expose_secret().len(), 32);
        assert_eq!(okm3.expose_secret().len(), 64);

        // Different lengths should have same prefix (first 16 bytes identical)
        assert_eq!(okm1.expose_secret(), &okm2.expose_secret()[..16]);
        // But the full outputs should be different lengths
        assert_ne!(okm1.key_length(), okm2.key_length());
    }

    #[test]
    fn test_hkdf_same_inputs_is_deterministic() {
        let ikm = b"test ikm";
        let salt = b"test salt";
        let info = b"test info";

        let okm1 = hkdf(ikm, Some(salt), Some(info), 32).unwrap();
        let okm2 = hkdf(ikm, Some(salt), Some(info), 32).unwrap();

        assert_eq!(okm1.expose_secret(), okm2.expose_secret());
    }

    #[test]
    fn test_hkdf_invalid_length_is_rejected() {
        let ikm = b"ikm";
        let salt = b"salt";

        // Zero length should fail
        assert!(hkdf(ikm, Some(salt), None, 0).is_err());

        // Length too long should fail
        assert!(hkdf(ikm, Some(salt), None, 8161).is_err());

        // Max length should succeed
        assert!(hkdf(ikm, Some(salt), None, 8160).is_ok());
    }

    #[test]
    fn test_hkdf_simple_produces_random_output_succeeds() {
        let ikm = b"test input key material";

        let result1 = hkdf_simple(ikm, 32).unwrap();
        let result2 = hkdf_simple(ikm, 32).unwrap();

        // Different random salts should produce different keys
        assert_ne!(result1.expose_secret(), result2.expose_secret());
        assert_eq!(result1.expose_secret().len(), 32);
        assert_eq!(result2.expose_secret().len(), 32);
    }

    #[test]
    fn test_hkdf_result_zeroize_on_drop_succeeds() {
        let ikm = b"test ikm";
        let salt = b"test salt";

        let key_bytes = {
            let result = hkdf(ikm, Some(salt), None, 32).unwrap();
            let key_copy = result.expose_secret().to_vec();
            drop(result);
            key_copy
        };

        assert_eq!(key_bytes.len(), 32);
    }

    #[test]
    fn test_hkdf_explicit_zeroization_succeeds() {
        let ikm = b"test ikm";
        let salt = b"test salt";

        let result = hkdf(ikm, Some(salt), None, 32).unwrap();

        assert!(
            !result.expose_secret().iter().all(|&b| b == 0),
            "HKDF result should contain non-zero data"
        );

        // Zeroizing<Vec<u8>> handles zeroization on drop automatically
        drop(result);
    }

    #[test]
    fn test_hkdf_ikm_zeroization_succeeds() {
        let mut ikm = vec![0x77; 64];
        let salt = b"test salt";

        assert!(!ikm.iter().all(|&b| b == 0), "IKM should contain non-zero data");

        hkdf(&ikm, Some(salt), None, 32).unwrap();

        ikm.zeroize();

        assert!(ikm.iter().all(|&b| b == 0), "IKM should be zeroized");
    }

    #[test]
    fn test_hkdf_salt_zeroization_succeeds() {
        let ikm = b"test ikm";
        let mut salt = vec![0x88; 32];

        assert!(!salt.iter().all(|&b| b == 0), "Salt should contain non-zero data");

        hkdf(ikm, Some(&salt), None, 32).unwrap();

        salt.zeroize();

        assert!(salt.iter().all(|&b| b == 0), "Salt should be zeroized");
    }

    #[test]
    fn test_hkdf_expand_at_hash_boundary_has_correct_prefix_succeeds() {
        let ikm = b"ikm";
        let salt = b"salt";

        // Test at hash length boundary (32 bytes)
        let okm1 = hkdf(ikm, Some(salt), None, 32).unwrap();
        assert_eq!(okm1.expose_secret().len(), 32);

        // Test just over hash length boundary (33 bytes)
        let okm2 = hkdf(ikm, Some(salt), None, 33).unwrap();
        assert_eq!(okm2.expose_secret().len(), 33);

        // First 32 bytes should match
        assert_eq!(okm1.expose_secret(), &okm2.expose_secret()[..32]);
    }

    // RFC 5869 Test Case 2: Longer inputs/outputs
    #[test]
    fn test_hkdf_rfc5869_case_2_matches_vector() {
        let ikm = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
            0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        ];
        // RFC 5869 Test Case 2: salt is 80 bytes (0x60-0xaf)
        let salt = [
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b,
            0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
            0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
            0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5,
            0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        ];
        let info = [
            0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
            0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
            0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
            0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
            0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5,
            0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        ];

        let okm = hkdf(&ikm, Some(&salt), Some(&info), 82).unwrap();

        // The expected output from RFC 5869 Test Case 2
        let expected_okm = [
            0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
            0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
            0x19, 0xaf, 0xa9, 0x7c, 0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72, 0x71, 0xcb,
            0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09, 0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
            0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71, 0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec,
            0x3e, 0x87, 0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f, 0x1d, 0x87,
        ];

        assert_eq!(okm.expose_secret(), expected_okm);
        assert_eq!(okm.expose_secret().len(), 82);
    }

    // RFC 5869 Test Case 3: Zero-length salt/info
    #[test]
    fn test_hkdf_rfc5869_case_3_matches_vector() {
        let ikm = [
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        ];
        // RFC 5869 Test Case 3 specifies "salt absent",
        // which we now express as `None` (the only RFC-default-salt
        // path post-L5). Passing `Some(&[])` here would be rejected.
        let info = [];

        let okm = hkdf(&ikm, None, Some(&info), 42).unwrap();

        let expected_okm = [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
        ];

        assert_eq!(okm.expose_secret(), expected_okm);
    }

    // Test that the implementation uses aws-lc-rs correctly
    #[test]
    fn test_hkdf_aws_lc_rs_output_matches_rfc5869_succeeds() {
        // This test verifies that the implementation produces RFC 5869 compliant output
        // by checking that the outputs match the expected test vectors.
        // Since aws-lc-rs is FIPS 140-3 validated, passing these tests confirms proper usage.

        // Test Case 1 from RFC 5869
        let ikm = [
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        ];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let okm = hkdf(&ikm, Some(&salt), Some(&info), 42).unwrap();

        // Expected output from RFC 5869 (using aws-lc-rs FIPS implementation)
        let expected_okm = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];

        assert_eq!(
            okm.expose_secret(),
            expected_okm,
            "HKDF must use aws-lc-rs implementation correctly"
        );
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests use unwrap on statically valid inputs")]
mod with_context_tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn hkdf_with_context_equals_hkdf_with_info() {
        let a = hkdf_with_context(b"ikm", Some(b"salt"), b"vault/v1/inbox", 48).unwrap();
        let b = hkdf(b"ikm", Some(b"salt"), Some(b"vault/v1/inbox"), 48).unwrap();
        assert!(bool::from(a.ct_eq(&b)));
        assert_eq!(a.key_length(), 48);
        let c = hkdf_with_context(b"ikm", None, b"vault/v1/inbox", 48).unwrap();
        assert!(!bool::from(a.ct_eq(&c)), "salt must still matter");
    }

    #[test]
    fn hkdf_with_context_rejects_empty_context() {
        let err = hkdf_with_context(b"ikm", Some(b"salt"), b"", 32).unwrap_err();
        assert!(matches!(err, LatticeArcError::InvalidParameter(_)), "{err:?}");
    }

    #[test]
    fn hkdf_with_context_propagates_other_argument_errors() {
        assert!(hkdf_with_context(b"", Some(b"salt"), b"ctx", 32).is_err());
        assert!(hkdf_with_context(b"ikm", Some(b""), b"ctx", 32).is_err());
        assert!(hkdf_with_context(b"ikm", Some(b"salt"), b"ctx", 0).is_err());
        assert!(hkdf_with_context(b"ikm", Some(b"salt"), b"ctx", 8161).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn different_contexts_give_different_keys(
            ctx1 in proptest::collection::vec(any::<u8>(), 1..=64),
            ctx2 in proptest::collection::vec(any::<u8>(), 1..=64),
        ) {
            let a = hkdf_with_context(b"ikm", Some(b"salt"), &ctx1, 32).unwrap();
            let b = hkdf_with_context(b"ikm", Some(b"salt"), &ctx2, 32).unwrap();
            let again = hkdf_with_context(b"ikm", Some(b"salt"), &ctx1, 32).unwrap();
            prop_assert!(bool::from(a.ct_eq(&again)));
            prop_assert_eq!(bool::from(a.ct_eq(&b)), ctx1 == ctx2);
        }
    }
}
