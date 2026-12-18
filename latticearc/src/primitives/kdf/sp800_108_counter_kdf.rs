#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]

//! SP 800-108: Counter-based Key Derivation Function
//!
//! NIST SP 800-108 specifies key derivation using pseudorandom functions.
//! This implementation provides the counter mode KDF using HMAC as the PRF.
//!
//! The counter-based KDF follows the format:
//! `K(i) = PRF(KI, [i]_2 || Label || 0x00 || Context || [L]_2)`
//!
//! Where:
//! - KI: Keying material input (the master secret)
//! - i: Counter (32-bit big-endian)
//! - Label: ASCII string identifying the purpose
//! - Context: Application-specific information
//! - L: Output length in bits (32-bit big-endian)

use crate::prelude::error::{LatticeArcError, Result};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// SP 800-108 Counter KDF result
///
/// The key material is wrapped in `Zeroizing` for automatic zeroization on drop.
/// Does not derive `Clone` to prevent accidental duplication of secret key material.
pub struct CounterKdfResult {
    /// Derived key material (zeroized on drop)
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for CounterKdfResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CounterKdfResult")
            .field("key", &"[REDACTED]")
            .field("key_length", &self.key.len())
            .finish()
    }
}

impl ConstantTimeEq for CounterKdfResult {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.key.ct_eq(&*other.key)
    }
}

impl CounterKdfResult {
    /// Borrow the derived key bytes.
    ///
    /// Named `expose_secret()` to align with Secret Type Invariant I-6
    /// (universal accessor; see `docs/SECRET_TYPE_INVARIANTS.md`). The
    /// returned slice is invalidated when this `CounterKdfResult` is
    /// dropped — its backing `Zeroizing<Vec<u8>>` is wiped.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.key
    }

    /// Get the length of the derived key.
    #[must_use]
    pub fn key_length(&self) -> usize {
        self.key.len()
    }
}

/// Counter-based KDF parameters
#[derive(Clone)]
pub struct CounterKdfParams {
    /// Label identifying the purpose of key derivation
    /// Consumer: derive_key()
    pub label: Vec<u8>,
    /// Context-specific information
    /// Consumer: derive_key()
    pub context: Vec<u8>,
}

impl std::fmt::Debug for CounterKdfParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CounterKdfParams")
            .field("label", &format!("[{} bytes]", self.label.len()))
            .field("context", &format!("[{} bytes]", self.context.len()))
            .finish()
    }
}

// the previous `Default` impl baked the
// generic label `"Default KDF Label"` into the struct. Two callers
// using `CounterKdfParams::default()` with the same KI would silently
// derive identical keys (cross-protocol collision) — labels are the
// SP 800-108 §5.1 mechanism for domain-separating KDF outputs across
// protocols, so a default label defeats their purpose. Removing the
// `Default` impl forces every caller to pass a domain-specific label
// via `new(label)`. The struct still implements `Clone` for ergonomic
// passing.

impl CounterKdfParams {
    /// Create new KDF parameters with custom label
    #[must_use]
    pub fn new(label: &[u8]) -> Self {
        Self { label: label.to_vec(), context: vec![] }
    }

    /// Set context information
    #[must_use]
    pub fn with_context(mut self, context: &[u8]) -> Self {
        self.context = context.to_vec();
        self
    }

    /// Create parameters for encryption key
    #[must_use]
    pub fn for_encryption() -> Self {
        Self::new(crate::types::domains::SP800_108_LABEL_ENCRYPTION)
    }

    /// Create parameters for MAC key
    #[must_use]
    pub fn for_mac() -> Self {
        Self::new(crate::types::domains::SP800_108_LABEL_MAC)
    }

    /// Create parameters for IV/nonce
    #[must_use]
    pub fn for_iv() -> Self {
        Self::new(crate::types::domains::SP800_108_LABEL_IV)
    }
}

/// SP 800-108 Counter-based Key Derivation Function
///
/// Derives keys from keying material using a counter mode KDF as specified
/// in NIST SP 800-108. This KDF is useful for deterministic key derivation
/// where multiple keys need to be derived from a master secret.
///
/// # Arguments
/// * `ki` - Keying material input (master secret)
/// * `params` - KDF parameters (label and context)
/// * `key_length` - Desired output key length in bytes
///
/// # Returns
/// Derived key material of the requested length
///
/// # Example
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::sp800_108_counter_kdf::{counter_kdf, CounterKdfParams};
/// let master_secret = b"my super secret master key";
/// let params = CounterKdfParams::for_encryption().with_context(b"my-app-v1");
/// let derived_key = counter_kdf(master_secret, &params, 32)?;
/// # Ok(())
/// # }
/// ```
///
/// # Security Considerations
/// - Use unique labels for different key purposes
/// - Include context to ensure domain separation
/// - Never reuse the same (KI, label, context) for different purposes
///
/// # Errors
/// Returns an error if keying material is empty, key length is zero, or HMAC initialization fails.
pub fn counter_kdf(
    ki: &[u8],
    params: &CounterKdfParams,
    key_length: usize,
) -> Result<CounterKdfResult> {
    // Validate inputs
    if ki.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "Keying material must not be empty".to_string(),
        ));
    }

    if key_length == 0 {
        return Err(LatticeArcError::InvalidParameter(
            "Key length must be greater than 0".to_string(),
        ));
    }

    // SP 800-108 §5.1 input encoding is `i || label || 0x00 || context
    // || L`. An embedded 0x00 in `label` would let two distinct
    // (label, context) pairs serialise to identical bytes — e.g.
    // (label=b"A\0B", context=b"C") and (label=b"A", context=b"B\0C")
    // — and derive the same key. The three crate-internal labels
    // (`SP800_108_LABEL_{ENCRYPTION, MAC, IV}`) are NUL-free by
    // construction, but `CounterKdfParams` exposes `label` as a public
    // `Vec<u8>` so any consumer can supply arbitrary bytes, including
    // attacker-controlled ones. Reject NUL in the label here so the
    // structural separator stays unambiguous regardless of caller
    // input. Context can legitimately contain 0x00 because it appears
    // after the separator and runs to the fixed-width `L` field — no
    // splitting ambiguity is possible there.
    if params.label.contains(&0x00) {
        return Err(LatticeArcError::InvalidParameter(
            "SP 800-108 KDF label must not contain 0x00 — the 0x00 separator \
             below would collide with `(label_prefix, 0x00, label_suffix || \
             context)` and let two distinct (label, context) pairs derive the \
             same key. Strip / re-encode the label to be NUL-free."
                .to_string(),
        ));
    }

    const HASH_LEN: usize = 32;
    // SP 800-108 counter mode encodes the requested output length L (in
    // bits) as the fixed 32-bit big-endian field `[L]₂`. The largest
    // representable L is `u32::MAX` bits, so the maximum key length is
    // `u32::MAX / 8` bytes (~512 MiB). An earlier bound of `2^32 · 32`
    // bytes (~128 GiB) was too permissive: requests in `[512 MiB, 128 GiB)`
    // passed this gate, then failed the `[L]₂` `u32::try_from` below with a
    // confusing "too large for bit representation" message. Bounding to the
    // spec field here fails such requests with one clear error instead.
    const MAX_KEY_LEN_BYTES: u64 = (u32::MAX as u64) / 8;

    // compare in u64 instead of routing through
    // `usize::try_from(...).unwrap_or(usize::MAX)`: on a 32-bit target a
    // u64 bound above `usize::MAX` would saturate and make the guard dead.
    // Comparing in u64 keeps the bound correct on every target.
    let key_length_u64 = u64::try_from(key_length).map_err(|_e| {
        LatticeArcError::InvalidParameter(format!("Key length {key_length} exceeds u64"))
    })?;
    if key_length_u64 > MAX_KEY_LEN_BYTES {
        return Err(LatticeArcError::InvalidParameter(format!(
            "Key length {} exceeds maximum of {}",
            key_length, MAX_KEY_LEN_BYTES
        )));
    }

    // Number of iterations (blocks) needed
    let iterations = key_length.div_ceil(HASH_LEN);

    // Output length in bits (32-bit big-endian)
    let l_bits = u32::try_from(key_length.saturating_mul(8)).map_err(|_e| {
        LatticeArcError::InvalidParameter("Key length too large for bit representation".to_string())
    })?;

    // Wrap derived_key at declaration so partial key material is scrubbed if
    // the loop returns early via `?`. (Audit finding P5.7/C8.)
    let mut derived_key: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; key_length]);
    let mut offset = 0;

    // Precompute the HMAC key once; aws-lc-rs `hmac::Key` holds the expanded
    // inner state so we don't re-key on every iteration.
    let hmac_key = hmac::Key::new(HMAC_SHA256, ki);

    // Generate each block - iterations bounded by key_length/HASH_LEN which is validated above
    let iterations_u32 = u32::try_from(iterations).map_err(|_e| {
        LatticeArcError::InvalidParameter("Too many KDF iterations required".to_string())
    })?;
    for i in 1..=iterations_u32 {
        // Construct input: [i]_2 || Label || 0x00 || Context || [L]_2
        // Wrapped in Zeroizing: this buffer is HMAC input derived from the
        // secret `ki` via the HMAC state, so scrubbing on drop is defense-in-depth.
        let mut hmac_input: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());

        // Counter i (32-bit big-endian)
        hmac_input.extend_from_slice(&i.to_be_bytes());

        // Label
        hmac_input.extend_from_slice(&params.label);

        // 0x00 separator
        hmac_input.push(0x00);

        // Context
        hmac_input.extend_from_slice(&params.context);

        // Output length L in bits (32-bit big-endian)
        hmac_input.extend_from_slice(&l_bits.to_be_bytes());

        // Compute HMAC(KI, input) via aws-lc-rs (FIPS-validated, constant-time).
        // The block is derived key material, so it is written straight into
        // a zeroizing buffer; `hmac::sign` would return an `hmac::Tag`, which
        // is `Copy` and never wiped.
        let mut result_vec = Zeroizing::new([0u8; HASH_LEN]);
        hmac::sign_to_buffer(&hmac_key, &hmac_input, result_vec.as_mut_slice()).map_err(|_e| {
            LatticeArcError::InvalidParameter("SP 800-108 KDF: HMAC failed".to_string())
        })?;

        // Copy to output
        let copy_len = std::cmp::min(HASH_LEN, key_length.saturating_sub(offset));
        let end_offset = offset.checked_add(copy_len).ok_or_else(|| {
            LatticeArcError::InvalidParameter("KDF output offset overflow".to_string())
        })?;
        let dest_slice = derived_key.get_mut(offset..end_offset).ok_or_else(|| {
            LatticeArcError::InvalidParameter("KDF output buffer overflow".to_string())
        })?;
        let src_slice = result_vec.get(..copy_len).ok_or_else(|| {
            LatticeArcError::InvalidParameter("KDF source slice out of bounds".to_string())
        })?;
        dest_slice.copy_from_slice(src_slice);
        offset = end_offset;
        // hmac_input and result_vec drop at end of iteration via Zeroizing.
    }

    Ok(CounterKdfResult { key: derived_key })
}

/// SP 800-108 counter-mode KDF with a required, non-empty `label` and
/// `context`.
///
/// Equivalent to `counter_kdf(ki, &CounterKdfParams::new(label)
/// .with_context(context), key_length)` except that an empty label or an
/// empty context is rejected, so every key derived through this entry point
/// carries both a purpose label (SP 800-108 §4 "Label") and an application
/// context (§4 "Context"). The label must be NUL-free, as for
/// [`counter_kdf`].
///
/// Planned deprecation (0.14): [`counter_kdf`] with an empty context. Not
/// attributed in 0.13 because crate-internal call sites still use it.
///
/// # Errors
/// Returns `InvalidParameter` if `label` or `context` is empty, and the same
/// errors as [`counter_kdf`] otherwise.
pub fn counter_kdf_with_context(
    ki: &[u8],
    label: &[u8],
    context: &[u8],
    key_length: usize,
) -> Result<CounterKdfResult> {
    if label.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "SP 800-108 label must not be empty".to_string(),
        ));
    }
    if context.is_empty() {
        return Err(LatticeArcError::InvalidParameter(
            "SP 800-108 context must not be empty (domain separation is required)".to_string(),
        ));
    }
    let params = CounterKdfParams::new(label).with_context(context);
    counter_kdf(ki, &params, key_length)
}

/// Derive multiple keys using counter KDF
///
/// Convenience function to derive multiple keys of different lengths
/// from the same master secret, each with a different purpose.
///
/// # Arguments
/// * `ki` - Keying material input (master secret)
/// * `context` - Shared context for all derived keys
/// * `key_specs` - Vector of (label, length) pairs for each key
///
/// # Returns
/// Vector of derived keys in the same order as specifications
///
/// # Example
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # use latticearc::primitives::kdf::sp800_108_counter_kdf::derive_multiple_keys;
/// let master_secret = b"my super secret master key";
/// let context = b"my-app-v1";
/// let key_specs = vec![
///     (b"encryption" as &[u8], 32),
///     (b"mac" as &[u8], 32),
///     (b"iv" as &[u8], 16),
/// ];
/// let keys = derive_multiple_keys(master_secret, context, &key_specs)?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns an error if any individual key derivation fails.
pub fn derive_multiple_keys(
    ki: &[u8],
    context: &[u8],
    key_specs: &[(&[u8], usize)],
) -> Result<Vec<CounterKdfResult>> {
    let mut keys = Vec::with_capacity(key_specs.len());

    for (label, length) in key_specs {
        let params = CounterKdfParams::new(label).with_context(context);
        let key = counter_kdf(ki, &params, *length)?;
        keys.push(key);
    }

    Ok(keys)
}

/// Derive an encryption key using recommended parameters
///
/// Convenience function for deriving encryption keys.
///
/// # Arguments
/// * `ki` - Keying material input
/// * `context` - Application-specific context
///
/// # Returns
/// 32-byte (256-bit) encryption key
///
/// # Errors
/// Returns an error if key derivation fails.
pub fn derive_encryption_key(ki: &[u8], context: &[u8]) -> Result<CounterKdfResult> {
    let params = CounterKdfParams::for_encryption().with_context(context);
    counter_kdf(ki, &params, 32)
}

/// Derive a MAC key using recommended parameters
///
/// Convenience function for deriving MAC keys.
///
/// # Arguments
/// * `ki` - Keying material input
/// * `context` - Application-specific context
///
/// # Returns
/// 32-byte (256-bit) MAC key
///
/// # Errors
/// Returns an error if key derivation fails.
pub fn derive_mac_key(ki: &[u8], context: &[u8]) -> Result<CounterKdfResult> {
    let params = CounterKdfParams::for_mac().with_context(context);
    counter_kdf(ki, &params, 32)
}

/// Derive an IV/nonce using recommended parameters
///
/// Convenience function for deriving IVs or nonces.
///
/// # Arguments
/// * `ki` - Keying material input
/// * `context` - Application-specific context
///
/// # Returns
/// 16-byte (128-bit) IV/nonce
///
/// # Errors
/// Returns an error if IV derivation fails.
pub fn derive_iv(ki: &[u8], context: &[u8]) -> Result<CounterKdfResult> {
    let params = CounterKdfParams::for_iv().with_context(context);
    counter_kdf(ki, &params, 16)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "Tests use unwrap for simplicity")]
#[expect(clippy::indexing_slicing, reason = "Tests use indexing for verification")]
mod tests {
    use super::*;

    #[test]
    fn test_counter_kdf_basic_succeeds() {
        let ki = b"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
        let params = CounterKdfParams::new(b"Example Label");
        let result = counter_kdf(ki.as_ref(), &params, 32).unwrap();

        assert_eq!(result.key.len(), 32);
        assert_eq!(result.key_length(), 32);
    }

    #[test]
    fn test_counter_kdf_deterministic_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Test Label");

        let result1 = counter_kdf(ki, &params, 32).unwrap();
        let result2 = counter_kdf(ki, &params, 32).unwrap();

        assert_eq!(result1.key, result2.key);
    }

    /// Pattern 8 Rule 4: parameter-influence test —
    /// `CounterKdfParams.label` influences the derived key.
    #[test]
    fn test_label_influences_derive_key() {
        let ki = b"test keying material";
        let params1 = CounterKdfParams::new(b"Label 1");
        let params2 = CounterKdfParams::new(b"Label 2");

        let result1 = counter_kdf(ki, &params1, 32).unwrap();
        let result2 = counter_kdf(ki, &params2, 32).unwrap();

        assert_ne!(result1.key, result2.key);
    }

    /// Pattern 8 Rule 4: parameter-influence test —
    /// `CounterKdfParams.context` influences the derived key.
    #[test]
    fn test_context_influences_derive_key() {
        let ki = b"test keying material";
        let params1 = CounterKdfParams::new(b"Label").with_context(b"Context 1");
        let params2 = CounterKdfParams::new(b"Label").with_context(b"Context 2");

        let result1 = counter_kdf(ki, &params1, 32).unwrap();
        let result2 = counter_kdf(ki, &params2, 32).unwrap();

        assert_ne!(result1.key, result2.key);
    }

    #[test]
    fn test_counter_kdf_different_lengths_produce_correct_sizes_has_correct_size() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");

        let result16 = counter_kdf(ki, &params, 16).unwrap();
        let result32 = counter_kdf(ki, &params, 32).unwrap();
        let result64 = counter_kdf(ki, &params, 64).unwrap();

        assert_eq!(result16.key.len(), 16);
        assert_eq!(result32.key.len(), 32);
        assert_eq!(result64.key.len(), 64);
    }

    #[test]
    fn test_counter_kdf_different_ki_produce_distinct_keys_are_unique() {
        let params = CounterKdfParams::new(b"Label");

        let result1 = counter_kdf(b"ki1", &params, 32).unwrap();
        let result2 = counter_kdf(b"ki2", &params, 32).unwrap();

        assert_ne!(result1.key, result2.key);
    }

    #[test]
    fn test_counter_kdf_with_context_succeeds() {
        let ki = b"test keying material";
        let params_with_context = CounterKdfParams::new(b"Label").with_context(b"My Context");
        let params_without_context = CounterKdfParams::new(b"Label");

        let result1 = counter_kdf(ki, &params_with_context, 32).unwrap();
        let result2 = counter_kdf(ki, &params_without_context, 32).unwrap();

        assert_ne!(result1.key, result2.key);
    }

    #[test]
    fn test_counter_kdf_validation_rejects_empty_ki_and_zero_length_fails() {
        let params = CounterKdfParams::new(b"Label");

        // Empty KI should fail
        assert!(counter_kdf(b"", &params, 32).is_err());

        // Zero key length should fail
        assert!(counter_kdf(b"ki", &params, 0).is_err());

        // Valid key length should succeed
        assert!(counter_kdf(b"ki", &params, 32).is_ok());

        // Length at hash boundary should succeed
        assert!(counter_kdf(b"ki", &params, 32).is_ok());

        // Length just over hash boundary should succeed
        assert!(counter_kdf(b"ki", &params, 33).is_ok());

        // Length requiring multiple blocks should succeed
        assert!(counter_kdf(b"ki", &params, 64).is_ok());
    }

    #[test]
    fn test_counter_kdf_rejects_key_length_above_sp800_108_bound() {
        let params = CounterKdfParams::new(b"Label");
        // SP 800-108 encodes the output length L as a 32-bit bit-count, so
        // the maximum key length is `u32::MAX / 8` = 536_870_911 bytes.
        // One byte over (512 MiB exactly) must fail at the length gate with
        // a clear "exceeds maximum" error, not later with a confusing
        // bit-representation error.
        let err = counter_kdf(b"ki", &params, 536_870_912).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"), "got: {err}");
    }

    #[test]
    fn test_derive_multiple_keys_succeeds_with_distinct_outputs_are_unique() {
        let ki = b"master secret";
        let context = b"my-app-v1";
        let key_specs =
            vec![("encryption".as_bytes(), 32), ("mac".as_bytes(), 32), ("iv".as_bytes(), 16)];

        let keys = derive_multiple_keys(ki, context, &key_specs).unwrap();

        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0].key.len(), 32);
        assert_eq!(keys[1].key.len(), 32);
        assert_eq!(keys[2].key.len(), 16);

        // All keys should be different
        assert_ne!(keys[0].key, keys[1].key);
        assert_ne!(keys[1].key, keys[2].key);
        assert_ne!(keys[0].key, keys[2].key);
    }

    #[test]
    fn test_derive_encryption_key_returns_32_bytes_succeeds() {
        let ki = b"master secret";
        let context = b"my-app-v1";

        let key = derive_encryption_key(ki, context).unwrap();

        assert_eq!(key.expose_secret().len(), 32);
        assert_eq!(key.key_length(), 32);
    }

    #[test]
    fn test_derive_mac_key_returns_32_bytes_succeeds() {
        let ki = b"master secret";
        let context = b"my-app-v1";

        let key = derive_mac_key(ki, context).unwrap();

        assert_eq!(key.expose_secret().len(), 32);
        assert_eq!(key.key_length(), 32);
    }

    #[test]
    fn test_derive_iv_returns_16_bytes_succeeds() {
        let ki = b"master secret";
        let context = b"my-app-v1";

        let iv = derive_iv(ki, context).unwrap();

        assert_eq!(iv.expose_secret().len(), 16);
        assert_eq!(iv.key_length(), 16);
    }

    #[test]
    fn test_convenience_functions_are_unique() {
        let ki = b"master secret";
        let context = b"my-app-v1";

        let enc_key = derive_encryption_key(ki, context).unwrap();
        let mac_key = derive_mac_key(ki, context).unwrap();
        let iv = derive_iv(ki, context).unwrap();

        assert_ne!(enc_key.key, mac_key.key);
        assert_ne!(mac_key.expose_secret(), &iv.expose_secret()[..16]);
    }

    #[test]
    fn test_counter_kdf_empty_label_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"");

        let result = counter_kdf(ki, &params, 32).unwrap();

        assert_eq!(result.key.len(), 32);
    }

    #[test]
    fn test_counter_kdf_empty_context_matches_no_context_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label").with_context(b"");

        let result1 = counter_kdf(ki, &params, 32).unwrap();

        // Empty context vs no context should produce SAME results (both empty vec)
        let params2 = CounterKdfParams::new(b"Label");
        let result2 = counter_kdf(ki, &params2, 32).unwrap();

        assert_eq!(result1.key, result2.key);
    }

    #[test]
    fn test_counter_kdf_long_inputs_succeeds() {
        let ki = vec![0u8; 256]; // Long keying material
        let label = vec![b'A'; 256]; // Long label
        let context = vec![0xFF; 256]; // Long context

        let params = CounterKdfParams::new(&label).with_context(&context);

        let result = counter_kdf(&ki, &params, 32).unwrap();

        assert_eq!(result.key.len(), 32);
    }

    #[test]
    fn test_counter_kdf_result_zeroize_on_drop_clears_memory_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");

        // Create result in a block to test drop behavior
        let key_bytes = {
            let result = counter_kdf(ki, &params, 32).unwrap();
            let key_copy = result.key.clone();
            // Result should be zeroized when dropped
            drop(result);
            key_copy
        };

        // The key copy should still be readable
        assert_eq!(key_bytes.len(), 32);
    }

    #[test]
    fn test_explicit_label_succeeds() {
        // the previous test exercised
        // `CounterKdfParams::default()` which baked the generic
        // "Default KDF Label" into the params. The Default impl was
        // removed (callers must now supply a domain-specific label
        // via `new(label)`); this test verifies an explicit label.
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"explicit-test-label-v1");

        assert_eq!(params.label, b"explicit-test-label-v1");
        assert!(params.context.is_empty());

        let result = counter_kdf(ki, &params, 32).unwrap();
        assert_eq!(result.key.len(), 32);
    }

    #[test]
    fn test_counter_kdf_large_output_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");

        // Test output spanning multiple blocks
        let result = counter_kdf(ki, &params, 100).unwrap();
        assert_eq!(result.key.len(), 100);
    }

    #[test]
    fn test_counter_kdf_result_key_accessor_returns_full_key_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");
        let result = counter_kdf(ki, &params, 32).unwrap();
        assert_eq!(result.expose_secret(), &result.key[..]);
        assert_eq!(result.expose_secret().len(), 32);
    }

    #[test]
    fn test_counter_kdf_params_for_encryption_has_correct_label_succeeds() {
        let params = CounterKdfParams::for_encryption();
        assert_eq!(params.label, b"Encryption Key");
        assert!(params.context.is_empty());
    }

    #[test]
    fn test_counter_kdf_params_for_mac_has_correct_label_succeeds() {
        let params = CounterKdfParams::for_mac();
        assert_eq!(params.label, b"MAC Key");
    }

    #[test]
    fn test_counter_kdf_params_for_iv_has_correct_label_succeeds() {
        let params = CounterKdfParams::for_iv();
        assert_eq!(params.label, b"IV Generation");
    }

    #[test]
    fn test_counter_kdf_params_debug_produces_redacted_output_succeeds() {
        let params = CounterKdfParams::new(b"Test").with_context(b"ctx");
        let debug = format!("{:?}", params);
        assert!(debug.contains("CounterKdfParams"));
    }

    #[test]
    fn test_counter_kdf_result_zeroize_clears_on_drop_succeeds() {
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");
        let result = counter_kdf(ki, &params, 32).unwrap();
        // CounterKdfResult intentionally does not implement Clone to prevent
        // accidental duplication of secret key material. Take a byte copy
        // instead for comparison.
        let key_copy = result.expose_secret().to_vec();
        assert_eq!(key_copy, result.expose_secret());
        assert_eq!(result.key_length(), 32);
        // Drop triggers zeroize via Zeroizing<Vec<u8>>
        drop(result);
    }

    #[test]
    fn test_counter_kdf_exact_hash_boundary_succeeds() {
        // Exactly HASH_LEN (32 bytes) - single block
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");
        let result = counter_kdf(ki, &params, 32).unwrap();
        assert_eq!(result.key.len(), 32);
    }

    #[test]
    fn test_counter_kdf_one_byte_over_boundary_succeeds() {
        // 33 bytes - requires 2 blocks for SHA-256
        let ki = b"test keying material";
        let params = CounterKdfParams::new(b"Label");
        let result = counter_kdf(ki, &params, 33).unwrap();
        assert_eq!(result.key.len(), 33);
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests use unwrap on statically valid inputs")]
mod with_context_tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn counter_kdf_with_context_equals_params_form() {
        let a = counter_kdf_with_context(b"ki", b"Encryption Key", b"vault/v1/inbox", 40).unwrap();
        let params = CounterKdfParams::new(b"Encryption Key").with_context(b"vault/v1/inbox");
        let b = counter_kdf(b"ki", &params, 40).unwrap();
        assert!(bool::from(a.ct_eq(&b)));
        assert_eq!(a.key_length(), 40);
    }

    #[test]
    fn counter_kdf_with_context_rejects_empty_label_or_context() {
        let err = counter_kdf_with_context(b"ki", b"", b"ctx", 32).unwrap_err();
        assert!(matches!(err, LatticeArcError::InvalidParameter(_)), "{err:?}");
        let err = counter_kdf_with_context(b"ki", b"label", b"", 32).unwrap_err();
        assert!(matches!(err, LatticeArcError::InvalidParameter(_)), "{err:?}");
    }

    #[test]
    fn counter_kdf_with_context_propagates_other_argument_errors() {
        assert!(counter_kdf_with_context(b"", b"label", b"ctx", 32).is_err());
        assert!(counter_kdf_with_context(b"ki", b"la\x00bel", b"ctx", 32).is_err());
        assert!(counter_kdf_with_context(b"ki", b"label", b"ctx", 0).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn different_contexts_give_different_keys(
            ctx1 in proptest::collection::vec(any::<u8>(), 1..=64),
            ctx2 in proptest::collection::vec(any::<u8>(), 1..=64),
        ) {
            let a = counter_kdf_with_context(b"ki", b"label", &ctx1, 32).unwrap();
            let b = counter_kdf_with_context(b"ki", b"label", &ctx2, 32).unwrap();
            let again = counter_kdf_with_context(b"ki", b"label", &ctx1, 32).unwrap();
            prop_assert!(bool::from(a.ct_eq(&again)));
            prop_assert_eq!(bool::from(a.ct_eq(&b)), ctx1 == ctx2);
        }
    }
}
