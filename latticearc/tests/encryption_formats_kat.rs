//! Known-answer vectors for `docs/ENCRYPTION_FORMATS.md`: the streaming AEAD,
//! the committing key wrap, the hybrid KEM, the hybrid ciphertext, the hybrid
//! signature and the hybrid signing key seed.
//!
//! `fixtures/encryption-formats.json` stands for data that users have already
//! stored. **Its vectors are never edited, regenerated or removed, only added
//! to.** If a change to the crate makes one of them fail, the change is wrong.
//!
//! Each test opens the stored bytes through the public API, compares the
//! result, and checks that changed bytes are refused: every byte, except in the
//! long ML-DSA signatures and keys, where a sample keeps the test fast.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use latticearc::hybrid::encrypt_hybrid::{HybridEncryptionContext, decrypt_hybrid};
use latticearc::hybrid::kem_hybrid::{HybridKemSecretKey, decapsulate, decapsulate_with_context};
use latticearc::hybrid::sig_hybrid::{
    generate_keypair_from_seed, sign, verify, verify_prehashed, verify_with_context,
};
use latticearc::primitives::aead::key_wrap::{WrappedKey, unwrap_key, unwrap_key_with_policy};
use latticearc::primitives::aead::stream::StreamDecryptor;
use latticearc::primitives::aead::{AeadError, FormatPolicy};
use latticearc::primitives::kem::MlKemSecurityLevel;
use latticearc::primitives::sig::ml_dsa::MlDsaParameterSet;
use latticearc::{
    EncapsulatedKey, HybridCiphertext, HybridSigPublicKey, HybridSignature, WireEncode,
};
use serde::Deserialize;
use sha2::{Digest, Sha512};

#[derive(Deserialize)]
struct Fixtures {
    stream: Vec<Stream>,
    stream_must_refuse: Vec<Stream>,
    key_wrap: Vec<Wrap>,
    key_wrap_must_refuse: Vec<Wrap>,
    hybrid_kem: Vec<Kem>,
    hybrid_kem_must_refuse: Vec<Kem>,
    hybrid_ciphertext: Vec<Ciphertext>,
    hybrid_ciphertext_must_refuse: Vec<Ciphertext>,
    hybrid_signature: Vec<Signature>,
    hybrid_signature_must_refuse: Vec<Signature>,
    hybrid_signing_key_seed: Vec<Seed>,
    hybrid_signing_key_seed_must_refuse: Vec<Seed>,
}

#[derive(Deserialize)]
struct Stream {
    name: String,
    version: u8,
    key_hex: String,
    aad_hex: String,
    header_hex: String,
    segments_hex: Vec<String>,
    plaintext_hex: Option<String>,
}

#[derive(Deserialize)]
struct Wrap {
    name: String,
    version: u8,
    kek_hex: String,
    context_hex: String,
    record_hex: String,
    key_hex: Option<String>,
}

#[derive(Deserialize)]
struct Kem {
    name: String,
    ml_kem_dk_hex: String,
    x25519_sk_hex: String,
    context_hex: Option<String>,
    record_hex: String,
    shared_secret_hex: Option<String>,
}

#[derive(Deserialize)]
struct Ciphertext {
    name: String,
    ml_kem_dk_hex: String,
    x25519_sk_hex: String,
    info_hex: Option<String>,
    aad_hex: String,
    record_hex: String,
    plaintext_hex: Option<String>,
}

#[derive(Deserialize)]
struct Signature {
    name: String,
    mode: String,
    public_key_hex: String,
    message_hex: String,
    context_hex: Option<String>,
    signature_hex: String,
}

#[derive(Deserialize)]
struct Seed {
    name: String,
    parameter_set: String,
    seed_hex: String,
    ml_dsa_pk_hex: Option<String>,
    ed25519_pk_hex: Option<String>,
}

fn fixtures() -> Fixtures {
    serde_json::from_str(include_str!("fixtures/encryption-formats.json")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// Every copy of `bytes` with one bit of one byte changed.
fn each_byte_changed(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    (0..bytes.len()).map(|i| {
        let mut changed = bytes.to_vec();
        changed[i] ^= 1;
        changed
    })
}

fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn open_stream(
    key: &[u8; 32],
    aad: &[u8],
    header: &[u8],
    segments: &[Vec<u8>],
    policy: FormatPolicy,
) -> Result<Vec<u8>, AeadError> {
    let mut decryptor = StreamDecryptor::new_with_policy(key, aad, header, policy)?;
    let mut plaintext = Vec::new();
    if let Some((last, others)) = segments.split_last() {
        for segment in others {
            plaintext.extend_from_slice(&decryptor.open_next(segment, false)?);
        }
        plaintext.extend_from_slice(&decryptor.open_next(last, true)?);
    }
    Ok(plaintext)
}

#[test]
fn stream_vectors_open_and_changes_are_refused() {
    let f = fixtures();
    assert!(!f.stream.is_empty() && !f.stream_must_refuse.is_empty());
    for v in &f.stream {
        let (key, aad, header) = (unhex32(&v.key_hex), unhex(&v.aad_hex), unhex(&v.header_hex));
        let segments: Vec<Vec<u8>> = v.segments_hex.iter().map(|s| unhex(s)).collect();
        let expected = unhex(v.plaintext_hex.as_ref().unwrap());
        let allow = FormatPolicy::AllowV1;

        assert_eq!(header[0], v.version, "{}", v.name);
        assert_eq!(open_stream(&key, &aad, &header, &segments, allow).unwrap(), expected);
        let by_default = open_stream(&key, &aad, &header, &segments, FormatPolicy::default());
        if v.version == 1 {
            assert!(matches!(by_default, Err(AeadError::LegacyFormatRejected)), "{}", v.name);
        } else {
            assert_eq!(by_default.unwrap(), expected, "{}", v.name);
        }

        for bad in each_byte_changed(&header) {
            assert!(open_stream(&key, &aad, &bad, &segments, allow).is_err(), "{}", v.name);
        }
        for bad in each_byte_changed(&key) {
            let bad = bad.try_into().unwrap();
            assert!(open_stream(&bad, &aad, &header, &segments, allow).is_err(), "{}", v.name);
        }
        for bad in each_byte_changed(&aad) {
            assert!(open_stream(&key, &bad, &header, &segments, allow).is_err(), "{}", v.name);
        }
        for i in 0..segments.len() {
            for bad in each_byte_changed(&segments[i]) {
                let mut changed = segments.clone();
                changed[i] = bad;
                assert!(open_stream(&key, &aad, &header, &changed, allow).is_err(), "{}", v.name);
            }
        }
        // Cut short after any earlier segment, the new last one is not final.
        for n in 1..segments.len() {
            assert!(open_stream(&key, &aad, &header, &segments[..n], allow).is_err());
        }
    }
    for v in &f.stream_must_refuse {
        let segments: Vec<Vec<u8>> = v.segments_hex.iter().map(|s| unhex(s)).collect();
        let (key, aad, header) = (unhex32(&v.key_hex), unhex(&v.aad_hex), unhex(&v.header_hex));
        let opened = open_stream(&key, &aad, &header, &segments, FormatPolicy::AllowV1);
        assert!(matches!(opened, Err(AeadError::DecryptionFailed(_))), "{}", v.name);
    }
}

fn open_wrap(kek: &[u8; 32], context: &[u8], record: &[u8]) -> Result<Vec<u8>, AeadError> {
    let wrapped = WrappedKey::from_bytes(record)?;
    unwrap_key_with_policy(kek, &wrapped, context, FormatPolicy::AllowV1).map(|key| key.to_vec())
}

#[test]
fn key_wrap_vectors_open_and_changes_are_refused() {
    let f = fixtures();
    assert!(!f.key_wrap.is_empty() && !f.key_wrap_must_refuse.is_empty());
    for v in &f.key_wrap {
        let (kek, context, record) =
            (unhex32(&v.kek_hex), unhex(&v.context_hex), unhex(&v.record_hex));
        let expected = unhex(v.key_hex.as_ref().unwrap());

        assert_eq!(record[0], v.version, "{}", v.name);
        assert_eq!(open_wrap(&kek, &context, &record).unwrap(), expected, "{}", v.name);
        let wrapped = WrappedKey::from_bytes(&record).unwrap();
        let by_default = unwrap_key(&kek, &wrapped, &context);
        if v.version == 1 {
            assert!(matches!(by_default, Err(AeadError::LegacyFormatRejected)), "{}", v.name);
        } else {
            assert_eq!(by_default.unwrap().as_slice(), expected, "{}", v.name);
        }

        for bad in each_byte_changed(&record) {
            assert!(open_wrap(&kek, &context, &bad).is_err(), "{}", v.name);
        }
        for bad in each_byte_changed(&kek) {
            let bad = bad.try_into().unwrap();
            assert!(open_wrap(&bad, &context, &record).is_err(), "{}", v.name);
        }
        for bad in each_byte_changed(&context) {
            assert!(open_wrap(&kek, &bad, &record).is_err(), "{}", v.name);
        }
        for n in 0..record.len() {
            assert!(open_wrap(&kek, &context, &record[..n]).is_err(), "{}", v.name);
        }
    }
    for v in &f.key_wrap_must_refuse {
        let opened = open_wrap(&unhex32(&v.kek_hex), &unhex(&v.context_hex), &unhex(&v.record_hex));
        assert!(matches!(opened, Err(AeadError::DecryptionFailed(_))), "{}", v.name);
    }
}

fn kem_secret_key(dk_hex: &str, x25519_sk_hex: &str) -> HybridKemSecretKey {
    let dk = unhex(dk_hex);
    // Parameter set and position of the encapsulation key inside the decapsulation key.
    let (level, ek) = match dk.len() {
        1632 => (MlKemSecurityLevel::MlKem512, 768..1568),
        2400 => (MlKemSecurityLevel::MlKem768, 1152..2336),
        _ => (MlKemSecurityLevel::MlKem1024, 1536..3104),
    };
    let seed = unhex32(x25519_sk_hex);
    HybridKemSecretKey::from_serialized(level, &dk, &dk[ek], &seed).unwrap()
}

/// `None` if the record is refused, otherwise the derived secret.
fn open_kem(sk: &HybridKemSecretKey, context: Option<&[u8]>, record: &[u8]) -> Option<Vec<u8>> {
    let encapsulated = EncapsulatedKey::from_wire(record).ok()?;
    let secret = match context {
        Some(context) => decapsulate_with_context(sk, &encapsulated, context),
        None => decapsulate(sk, &encapsulated),
    };
    secret.ok().map(|s| s.expose_secret().to_vec())
}

#[test]
fn hybrid_kem_vectors_open_and_changes_never_give_the_secret() {
    const HEADER_LEN: usize = 5;
    let f = fixtures();
    assert!(!f.hybrid_kem.is_empty() && !f.hybrid_kem_must_refuse.is_empty());
    for v in &f.hybrid_kem {
        let sk = kem_secret_key(&v.ml_kem_dk_hex, &v.x25519_sk_hex);
        let context = v.context_hex.as_ref().map(|c| unhex(c));
        let (context, record) = (context.as_deref(), unhex(&v.record_hex));
        let expected = unhex(v.shared_secret_hex.as_ref().unwrap());

        assert_eq!(open_kem(&sk, context, &record).unwrap(), expected, "{}", v.name);

        for (i, bad) in each_byte_changed(&record).enumerate() {
            let opened = open_kem(&sk, context, &bad);
            if i < HEADER_LEN {
                assert!(opened.is_none(), "{}: header byte {i}", v.name);
            } else {
                // The KEM has no tag: a changed body gives an unrelated secret.
                assert_ne!(opened.unwrap(), expected, "{}: byte {i}", v.name);
            }
        }
        assert_ne!(open_kem(&sk, Some(b"other"), &record).unwrap(), expected, "{}", v.name);
        if context.is_some() {
            assert_ne!(open_kem(&sk, None, &record).unwrap(), expected, "{}", v.name);
        }
        assert!(open_kem(&sk, Some(b""), &record).is_none(), "{}", v.name);
        assert!(open_kem(&sk, context, &record[..record.len() - 1]).is_none(), "{}", v.name);
        assert!(open_kem(&sk, context, &[&record[..], &[0]].concat()).is_none(), "{}", v.name);
    }
    for v in &f.hybrid_kem_must_refuse {
        let context = v.context_hex.as_ref().map(|c| unhex(c));
        let sk = kem_secret_key(&v.ml_kem_dk_hex, &v.x25519_sk_hex);
        let opened = open_kem(&sk, context.as_deref(), &unhex(&v.record_hex));
        assert!(opened.is_none(), "{}", v.name);
    }
}

/// The API takes only `'static` labels, so those of the vectors are listed here.
const INFO_LABELS: [&[u8]; 3] = [b"example/v1/record-encryption", b"other", b""];

/// Panics on an unlisted label, so that it cannot pass for a refused record.
fn info_label(info: &[u8]) -> &'static [u8] {
    INFO_LABELS.into_iter().find(|label| *label == info).unwrap()
}

/// `info` of `None` is the default one. `None` if the record is refused.
fn open_ciphertext(
    sk: &HybridKemSecretKey,
    info: Option<&[u8]>,
    aad: &[u8],
    record: &[u8],
) -> Option<Vec<u8>> {
    let context = match info {
        Some(info) => HybridEncryptionContext::with_explicit_info(info_label(info), aad.to_vec()),
        None => HybridEncryptionContext::with_aad(aad.to_vec()),
    };
    let ciphertext = HybridCiphertext::from_wire(record).ok()?;
    decrypt_hybrid(sk, &ciphertext, Some(&context)).ok().map(|p| p.to_vec())
}

#[test]
fn hybrid_ciphertext_vectors_open_and_changes_are_refused() {
    let f = fixtures();
    assert!(!f.hybrid_ciphertext.is_empty() && !f.hybrid_ciphertext_must_refuse.is_empty());
    for v in &f.hybrid_ciphertext {
        let sk = kem_secret_key(&v.ml_kem_dk_hex, &v.x25519_sk_hex);
        let info = v.info_hex.as_ref().map(|i| unhex(i));
        let (info, aad, record) = (info.as_deref(), unhex(&v.aad_hex), unhex(&v.record_hex));
        let expected = unhex(v.plaintext_hex.as_ref().unwrap());

        assert_eq!(open_ciphertext(&sk, info, &aad, &record).unwrap(), expected, "{}", v.name);
        if info.is_none() && aad.is_empty() {
            let ciphertext = HybridCiphertext::from_wire(&record).unwrap();
            assert_eq!(decrypt_hybrid(&sk, &ciphertext, None).unwrap().to_vec(), expected);
        }

        for (i, bad) in each_byte_changed(&record).enumerate() {
            assert!(open_ciphertext(&sk, info, &aad, &bad).is_none(), "{}: byte {i}", v.name);
        }
        for bad in each_byte_changed(&aad) {
            assert!(open_ciphertext(&sk, info, &bad, &record).is_none(), "{}", v.name);
        }
        assert!(open_ciphertext(&sk, info, b"other", &record).is_none(), "{}", v.name);
        assert!(open_ciphertext(&sk, Some(b"other"), &aad, &record).is_none(), "{}", v.name);
        if info != Some(b"") {
            assert!(open_ciphertext(&sk, Some(b""), &aad, &record).is_none(), "{}", v.name);
        }
        if info.is_some() {
            assert!(open_ciphertext(&sk, None, &aad, &record).is_none(), "{}", v.name);
        }
        for n in 0..record.len() {
            assert!(open_ciphertext(&sk, info, &aad, &record[..n]).is_none(), "{}", v.name);
        }
    }
    for v in &f.hybrid_ciphertext_must_refuse {
        let sk = kem_secret_key(&v.ml_kem_dk_hex, &v.x25519_sk_hex);
        let info = v.info_hex.as_ref().map(|i| unhex(i));
        let opened =
            open_ciphertext(&sk, info.as_deref(), &unhex(&v.aad_hex), &unhex(&v.record_hex));
        assert!(opened.is_none(), "{}", v.name);
    }
}

const MODES: [&str; 3] = ["plain", "context", "prehashed"];

fn signature_is_valid(
    mode: &str,
    public_key: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
    signature: &[u8],
) -> bool {
    let Ok(pk) = HybridSigPublicKey::from_wire(public_key) else { return false };
    let Ok(signature) = HybridSignature::from_wire(signature) else { return false };
    let context = context.unwrap_or_default();
    let result = match mode {
        "plain" => verify(&pk, message, &signature),
        "context" => verify_with_context(&pk, message, &signature, context),
        _ => verify_prehashed(&pk, &Sha512::digest(message), &signature, context),
    };
    matches!(result, Ok(true))
}

#[test]
fn hybrid_signature_vectors_verify_and_changes_are_refused() {
    const HEADER_LEN: usize = 5;
    const ED25519_PK_LEN: usize = 32;
    const ED25519_SIG_LEN: usize = 64;
    const SAMPLE_STEP: usize = 61;
    let f = fixtures();
    assert!(!f.hybrid_signature.is_empty() && !f.hybrid_signature_must_refuse.is_empty());
    for v in &f.hybrid_signature {
        assert!(MODES.contains(&v.mode.as_str()), "{}", v.name);
        let (pk, message) = (unhex(&v.public_key_hex), unhex(&v.message_hex));
        let context = v.context_hex.as_ref().map(|c| unhex(c));
        let (context, signature) = (context.as_deref(), unhex(&v.signature_hex));
        let valid = |pk: &[u8], message: &[u8], context: Option<&[u8]>, signature: &[u8]| {
            signature_is_valid(&v.mode, pk, message, context, signature)
        };

        assert!(valid(&pk, &message, context, &signature), "{}", v.name);

        for (record, ed25519_len, is_key) in
            [(&pk, ED25519_PK_LEN, true), (&signature, ED25519_SIG_LEN, false)]
        {
            let ed25519_start = record.len().checked_sub(ed25519_len).unwrap();
            for (i, bad) in each_byte_changed(record).enumerate() {
                if i >= HEADER_LEN && i < ed25519_start && i % SAMPLE_STEP != 0 {
                    continue;
                }
                let accepted = if is_key {
                    valid(&bad, &message, context, &signature)
                } else {
                    valid(&pk, &message, context, &bad)
                };
                assert!(!accepted, "{}: key {is_key}, byte {i}", v.name);
            }
        }
        for bad in each_byte_changed(&message) {
            assert!(!valid(&pk, &bad, context, &signature), "{}", v.name);
        }
        for bad in each_byte_changed(context.unwrap_or_default()) {
            assert!(!valid(&pk, &message, Some(&bad), &signature), "{}", v.name);
        }
        for other in MODES.into_iter().filter(|m| *m != v.mode) {
            let context = context.or(Some(b"example/v1/release"));
            assert!(!signature_is_valid(other, &pk, &message, context, &signature), "{}", v.name);
        }
    }
    for v in &f.hybrid_signature_must_refuse {
        assert!(MODES.contains(&v.mode.as_str()), "{}", v.name);
        let context = v.context_hex.as_ref().map(|c| unhex(c));
        let accepted = signature_is_valid(
            &v.mode,
            &unhex(&v.public_key_hex),
            &unhex(&v.message_hex),
            context.as_deref(),
            &unhex(&v.signature_hex),
        );
        assert!(!accepted, "{}", v.name);
    }
}

fn ml_dsa_parameter_set(name: &str) -> MlDsaParameterSet {
    [MlDsaParameterSet::MlDsa44, MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87]
        .into_iter()
        .find(|set| set.name() == name)
        .unwrap()
}

#[test]
fn hybrid_signing_key_seeds_give_the_same_public_keys() {
    let f = fixtures();
    assert_eq!(f.hybrid_signing_key_seed.len(), 3, "one vector per parameter set");
    for v in &f.hybrid_signing_key_seed {
        let (seed, set) = (unhex32(&v.seed_hex), ml_dsa_parameter_set(&v.parameter_set));
        let (pk, sk) = generate_keypair_from_seed(&seed, set).unwrap();
        let ml_dsa_pk = unhex(v.ml_dsa_pk_hex.as_ref().unwrap());
        let ed25519_pk = unhex(v.ed25519_pk_hex.as_ref().unwrap());

        assert_eq!(pk.ml_dsa_pk(), ml_dsa_pk, "{}", v.name);
        assert_eq!(pk.ed25519_pk(), ed25519_pk, "{}", v.name);

        // A signature by the rebuilt keys verifies under the stored public keys.
        let stored = HybridSigPublicKey::new(set, ml_dsa_pk, ed25519_pk).unwrap();
        let signature = sign(&sk, b"example message").unwrap();
        assert!(verify(&stored, b"example message", &signature).unwrap(), "{}", v.name);

        let (other, _) = generate_keypair_from_seed(&seed.map(|b| b ^ 1), set).unwrap();
        assert_ne!(other.ml_dsa_pk(), pk.ml_dsa_pk(), "{}", v.name);
        assert_ne!(other.ed25519_pk(), pk.ed25519_pk(), "{}", v.name);
    }
    assert!(!f.hybrid_signing_key_seed_must_refuse.is_empty());
    for v in &f.hybrid_signing_key_seed_must_refuse {
        let set = ml_dsa_parameter_set(&v.parameter_set);
        assert!(generate_keypair_from_seed(&unhex32(&v.seed_hex), set).is_err(), "{}", v.name);
    }
}
