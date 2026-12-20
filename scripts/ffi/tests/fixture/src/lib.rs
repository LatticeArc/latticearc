//! Synthetic crate for the ffi_cleanup tests. Not a library to use: each item exists to give the generated bindings one
//! shape the engine has to recognise (a secret argument, a secret return, a record with secret and public fields, a public
//! function, a function with one secret and one public byte argument).

use std::sync::Arc;

uniffi::setup_scaffolding!();

/// A secret held in Rust memory.
#[derive(uniffi::Object)]
pub struct Secret {
    bytes: Vec<u8>,
}

#[uniffi::export]
impl Secret {
    /// Takes secret bytes from the caller.
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self { bytes })
    }

    /// Hands the secret bytes back.
    pub fn reveal(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Number of bytes held.
    pub fn size(&self) -> u32 {
        u32::try_from(self.bytes.len()).unwrap_or(u32::MAX)
    }
}

/// A record with one secret and one public byte field.
#[derive(uniffi::Record)]
pub struct KeyParts {
    pub label: String,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

/// Splits a secret into parts.
#[uniffi::export]
pub fn split(secret: &Secret) -> KeyParts {
    KeyParts { label: String::from("fixture"), public_key: vec![1, 2, 3], secret_key: secret.bytes.clone() }
}

/// Joins parts back into a secret.
#[uniffi::export]
pub fn join(parts: KeyParts) -> Arc<Secret> {
    Arc::new(Secret { bytes: parts.secret_key })
}

/// A public transformation of public bytes.
#[uniffi::export]
pub fn checksum(data: Vec<u8>) -> Vec<u8> {
    vec![data.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))]
}

/// Mixes a public message with secret key bytes (one secret and one public byte argument).
#[uniffi::export]
pub fn seal(key: Vec<u8>, message: Vec<u8>) -> Vec<u8> {
    let tag = key.iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
    message.iter().map(|b| b ^ tag).collect()
}
