//! Signature algorithms supported by protobuf web tokens.
//!
//! The algorithm is never encoded in the token itself. It is determined solely by the key type
//! a [`crate::Signer`] or [`crate::Verifier`] is constructed with. This prevents algorithm
//! confusion attacks (as known from JWT's `alg` header).

#[cfg(feature = "hmac")]
use std::fmt::{self, Debug, Display};

#[cfg(feature = "ed25519")]
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
#[cfg(feature = "hmac")]
use hmac::{Hmac, KeyInit, Mac};
#[cfg(feature = "hmac")]
use sha2::Sha256;

use crate::Error;

/// A key that can produce signatures / MACs over token bytes.
pub trait SigningAlgorithm {
    /// The key type used for verification of signatures produced by this key.
    type Verifier: VerificationAlgorithm;

    /// Signs the given bytes.
    fn sign(&self, data: &[u8]) -> Vec<u8>;

    /// Derives the key used for verification.
    /// For asymmetric algorithms this is the public key, for symmetric algorithms the key itself.
    fn verifier(&self) -> Self::Verifier;
}

/// A key that can verify signatures / MACs over token bytes.
pub trait VerificationAlgorithm {
    /// Verifies `signature` over `data`.
    ///
    /// Returns [`Error::InvalidSignature`] if the signature is malformed (e.g. has the wrong length)
    /// and [`Error::SignatureMismatch`] if it does not match the data.
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error>;
}

#[cfg(feature = "ed25519")]
impl SigningAlgorithm for SigningKey {
    type Verifier = VerifyingKey;

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        ed25519_dalek::Signer::sign(self, data).to_bytes().to_vec()
    }

    fn verifier(&self) -> Self::Verifier {
        self.verifying_key()
    }
}

#[cfg(feature = "ed25519")]
impl VerificationAlgorithm for VerifyingKey {
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        let signature = Signature::from_slice(signature).map_err(|_| Error::InvalidSignature)?;
        ed25519_dalek::Verifier::verify(self, data, &signature)
            .map_err(|_| Error::SignatureMismatch)
    }
}

#[cfg(feature = "hmac")]
/// Symmetric HMAC-SHA256 key.
///
/// The same key is used for signing and verifying, so every party able to verify tokens
/// is also able to create them. Only use this if all verifying parties are trusted.
///
/// With a uniformly random key of at least 32 bytes, HMAC-SHA256 retains ~128 bit
/// security against quantum adversaries (Grover's algorithm), i.e. it is considered
/// post-quantum secure, unlike Ed25519.
#[derive(Clone)]
pub struct HmacSha256Key {
    mac: Hmac<Sha256>,
}

#[cfg(feature = "hmac")]
/// Length of an HMAC-SHA256 tag in bytes.
const HMAC_SHA256_TAG_LEN: usize = 32;

#[cfg(feature = "hmac")]
impl HmacSha256Key {
    /// Minimum accepted key length in bytes.
    pub const MIN_KEY_LEN: usize = 32;

    /// Creates a new key from raw bytes. The bytes should come from a cryptographically
    /// secure random number generator.
    ///
    /// Returns [`KeyTooShort`] if fewer than [`Self::MIN_KEY_LEN`] bytes are given.
    pub fn new(key: &[u8]) -> Result<Self, KeyTooShort> {
        if key.len() < Self::MIN_KEY_LEN {
            return Err(KeyTooShort {
                actual: key.len(),
                minimum: Self::MIN_KEY_LEN,
            });
        }
        let mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
        Ok(Self { mac })
    }
}

#[cfg(feature = "hmac")]
impl Debug for HmacSha256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha256Key(<redacted>)")
    }
}

#[cfg(feature = "hmac")]
impl SigningAlgorithm for HmacSha256Key {
    type Verifier = HmacSha256Key;

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.mac
            .clone()
            .chain_update(data)
            .finalize()
            .into_bytes()
            .to_vec()
    }

    fn verifier(&self) -> Self::Verifier {
        self.clone()
    }
}

#[cfg(feature = "hmac")]
impl VerificationAlgorithm for HmacSha256Key {
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        if signature.len() != HMAC_SHA256_TAG_LEN {
            return Err(Error::InvalidSignature);
        }
        // `verify_slice` compares in constant time.
        self.mac
            .clone()
            .chain_update(data)
            .verify_slice(signature)
            .map_err(|_| Error::SignatureMismatch)
    }
}

#[cfg(feature = "hmac")]
/// Error returned when constructing a symmetric key from too few bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyTooShort {
    pub actual: usize,
    pub minimum: usize,
}

#[cfg(feature = "hmac")]
impl Display for KeyTooShort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Key is too short: got {} bytes, need at least {}",
            self.actual, self.minimum
        )
    }
}

#[cfg(feature = "hmac")]
impl std::error::Error for KeyTooShort {}
