//! `Secret`: AES-128-GCM, wire format = IV(12) || ciphertext || tag(16).

use aes_gcm::aead::{generic_array::GenericArray, Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use uuid::Uuid;

pub const SECRET_SIZE: usize = 16;
pub const IV_SIZE: usize = 12;

#[derive(Debug)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "decryption failed")
    }
}

impl std::error::Error for CryptoError {}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// All 128 bits random (unlike a v4 UUID).
pub fn random_uuid() -> Uuid {
    Uuid::from_bytes(random_bytes::<16>())
}

#[derive(Clone, PartialEq, Eq)]
pub struct Secret([u8; SECRET_SIZE]);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(..)")
    }
}

impl Secret {
    pub fn generate() -> Self {
        Self(random_bytes())
    }

    pub fn from_bytes(b: [u8; SECRET_SIZE]) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_SIZE] {
        &self.0
    }

    fn cipher(&self) -> Aes128Gcm {
        Aes128Gcm::new(GenericArray::from_slice(&self.0))
    }

    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        let iv: [u8; IV_SIZE] = random_bytes();
        let enc = self
            .cipher()
            .encrypt(GenericArray::from_slice(&iv), data)
            .expect("AES-GCM encryption of an in-memory buffer cannot fail");
        let mut out = Vec::with_capacity(IV_SIZE + enc.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&enc);
        out
    }

    pub fn decrypt(&self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() < IV_SIZE {
            return Err(CryptoError);
        }
        let (iv, data) = payload.split_at(IV_SIZE);
        self.cipher()
            .decrypt(GenericArray::from_slice(iv), data)
            .map_err(|_| CryptoError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let s = Secret::generate();
        let enc = s.encrypt(b"hello voice");
        assert_eq!(s.decrypt(&enc).unwrap(), b"hello voice");
        let mut bad = enc.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(s.decrypt(&bad).is_err());
        assert!(Secret::generate().decrypt(&enc).is_err());
    }
}
