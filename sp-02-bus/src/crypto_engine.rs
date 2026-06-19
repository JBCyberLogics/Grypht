use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use p256::ecdsa::{signature::Signer, signature::Verifier, SigningKey, VerifyingKey};
use p256::elliptic_curve::rand_core::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

use crate::config::BusConfig;
use crate::error::BusError;

pub struct CryptoEngine {
    session_key: [u8; 32],
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl CryptoEngine {
    pub fn new(config: &BusConfig) -> Result<Self, BusError> {
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = *signing_key.verifying_key();
        Ok(CryptoEngine {
            session_key: config.session_key,
            signing_key,
            verifying_key,
        })
    }

    pub fn encrypt_message(
        &self,
        data: &[u8],
        _recipient_public: &[u8],
    ) -> Result<Vec<u8>, BusError> {
        let key = aes_gcm::aead::generic_array::GenericArray::from_slice(&self.session_key);
        let cipher = Aes256Gcm::new(key);
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, data)
            .map_err(|e| BusError::CryptoError(e.to_string()))?;

        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    pub fn decrypt_message(&self, encrypted: &[u8]) -> Result<Vec<u8>, BusError> {
        if encrypted.len() < 12 {
            return Err(BusError::CryptoError("data too short".into()));
        }

        let (nonce_bytes, ciphertext) = encrypted.split_at(12);
        let key = aes_gcm::aead::generic_array::GenericArray::from_slice(&self.session_key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| BusError::CryptoError(e.to_string()))
    }

    pub fn sign_message(&self, data: &[u8]) -> Result<Vec<u8>, BusError> {
        let signature: p256::ecdsa::Signature = self.signing_key.sign(data);
        Ok(signature.to_der().to_bytes().to_vec())
    }

    pub fn verify_signature(
        &self,
        data: &[u8],
        signature: &[u8],
        sender_public: &[u8],
    ) -> Result<bool, BusError> {
        let verifying_key = VerifyingKey::from_sec1_bytes(sender_public)
            .map_err(|e| BusError::CryptoError(format!("invalid public key: {}", e)))?;
        let sig = p256::ecdsa::Signature::from_der(signature)
            .map_err(|e| BusError::CryptoError(format!("invalid signature: {}", e)))?;
        Ok(verifying_key.verify(data, &sig).is_ok())
    }

    pub fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), BusError> {
        let sk = SigningKey::random(&mut OsRng);
        let pk = sk.verifying_key();
        let private = sk.to_bytes().to_vec();
        let public = pk.to_sec1_bytes().to_vec();
        Ok((private, public))
    }

    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.to_sec1_bytes().to_vec()
    }
}

impl Drop for CryptoEngine {
    fn drop(&mut self) {
        self.session_key.zeroize();
    }
}
