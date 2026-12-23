//! ChaCha20-Poly1305 packet cipher for the `EncWis` contract.

use crate::algorithms::KeyMaterial;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use sha2::{Digest, Sha256};
use wis::{EncWis, StatusDecrypt};

/// ChaCha20-Poly1305 authenticated cipher using derived 96-bit nonces.
pub struct ChaChaCipher {
    cipher: ChaCha20Poly1305,
}

impl EncWis<KeyMaterial> for ChaChaCipher {
    fn new(key: &[u8], _handshake: Option<&KeyMaterial>) -> Result<Self, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| "ChaCha20-Poly1305 requires a 32-byte key".to_string())?;
        Ok(Self { cipher })
    }

    fn encrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<(), String> {
        if auth_tag.len() != 16 {
            return Err("ChaCha20-Poly1305 tag must be 16 bytes".to_string());
        }
        let aead_nonce = derive_nonce(nonce, nonce_countr)?;
        let tag = self
            .cipher
            .encrypt_inout_detached(&aead_nonce, non_enc_head, enc_payload.into())
            .map_err(|_| "ChaCha20-Poly1305 encryption failed".to_string())?;
        auth_tag.copy_from_slice(tag.as_slice());
        Ok(())
    }

    fn decrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<StatusDecrypt, String> {
        let aead_nonce = derive_nonce(nonce, nonce_countr)?;
        let tag = match Tag::try_from(&*auth_tag) {
            Ok(tag) => tag,
            Err(_) => return Ok(StatusDecrypt::PackageDamaged),
        };
        match self.cipher.decrypt_inout_detached(
            &aead_nonce,
            non_enc_head,
            enc_payload.into(),
            &tag,
        ) {
            Ok(()) => Ok(StatusDecrypt::DecodedCorrectly),
            Err(_) => Ok(StatusDecrypt::PackageDamaged),
        }
    }
}

fn derive_nonce(nonce: Option<&[u8]>, counter: &u64) -> Result<Nonce, String> {
    let mut hasher = Sha256::new();
    hasher.update(b"wis/full_mesh/v1/aead-nonce");
    hasher.update([if nonce.is_some() { 1 } else { 0 }]);
    if let Some(value) = nonce {
        hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(value);
    }
    hasher.update(counter.to_be_bytes());
    let digest = hasher.finalize();
    let bytes = digest
        .as_slice()
        .get(..12)
        .ok_or_else(|| "AEAD nonce derivation returned a short digest".to_string())?;
    let mut raw = [0u8; 12];
    raw.copy_from_slice(bytes);
    Ok(Nonce::from(raw))
}
