//! Algorithm implementations used by the full-mesh endpoint connections.

use crate::rng::{bounded_index, expand_seed, make_rng, seed32};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::Rng;
use sha2::{Digest, Sha256};
use wis::deep::murmur3::murmurhash3_x64_128;
use wis::{
    Crcser, EndCryptStuctor, Noncer, PackScheme, PackTopology, PackType, PackTypeGroup, Randomer,
    Thrasher, TrickyBMaker,
};

/// Symmetric key container passed from the handshake into the connection.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    key: Option<[u8; 32]>,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial(<redacted>)")
    }
}

impl KeyMaterial {
    /// Builds a key container holding a validated 32-byte key.
    pub fn from_key(key: [u8; 32]) -> Self {
        Self { key: Some(key) }
    }
}

impl EndCryptStuctor for KeyMaterial {
    fn get_symmetric_key_byte_vec(&self) -> Box<[u8]> {
        match &self.key {
            Some(key) => key.to_vec().into_boxed_slice(),
            None => Vec::new().into_boxed_slice(),
        }
    }

    fn new() -> Self {
        Self { key: None }
    }

    fn set_symmetric_key_byte_vec(&mut self, data: &[u8]) -> Result<(), String> {
        let key: [u8; 32] = data
            .try_into()
            .map_err(|_| "ChaCha20-Poly1305 requires a 32-byte key".to_string())?;
        self.key = Some(key);
        Ok(())
    }
}

/// ChaCha20-backed deterministic nonce field generator.
pub struct ChaChaNoncer {
    rng: ChaCha20Rng,
}

impl Noncer for ChaChaNoncer {
    fn new(seed: &[u8]) -> Result<Self, String> {
        Ok(Self {
            rng: make_rng("nonce-generator", seed),
        })
    }

    fn set_nonce(&mut self, nonce_gener: &mut [u8]) -> Result<(), String> {
        if nonce_gener.is_empty() {
            return Err("nonce field cannot be empty".to_string());
        }
        self.rng.fill_bytes(nonce_gener);
        Ok(())
    }
}

/// Deterministic user-field content generator.
pub struct UserFieldGen {
    key: [u8; 32],
}

impl Thrasher<()> for UserFieldGen {
    fn new(seed: &[u8]) -> Result<Self, String> {
        Ok(Self {
            key: seed32("user-field-generator", seed),
        })
    }

    fn set_user_field(
        &mut self,
        user_field: &mut [u8],
        counter_of_pack: &u64,
        len_of_pack: &usize,
        counter_field_in_pack: &usize,
        _topoligy: &PackTopology,
        _user_logic_buffer: Option<&mut ()>,
    ) -> Result<(), String> {
        let mut offset = 0usize;
        let mut block = 0u64;
        while offset < user_field.len() {
            let mut hasher = Sha256::new();
            hasher.update(b"wis/full_mesh/v1/user-field");
            hasher.update(self.key);
            hasher.update(counter_of_pack.to_be_bytes());
            hasher.update(
                u64::try_from(*len_of_pack)
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            hasher.update(
                u64::try_from(*counter_field_in_pack)
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            hasher.update(block.to_be_bytes());
            let digest = hasher.finalize();
            let remaining = user_field.len().saturating_sub(offset);
            let take = remaining.min(digest.len());
            match (
                user_field.get_mut(offset..offset.saturating_add(take)),
                digest.as_slice().get(..take),
            ) {
                (Some(dst), Some(src)) => dst.copy_from_slice(src),
                _ => return Err("user-field fill range is invalid".to_string()),
            }
            offset = offset.saturating_add(take);
            block = block.wrapping_add(1);
        }
        Ok(())
    }
}

/// MurmurHash3 x64-128 based header CRC generator.
pub struct MurmurCrc {
    seed: u32,
}

impl Crcser for MurmurCrc {
    fn new(seed: &[u8]) -> Result<Self, String> {
        let derived = seed32("murmur3-crc", seed);
        let bytes: [u8; 4] = derived
            .get(..4)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| "CRC seed derivation failed".to_string())?;
        Ok(Self {
            seed: u32::from_be_bytes(bytes),
        })
    }

    fn gen_crc(&mut self, payload: &[u8], crc_field: &mut [u8]) -> Result<(), String> {
        if crc_field.is_empty() || crc_field.len() > 16 {
            return Err("CRC field length must be in 1..=16 bytes".to_string());
        }
        let words = murmurhash3_x64_128(payload, self.seed);
        let mut bytes = [0u8; 16];
        for (chunk, word) in bytes.chunks_mut(8).zip(words.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        let source = bytes
            .get(..crc_field.len())
            .ok_or_else(|| "CRC source range is invalid".to_string())?;
        crc_field.copy_from_slice(source);
        Ok(())
    }
}

/// ChaCha20-backed deterministic random generator for fake traffic and trimming.
pub struct ChaChaRandomer {
    rng: ChaCha20Rng,
}

impl Randomer for ChaChaRandomer {
    fn new(seed: &[u8]) -> Result<Self, String> {
        Ok(Self {
            rng: make_rng("traffic-randomer", seed),
        })
    }

    fn gen_rand_usize(&mut self) -> usize {
        let value = self.rng.next_u64();
        match usize::try_from(value) {
            Ok(value) => value,
            Err(_) => usize::MAX,
        }
    }

    fn gen_rand_u32(&mut self) -> u32 {
        self.rng.next_u32()
    }
}

/// Deterministic topology-variant selector for the grouped packet scheme.
pub struct TrickySelector {
    key: [u8; 32],
    keys: Vec<u8>,
}

impl TrickyBMaker<()> for TrickySelector {
    fn new(seed: &[u8], pack_sheme: PackScheme) -> Result<Self, String> {
        let mut keys = Vec::new();
        for candidate in 0u8..10 {
            if pack_sheme
                .get_topol(candidate, PackTypeGroup::Any)
                .is_some()
            {
                keys.push(candidate);
            }
        }
        if keys.is_empty() {
            for candidate in 0u8..=u8::MAX {
                if pack_sheme
                    .get_topol(candidate, PackTypeGroup::Any)
                    .is_some()
                {
                    keys.push(candidate);
                }
            }
        }
        if keys.is_empty() {
            return Err("no topology variants are available for tricky-byte selection".to_string());
        }
        Ok(Self {
            key: seed32("tricky-selector", seed),
            keys,
        })
    }

    fn get_tricky_byte(
        &self,
        pack_type: PackType,
        ctr: &u64,
        _user_logic_buffer: Option<&mut ()>,
    ) -> u8 {
        let mut hasher = Sha256::new();
        hasher.update(b"wis/full_mesh/v1/tricky-variant");
        hasher.update(self.key);
        hasher.update([if pack_type.is_data() { 0 } else { 1 }]);
        hasher.update(ctr.to_be_bytes());
        let digest = hasher.finalize();
        let selector = u64::from(digest.first().copied().unwrap_or(0));
        match bounded_index(selector, self.keys.len()) {
            Ok(index) => self.keys.get(index).copied().unwrap_or(0),
            Err(_) => self.keys.first().copied().unwrap_or(0),
        }
    }
}

/// Expands the handshake seed into a fixed-size ML-KEM key seed.
pub fn handshake_seed64(seed: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    expand_seed("handshake-mlkem-seed", seed, &mut out);
    out
}
