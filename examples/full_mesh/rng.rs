//! Deterministic random helpers shared by the full-mesh example.
//!
//! These helpers are suitable for a reproducible demonstration only. A production
//! application must use unpredictable per-process seeds.

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use sha2::{Digest, Sha256};

/// Derives a 32-byte seed from a domain label and caller seed material.
pub fn seed32(domain: &str, seed: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"wis/full_mesh/v1/");
    hasher.update(domain.as_bytes());
    hasher.update([0]);
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Expands arbitrary-length seed material into an output buffer with a domain label.
pub fn expand_seed(domain: &str, seed: &[u8], out: &mut [u8]) {
    let mut offset = 0usize;
    let mut block = 0u64;
    while offset < out.len() {
        let mut hasher = Sha256::new();
        hasher.update(b"wis/full_mesh/v1/expand/");
        hasher.update(domain.as_bytes());
        hasher.update([0]);
        hasher.update(seed);
        hasher.update(block.to_be_bytes());
        let digest = hasher.finalize();
        let remaining = out.len().saturating_sub(offset);
        let take = remaining.min(digest.len());
        if let (Some(dst), Some(src)) = (
            out.get_mut(offset..offset.saturating_add(take)),
            digest.as_slice().get(..take),
        ) {
            dst.copy_from_slice(src);
        }
        offset = offset.saturating_add(take);
        block = block.wrapping_add(1);
    }
}

/// Builds a ChaCha20 random generator from a deterministic domain and seed.
pub fn make_rng(domain: &str, seed: &[u8]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(seed32(domain, seed))
}

/// Maps a random integer uniformly modulo `upper` without unchecked conversions.
pub fn bounded_index(value: u64, upper: usize) -> Result<usize, String> {
    if upper == 0 {
        return Err("cannot choose an index from an empty range".to_string());
    }
    let upper_u64 =
        u64::try_from(upper).map_err(|_| "range upper bound does not fit into u64".to_string())?;
    let remainder = value
        .checked_rem(upper_u64)
        .ok_or_else(|| "range remainder overflow".to_string())?;
    usize::try_from(remainder).map_err(|_| "range remainder does not fit into usize".to_string())
}
