//! Deterministic in-memory test files for the full-mesh example.

use rand_chacha::rand_core::Rng;

/// Number of files transferred in each direction.
pub const FILE_COUNT: usize = 50;
/// Size of every transferred file in bytes.
pub const FILE_SIZE: usize = 100_000;

/// Generates the deterministic contents of file `index` sent by `sender`.
pub fn generate_file(sender: &str, index: usize) -> Result<Vec<u8>, String> {
    if index >= FILE_COUNT {
        return Err(format!("file index {index} is out of range"));
    }
    let label = format!("file:{sender}:{index}");
    let mut rng = crate::rng::make_rng("file-bytes", label.as_bytes());
    let mut out = vec![0u8; FILE_SIZE];
    rng.fill_bytes(&mut out);
    Ok(out)
}

/// Total number of verified payload bytes after all files were checked.
pub fn total_verified_bytes() -> Result<usize, String> {
    FILE_COUNT
        .checked_mul(FILE_SIZE)
        .ok_or_else(|| "verified byte count overflow".to_string())
}
