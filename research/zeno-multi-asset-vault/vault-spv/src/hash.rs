use sha2::{Digest, Sha256};

/// Bitcoin's double SHA-256 of one buffer.
pub(crate) fn sha256d(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

/// Double SHA-256 of buffers that are adjacent in the hashed message only,
/// such as a transaction without its marker, flag and witnesses.
pub(crate) fn sha256d_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut engine = Sha256::new();
    for part in parts {
        engine.update(part);
    }
    Sha256::digest(engine.finalize()).into()
}
