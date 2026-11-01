use crate::Usd;

pub fn i128_to_le16(v: Usd) -> [u8; 16] {
    v.to_le_bytes()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}
