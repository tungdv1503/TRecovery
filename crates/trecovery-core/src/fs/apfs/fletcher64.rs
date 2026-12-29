//! Apple APFS Fletcher-64 block checksum computation and verification.

/// Computes the APFS 64-bit Fletcher checksum over `block[8..]` (little-endian 32-bit words).
/// Returns `None` if `block.len() < 12` or `block.len() % 4 != 0`.
pub fn compute_fletcher64(block: &[u8]) -> Option<u64> {
    if block.len() < 12 || !block.len().is_multiple_of(4) {
        return None;
    }
    const MODULUS: u64 = 0xFFFF_FFFF;
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;

    for chunk in block[8..].as_chunks::<4>().0 {
        let word = u32::from_le_bytes(*chunk) as u64;
        sum1 = (sum1 + word) % MODULUS;
        sum2 = (sum2 + sum1) % MODULUS;
    }

    let check1 = MODULUS - ((sum1 + sum2) % MODULUS);
    let check2 = MODULUS - ((sum1 + check1) % MODULUS);
    Some((check2 << 32) | check1)
}

/// Verifies that `block[0..8]` matches the computed APFS Fletcher-64 checksum of `block[8..]`.
pub fn verify_block_checksum(block: &[u8]) -> bool {
    let Some(expected) = compute_fletcher64(block) else {
        return false;
    };
    let stored = u64::from_le_bytes(block[0..8].try_into().unwrap());
    stored == expected
}

/// Stamps the computed APFS Fletcher-64 checksum into `block[0..8]` (used in tests/fixtures).
pub fn stamp_fletcher64(block: &mut [u8]) {
    let cksum = compute_fletcher64(block).expect("valid APFS block length for Fletcher-64");
    block[0..8].copy_from_slice(&cksum.to_le_bytes());
}
