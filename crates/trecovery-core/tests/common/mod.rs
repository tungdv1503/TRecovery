//! Shared test fixture helpers for creating raw disk images and computing SHA-256 hashes.

#[allow(dead_code)]
pub mod apfs_fixture;

use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Creates a unique temporary directory under `std::env::temp_dir()` for a test.
pub fn unique_temp_dir(prefix: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trecovery_test_{prefix}_{pid}_{n}"));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Writes `bytes` to a raw `.img` file inside `dir` and returns its path.
pub fn write_disk_image(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    let mut f = std::fs::File::create(&path).expect("create disk image");
    f.write_all(bytes).expect("write disk image");
    f.sync_all().expect("sync disk image");
    path
}

/// Loads a zstd-compressed golden disk image into a temporary `.img` file.
#[allow(dead_code)]
pub fn decompress_golden_image(zst_bytes: &[u8], dir: &Path, name: &str) -> PathBuf {
    let raw = zstd::decode_all(zst_bytes).expect("decompress golden image");
    write_disk_image(dir, name, &raw)
}

/// Computes lowercase hex SHA-256 digest of a byte slice.
#[allow(dead_code)]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
