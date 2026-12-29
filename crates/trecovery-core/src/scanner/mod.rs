//! Pluggable `ScanEngine` trait, Quick Scan dispatcher, and Deep Scan (File Carving) engine.

pub mod carver;

pub use carver::DeepCarveEngine;

use crate::diagnostics::FilesystemType;
use crate::error::{RecoveryError, Result};
use crate::fs::apfs::container::read_bootstrap_nxsb;
use crate::fs::apfs::scan_apfs_volume;
use crate::fs::exfat::scan_exfat;
use crate::fs::fat32::scan_fat32;
use crate::fs::ntfs::scan_ntfs;
use crate::fs::types::{ScanOutput, ScanProgress};
use crate::io::VolumeReader;
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// Scan execution mode selectable from CLI and Desktop UI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanMode {
    #[default]
    QuickScan,
    DeepCarve,
}

/// Optional scan parameters (e.g. target APFS volume index inside a multi-volume container).
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOptions {
    pub apfs_volume_index: Option<u32>,
}

/// Pluggable scan engine contract implemented by Quick Scan and Deep Carving scanners.
pub trait ScanEngine: Send + Sync {
    fn mode(&self) -> ScanMode;
    fn scan(
        &self,
        reader: Arc<dyn VolumeReader>,
        cancel: Arc<AtomicBool>,
        on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
    ) -> Result<ScanOutput>;
}

/// Runs either Quick Scan or Deep Scan using default `ScanOptions` (backward-compatible).
pub fn run_scan(
    mode: ScanMode,
    reader: Arc<dyn VolumeReader>,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    run_scan_with_options(mode, reader, ScanOptions::default(), cancel, on_progress)
}

/// Runs Quick Scan or Deep Scan with explicit `ScanOptions` (e.g. `apfs_volume_index`).
pub fn run_scan_with_options(
    mode: ScanMode,
    reader: Arc<dyn VolumeReader>,
    options: ScanOptions,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    match mode {
        ScanMode::QuickScan => {
            QuickScanDispatcher.scan_with_options(reader, options, cancel, on_progress)
        }
        ScanMode::DeepCarve => {
            DeepCarveEngine.scan_with_options(reader, options, cancel, on_progress)
        }
    }
}

/// Sniffs block 0 of `reader` to detect the active filesystem cleanly (including full-block
/// Fletcher-64 validation for APFS `NXSB` containers).
pub fn detect_filesystem(reader: &dyn VolumeReader) -> Result<FilesystemType> {
    let mut boot = [0u8; 512];
    reader.read_exact_at(0, &mut boot)?;

    if &boot[3..11] == b"-FVE-FS-" {
        return Err(RecoveryError::BitLockerLocked);
    }
    if &boot[3..11] == b"NTFS    " {
        return Ok(FilesystemType::Ntfs);
    }
    if &boot[3..11] == b"EXFAT   " {
        return Ok(FilesystemType::ExFat);
    }
    // APFS Container Superblock magic "NXSB" at byte offset 32..36 -> validate full block Fletcher-64!
    if &boot[32..36] == b"NXSB" && read_bootstrap_nxsb(reader).is_ok() {
        return Ok(FilesystemType::Apfs);
    }
    if boot[510] == 0x55 && boot[511] == 0xAA {
        let root_entries = u16::from_le_bytes([boot[17], boot[18]]);
        let fat16_secs = u16::from_le_bytes([boot[22], boot[23]]);
        let fat32_secs = u32::from_le_bytes(boot[36..40].try_into().unwrap());
        if root_entries == 0 && fat16_secs == 0 && fat32_secs > 0 {
            return Ok(FilesystemType::Fat32);
        }
    }

    Err(RecoveryError::UnsupportedFilesystem(
        "Unrecognized boot sector (expected NTFS, FAT32, exFAT, or APFS)".into(),
    ))
}

/// Default Quick Scan dispatcher routing to NTFS, FAT32, exFAT, or APFS parsers.
pub struct QuickScanDispatcher;

impl QuickScanDispatcher {
    pub fn scan_with_options(
        &self,
        reader: Arc<dyn VolumeReader>,
        options: ScanOptions,
        cancel: Arc<AtomicBool>,
        on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
    ) -> Result<ScanOutput> {
        match detect_filesystem(reader.as_ref())? {
            FilesystemType::Ntfs => scan_ntfs(reader, cancel, on_progress),
            FilesystemType::Fat32 => scan_fat32(reader, cancel, on_progress),
            FilesystemType::ExFat => scan_exfat(reader, cancel, on_progress),
            FilesystemType::Apfs => {
                scan_apfs_volume(reader, options.apfs_volume_index.unwrap_or(0), cancel, on_progress)
            }
            FilesystemType::ApfsEncrypted => Err(RecoveryError::ApfsEncrypted),
            FilesystemType::BitLockerLocked => Err(RecoveryError::BitLockerLocked),
            FilesystemType::Unknown => Err(RecoveryError::UnsupportedFilesystem(
                "Unknown filesystem".into(),
            )),
        }
    }
}

impl ScanEngine for QuickScanDispatcher {
    fn mode(&self) -> ScanMode {
        ScanMode::QuickScan
    }

    fn scan(
        &self,
        reader: Arc<dyn VolumeReader>,
        cancel: Arc<AtomicBool>,
        on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
    ) -> Result<ScanOutput> {
        self.scan_with_options(reader, ScanOptions::default(), cancel, on_progress)
    }
}
