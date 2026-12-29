//! Serializable Windows volume and storage media diagnostic models.

use serde::{Deserialize, Serialize};

/// Detected filesystem type on a mounted volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesystemType {
    Ntfs,
    Fat32,
    ExFat,
    BitLockerLocked,
    Unknown,
}

impl FilesystemType {
    pub fn from_win32_name(name: &str) -> Self {
        match name.trim().to_ascii_uppercase().as_str() {
            "NTFS" => Self::Ntfs,
            "FAT32" => Self::Fat32,
            "EXFAT" => Self::ExFat,
            _ => Self::Unknown,
        }
    }

    pub fn is_supported(self) -> bool {
        matches!(self, Self::Ntfs | Self::Fat32 | Self::ExFat)
    }
}

/// Physical storage media classification derived from Win32 BusType & SeekPenalty queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaType {
    Hdd,
    Ssd,
    UsbFlash,
    UsbExternal,
    SdCard,
    Unknown,
}

/// Complete volume metadata returned by `list_volumes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    /// Canonical lowercase Volume GUID with trailing backslash (`\\?\volume{...}\`).
    pub volume_guid: String,
    /// Raw device path without trailing backslash (`\\?\Volume{...}`) for `CreateFileW`.
    pub device_path: String,
    /// Mounted drive letters or mount paths (e.g. `["C:\\"]`).
    pub mount_points: Vec<String>,
    /// User-visible volume label.
    pub label: String,
    pub filesystem: FilesystemType,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub sector_size: u32,
    pub media_type: MediaType,
    /// True when SSD/NVMe seek-penalty or TRIM descriptor indicates TRIM is likely active.
    pub trim_likely: bool,
}
