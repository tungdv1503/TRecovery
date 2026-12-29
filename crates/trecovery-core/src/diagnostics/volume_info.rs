//! Serializable Windows volume and storage media diagnostic models.

use serde::{Deserialize, Serialize};

/// Detected filesystem type on a mounted volume or unmounted GPT partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesystemType {
    Ntfs,
    Fat32,
    ExFat,
    Apfs,
    ApfsEncrypted,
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
        matches!(self, Self::Ntfs | Self::Fat32 | Self::ExFat | Self::Apfs)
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
    /// Canonical lowercase Volume GUID (`\\?\volume{...}\`) for mounted volumes, or unique
    /// synthetic identifier (`rawdisk://disk{N}/part{P}/vol{V}`) for unmounted GPT APFS volumes.
    pub volume_guid: String,
    /// Raw device path without trailing backslash (`\\?\Volume{...}` or `\\.\PhysicalDriveN`).
    pub device_path: String,
    /// Mounted drive letters or mount paths (e.g. `["C:\\"]`; empty for unmounted APFS).
    pub mount_points: Vec<String>,
    /// User-visible volume label.
    pub label: String,
    pub filesystem: FilesystemType,
    pub total_bytes: u64,
    /// Free space when known (`None` for unmounted APFS partitions without Spaceman free query).
    pub free_bytes: Option<u64>,
    pub sector_size: u32,
    pub media_type: MediaType,
    /// True when SSD/NVMe seek-penalty or TRIM descriptor indicates TRIM is likely active.
    pub trim_likely: bool,
    /// Byte offset of partition start on `\\.\PhysicalDriveN` (set for unmounted GPT partitions).
    #[serde(default)]
    pub partition_offset: Option<u64>,
    /// Byte length of partition on `\\.\PhysicalDriveN` (set for unmounted GPT partitions).
    #[serde(default)]
    pub partition_length: Option<u64>,
    /// Underlying Windows physical disk ordinal (`N` in `\\.\PhysicalDriveN`).
    #[serde(default)]
    pub physical_disk_number: Option<u32>,
    /// 0-based volume slot index inside an APFS container (`NXSB`).
    #[serde(default)]
    pub apfs_volume_index: Option<u32>,
    /// Verified GPT DiskGUID used to defend against USB hot-swap TOCTOU in `start_scan`.
    #[serde(default)]
    pub gpt_disk_guid: Option<String>,
    /// Verified GPT UniquePartitionGUID used to defend against USB hot-swap TOCTOU.
    #[serde(default)]
    pub gpt_partition_guid: Option<String>,
    /// Verified APFS container `nx_uuid` used to defend against USB hot-swap TOCTOU.
    #[serde(default)]
    pub apfs_container_uuid: Option<String>,
}
