//! Shared filesystem types and NTFS/FAT32/exFAT Quick Scan parsers.

pub mod exfat;
pub mod fat32;
pub mod ntfs;
pub mod types;

pub use types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
