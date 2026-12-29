//! Windows volume enumeration and hardware media/TRIM diagnostics.

pub mod volume_info;
#[cfg(windows)]
pub mod windows_enumerator;

pub use volume_info::{FilesystemType, MediaType, VolumeInfo};

use crate::error::Result;

/// Enumerates mounted volumes on the current platform.
pub fn list_volumes() -> Result<Vec<VolumeInfo>> {
    #[cfg(windows)]
    {
        windows_enumerator::enumerate_volumes()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}
