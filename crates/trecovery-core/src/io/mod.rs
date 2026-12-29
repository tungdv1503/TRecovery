//! Read-only volume I/O abstractions and implementations.

pub mod aligned_reader;
pub mod gpt;
pub mod image_volume_reader;
pub mod subrange_reader;
#[cfg(windows)]
pub mod win32_volume_reader;

pub use aligned_reader::AlignedReader;
pub use image_volume_reader::ImageVolumeReader;
pub use subrange_reader::SubRangeVolumeReader;
#[cfg(windows)]
pub use win32_volume_reader::Win32VolumeReader;

use crate::error::{RecoveryError, Result};

/// Read-only random-access volume interface shared by live Win32 volumes, GPT partition slices,
/// and `.img` test fixtures.
pub trait VolumeReader: Send + Sync {
    /// Read up to `buf.len()` bytes starting at `offset` (clamped at EOF).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;

    /// Read exact `buf.len()` bytes starting at `offset`, failing if EOF is reached early.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let cur_off = offset.checked_add(filled as u64).ok_or_else(|| {
                RecoveryError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("offset overflow at {offset} + {filled}"),
                ))
            })?;
            let n = self.read_at(cur_off, &mut buf[filled..])?;
            if n == 0 {
                return Err(RecoveryError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "unexpected EOF reading {} bytes at offset {}",
                        buf.len(),
                        offset
                    ),
                )));
            }
            filled += n;
        }
        Ok(())
    }

    fn sector_size(&self) -> u32;
    fn volume_size(&self) -> u64;

    /// Canonical lowercase Windows Volume GUID with trailing backslash (`\\?\volume{...}\`)
    /// for mounted live volumes, or `None` for raw physical disk slices / disk image files.
    fn volume_guid(&self) -> Option<&str>;

    /// Underlying Windows physical disk number (`Some(N)` for `\\.\PhysicalDriveN` sources),
    /// or `None` for mounted volume handles / image files. Intentionally non-defaulted so every
    /// wrapper (`AlignedReader`, `SubRangeVolumeReader`, etc.) MUST explicitly forward it.
    fn physical_disk_number(&self) -> Option<u32>;
}

/// Validates that a raw Win32 volume device path strictly matches either:
/// - `\\.\X:` (single ASCII drive letter, no trailing characters)
/// - `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` (no trailing backslash or path suffix)
pub fn validate_win32_device_path(path: &str) -> Result<()> {
    let bytes = path.as_bytes();
    // Case 1: \\.\X:
    if bytes.len() == 6
        && &bytes[0..4] == b"\\\\.\\"
        && bytes[4].is_ascii_alphabetic()
        && bytes[5] == b':'
    {
        return Ok(());
    }

    // Case 2: \\?\Volume{8-4-4-4-12} (exact length 48, no trailing backslash)
    if bytes.len() == 48 && &bytes[0..11] == b"\\\\?\\Volume{" && bytes[47] == b'}' {
        let guid = &bytes[11..47];
        let valid_guid = guid.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
        if valid_guid {
            return Ok(());
        }
    }

    Err(RecoveryError::InvalidVolumePath(path.to_string()))
}

/// Validates a strict Windows physical disk path: `\\.\PhysicalDrive<N>` where `<N>` is 1–3 ASCII digits.
/// Separated from `validate_win32_device_path` so volume-level `Win32VolumeReader::open` never
/// accidentally accepts raw physical disks outside `open_physical_disk` + `SubRangeVolumeReader`.
pub fn validate_physical_disk_path(path: &str) -> Result<u32> {
    const PREFIX: &str = r"\\.\PhysicalDrive";
    let Some(suffix) = path.strip_prefix(PREFIX) else {
        return Err(RecoveryError::InvalidVolumePath(path.to_string()));
    };
    if suffix.is_empty() || suffix.len() > 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RecoveryError::InvalidVolumePath(path.to_string()));
    }
    suffix
        .parse::<u32>()
        .map_err(|_| RecoveryError::InvalidVolumePath(path.to_string()))
}

/// Strips a single trailing backslash from a Win32 Volume GUID mount path (`\\?\Volume{...}\`)
/// so it targets the raw volume device instead of the filesystem root directory.
pub fn strip_trailing_backslash(path: &str) -> &str {
    path.strip_suffix('\\').unwrap_or(path)
}

/// Normalizes a Windows Volume GUID into canonical lowercase form with trailing backslash.
pub fn normalize_volume_guid(path: &str) -> String {
    let mut lower = path.trim().to_ascii_lowercase();
    if !lower.ends_with('\\') {
        lower.push('\\');
    }
    lower
}
