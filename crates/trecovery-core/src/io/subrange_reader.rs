//! Bounds-clamped sub-range `VolumeReader` slicing a single GPT partition out of an
//! already-aligned physical disk reader (`SubRangeVolumeReader(AlignedReader(Win32VolumeReader))`).

use crate::error::{RecoveryError, Result};
use crate::io::VolumeReader;
use std::sync::Arc;

/// Read-only `VolumeReader` confined strictly to `[start_offset, start_offset + length)` of `inner`.
/// Callers on Windows MUST pass an `AlignedReader`-wrapped disk as `inner` so every physical
/// `ReadFile` remains sector-aligned and 4096-byte buffer-aligned even at unaligned partition tails.
pub struct SubRangeVolumeReader {
    inner: Arc<dyn VolumeReader>,
    start_offset: u64,
    length: u64,
    volume_guid: Option<String>,
}

impl SubRangeVolumeReader {
    /// Creates a new partition slice after verifying `[start_offset, start_offset + length)` fits
    /// strictly inside `inner.volume_size()`.
    pub fn new(
        inner: Arc<dyn VolumeReader>,
        start_offset: u64,
        length: u64,
        volume_guid: Option<String>,
    ) -> Result<Self> {
        let end = start_offset.checked_add(length).ok_or_else(|| {
            RecoveryError::InvalidVolumePath(format!(
                "sub-range overflow: start={start_offset}, len={length}"
            ))
        })?;
        if end > inner.volume_size() {
            return Err(RecoveryError::InvalidVolumePath(format!(
                "sub-range [{start_offset}..{end}) exceeds underlying disk size {}",
                inner.volume_size()
            )));
        }
        Ok(Self {
            inner,
            start_offset,
            length,
            volume_guid,
        })
    }

    pub fn start_offset(&self) -> u64 {
        self.start_offset
    }
}

impl VolumeReader for SubRangeVolumeReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.length {
            return Ok(0);
        }
        let max_len = (buf.len() as u64).min(self.length - offset) as usize;
        let abs_offset = self.start_offset.checked_add(offset).ok_or_else(|| {
            RecoveryError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("sub-range offset overflow: {} + {}", self.start_offset, offset),
            ))
        })?;
        self.inner.read_at(abs_offset, &mut buf[..max_len])
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn volume_size(&self) -> u64 {
        self.length
    }

    fn volume_guid(&self) -> Option<&str> {
        self.volume_guid.as_deref()
    }

    fn physical_disk_number(&self) -> Option<u32> {
        self.inner.physical_disk_number()
    }
}
