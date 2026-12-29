//! File-backed read-only `VolumeReader` for `.img` synthetic and golden disk image fixtures.

use crate::error::Result;
use crate::io::VolumeReader;
use std::fs::File;
use std::path::Path;

/// Read-only `VolumeReader` over a raw disk image file (`.img`).
pub struct ImageVolumeReader {
    file: File,
    sector_size: u32,
    volume_size: u64,
}

impl ImageVolumeReader {
    pub fn open(path: impl AsRef<Path>, sector_size: u32) -> Result<Self> {
        let file = File::open(path)?;
        let volume_size = file.metadata()?.len();
        Ok(Self {
            file,
            sector_size: sector_size.max(512),
            volume_size,
        })
    }
}

impl VolumeReader for ImageVolumeReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.volume_size {
            return Ok(0);
        }
        let max_len = (buf.len() as u64).min(self.volume_size - offset) as usize;

        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let n = self.file.seek_read(&mut buf[..max_len], offset)?;
            Ok(n)
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let n = self.file.read_at(&mut buf[..max_len], offset)?;
            Ok(n)
        }
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn volume_size(&self) -> u64 {
        self.volume_size
    }

    fn volume_guid(&self) -> Option<&str> {
        None
    }

    fn physical_disk_number(&self) -> Option<u32> {
        None
    }
}
