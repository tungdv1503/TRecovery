//! OOM-hardened exFAT Allocation Bitmap (entry type `0x81`) loader and RAM health scorer.

use crate::error::{RecoveryError, Result};
use crate::fs::exfat::boot_sector::ExFatBootSector;
use crate::fs::types::RecoveryHealth;
use crate::io::VolumeReader;

const MAX_EXFAT_BITMAP_BYTES: usize = 256 * 1024 * 1024;

/// exFAT Allocation Bitmap bitset mapping cluster `c >= 2` to bit `(c - 2)`.
pub struct ExFatAllocationBitmap {
    bits: Vec<u8>,
}

impl ExFatAllocationBitmap {
    pub fn load(
        reader: &dyn VolumeReader,
        boot: &ExFatBootSector,
        first_cluster: u32,
        declared_size: u64,
    ) -> Result<Self> {
        let expected_bytes = (boot.cluster_count as u64).div_ceil(8);
        let Some(disk_off) = boot.cluster_to_disk_offset(first_cluster) else {
            return Ok(Self { bits: Vec::new() });
        };

        let target_len = declared_size
            .min(expected_bytes.max(1))
            .min(reader.volume_size().saturating_sub(disk_off))
            .min(MAX_EXFAT_BITMAP_BYTES as u64) as usize;

        let mut bits = Vec::new();
        bits.try_reserve_exact(target_len).map_err(|_| {
            RecoveryError::AllocationCapExceeded(format!(
                "failed to reserve {target_len} bytes for exFAT Allocation Bitmap"
            ))
        })?;
        bits.resize(target_len, 0);

        let _ = reader.read_at(disk_off, &mut bits)?;
        Ok(Self { bits })
    }

    pub fn is_cluster_allocated(&self, cluster: u32) -> bool {
        if cluster < 2 {
            return true;
        }
        let bit_index = (cluster - 2) as usize;
        let byte_idx = bit_index / 8;
        let mask = 1u8 << (bit_index % 8);
        self.bits
            .get(byte_idx)
            .map(|&b| (b & mask) != 0)
            .unwrap_or(false)
    }

    /// Scores cluster slice purely in RAM.
    pub fn assess_clusters(&self, clusters: &[u32]) -> RecoveryHealth {
        if clusters.is_empty() {
            return RecoveryHealth::Good;
        }
        let allocated = clusters
            .iter()
            .filter(|&&c| self.is_cluster_allocated(c))
            .count();
        if allocated == 0 {
            RecoveryHealth::Good
        } else if allocated == clusters.len() {
            RecoveryHealth::Overwritten
        } else {
            RecoveryHealth::Partial
        }
    }

    /// Scores contiguous cluster span `[first_cluster .. first_cluster + count)` purely in RAM.
    pub fn assess_contiguous(&self, first_cluster: u32, count: u64) -> RecoveryHealth {
        if count == 0 {
            return RecoveryHealth::Good;
        }
        let mut allocated = 0u64;
        for i in 0..count {
            let Some(c) = first_cluster.checked_add(i as u32) else {
                allocated += 1;
                continue;
            };
            if self.is_cluster_allocated(c) {
                allocated += 1;
            }
        }
        if allocated == 0 {
            RecoveryHealth::Good
        } else if allocated == count {
            RecoveryHealth::Overwritten
        } else {
            RecoveryHealth::Partial
        }
    }
}
