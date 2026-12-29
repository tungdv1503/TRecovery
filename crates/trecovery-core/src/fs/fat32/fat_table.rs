//! OOM-hardened 28-bit FAT32 table loader, chain follower, and contiguous health scorer.

use crate::error::{RecoveryError, Result};
use crate::fs::fat32::boot_sector::Fat32BootSector;
use crate::fs::types::RecoveryHealth;
use crate::io::VolumeReader;
use std::collections::HashSet;

const MAX_FAT_BYTES: usize = 256 * 1024 * 1024;
const FAT32_MASK: u32 = 0x0FFF_FFFF;
const FAT32_BAD: u32 = 0x0FFF_FFF7;
const FAT32_EOC: u32 = 0x0FFF_FFF8;

/// Primary FAT32 table loaded into RAM with strict volume/cap bounds.
pub struct Fat32Table {
    entries: Vec<u32>,
}

impl Fat32Table {
    pub fn load(reader: &dyn VolumeReader, boot: &Fat32BootSector) -> Result<Self> {
        let expected_bytes = (boot.total_clusters as u64 + 2).saturating_mul(4);
        let load_bytes = boot
            .fat_size_bytes
            .min(expected_bytes)
            .min(reader.volume_size().saturating_sub(boot.fat_offset))
            .min(MAX_FAT_BYTES as u64) as usize;

        let mut raw = Vec::new();
        raw.try_reserve_exact(load_bytes).map_err(|_| {
            RecoveryError::AllocationCapExceeded(format!(
                "failed to reserve {load_bytes} bytes for FAT32 table"
            ))
        })?;
        raw.resize(load_bytes, 0);

        let n = reader.read_at(boot.fat_offset, &mut raw)?;
        let count = n / 4;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(|_| {
            RecoveryError::AllocationCapExceeded("failed to reserve FAT32 entry vec".into())
        })?;
        for chunk in raw[..count * 4].as_chunks::<4>().0 {
            entries.push(u32::from_le_bytes(*chunk) & FAT32_MASK);
        }

        Ok(Self { entries })
    }

    pub fn entry(&self, cluster: u32) -> u32 {
        self.entries.get(cluster as usize).copied().unwrap_or(0)
    }

    pub fn is_free(&self, cluster: u32) -> bool {
        self.entry(cluster) == 0
    }

    /// Follows a live FAT32 cluster chain safely with cycle detection and max-cluster cap.
    pub fn follow_chain(&self, start_cluster: u32, max_clusters: usize) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = start_cluster;

        while cur >= 2
            && (cur as usize) < self.entries.len()
            && chain.len() < max_clusters
            && seen.insert(cur)
        {
            chain.push(cur);
            let next = self.entry(cur);
            if next == 0 || next == FAT32_BAD || next >= FAT32_EOC {
                break;
            }
            cur = next;
        }
        chain
    }

    /// Scores a deleted file's estimated contiguous cluster span strictly in RAM.
    pub fn assess_contiguous_health(
        &self,
        first_cluster: u32,
        cluster_count: u64,
    ) -> RecoveryHealth {
        if cluster_count == 0 {
            return RecoveryHealth::Good;
        }
        let mut allocated = 0u64;
        for i in 0..cluster_count {
            let Some(c) = first_cluster.checked_add(i as u32) else {
                allocated += 1;
                continue;
            };
            if !self.is_free(c) {
                allocated += 1;
            }
        }
        if allocated == 0 {
            RecoveryHealth::Good
        } else if allocated == cluster_count {
            RecoveryHealth::Overwritten
        } else {
            RecoveryHealth::Partial
        }
    }
}
