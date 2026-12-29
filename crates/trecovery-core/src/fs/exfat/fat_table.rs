//! OOM-hardened 32-bit exFAT FAT table reader for live `NoFatChain == 0` directories and fragmented chains.

use crate::error::{RecoveryError, Result};
use crate::fs::exfat::boot_sector::ExFatBootSector;
use crate::io::VolumeReader;
use std::collections::HashSet;

const MAX_EXFAT_FAT_BYTES: usize = 256 * 1024 * 1024;
const EXFAT_BAD_CLUSTER: u32 = 0xFFFF_FFF7;
const EXFAT_EOC: u32 = 0xFFFF_FFF8;

/// Clamped exFAT primary FAT table loaded into RAM for chain traversal.
pub struct ExFatTable {
    entries: Vec<u32>,
}

impl ExFatTable {
    pub fn load(reader: &dyn VolumeReader, boot: &ExFatBootSector) -> Result<Self> {
        let expected_bytes = (boot.cluster_count as u64 + 2).saturating_mul(4);
        let load_bytes = boot
            .fat_length_bytes
            .min(expected_bytes)
            .min(reader.volume_size().saturating_sub(boot.fat_offset))
            .min(MAX_EXFAT_FAT_BYTES as u64) as usize;

        let mut raw = Vec::new();
        raw.try_reserve_exact(load_bytes).map_err(|_| {
            RecoveryError::AllocationCapExceeded(format!(
                "failed to reserve {load_bytes} bytes for exFAT FAT table"
            ))
        })?;
        raw.resize(load_bytes, 0);

        let n = reader.read_at(boot.fat_offset, &mut raw)?;
        let count = n / 4;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(|_| {
            RecoveryError::AllocationCapExceeded("failed to reserve exFAT FAT vec".into())
        })?;
        for chunk in raw[..count * 4].as_chunks::<4>().0 {
            entries.push(u32::from_le_bytes(*chunk));
        }

        Ok(Self { entries })
    }

    pub fn entry(&self, cluster: u32) -> u32 {
        self.entries.get(cluster as usize).copied().unwrap_or(0)
    }

    /// Follows a 32-bit exFAT cluster chain safely with cycle detection and cap.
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
            if next == 0 || next == EXFAT_BAD_CLUSTER || next >= EXFAT_EOC {
                break;
            }
            cur = next;
        }
        chain
    }
}
