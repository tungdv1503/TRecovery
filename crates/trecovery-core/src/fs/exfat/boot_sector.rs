//! exFAT Boot Sector parser with strict shift validation and cluster-to-offset geometry.

use crate::error::{RecoveryError, Result};

/// Validated exFAT volume geometry parsed from sector 0.
#[derive(Debug, Clone, Copy)]
pub struct ExFatBootSector {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u64,
    pub fat_offset: u64,
    pub fat_length_bytes: u64,
    pub cluster_heap_offset: u64,
    pub cluster_count: u32,
    pub root_directory_cluster: u32,
}

impl ExFatBootSector {
    pub fn parse(sector: &[u8], volume_size: u64) -> Result<Self> {
        if sector.len() < 512 {
            return Err(RecoveryError::CorruptMetadata(
                "exFAT boot sector shorter than 512 bytes".into(),
            ));
        }
        if &sector[3..11] != b"EXFAT   " {
            return Err(RecoveryError::UnsupportedFilesystem(
                "Boot sector OEM ID is not EXFAT".into(),
            ));
        }
        if sector[510] != 0x55 || sector[511] != 0xAA {
            return Err(RecoveryError::CorruptMetadata(
                "Missing exFAT boot signature 0x55AA".into(),
            ));
        }

        let bps_shift = sector[108] as u32;
        let spc_shift = sector[109] as u32;
        if !(9..=12).contains(&bps_shift) || bps_shift.saturating_add(spc_shift) > 25 {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid exFAT shifts: bps={bps_shift}, spc={spc_shift}"
            )));
        }

        let bytes_per_sector = 1u32 << bps_shift;
        let bytes_per_cluster = 1u64 << (bps_shift + spc_shift);

        let fat_offset_sectors = u32::from_le_bytes(sector[80..84].try_into().unwrap()) as u64;
        let fat_length_sectors = u32::from_le_bytes(sector[84..88].try_into().unwrap()) as u64;
        let cluster_heap_sectors = u32::from_le_bytes(sector[88..92].try_into().unwrap()) as u64;
        let cluster_count = u32::from_le_bytes(sector[92..96].try_into().unwrap());
        let root_directory_cluster = u32::from_le_bytes(sector[96..100].try_into().unwrap());

        let fat_offset = fat_offset_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("exFAT fat_offset overflow".into()))?;
        let fat_length_bytes = fat_length_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("exFAT fat_length overflow".into()))?;
        let cluster_heap_offset = cluster_heap_sectors
            .checked_mul(bytes_per_sector as u64)
            .filter(|&off| off < volume_size)
            .ok_or_else(|| {
                RecoveryError::CorruptMetadata("exFAT cluster heap exceeds volume size".into())
            })?;

        let max_possible_clusters =
            ((volume_size - cluster_heap_offset) / bytes_per_cluster).min(0xFFFF_FFF0) as u32;
        let bounded_cluster_count = cluster_count.min(max_possible_clusters);
        if bounded_cluster_count == 0
            || root_directory_cluster < 2
            || root_directory_cluster >= bounded_cluster_count.saturating_add(2)
        {
            return Err(RecoveryError::CorruptMetadata(
                "exFAT root directory cluster out of bounds".into(),
            ));
        }

        Ok(Self {
            bytes_per_sector,
            bytes_per_cluster,
            fat_offset,
            fat_length_bytes,
            cluster_heap_offset,
            cluster_count: bounded_cluster_count,
            root_directory_cluster,
        })
    }

    pub fn cluster_to_disk_offset(&self, cluster: u32) -> Option<u64> {
        if cluster < 2 || cluster >= self.cluster_count.saturating_add(2) {
            return None;
        }
        let rel = (cluster - 2) as u64;
        self.cluster_heap_offset
            .checked_add(rel.checked_mul(self.bytes_per_cluster)?)
    }
}
