//! FAT32 BIOS Parameter Block (BPB) parser and cluster-to-disk-offset geometry.

use crate::error::{RecoveryError, Result};

/// Validated FAT32 volume geometry.
#[derive(Debug, Clone, Copy)]
pub struct Fat32BootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u64,
    pub reserved_sectors: u32,
    pub num_fats: u32,
    pub sectors_per_fat: u32,
    pub root_cluster: u32,
    pub fat_offset: u64,
    pub fat_size_bytes: u64,
    pub data_region_offset: u64,
    pub total_clusters: u32,
}

impl Fat32BootSector {
    pub fn parse(sector: &[u8], volume_size: u64) -> Result<Self> {
        if sector.len() < 512 {
            return Err(RecoveryError::CorruptMetadata(
                "FAT32 boot sector shorter than 512 bytes".into(),
            ));
        }
        if sector[510] != 0x55 || sector[511] != 0xAA {
            return Err(RecoveryError::UnsupportedFilesystem(
                "Missing FAT boot signature 0x55AA".into(),
            ));
        }

        let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]) as u32;
        let sectors_per_cluster = sector[13] as u32;
        let reserved_sectors = u16::from_le_bytes([sector[14], sector[15]]) as u32;
        let num_fats = sector[16] as u32;
        let root_entry_count = u16::from_le_bytes([sector[17], sector[18]]);
        let fat16_sectors = u16::from_le_bytes([sector[22], sector[23]]);
        let sectors_per_fat = u32::from_le_bytes(sector[36..40].try_into().unwrap());
        let root_cluster = u32::from_le_bytes(sector[44..48].try_into().unwrap());

        if root_entry_count != 0 || fat16_sectors != 0 || sectors_per_fat == 0 {
            return Err(RecoveryError::UnsupportedFilesystem(
                "Volume is not FAT32".into(),
            ));
        }
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid FAT32 bytes_per_sector: {bytes_per_sector}"
            )));
        }
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid FAT32 sectors_per_cluster: {sectors_per_cluster}"
            )));
        }
        if num_fats == 0 || num_fats > 4 || root_cluster < 2 {
            return Err(RecoveryError::CorruptMetadata(
                "invalid FAT32 FAT count or root cluster".into(),
            ));
        }

        let bytes_per_cluster = (bytes_per_sector as u64)
            .checked_mul(sectors_per_cluster as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("FAT32 cluster size overflow".into()))?;
        let fat_offset = (reserved_sectors as u64)
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("FAT32 fat_offset overflow".into()))?;
        let fat_size_bytes = (sectors_per_fat as u64)
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("FAT32 fat_size overflow".into()))?;
        let all_fats_bytes = fat_size_bytes
            .checked_mul(num_fats as u64)
            .ok_or_else(|| RecoveryError::CorruptMetadata("FAT32 all fats overflow".into()))?;
        let data_region_offset = fat_offset
            .checked_add(all_fats_bytes)
            .filter(|&off| off < volume_size)
            .ok_or_else(|| {
                RecoveryError::CorruptMetadata("FAT32 data region exceeds volume size".into())
            })?;

        let data_bytes = volume_size - data_region_offset;
        let total_clusters = (data_bytes / bytes_per_cluster).min(0x0FFF_FFF0) as u32;
        if total_clusters == 0 || root_cluster >= total_clusters + 2 {
            return Err(RecoveryError::CorruptMetadata(
                "FAT32 root cluster outside data region".into(),
            ));
        }

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            reserved_sectors,
            num_fats,
            sectors_per_fat,
            root_cluster,
            fat_offset,
            fat_size_bytes,
            data_region_offset,
            total_clusters,
        })
    }

    pub fn cluster_to_disk_offset(&self, cluster: u32) -> Option<u64> {
        if cluster < 2 || cluster >= self.total_clusters.saturating_add(2) {
            return None;
        }
        let rel = (cluster - 2) as u64;
        self.data_region_offset
            .checked_add(rel.checked_mul(self.bytes_per_cluster)?)
    }
}
