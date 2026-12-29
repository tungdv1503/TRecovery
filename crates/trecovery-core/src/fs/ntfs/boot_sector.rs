//! NTFS Boot Sector parser and geometry validator.

use crate::error::{RecoveryError, Result};

const MAX_CLUSTER_SIZE: u64 = 2 * 1024 * 1024;

/// Validated NTFS volume geometry parsed from sector 0.
#[derive(Debug, Clone, Copy)]
pub struct NtfsBootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub bytes_per_cluster: u64,
    pub total_clusters: u64,
    pub mft_start_lcn: u64,
    pub mft_record_size: usize,
}

impl NtfsBootSector {
    pub fn parse(sector: &[u8], volume_size: u64) -> Result<Self> {
        if sector.len() < 512 {
            return Err(RecoveryError::CorruptMetadata(
                "NTFS boot sector shorter than 512 bytes".into(),
            ));
        }
        if &sector[3..11] == b"-FVE-FS-" {
            return Err(RecoveryError::BitLockerLocked);
        }
        if &sector[3..11] != b"NTFS    " {
            return Err(RecoveryError::UnsupportedFilesystem(
                "Boot sector OEM ID is not NTFS".into(),
            ));
        }

        let bytes_per_sector = u16::from_le_bytes([sector[0x0B], sector[0x0C]]) as u32;
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid NTFS bytes_per_sector: {bytes_per_sector}"
            )));
        }

        let spc_raw = sector[0x0D];
        let sectors_per_cluster: u32 = if spc_raw == 0 {
            return Err(RecoveryError::CorruptMetadata(
                "NTFS sectors_per_cluster is zero".into(),
            ));
        } else if spc_raw <= 128 {
            if !spc_raw.is_power_of_two() {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "non-power-of-two NTFS sectors_per_cluster: {spc_raw}"
                )));
            }
            spc_raw as u32
        } else {
            let shift = (256u32).saturating_sub(spc_raw as u32);
            if shift > 12 {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "invalid negative NTFS sectors_per_cluster shift: {shift}"
                )));
            }
            1u32 << shift
        };

        let bytes_per_cluster = (bytes_per_sector as u64)
            .checked_mul(sectors_per_cluster as u64)
            .filter(|&v| v > 0 && v <= MAX_CLUSTER_SIZE)
            .ok_or_else(|| {
                RecoveryError::CorruptMetadata("NTFS bytes_per_cluster out of bounds".into())
            })?;

        let total_sectors = u64::from_le_bytes(sector[0x28..0x30].try_into().unwrap());
        let volume_clusters = volume_size / bytes_per_cluster;
        let bpb_clusters = total_sectors / (sectors_per_cluster as u64);
        let total_clusters = if bpb_clusters > 0 && bpb_clusters <= volume_clusters {
            bpb_clusters
        } else {
            volume_clusters
        };

        let mft_start_lcn = u64::from_le_bytes(sector[0x30..0x38].try_into().unwrap());
        if mft_start_lcn >= volume_clusters.max(1) {
            return Err(RecoveryError::CorruptMetadata(format!(
                "NTFS MFT start LCN {mft_start_lcn} exceeds volume clusters {volume_clusters}"
            )));
        }

        let raw_rec_size = sector[0x40] as i8;
        let mft_record_size: usize = if raw_rec_size < 0 {
            let shift = raw_rec_size.unsigned_abs() as u32;
            if !(9..=12).contains(&shift) {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "invalid NTFS MFT record size shift: -{shift}"
                )));
            }
            1usize << shift
        } else {
            let sz = (raw_rec_size as u64)
                .checked_mul(bytes_per_cluster)
                .ok_or_else(|| RecoveryError::CorruptMetadata("MFT record size overflow".into()))?;
            if !(512..=4096).contains(&sz) {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "NTFS MFT record size out of bounds: {sz}"
                )));
            }
            sz as usize
        };

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            total_clusters,
            mft_start_lcn,
            mft_record_size,
        })
    }

    pub fn mft_start_offset(&self) -> Option<u64> {
        self.mft_start_lcn.checked_mul(self.bytes_per_cluster)
    }
}
