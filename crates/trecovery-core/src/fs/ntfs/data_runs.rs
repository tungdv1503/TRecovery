//! NTFS non-resident data-run decoder and `$MFT` overlap/amplification validator.

use crate::error::{RecoveryError, Result};
use crate::fs::types::ByteRun;

const MAX_DATA_RUNS: usize = 65_536;

/// Decodes NTFS variable-length compressed runlist bytes into filesystem-agnostic `ByteRun`s.
pub fn decode_data_runs(
    runlist: &[u8],
    bytes_per_cluster: u64,
    volume_size: u64,
) -> Result<Vec<ByteRun>> {
    let max_clusters = volume_size / bytes_per_cluster.max(1);
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut prev_lcn: i64 = 0;

    while pos < runlist.len() {
        let header = runlist[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid NTFS data run header 0x{header:02x}"
            )));
        }
        let end = pos
            .checked_add(len_size)
            .and_then(|v| v.checked_add(off_size))
            .ok_or_else(|| RecoveryError::CorruptMetadata("data run index overflow".into()))?;
        if end > runlist.len() {
            return Err(RecoveryError::CorruptMetadata(
                "truncated NTFS data runlist".into(),
            ));
        }

        // Unsigned little-endian cluster count
        let mut cluster_count: u64 = 0;
        for (i, &b) in runlist[pos..pos + len_size].iter().enumerate() {
            cluster_count |= (b as u64) << (i * 8);
        }
        pos += len_size;

        if cluster_count == 0 || cluster_count > max_clusters.max(1) {
            return Err(RecoveryError::CorruptMetadata(format!(
                "NTFS data run cluster count out of bounds: {cluster_count}"
            )));
        }

        let byte_len = cluster_count
            .checked_mul(bytes_per_cluster)
            .ok_or_else(|| RecoveryError::CorruptMetadata("NTFS run byte_len overflow".into()))?;

        if off_size == 0 {
            // Sparse run (zero-filled)
            runs.push(ByteRun {
                disk_offset: None,
                byte_len,
            });
        } else {
            // Signed little-endian LCN delta (sign-extend from MSB of off_size bytes)
            let off_bytes = &runlist[pos..pos + off_size];
            let mut delta: i64 = 0;
            for (i, &b) in off_bytes.iter().enumerate() {
                delta |= (b as i64) << (i * 8);
            }
            if off_size < 8 && (off_bytes[off_size - 1] & 0x80) != 0 {
                delta |= !0i64 << (off_size * 8);
            }
            pos += off_size;

            let cur_lcn = prev_lcn
                .checked_add(delta)
                .ok_or_else(|| RecoveryError::CorruptMetadata("NTFS LCN delta overflow".into()))?;
            if cur_lcn < 0 {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "negative NTFS LCN computed: {cur_lcn}"
                )));
            }
            let lcn_u64 = cur_lcn as u64;
            let end_cluster = lcn_u64
                .checked_add(cluster_count)
                .ok_or_else(|| RecoveryError::CorruptMetadata("NTFS cluster end overflow".into()))?;
            if end_cluster > max_clusters {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "NTFS run [{lcn_u64}..{end_cluster}] exceeds volume clusters {max_clusters}"
                )));
            }
            prev_lcn = cur_lcn;

            let disk_offset = lcn_u64.checked_mul(bytes_per_cluster).ok_or_else(|| {
                RecoveryError::CorruptMetadata("NTFS disk_offset overflow".into())
            })?;
            runs.push(ByteRun {
                disk_offset: Some(disk_offset),
                byte_len,
            });
        }

        if runs.len() > MAX_DATA_RUNS {
            return Err(RecoveryError::AllocationCapExceeded(
                "NTFS data run count cap exceeded".into(),
            ));
        }
    }

    Ok(runs)
}

/// Validates Record 0 (`$MFT`) runs against sparse/overlapping amplification DoS attacks.
pub fn validate_mft_runs(runs: &[ByteRun], volume_size: u64) -> Result<u64> {
    if runs.is_empty() {
        return Err(RecoveryError::CorruptMetadata("empty $MFT data runs".into()));
    }
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
    let mut total_bytes: u64 = 0;

    for run in runs {
        let Some(start) = run.disk_offset else {
            return Err(RecoveryError::CorruptMetadata(
                "sparse run is not allowed inside $MFT".into(),
            ));
        };
        let end = start
            .checked_add(run.byte_len)
            .ok_or_else(|| RecoveryError::CorruptMetadata("$MFT run overflow".into()))?;
        if end > volume_size {
            return Err(RecoveryError::CorruptMetadata(
                "$MFT run exceeds volume size".into(),
            ));
        }
        total_bytes = total_bytes
            .checked_add(run.byte_len)
            .ok_or_else(|| RecoveryError::CorruptMetadata("$MFT total size overflow".into()))?;
        if total_bytes > volume_size {
            return Err(RecoveryError::CorruptMetadata(
                "$MFT logical size exceeds volume size".into(),
            ));
        }
        intervals.push((start, end));
    }

    intervals.sort_unstable_by_key(|&(s, _)| s);
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(RecoveryError::CorruptMetadata(
                "overlapping runs detected in $MFT (crafted image amplification guard)".into(),
            ));
        }
    }

    Ok(total_bytes)
}
