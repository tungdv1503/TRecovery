//! OOM-hardened NTFS `$Bitmap` loader and RAM-only recovery health scorer.

use crate::error::{RecoveryError, Result};
use crate::fs::types::{ByteRun, FileDataLocation, RecoveryHealth};
use crate::io::VolumeReader;

const MAX_BITMAP_BYTES: usize = 256 * 1024 * 1024;

/// Compact cluster-allocation bitset loaded once from `$Bitmap` (MFT Record 6) and dropped post-scan.
pub struct NtfsClusterBitmap {
    bits: Vec<u8>,
    bytes_per_cluster: u64,
}

impl NtfsClusterBitmap {
    /// Loads `$Bitmap` bytes from its resolved `FileDataLocation` with strict OOM clamping.
    pub fn load(
        reader: &dyn VolumeReader,
        loc: &FileDataLocation,
        declared_size: u64,
        total_clusters: u64,
        bytes_per_cluster: u64,
    ) -> Result<Self> {
        let expected_bytes = total_clusters.div_ceil(8);
        let target_len = declared_size
            .min(expected_bytes.max(1))
            .min(MAX_BITMAP_BYTES as u64) as usize;

        let mut bits = Vec::new();
        bits.try_reserve_exact(target_len).map_err(|_| {
            RecoveryError::AllocationCapExceeded(format!(
                "failed to reserve {target_len} bytes for NTFS $Bitmap"
            ))
        })?;
        bits.resize(target_len, 0);

        match loc {
            FileDataLocation::Inline(inline) => {
                let copy_len = inline.len().min(target_len);
                bits[..copy_len].copy_from_slice(&inline[..copy_len]);
            }
            FileDataLocation::ByteRuns(runs) => {
                let mut written = 0usize;
                for run in runs {
                    if written >= target_len {
                        break;
                    }
                    let chunk = (run.byte_len as usize).min(target_len - written);
                    if let Some(off) = run.disk_offset {
                        let _ = reader.read_at(off, &mut bits[written..written + chunk])?;
                    }
                    written += chunk;
                }
            }
            FileDataLocation::Unsupported { .. } => {}
        }

        Ok(Self {
            bits,
            bytes_per_cluster,
        })
    }

    pub fn is_cluster_allocated(&self, lcn: u64) -> bool {
        let byte_idx = (lcn / 8) as usize;
        let bit_mask = 1u8 << (lcn % 8);
        self.bits
            .get(byte_idx)
            .map(|&b| (b & bit_mask) != 0)
            .unwrap_or(false)
    }

    /// Evaluates initial recovery health purely in RAM (zero per-file disk reads).
    pub fn assess_health(&self, loc: &FileDataLocation) -> RecoveryHealth {
        match loc {
            FileDataLocation::Inline(_) => RecoveryHealth::Good,
            FileDataLocation::Unsupported { .. } => RecoveryHealth::Unsupported,
            FileDataLocation::ByteRuns(runs) => self.assess_runs(runs),
        }
    }

    fn assess_runs(&self, runs: &[ByteRun]) -> RecoveryHealth {
        let mut total_clusters: u64 = 0;
        let mut allocated_clusters: u64 = 0;

        for run in runs {
            let Some(off) = run.disk_offset else {
                continue;
            };
            let start_lcn = off / self.bytes_per_cluster.max(1);
            let count = run.byte_len.div_ceil(self.bytes_per_cluster.max(1));
            for i in 0..count {
                total_clusters += 1;
                if self.is_cluster_allocated(start_lcn + i) {
                    allocated_clusters += 1;
                }
            }
        }

        if total_clusters == 0 || allocated_clusters == 0 {
            RecoveryHealth::Good
        } else if allocated_clusters == total_clusters {
            RecoveryHealth::Overwritten
        } else {
            RecoveryHealth::Partial
        }
    }
}
