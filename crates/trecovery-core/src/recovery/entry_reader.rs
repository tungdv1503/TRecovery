//! Unified filesystem-agnostic entry reader used by both SafeRecoverer and RAM preview.

use crate::error::{RecoveryError, Result};
use crate::fs::types::{FileDataLocation, FileEntry, RecoveryHealth};
use crate::io::VolumeReader;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

const STREAM_BUF_BYTES: usize = 1024 * 1024;
const TRIM_PROBE_BYTES: usize = 4096;

/// Reads up to `max_bytes` of `entry`'s payload directly into RAM (zero temp files).
pub fn read_entry_bounded(
    entry: &FileEntry,
    reader: &dyn VolumeReader,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let target_len = (entry.size as usize).min(max_bytes);
    match &entry.data_location {
        FileDataLocation::Unsupported { reason } => {
            Err(RecoveryError::UnsupportedEntryData(reason.clone()))
        }
        FileDataLocation::Inline(bytes) => {
            let take = bytes.len().min(target_len);
            Ok(bytes[..take].to_vec())
        }
        FileDataLocation::ByteRuns(runs) => {
            let mut out = Vec::new();
            out.try_reserve_exact(target_len).map_err(|_| {
                RecoveryError::AllocationCapExceeded(format!(
                    "failed to reserve {target_len} bytes for preview"
                ))
            })?;
            let mut remaining = target_len;
            for run in runs {
                if remaining == 0 {
                    break;
                }
                let take = (run.byte_len as usize).min(remaining);
                match run.disk_offset {
                    None => {
                        out.resize(out.len() + take, 0);
                    }
                    Some(off) => {
                        let start = out.len();
                        out.resize(start + take, 0);
                        let n = reader.read_at(off, &mut out[start..start + take])?;
                        out.truncate(start + n);
                        if n < take {
                            break;
                        }
                    }
                }
                remaining -= take;
            }
            Ok(out)
        }
    }
}

/// Streams an entry's full payload in 1 MB chunks to `writer` with bounded RAM and cancel checks.
/// Returns total bytes written, or `Ok(None)` if cancelled mid-stream.
pub fn stream_entry_to_writer<W: Write>(
    entry: &FileEntry,
    reader: &dyn VolumeReader,
    writer: &mut W,
    cancel: &AtomicBool,
    mut on_chunk: impl FnMut(u64),
) -> Result<Option<u64>> {
    match &entry.data_location {
        FileDataLocation::Unsupported { reason } => {
            Err(RecoveryError::UnsupportedEntryData(reason.clone()))
        }
        FileDataLocation::Inline(bytes) => {
            if cancel.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let take = bytes.len().min(entry.size as usize);
            writer.write_all(&bytes[..take])?;
            on_chunk(take as u64);
            Ok(Some(take as u64))
        }
        FileDataLocation::ByteRuns(runs) => {
            let mut buf = vec![0u8; STREAM_BUF_BYTES];
            let mut remaining = entry.size;
            let mut written = 0u64;

            for run in runs {
                if remaining == 0 {
                    break;
                }
                let mut run_pos = 0u64;
                let run_target = run.byte_len.min(remaining);
                while run_pos < run_target {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    let chunk = ((run_target - run_pos) as usize).min(STREAM_BUF_BYTES);
                    match run.disk_offset {
                        None => {
                            buf[..chunk].fill(0);
                            writer.write_all(&buf[..chunk])?;
                            written += chunk as u64;
                            run_pos += chunk as u64;
                            remaining -= chunk as u64;
                            on_chunk(chunk as u64);
                        }
                        Some(base_off) => {
                            let read_off = base_off.checked_add(run_pos).ok_or_else(|| {
                                RecoveryError::CorruptMetadata(format!(
                                    "entry extent offset overflow: {base_off} + {run_pos}"
                                ))
                            })?;
                            let n = reader.read_at(read_off, &mut buf[..chunk])?;
                            if n == 0 {
                                return Ok(Some(written));
                            }
                            writer.write_all(&buf[..n])?;
                            written += n as u64;
                            run_pos += n as u64;
                            remaining -= n as u64;
                            on_chunk(n as u64);
                            if n < chunk {
                                return Ok(Some(written));
                            }
                        }
                    }
                }
            }
            Ok(Some(written))
        }
    }
}

/// Lazy on-demand SSD TRIM zero-block probe.
/// Only probes non-sparse `ByteRuns` when `trim_likely == true` and current health is `Good`.
/// Checks BOTH the leading block AND midpoint block so legitimate zero-header formats (TAR/VHD)
/// are not misclassified. Upgrades health in-place to `TrimmedSuspected` (still recoverable).
pub fn probe_trimmed_suspected(
    entry: &FileEntry,
    reader: &dyn VolumeReader,
    trim_likely: bool,
) -> RecoveryHealth {
    let current = entry.health();
    if !entry.is_deleted
        || !trim_likely
        || current != RecoveryHealth::Good
        || entry.size == 0
        || entry.is_trim_probed()
    {
        return current;
    }

    let FileDataLocation::ByteRuns(runs) = &entry.data_location else {
        entry.set_health_probed(current);
        return current;
    };

    let Some(first_run) = runs.iter().find(|r| r.disk_offset.is_some() && r.byte_len > 0) else {
        entry.set_health_probed(current);
        return current;
    };

    let first_off = first_run.disk_offset.unwrap();
    let first_len = (first_run.byte_len.min(entry.size) as usize).min(TRIM_PROBE_BYTES);
    let mut probe = vec![0u8; first_len];
    let Ok(n1) = reader.read_at(first_off, &mut probe) else {
        return current;
    };
    if n1 == 0 || probe[..n1].iter().any(|&b| b != 0) {
        entry.set_health_probed(current);
        return current;
    }

    // Leading block is all-zero; also check midpoint block if file is larger than 8 KB
    // to reduce false positives on zero-padded headers (VHD, TAR, preallocated DBs).
    if entry.size > (TRIM_PROBE_BYTES as u64 * 2) {
        let mid_logical = entry.size / 2;
        if let Some(mid_off) = resolve_logical_disk_offset(runs, mid_logical) {
            let mut mid_buf = [0u8; TRIM_PROBE_BYTES];
            if let Ok(n2) = reader.read_at(mid_off, &mut mid_buf) {
                if n2 > 0 && mid_buf[..n2].iter().any(|&b| b != 0) {
                    entry.set_health_probed(current);
                    return current;
                }
            }
        }
    }

    entry.set_health_probed(RecoveryHealth::TrimmedSuspected);
    RecoveryHealth::TrimmedSuspected
}

fn resolve_logical_disk_offset(runs: &[crate::fs::types::ByteRun], logical: u64) -> Option<u64> {
    let mut cur = 0u64;
    for r in runs {
        let next = cur.checked_add(r.byte_len)?;
        if logical >= cur && logical < next {
            return r.disk_offset?.checked_add(logical - cur);
        }
        cur = next;
    }
    None
}
