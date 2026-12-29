//! Sector-aligned Deep Scan (File Carving) engine with zero-I/O live-cluster skipping,
//! 64 KB bad-sector sub-chunk fallback, throttled progress reporting, and partial-result cancellation.

use crate::error::{RecoveryError, Result};
use crate::fs::ntfs::bitmap::NtfsClusterBitmap;
use crate::fs::ntfs::boot_sector::NtfsBootSector;
use crate::fs::ntfs::data_runs::validate_mft_runs;
use crate::fs::ntfs::mft_record::parse_mft_record;
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
use crate::io::VolumeReader;
use crate::scanner::carver::signatures::detect_and_carve_at;
use crate::scanner::{ScanEngine, ScanMode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEEP_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const SECTOR_STRIDE: usize = 512;
const BAD_SUBCHUNK_BYTES: usize = 64 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

struct CarvedDirs {
    images: u32,
    docs: u32,
    video: u32,
    audio: u32,
    archives: u32,
    other: u32,
}

/// Deep Scan engine scanning unallocated/raw sectors by binary file signatures (Magic Bytes).
/// Works even on Quick-Formatted volumes, corrupted MFT/FAT tables, and FAT32 drives >256 MB.
pub struct DeepCarveEngine;

impl ScanEngine for DeepCarveEngine {
    fn mode(&self) -> ScanMode {
        ScanMode::DeepCarve
    }

    fn scan(
        &self,
        reader: Arc<dyn VolumeReader>,
        cancel: Arc<AtomicBool>,
        on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
    ) -> Result<ScanOutput> {
        let volume_size = reader.volume_size();
        if volume_size < 512 {
            return Ok(ScanOutput {
                entries: Vec::new(),
                dir_table: DirTable::new(),
                cancelled: false,
                bad_sector_warnings: 0,
            });
        }

        // Best-effort check: reject locked BitLocker volume upfront instead of scanning ciphertext.
        let mut boot_buf = [0u8; 512];
        if reader.read_exact_at(0, &mut boot_buf).is_ok() && &boot_buf[3..11] == b"-FVE-FS-" {
            return Err(RecoveryError::BitLockerLocked);
        }

        // Best-effort NTFS $Bitmap acceleration: skip live allocated clusters without even reading
        // them from disk so Deep Scan focuses on unallocated space. Falls back to full raw volume
        // scan if boot sector / MFT is damaged or quick-formatted.
        let ntfs_skip_bitmap = try_load_ntfs_bitmap(reader.as_ref(), &boot_buf);

        let mut dir_table = DirTable::new();
        let dirs = CarvedDirs {
            images: dir_table.push("_Carved\\Images".into()),
            docs: dir_table.push("_Carved\\Documents".into()),
            video: dir_table.push("_Carved\\Video".into()),
            audio: dir_table.push("_Carved\\Audio".into()),
            archives: dir_table.push("_Carved\\Archives".into()),
            other: dir_table.push("_Carved\\Other".into()),
        };

        let start_time = Instant::now();
        let mut last_emit = Instant::now();
        let mut entries: Vec<FileEntry> = Vec::new();
        let mut category_counts = CategoryStats::default();
        let mut bad_sector_warnings: u64 = 0;
        let mut cancelled = false;

        let mut chunk_buf = vec![0u8; DEEP_CHUNK_BYTES];
        let mut pos: u64 = 0;
        let mut skip_until: u64 = 0;

        while pos < volume_size {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }

            // Advance past already-carved regions BEFORE reading from disk
            if pos < skip_until {
                pos = skip_until;
                if pos >= volume_size {
                    break;
                }
            }

            // Skip contiguous live allocated NTFS clusters BEFORE issuing disk reads
            if let Some((bpc, ref bm)) = ntfs_skip_bitmap {
                let mut skipped_clusters = 0u64;
                while pos < volume_size && bm.is_cluster_allocated(pos / bpc) {
                    pos = ((pos / bpc) + 1).saturating_mul(bpc);
                    skipped_clusters += 1;
                    if skipped_clusters.is_multiple_of(8192) {
                        if cancel.load(Ordering::Relaxed) {
                            cancelled = true;
                            break;
                        }
                        if last_emit.elapsed() >= PROGRESS_INTERVAL {
                            emit_progress(pos, volume_size, &entries, &category_counts, start_time, on_progress);
                            last_emit = Instant::now();
                        }
                    }
                }
                if cancelled || pos >= volume_size {
                    break;
                }
            }

            let want = ((volume_size - pos) as usize).min(DEEP_CHUNK_BYTES);
            let aligned_want = (want / SECTOR_STRIDE) * SECTOR_STRIDE;
            if aligned_want == 0 {
                break;
            }

            match reader.read_at(pos, &mut chunk_buf[..aligned_want]) {
                Ok(0) => break,
                Ok(n) => {
                    let usable = (n / SECTOR_STRIDE) * SECTOR_STRIDE;
                    if usable == 0 {
                        break;
                    }
                    let did_cancel = scan_buffer(
                        &chunk_buf[..usable],
                        pos,
                        reader.as_ref(),
                        &ntfs_skip_bitmap,
                        &dirs,
                        &cancel,
                        &mut skip_until,
                        &mut entries,
                        &mut category_counts,
                    );
                    if did_cancel {
                        cancelled = true;
                        break;
                    }
                    pos += usable as u64;
                }
                Err(RecoveryError::DeviceDisconnected) => {
                    return Err(RecoveryError::DeviceDisconnected);
                }
                Err(RecoveryError::BadSector { .. }) => {
                    // Fall back to 64 KB sub-chunks within this 4 MB window so healthy sectors
                    // adjacent to a bad sector are still scanned without 64x retry stalls!
                    let window_end = pos.saturating_add(aligned_want as u64).min(volume_size);
                    let mut sub_pos = pos;
                    while sub_pos < window_end {
                        if cancel.load(Ordering::Relaxed) {
                            cancelled = true;
                            break;
                        }
                        if sub_pos < skip_until {
                            sub_pos = skip_until.min(window_end);
                            continue;
                        }
                        let sub_want = ((window_end - sub_pos) as usize).min(BAD_SUBCHUNK_BYTES);
                        let sub_aligned = (sub_want / SECTOR_STRIDE) * SECTOR_STRIDE;
                        if sub_aligned == 0 {
                            break;
                        }
                        match reader.read_at(sub_pos, &mut chunk_buf[..sub_aligned]) {
                            Ok(n) if n >= SECTOR_STRIDE => {
                                let usable = (n / SECTOR_STRIDE) * SECTOR_STRIDE;
                                let did_cancel = scan_buffer(
                                    &chunk_buf[..usable],
                                    sub_pos,
                                    reader.as_ref(),
                                    &ntfs_skip_bitmap,
                                    &dirs,
                                    &cancel,
                                    &mut skip_until,
                                    &mut entries,
                                    &mut category_counts,
                                );
                                if did_cancel {
                                    cancelled = true;
                                    break;
                                }
                                sub_pos += usable as u64;
                            }
                            Ok(_) => break,
                            Err(RecoveryError::DeviceDisconnected) => {
                                return Err(RecoveryError::DeviceDisconnected);
                            }
                            Err(RecoveryError::BadSector { .. }) => {
                                bad_sector_warnings += 1;
                                sub_pos = sub_pos.saturating_add(sub_aligned as u64);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    pos = window_end;
                    if cancelled {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_progress(pos, volume_size, &entries, &category_counts, start_time, on_progress);
                last_emit = Instant::now();
            }
        }

        let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
        on_progress(ScanProgress {
            progress_pct: if cancelled {
                ((pos as f64 / volume_size.max(1) as f64) * 100.0).min(100.0) as f32
            } else {
                100.0
            },
            files_found: entries.len() as u64,
            bytes_scanned: pos.min(volume_size),
            mb_per_sec: (pos as f64 / (1024.0 * 1024.0)) / elapsed,
            category_counts,
        });

        Ok(ScanOutput {
            entries,
            dir_table,
            cancelled,
            bad_sector_warnings,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_buffer(
    buf: &[u8],
    base_off: u64,
    reader: &dyn VolumeReader,
    ntfs_skip_bitmap: &Option<(u64, NtfsClusterBitmap)>,
    dirs: &CarvedDirs,
    cancel: &AtomicBool,
    skip_until: &mut u64,
    entries: &mut Vec<FileEntry>,
    category_counts: &mut CategoryStats,
) -> bool {
    let mut rel = 0usize;
    while rel + SECTOR_STRIDE <= buf.len() {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        let cur_off = base_off + rel as u64;
        if cur_off < *skip_until {
            let jump = (*skip_until - cur_off) as usize;
            rel = rel.saturating_add(jump.max(SECTOR_STRIDE));
            continue;
        }

        // Skip live allocated NTFS clusters when bitmap is available
        if let Some((bpc, ref bm)) = ntfs_skip_bitmap {
            let lcn = cur_off / bpc;
            if bm.is_cluster_allocated(lcn) {
                *skip_until = (lcn + 1).saturating_mul(*bpc);
                rel += SECTOR_STRIDE;
                continue;
            }
        }

        let sector = &buf[rel..rel + SECTOR_STRIDE];
        // Fast skip all-zero sectors (TRIMmed / empty space) before signature checks
        if sector[0..16] == [0u8; 16] {
            rel += SECTOR_STRIDE;
            continue;
        }

        if let Some(hit) = detect_and_carve_at(sector, cur_off, reader) {
            let id = entries.len() as u32;
            let name = format!("carved_{:06}.{}", id + 1, hit.extension);
            let cat = FileCategory::from_filename(&name);
            let dir_idx = match cat {
                FileCategory::Images => dirs.images,
                FileCategory::Documents => dirs.docs,
                FileCategory::Video => dirs.video,
                FileCategory::Audio => dirs.audio,
                FileCategory::Archives => dirs.archives,
                FileCategory::Other => dirs.other,
            };
            category_counts.increment(cat);

            entries.push(FileEntry::new(
                id,
                name,
                dir_idx,
                true,
                hit.byte_len,
                None,
                RecoveryHealth::Good,
                Some(hit.confidence_note.to_string()),
                FileDataLocation::ByteRuns(vec![ByteRun {
                    disk_offset: Some(hit.disk_offset),
                    byte_len: hit.byte_len,
                }]),
            ));

            // Advance past carved file boundary (aligned up to next 512B sector)
            *skip_until = (hit.disk_offset + hit.byte_len).div_ceil(SECTOR_STRIDE as u64)
                * SECTOR_STRIDE as u64;
        }

        rel += SECTOR_STRIDE;
    }
    false
}

fn emit_progress(
    pos: u64,
    volume_size: u64,
    entries: &[FileEntry],
    category_counts: &CategoryStats,
    start_time: Instant,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) {
    let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
    let pct = ((pos as f64 / volume_size.max(1) as f64) * 100.0).min(100.0) as f32;
    on_progress(ScanProgress {
        progress_pct: pct,
        files_found: entries.len() as u64,
        bytes_scanned: pos.min(volume_size),
        mb_per_sec: (pos as f64 / (1024.0 * 1024.0)) / elapsed,
        category_counts: *category_counts,
    });
}

fn try_load_ntfs_bitmap(
    reader: &dyn VolumeReader,
    boot_buf: &[u8; 512],
) -> Option<(u64, NtfsClusterBitmap)> {
    let boot = NtfsBootSector::parse(boot_buf, reader.volume_size()).ok()?;
    let mft_start = boot.mft_start_offset()?;
    let mut rec0 = vec![0u8; boot.mft_record_size];
    reader.read_exact_at(mft_start, &mut rec0).ok()?;
    let parsed_mft =
        parse_mft_record(&mut rec0, boot.bytes_per_cluster, reader.volume_size()).ok()??;
    let FileDataLocation::ByteRuns(mft_runs) = parsed_mft.data_location? else {
        return None;
    };
    validate_mft_runs(&mft_runs, reader.volume_size()).ok()?;

    // Record 6 = $Bitmap
    let target_logical = 6 * boot.mft_record_size as u64;
    let mut cur = 0u64;
    let mut rec6_off = None;
    for r in &mft_runs {
        let next = cur.checked_add(r.byte_len)?;
        if target_logical >= cur && target_logical < next {
            rec6_off = r.disk_offset?.checked_add(target_logical - cur);
            break;
        }
        cur = next;
    }
    let rec6_off = rec6_off?;
    let mut rec6 = vec![0u8; boot.mft_record_size];
    reader.read_exact_at(rec6_off, &mut rec6).ok()?;
    let parsed_bm =
        parse_mft_record(&mut rec6, boot.bytes_per_cluster, reader.volume_size()).ok()??;
    let loc = parsed_bm.data_location?;
    let bm = NtfsClusterBitmap::load(
        reader,
        &loc,
        parsed_bm.file_size,
        boot.total_clusters,
        boot.bytes_per_cluster,
    )
    .ok()?;
    Some((boot.bytes_per_cluster, bm))
}
