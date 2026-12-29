//! Sector-aligned Deep Scan (File Carving) engine with zero-I/O live-cluster/block skipping
//! (NTFS `$Bitmap` + APFS live extent intervals), 4Kn-safe `AlignedBuffer` 4 MB fast path,
//! 64 KB bad-sector sub-chunk fallback, throttled progress reporting, and partial-result cancellation.

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::scanner::{collect_container_live_intervals, find_live_interval_end};
use crate::fs::ntfs::bitmap::NtfsClusterBitmap;
use crate::fs::ntfs::boot_sector::NtfsBootSector;
use crate::fs::ntfs::data_runs::validate_mft_runs;
use crate::fs::ntfs::mft_record::parse_mft_record;
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
use crate::io::aligned_reader::AlignedBuffer;
use crate::io::VolumeReader;
use crate::scanner::carver::signatures::detect_and_carve_at;
use crate::scanner::{ScanEngine, ScanMode, ScanOptions};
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

enum LiveSkipMap {
    None,
    Ntfs {
        bpc: u64,
        bitmap: NtfsClusterBitmap,
    },
    Apfs {
        block_size: u64,
        live_intervals: Vec<(u64, u64)>,
    },
}

impl LiveSkipMap {
    /// If `byte_off` sits inside an allocated live cluster/block, returns the exclusive byte offset
    /// right after that live region so the scanner can jump past it cleanly.
    #[inline]
    fn live_region_end(&self, byte_off: u64) -> Option<u64> {
        match self {
            LiveSkipMap::None => None,
            LiveSkipMap::Ntfs { bpc, bitmap } => {
                let lcn = byte_off / *bpc;
                if bitmap.is_cluster_allocated(lcn) {
                    Some((lcn + 1).saturating_mul(*bpc))
                } else {
                    None
                }
            }
            LiveSkipMap::Apfs {
                block_size,
                live_intervals,
            } => {
                let blk = byte_off / *block_size;
                find_live_interval_end(live_intervals, blk)
                    .map(|end_blk| end_blk.saturating_mul(*block_size))
            }
        }
    }
}

/// Deep Scan engine scanning unallocated/raw sectors by binary file signatures (Magic Bytes).
/// Works even on Quick-Formatted volumes, corrupted MFT/FAT tables, FAT32 >256 MB, and unencrypted APFS.
pub struct DeepCarveEngine;

impl DeepCarveEngine {
    pub fn scan_with_options(
        &self,
        reader: Arc<dyn VolumeReader>,
        _options: ScanOptions,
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

        // Upfront encryption checks: reject BitLocker (-FVE-FS-) and encrypted/mixed-encrypted APFS!
        let mut boot_buf = [0u8; 512];
        let has_boot = reader.read_exact_at(0, &mut boot_buf).is_ok();
        if has_boot && &boot_buf[3..11] == b"-FVE-FS-" {
            return Err(RecoveryError::BitLockerLocked);
        }

        let live_skip = if has_boot && &boot_buf[32..36] == b"NXSB" {
            match collect_container_live_intervals(Arc::clone(&reader), &cancel)? {
                Some(live_map) => LiveSkipMap::Apfs {
                    block_size: live_map.block_size,
                    live_intervals: live_map.intervals,
                },
                None => LiveSkipMap::None,
            }
        } else if has_boot {
            match try_load_ntfs_bitmap(reader.as_ref(), &boot_buf) {
                Some((bpc, bitmap)) => LiveSkipMap::Ntfs { bpc, bitmap },
                None => LiveSkipMap::None,
            }
        } else {
            LiveSkipMap::None
        };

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

        // 4096-byte aligned 4 MB buffer + io_align keeps AlignedReader on its 1-syscall fast path
        // across both 512B and 4Kn drives!
        let io_align = (reader.sector_size().max(SECTOR_STRIDE as u32)) as u64;
        let mut aligned_buf = AlignedBuffer::new(DEEP_CHUNK_BYTES);
        let chunk_buf = aligned_buf.as_mut_slice();

        let mut pos: u64 = 0;
        let mut skip_until: u64 = 0;

        while pos < volume_size {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }

            if pos < skip_until {
                pos = skip_until;
                if pos >= volume_size {
                    break;
                }
            }

            // Skip contiguous live allocated clusters/blocks BEFORE issuing disk reads
            let mut skipped_steps = 0u64;
            while pos < volume_size {
                let Some(next_end) = live_skip.live_region_end(pos) else {
                    break;
                };
                if next_end <= pos {
                    break;
                }
                pos = next_end;
                skipped_steps += 1;
                if skipped_steps.is_multiple_of(8192) {
                    if cancel.load(Ordering::Relaxed) {
                        cancelled = true;
                        break;
                    }
                    if last_emit.elapsed() >= PROGRESS_INTERVAL {
                        emit_progress(
                            pos,
                            volume_size,
                            &entries,
                            &category_counts,
                            start_time,
                            on_progress,
                        );
                        last_emit = Instant::now();
                    }
                }
            }
            if cancelled || pos >= volume_size {
                break;
            }

            // Align disk read start down to `io_align` (4096 on 4Kn) while ensuring `skip_until`
            // prevents re-scanning any bytes before `pos` inside `scan_buffer`.
            let read_pos = (pos / io_align) * io_align;
            if skip_until < pos {
                skip_until = pos;
            }

            let avail = (volume_size - read_pos).min(DEEP_CHUNK_BYTES as u64);
            let aligned_want = ((avail / io_align) * io_align) as usize;
            let read_want = if aligned_want > 0 {
                aligned_want
            } else {
                ((avail as usize) / SECTOR_STRIDE) * SECTOR_STRIDE
            };
            if read_want == 0 {
                break;
            }

            match reader.read_at(read_pos, &mut chunk_buf[..read_want]) {
                Ok(0) => break,
                Ok(n) => {
                    let usable = (n / SECTOR_STRIDE) * SECTOR_STRIDE;
                    if usable == 0 {
                        break;
                    }
                    let did_cancel = scan_buffer(
                        &chunk_buf[..usable],
                        read_pos,
                        reader.as_ref(),
                        &live_skip,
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
                    let next_pos = read_pos + usable as u64;
                    if next_pos <= pos {
                        break;
                    }
                    pos = next_pos;
                }
                Err(RecoveryError::DeviceDisconnected) => {
                    return Err(RecoveryError::DeviceDisconnected);
                }
                Err(RecoveryError::BadSector { .. }) => {
                    // Fall back to 64 KB aligned sub-chunks within this 4 MB window.
                    let window_end = read_pos.saturating_add(read_want as u64).min(volume_size);
                    let mut sub_pos = read_pos;
                    while sub_pos < window_end {
                        if cancel.load(Ordering::Relaxed) {
                            cancelled = true;
                            break;
                        }
                        if sub_pos < skip_until {
                            let next = (skip_until / io_align) * io_align;
                            if next > sub_pos {
                                sub_pos = next.min(window_end);
                                continue;
                            }
                        }
                        let sub_avail = (window_end - sub_pos).min(BAD_SUBCHUNK_BYTES as u64);
                        let sub_aligned = ((sub_avail / io_align) * io_align) as usize;
                        let sub_want = if sub_aligned > 0 {
                            sub_aligned
                        } else {
                            ((sub_avail as usize) / SECTOR_STRIDE) * SECTOR_STRIDE
                        };
                        if sub_want == 0 {
                            break;
                        }
                        match reader.read_at(sub_pos, &mut chunk_buf[..sub_want]) {
                            Ok(n) if n >= SECTOR_STRIDE => {
                                let usable = (n / SECTOR_STRIDE) * SECTOR_STRIDE;
                                let did_cancel = scan_buffer(
                                    &chunk_buf[..usable],
                                    sub_pos,
                                    reader.as_ref(),
                                    &live_skip,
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
                                sub_pos = sub_pos.saturating_add(sub_want as u64);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    if window_end <= pos {
                        break;
                    }
                    pos = window_end;
                    if cancelled {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_progress(
                    pos,
                    volume_size,
                    &entries,
                    &category_counts,
                    start_time,
                    on_progress,
                );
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
        self.scan_with_options(reader, ScanOptions::default(), cancel, on_progress)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_buffer(
    buf: &[u8],
    base_off: u64,
    reader: &dyn VolumeReader,
    live_skip: &LiveSkipMap,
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
            let aligned_jump = jump.div_ceil(SECTOR_STRIDE) * SECTOR_STRIDE;
            rel = rel.saturating_add(aligned_jump.max(SECTOR_STRIDE));
            continue;
        }

        if let Some(live_end) = live_skip.live_region_end(cur_off) {
            *skip_until = live_end;
            rel += SECTOR_STRIDE;
            continue;
        }

        let sector = &buf[rel..rel + SECTOR_STRIDE];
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
