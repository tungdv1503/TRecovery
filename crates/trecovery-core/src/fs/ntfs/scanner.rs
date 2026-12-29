//! Chunked NTFS Quick Scan orchestrator with bad-sector fallback and sequence-aware directory reconstruction.

use crate::error::{RecoveryError, Result};
use crate::fs::ntfs::bitmap::NtfsClusterBitmap;
use crate::fs::ntfs::boot_sector::NtfsBootSector;
use crate::fs::ntfs::data_runs::validate_mft_runs;
use crate::fs::ntfs::mft_record::parse_mft_record;
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileDataLocation, FileEntry, RecoveryHealth, ScanOutput,
    ScanProgress,
};
use crate::io::VolumeReader;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MFT_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const NTFS_ROOT_DIR_INDEX: u64 = 5;
const NTFS_BITMAP_RECORD_INDEX: u64 = 6;
const MAX_DIR_DEPTH: usize = 64;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

struct DirMeta {
    sequence: u16,
    is_deleted: bool,
    parent_index: u64,
    parent_sequence: u16,
    name: String,
}

struct PendingEntry {
    name: String,
    parent_index: u64,
    parent_sequence: u16,
    size: u64,
    modified_at: Option<i64>,
    health: RecoveryHealth,
    health_note: Option<String>,
    data_location: FileDataLocation,
}

/// Runs an NTFS Quick Scan over `reader` using strictly sequential 2 MB `$MFT` chunk reads.
pub fn scan_ntfs(
    reader: Arc<dyn VolumeReader>,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    let mut boot_buf = [0u8; 512];
    reader.read_exact_at(0, &mut boot_buf)?;
    let boot = NtfsBootSector::parse(&boot_buf, reader.volume_size())?;

    // Read Record 0 ($MFT) to resolve fragmented $MFT runs cleanly.
    let mft_start = boot
        .mft_start_offset()
        .ok_or_else(|| RecoveryError::CorruptMetadata("$MFT start offset overflow".into()))?;
    let mut rec0 = vec![0u8; boot.mft_record_size];
    reader.read_exact_at(mft_start, &mut rec0)?;
    let parsed_mft = parse_mft_record(&mut rec0, boot.bytes_per_cluster, reader.volume_size())?
        .ok_or_else(|| RecoveryError::CorruptMetadata("Record 0 ($MFT) is invalid".into()))?;

    let mft_runs = match parsed_mft.data_location {
        Some(FileDataLocation::ByteRuns(runs)) => runs,
        _ => {
            return Err(RecoveryError::CorruptMetadata(
                "Record 0 ($MFT) missing non-resident $DATA runs".into(),
            ))
        }
    };
    let total_mft_bytes = validate_mft_runs(&mft_runs, reader.volume_size())?;

    // Pass 1: Load Record 6 ($Bitmap) into RAM for zero-I/O cluster occupancy checks.
    let bitmap = load_bitmap_record(reader.as_ref(), &mft_runs, &boot)?;

    // Pass 2: Stream $MFT in 2 MB chunks with per-record fallback on BadSector.
    let start_time = Instant::now();
    let mut last_emit = Instant::now();
    let mut bytes_scanned: u64 = 0;
    let mut record_index: u64 = 0;
    let mut bad_sector_warnings: u64 = 0;
    let mut cancelled = false;
    let mut category_counts = CategoryStats::default();

    let mut dir_map: HashMap<u64, DirMeta> = HashMap::new();
    let mut pending_files: Vec<PendingEntry> = Vec::new();
    let rec_size = boot.mft_record_size;
    let aligned_chunk = (MFT_CHUNK_BYTES / rec_size).max(1) * rec_size;
    let mut chunk_buf = vec![0u8; aligned_chunk];

    'runs: for run in &mft_runs {
        let Some(run_base) = run.disk_offset else {
            continue;
        };
        let mut run_pos: u64 = 0;
        while run_pos < run.byte_len {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break 'runs;
            }

            let want = ((run.byte_len - run_pos) as usize).min(aligned_chunk);
            let want_records = want / rec_size;
            if want_records == 0 {
                break;
            }
            let read_len = want_records * rec_size;
            let disk_off = run_base + run_pos;

            match reader.read_at(disk_off, &mut chunk_buf[..read_len]) {
                Ok(n) => {
                    let full_recs = n / rec_size;
                    if full_recs == 0 {
                        break;
                    }
                    for i in 0..full_recs {
                        let slice = &mut chunk_buf[i * rec_size..(i + 1) * rec_size];
                        process_record(
                            record_index,
                            slice,
                            &boot,
                            reader.volume_size(),
                            bitmap.as_ref(),
                            &mut dir_map,
                            &mut pending_files,
                            &mut category_counts,
                        );
                        record_index += 1;
                    }
                    let consumed = (full_recs * rec_size) as u64;
                    bytes_scanned += consumed;
                    run_pos += consumed;
                }
                Err(RecoveryError::DeviceDisconnected) => {
                    return Err(RecoveryError::DeviceDisconnected);
                }
                Err(RecoveryError::BadSector { .. }) => {
                    // Fall back to per-record reads so a single bad sector never kills the scan.
                    let mut single = vec![0u8; rec_size];
                    for i in 0..want_records {
                        if cancel.load(Ordering::Relaxed) {
                            cancelled = true;
                            break 'runs;
                        }
                        let off = disk_off + (i * rec_size) as u64;
                        match reader.read_at(off, &mut single) {
                            Ok(n) if n == rec_size => {
                                process_record(
                                    record_index,
                                    &mut single,
                                    &boot,
                                    reader.volume_size(),
                                    bitmap.as_ref(),
                                    &mut dir_map,
                                    &mut pending_files,
                                    &mut category_counts,
                                );
                            }
                            Err(RecoveryError::DeviceDisconnected) => {
                                return Err(RecoveryError::DeviceDisconnected);
                            }
                            _ => {
                                bad_sector_warnings += 1;
                            }
                        }
                        record_index += 1;
                        bytes_scanned += rec_size as u64;
                    }
                    run_pos += read_len as u64;
                }
                Err(e) => return Err(e),
            }

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
                let pct = ((bytes_scanned as f64 / total_mft_bytes.max(1) as f64) * 100.0)
                    .min(100.0) as f32;
                on_progress(ScanProgress {
                    progress_pct: pct,
                    files_found: category_counts.all,
                    bytes_scanned,
                    mb_per_sec: (bytes_scanned as f64 / (1024.0 * 1024.0)) / elapsed,
                    category_counts,
                });
                last_emit = Instant::now();
            }
        }
    }

    // Release $Bitmap RAM immediately before Pass 3 path reconstruction.
    drop(bitmap);

    // Pass 3: Reconstruct paths into compact interned DirTable with sequence matching.
    let mut dir_table = DirTable::new();
    let mut resolved_cache: HashMap<(u64, u16), (u32, bool)> = HashMap::new();
    let mut entries = Vec::with_capacity(pending_files.len());

    for (idx, pending) in pending_files.into_iter().enumerate() {
        let (dir_idx, is_lost) = resolve_dir_idx(
            pending.parent_index,
            pending.parent_sequence,
            &dir_map,
            &mut resolved_cache,
            &mut dir_table,
        );
        entries.push(FileEntry::new(
            idx as u32,
            pending.name,
            dir_idx,
            is_lost,
            pending.size,
            pending.modified_at,
            pending.health,
            pending.health_note,
            pending.data_location,
        ));
    }

    let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
    on_progress(ScanProgress {
        progress_pct: if cancelled {
            ((bytes_scanned as f64 / total_mft_bytes.max(1) as f64) * 100.0).min(100.0) as f32
        } else {
            100.0
        },
        files_found: entries.len() as u64,
        bytes_scanned,
        mb_per_sec: (bytes_scanned as f64 / (1024.0 * 1024.0)) / elapsed,
        category_counts,
    });

    Ok(ScanOutput {
        entries,
        dir_table,
        cancelled,
        bad_sector_warnings,
    })
}

fn load_bitmap_record(
    reader: &dyn VolumeReader,
    mft_runs: &[ByteRun],
    boot: &NtfsBootSector,
) -> Result<Option<NtfsClusterBitmap>> {
    let target_logical = NTFS_BITMAP_RECORD_INDEX * boot.mft_record_size as u64;
    let Some(disk_off) = resolve_logical_offset(mft_runs, target_logical) else {
        return Ok(None);
    };

    let mut rec = vec![0u8; boot.mft_record_size];
    if reader.read_exact_at(disk_off, &mut rec).is_err() {
        return Ok(None);
    }
    let Ok(Some(parsed)) = parse_mft_record(&mut rec, boot.bytes_per_cluster, reader.volume_size())
    else {
        return Ok(None);
    };
    let Some(loc) = parsed.data_location else {
        return Ok(None);
    };

    let bm = NtfsClusterBitmap::load(
        reader,
        &loc,
        parsed.file_size,
        boot.total_clusters,
        boot.bytes_per_cluster,
    )?;
    Ok(Some(bm))
}

fn resolve_logical_offset(runs: &[ByteRun], logical_offset: u64) -> Option<u64> {
    let mut cur = 0u64;
    for run in runs {
        let next = cur.checked_add(run.byte_len)?;
        if logical_offset >= cur && logical_offset < next {
            let delta = logical_offset - cur;
            return run.disk_offset?.checked_add(delta);
        }
        cur = next;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn process_record(
    record_index: u64,
    slice: &mut [u8],
    boot: &NtfsBootSector,
    volume_size: u64,
    bitmap: Option<&NtfsClusterBitmap>,
    dir_map: &mut HashMap<u64, DirMeta>,
    pending_files: &mut Vec<PendingEntry>,
    category_counts: &mut CategoryStats,
) {
    let Ok(Some(parsed)) = parse_mft_record(slice, boot.bytes_per_cluster, volume_size) else {
        return;
    };

    let Some(fname) = parsed.file_name else {
        return;
    };

    // Index BOTH live and deleted directories so deleted nested folders still resolve!
    if parsed.is_directory {
        dir_map.insert(
            record_index,
            DirMeta {
                sequence: parsed.sequence_number,
                is_deleted: !parsed.is_in_use,
                parent_index: fname.parent_mft_index,
                parent_sequence: fname.parent_sequence,
                name: fname.name,
            },
        );
        return;
    }

    // Skip live files and NTFS system metadata files (records 0..16, names starting with '$').
    if parsed.is_in_use || record_index < 16 || fname.name.starts_with('$') {
        return;
    }

    let Some(data_location) = parsed.data_location else {
        return;
    };

    let (health, health_note) = match &data_location {
        FileDataLocation::Unsupported { reason } => {
            (RecoveryHealth::Unsupported, Some(reason.clone()))
        }
        _ => {
            let h = bitmap
                .map(|bm| bm.assess_health(&data_location))
                .unwrap_or(RecoveryHealth::Partial);
            (h, None)
        }
    };

    let cat = crate::fs::types::FileCategory::from_filename(&fname.name);
    category_counts.increment(cat);

    pending_files.push(PendingEntry {
        name: fname.name,
        parent_index: fname.parent_mft_index,
        parent_sequence: fname.parent_sequence,
        size: parsed.file_size,
        modified_at: parsed.modified_at,
        health,
        health_note,
        data_location,
    });
}

fn resolve_dir_idx(
    parent_index: u64,
    parent_seq: u16,
    dir_map: &HashMap<u64, DirMeta>,
    cache: &mut HashMap<(u64, u16), (u32, bool)>,
    dir_table: &mut DirTable,
) -> (u32, bool) {
    if parent_index == NTFS_ROOT_DIR_INDEX {
        return (DirTable::ROOT_IDX, false);
    }
    if let Some(&cached) = cache.get(&(parent_index, parent_seq)) {
        return cached;
    }

    let mut segments: Vec<&str> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cur_idx = parent_index;
    let mut cur_seq = parent_seq;
    let mut lost = false;

    for _ in 0..MAX_DIR_DEPTH {
        if cur_idx == NTFS_ROOT_DIR_INDEX {
            break;
        }
        if !visited.insert(cur_idx) {
            lost = true;
            break;
        }
        let Some(meta) = dir_map.get(&cur_idx) else {
            lost = true;
            break;
        };

        // Live directory matches exact sequence; NTFS increments a directory's sequence
        // number by 1 upon deletion, so children of deleted folders carry `meta.sequence - 1`.
        let seq_ok = if meta.is_deleted {
            cur_seq == meta.sequence || cur_seq == meta.sequence.wrapping_sub(1)
        } else {
            cur_seq == meta.sequence
        };
        if !seq_ok {
            lost = true;
            break;
        }

        segments.push(meta.name.as_str());
        cur_idx = meta.parent_index;
        cur_seq = meta.parent_sequence;
    }

    if segments.len() >= MAX_DIR_DEPTH && cur_idx != NTFS_ROOT_DIR_INDEX {
        lost = true;
    }

    let result = if lost || segments.is_empty() {
        (DirTable::LOST_FILES_IDX, true)
    } else {
        segments.reverse();
        let full_path = segments.join("\\");
        let id = dir_table.push(full_path);
        (id, false)
    };

    cache.insert((parent_index, parent_seq), result);
    result
}
