//! exFAT Quick Scan entry-set walker supporting live `NoFatChain == 0` folders and deleted sets.

use crate::error::{RecoveryError, Result};
use crate::fs::exfat::bitmap::ExFatAllocationBitmap;
use crate::fs::exfat::boot_sector::ExFatBootSector;
use crate::fs::exfat::fat_table::ExFatTable;
use crate::fs::fat32::scanner::dos_datetime_to_unix;
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
use crate::io::VolumeReader;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ENTRY_ALLOC_BITMAP: u8 = 0x81;
const ENTRY_FILE_LIVE: u8 = 0x85;
const ENTRY_FILE_DELETED: u8 = 0x05;
const ENTRY_STREAM_LIVE: u8 = 0xC0;
const ENTRY_STREAM_DELETED: u8 = 0x40;
const ENTRY_NAME_LIVE: u8 = 0xC1;
const ENTRY_NAME_DELETED: u8 = 0x41;

const FLAG_NO_FAT_CHAIN: u8 = 0x02;
const ATTR_DIRECTORY: u16 = 0x0010;
const MAX_DIR_DEPTH: usize = 64;
const MAX_DIR_CLUSTERS: usize = 4096;
const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXFAT_NAME_CHARS: usize = 255;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

struct DirTask {
    start_cluster: u32,
    dir_idx: u32,
    path_prefix: String,
    depth: usize,
    is_deleted_dir: bool,
    no_fat_chain: bool,
    data_length: u64,
}

/// Runs an exFAT Quick Scan over `reader`.
pub fn scan_exfat(
    reader: Arc<dyn VolumeReader>,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    let mut boot_buf = [0u8; 512];
    reader.read_exact_at(0, &mut boot_buf)?;
    let boot = ExFatBootSector::parse(&boot_buf, reader.volume_size())?;
    let fat = ExFatTable::load(reader.as_ref(), &boot)?;

    let start_time = Instant::now();
    let mut last_emit = Instant::now();
    let mut dir_table = DirTable::new();
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut category_counts = CategoryStats::default();
    let mut visited_clusters: HashSet<u32> = HashSet::new();
    let mut bad_sector_warnings: u64 = 0;
    let mut bytes_scanned: u64 = 0;
    let mut cancelled = false;

    // Read root directory first to locate Allocation Bitmap (0x81).
    let root_clusters = fat.follow_chain(boot.root_directory_cluster, MAX_DIR_CLUSTERS);
    let root_bytes = read_dir_clusters(
        reader.as_ref(),
        &boot,
        &root_clusters,
        &mut bytes_scanned,
        &mut bad_sector_warnings,
    )?;
    let bitmap = locate_and_load_bitmap(reader.as_ref(), &boot, &root_bytes)?;

    let mut queue = VecDeque::new();
    queue.push_back(DirTask {
        start_cluster: boot.root_directory_cluster,
        dir_idx: DirTable::ROOT_IDX,
        path_prefix: String::new(),
        depth: 0,
        is_deleted_dir: false,
        no_fat_chain: false,
        data_length: 0,
    });

    let mut is_first_root = true;

    while let Some(task) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        if task.depth > MAX_DIR_DEPTH || !visited_clusters.insert(task.start_cluster) {
            continue;
        }

        let dir_bytes = if is_first_root {
            is_first_root = false;
            root_bytes.clone()
        } else {
            let clusters = resolve_dir_clusters(&boot, &fat, &task);
            read_dir_clusters(
                reader.as_ref(),
                &boot,
                &clusters,
                &mut bytes_scanned,
                &mut bad_sector_warnings,
            )?
        };

        let raw_entries: &[[u8; 32]] = dir_bytes.as_chunks::<32>().0;

        let mut i = 0usize;
        while i < raw_entries.len() {
            let etype = raw_entries[i][0];
            if etype == 0x00 {
                break;
            }
            if etype != ENTRY_FILE_LIVE && etype != ENTRY_FILE_DELETED {
                i += 1;
                continue;
            }

            let file_is_deleted = etype == ENTRY_FILE_DELETED;
            let secondary_count = raw_entries[i][1] as usize;
            let file_attrs = u16::from_le_bytes([raw_entries[i][4], raw_entries[i][5]]);
            let mod_time = u16::from_le_bytes([raw_entries[i][12], raw_entries[i][13]]);
            let mod_date = u16::from_le_bytes([raw_entries[i][14], raw_entries[i][15]]);
            let modified_at = dos_datetime_to_unix(mod_date, mod_time);

            if secondary_count < 2 || i + secondary_count >= raw_entries.len() {
                i += 1;
                continue;
            }

            let expected_stream = if file_is_deleted {
                ENTRY_STREAM_DELETED
            } else {
                ENTRY_STREAM_LIVE
            };
            let expected_name = if file_is_deleted {
                ENTRY_NAME_DELETED
            } else {
                ENTRY_NAME_LIVE
            };

            let stream = &raw_entries[i + 1];
            if stream[0] != expected_stream {
                i += 1;
                continue;
            }

            let stream_flags = stream[1];
            let no_fat_chain = (stream_flags & FLAG_NO_FAT_CHAIN) != 0;
            let name_len = (stream[3] as usize).min(MAX_EXFAT_NAME_CHARS);
            let valid_data_len = u64::from_le_bytes(stream[8..16].try_into().unwrap());
            let first_cluster = u32::from_le_bytes(stream[20..24].try_into().unwrap());
            let data_length = u64::from_le_bytes(stream[24..32].try_into().unwrap());
            let file_size = if valid_data_len > 0 && valid_data_len <= data_length {
                valid_data_len
            } else {
                data_length
            };

            let mut utf16 = Vec::with_capacity(name_len);
            for sec_idx in 2..=secondary_count {
                let ne = &raw_entries[i + sec_idx];
                if ne[0] != expected_name {
                    break;
                }
                for chunk in ne[2..32].as_chunks::<2>().0 {
                    if utf16.len() >= name_len {
                        break;
                    }
                    utf16.push(u16::from_le_bytes(*chunk));
                }
            }
            let name = String::from_utf16_lossy(&utf16);
            i += secondary_count + 1;

            if name.is_empty() {
                continue;
            }

            let effective_deleted = file_is_deleted || task.is_deleted_dir;
            if (file_attrs & ATTR_DIRECTORY) != 0 {
                if first_cluster >= 2 && task.depth < MAX_DIR_DEPTH {
                    let sub_path = if task.path_prefix.is_empty() {
                        name
                    } else {
                        format!("{}\\{name}", task.path_prefix)
                    };
                    let sub_dir_idx = dir_table.push(sub_path.clone());
                    queue.push_back(DirTask {
                        start_cluster: first_cluster,
                        dir_idx: sub_dir_idx,
                        path_prefix: sub_path,
                        depth: task.depth + 1,
                        is_deleted_dir: effective_deleted,
                        no_fat_chain,
                        data_length,
                    });
                }
                continue;
            }

            if !effective_deleted {
                continue;
            }

            let (data_location, health, note) = build_exfat_location(
                &boot,
                &fat,
                bitmap.as_ref(),
                reader.volume_size(),
                first_cluster,
                file_size,
                no_fat_chain,
            );

            category_counts.increment(FileCategory::from_filename(&name));
            entries.push(FileEntry::new(
                entries.len() as u32,
                name,
                task.dir_idx,
                false,
                file_size,
                modified_at,
                health,
                note,
                data_location,
            ));
        }

        if last_emit.elapsed() >= PROGRESS_INTERVAL {
            let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
            on_progress(ScanProgress {
                progress_pct: 50.0,
                files_found: entries.len() as u64,
                bytes_scanned,
                mb_per_sec: (bytes_scanned as f64 / (1024.0 * 1024.0)) / elapsed,
                category_counts,
            });
            last_emit = Instant::now();
        }
    }

    let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
    on_progress(ScanProgress {
        progress_pct: if cancelled { 50.0 } else { 100.0 },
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

fn locate_and_load_bitmap(
    reader: &dyn VolumeReader,
    boot: &ExFatBootSector,
    root_bytes: &[u8],
) -> Result<Option<ExFatAllocationBitmap>> {
    for raw in root_bytes.as_chunks::<32>().0 {
        if raw[0] == ENTRY_ALLOC_BITMAP {
            let first_cluster = u32::from_le_bytes(raw[20..24].try_into().unwrap());
            let data_length = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            let bm = ExFatAllocationBitmap::load(reader, boot, first_cluster, data_length)?;
            return Ok(Some(bm));
        }
    }
    Ok(None)
}

fn resolve_dir_clusters(boot: &ExFatBootSector, fat: &ExFatTable, task: &DirTask) -> Vec<u32> {
    if task.no_fat_chain {
        let count = task
            .data_length
            .div_ceil(boot.bytes_per_cluster)
            .clamp(1, MAX_DIR_CLUSTERS as u64) as u32;
        (0..count)
            .filter_map(|i| task.start_cluster.checked_add(i))
            .collect()
    } else if task.is_deleted_dir {
        let chain = fat.follow_chain(task.start_cluster, MAX_DIR_CLUSTERS);
        if chain.is_empty() {
            vec![task.start_cluster]
        } else {
            chain
        }
    } else {
        fat.follow_chain(task.start_cluster, MAX_DIR_CLUSTERS)
    }
}

fn read_dir_clusters(
    reader: &dyn VolumeReader,
    boot: &ExFatBootSector,
    clusters: &[u32],
    bytes_scanned: &mut u64,
    bad_sector_warnings: &mut u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for &c in clusters {
        if out.len() >= MAX_DIR_BYTES {
            break;
        }
        let Some(off) = boot.cluster_to_disk_offset(c) else {
            continue;
        };
        let take = (boot.bytes_per_cluster as usize).min(MAX_DIR_BYTES - out.len());
        let mut buf = Vec::new();
        if buf.try_reserve_exact(take).is_err() {
            break;
        }
        buf.resize(take, 0);
        match reader.read_at(off, &mut buf) {
            Ok(n) => {
                *bytes_scanned += n as u64;
                if out.try_reserve(n).is_err() {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(RecoveryError::BadSector { .. }) => {
                *bad_sector_warnings += 1;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn build_exfat_location(
    boot: &ExFatBootSector,
    fat: &ExFatTable,
    bitmap: Option<&ExFatAllocationBitmap>,
    volume_size: u64,
    first_cluster: u32,
    file_size: u64,
    no_fat_chain: bool,
) -> (FileDataLocation, RecoveryHealth, Option<String>) {
    if file_size == 0 {
        return (FileDataLocation::Inline(Box::new([])), RecoveryHealth::Good, None);
    }
    let Some(start_off) = boot.cluster_to_disk_offset(first_cluster) else {
        return (
            FileDataLocation::Unsupported {
                reason: "exFAT deleted entry has invalid starting cluster".into(),
            },
            RecoveryHealth::Overwritten,
            Some("Invalid starting cluster".into()),
        );
    };

    let needed_clusters = file_size.div_ceil(boot.bytes_per_cluster);

    if no_fat_chain || needed_clusters == 1 {
        let span_bytes = needed_clusters
            .saturating_mul(boot.bytes_per_cluster)
            .min(volume_size.saturating_sub(start_off));
        let health = bitmap
            .map(|bm| bm.assess_contiguous(first_cluster, needed_clusters))
            .unwrap_or(RecoveryHealth::Partial);
        return (
            FileDataLocation::ByteRuns(vec![ByteRun {
                disk_offset: Some(start_off),
                byte_len: span_bytes,
            }]),
            health,
            None,
        );
    }

    // Fragmented file (NoFatChain == 0): follow FAT chain if still intact; otherwise estimate
    // contiguous layout and cap health at Partial with fragmentation warning.
    let chain = fat.follow_chain(first_cluster, (needed_clusters as usize).min(65_536));
    if chain.len() as u64 >= needed_clusters {
        let mut runs = Vec::new();
        for &c in &chain[..needed_clusters as usize] {
            if let Some(off) = boot.cluster_to_disk_offset(c) {
                runs.push(ByteRun {
                    disk_offset: Some(off),
                    byte_len: boot.bytes_per_cluster,
                });
            }
        }
        let health = bitmap
            .map(|bm| bm.assess_clusters(&chain[..needed_clusters as usize]))
            .unwrap_or(RecoveryHealth::Partial);
        return (FileDataLocation::ByteRuns(runs), health, None);
    }

    let span_bytes = needed_clusters
        .saturating_mul(boot.bytes_per_cluster)
        .min(volume_size.saturating_sub(start_off));
    let mut health = bitmap
        .map(|bm| bm.assess_contiguous(first_cluster, needed_clusters))
        .unwrap_or(RecoveryHealth::Partial);
    if health == RecoveryHealth::Good {
        health = RecoveryHealth::Partial;
    }
    (
        FileDataLocation::ByteRuns(vec![ByteRun {
            disk_offset: Some(start_off),
            byte_len: span_bytes,
        }]),
        health,
        Some(
            "exFAT fragmented file (NoFatChain=0) had its FAT chain cleared on delete; contiguous layout assumed".into(),
        ),
    )
}
