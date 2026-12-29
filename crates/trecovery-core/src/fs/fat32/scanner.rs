//! FAT32 Quick Scan BFS directory walker with `DIR_FstClusHI` guard and cycle protection.

use crate::error::{RecoveryError, Result};
use crate::fs::fat32::boot_sector::Fat32BootSector;
use crate::fs::fat32::fat_table::Fat32Table;
use crate::fs::fat32::lfn::{decode_short_name, reconstruct_lfn};
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
use crate::io::VolumeReader;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;
const MAX_DIR_DEPTH: usize = 64;
const MAX_DIR_CLUSTERS: usize = 4096;
const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

struct DirTask {
    start_cluster: u32,
    dir_idx: u32,
    path_prefix: String,
    depth: usize,
    is_deleted_dir: bool,
}

/// Runs a FAT32 Quick Scan over `reader`.
pub fn scan_fat32(
    reader: Arc<dyn VolumeReader>,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    let mut boot_buf = [0u8; 512];
    reader.read_exact_at(0, &mut boot_buf)?;
    let boot = Fat32BootSector::parse(&boot_buf, reader.volume_size())?;
    let fat = Fat32Table::load(reader.as_ref(), &boot)?;

    let start_time = Instant::now();
    let mut last_emit = Instant::now();
    let mut dir_table = DirTable::new();
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut category_counts = CategoryStats::default();
    let mut visited_clusters: HashSet<u32> = HashSet::new();
    let mut bad_sector_warnings: u64 = 0;
    let mut bytes_scanned: u64 = 0;
    let mut cancelled = false;

    let mut queue = VecDeque::new();
    queue.push_back(DirTask {
        start_cluster: boot.root_cluster,
        dir_idx: DirTable::ROOT_IDX,
        path_prefix: String::new(),
        depth: 0,
        is_deleted_dir: false,
    });

    while let Some(task) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        if task.depth > MAX_DIR_DEPTH || !visited_clusters.insert(task.start_cluster) {
            continue;
        }

        let clusters = if task.is_deleted_dir {
            vec![task.start_cluster]
        } else {
            fat.follow_chain(task.start_cluster, MAX_DIR_CLUSTERS)
        };

        let mut dir_bytes = Vec::new();
        for cluster in clusters {
            if dir_bytes.len() >= MAX_DIR_BYTES {
                break;
            }
            let Some(off) = boot.cluster_to_disk_offset(cluster) else {
                continue;
            };
            let take = (boot.bytes_per_cluster as usize).min(MAX_DIR_BYTES - dir_bytes.len());
            let mut buf = Vec::new();
            if buf.try_reserve_exact(take).is_err() {
                break;
            }
            buf.resize(take, 0);
            match reader.read_at(off, &mut buf) {
                Ok(n) => {
                    bytes_scanned += n as u64;
                    if dir_bytes.try_reserve(n).is_err() {
                        break;
                    }
                    dir_bytes.extend_from_slice(&buf[..n]);
                }
                Err(RecoveryError::DeviceDisconnected) => {
                    return Err(RecoveryError::DeviceDisconnected);
                }
                Err(RecoveryError::BadSector { .. }) => {
                    bad_sector_warnings += 1;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        let raw_entries: &[[u8; 32]] = dir_bytes.as_chunks::<32>().0;

        // For deleted subdirectories, verify the cluster begins with valid `.` and `..` entries
        // so truncated/reused clusters never parse arbitrary file data as directory records.
        if task.is_deleted_dir && !looks_like_fat_directory(raw_entries) {
            continue;
        }

        for (i, raw) in raw_entries.iter().enumerate() {
            let first = raw[0];
            if first == 0x00 {
                break;
            }
            let attr = raw[11];
            if attr == ATTR_LFN || (attr & ATTR_VOLUME_ID) != 0 {
                continue;
            }

            let is_deleted = first == 0xE5 || task.is_deleted_dir;
            let short_11: [u8; 11] = raw[0..11].try_into().unwrap();
            let short_name = decode_short_name(&short_11, first == 0xE5);
            if short_name == "." || short_name == ".." {
                continue;
            }

            let name = reconstruct_lfn(raw_entries, i, first == 0xE5).unwrap_or(short_name);
            let fst_clus_hi = u16::from_le_bytes([raw[20], raw[21]]) as u32;
            let fst_clus_lo = u16::from_le_bytes([raw[26], raw[27]]) as u32;
            let first_cluster = (fst_clus_hi << 16) | fst_clus_lo;
            let file_size = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as u64;
            let modified_at = dos_datetime_to_unix(
                u16::from_le_bytes([raw[24], raw[25]]),
                u16::from_le_bytes([raw[22], raw[23]]),
            );

            if (attr & ATTR_DIRECTORY) != 0 {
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
                        is_deleted_dir: is_deleted,
                    });
                }
                continue;
            }

            if !is_deleted {
                continue;
            }

            let (data_location, mut health, mut note) = if file_size == 0 {
                (FileDataLocation::Inline(Box::new([])), RecoveryHealth::Good, None)
            } else if let Some(disk_offset) = boot.cluster_to_disk_offset(first_cluster) {
                let cluster_count = file_size.div_ceil(boot.bytes_per_cluster);
                let span_bytes = cluster_count
                    .saturating_mul(boot.bytes_per_cluster)
                    .min(reader.volume_size().saturating_sub(disk_offset));
                let health = fat.assess_contiguous_health(first_cluster, cluster_count);
                let note = if cluster_count > 1 {
                    Some("FAT32 deleted cluster chain is zeroed by Windows; contiguous layout assumed".into())
                } else {
                    None
                };
                (
                    FileDataLocation::ByteRuns(vec![ByteRun {
                        disk_offset: Some(disk_offset),
                        byte_len: span_bytes,
                    }]),
                    health,
                    note,
                )
            } else {
                (
                    FileDataLocation::Unsupported {
                        reason: "FAT32 deleted entry has invalid or zeroed starting cluster".into(),
                    },
                    RecoveryHealth::Overwritten,
                    Some("Invalid starting cluster".into()),
                )
            };

            // Windows 10/11 zeroes DIR_FstClusHI (upper 16 bits) on FAT32 delete.
            // On volumes with >65,535 clusters, never report green Good when high word is zero.
            if boot.total_clusters > 65_535 && fst_clus_hi == 0 && fst_clus_lo != 0 {
                if health == RecoveryHealth::Good {
                    health = RecoveryHealth::Partial;
                }
                note = Some(
                    "Windows zeroes upper 16 bits of FAT32 cluster on delete (>256 MB volume); verify preview before trusting".into(),
                );
            }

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

fn looks_like_fat_directory(entries: &[[u8; 32]]) -> bool {
    if entries.len() < 2 {
        return false;
    }
    let dot_ok = &entries[0][0..11] == b".          " && (entries[0][11] & ATTR_DIRECTORY) != 0;
    let dotdot_ok = &entries[1][0..11] == b"..         " && (entries[1][11] & ATTR_DIRECTORY) != 0;
    dot_ok && dotdot_ok
}

pub(crate) fn dos_datetime_to_unix(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let year = ((date >> 9) & 0x7F) as i64 + 1980;
    let month = ((date >> 5) & 0x0F) as i64;
    let day = (date & 0x1F) as i64;
    let hour = ((time >> 11) & 0x1F) as i64;
    let minute = ((time >> 5) & 0x3F) as i64;
    let second = ((time & 0x1F) as i64) * 2;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
