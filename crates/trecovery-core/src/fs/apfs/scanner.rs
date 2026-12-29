//! APFS Quick Scan orchestrator: live FS Root B-Tree traversal + O(1)-pruned CoW historical
//! checkpoint diffing for deleted-file recovery + container live-block interval builder for Deep Scan.

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::btree::{walk_leaves, BTreeWalkLimits, NodeStorage};
use crate::fs::apfs::container::{load_checkpoints, MAX_HISTORICAL_CHECKPOINTS};
use crate::fs::apfs::omap::OmapTree;
use crate::fs::apfs::volume::{
    parse_fs_record, resolve_volumes_at_checkpoint, ApfsDirRec, ApfsFileExtent, ApfsFsRecord,
    ApfsInode,
};
use crate::fs::apfs::{APFS_ROOT_DIR_OID, S_IFDIR, S_IFMT, S_IFREG};
use crate::fs::types::{
    ByteRun, CategoryStats, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth,
    ScanOutput, ScanProgress,
};
use crate::io::VolumeReader;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_APFS_ENTRIES: usize = 1_000_000;
pub const MAX_EXTENTS_PER_FILE: usize = 65_536;
const MAX_DIR_DEPTH: usize = 64;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

struct DirMeta {
    parent_oid: u64,
    name: String,
}

struct ParsedTreePass {
    inodes: HashMap<u64, ApfsInode>,
    dir_recs: Vec<ApfsDirRec>,
    extents: HashMap<u64, Vec<ApfsFileExtent>>,
    compressed_inodes: HashSet<u64>,
    visited_paddrs: HashSet<u64>,
    records_seen: u64,
}

/// Scans an unencrypted APFS volume inside an `NXSB` container:
/// - Pass 1: Latest valid `NXSB` checkpoint -> live files (`is_deleted = false`).
/// - Pass 2: Up to 32 older valid CoW checkpoints (O(1) shared-subtree pruned, deduplicated by
///   `inode_id` so renamed/moved live files are never falsely emitted) -> deleted files (`is_deleted = true`).
pub fn scan_apfs_volume(
    reader: Arc<dyn VolumeReader>,
    volume_index: u32,
    cancel: Arc<AtomicBool>,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ScanOutput> {
    let start_time = Instant::now();
    let mut last_emit = Instant::now();
    let mut bad_sector_warnings: u64 = 0;

    let checkpoints = load_checkpoints(reader.as_ref(), false)?;
    let latest_nx = &checkpoints[0];
    let bs = latest_nx.block_size as usize;
    let container_bytes = latest_nx.container_byte_limit(reader.volume_size());

    let latest_vols = resolve_volumes_at_checkpoint(Arc::clone(&reader), latest_nx)?;
    let target_apsb = latest_vols
        .into_iter()
        .find(|v| v.volume_index == volume_index)
        .ok_or_else(|| {
            RecoveryError::CorruptMetadata(format!(
                "APFS volume index {volume_index} not found in latest container checkpoint"
            ))
        })?;

    if target_apsb.is_encrypted() {
        return Err(RecoveryError::ApfsEncrypted);
    }

    let target_vol_uuid = target_apsb.vol_uuid.clone();
    let vol_omap = OmapTree::open(Arc::clone(&reader), bs, target_apsb.omap_oid)?;
    let root_paddr = vol_omap
        .lookup(target_apsb.root_tree_oid, latest_nx.o_xid)
        .ok_or_else(|| {
            RecoveryError::CorruptMetadata("APFS volume root_tree_oid missing in volume OMAP".into())
        })?;

    // Pass 1: Walk active live FS Root B-Tree
    let live_pass = walk_fs_tree(
        reader.as_ref(),
        bs,
        root_paddr,
        &vol_omap,
        latest_nx.o_xid,
        target_apsb.uses_hashed_drec_keys(),
        None,
        &cancel,
        &mut bad_sector_warnings,
        &mut last_emit,
        start_time,
        on_progress,
    )?;

    let mut total_records = live_pass.records_seen;
    let mut live_dir_map: HashMap<u64, DirMeta> = HashMap::new();
    for drec in &live_pass.dir_recs {
        if let Some(ino) = live_pass.inodes.get(&drec.file_id) {
            if (ino.mode & S_IFMT) == S_IFDIR {
                live_dir_map.insert(
                    drec.file_id,
                    DirMeta {
                        parent_oid: drec.parent_oid,
                        name: drec.name.clone(),
                    },
                );
            }
        }
    }

    let mut dir_table = DirTable::new();
    let mut live_dir_cache: HashMap<u64, (u32, bool)> = HashMap::new();
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut category_counts = CategoryStats::default();
    let mut live_inode_ids: HashSet<u64> = HashSet::new();
    let mut raw_live_intervals: Vec<(u64, u64)> = Vec::new();

    for drec in &live_pass.dir_recs {
        if entries.len() >= MAX_APFS_ENTRIES {
            break;
        }
        let Some(ino) = live_pass.inodes.get(&drec.file_id) else {
            continue;
        };
        if (ino.mode & S_IFMT) != S_IFREG {
            continue;
        }
        live_inode_ids.insert(ino.inode_id);

        let is_compressed =
            ino.is_compressed || live_pass.compressed_inodes.contains(&ino.inode_id);
        let ext_slice = live_pass.extents.get(&ino.private_id).map(Vec::as_slice);
        let (data_location, health, health_note) =
            build_apfs_data_location(ino, is_compressed, ext_slice, bs as u64, container_bytes);

        if let FileDataLocation::ByteRuns(ref runs) = data_location {
            collect_run_block_intervals(runs, bs as u64, &mut raw_live_intervals);
        }

        let (dir_idx, is_lost) = resolve_apfs_dir_idx(
            drec.parent_oid,
            &live_dir_map,
            None,
            &mut live_dir_cache,
            &mut dir_table,
        );
        let cat = FileCategory::from_filename(&drec.name);
        category_counts.increment(cat);

        let id = entries.len() as u32;
        entries.push(
            FileEntry::new(
                id,
                drec.name.clone(),
                dir_idx,
                is_lost,
                ino.file_size,
                ino.mod_time_secs,
                health,
                health_note,
                data_location,
            )
            .with_deleted(false),
        );
    }

    let mut seen_tree_paddrs = live_pass.visited_paddrs;
    // Drop heavy Pass 1 maps immediately before Pass 2 to keep peak RAM bounded.
    drop(live_pass.inodes);
    drop(live_pass.dir_recs);
    drop(live_pass.extents);
    drop(live_pass.compressed_inodes);

    let live_block_intervals = merge_intervals(raw_live_intervals);
    let mut seen_root_paddrs: HashSet<u64> = HashSet::new();
    seen_root_paddrs.insert(root_paddr);
    let mut emitted_deleted_inodes: HashSet<u64> = HashSet::new();
    // Accumulate historical directory & unmatched inode/extent metadata across CoW checkpoints
    // so shared B-Tree leaves pruned via `seen_tree_paddrs` still resolve nested folders & orphans.
    let mut hist_dir_map: HashMap<u64, DirMeta> = HashMap::new();
    let mut hist_inodes: HashMap<u64, ApfsInode> = HashMap::new();
    let mut hist_extents: HashMap<u64, Vec<ApfsFileExtent>> = HashMap::new();
    let mut hist_compressed: HashSet<u64> = HashSet::new();

    // Pass 2: Walk historical valid CoW checkpoints (newest-to-oldest, O(1) root & subtree pruned).
    for hist_nx in checkpoints.iter().skip(1).take(MAX_HISTORICAL_CHECKPOINTS) {
        if cancel.load(Ordering::Relaxed) || entries.len() >= MAX_APFS_ENTRIES {
            break;
        }
        let hist_bs = hist_nx.block_size as usize;
        let hist_vols = match resolve_volumes_at_checkpoint(Arc::clone(&reader), hist_nx) {
            Ok(v) => v,
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(_) => continue,
        };
        // Strictly match by immutable volume UUID so shifted multi-volume slots never mix volumes!
        let Some(hist_apsb) = hist_vols.into_iter().find(|v| v.vol_uuid == target_vol_uuid) else {
            continue;
        };
        // Re-verify encryption per historical checkpoint.
        if hist_apsb.is_encrypted() {
            continue;
        }
        let hist_omap = match OmapTree::open(Arc::clone(&reader), hist_bs, hist_apsb.omap_oid) {
            Ok(o) => o,
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(_) => continue,
        };
        let Some(hist_root_paddr) = hist_omap.lookup(hist_apsb.root_tree_oid, hist_nx.o_xid) else {
            continue;
        };
        // O(1) checkpoint skip keyed on resolved physical root_tree_paddr (never xid!).
        if !seen_root_paddrs.insert(hist_root_paddr) {
            continue;
        }

        let hist_pass = match walk_fs_tree(
            reader.as_ref(),
            hist_bs,
            hist_root_paddr,
            &hist_omap,
            hist_nx.o_xid,
            hist_apsb.uses_hashed_drec_keys(),
            Some(&seen_tree_paddrs),
            &cancel,
            &mut bad_sector_warnings,
            &mut last_emit,
            start_time,
            on_progress,
        ) {
            Ok(p) => p,
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(_) => continue,
        };

        total_records += hist_pass.records_seen;
        seen_tree_paddrs.extend(hist_pass.visited_paddrs);

        for (id, ino) in hist_pass.inodes {
            if hist_inodes.len() < MAX_APFS_ENTRIES {
                hist_inodes.entry(id).or_insert(ino);
            }
        }
        for (pid, exts) in hist_pass.extents {
            if hist_extents.len() < MAX_APFS_ENTRIES {
                hist_extents.entry(pid).or_insert(exts);
            }
        }
        hist_compressed.extend(hist_pass.compressed_inodes);

        for drec in &hist_pass.dir_recs {
            if let Some(ino) = hist_inodes.get(&drec.file_id) {
                if (ino.mode & S_IFMT) == S_IFDIR && hist_dir_map.len() < MAX_APFS_ENTRIES {
                    hist_dir_map.entry(drec.file_id).or_insert(DirMeta {
                        parent_oid: drec.parent_oid,
                        name: drec.name.clone(),
                    });
                }
            }
        }
        let mut hist_dir_cache: HashMap<u64, (u32, bool)> = HashMap::new();

        for drec in &hist_pass.dir_recs {
            if entries.len() >= MAX_APFS_ENTRIES {
                break;
            }
            let Some(ino) = hist_inodes.get(&drec.file_id) else {
                continue;
            };
            if (ino.mode & S_IFMT) != S_IFREG {
                continue;
            }
            // Deduplicate strictly by inode_id so renamed/moved live files are NEVER emitted as deleted!
            if live_inode_ids.contains(&ino.inode_id)
                || !emitted_deleted_inodes.insert(ino.inode_id)
            {
                continue;
            }

            let is_compressed = ino.is_compressed || hist_compressed.contains(&ino.inode_id);
            let ext_slice = hist_extents.get(&ino.private_id).map(Vec::as_slice);
            let (data_location, base_health, base_note) = build_apfs_data_location(
                ino,
                is_compressed,
                ext_slice,
                hist_bs as u64,
                container_bytes,
            );

            let (health, health_note) = match (&data_location, base_health) {
                (FileDataLocation::ByteRuns(runs), RecoveryHealth::Good) => {
                    let scored = score_deleted_runs_against_live(
                        runs,
                        hist_bs as u64,
                        &live_block_intervals,
                    );
                    (
                        scored,
                        Some(format!(
                            "Recovered from APFS CoW checkpoint xid={}",
                            hist_nx.o_xid
                        )),
                    )
                }
                _ => (base_health, base_note),
            };

            let (dir_idx, is_lost) = resolve_apfs_dir_idx(
                drec.parent_oid,
                &live_dir_map,
                Some(&hist_dir_map),
                &mut hist_dir_cache,
                &mut dir_table,
            );
            let cat = FileCategory::from_filename(&drec.name);
            category_counts.increment(cat);

            let id = entries.len() as u32;
            entries.push(
                FileEntry::new(
                    id,
                    drec.name.clone(),
                    dir_idx,
                    is_lost,
                    ino.file_size,
                    ino.mod_time_secs,
                    health,
                    health_note,
                    data_location,
                )
                .with_deleted(true),
            );
        }
    }

    let cancelled = cancel.load(Ordering::Relaxed);
    emit_apfs_progress(
        if cancelled { 75.0 } else { 100.0 },
        entries.len() as u64,
        total_records * 128,
        category_counts,
        start_time,
        on_progress,
    );

    Ok(ScanOutput {
        entries,
        dir_table,
        cancelled,
        bad_sector_warnings,
    })
}

/// Container block size paired with sorted, disjoint live physical `[start, end)` block intervals.
#[derive(Debug, Clone)]
pub struct ApfsLiveBlockMap {
    pub block_size: u64,
    pub intervals: Vec<(u64, u64)>,
}

/// Probes an APFS container for `DeepCarveEngine`:
/// - Returns `Ok(None)` if `reader` is not an APFS container.
/// - Returns `Err(RecoveryError::ApfsEncrypted)` if ANY volume in the latest checkpoint is
///   FileVault-encrypted (prevents carving ciphertext on mixed encrypted containers!).
/// - Otherwise returns `Ok(Some(ApfsLiveBlockMap))` so `DeepCarveEngine`
///   skips live APFS file extents zero-I/O just like NTFS `$Bitmap`.
pub fn collect_container_live_intervals(
    reader: Arc<dyn VolumeReader>,
    cancel: &AtomicBool,
) -> Result<Option<ApfsLiveBlockMap>> {
    let checkpoints = match load_checkpoints(reader.as_ref(), false) {
        Ok(c) => c,
        Err(RecoveryError::UnsupportedFilesystem(_)) | Err(RecoveryError::CorruptMetadata(_)) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let latest_nx = &checkpoints[0];
    let bs = latest_nx.block_size as usize;
    let container_bytes = latest_nx.container_byte_limit(reader.volume_size());

    let vols = resolve_volumes_at_checkpoint(Arc::clone(&reader), latest_nx)?;
    if vols.iter().any(|v| v.is_encrypted()) {
        return Err(RecoveryError::ApfsEncrypted);
    }

    let mut raw_intervals: Vec<(u64, u64)> = Vec::new();
    let mut bad_warnings = 0u64;
    for vol in vols {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let omap = match OmapTree::open(Arc::clone(&reader), bs, vol.omap_oid) {
            Ok(o) => o,
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(_) => continue,
        };
        let Some(root_paddr) = omap.lookup(vol.root_tree_oid, latest_nx.o_xid) else {
            continue;
        };
        let prefer_hashed = vol.uses_hashed_drec_keys();
        if let Err(RecoveryError::DeviceDisconnected) = walk_leaves(
            reader.as_ref(),
            bs,
            root_paddr,
            NodeStorage::Virtual {
                omap: &omap,
                max_xid: latest_nx.o_xid,
            },
            None,
            &BTreeWalkLimits::default(),
            cancel,
            &mut bad_warnings,
            &mut |k, v| {
                if let Some(ApfsFsRecord::FileExtent(ext)) = parse_fs_record(k, v, prefer_hashed) {
                    if ext.phys_block_num > 0 && !ext.is_encrypted {
                        let blocks = ext.byte_len.div_ceil(bs as u64);
                        if let Some(end_blk) = ext.phys_block_num.checked_add(blocks) {
                            if end_blk.saturating_mul(bs as u64) <= container_bytes {
                                raw_intervals.push((ext.phys_block_num, end_blk));
                            }
                        }
                    }
                }
                Ok(())
            },
        ) {
            return Err(RecoveryError::DeviceDisconnected);
        }
    }

    Ok(Some(ApfsLiveBlockMap {
        block_size: bs as u64,
        intervals: merge_intervals(raw_intervals),
    }))
}

#[allow(clippy::too_many_arguments)]
fn walk_fs_tree(
    reader: &dyn VolumeReader,
    bs: usize,
    root_paddr: u64,
    vol_omap: &OmapTree,
    max_xid: u64,
    prefer_hashed: bool,
    skip_paddrs: Option<&HashSet<u64>>,
    cancel: &AtomicBool,
    bad_sector_warnings: &mut u64,
    last_emit: &mut Instant,
    start_time: Instant,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) -> Result<ParsedTreePass> {
    let mut inodes: HashMap<u64, ApfsInode> = HashMap::new();
    let mut dir_recs: Vec<ApfsDirRec> = Vec::new();
    let mut extents: HashMap<u64, Vec<ApfsFileExtent>> = HashMap::new();
    let mut compressed_inodes: HashSet<u64> = HashSet::new();
    let mut records_seen: u64 = 0;

    let visited_paddrs = walk_leaves(
        reader,
        bs,
        root_paddr,
        NodeStorage::Virtual {
            omap: vol_omap,
            max_xid,
        },
        skip_paddrs,
        &BTreeWalkLimits::default(),
        cancel,
        bad_sector_warnings,
        &mut |k, v| {
            records_seen += 1;
            if records_seen.is_multiple_of(8192) && last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_apfs_progress(
                    40.0,
                    dir_recs.len() as u64,
                    records_seen * 128,
                    CategoryStats::default(),
                    start_time,
                    on_progress,
                );
                *last_emit = Instant::now();
            }

            if let Some(rec) = parse_fs_record(k, v, prefer_hashed) {
                match rec {
                    ApfsFsRecord::Inode(ino) => {
                        if inodes.len() < MAX_APFS_ENTRIES {
                            inodes.insert(ino.inode_id, ino);
                        }
                    }
                    ApfsFsRecord::DirRec(drec) => {
                        if dir_recs.len() < MAX_APFS_ENTRIES {
                            dir_recs.push(drec);
                        }
                    }
                    ApfsFsRecord::FileExtent(ext) => {
                        let list = extents.entry(ext.private_id).or_default();
                        if list.len() < MAX_EXTENTS_PER_FILE {
                            list.push(ext);
                        }
                    }
                    ApfsFsRecord::CompressedXattr { inode_id } => {
                        compressed_inodes.insert(inode_id);
                    }
                }
            }
            Ok(())
        },
    )?;

    Ok(ParsedTreePass {
        inodes,
        dir_recs,
        extents,
        compressed_inodes,
        visited_paddrs,
        records_seen,
    })
}

pub(crate) fn build_apfs_data_location(
    ino: &ApfsInode,
    is_compressed: bool,
    raw_extents: Option<&[ApfsFileExtent]>,
    block_size: u64,
    container_bytes: u64,
) -> (FileDataLocation, RecoveryHealth, Option<String>) {
    if is_compressed {
        return (
            FileDataLocation::Unsupported {
                reason: "APFS Apple compressed file (decmpfs) is not supported in v1".into(),
            },
            RecoveryHealth::Unsupported,
            Some("APFS Apple compressed file (decmpfs) is not supported in v1".into()),
        );
    }
    if ino.has_encrypted_dstream {
        return (
            FileDataLocation::Unsupported {
                reason: "APFS encrypted file stream is not supported".into(),
            },
            RecoveryHealth::Unsupported,
            Some("APFS encrypted file stream is not supported".into()),
        );
    }
    if ino.file_size == 0 {
        return (
            FileDataLocation::Inline(Box::new([])),
            RecoveryHealth::Good,
            None,
        );
    }

    let mut exts = raw_extents.unwrap_or(&[]).to_vec();
    exts.sort_by_key(|e| e.logical_addr);

    let mut runs: Vec<ByteRun> = Vec::with_capacity(exts.len() + 1);
    let mut logical_cursor: u64 = 0;

    for ext in exts {
        if ext.is_encrypted {
            return (
                FileDataLocation::Unsupported {
                    reason: "APFS encrypted file extent is not supported".into(),
                },
                RecoveryHealth::Unsupported,
                Some("APFS encrypted file extent is not supported".into()),
            );
        }
        if ext.logical_addr >= ino.file_size {
            break;
        }
        if ext.logical_addr < logical_cursor {
            return (
                FileDataLocation::Unsupported {
                    reason: "APFS file has overlapping logical extents".into(),
                },
                RecoveryHealth::Unsupported,
                Some("APFS file has overlapping logical extents".into()),
            );
        }
        if ext.logical_addr > logical_cursor {
            runs.push(ByteRun {
                disk_offset: None,
                byte_len: ext.logical_addr - logical_cursor,
            });
            logical_cursor = ext.logical_addr;
        }

        let take_len = ext.byte_len.min(ino.file_size - logical_cursor);
        if take_len == 0 {
            continue;
        }

        if ext.phys_block_num == 0 {
            runs.push(ByteRun {
                disk_offset: None,
                byte_len: take_len,
            });
        } else {
            let Some(phys_off) = ext.phys_block_num.checked_mul(block_size) else {
                return (
                    FileDataLocation::Unsupported {
                        reason: "APFS extent physical offset overflow".into(),
                    },
                    RecoveryHealth::Unsupported,
                    Some("APFS extent physical offset overflow".into()),
                );
            };
            let Some(phys_end) = phys_off.checked_add(take_len) else {
                return (
                    FileDataLocation::Unsupported {
                        reason: "APFS extent physical end overflow".into(),
                    },
                    RecoveryHealth::Unsupported,
                    Some("APFS extent physical end overflow".into()),
                );
            };
            if phys_end > container_bytes {
                return (
                    FileDataLocation::Unsupported {
                        reason: "APFS extent exceeds container boundary".into(),
                    },
                    RecoveryHealth::Unsupported,
                    Some("APFS extent exceeds container boundary".into()),
                );
            }
            runs.push(ByteRun {
                disk_offset: Some(phys_off),
                byte_len: take_len,
            });
        }
        logical_cursor += take_len;
    }

    if logical_cursor < ino.file_size {
        runs.push(ByteRun {
            disk_offset: None,
            byte_len: ino.file_size - logical_cursor,
        });
    }

    (FileDataLocation::ByteRuns(runs), RecoveryHealth::Good, None)
}

fn collect_run_block_intervals(runs: &[ByteRun], block_size: u64, out: &mut Vec<(u64, u64)>) {
    for r in runs {
        let Some(off) = r.disk_offset else {
            continue;
        };
        if r.byte_len == 0 {
            continue;
        }
        let start_blk = off / block_size;
        let end_blk = off.saturating_add(r.byte_len).div_ceil(block_size);
        if end_blk > start_blk {
            out.push((start_blk, end_blk));
        }
    }
}

/// Sorts and coalesces `[start, end)` block intervals into disjoint sorted ranges.
pub fn merge_intervals(mut intervals: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if e <= s {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Checks if block `blk` is covered by sorted disjoint intervals `[start, end)` and, if so,
/// returns the interval's exclusive end block `end` for O(log M) skipping.
pub fn find_live_interval_end(intervals: &[(u64, u64)], blk: u64) -> Option<u64> {
    let idx = intervals.partition_point(|&(s, _)| s <= blk);
    if idx == 0 {
        return None;
    }
    let (s, e) = intervals[idx - 1];
    if blk >= s && blk < e {
        Some(e)
    } else {
        None
    }
}

fn score_deleted_runs_against_live(
    runs: &[ByteRun],
    block_size: u64,
    live_intervals: &[(u64, u64)],
) -> RecoveryHealth {
    let mut total_blocks = 0u64;
    let mut overlapped_blocks = 0u64;

    for r in runs {
        let Some(off) = r.disk_offset else {
            continue;
        };
        if r.byte_len == 0 {
            continue;
        }
        let start_blk = off / block_size;
        let end_blk = off.saturating_add(r.byte_len).div_ceil(block_size);
        total_blocks += end_blk.saturating_sub(start_blk);

        // Count overlapping blocks in O(log M + k) using binary search on sorted intervals.
        let mut idx = live_intervals.partition_point(|&(_, e)| e <= start_blk);
        while idx < live_intervals.len() {
            let (ls, le) = live_intervals[idx];
            if ls >= end_blk {
                break;
            }
            let ov_s = start_blk.max(ls);
            let ov_e = end_blk.min(le);
            if ov_e > ov_s {
                overlapped_blocks += ov_e - ov_s;
            }
            idx += 1;
        }
    }

    if total_blocks == 0 || overlapped_blocks == 0 {
        RecoveryHealth::Good
    } else if overlapped_blocks >= total_blocks {
        RecoveryHealth::Overwritten
    } else {
        RecoveryHealth::Partial
    }
}

fn resolve_apfs_dir_idx(
    parent_oid: u64,
    live_dir_map: &HashMap<u64, DirMeta>,
    hist_dir_map: Option<&HashMap<u64, DirMeta>>,
    cache: &mut HashMap<u64, (u32, bool)>,
    dir_table: &mut DirTable,
) -> (u32, bool) {
    if parent_oid == APFS_ROOT_DIR_OID {
        return (DirTable::ROOT_IDX, false);
    }
    if let Some(&cached) = cache.get(&parent_oid) {
        return cached;
    }

    let mut segments: Vec<&str> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cur = parent_oid;
    let mut lost = false;

    for _ in 0..MAX_DIR_DEPTH {
        if cur == APFS_ROOT_DIR_OID {
            break;
        }
        if !visited.insert(cur) {
            lost = true;
            break;
        }
        let meta = hist_dir_map
            .and_then(|m| m.get(&cur))
            .or_else(|| live_dir_map.get(&cur));
        let Some(meta) = meta else {
            lost = true;
            break;
        };
        segments.push(meta.name.as_str());
        cur = meta.parent_oid;
    }
    if segments.len() >= MAX_DIR_DEPTH && cur != APFS_ROOT_DIR_OID {
        lost = true;
    }

    let res = if lost || segments.is_empty() {
        (DirTable::LOST_FILES_IDX, true)
    } else {
        segments.reverse();
        let path = segments.join("\\");
        (dir_table.push(path), false)
    };
    cache.insert(parent_oid, res);
    res
}

fn emit_apfs_progress(
    pct: f32,
    files_found: u64,
    bytes_scanned: u64,
    category_counts: CategoryStats,
    start_time: Instant,
    on_progress: &(dyn Fn(ScanProgress) + Send + Sync),
) {
    let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
    on_progress(ScanProgress {
        progress_pct: pct.min(100.0),
        files_found,
        bytes_scanned,
        mb_per_sec: (bytes_scanned as f64 / (1024.0 * 1024.0)) / elapsed,
        category_counts,
    });
}
