//! APFS Container Superblock (`NXSB`) parser and chunked Checkpoint Descriptor Ring loader.

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::btree::{walk_leaves, BTreeWalkLimits, NodeStorage};
use crate::fs::apfs::fletcher64::verify_block_checksum;
use crate::fs::apfs::{
    format_apfs_uuid, NX_DESC_BLOCKS_TREE, NX_MAGIC, OBJECT_TYPE_MASK, OBJECT_TYPE_NX_SUPERBLOCK,
    OBJ_PHYS_SIZE,
};
use crate::io::VolumeReader;
use std::collections::HashSet;
use std::sync::atomic::AtomicBool;

pub const MIN_APFS_BLOCK_SIZE: usize = 4096;
pub const MAX_APFS_BLOCK_SIZE: usize = 65536;
pub const MAX_CHECKPOINT_DESC_BLOCKS: usize = 1024;
pub const MAX_HISTORICAL_CHECKPOINTS: usize = 32;
pub const NX_MAX_FILE_SYSTEMS: usize = 100;
const RING_CHUNK_BYTES: usize = 256 * 1024;

/// Parsed APFS Container Superblock (`nx_superblock_t`).
#[derive(Debug, Clone)]
pub struct NxSuperblock {
    pub o_oid: u64,
    pub o_xid: u64,
    pub block_size: u32,
    pub block_count: u64,
    pub container_uuid: String,
    pub xp_desc_blocks_raw: u32,
    pub xp_desc_base: u64,
    pub omap_oid: u64,
    pub spaceman_oid: u64,
    pub max_file_systems: u32,
    pub fs_oids: Vec<u64>,
}

impl NxSuperblock {
    /// Parses and validates an `nx_superblock_t` block (including Fletcher-64 checksum).
    pub fn parse(block: &[u8], container_bytes: u64) -> Result<Self> {
        if block.len() < 984 {
            return Err(RecoveryError::CorruptMetadata(
                "APFS NXSB block shorter than 984 bytes".into(),
            ));
        }
        if !verify_block_checksum(block) {
            return Err(RecoveryError::CorruptMetadata(
                "APFS NXSB Fletcher-64 checksum mismatch".into(),
            ));
        }

        let o_oid = u64::from_le_bytes(block[8..16].try_into().unwrap());
        let o_xid = u64::from_le_bytes(block[16..24].try_into().unwrap());
        let o_type = u32::from_le_bytes(block[24..28].try_into().unwrap());
        if (o_type & OBJECT_TYPE_MASK) != OBJECT_TYPE_NX_SUPERBLOCK {
            return Err(RecoveryError::CorruptMetadata(format!(
                "unexpected APFS object type {o_type:#x} for NXSB"
            )));
        }

        let magic = u32::from_le_bytes(block[32..36].try_into().unwrap());
        if magic != NX_MAGIC {
            return Err(RecoveryError::CorruptMetadata("missing NXSB magic".into()));
        }

        let block_size = u32::from_le_bytes(block[36..40].try_into().unwrap());
        if !(MIN_APFS_BLOCK_SIZE as u32..=MAX_APFS_BLOCK_SIZE as u32).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return Err(RecoveryError::CorruptMetadata(format!(
                "invalid APFS block_size {block_size}"
            )));
        }
        if block.len() != block_size as usize {
            return Err(RecoveryError::CorruptMetadata(format!(
                "APFS block buffer len {} != nx_block_size {block_size}",
                block.len()
            )));
        }

        let block_count = u64::from_le_bytes(block[40..48].try_into().unwrap());
        if block_count == 0
            || block_count
                .checked_mul(block_size as u64)
                .is_none_or(|b| b > container_bytes.saturating_add(block_size as u64))
        {
            // Allow minor partition tail slack while rejecting wild overflow counts
            if block_count
                .checked_mul(block_size as u64)
                .is_none_or(|b| b > container_bytes.saturating_mul(2).max(block_size as u64))
            {
                return Err(RecoveryError::CorruptMetadata(format!(
                    "APFS nx_block_count {block_count} out of bounds for container size {container_bytes}"
                )));
            }
        }

        let uuid_raw: [u8; 16] = block[72..88].try_into().unwrap();
        let container_uuid = format_apfs_uuid(uuid_raw);
        let xp_desc_blocks_raw = u32::from_le_bytes(block[104..108].try_into().unwrap());
        let xp_desc_base = u64::from_le_bytes(block[112..120].try_into().unwrap());
        let spaceman_oid = u64::from_le_bytes(block[152..160].try_into().unwrap());
        let omap_oid = u64::from_le_bytes(block[160..168].try_into().unwrap());
        let max_file_systems = u32::from_le_bytes(block[180..184].try_into().unwrap())
            .min(NX_MAX_FILE_SYSTEMS as u32);

        let mut fs_oids = Vec::new();
        for i in 0..NX_MAX_FILE_SYSTEMS {
            let off = 184 + i * 8;
            let oid = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
            if oid != 0 {
                fs_oids.push(oid);
            }
        }

        Ok(Self {
            o_oid,
            o_xid,
            block_size,
            block_count,
            container_uuid,
            xp_desc_blocks_raw,
            xp_desc_base,
            omap_oid,
            spaceman_oid,
            max_file_systems,
            fs_oids,
        })
    }

    pub fn is_desc_tree(&self) -> bool {
        (self.xp_desc_blocks_raw & NX_DESC_BLOCKS_TREE) != 0
    }

    pub fn desc_block_count(&self) -> usize {
        (self.xp_desc_blocks_raw & !NX_DESC_BLOCKS_TREE) as usize
    }

    pub fn container_byte_limit(&self, reader_size: u64) -> u64 {
        self.block_count
            .saturating_mul(self.block_size as u64)
            .min(reader_size)
    }
}

/// Reads and validates block 0 bootstrap `NXSB` (probing `nx_block_size` dynamically in 4K..=64K).
pub fn read_bootstrap_nxsb(reader: &dyn VolumeReader) -> Result<NxSuperblock> {
    let mut head = [0u8; MIN_APFS_BLOCK_SIZE];
    reader.read_exact_at(0, &mut head)?;
    if head.len() < 40 {
        return Err(RecoveryError::CorruptMetadata("APFS container too small".into()));
    }
    let magic = u32::from_le_bytes(head[32..36].try_into().unwrap());
    if magic != NX_MAGIC {
        return Err(RecoveryError::UnsupportedFilesystem(
            "missing APFS NXSB magic at block 0".into(),
        ));
    }
    let block_size = u32::from_le_bytes(head[36..40].try_into().unwrap()) as usize;
    if !(MIN_APFS_BLOCK_SIZE..=MAX_APFS_BLOCK_SIZE).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return Err(RecoveryError::CorruptMetadata(format!(
            "invalid APFS block_size {block_size}"
        )));
    }

    if block_size == MIN_APFS_BLOCK_SIZE {
        return NxSuperblock::parse(&head, reader.volume_size());
    }
    let mut full = vec![0u8; block_size];
    reader.read_exact_at(0, &mut full)?;
    NxSuperblock::parse(&full, reader.volume_size())
}

/// Loads all valid `NXSB` checkpoints from the Checkpoint Descriptor Ring (or bit-31 descriptor
/// B-Tree), sorted strictly by `o_xid` descending (newest first), filtered by `OBJECT_TYPE_NX_SUPERBLOCK`,
/// matching `container_uuid`, and matching `o_oid`.
///
/// When `bail_on_bad_sector` is `true` (e.g. startup enumeration), returns immediately upon the
/// first `BadSector` so failing USB disks never stall `DriveGrid`.
pub fn load_checkpoints(
    reader: &dyn VolumeReader,
    bail_on_bad_sector: bool,
) -> Result<Vec<NxSuperblock>> {
    let boot = read_bootstrap_nxsb(reader)?;
    let bs = boot.block_size as u64;
    let container_bytes = boot.container_byte_limit(reader.volume_size());

    let mut found: Vec<NxSuperblock> = Vec::new();
    let mut seen_xids: HashSet<u64> = HashSet::new();

    if boot.is_desc_tree() {
        // Bit 31 set: `xp_desc_base` points to a physical B-Tree of `paddr_range` descriptor extents.
        let mut paddr_ranges: Vec<(u64, u64)> = Vec::new();
        let cancel = AtomicBool::new(false);
        let mut bad_sectors = 0u64;
        let tree_res = walk_leaves(
            reader,
            boot.block_size as usize,
            boot.xp_desc_base,
            NodeStorage::Physical,
            None,
            &BTreeWalkLimits {
                max_depth: 8,
                max_nodes: 256,
            },
            &cancel,
            &mut bad_sectors,
            &mut |_key, val| {
                // Physical extent range: (pr_start_paddr: u64, pr_block_count: u64)
                if val.len() >= 16 {
                    let start = u64::from_le_bytes(val[0..8].try_into().unwrap());
                    let count = u64::from_le_bytes(val[8..16].try_into().unwrap());
                    if count > 0 {
                        paddr_ranges.push((start, count));
                    }
                }
                Ok(())
            },
        );
        if tree_res.is_err() || paddr_ranges.is_empty() {
            return Err(RecoveryError::UnsupportedFilesystem(
                "APFS B-Tree checkpoint descriptor area is unreadable or corrupt".into(),
            ));
        }

        let mut remaining_budget = MAX_CHECKPOINT_DESC_BLOCKS;
        for (start_paddr, count) in paddr_ranges {
            if remaining_budget == 0 {
                break;
            }
            let take = (count as usize).min(remaining_budget);
            remaining_budget -= take;
            scan_contiguous_desc_blocks(
                reader,
                &boot,
                start_paddr,
                take,
                bs,
                container_bytes,
                bail_on_bad_sector,
                &mut seen_xids,
                &mut found,
            )?;
        }
        if found.is_empty() {
            return Err(RecoveryError::UnsupportedFilesystem(
                "APFS B-Tree checkpoint descriptor area contained no valid NXSB".into(),
            ));
        }
    } else {
        let count = boot.desc_block_count().min(MAX_CHECKPOINT_DESC_BLOCKS);
        if count > 0 {
            scan_contiguous_desc_blocks(
                reader,
                &boot,
                boot.xp_desc_base,
                count,
                bs,
                container_bytes,
                bail_on_bad_sector,
                &mut seen_xids,
                &mut found,
            )?;
        }
        // Only fall back to block 0 bootstrap when contiguous ring had zero valid entries
        // (e.g. minimal single-block synthetic images where desc_blocks == 0).
        if found.is_empty() && count == 0 {
            seen_xids.insert(boot.o_xid);
            found.push(boot);
        }
    }

    if found.is_empty() {
        return Err(RecoveryError::CorruptMetadata(
            "no valid APFS NXSB superblock found in Checkpoint Descriptor Ring".into(),
        ));
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.o_xid));
    found.truncate(MAX_HISTORICAL_CHECKPOINTS);
    Ok(found)
}

#[allow(clippy::too_many_arguments)]
fn scan_contiguous_desc_blocks(
    reader: &dyn VolumeReader,
    boot: &NxSuperblock,
    start_paddr: u64,
    block_count: usize,
    bs: u64,
    container_bytes: u64,
    bail_on_bad_sector: bool,
    seen_xids: &mut HashSet<u64>,
    found: &mut Vec<NxSuperblock>,
) -> Result<()> {
    let blocks_per_chunk = (RING_CHUNK_BYTES / bs as usize).max(1);
    let mut chunk_buf = vec![0u8; blocks_per_chunk * bs as usize];
    let mut idx = 0usize;

    while idx < block_count {
        let want_blocks = (block_count - idx).min(blocks_per_chunk);
        let want_bytes = want_blocks * bs as usize;
        let Some(disk_off) = start_paddr
            .checked_add(idx as u64)
            .and_then(|b| b.checked_mul(bs))
        else {
            break;
        };
        if disk_off >= container_bytes {
            break;
        }
        let readable = ((container_bytes - disk_off) as usize).min(want_bytes);
        let full_blocks = readable / bs as usize;
        if full_blocks == 0 {
            break;
        }
        let read_len = full_blocks * bs as usize;

        match reader.read_at(disk_off, &mut chunk_buf[..read_len]) {
            Ok(n) => {
                let got_blocks = n / bs as usize;
                for b in 0..got_blocks {
                    let slice = &chunk_buf[b * bs as usize..(b + 1) * bs as usize];
                    try_accept_nxsb(slice, boot, container_bytes, seen_xids, found);
                }
                if got_blocks == 0 {
                    break;
                }
                idx += got_blocks;
            }
            Err(RecoveryError::DeviceDisconnected) => return Err(RecoveryError::DeviceDisconnected),
            Err(RecoveryError::BadSector { .. }) => {
                if bail_on_bad_sector {
                    return Ok(());
                }
                // Fall back to per-block reads inside the failing chunk
                let mut single = vec![0u8; bs as usize];
                for b in 0..full_blocks {
                    let b_off = disk_off + (b as u64) * bs;
                    match reader.read_at(b_off, &mut single) {
                        Ok(n) if n == bs as usize => {
                            try_accept_nxsb(&single, boot, container_bytes, seen_xids, found);
                        }
                        Err(RecoveryError::DeviceDisconnected) => {
                            return Err(RecoveryError::DeviceDisconnected);
                        }
                        _ => {}
                    }
                }
                idx += full_blocks;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn try_accept_nxsb(
    block: &[u8],
    boot: &NxSuperblock,
    container_bytes: u64,
    seen_xids: &mut HashSet<u64>,
    found: &mut Vec<NxSuperblock>,
) {
    if block.len() < OBJ_PHYS_SIZE + 4 {
        return;
    }
    let o_type = u32::from_le_bytes(block[24..28].try_into().unwrap());
    if (o_type & OBJECT_TYPE_MASK) != OBJECT_TYPE_NX_SUPERBLOCK {
        return;
    }
    if let Ok(sb) = NxSuperblock::parse(block, container_bytes) {
        if sb.container_uuid == boot.container_uuid
            && sb.o_oid == boot.o_oid
            && seen_xids.insert(sb.o_xid)
        {
            found.push(sb);
        }
    }
}
