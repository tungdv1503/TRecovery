//! Bounds-checked, storage-class-aware APFS B-Tree walker and greatest-`<=` searcher.
//! Supports both `Physical` (OMAP) and `Virtual` (FS Root via OMAP) trees with global
//! physical-block cycle/DAG caps, `skip_paddrs` CoW subtree pruning, and `BadSector` resilience.

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::fletcher64::verify_block_checksum;
use crate::fs::apfs::omap::OmapTree;
use crate::fs::apfs::{BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTREE_INFO_SIZE};
use crate::io::VolumeReader;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

const BTN_HEADER_END: usize = 56;

/// Storage class controlling how internal B-Tree child pointers (8-byte values) are resolved.
pub enum NodeStorage<'a> {
    /// Internal child values are raw physical block numbers (`paddr`), used by OMAP trees.
    Physical,
    /// Internal child values are virtual OIDs resolved via `omap.lookup(oid, max_xid)`.
    Virtual { omap: &'a OmapTree, max_xid: u64 },
}

/// Hard safety limits guarding against malicious/corrupt APFS B-Tree DAGs and deep recursion.
#[derive(Debug, Clone, Copy)]
pub struct BTreeWalkLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
}

impl Default for BTreeWalkLimits {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_nodes: 262_144,
        }
    }
}

/// Fixed-size B-Tree geometry read from `btree_info_t` in the root node's trailing 40 bytes.
#[derive(Debug, Clone, Copy)]
pub struct BTreeFixedSpec {
    pub key_size: usize,
    pub val_size: usize,
}

/// Parsed view of a single validated APFS B-Tree node block.
pub struct BTreeNode {
    buf: Vec<u8>,
    pub flags: u16,
    pub level: u16,
    pub nkeys: usize,
    toc_start: usize,
    key_area_base: usize,
    val_area_end: usize,
}

impl BTreeNode {
    pub fn parse(buf: Vec<u8>) -> Result<Self> {
        let bs = buf.len();
        if bs < BTN_HEADER_END + BTREE_INFO_SIZE {
            return Err(RecoveryError::CorruptMetadata(
                "APFS B-Tree block smaller than header + footer".into(),
            ));
        }
        if !verify_block_checksum(&buf) {
            return Err(RecoveryError::CorruptMetadata(
                "APFS B-Tree node Fletcher-64 checksum mismatch".into(),
            ));
        }

        let flags = u16::from_le_bytes(buf[32..34].try_into().unwrap());
        let level = u16::from_le_bytes(buf[34..36].try_into().unwrap());
        let nkeys = u32::from_le_bytes(buf[36..40].try_into().unwrap()) as usize;
        let table_off = u16::from_le_bytes(buf[40..42].try_into().unwrap()) as usize;
        let table_len = u16::from_le_bytes(buf[42..44].try_into().unwrap()) as usize;

        let is_root = (flags & BTNODE_ROOT) != 0;
        let val_area_end = if is_root { bs - BTREE_INFO_SIZE } else { bs };

        let toc_start = BTN_HEADER_END
            .checked_add(table_off)
            .ok_or_else(|| RecoveryError::CorruptMetadata("B-Tree TOC start overflow".into()))?;
        let key_area_base = toc_start
            .checked_add(table_len)
            .ok_or_else(|| RecoveryError::CorruptMetadata("B-Tree key area overflow".into()))?;
        if key_area_base > val_area_end {
            return Err(RecoveryError::CorruptMetadata(
                "B-Tree TOC exceeds value area boundary".into(),
            ));
        }

        let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;
        let toc_entry_size = if is_fixed { 4usize } else { 8usize };
        let needed_toc = nkeys
            .checked_mul(toc_entry_size)
            .ok_or_else(|| RecoveryError::CorruptMetadata("B-Tree TOC length overflow".into()))?;
        if needed_toc > table_len {
            return Err(RecoveryError::CorruptMetadata(format!(
                "B-Tree nkeys ({nkeys}) exceeds table_len ({table_len})"
            )));
        }

        Ok(Self {
            buf,
            flags,
            level,
            nkeys,
            toc_start,
            key_area_base,
            val_area_end,
        })
    }

    pub fn is_root(&self) -> bool {
        (self.flags & BTNODE_ROOT) != 0
    }

    pub fn is_leaf(&self) -> bool {
        (self.flags & BTNODE_LEAF) != 0 || self.level == 0
    }

    pub fn is_fixed_kv(&self) -> bool {
        (self.flags & BTNODE_FIXED_KV_SIZE) != 0
    }

    /// Reads `btree_info_t` fixed key/val sizes from the root node's trailing 40 bytes.
    pub fn fixed_spec(&self) -> Option<BTreeFixedSpec> {
        if !self.is_root() || self.buf.len() < BTREE_INFO_SIZE {
            return None;
        }
        let info_off = self.buf.len() - BTREE_INFO_SIZE;
        let key_size = u32::from_le_bytes(self.buf[info_off + 8..info_off + 12].try_into().ok()?)
            as usize;
        let val_size = u32::from_le_bytes(self.buf[info_off + 12..info_off + 16].try_into().ok()?)
            as usize;
        Some(BTreeFixedSpec { key_size, val_size })
    }

    /// Returns `(key_slice, val_slice)` for TOC entry `index` with strict bounds checks.
    pub fn entry(&self, index: usize, fixed: Option<BTreeFixedSpec>) -> Option<(&[u8], &[u8])> {
        if index >= self.nkeys {
            return None;
        }
        if self.is_fixed_kv() {
            let spec = fixed?;
            let off = self.toc_start + index * 4;
            let k_off = u16::from_le_bytes(self.buf[off..off + 2].try_into().ok()?) as usize;
            let v_off = u16::from_le_bytes(self.buf[off + 2..off + 4].try_into().ok()?) as usize;
            let k_start = self.key_area_base.checked_add(k_off)?;
            let k_end = k_start.checked_add(spec.key_size)?;
            if k_end > self.val_area_end {
                return None;
            }
            // Internal nodes always store 8-byte child OID/paddr values.
            let v_len = if self.is_leaf() { spec.val_size } else { 8 };
            let v_start = self.val_area_end.checked_sub(v_off)?;
            let v_end = v_start.checked_add(v_len)?;
            if v_start < self.key_area_base || v_end > self.val_area_end {
                return None;
            }
            Some((&self.buf[k_start..k_end], &self.buf[v_start..v_end]))
        } else {
            let off = self.toc_start + index * 8;
            let k_off = u16::from_le_bytes(self.buf[off..off + 2].try_into().ok()?) as usize;
            let k_len = u16::from_le_bytes(self.buf[off + 2..off + 4].try_into().ok()?) as usize;
            let v_off = u16::from_le_bytes(self.buf[off + 4..off + 6].try_into().ok()?) as usize;
            let v_len = u16::from_le_bytes(self.buf[off + 6..off + 8].try_into().ok()?) as usize;

            let k_start = self.key_area_base.checked_add(k_off)?;
            let k_end = k_start.checked_add(k_len)?;
            if k_end > self.val_area_end {
                return None;
            }
            let v_start = self.val_area_end.checked_sub(v_off)?;
            let v_end = v_start.checked_add(v_len)?;
            if v_start < self.key_area_base || v_end > self.val_area_end {
                return None;
            }
            Some((&self.buf[k_start..k_end], &self.buf[v_start..v_end]))
        }
    }
}

pub(crate) fn read_block(reader: &dyn VolumeReader, block_size: usize, paddr: u64) -> Result<Vec<u8>> {
    let offset = paddr.checked_mul(block_size as u64).ok_or_else(|| {
        RecoveryError::CorruptMetadata(format!("APFS block paddr {paddr} offset overflow"))
    })?;
    let mut buf = vec![0u8; block_size];
    reader.read_exact_at(offset, &mut buf)?;
    Ok(buf)
}

fn resolve_child_paddr(storage: &NodeStorage<'_>, raw_child: u64) -> Option<u64> {
    match storage {
        NodeStorage::Physical => Some(raw_child),
        NodeStorage::Virtual { omap, max_xid } => omap.lookup(raw_child, *max_xid),
    }
}

/// Searches an APFS B-Tree for the **greatest key `<=` target** as determined by `cmp_key(node_key)`
/// (`Ordering::Less` means `node_key < target`, `Ordering::Equal` means match, `Ordering::Greater` means `node_key > target`).
/// Returns `Ok(Some((key_bytes, val_bytes)))` for the greatest entry `<=` target, or `Ok(None)` if all keys are `>`.
pub fn search_le<F>(
    reader: &dyn VolumeReader,
    block_size: usize,
    root_paddr: u64,
    storage: NodeStorage<'_>,
    max_depth: usize,
    mut cmp_key: F,
) -> Result<Option<(Vec<u8>, Vec<u8>)>>
where
    F: FnMut(&[u8]) -> Ordering,
{
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cur_paddr = root_paddr;
    let mut fixed_spec: Option<BTreeFixedSpec> = None;

    for depth in 0..=max_depth {
        if !visited.insert(cur_paddr) {
            return Err(RecoveryError::CorruptMetadata(
                "cycle detected in APFS B-Tree search".into(),
            ));
        }
        let block = read_block(reader, block_size, cur_paddr)?;
        let node = BTreeNode::parse(block)?;
        if depth == 0 {
            fixed_spec = node.fixed_spec();
        }
        if node.nkeys == 0 {
            return Ok(None);
        }

        // Binary search for greatest index where node_key <= target.
        let mut lo = 0usize;
        let mut hi = node.nkeys;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some((k, _)) = node.entry(mid, fixed_spec) else {
                return Err(RecoveryError::CorruptMetadata(
                    "invalid B-Tree TOC entry during search".into(),
                ));
            };
            if cmp_key(k) == Ordering::Greater {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        if lo == 0 {
            return Ok(None);
        }
        let chosen = lo - 1;
        let Some((k, v)) = node.entry(chosen, fixed_spec) else {
            return Err(RecoveryError::CorruptMetadata(
                "invalid B-Tree chosen entry".into(),
            ));
        };

        if node.is_leaf() {
            return Ok(Some((k.to_vec(), v.to_vec())));
        }

        if v.len() < 8 {
            return Err(RecoveryError::CorruptMetadata(
                "APFS internal B-Tree child value shorter than 8 bytes".into(),
            ));
        }
        let raw_child = u64::from_le_bytes(v[0..8].try_into().unwrap());
        let Some(next_paddr) = resolve_child_paddr(&storage, raw_child) else {
            return Ok(None);
        };
        cur_paddr = next_paddr;
    }

    Err(RecoveryError::CorruptMetadata(
        "APFS B-Tree exceeded max depth during search".into(),
    ))
}

/// Walks all leaf entries of an APFS B-Tree in key order, recording visited physical block `paddr`s
/// (optional `out_visited`), pruning any subtree whose `paddr` is in `skip_paddrs` (O(1) CoW diffing),
/// and skipping unreadable `BadSector` subtrees gracefully.
#[allow(clippy::too_many_arguments)]
pub fn walk_leaves<F>(
    reader: &dyn VolumeReader,
    block_size: usize,
    root_paddr: u64,
    storage: NodeStorage<'_>,
    skip_paddrs: Option<&HashSet<u64>>,
    limits: &BTreeWalkLimits,
    cancel: &AtomicBool,
    bad_sector_warnings: &mut u64,
    on_entry: &mut F,
) -> Result<HashSet<u64>>
where
    F: FnMut(&[u8], &[u8]) -> Result<()>,
{
    let mut visited: HashSet<u64> = HashSet::new();
    if let Some(skip) = skip_paddrs {
        if skip.contains(&root_paddr) {
            return Ok(visited);
        }
    }

    let root_block = match read_block(reader, block_size, root_paddr) {
        Ok(b) => b,
        Err(RecoveryError::DeviceDisconnected) => return Err(RecoveryError::DeviceDisconnected),
        Err(RecoveryError::BadSector { .. }) => {
            *bad_sector_warnings += 1;
            return Ok(visited);
        }
        Err(e) => return Err(e),
    };
    let root_node = BTreeNode::parse(root_block)?;
    let fixed_spec = root_node.fixed_spec();
    visited.insert(root_paddr);

    walk_node_recursive(
        reader,
        block_size,
        root_node,
        0,
        fixed_spec,
        &storage,
        skip_paddrs,
        limits,
        cancel,
        bad_sector_warnings,
        &mut visited,
        on_entry,
    )?;

    Ok(visited)
}

#[allow(clippy::too_many_arguments)]
fn walk_node_recursive<F>(
    reader: &dyn VolumeReader,
    block_size: usize,
    node: BTreeNode,
    depth: usize,
    fixed_spec: Option<BTreeFixedSpec>,
    storage: &NodeStorage<'_>,
    skip_paddrs: Option<&HashSet<u64>>,
    limits: &BTreeWalkLimits,
    cancel: &AtomicBool,
    bad_sector_warnings: &mut u64,
    visited: &mut HashSet<u64>,
    on_entry: &mut F,
) -> Result<()>
where
    F: FnMut(&[u8], &[u8]) -> Result<()>,
{
    if cancel.load(AtomicOrdering::Relaxed) {
        return Ok(());
    }

    if node.is_leaf() {
        for i in 0..node.nkeys {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Ok(());
            }
            if let Some((k, v)) = node.entry(i, fixed_spec) {
                on_entry(k, v)?;
            }
        }
        return Ok(());
    }

    if depth >= limits.max_depth {
        return Ok(());
    }

    for i in 0..node.nkeys {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Ok(());
        }
        if visited.len() >= limits.max_nodes {
            return Ok(());
        }
        let Some((_, v)) = node.entry(i, fixed_spec) else {
            continue;
        };
        if v.len() < 8 {
            continue;
        }
        let raw_child = u64::from_le_bytes(v[0..8].try_into().unwrap());
        let Some(child_paddr) = resolve_child_paddr(storage, raw_child) else {
            continue;
        };
        if let Some(skip) = skip_paddrs {
            if skip.contains(&child_paddr) {
                continue;
            }
        }
        if !visited.insert(child_paddr) {
            continue;
        }

        let child_block = match read_block(reader, block_size, child_paddr) {
            Ok(b) => b,
            Err(RecoveryError::DeviceDisconnected) => {
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(RecoveryError::BadSector { .. }) => {
                *bad_sector_warnings += 1;
                continue;
            }
            Err(_) => continue,
        };
        let Ok(child_node) = BTreeNode::parse(child_block) else {
            continue;
        };

        walk_node_recursive(
            reader,
            block_size,
            child_node,
            depth + 1,
            fixed_spec,
            storage,
            skip_paddrs,
            limits,
            cancel,
            bad_sector_warnings,
            visited,
            on_entry,
        )?;
    }

    Ok(())
}
