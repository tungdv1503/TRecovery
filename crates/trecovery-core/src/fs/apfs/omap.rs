//! APFS Object Map (`omap_phys_t`) resolver mapping virtual `(oid, max_xid)` to physical `paddr`.

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::btree::{read_block, search_le, NodeStorage};
use crate::fs::apfs::fletcher64::verify_block_checksum;
use crate::fs::apfs::{OBJECT_TYPE_MASK, OBJECT_TYPE_OMAP, OMAP_VAL_DELETED};
use crate::io::VolumeReader;
use std::sync::Arc;

/// Opened APFS Object Map (`omap_phys_t`) backed by a physical B-Tree (`om_tree_oid`).
pub struct OmapTree {
    reader: Arc<dyn VolumeReader>,
    block_size: usize,
    tree_root_paddr: u64,
}

impl OmapTree {
    /// Opens an `omap_phys_t` at physical block `omap_paddr` after verifying Fletcher-64 checksum.
    pub fn open(reader: Arc<dyn VolumeReader>, block_size: usize, omap_paddr: u64) -> Result<Self> {
        let block = read_block(reader.as_ref(), block_size, omap_paddr)?;
        if block.len() < 64 {
            return Err(RecoveryError::CorruptMetadata(
                "APFS omap_phys_t block too small".into(),
            ));
        }
        if !verify_block_checksum(&block) {
            return Err(RecoveryError::CorruptMetadata(
                "APFS omap_phys_t Fletcher-64 checksum mismatch".into(),
            ));
        }
        let o_type = u32::from_le_bytes(block[24..28].try_into().unwrap());
        if (o_type & OBJECT_TYPE_MASK) != OBJECT_TYPE_OMAP {
            return Err(RecoveryError::CorruptMetadata(format!(
                "expected OBJECT_TYPE_OMAP (0x0B), got {o_type:#x}"
            )));
        }
        let tree_root_paddr = u64::from_le_bytes(block[48..56].try_into().unwrap());
        if tree_root_paddr == 0 {
            return Err(RecoveryError::CorruptMetadata(
                "APFS omap om_tree_oid is 0".into(),
            ));
        }
        Ok(Self {
            reader,
            block_size,
            tree_root_paddr,
        })
    }

    pub fn tree_root_paddr(&self) -> u64 {
        self.tree_root_paddr
    }

    /// Resolves virtual `(oid, max_xid)` to its physical block number `paddr` using lexicographic
    /// greatest-key `<= (oid, max_xid)`. Immediately returns `None` if the matched record carries
    /// `OMAP_VAL_DELETED` (never falls back to an older `xid`).
    pub fn lookup(&self, oid: u64, max_xid: u64) -> Option<u64> {
        let res = search_le(
            self.reader.as_ref(),
            self.block_size,
            self.tree_root_paddr,
            NodeStorage::Physical,
            16,
            |k| {
                if k.len() < 16 {
                    return std::cmp::Ordering::Less;
                }
                let ok_oid = u64::from_le_bytes(k[0..8].try_into().unwrap());
                let ok_xid = u64::from_le_bytes(k[8..16].try_into().unwrap());
                (ok_oid, ok_xid).cmp(&(oid, max_xid))
            },
        )
        .ok()??;

        let (k, v) = res;
        if k.len() < 16 || v.len() < 16 {
            return None;
        }
        let found_oid = u64::from_le_bytes(k[0..8].try_into().unwrap());
        if found_oid != oid {
            return None;
        }
        let ov_flags = u32::from_le_bytes(v[0..4].try_into().unwrap());
        if (ov_flags & OMAP_VAL_DELETED) != 0 {
            return None;
        }
        let paddr = u64::from_le_bytes(v[8..16].try_into().unwrap());
        if paddr == 0 {
            return None;
        }
        Some(paddr)
    }
}
