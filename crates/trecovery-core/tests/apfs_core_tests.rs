//! Phase 2 TDD tests: APFS Fletcher-64, Checkpoint Descriptor Ring (including bit-31 tree),
//! Physical & Virtual B-Tree walks (multi-level, DAG/cycle/BadSector/skip_paddrs), and OMAP
//! greatest-`<=` + `OMAP_VAL_DELETED` lookup semantics.

use std::collections::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::{RecoveryError, Result};
use trecovery_core::fs::apfs::btree::{walk_leaves, BTreeWalkLimits, NodeStorage};
use trecovery_core::fs::apfs::container::load_checkpoints;
use trecovery_core::fs::apfs::fletcher64::{
    compute_fletcher64, stamp_fletcher64, verify_block_checksum,
};
use trecovery_core::fs::apfs::omap::OmapTree;
use trecovery_core::fs::apfs::{
    BTNODE_FIXED_KV_SIZE, BTNODE_LEAF, BTNODE_ROOT, BTREE_INFO_SIZE, NX_DESC_BLOCKS_TREE, NX_MAGIC,
    OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE, OBJECT_TYPE_CHECKPOINT_MAP,
    OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_OMAP, OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL,
    OMAP_VAL_DELETED,
};
use trecovery_core::io::VolumeReader;

const BS: usize = 4096;

struct MemReader {
    data: Vec<u8>,
    bad_paddrs: HashSet<u64>,
}

impl VolumeReader for MemReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let paddr = offset / BS as u64;
        if self.bad_paddrs.contains(&paddr) {
            return Err(RecoveryError::BadSector {
                offset,
                message: "simulated bad APFS block".into(),
            });
        }
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let take = buf.len().min(self.data.len() - offset as usize);
        buf[..take].copy_from_slice(&self.data[offset as usize..offset as usize + take]);
        Ok(take)
    }

    fn sector_size(&self) -> u32 {
        4096
    }

    fn volume_size(&self) -> u64 {
        self.data.len() as u64
    }

    fn volume_guid(&self) -> Option<&str> {
        None
    }

    fn physical_disk_number(&self) -> Option<u32> {
        None
    }
}

fn write_obj_hdr(block: &mut [u8], oid: u64, xid: u64, o_type: u32, o_subtype: u32) {
    block[8..16].copy_from_slice(&oid.to_le_bytes());
    block[16..24].copy_from_slice(&xid.to_le_bytes());
    block[24..28].copy_from_slice(&o_type.to_le_bytes());
    block[28..32].copy_from_slice(&o_subtype.to_le_bytes());
}

fn build_nxsb(
    oid: u64,
    xid: u64,
    uuid: [u8; 16],
    block_count: u64,
    xp_desc_base: u64,
    xp_desc_blocks_raw: u32,
    omap_oid: u64,
) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    write_obj_hdr(&mut blk, oid, xid, OBJ_EPHEMERAL | OBJECT_TYPE_NX_SUPERBLOCK, 0);
    blk[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
    blk[36..40].copy_from_slice(&(BS as u32).to_le_bytes());
    blk[40..48].copy_from_slice(&block_count.to_le_bytes());
    blk[72..88].copy_from_slice(&uuid);
    blk[104..108].copy_from_slice(&xp_desc_blocks_raw.to_le_bytes());
    blk[112..120].copy_from_slice(&xp_desc_base.to_le_bytes());
    blk[160..168].copy_from_slice(&omap_oid.to_le_bytes());
    blk[180..184].copy_from_slice(&100u32.to_le_bytes());
    stamp_fletcher64(&mut blk);
    blk
}

fn build_omap_phys(oid: u64, xid: u64, tree_root_paddr: u64) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    write_obj_hdr(&mut blk, oid, xid, OBJ_PHYSICAL | OBJECT_TYPE_OMAP, 0);
    blk[48..56].copy_from_slice(&tree_root_paddr.to_le_bytes());
    stamp_fletcher64(&mut blk);
    blk
}

#[allow(clippy::too_many_arguments)]
fn build_fixed_btree_node(
    oid: u64,
    xid: u64,
    is_root: bool,
    is_leaf: bool,
    level: u16,
    key_size: usize,
    val_size: usize,
    entries: &[(&[u8], &[u8])],
) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    let o_type = OBJ_PHYSICAL | if is_root { OBJECT_TYPE_BTREE } else { OBJECT_TYPE_BTREE_NODE };
    write_obj_hdr(&mut blk, oid, xid, o_type, 0);

    let mut flags = BTNODE_FIXED_KV_SIZE;
    if is_root {
        flags |= BTNODE_ROOT;
    }
    if is_leaf {
        flags |= BTNODE_LEAF;
    }
    let toc_len = entries.len() * 4;
    blk[32..34].copy_from_slice(&flags.to_le_bytes());
    blk[34..36].copy_from_slice(&level.to_le_bytes());
    blk[36..40].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    blk[40..42].copy_from_slice(&0u16.to_le_bytes()); // table_off
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());

    let key_base = 56 + toc_len;
    let val_end = if is_root { BS - BTREE_INFO_SIZE } else { BS };

    let mut k_cursor = 0usize;
    let mut v_cursor = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        assert_eq!(k.len(), key_size);
        let expected_v = if is_leaf { val_size } else { 8 };
        assert_eq!(v.len(), expected_v);
        v_cursor += expected_v;
        let toc_off = 56 + i * 4;
        blk[toc_off..toc_off + 2].copy_from_slice(&(k_cursor as u16).to_le_bytes());
        blk[toc_off + 2..toc_off + 4].copy_from_slice(&(v_cursor as u16).to_le_bytes());
        blk[key_base + k_cursor..key_base + k_cursor + k.len()].copy_from_slice(k);
        blk[val_end - v_cursor..val_end - v_cursor + v.len()].copy_from_slice(v);
        k_cursor += k.len();
    }

    if is_root {
        let info = BS - BTREE_INFO_SIZE;
        blk[info + 4..info + 8].copy_from_slice(&(BS as u32).to_le_bytes());
        blk[info + 8..info + 12].copy_from_slice(&(key_size as u32).to_le_bytes());
        blk[info + 12..info + 16].copy_from_slice(&(val_size as u32).to_le_bytes());
    }
    stamp_fletcher64(&mut blk);
    blk
}

fn build_var_btree_node(
    oid: u64,
    xid: u64,
    is_root: bool,
    is_leaf: bool,
    level: u16,
    entries: &[(&[u8], &[u8])],
) -> Vec<u8> {
    let mut blk = vec![0u8; BS];
    let o_type = OBJ_VIRTUAL | if is_root { OBJECT_TYPE_BTREE } else { OBJECT_TYPE_BTREE_NODE };
    write_obj_hdr(&mut blk, oid, xid, o_type, 0);

    let mut flags = 0u16;
    if is_root {
        flags |= BTNODE_ROOT;
    }
    if is_leaf {
        flags |= BTNODE_LEAF;
    }
    let toc_len = entries.len() * 8;
    blk[32..34].copy_from_slice(&flags.to_le_bytes());
    blk[34..36].copy_from_slice(&level.to_le_bytes());
    blk[36..40].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    blk[40..42].copy_from_slice(&0u16.to_le_bytes());
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());

    let key_base = 56 + toc_len;
    let val_end = if is_root { BS - BTREE_INFO_SIZE } else { BS };

    let mut k_cursor = 0usize;
    let mut v_cursor = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        v_cursor += v.len();
        let toc_off = 56 + i * 8;
        blk[toc_off..toc_off + 2].copy_from_slice(&(k_cursor as u16).to_le_bytes());
        blk[toc_off + 2..toc_off + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
        blk[toc_off + 4..toc_off + 6].copy_from_slice(&(v_cursor as u16).to_le_bytes());
        blk[toc_off + 6..toc_off + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        blk[key_base + k_cursor..key_base + k_cursor + k.len()].copy_from_slice(k);
        blk[val_end - v_cursor..val_end - v_cursor + v.len()].copy_from_slice(v);
        k_cursor += k.len();
    }

    if is_root {
        let info = BS - BTREE_INFO_SIZE;
        blk[info + 4..info + 8].copy_from_slice(&(BS as u32).to_le_bytes());
    }
    stamp_fletcher64(&mut blk);
    blk
}

fn omap_kv(oid: u64, xid: u64, flags: u32, paddr: u64) -> ([u8; 16], [u8; 16]) {
    let mut k = [0u8; 16];
    k[0..8].copy_from_slice(&oid.to_le_bytes());
    k[8..16].copy_from_slice(&xid.to_le_bytes());
    let mut v = [0u8; 16];
    v[0..4].copy_from_slice(&flags.to_le_bytes());
    v[4..8].copy_from_slice(&(BS as u32).to_le_bytes());
    v[8..16].copy_from_slice(&paddr.to_le_bytes());
    (k, v)
}

#[test]
fn fletcher64_verifies_valid_and_rejects_single_bit_flip() {
    let mut blk = vec![0u8; BS];
    blk[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
    blk[100] = 0x5A;
    stamp_fletcher64(&mut blk);
    assert!(verify_block_checksum(&blk));
    assert!(compute_fletcher64(&blk).is_some());

    // Flip 1 bit anywhere in payload -> verification MUST fail
    blk[100] ^= 0x01;
    assert!(!verify_block_checksum(&blk));

    // Short / misaligned buffers return None/false
    assert_eq!(compute_fletcher64(&[0u8; 8]), None);
    assert!(!verify_block_checksum(&[0u8; 13]));
}

#[test]
fn checkpoint_ring_filters_non_nxsb_foreign_uuid_corrupt_and_handles_bit31_tree() {
    let uuid = [0x11u8; 16];
    let foreign_uuid = [0x22u8; 16];
    let mut img = vec![0u8; 32 * BS];

    // Block 0: bootstrap NXSB (xid=1), ring at blocks 2..8 (6 blocks)
    img[0..BS].copy_from_slice(&build_nxsb(1, 1, uuid, 32, 2, 6, 10));
    // Block 2: interleaved OBJECT_TYPE_CHECKPOINT_MAP (0x0C) -> must be ignored
    let mut cpm = vec![0u8; BS];
    write_obj_hdr(&mut cpm, 99, 2, OBJ_PHYSICAL | OBJECT_TYPE_CHECKPOINT_MAP, 0);
    stamp_fletcher64(&mut cpm);
    img[2 * BS..3 * BS].copy_from_slice(&cpm);
    // Block 3: valid NXSB xid=2
    img[3 * BS..4 * BS].copy_from_slice(&build_nxsb(1, 2, uuid, 32, 2, 6, 10));
    // Block 4: foreign UUID NXSB xid=99 -> must be rejected!
    img[4 * BS..5 * BS].copy_from_slice(&build_nxsb(1, 99, foreign_uuid, 32, 2, 6, 10));
    // Block 5: valid NXSB xid=4
    img[5 * BS..6 * BS].copy_from_slice(&build_nxsb(1, 4, uuid, 32, 2, 6, 10));
    // Block 6: corrupt checksum NXSB xid=5 -> must be rejected!
    let mut bad = build_nxsb(1, 5, uuid, 32, 2, 6, 10);
    bad[400] ^= 0x80;
    img[6 * BS..7 * BS].copy_from_slice(&bad);
    // Block 7: valid NXSB xid=3
    img[7 * BS..8 * BS].copy_from_slice(&build_nxsb(1, 3, uuid, 32, 2, 6, 10));

    let reader = MemReader {
        data: img,
        bad_paddrs: HashSet::new(),
    };
    let cps = load_checkpoints(&reader, false).unwrap();
    let xids: Vec<u64> = cps.iter().map(|c| c.o_xid).collect();
    assert_eq!(xids, vec![4, 3, 2]);

    // Bit-31 NX_DESC_BLOCKS_TREE: if descriptor tree block is corrupt, MUST error (never fall back to stale block 0!)
    let mut img_tree = vec![0u8; 16 * BS];
    img_tree[0..BS].copy_from_slice(&build_nxsb(
        1,
        1,
        uuid,
        16,
        5,
        NX_DESC_BLOCKS_TREE | 1,
        10,
    ));
    let reader_corrupt_tree = MemReader {
        data: img_tree,
        bad_paddrs: HashSet::new(),
    };
    assert!(matches!(
        load_checkpoints(&reader_corrupt_tree, false),
        Err(RecoveryError::UnsupportedFilesystem(_))
    ));
}

#[test]
fn omap_greatest_le_lookup_honors_deleted_flag_and_multi_level_physical_virtual_btrees() {
    let mut img = vec![0u8; 32 * BS];

    // Build 2-level Physical OMAP B-Tree:
    //   Root at block 11 -> Leaf A (block 12), Leaf B (block 13)
    //   Leaf A: (oid=100, xid=2) -> paddr 20; (oid=100, xid=4) -> OMAP_VAL_DELETED
    //   Leaf B: (oid=200, xid=1) -> paddr 21 (virtual FS leaf 1); (oid=201, xid=1) -> paddr 22 (virtual FS leaf 2)
    let (k1, v1) = omap_kv(100, 2, 0, 20);
    let (k2, v2) = omap_kv(100, 4, OMAP_VAL_DELETED, 20);
    let (k3, v3) = omap_kv(200, 1, 0, 21);
    let (k4, v4) = omap_kv(201, 1, 0, 22);

    let leaf_a = build_fixed_btree_node(12, 4, false, true, 0, 16, 16, &[(&k1, &v1), (&k2, &v2)]);
    let leaf_b = build_fixed_btree_node(13, 4, false, true, 0, 16, 16, &[(&k3, &v3), (&k4, &v4)]);
    let ptr_a = 12u64.to_le_bytes();
    let ptr_b = 13u64.to_le_bytes();
    let root_omap = build_fixed_btree_node(
        11,
        4,
        true,
        false,
        1,
        16,
        16,
        &[(&k1, &ptr_a), (&k3, &ptr_b)],
    );
    let omap_phys = build_omap_phys(10, 4, 11);

    img[10 * BS..11 * BS].copy_from_slice(&omap_phys);
    img[11 * BS..12 * BS].copy_from_slice(&root_omap);
    img[12 * BS..13 * BS].copy_from_slice(&leaf_a);
    img[13 * BS..14 * BS].copy_from_slice(&leaf_b);

    // Build 2-level Virtual FS B-Tree: Root at paddr 15 -> virtual OIDs 200 (paddr 21) & 201 (paddr 22)
    let fs_leaf1 = build_var_btree_node(200, 1, false, true, 0, &[(b"k_a", b"val_a")]);
    let fs_leaf2 = build_var_btree_node(201, 1, false, true, 0, &[(b"k_b", b"val_b")]);
    let child_200 = 200u64.to_le_bytes();
    let child_201 = 201u64.to_le_bytes();
    let fs_root = build_var_btree_node(
        199,
        1,
        true,
        false,
        1,
        &[(b"k_a", &child_200), (b"k_b", &child_201)],
    );
    img[15 * BS..16 * BS].copy_from_slice(&fs_root);
    img[21 * BS..22 * BS].copy_from_slice(&fs_leaf1);
    img[22 * BS..23 * BS].copy_from_slice(&fs_leaf2);

    let reader: Arc<dyn VolumeReader> = Arc::new(MemReader {
        data: img.clone(),
        bad_paddrs: HashSet::new(),
    });
    let omap = OmapTree::open(Arc::clone(&reader), BS, 10).unwrap();

    // Greatest-<= lookup across xids & OMAP_VAL_DELETED check
    assert_eq!(omap.lookup(100, 1), None);
    assert_eq!(omap.lookup(100, 2), Some(20));
    assert_eq!(omap.lookup(100, 3), Some(20));
    assert_eq!(
        omap.lookup(100, 4),
        None,
        "OMAP_VAL_DELETED must return None immediately"
    );
    assert_eq!(
        omap.lookup(100, 10),
        None,
        "must NEVER fall back to xid=2 after OMAP_VAL_DELETED at xid=4"
    );
    assert_eq!(omap.lookup(200, 5), Some(21));
    assert_eq!(omap.lookup(201, 5), Some(22));

    // Walk 2-level Virtual FS B-Tree
    let cancel = AtomicBool::new(false);
    let mut bad_sectors = 0u64;
    let mut pairs = Vec::new();
    let visited = walk_leaves(
        reader.as_ref(),
        BS,
        15,
        NodeStorage::Virtual {
            omap: &omap,
            max_xid: 5,
        },
        None,
        &BTreeWalkLimits::default(),
        &cancel,
        &mut bad_sectors,
        &mut |k, v| {
            pairs.push((k.to_vec(), v.to_vec()));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(bad_sectors, 0);
    assert_eq!(visited.len(), 3); // root 15 + leaves 21, 22
    assert_eq!(
        pairs,
        vec![
            (b"k_a".to_vec(), b"val_a".to_vec()),
            (b"k_b".to_vec(), b"val_b".to_vec())
        ]
    );

    // Prune leaf 21 via skip_paddrs (O(1) CoW diffing) -> only leaf 22 walked
    let mut skip = HashSet::new();
    skip.insert(21u64);
    let mut pruned = Vec::new();
    walk_leaves(
        reader.as_ref(),
        BS,
        15,
        NodeStorage::Virtual {
            omap: &omap,
            max_xid: 5,
        },
        Some(&skip),
        &BTreeWalkLimits::default(),
        &cancel,
        &mut bad_sectors,
        &mut |k, v| {
            pruned.push((k.to_vec(), v.to_vec()));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(pruned, vec![(b"k_b".to_vec(), b"val_b".to_vec())]);

    // Simulate BadSector on leaf 21 -> skips leaf 21, increments bad_sector_warnings, still reads leaf 22!
    let mut bad_set = HashSet::new();
    bad_set.insert(21u64);
    let faulty: Arc<dyn VolumeReader> = Arc::new(MemReader {
        data: img,
        bad_paddrs: bad_set,
    });
    let omap_faulty = OmapTree::open(Arc::clone(&faulty), BS, 10).unwrap();
    let mut survived = Vec::new();
    let mut warn = 0u64;
    walk_leaves(
        faulty.as_ref(),
        BS,
        15,
        NodeStorage::Virtual {
            omap: &omap_faulty,
            max_xid: 5,
        },
        None,
        &BTreeWalkLimits::default(),
        &cancel,
        &mut warn,
        &mut |k, v| {
            survived.push((k.to_vec(), v.to_vec()));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(warn, 1);
    assert_eq!(survived, vec![(b"k_b".to_vec(), b"val_b".to_vec())]);
}
