//! Reusable Apple APFS synthetic container/volume/checkpoint binary image builder for TDD tests.

use trecovery_core::fs::apfs::fletcher64::stamp_fletcher64;
use trecovery_core::fs::apfs::{
    APFS_FS_UNENCRYPTED, APFS_INCOMPAT_CASE_INSENSITIVE, APFS_MAGIC, APFS_TYPE_DIR_REC,
    APFS_TYPE_FILE_EXTENT, APFS_TYPE_INODE, APFS_TYPE_XATTR, BTNODE_FIXED_KV_SIZE, BTNODE_LEAF,
    BTNODE_ROOT, BTREE_INFO_SIZE, INODE_IS_COMPRESSED, INO_EXT_TYPE_DSTREAM, NX_MAGIC,
    OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE, OBJECT_TYPE_FS, OBJECT_TYPE_NX_SUPERBLOCK,
    OBJECT_TYPE_OMAP, OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL,
};

pub const APFS_BS: usize = 4096;

pub fn write_obj_hdr(block: &mut [u8], oid: u64, xid: u64, o_type: u32, o_subtype: u32) {
    block[8..16].copy_from_slice(&oid.to_le_bytes());
    block[16..24].copy_from_slice(&xid.to_le_bytes());
    block[24..28].copy_from_slice(&o_type.to_le_bytes());
    block[28..32].copy_from_slice(&o_subtype.to_le_bytes());
}

pub fn make_j_key(obj_id: u64, obj_type: u8) -> [u8; 8] {
    let val = (obj_id & 0x0FFF_FFFF_FFFF_FFFF) | ((obj_type as u64) << 60);
    val.to_le_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn make_inode_kv(
    inode_id: u64,
    parent_id: u64,
    private_id: u64,
    mode: u16,
    file_size: Option<u64>,
    mod_time_secs: u64,
    is_compressed: bool,
    prepend_name_xfield: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let key = make_j_key(inode_id, APFS_TYPE_INODE).to_vec();
    let mut val = vec![0u8; 92];
    val[0..8].copy_from_slice(&parent_id.to_le_bytes());
    val[8..16].copy_from_slice(&private_id.to_le_bytes());
    let mod_ns = mod_time_secs * 1_000_000_000;
    val[24..32].copy_from_slice(&mod_ns.to_le_bytes());
    if is_compressed {
        val[48..56].copy_from_slice(&INODE_IS_COMPRESSED.to_le_bytes());
    }
    val[80..82].copy_from_slice(&mode.to_le_bytes());

    // Build optional 8-byte aligned xf_blob_t
    let mut xfields: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(nm) = prepend_name_xfield {
        // INO_EXT_TYPE_NAME (4): tests 8-byte alignment padding before INO_EXT_TYPE_DSTREAM!
        let mut nb = nm.as_bytes().to_vec();
        nb.push(0);
        xfields.push((4u8, nb));
    }
    if let Some(sz) = file_size {
        let mut ds = vec![0u8; 40];
        ds[0..8].copy_from_slice(&sz.to_le_bytes());
        ds[8..16].copy_from_slice(&sz.to_le_bytes());
        xfields.push((INO_EXT_TYPE_DSTREAM, ds));
    }

    if !xfields.is_empty() {
        let num_exts = xfields.len() as u16;
        let mut payloads = Vec::new();
        for (_, data) in &xfields {
            payloads.extend_from_slice(data);
            let pad = ((data.len() + 7) & !7) - data.len();
            payloads.resize(payloads.len() + pad, 0);
        }
        val.extend_from_slice(&num_exts.to_le_bytes());
        val.extend_from_slice(&(payloads.len() as u16).to_le_bytes());
        for (x_type, data) in &xfields {
            val.push(*x_type);
            val.push(0); // x_flags
            val.extend_from_slice(&(data.len() as u16).to_le_bytes());
        }
        val.extend_from_slice(&payloads);
    }

    (key, val)
}

pub fn make_drec_kv(
    parent_oid: u64,
    file_id: u64,
    name: &[u8],
    hashed: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut key = make_j_key(parent_oid, APFS_TYPE_DIR_REC).to_vec();
    let name_with_nul_len = name.len() + 1;
    if hashed {
        let len_and_hash: u32 = (name_with_nul_len as u32 & 0x03FF) | (0x0012_3456 << 10);
        key.extend_from_slice(&len_and_hash.to_le_bytes());
    } else {
        key.extend_from_slice(&(name_with_nul_len as u16).to_le_bytes());
    }
    key.extend_from_slice(name);
    key.push(0); // APFS trailing NUL

    let mut val = vec![0u8; 18];
    val[0..8].copy_from_slice(&file_id.to_le_bytes());
    (key, val)
}

pub fn make_extent_kv(
    private_id: u64,
    logical_addr: u64,
    byte_len: u64,
    phys_block_num: u64,
    crypto_id: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut key = make_j_key(private_id, APFS_TYPE_FILE_EXTENT).to_vec();
    key.extend_from_slice(&logical_addr.to_le_bytes());
    let mut val = vec![0u8; 24];
    val[0..8].copy_from_slice(&byte_len.to_le_bytes());
    val[8..16].copy_from_slice(&phys_block_num.to_le_bytes());
    val[16..24].copy_from_slice(&crypto_id.to_le_bytes());
    (key, val)
}

pub fn make_xattr_kv(inode_id: u64, xattr_name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut key = make_j_key(inode_id, APFS_TYPE_XATTR).to_vec();
    let name_len = (xattr_name.len() + 1) as u16;
    key.extend_from_slice(&name_len.to_le_bytes());
    key.extend_from_slice(xattr_name.as_bytes());
    key.push(0);
    (key, vec![0u8; 16])
}

pub fn make_omap_phys(oid: u64, xid: u64, tree_root_paddr: u64) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BS];
    write_obj_hdr(&mut blk, oid, xid, OBJ_PHYSICAL | OBJECT_TYPE_OMAP, 0);
    blk[48..56].copy_from_slice(&tree_root_paddr.to_le_bytes());
    stamp_fletcher64(&mut blk);
    blk
}

pub fn make_omap_leaf(oid: u64, xid: u64, mappings: &[(u64, u64, u32, u64)]) -> Vec<u8> {
    let mut sorted = mappings.to_vec();
    sorted.sort_by_key(|&(o, x, _, _)| (o, x));

    let mut blk = vec![0u8; APFS_BS];
    write_obj_hdr(&mut blk, oid, xid, OBJ_PHYSICAL | OBJECT_TYPE_BTREE, 0);
    let flags = BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE;
    let toc_len = sorted.len() * 4;
    blk[32..34].copy_from_slice(&flags.to_le_bytes());
    blk[34..36].copy_from_slice(&0u16.to_le_bytes());
    blk[36..40].copy_from_slice(&(sorted.len() as u32).to_le_bytes());
    blk[40..42].copy_from_slice(&0u16.to_le_bytes());
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());

    let key_base = 56 + toc_len;
    let val_end = APFS_BS - BTREE_INFO_SIZE;
    let mut k_cur = 0usize;
    let mut v_cur = 0usize;

    for (i, &(m_oid, m_xid, m_flags, paddr)) in sorted.iter().enumerate() {
        let mut k = [0u8; 16];
        k[0..8].copy_from_slice(&m_oid.to_le_bytes());
        k[8..16].copy_from_slice(&m_xid.to_le_bytes());
        let mut v = [0u8; 16];
        v[0..4].copy_from_slice(&m_flags.to_le_bytes());
        v[4..8].copy_from_slice(&(APFS_BS as u32).to_le_bytes());
        v[8..16].copy_from_slice(&paddr.to_le_bytes());

        v_cur += 16;
        let toc_off = 56 + i * 4;
        blk[toc_off..toc_off + 2].copy_from_slice(&(k_cur as u16).to_le_bytes());
        blk[toc_off + 2..toc_off + 4].copy_from_slice(&(v_cur as u16).to_le_bytes());
        blk[key_base + k_cur..key_base + k_cur + 16].copy_from_slice(&k);
        blk[val_end - v_cur..val_end - v_cur + 16].copy_from_slice(&v);
        k_cur += 16;
    }

    let info = APFS_BS - BTREE_INFO_SIZE;
    blk[info + 4..info + 8].copy_from_slice(&(APFS_BS as u32).to_le_bytes());
    blk[info + 8..info + 12].copy_from_slice(&16u32.to_le_bytes());
    blk[info + 12..info + 16].copy_from_slice(&16u32.to_le_bytes());
    stamp_fletcher64(&mut blk);
    blk
}

pub fn make_fs_btree_node(
    oid: u64,
    xid: u64,
    is_root: bool,
    is_leaf: bool,
    level: u16,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BS];
    let o_type = OBJ_VIRTUAL
        | if is_root {
            OBJECT_TYPE_BTREE
        } else {
            OBJECT_TYPE_BTREE_NODE
        };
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
    let val_end = if is_root {
        APFS_BS - BTREE_INFO_SIZE
    } else {
        APFS_BS
    };

    let mut k_cur = 0usize;
    let mut v_cur = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        v_cur += v.len();
        let toc_off = 56 + i * 8;
        blk[toc_off..toc_off + 2].copy_from_slice(&(k_cur as u16).to_le_bytes());
        blk[toc_off + 2..toc_off + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
        blk[toc_off + 4..toc_off + 6].copy_from_slice(&(v_cur as u16).to_le_bytes());
        blk[toc_off + 6..toc_off + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        blk[key_base + k_cur..key_base + k_cur + k.len()].copy_from_slice(k);
        blk[val_end - v_cur..val_end - v_cur + v.len()].copy_from_slice(v);
        k_cur += k.len();
    }

    if is_root {
        let info = APFS_BS - BTREE_INFO_SIZE;
        blk[info + 4..info + 8].copy_from_slice(&(APFS_BS as u32).to_le_bytes());
    }
    stamp_fletcher64(&mut blk);
    blk
}

#[allow(clippy::too_many_arguments)]
pub fn make_apsb(
    fs_oid: u64,
    xid: u64,
    vol_uuid: [u8; 16],
    name: &str,
    omap_oid: u64,
    root_tree_oid: u64,
    unencrypted: bool,
    hashed_drec: bool,
) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BS];
    write_obj_hdr(&mut blk, fs_oid, xid, OBJ_VIRTUAL | OBJECT_TYPE_FS, 0);
    blk[32..36].copy_from_slice(&APFS_MAGIC.to_le_bytes());
    let incompat = if hashed_drec {
        APFS_INCOMPAT_CASE_INSENSITIVE
    } else {
        0
    };
    blk[56..64].copy_from_slice(&incompat.to_le_bytes());
    blk[128..136].copy_from_slice(&omap_oid.to_le_bytes());
    blk[136..144].copy_from_slice(&root_tree_oid.to_le_bytes());
    blk[240..256].copy_from_slice(&vol_uuid);
    let fs_flags = if unencrypted { APFS_FS_UNENCRYPTED } else { 0 };
    blk[264..272].copy_from_slice(&fs_flags.to_le_bytes());
    let nb = name.as_bytes();
    blk[704..704 + nb.len().min(255)].copy_from_slice(&nb[..nb.len().min(255)]);
    stamp_fletcher64(&mut blk);
    blk
}

pub fn make_nxsb(
    xid: u64,
    uuid: [u8; 16],
    block_count: u64,
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    omap_oid: u64,
    fs_oids: &[u64],
) -> Vec<u8> {
    let mut blk = vec![0u8; APFS_BS];
    write_obj_hdr(&mut blk, 1, xid, OBJ_EPHEMERAL | OBJECT_TYPE_NX_SUPERBLOCK, 0);
    blk[32..36].copy_from_slice(&NX_MAGIC.to_le_bytes());
    blk[36..40].copy_from_slice(&(APFS_BS as u32).to_le_bytes());
    blk[40..48].copy_from_slice(&block_count.to_le_bytes());
    blk[72..88].copy_from_slice(&uuid);
    blk[104..108].copy_from_slice(&xp_desc_blocks.to_le_bytes());
    blk[112..120].copy_from_slice(&xp_desc_base.to_le_bytes());
    blk[160..168].copy_from_slice(&omap_oid.to_le_bytes());
    blk[180..184].copy_from_slice(&100u32.to_le_bytes());
    for (i, &oid) in fs_oids.iter().enumerate() {
        blk[184 + i * 8..192 + i * 8].copy_from_slice(&oid.to_le_bytes());
    }
    stamp_fletcher64(&mut blk);
    blk
}

pub fn put_block(img: &mut [u8], paddr: u64, blk: &[u8]) {
    let off = (paddr as usize) * APFS_BS;
    img[off..off + APFS_BS].copy_from_slice(blk);
}
