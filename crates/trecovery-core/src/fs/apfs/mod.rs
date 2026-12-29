//! Pure-Rust, panic-free Apple File System (APFS) read-only parser and CoW checkpoint recovery engine.

pub mod btree;
pub mod container;
pub mod fletcher64;
pub mod omap;
pub mod scanner;
pub mod volume;

pub use scanner::scan_apfs_volume;
pub use volume::{list_container_volumes, ApfsVolumeMeta};

/// APFS Container Superblock magic (`"NXSB"` in little-endian).
pub const NX_MAGIC: u32 = 0x4253_584E;
/// APFS Volume Superblock magic (`"APSB"` in little-endian).
pub const APFS_MAGIC: u32 = 0x4253_5041;

/// Object header size (`obj_phys_t`).
pub const OBJ_PHYS_SIZE: usize = 32;

/// Object type masks (`o_type`).
pub const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
pub const OBJ_STORAGETYPE_MASK: u32 = 0xC000_0000;
pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;

/// Core APFS object types.
pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x0002;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x0003;
pub const OBJECT_TYPE_OMAP: u32 = 0x000B;
pub const OBJECT_TYPE_CHECKPOINT_MAP: u32 = 0x000C;
pub const OBJECT_TYPE_FS: u32 = 0x000D;

/// B-Tree node flags (`btn_flags`).
pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub const BTREE_INFO_SIZE: usize = 40;

/// OMAP value flags (`ov_flags`).
pub const OMAP_VAL_DELETED: u32 = 0x0000_0001;

/// `nx_xp_desc_blocks` bit 31 indicates descriptor area is stored as a physical B-Tree.
pub const NX_DESC_BLOCKS_TREE: u32 = 0x8000_0000;

/// APFS Volume `apfs_fs_flags` / feature flags.
pub const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
pub const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x0000_0001;
pub const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x0000_0008;

/// APFS FS Root B-Tree record types (`j_obj_types`, top 4 bits of `j_key_t.obj_id_and_type`).
pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_XATTR: u8 = 4;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;

/// APFS inode flags & xfield types.
pub const INODE_IS_COMPRESSED: u64 = 0x0020;
pub const INO_EXT_TYPE_DSTREAM: u8 = 8;
pub const CRYPTO_SW_ID: u64 = 4;

/// POSIX file mode masks in `j_inode_val_t.mode`.
pub const S_IFMT: u16 = 0o170_000;
pub const S_IFDIR: u16 = 0o040_000;
pub const S_IFREG: u16 = 0o100_000;

/// Root directory inode OID in APFS (`ROOT_DIR_INO_NUM`).
pub const APFS_ROOT_DIR_OID: u64 = 2;

/// Formats a 16-byte big-endian APFS UUID into canonical lowercase hyphenated text.
pub fn format_apfs_uuid(raw: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3],
        raw[4], raw[5],
        raw[6], raw[7],
        raw[8], raw[9],
        raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}
