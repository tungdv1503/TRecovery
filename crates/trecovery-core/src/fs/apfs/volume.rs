//! APFS Volume Superblock (`APSB`) parser and Apple-spec FS Root B-Tree record decoders
//! (`j_inode_val_t` + 8-byte aligned `INO_EXT_TYPE_DSTREAM`, `j_drec_hashed_key_t` & `j_drec_key_t`,
//! `j_file_extent_val_t` with `crypto_id`, and `j_xattr_key_t` for `com.apple.decmpfs`).

use crate::error::{RecoveryError, Result};
use crate::fs::apfs::btree::read_block;
use crate::fs::apfs::container::{load_checkpoints, NxSuperblock};
use crate::fs::apfs::fletcher64::verify_block_checksum;
use crate::fs::apfs::omap::OmapTree;
use crate::fs::apfs::{
    format_apfs_uuid, APFS_FS_UNENCRYPTED, APFS_INCOMPAT_CASE_INSENSITIVE,
    APFS_INCOMPAT_NORMALIZATION_INSENSITIVE, APFS_MAGIC, APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT,
    APFS_TYPE_INODE, APFS_TYPE_XATTR, CRYPTO_SW_ID, INODE_IS_COMPRESSED, INO_EXT_TYPE_DSTREAM,
    OBJECT_TYPE_FS, OBJECT_TYPE_MASK,
};
use crate::io::VolumeReader;
use std::sync::Arc;

pub const MAX_APFS_VOLUMES_PER_CONTAINER: usize = 32;

/// Parsed APFS Volume Superblock (`apfs_superblock_t`).
#[derive(Debug, Clone)]
pub struct ApsbSuperblock {
    pub volume_index: u32,
    pub fs_oid: u64,
    pub vol_uuid: String,
    pub name: String,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub fs_flags: u64,
    pub features: u64,
    pub incompatible_features: u64,
    pub num_files: u64,
    pub num_directories: u64,
}

impl ApsbSuperblock {
    pub fn parse(block: &[u8], volume_index: u32, fs_oid: u64) -> Result<Self> {
        if block.len() < 960 {
            return Err(RecoveryError::CorruptMetadata(
                "APFS APSB block shorter than 960 bytes".into(),
            ));
        }
        if !verify_block_checksum(block) {
            return Err(RecoveryError::CorruptMetadata(
                "APFS APSB Fletcher-64 checksum mismatch".into(),
            ));
        }
        let o_type = u32::from_le_bytes(block[24..28].try_into().unwrap());
        if (o_type & OBJECT_TYPE_MASK) != OBJECT_TYPE_FS {
            return Err(RecoveryError::CorruptMetadata(format!(
                "expected OBJECT_TYPE_FS (0x0D), got {o_type:#x}"
            )));
        }
        let magic = u32::from_le_bytes(block[32..36].try_into().unwrap());
        if magic != APFS_MAGIC {
            return Err(RecoveryError::CorruptMetadata("missing APSB magic".into()));
        }

        let features = u64::from_le_bytes(block[40..48].try_into().unwrap());
        let incompatible_features = u64::from_le_bytes(block[56..64].try_into().unwrap());
        let omap_oid = u64::from_le_bytes(block[128..136].try_into().unwrap());
        let root_tree_oid = u64::from_le_bytes(block[136..144].try_into().unwrap());
        let num_files = u64::from_le_bytes(block[184..192].try_into().unwrap());
        let num_directories = u64::from_le_bytes(block[192..200].try_into().unwrap());
        let uuid_raw: [u8; 16] = block[240..256].try_into().unwrap();
        let vol_uuid = format_apfs_uuid(uuid_raw);
        let fs_flags = u64::from_le_bytes(block[264..272].try_into().unwrap());

        let name_bytes = &block[704..960];
        let nul_pos = name_bytes.iter().position(|&b| b == 0).unwrap_or(256);
        let raw_name = String::from_utf8_lossy(&name_bytes[..nul_pos]).into_owned();
        let name = if raw_name.is_empty() {
            format!("APFS Volume {}", volume_index + 1)
        } else {
            raw_name
        };

        Ok(Self {
            volume_index,
            fs_oid,
            vol_uuid,
            name,
            omap_oid,
            root_tree_oid,
            fs_flags,
            features,
            incompatible_features,
            num_files,
            num_directories,
        })
    }

    /// True if FileVault / volume encryption is enabled (`APFS_FS_UNENCRYPTED` bit unset).
    pub fn is_encrypted(&self) -> bool {
        (self.fs_flags & APFS_FS_UNENCRYPTED) == 0
    }

    /// True when the volume uses `j_drec_hashed_key_t` (4-byte length+hash) for directory records.
    pub fn uses_hashed_drec_keys(&self) -> bool {
        (self.incompatible_features
            & (APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE))
            != 0
    }
}

/// Summary metadata for a single APFS Volume discovered inside an `NXSB` container.
#[derive(Debug, Clone)]
pub struct ApfsVolumeMeta {
    pub volume_index: u32,
    pub vol_uuid: String,
    pub name: String,
    pub is_encrypted: bool,
}

/// Resolves all `APSB` volumes from a specific `NXSB` checkpoint (capped at `MAX_APFS_VOLUMES_PER_CONTAINER`).
pub fn resolve_volumes_at_checkpoint(
    reader: Arc<dyn VolumeReader>,
    nx: &NxSuperblock,
) -> Result<Vec<ApsbSuperblock>> {
    let bs = nx.block_size as usize;
    let container_omap = OmapTree::open(Arc::clone(&reader), bs, nx.omap_oid)?;
    let mut out = Vec::new();
    for (idx, &fs_oid) in nx
        .fs_oids
        .iter()
        .take(MAX_APFS_VOLUMES_PER_CONTAINER)
        .enumerate()
    {
        let Some(paddr) = container_omap.lookup(fs_oid, nx.o_xid) else {
            continue;
        };
        let block = match read_block(reader.as_ref(), bs, paddr) {
            Ok(b) => b,
            Err(RecoveryError::DeviceDisconnected) => return Err(RecoveryError::DeviceDisconnected),
            Err(_) => continue,
        };
        if let Ok(apsb) = ApsbSuperblock::parse(&block, idx as u32, fs_oid) {
            out.push(apsb);
        }
    }
    Ok(out)
}

/// Lists `(container_uuid, volumes)` from the latest valid Checkpoint Ring `NXSB`.
pub fn list_container_volumes(
    reader: Arc<dyn VolumeReader>,
    bail_on_bad_sector: bool,
) -> Result<(String, Vec<ApfsVolumeMeta>)> {
    let checkpoints = load_checkpoints(reader.as_ref(), bail_on_bad_sector)?;
    let latest = &checkpoints[0];
    let volumes = resolve_volumes_at_checkpoint(reader, latest)?;
    let metas = volumes
        .into_iter()
        .map(|v| {
            let is_encrypted = v.is_encrypted();
            ApfsVolumeMeta {
                volume_index: v.volume_index,
                vol_uuid: v.vol_uuid,
                name: v.name,
                is_encrypted,
            }
        })
        .collect();
    Ok((latest.container_uuid.clone(), metas))
}

/// Parsed APFS FS Root B-Tree record variants.
#[derive(Debug, Clone)]
pub enum ApfsFsRecord {
    Inode(ApfsInode),
    DirRec(ApfsDirRec),
    FileExtent(ApfsFileExtent),
    CompressedXattr { inode_id: u64 },
}

#[derive(Debug, Clone)]
pub struct ApfsInode {
    pub inode_id: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub mod_time_secs: Option<i64>,
    pub mode: u16,
    pub is_compressed: bool,
    pub file_size: u64,
    pub has_encrypted_dstream: bool,
}

#[derive(Debug, Clone)]
pub struct ApfsDirRec {
    pub parent_oid: u64,
    pub file_id: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ApfsFileExtent {
    pub private_id: u64,
    pub logical_addr: u64,
    pub byte_len: u64,
    pub phys_block_num: u64,
    pub is_encrypted: bool,
}

/// Decodes a single key/value pair from an APFS FS Root B-Tree leaf node.
pub fn parse_fs_record(
    key: &[u8],
    val: &[u8],
    prefer_hashed_drec: bool,
) -> Option<ApfsFsRecord> {
    if key.len() < 8 {
        return None;
    }
    let obj_id_and_type = u64::from_le_bytes(key[0..8].try_into().ok()?);
    let obj_id = obj_id_and_type & 0x0FFF_FFFF_FFFF_FFFF;
    let obj_type = ((obj_id_and_type >> 60) & 0x0F) as u8;

    match obj_type {
        APFS_TYPE_INODE => parse_inode_record(obj_id, val).map(ApfsFsRecord::Inode),
        APFS_TYPE_XATTR => {
            if is_decmpfs_xattr_key(key) {
                Some(ApfsFsRecord::CompressedXattr { inode_id: obj_id })
            } else {
                None
            }
        }
        APFS_TYPE_FILE_EXTENT => {
            parse_file_extent_record(obj_id, key, val).map(ApfsFsRecord::FileExtent)
        }
        APFS_TYPE_DIR_REC => {
            parse_dir_rec(obj_id, key, val, prefer_hashed_drec).map(ApfsFsRecord::DirRec)
        }
        _ => None,
    }
}

fn parse_inode_record(inode_id: u64, val: &[u8]) -> Option<ApfsInode> {
    if val.len() < 92 {
        return None;
    }
    let parent_id = u64::from_le_bytes(val[0..8].try_into().ok()?);
    let private_id = u64::from_le_bytes(val[8..16].try_into().ok()?);
    let mod_time_ns = u64::from_le_bytes(val[24..32].try_into().ok()?);
    let internal_flags = u64::from_le_bytes(val[48..56].try_into().ok()?);
    let mode = u16::from_le_bytes(val[80..82].try_into().ok()?);
    let is_compressed = (internal_flags & INODE_IS_COMPRESSED) != 0;

    let mod_time_secs = if mod_time_ns > 0 {
        Some((mod_time_ns / 1_000_000_000) as i64)
    } else {
        None
    };

    // Parse 8-byte aligned xf_blob_t starting at byte 92 to extract INO_EXT_TYPE_DSTREAM (8).
    let (file_size, has_encrypted_dstream) = parse_inode_dstream_xfield(&val[92..]);

    Some(ApfsInode {
        inode_id,
        parent_id,
        private_id,
        mod_time_secs,
        mode,
        is_compressed,
        file_size,
        has_encrypted_dstream,
    })
}

fn parse_inode_dstream_xfield(xf: &[u8]) -> (u64, bool) {
    if xf.len() < 4 {
        return (0, false);
    }
    let num_exts = u16::from_le_bytes([xf[0], xf[1]]) as usize;
    let headers_end = match 4usize.checked_add(num_exts.saturating_mul(4)) {
        Some(end) if end <= xf.len() => end,
        _ => return (0, false),
    };

    let mut data_off = headers_end;
    for i in 0..num_exts {
        let h = &xf[4 + i * 4..8 + i * 4];
        let x_type = h[0];
        let x_size = u16::from_le_bytes([h[2], h[3]]) as usize;
        let aligned_size = (x_size.saturating_add(7)) & !7;
        let Some(payload_end) = data_off.checked_add(x_size) else {
            break;
        };
        if payload_end > xf.len() {
            break;
        }
        if x_type == INO_EXT_TYPE_DSTREAM && x_size >= 24 {
            let d = &xf[data_off..payload_end];
            let size = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let default_crypto_id = u64::from_le_bytes(d[16..24].try_into().unwrap());
            let encrypted = default_crypto_id != 0 && default_crypto_id != CRYPTO_SW_ID;
            return (size, encrypted);
        }
        let Some(next_off) = data_off.checked_add(aligned_size) else {
            break;
        };
        data_off = next_off;
    }
    (0, false)
}

fn is_decmpfs_xattr_key(key: &[u8]) -> bool {
    if key.len() < 10 {
        return false;
    }
    let name_len = u16::from_le_bytes([key[8], key[9]]) as usize;
    let Some(name_slice) = key.get(10..10 + name_len) else {
        return false;
    };
    let trimmed = name_slice.strip_suffix(&[0]).unwrap_or(name_slice);
    trimmed == b"com.apple.decmpfs"
}

fn parse_file_extent_record(private_id: u64, key: &[u8], val: &[u8]) -> Option<ApfsFileExtent> {
    if key.len() < 16 || val.len() < 24 {
        return None;
    }
    let logical_addr = u64::from_le_bytes(key[8..16].try_into().ok()?);
    let len_and_flags = u64::from_le_bytes(val[0..8].try_into().ok()?);
    let byte_len = len_and_flags & 0x00FF_FFFF_FFFF_FFFF;
    let phys_block_num = u64::from_le_bytes(val[8..16].try_into().ok()?);
    let crypto_id = u64::from_le_bytes(val[16..24].try_into().ok()?);
    let is_encrypted = crypto_id != 0 && crypto_id != CRYPTO_SW_ID;
    if byte_len == 0 {
        return None;
    }
    Some(ApfsFileExtent {
        private_id,
        logical_addr,
        byte_len,
        phys_block_num,
        is_encrypted,
    })
}

fn parse_dir_rec(
    parent_oid: u64,
    key: &[u8],
    val: &[u8],
    prefer_hashed_drec: bool,
) -> Option<ApfsDirRec> {
    if val.len() < 18 {
        return None;
    }
    let file_id = u64::from_le_bytes(val[0..8].try_into().ok()?);

    // Decode either j_drec_hashed_key_t (4-byte name_len_and_hash) or legacy j_drec_key_t (2-byte name_len).
    let raw_name = if prefer_hashed_drec {
        decode_hashed_drec_name(key).or_else(|| decode_legacy_drec_name(key))?
    } else {
        decode_legacy_drec_name(key).or_else(|| decode_hashed_drec_name(key))?
    };

    // Strip exactly one trailing NUL byte (APFS name_len includes trailing NUL).
    let stripped = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
    if stripped.is_empty() {
        return None;
    }

    // Neutralize any embedded NUL, '/', or '\' BEFORE inserting into DirTable or FileEntry
    // to prevent extension spoofing in preview.rs/FileCategory or path-separator smuggling.
    let decoded = String::from_utf8_lossy(stripped);
    let sanitized: String = decoded
        .chars()
        .map(|c| match c {
            '\0' | '/' | '\\' => '_',
            _ => c,
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        return None;
    }

    Some(ApfsDirRec {
        parent_oid,
        file_id,
        name: sanitized,
    })
}

fn decode_hashed_drec_name(key: &[u8]) -> Option<&[u8]> {
    if key.len() < 12 {
        return None;
    }
    let len_and_hash = u32::from_le_bytes(key[8..12].try_into().ok()?);
    let name_len = (len_and_hash & 0x03FF) as usize;
    if name_len == 0 || 12 + name_len != key.len() {
        return None;
    }
    key.get(12..12 + name_len)
}

fn decode_legacy_drec_name(key: &[u8]) -> Option<&[u8]> {
    if key.len() < 10 {
        return None;
    }
    let name_len = u16::from_le_bytes([key[8], key[9]]) as usize;
    if name_len == 0 || 10 + name_len != key.len() {
        return None;
    }
    key.get(10..10 + name_len)
}
