//! Pure-Rust, CRC32-verified, OOM-bounded GUID Partition Table (GPT) parser supporting both
//! 512-byte and 4096-byte (4Kn) logical sector geometries.

use crate::error::{RecoveryError, Result};
use crate::io::VolumeReader;

/// Canonical lowercase GPT Partition Type GUID for Apple APFS Container (`7C3457EF-0000-11AA-AA11-00306543ECAC`).
pub const APFS_PARTITION_TYPE_GUID: &str = "7c3457ef-0000-11aa-aa11-00306543ecac";

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const MIN_GPT_HEADER_SIZE: usize = 92;
const MIN_ENTRY_SIZE: usize = 128;
const MAX_ENTRY_SIZE: usize = 4096;
const MAX_PARTITION_ENTRIES: usize = 1024;
const MAX_ENTRY_ARRAY_BYTES: usize = 1024 * 1024; // 1 MiB strict allocation cap

/// Parsed GPT partition entry with verified byte bounds on the underlying disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartition {
    /// 1-based GPT partition slot index.
    pub index: u32,
    /// Lowercase canonical GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    pub type_guid: String,
    /// Lowercase canonical UniquePartitionGUID.
    pub partition_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub start_byte: u64,
    pub byte_len: u64,
    pub name: String,
}

impl GptPartition {
    pub fn is_apfs(&self) -> bool {
        self.type_guid == APFS_PARTITION_TYPE_GUID
    }
}

/// Parsed GPT disk summary returned by `parse_gpt_partitions`.
#[derive(Debug, Clone)]
pub struct GptDiskInfo {
    /// Lowercase canonical DiskGUID from the verified GPT header.
    pub disk_guid: String,
    pub sector_size: u32,
    pub partitions: Vec<GptPartition>,
}

/// Parses GPT partitions from `reader` (trying Primary GPT at LBA 1, falling back to Backup GPT
/// at the last LBA if Primary is corrupt). Callers on live Windows disks MUST pass an
/// `AlignedReader`-wrapped `Win32VolumeReader`.
pub fn parse_gpt_partitions(reader: &dyn VolumeReader) -> Result<GptDiskInfo> {
    let sector_size = reader.sector_size().max(512) as u64;
    let disk_size = reader.volume_size();
    if disk_size < sector_size.saturating_mul(3) {
        return Err(RecoveryError::CorruptMetadata(
            "disk too small to contain GPT header".into(),
        ));
    }

    // Try Primary GPT header at LBA 1 first; fall back to Backup GPT at last LBA if Primary fails.
    match parse_gpt_at_lba(reader, 1, sector_size, disk_size) {
        Ok(info) => Ok(info),
        Err(primary_err) => {
            let last_lba = (disk_size / sector_size).saturating_sub(1);
            if last_lba <= 1 {
                return Err(primary_err);
            }
            parse_gpt_at_lba(reader, last_lba, sector_size, disk_size).or(Err(primary_err))
        }
    }
}

fn parse_gpt_at_lba(
    reader: &dyn VolumeReader,
    header_lba: u64,
    sector_size: u64,
    disk_size: u64,
) -> Result<GptDiskInfo> {
    let header_off = header_lba.checked_mul(sector_size).ok_or_else(|| {
        RecoveryError::CorruptMetadata("GPT header LBA offset overflow".into())
    })?;
    let mut sec = vec![0u8; sector_size as usize];
    reader.read_exact_at(header_off, &mut sec)?;

    if &sec[0..8] != GPT_SIGNATURE {
        return Err(RecoveryError::CorruptMetadata("missing EFI PART signature".into()));
    }

    let header_size = u32::from_le_bytes(sec[12..16].try_into().unwrap()) as usize;
    if header_size < MIN_GPT_HEADER_SIZE || header_size as u64 > sector_size {
        return Err(RecoveryError::CorruptMetadata(format!(
            "invalid GPT header_size {header_size} (sector_size={sector_size})"
        )));
    }

    // Verify GPT Header IEEE CRC32 (bytes 16..20 zeroed during computation).
    let expected_hdr_crc = u32::from_le_bytes(sec[16..20].try_into().unwrap());
    let mut hdr_copy = sec[..header_size].to_vec();
    hdr_copy[16..20].fill(0);
    let actual_hdr_crc = crc32_ieee(&hdr_copy);
    if actual_hdr_crc != expected_hdr_crc {
        return Err(RecoveryError::CorruptMetadata(format!(
            "GPT header CRC32 mismatch (expected {expected_hdr_crc:#010x}, got {actual_hdr_crc:#010x})"
        )));
    }

    let first_usable_lba = u64::from_le_bytes(sec[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(sec[48..56].try_into().unwrap());
    let disk_guid = decode_mixed_endian_guid(sec[56..72].try_into().unwrap());
    let entry_lba = u64::from_le_bytes(sec[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(sec[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(sec[84..88].try_into().unwrap()) as usize;
    let expected_arr_crc = u32::from_le_bytes(sec[88..92].try_into().unwrap());

    if num_entries == 0 || num_entries > MAX_PARTITION_ENTRIES {
        return Err(RecoveryError::AllocationCapExceeded(format!(
            "GPT partition entry count {num_entries} outside safe range 1..={MAX_PARTITION_ENTRIES}"
        )));
    }
    if !(MIN_ENTRY_SIZE..=MAX_ENTRY_SIZE).contains(&entry_size) || !entry_size.is_power_of_two() {
        return Err(RecoveryError::CorruptMetadata(format!(
            "invalid GPT SizeOfPartitionEntry {entry_size}"
        )));
    }

    let array_bytes = num_entries.checked_mul(entry_size).ok_or_else(|| {
        RecoveryError::AllocationCapExceeded("GPT entry array size overflow".into())
    })?;
    if array_bytes > MAX_ENTRY_ARRAY_BYTES {
        return Err(RecoveryError::AllocationCapExceeded(format!(
            "GPT entry array {array_bytes} bytes exceeds 1 MiB cap"
        )));
    }

    let entry_off = entry_lba.checked_mul(sector_size).ok_or_else(|| {
        RecoveryError::CorruptMetadata("GPT partition entry LBA overflow".into())
    })?;
    let entry_end = entry_off.checked_add(array_bytes as u64).ok_or_else(|| {
        RecoveryError::CorruptMetadata("GPT partition entry array end overflow".into())
    })?;
    if entry_end > disk_size {
        return Err(RecoveryError::CorruptMetadata(
            "GPT partition entry array extends beyond disk size".into(),
        ));
    }

    let mut arr = Vec::new();
    arr.try_reserve_exact(array_bytes).map_err(|_| {
        RecoveryError::AllocationCapExceeded(format!(
            "failed to reserve {array_bytes} bytes for GPT entries"
        ))
    })?;
    arr.resize(array_bytes, 0);
    reader.read_exact_at(entry_off, &mut arr)?;

    let actual_arr_crc = crc32_ieee(&arr);
    if actual_arr_crc != expected_arr_crc {
        return Err(RecoveryError::CorruptMetadata(format!(
            "GPT entry array CRC32 mismatch (expected {expected_arr_crc:#010x}, got {actual_arr_crc:#010x})"
        )));
    }

    let total_lbas = disk_size / sector_size;
    let mut partitions = Vec::new();

    for i in 0..num_entries {
        let e = &arr[i * entry_size..(i + 1) * entry_size];
        // Unused GPT entry has all-zero PartitionTypeGUID
        if e[0..16] == [0u8; 16] {
            continue;
        }
        let type_guid = decode_mixed_endian_guid(e[0..16].try_into().unwrap());
        let partition_guid = decode_mixed_endian_guid(e[16..32].try_into().unwrap());
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());

        if first_lba == 0
            || last_lba < first_lba
            || first_lba < first_usable_lba
            || last_lba > last_usable_lba
            || last_lba >= total_lbas
        {
            continue;
        }

        let Some(sector_count) = last_lba.checked_sub(first_lba).and_then(|d| d.checked_add(1))
        else {
            continue;
        };
        let Some(start_byte) = first_lba.checked_mul(sector_size) else {
            continue;
        };
        let Some(byte_len) = sector_count.checked_mul(sector_size) else {
            continue;
        };
        let Some(end_byte) = start_byte.checked_add(byte_len) else {
            continue;
        };
        if end_byte > disk_size {
            continue;
        }

        // UTF-16LE PartitionName at bytes 56..128 (up to 36 UTF-16 code units, NUL-terminated)
        let name_u16: Vec<u16> = e[56..128]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        let name = String::from_utf16_lossy(&name_u16);

        partitions.push(GptPartition {
            index: (i + 1) as u32,
            type_guid,
            partition_guid,
            first_lba,
            last_lba,
            start_byte,
            byte_len,
            name,
        });
    }

    Ok(GptDiskInfo {
        disk_guid,
        sector_size: sector_size as u32,
        partitions,
    })
}

/// Encodes/decodes GPT mixed-endian 16-byte GUID into canonical lowercase hyphenated string.
pub fn decode_mixed_endian_guid(raw: [u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// Encodes a canonical hyphenated GUID string into GPT mixed-endian 16-byte on-disk representation.
pub fn encode_mixed_endian_guid(guid: &str) -> Option<[u8; 16]> {
    let hex: String = guid.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let d1 = u32::from_str_radix(&hex[0..8], 16).ok()?;
    let d2 = u16::from_str_radix(&hex[8..12], 16).ok()?;
    let d3 = u16::from_str_radix(&hex[12..16], 16).ok()?;
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16).ok()?;
    }
    Some(out)
}

/// Standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`, reflected) used by UEFI GPT headers & entry arrays.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
