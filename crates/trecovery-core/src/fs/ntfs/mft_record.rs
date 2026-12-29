//! Bounds-checked NTFS MFT record parser, USA fixup engine, and attribute extractor.

use crate::error::{RecoveryError, Result};
use crate::fs::ntfs::data_runs::decode_data_runs;
use crate::fs::types::{ByteRun, FileDataLocation};

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END: u32 = 0xFFFF_FFFF;

const FLAG_IN_USE: u16 = 0x0001;
const FLAG_DIRECTORY: u16 = 0x0002;
const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;

const WINDOWS_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;
pub const MAX_ATTR_LIST_EXT_RECORDS: usize = 64;

/// A single VCN-keyed non-resident `$DATA` extent (from a base or extension MFT record).
#[derive(Debug, Clone)]
pub struct DataExtent {
    pub lowest_vcn: u64,
    pub highest_vcn: u64,
    pub real_size: u64,
    pub runs: Vec<ByteRun>,
}

/// An unnamed `$DATA (0x80)` MFT reference parsed from an NTFS `$ATTRIBUTE_LIST (0x20)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrListDataRef {
    pub mft_index: u64,
    pub sequence_number: u16,
}

/// Result of parsing `$ATTRIBUTE_LIST (0x20)` unnamed `$DATA` references.
#[derive(Debug, Clone)]
pub enum AttrListParseResult {
    Records(Vec<AttrListDataRef>),
    Truncated,
}

/// Result of parsing unnamed `$DATA (0x80)` from an extension MFT record.
#[derive(Debug)]
pub enum ExtensionDataResult {
    NonResident(Vec<DataExtent>),
    Resident(Box<[u8]>),
    MismatchedBase,
    Unsupported(String),
}

/// Raw storage location of an NTFS `$ATTRIBUTE_LIST (0x20)` attribute for Phase 2 VCN stitching.
#[derive(Debug, Clone)]
pub struct AttributeListSource {
    pub location: FileDataLocation,
    pub size: u64,
}

/// Parsed `$FILE_NAME` metadata chosen with Win32 > Win32+DOS > POSIX > DOS precedence.
#[derive(Debug, Clone)]
pub struct ParsedFileName {
    pub parent_mft_index: u64,
    pub parent_sequence: u16,
    pub name: String,
    pub namespace: u8,
    pub modified_at: Option<i64>,
}

/// Parsed base MFT record ready for directory indexing or deleted-file emission.
#[derive(Debug)]
pub struct ParsedMftRecord {
    pub sequence_number: u16,
    pub is_in_use: bool,
    pub is_directory: bool,
    pub file_name: Option<ParsedFileName>,
    pub modified_at: Option<i64>,
    pub file_size: u64,
    pub data_location: Option<FileDataLocation>,
    pub has_attribute_list: bool,
    pub needs_attr_list_stitch: bool,
    pub attribute_list: Option<AttributeListSource>,
    pub base_data_extents: Vec<DataExtent>,
}

/// Validates and applies the NTFS Update Sequence Array (USA) fixup in-place.
pub fn apply_usa_fixup(record: &mut [u8]) -> Result<()> {
    if record.len() < 48 || &record[0..4] != b"FILE" {
        return Err(RecoveryError::CorruptMetadata("invalid MFT FILE magic".into()));
    }

    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize;

    if usa_count < 2 {
        return Err(RecoveryError::CorruptMetadata("USA count < 2".into()));
    }
    let usa_end = usa_offset
        .checked_add(usa_count.checked_mul(2).ok_or_else(|| {
            RecoveryError::CorruptMetadata("USA byte size overflow".into())
        })?)
        .ok_or_else(|| RecoveryError::CorruptMetadata("USA end overflow".into()))?;
    let covered_bytes = (usa_count - 1)
        .checked_mul(512)
        .ok_or_else(|| RecoveryError::CorruptMetadata("USA sector coverage overflow".into()))?;

    if usa_end > record.len() || covered_bytes > record.len() {
        return Err(RecoveryError::CorruptMetadata(
            "USA offset/count exceeds MFT record size".into(),
        ));
    }

    let usn = [record[usa_offset], record[usa_offset + 1]];
    for sector_idx in 1..usa_count {
        let sector_end = sector_idx * 512;
        let orig_pos = usa_offset + sector_idx * 2;
        let fixup_bytes = [record[orig_pos], record[orig_pos + 1]];
        if record[sector_end - 2] != usn[0] || record[sector_end - 1] != usn[1] {
            return Err(RecoveryError::CorruptMetadata(
                "MFT USA fixup signature mismatch".into(),
            ));
        }
        record[sector_end - 2] = fixup_bytes[0];
        record[sector_end - 1] = fixup_bytes[1];
    }

    Ok(())
}

/// Parses a single raw MFT record buffer (mutates in-place to apply USA fixup).
/// Returns `Ok(None)` for unused/zeroed slots or non-base extension records (`base_file_record != 0`).
pub fn parse_mft_record(
    record: &mut [u8],
    bytes_per_cluster: u64,
    volume_size: u64,
) -> Result<Option<ParsedMftRecord>> {
    if record.len() < 48 || &record[0..4] != b"FILE" {
        return Ok(None);
    }

    apply_usa_fixup(record)?;

    let sequence_number = u16::from_le_bytes([record[0x10], record[0x11]]);
    let first_attr_off = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
    let flags = u16::from_le_bytes([record[0x16], record[0x17]]);
    let base_file_record = u64::from_le_bytes(record[0x20..0x28].try_into().unwrap());

    // Skip extension MFT records — only base records represent files/directories.
    if (base_file_record & 0x0000_FFFF_FFFF_FFFF) != 0 {
        return Ok(None);
    }

    let is_in_use = (flags & FLAG_IN_USE) != 0;
    let is_directory = (flags & FLAG_DIRECTORY) != 0;

    let mut pos = first_attr_off;
    let mut best_name: Option<ParsedFileName> = None;
    let mut std_modified: Option<i64> = None;
    let mut file_size: u64 = 0;
    let mut data_location: Option<FileDataLocation> = None;
    let mut has_attribute_list = false;
    let mut needs_attr_list_stitch = false;
    let mut attribute_list: Option<AttributeListSource> = None;
    let mut base_data_extents: Vec<DataExtent> = Vec::new();

    while pos + 8 <= record.len() {
        let attr_type = u32::from_le_bytes(record[pos..pos + 4].try_into().unwrap());
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(record[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = pos.checked_add(attr_len) else {
            break;
        };
        if attr_end > record.len() {
            break;
        }
        let attr = &record[pos..attr_end];
        let non_resident = attr[8];
        let name_length = attr[9];
        let attr_flags = u16::from_le_bytes([attr[12], attr[13]]);

        match attr_type {
            ATTR_STANDARD_INFO if non_resident == 0 => {
                if let Some(val) = resident_value(attr) {
                    if val.len() >= 16 {
                        let ft = u64::from_le_bytes(val[8..16].try_into().unwrap());
                        std_modified = filetime_to_unix_secs(ft);
                    }
                }
            }
            ATTR_ATTRIBUTE_LIST => {
                has_attribute_list = true;
                if non_resident == 0 {
                    if let Some(val) = resident_value(attr) {
                        attribute_list = Some(AttributeListSource {
                            location: FileDataLocation::Inline(val.to_vec().into_boxed_slice()),
                            size: val.len() as u64,
                        });
                    }
                } else if attr.len() >= 64 {
                    let runs_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    let real_size = u64::from_le_bytes(attr[48..56].try_into().unwrap());
                    if runs_off < attr.len() {
                        if let Ok(runs) =
                            decode_data_runs(&attr[runs_off..], bytes_per_cluster, volume_size)
                        {
                            attribute_list = Some(AttributeListSource {
                                location: FileDataLocation::ByteRuns(runs),
                                size: real_size,
                            });
                        }
                    }
                }
            }
            ATTR_FILE_NAME if non_resident == 0 => {
                if let Some(val) = resident_value(attr) {
                    if let Some(parsed) = parse_file_name_attr(val) {
                        if should_replace_name(&best_name, &parsed) {
                            best_name = Some(parsed);
                        }
                    }
                }
            }
            // Strictly unnamed $DATA stream (name_length == 0); ignores :Zone.Identifier & other ADS!
            ATTR_DATA if name_length == 0 && !is_directory => {
                if (attr_flags & ATTR_FLAG_ENCRYPTED) != 0 {
                    file_size = non_resident_real_size(attr, non_resident);
                    needs_attr_list_stitch = false;
                    data_location = Some(FileDataLocation::Unsupported {
                        reason: "NTFS EFS encrypted stream is not supported".into(),
                    });
                } else if (attr_flags & ATTR_FLAG_COMPRESSED) != 0 {
                    file_size = non_resident_real_size(attr, non_resident);
                    needs_attr_list_stitch = false;
                    data_location = Some(FileDataLocation::Unsupported {
                        reason: "NTFS LZNT1 compressed stream is not supported".into(),
                    });
                } else if non_resident == 0 {
                    if let Some(val) = resident_value(attr) {
                        file_size = val.len() as u64;
                        // USA fixup was already applied above; copy clean resident bytes inline.
                        data_location = Some(FileDataLocation::Inline(val.to_vec().into_boxed_slice()));
                    }
                } else if attr.len() >= 64 {
                    let lowest_vcn = u64::from_le_bytes(attr[16..24].try_into().unwrap());
                    let highest_vcn = u64::from_le_bytes(attr[24..32].try_into().unwrap());
                    let runs_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    let real_size = u64::from_le_bytes(attr[48..56].try_into().unwrap());
                    // NTFS stores highest_vcn = -1i64 (u64::MAX) for empty/placeholder non-resident runs.
                    let covered_bytes = if highest_vcn == u64::MAX {
                        0
                    } else {
                        highest_vcn
                            .saturating_add(1)
                            .saturating_mul(bytes_per_cluster)
                    };
                    if runs_off < attr.len() {
                        if let Ok(runs) =
                            decode_data_runs(&attr[runs_off..], bytes_per_cluster, volume_size)
                        {
                            base_data_extents.push(DataExtent {
                                lowest_vcn,
                                highest_vcn,
                                real_size,
                                runs: runs.clone(),
                            });
                            if lowest_vcn != 0
                                || (has_attribute_list && real_size > 0 && covered_bytes < real_size)
                            {
                                file_size = real_size;
                                needs_attr_list_stitch = true;
                                data_location = Some(FileDataLocation::Unsupported {
                                    reason: "NTFS $ATTRIBUTE_LIST multi-extent stream could not be stitched"
                                        .into(),
                                });
                            } else {
                                file_size = real_size;
                                data_location = Some(FileDataLocation::ByteRuns(runs));
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        pos = attr_end;
    }

    // If $ATTRIBUTE_LIST exists and unnamed $DATA was not present in the base record,
    // mark for VCN stitching (fallback Unsupported if stitching cannot complete).
    if !is_directory && data_location.is_none() && has_attribute_list {
        needs_attr_list_stitch = true;
        data_location = Some(FileDataLocation::Unsupported {
            reason: "NTFS $ATTRIBUTE_LIST external extents could not be stitched".into(),
        });
    }

    let modified_at = std_modified.or_else(|| best_name.as_ref().and_then(|n| n.modified_at));

    Ok(Some(ParsedMftRecord {
        sequence_number,
        is_in_use,
        is_directory,
        file_name: best_name,
        modified_at,
        file_size,
        data_location,
        has_attribute_list,
        needs_attr_list_stitch,
        attribute_list,
        base_data_extents,
    }))
}

/// Parses an NTFS `$ATTRIBUTE_LIST (0x20)` payload and returns unique MFT record references
/// referenced by unnamed `$DATA (0x80)` entries. Returns `Truncated` if more than
/// `MAX_ATTR_LIST_EXT_RECORDS` unique extension records are referenced so callers never emit
/// silently truncated files.
pub fn parse_attribute_list_data_records(bytes: &[u8]) -> AttrListParseResult {
    let mut records: Vec<AttrListDataRef> = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= bytes.len() {
        let attr_type = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let entry_len = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]) as usize;
        let name_len = bytes[pos + 6];
        if entry_len < 26 || pos + entry_len > bytes.len() {
            break;
        }
        if attr_type == ATTR_DATA && name_len == 0 {
            let file_ref = u64::from_le_bytes(bytes[pos + 16..pos + 24].try_into().unwrap());
            let mft_index = file_ref & 0x0000_FFFF_FFFF_FFFF;
            let sequence_number = (file_ref >> 48) as u16;
            if !records.iter().any(|r| r.mft_index == mft_index) {
                if records.len() >= MAX_ATTR_LIST_EXT_RECORDS {
                    return AttrListParseResult::Truncated;
                }
                records.push(AttrListDataRef {
                    mft_index,
                    sequence_number,
                });
            }
        }
        pos += entry_len;
    }
    AttrListParseResult::Records(records)
}

/// Parses an NTFS extension MFT record (depth=1) belonging to `expected_base_idx`
/// (with sequence-number validation) and extracts unnamed `$DATA (0x80)` extents or resident data.
pub fn parse_extension_data_extents(
    record: &mut [u8],
    expected_base_idx: u64,
    expected_base_seq: u16,
    expected_ext_seq: u16,
    bytes_per_cluster: u64,
    volume_size: u64,
) -> Result<ExtensionDataResult> {
    if record.len() < 48 || &record[0..4] != b"FILE" {
        return Ok(ExtensionDataResult::MismatchedBase);
    }
    apply_usa_fixup(record)?;

    let ext_seq = u16::from_le_bytes([record[0x10], record[0x11]]);
    if expected_ext_seq != 0
        && ext_seq != expected_ext_seq
        && ext_seq != expected_ext_seq.wrapping_add(1)
    {
        return Ok(ExtensionDataResult::MismatchedBase);
    }

    let base_ref = u64::from_le_bytes(record[0x20..0x28].try_into().unwrap());
    let base_idx = base_ref & 0x0000_FFFF_FFFF_FFFF;
    let base_seq = (base_ref >> 48) as u16;
    if base_idx != expected_base_idx {
        return Ok(ExtensionDataResult::MismatchedBase);
    }
    if base_seq != 0
        && base_seq != expected_base_seq
        && base_seq != expected_base_seq.wrapping_sub(1)
    {
        return Ok(ExtensionDataResult::MismatchedBase);
    }

    let first_attr_off = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
    let mut pos = first_attr_off;
    let mut extents = Vec::new();
    let mut resident_data: Option<Box<[u8]>> = None;

    while pos + 8 <= record.len() {
        let attr_type = u32::from_le_bytes(record[pos..pos + 4].try_into().unwrap());
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(record[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = pos.checked_add(attr_len) else {
            break;
        };
        if attr_end > record.len() {
            break;
        }
        let attr = &record[pos..attr_end];
        let non_resident = attr[8];
        let name_length = attr[9];
        let attr_flags = u16::from_le_bytes([attr[12], attr[13]]);

        if attr_type == ATTR_DATA && name_length == 0 {
            if (attr_flags & ATTR_FLAG_ENCRYPTED) != 0 {
                return Ok(ExtensionDataResult::Unsupported(
                    "NTFS EFS encrypted extension stream".into(),
                ));
            }
            if (attr_flags & ATTR_FLAG_COMPRESSED) != 0 {
                return Ok(ExtensionDataResult::Unsupported(
                    "NTFS LZNT1 compressed extension stream".into(),
                ));
            }
            if non_resident == 0 {
                if let Some(val) = resident_value(attr) {
                    resident_data = Some(val.to_vec().into_boxed_slice());
                }
            } else if attr.len() >= 64 {
                let lowest_vcn = u64::from_le_bytes(attr[16..24].try_into().unwrap());
                let highest_vcn = u64::from_le_bytes(attr[24..32].try_into().unwrap());
                let runs_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                let real_size = u64::from_le_bytes(attr[48..56].try_into().unwrap());
                if runs_off < attr.len() {
                    let runs =
                        decode_data_runs(&attr[runs_off..], bytes_per_cluster, volume_size)?;
                    extents.push(DataExtent {
                        lowest_vcn,
                        highest_vcn,
                        real_size,
                        runs,
                    });
                }
            }
        }
        pos = attr_end;
    }

    if let Some(bytes) = resident_data {
        return Ok(ExtensionDataResult::Resident(bytes));
    }
    Ok(ExtensionDataResult::NonResident(extents))
}

fn resident_value(attr: &[u8]) -> Option<&[u8]> {
    if attr.len() < 24 {
        return None;
    }
    let val_len = u32::from_le_bytes(attr[16..20].try_into().ok()?) as usize;
    let val_off = u16::from_le_bytes(attr[20..22].try_into().ok()?) as usize;
    let end = val_off.checked_add(val_len)?;
    attr.get(val_off..end)
}

fn non_resident_real_size(attr: &[u8], non_resident: u8) -> u64 {
    if non_resident == 0 {
        resident_value(attr).map(|v| v.len() as u64).unwrap_or(0)
    } else if attr.len() >= 56 {
        u64::from_le_bytes(attr[48..56].try_into().unwrap_or([0; 8]))
    } else {
        0
    }
}

fn parse_file_name_attr(val: &[u8]) -> Option<ParsedFileName> {
    if val.len() < 66 {
        return None;
    }
    let parent_ref = u64::from_le_bytes(val[0..8].try_into().ok()?);
    let parent_mft_index = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence = (parent_ref >> 48) as u16;
    let modified_ft = u64::from_le_bytes(val[16..24].try_into().ok()?);
    let name_len = val[64] as usize;
    let namespace = val[65];

    let byte_end = 66usize.checked_add(name_len.checked_mul(2)?)?;
    let name_bytes = val.get(66..byte_end)?;
    let utf16: Vec<u16> = name_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let name = String::from_utf16_lossy(&utf16);
    if name.is_empty() {
        return None;
    }

    Some(ParsedFileName {
        parent_mft_index,
        parent_sequence,
        name,
        namespace,
        modified_at: filetime_to_unix_secs(modified_ft),
    })
}

fn namespace_rank(ns: u8) -> u8 {
    match ns {
        1 => 4, // Win32
        3 => 3, // Win32 + DOS
        0 => 2, // POSIX
        2 => 1, // DOS 8.3
        _ => 0,
    }
}

fn should_replace_name(current: &Option<ParsedFileName>, candidate: &ParsedFileName) -> bool {
    match current {
        None => true,
        Some(existing) => namespace_rank(candidate.namespace) > namespace_rank(existing.namespace),
    }
}

fn filetime_to_unix_secs(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = (ft / 10_000_000) as i64;
    secs.checked_sub(WINDOWS_EPOCH_OFFSET_SECS)
}
