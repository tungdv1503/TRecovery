//! FAT32 8.3 short-name and checksum-verified deleted Long File Name (LFN) decoder.

const ATTR_LFN: u8 = 0x0F;
const MAX_LFN_SLOTS: usize = 20;
const MAX_LFN_CHARS: usize = 255;

/// Computes the standard FAT32 LFN checksum over an 11-byte 8.3 short name.
pub fn short_name_checksum(short_11: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_11 {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

/// Decodes a FAT32 8.3 directory entry name (replaces deleted `0xE5` first byte with `_`).
pub fn decode_short_name(short_11: &[u8; 11], is_deleted: bool) -> String {
    let mut base_bytes = [0u8; 8];
    base_bytes.copy_from_slice(&short_11[0..8]);
    if is_deleted && base_bytes[0] == 0xE5 {
        base_bytes[0] = b'_';
    }
    let base = String::from_utf8_lossy(&base_bytes).trim_end().to_string();
    let ext = String::from_utf8_lossy(&short_11[8..11])
        .trim_end()
        .to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Reconstructs a live or deleted LFN by reverse-scanning at most 20 contiguous LFN slots
/// immediately preceding directory entry index `entry_idx`.
///
/// For deleted entries (`0xE5`), Windows overwrites `LDIR_Ord` (byte 0) with `0xE5`, so we
/// strictly group slots that share the exact same `LDIR_Chksum` (byte 13) to prevent
/// cross-file LFN bleeding and cap total output at 255 UTF-16 code units.
pub fn reconstruct_lfn(entries: &[[u8; 32]], entry_idx: usize, is_deleted: bool) -> Option<String> {
    if entry_idx == 0 {
        return None;
    }

    let expected_checksum = if !is_deleted {
        let short_11: [u8; 11] = entries[entry_idx][0..11].try_into().ok()?;
        Some(short_name_checksum(&short_11))
    } else {
        // Byte 0 of the 8.3 short name was replaced with 0xE5, so derive checksum from the
        // immediately preceding deleted LFN slot (which stores the original pre-delete checksum).
        let prev = &entries[entry_idx - 1];
        if prev[0] == 0xE5 && prev[11] == ATTR_LFN && prev[12] == 0 && prev[26] == 0 && prev[27] == 0
        {
            Some(prev[13])
        } else {
            None
        }
    }?;

    let mut utf16_units: Vec<u16> = Vec::new();
    let mut slots_collected = 0usize;
    let mut cur = entry_idx;

    while cur > 0 && slots_collected < MAX_LFN_SLOTS {
        cur -= 1;
        let slot = &entries[cur];
        if slot[11] != ATTR_LFN || slot[12] != 0 || slot[26] != 0 || slot[27] != 0 {
            break;
        }
        if is_deleted {
            if slot[0] != 0xE5 || slot[13] != expected_checksum {
                break;
            }
        } else {
            if slot[0] == 0xE5 || slot[13] != expected_checksum {
                break;
            }
            let seq = slot[0] & 0x1F;
            if seq as usize != slots_collected + 1 {
                break;
            }
        }

        extract_lfn_slot_chars(slot, &mut utf16_units);
        slots_collected += 1;

        if !is_deleted && (slot[0] & 0x40) != 0 {
            break;
        }
        if utf16_units.len() >= MAX_LFN_CHARS {
            utf16_units.truncate(MAX_LFN_CHARS);
            break;
        }
    }

    if utf16_units.is_empty() {
        return None;
    }

    // Trim NUL (0x0000) and padding (0xFFFF)
    if let Some(nul) = utf16_units.iter().position(|&c| c == 0x0000 || c == 0xFFFF) {
        utf16_units.truncate(nul);
    }
    let name = String::from_utf16_lossy(&utf16_units);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn extract_lfn_slot_chars(slot: &[u8; 32], out: &mut Vec<u16>) {
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for off in OFFSETS {
        let code = u16::from_le_bytes([slot[off], slot[off + 1]]);
        if code == 0x0000 || code == 0xFFFF {
            out.push(0x0000);
            return;
        }
        out.push(code);
    }
}
