//! Structural binary file signature detectors and exact length/footer validators for Deep Scan Carving.
//! Uses a 64 KB buffered reader over `VolumeReader` to prevent small-read I/O amplification,
//! and validates format structure (JPEG segments, GIF blocks, PNG IHDR/IEND, ZIP EOCD, ISO BMFF atoms)
//! to prevent premature truncation or false positives.

use crate::io::VolumeReader;

/// Maximum lookahead window when carving a file without an upfront header size.
const MAX_CARVE_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PDF_BYTES: u64 = 100 * 1024 * 1024;
const MAX_WAV_BYTES: u64 = 200 * 1024 * 1024;
const MAX_MP4_BYTES: u64 = 256 * 1024 * 1024;
const MAX_IMG_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ZIP_BYTES: u64 = 100 * 1024 * 1024;
const MAX_MP3_BYTES: u64 = 20 * 1024 * 1024;
const CARVE_BUF_BYTES: usize = 64 * 1024;

/// A validated carved file match starting at a sector-aligned offset on the raw volume.
#[derive(Debug, Clone)]
pub struct CarvedMatch {
    pub extension: &'static str,
    pub disk_offset: u64,
    pub byte_len: u64,
    pub confidence_note: &'static str,
}

/// Reusable 64 KB sliding window over `VolumeReader` so format parsers that read small
/// 1-16 byte headers (JPEG markers, GIF sub-blocks, PNG chunks, MP3 frames, MP4 atoms)
/// do not trigger 64 KB `AlignedReader` reads per tiny field.
struct BufferedCarveReader<'a> {
    reader: &'a dyn VolumeReader,
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
    limit: u64,
}

impl<'a> BufferedCarveReader<'a> {
    fn new(reader: &'a dyn VolumeReader, limit: u64) -> Self {
        Self {
            reader,
            buf: vec![0u8; CARVE_BUF_BYTES],
            buf_start: 0,
            buf_len: 0,
            limit: limit.min(reader.volume_size()),
        }
    }

    fn refill(&mut self, pos: u64) -> bool {
        if pos >= self.limit {
            self.buf_start = pos;
            self.buf_len = 0;
            return false;
        }
        let want = ((self.limit - pos) as usize).min(self.buf.len());
        match self.reader.read_at(pos, &mut self.buf[..want]) {
            Ok(n) if n > 0 => {
                self.buf_start = pos;
                self.buf_len = n;
                true
            }
            _ => {
                self.buf_start = pos;
                self.buf_len = 0;
                false
            }
        }
    }

    #[inline]
    fn read_byte_at(&mut self, pos: u64) -> Option<u8> {
        if pos >= self.limit {
            return None;
        }
        let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
        if (pos < self.buf_start || pos >= buf_end) && !self.refill(pos) {
            return None;
        }
        let idx = (pos - self.buf_start) as usize;
        self.buf.get(idx).copied()
    }

    fn read_exact_at(&mut self, mut pos: u64, mut out: &mut [u8]) -> bool {
        if pos.checked_add(out.len() as u64).is_none_or(|end| end > self.limit) {
            return false;
        }
        while !out.is_empty() {
            let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
            if (pos < self.buf_start || pos >= buf_end) && !self.refill(pos) {
                return false;
            }
            let start = (pos - self.buf_start) as usize;
            let avail = self.buf_len - start;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[start..start + take]);
            pos += take as u64;
            out = &mut out[take..];
        }
        true
    }
}

/// Inspects a 512-byte sector header at `offset` and, if a known signature matches,
/// resolves its exact/bounded length from `reader`.
pub fn detect_and_carve_at(
    header: &[u8],
    offset: u64,
    reader: &dyn VolumeReader,
) -> Option<CarvedMatch> {
    if header.len() < 32 {
        return None;
    }

    // 1. PNG: 89 50 4E 47 0D 0A 1A 0A -> exact IHDR..IEND chunk walk
    if header.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return carve_png(offset, reader);
    }

    // 2. JPEG: FF D8 FF (APPn/DQT/COM/SOFn) -> segment-aware walk skipping EXIF thumbnails to FF D9
    if header[0] == 0xFF
        && header[1] == 0xD8
        && header[2] == 0xFF
        && matches!(header[3], 0xE0..=0xEF | 0xDB | 0xFE | 0xC0 | 0xC2)
    {
        return carve_jpeg(offset, reader);
    }

    // 3. GIF: GIF87a / GIF89a -> structural block walk (LSD + GCT + extensions/images) to 0x3B
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return carve_gif(offset, reader);
    }

    // 4. RIFF containers: WebP ("WEBP") & WAV ("WAVE") -> exact header size + 8
    if header.starts_with(b"RIFF") {
        let riff_size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as u64;
        let total = riff_size.checked_add(8)?;
        if &header[8..12] == b"WEBP" && (20..=MAX_IMG_BYTES).contains(&total) {
            return Some(CarvedMatch {
                extension: "webp",
                disk_offset: offset,
                byte_len: total.min(reader.volume_size().saturating_sub(offset)),
                confidence_note: "Deep Scan carved WebP (exact RIFF header size)",
            });
        }
        if &header[8..12] == b"WAVE" && (44..=MAX_WAV_BYTES).contains(&total) {
            return Some(CarvedMatch {
                extension: "wav",
                disk_offset: offset,
                byte_len: total.min(reader.volume_size().saturating_sub(offset)),
                confidence_note: "Deep Scan carved WAV (exact RIFF header size)",
            });
        }
    }

    // 5. BMP: "BM" + exact LE file size + reserved zeros + valid DIB header size
    if header[0] == b'B'
        && header[1] == b'M'
        && header[6..10] == [0, 0, 0, 0]
        && matches!(
            u32::from_le_bytes([header[14], header[15], header[16], header[17]]),
            12 | 40 | 52 | 56 | 108 | 124
        )
    {
        let size = u32::from_le_bytes([header[2], header[3], header[4], header[5]]) as u64;
        let pixel_off = u32::from_le_bytes([header[10], header[11], header[12], header[13]]) as u64;
        if (54..=MAX_CARVE_SCAN_BYTES).contains(&size) && pixel_off < size {
            return Some(CarvedMatch {
                extension: "bmp",
                disk_offset: offset,
                byte_len: size.min(reader.volume_size().saturating_sub(offset)),
                confidence_note: "Deep Scan carved BMP (exact header size)",
            });
        }
    }

    // 6. PDF: "%PDF-1." or "%PDF-2." -> scan for %%EOF (with bounded incremental-update extension)
    if (header.starts_with(b"%PDF-1.") || header.starts_with(b"%PDF-2."))
        && header[7].is_ascii_digit()
    {
        return carve_pdf(offset, reader);
    }

    // 7. ZIP & OOXML Office formats (DOCX, XLSX, PPTX): PK\x03\x04
    if header.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return carve_zip_or_office(header, offset, reader);
    }

    // 8. MP4 / MOV ISO BMFF: [4B big-endian size][ftyp]
    if &header[4..8] == b"ftyp" {
        let first_box = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as u64;
        if (16..=256).contains(&first_box) {
            return carve_mp4_mov(header, offset, reader);
        }
    }

    // 9. 7-Zip: 37 7A BC AF 27 1C -> exact NextHeaderOffset + NextHeaderSize + 32
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        let next_off = u64::from_le_bytes(header[12..20].try_into().ok()?);
        let next_size = u64::from_le_bytes(header[20..28].try_into().ok()?);
        let total = 32u64.checked_add(next_off)?.checked_add(next_size)?;
        if (32..=MAX_ZIP_BYTES).contains(&total) {
            return Some(CarvedMatch {
                extension: "7z",
                disk_offset: offset,
                byte_len: total.min(reader.volume_size().saturating_sub(offset)),
                confidence_note: "Deep Scan carved 7z (exact start header size)",
            });
        }
    }

    // 10. SQLite 3 database: "SQLite format 3\0" -> exact page_size * page_count
    if header.starts_with(b"SQLite format 3\0") {
        let raw_ps = u16::from_be_bytes([header[16], header[17]]) as u64;
        let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
        let page_count = u32::from_be_bytes([header[28], header[29], header[30], header[31]]) as u64;
        if page_size >= 512 && page_size.is_power_of_two() && page_count > 0 {
            if let Some(total) = page_size.checked_mul(page_count) {
                if total <= MAX_ZIP_BYTES {
                    return Some(CarvedMatch {
                        extension: "sqlite",
                        disk_offset: offset,
                        byte_len: total.min(reader.volume_size().saturating_sub(offset)),
                        confidence_note: "Deep Scan carved SQLite3 (exact page count)",
                    });
                }
            }
        }
    }

    // 11. MP3 with ID3v2 header
    if header.starts_with(b"ID3") && matches!(header[3], 2..=4) && header[4] == 0 {
        return carve_mp3_id3(header, offset, reader);
    }

    None
}

/// Walks PNG chunks `[4B length][4B type][data][4B CRC]` requiring `IHDR` (len=13) first
/// and exact `IEND` (len=0) termination.
fn carve_png(offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let max_end = offset.saturating_add(MAX_IMG_BYTES).min(reader.volume_size());
    let mut br = BufferedCarveReader::new(reader, max_end);
    let mut pos = offset + 8; // skip 8-byte PNG signature
    let mut hdr = [0u8; 8];

    for chunk_idx in 0..4096 {
        if pos + 12 > max_end || !br.read_exact_at(pos, &mut hdr) {
            return None;
        }
        let chunk_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let chunk_type = &hdr[4..8];
        if !chunk_type.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if chunk_idx == 0 && (chunk_type != b"IHDR" || chunk_len != 13) {
            return None;
        }
        let next_pos = pos.checked_add(12)?.checked_add(chunk_len)?;
        if next_pos > max_end {
            return None;
        }
        pos = next_pos;
        if chunk_type == b"IEND" {
            if chunk_len != 0 {
                return None;
            }
            return Some(CarvedMatch {
                extension: "png",
                disk_offset: offset,
                byte_len: pos - offset,
                confidence_note: "Deep Scan carved PNG (exact IHDR..IEND chunks)",
            });
        }
    }
    None
}

/// Walks JPEG marker segments by length (skipping embedded EXIF APP1 thumbnails intact),
/// scans SOS entropy data respecting `FF 00` byte stuffing and `RSTn` markers, and supports
/// multi-scan progressive JPEGs until true `FF D9` (EOI).
fn carve_jpeg(offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let limit = offset.saturating_add(MAX_IMG_BYTES).min(reader.volume_size());
    let mut br = BufferedCarveReader::new(reader, limit);
    let mut pos = offset + 2; // right after FF D8
    let mut saw_sos = false;

    for _ in 0..4096 {
        if pos >= limit {
            return None;
        }
        // Expect 0xFF marker prefix (skip optional fill 0xFF bytes)
        let first = br.read_byte_at(pos)?;
        if first != 0xFF {
            return None;
        }
        pos += 1;
        let mut marker = br.read_byte_at(pos)?;
        while marker == 0xFF {
            pos += 1;
            marker = br.read_byte_at(pos)?;
        }
        pos += 1;

        match marker {
            // EOI (End of Image)
            0xD9 => {
                let len = pos - offset;
                if saw_sos && len >= 64 {
                    return Some(CarvedMatch {
                        extension: "jpg",
                        disk_offset: offset,
                        byte_len: len,
                        confidence_note: "Deep Scan carved JPEG (segment-validated EOI)",
                    });
                }
                return None;
            }
            // Standalone markers with no length field (TEM, RST0..RST7)
            0x01 | 0xD0..=0xD7 => continue,
            // Stuffed zero or unexpected nested SOI outside an APP segment -> corrupt
            0x00 | 0xD8 => return None,
            // SOS (Start of Scan): skip SOS header, then scan entropy-coded data
            0xDA => {
                let mut len_bytes = [0u8; 2];
                if !br.read_exact_at(pos, &mut len_bytes) {
                    return None;
                }
                let seg_len = u16::from_be_bytes(len_bytes) as u64;
                if seg_len < 2 || pos.checked_add(seg_len)? > limit {
                    return None;
                }
                pos += seg_len;
                saw_sos = true;

                // Scan entropy stream until a real JPEG marker (ignoring FF 00 stuffing & FF D0..D7)
                loop {
                    let b = br.read_byte_at(pos)?;
                    pos += 1;
                    if b != 0xFF {
                        continue;
                    }
                    let mut next = br.read_byte_at(pos)?;
                    let mut ff_run_start = pos - 1;
                    while next == 0xFF {
                        pos += 1;
                        ff_run_start = pos - 1;
                        next = br.read_byte_at(pos)?;
                    }
                    if next == 0x00 || matches!(next, 0xD0..=0xD7) {
                        pos += 1;
                        continue;
                    }
                    if next == 0xD9 {
                        pos += 1;
                        let len = pos - offset;
                        if len >= 64 {
                            return Some(CarvedMatch {
                                extension: "jpg",
                                disk_offset: offset,
                                byte_len: len,
                                confidence_note: "Deep Scan carved JPEG (segment-validated EOI)",
                            });
                        }
                        return None;
                    }
                    // Multi-scan / progressive JPEG next marker (e.g. DHT, DQT, SOS, COM, APPn):
                    // rewind to the 0xFF prefix and let the outer marker loop process it.
                    pos = ff_run_start;
                    break;
                }
            }
            // Sized marker segment (APP0..APP15, DQT, DHT, SOFn, DRI, COM, etc.)
            _ => {
                let mut len_bytes = [0u8; 2];
                if !br.read_exact_at(pos, &mut len_bytes) {
                    return None;
                }
                let seg_len = u16::from_be_bytes(len_bytes) as u64;
                if seg_len < 2 || pos.checked_add(seg_len)? > limit {
                    return None;
                }
                pos += seg_len;
            }
        }
    }
    None
}

/// Structurally parses GIF (header + LSD + optional GCT + extension/image sub-block chains)
/// to find the true trailer `0x3B` without truncating on literal `0x3B` bytes inside GCT/LZW data.
fn carve_gif(offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let limit = offset.saturating_add(MAX_IMG_BYTES).min(reader.volume_size());
    let mut br = BufferedCarveReader::new(reader, limit);

    // 6-byte signature + 7-byte Logical Screen Descriptor
    let mut lsd = [0u8; 7];
    if !br.read_exact_at(offset + 6, &mut lsd) {
        return None;
    }
    let width = u16::from_le_bytes([lsd[0], lsd[1]]);
    let height = u16::from_le_bytes([lsd[2], lsd[3]]);
    if width == 0 || height == 0 {
        return None;
    }

    let mut pos = offset + 13;
    let packed = lsd[4];
    if (packed & 0x80) != 0 {
        let gct_size = 3u64 * (1u64 << ((packed & 0x07) + 1));
        pos = pos.checked_add(gct_size)?;
        if pos > limit {
            return None;
        }
    }

    let mut saw_image = false;
    for _ in 0..65_536 {
        let introducer = br.read_byte_at(pos)?;
        pos += 1;
        match introducer {
            // Trailer (exact end of GIF stream)
            0x3B => {
                let len = pos - offset;
                if saw_image && len >= 26 {
                    return Some(CarvedMatch {
                        extension: "gif",
                        disk_offset: offset,
                        byte_len: len,
                        confidence_note: "Deep Scan carved GIF (structural block walk)",
                    });
                }
                return None;
            }
            // Extension block: 1-byte label + sub-block chain
            0x21 => {
                let _label = br.read_byte_at(pos)?;
                pos += 1;
                pos = skip_gif_subblocks(&mut br, pos, limit)?;
            }
            // Image Descriptor: 9 bytes + optional LCT + 1-byte LZW min code size + sub-block chain
            0x2C => {
                let mut desc = [0u8; 9];
                if !br.read_exact_at(pos, &mut desc) {
                    return None;
                }
                pos += 9;
                let img_packed = desc[8];
                if (img_packed & 0x80) != 0 {
                    let lct_size = 3u64 * (1u64 << ((img_packed & 0x07) + 1));
                    pos = pos.checked_add(lct_size)?;
                    if pos > limit {
                        return None;
                    }
                }
                let lzw_min = br.read_byte_at(pos)?;
                if !(2..=12).contains(&lzw_min) {
                    return None;
                }
                pos += 1;
                pos = skip_gif_subblocks(&mut br, pos, limit)?;
                saw_image = true;
            }
            // Occasional zero padding byte between blocks
            0x00 => continue,
            _ => return None,
        }
    }
    None
}

fn skip_gif_subblocks(br: &mut BufferedCarveReader<'_>, mut pos: u64, limit: u64) -> Option<u64> {
    for _ in 0..1_048_576 {
        let sub_len = br.read_byte_at(pos)? as u64;
        pos += 1;
        if sub_len == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(sub_len)?;
        if pos > limit {
            return None;
        }
    }
    None
}

/// Scans PDF document for `%%EOF` marker, extending across contiguous incremental updates
/// while stopping before any zero-sector gap or new `%PDF-` header.
fn carve_pdf(offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let limit = offset
        .saturating_add(MAX_PDF_BYTES)
        .min(reader.volume_size());
    let mut buf = vec![0u8; 128 * 1024];
    let mut pos = offset;
    let mut overlap = Vec::new();
    let mut best_end: Option<u64> = None;

    while pos < limit {
        let want = ((limit - pos) as usize).min(buf.len());
        let n = reader.read_at(pos, &mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        let base_off = pos - overlap.len() as u64;
        overlap.extend_from_slice(&buf[..n]);

        let mut search_from = 0usize;
        while let Some(rel_off) = find_subslice(&overlap[search_from..], b"%%EOF") {
            let rel = search_from + rel_off;
            let abs_eof = base_off + rel as u64;

            // If we already found one %%EOF, do not merge across a new %PDF- header
            if let Some(prev_end) = best_end {
                let prev_rel = prev_end.saturating_sub(base_off) as usize;
                let between_start = prev_rel.min(rel);
                if find_subslice(&overlap[between_start..rel], b"%PDF-").is_some() {
                    return Some(CarvedMatch {
                        extension: "pdf",
                        disk_offset: offset,
                        byte_len: (prev_end - offset).min(reader.volume_size() - offset),
                        confidence_note: "Deep Scan carved PDF (%%EOF marker)",
                    });
                }
            }

            let mut end = abs_eof + 5;
            let tail_pos = rel + 5;
            if overlap.get(tail_pos) == Some(&b'\r') {
                end += 1;
                if overlap.get(tail_pos + 1) == Some(&b'\n') {
                    end += 1;
                }
            } else if overlap.get(tail_pos) == Some(&b'\n') {
                end += 1;
            }
            best_end = Some(end);
            search_from = rel + 5;
        }

        // Once we have a valid %%EOF, check if the bytes immediately after it look like
        // empty space (zeros) or a new %PDF- header; if so, stop immediately instead of scanning further.
        if let Some(end) = best_end {
            let chunk_end = base_off + overlap.len() as u64;
            if chunk_end >= end + 16 {
                let tail_start = (end - base_off) as usize;
                let tail = &overlap[tail_start..];
                let starts_zero = tail.len() >= 16 && tail[..16].iter().all(|&b| b == 0);
                let has_new_pdf = find_subslice(tail, b"%PDF-").is_some();
                if starts_zero || has_new_pdf || chunk_end.saturating_sub(end) >= 256 * 1024 {
                    return Some(CarvedMatch {
                        extension: "pdf",
                        disk_offset: offset,
                        byte_len: (end - offset).min(reader.volume_size() - offset),
                        confidence_note: "Deep Scan carved PDF (%%EOF marker)",
                    });
                }
            }
        }

        // Retain last 8 bytes across chunk boundary for split "%%EOF"
        if overlap.len() > 8 {
            let keep = overlap.split_off(overlap.len() - 8);
            overlap = keep;
        }
        pos += n as u64;
    }

    best_end.map(|end| CarvedMatch {
        extension: "pdf",
        disk_offset: offset,
        byte_len: (end - offset).min(reader.volume_size() - offset),
        confidence_note: "Deep Scan carved PDF (%%EOF marker)",
    })
}

/// Carves ZIP archive to validated End-of-Central-Directory (`PK\x05\x06`) and classifies
/// Office OOXML (`.docx`, `.xlsx`, `.pptx`) by inspecting both the Central Directory and header.
fn carve_zip_or_office(header: &[u8], offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let limit = offset
        .saturating_add(MAX_ZIP_BYTES)
        .min(reader.volume_size());
    let mut buf = vec![0u8; 128 * 1024];
    let mut pos = offset;
    let mut overlap = Vec::new();

    while pos < limit {
        let want = ((limit - pos) as usize).min(buf.len());
        let n = reader.read_at(pos, &mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        let base_off = pos - overlap.len() as u64;
        overlap.extend_from_slice(&buf[..n]);

        let mut search_from = 0usize;
        while let Some(rel_off) = find_subslice(&overlap[search_from..], &[0x50, 0x4B, 0x05, 0x06])
        {
            let rel = search_from + rel_off;
            search_from = rel + 4;
            if rel + 22 > overlap.len() {
                break;
            }
            let eocd = &overlap[rel..rel + 22];
            let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
            let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
            if disk_num != 0 || cd_disk != 0 {
                continue;
            }
            let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
            let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
            let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;

            let eocd_rel = (base_off + rel as u64) - offset;
            // Allow ZIP64 sentinel (0xFFFF_FFFF) or validate cd_offset + cd_size <= eocd_rel
            let cd_valid = cd_size == 0xFFFF_FFFF
                || cd_offset == 0xFFFF_FFFF
                || cd_offset
                    .checked_add(cd_size)
                    .is_some_and(|cd_end| cd_end <= eocd_rel);
            if !cd_valid {
                continue;
            }

            let end = base_off + rel as u64 + 22 + comment_len;
            if end <= limit {
                let ext = classify_zip_or_ooxml(header, offset, cd_offset, cd_size, end - offset, reader);
                return Some(CarvedMatch {
                    extension: ext,
                    disk_offset: offset,
                    byte_len: end - offset,
                    confidence_note: "Deep Scan carved ZIP/OOXML (validated EOCD)",
                });
            }
        }

        if overlap.len() > 24 {
            let keep = overlap.split_off(overlap.len() - 24);
            overlap = keep;
        }
        pos += n as u64;
    }
    None
}

fn classify_zip_or_ooxml(
    header: &[u8],
    offset: u64,
    cd_offset: u64,
    cd_size: u64,
    total_len: u64,
    reader: &dyn VolumeReader,
) -> &'static str {
    // 1. Check Central Directory first (handles OOXML files with large thumbnails or Content_Types)
    if cd_size > 0 && cd_size != 0xFFFF_FFFF && cd_offset != 0xFFFF_FFFF {
        let probe_len = (cd_size as usize).min(64 * 1024);
        let mut cd_buf = vec![0u8; probe_len];
        if let Ok(n) = reader.read_at(offset + cd_offset, &mut cd_buf) {
            if let Some(ext) = match_ooxml_markers(&cd_buf[..n]) {
                return ext;
            }
        }
    }
    // 2. Fallback: inspect initial 8 KB of local file headers
    let head_len = (total_len as usize).min(8192);
    let mut probe = vec![0u8; head_len];
    if let Ok(n) = reader.read_at(offset, &mut probe) {
        if let Some(ext) = match_ooxml_markers(&probe[..n]) {
            return ext;
        }
    }
    match_ooxml_markers(header).unwrap_or("zip")
}

fn match_ooxml_markers(bytes: &[u8]) -> Option<&'static str> {
    if find_subslice(bytes, b"word/").is_some() {
        Some("docx")
    } else if find_subslice(bytes, b"xl/").is_some() {
        Some("xlsx")
    } else if find_subslice(bytes, b"ppt/").is_some() {
        Some("pptx")
    } else {
        None
    }
}

/// Walks ISO BMFF top-level atoms (`ftyp`, `moov`, `mdat`, `free`, `wide`, `meta`, `udta`, `uuid`)
/// validating every atom's bounds before accepting it as part of the MP4 / MOV file.
fn carve_mp4_mov(header: &[u8], offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    let ext = if &header[8..12] == b"qt  " {
        "mov"
    } else {
        "mp4"
    };
    let limit = offset
        .saturating_add(MAX_MP4_BYTES)
        .min(reader.volume_size());
    let mut br = BufferedCarveReader::new(reader, limit);
    let mut pos = offset;
    let mut box_hdr = [0u8; 8];
    let mut saw_moov_or_mdat = false;

    for _ in 0..256 {
        if pos + 8 > limit || !br.read_exact_at(pos, &mut box_hdr) {
            break;
        }
        let size32 = u32::from_be_bytes([box_hdr[0], box_hdr[1], box_hdr[2], box_hdr[3]]) as u64;
        let box_type = &box_hdr[4..8];

        let valid_atom = matches!(
            box_type,
            b"ftyp"
                | b"moov"
                | b"mdat"
                | b"free"
                | b"skip"
                | b"wide"
                | b"meta"
                | b"udta"
                | b"uuid"
                | b"moof"
                | b"mfra"
                | b"pdin"
                | b"styp"
                | b"sidx"
        );
        if !valid_atom {
            break;
        }

        let box_size = if size32 == 1 {
            let mut ext_sz = [0u8; 8];
            if !br.read_exact_at(pos + 8, &mut ext_sz) {
                break;
            }
            let large = u64::from_be_bytes(ext_sz);
            if large < 16 {
                break;
            }
            large
        } else if size32 < 8 {
            break;
        } else {
            size32
        };

        let Some(next) = pos.checked_add(box_size) else {
            break;
        };
        if next > limit {
            break;
        }

        // Only mark moov/mdat seen AFTER bounds validation succeeds!
        if box_type == b"moov" || box_type == b"mdat" {
            saw_moov_or_mdat = true;
        }
        pos = next;
    }

    if saw_moov_or_mdat && pos > offset + 32 {
        Some(CarvedMatch {
            extension: ext,
            disk_offset: offset,
            byte_len: pos - offset,
            confidence_note: "Deep Scan carved MP4/MOV (ISO BMFF atoms)",
        })
    } else {
        None
    }
}

/// Validates ID3v2 synchsafe header size (including optional ID3v2.4 10-byte footer)
/// and walks consecutive MPEG-1/2/2.5 Layer III frames via buffered I/O.
fn carve_mp3_id3(header: &[u8], offset: u64, reader: &dyn VolumeReader) -> Option<CarvedMatch> {
    if header[6..10].iter().any(|&b| b & 0x80 != 0) {
        return None;
    }
    let tag_size = ((header[6] as u64) << 21)
        | ((header[7] as u64) << 14)
        | ((header[8] as u64) << 7)
        | (header[9] as u64);
    let footer_len: u64 = if header[3] == 4 && (header[5] & 0x10) != 0 {
        10
    } else {
        0
    };
    let audio_start = offset
        .checked_add(10)?
        .checked_add(tag_size)?
        .checked_add(footer_len)?;
    let cap_end = offset
        .saturating_add(MAX_MP3_BYTES)
        .min(reader.volume_size());
    if audio_start + 4 > cap_end {
        return None;
    }

    let mut br = BufferedCarveReader::new(reader, cap_end);
    let mut pos = audio_start;
    let mut frames = 0u32;
    let mut fhdr = [0u8; 4];

    while pos + 4 <= cap_end && frames < 100_000 {
        if !br.read_exact_at(pos, &mut fhdr) {
            break;
        }
        let Some(frame_len) = mpeg_layer3_frame_len(&fhdr) else {
            break;
        };
        if pos + frame_len as u64 > cap_end {
            break;
        }
        pos += frame_len as u64;
        frames += 1;
    }

    if frames >= 2 {
        Some(CarvedMatch {
            extension: "mp3",
            disk_offset: offset,
            byte_len: pos - offset,
            confidence_note: "Deep Scan carved MP3 (ID3v2 + MPEG frames)",
        })
    } else {
        None
    }
}

/// Computes exact MPEG-1, MPEG-2, or MPEG-2.5 Layer III frame length in bytes.
fn mpeg_layer3_frame_len(h: &[u8; 4]) -> Option<usize> {
    if h[0] != 0xFF || (h[1] & 0xE0) != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 0x03; // 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5, 1 = reserved
    let layer = (h[1] >> 1) & 0x03; // 1 = Layer III
    if layer != 1 || version == 1 {
        return None;
    }

    const BITRATES_V1: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const BITRATES_V2: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    const SR_V1: [u32; 4] = [44100, 48000, 32000, 0];
    const SR_V2: [u32; 4] = [22050, 24000, 16000, 0];
    const SR_V25: [u32; 4] = [11025, 12000, 8000, 0];

    let br_idx = ((h[2] >> 4) & 0x0F) as usize;
    let sr_idx = ((h[2] >> 2) & 0x03) as usize;
    let pad = ((h[2] >> 1) & 0x01) as u32;

    let (br, sr, coeff) = match version {
        3 => (BITRATES_V1[br_idx], SR_V1[sr_idx], 144u32),
        2 => (BITRATES_V2[br_idx], SR_V2[sr_idx], 72u32),
        0 => (BITRATES_V2[br_idx], SR_V25[sr_idx], 72u32),
        _ => return None,
    };
    if br == 0 || sr == 0 {
        return None;
    }
    Some(((coeff * br * 1000) / sr + pad) as usize)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut start = 0usize;
    while let Some(pos) = memchr::memchr(first, &haystack[start..]) {
        let abs = start + pos;
        if abs + needle.len() <= haystack.len() && &haystack[abs..abs + needle.len()] == needle {
            return Some(abs);
        }
        start = abs + 1;
    }
    None
}
