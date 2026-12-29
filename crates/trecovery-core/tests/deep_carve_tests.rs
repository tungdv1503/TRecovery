mod common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::RecoveryError;
use trecovery_core::index::{FilterCriteria, ScanSession, SelectionSpec};
use trecovery_core::io::{ImageVolumeReader, VolumeReader};
use trecovery_core::recovery::recover_entries;
use trecovery_core::scanner::{run_scan, ScanMode};

fn build_valid_png() -> Vec<u8> {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    // IHDR chunk (13 bytes payload + 4B CRC)
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    png.extend_from_slice(&[0x90, 0x77, 0x53, 0xDE]);
    // IDAT chunk (6 bytes)
    png.extend_from_slice(&6u32.to_be_bytes());
    png.extend_from_slice(b"IDAT");
    png.extend_from_slice(&[0x78, 0x9C, 0x63, 0x00, 0x01, 0x00]);
    png.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    // IEND chunk (0 bytes)
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    png
}

fn build_valid_jpeg() -> Vec<u8> {
    let mut jpg = vec![0xFF, 0xD8];
    // APP0 JFIF (len = 16)
    jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
    jpg.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    // APP1 EXIF containing an embedded thumbnail with an inner FF D8 .. FF D9!
    let mut app1_payload = b"Exif\0\0".to_vec();
    app1_payload.extend_from_slice(&[0xFF, 0xD8, 0x11, 0x22, 0x33, 0xFF, 0xD9]);
    let app1_len = (app1_payload.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(&app1_payload);
    // SOF0 marker (len = 11)
    jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
    // SOS marker (len = 8)
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
    // Entropy-coded scan data with FF 00 byte-stuffing and RST0 (FF D0)
    jpg.extend((0..160).map(|i| ((i * 7 + 3) & 0x7F) as u8));
    jpg.extend_from_slice(&[0xFF, 0x00, 0xAA, 0xBB, 0xFF, 0xD0, 0xCC, 0xDD]);
    jpg.extend((0..64).map(|i| ((i * 5 + 9) & 0x7F) as u8));
    // Real EOI
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn build_valid_gif() -> Vec<u8> {
    let mut gif = b"GIF89a".to_vec();
    // LSD: 16x16, packed = 0x81 (GCT flag=1, size=1 -> 3 * 4 = 12 bytes GCT)
    gif.extend_from_slice(&[16, 0, 16, 0, 0x81, 0, 0]);
    // GCT intentionally contains 0x3B bytes!
    gif.extend_from_slice(&[0x3B, 0x3B, 0x00, 0xFF, 0x3B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
    // Graphic Control Extension (0x21 0xF9, 4-byte sub-block with 0x3B, terminator 0x00)
    gif.extend_from_slice(&[0x21, 0xF9, 4, 0x00, 0x3B, 0x00, 0x00, 0x00]);
    // Image Descriptor (0x2C + 9 bytes, no LCT) + LZW min code size = 2
    gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 16, 0, 16, 0, 0x00, 2]);
    // LZW sub-block (len=10) intentionally containing multiple 0x3B bytes, then 0x00 terminator
    gif.extend_from_slice(&[10, 0x3B, 0x10, 0x3B, 0x20, 0x3B, 0x30, 0x40, 0x50, 0x60, 0x70, 0x00]);
    // True GIF trailer
    gif.push(0x3B);
    gif
}

fn build_valid_mp3() -> Vec<u8> {
    // ID3v2.3 header with 16-byte tag body
    let mut mp3 = vec![b'I', b'D', b'3', 3, 0, 0, 0, 0, 0, 16];
    mp3.extend_from_slice(&[0x41u8; 16]);
    // 4 consecutive MPEG-1 Layer III 128 kbps 44100 Hz frames (no padding => 417 bytes each)
    // Header: FF FB 90 00 (version=3, layer=1, br_idx=9 => 128k, sr_idx=0 => 44100, pad=0)
    for f in 0u8..4 {
        mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        mp3.extend(std::iter::repeat_n(0x50u8.wrapping_add(f), 413));
    }
    mp3
}

fn build_valid_pdf() -> Vec<u8> {
    b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\nstartxref\n9\n%%EOF\n".to_vec()
}

fn build_valid_docx_zip() -> Vec<u8> {
    let mut z = vec![0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    z.extend_from_slice(&[0u8; 16]);
    // Put a >5 KB prefix before Central Directory to verify Central Directory OOXML classification
    z.extend_from_slice(b"[Content_Types].xml");
    z.extend(std::iter::repeat_n(b'X', 5000));
    let cd_offset = z.len() as u32;
    let cd = b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00word/document.xml";
    z.extend_from_slice(cd);
    let cd_size = cd.len() as u32;
    // End of Central Directory (PK\x05\x06 + 18 bytes with valid cd_size and cd_offset)
    z.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    z.extend_from_slice(&[0u8; 8]); // disk, cd_disk, entries_disk, entries_total
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_offset.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes()); // comment len = 0
    z
}

fn build_valid_mp4() -> Vec<u8> {
    let mut mp4 = Vec::new();
    // ftyp box (20 bytes)
    mp4.extend_from_slice(&20u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom\0\0\x02\0isom");
    // moov box (24 bytes)
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&[0xAAu8; 16]);
    // mdat box (40 bytes)
    mp4.extend_from_slice(&40u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat");
    mp4.extend_from_slice(&[0x55u8; 32]);
    mp4
}

fn build_valid_webp() -> Vec<u8> {
    let body = b"WEBPVP8 \x08\0\0\0abcdefgh";
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn build_valid_7z() -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    // NextHeaderOffset = 16, NextHeaderSize = 16 -> total = 32 + 16 + 16 = 64 bytes
    out[12..20].copy_from_slice(&16u64.to_le_bytes());
    out[20..28].copy_from_slice(&16u64.to_le_bytes());
    out[32..64].copy_from_slice(&[0x42u8; 32]);
    out
}

#[test]
fn deep_carve_recovers_exact_files_from_formatted_raw_disk_image() {
    let dir = common::unique_temp_dir("deep_carve");
    let out_dir = dir.join("recovered");

    // Simulate a quick-formatted raw image (zeroed boot sector, no NTFS/FAT/exFAT metadata!)
    let mut img = vec![0u8; 256 * 1024];

    let png = build_valid_png();
    let jpg = build_valid_jpeg();
    let gif = build_valid_gif();
    let pdf = build_valid_pdf();
    let docx = build_valid_docx_zip();
    let mp4 = build_valid_mp4();
    let mp3 = build_valid_mp3();
    let webp = build_valid_webp();
    let sz7 = build_valid_7z();

    // Place each file at distinct 512-byte sector-aligned offsets
    let placements: &[(&str, usize, &[u8])] = &[
        ("png", 4096, &png),
        ("jpg", 12288, &jpg),
        ("gif", 20480, &gif),
        ("pdf", 28672, &pdf),
        ("docx", 36864, &docx),
        ("mp4", 49152, &mp4),
        ("mp3", 57344, &mp3),
        ("webp", 65536, &webp),
        ("7z", 73728, &sz7),
    ];
    for &(_, off, data) in placements {
        img[off..off + data.len()].copy_from_slice(data);
    }

    let img_path = common::write_disk_image(&dir, "formatted_raw.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let cancel = Arc::new(AtomicBool::new(false));

    let output = run_scan(ScanMode::DeepCarve, reader.clone(), cancel.clone(), &|_| {}).unwrap();
    assert!(!output.cancelled);
    assert_eq!(output.entries.len(), placements.len());

    let session = ScanSession::from_output(output);
    let selection = SelectionSpec::Filtered {
        filter: FilterCriteria::default(),
        excluded_ids: Vec::new(),
    };
    let report = recover_entries(
        &session,
        reader.as_ref(),
        &selection,
        &out_dir,
        false,
        &cancel,
        &|_| {},
    )
    .unwrap();
    assert_eq!(report.succeeded, placements.len() as u64);
    assert!(report.failed.is_empty());

    // Verify byte-exact SHA-256 recovery for every single carved format!
    for &(ext, _, expected) in placements {
        let found_path = std::fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
            .unwrap_or_else(|| panic!("missing recovered .{ext} file"));
        let actual = std::fs::read(&found_path).unwrap();
        assert_eq!(
            common::sha256_hex(&actual),
            common::sha256_hex(expected),
            "SHA-256 mismatch for carved .{ext}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deep_carve_rejects_bitlocker_and_survives_corrupt_headers() {
    let dir = common::unique_temp_dir("deep_corrupt");

    // 1. Locked BitLocker must be rejected cleanly
    let mut fve = vec![0u8; 64 * 1024];
    fve[3..11].copy_from_slice(b"-FVE-FS-");
    let fve_path = common::write_disk_image(&dir, "bitlocker.img", &fve);
    let fve_reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&fve_path, 512).unwrap());
    assert!(matches!(
        run_scan(ScanMode::DeepCarve, fve_reader, Arc::new(AtomicBool::new(false)), &|_| {}),
        Err(RecoveryError::BitLockerLocked)
    ));

    // 2. Truncated / garbage signature headers must never panic or emit bogus entries
    let mut corrupt = vec![0u8; 32 * 1024];
    corrupt[4096..4104].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    corrupt[4104..4108].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // bogus huge chunk len
    corrupt[8192..8198].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    corrupt[8192 + 12..8192 + 20].copy_from_slice(&u64::MAX.to_le_bytes()); // overflow attempt
    // Corrupt MP4: valid ftyp followed by invalid mdat with largesize = 0 (must not emit ftyp-only!)
    corrupt[12288..12292].copy_from_slice(&20u32.to_be_bytes());
    corrupt[12292..12308].copy_from_slice(b"ftypisom\0\0\x02\0isom");
    corrupt[12308..12312].copy_from_slice(&1u32.to_be_bytes()); // largesize marker
    corrupt[12312..12316].copy_from_slice(b"mdat");
    corrupt[12316..12324].copy_from_slice(&0u64.to_be_bytes()); // invalid largesize < 16

    let bad_path = common::write_disk_image(&dir, "corrupt.img", &corrupt);
    let bad_reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&bad_path, 512).unwrap());
    let output = run_scan(ScanMode::DeepCarve, bad_reader, Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();
    assert_eq!(output.entries.len(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

struct BadSectorFaultReader {
    data: Vec<u8>,
    bad_start: u64,
    bad_end: u64,
}

impl VolumeReader for BadSectorFaultReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> trecovery_core::Result<usize> {
        if offset >= self.data.len() as u64 {
            return Ok(0);
        }
        let end = offset.saturating_add(buf.len() as u64).min(self.data.len() as u64);
        if offset < self.bad_end && end > self.bad_start {
            return Err(RecoveryError::BadSector {
                offset: self.bad_start,
                message: "simulated CRC error".into(),
            });
        }
        let take = (end - offset) as usize;
        buf[..take].copy_from_slice(&self.data[offset as usize..offset as usize + take]);
        Ok(take)
    }

    fn sector_size(&self) -> u32 {
        512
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

#[test]
fn deep_carve_recovers_healthy_subchunks_around_bad_sector() {
    // 512 KB volume (within a single 4 MB chunk), with bad 64 KB sub-chunk at 128 KB..192 KB.
    // Place healthy PNG BEFORE bad sub-chunk (at 16 KB) and healthy WebP AFTER bad sub-chunk (at 256 KB).
    let mut img = vec![0u8; 512 * 1024];
    let png = build_valid_png();
    let webp = build_valid_webp();
    img[16 * 1024..16 * 1024 + png.len()].copy_from_slice(&png);
    img[256 * 1024..256 * 1024 + webp.len()].copy_from_slice(&webp);

    let reader: Arc<dyn VolumeReader> = Arc::new(BadSectorFaultReader {
        data: img,
        bad_start: 128 * 1024,
        bad_end: 192 * 1024,
    });
    let output = run_scan(ScanMode::DeepCarve, reader, Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();
    assert_eq!(output.bad_sector_warnings, 1, "should log exactly 1 bad 64 KB sub-chunk");
    assert_eq!(output.entries.len(), 2, "must recover healthy files both before and after bad sub-chunk");
}
