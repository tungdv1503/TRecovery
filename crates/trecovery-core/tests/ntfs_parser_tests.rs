mod common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::RecoveryError;
use trecovery_core::fs::ntfs::boot_sector::NtfsBootSector;
use trecovery_core::fs::ntfs::data_runs::validate_mft_runs;
use trecovery_core::fs::ntfs::scan_ntfs;
use trecovery_core::fs::types::{ByteRun, FileDataLocation, RecoveryHealth};
use trecovery_core::io::{ImageVolumeReader, VolumeReader};

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;
const MFT_REC: usize = 1024;

/// Helper: constructs a valid 1024-byte MFT record with USA fixup applied onto sector ends (510..512, 1022..1024).
fn build_mft_record(
    seq: u16,
    flags: u16,
    base_record: u64,
    attrs: &[Vec<u8>],
) -> [u8; MFT_REC] {
    let mut rec = [0u8; MFT_REC];
    rec[0..4].copy_from_slice(b"FILE");
    let usa_off: u16 = 48;
    let usa_count: u16 = 3; // USN + 2 sectors (1024 / 512)
    rec[4..6].copy_from_slice(&usa_off.to_le_bytes());
    rec[6..8].copy_from_slice(&usa_count.to_le_bytes());
    rec[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
    let first_attr: u16 = 56;
    rec[0x14..0x16].copy_from_slice(&first_attr.to_le_bytes());
    rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    rec[0x20..0x28].copy_from_slice(&base_record.to_le_bytes());

    let mut pos = first_attr as usize;
    for a in attrs {
        rec[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Apply on-disk USA encoding: save original bytes at 510..512 and 1022..1024 into USA array,
    // and stamp USN (0xABCD) into sector ends.
    let usn = [0xCDu8, 0xABu8];
    rec[usa_off as usize..usa_off as usize + 2].copy_from_slice(&usn);
    let s1_orig = [rec[510], rec[511]];
    let s2_orig = [rec[1022], rec[1023]];
    rec[usa_off as usize + 2..usa_off as usize + 4].copy_from_slice(&s1_orig);
    rec[usa_off as usize + 4..usa_off as usize + 6].copy_from_slice(&s2_orig);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

fn attr_file_name(parent_idx: u64, parent_seq: u16, namespace: u8, name: &str) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let val_len = 66 + utf16.len() * 2;
    let total_len = (24 + val_len).div_ceil(8) * 8;
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 0; // resident
    buf[16..20].copy_from_slice(&(val_len as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&24u16.to_le_bytes());
    let parent_ref = (parent_idx & 0x0000_FFFF_FFFF_FFFF) | ((parent_seq as u64) << 48);
    buf[24..32].copy_from_slice(&parent_ref.to_le_bytes());
    buf[24 + 64] = utf16.len() as u8;
    buf[24 + 65] = namespace;
    for (i, ch) in utf16.iter().enumerate() {
        buf[24 + 66 + i * 2..24 + 66 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    buf
}

fn attr_resident_data(stream_name: Option<&str>, flags: u16, payload: &[u8]) -> Vec<u8> {
    let name_utf16: Vec<u16> = stream_name
        .map(|s| s.encode_utf16().collect())
        .unwrap_or_default();
    let name_off: u16 = 24;
    let val_off: u16 = 24 + (name_utf16.len() as u16) * 2;
    let total_len = (val_off as usize + payload.len()).div_ceil(8) * 8;
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 0; // resident
    buf[9] = name_utf16.len() as u8;
    buf[10..12].copy_from_slice(&name_off.to_le_bytes());
    buf[12..14].copy_from_slice(&flags.to_le_bytes());
    buf[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&val_off.to_le_bytes());
    for (i, ch) in name_utf16.iter().enumerate() {
        buf[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    buf[val_off as usize..val_off as usize + payload.len()].copy_from_slice(payload);
    buf
}

fn attr_non_resident_data(flags: u16, real_size: u64, runlist: &[u8]) -> Vec<u8> {
    let runs_off: u16 = 64;
    let total_len = (64 + runlist.len() + 1).div_ceil(8) * 8;
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 1; // non-resident
    buf[12..14].copy_from_slice(&flags.to_le_bytes());
    buf[32..34].copy_from_slice(&runs_off.to_le_bytes());
    buf[48..56].copy_from_slice(&real_size.to_le_bytes());
    buf[64..64 + runlist.len()].copy_from_slice(runlist);
    buf
}

#[test]
fn ntfs_recovers_usa_spanning_resident_ignores_ads_reconstructs_deleted_dir_and_scores_bitmap() {
    let dir = common::unique_temp_dir("ntfs_full");
    let total_clusters = 64usize;
    let mut img = vec![0u8; total_clusters * CLUSTER];

    // Boot sector (LCN 0)
    img[3..11].copy_from_slice(b"NTFS    ");
    img[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    img[0x0D] = (CLUSTER / SECTOR) as u8;
    let total_sectors = (total_clusters * (CLUSTER / SECTOR)) as u64;
    img[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
    img[0x30..0x38].copy_from_slice(&4u64.to_le_bytes()); // $MFT starts at LCN 4
    img[0x40] = (-10i8) as u8; // 1024 bytes per MFT record

    // $MFT spans 2 fragmented runs: LCN 4 (4 clusters = 16 records) + LCN 10 (2 clusters = 8 records)
    // Runlist: (len=1B, off=1B) count=4, delta=+4 -> 0x11, 0x04, 0x04; count=2, delta=+6 -> 0x11, 0x02, 0x06
    let mft_rec0 = build_mft_record(
        1,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$MFT"),
            attr_non_resident_data(0, (6 * CLUSTER) as u64, &[0x11, 0x04, 0x04, 0x11, 0x02, 0x06]),
        ],
    );
    img[4 * CLUSTER..4 * CLUSTER + MFT_REC].copy_from_slice(&mft_rec0);

    // Record 5: Root directory "."
    let rec5 = build_mft_record(5, 0x0003, 0, &[attr_file_name(5, 5, 3, ".")]);
    img[4 * CLUSTER + 5 * MFT_REC..4 * CLUSTER + 6 * MFT_REC].copy_from_slice(&rec5);

    // Record 6: $Bitmap (resident 8 bytes = 64 clusters). Mark cluster 25 as allocated (overwritten),
    // leave clusters 20 and 22 free (Good)!
    let mut bitmap_bytes = [0u8; 8];
    bitmap_bytes[25 / 8] |= 1 << (25 % 8);
    let rec6 = build_mft_record(
        6,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$Bitmap"),
            attr_resident_data(None, 0, &bitmap_bytes),
        ],
    );
    img[4 * CLUSTER + 6 * MFT_REC..4 * CLUSTER + 7 * MFT_REC].copy_from_slice(&rec6);

    // Record 17 (in second MFT fragment at LCN 10, slot 1): Deleted directory "Photos"
    // NTFS increments directory sequence from 3 -> 4 upon deletion; child still points to seq 3!
    let rec17 = build_mft_record(
        4,
        0x0002, // deleted directory (InUse=0, Directory=1)
        0,
        &[attr_file_name(5, 5, 1, "Photos")],
    );
    img[10 * CLUSTER + MFT_REC..10 * CLUSTER + 2 * MFT_REC].copy_from_slice(&rec17);

    // Record 18: Deleted resident file crossing bytes 510-511 + decoy :Zone.Identifier ADS!
    let resident_payload: Vec<u8> = (0..460).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    let rec18 = build_mft_record(
        2,
        0x0000, // deleted file
        0,
        &[
            attr_file_name(17, 3, 2, "SECRET~1.KEY"), // DOS short name
            attr_file_name(17, 3, 1, "secret_backup.key"), // Win32 long name (must win!)
            attr_resident_data(Some("Zone.Identifier"), 0, b"[ZoneTransfer]\r\nZoneId=3\r\n"),
            attr_resident_data(None, 0, &resident_payload),
        ],
    );
    img[10 * CLUSTER + 2 * MFT_REC..10 * CLUSTER + 3 * MFT_REC].copy_from_slice(&rec18);

    // Record 19: Deleted fragmented non-resident file at LCN 20 (1 cluster) + LCN 22 (1 cluster) -> Good
    let frag_payload: Vec<u8> = (0..5500).map(|i| ((i * 7 + 1) & 0xFF) as u8).collect();
    img[20 * CLUSTER..21 * CLUSTER].copy_from_slice(&frag_payload[0..CLUSTER]);
    img[22 * CLUSTER..22 * CLUSTER + (5500 - CLUSTER)]
        .copy_from_slice(&frag_payload[CLUSTER..5500]);
    let rec19 = build_mft_record(
        1,
        0x0000,
        0,
        &[
            attr_file_name(17, 3, 1, "vacation.jpg"),
            attr_non_resident_data(0, 5500, &[0x11, 0x01, 20, 0x11, 0x01, 2]),
        ],
    );
    img[10 * CLUSTER + 3 * MFT_REC..10 * CLUSTER + 4 * MFT_REC].copy_from_slice(&rec19);

    // Record 20: Deleted file whose cluster (LCN 25) is allocated in $Bitmap -> Overwritten
    let rec20 = build_mft_record(
        1,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "gone.bin"),
            attr_non_resident_data(0, 1024, &[0x11, 0x01, 25]),
        ],
    );
    img[10 * CLUSTER + 4 * MFT_REC..10 * CLUSTER + 5 * MFT_REC].copy_from_slice(&rec20);

    // Record 21: Deleted LZNT1-compressed file -> Unsupported
    let rec21 = build_mft_record(
        1,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "compressed.dat"),
            attr_non_resident_data(0x0001, 4096, &[0x11, 0x01, 30]),
        ],
    );
    img[10 * CLUSTER + 5 * MFT_REC..10 * CLUSTER + 6 * MFT_REC].copy_from_slice(&rec21);

    // Record 22: Extension record (base_file_record != 0) -> must be ignored!
    let rec22 = build_mft_record(1, 0x0000, 19, &[attr_file_name(5, 5, 1, "phantom.ext")]);
    img[10 * CLUSTER + 6 * MFT_REC..10 * CLUSTER + 7 * MFT_REC].copy_from_slice(&rec22);

    let img_path = common::write_disk_image(&dir, "ntfs.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let output = scan_ntfs(reader.clone(), Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();

    assert!(!output.cancelled);
    assert_eq!(output.entries.len(), 4);

    // 1. Verify USA-spanning resident file + Win32 name + ignored :Zone.Identifier + deleted parent path
    let secret = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "secret_backup.key")
        .expect("secret_backup.key found");
    assert_eq!(output.dir_table.get(secret.parent_dir_idx), "Photos");
    assert!(!secret.is_lost_file);
    assert_eq!(secret.health(), RecoveryHealth::Good);
    match &secret.data_location {
        FileDataLocation::Inline(bytes) => {
            assert_eq!(common::sha256_hex(bytes), common::sha256_hex(&resident_payload));
        }
        other => panic!("expected Inline resident payload, got {other:?}"),
    }

    // 2. Verify fragmented non-resident file ByteRuns match exact bytes
    let vac = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "vacation.jpg")
        .expect("vacation.jpg found");
    assert_eq!(output.dir_table.get(vac.parent_dir_idx), "Photos");
    assert_eq!(vac.health(), RecoveryHealth::Good);
    match &vac.data_location {
        FileDataLocation::ByteRuns(runs) => {
            assert_eq!(runs.len(), 2);
            let mut recovered = Vec::new();
            for r in runs {
                let mut tmp = vec![0u8; r.byte_len as usize];
                reader.read_exact_at(r.disk_offset.unwrap(), &mut tmp).unwrap();
                recovered.extend_from_slice(&tmp);
            }
            recovered.truncate(vac.size as usize);
            assert_eq!(common::sha256_hex(&recovered), common::sha256_hex(&frag_payload));
        }
        other => panic!("expected ByteRuns, got {other:?}"),
    }

    // 3. Verify Overwritten & Unsupported classifications
    let gone = output.entries.iter().find(|e| e.name.as_ref() == "gone.bin").unwrap();
    assert_eq!(gone.health(), RecoveryHealth::Overwritten);

    let comp = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "compressed.dat")
        .unwrap();
    assert_eq!(comp.health(), RecoveryHealth::Unsupported);
    assert!(matches!(comp.data_location, FileDataLocation::Unsupported { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ntfs_rejects_bitlocker_and_overlapping_mft_runs() {
    let mut fve = [0u8; 512];
    fve[3..11].copy_from_slice(b"-FVE-FS-");
    assert!(matches!(
        NtfsBootSector::parse(&fve, 1024 * 1024),
        Err(RecoveryError::BitLockerLocked)
    ));

    let overlapping = vec![
        ByteRun {
            disk_offset: Some(4096),
            byte_len: 8192,
        },
        ByteRun {
            disk_offset: Some(8192),
            byte_len: 4096,
        },
    ];
    assert!(validate_mft_runs(&overlapping, 1024 * 1024).is_err());

    let sparse = vec![ByteRun {
        disk_offset: None,
        byte_len: 4096,
    }];
    assert!(validate_mft_runs(&sparse, 1024 * 1024).is_err());
}

fn attr_attribute_list(entries: &[(u32, u64, u64)]) -> Vec<u8> {
    // Each entry: 32 bytes (attr_type=0..4, entry_len=4..6, name_len=6, lowest_vcn=8..16, file_ref=16..24)
    let mut payload = Vec::with_capacity(entries.len() * 32);
    for &(attr_type, lowest_vcn, mft_idx) in entries {
        let mut e = [0u8; 32];
        e[0..4].copy_from_slice(&attr_type.to_le_bytes());
        e[4..6].copy_from_slice(&32u16.to_le_bytes());
        e[8..16].copy_from_slice(&lowest_vcn.to_le_bytes());
        e[16..24].copy_from_slice(&mft_idx.to_le_bytes());
        payload.extend_from_slice(&e);
    }
    let total_len = (24 + payload.len()).div_ceil(8) * 8;
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&0x20u32.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 0; // resident
    buf[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&24u16.to_le_bytes());
    buf[24..24 + payload.len()].copy_from_slice(&payload);
    buf
}

fn attr_non_resident_data_vcn(
    flags: u16,
    lowest_vcn: u64,
    highest_vcn: u64,
    real_size: u64,
    runlist: &[u8],
) -> Vec<u8> {
    let mut buf = attr_non_resident_data(flags, real_size, runlist);
    buf[16..24].copy_from_slice(&lowest_vcn.to_le_bytes());
    buf[24..32].copy_from_slice(&highest_vcn.to_le_bytes());
    buf
}

#[test]
fn ntfs_stitches_attribute_list_extension_records_in_vcn_order() {
    let dir = common::unique_temp_dir("ntfs_attr_list");
    let total_clusters = 64usize;
    let mut img = vec![0u8; total_clusters * CLUSTER];

    // Boot sector
    img[3..11].copy_from_slice(b"NTFS    ");
    img[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    img[0x0D] = (CLUSTER / SECTOR) as u8;
    let total_sectors = (total_clusters * (CLUSTER / SECTOR)) as u64;
    img[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
    img[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    img[0x40] = (-10i8) as u8;

    // $MFT at LCN 4 (8 clusters = 32 records)
    let rec0 = build_mft_record(
        1,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$MFT"),
            attr_non_resident_data(0, (8 * CLUSTER) as u64, &[0x11, 0x08, 0x04]),
        ],
    );
    img[4 * CLUSTER..4 * CLUSTER + MFT_REC].copy_from_slice(&rec0);

    // Record 5: Root "."
    let rec5 = build_mft_record(5, 0x0003, 0, &[attr_file_name(5, 5, 3, ".")]);
    img[4 * CLUSTER + 5 * MFT_REC..4 * CLUSTER + 6 * MFT_REC].copy_from_slice(&rec5);

    // Record 6: $Bitmap (all data clusters free)
    let rec6 = build_mft_record(
        6,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$Bitmap"),
            attr_resident_data(None, 0, &[0u8; 8]),
        ],
    );
    img[4 * CLUSTER + 6 * MFT_REC..4 * CLUSTER + 7 * MFT_REC].copy_from_slice(&rec6);

    // Prepare 2-cluster (6000 byte) payload stored out of order:
    // VCN 0 (first 4096 bytes) at LCN 30 (referenced by extension record 21)
    // VCN 1 (last 1904 bytes) at LCN 25 (referenced by extension record 20)
    let payload: Vec<u8> = (0..6000).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
    img[30 * CLUSTER..31 * CLUSTER].copy_from_slice(&payload[0..CLUSTER]);
    img[25 * CLUSTER..25 * CLUSTER + (6000 - CLUSTER)]
        .copy_from_slice(&payload[CLUSTER..6000]);

    // Base deleted record 18 has $ATTRIBUTE_LIST pointing to ext records 20 (VCN 1) and 21 (VCN 0)
    let rec18 = build_mft_record(
        1,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "huge_fragmented.bin"),
            attr_attribute_list(&[(0x80, 1, 20), (0x80, 0, 21)]),
        ],
    );
    img[4 * CLUSTER + 18 * MFT_REC..4 * CLUSTER + 19 * MFT_REC].copy_from_slice(&rec18);

    // Extension record 20: VCN 1..1 at LCN 25 (base_file_record = 18)
    let rec20 = build_mft_record(
        1,
        0x0000,
        18,
        &[attr_non_resident_data_vcn(0, 1, 1, 0, &[0x11, 0x01, 25])],
    );
    img[4 * CLUSTER + 20 * MFT_REC..4 * CLUSTER + 21 * MFT_REC].copy_from_slice(&rec20);

    // Extension record 21: VCN 0..0 at LCN 30, real_size = 6000 (base_file_record = 18)
    let rec21 = build_mft_record(
        1,
        0x0000,
        18,
        &[attr_non_resident_data_vcn(0, 0, 0, 6000, &[0x11, 0x01, 30])],
    );
    img[4 * CLUSTER + 21 * MFT_REC..4 * CLUSTER + 22 * MFT_REC].copy_from_slice(&rec21);

    let img_path = common::write_disk_image(&dir, "ntfs_attr_list.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let output = scan_ntfs(reader.clone(), Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();

    assert_eq!(output.entries.len(), 1);
    let entry = &output.entries[0];
    assert_eq!(entry.name.as_ref(), "huge_fragmented.bin");
    assert_eq!(entry.size, 6000);
    assert_eq!(entry.health(), RecoveryHealth::Good);

    match &entry.data_location {
        FileDataLocation::ByteRuns(runs) => {
            assert_eq!(runs.len(), 2);
            let mut recovered = Vec::new();
            for r in runs {
                let mut tmp = vec![0u8; r.byte_len as usize];
                reader.read_exact_at(r.disk_offset.unwrap(), &mut tmp).unwrap();
                recovered.extend_from_slice(&tmp);
            }
            recovered.truncate(entry.size as usize);
            assert_eq!(common::sha256_hex(&recovered), common::sha256_hex(&payload));
        }
        other => panic!("expected stitched ByteRuns, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ntfs_rejects_attribute_list_vcn_gap_and_overwritten_extension_record() {
    let dir = common::unique_temp_dir("ntfs_attr_list_errors");
    let total_clusters = 64usize;
    let mut img = vec![0u8; total_clusters * CLUSTER];

    // Boot sector
    img[3..11].copy_from_slice(b"NTFS    ");
    img[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    img[0x0D] = (CLUSTER / SECTOR) as u8;
    let total_sectors = (total_clusters * (CLUSTER / SECTOR)) as u64;
    img[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
    img[0x30..0x38].copy_from_slice(&4u64.to_le_bytes());
    img[0x40] = (-10i8) as u8;

    // $MFT at LCN 4 (8 clusters = 32 records)
    let rec0 = build_mft_record(
        1,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$MFT"),
            attr_non_resident_data(0, (8 * CLUSTER) as u64, &[0x11, 0x08, 0x04]),
        ],
    );
    img[4 * CLUSTER..4 * CLUSTER + MFT_REC].copy_from_slice(&rec0);

    let rec5 = build_mft_record(5, 0x0003, 0, &[attr_file_name(5, 5, 3, ".")]);
    img[4 * CLUSTER + 5 * MFT_REC..4 * CLUSTER + 6 * MFT_REC].copy_from_slice(&rec5);

    let rec6 = build_mft_record(
        6,
        0x0001,
        0,
        &[
            attr_file_name(5, 5, 3, "$Bitmap"),
            attr_resident_data(None, 0, &[0u8; 8]),
        ],
    );
    img[4 * CLUSTER + 6 * MFT_REC..4 * CLUSTER + 7 * MFT_REC].copy_from_slice(&rec6);

    // Case 1: VCN gap (VCN 0..0 in rec 20, VCN 2..2 in rec 21 — missing VCN 1!) -> must be Unsupported!
    let rec18 = build_mft_record(
        1,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "gap_file.bin"),
            attr_attribute_list(&[(0x80, 0, 20), (0x80, 2, 21)]),
        ],
    );
    img[4 * CLUSTER + 18 * MFT_REC..4 * CLUSTER + 19 * MFT_REC].copy_from_slice(&rec18);
    let rec20 = build_mft_record(
        1,
        0x0000,
        18,
        &[attr_non_resident_data_vcn(0, 0, 0, 10000, &[0x11, 0x01, 30])],
    );
    img[4 * CLUSTER + 20 * MFT_REC..4 * CLUSTER + 21 * MFT_REC].copy_from_slice(&rec20);
    let rec21 = build_mft_record(
        1,
        0x0000,
        18,
        &[attr_non_resident_data_vcn(0, 2, 2, 0, &[0x11, 0x01, 32])],
    );
    img[4 * CLUSTER + 21 * MFT_REC..4 * CLUSTER + 22 * MFT_REC].copy_from_slice(&rec21);

    // Case 2: Reused/overwritten extension record (base_record points to 99 instead of 22!) -> must be Unsupported!
    let rec22 = build_mft_record(
        2,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "reused_ext.bin"),
            attr_attribute_list(&[(0x80, 0, 23)]),
        ],
    );
    img[4 * CLUSTER + 22 * MFT_REC..4 * CLUSTER + 23 * MFT_REC].copy_from_slice(&rec22);
    let rec23 = build_mft_record(
        5,
        0x0000,
        99, // wrong base record!
        &[attr_non_resident_data_vcn(0, 0, 0, 4096, &[0x11, 0x01, 35])],
    );
    img[4 * CLUSTER + 23 * MFT_REC..4 * CLUSTER + 24 * MFT_REC].copy_from_slice(&rec23);

    // Case 3: Resident $DATA stored inside an extension record -> must recover inline cleanly!
    let ext_resident_payload = b"resident-data-inside-extension-record";
    let rec24 = build_mft_record(
        3,
        0x0000,
        0,
        &[
            attr_file_name(5, 5, 1, "ext_resident.txt"),
            attr_attribute_list(&[(0x80, 0, 25)]),
        ],
    );
    img[4 * CLUSTER + 24 * MFT_REC..4 * CLUSTER + 25 * MFT_REC].copy_from_slice(&rec24);
    let rec25 = build_mft_record(
        1,
        0x0000,
        24,
        &[attr_resident_data(None, 0, ext_resident_payload)],
    );
    img[4 * CLUSTER + 25 * MFT_REC..4 * CLUSTER + 26 * MFT_REC].copy_from_slice(&rec25);

    let img_path = common::write_disk_image(&dir, "ntfs_attr_list_err.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let output = scan_ntfs(reader, Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();

    let gap = output.entries.iter().find(|e| e.name.as_ref() == "gap_file.bin").unwrap();
    assert_eq!(gap.health(), RecoveryHealth::Unsupported);

    let reused = output.entries.iter().find(|e| e.name.as_ref() == "reused_ext.bin").unwrap();
    assert_eq!(reused.health(), RecoveryHealth::Unsupported);

    let ext_res = output.entries.iter().find(|e| e.name.as_ref() == "ext_resident.txt").unwrap();
    assert_eq!(ext_res.health(), RecoveryHealth::Good);
    match &ext_res.data_location {
        FileDataLocation::Inline(b) => assert_eq!(b.as_ref(), ext_resident_payload),
        other => panic!("expected Inline from extension record, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
