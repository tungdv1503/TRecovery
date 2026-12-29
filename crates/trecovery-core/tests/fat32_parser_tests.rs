mod common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::fs::fat32::lfn::short_name_checksum;
use trecovery_core::fs::fat32::scan_fat32;
use trecovery_core::fs::types::{FileDataLocation, RecoveryHealth};
use trecovery_core::io::{ImageVolumeReader, VolumeReader};

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;

fn build_lfn_slot(ord: u8, checksum: u8, chunk: &[u16]) -> [u8; 32] {
    let mut slot = [0xFFu8; 32];
    slot[0] = ord;
    slot[11] = 0x0F;
    slot[12] = 0;
    slot[13] = checksum;
    slot[26] = 0;
    slot[27] = 0;
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (idx, off) in OFFSETS.iter().enumerate() {
        let val = if idx < chunk.len() {
            chunk[idx]
        } else if idx == chunk.len() {
            0x0000
        } else {
            0xFFFF
        };
        slot[*off..*off + 2].copy_from_slice(&val.to_le_bytes());
    }
    slot
}

fn build_short_entry(short_11: &[u8; 11], deleted: bool, attr: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0..11].copy_from_slice(short_11);
    if deleted {
        e[0] = 0xE5;
    }
    e[11] = attr;
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

#[test]
fn fat32_reconstructs_deleted_lfn_without_bleeding_and_scores_fat_health() {
    let dir = common::unique_temp_dir("fat32");
    let reserved = 8usize;
    let sectors_per_fat = 8usize;
    let num_fats = 2usize;
    let data_start = (reserved + num_fats * sectors_per_fat) * SECTOR;
    let total_clusters = 64usize;
    let mut img = vec![0u8; data_start + total_clusters * CLUSTER];

    // BPB
    img[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    img[13] = (CLUSTER / SECTOR) as u8;
    img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    img[16] = num_fats as u8;
    img[36..40].copy_from_slice(&(sectors_per_fat as u32).to_le_bytes());
    img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
    img[510] = 0x55;
    img[511] = 0xAA;

    // FAT table at reserved * SECTOR:
    // Cluster 2 (root) = EOC, Cluster 5 = free (Good), Cluster 8 = allocated EOC (Overwritten)
    let fat_off = reserved * SECTOR;
    img[fat_off + 2 * 4..fat_off + 3 * 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    img[fat_off + 8 * 4..fat_off + 9 * 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    // Write payload for deleted file at cluster 5
    let payload = b"FAT32 deleted LFN recovery verification payload!";
    let c5_off = data_start + (5 - 2) * CLUSTER;
    img[c5_off..c5_off + payload.len()].copy_from_slice(payload);

    // Root directory at cluster 2:
    // Slot 0: Stale orphaned deleted LFN slot with DIFFERENT checksum (0x99) -> must NOT bleed!
    // Slot 1-2: Deleted LFN slots for "Annual Report 2026.pdf" (checksum of ANNUAL~1PDF)
    // Slot 3: Deleted 8.3 entry for "ANNUAL~1PDF" at cluster 5
    // Slot 4: Deleted 8.3 entry "GONE    TXT" at cluster 8 (allocated -> Overwritten)
    let short_annual = *b"ANNUAL~1PDF";
    let csum = short_name_checksum(&short_annual);
    let long_utf16: Vec<u16> = "Annual Report 2026.pdf".encode_utf16().collect();

    let slot0 = build_lfn_slot(0xE5, 0x99, &"STALE_BLEED_".encode_utf16().collect::<Vec<_>>());
    let slot1 = build_lfn_slot(0xE5, csum, &long_utf16[13..]);
    let slot2 = build_lfn_slot(0xE5, csum, &long_utf16[0..13]);
    let slot3 = build_short_entry(&short_annual, true, 0x20, 5, payload.len() as u32);
    let slot4 = build_short_entry(b"GONE    TXT", true, 0x20, 8, 128);

    let root_off = data_start;
    for (idx, s) in [slot0, slot1, slot2, slot3, slot4].iter().enumerate() {
        img[root_off + idx * 32..root_off + (idx + 1) * 32].copy_from_slice(s);
    }

    let img_path = common::write_disk_image(&dir, "fat32.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let output = scan_fat32(reader.clone(), Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();

    assert_eq!(output.entries.len(), 2);
    let pdf = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "Annual Report 2026.pdf")
        .expect("reconstructed LFN without stale bleed");
    assert_eq!(pdf.health(), RecoveryHealth::Good);
    match &pdf.data_location {
        FileDataLocation::ByteRuns(runs) => {
            let mut out = vec![0u8; payload.len()];
            reader.read_exact_at(runs[0].disk_offset.unwrap(), &mut out).unwrap();
            assert_eq!(&out, payload);
        }
        other => panic!("expected ByteRuns, got {other:?}"),
    }

    let gone = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "_ONE.TXT")
        .expect("8.3 fallback name");
    assert_eq!(gone.health(), RecoveryHealth::Overwritten);

    let _ = std::fs::remove_dir_all(&dir);
}
