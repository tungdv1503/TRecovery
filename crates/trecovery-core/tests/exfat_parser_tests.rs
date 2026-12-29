mod common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::fs::exfat::boot_sector::ExFatBootSector;
use trecovery_core::fs::exfat::scan_exfat;
use trecovery_core::fs::types::{FileDataLocation, RecoveryHealth};
use trecovery_core::io::{ImageVolumeReader, VolumeReader};

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;

fn exfat_entry_set(
    deleted: bool,
    is_dir: bool,
    no_fat_chain: bool,
    first_cluster: u32,
    size: u64,
    name: &str,
) -> Vec<[u8; 32]> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let name_slots = utf16.len().div_ceil(15);
    let sec_count = (1 + name_slots) as u8;
    let mut out = Vec::with_capacity(1 + sec_count as usize);

    let mut file_e = [0u8; 32];
    file_e[0] = if deleted { 0x05 } else { 0x85 };
    file_e[1] = sec_count;
    let attrs: u16 = if is_dir { 0x0010 } else { 0x0020 };
    file_e[4..6].copy_from_slice(&attrs.to_le_bytes());
    out.push(file_e);

    let mut stream_e = [0u8; 32];
    stream_e[0] = if deleted { 0x40 } else { 0xC0 };
    stream_e[1] = if no_fat_chain { 0x03 } else { 0x01 };
    stream_e[3] = utf16.len() as u8;
    stream_e[8..16].copy_from_slice(&size.to_le_bytes());
    stream_e[20..24].copy_from_slice(&first_cluster.to_le_bytes());
    stream_e[24..32].copy_from_slice(&size.to_le_bytes());
    out.push(stream_e);

    for chunk in utf16.chunks(15) {
        let mut ne = [0u8; 32];
        ne[0] = if deleted { 0x41 } else { 0xC1 };
        for (i, ch) in chunk.iter().enumerate() {
            ne[2 + i * 2..2 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        out.push(ne);
    }
    out
}

#[test]
fn exfat_traverses_nofatchain_zero_live_dir_recovers_contiguous_and_caps_fragmented() {
    let dir = common::unique_temp_dir("exfat");
    let fat_off_sectors = 24u32;
    let fat_len_sectors = 8u32;
    let heap_off_sectors = 32u32;
    let cluster_count = 64u32;
    let heap_off = heap_off_sectors as usize * SECTOR;
    let mut img = vec![0u8; heap_off + cluster_count as usize * CLUSTER];

    // Boot sector
    img[3..11].copy_from_slice(b"EXFAT   ");
    img[80..84].copy_from_slice(&fat_off_sectors.to_le_bytes());
    img[84..88].copy_from_slice(&fat_len_sectors.to_le_bytes());
    img[88..92].copy_from_slice(&heap_off_sectors.to_le_bytes());
    img[92..96].copy_from_slice(&cluster_count.to_le_bytes());
    img[96..100].copy_from_slice(&3u32.to_le_bytes()); // root_dir = cluster 3
    img[108] = 9; // 512 bytes/sector
    img[109] = 3; // 8 sectors/cluster = 4096 bytes/cluster
    img[510] = 0x55;
    img[511] = 0xAA;

    // FAT table: root dir (cluster 3) -> EOC; live folder "Docs" spans cluster 4 -> cluster 6 -> EOC!
    let fat_off = fat_off_sectors as usize * SECTOR;
    img[fat_off + 3 * 4..fat_off + 4 * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    img[fat_off + 4 * 4..fat_off + 5 * 4].copy_from_slice(&6u32.to_le_bytes());
    img[fat_off + 6 * 4..fat_off + 7 * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Allocation Bitmap at cluster 2 (8 bytes): mark clusters 2, 3, 4, 6 allocated; leave 10, 12, 13 free.
    let bm_off = heap_off; // cluster 2
    for c in [2u32, 3, 4, 6] {
        let bit = (c - 2) as usize;
        img[bm_off + bit / 8] |= 1 << (bit % 8);
    }

    // Root directory (cluster 3): Allocation Bitmap entry (0x81) + live multi-cluster folder "Docs" (NoFatChain=0)
    let root_off = heap_off + (3 - 2) * CLUSTER;
    let mut alloc_e = [0u8; 32];
    alloc_e[0] = 0x81;
    alloc_e[20..24].copy_from_slice(&2u32.to_le_bytes());
    alloc_e[24..32].copy_from_slice(&8u64.to_le_bytes());
    img[root_off..root_off + 32].copy_from_slice(&alloc_e);

    let docs_set = exfat_entry_set(false, true, false, 4, (2 * CLUSTER) as u64, "Docs");
    for (idx, e) in docs_set.iter().enumerate() {
        img[root_off + (1 + idx) * 32..root_off + (2 + idx) * 32].copy_from_slice(e);
    }

    // Cluster 4 (first cluster of "Docs"): put dummy live file so cluster 4 is non-empty (doesn't end at 0x00)
    let c4_off = heap_off + (4 - 2) * CLUSTER;
    let live_set = exfat_entry_set(false, false, true, 2, 10, "readme.txt");
    for (idx, e) in live_set.iter().enumerate() {
        img[c4_off + idx * 32..c4_off + (idx + 1) * 32].copy_from_slice(e);
    }
    // Fill rest of cluster 4 with benign unused type 0x01 so scanner continues into cluster 6 via FAT chain!
    for slot in (live_set.len())..(CLUSTER / 32) {
        img[c4_off + slot * 32] = 0x01;
    }

    // Cluster 6 (second cluster of "Docs", reachable ONLY via exFAT FAT chain!):
    // 1) Deleted contiguous file "Tiếng Việt.txt" (NoFatChain=1) at cluster 10 -> Good
    // 2) Deleted fragmented multi-cluster file "movie.mp4" (NoFatChain=0, FAT cleared) at cluster 12 -> Partial!
    let payload = "Dữ liệu exFAT tiếng Việt chuẩn xác!".as_bytes();
    let c10_off = heap_off + (10 - 2) * CLUSTER;
    img[c10_off..c10_off + payload.len()].copy_from_slice(payload);

    let c6_off = heap_off + (6 - 2) * CLUSTER;
    let mut cursor = 0usize;
    for e in exfat_entry_set(true, false, true, 10, payload.len() as u64, "Tiếng Việt.txt") {
        img[c6_off + cursor * 32..c6_off + (cursor + 1) * 32].copy_from_slice(&e);
        cursor += 1;
    }
    for e in exfat_entry_set(true, false, false, 12, (2 * CLUSTER) as u64, "movie.mp4") {
        img[c6_off + cursor * 32..c6_off + (cursor + 1) * 32].copy_from_slice(&e);
        cursor += 1;
    }

    let img_path = common::write_disk_image(&dir, "exfat.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());
    let output = scan_exfat(reader.clone(), Arc::new(AtomicBool::new(false)), &|_| {}).unwrap();

    assert_eq!(output.entries.len(), 2);

    let vn = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "Tiếng Việt.txt")
        .expect("found deleted file in second cluster of NoFatChain=0 live folder");
    assert_eq!(output.dir_table.get(vn.parent_dir_idx), "Docs");
    assert_eq!(vn.health(), RecoveryHealth::Good);
    match &vn.data_location {
        FileDataLocation::ByteRuns(runs) => {
            let mut out = vec![0u8; payload.len()];
            reader.read_exact_at(runs[0].disk_offset.unwrap(), &mut out).unwrap();
            assert_eq!(&out, payload);
        }
        other => panic!("expected ByteRuns, got {other:?}"),
    }

    let movie = output
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "movie.mp4")
        .expect("movie.mp4 found");
    assert_eq!(movie.health(), RecoveryHealth::Partial);
    assert!(movie.health_note.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exfat_rejects_invalid_shift_overflow() {
    let mut bad = [0u8; 512];
    bad[3..11].copy_from_slice(b"EXFAT   ");
    bad[108] = 64; // would panic without shift validation!
    bad[109] = 10;
    bad[510] = 0x55;
    bad[511] = 0xAA;
    assert!(ExFatBootSector::parse(&bad, 1024 * 1024).is_err());
}
