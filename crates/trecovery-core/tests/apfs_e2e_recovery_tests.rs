//! Phase 5 TDD E2E tests:
//! - `ScanSession::query` unified Live/Deleted filtering + scoped `CategoryStats`
//! - `validate_destination_with_disk_resolver` physical-disk guard (including >8 extents, fail-closed,
//!   and `AlignedReader` + `SubRangeVolumeReader` `physical_disk_number()` propagation)
//! - Full-disk 4Kn GPT + APFS synthetic image -> GPT parse -> SubRange -> Quick Scan -> Recovery SHA-256 E2E.

mod common;

use common::apfs_fixture::*;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::{RecoveryError, Result};
use trecovery_core::fs::apfs::{APFS_ROOT_DIR_OID, S_IFDIR, S_IFREG};
use trecovery_core::index::{
    EntryStatusFilter, FilterCriteria, ScanSession, SelectionSpec, SortSpec,
};
use trecovery_core::io::gpt::{
    crc32_ieee, encode_mixed_endian_guid, parse_gpt_partitions, APFS_PARTITION_TYPE_GUID,
};
use trecovery_core::io::{AlignedReader, ImageVolumeReader, SubRangeVolumeReader, VolumeReader};
use trecovery_core::recovery::{recover_entries, validate_destination_with_disk_resolver};
use trecovery_core::scanner::{run_scan_with_options, ScanMode, ScanOptions};

struct MockPhysicalDisk {
    data: Vec<u8>,
    disk_num: u32,
}

impl VolumeReader for MockPhysicalDisk {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let take = buf.len().min(self.data.len() - offset as usize);
        buf[..take].copy_from_slice(&self.data[offset as usize..offset as usize + take]);
        Ok(take)
    }
    fn sector_size(&self) -> u32 {
        4096
    }
    fn volume_size(&self) -> u64 {
        self.data.len() as u64
    }
    fn volume_guid(&self) -> Option<&str> {
        None
    }
    fn physical_disk_number(&self) -> Option<u32> {
        Some(self.disk_num)
    }
}

#[test]
fn physical_disk_guard_blocks_same_disk_past_8_extents_and_fails_closed() {
    let dir = common::unique_temp_dir("phys_guard");
    std::fs::create_dir_all(&dir).unwrap();

    // Verify physical_disk_number survives BOTH AlignedReader and SubRangeVolumeReader!
    let mock = MockPhysicalDisk {
        data: vec![0u8; 64 * 1024],
        disk_num: 9,
    };
    let aligned: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(mock));
    let sub: Arc<dyn VolumeReader> =
        Arc::new(SubRangeVolumeReader::new(aligned, 4096, 32 * 1024, None).unwrap());
    assert_eq!(sub.physical_disk_number(), Some(9));

    // Destination spans 12 physical disks [0..11], with matching disk #9 at index 9 (past old .min(8)!)
    let res_same = validate_destination_with_disk_resolver(
        sub.volume_guid(),
        sub.physical_disk_number(),
        &dir,
        1024,
        1024,
        Some("file.bin"),
        |_| Ok((0..12).collect()),
    );
    assert!(
        matches!(res_same, Err(RecoveryError::SameVolumeDestination)),
        "must block destination sharing physical disk #9 out of 12 extents"
    );

    // Resolver error -> fail-closed DestinationGuardFailed!
    let res_err = validate_destination_with_disk_resolver(
        sub.volume_guid(),
        sub.physical_disk_number(),
        &dir,
        1024,
        1024,
        Some("file.bin"),
        |_| Err(RecoveryError::DestinationGuardFailed("simulated IOCTL error".into())),
    );
    assert!(matches!(res_err, Err(RecoveryError::DestinationGuardFailed(_))));

    // Resolver returns empty vec -> fail-closed!
    let res_empty = validate_destination_with_disk_resolver(
        sub.volume_guid(),
        sub.physical_disk_number(),
        &dir,
        1024,
        1024,
        Some("file.bin"),
        |_| Ok(Vec::new()),
    );
    assert!(matches!(res_empty, Err(RecoveryError::DestinationGuardFailed(_))));

    // Different physical disks [0, 1] -> allowed!
    let res_ok = validate_destination_with_disk_resolver(
        sub.volume_guid(),
        sub.physical_disk_number(),
        &dir,
        1024,
        1024,
        Some("file.bin"),
        |_| Ok(vec![0, 1]),
    );
    assert!(res_ok.unwrap().allowed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_4kn_gpt_apfs_e2e_scan_filter_and_recovery_verifies_sha256_and_sanitization() {
    let dir = common::unique_temp_dir("apfs_gpt_e2e");
    let out_dir = dir.join("recovered");

    // 1. Build a 64-block APFS container with 1 live doc + 1 checkpoint-deleted image (with ':' in macOS name!)
    let apfs_blocks = 64u64;
    let mut apfs_img = vec![0u8; apfs_blocks as usize * APFS_BS];
    let cuuid = [0x77u8; 16];
    let vuuid = [0x88u8; 16];

    let live_doc_bytes = b"Hello from macOS APFS external drive! (Live file)".to_vec();
    let deleted_jpg_bytes = b"\xFF\xD8\xFF\xE0FAKE_RECOVERED_APFS_JPEG_PAYLOAD_1234567890\xFF\xD9".to_vec();

    apfs_img[40 * APFS_BS..40 * APFS_BS + live_doc_bytes.len()].copy_from_slice(&live_doc_bytes);
    apfs_img[41 * APFS_BS..41 * APFS_BS + deleted_jpg_bytes.len()]
        .copy_from_slice(&deleted_jpg_bytes);

    put_block(&mut apfs_img, 0, &make_nxsb(1, cuuid, apfs_blocks, 2, 2, 10, &[1001]));
    put_block(&mut apfs_img, 2, &make_nxsb(2, cuuid, apfs_blocks, 2, 2, 10, &[1001]));
    put_block(&mut apfs_img, 3, &make_nxsb(3, cuuid, apfs_blocks, 2, 2, 12, &[1001]));

    put_block(&mut apfs_img, 10, &make_omap_phys(10, 2, 11));
    put_block(&mut apfs_img, 11, &make_omap_leaf(11, 2, &[(1001, 2, 0, 20)]));
    put_block(&mut apfs_img, 12, &make_omap_phys(12, 3, 13));
    put_block(&mut apfs_img, 13, &make_omap_leaf(13, 3, &[(1001, 3, 0, 21)]));

    put_block(&mut apfs_img, 20, &make_apsb(1001, 2, vuuid, "MacExt", 22, 500, true, true));
    put_block(&mut apfs_img, 22, &make_omap_phys(22, 2, 23));
    put_block(&mut apfs_img, 23, &make_omap_leaf(23, 2, &[(500, 2, 0, 30)]));

    put_block(&mut apfs_img, 21, &make_apsb(1001, 3, vuuid, "MacExt", 24, 500, true, true));
    put_block(&mut apfs_img, 24, &make_omap_phys(24, 3, 25));
    put_block(&mut apfs_img, 25, &make_omap_leaf(25, 3, &[(500, 3, 0, 31)]));

    // xid=2: live note.txt + deleted "Trip:2026.jpg" inside "Vacations"
    let mut x2 = vec![
        make_inode_kv(10, APFS_ROOT_DIR_OID, 10, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 10, b"Vacations", true),
        make_inode_kv(20, APFS_ROOT_DIR_OID, 20, S_IFREG, Some(live_doc_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 20, b"note.txt", true),
        make_extent_kv(20, 0, APFS_BS as u64, 40, 0),
        make_inode_kv(21, 10, 21, S_IFREG, Some(deleted_jpg_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(10, 21, b"Trip:2026.jpg", true),
        make_extent_kv(21, 0, APFS_BS as u64, 41, 0),
    ];
    x2.sort_by(|a, b| a.0.cmp(&b.0));
    put_block(&mut apfs_img, 30, &make_fs_btree_node(500, 2, true, true, 0, &x2));

    // xid=3: note.txt remains live; Trip:2026.jpg deleted
    let mut x3 = vec![
        make_inode_kv(10, APFS_ROOT_DIR_OID, 10, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 10, b"Vacations", true),
        make_inode_kv(20, APFS_ROOT_DIR_OID, 20, S_IFREG, Some(live_doc_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 20, b"note.txt", true),
        make_extent_kv(20, 0, APFS_BS as u64, 40, 0),
    ];
    x3.sort_by(|a, b| a.0.cmp(&b.0));
    put_block(&mut apfs_img, 31, &make_fs_btree_node(500, 3, true, true, 0, &x3));

    // 2. Embed the APFS container at LBA 40 inside a 4Kn GPT disk image (total 160 4K sectors)
    let ss = 4096usize;
    let total_sectors = 160u64;
    let mut disk = vec![0u8; total_sectors as usize * ss];
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let entry_off = 2 * ss;
    let arr_len = 128 * 128;
    let e0 = &mut disk[entry_off..entry_off + 128];
    e0[0..16].copy_from_slice(&encode_mixed_endian_guid(APFS_PARTITION_TYPE_GUID).unwrap());
    e0[16..32].copy_from_slice(&encode_mixed_endian_guid("12345678-1234-1234-1234-1234567890ab").unwrap());
    e0[32..40].copy_from_slice(&40u64.to_le_bytes());
    e0[40..48].copy_from_slice(&(40 + apfs_blocks - 1).to_le_bytes());
    let arr_crc = crc32_ieee(&disk[entry_off..entry_off + arr_len]);

    let hdr = &mut disk[ss..ss + 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    hdr[32..40].copy_from_slice(&(total_sectors - 1).to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&(total_sectors - 34).to_le_bytes());
    hdr[56..72].copy_from_slice(&encode_mixed_endian_guid("abcdef01-2345-6789-abcd-ef0123456789").unwrap());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(hdr);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

    disk[40 * ss..40 * ss + apfs_img.len()].copy_from_slice(&apfs_img);

    let img_path = common::write_disk_image(&dir, "gpt_4kn_apfs.img", &disk);
    let aligned_disk: Arc<dyn VolumeReader> =
        Arc::new(AlignedReader::new(ImageVolumeReader::open(&img_path, 4096).unwrap()));

    // 3. Parse GPT -> SubRangeVolumeReader -> Scan
    let gpt = parse_gpt_partitions(aligned_disk.as_ref()).unwrap();
    let part = gpt.partitions.iter().find(|p| p.is_apfs()).unwrap();
    let sub: Arc<dyn VolumeReader> =
        Arc::new(SubRangeVolumeReader::new(aligned_disk, part.start_byte, part.byte_len, None).unwrap());

    let output = run_scan_with_options(
        ScanMode::QuickScan,
        Arc::clone(&sub),
        ScanOptions {
            apfs_volume_index: Some(0),
        },
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .unwrap();
    let session = ScanSession::from_output(output);

    // 4. Verify unified Live/Deleted filtering & scoped CategoryStats
    let all_page = session.query(&FilterCriteria::default(), SortSpec::default(), 0, 50);
    assert_eq!(all_page.total_matched, 2);
    assert_eq!(all_page.live_count, 1);
    assert_eq!(all_page.deleted_count, 1);
    assert_eq!(all_page.category_counts.documents, 1);
    assert_eq!(all_page.category_counts.images, 1);

    let live_page = session.query(
        &FilterCriteria {
            entry_status: EntryStatusFilter::LiveOnly,
            ..Default::default()
        },
        SortSpec::default(),
        0,
        50,
    );
    assert_eq!(live_page.total_matched, 1);
    assert_eq!(live_page.items[0].name, "note.txt");
    assert!(!live_page.items[0].is_deleted);
    assert_eq!(live_page.category_counts.documents, 1);
    assert_eq!(live_page.category_counts.images, 0, "category_counts must scope to LiveOnly");

    let del_page = session.query(
        &FilterCriteria {
            entry_status: EntryStatusFilter::DeletedOnly,
            ..Default::default()
        },
        SortSpec::default(),
        0,
        50,
    );
    assert_eq!(del_page.total_matched, 1);
    assert_eq!(del_page.items[0].name, "Trip:2026.jpg");
    assert!(del_page.items[0].is_deleted);
    assert_eq!(del_page.category_counts.images, 1);
    assert_eq!(del_page.category_counts.documents, 0, "category_counts must scope to DeletedOnly");

    // 5. Full Safe Recovery -> verify SHA-256 and Windows sanitization of ':' -> '_'
    let report = recover_entries(
        &session,
        sub.as_ref(),
        &SelectionSpec::Filtered {
            filter: FilterCriteria::default(),
            excluded_ids: Vec::new(),
        },
        &out_dir,
        true,
        &AtomicBool::new(false),
        &|_| {},
    )
    .unwrap();
    assert_eq!(report.succeeded, 2);
    assert!(report.failed.is_empty());

    let rec_doc = std::fs::read(out_dir.join("note.txt")).unwrap();
    let rec_jpg = std::fs::read(out_dir.join("Vacations").join("Trip_2026.jpg")).unwrap();
    assert_eq!(common::sha256_hex(&rec_doc), common::sha256_hex(&live_doc_bytes));
    assert_eq!(common::sha256_hex(&rec_jpg), common::sha256_hex(&deleted_jpg_bytes));

    let _ = std::fs::remove_dir_all(&dir);
}
