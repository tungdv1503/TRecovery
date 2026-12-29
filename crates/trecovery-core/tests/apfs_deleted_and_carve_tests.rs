//! Phase 4 TDD tests: APFS CoW historical checkpoint deleted recovery (inode deduplication for
//! renamed live files, corrupt checkpoint tolerance, Good/Overwritten live-interval scoring),
//! DeepCarveEngine live-APFS skipping + mixed-container FileVault rejection + 4Kn AlignedBuffer fast path.

mod common;

use common::apfs_fixture::*;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::{RecoveryError, Result};
use trecovery_core::fs::apfs::{APFS_ROOT_DIR_OID, S_IFDIR, S_IFREG};
use trecovery_core::fs::types::RecoveryHealth;
use trecovery_core::io::{AlignedReader, ImageVolumeReader, VolumeReader};
use trecovery_core::recovery::read_entry_bounded;
use trecovery_core::scanner::{run_scan_with_options, ScanMode, ScanOptions};

fn build_minimal_png(tag: &[u8]) -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    // IHDR (len=13)
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    png.extend_from_slice(&[0, 0, 0, 0]);
    // tEXt chunk carrying payload tag
    png.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    png.extend_from_slice(b"tEXt");
    png.extend_from_slice(tag);
    png.extend_from_slice(&[0, 0, 0, 0]);
    // IEND (len=0)
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    png
}

fn build_minimal_pdf(body: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    pdf.extend_from_slice(body);
    pdf.extend_from_slice(b"\n%%EOF\n");
    pdf
}

#[test]
fn apfs_cow_checkpoint_recovers_deleted_skips_renamed_live_and_scores_overwritten() {
    let dir = common::unique_temp_dir("apfs_cow_del");
    let total_blocks = 80u64;
    let mut img = vec![0u8; total_blocks as usize * APFS_BS];
    let cuuid = [0xCCu8; 16];
    let vuuid = [0xD0u8; 16];

    // Live file payloads & deleted file payloads
    let keep_bytes = b"kept-live-file-data".to_vec();
    let renamed_bytes = b"renamed-live-file-data".to_vec();
    let del_intact_png = build_minimal_png(b"DELETED_INTACT_PNG_FROM_XID2");
    let new_live_bytes = b"NEW_LIVE_DATA_OVERWROTE_BLOCK_51".to_vec();
    let unalloc_carved_pdf = build_minimal_pdf(b"UNALLOCATED_ORPHAN_PDF_FOR_DEEP_CARVE");

    img[40 * APFS_BS..40 * APFS_BS + keep_bytes.len()].copy_from_slice(&keep_bytes);
    img[41 * APFS_BS..41 * APFS_BS + renamed_bytes.len()].copy_from_slice(&renamed_bytes);
    img[50 * APFS_BS..50 * APFS_BS + del_intact_png.len()].copy_from_slice(&del_intact_png);
    img[51 * APFS_BS..51 * APFS_BS + new_live_bytes.len()].copy_from_slice(&new_live_bytes);
    // Block 60: unallocated orphan PDF (not referenced in any checkpoint!) for Deep Scan test
    img[60 * APFS_BS..60 * APFS_BS + unalloc_carved_pdf.len()].copy_from_slice(&unalloc_carved_pdf);

    // Checkpoint Ring at blocks 2..5:
    //   Block 2: corrupt xid=1 NXSB -> must be ignored cleanly
    //   Block 3: historical xid=2 NXSB (omap=10, fs_oid=1001 -> APSB at paddr 20 -> root paddr 30)
    //   Block 4: latest xid=3 NXSB (omap=12, fs_oid=1001 -> APSB at paddr 21 -> root paddr 31)
    let mut bad_xid1 = make_nxsb(1, cuuid, total_blocks, 2, 3, 10, &[1001]);
    bad_xid1[500] ^= 0xFF;
    put_block(&mut img, 0, &make_nxsb(1, cuuid, total_blocks, 2, 3, 10, &[1001]));
    put_block(&mut img, 2, &bad_xid1);
    put_block(&mut img, 3, &make_nxsb(2, cuuid, total_blocks, 2, 3, 10, &[1001]));
    put_block(&mut img, 4, &make_nxsb(3, cuuid, total_blocks, 2, 3, 12, &[1001]));

    // Container OMAPs
    put_block(&mut img, 10, &make_omap_phys(10, 2, 11));
    put_block(&mut img, 11, &make_omap_leaf(11, 2, &[(1001, 2, 0, 20)]));
    put_block(&mut img, 12, &make_omap_phys(12, 3, 13));
    put_block(&mut img, 13, &make_omap_leaf(13, 3, &[(1001, 3, 0, 21)]));

    // Volume APSBs & OMAPs
    put_block(&mut img, 20, &make_apsb(1001, 2, vuuid, "MacData", 22, 500, true, true));
    put_block(&mut img, 22, &make_omap_phys(22, 2, 23));
    put_block(&mut img, 23, &make_omap_leaf(23, 2, &[(500, 2, 0, 30)]));

    put_block(&mut img, 21, &make_apsb(1001, 3, vuuid, "MacData", 24, 500, true, true));
    put_block(&mut img, 24, &make_omap_phys(24, 3, 25));
    put_block(&mut img, 25, &make_omap_leaf(25, 3, &[(500, 3, 0, 31)]));

    // Historical xid=2 FS Root (block 30):
    //   Dir 100 = "Work"
    //   Inode 10 = keep.txt (blk 40)
    //   Inode 11 = renamed_old.txt (blk 41)
    //   Inode 12 = deleted_intact.png (blk 50, inside Dir 100!)
    //   Inode 13 = deleted_reused.pdf (blk 51, later overwritten by inode 14!)
    let mut xid2_entries = vec![
        make_inode_kv(100, APFS_ROOT_DIR_OID, 100, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 100, b"Work", true),
        make_inode_kv(10, APFS_ROOT_DIR_OID, 10, S_IFREG, Some(keep_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 10, b"keep.txt", true),
        make_extent_kv(10, 0, APFS_BS as u64, 40, 0),
        make_inode_kv(11, APFS_ROOT_DIR_OID, 11, S_IFREG, Some(renamed_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 11, b"renamed_old.txt", true),
        make_extent_kv(11, 0, APFS_BS as u64, 41, 0),
        make_inode_kv(12, 100, 12, S_IFREG, Some(del_intact_png.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(100, 12, b"deleted_intact.png", true),
        make_extent_kv(12, 0, APFS_BS as u64, 50, 0),
        make_inode_kv(13, APFS_ROOT_DIR_OID, 13, S_IFREG, Some(512), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 13, b"deleted_reused.pdf", true),
        make_extent_kv(13, 0, APFS_BS as u64, 51, 0),
    ];
    xid2_entries.sort_by(|a, b| a.0.cmp(&b.0));
    put_block(&mut img, 30, &make_fs_btree_node(500, 2, true, true, 0, &xid2_entries));

    // Latest xid=3 FS Root (block 31):
    //   Dir 100 = "Work"
    //   Inode 10 = keep.txt (blk 40)
    //   Inode 11 = renamed_new.txt (blk 41 — same inode 11 renamed!)
    //   Inode 14 = new_live.bin (blk 51 — overwrote deleted_reused.pdf!)
    let mut xid3_entries = vec![
        make_inode_kv(100, APFS_ROOT_DIR_OID, 100, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 100, b"Work", true),
        make_inode_kv(10, APFS_ROOT_DIR_OID, 10, S_IFREG, Some(keep_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 10, b"keep.txt", true),
        make_extent_kv(10, 0, APFS_BS as u64, 40, 0),
        make_inode_kv(11, APFS_ROOT_DIR_OID, 11, S_IFREG, Some(renamed_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 11, b"renamed_new.txt", true),
        make_extent_kv(11, 0, APFS_BS as u64, 41, 0),
        make_inode_kv(14, APFS_ROOT_DIR_OID, 14, S_IFREG, Some(new_live_bytes.len() as u64), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 14, b"new_live.bin", true),
        make_extent_kv(14, 0, APFS_BS as u64, 51, 0),
    ];
    xid3_entries.sort_by(|a, b| a.0.cmp(&b.0));
    put_block(&mut img, 31, &make_fs_btree_node(500, 3, true, true, 0, &xid3_entries));

    let path = common::write_disk_image(&dir, "apfs_cow.img", &img);
    let reader: Arc<dyn VolumeReader> =
        Arc::new(AlignedReader::new(ImageVolumeReader::open(&path, 4096).unwrap()));

    // 1. Quick Scan: live + historical CoW deleted
    let out = run_scan_with_options(
        ScanMode::QuickScan,
        Arc::clone(&reader),
        ScanOptions {
            apfs_volume_index: Some(0),
        },
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .unwrap();

    // Must NEVER emit renamed_old.txt (same inode 11 is live!)
    assert!(
        out.entries.iter().all(|e| e.name.as_ref() != "renamed_old.txt"),
        "renamed live file must NOT appear as deleted"
    );

    let live_count = out.entries.iter().filter(|e| !e.is_deleted).count();
    let del_count = out.entries.iter().filter(|e| e.is_deleted).count();
    assert_eq!(live_count, 3);
    assert_eq!(del_count, 2);

    let del_png = out
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "deleted_intact.png")
        .unwrap();
    assert!(del_png.is_deleted);
    assert_eq!(out.dir_table.get(del_png.parent_dir_idx), "Work");
    assert_eq!(del_png.health(), RecoveryHealth::Good);
    let png_data = read_entry_bounded(del_png, reader.as_ref(), 64 * 1024).unwrap();
    assert_eq!(png_data, del_intact_png);

    let del_pdf = out
        .entries
        .iter()
        .find(|e| e.name.as_ref() == "deleted_reused.pdf")
        .unwrap();
    assert!(del_pdf.is_deleted);
    assert_eq!(del_pdf.health(), RecoveryHealth::Overwritten);

    // 2. Deep Scan on unencrypted APFS: carves unallocated PNG (blk 50) & orphan PDF (blk 60),
    //    while skipping live blocks (40, 41, 51)!
    let deep = run_scan_with_options(
        ScanMode::DeepCarve,
        Arc::clone(&reader),
        ScanOptions {
            apfs_volume_index: Some(0),
        },
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .unwrap();
    assert_eq!(deep.entries.len(), 2, "must carve deleted PNG (blk 50) and orphan PDF (blk 60)");
    let carved_exts: Vec<&str> = deep
        .entries
        .iter()
        .map(|e| e.name.rsplit_once('.').unwrap().1)
        .collect();
    assert_eq!(carved_exts, vec!["png", "pdf"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deep_carve_rejects_mixed_encrypted_apfs_container_and_preserves_4kn_alignment() {
    // 1. Mixed APFS container: Vol 0 (Preboot, unencrypted) + Vol 1 (Data, FileVault encrypted)
    let total_blocks = 32u64;
    let mut mixed = vec![0u8; total_blocks as usize * APFS_BS];
    let cuuid = [0xEEu8; 16];
    put_block(&mut mixed, 0, &make_nxsb(1, cuuid, total_blocks, 2, 1, 10, &[1001, 1002]));
    put_block(&mut mixed, 2, &make_nxsb(2, cuuid, total_blocks, 2, 1, 10, &[1001, 1002]));
    put_block(&mut mixed, 10, &make_omap_phys(10, 2, 11));
    put_block(&mut mixed, 11, &make_omap_leaf(11, 2, &[(1001, 2, 0, 20), (1002, 2, 0, 21)]));
    put_block(&mut mixed, 20, &make_apsb(1001, 2, [1; 16], "Preboot", 22, 500, true, true));
    put_block(&mut mixed, 21, &make_apsb(1002, 2, [2; 16], "Data", 23, 600, false, true));

    let dir = common::unique_temp_dir("apfs_mixed_enc");
    let p = common::write_disk_image(&dir, "mixed.img", &mixed);
    let reader: Arc<dyn VolumeReader> =
        Arc::new(AlignedReader::new(ImageVolumeReader::open(&p, 4096).unwrap()));

    let res = run_scan_with_options(
        ScanMode::DeepCarve,
        reader,
        ScanOptions {
            apfs_volume_index: Some(0),
        },
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    );
    assert!(
        matches!(res, Err(RecoveryError::ApfsEncrypted)),
        "DeepCarve MUST reject mixed encrypted APFS container even when targeting unencrypted vol 0"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Verify 4Kn outer-loop alignment holds even after carving a non-4K-multiple PNG!
    struct Strict4KnReader {
        data: Vec<u8>,
    }
    impl VolumeReader for Strict4KnReader {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            assert_eq!(offset % 4096, 0, "outer read offset {offset} not 4Kn-aligned!");
            assert_eq!(buf.len() % 4096, 0, "outer read len {} not 4Kn-aligned!", buf.len());
            if offset >= self.data.len() as u64 {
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
            None
        }
    }

    // 8 MB raw 4Kn volume with a small PNG at offset 4096 (forces skip_until=4608, non-4K!)
    // and a PDF at offset 5 MB (in the 2nd 4 MB chunk -> verifies outer chunk read stays 4Kn aligned!).
    let mut raw4k = vec![0u8; 8 * 1024 * 1024];
    let png = build_minimal_png(b"FOUR_KN_PNG");
    let pdf = build_minimal_pdf(b"FOUR_KN_SECOND_CHUNK_PDF");
    raw4k[4096..4096 + png.len()].copy_from_slice(&png);
    raw4k[5 * 1024 * 1024..5 * 1024 * 1024 + pdf.len()].copy_from_slice(&pdf);

    let r4k: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(Strict4KnReader { data: raw4k }));
    let carved = run_scan_with_options(
        ScanMode::DeepCarve,
        r4k,
        ScanOptions::default(),
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .unwrap();
    assert_eq!(carved.entries.len(), 2);

    // 3. Regression test: 4Kn volume with non-512B-multiple tail (9000 bytes) MUST terminate cleanly!
    struct Tail4KnReader(Vec<u8>);
    impl VolumeReader for Tail4KnReader {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            if offset >= self.0.len() as u64 {
                return Ok(0);
            }
            let take = buf.len().min(self.0.len() - offset as usize);
            buf[..take].copy_from_slice(&self.0[offset as usize..offset as usize + take]);
            Ok(take)
        }
        fn sector_size(&self) -> u32 {
            4096
        }
        fn volume_size(&self) -> u64 {
            self.0.len() as u64
        }
        fn volume_guid(&self) -> Option<&str> {
            None
        }
        fn physical_disk_number(&self) -> Option<u32> {
            None
        }
    }
    let tail_reader: Arc<dyn VolumeReader> = Arc::new(Tail4KnReader(vec![0u8; 9000]));
    let tail_out = run_scan_with_options(
        ScanMode::DeepCarve,
        tail_reader,
        ScanOptions::default(),
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .unwrap();
    assert_eq!(tail_out.entries.len(), 0);
}
