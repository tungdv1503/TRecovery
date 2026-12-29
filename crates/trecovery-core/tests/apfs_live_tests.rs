//! Phase 3 TDD tests: APFS multi-volume container enumeration (`APSB`), FileVault encryption detection,
//! `j_drec_hashed_key_t` & `j_drec_key_t`, 8-byte aligned `INO_EXT_TYPE_DSTREAM`, cloned `private_id`,
//! interior + trailing sparse holes, `INODE_IS_COMPRESSED` / `com.apple.decmpfs`, encrypted extent
//! `crypto_id`, `S_IFLNK` filtering, NUL/backslash filename sanitization, out-of-bounds extent safety,
//! and live-file TRIM probe exemption.

mod common;

use common::apfs_fixture::*;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use trecovery_core::error::RecoveryError;
use trecovery_core::fs::apfs::{list_container_volumes, APFS_ROOT_DIR_OID, S_IFDIR, S_IFREG};
use trecovery_core::fs::types::RecoveryHealth;
use trecovery_core::io::{AlignedReader, ImageVolumeReader, VolumeReader};
use trecovery_core::recovery::{probe_trimmed_suspected, read_entry_bounded};
use trecovery_core::scanner::{run_scan_with_options, ScanMode, ScanOptions};

const S_IFLNK: u16 = 0o120_000;

fn build_live_apfs_container(hashed_drec: bool) -> (Vec<u8>, Vec<u8>) {
    let total_blocks = 64u64;
    let mut img = vec![0u8; total_blocks as usize * APFS_BS];
    let container_uuid = [0xAAu8; 16];
    let vol0_uuid = [0xB0u8; 16];
    let vol1_uuid = [0xB1u8; 16];

    // Data payload for multi-extent + interior hole + trailing sparse hole file (20,480 bytes = 5 blocks):
    //   [0..4096]      -> paddr 40 (pattern 0x11)
    //   [4096..8192]   -> interior sparse hole (zeros)
    //   [8192..12288]  -> paddr 42 (pattern 0x22)
    //   [12288..20480] -> trailing sparse hole (zeros, NOT listed in extents!)
    let mut blk40 = vec![0x11u8; APFS_BS];
    blk40[0..8].copy_from_slice(b"APFS_HDR");
    let mut blk42 = vec![0x22u8; APFS_BS];
    blk42[APFS_BS - 8..].copy_from_slice(b"APFS_MID");
    put_block(&mut img, 40, &blk40);
    put_block(&mut img, 42, &blk42);

    let mut expected_sparse_file = Vec::with_capacity(20_480);
    expected_sparse_file.extend_from_slice(&blk40);
    expected_sparse_file.extend_from_slice(&vec![0u8; APFS_BS]);
    expected_sparse_file.extend_from_slice(&blk42);
    expected_sparse_file.extend_from_slice(&vec![0u8; 2 * APFS_BS]);

    // All-zero live file (tests TRIM-probe exemption for live files!) at paddr 45
    put_block(&mut img, 45, &vec![0u8; APFS_BS]);

    // FS Root B-Tree entries for Volume 0 ("MacBackup", unencrypted):
    //   Dir 10 = "Photos" (under root 2)
    //   Dir 11 = "2026" (under 10)
    //   File 20 = "sparse.bin" under Dir 11 (cloned private_id = 9000!, 20,480 bytes, name xfield precedes dstream!)
    //   File 21 = "empty.txt" under root 2 (no INO_EXT_TYPE_DSTREAM -> 0 bytes)
    //   File 22 = "flag_comp.txt" under root 2 (INODE_IS_COMPRESSED)
    //   File 23 = "xattr_comp.txt" under root 2 (com.apple.decmpfs xattr)
    //   File 24 = "enc_ext.bin" under root 2 (extent crypto_id = 99)
    //   Symlink 25 = "link.txt" under root 2 (S_IFLNK -> MUST be skipped!)
    //   File 26 = "bad\\nul\0name.txt" under root 2 -> MUST be sanitized before FileEntry!
    //   File 27 = "oob_ext.bin" under root 2 (phys_block_num = 999_999 -> MUST become Unsupported cleanly)
    //   File 28 = "live_zeros.img" under root 2 (4096 bytes of 0x00 at paddr 45 -> stays Good under trim_likely!)
    let mut fs_entries = vec![
        make_inode_kv(10, APFS_ROOT_DIR_OID, 10, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 10, b"Photos", hashed_drec),
        make_inode_kv(11, 10, 11, S_IFDIR, None, 1_700_000_000, false, None),
        make_drec_kv(10, 11, b"2026", hashed_drec),
        // File 20: cloned private_id=9000 + unaligned-len name xfield ("abc") before INO_EXT_TYPE_DSTREAM!
        make_inode_kv(20, 11, 9000, S_IFREG, Some(20_480), 1_700_000_123, false, Some("abc")),
        make_drec_kv(11, 20, b"sparse.bin", hashed_drec),
        make_extent_kv(9000, 0, APFS_BS as u64, 40, 0),
        make_extent_kv(9000, (2 * APFS_BS) as u64, APFS_BS as u64, 42, 0),
        // File 21: empty file (no dstream xfield)
        make_inode_kv(21, APFS_ROOT_DIR_OID, 21, S_IFREG, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 21, b"empty.txt", hashed_drec),
        // File 22: INODE_IS_COMPRESSED flag
        make_inode_kv(22, APFS_ROOT_DIR_OID, 22, S_IFREG, Some(1024), 1_700_000_000, true, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 22, b"flag_comp.txt", hashed_drec),
        // File 23: com.apple.decmpfs xattr
        make_inode_kv(23, APFS_ROOT_DIR_OID, 23, S_IFREG, Some(1024), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 23, b"xattr_comp.txt", hashed_drec),
        make_xattr_kv(23, "com.apple.decmpfs"),
        // File 24: per-extent crypto_id = 99
        make_inode_kv(24, APFS_ROOT_DIR_OID, 24, S_IFREG, Some(4096), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 24, b"enc_ext.bin", hashed_drec),
        make_extent_kv(24, 0, 4096, 40, 99),
        // Symlink 25: S_IFLNK -> must be skipped
        make_inode_kv(25, APFS_ROOT_DIR_OID, 25, S_IFLNK, Some(16), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 25, b"link.txt", hashed_drec),
        // File 26: NUL + backslash smuggling
        make_inode_kv(26, APFS_ROOT_DIR_OID, 26, S_IFREG, None, 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 26, b"bad\\nul\0name.txt", hashed_drec),
        // File 27: out-of-bounds phys_block_num
        make_inode_kv(27, APFS_ROOT_DIR_OID, 27, S_IFREG, Some(4096), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 27, b"oob_ext.bin", hashed_drec),
        make_extent_kv(27, 0, 4096, 999_999, 0),
        // File 28: live all-zero file
        make_inode_kv(28, APFS_ROOT_DIR_OID, 28, S_IFREG, Some(4096), 1_700_000_000, false, None),
        make_drec_kv(APFS_ROOT_DIR_OID, 28, b"live_zeros.img", hashed_drec),
        make_extent_kv(28, 0, 4096, 45, 0),
    ];
    fs_entries.sort_by(|a, b| a.0.cmp(&b.0));

    // Layout:
    //   Block 0: bootstrap NXSB (xid=1), desc ring at block 2 (2 blocks)
    //   Block 2: latest NXSB (xid=2), container OMAP at paddr 10, fs_oids = [1001, 1002]
    //   Block 10: container OMAP phys -> leaf at paddr 11
    //   Block 11: container OMAP leaf: (1001,2)->20 (MacBackup), (1002,2)->21 (SecretVault)
    //   Block 20: APSB vol0 ("MacBackup", unencrypted), vol OMAP at paddr 22, root_tree_oid = 500
    //   Block 21: APSB vol1 ("SecretVault", encrypted), vol OMAP at paddr 25, root_tree_oid = 600
    //   Block 22: vol0 OMAP phys -> leaf at paddr 23
    //   Block 23: vol0 OMAP leaf: (500, 2) -> paddr 30
    //   Block 30: vol0 FS Root B-Tree (root+leaf)
    put_block(&mut img, 0, &make_nxsb(1, container_uuid, total_blocks, 2, 2, 10, &[1001, 1002]));
    put_block(&mut img, 2, &make_nxsb(2, container_uuid, total_blocks, 2, 2, 10, &[1001, 1002]));
    put_block(&mut img, 10, &make_omap_phys(10, 2, 11));
    put_block(&mut img, 11, &make_omap_leaf(11, 2, &[(1001, 2, 0, 20), (1002, 2, 0, 21)]));
    put_block(
        &mut img,
        20,
        &make_apsb(1001, 2, vol0_uuid, "MacBackup", 22, 500, true, hashed_drec),
    );
    put_block(
        &mut img,
        21,
        &make_apsb(1002, 2, vol1_uuid, "SecretVault", 25, 600, false, hashed_drec),
    );
    put_block(&mut img, 22, &make_omap_phys(22, 2, 23));
    put_block(&mut img, 23, &make_omap_leaf(23, 2, &[(500, 2, 0, 30)]));
    put_block(&mut img, 30, &make_fs_btree_node(500, 2, true, true, 0, &fs_entries));

    (img, expected_sparse_file)
}

#[test]
fn apfs_live_scan_handles_hashed_and_legacy_drec_sparse_tail_compression_crypto_and_trim_guard() {
    for hashed_drec in [true, false] {
        let dir = common::unique_temp_dir(if hashed_drec { "apfs_hashed" } else { "apfs_legacy" });
        let (img, expected_sparse) = build_live_apfs_container(hashed_drec);
        let path = common::write_disk_image(&dir, "apfs.img", &img);
        let reader: Arc<dyn VolumeReader> =
            Arc::new(AlignedReader::new(ImageVolumeReader::open(&path, 4096).unwrap()));

        // 1. Multi-volume container discovery
        let (cuuid, vols) = list_container_volumes(Arc::clone(&reader), false).unwrap();
        assert_eq!(cuuid, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        assert_eq!(vols.len(), 2);
        assert_eq!(vols[0].name, "MacBackup");
        assert!(!vols[0].is_encrypted);
        assert_eq!(vols[1].name, "SecretVault");
        assert!(vols[1].is_encrypted);

        // 2. Encrypted volume MUST fail with ApfsEncrypted
        let enc_res = run_scan_with_options(
            ScanMode::QuickScan,
            Arc::clone(&reader),
            ScanOptions {
                apfs_volume_index: Some(1),
            },
            Arc::new(AtomicBool::new(false)),
            &|_| {},
        );
        assert!(matches!(enc_res, Err(RecoveryError::ApfsEncrypted)));

        // 3. Unencrypted volume live scan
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

        // Symlink MUST be excluded; 8 regular files present
        assert!(out.entries.iter().all(|e| !e.is_deleted), "all live entries must have is_deleted=false");
        assert!(out.entries.iter().all(|e| e.name.as_ref() != "link.txt"), "S_IFLNK must be skipped");
        assert_eq!(out.entries.len(), 8);

        // Verify cloned multi-extent + interior & trailing sparse hole file SHA-256
        let sparse = out.entries.iter().find(|e| e.name.as_ref() == "sparse.bin").unwrap();
        assert_eq!(out.dir_table.get(sparse.parent_dir_idx), r"Photos\2026");
        assert_eq!(sparse.size, 20_480);
        assert_eq!(sparse.modified_at, Some(1_700_000_123));
        assert_eq!(sparse.health(), RecoveryHealth::Good);
        let recovered = read_entry_bounded(sparse, reader.as_ref(), 64 * 1024).unwrap();
        assert_eq!(recovered.len(), 20_480);
        assert_eq!(common::sha256_hex(&recovered), common::sha256_hex(&expected_sparse));

        // Verify zero-byte file
        let empty = out.entries.iter().find(|e| e.name.as_ref() == "empty.txt").unwrap();
        assert_eq!(empty.size, 0);
        assert_eq!(empty.health(), RecoveryHealth::Good);

        // Verify both compression detections (flag + decmpfs xattr), encrypted extent, and OOB extent -> Unsupported
        for name in ["flag_comp.txt", "xattr_comp.txt", "enc_ext.bin", "oob_ext.bin"] {
            let e = out.entries.iter().find(|x| x.name.as_ref() == name).unwrap();
            assert_eq!(e.health(), RecoveryHealth::Unsupported, "{name} must be Unsupported");
        }

        // Verify NUL and backslash smuggling neutralized BEFORE FileEntry
        let sanitized = out.entries.iter().find(|e| e.name.as_ref() == "bad_nul_name.txt");
        assert!(sanitized.is_some(), "expected sanitized filename 'bad_nul_name.txt'");

        // Verify live all-zero file stays Good under trim_likely == true!
        let live_zero = out.entries.iter().find(|e| e.name.as_ref() == "live_zeros.img").unwrap();
        assert_eq!(
            probe_trimmed_suspected(live_zero, reader.as_ref(), true),
            RecoveryHealth::Good,
            "live APFS files MUST NOT be downgraded to TrimmedSuspected"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
