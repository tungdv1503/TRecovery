mod common;

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;
use trecovery_core::error::RecoveryError;
use trecovery_core::fs::types::{
    ByteRun, DirTable, FileCategory, FileDataLocation, FileEntry, RecoveryHealth, ScanOutput,
};
use trecovery_core::index::{
    FilterCriteria, ScanSession, SelectionSpec, SortDir, SortField, SortSpec,
};
use trecovery_core::io::{ImageVolumeReader, VolumeReader};
use trecovery_core::recovery::{
    probe_trimmed_suspected, recover_entries, resolve_path_volume_guid, sanitize_component,
    validate_destination,
};

#[test]
fn sanitizer_blocks_magicdot_reserved_names_bidi_and_traversal() {
    assert_eq!(sanitize_component("report.pdf   "), "report.pdf");
    assert_eq!(sanitize_component("folder..."), "folder");
    assert_eq!(sanitize_component("CON.txt"), "_CON.txt");
    assert_eq!(sanitize_component("com1"), "_com1");
    assert_eq!(sanitize_component("LPT9.log"), "_LPT9.log");
    assert_eq!(sanitize_component(".."), "_unnamed");
    assert_eq!(sanitize_component("evil\u{202E}gpj.exe"), "evilgpj.exe");
    assert_eq!(sanitize_component("a:b<c>d|e?f*g"), "a_b_c_d_e_f_g");
}

#[test]
fn overwrite_guard_blocks_same_volume_and_unc_loopback() {
    let dir = common::unique_temp_dir("guard");
    let dest_guid = resolve_path_volume_guid(&dir).unwrap();

    // Same volume MUST be blocked!
    let res = validate_destination(Some(&dest_guid), &dir, 1024, 1024, Some("test.txt"));
    assert!(matches!(res, Err(RecoveryError::SameVolumeDestination)));

    // UNC loopback MUST be blocked!
    let unc = validate_destination(
        Some(&dest_guid),
        Path::new(r"\\localhost\C$\Recovered"),
        1024,
        1024,
        Some("test.txt"),
    );
    assert!(matches!(unc, Err(RecoveryError::UncDestinationNotAllowed)));

    // Non-matching source GUID is allowed (simulated recovery to another volume)
    let other_guid = r"\\?\volume{00000000-1111-2222-3333-444444444444}\";
    let ok = validate_destination(Some(other_guid), &dir, 1024, 1024, Some("test.txt")).unwrap();
    assert!(ok.allowed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn safe_recoverer_writes_inline_and_byteruns_handles_collisions_and_rejects_unsupported() {
    let dir = common::unique_temp_dir("recover_e2e");
    let out_dir = dir.join("output");

    // Prepare raw disk image containing payload at offset 4096 and zeroed TRIM block at offset 16384
    let mut img = vec![0u8; 64 * 1024];
    let file_b_payload: Vec<u8> = (0..5000).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    img[4096..4096 + file_b_payload.len()].copy_from_slice(&file_b_payload);

    let img_path = common::write_disk_image(&dir, "vol.img", &img);
    let reader: Arc<dyn VolumeReader> = Arc::new(ImageVolumeReader::open(&img_path, 512).unwrap());

    let mut dir_table = DirTable::new();
    let sub_idx = dir_table.push("Projects\\2026".into());

    let file_a_payload = b"Hello inline resident payload!".to_vec();
    let entries = vec![
        FileEntry::new(
            0,
            "note.txt".into(),
            sub_idx,
            false,
            file_a_payload.len() as u64,
            Some(1_700_000_000),
            RecoveryHealth::Good,
            None,
            FileDataLocation::Inline(file_a_payload.clone().into_boxed_slice()),
        ),
        FileEntry::new(
            1,
            "note.txt".into(), // intentional collision in same directory!
            sub_idx,
            false,
            file_b_payload.len() as u64,
            Some(1_700_000_100),
            RecoveryHealth::Good,
            None,
            FileDataLocation::ByteRuns(vec![ByteRun {
                disk_offset: Some(4096),
                byte_len: 8192,
            }]),
        ),
        FileEntry::new(
            2,
            "encrypted.bin".into(),
            DirTable::LOST_FILES_IDX,
            true,
            1024,
            None,
            RecoveryHealth::Unsupported,
            Some("EFS".into()),
            FileDataLocation::Unsupported {
                reason: "NTFS EFS encrypted".into(),
            },
        ),
        FileEntry::new(
            3,
            "trimmed.jpg".into(),
            DirTable::ROOT_IDX,
            false,
            12_000,
            None,
            RecoveryHealth::Good,
            None,
            FileDataLocation::ByteRuns(vec![ByteRun {
                disk_offset: Some(16384),
                byte_len: 12_288,
            }]),
        ),
    ];

    let session = ScanSession::from_output(ScanOutput {
        entries,
        dir_table,
        cancelled: false,
        bad_sector_warnings: 0,
    });

    // Verify lazy TRIM probe upgrades zeroed SSD file to TrimmedSuspected
    let trim_entry = session.get_entry(3).unwrap();
    assert_eq!(
        probe_trimmed_suspected(trim_entry, reader.as_ref(), true),
        RecoveryHealth::TrimmedSuspected
    );

    // Recover using SelectionSpec::Filtered excluding id 3
    let selection = SelectionSpec::Filtered {
        filter: FilterCriteria::default(),
        excluded_ids: vec![3],
    };
    let cancel = AtomicBool::new(false);
    let report = recover_entries(
        &session,
        reader.as_ref(),
        &selection,
        &out_dir,
        true,
        &cancel,
        &|_| {},
    )
    .unwrap();

    assert_eq!(report.succeeded, 2);
    assert_eq!(report.failed.len(), 1); // encrypted.bin rejected cleanly!

    let rec_a = std::fs::read(out_dir.join("Projects").join("2026").join("note.txt")).unwrap();
    let rec_b = std::fs::read(out_dir.join("Projects").join("2026").join("note (1).txt")).unwrap();
    assert_eq!(common::sha256_hex(&rec_a), common::sha256_hex(&file_a_payload));
    assert_eq!(common::sha256_hex(&rec_b), common::sha256_hex(&file_b_payload));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_session_filters_and_sorts_200k_entries_fast() {
    let mut dir_table = DirTable::new();
    let d1 = dir_table.push("Users\\Admin\\Photos".into());
    let mut entries = Vec::with_capacity(200_000);
    for i in 0..200_000u32 {
        entries.push(FileEntry::new(
            i,
            format!("IMG_{i:06}.jpg"),
            d1,
            false,
            (i as u64 + 1) * 1024,
            Some(1_700_000_000 + i as i64),
            if i % 3 == 0 {
                RecoveryHealth::Good
            } else {
                RecoveryHealth::Partial
            },
            None,
            FileDataLocation::Inline(Box::new([])),
        ));
    }

    let session = ScanSession::from_output(ScanOutput {
        entries,
        dir_table,
        cancelled: false,
        bad_sector_warnings: 0,
    });

    let t0 = Instant::now();
    let page = session.query(
        &FilterCriteria {
            category: Some(FileCategory::Images),
            health: Some(vec![RecoveryHealth::Good]),
            search_query: Some("img_01".into()),
            ..Default::default()
        },
        SortSpec {
            field: SortField::Size,
            dir: SortDir::Desc,
        },
        0,
        200,
    );
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(page.total_matched > 3000);
    assert_eq!(page.items.len(), 200);
    assert!(page.items[0].size >= page.items[199].size);
    // Even in unoptimized debug builds, rayon parallel filter+sort stays super fast!
    assert!(elapsed_ms < 2000, "200k debug query took {elapsed_ms}ms");
}
