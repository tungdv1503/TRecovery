# Technical Journal: macOS APFS External Drive Support (Read + Recovery on Windows)

- **Date:** 2026-12-29
- **Plan:** `plans/261229-1628-macos-apfs-external-drive-support/plan.md` (5/5 phases completed)
- **Brainstorm:** `plans/reports/brainstorm-261229-1625-macos-apfs-external-drive-support.md`

## Summary of Changes

Implemented end-to-end strictly read-only Windows support for unmounted external macOS **APFS** drives across Rust Core, Tauri v2 IPC, CLI, and React UI — 100% pure-Rust (MIT, zero external filesystem crates):

1. **PhysicalDisk, GPT & SubRange I/O (Phase 1):**
   - Added non-defaulted `VolumeReader::physical_disk_number()` implemented across `Win32VolumeReader`, `AlignedReader`, `SubRangeVolumeReader`, and `ImageVolumeReader`.
   - Kept `validate_win32_device_path` strictly unchanged (`\\.\X:` / `\\?\Volume{GUID}`); isolated `validate_physical_disk_path` to `Win32VolumeReader::open_physical_disk(disk_num)`.
   - Built CRC32-verified, OOM-bounded (`<= 1 MiB`, `<= 1024` entries) 512B/4Kn GPT parser (`crates/trecovery-core/src/io/gpt.rs`) and `SubRangeVolumeReader` (`subrange_reader.rs`) placed outside `AlignedReader` so every raw disk read remains sector/4096-byte aligned.
   - Extended `windows_enumerator.rs` with dynamically-resized `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (no `.min(8)` cap), `STORAGE_DEVICE_DESCRIPTOR.RemovableMedia`, and unmounted GPT APFS container/volume discovery.
2. **Pure-Rust APFS Core & Live Volume Tree (Phases 2–3):**
   - Implemented `crates/trecovery-core/src/fs/apfs/` (`fletcher64`, `container`, `btree`, `omap`, `volume`, `scanner`): Fletcher-64 verification, chunked Checkpoint Descriptor Ring + bit-31 descriptor B-Tree handling, `Physical`/`Virtual` B-Tree with global `paddr` cycle/DAG caps + `BadSector` resilience, OMAP greatest-`<=` lookup honoring `OMAP_VAL_DELETED`.
   - Implemented `APSB` multi-volume resolution, FileVault (`ApfsEncrypted`) detection, `j_drec_hashed_key_t` & `j_drec_key_t`, 8-byte aligned `INO_EXT_TYPE_DSTREAM`, cloned `private_id`, interior + trailing sparse holes, `INODE_IS_COMPRESSED` / `com.apple.decmpfs` & per-extent `crypto_id` rejection, `S_IFREG`/`S_IFDIR` filtering, and pre-`DirTable` `\0`/`/`/`\` sanitization.
   - Added `FileEntry.is_deleted` and exempted live files from `probe_trimmed_suspected`.
3. **APFS CoW Checkpoint Deleted Recovery & Deep Scan (Phase 4):**
   - Added Pass 2 CoW historical checkpoint diffing (up to 32 valid checkpoints, strict `vol_uuid` matching, `root_tree_paddr` O(1) skip, `seen_tree_paddrs` subtree pruning with accumulated `hist_dir_map`/`hist_inodes`/`hist_extents`, `inode_id` deduplication preventing renamed live-file ghosts, and binary-searched sorted live-block interval health scoring).
   - Updated `DeepCarveEngine` with `scan_with_options`, upfront encrypted/mixed-encrypted APFS container rejection, live APFS block-interval skipping, and 4Kn-safe `AlignedBuffer` 4 MB fast path with progress guard against non-512B-multiple tails.
4. **Physical-Disk Guard, Unified UI, CLI & Code Review Fixes (Phase 5):**
   - Added fail-closed `resolve_volume_physical_disks` & `validate_destination_with_disk` (preserving 5-arg `validate_destination` compatibility) and server-side encryption gate + fail-closed GPT DiskGUID/PartitionGUID/`nx_uuid` hot-swap re-verification in `src-tauri/src/commands/scan.rs`.
   - Updated `ScanSession` with `EntryStatusFilter::{All, LiveOnly, DeletedOnly}`, `live_count`/`deleted_count`, and status-scoped `CategoryStats`.
   - Updated `trecovery-cli` (`rawdisk://`, `\\.\PhysicalDriveN`, `--partition`, `--apfs-volume`, `--sector-size`), Portable UDF same-physical-disk warning (scoped to unmounted volumes), and unified React UI (`DriveCard`, `DriveGrid`, `ScanConfirmModal`, `VolumeWarningBanner`, `ScanToolbar`, `FilterSidebar`, `FileTable`, `PreviewDrawer`, 102/102 `vi`/`en` i18n keys).

## Verification & Code Review Outcomes
- **3-lens Red Team (pre-code):** 14/14 findings applied before coding.
- **Post-implementation Code Review:** 0 Critical, 2 High, 3 Medium, 3 Low — all 8 fixed and regression-tested (including 4Kn 9000-byte tail termination, strict `vol_uuid` matching, accumulated CoW historical directory/inode maps, `DeviceDisconnected` propagation, and mounted `D:\` UDF banner fix).
- **Tests & Build:** 34/34 workspace tests pass, `clippy --all-targets -D warnings` clean, portable feature check + CLI build clean, `tsc --noEmit` + `vite build` + 102/102 i18n keys pass.

## Unresolved Questions
- None. Optional future phases: Apple `decmpfs` (`zlib`/`LZVN`/`LZFSE`) decompression, HFS+ parser, FileVault password decryption.
