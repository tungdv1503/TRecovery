# Graph Report - TRecovery  (2026-12-29)

## Corpus Check
- 103 files · ~159,269 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 1, .toml 1, .manifest 1)

## Summary
- 901 nodes · 1886 edges · 45 communities (39 shown, 6 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 77 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- React UI & Zustand Store
- NTFS MFT & Bitmap Parser
- Tauri IPC & AppState Host
- Volume & Media Diagnostics
- ScanSession & DirTable Index
- Safe Recoverer & Overwrite Guard
- Frontend Build & UI Packages
- Deployment & Release Docs
- exFAT Scanner & Boot Geometry
- Win32 Raw I/O Error Mapping
- FAT32 Scanner & Directory Walker
- Win32 Hardware IOCTL Constants
- Tauri App Configuration
- 4Kn Sector-Aligned Buffer Reader
- RAM Image Preview Protocol
- TypeScript Compiler Config
- File Category & Metadata Types
- Win32 Pooled Volume Reader
- Physical Disk Property Queries
- Disk Image Test Fixture Suite
- exFAT Allocation Bitmap Scorer
- Pluggable QuickScan Dispatcher
- Archify Architecture Diagram
- Paginated Query & Text Preview IPC
- Volume Path Validation & CLI Entry
- FAT32 Table & Chain Follower
- Recovery Health Classification
- Root Tauri Workspace Scripts
- Win32 Volume Enumeration
- SelectionSpec & E2E Index Tests
- CLI Subcommand Definitions
- Shared FAT & Core Library Exports
- Disk Image Volume Reader
- FAT32 Deleted LFN Decoder
- Entry Streamer & Lazy TRIM Probe
- exFAT Parser Test Suite
- FAT32 Parser Test Suite
- Tauri Capability Permissions
- TRecovery App Icon Visual Identity
- Preview Kind Discriminator
- Cargo Workspace Crates
- pnpm Workspace Config

## God Nodes (most connected - your core abstractions)
1. `VolumeReader` - 43 edges
2. `RecoveryError` - 41 edges
3. `AppState` - 31 edges
4. `Result` - 24 edges
5. `FileDataLocation` - 24 edges
6. `FileEntry` - 23 edges
7. `ScanSession` - 22 edges
8. `useT()` - 22 edges
9. `ApiResult` - 20 edges
10. `useRecoveryStore` - 20 edges

## Surprising Connections (you probably didn't know these)
- `Phases 3-4: Zero-Copy OOM-Hardened Filesystem Parsers` --semantically_similar_to--> `Read-Only Quick Scan Engine (trecovery-core)`  [INFERRED] [semantically similar]
  docs/journals/261229-1035-trecovery-mvp-v1-implementation.md → README.md
- `ScanSession (RAM)` --references--> `ScanSession`  [EXTRACTED]
  .archify/architecture-trecovery-mvp-20261229-112402/trecovery-mvp.html → crates/trecovery-core/src/index/scan_session.rs
- `Read-Only Volume I/O` --references--> `AlignedReader`  [EXTRACTED]
  .archify/architecture-trecovery-mvp-20261229-112402/trecovery-mvp.html → crates/trecovery-core/src/io/aligned_reader.rs
- `Read-Only Volume I/O` --references--> `Win32VolumeReader`  [EXTRACTED]
  .archify/architecture-trecovery-mvp-20261229-112402/trecovery-mvp.html → crates/trecovery-core/src/io/win32_volume_reader.rs
- `FS Quick Scanners` --references--> `QuickScanDispatcher`  [EXTRACTED]
  .archify/architecture-trecovery-mvp-20261229-112402/trecovery-mvp.html → crates/trecovery-core/src/scanner/mod.rs

## Import Cycles
- 2-file cycle: `crates/trecovery-core/src/io/aligned_reader.rs -> crates/trecovery-core/src/io/mod.rs -> crates/trecovery-core/src/io/aligned_reader.rs`
- 2-file cycle: `crates/trecovery-core/src/io/image_volume_reader.rs -> crates/trecovery-core/src/io/mod.rs -> crates/trecovery-core/src/io/image_volume_reader.rs`
- 2-file cycle: `crates/trecovery-core/src/io/mod.rs -> crates/trecovery-core/src/io/win32_volume_reader.rs -> crates/trecovery-core/src/io/mod.rs`
- 2-file cycle: `src-tauri/src/lib.rs -> src-tauri/src/state.rs -> src-tauri/src/lib.rs`

## Hyperedges (group relationships)
- **TRecovery Quick Scan Filesystem Parsers** — readme_quick_scan_engine, readme_ntfs_parser, readme_fat32_parser, readme_exfat_parser [EXTRACTED 1.00]
- **TRecovery Windows x64 Release Distribution Artifacts** — scripts_build_release, docs_deployment_guide_portable_exe, docs_deployment_guide_nsis_installer, docs_deployment_guide_wix_msi, docs_deployment_guide_sha256sums [EXTRACTED 1.00]
- **TRecovery MVP v1 8-Phase Implementation Pipeline** — docs_journals_261229_1035_trecovery_mvp_v1_implementation_workspace_security, docs_journals_261229_1035_trecovery_mvp_v1_implementation_volume_io, docs_journals_261229_1035_trecovery_mvp_v1_implementation_fs_parsers, docs_journals_261229_1035_trecovery_mvp_v1_implementation_session_recovery, docs_journals_261229_1035_trecovery_mvp_v1_implementation_ipc_ui, docs_journals_261229_1035_trecovery_mvp_v1_implementation_release_review [EXTRACTED 1.00]
- **Portable Data-Safety & Overwrite Prevention Controls** — readme_hard_overwrite_guard, docs_deployment_guide_portable_exe, docs_deployment_guide_portable_usb_protocol [INFERRED 0.95]
- **Zero-Write Source Scan & RAM Preview Pipeline** — _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_source_disk, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_io, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_parsers, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_index, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_preview [EXTRACTED 1.00]
- **Fail-Closed Overwrite & TOCTOU Recovery Pipeline** — _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_ipc, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_cli, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_guard, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_index, _archify_architecture_trecovery_mvp_20261229_112402_trecovery_mvp_dest_disk [EXTRACTED 1.00]

## Communities (45 total, 6 thin omitted)

### Community 0 - "React UI & Zustand Store"
Cohesion: 0.05
Nodes (83): lucide-react, react, zustand, zustand@^5.0.4, App(), DriveCard(), DriveCardProps, DriveGrid() (+75 more)

### Community 1 - "NTFS MFT & Bitmap Parser"
Cohesion: 0.05
Nodes (52): MAX_BITMAP_BYTES, NtfsClusterBitmap, NtfsBootSector, decode_data_runs(), MAX_DATA_RUNS, validate_mft_runs(), apply_usa_fixup(), ATTR_ATTRIBUTE_LIST (+44 more)

### Community 2 - "Tauri IPC & AppState Host"
Cohesion: 0.07
Nodes (25): AppStatus, close_session(), get_app_status(), open_last_recovery_dir(), cancel_recovery(), recover_entries(), RecoverRequest, validate_destination() (+17 more)

### Community 3 - "Volume & Media Diagnostics"
Cohesion: 0.05
Nodes (32): FilesystemType, BitLockerLocked, ExFat, Fat32, Ntfs, Unknown, MediaType, Hdd (+24 more)

### Community 4 - "ScanSession & DirTable Index"
Cohesion: 0.08
Nodes (23): DirTable, .LOST_FILES_IDX, .ROOT_IDX, compare_ascii_ci(), contains_case_insensitive(), FilterCriteria, matches_filter(), QueryItem (+15 more)

### Community 5 - "Safe Recoverer & Overwrite Guard"
Cohesion: 0.11
Nodes (29): create_unique_output_file(), create_verified_subdirs(), PROGRESS_INTERVAL, recover_entries(), RecoveryFailure, RecoveryProgress, RecoveryReport, verify_safe_directory() (+21 more)

### Community 6 - "Frontend Build & UI Packages"
Cohesion: 0.08
Nodes (34): react-dom, tailwindcss, @tailwindcss/vite, @tanstack/react-virtual, @tauri-apps/api, @tauri-apps/plugin-dialog, @types/react, @types/react-dom (+26 more)

### Community 7 - "Deployment & Release Docs"
Cohesion: 0.08
Nodes (32): Microsoft Azure Trusted Signing, Deployment, Portable Usage & Code Signing Guide, NSIS Standard Windows Installer, Phase 2 Roadmap (Deep Scan & $ATTRIBUTE_LIST), Phase 3 Roadmap (Broker Privilege Split & VSS), TRecovery-portable-x64.exe, Portable USB Data-Safety Protocol, Target Machine Prerequisites (+24 more)

### Community 8 - "exFAT Scanner & Boot Geometry"
Cohesion: 0.10
Nodes (21): ExFatBootSector, ExFatTable, ATTR_DIRECTORY, build_exfat_location(), DirTask, ENTRY_ALLOC_BITMAP, ENTRY_FILE_DELETED, ENTRY_FILE_LIVE (+13 more)

### Community 9 - "Win32 Raw I/O Error Mapping"
Cohesion: 0.07
Nodes (9): ERR_ACCESS_DENIED, ERR_CRC, ERR_DEVICE_NOT_CONNECTED, ERR_FVE_LOCKED_VOLUME, ERR_IO_DEVICE, ERR_NO_SUCH_DEVICE, ERR_NOT_READY, ERR_SECTOR_NOT_FOUND (+1 more)

### Community 10 - "FAT32 Scanner & Directory Walker"
Cohesion: 0.10
Nodes (13): Fat32BootSector, ATTR_DIRECTORY, ATTR_LFN, ATTR_VOLUME_ID, days_from_civil(), DirTask, dos_datetime_to_unix(), looks_like_fat_directory() (+5 more)

### Community 11 - "Win32 Hardware IOCTL Constants"
Cohesion: 0.07
Nodes (7): BUS_TYPE_MMC, BUS_TYPE_NVME, BUS_TYPE_SD, BUS_TYPE_USB, DRIVE_FIXED, DRIVE_REMOVABLE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS

### Community 12 - "Tauri App Configuration"
Cohesion: 0.10
Nodes (20): app, security, windows, build, beforeBuildCommand, beforeDevCommand, devUrl, frontendDist (+12 more)

### Community 13 - "4Kn Sector-Aligned Buffer Reader"
Cohesion: 0.13
Nodes (4): AlignedBuffer, AlignedReader<R>, BOUNCE_ALIGN, DEFAULT_BOUNCE_CAP

### Community 14 - "RAM Image Preview Protocol"
Cohesion: 0.19
Nodes (10): decompression_bomb_header_rejected(), handle_preview_request(), MAX_IMAGE_DIMENSION, MAX_IMAGE_PREVIEW_BYTES, parse_preview_route(), raster_allowlist_excludes_svg_and_scripts(), raster_mime_for_filename(), route_parser_enforces_exact_session_and_entry_ids() (+2 more)

### Community 15 - "TypeScript Compiler Config"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleDetection, moduleResolution (+9 more)

### Community 16 - "File Category & Metadata Types"
Cohesion: 0.15
Nodes (10): CategoryStats, FileCategory, Archives, Audio, Documents, Images, Other, Video (+2 more)

### Community 17 - "Win32 Pooled Volume Reader"
Cohesion: 0.20
Nodes (7): map_win32_error(), open_raw_handle(), OwnedHandle, query_geometry_and_length(), read_with_handle(), to_wide_null(), Win32VolumeReader

### Community 18 - "Physical Disk Property Queries"
Cohesion: 0.19
Nodes (10): list_volumes(), open_query_only(), query_bus_type(), query_disk_extents(), query_hardware_properties(), query_sector_size(), query_seek_penalty(), query_storage_props_on_handle() (+2 more)

### Community 19 - "Disk Image Test Fixture Suite"
Cohesion: 0.17
Nodes (8): decompress_golden_image(), TEMP_COUNTER, unique_temp_dir(), write_disk_image(), exfat_traverses_nofatchain_zero_live_dir_recovers_contiguous_and_caps_fragmented(), safe_recoverer_writes_inline_and_byteruns_handles_collisions_and_rejects_unsupported(), aligned_reader_handles_unaligned_cross_sector_512_and_4096_and_eof(), aligned_reader_supports_concurrent_rayon_reads()

### Community 20 - "exFAT Allocation Bitmap Scorer"
Cohesion: 0.21
Nodes (4): ExFatAllocationBitmap, MAX_EXFAT_BITMAP_BYTES, locate_and_load_bitmap(), VolumeReader

### Community 21 - "Pluggable QuickScan Dispatcher"
Cohesion: 0.24
Nodes (7): ScanOutput, detect_filesystem(), QuickScanDispatcher, ScanEngine, ScanMode, DeepCarve, QuickScan

### Community 22 - "Archify Architecture Diagram"
Cohesion: 0.31
Nodes (14): trecovery-cli, Ổ đích khôi phục, Kiến trúc hệ thống TRecovery MVP v1 Diagram, Overwrite & TOCTOU Guard, ScanSession (RAM), Read-Only Volume I/O, Tauri v2 Host, FS Quick Scanners (+6 more)

### Community 23 - "Paginated Query & Text Preview IPC"
Cohesion: 0.26
Nodes (9): read_entry_bounded(), EntryDetail, get_entry_detail(), get_text_preview(), is_text_previewable(), MAX_LAZY_TRIM_PROBES_PER_PAGE, MAX_TEXT_PREVIEW_BYTES, query_entries() (+1 more)

### Community 24 - "Volume Path Validation & CLI Entry"
Cohesion: 0.27
Nodes (8): main(), open_target(), AlignedReader, normalize_volume_guid(), strip_trailing_backslash(), validate_win32_device_path(), strip_and_normalize_volume_guid_helpers(), validate_win32_device_path_accepts_valid_and_rejects_traversal()

### Community 25 - "FAT32 Table & Chain Follower"
Cohesion: 0.25
Nodes (5): FAT32_BAD, FAT32_EOC, FAT32_MASK, Fat32Table, MAX_FAT_BYTES

### Community 26 - "Recovery Health Classification"
Cohesion: 0.20
Nodes (6): RecoveryHealth, Good, Overwritten, Partial, TrimmedSuspected, Unsupported

### Community 27 - "Root Tauri Workspace Scripts"
Cohesion: 0.20
Nodes (10): devDependencies, @tauri-apps/cli@^2.5.0, name, private, scripts, tauri, ui:build, ui:dev (+2 more)

### Community 28 - "Win32 Volume Enumeration"
Cohesion: 0.33
Nodes (8): enumerate_volumes(), inspect_volume(), is_bitlocker_locked_boot_sector(), query_disk_space(), query_mount_points(), query_volume_label_and_fs(), to_wide_null(), wide_buf_to_string()

### Community 30 - "CLI Subcommand Definitions"
Cohesion: 0.25
Nodes (5): Cli, Commands, ListVolumes, Recover, Scan

### Community 31 - "Shared FAT & Core Library Exports"
Cohesion: 0.22
Nodes (4): Result, EXFAT_BAD_CLUSTER, EXFAT_EOC, MAX_EXFAT_FAT_BYTES

### Community 33 - "FAT32 Deleted LFN Decoder"
Cohesion: 0.32
Nodes (7): ATTR_LFN, decode_short_name(), extract_lfn_slot_chars(), MAX_LFN_CHARS, MAX_LFN_SLOTS, reconstruct_lfn(), short_name_checksum()

### Community 34 - "Entry Streamer & Lazy TRIM Probe"
Cohesion: 0.36
Nodes (5): probe_trimmed_suspected(), resolve_logical_disk_offset(), STREAM_BUF_BYTES, stream_entry_to_writer(), TRIM_PROBE_BYTES

### Community 35 - "exFAT Parser Test Suite"
Cohesion: 0.29
Nodes (3): CLUSTER, exfat_entry_set(), SECTOR

### Community 36 - "FAT32 Parser Test Suite"
Cohesion: 0.38
Nodes (5): build_lfn_slot(), build_short_entry(), CLUSTER, fat32_reconstructs_deleted_lfn_without_bleeding_and_scores_fat_health(), SECTOR

### Community 37 - "Tauri Capability Permissions"
Cohesion: 0.33
Nodes (5): description, identifier, permissions, $schema, windows

### Community 38 - "TRecovery App Icon Visual Identity"
Cohesion: 0.60
Nodes (5): TRecovery Desktop App Icon (icon.png), Deep Dark Navy Square Background Canvas, Centered Emerald Green Circular Badge, TRecovery Flat Geometric Brand Identity (Dark Slate and Emerald Palette), Bold Sans-Serif Letter T Monogram Cutout

### Community 39 - "Preview Kind Discriminator"
Cohesion: 0.50
Nodes (4): PreviewKind, Image, None, Text

### Community 40 - "Cargo Workspace Crates"
Cohesion: 0.67
Nodes (3): trecovery, trecovery-cli, trecovery-core

## Knowledge Gaps
- **72 isolated node(s):** `trecovery-cli`, `ListVolumes`, `Scan`, `Recover`, `Ntfs` (+67 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 320 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `React UI (WebView2)` connect `Archify Architecture Diagram` to `React UI & Zustand Store`?**
  _High betweenness centrality (0.233) - this node is a cross-community bridge._
- **What connects `trecovery-cli`, `ListVolumes`, `Scan` to the rest of the system?**
  _72 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `React UI & Zustand Store` be split into smaller, more focused modules?**
  _Cohesion score 0.052667346245327894 - nodes in this community are weakly interconnected._
- **Why does `Tauri v2 Host` connect `Archify Architecture Diagram` to `Tauri IPC & AppState Host`?**
  _High betweenness centrality (0.152) - this node is a cross-community bridge._
- **Should `NTFS MFT & Bitmap Parser` be split into smaller, more focused modules?**
  _Cohesion score 0.053208137715179966 - nodes in this community are weakly interconnected._
- **Why does `VolumeReader` connect `exFAT Allocation Bitmap Scorer` to `NTFS MFT & Bitmap Parser`, `Tauri IPC & AppState Host`, `Safe Recoverer & Overwrite Guard`, `exFAT Scanner & Boot Geometry`, `Win32 Raw I/O Error Mapping`, `FAT32 Scanner & Directory Walker`, `4Kn Sector-Aligned Buffer Reader`, `Win32 Pooled Volume Reader`, `Pluggable QuickScan Dispatcher`, `Paginated Query & Text Preview IPC`, `Volume Path Validation & CLI Entry`, `FAT32 Table & Chain Follower`, `CLI Subcommand Definitions`, `Shared FAT & Core Library Exports`, `Disk Image Volume Reader`, `Entry Streamer & Lazy TRIM Probe`?**
  _High betweenness centrality (0.109) - this node is a cross-community bridge._
- **Should `Tauri IPC & AppState Host` be split into smaller, more focused modules?**
  _Cohesion score 0.06874669487043893 - nodes in this community are weakly interconnected._