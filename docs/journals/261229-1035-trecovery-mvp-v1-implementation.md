---
title: "TRecovery MVP v1 End-to-End Implementation"
type: journal
date: 2026-12-29
plan: plans/261229-1011-trecovery-mvp-v1/plan.md
---

# TRecovery MVP v1 — Implementation Journal

## Context
Implemented greenfield Windows 10/11 deleted-file recovery desktop app (**TRecovery MVP v1**) from brainstorm -> 4-lens Red Team plan review -> 8-phase execution using **Rust Core + Tauri v2 (React/TypeScript + Tailwind CSS)**.

## What Happened
- **Workspace & Security Baseline (Phase 1):** Created Cargo workspace (`trecovery-core`, `trecovery-cli`, `src-tauri`), root `package.json` (`@tauri-apps/cli`), `rust-toolchain.toml` (`stable`), full Windows UAC manifest (`Common-Controls` v6 + `longPathAware` + `PerMonitorV2` + `requireAdministrator` auto-embedded on release), `/DEPENDENTLOADFLAG:0x800`, and `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.
- **Volume I/O & Diagnostics (Phase 2):** Built read-only `VolumeReader`, `AlignedReader` (4096B aligned bounce buffer), `Win32VolumeReader` (bounded internal handle pool), `ImageVolumeReader`, and Win32 volume enumerator with physical-disk IOCTLs (`IOCTL_STORAGE_QUERY_PROPERTY`, `BusTypeUsb`/`BusTypeSd`, `SeekPenalty`, `TrimEnabled`, BitLocker `-FVE-FS-`). Fixed stack alignment UB caught by live `trecovery-cli list-volumes` run.
- **Filesystem Quick Scan Parsers (Phases 3–4):** Built zero-copy OOM-hardened parsers for NTFS (fragmented `$MFT`, USA fixup, unnamed `$DATA` ignoring `:Zone.Identifier`, inline USA-fixed resident payloads, sequence-aware deleted dir matching, `$Bitmap` RAM health, bad-sector fallback), FAT32 (`DIR_FstClusHI` guard, `LDIR_Chksum` deleted LFN isolation, `.`/`..` validation), and exFAT (`fat_table.rs` for `NoFatChain == 0`, Allocation Bitmap, shift validation).
- **Index, Pagination & Safe Recovery (Phase 5):** Implemented `QuickScanDispatcher`, `ScanSession` (`rayon` filter/sort 200k entries in ~0.10s debug, `SelectionSpec` for O(1) Select All Filtered), lazy TRIM probe with atomic cached probe bit, fail-closed `volume_guard` (`GetFinalPathNameByHandleW(VOLUME_NAME_GUID)`, UNC block, free space + FAT32 4 GiB check, MagicDot/reserved/BiDi sanitizer), and TOCTOU-hardened `SafeRecoverer`.
- **Tauri IPC, RAM Preview & Bilingual UI (Phases 6–7):** Implemented race-free `AppState` job state machine, 12 typed IPC commands (including `get_text_preview`, `close_session`, and COM de-elevated `open_last_recovery_dir`), GET-only `preview://` raster protocol (`Semaphore(2)`, 20 MB + `8192x8192` decompression-bomb cap, SVG excluded), and full Vietnamese/English React + `@tanstack/react-virtual` UI.
- **Release & Code Review (Phase 8):** Built stripped release Portable binary (**3.48 MB**, verified UAC + Common-Controls manifest, 0 `GENERIC_WRITE` in `io`/`diagnostics`). Mandatory code review caught & fixed 3 Critical + 4 High + 6 Medium issues (Zustand selection reactivity, `BufWriter::flush()` error propagation, CLI `\\.\X:` volume GUID resolution, `close_session()` session-ID bump, BitLocker HRESULT mask, NTFS `$ATTRIBUTE_LIST` VCN check, FAT32/exFAT 16 MB dir cap).

## Verification
- `cargo test --workspace --offline`: **17/17 passed** (unit + synthetic NTFS/FAT32/exFAT + overwrite guard + sanitizer + 200k benchmark + preview security).
- `cargo clippy --workspace --offline -- -D warnings`: **0 warnings**.
- `cargo build --release -p trecovery --features portable --offline`: **3.48 MB** binary verified.
- **Pending local user step:** Run `pnpm --dir ui install && pnpm --dir ui build` (skipped because `pnpm --dir ui install` permission was declined earlier) before running `.\scripts\build-release.ps1` to embed the compiled React UI bundle.

## Next
- Run `pnpm --dir ui install && pnpm --dir ui build` and smoke-test `pnpm tauri dev` / `.\scripts\build-release.ps1` on a real USB drive.
- Commit initial MVP v1 implementation when ready.
