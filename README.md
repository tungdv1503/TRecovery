# TRecovery

Lightweight (`<= 15 MB`), memory-safe Windows 10/11 desktop application for recovering permanently deleted files from **NTFS**, **FAT32**, **exFAT**, and external macOS **APFS** drives (live read-only browsing + CoW checkpoint deleted recovery + Deep Scan). Built with **Rust Core + Tauri v2 (React/TypeScript + Tailwind CSS)**.

## Features

- **Read-Only Quick Scan Engine (`trecovery-core`):**
  - **NTFS:** Fragmented `$MFT` data runs, USA fixup verification, unnamed `$DATA` selection (ignores `:Zone.Identifier` ADS), inline USA-fixed resident payloads, **`$ATTRIBUTE_LIST (0x20)` VCN-ordered multi-extent stitching**, sequence-aware deleted folder reconstruction (`seq`/`seq-1` + `_LostFiles`), RAM-only `$Bitmap` health scoring, bad-sector per-record fallback.
  - **FAT32:** 8.3 & checksum-verified deleted LFN reconstruction, cycle-safe BFS, Windows `DIR_FstClusHI` zeroing warning on >256 MB volumes.
  - **exFAT:** 32-bit FAT table chain traversal for live `NoFatChain == 0` folders, Allocation Bitmap health scoring, transparent fragmentation warnings.
  - **macOS APFS (External GPT Drives on Windows):** Pure-Rust CRC32-verified 512B/4Kn GPT parser + `SubRangeVolumeReader`, Fletcher-64 verification, `NXSB` Checkpoint Descriptor Ring, `Physical`/`Virtual` B-Tree + `OMAP` greatest-`<=` lookup, multi-volume `APSB` discovery, live file browsing (`j_drec_hashed_key_t` & `j_drec_key_t`, 8-byte aligned `INO_EXT_TYPE_DSTREAM`, sparse tails), O(1)-pruned CoW historical checkpoint diffing for deleted files, FileVault (`ApfsEncrypted`) & Apple `decmpfs` detection.
- **Deep Scan / File Carving Engine (`ScanMode::DeepCarve`):**
  - Sector-aligned 4 MB streaming carver with structural length/footer validators for **JPEG, PNG (`IEND`), GIF, WebP, BMP, PDF (`%%EOF`), ZIP & Office OOXML (`DOCX`/`XLSX`/`PPTX`), MP4/MOV (ISO BMFF atoms), MP3 (`ID3v2` + MPEG frames), WAV, 7z, and SQLite3**.
  - Rescues files from **Quick-Formatted drives**, corrupted `$MFT`/FAT tables, and **FAT32 drives >256 MB**; automatically skips live allocated NTFS clusters when `$Bitmap` is intact.
- **Hardware Diagnostics:** Mounted volume enumeration, physical-disk HDD/SSD/USB/SD detection (`IOCTL_STORAGE_QUERY_PROPERTY`), SSD TRIM warnings, and locked BitLocker (`-FVE-FS-`) detection.
- **High-Volume Pagination & RAM Preview:** `rayon`-accelerated filtering/sorting over 500k+ entries, O(1) "Select All Filtered", 60fps virtualized table (`@tanstack/react-virtual`), RAM-only raster image preview (`preview://`, 20 MB + `8192x8192` decompression-bomb cap, SVG excluded) and UTF-8 text preview (`get_text_preview` IPC).
- **Hard Overwrite Guard:** Fail-closed `GetFinalPathNameByHandleW(VOLUME_NAME_GUID)` check blocking same-volume and UNC loopback targets, free-space & FAT32 4 GiB validation, step-by-step reparse-point checks against Admin junction TOCTOU races, and full MagicDot/reserved-name/BiDi sanitization.
- **Bilingual UI:** Vietnamese + English (`vi`/`en`) instant switch.
- **Portable + Installer Distribution:** Standalone Portable `.exe` (`--features portable`) isolating WebView2 cache away from `C:\AppData`, plus NSIS `.exe` and WiX `.msi` installers.

## Quick Start

```powershell
# 1. Install Node/Tauri CLI and UI dependencies
pnpm install
pnpm --dir ui install

# 2. Run all Rust unit & synthetic disk-image E2E tests
cargo test --workspace
cargo clippy --workspace -- -D warnings

# 3. Run headless CLI diagnostics / disk-image recovery (`--mode quick` or `--mode deep`)
cargo run -p trecovery-cli -- list-volumes
cargo run -p trecovery-cli -- scan --target path\to\disk.img --mode deep

# 4. Build UI and launch desktop app (use elevated terminal for live raw volumes)
pnpm --dir ui build
pnpm tauri dev
```

## Build Single Installer (`.exe` / `.msi`) & Portable Binary

### Option 1: Build All Release Artifacts (Recommended)

Run the release script to execute tests, `clippy`, UI build, manifest verification (`requireAdministrator` + `Common-Controls` v6), and package all formats into `dist\release\`:

```powershell
# First-time UI dependency install
pnpm --dir ui install

# Build NSIS .exe, WiX .msi, Portable .exe, and SHA256SUMS.txt
.\scripts\build-release.ps1
```

Outputs in `dist\release\`:
- `TRecovery_1.0.0_x64-setup.exe` — Single-file **NSIS `.exe`** installer
- `TRecovery_1.0.0_x64_en-US.msi` — Single-file **WiX `.msi`** installer
- `TRecovery.exe` — Single-file standalone **Portable `.exe`** (USB-ready, zero install)
- `SHA256SUMS.txt` — Release SHA-256 checksums

### Option 2: Build One Specific Format Only

Ensure `pnpm --dir ui install` has been run at least once, then build the format you need:

```powershell
# Single NSIS installer (.exe) -> target\release\bundle\nsis\TRecovery_1.0.0_x64-setup.exe
pnpm tauri build --bundles nsis

# Single WiX installer (.msi) -> target\release\bundle\msi\TRecovery_1.0.0_x64_en-US.msi
pnpm tauri build --bundles msi

# Single standalone Portable executable (.exe) -> target\release\TRecovery.exe
pnpm tauri build --no-bundle --features portable
```

### Windows Build Notes

- **First-time bundler fetch:** Tauri automatically downloads NSIS / WiX Toolset on the first `--bundles nsis` or `--bundles msi` build (internet required once).
- **MSVC linker:** If `link.exe` is not on `PATH`, run the commands inside **x64 Native Tools Command Prompt for VS 2022**.
- **Code signing:** See [docs/deployment-guide.md](./docs/deployment-guide.md) for Portable USB best practices and Microsoft Azure Trusted Signing setup.

## License

Licensed under the [MIT License](./LICENSE). Copyright (c) 2026 TRecovery Contributors.
