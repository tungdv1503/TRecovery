# TRecovery — Deployment, Portable Usage & Code Signing Guide

## 1. Distribution Artifacts

Running `.\scripts\build-release.ps1` produces verified Windows x64 artifacts in `dist/release/`:

| Artifact | Purpose | Notes |
| :--- | :--- | :--- |
| `TRecovery-portable-x64.exe` | **Recommended for active data loss.** Run directly from a separate USB drive or non-affected volume. | Compiled with `--features portable`. Isolates WebView2 runtime cache to `<exe_dir>\.trecovery-runtime\pid-<N>`. Writes zero Registry keys and zero files to `%LOCALAPPDATA%` on `C:\`. |
| `TRecovery_*_x64-setup.exe` | NSIS standard Windows installer | Installs to `Program Files`; auto-elevates via embedded `requireAdministrator` manifest. |
| `TRecovery_*_x64_en-US.msi` | WiX enterprise MSI installer | Supports unattended/GPO deployments. |
| `SHA256SUMS.txt` | Cryptographic integrity manifest | Publish alongside every release. |

---

## 2. Portable USB Data-Safety Protocol

1. **Never download or extract TRecovery onto the drive where files were deleted.** Place `TRecovery-portable-x64.exe` on a separate USB flash drive (NTFS recommended for elevated WebView2 ACL compatibility) or secondary partition.
2. **Hardware write-protected rescue USBs:** If running from a read-only USB stick, pass a writable off-target folder for WebView2's temporary runtime:
   ```powershell
   .\TRecovery-portable-x64.exe --webview-data-dir E:\trecovery-runtime
   ```
   TRecovery explicitly probes writability and refuses to silently fall back to `C:\Users\...\AppData\Local`.
3. **Runtime Safety Warning:** Screen 1 compares the active WebView2 runtime Volume GUID against the drive selected for scanning and displays a red overwrite banner if they match.

---

## 3. Prerequisites on Target Machines

- **Windows 10 (21H2+) or Windows 11 (x64)** — WebView2 Evergreen Runtime ships preinstalled.
- **Administrator Privileges** — Automatically requested by the embedded UAC manifest (`requireAdministrator`).

---

## 4. Code Signing (Microsoft Azure Trusted Signing)

Because TRecovery opens raw Windows volumes (`\\?\Volume{GUID}`) with Administrator privileges, unsigned executables trigger Windows SmartScreen and heuristic Antivirus alerts.

Before public distribution, sign all `.exe` and `.msi` outputs using **Microsoft Azure Trusted Signing** (affordable, fast SmartScreen reputation) in CI:

```powershell
# Load signing credentials exclusively from CI environment secrets (never commit keys):
# AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET
signtool.exe sign /v /debug /fd SHA256 `
  /tr "http://timestamp.acs.microsoft.com" /td SHA256 `
  /dlib "$env:TRUSTED_SIGNING_DLIB_PATH" `
  /dmdf "signing-metadata.json" `
  "dist\release\TRecovery-portable-x64.exe"
```

---

## 5. Future Hardening Roadmap (Phase 2 & Phase 3)

- **Phase 2:** Plug-in Deep Scan File Carving (`ScanMode::DeepCarve`) for JPEG/PNG/PDF/DOCX/MP4 signatures + NTFS `$ATTRIBUTE_LIST (0x20)` VCN stitching.
- **Phase 3:** Split elevated single-process architecture into a non-elevated Tauri/WebView2 UI process + minimal elevated read-only broker service over an ACL'd Windows Named Pipe, plus Recycle Bin / Volume Shadow Copy (VSS) fallback.
