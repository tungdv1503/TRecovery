<#
.SYNOPSIS
  Builds TRecovery MVP v1 release artifacts (Portable .exe, NSIS .exe, WiX .msi) with verification.
#>
[CmdletBinding()]
param(
    [switch]$SkipInstallers
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "==> [1/6] Running Rust workspace tests & clippy..." -ForegroundColor Cyan
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
    cargo clippy --workspace -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

    Write-Host "==> [2/6] Building React/TypeScript frontend (ui/)..." -ForegroundColor Cyan
    if (-not (Test-Path "ui\node_modules")) {
        pnpm --dir ui install
        if ($LASTEXITCODE -ne 0) { throw "pnpm --dir ui install failed" }
    }
    pnpm --dir ui build
    if ($LASTEXITCODE -ne 0) { throw "ui build failed" }

    $OutDir = Join-Path $RepoRoot "dist\release"
    if (Test-Path $OutDir) {
        Write-Host "==> Cleaning previous artifacts in dist\release\..." -ForegroundColor DarkCyan
        Remove-Item -Path (Join-Path $OutDir "*") -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

    if (-not $SkipInstallers) {
        # Clear stale installer bundles from earlier versions so they are not copied into dist\release\
        foreach ($bundleDir in @("target\release\bundle\nsis", "target\release\bundle\msi")) {
            $fullBundleDir = Join-Path $RepoRoot $bundleDir
            if (Test-Path $fullBundleDir) {
                Remove-Item -Path (Join-Path $fullBundleDir "*") -Recurse -Force
            }
        }

        Write-Host "==> [3/6] Building Windows Installers (NSIS .exe + WiX .msi)..." -ForegroundColor Cyan
        pnpm tauri build --bundles nsis msi
        if ($LASTEXITCODE -ne 0) { throw "tauri installer build failed" }

        Get-ChildItem "target\release\bundle\nsis\*.exe","target\release\bundle\msi\*.msi" -ErrorAction SilentlyContinue |
            Copy-Item -Destination $OutDir -Force
    }

    Write-Host "==> [4/6] Building standalone Portable executable (--features portable)..." -ForegroundColor Cyan
    pnpm tauri build --no-bundle --features portable
    if ($LASTEXITCODE -ne 0) { throw "portable build failed" }

    $PortableSrc = Join-Path $RepoRoot "target\release\TRecovery.exe"
    $PortableDst = Join-Path $OutDir "TRecovery.exe"
    Copy-Item $PortableSrc $PortableDst -Force

    Write-Host "==> [5/6] Verifying binary footprint & embedded UAC/Common-Controls manifest..." -ForegroundColor Cyan
    $SizeMB = [math]::Round((Get-Item $PortableDst).Length / 1MB, 2)
    Write-Host "    Portable binary size: $SizeMB MB"
    if ($SizeMB -gt 15.0) {
        Write-Warning "Portable binary ($SizeMB MB) exceeded 15 MB target!"
    }

    # Inspect embedded manifest XML directly inside binary resource section
    $RawAscii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($PortableDst))
    if ($RawAscii -notmatch 'level="requireAdministrator"') {
        throw "Embedded manifest verification FAILED: missing requireAdministrator!"
    }
    if ($RawAscii -notmatch 'Microsoft\.Windows\.Common-Controls') {
        throw "Embedded manifest verification FAILED: missing Microsoft.Windows.Common-Controls v6!"
    }
    Write-Host "    Manifest verified: requireAdministrator + Common-Controls v6 present." -ForegroundColor Green

    Write-Host "==> [6/6] Generating SHA256SUMS.txt..." -ForegroundColor Cyan
    $Checksums = Get-ChildItem $OutDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($_.Name)"
    }
    $Checksums | Set-Content -Encoding UTF8 (Join-Path $OutDir "SHA256SUMS.txt")
    Write-Host "Release artifacts ready in: $OutDir" -ForegroundColor Green
}
finally {
    Pop-Location
}
