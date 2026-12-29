//! Fail-closed same-volume overwrite guard, capacity/FS limit validator, and strict Windows path sanitizer.

use crate::diagnostics::FilesystemType;
use crate::error::{RecoveryError, Result};
use crate::io::{normalize_volume_guid, strip_trailing_backslash};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FAT32_MAX_FILE_BYTES: u64 = 4_294_967_295; // 4 GiB - 1

/// Validation outcome returned to CLI/UI before confirming recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationCheck {
    pub allowed: bool,
    pub error_code: Option<String>,
    pub message: Option<String>,
    pub destination_volume_guid: Option<String>,
    pub free_bytes: Option<u64>,
    pub destination_fs: Option<FilesystemType>,
}

/// Validates a recovery destination against the active source volume GUID, UNC block,
/// available free space, and destination filesystem max file size (backward-compatible 5-arg API).
pub fn validate_destination(
    source_volume_guid: Option<&str>,
    dest_path: &Path,
    required_bytes: u64,
    max_single_file_bytes: u64,
    largest_file_name: Option<&str>,
) -> Result<DestinationCheck> {
    validate_destination_with_disk(
        source_volume_guid,
        None,
        dest_path,
        required_bytes,
        max_single_file_bytes,
        largest_file_name,
    )
}

/// Validates a recovery destination against BOTH `source_volume_guid` AND `source_physical_disk`
/// (fail-closed physical-disk intersection guard required for unmounted GPT/APFS partitions).
pub fn validate_destination_with_disk(
    source_volume_guid: Option<&str>,
    source_physical_disk: Option<u32>,
    dest_path: &Path,
    required_bytes: u64,
    max_single_file_bytes: u64,
    largest_file_name: Option<&str>,
) -> Result<DestinationCheck> {
    validate_destination_with_disk_resolver(
        source_volume_guid,
        source_physical_disk,
        dest_path,
        required_bytes,
        max_single_file_bytes,
        largest_file_name,
        resolve_volume_physical_disks,
    )
}

/// Testable core implementation of `validate_destination_with_disk` accepting an injectable
/// physical-disk extent resolver.
pub fn validate_destination_with_disk_resolver<F>(
    source_volume_guid: Option<&str>,
    source_physical_disk: Option<u32>,
    dest_path: &Path,
    required_bytes: u64,
    max_single_file_bytes: u64,
    largest_file_name: Option<&str>,
    resolve_disks: F,
) -> Result<DestinationCheck>
where
    F: Fn(&str) -> Result<Vec<u32>>,
{
    let raw_str = dest_path.to_string_lossy();
    if is_unc_path(&raw_str) {
        return Err(RecoveryError::UncDestinationNotAllowed);
    }

    // Resolve destination volume GUID (fail-closed on Windows).
    let dest_guid = resolve_path_volume_guid(dest_path)?;

    // Hard Overwrite Guard #1: block whenever live source volume GUID matches destination volume GUID.
    if let Some(src_guid) = source_volume_guid {
        let norm_src = normalize_volume_guid(src_guid);
        if norm_src == dest_guid {
            return Err(RecoveryError::SameVolumeDestination);
        }
    }

    // Hard Overwrite Guard #2 (fail-closed): when scanning an unmounted physical-disk partition,
    // block ANY destination whose underlying physical disk extent intersects `source_physical_disk`.
    if let Some(src_disk) = source_physical_disk {
        let dest_disks = resolve_disks(&dest_guid)?;
        if dest_disks.is_empty() {
            return Err(RecoveryError::DestinationGuardFailed(
                "destination physical disk extents could not be resolved (fail-closed)".into(),
            ));
        }
        if dest_disks.contains(&src_disk) {
            return Err(RecoveryError::SameVolumeDestination);
        }
    }

    let (free_bytes, dest_fs) = query_destination_space_and_fs(&dest_guid);

    if let Some(avail) = free_bytes {
        if required_bytes > avail {
            return Err(RecoveryError::DestinationTooSmall {
                required: required_bytes,
                available: avail,
            });
        }
    }

    if dest_fs == Some(FilesystemType::Fat32) && max_single_file_bytes > FAT32_MAX_FILE_BYTES {
        return Err(RecoveryError::FileTooLargeForTargetFs {
            name: largest_file_name.unwrap_or("file").to_string(),
            size: max_single_file_bytes,
            limit: FAT32_MAX_FILE_BYTES,
        });
    }

    Ok(DestinationCheck {
        allowed: true,
        error_code: None,
        message: None,
        destination_volume_guid: Some(dest_guid),
        free_bytes,
        destination_fs: dest_fs,
    })
}

/// Fail-closed resolver returning ALL physical disk numbers backing a mounted Windows volume GUID
/// (`\\?\volume{...}\`). Strips trailing backslash before calling `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`
/// and dynamically resizes on `ERROR_MORE_DATA` (no `.min(8)` truncation).
#[cfg(windows)]
pub fn resolve_volume_physical_disks(dest_guid: &str) -> Result<Vec<u32>> {
    use crate::diagnostics::windows_enumerator::query_disk_extents_full;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let dev_path = strip_trailing_backslash(dest_guid);
    let wide: Vec<u16> = OsStr::new(dev_path).encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| {
        RecoveryError::DestinationGuardFailed(format!(
            "cannot query physical disks for destination volume '{dev_path}': {e}"
        ))
    })?;

    let extents = query_disk_extents_full(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }

    let Some(extents) = extents else {
        return Err(RecoveryError::DestinationGuardFailed(format!(
            "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS failed for destination '{dev_path}' (fail-closed)"
        )));
    };
    if extents.is_empty() {
        return Err(RecoveryError::DestinationGuardFailed(format!(
            "destination volume '{dev_path}' reported 0 physical disk extents (fail-closed)"
        )));
    }

    let mut disks = Vec::with_capacity(extents.len());
    for ext in extents {
        if !disks.contains(&ext.disk_number) {
            disks.push(ext.disk_number);
        }
    }
    Ok(disks)
}

#[cfg(not(windows))]
pub fn resolve_volume_physical_disks(_dest_guid: &str) -> Result<Vec<u32>> {
    Ok(Vec::new())
}

/// Returns true if `path` is a UNC / network path (`\\server\share` or `\\?\UNC\...`).
pub fn is_unc_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.starts_with(r"\\?\UNC\") || trimmed.starts_with(r"\\?\unc\") {
        return true;
    }
    if trimmed.starts_with(r"\\")
        && !trimmed.starts_with(r"\\?\")
        && !trimmed.starts_with(r"\\.\")
    {
        return true;
    }
    false
}

/// Resolves the canonical lowercase Windows Volume GUID (`\\?\volume{...}\`) for `path`
/// (walking up to the nearest existing ancestor if `path` does not yet exist) using
/// `GetFinalPathNameByHandleW(VOLUME_NAME_GUID)` so junctions, symlinks, and `SUBST`
/// drives are resolved in one atomic kernel call.
#[cfg(windows)]
pub fn resolve_path_volume_guid(path: &Path) -> Result<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_GUID,
    };

    let existing = nearest_existing_ancestor(path).ok_or_else(|| {
        RecoveryError::DestinationGuardFailed(format!(
            "no existing parent directory found for '{}'",
            path.display()
        ))
    })?;

    let wide: Vec<u16> = OsStr::new(&existing)
        .encode_wide()
        .chain(Some(0))
        .collect();

    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|e| {
        RecoveryError::DestinationGuardFailed(format!(
            "cannot open destination ancestor '{}': {e}",
            existing.display()
        ))
    })?;

    let mut out = vec![0u16; 1024];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut out, VOLUME_NAME_GUID) };
    unsafe {
        let _ = CloseHandle(handle);
    }

    if len == 0 || (len as usize) >= out.len() {
        return Err(RecoveryError::DestinationGuardFailed(
            "GetFinalPathNameByHandleW failed to resolve volume GUID (fail-closed)".into(),
        ));
    }

    let resolved = std::ffi::OsString::from_wide(&out[..len as usize])
        .to_string_lossy()
        .into_owned();

    if is_unc_path(&resolved) {
        return Err(RecoveryError::UncDestinationNotAllowed);
    }

    // Extract canonical `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\` prefix (49 chars).
    if resolved.len() >= 49
        && resolved[..11].eq_ignore_ascii_case(r"\\?\Volume{")
        && resolved.as_bytes()[47] == b'}'
        && resolved.as_bytes()[48] == b'\\'
    {
        return Ok(normalize_volume_guid(&resolved[..49]));
    }

    Err(RecoveryError::DestinationGuardFailed(format!(
        "unexpected resolved volume prefix: {resolved}"
    )))
}

#[cfg(not(windows))]
pub fn resolve_path_volume_guid(_path: &Path) -> Result<String> {
    Ok("\\\\?\\volume{00000000-0000-0000-0000-000000000000}\\".into())
}

/// Checks whether an existing path is a Windows reparse point (junction or symlink) without following it.
#[cfg(windows)]
pub fn is_reparse_point(path: &Path) -> Result<bool> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };

    const ERR_FILE_NOT_FOUND: u32 = 2;
    const ERR_PATH_NOT_FOUND: u32 = 3;

    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError().0 };
        if err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND {
            return Ok(false);
        }
        return Err(RecoveryError::DestinationGuardFailed(format!(
            "GetFileAttributesW failed for '{}' with Win32 error {err} (fail-closed)",
            path.display()
        )));
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

#[cfg(not(windows))]
pub fn is_reparse_point(_path: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(windows)]
fn query_destination_space_and_fs(dest_guid: &str) -> (Option<u64>, Option<FilesystemType>) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumeInformationW};

    let wide: Vec<u16> = OsStr::new(dest_guid).encode_wide().chain(Some(0)).collect();
    let mut free_avail: u64 = 0;
    let free = unsafe {
        if GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free_avail), None, None).is_ok() {
            Some(free_avail)
        } else {
            None
        }
    };

    let mut fs_buf = [0u16; 64];
    let fs = unsafe {
        if GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_buf),
        )
        .is_ok()
        {
            let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            let name = std::ffi::OsString::from_wide(&fs_buf[..len])
                .to_string_lossy()
                .into_owned();
            Some(FilesystemType::from_win32_name(&name))
        } else {
            None
        }
    };

    (free, fs)
}

#[cfg(not(windows))]
fn query_destination_space_and_fs(_dest_guid: &str) -> (Option<u64>, Option<FilesystemType>) {
    (None, None)
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Sanitizes a single path segment strictly BEFORE ever constructing a `\\?\` extended-length path.
/// - Strips illegal Windows chars (`<>:"/\|?*`), NUL, C0 controls, and BiDi override characters.
/// - Strips trailing dots `.` and trailing spaces `' '` ("MagicDot" defense).
/// - Rejects `.` and `..`.
/// - Prefixes all Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
///   `LPT1`-`LPT9`, `CONIN$`, `CONOUT$`, with or without extensions).
pub fn sanitize_component(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .filter(|&c| !is_bidi_or_control(c))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            _ => c,
        })
        .collect();

    // Trim leading/trailing whitespace and trailing dots ("MagicDot" under \\?\)
    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }
    cleaned = cleaned.trim_start_matches(' ').to_string();

    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "_unnamed".to_string();
    }

    // Clamp single component length safely to 200 chars to keep room for collision suffixes
    if cleaned.chars().count() > 200 {
        cleaned = cleaned.chars().take(200).collect();
        while cleaned.ends_with('.') || cleaned.ends_with(' ') {
            cleaned.pop();
        }
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            return "_unnamed".to_string();
        }
    }

    if is_reserved_windows_name(&cleaned) {
        cleaned.insert(0, '_');
    }

    cleaned
}

/// Sanitizes a relative directory path into safe individual segments.
pub fn sanitize_relative_segments(rel_dir: &str) -> Vec<String> {
    rel_dir
        .split(['\\', '/'])
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(sanitize_component)
        .collect()
}

/// Converts a normal absolute Windows path into `\\?\` extended-length form to support >260 char paths.
/// Callers MUST sanitize every path component with `sanitize_component` beforehand!
pub fn to_extended_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    PathBuf::from(format!(r"\\?\{s}"))
}

fn is_bidi_or_control(c: char) -> bool {
    let u = c as u32;
    u < 0x20
        || u == 0x7F
        || matches!(u, 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
}

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
