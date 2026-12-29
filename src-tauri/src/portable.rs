//! Portable mode WebView2 User Data Folder isolation, writability probing, and reparse-safe cleanup.

use std::path::{Path, PathBuf};
use trecovery_core::recovery::{
    is_reparse_point, resolve_path_volume_guid, resolve_volume_physical_disks,
};

/// Compiled-in Portable flag (never inferred from executable filename).
pub const IS_PORTABLE_BUILD: bool = cfg!(feature = "portable");

/// Resolved WebView2 runtime directory configuration.
pub struct PortableUdfConfig {
    pub custom_data_dir: Option<PathBuf>,
    pub udf_volume_guid: Option<String>,
    pub udf_physical_disks: Vec<u32>,
}

/// Resolves WebView2 `data_directory` before the main window is created so Portable runs from USB
/// never touch `%LOCALAPPDATA%` on `C:\`.
pub fn prepare_webview_udf() -> Result<PortableUdfConfig, String> {
    let cli_override = parse_cli_data_dir();
    let base_dir = if let Some(dir) = cli_override {
        Some(dir)
    } else if IS_PORTABLE_BUILD {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or_else(|| "Cannot determine executable directory for Portable mode".to_string())?;
        Some(exe_dir.join(".trecovery-runtime"))
    } else {
        None
    };

    if let Some(runtime_root) = base_dir {
        if let Err(err) = ensure_writable_dir(&runtime_root) {
            return Err(format!(
                "Portable runtime folder '{}' is not writable ({err}).\n\n\
                 If running from a write-protected USB drive, relaunch with:\n\
                 TRecovery.exe --webview-data-dir <writable-folder-on-another-drive>",
                runtime_root.display()
            ));
        }

        // Safely reap stale dead-PID directories without ever following reparse points/junctions.
        reap_stale_pid_dirs(&runtime_root);

        let pid_dir = runtime_root.join(format!("pid-{}", std::process::id()));
        std::fs::create_dir_all(&pid_dir).map_err(|e| {
            format!(
                "Failed to create WebView2 runtime folder '{}': {e}",
                pid_dir.display()
            )
        })?;

        let guid = resolve_path_volume_guid(&pid_dir).ok();
        let disks = guid
            .as_deref()
            .and_then(|g| resolve_volume_physical_disks(g).ok())
            .unwrap_or_default();
        return Ok(PortableUdfConfig {
            custom_data_dir: Some(pid_dir),
            udf_volume_guid: guid,
            udf_physical_disks: disks,
        });
    }

    // Standard installed mode: record %LOCALAPPDATA%'s Volume GUID + physical disks so Screen 1 can warn.
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let guid = local_app_data
        .as_deref()
        .and_then(|p| resolve_path_volume_guid(p).ok());
    let disks = guid
        .as_deref()
        .and_then(|g| resolve_volume_physical_disks(g).ok())
        .unwrap_or_default();

    Ok(PortableUdfConfig {
        custom_data_dir: None,
        udf_volume_guid: guid,
        udf_physical_disks: disks,
    })
}

/// Checks if the current Windows process token is elevated (Administrator).
#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut out_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut out_len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

/// Shows a native Windows error dialog before Tauri/WebView2 initializes (e.g. write-protected USB).
#[cfg(windows)]
pub fn show_native_error_dialog(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let w_title: Vec<u16> = OsStr::new(title).encode_wide().chain(Some(0)).collect();
    let w_msg: Vec<u16> = OsStr::new(message).encode_wide().chain(Some(0)).collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(w_msg.as_ptr()),
            PCWSTR(w_title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
pub fn show_native_error_dialog(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}

fn parse_cli_data_dir() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--webview-data-dir" {
            return args.next().map(PathBuf::from);
        }
    }
    None
}

fn ensure_writable_dir(dir: &Path) -> std::io::Result<()> {
    if is_reparse_point(dir).unwrap_or(true) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to use reparse point as WebView2 runtime root",
        ));
    }
    std::fs::create_dir_all(dir)?;
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    std::fs::write(&probe, b"ok")?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

fn reap_stale_pid_dirs(runtime_root: &Path) {
    let current_name = format!("pid-{}", std::process::id());
    let Ok(entries) = std::fs::read_dir(runtime_root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("pid-") || name_str == current_name {
            continue;
        }
        // Strictly refuse to follow or delete any reparse point / junction!
        if is_reparse_point(&path).unwrap_or(true) {
            continue;
        }
        let _ = remove_dir_no_reparse(&path, 0);
    }
}

fn remove_dir_no_reparse(dir: &Path, depth: usize) -> std::io::Result<()> {
    if depth > 12 || is_reparse_point(dir).unwrap_or(true) {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if is_reparse_point(&path).unwrap_or(true) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            let _ = remove_dir_no_reparse(&path, depth + 1);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    let _ = std::fs::remove_dir(dir);
    Ok(())
}
