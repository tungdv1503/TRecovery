//! De-elevated Explorer launcher via Windows Desktop Shell COM (`IShellWindows` / `IShellDispatch2`).
//! Prevents UAC breakout when opening the recovered folder from an elevated Administrator process.

use crate::error::{ApiError, ApiResult};
use std::path::Path;

#[cfg(windows)]
pub fn open_folder_deelevated(dir: &Path) -> ApiResult<()> {
    use windows::core::{Interface, BSTR, VARIANT};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, IServiceProvider,
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellWindows, ShellWindows,
        SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if !dir.is_dir() {
        return Err(ApiError::new(
            "DIR_NOT_FOUND",
            "Recovery destination directory no longer exists",
        ));
    }
    let raw_dir = dir.to_string_lossy();
    let clean_dir = raw_dir.strip_prefix(r"\\?\").unwrap_or(&raw_dir).to_string();

    unsafe {
        let com_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let result = (|| -> windows::core::Result<()> {
            let shell_windows: IShellWindows =
                CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
            let mut hwnd: i32 = 0;
            let empty = VARIANT::default();
            let desktop_disp: IDispatch = shell_windows.FindWindowSW(
                &empty,
                &empty,
                SWC_DESKTOP,
                &mut hwnd,
                SWFO_NEEDDISPATCH,
            )?;

            let service_provider: IServiceProvider = desktop_disp.cast()?;
            let shell_browser: IShellBrowser =
                service_provider.QueryService(&SID_STopLevelBrowser)?;
            let shell_view = shell_browser.QueryActiveShellView()?;
            let view_disp: IDispatch = shell_view.GetItemObject(SVGIO_BACKGROUND)?;
            let folder_view: IShellFolderViewDual = view_disp.cast()?;
            let app_disp: IDispatch = folder_view.Application()?;
            let shell_dispatch: IShellDispatch2 = app_disp.cast()?;

            // Pass directory directly to ShellExecute("open") so spaces/commas need no quoting.
            let file = BSTR::from(clean_dir);
            let args = VARIANT::default();
            let vdir = VARIANT::default();
            let vop = VARIANT::from(BSTR::from("open"));
            let vshow = VARIANT::from(SW_SHOWNORMAL.0);

            shell_dispatch.ShellExecute(&file, &args, &vdir, &vop, &vshow)?;
            Ok(())
        })();
        // Only call CoUninitialize if CoInitializeEx succeeded on this thread.
        if com_init.is_ok() {
            CoUninitialize();
        }

        // Never fall back to elevated explorer.exe! Return a clean error so UI offers Copy Path.
        result.map_err(|e| {
            ApiError::new(
                "OPEN_FOLDER_UNAVAILABLE",
                format!("Could not open Explorer de-elevated ({e}); copy the destination path instead"),
            )
        })
    }
}

#[cfg(not(windows))]
pub fn open_folder_deelevated(_dir: &Path) -> ApiResult<()> {
    Err(ApiError::new(
        "OPEN_FOLDER_UNAVAILABLE",
        "Explorer launch is only supported on Windows",
    ))
}
