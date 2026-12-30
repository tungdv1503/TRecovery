//! Application status, session lifecycle (USB Safe Eject), and de-elevated Explorer launch commands.

use crate::deelevate::open_folder_deelevated;
use crate::error::{ApiError, ApiResult};
use crate::portable::{is_process_elevated, IS_PORTABLE_BUILD};
use crate::state::{AppState, JobState};
use serde::Serialize;
use std::sync::atomic::Ordering;
use tauri::State;

#[derive(Debug, Clone, Serialize)]
pub struct AppStatus {
    pub app_version: String,
    pub is_elevated: bool,
    pub is_portable: bool,
    pub udf_volume_guid: Option<String>,
    pub udf_physical_disks: Vec<u32>,
}

#[tauri::command]
pub async fn get_app_status(state: State<'_, AppState>) -> ApiResult<AppStatus> {
    let udf_volume_guid = state.udf_volume_guid.read().await.clone();
    let udf_physical_disks = state.udf_physical_disks.read().await.clone();
    Ok(AppStatus {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        is_elevated: is_process_elevated(),
        is_portable: IS_PORTABLE_BUILD,
        udf_volume_guid,
        udf_physical_disks,
    })
}

/// Releases the active `ScanSession` and closes all pooled Win32 raw volume handles so USB Safe Eject works.
#[tauri::command]
pub async fn close_session(state: State<'_, AppState>) -> ApiResult<()> {
    {
        let job = state.job.lock().await;
        match &*job {
            JobState::Scanning { cancel, .. } => {
                cancel.store(true, Ordering::Relaxed);
            }
            JobState::Recovering { .. } => {
                return Err(ApiError::job_in_progress(
                    "Cannot close session while recovery is running; cancel recovery first",
                ));
            }
            JobState::Idle => {}
        }
    }
    // Bump monotonic session ID so an in-flight cancelling scan cannot re-commit ActiveSession
    // after close_session() returns (prevents leaked Win32 handles blocking USB Safe Eject).
    let _ = state.allocate_session_id();
    let mut active = state.active_session.write().await;
    *active = None;
    Ok(())
}

/// Parameterless command opening ONLY the server-recorded last recovery directory via de-elevated Explorer.
#[tauri::command]
pub async fn open_last_recovery_dir(state: State<'_, AppState>) -> ApiResult<()> {
    let dir = state
        .last_recovery_dir
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new("NO_RECOVERY_DIR", "No completed recovery folder yet"))?;

    tokio::task::spawn_blocking(move || open_folder_deelevated(&dir))
        .await
        .map_err(|_| ApiError::new("INTERNAL_ERROR", "Explorer launcher task failed"))?
}
