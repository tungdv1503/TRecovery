//! Volume discovery IPC command populating the server-side `allowed_volumes` allowlist.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use tauri::State;
use trecovery_core::diagnostics::{list_volumes as core_list_volumes, VolumeInfo};

#[tauri::command]
pub async fn list_volumes(state: State<'_, AppState>) -> ApiResult<Vec<VolumeInfo>> {
    let volumes = tokio::task::spawn_blocking(core_list_volumes)
        .await
        .map_err(|_| ApiError::new("INTERNAL_ERROR", "Volume enumeration task panicked"))?
        .map_err(ApiError::from)?;

    let mut allow = state.allowed_volumes.write().await;
    allow.clear();
    for v in &volumes {
        allow.insert(v.volume_guid.clone(), v.clone());
    }

    Ok(volumes)
}
