//! Destination validation and safe streaming recovery IPC commands bound strictly to ActiveSession.

use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, JobState};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::State;
use trecovery_core::index::SelectionSpec;
use trecovery_core::recovery::{
    recover_entries as core_recover_entries,
    validate_destination_with_disk as core_validate_destination_with_disk, DestinationCheck,
    RecoveryProgress, RecoveryReport,
};

#[derive(Debug, Clone, Deserialize)]
pub struct RecoverRequest {
    pub session_id: u64,
    pub dest_path: String,
    pub selection: SelectionSpec,
    pub preserve_tree: bool,
}

/// Validates destination strictly against `AppState.active_session` (no untrusted frontend `volume_id`!).
#[tauri::command]
pub async fn validate_destination(
    session_id: u64,
    dest_path: String,
    selection: SelectionSpec,
    state: State<'_, AppState>,
) -> ApiResult<DestinationCheck> {
    let (session, reader) = {
        let guard = state.active_session.read().await;
        let Some(active) = guard.as_ref() else {
            return Err(ApiError::stale_session());
        };
        if active.session_id != session_id {
            return Err(ApiError::stale_session());
        }
        (Arc::clone(&active.session), Arc::clone(&active.reader))
    };

    tokio::task::spawn_blocking(move || {
        let (_count, required_bytes, max_file_size, largest_name) =
            session.selection_stats(&selection);
        let path = PathBuf::from(&dest_path);
        match core_validate_destination_with_disk(
            reader.volume_guid(),
            reader.physical_disk_number(),
            &path,
            required_bytes,
            max_file_size,
            largest_name.as_deref(),
        ) {
            Ok(check) => Ok(check),
            Err(err) => {
                let api_err = ApiError::from(err);
                Ok(DestinationCheck {
                    allowed: false,
                    error_code: Some(api_err.code),
                    message: Some(api_err.message),
                    destination_volume_guid: None,
                    free_bytes: None,
                    destination_fs: None,
                })
            }
        }
    })
    .await
    .map_err(|_| ApiError::new("INTERNAL_ERROR", "Destination validation task failed"))?
}

#[tauri::command]
pub async fn recover_entries(
    req: RecoverRequest,
    on_event: Channel<RecoveryProgress>,
    state: State<'_, AppState>,
) -> ApiResult<RecoveryReport> {
    let (session, reader) = {
        let guard = state.active_session.read().await;
        let Some(active) = guard.as_ref() else {
            return Err(ApiError::stale_session());
        };
        if active.session_id != req.session_id {
            return Err(ApiError::stale_session());
        }
        (Arc::clone(&active.session), Arc::clone(&active.reader))
    };

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut job = state.job.lock().await;
        match &*job {
            JobState::Idle => {
                *job = JobState::Recovering {
                    session_id: req.session_id,
                    cancel: Arc::clone(&cancel),
                };
            }
            _ => {
                return Err(ApiError::job_in_progress(
                    "Another scan or recovery operation is currently running",
                ));
            }
        }
    }

    let dest_root = PathBuf::from(&req.dest_path);
    let dest_for_record = dest_root.clone();
    let cancel_worker = Arc::clone(&cancel);

    let recover_res = tokio::task::spawn_blocking(move || {
        core_recover_entries(
            &session,
            reader.as_ref(),
            &req.selection,
            &dest_root,
            req.preserve_tree,
            &cancel_worker,
            &|progress| {
                let _ = on_event.send(progress);
            },
        )
    })
    .await;

    {
        let mut job = state.job.lock().await;
        if matches!(&*job, JobState::Recovering { session_id: sid, .. } if *sid == req.session_id) {
            *job = JobState::Idle;
        }
    }

    let report = recover_res
        .map_err(|_| ApiError::new("INTERNAL_ERROR", "Recovery worker panicked"))?
        .map_err(ApiError::from)?;

    if report.succeeded > 0 {
        let mut last = state.last_recovery_dir.write().await;
        *last = Some(dest_for_record);
    }

    Ok(report)
}

#[tauri::command]
pub async fn cancel_recovery(state: State<'_, AppState>) -> ApiResult<()> {
    let job = state.job.lock().await;
    if let JobState::Recovering { cancel, .. } = &*job {
        cancel.store(true, Ordering::Relaxed);
    }
    Ok(())
}
