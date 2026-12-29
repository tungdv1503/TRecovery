//! Single-flight Quick Scan orchestration with throttled progress channels and partial-result cancel.

use crate::error::{ApiError, ApiResult};
use crate::state::{ActiveSession, AppState, JobState};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::State;
use trecovery_core::fs::types::{CategoryStats, ScanProgress};
use trecovery_core::index::ScanSession;
use trecovery_core::io::{AlignedReader, VolumeReader};
use trecovery_core::scanner::{run_scan, ScanMode};

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub session_id: u64,
    pub mode: ScanMode,
    pub total_found: u64,
    pub category_counts: CategoryStats,
    pub cancelled: bool,
    pub bad_sector_warnings: u64,
}

#[tauri::command]
pub async fn start_scan(
    volume_guid: String,
    mode: Option<ScanMode>,
    on_event: Channel<ScanProgress>,
    state: State<'_, AppState>,
) -> ApiResult<ScanSummary> {
    let scan_mode = mode.unwrap_or(ScanMode::QuickScan);
    // Strictly validate `volume_guid` against server-side allowlist from `list_volumes()`.
    let volume_info = {
        let allow = state.allowed_volumes.read().await;
        allow.get(&volume_guid).cloned().ok_or_else(|| {
            ApiError::new(
                "VOLUME_NOT_ALLOWED",
                "Requested volume is not in the current enumerated volume list; refresh drives first",
            )
        })?
    };

    let session_id = state.allocate_session_id();
    let cancel = Arc::new(AtomicBool::new(false));

    // Enforce exclusive single-flight job transition.
    {
        let mut job = state.job.lock().await;
        match &*job {
            JobState::Recovering { .. } => {
                return Err(ApiError::job_in_progress(
                    "Cannot start a new scan while recovery is in progress",
                ));
            }
            JobState::Scanning {
                cancel: prev_cancel,
                ..
            } => {
                prev_cancel.store(true, Ordering::Relaxed);
                return Err(ApiError::job_in_progress(
                    "Previous scan is cancelling; retry in a moment",
                ));
            }
            JobState::Idle => {
                *job = JobState::Scanning {
                    session_id,
                    cancel: Arc::clone(&cancel),
                };
            }
        }
    }

    // Drop previous session before allocating new scan structures so peak RAM never doubles.
    {
        let mut active = state.active_session.write().await;
        *active = None;
    }

    let device_path = volume_info.device_path.clone();
    let canonical_guid = volume_info.volume_guid.clone();
    let cancel_worker = Arc::clone(&cancel);

    let scan_res = tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        let reader: Arc<dyn VolumeReader> = {
            let raw = trecovery_core::io::Win32VolumeReader::open(&device_path, &canonical_guid)?;
            Arc::new(AlignedReader::new(raw))
        };
        #[cfg(not(windows))]
        let reader: Arc<dyn VolumeReader> = {
            let _ = (&device_path, &canonical_guid);
            return Err(trecovery_core::RecoveryError::UnsupportedFilesystem(
                "Live volume scanning requires Windows".into(),
            ));
        };

        let output = run_scan(scan_mode, Arc::clone(&reader), cancel_worker, &|progress| {
            let _ = on_event.send(progress);
        })?;
        Ok::<_, trecovery_core::RecoveryError>((reader, ScanSession::from_output(output)))
    })
    .await;

    // Always transition job back to Idle when worker finishes.
    {
        let mut job = state.job.lock().await;
        if matches!(&*job, JobState::Scanning { session_id: sid, .. } if *sid == session_id) {
            *job = JobState::Idle;
        }
    }

    let (reader, session) = scan_res
        .map_err(|_| ApiError::new("INTERNAL_ERROR", "Scan worker panicked"))?
        .map_err(ApiError::from)?;

    let summary = ScanSummary {
        session_id,
        mode: scan_mode,
        total_found: session.len() as u64,
        category_counts: session.category_counts(),
        cancelled: session.cancelled,
        bad_sector_warnings: session.bad_sector_warnings,
    };

    // Commit ONLY if no newer session superseded this scan.
    if state.current_session_counter() == session_id + 1 {
        let mut active = state.active_session.write().await;
        *active = Some(ActiveSession {
            session_id,
            volume_info,
            reader,
            session: Arc::new(session),
        });
    }

    Ok(summary)
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, AppState>) -> ApiResult<()> {
    let job = state.job.lock().await;
    if let JobState::Scanning { cancel, .. } = &*job {
        cancel.store(true, Ordering::Relaxed);
    }
    Ok(())
}
