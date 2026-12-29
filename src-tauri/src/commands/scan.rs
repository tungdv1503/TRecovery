//! Single-flight Quick Scan & Deep Scan orchestration with server-side encryption gate,
//! PhysicalDriveN hot-swap TOCTOU re-verification, throttled progress channels, and partial-result cancel.

use crate::error::{ApiError, ApiResult};
use crate::state::{ActiveSession, AppState, JobState};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::State;
use trecovery_core::diagnostics::FilesystemType;
use trecovery_core::fs::types::{CategoryStats, ScanProgress};
use trecovery_core::index::ScanSession;
use trecovery_core::io::{AlignedReader, VolumeReader};
use trecovery_core::scanner::{run_scan_with_options, ScanMode, ScanOptions};

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub session_id: u64,
    pub mode: ScanMode,
    pub total_found: u64,
    pub live_count: u64,
    pub deleted_count: u64,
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

    // Server-side encryption gate: reject locked BitLocker & FileVault APFS BEFORE opening raw device!
    match volume_info.filesystem {
        FilesystemType::BitLockerLocked => {
            return Err(ApiError::from(trecovery_core::RecoveryError::BitLockerLocked));
        }
        FilesystemType::ApfsEncrypted => {
            return Err(ApiError::from(trecovery_core::RecoveryError::ApfsEncrypted));
        }
        _ => {}
    }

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

    let vol_for_worker = volume_info.clone();
    let cancel_worker = Arc::clone(&cancel);

    let scan_res = tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        let reader: Arc<dyn VolumeReader> = open_verified_reader(&vol_for_worker)?;
        #[cfg(not(windows))]
        let reader: Arc<dyn VolumeReader> = {
            let _ = &vol_for_worker;
            return Err(trecovery_core::RecoveryError::UnsupportedFilesystem(
                "Live volume scanning requires Windows".into(),
            ));
        };

        let options = ScanOptions {
            apfs_volume_index: vol_for_worker.apfs_volume_index,
        };
        let output =
            run_scan_with_options(scan_mode, Arc::clone(&reader), options, cancel_worker, &|p| {
                let _ = on_event.send(p);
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

    let (live_count, deleted_count) = session.live_and_deleted_counts();
    let summary = ScanSummary {
        session_id,
        mode: scan_mode,
        total_found: session.len() as u64,
        live_count,
        deleted_count,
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

#[cfg(windows)]
fn open_verified_reader(
    vol: &trecovery_core::diagnostics::VolumeInfo,
) -> trecovery_core::Result<Arc<dyn VolumeReader>> {
    use trecovery_core::fs::apfs::container::load_checkpoints;
    use trecovery_core::io::gpt::parse_gpt_partitions;
    use trecovery_core::io::{SubRangeVolumeReader, Win32VolumeReader};
    use trecovery_core::RecoveryError;

    // Unmounted GPT partition on \\.\PhysicalDriveN -> re-verify GPT GUIDs + APFS nx_uuid against hot-swap TOCTOU!
    if let (Some(disk_num), Some(part_off), Some(part_len)) = (
        vol.physical_disk_number,
        vol.partition_offset,
        vol.partition_length,
    ) {
        let raw_disk = Win32VolumeReader::open_physical_disk(disk_num)?;
        // Always place AlignedReader INSIDE SubRangeVolumeReader for 4Kn/Win32 alignment safety.
        let aligned_disk: Arc<dyn VolumeReader> = Arc::new(AlignedReader::new(raw_disk));

        let gpt = parse_gpt_partitions(aligned_disk.as_ref()).map_err(|_| {
            RecoveryError::InvalidVolumePath(
                "Disk GPT changed or was disconnected since drive refresh; please refresh drives"
                    .into(),
            )
        })?;
        // Require both GPT DiskGUID and PartitionGUID on unmounted GPT targets (strict fail-closed).
        let (Some(expected_disk_guid), Some(expected_part_guid)) =
            (vol.gpt_disk_guid.as_deref(), vol.gpt_partition_guid.as_deref())
        else {
            return Err(RecoveryError::InvalidVolumePath(
                "Missing GPT identity metadata for physical-disk target; please refresh drives"
                    .into(),
            ));
        };
        if gpt.disk_guid != expected_disk_guid {
            return Err(RecoveryError::InvalidVolumePath(
                "Physical disk identity changed (hot-swap detected); please refresh drives".into(),
            ));
        }
        let matched_part = gpt.partitions.iter().find(|p| {
            p.is_apfs()
                && p.start_byte == part_off
                && p.byte_len == part_len
                && p.partition_guid == expected_part_guid
        });
        if matched_part.is_none() {
            return Err(RecoveryError::InvalidVolumePath(
                "GPT partition layout changed since drive refresh; please refresh drives".into(),
            ));
        }

        // Keep VolumeReader::volume_guid() as None for raw physical-disk slices (guarded via physical_disk_number).
        let sub = SubRangeVolumeReader::new(aligned_disk, part_off, part_len, None)?;
        let sub_arc: Arc<dyn VolumeReader> = Arc::new(sub);

        if let Some(ref expected_cuuid) = vol.apfs_container_uuid {
            let cps = load_checkpoints(sub_arc.as_ref(), false)?;
            if &cps[0].container_uuid != expected_cuuid {
                return Err(RecoveryError::InvalidVolumePath(
                    "APFS container UUID changed since drive refresh; please refresh drives".into(),
                ));
            }
        }
        return Ok(sub_arc);
    }

    let raw = Win32VolumeReader::open(&vol.device_path, &vol.volume_guid)?;
    Ok(Arc::new(AlignedReader::new(raw)))
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, AppState>) -> ApiResult<()> {
    let job = state.job.lock().await;
    if let JobState::Scanning { cancel, .. } = &*job {
        cancel.store(true, Ordering::Relaxed);
    }
    Ok(())
}
