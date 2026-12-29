//! Serializable IPC error payloads mapped from `RecoveryError`.

use serde::Serialize;
use trecovery_core::RecoveryError;

#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn stale_session() -> Self {
        Self::new(
            "STALE_SESSION",
            "Scan session expired or replaced; please refresh results",
        )
    }

    pub fn job_in_progress(msg: &str) -> Self {
        Self::new("JOB_IN_PROGRESS", msg)
    }
}

impl From<RecoveryError> for ApiError {
    fn from(err: RecoveryError) -> Self {
        let code = match &err {
            RecoveryError::PermissionDenied(_) => "PERMISSION_DENIED",
            RecoveryError::InvalidVolumePath(_) => "INVALID_VOLUME_PATH",
            RecoveryError::DeviceDisconnected => "DEVICE_DISCONNECTED",
            RecoveryError::BadSector { .. } => "BAD_SECTOR",
            RecoveryError::BitLockerLocked => "BITLOCKER_LOCKED",
            RecoveryError::ApfsEncrypted => "APFS_ENCRYPTED",
            RecoveryError::UnsupportedFilesystem(_) => "UNSUPPORTED_FILESYSTEM",
            RecoveryError::CorruptMetadata(_) => "CORRUPT_METADATA",
            RecoveryError::SameVolumeDestination => "SAME_VOLUME_DESTINATION",
            RecoveryError::UncDestinationNotAllowed => "UNC_NOT_ALLOWED",
            RecoveryError::DestinationGuardFailed(_) => "DESTINATION_GUARD_FAILED",
            RecoveryError::DestinationTooSmall { .. } => "DESTINATION_TOO_SMALL",
            RecoveryError::FileTooLargeForTargetFs { .. } => "FILE_TOO_LARGE_FOR_FS",
            RecoveryError::UnsupportedEntryData(_) => "UNSUPPORTED_ENTRY_DATA",
            RecoveryError::AllocationCapExceeded(_) => "ALLOCATION_CAP_EXCEEDED",
            RecoveryError::Io(_) => "IO_ERROR",
        };
        Self {
            code: code.to_string(),
            message: err.to_string(),
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
