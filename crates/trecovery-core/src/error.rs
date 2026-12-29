use thiserror::Error;

/// Canonical error type across all TRecovery core operations.
#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("Administrator privileges are required to open raw volume: {0}")]
    PermissionDenied(String),

    #[error("Invalid raw volume path: {0}")]
    InvalidVolumePath(String),

    #[error("Storage device was disconnected during operation")]
    DeviceDisconnected,

    #[error("Unreadable sector encountered at offset {offset}: {message}")]
    BadSector { offset: u64, message: String },

    #[error("Volume is locked with BitLocker encryption and cannot be scanned")]
    BitLockerLocked,

    #[error("APFS volume is encrypted with FileVault and cannot be scanned without decryption")]
    ApfsEncrypted,

    #[error("Unsupported filesystem: {0}")]
    UnsupportedFilesystem(String),

    #[error("Corrupt or malformed filesystem metadata: {0}")]
    CorruptMetadata(String),

    #[error("Recovery blocked: destination resides on the same volume being scanned")]
    SameVolumeDestination,

    #[error("Recovery blocked: UNC/network destinations are not allowed in MVP v1")]
    UncDestinationNotAllowed,

    #[error("Recovery blocked: cannot verify destination volume safety: {0}")]
    DestinationGuardFailed(String),

    #[error("Insufficient free space on destination (required {required} bytes, available {available} bytes)")]
    DestinationTooSmall { required: u64, available: u64 },

    #[error("File '{name}' ({size} bytes) exceeds destination filesystem limit ({limit} bytes)")]
    FileTooLargeForTargetFs { name: String, size: u64, limit: u64 },

    #[error("Entry data is not supported for raw recovery: {0}")]
    UnsupportedEntryData(String),

    #[error("Out of memory or allocation cap exceeded: {0}")]
    AllocationCapExceeded(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, RecoveryError>;
