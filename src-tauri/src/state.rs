//! Race-free Tauri managed application state and job state machine.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, Semaphore};
use trecovery_core::diagnostics::VolumeInfo;
use trecovery_core::index::ScanSession;
use trecovery_core::io::VolumeReader;

/// Live completed (or partially cancelled) scan session held in RAM.
pub struct ActiveSession {
    pub session_id: u64,
    pub volume_info: VolumeInfo,
    pub reader: Arc<dyn VolumeReader>,
    pub session: Arc<ScanSession>,
}

/// Exclusive foreground job state preventing concurrent scan/recovery races.
pub enum JobState {
    Idle,
    Scanning {
        session_id: u64,
        cancel: Arc<AtomicBool>,
    },
    Recovering {
        session_id: u64,
        cancel: Arc<AtomicBool>,
    },
}

/// Global Tauri managed state shared safely across IPC commands and `preview://`.
pub struct AppState {
    next_session_id: AtomicU64,
    pub allowed_volumes: RwLock<HashMap<String, VolumeInfo>>,
    pub active_session: RwLock<Option<ActiveSession>>,
    pub job: Mutex<JobState>,
    pub last_recovery_dir: RwLock<Option<PathBuf>>,
    pub udf_volume_guid: RwLock<Option<String>>,
    pub udf_physical_disks: RwLock<Vec<u32>>,
    pub preview_semaphore: Arc<Semaphore>,
}

impl AppState {
    pub fn new(udf_volume_guid: Option<String>, udf_physical_disks: Vec<u32>) -> Self {
        Self {
            next_session_id: AtomicU64::new(1),
            allowed_volumes: RwLock::new(HashMap::new()),
            active_session: RwLock::new(None),
            job: Mutex::new(JobState::Idle),
            last_recovery_dir: RwLock::new(None),
            udf_volume_guid: RwLock::new(udf_volume_guid),
            udf_physical_disks: RwLock::new(udf_physical_disks),
            preview_semaphore: Arc::new(Semaphore::new(2)),
        }
    }

    pub fn allocate_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::SeqCst)
    }

    pub fn current_session_counter(&self) -> u64 {
        self.next_session_id.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_session_ids_and_initial_idle_state() {
        let state = AppState::new(None, Vec::new());
        let s1 = state.allocate_session_id();
        let s2 = state.allocate_session_id();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert!(matches!(*state.job.blocking_lock(), JobState::Idle));
    }
}
