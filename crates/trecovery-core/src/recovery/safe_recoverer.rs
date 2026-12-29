//! TOCTOU-hardened streaming recovery engine with per-directory reparse checks and error cleanup.

use crate::error::{RecoveryError, Result};
use crate::index::{ScanSession, SelectionSpec};
use crate::io::VolumeReader;
use crate::recovery::entry_reader::stream_entry_to_writer;
use crate::recovery::volume_guard::{
    is_reparse_point, resolve_path_volume_guid, sanitize_component, sanitize_relative_segments,
    to_extended_path, validate_destination_with_disk,
};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryProgress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_written: u64,
    pub bytes_total: u64,
    pub current_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryFailure {
    pub entry_id: u32,
    pub file_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub succeeded: u64,
    pub failed: Vec<RecoveryFailure>,
    pub skipped_cancelled: u64,
    pub total_bytes_written: u64,
    pub duration_ms: u64,
    pub destination_dir: String,
}

/// Safely recovers selected entries from `session` into `dest_root`.
/// Re-enforces `volume_guard` unconditionally and checks every directory component for
/// reparse points / matching destination volume GUID before creating output files.
pub fn recover_entries(
    session: &ScanSession,
    reader: &dyn VolumeReader,
    selection: &SelectionSpec,
    dest_root: &Path,
    preserve_tree: bool,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(RecoveryProgress) + Send + Sync),
) -> Result<RecoveryReport> {
    let start_time = Instant::now();
    let ids = session.resolve_selection(selection);
    let (file_count, total_bytes, max_file_size, largest_name) = session.selection_stats(selection);

    // Unconditionally re-enforce Hard Overwrite Guard (both Volume GUID and PhysicalDisk!),
    // UNC block, free space, and FAT32 4 GiB limit.
    let check = validate_destination_with_disk(
        reader.volume_guid(),
        reader.physical_disk_number(),
        dest_root,
        total_bytes,
        max_file_size,
        largest_name.as_deref(),
    )?;
    let expected_dest_guid = check.destination_volume_guid.ok_or_else(|| {
        RecoveryError::DestinationGuardFailed("missing destination volume GUID".into())
    })?;

    // Ensure root destination directory exists and is not a reparse point pointing elsewhere.
    std::fs::create_dir_all(dest_root)?;
    verify_safe_directory(dest_root, &expected_dest_guid)?;
    let canonical_root = dest_root
        .canonicalize()
        .unwrap_or_else(|_| dest_root.to_path_buf());

    let mut succeeded = 0u64;
    let mut failed: Vec<RecoveryFailure> = Vec::new();
    let mut total_written = 0u64;
    let mut files_done = 0u64;
    let mut last_emit = Instant::now();

    for &id in &ids {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Some(entry) = session.get_entry(id) else {
            continue;
        };

        let target_dir = if preserve_tree {
            let rel = session.dir_path(entry.parent_dir_idx);
            let segs = sanitize_relative_segments(rel);
            match create_verified_subdirs(&canonical_root, &segs, &expected_dest_guid) {
                Ok(dir) => dir,
                Err(err) => {
                    failed.push(RecoveryFailure {
                        entry_id: id,
                        file_name: entry.name.to_string(),
                        reason: err.to_string(),
                    });
                    files_done += 1;
                    continue;
                }
            }
        } else {
            canonical_root.clone()
        };

        let safe_name = sanitize_component(&entry.name);
        let (out_path, file) = match create_unique_output_file(&target_dir, &safe_name) {
            Ok(pair) => pair,
            Err(err) => {
                failed.push(RecoveryFailure {
                    entry_id: id,
                    file_name: entry.name.to_string(),
                    reason: err.to_string(),
                });
                files_done += 1;
                continue;
            }
        };

        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        let mut entry_written = 0u64;
        let cur_name = entry.name.to_string();

        let stream_res = stream_entry_to_writer(entry, reader, &mut writer, cancel, |delta| {
            entry_written += delta;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                on_progress(RecoveryProgress {
                    files_done,
                    files_total: file_count,
                    bytes_written: total_written + entry_written,
                    bytes_total: total_bytes,
                    current_file: cur_name.clone(),
                });
                last_emit = Instant::now();
            }
        });

        let flush_res = match stream_res {
            Ok(Some(n)) => {
                use std::io::Write;
                let flush_err = writer.flush().err();
                drop(writer);
                if let Some(err) = flush_err {
                    let _ = std::fs::remove_file(&out_path);
                    Err(RecoveryError::Io(err))
                } else {
                    Ok(Some(n))
                }
            }
            Ok(None) => {
                drop(writer);
                let _ = std::fs::remove_file(&out_path);
                Ok(None)
            }
            Err(err) => {
                drop(writer);
                // Always clean up partial/corrupt output file on ANY write or read error!
                let _ = std::fs::remove_file(&out_path);
                Err(err)
            }
        };

        match flush_res {
            Ok(Some(n)) => {
                total_written += n;
                succeeded += 1;
                files_done += 1;
            }
            Ok(None) => {
                // Cancelled mid-file
                break;
            }
            Err(RecoveryError::DeviceDisconnected) => {
                // Abort batch immediately on USB hot-unplug instead of thrashing dead handles.
                return Err(RecoveryError::DeviceDisconnected);
            }
            Err(err) => {
                failed.push(RecoveryFailure {
                    entry_id: id,
                    file_name: entry.name.to_string(),
                    reason: err.to_string(),
                });
                files_done += 1;
            }
        }
    }

    let skipped_cancelled = file_count.saturating_sub(succeeded + failed.len() as u64);
    on_progress(RecoveryProgress {
        files_done: succeeded + failed.len() as u64,
        files_total: file_count,
        bytes_written: total_written,
        bytes_total: total_bytes,
        current_file: String::new(),
    });

    Ok(RecoveryReport {
        succeeded,
        failed,
        skipped_cancelled,
        total_bytes_written: total_written,
        duration_ms: start_time.elapsed().as_millis() as u64,
        destination_dir: dest_root.to_string_lossy().into_owned(),
    })
}

fn verify_safe_directory(dir: &Path, expected_guid: &str) -> Result<()> {
    if is_reparse_point(dir)? {
        return Err(RecoveryError::DestinationGuardFailed(format!(
            "refusing to write through reparse point / junction '{}'",
            dir.display()
        )));
    }
    let guid = resolve_path_volume_guid(dir)?;
    if guid != expected_guid {
        return Err(RecoveryError::SameVolumeDestination);
    }
    Ok(())
}

fn create_verified_subdirs(
    root: &Path,
    segments: &[String],
    expected_guid: &str,
) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        let ext = to_extended_path(&cur);
        if !ext.exists() {
            std::fs::create_dir(&ext)?;
        }
        verify_safe_directory(&ext, expected_guid)?;
    }
    Ok(cur)
}

fn create_unique_output_file(dir: &Path, safe_name: &str) -> Result<(PathBuf, File)> {
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (safe_name, None),
    };

    for attempt in 0u32..10_000 {
        let candidate_name = if attempt == 0 {
            safe_name.to_string()
        } else if let Some(e) = ext {
            format!("{stem} ({attempt}).{e}")
        } else {
            format!("{stem} ({attempt})")
        };

        let raw_path = dir.join(&candidate_name);
        let ext_path = to_extended_path(&raw_path);

        // `create_new(true)` uses Win32 CREATE_NEW atomically, preventing clobbering existing files.
        match OpenOptions::new().write(true).create_new(true).open(&ext_path) {
            Ok(file) => return Ok((ext_path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(RecoveryError::Io(err)),
        }
    }

    Err(RecoveryError::DestinationGuardFailed(format!(
        "too many filename collisions for '{safe_name}'"
    )))
}
