//! Paginated entry queries, lazy TRIM probing, entry details, and RAM-only text previews via IPC.

use crate::error::{ApiError, ApiResult};
use crate::preview::{raster_mime_for_filename, MAX_IMAGE_PREVIEW_BYTES};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::State;
use trecovery_core::fs::types::{FileCategory, FileDataLocation, RecoveryHealth};
use trecovery_core::index::{FilterCriteria, QueryPage, SortSpec};
use trecovery_core::recovery::{probe_trimmed_suspected, read_entry_bounded};

const MAX_TEXT_PREVIEW_BYTES: usize = 128 * 1024;
const MAX_LAZY_TRIM_PROBES_PER_PAGE: usize = 25;

#[derive(Debug, Clone, Deserialize)]
pub struct QueryRequest {
    pub session_id: u64,
    pub filter: FilterCriteria,
    pub sort: SortSpec,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewKind {
    Image,
    Text,
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryDetail {
    pub id: u32,
    pub name: String,
    pub dir_path: String,
    pub is_lost_file: bool,
    pub is_deleted: bool,
    pub size: u64,
    pub modified_at: Option<i64>,
    pub category: FileCategory,
    pub health: RecoveryHealth,
    pub health_note: Option<String>,
    pub storage_kind: String,
    pub extent_count: usize,
    pub preview_kind: PreviewKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct TextPreview {
    pub text: String,
    pub truncated: bool,
}

#[tauri::command]
pub async fn query_entries(
    req: QueryRequest,
    state: State<'_, AppState>,
) -> ApiResult<QueryPage> {
    let (session, reader, trim_likely) = {
        let guard = state.active_session.read().await;
        let Some(active) = guard.as_ref() else {
            return Err(ApiError::stale_session());
        };
        if active.session_id != req.session_id {
            return Err(ApiError::stale_session());
        }
        (
            Arc::clone(&active.session),
            Arc::clone(&active.reader),
            active.volume_info.trim_likely,
        )
    };

    tokio::task::spawn_blocking(move || {
        let mut page = session.query(&req.filter, req.sort, req.offset, req.limit);

        // Lazily probe at most 25 visible Good rows on SSD volumes for all-zero TRIM blocks.
        if trim_likely {
            let mut probed = 0usize;
            for item in &mut page.items {
                if probed >= MAX_LAZY_TRIM_PROBES_PER_PAGE {
                    break;
                }
                if item.is_deleted && item.health == RecoveryHealth::Good && item.size > 0 {
                    if let Some(entry) = session.get_entry(item.id) {
                        item.health = probe_trimmed_suspected(entry, reader.as_ref(), true);
                        probed += 1;
                    }
                }
            }
        }

        page
    })
    .await
    .map_err(|_| ApiError::new("INTERNAL_ERROR", "Query worker failed"))
}

#[tauri::command]
pub async fn get_entry_detail(
    session_id: u64,
    entry_id: u32,
    state: State<'_, AppState>,
) -> ApiResult<EntryDetail> {
    let (session, reader, trim_likely) = {
        let guard = state.active_session.read().await;
        let Some(active) = guard.as_ref() else {
            return Err(ApiError::stale_session());
        };
        if active.session_id != session_id {
            return Err(ApiError::stale_session());
        }
        (
            Arc::clone(&active.session),
            Arc::clone(&active.reader),
            active.volume_info.trim_likely,
        )
    };

    tokio::task::spawn_blocking(move || {
        let entry = session
            .get_entry(entry_id)
            .ok_or_else(|| ApiError::new("NOT_FOUND", "Entry not found"))?;
        let health = probe_trimmed_suspected(entry, reader.as_ref(), trim_likely);

        let (storage_kind, extent_count) = match &entry.data_location {
            FileDataLocation::Inline(_) => ("resident_inline".to_string(), 1),
            FileDataLocation::ByteRuns(runs) => ("non_resident_runs".to_string(), runs.len()),
            FileDataLocation::Unsupported { .. } => ("unsupported".to_string(), 0),
        };

        let preview_kind = if matches!(entry.data_location, FileDataLocation::Unsupported { .. })
            || entry.size == 0
        {
            PreviewKind::None
        } else if raster_mime_for_filename(&entry.name).is_some()
            && entry.size <= MAX_IMAGE_PREVIEW_BYTES as u64
        {
            PreviewKind::Image
        } else if is_text_previewable(&entry.name) {
            PreviewKind::Text
        } else {
            PreviewKind::None
        };

        Ok(EntryDetail {
            id: entry.id,
            name: entry.name.to_string(),
            dir_path: session.dir_path(entry.parent_dir_idx).to_string(),
            is_lost_file: entry.is_lost_file,
            is_deleted: entry.is_deleted,
            size: entry.size,
            modified_at: entry.modified_at,
            category: entry.category,
            health,
            health_note: entry.health_note.as_ref().map(|s| s.to_string()),
            storage_kind,
            extent_count,
            preview_kind,
        })
    })
    .await
    .map_err(|_| ApiError::new("INTERNAL_ERROR", "Entry detail worker failed"))?
}

/// Serves UTF-8 text previews (<= 128 KB) directly over typed Tauri IPC (zero temp files, no CSP/CORS issues).
#[tauri::command]
pub async fn get_text_preview(
    session_id: u64,
    entry_id: u32,
    state: State<'_, AppState>,
) -> ApiResult<TextPreview> {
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
        let entry = session
            .get_entry(entry_id)
            .ok_or_else(|| ApiError::new("NOT_FOUND", "Entry not found"))?;
        if !is_text_previewable(&entry.name) {
            return Err(ApiError::new(
                "UNSUPPORTED_PREVIEW",
                "Entry extension is not eligible for text preview",
            ));
        }
        let bytes = read_entry_bounded(entry, reader.as_ref(), MAX_TEXT_PREVIEW_BYTES)
            .map_err(ApiError::from)?;
        let truncated = entry.size > MAX_TEXT_PREVIEW_BYTES as u64;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Ok(TextPreview { text, truncated })
    })
    .await
    .map_err(|_| ApiError::new("INTERNAL_ERROR", "Text preview worker failed"))?
}

fn is_text_previewable(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "txt"
            | "md"
            | "json"
            | "csv"
            | "log"
            | "xml"
            | "ini"
            | "yaml"
            | "yml"
            | "toml"
            | "cfg"
            | "conf"
            | "svg"
            | "html"
            | "css"
            | "js"
            | "ts"
            | "rs"
            | "py"
    )
}
