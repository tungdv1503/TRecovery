//! Memory-lean in-memory scan index with `rayon` pagination, filtering, sorting, and O(1) SelectionSpec.

use crate::fs::types::{
    CategoryStats, DirTable, FileCategory, FileEntry, RecoveryHealth, ScanOutput,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashSet;

/// Filter toggling between all files, live files (e.g. read-only APFS), or deleted/carved files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryStatusFilter {
    #[default]
    All,
    LiveOnly,
    DeletedOnly,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterCriteria {
    pub category: Option<FileCategory>,
    pub health: Option<Vec<RecoveryHealth>>,
    pub search_query: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    #[serde(default)]
    pub lost_files_only: bool,
    #[serde(default)]
    pub entry_status: EntryStatusFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortField {
    Name,
    Path,
    Size,
    ModifiedAt,
    Health,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortDir {
    Asc,
    Desc,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SortSpec {
    pub field: SortField,
    pub dir: SortDir,
}

impl Default for SortSpec {
    fn default() -> Self {
        Self {
            field: SortField::Health,
            dir: SortDir::Asc,
        }
    }
}

/// Discriminated selection payload supporting O(1) "Select All Filtered" across 500k+ entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SelectionSpec {
    Explicit {
        ids: Vec<u32>,
    },
    Filtered {
        filter: FilterCriteria,
        excluded_ids: Vec<u32>,
    },
}

/// Lightweight paginated row DTO sent over IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryItem {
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
}

/// Paginated response returned by `ScanSession::query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryPage {
    pub total_matched: u64,
    pub total_matched_bytes: u64,
    pub items: Vec<QueryItem>,
    pub category_counts: CategoryStats,
    pub live_count: u64,
    pub deleted_count: u64,
}

/// Holds all discovered live and deleted files for one completed or partially-cancelled scan.
pub struct ScanSession {
    entries: Vec<FileEntry>,
    dir_table: DirTable,
    category_counts: CategoryStats,
    live_category_counts: CategoryStats,
    deleted_category_counts: CategoryStats,
    live_count: u64,
    deleted_count: u64,
    pub cancelled: bool,
    pub bad_sector_warnings: u64,
}

impl ScanSession {
    pub fn from_output(output: ScanOutput) -> Self {
        let mut category_counts = CategoryStats::default();
        let mut live_category_counts = CategoryStats::default();
        let mut deleted_category_counts = CategoryStats::default();
        let mut live_count = 0u64;
        let mut deleted_count = 0u64;
        for e in &output.entries {
            category_counts.increment(e.category);
            if e.is_deleted {
                deleted_count += 1;
                deleted_category_counts.increment(e.category);
            } else {
                live_count += 1;
                live_category_counts.increment(e.category);
            }
        }
        Self {
            entries: output.entries,
            dir_table: output.dir_table,
            category_counts,
            live_category_counts,
            deleted_category_counts,
            live_count,
            deleted_count,
            cancelled: output.cancelled,
            bad_sector_warnings: output.bad_sector_warnings,
        }
    }

    pub fn live_and_deleted_counts(&self) -> (u64, u64) {
        (self.live_count, self.deleted_count)
    }

    pub fn category_counts_for_status(&self, status: EntryStatusFilter) -> CategoryStats {
        match status {
            EntryStatusFilter::All => self.category_counts,
            EntryStatusFilter::LiveOnly => self.live_category_counts,
            EntryStatusFilter::DeletedOnly => self.deleted_category_counts,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn category_counts(&self) -> CategoryStats {
        self.category_counts
    }

    pub fn get_entry(&self, id: u32) -> Option<&FileEntry> {
        self.entries.get(id as usize)
    }

    pub fn dir_path(&self, dir_idx: u32) -> &str {
        self.dir_table.get(dir_idx)
    }

    /// Filters, sorts, and slices entries using `rayon` without duplicating full paths in RAM.
    pub fn query(
        &self,
        filter: &FilterCriteria,
        sort: SortSpec,
        offset: usize,
        limit: usize,
    ) -> QueryPage {
        let query_lower = filter
            .search_query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut matched: Vec<u32> = self
            .entries
            .par_iter()
            .filter(|e| matches_filter(e, filter, query_lower.as_deref()))
            .map(|e| e.id)
            .collect();

        let total_matched = matched.len() as u64;
        let total_matched_bytes: u64 = matched
            .par_iter()
            .map(|&id| self.entries[id as usize].size)
            .sum();

        let dir_table = &self.dir_table;
        let entries = &self.entries;
        matched.par_sort_unstable_by(|&a_id, &b_id| {
            let a = &entries[a_id as usize];
            let b = &entries[b_id as usize];
            let ord = match sort.field {
                SortField::Name => compare_ascii_ci(&a.name, &b.name),
                SortField::Path => {
                    compare_ascii_ci(dir_table.get(a.parent_dir_idx), dir_table.get(b.parent_dir_idx))
                        .then_with(|| compare_ascii_ci(&a.name, &b.name))
                }
                SortField::Size => a.size.cmp(&b.size),
                SortField::ModifiedAt => a.modified_at.cmp(&b.modified_at),
                SortField::Health => a
                    .health()
                    .sort_rank()
                    .cmp(&b.health().sort_rank())
                    .then_with(|| b.size.cmp(&a.size)),
            };
            match sort.dir {
                SortDir::Asc => ord,
                SortDir::Desc => ord.reverse(),
            }
        });

        let capped_limit = limit.min(1000);
        let items = if offset >= matched.len() {
            Vec::new()
        } else {
            let end = (offset + capped_limit).min(matched.len());
            matched[offset..end]
                .iter()
                .map(|&id| {
                    let e = &self.entries[id as usize];
                    QueryItem {
                        id: e.id,
                        name: e.name.to_string(),
                        dir_path: self.dir_table.get(e.parent_dir_idx).to_string(),
                        is_lost_file: e.is_lost_file,
                        is_deleted: e.is_deleted,
                        size: e.size,
                        modified_at: e.modified_at,
                        category: e.category,
                        health: e.health(),
                        health_note: e.health_note.as_ref().map(|s| s.to_string()),
                    }
                })
                .collect()
        };

        QueryPage {
            total_matched,
            total_matched_bytes,
            items,
            category_counts: self.category_counts_for_status(filter.entry_status),
            live_count: self.live_count,
            deleted_count: self.deleted_count,
        }
    }

    /// Resolves either explicit IDs or filtered-minus-excluded selection into valid entry IDs.
    pub fn resolve_selection(&self, spec: &SelectionSpec) -> Vec<u32> {
        match spec {
            SelectionSpec::Explicit { ids } => {
                let mut seen = HashSet::with_capacity(ids.len());
                ids.iter()
                    .copied()
                    .filter(|&id| (id as usize) < self.entries.len() && seen.insert(id))
                    .collect()
            }
            SelectionSpec::Filtered {
                filter,
                excluded_ids,
            } => {
                let excluded: HashSet<u32> = excluded_ids.iter().copied().collect();
                let query_lower = filter
                    .search_query
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_lowercase);
                self.entries
                    .par_iter()
                    .filter(|e| {
                        !excluded.contains(&e.id)
                            && matches_filter(e, filter, query_lower.as_deref())
                    })
                    .map(|e| e.id)
                    .collect()
            }
        }
    }

    /// Computes `(file_count, total_bytes, max_single_file_bytes, largest_file_name)` for a selection.
    pub fn selection_stats(&self, spec: &SelectionSpec) -> (u64, u64, u64, Option<String>) {
        let ids = self.resolve_selection(spec);
        let mut total_bytes = 0u64;
        let mut max_size = 0u64;
        let mut max_name = None;
        for id in &ids {
            let e = &self.entries[*id as usize];
            total_bytes = total_bytes.saturating_add(e.size);
            if e.size > max_size {
                max_size = e.size;
                max_name = Some(e.name.to_string());
            }
        }
        (ids.len() as u64, total_bytes, max_size, max_name)
    }
}

fn matches_filter(entry: &FileEntry, filter: &FilterCriteria, query_lower: Option<&str>) -> bool {
    match filter.entry_status {
        EntryStatusFilter::All => {}
        EntryStatusFilter::LiveOnly if entry.is_deleted => return false,
        EntryStatusFilter::DeletedOnly if !entry.is_deleted => return false,
        _ => {}
    }
    if filter.lost_files_only && !entry.is_lost_file {
        return false;
    }
    if let Some(cat) = filter.category {
        if entry.category != cat {
            return false;
        }
    }
    if let Some(ref allowed_health) = filter.health {
        if !allowed_health.is_empty() && !allowed_health.contains(&entry.health()) {
            return false;
        }
    }
    if let Some(min) = filter.min_size {
        if entry.size < min {
            return false;
        }
    }
    if let Some(max) = filter.max_size {
        if entry.size > max {
            return false;
        }
    }
    if let Some(q) = query_lower {
        if !contains_case_insensitive(&entry.name, q) {
            return false;
        }
    }
    true
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h
            .windows(n.len())
            .any(|w| w.iter().zip(n).all(|(&a, &b)| a.to_ascii_lowercase() == b));
    }
    haystack.to_lowercase().contains(needle_lower)
}

fn compare_ascii_ci(a: &str, b: &str) -> Ordering {
    for (ca, cb) in a.bytes().zip(b.bytes()) {
        let ord = ca.to_ascii_lowercase().cmp(&cb.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}
