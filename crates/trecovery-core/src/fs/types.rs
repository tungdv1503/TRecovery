//! Shared filesystem domain types used across NTFS, FAT32, exFAT parsers, index, and recovery.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

/// A contiguous byte range on the raw volume (filesystem-agnostic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRun {
    /// Byte offset from the start of the volume. `None` represents a sparse zero-filled run.
    pub disk_offset: Option<u64>,
    /// Length of this extent in bytes.
    pub byte_len: u64,
}

/// Filesystem-agnostic storage location of a deleted file's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDataLocation {
    /// Small resident payload already extracted (and USA-fixed for NTFS) into RAM during scan.
    Inline(Box<[u8]>),
    /// Resolved byte extents on the volume (exact volume offsets, no FS geometry needed later).
    ByteRuns(Vec<ByteRun>),
    /// Payload encoding is unsupported for raw byte recovery (e.g. NTFS LZNT1 compressed, EFS, external $ATTRIBUTE_LIST).
    Unsupported { reason: String },
}

/// Recovery confidence / health classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecoveryHealth {
    Good = 0,
    Partial = 1,
    TrimmedSuspected = 2,
    Overwritten = 3,
    Unsupported = 4,
}

impl RecoveryHealth {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Good,
            1 => Self::Partial,
            2 => Self::TrimmedSuspected,
            3 => Self::Overwritten,
            _ => Self::Unsupported,
        }
    }

    pub fn sort_rank(self) -> u8 {
        self as u8
    }
}

/// High-level file category derived from filename extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileCategory {
    Images,
    Documents,
    Video,
    Audio,
    Archives,
    Other,
}

impl FileCategory {
    pub fn from_filename(name: &str) -> Self {
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "ico" | "tif" | "tiff" | "heic"
            | "svg" | "raw" | "cr2" | "nef" | "arw" | "psd" => Self::Images,
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv"
            | "json" | "xml" | "yaml" | "yml" | "ini" | "log" | "rtf" | "odt" | "ods" | "html"
            | "htm" => Self::Documents,
            "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "3gp" | "ts" => {
                Self::Video
            }
            "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "wma" | "opus" => Self::Audio,
            "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" => Self::Archives,
            _ => Self::Other,
        }
    }
}

/// Live per-category file counts emitted during scan and pagination queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryStats {
    pub all: u64,
    pub images: u64,
    pub documents: u64,
    pub video: u64,
    pub audio: u64,
    pub archives: u64,
    pub other: u64,
}

impl CategoryStats {
    pub fn increment(&mut self, cat: FileCategory) {
        self.all += 1;
        match cat {
            FileCategory::Images => self.images += 1,
            FileCategory::Documents => self.documents += 1,
            FileCategory::Video => self.video += 1,
            FileCategory::Audio => self.audio += 1,
            FileCategory::Archives => self.archives += 1,
            FileCategory::Other => self.other += 1,
        }
    }
}

/// Compact interned directory path table keeping 500k+ entries well under 300 MB RAM.
#[derive(Debug, Clone, Default)]
pub struct DirTable {
    paths: Vec<Box<str>>,
}

impl DirTable {
    pub const ROOT_IDX: u32 = 0;
    pub const LOST_FILES_IDX: u32 = 1;

    pub fn new() -> Self {
        Self {
            paths: vec!["".into(), "_LostFiles".into()],
        }
    }

    pub fn push(&mut self, path: String) -> u32 {
        let idx = self.paths.len() as u32;
        self.paths.push(path.into_boxed_str());
        idx
    }

    pub fn get(&self, idx: u32) -> &str {
        self.paths
            .get(idx as usize)
            .map(|s| s.as_ref())
            .unwrap_or("_LostFiles")
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Compact representation of a discovered live or deleted file.
#[derive(Debug)]
pub struct FileEntry {
    pub id: u32,
    pub name: Box<str>,
    pub parent_dir_idx: u32,
    pub is_lost_file: bool,
    /// True for deleted/carved files; false for live files (e.g. browsed on read-only APFS volumes).
    pub is_deleted: bool,
    pub size: u64,
    /// Unix timestamp in seconds (UTC), if available.
    pub modified_at: Option<i64>,
    pub category: FileCategory,
    /// Atomic health slot (low 7 bits = RecoveryHealth, high bit 0x80 = TRIM-probed cache bit).
    health: AtomicU8,
    /// Optional human/diagnostic explanation (e.g. FAT32 DIR_FstClusHI zeroed, exFAT fragmented).
    pub health_note: Option<Box<str>>,
    pub data_location: FileDataLocation,
}

impl FileEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u32,
        name: String,
        parent_dir_idx: u32,
        is_lost_file: bool,
        size: u64,
        modified_at: Option<i64>,
        health: RecoveryHealth,
        health_note: Option<String>,
        data_location: FileDataLocation,
    ) -> Self {
        let category = FileCategory::from_filename(&name);
        Self {
            id,
            name: name.into_boxed_str(),
            parent_dir_idx,
            is_lost_file,
            is_deleted: true,
            size,
            modified_at,
            category,
            health: AtomicU8::new(health as u8),
            health_note: health_note.map(|s| s.into_boxed_str()),
            data_location,
        }
    }

    pub fn with_deleted(mut self, is_deleted: bool) -> Self {
        self.is_deleted = is_deleted;
        self
    }

    pub fn health(&self) -> RecoveryHealth {
        RecoveryHealth::from_u8(self.health.load(Ordering::Relaxed) & 0x7F)
    }

    pub fn is_trim_probed(&self) -> bool {
        (self.health.load(Ordering::Relaxed) & 0x80) != 0
    }

    pub fn set_health_probed(&self, health: RecoveryHealth) {
        self.health.store((health as u8) | 0x80, Ordering::Relaxed);
    }

    pub fn set_health(&self, health: RecoveryHealth) {
        let probed_bit = self.health.load(Ordering::Relaxed) & 0x80;
        self.health.store((health as u8) | probed_bit, Ordering::Relaxed);
    }
}

/// Progress snapshot emitted periodically during a Quick Scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub progress_pct: f32,
    pub files_found: u64,
    pub bytes_scanned: u64,
    pub mb_per_sec: f64,
    pub category_counts: CategoryStats,
}

/// Output returned by any `ScanEngine::scan` execution (including partial results on cancel).
#[derive(Debug)]
pub struct ScanOutput {
    pub entries: Vec<FileEntry>,
    pub dir_table: DirTable,
    pub cancelled: bool,
    pub bad_sector_warnings: u64,
}
