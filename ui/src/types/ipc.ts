// Strict TypeScript DTOs matching Rust serde contracts in `trecovery-core` and `src-tauri`.

export type FilesystemType =
  | "Ntfs"
  | "Fat32"
  | "ExFat"
  | "Apfs"
  | "ApfsEncrypted"
  | "BitLockerLocked"
  | "Unknown";

export type MediaType = "Hdd" | "Ssd" | "UsbFlash" | "UsbExternal" | "SdCard" | "Unknown";

export type FileCategory = "Images" | "Documents" | "Video" | "Audio" | "Archives" | "Other";

export type EntryStatusFilter = "All" | "LiveOnly" | "DeletedOnly";

export type RecoveryHealth =
  | "Good"
  | "Partial"
  | "TrimmedSuspected"
  | "Overwritten"
  | "Unsupported";

export type SortField = "Name" | "Path" | "Size" | "ModifiedAt" | "Health";
export type SortDir = "Asc" | "Desc";
export type PreviewKind = "image" | "text" | "none";
export type ScanMode = "QuickScan" | "DeepCarve";

export interface ApiError {
  code: string;
  message: string;
}

export interface AppStatus {
  app_version: string;
  is_elevated: boolean;
  is_portable: boolean;
  udf_volume_guid: string | null;
  udf_physical_disks: number[];
}

export interface VolumeInfo {
  volume_guid: string;
  device_path: string;
  mount_points: string[];
  label: string;
  filesystem: FilesystemType;
  total_bytes: number;
  free_bytes: number | null;
  sector_size: number;
  media_type: MediaType;
  trim_likely: boolean;
  partition_offset?: number | null;
  partition_length?: number | null;
  physical_disk_number?: number | null;
  apfs_volume_index?: number | null;
}

export interface CategoryStats {
  all: number;
  images: number;
  documents: number;
  video: number;
  audio: number;
  archives: number;
  other: number;
}

export interface ScanProgress {
  progress_pct: number;
  files_found: number;
  bytes_scanned: number;
  mb_per_sec: number;
  category_counts: CategoryStats;
}

export interface ScanSummary {
  session_id: number;
  mode: ScanMode;
  total_found: number;
  live_count: number;
  deleted_count: number;
  category_counts: CategoryStats;
  cancelled: boolean;
  bad_sector_warnings: number;
}

export interface FilterCriteria {
  category?: FileCategory | null;
  health?: RecoveryHealth[] | null;
  search_query?: string | null;
  min_size?: number | null;
  max_size?: number | null;
  lost_files_only: boolean;
  entry_status: EntryStatusFilter;
}

export interface SortSpec {
  field: SortField;
  dir: SortDir;
}

export interface QueryRequest {
  session_id: number;
  filter: FilterCriteria;
  sort: SortSpec;
  offset: number;
  limit: number;
}

export interface QueryItem {
  id: number;
  name: string;
  dir_path: string;
  is_lost_file: boolean;
  is_deleted: boolean;
  size: number;
  modified_at: number | null;
  category: FileCategory;
  health: RecoveryHealth;
  health_note: string | null;
}

export interface QueryPage {
  total_matched: number;
  total_matched_bytes: number;
  items: QueryItem[];
  category_counts: CategoryStats;
  live_count: number;
  deleted_count: number;
}

export interface EntryDetail {
  id: number;
  name: string;
  dir_path: string;
  is_lost_file: boolean;
  is_deleted: boolean;
  size: number;
  modified_at: number | null;
  category: FileCategory;
  health: RecoveryHealth;
  health_note: string | null;
  storage_kind: string;
  extent_count: number;
  preview_kind: PreviewKind;
}

export interface TextPreview {
  text: string;
  truncated: boolean;
}

export type SelectionSpec =
  | { mode: "explicit"; ids: number[] }
  | { mode: "filtered"; filter: FilterCriteria; excluded_ids: number[] };

export interface DestinationCheck {
  allowed: boolean;
  error_code: string | null;
  message: string | null;
  destination_volume_guid: string | null;
  free_bytes: number | null;
  destination_fs: FilesystemType | null;
}

export interface RecoverRequest {
  session_id: number;
  dest_path: string;
  selection: SelectionSpec;
  preserve_tree: boolean;
}

export interface RecoveryProgress {
  files_done: number;
  files_total: number;
  bytes_written: number;
  bytes_total: number;
  current_file: string;
}

export interface RecoveryFailure {
  entry_id: number;
  file_name: string;
  reason: string;
}

export interface RecoveryReport {
  succeeded: number;
  failed: RecoveryFailure[];
  skipped_cancelled: number;
  total_bytes_written: number;
  duration_ms: number;
  destination_dir: string;
}
