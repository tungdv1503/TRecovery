//! Safe streaming recovery, entry reader, lazy TRIM probing, and fail-closed overwrite guard.

pub mod entry_reader;
pub mod safe_recoverer;
pub mod volume_guard;

pub use entry_reader::{probe_trimmed_suspected, read_entry_bounded, stream_entry_to_writer};
pub use safe_recoverer::{recover_entries, RecoveryFailure, RecoveryProgress, RecoveryReport};
pub use volume_guard::{
    is_reparse_point, is_unc_path, resolve_path_volume_guid, sanitize_component,
    sanitize_relative_segments, to_extended_path, validate_destination, DestinationCheck,
};
