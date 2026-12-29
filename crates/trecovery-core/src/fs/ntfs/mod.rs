//! NTFS Quick Scan parser module.

pub mod bitmap;
pub mod boot_sector;
pub mod data_runs;
pub mod mft_record;
pub mod scanner;

pub use boot_sector::NtfsBootSector;
pub use scanner::scan_ntfs;
