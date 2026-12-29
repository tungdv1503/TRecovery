//! exFAT Quick Scan parser module.

pub mod bitmap;
pub mod boot_sector;
pub mod fat_table;
pub mod scanner;

pub use boot_sector::ExFatBootSector;
pub use scanner::scan_exfat;
