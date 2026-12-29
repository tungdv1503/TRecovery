//! FAT32 Quick Scan parser module.

pub mod boot_sector;
pub mod fat_table;
pub mod lfn;
pub mod scanner;

pub use boot_sector::Fat32BootSector;
pub use scanner::scan_fat32;
