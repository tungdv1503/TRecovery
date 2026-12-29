//! Deep Scan (File Carving) module.

pub mod deep_scanner;
pub mod signatures;

pub use deep_scanner::DeepCarveEngine;
pub use signatures::{detect_and_carve_at, CarvedMatch};
