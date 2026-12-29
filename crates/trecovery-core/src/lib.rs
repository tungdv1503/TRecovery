//! Core read-only volume I/O, filesystem Quick Scan parsers, indexing, and safe recovery engine.

pub mod diagnostics;
pub mod error;
pub mod fs;
pub mod index;
pub mod io;
pub mod recovery;
pub mod scanner;

pub use error::{RecoveryError, Result};
