//! Policy module: HuJSON-preserving edits + access analysis.

pub mod analyze;
pub mod hujson;

pub use analyze::*;
pub use hujson::{diff_lines, parse, set, PathSeg};
