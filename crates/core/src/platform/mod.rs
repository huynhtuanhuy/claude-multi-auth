//! Operating-system primitives.
//!
//! Every Unix- or Windows-specific filesystem and process call cma makes
//! lives here, so the rest of the crate calls one API. The Unix bodies are
//! the original ones; the security invariants they uphold are explained at
//! their call sites.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// Identity of a file: the volume it lives on and its index there
/// (`dev`/`ino` on Unix, volume serial number and file ID on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    pub volume: u64,
    pub index: u128,
}
