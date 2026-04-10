//! Error types for the `bpfui-core` crate.

use thiserror::Error;

/// Result type used across `bpfui-core`.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by core inventory loading code.
#[derive(Debug, Error)]
pub enum Error {
    /// Returned when inventory collection fails while querying the kernel.
    #[error("failed to query BPF inventory: {0}")]
    Query(String),
}
