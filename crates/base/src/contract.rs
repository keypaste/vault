//! Common size bound and error codes shared by all engines and native bindings.
/// Failures contain a short code without supplied passwords, paths or data.
pub type Result<T> = std::result::Result<T, &'static str>;
pub const INVALID: &str = "invalid_data";
pub const UNSUPPORTED: &str = "unsupported_format_or_limit";
pub const IO: &str = "io_error";
pub const LIMIT: usize = 8 * 1024 * 1024;

/// The accepted head or file differs from the one the caller approved.
pub const STALE: &str = "stale_snapshot";
/// Replacement was attempted. Inspect the files and reopen before another commit.
pub const COMMIT_UNCERTAIN: &str = "commit_uncertain";
