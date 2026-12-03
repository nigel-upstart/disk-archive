//! Bounded async archive orchestration and trusted filesystem/state adapters.
//!
//! Mutation requires cooperative exclusive ownership of every configured source root.
//! Advisory directory locks do not exclude uncooperative processes; absent that protocol,
//! callers must use metadata-only [`discovery::dry_run`], never enable the mutable pipeline.

pub mod blocking;
pub mod cli;
pub mod delete;
pub mod discovery;
pub mod filesystem;
pub mod manifest;
pub mod pipeline;
pub mod process;
pub mod profile;
pub mod scanner;
pub mod state;
pub mod work;

/// Value-free reasons for a candidate that failed closed before upload preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockReason {
    /// The native scanner rejected a carrier it could not safely represent for redaction.
    UnsupportedEncoding,
    /// The scanner reported that it hit a resource limit.
    ScanBounds,
    /// A read/engine failure or contract violation prevented a complete scan.
    ScanIncomplete,
    /// Building a redaction plan or applying the rewrite failed.
    RedactionFailed,
    /// The output could not pass local post-rewrite verification.
    VerificationFailed,
}

/// Static, value-free failures. Never embed source bytes, paths or SDK diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Invalid arguments, settings or ownership assumptions.
    Configuration,
    /// Filesystem or state I/O failed.
    Io,
    /// Another cooperative owner holds the namespace.
    Locked,
    /// Source identity changed or a symlink/special file was encountered.
    SourceChanged,
    /// A resource limit was exceeded; partial output must not be accepted.
    Budget,
    /// A worker failed; partial results are invalid.
    Worker,
    /// Cancellation was requested.
    Cancelled,
    /// Scan/redaction verification failed closed without a more specific reason.
    Blocked,
    /// Scan/redaction verification failed closed for a known static reason.
    BlockedAt(BlockReason),
    /// Remote verification or transport failed.
    Store,
    /// AWS credential resolution failed (for example an expired SSO session), so the final
    /// attempt was not sent; earlier attempts or requests may have reached S3. Carries no profile, account
    /// or token values.
    Credentials,
    /// Optional capture failed; pipeline cleanup completed before reporting it.
    Profiling,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
