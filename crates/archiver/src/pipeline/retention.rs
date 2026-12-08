//! Bounded per-run retention diagnostics. Keys are static classes, never file data.

use std::collections::BTreeMap;
use std::fmt;

use crate::{BlockReason, Error};

/// Why a retention event was counted. These are outcome classes, not root-cause diagnoses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RetentionReason {
    /// Traversal, metadata or key encoding prevented admission.
    Discovery,
    /// An outstanding upload intent is outside the configured roots.
    OutsideRoots,
    /// A selected generation collided with immutable Deleted history.
    NamespaceConflict,
    /// Local scanning, redaction or output verification failed closed without a specific reason.
    Blocked,
    /// Pre-upload block with a more specific, value-free reason.
    BlockedAt(BlockReason),
    /// Source eligibility, safety or identity checks no longer passed.
    SourceChanged,
    /// A processing or storage resource limit was reached.
    Budget,
    /// Local filesystem I/O failed.
    Io,
    /// The storage credential provider failed to resolve credentials.
    Credentials,
    /// Other storage errors, including preparation, upload or remote verification failures.
    Store,
    /// The candidate operation was interrupted by cancellation.
    Cancelled,
    /// Another per-candidate error prevented completion.
    Other,
}

impl From<Error> for RetentionReason {
    fn from(error: Error) -> Self {
        match error {
            Error::Blocked => Self::Blocked,
            Error::BlockedAt(reason) => Self::BlockedAt(reason),
            Error::SourceChanged => Self::SourceChanged,
            Error::Budget => Self::Budget,
            Error::Io => Self::Io,
            Error::Credentials => Self::Credentials,
            Error::Store => Self::Store,
            Error::Cancelled => Self::Cancelled,
            Error::Configuration | Error::Locked | Error::Worker | Error::Profiling => Self::Other,
        }
    }
}

impl RetentionReason {
    const fn label(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::OutsideRoots => "outside_roots",
            Self::NamespaceConflict => "namespace_conflict",
            Self::Blocked => "blocked",
            Self::BlockedAt(BlockReason::UnsupportedEncoding) => "unsupported_encoding",
            Self::BlockedAt(BlockReason::ScanBounds) => "scan_bounds",
            Self::BlockedAt(BlockReason::ScanIncomplete) => "scan_incomplete",
            Self::BlockedAt(BlockReason::RedactionFailed) => "redaction_failed",
            Self::BlockedAt(BlockReason::VerificationFailed) => "verification_failed",
            Self::SourceChanged => "source_changed",
            Self::Budget => "budget",
            Self::Io => "io",
            Self::Credentials => "credentials",
            Self::Store => "store",
            Self::Cancelled => "cancelled",
            Self::Other => "other",
        }
    }
}

/// Aggregate retention events grouped by static reason. Zero counts are omitted on display.
#[derive(Debug, Default)]
pub struct RetentionCounts(BTreeMap<RetentionReason, usize>);

impl RetentionCounts {
    /// Count for a single reason, or zero if it was not observed.
    #[must_use]
    pub fn count(&self, reason: RetentionReason) -> usize {
        self.0.get(&reason).copied().unwrap_or_default()
    }

    /// Nonzero counts with the same static reason labels used in the CLI summary.
    pub(crate) fn labeled_counts(&self) -> impl Iterator<Item = (&'static str, usize)> + '_ {
        self.0
            .iter()
            .map(|(reason, &count)| (reason.label(), count))
    }

    pub(super) fn record(&mut self, reason: RetentionReason, count: usize) -> Result<(), Error> {
        if count != 0 {
            let bucket = self.0.entry(reason).or_default();
            *bucket = bucket.checked_add(count).ok_or(Error::Budget)?;
        }
        Ok(())
    }

    pub(super) fn total(&self) -> Result<usize, Error> {
        self.0
            .values()
            .try_fold(0_usize, |sum, count| sum.checked_add(*count))
            .ok_or(Error::Budget)
    }
}

impl fmt::Display for RetentionCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (label, count) in self.labeled_counts() {
            write!(f, "{separator}{label}={count}")?;
            separator = " ";
        }
        Ok(())
    }
}
