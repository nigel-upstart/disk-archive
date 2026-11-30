use std::ffi::OsString;
use std::fs::File;
use std::io::Write as _;
use std::mem::ManuallyDrop;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{ProfileError, trace::private_output};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Heap profiler guard, constructed only after dry-run. The allocator exists in
/// heap-feature binaries, but does not collect or create resources until this guard.
pub struct HeapSession {
    profiler: Option<ManuallyDrop<dhat::Profiler>>,
    output: Option<File>,
}

impl HeapSession {
    /// Start explicitly; never overwrite a previous artifact.
    ///
    /// # Errors
    /// Rejects an active profiler, non-Unicode process arguments or an unavailable output.
    pub fn start(path: &Path) -> Result<Self, ProfileError> {
        Self::start_to(private_output(path)?)
    }

    /// Start using a private output opened relative to a validated directory.
    /// Callers must supply a newly created, empty file open for writing.
    ///
    /// # Errors
    /// Rejects an active profiler or non-Unicode process arguments.
    pub fn start_to(output: File) -> Result<Self, ProfileError> {
        // DHAT 0.3.3 constructs its raw in-memory command line with env::args(),
        // which panics on non-Unicode input before we can sanitize the artifact.
        supported_arguments(std::env::args_os())?;
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Err(ProfileError::AlreadyInitialized);
        }
        Ok(Self {
            profiler: Some(ManuallyDrop::new(dhat::Profiler::builder().build())),
            output: Some(output),
        })
    }

    /// Export DHAT JSON without its raw command line ever reaching disk.
    ///
    /// # Errors
    /// Rejects malformed profiler output or file failures.
    pub fn finish(mut self) -> Result<(), ProfileError> {
        self.finish_inner()
    }

    fn finish_inner(&mut self) -> Result<(), ProfileError> {
        let Some(mut profiler) = self.profiler.take() else {
            return Ok(());
        };
        // Pinned dhat 0.3.3's public memory-export API finishes the profiler.
        // ManuallyDrop prevents a second finish in dhat::Profiler::drop; no unsafe
        // code or raw intermediate profile file is needed. Recheck on upgrades.
        let raw = profiler.drop_and_get_memory_output();
        ACTIVE.store(false, Ordering::Release);
        let mut value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| ProfileError::Budget)?;
        let object = value.as_object_mut().ok_or(ProfileError::Budget)?;
        object.insert("cmd".into(), "disk-archive synthetic profile".into());
        let mut output = self.output.take().ok_or(ProfileError::Output)?;
        serde_json::to_writer(&mut output, &value).map_err(|_| ProfileError::Output)?;
        output.flush().map_err(|_| ProfileError::Output)
    }
}

impl Drop for HeapSession {
    fn drop(&mut self) {
        let _ = self.finish_inner();
    }
}

fn supported_arguments(args: impl IntoIterator<Item = OsString>) -> Result<(), ProfileError> {
    if args.into_iter().any(|arg| arg.to_str().is_none()) {
        return Err(ProfileError::UnsupportedArguments);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt as _;

    use super::{OsString, ProfileError, supported_arguments};

    #[test]
    fn rejects_non_unicode_before_starting_the_profiler() {
        assert_eq!(supported_arguments([OsString::from("synthetic")]), Ok(()));
        assert_eq!(
            supported_arguments([OsString::from_vec(vec![0xff])]),
            Err(ProfileError::UnsupportedArguments)
        );
    }
}
