use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use disk_archive_core::config::Config;
use disk_archive_profiling::ProfileError;
use rustix::fs::{Mode, OFlags, openat};

use crate::filesystem::open_absolute_directory;

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

pub(super) fn open(path: &Path, config: &Config) -> Result<File, ProfileError> {
    // Path::file_name strips directory syntax; do not create a different entry
    // from the name supplied by the operator.
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") {
        return Err(ProfileError::Output);
    }
    let name = path.file_name().ok_or(ProfileError::Output)?;
    let parent = path.parent().ok_or(ProfileError::Output)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize().map_err(|_| ProfileError::Output)?;
    let directory = open_absolute_directory(&parent).map_err(|_| ProfileError::Output)?;

    let mut protected = BTreeSet::new();
    let work = config.work_dir.as_ref().ok_or(ProfileError::Output)?;
    match work.metadata() {
        Ok(metadata) => {
            protected.insert(identity(&metadata));
        }
        // If the work directory does not yet exist it cannot contain the open parent.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ProfileError::Output),
    }
    for root in config.roots_all_files.iter().chain(&config.roots_jsonl) {
        protected.insert(identity(
            &root.metadata().map_err(|_| ProfileError::Output)?,
        ));
    }

    // Compare directory identities, not path spelling (which may vary by case or alias).
    // The quiescent namespace contract excludes hidden mount aliases and renames.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut ancestor = directory.try_clone().map_err(|_| ProfileError::Output)?;
    let mut current = identity(&ancestor.metadata().map_err(|_| ProfileError::Output)?);
    for _ in parent.ancestors() {
        if protected.contains(&current) {
            return Err(ProfileError::Output);
        }
        ancestor = File::from(
            openat(&ancestor, "..", flags, Mode::empty()).map_err(|_| ProfileError::Output)?,
        );
        let next = identity(&ancestor.metadata().map_err(|_| ProfileError::Output)?);
        if next == current {
            // Use the checked descriptor, not the original pathname, for creation.
            return openat(
                &directory,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::RUSR | Mode::WUSR,
            )
            .map(File::from)
            .map_err(|_| ProfileError::Output);
        }
        current = next;
    }
    Err(ProfileError::Output)
}
