//! Key file permission, symlink and root-containment checks on temporary paths.
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use disk_archive_sealing::{Keyring, SealError, ensure_outside_roots};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn private_dir() -> Result<tempfile::TempDir, std::io::Error> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn chmod(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[test]
fn write_then_load_round_trips_with_private_mode() -> TestResult {
    let dir = private_dir()?;
    let path = dir.path().join("keyring");
    let ring = Keyring::generate()?;
    ring.write_new(&path)?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    let loaded = Keyring::load(&path)?;
    assert_eq!(loaded.key_ids(), ring.key_ids());
    let marker = ring.seal("generic", b"ctx", b"synthetic-value-123")?;
    assert_eq!(
        loaded.open(marker.as_bytes(), b"ctx")?.as_slice(),
        b"synthetic-value-123"
    );
    // Never overwrite an existing key file.
    assert_eq!(
        Keyring::generate()?.write_new(&path).err(),
        Some(SealError::KeyFile)
    );
    assert_eq!(Keyring::load(&path)?.key_ids(), ring.key_ids());
    Ok(())
}

#[test]
fn group_or_other_access_is_refused() -> TestResult {
    let dir = private_dir()?;
    let path = dir.path().join("keyring");
    Keyring::generate()?.write_new(&path)?;
    for mode in [0o640, 0o604, 0o620, 0o602, 0o610] {
        chmod(&path, mode)?;
        assert_eq!(
            Keyring::load(&path).err(),
            Some(SealError::KeyFilePermissions),
            "{mode:o}"
        );
    }
    chmod(&path, 0o400)?;
    assert!(Keyring::load(&path).is_ok());
    chmod(&path, 0o600)?;
    chmod(dir.path(), 0o750)?;
    assert_eq!(
        Keyring::load(&path).err(),
        Some(SealError::KeyFilePermissions)
    );
    assert_eq!(
        Keyring::generate()?
            .write_new(&dir.path().join("second"))
            .err(),
        Some(SealError::KeyFilePermissions)
    );
    chmod(dir.path(), 0o700)?;
    Ok(())
}

#[test]
fn symlinks_missing_and_non_regular_files_are_refused() -> TestResult {
    let dir = private_dir()?;
    let real = dir.path().join("keyring");
    Keyring::generate()?.write_new(&real)?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link)?;
    assert_eq!(
        Keyring::load(&link).err(),
        Some(SealError::KeyFilePermissions)
    );
    assert_eq!(
        Keyring::generate()?.write_new(&link).err(),
        Some(SealError::KeyFile)
    );
    assert_eq!(
        Keyring::load(&dir.path().join("absent")).err(),
        Some(SealError::KeyFile)
    );
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub)?;
    chmod(&sub, 0o700)?;
    assert!(Keyring::load(&sub).is_err());
    Ok(())
}

#[test]
fn corrupt_or_oversized_key_file_is_refused() -> TestResult {
    let dir = private_dir()?;
    let path = dir.path().join("keyring");
    std::fs::write(&path, "disk-archive-keyring v1\nactive zz\n")?;
    chmod(&path, 0o600)?;
    assert_eq!(Keyring::load(&path).err(), Some(SealError::Malformed));
    std::fs::write(&path, vec![b'a'; 16 * 1024 + 1])?;
    assert_eq!(Keyring::load(&path).err(), Some(SealError::Budget));
    std::fs::write(&path, b"")?;
    assert_eq!(Keyring::load(&path).err(), Some(SealError::Malformed));
    Ok(())
}

#[test]
fn key_inside_archive_root_or_work_dir_is_refused() -> TestResult {
    let dir = private_dir()?;
    let root = dir.path().join("root");
    let work = dir.path().join("work");
    let keys = dir.path().join("keys");
    for d in [&root, &work, &keys] {
        std::fs::create_dir(d)?;
    }
    let inside = root.join("nested");
    std::fs::create_dir(&inside)?;
    std::fs::write(inside.join("keyring"), b"")?;
    std::fs::write(keys.join("keyring"), b"")?;
    std::fs::write(work.join("keyring"), b"")?;
    assert_eq!(
        ensure_outside_roots(&inside.join("keyring"), &[&root, &work]).err(),
        Some(SealError::KeyInsideRoot)
    );
    assert_eq!(
        ensure_outside_roots(&work.join("keyring"), &[&root, &work]).err(),
        Some(SealError::KeyInsideRoot)
    );
    // A symlink from outside into a root resolves to the inside path.
    let alias = keys.join("alias");
    std::os::unix::fs::symlink(inside.join("keyring"), &alias)?;
    assert_eq!(
        ensure_outside_roots(&alias, &[&root]).err(),
        Some(SealError::KeyInsideRoot)
    );
    // Path-prefix siblings ("root" vs "root-other") are not containment.
    let sibling = dir.path().join("root-other");
    std::fs::create_dir(&sibling)?;
    std::fs::write(sibling.join("keyring"), b"")?;
    ensure_outside_roots(&sibling.join("keyring"), &[&root, &work])?;
    ensure_outside_roots(&keys.join("keyring"), &[&root, &work])?;
    // Planned key paths that do not exist yet are checked through their parent.
    assert_eq!(
        ensure_outside_roots(&inside.join("planned"), &[&root]).err(),
        Some(SealError::KeyInsideRoot)
    );
    ensure_outside_roots(&keys.join("planned"), &[&root, &work])?;
    assert_eq!(
        ensure_outside_roots(&dir.path().join("absent/planned"), &[&root]).err(),
        Some(SealError::KeyFile)
    );
    // Unresolvable roots fail closed.
    assert_eq!(
        ensure_outside_roots(&keys.join("keyring"), &[&dir.path().join("absent")]).err(),
        Some(SealError::KeyFile)
    );
    Ok(())
}

/// A FIFO must be refused without blocking on a missing writer. `mknodat` is not
/// available on Apple targets; the non-blocking open applies there too.
#[cfg(not(target_vendor = "apple"))]
#[test]
fn fifo_is_refused_without_blocking() -> TestResult {
    use rustix::fs::{CWD, FileType, Mode};
    let dir = private_dir()?;
    let fifo = dir.path().join("fifo");
    rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(
        Keyring::load(&fifo).err(),
        Some(SealError::KeyFilePermissions)
    );
    Ok(())
}
