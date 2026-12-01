//! Recoverable, authenticated sealing of flagged secret spans (issue #41).
//!
//! **Not wired into the archive pipeline.** Default archiving continues to redact
//! irreversibly. Sealing changes what an archive object discloses to a key holder,
//! so enabling it is an owner decision recorded in ADR 008, not a configuration
//! default. This crate provides the primitive, its key file handling and its
//! fail-closed recovery path so the decision can be evaluated with evidence.
//!
//! A span is replaced by a self-describing marker:
//!
//! ```text
//! [ENCRYPTED-SECRET:v1:<label>:<kid>:<base64url(nonce || ciphertext || tag)>]
//! ```
//!
//! AES-256-GCM-SIV with a fresh random 96-bit nonce per span. The label, key id
//! and a caller-supplied context (for example the archive object key) are
//! authenticated as associated data, so a marker cannot be relabelled, moved to a
//! different key id or transplanted into another context without failing.
//! Nonces and key ids are public. The 256-bit key is the only secret.
//!
//! Errors are static categories. Nothing in this crate formats plaintext, key
//! bytes, markers or paths into errors, and no secret-bearing type implements
//! `Debug`, `Clone` or serialization.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::ops::Range;
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustix::fs::{Mode, OFlags};
use zeroize::{Zeroize as _, Zeroizing};

/// Every sealed marker begins with these bytes.
pub const MARKER_PREFIX: &[u8] = b"[ENCRYPTED-SECRET:v1:";
/// Reserved marker family for every version. Recovery refuses any family member it
/// cannot authenticate (including unsupported versions); sealing refuses input that
/// already contains it.
pub const MARKER_FAMILY: &[u8] = b"[ENCRYPTED-SECRET:";
/// Largest plaintext span accepted by [`Keyring::seal`].
pub const MAX_SPAN_BYTES: usize = 64 * 1024;
/// Longest possible marker; recovery never scans further than this for a terminator.
pub const MAX_MARKER_BYTES: usize = MARKER_PREFIX.len()
    + MAX_LABEL_BYTES
    + 1
    + KID_HEX
    + 1
    + (NONCE_LEN + MAX_SPAN_BYTES + TAG_LEN).div_ceil(3) * 4
    + 1;

const MAX_LABEL_BYTES: usize = 64;
const KEY_LEN: usize = 32;
const KID_LEN: usize = 8;
const KID_HEX: usize = KID_LEN * 2;
const TAG_LEN: usize = 16;
const MAX_KEYS: usize = 64;
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;
const KEY_FILE_HEADER: &str = "disk-archive-keyring v1";
const AAD_DOMAIN: &[u8] = b"disk-archive/sealed-span/v1\0";

/// Value-free failure categories. Callers must treat every error as "do not use
/// any partial output": block the file during archiving, refuse during recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// Bad label, empty/oversized span, or unsorted/overlapping/out-of-range spans.
    Invalid,
    /// The input already contains marker bytes outside the spans being sealed, so
    /// an exact round trip could not be guaranteed.
    Ambiguous,
    /// The operating-system random generator or AEAD primitive failed.
    Crypto,
    /// The keyring has no active key for sealing.
    NoActiveKey,
    /// A marker names a key id that is not in the keyring (missing key).
    UnknownKey,
    /// A marker or key file is syntactically malformed or truncated.
    Malformed,
    /// Authentication failed: wrong key, wrong context, or tampered marker.
    Authentication,
    /// An output or input bound was exceeded.
    Budget,
    /// The key file could not be opened, read or written.
    KeyFile,
    /// The key file or its directory is a symlink, not a regular file/directory,
    /// owned by another user, or accessible to group/other.
    KeyFilePermissions,
    /// The key file is inside a configured archive root or work directory.
    KeyInsideRoot,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "secret sealing failed: {self:?}")
    }
}

impl std::error::Error for SealError {}

/// Public, non-secret key identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; KID_LEN]);

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct Entry {
    id: KeyId,
    secret: Zeroizing<[u8; KEY_LEN]>,
}

/// Ordered key set with exactly one active sealing key. Retired keys only open.
///
/// Intentionally neither `Debug`, `Clone` nor serializable except through
/// [`Keyring::to_key_file`], whose output is itself secret.
///
/// ```compile_fail
/// # fn expose(k: disk_archive_sealing::Keyring) {
/// let _ = format!("{k:?}");
/// # }
/// ```
pub struct Keyring {
    /// Last entry is active.
    entries: Vec<Entry>,
}

impl Keyring {
    /// Generate a keyring holding one fresh random key from the OS generator.
    ///
    /// # Errors
    /// [`SealError::Crypto`] when the system random generator fails.
    pub fn generate() -> Result<Self, SealError> {
        let mut ring = Self {
            entries: Vec::with_capacity(MAX_KEYS),
        };
        ring.rotate()?;
        Ok(ring)
    }

    /// Add a new random active key. Previous keys remain available for opening.
    ///
    /// # Errors
    /// Random generator failure or more than 64 keys.
    pub fn rotate(&mut self) -> Result<KeyId, SealError> {
        if self.entries.len() >= MAX_KEYS {
            return Err(SealError::Budget);
        }
        self.entries
            .try_reserve_exact(MAX_KEYS - self.entries.len())
            .map_err(|_| SealError::Budget)?;
        let mut secret = Zeroizing::new([0_u8; KEY_LEN]);
        aws_lc_rs::rand::fill(secret.as_mut_slice()).map_err(|_| SealError::Crypto)?;
        let mut id = [0_u8; KID_LEN];
        loop {
            aws_lc_rs::rand::fill(&mut id).map_err(|_| SealError::Crypto)?;
            if self.entry(KeyId(id)).is_none() {
                break;
            }
        }
        self.entries.push(Entry {
            id: KeyId(id),
            secret,
        });
        Ok(KeyId(id))
    }

    /// Key id used for new seals.
    ///
    /// # Errors
    /// [`SealError::NoActiveKey`] for an empty keyring.
    pub fn active(&self) -> Result<KeyId, SealError> {
        self.entries
            .last()
            .map(|e| e.id)
            .ok_or(SealError::NoActiveKey)
    }

    /// All key ids, oldest first. Non-secret.
    #[must_use]
    pub fn key_ids(&self) -> Vec<KeyId> {
        self.entries.iter().map(|e| e.id).collect()
    }

    fn entry(&self, id: KeyId) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Seal one span. Two seals of the same plaintext produce different markers.
    ///
    /// # Errors
    /// Invalid label, empty or oversized plaintext, or RNG/AEAD failure.
    pub fn seal(&self, label: &str, context: &[u8], plaintext: &[u8]) -> Result<String, SealError> {
        validate_label(label)?;
        if plaintext.is_empty() || plaintext.len() > MAX_SPAN_BYTES {
            return Err(SealError::Invalid);
        }
        let entry = self.entries.last().ok_or(SealError::NoActiveKey)?;
        let key = aead_key(entry)?;
        let mut nonce = [0_u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| SealError::Crypto)?;
        let mut payload = Zeroizing::new(Vec::new());
        payload
            .try_reserve_exact(NONCE_LEN + plaintext.len() + TAG_LEN)
            .map_err(|_| SealError::Budget)?;
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(plaintext);
        let body = payload.get_mut(NONCE_LEN..).ok_or(SealError::Invalid)?;
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(entry.id, label, context)),
                body,
            )
            .map_err(|_| SealError::Crypto)?;
        payload.extend_from_slice(tag.as_ref());
        let mut marker =
            String::from_utf8(MARKER_PREFIX.to_vec()).map_err(|_| SealError::Invalid)?;
        marker.push_str(label);
        marker.push(':');
        marker.push_str(&entry.id.to_string());
        marker.push(':');
        URL_SAFE_NO_PAD.encode_string(payload.as_slice(), &mut marker);
        marker.push(']');
        Ok(marker)
    }

    /// Open exactly one marker. Returns the plaintext in zeroizing storage.
    ///
    /// # Errors
    /// [`SealError::Malformed`], [`SealError::UnknownKey`] or
    /// [`SealError::Authentication`]; never partial plaintext.
    pub fn open(&self, marker: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let parsed = parse_marker(marker)?;
        let entry = self.entry(parsed.id).ok_or(SealError::UnknownKey)?;
        let mut payload = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(parsed.payload)
                .map_err(|_| SealError::Malformed)?,
        );
        if payload.len() <= NONCE_LEN + TAG_LEN
            || payload.len() > NONCE_LEN + MAX_SPAN_BYTES + TAG_LEN
        {
            return Err(SealError::Malformed);
        }
        let nonce: [u8; NONCE_LEN] = payload
            .get(..NONCE_LEN)
            .and_then(|n| n.try_into().ok())
            .ok_or(SealError::Malformed)?;
        let key = aead_key(entry)?;
        let body = payload.get_mut(NONCE_LEN..).ok_or(SealError::Malformed)?;
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(parsed.id, parsed.label, context)),
                body,
            )
            .map_err(|_| SealError::Authentication)?
            .len();
        let plaintext = body.get(..plain_len).ok_or(SealError::Malformed)?;
        Ok(Zeroizing::new(plaintext.to_vec()))
    }

    /// Replace each `(range, label)` span of `input` by a sealed marker, leaving
    /// every other byte unchanged. Ranges must be non-empty, sorted and disjoint.
    ///
    /// Fails with [`SealError::Ambiguous`] if bytes outside the spans already
    /// contain [`MARKER_FAMILY`], so [`Keyring::restore`] is an exact inverse.
    ///
    /// # Errors
    /// Any error invalidates the whole result; the caller must block, not upload.
    pub fn seal_spans(
        &self,
        input: &[u8],
        spans: &[(Range<usize>, &str)],
        context: &[u8],
        max_output: usize,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let mut output = Zeroizing::new(Vec::new());
        let mut pos = 0;
        for (range, label) in spans {
            if range.start < pos || range.start >= range.end || range.end > input.len() {
                return Err(SealError::Invalid);
            }
            let plain = input.get(pos..range.start).ok_or(SealError::Invalid)?;
            append(&mut output, plain, max_output)?;
            let marker = self.seal(
                label,
                context,
                input.get(range.clone()).ok_or(SealError::Invalid)?,
            )?;
            append(&mut output, marker.as_bytes(), max_output)?;
            pos = range.end;
        }
        append(
            &mut output,
            input.get(pos..).ok_or(SealError::Invalid)?,
            max_output,
        )?;
        // Check the plain regions of the original as well as joins around markers:
        // a span boundary must not manufacture a prefix the restorer would parse.
        if count_prefixes(&output) != spans.len() {
            return Err(SealError::Ambiguous);
        }
        Ok(output)
    }

    /// Replace every marker in `input` by its plaintext. Any malformed, unknown-key
    /// or unauthenticated marker fails the whole call (no partial recovery output).
    ///
    /// # Errors
    /// See [`Keyring::open`]; [`SealError::Budget`] when output exceeds `max_output`.
    pub fn restore(
        &self,
        input: &[u8],
        context: &[u8],
        max_output: usize,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        // Restored output never exceeds the encoded input; reserve once so appends
        // never reallocate and strand earlier plaintext.
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(input.len().min(max_output))
            .map_err(|_| SealError::Budget)?;
        let mut pos = 0;
        while let Some(start) = find(input.get(pos..).ok_or(SealError::Invalid)?, MARKER_FAMILY)
            .map(|offset| pos + offset)
        {
            append(
                &mut output,
                input.get(pos..start).ok_or(SealError::Invalid)?,
                max_output,
            )?;
            let window_end = input.len().min(start.saturating_add(MAX_MARKER_BYTES));
            let window = input.get(start..window_end).ok_or(SealError::Invalid)?;
            let end = start
                + window
                    .iter()
                    .position(|b| *b == b']')
                    .ok_or(SealError::Malformed)?
                + 1;
            let plaintext = self.open(input.get(start..end).ok_or(SealError::Invalid)?, context)?;
            append(&mut output, &plaintext, max_output)?;
            pos = end;
        }
        append(
            &mut output,
            input.get(pos..).ok_or(SealError::Invalid)?,
            max_output,
        )?;
        Ok(output)
    }

    /// Parse the text key file format. The input is secret; zeroize it afterwards.
    ///
    /// ```text
    /// disk-archive-keyring v1
    /// retired <16 hex kid> <64 hex key>
    /// active <16 hex kid> <64 hex key>
    /// ```
    ///
    /// # Errors
    /// [`SealError::Malformed`] unless there is exactly one `active` line, it is
    /// last, key ids are unique and every line is canonical lowercase hex.
    pub fn parse_key_file(bytes: &[u8]) -> Result<Self, SealError> {
        if bytes.len() > MAX_KEY_FILE_BYTES {
            return Err(SealError::Budget);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| SealError::Malformed)?;
        let mut lines = text
            .strip_suffix('\n')
            .ok_or(SealError::Malformed)?
            .split('\n');
        if lines.next() != Some(KEY_FILE_HEADER) {
            return Err(SealError::Malformed);
        }
        // Fixed capacity: growth would relocate and release unwiped key arrays.
        let mut entries: Vec<Entry> = Vec::with_capacity(MAX_KEYS);
        let mut active_seen = false;
        for line in lines {
            if active_seen || entries.len() >= MAX_KEYS {
                return Err(SealError::Malformed);
            }
            let mut fields = line.split(' ');
            let (Some(state), Some(kid), Some(key), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(SealError::Malformed);
            };
            match state {
                "active" => active_seen = true,
                "retired" => {}
                _ => return Err(SealError::Malformed),
            }
            let mut id = [0_u8; KID_LEN];
            decode_hex(kid, &mut id)?;
            let mut secret = Zeroizing::new([0_u8; KEY_LEN]);
            decode_hex(key, secret.as_mut_slice())?;
            if entries.iter().any(|e| e.id == KeyId(id)) {
                return Err(SealError::Malformed);
            }
            entries.push(Entry {
                id: KeyId(id),
                secret,
            });
        }
        if !active_seen {
            return Err(SealError::NoActiveKey);
        }
        Ok(Self { entries })
    }

    /// Serialize to the key file format. The returned text is secret key material.
    #[must_use]
    pub fn to_key_file(&self) -> Zeroizing<String> {
        // Reserve the exact size first: growth would free buffers holding key bytes.
        let line = "retired ".len() + KID_HEX + 1 + KEY_LEN * 2 + 1;
        let mut out = Zeroizing::new(String::with_capacity(
            KEY_FILE_HEADER.len() + 1 + line * self.entries.len(),
        ));
        out.push_str(KEY_FILE_HEADER);
        out.push('\n');
        let last = self.entries.len().saturating_sub(1);
        for (index, entry) in self.entries.iter().enumerate() {
            out.push_str(if index == last { "active " } else { "retired " });
            out.push_str(&entry.id.to_string());
            out.push(' ');
            for byte in entry.secret.iter() {
                push_hex(&mut out, *byte);
            }
            out.push('\n');
        }
        out
    }

    /// Load a key file without following a final symlink. Refuses a file that is
    /// not regular, is owned by another user, or grants any group/other access,
    /// and refuses a parent directory with the same defects.
    ///
    /// # Errors
    /// [`SealError::KeyFilePermissions`], [`SealError::KeyFile`] or parse errors.
    pub fn load(path: &Path) -> Result<Self, SealError> {
        let (dir, name) = checked_parent(path)?;
        // NONBLOCK: a FIFO planted at the path must not hang before the fstat check.
        let fd = rustix::fs::openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                SealError::KeyFilePermissions
            } else {
                SealError::KeyFile
            }
        })?;
        let file = File::from(fd);
        check_private(&file, false)?;
        // Preallocate so reading never reallocates and strands unzeroized copies.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
        let limit = u64::try_from(MAX_KEY_FILE_BYTES).map_err(|_| SealError::Budget)? + 1;
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|_| SealError::KeyFile)?;
        Self::parse_key_file(&bytes)
    }

    /// Write a new key file with mode 0600. Never overwrites an existing path.
    /// The parent directory must already exist, be owned by the caller and grant
    /// no group/other access. Rotation that replaces a file is separate work.
    ///
    /// # Errors
    /// [`SealError::KeyFilePermissions`] or [`SealError::KeyFile`].
    pub fn write_new(&self, path: &Path) -> Result<(), SealError> {
        let (dir, name) = checked_parent(path)?;
        let fd = rustix::fs::openat(
            &dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| SealError::KeyFile)?;
        let mut file = File::from(fd);
        let written = check_private(&file, false).and_then(|()| {
            file.write_all(self.to_key_file().as_bytes())
                .map_err(|_| SealError::KeyFile)?;
            file.sync_all().map_err(|_| SealError::KeyFile)?;
            // Persist the directory entry too; the key may be the only copy.
            dir.sync_all().map_err(|_| SealError::KeyFile)
        });
        if written.is_err() {
            // EXCL guarantees this call created the entry: remove the partial file so
            // a retry is possible. The original error is what the caller needs.
            drop(file);
            let _ = rustix::fs::unlinkat(&dir, name, rustix::fs::AtFlags::empty());
        }
        written
    }
}

/// Refuse a key path located inside any archive root or work directory, so that
/// discovery can never archive (or delete) the key itself. Paths are canonicalized;
/// a root or key path that cannot be resolved fails closed.
///
/// # Errors
/// [`SealError::KeyInsideRoot`] or [`SealError::KeyFile`].
pub fn ensure_outside_roots(key_path: &Path, roots: &[&Path]) -> Result<(), SealError> {
    // A planned (not yet created) key path resolves through its parent, so callers
    // can check before `write_new`. Existing paths, including symlinks, resolve fully.
    let key = match std::fs::canonicalize(key_path) {
        Ok(key) => key,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let name = key_path.file_name().ok_or(SealError::KeyFile)?;
            let parent = match key_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            std::fs::canonicalize(parent)
                .map_err(|_| SealError::KeyFile)?
                .join(name)
        }
        Err(_) => return Err(SealError::KeyFile),
    };
    for root in roots {
        let root = std::fs::canonicalize(root).map_err(|_| SealError::KeyFile)?;
        if key.starts_with(&root) {
            return Err(SealError::KeyInsideRoot);
        }
    }
    Ok(())
}

struct Marker<'a> {
    label: &'a str,
    id: KeyId,
    payload: &'a [u8],
}

fn parse_marker(marker: &[u8]) -> Result<Marker<'_>, SealError> {
    if marker.len() > MAX_MARKER_BYTES {
        return Err(SealError::Malformed);
    }
    let body = marker
        .strip_prefix(MARKER_PREFIX)
        .and_then(|m| m.strip_suffix(b"]"))
        .ok_or(SealError::Malformed)?;
    let mut fields = body.split(|b| *b == b':');
    let (Some(label), Some(kid), Some(payload), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(SealError::Malformed);
    };
    let label = std::str::from_utf8(label).map_err(|_| SealError::Malformed)?;
    validate_label(label).map_err(|_| SealError::Malformed)?;
    let mut id = [0_u8; KID_LEN];
    decode_hex(
        std::str::from_utf8(kid).map_err(|_| SealError::Malformed)?,
        &mut id,
    )?;
    Ok(Marker {
        label,
        id: KeyId(id),
        payload,
    })
}

fn validate_label(label: &str) -> Result<(), SealError> {
    if label.is_empty()
        || label.len() > MAX_LABEL_BYTES
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(SealError::Invalid);
    }
    Ok(())
}

/// Length-prefixed so that no two (kid, label, context) triples share an encoding.
fn associated_data(id: KeyId, label: &str, context: &[u8]) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(AAD_DOMAIN.len() + KID_LEN + 1 + label.len() + 8 + context.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(&id.0);
    // Labels are validated to at most 64 bytes.
    aad.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
    aad.extend_from_slice(label.as_bytes());
    aad.extend_from_slice(
        &u64::try_from(context.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    aad.extend_from_slice(context);
    aad
}

fn aead_key(entry: &Entry) -> Result<LessSafeKey, SealError> {
    UnboundKey::new(&AES_256_GCM_SIV, entry.secret.as_slice())
        .map(LessSafeKey::new)
        .map_err(|_| SealError::Crypto)
}

/// Open and validate the parent directory, returning its descriptor and the final
/// component. Callers use `openat` on that descriptor, so a parent renamed or
/// replaced after validation cannot redirect the key file.
fn checked_parent(path: &Path) -> Result<(File, &std::ffi::OsStr), SealError> {
    let name = path.file_name().ok_or(SealError::KeyFile)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let fd = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| SealError::KeyFilePermissions)?;
    let dir = File::from(fd);
    check_private(&dir, true)?;
    Ok((dir, name))
}

/// Checks the opened descriptor (fstat), not the path, so a swap after open is moot.
fn check_private(file: &File, directory: bool) -> Result<(), SealError> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = file.metadata().map_err(|_| SealError::KeyFile)?;
    let kind_ok = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !kind_ok
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(SealError::KeyFilePermissions);
    }
    Ok(())
}

fn append(output: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<(), SealError> {
    if output
        .len()
        .checked_add(bytes.len())
        .is_none_or(|n| n > max)
    {
        return Err(SealError::Budget);
    }
    output
        .try_reserve_exact(bytes.len())
        .map_err(|_| SealError::Budget)?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn count_prefixes(bytes: &[u8]) -> usize {
    bytes
        .windows(MARKER_FAMILY.len())
        .filter(|w| *w == MARKER_FAMILY)
        .count()
}

fn decode_hex(text: &str, out: &mut [u8]) -> Result<(), SealError> {
    let digits = text.as_bytes();
    if digits.len() != out.len() * 2 {
        return Err(SealError::Malformed);
    }
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        let (Some(high), Some(low)) = (hex_value(*high), hex_value(*low)) else {
            out.zeroize();
            return Err(SealError::Malformed);
        };
        *byte = (high << 4) | low;
    }
    Ok(())
}

const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for nibble in [byte >> 4, byte & 0x0f] {
        out.push(char::from(
            DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
        ));
    }
}
