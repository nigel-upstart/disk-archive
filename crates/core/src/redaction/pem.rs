//! Conservative framing around the verified byte-level delimiter helpers.

use disk_archive_verified::pem;
use zeroize::Zeroizing;

use super::{Limits, RedactError, append};

struct Open {
    label: Zeroizing<Vec<u8>>,
    bytes: usize,
    multiline: bool,
}

pub(super) struct BoundedPem {
    limits: Limits,
    open: Option<Open>,
    retained: Zeroizing<Vec<u8>>,
    replacements: u64,
}

impl BoundedPem {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            open: None,
            retained: Zeroizing::new(Vec::new()),
            replacements: 0,
        }
    }

    pub(super) fn touches_span(&self, line: &[u8]) -> bool {
        self.open.is_some() || pem::begin(line).is_some() || pem::end(line).is_some()
    }

    // Buffer only retained bytes and the label, never the discarded payload.
    // Returning None delays the prefix until a complete, bounded pair is established.
    pub(super) fn push(&mut self, mut line: &[u8]) -> Result<Option<(Vec<u8>, u64)>, RedactError> {
        loop {
            let begin = pem::begin(line);
            let end = pem::end(line);
            if let Some(open) = &mut self.open {
                if begin.is_some_and(|b| end.is_none_or(|e| b.start < e.start)) {
                    return Err(RedactError::PemBoundary);
                }
                let body = line
                    .get(..end.map_or(line.len(), |e| e.start))
                    .ok_or(RedactError::Invalid)?;
                open.bytes = open
                    .bytes
                    .checked_add(body.len())
                    .ok_or(RedactError::Budget)?;
                if open.bytes > self.limits.max_pem_bytes {
                    return Err(RedactError::Budget);
                }
                if end.is_none() {
                    open.multiline = true;
                }
                // A physical multiline body must be key-shaped. In particular, never
                // cross a JSON string/record boundary looking for an END in a later record.
                // Inline bodies may contain escaped newlines and legacy binary bytes,
                // but quotes make their containing string boundaries ambiguous.
                if (open.multiline
                    && !body
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/= \t\r\n".contains(b)))
                    || body.contains(&b'"')
                {
                    return Err(RedactError::PemBoundary);
                }
                let Some(end) = end else {
                    return Ok(None);
                };
                if line.get(end.start + b"-----END ".len()..end.end) != Some(open.label.as_slice())
                {
                    return Err(RedactError::PemBoundary);
                }
                self.open = None;
                self.replacements = self
                    .replacements
                    .checked_add(1)
                    .ok_or(RedactError::Budget)?;
                line = line.get(end.end..).ok_or(RedactError::Invalid)?;
            } else {
                if end.is_some_and(|e| begin.is_none_or(|b| e.start < b.start)) {
                    return Err(RedactError::PemBoundary);
                }
                let Some(begin) = begin else {
                    append(&mut self.retained, line, self.limits.max_output_line_bytes)?;
                    return Ok(Some((
                        std::mem::take(&mut *self.retained),
                        std::mem::take(&mut self.replacements),
                    )));
                };
                append(
                    &mut self.retained,
                    line.get(..begin.start).ok_or(RedactError::Invalid)?,
                    self.limits.max_output_line_bytes,
                )?;
                append(
                    &mut self.retained,
                    b"[REDACTED-PRIVATE-KEY]",
                    self.limits.max_output_line_bytes,
                )?;
                self.open = Some(Open {
                    label: Zeroizing::new(
                        line.get(begin.start + b"-----BEGIN ".len()..begin.end)
                            .ok_or(RedactError::Invalid)?
                            .to_vec(),
                    ),
                    bytes: 0,
                    multiline: false,
                });
                line = line.get(begin.end..).ok_or(RedactError::Invalid)?;
            }
        }
    }

    pub(super) fn finish(&self) -> Result<(), RedactError> {
        if self.open.is_some() {
            return Err(RedactError::PemBoundary);
        }
        Ok(())
    }
}
