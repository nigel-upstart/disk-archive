//! Recognize valid JSON records without rebuilding them. Decode strings only for
//! env matching; copy untouched source bytes around each mapped value span.

use std::{ops::Range, sync::LazyLock};

use regex::bytes::Regex;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use super::{ENV_NAME, ENV_REPLACEMENT, RedactError, append};

static ASSIGNMENT: LazyLock<Result<Regex, RedactError>> =
    LazyLock::new(|| Regex::new(ENV_NAME).map_err(|_| RedactError::Invalid));

pub(super) fn is_record(line: &[u8]) -> Result<bool, RedactError> {
    let Ok(text) = std::str::from_utf8(line) else {
        return Ok(false);
    };
    if serde_json::from_str::<IgnoredAny>(text).is_err() {
        return Ok(false);
    }
    // IgnoredAny checks syntax without retaining decoded strings but skips
    // surrogate pairing. Unsupported escapes in JSON must not enter the
    // legacy plain-text path.
    if line.contains(&b'\\') {
        let mut strings = Strings::new(line);
        while strings.next_string()?.is_some() {}
    }
    Ok(true)
}

// Compare everything outside string-value interiors, including member names
// and their source spellings. Valid JSON syntax alone permits key collisions.
pub(super) fn require_same_structure(original: &[u8], rewritten: &[u8]) -> Result<(), RedactError> {
    if original == rewritten {
        return Ok(());
    }
    if !is_record(rewritten)? {
        return Err(RedactError::JsonBoundary);
    }
    let (mut before, mut after) = (Strings::new(original), Strings::new(rewritten));
    let (mut a, mut b) = (0, 0);
    loop {
        match (before.next_value()?, after.next_value()?) {
            (Some(left), Some(right))
                if original.get(a..left.start) == rewritten.get(b..right.start) =>
            {
                (a, b) = (left.end, right.end);
            }
            (None, None) if original.get(a..) == rewritten.get(b..) => return Ok(()),
            _ => return Err(RedactError::JsonBoundary),
        }
    }
}

pub(super) fn redact_env(line: &[u8], limit: usize) -> Result<(Vec<u8>, u64), RedactError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut copied = 0;
    let mut count = 0_u64;
    if may_contain_assignment(line) {
        let assignment = ASSIGNMENT.as_ref().map_err(|err| *err)?;
        let mut strings = Strings::new(line);
        while let Some((span, is_key)) = strings.next_string()? {
            let start = span.start;
            let raw = line.get(span).ok_or(RedactError::JsonBoundary)?;
            if !may_contain_assignment(raw) {
                continue;
            }
            let escaped = raw.contains(&b'\\');
            let decoded = if escaped {
                decode(raw)?
            } else {
                Zeroizing::new(Vec::new())
            };
            let text = if escaped { decoded.as_slice() } else { raw };
            let mut source = SourceCursor {
                raw,
                consumed: 0,
                decoded: 0,
            };
            let mut next = 0;
            while let Some(name) = assignment.find_at(text, next) {
                let value = text.get(name.end()..).ok_or(RedactError::JsonBoundary)?;
                let len = value_len(value)?;
                next = name.end() + len;
                if len == 0 {
                    continue;
                }
                // Redacting a member name could collide with another key and hide
                // unrelated data from consumers even if the JSON still parses.
                if is_key {
                    return Err(RedactError::JsonBoundary);
                }
                let (from, to) = if escaped {
                    (source.advance_to(name.end())?, source.advance_to(next)?)
                } else {
                    (name.end(), next)
                };
                append(
                    &mut out,
                    line.get(copied..start + from)
                        .ok_or(RedactError::JsonBoundary)?,
                    limit,
                )?;
                append(&mut out, ENV_REPLACEMENT, limit)?;
                copied = start + to;
                count = count.checked_add(1).ok_or(RedactError::Budget)?;
            }
        }
    }
    append(
        &mut out,
        line.get(copied..).ok_or(RedactError::JsonBoundary)?,
        limit,
    )?;
    Ok((std::mem::take(&mut *out), count))
}

fn may_contain_assignment(bytes: &[u8]) -> bool {
    bytes.contains(&b'=') || bytes.windows(2).any(|w| w == b"\\u")
}

// A value may mix adjacent bare and quoted fragments. Only unquoted,
// unescaped whitespace ends it. This is not a shell parser: ambiguous
// quote/escape boundaries block rather than emitting a partial replacement.
fn value_len(mut value: &[u8]) -> Result<usize, RedactError> {
    let total = value.len();
    while let Some((&byte, rest)) = value.split_first() {
        value = match byte {
            b'\'' | b'"' => rest
                .get(quoted_len(byte, rest)?..)
                .ok_or(RedactError::JsonBoundary)?,
            b'\\' => match rest.split_first() {
                Some((&next, tail)) if !matches!(next, b'\n' | b'\r') => tail,
                _ => return Err(RedactError::JsonBoundary),
            },
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => break,
            _ => rest,
        };
    }
    Ok(total - value.len())
}

fn quoted_len(quote: u8, body: &[u8]) -> Result<usize, RedactError> {
    let mut escaped = false;
    for (i, &byte) in body.iter().take(4097).enumerate() {
        if matches!(byte, b'\n' | b'\r') {
            break;
        }
        if !escaped && byte == quote {
            return Ok(i + 1);
        }
        escaped = !escaped && quote == b'"' && byte == b'\\';
    }
    Err(RedactError::JsonBoundary)
}

/// Walk string interiors without allocating an offset table or decoded tree.
/// The caller has already checked JSON grammar.
struct Strings<'a> {
    line: &'a [u8],
    offset: usize,
}

impl<'a> Strings<'a> {
    fn new(line: &'a [u8]) -> Self {
        Self { line, offset: 0 }
    }

    fn next_string(&mut self) -> Result<Option<(Range<usize>, bool)>, RedactError> {
        let Some(quote) = self
            .line
            .get(self.offset..)
            .and_then(|tail| tail.iter().position(|&b| b == b'"'))
        else {
            return Ok(None);
        };
        let start = self.offset + quote + 1;
        let mut end = start;
        loop {
            let tail = self.line.get(end..).ok_or(RedactError::JsonBoundary)?;
            match tail.first() {
                Some(b'"') => break,
                Some(b'\\') => end += escape(tail)?.0,
                Some(_) => end += 1,
                None => return Err(RedactError::JsonBoundary),
            }
        }
        self.offset = end + 1;
        let suffix = self
            .line
            .get(self.offset..)
            .ok_or(RedactError::JsonBoundary)?;
        let is_key = suffix.iter().find(|&&b| !b.is_ascii_whitespace()) == Some(&b':');
        Ok(Some((start..end, is_key)))
    }

    fn next_value(&mut self) -> Result<Option<Range<usize>>, RedactError> {
        while let Some((span, is_key)) = self.next_string()? {
            if !is_key {
                return Ok(Some(span));
            }
        }
        Ok(None)
    }
}

fn decode(mut raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, RedactError> {
    let mut decoded = Zeroizing::new(Vec::with_capacity(raw.len()));
    while let Some((&first, rest)) = raw.split_first() {
        if first == b'\\' {
            let (len, ch) = escape(raw)?;
            // Volatile wiping is delegated to Zeroizing for both buffers.
            let mut utf8 = Zeroizing::new([0; 4]);
            decoded.extend_from_slice(ch.encode_utf8(&mut utf8[..]).as_bytes());
            raw = raw.get(len..).ok_or(RedactError::JsonBoundary)?;
        } else {
            decoded.push(first);
            raw = rest;
        }
    }
    Ok(decoded)
}

/// Map monotonically increasing decoded byte offsets back to complete source
/// atoms. A second linear walk avoids a per-byte offset table for long lines.
struct SourceCursor<'a> {
    raw: &'a [u8],
    consumed: usize,
    decoded: usize,
}

impl SourceCursor<'_> {
    fn advance_to(&mut self, target: usize) -> Result<usize, RedactError> {
        while self.decoded < target {
            let rest = self
                .raw
                .get(self.consumed..)
                .ok_or(RedactError::JsonBoundary)?;
            let (raw, decoded) = match rest.first() {
                Some(b'\\') => {
                    let (len, ch) = escape(rest)?;
                    (len, ch.len_utf8())
                }
                Some(_) => (1, 1),
                None => return Err(RedactError::JsonBoundary),
            };
            self.consumed += raw;
            self.decoded += decoded;
        }
        if self.decoded != target {
            return Err(RedactError::JsonBoundary);
        }
        Ok(self.consumed)
    }
}

fn escape(raw: &[u8]) -> Result<(usize, char), RedactError> {
    let ch = match raw.get(1) {
        Some(b'"') => '"',
        Some(b'\\') => '\\',
        Some(b'/') => '/',
        Some(b'b') => '\u{8}',
        Some(b'f') => '\u{c}',
        Some(b'n') => '\n',
        Some(b'r') => '\r',
        Some(b't') => '\t',
        Some(b'u') => {
            let first = hex_quad(raw)?;
            if (0xd800..=0xdbff).contains(&first) {
                let second = hex_quad(raw.get(6..).ok_or(RedactError::JsonBoundary)?)?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return Err(RedactError::JsonBoundary);
                }
                let scalar = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                return Ok((12, char::from_u32(scalar).ok_or(RedactError::JsonBoundary)?));
            }
            return Ok((6, char::from_u32(first).ok_or(RedactError::JsonBoundary)?));
        }
        _ => return Err(RedactError::JsonBoundary),
    };
    Ok((2, ch))
}

fn hex_quad(raw: &[u8]) -> Result<u32, RedactError> {
    let Some([b'\\', b'u', digits @ ..]) = raw.get(..6) else {
        return Err(RedactError::JsonBoundary);
    };
    digits.iter().try_fold(0, |acc, byte| {
        let digit = char::from(*byte)
            .to_digit(16)
            .ok_or(RedactError::JsonBoundary)?;
        Ok((acc << 4) | digit)
    })
}
