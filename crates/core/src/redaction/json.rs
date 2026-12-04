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

/// Mark cuts strictly inside string escape atoms, such as `\\u0041` or a
/// surrogate pair. Literal replacement endpoints there are ambiguous.
pub(super) fn forbidden_cuts(line: &[u8]) -> Result<Vec<bool>, RedactError> {
    let mut forbidden = Vec::new();
    forbidden
        .try_reserve_exact(line.len())
        .map_err(|_| RedactError::Budget)?;
    forbidden.resize(line.len(), false);
    if !line.contains(&b'\\') {
        return Ok(forbidden);
    }
    let mut strings = Strings::new(line);
    while let Some((span, _)) = strings.next_string()? {
        let mut at = span.start;
        while at < span.end {
            let tail = line.get(at..span.end).ok_or(RedactError::JsonBoundary)?;
            let len = if tail.first() == Some(&b'\\') {
                escape(tail)?.0
            } else {
                1
            };
            for cut in forbidden
                .get_mut(at + 1..at + len)
                .ok_or(RedactError::JsonBoundary)?
            {
                *cut = true;
            }
            at += len;
        }
    }
    Ok(forbidden)
}

pub(super) fn redact_env(
    line: &[u8],
    limit: usize,
) -> Result<(Zeroizing<Vec<u8>>, u64), RedactError> {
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
            // Check whether folding a line continuation joins a sensitive
            // name before deciding whether the record has an ambiguous edge.
            if escaped && has_shell_line_continuation(text) {
                let folded = fold_shell_line_continuations(text)?;
                if assignment.is_match(folded.as_slice()) {
                    return Err(RedactError::JsonBoundary);
                }
                continue;
            }
            let mut source = SourceCursor {
                raw,
                consumed: 0,
                decoded: 0,
            };
            let mut next = 0;
            let mut quotes = QuoteState::default();
            let last_apostrophe = text.iter().rposition(|&b| b == b'\'');
            while let Some(name) = assignment.find_at(text, next) {
                quotes.advance(text, next, name.start())?;
                let value = text.get(name.end()..).ok_or(RedactError::JsonBoundary)?;
                // A skipped apostrophe may have opened a quote after all
                // (`x'pre AUTH=a b'`, `x'pre " AUTH=a b" c'`); any later `'`
                // makes the value ambiguous, whatever quote is open now.
                if quotes.apostrophe && last_apostrophe.is_some_and(|at| at >= name.end()) {
                    return Err(RedactError::JsonBoundary);
                }
                let len = match quotes.open {
                    // `"AUTH=first second"`: the enclosing quote bounds the value,
                    // and its closing quote stays in place.
                    Some(quote) => enclosed_len(quote, value)?,
                    None => value_len(value)?,
                };
                next = name.end() + len;
                // Assignments in member names violate the documented boundary
                // even when their value is empty and no replacement is needed.
                if is_key {
                    return Err(RedactError::JsonBoundary);
                }
                if len == 0 {
                    continue;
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
    Ok((out, count))
}

fn may_contain_assignment(bytes: &[u8]) -> bool {
    bytes.contains(&b'=') || bytes.windows(2).any(|w| w == b"\\u")
}

/// Shell quote context from the start of a decoded string to an assignment
/// name. Values are skipped: they are balanced or enclosed by `open`.
#[derive(Default)]
struct QuoteState {
    open: Option<u8>,
    apostrophe: bool,
}

impl QuoteState {
    fn advance(&mut self, text: &[u8], from: usize, to: usize) -> Result<(), RedactError> {
        let mut at = from;
        while at < to {
            let byte = *text.get(at).ok_or(RedactError::JsonBoundary)?;
            // Substitutions and ANSI-C quotes nest their own quoting, so the
            // quote state after them is unknown.
            let nested = byte == b'`'
                || byte == b'$' && text.get(at + 1) == Some(&b'(')
                || byte == b'$' && self.open.is_none() && text.get(at + 1) == Some(&b'\'')
                || matches!(byte, b'<' | b'>')
                    && self.open.is_none()
                    && text.get(at + 1) == Some(&b'(');
            if nested && self.open != Some(b'\'') {
                return Err(RedactError::JsonBoundary);
            }
            // `${VAR:-"x"}` hides quotes inside the expansion. Only complete
            // simple `${NAME}` forms that end before the name are skipped.
            if byte == b'$' && self.open != Some(b'\'') && text.get(at + 1) == Some(&b'{') {
                let rest = text.get(at + 1..).ok_or(RedactError::JsonBoundary)?;
                at += 1 + expansion_len(rest)?;
                if at > to {
                    return Err(RedactError::JsonBoundary);
                }
                continue;
            }
            match (self.open, byte) {
                (Some(b'"') | None, b'\\') => at += 1,
                (None, b'"') => self.open = Some(b'"'),
                (Some(b'\''), b'\'') if is_apostrophe(text, at) => {
                    // A contraction inside a tracked single-quoted region can
                    // look like its closing quote. Remember the ambiguity so
                    // an assignment later in that region fails closed.
                    self.apostrophe = true;
                    self.open = None;
                }
                // A quote directly adjacent to the name bounds its value.
                (None, b'\'') if at + 1 == to => self.open = Some(b'\''),
                // Recognized contractions (`don't`, `we're`) are prose.
                (None, b'\'') if is_contraction_apostrophe(text, at) => {
                    self.apostrophe = true;
                }
                // An apostrophe between letters can be prose or an opening
                // shell quote; remember the ambiguity and keep the quote open.
                (None, b'\'') if is_apostrophe(text, at) => {
                    self.apostrophe = true;
                    self.open = Some(b'\'');
                }
                (None, b'\'') => {
                    self.open = Some(b'\'');
                }
                (Some(quote), _) if byte == quote => self.open = None,
                _ => {}
            }
            at += 1;
        }
        Ok(())
    }
}

fn is_apostrophe(text: &[u8], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| text.get(i));
    let after = text.get(at + 1);
    before.is_some_and(u8::is_ascii_alphanumeric) && after.is_some_and(u8::is_ascii_alphanumeric)
}

fn is_contraction_apostrophe(text: &[u8], at: usize) -> bool {
    const CONTRACTION_ENDINGS: [&[u8]; 7] = [b"t", b"s", b"re", b"ve", b"ll", b"d", b"m"];
    let before = at.checked_sub(1).and_then(|i| text.get(i));
    let Some(rest) = text.get(at + 1..) else {
        return false;
    };
    before.is_some_and(u8::is_ascii_alphabetic)
        && CONTRACTION_ENDINGS.iter().any(|ending| {
            rest.get(..ending.len())
                .is_some_and(|tail| tail.eq_ignore_ascii_case(ending))
                && !rest.get(ending.len()).is_some_and(u8::is_ascii_alphabetic)
        })
}

fn has_shell_line_continuation(text: &[u8]) -> bool {
    let mut backslashes = 0_usize;
    for &byte in text {
        if byte == b'\\' {
            backslashes += 1;
            continue;
        }
        if matches!(byte, b'\r' | b'\n') && backslashes % 2 == 1 {
            return true;
        }
        backslashes = 0;
    }
    false
}

fn fold_shell_line_continuations(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, RedactError> {
    let mut folded = Zeroizing::new(Vec::new());
    folded
        .try_reserve_exact(text.len())
        .map_err(|_| RedactError::Budget)?;
    let mut at = 0;
    while at < text.len() {
        if text.get(at) != Some(&b'\\') {
            folded.push(*text.get(at).ok_or(RedactError::JsonBoundary)?);
            at += 1;
            continue;
        }

        let start = at;
        while text.get(at) == Some(&b'\\') {
            at += 1;
        }
        let newline = text.get(at).copied();
        let slashes = at - start;
        if slashes % 2 == 1 && matches!(newline, Some(b'\n' | b'\r')) {
            folded.extend_from_slice(text.get(start..at - 1).ok_or(RedactError::JsonBoundary)?);
            at += 1;
            if newline == Some(b'\r') && text.get(at) == Some(&b'\n') {
                at += 1;
            }
        } else {
            folded.extend_from_slice(text.get(start..at).ok_or(RedactError::JsonBoundary)?);
        }
    }
    Ok(folded)
}

// A value may mix adjacent bare and quoted fragments. Only unquoted,
// unescaped whitespace ends a supported value. This is not a shell parser:
// ambiguous quote, escape, or operator boundaries block rather than emitting
// a partial replacement.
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
            b'$' => rest
                .get(expansion_len(rest)?..)
                .ok_or(RedactError::JsonBoundary)?,
            // Backticks and unquoted shell operators can end this assignment
            // and begin a command or redirect. Their grammar is unsupported.
            b'`' | b';' | b'|' | b'&' | b'<' | b'>' => {
                return Err(RedactError::JsonBoundary);
            }
            // Parenthesized shell arrays and groups can contain multiple
            // assignment words; replacing only through the first whitespace
            // would leave a secret suffix visible.
            b'(' | b')' => return Err(RedactError::JsonBoundary),
            _ => rest,
        };
    }
    Ok(total - value.len())
}

// `"AUTH=first second"suffix` continues the same shell word after the
// enclosing quote. That continuation is not replaced in place, so block it.
fn enclosed_len(quote: u8, value: &[u8]) -> Result<usize, RedactError> {
    let len = quoted_len(quote, value)?;
    match value.get(len) {
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) => Ok(len - 1),
        Some(_) => Err(RedactError::JsonBoundary),
    }
}

fn quoted_len(quote: u8, body: &[u8]) -> Result<usize, RedactError> {
    let mut escaped = false;
    for (i, &byte) in body.iter().take(4097).enumerate() {
        if matches!(byte, b'\n' | b'\r') {
            break;
        }
        if !escaped && byte == quote {
            if quote == b'\'' && is_apostrophe(body, i) {
                return Err(RedactError::JsonBoundary);
            }
            return Ok(i + 1);
        }
        // Double quotes still expand nested substitutions, whose own quotes
        // would end this scan early. Single quotes are literal.
        if quote == b'"' && !escaped && (byte == b'`' || body.get(i..i + 2) == Some(b"$(")) {
            return Err(RedactError::JsonBoundary);
        }
        // `"${VAR:-"a b"}"` nests quotes inside the expansion; only simple
        // `${NAME}` forms, which cannot contain a quote, are scanned through.
        if quote == b'"' && !escaped && body.get(i..i + 2) == Some(b"${") {
            expansion_len(body.get(i + 1..).ok_or(RedactError::JsonBoundary)?)?;
        }
        escaped = !escaped && quote == b'"' && byte == b'\\';
    }
    Err(RedactError::JsonBoundary)
}

// Unquoted `$` forms. ANSI-C quoting (`$'..'`) has its own escapes and command
// substitution nests arbitrary shell, so neither boundary is parsed here.
// Parameter expansion is accepted only without spaces, quotes or nesting.
fn expansion_len(rest: &[u8]) -> Result<usize, RedactError> {
    match rest.first() {
        Some(b'\'' | b'(' | b'[') => Err(RedactError::JsonBoundary),
        Some(b'{') => rest
            .iter()
            .skip(1)
            .position(|&b| b == b'}' || b.is_ascii_whitespace() || b"'\"`$\\{".contains(&b))
            .filter(|&end| end > 0 && rest.get(end + 1) == Some(&b'}'))
            .map(|end| end + 2)
            .ok_or(RedactError::JsonBoundary),
        _ => Ok(0),
    }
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
