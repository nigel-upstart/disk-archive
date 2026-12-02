//! Escape-atom alignment for value-based replacement of escape-bearing needles.
//!
//! Literal replacement rewrites every occurrence of a needle in a line. For a
//! needle containing `\` or `%`, an occurrence elsewhere in the file can start
//! or end inside a JSON (`\X`, `\uXXXX`) or percent (`%XX`) escape and leave
//! an invalid escape behind that a secret-only verification scan accepts.
use zeroize::Zeroizing;

use super::RedactError;

const JSON: u8 = 1;
const PERCENT: u8 = 2;

/// Escape-bearing needle forms: the raw value and its JSON-escaped spelling.
pub(super) struct EscapeGuard(Vec<Zeroizing<Vec<u8>>>);

impl EscapeGuard {
    pub(super) fn new<'a>(raws: impl IntoIterator<Item = &'a str>) -> Self {
        let mut forms = Vec::new();
        for raw in raws {
            // The kernel ignores values shorter than six scalars.
            if raw.chars().take(6).count() < 6 || !raw.bytes().any(|b| b == b'\\' || b == b'%') {
                continue;
            }
            forms.push(Zeroizing::new(raw.as_bytes().to_vec()));
            let mut escaped = Zeroizing::new(Vec::with_capacity(raw.len().saturating_mul(2)));
            for byte in raw.bytes() {
                if matches!(byte, b'\\' | b'"') {
                    escaped.push(b'\\');
                }
                escaped.push(byte);
            }
            if escaped.as_slice() != raw.as_bytes() {
                forms.push(escaped);
            }
        }
        Self(forms)
    }

    /// Every occurrence, overlapping ones included, must start and end on an
    /// atom boundary under both the JSON and percent grammars, unless an
    /// aligned occurrence of a longer form contains it: replacement runs
    /// longest-first, so the longer form removes it first.
    ///
    /// # Errors
    /// `EscapeBoundary` if any reachable occurrence would split an escape atom.
    pub(super) fn check(&self, line: &[u8]) -> Result<(), RedactError> {
        if self.0.is_empty() || !line.iter().any(|b| *b == b'\\' || *b == b'%') {
            return Ok(());
        }
        let marks = boundaries(line);
        let aligned = |at: usize| marks.get(at).is_some_and(|mark| *mark == JSON | PERCENT);
        let mut safe = Vec::new();
        let mut split = Vec::new();
        for form in &self.0 {
            let mut at = 0;
            while let Some(found) = line.get(at..).and_then(|rest| {
                rest.windows(form.len())
                    .position(|window| window == form.as_slice())
            }) {
                let start = at + found;
                let end = start + form.len();
                if aligned(start) && aligned(end) {
                    safe.push(start..end);
                } else {
                    split.push(start..end);
                }
                at = start + 1;
            }
        }
        let covered = |inner: &std::ops::Range<usize>| {
            safe.iter().any(|outer| {
                outer.len() > inner.len() && outer.start <= inner.start && inner.end <= outer.end
            })
        };
        if split.iter().all(covered) {
            Ok(())
        } else {
            Err(RedactError::EscapeBoundary)
        }
    }
}

fn hex4(line: &[u8], at: usize) -> bool {
    line.get(at..at + 4)
        .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
}

/// JSON atoms pair valid escapes left to right from the line start. A high
/// surrogate followed by another `\uXXXX` is treated as one 12-byte atom.
fn boundaries(line: &[u8]) -> Vec<u8> {
    let mut marks = vec![0; line.len() + 1];
    let mut at = 0;
    while let Some(&byte) = line.get(at) {
        if let Some(mark) = marks.get_mut(at) {
            *mark |= JSON;
        }
        at += if byte != b'\\' {
            1
        } else if line.get(at + 1) == Some(&b'u') && hex4(line, at + 2) {
            let high = line.get(at + 2..at + 4).is_some_and(|digits| {
                digits.eq_ignore_ascii_case(b"d8")
                    || digits.eq_ignore_ascii_case(b"d9")
                    || digits.eq_ignore_ascii_case(b"da")
                    || digits.eq_ignore_ascii_case(b"db")
            });
            if high && line.get(at + 6..at + 8) == Some(b"\\u".as_slice()) && hex4(line, at + 8) {
                12
            } else {
                6
            }
        } else if matches!(
            line.get(at + 1),
            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
        ) {
            2
        } else {
            // Not a JSON escape (e.g. a Windows path): no atom to split.
            1
        };
    }
    at = 0;
    while let Some(&byte) = line.get(at) {
        if let Some(mark) = marks.get_mut(at) {
            *mark |= PERCENT;
        }
        at += if byte == b'%'
            && line
                .get(at + 1..at + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        {
            3
        } else {
            1
        };
    }
    if let Some(mark) = marks.last_mut() {
        *mark = JSON | PERCENT;
    }
    marks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_bearing_needles_must_align_with_atoms() {
        let guard = EscapeGuard::new([
            r"\u0064emo_abcd1234efgh5678",
            "demo_abcd1234efgh%35%36%37%38",
        ]);
        for safe in [
            &br#"{"v":"\u0064emo_abcd1234efgh5678"}"#[..],
            br#"{"v":"\\\\u0064emo_abcd1234efgh5678"}"#,
            br#"{"v":"\\u0064emo_abcd1234efgh5678"}"#,
            br#"{"v":"demo_abcd1234efgh%35%36%37%38"}"#,
            b"no escapes here",
        ] {
            assert_eq!(guard.check(safe), Ok(()));
        }
        for split in [
            &br#"{"v":"\\\u0064emo_abcd1234efgh5678"}"#[..],
            br#"{"v":"\u006demo_abcd1234efgh%35%36%37%38"}"#,
            br#"{"v":"%6demo_abcd1234efgh%35%36%37%38"}"#,
        ] {
            assert_eq!(guard.check(split), Err(RedactError::EscapeBoundary));
        }
    }

    #[test]
    fn plain_literals_and_short_values_are_not_guarded() {
        let guard = EscapeGuard::new(["demo_abcd1234efgh5678", "a%b"]);
        assert_eq!(guard.0.len(), 0);
        assert_eq!(
            guard.check(br#"{"v":"\u006demo_abcd1234efgh5678"}"#),
            Ok(())
        );
    }

    #[test]
    fn invalid_json_escapes_are_not_atoms() {
        let guard = EscapeGuard::new([r"keys\demo_abcd1234"]);
        assert_eq!(guard.check(br"C:\keys\demo_abcd1234\x"), Ok(()));
    }

    #[test]
    fn surrogate_pairs_are_one_atom() {
        let guard = EscapeGuard::new([r"\ude00 trailing"]);
        assert_eq!(
            guard.check(br"x \ud83d\ude00 trailing"),
            Err(RedactError::EscapeBoundary)
        );
        assert_eq!(guard.check(br"x \ude00 trailing"), Ok(()));
    }
}
