//! Escape-atom alignment for every actual value-based replacement needle.
//!
//! Any occurrence that starts or ends inside a JSON (`\X`, `\uXXXX`) or
//! percent (`%XX`) escape is rejected. This deliberately blocks even when
//! another overlapping needle might replace the containing bytes first: the
//! guard does not reproduce the kernel's sequential selection algorithm.

use super::RedactError;
use disk_archive_verified::needles::{self, NeedleSet, RedactionLimit};

const JSON: u8 = 1;
const PERCENT: u8 = 2;

/// Check every actual kernel form, including overlapping matches, without
/// collecting occurrence lists. Search work is bounded before each scan.
///
/// # Errors
/// `EscapeBoundary` if a match splits an escape atom; `Budget` if the
/// bounded search cannot prove alignment.
pub(super) fn replace(
    line: &[u8],
    needles: &NeedleSet,
    max_bytes: usize,
    work: &mut usize,
) -> Result<(Vec<u8>, usize), RedactError> {
    check(line, |aligned| {
        needles.visit_occurrences_bounded(line, work, aligned)
    })?;
    needles::replace_all_bounded_guarded(line, needles, max_bytes, |current, needle| {
        check(current, |aligned| {
            needles::visit_overlapping_bounded(current, needle, work, aligned)
        })
    })
}

fn check(
    line: &[u8],
    visit: impl FnOnce(&mut dyn FnMut(usize, usize) -> bool) -> Result<bool, RedactionLimit>,
) -> Result<(), RedactError> {
    if !line.iter().any(|b| *b == b'\\' || *b == b'%') {
        return Ok(());
    }
    let mut marks = None;
    if visit(&mut |start, end| {
        let marks = marks.get_or_insert_with(|| boundaries(line));
        [start, end]
            .into_iter()
            .all(|at| marks.get(at).is_some_and(|mark| *mark == JSON | PERCENT))
    })? {
        Ok(())
    } else {
        Err(RedactError::EscapeBoundary)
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
    use disk_archive_verified::needles::FindingRaw;

    fn check(raws: &[&str], line: &[u8], mut work: usize) -> Result<(), RedactError> {
        let findings = raws
            .iter()
            .map(|raw| FindingRaw {
                label: "fixture",
                raw,
            })
            .collect::<Vec<_>>();
        let needles = NeedleSet::from_findings(&findings).map_err(|_| RedactError::Invalid)?;
        super::check(line, |aligned| {
            needles.visit_occurrences_bounded(line, &mut work, aligned)
        })
    }

    #[test]
    fn escape_bearing_needles_must_align_with_atoms() {
        assert_eq!(
            check(
                &[r"\u0064emo_abcd1234efgh5678"],
                br#"{"v":"\u0064emo_abcd1234efgh5678"}"#,
                10_000,
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &[r"\u0064emo_abcd1234efgh5678"],
                br#"{"v":"\\u0064emo_abcd1234efgh5678"}"#,
                10_000,
            ),
            Err(RedactError::EscapeBoundary)
        );
    }

    #[test]
    fn derived_unicode_and_plain_needles_cannot_split_escape_atoms() {
        assert_eq!(
            check(&["é%aaaa"], br#"{"v":"\\u00e9%aaaa"}"#, 10_000,),
            Err(RedactError::EscapeBoundary)
        );
        assert_eq!(
            check(&["u0064emo"], br#"{"v":"\u0064emo"}"#, 10_000,),
            Err(RedactError::EscapeBoundary)
        );
    }

    #[test]
    fn overlapping_occurrences_are_rejected_without_coverage_guessing() {
        let repeated = r"\u0064".repeat(4);
        assert_eq!(
            check(
                &[&repeated, r"4\u0064\u0064"],
                br#"{"v":"\u0064\u0064\u0064\u0064\u0064\u0064\u0064"}"#,
                100_000,
            ),
            Err(RedactError::EscapeBoundary)
        );
    }

    #[test]
    fn overlapping_search_work_is_bounded() {
        let line = vec![b'%'; 1_048_576];
        assert_eq!(check(&["%%%%%%"], &line, 64), Err(RedactError::Budget));
    }

    #[test]
    fn invalid_json_escapes_are_not_atoms() {
        assert_eq!(
            check(
                &[r"keys\demo_abcd1234"],
                br"C:\keys\demo_abcd1234\x",
                10_000
            ),
            Ok(())
        );
    }

    #[test]
    fn surrogate_pairs_are_one_atom() {
        assert_eq!(
            check(&[r"\ude00 trailing"], br"x \ud83d\ude00 trailing", 10_000),
            Err(RedactError::EscapeBoundary)
        );
        assert_eq!(
            check(&[r"\ude00 trailing"], br"x \ude00 trailing", 10_000),
            Ok(())
        );
    }
}
