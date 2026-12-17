//! Conservative alignment of value-based edits through JSON and percent escapes.

use super::RedactError;
use disk_archive_verified::needles::{self, AlignedError, NeedleSet};
use zeroize::Zeroizing;

// The scanner admits at most eight decoding layers. If a deeper layer
// would still consume an escape, alignment has not been established.
const MAX_DEPTH: usize = 8;

impl From<AlignedError> for RedactError {
    fn from(error: AlignedError) -> Self {
        match error {
            AlignedError::Limit => Self::Budget,
            AlignedError::Split => Self::JsonBoundary,
        }
    }
}

pub(super) fn replace(
    line: &[u8],
    needles: &NeedleSet,
    max_bytes: usize,
    json_cuts: Option<&[bool]>,
    work: &mut usize,
) -> Result<(Vec<u8>, usize), RedactError> {
    check(line, work, json_cuts, |work, aligned| {
        needles.visit_occurrences_bounded(line, work, aligned)
    })?;
    needles::replace_all_bounded_guarded(line, needles, max_bytes, json_cuts, |current, needle| {
        // Unlike the one-time initial fast path, later passes can probe the
        // same bytes repeatedly, even if neither grammar finds an atom.
        charge(work, current.len().saturating_mul(2))?;
        check(current, work, None, |work, aligned| {
            needles::visit_overlapping_bounded(current, needle, work, aligned)
        })
    })
}

type VisitRange<'a> = dyn FnMut(usize, usize, &mut usize) -> Result<(), RedactError> + 'a;

fn check(
    line: &[u8],
    work: &mut usize,
    json_cuts: Option<&[bool]>,
    visit: impl FnOnce(&mut usize, &mut VisitRange<'_>) -> Result<(), RedactError>,
) -> Result<(), RedactError> {
    if first_atom(line, JSON).is_none() && first_atom(line, PERCENT).is_none() {
        return Ok(());
    }
    let mut cuts = None;
    visit(work, &mut |start, end, work| {
        let splits = |cuts: &[bool]| {
            [start, end]
                .into_iter()
                .any(|cut| cuts.get(cut).is_some_and(|blocked| *blocked))
        };
        // Keep the JSONL record-level error for cuts in its original atom map.
        if json_cuts.is_some_and(splits) {
            return Err(RedactError::JsonBoundary);
        }
        let cuts = match &cuts {
            Some(cuts) => cuts,
            None => cuts.insert(forbidden_cuts(line, work)?),
        };
        if splits(cuts) {
            Err(RedactError::EscapeBoundary)
        } else {
            Ok(())
        }
    })
}

fn forbidden_cuts(line: &[u8], work: &mut usize) -> Result<Vec<bool>, RedactError> {
    charge(work, line.len())?;
    let mut cuts = Vec::new();
    cuts.try_reserve_exact(line.len())
        .map_err(|_| RedactError::Budget)?;
    cuts.resize(line.len(), false);
    mark_layers(line, None, &mut cuts, work, 0)?;
    Ok(cuts)
}

// Each escape projects to one ASCII byte or a single opaque non-ASCII byte.
// Only ASCII can introduce or extend a later escape. A shift records the
// cumulative bytes removed at the end of an atom in this decoded view.
struct Projection<'a> {
    shifts: Vec<(u32, u32)>,
    parent: Option<&'a Projection<'a>>,
}

impl Projection<'_> {
    fn source_cut(&self, cut: usize) -> usize {
        let index = self.shifts.partition_point(|&(end, _)| end as usize <= cut);
        let skipped = index
            .checked_sub(1)
            .and_then(|i| self.shifts.get(i))
            .map_or(0, |&(_, skipped)| skipped as usize);
        let parent_cut = cut + skipped;
        self.parent
            .map_or(parent_cut, |parent| parent.source_cut(parent_cut))
    }
}

fn charge(work: &mut usize, cost: usize) -> Result<(), RedactError> {
    *work = work.checked_sub(cost).ok_or(RedactError::Budget)?;
    Ok(())
}

fn mark_layers(
    line: &[u8],
    parent: Option<&Projection<'_>>,
    cuts: &mut [bool],
    work: &mut usize,
    depth: usize,
) -> Result<(), RedactError> {
    for grammar in [JSON, PERCENT] {
        if first_atom(line, grammar).is_none() {
            continue;
        }
        if depth == MAX_DEPTH {
            return Err(RedactError::Budget);
        }
        charge(work, line.len())?;
        let mut decoded = Zeroizing::new(Vec::new());
        decoded
            .try_reserve_exact(line.len())
            .map_err(|_| RedactError::Budget)?;
        let mut projection = Projection {
            shifts: Vec::new(),
            parent,
        };
        let mut from = 0;
        while let Some((offset, value, width)) =
            first_atom(line.get(from..).ok_or(RedactError::Invalid)?, grammar)
        {
            let start = from + offset;
            let end = start + width;
            let source_start = parent.map_or(start, |view| view.source_cut(start));
            let source_end = parent.map_or(end, |view| view.source_cut(end));
            charge(work, source_end - source_start + size_of::<(u32, u32)>())?;
            cuts.get_mut(source_start + 1..source_end)
                .ok_or(RedactError::Invalid)?
                .fill(true);
            decoded.extend_from_slice(line.get(from..start).ok_or(RedactError::Invalid)?);
            decoded.push(value);
            projection
                .shifts
                .try_reserve(1)
                .map_err(|_| RedactError::Budget)?;
            projection.shifts.push((
                u32::try_from(decoded.len()).map_err(|_| RedactError::Budget)?,
                u32::try_from(end - decoded.len()).map_err(|_| RedactError::Budget)?,
            ));
            from = end;
        }
        decoded.extend_from_slice(line.get(from..).ok_or(RedactError::Invalid)?);
        mark_layers(&decoded, Some(&projection), cuts, work, depth + 1)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Grammar {
    intro: u8,
    atom: fn(&[u8]) -> Option<(u8, usize)>,
}

const JSON: Grammar = Grammar {
    intro: b'\\',
    atom: json_atom,
};
const PERCENT: Grammar = Grammar {
    intro: b'%',
    atom: percent_atom,
};

fn first_atom(line: &[u8], grammar: Grammar) -> Option<(usize, u8, usize)> {
    line.iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == grammar.intro)
        .find_map(|(start, _)| {
            let (value, width) = (grammar.atom)(line.get(start..)?)?;
            Some((start, value, width))
        })
}

fn hex(byte: u8) -> Option<u32> {
    char::from(byte).to_digit(16)
}

fn percent_atom(line: &[u8]) -> Option<(u8, usize)> {
    let value = hex(*line.get(1)?)? * 16 + hex(*line.get(2)?)?;
    Some((u8::try_from(value).ok()?, 3))
}

fn unicode_unit(line: &[u8]) -> Option<u32> {
    line.strip_prefix(br"\u")?
        .get(..4)?
        .iter()
        .try_fold(0, |unit, &digit| Some(unit * 16 + hex(digit)?))
}

fn json_atom(line: &[u8]) -> Option<(u8, usize)> {
    let value = match line.get(1)? {
        b'u' => {
            let unit = unicode_unit(line)?;
            let width = if (0xd800..=0xdbff).contains(&unit)
                && line
                    .get(6..)
                    .and_then(unicode_unit)
                    .is_some_and(|low| (0xdc00..=0xdfff).contains(&low))
            {
                12
            } else {
                6
            };
            return Some((u8::try_from(unit).unwrap_or(u8::MAX), width));
        }
        b'"' => b'"',
        b'\\' => b'\\',
        b'/' => b'/',
        b'b' => 8,
        b'f' => 12,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        _ => return None,
    };
    Some((value, 2))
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
        super::check(line, &mut work, None, |work, aligned| {
            needles.visit_occurrences_bounded(line, work, aligned)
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
    fn mixed_decoding_projects_atom_cuts_to_the_root_line() {
        let input = br#"{"v":"%5Cu0041fixture"}"#;
        assert_eq!(
            check(&["u0041fixture"], input, 10_000),
            Err(RedactError::EscapeBoundary)
        );
        assert_eq!(check(&["%5Cu0041fixture"], input, 10_000), Ok(()));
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
        let line = b"%41".repeat(32);
        assert_eq!(check(&["synthetic"], &line, 64), Err(RedactError::Budget));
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
        assert_eq!(
            check(&["u0064fixture"], br"x \ud800\u005cu0064fixture", 10_000),
            Err(RedactError::EscapeBoundary)
        );
    }
}
