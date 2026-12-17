//! Bounded decoding with exact source provenance for JSON/percent escapes.
//! Only the native catalog confirms secrets; callbacks borrow source spellings.
use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use kingfisher_vectorscan::BlockScanner;
use regex_syntax::hir::{Class, Hir, HirKind};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashSet,
    rc::Rc,
};

use zeroize::{Zeroize, Zeroizing};

use crate::{Finding, ScanError, Scanner};

type Consumer<'a> = dyn FnMut(Finding<'_>) -> Result<(), ScanError> + 'a;

const CARRIER_BYTES: usize = 1024 * 1024;
const DECODE_BYTES: usize = 64 * 1024 * 1024;
const CANDIDATES: usize = 1_048_576;
const DEPTH: usize = 8;
const PROVENANCE_RUNS: usize = 4096;

// The native restart certificate rules out consuming bytes after LF. An
// assertion after LF can still see the next record and change which earlier
// alternative wins. Follow possible suffixes to exclude that case as well.
pub(super) fn can_assert_after_lf(hir: &Hir, assertion_follows: bool) -> bool {
    if !assertion_follows && hir.properties().look_set().is_empty() {
        return false;
    }
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => false,
        HirKind::Literal(literal) => assertion_follows && literal.0.contains(&b'\n'),
        HirKind::Class(class) => {
            assertion_follows
                && match class {
                    Class::Bytes(class) => class
                        .iter()
                        .any(|range| range.start() <= b'\n' && b'\n' <= range.end()),
                    Class::Unicode(class) => class
                        .iter()
                        .any(|range| range.start() <= '\n' && '\n' <= range.end()),
                }
        }
        HirKind::Capture(capture) => can_assert_after_lf(&capture.sub, assertion_follows),
        HirKind::Alternation(parts) => parts
            .iter()
            .any(|part| can_assert_after_lf(part, assertion_follows)),
        HirKind::Concat(parts) => {
            let mut assertion_follows = assertion_follows;
            for part in parts.iter().rev() {
                if can_assert_after_lf(part, assertion_follows) {
                    return true;
                }
                assertion_follows |= !part.properties().look_set().is_empty();
            }
            false
        }
        HirKind::Repetition(repetition) => {
            let repeats = repetition.max.is_none_or(|maximum| maximum > 1);
            let repeated_assertion = repeats && !repetition.sub.properties().look_set().is_empty();
            can_assert_after_lf(&repetition.sub, assertion_follows || repeated_assertion)
        }
    }
}

struct Run {
    decoded: std::ops::Range<usize>,
    source: std::ops::Range<usize>,
}

/// Monotone, contiguous source spans. Nonlinear runs are indivisible escape
/// atoms; their interior byte boundaries cannot be projected. No values stored.
pub(super) struct Provenance<'a> {
    pub(super) source: &'a [u8],
    pub(super) base: u64,
    pub(super) line: u64,
    runs: Vec<Run>,
    // Root-carrier escape-atom boundaries, shared by every nested projection.
    boundaries: Rc<OnceCell<Vec<u8>>>,
    // (rule index, source span) already reported for this root carrier. Each
    // insert precedes a counted callback, so the findings limit bounds it.
    emitted: Rc<RefCell<HashSet<(usize, usize, usize)>>>,
}

const JSON_BOUNDARY: u8 = 1;
const PERCENT_BOUNDARY: u8 = 2;

/// Mark positions that begin an escape atom (or end the carrier) under the
/// JSON grammar (backslash runs paired left to right) and, separately, under
/// the percent grammar. Interior bytes of `\uXXXX`, `\X` and `%XX` are unset.
fn atom_boundaries(source: &[u8]) -> Vec<u8> {
    let mut marks = vec![0; source.len() + 1];
    let mut at = 0;
    while let Some(&byte) = source.get(at) {
        if let Some(mark) = marks.get_mut(at) {
            *mark |= JSON_BOUNDARY;
        }
        at += if byte != b'\\' {
            1
        } else if unicode_unit(source, at).is_some() {
            match unicode_scalar(source, at) {
                Ok(Some((_, used))) => used,
                _ => 6,
            }
        } else {
            2.min(source.len() - at)
        };
    }
    at = 0;
    while let Some(&byte) = source.get(at) {
        if let Some(mark) = marks.get_mut(at) {
            *mark |= PERCENT_BOUNDARY;
        }
        let atom = byte == b'%'
            && source
                .get(at + 1..at + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit));
        at += if atom { 3 } else { 1 };
    }
    if let Some(mark) = marks.last_mut() {
        *mark |= JSON_BOUNDARY | PERCENT_BOUNDARY;
    }
    marks
}

impl<'a> Provenance<'a> {
    fn identity(source: &'a [u8]) -> Self {
        Self {
            source,
            base: 0,
            line: 1,
            runs: vec![Run {
                decoded: 0..source.len(),
                source: 0..source.len(),
            }],
            boundaries: Rc::new(OnceCell::new()),
            emitted: Rc::new(RefCell::new(HashSet::new())),
        }
    }

    /// Whether this rule has not yet reported this root-carrier source span.
    pub(super) fn first_emission(&self, rule: usize, range: std::ops::Range<usize>) -> bool {
        self.emitted
            .borrow_mut()
            .insert((rule, range.start, range.end))
    }

    /// Value-based redaction rewrites every occurrence of a spelling and of its
    /// JSON-escaped needle form (for ASCII-graphic, quote-free spellings that
    /// only doubles backslashes). Accept only if every such occurrence in this
    /// carrier starts and ends on an escape-atom boundary under both grammars,
    /// so no replacement can split `\\`, `\uXXXX` or `%XX` into invalid text.
    pub(super) fn aligned_occurrences(
        &self,
        spelling: &[u8],
        budget: &mut Budget,
    ) -> Result<bool, ScanError> {
        budget.charge_work(self.source.len().saturating_mul(2))?;
        let marks = self.boundaries.get_or_init(|| atom_boundaries(self.source));
        let aligned = |at: usize| {
            marks
                .get(at)
                .is_some_and(|mark| *mark == JSON_BOUNDARY | PERCENT_BOUNDARY)
        };
        let mut doubled = Zeroizing::new(Vec::with_capacity(spelling.len() * 2));
        for &byte in spelling {
            doubled.push(byte);
            if byte == b'\\' {
                doubled.push(byte);
            }
        }
        for form in [spelling, doubled.as_slice()] {
            let finder = memchr::memmem::Finder::new(form);
            let mut at = 0;
            while let Some(found) = self.source.get(at..).and_then(|rest| finder.find(rest)) {
                let start = at + found;
                // Overlapping matches each cost a comparison; charge them too.
                budget.charge_work(form.len())?;
                if !aligned(start) || !aligned(start + form.len()) {
                    return Ok(false);
                }
                at = start + 1;
            }
        }
        Ok(true)
    }

    pub(super) fn original(&self, range: std::ops::Range<usize>) -> Option<std::ops::Range<usize>> {
        let (range, changed) = self.map(range)?;
        (!changed && range.start > 0 && range.end < self.source.len()).then_some(range)
    }

    pub(super) fn encoded(&self, range: std::ops::Range<usize>) -> Option<std::ops::Range<usize>> {
        let (range, changed) = self.map(range)?;
        (changed && range.start > 0 && range.end < self.source.len()).then_some(range)
    }

    fn map(&self, range: std::ops::Range<usize>) -> Option<(std::ops::Range<usize>, bool)> {
        if range.is_empty() {
            return None;
        }
        let at = self
            .runs
            .partition_point(|run| run.decoded.end <= range.start);
        let mut cursor = range.start;
        let mut source: Option<std::ops::Range<usize>> = None;
        let mut changed = false;
        for run in self.runs.iter().skip(at) {
            if run.decoded.start > cursor {
                return None;
            }
            let end = range.end.min(run.decoded.end);
            let mapped = if run.decoded.len() == run.source.len() {
                (run.source.start + cursor - run.decoded.start)
                    ..(run.source.start + end - run.decoded.start)
            } else {
                // Never widen a partial UTF-8 capture to a whole Unicode escape.
                if cursor != run.decoded.start || end != run.decoded.end {
                    return None;
                }
                changed = true;
                run.source.clone()
            };
            if let Some(source) = source.as_mut() {
                if source.end != mapped.start {
                    return None;
                }
                source.end = mapped.end;
            } else {
                source = Some(mapped);
            }
            cursor = end;
            if cursor == range.end {
                return source.map(|source| (source, changed));
            }
        }
        None
    }

    fn project(&self, local: &[Run]) -> Self {
        let mut runs = Vec::new();
        let mut at = 0;
        for run in local {
            if run.decoded.len() != run.source.len() {
                if let Some((source, _)) = self.map(run.source.clone()) {
                    push_run(
                        &mut runs,
                        Run {
                            decoded: run.decoded.clone(),
                            source,
                        },
                    );
                }
                continue;
            }
            while self
                .runs
                .get(at)
                .is_some_and(|parent| parent.decoded.end <= run.source.start)
            {
                at += 1;
            }
            for parent in self
                .runs
                .iter()
                .skip(at)
                .take_while(|parent| parent.decoded.start < run.source.end)
            {
                let start = run.source.start.max(parent.decoded.start);
                let end = run.source.end.min(parent.decoded.end);
                if let Some((source, _)) = self.map(start..end) {
                    push_run(
                        &mut runs,
                        Run {
                            decoded: (run.decoded.start + start - run.source.start)
                                ..(run.decoded.start + end - run.source.start),
                            source,
                        },
                    );
                }
            }
        }
        Self {
            source: self.source,
            base: self.base,
            line: self.line,
            runs,
            boundaries: Rc::clone(&self.boundaries),
            emitted: Rc::clone(&self.emitted),
        }
    }
}

fn push_run(runs: &mut Vec<Run>, run: Run) {
    // Provenance is optional evidence, not a decoding budget. Discard excess
    // runs: a decoded match requiring one then blocks instead of being excused.
    if !run.decoded.is_empty() && runs.len() < PROVENANCE_RUNS {
        runs.push(run);
    }
}

pub(crate) struct Preflight<'a> {
    scanner: &'a Scanner,
    native: BlockScanner<'a>,
    record: Zeroizing<Vec<u8>>,
    used: usize,
    total: u64,
    base: u64,
    line: u64,
    first_line: u64,
    line_start: usize,
    utf16_carrier: bool,
    synthetic_seed: bool,
    budget: Budget,
}

impl<'a> Preflight<'a> {
    pub(crate) fn new(scanner: &'a Scanner) -> Result<Self, ScanError> {
        Ok(Self {
            scanner,
            native: BlockScanner::new(scanner.database.vectorscan_db())
                .map_err(|_| ScanError::Engine)?,
            record: Zeroizing::new(vec![0; CARRIER_BYTES]),
            used: 0,
            total: 0,
            base: 0,
            line: 1,
            first_line: 1,
            line_start: 0,
            utf16_carrier: false,
            synthetic_seed: false,
            budget: Budget::default(),
        })
    }

    pub(crate) fn advance(
        &mut self,
        bytes: &[u8],
        consume: &mut Consumer<'_>,
    ) -> Result<(), ScanError> {
        for &byte in bytes {
            self.total = self.total.checked_add(1).ok_or(ScanError::Budget)?;
            self.line = self
                .line
                .checked_add(u64::from(byte == b'\n'))
                .ok_or(ScanError::Budget)?;
            // Physical LF is not a decoded record boundary in UTF16LE/BE. Keep
            // the bounded NUL-bearing carrier together, including multiple lines.
            // An excessive carrier blocks; it is never truncated and certified.
            self.utf16_carrier |= byte == 0;
            *self.record.get_mut(self.used).ok_or(ScanError::Budget)? = byte;
            self.used += 1;
            if byte == b'\n' && !self.utf16_carrier {
                let line = self
                    .record
                    .get(self.line_start..self.used)
                    .ok_or(ScanError::Budget)?;
                let trimmed = trim_layout(line);
                let base64_line = trimmed.iter().any(|byte| is_base64(*byte))
                    && trimmed.iter().all(|byte| is_base64(*byte) || *byte == b'=');
                if base64_line {
                    // Check each physical line AND the bounded joined run.
                    // Independent unpadded carriers must not shift one another;
                    // tiny wraps must not split a recoverable secret away.
                    inspect(
                        self.scanner,
                        &mut self.native,
                        line,
                        0,
                        &mut self.budget,
                        None,
                        consume,
                    )?;
                    let padded_end = trimmed.last() == Some(&b'=');
                    self.line_start = self.used;
                    if padded_end {
                        self.inspect_record(consume)?;
                    }
                } else {
                    // A prefix (e.g. `secret: `) must not discard the first
                    // fragment of a wrapped carrier. Inspect the complete raw
                    // record before retaining only its trailing token as a seed.
                    // Ordinary multiword records therefore do not accumulate.
                    let tail = trimmed
                        .rsplit(|byte| !is_base64(*byte) && *byte != b'=')
                        .next()
                        .filter(|tail| tail.iter().any(|byte| is_base64(*byte)))
                        .unwrap_or_default();
                    let mut seed = output(tail.len().saturating_add(1));
                    if !tail.is_empty() {
                        append(&mut seed, tail)?;
                        append(&mut seed, b"\n")?;
                    }
                    self.inspect_record(consume)?;
                    self.record
                        .get_mut(..seed.len())
                        .ok_or(ScanError::Budget)?
                        .copy_from_slice(&seed);
                    self.used = seed.len();
                    self.line_start = self.used;
                    self.synthetic_seed = !seed.is_empty();
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self, consume: &mut Consumer<'_>) -> Result<(), ScanError> {
        self.inspect_record(consume)
    }

    fn inspect_record(&mut self, consume: &mut Consumer<'_>) -> Result<(), ScanError> {
        // Line and joined-run checks share one budget for this bounded carrier,
        // not a lifetime file counter. Ambiguous overlong base64 runs block.
        let bytes = self.record.get(..self.used).ok_or(ScanError::Budget)?;
        let provenance = (!self.synthetic_seed).then(|| {
            let mut origin = Provenance::identity(bytes);
            origin.base = self.base;
            origin.line = self.first_line;
            origin
        });
        inspect(
            self.scanner,
            &mut self.native,
            self.record.get(..self.used).ok_or(ScanError::Budget)?,
            0,
            &mut self.budget,
            provenance.as_ref(),
            consume,
        )?;
        self.record
            .get_mut(..self.used)
            .ok_or(ScanError::Budget)?
            .zeroize();
        self.used = 0;
        self.base = self.total;
        self.first_line = self.line;
        self.line_start = 0;
        self.synthetic_seed = false;
        self.budget = Budget::default();
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Budget {
    bytes: usize,
    candidates: usize,
}

impl Budget {
    fn charge(&mut self, bytes: usize, depth: usize) -> Result<(), ScanError> {
        self.charge_work(bytes)?;
        if depth >= DEPTH {
            return Err(ScanError::Budget);
        }
        Ok(())
    }

    pub(super) fn charge_work(&mut self, bytes: usize) -> Result<(), ScanError> {
        self.bytes = self.bytes.checked_add(bytes).ok_or(ScanError::Budget)?;
        self.candidates += 1;
        if self.bytes > DECODE_BYTES || self.candidates > CANDIDATES {
            return Err(ScanError::Budget);
        }
        Ok(())
    }
}

fn inspect(
    scanner: &Scanner,
    native: &mut BlockScanner<'_>,
    bytes: &[u8],
    depth: usize,
    budget: &mut Budget,
    provenance: Option<&Provenance<'_>>,
    consume: &mut Consumer<'_>,
) -> Result<(), ScanError> {
    if bytes.contains(&b'\\') || bytes.contains(&b'%') {
        for json in [true, false] {
            if (json && bytes.contains(&b'\\')) || (!json && bytes.contains(&b'%')) {
                // Probing an inert escape marker consumes work, not a decoding
                // level. Enforce depth only when a real transformation exists.
                budget.charge_work(bytes.len())?;
                let mut decoded = output(bytes.len());
                let mut local = Vec::new();
                if unescape(bytes, json, &mut decoded, &mut local)? {
                    if depth >= DEPTH {
                        return Err(ScanError::Budget);
                    }
                    let mapped = provenance.map(|parent| parent.project(&local));
                    check(
                        scanner,
                        native,
                        &decoded,
                        depth,
                        budget,
                        mapped.as_ref(),
                        consume,
                    )?;
                }
            }
        }
    }
    // NUL/BOM is a probe, not a finding. Try both byte orders and alignments;
    // prefixes and short read splits cannot hide an ASCII credential in UTF16.
    let utf16 = bytes.windows(2).any(|pair| {
        pair == [0xff, 0xfe]
            || pair == [0xfe, 0xff]
            || (pair.first() == Some(&0) && pair.get(1).is_some_and(u8::is_ascii_graphic))
            || (pair.get(1) == Some(&0) && pair.first().is_some_and(u8::is_ascii_graphic))
    });
    if utf16 {
        for little in [true, false] {
            for offset in [0, 1] {
                budget.charge(bytes.len(), depth)?;
                let mut decoded = output(bytes.len().saturating_mul(3) / 2);
                let pairs = bytes
                    .get(offset..)
                    .ok_or(ScanError::Budget)?
                    .as_chunks::<2>()
                    .0;
                let mut units = Zeroizing::new(vec![0_u16; pairs.len()]);
                for (unit, pair) in units.iter_mut().zip(pairs) {
                    *unit = if little {
                        u16::from_le_bytes(*pair)
                    } else {
                        u16::from_be_bytes(*pair)
                    };
                }
                for item in char::decode_utf16(units.iter().copied()) {
                    // Standard-library checked conversion; invalid units become
                    // separators, never a lossy deletion joining unrelated bytes.
                    let ch = item.unwrap_or(char::REPLACEMENT_CHARACTER);
                    let mut utf8 = Zeroizing::new([0; 4]);
                    append(&mut decoded, ch.encode_utf8(&mut *utf8).as_bytes())?;
                }
                check(scanner, native, &decoded, depth, budget, None, consume)?;
            }
        }
    }
    inspect_base64(scanner, native, bytes, depth, budget, consume)
}

fn inspect_base64(
    scanner: &Scanner,
    native: &mut BlockScanner<'_>,
    bytes: &[u8],
    depth: usize,
    budget: &mut Budget,
    consume: &mut Consumer<'_>,
) -> Result<(), ScanError> {
    if bytes.contains(&b'\n') {
        // Also inspect independent lines: joining unpadded unrelated carriers
        // can shift their alignment. Apply identical joining at every decoded
        // level, including JSON-unescaped LF followed by indentation.
        // Layout normalization is work, not another decoding level. Actual
        // Base64 candidates below still consume depth before being decoded.
        budget.charge_work(bytes.len())?;
        let mut joined = output(bytes.len());
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            inspect_base64_tokens(scanner, native, line, depth, budget, consume)?;
            append(&mut joined, trim_layout(line))?;
            if line.last() == Some(&b'\n') {
                append(&mut joined, b"\n")?;
            }
        }
        inspect_base64_tokens(scanner, native, &joined, depth, budget, consume)
    } else {
        inspect_base64_tokens(scanner, native, bytes, depth, budget, consume)
    }
}

fn trim_layout(mut bytes: &[u8]) -> &[u8] {
    while let Some((&byte, rest)) = bytes.split_first() {
        if !b" \t\r\n".contains(&byte) {
            break;
        }
        bytes = rest;
    }
    while let Some((&byte, rest)) = bytes.split_last() {
        if !b" \t\r\n".contains(&byte) {
            break;
        }
        bytes = rest;
    }
    bytes
}

fn inspect_base64_tokens(
    scanner: &Scanner,
    native: &mut BlockScanner<'_>,
    bytes: &[u8],
    depth: usize,
    budget: &mut Budget,
    consume: &mut Consumer<'_>,
) -> Result<(), ScanError> {
    let config = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let engine = GeneralPurpose::new(&alphabet::STANDARD, config);
    for candidate in bytes.split(|byte| !is_base64(*byte) && !b"\r\n".contains(byte)) {
        if candidate.len() < 8 {
            continue;
        }
        let mut canonical = output(candidate.len());
        for &byte in candidate {
            let byte = match byte {
                b'\r' | b'\n' => continue,
                b'-' => b'+',
                b'_' => b'/',
                _ => byte,
            };
            append(&mut canonical, &[byte])?;
        }
        // Four bounded alignment probes preserve payloads absorbed by an
        // identifier prefix, including mixed standard/URL-safe alphabets.
        for offset in 0..4 {
            let Some(candidate) = canonical.get(offset..).filter(|bytes| bytes.len() >= 8) else {
                continue;
            };
            // A suffix may leave one impossible trailing sextet. Omitting only
            // that sextet preserves all complete preceding credential bytes.
            let end = candidate.len() - usize::from(candidate.len() % 4 == 1);
            let candidate = candidate.get(..end).ok_or(ScanError::Budget)?;
            budget.charge(candidate.len(), depth)?;
            let mut decoded = output(candidate.len());
            // Fully initialized even on partial decoder errors; no reallocation.
            decoded.resize(candidate.len(), 0);
            if let Ok(used) = engine.decode_slice(candidate, &mut decoded) {
                decoded.get_mut(used..).ok_or(ScanError::Budget)?.zeroize();
                decoded.truncate(used);
                check(scanner, native, &decoded, depth, budget, None, consume)?;
            }
        }
    }
    Ok(())
}

fn check(
    scanner: &Scanner,
    native: &mut BlockScanner<'_>,
    decoded: &[u8],
    depth: usize,
    budget: &mut Budget,
    provenance: Option<&Provenance<'_>>,
    consume: &mut Consumer<'_>,
) -> Result<(), ScanError> {
    if let Some(origin) = provenance {
        // Raw-match evidence also examines bytes: don't hide that repeated work
        // behind tiny decoded candidates or exempt it from the carrier budget.
        budget.charge_work(origin.source.len())?;
    }
    if scanner.confirm_decoded(native, decoded, provenance, budget, consume)? {
        return Err(ScanError::UnsupportedEncoding);
    }
    inspect(
        scanner,
        native,
        decoded,
        depth + 1,
        budget,
        provenance,
        consume,
    )
}

fn output(capacity: usize) -> Zeroizing<Vec<u8>> {
    // Final capacity before any sensitive bytes are written. Each live decoded
    // level is <=1 MiB and nesting <=8; aggregate work has a separate 64 MiB cap.
    // Provenance is at most 4096 value-free runs per level (two bounded lists).
    Zeroizing::new(Vec::with_capacity(capacity.min(CARRIER_BYTES)))
}

fn append(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ScanError> {
    let required = output.len().saturating_add(bytes.len());
    if required > CARRIER_BYTES || required > output.capacity() {
        return Err(ScanError::Budget);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn is_base64(byte: u8) -> bool {
    // Padding is not payload. Treat '=' as a separator so assignments/query
    // keys cannot absorb a carrier and make an internal-padding decode fail.
    // Indifferent padding mode also accepts the resulting unpadded payload.
    byte.is_ascii_alphanumeric() || b"+/-_".contains(&byte)
}

fn hex(byte: u8) -> Option<u32> {
    char::from(byte).to_digit(16)
}

fn unescape(
    input: &[u8],
    json: bool,
    output: &mut Vec<u8>,
    runs: &mut Vec<Run>,
) -> Result<bool, ScanError> {
    let mut at = 0;
    let mut changed = false;
    let mut literal_input = 0;
    let mut literal_output = output.len();
    while let Some(&byte) = input.get(at) {
        if !json && byte == b'%' {
            if let Some(value) = input.get(at + 1..at + 3).and_then(|digits| {
                u8::try_from(hex(*digits.first()?)? * 16 + hex(*digits.get(1)?)?).ok()
            }) {
                push_run(
                    runs,
                    Run {
                        decoded: literal_output..output.len(),
                        source: literal_input..at,
                    },
                );
                let start = output.len();
                append(output, &[value])?;
                push_run(
                    runs,
                    Run {
                        decoded: start..output.len(),
                        source: at..at + 3,
                    },
                );
                changed = true;
                at += 3;
                literal_input = at;
                literal_output = output.len();
                continue;
            }
        } else if json && byte == b'\\' {
            if input.get(at + 1) == Some(&b'u') {
                if let Some((ch, used)) = unicode_scalar(input, at)? {
                    let mut utf8 = Zeroizing::new([0; 4]);
                    push_run(
                        runs,
                        Run {
                            decoded: literal_output..output.len(),
                            source: literal_input..at,
                        },
                    );
                    let start = output.len();
                    append(output, ch.encode_utf8(&mut *utf8).as_bytes())?;
                    push_run(
                        runs,
                        Run {
                            decoded: start..output.len(),
                            source: at..at + used,
                        },
                    );
                    changed = true;
                    at += used;
                    literal_input = at;
                    literal_output = output.len();
                    continue;
                }
            } else if let Some(escaped) = input.get(at + 1).and_then(|byte| match byte {
                b'"' | b'\\' | b'/' => Some(*byte),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                b'b' => Some(8),
                b'f' => Some(12),
                _ => None,
            }) {
                push_run(
                    runs,
                    Run {
                        decoded: literal_output..output.len(),
                        source: literal_input..at,
                    },
                );
                let start = output.len();
                append(output, &[escaped])?;
                push_run(
                    runs,
                    Run {
                        decoded: start..output.len(),
                        source: at..at + 2,
                    },
                );
                changed = true;
                at += 2;
                literal_input = at;
                literal_output = output.len();
                continue;
            }
        }
        append(output, &[byte])?;
        at += 1;
    }
    push_run(
        runs,
        Run {
            decoded: literal_output..output.len(),
            source: literal_input..at,
        },
    );
    Ok(changed)
}

fn unicode_scalar(input: &[u8], at: usize) -> Result<Option<(char, usize)>, ScanError> {
    let Some(unit) = unicode_unit(input, at) else {
        return Ok(None);
    };
    let (scalar, used) = if (0xd800..=0xdbff).contains(&unit) {
        let low = unicode_unit(input, at + 6).ok_or(ScanError::UnsupportedEncoding)?;
        if !(0xdc00..=0xdfff).contains(&low) {
            return Err(ScanError::UnsupportedEncoding);
        }
        (0x10000 + ((unit - 0xd800) << 10) + low - 0xdc00, 12)
    } else {
        (unit, 6)
    };
    Ok(Some((
        char::from_u32(scalar).ok_or(ScanError::UnsupportedEncoding)?,
        used,
    )))
}

fn unicode_unit(bytes: &[u8], at: usize) -> Option<u32> {
    if bytes.get(at..at + 2)? != b"\\u" {
        return None;
    }
    bytes
        .get(at + 2..at + 6)?
        .iter()
        .try_fold(0, |value, byte| Some(value * 16 + hex(*byte)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_work_budget_refuses_without_a_clean_result() {
        let mut byte_budget = Budget {
            bytes: DECODE_BYTES,
            candidates: 0,
        };
        assert_eq!(byte_budget.charge(1, 0), Err(ScanError::Budget));
        let mut candidate_budget = Budget {
            bytes: 0,
            candidates: CANDIDATES,
        };
        assert_eq!(candidate_budget.charge(1, 0), Err(ScanError::Budget));
        assert_eq!(Budget::default().charge(1, DEPTH), Err(ScanError::Budget));
    }

    #[test]
    fn provenance_excludes_transformed_bytes_edges_and_excess_runs() -> Result<(), ScanError> {
        let source = br"x%20middle\u0020end!";
        let origin = Provenance::identity(source);
        assert!(origin.original(0..1).is_none());
        assert!(origin.original(source.len() - 1..source.len()).is_none());
        let mut decoded = output(source.len());
        let mut runs = Vec::new();
        assert!(unescape(source, false, &mut decoded, &mut runs)?);
        let mapped = origin.project(&runs);
        assert_eq!(mapped.original(2..8), Some(4..10));
        assert!(mapped.original(1..2).is_none());
        assert!(mapped.original(0..3).is_none());
        decoded.zeroize();
        decoded.clear();
        runs.clear();
        assert!(unescape(source, true, &mut decoded, &mut runs)?);
        assert!(!origin.project(&runs).runs.is_empty());
        let mut runs = Vec::new();
        for _ in 0..PROVENANCE_RUNS {
            push_run(
                &mut runs,
                Run {
                    decoded: 1..2,
                    source: 1..2,
                },
            );
        }
        push_run(
            &mut runs,
            Run {
                decoded: 2..3,
                source: 2..3,
            },
        );
        assert_eq!(runs.len(), PROVENANCE_RUNS);
        Ok(())
    }

    #[test]
    fn nested_projection_keeps_unicode_atoms_indivisible() -> Result<(), ScanError> {
        let source = br"x%F0%9F%98%80\u0061\uD83D\uDE00!";
        let mut percent = output(source.len());
        let mut runs = Vec::new();
        assert!(unescape(source, false, &mut percent, &mut runs)?);
        let parent = Provenance::identity(source).project(&runs);
        let mut json = output(percent.len());
        runs.clear();
        assert!(unescape(&percent, true, &mut json, &mut runs)?);
        let mapped = parent.project(&runs);
        assert_eq!(mapped.encoded(1..5), Some(1..13));
        assert_eq!(mapped.encoded(5..6), Some(13..19));
        assert_eq!(mapped.encoded(6..10), Some(19..31));
        assert!(mapped.encoded(7..8).is_none());
        assert!(mapped.original(1..5).is_none());
        Ok(())
    }

    #[test]
    fn initialized_partial_decode_and_tail_are_wipeable_on_error() -> Result<(), ScanError> {
        let engine = GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new());
        let mut decoded = Zeroizing::new(vec![0; 64]);
        // Valid groups followed by an invalid character exercise a decoder that
        // may already have written bytes before returning Err. Never log them.
        assert!(
            engine
                .decode_slice(b"c3ludGhldGljLXB1YmxpYy1vbmx5!!!!", &mut decoded)
                .is_err()
        );
        decoded.as_mut_slice().zeroize();
        assert!(decoded.iter().all(|byte| *byte == 0));
        let mut output = output(64);
        let original = output.capacity();
        assert!(unescape(
            br"%70%75%62%6c%69%63",
            false,
            &mut output,
            &mut Vec::new()
        )?);
        assert_eq!(output.capacity(), original);
        output.as_mut_slice().zeroize();
        assert!(output.iter().all(|byte| *byte == 0));
        assert_eq!(append(&mut output, &[0; 64]), Err(ScanError::Budget));
        Ok(())
    }
}
