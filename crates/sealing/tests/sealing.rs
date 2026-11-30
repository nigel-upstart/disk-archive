//! Synthetic round-trip, tampering, key and boundary tests. Invented values only.
use disk_archive_sealing::{Keyring, MARKER_PREFIX, MAX_SPAN_BYTES, SealError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SPAN: &[u8] = b"synthetic-placeholder-credential-0001";
const CTX: &[u8] = b"prefix/v1/session/synthetic.jsonl.gz";
const MAX: usize = 1 << 20;

fn marker_payload(marker: &str) -> Result<(usize, usize), &'static str> {
    let start = marker.rfind(':').ok_or("payload")? + 1;
    Ok((start, marker.len() - 1))
}

#[test]
fn round_trip_and_fresh_nonce() -> TestResult {
    let ring = Keyring::generate()?;
    let first = ring.seal("github", CTX, SPAN)?;
    let second = ring.seal("github", CTX, SPAN)?;
    assert_ne!(
        first, second,
        "random nonce must make repeated seals differ"
    );
    for marker in [&first, &second] {
        assert!(marker.as_bytes().starts_with(MARKER_PREFIX));
        assert!(!marker.as_bytes().windows(SPAN.len()).any(|w| w == SPAN));
        assert_eq!(ring.open(marker.as_bytes(), CTX)?.as_slice(), SPAN);
        assert!(marker.contains(&format!(":github:{}:", ring.active()?)));
    }
    Ok(())
}

#[test]
fn marker_is_json_safe_and_single_line() -> TestResult {
    let ring = Keyring::generate()?;
    let marker = ring.seal(
        "aws.access-key_id",
        CTX,
        b"\"quoted\\value\nwith\tcontrols\"",
    )?;
    assert!(marker.bytes().all(|b| b.is_ascii_graphic()));
    assert!(!marker.contains(['"', '\\']));
    let line = format!("{{\"text\":\"{marker}\"}}");
    let value: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(
        value.get("text").and_then(serde_json::Value::as_str),
        Some(marker.as_str())
    );
    Ok(())
}

#[test]
fn every_tampered_component_fails_closed() -> TestResult {
    let ring = Keyring::generate()?;
    let marker = ring.seal("github", CTX, SPAN)?;
    let (payload_start, payload_end) = marker_payload(&marker)?;
    // Flip every payload character (nonce, ciphertext and tag are all covered).
    for index in payload_start..payload_end {
        let mut bytes = marker.clone().into_bytes();
        let byte = bytes.get_mut(index).ok_or("index")?;
        *byte = if *byte == b'A' { b'B' } else { b'A' };
        let result = ring.open(&bytes, CTX);
        assert!(
            matches!(
                result,
                Err(SealError::Authentication | SealError::Malformed)
            ),
            "payload index {index}"
        );
    }
    // Relabel: the label is authenticated.
    let relabeled = marker.replacen(":github:", ":gitlab:", 1);
    assert_eq!(
        ring.open(relabeled.as_bytes(), CTX).err(),
        Some(SealError::Authentication)
    );
    // Transplant into another archive object context.
    assert_eq!(
        ring.open(marker.as_bytes(), b"prefix/v1/other.gz").err(),
        Some(SealError::Authentication)
    );
    // Truncation, removed terminator, extra field and wrong prefix.
    for bad in [
        &marker[..marker.len() - 2],
        &marker[..marker.len() - 1],
        &format!("{}:x]", &marker[..marker.len() - 1]),
        &marker.replacen("v1", "v2", 1),
    ] {
        assert_eq!(
            ring.open(bad.as_bytes(), CTX).err(),
            Some(SealError::Malformed)
        );
    }
    Ok(())
}

#[test]
fn wrong_and_missing_keys_fail_closed() -> TestResult {
    let ring = Keyring::generate()?;
    let other = Keyring::generate()?;
    let marker = ring.seal("github", CTX, SPAN)?;
    assert_eq!(
        other.open(marker.as_bytes(), CTX).err(),
        Some(SealError::UnknownKey)
    );
    // Same key id but different key bytes (e.g. a corrupted or substituted key file).
    let original = ring.to_key_file();
    let mut corrupted = original.to_string();
    let key_start = corrupted.rfind(' ').ok_or("key")? + 1;
    let flipped = if corrupted.as_bytes().get(key_start) == Some(&b'0') {
        "1"
    } else {
        "0"
    };
    corrupted.replace_range(key_start..=key_start, flipped);
    let substituted = Keyring::parse_key_file(corrupted.as_bytes())?;
    assert_eq!(
        substituted.open(marker.as_bytes(), CTX).err(),
        Some(SealError::Authentication)
    );
    let input = format!("before {marker} after");
    assert_eq!(
        other.restore(input.as_bytes(), CTX, MAX).err(),
        Some(SealError::UnknownKey)
    );
    Ok(())
}

#[test]
fn rotation_keeps_retired_keys_for_opening() -> TestResult {
    let mut ring = Keyring::generate()?;
    let old_id = ring.active()?;
    let old = ring.seal("github", CTX, SPAN)?;
    let new_id = ring.rotate()?;
    assert_ne!(old_id, new_id);
    let new = ring.seal("github", CTX, SPAN)?;
    assert!(new.contains(&new_id.to_string()));
    let reloaded = Keyring::parse_key_file(ring.to_key_file().as_bytes())?;
    assert_eq!(reloaded.key_ids(), vec![old_id, new_id]);
    assert_eq!(reloaded.active()?, new_id);
    assert_eq!(reloaded.open(old.as_bytes(), CTX)?.as_slice(), SPAN);
    assert_eq!(reloaded.open(new.as_bytes(), CTX)?.as_slice(), SPAN);
    Ok(())
}

#[test]
fn malformed_key_files_are_rejected() -> TestResult {
    let ring = Keyring::generate()?;
    let good = ring.to_key_file().to_string();
    let header_only = "disk-archive-keyring v1\n".to_owned();
    let retired_only = good.replacen("active ", "retired ", 1);
    let uppercase = good.to_uppercase().replacen(
        "DISK-ARCHIVE-KEYRING V1\nACTIVE",
        "disk-archive-keyring v1\nactive",
        1,
    );
    let missing_newline = good.trim_end().to_owned();
    let duplicated = format!(
        "{}{}",
        good.replacen("active ", "retired ", 1),
        good.lines().nth(1).ok_or("line")?
    ) + "\n";
    let short_key = format!("{}\n", &good[..good.len() - 3]);
    for (name, bad, expected) in [
        ("header only", header_only.as_str(), SealError::NoActiveKey),
        ("no active", retired_only.as_str(), SealError::NoActiveKey),
        ("uppercase hex", uppercase.as_str(), SealError::Malformed),
        (
            "missing newline",
            missing_newline.as_str(),
            SealError::Malformed,
        ),
        ("duplicate kid", duplicated.as_str(), SealError::Malformed),
        ("short key", short_key.as_str(), SealError::Malformed),
        ("wrong header", "keyring v2\n", SealError::Malformed),
    ] {
        assert_eq!(
            Keyring::parse_key_file(bad.as_bytes()).err(),
            Some(expected),
            "{name}"
        );
    }
    // Active must be last: an entry after the active key is rejected.
    let mut rotated = Keyring::generate()?;
    rotated.rotate()?;
    let text = rotated.to_key_file().to_string();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.swap(1, 2);
    let reordered = lines.join("\n") + "\n";
    assert_eq!(
        Keyring::parse_key_file(reordered.as_bytes()).err(),
        Some(SealError::Malformed)
    );
    Ok(())
}

/// One `start..start + len` range (a single-span case list).
fn one(start: usize, len: usize) -> Vec<std::ops::Range<usize>> {
    std::iter::once(start..start + len).collect()
}

#[test]
fn spans_preserve_surrounding_bytes_and_boundaries() -> TestResult {
    let ring = Keyring::generate()?;
    let cases: Vec<(Vec<u8>, Vec<std::ops::Range<usize>>)> = vec![
        // Whole input, line start, line end (before LF), CRLF, no final newline.
        (SPAN.to_vec(), one(0, SPAN.len())),
        ([SPAN, b" tail\n"].concat(), one(0, SPAN.len())),
        ([b"head ", SPAN, b"\n"].concat(), one(5, SPAN.len())),
        (
            [b"head ", SPAN, b"\r\nnext\r\n"].concat(),
            one(5, SPAN.len()),
        ),
        ([b"x", SPAN].concat(), one(1, SPAN.len())),
        // Adjacent spans with no separator, and a one-byte span.
        (
            [SPAN, SPAN, b"|"].concat(),
            vec![0..SPAN.len(), SPAN.len()..SPAN.len() * 2],
        ),
        (b"a=b\n".to_vec(), one(2, 1)),
        // Binary and invalid UTF-8 surroundings are byte-exact.
        (
            [&[0xff, 0x00, b'\n'][..], SPAN, &[0xfe, 0x80]].concat(),
            one(3, SPAN.len()),
        ),
    ];
    for (index, (input, ranges)) in cases.into_iter().enumerate() {
        let spans: Vec<_> = ranges.iter().map(|r| (r.clone(), "generic")).collect();
        let sealed = ring.seal_spans(&input, &spans, CTX, MAX)?;
        let first = ranges.first().ok_or("range")?;
        let last = ranges.last().ok_or("range")?;
        assert_eq!(
            sealed.get(..first.start),
            input.get(..first.start),
            "{index}"
        );
        assert!(
            sealed.ends_with(input.get(last.end..).ok_or("tail")?),
            "{index}"
        );
        for range in &ranges {
            let secret = input.get(range.clone()).ok_or("span")?;
            if secret.len() > 1 {
                assert!(
                    !sealed.windows(secret.len()).any(|w| w == secret),
                    "{index}"
                );
            }
        }
        assert_eq!(
            ring.restore(&sealed, CTX, MAX)?.as_slice(),
            input,
            "{index}"
        );
    }
    Ok(())
}

#[test]
fn jsonl_records_remain_valid_and_unchanged() -> TestResult {
    let ring = Keyring::generate()?;
    let secret = "synthetic-token-value-000";
    let input = format!(
        "{{\"id\":1,\"text\":\"keep me\"}}\n{{\"id\":2,\"text\":\"use {secret} now\"}}\n{{\"id\":3}}\n"
    );
    let start = input.find(secret).ok_or("secret")?;
    let sealed = ring.seal_spans(
        input.as_bytes(),
        &[(start..start + secret.len(), "generic")],
        CTX,
        MAX,
    )?;
    let text = std::str::from_utf8(&sealed)?;
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(records.len(), 3);
    assert_eq!(text.lines().next(), input.lines().next());
    assert_eq!(text.lines().nth(2), input.lines().nth(2));
    assert!(!text.contains(secret));
    assert_eq!(
        ring.restore(&sealed, CTX, MAX)?.as_slice(),
        input.as_bytes()
    );
    Ok(())
}

#[test]
fn invalid_spans_labels_and_budgets_fail_closed() -> TestResult {
    let ring = Keyring::generate()?;
    let input = b"0123456789";
    for spans in [
        vec![(3..3, "generic")],
        vec![(std::ops::Range { start: 5, end: 4 }, "generic")],
        vec![(8..11, "generic")],
        vec![(4..6, "generic"), (5..7, "generic")],
        vec![(6..8, "generic"), (1..2, "generic")],
        vec![(1..2, "bad label")],
        vec![(1..2, "")],
        vec![(1..2, "x:y")],
    ] {
        assert_eq!(
            ring.seal_spans(input, &spans, CTX, MAX).err(),
            Some(SealError::Invalid)
        );
    }
    let long_label = "a".repeat(65);
    assert_eq!(
        ring.seal(&long_label, CTX, SPAN).err(),
        Some(SealError::Invalid)
    );
    assert_eq!(
        ring.seal("generic", CTX, &vec![b'x'; MAX_SPAN_BYTES + 1])
            .err(),
        Some(SealError::Invalid)
    );
    let biggest = ring.seal("generic", CTX, &vec![b'x'; MAX_SPAN_BYTES])?;
    assert_eq!(ring.open(biggest.as_bytes(), CTX)?.len(), MAX_SPAN_BYTES);
    // Output budget: exact fit succeeds, one byte less blocks.
    let sealed = ring.seal_spans(input, &[(2..4, "generic")], CTX, MAX)?;
    assert!(
        ring.seal_spans(input, &[(2..4, "generic")], CTX, sealed.len())
            .is_ok()
    );
    assert_eq!(
        ring.seal_spans(input, &[(2..4, "generic")], CTX, sealed.len() - 1)
            .err(),
        Some(SealError::Budget)
    );
    assert_eq!(
        ring.restore(&sealed, CTX, input.len() - 1).err(),
        Some(SealError::Budget)
    );
    Ok(())
}

#[test]
fn preexisting_marker_text_is_ambiguous_not_guessed() -> TestResult {
    let ring = Keyring::generate()?;
    let mut input = b"literal [ENCRYPTED-SECRET:v1:not-a-real-marker] then ".to_vec();
    let start = input.len();
    input.extend_from_slice(SPAN);
    assert_eq!(
        ring.seal_spans(&input, &[(start..start + SPAN.len(), "generic")], CTX, MAX)
            .err(),
        Some(SealError::Ambiguous)
    );
    // Recovery refuses rather than passing through an unauthenticated marker.
    assert_eq!(
        ring.restore(&input, CTX, MAX).err(),
        Some(SealError::Malformed)
    );
    // Unsupported versions of the reserved family are refused, never passed through.
    let genuine = ring.seal("generic", CTX, SPAN)?;
    let future = genuine.replacen(":v1:", ":v2:", 1);
    assert_eq!(
        ring.restore(format!("a {future} b").as_bytes(), CTX, MAX)
            .err(),
        Some(SealError::Malformed)
    );
    let mut versioned = b"old [ENCRYPTED-SECRET:v2:x] ".to_vec();
    let at = versioned.len();
    versioned.extend_from_slice(SPAN);
    assert_eq!(
        ring.seal_spans(&versioned, &[(at..at + SPAN.len(), "generic")], CTX, MAX)
            .err(),
        Some(SealError::Ambiguous)
    );
    // A forged but well-formed marker without the key fails authentication.
    let (payload_start, _) = marker_payload(&genuine)?;
    let forged = format!("{}{}]", &genuine[..payload_start], "A".repeat(64));
    assert_eq!(
        ring.restore(forged.as_bytes(), CTX, MAX).err(),
        Some(SealError::Authentication)
    );
    Ok(())
}
