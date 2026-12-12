//! Archive-path regressions using the full built-in catalog and localhost SDK transport.

use super::*;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use disk_archive_scanner::{ScanError, Scanner};
use disk_archive_storage::{SdkStore, test_support::MockS3};

fn carriers() -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    use std::fmt::Write as _;
    let mixed = "aB3dE5gH7jK9mN2pQ4sT6vW8yZ1cF0iL";
    let secret = format!(
        "ghp_{}",
        mixed.repeat(2).chars().take(36).collect::<String>()
    );
    let mut json = String::new();
    let mut percent = String::new();
    for byte in secret.bytes() {
        write!(&mut json, "\\u{byte:04x}")?;
        write!(&mut percent, "%{byte:02x}")?;
    }
    let encoded = STANDARD.encode(&secret);
    let mut padded = vec![b'x'; 48];
    padded.push(b' ');
    padded.extend_from_slice(secret.as_bytes());
    padded.extend_from_slice(b" public");
    let mut binary = vec![0xfb, 0xff, 0xff, b' '];
    binary.extend_from_slice(secret.as_bytes());
    binary.push(b' ');
    assert!(std::str::from_utf8(&binary).is_err());
    let mut carriers = vec![
        format!("{{\"value\":\"{json}\",\"opaque\":\"{encoded}\"}}\n").into_bytes(),
        percent.into_bytes(),
        encoded.as_bytes().to_vec(),
        format!("PAYLOAD={encoded}\n").into_bytes(),
        format!("secret_{encoded}").into_bytes(),
        wrapped(STANDARD.encode(&padded).as_bytes(), 76),
        wrapped(encoded.as_bytes(), 4),
    ];
    for encoding in [URL_SAFE, URL_SAFE_NO_PAD] {
        let url_safe = encoding.encode(&binary);
        // ASCII tokens alone do not exercise the alternate alphabet or invalid UTF-8 path.
        assert!(url_safe.contains('-') && url_safe.contains('_'));
        carriers.push(url_safe.as_bytes().to_vec());
        carriers.push(format!("secret_{url_safe}").into_bytes());
        carriers.push(wrapped(url_safe.as_bytes(), 4));
    }
    for little in [true, false] {
        let raw: Vec<u8> = secret
            .encode_utf16()
            .flat_map(|unit| {
                if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                }
            })
            .collect();
        let encoded = STANDARD.encode(&raw);
        carriers.push(encoded.as_bytes().to_vec());
        carriers.push(wrapped(encoded.as_bytes(), 76));
        let mut bom = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        bom.extend_from_slice(&raw);
        carriers.push(bom);
        carriers.push(raw);
    }
    // A visible literal must not excuse an encoded copy that survives literal redaction.
    let mixed_carriers: Vec<Vec<u8>> = carriers
        .iter()
        .map(|carrier| {
            let mut mixed = format!("{secret}\n").into_bytes();
            mixed.extend_from_slice(carrier);
            mixed
        })
        .collect();
    carriers.extend(mixed_carriers);
    // R2-F1: the secret begins at byte 49, crossing the 57-byte decoded wrap boundary.
    // These layouts must join across whitespace/prefixes, including after JSON unescaping.
    carriers.extend(gap_carriers(&padded)?);
    Ok(carriers)
}

fn gap_carriers(payload: &[u8]) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let encoded = STANDARD.encode(payload);
    let mut indented = Vec::new();
    let mut trailing = Vec::new();
    for line in encoded.as_bytes().chunks(76) {
        indented.extend_from_slice(b"  ");
        indented.extend_from_slice(line);
        indented.extend_from_slice(b"\r\n");
        trailing.extend_from_slice(line);
        trailing.extend_from_slice(b" \t\r\n");
    }
    let mut yaml = b"data: |\n".to_vec();
    yaml.extend_from_slice(&indented);
    let mut prefixed = b"secret: ".to_vec();
    prefixed.extend_from_slice(&wrapped(encoded.as_bytes(), 76));
    let json = serde_json::to_vec(&serde_json::json!({
        "value": String::from_utf8(indented.clone())?,
    }))?;
    Ok(vec![indented, yaml, prefixed, trailing, json])
}

pub(super) async fn blocked_carriers(
    scanner: Arc<Scanner>,
    store: Arc<SdkStore>,
    mock: &MockS3,
) -> Result<(), Box<dyn std::error::Error>> {
    let carriers = carriers()?;
    assert_eq!(carriers.len(), 47);
    let fixture = Fixture::new(0)?;
    for (index, carrier) in carriers.iter().enumerate() {
        // Check the exact native error independently from the shell's aggregate classification.
        assert!(
            matches!(
                scanner.scan(carrier.as_slice(), |_| Ok(())),
                Err(ScanError::UnsupportedEncoding)
            ),
            "encoded carrier ordinal {index}"
        );
        tokio::fs::write(fixture.root.join(format!("{index}.jsonl")), carrier).await?;
    }
    let services = fixture.services(store, scanner)?;
    let counters = services.counters.clone();
    let before = mock.source_put_attempts();
    let report = pipeline::run(
        Arc::new(fixture.config()?),
        options(),
        services,
        CancellationToken::new(),
    )
    .await?;
    assert_eq!(report.deleted, 0);
    assert_eq!(report.retained, carriers.len());
    assert_eq!(
        report
            .retention
            .count(RetentionReason::BlockedAt(BlockReason::UnsupportedEncoding)),
        carriers.len()
    );
    assert_eq!(mock.source_put_attempts(), before);
    assert_eq!(before, 0);
    assert_eq!(fixture.remaining()?, carriers.len());
    for (index, carrier) in carriers.iter().enumerate() {
        // Boolean assertion deliberately avoids formatting sensitive fixture bytes on failure.
        assert!(
            tokio::fs::read(fixture.root.join(format!("{index}.jsonl")))
                .await?
                .as_slice()
                .eq(carrier.as_slice())
        );
    }
    let pool = BlockingPool::new(1)?;
    let database = fixture.work.join("state.sqlite");
    let rows = pool
        .run(&CancellationToken::new(), move || read_rows(database))
        .await?;
    assert_eq!(rows.len(), carriers.len());
    assert!(rows.iter().all(|row| row.status == disk_archive::state::Status::Blocked && row.expected.is_none()));
    let measured = counters.snapshot().map_err(|_| Error::Worker)?;
    assert!(measured.peak_temp_bytes > 0);
    Ok(())
}

fn wrapped(encoded: &[u8], width: usize) -> Vec<u8> {
    let mut output = Vec::new();
    for line in encoded.chunks(width) {
        output.extend_from_slice(line);
        output.extend_from_slice(b"\r\n");
    }
    output
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escaped_spans_preserve_records_and_unmapped_inputs_retain_originals()
-> Result<(), Box<dyn std::error::Error>> {
    use disk_archive_storage::StoreOptions;
    let fixture = Fixture::new(0)?;
    let scanner = Arc::new(Scanner::builtin(disk_archive_scanner::Limits::default())?);
    let (secret, unicode, percent) = escaped_spellings()?;
    let safe = format!(
        "{{\"public\":\"before\"}}\n{{\"literal\":\"{secret}\",\"hidden\":\"{unicode}\",\"url\":\"{percent}\",\"tail\":42}}\n{{\"public\":\"after\"}}\n"
    );
    let mut expected = safe.clone();
    assert!(
        scanner
            .scan(safe.as_bytes(), |finding| {
                expected = expected.replace(
                    finding.raw(),
                    &format!("[REDACTED-{}]", finding.redaction_label()),
                );
                Ok(())
            })?
            .findings
            >= 3
    );
    let blocked = [
        // Missing metadata cannot excuse a transformed secret, even after callbacks.
        format!("{}{{\"hidden\":\"{unicode}\"}}\n", "x%20".repeat(4097)).into_bytes(),
        // Carrier budget exhaustion remains a file-level failure. Short
        // physical lines join into one NUL-bearing carrier, so this exercises
        // the carrier limit rather than the physical-line limit.
        b"a\0\n".repeat(400_000),
        // Carrier budget exhaustion remains a file-level failure.
        vec![b'A'; disk_archive_scanner::Limits::default().line_bytes + 1],
        // A doubled-backslash needle variant would start inside the preceding
        // JSON escape and leave an invalid escape behind; block instead.
        format!(
            r#"{{"hidden":"\\\u0067{}","tail":42}}"#,
            secret.get(1..).ok_or("synthetic secret")?
        )
        .into_bytes(),
    ];
    assert_eq!(
        scanner.scan(blocked[1].as_slice(), |_| Ok(())),
        Err(disk_archive_scanner::ScanError::Budget)
    );
    assert_eq!(
        scanner.scan(blocked[2].as_slice(), |_| Ok(())),
        Err(disk_archive_scanner::ScanError::LineTooLarge)
    );
    tokio::fs::write(fixture.root.join("safe.jsonl"), safe).await?;
    for (index, input) in blocked.iter().enumerate() {
        tokio::fs::write(fixture.root.join(format!("blocked-{index}.jsonl")), input).await?;
    }
    let mock = MockS3::start().await?;
    let store = Arc::new(SdkStore::new(
        mock.client(),
        StoreOptions {
            bucket: "synthetic-archive".into(),
            multipart_threshold: 8 * 1_048_576,
            part_size: 8 * 1_048_576,
            concurrency: 2,
            in_flight_bytes: 32 * 1_048_576,
        },
    )?);
    let services = fixture.services(store, scanner.clone())?;
    let report = pipeline::run(
        Arc::new(fixture.config()?),
        Options {
            max_file_bytes: 2 * 1_048_576,
            ..options()
        },
        services,
        CancellationToken::new(),
    )
    .await?;
    assert_eq!(report.deleted, 1);
    assert_eq!(report.retained, blocked.len());
    assert_eq!(
        report
            .retention
            .count(RetentionReason::BlockedAt(BlockReason::ScanBounds)),
        2
    );
    assert_eq!(mock.source_put_attempts(), 1);
    assert_blocked_files_remain(&fixture, &blocked).await?;
    let pool = BlockingPool::new(1)?;
    let database = fixture.work.join("state.sqlite");
    let rows = pool
        .run(&CancellationToken::new(), move || read_rows(database))
        .await?;
    let deleted = rows
        .iter()
        .filter(|row| row.status == disk_archive::state::Status::Deleted)
        .collect::<Vec<_>>();
    assert_eq!(deleted.len(), 1);
    for row in deleted {
        verify_redacted_object(&mock, row, &expected, &scanner).await?;
    }
    mock.shutdown().await?;
    Ok(())
}

async fn assert_blocked_files_remain(
    fixture: &Fixture,
    blocked: &[Vec<u8>],
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(fixture.remaining()?, blocked.len());
    for (index, input) in blocked.iter().enumerate() {
        assert!(
            tokio::fs::read(fixture.root.join(format!("blocked-{index}.jsonl")))
                .await?
                .eq(input)
        );
    }
    let pool = BlockingPool::new(1)?;
    let database = fixture.work.join("state.sqlite");
    let rows = pool
        .run(&CancellationToken::new(), move || read_rows(database))
        .await?;
    assert_eq!(
        rows.iter()
            .filter(
                |row| row.status == disk_archive::state::Status::Blocked && row.expected.is_none()
            )
            .count(),
        blocked.len()
    );
    Ok(())
}

fn escaped_spellings() -> Result<(String, String, String), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;
    let secret = format!(
        "ghp_{}",
        "aB3dE5gH7jK9mN2pQ4sT6vW8yZ1cF0iL"
            .repeat(2)
            .chars()
            .take(36)
            .collect::<String>()
    );
    let mut unicode = String::new();
    let mut percent = String::new();
    for byte in secret.bytes() {
        write!(&mut unicode, "\\u{byte:04x}")?;
        write!(&mut percent, "%{byte:02X}")?;
    }
    Ok((secret, unicode, percent))
}

async fn verify_redacted_object(
    mock: &MockS3,
    row: &Row,
    expected: &str,
    scanner: &Scanner,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = mock
        .client()
        .get_object()
        .bucket("synthetic-archive")
        .key(&row.key)
        .send()
        .await?;
    let gzip = response.body.collect().await?.into_bytes();
    let mut output = zeroize::Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(gzip.as_ref())
        .take(65_537)
        .read_to_end(&mut output)?;
    assert!(output.as_slice().eq(expected.as_bytes()));
    for line in output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        assert!(serde_json::from_slice::<serde_json::Value>(line).is_ok());
    }
    assert_eq!(scanner.scan(output.as_slice(), |_| Ok(()))?.findings, 0);
    Ok(())
}
