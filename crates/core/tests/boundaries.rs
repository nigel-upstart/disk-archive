//! Legacy regex byte semantics and finite-repeat boundaries, using invented bytes only.
use disk_archive_core::redaction::{FindingRaw, Limits, PlanBuilder, RedactError};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const BEGIN: &str = concat!("-----", "BEGIN ");

#[test]
fn inline_pem_gap_and_binary_bytes() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .map_err(|_| "limits")?
        .finish([])
        .map_err(|_| "plan")?;
    for len in [0, 1, 19_999, 20_000, 20_001] {
        let mut input = concat!("prefix-----", "BEGIN PRIVATE KEY-----")
            .as_bytes()
            .to_vec();
        input.extend(std::iter::repeat_n(0xff, len));
        input.extend_from_slice(b"-----END PRIVATE KEY-----tail\nnext\n");
        let mut output = Vec::new();
        let result = plan.redact(input.as_slice(), &mut output);
        if len <= 20_000 {
            assert_eq!(output, b"prefix[REDACTED-PRIVATE-KEY]tail\nnext\n");
            assert_eq!(result.map_err(|_| "redact")?.replacements, 1);
        } else {
            assert_eq!(result, Err(RedactError::Budget));
            assert_eq!(output, [] as [u8; 0]);
        }
    }
    Ok(())
}

#[test]
fn bounded_pem_preserves_prefix_suffix_and_adjacent_jsonl() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .map_err(|_| "limits")?
        .finish([])
        .map_err(|_| "plan")?;
    for newline in ["\n", "\r\n"] {
        let before = format!("{{\"id\":1}}{newline}");
        let after = format!("{{\"id\":3}}{newline}");
        // Invented base64 text, never a key. Raw multiline input also checks exact
        // prefix/suffix bytes; JSONL represents multiline strings with escaped newlines.
        let raw = format!(
            "{before}prefix{BEGIN}RSA PRIVATE KEY-----{newline}U1lOVEhFVElD{newline}-----END RSA PRIVATE KEY-----suffix{newline}{after}"
        );
        let mut output = Vec::new();
        let report = plan
            .redact(raw.as_bytes(), &mut output)
            .map_err(|_| "raw")?;
        assert_eq!(
            output,
            format!("{before}prefix[REDACTED-PRIVATE-KEY]suffix{newline}{after}").as_bytes()
        );
        assert_eq!(report.lines, 5);
        assert_eq!(report.replacements, 1);
        let jsonl = format!(
            "{before}{{\"id\":2,\"key\":\"{BEGIN}RSA PRIVATE KEY-----\\nU1lOVEhFVElD\\n-----END RSA PRIVATE KEY-----\\n\",\"keep\":true}}{newline}{after}"
        );
        let mut output = Vec::new();
        plan.redact(jsonl.as_bytes(), &mut output)
            .map_err(|_| "jsonl")?;
        assert_eq!(output, format!("{before}{{\"id\":2,\"key\":\"[REDACTED-PRIVATE-KEY]\\n\",\"keep\":true}}{newline}{after}").as_bytes());
        for line in output
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
        {
            let _: serde_json::Value = serde_json::from_slice(line)?;
        }
    }
    let input = format!(
        "a{BEGIN}PRIVATE KEY-----x-----END PRIVATE KEY-----b{BEGIN}EC PRIVATE KEY-----y-----END EC PRIVATE KEY-----c"
    );
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(input.as_bytes(), &mut output)
            .map_err(|_| "multiple")?
            .replacements,
        2
    );
    assert_eq!(output, b"a[REDACTED-PRIVATE-KEY]b[REDACTED-PRIVATE-KEY]c");
    Ok(())
}

#[test]
fn ambiguous_pem_is_rejected_before_literal_and_drop_rewrites() -> TestResult {
    for input in [
        format!("{BEGIN}PRIVATE KEY-----\nYm9keQ==\n"),
        format!("{BEGIN}RSA PRIVATE KEY-----x-----END EC PRIVATE KEY-----\n"),
        format!("{BEGIN}RSA PRIVATE KEY-----\nYm9keQ==\n-----END PRIVATE KEY-----tail\n"),
        format!("{BEGIN}PRIVATE KEY-----x{BEGIN}PRIVATE KEY-----y-----END PRIVATE KEY-----\n"),
        "-----END PRIVATE KEY-----\n".into(),
        format!(
            "{{\"key\":\"{BEGIN}PRIVATE KEY-----\"}}\n{{\"keep\":true}}\n{{\"key\":\"-----END PRIVATE KEY-----\"}}\n"
        ),
        format!("{{\"key\":\"{BEGIN}PRIVATE KEY-----\",\"keep\":\"-----END PRIVATE KEY-----\"}}\n"),
    ] {
        for drop_lines in [vec![], vec![1]] {
            let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
            // A scanner finding must never hide an invalid delimiter before validation.
            builder
                .push(&FindingRaw {
                    label: "Synthetic",
                    raw: "PRIVATE",
                })
                .map_err(|_| "finding")?;
            let plan = builder.finish(drop_lines).map_err(|_| "plan")?;
            assert_eq!(
                plan.redact(input.as_bytes(), std::io::sink()),
                Err(RedactError::PemBoundary)
            );
        }
    }
    Ok(())
}

#[test]
fn multiline_pem_budget_is_cumulative_and_configurable() -> TestResult {
    let input = format!("{BEGIN}PRIVATE KEY-----\naaaa\n-----END PRIVATE KEY-----tail");
    for (limit, succeeds) in [(5, false), (6, true)] {
        let limits = Limits {
            max_pem_bytes: limit,
            ..Limits::default()
        };
        let plan = PlanBuilder::new(limits)
            .map_err(|_| "limits")?
            .finish([])
            .map_err(|_| "plan")?;
        let result = plan.redact(input.as_bytes(), std::io::sink());
        assert_eq!(result.is_ok(), succeeds);
        if !succeeds {
            assert_eq!(result, Err(RedactError::Budget));
        }
    }
    Ok(())
}

#[test]
fn quoted_env_cutoff_ascii_whitespace_and_binary_values() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .map_err(|_| "limits")?
        .finish([])
        .map_err(|_| "plan")?;
    for len in [0, 1, 4095, 4096, 4097] {
        for quote in *b"'\"" {
            let mut input = b"APP_TOKEN=".to_vec();
            input.push(quote);
            input.extend(std::iter::repeat_n(b'x', len));
            input.extend_from_slice(&[quote, b'\n']);
            let mut out = Vec::new();
            let report = plan
                .redact(input.as_slice(), &mut out)
                .map_err(|_| "redact")?;
            if len <= 4096 {
                assert_eq!(out, b"APP_TOKEN=[REDACTED]\n");
                assert_eq!(report.replacements, 1);
            } else {
                assert_eq!(out, input);
                assert_eq!(report.replacements, 0);
            }
        }
    }
    let mut out = Vec::new();
    plan.redact(b"AUTH=\xff\xc2\xa0tail\x0bkeep\n".as_slice(), &mut out)
        .map_err(|_| "redact")?;
    // Byte regex: NBSP bytes are not whitespace; ASCII vertical tab is whitespace.
    assert_eq!(out, b"AUTH=[REDACTED]\x0bkeep\n");
    Ok(())
}

#[test]
fn python_ensure_ascii_unicode_and_crlf_piece_thresholds() -> TestResult {
    let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
    for raw in [
        "abé😀cd",
        "abcdefghijkl\r\nmnopqrstuvwx",
        "abcdefghijk\nshort",
    ] {
        builder
            .push(&FindingRaw {
                label: "Synthetic",
                raw,
            })
            .map_err(|_| "push")?;
    }
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let mut out = Vec::new();
    plan.redact(
        b"ab\\u00e9\\ud83d\\ude00cd\nabcdefghijkl\r\nmnopqrstuvwx\nabcdefghijk\nshort\n".as_slice(),
        &mut out,
    )
    .map_err(|_| "redact")?;
    assert_eq!(
        out,
        b"[REDACTED-Synthetic]\n[REDACTED-Synthetic]\r\n[REDACTED-Synthetic]\nabcdefghijk\nshort\n"
    );
    Ok(())
}
