//! Synthetic regressions for escape-aware, byte-preserving JSONL redaction.

use disk_archive_core::redaction::{FindingRaw, Limits, PlanBuilder, RedactError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
// LINT-JUSTIFICATION: Keep raw and expected JSONL cases paired in one table.
#[allow(clippy::too_many_lines)] // The table keeps raw/expected JSONL cases paired.
fn env_redaction_preserves_raw_json_outside_values() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .and_then(|b| b.finish([]))
        .map_err(|_| "plan")?;
    for (before, after, replacements) in [
        (
            r#"{"message":"example: API_KEY=\"dummy-value\" is a placeholder", "keep":"unchanged"}"#,
            r#"{"message":"example: API_KEY=[REDACTED] is a placeholder", "keep":"unchanged"}"#,
            1,
        ),
        (
            r#"["APP_TOKEN=demo\nretain\tAPP_SECRET='fake value'\rkeep",{"other":"AUTH=example"}]"#,
            r#"["APP_TOKEN=[REDACTED]\nretain\tAPP_SECRET=[REDACTED]\rkeep",{"other":"AUTH=[REDACTED]"}]"#,
            3,
        ),
        (
            r#"{"text":"\ud83d\ude00 APP_\u0054OKEN\u003D\u0022demo\\\"value\"\u0020keep '\u00e9' \/"}"#,
            r#"{"text":"\ud83d\ude00 APP_\u0054OKEN\u003D[REDACTED]\u0020keep '\u00e9' \/"}"#,
            1,
        ),
        (
            r#"{"message":"APP_TOKEN=value stays, APP_SECRET= and AUTH=", "other":"intact"}"#,
            r#"{"message":"APP_TOKEN=[REDACTED] stays, APP_SECRET= and AUTH=", "other":"intact"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=\"\"dummy run"}"#,
            r#"{"log":"AUTH=[REDACTED] run"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=start'example value'\"more\"end\tkeep APP_TOKEN=other"}"#,
            r#"{"log":"AUTH=[REDACTED]\tkeep APP_TOKEN=[REDACTED]"}"#,
            2,
        ),
        (
            r#"{"log":"AUTH=start\\\u0020dummy\\\tmore run"}"#,
            r#"{"log":"AUTH=[REDACTED] run"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=one\\\"two\\'three\\\\ keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"\"AUTH=first second\" tail"}"#,
            r#"{"log":"\"AUTH=[REDACTED]\" tail"}"#,
            1,
        ),
        (
            r#"{"log":"\"API_TOKEN=example\" stays quoted"}"#,
            r#"{"log":"\"API_TOKEN=[REDACTED]\" stays quoted"}"#,
            1,
        ),
        (
            r#"{"log":"run 'x AUTH=one \"two\" three' now"}"#,
            r#"{"log":"run 'x AUTH=[REDACTED]' now"}"#,
            1,
        ),
        (
            r#"{"log":"x'AUTH=one two' tail"}"#,
            r#"{"log":"x'AUTH=[REDACTED]' tail"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=\"${DUMMY_VAR} two\" keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"'cost $(x)' AUTH=dummy keep"}"#,
            r#"{"log":"'cost $(x)' AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=$\"one two\" tail"}"#,
            r#"{"log":"AUTH=[REDACTED] tail"}"#,
            1,
        ),
        (
            r#"{"log":"\"<(x) AUTH=one two\" tail"}"#,
            r#"{"log":"\"<(x) AUTH=[REDACTED]\" tail"}"#,
            1,
        ),
        (
            r#"{"log":"\"${HOME}/x AUTH=one two\" tail"}"#,
            r#"{"log":"\"${HOME}/x AUTH=[REDACTED]\" tail"}"#,
            1,
        ),
        (
            r#"{"log":"don't set AUTH=dummy keep AUTH=dummy keep"}"#,
            r#"{"log":"don't set AUTH=[REDACTED] keep AUTH=[REDACTED] keep"}"#,
            2,
        ),
        (
            r#"{"log":"don't set AUTH=dummy keep"}"#,
            r#"{"log":"don't set AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=${DUMMY_VAR}x keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH='one;two' keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=one\\;two keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=\"one;two|three&four<five>six\" keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
        (
            r#"{"log":"AUTH=one\\;two\\|three\\&four\\<five\\>six keep"}"#,
            r#"{"log":"AUTH=[REDACTED] keep"}"#,
            1,
        ),
    ] {
        for newline in ["", "\n", "\r\n"] {
            let input = format!("{{\"before\":true}}\n{before}{newline}");
            let mut out = Vec::new();
            let report = plan
                .redact(input.as_bytes(), &mut out)
                .map_err(|_| "redact")?;
            assert_eq!(
                out,
                format!("{{\"before\":true}}\n{after}{newline}").as_bytes()
            );
            assert_eq!(report.replacements, replacements);
            for line in out
                .split(|&byte| byte == b'\n')
                .filter(|line| !line.is_empty())
            {
                let _: serde_json::Value = serde_json::from_slice(line)?;
            }
        }
    }
    Ok(())
}

#[test]
fn ambiguous_env_boundary_or_member_name_fails_closed() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .and_then(|b| b.finish([]))
        .map_err(|_| "plan")?;
    let overlong = format!(r#"{{"log":"API_TOKEN=\"{}\" tail"}}"#, "x".repeat(4097));
    for input in [
        r#"{"log":"TO\\\nKEN=dummy keep"}"#,
        r#"{"log":"TOKEN\\\n=dummy keep"}"#,
        r#"{"log":"API_TOKEN=\"no closing quote", "keep":true}"#,
        r#"{"log":"API_TOKEN=\"first\nsecond\" tail"}"#,
        r#"{"log":"AUTH=word\"no close"}"#,
        r#"{"log":"\"AUTH=enclosing quote never closes"}"#,
        r#"{"log":"x'AUTH=enclosing quote never closes"}"#,
        r#"{"log":"\"$(echo \"AUTH=first second\")\""}"#,
        r#"{"log":"`echo \"AUTH=first second\"`"}"#,
        r#"{"log":"x'prefix AUTH=first second' tail"}"#,
        r#"{"log":"x'prefix AUTH=first second"}"#,
        r#"{"log":"$'AUTH=first\\' second' tail"}"#,
        r#"{"log":"\"${VAR:-\"AUTH=first second\"}\" tail"}"#,
        r#"{"log":"x'prefix \" AUTH=first second\" third' tail"}"#,
        r#"{"log":"AUTH=<(printf dummy) tail"}"#,
        r#"{"log":"AUTH=x>(printf dummy) tail"}"#,
        r#"{"log":"cat <(echo AUTH=first second) tail"}"#,
        r#"{"log":"\"AUTH=first second\"suffix run"}"#,
        r#"{"log":"AUTH=\"${VAR:-\"first second\"}\" keep"}"#,
        r#"{"log":"AUTH=$'first\\'second secret'"}"#,
        r#"{"log":"AUTH=$(printf 'one two')"}"#,
        r#"{"log":"AUTH=\"$(printf \"one two\")\" tail"}"#,
        r#"{"log":"AUTH=`printf 'one two'` tail"}"#,
        r#"{"log":"AUTH=(first second) tail"}"#,
        r#"{"log":"(AUTH=dummy) tail"}"#,
        r#"{"log":"AUTH=${DUMMY:-one two} tail"}"#,
        r#"{"log":"AUTH=$[0 + 123456] tail"}"#,
        r#"{"log":"echo 'don't print AUTH=secret value' done"}"#,
        r#"{"log":"'it's AUTH=a b' tail"}"#,
        r#"{"log":"AUTH=demo;printf KEEP"}"#,
        r#"{"log":"AUTH=demo>file KEEP"}"#,
        r#"{"log":"AUTH=word\\"}"#,
        r#"{"log":"AUTH=word\\\nnext"}"#,
        r#"{"log":"AUTH='don't print dummy' tail"}"#,
        r#"{"AUTH=":1}"#,
        r#"{"API_TOKEN=example":1,"API_TOKEN=[REDACTED]":2}"#,
        &overlong,
    ] {
        let mut out = Vec::new();
        assert_eq!(
            plan.redact(input.as_bytes(), &mut out),
            Err(RedactError::JsonBoundary)
        );
        assert_eq!(out, [] as [u8; 0]);
    }
    Ok(())
}

#[test]
fn empty_env_assignment_value_is_preserved() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .and_then(|b| b.finish([]))
        .map_err(|_| "plan")?;
    let input = r#"{"log":"AUTH= tail"}"#;
    let mut out = Vec::new();
    let report = plan
        .redact(input.as_bytes(), &mut out)
        .map_err(|_| "redact")?;
    assert_eq!(out, input.as_bytes());
    assert_eq!(report.replacements, 0);
    Ok(())
}

#[test]
fn unrelated_line_continuation_preserves_json_record() -> TestResult {
    let plan = PlanBuilder::new(Limits::default())
        .and_then(|b| b.finish([]))
        .map_err(|_| "plan")?;
    let input = r#"{"log":"ordinary\\\ntext = 1"}"#;
    let mut out = Vec::new();
    let report = plan
        .redact(input.as_bytes(), &mut out)
        .map_err(|_| "redact")?;
    assert_eq!(out, input.as_bytes());
    assert_eq!(report.replacements, 0);
    Ok(())
}

#[test]
fn env_assignments_are_redacted_before_literal_edits() -> TestResult {
    for (raw, input, expected) in [
        (
            r#""first"#,
            r#"{"log":"AUTH=\"first second\" tail"}"#,
            r#"{"log":"AUTH=[REDACTED] tail"}"#,
        ),
        (
            "API_TOKEN",
            r#"{"log":"API_TOKEN=secret tail"}"#,
            r#"{"log":"[REDACTED-synthetic]=[REDACTED] tail"}"#,
        ),
        (
            "unused",
            r#"{"log":"AUTH=\"(first second)\" tail"}"#,
            r#"{"log":"AUTH=[REDACTED] tail"}"#,
        ),
        (
            "unused",
            r#"{"log":"AUTH=\\(first\\ second\\) tail"}"#,
            r#"{"log":"AUTH=[REDACTED] tail"}"#,
        ),
        (
            "unused",
            r#"{"log":"AUTH=one\u005c\u005c\nkeep"}"#,
            r#"{"log":"AUTH=[REDACTED]\nkeep"}"#,
        ),
        (
            "unused",
            r#"{"log":"AUTH=start'example value'\"more\"end tail"}"#,
            r#"{"log":"AUTH=[REDACTED] tail"}"#,
        ),
        (
            "unused",
            r#"{"log":"don't set AUTH=dummy keep"}"#,
            r#"{"log":"don't set AUTH=[REDACTED] keep"}"#,
        ),
    ] {
        let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
        builder
            .push(&FindingRaw {
                label: "synthetic",
                raw,
            })
            .map_err(|_| "finding")?;
        let plan = builder.finish([]).map_err(|_| "plan")?;
        let mut out = Vec::new();
        let report = plan
            .redact(input.as_bytes(), &mut out)
            .map_err(|_| "redact")?;
        assert_eq!(out, expected.as_bytes());
        assert_eq!(report.replacements, if raw == "API_TOKEN" { 2 } else { 1 });
    }
    Ok(())
}

#[test]
fn json_guard_blocks_invalid_literal_and_whole_line_rewrites() -> TestResult {
    for (input, raw, drops) in [
        (r#"{"keep":true,"id":123456}"#, Some("123456"), vec![]),
        (r#"{"keep":"\ud83d\ude00"}"#, Some(r"\ude00"), vec![]),
        (
            r#"{"v":"demo_abcd1234\u0041 tail"}"#,
            Some(r"demo_abcd1234\"),
            vec![],
        ),
        (r#"{"v":"x\u0041 tail"}"#, Some("u0041 tail"), vec![]),
        (r#"{"v":"x\u0041 tail"}"#, Some("041 tail"), vec![]),
        (
            r#"{"secret":1,"[REDACTED-synthetic]":2}"#,
            Some("secret"),
            vec![],
        ),
        (
            r#"{"a":"prefixABCDE","b":"FGHIJsuffix"}"#,
            Some(r#"ABCDE","b":"FGHIJ"#),
            vec![],
        ),
        (
            concat!(
                "{\"-----",
                "BEGIN PRIVATE KEY-----dummy-----END PRIVATE KEY-----\":1}"
            ),
            None,
            vec![],
        ),
        (
            r#"{"log":"API_TOKEN=\"abc\" tail","keep":"\ud800"}"#,
            None,
            vec![],
        ),
        (r#"{"\udc00":"leave alone"}"#, None, vec![]),
        (r#"{"keep":true}"#, None, vec![1]),
        (r#"{"keep":"API_TOKEN=dummy"}"#, Some("REDACTED"), vec![]),
    ] {
        let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
        if let Some(raw) = raw {
            builder
                .push(&FindingRaw {
                    label: "synthetic",
                    raw,
                })
                .map_err(|_| "finding")?;
        }
        let plan = builder.finish(drops).map_err(|_| "plan")?;
        let mut out = Vec::new();
        assert_eq!(
            plan.redact(input.as_bytes(), &mut out),
            Err(RedactError::JsonBoundary)
        );
        assert_eq!(out, [] as [u8; 0]);
    }
    Ok(())
}

#[test]
fn json_env_marker_growth_is_bounded() -> TestResult {
    let input = br#"{"log":"AUTH=a"}"#;
    let limits = Limits {
        max_output_line_bytes: input.len(),
        ..Limits::default()
    };
    let plan = PlanBuilder::new(limits)
        .and_then(|b| b.finish([]))
        .map_err(|_| "plan")?;
    let mut out = Vec::new();
    assert_eq!(
        plan.redact(input.as_slice(), &mut out),
        Err(RedactError::Budget)
    );
    assert_eq!(out, [] as [u8; 0]);
    Ok(())
}

#[test]
fn literal_edits_keep_escape_atoms_and_record_boundaries() -> TestResult {
    for (raw, input, expected) in [
        (
            "demo_abcd1234",
            r#"{"v":"demo_abcd1234\u0041 tail"}"#,
            Ok(r#"{"v":"[REDACTED-synthetic]\u0041 tail"}"#),
        ),
        (
            "abcdef",
            "abcdef\n{\"keep\":true}\n",
            Ok("[REDACTED-synthetic]\n{\"keep\":true}\n"),
        ),
        (
            "abcdef\n",
            "abcdef\n{\"keep\":true}\n",
            Err(RedactError::JsonBoundary),
        ),
    ] {
        let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
        builder
            .push(&FindingRaw {
                label: "synthetic",
                raw,
            })
            .map_err(|_| "finding")?;
        let plan = builder.finish([]).map_err(|_| "plan")?;
        let mut out = Vec::new();
        // Callers discard partial output on error, so only success output is compared.
        match (plan.redact(input.as_bytes(), &mut out), expected) {
            (Ok(_), Ok(after)) => assert_eq!(out, after.as_bytes()),
            (result, expected) => assert_eq!(result.map(|_| ()), expected.map(|_| ())),
        }
    }
    Ok(())
}
