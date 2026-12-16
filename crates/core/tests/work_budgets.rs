//! Derived expansion and literal copy-work limits fail before expensive kernel work.
use disk_archive_core::redaction::{FindingRaw, Limits, PlanBuilder, RedactError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_later_replacement_cannot_split_an_escape() -> TestResult {
    let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
    for raw in ["synthetic-value", "64[RED"] {
        builder
            .push(&FindingRaw {
                label: "fixture",
                raw,
            })
            .map_err(|_| "finding")?;
    }
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(br#"{"v":"\u0064synthetic-value"}"#.as_slice(), &mut output),
        Err(RedactError::EscapeBoundary)
    );
    assert_eq!(output.len(), 0);
    Ok(())
}

#[test]
fn the_first_and_later_passes_share_the_search_budget() -> TestResult {
    let line = br#"{"v":"\u0041 synthetic-value other-value"}"#;
    let raws = ["synthetic-value", "other-value"];
    // The original, including its projected cut table, fits this allowance.
    // The next needle's match against the edited line needs another table.
    let original_work = line.len() * 5;
    let mut builder = PlanBuilder::new(Limits {
        max_escape_search_work: original_work,
        ..Limits::default()
    })
    .map_err(|_| "limits")?;
    for raw in raws {
        builder
            .push(&FindingRaw {
                label: "fixture",
                raw,
            })
            .map_err(|_| "finding")?;
    }
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(line.as_slice(), &mut output),
        Err(RedactError::Budget)
    );
    assert_eq!(output.len(), 0);
    Ok(())
}

#[test]
fn intermediate_probes_spend_work_even_when_there_are_no_escape_atoms() -> TestResult {
    let input = br"synthetic-value and literal % with invalid \q";
    let expected = br"[REDACTED-fixture] and literal % with invalid \q";
    let one_probe = expected.len() * 2;
    for (work, should_block) in [(one_probe, true), (one_probe * 2, false)] {
        let mut builder = PlanBuilder::new(Limits {
            max_escape_search_work: work,
            ..Limits::default()
        })
        .map_err(|_| "limits")?;
        for raw in ["synthetic-value", "absent-one", "absent-two"] {
            builder
                .push(&FindingRaw {
                    label: "fixture",
                    raw,
                })
                .map_err(|_| "finding")?;
        }
        let plan = builder.finish([]).map_err(|_| "plan")?;
        let mut output = Vec::new();
        let result = plan.redact(input.as_slice(), &mut output);
        if should_block {
            assert_eq!(result, Err(RedactError::Budget));
            assert_eq!(output.len(), 0);
        } else {
            assert_eq!(result.map_err(|_| "redact")?.replacements, 1);
            assert!(output.as_slice().eq(expected));
        }
    }
    Ok(())
}

#[test]
fn repeated_aligned_matches_fit_the_default_search_budget() -> TestResult {
    let raw = "f".repeat(40);
    let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
    builder
        .push(&FindingRaw {
            label: "fixture",
            raw: &raw,
        })
        .map_err(|_| "finding")?;
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let body = format!("{}{}", format!("{raw}.").repeat(12), "x".repeat(199_500));
    let line = format!(r#"{{"v":"\u0041{body}"}}"#);
    let mut output = Vec::new();
    let report = plan
        .redact(line.as_bytes(), &mut output)
        .map_err(|_| "redact")?;
    assert_eq!(report.replacements, 12);
    assert_eq!(output, line.replace(&raw, "[REDACTED-fixture]").as_bytes());
    Ok(())
}

#[test]
fn long_absent_needles_on_escaped_lines_fit_the_default_search_budget() -> TestResult {
    let line = format!(r#"{{"v":"\u0041{}"}}"#, "x".repeat(1_048_000));
    let default_work = Limits::default().max_escape_search_work;
    for work in [default_work, 1] {
        let mut builder = PlanBuilder::new(Limits {
            max_literal_copy_bytes: line.len() * 7,
            max_escape_search_work: work,
            ..Limits::default()
        })
        .map_err(|_| "limits")?;
        for raw in ["f".repeat(40), "g".repeat(40)] {
            builder
                .push(&FindingRaw {
                    label: "fixture",
                    raw: &raw,
                })
                .map_err(|_| "finding")?;
        }
        let plan = builder.finish([]).map_err(|_| "plan")?;
        let mut output = Vec::new();
        let result = plan.redact(line.as_bytes(), &mut output);
        if work == default_work {
            assert_eq!(result.map_err(|_| "redact")?.replacements, 0);
            assert_eq!(output, line.as_bytes());
        } else {
            assert_eq!(result, Err(RedactError::Budget));
            assert_eq!(output.len(), 0);
        }
    }
    Ok(())
}

#[test]
fn within_raw_budget_twenty_thousand_line_finding_is_rejected_before_construction() -> TestResult {
    let raw = (0..20_000)
        .map(|n| format!("{n:012}"))
        .collect::<Vec<_>>()
        .join("\n");
    let limits = Limits::default();
    assert_eq!(raw.len(), 259_999);
    assert!(raw.len() < limits.max_finding_bytes);
    let mut builder = PlanBuilder::new(limits).map_err(|_| "limits")?;
    assert_eq!(
        builder.push(&FindingRaw {
            label: "Synthetic",
            raw: &raw
        }),
        Err(RedactError::Budget)
    );
    // Ignoring the callback failure cannot allow the expensive finish/replace path.
    assert_eq!(builder.finish([]).err(), Some(RedactError::Budget));
    Ok(())
}

#[test]
fn full_escaped_multiline_and_duplicate_candidates_all_consume_budget() -> TestResult {
    for raw in ["abcdef", "abé😀cd", "abc\"def\\ghi"] {
        let limits = Limits {
            max_derived_needles: 3,
            ..Limits::default()
        };
        let mut builder = PlanBuilder::new(limits).map_err(|_| "limits")?;
        builder
            .push(&FindingRaw {
                label: "Synthetic",
                raw,
            })
            .map_err(|_| "push")?;
        // Duplicates cannot evade work accounting even if the kernel deduplicates.
        assert_eq!(
            builder.push(&FindingRaw {
                label: "Synthetic",
                raw
            }),
            Err(RedactError::Budget)
        );
        assert_eq!(builder.finish([]).err(), Some(RedactError::Budget));
    }
    for delimiter in [
        '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ] {
        let raw = format!("abcdefghijkl{delimiter}mnopqrstuvwx");
        let mut builder = PlanBuilder::new(Limits {
            max_derived_needles: 3,
            ..Limits::default()
        })
        .map_err(|_| "limits")?;
        assert_eq!(
            builder.push(&FindingRaw {
                label: "Synthetic",
                raw: &raw
            }),
            Err(RedactError::Budget)
        );
    }
    // Ignored short raw values generate no kernel needles.
    let mut builder = PlanBuilder::new(Limits {
        max_derived_needles: 1,
        ..Limits::default()
    })
    .map_err(|_| "limits")?;
    builder
        .push(&FindingRaw {
            label: "Synthetic",
            raw: "short",
        })
        .map_err(|_| "push")?;
    assert!(builder.finish([]).is_ok());
    for limits in [
        Limits {
            max_derived_needles: 0,
            ..Limits::default()
        },
        Limits {
            max_literal_copy_bytes: 0,
            ..Limits::default()
        },
        Limits {
            max_escape_search_work: 0,
            ..Limits::default()
        },
    ] {
        assert_eq!(PlanBuilder::new(limits).err(), Some(RedactError::Invalid));
    }
    Ok(())
}

#[test]
fn reduced_literal_buffer_cap_bounds_copy_traffic_before_amplification() -> TestResult {
    for copy_budget in [59, 60] {
        // Three conservative candidates -> initial copy plus <=3 rebuilds.
        // 60/4=15 permits the marker, while 59/4=14 must block before append.
        let mut builder = PlanBuilder::new(Limits {
            max_literal_copy_bytes: copy_budget,
            ..Limits::default()
        })
        .map_err(|_| "limits")?;
        builder
            .push(&FindingRaw {
                label: "Test",
                raw: "abcdef",
            })
            .map_err(|_| "push")?;
        let plan = builder.finish([]).map_err(|_| "plan")?;
        let mut output = Vec::new();
        let result = plan.redact(b"abcdef".as_slice(), &mut output);
        if copy_budget == 60 {
            assert!(result.is_ok());
            assert_eq!(output, b"[REDACTED-Test]");
        } else {
            assert_eq!(result, Err(RedactError::Budget));
            assert_eq!(output, [] as [u8; 0]);
        }
        // No occurrence is needed for the old kernel to rebuild a whole line.
        assert_eq!(
            plan.redact(b"unchanged-sixteen".as_slice(), std::io::sink()),
            Err(RedactError::Budget)
        );
    }
    Ok(())
}

#[test]
fn a_literal_edit_cannot_split_a_nested_escape() -> TestResult {
    let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
    builder
        .push(&FindingRaw {
            label: "fixture",
            raw: "u0064emo_%31%32",
        })
        .map_err(|_| "finding")?;
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let input = br#"{"outer":"{\"value\":\"\\u0064emo_%31%32\"}"}"#;
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(input.as_slice(), &mut output),
        Err(RedactError::EscapeBoundary)
    );
    assert_eq!(output.len(), 0);
    Ok(())
}

#[test]
fn invalid_escape_introducers_do_not_spend_the_alignment_budget() -> TestResult {
    let mut builder = PlanBuilder::new(Limits {
        max_escape_search_work: 1,
        ..Limits::default()
    })
    .map_err(|_| "limits")?;
    builder
        .push(&FindingRaw {
            label: "fixture",
            raw: "synthetic-value",
        })
        .map_err(|_| "finding")?;
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let input = br"literal percent % and invalid backslash \q";
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(input.as_slice(), &mut output)
            .map_err(|_| "redact")?
            .replacements,
        0
    );
    assert!(output.as_slice().eq(input));
    Ok(())
}

#[test]
fn absent_needles_only_charge_bytes_compared() -> TestResult {
    let mut builder = PlanBuilder::new(Limits::default()).map_err(|_| "limits")?;
    for letter in ['f', 'g', 'h', 'i'] {
        let raw = letter.to_string().repeat(40);
        builder
            .push(&FindingRaw {
                label: "fixture",
                raw: &raw,
            })
            .map_err(|_| "finding")?;
    }
    let plan = builder.finish([]).map_err(|_| "plan")?;
    let line = format!(r#"{{"v":"\u0041{}"}}"#, "x".repeat(1_048_000));
    let mut output = Vec::new();
    assert_eq!(
        plan.redact(line.as_bytes(), &mut output)
            .map_err(|_| "redact")?
            .replacements,
        0
    );
    assert!(output.as_slice().eq(line.as_bytes()));
    Ok(())
}
