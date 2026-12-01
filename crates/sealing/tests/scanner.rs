//! Evidence for ADR 008: does the mandatory whole-output rescan flag sealed markers?
//! Uses the production built-in catalog over synthetic markers only.
use disk_archive_scanner::{Limits, Scanner};
use disk_archive_sealing::Keyring;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn findings(scanner: &Scanner, input: &[u8]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut rules = Vec::new();
    scanner.scan(input, |finding| {
        rules.push(finding.rule_id().to_owned());
        Ok(())
    })?;
    Ok(rules)
}

#[test]
fn builtin_catalog_does_not_flag_sealed_markers_in_neutral_context() -> TestResult {
    let scanner = Scanner::builtin(Limits::default())?;
    let ring = Keyring::generate()?;
    let mut input = Vec::new();
    for index in 0..256_u32 {
        let plaintext = format!("synthetic-placeholder-{index:08}-value");
        let marker = ring.seal("generic", b"ctx", plaintext.as_bytes())?;
        input.extend_from_slice(
            format!("{{\"id\":{index},\"text\":\"see {marker} here\"}}\n").as_bytes(),
        );
    }
    assert_eq!(findings(&scanner, &input)?, Vec::<String>::new());
    Ok(())
}

/// Records, rather than hides, how keyword context interacts with generic rules.
/// A failure here means the integration must define marker handling in the rescan
/// (see ADR 008 open decisions), not that sealing may skip whole-output scanning.
#[test]
fn builtin_catalog_on_sealed_markers_after_secret_keywords() -> TestResult {
    let scanner = Scanner::builtin(Limits::default())?;
    let ring = Keyring::generate()?;
    let mut input = Vec::new();
    for (index, keyword) in [
        "password",
        "api_key",
        "secret",
        "token",
        "Authorization: Bearer",
    ]
    .iter()
    .enumerate()
    {
        for n in 0..32_u32 {
            let plaintext = format!("synthetic-placeholder-{index}-{n:04}");
            let marker = ring.seal("generic", b"ctx", plaintext.as_bytes())?;
            input.extend_from_slice(format!("{keyword}={marker}\n").as_bytes());
            input.extend_from_slice(format!("{{\"{keyword}\":\"{marker}\"}}\n").as_bytes());
        }
    }
    assert_eq!(findings(&scanner, &input)?, Vec::<String>::new());
    Ok(())
}
