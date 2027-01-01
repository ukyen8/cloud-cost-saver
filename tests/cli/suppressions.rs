use crate::common::{ccs_bin, fixture_path};
use serde_json::Value;

#[test]
fn test_inline_yaml_suppressions_and_exact_line_numbers() {
    let template_path = fixture_path("cfn/inline-suppressions.yaml");

    let out = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--preset",
            "strict",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "Got unexpected findings: {:?}", findings);
    assert_eq!(findings[0]["code"], "CW-001");
    assert_eq!(findings[0]["resource"], "UnsuppressedLogGroup");
    // Line 38 is `RetentionInDays: 90` inside UnsuppressedLogGroup (1-based)
    assert_eq!(findings[0]["line"], 38);
}

#[test]
fn test_file_level_and_template_metadata_suppressions() {
    let yaml_path = fixture_path("cfn/file-level-suppression.yaml");

    let out = ccs_bin()
        .args([
            "scan",
            "-t",
            yaml_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    // LAMBDA-001 is suppressed across the file; only non-blocking advisory LAMBDA-002 remains (and exit status is 0)
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["code"], "LAMBDA-002");

    // Template-level Metadata.ccs.ignore in JSON
    let json_path = fixture_path("cdk/MetadataIgnoreAll.template.json");
    let out_json = ccs_bin()
        .args([
            "scan",
            "-t",
            json_path.to_str().unwrap(),
            "--preset",
            "strict",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let json_report: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert!(json_report["findings"].as_array().unwrap().is_empty());
}
