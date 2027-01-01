use crate::common::{ccs_bin, fixture_path};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_presets_ignore_and_no_fail_exit_codes() {
    let template_path = fixture_path("cfn/basic-lambda.yaml");

    // Default preset is `recommended`: LAMBDA-001 (drop-in) & LAMBDA-002 (advisory) enabled; LAMBDA-003 ($0 tag governance) disabled
    let out_rec = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        !out_rec.status.success(),
        "Drop-in violations should fail without --no-fail"
    );
    let rec_report: Value = serde_json::from_slice(&out_rec.stdout).unwrap();
    let mut rec_codes: Vec<&str> = rec_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    rec_codes.sort();
    assert_eq!(rec_codes, vec!["LAMBDA-001", "LAMBDA-002"]);

    // Minimal preset enables Drop-In rules only (LAMBDA-001), omitting advisories (LAMBDA-002) and tag governance (LAMBDA-003)
    let out_min = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--preset",
            "minimal",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out_min.status.success());
    let min_report: Value = serde_json::from_slice(&out_min.stdout).unwrap();
    let min_codes: Vec<&str> = min_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert_eq!(min_codes, vec!["LAMBDA-001"]);

    // Strict preset enables LAMBDA-001, LAMBDA-002, LAMBDA-003
    let out_strict = ccs_bin()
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
    assert!(out_strict.status.success());
    let strict_report: Value = serde_json::from_slice(&out_strict.stdout).unwrap();
    let mut strict_codes: Vec<&str> = strict_report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    strict_codes.sort();
    assert_eq!(strict_codes, vec!["LAMBDA-001", "LAMBDA-002", "LAMBDA-003"]);

    // --ignore LAMBDA-001,LAMBDA-002 --ignore LAMBDA-003 -> 0 findings -> exit 0
    let out_ignored = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--preset",
            "strict",
            "--ignore",
            "LAMBDA-001,LAMBDA-002",
            "--ignore",
            "LAMBDA-003",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(out_ignored.status.success());
    let ignored_report: Value = serde_json::from_slice(&out_ignored.stdout).unwrap();
    assert!(ignored_report["findings"].as_array().unwrap().is_empty());
}

#[test]
fn test_advisory_non_blocking_by_default_and_blocking_in_strict() {
    let template_path = fixture_path("cfn/advisory-only-lambda.yaml");

    // Default `recommended` preset: surfaces LAMBDA-002 as advisory AND exits 0 (non-blocking)
    let out_default = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out_default.status.success(),
        "Advisory-only scan must exit 0 in recommended preset"
    );
    let report: Value = serde_json::from_slice(&out_default.stdout).unwrap();
    assert_eq!(report["summary"]["total_findings"], 1);
    assert_eq!(report["summary"]["drop_in_findings"], 0);
    assert_eq!(report["summary"]["advisory_findings"], 1);
    assert_eq!(report["findings"][0]["code"], "LAMBDA-002");
    assert_eq!(report["findings"][0]["confidence_tier"], "advisory");
    assert_eq!(report["findings"][0]["rate_reduction_percent"], 20.0);

    // `--preset strict`: same advisory finding NOW blocks CI (exits 1)
    let out_strict = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--preset",
            "strict",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        !out_strict.status.success(),
        "Advisory findings must block CI when --preset strict is set"
    );
}

#[test]
fn test_graceful_errors_without_panics() {
    let dir = TempDir::new().unwrap();
    let bad_yaml = dir.path().join("broken.yaml");
    fs::write(&bad_yaml, "Resources:\n  Bad: [\nunclosed").unwrap();

    // Invalid YAML returns clean exit failure with no Rust panic
    let out = ccs_bin()
        .args(["scan", "-t", bad_yaml.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at"),
        "Should not panic on invalid YAML: {}",
        stderr
    );
    assert!(stderr.contains("Error:"));

    // Nonexistent path returns clean exit failure with no Rust panic
    let out_missing = ccs_bin()
        .args(["scan", "-t", "/nonexistent/path/template.yaml"])
        .output()
        .unwrap();
    assert!(!out_missing.status.success());
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(!stderr_missing.contains("panicked at"));
    assert!(stderr_missing.contains("Error:"));
}
