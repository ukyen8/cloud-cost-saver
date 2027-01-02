use crate::common::{cloud_cost_saver_bin, fixture_path};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_presets_ignore_and_no_fail_exit_codes() {
    let template_path = fixture_path("cfn/basic-lambda.yaml");

    // Default preset is `recommended`: LAMBDA-001 (drop-in) & LAMBDA-002 (advisory) enabled; LAMBDA-003 ($0 tag governance) disabled
    let out_rec = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_rec.status.code(),
        Some(1),
        "Drop-in violations must exit with code 1 without --no-fail"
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
    let out_min = cloud_cost_saver_bin()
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
    let out_strict = cloud_cost_saver_bin()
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
    let out_ignored = cloud_cost_saver_bin()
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
    let out_default = cloud_cost_saver_bin()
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
    let out_strict = cloud_cost_saver_bin()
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
    assert_eq!(
        out_strict.status.code(),
        Some(1),
        "Advisory findings must block CI with exit code 1 when --preset strict is set"
    );
}

#[test]
fn test_graceful_errors_without_panics() {
    let dir = TempDir::new().unwrap();
    let bad_yaml = dir.path().join("broken.yaml");
    fs::write(&bad_yaml, "Resources:\n  Bad: [\nunclosed").unwrap();

    // Invalid YAML returns exit code 2 (parse/I/O error) with no Rust panic
    let out = cloud_cost_saver_bin()
        .args(["scan", "-t", bad_yaml.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at"),
        "Should not panic on invalid YAML: {}",
        stderr
    );
    assert!(stderr.contains("Error:"));

    // Nonexistent path returns exit code 2 with no Rust panic
    let out_missing = cloud_cost_saver_bin()
        .args(["scan", "-t", "/nonexistent/path/template.yaml"])
        .output()
        .unwrap();
    assert_eq!(out_missing.status.code(), Some(2));
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(!stderr_missing.contains("panicked at"));
    assert!(stderr_missing.contains("Error:"));

    // CLI usage / unknown flag error returns exit code 2
    let out_bad_flag = cloud_cost_saver_bin()
        .args(["scan", "--not-a-real-flag"])
        .output()
        .unwrap();
    assert_eq!(out_bad_flag.status.code(), Some(2));

    // --help and --version return exit code 0
    assert_eq!(
        cloud_cost_saver_bin()
            .arg("--help")
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        cloud_cost_saver_bin()
            .arg("--version")
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn test_rules_and_explain_subcommands_text_json_and_exit_codes() {
    // 1. `rules` default text output lists all 41 rules and exits 0
    let rules_text_out = crate::common::cloud_cost_saver_bin()
        .args(["rules"])
        .output()
        .unwrap();
    assert_eq!(rules_text_out.status.code(), Some(0));
    let rules_text = String::from_utf8_lossy(&rules_text_out.stdout);
    assert!(rules_text.contains("41 rules"));
    assert!(rules_text.contains("S3-002"));
    assert!(rules_text.contains("SFN-001"));
    assert!(rules_text.contains("CF-001"));

    // 2. `rules --format json --preset minimal` filters out advisory-only rules
    let rules_json_out = crate::common::cloud_cost_saver_bin()
        .args(["rules", "--preset", "minimal", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(rules_json_out.status.code(), Some(0));
    let catalog: Value = serde_json::from_slice(&rules_json_out.stdout).unwrap();
    assert_eq!(catalog["pricing_region"], "us-east-1");
    let rules_arr = catalog["rules"].as_array().unwrap();
    assert!(rules_arr.iter().any(|r| r["code"] == "S3-002"));
    assert!(!rules_arr.iter().any(|r| r["code"] == "SFN-001"));

    // 3. `explain SFN-001` (case-insensitive) renders pricing math, prod/non-prod behavior, safety checks, YAML diff, and CDK hint
    let explain_text_out = crate::common::cloud_cost_saver_bin()
        .args(["explain", "sfn-001"])
        .output()
        .unwrap();
    assert_eq!(explain_text_out.status.code(), Some(0));
    let explain_text = String::from_utf8_lossy(&explain_text_out.stdout);
    assert!(explain_text.contains("SFN-001:"));
    assert!(explain_text.contains("Pricing Math:"));
    assert!(explain_text.contains("Environment Behavior:"));
    assert!(explain_text.contains("Safety Prechecks:"));
    assert!(explain_text.contains("AWS CDK Hint:"));
    assert!(explain_text.contains("StateMachineType.EXPRESS"));

    // 4. `explain S3-002 --format json` returns structured rule entry
    let explain_json_out = crate::common::cloud_cost_saver_bin()
        .args(["explain", "S3-002", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(explain_json_out.status.code(), Some(0));
    let entry: Value = serde_json::from_slice(&explain_json_out.stdout).unwrap();
    assert_eq!(entry["code"], "S3-002");
    assert_eq!(entry["confidence_tier"], "drop-in");
    assert!(!entry["safety_checks"].as_array().unwrap().is_empty());

    // 5. `explain INVALID-999` exits with code 2
    let explain_bad = crate::common::cloud_cost_saver_bin()
        .args(["explain", "INVALID-999"])
        .output()
        .unwrap();
    assert_eq!(explain_bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&explain_bad.stderr).contains("Unknown rule ID"));
}
