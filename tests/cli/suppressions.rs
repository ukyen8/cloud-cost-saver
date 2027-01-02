use crate::common::{cloud_cost_saver_bin, fixture_path};
use serde_json::Value;

#[test]
fn test_inline_yaml_suppressions_and_exact_line_numbers() {
    let template_path = fixture_path("cfn/inline-suppressions.yaml");

    let out = cloud_cost_saver_bin()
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

    let out = cloud_cost_saver_bin()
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
    let out_json = cloud_cost_saver_bin()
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

#[test]
fn test_stale_and_unknown_ccs_ignore_warnings_preserve_clean_json_and_multienv() {
    let dir = tempfile::TempDir::new().unwrap();
    let stale_yaml = dir.path().join("stale.yaml");
    std::fs::write(
        &stale_yaml,
        r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  # ccs-ignore: LAMBDA-002, S3-999 -- already migrated to arm64 + typo rule
  CleanArmFn:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: clean-fn
      Handler: index.handler
      Architectures: [arm64]
  CleanFnLogs:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /aws/lambda/clean-fn
      RetentionInDays: 14
      LogGroupClass: INFREQUENT_ACCESS
"#,
    )
    .unwrap();

    // 1. Clean template with 2 unused/unknown directives exits 0, emits pure JSON on stdout, and warns on stderr
    let out = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            stale_yaml.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Warning: Unused suppression directive 'LAMBDA-002'"));
    assert!(stderr.contains("Warning: Unused suppression directive 'S3-999'"));

    let report: Value = serde_json::from_slice(&out.stdout).expect("stdout must remain valid JSON");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    let unused = report["unused_suppressions"].as_array().unwrap();
    assert_eq!(unused.len(), 2);
    assert_eq!(unused[0]["code"], "LAMBDA-002");
    assert_eq!(unused[0]["line"], 3);
    assert_eq!(unused[1]["code"], "S3-999");
    assert_eq!(unused[1]["reason"], "unknown rule ID");

    // 2. Under `--preset minimal` where LAMBDA-002 is disabled, do NOT nag about LAMBDA-002 (only unknown S3-999)
    let out_min = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            stale_yaml.to_str().unwrap(),
            "--preset",
            "minimal",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_min.status.code(), Some(0));
    let min_report: Value = serde_json::from_slice(&out_min.stdout).unwrap();
    let min_unused = min_report["unused_suppressions"].as_array().unwrap();
    assert_eq!(min_unused.len(), 1);
    assert_eq!(min_unused[0]["code"], "S3-999");
}

#[test]
fn test_canonical_cloud_cost_saver_ignore_prefixes_and_metadata_key() {
    let dir = tempfile::TempDir::new().unwrap();
    let yaml_path = dir.path().join("template.yaml");
    std::fs::write(
        &yaml_path,
        r#"# cloud-cost-saver-ignore-file: CW-003
Resources:
  # cloud-cost-saver-ignore: CW-002 -- retention managed elsewhere
  NoRetention:
    Type: AWS::Logs::LogGroup
  Tagged:
    Type: AWS::Logs::LogGroup
    Metadata:
      cloud-cost-saver:
        ignore: [CW-002]
"#,
    )
    .unwrap();

    let out = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            yaml_path.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
}
