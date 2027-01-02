use crate::common::{cloud_cost_saver_bin, copy_fixture};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_zero_config_auto_discovery_cdk_priority_and_sam_fallback() {
    let dir = TempDir::new().unwrap();

    // 1. Empty directory fails gracefully with guidance
    let out_empty = cloud_cost_saver_bin()
        .current_dir(dir.path())
        .args(["scan"])
        .output()
        .unwrap();
    assert!(!out_empty.status.success());
    let stderr = String::from_utf8_lossy(&out_empty.stderr);
    assert!(stderr.contains("checked 'cdk.out/*.template.json'"));

    // 2. Stage template.yaml + samconfig.toml -> `cloud-cost-saver scan` auto-discovers both
    copy_fixture(
        "sam/apigw-stage-cache.yaml",
        &dir.path().join("template.yaml"),
    );
    copy_fixture(
        "sam/samconfig-stage-env.toml",
        &dir.path().join("samconfig.toml"),
    );

    let out_sam = cloud_cost_saver_bin()
        .current_dir(dir.path())
        .args(["scan", "--format", "json", "--no-fail"])
        .output()
        .unwrap();
    assert!(
        out_sam.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_sam.stderr)
    );
    let sam_report: Value = serde_json::from_slice(&out_sam.stdout).unwrap();
    let sam_findings = sam_report["findings"].as_array().unwrap();
    // APIGW-002 triggers ONLY in `dev` (non-prod) and NOT in `prod`
    assert_eq!(sam_findings.len(), 1);
    assert_eq!(sam_findings[0]["code"], "APIGW-002");
    assert_eq!(sam_findings[0]["environment"], "dev");
    assert_eq!(sam_findings[0]["environment_tier"], "non-prod");
    assert_eq!(sam_findings[0]["fixed_monthly_savings_usd"], 14.6);

    // 3. Add cdk.out/*.template.json -> `cloud-cost-saver scan` prioritizes cdk.out over template.yaml
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(&cdk_out).unwrap();
    copy_fixture(
        "cdk/Networking-Dev.template.json",
        &cdk_out.join("Networking-Dev.template.json"),
    );
    copy_fixture(
        "cdk/Networking-Prod.template.json",
        &cdk_out.join("Networking-Prod.template.json"),
    );

    let out_cdk = cloud_cost_saver_bin()
        .current_dir(dir.path())
        .args(["scan", "--format", "json", "--no-fail"])
        .output()
        .unwrap();
    assert!(out_cdk.status.success());
    let cdk_report: Value = serde_json::from_slice(&out_cdk.stdout).unwrap();
    let cdk_findings = cdk_report["findings"].as_array().unwrap();
    // Single NAT Gateway in Networking-Dev is flagged ($32.85/mo); single NAT in Networking-Prod passes
    assert_eq!(cdk_findings.len(), 1);
    assert_eq!(cdk_findings[0]["code"], "VPC-001");
    assert_eq!(cdk_findings[0]["environment"], "dev");
    assert_eq!(cdk_findings[0]["environment_tier"], "non-prod");
    assert_eq!(cdk_findings[0]["fixed_monthly_savings_usd"], 32.85);
}
