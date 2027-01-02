use crate::common::{ccs_bin, fixture_path};
use serde_json::Value;

#[test]
fn test_json_report_uniform_schema_contract() {
    let sam_path = fixture_path("sam/orders-function.yaml");
    let cdk_path = fixture_path("cdk/Networking-Dev.template.json");

    // 1. SAM / CloudFormation finding (cdk_path must still exist as explicit null)
    let sam_out = ccs_bin()
        .args([
            "scan",
            "-t",
            sam_path.to_str().unwrap(),
            "-e",
            "dev",
            "--usage-tier",
            "medium",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(sam_out.status.success());

    let sam_report: Value = serde_json::from_slice(&sam_out.stdout).unwrap();
    assert_eq!(sam_report["schema_version"], "1.0");
    assert_eq!(sam_report["tool_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(sam_report["pricing_region"], "us-east-1");
    assert_eq!(sam_report["pricing_model"], "on-demand-730h");
    assert_eq!(sam_report["pricing_updated_at"], "2027-01");

    let sam_findings = sam_report["findings"].as_array().unwrap();
    assert!(!sam_findings.is_empty());

    let required_keys = [
        "code",
        "title",
        "confidence_tier",
        "environment",
        "environment_tier",
        "resource",
        "resource_id",
        "resource_type",
        "cdk_path",
        "file",
        "line",
        "message",
        "fixed_monthly_savings_usd",
        "estimated_usage_monthly_savings_usd",
        "rate_reduction_percent",
        "unit_rate_delta",
        "pricing_explanation",
        "safety_checks",
        "remediation",
    ];

    for finding in sam_findings {
        let obj = finding.as_object().unwrap();
        for key in required_keys {
            assert!(
                obj.contains_key(key),
                "Missing required JSON key '{}' in finding: {:?}",
                key,
                obj
            );
        }
        assert_eq!(finding["resource_id"], "OrdersFunction");
        assert_eq!(finding["resource_type"], "AWS::Serverless::Function");
        assert!(finding["cdk_path"].is_null());
        assert_eq!(finding["environment"], "dev");
        assert_eq!(finding["environment_tier"], "non-prod");
        assert!(finding["line"].as_u64().unwrap() >= 4);
        assert!(finding["safety_checks"].is_array());
        assert!(finding["remediation"]["summary"].is_string());
        assert!(finding["remediation"]["before_yaml"].is_string());
        assert!(finding["remediation"]["after_yaml"].is_string());
        assert!(finding["remediation"]["cdk_hint"].is_string());
    }

    // 2. Synthesized CDK finding (cdk_path populated alongside resource_id and resource_type)
    let cdk_out = ccs_bin()
        .args([
            "scan",
            "-t",
            cdk_path.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(cdk_out.status.success());

    let cdk_report: Value = serde_json::from_slice(&cdk_out.stdout).unwrap();
    let f = &cdk_report["findings"][0];
    assert_eq!(f["code"], "VPC-001");
    assert_eq!(f["resource_id"], "DevNat1");
    assert_eq!(f["resource_type"], "AWS::EC2::NatGateway");
    assert_eq!(f["cdk_path"], "Networking-Dev/Vpc/PublicSubnet1/NATGateway");
    assert_eq!(f["confidence_tier"], "drop-in");
    assert_eq!(f["fixed_monthly_savings_usd"], 32.85);
}

#[test]
fn test_finops_multi_service_savings_summary_and_reports() {
    let template_path = fixture_path("cfn/finops-multi-service.yaml");

    // 1. JSON report with --usage-tier medium in dev environment
    let out_json = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "-e",
            "dev",
            "--usage-tier",
            "medium",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );

    let report: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();

    for expected_code in [
        "VPC-001",
        "VPC-002",
        "RDS-001",
        "RDS-002",
        "DDB-001",
        "DDB-002",
        "DDB-003",
        "APIGW-001",
        "APIGW-002",
        "S3-001",
        "EBS-001",
        "SEC-001",
    ] {
        assert!(
            codes.contains(&expected_code),
            "Missing expected rule {} in {:?}",
            expected_code,
            codes
        );
    }

    // SuppressedBucket must NOT appear in findings
    assert!(
        !findings.iter().any(|f| f["resource"] == "SuppressedBucket"),
        "SuppressedBucket should be suppressed via # ccs-ignore: S3-001"
    );

    // Total fixed savings:
    // 65.70 (2 NAT) + 14.60 (VPCE) + 43.80 (Aurora) + 49.64 (RDS) + 2.85 (DDB) + 14.60 (APIGW cache) + 2.00 (EBS) + 0.40 (Secret) = $193.59/mo
    let fixed_total = report["summary"]["total_fixed_monthly_savings_usd"]
        .as_f64()
        .unwrap();
    assert!(
        (fixed_total - 193.59).abs() < 0.02,
        "Expected ~$193.59/mo fixed savings, got {}",
        fixed_total
    );
    let est_usage = report["summary"]["total_estimated_usage_monthly_savings_usd"]
        .as_f64()
        .unwrap();
    assert!(
        est_usage > 40.0,
        "Expected usage-tier savings > $40, got {}",
        est_usage
    );

    // Every finding carries remediation & pricing explanation
    for f in findings {
        assert!(!f["pricing_explanation"].as_str().unwrap().is_empty());
        assert!(!f["remediation"]["summary"].as_str().unwrap().is_empty());
        assert!(!f["remediation"]["after_yaml"].as_str().unwrap().is_empty());
    }

    // 2. CLI Text report includes Executive Savings Summary & badges
    let out_text = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "-e",
            "dev",
            "--usage-tier",
            "medium",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out_text.status.success());
    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(text.contains("Executive Savings Summary"));
    assert!(text.contains("region=us-east-1 | model=on-demand-730h | updated=2027-01"));
    assert!(text.contains("~$193.59/mo fixed"));
    assert!(text.contains("[DROP-IN]"));
    assert!(text.contains("[ADVISORY]"));

    // 3. HTML report renders executive cards, remediation diffs, and line numbers
    let out_html = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "-e",
            "dev",
            "--usage-tier",
            "medium",
            "--format",
            "html",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out_html.status.success());
    let html = String::from_utf8_lossy(&out_html.stdout);
    assert!(html.contains("$193.59/mo"));
    assert!(html.contains("Drop-In Win"));
    assert!(html.contains("Architecture Advisory"));
    assert!(html.contains("Actionable Fix:"));
    assert!(html.contains("us-east-1"));
    assert!(html.contains("on-demand-730h"));
    assert!(html.contains("2027-01"));
}

#[test]
fn test_non_serverless_finops_rules_ecs_cache_eip_and_elb() {
    let dir = tempfile::TempDir::new().unwrap();
    let template_path = dir.path().join("platform-dev.yaml");
    std::fs::write(
        &template_path,
        r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  # ECS-001: Fargate X86_64 -> ARM64 (~20% off)
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "1024"
      Memory: "2048"

  # ECS-002: Non-prod Fargate service without FARGATE_SPOT ($50.46/mo)
  ApiService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: FARGATE
      DesiredCount: 2
      TaskDefinition: !Ref ApiTask

  # CACHE-001: Non-prod Multi-AZ ElastiCache ($183.96/mo) + legacy x86 r5 -> Graviton r7g ($18.98/mo)
  DevCache:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: dev-cache
      CacheNodeType: cache.r5.large
      MultiAZEnabled: true
      NumCacheClusters: 2

  # VPC-003: Unattached Elastic IP ($3.65/mo)
  OrphanEip:
    Type: AWS::EC2::EIP
    Properties:
      Domain: vpc

  # RDS-002 (db.r7i.2xlarge = $767.96/mo) + VPC-003 (PubliclyAccessible: true = $3.65/mo)
  DevDatabase:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.r7i.2xlarge
      MultiAZ: true
      PubliclyAccessible: true

  # ELB-001: Classic Load Balancer ($18.25/mo) + 2 non-prod ALBs (2nd redundant = $16.43/mo)
  LegacyClb:
    Type: AWS::ElasticLoadBalancing::LoadBalancer
    Properties:
      AvailabilityZones: [us-east-1a]
  SharedAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
  DuplicateServiceAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
"#,
    )
    .unwrap();

    let out = crate::common::cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "-e",
            "dev",
            "--usage-tier",
            "medium",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();

    for expected in [
        "ECS-001",
        "ECS-002",
        "CACHE-001",
        "VPC-003",
        "RDS-002",
        "ELB-001",
    ] {
        assert!(
            codes.contains(&expected),
            "Expected rule {} in {:?}",
            expected,
            codes
        );
    }

    // Verify RDS-002 expanded db.r7i.2xlarge Single-AZ savings ($767.96/mo)
    let rds_finding = findings
        .iter()
        .find(|f| f["code"] == "RDS-002")
        .expect("Expected RDS-002");
    assert_eq!(rds_finding["fixed_monthly_savings_usd"], 767.96);
}

#[test]
fn test_cfn_event_invoke_config_omission_and_html_report() {
    let template_path = fixture_path("cfn/event-invoke-config.json");

    // JSON output checks omission flagged, 0 retries passes
    let out_json = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let report: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["code"], "LAMBDA-004");
    assert_eq!(
        findings[0]["resource"],
        "AsyncStack/OmittedRetries/Resource"
    );

    // HTML report displays CDK construct path and exact line number
    let out_html = ccs_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--format",
            "html",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(out_html.status.success());
    let html = String::from_utf8_lossy(&out_html.stdout);
    assert!(html.contains("AsyncStack/OmittedRetries/Resource"));
    assert!(html.contains("LAMBDA-004"));
}
