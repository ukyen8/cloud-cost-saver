use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn ccs_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ccs"))
}

#[test]
fn test_zero_config_auto_discovery_cdk_priority_and_sam_fallback() {
    let dir = TempDir::new().unwrap();

    // 1. Empty directory fails gracefully with guidance
    let out_empty = ccs_bin()
        .current_dir(dir.path())
        .args(["scan"])
        .output()
        .unwrap();
    assert!(!out_empty.status.success());
    let stderr = String::from_utf8_lossy(&out_empty.stderr);
    assert!(stderr.contains("checked 'cdk.out/*.template.json'"));

    // 2. Write template.yaml + samconfig.toml -> `ccs scan` (2 words!) auto-discovers both
    let sam_template = r#"AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Stage:
    Type: String
    Default: prod
Resources:
  CacheStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: !Ref Stage
      RestApiId: api-1
      CacheClusterEnabled: true
      CacheClusterSize: "0.5"
"#;
    fs::write(dir.path().join("template.yaml"), sam_template).unwrap();
    let samconfig = r#"version = 0.1
[dev.deploy.parameters]
parameter_overrides = "Stage=dev"

[prod.deploy.parameters]
parameter_overrides = "Stage=prod"
"#;
    fs::write(dir.path().join("samconfig.toml"), samconfig).unwrap();

    let out_sam = ccs_bin()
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

    // 3. Add cdk.out/*.template.json -> `ccs scan` prioritizes cdk.out over template.yaml
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(&cdk_out).unwrap();
    let dev_cdk = r#"{
  "Resources": {
    "DevNat1": {
      "Type": "AWS::EC2::NatGateway",
      "Metadata": { "aws:cdk:path": "Networking-Dev/Vpc/PublicSubnet1/NATGateway" },
      "Properties": { "SubnetId": "sub-1" }
    }
  }
}"#;
    let prod_cdk = r#"{
  "Resources": {
    "ProdNat1": {
      "Type": "AWS::EC2::NatGateway",
      "Metadata": { "aws:cdk:path": "Networking-Prod/Vpc/PublicSubnet1/NATGateway" },
      "Properties": { "SubnetId": "sub-1" }
    }
  }
}"#;
    fs::write(cdk_out.join("Networking-Dev.template.json"), dev_cdk).unwrap();
    fs::write(cdk_out.join("Networking-Prod.template.json"), prod_cdk).unwrap();

    let out_cdk = ccs_bin()
        .current_dir(dir.path())
        .args(["scan", "--format", "json", "--no-fail"])
        .output()
        .unwrap();
    assert!(out_cdk.status.success());
    let cdk_report: Value = serde_json::from_slice(&out_cdk.stdout).unwrap();
    let cdk_findings = cdk_report["findings"].as_array().unwrap();
    // Single NAT Gateway in Networking-Dev is flagged ($32.85/mo); single NAT in Networking-Prod passes!
    assert_eq!(cdk_findings.len(), 1);
    assert_eq!(cdk_findings[0]["code"], "VPC-001");
    assert_eq!(cdk_findings[0]["environment"], "dev");
    assert_eq!(cdk_findings[0]["environment_tier"], "non-prod");
    assert_eq!(cdk_findings[0]["fixed_monthly_savings_usd"], 32.85);
}

#[test]
fn test_advisory_non_blocking_by_default_and_blocking_in_strict() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");
    // Function has explicit retained INFREQUENT_ACCESS log group -> ONLY advisory LAMBDA-002 (arm64) fires
    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  FnLogs:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /aws/lambda/advisory-only-fn
      RetentionInDays: 14
      LogGroupClass: INFREQUENT_ACCESS
  AdvisoryFn:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: advisory-only-fn
      Handler: index.handler
      Architectures: [x86_64]
      Tags:
        - Key: CostCenter
          Value: core
"#;
    fs::write(&template_path, template).unwrap();

    // Default `recommended` preset: surfaces LAMBDA-002 as advisory AND exits 0 (non-blocking)!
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
fn test_all_v050_finops_rules_savings_summary_and_reports() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");

    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  # VPC-001: 2 NAT Gateways in non-prod = 2 * $32.85 = $65.70/mo
  NatA:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-a
  NatB:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-b

  # VPC-002: Interface endpoint across 2 subnets in non-prod = $14.60/mo
  SqsVpce:
    Type: AWS::EC2::VPCEndpoint
    Properties:
      VpcEndpointType: Interface
      ServiceName: com.amazonaws.us-east-1.sqs
      SubnetIds: [sub-a, sub-b]

  # RDS-001: Aurora Serverless v2 MinCapacity 0.5 in non-prod = $43.80/mo
  DevAurora:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
      ServerlessV2ScalingConfiguration:
        MinCapacity: 0.5
        MaxCapacity: 4

  # RDS-002: Multi-AZ db.t3.medium in non-prod = $49.64/mo
  DevPostgres:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t3.medium
      MultiAZ: true

  # DDB-001 (5/5 provisioned = $2.85/mo) + DDB-002 (GSI ALL) + DDB-003 (PITR in non-prod)
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      ProvisionedThroughput:
        ReadCapacityUnits: 5
        WriteCapacityUnits: 5
      PointInTimeRecoverySpecification:
        PointInTimeRecoveryEnabled: true
      GlobalSecondaryIndexes:
        - IndexName: ByStatus
          Projection:
            ProjectionType: ALL

  # APIGW-001: REST API without REST-only features (~71.4% cheaper HTTP API)
  PublicRestApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: orders-rest

  # APIGW-002: Non-prod API stage cache cluster (0.5 GB = $14.60/mo)
  DevApiStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: dev
      RestApiId: external-cached-api
      CacheClusterEnabled: true
      CacheClusterSize: "0.5"

  # S3-001: Versioned bucket missing NoncurrentVersionExpiration & AbortIncompleteMultipartUpload
  ArtifactsBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled

  # Suppressed S3-001 bucket verifying alphanumeric rule prefix parsing
  # ccs-ignore: S3-001 -- managed by external replication policy
  SuppressedBucket:
    Type: AWS::S3::Bucket

  # EBS-001: 100 GB gp2 volume = $2.00/mo
  LegacyVolume:
    Type: AWS::EC2::Volume
    Properties:
      AvailabilityZone: us-east-1a
      Size: 100
      VolumeType: gp2

  # SEC-001: Static non-rotating secret = $0.40/mo
  ApiSecret:
    Type: AWS::SecretsManager::Secret
    Properties:
      Name: /dev/third-party-token
"#;
    fs::write(&template_path, template).unwrap();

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
}
