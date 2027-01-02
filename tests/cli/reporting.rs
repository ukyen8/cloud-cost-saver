use crate::common::{cloud_cost_saver_bin, fixture_path};
use serde_json::Value;

#[test]
fn test_json_report_uniform_schema_contract() {
    let sam_path = fixture_path("sam/orders-function.yaml");
    let cdk_path = fixture_path("cdk/Networking-Dev.template.json");

    // 1. SAM / CloudFormation finding (cdk_path must still exist as explicit null)
    let sam_out = cloud_cost_saver_bin()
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
        "source_location",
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
        assert!(finding["source_location"].is_null());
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
    let cdk_out = cloud_cost_saver_bin()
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
    let out_json = cloud_cost_saver_bin()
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
        "RDS-004",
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
    // 65.70 (2 NAT) + 14.60 (VPCE) + 43.80 (Aurora) + 49.64 (RDS-002) + 2.19 (RDS-004 t3->t4g) + 2.85 (DDB) + 14.60 (APIGW cache) + 2.00 (EBS) + 0.40 (Secret) = $195.78/mo
    let fixed_total = report["summary"]["total_fixed_monthly_savings_usd"]
        .as_f64()
        .unwrap();
    assert!(
        (fixed_total - 195.78).abs() < 0.02,
        "Expected ~$195.78/mo fixed savings, got {}",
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
    let out_text = cloud_cost_saver_bin()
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
    assert!(text.contains("~$195.78/mo fixed"));
    assert!(text.contains("[DROP-IN]"));
    assert!(text.contains("[ADVISORY]"));

    // 3. HTML report renders executive cards, remediation diffs, and line numbers
    let out_html = cloud_cost_saver_bin()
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
    assert!(html.contains("$195.78/mo"));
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
    let out_json = cloud_cost_saver_bin()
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
    let out_html = cloud_cost_saver_bin()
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

#[test]
fn test_v080_expanded_finops_rules_end_to_end() {
    let dir = tempfile::TempDir::new().unwrap();
    let template_path = dir.path().join("v080-stack-dev.yaml");
    std::fs::write(
        &template_path,
        r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  # S3-002: KMS bucket without BucketKeyEnabled: true
  KmsDataBucket:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - Id: AbortMpu
            Status: Enabled
            AbortIncompleteMultipartUpload:
              DaysAfterInitiation: 7
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms

  # ECR-001: ECR repository missing LifecyclePolicy
  ServiceRepo:
    Type: AWS::ECR::Repository

  # RDS-003 (gp2 100GB = $3.50/mo + PI 31d + Backup 14d) & RDS-004 (db.m6i.large -> db.m7g.large = $5.11/mo)
  OrdersDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.m6i.large
      AllocatedStorage: 100
      StorageType: gp2
      EnablePerformanceInsights: true
      PerformanceInsightsRetentionPeriod: 31
      BackupRetentionPeriod: 14

  # EFS-001: Missing LifecyclePolicies + non-prod provisioned 20 MiB/s ($120.00/mo)
  SharedEfs:
    Type: AWS::EFS::FileSystem
    Properties:
      ThroughputMode: provisioned
      ProvisionedThroughputInMibps: 20

  # VPC-004: Non-prod VPC FlowLog
  DevFlowLog:
    Type: AWS::EC2::FlowLog
    Properties:
      ResourceId: vpc-dev
      ResourceType: VPC
      TrafficType: ALL

  # SQS-001: Short polling (0s) + KMS 300s data key reuse
  WorkQueue:
    Type: AWS::SQS::Queue
    Properties:
      KmsMasterKeyId: alias/work-key

  # SFN-001: Step Functions defaulting to STANDARD
  OrderStateMachine:
    Type: AWS::StepFunctions::StateMachine
    Properties:
      RoleArn: arn:aws:iam::123456789012:role/sfn
      DefinitionString: '{"StartAt":"FastStep","States":{"FastStep":{"Type":"Pass","End":true}}}'

  # KMS-001: Non-prod dedicated CMK ($1.00/mo)
  DevCmk:
    Type: AWS::KMS::Key

  # LAMBDA-010: EventSourceMapping with BatchSize: 1 and missing FilterCriteria
  QueueMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      EventSourceArn: !GetAtt WorkQueue.Arn
      FunctionName: my-worker
      BatchSize: 1

  # KIN-001: Non-prod 3-shard Kinesis stream (saves 2 * $10.95 = $21.90/mo)
  DevStream:
    Type: AWS::Kinesis::Stream
    Properties:
      ShardCount: 3

  # CF-001: Non-prod CloudFront PriceClass_All + WAFv2 WebACL with 2 rules ($7.00/mo)
  DevCdn:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
  DevWaf:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: REGIONAL
      Rules:
        - Name: CommonRuleSet
        - Name: KnownBadInputs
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
    assert_eq!(out.status.code(), Some(0));

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();

    for expected in [
        "S3-002",
        "ECR-001",
        "RDS-003",
        "RDS-004",
        "EFS-001",
        "VPC-004",
        "SQS-001",
        "SFN-001",
        "KMS-001",
        "LAMBDA-010",
        "KIN-001",
        "CF-001",
    ] {
        assert!(
            codes.contains(&expected),
            "Missing expected v0.8.0 rule {} in {:?}",
            expected,
            codes
        );
    }

    // Fixed savings check: 3.50 (RDS-003) + 5.11 (RDS-004) + 120.00 (EFS-001) + 1.00 (KMS-001) + 21.90 (KIN-001) + 7.00 (CF-001 WAF) = $158.51/mo
    let fixed_usd = report["summary"]["total_fixed_monthly_savings_usd"]
        .as_f64()
        .unwrap();
    assert!(
        (fixed_usd - 158.51).abs() < 0.02,
        "Expected ~$158.51/mo fixed savings, got {}",
        fixed_usd
    );
}
