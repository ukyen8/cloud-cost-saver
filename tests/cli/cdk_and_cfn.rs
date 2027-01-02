use crate::common::{cloud_cost_saver_bin, copy_fixture, fixture_path};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_cdk_out_multi_stack_scan_and_cdk_paths() {
    let dir = TempDir::new().unwrap();
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(cdk_out.join("asset.123456")).unwrap();

    // Non-template CDK artifacts that must be ignored during `cdk.out` discovery
    fs::write(cdk_out.join("manifest.json"), r#"{"version":"36.0.0"}"#).unwrap();
    fs::write(cdk_out.join("tree.json"), r#"{"tree":{"id":"App"}}"#).unwrap();
    copy_fixture(
        "cfn/basic-lambda.yaml",
        &cdk_out.join("asset.123456/template.yaml"),
    );

    copy_fixture(
        "cdk/ApiStack.template.json",
        &cdk_out.join("ApiStack.template.json"),
    );
    copy_fixture(
        "cdk/WorkerStack.template.json",
        &cdk_out.join("WorkerStack.template.json"),
    );

    let output = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            cdk_out.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "--no-fail should exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    // In `recommended`, both Drop-In (LAMBDA-001, CW-002) and Advisory (LAMBDA-002, CW-003) are surfaced
    assert_eq!(
        findings.len(),
        4,
        "Expected 4 findings (2 drop-in + 2 advisory), got: {:?}",
        findings
    );
    assert_eq!(report["summary"]["drop_in_findings"], 2);
    assert_eq!(report["summary"]["advisory_findings"], 2);

    // Finding 1: ApiStack/OrdersHandler/Resource -> LAMBDA-001 on exact 1-based line 3
    let f1 = findings
        .iter()
        .find(|f| f["code"] == "LAMBDA-001")
        .expect("Expected LAMBDA-001");
    assert_eq!(f1["resource"], "ApiStack/OrdersHandler/Resource");
    assert_eq!(f1["cdk_path"], "ApiStack/OrdersHandler/Resource");
    assert_eq!(f1["environment"], "default");
    assert_eq!(f1["line"], 3);
    assert!(f1["file"]
        .as_str()
        .unwrap()
        .ends_with("ApiStack.template.json"));

    // Finding 2: WorkerStack/WorkerLogs/Resource -> CW-002
    let f2 = findings
        .iter()
        .find(|f| f["code"] == "CW-002")
        .expect("Expected CW-002");
    assert_eq!(f2["resource"], "WorkerStack/WorkerLogs/Resource");
    assert_eq!(f2["cdk_path"], "WorkerStack/WorkerLogs/Resource");
    assert_eq!(f2["environment"], "default");
    assert!(f2["file"]
        .as_str()
        .unwrap()
        .ends_with("WorkerStack.template.json"));
}

#[test]
fn test_lambda_001_explicit_log_group_and_lambda_003_tag_formats() {
    let template_path = fixture_path("cfn/lambda-log-groups-and-tags.yaml");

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
    assert_eq!(
        findings.len(),
        2,
        "Expected 2 findings, got: {:?}",
        findings
    );
    for f in findings {
        assert_eq!(f["resource"], "UntaggedLambdaMissingLogGroup");
    }
    let mut codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    codes.sort();
    assert_eq!(codes, vec!["LAMBDA-001", "LAMBDA-003"]);
}

#[test]
fn test_lambda_004_007_and_generalized_intrinsics_with_samconfig() {
    let template_path = fixture_path("sam/multi-env-intrinsics.yaml");
    let samconfig_path = fixture_path("sam/samconfig-dev-prod.toml");

    let out = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            template_path.to_str().unwrap(),
            "--samconfig",
            samconfig_path.to_str().unwrap(),
            "--preset",
            "strict",
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();

    let dev_codes: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f["environment"] == "dev")
        .map(|f| (f["resource"].as_str().unwrap(), f["code"].as_str().unwrap()))
        .collect();
    assert!(dev_codes.contains(&("AppFunction", "LAMBDA-002")));
    assert!(dev_codes.contains(&("AppFunction", "LAMBDA-004")));
    assert!(dev_codes.contains(&("AppFunction", "LAMBDA-005")));
    assert!(dev_codes.contains(&("AppFunction", "LAMBDA-006")));
    assert!(
        !dev_codes.contains(&("AppFunction", "LAMBDA-007")),
        "0.05 <= 0.1 must NOT trigger LAMBDA-007"
    );
    assert!(dev_codes.contains(&("AsyncOmittedRetryFn", "LAMBDA-004")));
    assert!(!dev_codes.contains(&("AppLogGroup", "CW-001")));

    let prod_codes: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f["environment"] == "prod")
        .map(|f| (f["resource"].as_str().unwrap(), f["code"].as_str().unwrap()))
        .collect();
    assert!(prod_codes.contains(&("AppLogGroup", "CW-001")));
    assert!(prod_codes.contains(&("AppFunction", "LAMBDA-007")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-002")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-004")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-005")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-006")));
    assert!(prod_codes.contains(&("AsyncOmittedRetryFn", "LAMBDA-004")));
}

#[test]
fn test_real_world_cfn_rules_tags_language_extensions_rain_and_dir_resilience() {
    let valid_fixture = fixture_path("cfn/language-extensions-and-rain.yaml");

    // 1. Single-file scan succeeds cleanly without serde flatten tagged-enum crash
    let single_out = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            valid_fixture.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(
        single_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&single_out.stderr)
    );
    let report: Value = serde_json::from_slice(&single_out.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["code"], "S3-001");
    assert_eq!(report["findings"][0]["resource_id"], "RealVersionedBucket");

    // 2. Multi-template directory scan ignores Cookiecutter template dirs and skips malformed YAML with a warning
    let dir = TempDir::new().unwrap();
    copy_fixture(
        "cfn/language-extensions-and-rain.yaml",
        &dir.path().join("sap_privatelink.yaml"),
    );

    let cookiecutter_dir = dir.path().join("{{cookiecutter.project_name}}");
    fs::create_dir_all(&cookiecutter_dir).unwrap();
    fs::write(
        cookiecutter_dir.join("template.yaml"),
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  {{cookiecutter.fn}}:\n    Type: AWS::Lambda::Function\n",
    )
    .unwrap();

    fs::write(
        dir.path().join("broken_sample.yaml"),
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  TypoKey:curc\n    Type: AWS::S3::Bucket\n",
    )
    .unwrap();

    let dir_out = cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(
        dir_out.status.success(),
        "Multi-template directory scan should skip 1 broken file with warning: {}",
        String::from_utf8_lossy(&dir_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&dir_out.stderr);
    assert!(stderr.contains("Warning: Skipping malformed template"));
    assert!(!stderr.contains("cookiecutter"));
    let dir_report: Value = serde_json::from_slice(&dir_out.stdout).unwrap();
    assert_eq!(dir_report["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn test_cdk_multistack_imported_vpc_eliminates_lambda_008_false_positives() {
    let dir = TempDir::new().unwrap();
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(&cdk_out).unwrap();

    // Stack 1: NetworkStack defines VPC + S3 Gateway Endpoint
    fs::write(
        cdk_out.join("NetworkStack.template.json"),
        r#"{
  "Resources": {
    "Vpc8378EB38": {
      "Type": "AWS::EC2::VPC",
      "Metadata": { "aws:cdk:path": "NetworkStack/Vpc/Resource" },
      "Properties": { "CidrBlock": "10.0.0.0/16" }
    },
    "VpcS3Endpoint4A36": {
      "Type": "AWS::EC2::VPCEndpoint",
      "Metadata": { "aws:cdk:path": "NetworkStack/Vpc/S3Endpoint/Resource" },
      "Properties": {
        "VpcId": { "Ref": "Vpc8378EB38" },
        "VpcEndpointType": "Gateway",
        "ServiceName": "com.amazonaws.us-east-1.s3"
      }
    }
  }
}"#,
    )
    .unwrap();

    // Stack 2: AppStack imports VPC subnets via Fn::ImportValue and attaches a compliant arm64 Lambda with LogGroup
    fs::write(
        cdk_out.join("AppStack.template.json"),
        r#"{
  "Resources": {
    "OrdersLogs1234": {
      "Type": "AWS::Logs::LogGroup",
      "Metadata": { "aws:cdk:path": "AppStack/OrdersLogs/Resource" },
      "Properties": {
        "LogGroupName": "/aws/lambda/orders-fn",
        "LogGroupClass": "INFREQUENT_ACCESS",
        "RetentionInDays": 14
      }
    },
    "OrdersFn5678": {
      "Type": "AWS::Lambda::Function",
      "Metadata": { "aws:cdk:path": "AppStack/OrdersFn/Resource" },
      "Properties": {
        "FunctionName": "orders-fn",
        "Architectures": ["arm64"],
        "VpcConfig": {
          "SubnetIds": [{ "Fn::ImportValue": "NetworkStack:ExportsOutputRefSubnet1" }],
          "SecurityGroupIds": [{ "Fn::ImportValue": "NetworkStack:ExportsOutputFnGetAttSg" }]
        }
      }
    }
  }
}"#,
    )
    .unwrap();

    // 1. Multi-stack cdk.out scan -> 0 LAMBDA-008 false positives
    let multi_out = crate::common::cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            cdk_out.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(multi_out.status.success());
    let multi_report: Value = serde_json::from_slice(&multi_out.stdout).unwrap();
    assert_eq!(multi_report["findings"].as_array().unwrap().len(), 0);

    // 2. Standalone scan of AppStack.template.json alone (e.g. Vpc.fromLookup in external repo) -> 0 LAMBDA-008 false positives
    let single_app_out = crate::common::cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            cdk_out.join("AppStack.template.json").to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert!(single_app_out.status.success());
    let single_app_report: Value = serde_json::from_slice(&single_app_out.stdout).unwrap();
    assert_eq!(single_app_report["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn test_cdk_authoring_source_location_resolved_across_json_text_and_html() {
    let dir = TempDir::new().unwrap();
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(&cdk_out).unwrap();

    let ts_stack = dir.path().join("lib/storage-stack.ts");
    let py_stack = dir.path().join("infra/queue_stack.py");

    fs::write(
        cdk_out.join("tree.json"),
        format!(
            r#"{{
  "version": "tree-0.1",
  "tree": {{
    "id": "App",
    "path": "",
    "children": {{
      "StorageStack": {{
        "id": "StorageStack",
        "path": "StorageStack",
        "children": {{
          "DataBucket": {{
            "id": "DataBucket",
            "path": "StorageStack/DataBucket",
            "attributes": {{
              "aws:cdk:metadata": [
                {{
                  "type": "aws:cdk:construct",
                  "trace": [
                    "new Bucket (/repo/node_modules/aws-cdk-lib/aws-s3/lib/bucket.js:810:12)",
                    "new StorageStack ({}:19:20)"
                  ]
                }}
              ]
            }}
          }}
        }}
      }}
    }}
  }}
}}"#,
            ts_stack.display()
        ),
    )
    .unwrap();

    fs::write(
        cdk_out.join("manifest.json"),
        format!(
            r#"{{
  "version": "36.0.0",
  "artifacts": {{
    "StorageStack": {{
      "type": "aws:cloudformation:stack",
      "metadata": {{
        "/StorageStack/JobsQueue/Resource": [
          {{
            "type": "aws:cdk:logicalId",
            "data": "JobsQueue1234",
            "trace": [
              "File \"/venv/site-packages/aws_cdk/aws_sqs/__init__.py\", line 90, in __init__",
              "File \"{}\", line 33, in __init__"
            ]
          }}
        ]
      }}
    }}
  }}
}}"#,
            py_stack.display()
        ),
    )
    .unwrap();

    fs::write(
        cdk_out.join("StorageStack.template.json"),
        r#"{
  "Resources": {
    "DataBucketABCD": {
      "Type": "AWS::S3::Bucket",
      "Metadata": { "aws:cdk:path": "StorageStack/DataBucket/Resource" },
      "Properties": {
        "LifecycleConfiguration": {
          "Rules": [{ "Id": "Abort", "Status": "Enabled", "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 7 } }]
        },
        "BucketEncryption": {
          "ServerSideEncryptionConfiguration": [
            { "ServerSideEncryptionByDefault": { "SSEAlgorithm": "aws:kms" } }
          ]
        }
      }
    },
    "JobsQueue1234": {
      "Type": "AWS::SQS::Queue",
      "Metadata": { "aws:cdk:path": "StorageStack/JobsQueue/Resource" }
    }
  }
}"#,
    )
    .unwrap();

    // 1. JSON includes resolved authoring `source_location` for both TypeScript and Python constructs
    let json_out = crate::common::cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            cdk_out.to_str().unwrap(),
            "--format",
            "json",
            "--no-fail",
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let s3_f = findings.iter().find(|f| f["code"] == "S3-002").unwrap();
    assert_eq!(s3_f["source_location"], "lib/storage-stack.ts:19");
    let sqs_f = findings.iter().find(|f| f["code"] == "SQS-001").unwrap();
    assert_eq!(sqs_f["source_location"], "infra/queue_stack.py:33");

    // 2. Text & HTML include authoring source location
    let text_out = crate::common::cloud_cost_saver_bin()
        .args(["scan", "-t", cdk_out.to_str().unwrap(), "--no-fail"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("Source:   lib/storage-stack.ts:19"));
    assert!(text.contains("Source:   infra/queue_stack.py:33"));

    let html_out = crate::common::cloud_cost_saver_bin()
        .args([
            "scan",
            "-t",
            cdk_out.to_str().unwrap(),
            "--format",
            "html",
            "--no-fail",
        ])
        .output()
        .unwrap();
    let html = String::from_utf8_lossy(&html_out.stdout);
    assert!(html.contains("lib/storage-stack.ts:19"));
    assert!(html.contains("infra/queue_stack.py:33"));
}
