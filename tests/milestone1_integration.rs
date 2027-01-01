use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn ccs_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ccs"))
}

#[test]
fn test_cdk_out_multi_stack_scan_and_cdk_paths() {
    let dir = TempDir::new().unwrap();
    let cdk_out = dir.path().join("cdk.out");
    fs::create_dir_all(cdk_out.join("asset.123456")).unwrap();

    // Non-template CDK artifacts that must be ignored
    fs::write(cdk_out.join("manifest.json"), r#"{"version":"36.0.0"}"#).unwrap();
    fs::write(cdk_out.join("tree.json"), r#"{"tree":{"id":"App"}}"#).unwrap();
    fs::write(
        cdk_out.join("asset.123456/template.yaml"),
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  IgnoredAssetFn:\n    Type: AWS::Lambda::Function\n    Properties:\n      Handler: index.handler\n",
    )
    .unwrap();

    // Stack 1: Lambda without LogGroup + Lambda with CDK Custom::LogRetention + CDK metadata suppression
    let api_stack = r#"{
  "Resources": {
    "OrdersHandlerA1B2C3D4": {
      "Type": "AWS::Lambda::Function",
      "Metadata": {
        "aws:cdk:path": "ApiStack/OrdersHandler/Resource"
      },
      "Properties": {
        "Handler": "index.handler",
        "Runtime": "nodejs20.x",
        "Code": { "S3Bucket": "b", "S3Key": "k" },
        "Role": "arn:aws:iam::123456789012:role/r"
      }
    },
    "SuppressedHandlerE5F6": {
      "Type": "AWS::Lambda::Function",
      "Metadata": {
        "aws:cdk:path": "ApiStack/SuppressedHandler/Resource",
        "ccs": {
          "ignore": [
            { "id": "LAMBDA-001", "reason": "Uses external log forwarder" },
            "LAMBDA-002"
          ]
        }
      },
      "Properties": {
        "Handler": "index.handler",
        "Runtime": "nodejs20.x",
        "Code": { "S3Bucket": "b", "S3Key": "k" },
        "Role": "arn:aws:iam::123456789012:role/r"
      }
    },
    "RetainedHandler1111": {
      "Type": "AWS::Lambda::Function",
      "Metadata": {
        "aws:cdk:path": "ApiStack/RetainedHandler/Resource"
      },
      "Properties": {
        "Handler": "index.handler",
        "Runtime": "nodejs20.x",
        "Architectures": ["arm64"],
        "Code": { "S3Bucket": "b", "S3Key": "k" },
        "Role": "arn:aws:iam::123456789012:role/r"
      }
    },
    "RetainedHandlerLogRetention2222": {
      "Type": "Custom::LogRetention",
      "Properties": {
        "LogGroupName": {
          "Fn::Join": ["", ["/aws/lambda/", { "Ref": "RetainedHandler1111" }]]
        },
        "RetentionInDays": 14
      }
    }
  },
  "Outputs": {
    "OrdersArn": {
      "Value": { "Fn::GetAtt": ["OrdersHandlerA1B2C3D4", "Arn"] },
      "Export": { "Name": { "Fn::Sub": "${AWS::StackName}-OrdersArn" } }
    }
  }
}"#;
    fs::write(cdk_out.join("ApiStack.template.json"), api_stack).unwrap();

    // Stack 2: VPC Lambda WITH CDK Fn::Join S3 Gateway Endpoint (compliant for LAMBDA-008)
    // and LogGroup with no retention (CW-002)
    let worker_stack = r#"{
  "Resources": {
    "WorkerFn9999": {
      "Type": "AWS::Lambda::Function",
      "Metadata": {
        "aws:cdk:path": "WorkerStack/WorkerFn/Resource",
        "ccs:ignore": "LAMBDA-001"
      },
      "Properties": {
        "Handler": "worker.handler",
        "Architectures": ["arm64"],
        "VpcConfig": {
          "SubnetIds": ["subnet-1"],
          "SecurityGroupIds": ["sg-1"]
        }
      }
    },
    "S3GatewayEndpoint": {
      "Type": "AWS::EC2::VPCEndpoint",
      "Properties": {
        "ServiceName": {
          "Fn::Join": ["", ["com.amazonaws.", { "Ref": "AWS::Region" }, ".s3"]]
        },
        "VpcEndpointType": "Gateway"
      }
    },
    "WorkerLogs8888": {
      "Type": "AWS::Logs::LogGroup",
      "Metadata": {
        "aws:cdk:path": "WorkerStack/WorkerLogs/Resource"
      },
      "Properties": {
        "LogGroupName": "/app/worker"
      }
    }
  }
}"#;
    fs::write(cdk_out.join("WorkerStack.template.json"), worker_stack).unwrap();

    let output = ccs_bin()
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
    // In v0.5.0 `recommended`, both Drop-In (LAMBDA-001, CW-002) and Advisory (LAMBDA-002, CW-003) are surfaced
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
fn test_presets_ignore_and_no_fail_exit_codes() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");
    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyFunc:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      Runtime: python3.12
      Code:
        ZipFile: "pass"
      Role: arn:aws:iam::123456789012:role/r
"#;
    fs::write(&template_path, template).unwrap();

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
fn test_inline_yaml_suppressions_and_exact_line_numbers() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");
    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  # ccs-ignore: LAMBDA-001, LAMBDA-002 -- legacy x86 binary
  SuppressedAbove:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      Tags:
        - Key: CostCenter
          Value: platform

  SuppressedInline: # ccs-ignore: LAMBDA-001
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      Architectures:
        - arm64
      Tags:
        - Key: CostCenter
          Value: platform

  PropertySuppressedLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      # ccs-ignore: CW-001
      RetentionInDays: 90
      LogGroupClass: INFREQUENT_ACCESS

  InlinePropertySuppressedLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      RetentionInDays: 90 # ccs-ignore: CW-001
      LogGroupClass: INFREQUENT_ACCESS

  UnsuppressedLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      RetentionInDays: 90
      LogGroupClass: INFREQUENT_ACCESS
"#;
    fs::write(&template_path, template).unwrap();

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
fn test_lambda_001_explicit_log_group_and_lambda_003_tag_formats() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");
    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Resources:
  CfnLambdaWithExplicitLogGroup:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: billing-worker
      Handler: index.handler
      Architectures:
        - arm64
      Tags:
        - Key: CostCenter
          Value: finops

  BillingLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /aws/lambda/billing-worker
      RetentionInDays: 14
      LogGroupClass: INFREQUENT_ACCESS

  SamLambdaWithSubLogGroupAndMapTags:
    Type: AWS::Serverless::Function
    Properties:
      Handler: app.handler
      Architectures:
        - arm64
      Tags:
        CostCenter: finops

  SamLambdaLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: !Sub "/aws/lambda/${SamLambdaWithSubLogGroupAndMapTags}"
      RetentionInDays: 14
      LogGroupClass: INFREQUENT_ACCESS

  UntaggedLambdaMissingLogGroup:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: orphan-worker
      Handler: index.handler
      Architectures:
        - arm64
      Tags:
        - Key: Team
          Value: core
"#;
    fs::write(&template_path, template).unwrap();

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
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("template.yaml");
    let samconfig_path = dir.path().join("samconfig.toml");

    let template = r#"AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Parameters:
  Env:
    Type: String
    Default: dev
Mappings:
  EnvSettings:
    dev:
      Retention: 7
      SampleRate: "0.05"
    prod:
      Retention: 90
      SampleRate: "0.5"
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  AppLogGroup:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /aws/lambda/my-app
      RetentionInDays: !FindInMap [EnvSettings, !Ref Env, Retention]
      LogGroupClass: INFREQUENT_ACCESS

  AppFunction:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: my-app
      Handler: app.handler
      Architectures:
        - !If [IsProd, arm64, x86_64]
      Tags:
        CostCenter: eng
      EventInvokeConfig:
        MaximumRetryAttempts: !If [IsProd, 0, 2]
      Environment:
        Variables:
          POWERTOOLS_LOG_LEVEL: !If [IsProd, ERROR, DEBUG]
          POWERTOOLS_LOGGER_LOG_EVENT: !If [IsProd, "false", "true"]
          POWERTOOLS_LOGGER_SAMPLE_RATE: !FindInMap [EnvSettings, !Ref Env, SampleRate]

  AsyncOmittedRetryFn:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: my-app
      Handler: async.handler
      Architectures: [arm64]
      Tags:
        CostCenter: eng
      Events:
        OnTopic:
          Type: SNS
          Properties:
            Topic: arn:aws:sns:us-east-1:123456789012:my-topic
"#;
    fs::write(&template_path, template).unwrap();

    let samconfig = r#"version = 0.1

[dev.deploy.parameters]
capabilities = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"]
parameter_overrides = ["Env=dev"]

[prod.deploy.parameters]
capabilities = "CAPABILITY_IAM"
parameter_overrides = "Env=prod"
resolve_s3 = true
"#;
    fs::write(&samconfig_path, samconfig).unwrap();

    let out = ccs_bin()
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
    // In dev:
    // - AppLogGroup: Retention=7 (<=14) -> OK!
    // - AppFunction: x86_64 (LAMBDA-002), retries=2 (LAMBDA-004), DEBUG (LAMBDA-005), LOG_EVENT="true" (LAMBDA-006), SampleRate="0.05" (<=0.1 OK!)
    // - AsyncOmittedRetryFn: async SNS event omitting EventInvokeConfig -> LAMBDA-004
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
    // In prod:
    // - AppLogGroup: Retention=90 (>14) -> CW-001
    // - AppFunction: arm64 (OK), retries=0 (OK), ERROR (quieter than INFO -> OK!), LOG_EVENT="false" (OK), SampleRate="0.5" (>0.1 -> LAMBDA-007)
    // - AsyncOmittedRetryFn: LAMBDA-004
    assert!(prod_codes.contains(&("AppLogGroup", "CW-001")));
    assert!(prod_codes.contains(&("AppFunction", "LAMBDA-007")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-002")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-004")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-005")));
    assert!(!prod_codes.contains(&("AppFunction", "LAMBDA-006")));
    assert!(prod_codes.contains(&("AsyncOmittedRetryFn", "LAMBDA-004")));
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

#[test]
fn test_cfn_event_invoke_config_omission_and_html_report() {
    let dir = TempDir::new().unwrap();
    let template_path = dir.path().join("stack.json");
    let template = r#"{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "InvokeCfgOmitted": {
      "Type": "AWS::Lambda::EventInvokeConfig",
      "Metadata": {
        "aws:cdk:path": "AsyncStack/OmittedRetries/Resource"
      },
      "Properties": {
        "FunctionName": "my-fn",
        "Qualifier": "$LATEST"
      }
    },
    "InvokeCfgZero": {
      "Type": "AWS::Lambda::EventInvokeConfig",
      "Properties": {
        "FunctionName": "my-fn-2",
        "Qualifier": "$LATEST",
        "MaximumRetryAttempts": 0
      }
    }
  }
}"#;
    fs::write(&template_path, template).unwrap();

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

#[test]
fn test_file_level_and_template_metadata_suppressions() {
    let dir = TempDir::new().unwrap();
    let yaml_path = dir.path().join("suppressed.yaml");
    let yaml = r#"# ccs-ignore-file: LAMBDA-001
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  FnWithBlockScalar:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      Description: !Sub |
        Multi-line description
        with ${AWS::StackName}
      Role: arn:aws:iam::123456789012:role/r
"#;
    fs::write(&yaml_path, yaml).unwrap();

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
    let json_path = dir.path().join("stack.template.json");
    let json = r#"{
  "Metadata": {
    "ccs": {
      "ignore": ["*"]
    }
  },
  "Resources": {
    "MyFn": {
      "Type": "AWS::Lambda::Function",
      "Properties": {
        "Handler": "index.handler"
      }
    }
  }
}"#;
    fs::write(&json_path, json).unwrap();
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
