use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{collect_text_and_refs, value_as_bool, AWSResourceType, CloudFormation};
use crate::parsers::config::{EnvTier, Preset, RuleConfig};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::VpcViolation;
use indexmap::IndexMap;
use std::collections::HashMap;

/// VPC-001: Flag multi-AZ NAT Gateways in Prod (> 1 per VPC) and any NAT Gateway in Non-Prod.
pub fn check_nat_gateways<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Map Subnet logical ID -> VPC identifier so distinct VPCs in one template don't cross-group
    let mut subnet_to_vpc: HashMap<String, String> = HashMap::new();
    for (sub_key, resource) in resources {
        if let AWSResourceType::EC2Subnet = &resource.type_ {
            if let Some(vpc_val) = resource.properties.as_ref().and_then(|p| p.get("VpcId")) {
                let mut texts = Vec::new();
                let mut refs = Vec::new();
                collect_text_and_refs(vpc_val, &mut texts, &mut refs);
                let vpc_id = refs
                    .into_iter()
                    .next()
                    .or_else(|| texts.into_iter().next())
                    .unwrap_or_else(|| "__default_vpc__".to_string());
                subnet_to_vpc.insert(sub_key.clone(), vpc_id);
            }
        }
    }

    let mut vpc_gateways: IndexMap<String, Vec<&str>> = IndexMap::new();
    for (key, resource) in resources {
        if let AWSResourceType::EC2NatGateway = &resource.type_ {
            let vpc_group = resource
                .properties
                .as_ref()
                .and_then(|p| p.get("SubnetId"))
                .map(|sub_val| {
                    let mut texts = Vec::new();
                    let mut refs = Vec::new();
                    collect_text_and_refs(sub_val, &mut texts, &mut refs);
                    refs.into_iter()
                        .find_map(|r| subnet_to_vpc.get(&r).cloned())
                        .or_else(|| {
                            texts
                                .into_iter()
                                .find_map(|t| subnet_to_vpc.get(&t).cloned())
                        })
                        .unwrap_or_else(|| "__template_vpc__".to_string())
                })
                .unwrap_or_else(|| "__template_vpc__".to_string());

            vpc_gateways
                .entry(vpc_group)
                .or_default()
                .push(key.as_str());
        }
    }

    for gateways in vpc_gateways.values() {
        let total_in_vpc = gateways.len();
        if env_tier.is_non_prod() {
            for &gw_key in gateways {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(VpcViolation::NonProdNatGateway { total_in_vpc }),
                    gw_key,
                    &[gw_key],
                );
            }
        } else if total_in_vpc > 1 && rule_config.preset != Preset::Minimal {
            // In Prod, keeping 1 NAT Gateway is standard baseline; flag each redundant extra AZ gateway
            for &gw_key in gateways.iter().skip(1) {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(VpcViolation::ProdMultiAzNatGateway { total_in_vpc }),
                    gw_key,
                    &[gw_key],
                );
            }
        }
    }
}

/// VPC-002: Flag fixed-hourly Interface VPC Endpoints (~$7.30/mo per subnet/AZ) in Non-Prod.
pub fn check_interface_vpc_endpoints<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    if !env_tier.is_non_prod() {
        return;
    }

    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if let AWSResourceType::EC2VPCEndpoint = &resource.type_ {
            let Some(props) = &resource.properties else {
                continue;
            };

            // Omitted VpcEndpointType defaults to "Gateway" (free for S3/DynamoDB)
            let is_interface = props
                .get("VpcEndpointType")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("Interface"));
            if !is_interface {
                continue;
            }

            let subnet_count = props
                .get("SubnetIds")
                .and_then(|v| v.as_sequence())
                .map(|seq| seq.len().max(1))
                .unwrap_or(1);

            let service = props
                .get("ServiceName")
                .map(|val| {
                    let mut texts = Vec::new();
                    let mut refs = Vec::new();
                    collect_text_and_refs(val, &mut texts, &mut refs);
                    texts
                        .iter()
                        .find_map(|t| t.rsplit('.').next().filter(|seg| !seg.is_empty()))
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "interface".to_string())
                })
                .unwrap_or_else(|| "interface".to_string());

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(VpcViolation::NonProdInterfaceEndpoint {
                    subnet_count,
                    service,
                }),
                key,
                &[key, "Properties", "VpcEndpointType"],
            );
        }
    }
}

/// VPC-003: Flag unattached AWS::EC2::EIP resources and avoidable public IPv4 addresses ($3.65/mo per IP).
pub fn check_avoidable_public_ipv4<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let mut referenced_texts = Vec::new();
    let mut referenced_refs = Vec::new();

    for resource in resources.values() {
        if matches!(resource.type_, AWSResourceType::EC2EIP) {
            continue;
        }
        if let Some(props) = &resource.properties {
            for val in props.values() {
                collect_text_and_refs(val, &mut referenced_texts, &mut referenced_refs);
            }
        }
    }

    if let Some(outputs) = &cloudformation.outputs {
        for output in outputs.values() {
            if let Some(val) = &output.value {
                collect_text_and_refs(val, &mut referenced_texts, &mut referenced_refs);
            }
        }
    }

    for (key, resource) in resources {
        match &resource.type_ {
            AWSResourceType::EC2EIP => {
                let has_inline_target = resource.properties.as_ref().is_some_and(|p| {
                    p.contains_key("InstanceId") || p.contains_key("NetworkInterfaceId")
                });
                if has_inline_target {
                    continue;
                }

                let dotted_prefix = format!("{}.", key);
                let is_referenced = referenced_refs.iter().any(|r| r == key)
                    || referenced_texts
                        .iter()
                        .any(|t| t == key || t.starts_with(&dotted_prefix));
                if is_referenced {
                    continue;
                }

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(VpcViolation::UnattachedEip),
                    key,
                    &[key],
                );
            }
            AWSResourceType::RDSDBInstance => {
                let is_public = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("PubliclyAccessible"))
                    .and_then(value_as_bool)
                    == Some(true);
                if is_public {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(VpcViolation::PubliclyAccessibleRds),
                        key,
                        &[key, "Properties", "PubliclyAccessible"],
                    );
                }
            }
            _ => {}
        }
    }
}

/// VPC-004: Flag AWS::EC2::FlowLog enabled in Non-Prod or shipping to CloudWatch Logs ($0.50/GB)
/// instead of S3 ($0.05/GB, ~89% off) in Prod.
pub fn check_vpc_flow_logs<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let s3_bucket_keys: std::collections::HashSet<&str> = resources
        .iter()
        .filter(|(_, r)| matches!(r.type_, AWSResourceType::S3Bucket))
        .map(|(k, _)| k.as_str())
        .collect();

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::EC2FlowLog) {
            continue;
        }

        let props = resource.properties.as_ref();
        let dest_type = props
            .and_then(|p| p.get("LogDestinationType"))
            .and_then(|v| v.as_str());

        let mut dest_texts = Vec::new();
        let mut dest_refs = Vec::new();
        if let Some(dest) = props.and_then(|p| p.get("LogDestination")) {
            collect_text_and_refs(dest, &mut dest_texts, &mut dest_refs);
        }

        let targets_s3 = dest_type.is_some_and(|s| s.eq_ignore_ascii_case("s3"))
            || dest_texts.iter().any(|t| t.contains(":s3:::"))
            || dest_refs
                .iter()
                .any(|r| s3_bucket_keys.contains(r.as_str()));
        let targets_firehose =
            dest_type.is_some_and(|s| s.eq_ignore_ascii_case("kinesis-data-firehose"));
        let ships_to_cwl = !targets_s3
            && !targets_firehose
            && dest_type.is_none_or(|s| s.eq_ignore_ascii_case("cloud-watch-logs"));

        if env_tier.is_non_prod() {
            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(VpcViolation::NonProdFlowLog { ships_to_cwl }),
                key,
                &[key],
            );
        } else if ships_to_cwl {
            let path: &[&str] = if props.is_some_and(|p| p.contains_key("LogDestinationType")) {
                &[key, "Properties", "LogDestinationType"]
            } else {
                &[key]
            };
            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(VpcViolation::FlowLogToCloudWatchLogs),
                key,
                path,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // 3-AZ CDK VPC in prod -> flags 2 redundant NAT gateways ($65.70/mo)
        r#"
Resources:
  Nat1:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-1
  Nat2:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-2
  Nat3:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-3
"#,
        EnvTier::Prod,
        2,
        65.70
    )]
    #[case(
        // Single NAT gateway in prod -> compliant (0 findings)
        r#"
Resources:
  Nat1:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-1
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    #[case(
        // Single NAT gateway in non-prod -> flagged ($32.85/mo)
        r#"
Resources:
  Nat1:
    Type: AWS::EC2::NatGateway
    Properties:
      SubnetId: sub-1
"#,
        EnvTier::NonProd,
        1,
        32.85
    )]
    fn test_vpc_001_nat_gateways(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let rule_config = RuleConfig::default();
        let mut reporter = ErrorReporter::new("template.yaml");

        check_nat_gateways(&cfn, &rule_config, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }

    #[rstest]
    #[case(
        // Interface endpoint across 2 subnets in non-prod -> $14.60/mo
        r#"
Resources:
  SqsEndpoint:
    Type: AWS::EC2::VPCEndpoint
    Properties:
      VpcEndpointType: Interface
      ServiceName: com.amazonaws.us-east-1.sqs
      SubnetIds: [sub-1, sub-2]
"#,
        EnvTier::NonProd,
        1,
        14.60
    )]
    #[case(
        // Free S3 Gateway endpoint in non-prod -> compliant (0 findings)
        r#"
Resources:
  S3Endpoint:
    Type: AWS::EC2::VPCEndpoint
    Properties:
      VpcEndpointType: Gateway
      ServiceName: com.amazonaws.us-east-1.s3
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Interface endpoint in prod -> compliant (0 findings)
        r#"
Resources:
  SqsEndpoint:
    Type: AWS::EC2::VPCEndpoint
    Properties:
      VpcEndpointType: Interface
      ServiceName: com.amazonaws.us-east-1.sqs
      SubnetIds: [sub-1, sub-2]
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_vpc_002_interface_endpoints(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_interface_vpc_endpoints(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }

    #[rstest]
    #[case(
        // Unattached EIP -> $3.65/mo Drop-In violation
        r#"
Resources:
  OrphanEip:
    Type: AWS::EC2::EIP
    Properties:
      Domain: vpc
"#,
        1,
        3.65
    )]
    #[case(
        // EIP attached to NatGateway via !GetAtt -> compliant
        r#"
Resources:
  NatEip:
    Type: AWS::EC2::EIP
    Properties:
      Domain: vpc
  NatGw:
    Type: AWS::EC2::NatGateway
    Properties:
      AllocationId: !GetAtt NatEip.AllocationId
      SubnetId: sub-1
"#,
        0,
        0.0
    )]
    #[case(
        // EIP attached via EIPAssociation -> compliant
        r#"
Resources:
  BastionEip:
    Type: AWS::EC2::EIP
  BastionAssoc:
    Type: AWS::EC2::EIPAssociation
    Properties:
      AllocationId: !GetAtt BastionEip.AllocationId
      InstanceId: i-123456
"#,
        0,
        0.0
    )]
    #[case(
        // RDS DBInstance with PubliclyAccessible: true -> $3.65/mo Drop-In violation
        r#"
Resources:
  PublicDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t4g.micro
      PubliclyAccessible: true
"#,
        1,
        3.65
    )]
    #[case(
        // Private RDS DBInstance -> compliant
        r#"
Resources:
  PrivateDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t4g.micro
      PubliclyAccessible: false
"#,
        0,
        0.0
    )]
    fn test_vpc_003_avoidable_public_ipv4(
        #[case] yaml: &str,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_avoidable_public_ipv4(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }

    #[rstest]
    #[case(
        // Prod FlowLog defaulting to cloud-watch-logs -> flagged (~89% off on S3)
        r#"
Resources:
  ProdFlowLog:
    Type: AWS::EC2::FlowLog
    Properties:
      ResourceId: vpc-123
      ResourceType: VPC
      TrafficType: ALL
      LogGroupName: /vpc/flow
"#,
        EnvTier::Prod,
        1
    )]
    #[case(
        // Prod FlowLog shipping to S3 -> compliant
        r#"
Resources:
  ProdS3FlowLog:
    Type: AWS::EC2::FlowLog
    Properties:
      ResourceId: vpc-123
      ResourceType: VPC
      TrafficType: ALL
      LogDestinationType: s3
      LogDestination: arn:aws:s3:::my-flow-logs-bucket
"#,
        EnvTier::Prod,
        0
    )]
    #[case(
        // Non-prod FlowLog (even shipping to S3) -> flagged (100% avoidable in non-prod)
        r#"
Resources:
  DevFlowLog:
    Type: AWS::EC2::FlowLog
    Properties:
      ResourceId: vpc-dev
      ResourceType: VPC
      TrafficType: ALL
      LogDestinationType: s3
      LogDestination: arn:aws:s3:::dev-flow-logs
"#,
        EnvTier::NonProd,
        1
    )]
    fn test_vpc_004_flow_logs(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_vpc_flow_logs(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
    }
}
