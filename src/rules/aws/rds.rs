use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_bool, value_as_f64, AWSResourceType, CloudFormation,
};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::{round_cents, RdsViolation};

/// RDS-001: Flag ServerlessV2ScalingConfiguration.MinCapacity > 0 in Non-Prod
/// when no AWS::RDS::DBProxy blocks idle auto-pause.
pub fn check_aurora_serverless_v2_min_capacity<L: LineMarker>(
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

    // Collect DBCluster identifiers targeted by RDS Proxy target groups
    let mut proxied_texts = Vec::new();
    let mut proxied_refs = Vec::new();
    for resource in resources.values() {
        if matches!(
            resource.type_,
            AWSResourceType::RDSDBProxyTargetGroup | AWSResourceType::RDSDBProxy
        ) {
            if let Some(props) = &resource.properties {
                if let Some(clusters) = props.get("DBClusterIdentifiers") {
                    collect_text_and_refs(clusters, &mut proxied_texts, &mut proxied_refs);
                }
            }
        }
    }

    for (key, resource) in resources {
        if let AWSResourceType::RDSDBCluster = &resource.type_ {
            let Some(props) = &resource.properties else {
                continue;
            };

            if let Some(engine) = props.get("Engine").and_then(|v| v.as_str()) {
                if !engine.to_ascii_lowercase().starts_with("aurora") {
                    continue;
                }
            }

            let Some(scaling) = props.get("ServerlessV2ScalingConfiguration") else {
                continue;
            };
            let Some(min_acu) = scaling.get("MinCapacity").and_then(value_as_f64) else {
                continue;
            };

            if min_acu <= 0.0 {
                continue;
            }

            let cluster_id = props.get("DBClusterIdentifier").and_then(|v| v.as_str());
            let is_proxied = proxied_refs.iter().any(|r| r == key)
                || proxied_texts.iter().any(|t| t == key)
                || cluster_id.is_some_and(|cid| proxied_texts.iter().any(|t| t == cid));

            if is_proxied {
                continue;
            }

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(RdsViolation::NonProdAuroraMinCapacity { min_acu }),
                key,
                &[key, "Properties", "ServerlessV2ScalingConfiguration"],
            );
        }
    }
}

/// RDS-002: Flag MultiAZ: true on AWS::RDS::DBInstance in Non-Prod (50% off DB instance cost).
pub fn check_rds_non_prod_multi_az<L: LineMarker>(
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
        if let AWSResourceType::RDSDBInstance = &resource.type_ {
            let Some(props) = &resource.properties else {
                continue;
            };

            if let Some(engine) = props.get("Engine").and_then(|v| v.as_str()) {
                if engine.to_ascii_lowercase().starts_with("aurora") {
                    continue;
                }
            }

            if props.get("MultiAZ").and_then(value_as_bool) != Some(true) {
                continue;
            }

            let instance_class = props
                .get("DBInstanceClass")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let fixed_savings = instance_class
                .as_deref()
                .and_then(estimate_single_az_rds_monthly_usd);

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(RdsViolation::NonProdMultiAz {
                    instance_class,
                    fixed_savings,
                }),
                key,
                &[key, "Properties", "MultiAZ"],
            );
        }
    }
}

/// Reference us-east-1 Single-AZ On-Demand monthly instance rates (730 hrs) for common RDS classes.
/// Disabling Multi-AZ eliminates the 100% standby surcharge (saving 1x Single-AZ monthly cost).
fn estimate_single_az_rds_monthly_usd(instance_class: &str) -> Option<f64> {
    let hourly = match instance_class.trim().to_ascii_lowercase().as_str() {
        "db.t4g.micro" => 0.016,
        "db.t4g.small" => 0.032,
        "db.t4g.medium" => 0.065,
        "db.t4g.large" => 0.129,
        "db.t3.micro" => 0.017,
        "db.t3.small" => 0.034,
        "db.t3.medium" => 0.068,
        "db.t3.large" => 0.136,
        "db.m6g.large" | "db.m7g.large" => 0.171,
        "db.m6g.xlarge" | "db.m7g.xlarge" => 0.342,
        "db.m5.large" | "db.m6i.large" => 0.178,
        "db.m5.xlarge" | "db.m6i.xlarge" => 0.356,
        "db.r6g.large" | "db.r7g.large" => 0.240,
        "db.r6g.xlarge" | "db.r7g.xlarge" => 0.480,
        _ => return None,
    };
    Some(round_cents(hourly * 730.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // MinCapacity 0.5 in non-prod without DBProxy -> flagged ($43.80/mo)
        r#"
Resources:
  AuroraCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
      ServerlessV2ScalingConfiguration:
        MinCapacity: 0.5
        MaxCapacity: 4
"#,
        EnvTier::NonProd,
        1,
        43.80
    )]
    #[case(
        // MinCapacity 0 in non-prod -> compliant
        r#"
Resources:
  AuroraCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
      ServerlessV2ScalingConfiguration:
        MinCapacity: 0
        MaxCapacity: 4
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Fronted by DBProxyTargetGroup -> skipped (RDS Proxy blocks auto-pause)
        r#"
Resources:
  AuroraCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
      ServerlessV2ScalingConfiguration:
        MinCapacity: 0.5
        MaxCapacity: 4
  ProxyTargets:
    Type: AWS::RDS::DBProxyTargetGroup
    Properties:
      DBProxyName: my-proxy
      TargetGroupName: default
      DBClusterIdentifiers:
        - !Ref AuroraCluster
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Prod cluster with MinCapacity 0.5 -> compliant
        r#"
Resources:
  AuroraCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
      ServerlessV2ScalingConfiguration:
        MinCapacity: 0.5
        MaxCapacity: 4
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_rds_001_aurora_min_capacity(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_aurora_serverless_v2_min_capacity(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }

    #[rstest]
    #[case(
        r#"
Resources:
  DevDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t3.medium
      MultiAZ: true
"#,
        EnvTier::NonProd,
        1
    )]
    #[case(
        r#"
Resources:
  DevDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t3.medium
      MultiAZ: false
"#,
        EnvTier::NonProd,
        0
    )]
    #[case(
        r#"
Resources:
  ProdDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.t3.medium
      MultiAZ: true
"#,
        EnvTier::Prod,
        0
    )]
    fn test_rds_002_multi_az(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_rds_non_prod_multi_az(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
    }
}
