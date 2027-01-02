use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_bool, value_as_f64, value_as_u64, AWSResourceType,
    CloudFormation,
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

/// Reference us-east-1 Single-AZ On-Demand monthly instance rates (730 hrs) across
/// full `t3/t4g/m5/m6i/m6g/m7i/m7g/r5/r6i/r6g/r7i/r7g` RDS families (`micro` through `16xlarge`+).
/// Disabling Multi-AZ eliminates the 100% standby surcharge (saving 1x Single-AZ monthly cost).
pub(crate) fn estimate_single_az_rds_monthly_usd(instance_class: &str) -> Option<f64> {
    let normalized = instance_class.trim().to_ascii_lowercase();
    let rest = normalized.strip_prefix("db.")?;
    let (family, size) = rest.split_once('.')?;

    // Preserve exact AWS list hourly rounding on burstable micro/small/medium tiers
    let exact_hourly = match (family, size) {
        ("t4g", "micro") => Some(0.016),
        ("t4g", "small") => Some(0.032),
        ("t4g", "medium") => Some(0.065),
        ("t2" | "t3", "micro") => Some(0.017),
        ("t2" | "t3", "small") => Some(0.034),
        ("t2" | "t3", "medium") => Some(0.068),
        _ => None,
    };

    let hourly = match exact_hourly {
        Some(h) => h,
        None => {
            let large_hourly = match family {
                "t4g" => 0.129,
                "t2" | "t3" => 0.136,
                "m6g" | "m7g" => 0.171,
                "m4" | "m5" | "m6i" => 0.178,
                "m7i" => 0.187,
                "r6g" | "r7g" => 0.240,
                "r4" | "r5" | "r6i" => 0.250,
                "r7i" => 0.263,
                _ => return None,
            };
            let mult = rds_size_multiplier_from_large(size)?;
            large_hourly * mult
        }
    };

    Some(round_cents(hourly * 730.0))
}

fn rds_size_multiplier_from_large(size: &str) -> Option<f64> {
    match size {
        "micro" => Some(0.125),
        "small" => Some(0.25),
        "medium" => Some(0.5),
        "large" => Some(1.0),
        "xlarge" => Some(2.0),
        "2xlarge" => Some(4.0),
        "3xlarge" => Some(6.0),
        "4xlarge" => Some(8.0),
        "6xlarge" => Some(12.0),
        "8xlarge" => Some(16.0),
        "9xlarge" => Some(18.0),
        "10xlarge" => Some(20.0),
        "12xlarge" => Some(24.0),
        "16xlarge" => Some(32.0),
        "18xlarge" => Some(36.0),
        "24xlarge" => Some(48.0),
        "32xlarge" => Some(64.0),
        "48xlarge" => Some(96.0),
        _ => None,
    }
}

/// RDS-003: Flag legacy StorageType: gp2 -> gp3 on AWS::RDS::DBInstance, plus non-prod
/// PerformanceInsightsRetentionPeriod > 7 (7d is free) and excessive BackupRetentionPeriod > 7.
pub fn check_rds_storage_and_retention_hygiene<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(
            resource.type_,
            AWSResourceType::RDSDBInstance | AWSResourceType::RDSDBCluster
        ) {
            continue;
        }
        let Some(props) = &resource.properties else {
            continue;
        };

        // 1. Legacy gp2 -> gp3 storage on non-Aurora DBInstance
        if matches!(resource.type_, AWSResourceType::RDSDBInstance) {
            let is_aurora = props
                .get("Engine")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e.to_ascii_lowercase().starts_with("aurora"));

            let is_gp2 = !is_aurora
                && props
                    .get("StorageType")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("gp2"));

            if is_gp2 {
                let allocated_gb = props.get("AllocatedStorage").and_then(value_as_u64);
                // In Prod Multi-AZ, storage is billed 2x ($0.23 -> $0.16 = $0.07/GB-mo);
                // in Non-Prod, RDS-002 already collapses Multi-AZ to Single-AZ ($0.115 -> $0.08 = $0.035/GB-mo).
                let is_prod_multi_az = !env_tier.is_non_prod()
                    && props.get("MultiAZ").and_then(value_as_bool) == Some(true);
                let per_gb_delta = if is_prod_multi_az { 0.07 } else { 0.035 };
                let fixed_savings = allocated_gb
                    .filter(|&gb| gb > 0)
                    .map(|gb| round_cents((gb as f64) * per_gb_delta));

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(RdsViolation::Gp2Storage {
                        allocated_gb,
                        fixed_savings,
                    }),
                    key,
                    &[key, "Properties", "StorageType"],
                );
            }
        }

        // 2. Non-prod paid Performance Insights (> 7d) and excessive BackupRetentionPeriod (> 7d)
        if env_tier.is_non_prod() {
            let pi_disabled = props
                .get("EnablePerformanceInsights")
                .and_then(value_as_bool)
                == Some(false);
            if !pi_disabled {
                if let Some(pi_days) = props
                    .get("PerformanceInsightsRetentionPeriod")
                    .and_then(value_as_u64)
                {
                    if pi_days > 7 {
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(RdsViolation::NonProdPerformanceInsightsRetention {
                                retention_days: pi_days,
                            }),
                            key,
                            &[key, "Properties", "PerformanceInsightsRetentionPeriod"],
                        );
                    }
                }
            }

            if let Some(backup_days) = props.get("BackupRetentionPeriod").and_then(value_as_u64) {
                if backup_days > 7 {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(RdsViolation::NonProdExcessiveBackupRetention {
                            retention_days: backup_days,
                        }),
                        key,
                        &[key, "Properties", "BackupRetentionPeriod"],
                    );
                }
            }
        }
    }
}

/// RDS-004: Flag managed RDS / Aurora x86 instance families (`db.t2/t3/m4/m5/m6i/m7i/r4/r5/r6i/r7i`)
/// eligible for Graviton (`db.t4g/m7g/r7g`, ~10-20% cheaper) on open-source engines.
pub fn check_rds_graviton_instance_family<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        let Some(props) = &resource.properties else {
            continue;
        };

        let engine = props.get("Engine").and_then(|v| v.as_str());
        if !rds_engine_supports_graviton(engine) {
            continue;
        }
        let is_aurora = engine.is_some_and(|e| e.to_ascii_lowercase().starts_with("aurora"));

        match &resource.type_ {
            AWSResourceType::RDSDBInstance => {
                let Some(cls) = props.get("DBInstanceClass").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Some((target_class, rate_cut_pct, per_instance_delta)) =
                    suggest_rds_graviton(cls, is_aurora)
                {
                    let multiplier = if !is_aurora
                        && !env_tier.is_non_prod()
                        && props.get("MultiAZ").and_then(value_as_bool) == Some(true)
                    {
                        2.0
                    } else {
                        1.0
                    };
                    let fixed_savings = per_instance_delta.map(|d| round_cents(d * multiplier));

                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(RdsViolation::GravitonInstanceUpgrade {
                            current_class: cls.to_string(),
                            target_class,
                            rate_cut_pct,
                            fixed_savings,
                        }),
                        key,
                        &[key, "Properties", "DBInstanceClass"],
                    );
                }
            }
            AWSResourceType::RDSDBCluster => {
                // Multi-AZ DB Clusters specify DBClusterInstanceClass across 3 cluster nodes
                let Some(cls) = props.get("DBClusterInstanceClass").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Some((target_class, rate_cut_pct, per_instance_delta)) =
                    suggest_rds_graviton(cls, is_aurora)
                {
                    let multiplier = if env_tier.is_non_prod() { 1.0 } else { 3.0 };
                    let fixed_savings = per_instance_delta.map(|d| round_cents(d * multiplier));

                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(RdsViolation::GravitonInstanceUpgrade {
                            current_class: cls.to_string(),
                            target_class,
                            rate_cut_pct,
                            fixed_savings,
                        }),
                        key,
                        &[key, "Properties", "DBClusterInstanceClass"],
                    );
                }
            }
            _ => {}
        }
    }
}

fn rds_engine_supports_graviton(engine: Option<&str>) -> bool {
    let Some(eng) = engine else {
        return true;
    };
    let lower = eng.trim().to_ascii_lowercase();
    !lower.starts_with("sqlserver")
        && !lower.starts_with("oracle")
        && !lower.starts_with("ibm-db2")
        && !lower.starts_with("db2")
        && !lower.starts_with("custom-")
}

fn estimate_aurora_instance_monthly_usd(instance_class: &str) -> Option<f64> {
    let normalized = instance_class.trim().to_ascii_lowercase();
    let rest = normalized.strip_prefix("db.")?;
    let (family, size) = rest.split_once('.')?;

    let exact_hourly = match (family, size) {
        ("t3", "small") => Some(0.041),
        ("t3", "medium") => Some(0.082),
        ("t4g", "medium") => Some(0.073),
        ("t4g", "large") => Some(0.146),
        _ => None,
    };

    let hourly = match exact_hourly {
        Some(h) => h,
        None => {
            let large_hourly = match family {
                "r6g" | "r7g" => 0.260,
                "r4" | "r5" | "r6i" => 0.290,
                "r7i" => 0.305,
                _ => return None,
            };
            large_hourly * rds_size_multiplier_from_large(size)?
        }
    };

    Some(round_cents(hourly * 730.0))
}

fn suggest_rds_graviton(
    instance_class: &str,
    is_aurora: bool,
) -> Option<(String, f64, Option<f64>)> {
    let normalized = instance_class.trim().to_ascii_lowercase();
    let rest = normalized.strip_prefix("db.")?;
    let (family, size) = rest.split_once('.')?;

    // Aurora burstable Graviton starts at db.t4g.medium; never upsize Aurora db.t3.small
    if is_aurora && matches!(family, "t2" | "t3") && matches!(size, "micro" | "small") {
        return None;
    }

    let target_family = match family {
        "t2" | "t3" => "t4g",
        "m4" | "m5" | "m6i" | "m7i" => "m7g",
        "r4" | "r5" | "r6i" | "r7i" => "r7g",
        _ => return None,
    };

    let target_class = format!("db.{}.{}", target_family, size);
    let (current_usd, target_usd) = if is_aurora {
        (
            estimate_aurora_instance_monthly_usd(&normalized),
            estimate_aurora_instance_monthly_usd(&target_class),
        )
    } else {
        (
            estimate_single_az_rds_monthly_usd(&normalized),
            estimate_single_az_rds_monthly_usd(&target_class),
        )
    };

    match (current_usd, target_usd) {
        (Some(cur), Some(tgt)) if cur > tgt => {
            let pct = round_cents(((cur - tgt) / cur) * 100.0);
            Some((target_class, pct, Some(round_cents(cur - tgt))))
        }
        _ => Some((target_class, 10.0, None)),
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

    #[rstest]
    #[case("db.t4g.micro", Some(11.68))]
    #[case("db.t4g.2xlarge", Some(376.68))]
    #[case("db.t3.medium", Some(49.64))]
    #[case("db.t3.2xlarge", Some(397.12))]
    #[case("db.m5.4xlarge", Some(1039.52))]
    #[case("db.m6i.8xlarge", Some(2079.04))]
    #[case("db.m6g.2xlarge", Some(499.32))]
    #[case("db.m7i.large", Some(136.51))]
    #[case("db.m7i.16xlarge", Some(4368.32))]
    #[case("db.m7g.16xlarge", Some(3994.56))]
    #[case("db.r5.large", Some(182.50))]
    #[case("db.r6i.2xlarge", Some(730.00))]
    #[case("db.r6g.4xlarge", Some(1401.60))]
    #[case("db.r7i.16xlarge", Some(6143.68))]
    #[case("db.r7g.16xlarge", Some(5606.40))]
    #[case("db.unknown.large", None)]
    fn test_rds_002_expanded_instance_pricing(
        #[case] instance_class: &str,
        #[case] expected_usd: Option<f64>,
    ) {
        assert_eq!(
            estimate_single_az_rds_monthly_usd(instance_class),
            expected_usd
        );
    }

    #[rstest]
    #[case(
        // Prod 200 GB Single-AZ gp2 -> $7.00/mo fixed savings
        r#"
Resources:
  ProdDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      AllocatedStorage: 200
      StorageType: gp2
      PerformanceInsightsRetentionPeriod: 31
      BackupRetentionPeriod: 30
"#,
        EnvTier::Prod,
        1,
        7.00
    )]
    #[case(
        // Prod 200 GB Multi-AZ gp2 -> $14.00/mo fixed savings
        r#"
Resources:
  ProdHaDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      MultiAZ: true
      AllocatedStorage: 200
      StorageType: gp2
"#,
        EnvTier::Prod,
        1,
        14.00
    )]
    #[case(
        // Non-prod gp3 with paid PI (31d > 7d) and 30d backups -> 2 findings in NonProd
        r#"
Resources:
  DevDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      StorageType: gp3
      EnablePerformanceInsights: true
      PerformanceInsightsRetentionPeriod: 31
      BackupRetentionPeriod: 30
"#,
        EnvTier::NonProd,
        2,
        0.0
    )]
    #[case(
        // Non-prod gp3 with 7d free PI and 7d backups -> compliant
        r#"
Resources:
  CleanDevDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      StorageType: gp3
      EnablePerformanceInsights: true
      PerformanceInsightsRetentionPeriod: 7
      BackupRetentionPeriod: 7
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    fn test_rds_003_storage_and_retention(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_rds_storage_and_retention_hygiene(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }

    #[rstest]
    #[case(
        // Postgres db.m6i.large Single-AZ ($129.94/mo) -> db.m7g.large ($124.83/mo) = $5.11/mo
        r#"
Resources:
  AppDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      DBInstanceClass: db.m6i.large
"#,
        EnvTier::Prod,
        1,
        5.11
    )]
    #[case(
        // SQL Server x86 instance -> skipped (Graviton unsupported on SQL Server)
        r#"
Resources:
  MssqlDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: sqlserver-se
      DBInstanceClass: db.m6i.large
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    #[case(
        // Already Graviton db.r7g.large -> compliant
        r#"
Resources:
  GravitonDb:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: mysql
      DBInstanceClass: db.r7g.large
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_rds_004_graviton_upgrade(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_rds_graviton_instance_family(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
