use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{value_as_bool, value_as_u64, AWSResourceType, CloudFormation};
use crate::parsers::config::{EnvTier, Preset, RuleConfig};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::{round_cents, CacheSearchViolation};

/// CACHE-001: Flag non-prod ElastiCache / OpenSearch Multi-AZ & multi-node clusters (`Drop-In`, 50%+ off)
/// and legacy x86 -> Graviton node families (`Advisory`, ~10-20% off).
pub fn check_cache_and_search<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let check_graviton_advisory = rule_config.preset != Preset::Minimal;

    for (key, resource) in resources {
        let Some(props) = &resource.properties else {
            continue;
        };

        match &resource.type_ {
            AWSResourceType::ElastiCacheReplicationGroup => {
                let multi_az = props.get("MultiAZEnabled").and_then(value_as_bool) == Some(true)
                    || props
                        .get("AutomaticFailoverEnabled")
                        .and_then(value_as_bool)
                        == Some(true);

                let num_node_groups = props.get("NumNodeGroups").and_then(value_as_u64);
                let replicas_per_group = props.get("ReplicasPerNodeGroup").and_then(value_as_u64);
                let num_cache_clusters = props.get("NumCacheClusters").and_then(value_as_u64);

                let total_nodes = if num_node_groups.is_some() || replicas_per_group.is_some() {
                    let shards = num_node_groups.unwrap_or(1).max(1);
                    let replicas = replicas_per_group.unwrap_or(u64::from(multi_az));
                    shards * (1 + replicas)
                } else if let Some(clusters) = num_cache_clusters {
                    if multi_az {
                        clusters.max(2)
                    } else {
                        clusters.max(1)
                    }
                } else if multi_az {
                    2
                } else {
                    1
                };

                let node_type = props.get("CacheNodeType").and_then(|v| v.as_str());
                let mut collapsed_to_single_node = false;

                if env_tier.is_non_prod() && (total_nodes > 1 || multi_az) {
                    collapsed_to_single_node = true;
                    let redundant_nodes = total_nodes.saturating_sub(1).max(1);
                    let fixed_savings = node_type
                        .and_then(elasticache_node_monthly_usd)
                        .map(|monthly| round_cents(monthly * (redundant_nodes as f64)));

                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CacheSearchViolation::NonProdElastiCacheMultiNode {
                            total_nodes: total_nodes.max(2),
                            redundant_nodes,
                            node_type: node_type.map(|s| s.to_string()),
                            fixed_savings,
                        }),
                        key,
                        &[key],
                    );
                }

                if check_graviton_advisory {
                    if let Some(nt) = node_type {
                        if let Some((target_type, rate_cut_pct, per_node_delta)) =
                            suggest_elasticache_graviton(nt)
                        {
                            let remaining_nodes = if collapsed_to_single_node {
                                1
                            } else {
                                total_nodes
                            };
                            let fixed_savings =
                                per_node_delta.map(|d| round_cents(d * (remaining_nodes as f64)));

                            report_violation(
                                cloudformation,
                                error_reporter,
                                line_marker,
                                Box::new(CacheSearchViolation::LegacyX86NodeFamily {
                                    service_label: "ElastiCache cluster",
                                    current_type: nt.to_string(),
                                    target_type,
                                    rate_cut_pct,
                                    fixed_savings,
                                }),
                                key,
                                &[key, "Properties", "CacheNodeType"],
                            );
                        }
                    }
                }
            }
            AWSResourceType::ElastiCacheCacheCluster => {
                let total_nodes = props
                    .get("NumCacheNodes")
                    .and_then(value_as_u64)
                    .unwrap_or(1)
                    .max(1);
                let node_type = props.get("CacheNodeType").and_then(|v| v.as_str());
                let mut collapsed_to_single_node = false;

                if env_tier.is_non_prod() && total_nodes > 1 {
                    collapsed_to_single_node = true;
                    let redundant_nodes = total_nodes - 1;
                    let fixed_savings = node_type
                        .and_then(elasticache_node_monthly_usd)
                        .map(|monthly| round_cents(monthly * (redundant_nodes as f64)));

                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CacheSearchViolation::NonProdElastiCacheMultiNode {
                            total_nodes,
                            redundant_nodes,
                            node_type: node_type.map(|s| s.to_string()),
                            fixed_savings,
                        }),
                        key,
                        &[key, "Properties", "NumCacheNodes"],
                    );
                }

                if check_graviton_advisory {
                    if let Some(nt) = node_type {
                        if let Some((target_type, rate_cut_pct, per_node_delta)) =
                            suggest_elasticache_graviton(nt)
                        {
                            let remaining_nodes = if collapsed_to_single_node {
                                1
                            } else {
                                total_nodes
                            };
                            let fixed_savings =
                                per_node_delta.map(|d| round_cents(d * (remaining_nodes as f64)));

                            report_violation(
                                cloudformation,
                                error_reporter,
                                line_marker,
                                Box::new(CacheSearchViolation::LegacyX86NodeFamily {
                                    service_label: "ElastiCache cluster",
                                    current_type: nt.to_string(),
                                    target_type,
                                    rate_cut_pct,
                                    fixed_savings,
                                }),
                                key,
                                &[key, "Properties", "CacheNodeType"],
                            );
                        }
                    }
                }
            }
            AWSResourceType::OpenSearchDomain | AWSResourceType::ElasticsearchDomain => {
                let cluster_cfg = props.get("ClusterConfig");
                let zone_aware = cluster_cfg
                    .and_then(|c| c.get("ZoneAwarenessEnabled"))
                    .and_then(value_as_bool)
                    == Some(true);
                let data_nodes = cluster_cfg
                    .and_then(|c| c.get("InstanceCount"))
                    .and_then(value_as_u64)
                    .map_or(if zone_aware { 2 } else { 1 }, |n| n.max(1));
                let dedicated_master = cluster_cfg
                    .and_then(|c| c.get("DedicatedMasterEnabled"))
                    .and_then(value_as_bool)
                    == Some(true);
                let master_nodes = if dedicated_master {
                    cluster_cfg
                        .and_then(|c| c.get("DedicatedMasterCount"))
                        .and_then(value_as_u64)
                        .unwrap_or(3)
                } else {
                    0
                };

                let instance_type = cluster_cfg
                    .and_then(|c| c.get("InstanceType"))
                    .and_then(|v| v.as_str());
                let master_type = cluster_cfg
                    .and_then(|c| c.get("DedicatedMasterType"))
                    .and_then(|v| v.as_str())
                    .or(instance_type);

                let mut collapsed_to_single_node = false;
                if env_tier.is_non_prod() && (data_nodes > 1 || master_nodes > 0 || zone_aware) {
                    collapsed_to_single_node = true;
                    let redundant_data = data_nodes.saturating_sub(1);
                    let data_usd = if redundant_data > 0 {
                        instance_type
                            .and_then(opensearch_node_monthly_usd)
                            .map(|m| m * (redundant_data as f64))
                    } else {
                        Some(0.0)
                    };
                    let master_usd = if master_nodes > 0 {
                        master_type
                            .and_then(opensearch_node_monthly_usd)
                            .map(|m| m * (master_nodes as f64))
                    } else {
                        Some(0.0)
                    };
                    let fixed_savings = match (data_usd, master_usd) {
                        (Some(d), Some(m)) if (d + m) > 0.0 => Some(round_cents(d + m)),
                        (Some(d), None) if d > 0.0 => Some(round_cents(d)),
                        (None, Some(m)) if m > 0.0 => Some(round_cents(m)),
                        _ => None,
                    };

                    let path: &[&str] = if props.contains_key("ClusterConfig") {
                        &[key, "Properties", "ClusterConfig"]
                    } else {
                        &[key]
                    };

                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CacheSearchViolation::NonProdOpenSearchMultiNode {
                            data_nodes,
                            master_nodes,
                            instance_type: instance_type.map(|s| s.to_string()),
                            fixed_savings,
                        }),
                        key,
                        path,
                    );
                }

                if check_graviton_advisory {
                    if let Some(it) = instance_type {
                        if let Some((target_type, rate_cut_pct, per_node_delta)) =
                            suggest_opensearch_graviton(it)
                        {
                            let remaining_nodes = if collapsed_to_single_node {
                                1
                            } else {
                                data_nodes
                            };
                            let fixed_savings =
                                per_node_delta.map(|d| round_cents(d * (remaining_nodes as f64)));

                            report_violation(
                                cloudformation,
                                error_reporter,
                                line_marker,
                                Box::new(CacheSearchViolation::LegacyX86NodeFamily {
                                    service_label: "OpenSearch domain",
                                    current_type: it.to_string(),
                                    target_type,
                                    rate_cut_pct,
                                    fixed_savings,
                                }),
                                key,
                                &[key, "Properties", "ClusterConfig"],
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn node_size_multiplier_from_large(size: &str) -> Option<f64> {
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
        "12xlarge" => Some(24.0),
        "16xlarge" => Some(32.0),
        "24xlarge" => Some(48.0),
        _ => None,
    }
}

/// Reference us-east-1 On-Demand monthly rates (730 hrs) for ElastiCache Redis/Valkey/Memcached nodes.
fn elasticache_node_monthly_usd(node_type: &str) -> Option<f64> {
    let normalized = node_type.trim().to_ascii_lowercase();
    let rest = normalized.strip_prefix("cache.")?;
    let (family, size) = rest.split_once('.')?;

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
                "m6g" | "m7g" => 0.146,
                "m4" | "m5" | "m6i" | "m7i" => 0.163,
                "r6g" | "r7g" => 0.226,
                "r4" | "r5" | "r6i" | "r7i" => 0.252,
                _ => return None,
            };
            large_hourly * node_size_multiplier_from_large(size)?
        }
    };

    Some(round_cents(hourly * 730.0))
}

fn suggest_elasticache_graviton(node_type: &str) -> Option<(String, f64, Option<f64>)> {
    let normalized = node_type.trim().to_ascii_lowercase();
    let rest = normalized.strip_prefix("cache.")?;
    let (family, size) = rest.split_once('.')?;

    let target_family = match family {
        "t2" | "t3" => "t4g",
        "m4" | "m5" | "m6i" | "m7i" => "m7g",
        "r4" | "r5" | "r6i" | "r7i" => "r7g",
        _ => return None,
    };

    let target_type = format!("cache.{}.{}", target_family, size);
    let current_usd = elasticache_node_monthly_usd(&normalized);
    let target_usd = elasticache_node_monthly_usd(&target_type);

    match (current_usd, target_usd) {
        (Some(cur), Some(tgt)) if cur > tgt => {
            let pct = round_cents(((cur - tgt) / cur) * 100.0);
            Some((target_type, pct, Some(round_cents(cur - tgt))))
        }
        _ => Some((target_type, 10.0, None)),
    }
}

/// Reference us-east-1 On-Demand monthly rates (730 hrs) for OpenSearch Service nodes.
fn opensearch_node_monthly_usd(instance_type: &str) -> Option<f64> {
    let normalized = instance_type.trim().to_ascii_lowercase();
    let rest = normalized
        .strip_suffix(".search")
        .or_else(|| normalized.strip_suffix(".elasticsearch"))?;
    let (family, size) = rest.split_once('.')?;

    let exact_hourly = match (family, size) {
        ("t2" | "t3", "small") => Some(0.036),
        ("t2" | "t3", "medium") => Some(0.073),
        _ => None,
    };

    let hourly = match exact_hourly {
        Some(h) => h,
        None => {
            let large_hourly = match family {
                "c6g" | "c7g" => 0.111,
                "c4" | "c5" | "c6i" | "c7i" => 0.123,
                "m6g" | "m7g" => 0.128,
                "m4" | "m5" | "m6i" | "m7i" => 0.142,
                "r6g" | "r7g" | "or1" => 0.167,
                "r4" | "r5" | "r6i" | "r7i" => 0.186,
                _ => return None,
            };
            large_hourly * node_size_multiplier_from_large(size)?
        }
    };

    Some(round_cents(hourly * 730.0))
}

fn suggest_opensearch_graviton(instance_type: &str) -> Option<(String, f64, Option<f64>)> {
    let normalized = instance_type.trim().to_ascii_lowercase();
    let rest = normalized
        .strip_suffix(".search")
        .or_else(|| normalized.strip_suffix(".elasticsearch"))?;
    let (family, size) = rest.split_once('.')?;

    // OpenSearch does not offer t4g.*.search burstable nodes; never upsize t2/t3 to m6g.large.search
    let target_family = match family {
        "m4" | "m5" | "m6i" | "m7i" => "m7g",
        "c4" | "c5" | "c6i" | "c7i" => "c7g",
        "r4" | "r5" | "r6i" | "r7i" => "r7g",
        _ => return None,
    };

    let target_type = format!("{}.{}.search", target_family, size);
    let current_usd = opensearch_node_monthly_usd(&normalized);
    let target_usd = opensearch_node_monthly_usd(&target_type);

    match (current_usd, target_usd) {
        (Some(cur), Some(tgt)) if cur > tgt => {
            let pct = round_cents(((cur - tgt) / cur) * 100.0);
            Some((target_type, pct, Some(round_cents(cur - tgt))))
        }
        _ => Some((target_type, 10.0, None)),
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
        // Non-prod Multi-AZ ElastiCache with Graviton r7g (Drop-In Multi-AZ only: 1 x $0.226 * 730 = $164.98/mo)
        r#"
Resources:
  DevRedis:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: dev-redis
      CacheNodeType: cache.r7g.large
      AutomaticFailoverEnabled: true
      MultiAZEnabled: true
      NumCacheClusters: 2
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        1,
        164.98
    )]
    #[case(
        // Non-prod Multi-AZ ElastiCache with legacy x86 cache.r5.large:
        // Drop-In Multi-AZ eliminates 1 node ($183.96/mo) + Advisory Graviton on remaining 1 node ($18.98/mo) = $202.94/mo
        r#"
Resources:
  DevLegacyRedis:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: dev-redis
      CacheNodeType: cache.r5.large
      MultiAZEnabled: true
      NumCacheClusters: 2
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        2,
        202.94
    )]
    #[case(
        // Prod Multi-AZ ElastiCache on Graviton r7g -> compliant (0 findings)
        r#"
Resources:
  ProdRedis:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: prod-redis
      CacheNodeType: cache.r7g.large
      MultiAZEnabled: true
      NumCacheClusters: 2
"#,
        EnvTier::Prod,
        Preset::Recommended,
        0,
        0.0
    )]
    #[case(
        // Prod Multi-AZ ElastiCache on legacy cache.r5.large -> 1 Advisory Graviton finding (2 * $18.98 = $37.96/mo)
        r#"
Resources:
  ProdLegacyRedis:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: prod-redis
      CacheNodeType: cache.r5.large
      MultiAZEnabled: true
      NumCacheClusters: 2
"#,
        EnvTier::Prod,
        Preset::Recommended,
        1,
        37.96
    )]
    #[case(
        // Non-prod OpenSearch with 3 data nodes (m6g.large.search = $93.44/mo) + 3 dedicated masters = 5 * $93.44 = $467.20/mo
        r#"
Resources:
  DevSearch:
    Type: AWS::OpenSearchService::Domain
    Properties:
      ClusterConfig:
        InstanceType: m6g.large.search
        InstanceCount: 3
        ZoneAwarenessEnabled: true
        DedicatedMasterEnabled: true
        DedicatedMasterCount: 3
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        1,
        467.20
    )]
    #[case(
        // Single-node t3.small.search OpenSearch in non-prod -> compliant (0 findings; must not upsize t3 to m7g!)
        r#"
Resources:
  DevSmallSearch:
    Type: AWS::OpenSearchService::Domain
    Properties:
      ClusterConfig:
        InstanceType: t3.small.search
        InstanceCount: 1
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        0,
        0.0
    )]
    fn test_cache_001_elasticache_and_opensearch(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] preset: Preset,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut rule_config = RuleConfig::default();
        rule_config.apply_preset(preset);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_cache_and_search(&cfn, &rule_config, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.02);
    }
}
