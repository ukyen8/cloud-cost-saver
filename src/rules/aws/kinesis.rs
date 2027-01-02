use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{value_as_u64, AWSResourceType, CloudFormation};
use crate::parsers::config::{EnvTier, Preset, RuleConfig};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::KinesisViolation;

/// KIN-001: Flag non-prod multi-shard PROVISIONED Kinesis streams (~$10.95/mo per shard, Drop-In)
/// and non-prod ON_DEMAND Kinesis streams ($58.40/mo -> $10.95/mo 1-shard PROVISIONED, Advisory).
pub fn check_kinesis_streams<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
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
        if !matches!(resource.type_, AWSResourceType::KinesisStream) {
            continue;
        }

        let props = resource.properties.as_ref();
        let stream_mode = props
            .and_then(|p| p.get("StreamModeDetails"))
            .and_then(|d| d.get("StreamMode"))
            .and_then(|v| v.as_str())
            .unwrap_or("PROVISIONED");

        if stream_mode.eq_ignore_ascii_case("ON_DEMAND") {
            if rule_config.preset != Preset::Minimal {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(KinesisViolation::NonProdOnDemandStream),
                    key,
                    &[key, "Properties", "StreamModeDetails"],
                );
            }
            continue;
        }

        if stream_mode.eq_ignore_ascii_case("PROVISIONED") {
            if let Some(shards) = props
                .and_then(|p| p.get("ShardCount"))
                .and_then(value_as_u64)
            {
                if shards > 1 {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(KinesisViolation::NonProdMultiShardProvisioned {
                            shard_count: shards,
                        }),
                        key,
                        &[key, "Properties", "ShardCount"],
                    );
                }
            }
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
        // Non-prod 4-shard PROVISIONED stream -> saves 3 * $10.95 = $32.85/mo (Drop-In)
        r#"
Resources:
  DevEventsStream:
    Type: AWS::Kinesis::Stream
    Properties:
      ShardCount: 4
"#,
        EnvTier::NonProd,
        Preset::Minimal,
        1,
        32.85
    )]
    #[case(
        // Non-prod 1-shard PROVISIONED stream -> compliant
        r#"
Resources:
  DevSingleShardStream:
    Type: AWS::Kinesis::Stream
    Properties:
      ShardCount: 1
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        0,
        0.0
    )]
    #[case(
        // Non-prod ON_DEMAND stream -> $47.45/mo Advisory in Recommended
        r#"
Resources:
  DevOnDemandStream:
    Type: AWS::Kinesis::Stream
    Properties:
      StreamModeDetails:
        StreamMode: ON_DEMAND
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        1,
        47.45
    )]
    #[case(
        // Prod 4-shard PROVISIONED stream -> compliant
        r#"
Resources:
  ProdEventsStream:
    Type: AWS::Kinesis::Stream
    Properties:
      ShardCount: 4
"#,
        EnvTier::Prod,
        Preset::Recommended,
        0,
        0.0
    )]
    fn test_kin_001_kinesis_streams(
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

        check_kinesis_streams(&cfn, &rule_config, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
