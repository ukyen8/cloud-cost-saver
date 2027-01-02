use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{extract_intrinsic, value_as_bool, AWSResourceType, CloudFormation};
use crate::parsers::config::{EnvTier, Preset, RuleConfig};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::CloudFrontWafViolation;

/// CF-001: Flag non-prod AWS::CloudFront::Distribution resources using PriceClass_All (default) /
/// PriceClass_200 -> PriceClass_100 (Drop-In), and non-prod AWS::WAFv2::WebACL fixed monthly floors
/// ($5.00/mo + $1.00/mo per rule, Advisory).
pub fn check_cloudfront_and_waf<L: LineMarker>(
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
        match &resource.type_ {
            AWSResourceType::CloudFrontDistribution => {
                let Some(dist_cfg) = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("DistributionConfig"))
                else {
                    continue;
                };

                if dist_cfg.get("Enabled").and_then(value_as_bool) == Some(false) {
                    continue;
                }

                let price_class_val = dist_cfg.get("PriceClass");
                if let Some(pc) = price_class_val {
                    if extract_intrinsic(pc).is_some() {
                        continue;
                    }
                }

                let current_pc = price_class_val
                    .and_then(|v| v.as_str())
                    .unwrap_or("PriceClass_All");

                if !current_pc.eq_ignore_ascii_case("PriceClass_100") {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CloudFrontWafViolation::NonProdCloudFrontPriceClass {
                            current_price_class: current_pc.to_string(),
                        }),
                        key,
                        &[key, "Properties", "DistributionConfig"],
                    );
                }
            }
            AWSResourceType::WAFv2WebACL => {
                if rule_config.preset == Preset::Minimal {
                    continue;
                }
                let rule_count = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("Rules"))
                    .and_then(|r| r.as_sequence())
                    .map_or(0, |seq| seq.len());

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(CloudFrontWafViolation::NonProdWafWebAcl { rule_count }),
                    key,
                    &[key],
                );
            }
            _ => {}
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
        // Non-prod CloudFront omitting PriceClass (defaults to PriceClass_All) -> flagged (Drop-In)
        r#"
Resources:
  DevCdn:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
"#,
        EnvTier::NonProd,
        Preset::Minimal,
        1,
        0.0
    )]
    #[case(
        // Non-prod CloudFront with PriceClass_100 -> compliant
        r#"
Resources:
  DevOptimizedCdn:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        PriceClass: PriceClass_100
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        0,
        0.0
    )]
    #[case(
        // Non-prod WAFv2 WebACL with 3 rules -> $5 + $3 = $8.00/mo fixed savings
        r#"
Resources:
  DevWebAcl:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: REGIONAL
      Rules:
        - Name: Rule1
        - Name: Rule2
        - Name: Rule3
"#,
        EnvTier::NonProd,
        Preset::Recommended,
        1,
        8.00
    )]
    #[case(
        // Prod CloudFront PriceClass_All + Prod WAFv2 WebACL -> compliant (0 findings)
        r#"
Resources:
  ProdCdn:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        PriceClass: PriceClass_All
  ProdWebAcl:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: CLOUDFRONT
      Rules:
        - Name: Rule1
"#,
        EnvTier::Prod,
        Preset::Recommended,
        0,
        0.0
    )]
    fn test_cf_001_cloudfront_and_waf(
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

        check_cloudfront_and_waf(&cfn, &rule_config, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
