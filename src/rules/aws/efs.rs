use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{extract_intrinsic, value_as_f64, AWSResourceType, CloudFormation};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::{round_cents, EfsViolation};

/// EFS-001: Flag AWS::EFS::FileSystem missing IA/Archive LifecyclePolicies
/// and non-prod ThroughputMode: provisioned ($6.00 per MB/s-mo fixed).
pub fn check_efs_cost_hygiene<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::EFSFileSystem) {
            continue;
        }

        let props = resource.properties.as_ref();

        // 1. Check LifecyclePolicies for TransitionToIA or TransitionToArchive
        let has_lifecycle = props
            .and_then(|p| p.get("LifecyclePolicies"))
            .is_some_and(|lp| {
                if extract_intrinsic(lp).is_some() {
                    return true;
                }
                lp.as_sequence().is_some_and(|seq| {
                    seq.iter().any(|item| {
                        item.get("TransitionToIA").is_some()
                            || item.get("TransitionToArchive").is_some()
                    })
                })
            });

        if !has_lifecycle {
            let path: &[&str] = if props.is_some_and(|p| p.contains_key("LifecyclePolicies")) {
                &[key, "Properties", "LifecyclePolicies"]
            } else {
                &[key]
            };

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(EfsViolation::MissingLifecyclePolicy),
                key,
                path,
            );
        }

        // 2. Non-prod ThroughputMode: provisioned ($6.00 per MB/s-mo fixed)
        if env_tier.is_non_prod() {
            let is_provisioned = props
                .and_then(|p| p.get("ThroughputMode"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("provisioned"));

            if is_provisioned {
                let mibps = props
                    .and_then(|p| p.get("ProvisionedThroughputInMibps"))
                    .and_then(value_as_f64);
                let fixed_savings = mibps.filter(|m| *m > 0.0).map(|m| round_cents(m * 6.00));

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(EfsViolation::NonProdProvisionedThroughput {
                        mibps,
                        fixed_savings,
                    }),
                    key,
                    &[key, "Properties", "ThroughputMode"],
                );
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
        // Bare EFS FileSystem -> 1 finding (missing IA/Archive LifecyclePolicies)
        r#"
Resources:
  SharedFs:
    Type: AWS::EFS::FileSystem
"#,
        EnvTier::Prod,
        1,
        0.0
    )]
    #[case(
        // Prod EFS with TransitionToIA and ThroughputMode: provisioned -> 0 findings in Prod
        r#"
Resources:
  ProdFs:
    Type: AWS::EFS::FileSystem
    Properties:
      ThroughputMode: provisioned
      ProvisionedThroughputInMibps: 50
      LifecyclePolicies:
        - TransitionToIA: AFTER_30_DAYS
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    #[case(
        // Non-prod EFS with TransitionToIA and 50 MiB/s provisioned throughput -> 1 finding ($300.00/mo)
        r#"
Resources:
  DevFs:
    Type: AWS::EFS::FileSystem
    Properties:
      ThroughputMode: provisioned
      ProvisionedThroughputInMibps: 50
      LifecyclePolicies:
        - TransitionToIA: AFTER_30_DAYS
"#,
        EnvTier::NonProd,
        1,
        300.00
    )]
    fn test_efs_001_lifecycle_and_throughput(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_efs_cost_hygiene(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
