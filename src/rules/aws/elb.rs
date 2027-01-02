use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{collect_text_and_refs, AWSResourceType, CloudFormation};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::ElbViolation;
use std::collections::{HashMap, HashSet};

/// ELB-001: Flag legacy Classic Load Balancers (`AWS::ElasticLoadBalancing::LoadBalancer`)
/// and redundant non-prod Application Load Balancers (`~$16.43/mo` fixed floor).
pub fn check_load_balancers<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
    prior_non_prod_albs: usize,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Map TargetGroup logical ID -> whether it is a `TargetType: lambda` target group
    let mut target_group_is_lambda: HashMap<&str, bool> = HashMap::new();
    for (key, resource) in resources {
        if matches!(resource.type_, AWSResourceType::ElbV2TargetGroup) {
            let is_lambda = resource
                .properties
                .as_ref()
                .and_then(|p| p.get("TargetType"))
                .and_then(|v| v.as_str())
                .is_some_and(|tt| tt.trim().eq_ignore_ascii_case("lambda"));
            target_group_is_lambda.insert(key.as_str(), is_lambda);
        }
    }

    // Map ALB logical ID -> attached TargetGroup logical IDs via AWS::ElasticLoadBalancingV2::Listener
    let mut alb_attached_tgs: HashMap<String, HashSet<String>> = HashMap::new();
    for resource in resources.values() {
        if !matches!(resource.type_, AWSResourceType::ElbV2Listener) {
            continue;
        }
        let Some(props) = &resource.properties else {
            continue;
        };
        let Some(lb_arn) = props.get("LoadBalancerArn") else {
            continue;
        };
        let mut lb_texts = Vec::new();
        let mut lb_refs = Vec::new();
        collect_text_and_refs(lb_arn, &mut lb_texts, &mut lb_refs);

        let mut tg_texts = Vec::new();
        let mut tg_refs = Vec::new();
        if let Some(actions) = props.get("DefaultActions") {
            collect_text_and_refs(actions, &mut tg_texts, &mut tg_refs);
        }

        for lb_ref in lb_refs {
            let entry = alb_attached_tgs.entry(lb_ref).or_default();
            for tg_ref in &tg_refs {
                if target_group_is_lambda.contains_key(tg_ref.as_str()) {
                    entry.insert(tg_ref.clone());
                }
            }
        }
    }

    let mut non_prod_alb_index = 0usize;

    for (key, resource) in resources {
        match &resource.type_ {
            AWSResourceType::ClassicLoadBalancer => {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(ElbViolation::ClassicLoadBalancer {
                        is_non_prod: env_tier.is_non_prod(),
                    }),
                    key,
                    &[key],
                );
            }
            AWSResourceType::ElbV2LoadBalancer if env_tier.is_non_prod() => {
                let lb_type = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("Type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("application");
                if !lb_type.trim().eq_ignore_ascii_case("application") {
                    continue;
                }

                let lambda_only_targets = alb_attached_tgs.get(key.as_str()).is_some_and(|tgs| {
                    !tgs.is_empty()
                        && tgs.iter().all(|tg| {
                            target_group_is_lambda
                                .get(tg.as_str())
                                .copied()
                                .unwrap_or(false)
                        })
                });

                let current_idx = prior_non_prod_albs + non_prod_alb_index;
                non_prod_alb_index += 1;

                if lambda_only_targets {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(ElbViolation::RedundantNonProdAlb {
                            lambda_only_targets: true,
                        }),
                        key,
                        &[key],
                    );
                } else if current_idx >= 1 {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(ElbViolation::RedundantNonProdAlb {
                            lambda_only_targets: false,
                        }),
                        key,
                        &[key],
                    );
                }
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
        // Classic Load Balancer in prod -> flagged ($1.83/mo 1:1 floor cut)
        r#"
Resources:
  LegacyClb:
    Type: AWS::ElasticLoadBalancing::LoadBalancer
    Properties:
      AvailabilityZones: [us-east-1a]
"#,
        EnvTier::Prod,
        0,
        1,
        1.83
    )]
    #[case(
        // Classic Load Balancer in non-prod -> flagged ($18.25/mo fixed floor)
        r#"
Resources:
  DevClb:
    Type: AWS::ElasticLoadBalancing::LoadBalancer
    Properties:
      AvailabilityZones: [us-east-1a]
"#,
        EnvTier::NonProd,
        0,
        1,
        18.25
    )]
    #[case(
        // Two per-service ALBs in non-prod -> keeps 1 shared baseline ALB, flags 2nd ($16.43/mo)
        r#"
Resources:
  AuthAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
  OrdersAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
"#,
        EnvTier::NonProd,
        0,
        1,
        16.43
    )]
    #[case(
        // Single shared ALB in non-prod (no prior sibling ALBs) -> compliant (0 findings)
        r#"
Resources:
  SharedDevAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
"#,
        EnvTier::NonProd,
        0,
        0,
        0.0
    )]
    #[case(
        // Non-prod ALB in second sibling CDK stack when stack 1 already provisioned an ALB -> flagged ($16.43/mo)
        r#"
Resources:
  SecondStackDevAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
"#,
        EnvTier::NonProd,
        1,
        1,
        16.43
    )]
    #[case(
        // Non-prod ALB fronting exclusively Lambda TargetGroup -> flagged ($16.43/mo)
        r#"
Resources:
  LambdaAlb:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Type: application
  LambdaTg:
    Type: AWS::ElasticLoadBalancingV2::TargetGroup
    Properties:
      TargetType: lambda
  AlbListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      LoadBalancerArn: !Ref LambdaAlb
      Port: 80
      Protocol: HTTP
      DefaultActions:
        - Type: forward
          TargetGroupArn: !Ref LambdaTg
"#,
        EnvTier::NonProd,
        0,
        1,
        16.43
    )]
    fn test_elb_001_load_balancers(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] prior_non_prod_albs: usize,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_load_balancers(&cfn, &mut reporter, &lm, env_tier, prior_non_prod_albs);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
