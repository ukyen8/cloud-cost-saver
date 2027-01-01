use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{collect_text_and_refs, AWSResourceType, CloudFormation};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::SecretsViolation;

/// SEC-001: Flag non-rotating AWS::SecretsManager::Secret resources ($0.40/mo per secret)
/// where free SSM Parameter Store Standard ($0.00/mo) applies.
pub fn check_static_secrets_to_ssm<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let mut exempt_texts = Vec::new();
    let mut exempt_refs = Vec::new();

    for resource in resources.values() {
        if matches!(
            resource.type_,
            AWSResourceType::SecretsManagerRotationSchedule
                | AWSResourceType::SecretsManagerResourcePolicy
        ) {
            if let Some(secret_id) = resource.properties.as_ref().and_then(|p| p.get("SecretId")) {
                collect_text_and_refs(secret_id, &mut exempt_texts, &mut exempt_refs);
            }
        }
    }

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::SecretsManagerSecret) {
            continue;
        }

        if let Some(props) = &resource.properties {
            // Multi-region replication requires Secrets Manager
            if props
                .get("ReplicaRegions")
                .and_then(|r| r.as_sequence())
                .is_some_and(|seq| !seq.is_empty())
            {
                continue;
            }

            // SSM Parameter Store Standard tier has a 4 KB value limit
            if props
                .get("SecretString")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.len() > 4096)
            {
                continue;
            }
        }

        let secret_name = resource
            .properties
            .as_ref()
            .and_then(|p| p.get("Name"))
            .and_then(|v| v.as_str());

        let is_exempt = exempt_refs.iter().any(|r| r == key)
            || exempt_texts
                .iter()
                .any(|t| t == key.as_str() || secret_name.is_some_and(|name| t.contains(name)));

        if is_exempt {
            continue;
        }

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(SecretsViolation::StaticSecretToSsm),
            key,
            &[key],
        );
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
        // Static API key secret with no rotation -> flagged ($0.40/mo)
        r#"
Resources:
  StripeKeySecret:
    Type: AWS::SecretsManager::Secret
    Properties:
      Name: /app/stripe-api-key
"#,
        1,
        0.40
    )]
    #[case(
        // Rotating DB secret with RotationSchedule -> compliant
        r#"
Resources:
  DbSecret:
    Type: AWS::SecretsManager::Secret
    Properties:
      Name: /app/db-creds
  DbSecretRotation:
    Type: AWS::SecretsManager::RotationSchedule
    Properties:
      SecretId: !Ref DbSecret
      RotationRules:
        AutomaticallyAfterDays: 30
"#,
        0,
        0.0
    )]
    #[case(
        // Multi-region replicated secret -> compliant
        r#"
Resources:
  GlobalSecret:
    Type: AWS::SecretsManager::Secret
    Properties:
      ReplicaRegions:
        - Region: us-west-2
"#,
        0,
        0.0
    )]
    fn test_sec_001_static_secrets(
        #[case] yaml: &str,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_static_secrets_to_ssm(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
