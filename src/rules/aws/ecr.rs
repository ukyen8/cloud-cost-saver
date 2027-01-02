use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{extract_intrinsic, AWSResourceType, CloudFormation};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::EcrViolation;

/// ECR-001: Flag AWS::ECR::Repository resources missing a LifecyclePolicy.
pub fn check_ecr_lifecycle_policy<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::ECRRepository) {
            continue;
        }

        let has_policy = resource
            .properties
            .as_ref()
            .and_then(|p| p.get("LifecyclePolicy"))
            .is_some_and(|lp| {
                if extract_intrinsic(lp).is_some() {
                    return true;
                }
                match lp.get("LifecyclePolicyText") {
                    Some(serde_yaml::Value::String(s)) => !s.trim().is_empty(),
                    Some(serde_yaml::Value::Null) | None => false,
                    Some(_) => true,
                }
            });

        if !has_policy {
            let path: &[&str] = if resource
                .properties
                .as_ref()
                .is_some_and(|p| p.contains_key("LifecyclePolicy"))
            {
                &[key, "Properties", "LifecyclePolicy"]
            } else {
                &[key]
            };

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(EcrViolation::MissingLifecyclePolicy),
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
        // Bare ECR repository without LifecyclePolicy -> flagged
        r#"
Resources:
  AppRepo:
    Type: AWS::ECR::Repository
"#,
        1
    )]
    #[case(
        // ECR repository with scan on push but no LifecyclePolicy -> flagged
        r#"
Resources:
  AppRepo:
    Type: AWS::ECR::Repository
    Properties:
      ImageScanningConfiguration:
        ScanOnPush: true
"#,
        1
    )]
    #[case(
        // ECR repository with valid LifecyclePolicyText -> compliant
        r#"
Resources:
  CleanRepo:
    Type: AWS::ECR::Repository
    Properties:
      LifecyclePolicy:
        LifecyclePolicyText: '{"rules":[{"rulePriority":1,"selection":{"tagStatus":"untagged","countType":"sinceImagePushed","countUnit":"days","countNumber":7},"action":{"type":"expire"}}]}'
"#,
        0
    )]
    fn test_ecr_001_lifecycle_policy(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_ecr_lifecycle_policy(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }
}
