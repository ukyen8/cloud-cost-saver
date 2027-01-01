use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{AWSResourceType, CloudFormation};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::S3Violation;

/// S3-001: Flag versioned buckets missing NoncurrentVersionExpiration and
/// buckets missing AbortIncompleteMultipartUpload.
pub fn check_s3_lifecycle_hygiene<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::S3Bucket) {
            continue;
        }

        let props = resource.properties.as_ref();
        let is_versioned = props
            .and_then(|p| p.get("VersioningConfiguration"))
            .and_then(|vc| vc.get("Status"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("Enabled"));

        let mut has_abort_mpu = false;
        let mut has_noncurrent_expiry = false;

        if let Some(rules) = props
            .and_then(|p| p.get("LifecycleConfiguration"))
            .and_then(|lc| lc.get("Rules"))
            .and_then(|r| r.as_sequence())
        {
            for rule in rules {
                let is_enabled = rule
                    .get("Status")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("Enabled"));
                if !is_enabled {
                    continue;
                }

                if rule
                    .get("AbortIncompleteMultipartUpload")
                    .and_then(|a| a.get("DaysAfterInitiation"))
                    .is_some()
                {
                    has_abort_mpu = true;
                }

                if rule.get("NoncurrentVersionExpiration").is_some()
                    || rule.get("NoncurrentVersionExpirationInDays").is_some()
                {
                    has_noncurrent_expiry = true;
                }
            }
        }

        let missing_noncurrent_expiry = is_versioned && !has_noncurrent_expiry;
        let missing_abort_mpu = !has_abort_mpu;

        if missing_noncurrent_expiry || missing_abort_mpu {
            let path: &[&str] = if props.is_some_and(|p| p.contains_key("LifecycleConfiguration")) {
                &[key, "Properties", "LifecycleConfiguration"]
            } else if missing_noncurrent_expiry
                && props.is_some_and(|p| p.contains_key("VersioningConfiguration"))
            {
                &[key, "Properties", "VersioningConfiguration"]
            } else {
                &[key]
            };

            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(S3Violation::MissingLifecycleHygiene {
                    missing_noncurrent_expiry,
                    missing_abort_mpu,
                }),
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
        // Bare bucket without Properties -> missing AbortIncompleteMultipartUpload
        r#"
Resources:
  RawBucket:
    Type: AWS::S3::Bucket
"#,
        1
    )]
    #[case(
        // Versioned bucket with AbortIncompleteMultipartUpload but missing NoncurrentVersionExpiration -> flagged
        r#"
Resources:
  VersionedBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      LifecycleConfiguration:
        Rules:
          - Id: AbortMpu
            Status: Enabled
            AbortIncompleteMultipartUpload:
              DaysAfterInitiation: 7
"#,
        1
    )]
    #[case(
        // Versioned bucket with both NoncurrentVersionExpiration and AbortIncompleteMultipartUpload -> compliant
        r#"
Resources:
  CleanVersionedBucket:
    Type: AWS::S3::Bucket
    Properties:
      VersioningConfiguration:
        Status: Enabled
      LifecycleConfiguration:
        Rules:
          - Id: Hygiene
            Status: Enabled
            AbortIncompleteMultipartUpload:
              DaysAfterInitiation: 7
            NoncurrentVersionExpiration:
              NoncurrentDays: 30
"#,
        0
    )]
    fn test_s3_001_lifecycle(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_s3_lifecycle_hygiene(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }
}
