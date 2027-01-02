use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, extract_intrinsic, value_as_u64, AWSResourceType, CloudFormation,
};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::SqsViolation;

/// SQS-001: Flag short polling (`ReceiveMessageWaitTimeSeconds` omitted or 0) on active queues
/// and KMS-encrypted queues keeping `KmsDataKeyReusePeriodSeconds < 3600` (default 300s).
pub fn check_sqs_queues<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Collect queues referenced purely as Dead-Letter Queue (DLQ) targets so we don't flag short-polling on unpolled DLQs
    let mut dlq_texts = Vec::new();
    let mut dlq_refs = Vec::new();
    for resource in resources.values() {
        let Some(props) = &resource.properties else {
            continue;
        };
        if let Some(redrive) = props.get("RedrivePolicy") {
            if let Some(target) = redrive.get("deadLetterTargetArn") {
                collect_text_and_refs(target, &mut dlq_texts, &mut dlq_refs);
            } else {
                collect_text_and_refs(redrive, &mut dlq_texts, &mut dlq_refs);
            }
        }
        if let Some(dlc) = props.get("DeadLetterConfig") {
            collect_text_and_refs(dlc, &mut dlq_texts, &mut dlq_refs);
        }
    }

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::SQSQueue) {
            continue;
        }

        let props = resource.properties.as_ref();
        let queue_name = props
            .and_then(|p| p.get("QueueName"))
            .and_then(|v| v.as_str());

        let is_dlq = dlq_refs.iter().any(|r| r == key)
            || dlq_texts
                .iter()
                .any(|t| t.contains(key.as_str()) || queue_name.is_some_and(|qn| t.contains(qn)));

        // 1. Short polling check (skip DLQ targets)
        if !is_dlq {
            let wait_val = props.and_then(|p| p.get("ReceiveMessageWaitTimeSeconds"));
            let is_short_polling = match wait_val {
                None => true,
                Some(val) if extract_intrinsic(val).is_some() => false,
                Some(val) => value_as_u64(val) == Some(0),
            };

            if is_short_polling {
                let path: &[&str] =
                    if props.is_some_and(|p| p.contains_key("ReceiveMessageWaitTimeSeconds")) {
                        &[key, "Properties", "ReceiveMessageWaitTimeSeconds"]
                    } else {
                        &[key]
                    };
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(SqsViolation::ShortPolling),
                    key,
                    path,
                );
            }
        }

        // 2. KMS data key reuse period check (applies whenever KmsMasterKeyId is configured)
        let has_kms_key = props
            .and_then(|p| p.get("KmsMasterKeyId"))
            .is_some_and(|k| match k {
                serde_yaml::Value::String(s) => !s.trim().is_empty(),
                serde_yaml::Value::Null => false,
                _ => true,
            });

        if has_kms_key {
            let reuse_val = props.and_then(|p| p.get("KmsDataKeyReusePeriodSeconds"));
            let short_reuse_secs = match reuse_val {
                None => Some(300),
                Some(val) if extract_intrinsic(val).is_some() => None,
                Some(val) => value_as_u64(val).filter(|&secs| secs < 3600),
            };

            if let Some(current_seconds) = short_reuse_secs {
                let path: &[&str] =
                    if props.is_some_and(|p| p.contains_key("KmsDataKeyReusePeriodSeconds")) {
                        &[key, "Properties", "KmsDataKeyReusePeriodSeconds"]
                    } else {
                        &[key, "Properties", "KmsMasterKeyId"]
                    };

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(SqsViolation::ShortKmsDataKeyReusePeriod { current_seconds }),
                    key,
                    path,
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
        // Bare SQS queue (defaults to ReceiveMessageWaitTimeSeconds: 0) -> flagged
        r#"
Resources:
  OrdersQueue:
    Type: AWS::SQS::Queue
"#,
        1
    )]
    #[case(
        // Long-polling queue + DLQ -> 0 findings (DLQ exempted from short-polling check)
        r#"
Resources:
  OrdersDlq:
    Type: AWS::SQS::Queue
  OrdersQueue:
    Type: AWS::SQS::Queue
    Properties:
      ReceiveMessageWaitTimeSeconds: 20
      RedrivePolicy:
        deadLetterTargetArn: !GetAtt OrdersDlq.Arn
        maxReceiveCount: 5
"#,
        0
    )]
    #[case(
        // KMS-encrypted queue with long polling but default 300s KmsDataKeyReusePeriodSeconds -> flagged
        r#"
Resources:
  EncryptedQueue:
    Type: AWS::SQS::Queue
    Properties:
      ReceiveMessageWaitTimeSeconds: 20
      KmsMasterKeyId: alias/orders-key
"#,
        1
    )]
    #[case(
        // KMS-encrypted queue with long polling and 86400s key reuse -> compliant
        r#"
Resources:
  OptimizedEncryptedQueue:
    Type: AWS::SQS::Queue
    Properties:
      ReceiveMessageWaitTimeSeconds: 20
      KmsMasterKeyId: alias/orders-key
      KmsDataKeyReusePeriodSeconds: 86400
"#,
        0
    )]
    fn test_sqs_001_polling_and_kms_reuse(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_sqs_queues(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }
}
