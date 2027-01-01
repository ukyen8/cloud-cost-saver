use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{value_as_u64, AWSResourceType, CloudFormation};
use crate::parsers::config::{RuleConfig, RuleType};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::CloudWatchViolation;

pub fn check_cloudwatch_log_group_retention<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    if let Some(resources) = &cloudformation.resources {
        for (key, resource) in resources {
            if let AWSResourceType::CloudWatch = &resource.type_ {
                let retention = resource
                    .properties
                    .as_ref()
                    .and_then(|props| props.get("RetentionInDays"));

                if let Some(retention) = retention {
                    if !rule_config.enabled(RuleType::CW_001) {
                        continue;
                    }
                    if let Some(log_retention_days) = rule_config.get_rule(RuleType::CW_001) {
                        if let Some(threshold) =
                            log_retention_days.config_detail.get_threshold_int()
                        {
                            if let Some(days) = value_as_u64(retention) {
                                if days > threshold {
                                    report_violation(
                                        cloudformation,
                                        error_reporter,
                                        line_marker,
                                        Box::new(CloudWatchViolation::LogRetentionTooLong {
                                            current_days: days,
                                            target_days: threshold,
                                        }),
                                        key,
                                        &[key, "Properties", "RetentionInDays"],
                                    );
                                }
                            }
                        }
                    }
                } else {
                    if !rule_config.enabled(RuleType::CW_002) {
                        continue;
                    }
                    let path: &[&str] = if resource.properties.is_some() {
                        &[key, "Properties"]
                    } else {
                        &[key]
                    };
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CloudWatchViolation::NoLogRetention),
                        key,
                        path,
                    );
                }
            }
        }
    }
}

pub fn check_cloudwatch_log_group_class<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    if let Some(resources) = &cloudformation.resources {
        for (key, resource) in resources {
            if let AWSResourceType::CloudWatch = &resource.type_ {
                let log_group_class = resource
                    .properties
                    .as_ref()
                    .and_then(|props| props.get("LogGroupClass"));

                if let Some(log_group_class) = log_group_class {
                    if log_group_class
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("STANDARD"))
                    {
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(CloudWatchViolation::InfrequentAccessLogGroupClass),
                            key,
                            &[key, "Properties", "LogGroupClass"],
                        );
                    }
                } else {
                    let path: &[&str] = if resource.properties.is_some() {
                        &[key, "Properties"]
                    } else {
                        &[key]
                    };
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(CloudWatchViolation::InfrequentAccessLogGroupClass),
                        key,
                        path,
                    );
                }
            }
        }
    }
}
