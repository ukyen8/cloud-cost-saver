use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_bool, value_as_f64, value_as_u64, AWSResourceType,
    CloudFormation,
};
use crate::parsers::config::{RuleConfig, RuleType};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::LambdaViolation;

pub fn check_lambda_missing_tag<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let target_tags = rule_config
        .get_rule(RuleType::LAMBDA_003)
        .and_then(|rule_type| rule_type.config_detail.get_values());

    if let Some(resources) = &cloudformation.resources {
        for (key, resource) in resources {
            if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
                &resource.type_
            {
                let tags = resource.properties.as_ref().and_then(|p| p.get("Tags"));

                if let Some(tags) = tags {
                    let tag_exists = match target_tags {
                        Some(targets) if !targets.is_empty() => {
                            targets.iter().any(|target| has_tag(tags, target))
                        }
                        _ => has_any_tag(tags),
                    };

                    if !tag_exists {
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(LambdaViolation::MissingTag),
                            key,
                            &[key, "Properties", "Tags"],
                        );
                    }
                } else {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(LambdaViolation::MissingTag),
                        key,
                        &[key],
                    );
                }
            }
        }
    }
}

/// Checks if `tags` contains `target_tag` in either:
/// - CloudFormation format: `[{ Key: "CostCenter", Value: "eng" }]`
/// - SAM format: `{ CostCenter: "eng" }`
/// - Legacy single-key sequence format: `[{ "tag1": "value1" }]`
fn has_tag(tags: &serde_yaml::Value, target_tag: &str) -> bool {
    if let Some(map) = tags.as_mapping() {
        return map.contains_key(serde_yaml::Value::String(target_tag.to_string()));
    }

    if let Some(seq) = tags.as_sequence() {
        return seq.iter().any(|item| {
            let Some(m) = item.as_mapping() else {
                return false;
            };
            // Standard CloudFormation tag object: { Key: "...", Value: "..." }
            if let Some(key_val) = m
                .get(serde_yaml::Value::String("Key".to_string()))
                .and_then(|v| v.as_str())
            {
                if key_val == target_tag {
                    return true;
                }
            }
            // Legacy fixture format: - "tag1": "value1"
            m.contains_key(serde_yaml::Value::String(target_tag.to_string()))
        });
    }

    false
}

fn has_any_tag(tags: &serde_yaml::Value) -> bool {
    if let Some(map) = tags.as_mapping() {
        return !map.is_empty();
    }
    if let Some(seq) = tags.as_sequence() {
        return !seq.is_empty();
    }
    false
}

pub fn check_lambda_architecture_arm<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    if let Some(resources) = &cloudformation.resources {
        for (key, resource) in resources {
            if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
                &resource.type_
            {
                if let Some(properties) = &resource.properties {
                    if let Some(architectures) = properties.get("Architectures") {
                        let is_arm64 = architectures.as_sequence().is_some_and(|v| {
                            v.iter().any(|arch| {
                                arch.as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("arm64"))
                            })
                        });
                        if !is_arm64 {
                            report_violation(
                                cloudformation,
                                error_reporter,
                                line_marker,
                                Box::new(LambdaViolation::ARMArchitecture),
                                key,
                                &[key, "Properties", "Architectures"],
                            );
                        }
                    } else {
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(LambdaViolation::ARMArchitecture),
                            key,
                            &[key],
                        );
                    }
                }
            }
        }
    }
}

struct ExplicitLogGroup {
    exact_name: Option<String>,
    texts: Vec<String>,
    refs: Vec<String>,
}

impl ExplicitLogGroup {
    fn matches_lambda(
        &self,
        logical_id: &str,
        function_name_exact: Option<&str>,
        function_name_texts: &[String],
    ) -> bool {
        // 1. Direct match against explicit FunctionName: "/aws/lambda/<FunctionName>"
        if let Some(fn_name) = function_name_exact {
            let expected = format!("/aws/lambda/{}", fn_name);
            if self.exact_name.as_deref() == Some(expected.as_str())
                || self.texts.iter().any(|t| t == &expected)
            {
                return true;
            }
        }

        // 2. Match against template/intrinsic FunctionName fragments
        for fn_text in function_name_texts {
            let expected = format!("/aws/lambda/{}", fn_text);
            if self.texts.iter().any(|t| t.contains(&expected)) {
                return true;
            }
        }

        // 3. Match `/aws/lambda/` combined with a reference to the Lambda's logical ID
        //    e.g., `!Sub "/aws/lambda/${MyLambda}"` or `{"Fn::Join": ["", ["/aws/lambda/", {"Ref": "MyLambda"}]]}`
        let has_lambda_prefix = self
            .texts
            .iter()
            .any(|t| t.contains("/aws/lambda/") || t == "/aws/lambda");
        if has_lambda_prefix && self.refs.iter().any(|r| r == logical_id) {
            return true;
        }

        // 4. Direct match against `/aws/lambda/<LogicalId>`
        let expected_logical = format!("/aws/lambda/{}", logical_id);
        self.exact_name.as_deref() == Some(expected_logical.as_str())
            || self.texts.iter().any(|t| t == &expected_logical)
    }
}

pub fn check_lambda_missing_log_group<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Collect explicit AWS::Logs::LogGroup and CDK Custom::LogRetention resources
    let mut explicit_log_groups: Vec<ExplicitLogGroup> = Vec::new();
    for resource in resources.values() {
        let is_log_group = match &resource.type_ {
            AWSResourceType::CloudWatch => true,
            AWSResourceType::CustomLogRetention => resource
                .properties
                .as_ref()
                .and_then(|p| p.get("RetentionInDays"))
                .is_some(),
            _ => false,
        };

        if is_log_group {
            if let Some(lg_name) = resource
                .properties
                .as_ref()
                .and_then(|p| p.get("LogGroupName"))
            {
                let mut texts = Vec::new();
                let mut refs = Vec::new();
                collect_text_and_refs(lg_name, &mut texts, &mut refs);
                explicit_log_groups.push(ExplicitLogGroup {
                    exact_name: lg_name.as_str().map(|s| s.to_string()),
                    texts,
                    refs,
                });
            }
        }
    }

    for (key, resource) in resources {
        if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
            &resource.type_
        {
            if let Some(properties) = &resource.properties {
                // 1. Check LoggingConfig.LogGroup
                if let Some(logging_config) = properties.get("LoggingConfig") {
                    if logging_config
                        .as_mapping()
                        .is_some_and(|m| m.contains_key("LogGroup"))
                    {
                        continue;
                    }
                }

                // 2. Check explicit AWS::Logs::LogGroup (or CDK Custom::LogRetention) matching /aws/lambda/<FunctionName>
                let fn_name_prop = properties.get("FunctionName");
                let fn_name_exact = fn_name_prop.and_then(|v| v.as_str());
                let mut fn_name_texts = Vec::new();
                let mut fn_name_refs = Vec::new();
                if let Some(val) = fn_name_prop {
                    collect_text_and_refs(val, &mut fn_name_texts, &mut fn_name_refs);
                }

                let has_explicit_log_group = explicit_log_groups
                    .iter()
                    .any(|lg| lg.matches_lambda(key, fn_name_exact, &fn_name_texts));

                if has_explicit_log_group {
                    continue;
                }

                let path: &[&str] = if properties.contains_key("LoggingConfig") {
                    &[key, "Properties", "LoggingConfig"]
                } else {
                    &[key]
                };

                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(LambdaViolation::MissingLogGroup),
                    key,
                    path,
                );
            }
        }
    }
}

pub fn check_lambda_maxmimum_retry_attempts<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let max_retry_attempts_config = rule_config
        .get_rule(RuleType::LAMBDA_004)
        .and_then(|rule_type| rule_type.config_detail.get_threshold_int())
        .unwrap_or(0);

    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Track Lambda logical IDs / names that already have a standalone AWS::Lambda::EventInvokeConfig
    let mut configured_functions: Vec<(Vec<String>, Vec<String>)> = Vec::new();

    // 1. Check standalone AWS::Lambda::EventInvokeConfig resources (CFN / CDK)
    for (key, resource) in resources {
        if let AWSResourceType::LambdaEventInvokeConfig = &resource.type_ {
            if let Some(properties) = &resource.properties {
                if let Some(fn_name) = properties.get("FunctionName") {
                    let mut texts = Vec::new();
                    let mut refs = Vec::new();
                    collect_text_and_refs(fn_name, &mut texts, &mut refs);
                    configured_functions.push((texts, refs));
                }

                if let Some(max_retries_val) = properties.get("MaximumRetryAttempts") {
                    if let Some(v) = value_as_u64(max_retries_val) {
                        if v > max_retry_attempts_config {
                            report_violation(
                                cloudformation,
                                error_reporter,
                                line_marker,
                                Box::new(LambdaViolation::MaximumRetryAttempts),
                                key,
                                &[key, "Properties", "MaximumRetryAttempts"],
                            );
                        }
                    }
                } else if 2 > max_retry_attempts_config {
                    // Omitted MaximumRetryAttempts defaults to 2 in AWS
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(LambdaViolation::MaximumRetryAttempts),
                        key,
                        &[key, "Properties"],
                    );
                }
            }
        }
    }

    // 2. Check AWS::Serverless::Function resources
    for (key, resource) in resources {
        if let AWSResourceType::LambdaServerlessFunction = &resource.type_ {
            if let Some(properties) = &resource.properties {
                if let Some(event_invoke_config) = properties.get("EventInvokeConfig") {
                    if let Some(maximum_retry_attempts) =
                        event_invoke_config.get("MaximumRetryAttempts")
                    {
                        if let Some(v) = value_as_u64(maximum_retry_attempts) {
                            if v > max_retry_attempts_config {
                                report_violation(
                                    cloudformation,
                                    error_reporter,
                                    line_marker,
                                    Box::new(LambdaViolation::MaximumRetryAttempts),
                                    key,
                                    &[key, "Properties", "EventInvokeConfig"],
                                );
                            }
                        }
                    } else if 2 > max_retry_attempts_config {
                        // EventInvokeConfig present without MaximumRetryAttempts -> AWS defaults to 2
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(LambdaViolation::MaximumRetryAttempts),
                            key,
                            &[key, "Properties", "EventInvokeConfig"],
                        );
                    }
                } else if has_async_sam_event(properties) {
                    let fn_name = properties.get("FunctionName").and_then(|v| v.as_str());
                    let has_separate_config = configured_functions.iter().any(|(texts, refs)| {
                        refs.iter().any(|r| r == key)
                            || fn_name.is_some_and(|n| texts.iter().any(|t| t == n))
                    });

                    if !has_separate_config && 2 > max_retry_attempts_config {
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(LambdaViolation::MaximumRetryAttempts),
                            key,
                            &[key, "Properties", "Events"],
                        );
                    }
                }
            }
        }
    }
}

fn has_async_sam_event(properties: &std::collections::HashMap<String, serde_yaml::Value>) -> bool {
    let Some(events) = properties.get("Events").and_then(|e| e.as_mapping()) else {
        return false;
    };

    events.values().any(|ev| {
        ev.get("Type")
            .and_then(|t| t.as_str())
            .is_some_and(|event_type| {
                matches!(
                    event_type,
                    "SNS"
                        | "S3"
                        | "Schedule"
                        | "ScheduleV2"
                        | "CloudWatchEvent"
                        | "EventBridgeRule"
                )
            })
    })
}

fn powertools_log_level_rank(level: &str) -> Option<u8> {
    match level.trim().to_ascii_uppercase().as_str() {
        "DEBUG" => Some(0),
        "INFO" => Some(1),
        "WARNING" | "WARN" => Some(2),
        "ERROR" => Some(3),
        "CRITICAL" => Some(4),
        _ => None,
    }
}

pub fn check_lambda_powertools_environment_variables<L: LineMarker>(
    cloudformation: &CloudFormation,
    rule_config: &RuleConfig,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    if let Some(resources) = &cloudformation.resources {
        for (key, resource) in resources {
            if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
                &resource.type_
            {
                if let Some(variables) = resource
                    .properties
                    .as_ref()
                    .and_then(|props| props.get("Environment"))
                    .and_then(|env| env.get("Variables"))
                {
                    if let Some(rule_type) = rule_config.get_rule(RuleType::LAMBDA_005) {
                        if rule_type.enabled {
                            if let Some(target_log_level) = rule_type.config_detail.get_value() {
                                if let Some(actual_log_level) = variables
                                    .get("POWERTOOLS_LOG_LEVEL")
                                    .and_then(|v| v.as_str())
                                {
                                    let is_violation = match (
                                        powertools_log_level_rank(actual_log_level),
                                        powertools_log_level_rank(target_log_level),
                                    ) {
                                        (Some(actual_rank), Some(target_rank)) => {
                                            actual_rank < target_rank
                                        }
                                        _ => {
                                            !actual_log_level.eq_ignore_ascii_case(target_log_level)
                                        }
                                    };

                                    if is_violation {
                                        report_violation(
                                            cloudformation,
                                            error_reporter,
                                            line_marker,
                                            Box::new(LambdaViolation::PowertoolsLogLevel),
                                            key,
                                            &[key, "Properties", "Environment", "Variables"],
                                        );
                                    }
                                }
                            }
                        }
                    }

                    if let Some(rule_type) = rule_config.get_rule(RuleType::LAMBDA_006) {
                        if rule_type.enabled {
                            if let Some(powertools_logger_log_event) =
                                variables.get("POWERTOOLS_LOGGER_LOG_EVENT")
                            {
                                if value_as_bool(powertools_logger_log_event) == Some(true) {
                                    report_violation(
                                        cloudformation,
                                        error_reporter,
                                        line_marker,
                                        Box::new(LambdaViolation::PowertoolsLoggerLogEvent),
                                        key,
                                        &[key, "Properties", "Environment", "Variables"],
                                    );
                                }
                            }
                        }
                    }

                    if let Some(rule_type) = rule_config.get_rule(RuleType::LAMBDA_007) {
                        if rule_type.enabled {
                            let sample_rate_threshold =
                                rule_type.config_detail.get_threshold_float().unwrap_or(0.1);
                            if let Some(powertools_logger_sample_rate) =
                                variables.get("POWERTOOLS_LOGGER_SAMPLE_RATE")
                            {
                                if let Some(rate) = value_as_f64(powertools_logger_sample_rate) {
                                    if rate > sample_rate_threshold {
                                        report_violation(
                                            cloudformation,
                                            error_reporter,
                                            line_marker,
                                            Box::new(LambdaViolation::PowertoolsLoggerSampleRate),
                                            key,
                                            &[key, "Properties", "Environment", "Variables"],
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// LAMBDA-008: Check for VPC Gateway Endpoints
pub fn check_lambda_vpc_gateway_endpoints<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    workspace_has_gateway_endpoint: bool,
) {
    if workspace_has_gateway_endpoint || cloudformation.has_s3_or_dynamodb_gateway_endpoint() {
        return;
    }

    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let defines_local_vpc = cloudformation.defines_local_vpc();
    let is_cdk_stack = cloudformation.is_cdk_synthesized();

    let mut violation_candidates = Vec::new();
    for (key, resource) in resources {
        if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
            &resource.type_
        {
            if let Some(vpc_config) = resource
                .properties
                .as_ref()
                .and_then(|p| p.get("VpcConfig"))
            {
                // Skip multi-stack / imported VPCs not defined in the current template:
                // 1. Synthesized CDK stacks that do not define `AWS::EC2::VPC` / `Subnet` locally
                //    imported their VPC (`Vpc.fromLookup`, `Vpc.fromVpcAttributes`, or cross-stack `props.vpc`).
                // 2. CloudFormation / SAM templates whose `VpcConfig` imports external subnets via
                //    `Fn::ImportValue`, `{{resolve:ssm:...}}`, or template `Parameters` without a local VPC.
                if !defines_local_vpc
                    && (is_cdk_stack
                        || resource.cdk_path.is_some()
                        || vpc_config_imports_external_vpc(vpc_config, cloudformation))
                {
                    continue;
                }
                violation_candidates.push(key);
            }
        }
    }

    for key in violation_candidates {
        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(LambdaViolation::NoVPCGatewayEndpoint),
            key,
            &[key, "Properties", "VpcConfig"],
        );
    }
}

fn vpc_config_imports_external_vpc(
    vpc_config: &serde_yaml::Value,
    cloudformation: &CloudFormation,
) -> bool {
    if contains_import_value(vpc_config) {
        return true;
    }

    let mut texts = Vec::new();
    let mut refs = Vec::new();
    collect_text_and_refs(vpc_config, &mut texts, &mut refs);

    if texts
        .iter()
        .any(|t| t.contains("{{resolve:ssm") || t.trim().starts_with('/'))
    {
        return true;
    }

    if let Some(params) = &cloudformation.parameters {
        if refs.iter().any(|r| params.contains_key(r)) {
            return true;
        }
    }

    false
}

fn contains_import_value(value: &serde_yaml::Value) -> bool {
    if let Some((intrinsic, inner)) = crate::parsers::cfn::extract_intrinsic(value) {
        if intrinsic == "Fn::ImportValue" {
            return true;
        }
        return contains_import_value(inner);
    }
    match value {
        serde_yaml::Value::Sequence(seq) => seq.iter().any(contains_import_value),
        serde_yaml::Value::Mapping(map) => map.values().any(contains_import_value),
        _ => false,
    }
}

// LAMBDA-009: Check for Static Provisioned Concurrency without AutoScaling
pub fn check_lambda_provisioned_concurrency_autoscaling<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    if let Some(resources) = &cloudformation.resources {
        let mut static_provisioning: Vec<(&String, Option<&str>, u64, u64)> = Vec::new();

        for (key, resource) in resources {
            if let AWSResourceType::LambdaFunction | AWSResourceType::LambdaServerlessFunction =
                &resource.type_
            {
                if let Some(properties) = &resource.properties {
                    if let Some(conf) = properties.get("ProvisionedConcurrencyConfig") {
                        if let Some(val) = conf.get("ProvisionedConcurrentExecutions") {
                            let executions = value_as_u64(val).unwrap_or(0);
                            if executions > 0 {
                                let fn_name =
                                    properties.get("FunctionName").and_then(|v| v.as_str());
                                let memory_mb = properties
                                    .get("MemorySize")
                                    .and_then(value_as_u64)
                                    .unwrap_or(128);
                                static_provisioning.push((key, fn_name, executions, memory_mb));
                            }
                        }
                    }
                }
            }
        }

        let mut scaled_texts: Vec<String> = Vec::new();
        let mut scaled_refs: Vec<String> = Vec::new();
        for resource in resources.values() {
            if let AWSResourceType::ApplicationAutoScalingScalableTarget = &resource.type_ {
                if let Some(properties) = &resource.properties {
                    let dimension = properties
                        .get("ScalableDimension")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");

                    if dimension == "lambda:function:ProvisionedConcurrency" {
                        if let Some(resource_id) = properties.get("ResourceId") {
                            collect_text_and_refs(resource_id, &mut scaled_texts, &mut scaled_refs);
                        }
                    }
                }
            }
        }

        for (key, fn_name, executions, memory_mb) in static_provisioning {
            let is_scaled = scaled_refs.iter().any(|r| r == key)
                || scaled_texts.iter().any(|t| {
                    t.contains(key.as_str()) || fn_name.is_some_and(|name| t.contains(name))
                });

            if !is_scaled {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(
                        LambdaViolation::StaticProvisionedConcurrencyWithoutAutoScaling {
                            executions,
                            memory_mb,
                        },
                    ),
                    key,
                    &[key, "Properties", "ProvisionedConcurrencyConfig"],
                );
            }
        }
    }
}

/// LAMBDA-010: Flag AWS::Lambda::EventSourceMapping (and SAM SQS/Kinesis/DynamoDB Events)
/// using BatchSize: 1 or omitting free pre-invocation FilterCriteria.
pub fn check_lambda_event_source_mappings<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        match &resource.type_ {
            AWSResourceType::LambdaEventSourceMapping => {
                let props = resource.properties.as_ref();
                if props.and_then(|p| p.get("Enabled")).and_then(value_as_bool) == Some(false) {
                    continue;
                }

                let batch_size_one = props
                    .and_then(|p| p.get("BatchSize"))
                    .and_then(value_as_u64)
                    == Some(1);
                let has_filter_criteria = props
                    .and_then(|p| p.get("FilterCriteria"))
                    .is_some_and(filter_criteria_is_configured);
                let missing_filter_criteria = !has_filter_criteria;

                if batch_size_one || missing_filter_criteria {
                    let path: &[&str] = if batch_size_one {
                        &[key, "Properties", "BatchSize"]
                    } else {
                        &[key]
                    };
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(LambdaViolation::EventSourceMappingTuning {
                            batch_size_one,
                            missing_filter_criteria,
                        }),
                        key,
                        path,
                    );
                }
            }
            AWSResourceType::LambdaServerlessFunction => {
                let Some(events) = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("Events"))
                    .and_then(|e| e.as_mapping())
                else {
                    continue;
                };

                for (ev_key, ev) in events {
                    let Some(ev_type) = ev.get("Type").and_then(|t| t.as_str()) else {
                        continue;
                    };
                    if !matches!(
                        ev_type.to_ascii_uppercase().as_str(),
                        "SQS" | "KINESIS" | "DYNAMODB"
                    ) {
                        continue;
                    }

                    let ev_props = ev.get("Properties");
                    if ev_props
                        .and_then(|p| p.get("Enabled"))
                        .and_then(value_as_bool)
                        == Some(false)
                    {
                        continue;
                    }

                    let batch_size_one = ev_props
                        .and_then(|p| p.get("BatchSize"))
                        .and_then(value_as_u64)
                        == Some(1);
                    let has_filter_criteria = ev_props
                        .and_then(|p| p.get("FilterCriteria"))
                        .is_some_and(filter_criteria_is_configured);
                    let missing_filter_criteria = !has_filter_criteria;

                    if batch_size_one || missing_filter_criteria {
                        let ev_name = ev_key.as_str().unwrap_or("");
                        let path_vec: Vec<&str> = if !ev_name.is_empty() {
                            vec![key, "Properties", "Events", ev_name]
                        } else {
                            vec![key, "Properties", "Events"]
                        };
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(LambdaViolation::EventSourceMappingTuning {
                                batch_size_one,
                                missing_filter_criteria,
                            }),
                            key,
                            &path_vec,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn filter_criteria_is_configured(fc: &serde_yaml::Value) -> bool {
    if crate::parsers::cfn::extract_intrinsic(fc).is_some() {
        return true;
    }
    fc.get("Filters")
        .and_then(|f| f.as_sequence())
        .is_some_and(|seq| !seq.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // Single-stack VPC + Lambda without Gateway Endpoints -> flagged (1)
        r#"
Resources:
  AppVpc:
    Type: AWS::EC2::VPC
    Properties:
      CidrBlock: 10.0.0.0/16
  WorkerFn:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      VpcConfig:
        SubnetIds: [sub-1]
"#,
        "template.yaml",
        false,
        1
    )]
    #[case(
        // Sibling CDK stack already defines S3/DynamoDB Gateway Endpoint -> 0 false positives
        r#"
Resources:
  AppVpc:
    Type: AWS::EC2::VPC
    Properties:
      CidrBlock: 10.0.0.0/16
  WorkerFn:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      VpcConfig:
        SubnetIds: [sub-1]
"#,
        "AppStack.template.yaml",
        true,
        0
    )]
    #[case(
        // CDK AppStack importing external VPC (no AWS::EC2::VPC in stack) -> 0 false positives
        r#"{
  "Resources": {
    "ImportedVpcFn1234": {
      "Type": "AWS::Lambda::Function",
      "Metadata": { "aws:cdk:path": "AppStack/ImportedVpcFn/Resource" },
      "Properties": {
        "Handler": "index.handler",
        "VpcConfig": {
          "SubnetIds": ["subnet-from-lookup-1", "subnet-from-lookup-2"],
          "SecurityGroupIds": ["sg-from-lookup"]
        }
      }
    }
  }
}"#,
        "AppStack.template.json",
        false,
        0
    )]
    #[case(
        // CloudFormation stack importing subnets via Fn::ImportValue -> 0 false positives
        r#"
Resources:
  CrossStackFn:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      VpcConfig:
        SubnetIds:
          - !ImportValue NetworkStack-PrivateSubnet1
        SecurityGroupIds:
          - !ImportValue NetworkStack-AppSg
"#,
        "app.yaml",
        false,
        0
    )]
    #[case(
        // CloudFormation stack importing subnets via external Parameter -> 0 false positives
        r#"
Parameters:
  SharedSubnets:
    Type: List<AWS::EC2::Subnet::Id>
Resources:
  ParamVpcFn:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
      VpcConfig:
        SubnetIds: !Ref SharedSubnets
"#,
        "app.yaml",
        false,
        0
    )]
    fn test_lambda_008_multistack_and_imported_vpc(
        #[case] source: &str,
        #[case] file_name: &str,
        #[case] workspace_has_gateway_endpoint: bool,
        #[case] expected_count: usize,
    ) {
        let is_json = file_name.ends_with(".json");
        let mut cfn = parse_cloudformation_str(source, file_name).unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(source, is_json);
        let mut reporter = ErrorReporter::new(file_name);

        check_lambda_vpc_gateway_endpoints(
            &cfn,
            &mut reporter,
            &lm,
            workspace_has_gateway_endpoint,
        );
        assert_eq!(reporter.len(), expected_count);
    }

    #[rstest]
    #[case(
        // EventSourceMapping with BatchSize: 1 and no FilterCriteria -> 1 finding
        r#"
Resources:
  SqsMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      EventSourceArn: arn:aws:sqs:us-east-1:123456789012:orders
      FunctionName: !Ref OrdersFn
      BatchSize: 1
"#,
        1
    )]
    #[case(
        // EventSourceMapping with BatchSize: 10 and FilterCriteria -> compliant (0 findings)
        r#"
Resources:
  FilteredMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      EventSourceArn: arn:aws:sqs:us-east-1:123456789012:orders
      FunctionName: !Ref OrdersFn
      BatchSize: 10
      FunctionResponseTypes: [ReportBatchItemFailures]
      FilterCriteria:
        Filters:
          - Pattern: '{"body":{"type":["CREATED"]}}'
"#,
        0
    )]
    #[case(
        // SAM Function with SQS event missing FilterCriteria -> 1 finding
        r#"
Resources:
  OrdersConsumer:
    Type: AWS::Serverless::Function
    Properties:
      Handler: index.handler
      Events:
        FromQueue:
          Type: SQS
          Properties:
            Queue: arn:aws:sqs:us-east-1:123456789012:orders
            BatchSize: 1
"#,
        1
    )]
    fn test_lambda_010_event_source_mapping(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_lambda_event_source_mappings(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }
}
