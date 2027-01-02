use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, extract_intrinsic, value_as_u64, AWSResourceType, CloudFormation,
};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::StepFunctionsViolation;

/// SFN-001: Flag AWS::StepFunctions::StateMachine / AWS::Serverless::StateMachine defaulting to
/// STANDARD ($25.00/1M state transitions) where EXPRESS ($1.00/1M + duration) may save up to 90%+.
/// Statically skips inline ASL definitions that explicitly use `.waitForTaskToken`, `.sync` job runs,
/// or timeouts/waits >= 300 seconds (5 minutes).
pub fn check_step_functions_express<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(
            resource.type_,
            AWSResourceType::StepFunctionsStateMachine | AWSResourceType::ServerlessStateMachine
        ) {
            continue;
        }

        let props = resource.properties.as_ref();
        let type_val = props.and_then(|p| {
            p.get("StateMachineType").or_else(|| {
                if matches!(resource.type_, AWSResourceType::ServerlessStateMachine) {
                    p.get("Type")
                } else {
                    None
                }
            })
        });

        if let Some(tv) = type_val {
            if extract_intrinsic(tv).is_some() {
                continue;
            }
            if tv
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("EXPRESS"))
            {
                continue;
            }
        }

        if let Some(p) = props {
            if asl_requires_standard_workflow(p) {
                continue;
            }
        }

        let path: &[&str] = if props.is_some_and(|p| p.contains_key("StateMachineType")) {
            &[key, "Properties", "StateMachineType"]
        } else if matches!(resource.type_, AWSResourceType::ServerlessStateMachine)
            && props.is_some_and(|p| p.contains_key("Type"))
        {
            &[key, "Properties", "Type"]
        } else {
            &[key]
        };

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(StepFunctionsViolation::StandardToExpressWorkflow),
            key,
            path,
        );
    }
}

fn asl_requires_standard_workflow(
    props: &std::collections::HashMap<String, serde_yaml::Value>,
) -> bool {
    let mut texts = Vec::new();
    let mut refs = Vec::new();

    if let Some(def_str) = props.get("DefinitionString") {
        collect_text_and_refs(def_str, &mut texts, &mut refs);
        if let Some(raw) = def_str.as_str() {
            if let Ok(parsed_def) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
                if structured_asl_exceeds_express_limits(&parsed_def) {
                    return true;
                }
            }
        }
    }

    if let Some(def_obj) = props.get("Definition") {
        collect_text_and_refs(def_obj, &mut texts, &mut refs);
        if structured_asl_exceeds_express_limits(def_obj) {
            return true;
        }
    }

    for t in &texts {
        if t.contains(".waitForTaskToken") {
            return true;
        }
        // `.sync` job integrations require STANDARD (except nested Step Functions `states:startExecution.sync:2`)
        if (t.contains(".sync\"") || t.ends_with(".sync") || t.contains(".sync:"))
            && !t.contains("states:startExecution.sync")
        {
            return true;
        }
    }

    false
}

fn structured_asl_exceeds_express_limits(def: &serde_yaml::Value) -> bool {
    if def
        .get("TimeoutSeconds")
        .and_then(value_as_u64)
        .is_some_and(|secs| secs > 300)
    {
        return true;
    }

    if let Some(states) = def.get("States").and_then(|s| s.as_mapping()) {
        for state in states.values() {
            let state_type = state.get("Type").and_then(|v| v.as_str()).unwrap_or("");
            if state_type == "Wait"
                && (state
                    .get("Seconds")
                    .and_then(value_as_u64)
                    .is_some_and(|secs| secs >= 300)
                    || state.get("Timestamp").is_some()
                    || state.get("TimestampPath").is_some())
            {
                return true;
            }
            if state
                .get("TimeoutSeconds")
                .and_then(value_as_u64)
                .is_some_and(|secs| secs > 300)
            {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // Omitted StateMachineType defaults to STANDARD -> flagged
        r#"
Resources:
  OrderWorkflow:
    Type: AWS::StepFunctions::StateMachine
    Properties:
      RoleArn: arn:aws:iam::123456789012:role/sfn
      DefinitionString: '{"StartAt":"Step1","States":{"Step1":{"Type":"Pass","End":true}}}'
"#,
        1
    )]
    #[case(
        // EXPRESS workflow -> compliant
        r#"
Resources:
  FastWorkflow:
    Type: AWS::StepFunctions::StateMachine
    Properties:
      StateMachineType: EXPRESS
      RoleArn: arn:aws:iam::123456789012:role/sfn
      DefinitionString: '{"StartAt":"Step1","States":{"Step1":{"Type":"Pass","End":true}}}'
"#,
        0
    )]
    #[case(
        // SAM StateMachine inheriting Type: EXPRESS from Globals.StateMachine -> compliant
        r#"
Globals:
  StateMachine:
    Type: EXPRESS
Resources:
  SamExpressWorkflow:
    Type: AWS::Serverless::StateMachine
    Properties:
      DefinitionUri: statemachine/order.asl.json
"#,
        0
    )]
    #[case(
        // Inline ASL using .waitForTaskToken callback -> skipped (requires STANDARD)
        r#"
Resources:
  ApprovalWorkflow:
    Type: AWS::StepFunctions::StateMachine
    Properties:
      RoleArn: arn:aws:iam::123456789012:role/sfn
      DefinitionString: '{"StartAt":"WaitApproval","States":{"WaitApproval":{"Type":"Task","Resource":"arn:aws:states:::sqs:sendMessage.waitForTaskToken","End":true}}}'
"#,
        0
    )]
    #[case(
        // Inline ASL with 1-hour Wait state (>= 300s) -> skipped (exceeds 5-min EXPRESS limit)
        r#"
Resources:
  DelayedWorkflow:
    Type: AWS::Serverless::StateMachine
    Properties:
      Definition:
        StartAt: WaitOneHour
        States:
          WaitOneHour:
            Type: Wait
            Seconds: 3600
            End: true
"#,
        0
    )]
    fn test_sfn_001_express_workflow(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_step_functions_express(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }
}
