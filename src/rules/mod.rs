pub(crate) mod aws;
pub mod violations;

use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::CloudFormation;
use crate::parsers::{matches_suppression_set, normalize_rule_code, LineMarker};
use crate::rules::violations::Violation;

/// Central reporting helper that resolves exact 1-based line numbers, extracts CDK construct paths,
/// and applies template-level metadata, resource-level metadata, and inline comment suppressions.
pub(crate) fn report_violation<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    violation: Box<dyn Violation>,
    resource_key: &str,
    path: &[&str],
) {
    let code = violation.code();
    let normalized = normalize_rule_code(&code);

    let template_suppressions = cloudformation.template_metadata_suppressions();
    if matches_suppression_set(&template_suppressions, &normalized) {
        return;
    }

    let resource = cloudformation
        .resources
        .as_ref()
        .and_then(|r| r.get(resource_key));

    if let Some(res) = resource {
        let res_suppressions = res.metadata_suppressions();
        if matches_suppression_set(&res_suppressions, &normalized) {
            return;
        }
    }

    let line = line_marker.get_resource_line(path);
    if line_marker.is_suppressed(&code, resource_key, line) {
        return;
    }

    let cdk_path = resource.and_then(|r| r.cdk_path.as_deref());
    let resource_type = resource.map(|r| r.type_.as_cfn_type_str());
    error_reporter.add_error(violation, resource_key, resource_type, cdk_path, line);
}
