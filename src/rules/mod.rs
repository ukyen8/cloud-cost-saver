pub(crate) mod aws;
pub mod catalog;
pub mod violations;
pub(crate) mod violations_ext;

use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::CloudFormation;
use crate::parsers::{matches_suppression_set, normalize_rule_code, LineMarker};
use crate::rules::violations::Violation;

/// Central reporting helper that resolves exact 1-based line numbers, extracts CDK construct paths
/// and optional authoring source locations, and applies template-level metadata, resource-level
/// metadata, and inline `# cloud-cost-saver-ignore` (or `# ccs-ignore`) suppressions (recording used directives).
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
    let matching_directives = line_marker.matching_suppressions(&code, resource_key, line);
    if !matching_directives.is_empty() {
        error_reporter.record_used_suppressions(&matching_directives);
        return;
    }

    let cdk_path = resource.and_then(|r| r.cdk_path.as_deref());
    let inline_cdk_source = resource.and_then(|r| r.cdk_source_location.as_deref());
    let source_location = error_reporter.resolve_cdk_source(cdk_path, inline_cdk_source);
    let resource_type = resource.map(|r| r.type_.as_cfn_type_str());
    error_reporter.add_error_with_source(
        violation,
        resource_key,
        resource_type,
        cdk_path,
        source_location,
        line,
    );
}
