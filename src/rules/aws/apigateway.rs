use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_bool, value_as_string, AWSResourceType, CloudFormation,
};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::{round_cents, ApiGatewayViolation};
use std::collections::HashMap;

/// APIGW-001: Flag AWS::ApiGateway::RestApi / AWS::Serverless::Api when no REST-only features
/// (WAF, API Keys, Usage Plans, Request Validators, Private Endpoints, Resource Policies, Caching) are used.
pub fn check_rest_api_to_http_api<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let mut rest_only_texts: Vec<String> = Vec::new();
    let mut rest_only_refs: Vec<String> = Vec::new();

    for resource in resources.values() {
        let Some(props) = &resource.properties else {
            continue;
        };

        match &resource.type_ {
            AWSResourceType::WAFWebACLAssociation => {
                if let Some(arn) = props.get("ResourceArn") {
                    collect_text_and_refs(arn, &mut rest_only_texts, &mut rest_only_refs);
                }
            }
            AWSResourceType::ApiGatewayUsagePlan => {
                if let Some(stages) = props.get("ApiStages").and_then(|s| s.as_sequence()) {
                    for stage in stages {
                        if let Some(api_id) = stage.get("ApiId") {
                            collect_text_and_refs(
                                api_id,
                                &mut rest_only_texts,
                                &mut rest_only_refs,
                            );
                        }
                    }
                }
            }
            AWSResourceType::ApiGatewayApiKey => {
                if let Some(stage_keys) = props.get("StageKeys") {
                    collect_text_and_refs(stage_keys, &mut rest_only_texts, &mut rest_only_refs);
                }
            }
            AWSResourceType::ApiGatewayRequestValidator => {
                if let Some(rest_id) = props.get("RestApiId") {
                    collect_text_and_refs(rest_id, &mut rest_only_texts, &mut rest_only_refs);
                }
            }
            AWSResourceType::ApiGatewayMethod => {
                let uses_rest_feature = props.get("ApiKeyRequired").and_then(value_as_bool)
                    == Some(true)
                    || props.contains_key("RequestValidatorId")
                    || props.contains_key("RequestModels");

                if uses_rest_feature {
                    if let Some(rest_id) = props.get("RestApiId") {
                        collect_text_and_refs(rest_id, &mut rest_only_texts, &mut rest_only_refs);
                    }
                }
            }
            AWSResourceType::ApiGatewayStage => {
                let uses_rest_stage_feature =
                    props.get("CacheClusterEnabled").and_then(value_as_bool) == Some(true)
                        || props.contains_key("CanarySetting");

                if uses_rest_stage_feature {
                    if let Some(rest_id) = props.get("RestApiId") {
                        collect_text_and_refs(rest_id, &mut rest_only_texts, &mut rest_only_refs);
                    }
                }
            }
            AWSResourceType::ApiGatewayDeployment => {
                let cached = props
                    .get("StageDescription")
                    .and_then(|sd| sd.get("CacheClusterEnabled"))
                    .and_then(value_as_bool)
                    == Some(true);
                if cached {
                    if let Some(rest_id) = props.get("RestApiId") {
                        collect_text_and_refs(rest_id, &mut rest_only_texts, &mut rest_only_refs);
                    }
                }
            }
            AWSResourceType::LambdaServerlessFunction => {
                if let Some(events) = props.get("Events").and_then(|e| e.as_mapping()) {
                    for ev in events.values() {
                        let is_rest_event = ev
                            .get("Type")
                            .and_then(|t| t.as_str())
                            .is_some_and(|t| t == "Api");
                        if !is_rest_event {
                            continue;
                        }
                        if let Some(ev_props) = ev.get("Properties") {
                            let needs_rest = ev_props
                                .get("Auth")
                                .and_then(|a| a.get("ApiKeyRequired"))
                                .and_then(value_as_bool)
                                == Some(true)
                                || ev_props.get("RequestModel").is_some();
                            if needs_rest {
                                if let Some(rest_id) = ev_props.get("RestApiId") {
                                    collect_text_and_refs(
                                        rest_id,
                                        &mut rest_only_texts,
                                        &mut rest_only_refs,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (key, resource) in resources {
        if !matches!(
            resource.type_,
            AWSResourceType::ApiGatewayRestApi | AWSResourceType::ServerlessApi
        ) {
            continue;
        }

        if has_inline_rest_only_features(resource.properties.as_ref()) {
            continue;
        }

        let api_name = resource
            .properties
            .as_ref()
            .and_then(|p| p.get("Name"))
            .and_then(|v| v.as_str());

        let referenced_by_rest_feature = rest_only_refs.iter().any(|r| r == key)
            || rest_only_texts
                .iter()
                .any(|t| t.contains(key.as_str()) || api_name.is_some_and(|name| t.contains(name)));

        if referenced_by_rest_feature {
            continue;
        }

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(ApiGatewayViolation::RestApiToHttpApi),
            key,
            &[key],
        );
    }
}

fn has_inline_rest_only_features(props: Option<&HashMap<String, serde_yaml::Value>>) -> bool {
    let Some(props) = props else {
        return false;
    };

    if props.contains_key("Policy")
        || props.contains_key("Models")
        || props.contains_key("CanarySetting")
    {
        return true;
    }

    if props.get("CacheClusterEnabled").and_then(value_as_bool) == Some(true) {
        return true;
    }

    // Check PRIVATE EndpointConfiguration (HTTP API v2 has no Private VPC endpoint mode)
    if let Some(ep) = props.get("EndpointConfiguration") {
        if ep
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("PRIVATE"))
        {
            return true;
        }
        if ep
            .get("Type")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("PRIVATE"))
        {
            return true;
        }
        if ep
            .get("Types")
            .and_then(|t| t.as_sequence())
            .is_some_and(|seq| {
                seq.iter().any(|v| {
                    v.as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("PRIVATE"))
                })
            })
        {
            return true;
        }
    }

    // SAM Auth: ApiKeyRequired, UsagePlan, ResourcePolicy
    if let Some(auth) = props.get("Auth") {
        if auth.get("ApiKeyRequired").and_then(value_as_bool) == Some(true)
            || auth.get("UsagePlan").is_some()
            || auth.get("ResourcePolicy").is_some()
        {
            return true;
        }
    }

    false
}

/// APIGW-002: Flag CacheClusterEnabled: true in Non-Prod ($14.60-$2,774/mo fixed hourly).
pub fn check_non_prod_api_cache_cluster<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    if !env_tier.is_non_prod() {
        return;
    }

    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        let Some(props) = &resource.properties else {
            continue;
        };

        match &resource.type_ {
            AWSResourceType::ApiGatewayStage | AWSResourceType::ServerlessApi => {
                if props.get("CacheClusterEnabled").and_then(value_as_bool) == Some(true) {
                    let raw_size = props
                        .get("CacheClusterSize")
                        .and_then(value_as_string)
                        .unwrap_or_else(|| "0.5".to_string());
                    let monthly_usd = apigw_cache_monthly_usd(&raw_size);
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(ApiGatewayViolation::NonProdCacheCluster {
                            cache_size_gb: raw_size,
                            monthly_usd,
                        }),
                        key,
                        &[key, "Properties", "CacheClusterEnabled"],
                    );
                }
            }
            AWSResourceType::ApiGatewayDeployment => {
                if let Some(stage_desc) = props.get("StageDescription") {
                    if stage_desc
                        .get("CacheClusterEnabled")
                        .and_then(value_as_bool)
                        == Some(true)
                    {
                        let raw_size = stage_desc
                            .get("CacheClusterSize")
                            .and_then(value_as_string)
                            .unwrap_or_else(|| "0.5".to_string());
                        let monthly_usd = apigw_cache_monthly_usd(&raw_size);
                        report_violation(
                            cloudformation,
                            error_reporter,
                            line_marker,
                            Box::new(ApiGatewayViolation::NonProdCacheCluster {
                                cache_size_gb: raw_size,
                                monthly_usd,
                            }),
                            key,
                            &[key, "Properties", "StageDescription"],
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn apigw_cache_monthly_usd(size_gb: &str) -> f64 {
    let hourly = match size_gb.trim() {
        "0.5" => 0.020,
        "1.6" => 0.038,
        "6.1" => 0.200,
        "13.5" => 0.250,
        "28.4" => 0.500,
        "58.2" => 1.000,
        "118" | "118.0" => 1.900,
        "237" | "237.0" => 3.800,
        _ => 0.020,
    };
    round_cents(hourly * 730.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // Plain REST API without REST-only features -> flagged for HTTP API v2
        r#"
Resources:
  OrdersRestApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: orders-api
"#,
        1
    )]
    #[case(
        // REST API protected by WAFv2 WebACLAssociation -> compliant (REST-only feature)
        r#"
Resources:
  OrdersRestApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: orders-api
  ApiWaf:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Sub arn:aws:apigateway:${AWS::Region}::/restapis/${OrdersRestApi}/stages/prod
      WebACLArn: arn:aws:wafv2:us-east-1:123456789012:regional/webacl/test
"#,
        0
    )]
    #[case(
        // Private REST API -> compliant (HTTP API v2 doesn't support PRIVATE endpoints)
        r#"
Resources:
  InternalApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: internal-api
      EndpointConfiguration:
        Types: [PRIVATE]
"#,
        0
    )]
    fn test_apigw_001_rest_to_http(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "prod");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_rest_api_to_http_api(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }

    #[rstest]
    #[case(
        r#"
Resources:
  DevStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: dev
      RestApiId: api-123
      CacheClusterEnabled: true
      CacheClusterSize: "1.6"
"#,
        EnvTier::NonProd,
        1,
        27.74
    )]
    #[case(
        r#"
Resources:
  ProdStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: prod
      RestApiId: api-123
      CacheClusterEnabled: true
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_apigw_002_cache_cluster(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_non_prod_api_cache_cluster(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
