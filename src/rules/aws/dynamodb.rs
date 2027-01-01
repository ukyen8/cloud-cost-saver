use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_bool, value_as_u64, AWSResourceType, CloudFormation,
};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::DynamoDbViolation;
use std::collections::HashMap;

/// DDB-001: Flag BillingMode: PROVISIONED in Non-Prod (where PAY_PER_REQUEST scales to $0/mo idle),
/// or PROVISIONED in Prod without ApplicationAutoScaling::ScalableTarget.
pub fn check_dynamodb_billing_and_autoscaling<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    let mut scaled_texts = Vec::new();
    let mut scaled_refs = Vec::new();
    for resource in resources.values() {
        if let AWSResourceType::ApplicationAutoScalingScalableTarget = &resource.type_ {
            if let Some(props) = &resource.properties {
                let ns = props
                    .get("ServiceNamespace")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dim = props
                    .get("ScalableDimension")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ns.eq_ignore_ascii_case("dynamodb") || dim.starts_with("dynamodb:") {
                    if let Some(res_id) = props.get("ResourceId") {
                        collect_text_and_refs(res_id, &mut scaled_texts, &mut scaled_refs);
                    }
                }
            }
        }
    }

    for (key, resource) in resources {
        if !matches!(
            resource.type_,
            AWSResourceType::DynamoDBTable
                | AWSResourceType::DynamoDBGlobalTable
                | AWSResourceType::ServerlessSimpleTable
        ) {
            continue;
        }

        let props = resource.properties.as_ref();
        if !is_provisioned_table(&resource.type_, props) {
            continue;
        }

        let (rcu, wcu) = extract_total_rcu_wcu(props);
        let path: &[&str] = if props.is_some_and(|p| p.contains_key("BillingMode")) {
            &[key, "Properties", "BillingMode"]
        } else if props.is_some_and(|p| p.contains_key("ProvisionedThroughput")) {
            &[key, "Properties", "ProvisionedThroughput"]
        } else {
            &[key]
        };

        if env_tier.is_non_prod() {
            report_violation(
                cloudformation,
                error_reporter,
                line_marker,
                Box::new(DynamoDbViolation::NonProdProvisioned { rcu, wcu }),
                key,
                path,
            );
        } else {
            // In Prod, check built-in GlobalTable autoscaling or ApplicationAutoScaling::ScalableTarget
            let has_global_autoscaling =
                matches!(resource.type_, AWSResourceType::DynamoDBGlobalTable)
                    && props
                        .and_then(|p| p.get("WriteProvisionedThroughputSettings"))
                        .and_then(|w| w.get("WriteCapacityAutoScalingSettings"))
                        .is_some();

            let table_name = props
                .and_then(|p| p.get("TableName"))
                .and_then(|v| v.as_str());
            let has_scalable_target = scaled_refs.iter().any(|r| r == key)
                || scaled_texts.iter().any(|t| {
                    t.contains(key.as_str()) || table_name.is_some_and(|name| t.contains(name))
                });

            if !has_global_autoscaling && !has_scalable_target {
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(DynamoDbViolation::ProdProvisionedWithoutAutoScaling { rcu, wcu }),
                    key,
                    path,
                );
            }
        }
    }
}

fn is_provisioned_table(
    res_type: &AWSResourceType,
    props: Option<&HashMap<String, serde_yaml::Value>>,
) -> bool {
    if matches!(res_type, AWSResourceType::ServerlessSimpleTable) {
        // AWS::Serverless::SimpleTable always provisions RCU/WCU (defaults to 5/5)
        return true;
    }

    let Some(props) = props else {
        return false;
    };

    if let Some(mode) = props.get("BillingMode").and_then(|v| v.as_str()) {
        if mode.eq_ignore_ascii_case("PAY_PER_REQUEST") {
            return false;
        }
        if mode.eq_ignore_ascii_case("PROVISIONED") {
            return true;
        }
    }

    // Omitted BillingMode defaults to PROVISIONED when ProvisionedThroughput is present
    props.contains_key("ProvisionedThroughput")
        || props.contains_key("WriteProvisionedThroughputSettings")
}

fn extract_total_rcu_wcu(props: Option<&HashMap<String, serde_yaml::Value>>) -> (u64, u64) {
    let Some(props) = props else {
        return (5, 5);
    };

    let mut rcu = props
        .get("ProvisionedThroughput")
        .and_then(|pt| pt.get("ReadCapacityUnits"))
        .and_then(value_as_u64)
        .unwrap_or(5);
    let mut wcu = props
        .get("ProvisionedThroughput")
        .and_then(|pt| pt.get("WriteCapacityUnits"))
        .and_then(value_as_u64)
        .unwrap_or(5);

    if let Some(gsis) = props
        .get("GlobalSecondaryIndexes")
        .and_then(|g| g.as_sequence())
    {
        for gsi in gsis {
            if let Some(pt) = gsi.get("ProvisionedThroughput") {
                rcu += pt
                    .get("ReadCapacityUnits")
                    .and_then(value_as_u64)
                    .unwrap_or(0);
                wcu += pt
                    .get("WriteCapacityUnits")
                    .and_then(value_as_u64)
                    .unwrap_or(0);
            }
        }
    }

    (rcu.max(1), wcu.max(1))
}

/// DDB-002: Flag GSIs with ProjectionType: ALL.
pub fn check_dynamodb_gsi_projection<L: LineMarker>(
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
            AWSResourceType::DynamoDBTable | AWSResourceType::DynamoDBGlobalTable
        ) {
            continue;
        }

        let Some(gsis) = resource
            .properties
            .as_ref()
            .and_then(|p| p.get("GlobalSecondaryIndexes"))
            .and_then(|g| g.as_sequence())
        else {
            continue;
        };

        for gsi in gsis {
            let is_all = gsi
                .get("Projection")
                .and_then(|proj| proj.get("ProjectionType"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("ALL"));

            if is_all {
                let index_name = gsi
                    .get("IndexName")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                report_violation(
                    cloudformation,
                    error_reporter,
                    line_marker,
                    Box::new(DynamoDbViolation::GsiProjectionAll { index_name }),
                    key,
                    &[key, "Properties", "GlobalSecondaryIndexes"],
                );
            }
        }
    }
}

/// DDB-003: Flag PointInTimeRecoveryEnabled: true ($0.20/GB-mo) in Non-Prod environments.
pub fn check_dynamodb_non_prod_pitr<L: LineMarker>(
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
        match &resource.type_ {
            AWSResourceType::DynamoDBTable => {
                let pitr_enabled = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("PointInTimeRecoverySpecification"))
                    .and_then(|spec| spec.get("PointInTimeRecoveryEnabled"))
                    .and_then(value_as_bool)
                    == Some(true);

                if pitr_enabled {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(DynamoDbViolation::NonProdPitrEnabled),
                        key,
                        &[key, "Properties", "PointInTimeRecoverySpecification"],
                    );
                }
            }
            AWSResourceType::DynamoDBGlobalTable => {
                let replica_pitr = resource
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("Replicas"))
                    .and_then(|r| r.as_sequence())
                    .is_some_and(|replicas| {
                        replicas.iter().any(|rep| {
                            rep.get("PointInTimeRecoverySpecification")
                                .and_then(|spec| spec.get("PointInTimeRecoveryEnabled"))
                                .and_then(value_as_bool)
                                == Some(true)
                        })
                    });

                if replica_pitr {
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(DynamoDbViolation::NonProdPitrEnabled),
                        key,
                        &[key, "Properties", "Replicas"],
                    );
                }
            }
            _ => {}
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
        // Provisioned in non-prod -> flagged ($2.85/mo for 5/5)
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PROVISIONED
      ProvisionedThroughput:
        ReadCapacityUnits: 5
        WriteCapacityUnits: 5
"#,
        EnvTier::NonProd,
        1
    )]
    #[case(
        // PAY_PER_REQUEST in non-prod -> compliant
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
"#,
        EnvTier::NonProd,
        0
    )]
    #[case(
        // Provisioned in prod WITHOUT ScalableTarget -> flagged
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      ProvisionedThroughput:
        ReadCapacityUnits: 20
        WriteCapacityUnits: 20
"#,
        EnvTier::Prod,
        1
    )]
    #[case(
        // Provisioned in prod WITH ScalableTarget -> compliant
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      ProvisionedThroughput:
        ReadCapacityUnits: 20
        WriteCapacityUnits: 20
  WriteTarget:
    Type: AWS::ApplicationAutoScaling::ScalableTarget
    Properties:
      ServiceNamespace: dynamodb
      ScalableDimension: dynamodb:table:WriteCapacityUnits
      ResourceId: !Sub table/${OrdersTable}
      MinCapacity: 5
      MaxCapacity: 100
"#,
        EnvTier::Prod,
        0
    )]
    fn test_ddb_001_billing(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_dynamodb_billing_and_autoscaling(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
    }

    #[rstest]
    #[case(
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      GlobalSecondaryIndexes:
        - IndexName: ByCustomer
          Projection:
            ProjectionType: ALL
"#,
        1
    )]
    #[case(
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      GlobalSecondaryIndexes:
        - IndexName: ByCustomer
          Projection:
            ProjectionType: KEYS_ONLY
"#,
        0
    )]
    fn test_ddb_002_gsi_projection(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_dynamodb_gsi_projection(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }

    #[rstest]
    #[case(
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      PointInTimeRecoverySpecification:
        PointInTimeRecoveryEnabled: true
"#,
        EnvTier::NonProd,
        1
    )]
    #[case(
        r#"
Resources:
  OrdersTable:
    Type: AWS::DynamoDB::Table
    Properties:
      BillingMode: PAY_PER_REQUEST
      PointInTimeRecoverySpecification:
        PointInTimeRecoveryEnabled: true
"#,
        EnvTier::Prod,
        0
    )]
    fn test_ddb_003_pitr(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_dynamodb_non_prod_pitr(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
    }
}
