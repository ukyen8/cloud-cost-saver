use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{collect_text_and_refs, value_as_bool, AWSResourceType, CloudFormation};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::KmsViolation;
use std::collections::HashSet;

/// KMS-001: Flag non-prod or single-service symmetric AWS::KMS::Key CMKs ($1.00/mo fixed -> $0.00/mo
/// AWS-managed service encryption) when cross-account principals, exports, and custom rotation are absent.
pub fn check_kms_customer_managed_keys<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
    env_tier: EnvTier,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    // Collect logical IDs exported via stack Outputs (shared cross-stack CMKs)
    let mut exported_refs = Vec::new();
    let mut exported_texts = Vec::new();
    if let Some(outputs) = &cloudformation.outputs {
        for out in outputs.values() {
            if out.export.is_some() {
                if let Some(val) = &out.value {
                    collect_text_and_refs(val, &mut exported_texts, &mut exported_refs);
                }
            }
        }
    }

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::KMSKey) {
            continue;
        }

        let props = resource.properties.as_ref();

        // Skip disabled keys
        if props.and_then(|p| p.get("Enabled")).and_then(value_as_bool) == Some(false) {
            continue;
        }

        // Skip asymmetric or HMAC signing keys (AWS-managed keys only replace symmetric ENCRYPT_DECRYPT)
        if props
            .and_then(|p| p.get("KeyUsage"))
            .and_then(|v| v.as_str())
            .is_some_and(|u| !u.eq_ignore_ascii_case("ENCRYPT_DECRYPT"))
        {
            continue;
        }
        if props
            .and_then(|p| p.get("KeySpec"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.eq_ignore_ascii_case("SYMMETRIC_DEFAULT"))
        {
            continue;
        }

        // Skip Multi-Region keys and external/CloudHSM key material
        if props
            .and_then(|p| p.get("MultiRegion"))
            .and_then(value_as_bool)
            == Some(true)
        {
            continue;
        }
        if props
            .and_then(|p| p.get("Origin"))
            .and_then(|v| v.as_str())
            .is_some_and(|o| !o.eq_ignore_ascii_case("AWS_KMS"))
        {
            continue;
        }

        // Skip custom rotation schedules (explicit RotationPeriodInDays, or EnableKeyRotation in Prod)
        if props.is_some_and(|p| p.contains_key("RotationPeriodInDays")) {
            continue;
        }
        if !env_tier.is_non_prod()
            && props
                .and_then(|p| p.get("EnableKeyRotation"))
                .and_then(value_as_bool)
                == Some(true)
        {
            continue;
        }

        // Skip cross-account KeyPolicy definitions
        if props
            .and_then(|p| p.get("KeyPolicy"))
            .is_some_and(|kp| key_policy_has_cross_account_access(kp, cloudformation))
        {
            continue;
        }

        // Skip keys exported via CloudFormation Outputs for cross-stack sharing in Prod
        let is_exported = !env_tier.is_non_prod()
            && (exported_refs.iter().any(|r| r == key)
                || exported_texts.iter().any(|t| t.contains(key.as_str())));
        if is_exported {
            continue;
        }

        // In Prod, only flag single-service (or unreferenced) CMKs; multi-service shared CMKs are intentional
        if !env_tier.is_non_prod() {
            let distinct_services = count_referencing_service_families(key, cloudformation);
            if distinct_services > 1 {
                continue;
            }
        }

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(KmsViolation::AvoidableCustomerManagedKey {
                is_non_prod: env_tier.is_non_prod(),
            }),
            key,
            &[key],
        );
    }
}

fn count_referencing_service_families(key_logical_id: &str, cfn: &CloudFormation) -> usize {
    let Some(resources) = &cfn.resources else {
        return 0;
    };
    let mut families: HashSet<&str> = HashSet::new();
    let dotted = format!("{}.", key_logical_id);

    for (res_key, res) in resources {
        if res_key == key_logical_id {
            continue;
        }
        // Ignore AWS::KMS::Alias pointing to its own key
        let cfn_type = res.type_.as_cfn_type_str();
        if cfn_type.eq_ignore_ascii_case("AWS::KMS::Alias") {
            continue;
        }
        let Some(props) = &res.properties else {
            continue;
        };
        let mut texts = Vec::new();
        let mut refs = Vec::new();
        for val in props.values() {
            collect_text_and_refs(val, &mut texts, &mut refs);
        }
        let references_key = refs.iter().any(|r| r == key_logical_id)
            || texts
                .iter()
                .any(|t| t == key_logical_id || t.starts_with(&dotted));
        if references_key {
            let service_family = cfn_type.split("::").nth(1).unwrap_or(cfn_type);
            families.insert(service_family);
        }
    }

    families.len()
}

fn key_policy_has_cross_account_access(
    key_policy: &serde_yaml::Value,
    cfn: &CloudFormation,
) -> bool {
    let mut all_texts = Vec::new();
    let mut all_refs = Vec::new();
    collect_text_and_refs(key_policy, &mut all_texts, &mut all_refs);

    // Organization-wide sharing condition (`aws:PrincipalOrgID` / `aws:PrincipalOrgPaths`)
    if all_texts
        .iter()
        .any(|t| t.contains("PrincipalOrgID") || t.contains("PrincipalOrgPaths"))
    {
        return true;
    }

    let Some(statements) = key_policy.get("Statement").and_then(|s| s.as_sequence()) else {
        return false;
    };

    for stmt in statements {
        let is_deny = stmt
            .get("Effect")
            .and_then(|e| e.as_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("Deny"));
        if is_deny {
            continue;
        }

        let Some(principal) = stmt.get("Principal") else {
            continue;
        };
        let Some(aws_principal) = principal.get("AWS") else {
            continue;
        };

        let mut p_texts = Vec::new();
        let mut p_refs = Vec::new();
        collect_text_and_refs(aws_principal, &mut p_texts, &mut p_refs);

        // External account ID passed via template Parameter in Principal.AWS
        if let Some(params) = &cfn.parameters {
            if p_refs.iter().any(|r| {
                r != "AWS::AccountId"
                    && params.contains_key(r)
                    && r.to_ascii_lowercase().contains("account")
            }) {
                return true;
            }
        }

        // Literal 12-digit external account ARN (`arn:aws:iam::123456789012:...`) not using ${AWS::AccountId}
        for txt in &p_texts {
            if let Some(after_iam) = txt.split(":iam::").nth(1) {
                let acct: String = after_iam
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if acct.len() == 12 {
                    return true;
                }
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
        // Non-prod symmetric CMK with local account root KeyPolicy -> flagged ($1.00/mo)
        r#"
Resources:
  DevBucketKey:
    Type: AWS::KMS::Key
    Properties:
      KeyPolicy:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub arn:aws:iam::${AWS::AccountId}:root
            Action: kms:*
            Resource: '*'
"#,
        EnvTier::NonProd,
        1,
        1.00
    )]
    #[case(
        // Cross-account CMK sharing access with external 12-digit account -> compliant (0 findings)
        r#"
Resources:
  SharedPartnerKey:
    Type: AWS::KMS::Key
    Properties:
      KeyPolicy:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: arn:aws:iam::999888777666:root
            Action: [kms:Decrypt, kms:DescribeKey]
            Resource: '*'
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Asymmetric SIGN_VERIFY key -> compliant (cannot use AWS-managed storage key)
        r#"
Resources:
  JwtSigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeyUsage: SIGN_VERIFY
      KeySpec: ECC_NIST_P256
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Prod CMK with EnableKeyRotation: true -> compliant
        r#"
Resources:
  ProdRotatedKey:
    Type: AWS::KMS::Key
    Properties:
      EnableKeyRotation: true
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_kms_001_cmk_hygiene(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_kms_customer_managed_keys(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
