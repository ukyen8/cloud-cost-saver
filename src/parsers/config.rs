use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::Hash;
use std::str::FromStr;
use strum::{AsRefStr, IntoEnumIterator};
use strum_macros::EnumIter;

#[derive(Debug, PartialEq, Clone)]
pub struct RuleTypeConfig {
    pub enabled: bool,
    pub config_detail: RuleTypeConfigDetail,
}

#[derive(Debug, PartialEq, Clone)]
pub enum ThresholdValue {
    Int(u64),
    Float(f64),
}

#[derive(Debug, PartialEq, Clone)]
pub enum RuleTypeConfigDetail {
    Value { value: String },
    Values { values: Vec<String> },
    Threshold { threshold: ThresholdValue },
    Simple,
}

impl RuleTypeConfigDetail {
    pub fn get_value(&self) -> Option<&str> {
        if let RuleTypeConfigDetail::Value { value } = self {
            Some(value.as_str())
        } else {
            None
        }
    }

    pub fn get_values(&self) -> Option<&[String]> {
        if let RuleTypeConfigDetail::Values { values } = self {
            Some(values.as_slice())
        } else {
            None
        }
    }

    pub fn get_threshold_int(&self) -> Option<u64> {
        if let RuleTypeConfigDetail::Threshold {
            threshold: ThresholdValue::Int(value),
        } = self
        {
            return Some(*value);
        }
        None
    }

    pub fn get_threshold_float(&self) -> Option<f64> {
        if let RuleTypeConfigDetail::Threshold { threshold } = self {
            return match threshold {
                ThresholdValue::Float(value) => Some(*value),
                ThresholdValue::Int(value) => Some(*value as f64),
            };
        }
        None
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Clone, Copy, EnumIter, AsRefStr)]
#[allow(non_camel_case_types)]
pub enum RuleType {
    LAMBDA_001,
    LAMBDA_002,
    LAMBDA_003,
    LAMBDA_004,
    LAMBDA_005,
    LAMBDA_006,
    LAMBDA_007,
    LAMBDA_008,
    LAMBDA_009,
    LAMBDA_010,
    CW_001,
    CW_002,
    CW_003,
    VPC_001,
    VPC_002,
    VPC_003,
    VPC_004,
    ECS_001,
    ECS_002,
    CACHE_001,
    ELB_001,
    RDS_001,
    RDS_002,
    RDS_003,
    RDS_004,
    DDB_001,
    DDB_002,
    DDB_003,
    APIGW_001,
    APIGW_002,
    S3_001,
    S3_002,
    EBS_001,
    SEC_001,
    ECR_001,
    EFS_001,
    SQS_001,
    SFN_001,
    KMS_001,
    KIN_001,
    CF_001,
}

impl RuleType {
    pub fn code(&self) -> String {
        self.as_ref().replace('_', "-")
    }

    pub fn iter_enabled_any(rule_config: &RuleConfig) -> bool {
        Self::iter().any(|r| rule_config.enabled(r))
    }
}

impl FromStr for RuleType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_uppercase().replace('-', "_");
        Self::iter()
            .find(|rule| rule.as_ref() == normalized)
            .ok_or_else(|| {
                let valid: Vec<String> = Self::iter().map(|r| r.code()).collect();
                format!("Unknown rule ID '{}'. Valid IDs: {}", s, valid.join(", "))
            })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy, clap::ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Minimal,
    #[default]
    Recommended,
    Strict,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum UsageTier {
    Low,
    Medium,
    High,
}

impl UsageTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy, clap::ValueEnum)]
pub enum ConfidenceTier {
    #[serde(rename = "drop-in")]
    #[value(name = "drop-in")]
    DropIn,
    #[serde(rename = "advisory")]
    #[value(name = "advisory")]
    Advisory,
}

impl ConfidenceTier {
    pub fn badge_label(&self) -> &'static str {
        match self {
            Self::DropIn => "DROP-IN",
            Self::Advisory => "ADVISORY",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
pub enum EnvTier {
    #[serde(rename = "prod")]
    Prod,
    #[serde(rename = "non-prod")]
    NonProd,
}

impl EnvTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prod => "prod",
            Self::NonProd => "non-prod",
        }
    }

    pub fn is_non_prod(&self) -> bool {
        matches!(self, Self::NonProd)
    }
}

/// Splits an identifier (kebab-case, snake_case, dot/slash paths, or CamelCase) into lowercase word tokens.
pub fn split_identifier_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut current = String::new();

    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            continue;
        }

        if i > 0 && ch.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
        }

        current.push(ch);
    }

    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }

    tokens
}

/// Classifies an environment name, stack name, or parameter value into `EnvTier` + normalized label.
/// Returns `None` when no recognizable prod/non-prod token is present.
pub fn classify_env_text(input: &str) -> Option<(EnvTier, String)> {
    let tokens = split_identifier_tokens(input);
    if tokens.is_empty() {
        return None;
    }

    // Check multi-word "non-prod" / "non-production" first so "prod" inside "non-prod" never wins.
    for pair in tokens.windows(2) {
        if pair[0] == "non" && matches!(pair[1].as_str(), "prod" | "production" | "prd") {
            return Some((EnvTier::NonProd, "non-prod".to_string()));
        }
    }

    for tok in &tokens {
        match tok.as_str() {
            "nonprod" => return Some((EnvTier::NonProd, "non-prod".to_string())),
            "dev" | "development" => return Some((EnvTier::NonProd, "dev".to_string())),
            "qa" => return Some((EnvTier::NonProd, "qa".to_string())),
            "uat" => return Some((EnvTier::NonProd, "uat".to_string())),
            "stage" | "staging" | "stg" => return Some((EnvTier::NonProd, "staging".to_string())),
            "test" | "testing" => return Some((EnvTier::NonProd, "test".to_string())),
            "sandbox" | "sbx" => return Some((EnvTier::NonProd, "sandbox".to_string())),
            "prod" | "production" | "prd" => return Some((EnvTier::Prod, "prod".to_string())),
            "live" => return Some((EnvTier::Prod, "live".to_string())),
            _ => {}
        }
    }

    None
}

#[derive(Debug, Clone)]
pub struct RuleConfig {
    pub rules: HashMap<RuleType, RuleTypeConfig>,
    pub preset: Preset,
}

impl RuleConfig {
    pub fn enabled(&self, rule: RuleType) -> bool {
        self.rules.get(&rule).is_some_and(|r| r.enabled)
    }

    pub fn get_rule(&self, rule: RuleType) -> Option<&RuleTypeConfig> {
        self.rules.get(&rule)
    }

    pub fn disable_rule(&mut self, rule: RuleType) {
        if let Some(r) = self.rules.get_mut(&rule) {
            r.enabled = false;
        }
    }

    #[cfg(test)]
    pub fn enable_rule(&mut self, rule: RuleType, detail: Option<RuleTypeConfigDetail>) {
        if let Some(r) = self.rules.get_mut(&rule) {
            r.enabled = true;
            if let Some(d) = detail {
                r.config_detail = d;
            }
        }
    }

    pub fn apply_preset(&mut self, preset: Preset) {
        self.preset = preset;
        let include_advisories = matches!(preset, Preset::Recommended | Preset::Strict);
        let is_strict = preset == Preset::Strict;
        let cw_retention_days = if is_strict { 14 } else { 30 };

        for rule in RuleType::iter() {
            let cfg = match rule {
                // Drop-In rules: enabled across Minimal, Recommended, and Strict
                RuleType::LAMBDA_001
                | RuleType::LAMBDA_006
                | RuleType::LAMBDA_009
                | RuleType::CW_002
                | RuleType::VPC_001
                | RuleType::VPC_003
                | RuleType::VPC_004
                | RuleType::CACHE_001
                | RuleType::RDS_001
                | RuleType::RDS_002
                | RuleType::RDS_003
                | RuleType::DDB_001
                | RuleType::DDB_003
                | RuleType::APIGW_002
                | RuleType::S3_001
                | RuleType::S3_002
                | RuleType::EBS_001
                | RuleType::ECR_001
                | RuleType::EFS_001
                | RuleType::SQS_001
                | RuleType::KIN_001
                | RuleType::CF_001 => RuleTypeConfig {
                    enabled: true,
                    config_detail: RuleTypeConfigDetail::Simple,
                },
                RuleType::LAMBDA_004 => RuleTypeConfig {
                    enabled: true,
                    config_detail: RuleTypeConfigDetail::Threshold {
                        threshold: ThresholdValue::Int(0),
                    },
                },
                RuleType::LAMBDA_005 => RuleTypeConfig {
                    enabled: preset != Preset::Minimal,
                    config_detail: RuleTypeConfigDetail::Value {
                        value: "INFO".to_string(),
                    },
                },
                RuleType::LAMBDA_007 => RuleTypeConfig {
                    enabled: preset != Preset::Minimal,
                    config_detail: RuleTypeConfigDetail::Threshold {
                        threshold: ThresholdValue::Float(0.1),
                    },
                },
                RuleType::CW_001 => RuleTypeConfig {
                    enabled: preset != Preset::Minimal,
                    config_detail: RuleTypeConfigDetail::Threshold {
                        threshold: ThresholdValue::Int(cw_retention_days),
                    },
                },

                // Architecture Advisories: enabled out-of-the-box in Recommended & Strict (non-blocking unless Strict)
                RuleType::LAMBDA_002
                | RuleType::LAMBDA_008
                | RuleType::LAMBDA_010
                | RuleType::CW_003
                | RuleType::VPC_002
                | RuleType::ECS_001
                | RuleType::ECS_002
                | RuleType::ELB_001
                | RuleType::RDS_004
                | RuleType::DDB_002
                | RuleType::APIGW_001
                | RuleType::SEC_001
                | RuleType::SFN_001
                | RuleType::KMS_001 => RuleTypeConfig {
                    enabled: include_advisories,
                    config_detail: RuleTypeConfigDetail::Simple,
                },

                // $0-savings tag governance: opt-in only (Strict or explicit enable)
                RuleType::LAMBDA_003 => RuleTypeConfig {
                    enabled: is_strict,
                    config_detail: RuleTypeConfigDetail::Values {
                        values: if is_strict {
                            vec!["CostCenter".to_string()]
                        } else {
                            vec![]
                        },
                    },
                },
            };

            self.rules.insert(rule, cfg);
        }
    }
}

impl Default for RuleConfig {
    fn default() -> Self {
        let mut config = RuleConfig {
            rules: HashMap::new(),
            preset: Preset::Recommended,
        };
        config.apply_preset(Preset::Recommended);
        config
    }
}

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub cloudformation: RuleConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_recommended_config() {
        let config = Config::default();
        let cfn = config.cloudformation;

        // $0 tag governance remains opt-in
        assert!(!cfn.enabled(RuleType::LAMBDA_003));

        // Direct cost-saving rules (Drop-In + Advisories) are enabled out-of-the-box
        assert!(cfn.enabled(RuleType::LAMBDA_001));
        assert!(cfn.enabled(RuleType::LAMBDA_002));
        assert!(cfn.enabled(RuleType::CW_001));
        assert!(cfn.enabled(RuleType::CW_003));
        assert!(cfn.enabled(RuleType::VPC_001));
        assert!(cfn.enabled(RuleType::VPC_002));
        assert!(cfn.enabled(RuleType::VPC_003));
        assert!(cfn.enabled(RuleType::ECS_001));
        assert!(cfn.enabled(RuleType::ECS_002));
        assert!(cfn.enabled(RuleType::CACHE_001));
        assert!(cfn.enabled(RuleType::ELB_001));
        assert!(cfn.enabled(RuleType::RDS_001));
        assert!(cfn.enabled(RuleType::RDS_002));
        assert!(cfn.enabled(RuleType::DDB_001));
        assert!(cfn.enabled(RuleType::DDB_002));
        assert!(cfn.enabled(RuleType::DDB_003));
        assert!(cfn.enabled(RuleType::APIGW_001));
        assert!(cfn.enabled(RuleType::APIGW_002));
        assert!(cfn.enabled(RuleType::S3_001));
        assert!(cfn.enabled(RuleType::S3_002));
        assert!(cfn.enabled(RuleType::EBS_001));
        assert!(cfn.enabled(RuleType::SEC_001));
        assert!(cfn.enabled(RuleType::ECR_001));
        assert!(cfn.enabled(RuleType::RDS_003));
        assert!(cfn.enabled(RuleType::RDS_004));
        assert!(cfn.enabled(RuleType::EFS_001));
        assert!(cfn.enabled(RuleType::VPC_004));
        assert!(cfn.enabled(RuleType::SQS_001));
        assert!(cfn.enabled(RuleType::SFN_001));
        assert!(cfn.enabled(RuleType::KMS_001));
        assert!(cfn.enabled(RuleType::LAMBDA_010));
        assert!(cfn.enabled(RuleType::KIN_001));
        assert!(cfn.enabled(RuleType::CF_001));

        let cw_retention = cfn.get_rule(RuleType::CW_001).unwrap();
        assert_eq!(cw_retention.config_detail.get_threshold_int(), Some(30));
    }

    #[test]
    fn test_minimal_and_strict_presets() {
        let mut cfn = RuleConfig::default();
        cfn.apply_preset(Preset::Minimal);
        assert!(cfn.enabled(RuleType::LAMBDA_001));
        assert!(cfn.enabled(RuleType::S3_002));
        assert!(cfn.enabled(RuleType::ECR_001));
        assert!(cfn.enabled(RuleType::RDS_003));
        assert!(cfn.enabled(RuleType::EFS_001));
        assert!(cfn.enabled(RuleType::VPC_004));
        assert!(cfn.enabled(RuleType::SQS_001));
        assert!(cfn.enabled(RuleType::KIN_001));
        assert!(cfn.enabled(RuleType::CF_001));
        assert!(!cfn.enabled(RuleType::LAMBDA_002));
        assert!(!cfn.enabled(RuleType::LAMBDA_010));
        assert!(!cfn.enabled(RuleType::SFN_001));
        assert!(!cfn.enabled(RuleType::RDS_004));
        assert!(!cfn.enabled(RuleType::KMS_001));
        assert!(!cfn.enabled(RuleType::CW_003));
        assert!(!cfn.enabled(RuleType::APIGW_001));
        assert!(!cfn.enabled(RuleType::LAMBDA_003));

        cfn.apply_preset(Preset::Strict);
        assert!(cfn.enabled(RuleType::LAMBDA_003));
        assert!(cfn.enabled(RuleType::LAMBDA_002));
        assert_eq!(
            cfn.get_rule(RuleType::CW_001)
                .unwrap()
                .config_detail
                .get_threshold_int(),
            Some(14)
        );
    }

    #[test]
    fn test_rule_type_from_str() {
        assert_eq!("LAMBDA-002".parse::<RuleType>(), Ok(RuleType::LAMBDA_002));
        assert_eq!("vpc-001".parse::<RuleType>(), Ok(RuleType::VPC_001));
        assert_eq!("APIGW_001".parse::<RuleType>(), Ok(RuleType::APIGW_001));
        assert_eq!("ecs-001".parse::<RuleType>(), Ok(RuleType::ECS_001));
        assert_eq!("CACHE-001".parse::<RuleType>(), Ok(RuleType::CACHE_001));
        assert_eq!("elb-001".parse::<RuleType>(), Ok(RuleType::ELB_001));
        assert_eq!("vpc-003".parse::<RuleType>(), Ok(RuleType::VPC_003));
        assert_eq!("sec-001".parse::<RuleType>(), Ok(RuleType::SEC_001));
        assert!("INVALID-999".parse::<RuleType>().is_err());
    }

    #[test]
    fn test_classify_env_text() {
        assert_eq!(
            classify_env_text("DevStack"),
            Some((EnvTier::NonProd, "dev".to_string()))
        );
        assert_eq!(
            classify_env_text("my-app-staging-us-east-1"),
            Some((EnvTier::NonProd, "staging".to_string()))
        );
        assert_eq!(
            classify_env_text("UATApiStack"),
            Some((EnvTier::NonProd, "uat".to_string()))
        );
        assert_eq!(
            classify_env_text("non-prod-network"),
            Some((EnvTier::NonProd, "non-prod".to_string()))
        );
        assert_eq!(
            classify_env_text("ProdApiStack"),
            Some((EnvTier::Prod, "prod".to_string()))
        );
        assert_eq!(
            classify_env_text("orders-live"),
            Some((EnvTier::Prod, "live".to_string()))
        );
        // Must not false-match substrings inside words like Product, Device, Latest
        assert_eq!(classify_env_text("ProductCatalogStack"), None);
        assert_eq!(classify_env_text("DeviceRegistryStack"), None);
        assert_eq!(classify_env_text("LatestReleaseStack"), None);
        assert_eq!(classify_env_text("ApiStack"), None);
        assert_eq!(classify_env_text("default"), None);
    }
}
