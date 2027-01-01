use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;
use std::hash::Hash;
use std::str::FromStr;
use strum::{AsRefStr, IntoEnumIterator};
use strum_macros::EnumIter;

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct RuleTypeConfig {
    pub enabled: bool,
    #[serde(flatten)]
    pub config_detail: RuleTypeConfigDetail,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
#[serde(untagged)]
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

impl<'de> Deserialize<'de> for RuleTypeConfigDetail {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let map = HashMap::<String, serde_yaml::Value>::deserialize(deserializer)?;

        if let Some(values) = map.get("values") {
            if let Some(values) = values.as_sequence() {
                let values = values
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                return Ok(RuleTypeConfigDetail::Values { values });
            }
        } else if let Some(threshold) = map.get("threshold") {
            if let Some(threshold) = threshold.as_u64() {
                return Ok(RuleTypeConfigDetail::Threshold {
                    threshold: ThresholdValue::Int(threshold),
                });
            } else if let Some(threshold) = threshold.as_f64() {
                return Ok(RuleTypeConfigDetail::Threshold {
                    threshold: ThresholdValue::Float(threshold),
                });
            }
        } else if let Some(value) = map.get("value") {
            if let Some(value) = value.as_str() {
                return Ok(RuleTypeConfigDetail::Value {
                    value: value.to_string(),
                });
            }
        }

        Ok(RuleTypeConfigDetail::Simple)
    }
}

impl Serialize for RuleTypeConfigDetail {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            RuleTypeConfigDetail::Simple => {
                let map = serializer.serialize_map(Some(0))?;
                map.end()
            }
            RuleTypeConfigDetail::Value { value } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("value", value)?;
                map.end()
            }
            RuleTypeConfigDetail::Values { values } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("values", values)?;
                map.end()
            }
            RuleTypeConfigDetail::Threshold { threshold } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("threshold", threshold)?;
                map.end()
            }
        }
    }
}

impl RuleTypeConfigDetail {
    pub fn get_value(&self) -> Option<&String> {
        if let RuleTypeConfigDetail::Value { value } = self {
            Some(value)
        } else {
            None
        }
    }

    pub fn get_values(&self) -> Option<&Vec<String>> {
        if let RuleTypeConfigDetail::Values { values } = self {
            Some(values)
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
    CW_001,
    CW_002,
    CW_003,
}

impl FromStr for RuleType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_uppercase().replace('-', "_");
        Self::iter()
            .find(|rule| rule.as_ref() == normalized)
            .ok_or_else(|| {
                let valid: Vec<String> =
                    Self::iter().map(|r| r.as_ref().replace('_', "-")).collect();
                format!("Unknown rule ID '{}'. Valid IDs: {}", s, valid.join(", "))
            })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Minimal,
    Recommended,
    Strict,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RuleConfig {
    pub rules: HashMap<RuleType, RuleTypeConfig>,
    pub environments: HashMap<String, Option<HashMap<RuleType, RuleTypeConfig>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<Preset>,
}

impl RuleConfig {
    pub fn enabled(&self, violation: RuleType, environment: &str) -> bool {
        if let Some(rule) = self
            .environments
            .get(environment)
            .and_then(|env| env.as_ref())
            .and_then(|rules| rules.get(&violation))
        {
            return rule.enabled;
        }
        // Fallback to base rules
        self.rules
            .get(&violation)
            .map(|r| r.enabled)
            .unwrap_or(false)
    }

    pub fn get_rule(&self, rule: RuleType, environment: &str) -> Option<&RuleTypeConfig> {
        self.environments
            .get(environment)
            .and_then(|rules| rules.as_ref())
            .and_then(|rules| rules.get(&rule))
            .or_else(|| self.rules.get(&rule))
    }

    pub fn disable_rule(&mut self, rule: RuleType) {
        if let Some(r) = self.rules.get_mut(&rule) {
            r.enabled = false;
        }
        for env_rules in self.environments.values_mut().flatten() {
            if let Some(r) = env_rules.get_mut(&rule) {
                r.enabled = false;
            }
        }
    }

    pub fn apply_preset(&mut self, preset: Preset) {
        self.preset = Some(preset);
        let mut new_rules = HashMap::new();

        let simple = |enabled: bool| RuleTypeConfig {
            enabled,
            config_detail: RuleTypeConfigDetail::Simple,
        };

        match preset {
            Preset::Minimal => {
                new_rules.insert(RuleType::LAMBDA_001, simple(true));
                new_rules.insert(RuleType::LAMBDA_002, simple(false));
                new_rules.insert(
                    RuleType::LAMBDA_003,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Values { values: vec![] },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_004,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(0),
                        },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_005,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Value {
                            value: "INFO".to_string(),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_006, simple(false));
                new_rules.insert(
                    RuleType::LAMBDA_007,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Float(0.1),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_008, simple(false));
                new_rules.insert(RuleType::LAMBDA_009, simple(true));
                new_rules.insert(
                    RuleType::CW_001,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(30),
                        },
                    },
                );
                new_rules.insert(RuleType::CW_002, simple(true));
                new_rules.insert(RuleType::CW_003, simple(false));
            }
            Preset::Recommended => {
                new_rules.insert(RuleType::LAMBDA_001, simple(true));
                new_rules.insert(RuleType::LAMBDA_002, simple(false));
                new_rules.insert(
                    RuleType::LAMBDA_003,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Values { values: vec![] },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_004,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(0),
                        },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_005,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Value {
                            value: "INFO".to_string(),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_006, simple(true));
                new_rules.insert(
                    RuleType::LAMBDA_007,
                    RuleTypeConfig {
                        enabled: false,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Float(0.1),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_008, simple(true));
                new_rules.insert(RuleType::LAMBDA_009, simple(true));
                new_rules.insert(
                    RuleType::CW_001,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(30),
                        },
                    },
                );
                new_rules.insert(RuleType::CW_002, simple(true));
                new_rules.insert(RuleType::CW_003, simple(false));
            }
            Preset::Strict => {
                new_rules.insert(RuleType::LAMBDA_001, simple(true));
                new_rules.insert(RuleType::LAMBDA_002, simple(true));
                new_rules.insert(
                    RuleType::LAMBDA_003,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Values {
                            values: vec!["CostCenter".to_string()],
                        },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_004,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(0),
                        },
                    },
                );
                new_rules.insert(
                    RuleType::LAMBDA_005,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Value {
                            value: "INFO".to_string(),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_006, simple(true));
                new_rules.insert(
                    RuleType::LAMBDA_007,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Float(0.1),
                        },
                    },
                );
                new_rules.insert(RuleType::LAMBDA_008, simple(true));
                new_rules.insert(RuleType::LAMBDA_009, simple(true));
                new_rules.insert(
                    RuleType::CW_001,
                    RuleTypeConfig {
                        enabled: true,
                        config_detail: RuleTypeConfigDetail::Threshold {
                            threshold: ThresholdValue::Int(14),
                        },
                    },
                );
                new_rules.insert(RuleType::CW_002, simple(true));
                new_rules.insert(RuleType::CW_003, simple(true));
            }
        }

        for (key, val) in new_rules {
            self.rules.insert(key, val.clone());
            for env_rules in self.environments.values_mut().flatten() {
                env_rules.insert(key, val.clone());
            }
        }
    }
}

impl Default for RuleConfig {
    fn default() -> Self {
        let mut config = RuleConfig {
            rules: HashMap::new(),
            environments: HashMap::new(),
            preset: None,
        };
        config.apply_preset(Preset::Recommended);
        config.preset = None;
        config
            .environments
            .insert("default".to_string(), Some(config.rules.clone()));
        config
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Config {
    pub cloudformation: RuleConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        let cloudformation = config.cloudformation;

        assert!(!cloudformation.enabled(RuleType::LAMBDA_003, "default"));
        assert!(!cloudformation.enabled(RuleType::LAMBDA_002, "default"));
        assert!(cloudformation.enabled(RuleType::LAMBDA_001, "default"));
        assert!(cloudformation.enabled(RuleType::CW_001, "default"));
        assert!(!cloudformation.enabled(RuleType::CW_003, "default"));

        let cw_log_retention_policy = cloudformation.rules.get(&RuleType::CW_001).unwrap();
        assert_eq!(
            cw_log_retention_policy
                .config_detail
                .get_threshold_int()
                .unwrap(),
            30
        );
    }

    #[test]
    fn test_default_environment() {
        let config = Config::default();
        let cloudformation = config.cloudformation;

        assert!(cloudformation.enabled(RuleType::LAMBDA_001, "default"));
        assert!(!cloudformation.enabled(RuleType::LAMBDA_003, "default"));
    }

    #[test]
    fn test_rule_type_from_str() {
        assert_eq!("LAMBDA-002".parse::<RuleType>(), Ok(RuleType::LAMBDA_002));
        assert_eq!("lambda-002".parse::<RuleType>(), Ok(RuleType::LAMBDA_002));
        assert_eq!("CW_003".parse::<RuleType>(), Ok(RuleType::CW_003));
        assert!("INVALID-999".parse::<RuleType>().is_err());
    }
}
