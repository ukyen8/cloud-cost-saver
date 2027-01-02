use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{
    collect_text_and_refs, value_as_f64, value_as_string, value_as_u64, AWSResourceType,
    CloudFormation,
};
use crate::parsers::config::EnvTier;
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::{round_cents, EcsViolation};
use std::collections::HashMap;

#[derive(Debug, Clone)]
struct TaskDefSummary {
    is_fargate: bool,
    is_ec2: bool,
    is_windows: bool,
    is_arm64: bool,
    vcpu: Option<f64>,
    memory_gb: Option<f64>,
    family: Option<String>,
}

impl TaskDefSummary {
    fn from_properties(props: &HashMap<String, serde_yaml::Value>) -> Self {
        let mut is_fargate = false;
        let mut is_ec2 = false;
        if let Some(compat) = props
            .get("RequiresCompatibilities")
            .and_then(|v| v.as_sequence())
        {
            for item in compat {
                if let Some(s) = item.as_str() {
                    if s.eq_ignore_ascii_case("FARGATE") {
                        is_fargate = true;
                    } else if s.eq_ignore_ascii_case("EC2") {
                        is_ec2 = true;
                    }
                }
            }
        }

        let runtime_platform = props.get("RuntimePlatform");
        let is_windows = runtime_platform
            .and_then(|rp| rp.get("OperatingSystemFamily"))
            .and_then(|v| v.as_str())
            .is_some_and(|os| os.trim().to_ascii_uppercase().starts_with("WINDOWS"));

        let is_arm64 = runtime_platform
            .and_then(|rp| rp.get("CpuArchitecture"))
            .and_then(|v| v.as_str())
            .is_some_and(|arch| arch.trim().eq_ignore_ascii_case("ARM64"));

        let vcpu = props.get("Cpu").and_then(parse_fargate_vcpu);
        let memory_gb = props.get("Memory").and_then(parse_fargate_memory_gb);
        let family = props
            .get("Family")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Self {
            is_fargate,
            is_ec2,
            is_windows,
            is_arm64,
            vcpu,
            memory_gb,
            family,
        }
    }

    fn monthly_on_demand_usd(&self) -> Option<f64> {
        let cpu = self.vcpu?;
        let gb = self.memory_gb?;
        let (vcpu_rate, gb_rate) = if self.is_arm64 {
            (0.03238, 0.00356)
        } else {
            (0.04048, 0.004445)
        };
        Some((cpu * vcpu_rate + gb * gb_rate) * 730.0)
    }
}

/// ECS-001: Flag AWS::ECS::TaskDefinition Fargate Linux tasks using X86_64 instead of ARM64 Graviton2 (~20% off).
pub fn check_fargate_graviton_architecture<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::ECSTaskDefinition) {
            continue;
        }
        let Some(props) = &resource.properties else {
            continue;
        };

        let summary = TaskDefSummary::from_properties(props);
        if !summary.is_fargate || summary.is_windows || summary.is_arm64 {
            continue;
        }

        let path: &[&str] = if props.contains_key("RuntimePlatform") {
            &[key, "Properties", "RuntimePlatform"]
        } else {
            &[key]
        };

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(EcsViolation::FargateArm64Architecture {
                vcpu: summary.vcpu,
                memory_gb: summary.memory_gb,
            }),
            key,
            path,
        );
    }
}

/// ECS-002: Flag non-prod AWS::ECS::Service Fargate services using On-Demand FARGATE without FARGATE_SPOT (~70% off).
pub fn check_non_prod_fargate_spot<L: LineMarker>(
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

    let mut task_defs: HashMap<&str, TaskDefSummary> = HashMap::new();
    for (key, resource) in resources {
        if matches!(resource.type_, AWSResourceType::ECSTaskDefinition) {
            if let Some(props) = &resource.properties {
                task_defs.insert(key.as_str(), TaskDefSummary::from_properties(props));
            }
        }
    }

    for (key, resource) in resources {
        if !matches!(resource.type_, AWSResourceType::ECSService) {
            continue;
        }
        let Some(props) = &resource.properties else {
            continue;
        };

        if let Some(desired) = props.get("DesiredCount").and_then(value_as_u64) {
            if desired == 0 {
                continue;
            }
        }
        let desired_count = props
            .get("DesiredCount")
            .and_then(value_as_u64)
            .unwrap_or(1);

        // Resolve referenced TaskDefinition if declared in this template
        let matched_task_def = props.get("TaskDefinition").and_then(|td_val| {
            let mut texts = Vec::new();
            let mut refs = Vec::new();
            collect_text_and_refs(td_val, &mut texts, &mut refs);
            refs.iter()
                .find_map(|r| task_defs.get(r.as_str()))
                .or_else(|| {
                    texts.iter().find_map(|t| {
                        task_defs.get(t.as_str()).or_else(|| {
                            task_defs.values().find(|td| {
                                td.family
                                    .as_deref()
                                    .is_some_and(|fam| t == fam || t.contains(fam))
                            })
                        })
                    })
                })
        });

        // Fargate Spot only supports Linux containers
        if matched_task_def.is_some_and(|td| td.is_windows) {
            continue;
        }

        let mut uses_on_demand_fargate = false;
        let mut violated_prop: Option<&str> = None;

        if let Some(strategy) = props
            .get("CapacityProviderStrategy")
            .and_then(|v| v.as_sequence())
        {
            if !strategy.is_empty() {
                let has_spot = strategy.iter().any(|item| {
                    let provider_is_spot = item
                        .get("CapacityProvider")
                        .and_then(|v| v.as_str())
                        .is_some_and(|cp| cp.trim().eq_ignore_ascii_case("FARGATE_SPOT"));
                    let weight_active = item
                        .get("Weight")
                        .and_then(value_as_u64)
                        .is_none_or(|w| w > 0);
                    provider_is_spot && weight_active
                });
                if has_spot {
                    continue;
                }

                let has_fargate = strategy.iter().any(|item| {
                    item.get("CapacityProvider")
                        .and_then(|v| v.as_str())
                        .is_some_and(|cp| cp.trim().eq_ignore_ascii_case("FARGATE"))
                });
                if has_fargate {
                    uses_on_demand_fargate = true;
                    violated_prop = Some("CapacityProviderStrategy");
                }
            }
        }

        if !uses_on_demand_fargate {
            if let Some(launch_type) = props.get("LaunchType").and_then(|v| v.as_str()) {
                if launch_type.trim().eq_ignore_ascii_case("FARGATE") {
                    uses_on_demand_fargate = true;
                    violated_prop = Some("LaunchType");
                } else {
                    continue;
                }
            } else if matched_task_def.is_some_and(|td| td.is_fargate && !td.is_ec2)
                && !props.contains_key("CapacityProviderStrategy")
            {
                uses_on_demand_fargate = true;
            }
        }

        if !uses_on_demand_fargate {
            continue;
        }

        let fixed_savings = matched_task_def
            .and_then(TaskDefSummary::monthly_on_demand_usd)
            .map(|per_task| round_cents(per_task * (desired_count as f64) * 0.70));

        let prop_path;
        let res_path;
        let path: &[&str] = match violated_prop {
            Some(prop) => {
                prop_path = [key.as_str(), "Properties", prop];
                &prop_path
            }
            None => {
                res_path = [key.as_str()];
                &res_path
            }
        };

        report_violation(
            cloudformation,
            error_reporter,
            line_marker,
            Box::new(EcsViolation::NonProdFargateSpot {
                desired_count,
                fixed_savings,
            }),
            key,
            path,
        );
    }
}

fn parse_fargate_vcpu(value: &serde_yaml::Value) -> Option<f64> {
    if let Some(num) = value_as_f64(value) {
        if num <= 0.0 {
            return None;
        }
        return Some(if num >= 128.0 { num / 1024.0 } else { num });
    }
    let raw = value_as_string(value)?;
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower.strip_suffix("vcpu").unwrap_or(&lower).trim();
    let num = stripped.parse::<f64>().ok()?;
    if num <= 0.0 {
        return None;
    }
    Some(if num >= 128.0 { num / 1024.0 } else { num })
}

fn parse_fargate_memory_gb(value: &serde_yaml::Value) -> Option<f64> {
    if let Some(num) = value_as_f64(value) {
        if num <= 0.0 {
            return None;
        }
        return Some(num / 1024.0);
    }
    let raw = value_as_string(value)?;
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(gb_str) = lower.strip_suffix("gb") {
        let gb = gb_str.trim().parse::<f64>().ok()?;
        return (gb > 0.0).then_some(gb);
    }
    let mib_str = lower
        .strip_suffix("mib")
        .or_else(|| lower.strip_suffix("mb"))
        .unwrap_or(&lower)
        .trim();
    let mib = mib_str.parse::<f64>().ok()?;
    (mib > 0.0).then_some(mib / 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // Fargate TaskDefinition omitting RuntimePlatform -> flagged for ARM64
        r#"
Resources:
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "1024"
      Memory: "2048"
"#,
        1
    )]
    #[case(
        // Fargate TaskDefinition explicitly X86_64 -> flagged for ARM64
        r#"
Resources:
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "1 vCPU"
      Memory: "2 GB"
      RuntimePlatform:
        CpuArchitecture: X86_64
        OperatingSystemFamily: LINUX
"#,
        1
    )]
    #[case(
        // Fargate TaskDefinition already ARM64 -> compliant
        r#"
Resources:
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "512"
      Memory: "1024"
      RuntimePlatform:
        CpuArchitecture: ARM64
        OperatingSystemFamily: LINUX
"#,
        0
    )]
    #[case(
        // Windows Fargate TaskDefinition -> skipped (ARM64 unsupported on Windows Fargate)
        r#"
Resources:
  WinTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "1024"
      Memory: "2048"
      RuntimePlatform:
        CpuArchitecture: X86_64
        OperatingSystemFamily: WINDOWS_SERVER_2022_CORE
"#,
        0
    )]
    #[case(
        // EC2-only TaskDefinition -> skipped
        r#"
Resources:
  Ec2Task:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [EC2]
      Cpu: "1024"
      Memory: "2048"
"#,
        0
    )]
    fn test_ecs_001_fargate_graviton(#[case] yaml: &str, #[case] expected_count: usize) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_fargate_graviton_architecture(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
    }

    #[rstest]
    #[case(
        // Non-prod Fargate service (2 tasks x 1 vCPU/2GB = 2 * $36.0409 * 70% = $50.46/mo)
        r#"
Resources:
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      RequiresCompatibilities: [FARGATE]
      Cpu: "1024"
      Memory: "2048"
  ApiService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: FARGATE
      DesiredCount: 2
      TaskDefinition: !Ref ApiTask
"#,
        EnvTier::NonProd,
        1,
        50.46
    )]
    #[case(
        // Non-prod Fargate service already using FARGATE_SPOT -> compliant
        r#"
Resources:
  ApiService:
    Type: AWS::ECS::Service
    Properties:
      DesiredCount: 2
      CapacityProviderStrategy:
        - CapacityProvider: FARGATE_SPOT
          Weight: 1
"#,
        EnvTier::NonProd,
        0,
        0.0
    )]
    #[case(
        // Prod Fargate service using On-Demand FARGATE -> compliant
        r#"
Resources:
  ApiService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: FARGATE
      DesiredCount: 2
"#,
        EnvTier::Prod,
        0,
        0.0
    )]
    fn test_ecs_002_non_prod_fargate_spot(
        #[case] yaml: &str,
        #[case] env_tier: EnvTier,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "dev");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_non_prod_fargate_spot(&cfn, &mut reporter, &lm, env_tier);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.02);
    }
}
