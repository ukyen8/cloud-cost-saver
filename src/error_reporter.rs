use crate::parsers::cdk_source::CdkSourceMap;
use crate::parsers::config::{ConfidenceTier, EnvTier, Preset, RuleConfig, RuleType, UsageTier};
use crate::parsers::SuppressionDirective;
use crate::rules::violations::{round_cents, Remediation, Violation};
use askama::Template;
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub struct ErrorReporter {
    errors: Vec<ErrorDetail>,
    current_file_path: String,
    current_cdk_source_map: Option<CdkSourceMap>,
    current_environment: String,
    current_env_tier: EnvTier,
    scanned_environments: IndexMap<String, EnvTier>,
    usage_tier: Option<UsageTier>,
    used_suppressions: HashMap<String, HashSet<SuppressionDirective>>,
    unused_suppressions: Vec<JsonUnusedSuppression>,
}

#[derive(Debug)]
pub struct ErrorDetail {
    pub violation: Box<dyn Violation>,
    pub resource_name: String,
    pub resource_type: Option<String>,
    pub cdk_path: Option<String>,
    pub source_location: Option<String>,
    pub file_path: String,
    pub line: Option<usize>,
    pub environment: String,
    pub environment_tier: EnvTier,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JsonUnusedSuppression {
    pub code: String,
    pub file: String,
    pub line: usize,
    pub reason: &'static str,
}

impl ErrorDetail {
    pub fn display_resource(&self) -> &str {
        self.cdk_path.as_deref().unwrap_or(&self.resource_name)
    }
}

pub const JSON_SCHEMA_VERSION: &str = "1.0";
pub const PRICING_REGION: &str = "us-east-1";
pub const PRICING_MODEL: &str = "on-demand-730h";
pub const PRICING_UPDATED_AT: &str = "2027-01";

#[derive(Debug, Serialize)]
pub struct JsonReport {
    pub schema_version: &'static str,
    pub tool_version: &'static str,
    pub pricing_region: &'static str,
    pub pricing_model: &'static str,
    pub pricing_updated_at: &'static str,
    pub summary: JsonExecutiveSummary,
    pub findings: Vec<JsonFinding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unused_suppressions: Vec<JsonUnusedSuppression>,
}

#[derive(Debug, Serialize)]
pub struct JsonExecutiveSummary {
    pub total_findings: usize,
    pub drop_in_findings: usize,
    pub advisory_findings: usize,
    pub total_fixed_monthly_savings_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimated_usage_monthly_savings_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_tier: Option<UsageTier>,
    pub environments: Vec<JsonEnvironmentSummary>,
}

#[derive(Debug, Serialize)]
pub struct JsonEnvironmentSummary {
    pub environment: String,
    pub environment_tier: EnvTier,
    pub total_findings: usize,
    pub drop_in_findings: usize,
    pub advisory_findings: usize,
    pub fixed_monthly_savings_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_usage_monthly_savings_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rate_reduction_percent: Option<f64>,
    pub rate_reductions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct JsonFinding {
    pub code: String,
    pub title: String,
    pub confidence_tier: ConfidenceTier,
    pub environment: String,
    pub environment_tier: EnvTier,
    pub resource: String,
    pub resource_id: String,
    pub resource_type: Option<String>,
    pub cdk_path: Option<String>,
    pub source_location: Option<String>,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
    pub fixed_monthly_savings_usd: Option<f64>,
    pub estimated_usage_monthly_savings_usd: Option<f64>,
    pub rate_reduction_percent: Option<f64>,
    pub unit_rate_delta: Option<String>,
    pub pricing_explanation: String,
    pub safety_checks: Vec<String>,
    pub remediation: Remediation,
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportTemplate {
    generated_at: String,
    tool_version: &'static str,
    pricing_region: &'static str,
    pricing_model: &'static str,
    pricing_updated_at: &'static str,
    total_issues: usize,
    total_drop_in: usize,
    total_advisory: usize,
    total_fixed_usd: String,
    has_usage_tier: bool,
    usage_tier_label: String,
    total_est_usage_usd: String,
    environments: Vec<EnvironmentView>,
}

struct EnvironmentView {
    name: String,
    tier_label: String,
    is_non_prod: bool,
    total_issues: usize,
    drop_in_count: usize,
    advisory_count: usize,
    fixed_usd: String,
    est_usage_usd: String,
    max_rate_pct: String,
    rate_reductions: Vec<String>,
    resources: Vec<ResourceGroupView>,
}

struct ResourceGroupView {
    name: String,
    violations: Vec<ViolationView>,
}

struct ViolationView {
    code: String,
    title: String,
    is_drop_in: bool,
    confidence_label: String,
    savings_badge: String,
    message: String,
    pricing_explanation: String,
    safety_checks: Vec<String>,
    remediation_summary: String,
    before_yaml: String,
    after_yaml: String,
    cdk_hint: String,
    show_cdk_hint: bool,
    source_location: Option<String>,
    file: String,
    line: Option<usize>,
}

impl ErrorReporter {
    pub fn new(file_path: &str) -> Self {
        ErrorReporter {
            errors: Vec::new(),
            current_file_path: file_path.to_string(),
            current_cdk_source_map: None,
            current_environment: "default".to_string(),
            current_env_tier: EnvTier::Prod,
            scanned_environments: IndexMap::new(),
            usage_tier: None,
            used_suppressions: HashMap::new(),
            unused_suppressions: Vec::new(),
        }
    }

    pub fn with_usage_tier(mut self, usage_tier: Option<UsageTier>) -> Self {
        self.usage_tier = usage_tier;
        self
    }

    pub fn set_current_file(&mut self, file_path: &str, cdk_source_map: Option<CdkSourceMap>) {
        self.current_file_path = file_path.to_string();
        self.current_cdk_source_map = cdk_source_map;
    }

    pub fn resolve_cdk_source(
        &self,
        cdk_path: Option<&str>,
        inline_metadata_source: Option<&str>,
    ) -> Option<String> {
        match &self.current_cdk_source_map {
            Some(map) => map.resolve(cdk_path, inline_metadata_source),
            None => inline_metadata_source.map(|s| s.to_string()),
        }
    }

    pub fn record_used_suppressions(&mut self, directives: &[SuppressionDirective]) {
        let entry = self
            .used_suppressions
            .entry(self.current_file_path.clone())
            .or_default();
        for dir in directives {
            entry.insert(dir.clone());
        }
    }

    pub fn finalize_unused_suppressions(
        &mut self,
        file_path: &str,
        declared: &[SuppressionDirective],
        rule_config: &RuleConfig,
    ) -> Vec<JsonUnusedSuppression> {
        let used = self.used_suppressions.get(file_path);
        let any_rule_enabled = RuleType::iter_enabled_any(rule_config);
        let mut newly_found = Vec::new();

        for dir in declared {
            if used.is_some_and(|set| set.contains(dir)) {
                continue;
            }

            let reason = if dir.code == "*" {
                if !any_rule_enabled {
                    continue;
                }
                "no violation was suppressed by wildcard directive"
            } else {
                match dir.code.parse::<RuleType>() {
                    Ok(rt) => {
                        if !rule_config.enabled(rt) {
                            continue;
                        }
                        "no matching violation was suppressed"
                    }
                    Err(_) => "unknown rule ID",
                }
            };

            let item = JsonUnusedSuppression {
                code: dir.code.clone(),
                file: file_path.to_string(),
                line: dir.comment_line,
                reason,
            };
            self.unused_suppressions.push(item.clone());
            newly_found.push(item);
        }

        newly_found
    }

    pub fn set_current_environment(&mut self, environment: &str, tier: EnvTier) {
        self.current_environment = environment.to_string();
        self.current_env_tier = tier;
        self.scanned_environments
            .insert(environment.to_string(), tier);
    }

    pub fn add_error_with_source(
        &mut self,
        violation: Box<dyn Violation>,
        resource_name: &str,
        resource_type: Option<&str>,
        cdk_path: Option<&str>,
        source_location: Option<String>,
        line: Option<usize>,
    ) {
        self.scanned_environments
            .entry(self.current_environment.clone())
            .or_insert(self.current_env_tier);
        let error_detail = ErrorDetail {
            violation,
            resource_name: resource_name.to_string(),
            resource_type: resource_type.map(|s| s.to_string()),
            cdk_path: cdk_path.map(|s| s.to_string()),
            source_location,
            file_path: self.current_file_path.clone(),
            line,
            environment: self.current_environment.clone(),
            environment_tier: self.current_env_tier,
        };
        self.errors.push(error_detail);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.errors.len()
    }

    #[cfg(test)]
    pub fn findings(&self) -> &[ErrorDetail] {
        &self.errors
    }

    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Determines whether findings should cause a non-zero CI exit code under `preset`.
    /// - `Minimal` / `Recommended`: only `DropIn` findings fail CI; `Advisory` findings are non-blocking.
    /// - `Strict`: both `DropIn` and `Advisory` findings fail CI.
    pub fn has_blocking_errors(&self, preset: Preset) -> bool {
        match preset {
            Preset::Strict => !self.errors.is_empty(),
            Preset::Minimal | Preset::Recommended => self
                .errors
                .iter()
                .any(|e| e.violation.confidence_tier() == ConfidenceTier::DropIn),
        }
    }

    pub fn total_fixed_savings_usd(&self) -> f64 {
        round_cents(
            self.errors
                .iter()
                .filter_map(|e| e.violation.fixed_monthly_savings_usd())
                .sum(),
        )
    }

    pub fn total_estimated_usage_savings_usd(&self) -> Option<f64> {
        self.usage_tier.map(|tier| {
            round_cents(
                self.errors
                    .iter()
                    .filter_map(|e| e.violation.estimated_usage_savings_usd(Some(tier)))
                    .sum(),
            )
        })
    }

    fn ordered_environments(&self) -> Vec<(String, EnvTier)> {
        let mut envs: Vec<(String, EnvTier)> = if self.scanned_environments.is_empty() {
            vec![(self.current_environment.clone(), self.current_env_tier)]
        } else {
            self.scanned_environments
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect()
        };
        envs.sort_by(|a, b| a.0.cmp(&b.0));
        envs
    }

    fn build_executive_summary(&self) -> JsonExecutiveSummary {
        let envs = self.ordered_environments();
        let mut env_summaries = Vec::with_capacity(envs.len());

        for (env_name, env_tier) in envs {
            let env_errors: Vec<&ErrorDetail> = self
                .errors
                .iter()
                .filter(|e| e.environment == env_name)
                .collect();

            let drop_in_findings = env_errors
                .iter()
                .filter(|e| e.violation.confidence_tier() == ConfidenceTier::DropIn)
                .count();
            let advisory_findings = env_errors.len() - drop_in_findings;

            let fixed_monthly_savings_usd = round_cents(
                env_errors
                    .iter()
                    .filter_map(|e| e.violation.fixed_monthly_savings_usd())
                    .sum(),
            );

            let estimated_usage_monthly_savings_usd = self.usage_tier.map(|tier| {
                round_cents(
                    env_errors
                        .iter()
                        .filter_map(|e| e.violation.estimated_usage_savings_usd(Some(tier)))
                        .sum(),
                )
            });

            let max_rate_reduction_percent = env_errors
                .iter()
                .filter(|e| e.violation.fixed_monthly_savings_usd().is_none())
                .filter_map(|e| e.violation.rate_reduction_percent())
                .fold(None, |acc: Option<f64>, val| {
                    Some(acc.map_or(val, |curr| curr.max(val)))
                });

            let mut rate_reductions = Vec::new();
            for err in &env_errors {
                if err.violation.fixed_monthly_savings_usd().is_none() {
                    if let Some(pct) = err.violation.rate_reduction_percent() {
                        let line = match err.violation.unit_rate_delta() {
                            Some(delta) => {
                                format!("{}: {:.0}% ({})", err.violation.code(), pct, delta)
                            }
                            None => format!("{}: {:.0}%", err.violation.code(), pct),
                        };
                        if !rate_reductions.contains(&line) {
                            rate_reductions.push(line);
                        }
                    }
                }
            }

            env_summaries.push(JsonEnvironmentSummary {
                environment: env_name,
                environment_tier: env_tier,
                total_findings: env_errors.len(),
                drop_in_findings,
                advisory_findings,
                fixed_monthly_savings_usd,
                estimated_usage_monthly_savings_usd,
                max_rate_reduction_percent,
                rate_reductions,
            });
        }

        let drop_in_total = self
            .errors
            .iter()
            .filter(|e| e.violation.confidence_tier() == ConfidenceTier::DropIn)
            .count();

        JsonExecutiveSummary {
            total_findings: self.errors.len(),
            drop_in_findings: drop_in_total,
            advisory_findings: self.errors.len() - drop_in_total,
            total_fixed_monthly_savings_usd: self.total_fixed_savings_usd(),
            total_estimated_usage_monthly_savings_usd: self.total_estimated_usage_savings_usd(),
            usage_tier: self.usage_tier,
            environments: env_summaries,
        }
    }

    pub fn render_text(&self) -> String {
        let summary = self.build_executive_summary();
        let mut out = String::new();

        out.push_str(
            "=== Cloud Cost Saver (cloud-cost-saver / ccs) — Executive Savings Summary ===\n",
        );
        out.push_str(&format!(
            "Pricing Provenance: region={} | model={} | updated={}\n",
            PRICING_REGION, PRICING_MODEL, PRICING_UPDATED_AT
        ));
        if summary.total_findings == 0 {
            out.push_str(&format!(
                "No cost optimization findings across {} environment(s).\n",
                summary.environments.len()
            ));
            return out;
        }

        for env in &summary.environments {
            let usage_part = match (env.estimated_usage_monthly_savings_usd, self.usage_tier) {
                (Some(est), Some(tier)) if est > 0.0 => {
                    format!(" + ~${:.2}/mo est. usage ({})", est, tier.as_str())
                }
                _ => String::new(),
            };
            let rate_part = match env.max_rate_reduction_percent {
                Some(max_pct) => format!(" | up to {:.0}% variable rate cuts", max_pct),
                None => String::new(),
            };
            out.push_str(&format!(
                "  Env '{}' [{}]: ~${:.2}/mo fixed{}{} | {} finding(s) ({} drop-in, {} advisory)\n",
                env.environment,
                env.environment_tier.as_str(),
                env.fixed_monthly_savings_usd,
                usage_part,
                rate_part,
                env.total_findings,
                env.drop_in_findings,
                env.advisory_findings
            ));
        }

        let total_usage_str = match (
            summary.total_estimated_usage_monthly_savings_usd,
            self.usage_tier,
        ) {
            (Some(est), Some(tier)) if est > 0.0 => {
                format!(" + ~${:.2}/mo est. usage @ {}", est, tier.as_str())
            }
            _ => String::new(),
        };
        out.push_str(&format!(
            "Total Savings: ~${:.2}/mo fixed{} ({} drop-in CI-blocking, {} advisory)\n\n",
            summary.total_fixed_monthly_savings_usd,
            total_usage_str,
            summary.drop_in_findings,
            summary.advisory_findings
        ));

        let findings_block = self
            .errors
            .iter()
            .map(|e| {
                let span_info = match e.line {
                    Some(line) => format!("{}:{}", e.file_path, line),
                    None => e.file_path.clone(),
                };
                let rem = e.violation.remediation();
                let source_line = match &e.source_location {
                    Some(src) => format!("\n  Source:   {}", src),
                    None => String::new(),
                };
                let mut block = format!(
                    "[{}] {} | {} [{}] | {}\n  Location: {}{}\n  Savings:  {}\n  Issue:    {}\n  Fix:      {}",
                    e.violation.confidence_tier().badge_label(),
                    e.violation.code(),
                    e.environment,
                    e.environment_tier.as_str(),
                    e.display_resource(),
                    span_info,
                    source_line,
                    e.violation.savings_badge(self.usage_tier),
                    e.violation.message(),
                    rem.summary,
                );
                if e.cdk_path.is_some() && !rem.cdk_hint.is_empty() {
                    block.push_str(&format!("\n  CDK Hint: {}", rem.cdk_hint));
                }
                let checks = e.violation.safety_checks();
                if let Some(first_check) = checks.first() {
                    block.push_str(&format!("\n  Precheck: {}", first_check));
                }
                block
            })
            .collect::<Vec<String>>()
            .join("\n\n");

        out.push_str(&findings_block);
        out
    }

    pub fn render_html(&self) -> String {
        let summary = self.build_executive_summary();
        let mut env_map: HashMap<String, HashMap<String, Vec<&ErrorDetail>>> = HashMap::new();

        for error in &self.errors {
            env_map
                .entry(error.environment.clone())
                .or_default()
                .entry(error.display_resource().to_string())
                .or_default()
                .push(error);
        }

        let environments: Vec<EnvironmentView> = summary
            .environments
            .iter()
            .map(|env_sum| {
                let resource_map = env_map.remove(&env_sum.environment).unwrap_or_default();
                let mut resources: Vec<ResourceGroupView> = resource_map
                    .into_iter()
                    .map(|(res_name, errors)| {
                        let mut violations: Vec<ViolationView> = errors
                            .into_iter()
                            .map(|e| {
                                let rem = e.violation.remediation();
                                let is_drop_in =
                                    e.violation.confidence_tier() == ConfidenceTier::DropIn;
                                ViolationView {
                                    code: e.violation.code(),
                                    title: e.violation.title().to_string(),
                                    is_drop_in,
                                    confidence_label: if is_drop_in {
                                        "Drop-In Win".to_string()
                                    } else {
                                        "Architecture Advisory".to_string()
                                    },
                                    savings_badge: e.violation.savings_badge(self.usage_tier),
                                    message: e.violation.message(),
                                    pricing_explanation: e.violation.pricing_explanation(),
                                    safety_checks: e.violation.safety_checks(),
                                    remediation_summary: rem.summary,
                                    before_yaml: rem.before_yaml,
                                    after_yaml: rem.after_yaml,
                                    show_cdk_hint: e.cdk_path.is_some() && !rem.cdk_hint.is_empty(),
                                    cdk_hint: rem.cdk_hint,
                                    source_location: e.source_location.clone(),
                                    file: e.file_path.clone(),
                                    line: e.line,
                                }
                            })
                            .collect();

                        violations.sort_by(|a, b| a.code.cmp(&b.code));

                        ResourceGroupView {
                            name: res_name,
                            violations,
                        }
                    })
                    .collect();

                resources.sort_by(|a, b| a.name.cmp(&b.name));

                EnvironmentView {
                    name: env_sum.environment.clone(),
                    tier_label: env_sum.environment_tier.as_str().to_string(),
                    is_non_prod: env_sum.environment_tier.is_non_prod(),
                    total_issues: env_sum.total_findings,
                    drop_in_count: env_sum.drop_in_findings,
                    advisory_count: env_sum.advisory_findings,
                    fixed_usd: format!("${:.2}/mo", env_sum.fixed_monthly_savings_usd),
                    est_usage_usd: format!(
                        "${:.2}/mo",
                        env_sum.estimated_usage_monthly_savings_usd.unwrap_or(0.0)
                    ),
                    max_rate_pct: env_sum
                        .max_rate_reduction_percent
                        .map(|p| format!("up to {:.0}%", p))
                        .unwrap_or_else(|| "—".to_string()),
                    rate_reductions: env_sum.rate_reductions.clone(),
                    resources,
                }
            })
            .collect();

        let template = ReportTemplate {
            generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            tool_version: env!("CARGO_PKG_VERSION"),
            pricing_region: PRICING_REGION,
            pricing_model: PRICING_MODEL,
            pricing_updated_at: PRICING_UPDATED_AT,
            total_issues: summary.total_findings,
            total_drop_in: summary.drop_in_findings,
            total_advisory: summary.advisory_findings,
            total_fixed_usd: format!("${:.2}/mo", summary.total_fixed_monthly_savings_usd),
            has_usage_tier: self.usage_tier.is_some(),
            usage_tier_label: self
                .usage_tier
                .map(|t| t.as_str().to_string())
                .unwrap_or_default(),
            total_est_usage_usd: format!(
                "${:.2}/mo",
                summary
                    .total_estimated_usage_monthly_savings_usd
                    .unwrap_or(0.0)
            ),
            environments,
        };

        template
            .render()
            .unwrap_or_else(|e| format!("Error generating report: {}", e))
    }

    pub fn render_json(&self) -> String {
        let summary = self.build_executive_summary();
        let findings: Vec<JsonFinding> = self
            .errors
            .iter()
            .map(|e| JsonFinding {
                code: e.violation.code(),
                title: e.violation.title().to_string(),
                confidence_tier: e.violation.confidence_tier(),
                environment: e.environment.clone(),
                environment_tier: e.environment_tier,
                resource: e.display_resource().to_string(),
                resource_id: e.resource_name.clone(),
                resource_type: e.resource_type.clone(),
                cdk_path: e.cdk_path.clone(),
                source_location: e.source_location.clone(),
                file: e.file_path.clone(),
                line: e.line,
                message: e.violation.message(),
                fixed_monthly_savings_usd: e.violation.fixed_monthly_savings_usd(),
                estimated_usage_monthly_savings_usd: e
                    .violation
                    .estimated_usage_savings_usd(self.usage_tier),
                rate_reduction_percent: e.violation.rate_reduction_percent(),
                unit_rate_delta: e.violation.unit_rate_delta(),
                pricing_explanation: e.violation.pricing_explanation(),
                safety_checks: e.violation.safety_checks(),
                remediation: e.violation.remediation(),
            })
            .collect();

        let report = JsonReport {
            schema_version: JSON_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION"),
            pricing_region: PRICING_REGION,
            pricing_model: PRICING_MODEL,
            pricing_updated_at: PRICING_UPDATED_AT,
            summary,
            findings,
            unused_suppressions: self.unused_suppressions.clone(),
        };
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| {
            "{\"schema_version\":\"1.0\",\"pricing_region\":\"us-east-1\",\"pricing_model\":\"on-demand-730h\",\"pricing_updated_at\":\"2027-01\",\"summary\":{},\"findings\":[]}".to_string()
        })
    }
}
