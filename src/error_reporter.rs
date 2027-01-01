use crate::rules::violations::Violation;
use askama::Template;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub struct ErrorReporter {
    errors: Vec<ErrorDetail>,
    current_file_path: String,
    current_environment: String,
    scanned_environments: HashSet<String>,
}

#[derive(Debug)]
pub struct ErrorDetail {
    pub violation: Box<dyn Violation>,
    pub resource_name: String,
    pub cdk_path: Option<String>,
    pub file_path: String,
    pub line: Option<usize>,
    pub environment: String,
}

impl ErrorDetail {
    pub fn new(
        violation: Box<dyn Violation>,
        resource_name: String,
        cdk_path: Option<String>,
        file_path: String,
        line: Option<usize>,
        environment: String,
    ) -> Self {
        Self {
            violation,
            resource_name,
            cdk_path,
            file_path,
            line,
            environment,
        }
    }

    pub fn display_resource(&self) -> &str {
        self.cdk_path.as_deref().unwrap_or(&self.resource_name)
    }
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportTemplate {
    generated_at: String,
    total_issues: usize,
    environments: Vec<EnvironmentView>,
}

struct EnvironmentView {
    name: String,
    resources: Vec<ResourceGroupView>,
    total_issues: usize,
}

struct ResourceGroupView {
    name: String,
    violations: Vec<ViolationView>,
}

struct ViolationView {
    code: String,
    message: String,
    file: String,
    line: Option<usize>,
}

impl ErrorReporter {
    pub fn new(file_path: &str) -> Self {
        ErrorReporter {
            errors: Vec::new(),
            current_file_path: file_path.to_string(),
            current_environment: "default".to_string(),
            scanned_environments: HashSet::new(),
        }
    }

    pub fn set_current_file(&mut self, file_path: &str) {
        self.current_file_path = file_path.to_string();
    }

    pub fn set_current_environment(&mut self, environment: &str) {
        self.current_environment = environment.to_string();
        self.scanned_environments.insert(environment.to_string());
    }

    pub fn add_error(
        &mut self,
        violation: Box<dyn Violation>,
        resource_name: &str,
        cdk_path: Option<&str>,
        line: Option<usize>,
    ) {
        self.scanned_environments
            .insert(self.current_environment.clone());
        let error_detail = ErrorDetail::new(
            violation,
            resource_name.to_string(),
            cdk_path.map(|s| s.to_string()),
            self.current_file_path.clone(),
            line,
            self.current_environment.clone(),
        );
        self.errors.push(error_detail);
    }

    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    pub fn render_errors(&self) -> String {
        self.errors
            .iter()
            .map(|e| {
                let span_info = match e.line {
                    Some(line) => format!("{}:{}", e.file_path, line),
                    None => e.file_path.clone(),
                };
                format!(
                    "{}:{}:{}\n{}\n",
                    e.violation.code(),
                    e.display_resource(),
                    e.violation.message(),
                    span_info,
                )
            })
            .collect::<Vec<String>>()
            .join("\n")
    }

    pub fn render_html(&self) -> String {
        let mut env_map: HashMap<String, HashMap<String, Vec<&ErrorDetail>>> = HashMap::new();

        for error in &self.errors {
            env_map
                .entry(error.environment.clone())
                .or_default()
                .entry(error.display_resource().to_string())
                .or_default()
                .push(error);
        }

        let env_names: Vec<String> = if self.scanned_environments.is_empty() {
            vec![self.current_environment.clone()]
        } else {
            self.scanned_environments.iter().cloned().collect()
        };

        let mut environments: Vec<EnvironmentView> = env_names
            .into_iter()
            .map(|env_name| {
                let resource_map = env_map.remove(&env_name).unwrap_or_default();
                let mut resources: Vec<ResourceGroupView> = resource_map
                    .into_iter()
                    .map(|(res_name, errors)| {
                        let mut violations: Vec<ViolationView> = errors
                            .into_iter()
                            .map(|e| ViolationView {
                                code: e.violation.code(),
                                message: e.violation.message(),
                                file: e.file_path.clone(),
                                line: e.line,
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

                let total_issues = resources.iter().map(|r| r.violations.len()).sum();

                EnvironmentView {
                    name: env_name,
                    resources,
                    total_issues,
                }
            })
            .collect();

        environments.sort_by(|a, b| a.name.cmp(&b.name));

        let template = ReportTemplate {
            generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            total_issues: self.errors.len(),
            environments,
        };

        template
            .render()
            .unwrap_or_else(|e| format!("Error generating report: {}", e))
    }

    pub fn render_json(&self) -> String {
        #[derive(Serialize)]
        struct JsonErrorDetail {
            code: String,
            message: String,
            resource: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            cdk_path: Option<String>,
            environment: String,
            file: String,
            line: Option<usize>,
        }

        let json_errors: Vec<JsonErrorDetail> = self
            .errors
            .iter()
            .map(|e| JsonErrorDetail {
                code: e.violation.code(),
                message: e.violation.message(),
                resource: e.display_resource().to_string(),
                cdk_path: e.cdk_path.clone(),
                environment: e.environment.clone(),
                file: e.file_path.clone(),
                line: e.line,
            })
            .collect();

        serde_json::to_string_pretty(&json_errors).unwrap_or_else(|_| "[]".to_string())
    }
}
