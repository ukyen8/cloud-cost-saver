pub(crate) mod cdk_source;
pub(crate) mod cfn;
pub(crate) mod config;

use marked_yaml::{parse_yaml, Node};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SuppressionDirective {
    pub comment_line: usize,
    pub code: String,
}

pub trait LineMarker {
    fn get_resource_line(&self, paths: &[&str]) -> Option<usize>;
    fn matching_suppressions(
        &self,
        rule_code: &str,
        resource_key: &str,
        violation_line: Option<usize>,
    ) -> Vec<SuppressionDirective>;

    fn declared_suppressions(&self) -> &[SuppressionDirective] {
        &[]
    }
}

#[derive(Debug, Default)]
pub struct SuppressionMap {
    file_suppressions: Vec<SuppressionDirective>,
    line_suppressions: HashMap<usize, Vec<SuppressionDirective>>,
    declared: Vec<SuppressionDirective>,
}

impl SuppressionMap {
    pub fn from_source(doc: &str, is_json: bool) -> Self {
        if is_json {
            return Self::default();
        }

        let mut map = Self::default();
        let mut pending_comment_rules: Vec<SuppressionDirective> = Vec::new();

        for (idx, line) in doc.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed = line.trim();

            if trimmed.is_empty() {
                // Blank line breaks association of pending block comments
                pending_comment_rules.clear();
                continue;
            }

            if trimmed.starts_with('#') {
                let comment_body = trimmed.trim_start_matches('#').trim();
                if let Some(rules) = parse_ignore_directive_any(comment_body, IGNORE_FILE_PREFIXES)
                {
                    for code in rules {
                        let dir = SuppressionDirective {
                            comment_line: line_num,
                            code,
                        };
                        map.record_declared(&dir);
                        map.file_suppressions.push(dir);
                    }
                } else if let Some(rules) =
                    parse_ignore_directive_any(comment_body, IGNORE_LINE_PREFIXES)
                {
                    for code in rules {
                        let dir = SuppressionDirective {
                            comment_line: line_num,
                            code,
                        };
                        map.record_declared(&dir);
                        pending_comment_rules.push(dir);
                    }
                }
                continue;
            }

            // Non-empty, non-comment line: apply any pending above-line comment suppressions
            if !pending_comment_rules.is_empty() {
                map.line_suppressions
                    .entry(line_num)
                    .or_default()
                    .append(&mut pending_comment_rules);
            }

            // Check for trailing inline comment outside quotes
            if let Some(comment_body) = extract_trailing_comment(line) {
                if let Some(rules) = parse_ignore_directive_any(comment_body, IGNORE_FILE_PREFIXES)
                {
                    for code in rules {
                        let dir = SuppressionDirective {
                            comment_line: line_num,
                            code,
                        };
                        map.record_declared(&dir);
                        map.file_suppressions.push(dir);
                    }
                } else if let Some(rules) =
                    parse_ignore_directive_any(comment_body, IGNORE_LINE_PREFIXES)
                {
                    let mut dirs = Vec::with_capacity(rules.len());
                    for code in rules {
                        let dir = SuppressionDirective {
                            comment_line: line_num,
                            code,
                        };
                        map.record_declared(&dir);
                        dirs.push(dir);
                    }
                    map.line_suppressions
                        .entry(line_num)
                        .or_default()
                        .extend(dirs);
                }
            }
        }

        map
    }

    fn record_declared(&mut self, dir: &SuppressionDirective) {
        if !self.declared.contains(dir) {
            self.declared.push(dir.clone());
        }
    }

    pub fn declared(&self) -> &[SuppressionDirective] {
        &self.declared
    }

    pub fn matching_directives(
        &self,
        rule_code: &str,
        line: Option<usize>,
    ) -> Vec<SuppressionDirective> {
        let normalized = normalize_rule_code(rule_code);
        let mut hits = Vec::new();

        for dir in &self.file_suppressions {
            if dir.code == "*" || dir.code == normalized {
                hits.push(dir.clone());
            }
        }

        if let Some(line_num) = line {
            if let Some(rules) = self.line_suppressions.get(&line_num) {
                for dir in rules {
                    if (dir.code == "*" || dir.code == normalized) && !hits.contains(dir) {
                        hits.push(dir.clone());
                    }
                }
            }
        }

        hits
    }
}

pub fn normalize_rule_code(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase().replace('_', "-");
    if upper == "ALL" || upper == "*" {
        "*".to_string()
    } else {
        upper
    }
}

pub fn matches_suppression_set(set: &HashSet<String>, normalized_code: &str) -> bool {
    set.contains("*") || set.contains(normalized_code)
}

fn extract_trailing_comment(line: &str) -> Option<&str> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return Some(line[i + 1..].trim());
        }
    }
    None
}

/// Accepted inline suppression comment prefixes (`cloud-cost-saver-ignore:` is canonical; `ccs-ignore:` is the short form).
const IGNORE_LINE_PREFIXES: &[&str] = &["cloud-cost-saver-ignore:", "ccs-ignore:"];
const IGNORE_FILE_PREFIXES: &[&str] = &["cloud-cost-saver-ignore-file:", "ccs-ignore-file:"];

fn parse_ignore_directive_any(comment: &str, prefixes: &[&str]) -> Option<Vec<String>> {
    prefixes
        .iter()
        .find_map(|prefix| parse_ignore_directive(comment, prefix))
}

fn parse_ignore_directive(comment: &str, prefix: &str) -> Option<Vec<String>> {
    let lower = comment.to_ascii_lowercase();
    let pos = lower.find(prefix)?;
    let rest = comment[pos + prefix.len()..].trim();
    // Stop before optional reason delimiter `--`
    let rule_part = rest.split("--").next().unwrap_or(rest).trim();

    let mut rules = Vec::new();
    for token in rule_part.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = token.trim();
        if tok.is_empty() {
            continue;
        }
        let norm = normalize_rule_code(tok);
        if norm == "*" || is_rule_code_token(&norm) {
            rules.push(norm);
        } else {
            // Stop at free-text reason words
            break;
        }
    }

    if rules.is_empty() {
        None
    } else {
        Some(rules)
    }
}

fn is_rule_code_token(token: &str) -> bool {
    let Some((prefix, num)) = token.split_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && prefix.starts_with(|c: char| c.is_ascii_alphabetic())
        && prefix.chars().all(|c| c.is_ascii_alphanumeric())
        && !num.is_empty()
        && num.chars().all(|c| c.is_ascii_digit())
}

pub struct YamlLineMarker {
    node: Option<Node>,
    raw_lines: Vec<String>,
    is_json: bool,
    suppressions: SuppressionMap,
}

impl YamlLineMarker {
    pub fn from_source(doc: &str, is_json: bool) -> Self {
        let node = if is_json {
            parse_yaml(0, doc).ok()
        } else {
            let preprocessed = preprocess_yaml(doc);
            parse_yaml(0, &preprocessed)
                .ok()
                .or_else(|| parse_yaml(0, doc).ok())
        };
        let suppressions = SuppressionMap::from_source(doc, is_json);
        let raw_lines = doc.lines().map(|l| l.to_string()).collect();

        Self {
            node,
            raw_lines,
            is_json,
            suppressions,
        }
    }

    fn fallback_resource_line(&self, resource_key: &str) -> Option<usize> {
        let needle_yaml = format!("{}:", resource_key);
        let needle_json = format!("\"{}\"", resource_key);

        for (idx, line) in self.raw_lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if self.is_json {
                if let Some(rest) = trimmed.strip_prefix(&needle_json) {
                    if rest.trim_start().starts_with(':') {
                        return Some(idx + 1);
                    }
                }
            } else if trimmed == needle_yaml
                || trimmed.starts_with(&format!("{} ", needle_yaml))
                || trimmed.starts_with(&format!("{}\t", needle_yaml))
            {
                return Some(idx + 1);
            }
        }
        None
    }
}

impl LineMarker for YamlLineMarker {
    fn get_resource_line(&self, paths: &[&str]) -> Option<usize> {
        if paths.is_empty() {
            return None;
        }

        if let Some(root) = &self.node {
            if let Some(resources_node) = root.as_mapping().and_then(|m| m.get("Resources")) {
                let mut current = resources_node;
                let mut last_found_line: Option<usize> = None;

                for &segment in paths {
                    let Some(mapping) = current.as_mapping() else {
                        break;
                    };
                    if let Some((key_node, val_node)) =
                        mapping.iter().find(|(k, _)| k.as_str() == segment)
                    {
                        if let Some(start) = key_node.span().start() {
                            last_found_line = Some(start.line());
                        }
                        current = val_node;
                    } else {
                        break;
                    }
                }

                if last_found_line.is_some() {
                    return last_found_line;
                }
            }
        }

        self.fallback_resource_line(paths[0])
    }

    fn matching_suppressions(
        &self,
        rule_code: &str,
        resource_key: &str,
        violation_line: Option<usize>,
    ) -> Vec<SuppressionDirective> {
        let mut hits = self
            .suppressions
            .matching_directives(rule_code, violation_line);
        let resource_line = self.get_resource_line(&[resource_key]);
        if resource_line != violation_line {
            for dir in self
                .suppressions
                .matching_directives(rule_code, resource_line)
            {
                if !hits.contains(&dir) {
                    hits.push(dir);
                }
            }
        }
        hits
    }

    fn declared_suppressions(&self) -> &[SuppressionDirective] {
        self.suppressions.declared()
    }
}

pub(crate) fn get_yaml_line_marker(template: &str) -> Result<YamlLineMarker, std::io::Error> {
    let doc = fs::read_to_string(template)?;
    let is_json = template.ends_with(".json") || doc.trim_start().starts_with('{');
    Ok(YamlLineMarker::from_source(&doc, is_json))
}

/// Safely neutralizes CloudFormation short YAML tags (e.g., `!Ref`, `!Sub`, `!If`, `!FindInMap`)
/// so `marked-yaml` can parse the structure while preserving 1-to-1 line numbers and block scalars.
fn preprocess_yaml(doc: &str) -> String {
    let tag_re = Regex::new(r"![A-Za-z][A-Za-z0-9_:-]*").expect("valid tag regex");
    let mut out_lines = Vec::new();

    for line in doc.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || !line.contains('!') {
            out_lines.push(line.to_string());
            continue;
        }

        // Preserve comment portion untouched
        let (code_part, comment_part) = split_code_and_comment(line);
        let cleaned = strip_cfn_tags_outside_quotes(code_part, &tag_re);
        if let Some(comment) = comment_part {
            out_lines.push(format!("{}{}", cleaned, comment));
        } else {
            out_lines.push(cleaned);
        }
    }

    out_lines.join("\n")
}

fn split_code_and_comment(line: &str) -> (&str, Option<&str>) {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            return (&line[..i], Some(&line[i..]));
        }
    }
    (line, None)
}

fn strip_cfn_tags_outside_quotes(input: &str, tag_re: &Regex) -> String {
    let mut result = String::with_capacity(input.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        if escaped {
            result.push(ch);
            escaped = false;
            i += ch.len_utf8();
            continue;
        }
        if in_double && ch == '\\' {
            result.push(ch);
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            result.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            result.push(ch);
            i += 1;
            continue;
        }
        if ch == '!' && !in_single && !in_double {
            if let Some(m) = tag_re.find(&input[i..]) {
                if m.start() == 0 {
                    result.push_str(&" ".repeat(m.end()));
                    i += m.end();
                    continue;
                }
            }
        }
        result.push(ch);
        i += ch.len_utf8();
    }

    result
}

/// Auto-discovers templates (and optional `./samconfig.toml`) in `base_dir` when `-t` is omitted.
/// Priority:
/// 1. `cdk.out/*.template.json`
/// 2. `template.yaml` / `template.yml` / `template.json` (+ `./samconfig.toml` if present)
pub(crate) fn auto_discover_workspace(
    base_dir: &Path,
) -> Result<(Vec<PathBuf>, Option<PathBuf>), String> {
    let cdk_out = base_dir.join("cdk.out");
    if cdk_out.is_dir() {
        let mut cdk_templates = Vec::new();
        let mut other_templates = Vec::new();
        collect_templates_recursive(&cdk_out, &mut cdk_templates, &mut other_templates)?;
        cdk_templates.sort();
        if !cdk_templates.is_empty() {
            return Ok((cdk_templates, None));
        }
    }

    for candidate in ["template.yaml", "template.yml", "template.json"] {
        let candidate_path = base_dir.join(candidate);
        if candidate_path.is_file() {
            let samconfig_path = base_dir.join("samconfig.toml");
            let auto_samconfig = if samconfig_path.is_file() {
                Some(samconfig_path)
            } else {
                None
            };
            return Ok((vec![candidate_path], auto_samconfig));
        }
    }

    Err(
        "No CloudFormation, SAM, or CDK templates found in current directory \
        (checked 'cdk.out/*.template.json', 'template.yaml', 'template.yml'). \
        Pass -t <PATH> or run 'cdk synth' first."
            .to_string(),
    )
}

/// Discovers CloudFormation / SAM / CDK template files from a file path or directory (e.g. `cdk.out/`).
pub(crate) fn discover_templates(target: &str) -> Result<Vec<PathBuf>, String> {
    let path = Path::new(target);
    if !path.exists() {
        return Err(format!("Template path does not exist: '{}'", target));
    }

    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }

    if !path.is_dir() {
        return Err(format!(
            "Template path is neither a file nor a directory: '{}'",
            target
        ));
    }

    let mut cdk_templates = Vec::new();
    let mut other_templates = Vec::new();
    collect_templates_recursive(path, &mut cdk_templates, &mut other_templates)?;

    cdk_templates.sort();
    other_templates.sort();

    // If the directory looks like a CDK output directory (contains `*.template.json`),
    // prefer the synthesized CDK templates so auxiliary JSON/YAML files are not noise.
    let templates = if !cdk_templates.is_empty() {
        cdk_templates
    } else {
        other_templates
    };

    if templates.is_empty() {
        return Err(format!(
            "No CloudFormation, SAM, or CDK templates found in directory '{}'",
            target
        ));
    }

    Ok(templates)
}

fn collect_templates_recursive(
    dir: &Path,
    cdk_templates: &mut Vec<PathBuf>,
    other_templates: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", dir.display(), e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to read directory entry: {}", e))?;
        let entry_path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if entry_path.is_dir() {
            // Skip CDK asset bundles, Cookiecutter template dirs, and common non-template directories
            if name.starts_with("asset.")
                || name.starts_with('.')
                || name.contains("{{")
                || name == "node_modules"
                || name == "target"
                || name == "__snapshots__"
            {
                continue;
            }
            collect_templates_recursive(&entry_path, cdk_templates, other_templates)?;
            continue;
        }

        if name.contains("{{") {
            continue;
        }

        if name.ends_with(".template.json") && looks_like_cfn_template(&entry_path) {
            cdk_templates.push(entry_path);
            continue;
        }

        // Skip known non-CloudFormation config files
        if matches!(
            name.as_ref(),
            "manifest.json"
                | "tree.json"
                | "cdk.json"
                | "cdk.context.json"
                | "package.json"
                | "package-lock.json"
                | "tsconfig.json"
                | "serverless.yml"
                | "serverless.yaml"
                | "buildspec.yml"
                | "buildspec.yaml"
                | "appspec.yml"
                | "appspec.yaml"
                | "docker-compose.yml"
                | "docker-compose.yaml"
        ) {
            continue;
        }

        let is_candidate_ext = name.ends_with(".yaml")
            || name.ends_with(".yml")
            || name.ends_with(".json")
            || name.ends_with(".template");

        if is_candidate_ext && looks_like_cfn_template(&entry_path) {
            other_templates.push(entry_path);
        }
    }

    Ok(())
}

fn looks_like_cfn_template(path: &Path) -> bool {
    let Ok(raw_content) = fs::read_to_string(path) else {
        return false;
    };
    let content = raw_content.strip_prefix('\u{feff}').unwrap_or(&raw_content);

    // Skip unrendered Jinja / Cookiecutter generator templates (preserve CFN `{{resolve:...}}`)
    if content.contains("{{cookiecutter")
        || content.contains("{{ cookiecutter")
        || content.contains("{%")
    {
        return false;
    }

    let trimmed = content.trim_start();
    if trimmed.is_empty() {
        return false;
    }

    let is_json = path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with(".json"))
        || trimmed.starts_with('{');

    if is_json {
        return trimmed.starts_with('{')
            && (content.contains("\"Resources\"")
                || content.contains("\"AWSTemplateFormatVersion\""));
    }

    // YAML CloudFormation / SAM template: verify first meaningful line is a top-level mapping key
    // (rejecting captured CLI build output) and require a column-0 `Resources:` or `AWSTemplateFormatVersion`.
    let first_meaningful = content.lines().find(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#') && t != "---" && !t.starts_with("%YAML")
    });
    let Some(first_line) = first_meaningful else {
        return false;
    };
    if first_line.starts_with(' ') || first_line.starts_with('\t') || !first_line.contains(':') {
        return false;
    }

    content.lines().any(|line| {
        line.starts_with("Resources:")
            || line.starts_with("\"Resources\":")
            || line.starts_with("'Resources':")
            || line.starts_with("AWSTemplateFormatVersion")
    })
}
