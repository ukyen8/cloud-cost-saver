use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Maps CDK construct paths (`ApiStack/OrdersHandler/Resource`) to authoring source locations
/// (`lib/api-stack.ts:24`, `infra/network_stack.py:42`) extracted from `cdk.out/tree.json`,
/// `cdk.out/manifest.json`, or inline `aws:cdk:metadata` stack traces.
#[derive(Debug, Default, Clone)]
pub struct CdkSourceMap {
    path_to_source: HashMap<String, String>,
    project_root: Option<PathBuf>,
}

impl CdkSourceMap {
    /// Loads optional `tree.json` and `manifest.json` adjacent to a synthesized CDK template.
    pub fn load_for_template(template_path: &Path) -> Self {
        let Some(parent_dir) = template_path.parent() else {
            return Self::default();
        };

        let project_root = infer_project_root(parent_dir);
        let mut map = Self {
            path_to_source: HashMap::new(),
            project_root,
        };

        let tree_path = parent_dir.join("tree.json");
        if tree_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&tree_path) {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                    map.ingest_tree_json(&json);
                }
            }
        }

        let manifest_path = parent_dir.join("manifest.json");
        if manifest_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&manifest_path) {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                    map.ingest_manifest_json(&json);
                }
            }
        }

        map
    }

    /// Resolves the best authoring `source_location` for a resource given its inline metadata
    /// trace (if present) and its `aws:cdk:path` (walking parent construct paths if the child
    /// `/Resource` node only carries internal `aws-cdk-lib` frames).
    pub fn resolve(
        &self,
        cdk_path: Option<&str>,
        inline_metadata_source: Option<&str>,
    ) -> Option<String> {
        if let Some(inline) = inline_metadata_source {
            return Some(self.relativize_source_location(inline));
        }

        let path = cdk_path?.trim_start_matches('/');
        if path.is_empty() {
            return None;
        }

        let mut candidate = path;
        loop {
            if let Some(found) = self.path_to_source.get(candidate) {
                return Some(found.clone());
            }
            match candidate.rsplit_once('/') {
                Some((parent, _)) if !parent.is_empty() => {
                    candidate = parent;
                }
                _ => break,
            }
        }

        None
    }

    fn ingest_tree_json(&mut self, root: &serde_json::Value) {
        if let Some(tree) = root.get("tree") {
            self.visit_tree_node(tree);
        }
    }

    fn visit_tree_node(&mut self, node: &serde_json::Value) {
        if let Some(path) = node.get("path").and_then(|v| v.as_str()) {
            let clean_path = path.trim_start_matches('/');
            if !clean_path.is_empty() {
                if let Some(src) = extract_source_from_json_node(node) {
                    let normalized = self.relativize_source_location(&src);
                    self.path_to_source
                        .entry(clean_path.to_string())
                        .or_insert(normalized);
                }
            }
        }

        if let Some(children) = node.get("children").and_then(|c| c.as_object()) {
            for child in children.values() {
                self.visit_tree_node(child);
            }
        }
    }

    fn ingest_manifest_json(&mut self, root: &serde_json::Value) {
        let Some(artifacts) = root.get("artifacts").and_then(|a| a.as_object()) else {
            return;
        };

        for artifact in artifacts.values() {
            let Some(metadata) = artifact.get("metadata").and_then(|m| m.as_object()) else {
                continue;
            };
            for (raw_path, entries_val) in metadata {
                let clean_path = raw_path.trim_start_matches('/');
                if clean_path.is_empty() || self.path_to_source.contains_key(clean_path) {
                    continue;
                }
                if let Some(entries) = entries_val.as_array() {
                    for entry in entries {
                        if let Some(src) = extract_source_from_json_value(entry) {
                            let normalized = self.relativize_source_location(&src);
                            self.path_to_source
                                .insert(clean_path.to_string(), normalized);
                            break;
                        }
                    }
                }
            }
        }
    }

    fn relativize_source_location(&self, raw_loc: &str) -> String {
        let Some(root) = &self.project_root else {
            return normalize_slashes(raw_loc);
        };
        let root_str = normalize_slashes(&root.to_string_lossy());
        let loc_norm = normalize_slashes(raw_loc);
        let prefix = if root_str.ends_with('/') {
            root_str
        } else {
            format!("{}/", root_str)
        };

        if let Some(stripped) = loc_norm.strip_prefix(&prefix) {
            if !stripped.is_empty() {
                return stripped.to_string();
            }
        }
        loc_norm
    }
}

fn infer_project_root(template_dir: &Path) -> Option<PathBuf> {
    let dir_name = template_dir.file_name().and_then(|n| n.to_str());
    if dir_name == Some("cdk.out") || dir_name.is_some_and(|n| n.starts_with("cdk.out")) {
        return template_dir
            .parent()
            .map(|p| p.to_path_buf())
            .filter(|p| !p.as_os_str().is_empty());
    }
    Some(template_dir.to_path_buf())
}

fn normalize_slashes(s: &str) -> String {
    s.replace('\\', "/")
}

/// Extracts an authoring source location (`file:line`) from inline CloudFormation `Metadata`
/// on a synthesized CDK resource (`aws:cdk:metadata`, `aws:cdk:trace`, `aws:cdk:source`).
pub(crate) fn extract_inline_cdk_source_yaml(metadata: &serde_yaml::Value) -> Option<String> {
    let map = metadata.as_mapping()?;

    for key in [
        "aws:cdk:source",
        "aws:cdk:sourceLocation",
        "aws:cdk:trace",
        "aws:cdk:stack-trace",
        "aws:cdk:metadata",
    ] {
        if let Some(val) = map.get(serde_yaml::Value::String(key.to_string())) {
            if let Some(src) = extract_source_from_yaml_value(val) {
                return Some(src);
            }
        }
    }

    None
}

fn extract_source_from_yaml_value(val: &serde_yaml::Value) -> Option<String> {
    match val {
        serde_yaml::Value::String(s) => parse_user_frame(s),
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                if let Some(found) = extract_source_from_yaml_value(item) {
                    return Some(found);
                }
            }
            None
        }
        serde_yaml::Value::Mapping(map) => {
            for key in ["sourceLocation", "source", "file", "trace", "stackTrace"] {
                if let Some(v) = map.get(serde_yaml::Value::String(key.to_string())) {
                    if key == "file" {
                        if let Some(file_str) = v.as_str() {
                            let line_opt = map
                                .get(serde_yaml::Value::String("line".to_string()))
                                .and_then(crate::parsers::cfn::value_as_u64);
                            let combined = match line_opt {
                                Some(l) => format!("{}:{}", file_str, l),
                                None => file_str.to_string(),
                            };
                            if let Some(parsed) = parse_user_frame(&combined) {
                                return Some(parsed);
                            }
                        }
                    } else if let Some(found) = extract_source_from_yaml_value(v) {
                        return Some(found);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_source_from_json_node(node: &serde_json::Value) -> Option<String> {
    for key in ["sourceLocation", "source", "trace", "stackTrace"] {
        if let Some(v) = node.get(key) {
            if let Some(found) = extract_source_from_json_value(v) {
                return Some(found);
            }
        }
    }

    if let Some(attrs) = node.get("attributes").and_then(|a| a.as_object()) {
        for key in [
            "aws:cdk:source",
            "aws:cdk:sourceLocation",
            "aws:cdk:trace",
            "aws:cdk:metadata",
        ] {
            if let Some(v) = attrs.get(key) {
                if let Some(found) = extract_source_from_json_value(v) {
                    return Some(found);
                }
            }
        }
    }

    None
}

fn extract_source_from_json_value(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => parse_user_frame(s),
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(found) = extract_source_from_json_value(item) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Object(obj) => {
            for key in ["sourceLocation", "source", "file", "trace", "stackTrace"] {
                if let Some(v) = obj.get(key) {
                    if key == "file" {
                        if let Some(file_str) = v.as_str() {
                            let line_opt = obj.get("line").and_then(|l| l.as_u64());
                            let combined = match line_opt {
                                Some(l) => format!("{}:{}", file_str, l),
                                None => file_str.to_string(),
                            };
                            if let Some(parsed) = parse_user_frame(&combined) {
                                return Some(parsed);
                            }
                        }
                    } else if let Some(found) = extract_source_from_json_value(v) {
                        return Some(found);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Parses a single V8 (TypeScript/JavaScript), Python, Go, Java, or C# stack frame or `file:line`
/// string and returns `Some("path/to/file.ext:line")` when it belongs to user authoring code
/// (skipping internal `node_modules`, `aws-cdk-lib`, `constructs`, `site-packages/aws_cdk`, `jsii`).
pub fn parse_user_frame(frame: &str) -> Option<String> {
    let trimmed = frame.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Python stack trace frame: `File "/app/infra/stack.py", line 42, in __init__`
    if let Some(after_file) = trimmed.strip_prefix("File \"") {
        if let Some((file_part, rest)) = after_file.split_once('"') {
            if is_internal_cdk_path(file_part) || !has_authoring_extension(file_part) {
                return None;
            }
            let line_num = rest
                .split("line ")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|d| d.parse::<u64>().ok());
            return Some(match line_opt_fmt(file_part, line_num) {
                Some(loc) => loc,
                None => normalize_slashes(file_part),
            });
        }
    }

    // 2. V8 / Node frame with parentheses: `at new ApiStack (/app/lib/api-stack.ts:24:18)`
    //    or `new Function (/app/lib/api-stack.ts:24:18)`
    let candidate = if let (Some(open), Some(close)) = (trimmed.rfind('('), trimmed.rfind(')')) {
        if open + 1 < close {
            &trimmed[open + 1..close]
        } else {
            trimmed
        }
    } else {
        trimmed.strip_prefix("at ").unwrap_or(trimmed).trim()
    };

    let candidate = candidate.strip_prefix("file://").unwrap_or(candidate);
    let (file_path, line_num) = split_file_line_col(candidate);

    if file_path.is_empty()
        || is_internal_cdk_path(file_path)
        || !has_authoring_extension(file_path)
    {
        return None;
    }

    Some(match line_opt_fmt(file_path, line_num) {
        Some(loc) => loc,
        None => normalize_slashes(file_path),
    })
}

fn line_opt_fmt(file_path: &str, line: Option<u64>) -> Option<String> {
    line.map(|l| format!("{}:{}", normalize_slashes(file_path), l))
}

fn split_file_line_col(input: &str) -> (&str, Option<u64>) {
    // Handle `path/to/file.ts:24:18` or `path/to/file.ts:24` (preserving Windows drive `C:/...`)
    let mut parts = input.rsplitn(3, ':');
    let last = parts.next().unwrap_or("");
    let second = parts.next();
    let third = parts.next();

    if let Ok(n1) = last.parse::<u64>() {
        if let Some(sec) = second {
            if let Ok(n2) = sec.parse::<u64>() {
                if let Some(file_part) = third {
                    return (file_part, Some(n2));
                }
            }
            // Only one trailing numeric `:line`
            let prefix_len = input.len().saturating_sub(last.len() + 1);
            return (&input[..prefix_len], Some(n1));
        }
    }

    (input, None)
}

fn is_internal_cdk_path(path: &str) -> bool {
    let norm = normalize_slashes(path);
    norm.contains("node_modules/")
        || norm.contains("/aws-cdk-lib/")
        || norm.starts_with("aws-cdk-lib/")
        || norm.contains("/constructs/")
        || norm.contains("site-packages/aws_cdk")
        || norm.contains("dist-packages/aws_cdk")
        || norm.contains("site-packages/jsii")
        || norm.contains("site-packages/constructs")
        || norm.starts_with("node:")
        || norm.starts_with("internal/")
        || norm.contains("<anonymous>")
}

fn has_authoring_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".java", ".cs",
        ".kt",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_parse_user_frame_v8_python_and_library_filtering() {
        assert_eq!(
            parse_user_frame(
                "new Function (/workspace/node_modules/aws-cdk-lib/aws-lambda/lib/function.js:120:10)"
            ),
            None
        );
        assert_eq!(
            parse_user_frame("new OrdersStack (/workspace/my-cdk-app/lib/orders-stack.ts:42:18)"),
            Some("/workspace/my-cdk-app/lib/orders-stack.ts:42".to_string())
        );
        assert_eq!(
            parse_user_frame(
                "  File \"/workspace/app/infra/network_stack.py\", line 29, in __init__"
            ),
            Some("/workspace/app/infra/network_stack.py:29".to_string())
        );
        assert_eq!(
            parse_user_frame(
                "  File \"/venv/lib/python3.12/site-packages/aws_cdk/aws_s3/__init__.py\", line 99, in __init__"
            ),
            None
        );
        assert_eq!(
            parse_user_frame("lib/api-stack.ts:17"),
            Some("lib/api-stack.ts:17".to_string())
        );
    }

    #[test]
    fn test_cdk_source_map_from_tree_and_manifest_with_parent_walk() {
        let dir = TempDir::new().unwrap();
        let cdk_out = dir.path().join("cdk.out");
        fs::create_dir_all(&cdk_out).unwrap();

        let ts_file = dir.path().join("lib/api-stack.ts");
        let py_file = dir.path().join("infra/worker_stack.py");

        // tree.json carries L2 parent construct trace on ApiStack/OrdersHandler
        fs::write(
            cdk_out.join("tree.json"),
            format!(
                r#"{{
  "version": "tree-0.1",
  "tree": {{
    "id": "App",
    "path": "",
    "children": {{
      "ApiStack": {{
        "id": "ApiStack",
        "path": "ApiStack",
        "children": {{
          "OrdersHandler": {{
            "id": "OrdersHandler",
            "path": "ApiStack/OrdersHandler",
            "attributes": {{
              "aws:cdk:metadata": [
                {{
                  "type": "aws:cdk:construct",
                  "trace": [
                    "new Function (/repo/node_modules/aws-cdk-lib/aws-lambda/lib/function.js:90:5)",
                    "new ApiStack ({}:28:22)"
                  ]
                }}
              ]
            }},
            "children": {{
              "Resource": {{
                "id": "Resource",
                "path": "ApiStack/OrdersHandler/Resource"
              }}
            }}
          }}
        }}
      }}
    }}
  }}
}}"#,
                ts_file.display()
            ),
        )
        .unwrap();

        // manifest.json carries Python stack trace for WorkerStack/Queue/Resource
        fs::write(
            cdk_out.join("manifest.json"),
            format!(
                r#"{{
  "version": "36.0.0",
  "artifacts": {{
    "WorkerStack": {{
      "type": "aws:cloudformation:stack",
      "metadata": {{
        "/WorkerStack/Queue/Resource": [
          {{
            "type": "aws:cdk:logicalId",
            "data": "Queue4A7E3555",
            "trace": [
              "File \"/venv/site-packages/aws_cdk/aws_sqs/__init__.py\", line 110, in __init__",
              "File \"{}\", line 54, in __init__"
            ]
          }}
        ]
      }}
    }}
  }}
}}"#,
                py_file.display()
            ),
        )
        .unwrap();

        let template_path = cdk_out.join("ApiStack.template.json");
        let source_map = CdkSourceMap::load_for_template(&template_path);

        // Child /Resource walks up to L2 parent construct ApiStack/OrdersHandler -> lib/api-stack.ts:28
        assert_eq!(
            source_map.resolve(Some("ApiStack/OrdersHandler/Resource"), None),
            Some("lib/api-stack.ts:28".to_string())
        );

        // Direct manifest hit -> infra/worker_stack.py:54
        assert_eq!(
            source_map.resolve(Some("WorkerStack/Queue/Resource"), None),
            Some("infra/worker_stack.py:54".to_string())
        );
    }
}
