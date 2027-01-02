use crate::parsers::config::{classify_env_text, EnvTier};
use crate::parsers::normalize_rule_code;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

const MAX_INTRINSIC_DEPTH: usize = 32;

#[derive(Debug, Serialize)]
pub(crate) struct CloudFormation {
    #[serde(rename = "AWSTemplateFormatVersion")]
    pub awstemplate_format_version: Option<String>,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "Transform")]
    pub transform: Option<serde_yaml::Value>,
    #[serde(rename = "Metadata")]
    pub metadata: Option<serde_yaml::Value>,
    #[serde(rename = "Parameters")]
    pub parameters: Option<HashMap<String, Parameter>>,
    #[serde(rename = "Mappings")]
    pub mappings: Option<HashMap<String, Mapping>>,
    #[serde(rename = "Globals")]
    pub globals: Option<Globals>,
    #[serde(rename = "Conditions")]
    pub conditions: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(rename = "Resources")]
    pub resources: Option<IndexMap<String, Resource>>,
    #[serde(rename = "Outputs")]
    pub outputs: Option<HashMap<String, Output>>,
    #[serde(flatten)]
    pub other: HashMap<String, serde_yaml::Value>,
}

impl CloudFormation {
    pub fn template_metadata_suppressions(&self) -> HashSet<String> {
        self.metadata
            .as_ref()
            .map(extract_metadata_suppressions)
            .unwrap_or_default()
    }

    /// Returns true if this template defines an S3 or DynamoDB Gateway VPC Endpoint.
    pub fn has_s3_or_dynamodb_gateway_endpoint(&self) -> bool {
        let Some(resources) = &self.resources else {
            return false;
        };
        for resource in resources.values() {
            if let AWSResourceType::EC2VPCEndpoint = &resource.type_ {
                let Some(properties) = &resource.properties else {
                    continue;
                };
                let ep_type = properties
                    .get("VpcEndpointType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Gateway");
                if !ep_type.eq_ignore_ascii_case("Gateway") {
                    continue;
                }
                if let Some(service_name_val) = properties.get("ServiceName") {
                    let mut texts = Vec::new();
                    let mut refs = Vec::new();
                    collect_text_and_refs(service_name_val, &mut texts, &mut refs);
                    let is_s3_or_ddb = texts.iter().any(|t| {
                        let lower = t.to_ascii_lowercase();
                        lower.contains("s3") || lower.contains("dynamodb")
                    });
                    if is_s3_or_ddb {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Returns true if this template defines its own VPC networking topology locally.
    pub fn defines_local_vpc(&self) -> bool {
        self.resources.as_ref().is_some_and(|resources| {
            resources.values().any(|r| {
                matches!(
                    r.type_,
                    AWSResourceType::EC2VPC
                        | AWSResourceType::EC2Subnet
                        | AWSResourceType::EC2RouteTable
                )
            })
        })
    }

    /// Returns true if this template appears to be synthesized by AWS CDK.
    pub fn is_cdk_synthesized(&self) -> bool {
        let has_cdk_path = self
            .resources
            .as_ref()
            .is_some_and(|resources| resources.values().any(|r| r.cdk_path.is_some()));
        if has_cdk_path {
            return true;
        }
        self.parameters.as_ref().is_some_and(|params| {
            params
                .get("BootstrapVersion")
                .and_then(|p| p.default.as_ref())
                .and_then(value_as_string)
                .is_some_and(|d| d.contains("/cdk-bootstrap/"))
        })
    }

    /// Counts Application Load Balancers (`AWS::ElasticLoadBalancingV2::LoadBalancer` with `Type` omitted or `application`).
    pub fn count_application_load_balancers(&self) -> usize {
        let Some(resources) = &self.resources else {
            return 0;
        };
        resources
            .values()
            .filter(|r| {
                if !matches!(r.type_, AWSResourceType::ElbV2LoadBalancer) {
                    return false;
                }
                let lb_type = r
                    .properties
                    .as_ref()
                    .and_then(|p| p.get("Type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("application");
                lb_type.eq_ignore_ascii_case("application")
            })
            .count()
    }

    pub fn resolve_parameters(&mut self, samconfig: Option<&SamConfig>, environment: &str) {
        // 1. Apply parameter overrides from samconfig.toml (global first, then deploy)
        if let Some(samconfig) = samconfig {
            if let Some(samconfig_section) = samconfig.environments.get(environment) {
                let mut overrides: HashMap<String, String> = HashMap::new();
                if let Some(global_overrides) = samconfig_section
                    .global
                    .as_ref()
                    .and_then(|g| g.parameters.as_ref())
                    .and_then(|p| p.parameter_overrides.as_ref())
                {
                    overrides.extend(global_overrides.iter().map(|(k, v)| (k.clone(), v.clone())));
                }
                if let Some(deploy_overrides) = samconfig_section
                    .deploy
                    .as_ref()
                    .and_then(|d| d.parameters.as_ref())
                    .and_then(|p| p.parameter_overrides.as_ref())
                {
                    overrides.extend(deploy_overrides.iter().map(|(k, v)| (k.clone(), v.clone())));
                }

                if let Some(parameters) = self.parameters.as_mut() {
                    for (k, v) in parameters.iter_mut() {
                        if let Some(override_val) = overrides.get(k) {
                            v.default = Some(serde_yaml::Value::String(strip_surrounding_quotes(
                                override_val,
                            )));
                        }
                    }
                }
            }
        }

        // 2. Evaluate all conditions so `!If` / `Fn::If` can be resolved inside Globals and Properties
        let resolved_conditions = self.evaluate_all_conditions();

        // 3. Resolve intrinsics (!Ref, !FindInMap, !If & long Fn::* forms) across Globals
        if let Some(mut globals) = self.globals.take() {
            if let Some(ref mut section) = globals.function {
                for val in section.values_mut() {
                    *val = self.resolve_value_full(val, &resolved_conditions, 0);
                }
            }
            if let Some(ref mut section) = globals.api {
                for val in section.values_mut() {
                    *val = self.resolve_value_full(val, &resolved_conditions, 0);
                }
            }
            if let Some(ref mut section) = globals.http_api {
                for val in section.values_mut() {
                    *val = self.resolve_value_full(val, &resolved_conditions, 0);
                }
            }
            if let Some(ref mut section) = globals.state_machine {
                for val in section.values_mut() {
                    *val = self.resolve_value_full(val, &resolved_conditions, 0);
                }
            }
            if let Some(ref mut section) = globals.simple_table {
                for val in section.values_mut() {
                    *val = self.resolve_value_full(val, &resolved_conditions, 0);
                }
            }
            self.globals = Some(globals);
        }

        // 4. Resolve intrinsics across all Resource Properties (and strip AWS::NoValue entries)
        if let Some(mut resources) = self.resources.take() {
            for resource in resources.values_mut() {
                if let Some(props) = resource.properties.as_mut() {
                    let keys: Vec<String> = props.keys().cloned().collect();
                    for prop_key in keys {
                        if let Some(val) = props.get(&prop_key) {
                            let resolved = self.resolve_value_full(val, &resolved_conditions, 0);
                            if is_aws_no_value(&resolved) {
                                props.remove(&prop_key);
                            } else {
                                props.insert(prop_key, resolved);
                            }
                        }
                    }
                }
            }

            // 5. Apply Globals.Function defaults to Lambda resources safely
            if let Some(global_function_settings) =
                self.globals.as_ref().and_then(|g| g.function.as_ref())
            {
                for resource in resources.values_mut() {
                    if let AWSResourceType::LambdaFunction
                    | AWSResourceType::LambdaServerlessFunction = &resource.type_
                    {
                        let properties = resource.properties.get_or_insert_with(HashMap::new);

                        // Merge global function Environment.Variables if defined
                        if let Some(global_function_envs) = global_function_settings
                            .get("Environment")
                            .and_then(|e| e.get("Variables"))
                            .and_then(|v| v.as_mapping())
                        {
                            let env_entry = properties
                                .entry("Environment".to_string())
                                .or_insert_with(|| {
                                    serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
                                });

                            if let Some(env_map) = env_entry.as_mapping_mut() {
                                let vars_entry = env_map
                                    .entry(serde_yaml::Value::String("Variables".to_string()))
                                    .or_insert_with(|| {
                                        serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
                                    });

                                if let Some(env_vars) = vars_entry.as_mapping_mut() {
                                    for (k, v) in global_function_envs {
                                        env_vars.entry(k.clone()).or_insert_with(|| v.clone());
                                    }
                                }
                            }
                        }

                        // Apply Architectures
                        if let Some(architecture) = global_function_settings.get("Architectures") {
                            properties
                                .entry("Architectures".to_string())
                                .or_insert_with(|| architecture.clone());
                        }

                        // Apply MemorySize
                        if let Some(memory_size) = global_function_settings.get("MemorySize") {
                            properties
                                .entry("MemorySize".to_string())
                                .or_insert_with(|| memory_size.clone());
                        }

                        // Apply VpcConfig
                        if let Some(vpc_config) = global_function_settings.get("VpcConfig") {
                            properties
                                .entry("VpcConfig".to_string())
                                .or_insert_with(|| vpc_config.clone());
                        }

                        // Apply ProvisionedConcurrencyConfig
                        if let Some(pcc) =
                            global_function_settings.get("ProvisionedConcurrencyConfig")
                        {
                            properties
                                .entry("ProvisionedConcurrencyConfig".to_string())
                                .or_insert_with(|| pcc.clone());
                        }

                        // Apply LoggingConfig
                        if let Some(logging_config) = global_function_settings.get("LoggingConfig")
                        {
                            properties
                                .entry("LoggingConfig".to_string())
                                .or_insert_with(|| logging_config.clone());
                        }

                        // Apply EventInvokeConfig for AWS::Serverless::Function
                        if let Some(event_invoke_config) =
                            global_function_settings.get("EventInvokeConfig")
                        {
                            if let AWSResourceType::LambdaServerlessFunction = &resource.type_ {
                                properties
                                    .entry("EventInvokeConfig".to_string())
                                    .or_insert_with(|| event_invoke_config.clone());
                            }
                        }

                        // Merge Tags if global Tags is a mapping and resource is SAM Function
                        if let Some(global_tags) = global_function_settings.get("Tags") {
                            if let Some(global_tags_map) = global_tags.as_mapping() {
                                match properties.get_mut("Tags") {
                                    Some(existing_tags) => {
                                        if let Some(existing_map) = existing_tags.as_mapping_mut() {
                                            for (k, v) in global_tags_map {
                                                existing_map
                                                    .entry(k.clone())
                                                    .or_insert_with(|| v.clone());
                                            }
                                        }
                                    }
                                    None => {
                                        properties.insert("Tags".to_string(), global_tags.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 6. Apply Globals.Api defaults to AWS::Serverless::Api resources
            if let Some(global_api_settings) = self.globals.as_ref().and_then(|g| g.api.as_ref()) {
                for resource in resources.values_mut() {
                    if let AWSResourceType::ServerlessApi = &resource.type_ {
                        let properties = resource.properties.get_or_insert_with(HashMap::new);
                        for key in [
                            "CacheClusterEnabled",
                            "CacheClusterSize",
                            "EndpointConfiguration",
                            "Auth",
                            "Models",
                        ] {
                            if let Some(val) = global_api_settings.get(key) {
                                properties
                                    .entry(key.to_string())
                                    .or_insert_with(|| val.clone());
                            }
                        }
                    }
                }
            }

            // 7. Apply Globals.SimpleTable defaults to AWS::Serverless::SimpleTable resources
            if let Some(global_table_settings) =
                self.globals.as_ref().and_then(|g| g.simple_table.as_ref())
            {
                for resource in resources.values_mut() {
                    if let AWSResourceType::ServerlessSimpleTable = &resource.type_ {
                        let properties = resource.properties.get_or_insert_with(HashMap::new);
                        for key in ["ProvisionedThroughput", "SSESpecification"] {
                            if let Some(val) = global_table_settings.get(key) {
                                properties
                                    .entry(key.to_string())
                                    .or_insert_with(|| val.clone());
                            }
                        }
                    }
                }
            }

            // 8. Apply Globals.StateMachine defaults to AWS::Serverless::StateMachine resources
            if let Some(global_sm_settings) =
                self.globals.as_ref().and_then(|g| g.state_machine.as_ref())
            {
                for resource in resources.values_mut() {
                    if let AWSResourceType::ServerlessStateMachine = &resource.type_ {
                        let properties = resource.properties.get_or_insert_with(HashMap::new);
                        for key in ["Type", "Logging", "Tracing", "PropagateTags"] {
                            if let Some(val) = global_sm_settings.get(key) {
                                properties
                                    .entry(key.to_string())
                                    .or_insert_with(|| val.clone());
                            }
                        }
                    }
                }
            }

            self.resources = Some(resources);
        }
    }

    /// Infers the effective environment name and `EnvTier` (`Prod` vs `NonProd`) for a resolved template.
    /// Defaults conservatively to `EnvTier::Prod` when no non-prod indicator is found.
    pub fn resolve_environment_context(
        &self,
        env_key: &str,
        explicit_env_flag: bool,
        samconfig: Option<&SamConfig>,
        template_path: &Path,
    ) -> (String, EnvTier) {
        // 1. Direct match on `-e` or `samconfig.toml` section key
        if let Some((tier, _)) = classify_env_text(env_key) {
            return (env_key.to_string(), tier);
        }

        // 2. Match on `samconfig.toml` stack_name for this section
        if let Some(sc) = samconfig {
            if let Some(section) = sc.environments.get(env_key) {
                let stack_name = section
                    .deploy
                    .as_ref()
                    .and_then(|d| d.parameters.as_ref())
                    .and_then(|p| p.stack_name.as_deref())
                    .or_else(|| {
                        section
                            .global
                            .as_ref()
                            .and_then(|g| g.parameters.as_ref())
                            .and_then(|p| p.stack_name.as_deref())
                    });
                if let Some(sn) = stack_name {
                    if let Some((tier, _)) = classify_env_text(sn) {
                        return (env_key.to_string(), tier);
                    }
                }
            }
        }

        // 3. Match on CDK stack filename stem (`*.template.json`) or `aws:cdk:path` stack root
        let file_name = template_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let is_cdk_file = file_name.ends_with(".template.json");

        if is_cdk_file {
            let stem = strip_template_extensions(&file_name);
            if let Some((tier, inferred_label)) = classify_env_text(stem) {
                let label = if !explicit_env_flag && samconfig.is_none() && env_key == "default" {
                    inferred_label
                } else {
                    env_key.to_string()
                };
                return (label, tier);
            }
        }

        if let Some(resources) = &self.resources {
            for res in resources.values() {
                if let Some(cdk_path) = &res.cdk_path {
                    let stack_root = cdk_path.split('/').next().unwrap_or(cdk_path);
                    if let Some((tier, inferred_label)) = classify_env_text(stack_root) {
                        let label =
                            if !explicit_env_flag && samconfig.is_none() && env_key == "default" {
                                inferred_label
                            } else {
                                env_key.to_string()
                            };
                        return (label, tier);
                    }
                }
            }
        }

        // 4. Match on resolved environment/stage template Parameters
        if let Some(params) = &self.parameters {
            for (param_name, param) in params {
                let lower = param_name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "env"
                        | "environment"
                        | "stage"
                        | "stagename"
                        | "appenv"
                        | "deployenv"
                        | "deploymentstage"
                ) {
                    if let Some(default_val) = param.default.as_ref().and_then(value_as_string) {
                        if let Some((tier, _)) = classify_env_text(&default_val) {
                            return (env_key.to_string(), tier);
                        }
                    }
                }
            }
        }

        // Conservative fallback: assume Prod safety constraints when unclassified
        (env_key.to_string(), EnvTier::Prod)
    }

    pub fn apply_conditions(&mut self) {
        if self.conditions.is_none() {
            return;
        }
        let resolved_conditions = self.evaluate_all_conditions();

        if let Some(resources) = self.resources.as_mut() {
            resources.retain(|_, resource| {
                if let Some(serde_yaml::Value::String(condition_name)) =
                    resource.other.get("Condition")
                {
                    return *resolved_conditions.get(condition_name).unwrap_or(&true);
                }
                true
            });
        }
    }

    fn evaluate_all_conditions(&self) -> HashMap<String, bool> {
        let mut resolved = HashMap::new();
        if let Some(conditions) = &self.conditions {
            for (name, condition) in conditions {
                resolved.insert(name.clone(), self.evaluate_condition(condition, 0));
            }
        }
        resolved
    }

    fn evaluate_condition(&self, value: &serde_yaml::Value, depth: usize) -> bool {
        if depth > MAX_INTRINSIC_DEPTH {
            return false;
        }

        if let Some((intrinsic, inner)) = extract_intrinsic(value) {
            match intrinsic.as_str() {
                "Fn::Equals" => {
                    if let Some(seq) = inner.as_sequence() {
                        if seq.len() == 2 {
                            let empty_conds = HashMap::new();
                            let left = self.resolve_value_full(&seq[0], &empty_conds, depth + 1);
                            let right = self.resolve_value_full(&seq[1], &empty_conds, depth + 1);
                            return values_equal_cfn(&left, &right);
                        }
                    }
                }
                "Fn::Not" => {
                    if let Some(seq) = inner.as_sequence() {
                        if let Some(first) = seq.first() {
                            return !self.evaluate_condition(first, depth + 1);
                        }
                    }
                    return !self.evaluate_condition(inner, depth + 1);
                }
                "Fn::And" => {
                    if let Some(seq) = inner.as_sequence() {
                        return seq.iter().all(|v| self.evaluate_condition(v, depth + 1));
                    }
                }
                "Fn::Or" => {
                    if let Some(seq) = inner.as_sequence() {
                        return seq.iter().any(|v| self.evaluate_condition(v, depth + 1));
                    }
                }
                "Condition" => {
                    if let Some(cond_name) = inner.as_str() {
                        if let Some(cond_expr) =
                            self.conditions.as_ref().and_then(|c| c.get(cond_name))
                        {
                            return self.evaluate_condition(cond_expr, depth + 1);
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn resolve_value_full(
        &self,
        value: &serde_yaml::Value,
        conditions: &HashMap<String, bool>,
        depth: usize,
    ) -> serde_yaml::Value {
        if depth > MAX_INTRINSIC_DEPTH {
            return value.clone();
        }

        if let Some((intrinsic, inner)) = extract_intrinsic(value) {
            match intrinsic.as_str() {
                "Ref" => {
                    if let Some(ref_name) = inner.as_str() {
                        if let Some(param) = self.parameters.as_ref().and_then(|p| p.get(ref_name))
                        {
                            if let Some(default) = &param.default {
                                return default.clone();
                            }
                        }
                    }
                    return value.clone();
                }
                "Fn::FindInMap" => {
                    if let Some(seq) = inner.as_sequence() {
                        if seq.len() >= 3 {
                            let map_name_val =
                                self.resolve_value_full(&seq[0], conditions, depth + 1);
                            let top_key_val =
                                self.resolve_value_full(&seq[1], conditions, depth + 1);
                            let second_key_val =
                                self.resolve_value_full(&seq[2], conditions, depth + 1);

                            if let (Some(map_name), Some(top_key), Some(second_key)) = (
                                value_as_string(&map_name_val),
                                value_as_string(&top_key_val),
                                value_as_string(&second_key_val),
                            ) {
                                if let Some(found) = self
                                    .mappings
                                    .as_ref()
                                    .and_then(|m| m.get(&map_name))
                                    .and_then(|map| map.get_value(&top_key, &second_key))
                                {
                                    return self.resolve_value_full(&found, conditions, depth + 1);
                                }
                                if let Some(default_val) =
                                    seq.get(3).and_then(|opt| opt.get("DefaultValue"))
                                {
                                    return self.resolve_value_full(
                                        default_val,
                                        conditions,
                                        depth + 1,
                                    );
                                }
                            }
                        }
                    }
                    return value.clone();
                }
                "Fn::If" => {
                    if let Some(seq) = inner.as_sequence() {
                        if seq.len() == 3 {
                            if let Some(cond_name) = seq[0].as_str() {
                                if let Some(&cond_result) = conditions.get(cond_name) {
                                    let chosen = if cond_result { &seq[1] } else { &seq[2] };
                                    return self.resolve_value_full(chosen, conditions, depth + 1);
                                }
                            }
                        }
                    }
                    return value.clone();
                }
                _ => {
                    // For other intrinsics (e.g., Fn::Sub, Fn::Join), resolve nested values inside them
                    let resolved_inner = self.resolve_value_full(inner, conditions, depth + 1);
                    return match value {
                        serde_yaml::Value::Tagged(tagged) => {
                            serde_yaml::Value::Tagged(Box::new(serde_yaml::value::TaggedValue {
                                tag: tagged.tag.clone(),
                                value: resolved_inner,
                            }))
                        }
                        serde_yaml::Value::Mapping(_) => {
                            let mut m = serde_yaml::Mapping::new();
                            m.insert(
                                serde_yaml::Value::String(intrinsic.to_string()),
                                resolved_inner,
                            );
                            serde_yaml::Value::Mapping(m)
                        }
                        _ => value.clone(),
                    };
                }
            }
        }

        match value {
            serde_yaml::Value::Mapping(map) => {
                let mut new_map = serde_yaml::Mapping::with_capacity(map.len());
                for (k, v) in map {
                    let resolved_v = self.resolve_value_full(v, conditions, depth + 1);
                    if !is_aws_no_value(&resolved_v) {
                        new_map.insert(k.clone(), resolved_v);
                    }
                }
                serde_yaml::Value::Mapping(new_map)
            }
            serde_yaml::Value::Sequence(seq) => {
                let mut new_seq = Vec::with_capacity(seq.len());
                for item in seq {
                    let resolved_item = self.resolve_value_full(item, conditions, depth + 1);
                    if !is_aws_no_value(&resolved_item) {
                        new_seq.push(resolved_item);
                    }
                }
                serde_yaml::Value::Sequence(new_seq)
            }
            _ => value.clone(),
        }
    }
}

/// Extracts CloudFormation intrinsic function name and argument from either
/// short YAML tag syntax (`!Ref`, `!FindInMap`, `!If`, etc.) or
/// long mapping syntax (`{"Ref": ...}`, `{"Fn::FindInMap": ...}`, `{"Fn::If": ...}`).
pub(crate) fn extract_intrinsic(value: &serde_yaml::Value) -> Option<(String, &serde_yaml::Value)> {
    match value {
        serde_yaml::Value::Tagged(tagged) => {
            let raw_tag = tagged.tag.to_string();
            let normalized = match raw_tag.as_str() {
                "Ref" | "!Ref" => "Ref",
                "Condition" | "!Condition" => "Condition",
                "FindInMap" | "!FindInMap" => "Fn::FindInMap",
                "If" | "!If" => "Fn::If",
                "Equals" | "!Equals" => "Fn::Equals",
                "Not" | "!Not" => "Fn::Not",
                "And" | "!And" => "Fn::And",
                "Or" | "!Or" => "Fn::Or",
                "Sub" | "!Sub" => "Fn::Sub",
                "Join" | "!Join" => "Fn::Join",
                "GetAtt" | "!GetAtt" => "Fn::GetAtt",
                "Select" | "!Select" => "Fn::Select",
                "Split" | "!Split" => "Fn::Split",
                "Base64" | "!Base64" => "Fn::Base64",
                "ImportValue" | "!ImportValue" => "Fn::ImportValue",
                "GetAZs" | "!GetAZs" => "Fn::GetAZs",
                "Cidr" | "!Cidr" => "Fn::Cidr",
                "Transform" | "!Transform" => "Fn::Transform",
                other => other.strip_prefix('!').unwrap_or(other),
            };
            Some((normalized.to_string(), &tagged.value))
        }
        serde_yaml::Value::Mapping(map) if map.len() == 1 => {
            let (k, v) = map.iter().next()?;
            let key_str = k.as_str()?;
            if key_str == "Ref" || key_str == "Condition" || key_str.starts_with("Fn::") {
                Some((key_str.to_string(), v))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) fn is_aws_no_value(value: &serde_yaml::Value) -> bool {
    matches!(
        extract_intrinsic(value),
        Some((ref k, inner)) if k == "Ref" && inner.as_str() == Some("AWS::NoValue")
    )
}

fn values_equal_cfn(left: &serde_yaml::Value, right: &serde_yaml::Value) -> bool {
    if left == right {
        return true;
    }
    if let (Some(ls), Some(rs)) = (value_as_string(left), value_as_string(right)) {
        return ls == rs;
    }
    false
}

pub(crate) fn value_as_string(value: &serde_yaml::Value) -> Option<String> {
    match value {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn value_as_u64(value: &serde_yaml::Value) -> Option<u64> {
    match value {
        serde_yaml::Value::Number(n) => n.as_u64(),
        serde_yaml::Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

pub(crate) fn value_as_f64(value: &serde_yaml::Value) -> Option<f64> {
    match value {
        serde_yaml::Value::Number(n) => n.as_f64(),
        serde_yaml::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

pub(crate) fn value_as_bool(value: &serde_yaml::Value) -> Option<bool> {
    match value {
        serde_yaml::Value::Bool(b) => Some(*b),
        serde_yaml::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        serde_yaml::Value::Number(n) => match n.as_u64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Collects literal text fragments and referenced logical IDs from strings,
/// `!Ref`/`Ref`, `!Sub`/`Fn::Sub`, `!Join`/`Fn::Join`, and `!GetAtt`/`Fn::GetAtt`.
pub(crate) fn collect_text_and_refs(
    value: &serde_yaml::Value,
    texts: &mut Vec<String>,
    refs: &mut Vec<String>,
) {
    if let Some((intrinsic, inner)) = extract_intrinsic(value) {
        match intrinsic.as_str() {
            "Ref" => {
                if let Some(s) = inner.as_str() {
                    refs.push(s.to_string());
                }
            }
            "Fn::GetAtt" => match inner {
                serde_yaml::Value::String(s) => {
                    if let Some((res, _)) = s.split_once('.') {
                        refs.push(res.to_string());
                    }
                    texts.push(s.clone());
                }
                serde_yaml::Value::Sequence(seq) => {
                    if let Some(res) = seq.first().and_then(|v| v.as_str()) {
                        refs.push(res.to_string());
                    }
                }
                _ => {}
            },
            "Fn::Sub" => match inner {
                serde_yaml::Value::String(s) => {
                    texts.push(s.clone());
                    extract_sub_vars(s, refs);
                }
                serde_yaml::Value::Sequence(seq) => {
                    if let Some(s) = seq.first().and_then(|v| v.as_str()) {
                        texts.push(s.to_string());
                        extract_sub_vars(s, refs);
                    }
                    if let Some(vars_map) = seq.get(1).and_then(|v| v.as_mapping()) {
                        for (_, v) in vars_map {
                            collect_text_and_refs(v, texts, refs);
                        }
                    }
                }
                _ => {}
            },
            "Fn::Join" => {
                if let Some(seq) = inner.as_sequence() {
                    let delim = seq.first().and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(parts) = seq.get(1).and_then(|v| v.as_sequence()) {
                        let mut joined = String::new();
                        for (idx, part) in parts.iter().enumerate() {
                            if idx > 0 {
                                joined.push_str(delim);
                            }
                            if let Some(s) = value_as_string(part) {
                                joined.push_str(&s);
                            } else {
                                collect_text_and_refs(part, texts, refs);
                            }
                        }
                        if !joined.is_empty() {
                            texts.push(joined);
                        }
                    }
                }
            }
            _ => {
                collect_text_and_refs(inner, texts, refs);
            }
        }
        return;
    }

    match value {
        serde_yaml::Value::String(s) => texts.push(s.clone()),
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                collect_text_and_refs(item, texts, refs);
            }
        }
        serde_yaml::Value::Mapping(map) => {
            for v in map.values() {
                collect_text_and_refs(v, texts, refs);
            }
        }
        _ => {}
    }
}

fn extract_sub_vars(template: &str, refs: &mut Vec<String>) {
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let var = &after[..end];
            if !var.starts_with('!') {
                // Handle ${LogicalId} and ${LogicalId.Attr}
                let logical_id = var.split('.').next().unwrap_or(var);
                if !logical_id.is_empty() {
                    refs.push(logical_id.to_string());
                }
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
}

pub(crate) fn extract_metadata_suppressions(metadata: &serde_yaml::Value) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(map) = metadata.as_mapping() else {
        return out;
    };

    // Form 1: Metadata: { cloud-cost-saver | ccs: { ignore: [...] } }
    for key in ["cloud-cost-saver", "ccs"] {
        if let Some(ignore_val) = map
            .get(serde_yaml::Value::String(key.to_string()))
            .and_then(|v| v.get("ignore"))
        {
            collect_suppression_values(ignore_val, &mut out);
        }
    }

    // Form 2: Metadata: { "cloud-cost-saver:ignore" | "ccs:ignore": [...] }
    for key in ["cloud-cost-saver:ignore", "ccs:ignore"] {
        if let Some(ignore_val) = map.get(serde_yaml::Value::String(key.to_string())) {
            collect_suppression_values(ignore_val, &mut out);
        }
    }

    out
}

fn collect_suppression_values(value: &serde_yaml::Value, out: &mut HashSet<String>) {
    match value {
        serde_yaml::Value::String(s) => {
            for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.insert(normalize_rule_code(trimmed));
                }
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                match item {
                    serde_yaml::Value::String(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.insert(normalize_rule_code(trimmed));
                        }
                    }
                    serde_yaml::Value::Mapping(m) => {
                        let id_val = m
                            .get(serde_yaml::Value::String("id".to_string()))
                            .or_else(|| m.get(serde_yaml::Value::String("Id".to_string())))
                            .or_else(|| m.get(serde_yaml::Value::String("rule".to_string())))
                            .or_else(|| m.get(serde_yaml::Value::String("code".to_string())));
                        if let Some(s) = id_val.and_then(|v| v.as_str()) {
                            out.insert(normalize_rule_code(s));
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn value_to_lossy_string(val: serde_yaml::Value) -> Option<String> {
    match val {
        serde_yaml::Value::Null => None,
        serde_yaml::Value::String(s) => Some(s),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn value_to_string_map(val: serde_yaml::Value) -> Option<HashMap<String, serde_yaml::Value>> {
    match val {
        serde_yaml::Value::Mapping(m) => Some(
            m.into_iter()
                .filter_map(|(k, v)| value_as_string(&k).map(|ks| (ks, v)))
                .collect(),
        ),
        _ => None,
    }
}

#[derive(Debug, Serialize)]
pub struct Parameter {
    #[serde(rename = "Type")]
    pub type_: Option<String>,
    #[serde(rename = "Default")]
    pub default: Option<serde_yaml::Value>,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(flatten)]
    pub other: HashMap<String, serde_yaml::Value>,
}

impl Parameter {
    fn from_yaml_value(val: serde_yaml::Value) -> Option<Self> {
        let mut map = value_to_string_map(val)?;
        let type_ = map.remove("Type").and_then(value_to_lossy_string);
        let default = map.remove("Default").filter(|v| !v.is_null());
        let description = map.remove("Description").and_then(value_to_lossy_string);
        Some(Self {
            type_,
            default,
            description,
            other: map,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Mapping(pub serde_yaml::Value);

impl Mapping {
    pub fn get_value(&self, key1: &str, key2: &str) -> Option<serde_yaml::Value> {
        let top = mapping_get_lossy(&self.0, key1)?;
        mapping_get_lossy(top, key2).cloned()
    }
}

fn mapping_get_lossy<'a>(
    val: &'a serde_yaml::Value,
    target: &str,
) -> Option<&'a serde_yaml::Value> {
    let map = val.as_mapping()?;
    if let Some(v) = map.get(serde_yaml::Value::String(target.to_string())) {
        return Some(v);
    }
    for (k, v) in map {
        if let Some(ks) = value_as_string(k) {
            if ks == target {
                return Some(v);
            }
        }
    }
    None
}

#[derive(Debug, Serialize)]
pub struct Output {
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "Value")]
    pub value: Option<serde_yaml::Value>,
    #[serde(rename = "Export")]
    pub export: Option<serde_yaml::Value>,
    #[serde(rename = "Condition")]
    pub condition: Option<String>,
    #[serde(flatten)]
    pub other: HashMap<String, serde_yaml::Value>,
}

impl Output {
    fn from_yaml_value(val: serde_yaml::Value) -> Option<Self> {
        let mut map = value_to_string_map(val)?;
        let description = map.remove("Description").and_then(value_to_lossy_string);
        let value = map.remove("Value").filter(|v| !v.is_null());
        let export = map.remove("Export").filter(|v| !v.is_null());
        let condition = map.remove("Condition").and_then(value_to_lossy_string);
        Some(Self {
            description,
            value,
            export,
            condition,
            other: map,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct Globals {
    #[serde(rename = "Function")]
    pub function: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(rename = "Api")]
    pub api: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(rename = "HttpApi")]
    pub http_api: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(rename = "StateMachine")]
    pub state_machine: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(rename = "SimpleTable")]
    pub simple_table: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(flatten)]
    pub other: HashMap<String, serde_yaml::Value>,
}

impl Globals {
    fn from_yaml_value(val: serde_yaml::Value) -> Option<Self> {
        let mut map = value_to_string_map(val)?;
        let function = map.remove("Function").and_then(value_to_string_map);
        let api = map.remove("Api").and_then(value_to_string_map);
        let http_api = map.remove("HttpApi").and_then(value_to_string_map);
        let state_machine = map.remove("StateMachine").and_then(value_to_string_map);
        let simple_table = map.remove("SimpleTable").and_then(value_to_string_map);
        Some(Self {
            function,
            api,
            http_api,
            state_machine,
            simple_table,
            other: map,
        })
    }
}

impl<'de> Deserialize<'de> for CloudFormation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Deserializing into IndexMap<String, Value> first avoids serde's `#[serde(flatten)]`
        // Content buffer, which otherwise fails on YAML tags (`!Ref`, `!Sub`, `!ValueOf`, `!Select`)
        // inside Rules, Outputs, Parameters, Globals, or custom top-level sections.
        let mut map = IndexMap::<String, serde_yaml::Value>::deserialize(deserializer)?;

        let awstemplate_format_version = map
            .shift_remove("AWSTemplateFormatVersion")
            .and_then(value_to_lossy_string);
        let description = map
            .shift_remove("Description")
            .and_then(value_to_lossy_string);
        let transform = map.shift_remove("Transform").filter(|v| !v.is_null());
        let metadata = map.shift_remove("Metadata").filter(|v| !v.is_null());

        let parameters = map.shift_remove("Parameters").and_then(|val| {
            let m = value_to_string_map(val)?;
            Some(
                m.into_iter()
                    .filter_map(|(k, v)| Parameter::from_yaml_value(v).map(|p| (k, p)))
                    .collect(),
            )
        });

        let mappings = map.shift_remove("Mappings").and_then(|val| {
            let m = value_to_string_map(val)?;
            Some(m.into_iter().map(|(k, v)| (k, Mapping(v))).collect())
        });

        let globals = map
            .shift_remove("Globals")
            .and_then(Globals::from_yaml_value);

        let conditions = map.shift_remove("Conditions").and_then(value_to_string_map);

        let resources = match map.shift_remove("Resources") {
            Some(serde_yaml::Value::Mapping(res_map)) => {
                let mut parsed_resources = IndexMap::with_capacity(res_map.len());
                for (k, v) in res_map {
                    let Some(key_str) = value_as_string(&k) else {
                        continue;
                    };
                    // AWS::LanguageExtensions allows `Fn::ForEach::*` / `Fn::Transform` macro keys
                    // or conditional `Fn::If` wrappers directly under `Resources`.
                    if key_str.starts_with("Fn::") || extract_intrinsic(&v).is_some() {
                        continue;
                    }
                    let res: Resource =
                        serde_yaml::from_value(v).map_err(serde::de::Error::custom)?;
                    parsed_resources.insert(key_str, res);
                }
                Some(parsed_resources)
            }
            Some(serde_yaml::Value::Null) | None => None,
            Some(other) => {
                return Err(serde::de::Error::custom(format!(
                    "Expected 'Resources' to be a mapping, found {:?}",
                    other
                )));
            }
        };

        let outputs = map.shift_remove("Outputs").and_then(|val| {
            let m = value_to_string_map(val)?;
            Some(
                m.into_iter()
                    .filter_map(|(k, v)| Output::from_yaml_value(v).map(|o| (k, o)))
                    .collect(),
            )
        });

        Ok(CloudFormation {
            awstemplate_format_version,
            description,
            transform,
            metadata,
            parameters,
            mappings,
            globals,
            conditions,
            resources,
            outputs,
            other: map.into_iter().collect(),
        })
    }
}

#[derive(Debug, Serialize)]
pub struct Resource {
    #[serde(rename = "Type")]
    pub type_: AWSResourceType,
    #[serde(rename = "Properties")]
    pub properties: Option<HashMap<String, serde_yaml::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_source_location: Option<String>,
    #[serde(flatten)]
    pub other: HashMap<String, serde_yaml::Value>,
}

impl Resource {
    pub fn metadata_suppressions(&self) -> HashSet<String> {
        self.other
            .get("Metadata")
            .map(extract_metadata_suppressions)
            .unwrap_or_default()
    }
}

fn strip_template_extensions(file_name: &str) -> &str {
    for suffix in [
        ".template.json",
        ".template.yaml",
        ".template.yml",
        ".yaml",
        ".yml",
        ".json",
        ".template",
    ] {
        if let Some(stripped) = file_name.strip_suffix(suffix) {
            return stripped;
        }
    }
    file_name
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub enum AWSResourceType {
    LambdaFunction,
    LambdaServerlessFunction,
    LambdaEventInvokeConfig,
    LambdaEventSourceMapping,
    EC2VPC,
    EC2RouteTable,
    EC2EIP,
    EC2EIPAssociation,
    EC2VPCEndpoint,
    EC2NatGateway,
    EC2Subnet,
    EC2FlowLog,
    EC2Volume,
    EC2LaunchTemplate,
    EC2Instance,
    ECSTaskDefinition,
    ECSService,
    ECRRepository,
    EFSFileSystem,
    SQSQueue,
    StepFunctionsStateMachine,
    ServerlessStateMachine,
    KMSKey,
    KinesisStream,
    ElastiCacheReplicationGroup,
    ElastiCacheCacheCluster,
    OpenSearchDomain,
    ElasticsearchDomain,
    ClassicLoadBalancer,
    ElbV2LoadBalancer,
    ElbV2TargetGroup,
    ElbV2Listener,
    AutoScalingLaunchConfiguration,
    ApplicationAutoScalingScalableTarget,
    CloudWatch,
    CustomLogRetention,
    RDSDBCluster,
    RDSDBInstance,
    RDSDBProxy,
    RDSDBProxyTargetGroup,
    DynamoDBTable,
    DynamoDBGlobalTable,
    ServerlessSimpleTable,
    ApiGatewayRestApi,
    ServerlessApi,
    ApiGatewayStage,
    ApiGatewayDeployment,
    ApiGatewayMethod,
    ApiGatewayUsagePlan,
    ApiGatewayApiKey,
    ApiGatewayRequestValidator,
    WAFv2WebACL,
    WAFWebACLAssociation,
    CloudFrontDistribution,
    S3Bucket,
    SecretsManagerSecret,
    SecretsManagerRotationSchedule,
    SecretsManagerResourcePolicy,
    Unknown(String),
}

impl AWSResourceType {
    pub fn as_cfn_type_str(&self) -> &str {
        match self {
            Self::LambdaFunction => "AWS::Lambda::Function",
            Self::LambdaServerlessFunction => "AWS::Serverless::Function",
            Self::LambdaEventInvokeConfig => "AWS::Lambda::EventInvokeConfig",
            Self::LambdaEventSourceMapping => "AWS::Lambda::EventSourceMapping",
            Self::EC2VPC => "AWS::EC2::VPC",
            Self::EC2RouteTable => "AWS::EC2::RouteTable",
            Self::EC2EIP => "AWS::EC2::EIP",
            Self::EC2EIPAssociation => "AWS::EC2::EIPAssociation",
            Self::EC2VPCEndpoint => "AWS::EC2::VPCEndpoint",
            Self::EC2NatGateway => "AWS::EC2::NatGateway",
            Self::EC2Subnet => "AWS::EC2::Subnet",
            Self::EC2FlowLog => "AWS::EC2::FlowLog",
            Self::EC2Volume => "AWS::EC2::Volume",
            Self::EC2LaunchTemplate => "AWS::EC2::LaunchTemplate",
            Self::EC2Instance => "AWS::EC2::Instance",
            Self::ECSTaskDefinition => "AWS::ECS::TaskDefinition",
            Self::ECSService => "AWS::ECS::Service",
            Self::ECRRepository => "AWS::ECR::Repository",
            Self::EFSFileSystem => "AWS::EFS::FileSystem",
            Self::SQSQueue => "AWS::SQS::Queue",
            Self::StepFunctionsStateMachine => "AWS::StepFunctions::StateMachine",
            Self::ServerlessStateMachine => "AWS::Serverless::StateMachine",
            Self::KMSKey => "AWS::KMS::Key",
            Self::KinesisStream => "AWS::Kinesis::Stream",
            Self::ElastiCacheReplicationGroup => "AWS::ElastiCache::ReplicationGroup",
            Self::ElastiCacheCacheCluster => "AWS::ElastiCache::CacheCluster",
            Self::OpenSearchDomain => "AWS::OpenSearchService::Domain",
            Self::ElasticsearchDomain => "AWS::Elasticsearch::Domain",
            Self::ClassicLoadBalancer => "AWS::ElasticLoadBalancing::LoadBalancer",
            Self::ElbV2LoadBalancer => "AWS::ElasticLoadBalancingV2::LoadBalancer",
            Self::ElbV2TargetGroup => "AWS::ElasticLoadBalancingV2::TargetGroup",
            Self::ElbV2Listener => "AWS::ElasticLoadBalancingV2::Listener",
            Self::AutoScalingLaunchConfiguration => "AWS::AutoScaling::LaunchConfiguration",
            Self::ApplicationAutoScalingScalableTarget => {
                "AWS::ApplicationAutoScaling::ScalableTarget"
            }
            Self::CloudWatch => "AWS::Logs::LogGroup",
            Self::CustomLogRetention => "Custom::LogRetention",
            Self::RDSDBCluster => "AWS::RDS::DBCluster",
            Self::RDSDBInstance => "AWS::RDS::DBInstance",
            Self::RDSDBProxy => "AWS::RDS::DBProxy",
            Self::RDSDBProxyTargetGroup => "AWS::RDS::DBProxyTargetGroup",
            Self::DynamoDBTable => "AWS::DynamoDB::Table",
            Self::DynamoDBGlobalTable => "AWS::DynamoDB::GlobalTable",
            Self::ServerlessSimpleTable => "AWS::Serverless::SimpleTable",
            Self::ApiGatewayRestApi => "AWS::ApiGateway::RestApi",
            Self::ServerlessApi => "AWS::Serverless::Api",
            Self::ApiGatewayStage => "AWS::ApiGateway::Stage",
            Self::ApiGatewayDeployment => "AWS::ApiGateway::Deployment",
            Self::ApiGatewayMethod => "AWS::ApiGateway::Method",
            Self::ApiGatewayUsagePlan => "AWS::ApiGateway::UsagePlan",
            Self::ApiGatewayApiKey => "AWS::ApiGateway::ApiKey",
            Self::ApiGatewayRequestValidator => "AWS::ApiGateway::RequestValidator",
            Self::WAFv2WebACL => "AWS::WAFv2::WebACL",
            Self::WAFWebACLAssociation => "AWS::WAFv2::WebACLAssociation",
            Self::CloudFrontDistribution => "AWS::CloudFront::Distribution",
            Self::S3Bucket => "AWS::S3::Bucket",
            Self::SecretsManagerSecret => "AWS::SecretsManager::Secret",
            Self::SecretsManagerRotationSchedule => "AWS::SecretsManager::RotationSchedule",
            Self::SecretsManagerResourcePolicy => "AWS::SecretsManager::ResourcePolicy",
            Self::Unknown(raw) => raw.as_str(),
        }
    }
}

impl<'de> Deserialize<'de> for AWSResourceType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw_val = serde_yaml::Value::deserialize(deserializer)?;
        let Some(cfn_type) = raw_val.as_str().map(|s| s.to_string()) else {
            // Support macro/module resource types such as `{"Rain::Module": "..."}` or `!If`
            let macro_name = raw_val
                .as_mapping()
                .and_then(|m| m.keys().next())
                .and_then(value_as_string)
                .unwrap_or_else(|| "Custom::MacroResource".to_string());
            return Ok(Self::Unknown(macro_name));
        };
        let resource_type = match cfn_type.to_uppercase().as_str() {
            "AWS::LAMBDA::FUNCTION" => Self::LambdaFunction,
            "AWS::SERVERLESS::FUNCTION" => Self::LambdaServerlessFunction,
            "AWS::LAMBDA::EVENTINVOKECONFIG" => Self::LambdaEventInvokeConfig,
            "AWS::LAMBDA::EVENTSOURCEMAPPING" => Self::LambdaEventSourceMapping,
            "AWS::EC2::VPC" => Self::EC2VPC,
            "AWS::EC2::ROUTETABLE" => Self::EC2RouteTable,
            "AWS::EC2::EIP" => Self::EC2EIP,
            "AWS::EC2::EIPASSOCIATION" => Self::EC2EIPAssociation,
            "AWS::EC2::VPCENDPOINT" => Self::EC2VPCEndpoint,
            "AWS::EC2::NATGATEWAY" => Self::EC2NatGateway,
            "AWS::EC2::SUBNET" => Self::EC2Subnet,
            "AWS::EC2::FLOWLOG" => Self::EC2FlowLog,
            "AWS::EC2::VOLUME" => Self::EC2Volume,
            "AWS::EC2::LAUNCHTEMPLATE" => Self::EC2LaunchTemplate,
            "AWS::EC2::INSTANCE" => Self::EC2Instance,
            "AWS::ECS::TASKDEFINITION" => Self::ECSTaskDefinition,
            "AWS::ECS::SERVICE" => Self::ECSService,
            "AWS::ECR::REPOSITORY" => Self::ECRRepository,
            "AWS::EFS::FILESYSTEM" => Self::EFSFileSystem,
            "AWS::SQS::QUEUE" => Self::SQSQueue,
            "AWS::STEPFUNCTIONS::STATEMACHINE" => Self::StepFunctionsStateMachine,
            "AWS::SERVERLESS::STATEMACHINE" => Self::ServerlessStateMachine,
            "AWS::KMS::KEY" => Self::KMSKey,
            "AWS::KINESIS::STREAM" => Self::KinesisStream,
            "AWS::ELASTICACHE::REPLICATIONGROUP" => Self::ElastiCacheReplicationGroup,
            "AWS::ELASTICACHE::CACHECLUSTER" => Self::ElastiCacheCacheCluster,
            "AWS::OPENSEARCHSERVICE::DOMAIN" => Self::OpenSearchDomain,
            "AWS::ELASTICSEARCH::DOMAIN" => Self::ElasticsearchDomain,
            "AWS::ELASTICLOADBALANCING::LOADBALANCER" => Self::ClassicLoadBalancer,
            "AWS::ELASTICLOADBALANCINGV2::LOADBALANCER" => Self::ElbV2LoadBalancer,
            "AWS::ELASTICLOADBALANCINGV2::TARGETGROUP" => Self::ElbV2TargetGroup,
            "AWS::ELASTICLOADBALANCINGV2::LISTENER" => Self::ElbV2Listener,
            "AWS::AUTOSCALING::LAUNCHCONFIGURATION" => Self::AutoScalingLaunchConfiguration,
            "AWS::APPLICATIONAUTOSCALING::SCALABLETARGET" => {
                Self::ApplicationAutoScalingScalableTarget
            }
            "AWS::LOGS::LOGGROUP" => Self::CloudWatch,
            "CUSTOM::LOGRETENTION" => Self::CustomLogRetention,
            "AWS::RDS::DBCLUSTER" => Self::RDSDBCluster,
            "AWS::RDS::DBINSTANCE" => Self::RDSDBInstance,
            "AWS::RDS::DBPROXY" => Self::RDSDBProxy,
            "AWS::RDS::DBPROXYTARGETGROUP" => Self::RDSDBProxyTargetGroup,
            "AWS::DYNAMODB::TABLE" => Self::DynamoDBTable,
            "AWS::DYNAMODB::GLOBALTABLE" => Self::DynamoDBGlobalTable,
            "AWS::SERVERLESS::SIMPLETABLE" => Self::ServerlessSimpleTable,
            "AWS::APIGATEWAY::RESTAPI" => Self::ApiGatewayRestApi,
            "AWS::SERVERLESS::API" => Self::ServerlessApi,
            "AWS::APIGATEWAY::STAGE" => Self::ApiGatewayStage,
            "AWS::APIGATEWAY::DEPLOYMENT" => Self::ApiGatewayDeployment,
            "AWS::APIGATEWAY::METHOD" => Self::ApiGatewayMethod,
            "AWS::APIGATEWAY::USAGEPLAN" => Self::ApiGatewayUsagePlan,
            "AWS::APIGATEWAY::APIKEY" => Self::ApiGatewayApiKey,
            "AWS::APIGATEWAY::REQUESTVALIDATOR" => Self::ApiGatewayRequestValidator,
            "AWS::WAFV2::WEBACL" | "AWS::WAF::WEBACL" | "AWS::WAFREGIONAL::WEBACL" => {
                Self::WAFv2WebACL
            }
            "AWS::WAFV2::WEBACLASSOCIATION" | "AWS::WAFREGIONAL::WEBACLASSOCIATION" => {
                Self::WAFWebACLAssociation
            }
            "AWS::CLOUDFRONT::DISTRIBUTION" => Self::CloudFrontDistribution,
            "AWS::S3::BUCKET" => Self::S3Bucket,
            "AWS::SECRETSMANAGER::SECRET" => Self::SecretsManagerSecret,
            "AWS::SECRETSMANAGER::ROTATIONSCHEDULE" => Self::SecretsManagerRotationSchedule,
            "AWS::SECRETSMANAGER::RESOURCEPOLICY" => Self::SecretsManagerResourcePolicy,
            _ => Self::Unknown(cfn_type),
        };
        Ok(resource_type)
    }
}

impl<'de> Deserialize<'de> for Resource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut map = IndexMap::<String, serde_yaml::Value>::deserialize(deserializer)?;

        let resource_type_val = map
            .shift_remove("Type")
            .ok_or_else(|| serde::de::Error::missing_field("Type"))?;
        let resource_type: AWSResourceType =
            serde_yaml::from_value(resource_type_val).map_err(serde::de::Error::custom)?;

        let properties = map
            .shift_remove("Properties")
            .and_then(|v| v.as_mapping().cloned())
            .map(|mapping| {
                mapping
                    .into_iter()
                    .filter_map(|(k, v)| value_as_string(&k).map(|ks| (ks, v)))
                    .collect::<HashMap<String, serde_yaml::Value>>()
            });

        let cdk_path = map
            .get("Metadata")
            .and_then(|m| m.as_mapping())
            .and_then(|m| m.get(serde_yaml::Value::String("aws:cdk:path".to_string())))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let cdk_source_location = map
            .get("Metadata")
            .and_then(crate::parsers::cdk_source::extract_inline_cdk_source_yaml);

        Ok(Resource {
            type_: resource_type,
            properties,
            cdk_path,
            cdk_source_location,
            other: map.into_iter().collect(),
        })
    }
}

pub(crate) fn parse_cloudformation(
    file_path: &str,
) -> Result<CloudFormation, Box<dyn std::error::Error>> {
    let data = fs::read_to_string(file_path)?;
    parse_cloudformation_str(&data, file_path)
}

pub(crate) fn parse_cloudformation_str(
    data: &str,
    file_path: &str,
) -> Result<CloudFormation, Box<dyn std::error::Error>> {
    let trimmed = data.trim_start();
    let is_json = file_path.ends_with(".json") || trimmed.starts_with('{');

    if is_json {
        match serde_json::from_str::<CloudFormation>(data) {
            Ok(cfn) => return Ok(cfn),
            Err(json_err) => {
                if file_path.ends_with(".json") {
                    return Err(format!(
                        "Failed to parse JSON template '{}': {}",
                        file_path, json_err
                    )
                    .into());
                }
                // Fallback to YAML if a non-.json file happened to start with `{`
            }
        }
    }

    let cloudformation: CloudFormation = serde_yaml::from_str(data)
        .map_err(|e| format!("Failed to parse YAML template '{}': {}", file_path, e))?;
    Ok(cloudformation)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SamConfig {
    #[serde(default, deserialize_with = "deserialize_version")]
    pub version: Option<String>,
    #[serde(flatten)]
    pub environments: HashMap<String, SamConfigSection>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SamConfigSection {
    #[serde(default)]
    pub deploy: Option<DeployParameters>,
    #[serde(default)]
    pub global: Option<DeployParameters>,
    #[serde(flatten)]
    pub other: HashMap<String, toml::Value>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct DeployParameters {
    #[serde(default)]
    pub parameters: Option<DeployParameterValues>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct DeployParameterValues {
    #[serde(default)]
    pub stack_name: Option<String>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_prefix: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub confirm_changeset: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub capabilities: Option<String>,
    #[serde(default, deserialize_with = "deserialize_parameter_overrides")]
    pub parameter_overrides: Option<HashMap<String, String>>,
    #[serde(default)]
    pub image_repositories: Option<Vec<String>>,
    #[serde(flatten)]
    pub other: HashMap<String, toml::Value>,
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<toml::Value>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s)),
        Some(toml::Value::Array(arr)) => {
            let parts: Vec<String> = arr
                .into_iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            Ok(Some(parts.join(" ")))
        }
        Some(_) => Ok(None),
    }
}

fn deserialize_parameter_overrides<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<toml::Value>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(parse_parameter_overrides_str(&s))),
        Some(toml::Value::Array(arr)) => {
            let mut map = HashMap::new();
            for item in arr {
                if let Some(pair) = item.as_str() {
                    if let Some((k, v)) = pair.split_once('=') {
                        map.insert(k.trim().to_string(), strip_surrounding_quotes(v.trim()));
                    }
                }
            }
            Ok(Some(map))
        }
        Some(_) => Err(serde::de::Error::custom(
            "invalid type for parameter_overrides (expected string or array)",
        )),
    }
}

fn parse_parameter_overrides_str(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes: Option<char> = None;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes == Some('"') {
            escaped = true;
            continue;
        }
        if let Some(q) = in_quotes {
            if ch == q {
                in_quotes = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    for token in tokens {
        if let Some((key, val)) = token.split_once('=') {
            map.insert(key.trim().to_string(), strip_surrounding_quotes(val.trim()));
        }
    }
    map
}

fn strip_surrounding_quotes(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn deserialize_version<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<toml::Value>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s)),
        Some(toml::Value::Float(f)) => Ok(Some(f.to_string())),
        Some(toml::Value::Integer(i)) => Ok(Some(i.to_string())),
        Some(_) => Err(serde::de::Error::custom("invalid type for version")),
    }
}

pub(crate) fn parse_samconfig(file_path: &str) -> Result<SamConfig, Box<dyn std::error::Error>> {
    let data = fs::read_to_string(file_path)?;
    let samconfig: SamConfig = toml::from_str(&data)
        .map_err(|e| format!("Failed to parse samconfig '{}': {}", file_path, e))?;
    Ok(samconfig)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parse_cloudformation() {
        let cloudformation = parse_cloudformation(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sam/globals-and-mappings.yaml"
        ))
        .unwrap();
        assert_eq!(
            cloudformation.awstemplate_format_version,
            Some("2010-09-09".to_string())
        );
        assert_eq!(
            cloudformation.description,
            Some("Example CloudFormation Template".to_string())
        );
        assert_eq!(cloudformation.parameters.unwrap().len(), 4);
        assert_eq!(cloudformation.mappings.unwrap().len(), 1);
        assert_eq!(cloudformation.globals.unwrap().function.unwrap().len(), 4);
        assert_eq!(cloudformation.resources.unwrap().len(), 1);
        assert_eq!(cloudformation.outputs.unwrap().len(), 1);
    }

    #[test]
    fn test_resolve_parameters() {
        let mut cloudformation = parse_cloudformation(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sam/globals-and-mappings.yaml"
        ))
        .unwrap();
        let samconfig = parse_samconfig(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sam/samconfig-default-prod.toml"
        ))
        .unwrap();
        cloudformation.resolve_parameters(Some(&samconfig), "default");
        let parameters = cloudformation.parameters.unwrap();
        let database_name = parameters.get("DatabaseName").unwrap();
        assert_eq!(
            database_name.default,
            Some(serde_yaml::Value::String("my-database".to_string()))
        );
        let api_key = parameters.get("ApiKey").unwrap();
        assert_eq!(
            api_key.default,
            Some(serde_yaml::Value::String("my-api-key".to_string()))
        );

        let globals = cloudformation.globals.as_ref().unwrap();
        let function = globals.function.as_ref().unwrap();
        let environment = function.get("Environment").unwrap();
        let function_environment_variables = environment.get("Variables").unwrap();
        let log_level = function_environment_variables.get("LOG_LEVEL").unwrap();
        assert_eq!(log_level, &serde_yaml::Value::String("INFO".to_string()));
        let environment = function_environment_variables.get("ENVIRONMENT").unwrap();
        assert_eq!(
            environment,
            &serde_yaml::Value::String("default".to_string())
        );
        let powertools_logger_sample_rate = function_environment_variables
            .get("POWERTOOLS_LOGGER_SAMPLE_RATE")
            .unwrap();
        assert_eq!(powertools_logger_sample_rate, &serde_yaml::Value::from(1));

        // Check if the global environment variables are applied to the resources
        let resources = cloudformation.resources.as_ref().unwrap();
        let lambda_function = resources.get("ExampleResource").unwrap();
        let properties = lambda_function.properties.as_ref().unwrap();
        let environment = properties.get("Environment").unwrap();
        let function_environment_variables = environment.get("Variables").unwrap();
        let log_level = function_environment_variables.get("LOG_LEVEL").unwrap();
        // Defined in the resource properties won't be replaced with Globals
        assert_eq!(log_level, &serde_yaml::Value::String("ERROR".to_string()));
        let database_env = function_environment_variables.get("DATABASE_NAME").unwrap();
        assert_eq!(
            database_env,
            &serde_yaml::Value::String("my-database".to_string())
        );
        let powertools_logger_sample_rate = function_environment_variables
            .get("POWERTOOLS_LOGGER_SAMPLE_RATE")
            .unwrap();
        assert_eq!(powertools_logger_sample_rate, &serde_yaml::Value::from(1));

        // Check if the global architecture is applied to the resources
        let architecture = properties.get("Architectures").unwrap();
        assert_eq!(architecture, &serde_yaml::Value::from(vec!["arm64"]));
        // Check if the global event invoke config is applied to the resources
        let event_invoke_config = properties.get("EventInvokeConfig").unwrap();
        let mut expected_mapping = serde_yaml::Mapping::new();
        expected_mapping.insert(
            serde_yaml::Value::String("MaximumRetryAttempts".to_string()),
            serde_yaml::Value::Number(serde_yaml::Number::from(0)),
        );
        assert_eq!(
            event_invoke_config,
            &serde_yaml::Value::Mapping(expected_mapping)
        );
    }

    #[test]
    fn test_parse_samconfig() {
        let samconfig = parse_samconfig(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sam/samconfig-default-prod.toml"
        ))
        .unwrap();
        assert_eq!(samconfig.version, Some("0.1".to_string()));
        assert_eq!(samconfig.environments.len(), 2);
        let default_env = samconfig.environments.get("default").unwrap();
        assert!(default_env.deploy.as_ref().unwrap().parameters.is_some());
        let deploy_params = default_env
            .deploy
            .as_ref()
            .unwrap()
            .parameters
            .as_ref()
            .unwrap();
        assert_eq!(
            deploy_params.stack_name,
            Some("my-sam-application".to_string())
        );
        assert_eq!(
            deploy_params.s3_bucket,
            Some("my-sam-deployments-bucket".to_string())
        );
        assert_eq!(deploy_params.s3_prefix, Some("my-sam-app".to_string()));
        assert_eq!(deploy_params.region, Some("us-east-1".to_string()));
        assert_eq!(deploy_params.confirm_changeset, Some(true));
        assert_eq!(
            deploy_params.capabilities,
            Some("CAPABILITY_IAM".to_string())
        );
        assert_eq!(
            deploy_params.parameter_overrides,
            Some(HashMap::from_iter(vec![
                ("DatabaseName".to_string(), "my-database".to_string()),
                ("ApiKey".to_string(), "my-api-key".to_string()),
                ("Environment".to_string(), "default".to_string())
            ]))
        );
    }

    #[test]
    fn test_parse_cdk_json_and_intrinsics() {
        let json = r#"{
            "Parameters": {
                "Env": { "Type": "String", "Default": "prod" },
                "RetentionParam": { "Type": "Number", "Default": 7 }
            },
            "Mappings": {
                "ArchMap": {
                    "prod": { "Arch": "arm64" },
                    "dev": { "Arch": "x86_64" }
                }
            },
            "Conditions": {
                "IsProd": { "Fn::Equals": [{ "Ref": "Env" }, "prod"] }
            },
            "Resources": {
                "MyHandlerA1B2C3D4": {
                    "Type": "AWS::Lambda::Function",
                    "Metadata": {
                        "aws:cdk:path": "ApiStack/MyHandler/Resource"
                    },
                    "Properties": {
                        "Handler": "index.handler",
                        "Architectures": [{ "Fn::FindInMap": ["ArchMap", { "Ref": "Env" }, "Arch"] }],
                        "OptionalProp": { "Fn::If": ["IsProd", "enabled", { "Ref": "AWS::NoValue" }] }
                    }
                },
                "MyLogGroupB2C3": {
                    "Type": "AWS::Logs::LogGroup",
                    "Properties": {
                        "RetentionInDays": { "Fn::If": ["IsProd", { "Ref": "RetentionParam" }, 90] }
                    }
                }
            },
            "Outputs": {
                "HandlerArn": {
                    "Value": { "Fn::GetAtt": ["MyHandlerA1B2C3D4", "Arn"] },
                    "Export": { "Name": { "Fn::Sub": "${AWS::StackName}-Arn" } }
                }
            }
        }"#;

        let mut cfn = parse_cloudformation_str(json, "ApiStack.template.json").unwrap();
        cfn.resolve_parameters(None, "default");
        cfn.apply_conditions();

        let resources = cfn.resources.as_ref().unwrap();
        let handler = resources.get("MyHandlerA1B2C3D4").unwrap();
        assert_eq!(
            handler.cdk_path.as_deref(),
            Some("ApiStack/MyHandler/Resource")
        );
        let props = handler.properties.as_ref().unwrap();
        assert_eq!(
            props.get("Architectures"),
            Some(&serde_yaml::Value::from(vec!["arm64"]))
        );
        assert_eq!(
            props.get("OptionalProp"),
            Some(&serde_yaml::Value::String("enabled".to_string()))
        );

        let lg = resources.get("MyLogGroupB2C3").unwrap();
        assert_eq!(
            lg.properties
                .as_ref()
                .unwrap()
                .get("RetentionInDays")
                .and_then(value_as_u64),
            Some(7)
        );
    }
}
