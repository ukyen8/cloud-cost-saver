mod checker;
mod error_reporter;
mod parsers;
mod rules;

use std::process::ExitCode;

use crate::checker::{Checker, ScanContext};
use crate::parsers::cfn::{parse_cloudformation, parse_samconfig, CloudFormation};
use crate::parsers::config::{Config, EnvTier, Preset, RuleConfig, RuleType, UsageTier};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "cloud-cost-saver",
    version,
    about = "Fast, offline AWS CloudFormation, SAM, and CDK FinOps cost optimizer",
    long_about = None
)]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan CloudFormation, AWS SAM, or synthesized AWS CDK (`cdk.out/`) templates
    Scan(ScanArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Html,
}

#[derive(clap::Args, Debug, Clone)]
struct ScanArgs {
    /// Path to a CloudFormation/SAM/CDK template file or directory (auto-discovers `cdk.out/` or `template.yaml` when omitted)
    #[arg(short, long)]
    template: Option<String>,

    /// Environment name (auto-infers prod vs non-prod tier from `samconfig.toml`, `-e`, or CDK stack names)
    #[arg(short, long)]
    environment: Option<String>,

    /// Path to samconfig.toml for multi-environment parameter overrides (auto-discovered in working directory when `-t` is omitted)
    #[arg(short, long)]
    samconfig: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Rule preset to evaluate (`recommended` enables all cost rules; advisories only fail CI in `strict`)
    #[arg(long, value_enum, default_value_t = Preset::Recommended)]
    preset: Preset,

    /// Optional workload usage tier (`low`, `medium`, `high`) to estimate monthly `$` savings for variable-rate rules
    #[arg(long, value_enum)]
    usage_tier: Option<UsageTier>,

    /// Rule IDs to ignore (comma-separated or repeated, e.g., --ignore LAMBDA-002,CW-003)
    #[arg(long, value_delimiter = ',')]
    ignore: Vec<RuleType>,

    /// Report-only mode: always exit with code 0 even if blocking Drop-In violations are found
    #[arg(long)]
    no_fail: bool,
}

pub fn run_cli() -> ExitCode {
    let args = Args::parse();

    match args.command {
        Commands::Scan(scan_args) => run_scan(scan_args),
    }
}

fn run_scan(args: ScanArgs) -> ExitCode {
    let (template_files, auto_samconfig) = match args.template.as_deref() {
        Some(target) => match parsers::discover_templates(target) {
            Ok(files) => (files, None),
            Err(err) => {
                eprintln!("Error: {}", err);
                return ExitCode::FAILURE;
            }
        },
        None => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(err) => {
                    eprintln!("Error resolving working directory: {}", err);
                    return ExitCode::FAILURE;
                }
            };
            match parsers::auto_discover_workspace(&cwd) {
                Ok(discovered) => discovered,
                Err(err) => {
                    eprintln!("Error: {}", err);
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    let mut rule_config = RuleConfig::default();
    rule_config.apply_preset(args.preset);
    for rule in &args.ignore {
        rule_config.disable_rule(*rule);
    }
    let config = Config {
        cloudformation: rule_config,
    };

    let samconfig_path = args
        .samconfig
        .clone()
        .or_else(|| auto_samconfig.map(|p| p.to_string_lossy().to_string()));

    let samconfig_obj = match samconfig_path.as_deref() {
        Some(path) => match parse_samconfig(path) {
            Ok(sc) => Some(sc),
            Err(err) => {
                eprintln!("Error: {}", err);
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let explicit_env_flag = args.environment.is_some();
    let fallback_env = args
        .environment
        .clone()
        .unwrap_or_else(|| "default".to_string());

    let environments: Vec<String> = if explicit_env_flag {
        vec![fallback_env]
    } else if let Some(ref sc) = samconfig_obj {
        let mut envs: Vec<String> = sc.environments.keys().cloned().collect();
        envs.sort();
        if envs.is_empty() {
            vec![fallback_env]
        } else {
            envs
        }
    } else {
        vec![fallback_env]
    };

    let first_file = template_files[0].to_string_lossy().to_string();
    let is_multi_file_scan = template_files.len() > 1;
    let mut parsed_any_template = false;
    let mut warned_templates = std::collections::HashSet::new();
    let mut error_reporter =
        error_reporter::ErrorReporter::new(&first_file).with_usage_tier(args.usage_tier);

    for env in &environments {
        struct PreparedTemplate {
            path_str: String,
            effective_env: String,
            env_tier: EnvTier,
            line_marker: parsers::YamlLineMarker,
            cfn: CloudFormation,
        }

        let mut prepared = Vec::with_capacity(template_files.len());

        for template_path in &template_files {
            let path_str = template_path.to_string_lossy().to_string();

            let line_marker = match parsers::get_yaml_line_marker(&path_str) {
                Ok(lm) => lm,
                Err(err) => {
                    if is_multi_file_scan {
                        if warned_templates.insert(path_str.clone()) {
                            eprintln!(
                                "Warning: Skipping unreadable template '{}': {}",
                                path_str, err
                            );
                        }
                        continue;
                    }
                    eprintln!("Error reading template '{}': {}", path_str, err);
                    return ExitCode::FAILURE;
                }
            };

            let mut parsed_cfn = match parse_cloudformation(&path_str) {
                Ok(cfn) => cfn,
                Err(err) => {
                    if is_multi_file_scan {
                        if warned_templates.insert(path_str.clone()) {
                            eprintln!("Warning: Skipping malformed template: {}", err);
                        }
                        continue;
                    }
                    eprintln!("Error: {}", err);
                    return ExitCode::FAILURE;
                }
            };
            parsed_any_template = true;

            parsed_cfn.resolve_parameters(samconfig_obj.as_ref(), env);
            parsed_cfn.apply_conditions();

            let (effective_env, env_tier) = parsed_cfn.resolve_environment_context(
                env,
                explicit_env_flag,
                samconfig_obj.as_ref(),
                template_path,
            );

            prepared.push(PreparedTemplate {
                path_str,
                effective_env,
                env_tier,
                line_marker,
                cfn: parsed_cfn,
            });
        }

        let workspace_has_gateway_endpoint = prepared
            .iter()
            .any(|item| item.cfn.has_s3_or_dynamodb_gateway_endpoint());
        let mut prior_non_prod_albs_by_env: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        for item in &prepared {
            error_reporter.set_current_environment(&item.effective_env, item.env_tier);
            error_reporter.set_current_file(&item.path_str);

            let prior_non_prod_albs = if item.env_tier.is_non_prod() {
                prior_non_prod_albs_by_env
                    .get(&item.effective_env)
                    .copied()
                    .unwrap_or(0)
            } else {
                0
            };

            let scan_context = ScanContext {
                workspace_has_gateway_endpoint,
                prior_non_prod_albs,
            };

            let mut checker = Checker::new(
                &config,
                &mut error_reporter,
                &item.cfn,
                &item.line_marker,
                item.env_tier,
                scan_context,
            );
            checker.run_checks();

            if item.env_tier.is_non_prod() {
                let alb_count = item.cfn.count_application_load_balancers();
                if alb_count > 0 {
                    *prior_non_prod_albs_by_env
                        .entry(item.effective_env.clone())
                        .or_insert(0) += alb_count;
                }
            }
        }
    }

    if !parsed_any_template {
        eprintln!("Error: Failed to parse any valid CloudFormation, SAM, or CDK templates.");
        return ExitCode::FAILURE;
    }

    match args.format {
        OutputFormat::Json => {
            println!("{}", error_reporter.render_json());
        }
        OutputFormat::Html => {
            println!("{}", error_reporter.render_html());
        }
        OutputFormat::Text => {
            if error_reporter.has_errors() {
                println!("{}", error_reporter.render_text());
            }
        }
    }

    if error_reporter.has_blocking_errors(args.preset) && !args.no_fail {
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
