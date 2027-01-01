mod checker;
mod error_reporter;
mod parsers;
mod rules;

use std::process::ExitCode;

use crate::checker::Checker;
use crate::parsers::cfn::{parse_cloudformation, parse_samconfig};
use crate::parsers::config::{Config, Preset, RuleConfig, RuleType};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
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
    /// Path to a CloudFormation/SAM/CDK template file (YAML or JSON) or directory (e.g., cdk.out/)
    #[arg(short, long)]
    template: String,

    /// Fallback environment name when no samconfig.toml is provided
    #[arg(short, long, default_value = "default")]
    environment: String,

    /// Path to samconfig.toml for multi-environment parameter overrides
    #[arg(short, long)]
    samconfig: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Rule preset to evaluate
    #[arg(long, value_enum, default_value_t = Preset::Recommended)]
    preset: Preset,

    /// Rule IDs to ignore (comma-separated or repeated, e.g., --ignore LAMBDA-002,CW-003)
    #[arg(long, value_delimiter = ',')]
    ignore: Vec<RuleType>,

    /// Report-only mode: always exit with code 0 even if violations are found
    #[arg(long)]
    no_fail: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();

    match args.command {
        Commands::Scan(scan_args) => run_scan(scan_args),
    }
}

fn run_scan(args: ScanArgs) -> ExitCode {
    let template_files = match parsers::discover_templates(&args.template) {
        Ok(files) => files,
        Err(err) => {
            eprintln!("Error: {}", err);
            return ExitCode::FAILURE;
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

    let samconfig_obj = match args.samconfig.as_ref() {
        Some(path) => match parse_samconfig(path) {
            Ok(sc) => Some(sc),
            Err(err) => {
                eprintln!("Error: {}", err);
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let environments: Vec<String> = if let Some(ref sc) = samconfig_obj {
        let mut envs: Vec<String> = sc.environments.keys().cloned().collect();
        envs.sort();
        if envs.is_empty() {
            vec![args.environment.clone()]
        } else {
            envs
        }
    } else {
        vec![args.environment.clone()]
    };

    let first_file = template_files[0].to_string_lossy().to_string();
    let mut error_reporter = error_reporter::ErrorReporter::new(&first_file);

    for env in &environments {
        error_reporter.set_current_environment(env);

        for template_path in &template_files {
            let path_str = template_path.to_string_lossy().to_string();
            error_reporter.set_current_file(&path_str);

            let line_marker = match parsers::get_yaml_line_marker(&path_str) {
                Ok(lm) => lm,
                Err(err) => {
                    eprintln!("Error reading template '{}': {}", path_str, err);
                    return ExitCode::FAILURE;
                }
            };

            let mut parsed_cfn = match parse_cloudformation(&path_str) {
                Ok(cfn) => cfn,
                Err(err) => {
                    eprintln!("Error: {}", err);
                    return ExitCode::FAILURE;
                }
            };

            parsed_cfn.resolve_parameters(samconfig_obj.as_ref(), env);
            parsed_cfn.apply_conditions();

            let mut checker =
                Checker::new(&config, &mut error_reporter, &parsed_cfn, &line_marker, env);
            checker.run_checks();
        }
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
                eprintln!("{}", error_reporter.render_errors());
            }
        }
    }

    if error_reporter.has_errors() && !args.no_fail {
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
