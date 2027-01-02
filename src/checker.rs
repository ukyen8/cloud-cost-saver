use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::CloudFormation;
use crate::parsers::config::{Config, EnvTier, RuleType};
use crate::parsers::LineMarker;
use crate::rules::aws;
use strum::IntoEnumIterator;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ScanContext {
    pub workspace_has_gateway_endpoint: bool,
    pub prior_non_prod_albs: usize,
}

pub(crate) struct Checker<'a, L: LineMarker + 'a> {
    config: &'a Config,
    error_reporter: &'a mut ErrorReporter,
    cloudformation: &'a CloudFormation,
    line_marker: &'a L,
    env_tier: EnvTier,
    scan_context: ScanContext,
}

impl<'a, L: LineMarker + 'a> Checker<'a, L> {
    pub(crate) fn new(
        config: &'a Config,
        error_reporter: &'a mut ErrorReporter,
        cloudformation: &'a CloudFormation,
        line_marker: &'a L,
        env_tier: EnvTier,
        scan_context: ScanContext,
    ) -> Checker<'a, L> {
        Checker {
            config,
            error_reporter,
            cloudformation,
            line_marker,
            env_tier,
            scan_context,
        }
    }

    pub(crate) fn run_checks(&mut self) {
        let rule_config = &self.config.cloudformation;
        let mut powertools_checked = false;
        let mut cw_retention_checked = false;

        // Exhaustive match over every RuleType variant so adding a new rule ID fails to compile until wired
        for rule in RuleType::iter() {
            if !rule_config.enabled(rule) {
                continue;
            }

            match rule {
                RuleType::LAMBDA_001 => {
                    aws::lambda::check_lambda_missing_log_group(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::LAMBDA_002 => {
                    aws::lambda::check_lambda_architecture_arm(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::LAMBDA_003 => {
                    aws::lambda::check_lambda_missing_tag(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::LAMBDA_004 => {
                    aws::lambda::check_lambda_maxmimum_retry_attempts(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::LAMBDA_005 | RuleType::LAMBDA_006 | RuleType::LAMBDA_007 => {
                    if !powertools_checked {
                        powertools_checked = true;
                        aws::lambda::check_lambda_powertools_environment_variables(
                            self.cloudformation,
                            rule_config,
                            self.error_reporter,
                            self.line_marker,
                        );
                    }
                }
                RuleType::LAMBDA_008 => {
                    aws::lambda::check_lambda_vpc_gateway_endpoints(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.scan_context.workspace_has_gateway_endpoint,
                    );
                }
                RuleType::LAMBDA_009 => {
                    aws::lambda::check_lambda_provisioned_concurrency_autoscaling(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::LAMBDA_010 => {
                    aws::lambda::check_lambda_event_source_mappings(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::CW_001 | RuleType::CW_002 => {
                    if !cw_retention_checked {
                        cw_retention_checked = true;
                        aws::cloudwatch::check_cloudwatch_log_group_retention(
                            self.cloudformation,
                            rule_config,
                            self.error_reporter,
                            self.line_marker,
                        );
                    }
                }
                RuleType::CW_003 => {
                    aws::cloudwatch::check_cloudwatch_log_group_class(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::VPC_001 => {
                    aws::vpc::check_nat_gateways(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::VPC_002 => {
                    aws::vpc::check_interface_vpc_endpoints(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::VPC_003 => {
                    aws::vpc::check_avoidable_public_ipv4(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::VPC_004 => {
                    aws::vpc::check_vpc_flow_logs(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::ECS_001 => {
                    aws::ecs::check_fargate_graviton_architecture(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::ECS_002 => {
                    aws::ecs::check_non_prod_fargate_spot(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::CACHE_001 => {
                    aws::cache::check_cache_and_search(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::ELB_001 => {
                    aws::elb::check_load_balancers(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                        self.scan_context.prior_non_prod_albs,
                    );
                }
                RuleType::RDS_001 => {
                    aws::rds::check_aurora_serverless_v2_min_capacity(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::RDS_002 => {
                    aws::rds::check_rds_non_prod_multi_az(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::RDS_003 => {
                    aws::rds::check_rds_storage_and_retention_hygiene(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::RDS_004 => {
                    aws::rds::check_rds_graviton_instance_family(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::DDB_001 => {
                    aws::dynamodb::check_dynamodb_billing_and_autoscaling(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::DDB_002 => {
                    aws::dynamodb::check_dynamodb_gsi_projection(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::DDB_003 => {
                    aws::dynamodb::check_dynamodb_non_prod_pitr(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::APIGW_001 => {
                    aws::apigateway::check_rest_api_to_http_api(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::APIGW_002 => {
                    aws::apigateway::check_non_prod_api_cache_cluster(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::S3_001 => {
                    aws::s3::check_s3_lifecycle_hygiene(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::S3_002 => {
                    aws::s3::check_s3_kms_bucket_key(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::EBS_001 => {
                    aws::ebs::check_ebs_gp2_volumes(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::SEC_001 => {
                    aws::secrets::check_static_secrets_to_ssm(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::ECR_001 => {
                    aws::ecr::check_ecr_lifecycle_policy(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::EFS_001 => {
                    aws::efs::check_efs_cost_hygiene(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::SQS_001 => {
                    aws::sqs::check_sqs_queues(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::SFN_001 => {
                    aws::stepfunctions::check_step_functions_express(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                    );
                }
                RuleType::KMS_001 => {
                    aws::kms::check_kms_customer_managed_keys(
                        self.cloudformation,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::KIN_001 => {
                    aws::kinesis::check_kinesis_streams(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
                RuleType::CF_001 => {
                    aws::cloudfront::check_cloudfront_and_waf(
                        self.cloudformation,
                        rule_config,
                        self.error_reporter,
                        self.line_marker,
                        self.env_tier,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests_cfn {
    use crate::checker::{Checker, ScanContext};
    use crate::error_reporter::ErrorReporter;
    use crate::parsers::cfn::{parse_cloudformation, CloudFormation};
    use crate::parsers::config::{
        Config, EnvTier, Preset, RuleConfig, RuleType, RuleTypeConfigDetail, ThresholdValue,
    };
    use crate::parsers::{get_yaml_line_marker, YamlLineMarker};
    use crate::rules::violations::{CloudWatchViolation, LambdaViolation, Violation};
    use rstest::*;

    struct ExpectedViolation {
        code: String,
        resource: String,
    }

    impl ExpectedViolation {
        fn new(violation: &dyn Violation, resource: &str) -> Self {
            Self {
                code: violation.code(),
                resource: resource.to_string(),
            }
        }
    }

    fn assert_findings_match(reporter: &ErrorReporter, expected: &[ExpectedViolation]) {
        let actual = reporter.findings();
        assert_eq!(
            actual.len(),
            expected.len(),
            "Expected {} finding(s), got {}: {:?}",
            expected.len(),
            actual.len(),
            actual
                .iter()
                .map(|f| (f.violation.code(), f.display_resource()))
                .collect::<Vec<_>>()
        );
        for (i, exp) in expected.iter().enumerate() {
            assert_eq!(actual[i].violation.code(), exp.code);
            assert_eq!(actual[i].display_resource(), exp.resource);
        }
    }

    fn blank_config() -> Config {
        let mut rc = RuleConfig::default();
        for rule in rc.rules.values_mut() {
            rule.enabled = false;
        }
        Config { cloudformation: rc }
    }

    struct TestContext {
        config: Config,
        error_reporter: ErrorReporter,
        cloudformation: CloudFormation,
        line_marker: YamlLineMarker,
    }

    impl TestContext {
        fn new(
            template_name: &str,
            rule_type: RuleType,
            config_detail: Option<RuleTypeConfigDetail>,
        ) -> Self {
            let mut config = blank_config();
            config.cloudformation.enable_rule(rule_type, config_detail);

            let full_path = format!(
                "{}/tests/fixtures/{}",
                env!("CARGO_MANIFEST_DIR"),
                template_name
            );
            let mut parsed_cfn = parse_cloudformation(&full_path).unwrap();
            parsed_cfn.resolve_parameters(None, "default");
            let line_marker = get_yaml_line_marker(&full_path).unwrap();

            Self {
                config,
                error_reporter: ErrorReporter::new(&full_path),
                cloudformation: parsed_cfn,
                line_marker,
            }
        }

        fn run(&mut self) {
            let mut checker = Checker::new(
                &self.config,
                &mut self.error_reporter,
                &self.cloudformation,
                &self.line_marker,
                EnvTier::Prod,
                ScanContext::default(),
            );
            checker.run_checks();
        }
    }

    #[rstest]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::LAMBDA_003,
        Some(RuleTypeConfigDetail::Values {
            values: vec![String::from("tag1")]
        }),
        LambdaViolation::MissingTag
    )]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::LAMBDA_002,
        None,
        LambdaViolation::ARMArchitecture
    )]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::LAMBDA_001,
        None,
        LambdaViolation::MissingLogGroup
    )]
    fn test_lambda_001_002_003(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: LambdaViolation,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[
                ExpectedViolation::new(&violation, "MyLambdaFunction"),
                ExpectedViolation::new(&violation, "MyLambdaFunction2"),
            ],
        );
    }

    #[rstest]
    #[case(
        "sam/powertools-globals.yaml",
        RuleType::LAMBDA_004,
        Some(RuleTypeConfigDetail::Threshold { threshold: ThresholdValue::Int(0) }),
        LambdaViolation::MaximumRetryAttempts
    )]
    fn test_lambda_004(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: LambdaViolation,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[
                ExpectedViolation::new(&violation, "MyLambdaFunction"),
                ExpectedViolation::new(&violation, "MyLambdaFunction3"),
            ],
        );
    }

    #[rstest]
    #[case(
        "sam/powertools-globals.yaml",
        RuleType::LAMBDA_007,
        Some(RuleTypeConfigDetail::Threshold { threshold: ThresholdValue::Float(0.5) }),
        LambdaViolation::PowertoolsLoggerSampleRate
    )]
    fn test_lambda_005_006_007(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: LambdaViolation,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[ExpectedViolation::new(&violation, "MyLambdaFunction")],
        );
    }

    #[rstest]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::CW_001,
        Some(RuleTypeConfigDetail::Threshold { threshold: ThresholdValue::Int(14) }),
        CloudWatchViolation::LogRetentionTooLong { current_days: 30, target_days: 14 },
        "MyLogGroup"
    )]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::CW_002,
        None,
        CloudWatchViolation::NoLogRetention,
        "MyLogGroup2"
    )]
    fn test_cw_001_002(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: CloudWatchViolation,
        #[case] expected_resource: &str,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[ExpectedViolation::new(&violation, expected_resource)],
        );
    }

    #[rstest]
    #[case(
        "cfn/lambda-and-logs.yaml",
        RuleType::CW_003,
        None,
        CloudWatchViolation::InfrequentAccessLogGroupClass
    )]
    fn test_cw_003(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: CloudWatchViolation,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[
                ExpectedViolation::new(&violation, "MyLogGroup"),
                ExpectedViolation::new(&violation, "MyLogGroup2"),
            ],
        );
    }

    #[rstest]
    #[case(
        "cfn/lambda-vpc-and-concurrency.yaml",
        RuleType::LAMBDA_008,
        None,
        LambdaViolation::NoVPCGatewayEndpoint
    )]
    fn test_lambda_008(
        #[case] template_name: &str,
        #[case] rule_type: RuleType,
        #[case] config_detail: Option<RuleTypeConfigDetail>,
        #[case] violation: LambdaViolation,
    ) {
        let mut context = TestContext::new(template_name, rule_type, config_detail);
        context.run();

        assert_findings_match(
            &context.error_reporter,
            &[ExpectedViolation::new(&violation, "MyVPCLambda")],
        );
    }

    #[test]
    fn test_lambda_009() {
        let mut context = TestContext::new(
            "cfn/lambda-vpc-and-concurrency.yaml",
            RuleType::LAMBDA_009,
            None,
        );
        context.run();

        let v = LambdaViolation::StaticProvisionedConcurrencyWithoutAutoScaling {
            executions: 10,
            memory_mb: 128,
        };
        assert_findings_match(
            &context.error_reporter,
            &[
                ExpectedViolation::new(&v, "MyStaticConcurrencyLambda"),
                ExpectedViolation::new(&v, "MyStaticServerless"),
            ],
        );
    }

    #[test]
    fn test_preset_minimal_vs_recommended_vs_strict() {
        let mut min_ctx = TestContext::new(
            "cfn/lambda-vpc-and-concurrency.yaml",
            RuleType::LAMBDA_001,
            None,
        );
        min_ctx.config.cloudformation.apply_preset(Preset::Minimal);
        min_ctx.run();
        let min_text = min_ctx.error_reporter.render_text();
        assert!(!min_text.contains("LAMBDA-003"));
        assert!(!min_text.contains("LAMBDA-002"));
        assert!(min_text.contains("LAMBDA-009"));

        let mut rec_ctx = TestContext::new(
            "cfn/lambda-vpc-and-concurrency.yaml",
            RuleType::LAMBDA_001,
            None,
        );
        rec_ctx
            .config
            .cloudformation
            .apply_preset(Preset::Recommended);
        rec_ctx.run();
        let rec_text = rec_ctx.error_reporter.render_text();
        assert!(!rec_text.contains("LAMBDA-003"));
        assert!(rec_text.contains("LAMBDA-002"));
        assert!(rec_text.contains("LAMBDA-009"));

        let mut strict_ctx = TestContext::new(
            "cfn/lambda-vpc-and-concurrency.yaml",
            RuleType::LAMBDA_001,
            None,
        );
        strict_ctx
            .config
            .cloudformation
            .apply_preset(Preset::Strict);
        strict_ctx.run();
        let strict_text = strict_ctx.error_reporter.render_text();
        assert!(strict_text.contains("LAMBDA-003"));
        assert!(strict_text.contains("LAMBDA-009"));
    }
}
