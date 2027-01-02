use crate::parsers::config::{ConfidenceTier, UsageTier};
use serde::Serialize;
use std::fmt::Debug;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Remediation {
    pub summary: String,
    pub before_yaml: String,
    pub after_yaml: String,
    pub cdk_hint: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UsageTierEstimates {
    pub low: f64,
    pub medium: f64,
    pub high: f64,
}

impl UsageTierEstimates {
    pub const fn new(low: f64, medium: f64, high: f64) -> Self {
        Self { low, medium, high }
    }

    pub fn for_tier(&self, tier: UsageTier) -> f64 {
        match tier {
            UsageTier::Low => self.low,
            UsageTier::Medium => self.medium,
            UsageTier::High => self.high,
        }
    }
}

pub fn round_cents(val: f64) -> f64 {
    let rounded = (val * 100.0).round() / 100.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

pub trait Violation: Debug {
    fn code(&self) -> String;
    fn title(&self) -> &'static str;
    fn message(&self) -> String;
    fn confidence_tier(&self) -> ConfidenceTier;

    /// Deterministic fixed monthly USD savings eliminated regardless of traffic (730 hrs/mo).
    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        None
    }

    /// Unit-rate percentage reduction for usage-billed dimensions (e.g., 20.0 for 20% off).
    fn rate_reduction_percent(&self) -> Option<f64> {
        None
    }

    /// Transparent AWS rate delta string (e.g., "$0.50 -> $0.25/GB log ingestion").
    fn unit_rate_delta(&self) -> Option<String> {
        None
    }

    /// Optional ballpark monthly USD estimates for Low / Medium / High workload tiers.
    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        None
    }

    fn pricing_explanation(&self) -> String;

    fn safety_checks(&self) -> Vec<String> {
        Vec::new()
    }

    fn remediation(&self) -> Remediation;

    fn estimated_usage_savings_usd(&self, tier: Option<UsageTier>) -> Option<f64> {
        tier.and_then(|t| {
            self.usage_tier_estimates()
                .map(|est| round_cents(est.for_tier(t)))
        })
    }

    fn savings_badge(&self, tier: Option<UsageTier>) -> String {
        let fixed = self.fixed_monthly_savings_usd().filter(|v| *v > 0.0);
        let est = self.estimated_usage_savings_usd(tier).filter(|v| *v > 0.0);
        let pct = self.rate_reduction_percent().filter(|v| *v > 0.0);
        let delta = self.unit_rate_delta();

        match (fixed, pct, delta, est) {
            (Some(usd), _, Some(d), _) => format!("~${:.2}/mo fixed ({})", usd, d),
            (Some(usd), Some(p), None, _) => format!("~${:.2}/mo fixed ({:.0}% off)", usd, p),
            (Some(usd), None, None, _) => format!("~${:.2}/mo fixed", usd),
            (None, Some(p), Some(d), Some(e)) => {
                format!("{:.0}% rate cut ({}) [~${:.2}/mo est.]", p, d, e)
            }
            (None, Some(p), Some(d), None) => format!("{:.0}% rate cut ({})", p, d),
            (None, Some(p), None, Some(e)) => format!("{:.0}% rate cut [~${:.2}/mo est.]", p, e),
            (None, Some(p), None, None) => format!("{:.0}% rate cut", p),
            (None, None, Some(d), Some(e)) => format!("{} [~${:.2}/mo est.]", d, e),
            (None, None, Some(d), None) => d,
            _ => "$0 direct (cost attribution)".to_string(),
        }
    }
}

pub use crate::rules::violations_ext::{
    CloudFrontWafViolation, EcrViolation, EfsViolation, KinesisViolation, KmsViolation,
    SqsViolation, StepFunctionsViolation,
};

// ============================================================================
// Lambda Rules (LAMBDA-001 .. LAMBDA-010)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum LambdaViolation {
    MissingLogGroup,
    ARMArchitecture,
    MissingTag,
    MaximumRetryAttempts,
    PowertoolsLogLevel,
    PowertoolsLoggerLogEvent,
    PowertoolsLoggerSampleRate,
    NoVPCGatewayEndpoint,
    StaticProvisionedConcurrencyWithoutAutoScaling {
        executions: u64,
        memory_mb: u64,
    },
    EventSourceMappingTuning {
        batch_size_one: bool,
        missing_filter_criteria: bool,
    },
}

impl Violation for LambdaViolation {
    fn code(&self) -> String {
        match self {
            Self::MissingLogGroup => "LAMBDA-001".to_string(),
            Self::ARMArchitecture => "LAMBDA-002".to_string(),
            Self::MissingTag => "LAMBDA-003".to_string(),
            Self::MaximumRetryAttempts => "LAMBDA-004".to_string(),
            Self::PowertoolsLogLevel => "LAMBDA-005".to_string(),
            Self::PowertoolsLoggerLogEvent => "LAMBDA-006".to_string(),
            Self::PowertoolsLoggerSampleRate => "LAMBDA-007".to_string(),
            Self::NoVPCGatewayEndpoint => "LAMBDA-008".to_string(),
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => "LAMBDA-009".to_string(),
            Self::EventSourceMappingTuning { .. } => "LAMBDA-010".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::MissingLogGroup => "Missing Explicit Lambda Log Group",
            Self::ARMArchitecture => "Lambda Graviton2 (arm64) Architecture",
            Self::MissingTag => "Missing Cost-Allocation Tag",
            Self::MaximumRetryAttempts => "Excessive Async Lambda Retry Attempts",
            Self::PowertoolsLogLevel => "Verbose Powertools Log Level",
            Self::PowertoolsLoggerLogEvent => "Powertools Raw Event Payload Logging Enabled",
            Self::PowertoolsLoggerSampleRate => "High Powertools Debug Log Sample Rate",
            Self::NoVPCGatewayEndpoint => "VPC Lambda Missing S3/DynamoDB Gateway Endpoint",
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => {
                "Static Provisioned Concurrency Without Auto Scaling"
            }
            Self::EventSourceMappingTuning { .. } => {
                "Lambda EventSourceMapping BatchSize & Event Filtering"
            }
        }
    }

    fn message(&self) -> String {
        match self {
            Self::ARMArchitecture => {
                "Lambda function uses x86_64 architecture. Switching to arm64 (AWS Graviton2) \
                reduces GB-second compute duration charges by 20%."
                    .to_string()
            }
            Self::MissingLogGroup => {
                "Lambda function has no explicit AWS::Logs::LogGroup or LoggingConfig.LogGroup, \
                causing AWS to auto-create a never-expiring log group on first invocation."
                    .to_string()
            }
            Self::MissingTag => {
                "Lambda function is missing required cost-allocation tags for Cost Explorer attribution."
                    .to_string()
            }
            Self::MaximumRetryAttempts => {
                "Asynchronous Lambda invocation retries exceed threshold (AWS defaults to 2 retries = 3x compute on poison-pill failures). \
                Set MaximumRetryAttempts to 0 and route failures to a DLQ if needed."
                    .to_string()
            }
            Self::PowertoolsLogLevel => {
                "POWERTOOLS_LOG_LEVEL is more verbose than configured threshold, increasing CloudWatch Logs ingestion ($0.50/GB)."
                    .to_string()
            }
            Self::PowertoolsLoggerLogEvent => {
                "POWERTOOLS_LOGGER_LOG_EVENT is enabled, logging the full raw event payload on every invocation ($0.50/GB ingestion)."
                    .to_string()
            }
            Self::PowertoolsLoggerSampleRate => {
                "POWERTOOLS_LOGGER_SAMPLE_RATE exceeds threshold, sampling high volumes of DEBUG logs into CloudWatch ($0.50/GB)."
                    .to_string()
            }
            Self::NoVPCGatewayEndpoint => {
                "VPC-attached Lambda has no S3 or DynamoDB Gateway VPC Endpoint in this template. \
                Routing S3/DynamoDB traffic through a NAT Gateway costs $0.045/GB vs $0.00/GB via Gateway Endpoints."
                    .to_string()
            }
            Self::StaticProvisionedConcurrencyWithoutAutoScaling {
                executions,
                memory_mb,
            } => format!(
                "Lambda configures {} static Provisioned Concurrency execution(s) ({} MB) 24/7 without Application Auto Scaling.",
                executions, memory_mb
            ),
            Self::EventSourceMappingTuning {
                batch_size_one: true,
                missing_filter_criteria: true,
            } => {
                "Lambda EventSourceMapping sets BatchSize: 1 (invoking Lambda once per message without batch amortization) and omits free FilterCriteria ($0.00 pre-invocation filtering)."
                    .to_string()
            }
            Self::EventSourceMappingTuning {
                batch_size_one: true,
                missing_filter_criteria: false,
            } => {
                "Lambda EventSourceMapping sets BatchSize: 1, invoking Lambda separately for every record instead of batching (10-100 records/invocation) with ReportBatchItemFailures."
                    .to_string()
            }
            Self::EventSourceMappingTuning {
                batch_size_one: false,
                ..
            } => {
                "Lambda EventSourceMapping omits free FilterCriteria; filtering discarded queue/stream events before invocation avoids $0.20/1M request and GB-s duration charges."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::ARMArchitecture
            | Self::MissingTag
            | Self::NoVPCGatewayEndpoint
            | Self::EventSourceMappingTuning { .. } => ConfidenceTier::Advisory,
            Self::MissingLogGroup
            | Self::MaximumRetryAttempts
            | Self::PowertoolsLogLevel
            | Self::PowertoolsLoggerLogEvent
            | Self::PowertoolsLoggerSampleRate
            | Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => ConfidenceTier::DropIn,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::StaticProvisionedConcurrencyWithoutAutoScaling {
                executions,
                memory_mb,
            } => {
                // AWS Provisioned Concurrency: $0.0000041667 / GB-s = $0.015 / GB-hr = $10.95 / GB-mo (730 hrs).
                // Scheduled / utilization auto-scaling conservatively trims ~50% of off-peak idle capacity.
                let gb = (*memory_mb as f64) / 1024.0;
                let full_monthly = (*executions as f64) * gb * 10.95;
                Some(round_cents(full_monthly * 0.5))
            }
            _ => None,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::MissingLogGroup => Some(80.0),
            Self::ARMArchitecture => Some(20.0),
            Self::MissingTag => None,
            Self::MaximumRetryAttempts => Some(66.7),
            Self::PowertoolsLogLevel => Some(60.0),
            Self::PowertoolsLoggerLogEvent => Some(50.0),
            Self::PowertoolsLoggerSampleRate => Some(80.0),
            Self::NoVPCGatewayEndpoint => Some(100.0),
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => Some(50.0),
            Self::EventSourceMappingTuning {
                batch_size_one: true,
                ..
            } => Some(60.0),
            Self::EventSourceMappingTuning {
                batch_size_one: false,
                ..
            } => Some(40.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::MissingLogGroup => Some("$0.03/GB-mo unbounded log storage capped".to_string()),
            Self::ARMArchitecture => {
                Some("$0.0000166667 -> $0.0000133334/GB-s compute".to_string())
            }
            Self::MissingTag => None,
            Self::MaximumRetryAttempts => Some("3x -> 1x async failure invocations".to_string()),
            Self::PowertoolsLogLevel => Some("$0.50/GB DEBUG log ingestion avoided".to_string()),
            Self::PowertoolsLoggerLogEvent => {
                Some("$0.50/GB full-payload log ingestion avoided".to_string())
            }
            Self::PowertoolsLoggerSampleRate => {
                Some("$0.50/GB sampled DEBUG log ingestion reduced".to_string())
            }
            Self::NoVPCGatewayEndpoint => {
                Some("$0.045/GB -> $0.00/GB NAT data processing".to_string())
            }
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => {
                Some("50% off-peak $0.015/GB-hr provisioned capacity".to_string())
            }
            Self::EventSourceMappingTuning { .. } => {
                Some("batched invocations + $0.00 pre-invocation FilterCriteria".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::MissingLogGroup => Some(UsageTierEstimates::new(0.50, 3.00, 15.00)),
            Self::ARMArchitecture => Some(UsageTierEstimates::new(1.00, 8.00, 40.00)),
            Self::MissingTag => None,
            Self::MaximumRetryAttempts => Some(UsageTierEstimates::new(0.25, 2.00, 10.00)),
            Self::PowertoolsLogLevel => Some(UsageTierEstimates::new(0.50, 5.00, 25.00)),
            Self::PowertoolsLoggerLogEvent => Some(UsageTierEstimates::new(0.50, 5.00, 30.00)),
            Self::PowertoolsLoggerSampleRate => Some(UsageTierEstimates::new(0.50, 4.00, 20.00)),
            Self::NoVPCGatewayEndpoint => Some(UsageTierEstimates::new(1.00, 9.00, 45.00)),
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { .. } => None,
            Self::EventSourceMappingTuning { .. } => {
                Some(UsageTierEstimates::new(0.75, 6.00, 35.00))
            }
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::MissingLogGroup => {
                "Auto-created Lambda log groups default to Never Expire, accumulating $0.03/GB-month indefinitely."
                    .to_string()
            }
            Self::ARMArchitecture => {
                "AWS Lambda Graviton2 (arm64) duration is billed at $0.0000133334/GB-s vs $0.0000166667/GB-s on x86_64 (20% lower)."
                    .to_string()
            }
            Self::MissingTag => {
                "Tags do not directly reduce your AWS invoice ($0/mo), but enable Cost Explorer cost attribution."
                    .to_string()
            }
            Self::MaximumRetryAttempts => {
                "Default async retry behavior executes failing functions 3 times total (initial + 2 retries), tripling wasted GB-second charges."
                    .to_string()
            }
            Self::PowertoolsLogLevel => {
                "CloudWatch Logs charges $0.50/GB ingested (Standard). Dropping DEBUG logs in steady state typically cuts log volume by 50-80%."
                    .to_string()
            }
            Self::PowertoolsLoggerLogEvent => {
                "Logging every incoming event serializes entire API/SQS/S3 payloads into CloudWatch Logs at $0.50/GB ingested."
                    .to_string()
            }
            Self::PowertoolsLoggerSampleRate => {
                "High sampling rates emit full DEBUG traces across a large fraction of requests at $0.50/GB ingested."
                    .to_string()
            }
            Self::NoVPCGatewayEndpoint => {
                "Gateway VPC Endpoints for S3 and DynamoDB have $0.00/hr and $0.00/GB charges, avoiding $0.045/GB NAT Gateway processing."
                    .to_string()
            }
            Self::StaticProvisionedConcurrencyWithoutAutoScaling {
                executions,
                memory_mb,
            } => {
                let full_cost = round_cents((*executions as f64) * (*memory_mb as f64 / 1024.0) * 10.95);
                format!(
                    "Provisioned Concurrency costs $0.015/GB-hr (~${:.2}/mo static for {} x {} MB). Scaling down off-peak typically saves ~50%.",
                    full_cost, executions, memory_mb
                )
            }
            Self::EventSourceMappingTuning { .. } => {
                "Batching 10-100 SQS/Kinesis/DynamoDB records per invocation cuts per-request ($0.20/1M) and handler startup overhead by up to 10x, and AWS Lambda Event Filtering ($0.00) drops unneeded events before invocation."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::ARMArchitecture => vec![
                "Verify compiled native dependencies (e.g., node-gyp, Python wheels, Rust/Go binaries, Dockerfile base images) target linux/arm64.".to_string(),
                "Confirm attached Lambda Layers publish arm64-compatible versions.".to_string(),
            ],
            Self::MaximumRetryAttempts => vec![
                "Configure an OnFailure destination or Dead-Letter Queue (DLQ) if failed async events must be retained for replay.".to_string(),
            ],
            Self::NoVPCGatewayEndpoint => vec![
                "If this Lambda imports a shared VPC from another stack, verify whether S3/DynamoDB Gateway Endpoints already exist in that networking stack.".to_string(),
                "Ensure private subnet Route Tables are associated with the Gateway Endpoint.".to_string(),
            ],
            Self::EventSourceMappingTuning { .. } => vec![
                "When raising BatchSize > 1, enable FunctionResponseTypes: [ReportBatchItemFailures] and return { batchItemFailures: [{ itemIdentifier }] } from the handler so one failed message does not reprocess the whole batch.".to_string(),
                "Inspect the handler for early-return event checks (e.g., DynamoDB eventName === 'INSERT' or SQS payload type filters) that can move into FilterCriteria.".to_string(),
            ],
            _ => Vec::new(),
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::MissingLogGroup => Remediation {
                summary: "Declare an explicit AWS::Logs::LogGroup with RetentionInDays (e.g., 14 or 30 days).".to_string(),
                before_yaml: "MyFunction:\n  Type: AWS::Lambda::Function\n  Properties:\n    FunctionName: my-fn".to_string(),
                after_yaml: "MyFunctionLogGroup:\n  Type: AWS::Logs::LogGroup\n  Properties:\n    LogGroupName: /aws/lambda/my-fn\n    RetentionInDays: 14".to_string(),
                cdk_hint: "new lambda.Function(this, 'Fn', { ..., logGroup: new logs.LogGroup(this, 'FnLogs', { retention: logs.RetentionDays.TWO_WEEKS }) })".to_string(),
            },
            Self::ARMArchitecture => Remediation {
                summary: "Set Architectures to [arm64].".to_string(),
                before_yaml: "Properties:\n  Architectures:\n    - x86_64".to_string(),
                after_yaml: "Properties:\n  Architectures:\n    - arm64".to_string(),
                cdk_hint: "new lambda.Function(this, 'Fn', { ..., architecture: lambda.Architecture.ARM_64 })".to_string(),
            },
            Self::MissingTag => Remediation {
                summary: "Add a CostCenter tag to the function or stack.".to_string(),
                before_yaml: "Properties:\n  Handler: index.handler".to_string(),
                after_yaml: "Properties:\n  Handler: index.handler\n  Tags:\n    - Key: CostCenter\n      Value: engineering".to_string(),
                cdk_hint: "cdk.Tags.of(fn).add('CostCenter', 'engineering');".to_string(),
            },
            Self::MaximumRetryAttempts => Remediation {
                summary: "Set MaximumRetryAttempts to 0 on EventInvokeConfig.".to_string(),
                before_yaml: "EventInvokeConfig:\n  MaximumRetryAttempts: 2".to_string(),
                after_yaml: "EventInvokeConfig:\n  MaximumRetryAttempts: 0".to_string(),
                cdk_hint: "new lambda.Function(this, 'Fn', { ..., retryAttempts: 0 })".to_string(),
            },
            Self::PowertoolsLogLevel => Remediation {
                summary: "Set POWERTOOLS_LOG_LEVEL to INFO, WARN, or ERROR.".to_string(),
                before_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOG_LEVEL: DEBUG".to_string(),
                after_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOG_LEVEL: INFO".to_string(),
                cdk_hint: "environment: { POWERTOOLS_LOG_LEVEL: 'INFO' }".to_string(),
            },
            Self::PowertoolsLoggerLogEvent => Remediation {
                summary: "Disable POWERTOOLS_LOGGER_LOG_EVENT in steady-state environments.".to_string(),
                before_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOGGER_LOG_EVENT: \"true\"".to_string(),
                after_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOGGER_LOG_EVENT: \"false\"".to_string(),
                cdk_hint: "environment: { POWERTOOLS_LOGGER_LOG_EVENT: 'false' }".to_string(),
            },
            Self::PowertoolsLoggerSampleRate => Remediation {
                summary: "Lower POWERTOOLS_LOGGER_SAMPLE_RATE to <= 0.1 (10%).".to_string(),
                before_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOGGER_SAMPLE_RATE: \"1.0\"".to_string(),
                after_yaml: "Environment:\n  Variables:\n    POWERTOOLS_LOGGER_SAMPLE_RATE: \"0.05\"".to_string(),
                cdk_hint: "environment: { POWERTOOLS_LOGGER_SAMPLE_RATE: '0.05' }".to_string(),
            },
            Self::NoVPCGatewayEndpoint => Remediation {
                summary: "Add free S3 and/or DynamoDB Gateway VPC Endpoints to the VPC.".to_string(),
                before_yaml: "Properties:\n  VpcConfig:\n    SubnetIds: [!Ref PrivateSubnet]".to_string(),
                after_yaml: "S3GatewayEndpoint:\n  Type: AWS::EC2::VPCEndpoint\n  Properties:\n    VpcId: !Ref Vpc\n    VpcEndpointType: Gateway\n    ServiceName: !Sub com.amazonaws.${AWS::Region}.s3\n    RouteTableIds: [!Ref PrivateRouteTable]".to_string(),
                cdk_hint: "vpc.addGatewayEndpoint('S3Endpoint', { service: ec2.GatewayVpcEndpointAwsService.S3 });".to_string(),
            },
            Self::StaticProvisionedConcurrencyWithoutAutoScaling { executions, .. } => Remediation {
                summary: "Register an Application Auto Scaling ScalableTarget for lambda:function:ProvisionedConcurrency.".to_string(),
                before_yaml: format!(
                    "ProvisionedConcurrencyConfig:\n  ProvisionedConcurrentExecutions: {}",
                    executions
                ),
                after_yaml: format!(
                    "ProvisionedConcurrencyTarget:\n  Type: AWS::ApplicationAutoScaling::ScalableTarget\n  Properties:\n    ServiceNamespace: lambda\n    ScalableDimension: lambda:function:ProvisionedConcurrency\n    ResourceId: !Sub function:${{MyFn}}:live\n    MinCapacity: 1\n    MaxCapacity: {}",
                    executions
                ),
                cdk_hint: format!(
                    "const target = alias.addAutoScaling({{ minCapacity: 1, maxCapacity: {} }}); target.scaleOnUtilization({{ utilizationTarget: 0.7 }});",
                    executions
                ),
            },
            Self::EventSourceMappingTuning { .. } => Remediation {
                summary: "Increase BatchSize (e.g., 10 for SQS, 100 for Streams) with ReportBatchItemFailures and add FilterCriteria where applicable.".to_string(),
                before_yaml: "Properties:\n  BatchSize: 1".to_string(),
                after_yaml: "Properties:\n  BatchSize: 10\n  FunctionResponseTypes:\n    - ReportBatchItemFailures\n  FilterCriteria:\n    Filters:\n      - Pattern: '{\"body\":{\"eventType\":[\"ORDER_CREATED\"]}}'".to_string(),
                cdk_hint: "new lambdaEventSources.SqsEventSource(queue, { batchSize: 10, reportBatchItemFailures: true, filters: [lambda.FilterCriteria.filter({ body: { eventType: lambda.FilterRule.isEqual('ORDER_CREATED') } })] })".to_string(),
            },
        }
    }
}

// ============================================================================
// CloudWatch Logs Rules (CW-001 .. CW-003)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum CloudWatchViolation {
    LogRetentionTooLong { current_days: u64, target_days: u64 },
    NoLogRetention,
    InfrequentAccessLogGroupClass,
}

impl Violation for CloudWatchViolation {
    fn code(&self) -> String {
        match self {
            Self::LogRetentionTooLong { .. } => "CW-001".to_string(),
            Self::NoLogRetention => "CW-002".to_string(),
            Self::InfrequentAccessLogGroupClass => "CW-003".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::LogRetentionTooLong { .. } => "Log Group Retention Exceeds Threshold",
            Self::NoLogRetention => "Log Group Missing Retention Policy",
            Self::InfrequentAccessLogGroupClass => "CloudWatch Logs Infrequent Access Class",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::LogRetentionTooLong {
                current_days,
                target_days,
            } => format!(
                "Log group RetentionInDays is set to {} days (threshold: {} days). Shortening retention reduces archived log storage ($0.03/GB-mo).",
                current_days, target_days
            ),
            Self::NoLogRetention => {
                "Log group omits RetentionInDays, retaining logs forever at $0.03/GB-month.".to_string()
            }
            Self::InfrequentAccessLogGroupClass => {
                "Log group uses STANDARD class ($0.50/GB ingestion). Switching to INFREQUENT_ACCESS cuts ingestion cost by 50% ($0.25/GB)."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::LogRetentionTooLong { .. } | Self::NoLogRetention => ConfidenceTier::DropIn,
            Self::InfrequentAccessLogGroupClass => ConfidenceTier::Advisory,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::LogRetentionTooLong {
                current_days,
                target_days,
            } => {
                if *current_days > *target_days && *current_days > 0 {
                    let pct =
                        ((*current_days - *target_days) as f64 / *current_days as f64) * 100.0;
                    Some(round_cents(pct))
                } else {
                    Some(50.0)
                }
            }
            Self::NoLogRetention => Some(85.0),
            Self::InfrequentAccessLogGroupClass => Some(50.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::LogRetentionTooLong {
                current_days,
                target_days,
            } => Some(format!(
                "{}d -> {}d log storage ($0.03/GB-mo)",
                current_days, target_days
            )),
            Self::NoLogRetention => Some("infinite -> 30d log storage ($0.03/GB-mo)".to_string()),
            Self::InfrequentAccessLogGroupClass => {
                Some("$0.50 -> $0.25/GB log ingestion".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::LogRetentionTooLong { .. } => Some(UsageTierEstimates::new(0.30, 2.00, 12.00)),
            Self::NoLogRetention => Some(UsageTierEstimates::new(0.50, 3.00, 15.00)),
            Self::InfrequentAccessLogGroupClass => {
                Some(UsageTierEstimates::new(1.25, 12.50, 62.50))
            }
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::LogRetentionTooLong {
                current_days,
                target_days,
            } => format!(
                "CloudWatch Logs storage costs $0.03/GB-month. Reducing retention from {} to {} days cuts steady-state stored bytes proportionally.",
                current_days, target_days
            ),
            Self::NoLogRetention => {
                "Without RetentionInDays, CloudWatch Logs never expire, compounding $0.03/GB-month archival charges every month."
                    .to_string()
            }
            Self::InfrequentAccessLogGroupClass => {
                "CloudWatch Logs Infrequent Access bills $0.25/GB ingested vs $0.50/GB for Standard (50% savings) with the same $0.03/GB-mo storage rate."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::LogRetentionTooLong { .. } | Self::NoLogRetention => vec![
                "Confirm compliance/audit policies do not require longer retention in CloudWatch (or archive cold logs to S3 Glacier at ~$0.0036/GB-mo).".to_string(),
            ],
            Self::InfrequentAccessLogGroupClass => vec![
                "Verify this Log Group does not use Metric Filters, Subscription Filters (Kinesis/Lambda), Live Tail, or KMS encryption (unsupported in INFREQUENT_ACCESS).".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::LogRetentionTooLong {
                current_days,
                target_days,
            } => Remediation {
                summary: format!("Reduce RetentionInDays from {} to {}.", current_days, target_days),
                before_yaml: format!("Properties:\n  RetentionInDays: {}", current_days),
                after_yaml: format!("Properties:\n  RetentionInDays: {}", target_days),
                cdk_hint: "new logs.LogGroup(this, 'Logs', { retention: logs.RetentionDays.TWO_WEEKS })".to_string(),
            },
            Self::NoLogRetention => Remediation {
                summary: "Set an explicit RetentionInDays policy (e.g., 14 or 30 days).".to_string(),
                before_yaml: "Properties:\n  LogGroupName: /app/service".to_string(),
                after_yaml: "Properties:\n  LogGroupName: /app/service\n  RetentionInDays: 30".to_string(),
                cdk_hint: "new logs.LogGroup(this, 'Logs', { retention: logs.RetentionDays.ONE_MONTH })".to_string(),
            },
            Self::InfrequentAccessLogGroupClass => Remediation {
                summary: "Set LogGroupClass to INFREQUENT_ACCESS for ad-hoc Logs Insights querying.".to_string(),
                before_yaml: "Properties:\n  LogGroupClass: STANDARD".to_string(),
                after_yaml: "Properties:\n  LogGroupClass: INFREQUENT_ACCESS".to_string(),
                cdk_hint: "new logs.LogGroup(this, 'Logs', { logGroupClass: logs.LogGroupClass.INFREQUENT_ACCESS })".to_string(),
            },
        }
    }
}

// ============================================================================
// Networking Rules (VPC-001 .. VPC-003)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum VpcViolation {
    NonProdNatGateway {
        total_in_vpc: usize,
    },
    ProdMultiAzNatGateway {
        total_in_vpc: usize,
    },
    NonProdInterfaceEndpoint {
        subnet_count: usize,
        service: String,
    },
    UnattachedEip,
    PubliclyAccessibleRds,
    NonProdFlowLog {
        ships_to_cwl: bool,
    },
    FlowLogToCloudWatchLogs,
}

impl Violation for VpcViolation {
    fn code(&self) -> String {
        match self {
            Self::NonProdNatGateway { .. } | Self::ProdMultiAzNatGateway { .. } => {
                "VPC-001".to_string()
            }
            Self::NonProdInterfaceEndpoint { .. } => "VPC-002".to_string(),
            Self::UnattachedEip | Self::PubliclyAccessibleRds => "VPC-003".to_string(),
            Self::NonProdFlowLog { .. } | Self::FlowLogToCloudWatchLogs => "VPC-004".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdNatGateway { .. } => "Non-Prod NAT Gateway Fixed Hourly Cost",
            Self::ProdMultiAzNatGateway { .. } => "Multi-AZ NAT Gateway Right-Sizing",
            Self::NonProdInterfaceEndpoint { .. } => "Non-Prod Interface VPC Endpoint Sprawl",
            Self::UnattachedEip => "Unattached Elastic IP (Public IPv4 Charge)",
            Self::PubliclyAccessibleRds => "RDS Public IPv4 Address Enabled",
            Self::NonProdFlowLog { .. } => "Non-Prod VPC Flow Logs Enabled",
            Self::FlowLogToCloudWatchLogs => "VPC Flow Logs Shipping to CloudWatch Logs -> S3",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdNatGateway { total_in_vpc } => format!(
                "NAT Gateway deployed in non-prod environment ({} NAT Gateway(s) in VPC = ~${:.2}/mo total fixed). Eliminating this gateway saves ~$32.85/mo fixed + $0.045/GB.",
                total_in_vpc,
                (*total_in_vpc as f64) * 32.85
            ),
            Self::ProdMultiAzNatGateway { total_in_vpc } => format!(
                "Redundant Multi-AZ NAT Gateway ({} NAT Gateways in VPC = ~${:.2}/mo fixed, common with CDK `new ec2.Vpc()` defaults). Consolidating to 1 NAT Gateway saves ~$32.85/mo per extra AZ (~${:.2}/mo total).",
                total_in_vpc,
                (*total_in_vpc as f64) * 32.85,
                ((*total_in_vpc - 1) as f64) * 32.85
            ),
            Self::NonProdInterfaceEndpoint {
                subnet_count,
                service,
            } => format!(
                "Interface VPC Endpoint ({}) in non-prod across {} AZ/subnet(s) incurs ~${:.2}/mo fixed hourly charges even when idle.",
                service,
                subnet_count,
                (*subnet_count as f64) * 7.30
            ),
            Self::UnattachedEip => {
                "AWS::EC2::EIP is not attached to any EC2 instance, ENI, NAT Gateway, or EIPAssociation in this template, incurring $3.65/mo ($0.005/hr) in AWS Public IPv4 charges."
                    .to_string()
            }
            Self::PubliclyAccessibleRds => {
                "RDS instance sets PubliclyAccessible: true, allocating a public IPv4 address billed at $3.65/mo ($0.005/hr) and exposing the database endpoint outside private subnets."
                    .to_string()
            }
            Self::NonProdFlowLog { ships_to_cwl: true } => {
                "AWS::EC2::FlowLog is enabled in non-prod and ships to CloudWatch Logs ($0.50/GB vended ingestion + $0.03/GB-mo storage). Disable flow logs in non-prod or route to S3 ($0.05/GB)."
                    .to_string()
            }
            Self::NonProdFlowLog {
                ships_to_cwl: false,
            } => {
                "AWS::EC2::FlowLog is enabled continuously in non-prod ($0.05/GB vended delivery + storage). Gate flow logs behind Condition: IsProd unless testing network telemetry."
                    .to_string()
            }
            Self::FlowLogToCloudWatchLogs => {
                "AWS::EC2::FlowLog ships vended logs to CloudWatch Logs ($0.50/GB) instead of Amazon S3 ($0.05/GB + Parquet compression, ~89% cheaper)."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdNatGateway { .. }
            | Self::UnattachedEip
            | Self::PubliclyAccessibleRds
            | Self::NonProdFlowLog { .. }
            | Self::FlowLogToCloudWatchLogs => ConfidenceTier::DropIn,
            Self::ProdMultiAzNatGateway { .. } | Self::NonProdInterfaceEndpoint { .. } => {
                ConfidenceTier::Advisory
            }
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            // $0.045/hr * 730 hrs = $32.85/mo per NAT Gateway eliminated
            Self::NonProdNatGateway { .. } | Self::ProdMultiAzNatGateway { .. } => Some(32.85),
            // $0.01/hr * 730 hrs = $7.30/mo per ENI/subnet
            Self::NonProdInterfaceEndpoint { subnet_count, .. } => {
                Some(round_cents((*subnet_count as f64) * 7.30))
            }
            // $0.005/hr * 730 hrs = $3.65/mo per Public IPv4 address
            Self::UnattachedEip | Self::PubliclyAccessibleRds => Some(3.65),
            Self::NonProdFlowLog { .. } | Self::FlowLogToCloudWatchLogs => None,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::UnattachedEip | Self::PubliclyAccessibleRds | Self::NonProdFlowLog { .. } => {
                Some(100.0)
            }
            Self::FlowLogToCloudWatchLogs => Some(89.0),
            _ => None,
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdNatGateway { .. } => {
                Some("+ $0.045/GB data processing avoided".to_string())
            }
            Self::ProdMultiAzNatGateway { .. } => {
                Some("trades $0.01/GB cross-AZ egress".to_string())
            }
            Self::NonProdInterfaceEndpoint { .. } => {
                Some("$0.01/hr per ENI + $0.01/GB".to_string())
            }
            Self::UnattachedEip | Self::PubliclyAccessibleRds => {
                Some("$0.005/hr Public IPv4 eliminated".to_string())
            }
            Self::NonProdFlowLog { ships_to_cwl: true } => {
                Some("$0.50/GB non-prod flow-log ingestion eliminated".to_string())
            }
            Self::NonProdFlowLog {
                ships_to_cwl: false,
            } => Some("$0.05/GB non-prod flow-log delivery eliminated".to_string()),
            Self::FlowLogToCloudWatchLogs => {
                Some("$0.50/GB CloudWatch Logs -> $0.05/GB S3 vended delivery".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::NonProdFlowLog { ships_to_cwl: true } => {
                Some(UsageTierEstimates::new(2.50, 15.00, 75.00))
            }
            Self::NonProdFlowLog {
                ships_to_cwl: false,
            } => Some(UsageTierEstimates::new(0.50, 2.50, 12.50)),
            Self::FlowLogToCloudWatchLogs => Some(UsageTierEstimates::new(4.50, 45.00, 225.00)),
            _ => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdNatGateway { .. } | Self::ProdMultiAzNatGateway { .. } => {
                "AWS bills $0.045/hr (~$32.85/mo for 730 hrs) per NAT Gateway unconditionally, plus $0.045/GB processed. A default 3-AZ CDK VPC costs ~$98.55/mo before any traffic."
                    .to_string()
            }
            Self::NonProdInterfaceEndpoint { subnet_count, .. } => format!(
                "AWS PrivateLink Interface Endpoints cost $0.01/hr (~$7.30/mo) per subnet/AZ ENI ({} subnet(s) = ~${:.2}/mo), unlike free S3/DynamoDB Gateway Endpoints.",
                subnet_count,
                (*subnet_count as f64) * 7.30
            ),
            Self::UnattachedEip | Self::PubliclyAccessibleRds => {
                "AWS Public IPv4 Address pricing charges $0.005/hr ($3.65/mo for 730 hrs) for every allocated public IPv4 address, including both in-use public endpoints and unattached Elastic IPs."
                    .to_string()
            }
            Self::NonProdFlowLog { .. } | Self::FlowLogToCloudWatchLogs => {
                "AWS Vended Logs pricing charges $0.50/GB (first 10 TB) + $0.03/GB-mo when delivering VPC Flow Logs to CloudWatch Logs vs $0.05/GB + $0.023/GB-mo to S3 (~89% cheaper before Parquet 80% size compression)."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::NonProdNatGateway { .. } => vec![
                "Ensure non-prod compute uses free S3/DynamoDB Gateway Endpoints, runs in public subnets with strict Security Groups, or shares a lightweight NAT instance (e.g., fck-nat t4g.nano ~$3/mo).".to_string(),
            ],
            Self::ProdMultiAzNatGateway { .. } => vec![
                "Single-NAT topology introduces a single-AZ failure domain for outbound internet egress and $0.01/GB cross-AZ transfer (>3,285 GB/mo cross-AZ traffic offsets the $32.85/mo fixed savings).".to_string(),
            ],
            Self::NonProdInterfaceEndpoint { .. } => vec![
                "Verify private subnets have an alternative route to AWS APIs in non-prod (or gate Interface Endpoints behind an IsProd condition).".to_string(),
            ],
            Self::UnattachedEip => vec![
                "Confirm no external DNS A-record, allowlist, or out-of-band script associates this Elastic IP dynamically outside CloudFormation.".to_string(),
            ],
            Self::PubliclyAccessibleRds => vec![
                "Confirm no external developer clients or third-party BI tools connect directly to the RDS public endpoint outside the VPC (use SSM Session Manager port-forwarding instead).".to_string(),
            ],
            Self::NonProdFlowLog { .. } => vec![
                "Confirm non-prod VPCs do not feed mandatory SIEM/network compliance pipelines.".to_string(),
            ],
            Self::FlowLogToCloudWatchLogs => vec![
                "Confirm no real-time CloudWatch MetricFilters or SubscriptionFilters depend on the VPC Flow Log group (query S3 Parquet flow logs on-demand with Amazon Athena instead).".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdNatGateway { .. } => Remediation {
                summary: "Gate NAT Gateways with an IsProd condition or set natGateways: 0 in non-prod.".to_string(),
                before_yaml: "NatGateway:\n  Type: AWS::EC2::NatGateway\n  Properties:\n    SubnetId: !Ref PublicSubnet1\n    AllocationId: !GetAtt Eip.AllocationId".to_string(),
                after_yaml: "NatGateway:\n  Type: AWS::EC2::NatGateway\n  Condition: IsProd\n  Properties:\n    SubnetId: !Ref PublicSubnet1\n    AllocationId: !GetAtt Eip.AllocationId".to_string(),
                cdk_hint: "new ec2.Vpc(this, 'Vpc', { natGateways: isProd ? 1 : 0 })".to_string(),
            },
            Self::ProdMultiAzNatGateway { .. } => Remediation {
                summary: "Reduce NAT Gateways to 1 shared gateway unless strict per-AZ outbound HA or >3.3 TB/mo cross-AZ egress requires multi-AZ.".to_string(),
                before_yaml: "# 3 x AWS::EC2::NatGateway resources across AZs (~$98.55/mo)".to_string(),
                after_yaml: "# 1 x AWS::EC2::NatGateway shared across private route tables (~$32.85/mo)".to_string(),
                cdk_hint: "new ec2.Vpc(this, 'Vpc', { maxAzs: 3, natGateways: 1 })".to_string(),
            },
            Self::NonProdInterfaceEndpoint { .. } => Remediation {
                summary: "Restrict Interface VPC Endpoints to production via Condition: IsProd (or limit SubnetIds to 1 AZ in non-prod).".to_string(),
                before_yaml: "InterfaceEndpoint:\n  Type: AWS::EC2::VPCEndpoint\n  Properties:\n    VpcEndpointType: Interface\n    SubnetIds: [!Ref Sub1, !Ref Sub2]".to_string(),
                after_yaml: "InterfaceEndpoint:\n  Type: AWS::EC2::VPCEndpoint\n  Condition: IsProd\n  Properties:\n    VpcEndpointType: Interface\n    SubnetIds: [!Ref Sub1, !Ref Sub2]".to_string(),
                cdk_hint: "if (props.isProd) { vpc.addInterfaceEndpoint('Endpoint', { ... }); }".to_string(),
            },
            Self::UnattachedEip => Remediation {
                summary: "Remove the unattached AWS::EC2::EIP resource (or gate it behind the same Condition as its target instance/gateway).".to_string(),
                before_yaml: "UnusedEip:\n  Type: AWS::EC2::EIP\n  Properties:\n    Domain: vpc".to_string(),
                after_yaml: "# Remove unattached AWS::EC2::EIP to save $3.65/mo ($0.005/hr)".to_string(),
                cdk_hint: "// Delete unused ec2.CfnEIP construct or associate it via ec2.CfnEIPAssociation".to_string(),
            },
            Self::PubliclyAccessibleRds => Remediation {
                summary: "Set PubliclyAccessible: false and place the RDS instance in private/isolated subnets.".to_string(),
                before_yaml: "Properties:\n  PubliclyAccessible: true".to_string(),
                after_yaml: "Properties:\n  PubliclyAccessible: false".to_string(),
                cdk_hint: "new rds.DatabaseInstance(this, 'Db', { ..., publiclyAccessible: false, vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED } })".to_string(),
            },
            Self::NonProdFlowLog { .. } => Remediation {
                summary: "Gate AWS::EC2::FlowLog behind Condition: IsProd (or ship to S3 Parquet when needed).".to_string(),
                before_yaml: "VpcFlowLog:\n  Type: AWS::EC2::FlowLog\n  Properties:\n    ResourceId: !Ref Vpc\n    ResourceType: VPC\n    TrafficType: ALL".to_string(),
                after_yaml: "VpcFlowLog:\n  Type: AWS::EC2::FlowLog\n  Condition: IsProd\n  Properties:\n    ResourceId: !Ref Vpc\n    ResourceType: VPC\n    TrafficType: ALL\n    LogDestinationType: s3\n    LogDestination: !GetAtt FlowLogsBucket.Arn".to_string(),
                cdk_hint: "if (props.isProd) { vpc.addFlowLog('FlowLog', { destination: ec2.FlowLogDestination.toS3(bucket) }); }".to_string(),
            },
            Self::FlowLogToCloudWatchLogs => Remediation {
                summary: "Set LogDestinationType: s3 (with Parquet DestinationOptions) instead of cloud-watch-logs.".to_string(),
                before_yaml: "Properties:\n  LogDestinationType: cloud-watch-logs\n  LogGroupName: /vpc/flow-logs".to_string(),
                after_yaml: "Properties:\n  LogDestinationType: s3\n  LogDestination: !GetAtt FlowLogsBucket.Arn\n  DestinationOptions:\n    FileFormat: parquet\n    HiveCompatiblePartitions: true".to_string(),
                cdk_hint: "vpc.addFlowLog('FlowLog', { destination: ec2.FlowLogDestination.toS3(bucket, 'flow-logs/', { fileFormat: ec2.FlowLogFileFormat.PARQUET }) })".to_string(),
            },
        }
    }
}

// ============================================================================
// Database Rules — RDS & DynamoDB (RDS-001, RDS-002, DDB-001 .. DDB-003)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum RdsViolation {
    NonProdAuroraMinCapacity {
        min_acu: f64,
    },
    NonProdMultiAz {
        instance_class: Option<String>,
        fixed_savings: Option<f64>,
    },
    Gp2Storage {
        allocated_gb: Option<u64>,
        fixed_savings: Option<f64>,
    },
    NonProdPerformanceInsightsRetention {
        retention_days: u64,
    },
    NonProdExcessiveBackupRetention {
        retention_days: u64,
    },
    GravitonInstanceUpgrade {
        current_class: String,
        target_class: String,
        rate_cut_pct: f64,
        fixed_savings: Option<f64>,
    },
}

impl Violation for RdsViolation {
    fn code(&self) -> String {
        match self {
            Self::NonProdAuroraMinCapacity { .. } => "RDS-001".to_string(),
            Self::NonProdMultiAz { .. } => "RDS-002".to_string(),
            Self::Gp2Storage { .. }
            | Self::NonProdPerformanceInsightsRetention { .. }
            | Self::NonProdExcessiveBackupRetention { .. } => "RDS-003".to_string(),
            Self::GravitonInstanceUpgrade { .. } => "RDS-004".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdAuroraMinCapacity { .. } => "Non-Prod Aurora Serverless v2 Scale-to-Zero",
            Self::NonProdMultiAz { .. } => "Non-Prod RDS Multi-AZ Standby Enabled",
            Self::Gp2Storage { .. } => "Legacy RDS gp2 -> gp3 Storage",
            Self::NonProdPerformanceInsightsRetention { .. } => {
                "Non-Prod RDS Paid Performance Insights Retention (> 7 Days)"
            }
            Self::NonProdExcessiveBackupRetention { .. } => {
                "Non-Prod RDS Excessive Automated Backup Retention"
            }
            Self::GravitonInstanceUpgrade { .. } => "RDS x86 -> Graviton Instance Family Upgrade",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdAuroraMinCapacity { min_acu } => format!(
                "Aurora Serverless v2 cluster in non-prod sets MinCapacity: {} ACU (~${:.2}/mo idle floor). Setting MinCapacity: 0 enables auto-pause to $0.00/hr compute when idle.",
                min_acu,
                round_cents(*min_acu * 87.60)
            ),
            Self::NonProdMultiAz {
                instance_class,
                fixed_savings,
            } => match (instance_class, fixed_savings) {
                (Some(cls), Some(usd)) => format!(
                    "Non-prod RDS instance ({}) enables MultiAZ: true, doubling instance and storage cost (~${:.2}/mo saved by disabling standby).",
                    cls, usd
                ),
                _ => "Non-prod RDS instance enables MultiAZ: true, doubling DB instance and provisioned storage cost (50% off with MultiAZ: false).".to_string(),
            },
            Self::Gp2Storage {
                allocated_gb: Some(gb),
                fixed_savings: Some(usd),
            } => format!(
                "RDS instance ({} GB) uses legacy StorageType: gp2 ($0.115/GB-mo). Upgrading to gp3 ($0.08/GB-mo) cuts storage cost by ~30.4% (~${:.2}/mo saved) with 3,000 baseline IOPS.",
                gb, usd
            ),
            Self::Gp2Storage { .. } => {
                "RDS instance uses legacy StorageType: gp2 ($0.115/GB-mo). Upgrading to gp3 ($0.08/GB-mo) cuts RDS storage cost by ~30.4% with 3,000 free baseline IOPS."
                    .to_string()
            }
            Self::NonProdPerformanceInsightsRetention { retention_days } => format!(
                "Non-prod RDS sets PerformanceInsightsRetentionPeriod to {} days (paid per-vCPU tier). Setting 7 days uses AWS's free 7-day Performance Insights tier ($0.00/mo).",
                retention_days
            ),
            Self::NonProdExcessiveBackupRetention { retention_days } => format!(
                "Non-prod RDS sets BackupRetentionPeriod to {} days, accruing extra $0.095/GB-mo backup snapshot churn. Reduce non-prod backup retention to 1-7 days.",
                retention_days
            ),
            Self::GravitonInstanceUpgrade {
                current_class,
                target_class,
                rate_cut_pct,
                fixed_savings: Some(usd),
            } => format!(
                "RDS uses x86 instance class '{}'. Migrating to AWS Graviton '{}' cuts hourly DB compute cost by ~{:.1}% (~${:.2}/mo saved).",
                current_class, target_class, rate_cut_pct, usd
            ),
            Self::GravitonInstanceUpgrade {
                current_class,
                target_class,
                rate_cut_pct,
                fixed_savings: None,
            } => format!(
                "RDS uses x86 instance class '{}'. Migrating to AWS Graviton '{}' cuts hourly DB compute cost by ~{:.1}% with higher price-performance.",
                current_class, target_class, rate_cut_pct
            ),
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdAuroraMinCapacity { .. }
            | Self::NonProdMultiAz { .. }
            | Self::Gp2Storage { .. }
            | Self::NonProdPerformanceInsightsRetention { .. }
            | Self::NonProdExcessiveBackupRetention { .. } => ConfidenceTier::DropIn,
            Self::GravitonInstanceUpgrade { .. } => ConfidenceTier::Advisory,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            // $0.12 / ACU-hr * 730 hrs = $87.60/mo per 1.0 ACU ($43.80/mo per 0.5 ACU)
            Self::NonProdAuroraMinCapacity { min_acu } => Some(round_cents(*min_acu * 87.60)),
            Self::NonProdMultiAz { fixed_savings, .. }
            | Self::Gp2Storage { fixed_savings, .. }
            | Self::GravitonInstanceUpgrade { fixed_savings, .. } => *fixed_savings,
            Self::NonProdPerformanceInsightsRetention { .. }
            | Self::NonProdExcessiveBackupRetention { .. } => None,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::NonProdAuroraMinCapacity { .. }
            | Self::NonProdPerformanceInsightsRetention { .. } => Some(100.0),
            Self::NonProdMultiAz { .. } => Some(50.0),
            Self::Gp2Storage { .. } => Some(30.4),
            Self::NonProdExcessiveBackupRetention { retention_days } => {
                let cur = (*retention_days).max(8) as f64;
                Some(round_cents(((cur - 7.0) / cur) * 100.0))
            }
            Self::GravitonInstanceUpgrade { rate_cut_pct, .. } => Some(*rate_cut_pct),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdAuroraMinCapacity { min_acu } => {
                Some(format!("{} -> 0 idle ACU ($0.12/ACU-hr)", min_acu))
            }
            Self::NonProdMultiAz { .. } => {
                Some("2x Multi-AZ -> 1x Single-AZ instance & storage".to_string())
            }
            Self::Gp2Storage { .. } => Some("$0.115 -> $0.08/GB-mo RDS storage".to_string()),
            Self::NonProdPerformanceInsightsRetention { retention_days } => Some(format!(
                "{}d paid PI -> 7d free Performance Insights",
                retention_days
            )),
            Self::NonProdExcessiveBackupRetention { retention_days } => Some(format!(
                "{}d -> 7d non-prod backup retention ($0.095/GB-mo)",
                retention_days
            )),
            Self::GravitonInstanceUpgrade {
                current_class,
                target_class,
                ..
            } => Some(format!("{} -> {}", current_class, target_class)),
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::NonProdAuroraMinCapacity { .. } => None,
            Self::NonProdMultiAz {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(15.00, 50.00, 175.00)),
            Self::Gp2Storage {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(0.70, 3.50, 17.50)),
            Self::NonProdPerformanceInsightsRetention { .. } => {
                Some(UsageTierEstimates::new(3.00, 12.00, 48.00))
            }
            Self::NonProdExcessiveBackupRetention { .. } => {
                Some(UsageTierEstimates::new(1.00, 9.50, 47.50))
            }
            Self::GravitonInstanceUpgrade {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(5.00, 20.00, 80.00)),
            _ => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdAuroraMinCapacity { min_acu } => format!(
                "Aurora Serverless v2 bills $0.12/ACU-hour ($87.60/mo per ACU). Keeping MinCapacity at {} ACU costs ~${:.2}/mo even with zero queries.",
                min_acu,
                round_cents(*min_acu * 87.60)
            ),
            Self::NonProdMultiAz { .. } => {
                "RDS Multi-AZ provisions a synchronous standby replica in a second AZ, doubling (2x) both hourly DB instance and gp2/gp3/io1 storage charges."
                    .to_string()
            }
            Self::Gp2Storage { .. } => {
                "RDS General Purpose gp3 storage costs $0.08/GB-month Single-AZ ($0.16/GB-mo Multi-AZ) vs $0.115/GB-month ($0.23/GB-mo Multi-AZ) on legacy gp2 (~30.4% savings) with 3,000 free baseline IOPS."
                    .to_string()
            }
            Self::NonProdPerformanceInsightsRetention { .. } => {
                "AWS RDS Performance Insights includes 7 days of retention at $0.00/mo; retention windows > 7 days (31-731 days) incur monthly per-vCPU charges."
                    .to_string()
            }
            Self::NonProdExcessiveBackupRetention { .. } => {
                "RDS automated backup storage exceeding 100% of provisioned database size bills at $0.095/GB-month; long 14-35 day windows in write-heavy dev/staging DBs accumulate snapshot delta charges."
                    .to_string()
            }
            Self::GravitonInstanceUpgrade {
                current_class,
                target_class,
                rate_cut_pct,
                ..
            } => format!(
                "Managed RDS Graviton instances ('{}') cost ~{:.1}% less per hour in us-east-1 than x86 '{}' instances with no SQL/driver changes required.",
                target_class, rate_cut_pct, current_class
            ),
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::NonProdAuroraMinCapacity { .. } => vec![
                "Requires Aurora PostgreSQL (13.15+, 14.12+, 15.7+, 16.3+) or Aurora MySQL (3.08.0+) supporting Serverless v2 auto-pause.".to_string(),
                "First connection after auto-pause experiences a ~15-second resume latency; ensure dev DB client timeouts exceed 15s.".to_string(),
            ],
            Self::NonProdMultiAz { .. } => vec![
                "Single-AZ RDS instances have brief (~1-3 min) downtime during maintenance windows or AZ hardware replacement, acceptable for non-prod.".to_string(),
            ],
            Self::Gp2Storage { .. } => vec![
                "For RDS gp2 volumes > 1,000 GB (which earned > 3,000 baseline IOPS at 3 IOPS/GB) or < 400 GB on MariaDB/MySQL where gp3 starts at 3,000 IOPS above threshold, verify custom Iops requirements.".to_string(),
            ],
            Self::NonProdPerformanceInsightsRetention { .. } => vec![
                "Keep longer retention in prod via !If [IsProd, 31, 7] or props.isProd.".to_string(),
            ],
            Self::NonProdExcessiveBackupRetention { .. } => vec![
                "Gate longer 14-35 day compliance backup retention to prod via !If [IsProd, 30, 7] or props.isProd.".to_string(),
            ],
            Self::GravitonInstanceUpgrade { .. } => vec![
                "Verify configured RDS engine version supports Graviton3 (db.m7g/r7g require PostgreSQL >= 13.10/14.7/15.2/16.1, MySQL >= 8.0.32, MariaDB >= 10.6.12, or Aurora PostgreSQL >= 14.9/15.4 / Aurora MySQL >= 3.04; db.t4g supports PostgreSQL >= 12.5, MySQL >= 8.0.23).".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdAuroraMinCapacity { min_acu } => Remediation {
                summary: "Set ServerlessV2ScalingConfiguration.MinCapacity to 0 in non-prod.".to_string(),
                before_yaml: format!(
                    "ServerlessV2ScalingConfiguration:\n  MinCapacity: {}\n  MaxCapacity: 4",
                    min_acu
                ),
                after_yaml: "ServerlessV2ScalingConfiguration:\n  MinCapacity: 0\n  MaxCapacity: 4\n  SecondsUntilAutoPause: 300".to_string(),
                cdk_hint: "serverlessV2MinCapacity: isProd ? 0.5 : 0".to_string(),
            },
            Self::NonProdMultiAz { .. } => Remediation {
                summary: "Set MultiAZ: false in non-prod environments.".to_string(),
                before_yaml: "Properties:\n  MultiAZ: true".to_string(),
                after_yaml: "Properties:\n  MultiAZ: !If [IsProd, true, false]".to_string(),
                cdk_hint: "new rds.DatabaseInstance(this, 'Db', { ..., multiAz: isProd })".to_string(),
            },
            Self::Gp2Storage { .. } => Remediation {
                summary: "Change RDS StorageType from gp2 to gp3.".to_string(),
                before_yaml: "Properties:\n  StorageType: gp2\n  AllocatedStorage: 100".to_string(),
                after_yaml: "Properties:\n  StorageType: gp3\n  AllocatedStorage: 100".to_string(),
                cdk_hint: "new rds.DatabaseInstance(this, 'Db', { ..., storageType: rds.StorageType.GP3 })".to_string(),
            },
            Self::NonProdPerformanceInsightsRetention { retention_days } => Remediation {
                summary: "Set PerformanceInsightsRetentionPeriod to 7 (free tier) in non-prod.".to_string(),
                before_yaml: format!(
                    "Properties:\n  EnablePerformanceInsights: true\n  PerformanceInsightsRetentionPeriod: {}",
                    retention_days
                ),
                after_yaml: format!(
                    "Properties:\n  EnablePerformanceInsights: true\n  PerformanceInsightsRetentionPeriod: !If [IsProd, {}, 7]",
                    retention_days
                ),
                cdk_hint: "performanceInsightRetention: isProd ? rds.PerformanceInsightRetention.MONTHS_1 : rds.PerformanceInsightRetention.DEFAULT".to_string(),
            },
            Self::NonProdExcessiveBackupRetention { retention_days } => Remediation {
                summary: "Reduce BackupRetentionPeriod to 7 days (or 1 day) in non-prod.".to_string(),
                before_yaml: format!("Properties:\n  BackupRetentionPeriod: {}", retention_days),
                after_yaml: format!(
                    "Properties:\n  BackupRetentionPeriod: !If [IsProd, {}, 7]",
                    retention_days
                ),
                cdk_hint: "backupRetention: cdk.Duration.days(isProd ? 30 : 7)".to_string(),
            },
            Self::GravitonInstanceUpgrade {
                current_class,
                target_class,
                ..
            } => Remediation {
                summary: format!(
                    "Migrate DBInstanceClass from '{}' to AWS Graviton '{}'.",
                    current_class, target_class
                ),
                before_yaml: format!("Properties:\n  DBInstanceClass: {}", current_class),
                after_yaml: format!("Properties:\n  DBInstanceClass: {}", target_class),
                cdk_hint: format!(
                    "instanceType: ec2.InstanceType.of(ec2.InstanceClass.{}, ec2.InstanceSize.{})",
                    target_class
                        .strip_prefix("db.")
                        .and_then(|s| s.split('.').next())
                        .unwrap_or("M7G")
                        .to_ascii_uppercase(),
                    cdk_instance_size_token(target_class.rsplit('.').next().unwrap_or("large"))
                ),
            },
        }
    }
}

fn cdk_instance_size_token(size: &str) -> String {
    if let Some(num) = size.strip_suffix("xlarge") {
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return format!("XLARGE{}", num);
        }
    }
    size.to_ascii_uppercase()
}

#[derive(Debug, Clone, PartialEq)]
pub enum DynamoDbViolation {
    NonProdProvisioned { rcu: u64, wcu: u64 },
    ProdProvisionedWithoutAutoScaling { rcu: u64, wcu: u64 },
    GsiProjectionAll { index_name: Option<String> },
    NonProdPitrEnabled,
}

impl DynamoDbViolation {
    fn provisioned_monthly_cost(rcu: u64, wcu: u64) -> f64 {
        // us-east-1: WCU = $0.00065/hr * 730 = $0.4745/mo; RCU = $0.00013/hr * 730 = $0.0949/mo
        (wcu as f64) * 0.4745 + (rcu as f64) * 0.0949
    }
}

impl Violation for DynamoDbViolation {
    fn code(&self) -> String {
        match self {
            Self::NonProdProvisioned { .. } | Self::ProdProvisionedWithoutAutoScaling { .. } => {
                "DDB-001".to_string()
            }
            Self::GsiProjectionAll { .. } => "DDB-002".to_string(),
            Self::NonProdPitrEnabled => "DDB-003".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdProvisioned { .. } => "Non-Prod DynamoDB Provisioned Capacity",
            Self::ProdProvisionedWithoutAutoScaling { .. } => {
                "Static Provisioned DynamoDB Without Auto Scaling"
            }
            Self::GsiProjectionAll { .. } => "DynamoDB GSI ProjectionType ALL",
            Self::NonProdPitrEnabled => "Non-Prod DynamoDB Point-in-Time Recovery (PITR)",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdProvisioned { rcu, wcu } => {
                let monthly = round_cents(Self::provisioned_monthly_cost(*rcu, *wcu));
                format!(
                    "Non-prod DynamoDB table uses PROVISIONED billing ({} RCU / {} WCU = ~${:.2}/mo fixed). Switching to PAY_PER_REQUEST scales idle cost to $0.00/mo.",
                    rcu, wcu, monthly
                )
            }
            Self::ProdProvisionedWithoutAutoScaling { rcu, wcu } => {
                let monthly = round_cents(Self::provisioned_monthly_cost(*rcu, *wcu));
                format!(
                    "DynamoDB table uses static PROVISIONED capacity ({} RCU / {} WCU = ~${:.2}/mo) without Application Auto Scaling or PAY_PER_REQUEST.",
                    rcu, wcu, monthly
                )
            }
            Self::GsiProjectionAll { index_name } => {
                let label = index_name.as_deref().unwrap_or("unnamed");
                format!(
                    "Global Secondary Index '{}' uses ProjectionType: ALL, duplicating 100% of item attributes across storage ($0.25/GB-mo) and every GSI write.",
                    label
                )
            }
            Self::NonProdPitrEnabled => {
                "DynamoDB table enables PointInTimeRecoveryEnabled: true in non-prod, adding $0.20/GB-month in continuous backup charges."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdProvisioned { .. }
            | Self::ProdProvisionedWithoutAutoScaling { .. }
            | Self::NonProdPitrEnabled => ConfidenceTier::DropIn,
            Self::GsiProjectionAll { .. } => ConfidenceTier::Advisory,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::NonProdProvisioned { rcu, wcu } => {
                Some(round_cents(Self::provisioned_monthly_cost(*rcu, *wcu)))
            }
            Self::ProdProvisionedWithoutAutoScaling { rcu, wcu } => Some(round_cents(
                Self::provisioned_monthly_cost(*rcu, *wcu) * 0.5,
            )),
            Self::GsiProjectionAll { .. } | Self::NonProdPitrEnabled => None,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::NonProdProvisioned { .. } => Some(100.0),
            Self::ProdProvisionedWithoutAutoScaling { .. } => Some(50.0),
            Self::GsiProjectionAll { .. } => Some(50.0),
            Self::NonProdPitrEnabled => Some(44.4),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdProvisioned { .. } => {
                Some("idle hourly RCU/WCU -> $0.00/mo on-demand".to_string())
            }
            Self::ProdProvisionedWithoutAutoScaling { .. } => {
                Some("50% off-peak provisioned RCU/WCU".to_string())
            }
            Self::GsiProjectionAll { .. } => {
                Some("up to 50%+ off GSI storage & write amplification".to_string())
            }
            Self::NonProdPitrEnabled => {
                Some("$0.45 -> $0.25/GB-mo ($0.20/GB-mo PITR removed)".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::GsiProjectionAll { .. } => Some(UsageTierEstimates::new(1.50, 12.00, 60.00)),
            Self::NonProdPitrEnabled => Some(UsageTierEstimates::new(1.00, 10.00, 50.00)),
            _ => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdProvisioned { .. } => {
                "Provisioned DynamoDB bills $0.00065/WCU-hr ($0.4745/mo) and $0.00013/RCU-hr ($0.0949/mo) 24/7. PAY_PER_REQUEST charges $0.00/mo when idle (and AWS reduced On-Demand rates by 50% in Nov 2024)."
                    .to_string()
            }
            Self::ProdProvisionedWithoutAutoScaling { .. } => {
                "Unscaled Provisioned capacity must be sized for peak traffic 24/7, wasting ~40-60% of hourly RCU/WCU spend during off-peak hours."
                    .to_string()
            }
            Self::GsiProjectionAll { .. } => {
                "ProjectionType: ALL copies the entire base item into the GSI, doubling $0.25/GB-mo storage and consuming extra GSI WCUs whenever any unindexed attribute changes."
                    .to_string()
            }
            Self::NonProdPitrEnabled => {
                "Point-in-Time Recovery costs $0.20/GB-month on top of $0.25/GB-month table storage (+80% storage surcharge)."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::GsiProjectionAll { .. } => vec![
                "Check all Query/Scan calls targeting this GSI in application code to verify which attributes are read from the index response.".to_string(),
                "Note: Modifying an existing GSI's ProjectionType requires recreating the GSI.".to_string(),
            ],
            Self::NonProdPitrEnabled => vec![
                "Ensure non-prod test data can be re-seeded from fixtures or snapshots without needing 35-day continuous PITR.".to_string(),
            ],
            _ => Vec::new(),
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdProvisioned { .. } => Remediation {
                summary: "Switch BillingMode to PAY_PER_REQUEST and remove ProvisionedThroughput.".to_string(),
                before_yaml: "Properties:\n  BillingMode: PROVISIONED\n  ProvisionedThroughput:\n    ReadCapacityUnits: 5\n    WriteCapacityUnits: 5".to_string(),
                after_yaml: "Properties:\n  BillingMode: PAY_PER_REQUEST".to_string(),
                cdk_hint: "new dynamodb.Table(this, 'Table', { ..., billingMode: dynamodb.BillingMode.PAY_PER_REQUEST })".to_string(),
            },
            Self::ProdProvisionedWithoutAutoScaling { .. } => Remediation {
                summary: "Use BillingMode: PAY_PER_REQUEST or attach Application Auto Scaling targets for ReadCapacityUnits and WriteCapacityUnits.".to_string(),
                before_yaml: "Properties:\n  BillingMode: PROVISIONED\n  ProvisionedThroughput:\n    ReadCapacityUnits: 50\n    WriteCapacityUnits: 50".to_string(),
                after_yaml: "Properties:\n  BillingMode: PAY_PER_REQUEST".to_string(),
                cdk_hint: "table.autoScaleWriteCapacity({ minCapacity: 5, maxCapacity: 100 }).scaleOnUtilization({ targetUtilizationPercent: 70 });".to_string(),
            },
            Self::GsiProjectionAll { index_name } => {
                let idx = index_name.as_deref().unwrap_or("MyGsi");
                Remediation {
                    summary: "Use ProjectionType: KEYS_ONLY or INCLUDE with only the queried attributes.".to_string(),
                    before_yaml: format!(
                        "GlobalSecondaryIndexes:\n  - IndexName: {}\n    Projection:\n      ProjectionType: ALL",
                        idx
                    ),
                    after_yaml: format!(
                        "GlobalSecondaryIndexes:\n  - IndexName: {}\n    Projection:\n      ProjectionType: KEYS_ONLY",
                        idx
                    ),
                    cdk_hint: "table.addGlobalSecondaryIndex({ indexName: '...', partitionKey: ..., projectionType: dynamodb.ProjectionType.KEYS_ONLY })".to_string(),
                }
            }
            Self::NonProdPitrEnabled => Remediation {
                summary: "Disable PointInTimeRecoveryEnabled in non-prod environments.".to_string(),
                before_yaml: "PointInTimeRecoverySpecification:\n  PointInTimeRecoveryEnabled: true".to_string(),
                after_yaml: "PointInTimeRecoverySpecification:\n  PointInTimeRecoveryEnabled: !If [IsProd, true, false]".to_string(),
                cdk_hint: "pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: isProd }".to_string(),
            },
        }
    }
}

// ============================================================================
// API Gateway Rules (APIGW-001, APIGW-002)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum ApiGatewayViolation {
    RestApiToHttpApi,
    NonProdCacheCluster {
        cache_size_gb: String,
        monthly_usd: f64,
    },
}

impl Violation for ApiGatewayViolation {
    fn code(&self) -> String {
        match self {
            Self::RestApiToHttpApi => "APIGW-001".to_string(),
            Self::NonProdCacheCluster { .. } => "APIGW-002".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::RestApiToHttpApi => "API Gateway REST API -> HTTP API (v2)",
            Self::NonProdCacheCluster { .. } => "Non-Prod API Gateway Cache Cluster Enabled",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::RestApiToHttpApi => {
                "API Gateway REST API v1 uses no detected REST-only features (WAF, Usage Plans/API Keys, Request Validators, Private Endpoints, Caching). \
                Migrating to HTTP API (AWS::ApiGatewayV2::Api / AWS::Serverless::HttpApi) cuts request charges by ~71% ($3.50/M -> $1.00/M)."
                    .to_string()
            }
            Self::NonProdCacheCluster {
                cache_size_gb,
                monthly_usd,
            } => format!(
                "API Gateway stage enables a {} GB cache cluster in non-prod, costing ~${:.2}/mo fixed hourly even at zero requests.",
                cache_size_gb, monthly_usd
            ),
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::RestApiToHttpApi => ConfidenceTier::Advisory,
            Self::NonProdCacheCluster { .. } => ConfidenceTier::DropIn,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::RestApiToHttpApi => None,
            Self::NonProdCacheCluster { monthly_usd, .. } => Some(*monthly_usd),
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::RestApiToHttpApi => Some(71.4),
            Self::NonProdCacheCluster { .. } => Some(100.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::RestApiToHttpApi => Some("$3.50/M -> $1.00/M requests".to_string()),
            Self::NonProdCacheCluster { cache_size_gb, .. } => {
                Some(format!("{} GB cache cluster eliminated", cache_size_gb))
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::RestApiToHttpApi => Some(UsageTierEstimates::new(2.50, 25.00, 250.00)),
            Self::NonProdCacheCluster { .. } => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::RestApiToHttpApi => {
                "API Gateway REST APIs charge $3.50 per million requests (first 333M) vs $1.00 per million requests on HTTP APIs v2 (~71.4% reduction) with lower latency."
                    .to_string()
            }
            Self::NonProdCacheCluster {
                cache_size_gb,
                monthly_usd,
            } => format!(
                "API Gateway cache clusters bill continuously per hour ($0.020/hr = $14.60/mo for 0.5 GB up to $3.80/hr = $2,774/mo for 237 GB). Size {} GB bills ~${:.2}/mo.",
                cache_size_gb, monthly_usd
            ),
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::RestApiToHttpApi => vec![
                "Confirm no external stack attaches WAFv2 WebACLs, Usage Plans, API Keys, Resource Policies, VTL velocity mapping templates, or X-Ray active tracing to this REST API.".to_string(),
                "Verify Lambda authorizers/handlers handle HTTP API payload format v2.0 (or set PayloadFormatVersion: '1.0' for backwards compatibility).".to_string(),
            ],
            Self::NonProdCacheCluster { .. } => vec![
                "Ensure cache invalidation/TTL integration tests do not strictly require dedicated API Gateway stage cache nodes in dev.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::RestApiToHttpApi => Remediation {
                summary: "Replace AWS::Serverless::Api / AWS::ApiGateway::RestApi with AWS::Serverless::HttpApi / AWS::ApiGatewayV2::Api.".to_string(),
                before_yaml: "MyApi:\n  Type: AWS::Serverless::Api\n  Properties:\n    StageName: prod".to_string(),
                after_yaml: "MyHttpApi:\n  Type: AWS::Serverless::HttpApi\n  Properties:\n    StageName: prod".to_string(),
                cdk_hint: "new apigwv2.HttpApi(this, 'HttpApi', { defaultIntegration: new HttpLambdaIntegration('Fn', handler) })".to_string(),
            },
            Self::NonProdCacheCluster { .. } => Remediation {
                summary: "Set CacheClusterEnabled: false in non-prod environments.".to_string(),
                before_yaml: "Properties:\n  CacheClusterEnabled: true\n  CacheClusterSize: \"0.5\"".to_string(),
                after_yaml: "Properties:\n  CacheClusterEnabled: !If [IsProd, true, false]".to_string(),
                cdk_hint: "deployOptions: { cachingEnabled: isProd }".to_string(),
            },
        }
    }
}

// ============================================================================
// Storage & Secrets Rules (S3-001, EBS-001, SEC-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum S3Violation {
    MissingLifecycleHygiene {
        missing_noncurrent_expiry: bool,
        missing_abort_mpu: bool,
    },
    KmsWithoutBucketKey {
        algorithm: String,
    },
}

impl Violation for S3Violation {
    fn code(&self) -> String {
        match self {
            Self::MissingLifecycleHygiene { .. } => "S3-001".to_string(),
            Self::KmsWithoutBucketKey { .. } => "S3-002".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::MissingLifecycleHygiene { .. } => "S3 Lifecycle & Multipart/Version Expiry",
            Self::KmsWithoutBucketKey { .. } => "S3 KMS Encryption Missing S3 Bucket Key",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::MissingLifecycleHygiene {
                missing_noncurrent_expiry,
                missing_abort_mpu,
            } => match (*missing_noncurrent_expiry, *missing_abort_mpu) {
                (true, true) => {
                    "Versioned S3 bucket has no enabled Lifecycle rule for NoncurrentVersionExpiration or AbortIncompleteMultipartUpload, retaining overwritten object versions and orphaned multipart chunks forever ($0.023/GB-mo)."
                        .to_string()
                }
                (true, false) => {
                    "Versioned S3 bucket has no enabled Lifecycle rule with NoncurrentVersionExpiration, retaining every overwritten/deleted object version forever ($0.023/GB-mo)."
                        .to_string()
                }
                (false, true) => {
                    "S3 bucket has no enabled Lifecycle rule with AbortIncompleteMultipartUpload, billing $0.023/GB-month indefinitely for orphaned incomplete multipart upload parts."
                        .to_string()
                }
                (false, false) => "S3 bucket is missing lifecycle cost-hygiene rules.".to_string(),
            },
            Self::KmsWithoutBucketKey { algorithm } => format!(
                "S3 bucket uses '{}' server-side encryption without BucketKeyEnabled: true, issuing a paid AWS KMS call ($0.03/10k) on every object PUT/GET. Enabling S3 Bucket Keys cuts KMS API costs by up to 99%.",
                algorithm
            ),
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::DropIn
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::MissingLifecycleHygiene {
                missing_noncurrent_expiry,
                ..
            } => {
                if *missing_noncurrent_expiry {
                    Some(50.0)
                } else {
                    Some(30.0)
                }
            }
            Self::KmsWithoutBucketKey { .. } => Some(99.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::MissingLifecycleHygiene { .. } => {
                Some("30-80% off accumulated $0.023/GB-mo S3 Standard bloat".to_string())
            }
            Self::KmsWithoutBucketKey { .. } => {
                Some("up to 99% off $0.03/10k S3-to-KMS request charges".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::MissingLifecycleHygiene { .. } => {
                Some(UsageTierEstimates::new(1.15, 11.50, 57.50))
            }
            Self::KmsWithoutBucketKey { .. } => Some(UsageTierEstimates::new(0.30, 3.00, 30.00)),
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::MissingLifecycleHygiene { .. } => {
                "S3 Standard charges $0.023/GB-month for every noncurrent version and every uncommitted multipart upload part (invisible in standard ListObjects calls)."
                    .to_string()
            }
            Self::KmsWithoutBucketKey { .. } => {
                "Without S3 Bucket Keys, every KMS-encrypted S3 PUT and GET invokes AWS KMS at $0.03 per 10,000 requests ($3.00 per 1M objects). S3 Bucket Keys generate a short-lived bucket-level data key inside S3, cutting KMS request volume by up to 99% at $0 extra charge."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::MissingLifecycleHygiene { .. } => vec![
                "Choose a NoncurrentVersionExpiration window (e.g., 30-90 days) aligned with your accidental-overwrite recovery SLA.".to_string(),
            ],
            Self::KmsWithoutBucketKey { .. } => vec![
                "Verify IAM policies and KMS KeyPolicies matching kms:EncryptionContext:aws:s3:arn accept the bucket ARN (arn:aws:s3:::bucket) rather than object-level ARNs (arn:aws:s3:::bucket/prefix/*).".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::MissingLifecycleHygiene { .. } => Remediation {
                summary: "Add an enabled S3 LifecycleConfiguration rule expiring noncurrent versions and aborting incomplete multipart uploads after 7 days.".to_string(),
                before_yaml: "MyBucket:\n  Type: AWS::S3::Bucket\n  Properties:\n    VersioningConfiguration:\n      Status: Enabled".to_string(),
                after_yaml: "MyBucket:\n  Type: AWS::S3::Bucket\n  Properties:\n    VersioningConfiguration:\n      Status: Enabled\n    LifecycleConfiguration:\n      Rules:\n        - Id: CostHygiene\n          Status: Enabled\n          AbortIncompleteMultipartUpload:\n            DaysAfterInitiation: 7\n          NoncurrentVersionExpiration:\n            NoncurrentDays: 30".to_string(),
                cdk_hint: "new s3.Bucket(this, 'Bucket', { lifecycleRules: [{ abortIncompleteMultipartUploadAfter: cdk.Duration.days(7), noncurrentVersionExpiration: cdk.Duration.days(30) }] })".to_string(),
            },
            Self::KmsWithoutBucketKey { algorithm } => Remediation {
                summary: "Set BucketKeyEnabled: true on the KMS ServerSideEncryptionRule.".to_string(),
                before_yaml: format!(
                    "BucketEncryption:\n  ServerSideEncryptionConfiguration:\n    - ServerSideEncryptionByDefault:\n        SSEAlgorithm: {}",
                    algorithm
                ),
                after_yaml: format!(
                    "BucketEncryption:\n  ServerSideEncryptionConfiguration:\n    - BucketKeyEnabled: true\n      ServerSideEncryptionByDefault:\n        SSEAlgorithm: {}",
                    algorithm
                ),
                cdk_hint: "new s3.Bucket(this, 'Bucket', { encryption: s3.BucketEncryption.KMS, bucketKeyEnabled: true })".to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum EbsViolation {
    Gp2Volume {
        size_gb: Option<u64>,
        is_template: bool,
    },
}

impl Violation for EbsViolation {
    fn code(&self) -> String {
        "EBS-001".to_string()
    }

    fn title(&self) -> &'static str {
        "Legacy gp2 -> gp3 EBS Storage"
    }

    fn message(&self) -> String {
        let Self::Gp2Volume {
            size_gb,
            is_template,
        } = self;
        match (size_gb, is_template) {
            (Some(gb), false) => format!(
                "EBS volume ({} GB) uses legacy gp2 storage ($0.10/GB-mo). Switching to gp3 ($0.08/GB-mo) saves 20% (~${:.2}/mo) with higher baseline 3,000 IOPS.",
                gb,
                round_cents((*gb as f64) * 0.02)
            ),
            (Some(gb), true) => format!(
                "Block device mapping ({} GB) uses legacy gp2 storage ($0.10/GB-mo). Switching to gp3 ($0.08/GB-mo) saves 20% (~${:.2}/mo per instance).",
                gb,
                round_cents((*gb as f64) * 0.02)
            ),
            (None, _) => {
                "EBS storage uses legacy gp2 ($0.10/GB-mo). Switching to gp3 ($0.08/GB-mo) is a 20% cheaper drop-in upgrade with 3,000 baseline IOPS."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::DropIn
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        let Self::Gp2Volume {
            size_gb,
            is_template,
        } = self;
        if !*is_template {
            size_gb.map(|gb| round_cents((gb as f64) * 0.02))
        } else {
            None
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        Some(20.0)
    }

    fn unit_rate_delta(&self) -> Option<String> {
        Some("$0.10 -> $0.08/GB-mo EBS storage".to_string())
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        let Self::Gp2Volume {
            size_gb,
            is_template,
        } = self;
        if *is_template {
            let per_inst = size_gb.map(|gb| (gb as f64) * 0.02).unwrap_or(1.00);
            Some(UsageTierEstimates::new(
                round_cents(per_inst),
                round_cents(per_inst * 4.0),
                round_cents(per_inst * 20.0),
            ))
        } else if size_gb.is_none() {
            Some(UsageTierEstimates::new(1.00, 4.00, 20.00))
        } else {
            None
        }
    }

    fn pricing_explanation(&self) -> String {
        "EBS gp3 costs $0.08/GB-month vs $0.10/GB-month for gp2 (20% reduction) while providing 3,000 IOPS and 125 MB/s throughput free (gp2 only provides 3 IOPS/GB)."
            .to_string()
    }

    fn safety_checks(&self) -> Vec<String> {
        vec![
            "For volumes > 1,000 GB on gp2 (which earned > 3,000 burst/baseline IOPS at 3 IOPS/GB), explicitly set Iops on gp3 if the workload needs > 3,000 IOPS.".to_string(),
        ]
    }

    fn remediation(&self) -> Remediation {
        Remediation {
            summary: "Change VolumeType from gp2 to gp3.".to_string(),
            before_yaml: "Ebs:\n  VolumeType: gp2\n  VolumeSize: 100".to_string(),
            after_yaml: "Ebs:\n  VolumeType: gp3\n  VolumeSize: 100".to_string(),
            cdk_hint: "ec2.BlockDeviceVolume.ebs(100, { volumeType: ec2.EbsDeviceVolumeType.GP3 })"
                .to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SecretsViolation {
    StaticSecretToSsm,
}

impl Violation for SecretsViolation {
    fn code(&self) -> String {
        "SEC-001".to_string()
    }

    fn title(&self) -> &'static str {
        "Non-Rotating Secret -> SSM Parameter Store"
    }

    fn message(&self) -> String {
        "AWS::SecretsManager::Secret has no rotation schedule, multi-region replication, or cross-account policy. \
        Storing static secrets (< 4 KB) in SSM Parameter Store Standard (SecureString) reduces fixed cost from $0.40/mo to $0.00/mo."
            .to_string()
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::Advisory
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        Some(0.40)
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        Some(100.0)
    }

    fn unit_rate_delta(&self) -> Option<String> {
        Some("$0.40/mo -> $0.00/mo (+ $0.05/10k API calls avoided)".to_string())
    }

    fn pricing_explanation(&self) -> String {
        "Secrets Manager charges $0.40 per secret per month plus $0.05 per 10,000 API calls. AWS Systems Manager Parameter Store Standard tier (including KMS SecureString) is $0.00/month and $0.00 for standard-throughput API calls."
            .to_string()
    }

    fn safety_checks(&self) -> Vec<String> {
        vec![
            "Verify secret payload size is <= 4 KB and SSM Parameter Store default throughput (40 TPS shared per region/account) is sufficient (cache values in Lambda memory on cold start).".to_string(),
            "Update application code/IAM from secretsmanager:GetSecretValue to ssm:GetParameter (WithDecryption: true) if fetched at runtime.".to_string(),
        ]
    }

    fn remediation(&self) -> Remediation {
        Remediation {
            summary: "Use SSM Parameter Store Standard (SecureString via CLI/SDK or StringParameter) for static configuration secrets.".to_string(),
            before_yaml: "ApiKeySecret:\n  Type: AWS::SecretsManager::Secret\n  Properties:\n    Name: /app/api-key".to_string(),
            after_yaml: "ApiKeyParam:\n  Type: AWS::SSM::Parameter\n  Properties:\n    Name: /app/api-key\n    Type: String # (or manage KMS SecureString out-of-band / via custom resource)".to_string(),
            cdk_hint: "ssm.StringParameter.fromSecureStringParameterAttributes(this, 'ApiKey', { parameterName: '/app/api-key' })".to_string(),
        }
    }
}

// ============================================================================
// Container, Cache/Search & Load Balancer Rules (ECS-001, ECS-002, CACHE-001, ELB-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum EcsViolation {
    FargateArm64Architecture {
        vcpu: Option<f64>,
        memory_gb: Option<f64>,
    },
    NonProdFargateSpot {
        desired_count: u64,
        fixed_savings: Option<f64>,
    },
}

impl EcsViolation {
    fn per_task_arm64_monthly_delta(&self) -> Option<f64> {
        if let Self::FargateArm64Architecture {
            vcpu: Some(cpu),
            memory_gb: Some(gb),
        } = self
        {
            // us-east-1 Linux Fargate:
            // X86_64: $0.04048/vCPU-hr + $0.004445/GB-hr
            // ARM64:  $0.03238/vCPU-hr + $0.003560/GB-hr
            let hourly_delta = (*cpu * (0.04048 - 0.03238)) + (*gb * (0.004445 - 0.00356));
            Some(round_cents(hourly_delta * 730.0))
        } else {
            None
        }
    }
}

impl Violation for EcsViolation {
    fn code(&self) -> String {
        match self {
            Self::FargateArm64Architecture { .. } => "ECS-001".to_string(),
            Self::NonProdFargateSpot { .. } => "ECS-002".to_string(),
        }
    }

    fn title(&self) -> &'static str {
        match self {
            Self::FargateArm64Architecture { .. } => {
                "ECS Fargate Graviton2 (ARM64) Task Architecture"
            }
            Self::NonProdFargateSpot { .. } => "Non-Prod ECS Fargate Spot Capacity Provider",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::FargateArm64Architecture { vcpu, memory_gb } => {
                if let (Some(cpu), Some(gb), Some(per_task_usd)) =
                    (vcpu, memory_gb, self.per_task_arm64_monthly_delta())
                {
                    format!(
                        "ECS Fargate TaskDefinition ({} vCPU / {} GB) targets X86_64. Setting RuntimePlatform.CpuArchitecture to ARM64 (AWS Graviton2) cuts Fargate vCPU and memory rates by ~20% (~${:.2}/mo saved per 24/7 task).",
                        cpu, gb, per_task_usd
                    )
                } else {
                    "ECS Fargate TaskDefinition targets X86_64 (or omits RuntimePlatform.CpuArchitecture). Switching to ARM64 (AWS Graviton2) cuts Fargate vCPU and memory rates by ~20%."
                        .to_string()
                }
            }
            Self::NonProdFargateSpot {
                desired_count,
                fixed_savings,
            } => match fixed_savings {
                Some(usd) => format!(
                    "Non-prod ECS Fargate service (DesiredCount: {}) uses On-Demand FARGATE compute instead of FARGATE_SPOT, missing up to ~70% off (~${:.2}/mo saved).",
                    desired_count, usd
                ),
                None => format!(
                    "Non-prod ECS Fargate service (DesiredCount: {}) uses On-Demand FARGATE compute instead of FARGATE_SPOT capacity provider (up to ~70% off container compute).",
                    desired_count
                ),
            },
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::Advisory
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::FargateArm64Architecture { .. } => None,
            Self::NonProdFargateSpot { fixed_savings, .. } => *fixed_savings,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::FargateArm64Architecture { .. } => Some(20.0),
            Self::NonProdFargateSpot { .. } => Some(70.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::FargateArm64Architecture { .. } => {
                Some("$0.04048 -> $0.03238/vCPU-hr & $0.004445 -> $0.00356/GB-hr".to_string())
            }
            Self::NonProdFargateSpot { .. } => {
                Some("On-Demand FARGATE -> FARGATE_SPOT (~70% off)".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::FargateArm64Architecture { .. } => {
                let per_task = self.per_task_arm64_monthly_delta().unwrap_or(7.20);
                Some(UsageTierEstimates::new(
                    round_cents(per_task),
                    round_cents(per_task * 2.0),
                    round_cents(per_task * 8.0),
                ))
            }
            Self::NonProdFargateSpot {
                fixed_savings: None,
                desired_count,
            } => {
                let count = (*desired_count).max(1) as f64;
                // Reference 0.5 vCPU / 1 GB ($18.02/mo * 70% = $12.61/mo) across Low/Med/High task sizes
                Some(UsageTierEstimates::new(
                    round_cents(6.31 * count),
                    round_cents(12.61 * count),
                    round_cents(50.45 * count),
                ))
            }
            Self::NonProdFargateSpot {
                fixed_savings: Some(_),
                ..
            } => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::FargateArm64Architecture { .. } => {
                "AWS Fargate Linux ARM64 (Graviton2) bills $0.03238/vCPU-hr and $0.00356/GB-hr in us-east-1 vs $0.04048/vCPU-hr and $0.004445/GB-hr on X86_64 (~20% lower)."
                    .to_string()
            }
            Self::NonProdFargateSpot { .. } => {
                "AWS Fargate Spot runs interruptible spare ECS capacity at up to ~70% off On-Demand Fargate vCPU-hr and GB-hr rates, ideal for dev, QA, and staging services."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::FargateArm64Architecture { .. } => vec![
                "Verify Dockerfile base images and compiled binaries build for linux/arm64 (or multi-arch manifest via docker buildx) without x86-only native dependencies.".to_string(),
                "Confirm sidecar container images (e.g., Datadog, Fluent Bit, OpenTelemetry) publish arm64 tags.".to_string(),
            ],
            Self::NonProdFargateSpot { .. } => vec![
                "Ensure application containers trap SIGTERM for graceful connection draining within StopTimeout (30-120s) upon 2-minute Fargate Spot interruption notices.".to_string(),
                "If uninterrupted baseline availability is needed in shared staging, mix base: 1 on FARGATE with weight: 4 on FARGATE_SPOT.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::FargateArm64Architecture { .. } => Remediation {
                summary: "Set RuntimePlatform.CpuArchitecture to ARM64 (OperatingSystemFamily: LINUX).".to_string(),
                before_yaml: "Properties:\n  RequiresCompatibilities: [FARGATE]\n  Cpu: \"512\"\n  Memory: \"1024\"".to_string(),
                after_yaml: "Properties:\n  RequiresCompatibilities: [FARGATE]\n  Cpu: \"512\"\n  Memory: \"1024\"\n  RuntimePlatform:\n    CpuArchitecture: ARM64\n    OperatingSystemFamily: LINUX".to_string(),
                cdk_hint: "new ecs.FargateTaskDefinition(this, 'TaskDef', { ..., runtimePlatform: { cpuArchitecture: ecs.CpuArchitecture.ARM64, operatingSystemFamily: ecs.OperatingSystemFamily.LINUX } })".to_string(),
            },
            Self::NonProdFargateSpot { .. } => Remediation {
                summary: "Replace LaunchType: FARGATE with a CapacityProviderStrategy using FARGATE_SPOT in non-prod.".to_string(),
                before_yaml: "Properties:\n  LaunchType: FARGATE\n  DesiredCount: 2".to_string(),
                after_yaml: "Properties:\n  CapacityProviderStrategy:\n    - CapacityProvider: FARGATE_SPOT\n      Weight: 1\n  DesiredCount: 2".to_string(),
                cdk_hint: "new ecs.FargateService(this, 'Svc', { ..., capacityProviderStrategies: [{ capacityProvider: isProd ? 'FARGATE' : 'FARGATE_SPOT', weight: 1 }] })".to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CacheSearchViolation {
    NonProdElastiCacheMultiNode {
        total_nodes: u64,
        redundant_nodes: u64,
        node_type: Option<String>,
        fixed_savings: Option<f64>,
    },
    NonProdOpenSearchMultiNode {
        data_nodes: u64,
        master_nodes: u64,
        instance_type: Option<String>,
        fixed_savings: Option<f64>,
    },
    LegacyX86NodeFamily {
        service_label: &'static str,
        current_type: String,
        target_type: String,
        rate_cut_pct: f64,
        fixed_savings: Option<f64>,
    },
}

impl Violation for CacheSearchViolation {
    fn code(&self) -> String {
        "CACHE-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdElastiCacheMultiNode { .. } => {
                "Non-Prod ElastiCache Multi-AZ / Multi-Replica Topology"
            }
            Self::NonProdOpenSearchMultiNode { .. } => {
                "Non-Prod OpenSearch Multi-Node / Dedicated Master Topology"
            }
            Self::LegacyX86NodeFamily { .. } => "Cache / OpenSearch Graviton Node Family Upgrade",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdElastiCacheMultiNode {
                total_nodes,
                redundant_nodes,
                node_type,
                fixed_savings,
            } => {
                let type_label = node_type.as_deref().unwrap_or("cache nodes");
                match fixed_savings {
                    Some(usd) => format!(
                        "Non-prod ElastiCache cluster provisions {} nodes ({}) with Multi-AZ/replicas. Collapsing to 1 single-AZ node eliminates {} node(s) (~${:.2}/mo saved).",
                        total_nodes, type_label, redundant_nodes, usd
                    ),
                    None => format!(
                        "Non-prod ElastiCache cluster provisions {} nodes ({}) with Multi-AZ/replicas. Collapsing to 1 single-AZ node eliminates {} node(s) ({:.0}% off).",
                        total_nodes,
                        type_label,
                        redundant_nodes,
                        ((*redundant_nodes as f64) / (*total_nodes as f64).max(1.0)) * 100.0
                    ),
                }
            }
            Self::NonProdOpenSearchMultiNode {
                data_nodes,
                master_nodes,
                instance_type,
                fixed_savings,
            } => {
                let type_label = instance_type.as_deref().unwrap_or("search nodes");
                match fixed_savings {
                    Some(usd) => format!(
                        "Non-prod OpenSearch domain provisions {} data node(s) and {} dedicated master node(s) ({}). Right-sizing to a 1-node single-AZ dev domain saves ~${:.2}/mo.",
                        data_nodes, master_nodes, type_label, usd
                    ),
                    None => format!(
                        "Non-prod OpenSearch domain provisions {} data node(s) and {} dedicated master node(s) ({}). Right-sizing to a 1-node single-AZ dev domain cuts cluster cost by 50%+.",
                        data_nodes, master_nodes, type_label
                    ),
                }
            }
            Self::LegacyX86NodeFamily {
                service_label,
                current_type,
                target_type,
                rate_cut_pct,
                fixed_savings,
            } => match fixed_savings {
                Some(usd) => format!(
                    "{} uses legacy x86 node type '{}'. Migrating to Graviton '{}' cuts hourly node rates by ~{:.1}% (~${:.2}/mo saved).",
                    service_label, current_type, target_type, rate_cut_pct, usd
                ),
                None => format!(
                    "{} uses legacy x86 node type '{}'. Migrating to Graviton '{}' cuts hourly node rates by ~{:.1}% with higher price-performance.",
                    service_label, current_type, target_type, rate_cut_pct
                ),
            },
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdElastiCacheMultiNode { .. } | Self::NonProdOpenSearchMultiNode { .. } => {
                ConfidenceTier::DropIn
            }
            Self::LegacyX86NodeFamily { .. } => ConfidenceTier::Advisory,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::NonProdElastiCacheMultiNode { fixed_savings, .. }
            | Self::NonProdOpenSearchMultiNode { fixed_savings, .. }
            | Self::LegacyX86NodeFamily { fixed_savings, .. } => *fixed_savings,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::NonProdElastiCacheMultiNode {
                total_nodes,
                redundant_nodes,
                ..
            } => Some(round_cents(
                ((*redundant_nodes as f64) / (*total_nodes as f64).max(1.0)) * 100.0,
            )),
            Self::NonProdOpenSearchMultiNode {
                data_nodes,
                master_nodes,
                ..
            } => {
                let total = (*data_nodes + *master_nodes).max(2) as f64;
                Some(round_cents(((total - 1.0) / total) * 100.0))
            }
            Self::LegacyX86NodeFamily { rate_cut_pct, .. } => Some(*rate_cut_pct),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdElastiCacheMultiNode { total_nodes, .. } => {
                Some(format!("{} -> 1 cache node in non-prod", total_nodes))
            }
            Self::NonProdOpenSearchMultiNode {
                data_nodes,
                master_nodes,
                ..
            } => Some(format!(
                "{} data + {} master -> 1 dev search node",
                data_nodes, master_nodes
            )),
            Self::LegacyX86NodeFamily {
                current_type,
                target_type,
                ..
            } => Some(format!("{} -> {}", current_type, target_type)),
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::NonProdElastiCacheMultiNode {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(12.00, 50.00, 180.00)),
            Self::NonProdOpenSearchMultiNode {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(26.00, 100.00, 350.00)),
            Self::LegacyX86NodeFamily {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(5.00, 20.00, 80.00)),
            _ => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdElastiCacheMultiNode { .. } => {
                "ElastiCache bills each primary and replica node per hour 24/7 (730 hrs/mo). Running a single primary node without Multi-AZ failover replicas cuts non-prod cluster spend by 50-67%+."
                    .to_string()
            }
            Self::NonProdOpenSearchMultiNode { .. } => {
                "OpenSearch bills full 24/7 hourly instance charges for every data node and every dedicated master node (typically 3x masters). A single-node domain without dedicated masters eliminates 50-80%+ of non-prod spend."
                    .to_string()
            }
            Self::LegacyX86NodeFamily {
                service_label,
                current_type,
                target_type,
                rate_cut_pct,
                ..
            } => format!(
                "AWS Graviton {} instances ('{}') are priced ~{:.1}% lower per hour in us-east-1 than legacy x86 '{}' instances.",
                service_label, target_type, rate_cut_pct, current_type
            ),
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::NonProdElastiCacheMultiNode { .. } => vec![
                "Single-node non-prod caches flush ephemeral in-memory keys during maintenance or node replacement; keep Multi-AZ enabled for production via IsProd.".to_string(),
            ],
            Self::NonProdOpenSearchMultiNode { .. } => vec![
                "Ensure dev/staging index templates set number_of_replicas: 0 so single-node OpenSearch domains stay in green cluster health.".to_string(),
            ],
            Self::LegacyX86NodeFamily { .. } => vec![
                "Verify the configured Redis/Valkey/Memcached or OpenSearch engine version supports Graviton node families (Redis >= 5.0.6, Memcached >= 1.5.16, OpenSearch >= 1.0 / Elasticsearch >= 7.9).".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdElastiCacheMultiNode { .. } => Remediation {
                summary: "Disable AutomaticFailoverEnabled / MultiAZEnabled and use 1 cache node (0 replicas) in non-prod.".to_string(),
                before_yaml: "Properties:\n  AutomaticFailoverEnabled: true\n  MultiAZEnabled: true\n  NumCacheClusters: 2".to_string(),
                after_yaml: "Properties:\n  AutomaticFailoverEnabled: !If [IsProd, true, false]\n  MultiAZEnabled: !If [IsProd, true, false]\n  NumCacheClusters: !If [IsProd, 2, 1]".to_string(),
                cdk_hint: "new elasticache.CfnReplicationGroup(this, 'Cache', { ..., automaticFailoverEnabled: isProd, multiAzEnabled: isProd, numCacheClusters: isProd ? 2 : 1 })".to_string(),
            },
            Self::NonProdOpenSearchMultiNode { .. } => Remediation {
                summary: "Use InstanceCount: 1 with ZoneAwarenessEnabled: false and DedicatedMasterEnabled: false in non-prod.".to_string(),
                before_yaml: "ClusterConfig:\n  InstanceCount: 3\n  ZoneAwarenessEnabled: true\n  DedicatedMasterEnabled: true\n  DedicatedMasterCount: 3".to_string(),
                after_yaml: "ClusterConfig:\n  InstanceCount: !If [IsProd, 3, 1]\n  ZoneAwarenessEnabled: !If [IsProd, true, false]\n  DedicatedMasterEnabled: !If [IsProd, true, false]".to_string(),
                cdk_hint: "new opensearch.Domain(this, 'Search', { ..., capacity: { dataNodes: isProd ? 3 : 1, masterNodes: isProd ? 3 : 0 }, zoneAwareness: { enabled: isProd } })".to_string(),
            },
            Self::LegacyX86NodeFamily {
                current_type,
                target_type,
                ..
            } => Remediation {
                summary: format!("Upgrade node type from '{}' to Graviton '{}'.", current_type, target_type),
                before_yaml: format!("Properties:\n  NodeType: {}", current_type),
                after_yaml: format!("Properties:\n  NodeType: {}", target_type),
                cdk_hint: format!("cacheNodeType / dataNodeInstanceType: '{}'", target_type),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ElbViolation {
    ClassicLoadBalancer { is_non_prod: bool },
    RedundantNonProdAlb { lambda_only_targets: bool },
}

impl Violation for ElbViolation {
    fn code(&self) -> String {
        "ELB-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::ClassicLoadBalancer { .. } => {
                "Legacy Classic Load Balancer -> Shared ALB / HTTP API"
            }
            Self::RedundantNonProdAlb {
                lambda_only_targets: true,
            } => "Non-Prod ALB Fronting Lambda Targets",
            Self::RedundantNonProdAlb {
                lambda_only_targets: false,
            } => "Redundant Per-Service Non-Prod Application Load Balancer",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::ClassicLoadBalancer { is_non_prod: true } => {
                "Legacy Classic Load Balancer (AWS::ElasticLoadBalancing::LoadBalancer) in non-prod incurs an $18.25/mo ($0.025/hr) fixed floor and lacks host/path routing. Consolidate into a shared ALB or HTTP API."
                    .to_string()
            }
            Self::ClassicLoadBalancer { is_non_prod: false } => {
                "Legacy Classic Load Balancer (AWS::ElasticLoadBalancing::LoadBalancer) incurs an $18.25/mo ($0.025/hr) fixed floor vs $16.43/mo ($0.0225/hr) for an ALB (~$1.83/mo direct cut, or $18.25/mo per CLB consolidated via ALB host/path rules)."
                    .to_string()
            }
            Self::RedundantNonProdAlb {
                lambda_only_targets: true,
            } => {
                "Non-prod Application Load Balancer fronts only Lambda target group(s), billing ~$16.43/mo ($0.0225/hr) fixed even at zero traffic vs $0.00/mo idle on API Gateway HTTP API or Lambda Function URLs."
                    .to_string()
            }
            Self::RedundantNonProdAlb {
                lambda_only_targets: false,
            } => {
                "Redundant non-prod Application Load Balancer incurs ~$16.43/mo ($0.0225/hr) in fixed hourly charges. Sharing a single non-prod ALB via host/path ListenerRules eliminates ~$16.43/mo per extra ALB."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::Advisory
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            // CLB = $0.025/hr * 730 = $18.25/mo; ALB = $0.0225/hr * 730 = $16.425 ($16.43/mo); 1:1 delta = $1.83/mo
            Self::ClassicLoadBalancer { is_non_prod: true } => Some(18.25),
            Self::ClassicLoadBalancer { is_non_prod: false } => Some(1.83),
            Self::RedundantNonProdAlb { .. } => Some(16.43),
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::ClassicLoadBalancer { is_non_prod: true } => Some(100.0),
            Self::ClassicLoadBalancer { is_non_prod: false } => Some(10.0),
            Self::RedundantNonProdAlb { .. } => Some(100.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::ClassicLoadBalancer { is_non_prod: true } => {
                Some("$0.025/hr CLB fixed floor eliminated".to_string())
            }
            Self::ClassicLoadBalancer { is_non_prod: false } => {
                Some("$0.025/hr CLB -> $0.0225/hr shared ALB".to_string())
            }
            Self::RedundantNonProdAlb { .. } => {
                Some("$0.0225/hr (~$16.43/mo) ALB floor eliminated".to_string())
            }
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::ClassicLoadBalancer { .. } => {
                "Classic Load Balancers charge $0.025/hr ($18.25/mo for 730 hrs) plus $0.008/GB processed and cannot share host/path ListenerRules across services, whereas one ALB ($0.0225/hr = ~$16.43/mo) can route dozens of microservices."
                    .to_string()
            }
            Self::RedundantNonProdAlb { .. } => {
                "Each Application Load Balancer bills $0.0225/hr (~$16.43/mo for 730 hrs) before any LCU traffic charges. Consolidating non-prod services onto 1 shared ALB via host-header or path ListenerRules saves ~$16.43/mo per extra load balancer."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::ClassicLoadBalancer { .. } => vec![
                "Verify whether the Classic Load Balancer uses raw TCP/SSL Layer-4 listeners (migrate those to Network Load Balancer; migrate HTTP/HTTPS listeners to Application Load Balancer).".to_string(),
            ],
            Self::RedundantNonProdAlb {
                lambda_only_targets: true,
            } => vec![
                "Confirm callers do not rely on ALB-specific multi-value header quirks or VPC-internal private ALB DNS before switching to HTTP API v2 or Lambda Function URL.".to_string(),
            ],
            Self::RedundantNonProdAlb {
                lambda_only_targets: false,
            } => vec![
                "Ensure consolidated non-prod services sit in the same VPC and assign distinct host-header (e.g., svc-a.dev.example.com) or path-prefix ListenerRule priorities on the shared ALB.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::ClassicLoadBalancer { .. } => Remediation {
                summary: "Migrate AWS::ElasticLoadBalancing::LoadBalancer to AWS::ElasticLoadBalancingV2::LoadBalancer (ALB) and share via ListenerRules.".to_string(),
                before_yaml: "LegacyLb:\n  Type: AWS::ElasticLoadBalancing::LoadBalancer\n  Properties:\n    Listeners:\n      - LoadBalancerPort: '80'\n        InstancePort: '8080'\n        Protocol: HTTP".to_string(),
                after_yaml: "SharedAlb:\n  Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n  Properties:\n    Type: application\n    Scheme: internet-facing\n    Subnets: [!Ref PublicSub1, !Ref PublicSub2]".to_string(),
                cdk_hint: "new elbv2.ApplicationLoadBalancer(this, 'Alb', { vpc, internetFacing: true })".to_string(),
            },
            Self::RedundantNonProdAlb {
                lambda_only_targets: true,
            } => Remediation {
                summary: "Replace non-prod Lambda-only ALB with API Gateway HTTP API (AWS::ApiGatewayV2::Api) or Lambda Function URL ($0.00/mo idle).".to_string(),
                before_yaml: "DevLambdaAlb:\n  Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n  Properties:\n    Type: application".to_string(),
                after_yaml: "DevHttpApi:\n  Type: AWS::ApiGatewayV2::Api\n  Properties:\n    Name: dev-http-api\n    ProtocolType: HTTP".to_string(),
                cdk_hint: "fn.addFunctionUrl({ authType: lambda.FunctionUrlAuthType.AWS_IAM }) // or apigwv2.HttpApi".to_string(),
            },
            Self::RedundantNonProdAlb {
                lambda_only_targets: false,
            } => Remediation {
                summary: "Import a shared non-prod ApplicationListener and attach an ApplicationListenerRule instead of creating a dedicated ALB per service.".to_string(),
                before_yaml: "# Dedicated ApplicationLoadBalancedFargateService per service (~$16.43/mo each)".to_string(),
                after_yaml: "ServiceRule:\n  Type: AWS::ElasticLoadBalancingV2::ListenerRule\n  Properties:\n    ListenerArn: !ImportValue SharedDevAlbListenerArn\n    Priority: 10\n    Conditions:\n      - Field: host-header\n        HostHeaderConfig:\n          Values: [orders.dev.internal]\n    Actions:\n      - Type: forward\n        TargetGroupArn: !Ref OrdersTargetGroup".to_string(),
                cdk_hint: "sharedListener.addTargets('OrdersTarget', { priority: 10, conditions: [elbv2.ListenerCondition.hostHeaders(['orders.dev.internal'])], targets: [service] });".to_string(),
            },
        }
    }
}
