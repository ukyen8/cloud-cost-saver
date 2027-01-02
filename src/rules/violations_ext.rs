use crate::parsers::config::ConfidenceTier;
use crate::rules::violations::{round_cents, Remediation, UsageTierEstimates, Violation};

// ============================================================================
// ECR Rules (ECR-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum EcrViolation {
    MissingLifecyclePolicy,
}

impl Violation for EcrViolation {
    fn code(&self) -> String {
        "ECR-001".to_string()
    }

    fn title(&self) -> &'static str {
        "ECR Repository Missing Image Lifecycle Policy"
    }

    fn message(&self) -> String {
        "AWS::ECR::Repository omits LifecyclePolicy, retaining every untagged CI build layer and historical container image forever at $0.10/GB-month."
            .to_string()
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::DropIn
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        Some(70.0)
    }

    fn unit_rate_delta(&self) -> Option<String> {
        Some("50-90% off $0.10/GB-mo accumulated ECR image storage".to_string())
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        Some(UsageTierEstimates::new(1.00, 5.00, 25.00))
    }

    fn pricing_explanation(&self) -> String {
        "Amazon ECR bills $0.10/GB-month for stored container images. Active CI/CD pipelines pushing multi-hundred-MB images daily accumulate tens or hundreds of GBs of untagged and superseded image digests without a LifecyclePolicy."
            .to_string()
    }

    fn safety_checks(&self) -> Vec<String> {
        vec![
            "Align maxImageCount (e.g., retain last 15-30 tagged release images) with your production rollback window while expiring untagged images after 1-7 days.".to_string(),
        ]
    }

    fn remediation(&self) -> Remediation {
        Remediation {
            summary: "Add a LifecyclePolicy expiring untagged images after 7 days and capping retained historical images.".to_string(),
            before_yaml: "AppRepo:\n  Type: AWS::ECR::Repository\n  Properties:\n    RepositoryName: my-service".to_string(),
            after_yaml: "AppRepo:\n  Type: AWS::ECR::Repository\n  Properties:\n    RepositoryName: my-service\n    LifecyclePolicy:\n      LifecyclePolicyText: |\n        {\"rules\":[{\"rulePriority\":1,\"description\":\"Expire untagged\",\"selection\":{\"tagStatus\":\"untagged\",\"countType\":\"sinceImagePushed\",\"countUnit\":\"days\",\"countNumber\":7},\"action\":{\"type\":\"expire\"}},{\"rulePriority\":2,\"description\":\"Keep last 20 images\",\"selection\":{\"tagStatus\":\"any\",\"countType\":\"imageCountMoreThan\",\"countNumber\":20},\"action\":{\"type\":\"expire\"}}]}".to_string(),
            cdk_hint: "new ecr.Repository(this, 'Repo', { lifecycleRules: [{ tagStatus: ecr.TagStatus.UNTAGGED, maxImageAge: cdk.Duration.days(7) }, { maxImageCount: 20 }] })".to_string(),
        }
    }
}

// ============================================================================
// EFS Rules (EFS-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum EfsViolation {
    MissingLifecyclePolicy,
    NonProdProvisionedThroughput {
        mibps: Option<f64>,
        fixed_savings: Option<f64>,
    },
}

impl Violation for EfsViolation {
    fn code(&self) -> String {
        "EFS-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::MissingLifecyclePolicy => "EFS FileSystem Missing IA / Archive Lifecycle Policy",
            Self::NonProdProvisionedThroughput { .. } => {
                "Non-Prod EFS Provisioned Throughput Fixed Floor"
            }
        }
    }

    fn message(&self) -> String {
        match self {
            Self::MissingLifecyclePolicy => {
                "AWS::EFS::FileSystem has no TransitionToIA or TransitionToArchive LifecyclePolicies, keeping 100% of inactive files on EFS Standard ($0.30/GB-mo) instead of EFS Infrequent Access ($0.016/GB-mo, up to 92%+ off)."
                    .to_string()
            }
            Self::NonProdProvisionedThroughput {
                mibps: Some(m),
                fixed_savings: Some(usd),
            } => format!(
                "Non-prod EFS FileSystem sets ThroughputMode: provisioned ({} MiB/s), billing ~${:.2}/mo fixed ($6.00 per MB/s-mo) even when idle.",
                m, usd
            ),
            Self::NonProdProvisionedThroughput { .. } => {
                "Non-prod EFS FileSystem sets ThroughputMode: provisioned, billing $6.00 per MB/s-month 24/7 even when idle instead of bursting or elastic mode."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::DropIn
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::MissingLifecyclePolicy => None,
            Self::NonProdProvisionedThroughput { fixed_savings, .. } => *fixed_savings,
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::MissingLifecyclePolicy => Some(92.0),
            Self::NonProdProvisionedThroughput { .. } => Some(100.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::MissingLifecyclePolicy => {
                Some("$0.30/GB-mo Standard -> $0.016/GB-mo EFS IA".to_string())
            }
            Self::NonProdProvisionedThroughput { .. } => {
                Some("$6.00/MB/s-mo provisioned floor eliminated".to_string())
            }
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::MissingLifecyclePolicy => Some(UsageTierEstimates::new(2.84, 28.40, 142.00)),
            Self::NonProdProvisionedThroughput {
                fixed_savings: None,
                ..
            } => Some(UsageTierEstimates::new(12.00, 60.00, 300.00)),
            Self::NonProdProvisionedThroughput {
                fixed_savings: Some(_),
                ..
            } => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::MissingLifecyclePolicy => {
                "EFS Standard storage costs $0.30/GB-month in us-east-1 vs $0.016/GB-month for EFS Infrequent Access (94.7% storage reduction, ~92% net after occasional $0.01/GB IA reads) and $0.008/GB-month for EFS Archive."
                    .to_string()
            }
            Self::NonProdProvisionedThroughput { .. } => {
                "EFS Provisioned Throughput charges $6.00 per MB/s-month continuously regardless of actual I/O. Switching non-prod file systems to bursting (free baseline) or elastic eliminates fixed hourly throughput charges."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::MissingLifecyclePolicy => vec![
                "Pair TransitionToIA (e.g., AFTER_30_DAYS) with TransitionToPrimaryStorageClass: AFTER_1_ACCESS if cold files become hot again after first read (avoids repeated $0.01/GB IA read charges).".to_string(),
            ],
            Self::NonProdProvisionedThroughput { .. } => vec![
                "Use ThroughputMode: bursting (or elastic for spiky dev tests) in non-prod and gate provisioned throughput behind an IsProd condition.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::MissingLifecyclePolicy => Remediation {
                summary: "Configure LifecyclePolicies with TransitionToIA (e.g., AFTER_30_DAYS) and TransitionToPrimaryStorageClass: AFTER_1_ACCESS.".to_string(),
                before_yaml: "SharedFs:\n  Type: AWS::EFS::FileSystem\n  Properties:\n    Encrypted: true".to_string(),
                after_yaml: "SharedFs:\n  Type: AWS::EFS::FileSystem\n  Properties:\n    Encrypted: true\n    LifecyclePolicies:\n      - TransitionToIA: AFTER_30_DAYS\n      - TransitionToPrimaryStorageClass: AFTER_1_ACCESS".to_string(),
                cdk_hint: "new efs.FileSystem(this, 'Fs', { vpc, lifecyclePolicy: efs.LifecyclePolicy.AFTER_30_DAYS, outOfInfrequentAccessPolicy: efs.OutOfInfrequentAccessPolicy.AFTER_1_ACCESS })".to_string(),
            },
            Self::NonProdProvisionedThroughput { .. } => Remediation {
                summary: "Use ThroughputMode: bursting (or elastic) in non-prod instead of static provisioned throughput.".to_string(),
                before_yaml: "Properties:\n  ThroughputMode: provisioned\n  ProvisionedThroughputInMibps: 50".to_string(),
                after_yaml: "Properties:\n  ThroughputMode: !If [IsProd, provisioned, bursting]\n  ProvisionedThroughputInMibps: !If [IsProd, 50, !Ref AWS::NoValue]".to_string(),
                cdk_hint: "throughputMode: isProd ? efs.ThroughputMode.PROVISIONED : efs.ThroughputMode.BURSTING".to_string(),
            },
        }
    }
}

// ============================================================================
// SQS Rules (SQS-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum SqsViolation {
    ShortPolling,
    ShortKmsDataKeyReusePeriod { current_seconds: u64 },
}

impl Violation for SqsViolation {
    fn code(&self) -> String {
        "SQS-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::ShortPolling => "SQS Short Polling Empty ReceiveMessage Waste",
            Self::ShortKmsDataKeyReusePeriod { .. } => "SQS KMS Data Key Reuse Period Too Short",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::ShortPolling => {
                "AWS::SQS::Queue defaults to short polling (ReceiveMessageWaitTimeSeconds: 0), causing idle consumers to burn empty ReceiveMessage API calls ($0.40-$0.50/1M requests). Set ReceiveMessageWaitTimeSeconds: 20."
                    .to_string()
            }
            Self::ShortKmsDataKeyReusePeriod { current_seconds } => format!(
                "KMS-encrypted AWS::SQS::Queue sets KmsDataKeyReusePeriodSeconds to {}s (< 3600s), calling AWS KMS ($0.03/10k requests) every {} minutes per producer/consumer host. Increase to 3600-86400s.",
                current_seconds,
                (*current_seconds as f64 / 60.0).max(1.0) as u64
            ),
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::DropIn
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::ShortPolling => Some(90.0),
            Self::ShortKmsDataKeyReusePeriod { current_seconds } => {
                let target = 86_400.0_f64;
                let cur = (*current_seconds).max(60) as f64;
                let pct = ((1.0 - (cur / target)) * 100.0).clamp(50.0, 99.7);
                Some(round_cents(pct))
            }
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::ShortPolling => {
                Some("eliminates empty $0.40/1M SQS ReceiveMessage polls".to_string())
            }
            Self::ShortKmsDataKeyReusePeriod { current_seconds } => Some(format!(
                "{}s -> 86400s KMS data-key cache ($0.03/10k KMS calls)",
                current_seconds
            )),
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::ShortPolling => Some(UsageTierEstimates::new(0.50, 3.00, 15.00)),
            Self::ShortKmsDataKeyReusePeriod { .. } => {
                Some(UsageTierEstimates::new(0.30, 3.00, 30.00))
            }
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::ShortPolling => {
                "SQS bills $0.40 per 1M Standard requests ($0.50/1M FIFO), including empty ReceiveMessage responses. Long polling (20s) waits until a message arrives before returning, cutting idle polling calls by >90%."
                    .to_string()
            }
            Self::ShortKmsDataKeyReusePeriod { .. } => {
                "With the 300-second default KmsDataKeyReusePeriodSeconds, every SQS producer and consumer node re-calls KMS ($0.03/10k requests) every 5 minutes. Extending to 3,600-86,400s cuts KMS API volume by 92-99%."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::ShortPolling => vec![
                "Ensure worker HTTP client / SDK socket timeouts exceed 20 seconds when using queue-level ReceiveMessageWaitTimeSeconds: 20 (AWS SDK v2/v3 defaults to >= 50s).".to_string(),
            ],
            Self::ShortKmsDataKeyReusePeriod { .. } => vec![
                "Note: Extending KmsDataKeyReusePeriodSeconds means KMS key revocation or policy deny takes up to that reuse window (e.g., 1-24 hours) to affect cached SQS data keys.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::ShortPolling => Remediation {
                summary: "Set ReceiveMessageWaitTimeSeconds to 20 to enable SQS long polling by default.".to_string(),
                before_yaml: "WorkQueue:\n  Type: AWS::SQS::Queue\n  Properties:\n    VisibilityTimeout: 60".to_string(),
                after_yaml: "WorkQueue:\n  Type: AWS::SQS::Queue\n  Properties:\n    VisibilityTimeout: 60\n    ReceiveMessageWaitTimeSeconds: 20".to_string(),
                cdk_hint: "new sqs.Queue(this, 'Queue', { receiveMessageWaitTime: cdk.Duration.seconds(20) })".to_string(),
            },
            Self::ShortKmsDataKeyReusePeriod { current_seconds } => Remediation {
                summary: "Increase KmsDataKeyReusePeriodSeconds to 3600 (1 hour) or 86400 (24 hours).".to_string(),
                before_yaml: format!(
                    "Properties:\n  KmsMasterKeyId: alias/app-key\n  KmsDataKeyReusePeriodSeconds: {}",
                    current_seconds
                ),
                after_yaml: "Properties:\n  KmsMasterKeyId: alias/app-key\n  KmsDataKeyReusePeriodSeconds: 86400".to_string(),
                cdk_hint: "new sqs.Queue(this, 'Queue', { encryptionMasterKey: key, dataKeyReuse: cdk.Duration.hours(24) })".to_string(),
            },
        }
    }
}

// ============================================================================
// Step Functions Rules (SFN-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum StepFunctionsViolation {
    StandardToExpressWorkflow,
}

impl Violation for StepFunctionsViolation {
    fn code(&self) -> String {
        "SFN-001".to_string()
    }

    fn title(&self) -> &'static str {
        "Step Functions STANDARD -> EXPRESS Workflow Type"
    }

    fn message(&self) -> String {
        "Step Functions StateMachine uses STANDARD workflow type ($25.00 per 1M state transitions). Short-lived (< 5 min), high-volume workflows save up to 90%+ on EXPRESS ($1.00/1M requests + duration)."
            .to_string()
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::Advisory
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        Some(90.0)
    }

    fn unit_rate_delta(&self) -> Option<String> {
        Some("$25.00/1M state transitions -> $1.00/1M requests + duration".to_string())
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        Some(UsageTierEstimates::new(2.00, 22.00, 220.00))
    }

    fn pricing_explanation(&self) -> String {
        "Step Functions STANDARD charges $0.000025 per state transition ($25.00/1M transitions; a 5-step workflow costs $125 per 1M runs). EXPRESS charges $1.00/1M executions plus $0.00001667/GB-s duration (~$2-$12 per 1M short runs)."
            .to_string()
    }

    fn safety_checks(&self) -> Vec<String> {
        vec![
            "Verify maximum workflow execution duration is strictly under 5 minutes (300 seconds).".to_string(),
            "Confirm the ASL definition does not use .waitForTaskToken callbacks or .sync job integrations (Batch/Glue/ECS/SageMaker .sync; only nested Step Functions startExecution.sync:2 is supported in EXPRESS).".to_string(),
            "Confirm downstream steps tolerate EXPRESS at-least-once execution semantics (idempotent handlers) vs STANDARD exactly-once transitions.".to_string(),
        ]
    }

    fn remediation(&self) -> Remediation {
        Remediation {
            summary: "Set StateMachineType (or SAM Type) to EXPRESS for short-duration (< 5 min) idempotent workflows.".to_string(),
            before_yaml: "OrderWorkflow:\n  Type: AWS::StepFunctions::StateMachine\n  Properties:\n    StateMachineType: STANDARD".to_string(),
            after_yaml: "OrderWorkflow:\n  Type: AWS::StepFunctions::StateMachine\n  Properties:\n    StateMachineType: EXPRESS".to_string(),
            cdk_hint: "new sfn.StateMachine(this, 'StateMachine', { stateMachineType: sfn.StateMachineType.EXPRESS, ... })".to_string(),
        }
    }
}

// ============================================================================
// KMS Rules (KMS-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum KmsViolation {
    AvoidableCustomerManagedKey { is_non_prod: bool },
}

impl Violation for KmsViolation {
    fn code(&self) -> String {
        "KMS-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::AvoidableCustomerManagedKey { is_non_prod: true } => {
                "Non-Prod Customer-Managed KMS Key -> Free AWS-Managed Encryption"
            }
            Self::AvoidableCustomerManagedKey { is_non_prod: false } => {
                "Single-Service KMS CMK Without Cross-Account Policy -> AWS-Managed Key"
            }
        }
    }

    fn message(&self) -> String {
        match self {
            Self::AvoidableCustomerManagedKey { is_non_prod: true } => {
                "Non-prod AWS::KMS::Key provisions a dedicated customer-managed key ($1.00/mo fixed + $0.03/10k calls) with no cross-account KeyPolicy or custom rotation window. Free AWS-managed service encryption costs $0.00/mo."
                    .to_string()
            }
            Self::AvoidableCustomerManagedKey { is_non_prod: false } => {
                "Single-service symmetric AWS::KMS::Key has no cross-account principals, stack exports, or custom key rotation, billing $1.00/mo fixed vs $0.00/mo for native AWS-managed service keys (SSE-S3, SSE-SQS, aws/rds, aws/dynamodb)."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        ConfidenceTier::Advisory
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        Some(1.00)
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        Some(100.0)
    }

    fn unit_rate_delta(&self) -> Option<String> {
        Some("$1.00/mo CMK -> $0.00/mo AWS-managed encryption".to_string())
    }

    fn pricing_explanation(&self) -> String {
        "AWS KMS bills $1.00/month per customer-managed KMS key (prorated hourly) plus $0.03/10,000 cryptographic requests. Default AWS-owned / AWS-managed encryption (SSE-S3 AES256, SQS-managed SSE, DynamoDB AWS-owned key, aws/rds) has a $0.00/month key fee."
            .to_string()
    }

    fn safety_checks(&self) -> Vec<String> {
        vec![
            "Keep a customer-managed KMS key if external AWS accounts/organizations need cross-account decrypt grants, custom key policy deny conditions, custom rotation windows, or independent cryptographic erasure (ScheduleKeyDeletion).".to_string(),
        ]
    }

    fn remediation(&self) -> Remediation {
        Remediation {
            summary: "Use free native AWS-managed/AWS-owned encryption (SSE-S3, SqsManagedSseEnabled, DynamoDB DEFAULT, or aws/<service> key) instead of provisioning a dedicated KMS CMK.".to_string(),
            before_yaml: "BucketKey:\n  Type: AWS::KMS::Key\n  Properties:\n    KeyPolicy: ...".to_string(),
            after_yaml: "# Remove dedicated AWS::KMS::Key ($1.00/mo) and use SSEAlgorithm: AES256 / SqsManagedSseEnabled: true / AWS-owned encryption".to_string(),
            cdk_hint: "// Use s3.BucketEncryption.S3_MANAGED, sqs.QueueEncryption.SQS_MANAGED, or dynamodb.TableEncryption.DEFAULT instead of new kms.Key()".to_string(),
        }
    }
}

// ============================================================================
// Kinesis Rules (KIN-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum KinesisViolation {
    NonProdMultiShardProvisioned { shard_count: u64 },
    NonProdOnDemandStream,
}

impl Violation for KinesisViolation {
    fn code(&self) -> String {
        "KIN-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdMultiShardProvisioned { .. } => {
                "Non-Prod Multi-Shard Provisioned Kinesis Stream"
            }
            Self::NonProdOnDemandStream => {
                "Non-Prod Kinesis ON_DEMAND Base Fee -> 1 Provisioned Shard"
            }
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdMultiShardProvisioned { shard_count } => {
                let extra = shard_count.saturating_sub(1);
                format!(
                    "Non-prod Kinesis stream provisions {} shards (~${:.2}/mo fixed at $10.95/shard-mo). Right-sizing to 1 shard in non-prod saves ~${:.2}/mo.",
                    shard_count,
                    round_cents((*shard_count as f64) * 10.95),
                    round_cents((extra as f64) * 10.95)
                )
            }
            Self::NonProdOnDemandStream => {
                "Non-prod Kinesis stream uses ON_DEMAND mode ($0.08/hr = $58.40/mo fixed base fee even at zero events) instead of 1 PROVISIONED shard ($0.015/hr = $10.95/mo), wasting $47.45/mo."
                    .to_string()
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdMultiShardProvisioned { .. } => ConfidenceTier::DropIn,
            Self::NonProdOnDemandStream => ConfidenceTier::Advisory,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            // $0.015/shard-hr * 730h = $10.95/mo per redundant shard
            Self::NonProdMultiShardProvisioned { shard_count } => {
                let extra = shard_count.saturating_sub(1);
                Some(round_cents((extra as f64) * 10.95))
            }
            // ON_DEMAND ($0.08/hr * 730 = $58.40/mo) - 1 PROVISIONED shard ($10.95/mo) = $47.45/mo
            Self::NonProdOnDemandStream => Some(47.45),
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::NonProdMultiShardProvisioned { shard_count } => {
                let total = (*shard_count).max(2) as f64;
                Some(round_cents(((total - 1.0) / total) * 100.0))
            }
            Self::NonProdOnDemandStream => Some(81.3),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdMultiShardProvisioned { shard_count } => {
                Some(format!("{} -> 1 shard ($0.015/shard-hr)", shard_count))
            }
            Self::NonProdOnDemandStream => {
                Some("$58.40/mo ON_DEMAND floor -> $10.95/mo 1-shard PROVISIONED".to_string())
            }
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdMultiShardProvisioned { .. } => {
                "Kinesis Data Streams PROVISIONED bills $0.015 per shard-hour ($10.95/mo for 730 hrs) 24/7. A single shard handles 1 MB/s (1,000 records/s) write and 2 MB/s read, sufficient for non-prod testing."
                    .to_string()
            }
            Self::NonProdOnDemandStream => {
                "Unlike DynamoDB On-Demand ($0 idle), Kinesis ON_DEMAND charges a mandatory $0.08/stream-hour ($58.40/mo) base fee 24/7. A 1-shard PROVISIONED stream costs only $0.015/hr ($10.95/mo), saving $47.45/mo per dev stream."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::NonProdMultiShardProvisioned { .. } | Self::NonProdOnDemandStream => vec![
                "Confirm non-prod load tests do not exceed 1 MB/s or 1,000 PUT records/second (1 shard capacity); gate higher shard counts or ON_DEMAND mode behind IsProd.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdMultiShardProvisioned { shard_count } => Remediation {
                summary: "Set ShardCount to 1 in non-prod environments.".to_string(),
                before_yaml: format!("Properties:\n  ShardCount: {}", shard_count),
                after_yaml: format!("Properties:\n  ShardCount: !If [IsProd, {}, 1]", shard_count),
                cdk_hint: format!(
                    "new kinesis.Stream(this, 'Stream', {{ streamMode: kinesis.StreamMode.PROVISIONED, shardCount: isProd ? {} : 1 }})",
                    shard_count
                ),
            },
            Self::NonProdOnDemandStream => Remediation {
                summary: "Use StreamMode: PROVISIONED with ShardCount: 1 in non-prod instead of ON_DEMAND.".to_string(),
                before_yaml: "Properties:\n  StreamModeDetails:\n    StreamMode: ON_DEMAND".to_string(),
                after_yaml: "Properties:\n  StreamModeDetails:\n    StreamMode: !If [IsProd, ON_DEMAND, PROVISIONED]\n  ShardCount: !If [IsProd, !Ref AWS::NoValue, 1]".to_string(),
                cdk_hint: "new kinesis.Stream(this, 'Stream', isProd ? { streamMode: kinesis.StreamMode.ON_DEMAND } : { streamMode: kinesis.StreamMode.PROVISIONED, shardCount: 1 })".to_string(),
            },
        }
    }
}

// ============================================================================
// Edge — CloudFront & WAFv2 Rules (CF-001)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum CloudFrontWafViolation {
    NonProdCloudFrontPriceClass { current_price_class: String },
    NonProdWafWebAcl { rule_count: usize },
}

impl Violation for CloudFrontWafViolation {
    fn code(&self) -> String {
        "CF-001".to_string()
    }

    fn title(&self) -> &'static str {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => {
                "Non-Prod CloudFront PriceClass_100 Optimization"
            }
            Self::NonProdWafWebAcl { .. } => "Non-Prod WAFv2 WebACL Fixed Monthly Floor",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::NonProdCloudFrontPriceClass {
                current_price_class,
            } => format!(
                "Non-prod CloudFront Distribution uses '{}' (higher-cost APAC/LATAM edge POPs up to $0.12/GB). Setting PriceClass: PriceClass_100 (North America & Europe at $0.085/GB) cuts non-prod edge egress rates by up to ~25%.",
                current_price_class
            ),
            Self::NonProdWafWebAcl { rule_count } => {
                let monthly = 5.0 + (*rule_count as f64);
                format!(
                    "Non-prod AWS::WAFv2::WebACL with {} rule(s) incurs ~${:.2}/mo fixed ($5.00/mo WebACL + $1.00/mo per rule/group) even at zero requests.",
                    rule_count, monthly
                )
            }
        }
    }

    fn confidence_tier(&self) -> ConfidenceTier {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => ConfidenceTier::DropIn,
            Self::NonProdWafWebAcl { .. } => ConfidenceTier::Advisory,
        }
    }

    fn fixed_monthly_savings_usd(&self) -> Option<f64> {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => None,
            // AWS WAFv2: $5.00/mo per WebACL + $1.00/mo per Rule / RuleGroup
            Self::NonProdWafWebAcl { rule_count } => Some(round_cents(5.0 + (*rule_count as f64))),
        }
    }

    fn rate_reduction_percent(&self) -> Option<f64> {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => Some(25.0),
            Self::NonProdWafWebAcl { .. } => Some(100.0),
        }
    }

    fn unit_rate_delta(&self) -> Option<String> {
        match self {
            Self::NonProdCloudFrontPriceClass {
                current_price_class,
            } => Some(format!(
                "{} -> PriceClass_100 ($0.085/GB NA/EU edge)",
                current_price_class
            )),
            Self::NonProdWafWebAcl { rule_count } => Some(format!(
                "$5/mo WebACL + {} x $1/mo rule fees eliminated",
                rule_count
            )),
        }
    }

    fn usage_tier_estimates(&self) -> Option<UsageTierEstimates> {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => {
                Some(UsageTierEstimates::new(0.50, 5.00, 35.00))
            }
            Self::NonProdWafWebAcl { .. } => None,
        }
    }

    fn pricing_explanation(&self) -> String {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => {
                "CloudFront defaults to PriceClass_All, serving traffic from South America ($0.110/GB), India ($0.109/GB), and Australia ($0.114/GB). PriceClass_100 restricts delivery to North America and Europe ($0.085/GB); global clients still work seamlessly routed to the nearest NA/EU POP."
                    .to_string()
            }
            Self::NonProdWafWebAcl { .. } => {
                "AWS WAFv2 charges $5.00/month per WebACL plus $1.00/month per rule or managed rule group (plus Bot Control / CAPTCHA fees if enabled), billed per deployed dev/PR environment regardless of traffic."
                    .to_string()
            }
        }
    }

    fn safety_checks(&self) -> Vec<String> {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => vec![
                "PriceClass_100 never blocks users outside NA/EU—it simply serves APAC/LATAM requests from the nearest NA/EU edge POP (ideal for non-prod).".to_string(),
            ],
            Self::NonProdWafWebAcl { .. } => vec![
                "Keep WAFv2 enabled in staging if automated security/WAF integration tests actively validate rule block responses; ensure non-prod endpoints remain protected by auth/IP allowlists if WAF is gated to prod.".to_string(),
            ],
        }
    }

    fn remediation(&self) -> Remediation {
        match self {
            Self::NonProdCloudFrontPriceClass { .. } => Remediation {
                summary: "Set DistributionConfig.PriceClass to PriceClass_100 in non-prod.".to_string(),
                before_yaml: "DistributionConfig:\n  Enabled: true\n  PriceClass: PriceClass_All".to_string(),
                after_yaml: "DistributionConfig:\n  Enabled: true\n  PriceClass: !If [IsProd, PriceClass_All, PriceClass_100]".to_string(),
                cdk_hint: "new cloudfront.Distribution(this, 'Cdn', { ..., priceClass: isProd ? cloudfront.PriceClass.PRICE_CLASS_ALL : cloudfront.PriceClass.PRICE_CLASS_100 })".to_string(),
            },
            Self::NonProdWafWebAcl { .. } => Remediation {
                summary: "Gate AWS::WAFv2::WebACL (and its WebACLAssociation) behind Condition: IsProd unless testing WAF rules.".to_string(),
                before_yaml: "AppWebAcl:\n  Type: AWS::WAFv2::WebACL\n  Properties:\n    Scope: REGIONAL".to_string(),
                after_yaml: "AppWebAcl:\n  Type: AWS::WAFv2::WebACL\n  Condition: IsProd\n  Properties:\n    Scope: REGIONAL".to_string(),
                cdk_hint: "if (props.isProd) { new wafv2.CfnWebACL(this, 'WebAcl', { ... }); }".to_string(),
            },
        }
    }
}
