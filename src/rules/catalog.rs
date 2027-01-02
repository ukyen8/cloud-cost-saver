use crate::error_reporter::{PRICING_MODEL, PRICING_REGION, PRICING_UPDATED_AT};
use crate::parsers::config::{ConfidenceTier, Preset, RuleConfig, RuleType};
use crate::rules::violations::{
    ApiGatewayViolation, CacheSearchViolation, CloudFrontWafViolation, CloudWatchViolation,
    DynamoDbViolation, EbsViolation, EcrViolation, EcsViolation, EfsViolation, ElbViolation,
    KinesisViolation, KmsViolation, LambdaViolation, RdsViolation, Remediation, S3Violation,
    SecretsViolation, SqsViolation, StepFunctionsViolation, Violation, VpcViolation,
};
use serde::Serialize;
use strum::IntoEnumIterator;

#[derive(Debug, Clone, Serialize)]
pub struct RuleCatalogEntry {
    pub code: String,
    pub category: &'static str,
    pub title: &'static str,
    pub confidence_tier: ConfidenceTier,
    pub tier_detail: &'static str,
    pub presets: Vec<&'static str>,
    pub resource_types: Vec<&'static str>,
    pub savings_summary: &'static str,
    pub prod_behavior: &'static str,
    pub non_prod_behavior: &'static str,
    pub pricing_math: String,
    pub safety_checks: Vec<String>,
    pub remediation: Remediation,
}

#[derive(Debug, Serialize)]
struct JsonRulesCatalog {
    pricing_region: &'static str,
    pricing_model: &'static str,
    pricing_updated_at: &'static str,
    total_rules: usize,
    rules: Vec<RuleCatalogEntry>,
}

fn enabled_presets_for(rule: RuleType) -> Vec<&'static str> {
    let mut out = Vec::with_capacity(3);
    let mut cfg = RuleConfig::default();
    for (preset, label) in [
        (Preset::Minimal, "minimal"),
        (Preset::Recommended, "recommended"),
        (Preset::Strict, "strict"),
    ] {
        cfg.apply_preset(preset);
        if cfg.enabled(rule) {
            out.push(label);
        }
    }
    out
}

struct RuleSpec {
    category: &'static str,
    tier_detail: &'static str,
    resource_types: &'static [&'static str],
    savings_summary: &'static str,
    prod_behavior: &'static str,
    non_prod_behavior: &'static str,
    sample_violation: Box<dyn Violation>,
}

/// Exhaustive compile-checked catalog entry for every `RuleType` variant.
pub fn rule_catalog_entry(rule: RuleType) -> RuleCatalogEntry {
    let spec = match rule {
        RuleType::LAMBDA_001 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "Caps unbounded $0.03/GB-mo CloudWatch log storage",
            prod_behavior: "Flags functions without an explicit AWS::Logs::LogGroup or LoggingConfig.LogGroup.",
            non_prod_behavior: "Flags functions without an explicit AWS::Logs::LogGroup or LoggingConfig.LogGroup.",
            sample_violation: Box::new(LambdaViolation::MissingLogGroup),
        },
        RuleType::LAMBDA_002 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "advisory",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "20% off GB-second compute duration (arm64 Graviton2)",
            prod_behavior: "Advises switching x86_64 functions to arm64 after verifying native dependencies/layers.",
            non_prod_behavior: "Advises switching x86_64 functions to arm64 after verifying native dependencies/layers.",
            sample_violation: Box::new(LambdaViolation::ARMArchitecture),
        },
        RuleType::LAMBDA_003 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "advisory (strict opt-in)",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "$0 direct (Cost Explorer tag attribution)",
            prod_behavior: "Opt-in (--preset strict): requires CostCenter tag on Lambda functions.",
            non_prod_behavior: "Opt-in (--preset strict): requires CostCenter tag on Lambda functions.",
            sample_violation: Box::new(LambdaViolation::MissingTag),
        },
        RuleType::LAMBDA_004 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &[
                "AWS::Lambda::EventInvokeConfig",
                "AWS::Serverless::Function",
            ],
            savings_summary: "Up to 67% off async poison-pill retry compute (3x -> 1x)",
            prod_behavior: "Flags MaximumRetryAttempts > 0 (or omitted default 2) on async Lambda configs.",
            non_prod_behavior: "Flags MaximumRetryAttempts > 0 (or omitted default 2) on async Lambda configs.",
            sample_violation: Box::new(LambdaViolation::MaximumRetryAttempts),
        },
        RuleType::LAMBDA_005 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "~60% off $0.50/GB DEBUG log ingestion",
            prod_behavior: "Flags POWERTOOLS_LOG_LEVEL more verbose than INFO.",
            non_prod_behavior: "Flags POWERTOOLS_LOG_LEVEL more verbose than INFO.",
            sample_violation: Box::new(LambdaViolation::PowertoolsLogLevel),
        },
        RuleType::LAMBDA_006 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "~50% off $0.50/GB raw payload log ingestion",
            prod_behavior: "Flags POWERTOOLS_LOGGER_LOG_EVENT enabled.",
            non_prod_behavior: "Flags POWERTOOLS_LOGGER_LOG_EVENT enabled.",
            sample_violation: Box::new(LambdaViolation::PowertoolsLoggerLogEvent),
        },
        RuleType::LAMBDA_007 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Lambda::Function", "AWS::Serverless::Function"],
            savings_summary: "Up to 80% off sampled DEBUG log ingestion",
            prod_behavior: "Flags POWERTOOLS_LOGGER_SAMPLE_RATE > 0.1 (10%).",
            non_prod_behavior: "Flags POWERTOOLS_LOGGER_SAMPLE_RATE > 0.1 (10%).",
            sample_violation: Box::new(LambdaViolation::PowertoolsLoggerSampleRate),
        },
        RuleType::LAMBDA_008 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "advisory",
            resource_types: &[
                "AWS::Lambda::Function",
                "AWS::Serverless::Function",
                "AWS::EC2::VPCEndpoint",
            ],
            savings_summary: "$0.045/GB -> $0.00/GB NAT data processing via free Gateway Endpoints",
            prod_behavior: "Flags VPC-attached Lambdas in local VPCs lacking S3/DynamoDB Gateway Endpoints across scanned stacks.",
            non_prod_behavior: "Flags VPC-attached Lambdas in local VPCs lacking S3/DynamoDB Gateway Endpoints across scanned stacks.",
            sample_violation: Box::new(LambdaViolation::NoVPCGatewayEndpoint),
        },
        RuleType::LAMBDA_009 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &[
                "AWS::Lambda::Function",
                "AWS::Serverless::Function",
                "AWS::ApplicationAutoScaling::ScalableTarget",
            ],
            savings_summary: "~50% off $0.015/GB-hr static Provisioned Concurrency",
            prod_behavior: "Flags ProvisionedConcurrencyExecutions > 0 without an Application Auto Scaling target.",
            non_prod_behavior: "Flags ProvisionedConcurrencyExecutions > 0 without an Application Auto Scaling target.",
            sample_violation: Box::new(
                LambdaViolation::StaticProvisionedConcurrencyWithoutAutoScaling {
                    executions: 10,
                    memory_mb: 1024,
                },
            ),
        },
        RuleType::LAMBDA_010 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "advisory",
            resource_types: &[
                "AWS::Lambda::EventSourceMapping",
                "AWS::Serverless::Function",
            ],
            savings_summary: "40-60% off per-record request & filtered event compute",
            prod_behavior: "Advises batching (BatchSize > 1 with ReportBatchItemFailures) and free pre-invocation FilterCriteria.",
            non_prod_behavior: "Advises batching (BatchSize > 1 with ReportBatchItemFailures) and free pre-invocation FilterCriteria.",
            sample_violation: Box::new(LambdaViolation::EventSourceMappingTuning {
                batch_size_one: true,
                missing_filter_criteria: true,
            }),
        },
        RuleType::CW_001 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Logs::LogGroup"],
            savings_summary: "Proportional cut on $0.03/GB-mo archived log storage",
            prod_behavior: "Flags RetentionInDays > 30 days (or > 14 days in --preset strict).",
            non_prod_behavior: "Flags RetentionInDays > 30 days (or > 14 days in --preset strict).",
            sample_violation: Box::new(CloudWatchViolation::LogRetentionTooLong {
                current_days: 90,
                target_days: 30,
            }),
        },
        RuleType::CW_002 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "drop-in",
            resource_types: &["AWS::Logs::LogGroup"],
            savings_summary: "Caps infinite $0.03/GB-mo CloudWatch log storage",
            prod_behavior: "Flags Log Groups omitting RetentionInDays.",
            non_prod_behavior: "Flags Log Groups omitting RetentionInDays.",
            sample_violation: Box::new(CloudWatchViolation::NoLogRetention),
        },
        RuleType::CW_003 => RuleSpec {
            category: "Compute & Logging",
            tier_detail: "advisory",
            resource_types: &["AWS::Logs::LogGroup"],
            savings_summary: "50% off log ingestion ($0.50 -> $0.25/GB)",
            prod_behavior: "Advises LogGroupClass: INFREQUENT_ACCESS when no MetricFilter, SubscriptionFilter, or KMS key is attached.",
            non_prod_behavior: "Advises LogGroupClass: INFREQUENT_ACCESS when no MetricFilter, SubscriptionFilter, or KMS key is attached.",
            sample_violation: Box::new(CloudWatchViolation::InfrequentAccessLogGroupClass),
        },
        RuleType::VPC_001 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "drop-in (non-prod) / advisory (prod)",
            resource_types: &["AWS::EC2::NatGateway"],
            savings_summary: "~$32.85/mo fixed per NAT Gateway + $0.045/GB",
            prod_behavior: "Allows 1 baseline NAT Gateway per VPC; flags redundant extra AZ NAT Gateways (>1) as Advisory.",
            non_prod_behavior: "Flags every NAT Gateway in non-prod as Drop-In (~$32.85/mo each).",
            sample_violation: Box::new(VpcViolation::NonProdNatGateway { total_in_vpc: 1 }),
        },
        RuleType::VPC_002 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "advisory",
            resource_types: &["AWS::EC2::VPCEndpoint"],
            savings_summary: "~$7.30/mo fixed per subnet/AZ Interface Endpoint ENI",
            prod_behavior: "Skipped in prod (PrivateLink Interface Endpoints are expected in production).",
            non_prod_behavior: "Flags fixed-hourly Interface VPC Endpoints in non-prod (ignores free S3/DynamoDB Gateway Endpoints).",
            sample_violation: Box::new(VpcViolation::NonProdInterfaceEndpoint {
                subnet_count: 2,
                service: "sqs".to_string(),
            }),
        },
        RuleType::VPC_003 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "drop-in",
            resource_types: &["AWS::EC2::EIP", "AWS::RDS::DBInstance"],
            savings_summary: "$3.65/mo ($0.005/hr) fixed per avoidable Public IPv4",
            prod_behavior: "Flags unattached Elastic IPs and RDS instances with PubliclyAccessible: true.",
            non_prod_behavior: "Flags unattached Elastic IPs and RDS instances with PubliclyAccessible: true.",
            sample_violation: Box::new(VpcViolation::UnattachedEip),
        },
        RuleType::VPC_004 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "drop-in",
            resource_types: &["AWS::EC2::FlowLog"],
            savings_summary: "~89% off ($0.50 -> $0.05/GB on S3) in prod; 100% off in non-prod",
            prod_behavior: "Flags VPC Flow Logs shipping to cloud-watch-logs ($0.50/GB) instead of s3 ($0.05/GB).",
            non_prod_behavior: "Flags any enabled AWS::EC2::FlowLog in non-prod stacks.",
            sample_violation: Box::new(VpcViolation::FlowLogToCloudWatchLogs),
        },
        RuleType::CF_001 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "drop-in (CloudFront) / advisory (WAFv2)",
            resource_types: &["AWS::CloudFront::Distribution", "AWS::WAFv2::WebACL"],
            savings_summary: "~25% off non-prod CDN egress + $5.00+/mo per non-prod WAFv2 WebACL",
            prod_behavior: "Skipped in prod (global PriceClass_All and WAFv2 protection are preserved in production).",
            non_prod_behavior: "Flags non-prod CloudFront PriceClass_All/200 -> PriceClass_100 (Drop-In) and non-prod WAFv2 WebACLs ($5 + $1/rule fixed, Advisory).",
            sample_violation: Box::new(CloudFrontWafViolation::NonProdWafWebAcl { rule_count: 3 }),
        },
        RuleType::ELB_001 => RuleSpec {
            category: "Networking & Edge",
            tier_detail: "advisory",
            resource_types: &[
                "AWS::ElasticLoadBalancing::LoadBalancer",
                "AWS::ElasticLoadBalancingV2::LoadBalancer",
            ],
            savings_summary: "~$16.43-$18.25/mo fixed floor per redundant/legacy load balancer",
            prod_behavior: "Flags legacy Classic Load Balancers ($18.25/mo vs shared ALB $16.43/mo).",
            non_prod_behavior: "Flags Classic Load Balancers, duplicate non-prod ALBs (>1 across non-prod stacks), and Lambda-only non-prod ALBs.",
            sample_violation: Box::new(ElbViolation::RedundantNonProdAlb {
                lambda_only_targets: false,
            }),
        },
        RuleType::ECS_001 => RuleSpec {
            category: "Containers, Cache & Registry",
            tier_detail: "advisory",
            resource_types: &["AWS::ECS::TaskDefinition"],
            savings_summary: "~20% off Fargate vCPU & memory hourly rates (ARM64)",
            prod_behavior: "Advises setting RuntimePlatform.CpuArchitecture: ARM64 on Linux Fargate tasks.",
            non_prod_behavior: "Advises setting RuntimePlatform.CpuArchitecture: ARM64 on Linux Fargate tasks.",
            sample_violation: Box::new(EcsViolation::FargateArm64Architecture {
                vcpu: Some(1.0),
                memory_gb: Some(2.0),
            }),
        },
        RuleType::ECS_002 => RuleSpec {
            category: "Containers, Cache & Registry",
            tier_detail: "advisory",
            resource_types: &["AWS::ECS::Service"],
            savings_summary: "Up to ~70% off non-prod Fargate compute (FARGATE_SPOT)",
            prod_behavior: "Skipped in prod (preserves On-Demand FARGATE SLA in production).",
            non_prod_behavior: "Advises FARGATE_SPOT capacity provider strategy on non-prod Fargate services.",
            sample_violation: Box::new(EcsViolation::NonProdFargateSpot {
                desired_count: 2,
                fixed_savings: Some(50.46),
            }),
        },
        RuleType::ECR_001 => RuleSpec {
            category: "Containers, Cache & Registry",
            tier_detail: "drop-in",
            resource_types: &["AWS::ECR::Repository"],
            savings_summary: "50-90% off $0.10/GB-mo accumulated container image bloat",
            prod_behavior: "Flags ECR repositories omitting LifecyclePolicy.",
            non_prod_behavior: "Flags ECR repositories omitting LifecyclePolicy.",
            sample_violation: Box::new(EcrViolation::MissingLifecyclePolicy),
        },
        RuleType::CACHE_001 => RuleSpec {
            category: "Containers, Cache & Registry",
            tier_detail: "drop-in (non-prod HA) / advisory (Graviton)",
            resource_types: &[
                "AWS::ElastiCache::ReplicationGroup",
                "AWS::ElastiCache::CacheCluster",
                "AWS::OpenSearchService::Domain",
                "AWS::Elasticsearch::Domain",
            ],
            savings_summary: "50-80%+ off non-prod multi-node + ~10-12% off Graviton nodes",
            prod_behavior: "Preserves Multi-AZ/masters; advises upgrading legacy x86 cache/search families to Graviton (r7g/m7g/c7g/t4g).",
            non_prod_behavior: "Flags Multi-AZ/multi-replica ElastiCache and multi-node/dedicated-master OpenSearch (Drop-In) plus x86 -> Graviton (Advisory).",
            sample_violation: Box::new(CacheSearchViolation::NonProdElastiCacheMultiNode {
                total_nodes: 2,
                redundant_nodes: 1,
                node_type: Some("cache.r7g.large".to_string()),
                fixed_savings: Some(164.98),
            }),
        },
        RuleType::RDS_001 => RuleSpec {
            category: "Databases",
            tier_detail: "drop-in",
            resource_types: &["AWS::RDS::DBCluster"],
            savings_summary: "~$43.80/mo fixed per 0.5 idle ACU ($87.60/mo per 1.0 ACU)",
            prod_behavior: "Skipped in prod (avoids 15s cold-resume latency in production).",
            non_prod_behavior: "Flags Aurora Serverless v2 MinCapacity > 0 in non-prod when no RDS Proxy blocks auto-pause.",
            sample_violation: Box::new(RdsViolation::NonProdAuroraMinCapacity { min_acu: 0.5 }),
        },
        RuleType::RDS_002 => RuleSpec {
            category: "Databases",
            tier_detail: "drop-in",
            resource_types: &["AWS::RDS::DBInstance"],
            savings_summary: "50% off DB instance & storage ($11.68-$6,143.68/mo quantified)",
            prod_behavior: "Skipped in prod (preserves Multi-AZ standby failover in production).",
            non_prod_behavior: "Flags MultiAZ: true on non-Aurora RDS instances in non-prod.",
            sample_violation: Box::new(RdsViolation::NonProdMultiAz {
                instance_class: Some("db.t3.medium".to_string()),
                fixed_savings: Some(49.64),
            }),
        },
        RuleType::RDS_003 => RuleSpec {
            category: "Databases",
            tier_detail: "drop-in",
            resource_types: &["AWS::RDS::DBInstance", "AWS::RDS::DBCluster"],
            savings_summary: "~30.4% off RDS gp2->gp3 storage + $0 free 7d PI & 7d dev backups",
            prod_behavior: "Flags legacy StorageType: gp2 -> gp3 ($0.115 -> $0.08/GB-mo Single-AZ, $0.23 -> $0.16/GB-mo Multi-AZ); preserves prod PI & backup retention.",
            non_prod_behavior: "Flags gp2 -> gp3 storage, PerformanceInsightsRetentionPeriod > 7 (7d is free), and BackupRetentionPeriod > 7.",
            sample_violation: Box::new(RdsViolation::Gp2Storage {
                allocated_gb: Some(200),
                fixed_savings: Some(7.00),
            }),
        },
        RuleType::RDS_004 => RuleSpec {
            category: "Databases",
            tier_detail: "advisory",
            resource_types: &["AWS::RDS::DBInstance", "AWS::RDS::DBCluster"],
            savings_summary: "~4-15% off hourly RDS/Aurora compute (x86 -> Graviton db.t4g/m7g/r7g)",
            prod_behavior: "Advises migrating open-source engine (Postgres/MySQL/MariaDB/Aurora) x86 classes to Graviton (skips SQL Server/Oracle/Db2).",
            non_prod_behavior: "Advises migrating open-source engine x86 classes to Graviton (quantified without double-counting RDS-002 Multi-AZ collapse).",
            sample_violation: Box::new(RdsViolation::GravitonInstanceUpgrade {
                current_class: "db.r6i.large".to_string(),
                target_class: "db.r7g.large".to_string(),
                rate_cut_pct: 4.0,
                fixed_savings: Some(7.30),
            }),
        },
        RuleType::DDB_001 => RuleSpec {
            category: "Databases",
            tier_detail: "drop-in",
            resource_types: &[
                "AWS::DynamoDB::Table",
                "AWS::Serverless::SimpleTable",
                "AWS::ApplicationAutoScaling::ScalableTarget",
            ],
            savings_summary: "100% idle floor cut in non-prod; ~50% off static unscaled prod RCU/WCU",
            prod_behavior: "Flags static PROVISIONED tables without Application Auto Scaling targets.",
            non_prod_behavior: "Flags PROVISIONED tables in non-prod (PAY_PER_REQUEST idles at $0.00/mo).",
            sample_violation: Box::new(DynamoDbViolation::NonProdProvisioned { rcu: 5, wcu: 5 }),
        },
        RuleType::DDB_002 => RuleSpec {
            category: "Databases",
            tier_detail: "advisory",
            resource_types: &["AWS::DynamoDB::Table", "AWS::DynamoDB::GlobalTable"],
            savings_summary: "Up to 50%+ off GSI storage ($0.25/GB-mo) & write amplification",
            prod_behavior: "Advises KEYS_ONLY or INCLUDE instead of ProjectionType: ALL on GSIs.",
            non_prod_behavior: "Advises KEYS_ONLY or INCLUDE instead of ProjectionType: ALL on GSIs.",
            sample_violation: Box::new(DynamoDbViolation::GsiProjectionAll {
                index_name: Some("ByStatus".to_string()),
            }),
        },
        RuleType::DDB_003 => RuleSpec {
            category: "Databases",
            tier_detail: "drop-in",
            resource_types: &["AWS::DynamoDB::Table"],
            savings_summary: "$0.20/GB-mo saved (44.4% off table + PITR backup cost)",
            prod_behavior: "Skipped in prod (preserves 35-day Point-in-Time Recovery in production).",
            non_prod_behavior: "Flags PointInTimeRecoveryEnabled: true in non-prod.",
            sample_violation: Box::new(DynamoDbViolation::NonProdPitrEnabled),
        },
        RuleType::S3_001 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in",
            resource_types: &["AWS::S3::Bucket"],
            savings_summary: "30-80% off long-term $0.023/GB-mo S3 Standard bloat",
            prod_behavior: "Flags missing AbortIncompleteMultipartUpload and versioned buckets missing NoncurrentVersionExpiration.",
            non_prod_behavior: "Flags missing AbortIncompleteMultipartUpload and versioned buckets missing NoncurrentVersionExpiration.",
            sample_violation: Box::new(S3Violation::MissingLifecycleHygiene {
                missing_noncurrent_expiry: true,
                missing_abort_mpu: true,
            }),
        },
        RuleType::S3_002 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in",
            resource_types: &["AWS::S3::Bucket"],
            savings_summary: "Up to 99% off $0.03/10k S3-to-KMS API request charges",
            prod_behavior: "Flags aws:kms / aws:kms:dsse encrypted buckets without BucketKeyEnabled: true.",
            non_prod_behavior: "Flags aws:kms / aws:kms:dsse encrypted buckets without BucketKeyEnabled: true.",
            sample_violation: Box::new(S3Violation::KmsWithoutBucketKey {
                algorithm: "aws:kms".to_string(),
            }),
        },
        RuleType::EBS_001 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in",
            resource_types: &[
                "AWS::EC2::Volume",
                "AWS::EC2::LaunchTemplate",
                "AWS::EC2::Instance",
                "AWS::AutoScaling::LaunchConfiguration",
            ],
            savings_summary: "20% off EBS storage ($0.10 -> $0.08/GB-mo) + 3,000 baseline IOPS",
            prod_behavior: "Flags legacy gp2 volumes and block device mappings.",
            non_prod_behavior: "Flags legacy gp2 volumes and block device mappings.",
            sample_violation: Box::new(EbsViolation::Gp2Volume {
                size_gb: Some(100),
                is_template: false,
            }),
        },
        RuleType::EFS_001 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in",
            resource_types: &["AWS::EFS::FileSystem"],
            savings_summary: "Up to 92% off cold EFS files ($0.30 -> $0.016/GB-mo) + $6/MB/s-mo dev floor",
            prod_behavior: "Flags EFS FileSystems missing TransitionToIA / TransitionToArchive LifecyclePolicies; preserves prod provisioned throughput.",
            non_prod_behavior: "Flags missing IA/Archive LifecyclePolicies and non-prod ThroughputMode: provisioned ($6.00/MB/s-mo fixed).",
            sample_violation: Box::new(EfsViolation::MissingLifecyclePolicy),
        },
        RuleType::SQS_001 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in",
            resource_types: &["AWS::SQS::Queue"],
            savings_summary: ">90% off empty SQS polls ($0.40/1M) & 92-99% off SQS KMS calls",
            prod_behavior: "Flags short polling (ReceiveMessageWaitTimeSeconds: 0 on non-DLQ queues) and KMS queues with KmsDataKeyReusePeriodSeconds < 3600.",
            non_prod_behavior: "Flags short polling (ReceiveMessageWaitTimeSeconds: 0 on non-DLQ queues) and KMS queues with KmsDataKeyReusePeriodSeconds < 3600.",
            sample_violation: Box::new(SqsViolation::ShortPolling),
        },
        RuleType::KIN_001 => RuleSpec {
            category: "Storage & Queues",
            tier_detail: "drop-in (multi-shard) / advisory (ON_DEMAND)",
            resource_types: &["AWS::Kinesis::Stream"],
            savings_summary: "$10.95/mo fixed per extra non-prod shard; $47.45/mo off non-prod ON_DEMAND",
            prod_behavior: "Skipped in prod (preserves production shard capacity and ON_DEMAND burst scaling).",
            non_prod_behavior: "Flags ShardCount > 1 on PROVISIONED streams (Drop-In) and ON_DEMAND streams ($58.40 -> $10.95/mo 1-shard, Advisory).",
            sample_violation: Box::new(KinesisViolation::NonProdMultiShardProvisioned {
                shard_count: 4,
            }),
        },
        RuleType::APIGW_001 => RuleSpec {
            category: "API, Orchestration & Security",
            tier_detail: "advisory",
            resource_types: &["AWS::ApiGateway::RestApi", "AWS::Serverless::Api"],
            savings_summary: "~71.4% off API requests ($3.50/M -> $1.00/M on HTTP API v2)",
            prod_behavior: "Advises HTTP API v2 when no REST-only features (WAF, UsagePlan/ApiKey, RequestValidator, Private endpoint, Cache) are detected.",
            non_prod_behavior: "Advises HTTP API v2 when no REST-only features are detected.",
            sample_violation: Box::new(ApiGatewayViolation::RestApiToHttpApi),
        },
        RuleType::APIGW_002 => RuleSpec {
            category: "API, Orchestration & Security",
            tier_detail: "drop-in",
            resource_types: &[
                "AWS::ApiGateway::Stage",
                "AWS::ApiGateway::Deployment",
                "AWS::Serverless::Api",
            ],
            savings_summary: "$14.60-$2,774.00/mo fixed hourly API cache cluster eliminated",
            prod_behavior: "Skipped in prod (preserves production API stage caching).",
            non_prod_behavior: "Flags CacheClusterEnabled: true on non-prod API Gateway stages.",
            sample_violation: Box::new(ApiGatewayViolation::NonProdCacheCluster {
                cache_size_gb: "0.5".to_string(),
                monthly_usd: 14.60,
            }),
        },
        RuleType::SFN_001 => RuleSpec {
            category: "API, Orchestration & Security",
            tier_detail: "advisory",
            resource_types: &[
                "AWS::StepFunctions::StateMachine",
                "AWS::Serverless::StateMachine",
            ],
            savings_summary: "Up to 90%+ off state transitions ($25.00/1M -> $1.00/1M + duration)",
            prod_behavior: "Advises EXPRESS workflows for STANDARD state machines not using .waitForTaskToken, .sync jobs, or >= 5-min waits/timeouts.",
            non_prod_behavior: "Advises EXPRESS workflows for STANDARD state machines not using .waitForTaskToken, .sync jobs, or >= 5-min waits/timeouts.",
            sample_violation: Box::new(StepFunctionsViolation::StandardToExpressWorkflow),
        },
        RuleType::SEC_001 => RuleSpec {
            category: "API, Orchestration & Security",
            tier_detail: "advisory",
            resource_types: &["AWS::SecretsManager::Secret"],
            savings_summary: "$0.40/mo -> $0.00/mo fixed per static secret (+ API fees avoided)",
            prod_behavior: "Advises free SSM Parameter Store Standard (SecureString) for non-rotating, single-region secrets <= 4 KB.",
            non_prod_behavior: "Advises free SSM Parameter Store Standard (SecureString) for non-rotating, single-region secrets <= 4 KB.",
            sample_violation: Box::new(SecretsViolation::StaticSecretToSsm),
        },
        RuleType::KMS_001 => RuleSpec {
            category: "API, Orchestration & Security",
            tier_detail: "advisory",
            resource_types: &["AWS::KMS::Key"],
            savings_summary: "$1.00/mo -> $0.00/mo fixed per avoidable customer-managed KMS key",
            prod_behavior: "Flags single-service symmetric CMKs without cross-account KeyPolicy, stack exports, or key rotation.",
            non_prod_behavior: "Flags symmetric ENCRYPT_DECRYPT CMKs without cross-account KeyPolicy or custom RotationPeriodInDays.",
            sample_violation: Box::new(KmsViolation::AvoidableCustomerManagedKey {
                is_non_prod: true,
            }),
        },
    };

    RuleCatalogEntry {
        code: rule.code(),
        category: spec.category,
        title: spec.sample_violation.title(),
        confidence_tier: spec.sample_violation.confidence_tier(),
        tier_detail: spec.tier_detail,
        presets: enabled_presets_for(rule),
        resource_types: spec.resource_types.to_vec(),
        savings_summary: spec.savings_summary,
        prod_behavior: spec.prod_behavior,
        non_prod_behavior: spec.non_prod_behavior,
        pricing_math: spec.sample_violation.pricing_explanation(),
        safety_checks: spec.sample_violation.safety_checks(),
        remediation: spec.sample_violation.remediation(),
    }
}

pub fn filtered_catalog(
    preset_filter: Option<Preset>,
    tier_filter: Option<ConfidenceTier>,
) -> Vec<RuleCatalogEntry> {
    let preset_cfg = preset_filter.map(|p| {
        let mut cfg = RuleConfig::default();
        cfg.apply_preset(p);
        cfg
    });

    RuleType::iter()
        .filter(|&rule| preset_cfg.as_ref().is_none_or(|cfg| cfg.enabled(rule)))
        .map(rule_catalog_entry)
        .filter(|entry| tier_filter.is_none_or(|t| entry.confidence_tier == t))
        .collect()
}

pub fn render_rules_text(entries: &[RuleCatalogEntry]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== Cloud Cost Saver (cloud-cost-saver) — FinOps Rule Catalog ({} rules) ===\n",
        entries.len()
    ));
    out.push_str(&format!(
        "Pricing Provenance: region={} | model={} | updated={}\n\n",
        PRICING_REGION, PRICING_MODEL, PRICING_UPDATED_AT
    ));
    out.push_str(&format!(
        "{:<11} {:<10} {:<44} {}\n",
        "RULE", "TIER", "TITLE", "SAVINGS"
    ));
    out.push_str(&"-".repeat(110));
    out.push('\n');

    for entry in entries {
        out.push_str(&format!(
            "{:<11} {:<10} {:<44} {}\n",
            entry.code,
            entry.confidence_tier.badge_label(),
            entry.title,
            entry.savings_summary
        ));
    }

    out.push_str(
        "\nTip: Run 'cloud-cost-saver explain <RULE-ID>' for pricing math, prod vs non-prod behavior, safety checks, YAML diffs, and CDK hints.",
    );
    out
}

pub fn render_rules_json(entries: Vec<RuleCatalogEntry>) -> String {
    let payload = JsonRulesCatalog {
        pricing_region: PRICING_REGION,
        pricing_model: PRICING_MODEL,
        pricing_updated_at: PRICING_UPDATED_AT,
        total_rules: entries.len(),
        rules: entries,
    };
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_explain_text(entry: &RuleCatalogEntry) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== {}: {} [{}] ===\n",
        entry.code,
        entry.title,
        entry.confidence_tier.badge_label()
    ));
    out.push_str(&format!("Category:        {}\n", entry.category));
    out.push_str(&format!("Confidence Tier: {}\n", entry.tier_detail));
    out.push_str(&format!("Enabled Presets: {}\n", entry.presets.join(", ")));
    out.push_str(&format!(
        "Resources:       {}\n",
        entry.resource_types.join(", ")
    ));
    out.push_str(&format!("Savings:         {}\n", entry.savings_summary));
    out.push_str(&format!(
        "Provenance:      region={} | model={} | updated={}\n\n",
        PRICING_REGION, PRICING_MODEL, PRICING_UPDATED_AT
    ));

    out.push_str("Pricing Math:\n");
    out.push_str(&format!("  {}\n\n", entry.pricing_math));

    out.push_str("Environment Behavior:\n");
    out.push_str(&format!("  prod:     {}\n", entry.prod_behavior));
    out.push_str(&format!("  non-prod: {}\n\n", entry.non_prod_behavior));

    if !entry.safety_checks.is_empty() {
        out.push_str("Safety Prechecks:\n");
        for check in &entry.safety_checks {
            out.push_str(&format!("  - {}\n", check));
        }
        out.push('\n');
    }

    out.push_str(&format!("Actionable Fix: {}\n", entry.remediation.summary));
    out.push_str("Before (CloudFormation / SAM):\n");
    for line in entry.remediation.before_yaml.lines() {
        out.push_str(&format!("  {}\n", line));
    }
    out.push_str("After (CloudFormation / SAM):\n");
    for line in entry.remediation.after_yaml.lines() {
        out.push_str(&format!("  {}\n", line));
    }
    if !entry.remediation.cdk_hint.is_empty() {
        out.push_str(&format!(
            "\nAWS CDK Hint:\n  {}",
            entry.remediation.cdk_hint
        ));
    }

    out
}

pub fn render_explain_json(entry: &RuleCatalogEntry) -> String {
    serde_json::to_string_pretty(entry).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_41_rules_have_complete_catalog_metadata() {
        let entries = filtered_catalog(None, None);
        assert_eq!(entries.len(), 41);

        for entry in &entries {
            assert!(!entry.code.is_empty());
            assert!(!entry.title.is_empty());
            assert!(!entry.category.is_empty());
            assert!(!entry.resource_types.is_empty());
            assert!(!entry.presets.is_empty());
            assert!(!entry.savings_summary.is_empty());
            assert!(!entry.prod_behavior.is_empty());
            assert!(!entry.non_prod_behavior.is_empty());
            assert!(!entry.pricing_math.is_empty());
            assert!(!entry.remediation.summary.is_empty());
            assert!(!entry.remediation.after_yaml.is_empty());
        }
    }
}
