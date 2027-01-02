# Public AWS IaC Benchmark

Performance, parser resilience, and FinOps rule distribution benchmark for `cloud-cost-saver` across **20 public AWS SAM, AWS CloudFormation, and AWS CDK repositories** (**1,276 templates**).

## Summary

| Metric | Result |
| --- | --- |
| **Repositories Scanned** | **20** (10 AWS CDK repos + 10 AWS SAM / CloudFormation repos) |
| **Templates Discovered** | **1,276** (`1,255` valid templates analyzed; `21` upstream files with YAML syntax errors/duplicate keys skipped with warnings) |
| **Panics / Crashes** | **0** |
| **Total Wall-Clock Scan Time** | **2.40 s** (`2,398.2 ms` total — **`1.88 ms` per template**) |
| **Default (`prod`-safe) Findings** | **2,794** (`Drop-In` + `Advisory`) |
| **Default Fixed Monthly Savings** | **`$1,848.98/mo`** (`$22,187.76/yr` deterministic 730 hr/mo `us-east-1` on-demand hourly waste) |
| **Non-Prod (`-e dev`) Fixed Monthly Savings** | **`$4,528.21/mo`** (`$54,338.52/yr` when evaluated as non-production stacks) |
| **Estimated Usage Savings (`--usage-tier medium`)** | **`+$19,887.50/mo`** across compute, log ingestion/storage, API requests, and storage rules |

## Methodology

Each repository was scanned offline using a release binary (`cargo build --release` on Apple Silicon `darwin-arm64`). For AWS CDK repositories without checked-in CloudFormation artifacts, templates were synthesized first via `npx cdk synth --quiet`.

Two passes were run per repository:

```sh
# 1. Default mode (conservative prod-safe auto-classification)
cloud-cost-saver scan -t <repo> --usage-tier medium --format json --no-fail

# 2. Non-prod mode (simulating dev/staging deployment of the same templates)
cloud-cost-saver scan -t <repo> -e dev --usage-tier medium --format json --no-fail
```

## Per-Repository Results

| # | Repository | IaC Type | Templates | Scan Time | Default Findings | Fixed Savings (Default) | Fixed Savings (`-e dev`) | Est. Usage (`medium`) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `aws-samples/serverless-patterns` | SAM + CDK | 655 | 1,246.5 ms | 1,466 | `$602.16/mo` | `$1,606.05/mo` | `$10,328.00/mo` |
| 2 | `aws-cloudformation/aws-cloudformation-templates` | CFN | 300 | 498.1 ms | 288 | `$646.41/mo` | `$1,337.32/mo` | `$2,057.00/mo` |
| 3 | `cdk-patterns/serverless` | CDK | 57 | 85.0 ms | 283 | `$257.75/mo` | `$514.83/mo` | `$1,978.00/mo` |
| 4 | `aws-samples/step-functions-workflows-collection` | SAM + CDK | 89 | 116.5 ms | 324 | `$53.02/mo` | `$105.02/mo` | `$2,174.50/mo` |
| 5 | `aws-samples/serverless-samples` | SAM + CFN | 85 | 92.9 ms | 239 | `$189.67/mo` | `$600.79/mo` | `$2,082.00/mo` |
| 6 | `aws-powertools/powertools-lambda-python` | SAM | 37 | 92.8 ms | 88 | `$0.00/mo` | `$0.00/mo` | `$517.00/mo` |
| 7 | `aws-powertools/powertools-lambda-typescript` | SAM + CDK | 13 | 40.2 ms | 28 | `$0.00/mo` | `$0.00/mo` | `$157.00/mo` |
| 8 | `aws-samples/aws-cdk-examples` | CDK | 10 | 61.3 ms | 12 | `$32.85/mo` | `$131.40/mo` | `$96.50/mo` |
| 9 | `aws-samples/aws-serverless-airline-booking` (`v2`) | SAM | 7 | 13.8 ms | 25 | `$0.00/mo` | `$0.00/mo` | `$236.00/mo` |
| 10 | `aws-samples/aws-dms-deployment-using-aws-cdk` | CDK (`cdk.out`) | 5 | 47.0 ms | 2 | `$32.85/mo` | `$65.70/mo` | `$11.50/mo` |
| 11 | `tohwsw/aws-account-factory` | CDK (`*.template.json`) | 5 | 5.4 ms | 5 | `$32.85/mo` | `$65.70/mo` | `$34.00/mo` |
| 12 | `vbudilov/reactjs-cognito-starter` | CDK (`cdk.out`) | 4 | 8.1 ms | 6 | `$1.42/mo` | `$2.85/mo` | `$33.50/mo` |
| 13 | `aws-samples/ec2-cluster-for-unreal-swarms` | CDK | 2 | 4.7 ms | 1 | `$0.00/mo` | `$32.85/mo` | `$11.50/mo` |
| 14 | `aws-samples/amazon-kinesis-analytics-streaming-etl` | CDK (`cdk.out`) | 1 | 6.7 ms | 12 | `$0.00/mo` | `$0.00/mo` | `$79.00/mo` |
| 15 | `aws-samples/aws-saas-factory-eks-saas-workshop` | CDK | 1 | 16.1 ms | 6 | `$0.00/mo` | `$32.85/mo` | `$33.00/mo` |
| 16 | `aws-samples/powertools-for-aws-lambda-workshop` | SAM | 1 | 6.0 ms | 4 | `$0.00/mo` | `$0.00/mo` | `$22.00/mo` |
| 17 | `aws-samples/aws-incident-response-playbooks-workshop` | CDK (`cdk.out`) | 1 | 7.4 ms | 2 | `$0.00/mo` | `$0.00/mo` | `$23.00/mo` |
| 18 | `aws-samples/trading-latency-benchmark` | CDK | 1 | 17.7 ms | 2 | `$0.00/mo` | `$32.85/mo` | `$11.00/mo` |
| 19 | `aws-samples/sample-mobile-ai-assistant` | CDK | 1 | 12.6 ms | 1 | `$0.00/mo` | `$0.00/mo` | `$3.00/mo` |
| 20 | `aws-samples/dify-aws-tool` | CDK | 1 | 19.4 ms | 0 | `$0.00/mo` | `$0.00/mo` | `$0.00/mo` |
| **Total** | **20 Public Repositories** | **SAM / CFN / CDK** | **1,276** | **2,398.2 ms** | **2,794** | **`$1,848.98/mo`** | **`$4,528.21/mo`** | **`$19,887.50/mo`** |

## Findings Breakdown by Rule

| Rule ID | Category | Default (`prod`-safe) | Non-Prod (`-e dev`) | Notes |
| --- | --- | ---: | ---: | --- |
| `LAMBDA-001` | Unbounded auto-created Lambda log groups | 884 | 884 | Functions omitting an explicit `AWS::Logs::LogGroup` with retention or custom `LoggingConfig` (`$0.03/GB-mo` retained indefinitely). |
| `LAMBDA-002` | `x86_64` -> Graviton2 `arm64` (20% off) | 862 | 862 | Functions using default `x86_64` instead of `Architectures: [arm64]`. |
| `CW-003` | `STANDARD` -> `INFREQUENT_ACCESS` logs (50% off) | 254 | 254 | Explicit log groups with no Metric Filters, Subscription Filters, or KMS CMKs eligible for `INFREQUENT_ACCESS` (`$0.50/GB` -> `$0.25/GB`). |
| `S3-001` | S3 `AbortIncompleteMultipartUpload` / version expiry | 243 | 243 | Buckets missing `AbortIncompleteMultipartUpload` or versioned buckets missing `NoncurrentVersionExpiration`. |
| `APIGW-001` | REST API v1 -> HTTP API v2 (~71% off) | 133 | 133 | REST APIs (`$3.50/M` requests) using no REST-only features (WAF, Usage Plans, API Keys, Request Validators, Private endpoints, Stage Caching). |
| `DDB-001` | Static Provisioned DynamoDB -> On-Demand / Auto-Scaled | 107 | 107 | Hardcoded `PROVISIONED` capacity (including `AWS::Serverless::SimpleTable` 5/5 RCU/WCU defaults = `$2.85/mo`) without Application Auto Scaling. |
| `VPC-001` | Multi-AZ & Non-Prod NAT Gateways (`$32.85/mo` each) | 49 | 105 | Multi-AZ NAT Gateways in `prod` (e.g., 2–3 NAT Gateways from `new ec2.Vpc()` defaults) and all NAT Gateways in `non-prod`. |
| `CW-002` | Explicit Log Group missing `RetentionInDays` | 58 | 58 | Explicit `AWS::Logs::LogGroup` resources with no retention policy. |
| `LAMBDA-004` | Async Lambda `MaximumRetryAttempts` > 0 | 51 | 51 | Async-triggered functions relying on default retries. |
| `SEC-001` | Static Secrets Manager secret -> free SSM Parameter | 48 | 48 | Non-rotating secrets (`$0.40/mo` each) with no `RotationSchedule`, multi-region replicas, or resource policy. |
| `VPC-002` | Non-Prod Interface VPC Endpoints (`$7.30/mo` per ENI) | 3 | 45 | 3 templates auto-detected as `non-prod` from template stage parameters in default mode; 45 Interface endpoints flagged under `-e dev`. |
| `LAMBDA-008` | VPC Lambda without S3/DynamoDB Gateway Endpoint | 34 | 34 | VPC-attached Lambdas in templates with no free S3/DynamoDB Gateway Endpoints (`$0.045/GB` NAT data processing). |
| `DDB-002` | DynamoDB GSI `ProjectionType: ALL` | 30 | 30 | Full-attribute GSI projections duplicating base table storage and writes. |
| `EBS-001` | Legacy `gp2` -> `gp3` EBS volumes (20% off) | 15 | 15 | Legacy `gp2` EBS volumes and LaunchTemplates (`$0.10` -> `$0.08/GB-mo`). Templates already using Graviton + `gp3` (e.g., `dify-aws-tool`) produced 0 findings. |
| `LAMBDA-006` | `POWERTOOLS_LOGGER_LOG_EVENT: true` | 13 | 13 | Functions logging full raw event payloads on every invocation. |
| `DDB-003` | Non-Prod DynamoDB PITR (`$0.20/GB-mo`) | 0 | 11 | Silent in default `prod`-safe mode; 11 tables flagged under `-e dev`. |
| `LAMBDA-005` | Verbose `POWERTOOLS_LOG_LEVEL: DEBUG` | 6 | 6 | Hardcoded `DEBUG` log levels in template environment variables. |
| `CW-001` | `RetentionInDays` > 30 days | 4 | 4 | Log groups with 90–365 day retention policies exceeding the default 30-day threshold. |
| `APIGW-002` | Non-Prod API Gateway Cache Cluster (`$14.60+/mo`) | 0 | 2 | Silent in default `prod`-safe mode; 2 stage cache clusters flagged under `-e dev`. |
| `RDS-001` | Non-Prod Aurora Serverless v2 `MinCapacity > 0` | 0 | 1 | Silent in default `prod`-safe mode; caught `0.5` ACU (`$43.80/mo` idle floor) under `-e dev`. |

## Real-World CloudFormation & Monorepo Compatibility

Scanning large multi-project repositories exercises edge cases outside standard CloudFormation specifications. `cloud-cost-saver` handles these patterns without failing directory scans:

- **YAML Short Tags Across All Sections:** Supports `!Ref`, `!Select`, `!ValueOf`, and `Fn::*` tags inside `Rules`, `Outputs`, `Metadata`, `Parameters`, and `Globals` in addition to `Resources`.
- **CloudFormation Macros & Language Extensions:** Tolerates `AWS::LanguageExtensions` loop keys (`Fn::ForEach::*`) and macro resource types (such as `Rain::Module` mappings).
- **Template Generators & Partial Syntax Errors:** Automatically skips unrendered Cookiecutter/Jinja template scaffolds (`{{cookiecutter...}}`, `{% ... %}`) and `serverless.yml` files. During multi-template directory scans, malformed YAML files emit a `stderr` warning without aborting remaining templates in the repository.
