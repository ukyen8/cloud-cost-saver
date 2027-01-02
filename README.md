# Cloud Cost Saver (`cloud-cost-saver`)

A fast, offline Rust FinOps CLI for **AWS CloudFormation**, **AWS SAM**, and synthesized **AWS CDK (`cdk.out/`)** templates that quantifies monthly **`$/mo`** and **`%` unit-rate** cloud savings with actionable IaC fixes.

> **Note**: Actively developed. See [docs/ROADMAP.md](docs/ROADMAP.md) for upcoming milestones.

## Features

- **Zero-Config `cloud-cost-saver scan` **: Run `cloud-cost-saver scan` with zero flags—automatically discovers `cdk.out/*.template.json` first, or `template.yaml`/`template.yml` + `./samconfig.toml` in your working directory, with multi-stack CDK cross-stack awareness.
- **Auto `prod` vs `non-prod` Environment Intelligence**: Infers `non-prod` (`dev`, `qa`, `uat`, `staging`, `test`, `sandbox`) vs `prod` (`prod`, `prd`, `live`) from `samconfig.toml`, `-e`, CDK stack names, and template parameters—catching non-prod NAT Gateways, VPC Flow Logs, CloudFront `PriceClass_All`, WAFv2 WebACLs, multi-shard/`ON_DEMAND` Kinesis streams, Fargate On-Demand (`FARGATE_SPOT`), Multi-AZ RDS/ElastiCache/OpenSearch, EFS provisioned throughput, Aurora idle ACUs, redundant ALBs, API cache clusters, and PITR without noisy false positives on production stacks.
- **41 FinOps Rules Across `Drop-In` & `Advisory` Tiers**: Surfaces all 40 direct cost-saving rules out of the box. Zero-brainer **Drop-In Wins** fail CI by default (`exit 1`), while precondition-dependent **Architecture Advisories** (`arm64` Lambda/Fargate, Graviton RDS/cache/search, Step Functions `EXPRESS`, `FARGATE_SPOT`, `EventSourceMapping` batch/filtering, `INFREQUENT_ACCESS` logs, `REST` -> `HTTP API`, single-service KMS CMKs, static Secrets Manager secrets) appear in reports without blocking CI unless `--preset strict` is passed.
- **Offline `rules` & `explain <RULE-ID>` Catalog + CDK Authoring Source Mapping**: Inspect pricing formulas, `prod` vs `non-prod` behavior, safety preconditions, YAML diffs, and CDK hints offline via `cloud-cost-saver rules` and `cloud-cost-saver explain <RULE-ID>`. Automatically maps synthesized CDK findings back to authoring TypeScript/Python construct files (`lib/*.ts:line`, `infra/*.py:line`) when `cdk.out/tree.json`, `manifest.json`, or `aws:cdk:metadata` traces are present, and warns on stale/unused `# cloud-cost-saver-ignore` directives.
- **Codebase-Aware AI Agent Skill (`skills/cloud-cost-saver`)**: Install via `npx skills add ukyen8/cloud-cost-saver` in Claude Code, Antigravity, Cursor, or Codex—bootstraps a collision-safe, SHA-256-verified prebuilt `cloud-cost-saver` binary automatically (no Rust toolchain required), verifies `safety_checks` against your `Dockerfile`/`package.json`/`Cargo.toml`/ASL/CDK source, and patches CDK constructs or `template.yaml` on approval.
- **Quantified Savings & Transparent Pricing Provenance**: Executive Savings Summary rolls up deterministic fixed `$/mo` savings, transparent AWS unit-rate `%` deltas, optional `--usage-tier <low|medium|high>` monthly estimates, pricing provenance (`pricing_region: "us-east-1"`, `pricing_model: "on-demand-730h"`, `pricing_updated_at`), safety preconditions, before/after YAML diffs, and AWS CDK construct hints across Text, JSON (`schema_version: "1.0"`), and interactive HTML reports.
- **Battle-Tested at Scale**: Benchmarked across [20 public AWS SAM, CloudFormation, and CDK repositories (1,276 templates)](docs/benchmarks/public-repo-benchmark.md) in **2.40 seconds** (`1.88 ms/template`) with **0 crashes**.

## Installation

### Option 1: AI Coding Agent Skill (Zero-Rust Bootstrap)

Install the official `cloud-cost-saver` skill for Claude Code, Antigravity, Cursor, or Codex. On first run, the skill automatically fetches, SHA-256-verifies, and caches the prebuilt `cloud-cost-saver` release binary for your OS/CPU:

```sh
npx skills add ukyen8/cloud-cost-saver
```

Then ask your agent: *"Run cloud-cost-saver on this repo, verify safety checks in our app code, and show ranked monthly savings."*

### Option 2: Download Standalone Binary

Download the latest binary for your operating system (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, `windows-amd64.exe`) from the [Releases](https://github.com/ukyen8/cloud-cost-saver/releases) page, rename it to `cloud-cost-saver` (`cloud-cost-saver.exe` on Windows), and place it on your `PATH`.

### Option 3: Build from Source

```sh
git clone https://github.com/ukyen8/cloud-cost-saver.git
cd cloud-cost-saver
cargo build --release
# Builds binary `target/release/cloud-cost-saver`
```

## Usage

### Zero-Config Scan (CDK, SAM, or CloudFormation)

```sh
# In an AWS CDK repo:
npx cdk synth --quiet
cloud-cost-saver scan

# In an AWS SAM or CloudFormation repo (auto-loads template.yaml + samconfig.toml):
cloud-cost-saver scan
```

### Offline Rule Catalog & Deep Rule Explanations

```sh
# List all 41 FinOps rules (optionally filtered by --preset or --tier, in text or json):
cloud-cost-saver rules
cloud-cost-saver rules --tier drop-in
cloud-cost-saver rules --format json

# Inspect full pricing math, prod vs non-prod behavior, safety checks, YAML diff, and CDK hint:
cloud-cost-saver explain S3-002
cloud-cost-saver explain SFN-001 --format json
```

### Quantified Savings with Usage-Tier Estimates & HTML/JSON Reports

```sh
cloud-cost-saver scan --usage-tier medium --format html --no-fail > report.html
cloud-cost-saver scan -t cdk.out/ --usage-tier high --format json --no-fail
```

### Exit-Code Contract

`cloud-cost-saver` uses distinct, CI-friendly exit codes:

| Exit Code | Meaning |
|-----------|---------|
| `0` | Clean scan (no blocking findings, or `--no-fail` passed), or `rules` / `explain` / `--help` / `--version` |
| `1` | Blocking cost optimization findings detected (`Drop-In` findings by default; `Drop-In` + `Advisory` in `--preset strict`) |
| `2` | CLI usage error, I/O failure, template/`samconfig.toml` parse error, or unknown rule ID |

### Agent-Ready `--format json` Contract (`schema_version: "1.0"`)

`cloud-cost-saver scan --format json` emits a self-describing JSON payload (`{ schema_version, tool_version, pricing_region, pricing_model, pricing_updated_at, summary, findings, unused_suppressions? }`) where every finding uniformly exposes `code`, `title`, `confidence_tier` (`"drop-in"` | `"advisory"`), `environment`, `environment_tier` (`"prod"` | `"non-prod"`), `resource`, `resource_id`, `resource_type`, `cdk_path`, `source_location` (authoring `lib/*.ts:line` / `infra/*.py:line` when CDK trace metadata is available), `file`, `line` (1-indexed), `fixed_monthly_savings_usd`, `estimated_usage_monthly_savings_usd`, `rate_reduction_percent`, `unit_rate_delta`, `pricing_explanation`, `safety_checks`, and `remediation` (`summary`, `before_yaml`, `after_yaml`, `cdk_hint`).

### `scan` CLI Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--template` | `-t` | Path to a YAML/JSON template file or directory (auto-discovers `cdk.out/` or `template.yaml` when omitted) | Auto-discover |
| `--samconfig` | `-s` | Path to `samconfig.toml` (auto-discovered in working directory when `-t` is omitted) | Auto-discover |
| `--environment` | `-e` | Override environment name (auto-classified into `prod` vs `non-prod`) | Auto / `default` |
| `--format` | | Output format (`text`, `json`, `html`) | `text` |
| `--preset` | | Rule preset (`minimal`, `recommended`, `strict`) | `recommended` |
| `--usage-tier` | | Optional workload tier (`low`, `medium`, `high`) for ballpark `$/mo` estimates on usage-based rules | None |
| `--ignore` | | Rule IDs to ignore (comma-separated or repeated, e.g., `LAMBDA-002,CW-003`) | None |
| `--no-fail` | | Report-only mode: always exit `0` even if blocking `Drop-In` findings exist | `false` |

## Presets & Confidence Tiers

- **`recommended`** *(default)*: Enables all 40 direct cost-saving rules (`Drop-In` + `Advisory`). Only `Drop-In` findings fail CI (`exit 1`); `Advisory` findings are non-blocking. `$0`-savings tag governance (`LAMBDA-003`) remains off.
- **`minimal`**: Enables `Drop-In` cost-leak rules only, hiding `Advisory` suggestions.
- **`strict`**: Enables all 41 rules (including `LAMBDA-003` `CostCenter` tags and 14-day `CW-001` retention) and treats `Advisory` findings as CI-blocking (`exit 1`).

## Inline & CDK Suppressions

Stale or unknown `# cloud-cost-saver-ignore` directives that no longer match any active finding emit a non-blocking `Warning: Unused suppression directive ...` on `stderr` so inline suppressions never rot silently.

> The short forms `# ccs-ignore:`, `# ccs-ignore-file:`, and `addMetadata('ccs', ...)` are accepted as aliases.

### YAML Inline Comments

```yaml
# cloud-cost-saver-ignore-file: CW-003

Resources:
  # cloud-cost-saver-ignore: LAMBDA-002 -- native x86 binary dependency
  LegacyFunction:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
```

### AWS CDK / CloudFormation Metadata

```ts
(fn.node.defaultChild as cdk.CfnResource).addMetadata('cloud-cost-saver', {
  ignore: [{ id: 'LAMBDA-002', reason: 'Requires x86_64 native dependency' }],
});
```

## Rules Catalog (41 Rules)

### Containers, Cache, Search & Registry (`ECS`, `ECR`, `CACHE`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `ECS-001` | `Advisory` | **~20% off** Fargate vCPU & RAM | Recommends AWS Graviton2 (`ARM64`) over `X86_64` on Linux `AWS::ECS::TaskDefinition` Fargate tasks. |
| `ECS-002` | `Advisory` | **Up to ~70% off** non-prod Fargate | Flags non-prod `AWS::ECS::Service` Fargate workloads using On-Demand `FARGATE` instead of `FARGATE_SPOT`. |
| `ECR-001` | `Drop-In` | **50–90% off** `$0.10/GB-mo` image bloat | Flags `AWS::ECR::Repository` resources missing an image expiration `LifecyclePolicy`. |
| `CACHE-001` | `Drop-In` (non-prod) / `Advisory` (Graviton) | **50–80%+ off** non-prod / **~10–12% off** Graviton | Flags non-prod Multi-AZ / multi-replica `ElastiCache` and multi-node / dedicated-master `OpenSearch` clusters, plus legacy x86 -> Graviton (`r7g`/`m7g`/`c7g`/`t4g`) node families. |

### Networking, Edge & Load Balancers (`VPC`, `CF`, `ELB`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `VPC-001` | `Drop-In` (non-prod) / `Advisory` (prod) | `~$32.85/mo` per NAT + `$0.045/GB` | Flags multi-AZ NAT Gateways in prod (e.g., 3-AZ CDK default = `~$98.55/mo`) and any NAT Gateway in non-prod. |
| `VPC-002` | `Advisory` | `~$7.30/mo` per AZ/subnet | Flags fixed-hourly `Interface` VPC Endpoints in non-prod (ignores free S3/DynamoDB `Gateway` endpoints). |
| `VPC-003` | `Drop-In` | `$3.65/mo` (`$0.005/hr`) per IPv4 | Flags unattached `AWS::EC2::EIP` resources and avoidable RDS `PubliclyAccessible: true` public IPv4 charges. |
| `VPC-004` | `Drop-In` | **~89% off** (`$0.50` -> `$0.05/GB`) / **100%** non-prod | Flags `AWS::EC2::FlowLog` shipping to `cloud-watch-logs` instead of `s3`, or enabled on non-prod VPCs. |
| `CF-001` | `Drop-In` (CloudFront) / `Advisory` (WAFv2) | **~25% off** CDN egress + `$5.00+/mo` per WebACL | Flags non-prod `AWS::CloudFront::Distribution` using `PriceClass_All`/`200` -> `PriceClass_100` and non-prod `AWS::WAFv2::WebACL` fixed floors (`$5 + $1/rule`). |
| `ELB-001` | `Advisory` | `~$16.43–$18.25/mo` fixed floor | Flags legacy Classic Load Balancers (`AWS::ElasticLoadBalancing::LoadBalancer`) and redundant non-prod ALBs (`>1` ALB across non-prod stacks or Lambda-only ALBs). |

### Databases (`RDS` & `DynamoDB`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `RDS-001` | `Drop-In` | `~$43.80/mo` per `0.5` ACU | Flags Aurora Serverless v2 `MinCapacity > 0` in non-prod when no `RDS::DBProxy` blocks auto-pause to `0` ACU. |
| `RDS-002` | `Drop-In` | **50% off** DB instance & storage | Flags `MultiAZ: true` on `AWS::RDS::DBInstance` in non-prod (quantified across `t2/t3/t4g/m4/m5/m6i/m6g/m7i/m7g/r4/r5/r6i/r6g/r7i/r7g`). |
| `RDS-003` | `Drop-In` | **~30.4% off** storage (`$0.115` -> `$0.08/GB-mo`) + free 7d PI | Flags legacy RDS `StorageType: gp2` -> `gp3`, plus non-prod `PerformanceInsightsRetentionPeriod > 7` (7d is free) and `BackupRetentionPeriod > 7`. |
| `RDS-004` | `Advisory` | **~4–15% off** hourly DB compute | Recommends Graviton (`db.t4g/m7g/r7g`) over x86 (`db.t2/t3/m4/m5/m6i/m7i/r4/r5/r6i/r7i`) on open-source RDS/Aurora engines. |
| `DDB-001` | `Drop-In` | `~$2.85+/mo` per table / **50% off** | Flags `PROVISIONED` DynamoDB tables in non-prod (`PAY_PER_REQUEST` idles at `$0/mo`) or static `PROVISIONED` in prod without Auto Scaling. |
| `DDB-002` | `Advisory` | **Up to 50%+ off** GSI storage/writes | Flags GSIs with `ProjectionType: ALL` where `KEYS_ONLY` or `INCLUDE` avoids full item duplication. |
| `DDB-003` | `Drop-In` | `$0.20/GB-mo` (**44% off** storage+backup) | Flags `PointInTimeRecoveryEnabled: true` in non-prod environments. |

### Storage, Queues & Streams (`S3`, `EBS`, `EFS`, `SQS`, `KIN`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `S3-001` | `Drop-In` | **30–80% off** long-term S3 bloat | Flags versioned buckets missing `NoncurrentVersionExpiration` and buckets missing `AbortIncompleteMultipartUpload`. |
| `S3-002` | `Drop-In` | **Up to 99% off** `$0.03/10k` KMS calls | Flags KMS-encrypted S3 buckets (`aws:kms` / `aws:kms:dsse`) missing `BucketKeyEnabled: true`. |
| `EBS-001` | `Drop-In` | **20% off** (`$0.10` -> `$0.08/GB-mo`) | Flags legacy `gp2` EBS volumes, EC2 instances, and launch templates (`gp3` drop-in). |
| `EFS-001` | `Drop-In` | **Up to 92% off** (`$0.30` -> `$0.016/GB-mo`) + `$6/MB/s-mo` | Flags `AWS::EFS::FileSystem` missing IA/Archive `LifecyclePolicies` and non-prod `ThroughputMode: provisioned`. |
| `SQS-001` | `Drop-In` | **>90% off** empty polls & **92–99% off** KMS calls | Flags active SQS queues with short polling (`ReceiveMessageWaitTimeSeconds: 0` -> `20`s) and KMS queues with `KmsDataKeyReusePeriodSeconds < 3600`. |
| `KIN-001` | `Drop-In` (multi-shard) / `Advisory` (`ON_DEMAND`) | `$10.95/mo` per extra shard / `$47.45/mo` off `ON_DEMAND` | Flags non-prod multi-shard `PROVISIONED` Kinesis streams and non-prod `ON_DEMAND` streams (`$58.40/mo` floor vs `$10.95/mo` 1-shard). |

### API, Orchestration & Security (`APIGW`, `SFN`, `SEC`, `KMS`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `APIGW-001` | `Advisory` | **~71% off** (`$3.50/M` -> `$1.00/M`) | Flags REST APIs (`RestApi` / `Serverless::Api`) not using REST-only features (WAF, API Keys/Usage Plans, Request Validators, Private endpoints, Caching). |
| `APIGW-002` | `Drop-In` | `$14.60–$2,774/mo` fixed | Flags `CacheClusterEnabled: true` on API Gateway stages/deployments in non-prod. |
| `SFN-001` | `Advisory` | **Up to 90%+ off** (`$25/M` -> `$1/M` + duration) | Flags `STANDARD` Step Functions StateMachines eligible for `EXPRESS` workflows (statically skipping `.waitForTaskToken`, `.sync` jobs, and `>= 5 min` waits/timeouts). |
| `SEC-001` | `Advisory` | `$0.40/mo` -> `$0.00/mo` per secret | Flags non-rotating Secrets Manager secrets eligible for free SSM Parameter Store Standard (`SecureString`). |
| `KMS-001` | `Advisory` | `$1.00/mo` -> `$0.00/mo` per key | Flags non-prod or single-service symmetric `AWS::KMS::Key` CMKs without cross-account principals, exports, or custom rotation. |

### Compute & Logging (`LAMBDA` & `CW`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `LAMBDA-001` | `Drop-In` | Caps unbounded `$0.03/GB-mo` logs | Ensures Lambda functions declare an explicit Log Group with retention. |
| `LAMBDA-002` | `Advisory` | **20% off** compute (`arm64`) | Recommends AWS Graviton2 (`arm64`) over `x86_64`. |
| `LAMBDA-003` | `Advisory` *(opt-in)* | `$0` direct (cost attribution) | Checks required cost-allocation tags in `--preset strict`. |
| `LAMBDA-004` | `Drop-In` | **Up to 67% off** failure retries | Flags async invocation `MaximumRetryAttempts` exceeding threshold. |
| `LAMBDA-005` | `Drop-In` | **~60% off** `$0.50/GB` log volume | Flags overly verbose `POWERTOOLS_LOG_LEVEL` settings. |
| `LAMBDA-006` | `Drop-In` | **~50% off** `$0.50/GB` log volume | Flags `POWERTOOLS_LOGGER_LOG_EVENT: true`. |
| `LAMBDA-007` | `Drop-In` | **Up to 80% off** sampled debug logs | Flags `POWERTOOLS_LOGGER_SAMPLE_RATE` above threshold (`0.1`). |
| `LAMBDA-008` | `Advisory` | `$0.045/GB` -> `$0.00/GB` NAT transfer | Flags VPC-attached Lambdas missing S3/DynamoDB Gateway Endpoints (multi-stack & imported-VPC aware). |
| `LAMBDA-009` | `Drop-In` | **~50% off** `$0.015/GB-hr` idle PC | Flags static Provisioned Concurrency without Application Auto Scaling. |
| `LAMBDA-010` | `Advisory` | **40–60% off** per-record & filtered invocations | Flags `AWS::Lambda::EventSourceMapping` (and SAM stream/queue events) with `BatchSize: 1` or missing free `FilterCriteria`. |
| `CW-001` | `Drop-In` | Proportional `$0.03/GB-mo` cut | Flags Log Groups whose `RetentionInDays` exceeds threshold (`30`d default, `14`d strict). |
| `CW-002` | `Drop-In` | Caps unbounded `$0.03/GB-mo` logs | Flags Log Groups omitting `RetentionInDays`. |
| `CW-003` | `Advisory` | **50% off** (`$0.50` -> `$0.25/GB`) | Recommends `INFREQUENT_ACCESS` log class over `STANDARD` where supported. |

## License

MIT License.
