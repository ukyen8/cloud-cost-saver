# Cloud Cost Saver (`cloud-cost-saver` / `ccs`)

A fast, offline Rust FinOps CLI for **AWS CloudFormation**, **AWS SAM**, and synthesized **AWS CDK (`cdk.out/`)** templates that quantifies monthly **`$/mo`** and **`%` unit-rate** cloud savings with actionable IaC fixes.

> **Note**: Actively developed. See [docs/ROADMAP.md](docs/ROADMAP.md) for upcoming milestones.

## Features

- **Zero-Config `cloud-cost-saver scan` (`ccs scan` alias)**: Run `cloud-cost-saver scan` (or `ccs scan`) with zero flags—automatically discovers `cdk.out/*.template.json` first, or `template.yaml`/`template.yml` + `./samconfig.toml` in your working directory, with multi-stack CDK cross-stack awareness.
- **Auto `prod` vs `non-prod` Environment Intelligence**: Infers `non-prod` (`dev`, `qa`, `uat`, `staging`, `test`, `sandbox`) vs `prod` (`prod`, `prd`, `live`) from `samconfig.toml`, `-e`, CDK stack names, and template parameters—catching non-prod NAT Gateways, Fargate On-Demand (`FARGATE_SPOT`), Multi-AZ RDS/ElastiCache/OpenSearch, Aurora idle ACUs, redundant ALBs, API cache clusters, and PITR without noisy false positives on production stacks.
- **`Drop-In` vs `Advisory` Confidence Tiers**: Surfaces all 28 direct cost-saving rules out of the box. Zero-brainer **Drop-In Wins** fail CI by default, while precondition-dependent **Architecture Advisories** (`arm64` Lambda/Fargate, `FARGATE_SPOT`, Graviton cache/search, `INFREQUENT_ACCESS` logs, `REST` -> `HTTP API`) appear in reports without blocking CI unless `--preset strict` is passed.
- **Codebase-Aware AI Agent Skill (`skills/cloud-cost-saver`)**: Install via `npx skills add ukyen8/cloud-cost-saver` in Claude Code, Antigravity, Cursor, or Codex—bootstraps a collision-safe, SHA-256-verified prebuilt `cloud-cost-saver` binary automatically (no Rust toolchain required), verifies `safety_checks` against your `Dockerfile`/`package.json`/`Cargo.toml`/CDK source, and patches CDK constructs or `template.yaml` on approval.
- **Quantified Savings & Transparent Pricing Provenance**: Executive Savings Summary rolls up deterministic fixed `$/mo` savings, transparent AWS unit-rate `%` deltas, optional `--usage-tier <low|medium|high>` monthly estimates, pricing provenance (`pricing_region: "us-east-1"`, `pricing_model: "on-demand-730h"`, `pricing_updated_at`), safety preconditions, before/after YAML diffs, and AWS CDK construct hints across Text, JSON (`schema_version: "1.0"`), and interactive HTML reports.
- **Battle-Tested at Scale**: Benchmarked across [20 public AWS SAM, CloudFormation, and CDK repositories (1,276 templates)](docs/benchmarks/public-repo-benchmark.md) in **2.40 seconds** (`1.88 ms/template`) with **0 crashes**.
- **Full Intrinsic Resolution**: Evaluates `!Ref`, `!FindInMap`, `!If`, `!Equals`, `!Not`, `!And`, `!Or`, and long `Fn::*` intrinsics across `Globals`, `Conditions`, and `Resources`.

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
# Builds primary binary `target/release/cloud-cost-saver` and alias `target/release/ccs`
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

### Quantified Savings with Usage-Tier Estimates & HTML/JSON Reports

```sh
cloud-cost-saver scan --usage-tier medium --format html --no-fail > report.html
cloud-cost-saver scan -t cdk.out/ --usage-tier high --format json --no-fail
```

### Agent-Ready `--format json` Contract (`schema_version: "1.0"`)

`cloud-cost-saver scan --format json` emits a self-describing JSON payload (`{ schema_version, tool_version, pricing_region, pricing_model, pricing_updated_at, summary, findings }`) where every finding uniformly exposes `code`, `title`, `confidence_tier` (`"drop-in"` | `"advisory"`), `environment`, `environment_tier` (`"prod"` | `"non-prod"`), `resource`, `resource_id`, `resource_type`, `cdk_path`, `file`, `line` (1-indexed), `fixed_monthly_savings_usd`, `estimated_usage_monthly_savings_usd`, `rate_reduction_percent`, `unit_rate_delta`, `pricing_explanation`, `safety_checks`, and `remediation` (`summary`, `before_yaml`, `after_yaml`, `cdk_hint`).

### CLI Options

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

- **`recommended`** *(default)*: Enables all 28 direct cost-saving rules (`Drop-In` + `Advisory`). Only `Drop-In` findings fail CI; `Advisory` findings are non-blocking. `$0`-savings tag governance (`LAMBDA-003`) remains off.
- **`minimal`**: Enables `Drop-In` cost-leak rules only, hiding `Advisory` suggestions.
- **`strict`**: Enables all 29 rules (including `LAMBDA-003` `CostCenter` tags and 14-day `CW-001` retention) and treats `Advisory` findings as CI-blocking.

## Inline & CDK Suppressions

### YAML Inline Comments

```yaml
# ccs-ignore-file: CW-003

Resources:
  # ccs-ignore: LAMBDA-002 -- native x86 binary dependency
  LegacyFunction:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler
```

### AWS CDK / CloudFormation Metadata

```ts
(fn.node.defaultChild as cdk.CfnResource).addMetadata('ccs', {
  ignore: [{ id: 'LAMBDA-002', reason: 'Requires x86_64 native dependency' }],
});
```

## Rules Catalog (29 Rules)

### Containers, Cache & Search (`ECS` & `CACHE`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `ECS-001` | `Advisory` | **~20% off** Fargate vCPU & RAM | Recommends AWS Graviton2 (`ARM64`) over `X86_64` on Linux `AWS::ECS::TaskDefinition` Fargate tasks. |
| `ECS-002` | `Advisory` | **Up to ~70% off** non-prod Fargate | Flags non-prod `AWS::ECS::Service` Fargate workloads using On-Demand `FARGATE` instead of `FARGATE_SPOT`. |
| `CACHE-001` | `Drop-In` (non-prod) / `Advisory` (Graviton) | **50–80%+ off** non-prod / **~10–12% off** Graviton | Flags non-prod Multi-AZ / multi-replica `ElastiCache` and multi-node / dedicated-master `OpenSearch` clusters, plus legacy x86 -> Graviton (`r7g`/`m7g`/`c7g`/`t4g`) node families. |

### Networking & Load Balancers (`VPC` & `ELB`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `VPC-001` | `Drop-In` (non-prod) / `Advisory` (prod) | `~$32.85/mo` per NAT + `$0.045/GB` | Flags multi-AZ NAT Gateways in prod (e.g., 3-AZ CDK default = `~$98.55/mo`) and any NAT Gateway in non-prod. |
| `VPC-002` | `Advisory` | `~$7.30/mo` per AZ/subnet | Flags fixed-hourly `Interface` VPC Endpoints in non-prod (ignores free S3/DynamoDB `Gateway` endpoints). |
| `VPC-003` | `Drop-In` | `$3.65/mo` (`$0.005/hr`) per IPv4 | Flags unattached `AWS::EC2::EIP` resources and avoidable RDS `PubliclyAccessible: true` public IPv4 charges. |
| `ELB-001` | `Advisory` | `~$16.43–$18.25/mo` fixed floor | Flags legacy Classic Load Balancers (`AWS::ElasticLoadBalancing::LoadBalancer`) and redundant non-prod ALBs (`>1` ALB across non-prod stacks or Lambda-only ALBs). |

### Databases (`RDS` & `DynamoDB`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `RDS-001` | `Drop-In` | `~$43.80/mo` per `0.5` ACU | Flags Aurora Serverless v2 `MinCapacity > 0` in non-prod when no `RDS::DBProxy` blocks auto-pause to `0` ACU. |
| `RDS-002` | `Drop-In` | **50% off** DB instance & storage | Flags `MultiAZ: true` on `AWS::RDS::DBInstance` in non-prod (quantified across `t3/t4g/m5/m6i/m6g/m7i/m7g/r5/r6i/r6g/r7i/r7g` `micro`–`16xlarge`). |
| `DDB-001` | `Drop-In` | `~$2.85+/mo` per table / **50% off** | Flags `PROVISIONED` DynamoDB tables in non-prod (`PAY_PER_REQUEST` idles at `$0/mo`) or static `PROVISIONED` in prod without Auto Scaling. |
| `DDB-002` | `Advisory` | **Up to 50%+ off** GSI storage/writes | Flags GSIs with `ProjectionType: ALL` where `KEYS_ONLY` or `INCLUDE` avoids full item duplication. |
| `DDB-003` | `Drop-In` | `$0.20/GB-mo` (**44% off** storage+backup) | Flags `PointInTimeRecoveryEnabled: true` in non-prod environments. |

### API, Storage & Secrets (`APIGW`, `S3`, `EBS`, `SEC`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `APIGW-001` | `Advisory` | **~71% off** (`$3.50/M` -> `$1.00/M`) | Flags REST APIs (`RestApi` / `Serverless::Api`) not using REST-only features (WAF, API Keys/Usage Plans, Request Validators, Private endpoints, Caching). |
| `APIGW-002` | `Drop-In` | `$14.60–$2,774/mo` fixed | Flags `CacheClusterEnabled: true` on API Gateway stages/deployments in non-prod. |
| `S3-001` | `Drop-In` | **30–80% off** long-term S3 bloat | Flags versioned buckets missing `NoncurrentVersionExpiration` and buckets missing `AbortIncompleteMultipartUpload`. |
| `EBS-001` | `Drop-In` | **20% off** (`$0.10` -> `$0.08/GB-mo`) | Flags legacy `gp2` EBS volumes, EC2 instances, and launch templates (`gp3` drop-in). |
| `SEC-001` | `Advisory` | `$0.40/mo` -> `$0.00/mo` per secret | Flags non-rotating Secrets Manager secrets eligible for free SSM Parameter Store Standard (`SecureString`). |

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
| `CW-001` | `Drop-In` | Proportional `$0.03/GB-mo` cut | Flags Log Groups whose `RetentionInDays` exceeds threshold (`30`d default, `14`d strict). |
| `CW-002` | `Drop-In` | Caps unbounded `$0.03/GB-mo` logs | Flags Log Groups omitting `RetentionInDays`. |
| `CW-003` | `Advisory` | **50% off** (`$0.50` -> `$0.25/GB`) | Recommends `INFREQUENT_ACCESS` log class over `STANDARD` where supported. |

## License

MIT License.
