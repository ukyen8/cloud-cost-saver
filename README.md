# Cloud Cost Saver (`ccs`)

A fast, offline Rust FinOps CLI for **AWS CloudFormation**, **AWS SAM**, and synthesized **AWS CDK (`cdk.out/`)** templates that quantifies monthly **`$/mo`** and **`%` unit-rate** cloud savings with actionable IaC fixes.

> **Note**: Actively developed. See [docs/ROADMAP.md](docs/ROADMAP.md) for upcoming milestones.

## Features

- **Zero-Config `ccs scan`**: Run `ccs scan` with zero flags—automatically discovers `cdk.out/*.template.json` first, or `template.yaml`/`template.yml` + `./samconfig.toml` in your working directory.
- **Auto `prod` vs `non-prod` Environment Intelligence**: Infers `non-prod` (`dev`, `qa`, `uat`, `staging`, `test`, `sandbox`) vs `prod` (`prod`, `prd`, `live`) from `samconfig.toml`, `-e`, CDK stack names, and template parameters—catching non-prod NAT Gateways, Multi-AZ RDS, Aurora idle ACUs, API cache clusters, and PITR without noisy false positives on production stacks.
- **`Drop-In` vs `Advisory` Confidence Tiers**: Surfaces all 23 direct cost-saving rules out of the box. Zero-brainer **Drop-In Wins** fail CI by default, while precondition-dependent **Architecture Advisories** (`arm64`, `INFREQUENT_ACCESS` logs, `REST` -> `HTTP API`) appear in reports without blocking CI unless `--preset strict` is passed.
- **Quantified Savings & Actionable Fixes**: Executive Savings Summary rolls up deterministic fixed `$/mo` savings, transparent AWS unit-rate `%` deltas, optional `--usage-tier <low|medium|high>` monthly estimates, safety preconditions, before/after YAML diffs, and AWS CDK construct hints across Text, JSON, and interactive HTML reports.
- **Full Intrinsic Resolution**: Evaluates `!Ref`, `!FindInMap`, `!If`, `!Equals`, `!Not`, `!And`, `!Or`, and long `Fn::*` intrinsics across `Globals`, `Conditions`, and `Resources`.

## Installation

### Option 1: Download Binary

Download the latest binary for your operating system from the [Releases](https://github.com/ukyen8/cloud-cost-saver/releases) page, rename it to `ccs` (`ccs.exe` on Windows), and place it on your `PATH`.

### Option 2: Build from Source

```sh
git clone https://github.com/ukyen8/cloud-cost-saver.git
cd cloud-cost-saver
cargo build --release
# Binary will be in target/release/ccs
```

## Usage

### Zero-Config Scan (CDK, SAM, or CloudFormation)

```sh
# In an AWS CDK repo:
npx cdk synth --quiet
ccs scan

# In an AWS SAM or CloudFormation repo (auto-loads template.yaml + samconfig.toml):
ccs scan
```

### Quantified Savings with Usage-Tier Estimates & HTML/JSON Reports

```sh
ccs scan --usage-tier medium --format html --no-fail > report.html
ccs scan -t cdk.out/ --usage-tier high --format json --no-fail
```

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

- **`recommended`** *(default)*: Enables all 23 direct cost-saving rules (`Drop-In` + `Advisory`). Only `Drop-In` findings fail CI; `Advisory` findings are non-blocking. `$0`-savings tag governance (`LAMBDA-003`) remains off.
- **`minimal`**: Enables `Drop-In` cost-leak rules only, hiding `Advisory` suggestions.
- **`strict`**: Enables all 24 rules (including `LAMBDA-003` `CostCenter` tags and 14-day `CW-001` retention) and treats `Advisory` findings as CI-blocking.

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

## Rules Catalog (24 Rules)

### Networking (`VPC`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `VPC-001` | `Drop-In` (non-prod) / `Advisory` (prod) | `~$32.85/mo` per NAT + `$0.045/GB` | Flags multi-AZ NAT Gateways in prod (e.g., 3-AZ CDK default = `~$98.55/mo`) and any NAT Gateway in non-prod. |
| `VPC-002` | `Advisory` | `~$7.30/mo` per AZ/subnet | Flags fixed-hourly `Interface` VPC Endpoints in non-prod (ignores free S3/DynamoDB `Gateway` endpoints). |

### Databases (`RDS` & `DynamoDB`)

| Code | Tier | Savings | Description |
|------|------|---------|-------------|
| `RDS-001` | `Drop-In` | `~$43.80/mo` per `0.5` ACU | Flags Aurora Serverless v2 `MinCapacity > 0` in non-prod when no `RDS::DBProxy` blocks auto-pause to `0` ACU. |
| `RDS-002` | `Drop-In` | **50% off** DB instance & storage | Flags `MultiAZ: true` on `AWS::RDS::DBInstance` in non-prod. |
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
| `LAMBDA-008` | `Advisory` | `$0.045/GB` -> `$0.00/GB` NAT transfer | Flags VPC-attached Lambdas without S3/DynamoDB Gateway Endpoints in the template. |
| `LAMBDA-009` | `Drop-In` | **~50% off** `$0.015/GB-hr` idle PC | Flags static Provisioned Concurrency without Application Auto Scaling. |
| `CW-001` | `Drop-In` | Proportional `$0.03/GB-mo` cut | Flags Log Groups whose `RetentionInDays` exceeds threshold (`30`d default, `14`d strict). |
| `CW-002` | `Drop-In` | Caps unbounded `$0.03/GB-mo` logs | Flags Log Groups omitting `RetentionInDays`. |
| `CW-003` | `Advisory` | **50% off** (`$0.50` -> `$0.25/GB`) | Recommends `INFREQUENT_ACCESS` log class over `STANDARD` where supported. |

## License

MIT License.
