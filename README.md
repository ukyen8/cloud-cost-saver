# Cloud Cost Saver (`ccs`)

A fast, offline Rust CLI for analyzing **AWS CloudFormation**, **AWS SAM**, and synthesized **AWS CDK (`cdk.out/`)** templates to identify actionable cost-saving opportunities.

> **Note**: This project is actively developed. See [docs/ROADMAP.md](docs/ROADMAP.md) for upcoming milestones.

## Features

- **YAML, JSON & AWS CDK (`cdk.out/`) Support**: Scan single CloudFormation/SAM YAML or JSON files, or point `-t` directly at a synthesized `cdk.out/` directory to scan multi-stack CDK apps with human-readable `aws:cdk:path` construct paths.
- **Multi-Environment Support**: Reads `samconfig.toml` to evaluate per-environment parameter overrides and conditions across environments (e.g., `default`, `dev`, `prod`).
- **Intrinsic Function Resolution**: Resolves `!Ref`, `!FindInMap`, `!If`, `!Equals`, `!Not`, `!And`, `!Or`, and long `Fn::*` equivalents across `Globals` and resource `Properties`.
- **Flexible Developer Controls**: Choose from `--preset <minimal|recommended|strict>`, ignore specific rules with `--ignore`, run report-only scans with `--no-fail`, and suppress individual findings via inline YAML comments or CDK resource metadata.
- **Text, JSON & Interactive HTML Reports**: Generate terminal output, machine-readable JSON (with `environment`, `cdk_path`, `file`, and 1-based `line`), or interactive multi-environment HTML reports.

## Installation

### Option 1: Download Binary

Download the latest binary for your operating system from the [Releases](https://github.com/ukyen8/cloud-cost-saver/releases) page:

1. Download the binary/executable.
2. Rename it to `ccs` (or `ccs.exe` on Windows).
3. Add it to your `PATH` or run it directly.

```sh
./ccs scan -t template.yaml
```

### Option 2: Build from Source

If you have Rust installed:

```sh
git clone https://github.com/ukyen8/cloud-cost-saver.git
cd cloud-cost-saver
cargo build --release
# Binary will be in target/release/ccs
```

## Usage

> **Tip**: If you are running from source code, replace `ccs` with `cargo run --` in the examples below.

### Basic Scan (CloudFormation / SAM)

```sh
ccs scan -t template.yaml
```

### Scan a Synthesized AWS CDK App (`cdk.out/`)

```sh
npx cdk synth --quiet
ccs scan -t cdk.out/
```

### Multi-Environment Scan with HTML or JSON Report

```sh
ccs scan \
  --template src/fixtures/aws/cfn-advanced-cost.yaml \
  --samconfig src/fixtures/aws/samconfig.toml \
  --preset strict \
  --format html \
  --no-fail > report.html
```

```sh
ccs scan -t cdk.out/ --preset recommended --ignore LAMBDA-008 --format json --no-fail
```

### CLI Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--template` | `-t` | Path to a YAML/JSON template file or directory (e.g., `cdk.out/`) | **Required** |
| `--samconfig` | `-s` | Path to `samconfig.toml` | None |
| `--environment` | `-e` | Fallback environment name when no `samconfig.toml` is provided | `default` |
| `--format` | | Output format (`text`, `json`, `html`) | `text` |
| `--preset` | | Rule preset (`minimal`, `recommended`, `strict`) | `recommended` |
| `--ignore` | | Rule IDs to ignore (comma-separated or repeated, e.g., `LAMBDA-002,CW-003`) | None |
| `--no-fail` | | Report-only mode: always exit with status code `0` when violations are found | `false` |

## Presets

- **`minimal`**: High-confidence cost leaks only (`LAMBDA-001`, `LAMBDA-004`, `LAMBDA-009`, `CW-002`).
- **`recommended`** *(default)*: Balanced production defaults (`minimal` + `LAMBDA-006`, `LAMBDA-008`, `CW-001` at 30 days).
- **`strict`**: All rules enabled, including ARM64 (`LAMBDA-002`), required tags (`LAMBDA-003`), Powertools tuning (`LAMBDA-005`, `LAMBDA-007`), stricter log retention (`CW-001` at 14 days), and `INFREQUENT_ACCESS` log class (`CW-003`).

## Inline & CDK Suppressions

### YAML Inline Comments

Suppress rules on the line above a resource/property, inline on the same line, or for the entire file:

```yaml
# ccs-ignore-file: CW-003

Resources:
  # ccs-ignore: LAMBDA-002 -- native x86 binary dependency
  LegacyFunction:
    Type: AWS::Lambda::Function
    Properties:
      Handler: index.handler

  AuditLogs:
    Type: AWS::Logs::LogGroup
    Properties:
      RetentionInDays: 90 # ccs-ignore: CW-001
```

### AWS CDK / CloudFormation Metadata

Attach `ccs` metadata to any `CfnResource` (or stack template `Metadata`):

```ts
(fn.node.defaultChild as cdk.CfnResource).addMetadata('ccs', {
  ignore: [
    { id: 'LAMBDA-002', reason: 'Requires x86_64 native dependency' },
  ],
});
```

Short array or string forms (`{ ignore: ['LAMBDA-002'] }` or `'ccs:ignore': 'LAMBDA-002'`) are also supported.

## Rules

### Lambda

| Code | Description |
|------|-------------|
| `LAMBDA-001` | **Log Group Retention**: Ensure Log Groups are explicitly created (`LoggingConfig.LogGroup`, explicit `AWS::Logs::LogGroup` for `/aws/lambda/<FunctionName>`, or CDK `Custom::LogRetention`) to avoid infinite storage costs. |
| `LAMBDA-002` | **Architecture**: Suggests using **ARM64** architecture for up to 20% compute cost savings. |
| `LAMBDA-003` | **Tagging**: Checks for required cost-allocation tags (supports both CloudFormation `[{ Key, Value }]` lists and SAM `{ Key: Value }` maps). |
| `LAMBDA-004` | **Async Retries**: Flags async invocation retry attempts exceeding the configured maximum threshold. |
| `LAMBDA-005` | **Powertools Log Level**: Flags overly verbose `POWERTOOLS_LOG_LEVEL` settings (e.g., `DEBUG` when `INFO` is expected). |
| `LAMBDA-006` | **Log Events**: Flags `POWERTOOLS_LOGGER_LOG_EVENT: true` to reduce log ingestion volume. |
| `LAMBDA-007` | **Sample Rate**: Flags `POWERTOOLS_LOGGER_SAMPLE_RATE` values exceeding the configured maximum threshold. |
| `LAMBDA-008` | **VPC Gateway Endpoints**: Checks that templates with VPC-attached Lambdas configure S3/DynamoDB Gateway Endpoints to avoid NAT Gateway data transfer charges. |
| `LAMBDA-009` | **Static Concurrency**: Detects static Provisioned Concurrency without Application Auto Scaling. |

### CloudWatch

| Code | Description |
|------|-------------|
| `CW-001` | **Retention Period**: Flags Log Groups whose `RetentionInDays` exceeds the preset threshold (30 days in `recommended`, 14 days in `strict`). |
| `CW-002` | **Missing Retention**: Flags Log Groups with no `RetentionInDays` configured (infinite retention). |
| `CW-003` | **Log Class**: Suggests using `INFREQUENT_ACCESS` log class instead of `STANDARD` where appropriate. |

## Contributing

Contributions are welcome! Please open an issue or submit a PR.

## License

MIT License.
