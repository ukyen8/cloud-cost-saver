# Cloud Cost Saver (`cloud-cost-saver` / `ccs`) — Product Backlog

Living backlog of upcoming features and stories.
- Add, reprioritize, edit, or delete stories freely as priorities evolve.
- When starting a story, create an execution plan in [`docs/exec-plans/active/`](exec-plans/README.md). When finished, move that plan to [`docs/exec-plans/completed/`](exec-plans/completed/) and **remove the completed story from this backlog**.
- Context & competitive research: [`docs/research/2027-01-01-oss-landscape-and-v1-readiness.md`](research/2027-01-01-oss-landscape-and-v1-readiness.md).

---

## Product Direction

**Cloud Cost Saver** is a fast, offline cost optimization engine for **AWS CloudFormation, AWS SAM, and AWS CDK (`cdk.out`)** focused strictly on:
1. **Quantified Savings:** Exact monthly fixed dollar (`$/mo`) and unit-rate (`%`) savings across environments (`dev` vs `prod`).
2. **Actionable Fixes:** Concrete IaC patches + safety preconditions—usable directly via CLI/HTML reports or via an **AI Agent Skill** that verifies compatibility in app source code and patches CDK/SAM files automatically.

*(Out of scope: generic security/IAM compliance, schema validation, and runtime bug linting.)*

---

## Now (Next Release — `v0.8.0` — FinOps Rule Expansion & Pre-`1.0` CLI Contract)

### Story: `Drop-In` Storage, Registry, Queue & Flow-Log Cost Rules (`S3-002`, `ECR-001`, `RDS-003`, `EFS-001`, `VPC-004`, `SQS-001`)
- **`S3-002` (`Drop-In`)**: `AWS::S3::Bucket` using KMS encryption (`aws:kms` / `aws:kms:dsse`) without `BucketKeyEnabled: true` (**up to 99% off** `$0.03/10k` S3-to-KMS request charges).
- **`ECR-001` (`Drop-In`)**: `AWS::ECR::Repository` missing `LifecyclePolicy` (**50–90% off** `$0.10/GB-mo` untagged/historical container image accumulation).
- **`RDS-003` (`Drop-In`)**: `AWS::RDS::DBInstance` legacy `StorageType: gp2` -> `gp3` storage + non-prod `PerformanceInsightsRetentionPeriod > 7` (7 days is free) and excessive non-prod `BackupRetentionPeriod`.
- **`EFS-001` (`Drop-In`)**: `AWS::EFS::FileSystem` missing IA/Archive `LifecyclePolicies` (`$0.30/GB-mo` Standard -> `$0.016/GB-mo` IA, **up to 92% off**) and non-prod `ThroughputMode: provisioned` (`$6.00` per MB/s-mo fixed).
- **`VPC-004` (`Drop-In`)**: `AWS::EC2::FlowLog` shipping to `cloud-watch-logs` (`$0.50/GB`) instead of `s3` (`$0.05/GB`, **~89% off**) or enabled on `non-prod` VPCs.
- **`SQS-001` (`Drop-In`)**: `AWS::SQS::Queue` short polling (`ReceiveMessageWaitTimeSeconds: 0` -> `20`s long polling) and KMS-encrypted queues keeping default `KmsDataKeyReusePeriodSeconds: 300` instead of `3600–86400`.

### Story: Codebase-Verified `Advisory` FinOps Rules (`SFN-001`, `RDS-004`, `KMS-001`, `LAMBDA-010`, `KIN-001`, `CF-001`)
- **`SFN-001` (`Advisory`)**: `AWS::StepFunctions::StateMachine` / `AWS::Serverless::StateMachine` defaulting to `STANDARD` (`$25.00/1M` state transitions) -> `EXPRESS` (`$1.00/1M` + duration, **up to 90%+ off**), paired with ASL `< 5 min` / `.waitForTaskToken` / idempotency `safety_checks` in `skills/cloud-cost-saver`.
- **`RDS-004` (`Advisory`)**: Managed `AWS::RDS::DBInstance` / `AWS::RDS::DBCluster` x86 instance families (`db.m5/m6i/r5/r6i/t3`) -> Graviton (`db.m7g/r7g/t4g`, **10–20% off**).
- **`KMS-001` (`Advisory`)**: Non-prod or single-service `AWS::KMS::Key` CMKs (`$1.00/mo` per key -> `$0.00/mo` free AWS-managed service keys when cross-account principals / custom rotation are absent).
- **`LAMBDA-010` (`Advisory`)**: `AWS::Lambda::EventSourceMapping` with `BatchSize: 1` or missing `FilterCriteria` (paired with handler early-return filtering and `ReportBatchItemFailures` `safety_checks`).
- **`KIN-001` & `CF-001` (`Drop-In` non-prod / `Advisory`)**: Non-prod multi-shard `PROVISIONED` Kinesis streams (`~$10.95/mo` per shard), non-prod `AWS::WAFv2::WebACL` (`$5.00+/mo` fixed floor), and `AWS::CloudFront::Distribution` defaulting to `PriceClass_All` -> `PriceClass_100` in `non-prod`.

### Story: Pre-`1.0` CLI Exit-Code Contract, `rules`/`explain` Subcommands & CDK Source Mapping
- Standardize distinct exit codes before locking `v1.0.0`: **`0`** = clean (or `--no-fail`), **`1`** = blocking cost findings, **`2`** = CLI usage / I/O / template parse error.
- Add offline `cloud-cost-saver rules` and `cloud-cost-saver explain <RULE-ID>` subcommands rendering pricing math, confidence tier, `prod` vs `non-prod` behavior, `safety_checks`, YAML diffs, and CDK hints.
- Resolve optional CDK authoring `source_location` (`lib/*.ts`, `infra/*.py`) from `cdk.out/tree.json` / `aws:cdk:metadata` stack traces when available, and warn on stale/unused `# ccs-ignore` directives.

---

## Next (`v1.0.0` — Team Adoption, CI Gating & Zero-Rust Distribution)

### Story: Zero-Rust Package Distribution & Pre-Commit Hook (`crates.io`, `npmjs.com`, Homebrew)
- Publish `cloud-cost-saver` to `crates.io` (`cargo install cloud-cost-saver`), a Homebrew tap (`brew install`), and `npmjs.com` so TypeScript/Python CDK developers can run `npx cloud-cost-saver scan` directly without Rust installed.
- Include `.pre-commit-hooks.yaml` at the repository root for drop-in `pre-commit` adoption in SAM/CloudFormation repos.

### Story: CDK-Stable Brownfield Baseline, PR Delta Mode & `--min-savings` Gate
- Support `--baseline .ccs-baseline.json` and `--write-baseline .ccs-baseline.json` fingerprinted on CDK-stable `(environment, cdk_path || resource_id, rule_code)` tuples (never unstable `cdk.out` JSON line numbers) so brownfield repos only fail CI on *newly introduced* avoidable costs.
- Support `--diff-base <base-report.json>` for zero-file PR base-vs-head cost-savings delta comparisons and `--min-savings <USD>` so teams can gate CI only when avoidable monthly waste exceeds a dollar threshold.

### Story: Optional `.ccs.toml` with `prod` / `non-prod` & Stack Overrides
- Auto-load an optional `.ccs.toml` keeping 95% of repos zero-config while supporting split environment thresholds (`log_retention_days_prod`, `log_retention_days_non_prod`, `preset`, `usage_tier`, `min_savings_usd`, `required_tags`, `ignore`) and optional `[[overrides]]` (`files = ["*Legacy*"]`, `ignore = [...]`) for multi-stack monorepos.

### Story: GitHub Action, Sticky CDK PR Delta Comments & SARIF
- Ship `action.yml` + `--format github` + `--format sarif` (`2.1.0` for GitHub Code Scanning).
- Post/update a **sticky PR Markdown Cost-Savings Delta comment** grouped by `cdk_path` (and resolved authoring `source_location` when available) + `cdk_hint` + `$/mo` impact so AWS CDK PRs get actionable inline review feedback even when `cdk.out/*.template.json` is `.gitignore`d.

---

## Later (`v1.1+` — Post-`1.0` Expansion)

### Story: Offline Multi-Region Pricing Tables (`--region`)
- Embed a compact offline regional rate table (`us-east-1`, `us-west-2`, `eu-west-1`, `eu-central-1`, `ap-northeast-1`, `ap-southeast-1`, etc.) and auto-detect target region from `cdk.out/manifest.json` or `samconfig.toml` when `--region` is omitted.
