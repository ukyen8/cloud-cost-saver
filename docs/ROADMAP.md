# Cloud Cost Saver (`ccs`) — Product Backlog

Living backlog of upcoming features and stories.
- Add, reprioritize, edit, or delete stories freely as priorities evolve.
- When starting a story, create an execution plan in [`docs/exec-plans/active/`](exec-plans/README.md). When finished, move that plan to [`docs/exec-plans/completed/`](exec-plans/completed/) and **remove the completed story from this backlog**.

---

## Product Direction

**`ccs`** is a fast, offline cost optimization engine for **AWS CloudFormation, AWS SAM, and AWS CDK (`cdk.out`)** focused strictly on:
1. **Quantified Savings:** Exact monthly fixed dollar (`$/mo`) and unit-rate (`%`) savings across environments (`dev` vs `prod`).
2. **Actionable Fixes:** Concrete IaC patches + safety preconditions—usable directly via CLI/HTML reports or via an **AI Agent Skill** that verifies compatibility in app source code and patches CDK/SAM files automatically.

*(Out of scope: generic security/IAM compliance, schema validation, and runtime bug linting.)*

---

## Now (Next Release — `v0.5.0`)

### Story: Zero-Config CLI & Confidence Tiers
Make `ccs scan` work with zero flags in 90% of repositories while surfacing all cost-saving opportunities without noisy CI failures.
- **2-Word Auto-Discovery (`ccs scan`):** Make `-t` optional; auto-discover `cdk.out/*.template.json` first, or `template.yaml`/`template.yml` + `./samconfig.toml` in the working directory.
- **Auto `prod` vs `non-prod` Classification:** Infer environment tier from `samconfig.toml` keys, `-e`, or CDK stack names (`dev`, `qa`, `uat`, `staging`, `test`, `sandbox` → `NonProd`; `prod`, `prd`, `live` → `Prod`).
- **`Drop-In` vs `Advisory` Confidence Tiers:** Enable all direct cost-saving rules out of the box—grouping zero-brainer fixes as **Drop-In Wins** (fail CI by default) and precondition-dependent optimizations (`arm64`, `INFREQUENT_ACCESS` logs, `REST` → `HTTP API`) as **Architecture Advisories** (shown in reports & Agent Skill, non-blocking unless `--preset strict`). Keep `$0`-savings tag governance (`LAMBDA-003`) opt-in only.
- **Config Simplification:** Prune leftover `cloudsaving.yaml` serde complexity in `src/parsers/config.rs`.

### Story: Quantified Savings & Actionable Remediation Engine
Upgrade the finding model and reports (CLI, JSON, HTML) so every issue shows *how much* it saves and *how* to fix it safely.
- **Savings Math on Every Rule:**
  - *Fixed Monthly Savings (`$/mo`):* Deterministic hourly/monthly charges eliminated (e.g., `~$32.85/mo` per NAT Gateway).
  - *Unit-Rate Savings (`%` + AWS rate delta):* Transparent usage-rate math (e.g., `20% compute: $0.0000166667 → $0.0000133334/GB-s`, `50% log ingestion: $0.50 → $0.25/GB`).
  - *Optional `--usage-tier <low|medium|high>`:* Ballpark monthly `$` estimates for usage-based rules without requiring AWS credentials.
- **Executive Savings Summary:** Roll up total fixed `$/mo` savings + variable `%` rate reductions per environment at the top of CLI, HTML, and JSON reports.
- **Structured Remediation Metadata:** Output pricing rationale, safety preconditions/trade-offs, and before/after YAML snippets (plus CDK construct hints when `aws:cdk:path` is present).

### Story: Networking Cost Rules (`VPC`)
- **`VPC-001` (NAT Gateway Right-Sizing):** Flag multi-AZ NAT Gateways (catches CDK `new ec2.Vpc()` 3-AZ default = `~$98.55/mo` fixed) and any NAT Gateway in non-prod (`~$32.85/mo` fixed per gateway + `$0.045/GB`).
- **`VPC-002` (Interface VPC Endpoint Sprawl):** Flag fixed-hourly Interface Endpoints (`~$7.30/mo` per AZ per endpoint) in non-prod environments.

### Story: Database Cost Rules (`RDS` & `DynamoDB`)
- **`RDS-001` (Aurora Serverless v2 Scale-to-Zero):** Flag `ServerlessV2ScalingConfiguration.MinCapacity > 0` in non-prod (`~$43.80/mo` saved per `0.5` idle ACU when `MinCapacity: 0` auto-pause is supported and no `DBProxy` blocks idle pause).
- **`RDS-002` (Non-Prod RDS Multi-AZ):** Flag `MultiAZ: true` on `AWS::RDS::DBInstance` in non-prod (**50% off** DB instance cost).
- **`DDB-001` (DynamoDB Billing & AutoScaling):** Flag `BillingMode: PROVISIONED` in non-prod (where `PAY_PER_REQUEST` scales to `$0.00/mo` idle), or `PROVISIONED` in prod without `ApplicationAutoScaling::ScalableTarget`.
- **`DDB-002` (DynamoDB GSI Projection Over-Provisioning):** Flag GSIs with `ProjectionType: ALL` (**up to 50% off** GSI storage and duplicated WCU writes when `KEYS_ONLY` or `INCLUDE` works).
- **`DDB-003` (Non-Prod DynamoDB PITR):** Flag `PointInTimeRecoveryEnabled: true` (`$0.20/GB-mo`) in non-prod environments.

### Story: API, Storage & Secrets Cost Rules (`APIGW`, `S3`, `EBS`, `SEC`)
- **`APIGW-001` (REST API → HTTP API):** Flag `AWS::ApiGateway::RestApi` / `AWS::Serverless::Api` when no REST-only features (WAF, API Keys, Usage Plans, Request Validators) are used (**~71% cheaper**: `$3.50/M` → `$1.00/M`).
- **`APIGW-002` (Non-Prod API Cache Clusters):** Flag `CacheClusterEnabled: true` in non-prod (`$14.60–$270+/mo` fixed hourly even at zero traffic).
- **`S3-001` (S3 Lifecycle & Version Expiry):** Flag versioned buckets missing `NoncurrentVersionExpiration` and buckets missing `AbortIncompleteMultipartUpload` (**30–80% long-term storage savings**).
- **`EBS-001` (`gp2` → `gp3` Storage):** Flag legacy `gp2` EBS volumes/launch templates (**20% cheaper** per GB-month drop-in).
- **`SEC-001` (Static Secrets → SSM Parameter Store):** Flag non-rotating `AWS::SecretsManager::Secret` resources (`$0.40/mo` per secret per environment) where free SSM Parameter Store Standard (`$0.00`) applies.

---

## Next (`v0.6.0` — AI Agent Skill & Public Validation)

### Story: Agent-Ready JSON Contract & Official `cloud-cost-saver` Skill
Turn `ccs` into an automated FinOps refactor workflow inside Claude Code, Antigravity, Cursor, and Codex.
- **Rich `--format json` Schema:** Expose `resource_id`, `cdk_path`, `file`, `line`, `environment`, `confidence_tier`, `fixed_monthly_savings_usd`, `rate_reduction_percent`, `pricing_explanation`, `safety_checks`, and `remediation`.
- **`skills/cloud-cost-saver/SKILL.md`:** Encode the 4-step workflow: (1) discover `template.yaml`/`samconfig.toml` or synthesize CDK (`cdk synth --quiet`), (2) run `ccs scan --format json`, (3) verify `safety_checks` against application source code (`package.json`, `Dockerfile`, `Cargo.toml`, metric filters, CDK TS/Python constructs), and (4) present a ranked savings table and patch source files on user approval.
- **Prebuilt Binary Bootstrap:** Allow skill users without Rust installed to fetch or run a prebuilt `ccs` release binary seamlessly.

### Story: Real-World Repo Benchmark & Launch Write-Up
- Scan 15+ public AWS SAM and AWS CDK repositories to validate zero crashes, low false positives, and compelling real-world dollar savings before posting to `r/aws`, Hacker News, and skill catalogs.

---

## Later (`v1.0.0` — Team Adoption & Distribution)

### Story: Zero-Rust Package Distribution
- Publish to crates.io (`cargo install`), Homebrew tap, and an `npx` wrapper package so TypeScript CDK developers can run `npx cloud-cost-saver scan` directly.

### Story: Brownfield Baseline Mode (`--baseline`)
- Support `ccs scan --baseline .ccs-baseline.json` so teams with large existing stacks can adopt `ccs` in CI immediately and only alert on *newly introduced* avoidable costs in Pull Requests.

### Story: Optional Flat `.ccs.toml` Overrides
- Auto-load an optional, flat `.ccs.toml` only when teams want to customize thresholds (e.g., `log_retention_days_prod = 90`, `ignore = [...]`, custom `required_tags`), keeping 95% of repos zero-config.

### Story: GitHub Action & PR Cost-Savings Annotations
- Lightweight `action.yml` + `--format github` workflow annotations and PR summary comments showing avoidable monthly cost added in a PR alongside suggested fixes.
