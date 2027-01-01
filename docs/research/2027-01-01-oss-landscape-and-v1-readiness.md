# Open-Source AWS FinOps Landscape & `v1.0.0` Readiness Assessment

**Date:** 2027-01-01  
**Scope:** Primary-source investigation of direct and adjacent open-source / freemium IaC cost & policy tools, package registry (`crates.io` / `npmjs.com`) collision checks, and `v1.0.0` engineering & adoption readiness for **Cloud Cost Saver (`ccs`)**.

---

## Executive Summary

1. **The CloudFormation / SAM / CDK Shift-Left FinOps Gap Is Real—With Important Nuances:**
   - **Infracost ([`infracost/cli`](https://github.com/infracost/cli) v2)** is **no longer Terraform-only**: following years of requests ([Issue #190](https://github.com/infracost/infracost/issues/190), [Issue #1872](https://github.com/infracost/infracost/issues/1872)), Infracost CLI v2 (`infracost scan`) added native CloudFormation and synthesized `cdk.out` scanning. **However**, it requires authentication (`infracost auth login` / API key) and network calls, caps its free tier at **1,000 CI runs/month**, and gates **FinOps optimization policies & AutoFix PRs** behind the **`$1,000/month` Infracost Cloud** plan ([Infracost Pricing](https://www.infracost.io/pricing/)).
   - **Standard IaC Linters (`cdk-nag`, `cfn-lint`, `cfn-guard`, `Checkov`, `Trivy`, `c7n-left`)** focus almost exclusively on security, schema validity, and compliance—with **zero `$` quantification** and **zero `prod` vs `non-prod` cost differentiation** (applying security/reliability packs like Multi-AZ RDS or audit logging undifferentiatedly to `dev` stacks actively *increases* non-prod AWS bills). Furthermore, `c7n-left` only parses Terraform HCL, not CloudFormation ([`c7n-left` Docs](https://cloudcustodian.io/docs/tools/c7n-left.html)).
   - **Three Newer OSS Tools Compete in Adjacent Pre-Deploy CloudFormation/CDK Slices:**
     - **[`badmintoncryer/cfn-idle-cost`](https://github.com/badmintoncryer/cfn-idle-cost)** (Go, `npx cfn-idle-cost`): Offline `cdk.out` / CloudFormation **idle-cost (`$0`-traffic baseline)** calculator using a bundled AWS price snapshot, with `--suggest`, `--region`, SARIF, and a PR diff GitHub Action. Because it models *zero-traffic idle cost*, usage-rate leaks (`arm64` Lambda, unbounded CloudWatch Logs, `INFREQUENT_ACCESS` logs, API Gateway REST $\rightarrow$ HTTP 71% cut, DynamoDB GSI `ALL` projections, S3 lifecycle bloat) register as `$0/mo` and go unflagged.
     - **[`c3xdev/c3x`](https://github.com/c3xdev/c3x)** ([c3x.dev](https://c3x.dev), Apache-2.0): Static Terraform/Terragrunt/CloudFormation cost estimator & recommender (`c3x estimate`, `c3x recommend`) querying `pricing.c3x.dev` or a self-hosted PostgreSQL/GraphQL stack (`c3x-pricing-api`). Lacks native AWS SAM (`samconfig.toml` + `AWS::Serverless::*`), CDK construct hints, `prod` vs `non-prod` intelligence, and codebase-aware agent `safety_checks`.
     - **[`towardsthecloud/cloudburn`](https://github.com/towardsthecloud/cloudburn)** ([cloudburn.io](https://cloudburn.io), Apache-2.0): Static CloudFormation/Terraform + live AWS cost-policy scanner (`CLDBRN-*` severity rules + `cloudburn-action`), without `samconfig.toml` multi-env matrix resolution, `Drop-In` vs `Advisory` confidence tiers, or codebase-verified agent remediation.
2. **Critical `v1.0.0` Registry & Binary Collision Finding (`ccs` vs Claude Code Switcher):**
   - **`cloud-cost-saver` is available** on both **[crates.io](https://crates.io/crates/cloud-cost-saver)** and **[npmjs.com](https://www.npmjs.com/package/cloud-cost-saver)**.
   - **`ccs` has a high-risk binary & ecosystem collision**: `ccs` is already taken on npm ([`npmjs.com/package/ccs`](https://www.npmjs.com/package/ccs)), and **two popular AI-agent CLI switchers for Claude Code & Codex**—**[`ccs-rs`](https://crates.io/crates/ccs-rs)** on `crates.io` (`cargo install ccs-rs`) and **[`@kaitranntt/ccs`](https://www.npmjs.com/package/@kaitranntt/ccs)** on `npm` (`npm i -g @kaitranntt/ccs`)—both install an executable named **`ccs`** onto `PATH`!
   - Worse, [`skills/cloud-cost-saver/scripts/run-ccs.sh`](../../skills/cloud-cost-saver/scripts/run-ccs.sh#L19-L21) currently runs `if command -v ccs >/dev/null 2>&1; then exec ccs "$@"; fi` **without checking whether `ccs` on `PATH` is actually Cloud Cost Saver**. Any Claude Code user with Claude Code Switcher installed will experience immediate silent failure or interactive menu hangs.
3. **`v1.0.0` Roadmap Verdict:**
   - The 4 stories in [`docs/ROADMAP.md`](../ROADMAP.md) (Package Distribution, `--baseline`, `.ccs.toml`, GitHub Action & Annotations) are **necessary but not quite sufficient** for friction-free engineering team adoption. Fixing the **`ccs` crate/binary collision**, using **CDK-stable baseline fingerprints** (logical path + rule ID rather than churning `cdk.out` line numbers/hashes), adding **pricing region/snapshot transparency (`us-east-1` metadata + `--region` roadmap)**, addressing **CDK source-file mapping in GitHub PRs**, and adding **top non-serverless spend rules (ECS Fargate Graviton/Spot, Public IPv4/EIP, ElastiCache/OpenSearch non-prod Multi-AZ, ALB)** will turn `v1.0.0` into the clear category leader for AWS CDK & SAM teams.

---

## 1. Direct & Adjacent Open-Source / Free Tools Analysis

### 1.1 Infracost (`infracost/cli` v2 & `infracost/infracost` v1)

- **Primary Sources:**
  - Modern v2 CLI Repo: [`github.com/infracost/cli`](https://github.com/infracost/cli) (Apache-2.0)
  - Historical v1 Monorepo & Issues: [`github.com/infracost/infracost`](https://github.com/infracost/infracost), [Issue #190 (CloudFormation)](https://github.com/infracost/infracost/issues/190), [Issue #1872 (AWS CDK)](https://github.com/infracost/infracost/issues/1872)
  - Pricing & Feature Matrix: [`infracost.io/pricing`](https://www.infracost.io/pricing/) and [`infracost.io/docs`](https://www.infracost.io/docs/)
- **CloudFormation, AWS CDK, and AWS SAM Support Today:**
  - Historically (`infracost` v0.x/v1 `infracost breakdown`), Infracost only supported Terraform/Terragrunt/Pulumi while CloudFormation ([#190](https://github.com/infracost/infracost/issues/190)) and AWS CDK ([#1872](https://github.com/infracost/infracost/issues/1872)) sat open for years.
  - With **Infracost CLI v2** ([`infracost/cli`](https://github.com/infracost/cli)), Infracost introduced unified `infracost scan <dir>` supporting **Terraform, Terragrunt, CloudFormation (YAML/JSON), and synthesized AWS CDK (`cdk.out/`)**. When connected via the paid **Infracost Cloud** GitHub/GitLab integration, Infracost's hosted runners automatically execute `cdk synth` and map findings back to CDK source files. AWS SAM requires running `sam build` / transform first so resources expand to raw CloudFormation; native `samconfig.toml` multi-environment matrix scanning is not built in.
- **Bill Estimation vs. Optimization Recommendations (and the `$1,000/mo` Paywall):**
  - **Requires Account, API Key & Network Access:** Running Infracost requires `infracost auth login` (or `INFRACOST_API_KEY`) and outbound calls to Infracost's Cloud Pricing API.
  - **CI Run Limits on Free Tier:** Per [`infracost.io/pricing`](https://www.infracost.io/pricing/), the **CI/CD (Free)** tier provides **cost estimation only** and is capped at **1,000 runs/month** (scaling to 10,000 runs/month requires the **`$250/month` Starter** tier).
  - **FinOps Policies & AutoFix Are Paid Cloud Features:** Out-of-the-box **FinOps policies** (70+ Well-Architected checks such as `gp2` $\rightarrow$ `gp3`, Graviton migrations, log retention, tagging guardrails) and **AutoFix pull requests** require **Infracost Cloud at `$1,000/month`** (10 seats included) or custom Enterprise pricing ([`infracost.io/pricing`](https://www.infracost.io/pricing/)).

### 1.2 AWS CDK & CloudFormation Linters and Policy Engines

None of the mainstream open-source CloudFormation/CDK linters contain a pricing engine, `$/mo` or `%` rate-delta quantification, or `prod` vs `non-prod` FinOps heuristics:

1. **`cdk-nag` ([`cdklabs/cdk-nag`](https://github.com/cdklabs/cdk-nag)):**
   - **What it checks:** Evaluates AWS CDK construct trees in-memory via CDK `Aspects` during `cdk synth`. Ships five compliance `NagPacks` documented in [`RULES.md`](https://github.com/cdklabs/cdk-nag/blob/main/RULES.md): `AwsSolutionsChecks`, `HIPAASecurityChecks`, `NIST80053R4Checks`, `NIST80053R5Checks`, and `PCIDSS321Checks`.
   - **Cost coverage:** **No Well-Architected Cost Optimization pack exists.** Only a handful of `AwsSolutions` rules indirectly help efficiency (e.g., `AwsSolutions-ELB2` / CLB deprecation), while many security/reliability rules (`AwsSolutions-RDS3` Multi-AZ RDS, `AwsSolutions-VPC7` VPC Flow Logs, `AwsSolutions-S1` S3 server access logs, `AwsSolutions-APIG1`/`APIG6` verbose execution logging) **increase monthly AWS bills** when enforced identically across `dev`, `qa`, and `prod` stacks. Zero `$` quantification.
2. **`cfn-lint` ([`aws-cloudformation/cfn-lint`](https://github.com/aws-cloudformation/cfn-lint)):**
   - **What it checks:** Validates templates against the AWS CloudFormation Resource Specification (schema types, valid enum values, region availability, intrinsic function arity, SAM transform validity).
   - **Cost coverage:** Contains virtually no FinOps checks. Its closest rule is **`I3100`** (*"Check for legacy instance type generations"* across EC2, RDS, ElastiCache, OpenSearch), which lives under **Informational (`I`)** rules ([`docs/rules.md`](https://github.com/aws-cloudformation/cfn-lint/blob/main/docs/rules.md))—**disabled by default** unless `--include-checks I` is explicitly passed—and outputs no `$` or `%` savings.
3. **`cfn-guard` ([`aws-cloudformation/cloudformation-guard`](https://github.com/aws-cloudformation/cloudformation-guard)) & [`aws-guard-rules-registry`](https://github.com/aws-cloudformation/aws-guard-rules-registry):**
   - **What it checks:** General-purpose Rust policy-as-code DSL evaluating YAML/JSON trees. The official [`aws-guard-rules-registry`](https://github.com/aws-cloudformation/aws-guard-rules-registry) ships compliance packs (CIS, NIST, PCI-DSS, FedRAMP, Well-Architected Security/Reliability).
   - **Cost coverage:** While platform teams *can* hand-write custom `.guard` rules (e.g., banning `db.r6i.*` in dev), `cfn-guard` ships no FinOps rule catalog, no pricing table, no SAM `Globals` / `samconfig.toml` semantic resolution, and no `$` savings math.
4. **`Checkov` ([`bridgecrewio/checkov`](https://github.com/bridgecrewio/checkov)):**
   - **What it checks:** Python static analysis scanner (`checkov -f template.yaml --framework cloudformation`) with hundreds of `CKV_AWS_*` policies for security posture, IAM least privilege, encryption, and CIS benchmarks.
   - **Cost coverage:** Security-first (`CKV_AWS_*`). Like `cdk-nag`, naive adoption in non-prod stacks drives *higher* spend (enforcing KMS CMKs at `$1.00/mo` each, Multi-AZ, PITR, access logging) with zero `$` savings quantification or `prod` vs `non-prod` awareness.
5. **`Trivy` ([`aquasecurity/trivy`](https://github.com/aquasecurity/trivy)):**
   - **What it checks:** Go vulnerability and IaC misconfiguration scanner (`trivy config`, built on `tfsec` rules documented at [`trivy.dev`](https://trivy.dev/)). Resolves CloudFormation intrinsics to detect security exposures (`AVD-AWS-*`).
   - **Cost coverage:** Zero native FinOps rules or cost quantification; custom governance requires writing OPA Rego policies manually.
6. **`c7n-left` ([`cloud-custodian/cloud-custodian` (`tools/c7n_left`)](https://github.com/cloud-custodian/cloud-custodian/tree/main/tools/c7n_left)):**
   - **What it checks:** Cloud Custodian's shift-left static IaC CLI ([`cloudcustodian.io/docs/tools/c7n-left.html`](https://cloudcustodian.io/docs/tools/c7n-left.html)).
   - **Cost coverage:** **Terraform HCL only** (`aws_*`, `azurerm_*`, `google_*`, `oci_*`, `tencentcloud_*` Terraform resources). Does **not** parse CloudFormation, AWS SAM, or AWS CDK `cdk.out`, and emits policy pass/fail rather than `$/mo` savings.

### 1.3 Niche Open-Source CloudFormation / CDK / SAM Cost Tools & Agent Skills

| Tool / Project | Primary Source | Approach & Status | Key Limitations vs. `ccs` |
| --- | --- | --- | --- |
| **`cfn-idle-cost`** | [`badmintoncryer/cfn-idle-cost`](https://github.com/badmintoncryer/cfn-idle-cost) | Active Go CLI (`npx cfn-idle-cost`), **offline** bundled weekly AWS Bulk Price List snapshot, scans `cdk.out/` & CFN, groups by CDK construct path, supports `--region`, `--suggest`, SARIF, HTML/MD/JSON, and PR diff Action (`badmintoncryer/cfn-idle-cost@v1`). | Models **`$0`-traffic idle baseline cost only**. Blind to usage-rate & serverless waste (`LAMBDA-001..008`, `CW-001..003`, `APIGW-001` REST $\rightarrow$ HTTP, `DDB-002` GSI `ALL`, `S3-001` lifecycle). No `samconfig.toml` auto-discovery, no `Drop-In` vs `Advisory` CI tiers, and no codebase-verifying AI skill (`safety_checks`). |
| **`C3X`** | [`c3xdev/c3x`](https://github.com/c3xdev/c3x) / [`c3x.dev`](https://c3x.dev) | Active Apache-2.0 CLI & Action (`c3xdev/c3x@v0`) for Terraform, OpenTofu, Terragrunt, and raw CloudFormation (`c3x estimate`, `c3x recommend`, `--budget`). Uses free public `pricing.c3x.dev` (no API key) or self-hosted PostgreSQL/GraphQL (`c3x-pricing-api`). | Primarily an **estimator + generic instance/volume recommender**; requires network to `pricing.c3x.dev` unless hosting a Docker/Postgres DB. Lacks native AWS SAM (`AWS::Serverless::*` + `samconfig.toml`) matrix resolution, CDK construct hints, `prod` vs `non-prod` inference, and codebase `safety_checks`. |
| **`CloudBurn`** | [`towardsthecloud/cloudburn`](https://github.com/towardsthecloud/cloudburn) / [`cloudburn.io`](https://cloudburn.io) | Active Apache-2.0 AWS FinOps policy engine (`cloudburn scan`, `towardsthecloud/cloudburn-action@v1`) evaluating `CLDBRN-AWS-*` rules across static CFN/Terraform and live AWS accounts with PR sticky comments. | Severity-based (`high`/`medium`/`low`) rule linter rather than environment-inferred (`prod` vs `non-prod`) + `Drop-In`/`Advisory` confidence model; lacks `samconfig.toml` matrix evaluation and an AI Agent Skill that verifies app-code compatibility before patching CDK/SAM. |
| **AWS CLI `estimate-template-cost`** | [`EstimateTemplateCost` API Docs](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_EstimateTemplateCost.html) | Official `aws cloudformation estimate-template-cost` API action. | Legacy endpoint: requires live AWS credentials + network call, supports only older classic CFN resources, returns a web calculator URL string rather than structured CLI/JSON numbers, and offers **zero** optimization rules. |
| **AWS Labs MCP Servers** | [`awslabs/mcp`](https://github.com/awslabs/mcp) | Official `aws-pricing-mcp-server` (live AWS Price List API queries) and `billing-cost-management-mcp-server` (replaced deprecated `cost-explorer-mcp-server`). | Require live network + AWS IAM credentials; empower LLM ad-hoc Q&A over live pricing catalogs or historical Cost Explorer bills rather than deterministic, sub-second CI/CD static IaC gating. |
| **AWS Builder `cost-estimator` Skill** | `aws-samples/sample-agent-skills-for-builders` | Sample Claude/Agent skill querying live AWS Price List Bulk API to project CDK operational bills (Markdown/Excel). | Live network bill estimator; non-deterministic LLM spreadsheet projection, not a zero-crash static rule engine or CI gate. |
| **`serverless-cost-guardrails`** | [`bolechen/serverless-cost-guardrails`](https://github.com/bolechen/serverless-cost-guardrails) | Prompt-only read-only `SKILL.md` (`npx skills add`) auditing 11 architectural "denial-of-wallet" / retry-storm / recursive-loop patterns. | Pure prompt checklist with **no binary/parser**, no deterministic CloudFormation intrinsic resolution, and read-only policy (does not patch IaC or gate CI). Complementary to `ccs`. |
| **`cdk-cost-limit` / `cost-monitoring-construct`** | [`revant-io/cdk-cost-limit`](https://github.com/revant-io/cdk-cost-limit), [`DataChefHQ/cost-monitoring-construct`](https://github.com/DataChefHQ/cost-monitoring-construct) | AWS CDK L2 constructs & Aspects that deploy AWS Budgets, SNS alerts, or runtime circuit-breakers (e.g., setting Lambda concurrency to `0` on budget breach). | Deploy extra runtime AWS resources to cap runaway spend *after* deployment; do not detect or eliminate pre-deploy architectural waste. |

### 1.4 Post-Deployment AWS Cost Optimizers vs. Shift-Left Pre-Deploy (`ccs`)

| Post-Deploy Tool | Primary Source | How It Works & Cost/Auth Requirements | What It Catches That Static IaC Cannot | What It Misses That Shift-Left `ccs` Catches Before Deploy |
| --- | --- | --- | --- | --- |
| **Powerpipe / Steampipe `aws-thrifty`** | [`turbot/steampipe-mod-aws-thrifty`](https://github.com/turbot/steampipe-mod-aws-thrifty) / [Powerpipe Hub](https://hub.powerpipe.io/mods/turbot/aws_thrifty) | Open-source SQL controls executed via Powerpipe + Steampipe AWS plugin against **live AWS APIs** across 15+ services (EC2, EBS, RDS, Lambda, CloudWatch, NAT, S3, DynamoDB, ECS, ElastiCache, Redshift, EMR). | **Runtime state & orphaned drift**: EC2 stopped >14 days (`ec2_instance_stopped`), unattached `available` EBS volumes & aged snapshots, orphaned manual RDS snapshots, RDS low connection counts, Lambda high runtime error rates, unassociated EIPs, stale DynamoDB tables. | Only fires **after** resources are provisioned and accruing charges; flags live AWS ARNs without mapping back to `cdk.out` `aws:cdk:path`, `samconfig.toml`, or patching CDK constructs (manual console fixes get overwritten on next `cdk deploy`!). |
| **AWS Compute Optimizer & Cost Optimization Hub** | [Compute Optimizer Docs](https://docs.aws.amazon.com/compute-optimizer/latest/ug/what-is-compute-optimizer.html), [Cost Optimization Hub Docs](https://docs.aws.amazon.com/cost-management/latest/userguide/coh-what-is.html) | Free AWS-native ML engine analyzing **14 to 93 days** of historical CloudWatch metrics across EC2, ASGs, EBS, Lambda memory, ECS on Fargate, RDS, Aurora, and RIs/Savings Plans. | **Utilization-driven right-sizing & commitments**: CPU/RAM over-provisioning (`m6i.2xlarge` $\rightarrow$ `m6g.large` based on p99 CPU), Lambda memory tuning, Savings Plans / RI purchase sizing. | Blind for the **first 14+ days** of every stack's life; does not evaluate API Gateway `REST` $\rightarrow$ `HTTP API`, CloudWatch `INFREQUENT_ACCESS` log class, S3 multipart abort rules, Powertools debug env vars, DynamoDB GSI projections, or non-prod NAT/Aurora/PITR policies. |
| **AWS Trusted Advisor** | [AWS Trusted Advisor](https://aws.amazon.com/premiumsupport/technology/trusted-advisor/) | Continuous live-account checks (idle ELBs, low-utilization EC2/RDS/Redshift, unassociated EIPs, underutilized EBS, S3 incomplete multipart uploads). | Live idle load balancers, 14-day low-utilization instances, RI expiration/optimization alerts across AWS Organizations. | **Gated behind paid AWS Business Support (`$100+/mo` or 3–10% of AWS bill)** or Enterprise Support—Basic/Developer Support accounts receive **zero** Cost Optimization checks! Reactive post-bill detection. |
| **Cloud Custodian (`c7n`)** | [`cloudcustodian.io`](https://cloudcustodian.io/) | Open-source YAML runtime governance deployed via Lambda/EventBridge/cron against live AWS accounts. | Automated **off-hours schedules** (stopping dev EC2/RDS nights & weekends) and garbage-collecting untagged/orphaned sandbox resources. | Runtime enforcement creates **IaC drift** if CloudFormation/CDK still declares `MultiAZ: true`, `MinCapacity: 0.5`, or 3 NAT Gateways—the next CI deployment re-creates the expensive state. |

**Strategic Takeaway:** Post-deploy tools (`aws-thrifty`, Compute Optimizer) and shift-left `ccs` are **complementary, not substitutes**. Post-deploy tools own *telemetry-driven right-sizing and orphan cleanup*; `ccs` owns *preventing structural and irreversible architectural cost mistakes at PR time*—especially **high-switching-cost decisions** like API Gateway `REST` vs `HTTP API` (`APIGW-001`), DynamoDB GSI `ProjectionType: ALL` (`DDB-002`), VPC 3-AZ NAT topology (`VPC-001`), and unbounded log creation (`LAMBDA-001`), which are trivial 2-line edits before `cdk deploy` but painful migrations in production.

---

## 2. Package Registry & Distribution Readiness Checks

### 2.1 `crates.io` Check (`ccs` vs. `cloud-cost-saver`)

- **`cloud-cost-saver` (`https://crates.io/crates/cloud-cost-saver`):** **AVAILABLE.** No crate named `cloud-cost-saver` exists on [`crates.io`](https://crates.io/), [`docs.rs`](https://docs.rs/), or [`lib.rs`](https://lib.rs/).
- **`ccs` ([`Cargo.toml`](../../Cargo.toml#L1-L3) currently declares `name = "ccs"`):** **HIGH COLLISION RISK—DO NOT PUBLISH CRATE AS `ccs`.**
  - While no active library documentation exists at `docs.rs/ccs`, **another popular Rust CLI in the exact same developer niche ("Claude Code Switcher") is published on `crates.io` as [`ccs-rs`](https://crates.io/crates/ccs-rs) ([`docs.rs/crate/ccs-rs`](https://docs.rs/crate/ccs-rs)) and installs its binary to `~/.cargo/bin/ccs`**! (Run `cargo search ccs` / `cargo publish --dry-run` before publishing to check whether `ccs` itself also has a reserved or yanked 3-letter entry in the `crates.io` index).
  - Even if `crates.io` accepted `ccs`, users searching `cargo install ccs` vs `cargo install ccs-rs` will confuse **Cloud Cost Saver** with **Claude Code Switcher**, and installing both via Cargo fails with a binary overwrite conflict in `~/.cargo/bin/ccs`.

### 2.2 `npmjs.com` Check (`cloud-cost-saver` vs. `ccs`)

- **`cloud-cost-saver` (`https://www.npmjs.com/package/cloud-cost-saver`):** **AVAILABLE.** Unregistered on the public npm registry (the nearest existing npm package is [`cloud-cost-cli`](https://www.npmjs.com/package/cloud-cost-cli)). `npx cloud-cost-saver scan` in [`docs/ROADMAP.md`](../ROADMAP.md#L20-L21) is clear to claim!
- **`ccs` (`https://www.npmjs.com/package/ccs`):** **TAKEN** (occupied by a legacy *"Content Classification System"* package). Additionally, **[`@kaitranntt/ccs`](https://www.npmjs.com/package/@kaitranntt/ccs)** ([`github.com/kaitranntt/ccs`](https://github.com/kaitranntt/ccs), *"Claude Codex Switch"*) is a popular global npm CLI (`npm install -g @kaitranntt/ccs`) that **also installs a global `ccs` executable on `PATH`**.

### 2.3 Urgent Bug Uncovered in `skills/cloud-cost-saver/scripts/run-ccs.sh`

Inspecting [`skills/cloud-cost-saver/scripts/run-ccs.sh`](../../skills/cloud-cost-saver/scripts/run-ccs.sh#L19-L21) reveals an immediate `v1.0.0` blocker caused by the `ccs-rs` / `@kaitranntt/ccs` binary name overlap:

```bash
# skills/cloud-cost-saver/scripts/run-ccs.sh (lines 19-21)
if [[ "${CCS_SKIP_PATH_LOOKUP:-0}" != "1" ]]; then
  if command -v ccs >/dev/null 2>&1; then
    exec ccs "$@"
  fi
```

Because `npx skills add ukyen8/cloud-cost-saver` specifically targets **Claude Code and Codex users**, a substantial fraction of early adopters **already have `ccs` (Claude Code Switcher) on their `PATH`**. Right now, `run-ccs.sh` blindly `exec`s that unrelated `ccs` binary instead of downloading/running Cloud Cost Saver!

**Concrete Fix Before `v1.0.0`:**
1. Set `[package] name = "cloud-cost-saver"` in [`Cargo.toml`](../../Cargo.toml), and ship `cloud-cost-saver` as the canonical unambiguous binary name (optionally keeping `ccs` as a secondary convenience alias or switching docs/scripts to `cloud-cost-saver` / `ccs` verified by `--version`).
2. Harden `run-ccs.sh` so any `PATH` lookup verifies identity first (e.g., checking `cloud-cost-saver` on `PATH` first, and only accepting `ccs` on `PATH` if `ccs --help 2>/dev/null | grep -q "CloudFormation"`).

---

## 3. Competitive Matrix & `v1.0.0` Readiness Synthesis

### 3.1 Master Comparison Matrix

| Capability | **`ccs` (`v0.6.0`)** | **Infracost CLI v2 (`infracost/cli`)** | **`cfn-idle-cost`** | **`C3X` (`c3xdev/c3x`)** | **`CloudBurn`** | **`cdk-nag` / `Checkov` / `cfn-lint`** | **`aws-thrifty` / Compute Optimizer** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **License & Cost** | **MIT (100% Free)** | CLI Apache-2.0; **FinOps Policies `$1,000/mo`** ([Pricing](https://www.infracost.io/pricing/)) | Open Source (Free) | Apache-2.0 (Free) | Apache-2.0 (Free) | Apache-2.0 (Free) | OSS (`aws-thrifty`) / Free AWS (Trusted Advisor = `$100+/mo`) |
| **100% Offline & Zero-Auth** | **Yes** (`0` network, `0` keys) | **No** (Requires auth + Pricing API; 1k runs/mo free cap) | **Yes** (Bundled price snapshot) | **Partial** (Hits `pricing.c3x.dev` unless self-hosting Postgres) | **Yes** (for static IaC scan) | **Yes** | **No** (Requires live AWS IAM creds + deployed stack) |
| **CloudFormation (YAML/JSON)** | **Yes** (Full intrinsics + `Fn::ForEach`) | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** (`cdk-nag` via CDK) | **No** (Post-deploy live AWS APIs) |
| **AWS SAM + `samconfig.toml`** | **Yes** (Multi-env matrix auto-discovery) | Partial (Post-build CFN only) | Partial (CFN only; manual `--parameter`) | Partial (Raw CFN; limited SAM transform) | Partial (Static CFN) | `cfn-lint` Yes; others partial | **No** |
| **AWS CDK (`cdk.out` + Construct Path)** | **Yes** (`aws:cdk:path` + CDK hints + metadata ignore) | **Yes** (Source mapping in paid Cloud) | **Yes** (Construct path grouping) | Manual `cdk.out` JSON only | Manual `cdk.out` JSON only | `cdk-nag` native CDK `Aspects` | **No** |
| **Fixed `$/mo` Idle Waste** | **Yes** (NAT, VPC Endpoints, Aurora ACU, RDS, DDB, Secrets, APIGW Cache) | Estimates bill; policies paid (`$1k/mo`) | **Yes** (Broadest idle floor coverage incl. ALB/Fargate/IPv4) | **Yes** (`c3x estimate` + `recommend`) | Qualitative severity + App estimates | **No** (`$0`) | **Yes** (Live bill / idle resources) |
| **Usage-Rate `%` & Serverless Waste** | **Yes** (`arm64`, Logs IA/Retention, Powertools, HTTP API, GSI `ALL`, S3) | Paid FinOps policies (`$1k/mo`) | **No** (`$0` at zero traffic) | Basic instance/volume recommendations | Selected static anti-pattern rules | **No** (`I3100` instance gen only) | Partial (Lambda RAM & Graviton; misses APIGW/GSI/Logs IA) |
| **Auto `prod` vs `non-prod` Intelligence** | **Yes** (`samconfig`, `-e`, stack name, stage params) | Manual policy config in Cloud | Manual `--suggest` interpretation | **No** | **No** (Static `high`/`med`/`low`) | **No** (Enforces prod rules on dev!) | **No** (Account/tag manual filtering) |
| **`Drop-In` vs `Advisory` CI Tiers** | **Yes** (`recommended` blocks Drop-In only) | Paid Cost Guardrails | Budget threshold (`--max-increase`) | Budget threshold (`--budget`) | `--fail-on` severity | Error vs Warning | N/A |
| **Codebase-Verifying AI Agent Skill** | **Yes** (`npx skills add` checks `Dockerfile`, `package.json`, filters, queries) | Paid Cloud AutoFix PRs (`$1k/mo`) | **No** | **No** | **No** | **No** | **No** |
| **PR Diff / Baseline / SARIF / `--region`** | **Planned for `v1.0`** (Currently `us-east-1`, Text/JSON/HTML) | **Yes** (Cloud PR comments) | **Yes** (`base`/`head` Action, SARIF, `--region`) | **Yes** (PR Action) | **Yes** (PR Action) | **Yes** (SARIF) | N/A |

### 3.2 Where `ccs` Has a Genuine Unique Wedge / Moat in OSS

1. **The Only Environment-Intelligent (`prod` vs `non-prod`) Serverless + CDK Optimizer:**
   - Security linters (`cdk-nag`, `Checkov`) treat `dev` like `prod` and accidentally bloat non-prod bills; idle calculators (`cfn-idle-cost`) treat every stack identically. `ccs` automatically extracts `dev`/`qa`/`staging`/`sandbox` vs `prod` from `samconfig.toml`, CDK stack names, and stage parameters—catching non-prod NAT Gateways, Multi-AZ RDS, Aurora `0.5` ACU floors, PITR, and API caches with **zero false positives on `prod` stacks**.
2. **Covers Both Fixed Hourly (`$/mo`) Leaks AND High-Margin Usage-Rate (`%`) Leaks:**
   - As validated on 1,276 public templates ([`v0.6.0-public-repo-benchmark.md`](../benchmarks/v0.6.0-public-repo-benchmark.md)), over 80% of real-world SAM & CDK starter waste lives in **usage-billed configurations** (`LAMBDA-001` unbounded logs, `LAMBDA-002` `x86_64` $\rightarrow$ `arm64`, `CW-003` `INFREQUENT_ACCESS` logs, `APIGW-001` REST $\rightarrow$ HTTP API 71% cut, `S3-001` multipart/version bloat, `DDB-002` GSI `ALL` duplication) that pure idle-cost calculators miss completely.
3. **Codebase-Aware AI Agent Loop (`safety_checks` + Authoring Patching):**
   - FinOps Advisories normally fail developer adoption because changing IaC blindly breaks apps (e.g., `arm64` Lambda breaking native `x86_64` wheels/binaries; `INFREQUENT_ACCESS` logs breaking Metric Filters; `HTTP API` breaking REST Usage Plans). Emitting machine-readable `safety_checks` + `cdk_path` + `npx skills add` so Claude Code / Cursor / Antigravity verifies application code *before* editing TypeScript/Python CDK constructs is a genuinely novel workflow that otherwise requires `$1,000/mo` SaaS AutoFix tools.
4. **Zero-Friction, Air-Gapped, Sub-2ms/Template Execution:**
   - `1.88 ms/template` in pure Rust with zero API keys, zero network calls, and zero monthly CI run caps makes `ccs` trivial for enterprise platform teams to drop into locked-down GitHub Actions / GitLab runners.

### 3.3 Blind Spots, Adoption Blockers & Evaluation of `docs/ROADMAP.md` for `v1.0.0`

The 4 stories currently in [`docs/ROADMAP.md`](../ROADMAP.md) (`Zero-Rust Package Distribution`, `Brownfield Baseline Mode`, `Optional Flat .ccs.toml`, `GitHub Action & PR Cost-Savings Annotations`) are the right foundation—**every one of those 4 is mandatory for `v1.0.0`**. However, primary-source comparison against [`cfn-idle-cost`](https://github.com/badmintoncryer/cfn-idle-cost), [`infracost/cli`](https://github.com/infracost/cli), and real CDK/SAM CI pipelines exposes **7 specific blind spots** that should be addressed in (or explicitly scoped alongside) those 4 stories before tagging `v1.0.0`:

#### Blocker 1 (P0 — Must Fix Before Publishing): Crate & Binary Collision (`ccs` vs `ccs-rs` / `@kaitranntt/ccs`)
- **Problem:** `[package] name = "ccs"` in [`Cargo.toml`](../../Cargo.toml) and blind `command -v ccs` execution in [`skills/cloud-cost-saver/scripts/run-ccs.sh`](../../skills/cloud-cost-saver/scripts/run-ccs.sh#L19-L21) collide directly with **Claude Code Switcher** (`ccs-rs` on crates.io and `@kaitranntt/ccs` on npm).
- **Recommendation (Fold into Roadmap Story #1):**
  - Rename `[package] name = "cloud-cost-saver"` in `Cargo.toml`.
  - Publish `cloud-cost-saver` on both `crates.io` (`cargo install cloud-cost-saver`) and `npmjs.com` (`npx cloud-cost-saver scan`).
  - Provide `cloud-cost-saver` as the primary binary (`[[bin]] name = "cloud-cost-saver"`), and if keeping a `ccs` alias, update `run-ccs.sh` to prefer `cloud-cost-saver` and validate `ccs --version` output contains `cloud-cost-saver` before invoking `ccs` from `PATH`.

#### Blocker 2 (P0 — Architectural Detail in Roadmap Story #2): CDK-Stable Baseline Fingerprinting & PR Delta Mode
- **Problem:** In AWS CDK, synthesized CloudFormation Logical IDs include 8-character MD5 path hashes (e.g., `MyVpcPublicSubnet1NATGatewayAD7E1054`), and line numbers inside `cdk.out/*.template.json` shift whenever *any* unrelated resource is added to the stack. If `--baseline .ccs-baseline.json` fingerprints findings by `line` or unstable paths, baselines will break on every PR.
- **Recommendation (Fold into Roadmap Story #2 & #4):**
  - Key `.ccs-baseline.json` entries on stable tuples: `(environment, cdk_path_or_logical_id, rule_code)`—preferring `aws:cdk:path` whenever present—and add `ccs scan --write-baseline .ccs-baseline.json` for 1-command onboarding.
  - Also support `ccs scan --diff-base <base-template-or-json>` (or run baseline comparison automatically inside `action.yml` against the PR base branch's `ccs scan --format json`) so teams that don't want to commit `.ccs-baseline.json` still get clean **"New Avoidable Cost Added in This PR: `+$65.70/mo`"** PR comments (matching `cfn-idle-cost` and `infracost`).

#### Blocker 3 (P1 — Missing from `ROADMAP.md`): CDK Source File Mapping vs. Uncommitted `cdk.out/*.template.json` Lines in GitHub PRs
- **Problem:** Roadmap Story #4 promises `--format github` workflow annotations (`::error file=...,line=...::`). For SAM/CloudFormation (`template.yaml`), `file` and `line` match a Git-tracked file in the PR diff. **For AWS CDK, `file` is `cdk.out/MyStack.template.json`—which is `.gitignore`d!** GitHub Actions annotations pointing to untracked `cdk.out/*.template.json` lines do **not** render inline on the PR's TypeScript/Python diff and confuse developers.
- **Recommendation (Fold into Roadmap Story #4):**
  - Make **sticky PR Markdown summary comments** (grouped by `cdk_path` + `remediation.cdk_hint` + `$/mo` savings) the primary UX for CDK PRs in `action.yml`, not just `::error` line annotations.
  - Bonus high-leverage enhancement: inspect `cdk.out/tree.json` or `aws:cdk:path` stack trace metadata (when `cdk synth` runs with stack traces enabled) or lightweight construct-ID grep in `action.yml` to link directly to `lib/*.ts` / `infra/*.py` lines when resolvable.

#### Blocker 4 (P1 — Missing from `ROADMAP.md`): Pricing Region & Snapshot Freshness Transparency
- **Problem:** Every `$/mo` calculation in [`src/rules/violations.rs`](../../src/rules/violations.rs) assumes **`us-east-1` On-Demand list pricing (730 hrs/mo)**, yet [`JsonReport`](../../src/error_reporter.rs#L35-L41) (`schema_version: "1.0"`) and CLI/HTML summaries do not expose `pricing_region` or `pricing_snapshot_date`. Teams deploying to `eu-central-1`, `eu-west-2`, `ap-northeast-1`, or `sa-east-1` face 15–50% higher NAT/RDS/EBS rates (and competitors like `cfn-idle-cost` already support `--region`).
- **Recommendation:**
  - **For `v1.0.0` (Minimal Scope, Zero Risk):** Explicitly stamp `"pricing_region": "us-east-1"`, `"pricing_model": "on-demand-730h"`, and `"pricing_updated_at": "YYYY-MM"` in `--format json`, HTML report footers, and CLI summary headers so FinOps reviewers trust the numbers' provenance.
  - **For `v1.1`:** Add `--region <aws-region>` (auto-detected from `cdk.out/manifest.json` environment `aws://account/region` or `samconfig.toml` `region = "..."`) using a compact embedded static regional rate table (keeping the binary 100% offline and <5 MB).

#### Blocker 5 (P1 — High-Spend AWS Service Coverage Gaps): Beyond Serverless (`ECS Fargate`, `Public IPv4/EIP`, `ALB`, `ElastiCache`, `OpenSearch`, `Step Functions`, `Kinesis`)
- **Problem:** Currently 12 of `ccs`'s 24 rules (`50%`) target **Lambda & CloudWatch Logs** (`LAMBDA-001..009`, `CW-001..003`), while zero rules cover **containers (`ECS Fargate`), Load Balancers (`ALB`/`CLB`), Public IPv4/EIPs, `ElastiCache`, `OpenSearch`, `Step Functions`, or `Kinesis`**—which routinely dominate non-serverless CDK bills:
  1. **`ECS-001` (Fargate `X86_64` $\rightarrow$ `ARM64` Graviton2):** `AWS::ECS::TaskDefinition` omitting `RuntimePlatform.CpuArchitecture: ARM64` (**~20% off** vCPU & GB-hr rates; pairs naturally with `ccs`'s `Dockerfile` AI `safety_checks`!).
  2. **`ECS-002` (Non-Prod Fargate On-Demand $\rightarrow$ `FARGATE_SPOT`):** `AWS::ECS::Service` in `non-prod` using default `FARGATE` instead of `FARGATE_SPOT` capacity provider (**up to ~70% off** dev/staging container compute).
  3. **`EC2-001` / `VPC-003` (Unattached `AWS::EC2::EIP` & Public IPv4 Charges):** AWS charges `$0.005/hr` (**`$3.65/mo` per IPv4**) for *every* public IPv4 address (including in-use public subnet ENIs, RDS `PubliclyAccessible: true`, and unattached EIPs).
  4. **`CACHE-001` & `SEARCH-001` (Non-Prod `ElastiCache` & `OpenSearch` Multi-AZ / Replica / Legacy Nodes):** Non-prod `AutomaticFailoverEnabled: true` / multi-node clusters (**50–67% off**) and `r5`/`m5`/`t3` $\rightarrow$ Graviton `r7g`/`m7g`/`t4g` (**~10–20% off**).
  5. **`ELB-001` (Classic Load Balancer `AWS::ElasticLoadBalancing::LoadBalancer` & Non-Prod Per-Service ALBs):** Each ALB carries a **`~$16.43/mo` fixed minimum** before LCUs.
  6. **`SFN-001` & `KIN-001` (`StepFunctions` `STANDARD` `$25/M` $\rightarrow$ `EXPRESS` `$1/M` Advisory; `Kinesis` `PROVISIONED` multi-shard in `non-prod`).**
- **Recommendation:** Adding **3 to 5 container/network/cache rules** (especially `ECS-001` Fargate `ARM64`, `ECS-002` non-prod `FARGATE_SPOT`, `CACHE-001` non-prod ElastiCache Multi-AZ/Graviton, and `VPC-003` unattached EIP / `RDS PubliclyAccessible` IPv4 cost) either in `v1.0.0` or an immediate `v1.1.0` fast-follow dramatically broadens appeal from *"serverless SAM teams"* to *"all AWS CDK platform teams"*.

#### Blocker 6 (P2 — CI Ecosystem Polish): `--format sarif` Alongside `--format github`
- **Problem:** Enterprise GitHub Advanced Security and GitLab pipelines standardize on **SARIF 2.1.0** (`github/codeql-action/upload-sarif`) for code-scanning alerts, suppression tracking, and PR annotations (`checkov`, `trivy`, `cfn-lint`, and `cfn-idle-cost` all emit SARIF).
- **Recommendation:** Implementing `--format sarif` inside `ErrorReporter` (alongside `--format github` in Story #4) requires <150 lines of `serde_json` serialization with zero new crate dependencies and unlocks native GitHub Code Scanning out of the box.

#### Blocker 7 (P2 — Monorepo Multi-Stack Config & Cross-Stack CDK Awareness)
- **Problem A (`.ccs.toml` scoping):** Many CDK repositories synthesize both `MyApp-Dev.template.json` and `MyApp-Prod.template.json` into the same `cdk.out/` directory during a single `cdk synth`. While `ccs` already infers `EnvTier` per template path/stack name, a completely flat `.ccs.toml` (Roadmap Story #3) must distinguish `log_retention_days_prod` vs `log_retention_days_non_prod` (rather than a single global `log_retention_days`) and allow `ignore` rules scoped by stack/file pattern if one legacy stack cannot migrate yet.
- **Problem B (Multi-Stack CDK `LAMBDA-008` false-positive noise & `RDS-002` table breadth):** In real production CDK teams, `NetworkStack` defines `ec2.Vpc` + S3/DynamoDB Gateway Endpoints while `AppStack` imports the VPC (`Fn::ImportValue` / SSM) and attaches Lambdas. Because [`check_lambda_vpc_gateway_endpoints`](../../src/rules/aws/lambda.rs#L533-L595) inspects each template file in isolation without checking whether the VPC is defined in that template (or whether a sibling `cdk.out/*.template.json` defines Gateway Endpoints), every VPC-attached Lambda in `AppStack` triggers `LAMBDA-008`. Additionally, [`estimate_single_az_rds_monthly_usd`](../../src/rules/aws/rds.rs#L136-L156) currently maps 18 specific `db.*` sizes up to `xlarge`, returning `None` (`$/mo` omitted) for `2xlarge+`, `db.r6i.*`, `db.m7i.*`, etc.
- **Recommendation (Fold into Roadmap Story #3 & Rule Polish):**
  - Keep `.ccs.toml` flat at the top level (`preset`, `usage_tier`, `ignore`, `log_retention_days_prod`, `log_retention_days_non_prod`, `required_tags`), with optional `[[overrides]]` (`files = ["*Legacy*"]`, `ignore = ["LAMBDA-002"]`) when needed.
  - In `LAMBDA-008`, suppress or downgrade when `VpcConfig` references an *imported/external* VPC not defined in the current template (unless zero Gateway Endpoints exist across the entire `cdk.out/` workspace), and expand `RDS-002`'s static instance pricing lookup across full `t3/t4g/m5/m6i/m6g/m7i/m7g/r5/r6i/r6g/r7i/r7g` size families (`micro` through `16xlarge`).

---

## 4. Recommended `v1.0.0` Execution Checklist

| Priority | Action Item | Maps to `ROADMAP.md` |
| --- | --- | --- |
| **P0** | Rename crate to `cloud-cost-saver` in `Cargo.toml`; ship `cloud-cost-saver` binary (+ verified `ccs` alias); patch `skills/cloud-cost-saver/scripts/run-ccs.sh` to guard against `ccs-rs` / `@kaitranntt/ccs` `PATH` collision; publish to `crates.io`, `npmjs.com` (`npx cloud-cost-saver`), and Homebrew. | Story #1 (Expanded) |
| **P0** | Implement `--baseline .ccs-baseline.json` + `--write-baseline` using CDK-stable keys `(environment, cdk_path \|\| resource_id, rule_code)`, plus `--diff-base <json>` for zero-file PR delta comparisons. | Story #2 (Hardened) |
| **P1** | Implement optional `.ccs.toml` with split `prod` / `non_prod` thresholds (`log_retention_days_prod`, `log_retention_days_non_prod`, `required_tags`, `ignore`). | Story #3 |
| **P1** | Ship `action.yml` + `--format github` + `--format sarif`, featuring a **sticky PR Markdown Cost-Savings Delta comment** grouped by `cdk_path` (solving uncommitted `cdk.out/*.template.json` line mapping for CDK teams). | Story #4 (+ SARIF) |
| **P1** | Stamp `pricing_region: "us-east-1"`, `pricing_model: "on-demand-730h"`, and `pricing_updated_at` across JSON (`schema_version: "1.0"`), Text, and HTML outputs. | New (`v1.0.0` Trust) |
| **P1 / `v1.1`** | Expand rule catalog beyond serverless into **ECS Fargate (`ARM64` + non-prod `FARGATE_SPOT`)**, **ElastiCache / OpenSearch (non-prod Multi-AZ + Graviton)**, and **Public IPv4 / EIP (`$3.65/mo`)**, followed by `--region` rate tables. | New (Market Expansion) |

---

## Primary Sources Cited

1. **Infracost CLI v2 & Pricing:** [`github.com/infracost/cli`](https://github.com/infracost/cli), [`github.com/infracost/infracost/issues/190`](https://github.com/infracost/infracost/issues/190), [`github.com/infracost/infracost/issues/1872`](https://github.com/infracost/infracost/issues/1872), [`infracost.io/pricing`](https://www.infracost.io/pricing/), [`infracost.io/docs`](https://www.infracost.io/docs/)
2. **AWS CDK & CloudFormation Linters:**
   - `cdk-nag`: [`github.com/cdklabs/cdk-nag`](https://github.com/cdklabs/cdk-nag), [`RULES.md`](https://github.com/cdklabs/cdk-nag/blob/main/RULES.md)
   - `cfn-lint`: [`github.com/aws-cloudformation/cfn-lint`](https://github.com/aws-cloudformation/cfn-lint), [`docs/rules.md`](https://github.com/aws-cloudformation/cfn-lint/blob/main/docs/rules.md)
   - `cfn-guard`: [`github.com/aws-cloudformation/cloudformation-guard`](https://github.com/aws-cloudformation/cloudformation-guard), [`github.com/aws-cloudformation/aws-guard-rules-registry`](https://github.com/aws-cloudformation/aws-guard-rules-registry)
   - `Checkov`: [`github.com/bridgecrewio/checkov`](https://github.com/bridgecrewio/checkov)
   - `Trivy`: [`github.com/aquasecurity/trivy`](https://github.com/aquasecurity/trivy), [`trivy.dev`](https://trivy.dev/)
   - `c7n-left`: [`github.com/cloud-custodian/cloud-custodian/tree/main/tools/c7n_left`](https://github.com/cloud-custodian/cloud-custodian/tree/main/tools/c7n_left), [`cloudcustodian.io/docs/tools/c7n-left.html`](https://cloudcustodian.io/docs/tools/c7n-left.html)
3. **Open-Source Pre-Deploy CloudFormation / CDK Cost Tools & Skills:**
   - `cfn-idle-cost`: [`github.com/badmintoncryer/cfn-idle-cost`](https://github.com/badmintoncryer/cfn-idle-cost)
   - `C3X`: [`github.com/c3xdev/c3x`](https://github.com/c3xdev/c3x), [`c3x.dev`](https://c3x.dev)
   - `CloudBurn`: [`github.com/towardsthecloud/cloudburn`](https://github.com/towardsthecloud/cloudburn), [`cloudburn.io`](https://cloudburn.io)
   - AWS CloudFormation `EstimateTemplateCost`: [`docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_EstimateTemplateCost.html`](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_EstimateTemplateCost.html)
   - AWS Labs MCP Servers (`aws-pricing-mcp-server`, `billing-cost-management-mcp-server`): [`github.com/awslabs/mcp`](https://github.com/awslabs/mcp)
   - `serverless-cost-guardrails`: [`github.com/bolechen/serverless-cost-guardrails`](https://github.com/bolechen/serverless-cost-guardrails)
   - `cdk-cost-limit` & `cost-monitoring-construct`: [`github.com/revant-io/cdk-cost-limit`](https://github.com/revant-io/cdk-cost-limit), [`github.com/DataChefHQ/cost-monitoring-construct`](https://github.com/DataChefHQ/cost-monitoring-construct)
4. **Post-Deployment AWS FinOps Tools:**
   - Powerpipe / Steampipe `aws-thrifty`: [`github.com/turbot/steampipe-mod-aws-thrifty`](https://github.com/turbot/steampipe-mod-aws-thrifty), [`hub.powerpipe.io/mods/turbot/aws_thrifty`](https://hub.powerpipe.io/mods/turbot/aws_thrifty)
   - AWS Compute Optimizer: [`docs.aws.amazon.com/compute-optimizer/latest/ug/what-is-compute-optimizer.html`](https://docs.aws.amazon.com/compute-optimizer/latest/ug/what-is-compute-optimizer.html)
   - AWS Cost Optimization Hub: [`docs.aws.amazon.com/cost-management/latest/userguide/coh-what-is.html`](https://docs.aws.amazon.com/cost-management/latest/userguide/coh-what-is.html)
   - AWS Trusted Advisor: [`aws.amazon.com/premiumsupport/technology/trusted-advisor/`](https://aws.amazon.com/premiumsupport/technology/trusted-advisor/)
   - Cloud Custodian: [`cloudcustodian.io`](https://cloudcustodian.io/)
5. **Package Registries (`crates.io` & `npmjs.com`):**
   - `crates.io`: [`crates.io/crates/ccs-rs`](https://crates.io/crates/ccs-rs), [`docs.rs/crate/ccs-rs`](https://docs.rs/crate/ccs-rs), [`crates.io/crates/cloud-cost-saver`](https://crates.io/crates/cloud-cost-saver) (unregistered)
   - `npmjs.com`: [`npmjs.com/package/cloud-cost-saver`](https://www.npmjs.com/package/cloud-cost-saver) (unregistered), [`npmjs.com/package/ccs`](https://www.npmjs.com/package/ccs) (taken), [`npmjs.com/package/@kaitranntt/ccs`](https://www.npmjs.com/package/@kaitranntt/ccs), [`github.com/kaitranntt/ccs`](https://github.com/kaitranntt/ccs)
