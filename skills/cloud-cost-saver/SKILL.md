---
name: cloud-cost-saver
description: >-
  Quantify monthly AWS cost savings ($/mo and % unit-rate cuts) and safely patch
  CloudFormation, AWS SAM (template.yaml / samconfig.toml), and AWS CDK
  constructs using cloud-cost-saver. Use when asked to reduce AWS cloud
  bills, run a FinOps or IaC cost audit, right-size NAT Gateways, VPC Flow Logs,
  Elastic IPs, ALB/CLB Load Balancers, CloudFront, WAFv2, ECS Fargate, ECR,
  ElastiCache, OpenSearch, Lambda, Step Functions, CloudWatch Logs, RDS, Aurora
  Serverless, DynamoDB, API Gateway, S3, EBS, EFS, SQS, Kinesis, KMS, or Secrets
  Manager, or optimize AWS templates before deployment.
---

# Cloud Cost Saver (`cloud-cost-saver`) — Automated AWS FinOps Workflow

Turn `cloud-cost-saver` findings into codebase-verified AWS CDK, AWS SAM, and CloudFormation patches with exact monthly `$` and `%` unit-rate savings.

Follow all four steps in order. Do not edit repository files until the user approves the ranked plan in Step 4.

---

## Step 1: Discover Templates or Synthesize AWS CDK

Inspect the workspace to identify how infrastructure is authored:

1. **AWS CDK (`cdk.json` present):**
   - Check whether `cdk.out/*.template.json` already exists and matches current construct code.
   - If `cdk.out/` is missing or stale, synthesize templates locally without deploying:
     ```bash
     npx cdk synth --quiet
     ```
     *(For Python/Maven/Gradle/.NET CDK apps without `npx`, run `cdk synth --quiet` in the repo's virtual environment or build tool.)*
2. **AWS SAM or CloudFormation:**
   - Check the workspace root for `template.yaml`, `template.yml`, `template.json`, and `samconfig.toml`.
   - If templates live in subdirectories (e.g., `infra/`, `deploy/`, `cfn/`, `stacks/`), record those template paths or directories for `-t`.

**Completion criterion:** Target template path(s) (or `cdk.out/`) and authoring flavor (`cdk`, `sam`, or `cfn`) are identified.

---

## Step 2: Run `cloud-cost-saver scan --format json`

Invoke `cloud-cost-saver` through the bundled [`scripts/run-cloud-cost-saver.sh`](scripts/run-cloud-cost-saver.sh) bootstrapper. It prefers `cloud-cost-saver` on `PATH` (verifying `--version` / `--help` identity so unrelated binaries on `PATH` are never executed), or automatically downloads, SHA-256-verifies, and caches the prebuilt GitHub Release binary when Rust is not installed:

```bash
"<path-to-this-skill>/scripts/run-cloud-cost-saver.sh" scan --format json --usage-tier medium --no-fail
```

- Pass `-t <file-or-dir>` only when templates are outside the workspace root (zero-flag `scan` auto-discovers `./cdk.out/*.template.json` first, then `./template.yaml` + `./samconfig.toml`).
- Pass `-s <path/to/samconfig.toml>` if `samconfig.toml` is in a non-root directory.
- Pass `-e <env>` (e.g., `-e dev` or `-e prod`) only when the user asks to evaluate a specific environment tier override.
- Need full offline pricing math or before/after examples for a specific rule? Run `"<path-to-this-skill>/scripts/run-cloud-cost-saver.sh" explain <RULE-ID>`.

Parse the JSON output (`schema_version: "1.0"`):
- Provenance metadata: `pricing_region` (`"us-east-1"`), `pricing_model` (`"on-demand-730h"`), and `pricing_updated_at`.
- `summary`: `total_fixed_monthly_savings_usd`, `total_estimated_usage_monthly_savings_usd`, `drop_in_findings`, `advisory_findings`, and per-environment rollups in `environments[]`.
- `findings[]`: `code`, `title`, `confidence_tier` (`"drop-in"` | `"advisory"`), `environment`, `environment_tier` (`"prod"` | `"non-prod"`), `resource_id`, `resource_type`, `cdk_path`, `source_location`, `file`, `line`, `fixed_monthly_savings_usd`, `estimated_usage_monthly_savings_usd`, `rate_reduction_percent`, `unit_rate_delta`, `pricing_explanation`, `safety_checks`, and `remediation` (`summary`, `before_yaml`, `after_yaml`, `cdk_hint`).
- Optional `unused_suppressions[]`: stale or unknown `# cloud-cost-saver-ignore` directives that no longer match any active finding and can be cleaned up.

**Completion criterion:** JSON `{ pricing_region, pricing_model, summary, findings }` is parsed. If `summary.total_findings == 0`, report that no avoidable cost leaks were detected across the scanned environment(s) (mentioning any stale `unused_suppressions` if present) and stop.

---

## Step 3: Verify `safety_checks` Against Application & IaC Source

Map every finding to its editable authoring source and verify its preconditions in application code:

1. **Locate the authoring construct (never hand-edit generated `cdk.out/*.template.json`):**
   - **CDK (`cdk_path != null`):** If `finding.source_location` is populated (resolved automatically from `cdk.out/tree.json`, `cdk.out/manifest.json`, or `aws:cdk:metadata` traces, e.g., `"lib/api-stack.ts:28"` or `"infra/worker_stack.py:54"`), open that authoring file and line directly. Otherwise split `cdk_path` (`<StackName>/<ConstructId>/...`) to locate the construct definition in `lib/`, `bin/`, `src/`, or `infra/`. Use `remediation.cdk_hint` as the target construct pattern.
   - **SAM / CloudFormation (`cdk_path == null`):** Read `file` around `line` (1-indexed). Check `Globals`, `Parameters`, `Mappings`, `Conditions`, and `samconfig.toml` if the property is inherited or environment-parameterized.
2. **Audit `finding.safety_checks` against application source code:**
   - Read [`references/codebase-safety-checks.md`](references/codebase-safety-checks.md) and run the matching source checks (`Dockerfile` multi-arch/`arm64` & `SIGTERM` handling, `package.json`, `pyproject.toml`/`requirements.txt`, `Cargo.toml`, Lambda layers & `EventSourceMapping` batch/filter handlers, Step Functions ASL `< 5 min` / `.waitForTaskToken` / idempotency, CloudWatch Metric/Subscription Filters, RDS/ElastiCache/OpenSearch engine versions, KMS KeyPolicies & encryption context ARNs, SQS SDK socket timeouts, DynamoDB GSI `Query`/`Scan` projections, API Gateway REST features & Lambda event v2 handlers, Secrets Manager SDK/IAM calls).
3. **Classify each finding with concrete repo evidence:**
   - **`SAFE`**: All `safety_checks` verified compatible in source; ready to patch IaC directly.
   - **`NEEDS APP EDIT`**: Compatible once paired with specific application, `Dockerfile`, ASL, or IAM code edits (cite exact app files/lines alongside the IaC change).
   - **`KEEP / SUPPRESS`**: Workload legitimately requires the current configuration; recommend an inline `# cloud-cost-saver-ignore: <CODE> -- <reason>` comment (YAML) or `.addMetadata('cloud-cost-saver', { ignore: [{ id: '<CODE>', reason: '...' }] })` (CDK) instead of changing infrastructure behavior.

**Completion criterion:** Every finding is mapped to an editable source file + line and assigned `SAFE`, `NEEDS APP EDIT`, or `KEEP / SUPPRESS` with evidence from the codebase.

---

## Step 4: Present Ranked Savings Table & Patch Source on Approval

Present the results concisely:

1. **Executive Summary:** Show per-environment fixed monthly savings (`$/mo`) + estimated usage savings (`$/mo` at `medium` usage tier) alongside pricing provenance (`pricing_region` / `pricing_model`), separating zero-risk `drop-in` wins from `advisory` refactors.
2. **Ranked Savings Table:** Order findings by:
   - `drop-in` tier before `advisory` tier, then
   - highest monthly dollar impact descending (`fixed_monthly_savings_usd`, then `estimated_usage_monthly_savings_usd`, then `rate_reduction_percent`).

   | # | Rule | Tier | Env | Authoring Location | Monthly Savings | Verdict & Codebase Check | Proposed Change |
   |---|------|------|-----|--------------------|-----------------|--------------------------|-----------------|

3. **Request User Approval:** Ask which items to apply (for example: *"Apply all SAFE drop-in wins"*, *"Apply items #1–#3"*, or *"Also add cloud-cost-saver-ignore suppressions for KEEP items"*).
4. **Apply & Verify:**
   - Patch the approved authoring files (CDK constructs or SAM/CloudFormation YAML/JSON, plus any paired app/`Dockerfile` files for approved `NEEDS APP EDIT` items).
   - If CDK, re-run `npx cdk synth --quiet` to regenerate `cdk.out/`.
   - Re-run `"<path-to-this-skill>/scripts/run-cloud-cost-saver.sh" scan --format json --usage-tier medium --no-fail` (with `-t` if needed) to confirm all patched findings are eliminated and report the verified monthly savings captured.
