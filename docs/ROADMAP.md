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

## Now (Next Release — `v0.7.0` — Adoption Hardening, Multi-Stack CDK & Container Rules)

### Story: Collision-Safe Crate & Binary Identity (`cloud-cost-saver`)
- Rename `[package] name = "cloud-cost-saver"` in `Cargo.toml` and ship `cloud-cost-saver` as the primary unambiguous binary (keeping `ccs` as a local convenience alias) to prevent `crates.io` / `npm` / `PATH` collisions with `ccs-rs` and `@kaitranntt/ccs` (*Claude Code Switcher*).
- Harden `skills/cloud-cost-saver/scripts/run-ccs.sh` to prefer `cloud-cost-saver` and verify `--version` / `--help` identity before executing any `ccs` binary found on `PATH`.

### Story: Multi-Stack CDK Accuracy & Pricing Provenance Metadata
- Eliminate multi-stack CDK `LAMBDA-008` false positives when `VpcConfig` imports an external VPC not defined in the current template (or when sibling `cdk.out/*.template.json` stacks already declare S3/DynamoDB Gateway Endpoints).
- Expand `RDS-002` static Single-AZ monthly pricing across full `t3/t4g/m5/m6i/m6g/m7i/m7g/r5/r6i/r6g/r7i/r7g` instance families (`micro` through `16xlarge`).
- Stamp `pricing_region` (`"us-east-1"`), `pricing_model` (`"on-demand-730h"`), and `pricing_updated_at` across `--format json` (`schema_version: "1.0"`), HTML report footers, and CLI summaries.

### Story: High-Spend Non-Serverless FinOps Rules (ECS Fargate, Cache/Search, EIP & ELB)
- Broaden coverage beyond serverless so container and platform CDK teams get immediate value:
  - **`ECS-001` (`Advisory`)**: `AWS::ECS::TaskDefinition` Fargate `X86_64` -> `ARM64` Graviton2 (**~20% off** compute, paired with `Dockerfile` architecture `safety_checks` in `skills/cloud-cost-saver`).
  - **`ECS-002` (`Advisory`)**: Non-prod Fargate services using on-demand `FARGATE` instead of `FARGATE_SPOT` capacity provider (**up to ~70% off** non-prod container compute).
  - **`CACHE-001` (`Drop-In` / `Advisory`)**: Non-prod `ElastiCache` / `OpenSearch` Multi-AZ & multi-replica clusters (**50%+ off**) and legacy x86 -> Graviton node families.
  - **`VPC-003` (`Drop-In`) & `ELB-001` (`Advisory`)**: Unattached `AWS::EC2::EIP` / avoidable public IPv4 charges (`$3.65/mo` per IP) and legacy Classic Load Balancers / redundant non-prod ALBs (`~$16.43/mo` fixed floor).

---

## Next (`v1.0.0` — Team Adoption, CI Gating & Zero-Rust Distribution)

### Story: Zero-Rust Package Distribution (`crates.io`, `npmjs.com`, Homebrew)
- Publish `cloud-cost-saver` to `crates.io` (`cargo install cloud-cost-saver`), a Homebrew tap (`brew install`), and `npmjs.com` so TypeScript/Python CDK developers can run `npx cloud-cost-saver scan` directly without Rust installed.

### Story: CDK-Stable Brownfield Baseline & PR Delta Mode (`--baseline` / `--diff-base`)
- Support `--baseline .ccs-baseline.json` and `--write-baseline .ccs-baseline.json` fingerprinted on CDK-stable `(environment, cdk_path || resource_id, rule_code)` tuples (never unstable `cdk.out` JSON line numbers) so brownfield repos only fail CI on *newly introduced* avoidable costs.
- Support `--diff-base <base-report.json>` for zero-file PR base-vs-head cost-savings delta comparisons in CI.

### Story: Optional `.ccs.toml` with `prod` / `non-prod` & Stack Overrides
- Auto-load an optional `.ccs.toml` keeping 95% of repos zero-config while supporting split environment thresholds (`log_retention_days_prod`, `log_retention_days_non_prod`, `preset`, `usage_tier`, `required_tags`, `ignore`) and optional `[[overrides]]` (`files = ["*Legacy*"]`, `ignore = [...]`) for multi-stack monorepos.

### Story: GitHub Action, Sticky CDK PR Delta Comments & SARIF
- Ship `action.yml` + `--format github` + `--format sarif` (`2.1.0` for GitHub Code Scanning).
- Post/update a **sticky PR Markdown Cost-Savings Delta comment** grouped by `cdk_path` + `cdk_hint` + `$/mo` impact so AWS CDK PRs get actionable inline review feedback even when `cdk.out/*.template.json` is `.gitignore`d.

---

## Later (`v1.1+` — Post-`1.0` Expansion)

### Story: Offline Multi-Region Pricing Tables (`--region`)
- Embed a compact offline regional rate table (`us-east-1`, `us-west-2`, `eu-west-1`, `eu-central-1`, `ap-northeast-1`, `ap-southeast-1`, etc.) and auto-detect target region from `cdk.out/manifest.json` or `samconfig.toml` when `--region` is omitted.
