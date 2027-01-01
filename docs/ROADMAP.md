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

## Now (Next Release — `v0.6.0` — AI Agent Skill & Public Validation)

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
