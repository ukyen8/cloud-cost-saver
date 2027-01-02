# Cloud Cost Saver (`cloud-cost-saver`) — Product Backlog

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

## Now (Next Release — `v1.0.0` — Team Adoption, CI Gating & Zero-Rust Distribution)

### Story: Zero-Rust Package Distribution, CDK Unit-Test Helper & Pre-Commit Hook
- Publish `cloud-cost-saver` to `crates.io` (`cargo install cloud-cost-saver`), a Homebrew tap (`brew install`), and `npmjs.com` so TypeScript/Python CDK developers can run `npx cloud-cost-saver scan` directly without Rust installed.
- Support `-t -` (`stdin`) in `cloud-cost-saver scan` and export a lightweight TypeScript/JS helper (`scanTemplate` / `assertNoCostLeaks` + `.d.ts` types) from the `cloud-cost-saver` npm package so CDK teams can check `Template.fromStack(stack).toJSON()` directly inside `npm test` (Jest/Vitest) without writing `cdk.out/` to disk.
- Include `.pre-commit-hooks.yaml` at the repository root for drop-in `pre-commit` adoption in SAM/CloudFormation repos, plus a copy-paste `AGENTS.md` / `CLAUDE.md` rule snippet in `README.md`.

### Story: CDK-Stable Brownfield Baseline, PR Delta Mode & `--min-savings` Gate
- Support `--baseline .cloud-cost-saver-baseline.json` and `--write-baseline .cloud-cost-saver-baseline.json` fingerprinted on CDK-stable `(environment, cdk_path || resource_id, rule_code)` tuples (never unstable `cdk.out` JSON line numbers) so brownfield repos only fail CI on *newly introduced* avoidable costs.
- Support `--diff-base <base-report.json>` for zero-file PR base-vs-head cost-savings delta comparisons and `--min-savings <USD>` so teams can gate CI only when avoidable monthly waste exceeds a dollar threshold.

### Story: Optional `.cloud-cost-saver.toml` with `prod` / `non-prod` & Stack Overrides
- Auto-load an optional `.cloud-cost-saver.toml` keeping 95% of repos zero-config while supporting split environment thresholds (`log_retention_days_prod`, `log_retention_days_non_prod`, `preset`, `usage_tier`, `min_savings_usd`, `required_tags`, `ignore`) and optional `[[overrides]]` (`files = ["*Legacy*"]`, `ignore = [...]`) for multi-stack monorepos.

### Story: GitHub Action, Zero-Noise Sticky PR Delta Comments & SARIF
- Ship `action.yml` + `--format github` + `--format sarif` (`2.1.0` for GitHub Code Scanning).
- Always render the full report to `$GITHUB_STEP_SUMMARY` (zero token permissions, zero notification spam).
- **Zero-noise PR UX**: stay silent (`0` comments) when a PR introduces zero new findings; post/update **one single sticky PR comment** (`<!-- cloud-cost-saver-sticky -->`) in-place showing only the PR delta (new leaks added or `-$X/mo` net savings captured), grouped by `cdk_path` / `source_location` with collapsible `<details>` patches and suppression syntax (no noisy inline PR review suggestion threads).

---

## Later (`v1.1+` — Post-`1.0` Expansion)

### Story: Offline Multi-Region Pricing Tables (`--region`)
- Embed a compact offline regional rate table (`us-east-1`, `us-west-2`, `eu-west-1`, `eu-central-1`, `ap-northeast-1`, `ap-southeast-1`, etc.) and auto-detect target region from `cdk.out/manifest.json` or `samconfig.toml` when `--region` is omitted.

### Story: Local Stdio MCP Subcommand (`cloud-cost-saver mcp`)
- Optional zero-server local `stdio` JSON-RPC MCP mode exposing `scan` and `explain` for MCP-only clients (Claude Desktop, IDE MCP directories) if requested post-launch.
