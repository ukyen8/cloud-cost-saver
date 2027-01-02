# AGENTS.md — `cloud-cost-saver` Engineering Guidelines

## 1. Core Principles

- **Root-cause first**: Trace the full pipeline (`raw YAML/JSON` → `CloudFormation` + `LineMarker` → parameter/condition resolution → rule checks → `ErrorReporter`) and fix issues upstream at the parser/model boundary rather than adding downstream workarounds.
- **Resilient on untrusted input**: Real CloudFormation, SAM, and synthesized CDK (`cdk.out/*.template.json`) templates contain intrinsics (`!Ref`, `!Sub`, `Fn::*`), missing `Properties`, and custom resource types. Degrade or skip gracefully when a property has an unexpected shape—never crash the scan.

## 2. Mandatory Quality Gates

Run all three checks and reach zero warnings and zero failures before finishing any code or template change:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

- Refactor underlying code patterns rather than silencing diagnostics with `#[allow(clippy::...)]` or `#[allow(dead_code)]`.
- Ask the user before adding or upgrading dependencies in `Cargo.toml`.

## 3. Rust Conventions

- **No panics in production `src/`**: Propagate I/O and top-level parse errors via `Result<T, E>` and `?`. Navigate optional YAML/JSON nodes with pattern matching (`let Some(...) = ... else { continue; }`, `if let`, `.and_then()`). Reserve `.unwrap()`, `.expect()`, and raw slice indexing strictly for `#[cfg(test)]`.
- **Borrow by default**: Pass read-only references (`&str`, `&[T]`, `&CloudFormation`, `&Value`) into rules and reporters; clone only when mutating resolved template state.
- **Exhaustive domain types**: Model rule IDs, presets, severities, and findings as `enum`s/structs so `match` statements fail at compile time if a new rule isn't fully wired.

## 4. Architecture Invariants

- **Dual-parser boundary (`src/parsers/`)**: `cfn.rs` resolves semantic state (parameters, `Globals`, `Conditions`, `Resources`); `mod.rs` (`LineMarker`) resolves **1-indexed** source line numbers and inline suppressions. Keep line reporting consistent across text, JSON, and HTML (`templates/report.html`).
- **Stateless rules (`src/rules/aws/`)**: Rules are pure checks over `&CloudFormation` + `&RuleConfig` reporting to `ErrorReporter`. Every new or changed rule requires `rstest` coverage for both violation and pass cases.
