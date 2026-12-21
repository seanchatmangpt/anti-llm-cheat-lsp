# anti-llm-cheat-lsp — Brief

**One-line summary:** A Rust LSP 3.18 server and directory scanner (`v26.6.30`, CalVer `YY.M.patch`, `publish = false`) that flags common LLM-generated shortcut, overclaim, stub, and structural-hygiene patterns as LSP diagnostics, OCEL 2.0 events, and virtual documents.

## What Is Verified

- **CLI & LSP surface** (`src/nouns/server.rs`, `src/server.rs`):
  - `serve --stdio` runs the `lsp-max`-based LSP server; `scan --dir <path>` writes OCEL outputs under the target directory and prints `file:line: message` diagnostics.
  - Per-repo overrides load from `anti.toml` (falling back to `anti-llm.toml`); runs with no config file.
  - Nine `anti-llm://` virtual documents served from memory (including `failset`, `lsp318-matrix`, `lsp318-full-matrix`, `lsif06-matrix`, `receipt-ledger`, `forbidden-implications`, `checkpoint-status`, `ocel-log`, and `process-model`) plus `ggen://<symbol>`.
  - `docs/COVERAGE_LSP318_LSIF06.md` records 93/95 LSP 3.18 methods as `Wired` or `Refuses` (`exit` and `$/cancelRequest` remain `Absent`).
- **Detection layers:** Aho-Corasick raw-text scanning (`src/engine.rs`), tree-sitter AST parsers for Rust and TypeScript (`src/parsers/`), `Cargo.toml`/`Cargo.lock` parsers, Markdown claims parser, JSON-RPC transcript parser, and BLAKE3 receipt JSON validator (`src/bin/gen_receipts.rs` regenerates receipts from `transcripts/`).
- **Engineering constraints (`Cargo.toml`):** Rust 2021, `rust-version = "1.82.0"` (CI pins `nightly-2026-04-15` in `rust-toolchain.toml` guarded by `tests/ci_toolchain_guard.rs`), `unsafe_code = "forbid"`, Clippy `pedantic` / `unwrap_used` / `expect_used` at `warn`, LTO release profile. CI config covers fmt, clippy, workspace tests, `cargo doc`, `cargo-deny`, `typos`, `llvm-cov`, and `rustsec/audit-check`.

## Rule Families

The working tree groups 33 rule modules under `src/rules/core_rules.rs` (10) and `src/rules/domain_rules.rs` (23), plus `src/rules/ocel/`:

- **Core rules (`core_rules.rs`):** `authority`, `complexity`, `contract`, `dead_alt` (`ANTI-LLM-DEAD-ALT-001`), `determinism`, `elixir_ast_rules`, `ggen` (`GGEN-TPL-*`, `GGEN-YIELD-*`, `GGEN-SRC-*`, `GGEN-RQ-*`, `GGEN-SHACL-*`), `hollow` (Rust/TS/Tera/Elixir stubs and silent error-swallowing), `oracle`, `test`.
- **Domain rules (`domain_rules.rs`):** `backpressure`, `claims` (`VICTORY_TERMS` overclaim detection with per-repo `domain_terms` exemptions and negation checks), `declare_laws`, `elixir_secrets`, `hedge` (`ANTI-LLM-HEDGE-001`/`-002`), `lsif06`, `lsp318`, `lsp318_coverage`, `mutation`, `ocel_rules`, `otp`, `placeholder` (fake-alignment patterns), `receipts`, `refgraph`, `routes`, `rust_smells`, `standing`, `surface`, `trace`, `typescript`, `typescript_ast`, `version`, `wait`.

## Complexity Metrics vs. Admissibility Rules

The crate mixes **blocking admissibility rules** with **non-blocking complexity/metric heuristics**—they should not be equated:

- **Non-blocking heuristics (`blocking: false`):** Function length (`ANTI-LLM-METRIC-001`), cyclomatic complexity (`METRIC-002`), nesting depth (`METRIC-003`), closure depth (`METRIC-006`), and Halstead volume/vocabulary/operator-dominance checks (`HALSTEAD-001`/`-002`/`-003`, scoped to `breeds/` or `src/breeds`). These flag review candidates; they do not prove code is wrong or cheated.
- **Blocking admissibility rules (`blocking: true`):** Explicit shortcut/stub/law violations—e.g. `ANTI-LLM-METRIC-004` (literal-dense lookup tables in breed src), `ANTI-LLM-METRIC-005` (`>20`-arm match dispatch in breed src), `ANTI-LLM-COMPLEXITY-001`, blocking `hollow` stubs (`todo!()`, `unimplemented!()`, `let _ = ...try_*`), and contract/receipt/standing checks. Note that even blocking rules are syntactic/pattern-based gates, not semantic equivalence proofs.

## Honest Limits

- **Not standalone:** `Cargo.toml` uses `publish = false`, path dependencies on sibling checkouts (`../star-toml`, `../lsp-max`, `../lsp-max/crates/lsp-max-adapters/lsp-max-ast`, `../lsp-max/crates/playground`), and `[patch.crates-io]` for `../wasm4pm/wasm4pm`, `../wasm4pm-compat`, and `../lsp-types-max`. External adopters cannot run `cargo install`.
- **Ecosystem-specific rules:** Several rule families (`ggen`, `standing`, `lsp318`, `lsif06`, `breeds/` scoping, `elixir_ast_rules`, `otp`, CalVer version laws) encode conventions of the author's sibling repositories rather than general-purpose lint standards.
- **LSIF 0.6 is unreceipted:** All 38 modeled LSIF 0.6 elements have status `OPEN` (no transcripts or receipts produced).
- **LSP surface gaps:** `exit` and `$/cancelRequest` remain `Absent`.
- **Side effect on scan:** `scan --dir` writes OCEL output files into the target directory before printing diagnostics.
- **Dormant / doc drift:** `README.md` records `main` at `c828e4f6d8` (last commit 2026-09-26, dependabot bump, dormant as of 2026-12-08) and cites "27 modules plus `mod.rs`" under `src/rules/`, whereas the working tree consolidates 33 rule modules into `core_rules.rs` and `domain_rules.rs`.
- **Static heuristics, not formal verification:** Pattern matching, AST checks, and Halstead/cyclomatic thresholds reduce obvious LLM shortcuts and overclaims, but produce both false positives (needing `anti.toml` exemptions) and false negatives against novel or obfuscated cheating.
