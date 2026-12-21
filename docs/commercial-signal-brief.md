# Commercial Enforcement-Signal Brief: `anti-llm-cheat-lsp`

**Crate:** `anti-llm-cheat-lsp` `26.6.30` (CalVer `YY.M.patch`, MIT OR Apache-2.0, `publish = false`)
**Repo status:** dormant (as-of commit `c828e4f6d8`, last commit 2026-09-26; 13,846 `.rs` lines across 101 files)

## 1. Target Buyer

- **CISO / Application Security:** Needs deterministic, auditable gating against unverified AI-generated code patterns and unsafe shortcuts before merge.
- **VP of Engineering / Platform Lead:** Needs CI- and editor-time enforcement that blocks placeholder stubs, hedge comments, dead alternative functions, and unverified documentation claims without relying on LLM self-attestation.
- **Internal Audit / Compliance:** Needs machine-readable event logs (OCEL 2.0) and cryptographically digested admission receipts (BLAKE3) tied to actual transcripts and rule evaluations.

## 2. Live Enforcement Signals Answered

Automated static/AST honesty, durability, and policy gating in CI and IDE loops:

- **Completeness & honesty:** Flags hedge comments admitting incomplete implementations (`ANTI-LLM-HEDGE-001`), victory-claim terms (`VICTORY_TERMS`), and overclaim/unverified route language in Markdown docs.
- **Durability & dead-code drift:** Flags dead alternative functions (`_v2`, `_alt`, `_correct`, `_fixed`, `_working`) defined but never called (`ANTI-LLM-DEAD-ALT-001`), plus `unwrap()`/`panic!()` and direct file mutation on read-only paths.
- **Supply-chain & contract policy:** Checks `Cargo.toml`/`Cargo.lock` for CalVer version laws and disallowed plain `tower-lsp` usage; validates JSON-RPC `initialize` capability transcripts and BLAKE3-digested admission receipts.
- **Audit trail:** Emits OCEL 2.0 event outputs (`ocel::write_ocel_outputs`), Directly-Follows Graph and Declare conformance virtual docs, and live blocking diagnostics (`anti-llm://failset`).

## 3. Verified Capabilities (from `README.md` and `Cargo.toml`)

- **Six detection layers:** (1) Aho-Corasick raw text scanner, (2) tree-sitter AST scanner for Rust (`tree-sitter-rust 0.24`) and TypeScript (`tree-sitter-typescript 0.23.2`), (3) Cargo manifest/lock parser, (4) Markdown claims parser, (5) JSON-RPC transcript parser, and (6) BLAKE3 receipt JSON validator (`blake3 1`).
- **Rule & config surface:** 27 rule modules under `src/rules/` plus per-repository overrides via `anti.toml` (fallback `anti-llm.toml`); works with no config file.
- **CLI & LSP 3.18 surface:** `clap-noun-verb` CLI with `serve --stdio` and `scan --dir <path>`, plus `gen_receipts` binary. Built on `lsp-max` with 93/95 LSP 3.18 methods recorded as `Wired` or `Refuses` in `docs/COVERAGE_LSP318_LSIF06.md` and 9 `anti-llm://` virtual documents (`ggen://<symbol>` supported).
- **Hardened Rust baseline & CI:** `unsafe_code = "forbid"`, clippy `pedantic`/`unwrap_used`/`expect_used` warnings, `rust-version = "1.82.0"` (nightly toolchain pinned in `rust-toolchain.toml` and guarded by `tests/ci_toolchain_guard.rs`). CI runs `RUSTFLAGS=-D warnings`, fmt, clippy, workspace tests, `cargo doc`, MSRV check, `cargo-deny`, `typos`, `cargo llvm-cov`, and `rustsec/audit-check`.

## 4. Honest Limits

- **Not standalone:** Requires sibling local path checkouts (`../star-toml`, `../lsp-max`, `../lsp-max/crates/lsp-max-adapters/lsp-max-ast`, `../lsp-max/crates/playground`) and `[patch.crates-io]` entries (`../wasm4pm/wasm4pm`, `../wasm4pm-compat`, `../lsp-types-max`); cannot be built or distributed from crates.io as-is (`publish = false`).
- **Dormant maintenance state:** Last commit was a dependabot bump on 2026-09-26 (73 days prior to the repo README snapshot on 2026-12-08); 18 total commits.
- **Incomplete protocol surfaces:** 2 of 95 LSP 3.18 methods remain `Absent` (`exit`, `$/cancelRequest`). The 38-element LSIF 0.6 graph is modeled as `OPEN` with no transcripts or receipts produced.
- **Language scope:** Tree-sitter AST rules currently cover only Rust and TypeScript; other languages rely on raw text, manifest, Markdown, or JSON scanners.
- **No empirical efficacy benchmarks:** No published false-positive/false-negative rates, customer deployments, or enterprise adoption metrics exist in the repo. `benches/perf_refactors.rs` exists, but no throughput numbers are claimed here.
- **Heuristic boundaries:** Lexical/AST rules catch known cheating patterns and policy violations; they do not formally prove runtime correctness or eliminate all subtle defects.
- **Side-effecting scan CLI:** `scan --dir` writes OCEL outputs under the target directory, and `gen_receipts` writes into `receipts/` in-repo; CI integration must account for output paths.
