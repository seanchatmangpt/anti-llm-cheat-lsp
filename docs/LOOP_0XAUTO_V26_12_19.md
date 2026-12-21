# `anti-llm-cheat-lsp` Mapping to `LOOP-0xAUTO` v26.12.19 (`verify` / `RedWitness`)

Status: **Mapping specification (documentation only — `anti-llm-cheat-lsp` does not emit `LoopReceipt` or `LoopChain` artifacts today).**

This document maps `anti-llm-cheat-lsp` scan diagnostics (`AntiLlmDiagnostic`) to the `verify` state and `RedWitness` gate of `LOOP-0xAUTO` v26.12.19 (`../graphlaw/contracts/loop-0xauto-v26.12.19.schema.json`). It distinguishes **blocking admissibility rules** (`blocking: true`, LSP `ERROR`) from **non-blocking metrics and warnings** (`blocking: false`, LSP `WARNING`), and states what the scanner does and does not prove.

## 1. Contract Authorities

| Artifact | Path | Relevant Surface |
| --- | --- | --- |
| `LOOP-0xAUTO` v26.12.19 schema | `../graphlaw/contracts/loop-0xauto-v26.12.19.schema.json` | `LoopState` (`sense`, `ingest`, `validate`, `mutate`, `verify`, `commit`, `rollback`, `refused`), `LoopReceipt`, `LoopChain` |
| Diagnostic record & LSP severity | `src/core.rs` (`diagnostics::AntiLlmDiagnostic`, lines 690–731) | `blocking: true` -> `DiagnosticSeverity::ERROR`; `blocking: false` -> `DiagnosticSeverity::WARNING` |
| CLI gate entrypoint | `src/main.rs` (lines 84–219) | `anti-llm-cheat-lsp scan` with `--json`, `--blocking-only`, `--exit-code`, `--changed-only` |
| Rule packs | `src/rules/mod.rs` | `core_rules` (`src/rules/core_rules.rs`) and `domain_rules` (`src/rules/domain_rules.rs`) |
| Per-repo config overrides | `anti.toml` (or `anti-llm.toml`) | `ANTI-LLM-DOMAIN-*` rules, `[standing]`, `[surface] non_blocking_path_prefixes` |
| Arrow blackboard slab spec | `docs/ARROW_BLACKBOARD.md` | Optional fixed-width `GLAWARRW` v2 projection (`severity`: `1 = ERROR`, `2 = WARNING`); spec only, not yet wired |

## 2. Gate Execution Boundary (`verify` -> `commit` | `refused` | `rollback`)

`anti-llm-cheat-lsp` runs inside the `verify` phase of a single-WIP (`wip_active <= 1`, `wip_ceiling == 1`) iteration. The gate invocation is:

```sh
anti-llm-cheat-lsp scan --dir <REPO> --changed-only --json --exit-code
```

Exit-code semantics implemented in `src/main.rs` (lines 180–218):

| Condition | Exit Code | `LOOP-0xAUTO` Transition |
| --- | --- | --- |
| `has_blocking == false` and no `ANTI-LLM-CONFIG-001` | `0` | Static admissibility check passes; `verify` may advance to `commit` only after dynamic `RedWitness` tests also pass |
| `has_blocking == true` (at least one `blocking: true` diagnostic) | `1` | Gate fails -> `refused` (with `refusal_code` set to the offending `ANTI-LLM-*` code or batch code) or `rollback` |
| `ANTI-LLM-CONFIG-001` present (config load/schema failure) | `1` | Fail-closed -> `refused` (`refusal_code: "ANTI-LLM-CONFIG-001"`), regardless of `--exit-code` |
| CLI/IO/git error during scan (with `--exit-code`) | `2` | Fail-closed -> `refused` (without `--exit-code`, exits `1`) |
| Non-blocking warnings only (`blocking: false`) | `0` | Does **not** block `verify -> commit`; record as advisory output only |

Note: running `scan` **without** `--exit-code` exits `0` even when blocking diagnostics are present (unless `ANTI-LLM-CONFIG-001` fires). A `LOOP-0xAUTO` harness **must** pass `--exit-code` (or parse `--json` and inspect `d.blocking`) to enforce the gate.

## 3. Blocking Admissibility Rules (`blocking: true` — Gate-Blocking)

Any diagnostic emitted with `blocking: true` maps to LSP `DiagnosticSeverity::ERROR` and fails the `verify` static admissibility gate. In `LOOP-0xAUTO`, it prevents `verify -> commit` and requires `refused` or `rollback` until remediated.

| Rule Family | File / Source | What It Rejects | Relevance to `RedWitness` Gate |
| --- | --- | --- | --- |
| `ANTI-LLM-ADMIT-001..006` | `src/rules/domain_rules.rs` | Admissibility law violations | Rejects invalid admission claims before `commit` |
| `ANTI-LLM-AUTH-002, 004..009` | `src/rules/core_rules.rs` | Authority bypass / string-authority patterns | Rejects unanchored authorization in code under test |
| `ANTI-LLM-BP-001` | `src/rules/domain_rules.rs` | Unbounded backpressure pattern | Fails closed on unsafe queueing |
| `ANTI-LLM-CHANGELOG-001` | `src/rules/domain_rules.rs` | Changelog laundering | Blocks unbacked release claims |
| `ANTI-LLM-CHEAT-001..009` | `src/rules/core_rules.rs` | Direct LLM cheat patterns (e.g., bypasses, fake alignment, hardcoded oracles) | Directly targets fabricated pass states |
| `ANTI-LLM-CLAIM-004..006` | `src/rules/domain_rules.rs` | Unverified victory/route claims in docs/comments | Rejects claiming a pass without backing evidence |
| `ANTI-LLM-COMPLEXITY-001` | `src/rules/core_rules.rs` | Admissibility-blocking complexity violation | Fails closed |
| `ANTI-LLM-CONFIG-001` | `src/engine.rs`, `src/main.rs` | Invalid or unreadable `anti.toml` / `anti-llm.toml` | Always exits `1`; prevents silent config bypass |
| `ANTI-LLM-CONTRACT-001..007` | `src/rules/core_rules.rs` | Contract violations | Fails closed |
| `ANTI-LLM-CRYPTO-001..002` | `src/rules/core_rules.rs` | Weak/prohibited cryptographic usage | Protects digest integrity assumptions |
| `ANTI-LLM-DEAD-ALT-001..002` | `src/rules/core_rules.rs` | Unused `_v2`/`_alt`/`_fixed`/`_working` alternative functions | Flags dead code left alongside active path |
| `ANTI-LLM-DECLARE-001..006` | `src/rules/domain_rules.rs` | Process-mining Declare constraint violations | Fails closed on workflow law breaks |
| `ANTI-LLM-DOMAIN-001..002` | `anti.toml` | Repo-local forbidden string patterns (`engine_source.*synthetic`, `'sha-?256'`) | Repo-configured blocking refusal |
| `ANTI-LLM-ELIXIR-*` (blocking subset) | `src/rules/core_rules.rs` | Blocking Elixir AST checks (`AUTH-001..003`, `BP-001/003/004`, `CONTRACT-001..003`, `DET-001..002`, `DUR-001..004`, `HOLLOW-001..002`, `ORACLE-003..005`, `OTP` blocking subset, `PARSE-001`, `SECRET-001..003`, `TEST-001..002`, `WAIT-001..002`) | Rejects nondeterminism, secret leaks, hollow stubs, weak tests, unbounded waits |
| `ANTI-LLM-HEDGE-001..002` | `src/rules/domain_rules.rs` | Hedge comments ("In a real implementation...", "For now...") and deferral markers | Blocks incomplete stubs masquerading as done |
| `ANTI-LLM-HOLLOW-001..006, 009..013, 015..019, 021` | `src/rules/core_rules.rs` | `unimplemented!()`, `todo!()`, `panic!` stubs, `TODO`/`FIXME`/`PLACEHOLDER`, `Ok(vec![])`, TS/Tera/Elixir hollow & silent-swallow patterns | Blocks hollow implementations and error swallowing |
| `ANTI-LLM-LSP318-COMB` | `src/rules/domain_rules.rs` | LSP 3.18 combinatorial surface gap | Fails closed on missing surface |
| `ANTI-LLM-METRIC-004..005` | `src/rules/core_rules.rs` | Literal-dense function (`fn_literal_dense`) and large match dispatch (`fn_large_match`) in breed source | Blocking because they indicate hardcoded oracle lookup tables rather than computed logic |
| `ANTI-LLM-MUT-001..002` | `src/rules/domain_rules.rs` | Production/authority mutation violations | Blocks unguarded state mutation |
| `ANTI-LLM-OCEL-*` | `src/rules/domain_rules.rs` | OCEL 2.0 binding/event/compat violations | Fails closed on missing event provenance |
| `ANTI-LLM-ORACLE-001..004, 006..008, 011` | `src/rules/core_rules.rs` | Oracle/seeded-RNG/lookup-table cheating patterns | Directly targets fake witness satisfaction |
| `ANTI-LLM-OTP-006` | `src/rules/domain_rules.rs` | Discarded `_ = Process.monitor(` ref | Fails closed on dropped monitor ref |
| `ANTI-LLM-PLACEHOLDER-001..003` | `src/rules/domain_rules.rs` | Placeholder markers | Blocks incomplete artifacts |
| `ANTI-LLM-RECEIPT-001..010, 012` | `src/rules/domain_rules.rs` | Malformed, missing, or narrative-as-law receipts | Directly guards receipt integrity |
| `ANTI-LLM-REFGRAPH-001` | `src/rules/domain_rules.rs` | Bounded reference-graph violation | Fails closed |
| `ANTI-LLM-ROUTE-001, 008` | `src/rules/domain_rules.rs` | Unverified route claims (e.g., static log as route proof) | Blocks proof laundering |
| `ANTI-LLM-STANDING-000..010` *(conditional)* | `src/rules/domain_rules.rs` | Missing/stale standing index, unscoped readiness claims, non-canonical standing vocab, hardcoded `"ALIVE"` in seal builders, incomplete chain verification | `blocking: !exempt` (downgraded only via `[surface] non_blocking_path_prefixes`). Without `[standing]` configured, only textual checks `001` and `007..009` run |
| `ANTI-LLM-STRANGE-*` (blocking subset) | `src/rules/domain_rules.rs` | Blocking structural anomaly rules (14 of 18) | Fails closed |
| `ANTI-LLM-SURFACE-001` *(conditional)*, `003`, `005` | `src/rules/domain_rules.rs` | Plain `tower-lsp` dependency and surface violations | `SURFACE-001` is blocking unless downgraded by `[surface] non_blocking_path_prefixes` |
| `ANTI-LLM-TEST-001, 003..004, 006..008` | `src/rules/core_rules.rs` | Weak/vacuous test patterns | Directly supports `RedWitness` non-vacuity |
| `ANTI-LLM-TRACE-001..005` | `src/rules/domain_rules.rs` | Trace provenance violations | Fails closed |
| `ANTI-LLM-VERSION-001, 004..005` | `src/rules/domain_rules.rs` | CalVer / version-law violations | Fails closed |
| `ANTI-LLM-WAIT-001..002, 005` | `src/rules/domain_rules.rs` | Explicit `:infinity` waits (`GenServer.call`, `Task.await`, `:global.trans`) and arity-1 `:gen_tcp.accept/1` | Fails closed on unbounded blocking |

## 4. Non-Blocking Metrics and Warnings (`blocking: false` — Advisory Only)

Diagnostics with `blocking: false` map to LSP `DiagnosticSeverity::WARNING`. They do **not** flip the exit code of `scan --exit-code` and do **not** block `verify -> commit`. They should be logged as advisory metrics or review cues, not cited as `RedWitness` refusals.

| Rule / Code | Source | Description | Why Non-Blocking |
| --- | --- | --- | --- |
| `ANTI-LLM-METRIC-001` | `src/rules/core_rules.rs` | `fn_too_long` (fat function) | Size heuristic |
| `ANTI-LLM-METRIC-002` | `src/rules/core_rules.rs` | `fn_high_cyclomatic` (high cyclomatic complexity) | Complexity heuristic |
| `ANTI-LLM-METRIC-003` | `src/rules/core_rules.rs` | `fn_deep_nesting` (deep nesting) | Readability heuristic |
| `ANTI-LLM-METRIC-006` | `src/rules/core_rules.rs` | `fn_deep_closures` (deep closure chain) | Readability heuristic |
| `ANTI-LLM-HALSTEAD-001..003` | `src/rules/core_rules.rs` | Low Halstead volume / Halstead complexity indicators in breed source | Heuristic metric; prone to legitimate small-wrapper false positives |
| `ANTI-LLM-HOLLOW-007` | `src/rules/core_rules.rs` | `Ok(Some(vec![]))` | Valid return for optional/empty LSP handlers |
| `ANTI-LLM-HOLLOW-008` | `src/rules/core_rules.rs` | `Ok(None)` | Valid return for optional LSP handlers |
| `ANTI-LLM-BP-002, 004` | `src/rules/domain_rules.rs` | Secondary backpressure warnings | Warning tier |
| `ANTI-LLM-DECLARE-007` | `src/rules/domain_rules.rs` | Advisory Declare constraint check | Warning tier |
| `ANTI-LLM-ELIXIR-BP-002` | `src/rules/core_rules.rs` | Elixir backpressure warning | Warning tier |
| `ANTI-LLM-ELIXIR-ORACLE-001..002` | `src/rules/core_rules.rs` | Elixir oracle-adjacent heuristics | Warning tier |
| `ANTI-LLM-ELIXIR-OTP-001..003` (plus 2 warnings) | `src/rules/core_rules.rs` | Elixir OTP style/supervision warnings | Warning tier |
| `ANTI-LLM-ELIXIR-TEST-003` | `src/rules/core_rules.rs` | Elixir test warning | Warning tier |
| `ANTI-LLM-ELIXIR-WAIT-003..004` | `src/rules/core_rules.rs` | Elixir wait warnings | Warning tier |
| `ANTI-LLM-ORACLE-005, 009..010` | `src/rules/core_rules.rs` | Oracle-adjacent heuristics | Warning tier |
| `ANTI-LLM-OTP-004` | `src/rules/domain_rules.rs` | Unlinked `Agent.start(` | Warning tier |
| `ANTI-LLM-STRANGE-010, 011, 013` (plus 1 warning) | `src/rules/domain_rules.rs` | Non-blocking anomaly warnings | Warning tier |
| `ANTI-LLM-TEST-002, 005` | `src/rules/core_rules.rs` | Non-blocking test-quality warnings | Warning tier |
| `ANTI-LLM-VERSION-002..003` | `src/rules/domain_rules.rs` | Non-blocking version warnings | Warning tier |
| `ANTI-LLM-WAIT-003` | `src/rules/domain_rules.rs` | `System.cmd` without nearby `Task.yield`/`Task.shutdown` | Warning tier |

## 5. Honest Limits (What `anti-llm-cheat-lsp` Does Not Do)

1. **Static scan, not a dynamic `RedWitness`.** A clean `scan --exit-code` (`0`) means no configured blocking static pattern matched. It does **not** execute the subject under mutation, prove a failing witness flips a court, or establish runtime correctness. Dynamic `RedWitness` execution remains a separate required step inside `verify`.
2. **Unwired `core::innovations` constants.** `ANTI-LLM-STREAM-001`, `ANTI-LLM-INTENT-001`, `ANTI-LLM-BOUNDARY-001`, `ANTI-LLM-MESH-001`, and `ANTI-LLM-EXPLAIN-001` are defined and exported via `anti_llm_cheat_lsp::run_all_checks` (`src/core.rs`, `src/lib.rs`), but are **not** invoked by `engine::evaluate_diagnostics_with_config`. A `LOOP-0xAUTO` scan will not emit them unless a caller runs `run_all_checks` directly.
3. **No `LoopReceipt` / `LoopChain` emission.** `anti-llm-cheat-lsp` does not populate `epoch`, `seq`, `state`, `prev_digest`, `state_digest`, `replan_depth`, `wip_active`, or `wip_ceiling`, and does not validate the 64-hex digest chain required by `loop-0xauto-v26.12.19.schema.json`.
4. **No runtime `GLAWARRW` v2 blackboard writer.** `docs/ARROW_BLACKBOARD.md` specifies the slab layout for `AntiLlmDiagnostic`, but `scan` currently emits text or JSON only.
5. **Opt-in standing index checks.** `ANTI-LLM-STANDING-000`, `002..006`, and `010` only run when `[standing]` is configured in `anti.toml`/`anti-llm.toml`.
6. **Exit-code opt-in.** Without `--exit-code`, `scan` exits `0` even when blocking diagnostics exist (except for `ANTI-LLM-CONFIG-001`).
