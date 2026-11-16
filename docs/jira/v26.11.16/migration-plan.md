# anti-llm-cheat-lsp migration plan v26.11.16

Standing: UNVERIFIED

## Identity
- Path: /Users/sac/anti-llm-cheat-lsp
- Remote: https://github.com/seanchatmangpt/anti-llm-cheat-lsp.git (upstream origin/main)
- Branch: main@a1bc775, last commit 2026-07-06, 10 commits, 5 MB
- Languages/build: Rust (Cargo.toml, rust-toolchain.toml, deny.toml)
- Nested repos: none

## Observed state
- Dirty: 9 modified — CLAUDE.md, admissibility_report.md, ocel/ocel_gap_report.md, src/main.rs,
  src/parsers/typescript_ast.rs, src/rules/typescript_ast.rs, src/server.rs,
  src/virtual_docs/{checkpoint_status.rs,mod.rs}
- Untracked: 15 — docs/jira/, fixtures/negative_controls/ocel/, ocel/anti_llm_cheat_lsp_ocel.json
- Ahead 1 / behind 9 of origin/main; stash 0; 1 unpushed local branch
- Build dirs: none (no target/); submodules: none

## What it is
LSP server "admissibility canary" built on lsp-max (LSP 3.18) that flags LLM-generated code
patterns, victory-claim language and unverified claims as diagnostics.

## Classification
WARM (census agrees: last commit July 2026, real uncommitted source work).

## Migration risk
MEDIUM — 9 modified source/report files and 1 unpushed commit plus 1 local branch would be lost.
Behind 9 means origin has newer work; local diverged. No secrets/data files seen.

## Recommended action
COMMIT-PUSH
1. `cd /Users/sac/anti-llm-cheat-lsp && git status && git diff --stat`
2. DECISION: keep or drop the 9 modified files (typescript_ast rules, virtual_docs) — review diff.
3. `git add -A && git commit -m "wip(v26.11.16): pre-migration snapshot"`
4. `git branch -vv` to name the unpushed branch; `git push -u origin <branch>` for each.
5. `git push origin main` (may need `git pull --rebase origin main` first: behind 9). DECISION.
6. No build dirs to clean. Re-clone on the new machine.

## First commands on the new machine
`git clone https://github.com/seanchatmangpt/anti-llm-cheat-lsp.git && cd anti-llm-cheat-lsp && cargo check`

## See Also
- ../v26.9.19/
- /Users/sac/docs/jira/v26.11.16/README.md
