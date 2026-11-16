# anti-llm-cheat-lsp: commit or clean uncommitted changes

- Standing: OPEN
- Created: 2026-09-19 (v26.9.19 gh survey wave)
- Source: working tree dirty at survey time
- Evidence: `git status --porcelain` → 9 path(s) (tracked-modified: 5, untracked: 4); sample:  M CLAUDE.md; M admissibility_report.md; M ocel/ocel_gap_report.md;?? fixtures/negative_controls/ocel/;?? ocel/anti_llm_cheat_lsp_ocel.json;

## Work to complete
- Review the 5 tracked-modified path(s); commit them as atomic pieces on a purpose branch, or revert what is transient.
- For the 4 untracked path(s): add intentional files to git and commit; gitignore or delete build artifacts/temp files.
- Note: this survey's ticket files under docs/jira/v26.9.19/ are intentionally uncommitted; include or exclude them deliberately in the commit plan.

## Acceptance
- `git status --porcelain` is clean (except items deliberately deferred and recorded here).

## History
- 2026-09-19 | OPEN | survey found dirty tree | 9 paths (T5/U4) | commit/clean pending
