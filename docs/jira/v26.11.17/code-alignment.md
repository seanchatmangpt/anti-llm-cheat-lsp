# code-alignment — anti-llm-cheat-lsp v26.11.17

Standing: PASS

## Identity
- Path: `/Users/sac/anti-llm-cheat-lsp`
- Branch at generation: main
- HEAD: 32608b54e3caa8ee2822720dbbacb2ae1e250844
- Tracked files: 377
- Tracked docs markdown: 8

## Build manifests (tracked at the commit above)
- `Cargo.toml`
- `CLAUDE.md`
- `README.md`

## Top-level layout (tracked file counts)
- `.`: 13
- `.github`: 3
- `benches`: 1
- `docs`: 8
- `fixtures`: 58
- `generated`: 6
- `ocel`: 8
- `receipts`: 104
- `src`: 75
- `tests`: 3
- `transcripts`: 98

## Prior doc waves
- `docs/jira/v26.9.19`
- `docs/jira/v26.11.16`

## Falsifiers
- Any tracked path above absent at HEAD, or a count differing from `git ls-files`.
- HEAD sha not equal to or an ancestor of the live HEAD.

## Acceptance
```bash
python3 ~/zcode-cli/scripts/docs_v261117.py validate /Users/sac/anti-llm-cheat-lsp
```
Expected: exit 0 and `PASS`.

## See Also
- `~/zcode-cli/scripts/docs_v261117.py`
