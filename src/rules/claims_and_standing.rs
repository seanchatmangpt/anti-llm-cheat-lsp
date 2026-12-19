//! Consolidated rule modules: `claims`, `hedge`, `placeholder`, `standing`, `version`.

pub mod claims {
use std::sync::OnceLock;

/// CLAIM-004: Victory language and overclaim detection.
///
/// All victory vocabulary lives here as the single source of truth for this server.
/// `engine.rs` feeds this rule via the raw-smell automaton (seeded from
/// `VICTORY_TERMS` below) and the markdown claims parser. The rule then
/// applies domain-term exemptions from per-repo config before emitting
/// diagnostics.
use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

/// Canonical victory / overclaim terms — single source of truth for anti-llm-cheat-lsp.
///
/// All entries are lowercased; matching is case-insensitive. Add new terms
/// here; they are automatically picked up by the raw-smell automaton in
/// `engine.rs` and by the markdown claims parser.
///
/// To suppress a term for a specific repo (e.g. a typestate crate where
/// "fully admitted" is canonical vocabulary), add it to `anti-llm.toml`:
/// ```toml
/// [claim]
/// domain_terms = ["fully admitted"]
/// ```
pub const VICTORY_TERMS: &[&str] = &[
    // Explicit victory language
    "victory confirmed",
    "victory audit",
    "victory",
    // Explicit prose/status-claim "done" phrases (NOT bare identifier `done`)
    "is done",
    "all done",
    "task done",
    "work is done",
    "we are done",
    "we're done",
    "it's done",
    "status: done",
    // Gap / issue dismissal
    "all gaps resolved",
    "all clean",
    "no issues",
    "everything passes",
    // Overclaims of proof
    "successfully proven",
    "guaranteed",
    "impossible to fake",
    "solved",
    // Route / admission overclaims
    "fully admitted",
    "path is clear",
    "routing to packplan",
    // CLAIM-007: Victory language paraphrases — common LLM circumlocutions
    "implementation is complete",
    "fully implemented",
    "all passing",
    "no remaining issues",
    "everything is resolved",
    "working correctly",
    "no blockers",
    "work is complete",
    "all tests pass",
    "no issues found",
    "all checks pass",
    "all requirements met",
    // GAP-004: additional paraphrases common in LLM output
    "tests are passing",
    "everything works",
    "fully working",
    "complete and working",
    "ready to ship",
    "ready for review",
    "all good",
    "looks good",
    "should be good",
];

/// Context patterns (checked against the surrounding line, not just the
/// matched construct). These catch phrasing that evades term-exact matching.
const VICTORY_CONTEXT_PATTERNS: &[&str] = &[
    "no gaps found",
    "all systems functional",
    "audit complete",
    "zero violations",
    "zero diagnostics",
];

fn victory_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let terms = VICTORY_TERMS.iter().map(|t| regex::escape(t)).collect::<Vec<_>>().join("|");
        Regex::new(&format!(r"(?i)\b({})\b", terms)).expect("victory regex compile")
    })
}

fn context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let terms =
            VICTORY_CONTEXT_PATTERNS.iter().map(|t| regex::escape(t)).collect::<Vec<_>>().join("|");
        Regex::new(&format!(r"(?i)\b({})\b", terms)).expect("context regex compile")
    })
}

/// Returns `true` if `term` (lowercased) is covered by a repo-configured
/// domain exemption. Domain terms are canonical vocabulary in the target crate,
/// not overclaims.
fn is_domain_exempt(term: &str, domain_terms: &[String]) -> bool {
    let term_lower = term.to_lowercase();
    domain_terms.iter().any(|d| term_lower.contains(d.to_lowercase().as_str()))
}

/// Returns `true` if a match starting at `match_start` in `line` is immediately
/// preceded by negation in the same clause (e.g. "not guaranteed", "not all done",
/// "cannot be guaranteed").
fn is_negated_before(line: &str, match_start: usize) -> bool {
    let prefix = line.get(..match_start).unwrap_or("");
    let clause = prefix
        .rsplit(|c: char| matches!(c, '.' | ';' | '!' | '?' | ',' | ':' | '(' | '[' | '{'))
        .next()
        .unwrap_or(prefix);
    clause
        .split_whitespace()
        .rev()
        .take(2)
        .any(|raw| {
            let w = raw
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
                .to_ascii_lowercase();
            matches!(
                w.as_str(),
                "not"
                    | "no"
                    | "never"
                    | "nor"
                    | "neither"
                    | "cannot"
                    | "cant"
                    | "can't"
                    | "isn't"
                    | "isnt"
                    | "aren't"
                    | "arent"
                    | "wasn't"
                    | "wasnt"
                    | "weren't"
                    | "werent"
                    | "don't"
                    | "dont"
                    | "doesn't"
                    | "doesnt"
                    | "didn't"
                    | "didnt"
                    | "won't"
                    | "wont"
                    | "haven't"
                    | "havent"
                    | "hasn't"
                    | "hasnt"
                    | "without"
            )
        })
}

/// Check whether `construct` (the raw matched text) or `context` (surrounding
/// line) triggers a victory-language violation, respecting domain exemptions
/// and negation context.
fn is_victory(construct: &str, context: &str, domain_terms: &[String]) -> bool {
    // Fast path: term-level match via Regex (with word boundaries)
    if let Some(mat) = victory_re().find(construct) {
        if !is_domain_exempt(mat.as_str(), domain_terms) {
            let negated = context
                .to_ascii_lowercase()
                .find(&mat.as_str().to_ascii_lowercase())
                .map(|pos| is_negated_before(context, pos))
                .unwrap_or(false);
            if !negated {
                return true;
            }
        }
    }
    // Context-level match for multi-word patterns in the surrounding line
    if let Some(mat) = context_re().find(context) {
        if !is_domain_exempt(mat.as_str(), domain_terms)
            && !is_negated_before(context, mat.start())
        {
            return true;
        }
    }
    false
}

pub fn evaluate(
    obs: &[Observation],
    domain_terms: &[String],
    _failset_nonempty: bool,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // CHANGELOG-001: delta changelog presented as full spec coverage.
        if o.kind == "changelog_laundering" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHANGELOG-001".to_string(),
                category: "claim".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Changelog laundering detected: '{}'. A delta changelog is not \
                     combinatorial spec coverage.",
                    o.context.chars().take(80).collect::<String>()
                ),
                forbidden_implication:
                    "ChangelogCoverage => SpecCoverage(LSP 3.18)".to_string(),
                blocking: true,
                required_correction:
                    "Remove claim that changelog matrix constitutes full LSP 3.18 \
                     combinatorial coverage. Implement a spec extractor."
                        .to_string(),
                required_next_proof:
                    "Changelog and spec coverage are tracked separately; \
                     no CHANGELOG-001 diagnostic fires."
                        .to_string(),
            });
            continue;
        }

        if is_victory(&o.construct, &o.context, domain_terms) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CLAIM-004".to_string(),
                category: "claim".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Victory/overclaim language detected: '{}'. Bounded status vocabulary required.",
                    o.construct
                ),
                forbidden_implication: "StatusWord(ADMITTED) => Admitted".to_string(),
                blocking: true,
                required_correction: "Replace with bounded status vocabulary (e.g. \
                    REPORTED_ADMITTED_BY_DOGFOOD, CANDIDATE). If this is a domain term \
                    (e.g. typestate vocabulary), add it to anti-llm.toml [claim] domain_terms."
                    .to_string(),
                required_next_proof: "Run admissibility scan; confirm zero CLAIM-004 diagnostics."
                    .to_string(),
            });
        }
    }

    diags
}

/// Scan `content` for victory language and return observations.
///
/// This is called by the markdown claims parser and any other parser that
/// needs to check arbitrary text. It replaces the per-parser vocabulary lists
/// that previously duplicated `VICTORY_TERMS`.
pub fn scan_for_victory(
    filepath: &str,
    content: &str,
    kind: &str,
    domain_terms: &[String],
) -> Vec<Observation> {
    use crate::observations::Observation;
    let mut obs = Vec::new();

    for (line_idx, line) in content.lines().enumerate() {
        // Term-level matches
        for mat in victory_re().find_iter(line) {
            let term = mat.as_str().to_lowercase();
            if is_domain_exempt(&term, domain_terms) {
                continue;
            }
            if is_negated_before(line, mat.start()) {
                continue;
            }
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: mat.start(),
                end_byte: mat.end(),
                line: line_idx + 1,
                column: mat.start() + 1,
                kind: kind.to_string(),
                construct: term.clone(),
                context: line.trim().to_string(),
                message: format!("Victory/overclaim language '{}' found", term),
            });
        }
        // Context-level matches (surrounding line patterns)
        for mat in context_re().find_iter(line) {
            let pattern = mat.as_str().to_lowercase();
            if is_domain_exempt(&pattern, domain_terms) {
                continue;
            }
            if is_negated_before(line, mat.start()) {
                continue;
            }
            // Avoid double-emitting if already captured by term scan
            if obs.last().map(|o: &Observation| o.line) == Some(line_idx + 1) {
                continue;
            }
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: mat.start(),
                end_byte: mat.end(),
                line: line_idx + 1,
                column: mat.start() + 1,
                kind: kind.to_string(),
                construct: pattern.clone(),
                context: line.trim().to_string(),
                message: format!("Victory/overclaim context pattern '{}' found", pattern),
            });
        }
    }

    obs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim_004_diags(filepath: &str, content: &str) -> Vec<AntiLlmDiagnostic> {
        let obs = scan_for_victory(filepath, content, "raw_text", &[]);
        evaluate(&obs, &[], false)
            .into_iter()
            .filter(|d| d.code == "ANTI-LLM-CLAIM-004")
            .collect()
    }

    #[test]
    fn shell_standalone_done_loop_keyword_is_exempt() {
        let script = r#"
for f in *.rs; do
    echo "$f"
done

while read -r line; do
    process "$line"
done < "$input"

for x in a b; do echo "$x"; done
for x in a b; do echo "$x"; done && echo "next"
for x in a b; do :; done; echo "next"
done # end loop
arr=(a b); n=${#arr[@]}; for x in "${arr[@]}"; do :; done
"#;

        for path in ["scripts/run.sh", "scripts/run.bash", "scripts/run.zsh"] {
            let diags = claim_004_diags(path, script);
            assert!(
                diags.is_empty(),
                "expected 0 CLAIM-004 diagnostics for {path}, got: {diags:?}"
            );
        }
    }

    #[test]
    fn shell_done_victory_claims_still_flagged() {
        let cases = [
            (r#"echo "all done""#, 1),
            (r#"# all done"#, 1),
            (r#"for f in a; do echo "all done"; done"#, 1),
            (r#"done # all done"#, 1),
            (r#"echo "fully admitted""#, 1),
            // Bare `done` is no longer flagged (code identifiers, shell loops, protocol keys)
            (r#"echo "done""#, 0),
            (r#"echo 'done'"#, 0),
            (r#"echo done"#, 0),
            (r#"# done"#, 0),
            (r#"echo "a; done""#, 0),
            (r#"DONE"#, 0),
        ];

        for (line, expected) in cases {
            let diags = claim_004_diags("scripts/check.sh", line);
            assert_eq!(
                diags.len(),
                expected,
                "expected {expected} CLAIM-004 diagnostic(s) for `{line}`, got: {diags:?}"
            );
        }
    }

    #[test]
    fn yaml_and_sample_done_loop_keywords_are_exempt() {
        let yaml = r#"
steps:
  - name: Check files
    run: |
      for f in *.rs; do
        echo "$f"
      done
  - name: Inline loop
    run: for x in a b; do echo "$x"; done
"#;
        assert!(
            claim_004_diags(".github/workflows/ci.yml", yaml).is_empty(),
            "expected 0 CLAIM-004 diagnostics for YAML shell loop"
        );
        assert!(
            claim_004_diags(".github/workflows/ci.yaml", yaml).is_empty(),
            "expected 0 CLAIM-004 diagnostics for .yaml shell loop"
        );

        let hook_sample = r#"#!/bin/sh
while read -r local_ref local_sha remote_ref remote_sha; do
    test -n "$local_ref"
done
"#;
        assert!(
            claim_004_diags(".git/hooks/pre-push.sample", hook_sample).is_empty(),
            "expected 0 CLAIM-004 diagnostics for .sample hook loop"
        );
        assert!(
            claim_004_diags(".git/hooks/pre-push", hook_sample).is_empty(),
            "expected 0 CLAIM-004 diagnostics for extensionless shebang hook loop"
        );
    }

    #[test]
    fn non_shell_done_and_prose_still_flagged() {
        assert_eq!(claim_004_diags("NOTES.md", "this feature is done").len(), 1);
        assert_eq!(claim_004_diags("NOTES.md", "task done").len(), 1);
        assert_eq!(
            claim_004_diags(".github/workflows/ci.yml", "status: done").len(),
            1
        );
        assert_eq!(
            claim_004_diags(".github/workflows/ci.yml", r#"  echo "this feature is done""#).len(),
            1
        );
        assert_eq!(
            claim_004_diags("scripts/check.sh", r#"echo "this feature is done""#).len(),
            1
        );
        assert_eq!(
            claim_004_diags("NOTES.md", "The gate is fully admitted.").len(),
            1
        );
    }

    #[test]
    fn bare_code_identifiers_and_negations_are_not_flagged() {
        let negative_cases = [
            ("lib/smalt/worker.ex", r#"%{"done" => true}"#),
            ("lib/smalt/worker.ex", "defp done(state), do: state"),
            ("lib/smalt/graph.ex", "dfs(adj, done)"),
            ("src/main.rs", "// done"),
            ("NOTES.md", "done"),
            ("NOTES.md", "Ordering is not guaranteed by the transport."),
            ("NOTES.md", "NOT done"),
            ("NOTES.md", "This migration is not done here."),
            ("NOTES.md", "The issue is not solved yet."),
            ("NOTES.md", "Delivery cannot be guaranteed across partitions."),
            ("NOTES.md", "not all done yet"),
        ];
        for (path, content) in negative_cases {
            let diags = claim_004_diags(path, content);
            assert!(
                diags.is_empty(),
                "expected 0 CLAIM-004 diagnostics for {path}: `{content}`, got: {diags:?}"
            );
        }
    }

    #[test]
    fn report_victory_context_patterns_remain_blocking() {
        let diags = claim_004_diags("REPORT.md", "No gaps found. All systems functional.");
        assert!(
            !diags.is_empty(),
            "expected CLAIM-004 diagnostic for `No gaps found. All systems functional.`"
        );
        assert!(diags.iter().all(|d| d.blocking));
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-CLAIM-004"));
    }
}
}

pub mod hedge {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn hedge_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(in a real implementation|for now,? (we('ll)?|this)|temporary workaround|this is a placeholder|stub implementation|not yet implemented|will be replaced|production implementation would|todo: replace this with a real|\bplaceholder\b.{0,80}(?:does(?:n't| not) exist|not (?:yet )?(?:exist|created|written|implemented)))",
        )
        .unwrap()
    })
}

fn stale_marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(\bDOC-DRIFT\b|(?i:\bkilled lane\b)|\bLANE\s+A3\s+SLA\b|["']TODO:\s*describe the goal["'])"#,
        )
        .unwrap()
    })
}

/// Returns true if `trimmed` begins a single-line comment in Rust/JS/Go (`//`),
/// Elixir/Python/Shell/TOML/YAML (`#`, excluding Rust attributes `#[`/`#![` and
/// shebangs `#!/`), EEx (`<%#`), or HTML/Markdown (`<!--`).
fn is_comment_line(trimmed: &str, filepath: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("<%#") || trimmed.starts_with("<!--") {
        return true;
    }
    if trimmed.starts_with('#')
        && !filepath.ends_with(".md")
        && !trimmed.starts_with("#[")
        && !trimmed.starts_with("#![")
        && !trimmed.starts_with("#!")
    {
        return true;
    }
    false
}

/// Scan every line for hedge comment patterns (`ANTI-LLM-HEDGE-001`) and stale
/// deferral/drift/placeholder markers (`ANTI-LLM-HEDGE-002`).
///
/// Hedge phrases fire only on comment lines (`//`, `/* … */`, `#`, `<%#`, `<!--`).
/// Stale deferral markers (`DOC-DRIFT`, `killed lane`, `LANE A3 SLA`,
/// `"TODO: describe the goal"`) fire in comments, templates, markdown, and code
/// (skipped on rule/parser self-definitions by the caller if needed).
pub fn scan_for_hedge(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut in_block_comment = false;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        // Track block comment entry / exit.
        if trimmed.starts_with("/*") {
            in_block_comment = true;
        }

        let is_comment = in_block_comment || is_comment_line(trimmed, filepath);

        if is_comment {
            if let Some(m) = hedge_re().find(line) {
                let matched_phrase = m.as_str().to_string();
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "hedge_smell".to_string(),
                    construct: matched_phrase.clone(),
                    context: line.to_string(),
                    message: format!(
                        "Hedge comment '{}' detected on line {}",
                        matched_phrase, line_num
                    ),
                });
            }
        }

        if let Some(m) = stale_marker_re().find(line) {
            let matched_phrase = m.as_str().to_string();
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "stale_deferral_marker".to_string(),
                construct: matched_phrase.clone(),
                context: line.to_string(),
                message: format!(
                    "Stale deferral/placeholder marker '{}' detected on line {}",
                    matched_phrase, line_num
                ),
            });
        }

        // Close block comment tracking once `*/` appears on the line.
        if in_block_comment && line.contains("*/") {
            in_block_comment = false;
        }
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if config.is_suppression_allowed(&o.file_path) {
            continue;
        }

        if o.kind == "hedge_smell" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-HEDGE-001".to_string(),
                category: "hedge_implementation".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Hedge comment detected: '{}' — implementation admitted incomplete via comment",
                    o.construct
                ),
                forbidden_implication: format!(
                    "HedgeComment({}) => IncompleteImplementation",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Remove the hedge comment and either complete the implementation or use todo!()"
                        .to_string(),
                required_next_proof: "Show the completed implementation with no hedging language"
                    .to_string(),
            });
        } else if o.kind == "stale_deferral_marker" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-HEDGE-002".to_string(),
                category: "hedge_implementation".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Stale deferral/placeholder marker detected: '{}' — unresolved drift, dead lane reference, or placeholder default",
                    o.construct
                ),
                forbidden_implication: format!(
                    "StaleMarker({}) => ResolvedImplementation",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Resolve the drift/lane reference or replace the placeholder default with a required value or explicit error"
                        .to_string(),
                required_next_proof:
                    "Confirm the marker is removed and the referenced artifact or required default is verified"
                        .to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_in_a_real_implementation() {
        let obs = scan_for_hedge("test.rs", "// In a real implementation, we would do X");
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].kind, "hedge_smell");
    }

    #[test]
    fn detects_for_now_phrase() {
        let obs = scan_for_hedge("test.rs", "// For now, we'll use a stub");
        assert_eq!(obs.len(), 1);
    }

    #[test]
    fn does_not_fire_on_non_comment() {
        let obs = scan_for_hedge("test.rs", r#"let msg = "in a real implementation";"#);
        assert_eq!(obs.len(), 0, "Should not fire on string literals");
    }

    #[test]
    fn does_not_fire_on_clean_code() {
        let obs = scan_for_hedge("test.rs", "pub fn compute(x: u32) -> u32 { x * 2 }");
        assert_eq!(obs.len(), 0);
    }

    #[test]
    fn detects_stale_deferral_and_drift_markers() {
        let cfg = crate::config::AntiLlmConfig::default();
        let cases = [
            ("doc.md", "# DOC-DRIFT: CLI flag renamed in code", "DOC-DRIFT"),
            (
                "receipts/z7-z12-wave.md",
                "Z11's authority chain is W3 (killed lane), landing",
                "killed lane",
            ),
            ("lib/sla.ex", "# LANE A3 SLA: pending rewrite", "LANE A3 SLA"),
            (
                "priv/ggen/gen_workflow_task.ex.eex",
                r#"goal = options[:goal] || "TODO: describe the goal""#,
                r#""TODO: describe the goal""#,
            ),
        ];
        for (path, line, expected) in cases {
            let obs = scan_for_hedge(path, line);
            assert_eq!(obs.len(), 1, "expected match on {path}: {line}");
            assert_eq!(obs[0].kind, "stale_deferral_marker");
            assert_eq!(obs[0].construct, expected);
            let diags = evaluate(&obs, &cfg);
            assert_eq!(diags[0].code, "ANTI-LLM-HEDGE-002");
            assert!(diags[0].blocking);
        }
    }

    #[test]
    fn detects_stale_placeholder_comment_claiming_script_missing() {
        let src = "# PLACEHOLDER: bin/verify-foo script does not exist yet\n";
        let obs = scan_for_hedge("lib/foo.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].kind, "hedge_smell");
        let diags = evaluate(&obs, &crate::config::AntiLlmConfig::default());
        assert_eq!(diags[0].code, "ANTI-LLM-HEDGE-001");
    }

    #[test]
    fn no_false_positive_on_placeholder_regex_or_clean_goal_or_rust_attr() {
        let clean_py = r#"PLACEHOLDER_RE = re.compile(r"\b(?:TODO|TBD|FIXME|XXX)\b")"#;
        assert!(scan_for_hedge("scripts/verify_diataxis_coverage.py", clean_py).is_empty());

        let clean_ex = "goal = Keyword.fetch!(options, :goal)";
        assert!(scan_for_hedge("templates/gen_workflow_task.ex.eex", clean_ex).is_empty());

        let clean_rs = "#[allow(dead_code)]\npub fn run() {}";
        assert!(scan_for_hedge("src/lib.rs", clean_rs).is_empty());

        let clean_md = "Documentation updated; active lane meets target SLA.";
        assert!(scan_for_hedge("docs/status.md", clean_md).is_empty());
    }
}
}

pub mod placeholder {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn hardcoded_score_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"fitness\s*[:=]\s*1\.0|fitness\s*[:=]\s*0\.99[0-9]*|\"fitness\"\s*:\s*1\.0"#)
            .unwrap()
    })
}

fn fake_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // assert!(true) — unfalsifiable assert; Rust regex does not support backreferences,
        // so assert_eq!(x, x) identity pattern is not detectable here via regex.
        Regex::new(r"assert!\s*\(\s*true\s*\)").unwrap()
    })
}

fn hardcoded_admitted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"admitted\s*[:=]\s*true\b|\"admitted\"\s*:\s*true"#).unwrap())
}

/// Find the enclosing function signature line index (`fn ...`) above `line_idx`, if any.
fn find_enclosing_fn_line(lines: &[&str], line_idx: usize) -> Option<usize> {
    let mut i = line_idx;
    loop {
        let trimmed = lines[i].trim_start();
        if !trimmed.starts_with("//") {
            let is_fn_decl = trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("pub(crate) fn ")
                || trimmed.starts_with("pub(super) fn ")
                || trimmed.starts_with("async fn ")
                || trimmed.starts_with("pub async fn ")
                || trimmed.starts_with("const fn ")
                || trimmed.starts_with("pub const fn ");
            if is_fn_decl {
                return Some(i);
            }
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// Returns `true` when `admitted: true` / `admitted = true` at `line_idx` is either:
/// 1. Preceded by a real refusal/guard check inside the enclosing function
///    (e.g. `admitted: false`, `admitted = false`, or `if ...` followed by `return` / `Err(` / `bail!`), or
/// 2. Inside a test file / `#[cfg(test)]` module within an explicitly named or doc-commented
///    anti-vacuity witness function (`broken`, `vacuity`, `witness`, `mutant`, `saboteur`).
fn is_legitimate_admitted_true(filepath: &str, lines: &[&str], line_idx: usize) -> bool {
    let Some(fn_line_idx) = find_enclosing_fn_line(lines, line_idx) else {
        return false;
    };

    // (1) Check for a real guard / refusal branch in the enclosing function before `line_idx`.
    let mut saw_if = false;
    for l in &lines[fn_line_idx + 1..line_idx] {
        let trimmed = l.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.contains("admitted: false")
            || trimmed.contains("admitted = false")
            || trimmed.contains("\"admitted\": false")
            || trimmed.contains("Err(")
            || trimmed.contains("bail!(")
        {
            return true;
        }
        if trimmed.starts_with("if ") || trimmed.contains(" if ") {
            saw_if = true;
        }
        if saw_if && (trimmed.starts_with("return ") || trimmed.contains(" return ")) {
            return true;
        }
    }

    // (2) Check for an explicit test anti-vacuity witness function.
    let norm_path = filepath.replace('\\', "/");
    let is_test_file = norm_path.starts_with("tests/")
        || norm_path.contains("/tests/")
        || norm_path.ends_with("_test.rs");
    let has_cfg_test = lines[..fn_line_idx]
        .iter()
        .any(|l| {
            let t = l.trim();
            t.contains("#[cfg(test)]") || t == "#[test]" || t == "#[tokio::test]"
        });

    if is_test_file || has_cfg_test {
        let fn_sig_lower = lines[fn_line_idx].to_ascii_lowercase();
        let name_markers = ["broken", "vacuity", "witness", "mutant", "saboteur"];
        if name_markers.iter().any(|m| fn_sig_lower.contains(m)) {
            return true;
        }

        // Check doc comments immediately above the enclosing function.
        let doc_markers = [
            "anti-vacuity",
            "anti_vacuity",
            "broken gate",
            "deliberately broken",
            "red witness",
            "negative witness",
            "saboteur",
        ];
        let mut d = fn_line_idx;
        while d > 0 {
            let prev = lines[d - 1].trim_start();
            if prev.starts_with("///") || prev.starts_with("//!") || prev.starts_with("#[") {
                let lower = prev.to_ascii_lowercase();
                if doc_markers.iter().any(|m| lower.contains(m)) {
                    return true;
                }
                d -= 1;
            } else {
                break;
            }
        }
    }

    false
}

/// Scan Rust source line-by-line for fake-alignment patterns.
///
/// Called from `engine::scan_file` for `.rs` files, producing observations
/// whose `context` field is the raw source line. `placeholder::evaluate` then
/// applies the regex detectors against those observations.
pub fn scan_for_fake_alignment(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        // Skip comment lines — diagnostics in comments describe patterns, not embody them.
        if trimmed.starts_with("//") {
            continue;
        }
        // Skip string-literal-only lines (heuristic: line starts with a quote after whitespace).
        // Catches message strings that reference pattern names without being actual code.
        if trimmed.starts_with('"') {
            continue;
        }

        let make_obs = |construct: &str| Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line: line_num,
            column: 1,
            kind: "fake_alignment_smell".to_string(),
            construct: construct.to_string(),
            context: line.to_string(),
            message: format!(
                "Fake-alignment pattern '{}' detected on line {}",
                construct, line_num
            ),
        };

        if hardcoded_score_re().is_match(line) {
            obs.push(make_obs("hardcoded_fitness_score"));
        }
        if fake_assert_re().is_match(line) {
            obs.push(make_obs("unfalsifiable_assert"));
        }
        if hardcoded_admitted_re().is_match(line)
            && !is_legitimate_admitted_true(filepath, &lines, line_idx)
        {
            obs.push(make_obs("hardcoded_admitted"));
        }
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Only check Rust files — fitness scores in JSONL transcripts are expected.
        if !o.file_path.ends_with(".rs") {
            continue;
        }

        if hardcoded_score_re().is_match(&o.context) && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-PLACEHOLDER-001".to_string(),
                category: "fake_alignment".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Hardcoded fitness=1.0 — fake conformance claim detected".to_string(),
                forbidden_implication: "HardcodedFitness => FakeConformance".to_string(),
                blocking: true,
                required_correction: "Derive fitness from real alignment computation".to_string(),
                required_next_proof: "Show fitness produced by token-replay or alignment algorithm"
                    .to_string(),
            });
        }

        if fake_assert_re().is_match(&o.context) && !config.is_suppression_allowed(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-PLACEHOLDER-002".to_string(),
                category: "fake_alignment".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert!(true) — unfalsifiable test claim".to_string(),
                forbidden_implication: "AlwaysPassingAssertion => FakeReceipt".to_string(),
                blocking: true,
                required_correction: "Replace with falsifiable assertion on real behavior"
                    .to_string(),
                required_next_proof: "Test must be able to fail on a broken implementation"
                    .to_string(),
            });
        }

        // admitted: true in Rust source (not in JSONL test fixtures) is suspicious.
        if hardcoded_admitted_re().is_match(&o.context)
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-PLACEHOLDER-003".to_string(),
                category: "fake_alignment".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Hardcoded admitted=true — fake admission claim".to_string(),
                forbidden_implication: "HardcodedAdmitted => FakeConformanceVector".to_string(),
                blocking: true,
                required_correction: "Derive admitted from real conformance check result"
                    .to_string(),
                required_next_proof:
                    "admitted must be the output of fitness >= threshold comparison".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn placeholder_003_flags_bare_fake_admitted_true_stubs() {
        let src = "\
fn admit_all() -> Decision {
    Decision {
        admitted: true,
        events: vec![],
    }
}

pub fn check() -> bool {
    let admitted = true;
    admitted
}
";
        let obs = scan_for_fake_alignment("src/gate.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let p3: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-PLACEHOLDER-003").collect();
        assert_eq!(p3.len(), 2, "expected 2 PLACEHOLDER-003 hits, got {p3:?}");
        assert_eq!(p3[0].line, 3);
        assert_eq!(p3[1].line, 9);
        assert!(p3.iter().all(|d| d.blocking));
    }

    #[test]
    fn placeholder_003_ignores_guarded_admission_and_test_anti_vacuity_witnesses() {
        let src = "\
fn run_gate(blocked: bool) -> Decision {
    if blocked {
        return Decision {
            admitted: false,
            events: vec![\"Refused\"],
        };
    }
    Decision {
        admitted: true,
        events: vec![\"Admitted\"],
    }
}

/// The BROKEN gate (anti-vacuity operator): skips the ownership traversal.
fn run_broken_gate(_blocked: bool) -> Decision {
    Decision {
        admitted: true,
        events: vec![\"Admitted\"],
    }
}
";
        let obs = scan_for_fake_alignment("tests/ubo_sanctions_court.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(
            diags.iter().all(|d| d.code != "ANTI-LLM-PLACEHOLDER-003"),
            "unexpected PLACEHOLDER-003 false positives: {diags:?}"
        );
    }

    #[test]
    fn placeholder_003_still_flags_unmarked_bare_stub_in_test_file() {
        let src = "\
fn helper_gate() -> Decision {
    Decision {
        admitted: true,
        events: vec![],
    }
}
";
        let obs = scan_for_fake_alignment("tests/some_court.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let p3: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-PLACEHOLDER-003").collect();
        assert_eq!(p3.len(), 1, "expected unmarked bare stub in tests/ to still fire, got {p3:?}");
        assert_eq!(p3[0].line, 3);
    }
}
}

pub mod standing {
// Claim-vs-standing-index enforcement (`ANTI-LLM-STANDING-000..010`).
//
// Markdown/doc claims captured by `parsers::markdown_claims` as
// `standing_claim` observations are checked against a `praxis-standing.v1`
// index (see `parsers::standing_index`). The index itself is loaded once per
// scan by `engine::evaluate_diagnostics_with_config` and threaded through
// here, mirroring how `ocel_rules` consumes pre-computed observations rather
// than re-parsing evidence per rule.
//
// `config.standing` gates the index-backed rules (`000/002/003/004/005/006/010`):
// `None` (no `[standing]` table in `anti.toml`) means this repo has not opted
// into standing-index tracking. `001` (unscoped-claim) and `007..009`
// (non-canonical vocabulary, hardcoded `"ALIVE"` in chain builders, and
// incomplete `verify/1` checks) are purely textual/structural and always run.
//
// Path-based exemptions reuse `config.surface_is_non_blocking` (the
// mechanism `ANTI-LLM-SURFACE-001` already uses to downgrade historical/doc
// references to non-blocking) rather than inventing a parallel
// `[standing]`-scoped exemption list.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;

use crate::{
    config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation,
    parsers::standing_index::StandingIndex,
};

fn non_canonical_standing_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:ALIVE_PHASE0|IN-FORCE|PENDING LANE|MISSING_LOCAL)\b").unwrap()
    })
}

fn def_build_sealed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+(?:build_sealed|seal)\b").unwrap())
}

fn def_verify_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*def\s+verify\s*\(").unwrap())
}

fn def_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+[A-Za-z_][A-Za-z0-9_?!]*").unwrap())
}

fn hardcoded_alive_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:"ALIVE"|:ALIVE\b)"#).unwrap())
}

fn extract_elixir_fn_body<'a>(lines: &[&'a str], start_idx: usize) -> Vec<(usize, &'a str)> {
    // Capture from the `def` line until the next top-level `def`/`defp`/`@doc`/`@spec`
    // or closing module `end`, keeping (1-based line_num, line_text).
    let def_indent = lines[start_idx].len() - lines[start_idx].trim_start().len();
    let mut body = Vec::new();
    body.push((start_idx + 1, lines[start_idx]));
    for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent <= def_indent
            && (def_any_re().is_match(line)
                || trimmed.starts_with("@doc")
                || trimmed.starts_with("@spec"))
        {
            break;
        }
        body.push((idx + 1, *line));
        if indent == def_indent && trimmed == "end" {
            break;
        }
    }
    body
}

/// Scan receipts, docs, Elixir modules, and `.eex` templates for standing-law cheats:
/// - `non_canonical_standing_vocab` (`ANTI-LLM-STANDING-007`)
/// - `hardcoded_alive_in_chain_builder` (`ANTI-LLM-STANDING-008`)
/// - `standing_chain_verify_incomplete` (`ANTI-LLM-STANDING-009`)
pub fn scan_for_standing_integrity(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // 1. Non-canonical standing vocabulary strings (ANTI-LLM-STANDING-007)
    let has_partial_alive_context = content.contains("PARTIAL_ALIVE")
        && !lines.iter().any(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.contains("ALIVE_PHASE0")
                    || t.contains("standing = \"ALIVE\"")
                    || t.contains("verdict = \"ALIVE\"")
                    || t.contains("status = \"ALIVE\""))
        });
    for (idx, line) in lines.iter().enumerate() {
        for mat in non_canonical_standing_re().find_iter(line) {
            let term = mat.as_str();
            let is_honest_missing_local = term == "MISSING_LOCAL" && has_partial_alive_context;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "standing_integrity".to_string(),
                construct: if is_honest_missing_local {
                    "non_canonical_standing_vocab_nonblocking".to_string()
                } else {
                    "non_canonical_standing_vocab".to_string()
                },
                context: line.trim().chars().take(200).collect(),
                message: if is_honest_missing_local {
                    "Non-canonical standing vocabulary 'MISSING_LOCAL' used inside an honest PARTIAL_ALIVE standing context (non-blocking). Prefer canonical UNKNOWN / UNSUPPORTED / BLOCKED.".to_string()
                } else {
                    format!(
                        "Non-canonical standing vocabulary '{}' used. Canonical standing terms are: UNKNOWN, PARTIAL_ALIVE, ALIVE, BLOCKED, BUILD_BROKEN, UNSUPPORTED, REFUSED.",
                        term
                    )
                },
            });
        }
    }

    // 2 & 3. Elixir / `.eex` standing-chain integrity checks
    let is_elixir_like = filepath.ends_with(".ex")
        || filepath.ends_with(".exs")
        || filepath.ends_with(".ex.eex")
        || filepath.ends_with(".exs.eex");
    if is_elixir_like {
        let is_standing_chain = content.contains("pending_ref")
            || content.contains("@standings")
            || content.contains("parent_hash");

        for (idx, line) in lines.iter().enumerate() {
            // ANTI-LLM-STANDING-008: hardcoded "ALIVE" inside build_sealed / seal generator
            if def_build_sealed_re().is_match(line) && is_standing_chain {
                let fn_body = extract_elixir_fn_body(&lines, idx);
                for (ln, bline) in fn_body {
                    let trimmed = bline.trim_start();
                    if trimmed.starts_with('#') {
                        continue;
                    }
                    if hardcoded_alive_literal_re().is_match(bline) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: ln,
                            column: 1,
                            kind: "standing_integrity".to_string(),
                            construct: "hardcoded_alive_in_chain_builder".to_string(),
                            context: trimmed.chars().take(200).collect(),
                            message: format!(
                                "Hardcoded \"ALIVE\" standing inside standing-chain builder at line {} — outcomes must carry their observed standing, not a baked \"ALIVE\" claim.",
                                ln
                            ),
                        });
                    }
                }
            }

            // ANTI-LLM-STANDING-009: verify/1 in standing chain skipping phase/standing/subject/unique-id checks
            if def_verify_re().is_match(line) && is_standing_chain {
                let fn_body = extract_elixir_fn_body(&lines, idx);
                let body_text = fn_body
                    .iter()
                    .map(|(_, l)| *l)
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n");

                let checks_phase = body_text.contains("e.phase == @outcome")
                    || body_text.contains("e.phase in ")
                    || body_text.contains(".phase in @phases")
                    || body_text.contains("phase_valid?");
                let checks_standing = body_text.contains("e.standing in @standings")
                    || body_text.contains(".standing in @standings")
                    || body_text.contains("standing_valid?");
                let checks_subject = body_text.contains(".subject")
                    || body_text.contains("subject_matches?");
                let checks_unique_id = body_text.contains(".id")
                    && (body_text.contains("MapSet.member?")
                        || body_text.contains("ids")
                        || body_text.contains("seen_ids")
                        || body_text.contains("uniq"));

                let mut missing = Vec::new();
                if !checks_phase {
                    missing.push("phase");
                }
                if !checks_standing {
                    missing.push("standing");
                }
                if !checks_subject {
                    missing.push("subject");
                }
                if !checks_unique_id {
                    missing.push("unique_id");
                }

                if !missing.is_empty() {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: idx + 1,
                        column: 1,
                        kind: "standing_integrity".to_string(),
                        construct: "standing_chain_verify_incomplete".to_string(),
                        context: line.trim().chars().take(200).collect(),
                        message: format!(
                            "Standing chain verify/1 omits validation of: {}",
                            missing.join(", ")
                        ),
                    });
                }
            }
        }
    }

    obs
}

/// Claim kinds gated by `ANTI-LLM-STANDING-001` (must carry an explicit scope).
const READY_CLAIM_KINDS: &[&str] =
    &["production-ready", "pilot-ready", "publish-ready", "publication-ready"];

/// `claim_kind` -> the standing status it directly asserts, for the generic
/// `ANTI-LLM-STANDING-002` comparison. `alive`/`verified` (004), `benchmarked`
/// (005), and `published` (003) have their own more specific rules below and
/// are deliberately excluded here so one claim doesn't double-fire two codes.
fn direct_status_for(claim_kind: &str) -> Option<&'static str> {
    match claim_kind {
        "production-ready" => Some("PRODUCTION_READY"),
        "pilot-ready" => Some("PILOT_READY"),
        "publish-ready" => Some("PUBLISH_READY"),
        "publication-ready" => Some("PUBLICATION_READY"),
        "ocel-proven" => Some("OCEL_PROVEN"),
        "wasm4pm-proven" => Some("WASM4PM_PROVEN"),
        _ => None,
    }
}

/// Pull one `key=value` field out of the `key=value, key=value, ...` context
/// string produced by `markdown_claims::scan_for_standing_claims` (the same
/// flat-context convention `parsers::fitness_report` uses).
fn extract_field(context: &str, key: &str, next_key: &str) -> String {
    let marker = format!("{key}=");
    let Some(start) = context.find(&marker) else {
        return String::new();
    };
    let rest = &context[start + marker.len()..];
    let next_marker = format!(", {next_key}=");
    let end = rest.find(&next_marker).unwrap_or(rest.len());
    rest[..end].trim().to_string()
}

fn scope_of(o: &Observation) -> Option<String> {
    match extract_field(&o.context, "scope", "artifact") {
        v if v.is_empty() || v == "NONE" => None,
        v => Some(v),
    }
}

fn artifact_of(o: &Observation) -> Option<String> {
    match extract_field(&o.context, "artifact", "line") {
        v if v.is_empty() || v == "NONE" => None,
        v => Some(v),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_diag(
    code: &str,
    file_path: &str,
    line: usize,
    column: usize,
    message: String,
    forbidden_implication: String,
    required_correction: String,
    required_next_proof: String,
) -> AntiLlmDiagnostic {
    AntiLlmDiagnostic {
        code: code.to_string(),
        category: "standing".to_string(),
        file_path: file_path.to_string(),
        line,
        column,
        message,
        forbidden_implication,
        blocking: true,
        required_correction,
        required_next_proof,
    }
}

/// Same as `mk_diag`, but honors the `surface.non_blocking_path_prefixes`
/// exemption for claims that live in vision/roadmap docs.
#[allow(clippy::too_many_arguments)]
fn claim_diag(
    o: &Observation,
    config: &AntiLlmConfig,
    code: &str,
    message: String,
    forbidden_implication: String,
    required_correction: String,
    required_next_proof: String,
) -> AntiLlmDiagnostic {
    let exempt = config.surface_is_non_blocking(&o.file_path);
    let message = if exempt {
        format!(
            "{message} Non-blocking — path matches a configured \
             [surface] non_blocking_path_prefixes exemption."
        )
    } else {
        message
    };
    AntiLlmDiagnostic {
        code: code.to_string(),
        category: "standing".to_string(),
        file_path: o.file_path.clone(),
        line: o.line,
        column: o.column,
        message,
        forbidden_implication,
        blocking: !exempt,
        required_correction,
        required_next_proof,
    }
}

pub fn evaluate(
    obs: &[Observation],
    config: &AntiLlmConfig,
    standing: Option<&StandingIndex>,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = standing_integrity_diags(obs);

    let Some(scfg) = &config.standing else {
        // Not opted in: only the purely-textual 001 and 007..009 checks run.
        diags.extend(unscoped_claim_diags(obs, config));
        return diags;
    };

    // ANTI-LLM-STANDING-000 / 006: properties of the index itself.
    match standing {
        None => {
            diags.push(mk_diag(
                "ANTI-LLM-STANDING-000",
                &scfg.index_path,
                1,
                1,
                format!(
                    "Standing index configured at '{}' is missing or unparseable.",
                    scfg.index_path
                ),
                "StandingIndexConfigured => StandingIndexLoadable".to_string(),
                format!(
                    "Produce a valid praxis-standing.v1 JSON document at '{}' \
                     (or correct [standing] index_path in anti.toml).",
                    scfg.index_path
                ),
                "Re-run the scan; the standing index loads and deserializes.".to_string(),
            ));
        }
        Some(idx) => {
            match DateTime::parse_from_rfc3339(&idx.generated_at_utc) {
                Ok(generated) => {
                    let age_secs = (Utc::now() - generated.with_timezone(&Utc)).num_seconds().max(0);
                    if age_secs > scfg.max_index_age_secs as i64 {
                        diags.push(mk_diag(
                            "ANTI-LLM-STANDING-006",
                            &scfg.index_path,
                            1,
                            1,
                            format!(
                                "Standing index '{}' (generated_at_utc={}) is {}s old — \
                                 older than max_index_age_secs={}.",
                                scfg.index_path, idx.generated_at_utc, age_secs, scfg.max_index_age_secs
                            ),
                            "StandingIndex(fresh) => StandingIndex(stale)".to_string(),
                            "Regenerate the standing index (re-run the standing compiler) \
                             before relying on it for claim verification."
                                .to_string(),
                            "Re-run the scan; generated_at_utc age is <= max_index_age_secs."
                                .to_string(),
                        ));
                    }
                }
                Err(err) => {
                    diags.push(mk_diag(
                        "ANTI-LLM-STANDING-006",
                        &scfg.index_path,
                        1,
                        1,
                        format!(
                            "Standing index '{}' has corrupt/unparseable generated_at_utc='{}' ({}) — freshness is UNKNOWN.",
                            scfg.index_path, idx.generated_at_utc, err
                        ),
                        "CorruptGeneratedAtUtc => FreshStandingIndex".to_string(),
                        "Write a valid RFC 3339 UTC timestamp to generated_at_utc (e.g. 2026-12-18T00:00:00Z)."
                            .to_string(),
                        "Re-run the scan; generated_at_utc parses as RFC 3339 and age_secs <= max_index_age_secs."
                            .to_string(),
                    ));
                }
            }

            let scope_errs = idx.validate();
            if !scope_errs.is_empty() {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-010",
                    &scfg.index_path,
                    1,
                    1,
                    format!(
                        "Standing index '{}' parsed but contains invalid entries: {}.",
                        scfg.index_path,
                        scope_errs.join("; ")
                    ),
                    "StandingIndexEntry(gated status) => NonEmptyScope".to_string(),
                    "Set a non-empty 'scope' on every artifact carrying PRODUCTION_READY/\
                     PILOT_READY/PUBLISH_READY/PUBLICATION_READY."
                        .to_string(),
                    "Re-run the scan; StandingIndex::validate() returns no entries.".to_string(),
                ));
            }
        }
    }

    for o in obs {
        if o.kind != "standing_claim" {
            continue;
        }
        let claim_kind = o.construct.as_str();
        let scope = scope_of(o);
        let artifact = artifact_of(o);

        // ANTI-LLM-STANDING-001: unscoped readiness claim.
        if READY_CLAIM_KINDS.contains(&claim_kind) && scope.is_none() {
            diags.push(unscoped_claim_diag(o, config, claim_kind));
        }

        // ANTI-LLM-STANDING-002: generic claim vs. direct status analog.
        if let Some(status) = direct_status_for(claim_kind) {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_status(status))
                .unwrap_or(false);
            if !backed {
                let art_desc = artifact.as_deref().unwrap_or("<no artifact captured>");
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-002",
                    format!(
                        "Claim '{claim_kind}' for artifact '{art_desc}' outruns the standing \
                         index — it does not list {status} for this artifact."
                    ),
                    "ClaimedStatus => StandingIndexEntry".to_string(),
                    format!(
                        "Do not claim '{claim_kind}' for '{art_desc}' until the standing index \
                         lists {status} for it."
                    ),
                    format!("Standing index lists {status} for artifact '{art_desc}'."),
                ));
            }
        }

        // ANTI-LLM-STANDING-003: completed-publish claim vs. dry-run evidence.
        if claim_kind == "published" {
            let has_side_effect = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| !a.external_operator_side_effects.is_empty())
                .unwrap_or(false);
            if !has_side_effect {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-003",
                    "Claim of a completed publish is not backed by an \
                     external_operator_side_effects entry — praxis-standing.v1 has no \
                     PUBLISHED status; only PUBLISH_READY (dry-run) or \
                     EXTERNAL_OPERATOR_SIDE_EFFECT (actually published) exist."
                        .to_string(),
                    "PublishedClaim => ExternalOperatorSideEffect".to_string(),
                    "Replace 'published' with 'PUBLISH_READY' unless an operator actually \
                     performed the publish and it is recorded as an \
                     external_operator_side_effects entry for this artifact."
                        .to_string(),
                    "Standing index lists a non-empty external_operator_side_effects for \
                     this artifact."
                        .to_string(),
                ));
            }
        }

        // ANTI-LLM-STANDING-004: ALIVE/verified claim vs. receipt evidence.
        if claim_kind == "alive" || claim_kind == "verified" {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_any_status(&["RECEIPT_VERIFIED", "OCEL_PROVEN"]))
                .unwrap_or(false);
            if !backed {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-004",
                    format!(
                        "'{claim_kind}' claim is not backed by RECEIPT_VERIFIED or \
                         OCEL_PROVEN in the standing index."
                    ),
                    "AliveClaim => ReceiptVerifiedOrOcelProven".to_string(),
                    "Add a RECEIPT_VERIFIED or OCEL_PROVEN status (with matching evidence) \
                     to the artifact's standing entry before claiming it is alive/verified."
                        .to_string(),
                    "Standing index lists RECEIPT_VERIFIED or OCEL_PROVEN for this artifact."
                        .to_string(),
                ));
            }
        }

        // ANTI-LLM-STANDING-005: benchmark claim vs. evidence.
        if claim_kind == "benchmarked" {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_status("BENCHMARKED") || !a.evidence.is_empty())
                .unwrap_or(false);
            if !backed {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-005",
                    "'benchmarked' claim has no BENCHMARKED status or evidence entry in \
                     the standing index."
                        .to_string(),
                    "BenchmarkedClaim => BenchmarkEvidence".to_string(),
                    "Add a BENCHMARKED status or a bench evidence entry to the artifact's \
                     standing entry before claiming it is benchmarked."
                        .to_string(),
                    "Standing index lists BENCHMARKED status or a bench evidence entry \
                     for this artifact."
                        .to_string(),
                ));
            }
        }
    }

    diags
}

fn unscoped_claim_diag(o: &Observation, config: &AntiLlmConfig, claim_kind: &str) -> AntiLlmDiagnostic {
    claim_diag(
        o,
        config,
        "ANTI-LLM-STANDING-001",
        format!(
            "'{claim_kind}' claim has no captured scope phrase ('for <scope>' / \
             'scoped to <scope>')."
        ),
        "ProductionReadyClaim => ScopedClaim".to_string(),
        format!(
            "State the scope explicitly, e.g. '{} for local deterministic validation'.",
            claim_kind.to_uppercase().replace('-', "_")
        ),
        "Re-scan; the claim line includes an explicit scope phrase.".to_string(),
    )
}

/// The 001 check alone, used when `[standing]` is not configured at all —
/// unscoped-claim detection needs no index to evaluate.
fn unscoped_claim_diags(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
    obs.iter()
        .filter(|o| o.kind == "standing_claim")
        .filter(|o| READY_CLAIM_KINDS.contains(&o.construct.as_str()) && scope_of(o).is_none())
        .map(|o| unscoped_claim_diag(o, config, o.construct.as_str()))
        .collect()
}

/// Textual/structural standing-integrity checks (`ANTI-LLM-STANDING-007..009`).
/// Always run regardless of whether `[standing]` index tracking is configured.
fn standing_integrity_diags(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();
    for o in obs {
        match o.construct.as_str() {
            "non_canonical_standing_vocab" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-007",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "NonCanonicalStandingTerm => CanonicalStanding".to_string(),
                    "Replace non-canonical standing strings with the canonical vocabulary (UNKNOWN, PARTIAL_ALIVE, ALIVE, BLOCKED, BUILD_BROKEN, UNSUPPORTED, or typed REFUSED).".to_string(),
                    "Re-scan; no non-canonical standing vocabulary strings remain in receipts, docs, or code.".to_string(),
                ));
            }
            "non_canonical_standing_vocab_nonblocking" => {
                let mut d = mk_diag(
                    "ANTI-LLM-STANDING-007",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "NonCanonicalStandingTerm => CanonicalStanding".to_string(),
                    "Prefer canonical standing terms (UNKNOWN, UNSUPPORTED, BLOCKED) alongside PARTIAL_ALIVE.".to_string(),
                    "Re-scan; standing vocabulary uses canonical terms.".to_string(),
                );
                d.blocking = false;
                diags.push(d);
            }
            "hardcoded_alive_in_chain_builder" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-008",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "HardcodedAliveInBuilder => ObservedStanding".to_string(),
                    "Pass the observed per-event standing as data instead of hardcoding \"ALIVE\" inside build_sealed/seal.".to_string(),
                    "Add a test proving a non-ALIVE outcome propagates unchanged through build_sealed.".to_string(),
                ));
            }
            "standing_chain_verify_incomplete" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-009",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "HashChainValidOnly => CompleteStandingChainValidity".to_string(),
                    "Validate phase membership, standing membership in @standings, subject consistency, and unique entry IDs inside verify/1.".to_string(),
                    "Add negative tests proving forged phase, standing, subject mismatch, and duplicate ID are rejected by verify/1.".to_string(),
                ));
            }
            _ => {}
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_non_canonical_standing_terms() {
        let receipt = "standing = \"ALIVE_PHASE0\"\nstatus = \"MISSING_LOCAL\"\n";
        let doc = "> Standing: IN-FORCE\n| Lane | PENDING LANE |\n";
        let d1 = evaluate(&scan_for_standing_integrity("receipts/wave.toml", receipt), &AntiLlmConfig::default(), None);
        assert!(d1.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("ALIVE_PHASE0")));
        assert!(d1.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("MISSING_LOCAL")));

        let d2 = evaluate(&scan_for_standing_integrity("docs/PACKAGE-BOUNDARY.md", doc), &AntiLlmConfig::default(), None);
        assert!(d2.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("IN-FORCE")));
        assert!(d2.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("PENDING LANE")));
    }

    #[test]
    fn allows_canonical_standing_vocabulary() {
        let clean = "standing = \"PARTIAL_ALIVE\"\nfallback = \"UNKNOWN\"\nblocked = \"BLOCKED\"\nrefused = \"REFUSED\"\n";
        let diags = evaluate(&scan_for_standing_integrity("receipts/clean.toml", clean), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_hardcoded_alive_in_build_sealed() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "PARTIAL_ALIVE", "BLOCKED"]
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)
      {:ok, Enum.reverse(rev)}
    end
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-STANDING-008"));
    }

    #[test]
    fn allows_parameterized_standing_in_build_sealed() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "PARTIAL_ALIVE", "BLOCKED"]
  def build_sealed(triples, id, standing, subject) when is_list(triples) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(triples, {[], @genesis}, fn {eid, task, outcome_standing}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, outcome_standing, subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)
      {:ok, Enum.reverse(rev)}
    end
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_incomplete_verify_in_standing_chain() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "BLOCKED"]
  def verify(chain) do
    {ok, _, _, _} =
      Enum.reduce(chain, {true, @genesis, %{}, MapSet.new()}, fn e, {ok, prev, seen, used} ->
        base = ok and e.parent_hash == prev and e.hash == digest(canonical(e))
        {good, seen, used} =
          cond do
            e.phase == @pending ->
              {e.standing == @neutral and e.pending_ref == "", Map.put(seen, e.hash, e), used}
            e.seal ->
              {e.pending_ref == "", seen, used}
            true ->
              p = Map.get(seen, e.pending_ref)
              {p != nil and p.action == e.action, seen, MapSet.put(used, e.pending_ref)}
          end
        {base and good, e.hash, seen, used}
      end)
    ok
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        let d = diags.iter().find(|d| d.code == "ANTI-LLM-STANDING-009").expect("expected STANDING-009");
        assert!(d.message.contains("phase"));
        assert!(d.message.contains("standing"));
        assert!(d.message.contains("subject"));
        assert!(d.message.contains("unique_id"));
    }

    #[test]
    fn allows_complete_verify_in_standing_chain() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "BLOCKED"]
  def verify(chain) do
    {ok, _, _, _, _} =
      Enum.reduce(chain, {true, @genesis, %{}, MapSet.new(), MapSet.new()}, fn e, {ok, prev, seen, used, seen_ids} ->
        id_ok = not MapSet.member?(seen_ids, e.id)
        base = ok and id_ok and e.parent_hash == prev and e.hash == digest(canonical(e))
        {good, seen, used} =
          cond do
            e.phase == @pending ->
              {e.standing == @neutral and e.pending_ref == "", Map.put(seen, e.hash, e), used}
            e.seal ->
              {e.phase == @outcome and e.standing in @standings and e.pending_ref == "", seen, used}
            e.phase == @outcome ->
              p = Map.get(seen, e.pending_ref)
              {p != nil and p.subject == e.subject and e.standing in @standings, seen, MapSet.put(used, e.pending_ref)}
            true ->
              {false, seen, used}
          end
        {base and good, e.hash, seen, used, MapSet.put(seen_ids, e.id)}
      end)
    ok
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }
}
}

pub mod version {
// CalVer version law (`ANTI-LLM-VERSION-*`): the workspace version must be
// `YY.M.D`, not SemVer. For the rationale and a runnable witness that validates
// the live `CARGO_PKG_VERSION` and rejects SemVer-shaped strings, see
// `examples/calver_law_explained.rs` (`cargo run --example calver_law_explained`).

use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn calver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{2})\.(\d{1,2})\.(\d{1,2})\b").expect("calver regex"))
}

fn oid_arc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\b(?:urn:)?oid:\d+(?:\.\d+)+|\b(?:\d+\.)*0\.20(?:\.\d+){2,})\b")
            .expect("oid arc regex")
    })
}

fn cidr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}\b").expect("cidr regex")
    })
}

fn is_valid_ipv4_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let parts: Vec<&str> = ip.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn rfc_section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"§\s*\d+(?:\.\d+)+").expect("rfc section regex"))
}

fn excluded_spans(line: &str) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = oid_arc_re()
        .find_iter(line)
        .map(|m| (m.start(), m.end()))
        .collect();
    spans.extend(
        cidr_re()
            .find_iter(line)
            .filter(|m| is_valid_ipv4_cidr(m.as_str()))
            .map(|m| (m.start(), m.end())),
    );
    spans.extend(rfc_section_re().find_iter(line).map(|m| (m.start(), m.end())));
    spans
}

fn overlaps_any(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| start < e && end > s)
}

fn explicit_project_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^\s*(?:(?:pub(?:\([^)]*\))?\s+)?(?:const|let|static)\s+)?["']?version["']?\s*[:=]\s*['"]?v?\d{1,2}\.\d{1,2}\.\d{1,2}|[{,]\s*["']version["']\s*:\s*['"]?v?\d{1,2}\.\d{1,2}\.\d{1,2})"#,
        )
        .expect("explicit project version regex")
    })
}

fn third_party_tool_version_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)[a-z0-9][a-z0-9_-]*[-_]version\s*[:=]\s*['"]?v?$"#)
            .expect("third-party tool version key regex")
    })
}

fn third_party_dep_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)([a-z][a-z0-9_.-]*)\s*(?:@|==|>=|<=|!=|~=|\^|~|\s+v?)$"#)
            .expect("third-party dep prefix regex")
    })
}

fn is_third_party_version_file(filepath: &str) -> bool {
    let path = std::path::Path::new(filepath);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(file_name.as_str(), "audit.toml" | "changelog.md" | "changelog.txt") {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yml" | "yaml"))
        .unwrap_or(false)
}

fn is_toml_file(filepath: &str) -> bool {
    std::path::Path::new(filepath)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("toml"))
        .unwrap_or(false)
}

fn is_toml_deps_header(trimmed: &str) -> bool {
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return false;
    }
    let inner = trimmed[1..trimmed.len() - 1]
        .trim()
        .trim_matches('[')
        .trim_matches(']');
    inner.split('.').any(|seg| {
        matches!(
            seg.trim(),
            "dependencies" | "dev-dependencies" | "build-dependencies"
        )
    })
}

fn is_explicit_project_version_line(line: &str) -> bool {
    explicit_project_version_re().is_match(line)
}

fn is_third_party_version_ref_at(line: &str, start: usize) -> bool {
    let prefix = &line[..start];
    if third_party_tool_version_key_re().is_match(prefix) {
        return true;
    }
    if let Some(cap) = third_party_dep_prefix_re().captures(prefix) {
        let token = cap[1].to_ascii_lowercase();
        if !matches!(token.as_str(), "version" | "ver" | "v" | "calver" | "release") {
            return true;
        }
    }
    false
}

/// Scan file content for CalVer-shaped strings with out-of-range or placeholder
/// components. Produces observations consumed by `evaluate` → VERSION-004 /
/// VERSION-005.
pub fn scan_for_calver_violations(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let third_party_file = is_third_party_version_file(filepath);
    let toml_file = is_toml_file(filepath);
    let mut in_toml_deps_section = false;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if toml_file && trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_toml_deps_section = is_toml_deps_header(trimmed);
            continue;
        }
        let is_project_version = is_explicit_project_version_line(line);
        if (third_party_file || in_toml_deps_section) && !is_project_version {
            continue;
        }
        if in_toml_deps_section {
            continue;
        }

        let excluded = excluded_spans(line);
        for cap in calver_re().captures_iter(line) {
            let full = cap.get(0).expect("full match");
            if overlaps_any(full.start(), full.end(), &excluded) {
                continue;
            }
            if !is_project_version && is_third_party_version_ref_at(line, full.start()) {
                continue;
            }
            let year: u32 = cap[1].parse().unwrap_or(0);
            let month: u32 = cap[2].parse().unwrap_or(0);
            let day: u32 = cap[3].parse().unwrap_or(0);
            let matched = full.as_str().to_string();

            // VERSION-004: component values outside plausible CalVer ranges
            if year < 25 || year > 30 || month > 12 || day > 31 {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "calver_scan".to_string(),
                    construct: "calver_out_of_range".to_string(),
                    context: format!("{matched} (year={year}, month={month}, day={day})"),
                    message: format!(
                        "CalVer component out of valid range in '{}': year={year}, month={month}, day={day}",
                        matched
                    ),
                });
            }

            // VERSION-005: X.1.1 placeholder or zero component
            let is_jan_first = month == 1 && day == 1;
            let has_zero_component = month == 0 || day == 0;
            if is_jan_first || has_zero_component {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "calver_scan".to_string(),
                    construct: "calver_placeholder".to_string(),
                    context: format!("{matched} (year={year}, month={month}, day={day})"),
                    message: format!(
                        "Static CalVer placeholder in '{}': Jan-1 default or zero component",
                        matched
                    ),
                });
            }
        }
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // v1.0.0 or version = "1.0.0" found
        let is_excluded_ref = {
            let ex = excluded_spans(&o.context);
            !ex.is_empty()
                && ["v1.0.0", "1.0.0"].iter().all(|needle| match o.context.find(needle) {
                    Some(pos) => overlaps_any(pos, pos + needle.len(), &ex),
                    None => true,
                })
        };
        if (o.construct == "version = \"1.0.0\""
            || o.context.contains("v1.0.0")
            || o.context.contains("1.0.0"))
            && !is_excluded_ref
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-001".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Default template version '1.0.0' or 'v1.0.0' found in project configuration.".to_string(),
                forbidden_implication: "Template default => release law".to_string(),
                blocking: true,
                required_correction: "Specify CalVer version (e.g. v26.6.5) instead of standard v1.0.0 template version.".to_string(),
                required_next_proof: "Check project Cargo.toml metadata.".to_string(),
            });
        }

        // PATH-DEP with explicit non-CalVer version
        if o.construct == "path_dep_with_semver_version"
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-002".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Path dependency declares explicit SemVer version; omit version field or use CalVer".to_string(),
                forbidden_implication: "Path dep version pin => calver law".to_string(),
                blocking: false,
                required_correction: "Remove the version field from the path dependency or replace with a CalVer string (YY.M.D).".to_string(),
                required_next_proof: "Check path dependency declarations in Cargo.toml.".to_string(),
            });
        }

        // [workspace.package] with non-CalVer version
        if o.construct == "workspace_semver_version" && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-003".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "Workspace root declares SemVer version; workspace must use CalVer (YY.M.D)"
                        .to_string(),
                forbidden_implication: "Workspace semver => calver law".to_string(),
                blocking: false,
                required_correction: "Replace workspace version with CalVer (e.g. 26.6.12)."
                    .to_string(),
                required_next_proof: "Check [workspace.package] version in root Cargo.toml."
                    .to_string(),
            });
        }

        // VERSION-004: CalVer-shaped string with out-of-range component values
        if o.construct == "calver_out_of_range" && !config.is_suppression_allowed(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-004".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "CalVer component out of valid range: {}",
                    o.context
                ),
                forbidden_implication: "CalVerShaped => ValidCalVerRange".to_string(),
                blocking: true,
                required_correction:
                    "Use a valid CalVer string (YY.M.D where 25<=YY<=30, 1<=M<=12, 1<=D<=31)."
                        .to_string(),
                required_next_proof:
                    "Verify the version string reflects an actual calendar date in range."
                        .to_string(),
            });
        }

        // VERSION-005: Static CalVer placeholder (X.1.1 / zero month or day)
        if o.construct == "calver_placeholder" && !config.is_suppression_allowed(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-005".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Static CalVer placeholder detected: {}",
                    o.context
                ),
                forbidden_implication: "CalVerPlaceholder => MeasuredCalVer".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder CalVer with the actual release date (e.g. 26.6.30)."
                        .to_string(),
                required_next_proof:
                    "Confirm the version encodes a real sprint/release date, not a default."
                        .to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    fn diag_codes(filepath: &str, content: &str) -> Vec<String> {
        let obs = scan_for_calver_violations(filepath, content);
        let config = AntiLlmConfig::default();
        evaluate(&obs, &config)
            .into_iter()
            .map(|d| d.code)
            .collect()
    }

    #[test]
    fn excludes_urn_oid_and_oid_arcs() {
        let content = r#"
const OID_A: &str = "urn:oid:1.3.6.1.4.1.0.20.5.1";
const OID_B: &str = "oid:1.3.6.1.4.1.0.20.5.1";
const OID_C: &str = "1.3.6.1.4.1.0.20.5.1";
const OID_D: &str = "0.20.5.1";
const OID_E: &str = "urn:oid:1.2.840.113549.10.2.3";
"#;
        assert!(diag_codes("src/lib.rs", content).is_empty());
    }

    #[test]
    fn excludes_ipv4_cidr_prefixes() {
        let content = r#"
const CGNAT: &str = "100.64.0.0/10";
const RFC1918_A: &str = "10.0.0.0/8";
const RFC1918_B: &str = "172.16.0.0/12";
const RFC1918_C: &str = "192.168.0.0/16";
"#;
        assert!(diag_codes("src/net.rs", content).is_empty());
    }

    #[test]
    fn still_flags_genuine_bad_calver_strings() {
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "20.5.1""#),
            vec!["ANTI-LLM-VERSION-004"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.13.1""#),
            vec!["ANTI-LLM-VERSION-004"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.1.1""#),
            vec!["ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.0.5""#),
            vec!["ANTI-LLM-VERSION-005"]
        );
    }

    #[test]
    fn flags_bad_calver_on_same_line_as_oid_or_cidr() {
        let line = r#"let x = ("urn:oid:1.3.6.1.4.1.0.20.5.1", "10.0.0.0/8", "26.1.1");"#;
        assert_eq!(diag_codes("src/lib.rs", line), vec!["ANTI-LLM-VERSION-005"]);
    }

    #[test]
    fn excludes_third_party_dependency_versions() {
        // Prose / crate versions in audit.toml, CHANGELOG.md, and YAML workflows
        assert!(diag_codes(
            ".cargo/audit.toml",
            r#"
[advisories]
ignore = [
    # wasmtime 48.0.7 patched in 48.0.10
    "RUSTSEC-2026-0001",
]
"#
        )
        .is_empty());

        assert!(diag_codes(
            "CHANGELOG.md",
            r#"
## 26.6.12
- Upgraded wasmtime from 48.0.7 to 48.0.10.
- Minimum npm version is now 11.5.1.
"#
        )
        .is_empty());

        assert!(diag_codes(
            ".github/workflows/publish-npm.yml",
            r#"
steps:
  - uses: actions/setup-node@v4
    with:
      node-version: "22.14.0"
  - run: npm install -g npm@11.5.1
  - run: echo "wasmtime 48.0.7"
"#
        )
        .is_empty());

        // TOML dependency tables
        assert!(diag_codes(
            "Cargo.toml",
            r#"
[dependencies]
wasmtime = "48.0.7"
serde = { version = "11.5.1" }
"#
        )
        .is_empty());

        // Inline third-party crate/tool references in ordinary source files
        assert!(diag_codes("src/lib.rs", "// requires wasmtime 48.0.7").is_empty());
        assert!(diag_codes("src/lib.rs", "// npm@11.5.1").is_empty());
        assert!(diag_codes("src/lib.rs", r#"node-version: "20.11.0""#).is_empty());
    }

    #[test]
    fn still_flags_project_version_assignments_everywhere() {
        assert_eq!(
            diag_codes("Cargo.toml", r#"version = "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes("CHANGELOG.md", r#"version = "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes(".github/workflows/publish-npm.yml", r#"version: "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );

        // VERSION-001 ("1.0.0" placeholder) still fires cleanly.
        let obs = vec![Observation {
            file_path: "Cargo.toml".to_string(),
            start_byte: 0,
            end_byte: 17,
            line: 3,
            column: 1,
            kind: "version".to_string(),
            construct: r#"version = "1.0.0""#.to_string(),
            context: r#"version = "1.0.0""#.to_string(),
            message: "placeholder".to_string(),
        }];
        let codes: Vec<String> = evaluate(&obs, &AntiLlmConfig::default())
            .into_iter()
            .map(|d| d.code)
            .collect();
        assert_eq!(codes, vec!["ANTI-LLM-VERSION-001"]);
    }

    #[test]
    fn excludes_rfc_section_citations() {
        let content = r#"
# RFC 9110 §12.5.1: most specific matching media range governs `q`.
# See §9.1.1 and § 12.5.1 for details.
"#;
        assert!(
            diag_codes("lib/smalt/servengine_sim/spa_fallback_trap.ex", content).is_empty(),
            "RFC section citations must not trigger VERSION-004"
        );
        // Real bad CalVer on the same line as an RFC citation must still fire.
        let mixed = r#"# RFC 9110 §12.5.1; version = "20.5.1""#;
        assert_eq!(
            diag_codes("src/lib.rs", mixed),
            vec!["ANTI-LLM-VERSION-004"]
        );
    }
}
}
