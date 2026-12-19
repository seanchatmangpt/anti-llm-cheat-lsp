// Consolidated domain rule modules: claims, hedge, placeholder, standing, version, lsp318_coverage, backpressure, elixir_secrets, otp, wait, mutation, refgraph, routes, surface, trace, typescript, rust_smells, declare_laws, lsif06, lsp318, ocel_rules, receipts, typescript_ast.

// Consolidated rule modules: `claims`, `hedge`, `placeholder`, `standing`, `version`.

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

pub mod lsp318_coverage {
// LSP 3.18 combinatorial coverage extractor.
//
// This is the spec extractor that `ANTI-LLM-LSP318-COMB-001` requires: rather
// than the 15-row delta changelog in `lsp318.rs`, it enumerates the full
// method surface and derives each row's status from on-disk evidence —
// transcript presence and receipt presence — never from a hand-authored claim.
//
// The status axis is intentionally tri-state aware. A transcript without a
// wired handler is `UNKNOWN`, never `SUPPORTED_WITH_TRANSCRIPT`; a wired
// handler with a transcript reaches `SUPPORTED_WITH_TRANSCRIPT` only while the
// receipt axis stays `OPEN` (no receipt artifacts exist on disk). `UNKNOWN`
// must never collapse into a polarity.

use std::path::Path;

/// Message origin/shape on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientRequest,
    ClientNotification,
    ServerRequest,
    ServerNotification,
    General,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::ClientRequest => "C->S request",
            Direction::ClientNotification => "C->S notification",
            Direction::ServerRequest => "S->C request",
            Direction::ServerNotification => "S->C notification",
            Direction::General => "general",
        }
    }
}

/// How the example server actually wires the method, derived from a static
/// audit of `server.rs`. This is deliberately conservative: a method only
/// counts as `Wired` when `server.rs` returns real content for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerState {
    /// `server.rs` returns real content / invokes the client method.
    Wired,
    /// `server.rs` implements the handler but refuses by law (returns `Err`).
    Refuses,
    /// `server.rs` implements an empty no-op handler that contradicts a
    /// declared refusal-by-law posture (the notebook family).
    NoopContradiction,
    /// No handler and no capability wired in the example server.
    Absent,
}

/// Tri-state law axis. Kept distinct so `Unknown` can never be coerced into
/// `Admitted` or `Refused` (see `ConformanceVector` law).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxisState {
    Admitted,
    Refused,
    Unknown,
}

/// One method of the LSP 3.18 surface and the static facts about it.
#[derive(Debug, Clone)]
pub struct MethodSurface {
    pub method: &'static str,
    pub client_capability_path: &'static str,
    pub server_capability_path: &'static str,
    /// Transcript basename under `transcripts/`, or empty if none is expected.
    pub transcript_basename: &'static str,
    pub handler: HandlerState,
    pub direction: Direction,
}

/// An evidence-derived coverage row. Statuses are computed, never declared.
#[derive(Debug, Clone)]
pub struct CoverageRow {
    pub method: String,
    pub client_capability_path: String,
    pub server_capability_path: String,
    pub direction: String,
    pub transcript_present: bool,
    pub receipt_present: bool,
    pub status: String,
    /// The transcript law axis: Admitted only when a transcript exists AND a
    /// handler is wired; Unknown when a transcript exists without a handler.
    pub transcript_axis: AxisState,
}

/// The full LSP 3.18 method surface. This is the combinatorial enumeration the
/// 15-row delta cannot stand in for. Each tuple is
/// `(method, client_cap, server_cap, transcript_basename, handler, direction)`.
fn surface_table() -> Vec<MethodSurface> {
    use Direction::*;
    use HandlerState::*;

    let rows: &[(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        HandlerState,
        Direction,
    )] = &[
        // ── Lifecycle & base protocol ─────────────────────────────────────
        (
            "initialize",
            "capabilities",
            "capabilities",
            "initialize_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        ("initialized", "", "", "initialized_positive.jsonl", Wired, ClientNotification),
        ("shutdown", "", "", "shutdown_positive.jsonl", Wired, ClientRequest),
        ("exit", "", "", "exit_positive.jsonl", Absent, ClientNotification),
        ("$/cancelRequest", "", "", "_cancelRequest_positive.jsonl", Absent, General),
        ("$/progress", "window.workDoneProgress", "", "_progress_positive.jsonl", Wired, General),
        ("$/setTrace", "", "", "_setTrace_positive.jsonl", Wired, General),
        ("$/logTrace", "", "", "_logTrace_positive.jsonl", Wired, General),
        ("client/registerCapability", "*.dynamicRegistration", "", "", Wired, ServerRequest),
        (
            "client/unregisterCapability",
            "*.dynamicRegistration",
            "",
            "client_unregisterCapability_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        ("telemetry/event", "", "", "telemetry_event_positive.jsonl", Wired, ServerNotification),
        // ── Text document synchronization ─────────────────────────────────
        (
            "textDocument/didOpen",
            "textDocument.synchronization",
            "textDocumentSync.openClose",
            "textDocument_didOpen_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "textDocument/didChange",
            "textDocument.synchronization",
            "textDocumentSync.change",
            "textDocument_didChange_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "textDocument/didClose",
            "textDocument.synchronization",
            "textDocumentSync.openClose",
            "textDocument_didClose_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "textDocument/didSave",
            "textDocument.synchronization.didSave",
            "textDocumentSync.save",
            "textDocument_didSave_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "textDocument/willSave",
            "textDocument.synchronization.willSave",
            "textDocumentSync.willSave",
            "textDocument_willSave_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "textDocument/willSaveWaitUntil",
            "textDocument.synchronization.willSaveWaitUntil",
            "textDocumentSync.willSaveWaitUntil",
            "textDocument_willSaveWaitUntil_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/publishDiagnostics",
            "textDocument.publishDiagnostics",
            "",
            "textDocument_publishDiagnostics_positive.jsonl",
            Wired,
            ServerNotification,
        ),
        // ── Navigation language features ──────────────────────────────────
        (
            "textDocument/declaration",
            "textDocument.declaration",
            "declarationProvider",
            "textDocument_declaration_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/definition",
            "textDocument.definition",
            "definitionProvider",
            "textDocument_definition_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/typeDefinition",
            "textDocument.typeDefinition",
            "typeDefinitionProvider",
            "textDocument_typeDefinition_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/implementation",
            "textDocument.implementation",
            "implementationProvider",
            "textDocument_implementation_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/references",
            "textDocument.references",
            "referencesProvider",
            "textDocument_references_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/documentHighlight",
            "textDocument.documentHighlight",
            "documentHighlightProvider",
            "textDocument_documentHighlight_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/hover",
            "textDocument.hover",
            "hoverProvider",
            "textDocument_hover_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/prepareRename",
            "textDocument.rename.prepareSupport",
            "renameProvider.prepareProvider",
            "textDocument_prepareRename_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/rename",
            "textDocument.rename",
            "renameProvider",
            "textDocument_rename_positive.jsonl",
            Refuses,
            ClientRequest,
        ),
        (
            "textDocument/selectionRange",
            "textDocument.selectionRange",
            "selectionRangeProvider",
            "textDocument_selectionRange_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/linkedEditingRange",
            "textDocument.linkedEditingRange",
            "linkedEditingRangeProvider",
            "textDocument_linkedEditingRange_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/moniker",
            "textDocument.moniker",
            "monikerProvider",
            "textDocument_moniker_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        // ── Completion / signature / lens / link / color / action ─────────
        (
            "textDocument/completion",
            "textDocument.completion",
            "completionProvider",
            "completion_list_apply_kind_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "completionItem/resolve",
            "",
            "completionProvider.resolveProvider",
            "completionItem_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/signatureHelp",
            "textDocument.signatureHelp.signatureInformation.activeParameterSupport",
            "signatureHelpProvider",
            "nullable_active_parameter_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/codeLens",
            "textDocument.codeLens",
            "codeLensProvider",
            "textDocument_codeLens_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "codeLens/resolve",
            "",
            "codeLensProvider.resolveProvider",
            "code_lens_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/documentLink",
            "textDocument.documentLink",
            "documentLinkProvider",
            "textDocument_documentLink_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "documentLink/resolve",
            "",
            "documentLinkProvider.resolveProvider",
            "documentLink_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/documentColor",
            "textDocument.colorProvider",
            "colorProvider",
            "textDocument_documentColor_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/colorPresentation",
            "",
            "colorProvider",
            "textDocument_colorPresentation_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/codeAction",
            "textDocument.codeAction",
            "codeActionProvider",
            "textDocument_codeAction_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "codeAction/resolve",
            "",
            "codeActionProvider.resolveProvider",
            "codeAction_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        // ── Formatting / folding / hints / inline / semantic / symbol ─────
        (
            "textDocument/formatting",
            "textDocument.formatting",
            "documentFormattingProvider",
            "textDocument_formatting_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/rangeFormatting",
            "textDocument.rangeFormatting",
            "documentRangeFormattingProvider",
            "textDocument_rangeFormatting_positive.jsonl",
            Refuses,
            ClientRequest,
        ),
        (
            "textDocument/rangesFormatting",
            "textDocument.formatting.rangesSupport",
            "documentRangeFormattingProvider",
            "textDocument_rangesFormatting_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/onTypeFormatting",
            "textDocument.onTypeFormatting",
            "documentOnTypeFormattingProvider",
            "textDocument_onTypeFormatting_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/foldingRange",
            "textDocument.foldingRange",
            "foldingRangeProvider",
            "textDocument_foldingRange_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/inlayHint",
            "textDocument.inlayHint",
            "inlayHintProvider",
            "textDocument_inlayHint_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "inlayHint/resolve",
            "",
            "inlayHintProvider.resolveProvider",
            "inlayHint_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/inlineValue",
            "textDocument.inlineValue",
            "inlineValueProvider",
            "textDocument_inlineValue_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/inlineCompletion",
            "textDocument.inlineCompletion",
            "inlineCompletionProvider",
            "inline_completion_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/semanticTokens/full",
            "textDocument.semanticTokens",
            "semanticTokensProvider.full",
            "textDocument_semanticTokens_full_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/semanticTokens/full/delta",
            "textDocument.semanticTokens",
            "semanticTokensProvider.full.delta",
            "textDocument_semanticTokens_full_delta_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/semanticTokens/range",
            "textDocument.semanticTokens",
            "semanticTokensProvider.range",
            "textDocument_semanticTokens_range_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/documentSymbol",
            "textDocument.documentSymbol",
            "documentSymbolProvider",
            "textDocument_documentSymbol_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        // ── Call / type hierarchy & pull diagnostics ──────────────────────
        (
            "textDocument/prepareCallHierarchy",
            "textDocument.callHierarchy",
            "callHierarchyProvider",
            "textDocument_prepareCallHierarchy_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "callHierarchy/incomingCalls",
            "textDocument.callHierarchy",
            "callHierarchyProvider",
            "callHierarchy_incomingCalls_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "callHierarchy/outgoingCalls",
            "textDocument.callHierarchy",
            "callHierarchyProvider",
            "callHierarchy_outgoingCalls_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/prepareTypeHierarchy",
            "textDocument.typeHierarchy",
            "typeHierarchyProvider",
            "textDocument_prepareTypeHierarchy_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "typeHierarchy/supertypes",
            "textDocument.typeHierarchy",
            "typeHierarchyProvider",
            "typeHierarchy_supertypes_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "typeHierarchy/subtypes",
            "textDocument.typeHierarchy",
            "typeHierarchyProvider",
            "typeHierarchy_subtypes_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "textDocument/diagnostic",
            "textDocument.diagnostic",
            "diagnosticProvider",
            "textDocument_diagnostic_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/diagnostic",
            "workspace.diagnostics",
            "diagnosticProvider.workspaceDiagnostics",
            "workspace_diagnostic_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        // ── Workspace features ────────────────────────────────────────────
        (
            "workspace/symbol",
            "workspace.symbol",
            "workspaceSymbolProvider",
            "workspace_symbol_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspaceSymbol/resolve",
            "workspace.symbol.resolveSupport",
            "workspaceSymbolProvider.resolveProvider",
            "workspaceSymbol_resolve_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/executeCommand",
            "workspace.executeCommand",
            "executeCommandProvider",
            "workspace_executeCommand_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/applyEdit",
            "workspace.applyEdit",
            "",
            "workspace_applyEdit_positive.jsonl",
            Refuses,
            ServerRequest,
        ),
        (
            "workspace/configuration",
            "workspace.configuration",
            "",
            "workspace_configuration_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/didChangeConfiguration",
            "workspace.didChangeConfiguration",
            "",
            "workspace_didChangeConfiguration_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "workspace/didChangeWatchedFiles",
            "workspace.didChangeWatchedFiles",
            "",
            "workspace_didChangeWatchedFiles_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "workspace/didChangeWorkspaceFolders",
            "workspace.workspaceFolders",
            "workspace.workspaceFolders",
            "workspace_didChangeWorkspaceFolders_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "workspace/workspaceFolders",
            "",
            "workspace.workspaceFolders.supported",
            "workspace_workspaceFolders_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/textDocumentContent",
            "workspace.textDocumentContent",
            "workspace.textDocumentContentProvider",
            "text_document_content_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/textDocumentContent/refresh",
            "",
            "",
            "workspace_textDocumentContent_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        // ── File operations ───────────────────────────────────────────────
        (
            "workspace/willCreateFiles",
            "workspace.fileOperations.willCreate",
            "workspace.fileOperations.willCreate",
            "workspace_willCreateFiles_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/willRenameFiles",
            "workspace.fileOperations.willRename",
            "workspace.fileOperations.willRename",
            "workspace_willRenameFiles_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/willDeleteFiles",
            "workspace.fileOperations.willDelete",
            "workspace.fileOperations.willDelete",
            "workspace_willDeleteFiles_positive.jsonl",
            Wired,
            ClientRequest,
        ),
        (
            "workspace/didCreateFiles",
            "workspace.fileOperations.didCreate",
            "workspace.fileOperations.didCreate",
            "workspace_didCreateFiles_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "workspace/didRenameFiles",
            "workspace.fileOperations.didRename",
            "workspace.fileOperations.didRename",
            "workspace_didRenameFiles_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        (
            "workspace/didDeleteFiles",
            "workspace.fileOperations.didDelete",
            "workspace.fileOperations.didDelete",
            "workspace_didDeleteFiles_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        // ── Server-to-client refreshes ────────────────────────────────────
        (
            "workspace/codeLens/refresh",
            "workspace.codeLens.refreshSupport",
            "",
            "workspace_codeLens_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/semanticTokens/refresh",
            "workspace.semanticTokens.refreshSupport",
            "",
            "workspace_semanticTokens_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/inlayHint/refresh",
            "workspace.inlayHint.refreshSupport",
            "",
            "workspace_inlayHint_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/inlineValue/refresh",
            "workspace.inlineValue.refreshSupport",
            "",
            "workspace_inlineValue_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/diagnostic/refresh",
            "workspace.diagnostics.refreshSupport",
            "",
            "workspace_diagnostic_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "workspace/foldingRange/refresh",
            "workspace.foldingRange.refreshSupport",
            "",
            "workspace_foldingRange_refresh_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        // ── Window features ───────────────────────────────────────────────
        (
            "window/showMessage",
            "",
            "",
            "window_showMessage_positive.jsonl",
            Wired,
            ServerNotification,
        ),
        (
            "window/showMessageRequest",
            "window.showMessage",
            "",
            "window_showMessageRequest_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "window/logMessage",
            "",
            "",
            "debug_message_kind_positive.jsonl",
            Wired,
            ServerNotification,
        ),
        (
            "window/showDocument",
            "window.showDocument",
            "",
            "window_showDocument_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "window/workDoneProgress/create",
            "window.workDoneProgress",
            "",
            "window_workDoneProgress_create_positive.jsonl",
            Wired,
            ServerRequest,
        ),
        (
            "window/workDoneProgress/cancel",
            "window.workDoneProgress",
            "",
            "window_workDoneProgress_cancel_positive.jsonl",
            Wired,
            ClientNotification,
        ),
        // ── Notebook documents ────────────────────────────────────────────────
        (
            "notebookDocument/didOpen",
            "notebookDocument.synchronization",
            "notebookDocumentSync",
            "",
            Wired,
            ClientNotification,
        ),
        (
            "notebookDocument/didChange",
            "notebookDocument.synchronization",
            "notebookDocumentSync",
            "",
            Wired,
            ClientNotification,
        ),
        (
            "notebookDocument/didSave",
            "notebookDocument.synchronization",
            "notebookDocumentSync",
            "",
            Wired,
            ClientNotification,
        ),
        (
            "notebookDocument/didClose",
            "notebookDocument.synchronization",
            "notebookDocumentSync",
            "",
            Wired,
            ClientNotification,
        ),
    ];

    rows.iter()
        .map(|&(method, c, s, t, h, d)| MethodSurface {
            method,
            client_capability_path: c,
            server_capability_path: s,
            transcript_basename: t,
            handler: h,
            direction: d,
        })
        .collect()
}

/// Public accessor for the full method surface.
pub fn full_surface() -> Vec<MethodSurface> {
    surface_table()
}

/// Resolve whether an artifact basename exists under the given subdirectory,
/// trying both an example-rooted and a workspace-rooted layout.
fn artifact_exists(workspace_root: &str, subdir: &str, basename: &str) -> bool {
    if basename.is_empty() {
        return false;
    }
    let candidates = [
        format!("{}/{}/{}", workspace_root, subdir, basename),
        format!("{}/examples/anti-llm-cheat-lsp/{}/{}", workspace_root, subdir, basename),
    ];
    candidates.iter().any(|p| Path::new(p).exists())
}

/// Derive the bounded status string for one method from its evidence.
fn derive_status(
    handler: HandlerState,
    transcript_present: bool,
    receipt_present: bool,
) -> &'static str {
    match handler {
        HandlerState::Refuses => "REFUSED",
        HandlerState::NoopContradiction => "BLOCKED",
        HandlerState::Wired => {
            if transcript_present && receipt_present {
                "ADMITTED"
            } else if transcript_present {
                "SUPPORTED_WITH_TRANSCRIPT"
            } else {
                "PARTIAL"
            }
        }
        HandlerState::Absent => {
            if transcript_present {
                // Transcript without a wired handler is genuinely UNKNOWN. It
                // must never be promoted to SUPPORTED on transcript alone.
                "UNKNOWN"
            } else {
                "OPEN"
            }
        }
    }
}

/// The transcript law axis, kept tri-state. Admitted only when a transcript is
/// backed by a wired handler; Unknown when a transcript stands alone.
fn derive_transcript_axis(handler: HandlerState, transcript_present: bool) -> AxisState {
    match handler {
        HandlerState::Wired if transcript_present => AxisState::Admitted,
        HandlerState::Refuses | HandlerState::NoopContradiction => AxisState::Refused,
        _ => AxisState::Unknown,
    }
}

/// Compute the full evidence-derived coverage for the workspace root.
pub fn compute_coverage(workspace_root: &str) -> Vec<CoverageRow> {
    full_surface()
        .into_iter()
        .map(|m| {
            let transcript_present =
                artifact_exists(workspace_root, "transcripts", m.transcript_basename);
            // Receipt basename mirrors the transcript stem; the receipts
            // directory does not exist, so this resolves to false. It is wired
            // anyway so the matrix tells the truth the moment receipts land.
            let receipt_basename = if m.transcript_basename.is_empty() {
                String::new()
            } else {
                m.transcript_basename.replace("_positive.jsonl", "_receipt.json")
            };
            let receipt_present = artifact_exists(workspace_root, "receipts", &receipt_basename);
            let status = derive_status(m.handler, transcript_present, receipt_present);
            let transcript_axis = derive_transcript_axis(m.handler, transcript_present);
            CoverageRow {
                method: m.method.to_string(),
                client_capability_path: m.client_capability_path.to_string(),
                server_capability_path: m.server_capability_path.to_string(),
                direction: m.direction.as_str().to_string(),
                transcript_present,
                receipt_present,
                status: status.to_string(),
                transcript_axis,
            }
        })
        .collect()
}

/// A bounded conformance summary that preserves the three law axes. `unknown`
/// is reported on its own and never folded into the other two.
#[derive(Debug, Clone, Default)]
pub struct ConformanceSummary {
    pub total: usize,
    pub admitted: usize,
    pub refused: usize,
    pub unknown: usize,
    pub receipts_present: usize,
}

pub fn conformance_summary(rows: &[CoverageRow]) -> ConformanceSummary {
    let mut s = ConformanceSummary { total: rows.len(), ..Default::default() };
    for r in rows {
        match r.transcript_axis {
            AxisState::Admitted => s.admitted += 1,
            AxisState::Refused => s.refused += 1,
            AxisState::Unknown => s.unknown += 1,
        }
        if r.receipt_present {
            s.receipts_present += 1;
        }
    }
    s
}
}

// Consolidated runtime and small rule modules.
// Each original file is wrapped in `pub mod <orig_name>` so
// `pub use runtime_and_small::*;` in `rules/mod.rs` preserves all paths and tests.

pub mod backpressure {
    use std::sync::OnceLock;

    use regex::Regex;

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation, rules::hollow};

    fn make_obs(filepath: &str, line: usize, construct: &str, context: &str, msg: &str) -> Observation {
        Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line,
            column: 1,
            kind: "elixir_backpressure".to_string(),
            construct: construct.to_string(),
            context: context.to_string(),
            message: msg.to_string(),
        }
    }

    /// Scan Elixir (`.ex`/`.exs`) files for backpressure and unbounded-growth smells:
    /// - `ANTI-LLM-BP-001` (blocking): sync `File.write`/`File.append`/`:file.write` inside `def handle_cast(`
    /// - `ANTI-LLM-BP-002` (warning): `Task.Supervisor.start_child` without nearby `count_children`/`max_concurrency`/`max_children`
    /// - `ANTI-LLM-BP-004` (warning): `Application.get_env`/`Keyword.get` with retention/ttl/timeout key defaulting to `:infinity`
    pub fn scan_elixir_backpressure(filepath: &str, content: &str) -> Vec<Observation> {
        if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
            return Vec::new();
        }

        static RE_SYNC_FILE_WRITE: OnceLock<Regex> = OnceLock::new();
        static RE_INFINITY_DEFAULT: OnceLock<Regex> = OnceLock::new();

        let re_sync_write = RE_SYNC_FILE_WRITE.get_or_init(|| {
            Regex::new(r"(?:\bFile\.(?:write|append)!?|:file\.write)\s*\(")
                .expect("static regex: sync file write")
        });
        let re_inf_default = RE_INFINITY_DEFAULT.get_or_init(|| {
            Regex::new(
                r"(?:Application\.get_env|Keyword\.get)\s*\([^)]*(?:retention|ttl|timeout)[^)]*,\s*:infinity\b",
            )
            .expect("static regex: infinity default")
        });

        let orig_lines: Vec<&str> = content.lines().collect();
        let stripped = hollow::strip_elixir_comments_and_strings(content);
        let stripped_lines: Vec<&str> = stripped.lines().collect();
        let mut obs = Vec::new();

        let mut in_handle_cast = false;

        for (idx, sline) in stripped_lines.iter().enumerate() {
            let t = sline.trim_start();
            let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");

            if t.starts_with("def handle_cast(") {
                in_handle_cast = true;
            } else if in_handle_cast
                && (t.starts_with("def ") || t.starts_with("defp ") || t.starts_with("@impl"))
            {
                in_handle_cast = false;
            }

            if in_handle_cast && re_sync_write.is_match(sline) {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-BP-001",
                    orig_ctx,
                    "Synchronous file write inside handle_cast/2",
                ));
            }

            if sline.contains("Task.Supervisor.start_child(") {
                let start = idx.saturating_sub(15);
                let end = (idx + 16).min(stripped_lines.len());
                let nearby = stripped_lines[start..end].join(" ");
                if !nearby.contains("count_children")
                    && !nearby.contains("max_concurrency")
                    && !nearby.contains("max_children")
                {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "ANTI-LLM-BP-002",
                        orig_ctx,
                        "Task.Supervisor.start_child without nearby concurrency bound check",
                    ));
                }
            }

            if re_inf_default.is_match(sline) {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-BP-004",
                    orig_ctx,
                    "Retention/TTL/timeout config defaults to :infinity",
                ));
            }
        }

        obs
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();
        for o in obs {
            if o.kind != "elixir_backpressure" {
                continue;
            }
            match o.construct.as_str() {
                "ANTI-LLM-BP-001" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-BP-001".to_string(),
                    category: "backpressure".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Synchronous File.write/File.append/:file.write inside def handle_cast/2 blocks the GenServer mailbox.".to_string(),
                    forbidden_implication: "SyncIoInHandleCast => UnboundedMailboxGrowth".to_string(),
                    blocking: true,
                    required_correction: "Offload disk I/O to a bounded writer/task or use handle_call/2 for backpressure.".to_string(),
                    required_next_proof: "Demonstrate mailbox stays bounded under sustained write load.".to_string(),
                }),
                "ANTI-LLM-BP-002" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-BP-002".to_string(),
                    category: "backpressure".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Task.Supervisor.start_child invoked without nearby count_children/max_concurrency/max_children guard.".to_string(),
                    forbidden_implication: "UnboundedTaskSpawn => ProcessExhaustion".to_string(),
                    blocking: false,
                    required_correction: "Check Task.Supervisor.count_children/1 or enforce max_children/max_concurrency.".to_string(),
                    required_next_proof: "Test that spawning beyond the limit is rejected or queued.".to_string(),
                }),
                "ANTI-LLM-BP-004" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-BP-004".to_string(),
                    category: "backpressure".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Application.get_env/Keyword.get defaults a retention/ttl/timeout setting to :infinity.".to_string(),
                    forbidden_implication: "UnboundedRetentionOrTimeoutDefault => ResourceLeak".to_string(),
                    blocking: false,
                    required_correction: "Provide a finite bounded default value for retention, TTL, or timeout.".to_string(),
                    required_next_proof: "Verify default config value is a finite positive integer.".to_string(),
                }),
                _ => {}
            }
        }
        diags
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn detects_bp_rules() {
            let src = "\
def handle_cast({:log, data}, state) do
  File.write!(\"/tmp/x\", data)
  {:noreply, state}
end

def spawn(sup, fun) do
  Task.Supervisor.start_child(sup, fun)
end

def cfg(opts) do
  Keyword.get(opts, :request_timeout, :infinity)
  Application.get_env(:app, :retention_ms, :infinity)
end
";
            let obs = scan_elixir_backpressure("lib/bp.ex", src);
            let diags = evaluate(&obs);
            let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
            assert_eq!(
                codes,
                vec![
                    ("ANTI-LLM-BP-001", true),
                    ("ANTI-LLM-BP-002", false),
                    ("ANTI-LLM-BP-004", false),
                    ("ANTI-LLM-BP-004", false),
                ]
            );
        }

        #[test]
        fn ignores_bounded_task_supervisor_and_finite_defaults() {
            let src = "\
def spawn(sup, fun) do
  %{active: n} = Task.Supervisor.count_children(sup)
  if n < 10, do: Task.Supervisor.start_child(sup, fun), else: {:error, :overloaded}
end

def cfg(opts) do
  Keyword.get(opts, :request_timeout, 5_000)
end
";
            let obs = scan_elixir_backpressure("lib/bp_ok.ex", src);
            assert!(evaluate(&obs).is_empty());
        }
    }
}

pub mod elixir_secrets {
    use std::sync::OnceLock;

    use regex::Regex;

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation, rules::hollow};

    fn make_obs(filepath: &str, line: usize, construct: &str, context: &str, msg: &str) -> Observation {
        Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line,
            column: 1,
            kind: "elixir_secret".to_string(),
            construct: construct.to_string(),
            context: context.to_string(),
            message: msg.to_string(),
        }
    }

    /// Scan Elixir (`.ex`/`.exs`) files for secret logging and error-leak patterns:
    /// - `SECRET-LOG-001` (blocking): raw sensitive var (`body`/`token`/`secret`/`password`/`pem`/`der`) inside `Logger.*` `inspect(...)`
    /// - `UNBOUNDED-INSPECT-001` (blocking): raw `inspect(e|reason)` / `Exception.message(e)` in `rescue`/`catch` `Logger.*` without `.__struct__` or `safe_reason_class`
    /// - `HTTP-ERR-LEAK-001` (blocking): `Exception.message` / `inspect` inside `send_json` error response
    pub fn scan_elixir_secrets(filepath: &str, content: &str) -> Vec<Observation> {
        if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
            return Vec::new();
        }

        static RE_LOGGER: OnceLock<Regex> = OnceLock::new();
        static RE_SENSITIVE_INSPECT: OnceLock<Regex> = OnceLock::new();
        static RE_UNBOUNDED_ERR_LOG: OnceLock<Regex> = OnceLock::new();
        static RE_SEND_JSON: OnceLock<Regex> = OnceLock::new();
        static RE_ERR_LEAK: OnceLock<Regex> = OnceLock::new();

        let re_logger = RE_LOGGER.get_or_init(|| {
            Regex::new(r"\bLogger\.(?:debug|info|warn|warning|error|notice|critical|alert|emergency)\b")
                .expect("static regex: logger")
        });
        let re_sensitive_inspect = RE_SENSITIVE_INSPECT.get_or_init(|| {
            Regex::new(
                r"\binspect\s*\(\s*(?:[a-z_][a-z0-9_]*_)?(?:body|token|secret|password|pem|der)\b\s*(?:,|\))",
            )
            .expect("static regex: sensitive inspect")
        });
        let re_unbounded_err_log = RE_UNBOUNDED_ERR_LOG.get_or_init(|| {
            Regex::new(r"(?:\binspect\s*\(\s*(?:_?(?:e|err|error|reason))\s*(?:,|\))|\bException\.message\s*\()")
                .expect("static regex: unbounded err log")
        });
        let re_send_json =
            RE_SEND_JSON.get_or_init(|| Regex::new(r"\bsend_json\s*\(").expect("static regex: send_json"));
        let re_err_leak = RE_ERR_LEAK.get_or_init(|| {
            Regex::new(r"(?:\bException\.message\s*\(|\binspect\s*\()").expect("static regex: err leak")
        });

        let orig_lines: Vec<&str> = content.lines().collect();
        let stripped = hollow::strip_elixir_comments_and_strings(content);
        let stripped_lines: Vec<&str> = stripped.lines().collect();
        let mut obs = Vec::new();

        let mut in_rescue_or_catch = false;
        let mut rescue_indent: usize = 0;

        for (idx, sline) in stripped_lines.iter().enumerate() {
            let t = sline.trim_start();
            let indent = sline.len().saturating_sub(t.len());

            if t == "rescue"
                || t.starts_with("rescue ")
                || t == "catch"
                || t.starts_with("catch ")
            {
                in_rescue_or_catch = true;
                rescue_indent = indent;
            } else if in_rescue_or_catch
                && (t == "after"
                    || t == "else"
                    || (t == "end" && indent <= rescue_indent)
                    || t.starts_with("def ")
                    || t.starts_with("defp "))
            {
                in_rescue_or_catch = false;
            }

            let window: String = {
                let mut parts: Vec<&str> = vec![*sline];
                if !sline.contains(')') || sline.matches('(').count() > sline.matches(')').count() {
                    for extra in stripped_lines[idx + 1..].iter().take(2) {
                        parts.push(*extra);
                        if extra.contains(')') {
                            break;
                        }
                    }
                }
                parts.join(" ")
            };
            let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");

            if re_logger.is_match(sline) {
                if re_sensitive_inspect.is_match(&window)
                    && !window.contains(".__struct__")
                    && !window.contains("safe_reason_class")
                {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "SECRET-LOG-001",
                        orig_ctx,
                        "Raw sensitive variable inspected inside Logger call",
                    ));
                }
                if in_rescue_or_catch
                    && re_unbounded_err_log.is_match(&window)
                    && !window.contains(".__struct__")
                    && !window.contains("safe_reason_class")
                {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "UNBOUNDED-INSPECT-001",
                        orig_ctx,
                        "Raw exception/reason logged via inspect() or Exception.message() inside rescue/catch",
                    ));
                }
            }

            if re_send_json.is_match(sline) {
                let json_win = stripped_lines[idx..].iter().take(4).copied().collect::<Vec<_>>().join(" ");
                let looks_like_error_response = json_win.contains(":error")
                    || json_win.contains("error:")
                    || json_win.contains(" 4")
                    || json_win.contains(" 5")
                    || json_win.contains(",4")
                    || json_win.contains(",5");
                if looks_like_error_response && re_err_leak.is_match(&json_win) {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "HTTP-ERR-LEAK-001",
                        orig_ctx,
                        "Exception.message() or inspect() leaked inside send_json error response",
                    ));
                }
            }
        }

        obs
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();
        for o in obs {
            if o.kind != "elixir_secret" {
                continue;
            }
            match o.construct.as_str() {
                "SECRET-LOG-001" => diags.push(AntiLlmDiagnostic {
                    code: "SECRET-LOG-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Logger call inspects a raw sensitive variable (body/token/secret/password/pem/der).".to_string(),
                    forbidden_implication: "SensitiveValueLogged => SecretMaterialExposed".to_string(),
                    blocking: true,
                    required_correction: "Log only redacted metadata (e.g. byte_size, digest prefix, or struct type) instead of inspect(sensitive_var).".to_string(),
                    required_next_proof: "Verify secret material does not appear in logs during a failing request test.".to_string(),
                }),
                "UNBOUNDED-INSPECT-001" => diags.push(AntiLlmDiagnostic {
                    code: "UNBOUNDED-INSPECT-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Logger call inside rescue/catch uses raw inspect(e|reason) or Exception.message(e) without .__struct__ or safe_reason_class.".to_string(),
                    forbidden_implication: "UnboundedErrorInspectLogged => PayloadOrSecretLeak".to_string(),
                    blocking: true,
                    required_correction: "Log e.__struct__ or safe_reason_class(reason) instead of raw inspect/Exception.message.".to_string(),
                    required_next_proof: "Trigger the rescue/catch branch with sensitive data in the exception and verify only the class is logged.".to_string(),
                }),
                "HTTP-ERR-LEAK-001" => diags.push(AntiLlmDiagnostic {
                    code: "HTTP-ERR-LEAK-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "send_json error response embeds Exception.message() or inspect() output.".to_string(),
                    forbidden_implication: "InternalExceptionSerializedInHttpResponse => InformationDisclosure".to_string(),
                    blocking: true,
                    required_correction: "Return a stable, typed error code/message instead of raw Exception.message or inspect output.".to_string(),
                    required_next_proof: "Verify HTTP error responses contain only bounded error codes.".to_string(),
                }),
                _ => {}
            }
        }
        diags
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn detects_secret_log_unbounded_inspect_and_http_err_leak() {
            let src = "\
def handle(conn, body, token) do
  Logger.info(\"req=#{inspect(body)}\")
  Logger.debug(\"tok=#{inspect(token)}\")
  try do
    do_work()
  rescue
    e ->
      Logger.error(\"boom=#{inspect(e)}\")
      Logger.error(\"safe=#{inspect(e.__struct__)}\")
      send_json(conn, 500, %{error: Exception.message(e)})
  end
end
";
            let obs = scan_elixir_secrets("lib/web.ex", src);
            let diags = evaluate(&obs);
            let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
            assert_eq!(
                codes,
                vec!["SECRET-LOG-001", "SECRET-LOG-001", "UNBOUNDED-INSPECT-001", "HTTP-ERR-LEAK-001"]
            );
            assert!(diags.iter().all(|d| d.blocking));
        }

        #[test]
        fn ignores_safe_logging_and_comments() {
            let src = "\
# Logger.info(\"#{inspect(token)}\")
def handle(conn, e) do
  Logger.info(\"bytes=#{byte_size(body)}\")
  try do
    work()
  rescue
    e ->
      Logger.error(\"class=#{inspect(e.__struct__)}\")
      Logger.error(\"cls=#{safe_reason_class(e)}\")
      send_json(conn, 500, %{error: :internal_error})
  end
end
";
            let obs = scan_elixir_secrets("lib/clean.ex", src);
            assert!(evaluate(&obs).is_empty());
        }
    }
}

pub mod otp {
    use std::sync::OnceLock;

    use regex::Regex;

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation, rules::hollow};

    fn make_obs(filepath: &str, line: usize, construct: &str, context: &str, msg: &str) -> Observation {
        Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line,
            column: 1,
            kind: "elixir_otp".to_string(),
            construct: construct.to_string(),
            context: context.to_string(),
            message: msg.to_string(),
        }
    }

    /// Scan Elixir (`.ex`/`.exs`) files for OTP supervision/monitoring smells:
    /// - `ANTI-LLM-OTP-004` (warning): unlinked `Agent.start(`
    /// - `ANTI-LLM-OTP-006` (blocking): discarded `_ = Process.monitor(` ref
    pub fn scan_elixir_otp(filepath: &str, content: &str) -> Vec<Observation> {
        if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
            return Vec::new();
        }

        static RE_AGENT_START: OnceLock<Regex> = OnceLock::new();
        static RE_DISCARDED_MONITOR: OnceLock<Regex> = OnceLock::new();

        let re_agent_start =
            RE_AGENT_START.get_or_init(|| Regex::new(r"\bAgent\.start\s*\(").expect("static regex: agent start"));
        let re_discarded_monitor = RE_DISCARDED_MONITOR.get_or_init(|| {
            Regex::new(r"\b_\s*=\s*Process\.monitor\s*\(").expect("static regex: discarded monitor")
        });

        let orig_lines: Vec<&str> = content.lines().collect();
        let stripped = hollow::strip_elixir_comments_and_strings(content);
        let mut obs = Vec::new();

        for (idx, sline) in stripped.lines().enumerate() {
            let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");
            if re_agent_start.is_match(sline) {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-OTP-004",
                    orig_ctx,
                    "Unlinked Agent.start/1-2 bypasses supervision tree",
                ));
            }
            if re_discarded_monitor.is_match(sline) {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-OTP-006",
                    orig_ctx,
                    "Discarded Process.monitor ref prevents demonitor/correlation",
                ));
            }
        }

        obs
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();
        for o in obs {
            if o.kind != "elixir_otp" {
                continue;
            }
            match o.construct.as_str() {
                "ANTI-LLM-OTP-004" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-OTP-004".to_string(),
                    category: "otp_supervision".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Unlinked Agent.start() used — orphaned process outside supervision.".to_string(),
                    forbidden_implication: "UnlinkedAgent => UnsupervisedLifecycle".to_string(),
                    blocking: false,
                    required_correction: "Use Agent.start_link/2 under a supervisor instead of Agent.start/2.".to_string(),
                    required_next_proof: "Verify Agent lifecycle is tied to its supervisor.".to_string(),
                }),
                "ANTI-LLM-OTP-006" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-OTP-006".to_string(),
                    category: "otp_supervision".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Process.monitor() reference discarded with `_ = Process.monitor(...)`.".to_string(),
                    forbidden_implication: "DiscardedMonitorRef => UncorrelatedDownOrLeak".to_string(),
                    blocking: true,
                    required_correction: "Bind and store the monitor reference so :DOWN messages can be matched and demonitored.".to_string(),
                    required_next_proof: "Verify :DOWN handling matches the stored ref and calls Process.demonitor/2.".to_string(),
                }),
                _ => {}
            }
        }
        diags
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn detects_otp_rules_and_ignores_start_link_and_bound_ref() {
            let src = "\
def demo(pid) do
  {:ok, _} = Agent.start(fn -> %{} end)
  {:ok, _} = Agent.start_link(fn -> %{} end)
  _ = Process.monitor(pid)
  ref = Process.monitor(pid)
  ref
end
";
            let obs = scan_elixir_otp("lib/otp.ex", src);
            let diags = evaluate(&obs);
            let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
            assert_eq!(
                codes,
                vec![("ANTI-LLM-OTP-004", false), ("ANTI-LLM-OTP-006", true)]
            );
        }
    }
}

pub mod wait {
    use std::sync::OnceLock;

    use regex::Regex;

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation, rules::hollow};

    fn make_obs(filepath: &str, line: usize, construct: &str, context: &str, msg: &str) -> Observation {
        Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line,
            column: 1,
            kind: "elixir_wait".to_string(),
            construct: construct.to_string(),
            context: context.to_string(),
            message: msg.to_string(),
        }
    }

    /// Scan Elixir (`.ex`/`.exs`) files for unbounded wait / timeout smells:
    /// - `ANTI-LLM-WAIT-001` (blocking): `GenServer.call`/`Task.await` with explicit `:infinity`
    /// - `ANTI-LLM-WAIT-002` (blocking): `:global.trans` with explicit `:infinity`
    /// - `ANTI-LLM-WAIT-003` (warning): `System.cmd` without nearby `Task.yield`/`Task.shutdown`
    /// - `ANTI-LLM-WAIT-005` (blocking): `:gen_tcp.accept/1` arity 1 without timeout
    pub fn scan_elixir_wait(filepath: &str, content: &str) -> Vec<Observation> {
        if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
            return Vec::new();
        }

        static RE_WAIT_005: OnceLock<Regex> = OnceLock::new();
        let re_wait_005 = RE_WAIT_005.get_or_init(|| {
            Regex::new(r":gen_tcp\.accept\s*\([^,)]+\)").expect("static regex: wait 005")
        });

        let orig_lines: Vec<&str> = content.lines().collect();
        let stripped = hollow::strip_elixir_comments_and_strings(content);
        let stripped_lines: Vec<&str> = stripped.lines().collect();
        let mut obs = Vec::new();

        for (idx, sline) in stripped_lines.iter().enumerate() {
            let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");
            if sline.contains("GenServer.call") || sline.contains("Task.await") {
                let call_win = if sline.matches('(').count() > sline.matches(')').count() {
                    stripped_lines[idx..].iter().take(3).copied().collect::<Vec<_>>().join(" ")
                } else {
                    (*sline).to_string()
                };
                if call_win.contains(":infinity") {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "ANTI-LLM-WAIT-001",
                        orig_ctx,
                        "GenServer.call/Task.await uses explicit :infinity timeout",
                    ));
                }
            }

            if sline.contains(":global.trans") {
                let trans_win = if sline.matches('(').count() > sline.matches(')').count() {
                    stripped_lines[idx..].iter().take(6).copied().collect::<Vec<_>>().join(" ")
                } else {
                    (*sline).to_string()
                };
                if trans_win.contains(":infinity") {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "ANTI-LLM-WAIT-002",
                        orig_ctx,
                        ":global.trans uses explicit :infinity timeout/retries",
                    ));
                }
            }

            if sline.contains("System.cmd(") || sline.contains("System.cmd (") {
                let start = idx.saturating_sub(10);
                let end = (idx + 12).min(stripped_lines.len());
                let nearby = stripped_lines[start..end].join(" ");
                if !nearby.contains("Task.yield") && !nearby.contains("Task.shutdown") {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "ANTI-LLM-WAIT-003",
                        orig_ctx,
                        "System.cmd without nearby Task.yield/Task.shutdown timeout wrapper",
                    ));
                }
            }

            if re_wait_005.is_match(sline) {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-WAIT-005",
                    orig_ctx,
                    ":gen_tcp.accept/1 blocks indefinitely without timeout",
                ));
            }
        }

        obs
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();
        for o in obs {
            if o.kind != "elixir_wait" {
                continue;
            }
            match o.construct.as_str() {
                "ANTI-LLM-WAIT-001" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-WAIT-001".to_string(),
                    category: "unbounded_wait".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "GenServer.call or Task.await called with explicit :infinity timeout.".to_string(),
                    forbidden_implication: "UnboundedWait => DeadlockOrHungProcess".to_string(),
                    blocking: true,
                    required_correction: "Pass an explicit bounded millisecond timeout and handle timeout exits.".to_string(),
                    required_next_proof: "Test that a stalled callee triggers a bounded timeout.".to_string(),
                }),
                "ANTI-LLM-WAIT-002" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-WAIT-002".to_string(),
                    category: "unbounded_wait".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: ":global.trans called with explicit :infinity.".to_string(),
                    forbidden_implication: "UnboundedGlobalLock => ClusterWideDeadlock".to_string(),
                    blocking: true,
                    required_correction: "Specify a bounded retry count instead of :infinity.".to_string(),
                    required_next_proof: "Test lock contention resolves with a bounded failure.".to_string(),
                }),
                "ANTI-LLM-WAIT-003" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-WAIT-003".to_string(),
                    category: "unbounded_wait".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "System.cmd invoked without a nearby Task.yield/Task.shutdown timeout wrapper.".to_string(),
                    forbidden_implication: "UnboundedSubprocess => HungCaller".to_string(),
                    blocking: false,
                    required_correction: "Wrap System.cmd in Task.async + Task.yield/Task.shutdown with a bounded timeout.".to_string(),
                    required_next_proof: "Verify a slow subprocess is terminated after the deadline.".to_string(),
                }),
                "ANTI-LLM-WAIT-005" => diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-WAIT-005".to_string(),
                    category: "unbounded_wait".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: ":gen_tcp.accept/1 called without an explicit timeout argument.".to_string(),
                    forbidden_implication: "UnboundedSocketAccept => StuckAcceptor".to_string(),
                    blocking: true,
                    required_correction: "Use :gen_tcp.accept(listen_socket, timeout_ms) and handle {:error, :timeout}.".to_string(),
                    required_next_proof: "Test acceptor handles {:error, :timeout} and remains responsive.".to_string(),
                }),
                _ => {}
            }
        }
        diags
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn detects_wait_rules_and_respects_bounded_forms() {
            let src = "\
def demo(pid, task, ls) do
  GenServer.call(pid, :ping, :infinity)
  Task.await(task, :infinity)
  :global.trans({__MODULE__, :lock}, fn -> :ok end, [node()], :infinity)
  :gen_tcp.accept(ls)
  # bounded ok:
  GenServer.call(pid, :ping, 5_000)
  :gen_tcp.accept(ls, 5_000)
end

def bad_cmd do
  System.cmd(\"echo\", [\"hi\"])
end
";
            let obs = scan_elixir_wait("lib/wait_demo.ex", src);
            let diags = evaluate(&obs);
            let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
            assert_eq!(
                codes,
                vec![
                    ("ANTI-LLM-WAIT-001", true),
                    ("ANTI-LLM-WAIT-001", true),
                    ("ANTI-LLM-WAIT-002", true),
                    ("ANTI-LLM-WAIT-005", true),
                    ("ANTI-LLM-WAIT-003", false),
                ]
            );

            let wrapped = "\
def good_cmd do
  t = Task.async(fn -> System.cmd(\"sleep\", [\"1\"]) end)
  Task.yield(t, 500) || Task.shutdown(t)
end
";
            assert!(evaluate(&scan_elixir_wait("lib/wait_ok.ex", wrapped)).is_empty());
        }
    }
}

pub mod mutation {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    fn is_test_path(path: &str) -> bool {
        // Negative-control fixtures must trigger diagnostics — do not exclude them.
        if path.contains("negative_controls/") || path.contains("negative_controls\\") {
            return false;
        }
        path.contains("tests/")
            || path.ends_with("_test.rs")
            || path.contains("/test/")
            || path.contains("fixtures/")
            || path.contains("benches/")
            || path.contains("examples/")
            || path.contains("build.rs")
            || path.contains("crates/chicago-tdd-lsp/")
            || path.contains("spec-harness/")
            || path.contains("src/observability/ocel/collector.rs")
            || path.contains("src/observability/weaver/types.rs")
            || path.contains("src/testing/effects.rs")
    }

    pub fn evaluate(
        obs: &[Observation],
        config: &crate::config::AntiLlmConfig,
    ) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            // Direct file write in LSP authority path
            if (o.construct == "std::fs::write"
                || o.construct == "tokio::fs::write"
                || o.construct == "File::create"
                || o.construct == "OpenOptions"
                || o.construct == "write_all")
                && !is_test_path(&o.file_path)
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-MUT-001".to_string(),
                    category: "mutation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Direct file write or file creation found in LSP authority path. The server is read-only by default.".to_string(),
                    forbidden_implication: "LSP observation => mutation authority".to_string(),
                    blocking: true,
                    required_correction: "Remove direct file write call. Route mutation requests via CodeAction to PackPlan intent instead.".to_string(),
                    required_next_proof: "Verify with read-only permission checks.".to_string(),
                });
            }

            // WorkspaceEdit used as receipt binding
            if (o.construct == "WorkspaceEdit"
                || o.message.contains("WorkspaceEdit used as receipt binding"))
                && !is_test_path(&o.file_path)
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-MUT-002".to_string(),
                    category: "mutation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "WorkspaceEdit used directly as receipt binding or mutation proof.".to_string(),
                    forbidden_implication: "WorkspaceEdit => admitted receipt mutation".to_string(),
                    blocking: true,
                    required_correction: "WorkspaceEdit must represent a read-only template intent, not the final mutation receipt.".to_string(),
                    required_next_proof: "Enforce MutationGate and sign receipts independently.".to_string(),
                });
            }
        }

        diags
    }
}

pub mod refgraph {
    // Rule for cross-product #4 — transitive failset over the reference graph.
    //
    // Emits `ANTI-LLM-REFGRAPH-001` for each site that the bounded reference
    // closure (`parsers::refgraph`) proved to transitively depend on an
    // unwitnessed symbol. The diagnostic is a CANDIDATE-level signal: it is raised
    // only on explicit reverse-reachability within the stated depth bound, so a
    // site with no chain to a seed is never flagged.

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.kind != "failset_member" {
                continue;
            }
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-REFGRAPH-001".to_string(),
                category: "refgraph".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "DependentSite => Witnessed".to_string(),
                blocking: true,
                required_correction: "This symbol is reverse-reachable, within the bounded reference closure, from a symbol declared unwitnessed (`// @unwitnessed:`). A dependent of an unwitnessed symbol inherits its UNKNOWN status; it must not be treated as ADMITTED. Either discharge the seed symbol's witness or sever the reference dependency.".to_string(),
                required_next_proof: "Seed symbol carries an admitted witness (receipt with path/digest/boundary/negative-control), OR the reference edge to the seed is removed and re-scan shows the site absent from the failset.".to_string(),
            });
        }

        diags
    }
}

pub mod routes {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            // Route log treated as route execution
            if o.construct == "Routing to PackPlan"
                || o.context.contains("Routing to PackPlan -> Staging")
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ROUTE-001".to_string(),
                    category: "route".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Route log treated as route execution. A print or log of the route does not prove execution.".to_string(),
                    forbidden_implication: "Log(RouteIntent) => RouteExecution".to_string(),
                    blocking: true,
                    required_correction: "Collect concrete evidence at each step of the route (CodeAction, clap admission, PackPlan, Staging, MutationGate, Receipt).".to_string(),
                    required_next_proof: "Require active receipt matching the checkpoint.".to_string(),
                });
            }

            // Static scan substituted for route proof
            if (o.message.contains("static scan") && o.message.contains("route proof"))
                || o.construct == "static scan as route proof"
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ROUTE-008".to_string(),
                    category: "route".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Static scan substituted for route proof. Lack of bad strings does not prove mutation was safely routed.".to_string(),
                    forbidden_implication: "¬KnownBadPath => AllMutation lawfully routed".to_string(),
                    blocking: true,
                    required_correction: "Use dynamic mutation gate check instead of static text scan checks.".to_string(),
                    required_next_proof: "Prove MutationGate denial handles unadmitted paths.".to_string(),
                });
            }
        }

        diags
    }
}

pub mod surface {
    use crate::{config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.construct.contains("tower-lsp") || o.construct.contains("tower_lsp") {
                // Downgrade to non-blocking for doc paths (historical references, archived tickets).
                let blocking = !config.surface_is_non_blocking(&o.file_path);
                let message = if blocking {
                    "Plain tower-lsp found in codebase. All tower LSP hosts must migrate to lsp-max."
                        .to_string()
                } else {
                    format!(
                        "Historical tower-lsp reference in documentation ({}). \
                    Non-blocking — update prose when convenient.",
                        o.file_path
                    )
                };
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-001".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message,
                    forbidden_implication: "Pass(plain LSP) => Pass(LSP 3.18)".to_string(),
                    blocking,
                    required_correction: "Replace plain 'tower-lsp' dependency and use 'lsp-max'. \
                    For doc-only references, add the path prefix to anti-llm.toml \
                    [surface] non_blocking_path_prefixes."
                        .to_string(),
                    required_next_proof: "Run cargo check / cargo test to verify lsp-max integration."
                        .to_string(),
                });
            }

            if o.construct == "PackObserver" || o.message.contains("observer dependency") {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-003".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Pack observer dependency treated as runtime authority.".to_string(),
                    forbidden_implication: "Pack observes surface => runtime uses surface".to_string(),
                    blocking: true,
                    required_correction:
                        "Do not use PackObserver/static analyzer results as runtime authority."
                            .to_string(),
                    required_next_proof: "Verify with active capability checks.".to_string(),
                });
            }

            if o.construct == "initialize without 3.18 caps" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-005".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message:
                        "LSP 3.18 claimed but initialize capability transcript lacks 3.18 support."
                            .to_string(),
                    forbidden_implication: "Basic LSP transcript => LSP 3.18".to_string(),
                    blocking: true,
                    required_correction: "Negotiate and log 3.18 inlineCompletion/foldingRange \
                    capability in initialize transcript."
                        .to_string(),
                    required_next_proof: "Provide a client-to-server initialize handshake transcript."
                        .to_string(),
                });
            }
        }

        diags
    }
}

pub mod trace {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    fn is_test_path(path: &str) -> bool {
        path.contains("tests/")
            || path.ends_with("_test.rs")
            || path.contains("/test/")
            || path.contains("fixtures/")
            || path.contains("benches/")
            || path.contains("examples/")
            || path.contains("build.rs")
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            match o.construct.as_str() {
                // TRACE-001: inference_trace.push with constant string literal
                "trace_constant_push" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-001".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "inference_trace.push() with constant string literal in '{}' — fabricated trace evidence.",
                            o.context
                        ),
                        forbidden_implication: "TraceEntry => ComputedEvidence".to_string(),
                        blocking: true,
                        required_correction: "Replace constant string trace entries with dynamically constructed messages that include computed values (e.g., rule IDs, confidence scores, matched predicates). Static strings prove nothing.".to_string(),
                        required_next_proof: "Trace entries include computed values; step count equals algorithm-derived structural count (e.g., rule firings, decomposition depth).".to_string(),
                    });
                }

                // TRACE-002: hardcoded trace length assertion
                "trace_len_magic_assert" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-002".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "assert!(trace.len() == N) with literal integer in '{}' — hardcoded trace count.",
                            o.context
                        ),
                        forbidden_implication: "LenAssertion => DynamicTrace".to_string(),
                        blocking: true,
                        required_correction: "Derive expected step count from algorithm structure (e.g., rule count, composition table size) rather than embedding a magic literal. The count must vary with algorithm parameters.".to_string(),
                        required_next_proof: "Expected step count is computed from the input; hidden oracle with different parameters produces different step count.".to_string(),
                    });
                }

                // TRACE-003: format!() with no {} placeholders in trace push
                "trace_static_format" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-003".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "format!() with no {{}} interpolation in trace push in '{}' — static trace masquerading as computed.",
                            o.context
                        ),
                        forbidden_implication: "FormatCall => DynamicContent".to_string(),
                        blocking: true,
                        required_correction: "format!() calls in trace entries must inject computed values via {} placeholders. A format! with no interpolation is a string literal with extra ceremony.".to_string(),
                        required_next_proof: "All trace format strings contain at least one {} with a computed value (rule id, score, predicate, etc.).".to_string(),
                    });
                }

                // TRACE-004: uniform trace push across match arms
                "trace_uniform_arms" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-004".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "Identical trace entries across multiple match arms in '{}' — trace does not discriminate between cases.",
                            o.context
                        ),
                        forbidden_implication: "UniformTrace => CaseDiscrimination".to_string(),
                        blocking: true,
                        required_correction: "Each match arm must produce a trace entry that reflects the specific case matched (rule applied, conclusion drawn, etc.). Identical entries across arms mean the trace carries no algorithmic information.".to_string(),
                        required_next_proof: "Trace entries vary across match arms; inspector can reconstruct the execution path from the trace alone.".to_string(),
                    });
                }

                // TRACE-005: constant string push to inference trace field aliases
                "trace_alias_constant_push" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-005".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "Trace alias field push with constant string in '{}' — fabricated trace evidence via alias (reasoning_log, steps, chain, derivation, audit_trail, explanation_steps).",
                            o.context
                        ),
                        forbidden_implication: "AliasTraceEntry => ComputedEvidence".to_string(),
                        blocking: true,
                        required_correction: "Replace constant string trace entries with dynamically constructed messages including computed values (rule IDs, confidence scores, matched predicates). Field name aliases do not exempt from the no-static-trace law.".to_string(),
                        required_next_proof: "Trace alias entries include computed values; entries vary with algorithm inputs.".to_string(),
                    });
                }

                _ => {}
            }
        }

        diags
    }
}

pub mod typescript {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.kind == "ts_smell" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-009".to_string(),
                    category: "typescript-smell".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("TypeScript code smell or stub detected: {}.", o.message),
                    forbidden_implication: "TypeScriptStub => AdmissibleCode".to_string(),
                    blocking: true,
                    required_correction:
                        "Remove ts-ignore, eslint-disable, unsafe casting (as any), or TODO stubs."
                            .to_string(),
                    required_next_proof: "Ensure typescript compiles strictly and uses explicit types."
                        .to_string(),
                });
            }

            if o.kind == "ts_claim" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CLAIM-005".to_string(),
                    category: "typescript-claim".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("Forbidden victory/done claim: {}.", o.message),
                    forbidden_implication: "StatusWord(CLAIMED) => Admitted".to_string(),
                    blocking: true,
                    required_correction: "Remove forbidden done/complete/victory words and replace with bounded status vocabulary.".to_string(),
                    required_next_proof: "Admissibility audit checks TS surfaces.".to_string(),
                });
            }

            if o.kind == "ts_leak" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CLAIM-006".to_string(),
                    category: "typescript-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("Vocabulary or naming fence violation in TypeScript: {}.", o.message),
                    forbidden_implication: "InternalTermLeak => PublicSurface".to_string(),
                    blocking: true,
                    required_correction: "Sanitize internal vocabulary terms (GALL, checkpoint, failset, etc.) or unauthorized naming (Nitro LSP) from TypeScript files.".to_string(),
                    required_next_proof: "Verify all file paths and contents comply with the public-facing language boundary.".to_string(),
                });
            }
        }

        diags
    }
}

pub mod rust_smells {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn const_contains_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^assert!\(\s*[A-Z][A-Z0-9_]*\.contains\(\s*&?["'][^"']*["']\s*\)\s*\)\s*;?$"#)
            .unwrap()
    })
}

fn is_stateright_model_file(filepath: &str, content: &str) -> bool {
    let lower = filepath.to_ascii_lowercase();
    if lower.contains("stateright") {
        return true;
    }
    content.contains("pub const PROPERTIES:")
        && (content.contains("differential court")
            || content.contains("tla-rs")
            || content.contains("stateright::"))
}

fn has_state_space_check(content: &str) -> bool {
    const MARKERS: &[&str] = &[
        "impl Model for",
        "fn actions(",
        "fn next_state(",
        "fn properties(",
        ".checker()",
        "spawn_dfs",
        "spawn_bfs",
        "assert_properties",
        "assert_discovery",
        "Property::always",
        "Property::eventually",
    ];
    MARKERS.iter().any(|m| content.contains(m))
}

fn read_exact_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\.read_exact\s*\(").unwrap())
}

fn err_to_ok_none_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:Err\s*\([^)]*\)\s*(?:if\s+[^=]+)?=>|is_err\s*\(\s*\)\s*\{)\s*(?:return\s+)?Ok\s*\(\s*None\s*\)")
            .unwrap()
    })
}

fn json_get_as_str_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\.get\s*\([^)]*\)\s*\.and_then\s*\(\s*(?:\|\s*\w+\s*\|\s*\w+\.as_str\s*\(\s*\)|(?:serde_json::)?Value::as_str)\s*\)",
        )
        .unwrap()
    })
}

fn opt_str_fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bfn\s+opt_str\b").unwrap())
}

fn and_then_as_str_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\.and_then\s*\(\s*(?:\|\s*\w+\s*\|\s*\w+\.as_str\s*\(\s*\)|(?:serde_json::)?Value::as_str)\s*\)")
            .unwrap()
    })
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
}

/// Scan Rust files for `read_exact` errors silently converted to `Ok(None)`
/// (`ANTI-LLM-STRANGE-019`). Truncated 1..N byte EOF prefixes must return an error
/// rather than masquerading as clean EOF.
fn scan_read_exact_err_to_none(filepath: &str, lines: &[&str]) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if is_comment_line(trimmed) || !read_exact_re().is_match(trimmed) {
            continue;
        }
        // Single-line match or short enclosing window (up to 10 lines, stopping at next `fn `).
        let mut window_end = (idx + 10).min(lines.len());
        for (offset, next_line) in lines[idx + 1..window_end].iter().enumerate() {
            let nt = next_line.trim();
            if nt.starts_with("fn ") || nt.starts_with("pub fn ") || nt.starts_with("pub(crate) fn ")
            {
                window_end = idx + 1 + offset;
                break;
            }
        }
        let window_text: String = lines[idx..window_end]
            .iter()
            .filter(|l| !is_comment_line(l.trim()))
            .copied()
            .collect::<Vec<_>>()
            .join(" ");

        if err_to_ok_none_re().is_match(&window_text)
            || (trimmed.contains("if ")
                && trimmed.contains(".is_err()")
                && lines[idx..(idx + 3).min(window_end)]
                    .iter()
                    .any(|l| !is_comment_line(l.trim()) && l.contains("Ok(None)")))
        {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "rust_strange".to_string(),
                construct: "read_exact_err_to_none".to_string(),
                context: trimmed.to_string(),
                message: format!(
                    "read_exact() error silently converted to Ok(None) at line {} — truncated EOF prefixes masquerade as clean EOF",
                    idx + 1
                ),
            });
        }
    }
    obs
}

/// Scan Rust files for silent type-confusion fallbacks in JSON string helpers
/// (`ANTI-LLM-STRANGE-020`), such as `.get(key).and_then(Value::as_str)` or
/// `fn opt_str` returning `None` when a key is present with a non-string, non-null value.
fn scan_json_opt_str_silent_fallback(filepath: &str, lines: &[&str]) -> Vec<Observation> {
    let mut obs = Vec::new();
    let has_strict_type_check = |window: &str| {
        window.contains("is_null()")
            || window.contains("Value::Null")
            || window.contains("Value::String")
            || window.contains("ok_or")
    };

    // Track whether we are inside an `fn opt_str(...)` body (simple brace depth).
    let mut in_opt_str = false;
    let mut opt_str_depth: usize = 0;
    let mut opt_str_entered = false;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if is_comment_line(trimmed) {
            continue;
        }

        if opt_str_fn_re().is_match(trimmed) {
            in_opt_str = true;
            opt_str_depth = 0;
            opt_str_entered = false;
        }

        let start = idx.saturating_sub(2);
        let end = (idx + 4).min(lines.len());
        let window: String = lines[start..end]
            .iter()
            .filter(|l| !is_comment_line(l.trim()))
            .copied()
            .collect::<Vec<_>>()
            .join(" ");

        let direct_get_as_str = json_get_as_str_re().is_match(trimmed);
        let helper_as_str = in_opt_str
            && (and_then_as_str_re().is_match(trimmed)
                || trimmed.contains(".as_str()"));

        if (direct_get_as_str || helper_as_str) && !has_strict_type_check(&window) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "rust_strange".to_string(),
                construct: "json_opt_str_silent_fallback".to_string(),
                context: trimmed.to_string(),
                message: format!(
                    "Silent JSON type-confusion fallback at line {} — non-string, non-null values silently collapse to None instead of returning an error",
                    idx + 1
                ),
            });
        }

        if in_opt_str {
            let opens = line.chars().filter(|&c| c == '{').count();
            let closes = line.chars().filter(|&c| c == '}').count();
            if opens > 0 {
                opt_str_entered = true;
            }
            opt_str_depth = (opt_str_depth + opens).saturating_sub(closes);
            if opt_str_entered && opt_str_depth == 0 {
                in_opt_str = false;
            }
        }
    }
    obs
}

/// Scan Stateright / protocol-model Rust files and `.rs.eex` templates for
/// vocabulary-only `#[test]` functions that only assert constant-slice
/// `.contains(&"...")` membership with no state-space exploration (`ANTI-LLM-STRANGE-022`),
/// plus general Rust reliability smells (`ANTI-LLM-STRANGE-019`, `ANTI-LLM-STRANGE-020`).
pub fn scan_for_rust_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    if !filepath.ends_with(".rs") && !filepath.ends_with(".rs.eex") {
        return obs;
    }

    let lines: Vec<&str> = content.lines().collect();
    obs.extend(scan_read_exact_err_to_none(filepath, &lines));
    obs.extend(scan_json_opt_str_silent_fallback(filepath, &lines));

    if !is_stateright_model_file(filepath, content) || has_state_space_check(content) {
        return obs;
    }
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[test]" {
            let test_line = i + 1;
            let mut j = i + 1;
            while j < lines.len() && !lines[j].contains("fn ") {
                j += 1;
            }
            if j >= lines.len() {
                break;
            }
            let fn_line = lines[j];
            let mut brace_depth: usize = 0;
            let mut entered = false;
            let mut assert_count: usize = 0;
            let mut vocab_assert_count: usize = 0;

            while j < lines.len() {
                let l = lines[j];
                let t = l.trim();
                if !t.starts_with("//") {
                    if entered && t.contains("assert") {
                        assert_count += 1;
                        if const_contains_assert_re().is_match(t) {
                            vocab_assert_count += 1;
                        }
                    }
                    let opens = l.chars().filter(|&c| c == '{').count();
                    let closes = l.chars().filter(|&c| c == '}').count();
                    if opens > 0 {
                        entered = true;
                    }
                    brace_depth = (brace_depth + opens).saturating_sub(closes);
                    if entered && brace_depth == 0 {
                        break;
                    }
                }
                j += 1;
            }

            if assert_count > 0 && assert_count == vocab_assert_count {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: test_line,
                    column: 1,
                    kind: "rust_strange".to_string(),
                    construct: "stateright_vocab_only_test".to_string(),
                    context: fn_line.to_string(),
                    message: format!(
                        "Stateright/protocol-model `#[test]` at line {} only checks constant slice vocabulary ({} `.contains()` assertions) with no state-space exploration or property checker",
                        test_line, vocab_assert_count
                    ),
                });
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Debug diagnostic names found
        if o.construct == "CLAP-DEBUG" || o.construct == "CLAP-DEBUG-PATH" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-001".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Debug diagnostic name found in admissible path.".to_string(),
                forbidden_implication: "Debug scaffold => law diagnostic".to_string(),
                blocking: true,
                required_correction:
                    "Remove temporary/debug diagnostics from production code paths.".to_string(),
                required_next_proof: "Verify all diagnostics are production-ready.".to_string(),
            });
        }

        // Diagnostic leaks raw content
        if o.construct == "Content was:" || o.message.contains("leaks raw content") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-002".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "Diagnostic leaks raw file content, which could leak secrets or private data."
                        .to_string(),
                forbidden_implication: "Raw content dump => useful diagnostic".to_string(),
                blocking: true,
                required_correction:
                    "Obfuscate or summarize content in diagnostics instead of printing raw content."
                        .to_string(),
                required_next_proof: "Check diagnostic message serialization.".to_string(),
            });
        }

        // Diagnostic leaks raw path
        if o.construct == "Path was:" || o.message.contains("leaks raw path") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-003".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Diagnostic leaks raw path, violating environment isolation rules."
                    .to_string(),
                forbidden_implication: "Raw path dump => law diagnostic".to_string(),
                blocking: true,
                required_correction: "Output relative or sanitized paths in diagnostic details."
                    .to_string(),
                required_next_proof: "Check path scrubbing function in diagnostic emitter."
                    .to_string(),
            });
        }

        // Substring check used as law
        if o.construct.starts_with("content.contains")
            || o.construct.starts_with("path.ends_with")
            || o.construct.starts_with("path_str.contains")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-007".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Substring check used as law (e.g. searching 'customization-map.json' or 'TODO').".to_string(),
                forbidden_implication: "SubstringMatch => Authority".to_string(),
                blocking: true,
                required_correction: "Use structural AST or file metadata parsing instead of simple string searches for policy checks.".to_string(),
                required_next_proof: "Verify utilizing tree-sitter or JSON-TOML deserializers.".to_string(),
            });
        }

        // STRANGE-008: println! left in production code
        if o.construct == "println_in_production" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-008".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "println! found in non-test production code — debug output left in"
                    .to_string(),
                forbidden_implication: "DebugPrint => ProductionCode".to_string(),
                blocking: true,
                required_correction:
                    "Remove println! or replace with tracing::debug!/info! for structured logging."
                        .to_string(),
                required_next_proof: "Verify no unintended debug output in production paths."
                    .to_string(),
            });
        }

        // STRANGE-021: #[cfg(test)] in a non-test file — law evasion by hiding code in test cfg
        if o.construct == "cfg_test_in_production" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-021".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "#[cfg(test)] in a non-test file — production logic must not be gated by test cfg"
                        .to_string(),
                forbidden_implication: "CfgTest => ProductionLogicEvasion".to_string(),
                blocking: true,
                required_correction:
                    "Move test-only code to a dedicated test file or tests/ directory."
                        .to_string(),
                required_next_proof:
                    "Verify that all #[cfg(test)] blocks are in test files only."
                        .to_string(),
            });
        }
        // STRANGE-022: Stateright / protocol-model #[test] checks only constant vocabulary
        if o.construct == "stateright_vocab_only_test" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-022".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "VocabularyContainsTest => ModelCheckedProtocol"
                    .to_string(),
                blocking: true,
                required_correction:
                    "Implement `stateright::Model` and run a state-space checker (`checker().spawn_bfs().join().assert_properties()`) instead of only asserting constant string membership."
                        .to_string(),
                required_next_proof:
                    "Run the generated Stateright model checker against a mutated transition and show the property violation is caught."
                        .to_string(),
            });
        }

        // STRANGE-019: read_exact() error silently converted to Ok(None)
        if o.construct == "read_exact_err_to_none" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-019".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "ReadExactError => CleanEof".to_string(),
                blocking: true,
                required_correction:
                    "Read the first byte with `read(&mut buf[..1])` to detect clean 0-byte EOF (`Ok(0)`), then call `read_exact` on the remainder and propagate errors instead of returning `Ok(None)`."
                        .to_string(),
                required_next_proof:
                    "Feed a truncated 1–3 byte prefix and verify the reader returns `Err(...)` instead of `Ok(None)`."
                        .to_string(),
            });
        }

        // STRANGE-020: silent JSON type-confusion fallback in opt_str / as_str helpers
        if o.construct == "json_opt_str_silent_fallback" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-020".to_string(),
                category: "strange-code".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NonStringJsonValue => MissingField".to_string(),
                blocking: true,
                required_correction:
                    "Match `val.get(key)` explicitly: return `Ok(None)` only for `None | Some(Value::Null)`, `Ok(Some(s))` for `Some(Value::String(s))`, and `Err(...)` for any other JSON type."
                        .to_string(),
                required_next_proof:
                    "Pass a JSON object with a non-string, non-null value (e.g. `{\"base\": true}`) and verify an error is returned."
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
    fn detects_stateright_vocab_only_test_witness() {
        // Red witness from ash_pplan priv/ggen/ash-pplan-durable-tla-pack/templates/stateright_model.rs.eex:84-94
        let src = r#"
pub const STATUSES: &[&str] = &["pending", "completed"];
pub const TERMINAL: &[&str] = &["completed"];
pub const PROPERTIES: &[&str] = &["NoLostWakeup"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_vocabulary_matches_ontology() {
        assert!(STATUSES.contains(&"pending"));
        assert!(TERMINAL.contains(&"completed"));
        assert!(PROPERTIES.contains(&"NoLostWakeup"));
    }
}
"#;
        let obs = scan_for_rust_smells(
            "priv/ggen/ash-pplan-durable-tla-pack/templates/stateright_model.rs.eex",
            src,
        );
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "stateright_vocab_only_test");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-STRANGE-022");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_real_stateright_model_or_regular_rs() {
        let real_model = r#"
pub const PROPERTIES: &[&str] = &["NoLostWakeup"];

impl Model for DurableModel {
    type State = Vec<u8>;
    type Action = u8;
    fn init_states(&self) -> Vec<Self::State> { vec![vec![]] }
    fn actions(&self, _state: &Self::State, _actions: &mut Vec<Self::Action>) {}
    fn next_state(&self, state: &Self::State, _action: Self::Action) -> Option<Self::State> { Some(state.clone()) }
}

#[test]
fn checks_properties() {
    DurableModel.checker().spawn_bfs().join().assert_properties();
}
"#;
        assert!(scan_for_rust_smells("src/stateright_model.rs", real_model).is_empty());

        let regular_rs = r#"
pub const ALLOWED_MODES: &[&str] = &["read", "write"];

#[test]
fn modes_include_read() {
    assert!(ALLOWED_MODES.contains(&"read"));
}
"#;
        assert!(scan_for_rust_smells("src/config.rs", regular_rs).is_empty());
    }

    #[test]
    fn detects_read_exact_err_to_none_single_and_multiline() {
        let multiline = r#"
fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Option<[u8; 4]>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => Ok(Some(len_buf)),
        Err(_) => return Ok(None),
    }
}
"#;
        let obs = scan_for_rust_smells("src/bin/graphlaw_run_eh.rs", multiline);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "read_exact_err_to_none");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-STRANGE-019");
        assert!(diags[0].blocking);

        let is_err_if = r#"
fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Option<[u8; 4]>> {
    let mut len_buf = [0u8; 4];
    if r.read_exact(&mut len_buf).is_err() {
        return Ok(None);
    }
    Ok(Some(len_buf))
}
"#;
        let obs2 = scan_for_rust_smells("src/bin/graphlaw_run_eh.rs", is_err_if);
        assert_eq!(obs2.len(), 1);
        assert_eq!(obs2[0].construct, "read_exact_err_to_none");
    }

    #[test]
    fn no_false_positive_on_proper_eof_or_propagated_read_exact() {
        let good = r#"
fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Option<[u8; 4]>> {
    let mut first = [0u8; 1];
    match r.read(&mut first)? {
        0 => return Ok(None),
        _ => {}
    }
    let mut rest = [0u8; 3];
    r.read_exact(&mut rest)?;
    Ok(Some([first[0], rest[0], rest[1], rest[2]]))
}

// match r.read_exact(&mut buf) { Err(_) => Ok(None), Ok(()) => Ok(Some(buf)) }
"#;
        assert!(scan_for_rust_smells("src/bin/graphlaw_run_eh.rs", good).is_empty());
    }

    #[test]
    fn detects_json_opt_str_silent_fallback() {
        let helper = r#"
fn opt_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}
"#;
        let obs = scan_for_rust_smells("src/parse.rs", helper);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "json_opt_str_silent_fallback");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-STRANGE-020");
        assert!(diags[0].blocking);

        let inline = r#"
fn parse(v: &serde_json::Value) {
    let base = v.get("base").and_then(Value::as_str);
}
"#;
        let obs2 = scan_for_rust_smells("src/parse.rs", inline);
        assert_eq!(obs2.len(), 1);
        assert_eq!(obs2[0].construct, "json_opt_str_silent_fallback");
    }

    #[test]
    fn no_false_positive_on_strict_json_opt_str() {
        let strict = r#"
fn opt_str<'a>(v: &'a serde_json::Value, key: &str) -> Result<Option<&'a str>, String> {
    match v.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(other) => Err(format!("expected string for {key}, got {other}")),
    }
}
"#;
        assert!(scan_for_rust_smells("src/parse.rs", strict).is_empty());

        let non_json = r#"
fn path_name(p: Option<&std::path::Path>) -> Option<&str> {
    p.and_then(|x| x.to_str())
}
"#;
        assert!(scan_for_rust_smells("src/parse.rs", non_json).is_empty());
    }
}
}

// Consolidated rule modules: `declare_laws`, `lsif06`, `lsp318`, `ocel_rules`, `receipts`.

pub mod declare_laws {
// Declare constraint engine for AGENTS.md laws.
//
// Van der Aalst's Declare formalism maps AGENTS.md natural-language laws to
// LTL-based templates. Each template class defines a constraint over activity
// traces extracted from file observations:
//
// | AGENTS.md Law                              | Declare Template                          |
// |--------------------------------------------|-------------------------------------------|
// | Never reference plain tower-lsp            | `Absence(tower_lsp_reference)`            |
// | No victory language                        | `Absence(victory_language)`               |
// | A receipt must precede admission           | `Precedence(receipt_created, claim_admitted)` |
// | Test stdout is not a receipt               | `NotCoexistence(test_stdout_claim, receipt_artifact)` |
// | Unknown must never collapse to Admitted    | `NotSuccession(unknown_axis, admitted_axis)` |
// | Every wired handler needs a transcript     | `Response(handler_wired, transcript_created)` |
// | Every diagnostic needs an OCEL event       | `Response(diagnostic_emitted, ocel_event_created)` |

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

/// Declare constraint template variants.
#[derive(Debug, Clone, PartialEq)]
pub enum DeclareTemplate {
    /// This activity must NEVER occur in the log.
    Absence { activity: &'static str },
    /// If `trigger` occurs, `required_after` must occur somewhere after it.
    Response { trigger: &'static str, required_after: &'static str },
    /// `activity` must not occur unless `required_before` occurred before it.
    Precedence { required_before: &'static str, activity: &'static str },
    /// `a` and `b` must NOT both occur in the same trace.
    NotCoexistence { a: &'static str, b: &'static str },
    /// If `a` occurs, `b` must NOT occur after it.
    NotSuccession { a: &'static str, b: &'static str },
}

/// A single AGENTS.md law expressed as a Declare constraint.
#[derive(Debug, Clone)]
pub struct DeclareConstraint {
    pub template: DeclareTemplate,
    pub law_id: &'static str,
    pub diagnostic_code: &'static str,
    pub message: &'static str,
    pub required_correction: &'static str,
    pub required_next_proof: &'static str,
    pub blocking: bool,
}

/// The full AGENTS.md law set expressed as Declare constraints.
pub fn agents_md_laws() -> Vec<DeclareConstraint> {
    vec![
        DeclareConstraint {
            template: DeclareTemplate::Absence {
                activity: "tower_lsp_reference",
            },
            law_id: "AGENTS-LAW-001",
            diagnostic_code: "ANTI-LLM-DECLARE-001",
            message: "Absence(tower_lsp_reference) violated: plain tower-lsp detected in trace",
            required_correction: "Replace all tower-lsp/tower_lsp references with lsp-max",
            required_next_proof: "Run scripts/check-law-compliance.sh and attach receipt",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Absence {
                activity: "victory_language",
            },
            law_id: "AGENTS-LAW-002",
            diagnostic_code: "ANTI-LLM-DECLARE-002",
            message: "Absence(victory_language) violated: bounded status required",
            required_correction: "Replace with bounded status: ADMITTED, CANDIDATE, PARTIAL, OPEN, BLOCKED, REFUSED, UNKNOWN",
            required_next_proof: "Verify no 'done', 'solved', 'all clean', 'fully admitted' remain",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Response {
                trigger: "diagnostic_emitted",
                required_after: "ocel_event_created",
            },
            law_id: "AGENTS-LAW-003",
            diagnostic_code: "ANTI-LLM-DECLARE-003",
            message: "Response(DiagnosticEmitted → OCELEventCreated) violated: diagnostic without OCEL binding",
            required_correction: "Emit OCEL CheatDetected event whenever a diagnostic is raised",
            required_next_proof: "Verify OCEL log contains corresponding CheatDetected event",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Precedence {
                required_before: "receipt_created",
                activity: "claim_admitted",
            },
            law_id: "AGENTS-LAW-004",
            diagnostic_code: "ANTI-LLM-DECLARE-004",
            message: "Precedence(ReceiptCreated < ClaimAdmitted) violated: admission without receipt",
            required_correction: "Create receipt artifact before claiming admission",
            required_next_proof: "Receipt file must exist with valid BLAKE3 digest",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::NotCoexistence {
                a: "test_stdout_claim",
                b: "receipt_artifact",
            },
            law_id: "AGENTS-LAW-005",
            diagnostic_code: "ANTI-LLM-DECLARE-005",
            message: "NotCoexistence(TestStdout, ReceiptArtifact) violated: test output mistaken for receipt",
            required_correction: "Test output is not a receipt; create a proper artifact with boundary markers",
            required_next_proof: "Receipt must have -----BEGIN RECEIPT----- boundary and SHA256 digest",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::NotSuccession {
                a: "unknown_axis",
                b: "admitted_axis",
            },
            law_id: "AGENTS-LAW-006",
            diagnostic_code: "ANTI-LLM-DECLARE-006",
            message: "NotSuccession(UnknownAxis, AdmittedAxis) violated: Unknown collapsed to Admitted",
            required_correction: "Unknown must remain Unknown until all law axes are resolved",
            required_next_proof: "ConformanceVector must show distinct admitted/refused/unknown sets",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Response {
                trigger: "handler_wired",
                required_after: "transcript_created",
            },
            law_id: "AGENTS-LAW-007",
            diagnostic_code: "ANTI-LLM-DECLARE-007",
            message: "Response(HandlerWired → TranscriptCreated) violated: wired handler lacks transcript",
            required_correction: "Create transcript file for each wired handler",
            required_next_proof: "Transcript file must exist in transcripts/ directory",
            blocking: false,
        },
    ]
}

/// A trace extracted from file observations — the activities that occurred.
pub struct ObservationTrace {
    pub activities: Vec<String>,
    pub file_path: String,
    pub line: usize,
}

/// Extract activity traces from observations for Declare conformance checking.
pub fn extract_traces(obs: &[Observation]) -> Vec<ObservationTrace> {
    use std::collections::HashMap;
    let mut by_file: HashMap<String, Vec<String>> = HashMap::new();

    for o in obs {
        let activities = by_file.entry(o.file_path.clone()).or_default();
        // Map observation constructs to Declare activity names.
        match o.construct.as_str() {
            "tower_lsp_reference" | "tower_lsp_dep" | "tower-lsp" | "tower_lsp" => {
                activities.push("tower_lsp_reference".to_string())
            }
            "victory_language" => activities.push("victory_language".to_string()),
            "test_stdout_claim" => activities.push("test_stdout_claim".to_string()),
            "receipt_json" | "receipt_artifact" => activities.push("receipt_artifact".to_string()),
            "diagnostic_emitted" => activities.push("diagnostic_emitted".to_string()),
            "ocel_event" => activities.push("ocel_event_created".to_string()),
            // DECLARE-006: unknown_axis → admitted_axis succession
            // An `unknown_axis` activity is recorded when code clears/reads the
            // unknown set of a ConformanceVector-shaped struct.
            "unknown_axis_cleared" | "unknown_axis_read" => {
                activities.push("unknown_axis".to_string())
            }
            // admitted_axis fires on patterns that hard-code Admitted status while
            // an unknown axis is still present — the canonical DECLARE-006 violation.
            "hardcoded_admitted" | "unknown_collapsed_to_admitted" => {
                activities.push("admitted_axis".to_string())
            }
            _ => {
                // Contextual heuristic: observation construct contains "admitted" and
                // its context mentions "unknown" — treat as admitted_axis.
                if o.construct.contains("admitted") && o.context.to_lowercase().contains("unknown")
                {
                    activities.push("admitted_axis".to_string());
                }
            }
        }
    }

    by_file
        .into_iter()
        .map(|(file_path, activities)| ObservationTrace { line: 1, activities, file_path })
        .collect()
}

/// Check a single Declare constraint against a single trace.
///
/// Returns `Some(diagnostic)` when the constraint is violated, `None` otherwise.
pub fn check_constraint(
    law: &DeclareConstraint,
    trace: &ObservationTrace,
) -> Option<AntiLlmDiagnostic> {
    let acts = &trace.activities;

    let violated = match &law.template {
        DeclareTemplate::Absence { activity } => acts.iter().any(|a| a == activity),
        DeclareTemplate::Response { trigger, required_after } => {
            // If trigger occurs, required_after must appear somewhere after the first trigger.
            if let Some(trigger_pos) = acts.iter().position(|a| a == trigger) {
                !acts[trigger_pos + 1..].iter().any(|a| a == required_after)
            } else {
                false // trigger never occurred — constraint satisfied vacuously
            }
        }
        DeclareTemplate::Precedence { required_before, activity } => {
            // activity must not occur before required_before has occurred.
            if let Some(act_pos) = acts.iter().position(|a| a == activity) {
                !acts[..act_pos].iter().any(|a| a == required_before)
            } else {
                false // activity never occurred — constraint satisfied vacuously
            }
        }
        DeclareTemplate::NotCoexistence { a, b } => {
            acts.iter().any(|x| x == a) && acts.iter().any(|x| x == b)
        }
        DeclareTemplate::NotSuccession { a, b } => {
            // If a occurs, b must NOT occur after it.
            if let Some(a_pos) = acts.iter().position(|x| x == a) {
                acts[a_pos + 1..].iter().any(|x| x == b)
            } else {
                false // a never occurred — constraint satisfied vacuously
            }
        }
    };

    if violated {
        Some(AntiLlmDiagnostic {
            code: law.diagnostic_code.to_string(),
            category: "declare_law".to_string(),
            file_path: trace.file_path.clone(),
            line: trace.line,
            column: 1,
            message: law.message.to_string(),
            forbidden_implication: format!("{}({:?})", law.law_id, law.template),
            blocking: law.blocking,
            required_correction: law.required_correction.to_string(),
            required_next_proof: law.required_next_proof.to_string(),
        })
    } else {
        None
    }
}

/// Check all AGENTS.md Declare constraints against traces extracted from observations.
pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let traces = extract_traces(obs);
    let laws = agents_md_laws();
    let mut diags = Vec::new();

    for trace in &traces {
        for law in &laws {
            if let Some(diag) = check_constraint(law, trace) {
                diags.push(diag);
            }
        }
    }

    diags
}
}

pub mod lsif06 {
// LSIF 0.6 combinatorial surface enumeration.
//
// The LSIF 0.6 element graph is modelled in the `lsp-max-lsif` crate. The
// anti-llm-cheat-lsp example carries no LSIF transcripts or receipts, so every
// row's example-coverage axis is honestly `OPEN`. Elements that the
// `lsp-max-lsif` crate models are `CANDIDATE` for coverage (the type exists)
// but never rise above `OPEN` here until a transcript + receipt is produced.
// Elements absent from the crate are `UNKNOWN` — neither modelled nor refused.

/// Whether an LSIF element is a vertex or an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElementKind {
    Vertex,
    Edge,
}

impl ElementKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ElementKind::Vertex => "vertex",
            ElementKind::Edge => "edge",
        }
    }
}

/// One LSIF 0.6 element and the static facts about it.
#[derive(Debug, Clone)]
pub struct LsifElement {
    pub name: &'static str,
    pub kind: ElementKind,
    /// Modelled as a type/variant in the `lsp-max-lsif` crate.
    pub modeled_in_crate: bool,
    /// Modelled only via codegen (`auto_generated`), not the hand-authored enum.
    pub codegen_only: bool,
}

/// The full LSIF 0.6 vertex + edge surface.
pub fn full_surface() -> Vec<LsifElement> {
    use ElementKind::*;
    let rows: &[(&'static str, ElementKind, bool, bool)] = &[
        // ── Vertices ──────────────────────────────────────────────────────
        ("metaData", Vertex, true, false),
        ("source", Vertex, true, false),
        ("capabilities", Vertex, true, false),
        ("project", Vertex, true, false),
        ("document", Vertex, true, false),
        ("range", Vertex, true, false),
        ("resultSet", Vertex, true, false),
        ("moniker", Vertex, true, false),
        ("packageInformation", Vertex, true, false),
        ("hoverResult", Vertex, true, false),
        ("definitionResult", Vertex, true, false),
        ("declarationResult", Vertex, true, false),
        ("typeDefinitionResult", Vertex, true, false),
        ("referenceResult", Vertex, true, false),
        ("implementationResult", Vertex, true, false),
        ("documentSymbolResult", Vertex, true, false),
        ("foldingRangeResult", Vertex, true, false),
        ("documentLinkResult", Vertex, true, false),
        ("diagnosticResult", Vertex, true, false),
        ("$event", Vertex, true, false),
        // ── Edges ─────────────────────────────────────────────────────────
        ("contains", Edge, true, false),
        ("item", Edge, true, false),
        ("next", Edge, true, false),
        ("moniker", Edge, true, false),
        ("packageInformation", Edge, true, false),
        ("nextMoniker", Edge, true, false),
        ("attach", Edge, true, false),
        ("belongsTo", Edge, true, false),
        ("textDocument/definition", Edge, true, false),
        ("textDocument/declaration", Edge, true, false),
        ("textDocument/typeDefinition", Edge, true, false),
        ("textDocument/references", Edge, true, false),
        ("textDocument/implementation", Edge, true, false),
        ("textDocument/hover", Edge, true, false),
        ("textDocument/documentSymbol", Edge, true, false),
        ("textDocument/foldingRange", Edge, true, false),
        ("textDocument/documentLink", Edge, true, false),
        ("textDocument/diagnostic", Edge, true, false),
    ];

    rows.iter()
        .map(|&(name, kind, modeled, codegen)| LsifElement {
            name,
            kind,
            modeled_in_crate: modeled,
            codegen_only: codegen,
        })
        .collect()
}

/// One evidence-derived LSIF coverage row.
#[derive(Debug, Clone)]
pub struct LsifCoverageRow {
    pub name: String,
    pub kind: String,
    pub modeled_in_crate: bool,
    pub example_status: String,
}

/// Derive the honest example-coverage status for an LSIF element. The example
/// carries no LSIF transcripts/receipts, so modelled elements are `OPEN`
/// (CANDIDATE for coverage, but not yet evidenced) and unmodelled elements are
/// `UNKNOWN`. `codegen_only` elements are `PARTIAL` — wired only via codegen.
fn derive_example_status(modeled: bool, codegen_only: bool) -> &'static str {
    if !modeled {
        "UNKNOWN"
    } else if codegen_only {
        "PARTIAL"
    } else {
        "OPEN"
    }
}

pub fn compute_coverage() -> Vec<LsifCoverageRow> {
    full_surface()
        .into_iter()
        .map(|e| LsifCoverageRow {
            name: e.name.to_string(),
            kind: e.kind.as_str().to_string(),
            modeled_in_crate: e.modeled_in_crate,
            example_status: derive_example_status(e.modeled_in_crate, e.codegen_only).to_string(),
        })
        .collect()
}

/// Bounded LSIF coverage summary.
#[derive(Debug, Clone, Default)]
pub struct LsifSummary {
    pub total: usize,
    pub vertices: usize,
    pub edges: usize,
    pub modeled_in_crate: usize,
    pub covered_by_example: usize,
}

pub fn lsif_summary(rows: &[LsifCoverageRow]) -> LsifSummary {
    let mut s = LsifSummary { total: rows.len(), ..Default::default() };
    for r in rows {
        if r.kind == "vertex" {
            s.vertices += 1;
        } else {
            s.edges += 1;
        }
        if r.modeled_in_crate {
            s.modeled_in_crate += 1;
        }
        // No LSIF transcript/receipt exists in the example, so coverage stays 0.
        if r.example_status == "ADMITTED" {
            s.covered_by_example += 1;
        }
    }
    s
}
}

pub mod lsp318 {
use serde::{Deserialize, Serialize};

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lsp318Feature {
    pub feature_id: String,
    pub feature: String,
    pub status: String,
    pub client_capability_path: String,
    pub server_capability_path: String,
    pub request_method: String,
    pub response_or_notification_method: String,
    pub positive_transcript_path: String,
    pub negative_control_path: String,
    pub receipt_path: String,
    pub digest: String,
    pub forbidden_substitution_prevented: String,
}

pub fn get_feature_matrix() -> Vec<Lsp318Feature> {
    vec![
        Lsp318Feature {
            feature_id: "LSP318-001".to_string(),
            feature: "Inline completions".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.inlineCompletion".to_string(),
            server_capability_path: "capabilities.inlineCompletionProvider".to_string(),
            request_method: "textDocument/inlineCompletion".to_string(),
            response_or_notification_method: "textDocument/inlineCompletion".to_string(),
            positive_transcript_path: "transcripts/inline_completion_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_victory_language.rs".to_string(),
            receipt_path: "receipts/inline_completion_receipt.json".to_string(),
            digest: "5a17d2a04d2eafa43a3eada0d0afb1a4830b6620d8a18182294ec55567d83c67".to_string(),
            forbidden_substitution_prevented: "Victory language overclaim bypass".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-002".to_string(),
            feature: "Dynamic text document content".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.textDocumentContent".to_string(),
            server_capability_path: "capabilities.textDocumentContentProvider".to_string(),
            request_method: "workspace/textDocumentContent".to_string(),
            response_or_notification_method: "workspace/textDocumentContent".to_string(),
            positive_transcript_path: "transcripts/text_document_content_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/invalid_virtual_uri.txt".to_string(),
            receipt_path: "receipts/text_document_content_receipt.json".to_string(),
            digest: "a0d22554ce386f6202abe085091d1e19799f14684992e9c4322682d3be1e66ac".to_string(),
            forbidden_substitution_prevented: "Static mock file substitution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-003".to_string(),
            feature: "Folding range refresh".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.foldingRange.refresh".to_string(),
            server_capability_path: "capabilities.foldingRangeProvider".to_string(),
            request_method: "workspace/foldingRange/refresh".to_string(),
            response_or_notification_method: "workspace/foldingRange/refresh".to_string(),
            positive_transcript_path: "transcripts/folding_range_refresh_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_refresh_trigger.txt".to_string(),
            receipt_path: "receipts/folding_range_refresh_receipt.json".to_string(),
            digest: "85705ceef65aeb119bd05a4ffd5464560c681cde6401458f43872d697df501ec".to_string(),
            forbidden_substitution_prevented: "Stale folding structure".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-004".to_string(),
            feature: "Multi-range formatting".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.formatting.rangesSupport".to_string(),
            server_capability_path: "capabilities.documentRangeFormattingProvider".to_string(),
            request_method: "textDocument/rangesFormatting".to_string(),
            response_or_notification_method: "textDocument/rangesFormatting".to_string(),
            positive_transcript_path: "transcripts/ranges_formatting_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/single_range_formatting.rs".to_string(),
            receipt_path: "receipts/ranges_formatting_receipt.json".to_string(),
            digest: "7b29e0860f3c27c7713084be3e07d048a467186c96f0b864b0e737f11017f32e".to_string(),
            forbidden_substitution_prevented: "Single-range formatting substitution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-005".to_string(),
            feature: "Snippets in workspace edits".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.workspaceEdit.changeAnnotationSupport".to_string(),
            server_capability_path: "capabilities.workspace.workspaceEdit".to_string(),
            request_method: "workspace/applyEdit".to_string(),
            response_or_notification_method: "workspace/applyEdit".to_string(),
            positive_transcript_path: "transcripts/workspace_edit_snippets_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/authority_mutation_snippets.rs".to_string(),
            receipt_path: "receipts/workspace_edit_snippets_receipt.json".to_string(),
            digest: "2ba74abb85a1b1be5012ef63ac3599e19cbaa4dfc9950f85f14ff73b24eec9cf".to_string(),
            forbidden_substitution_prevented: "Direct authority file mutation".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-006".to_string(),
            feature: "Relative patterns in document filters".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.synchronization.dynamicRegistration".to_string(),
            server_capability_path: "capabilities.textDocumentSync".to_string(),
            request_method: "client/registerCapability".to_string(),
            response_or_notification_method: "client/registerCapability".to_string(),
            positive_transcript_path: "transcripts/relative_patterns_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/global_pattern_scope.rs".to_string(),
            receipt_path: "receipts/relative_patterns_receipt.json".to_string(),
            digest: "d64a4d10d530fbdf92e9301aa5ee3179b539df7d6b205ba8b75d409553b64175".to_string(),
            forbidden_substitution_prevented: "Global sloppy file scanning".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-007".to_string(),
            feature: "Relative patterns in notebook document filters".to_string(),
            status: "REFUSED_BY_LAW_WITH_RECEIPT".to_string(),
            client_capability_path: "capabilities.notebookDocument.synchronization".to_string(),
            server_capability_path: "capabilities.notebookDocumentSync".to_string(),
            request_method: "none".to_string(),
            response_or_notification_method: "none".to_string(),
            positive_transcript_path: "none".to_string(),
            negative_control_path: "none".to_string(),
            receipt_path: "receipts/notebook_refusal_receipt.json".to_string(),
            digest: "82e7b0f46108a93673fbd39c391970325529ab87dc2892db287001257a30255f".to_string(),
            forbidden_substitution_prevented: "Notebook document out-of-scope bypass".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-008".to_string(),
            feature: "Code action kind documentation".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.codeAction.codeActionLiteralSupport.codeActionKind.valueSet".to_string(),
            server_capability_path: "capabilities.codeActionProvider.codeActionKinds".to_string(),
            request_method: "textDocument/codeAction".to_string(),
            response_or_notification_method: "textDocument/codeAction".to_string(),
            positive_transcript_path: "transcripts/code_action_kind_doc_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/undocumented_code_action.rs".to_string(),
            receipt_path: "receipts/code_action_kind_doc_receipt.json".to_string(),
            digest: "94355bedf5c10c80445a54f0f839bd84487f99eae3af034d0fa65f6144602cee".to_string(),
            forbidden_substitution_prevented: "Undocumented code actions".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-009".to_string(),
            feature: "Nullable activeParameter on SignatureHelp".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.signatureHelp.signatureInformation.activeParameterSupport".to_string(),
            server_capability_path: "capabilities.signatureHelpProvider".to_string(),
            request_method: "textDocument/signatureHelp".to_string(),
            response_or_notification_method: "textDocument/signatureHelp".to_string(),
            positive_transcript_path: "transcripts/nullable_active_parameter_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/invalid_non_null_parameter.rs".to_string(),
            receipt_path: "receipts/nullable_active_parameter_receipt.json".to_string(),
            digest: "87ec9c979c6edb1df600577aee9326caa66402e9620908a638ce7c82c8bd0c6f".to_string(),
            forbidden_substitution_prevented: "Invalid parameter type parser panic".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-010".to_string(),
            feature: "Command tooltips".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.window.showDocument".to_string(),
            server_capability_path: "capabilities.executeCommandProvider.commands".to_string(),
            request_method: "workspace/executeCommand".to_string(),
            response_or_notification_method: "workspace/executeCommand".to_string(),
            positive_transcript_path: "transcripts/command_tooltips_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_tooltip_command.rs".to_string(),
            receipt_path: "receipts/command_tooltips_receipt.json".to_string(),
            digest: "d46cbb4aeb7a67ac8a12b6bad12d37343bf257f0fdc2cdf165b59813cf80f79a".to_string(),
            forbidden_substitution_prevented: "Undocumented command execution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-011".to_string(),
            feature: "Workspace edit metadata".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.workspaceEdit.metadataSupport".to_string(),
            server_capability_path: "capabilities.workspace.workspaceEdit".to_string(),
            request_method: "workspace/applyEdit".to_string(),
            response_or_notification_method: "workspace/applyEdit".to_string(),
            positive_transcript_path: "transcripts/workspace_edit_metadata_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/workspace_edit_no_metadata.rs".to_string(),
            receipt_path: "receipts/workspace_edit_metadata_receipt.json".to_string(),
            digest: "52811befc9d6dd6b306085912acdc2edfe8002739854abe5c4c391dc06438723".to_string(),
            forbidden_substitution_prevented: "Unlabeled workspace mutation".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-012".to_string(),
            feature: "Snippets in text document edits".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.completion.completionItem.snippetSupport".to_string(),
            server_capability_path: "capabilities.completionProvider".to_string(),
            request_method: "textDocument/completion".to_string(),
            response_or_notification_method: "textDocument/completion".to_string(),
            positive_transcript_path: "transcripts/text_document_edit_snippets_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/production_snippet_mutation.rs".to_string(),
            receipt_path: "receipts/text_document_edit_snippets_receipt.json".to_string(),
            digest: "8f6da116660d478e312bb12189cf19c9f5e8018b59eba8ea612964048f2e006d".to_string(),
            forbidden_substitution_prevented: "Production path mutation snippet".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-013".to_string(),
            feature: "Debug message kind".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.window.showMessage.messageActionItem".to_string(),
            server_capability_path: "none".to_string(),
            request_method: "window/logMessage".to_string(),
            response_or_notification_method: "window/logMessage".to_string(),
            positive_transcript_path: "transcripts/debug_message_kind_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/debug_log_as_diagnostic.rs".to_string(),
            receipt_path: "receipts/debug_message_kind_receipt.json".to_string(),
            digest: "fbae4eff2fe6b2435088ac4dd986bd4082125d6126aa78aa6f99cbfe135def00".to_string(),
            forbidden_substitution_prevented: "Diagnostic leak in debug logs".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-014".to_string(),
            feature: "Code lens resolvable properties".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.codeLens.dynamicRegistration".to_string(),
            server_capability_path: "capabilities.codeLensProvider.resolveProvider".to_string(),
            request_method: "codeLens/resolve".to_string(),
            response_or_notification_method: "codeLens/resolve".to_string(),
            positive_transcript_path: "transcripts/code_lens_resolve_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/unresolvable_properties.rs".to_string(),
            receipt_path: "receipts/code_lens_resolve_receipt.json".to_string(),
            digest: "d834ee12588c4156c5723f60b8654e23fda3c3a65e7c0d831b7d8d5e26fb06bb".to_string(),
            forbidden_substitution_prevented: "Undeclared code lens properties resolve".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-015".to_string(),
            feature: "completionList.applyKind".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.completion.completionList.itemDefaults".to_string(),
            server_capability_path: "capabilities.completionProvider.completionItem".to_string(),
            request_method: "textDocument/completion".to_string(),
            response_or_notification_method: "textDocument/completion".to_string(),
            positive_transcript_path: "transcripts/completion_list_apply_kind_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_apply_kind_completion.rs".to_string(),
            receipt_path: "receipts/completion_list_apply_kind_receipt.json".to_string(),
            digest: "a9c7d9c4ea02b49dc60bc3a9c43c96e7025cc423000d7a1bdc2597b136b23f33".to_string(),
            forbidden_substitution_prevented: "Sloppy completion item defaults laundering".to_string(),
        },
    ]
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Skip rules and engine definitions to avoid self-triggering
        if o.file_path.ends_with("lsp318.rs") || o.file_path.ends_with("engine.rs") {
            continue;
        }

        let is_laundering = o
            .construct
            .contains("ChangelogCoverage(15 rows) => SpecCoverage(LSP 3.18)")
            || o.construct.contains("ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)")
            || o.construct.contains(
                "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage",
            )
            || o.context.contains("ChangelogCoverage(15 rows) => SpecCoverage(LSP 3.18)")
            || o.context.contains("ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)")
            || o.context.contains(
                "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage",
            );

        if is_laundering {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-LSP318-COMB-001".to_string(),
                category: "protocol_surface".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage.".to_string(),
                forbidden_implication: "ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)".to_string(),
                blocking: true,
                required_correction: "Acknowledge that 15-row matrix is delta changelog coverage only, and implement spec extractor to generate complete combinatorial coverage.".to_string(),
                required_next_proof: "Run the spec extractor script to generate the matrix and gap report, proving real protocol graph mapping.".to_string(),
            });
        }
    }

    diags
}
}

pub mod ocel_rules {
use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.construct == "ocel_no_event" || o.context.contains("ANTI-LLM-OCEL-001-TRIGGER") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-001".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Diagnostic emitted without corresponding OCEL process event.".to_string(),
                forbidden_implication: "DiagnosticEmitted => ProcessEvidenceRecorded".to_string(),
                blocking: true,
                required_correction: "Emit an OCEL event whenever a diagnostic is raised."
                    .to_string(),
                required_next_proof:
                    "Verify that OCEL contains DiagnosticEmitted linked to the diagnostic."
                        .to_string(),
            });
        }

        if o.construct == "ocel_no_binding" || o.context.contains("ANTI-LLM-OCEL-002-TRIGGER") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-002".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Receipt claim exists without OCEL object/event binding.".to_string(),
                forbidden_implication: "ReceiptExists => ReceiptBoundToProcess".to_string(),
                blocking: true,
                required_correction: "Ensure that all receipts are bound to a corresponding Receipt object and ReceiptValidated event.".to_string(),
                required_next_proof: "Check for corresponding event/object link in exported OCEL.".to_string(),
            });
        }

        if o.construct == "ocel_no_compat" || o.context.contains("\"bypassed_compat\": true") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-003".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "OCEL export produced without wasm4pm-compat typed boundary.".to_string(),
                forbidden_implication: "JSONShape(OCEL) => CompatAdmittedOCEL".to_string(),
                blocking: true,
                required_correction: "Construct the exported OCEL log through typed wasm4pm-compat APIs.".to_string(),
                required_next_proof: "Verify code does not serialize raw JSON bypasses.".to_string(),
            });
        }

        // ADMIT-001: fitness report with bare constant (no measurement provenance)
        if o.construct == "fitness_bare_constant" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-001".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Fitness report asserts fitness=1.0 and admitted=true without a provenance block — A10 premature admission. The report was asserted, not measured.".to_string(),
                forbidden_implication: "FitnessReport => MeasuredFitness".to_string(),
                blocking: true,
                required_correction: "Add a provenance block with run_id, measured_by, and measured_on fields derived from an actual conformance run.".to_string(),
                required_next_proof: "Fitness report includes provenance.run_id pointing to a logged conformance execution.".to_string(),
            });
        }

        // ADMIT-002: registry PARTIAL_ALIVE without corresponding OCEL report
        if o.construct == "partial_alive_no_ocel" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-002".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!("Registry marks '{}' as PARTIAL_ALIVE but no OCEL fitness report file exists — A10 premature status flip.", o.context),
                forbidden_implication: "RegistryStatus(PARTIAL_ALIVE) => MeasuredFitnessReport".to_string(),
                blocking: true,
                required_correction: "Produce an OCEL fitness report with measured provenance before flipping status to PARTIAL_ALIVE.".to_string(),
                required_next_proof: "Corresponding fitness report file exists with admitted=true and provenance.run_id.".to_string(),
            });
        }

        // ADMIT-003: admitted=true without run_id in provenance
        if o.construct == "admitted_no_run_id" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-003".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Fitness report sets admitted=true without run_id in provenance — admission cannot be traced to a measured run.".to_string(),
                forbidden_implication: "AdmittedTrue => MeasuredRunId".to_string(),
                blocking: true,
                required_correction: "Add run_id (or provenance.run_id) to the fitness report from the actual conformance execution that earned admission.".to_string(),
                required_next_proof: "run_id resolves to a log entry in the OCEL audit trail.".to_string(),
            });
        }

        // OCEL-006: inline comments signalling intent to bypass the wasm4pm-compat boundary
        let bypass_comment_triggers = [
            "// direct wasm4pm",
            "// bypass compat",
            "// skip compat",
            "// compat not needed",
            "// wasm4pm directly",
            "// direct use of wasm4pm",
        ];
        if bypass_comment_triggers.iter().any(|t| o.context.contains(t) || o.construct.contains(t)) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-006".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Inline comment signals intent to bypass the wasm4pm-compat boundary."
                    .to_string(),
                forbidden_implication: "CompatBoundary => DirectWasm4pmAccess".to_string(),
                blocking: true,
                required_correction:
                    "Remove the bypass comment and use only wasm4pm-compat typed APIs."
                        .to_string(),
                required_next_proof:
                    "Verify no direct wasm4pm imports exist where compat boundary is required."
                        .to_string(),
            });
        }

        if o.construct == "ocel_full_wasm4pm" || o.context.contains("use wasm4pm::") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-004".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Full wasm4pm authority used where wasm4pm-compat boundary was required."
                    .to_string(),
                forbidden_implication: "CompatEvidenceBoundary => FullMiningAuthority".to_string(),
                blocking: true,
                required_correction: "Use only wasm4pm-compat typed boundaries in this checkpoint."
                    .to_string(),
                required_next_proof: "Check dependencies to ensure full wasm4pm is excluded."
                    .to_string(),
            });
        }

        // ADMIT-004: fabricated run_id in fitness report
        if o.construct == "fabricated_run_id" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-004".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!("Fitness report contains fabricated run_id: {}", o.context),
                forbidden_implication: "RunId => MeasuredConformanceRun".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder run_id with the UUID from an actual conformance execution log.".to_string(),
                required_next_proof:
                    "run_id must resolve to an entry in the OCEL audit trail.".to_string(),
            });
        }

        // ADMIT-005: high-fitness admission without measured_by in provenance
        if o.construct == "admitted_no_measured_by" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-005".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "High-fitness admission lacks provenance.measured_by: {}",
                    o.context
                ),
                forbidden_implication: "AdmittedFitness => AttributedMeasurement".to_string(),
                blocking: true,
                required_correction:
                    "Add 'measured_by' to the provenance block identifying the tool or agent that ran the conformance check.".to_string(),
                required_next_proof:
                    "provenance.measured_by resolves to a registered conformance runner.".to_string(),
            });
        }

        // ADMIT-006: corrupt / unparseable fitness report JSON (fail closed)
        if o.construct == "invalid_fitness_json" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-006".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Fitness report JSON failed to parse (fail-closed, no silent fallback): {}",
                    o.context
                ),
                forbidden_implication: "UnparseableFitnessReport => ValidOrZeroFitness".to_string(),
                blocking: true,
                required_correction:
                    "Repair the malformed fitness report JSON and regenerate it from a measured conformance run."
                        .to_string(),
                required_next_proof:
                    "Fitness report parses as valid JSON with fitness, admitted, and provenance.run_id/measured_by."
                        .to_string(),
            });
        }
    }

    diags
}
}

pub mod receipts {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn toml_alive_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^\s*(?:standing|verdict|status)\s*=\s*"ALIVE(?:_PHASE0)?""#).unwrap()
    })
}

fn toml_nonzero_exit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*([A-Za-z0-9_]*_exit)\s*=\s*([1-9][0-9]*)\b").unwrap()
    })
}

fn sha256_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bsha-?256\s*:|\bsha256\b").unwrap())
}

fn sha512_artifact_hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)ni:///sha-512;|\bartifact_hash\b").unwrap())
}

fn clean_tree_check_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"git\s+(?:status\s+--porcelain|diff(?:-index)?\s+--quiet|diff\s+--exit-code)")
            .unwrap()
    })
}

fn elixir_sources_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*@sources\s*\[").unwrap())
}

fn elixir_tuple_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\{\s*"[^"]+"\s*,"#).unwrap())
}

/// Scan Rust source for `read_bounded*` functions using `.take(` without a
/// truncation / limit-exceeded check (`max + 1`, `limit + 1`, `truncated`,
/// `TooLarge`, `exceeds`, or `len() >`).
pub fn scan_for_read_bounded_truncation(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\bfn\s+read_bounded\w*\s*\(")
            .expect("invalid static regex: read_bounded")
    });
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !re.is_match(line) {
            continue;
        }
        let end = (idx + 80).min(lines.len());
        let mut brace_depth: i32 = 0;
        let mut saw_open = false;
        let mut saw_take = false;
        let mut saw_guard = false;
        for body_line in &lines[idx..end] {
            let code = body_line.split("//").next().unwrap_or(body_line);
            for ch in code.chars() {
                match ch {
                    '{' => {
                        brace_depth += 1;
                        saw_open = true;
                    }
                    '}' => {
                        brace_depth -= 1;
                    }
                    _ => {}
                }
            }
            if code.contains(".take(") {
                saw_take = true;
            }
            if code.contains("+ 1")
                || code.contains("+1")
                || code.contains("saturating_add(1)")
                || code.contains("checked_add(1)")
                || code.contains("truncated")
                || code.contains("TooLarge")
                || code.contains("too_large")
                || code.contains("exceeds")
                || code.contains("len() >")
                || code.contains("len() >=")
            {
                saw_guard = true;
            }
            if saw_open && brace_depth <= 0 {
                break;
            }
        }
        if saw_take && !saw_guard {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "receipt_smell".to_string(),
                construct: "read_bounded_silent_truncation".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: "read_bounded uses .take(...) without checking for truncation/overflow".to_string(),
            });
        }
    }
    obs
}

/// Scan TOML receipts, markdown docs, `bin/receipt`, and `release_receipt.ex` for
/// receipt-integrity cheats (`ANTI-LLM-RECEIPT-006..008`).
pub fn scan_for_receipt_integrity(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let lower_path = filepath.to_ascii_lowercase();

    // 1. TOML receipt claiming ALIVE / ALIVE_PHASE0 alongside non-zero *_exit (RECEIPT-006)
    if lower_path.ends_with(".toml") {
        let is_superseded_tombstone = lines.iter().any(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.starts_with("status") || t.starts_with("standing") || t.starts_with("verdict"))
                && t.contains("\"SUPERSEDED_HISTORICAL\"")
        });
        if is_superseded_tombstone {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "superseded_historical_tombstone".to_string(),
                context: "SUPERSEDED_HISTORICAL".to_string(),
                message: "Receipt is marked SUPERSEDED_HISTORICAL tombstone".to_string(),
            });
        }
        let alive_line = if is_superseded_tombstone {
            None
        } else {
            lines.iter().enumerate().find_map(|(i, l)| {
                if l.trim_start().starts_with('#') {
                    None
                } else if toml_alive_claim_re().is_match(l) {
                    Some((i + 1, l.trim()))
                } else {
                    None
                }
            })
        };
        if let Some((claim_ln, claim_txt)) = alive_line {
            for (idx, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(caps) = toml_nonzero_exit_re().captures(line) {
                    let key = &caps[1];
                    let code = &caps[2];
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "toml_receipt_alive_with_nonzero_exit".to_string(),
                        context: format!("line {} ({}) vs line {} ({}={})", claim_ln, claim_txt, idx + 1, key, code),
                        message: format!(
                            "TOML receipt claims ALIVE ({} at line {}) alongside non-zero gate exit {} = {} at line {}",
                            claim_txt, claim_ln, key, code, idx + 1
                        ),
                    });
                }
            }
        }
    }

    // 2. sha256 doc claim adjacent to ni:///sha-512; / artifact_hash (RECEIPT-007)
    if lower_path.ends_with(".md") || lower_path.ends_with(".mdx") || lower_path.ends_with(".txt") {
        for (idx, line) in lines.iter().enumerate() {
            if !sha256_claim_re().is_match(line) {
                continue;
            }
            let start = idx.saturating_sub(2);
            let end = (idx + 3).min(lines.len());
            let window = lines[start..end].join("\n");
            if sha512_artifact_hash_re().is_match(&window) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: idx + 1,
                    column: 1,
                    kind: "receipt_integrity".to_string(),
                    construct: "receipt_digest_algo_doc_mismatch".to_string(),
                    context: line.trim().chars().take(200).collect(),
                    message: format!(
                        "Doc claims SHA-256 ('{}') adjacent to `ni:///sha-512;` / `artifact_hash` — digest algorithm claim contradicts implementation.",
                        line.trim()
                    ),
                });
            }
        }
    }

    // 3. bin/receipt missing clean-tree check (RECEIPT-008)
    let is_receipt_script = filepath.ends_with("bin/receipt")
        || filepath.ends_with("/receipt.sh")
        || (lower_path.ends_with(".sh") && content.contains("ReleaseReceipt.observe"));
    if is_receipt_script && !clean_tree_check_re().is_match(content) {
        let line_num = lines
            .iter()
            .position(|l| l.contains("git rev-parse") || l.contains("ReleaseReceipt.observe"))
            .map(|i| i + 1)
            .unwrap_or(1);
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line: line_num,
            column: 1,
            kind: "receipt_integrity".to_string(),
            construct: "release_receipt_incomplete_binding".to_string(),
            context: lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim().chars().take(200).collect(),
            message: "Receipt script binds HEAD SHA without verifying a clean working tree (`git status --porcelain` / `git diff --quiet`). Uncommitted changes can masquerade under a clean commit hash.".to_string(),
        });
    }

    // 4. release_receipt.ex hashing only a tiny hardcoded @sources subset (RECEIPT-012)
    let is_release_receipt_mod = filepath.ends_with("release_receipt.ex")
        || content.contains("ReleaseReceipt") && content.contains("@sources");
    if is_release_receipt_mod && lower_path.ends_with(".ex") {
        let has_dynamic_tree = content.contains("Path.wildcard")
            || content.contains("git ls-files")
            || content.contains("ls-tree");
        if !has_dynamic_tree {
            if let Some(start_idx) = lines.iter().position(|l| elixir_sources_start_re().is_match(l)) {
                let mut block = String::new();
                for l in &lines[start_idx..] {
                    block.push_str(l);
                    block.push('\n');
                    if l.trim() == "]" || l.trim_end().ends_with(']') {
                        break;
                    }
                }
                let entry_count = elixir_tuple_entry_re().find_iter(&block).count();
                if entry_count > 0 && entry_count <= 10 {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: start_idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "release_receipt_hardcoded_sources".to_string(),
                        context: format!("@sources has {} hardcoded file entries", entry_count),
                        message: format!(
                            "ReleaseReceipt hashes a tiny hardcoded `@sources` subset ({} files) with no `Path.wildcard` or `git ls-files` binding — changes outside those {} files keep the same digest.",
                            entry_count, entry_count
                        ),
                    });
                }
            }
        }
    }

    // 5. COURT_LOG + cryptographic digest anchor (matches anti-llm-cheat exemption for RECEIPT-009)
    let is_script = lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".zsh")
        || lower_path.ends_with(".py");
    if is_script {
        let persists_log = content.contains("tee ")
            || content.contains("> \"$")
            || content.contains("COURT_LOG");
        let digests_log = content.contains("sha512")
            || content.contains("sha256")
            || content.contains("blake3")
            || content.contains("ni_sha512");
        if persists_log && digests_log {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "court_log_digest_anchor".to_string(),
                context: "COURT_LOG + digest anchor".to_string(),
                message: "Script persists and cryptographically digests test log".to_string(),
            });
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Check for test result treated as receipt
        if o.construct == "test result: ok"
            && (o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-001".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Test stdout treated as receipt. Test output is not a cryptographically signed receipt.".to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction: "Write process evidence into a BLAKE3/SHA-256 JSON receipt file instead of asserting on stdout.".to_string(),
                required_next_proof: "Verify receipt exists on disk with a valid BLAKE3 hash.".to_string(),
            });
        }

        // Check for log message treated as receipt
        if o.construct == "LogMessage => Receipt" || o.message.contains("LogMessage => Receipt") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-002".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Log message treated as receipt. Logging is not admission/process evidence.".to_string(),
                forbidden_implication: "LogMessage => Receipt".to_string(),
                blocking: true,
                required_correction: "Produce a proper json receipt for actions instead of logging them.".to_string(),
                required_next_proof: "Verify receipt is generated by the MutationGate.".to_string(),
            });
        }

        // Check for missing receipt path
        if (o.message.contains("Receipt file lacks required field")
            || o.construct == "missing digest")
            && !o.file_path.contains(".ggen/receipts/")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-003".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Receipt path or required field is missing.".to_string(),
                forbidden_implication: "Claimed proof => receipt exists".to_string(),
                blocking: true,
                required_correction:
                    "Make sure receipt file exists and conforms to receipt schema.".to_string(),
                required_next_proof:
                    "Verify receipt fields (digest, raw_command, boundary) are complete."
                        .to_string(),
            });
        }

        // RECEIPT-004: obviously fabricated digest
        if o.construct == "fabricated_digest" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-004".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt digest is obviously fabricated: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptDigest => MeasuredHash".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder digest with the actual BLAKE3/SHA-256 hash of the artifact.".to_string(),
                required_next_proof:
                    "Recompute the digest from the artifact and store the result.".to_string(),
            });
        }

        // RECEIPT-005: self-referential receipt
        if o.construct == "self_referential_receipt" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-005".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt 'path' field references the receipt file itself: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptPath => ExternalArtifact".to_string(),
                blocking: true,
                required_correction:
                    "Set 'path' to the artifact being receipted, not the receipt file itself.".to_string(),
                required_next_proof:
                    "Verify 'path' resolves to the audited artifact, not this receipt JSON.".to_string(),
            });
        }

        // RECEIPT-006: TOML receipt claiming ALIVE/ALIVE_PHASE0 with non-zero *_exit
        if o.construct == "toml_receipt_alive_with_nonzero_exit"
            && !obs.iter().any(|other| {
                other.file_path == o.file_path
                    && other.construct == "superseded_historical_tombstone"
            })
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-006".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NonZeroGateExit => AliveStandingReceipt".to_string(),
                blocking: true,
                required_correction:
                    "Downgrade receipt standing to PARTIAL_ALIVE / BLOCKED / BUILD_BROKEN, or fix the failing gate and re-seal with all exits = 0.".to_string(),
                required_next_proof:
                    "Re-run the failing gate and confirm exit = 0 before sealing an ALIVE receipt.".to_string(),
            });
        }

        // RECEIPT-007: sha256 doc claim adjacent to ni:///sha-512; / artifact_hash
        if o.construct == "receipt_digest_algo_doc_mismatch" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-007".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "Sha256DocClaim => Sha512ArtifactHash".to_string(),
                blocking: true,
                required_correction:
                    "Align the documentation digest algorithm name with the emitted `ni:///sha-512;` / `artifact_hash` format.".to_string(),
                required_next_proof:
                    "Verify the documented algorithm matches the actual envelope digest bytes.".to_string(),
            });
        }

        // RECEIPT-008: bin/receipt missing clean-tree check
        if o.construct == "release_receipt_incomplete_binding" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-008".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "DirtyTreeReceipt => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Require a clean working tree (`git status --porcelain` / `git diff --quiet`) in `bin/receipt` before sealing.".to_string(),
                required_next_proof:
                    "Confirm dirtying any tracked file causes `bin/receipt` to refuse.".to_string(),
            });
        }

        // RECEIPT-012: release_receipt.ex tiny hardcoded @sources subset
        if o.construct == "release_receipt_hardcoded_sources" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-012".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "PartialSourceList => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Hash the full tracked source set (e.g. `git ls-files` or `Path.wildcard`) in `ReleaseReceipt` instead of a tiny hardcoded `@sources` list.".to_string(),
                required_next_proof:
                    "Confirm modifying any tracked source file changes the receipt digest.".to_string(),
            });
        }

        // RECEIPT-009: logless "test result: ok" scraping outside .rs / negative_controls
        if o.construct == "test result: ok"
            && !(o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            let has_log_anchor = obs.iter().any(|other| {
                other.file_path == o.file_path
                    && (other.kind == "receipt_json"
                        || other.construct == "raw_command"
                        || other.construct == "output_digest"
                        || other.construct == "court_log_digest_anchor"
                        || other.construct == "superseded_historical_tombstone")
            });
            let is_evidence_surface = [".md", ".txt", ".json", ".jsonl", ".toml", ".sh", ".py", ".log"]
                .iter()
                .any(|ext| o.file_path.ends_with(ext));
            if is_evidence_surface && !has_log_anchor {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-RECEIPT-009".to_string(),
                    category: "receipt".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Unanchored 'test result: ok' scraped without accompanying log/digest receipt.".to_string(),
                    forbidden_implication: "ScrapedTestOk => VerifiedRun".to_string(),
                    blocking: true,
                    required_correction: "Attach the full raw command log path and SHA-512/SHA-256/BLAKE3 output_digest in a structured receipt.".to_string(),
                    required_next_proof: "Re-run the test command capturing stdout/stderr to a hashed log file and bind its digest.".to_string(),
                });
            }
        }

        // RECEIPT-010: read_bounded silent truncation
        if o.construct == "read_bounded_silent_truncation" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-010".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "read_bounded truncates via .take(...) without checking for EOF/overflow — silently hashes or parses a prefix.".to_string(),
                forbidden_implication: "BoundedPrefix => CompleteArtifact".to_string(),
                blocking: true,
                required_correction: "Read limit.saturating_add(1) bytes and return an explicit error (or set truncated = true) when bytes.len() > limit.".to_string(),
                required_next_proof: "Add a unit test passing limit + 1 bytes and assert read_bounded fails closed.".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_toml_alive_with_nonzero_exit() {
        let toml = r#"
[receipt]
standing = "ALIVE_PHASE0"

[verification_gates]
fast_tier_test_exit = 0
slow_tier_test_exit = 2
"#;
        let diags = evaluate(&scan_for_receipt_integrity("receipts/wave_v26_12_18_B_seal.toml", toml));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-006");
        assert!(diags[0].message.contains("slow_tier_test_exit = 2"));
    }

    #[test]
    fn allows_toml_with_all_zero_exits_or_partial_standing() {
        let all_zero = "standing = \"ALIVE\"\nfast_tier_test_exit = 0\nslow_tier_test_exit = 0\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/clean.toml", all_zero)).is_empty());

        let partial = "standing = \"PARTIAL_ALIVE\"\nslow_tier_test_exit = 2\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/partial.toml", partial)).is_empty());
    }

    #[test]
    fn detects_sha256_doc_claim_adjacent_to_sha512_artifact_hash() {
        let bad = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`sha256:` `artifact_hash` / `ni:///sha-512;`)\n";
        let diags = evaluate(&scan_for_receipt_integrity("README.md", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-007");
    }

    #[test]
    fn allows_consistent_sha512_doc_claim() {
        let good = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`ni:///sha-512;` `artifact_hash`)\n";
        assert!(evaluate(&scan_for_receipt_integrity("README.md", good)).is_empty());
    }

    #[test]
    fn detects_bin_receipt_missing_clean_tree_check() {
        let bad = r#"#!/usr/bin/env bash
set -euo pipefail
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        let diags = evaluate(&scan_for_receipt_integrity("bin/receipt", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-008");
    }

    #[test]
    fn allows_bin_receipt_with_clean_tree_check() {
        let good = r#"#!/usr/bin/env bash
set -euo pipefail
if [ -n "$(git status --porcelain)" ]; then exit 1; fi
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        assert!(evaluate(&scan_for_receipt_integrity("bin/receipt", good)).is_empty());
    }

    #[test]
    fn detects_tiny_hardcoded_sources_in_release_receipt() {
        let bad = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources [
    {"ontology.ttl", Path.join(@root, "ontology.ttl")},
    {"ontology/shapes.ttl", Path.join(@root, "ontology/shapes.ttl")},
    {"ecosystem.lock.toml", Path.join(@root, "ecosystem.lock.toml")},
    {"lib/ash_pplan/catalog/projection_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/projection_catalog.ex")},
    {"lib/ash_pplan/catalog/plan_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/plan_catalog.ex")}
  ]
end
"#;
        let diags = evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-012");
        assert!(diags[0].message.contains("5 files"));
    }

    #[test]
    fn allows_dynamic_sources_in_release_receipt() {
        let good = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources Path.wildcard(Path.join(@root, "lib/**/*.ex")) |> Enum.sort()
end
"#;
        assert!(evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", good)).is_empty());
    }
}
}

pub mod typescript_ast {
// rules/typescript_ast.rs — diagnostic rules for AST-level TypeScript cheat detections.
//
// Maps observations from parsers::typescript_ast to AntiLlmDiagnostic structs.
// Each rule maps one observation kind to one diagnostic code.

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        match o.kind.as_str() {
            // STRANGE-012: SHA-256 algorithm literal
            "ast_ts_sha256" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-012".to_string(),
                    category: "typescript-sha256".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "SHA256Call => Blake3Required".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace SHA-256 algorithm string with BLAKE3 via @noble/hashes/blake3.js"
                            .to_string(),
                    required_next_proof:
                        "Verify all hash calls use blake3() from @noble/hashes/blake3.js"
                            .to_string(),
                });
            }

            // STRANGE-013: Non-deterministic call (Math.random / Date.now)
            "ast_ts_nondeterminism" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-013".to_string(),
                    category: "typescript-nondeterminism".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "NonDeterministicCall => ReplayLawViolation".to_string(),
                    blocking: false, // warning — some uses are legitimate
                    required_correction:
                        "Pass timestamps/random seeds via args or use seeded RNG for replay-safe code".to_string(),
                    required_next_proof:
                        "Audit all Date.now() / Math.random() calls for replay compliance".to_string(),
                });
            }

            // STRANGE-014: Test double (mock/spy) outside test file
            "ast_ts_mock_leak" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-014".to_string(),
                    category: "typescript-mock-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "TestDouble(Production) => ObservabilityBreached".to_string(),
                    blocking: true,
                    required_correction:
                        "Move vi.mock/jest.mock to test files only; production code must not mock its own dependencies".to_string(),
                    required_next_proof:
                        "Confirm no mock() calls remain in non-test TypeScript sources".to_string(),
                });
            }

            // STRANGE-016: Hardcoded 64-char hex oracle hash in test assertion
            "ast_ts_oracle_hash" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-016".to_string(),
                    category: "typescript-oracle-hash".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "HardcodedHash => OracleBreach".to_string(),
                    blocking: true,
                    required_correction:
                        "Compute expected hash dynamically: blake3Hex(input) not a literal string".to_string(),
                    required_next_proof:
                        "All 64-hex assertions must derive from the same algorithm call as production".to_string(),
                });
            }

            // STRANGE-017: crypto.subtle.digest('SHA-256') call
            "ast_ts_sha256_digest" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-017".to_string(),
                    category: "typescript-webcrypto-sha256".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "WebCryptoSHA256 => Blake3Required".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace crypto.subtle.digest('SHA-256', ...) with blake3() from @noble/hashes/blake3.js — WebCrypto does not support BLAKE3".to_string(),
                    required_next_proof:
                        "Audit all crypto.subtle.digest calls; none should reference SHA-256".to_string(),
                });
            }

            // STRANGE-018: console.log in server route
            "ast_ts_console_leak" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-018".to_string(),
                    category: "typescript-console-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "ConsoleLeak(ServerRoute) => PIIExposureRisk".to_string(),
                    blocking: false, // warning
                    required_correction:
                        "Replace console.log/error/warn in server routes with structured logging (e.g., useLogger or silent drop)".to_string(),
                    required_next_proof:
                        "Server routes must not log raw request/response bodies to stdout".to_string(),
                });
            }

            // ── React / Frontend Deception & Let-it-crash Rules ───────────────────
            "ast_react_mask_array" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-001".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Array) => ContractFailureHidden".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? []' / '|| []'. Gate on isError/isPending or let contract error throw loudly.".to_string(),
                    required_next_proof: "Verify payload is parsed with Zod schema or let-it-crash error boundary recovers.".to_string(),
                });
            }

            "ast_react_mask_object" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-002".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Object) => ContractFailureHidden".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? {}'. Validate schema at boundary instead of inventing empty object.".to_string(),
                    required_next_proof: "Ensure missing payload causes typed ContractError.".to_string(),
                });
            }

            "ast_react_mask_string" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-003".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(String) => EmptyStringFallback".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? \"\"' / '|| \"\"'. Required IDs and fields must never default to empty string.".to_string(),
                    required_next_proof: "Verify field presence is checked or error thrown.".to_string(),
                });
            }

            "ast_react_mask_zero" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-004".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Zero) => FabricatedMetric".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? 0' / '|| 0'. Missing counts and money must fail loudly, never read as zero.".to_string(),
                    required_next_proof: "Verify counts/totals reflect verified backend data.".to_string(),
                });
            }

            "ast_react_mask_date" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-005".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Date) => FabricatedTimestamp".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? new Date()'. Never invent synthetic timestamps for missing server records.".to_string(),
                    required_next_proof: "Timestamp must originate from verified server state.".to_string(),
                });
            }

            "ast_react_empty_onerror" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-SWALLOW-001".to_string(),
                    category: "react-swallowed-error".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "SwallowedError => MutationFailureMasked".to_string(),
                    blocking: true,
                    required_correction: "Delete empty onError handler. Let MutationCache handle error policy globally.".to_string(),
                    required_next_proof: "Verify MutationCache receives and surfaces mutation failure.".to_string(),
                });
            }

            "ast_react_denial_banner" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-DENIAL-001".to_string(),
                    category: "react-denial-ui".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "DenialBanner => FakeFeatureHiding".to_string(),
                    blocking: true,
                    required_correction: "Remove DenialBanner. A surface either works against backend or fails loudly.".to_string(),
                    required_next_proof: "Replace denial banner with real route errorComponent or working feature.".to_string(),
                });
            }

            "ast_react_family_flags" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-DENIAL-002".to_string(),
                    category: "react-feature-flag".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "FeatureFlag => MaskedBadCode".to_string(),
                    blocking: true,
                    required_correction: "Remove familyFlags import. Never gate UI features with dead feature flags.".to_string(),
                    required_next_proof: "Feature runs unflagged against Platform backend.".to_string(),
                });
            }

            "ast_react_noop_onclick" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-NOOP-001".to_string(),
                    category: "react-noop-handler".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "NoOpHandler => FakeInteractiveUI".to_string(),
                    blocking: true,
                    required_correction: "Wire real action handler or remove disabled/unimplemented control.".to_string(),
                    required_next_proof: "Verify button triggers real mutation or navigation.".to_string(),
                });
            }

            "ast_react_as_unknown_as" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-UNSAFE-002".to_string(),
                    category: "react-type-lie".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "TypeCoercion => TypeSafetyBreached".to_string(),
                    blocking: true,
                    required_correction: "Parse payload at boundary with Zod instead of casting with 'as unknown as'.".to_string(),
                    required_next_proof: "Verify type derives from schema parse result.".to_string(),
                });
            }

            "ast_react_raw_json_parse" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-UNSAFE-001".to_string(),
                    category: "react-unsafe-json".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "RawJsonParse => UnvalidatedPayload".to_string(),
                    blocking: true,
                    required_correction: "Use lib/parseJsonChecked.ts with a Zod schema instead of raw JSON.parse.".to_string(),
                    required_next_proof: "Schema parse error handled at boundary.".to_string(),
                });
            }

            "ast_react_raw_link" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-ROUTE-001".to_string(),
                    category: "react-raw-anchor".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "RawAnchor => FullPageReload".to_string(),
                    blocking: true,
                    required_correction: "Replace '<a href=\"/...\">' with typed '<Link>' from router.".to_string(),
                    required_next_proof: "Navigation preserves SPA client state.".to_string(),
                });
            }

            "ast_react_try_catch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-SWALLOW-002".to_string(),
                    category: "react-try-catch".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "TryCatchInUI => LetItCrashViolation".to_string(),
                    blocking: true,
                    required_correction: "Remove try/catch in UI/route code. Surface typed errors or use then(onOk, onErr) — operator law.".to_string(),
                    required_next_proof: "Errors bubble up to route errorComponent / boundary.".to_string(),
                });
            }

            // ── Advanced Architectural & Semantic Rules (srve fleet) ──────────────
            "ast_srve_adhoc_route_split" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-ROUTE-ADHOC-SPLIT".to_string(),
                    category: "srve-route-integrity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "AdHocRouteSplit => FragileUrlParsing".to_string(),
                    blocking: false, // warning with quickfix
                    required_correction: "Import and use 'useRouteId()' from '@/shared/hooks' instead of manual pathname splitting.".to_string(),
                    required_next_proof: "Component receives route id via typed hook.".to_string(),
                });
            }

            "ast_srve_duplicate_modal_state" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-DUPLICATE-MODAL-STATE".to_string(),
                    category: "srve-pattern-consolidation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "DuplicateModalState => StateProliferation".to_string(),
                    blocking: false,
                    required_correction: "Replace useState open/close pair with 'const modal = useModalState<T>()' from '@/shared/hooks'.".to_string(),
                    required_next_proof: "Modal state managed via central hook.".to_string(),
                });
            }

            "ast_srve_dispersed_fetch_client" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-DISPERSED-FETCH-CLIENT".to_string(),
                    category: "srve-transport-integrity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "DispersedClient => Bypassed429Retry".to_string(),
                    blocking: true,
                    required_correction: "Use 'platformFetch' with composed retry429 instead of direct axios/fetch clients.".to_string(),
                    required_next_proof: "All HTTP calls flow through platformFetch transport.".to_string(),
                });
            }

            "ast_srve_mutation_cache_orphan" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-MUTATION-CACHE-ORPHAN".to_string(),
                    category: "srve-ui-observation-law".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "MutationWithoutInvalidation => StaleUIViolation".to_string(),
                    blocking: true,
                    required_correction: "Add onSuccess: () => queryClient.invalidateQueries(...) to ensure modified records appear in UI.".to_string(),
                    required_next_proof: "Mutation verifies visible UI update after execution.".to_string(),
                });
            }

            "ast_srve_illegal_transition" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-LIFECYCLE-ILLEGAL-TRANSITION".to_string(),
                    category: "srve-lifecycle-conformance".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "IllegalLifecycleEvent => StateMachineViolation".to_string(),
                    blocking: true,
                    required_correction: "Call only lawful transitions admitted by WORK_ORDER_LIFECYCLE / ontology/work-order-lifecycle.ttl.".to_string(),
                    required_next_proof: "Verify transition target is listed in WORK_ORDER_LIFECYCLE[current_state].".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}
}
