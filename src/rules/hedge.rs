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
