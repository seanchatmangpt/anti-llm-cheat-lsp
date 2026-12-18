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
