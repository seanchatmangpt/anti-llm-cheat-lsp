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
