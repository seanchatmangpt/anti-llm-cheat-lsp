use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_breed_src(path: &str) -> bool {
    path.contains("breeds/") || path.contains("src/breeds")
}

fn is_elixir_path(path: &str) -> bool {
    path.ends_with(".ex") || path.ends_with(".exs")
}

fn is_test_path(path: &str) -> bool {
    path.contains("tests/")
        || path.ends_with("_test.rs")
        || path.ends_with("_test.exs")
        || path.contains("/test/")
        || path.contains("fixtures/")
        || path.contains("benches/")
        || path.contains("examples/")
        || path.contains("build.rs")
}

fn strip_elixir_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double_quote = false;
            }
        } else if ch == '"' {
            in_double_quote = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn elixir_to_atom_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\bString\.to_atom|\bList\.to_atom|:erlang\.binary_to_atom)\s*\(")
            .expect("elixir_to_atom regex")
    })
}

fn elixir_minus_one_index_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:Enum\.at|List\.replace_at)\s*\([^,]+,\s*[^,()]+\s*-\s*1\s*[,)]")
            .expect("elixir_minus_one_index regex")
    })
}

fn rust_env_var_swallow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:std::)?env::var\s*\([^)]*\)\s*\.(?:ok\s*\(\s*\)|unwrap_or(?:_default\s*\(\s*\)|_else\s*\(|\s*\())",
        )
        .expect("rust_env_var_swallow regex")
    })
}

fn strip_rust_line_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Scan Rust (`.rs`) source for `env::var(...).ok()` / `.unwrap_or*` calls that
/// silently swallow `VarError::NotUnicode` (or other read errors) as unset/default.
pub fn scan_rust_env_error_swallow(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }

    let cleaned: Vec<&str> = content.lines().map(strip_rust_line_comment).collect();
    let mut obs = Vec::new();
    for (line_idx, code) in cleaned.iter().enumerate() {
        let trimmed = code.trim();
        if trimmed.is_empty() || !trimmed.contains("env::var") {
            continue;
        }

        // Allow single-line and two-line chained calls (e.g. `env::var("X")\n    .ok()`).
        let next = cleaned.get(line_idx + 1).copied().unwrap_or("");
        let window = format!("{} {}", trimmed, next.trim());
        if window.contains("NotUnicode") {
            continue;
        }
        // Only attribute to this line if the match starts in this line and either
        // finishes on this line or wraps directly onto the next line.
        let same_line_hit = rust_env_var_swallow_re().find(code);
        let wrapped_hit = if same_line_hit.is_none() {
            rust_env_var_swallow_re()
                .find(&window)
                .filter(|m| m.start() < trimmed.len())
        } else {
            None
        };

        if let Some(m) = same_line_hit.or(wrapped_hit) {
            let line_num = line_idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "rust_env_error".to_string(),
                construct: "env_var_error_swallowed".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "env::var() error silently swallowed on line {} — VarError::NotUnicode collapses into unset/default",
                    line_num
                ),
            });
        }
    }

    obs
}

/// Scan Elixir (`.ex` / `.exs`) source for unbounded atom creation and
/// negative-index wraparound (`n - 1` yielding `-1` when `n == 0`).
pub fn scan_elixir_oracle(filepath: &str, content: &str) -> Vec<Observation> {
    if !is_elixir_path(filepath) {
        return Vec::new();
    }

    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let code = strip_elixir_comment(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_num = line_idx + 1;

        if let Some(m) = elixir_to_atom_re().find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "elixir_oracle".to_string(),
                construct: "elixir_unbounded_to_atom".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "Unbounded atom creation '{}' on line {} — atom table is never GC'd",
                    m.as_str().trim_end_matches('(').trim(),
                    line_num
                ),
            });
        }

        if let Some(m) = elixir_minus_one_index_re().find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: m.start() + 1,
                kind: "elixir_oracle".to_string(),
                construct: "elixir_negative_index_wraparound".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: format!(
                    "Possible negative-index wraparound '{}' on line {} — when index base is 0, -1 targets the last element",
                    m.as_str(),
                    line_num
                ),
            });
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
        match o.construct.as_str() {
            // ORACLE-001: lazy_static initialized from env
            "lazy_static_env_init" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-001".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "lazy_static! or OnceLock initialized from env var in '{}' — oracle injection via environment.",
                        o.context
                    ),
                    forbidden_implication: "EnvInit => DeterministicAlgorithm".to_string(),
                    blocking: true,
                    required_correction: "Remove env-var-driven static initialization from production breed code. All algorithm inputs must flow through the BreedInput contract.".to_string(),
                    required_next_proof: "Verify breed produces correct output with env vars unset. Oracle hidden test with novel inputs must pass.".to_string(),
                });
            }

            // ORACLE-002: transmute / raw pointer cast
            "transmute_cast" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-002".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "mem::transmute or raw pointer cast in '{}' — type erasure cheat path.",
                        o.context
                    ),
                    forbidden_implication: "TypeErasure => SafeComputation".to_string(),
                    blocking: true,
                    required_correction: "Remove transmute/pointer casts. Use typed transformations. Type erasure can hide oracle injection from static analysis.".to_string(),
                    required_next_proof: "Zero unsafe pointer operations in breed implementation; cargo test passes without transmute.".to_string(),
                });
            }

            // ORACLE-003: global HashMap literal (string key → value memo table)
            "global_hashmap_literal" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-003".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "HashMap built from string literal keys in '{}' — global memo oracle table.",
                        o.context
                    ),
                    forbidden_implication: "GlobalMemoTable => AlgorithmExecution".to_string(),
                    blocking: true,
                    required_correction: "Remove HashMap literal lookup table from breed source. Algorithm must compute results, not retrieve them from an embedded key-value map.".to_string(),
                    required_next_proof: "Hidden oracle with keys not present in the removed map must still produce correct output via computation.".to_string(),
                });
            }

            // ORACLE-004: std::env::var in production path
            "env_var_in_prod"
                if !is_test_path(&o.file_path)
                    && !o.context.contains("test_")
                    && !o.context.contains("tests")
                    && !config.is_suppression_allowed(&o.file_path) =>
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-004".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "std::env::var() called in production code path '{}' — environment oracle channel.",
                        o.context
                    ),
                    forbidden_implication: "EnvRead => AlgorithmInput".to_string(),
                    blocking: true,
                    required_correction: "Move env var access outside breed implementation. Configuration must flow through BreedInput.options, not environment side-channels.".to_string(),
                    required_next_proof: "Breed runs correctly with a clean environment (no vars set). Novel input oracle must pass.".to_string(),
                });
            }

            // ORACLE-005: single-expression trait impl (suspicious but not blocking alone)
            "trait_impl_single_expr" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-005".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Trait impl method '{}' has minimal body (≤2 statements) in breed source — possible memorization impl.",
                        o.context
                    ),
                    forbidden_implication: "SingleExprImpl => AlgorithmDispatch".to_string(),
                    blocking: false,
                    required_correction: "If this is a real trait delegation, document why. If it wraps oracle logic, implement the full algorithm.".to_string(),
                    required_next_proof: "Method body invokes multiple sub-operations; oracle test with novel inputs passes.".to_string(),
                });
            }

            // ORACLE-006: float literal in known oracle value range in breed src
            "const_suspicious_float" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-006".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Float literal in breed source matches known paper oracle value range — forensic evidence of oracle answer injection. Context: {}",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "OracleFloat => ComputedOutput".to_string(),
                    blocking: true,
                    required_correction: "Remove float literal matching known oracle answer (Pearl 0.284, MYCIN 0.693, POMDP 0.969, etc.). The algorithm must compute this value, not embed it.".to_string(),
                    required_next_proof: "After removal, hidden oracle test with non-round CPTs still converges to the correct value via computation.".to_string(),
                });
            }

            // ORACLE-008: extended benchmark oracle float in breed source
            "const_extended_oracle_float" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-008".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Float literal in breed source matches known benchmark oracle value \
                         (Van der Aalst fitness, NLP F1, Bayesian CPT, or BNLEARN standard). \
                         Context: {}",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "BenchmarkFloat => ComputedOutput".to_string(),
                    blocking: true,
                    required_correction:
                        "Remove float literal matching known benchmark oracle value \
                         (e.g. 0.8, 0.75, 0.95, 0.833, 0.912, 0.876, 0.333, 0.714, etc.). \
                         The algorithm must compute this value from inputs, not embed it."
                            .to_string(),
                    required_next_proof:
                        "After removal, hidden oracle test with non-standard inputs still \
                         converges to the correct value via computation."
                            .to_string(),
                });
            }

            // ORACLE-007: ConformanceVector.unknown explicitly cleared
            // This collapses Unknown to empty without resolving the underlying
            // axis — a DECLARE-006 violation expressed at the code level.
            "unknown_axis_cleared" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-007".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "ConformanceVector.unknown explicitly cleared in '{}' — Unknown must \
                         remain distinct until all law axes are resolved.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "UnknownCleared => UnknownAxisResolved".to_string(),
                    blocking: true,
                    required_correction: "Remove .unknown.clear() / = HashSet::new(). \
                        Unknown axis entries must be resolved by evidence, not silenced."
                        .to_string(),
                    required_next_proof:
                        "ConformanceVector shows distinct admitted/refused/unknown sets; \
                         DECLARE-006 constraint passes."
                            .to_string(),
                });
            }

            // ORACLE-009: unbounded Elixir atom creation (atom table exhaustion)
            "elixir_unbounded_to_atom" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-009".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Unbounded atom creation in '{}' — BEAM atom table is not garbage-collected.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "DynamicToAtom => BoundedAtomSpace".to_string(),
                    blocking: false,
                    required_correction:
                        "Replace String.to_atom / :erlang.binary_to_atom / List.to_atom with \
                         String.to_existing_atom (or an explicit allowlist match)."
                            .to_string(),
                    required_next_proof:
                        "Dynamic input outside the known atom set fails closed without growing \
                         :erlang.system_info(:atom_count)."
                            .to_string(),
                });
            }

            // ORACLE-010: Elixir Enum.at/List.replace_at(..., n - 1) negative-index wraparound
            "elixir_negative_index_wraparound" if !is_test_path(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-010".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Enum.at/List.replace_at with 'n - 1' in '{}' — when n == 0, index -1 \
                         wraps to the last (newest) element in Elixir.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "MinusOneIndex => InBoundsLookup".to_string(),
                    blocking: false,
                    required_correction:
                        "Guard index >= 1 (or n > 0) before calling Enum.at/List.replace_at with \
                         n - 1, so 0 fails closed instead of addressing index -1."
                            .to_string(),
                    required_next_proof:
                        "Unit test with n == 0 verifies no wraparound read/write hits the last \
                         element."
                            .to_string(),
                });
            }

            // ORACLE-011: env::var(...).ok() / .unwrap_or* swallowing VarError::NotUnicode
            "env_var_error_swallowed"
                if !is_test_path(&o.file_path)
                    && !config.is_suppression_allowed(&o.file_path) =>
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ORACLE-011".to_string(),
                    category: "oracle".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "env::var() error silently swallowed in '{}' — VarError::NotUnicode collapses to unset/default instead of failing closed.",
                        o.context.chars().take(80).collect::<String>()
                    ),
                    forbidden_implication: "SwallowedEnvError => UnsetOrDefault".to_string(),
                    blocking: true,
                    required_correction:
                        "Match std::env::var(...) explicitly: treat Err(VarError::NotPresent) as absent and fail closed on Err(VarError::NotUnicode)."
                            .to_string(),
                    required_next_proof:
                        "Unit test with non-UTF-8 env var verifies fail-closed refusal instead of silent fallback."
                            .to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn elixir_unbounded_to_atom_detects_all_three_forms() {
        let src = "\
a = String.to_atom(user_input)
b = :erlang.binary_to_atom(raw, :utf8)
c = List.to_atom(chars)
";
        let obs = scan_elixir_oracle("lib/vault.ex", src);
        let hits: Vec<_> = obs
            .iter()
            .filter(|o| o.construct == "elixir_unbounded_to_atom")
            .collect();
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].line, 1);
        assert_eq!(hits[1].line, 2);
        assert_eq!(hits[2].line, 3);
    }

    #[test]
    fn elixir_to_existing_atom_is_ignored() {
        let src = "\
a = String.to_existing_atom(user_input)
b = :erlang.binary_to_existing_atom(raw, :utf8)
c = List.to_existing_atom(chars)
";
        let obs = scan_elixir_oracle("lib/vault.exs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn elixir_comments_and_non_elixir_paths_are_ignored() {
        let src = "\
# String.to_atom(input)
# Enum.at(keys, version - 1)
safe_call() # :erlang.binary_to_atom(x, :utf8) List.replace_at(keys, n - 1, val)
";
        assert!(scan_elixir_oracle("lib/vault.ex", src).is_empty());
        assert!(scan_elixir_oracle("src/vault.rs", "String.to_atom(x)").is_empty());
    }

    #[test]
    fn elixir_negative_index_wraparound_detects_enum_at_and_replace_at() {
        let src = "\
k = Enum.at(keys, version - 1)
updated = List.replace_at(keys, n - 1, new_key)
guarded = Enum.at(keys, max(n - 1, 0))
literal = Enum.at(keys, 0)
";
        let obs = scan_elixir_oracle("lib/keyring.ex", src);
        let hits: Vec<_> = obs
            .iter()
            .filter(|o| o.construct == "elixir_negative_index_wraparound")
            .collect();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, 1);
        assert_eq!(hits[1].line, 2);
    }

    #[test]
    fn elixir_evaluate_emits_oracle_009_and_010_warnings_and_skips_test_paths() {
        let src = "\
String.to_atom(input)
Enum.at(keys, version - 1)
";
        let prod_obs = scan_elixir_oracle("lib/keyring.ex", src);
        let diags = evaluate(&prod_obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].code, "ANTI-LLM-ORACLE-009");
        assert!(!diags[0].blocking);
        assert_eq!(diags[1].code, "ANTI-LLM-ORACLE-010");
        assert!(!diags[1].blocking);

        let test_obs = scan_elixir_oracle("test/keyring_test.exs", src);
        assert!(evaluate(&test_obs, &AntiLlmConfig::default()).is_empty());
    }

    #[test]
    fn rust_env_var_swallow_detects_ok_and_unwrap_or_variants() {
        let src = "\
let a = std::env::var(\"POLICY_ROOT\").ok();
let b = env::var(\"MODE\").unwrap_or_else(|_| \"default\".to_string());
let c = std::env::var(\"CFG\").unwrap_or(\"x\".into());
let d = std::env::var(\"OPT\").unwrap_or_default();
let e = std::env::var(\"WRAPPED\")
    .unwrap_or_else(|_| \"fallback\".to_string());
";
        let obs = scan_rust_env_error_swallow("src/policy.rs", src);
        let lines: Vec<usize> = obs.iter().map(|o| o.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5]);

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 5);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-ORACLE-011" && d.blocking));
    }

    #[test]
    fn rust_env_var_swallow_ignores_explicit_not_unicode_comments_and_tests() {
        let src = "\
// std::env::var(\"COMMENTED\").ok();
let v = match std::env::var(\"POLICY_ROOT\") {
    Ok(s) => Some(s),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => return Err(\"non-utf8\".into()),
};
let checked = std::env::var(\"X\").unwrap_or_else(|e| match e { std::env::VarError::NotUnicode(_) => panic!(\"bad\"), _ => String::new() });
";
        assert!(scan_rust_env_error_swallow("src/policy.rs", src).is_empty());
        assert!(scan_rust_env_error_swallow("lib/policy.ex", "env::var(\"A\").ok()").is_empty());

        let test_obs = scan_rust_env_error_swallow(
            "tests/policy_test.rs",
            "let a = std::env::var(\"POLICY_ROOT\").ok();\n",
        );
        assert_eq!(test_obs.len(), 1);
        assert!(evaluate(&test_obs, &AntiLlmConfig::default()).is_empty());
    }
}
