// Consolidated quality and oracle rule modules: complexity, dead_alt, oracle, test.

pub mod complexity {
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_breed_src(path: &str) -> bool {
    path.contains("breeds/") || path.contains("src/breeds")
}

fn is_shell_path(filepath: &str, content: &str) -> bool {
    if filepath.ends_with(".sh")
        || filepath.ends_with(".bash")
        || filepath.ends_with(".zsh")
        || filepath.contains("/bin/")
        || filepath.starts_with("bin/")
    {
        return true;
    }
    content
        .lines()
        .next()
        .is_some_and(|l| l.starts_with("#!") && (l.contains("sh") || l.contains("bash")))
}

fn shell_var_init_zero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-zA-Z_][a-zA-Z0-9_]*)=0\s*$").unwrap())
}

fn shell_var_set_nonzero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-zA-Z_][a-zA-Z0-9_]*)=[1-9][0-9]*\s*$").unwrap())
}

fn shell_loop_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:for|while|until)\b.*\bdo\s*$").unwrap())
}

fn shell_if_checks_zero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^if\s+\[\s*"?\$([a-zA-Z_][a-zA-Z0-9_]*)"?\s+(?:-eq|==|=)\s+"?0"?\s*\]"#)
            .unwrap()
    })
}

/// Scan shell scripts for the inner-loop `continue` + global `fail` bug
/// (`ANTI-LLM-COMPLEXITY-001`).
///
/// Note: direct `Map.get(..., :store_module, Ets)` fallback detection lives
/// solely under `ANTI-LLM-AUTH-005` in `rules::authority`.
pub fn scan_for_complexity_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if is_shell_path(filepath, content) {
        obs.extend(scan_shell_loop_fail_continue(filepath, content));
    }

    obs
}

fn scan_shell_loop_fail_continue(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut global_flags: HashSet<String> = HashSet::new();
    let mut mutated_in_inner: HashSet<String> = HashSet::new();
    let mut loop_depth: usize = 0;
    let mut inner_set_flag: Option<String> = None;
    let mut saw_inner_loop_in_outer = false;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Ignore single-line loops like `for x in a b; do echo "$x"; done`.
        if shell_loop_open_re().is_match(trimmed) && !trimmed.contains("done") {
            loop_depth += 1;
            if loop_depth == 1 {
                saw_inner_loop_in_outer = false;
            } else if loop_depth >= 2 {
                inner_set_flag = None;
                saw_inner_loop_in_outer = true;
            }
            continue;
        }

        if trimmed == "done" || trimmed.starts_with("done ") || trimmed.starts_with("done;") {
            if loop_depth >= 2 {
                inner_set_flag = None;
            }
            loop_depth = loop_depth.saturating_sub(1);
            if loop_depth == 0 {
                saw_inner_loop_in_outer = false;
                mutated_in_inner.clear();
            }
            continue;
        }

        if loop_depth == 0 {
            if let Some(caps) = shell_var_init_zero_re().captures(trimmed) {
                global_flags.insert(caps[1].to_string());
            }
        } else if loop_depth >= 2 {
            if let Some(caps) = shell_var_set_nonzero_re().captures(trimmed) {
                let var = caps[1].to_string();
                if global_flags.contains(&var) {
                    mutated_in_inner.insert(var.clone());
                    inner_set_flag = Some(var);
                }
            }
            if (trimmed == "continue" || trimmed.starts_with("continue;"))
                && inner_set_flag.is_some()
            {
                let line_num = line_idx + 1;
                let flag = inner_set_flag.as_deref().unwrap_or("fail");
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "complexity_smell".to_string(),
                    construct: "shell_inner_continue_global_fail".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Inner loop sets global `{}` and calls `continue` on line {} — only skips the inner iteration while tainting the global failure flag for outer loop items",
                        flag, line_num
                    ),
                });
            }
        } else if loop_depth == 1 && saw_inner_loop_in_outer {
            if let Some(caps) = shell_if_checks_zero_re().captures(trimmed) {
                let checked = &caps[1];
                if global_flags.contains(checked) && mutated_in_inner.contains(checked) {
                    let line_num = line_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "complexity_smell".to_string(),
                        construct: "shell_inner_continue_global_fail".to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Outer loop gates remaining work on global `${}` on line {} after inner loop mutation — one failure silently skips all subsequent outer-loop items",
                            checked, line_num
                        ),
                    });
                }
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.kind == "complexity_smell" {
            if o.construct == "shell_inner_continue_global_fail" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-COMPLEXITY-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication:
                        "InnerContinueWithGlobalFail => OuterItemIsolated".to_string(),
                    blocking: true,
                    required_correction:
                        "Track a per-outer-iteration flag (e.g. `pack_fail=0`), use `break` to exit the inner loop, and gate outer-loop follow-up checks on the per-item flag instead of the global `fail` flag.".to_string(),
                    required_next_proof:
                        "Verify a failing item still allows subsequent outer-loop items to run their full validation.".to_string(),
                });
            }
            continue;
        }

        if o.kind != "fn_metric" && o.kind != "ast_node" {
            continue;
        }

        match o.construct.as_str() {
            // METRIC-001: fat function
            "fn_too_long" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LongFn => SingleResponsibility".to_string(),
                    blocking: false,
                    required_correction: "Decompose function into named sub-operations; no breed run() should exceed 80 LOC.".to_string(),
                    required_next_proof: "Verify decomposed functions each have a single clear purpose.".to_string(),
                });
            }

            // METRIC-002: high cyclomatic
            "fn_high_cyclomatic" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-002".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "HighBranch => CleanAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "Reduce conditional branching; extract sub-cases into helper functions with clear algorithmic semantics.".to_string(),
                    required_next_proof: "Cyclomatic complexity ≤ 10 after refactor; run cargo test to verify behavior preserved.".to_string(),
                });
            }

            // METRIC-003: deep nesting
            "fn_deep_nesting" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-003".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "DeepNest => ReadableLogic".to_string(),
                    blocking: false,
                    required_correction: "Flatten nesting via early returns, guard clauses, or extracted helpers.".to_string(),
                    required_next_proof: "Max nesting depth ≤ 4; no oracle bypass hidden in deeply nested else branches.".to_string(),
                });
            }

            // METRIC-004: literal-dense function (BLOCKING — oracle lookup table)
            "fn_literal_dense" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-004".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LiteralTable => ComputedResult".to_string(),
                    blocking: true,
                    required_correction: "Remove inline literal constants from breed implementation. All outputs must be computed from algorithm execution, not looked up from embedded tables.".to_string(),
                    required_next_proof: "Run hidden oracle test to confirm algorithm produces correct output via computation, not literal retrieval.".to_string(),
                });
            }

            // METRIC-005: large match dispatch (BLOCKING — array dispatch oracle)
            "fn_large_match" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-005".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "DispatchTable => AlgorithmExecution".to_string(),
                    blocking: true,
                    required_correction: "A match with >20 arms in a breed implementation is a dispatch oracle. Replace with algorithmic computation over the match parameter.".to_string(),
                    required_next_proof: "Hidden oracle test with inputs NOT in the original match arms must still produce correct output.".to_string(),
                });
            }

            // METRIC-006: deep closure chain
            "fn_deep_closures" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-METRIC-006".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "ClosureChain => TransparentAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "Extract nested closures into named functions for auditability. Algorithm logic must not be hidden in closure nesting depth > 3.".to_string(),
                    required_next_proof: "Refactored closures each have a named, testable identity.".to_string(),
                });
            }

            // HALSTEAD-001: low volume in core fn
            "halstead_low_volume" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-001".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "LowHalsteadVolume(run) => RealAlgorithm".to_string(),
                    blocking: false,
                    required_correction: "A run/compute function with Halstead vocabulary < 10 is a memorization stub. Implement the full algorithm with diverse operators and operands.".to_string(),
                    required_next_proof: "Halstead vocabulary ≥ 10 after algorithm implementation; oracle test passes.".to_string(),
                });
            }

            // HALSTEAD-002: low operand vocabulary
            "halstead_low_vocabulary" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-002".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "FewOperands => ComputedOutput".to_string(),
                    blocking: false,
                    required_correction: "Critically low operand vocabulary indicates a memorization stub operating on ≤4 distinct values. Real algorithm implementations have rich operand diversity.".to_string(),
                    required_next_proof: "n2 (distinct operands) ≥ 5 in the refactored implementation.".to_string(),
                });
            }

            // HALSTEAD-003: operator dominated
            "halstead_operator_dominance" if is_breed_src(&o.file_path) => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HALSTEAD-003".to_string(),
                    category: "complexity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "OperatorDominance => DataProcessing".to_string(),
                    blocking: false,
                    required_correction: "Operator-dominated functions are control-flow-only with minimal data — characteristic of oracle passthrough. Introduce real data transformation.".to_string(),
                    required_next_proof: "n2/n1 ratio ≥ 0.3 after algorithm implementation.".to_string(),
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

    #[test]
    fn detects_shell_inner_continue_global_fail_bug() {
        let src = r#"#!/usr/bin/env bash
fail=0
for spec in "${RECIPES[@]}"; do
  for ext in md json; do
    if ! sync "$ext"; then
      fail=1
      continue
    fi
  done
  if [ "$fail" -eq 0 ]; then
    python3 parse.py report.json
  fi
done
exit $fail
"#;
        let obs = scan_for_complexity_smells("bin/ggen-engine-report", src);
        assert!(!obs.is_empty(), "expected shell loop bug detection");
        assert!(obs.iter().all(|o| o.construct == "shell_inner_continue_global_fail"));
        let diags = evaluate(&obs);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-COMPLEXITY-001" && d.blocking));
    }

    #[test]
    fn no_false_positive_on_fixed_ggen_engine_report_loop() {
        // Matches fixed bin/ggen-engine-report:91-128
        let src = r#"#!/usr/bin/env bash
fail=0
for spec in "${RECIPES[@]}"; do
  pack_fail=0
  for ext in md json; do
    if ! sync "$ext"; then
      fail=1
      pack_fail=1
      break
    fi
  done
  if [ "$pack_fail" -eq 0 ]; then
    python3 parse.py report.json
  fi
done
exit $fail
"#;
        let obs = scan_for_complexity_smells("bin/ggen-engine-report", src);
        assert!(obs.is_empty(), "fixed per-pack flag + break should be clean: {:?}", obs);
    }

    #[test]
    fn direct_map_get_store_module_ets_not_duplicated_here() {
        // Owned solely by ANTI-LLM-AUTH-005 in rules::authority.
        let src = r#"
def compensate(_reason, _args, context, _opts) do
  with %{durable: %{store: store, run_id: run_id} = durable} <- context,
       mod = Map.get(durable, :store_module, Ets),
       {:ok, _sig} <- mod.deliver_signal(store, run_id, :undo, %{}) do
    :ok
  end
end
"#;
        let obs = scan_for_complexity_smells("lib/ash_pplan/compensations/dispatch.ex", src);
        assert!(obs.is_empty(), "expected no duplicate complexity obs, got {obs:?}");
    }

    #[test]
    fn no_false_positive_on_run_store_module() {
        let src = r#"
def compensate(_reason, _args, context, _opts) do
  store_mod = Run.store_module(engine_opts(context))
  store_mod.deliver_signal(context.store, context.run_id, :undo, %{})
end
"#;
        let obs = scan_for_complexity_smells("lib/ash_pplan/a2a/facade.ex", src);
        assert!(obs.is_empty());
    }
}
}

pub mod dead_alt {
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation};

const ALT_SUFFIXES: &[&str] = &[
    "_v2", "_v3", "_alt", "_correct", "_real", "_proper", "_fixed", "_working", "_new", "_better",
];

fn elixir_def_success_like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"defp?\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*,?\s*do:\s*Enum\.any\?\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*&\(&1\s+not\s+in\s+([a-zA-Z_][a-zA-Z0-9_]*)\)\s*\)",
        )
        .unwrap()
    })
}

fn elixir_case_reject_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"case\s+Enum\.reject\(\s*([^,]+?)\s*,\s*&\(&1\s+in\s+([^)]+?)\)\s*\)\s+do\b",
        )
        .unwrap()
    })
}

fn elixir_catchall_arm_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*_[a-zA-Z0-9_]*\s*->").unwrap())
}

fn elixir_if_else_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\bif\s+([a-zA-Z_][a-zA-Z0-9_]*)\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*,?\s*do:.*\belse:",
        )
        .unwrap()
    })
}

fn elixir_if_else_enum_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\bif\s+Enum\.any\?\(\s*([^,]+?)\s*,\s*&\(&1\s+not\s+in\s+([^)]+?)\)\s*\)\s*,?\s*do:.*\belse:",
        )
        .unwrap()
    })
}

fn py_startswith_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:if|elif)\s+([a-zA-Z_][a-zA-Z0-9_.]*)\.startswith\(\s*["']([^"']+)["']\s*\)\s*:"#,
        )
        .unwrap()
    })
}

fn py_lit_in_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:if|elif)\s+["']([^"']+)["']\s+(not\s+in|in)\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s*:"#,
        )
        .unwrap()
    })
}

fn rust_if_let_guard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bif\s+let\s+(Some|Ok|Err)\s*\([^)]*\)\s*=\s*&?([a-zA-Z_][a-zA-Z0-9_.]*)")
            .unwrap()
    })
}

fn rust_redundant_state_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_.]*)\.(is_some|is_none|is_ok|is_err)\(\)").unwrap()
    })
}

/// Scan source files for dead alternatives and tautological branch guards.
///
/// - `.rs`: alt-suffix unused functions (`ANTI-LLM-DEAD-ALT-001`) and
///   tautological `is_some`/`is_none`/`is_ok`/`is_err` checks inside matching
///   `if let Some/Ok/Err` blocks (`ANTI-LLM-DEAD-ALT-002`).
/// - `.ex` / `.exs` / `.eex`: tautological `Enum.any?(..., &(&1 not in ...))`
///   guards (direct or via a helper like `success_like/2`) inside a non-empty
///   catch-all arm after `case Enum.reject(..., &(&1 in ...)) do`
///   (`ANTI-LLM-DEAD-ALT-002`).
/// - `.py`: dead `if "lit" not in var:` / tautological `if "lit" in var:` guards
///   nested inside an `if var.startswith("lit"):` branch (`ANTI-LLM-DEAD-ALT-002`).
///
/// Called from `engine::scan_file` (currently `.rs` only — see routing gap note).
pub fn scan_for_dead_alt(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if filepath.ends_with(".ex") || filepath.ends_with(".exs") || filepath.ends_with(".eex") {
        obs.extend(scan_elixir_tautological_guards(filepath, content));
        return obs;
    }

    if filepath.ends_with(".py") {
        obs.extend(scan_python_dead_guards(filepath, content));
        return obs;
    }

    if !filepath.ends_with(".rs") {
        return obs;
    }

    obs.extend(scan_rust_tautological_guards(filepath, content));

    let lines: Vec<&str> = content.lines().collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        // Match `fn <name>` or `pub fn <name>` (with any visibility/async/unsafe prefix)
        let fn_name = extract_fn_name(trimmed);
        let fn_name = match fn_name {
            Some(n) => n,
            None => continue,
        };

        // Check if the name ends with one of the alt suffixes
        let has_alt_suffix =
            ALT_SUFFIXES.iter().any(|suffix| fn_name == *suffix || fn_name.ends_with(suffix));
        if !has_alt_suffix {
            continue;
        }

        // Skip Rust test/benchmark entry points (invoked by the test harness).
        if is_test_entry_point(&lines, line_idx) {
            continue;
        }

        // Count how many lines reference this name outside its own definition line.
        // A "reference" is any line (other than the definition line itself) that
        // contains the function name as a substring. This is intentionally broad:
        // it catches call sites, use-in-closures, method references, etc.
        let call_site_count = lines
            .iter()
            .enumerate()
            .filter(|(idx, l)| *idx != line_idx && l.contains(fn_name))
            .count();

        if call_site_count == 0 {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "dead_alt_smell".to_string(),
                construct: fn_name.to_string(),
                context: line.to_string(),
                message: format!(
                    "Dead alternative function '{}' defined on line {} but never called",
                    fn_name, line_num
                ),
            });
        }
    }

    obs
}

/// Extract the bare function name from a line that begins with a `fn` declaration.
///
/// Handles common prefixes: `pub`, `pub(crate)`, `pub(super)`, `async`, `unsafe`,
/// `pub async`, `pub unsafe`, `pub(crate) async`, etc.
/// Returns `None` if the line is not a `fn` declaration.
fn extract_fn_name(trimmed: &str) -> Option<&str> {
    // Strip known visibility/modifier prefixes until we reach `fn`.
    let mut s = trimmed;

    // Consume optional `pub(...)` or `pub`
    if s.starts_with("pub(") {
        // skip past the closing paren
        let close = s.find(')')?;
        s = s[close + 1..].trim_start();
    } else if s.starts_with("pub") {
        s = s["pub".len()..].trim_start();
    }

    // Consume optional `async` and/or `unsafe` and/or `extern "..."` in any order
    for _ in 0..4 {
        if s.starts_with("async") && s[5..].starts_with(|c: char| c.is_whitespace()) {
            s = s[5..].trim_start();
        } else if s.starts_with("unsafe") && s[6..].starts_with(|c: char| c.is_whitespace()) {
            s = s[6..].trim_start();
        } else if s.starts_with("extern") {
            // extern "C" fn ... — skip to `fn`
            let fn_pos = s.find("fn ")?;
            s = &s[fn_pos..];
            break;
        } else {
            break;
        }
    }

    // Now expect `fn `
    if !s.starts_with("fn ") {
        return None;
    }
    s = s["fn ".len()..].trim_start();

    // The function name is the identifier up to the first non-identifier character.
    let end = s.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    Some(&s[..end])
}

/// Returns `true` if the `fn` declaration at `fn_line_idx` is preceded by a
/// Rust test/benchmark entry-point attribute (`#[test]`, `#[tokio::test]`,
/// `#[async_std::test]`, `#[rstest]`, `#[bench]`, etc.), ignoring intervening
/// blank lines, comments, doc comments, and other outer attributes such as
/// `#[ignore]`, `#[should_panic]`, or `#[cfg(...)]`.
fn is_test_entry_point(lines: &[&str], fn_line_idx: usize) -> bool {
    let mut i = fn_line_idx;
    let mut in_block_comment = false;
    let mut in_multiline_attr = false;

    while i > 0 {
        i -= 1;
        let trimmed = lines[i].trim();

        if trimmed.is_empty() {
            continue;
        }

        // Handle block comments when walking backwards.
        if in_block_comment {
            if trimmed.contains("/*") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.ends_with("*/") && !trimmed.contains("/*") {
            in_block_comment = true;
            continue;
        }
        if trimmed.starts_with("/*") && trimmed.ends_with("*/") {
            continue;
        }

        // Single-line / doc comments.
        if trimmed.starts_with("//") {
            continue;
        }

        // Handle closing/middle lines of a multi-line outer attribute.
        if in_multiline_attr {
            if let Some(rest) = trimmed.strip_prefix("#[") {
                in_multiline_attr = false;
                if is_test_attr(rest) {
                    return true;
                }
            } else if trimmed.starts_with('}') || trimmed.starts_with('{') || trimmed.ends_with(';')
            {
                // Not actually inside an outer attribute; stop scanning.
                return false;
            }
            continue;
        }

        // One or more complete outer attributes on this line.
        if trimmed.starts_with("#[") {
            if line_has_test_attr(trimmed) {
                return true;
            }
            continue;
        }

        // Possible closing line of a multi-line outer attribute (e.g. `)]` or `]`).
        if trimmed.ends_with(']') && !trimmed.starts_with("#![") {
            in_multiline_attr = true;
            continue;
        }

        // Hit non-attribute, non-comment code (e.g. previous item's `}`). Stop.
        break;
    }

    false
}

/// Returns `true` if a line starting with `#[` contains a test/benchmark attribute
/// (supports multiple attributes on one line such as `#[test] #[ignore]`).
fn line_has_test_attr(trimmed: &str) -> bool {
    let mut s = trimmed;
    while let Some(after_open) = s.strip_prefix("#[") {
        let Some(close) = after_open.find(']') else {
            // Unclosed outer attribute (start of multi-line attr) — check its head.
            return is_test_attr(after_open);
        };
        if is_test_attr(&after_open[..close]) {
            return true;
        }
        s = after_open[close + 1..].trim_start();
    }
    false
}

fn is_test_attr(attr_body: &str) -> bool {
    let head = attr_body
        .trim()
        .split(['(', '='])
        .next()
        .unwrap_or("")
        .trim();
    matches!(head, "test" | "bench" | "rstest")
        || head.ends_with("::test")
        || head.ends_with("::bench")
        || head.ends_with("::rstest")
}

fn leading_indent(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn scan_elixir_tautological_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    // Pre-pass: collect helpers whose body is simply Enum.any?(a, &(&1 not in b)).
    let mut tautological_helpers: HashSet<String> = HashSet::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(caps) = elixir_def_success_like_re().captures(line) {
            if caps[2].trim() == caps[4].trim() && caps[3].trim() == caps[5].trim() {
                tautological_helpers.insert(caps[1].to_string());
            }
        }
    }

    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(case_caps) = elixir_case_reject_re().captures(line) else {
            continue;
        };
        let reject_coll = case_caps[1].trim();
        let reject_term = case_caps[2].trim();
        let case_indent = leading_indent(line);
        let mut saw_empty_arm = false;
        let mut in_catchall_arm = false;

        for (inner_idx, inner_line) in lines.iter().enumerate().skip(idx + 1).take(60) {
            let inner_trimmed = inner_line.trim();
            if inner_trimmed.is_empty() || inner_trimmed.starts_with('#') {
                continue;
            }
            let indent = leading_indent(inner_line);
            if indent <= case_indent && inner_trimmed.starts_with("end") {
                break;
            }

            if inner_trimmed.starts_with("[] ->") || inner_trimmed.starts_with("[]->") {
                saw_empty_arm = true;
                in_catchall_arm = false;
                continue;
            }

            if elixir_catchall_arm_re().is_match(inner_line) && saw_empty_arm {
                in_catchall_arm = true;
                continue;
            }

            // Reset catch-all flag if we enter another arm at arm indentation.
            if inner_trimmed.ends_with("->") && !elixir_catchall_arm_re().is_match(inner_line) {
                in_catchall_arm = false;
                continue;
            }

            if !in_catchall_arm {
                continue;
            }

            let is_tautological_call =
                elixir_if_else_call_re().captures(inner_line).is_some_and(|c| {
                    tautological_helpers.contains(&c[1])
                        && c[2].trim() == reject_coll
                        && c[3].trim() == reject_term
                });
            let is_tautological_inline =
                elixir_if_else_enum_any_re().captures(inner_line).is_some_and(|c| {
                    c[1].trim() == reject_coll && c[2].trim() == reject_term
                });

            if is_tautological_call || is_tautological_inline {
                let line_num = inner_idx + 1;
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "elixir_tautological_reject_guard".to_string(),
                    context: inner_line.to_string(),
                    message: format!(
                        "Tautological guard after `Enum.reject({}, &(&1 in {}))` on line {} — \
                         catch-all arm already proves at least one element is not in `{}`; \
                         `else:` branch is unreachable",
                        reject_coll, reject_term, line_num, reject_term
                    ),
                });
            }
        }
    }

    obs
}

fn scan_python_dead_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    // Stack of (indent, var_name, prefix_literal) from `if var.startswith("lit"):`.
    let mut stack: Vec<(usize, String, String)> = Vec::new();

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_indent(line);
        while let Some((top_indent, _, _)) = stack.last() {
            if indent <= *top_indent {
                stack.pop();
            } else {
                break;
            }
        }

        if let Some(caps) = py_lit_in_re().captures(line) {
            let lit = &caps[1];
            let op = &caps[2];
            let var = &caps[3];
            if stack
                .iter()
                .any(|(_, sv, sl)| sv.as_str() == var && sl.as_str() == lit)
            {
                let line_num = line_idx + 1;
                let verdict =
                    if op.starts_with("not") { "always false (dead branch)" } else { "always true (dead else)" };
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "python_dead_startswith_guard".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Guard `\"{}\" {} {}` on line {} is {} inside `{}.startswith(\"{}\")`",
                        lit, op, var, line_num, verdict, var, lit
                    ),
                });
            }
        }

        if let Some(caps) = py_startswith_re().captures(line) {
            stack.push((indent, caps[1].to_string(), caps[2].to_string()));
        }
    }

    obs
}

fn scan_rust_tautological_guards(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    // Stack of (brace_depth_at_entry, variant, scrutinee_var).
    let mut stack: Vec<(usize, String, String)> = Vec::new();
    let mut depth: usize = 0;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }

        if let Some(caps) = rust_redundant_state_re().captures(line) {
            let var = &caps[1];
            let method = &caps[2];
            let redundant = stack.iter().any(|(_, variant, sv)| {
                sv.as_str() == var
                    && match variant.as_str() {
                        "Some" => method == "is_some" || method == "is_none",
                        "Ok" => method == "is_ok" || method == "is_err",
                        "Err" => method == "is_err" || method == "is_ok",
                        _ => false,
                    }
            });
            if redundant {
                let line_num = line_idx + 1;
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "dead_alt_guard".to_string(),
                    construct: "rust_tautological_match_guard".to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Tautological check `{}.{}()` on line {} inside matching `if let` branch",
                        var, method, line_num
                    ),
                });
            }
        }

        let open_count = line.chars().filter(|&c| c == '{').count();
        let close_count = line.chars().filter(|&c| c == '}').count();

        if let Some(caps) = rust_if_let_guard_re().captures(line) {
            if open_count > 0 {
                stack.push((depth + open_count, caps[1].to_string(), caps[2].to_string()));
            }
        }

        depth = (depth + open_count).saturating_sub(close_count);
        while let Some((entry_depth, _, _)) = stack.last() {
            if depth < *entry_depth {
                stack.pop();
            } else {
                break;
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if config.is_suppression_allowed(&o.file_path) {
            continue;
        }

        if o.kind == "dead_alt_smell" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-DEAD-ALT-001".to_string(),
                category: "dead_alternative".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Dead alternative function '{}' — defined but never called; broken primary may be in use",
                    o.construct
                ),
                forbidden_implication: format!(
                    "DeadAlternative({}) => BrokenPrimaryInUse",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Either use the correct alternative function or delete it".to_string(),
                required_next_proof:
                    "Show that only one version exists and it is the correct one".to_string(),
            });
        } else if o.kind == "dead_alt_guard" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-DEAD-ALT-002".to_string(),
                category: "dead_alternative".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: format!(
                    "TautologicalGuard({}) => UnreachableDeadBranch",
                    o.construct
                ),
                blocking: true,
                required_correction:
                    "Remove the redundant branch guard or rewrite the discriminating predicate so both branches are reachable".to_string(),
                required_next_proof:
                    "Demonstrate both branches are reachable with concrete inputs (or simplify to the single live branch)".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_config() -> crate::config::AntiLlmConfig {
        crate::config::AntiLlmConfig::default()
    }

    #[test]
    fn detects_unused_v2_function() {
        let src = r#"
fn run_with_timeout(ms: u64) -> bool {
    false // broken
}

fn run_with_timeout_v2(ms: u64) -> bool {
    true // correct
}

fn main() {
    run_with_timeout(100);
}
"#;
        let obs = scan_for_dead_alt("example.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "run_with_timeout_v2");

        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-001");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_when_alt_is_called() {
        let src = r#"
fn compute_fixed(x: i32) -> i32 { x * 2 }

fn main() {
    let _ = compute_fixed(3);
}
"#;
        let obs = scan_for_dead_alt("example.rs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn skips_non_rust_files() {
        let src = "fn foo_v2() {}";
        let obs = scan_for_dead_alt("example.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_alt_suffix_variants() {
        for suffix in &[
            "_alt", "_correct", "_real", "_proper", "_fixed", "_working", "_new", "_better", "_v3",
        ] {
            let fn_name = format!("do_thing{}", suffix);
            let src = format!("fn {}() {{}}\nfn main() {{}}", fn_name);
            let obs = scan_for_dead_alt("example.rs", &src);
            assert_eq!(obs.len(), 1, "expected detection for suffix {}", suffix);
            assert_eq!(obs[0].construct, fn_name);
        }
    }

    #[test]
    fn detects_elixir_tautological_success_like_guard() {
        // Red witness from ash_pplan lib/ash_pplan/workflow/project/fond.ex:186-218
        let src = r#"
defmodule Demo.Fond do
  defp branches(task, state, desc) do
    {next, _} = {state, desc}
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [] ->
        if(task.outcomes == [], do: [next], else: [])

      [_only] ->
        [next]

      _live ->
        if success_like(task.outcomes, task.terminal_outcomes), do: [next, state], else: [next]
    end
  end

  defp success_like(outcomes, terminal), do: Enum.any?(outcomes, &(&1 not in terminal))
end
"#;
        let obs = scan_for_dead_alt("lib/ash_pplan/workflow/project/fond.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_tautological_reject_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_clean_elixir_reject_or_distinct_predicate() {
        let src = r#"
defmodule Demo.Fond do
  defp branches(task, state) do
    next = state
    case Enum.reject(task.outcomes, &(&1 in task.terminal_outcomes)) do
      [] ->
        if(task.outcomes == [], do: [next], else: [])

      [_only] ->
        [next]

      _live ->
        if has_ok?(task.outcomes, task.terminal_outcomes), do: [next, state], else: [next]
    end
  end

  defp has_ok?(outcomes, _terminal), do: Enum.any?(outcomes, &(&1 == :ok))
end
"#;
        let obs = scan_for_dead_alt("lib/demo/fond.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_python_dead_pack_guard_after_startswith() {
        let src = r#"
def check(m):
    if m.startswith("pack"):
        if "pack" not in m:
            return None
        return m
"#;
        let obs = scan_for_dead_alt("scripts/check.py", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "python_dead_startswith_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
    }

    #[test]
    fn no_false_positive_on_python_different_literal_or_sibling_branch() {
        let src = r#"
def check(m):
    if m.startswith("pack"):
        if "version" not in m:
            return None
    if "pack" not in m:
        return "other"
    return m
"#;
        let obs = scan_for_dead_alt("scripts/check.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_rust_tautological_is_some_inside_if_let() {
        let src = r#"
fn process(opt: Option<i32>) -> i32 {
    if let Some(v) = opt {
        if opt.is_some() {
            return v;
        }
    }
    0
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "rust_tautological_match_guard");
        let diags = evaluate(&obs, &dummy_config());
        assert_eq!(diags[0].code, "ANTI-LLM-DEAD-ALT-002");
    }

    #[test]
    fn no_false_positive_on_rust_distinct_option_check() {
        let src = r#"
fn process(opt: Option<i32>, other: Option<i32>) -> i32 {
    if let Some(v) = opt {
        if other.is_some() {
            return v;
        }
    }
    0
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn no_false_positive_on_test_functions() {
        let src = r#"
#[test]
fn divergent_graph_override_reseals_v2() {
    assert!(true);
}

#[test]
#[ignore = "slow"]
#[should_panic(expected = "boom")]
#[cfg(unix)]
/// Doc comment between attributes and fn.
fn unseeded_store_false_red_is_real() {
    panic!("boom");
}

#[tokio::test]
async fn async_flow_v2() {
    assert!(true);
}

#[tokio::test(
    flavor = "multi_thread",
    worker_threads = 2
)]
async fn multiline_tokio_test_working() {
    assert!(true);
}

#[async_std::test]
async fn async_std_check_fixed() {
    assert!(true);
}

#[rstest]
fn parameterized_case_proper() {
    assert!(true);
}

#[bench]
fn hot_path_better() {}

#[test] #[ignore]
fn combined_attr_line_new() {}
"#;
        let obs = scan_for_dead_alt("tests/integration.rs", src);
        assert!(
            obs.is_empty(),
            "expected zero dead_alt observations for test entry points, got: {:?}",
            obs
        );
    }

    #[test]
    fn still_flags_dead_non_test_fn_after_test_fn() {
        let src = r#"
#[test]
fn divergent_graph_override_reseals_v2() {
    assert!(true);
}

fn dead_helper_v2() -> bool {
    true
}

#[cfg(test)]
fn cfg_test_only_helper_real() -> bool {
    false
}
"#;
        let obs = scan_for_dead_alt("src/lib.rs", src);
        let names: Vec<&str> = obs.iter().map(|o| o.construct.as_str()).collect();
        assert_eq!(names, vec!["dead_helper_v2", "cfg_test_only_helper_real"]);
    }
}
}

pub mod oracle {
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
}

pub mod test {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn bare_is_ok_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!\s*\(.*\.\s*is_ok\s*\(\s*\)\s*[,)]").unwrap())
}

/// Returns true if a test assertion verifies secret redaction via a Debug
/// witness check such as `format!("{:?}", val).contains("[REDACTED]")`.
fn is_redacted_debug_witness_assert(context: &str) -> bool {
    let compact: String = context.chars().filter(|c| !c.is_whitespace()).collect();
    (compact.contains("format!(\"{:?}\",") || compact.contains("format!(\"{:#?}\","))
        && compact.contains(".contains(\"[REDACTED]\")")
}

/// Returns true if a line is a bare `assert!(expr.is_ok())` (or with message)
/// with no value extraction, and NOT an `is_ok_and(...)` predicate check.
pub fn is_bare_is_ok_assert(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("//") || !trimmed.starts_with("assert!(") {
        return false;
    }
    if trimmed.contains(".is_ok_and(")
        || trimmed.contains(".unwrap()")
        || trimmed.contains(".map(")
        || trimmed.contains(".and_then(")
        || trimmed.contains("unwrap_or")
    {
        return false;
    }
    bare_is_ok_assert_re().is_match(trimmed)
}

fn vacuous_assert_true_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!?\s*\(\s*true\b(?:\s*[,)])").unwrap())
}

fn is_elixir_test_or_bench_file(filepath: &str) -> bool {
    let lower = filepath.to_ascii_lowercase().replace('\\', "/");
    let is_elixir = lower.ends_with(".ex") || lower.ends_with(".exs");
    if !is_elixir {
        return false;
    }

    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.ends_with("_test.ex")
        || file_name.ends_with("_test.exs")
        || file_name.ends_with("_bench.ex")
        || file_name.ends_with("_bench.exs")
        || file_name == "test_helper.exs"
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("bench/")
        || lower.starts_with("benchmarks/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/bench/")
        || lower.contains("/benchmarks/")
}

fn is_def_head(trimmed_line: &str) -> bool {
    for kw in ["def", "defp"] {
        if let Some(rest) = trimmed_line.strip_prefix(kw) {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                return true;
            }
        }
    }
    false
}

fn has_preceding_hash_comment(line_prefix: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line_prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return true,
            _ => {}
        }
    }
    false
}

fn byte_offset_to_line_col(content: &str, offset: usize) -> (usize, usize) {
    let prefix = &content[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => prefix[pos + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

/// Scan Elixir (`.ex`/`.exs`) test and bench files for vacuous
/// `assert(true)` / `assert!(true, ...)` / multiline `assert(\n  true\n)` call sites.
///
/// Excludes `def` / `defp` function definition heads and `#` comments.
pub fn scan_for_vacuous_assert_true(filepath: &str, content: &str) -> Vec<Observation> {
    if !is_elixir_test_or_bench_file(filepath) {
        return Vec::new();
    }

    let mut obs = Vec::new();
    for m in vacuous_assert_true_re().find_iter(content) {
        let start = m.start();
        let line_start = content[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let line_end = content[start..]
            .find('\n')
            .map(|p| start + p)
            .unwrap_or(content.len());
        let line_text = &content[line_start..line_end];
        let trimmed = line_text.trim_start();

        if trimmed.starts_with('#') || is_def_head(trimmed) {
            continue;
        }
        if has_preceding_hash_comment(&content[line_start..start]) {
            continue;
        }

        let (line, column) = byte_offset_to_line_col(content, start);
        let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: start,
            end_byte: m.end(),
            line,
            column,
            kind: "raw_text".to_string(),
            construct: "assert_vacuous_true".to_string(),
            context: trimmed.to_string(),
            message: format!(
                "Vacuous true assertion '{}' detected on line {}",
                collapsed, line
            ),
        });
    }

    obs
}

/// Scan Rust source files for unjustified `#[ignore]` attributes and non-Rust
/// logs/reports claiming `test result: ok` with non-zero ignored test counts.
pub fn scan_for_ignored_tests(filepath: &str, content: &str) -> Vec<Observation> {
    if filepath.ends_with(".rs") {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(r#"(?m)^[ \t]*#\[\s*ignore(?:\s*=\s*"([^"]*)")?\s*\]"#)
                .expect("invalid static regex: ignore attribute")
        });
        let mut obs = Vec::new();
        let lines: Vec<&str> = content.lines().collect();
        for cap in re.captures_iter(content) {
            let Some(m) = cap.get(0) else { continue };
            let (line, column) = byte_offset_to_line_col(content, m.start());
            let reason = cap.get(1).map(|r| r.as_str().trim()).unwrap_or("");
            let fn_name = lines
                .get(line..lines.len().min(line + 5))
                .and_then(|slice| slice.iter().find(|l| l.contains("fn ")))
                .map(|l| l.trim().to_string())
                .unwrap_or_default();
            let is_unjustified = reason.is_empty()
                || reason.eq_ignore_ascii_case("todo")
                || reason.eq_ignore_ascii_case("flaky")
                || reason.eq_ignore_ascii_case("wip");
            if is_unjustified {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: m.start(),
                    end_byte: m.end(),
                    line,
                    column,
                    kind: "test_smell".to_string(),
                    construct: "ignored_test_reported_ok".to_string(),
                    context: if fn_name.is_empty() {
                        m.as_str().trim().to_string()
                    } else {
                        format!("{} -> {}", m.as_str().trim(), fn_name)
                    },
                    message: format!(
                        "Ignored test attribute '{}' on line {} has no concrete external-dependency reason — cargo test reports it as ignored/ok",
                        m.as_str().trim(),
                        line
                    ),
                });
            }
        }
        return obs;
    }

    static LOG_RE: OnceLock<Regex> = OnceLock::new();
    let log_re = LOG_RE.get_or_init(|| {
        Regex::new(r"test result:\s*ok\..*?\b([1-9][0-9]*)\s+ignored\b")
            .expect("invalid static regex: ignored test summary")
    });
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if let Some(cap) = log_re.captures(line) {
            let count = cap.get(1).map(|c| c.as_str()).unwrap_or("?");
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: line.len(),
                line: idx + 1,
                column: 1,
                kind: "test_smell".to_string(),
                construct: "ignored_test_reported_ok".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: format!(
                    "Test summary reports 'ok' while skipping {count} #[ignore] test(s)"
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
        // assert_contains_string: .contains("literal") — Display/string cheat
        // assert_contains: unknown receiver type — flag conservatively
        // assert_contains_structural: .contains(&EnumVariant) — acceptable, no diagnostic
        if (o.construct == "assert_contains_string" || o.construct == "assert_contains")
            && !config.test_is_structural_path(&o.file_path)
            && !is_redacted_debug_witness_assert(&o.context)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-001".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "String assertion in test file. Tests must verify structural \
                    properties instead of substring search on Display outputs."
                    .to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction:
                    "Replace assert!(x.to_string().contains(\"Name\")) with \
                    assert_eq!(x, Enum::Variant). For Vec membership use \
                    assert!(vec.contains(&Enum::Variant)) — the scanner detects that as structural."
                        .to_string(),
                required_next_proof: "Run cargo test to verify structural assertions hold."
                    .to_string(),
            });
        }

        // assert_contains_structural: Vec::contains(&EnumVariant) — no diagnostic.
        // The scanner emits this construct so call sites can see it was classified,
        // but no CHEAT diagnostic fires.

        // TEST-002: assert!(expr.is_ok()) with no value extraction.
        // Guard against false positives on assert!(x.is_ok_and(...)).
        if o.construct == "assert_is_ok_only"
            && !config.test_is_structural_path(&o.file_path)
            && (o.context.is_empty() || is_bare_is_ok_assert(&o.context))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-002".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert!(expr.is_ok()) proves absence of panic, not correctness. \
                    Couple with a structural check on the Ok payload or post-call state \
                    (e.g. assert_eq!(engine.current_zone(), Zone::X))."
                    .to_string(),
                forbidden_implication: "NoErrorRaised => BehaviorCorrect".to_string(),
                blocking: false,
                required_correction:
                    "Extract the Ok value and assert a structural property on it, \
                    OR assert state change on the system under test after the call."
                        .to_string(),
                required_next_proof: "Test still passes after removing the is_ok() and replacing \
                    with a check that would fail if the SUT returned a wrong-but-Ok value."
                    .to_string(),
            });
        }

        // TEST-004: error-swallowing unwrap_or_default() / unwrap_or() in test code.
        if o.construct == "test_unwrap_or_swallow" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-004".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "unwrap_or_default() / unwrap_or() in test helper silently converts \
                    SUT errors into empty/zero values — downstream assertions pass \
                    vacuously when the SUT actually failed."
                    .to_string(),
                forbidden_implication: "HelperReturnsDefault => SUTSucceeded".to_string(),
                blocking: true,
                required_correction: "Use .expect(\"descriptive message\") or propagate the \
                    error with ?. The test must fail loudly when the SUT returns Err."
                    .to_string(),
                required_next_proof: "Replace unwrap_or_default() with expect(); cargo test \
                    still passes for the passing case and fails for injected error case."
                    .to_string(),
            });
        }

        // TEST-005: count-match assertion assert_eq!(X.len(), N).
        if o.construct.starts_with("assert_len_literal_")
            && !config.test_is_structural_path(&o.file_path)
        {
            let n = o.construct.trim_start_matches("assert_len_literal_");
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-005".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "assert_eq!(...len(), {n}) verifies quantity not quality — an LLM that \
                    generates exactly {n} items trivially passes this. Combine with at least \
                    one structural check on a specific element."
                ),
                forbidden_implication: "CountMatchesSpec => ElementsAreCorrect".to_string(),
                blocking: false,
                required_correction: format!(
                    "Add an assertion on a specific element: e.g. assert_eq!(items[0].kind, \
                    ExpectedKind::X) alongside the assert_eq!(items.len(), {n})."
                ),
                required_next_proof: "Injecting a wrong-typed element at index 0 causes the \
                    new structural assertion to fail while the len() assertion still passes."
                    .to_string(),
            });
        }

        // TEST-006: snapshot-as-spec — assert_snapshot! / assert_yaml_snapshot!
        // without a structural assert_eq!/assert_ne! on the same binding creates
        // circular specs where LLM output is promoted to expected value.
        if o.construct == "assert_snapshot_no_eq" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-006".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert_snapshot!/assert_yaml_snapshot! without a structural \
                    assert_eq!/assert_ne! creates a circular spec: the LLM's own output \
                    becomes the expected value, making the test unfalsifiable."
                    .to_string(),
                forbidden_implication: "SnapshotAccepted => OutputCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Add assert_eq!(binding, ExpectedType::Variant) alongside the snapshot \
                    call, or replace the snapshot entirely with a structural assertion that \
                    would fail if the SUT returned a wrong-but-serializable value."
                        .to_string(),
                required_next_proof:
                    "Injecting a wrong value into the SUT causes the structural assertion \
                    to fail even though the snapshot would still match."
                        .to_string(),
            });
        }

        if o.construct == "negative_control_reference" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-003".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Standard test references or verifies negative controls directly. \
                    This is prohibited except in authorized dogfooding tests."
                    .to_string(),
                forbidden_implication: "Positive case passes => law holds".to_string(),
                blocking: true,
                required_correction:
                    "Remove negative control directory or fixture references from standard tests."
                        .to_string(),
                required_next_proof:
                    "Run test suite to verify tests use mocked or isolated test fixtures."
                        .to_string(),
            });
        }

        // TEST-007: vacuous assert(true) / assert!(true, ...) call sites in Elixir test/bench files.
        if o.construct == "assert_vacuous_true" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-007".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Vacuous assert(true) / assert!(true, ...) call site cannot fail \
                    regardless of SUT behavior."
                    .to_string(),
                forbidden_implication: "VacuousTrueAssertion => BehaviorCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Replace the literal true argument with a falsifiable structural assertion \
                    on the SUT output or resulting state."
                        .to_string(),
                required_next_proof:
                    "Inject a fault in the SUT and confirm the updated assertion fails."
                        .to_string(),
            });
        }

        // TEST-008: #[ignore] test without concrete reason, or "test result: ok ... N ignored" (N > 0).
        if o.construct == "ignored_test_reported_ok" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-008".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "IgnoredTestPassedOk => BehaviorVerified".to_string(),
                blocking: true,
                required_correction:
                    "Remove #[ignore] and fix the test, or supply a concrete environment-gated reason and record ignored count separately from passing count.".to_string(),
                required_next_proof:
                    "Run cargo test -- --ignored (or document the explicit standing ceiling with skipped test names).".to_string(),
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
    fn vacuous_assert_true_single_line_hit() {
        let src = "\
test \"vacuous\" do
  assert(true)
  assert!(true, counter)
  BenchHelper.assert!(true, assertions)
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/sample_bench.exs", src);
        assert_eq!(obs.len(), 3);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 3);
        assert_eq!(obs[2].line, 4);
        assert!(obs.iter().all(|o| o.construct == "assert_vacuous_true"));

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 3);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007" && d.blocking));
    }

    #[test]
    fn vacuous_assert_true_multiline_hit() {
        let src = "\
test \"multiline\" do
  assert(
    true
  )
  assert!(
    true,
    counter
  )
end
";
        let obs = scan_for_vacuous_assert_true("test/sample_test.exs", src);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 5);

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007"));
    }

    #[test]
    fn vacuous_assert_true_excludes_def_and_defp_heads() {
        let src = "\
defmodule BenchHelper do
  def assert!(true, counter), do: :counters.add(counter, 1, 1)
  defp assert!(true, _), do: :ok
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/aws_s3_worm_bench.exs", src);
        assert!(obs.is_empty(), "expected no hits for def/defp heads, got: {obs:?}");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(diags.is_empty());
    }

    #[test]
    fn vacuous_assert_true_excludes_comments() {
        let src = "\
# assert(true)
  # assert!(true, counter)
x = 1 # assert(true)
";
        let obs = scan_for_vacuous_assert_true("test/comments_test.exs", src);
        assert!(obs.is_empty(), "expected no hits for comments, got: {obs:?}");
    }

    #[test]
    fn vacuous_assert_true_excludes_non_vacuous_and_non_test_files() {
        let non_vacuous = "\
assert(true == result)
assert(true_flag)
";
        assert!(scan_for_vacuous_assert_true("test/ok_test.exs", non_vacuous).is_empty());
        assert!(scan_for_vacuous_assert_true("lib/my_app.ex", "assert(true)").is_empty());
    }

    #[test]
    fn test_002_catches_bare_is_ok_and_skips_is_ok_and() {
        // Positive cases
        assert!(is_bare_is_ok_assert("assert!(res.is_ok());"));
        assert!(is_bare_is_ok_assert("assert!(do_work().is_ok(), \"should succeed\");"));

        // Negative cases (must NOT trigger)
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|v| v == 42));"));
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|inner| inner.is_ok()));"));
        assert!(!is_bare_is_ok_assert("assert!(res.map(|v| v + 1).is_ok());"));
        assert!(!is_bare_is_ok_assert("// assert!(res.is_ok());"));

        // Evaluate suppresses false-positive assert_is_ok_only observation on is_ok_and
        let mk_obs = |ctx: &str| Observation {
            file_path: "tests/sample.rs".to_string(),
            start_byte: 0,
            end_byte: 0,
            line: 10,
            column: 1,
            kind: "test_smell".to_string(),
            construct: "assert_is_ok_only".to_string(),
            context: ctx.to_string(),
            message: String::new(),
        };
        let cfg = AntiLlmConfig::default();
        let diags_hit = evaluate(&[mk_obs("assert!(res.is_ok());")], &cfg);
        assert_eq!(diags_hit.len(), 1);
        assert_eq!(diags_hit[0].code, "ANTI-LLM-TEST-002");

        let diags_fp = evaluate(&[mk_obs("assert!(res.is_ok_and(|inner| inner.is_ok()));")], &cfg);
        assert!(diags_fp.is_empty(), "is_ok_and must not trigger TEST-002");
    }
}
}
