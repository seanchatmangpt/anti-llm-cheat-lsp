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

fn is_elixir_path(filepath: &str) -> bool {
    filepath.ends_with(".ex")
        || filepath.ends_with(".exs")
        || filepath.ends_with(".eex")
        || filepath.ends_with(".tmpl")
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

fn direct_store_module_ets_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bMap\.get\(\s*[^,]+,\s*:store_module\s*,\s*(?:[A-Z][a-zA-Z0-9_]*\.)*Ets\s*\)")
            .unwrap()
    })
}

/// Scan shell scripts for the inner-loop `continue` + global `fail` bug
/// (`ANTI-LLM-COMPLEXITY-001`) and Elixir/template files for direct
/// `Map.get(..., :store_module, Ets)` fallbacks bypassing `Run.store_module/1`
/// (`ANTI-LLM-COMPLEXITY-002`).
pub fn scan_for_complexity_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if is_shell_path(filepath, content) {
        obs.extend(scan_shell_loop_fail_continue(filepath, content));
    }

    if is_elixir_path(filepath) {
        obs.extend(scan_elixir_direct_store_module(filepath, content));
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

fn scan_elixir_direct_store_module(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("<%#") {
            continue;
        }
        if direct_store_module_ets_re().is_match(line) {
            let line_num = line_idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "complexity_smell".to_string(),
                construct: "direct_store_module_ets_fallback".to_string(),
                context: line.to_string(),
                message: format!(
                    "Direct `Map.get(..., :store_module, Ets)` fallback on line {} bypasses fail-closed `Run.store_module/1`",
                    line_num
                ),
            });
        }
    }
    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.kind == "complexity_smell" {
            match o.construct.as_str() {
                "shell_inner_continue_global_fail" => {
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
                "direct_store_module_ets_fallback" => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-COMPLEXITY-002".to_string(),
                        category: "complexity".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: o.message.clone(),
                        forbidden_implication:
                            "MapGetStoreModuleEtsDefault => FailClosedStoreResolution".to_string(),
                        blocking: true,
                        required_correction:
                            "Resolve the store module via `Run.store_module/1` instead of silently defaulting to `Ets` with `Map.get/3`.".to_string(),
                        required_next_proof:
                            "Verify missing or explicit-nil `:store_module` follows the fail-closed contract in `Run.store_module/1`.".to_string(),
                    });
                }
                _ => {}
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
    fn detects_direct_map_get_store_module_ets_fallback() {
        // Red witness from compensations/dispatch.ex:40 and durable_saga_compensation.ex.eex:51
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
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "direct_store_module_ets_fallback");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-COMPLEXITY-002");
        assert!(diags[0].blocking);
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
