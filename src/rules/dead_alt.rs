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
