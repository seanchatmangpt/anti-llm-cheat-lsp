use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn py_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*:").unwrap())
}

fn py_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap())
}

fn elixir_mod_atom_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\b").unwrap())
}

fn elixir_apply_mod_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bapply\(\s*([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\s*,").unwrap()
    })
}

fn elixir_shift_zone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"DateTime\.shift_zone\(\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*,\s*["']Etc/UTC["']\s*\)"#)
            .unwrap()
    })
}

fn elixir_shift_zone_err_fallback_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{:error,\s*[^}]+\}\s*->\s*([a-zA-Z_][a-zA-Z0-9_.]*)\b").unwrap()
    })
}

fn elixir_verify_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+(verify_[a-zA-Z0-9_]+)\s*\(").unwrap())
}

fn elixir_nil_ok_skip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*(?::ok\b)?$")
            .unwrap()
    })
}

fn elixir_nil_ok_inline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*:ok\b").unwrap()
    })
}

fn utc_now_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bDateTime\.utc_now\s*\(\s*\)").unwrap())
}

/// Scan Python, Elixir, and template files for cross-function/contract violations:
/// - `ANTI-LLM-CONTRACT-003`: Python function called with unexpected keyword argument.
/// - `ANTI-LLM-CONTRACT-004`: Elixir `available?/0` omits a module invoked via `apply/3`.
/// - `ANTI-LLM-CONTRACT-005`: `DateTime.shift_zone(dt, "Etc/UTC")` silent `{:error, _} -> dt`.
/// - `ANTI-LLM-CONTRACT-006`: `verify_*` `{nil, _} -> :ok` silent skip on missing opts.
/// - `ANTI-LLM-CONTRACT-007`: `DateTime.utc_now()` inside templates or `Clock.now()` modules.
pub fn scan_for_contract_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if filepath.ends_with(".py") {
        obs.extend(scan_python_unexpected_kwargs(filepath, content));
    }

    if filepath.ends_with(".ex") || filepath.ends_with(".exs") {
        obs.extend(scan_elixir_available_apply_mismatch(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
        obs.extend(scan_elixir_verify_nil_skip(filepath, content));
        if content.contains("Clock.now(")
            && !filepath.ends_with("/clock.ex")
            && !filepath.ends_with("clock.ex")
        {
            obs.extend(scan_template_ambient_utc_now(filepath, content));
        }
    }

    if filepath.ends_with(".eex") || filepath.ends_with(".tmpl") || filepath.ends_with(".tera") {
        obs.extend(scan_template_ambient_utc_now(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
    }

    obs
}

fn parse_py_params(raw_params: &str) -> Option<HashSet<String>> {
    let mut params = HashSet::new();
    for part in raw_params.split(',') {
        let p = part.trim();
        if p.is_empty() || p == "*" || p == "/" {
            continue;
        }
        // `**kwargs` accepts any keyword argument; skip this function.
        if p.starts_with("**") {
            return None;
        }
        let p = p.trim_start_matches('*');
        let name = p
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            params.insert(name.to_string());
        }
    }
    Some(params)
}

fn extract_top_level_kwargs(args: &str) -> Vec<String> {
    let mut kwargs = Vec::new();
    let mut depth: usize = 0;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    let mut current = String::new();

    let flush = |seg: &str, out: &mut Vec<String>| {
        let t = seg.trim();
        if let Some(eq_idx) = t.find('=') {
            // Skip `==`, `!=`, `<=`, `>=`.
            let bytes = t.as_bytes();
            let before = if eq_idx > 0 { bytes[eq_idx - 1] } else { 0 };
            let after = bytes.get(eq_idx + 1).copied().unwrap_or(0);
            if before == b'!' || before == b'<' || before == b'>' || before == b'=' || after == b'='
            {
                return;
            }
            let key = t[..eq_idx].trim();
            if !key.is_empty()
                && key.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !key.chars().next().unwrap().is_ascii_digit()
            {
                out.push(key.to_string());
            }
        }
    };

    for ch in args.chars() {
        if let Some(quote) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = None;
            }
            current.push(ch);
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                flush(&current, &mut kwargs);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    flush(&current, &mut kwargs);
    kwargs
}

fn scan_python_unexpected_kwargs(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut defs: HashMap<String, HashSet<String>> = HashMap::new();

    for line in content.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(caps) = py_def_re().captures(line) {
            let name = caps[1].to_string();
            if let Some(params) = parse_py_params(&caps[2]) {
                defs.insert(name, params);
            }
        }
    }

    if defs.is_empty() {
        return obs;
    }

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("def ") {
            continue;
        }
        for caps in py_call_re().captures_iter(line) {
            let m = caps.get(0).unwrap();
            // Skip method calls (`obj.fn(...)`).
            if m.start() > 0 && line.as_bytes()[m.start() - 1] == b'.' {
                continue;
            }
            let fn_name = &caps[1];
            let Some(params) = defs.get(fn_name) else {
                continue;
            };
            // Find matching closing paren on this line.
            let open_end = m.end();
            let rest = &line[open_end..];
            let mut depth = 1usize;
            let mut close_pos = None;
            for (i, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close_pos = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = close_pos else {
                continue;
            };
            let args = &rest[..end];
            for kw in extract_top_level_kwargs(args) {
                if !params.contains(&kw) {
                    let line_num = line_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "py_unexpected_kwarg_call".to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Call to `{}` passes unexpected keyword argument `{}=` not declared in `def {}` signature",
                            fn_name, kw, fn_name
                        ),
                    });
                }
            }
        }
    }

    obs
}

fn scan_elixir_available_apply_mismatch(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Locate `def available?` / `def available?()` that probes Code.ensure_loaded?.
    let mut avail_start = None;
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("def available? do") || t.starts_with("def available?() do") {
            avail_start = Some(idx);
            break;
        }
    }
    let Some(start) = avail_start else {
        return obs;
    };
    let avail_indent = lines[start].chars().take_while(|c| *c == ' ' || *c == '\t').count();
    let mut avail_body = String::new();
    for line in lines.iter().skip(start + 1) {
        let t = line.trim();
        let ind = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if ind == avail_indent && t == "end" {
            break;
        }
        avail_body.push_str(line);
        avail_body.push('\n');
    }
    if !avail_body.contains("ensure_loaded?") {
        return obs;
    }

    let checked_modules: HashSet<String> = elixir_mod_atom_re()
        .captures_iter(&avail_body)
        .map(|c| c[1].to_string())
        .collect();

    let ignored = [
        "Kernel",
        "Enum",
        "Map",
        "List",
        "String",
        "Code",
        "Keyword",
        "Logger",
        "Application",
        "File",
        "Path",
        "IO",
        "System",
        "Process",
        "Task",
        "DateTime",
        "NaiveDateTime",
        "Jason",
    ];

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        for caps in elixir_apply_mod_re().captures_iter(line) {
            let mod_name = &caps[1];
            if ignored.contains(&mod_name) || checked_modules.contains(mod_name) {
                continue;
            }
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_available_omits_apply_module".to_string(),
                context: line.to_string(),
                message: format!(
                    "`available?/0` omits `{}` which is invoked via `apply/3` on line {}",
                    mod_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_elixir_shift_zone_fallback(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("<%#") {
            continue;
        }
        let Some(caps) = elixir_shift_zone_re().captures(line) else {
            continue;
        };
        let input_var = &caps[1];
        // Check same line and up to 10 following lines for `{:error, _} -> <input_var>`.
        let window_end = (idx + 11).min(lines.len());
        for (w_idx, w_line) in lines.iter().enumerate().take(window_end).skip(idx) {
            let wt = w_line.trim_start();
            if wt.starts_with('#') {
                continue;
            }
            if let Some(ec) = elixir_shift_zone_err_fallback_re().captures(w_line) {
                if ec[1].trim() == input_var {
                    let line_num = w_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "elixir_shift_zone_silent_fallback".to_string(),
                        context: w_line.to_string(),
                        message: format!(
                            "`DateTime.shift_zone({}, \"Etc/UTC\")` silently falls back to `{}` on `{{:error, _}}` at line {}",
                            input_var, input_var, line_num
                        ),
                    });
                    break;
                }
            }
            if w_idx > idx && wt == "end" {
                break;
            }
        }
    }

    obs
}

fn scan_elixir_verify_nil_skip(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut in_verify: Option<(usize, String)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();

        if let Some((start_indent, _)) = &in_verify {
            if indent == *start_indent && t == "end" {
                in_verify = None;
                continue;
            }
        }

        if let Some(caps) = elixir_verify_def_re().captures(line) {
            in_verify = Some((indent, caps[1].to_string()));
            continue;
        }

        let Some((_, ref fn_name)) = in_verify else {
            continue;
        };

        let inline_match = elixir_nil_ok_inline_re().is_match(line);
        let multiline_match = elixir_nil_ok_skip_re().is_match(line)
            && !t.contains(" when ")
            && (t.ends_with(":ok")
                || lines.get(idx + 1).is_some_and(|next| next.trim() == ":ok"));

        if inline_match || multiline_match {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_verify_silent_nil_skip".to_string(),
                context: line.to_string(),
                message: format!(
                    "Verifier `{}` silently returns `:ok` on missing verification opt at line {} instead of failing closed",
                    fn_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_template_ambient_utc_now(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#')
            || t.starts_with("<%#")
            || t.starts_with("//")
            || t.contains("use_test_clock")
            || t.contains("raise ")
        {
            continue;
        }
        if utc_now_re().is_match(line) {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "template_ambient_utc_now".to_string(),
                context: line.to_string(),
                message: format!(
                    "Ambient `DateTime.utc_now()` on line {} breaks deterministic `Clock.now()` contract",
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
        if o.kind != "contract_schism" {
            continue;
        }

        match o.construct.as_str() {
            // CONTRACT-001: zero vocabulary overlap between impl and oracle test
            "contract_vocab_divergence" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-001".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestVocab => ImplVocab".to_string(),
                    blocking: true,
                    required_correction: "Implementation and oracle tests must share function vocabulary. Divergent vocabularies indicate the tests were rewritten to match the implementation (A9 contract schism) rather than validating an independent spec.".to_string(),
                    required_next_proof: "Oracle tests predate or are independently authored from the implementation; CI diff gate confirms no commit modifies both impl and oracle simultaneously.".to_string(),
                });
            }

            // CONTRACT-002: function shadow override
            "contract_fn_shadow" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-002".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestFnDef => ImplFnDef".to_string(),
                    blocking: true,
                    required_correction: "Non-trivial function names must not appear in both implementation and test source for the same module. Shadow definitions indicate a test rewriting the production API to match its own vocabulary.".to_string(),
                    required_next_proof: "Remove duplicate definition; oracle test calls through the standard public API without redefining it.".to_string(),
                });
            }

            // CONTRACT-003: Python unexpected keyword argument
            "py_unexpected_kwarg_call" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-003".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "CallSiteKwarg => DeclaredParam".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the missing optional parameter to the function signature or remove the unexpected keyword argument at the call site.".to_string(),
                    required_next_proof:
                        "Execute the error branch containing this call and verify no `TypeError: unexpected keyword argument` is raised.".to_string(),
                });
            }

            // CONTRACT-004: Elixir available?/0 omits module invoked via apply/3
            "elixir_available_omits_apply_module" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-004".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AvailableTrue => AllApplyTargetsLoaded".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the module invoked via `apply/3` to the `Enum.all?` list checked by `available?/0`.".to_string(),
                    required_next_proof:
                        "Verify `available?/0` returns `false` when the omitted module is unloaded.".to_string(),
                });
            }

            // CONTRACT-005: DateTime.shift_zone(..., "Etc/UTC") silent fallback
            "elixir_shift_zone_silent_fallback" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-005".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "ShiftZoneError => ValidUtcDateTime".to_string(),
                    blocking: true,
                    required_correction:
                        "Return `{:error, reason}` or raise on `DateTime.shift_zone/2` failure instead of returning the unshifted input `DateTime`.".to_string(),
                    required_next_proof:
                        "Add a test verifying invalid/unresolvable timezones return an explicit error rather than silently preserving a non-UTC offset.".to_string(),
                });
            }

            // CONTRACT-006: verify_* silent {nil, _} -> :ok skip
            "elixir_verify_silent_nil_skip" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-006".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "MissingVerificationOpt => VerifiedOk".to_string(),
                    blocking: true,
                    required_correction:
                        "Fail closed with `{:error, ...}` when required verification opts are absent instead of returning `:ok`.".to_string(),
                    required_next_proof:
                        "Test calling the verifier with missing opts asserts a typed error (or requires an explicit guarded opt-out).".to_string(),
                });
            }

            // CONTRACT-007: DateTime.utc_now() inside template or Clock.now() module
            "template_ambient_utc_now" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-007".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AmbientUtcNow => DeterministicClockNow".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace `DateTime.utc_now()` with `Clock.now()` (or accept an injected timestamp parameter) to preserve deterministic replay.".to_string(),
                    required_next_proof:
                        "Verify generated/runtime code produces identical timestamps under a pinned test clock.".to_string(),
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
    fn detects_python_unexpected_kwarg_detail() {
        // Red witness from pre-fix scripts/airbus_oracle_daemon.py
        let src = r#"
def no_engine(kind):
    return {"error": "no_engine_for_kind", "kind": kind}

def solve(ex):
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "py_unexpected_kwarg_call");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-003");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_python_declared_kwarg_or_kwargs() {
        let src = r#"
def no_engine(kind, detail=None):
    return {"error": "no_engine_for_kind", "kind": kind, "detail": detail}

def helper(kind, **kwargs):
    return kwargs

def solve(ex):
    helper("classical", detail=str(ex))
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_elixir_available_omitting_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_available_omits_apply_module");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-004");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_when_available_includes_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog, Ex4pm.OCEL.Writer], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_shift_zone_silent_error_fallback() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> utc
    {:error, _} -> dt
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_shift_zone_silent_fallback");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-005");
    }

    #[test]
    fn no_false_positive_on_shift_zone_error_propagation() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> {:ok, utc}
    {:error, reason} -> {:error, {:shift_zone_failed, reason}}
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_verify_ocel2_blocks_silent_nil_skip() {
        // Red witness from ash_pplan lib/ash_pplan/cgap_bridge.ex:477-481
        let src = r#"
  defp verify_ocel2_blocks(receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        :ok

      {blocks, hash_fun} when is_list(blocks) and is_function(hash_fun, 1) ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_verify_silent_nil_skip");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-006");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_guarded_root_or_fail_closed_verify() {
        let src = r#"
  defp verify_p28_parent_receipt(att, opts) do
    case Keyword.get(opts, :expected_upstream_receipt) do
      nil when is_root? ->
        :ok
      _ ->
        {:error, :spoliation}
    end
  end

  defp verify_ocel2_blocks(_receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        {:error, :spoliation}
      _ ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_utc_now_in_receipt_template() {
        // Red witness from ash_pplan priv/ggen/ash-pplan-runtime-overlay/templates/receipt.ex.tmpl:13
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: DateTime.utc_now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "template_ambient_utc_now");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-007");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_clock_now_in_template() {
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: Clock.now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert!(obs.is_empty());
    }
}
