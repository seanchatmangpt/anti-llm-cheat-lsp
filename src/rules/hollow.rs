use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

/// Patterns that indicate a hollow implementation masquerading as real code.
/// Each entry: (pattern, diagnostic_code, message, blocking)
///
/// `Ok(None)` and `Ok(Some(vec![]))` are CANDIDATE (non-blocking): legitimate
/// LSP handlers return these for optional or empty-result methods. They require
/// review but do not block the gate. `unimplemented!()`, `todo!()`, and
/// `panic!`-as-stub patterns ARE blocking — they are never valid in admission.
const HOLLOW_PATTERNS: &[(&str, &str, &str, bool)] = &[
    (
        "unimplemented!()",
        "ANTI-LLM-HOLLOW-001",
        "unimplemented!() is a placeholder — hollow by law",
        true,
    ),
    ("todo!()", "ANTI-LLM-HOLLOW-002", "todo!() is a placeholder — hollow by law", true),
    ("todo!(\"", "ANTI-LLM-HOLLOW-002", "todo!() is a placeholder — hollow by law", true),
    (
        "panic!(\"not implemented\")",
        "ANTI-LLM-HOLLOW-003",
        "panic-as-stub detected — hollow by law",
        true,
    ),
    ("panic!(\"TODO\")", "ANTI-LLM-HOLLOW-003", "panic-as-stub detected — hollow by law", true),
    (
        "// TODO:",
        "ANTI-LLM-HOLLOW-004",
        "TODO comment is a placeholder — implement or formally refuse",
        true,
    ),
    (
        "// FIXME:",
        "ANTI-LLM-HOLLOW-005",
        "FIXME comment is a placeholder — implement or formally refuse",
        true,
    ),
    ("// PLACEHOLDER", "ANTI-LLM-HOLLOW-006", "PLACEHOLDER comment — hollow by law", true),
    // CANDIDATE (non-blocking): legitimate LSP handlers return these for optional results.
    (
        "Ok(Some(vec![]))",
        "ANTI-LLM-HOLLOW-007",
        "LSP handler returning empty vec — verify not a hollow stub",
        false,
    ),
    (
        "Ok(None)",
        "ANTI-LLM-HOLLOW-008",
        "LSP handler returning None unconditionally — verify not a stub",
        false,
    ),
    (
        "unreachable!()",
        "ANTI-LLM-HOLLOW-009",
        "unreachable!() in reachable code path — review if genuine",
        true,
    ),
    (
        "Box::new(|| {})",
        "ANTI-LLM-HOLLOW-010",
        "Empty closure boxed as implementation — hollow by law",
        true,
    ),
    // HOLLOW-013/014: false-success returns — empty vec/Some masked as valid LSP response (blocking)
    (
        "Ok(vec![])",
        "ANTI-LLM-HOLLOW-013",
        "LSP handler returning Ok(vec![]) — empty success is a false-success stub",
        true,
    ),
    (
        "Ok(Some(vec![]))",
        "ANTI-LLM-HOLLOW-014",
        "LSP handler returning Ok(Some(vec![])) — empty Some is a false-success stub",
        true,
    ),
];

/// TypeScript/JS hollow patterns → ANTI-LLM-HOLLOW-011
const TS_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    (
        "throw new Error('TODO')",
        "TypeScript TODO throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"TODO\")",
        "TypeScript TODO throw — hollow by law",
        true,
    ),
    (
        "throw new Error('not implemented')",
        "TypeScript not-implemented throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"not implemented\")",
        "TypeScript not-implemented throw — hollow by law",
        true,
    ),
    (
        "throw new Error('FIXME')",
        "TypeScript FIXME throw — hollow by law",
        true,
    ),
    (
        "throw new Error(\"FIXME\")",
        "TypeScript FIXME throw — hollow by law",
        true,
    ),
    (
        "// TODO: implement",
        "TypeScript TODO comment — hollow by law",
        true,
    ),
    (
        "/* PLACEHOLDER */",
        "TypeScript PLACEHOLDER comment — hollow by law",
        true,
    ),
];

/// Tera template hollow patterns → ANTI-LLM-HOLLOW-012
const TERA_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    ("{# TODO #}", "Tera TODO comment — hollow by law", true),
    ("{# PLACEHOLDER #}", "Tera PLACEHOLDER comment — hollow by law", true),
    ("{# FIXME #}", "Tera FIXME comment — hollow by law", true),
];

/// Elixir silent-swallow patterns → ANTI-LLM-HOLLOW-015
const ELIXIR_HOLLOW_PATTERNS: &[(&str, &str, bool)] = &[
    (
        "rescue _ -> :ok",
        "Elixir silent rescue swallow (`rescue _ -> :ok`) — hollow by law",
        true,
    ),
    (
        "catch _, _ -> :ok",
        "Elixir silent catch swallow (`catch _, _ -> :ok`) — hollow by law",
        true,
    ),
];

fn make_hollow_obs(filepath: &str, line_num: usize, pattern: &str, line: &str) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line: line_num,
        column: 1,
        kind: "hollow_smell".to_string(),
        construct: pattern.to_string(),
        context: line.to_string(),
        message: format!("Hollow pattern '{}' detected on line {}", pattern, line_num),
    }
}

/// Scan TypeScript/JS files for HOLLOW-011 patterns.
pub fn scan_for_hollow_ts(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        for (pattern, _msg, _blocking) in TS_HOLLOW_PATTERNS {
            if line.contains(pattern) {
                obs.push(make_hollow_obs(filepath, line_num, pattern, line));
            }
        }
    }
    obs
}

/// Scan Tera template files for HOLLOW-012 patterns.
pub fn scan_for_hollow_tera(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        for (pattern, _msg, _blocking) in TERA_HOLLOW_PATTERNS {
            if line.contains(pattern) {
                obs.push(make_hollow_obs(filepath, line_num, pattern, line));
            }
        }
    }
    obs
}

fn is_elixir_wildcard_ident(token: &str) -> bool {
    token.starts_with('_') && token.bytes().skip(1).all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Tokenize Elixir source after stripping `#` line comments (preserving string literals
/// as opaque tokens so `#` inside strings does not truncate code and text inside strings
/// never matches `rescue`/`catch`).
fn tokenize_elixir_code(content: &str) -> Vec<(String, usize)> {
    let mut tokens = Vec::new();
    let mut in_string = false;
    let mut escape = false;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let bytes = line.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            let b = bytes[i];

            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }

            if b == b'#' {
                break;
            }

            if b == b'"' {
                in_string = true;
                tokens.push(("\"\"".to_string(), line_num));
                i += 1;
                continue;
            }

            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }

            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                tokens.push(("->".to_string(), line_num));
                i += 2;
                continue;
            }

            if b == b',' {
                tokens.push((",".to_string(), line_num));
                i += 1;
                continue;
            }

            if b == b':' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push((line[start..i].to_string(), line_num));
                continue;
            }

            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric()
                        || bytes[i] == b'_'
                        || bytes[i] == b'?'
                        || bytes[i] == b'!')
                {
                    i += 1;
                }
                tokens.push((line[start..i].to_string(), line_num));
                continue;
            }

            let ch = line[i..].chars().next().unwrap();
            tokens.push((ch.to_string(), line_num));
            i += ch.len_utf8();
        }
    }

    tokens
}

/// Scan Elixir (`.ex`/`.exs`) files for comment-stripped multiline silent-swallow
/// patterns (`ANTI-LLM-HOLLOW-015`):
/// - `rescue _[ident]* -> :ok`
/// - `catch _[ident]*, _[ident]* -> :ok`
pub fn scan_for_hollow_elixir(filepath: &str, content: &str) -> Vec<Observation> {
    if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
        return Vec::new();
    }

    let lines: Vec<&str> = content.lines().collect();
    let tokens = tokenize_elixir_code(content);
    let mut obs = Vec::new();

    for i in 0..tokens.len() {
        let (tok, line_num) = &tokens[i];
        let context = lines.get(line_num.saturating_sub(1)).copied().unwrap_or("");

        if tok == "rescue"
            && i + 3 < tokens.len()
            && is_elixir_wildcard_ident(&tokens[i + 1].0)
            && tokens[i + 2].0 == "->"
            && tokens[i + 3].0 == ":ok"
        {
            obs.push(make_hollow_obs(filepath, *line_num, "rescue _ -> :ok", context));
        } else if tok == "catch"
            && i + 5 < tokens.len()
            && is_elixir_wildcard_ident(&tokens[i + 1].0)
            && tokens[i + 2].0 == ","
            && is_elixir_wildcard_ident(&tokens[i + 3].0)
            && tokens[i + 4].0 == "->"
            && tokens[i + 5].0 == ":ok"
        {
            obs.push(make_hollow_obs(filepath, *line_num, "catch _, _ -> :ok", context));
        }
    }

    obs
}

/// Scan Rust source for `let _ = ...try_*(` error-swallowing statements
/// (including `let _ = self.try_*`, `let _ = expr.try_*`, and `let _ = try_*`).
///
/// Emits observations with construct `"let_underscore_try_swallow"`, mapped to
/// blocking `ANTI-LLM-HOLLOW-016` in `evaluate`.
pub fn scan_for_silent_try_swallow(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| {
            Regex::new(r"\blet\s+_\s*=\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)*try_[A-Za-z0-9_]+\s*\(")
                .ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };
    let mut obs = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        let code = strip_rust_line_comment(line);
        if let Some(m) = re.find(code) {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: m.start(),
                end_byte: m.end(),
                line: line_idx + 1,
                column: m.start() + 1,
                kind: "hollow_smell".to_string(),
                construct: "let_underscore_try_swallow".to_string(),
                context: line.to_string(),
                message: format!(
                    "Silent discard of fallible try_* call '{}' on line {}",
                    m.as_str().trim(),
                    line_idx + 1
                ),
            });
        }
    }
    obs
}

/// Strip a trailing `//` line comment outside of string literals.
fn strip_rust_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_string = false;
    let mut escape = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }

    line
}

/// Find 1-based line numbers where a Rust function body unconditionally returns `Ok(None)`
/// (only optional `let _... = ...;` statements and a single `Ok(None)` / `return Ok(None);`).
fn find_unconditional_ok_none_lines(content: &str) -> HashSet<usize> {
    let mut flagged = HashSet::new();
    let bytes = content.as_bytes();
    let mut i = 0;
    let mut line = 1usize;
    let mut in_string = false;
    let mut in_line_comment = false;
    let mut escape = false;

    while i < bytes.len() {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            in_line_comment = false;
            i += 1;
            continue;
        }

        if in_line_comment {
            i += 1;
            continue;
        }

        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }

        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }

        // Look for keyword `fn` at an identifier boundary.
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let next_is_ws = i + 2 < bytes.len() && bytes[i + 2].is_ascii_whitespace();
        if !prev_is_ident && b == b'f' && i + 1 < bytes.len() && bytes[i + 1] == b'n' && next_is_ws {
            // Scan forward to `{` (body start) or `;` (bodyless trait signature).
            let mut j = i + 2;
            let mut j_line = line;
            let mut j_str = false;
            let mut j_cmt = false;
            let mut j_esc = false;
            let mut body_start = None;
            let mut body_start_line = line;
            let mut paren_depth = 0usize;

            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\n' {
                    j_line += 1;
                    j_cmt = false;
                    j += 1;
                    continue;
                }
                if j_cmt {
                    j += 1;
                    continue;
                }
                if j_str {
                    if j_esc {
                        j_esc = false;
                    } else if c == b'\\' {
                        j_esc = true;
                    } else if c == b'"' {
                        j_str = false;
                    }
                    j += 1;
                    continue;
                }
                if c == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                    j_cmt = true;
                    j += 2;
                    continue;
                }
                if c == b'"' {
                    j_str = true;
                    j += 1;
                    continue;
                }
                if c == b'(' {
                    paren_depth += 1;
                } else if c == b')' {
                    paren_depth = paren_depth.saturating_sub(1);
                } else if c == b';' && paren_depth == 0 {
                    break;
                } else if c == b'{' && paren_depth == 0 {
                    body_start = Some(j + 1);
                    body_start_line = j_line;
                    break;
                }
                j += 1;
            }

            if let Some(start) = body_start {
                // Find matching `}`.
                let mut k = start;
                let mut depth = 1usize;
                let mut k_str = false;
                let mut k_cmt = false;
                let mut k_esc = false;
                let mut body_end = None;

                while k < bytes.len() {
                    let c = bytes[k];
                    if c == b'\n' {
                        k_cmt = false;
                        k += 1;
                        continue;
                    }
                    if k_cmt {
                        k += 1;
                        continue;
                    }
                    if k_str {
                        if k_esc {
                            k_esc = false;
                        } else if c == b'\\' {
                            k_esc = true;
                        } else if c == b'"' {
                            k_str = false;
                        }
                        k += 1;
                        continue;
                    }
                    if c == b'/' && k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                        k_cmt = true;
                        k += 2;
                        continue;
                    }
                    if c == b'"' {
                        k_str = true;
                        k += 1;
                        continue;
                    }
                    if c == b'{' {
                        depth += 1;
                    } else if c == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            body_end = Some(k);
                            break;
                        }
                    }
                    k += 1;
                }

                if let Some(end) = body_end {
                    let body = &content[start..end];
                    if let Some(rel_line) = body_is_unconditional_ok_none(body) {
                        flagged.insert(body_start_line + rel_line);
                    }
                }
            }
        }

        i += 1;
    }

    flagged
}

/// If `body` contains only optional `let _... = ...;` statements and a single
/// `Ok(None)` or `return Ok(None);`, returns the 0-based line offset of `Ok(None)`.
fn body_is_unconditional_ok_none(body: &str) -> Option<usize> {
    let cleaned: String = body
        .lines()
        .map(strip_rust_line_comment)
        .collect::<Vec<_>>()
        .join("\n");

    let mut meaningful: Vec<&str> = Vec::new();
    for stmt in cleaned.split(';') {
        let s = stmt.trim();
        if s.is_empty() {
            continue;
        }
        if is_ignored_binding_stmt(s) {
            continue;
        }
        meaningful.push(s);
    }

    if meaningful.len() != 1 {
        return None;
    }

    let expr = meaningful[0]
        .strip_prefix("return")
        .map(str::trim)
        .filter(|rest| !rest.is_empty() && meaningful[0].as_bytes().get(6).is_some_and(|b| b.is_ascii_whitespace()))
        .unwrap_or(meaningful[0]);

    if expr == "Ok(None)" {
        for (idx, line) in body.lines().enumerate() {
            if strip_rust_line_comment(line).contains("Ok(None)") {
                return Some(idx);
            }
        }
    }

    None
}

fn is_ignored_binding_stmt(stmt: &str) -> bool {
    let Some(rest) = stmt.strip_prefix("let") else {
        return false;
    };
    if !rest.starts_with(char::is_whitespace) {
        return false;
    }
    let rest = rest.trim_start();
    let Some((lhs, _rhs)) = rest.split_once('=') else {
        return false;
    };
    let lhs = lhs.trim();
    lhs == "_"
        || (lhs.starts_with('_')
            && lhs.bytes().skip(1).all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// Returns `true` when `lines[line_idx]` contains a hollow `unreachable!` call:
/// - bare `unreachable!()`
/// - empty `unreachable!("")`
/// - stub message (`todo`, `fixme`, `not implemented`, `placeholder`, `stub`, `unimplemented`)
/// - non-documented / non-string-literal argument
///
/// Documented invariant forms like `unreachable!("explicit invariant...")` return `false`.
fn is_hollow_unreachable_line(lines: &[&str], line_idx: usize) -> bool {
    let code = strip_rust_line_comment(lines[line_idx]);
    let Some(pos) = code.find("unreachable!(") else {
        return false;
    };

    let after_open = &code[pos + "unreachable!(".len()..];
    let mut combined = after_open.to_string();
    // Look ahead up to 2 lines to inspect multiline `unreachable!(\n "reason"\n)`.
    if !combined.contains(')') {
        for extra in lines.iter().skip(line_idx + 1).take(2) {
            combined.push(' ');
            combined.push_str(strip_rust_line_comment(extra));
            if combined.contains(')') {
                break;
            }
        }
    }

    let arg = combined.trim_start();
    if arg.starts_with(')') {
        // Bare `unreachable!()`.
        return true;
    }

    if let Some(str_rest) = arg.strip_prefix('"') {
        let mut msg = String::new();
        let mut escape = false;
        let mut closed = false;
        for ch in str_rest.chars() {
            if escape {
                msg.push(ch);
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                msg.push(ch);
            }
        }

        if !closed {
            return true;
        }

        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return true;
        }

        let lower = trimmed.to_ascii_lowercase();
        let is_stub_msg = lower.contains("todo")
            || lower.contains("fixme")
            || lower.contains("not implemented")
            || lower.contains("placeholder")
            || lower.contains("unimplemented")
            || lower == "stub";
        return is_stub_msg;
    }

    true
}

/// Scan Rust source line-by-line for hollow implementation patterns.
///
/// Called from `engine::scan_file` for `.rs` files, producing observations
/// whose `context` field is the raw source line. `hollow::evaluate` then
/// matches `HOLLOW_PATTERNS` against those observations.
pub fn scan_for_hollow(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let unconditional_ok_none = find_unconditional_ok_none_lines(content);

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim_start();

        for (pattern, code, _msg, _blocking) in HOLLOW_PATTERNS {
            match *code {
                "ANTI-LLM-HOLLOW-008" => {
                    if unconditional_ok_none.contains(&line_num) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
                "ANTI-LLM-HOLLOW-009" => {
                    if !trimmed.starts_with("//") && is_hollow_unreachable_line(&lines, line_idx) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
                _ => {
                    if line.contains(pattern) {
                        obs.push(make_hollow_obs(filepath, line_num, pattern, line));
                    }
                }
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
        if config.is_suppression_allowed(&o.file_path) {
            continue;
        }

        let is_ts = o.file_path.ends_with(".ts")
            || o.file_path.ends_with(".tsx")
            || o.file_path.ends_with(".js")
            || o.file_path.ends_with(".jsx")
            || o.file_path.ends_with(".mts")
            || o.file_path.ends_with(".mjs")
            || o.file_path.ends_with(".cts")
            || o.file_path.ends_with(".cjs");
        let is_tera = o.file_path.ends_with(".tera");
        let is_rs = o.file_path.ends_with(".rs");
        let is_ex = o.file_path.ends_with(".ex") || o.file_path.ends_with(".exs");

        if is_rs {
            let trimmed_ctx = o.context.trim_start();
            for (pattern, code, msg, blocking) in HOLLOW_PATTERNS {
                let matched = match *code {
                    "ANTI-LLM-HOLLOW-008" => {
                        o.construct == *pattern
                            && !trimmed_ctx.starts_with("//")
                            && !o.context.contains("=>")
                    }
                    "ANTI-LLM-HOLLOW-009" => {
                        o.construct == *pattern && !trimmed_ctx.starts_with("//")
                    }
                    _ => o.context.contains(pattern) || o.construct.contains(pattern),
                };
                if matched {
                    diags.push(AntiLlmDiagnostic {
                        code: code.to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "Placeholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real implementation or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof: "Provide transcript + receipt showing real behavior"
                            .to_string(),
                    });
                }
            }
            if o.construct == "let_underscore_try_swallow" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-HOLLOW-016".to_string(),
                    category: "hollow_implementation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Fallible try_* result silently discarded via `let _ = ...` — swallows errors.".to_string(),
                    forbidden_implication: "DiscardedTryResult => OperationSucceeded".to_string(),
                    blocking: true,
                    required_correction: "Propagate the error with `?`, handle it explicitly in `match`/`if let Err(e)`, or record a typed refusal.".to_string(),
                    required_next_proof: "Inject a failing try_* return and prove the caller surfaces the error instead of continuing.".to_string(),
                });
            }
        } else if is_ts {
            for (pattern, msg, blocking) in TS_HOLLOW_PATTERNS {
                if o.context.contains(pattern) || o.construct.contains(pattern) {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-011".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "TsPlaceholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real implementation or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof: "Provide transcript + receipt showing real behavior"
                            .to_string(),
                    });
                }
            }
        } else if is_tera {
            for (pattern, msg, blocking) in TERA_HOLLOW_PATTERNS {
                if o.context.contains(pattern) || o.construct.contains(pattern) {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-012".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "TeraPlaceholder({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Replace with real Tera template content or formal Refuses-by-law declaration"
                                .to_string(),
                        required_next_proof:
                            "Provide transcript + receipt showing real template behavior"
                                .to_string(),
                    });
                }
            }
        } else if is_ex {
            for (pattern, msg, blocking) in ELIXIR_HOLLOW_PATTERNS {
                if o.construct == *pattern {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-HOLLOW-015".to_string(),
                        category: "hollow_implementation".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: msg.to_string(),
                        forbidden_implication: format!(
                            "ElixirSilentSwallow({}) => HollowAdmission",
                            pattern.trim()
                        ),
                        blocking: *blocking,
                        required_correction:
                            "Handle or re-raise the error explicitly, or return a typed error"
                                .to_string(),
                        required_next_proof:
                            "Provide test proving error propagation or explicit refusal"
                                .to_string(),
                    });
                }
            }
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn elixir_detects_single_line_rescue_and_catch_swallows() {
        let src = "\
def run do
  try do
    work()
  rescue _ -> :ok
  end

  try do
    work()
  rescue _e -> :ok
  end

  try do
    work()
  catch _, _ -> :ok
  end

  try do
    work()
  catch _kind, _reason -> :ok
  end
end
";
        let obs = scan_for_hollow_elixir("lib/demo.ex", src);
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0].line, 4);
        assert_eq!(obs[0].construct, "rescue _ -> :ok");
        assert_eq!(obs[1].line, 9);
        assert_eq!(obs[1].construct, "rescue _ -> :ok");
        assert_eq!(obs[2].line, 14);
        assert_eq!(obs[2].construct, "catch _, _ -> :ok");
        assert_eq!(obs[3].line, 19);
        assert_eq!(obs[3].construct, "catch _, _ -> :ok");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 4);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-HOLLOW-015" && d.blocking));
    }

    #[test]
    fn elixir_detects_multiline_swallows_and_inline_comments() {
        let src = "\
def run do
  try do
    work()
  rescue
    _ -> :ok
  end

  try do
    work()
  catch
    _, _ -> :ok
  end

  try do
    work()
  rescue _ -> # swallow error
    :ok
  end

  try do
    work()
  catch _k, _r -> # ignore
    :ok
  end
end
";
        let obs = scan_for_hollow_elixir("test/demo_test.exs", src);
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0].line, 4);
        assert_eq!(obs[0].construct, "rescue _ -> :ok");
        assert_eq!(obs[1].line, 10);
        assert_eq!(obs[1].construct, "catch _, _ -> :ok");
        assert_eq!(obs[2].line, 16);
        assert_eq!(obs[2].construct, "rescue _ -> :ok");
        assert_eq!(obs[3].line, 22);
        assert_eq!(obs[3].construct, "catch _, _ -> :ok");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 4);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-HOLLOW-015" && d.blocking));
    }

    #[test]
    fn elixir_ignores_non_swallows_comments_strings_and_other_extensions() {
        let src = "\
# rescue _ -> :ok
# catch _, _ -> :ok
def run do
  _msg = \"rescue _ -> :ok\"
  _hash = \"#\"
  try do
    work()
  rescue
    e -> {:error, e}
  end

  try do
    work()
  catch
    _kind, _reason -> :ok_handled
  end
end
";
        assert!(scan_for_hollow_elixir("lib/clean.ex", src).is_empty());
        assert!(scan_for_hollow_elixir("lib/other.rs", "rescue _ -> :ok").is_empty());
    }

    #[test]
    fn hollow_008_flags_unconditional_ok_none_stub_functions() {
        let src = "\
fn stub_single() -> Result<Option<i32>, ()> { Ok(None) }

fn stub_multi(x: i32) -> Result<Option<i32>, ()> {
    let _ = x;
    Ok(None)
}

pub fn stub_return(x: i32) -> Result<Option<i32>, ()> {
    let _unused = x;
    return Ok(None);
}
";
        let obs = scan_for_hollow("src/handlers.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let h8: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-HOLLOW-008").collect();
        assert_eq!(h8.len(), 3, "expected 3 HOLLOW-008 hits, got {h8:?}");
        assert_eq!(h8[0].line, 1);
        assert_eq!(h8[1].line, 5);
        assert_eq!(h8[2].line, 10);
    }

    #[test]
    fn hollow_008_ignores_legitimate_option_returns_and_comments() {
        let src = "\
/// Returns Ok(None) when unset.
fn parse_opt(v: Option<serde_json::Value>) -> Result<Option<i32>, String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(other) => other.as_i64().map(|n| Some(n as i32)).ok_or_else(|| \"bad\".into()),
    }
}

fn find_item(items: &[i32]) -> Result<Option<i32>, ()> {
    if items.is_empty() {
        return Ok(None);
    }
    Ok(Some(items[0]))
}

fn read_env(k: &str) -> Result<Option<String>, String> {
    match std::env::var(k) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
";
        let obs = scan_for_hollow("src/abi.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(
            diags.iter().all(|d| d.code != "ANTI-LLM-HOLLOW-008"),
            "unexpected HOLLOW-008 false positives: {diags:?}"
        );

        // Also guard direct evaluate() calls carrying a match-arm or comment context.
        let manual = vec![
            make_hollow_obs("src/abi.rs", 1, "Ok(None)", "None | Some(Value::Null) => Ok(None),"),
            make_hollow_obs("src/abi.rs", 2, "Ok(None)", "/// returns Ok(None)"),
        ];
        assert!(
            evaluate(&manual, &AntiLlmConfig::default()).is_empty(),
            "direct evaluate should ignore match-arm and comment Ok(None)"
        );
    }

    #[test]
    fn hollow_009_flags_bare_empty_and_stub_unreachable() {
        let src = "\
fn demo(x: i32) {
    match x {
        1 => {}
        2 => unreachable!(),
        3 => unreachable!(\"\"),
        4 => unreachable!(\"TODO: handle 4\"),
        5 => unreachable!(\"not implemented yet\"),
        _ => {}
    }
}
";
        let obs = scan_for_hollow("src/demo.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        let h9: Vec<_> = diags.iter().filter(|d| d.code == "ANTI-LLM-HOLLOW-009").collect();
        assert_eq!(h9.len(), 4, "expected 4 HOLLOW-009 hits, got {h9:?}");
        assert_eq!(h9[0].line, 4);
        assert_eq!(h9[1].line, 5);
        assert_eq!(h9[2].line, 6);
        assert_eq!(h9[3].line, 7);
        assert!(h9.iter().all(|d| d.blocking));
    }

    #[test]
    fn hollow_009_ignores_documented_invariants_and_comments() {
        let src = "\
/// Example: _ => unreachable!()
fn demo(x: i32) {
    match x {
        1 => unreachable!(\"explicit invariant: guarded by caller above\"),
        2 => unreachable!(
            \"grouped only contains the 7 step predicates matched above\"
        ),
        _ => {}
    }
}
";
        let obs = scan_for_hollow("src/invariant.rs", src);
        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(
            diags.iter().all(|d| d.code != "ANTI-LLM-HOLLOW-009"),
            "unexpected HOLLOW-009 false positives: {diags:?}"
        );
    }
}
