//! AST-level secret logging, unbounded exception inspection, and HTTP error leak checks.
//!
//! These checks walk parsed [`ElixirAst`] nodes and re-tokenize expression fragments
//! (including `#{...}` string interpolations) using the native Elixir lexer rather than
//! regexes, so comments and plain string prose are ignored.

use std::collections::HashSet;

use crate::observations::Observation;

use super::lexer;
use super::types::{Call, Clause, ElixirAst, Span, Token, TokenKind};

const KIND_ELIXIR_AST: &str = "elixir_ast";
const CONSTRUCT_SECRET_LOG: &str = "elixir_ast_secret_log";
const CONSTRUCT_UNBOUNDED_INSPECT: &str = "elixir_ast_unbounded_inspect";
const CONSTRUCT_HTTP_ERR_LEAK: &str = "elixir_ast_http_err_leak";
const MAX_CONTEXT_CHARS: usize = 120;
const MAX_INTERP_DEPTH: usize = 16;

const LOGGER_LEVELS: &[&str] =
    &["debug", "info", "warning", "warn", "error", "critical", "alert", "emergency"];

const SENSITIVE_NAMES: &[&str] = &[
    "body",
    "payload",
    "props",
    "headers",
    "message",
    "token",
    "secret",
    "password",
    "credential",
    "credentials",
    "private_key",
    "pem",
    "der",
    "cert",
];

const HTTP_RESPONSE_FUNCS: &[&str] = &["send_json", "send_resp", "json"];

const SAFE_REDACT_FUNCS: &[&str] = &["reason_class", "safe_reason_class", "byte_size"];

const ERROR_STATUS_ATOMS: &[&str] = &[
    "bad_request",
    "unauthorized",
    "forbidden",
    "not_found",
    "method_not_allowed",
    "conflict",
    "unprocessable_entity",
    "too_many_requests",
    "internal_server_error",
    "bad_gateway",
    "service_unavailable",
    "gateway_timeout",
    "error",
];

const OK_STATUS_ATOMS: &[&str] = &["ok", "created", "accepted", "no_content"];

/// Runs secret-logging, unbounded exception-inspection, and HTTP error-leak checks over `ast`.
#[must_use]
pub fn check_secrets(ast: &ElixirAst) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut seen = HashSet::new();

    // 1. `elixir_ast_secret_log`: Logger.<level> calls inspecting sensitive variables.
    for call in ast.all_calls() {
        check_secret_log_call(&ast.file_path, call, &mut obs, &mut seen);
        // 3. `elixir_ast_http_err_leak`: send_json/send_resp/json error responses leaking
        // Exception.message(...) or inspect(...).
        check_http_err_leak_call(&ast.file_path, call, &mut obs, &mut seen);
    }

    // 2. `elixir_ast_unbounded_inspect`: Logger.<level> calls inside rescue/catch clauses
    // inspecting or calling Exception.message/1 on the bound exception/reason variable.
    for clause in ast.all_clauses("rescue").into_iter().chain(ast.all_clauses("catch")) {
        check_clause_unbounded_inspect(&ast.file_path, clause, &mut obs, &mut seen);
    }

    obs
}

fn check_secret_log_call(
    file_path: &str,
    call: &Call,
    obs: &mut Vec<Observation>,
    seen: &mut HashSet<(&'static str, usize, usize)>,
) {
    if !is_logger_call(call) {
        return;
    }

    for arg in &call.args_raw {
        let tokens = collect_code_tokens(arg, 0);
        for inspect_arg in find_inspect_first_args(&tokens) {
            if is_safe_redaction(inspect_arg) {
                continue;
            }
            if let Some(sensitive_name) = extract_sensitive_var(inspect_arg) {
                let key = (CONSTRUCT_SECRET_LOG, call.span.line, call.span.column);
                if seen.insert(key) {
                    let ctx = format_call(call);
                    obs.push(make_obs(
                        file_path,
                        call.span,
                        CONSTRUCT_SECRET_LOG,
                        &ctx,
                        format!(
                            "Secret log: Logger.{} inspects sensitive variable '{}' — log a redacted summary (e.g. byte_size({})) instead",
                            call.name, sensitive_name, sensitive_name
                        ),
                    ));
                }
                return;
            }
        }
    }
}

fn check_clause_unbounded_inspect(
    file_path: &str,
    clause: &Clause,
    obs: &mut Vec<Observation>,
    seen: &mut HashSet<(&'static str, usize, usize)>,
) {
    let bound_vars = extract_clause_bound_vars(&clause.pattern);
    if bound_vars.is_empty() {
        return;
    }

    let tokens = collect_code_tokens(&clause.body_text, 0);
    for (level, arg_tokens) in find_logger_call_args(&tokens) {
        if let Some(hit) = find_unbounded_in_args(&arg_tokens, &bound_vars) {
            let key = (CONSTRUCT_UNBOUNDED_INSPECT, clause.span.line, clause.span.column);
            if seen.insert(key) {
                let ctx = format!("{} -> Logger.{}({hit})", clause.pattern.trim(), level);
                obs.push(make_obs(
                    file_path,
                    clause.span,
                    CONSTRUCT_UNBOUNDED_INSPECT,
                    &ctx,
                    format!(
                        "Unbounded exception inspect in {} clause: Logger.{level} logs {hit} — redact with .__struct__ or reason_class/1",
                        clause.kind
                    ),
                ));
            }
            return;
        }
    }
}

fn check_http_err_leak_call(
    file_path: &str,
    call: &Call,
    obs: &mut Vec<Observation>,
    seen: &mut HashSet<(&'static str, usize, usize)>,
) {
    if !is_http_response_call(call) {
        return;
    }

    let has_exception_msg = call
        .args_raw
        .iter()
        .any(|arg| !find_exception_message_first_args(&collect_code_tokens(arg, 0)).is_empty());

    let has_unsafe_inspect = call.args_raw.iter().any(|arg| {
        let tokens = collect_code_tokens(arg, 0);
        find_inspect_first_args(&tokens).into_iter().any(|first_arg| !is_safe_redaction(first_arg))
    });

    if !has_exception_msg && !has_unsafe_inspect {
        return;
    }

    // Exception.message(...) in an HTTP response is always an error leak.
    // For inspect(...), skip explicit 2xx/3xx success responses.
    if !has_exception_msg && is_explicit_ok_status(&call.args_raw) {
        return;
    }

    let leak_kind = if has_exception_msg { "Exception.message(...)" } else { "inspect(...)" };

    let key = (CONSTRUCT_HTTP_ERR_LEAK, call.span.line, call.span.column);
    if seen.insert(key) {
        let ctx = format_call(call);
        obs.push(make_obs(
            file_path,
            call.span,
            CONSTRUCT_HTTP_ERR_LEAK,
            &ctx,
            format!(
                "HTTP error leak: {} response includes raw {leak_kind} — return a bounded error code instead",
                call.name
            ),
        ));
    }
}

fn make_obs(
    file_path: &str,
    span: Span,
    construct: &str,
    context: &str,
    message: String,
) -> Observation {
    Observation {
        file_path: file_path.to_string(),
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        line: span.line,
        column: span.column,
        kind: KIND_ELIXIR_AST.to_string(),
        construct: construct.to_string(),
        context: context.chars().take(MAX_CONTEXT_CHARS).collect(),
        message,
    }
}

fn format_call(call: &Call) -> String {
    let args = call.args_raw.join(", ");
    match call.receiver.as_deref() {
        Some(recv) => format!("{recv}.{}({args})", call.name),
        None => format!("{}({args})", call.name),
    }
}

fn is_logger_call(call: &Call) -> bool {
    matches!(call.receiver.as_deref(), Some("Logger" | "Elixir.Logger"))
        && LOGGER_LEVELS.contains(&call.name.as_str())
}

fn is_http_response_call(call: &Call) -> bool {
    if !HTTP_RESPONSE_FUNCS.contains(&call.name.as_str()) {
        return false;
    }
    matches!(call.receiver.as_deref(), None | Some("Plug.Conn" | "Phoenix.Controller" | "Conn"))
}

fn is_explicit_ok_status(args_raw: &[String]) -> bool {
    for arg in args_raw {
        let trimmed = arg.trim();
        if let Ok(code) = trimmed.parse::<u16>() {
            if code >= 400 {
                return false;
            }
            if (100..400).contains(&code) {
                return true;
            }
        }
        if let Some(atom) = trimmed.strip_prefix(':') {
            if ERROR_STATUS_ATOMS.contains(&atom) {
                return false;
            }
            if OK_STATUS_ATOMS.contains(&atom) {
                return true;
            }
        }
    }
    false
}

/// Tokenizes `src` into Elixir code tokens, skipping comments and plain string prose
/// while recursively extracting and tokenizing `#{...}` interpolation bodies.
fn collect_code_tokens(src: &str, depth: usize) -> Vec<Token> {
    if depth >= MAX_INTERP_DEPTH {
        return Vec::new();
    }
    let (raw_tokens, _errors) = lexer::tokenize(src);
    let mut out = Vec::with_capacity(raw_tokens.len());

    for tok in raw_tokens {
        match tok.kind {
            TokenKind::Eof | TokenKind::Newline => continue,
            TokenKind::StringLit(ref content) => {
                for expr in extract_interpolations(content) {
                    out.extend(collect_code_tokens(expr, depth + 1));
                }
            }
            _ => out.push(tok),
        }
    }

    out
}

/// Extracts top-level `#{...}` expression slices from a string literal body.
fn extract_interpolations(content: &str) -> Vec<&str> {
    let bytes = content.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'#' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'\\' => {
                        j += 1;
                    }
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 && j > start {
                let end = j - 1;
                if let Some(slice) = content.get(start..end) {
                    out.push(slice);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    out
}

/// Returns the index of the matching `RParen` for an `LParen` at `open_idx`.
fn find_matching_rparen(tokens: &[Token], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok.kind {
            TokenKind::LParen => depth += 1,
            TokenKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Returns the token slice for the first comma-separated argument inside `tokens[inner_start..inner_end]`.
fn first_arg_slice(tokens: &[Token], inner_start: usize, inner_end: usize) -> &[Token] {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;

    for (idx, tok) in tokens.iter().enumerate().take(inner_end).skip(inner_start) {
        match tok.kind {
            TokenKind::LParen => paren += 1,
            TokenKind::RParen => paren = paren.saturating_sub(1),
            TokenKind::LBracket => bracket += 1,
            TokenKind::RBracket => bracket = bracket.saturating_sub(1),
            TokenKind::LBrace => brace += 1,
            TokenKind::RBrace => brace = brace.saturating_sub(1),
            TokenKind::Comma if paren == 0 && bracket == 0 && brace == 0 => {
                return &tokens[inner_start..idx];
            }
            _ => {}
        }
    }

    &tokens[inner_start..inner_end]
}

/// Finds first-argument token slices for every `inspect(...)` or `Kernel.inspect(...)` call.
fn find_inspect_first_args(tokens: &[Token]) -> Vec<&[Token]> {
    let mut out = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let is_bare_inspect = matches!(&tokens[i].kind, TokenKind::Ident(name) if name == "inspect")
            && (i == 0 || !matches!(&tokens[i - 1].kind, TokenKind::Op(op) if op == "."));

        let is_kernel_inspect = i >= 2
            && matches!(&tokens[i - 2].kind, TokenKind::Alias(a) if a == "Kernel")
            && matches!(&tokens[i - 1].kind, TokenKind::Op(op) if op == ".")
            && matches!(&tokens[i].kind, TokenKind::Ident(name) if name == "inspect");

        if (is_bare_inspect || is_kernel_inspect)
            && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::LParen))
        {
            if let Some(close_idx) = find_matching_rparen(tokens, i + 1) {
                let first = first_arg_slice(tokens, i + 2, close_idx);
                if !first.is_empty() {
                    out.push(first);
                }
            }
        }
        i += 1;
    }

    out
}

/// Finds first-argument token slices for every `Exception.message(...)` call.
fn find_exception_message_first_args(tokens: &[Token]) -> Vec<&[Token]> {
    let mut out = Vec::new();
    let mut i = 0;

    while i + 3 < tokens.len() {
        if matches!(&tokens[i].kind, TokenKind::Alias(a) if a == "Exception")
            && matches!(&tokens[i + 1].kind, TokenKind::Op(op) if op == ".")
            && matches!(&tokens[i + 2].kind, TokenKind::Ident(name) if name == "message")
            && matches!(tokens[i + 3].kind, TokenKind::LParen)
        {
            if let Some(close_idx) = find_matching_rparen(tokens, i + 3) {
                let first = first_arg_slice(tokens, i + 4, close_idx);
                if !first.is_empty() {
                    out.push(first);
                }
            }
        }
        i += 1;
    }

    out
}

/// Finds `(level, arg_tokens)` for `Logger.<level>` calls inside a clause body token stream.
fn find_logger_call_args(tokens: &[Token]) -> Vec<(&str, Vec<Token>)> {
    let mut out = Vec::new();
    let mut i = 0;

    while i + 2 < tokens.len() {
        let is_logger = matches!(&tokens[i].kind, TokenKind::Alias(a) if a == "Logger")
            && matches!(&tokens[i + 1].kind, TokenKind::Op(op) if op == ".");

        if is_logger {
            if let TokenKind::Ident(ref level) = tokens[i + 2].kind {
                if LOGGER_LEVELS.contains(&level.as_str()) {
                    let arg_start = i + 3;
                    if matches!(tokens.get(arg_start).map(|t| &t.kind), Some(TokenKind::LParen)) {
                        if let Some(close_idx) = find_matching_rparen(tokens, arg_start) {
                            out.push((level.as_str(), tokens[arg_start + 1..close_idx].to_vec()));
                            i = close_idx + 1;
                            continue;
                        }
                    } else {
                        // Unparenthesized Logger call: consume until semicolon or end.
                        let mut end = arg_start;
                        let mut depth = 0usize;
                        while end < tokens.len() {
                            match tokens[end].kind {
                                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                                    depth += 1;
                                }
                                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                                    depth = depth.saturating_sub(1);
                                }
                                TokenKind::Semi if depth == 0 => break,
                                TokenKind::Keyword(ref kw) if kw == "end" && depth == 0 => break,
                                _ => {}
                            }
                            end += 1;
                        }
                        if end > arg_start {
                            out.push((level.as_str(), tokens[arg_start..end].to_vec()));
                            i = end;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    out
}

/// Checks whether an expression represents a safe redaction (`.__struct__`,
/// `reason_class(...)`, `safe_reason_class(...)`, or `byte_size(...)`).
fn is_safe_redaction(tokens: &[Token]) -> bool {
    if tokens.is_empty() {
        return false;
    }

    // Any `.__struct__` access is a safe tag.
    for pair in tokens.windows(2) {
        if matches!(&pair[0].kind, TokenKind::Op(op) if op == ".")
            && matches!(&pair[1].kind, TokenKind::Ident(name) if name == "__struct__")
        {
            return true;
        }
    }

    // Direct call to a safe redaction helper (with or without module receiver).
    for (idx, tok) in tokens.iter().enumerate() {
        if let TokenKind::Ident(name) = &tok.kind {
            if SAFE_REDACT_FUNCS.contains(&name.as_str())
                && matches!(tokens.get(idx + 1).map(|t| &t.kind), Some(TokenKind::LParen))
            {
                return true;
            }
        }
    }

    false
}

/// Extracts a sensitive variable name if `arg_tokens` is a bare variable or simple field access
/// (e.g. `body`, `auth_token`, `conn.headers`, `req.body`) whose name matches [`SENSITIVE_NAMES`].
fn extract_sensitive_var(arg_tokens: &[Token]) -> Option<&str> {
    match arg_tokens {
        [Token { kind: TokenKind::Ident(name), .. }] if is_sensitive_name(name) => {
            Some(name.as_str())
        }
        [Token { kind: TokenKind::Ident(_), .. }, Token { kind: TokenKind::Op(op), .. }, Token { kind: TokenKind::Ident(field), .. }]
            if op == "." && field != "__struct__" && is_sensitive_name(field) =>
        {
            Some(field.as_str())
        }
        _ => None,
    }
}

/// Matches sensitive names using `_` word boundaries so `der` does not falsely match
/// `order`, `sender`, or `render`.
fn is_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for &sensitive in SENSITIVE_NAMES {
        if lower == sensitive {
            return true;
        }
        if sensitive.contains('_') {
            if lower.starts_with(&format!("{sensitive}_"))
                || lower.ends_with(&format!("_{sensitive}"))
                || lower.contains(&format!("_{sensitive}_"))
            {
                return true;
            }
        } else if lower.split('_').any(|part| part == sensitive) {
            return true;
        }
    }
    false
}

/// Extracts bound variable names from a `rescue` or `catch` clause pattern.
fn extract_clause_bound_vars(pattern: &str) -> HashSet<String> {
    let (tokens, _errors) = lexer::tokenize(pattern);
    let mut vars = HashSet::new();

    for (idx, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::Keyword(kw) if kw == "in" || kw == "when" => break,
            TokenKind::Ident(name) if name != "_" => {
                let prev_is_dot =
                    idx > 0 && matches!(&tokens[idx - 1].kind, TokenKind::Op(op) if op == ".");
                let next_is_lparen =
                    matches!(tokens.get(idx + 1).map(|t| &t.kind), Some(TokenKind::LParen));
                if !prev_is_dot && !next_is_lparen {
                    vars.insert(name.clone());
                }
            }
            _ => {}
        }
    }

    vars
}

fn is_bound_var_ref(arg_tokens: &[Token], bound_vars: &HashSet<String>) -> Option<String> {
    match arg_tokens {
        [Token { kind: TokenKind::Ident(name), .. }] if bound_vars.contains(name) => {
            Some(name.clone())
        }
        [Token { kind: TokenKind::Ident(name), .. }, Token { kind: TokenKind::Op(op), .. }, Token { kind: TokenKind::Ident(field), .. }]
            if op == "." && field != "__struct__" && bound_vars.contains(name) =>
        {
            Some(format!("{name}.{field}"))
        }
        _ => None,
    }
}

fn find_unbounded_in_args(tokens: &[Token], bound_vars: &HashSet<String>) -> Option<String> {
    for first_arg in find_inspect_first_args(tokens) {
        if is_safe_redaction(first_arg) {
            continue;
        }
        if let Some(var_ref) = is_bound_var_ref(first_arg, bound_vars) {
            return Some(format!("inspect({var_ref})"));
        }
    }

    for first_arg in find_exception_message_first_args(tokens) {
        if is_safe_redaction(first_arg) {
            continue;
        }
        if let Some(var_ref) = is_bound_var_ref(first_arg, bound_vars) {
            return Some(format!("Exception.message({var_ref})"));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::elixir_ast::types::{FuncDef, ModuleDef};

    fn span(start_byte: usize, end_byte: usize, line: usize, column: usize) -> Span {
        Span { start_byte, end_byte, line, column }
    }

    fn base_ast(file_path: &str) -> ElixirAst {
        ElixirAst {
            file_path: file_path.to_string(),
            modules: Vec::new(),
            top_level_funcs: Vec::new(),
            top_level_calls: Vec::new(),
            top_level_clauses: Vec::new(),
            attrs: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn make_call(receiver: Option<&str>, name: &str, args: &[&str], s: Span) -> Call {
        Call {
            receiver: receiver.map(str::to_string),
            name: name.to_string(),
            args_raw: args.iter().map(|a| (*a).to_string()).collect(),
            has_do_block: false,
            span: s,
        }
    }

    #[test]
    fn flags_secret_log_on_sensitive_names_and_interpolation() {
        let mut ast = base_ast("lib/app/auth.ex");
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "debug",
            &["\"req=#{inspect(body)}\""],
            span(0, 30, 10, 5),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "error",
            &["inspect(private_key, limit: 5)"],
            span(31, 65, 11, 5),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "warning",
            &["inspect(conn.headers)"],
            span(66, 95, 12, 5),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "info",
            &["inspect(auth_token)"],
            span(96, 120, 13, 5),
        ));

        let obs = check_secrets(&ast);
        assert_eq!(obs.len(), 4);
        assert!(obs.iter().all(|o| o.construct == CONSTRUCT_SECRET_LOG));
        assert!(obs.iter().all(|o| o.kind == KIND_ELIXIR_AST));
        assert_eq!(obs[0].line, 10);
        assert_eq!(obs[1].line, 11);
        assert_eq!(obs[2].line, 12);
        assert_eq!(obs[3].line, 13);
    }

    #[test]
    fn secret_log_negative_controls_and_word_boundaries() {
        let mut ast = base_ast("lib/app/auth.ex");
        // Safe summaries and redactions.
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "info",
            &["\"size=#{byte_size(body)}\""],
            span(0, 30, 1, 1),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "info",
            &["inspect(byte_size(body))"],
            span(31, 60, 2, 1),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "error",
            &["inspect(secret.__struct__)"],
            span(61, 90, 3, 1),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "debug",
            &["inspect(Smalt.SafeLog.reason_class(token))"],
            span(91, 140, 4, 1),
        ));
        // Plain string prose without interpolation must not trigger.
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "warning",
            &["\"never call inspect(password) in logs\""],
            span(141, 180, 5, 1),
        ));
        // Non-sensitive words containing `der` substring must not trigger.
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "info",
            &["inspect(order)"],
            span(181, 200, 6, 1),
        ));
        ast.top_level_calls.push(make_call(
            Some("Logger"),
            "info",
            &["inspect(sender)"],
            span(201, 220, 7, 1),
        ));

        let obs = check_secrets(&ast);
        assert!(obs.is_empty(), "expected no findings, got {obs:?}");
    }

    #[test]
    fn flags_unbounded_inspect_in_rescue_and_catch_clauses() {
        let mut ast = base_ast("lib/app/worker.ex");
        let f = FuncDef {
            kind: "def".to_string(),
            name: "run".to_string(),
            arity: 0,
            args_raw: Vec::new(),
            guard_raw: None,
            body_tokens: Vec::new(),
            body_text: "work()".to_string(),
            calls: Vec::new(),
            rescues: vec![
                Clause {
                    kind: "rescue".to_string(),
                    pattern: "e in RuntimeError".to_string(),
                    body_text: "Logger.error(\"failed: #{inspect(e)}\"); {:error, :boom}"
                        .to_string(),
                    span: span(20, 80, 12, 5),
                },
                Clause {
                    kind: "rescue".to_string(),
                    pattern: "err".to_string(),
                    body_text: "Logger.warning(Exception.message(err))".to_string(),
                    span: span(81, 130, 15, 5),
                },
            ],
            catches: vec![Clause {
                kind: "catch".to_string(),
                pattern: ":exit, reason".to_string(),
                body_text: "Logger.error(\"exit: #{inspect(reason)}\")".to_string(),
                span: span(131, 190, 18, 5),
            }],
            else_clauses: Vec::new(),
            span: span(0, 200, 10, 3),
        };
        ast.modules.push(ModuleDef {
            name: "App.Worker".to_string(),
            span: span(0, 210, 1, 1),
            attrs: Vec::new(),
            funcs: vec![f],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });

        let obs = check_secrets(&ast);
        assert_eq!(obs.len(), 3);
        assert!(obs.iter().all(|o| o.construct == CONSTRUCT_UNBOUNDED_INSPECT));
        assert_eq!(obs[0].line, 12);
        assert_eq!(obs[1].line, 15);
        assert_eq!(obs[2].line, 18);
    }

    #[test]
    fn unbounded_inspect_negative_controls_allow_redacted_logging() {
        let mut ast = base_ast("lib/app/worker.ex");
        ast.top_level_clauses.push(Clause {
            kind: "rescue".to_string(),
            pattern: "e".to_string(),
            body_text: "Logger.error(\"failed: #{inspect(e.__struct__)}\")".to_string(),
            span: span(0, 50, 4, 5),
        });
        ast.top_level_clauses.push(Clause {
            kind: "catch".to_string(),
            pattern: "_kind, reason".to_string(),
            body_text: "Logger.error(\"exit: #{Smalt.SafeLog.reason_class(reason)}\")".to_string(),
            span: span(51, 120, 7, 5),
        });
        ast.top_level_clauses.push(Clause {
            kind: "catch".to_string(),
            pattern: ":throw, reason".to_string(),
            body_text: "Logger.error(inspect(safe_reason_class(reason)))".to_string(),
            span: span(121, 180, 10, 5),
        });

        let obs = check_secrets(&ast);
        assert!(obs.is_empty(), "expected no findings, got {obs:?}");
    }

    #[test]
    fn flags_http_err_leak_and_allows_ok_or_redacted_responses() {
        let mut ast = base_ast("lib/app/router.ex");
        // Positives.
        ast.top_level_calls.push(make_call(
            None,
            "send_json",
            &["conn", "500", "%{error: Exception.message(e)}"],
            span(0, 50, 20, 5),
        ));
        ast.top_level_calls.push(make_call(
            None,
            "send_resp",
            &["conn", ":internal_server_error", "inspect(reason)"],
            span(51, 100, 21, 5),
        ));
        ast.top_level_calls.push(make_call(
            Some("Phoenix.Controller"),
            "json",
            &["conn", "%{error: \"boom: #{inspect(e)}\"}"],
            span(101, 150, 22, 5),
        ));
        // Negatives.
        ast.top_level_calls.push(make_call(
            None,
            "send_resp",
            &["conn", "200", "inspect(stats)"],
            span(151, 190, 23, 5),
        ));
        ast.top_level_calls.push(make_call(
            None,
            "send_json",
            &["conn", "500", "%{error: inspect(e.__struct__)}"],
            span(191, 240, 24, 5),
        ));
        ast.top_level_calls.push(make_call(
            None,
            "send_json",
            &["conn", "500", "%{error: Smalt.SafeLog.reason_class(reason)}"],
            span(241, 300, 25, 5),
        ));

        let obs = check_secrets(&ast);
        assert_eq!(obs.len(), 3);
        assert!(obs.iter().all(|o| o.construct == CONSTRUCT_HTTP_ERR_LEAK));
        assert_eq!(obs[0].line, 20);
        assert_eq!(obs[1].line, 21);
        assert_eq!(obs[2].line, 22);
    }

    #[test]
    fn works_end_to_end_with_parse_elixir_source() {
        let src = r#"
defmodule App.Handler do
  require Logger

  def handle(conn, body) do
    try do
      Logger.debug("body=#{inspect(body)}")
      Logger.info("size=#{byte_size(body)}")
      send_json(conn, 200, %{ok: true})
    rescue
      e ->
        Logger.error("boom=#{inspect(e)}")
        Logger.error("safe=#{inspect(e.__struct__)}")
        send_json(conn, 500, %{error: Exception.message(e)})
    end
  end
end
"#;
        let ast = crate::parsers::elixir_ast::parse_elixir_source("lib/app/handler.ex", src);
        let obs = check_secrets(&ast);

        let constructs: Vec<&str> = obs.iter().map(|o| o.construct.as_str()).collect();
        assert!(constructs.contains(&CONSTRUCT_SECRET_LOG), "missing secret_log in {obs:?}");
        assert!(constructs.contains(&CONSTRUCT_HTTP_ERR_LEAK), "missing http_err_leak in {obs:?}");
    }
}
