//! AST-only ExUnit test-quality and OTP safety checks for Elixir sources.
//!
//! Because every check inspects parsed [`ElixirAst`] nodes rather than raw text,
//! comments, string literals, `@doc`, and `@moduledoc` attributes are ignored.

use crate::observations::Observation;

use super::types::{Call, Clause, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

/// Runs all test-quality and OTP AST checks against a parsed [`ElixirAst`].
pub fn check_test_otp(ast: &ElixirAst) -> Vec<Observation> {
    let mut obs = Vec::new();
    let is_test_helper = is_test_helper_file(&ast.file_path);

    // Scope-aware checks avoid double-reporting calls and preserve enclosing
    // module/function context for `on_exit` and setup-helper checks.
    check_calls_in_scope(
        ast,
        &ast.top_level_calls,
        &ast.top_level_funcs,
        None,
        is_test_helper,
        &mut obs,
    );

    for module in ast.all_modules() {
        check_calls_in_scope(
            ast,
            &module.calls,
            &module.funcs,
            Some(module),
            is_test_helper,
            &mut obs,
        );
    }

    // Receive blocks without matching `after` at the same `do`/`end` depth.
    check_receive_without_after(ast, &mut obs);

    obs
}

fn make_obs(
    file_path: &str,
    span: Span,
    kind: &str,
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
        kind: kind.to_string(),
        construct: construct.to_string(),
        context: context.chars().take(120).collect(),
        message,
    }
}

fn is_test_helper_file(file_path: &str) -> bool {
    let file_name = file_path.rsplit(['/', '\\']).next().unwrap_or(file_path);
    file_name == "test_helper.exs"
}

fn check_calls_in_scope(
    ast: &ElixirAst,
    scope_calls: &[Call],
    scope_funcs: &[FuncDef],
    module: Option<&ModuleDef>,
    is_test_helper: bool,
    obs: &mut Vec<Observation>,
) {
    let scope_has_on_exit_restore =
        has_on_exit_restore(scope_calls.iter().chain(scope_funcs.iter().flat_map(|f| f.calls.iter())));

    for call in scope_calls {
        check_single_call(
            ast,
            call,
            None,
            is_test_helper,
            scope_has_on_exit_restore,
            obs,
        );
    }

    for func in scope_funcs {
        let func_has_on_exit_restore = has_on_exit_restore(func.calls.iter())
            || (module.is_some() && has_on_exit_restore(scope_calls.iter()));

        for call in &func.calls {
            check_single_call(
                ast,
                call,
                Some(func.name.as_str()),
                is_test_helper,
                func_has_on_exit_restore,
                obs,
            );
        }
    }
}

fn check_single_call(
    ast: &ElixirAst,
    call: &Call,
    enclosing_func: Option<&str>,
    is_test_helper: bool,
    has_restore_on_exit: bool,
    obs: &mut Vec<Observation>,
) {
    // 1. elixir_ast_vacuous_assert
    if call.receiver.is_none() && call.name == "assert" && call.args_raw.len() == 1 {
        let arg = call.args_raw[0].trim();
        if is_vacuous_assert_arg(arg) {
            let ctx = format!("assert {arg}");
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_vacuous_assert",
                "assert",
                &ctx,
                format!("Vacuous assertion `assert {arg}` proves nothing about program behavior"),
            ));
        }
    }

    // 2. elixir_ast_compiler_ignore_conflict_no_restore
    if is_ignore_module_conflict_enable(call) && !has_restore_on_exit {
        let ctx = format_call_context(call);
        obs.push(make_obs(
            &ast.file_path,
            call.span,
            "elixir_ast_compiler_ignore_conflict_no_restore",
            "Code.put_compiler_option",
            &ctx,
            "Code.put_compiler_option(:ignore_module_conflict, true) without a matching on_exit restoration".to_string(),
        ));
    }

    // 3. elixir_ast_test_helper_exclude_present
    if is_test_helper
        && call.receiver.as_deref() == Some("ExUnit")
        && (call.name == "configure" || call.name == "start")
        && has_non_empty_exclude_list(&call.args_raw)
    {
        let ctx = format_call_context(call);
        obs.push(make_obs(
            &ast.file_path,
            call.span,
            "elixir_ast_test_helper_exclude_present",
            &format!("ExUnit.{}", call.name),
            &ctx,
            format!(
                "ExUnit.{} in test_helper.exs configures a non-empty `exclude:` list",
                call.name
            ),
        ));
    }

    // 4. elixir_ast_unbounded_wait
    match (call.receiver.as_deref(), call.name.as_str()) {
        (Some("Task"), "await" | "await_many") if has_infinity_arg(&call.args_raw) => {
            let ctx = format_call_context(call);
            let construct = format!("Task.{}", call.name);
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_unbounded_wait",
                &construct,
                &ctx,
                format!("{construct} called with `:infinity` timeout"),
            ));
        }
        (Some("GenServer"), "call") if has_infinity_arg(&call.args_raw) => {
            let ctx = format_call_context(call);
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_unbounded_wait",
                "GenServer.call",
                &ctx,
                "GenServer.call called with `:infinity` timeout".to_string(),
            ));
        }
        (Some("Process"), "sleep") => {
            let in_setup_helper = enclosing_func.is_some_and(is_setup_helper_name);
            if !in_setup_helper {
                let ctx = format_call_context(call);
                obs.push(make_obs(
                    &ast.file_path,
                    call.span,
                    "elixir_ast_unbounded_wait",
                    "Process.sleep",
                    &ctx,
                    "Process.sleep used outside a test setup helper".to_string(),
                ));
            }
        }
        _ => {}
    }

    // 6. elixir_ast_ets_public_leak (informational / non-blocking OTP smell)
    if call.receiver.as_deref() == Some(":ets") && call.name == "new" {
        let joined = call.args_raw.join(", ");
        let unquoted = strip_quoted_literals(&joined);
        if contains_atom_token(&unquoted, ":public")
            && contains_atom_token(&unquoted, ":named_table")
        {
            let ctx = format_call_context(call);
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_ets_public_leak",
                ":ets.new",
                &ctx,
                "Informational OTP smell: :ets.new creates a :public :named_table without an access-control wrapper".to_string(),
            ));
        }
    }
}

fn format_call_context(call: &Call) -> String {
    let args = call.args_raw.join(", ");
    match &call.receiver {
        Some(recv) => format!("{recv}.{}({args})", call.name),
        None => format!("{}({args})", call.name),
    }
}

fn is_setup_helper_name(name: &str) -> bool {
    name == "setup"
        || name == "setup_all"
        || name.starts_with("setup_")
        || name.ends_with("_setup")
}

fn is_vacuous_assert_arg(arg: &str) -> bool {
    if arg == "true" {
        return true;
    }

    // Skip quoted string literals like `assert ":ok == :ok"` or `assert "1 == 1"`.
    if (arg.starts_with('"') && arg.ends_with('"'))
        || (arg.starts_with('\'') && arg.ends_with('\''))
    {
        return false;
    }

    let compact: String = arg.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact == ":ok==:ok" || compact == "1==1" {
        return true;
    }

    is_in_zero_one_expr(arg)
}

/// Returns true for expressions of the form `<lhs> in [0, 1]` with optional whitespace.
fn is_in_zero_one_expr(arg: &str) -> bool {
    let unquoted = strip_quoted_literals(arg);
    let bytes = unquoted.as_bytes();
    let mut i = 0;

    while i + 2 <= bytes.len() {
        if bytes[i] == b'i' && bytes[i + 1] == b'n' {
            let prev_ok = i > 0
                && matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b')' | b']' | b'}'
                );
            let next_ok = i + 2 < bytes.len()
                && matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b'\r' | b'[');
            if prev_ok && next_ok {
                let lhs = unquoted[..i].trim();
                let rhs: String = unquoted[i + 2..]
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if !lhs.is_empty() && rhs == "[0,1]" {
                    return true;
                }
            }
        }
        i += 1;
    }

    false
}

fn is_ignore_module_conflict_enable(call: &Call) -> bool {
    if call.receiver.as_deref() != Some("Code") || call.name != "put_compiler_option" {
        return false;
    }
    if call.args_raw.len() >= 2 {
        let key = strip_quoted_literals(call.args_raw[0].trim());
        let val = call.args_raw[1].trim();
        return contains_atom_token(&key, ":ignore_module_conflict") && val == "true";
    }
    if let Some(first) = call.args_raw.first() {
        let unquoted = strip_quoted_literals(first);
        return contains_atom_token(&unquoted, ":ignore_module_conflict")
            && contains_ident_token(&unquoted, "true");
    }
    false
}

fn is_ignore_module_conflict_restore(call: &Call) -> bool {
    if call.receiver.as_deref() != Some("Code") || call.name != "put_compiler_option" {
        return false;
    }
    if call.args_raw.len() >= 2 {
        let key = strip_quoted_literals(call.args_raw[0].trim());
        let val = call.args_raw[1].trim();
        return contains_atom_token(&key, ":ignore_module_conflict") && val != "true";
    }
    false
}

fn has_on_exit_restore<'a>(mut calls: impl Iterator<Item = &'a Call> + Clone) -> bool {
    let mut saw_on_exit = false;
    let mut on_exit_mentions_option = false;

    for call in calls.clone() {
        let is_on_exit = call.name == "on_exit"
            && (call.receiver.is_none() || call.receiver.as_deref() == Some("ExUnit.Callbacks"));
        if is_on_exit {
            saw_on_exit = true;
            let joined = call.args_raw.join(", ");
            let unquoted = strip_quoted_literals(&joined);
            if contains_atom_token(&unquoted, ":ignore_module_conflict") {
                on_exit_mentions_option = true;
            }
        }
    }

    if on_exit_mentions_option {
        return true;
    }

    // Handle cases where the parser emitted the restoring `Code.put_compiler_option`
    // as a sibling call rather than inside `on_exit`'s raw argument text.
    saw_on_exit && calls.any(is_ignore_module_conflict_restore)
}

fn has_non_empty_exclude_list(args_raw: &[String]) -> bool {
    let joined = args_raw.join(", ");
    let unquoted = strip_quoted_literals(&joined);
    let key = "exclude:";
    let bytes = unquoted.as_bytes();
    let mut search_from = 0;

    while let Some(rel) = unquoted[search_from..].find(key) {
        let pos = search_from + rel;
        let prev_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        search_from = pos + key.len();
        if !prev_ok {
            continue;
        }

        let after_key = unquoted[search_from..].trim_start();
        if !after_key.starts_with('[') {
            continue;
        }

        let mut depth: usize = 0;
        let mut close_idx = None;
        for (idx, ch) in after_key.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }

        if let Some(end) = close_idx {
            let inner = after_key[1..end].trim();
            if !inner.is_empty() {
                return true;
            }
        }
    }

    false
}

fn has_infinity_arg(args_raw: &[String]) -> bool {
    args_raw.iter().any(|arg| arg.trim() == ":infinity")
}

// 5. elixir_ast_receive_without_after
fn check_receive_without_after(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    let funcs = ast.all_funcs();
    let func_spans: Vec<Span> = funcs.iter().map(|f| f.span).collect();

    for func in funcs {
        check_receive_tokens(&ast.file_path, &func.body_tokens, obs);
    }

    // Fallback for `receive` clauses located outside any `FuncDef` (top-level or module body).
    // Clauses inside `FuncDef` spans are already handled via `FuncDef.body_tokens` above.
    check_receive_clauses_outside_funcs(ast, &ast.top_level_clauses, &func_spans, obs);
    for module in ast.all_modules() {
        check_receive_clauses_outside_funcs(ast, &module.clauses, &func_spans, obs);
    }

    // Also inspect any remaining `"receive"` clauses exposed via `ast.all_clauses("receive")`
    // that were not already present in top-level/module clause lists or covered by a `FuncDef`.
    let mut seen_bytes: Vec<usize> = obs
        .iter()
        .filter(|o| o.kind == "elixir_ast_receive_without_after")
        .map(|o| o.start_byte)
        .collect();
    for clause in ast.all_clauses("receive") {
        if span_inside_any(clause.span, &func_spans) {
            continue;
        }
        let in_top = ast
            .top_level_clauses
            .iter()
            .any(|c| c.span == clause.span && c.kind == clause.kind);
        let in_mod = ast.all_modules().iter().any(|m| {
            m.clauses
                .iter()
                .any(|c| c.span == clause.span && c.kind == clause.kind)
        });
        if in_top || in_mod || seen_bytes.contains(&clause.span.start_byte) {
            continue;
        }
        let has_after = ast.all_clauses("after").iter().any(|a| {
            a.span.start_byte > clause.span.start_byte && !span_inside_any(a.span, &func_spans)
        });
        if !has_after {
            seen_bytes.push(clause.span.start_byte);
            obs.push(make_obs(
                &ast.file_path,
                clause.span,
                "elixir_ast_receive_without_after",
                "receive",
                &clause.pattern,
                "`receive` block has no matching `after` timeout clause".to_string(),
            ));
        }
    }
}

fn check_receive_clauses_outside_funcs(
    ast: &ElixirAst,
    clauses: &[Clause],
    func_spans: &[Span],
    obs: &mut Vec<Observation>,
) {
    let mut idx = 0;
    while idx < clauses.len() {
        let clause = &clauses[idx];
        if clause.kind != "receive" || span_inside_any(clause.span, func_spans) {
            idx += 1;
            continue;
        }

        // Collapse consecutive `"receive"` arms and check whether an `"after"` clause follows.
        let block_span = clause.span;
        let block_ctx = clause.pattern.clone();
        let mut j = idx + 1;
        while j < clauses.len() && clauses[j].kind == "receive" {
            j += 1;
        }

        let has_after = j < clauses.len() && clauses[j].kind == "after";
        if !has_after {
            obs.push(make_obs(
                &ast.file_path,
                block_span,
                "elixir_ast_receive_without_after",
                "receive",
                &block_ctx,
                "`receive` block has no matching `after` timeout clause".to_string(),
            ));
        }
        idx = j;
    }
}

fn span_inside_any(span: Span, containers: &[Span]) -> bool {
    containers.iter().any(|c| {
        (c.end_byte > c.start_byte
            && span.start_byte >= c.start_byte
            && span.end_byte <= c.end_byte)
            || (c.start_byte == 0 && c.end_byte == 0 && c.line > 0 && span.line == c.line)
    })
}

struct BlockFrame {
    receive_span: Option<Span>,
    has_after: bool,
}

fn check_receive_tokens(file_path: &str, tokens: &[Token], obs: &mut Vec<Observation>) {
    let mut stack: Vec<BlockFrame> = Vec::new();
    let mut pending_receive: Option<Span> = None;

    for (idx, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::Newline => {}
            TokenKind::Keyword(kw) if kw == "receive" => {
                pending_receive = Some(tok.span);
            }
            TokenKind::Keyword(kw) if kw == "do" => {
                stack.push(BlockFrame {
                    receive_span: pending_receive.take(),
                    has_after: false,
                });
            }
            TokenKind::Keyword(kw) if kw == "fn" => {
                // `fn ... -> ... end` introduces a matching `end` without `do`.
                pending_receive = None;
                stack.push(BlockFrame {
                    receive_span: None,
                    has_after: false,
                });
            }
            TokenKind::KwKey(kw) if kw == "do" => {
                if let Some(recv_span) = pending_receive.take() {
                    if !inline_receive_has_after(&tokens[idx + 1..]) {
                        obs.push(make_obs(
                            file_path,
                            recv_span,
                            "elixir_ast_receive_without_after",
                            "receive",
                            "receive do: ...",
                            "`receive` block has no matching `after` timeout clause".to_string(),
                        ));
                    }
                }
            }
            TokenKind::Keyword(kw) if kw == "after" => {
                pending_receive = None;
                if let Some(top) = stack.last_mut() {
                    top.has_after = true;
                }
            }
            TokenKind::Keyword(kw) if kw == "end" => {
                pending_receive = None;
                if let Some(frame) = stack.pop() {
                    if let Some(recv_span) = frame.receive_span {
                        if !frame.has_after {
                            obs.push(make_obs(
                                file_path,
                                recv_span,
                                "elixir_ast_receive_without_after",
                                "receive",
                                "receive do ... end",
                                "`receive` block has no matching `after` timeout clause".to_string(),
                            ));
                        }
                    }
                }
            }
            _ => {
                pending_receive = None;
            }
        }
    }

    // Drain any unclosed `receive do` frames (e.g., truncated/malformed input).
    while let Some(frame) = stack.pop() {
        if let Some(recv_span) = frame.receive_span {
            if !frame.has_after {
                obs.push(make_obs(
                    file_path,
                    recv_span,
                    "elixir_ast_receive_without_after",
                    "receive",
                    "receive do ... end",
                    "`receive` block has no matching `after` timeout clause".to_string(),
                ));
            }
        }
    }
}

fn inline_receive_has_after(rest: &[Token]) -> bool {
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    let mut brace: usize = 0;

    for tok in rest {
        match &tok.kind {
            TokenKind::LParen => paren += 1,
            TokenKind::RParen => {
                if paren == 0 {
                    return false;
                }
                paren -= 1;
            }
            TokenKind::LBracket => bracket += 1,
            TokenKind::RBracket => {
                if bracket == 0 {
                    return false;
                }
                bracket -= 1;
            }
            TokenKind::LBrace => brace += 1,
            TokenKind::RBrace => {
                if brace == 0 {
                    return false;
                }
                brace -= 1;
            }
            TokenKind::KwKey(kw) if kw == "after" && paren == 0 && bracket == 0 && brace == 0 => {
                return true;
            }
            TokenKind::Newline | TokenKind::Semi | TokenKind::Eof
                if paren == 0 && bracket == 0 && brace == 0 =>
            {
                return false;
            }
            _ => {}
        }
    }

    false
}

/// Replaces single- and double-quoted literal contents with empty quotes so
/// token scans ignore text inside string/charlist literals.
fn strip_quoted_literals(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            out.push(quote);
            let mut escaped = false;
            for inner in chars.by_ref() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if inner == '\\' {
                    escaped = true;
                    continue;
                }
                if inner == quote {
                    out.push(quote);
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }

    out
}

fn contains_atom_token(input: &str, atom: &str) -> bool {
    let bytes = input.as_bytes();
    let mut search_from = 0;

    while let Some(rel) = input[search_from..].find(atom) {
        let pos = search_from + rel;
        let end = pos + atom.len();
        search_from = end;

        let prev_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_atom_tail_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
    }

    false
}

fn contains_ident_token(input: &str, ident: &str) -> bool {
    let bytes = input.as_bytes();
    let mut search_from = 0;

    while let Some(rel) = input[search_from..].find(ident) {
        let pos = search_from + rel;
        let end = pos + ident.len();
        search_from = end;

        let prev_ok = pos == 0 || (!is_ident_byte(bytes[pos - 1]) && bytes[pos - 1] != b':');
        let next_ok = end == bytes.len() || !is_atom_tail_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
    }

    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_atom_tail_byte(b: u8) -> bool {
    is_ident_byte(b) || b == b'?' || b == b'!'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(start: usize, end: usize, line: usize) -> Span {
        Span {
            start_byte: start,
            end_byte: end,
            line,
            column: 1,
        }
    }

    fn tok(kind: TokenKind, line: usize) -> Token {
        Token {
            kind,
            span: sp(line * 10, line * 10 + 5, line),
        }
    }

    fn call(receiver: Option<&str>, name: &str, args: &[&str], line: usize) -> Call {
        Call {
            receiver: receiver.map(str::to_string),
            name: name.to_string(),
            args_raw: args.iter().map(|s| (*s).to_string()).collect(),
            has_do_block: false,
            span: sp(line * 10, line * 10 + 20, line),
        }
    }

    fn empty_ast(file_path: &str) -> ElixirAst {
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

    fn empty_func(name: &str, line: usize) -> FuncDef {
        FuncDef {
            kind: "def".to_string(),
            name: name.to_string(),
            arity: 0,
            args_raw: Vec::new(),
            guard_raw: None,
            body_tokens: Vec::new(),
            body_text: String::new(),
            calls: Vec::new(),
            rescues: Vec::new(),
            catches: Vec::new(),
            else_clauses: Vec::new(),
            span: sp(line * 10, line * 10 + 200, line),
        }
    }

    #[test]
    fn detects_vacuous_assert_variants_and_ignores_strings() {
        let mut ast = empty_ast("test/example_test.exs");
        ast.top_level_calls = vec![
            call(None, "assert", &["true"], 1),
            call(None, "assert", &[":ok == :ok"], 2),
            call(None, "assert", &["1 == 1"], 3),
            call(None, "assert", &["status in [0, 1]"], 4),
            call(None, "assert", &["status in [ 0 , 1 ]"], 5),
            // Non-vacuous / string-literal controls
            call(None, "assert", &["result == :ok"], 6),
            call(None, "assert", &["\"true\""], 7),
            call(None, "assert", &["status in [0, 1, 2]"], 8),
        ];

        let obs = check_test_otp(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.kind == "elixir_ast_vacuous_assert")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn detects_compiler_ignore_conflict_without_on_exit_restore() {
        let mut bad_fn = empty_func("bad", 1);
        bad_fn.calls = vec![call(
            Some("Code"),
            "put_compiler_option",
            &[":ignore_module_conflict", "true"],
            2,
        )];

        let mut good_fn = empty_func("good", 10);
        good_fn.calls = vec![
            call(
                Some("Code"),
                "put_compiler_option",
                &[":ignore_module_conflict", "true"],
                11,
            ),
            call(
                None,
                "on_exit",
                &["fn -> Code.put_compiler_option(:ignore_module_conflict, false) end"],
                12,
            ),
        ];

        let mut unrelated_on_exit_fn = empty_func("unrelated", 20);
        unrelated_on_exit_fn.calls = vec![
            call(
                Some("Code"),
                "put_compiler_option",
                &[":ignore_module_conflict", "true"],
                21,
            ),
            call(None, "on_exit", &["fn -> :ok end"], 22),
        ];

        let mut ast = empty_ast("test/compile_test.exs");
        ast.modules.push(ModuleDef {
            name: "CompileTest".to_string(),
            span: sp(0, 500, 1),
            attrs: Vec::new(),
            funcs: vec![bad_fn, good_fn, unrelated_on_exit_fn],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });

        let obs = check_test_otp(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.kind == "elixir_ast_compiler_ignore_conflict_no_restore")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![2, 21]);
    }

    #[test]
    fn detects_test_helper_exclude_only_in_test_helper_exs() {
        let mut helper = empty_ast("test/test_helper.exs");
        helper.top_level_calls = vec![
            call(Some("ExUnit"), "start", &["exclude: [:slow]"], 1),
            call(
                Some("ExUnit"),
                "configure",
                &["trace: true", "exclude: [ :pending ]"],
                2,
            ),
            call(Some("ExUnit"), "start", &["exclude: []"], 3),
            call(Some("ExUnit"), "configure", &["include: [:fast]"], 4),
        ];
        let lines: Vec<usize> = check_test_otp(&helper)
            .iter()
            .filter(|o| o.kind == "elixir_ast_test_helper_exclude_present")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 2]);

        let mut other = empty_ast("test/other_test.exs");
        other.top_level_calls = vec![call(Some("ExUnit"), "start", &["exclude: [:slow]"], 1)];
        assert!(check_test_otp(&other).is_empty());
    }

    #[test]
    fn detects_unbounded_waits_and_exempts_sleep_in_setup_helpers() {
        let mut setup_fn = empty_func("setup_env", 1);
        setup_fn.calls = vec![call(Some("Process"), "sleep", &["10"], 2)];

        let mut worker_fn = empty_func("run_work", 10);
        worker_fn.calls = vec![
            call(Some("Task"), "await", &["task", ":infinity"], 11),
            call(Some("Task"), "await_many", &["tasks", ":infinity"], 12),
            call(Some("GenServer"), "call", &["pid", ":ping", ":infinity"], 13),
            call(Some("Process"), "sleep", &["50"], 14),
            call(Some("Task"), "await", &["task", "5000"], 15),
        ];

        let mut ast = empty_ast("lib/worker.ex");
        ast.top_level_funcs = vec![setup_fn, worker_fn];

        let lines: Vec<usize> = check_test_otp(&ast)
            .iter()
            .filter(|o| o.kind == "elixir_ast_unbounded_wait")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![11, 12, 13, 14]);
    }

    #[test]
    fn detects_receive_without_after_respecting_nesting_and_fn_end() {
        let mut bad_fn = empty_func("bad_recv", 1);
        bad_fn.body_tokens = vec![
            tok(TokenKind::Keyword("receive".to_string()), 2),
            tok(TokenKind::Keyword("do".to_string()), 2),
            tok(TokenKind::Atom("msg".to_string()), 3),
            tok(TokenKind::Op("->".to_string()), 3),
            tok(TokenKind::Keyword("try".to_string()), 4),
            tok(TokenKind::Keyword("do".to_string()), 4),
            tok(TokenKind::Ident("work".to_string()), 5),
            tok(TokenKind::Keyword("after".to_string()), 6),
            tok(TokenKind::Ident("cleanup".to_string()), 7),
            tok(TokenKind::Keyword("end".to_string()), 8),
            tok(TokenKind::Keyword("end".to_string()), 9),
        ];

        let mut good_fn = empty_func("good_recv", 20);
        good_fn.body_tokens = vec![
            tok(TokenKind::Keyword("receive".to_string()), 21),
            tok(TokenKind::Keyword("do".to_string()), 21),
            tok(TokenKind::Atom("msg".to_string()), 22),
            tok(TokenKind::Op("->".to_string()), 22),
            tok(TokenKind::Keyword("fn".to_string()), 23),
            tok(TokenKind::Ident("x".to_string()), 23),
            tok(TokenKind::Op("->".to_string()), 23),
            tok(TokenKind::Ident("x".to_string()), 23),
            tok(TokenKind::Keyword("end".to_string()), 23),
            tok(TokenKind::Keyword("after".to_string()), 24),
            tok(TokenKind::IntLit("100".to_string()), 25),
            tok(TokenKind::Op("->".to_string()), 25),
            tok(TokenKind::Atom("timeout".to_string()), 25),
            tok(TokenKind::Keyword("end".to_string()), 26),
        ];

        let mut ast = empty_ast("lib/recv.ex");
        ast.top_level_funcs = vec![bad_fn, good_fn];

        let lines: Vec<usize> = check_test_otp(&ast)
            .iter()
            .filter(|o| o.kind == "elixir_ast_receive_without_after")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![2]);
    }

    #[test]
    fn detects_ets_public_named_table_leak() {
        let mut ast = empty_ast("lib/cache.ex");
        ast.top_level_calls = vec![
            call(
                Some(":ets"),
                "new",
                &[":shared", "[:set, :public, :named_table]"],
                1,
            ),
            call(
                Some(":ets"),
                "new",
                &[":local", "[:set, :protected, :named_table]"],
                2,
            ),
            call(Some(":ets"), "new", &[":anon", "[:set, :public]"], 3),
        ];

        let lines: Vec<usize> = check_test_otp(&ast)
            .iter()
            .filter(|o| o.kind == "elixir_ast_ets_public_leak")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1]);
    }
}
