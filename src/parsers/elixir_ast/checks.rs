//! Consolidated Elixir AST checks (`checks_hollow`, `checks_contract`,
//! `checks_oracle`, `checks_test_otp`, `checks_backpressure`,
//! `checks_durability`, `checks_otp`, `checks_secrets`, `checks_wait`).

pub mod checks_hollow {
//! AST-only hollow-implementation and silent error-swallow checks for Elixir.
//!
//! Because these checks inspect parsed [`ElixirAst`] nodes directly rather than
//! raw source lines, they are immune to comments, `@doc`/`@moduledoc` prose,
//! string literals, and heredocs.

use crate::observations::Observation;

use super::super::types::{Call, ElixirAst, FuncDef, ModuleDef, Span};

const KIND_ELIXIR_AST: &str = "elixir_ast";
const CONSTRUCT_SILENT_RESCUE_OK: &str = "silent_rescue_ok";
const CONSTRUCT_SILENT_CATCH_OK: &str = "silent_catch_ok";
const CONSTRUCT_HOLLOW_STUB: &str = "elixir_ast_hollow_stub";
const MAX_CONTEXT_CHARS: usize = 120;

/// Runs hollow-stub and silent `rescue`/`catch` swallow checks over `ast`.
pub fn check_hollow(ast: &ElixirAst) -> Vec<Observation> {
    let mut obs = Vec::new();

    // 1. Silent `rescue` swallow clauses.
    for clause in ast.all_clauses("rescue") {
        if is_silent_rescue_body(&clause.body_text) {
            let trimmed = strip_semis_and_trim(&clause.body_text);
            let ctx = format!("{} -> {}", clause.pattern.trim(), trimmed);
            obs.push(make_obs(
                &ast.file_path,
                clause.span,
                CONSTRUCT_SILENT_RESCUE_OK,
                &ctx,
                format!(
                    "Silent rescue swallow: clause '{} -> {}' discards the exception and returns a benign literal",
                    clause.pattern.trim(),
                    trimmed
                ),
            ));
        }
    }

    // 2. Silent `catch` swallow clauses.
    for clause in ast.all_clauses("catch") {
        if is_silent_catch_body(&clause.body_text) {
            let trimmed = strip_semis_and_trim(&clause.body_text);
            let ctx = format!("{} -> {}", clause.pattern.trim(), trimmed);
            obs.push(make_obs(
                &ast.file_path,
                clause.span,
                CONSTRUCT_SILENT_CATCH_OK,
                &ctx,
                format!(
                    "Silent catch swallow: clause '{} -> {}' discards the thrown/exited value and returns a benign literal",
                    clause.pattern.trim(),
                    trimmed
                ),
            ));
        }
    }

    // 3. Hollow stub functions (excluding test files and `*Test` modules).
    if !is_test_file(&ast.file_path) {
        for func in &ast.top_level_funcs {
            check_func_hollow(&ast.file_path, func, &mut obs);
        }
        for module in &ast.modules {
            check_module_hollow(&ast.file_path, module, &mut obs);
        }
    }

    obs
}

fn check_module_hollow(file_path: &str, module: &ModuleDef, obs: &mut Vec<Observation>) {
    if module.name.ends_with("Test") {
        return;
    }
    for func in &module.funcs {
        check_func_hollow(file_path, func, obs);
    }
    for nested in &module.nested_modules {
        check_module_hollow(file_path, nested, obs);
    }
}

fn check_func_hollow(file_path: &str, func: &FuncDef, obs: &mut Vec<Observation>) {
    if func.kind != "def" && func.kind != "defp" {
        return;
    }

    let trimmed_body = strip_semis_and_trim(&func.body_text);
    let sig = format!("{} {}/{}", func.kind, func.name, func.arity);

    if is_todo_literal_body(trimmed_body) {
        obs.push(make_obs(
            file_path,
            func.span,
            CONSTRUCT_HOLLOW_STUB,
            &format!("{sig} -> {trimmed_body}"),
            format!(
                "Hollow stub function '{sig}': body evaluates solely to placeholder {trimmed_body}"
            ),
        ));
    } else if is_gate_func_name(&func.name) && is_gate_hollow_body(&func.body_text) {
        obs.push(make_obs(
            file_path,
            func.span,
            CONSTRUCT_HOLLOW_STUB,
            &format!("{sig} -> {trimmed_body}"),
            format!(
                "Hollow stub function '{sig}': verification/gate function returns bare literal '{trimmed_body}'"
            ),
        ));
    }

    for call in &func.calls {
        if is_stub_raise_or_throw(call) {
            let args = call.args_raw.join(", ");
            let ctx = format!("{sig} calls {}({})", call.name, args);
            obs.push(make_obs(
                file_path,
                call.span,
                CONSTRUCT_HOLLOW_STUB,
                &ctx,
                format!(
                    "Hollow stub function '{sig}': calls {}({}) with placeholder marker",
                    call.name, args
                ),
            ));
        }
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

fn strip_semis_and_trim(body: &str) -> &str {
    body.trim()
        .trim_matches(|c: char| c == ';' || c.is_ascii_whitespace())
}

fn normalize_expr(body: &str) -> String {
    strip_semis_and_trim(body)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

fn is_silent_rescue_body(body: &str) -> bool {
    matches!(
        normalize_expr(body).as_str(),
        ":ok"
            | "nil"
            | "[]"
            | "%{}"
            | "true"
            | "false"
            | "{:ok,nil}"
            | "{:ok,[]}"
            | "{:ok,%{}}"
            | "{:ok,:ok}"
    )
}

fn is_silent_catch_body(body: &str) -> bool {
    matches!(
        normalize_expr(body).as_str(),
        ":ok" | "nil" | "[]" | "%{}" | "{:ok,nil}" | "{:ok,[]}" | "{:ok,%{}}" | "true" | "false"
    )
}

fn is_gate_hollow_body(body: &str) -> bool {
    matches!(
        normalize_expr(body).as_str(),
        ":ok" | "nil" | "true" | "[]" | "%{}" | "{:ok,[]}" | "{:ok,%{}}" | "{:ok,nil}" | "{:ok,:ok}"
    )
}

fn is_todo_literal_body(trimmed: &str) -> bool {
    trimmed.eq_ignore_ascii_case("\"TODO\"")
}

fn is_gate_func_name(name: &str) -> bool {
    name == "verify"
        || name.starts_with("verify_")
        || name == "validate"
        || name.starts_with("validate_")
        || name == "check"
        || name.starts_with("check_")
        || name.starts_with("seal")
        || name.starts_with("admit")
        || name.starts_with("authenticate")
        || name.starts_with("authorize")
        || name.starts_with("enforce")
        || name.starts_with("parse")
        || name.starts_with("compile")
}

fn is_stub_raise_or_throw(call: &Call) -> bool {
    if !matches!(call.receiver.as_deref(), None | Some("Kernel")) {
        return false;
    }
    if call.name != "raise" && call.name != "throw" {
        return false;
    }
    call.args_raw.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.contains("todo")
            || lower.contains("fixme")
            || lower.contains("not implemented")
            || lower.contains("not_implemented")
            || lower.contains("unimplemented")
            || lower.contains("stub")
    })
}

fn is_test_file(file_path: &str) -> bool {
    file_path.ends_with("_test.exs")
        || file_path.contains("/test/")
        || file_path.starts_with("test/")
        || file_path.contains("/tests/")
        || file_path.starts_with("tests/")
        || file_path.contains("/test_helper")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::elixir_ast::types::Clause;

    fn span(start_byte: usize, end_byte: usize, line: usize, column: usize) -> Span {
        Span {
            start_byte,
            end_byte,
            line,
            column,
        }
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

    fn make_func(kind: &str, name: &str, arity: usize, body_text: &str, s: Span) -> FuncDef {
        FuncDef {
            kind: kind.to_string(),
            name: name.to_string(),
            arity,
            args_raw: Vec::new(),
            guard_raw: None,
            body_tokens: Vec::new(),
            body_text: body_text.to_string(),
            calls: Vec::new(),
            rescues: Vec::new(),
            catches: Vec::new(),
            else_clauses: Vec::new(),
            span: s,
        }
    }

    #[test]
    fn flags_silent_rescue_and_catch_swallows() {
        let mut ast = base_ast("lib/app/worker.ex");
        let mut f = make_func("def", "run", 0, "work()", span(0, 40, 1, 3));
        f.rescues.push(Clause {
            kind: "rescue".to_string(),
            pattern: "_e".to_string(),
            body_text: "; {:ok, %{}}".to_string(),
            span: span(20, 35, 3, 5),
        });
        f.catches.push(Clause {
            kind: "catch".to_string(),
            pattern: "_, _".to_string(),
            body_text: ":ok".to_string(),
            span: span(36, 45, 5, 5),
        });
        ast.modules.push(ModuleDef {
            name: "App.Worker".to_string(),
            span: span(0, 50, 1, 1),
            attrs: Vec::new(),
            funcs: vec![f],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });

        let obs = check_hollow(&ast);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].construct, CONSTRUCT_SILENT_RESCUE_OK);
        assert_eq!(obs[0].kind, KIND_ELIXIR_AST);
        assert_eq!(obs[0].line, 3);
        assert_eq!(obs[0].column, 5);
        assert_eq!(obs[1].construct, CONSTRUCT_SILENT_CATCH_OK);
        assert_eq!(obs[1].line, 5);
        assert_eq!(obs[1].column, 5);
    }

    #[test]
    fn flags_hollow_gate_and_stub_raise_but_allows_ok_pred() {
        let mut ast = base_ast("lib/app/guard.ex");
        let ok_pred = make_func("def", "ok?", 0, "true", span(0, 18, 2, 3));
        let verify_stub = make_func("def", "verify_sig", 1, "{:ok, []}", span(19, 50, 3, 3));
        let todo_stub = make_func("defp", "helper", 0, "\"TODO\"", span(51, 70, 4, 3));
        let mut raise_stub = make_func(
            "def",
            "compute",
            1,
            "raise(\"not implemented\")",
            span(71, 110, 5, 3),
        );
        raise_stub.calls.push(Call {
            receiver: None,
            name: "raise".to_string(),
            args_raw: vec!["\"not implemented\"".to_string()],
            has_do_block: false,
            span: span(86, 110, 5, 18),
        });
        ast.modules.push(ModuleDef {
            name: "App.Guard".to_string(),
            span: span(0, 120, 1, 1),
            attrs: Vec::new(),
            funcs: vec![ok_pred, verify_stub, todo_stub, raise_stub],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });

        let obs = check_hollow(&ast);
        assert_eq!(obs.len(), 3);
        assert!(obs.iter().all(|o| o.construct == CONSTRUCT_HOLLOW_STUB));
        assert_eq!(obs[0].line, 3);
        assert_eq!(obs[1].line, 4);
        assert_eq!(obs[2].line, 5);
        assert_eq!(obs[2].column, 18);
    }

    #[test]
    fn skips_hollow_checks_in_test_modules_and_test_files() {
        let mut ast_mod = base_ast("lib/fake_support.ex");
        ast_mod.modules.push(ModuleDef {
            name: "App.GuardTest".to_string(),
            span: span(0, 50, 1, 1),
            attrs: Vec::new(),
            funcs: vec![make_func("def", "verify_sig", 1, ":ok", span(10, 30, 2, 3))],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });
        assert!(check_hollow(&ast_mod).is_empty());

        let mut ast_file = base_ast("test/app/guard_test.exs");
        ast_file.modules.push(ModuleDef {
            name: "App.GuardStub".to_string(),
            span: span(0, 50, 1, 1),
            attrs: Vec::new(),
            funcs: vec![make_func("def", "verify_sig", 1, ":ok", span(10, 30, 2, 3))],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });
        assert!(check_hollow(&ast_file).is_empty());
    }
}
}

pub mod checks_contract {
//! Contract, fail-open fallback, and authorization bypass checks over [`ElixirAst`].

use std::collections::HashSet;

use crate::observations::Observation;

use super::super::types::{Call, Clause, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

/// Runs all contract, fail-open fallback, and auth-bypass AST checks on an [`ElixirAst`].
#[must_use]
pub fn check_contract(ast: &ElixirAst) -> Vec<Observation> {
    let mut obs = Vec::new();
    let is_test = is_test_path(&ast.file_path);

    check_available_omits_apply_module(ast, &mut obs);
    check_verify_silent_nil_skip(ast, &mut obs);
    check_shift_zone_silent_fallback(ast, &mut obs);
    check_store_module_ets_fallback(ast, &mut obs);

    if !is_test {
        check_authorize_false_bypass(ast, &mut obs);
        check_hardcoded_system_actor(ast, &mut obs);
    }

    obs
}

fn make_obs(
    ast: &ElixirAst,
    span: Span,
    construct: &str,
    context: &str,
    message: String,
) -> Observation {
    Observation {
        file_path: ast.file_path.clone(),
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        line: span.line,
        column: span.column,
        kind: "elixir_ast".to_string(),
        construct: construct.to_string(),
        context: context.chars().take(120).collect(),
        message,
    }
}

fn is_test_path(file_path: &str) -> bool {
    let normalized = file_path.replace('\\', "/");
    normalized.ends_with("_test.exs")
        || normalized.starts_with("test/")
        || normalized.contains("/test/")
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '?' || ch == '!'
}

fn is_alias_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '.'
}

fn is_elixir_keyword(word: &str) -> bool {
    matches!(
        word,
        "true"
            | "false"
            | "nil"
            | "when"
            | "and"
            | "or"
            | "not"
            | "in"
            | "fn"
            | "do"
            | "end"
            | "catch"
            | "rescue"
            | "after"
            | "else"
            | "case"
            | "cond"
            | "with"
            | "receive"
            | "try"
            | "for"
            | "if"
            | "unless"
            | "raise"
            | "throw"
            | "exit"
    )
}

fn is_bare_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && !is_elixir_keyword(name)
}

fn is_nil_token(kind: &TokenKind) -> bool {
    matches!(kind, TokenKind::Keyword(s) | TokenKind::Ident(s) if s == "nil")
}

fn is_block_boundary_keyword(word: &str) -> bool {
    matches!(word, "end" | "else" | "rescue" | "catch" | "after")
}

fn is_clause_start_keyword(word: &str) -> bool {
    matches!(
        word,
        "do" | "else" | "after" | "rescue" | "catch" | "case" | "with" | "cond" | "receive" | "fn"
    )
}

// ---------------------------------------------------------------------------
// 1. elixir_available_omits_apply_module
// ---------------------------------------------------------------------------

fn check_available_omits_apply_module(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    for module in ast.all_modules() {
        let avail_funcs: Vec<&FuncDef> = module
            .funcs
            .iter()
            .filter(|f| f.name == "available?" && f.arity == 0)
            .collect();
        if avail_funcs.is_empty() {
            continue;
        }

        let mut reported = HashSet::new();
        let calls = module
            .calls
            .iter()
            .chain(module.funcs.iter().flat_map(|f| f.calls.iter()));

        for call in calls {
            let Some(mod_name) = extract_apply_module(call) else {
                continue;
            };
            if reported.contains(mod_name) {
                continue;
            }
            if !avail_funcs
                .iter()
                .any(|f| func_references_module(f, mod_name))
            {
                reported.insert(mod_name.to_string());
                let ctx = format!("{}.available?/0", module.name);
                let msg = format!(
                    "Module `{}` dispatches via `apply({}, ...)` but `available?/0` does not reference `{}`",
                    module.name, mod_name, mod_name
                );
                obs.push(make_obs(
                    ast,
                    call.span,
                    "elixir_available_omits_apply_module",
                    &ctx,
                    msg,
                ));
            }
        }
    }
}

fn extract_apply_module(call: &Call) -> Option<&str> {
    if call.name != "apply" || call.args_raw.len() < 2 {
        return None;
    }
    if let Some(recv) = call.receiver.as_deref() {
        if recv != "Kernel" {
            return None;
        }
    }
    let first = call.args_raw.first()?.trim();
    let first = first.strip_prefix("Elixir.").unwrap_or(first);
    if !first.starts_with(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    let end = first
        .find(|c: char| !is_alias_char(c))
        .unwrap_or(first.len());
    let alias = first[..end].trim_end_matches('.');
    if alias.is_empty() {
        None
    } else {
        Some(alias)
    }
}

fn func_references_module(func: &FuncDef, mod_name: &str) -> bool {
    let target = mod_name.strip_prefix("Elixir.").unwrap_or(mod_name);
    if tokens_reference_alias(&func.body_tokens, target) {
        return true;
    }
    func.calls
        .iter()
        .any(|call| call_references_alias(call, target))
}

fn call_references_alias(call: &Call, target: &str) -> bool {
    if let Some(recv) = call.receiver.as_deref() {
        let normalized = recv.strip_prefix("Elixir.").unwrap_or(recv);
        if alias_matches(normalized, target) {
            return true;
        }
    }
    call.args_raw.iter().any(|arg| {
        let (tokens, _) = super::super::lexer::tokenize(arg);
        tokens_reference_alias(&tokens, target)
    })
}

fn alias_matches(normalized: &str, target: &str) -> bool {
    normalized == target
        || (!target.contains('.') && normalized.ends_with(&format!(".{target}")))
}

fn tokens_reference_alias(tokens: &[Token], target: &str) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].kind {
            TokenKind::Alias(seg) => {
                let mut full = seg.clone();
                let mut j = i + 1;
                while j + 1 < tokens.len() {
                    if let (TokenKind::Op(op), TokenKind::Alias(next_seg)) =
                        (&tokens[j].kind, &tokens[j + 1].kind)
                    {
                        if op == "." {
                            full.push('.');
                            full.push_str(next_seg);
                            j += 2;
                            continue;
                        }
                    }
                    break;
                }
                let normalized = full.strip_prefix("Elixir.").unwrap_or(&full);
                if alias_matches(normalized, target) {
                    return true;
                }
                i = j;
            }
            TokenKind::Atom(atom) => {
                if let Some(normalized) = atom.strip_prefix("Elixir.") {
                    if alias_matches(normalized, target) {
                        return true;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 2. verify_silent_nil_skip
// ---------------------------------------------------------------------------

fn check_verify_silent_nil_skip(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    let mut seen = HashSet::new();

    for module in ast.all_modules() {
        for func in &module.funcs {
            if func.name.starts_with("verify_") {
                scan_verify_func(ast, func, &module.clauses, &mut seen, obs);
            }
        }
    }
    for func in &ast.top_level_funcs {
        if func.name.starts_with("verify_") {
            scan_verify_func(ast, func, &ast.top_level_clauses, &mut seen, obs);
        }
    }
}

fn scan_verify_func(
    ast: &ElixirAst,
    func: &FuncDef,
    container_clauses: &[Clause],
    seen: &mut HashSet<(usize, usize)>,
    obs: &mut Vec<Observation>,
) {
    let ctx = format!("{}/{}", func.name, func.arity);
    let structured_clauses = func
        .else_clauses
        .iter()
        .chain(func.rescues.iter())
        .chain(func.catches.iter())
        .chain(
            container_clauses
                .iter()
                .filter(|c| span_within(c.span, func.span)),
        );

    for clause in structured_clauses {
        if clause_matches_nil_returns_ok(&clause.pattern, &clause.body_text) {
            let key = (clause.span.line, 0usize);
            if seen.insert(key) {
                obs.push(make_obs(
                    ast,
                    clause.span,
                    "verify_silent_nil_skip",
                    &ctx,
                    format!(
                        "`{}` matches `nil` and silently returns `:ok`",
                        func.name
                    ),
                ));
            }
        }
    }

    for (pat, body, span) in extract_token_clauses(&func.body_tokens) {
        if token_pattern_matches_nil(pat) && token_body_is_ok(body) {
            let key = (span.line, 0usize);
            if seen.insert(key) {
                obs.push(make_obs(
                    ast,
                    span,
                    "verify_silent_nil_skip",
                    &ctx,
                    format!(
                        "`{}` matches `nil` and silently returns `:ok`",
                        func.name
                    ),
                ));
            }
        }
    }
}

fn span_within(inner: Span, outer: Span) -> bool {
    outer.end_byte > outer.start_byte
        && inner.end_byte >= inner.start_byte
        && inner.start_byte >= outer.start_byte
        && inner.end_byte <= outer.end_byte
}

fn clause_matches_nil_returns_ok(pattern: &str, body_text: &str) -> bool {
    let (pat_tokens, _) = super::super::lexer::tokenize(pattern);
    let (body_tokens, _) = super::super::lexer::tokenize(body_text);
    token_pattern_matches_nil(&pat_tokens) && token_body_is_ok(&body_tokens)
}

fn token_pattern_matches_nil(pat: &[Token]) -> bool {
    let pat = trim_token_delims(pat);
    if pat.len() == 1 && is_nil_token(&pat[0].kind) {
        return true;
    }
    if pat.len() >= 3
        && pat[0].kind == TokenKind::LBrace
        && pat[pat.len() - 1].kind == TokenKind::RBrace
    {
        let inner = &pat[1..pat.len() - 1];
        return split_tokens_top_level_commas(inner)
            .into_iter()
            .any(|elem| {
                let elem = trim_token_delims(elem);
                elem.len() == 1 && is_nil_token(&elem[0].kind)
            });
    }
    false
}

fn token_body_is_ok(body: &[Token]) -> bool {
    let body = trim_token_delims(body);
    body.len() == 1 && matches!(&body[0].kind, TokenKind::Atom(a) if a == "ok")
}

// ---------------------------------------------------------------------------
// 3. elixir_shift_zone_silent_fallback
// ---------------------------------------------------------------------------

fn check_shift_zone_silent_fallback(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    let mut seen = HashSet::new();

    for module in ast.all_modules() {
        for func in &module.funcs {
            for call in func.calls.iter().filter(|c| is_shift_zone_call(c)) {
                if shift_call_has_error_bare_var_fallback(func, call, &module.clauses) {
                    emit_shift_zone(
                        ast,
                        call,
                        &format!("{}.{}", module.name, func.name),
                        &mut seen,
                        obs,
                    );
                }
            }
        }

        let mod_shift_calls: Vec<&Call> = module
            .calls
            .iter()
            .filter(|c| is_shift_zone_call(c))
            .collect();
        if !mod_shift_calls.is_empty()
            && module
                .clauses
                .iter()
                .filter(|c| !module.funcs.iter().any(|f| span_within(c.span, f.span)))
                .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text))
        {
            for call in mod_shift_calls {
                emit_shift_zone(ast, call, &module.name, &mut seen, obs);
            }
        }
    }

    for func in &ast.top_level_funcs {
        for call in func.calls.iter().filter(|c| is_shift_zone_call(c)) {
            if shift_call_has_error_bare_var_fallback(func, call, &ast.top_level_clauses) {
                emit_shift_zone(ast, call, &func.name, &mut seen, obs);
            }
        }
    }

    let top_shift_calls: Vec<&Call> = ast
        .top_level_calls
        .iter()
        .filter(|c| is_shift_zone_call(c))
        .collect();
    if !top_shift_calls.is_empty()
        && ast
            .top_level_clauses
            .iter()
            .filter(|c| !ast.top_level_funcs.iter().any(|f| span_within(c.span, f.span)))
            .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text))
    {
        for call in top_shift_calls {
            emit_shift_zone(ast, call, "<top-level>", &mut seen, obs);
        }
    }
}

fn is_shift_zone_call(call: &Call) -> bool {
    call.receiver.as_deref() == Some("DateTime") && call.name == "shift_zone"
}

fn emit_shift_zone(
    ast: &ElixirAst,
    call: &Call,
    context: &str,
    seen: &mut HashSet<(usize, usize)>,
    obs: &mut Vec<Observation>,
) {
    let key = (call.span.start_byte, call.span.line);
    if seen.insert(key) {
        obs.push(make_obs(
            ast,
            call.span,
            "elixir_shift_zone_silent_fallback",
            context,
            "`DateTime.shift_zone` error clause silently returns a bare variable instead of raising or propagating `{:error, ...}`".to_string(),
        ));
    }
}

fn shift_call_has_error_bare_var_fallback(
    func: &FuncDef,
    shift_call: &Call,
    container_clauses: &[Clause],
) -> bool {
    if !func.body_tokens.is_empty() {
        let mut governed_by_block = false;
        let bound_vars = collect_bound_vars_for_call(&func.body_tokens, shift_call.span);

        for block in extract_governing_blocks(&func.body_tokens) {
            let matches_direct = span_within(shift_call.span, block.subject_span);
            let matches_bound = block.kind == "case"
                && block
                    .subject_var
                    .as_deref()
                    .is_some_and(|v| bound_vars.contains(v));

            if matches_direct || matches_bound {
                governed_by_block = true;
                if block.clauses.iter().any(|(pat, body, _)| {
                    token_error_tuple_vars(pat)
                        .is_some_and(|err_vars| token_body_is_bare_non_error_var(body, &err_vars))
                }) {
                    return true;
                }
            }
        }

        if governed_by_block {
            return false;
        }

        // Only consider `def ... else ... end` clauses outside `body_tokens`
        // so a sibling `with`'s `else` clause cannot leak onto an unrelated call.
        let body_span = Span {
            start_byte: func.body_tokens.first().map_or(0, |t| t.span.start_byte),
            end_byte: func.body_tokens.last().map_or(0, |t| t.span.end_byte),
            line: 0,
            column: 0,
        };
        return func
            .else_clauses
            .iter()
            .chain(
                container_clauses
                    .iter()
                    .filter(|c| span_within(c.span, func.span)),
            )
            .filter(|c| !span_within(c.span, body_span))
            .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text));
    }

    func.else_clauses
        .iter()
        .chain(
            container_clauses
                .iter()
                .filter(|c| span_within(c.span, func.span)),
        )
        .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text))
}

fn clause_error_returns_bare_var(pattern: &str, body_text: &str) -> bool {
    let (pat_tokens, _) = super::super::lexer::tokenize(pattern);
    let Some(err_vars) = token_error_tuple_vars(&pat_tokens) else {
        return false;
    };
    let (body_tokens, _) = super::super::lexer::tokenize(body_text);
    token_body_is_bare_non_error_var(&body_tokens, &err_vars)
}

fn token_error_tuple_vars(pat: &[Token]) -> Option<HashSet<String>> {
    let pat = trim_token_delims(pat);
    if pat.len() < 5
        || pat[0].kind != TokenKind::LBrace
        || pat[pat.len() - 1].kind != TokenKind::RBrace
    {
        return None;
    }
    let parts = split_tokens_top_level_commas(&pat[1..pat.len() - 1]);
    if parts.len() < 2 {
        return None;
    }
    let first = trim_token_delims(parts[0]);
    if first.len() != 1 || !matches!(&first[0].kind, TokenKind::Atom(a) if a == "error") {
        return None;
    }
    let mut vars = HashSet::new();
    for part in &parts[1..] {
        let elem = trim_token_delims(part);
        if elem.len() == 1 {
            if let TokenKind::Ident(name) = &elem[0].kind {
                if is_bare_var_name(name) {
                    vars.insert(name.clone());
                }
            }
        }
    }
    Some(vars)
}

fn token_body_is_bare_non_error_var(body: &[Token], err_vars: &HashSet<String>) -> bool {
    let body = trim_token_delims(body);
    if body.len() != 1 {
        return false;
    }
    matches!(&body[0].kind, TokenKind::Ident(name) if is_bare_var_name(name) && !err_vars.contains(name))
}

// ---------------------------------------------------------------------------
// 4. elixir_store_module_ets_fallback
// ---------------------------------------------------------------------------

fn check_store_module_ets_fallback(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    for call in ast.all_calls() {
        let Some(recv) = call.receiver.as_deref() else {
            continue;
        };
        if !matches!(recv, "Map" | "Application" | "Keyword") {
            continue;
        }
        if !matches!(call.name.as_str(), "get" | "get_env") {
            continue;
        }
        if call.args_raw.len() < 3 {
            continue;
        }
        let has_store_module = call
            .args_raw
            .iter()
            .any(|arg| contains_atom_exact(arg, ":store_module"));
        if !has_store_module {
            continue;
        }
        let default_arg = call.args_raw[2].trim();
        if default_arg.is_empty() || default_arg == "nil" {
            continue;
        }
        let ctx = format!("{recv}.{}", call.name);
        obs.push(make_obs(
            ast,
            call.span,
            "elixir_store_module_ets_fallback",
            &ctx,
            format!(
                "`{recv}.{}` supplies fail-open default `{default_arg}` for `:store_module`",
                call.name
            ),
        ));
    }
}

fn contains_atom_exact(text: &str, atom: &str) -> bool {
    let stripped = strip_strings_and_comments(text);
    let mut start = 0;
    while let Some(pos) = stripped[start..].find(atom) {
        let abs = start + pos;
        let end = abs + atom.len();
        let prev_ok = stripped[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c) && c != ':');
        let next_ok = stripped[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        if prev_ok && next_ok {
            return true;
        }
        start = end;
    }
    false
}

// ---------------------------------------------------------------------------
// 5. elixir_authorize_false_bypass
// ---------------------------------------------------------------------------

fn check_authorize_false_bypass(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    for call in ast.all_calls() {
        if call
            .args_raw
            .iter()
            .any(|arg| contains_kw_false(arg, "authorize?:"))
        {
            let ctx = match call.receiver.as_deref() {
                Some(recv) => format!("{recv}.{}", call.name),
                None => call.name.clone(),
            };
            obs.push(make_obs(
                ast,
                call.span,
                "elixir_authorize_false_bypass",
                &ctx,
                format!("Call `{ctx}` passes `authorize?: false` outside tests"),
            ));
        }
    }
}

fn contains_kw_false(text: &str, kw_key: &str) -> bool {
    let stripped = strip_strings_and_comments(text);
    let mut start = 0;
    while let Some(pos) = stripped[start..].find(kw_key) {
        let abs = start + pos;
        let prev_ok = stripped[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c) && c != ':');
        let after = &stripped[abs + kw_key.len()..];
        if prev_ok {
            let ws_trimmed = after.trim_start_matches([' ', '\t', '\n', '\r']);
            if let Some(rest) = ws_trimmed.strip_prefix("false") {
                let next_ok = rest.chars().next().is_none_or(|c| !is_ident_char(c));
                if next_ok {
                    return true;
                }
            }
        }
        start = abs + kw_key.len();
    }
    false
}

// ---------------------------------------------------------------------------
// 6. elixir_hardcoded_system_actor
// ---------------------------------------------------------------------------

fn check_hardcoded_system_actor(ast: &ElixirAst, obs: &mut Vec<Observation>) {
    walk_modules_for_system_actor(ast, &ast.modules, false, obs);
}

fn walk_modules_for_system_actor(
    ast: &ElixirAst,
    modules: &[ModuleDef],
    parent_matches: bool,
    obs: &mut Vec<Observation>,
) {
    for module in modules {
        let matches = parent_matches
            || module.name.contains("Reactor")
            || module.name.contains("Step");
        if matches {
            let calls = module
                .calls
                .iter()
                .chain(module.funcs.iter().flat_map(|f| f.calls.iter()));
            for call in calls {
                if call
                    .args_raw
                    .iter()
                    .any(|arg| contains_hardcoded_system_actor(arg))
                {
                    let call_name = match call.receiver.as_deref() {
                        Some(recv) => format!("{recv}.{}", call.name),
                        None => call.name.clone(),
                    };
                    obs.push(make_obs(
                        ast,
                        call.span,
                        "elixir_hardcoded_system_actor",
                        &module.name,
                        format!(
                            "Module `{}` hardcodes system actor in call `{call_name}` outside tests",
                            module.name
                        ),
                    ));
                }
            }
        }
        walk_modules_for_system_actor(ast, &module.nested_modules, matches, obs);
    }
}

fn contains_hardcoded_system_actor(text: &str) -> bool {
    let stripped = strip_strings_and_comments(text);
    let mut start = 0;
    while let Some(pos) = stripped[start..].find("actor:") {
        let abs = start + pos;
        let prev_ok = stripped[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c) && c != ':');
        let after = stripped[abs + "actor:".len()..].trim_start_matches([' ', '\t', '\n', '\r']);
        if prev_ok {
            if is_exact_atom_prefix(after, ":system") {
                return true;
            }
            if let Some(map_body) = after.strip_prefix("%{").and_then(extract_balanced_brace_body) {
                if map_body_has_system_role(map_body) {
                    return true;
                }
            }
        }
        start = abs + "actor:".len();
    }
    false
}

fn is_exact_atom_prefix(text: &str, atom: &str) -> bool {
    let Some(rest) = text.strip_prefix(atom) else {
        return false;
    };
    rest.chars().next().is_none_or(|c| !is_ident_char(c))
}

fn extract_balanced_brace_body(after_open: &str) -> Option<&str> {
    let mut depth = 1usize;
    for (idx, ch) in after_open.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&after_open[..idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn map_body_has_system_role(map_body: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = map_body[start..].find("role:") {
        let abs = start + pos;
        let prev_ok = map_body[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c) && c != ':');
        let after = map_body[abs + "role:".len()..].trim_start_matches([' ', '\t', '\n', '\r']);
        if prev_ok && is_exact_atom_prefix(after, ":system") {
            return true;
        }
        start = abs + "role:".len();
    }
    false
}

// ---------------------------------------------------------------------------
// Shared token / text helpers (zero regex, comment/string safe)
// ---------------------------------------------------------------------------

struct GoverningBlock<'a> {
    kind: &'static str,
    subject_span: Span,
    subject_var: Option<String>,
    clauses: Vec<(&'a [Token], &'a [Token], Span)>,
}

fn extract_governing_blocks(tokens: &[Token]) -> Vec<GoverningBlock<'_>> {
    let mut blocks = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::Keyword(kw) if kw == "case" => {
                if let Some((do_idx, is_inline)) = find_block_do(tokens, i) {
                    let subj_tokens = trim_token_delims(&tokens[i + 1..do_idx]);
                    let subj_start = pipe_chain_start_byte(tokens, i);
                    let subj_end = tokens[do_idx].span.start_byte;
                    let subject_span = Span {
                        start_byte: subj_start,
                        end_byte: subj_end,
                        line: tokens[i].span.line,
                        column: tokens[i].span.column,
                    };
                    let subject_var = match trim_outer_parens(subj_tokens) {
                        [only] => match &only.kind {
                            TokenKind::Ident(name) if is_bare_var_name(name) => Some(name.clone()),
                            _ => None,
                        },
                        _ => None,
                    };
                    let clauses = if is_inline {
                        extract_inline_clauses(tokens, do_idx + 1)
                    } else if let Some((_else_idx, end_idx)) =
                        find_matching_else_and_end(tokens, do_idx)
                    {
                        extract_direct_clauses(&tokens[do_idx + 1..end_idx])
                    } else {
                        Vec::new()
                    };
                    blocks.push(GoverningBlock {
                        kind: "case",
                        subject_span,
                        subject_var,
                        clauses,
                    });
                }
            }
            TokenKind::Keyword(kw) if kw == "with" => {
                if let Some((do_idx, is_inline)) = find_block_do(tokens, i) {
                    let subject_span = Span {
                        start_byte: tokens[i].span.start_byte,
                        end_byte: tokens[do_idx].span.start_byte,
                        line: tokens[i].span.line,
                        column: tokens[i].span.column,
                    };
                    let clauses = if is_inline {
                        if let Some(else_kw_idx) = find_inline_kw_else(tokens, do_idx + 1) {
                            extract_inline_clauses(tokens, else_kw_idx + 1)
                        } else {
                            Vec::new()
                        }
                    } else if let Some((Some(else_idx), end_idx)) =
                        find_matching_else_and_end(tokens, do_idx)
                    {
                        extract_direct_clauses(&tokens[else_idx + 1..end_idx])
                    } else {
                        Vec::new()
                    };
                    blocks.push(GoverningBlock {
                        kind: "with",
                        subject_span,
                        subject_var: None,
                        clauses,
                    });
                }
            }
            _ => {}
        }
    }
    blocks
}

fn collect_bound_vars_for_call(tokens: &[Token], call_span: Span) -> HashSet<String> {
    let mut vars = HashSet::new();
    let mut i = 0;
    while i + 2 < tokens.len() {
        if let TokenKind::Ident(var) = &tokens[i].kind {
            if is_bare_var_name(var) && matches!(&tokens[i + 1].kind, TokenKind::Op(op) if op == "=")
            {
                let mut rhs_start = i + 2;
                while rhs_start < tokens.len()
                    && matches!(tokens[rhs_start].kind, TokenKind::Newline)
                {
                    rhs_start += 1;
                }
                if rhs_start < tokens.len() {
                    let mut rhs_end = rhs_start;
                    let mut delim_depth = 0usize;
                    let mut block_depth = 0usize;
                    while rhs_end < tokens.len() {
                        match &tokens[rhs_end].kind {
                            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                                delim_depth += 1;
                                rhs_end += 1;
                            }
                            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                                if delim_depth == 0 {
                                    break;
                                }
                                delim_depth -= 1;
                                rhs_end += 1;
                            }
                            TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => {
                                block_depth += 1;
                                rhs_end += 1;
                            }
                            TokenKind::Keyword(kw) if kw == "end" => {
                                if block_depth == 0 {
                                    break;
                                }
                                block_depth -= 1;
                                rhs_end += 1;
                            }
                            TokenKind::Keyword(kw)
                                if delim_depth == 0
                                    && block_depth == 0
                                    && is_block_boundary_keyword(kw) =>
                            {
                                break;
                            }
                            TokenKind::Semi | TokenKind::Eof
                                if delim_depth == 0 && block_depth == 0 =>
                            {
                                break;
                            }
                            TokenKind::Newline if delim_depth == 0 && block_depth == 0 => {
                                let prev_is_pipe = prev_non_newline_is_pipe(tokens, rhs_end);
                                let next_is_pipe = next_non_newline_is_pipe(tokens, rhs_end + 1);
                                if prev_is_pipe || next_is_pipe {
                                    rhs_end += 1;
                                } else {
                                    break;
                                }
                            }
                            _ => rhs_end += 1,
                        }
                    }
                    if rhs_end > rhs_start {
                        let rhs_span = Span {
                            start_byte: tokens[rhs_start].span.start_byte,
                            end_byte: tokens[rhs_end - 1].span.end_byte,
                            line: tokens[rhs_start].span.line,
                            column: tokens[rhs_start].span.column,
                        };
                        if span_within(call_span, rhs_span) {
                            vars.insert(var.clone());
                        }
                    }
                }
            }
        }
        i += 1;
    }
    vars
}

fn prev_non_newline_is_pipe(tokens: &[Token], idx: usize) -> bool {
    let k = skip_prev_newlines(tokens, idx);
    k > 0 && matches!(&tokens[k - 1].kind, TokenKind::Op(op) if op == "|>")
}

fn next_non_newline_is_pipe(tokens: &[Token], mut idx: usize) -> bool {
    while idx < tokens.len() && matches!(tokens[idx].kind, TokenKind::Newline) {
        idx += 1;
    }
    idx < tokens.len() && matches!(&tokens[idx].kind, TokenKind::Op(op) if op == "|>")
}

fn prev_non_newline_is_comma(tokens: &[Token], idx: usize) -> bool {
    let k = skip_prev_newlines(tokens, idx);
    k > 0 && tokens[k - 1].kind == TokenKind::Comma
}

fn skip_prev_newlines(tokens: &[Token], mut k: usize) -> usize {
    while k > 0 && matches!(tokens[k - 1].kind, TokenKind::Newline) {
        k -= 1;
    }
    k
}

fn pipe_chain_start_byte(tokens: &[Token], case_idx: usize) -> usize {
    let mut k = skip_prev_newlines(tokens, case_idx);
    if k == 0 || !matches!(&tokens[k - 1].kind, TokenKind::Op(op) if op == "|>") {
        return tokens[case_idx].span.start_byte;
    }
    k = skip_prev_newlines(tokens, k - 1);
    let mut start = k;
    let mut delim_depth = 0usize;
    let mut block_depth = 0usize;
    while k > 0 {
        match &tokens[k - 1].kind {
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                delim_depth += 1;
                k -= 1;
                start = k;
            }
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                if delim_depth == 0 {
                    break;
                }
                delim_depth -= 1;
                k -= 1;
                start = k;
            }
            TokenKind::Keyword(kw) if delim_depth == 0 && kw == "end" => {
                block_depth += 1;
                k -= 1;
                start = k;
            }
            TokenKind::Keyword(kw) if delim_depth == 0 && matches!(kw.as_str(), "do" | "fn") => {
                if block_depth == 0 {
                    break;
                }
                block_depth -= 1;
                k -= 1;
                start = k;
            }
            TokenKind::Op(op) if delim_depth == 0 && block_depth == 0 && op == "|>" => {
                k = skip_prev_newlines(tokens, k - 1);
                start = k;
            }
            TokenKind::Newline if delim_depth == 0 && block_depth == 0 => {
                let peek = skip_prev_newlines(tokens, k - 1);
                if peek > 0 && matches!(&tokens[peek - 1].kind, TokenKind::Op(op) if op == "|>") {
                    k = skip_prev_newlines(tokens, peek - 1);
                    start = k;
                } else {
                    break;
                }
            }
            TokenKind::Semi if delim_depth == 0 && block_depth == 0 => break,
            TokenKind::Op(op)
                if delim_depth == 0
                    && block_depth == 0
                    && matches!(op.as_str(), "=" | "<-" | "->") =>
            {
                break;
            }
            TokenKind::Keyword(kw)
                if delim_depth == 0 && block_depth == 0 && is_clause_start_keyword(kw) =>
            {
                break;
            }
            _ => {
                k -= 1;
                start = k;
            }
        }
    }
    tokens[start].span.start_byte
}

fn find_block_do(tokens: &[Token], start_idx: usize) -> Option<(usize, bool)> {
    let mut delim_depth = 0usize;
    let mut block_depth = 0usize;
    let mut j = start_idx + 1;
    while j < tokens.len() {
        match &tokens[j].kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => delim_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                if delim_depth == 0 {
                    return None;
                }
                delim_depth -= 1;
            }
            TokenKind::Keyword(kw) if kw == "do" => {
                if delim_depth == 0 && block_depth == 0 {
                    return Some((j, false));
                }
                block_depth += 1;
            }
            TokenKind::Keyword(kw) if kw == "fn" => block_depth += 1,
            TokenKind::Keyword(kw) if kw == "end" => {
                if block_depth == 0 {
                    return None;
                }
                block_depth -= 1;
            }
            TokenKind::KwKey(kw) if kw == "do" && delim_depth == 0 && block_depth == 0 => {
                return Some((j, true));
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn find_matching_else_and_end(tokens: &[Token], do_idx: usize) -> Option<(Option<usize>, usize)> {
    let mut depth = 0usize;
    let mut else_idx = None;
    let mut j = do_idx + 1;
    while j < tokens.len() {
        match &tokens[j].kind {
            TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => depth += 1,
            TokenKind::Keyword(kw) if kw == "else" && depth == 0 && else_idx.is_none() => {
                else_idx = Some(j);
            }
            TokenKind::Keyword(kw) if kw == "end" => {
                if depth == 0 {
                    return Some((else_idx, j));
                }
                depth -= 1;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn find_inline_kw_else(tokens: &[Token], start_idx: usize) -> Option<usize> {
    let mut delim_depth = 0usize;
    let mut block_depth = 0usize;
    let mut j = start_idx;
    while j < tokens.len() {
        match &tokens[j].kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => delim_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                if delim_depth == 0 {
                    return None;
                }
                delim_depth -= 1;
            }
            TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => block_depth += 1,
            TokenKind::Keyword(kw) if kw == "end" => {
                if block_depth == 0 {
                    return None;
                }
                block_depth -= 1;
            }
            TokenKind::KwKey(kw) if kw == "else" && delim_depth == 0 && block_depth == 0 => {
                return Some(j);
            }
            TokenKind::Newline
                if delim_depth == 0 && block_depth == 0 && !prev_non_newline_is_comma(tokens, j) =>
            {
                return None;
            }
            TokenKind::Eof if delim_depth == 0 && block_depth == 0 => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

fn extract_inline_clauses(tokens: &[Token], start_idx: usize) -> Vec<(&[Token], &[Token], Span)> {
    let mut j = start_idx;
    while j < tokens.len() && matches!(tokens[j].kind, TokenKind::Newline) {
        j += 1;
    }
    if j >= tokens.len() {
        return Vec::new();
    }
    if tokens[j].kind == TokenKind::LParen {
        let mut depth = 0usize;
        let mut k = j;
        while k < tokens.len() {
            match tokens[k].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        return extract_direct_clauses(&tokens[j + 1..k]);
                    }
                }
                _ => {}
            }
            k += 1;
        }
        return Vec::new();
    }
    let mut end = j;
    let mut delim_depth = 0usize;
    let mut block_depth = 0usize;
    while end < tokens.len() {
        match &tokens[end].kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => delim_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                if delim_depth == 0 {
                    break;
                }
                delim_depth -= 1;
            }
            TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => block_depth += 1,
            TokenKind::Keyword(kw) if kw == "end" => {
                if block_depth == 0 {
                    break;
                }
                block_depth -= 1;
            }
            TokenKind::Comma | TokenKind::Newline | TokenKind::Eof
                if delim_depth == 0 && block_depth == 0 =>
            {
                break;
            }
            _ => {}
        }
        end += 1;
    }
    extract_direct_clauses(&tokens[j..end])
}

fn extract_direct_clauses(tokens: &[Token]) -> Vec<(&[Token], &[Token], Span)> {
    let mut out = Vec::new();
    let mut block_depth = 0usize;
    let mut delim_depth = 0usize;
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => delim_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                delim_depth = delim_depth.saturating_sub(1);
            }
            TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => block_depth += 1,
            TokenKind::Keyword(kw) if kw == "end" => block_depth = block_depth.saturating_sub(1),
            TokenKind::Op(op) if op == "->" && block_depth == 0 && delim_depth == 0 => {
                let mut pat_start = i;
                let mut pdepth = 0usize;
                let mut pblock = 0usize;
                while pat_start > 0 {
                    match &tokens[pat_start - 1].kind {
                        TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                            pdepth += 1;
                            pat_start -= 1;
                        }
                        TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                            if pdepth == 0 {
                                break;
                            }
                            pdepth -= 1;
                            pat_start -= 1;
                        }
                        TokenKind::Keyword(kw) if pdepth == 0 && kw == "end" => {
                            pblock += 1;
                            pat_start -= 1;
                        }
                        TokenKind::Keyword(kw)
                            if pdepth == 0 && matches!(kw.as_str(), "do" | "fn") =>
                        {
                            if pblock == 0 {
                                break;
                            }
                            pblock -= 1;
                            pat_start -= 1;
                        }
                        TokenKind::Newline | TokenKind::Semi if pdepth == 0 && pblock == 0 => break,
                        TokenKind::Keyword(kw)
                            if pdepth == 0 && pblock == 0 && is_clause_start_keyword(kw) =>
                        {
                            break;
                        }
                        TokenKind::Op(op) if pdepth == 0 && pblock == 0 && op == "->" => break,
                        _ => pat_start -= 1,
                    }
                }

                let mut body_start = i + 1;
                while body_start < tokens.len()
                    && matches!(tokens[body_start].kind, TokenKind::Newline | TokenKind::Semi)
                {
                    body_start += 1;
                }
                let mut body_end = body_start;
                let mut bdepth = 0usize;
                let mut bblock = 0usize;
                let mut j = body_start;
                while j < tokens.len() {
                    match &tokens[j].kind {
                        TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                            bdepth += 1;
                            j += 1;
                        }
                        TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                            if bdepth == 0 {
                                break;
                            }
                            bdepth -= 1;
                            j += 1;
                        }
                        TokenKind::Keyword(kw) if matches!(kw.as_str(), "do" | "fn") => {
                            bblock += 1;
                            j += 1;
                        }
                        TokenKind::Keyword(kw) if kw == "end" => {
                            if bblock == 0 {
                                break;
                            }
                            bblock -= 1;
                            j += 1;
                        }
                        TokenKind::Op(op) if op == "->" && bdepth == 0 && bblock == 0 => {
                            let mut cut = j;
                            let mut cdepth = 0usize;
                            while cut > body_start {
                                match &tokens[cut - 1].kind {
                                    TokenKind::RParen
                                    | TokenKind::RBracket
                                    | TokenKind::RBrace => {
                                        cdepth += 1;
                                        cut -= 1;
                                    }
                                    TokenKind::LParen
                                    | TokenKind::LBracket
                                    | TokenKind::LBrace => {
                                        cdepth = cdepth.saturating_sub(1);
                                        cut -= 1;
                                    }
                                    TokenKind::Newline | TokenKind::Semi if cdepth == 0 => {
                                        cut -= 1;
                                        break;
                                    }
                                    _ => cut -= 1,
                                }
                            }
                            body_end = cut;
                            break;
                        }
                        TokenKind::Eof if bdepth == 0 && bblock == 0 => break,
                        _ => j += 1,
                    }
                    body_end = j;
                }

                let pat = trim_token_delims(&tokens[pat_start..i]);
                let body = trim_token_delims(&tokens[body_start..body_end]);
                out.push((pat, body, tokens[i].span));
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn trim_outer_parens(mut tokens: &[Token]) -> &[Token] {
    while tokens.len() >= 2
        && tokens[0].kind == TokenKind::LParen
        && tokens[tokens.len() - 1].kind == TokenKind::RParen
    {
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (idx, tok) in tokens.iter().enumerate() {
            match tok.kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + 1 < tokens.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all {
            tokens = trim_token_delims(&tokens[1..tokens.len() - 1]);
        } else {
            break;
        }
    }
    tokens
}

fn extract_token_clauses(tokens: &[Token]) -> Vec<(&[Token], &[Token], Span)> {
    let mut out = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        if !matches!(&tok.kind, TokenKind::Op(op) if op == "->") {
            continue;
        }

        // Pattern: walk backward from `->` to clause start at delimiter depth 0.
        let mut pat_start = i;
        let mut depth = 0usize;
        while pat_start > 0 {
            let prev = &tokens[pat_start - 1].kind;
            match prev {
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    depth += 1;
                    pat_start -= 1;
                }
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    pat_start -= 1;
                }
                TokenKind::Newline | TokenKind::Semi if depth == 0 => break,
                TokenKind::Keyword(kw) if depth == 0 && is_clause_start_keyword(kw) => break,
                TokenKind::Op(op) if depth == 0 && op == "->" => break,
                _ => pat_start -= 1,
            }
        }

        // Body: skip leading newlines after `->`, take until next line/clause boundary.
        let mut body_start = i + 1;
        while body_start < tokens.len()
            && matches!(tokens[body_start].kind, TokenKind::Newline | TokenKind::Semi)
        {
            body_start += 1;
        }
        let mut body_end = body_start;
        let mut bdepth = 0usize;
        while body_end < tokens.len() {
            match &tokens[body_end].kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    bdepth += 1;
                    body_end += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    if bdepth == 0 {
                        break;
                    }
                    bdepth -= 1;
                    body_end += 1;
                }
                TokenKind::Newline | TokenKind::Semi | TokenKind::Eof if bdepth == 0 => break,
                TokenKind::Keyword(kw) if bdepth == 0 && is_block_boundary_keyword(kw) => break,
                _ => body_end += 1,
            }
        }

        // Ensure the body ends the clause rather than being the first of multiple statements.
        let mut next = body_end;
        while next < tokens.len()
            && matches!(tokens[next].kind, TokenKind::Newline | TokenKind::Semi)
        {
            next += 1;
        }
        let is_clause_end = next >= tokens.len()
            || matches!(
                &tokens[next].kind,
                TokenKind::Eof | TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace
            )
            || matches!(&tokens[next].kind, TokenKind::Keyword(kw) if is_block_boundary_keyword(kw))
            || next_line_has_arrow(&tokens[next..]);

        if is_clause_end {
            out.push((&tokens[pat_start..i], &tokens[body_start..body_end], tok.span));
        }
    }
    out
}

fn next_line_has_arrow(tokens: &[Token]) -> bool {
    let mut depth = 0usize;
    for tok in tokens {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
            }
            TokenKind::Op(op) if depth == 0 && op == "->" => return true,
            TokenKind::Newline | TokenKind::Semi | TokenKind::Eof if depth == 0 => return false,
            TokenKind::Keyword(kw)
                if depth == 0
                    && (is_block_boundary_keyword(kw)
                        || is_clause_start_keyword(kw)
                        || matches!(kw.as_str(), "if" | "unless" | "for" | "try")) =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn trim_token_delims(tokens: &[Token]) -> &[Token] {
    let start = tokens
        .iter()
        .position(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi | TokenKind::Eof))
        .unwrap_or(tokens.len());
    let end = tokens
        .iter()
        .rposition(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi | TokenKind::Eof))
        .map_or(start, |idx| idx + 1);
    &tokens[start..end]
}

fn split_tokens_top_level_commas(tokens: &[Token]) -> Vec<&[Token]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
            }
            TokenKind::Comma if depth == 0 => {
                parts.push(&tokens[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&tokens[start..]);
    parts
}

/// Replaces string literals, charlist literals, and `#` line comments with spaces
/// so lexical checks never match text inside strings or comments.
fn strip_strings_and_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '#' => {
                out.push(' ');
                while let Some(&next) = chars.peek() {
                    if next == '\n' {
                        break;
                    }
                    chars.next();
                    out.push(' ');
                }
            }
            '"' | '\'' => {
                let quote = ch;
                out.push(' ');
                let mut escaped = false;
                for inner in chars.by_ref() {
                    if inner == '\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    if escaped {
                        escaped = false;
                    } else if inner == '\\' {
                        escaped = true;
                    } else if inner == quote {
                        break;
                    }
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::elixir_ast::parse_elixir_source;

    fn contract_hits(src: &str, construct: &str) -> Vec<Observation> {
        let ast = parse_elixir_source("lib/sample.ex", src);
        check_contract(&ast)
            .into_iter()
            .filter(|o| o.construct == construct)
            .collect()
    }

    fn span(start_byte: usize, end_byte: usize, line: usize) -> Span {
        Span {
            start_byte,
            end_byte,
            line,
            column: 1,
        }
    }

    #[test]
    fn available_omits_apply_module_rejects_string_comment_and_partial_decoys() {
        let string_and_comment_decoy = r#"defmodule Demo.Bridge do
  def available? do
    # Code.ensure_loaded?(Writer)
    _doc = "Writer"
    Code.ensure_loaded?(Reader) and Code.ensure_loaded?(WriterHelper)
  end

  def export(data) do
    apply(Writer, :run, [data])
  end
end
"#;
        assert_eq!(
            contract_hits(string_and_comment_decoy, "elixir_available_omits_apply_module").len(),
            1
        );

        let wrong_namespace = r#"defmodule Demo.Bridge do
  def available? do
    Code.ensure_loaded?(Demo.Writer)
  end

  def export(data) do
    apply(Other.Writer, :run, [data])
  end
end
"#;
        assert_eq!(
            contract_hits(wrong_namespace, "elixir_available_omits_apply_module").len(),
            1
        );

        let real_alias = r#"defmodule Demo.Bridge do
  def available? do
    Enum.all?([Reader, Writer], &Code.ensure_loaded?/1)
  end

  def export(data) do
    apply(Writer, :run, [data])
  end
end
"#;
        assert!(contract_hits(real_alias, "elixir_available_omits_apply_module").is_empty());

        let elixir_atom_alias = r#"defmodule Demo.Bridge do
  def available? do
    Code.ensure_loaded?(:"Elixir.Writer")
  end

  def export(data) do
    apply(Writer, :run, [data])
  end
end
"#;
        assert!(contract_hits(elixir_atom_alias, "elixir_available_omits_apply_module").is_empty());

        let plain_atom_decoy = r#"defmodule Demo.Bridge do
  def available? do
    Code.ensure_loaded?(:Writer)
  end

  def export(data) do
    apply(Writer, :run, [data])
  end
end
"#;
        assert_eq!(
            contract_hits(plain_atom_decoy, "elixir_available_omits_apply_module").len(),
            1
        );
    }

    #[test]
    fn available_omits_apply_module_uses_structured_calls_not_body_text() {
        let mut ast = ElixirAst {
            file_path: "lib/bridge.ex".to_string(),
            modules: vec![ModuleDef {
                name: "Demo.Bridge".to_string(),
                span: span(0, 100, 1),
                attrs: Vec::new(),
                funcs: vec![FuncDef {
                    kind: "def".to_string(),
                    name: "available?".to_string(),
                    arity: 0,
                    args_raw: Vec::new(),
                    guard_raw: None,
                    body_tokens: Vec::new(),
                    body_text: "Code.ensure_loaded?(Writer)".to_string(),
                    calls: Vec::new(),
                    rescues: Vec::new(),
                    catches: Vec::new(),
                    else_clauses: Vec::new(),
                    span: span(20, 50, 2),
                }],
                calls: vec![Call {
                    receiver: None,
                    name: "apply".to_string(),
                    args_raw: vec!["Writer".to_string(), ":run".to_string(), "[]".to_string()],
                    has_do_block: false,
                    span: span(60, 90, 5),
                }],
                clauses: Vec::new(),
                nested_modules: Vec::new(),
            }],
            top_level_funcs: Vec::new(),
            top_level_calls: Vec::new(),
            top_level_clauses: Vec::new(),
            attrs: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(
            check_contract(&ast)
                .iter()
                .filter(|o| o.construct == "elixir_available_omits_apply_module")
                .count(),
            1,
            "body_text alone must not satisfy available?/0 when body_tokens and calls are empty"
        );

        ast.modules[0].funcs[0].calls.push(Call {
            receiver: Some("Writer".to_string()),
            name: "__info__".to_string(),
            args_raw: vec![":functions".to_string()],
            has_do_block: false,
            span: span(30, 45, 3),
        });
        assert_eq!(
            check_contract(&ast)
                .iter()
                .filter(|o| o.construct == "elixir_available_omits_apply_module")
                .count(),
            0,
            "structured Call receiver must satisfy available?/0"
        );
    }

    #[test]
    fn verify_silent_nil_skip_distinguishes_real_mutants_from_decoys() {
        let case_mutant = r#"defmodule Demo.Sig do
  def verify_sig(sig) do
    case sig do
      nil -> :ok
      bytes -> check(bytes)
    end
  end
end
"#;
        assert_eq!(contract_hits(case_mutant, "verify_silent_nil_skip").len(), 1);

        let tuple_mutant = r#"defmodule Demo.Sig do
  def verify_sig(pair) do
    case pair do
      {:ok, nil} -> :ok
      {:ok, bytes} -> check(bytes)
    end
  end
end
"#;
        assert_eq!(contract_hits(tuple_mutant, "verify_silent_nil_skip").len(), 1);

        let with_else_mutant = r#"defmodule Demo.Sig do
  def verify_sig(sig) do
    with {:ok, bytes} <- fetch(sig) do
      check(bytes)
    else
      nil -> :ok
    end
  end
end
"#;
        assert_eq!(
            contract_hits(with_else_mutant, "verify_silent_nil_skip").len(),
            1
        );

        let string_and_comment_decoy = r#"defmodule Demo.Sig do
  def verify_sig(sig) do
    _doc = "nil -> :ok"
    # nil -> :ok
    case sig do
      nil -> {:error, :missing}
      :other -> :ok
    end
  end
end
"#;
        assert!(contract_hits(string_and_comment_decoy, "verify_silent_nil_skip").is_empty());

        let nested_case_after_ok_stmt = r#"defmodule Demo.Sig do
  def verify_sig(sig, other) do
    case sig do
      nil ->
        :ok
        case other do
          :a -> :b
        end
      bytes -> check(bytes)
    end
  end
end
"#;
        assert!(contract_hits(nested_case_after_ok_stmt, "verify_silent_nil_skip").is_empty());

        let synthetic_empty_tokens = ElixirAst {
            file_path: "lib/sig.ex".to_string(),
            modules: vec![ModuleDef {
                name: "Demo.Sig".to_string(),
                span: span(0, 80, 1),
                attrs: Vec::new(),
                funcs: vec![FuncDef {
                    kind: "def".to_string(),
                    name: "verify_sig".to_string(),
                    arity: 1,
                    args_raw: vec!["sig".to_string()],
                    guard_raw: None,
                    body_tokens: Vec::new(),
                    body_text: "case sig do\n  nil -> :ok\nend".to_string(),
                    calls: Vec::new(),
                    rescues: Vec::new(),
                    catches: Vec::new(),
                    else_clauses: Vec::new(),
                    span: span(20, 70, 2),
                }],
                calls: Vec::new(),
                clauses: Vec::new(),
                nested_modules: Vec::new(),
            }],
            top_level_funcs: Vec::new(),
            top_level_calls: Vec::new(),
            top_level_clauses: Vec::new(),
            attrs: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(
            check_contract(&synthetic_empty_tokens)
                .iter()
                .filter(|o| o.construct == "verify_silent_nil_skip")
                .count(),
            0,
            "verify_silent_nil_skip must not fall back to body_text text splitting"
        );
    }

    #[test]
    fn shift_zone_silent_fallback_catches_real_forms_and_ignores_decoys() {
        let case_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
"#;
        assert_eq!(
            contract_hits(case_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let with_else_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    with {:ok, utc} <- DateTime.shift_zone(dt, "Etc/UTC") do
      utc
    else
      {:error, _} -> dt
    end
  end
end
"#;
        assert_eq!(
            contract_hits(with_else_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let piped_case_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    dt
    |> DateTime.shift_zone("Etc/UTC")
    |> case do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
"#;
        assert_eq!(
            contract_hits(piped_case_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let bound_var_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    res = DateTime.shift_zone(dt, "Etc/UTC")
    case res do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
"#;
        assert_eq!(
            contract_hits(bound_var_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let inline_case_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    case DateTime.shift_zone(dt, "Etc/UTC"), do: ({:ok, utc} -> utc; {:error, _} -> dt)
  end
end
"#;
        assert_eq!(
            contract_hits(inline_case_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let inline_with_mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    with {:ok, utc} <- DateTime.shift_zone(dt, "Etc/UTC"),
      do: utc,
      else: ({:error, _} -> dt)
  end
end
"#;
        assert_eq!(
            contract_hits(inline_with_mutant, "elixir_shift_zone_silent_fallback").len(),
            1
        );

        let string_and_comment_decoy = r#"defmodule Demo.Time do
  def to_utc(dt) do
    _doc = "{:error, _} -> dt"
    # {:error, _} -> dt
    DateTime.shift_zone(dt, "Etc/UTC")
  end
end
"#;
        assert!(
            contract_hits(string_and_comment_decoy, "elixir_shift_zone_silent_fallback").is_empty()
        );

        let sibling_case_decoy = r#"defmodule Demo.Time do
  def to_utc(dt, other) do
    fallback =
      case other do
        {:ok, v} -> v
        {:error, _} -> dt
      end

    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> {:ok, {utc, fallback}}
      {:error, reason} -> {:error, {:shift_zone_failed, reason}}
    end
  end
end
"#;
        assert!(contract_hits(sibling_case_decoy, "elixir_shift_zone_silent_fallback").is_empty());

        let sibling_with_decoy = r#"defmodule Demo.Time do
  def to_utc(dt, other) do
    with {:ok, _} <- parse(other) do
      :ok
    else
      {:error, _} -> dt
    end

    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> {:ok, utc}
      {:error, reason} -> {:error, reason}
    end
  end
end
"#;
        assert!(contract_hits(sibling_with_decoy, "elixir_shift_zone_silent_fallback").is_empty());

        let nested_branch_decoy = r#"defmodule Demo.Time do
  def to_utc(dt, other) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} ->
        case other do
          {:error, _} -> dt
          {:ok, v} -> {utc, v}
        end
      {:error, reason} ->
        {:error, reason}
    end
  end
end
"#;
        assert!(contract_hits(nested_branch_decoy, "elixir_shift_zone_silent_fallback").is_empty());

        let nested_fn_decoy = r#"defmodule Demo.Time do
  def to_utc(dt) do
    dt
    |> normalize()
    |> DateTime.shift_zone("Etc/UTC")
    |> case do
      {:ok, utc} ->
        Enum.map([utc], fn
          {:error, _} -> dt
          x -> x
        end)
      {:error, reason} ->
        {:error, reason}
    end
  end
end
"#;
        assert!(contract_hits(nested_fn_decoy, "elixir_shift_zone_silent_fallback").is_empty());

        let propagating_error_var = r#"defmodule Demo.Time do
  def to_utc(dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> utc
      {:error, reason} -> reason
    end
  end
end
"#;
        assert!(
            contract_hits(propagating_error_var, "elixir_shift_zone_silent_fallback").is_empty()
        );

        let module_call_isolated_from_func_clause = r#"defmodule Demo.Time do
  DateTime.shift_zone(now, "Etc/UTC")

  def other(x, fallback) do
    with {:ok, v} <- parse(x) do
      v
    else
      {:error, _} -> fallback
    end
  end
end
"#;
        assert!(
            contract_hits(
                module_call_isolated_from_func_clause,
                "elixir_shift_zone_silent_fallback"
            )
            .is_empty()
        );

        let synthetic_empty_tokens = ElixirAst {
            file_path: "lib/time.ex".to_string(),
            modules: vec![ModuleDef {
                name: "Demo.Time".to_string(),
                span: span(0, 120, 1),
                attrs: Vec::new(),
                funcs: vec![FuncDef {
                    kind: "def".to_string(),
                    name: "to_utc".to_string(),
                    arity: 1,
                    args_raw: vec!["dt".to_string()],
                    guard_raw: None,
                    body_tokens: Vec::new(),
                    body_text: "case DateTime.shift_zone(dt, \"Etc/UTC\") do\n  {:error, _} -> dt\nend".to_string(),
                    calls: vec![Call {
                        receiver: Some("DateTime".to_string()),
                        name: "shift_zone".to_string(),
                        args_raw: vec!["dt".to_string(), "\"Etc/UTC\"".to_string()],
                        has_do_block: false,
                        span: span(25, 60, 2),
                    }],
                    rescues: Vec::new(),
                    catches: Vec::new(),
                    else_clauses: Vec::new(),
                    span: span(20, 110, 2),
                }],
                calls: Vec::new(),
                clauses: Vec::new(),
                nested_modules: Vec::new(),
            }],
            top_level_funcs: Vec::new(),
            top_level_calls: Vec::new(),
            top_level_clauses: Vec::new(),
            attrs: Vec::new(),
            errors: Vec::new(),
        };
        assert_eq!(
            check_contract(&synthetic_empty_tokens)
                .iter()
                .filter(|o| o.construct == "elixir_shift_zone_silent_fallback")
                .count(),
            0,
            "elixir_shift_zone_silent_fallback must not fall back to body_text text splitting"
        );
    }
}
}

pub mod checks_oracle {
//! AST-level oracle, determinism, and fail-closed checks for parsed Elixir code.
//!
//! Because these checks inspect structured [`ElixirAst`] nodes produced by the
//! lexer and parser, they are immune to comments, string-only prose, `@doc`, and
//! `@moduledoc` attributes.

use super::super::{lexer, Call, Clause, ElixirAst, FuncDef, Span, Token, TokenKind};
use crate::observations::Observation;

const KIND: &str = "elixir_ast";

/// Runs oracle, determinism, and fail-closed AST checks against `ast`.
#[must_use]
pub fn check_oracle(ast: &ElixirAst) -> Vec<Observation> {
    let mut obs = Vec::new();
    let calls = ast.all_calls();
    let funcs = ast.all_funcs();
    let clauses = all_clauses(ast);

    check_calls(ast, &calls, &mut obs);
    check_roundtrip_funcs(ast, &funcs, &mut obs);
    check_unsorted_mapset_to_list(ast, &funcs, &mut obs);
    check_discarded_unresolved_clauses(ast, &clauses, &mut obs);
    check_loud_skip_ok(ast, &funcs, &clauses, &mut obs);

    obs
}

fn check_calls(ast: &ElixirAst, calls: &[&Call], obs: &mut Vec<Observation>) {
    for call in calls {
        check_unbounded_to_atom(ast, call, obs);
        check_negative_index_wraparound(ast, call, obs);
        check_term_to_binary_nondet(ast, call, obs);
    }
}

fn check_unbounded_to_atom(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
    if call.receiver.as_deref() == Some("String") && call.name == "to_atom" {
        let context = format_call(call);
        obs.push(make_obs(
            ast,
            call.span,
            "elixir_ast_unbounded_to_atom",
            &context,
            "Unbounded String.to_atom/1 call — BEAM atom table is never garbage-collected; use String.to_existing_atom/1 or an explicit allowlist",
        ));
    }
}

fn check_negative_index_wraparound(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
    let receiver = call.receiver.as_deref();
    let is_target = (receiver == Some("Enum") && call.name == "at")
        || (receiver == Some("List") && call.name == "replace_at");
    if !is_target {
        return;
    }

    let index_arg = match (call.name.as_str(), call.args_raw.as_slice()) {
        ("replace_at", [first, _]) | (_, [first]) => Some(first.as_str()),
        (_, [_, second, ..]) => Some(second.as_str()),
        _ => None,
    };

    if let Some(arg) = index_arg {
        if contains_minus_one(arg) {
            let context = format_call(call);
            obs.push(make_obs(
                ast,
                call.span,
                "elixir_ast_negative_index_wraparound",
                &context,
                "Negative-index wraparound risk in Enum.at/List.replace_at — when the base is 0, index -1 addresses the last element",
            ));
        }
    }
}

fn check_term_to_binary_nondet(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
    if call.receiver.as_deref() != Some(":erlang") || call.name != "term_to_binary" {
        return;
    }

    let is_deterministic = call
        .args_raw
        .iter()
        .any(|arg| contains_deterministic_true(arg));

    if !is_deterministic {
        let context = format_call(call);
        obs.push(make_obs(
            ast,
            call.span,
            "elixir_ast_term_to_binary_nondet",
            &context,
            ":erlang.term_to_binary call lacks :deterministic / deterministic: true option — output encoding may vary across BEAM versions or runs",
        ));
    }
}

fn check_roundtrip_funcs(ast: &ElixirAst, funcs: &[&FuncDef], obs: &mut Vec<Observation>) {
    for func in funcs {
        if func.name != "verify_roundtrip" {
            continue;
        }
        let checks_states_or_goals = tokens_reference_symbol(&func.body_tokens, "states")
            || tokens_reference_symbol(&func.body_tokens, "goals");
        if checks_states_or_goals && !tokens_reference_symbol(&func.body_tokens, "transitions") {
            obs.push(make_obs(
                ast,
                func.span,
                "elixir_ast_roundtrip_missing_transitions",
                &format!("def verify_roundtrip: {}", func.body_text.trim()),
                "verify_roundtrip references states or goals but never verifies transitions",
            ));
        }
    }
}

fn check_unsorted_mapset_to_list(ast: &ElixirAst, funcs: &[&FuncDef], obs: &mut Vec<Observation>) {
    for func in funcs {
        if !is_canonical_func_name(&func.name) {
            continue;
        }
        let has_sort = tokens_have_sort(&func.body_tokens)
            || func.calls.iter().any(|c| {
                matches!(
                    (c.receiver.as_deref(), c.name.as_str()),
                    (Some("Enum"), "sort" | "sort_by") | (None, "sort")
                )
            });
        if has_sort {
            continue;
        }
        for call in &func.calls {
            if call.receiver.as_deref() == Some("MapSet") && call.name == "to_list" {
                let context = format!("def {}: {}", func.name, format_call(call));
                obs.push(make_obs(
                    ast,
                    call.span,
                    "elixir_ast_unsorted_mapset_to_list",
                    &context,
                    "MapSet.to_list/1 inside canonical/digest/hash/serialize/encode/seal function without Enum.sort — iteration order is non-deterministic",
                ));
            }
        }
    }
}

fn is_discarded_unresolved_pattern(pattern: &str) -> bool {
    let (toks, _) = lexer::tokenize(pattern);
    toks.iter().any(|t| match &t.kind {
        TokenKind::Ident(s) => s == "_unresolved" || (s.starts_with("_unresolved") && s.ends_with("s")) || s.starts_with("_unresolved_"),
        _ => false,
    })
}

fn check_discarded_unresolved_clauses(
    ast: &ElixirAst,
    clauses: &[&Clause],
    obs: &mut Vec<Observation>,
) {
    for clause in clauses {
        if is_discarded_unresolved_pattern(&clause.pattern) {
            let context = format!("{} -> {}", clause.pattern.trim(), clause.body_text.trim());
            obs.push(make_obs(
                ast,
                clause.span,
                "elixir_ast_discarded_unresolved_checkpoint",
                &context,
                "Clause pattern discards an _unresolved checkpoint binding instead of failing closed or surfacing it",
            ));
        }
    }
}

fn check_loud_skip_ok(
    ast: &ElixirAst,
    funcs: &[&FuncDef],
    clauses: &[&Clause],
    obs: &mut Vec<Observation>,
) {
    for clause in clauses {
        let (clause_tokens, _) = lexer::tokenize(&clause.body_text);
        if is_loud_skip_ok_tokens(&clause_tokens) {
            let context = format!("{} -> {}", clause.pattern.trim(), clause.body_text.trim());
            obs.push(make_obs(
                ast,
                clause.span,
                "elixir_ast_loud_skip_ok",
                &context,
                "Clause references LOUD_SKIP and returns :ok / {:ok, ...} instead of raising or calling System.halt",
            ));
        }
    }

    for func in funcs {
        if !is_loud_skip_ok_tokens(&func.body_tokens) {
            continue;
        }
        let func_kinds = significant_kinds(&func.body_tokens);
        let covered_by_clause = func
            .rescues
            .iter()
            .chain(func.catches.iter())
            .chain(func.else_clauses.iter())
            .any(|c| {
                let (clause_tokens, _) = lexer::tokenize(&c.body_text);
                let clause_kinds = significant_kinds(&clause_tokens);
                is_loud_skip_ok_tokens(&clause_tokens)
                    && token_kinds_contains_slice(&func_kinds, &clause_kinds)
            });
        if covered_by_clause {
            continue;
        }
        let context = format!("def {}: {}", func.name, func.body_text.trim());
        obs.push(make_obs(
            ast,
            func.span,
            "elixir_ast_loud_skip_ok",
            &context,
            "Function references LOUD_SKIP and returns :ok / {:ok, ...} instead of raising or calling System.halt",
        ));
    }
}

fn all_clauses(ast: &ElixirAst) -> Vec<&Clause> {
    let mut out: Vec<&Clause> = ast.top_level_clauses.iter().collect();
    for module in ast.all_modules() {
        out.extend(module.clauses.iter());
    }
    for func in ast.all_funcs() {
        out.extend(
            func.rescues
                .iter()
                .chain(func.catches.iter())
                .chain(func.else_clauses.iter()),
        );
    }
    out
}

fn is_canonical_func_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("canonical")
        || lower.contains("digest")
        || lower.contains("hash")
        || lower.contains("serialize")
        || lower.contains("encode")
        || lower.contains("seal")
}

fn contains_minus_one(arg: &str) -> bool {
    let (tokens, _) = lexer::tokenize(arg);
    let kinds = significant_kinds(&tokens);
    kinds
        .windows(2)
        .any(|w| matches!(w, [TokenKind::Op(op), TokenKind::IntLit(n)] if op == "-" && n == "1"))
}

fn contains_deterministic_true(arg: &str) -> bool {
    let (tokens, _) = lexer::tokenize(arg);
    let kinds = significant_kinds(&tokens);
    if kinds
        .iter()
        .any(|k| matches!(k, TokenKind::Atom(a) if a == "deterministic"))
    {
        return true;
    }
    kinds.windows(2).any(|w| {
        matches!(
            w,
            [TokenKind::KwKey(k), TokenKind::Keyword(v)] if k == "deterministic" && v == "true"
        )
    })
}

fn tokens_reference_symbol(tokens: &[Token], name: &str) -> bool {
    tokens.iter().any(|tok| match &tok.kind {
        TokenKind::Ident(s) | TokenKind::Atom(s) | TokenKind::KwKey(s) => s == name,
        _ => false,
    })
}

fn tokens_have_sort(tokens: &[Token]) -> bool {
    let kinds = significant_kinds(tokens);
    for (i, kind) in kinds.iter().enumerate() {
        if let TokenKind::Ident(name) = kind {
            if name == "sort" || name == "sort_by" {
                let is_enum_member = i >= 2
                    && matches!(
                        (kinds[i - 2], kinds[i - 1]),
                        (TokenKind::Alias(m), TokenKind::Op(op)) if m == "Enum" && op == "."
                    );
                if is_enum_member {
                    return true;
                }
                let prev_is_def = i > 0
                    && matches!(
                        kinds[i - 1],
                        TokenKind::Keyword(k) if matches!(k.as_str(), "def" | "defp" | "defmacro" | "defmacrop")
                    );
                let next_is_lparen = matches!(kinds.get(i + 1), Some(TokenKind::LParen));
                if name == "sort" && !prev_is_def && next_is_lparen {
                    return true;
                }
            }
        }
    }
    false
}

fn significant_kinds(tokens: &[Token]) -> Vec<&TokenKind> {
    tokens
        .iter()
        .map(|t| &t.kind)
        .filter(|k| !matches!(k, TokenKind::Newline | TokenKind::Eof))
        .collect()
}

fn token_kinds_contains_slice(haystack: &[&TokenKind], needle: &[&TokenKind]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn prev_is_dot(tokens: &[Token], idx: usize) -> bool {
    tokens[..idx]
        .iter()
        .rev()
        .find(|t| !matches!(t.kind, TokenKind::Newline))
        .is_some_and(|t| matches!(&t.kind, TokenKind::Op(op) if op == "."))
}

fn is_block_kw(tokens: &[Token], idx: usize, kw: &str) -> bool {
    matches!(&tokens[idx].kind, TokenKind::Keyword(k) if k == kw) && !prev_is_dot(tokens, idx)
}

fn is_loud_skip_ok_tokens(tokens: &[Token]) -> bool {
    loud_skip_ok_in_slice(tokens, false)
}

fn loud_skip_ok_in_slice(tokens: &[Token], inherited_loud_skip: bool) -> bool {
    // 1. Split top-level `rescue`/`catch`/`after`/`else` sections (handles both
    //    `def ... do ... rescue ... end` bodies and `if`/`try` interiors).
    let sections = split_top_level_sections(tokens);
    if sections.len() > 1 {
        return sections
            .into_iter()
            .any(|sec| loud_skip_ok_in_slice(sec, inherited_loud_skip));
    }

    // 2. Split top-level `->` clauses (handles `case`/`cond`/`with`/`receive`/`fn`
    //    arms without letting a sibling branch's `{:ok, ...}` pollute `:skip`).
    let arms = split_arrow_clause_bodies(tokens);
    if !arms.is_empty() {
        return arms
            .into_iter()
            .any(|arm_body| loud_skip_ok_in_slice(arm_body, inherited_loud_skip));
    }

    // 3. Separate straight-line tokens from nested `do..end` / `fn..end` blocks.
    let (direct, blocks) = extract_direct_and_blocks(tokens);
    let direct_loud_skip = direct.iter().any(|k| is_loud_skip_token(k));
    let direct_ok = direct.iter().any(|k| is_ok_atom_token(k));
    let direct_loud_exit = has_loud_exit_kinds(&direct);

    if !direct_loud_exit && (inherited_loud_skip || direct_loud_skip) && direct_ok {
        return true;
    }

    let propagate_skip = (inherited_loud_skip || direct_loud_skip) && !direct_loud_exit;
    for (is_fn, inner) in blocks {
        let child_inherited = if is_fn { false } else { propagate_skip };
        if loud_skip_ok_in_slice(inner, child_inherited) {
            return true;
        }
    }

    false
}

fn split_top_level_sections(tokens: &[Token]) -> Vec<&[Token]> {
    let mut sections = Vec::new();
    let mut block_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut start = 0;

    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k) if !prev_is_dot(tokens, i) => match k.as_str() {
                "do" | "fn" => block_depth += 1,
                "end" => block_depth = block_depth.saturating_sub(1),
                "rescue" | "catch" | "after" | "else"
                    if block_depth == 0 && paren_depth == 0 =>
                {
                    sections.push(&tokens[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
            _ => {}
        }
    }

    if !sections.is_empty() {
        sections.push(&tokens[start..]);
    }
    sections
}

fn top_level_arrow_positions(tokens: &[Token]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut block_depth: usize = 0;
    let mut paren_depth: usize = 0;

    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k) if !prev_is_dot(tokens, i) => match k.as_str() {
                "do" | "fn" => block_depth += 1,
                "end" => block_depth = block_depth.saturating_sub(1),
                _ => {}
            },
            TokenKind::Op(op) if op == "->" && block_depth == 0 && paren_depth == 0 => {
                positions.push(i);
            }
            _ => {}
        }
    }

    positions
}

fn split_arrow_clause_bodies(tokens: &[Token]) -> Vec<&[Token]> {
    let arrows = top_level_arrow_positions(tokens);
    if arrows.is_empty() {
        return Vec::new();
    }

    let mut bodies = Vec::with_capacity(arrows.len());
    for idx in 0..arrows.len() {
        let start = arrows[idx] + 1;
        let end = if idx + 1 < arrows.len() {
            arrows[idx + 1]
        } else {
            tokens.len()
        };
        let slice = &tokens[start..end];
        if idx + 1 < arrows.len() {
            bodies.push(strip_trailing_clause_pattern(slice));
        } else {
            bodies.push(slice);
        }
    }
    bodies
}

fn strip_trailing_clause_pattern(slice: &[Token]) -> &[Token] {
    let mut end = slice.len();
    while end > 0
        && matches!(
            slice[end - 1].kind,
            TokenKind::Newline | TokenKind::Semi | TokenKind::Eof
        )
    {
        end -= 1;
    }
    let trimmed = &slice[..end];

    let mut block_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut last_sep = None;

    for (i, tok) in trimmed.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k) if !prev_is_dot(trimmed, i) => match k.as_str() {
                "do" | "fn" => block_depth += 1,
                "end" => block_depth = block_depth.saturating_sub(1),
                _ => {}
            },
            TokenKind::Newline | TokenKind::Semi if block_depth == 0 && paren_depth == 0 => {
                last_sep = Some(i);
            }
            _ => {}
        }
    }

    match last_sep {
        Some(sep_idx) => &trimmed[..sep_idx],
        None => &[],
    }
}

fn extract_direct_and_blocks(tokens: &[Token]) -> (Vec<&TokenKind>, Vec<(bool, &[Token])>) {
    let mut direct = Vec::new();
    let mut blocks = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let is_do = is_block_kw(tokens, i, "do");
        let is_fn = is_block_kw(tokens, i, "fn");
        if is_do || is_fn {
            let mut depth: usize = 1;
            let inner_start = i + 1;
            let mut j = inner_start;
            while j < tokens.len() {
                if is_block_kw(tokens, j, "do") || is_block_kw(tokens, j, "fn") {
                    depth += 1;
                } else if is_block_kw(tokens, j, "end") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            let inner_end = j.min(tokens.len());
            blocks.push((is_fn, &tokens[inner_start..inner_end]));
            i = if j < tokens.len() { j + 1 } else { j };
        } else {
            if !matches!(tokens[i].kind, TokenKind::Newline | TokenKind::Eof) {
                direct.push(&tokens[i].kind);
            }
            i += 1;
        }
    }

    (direct, blocks)
}

fn is_loud_skip_token(kind: &TokenKind) -> bool {
    match kind {
        TokenKind::StringLit(s)
        | TokenKind::CharlistLit(s)
        | TokenKind::Sigil { content: s, .. } => s.contains("LOUD_SKIP"),
        TokenKind::Atom(s) | TokenKind::Alias(s) => s == "LOUD_SKIP",
        _ => false,
    }
}

fn is_ok_atom_token(kind: &TokenKind) -> bool {
    matches!(kind, TokenKind::Atom(a) if a == "ok")
}

fn has_loud_exit_kinds(kinds: &[&TokenKind]) -> bool {
    for (i, kind) in kinds.iter().enumerate() {
        let prev_dot = i > 0 && matches!(kinds[i - 1], TokenKind::Op(op) if op == ".");
        if !prev_dot
            && matches!(
                kind,
                TokenKind::Ident(s) | TokenKind::Keyword(s) if s == "raise"
            )
        {
            return true;
        }
    }
    kinds.windows(3).any(|w| {
        matches!(
            w,
            [
                TokenKind::Alias(mod_name),
                TokenKind::Op(op),
                TokenKind::Ident(func_name),
            ] if mod_name == "System" && op == "." && func_name == "halt"
        )
    })
}

fn format_call(call: &Call) -> String {
    let args = call.args_raw.join(", ");
    match &call.receiver {
        Some(recv) => format!("{recv}.{}({args})", call.name),
        None => format!("{}({args})", call.name),
    }
}

fn make_obs(
    ast: &ElixirAst,
    span: Span,
    construct: &str,
    context: &str,
    message: &str,
) -> Observation {
    Observation {
        file_path: ast.file_path.clone(),
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        line: span.line,
        column: span.column,
        kind: KIND.to_string(),
        construct: construct.to_string(),
        context: context.chars().take(120).collect(),
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::elixir_ast::ModuleDef;

    fn span(line: usize) -> Span {
        Span {
            start_byte: 0,
            end_byte: 10,
            line,
            column: 1,
        }
    }

    fn call(receiver: Option<&str>, name: &str, args: &[&str], line: usize) -> Call {
        Call {
            receiver: receiver.map(str::to_string),
            name: name.to_string(),
            args_raw: args.iter().map(|s| (*s).to_string()).collect(),
            has_do_block: false,
            span: span(line),
        }
    }

    fn func(name: &str, body_text: &str, calls: Vec<Call>, line: usize) -> FuncDef {
        let (body_tokens, _) = lexer::tokenize(body_text);
        FuncDef {
            kind: "def".to_string(),
            name: name.to_string(),
            arity: 0,
            args_raw: Vec::new(),
            guard_raw: None,
            body_tokens,
            body_text: body_text.to_string(),
            calls,
            rescues: Vec::new(),
            catches: Vec::new(),
            else_clauses: Vec::new(),
            span: span(line),
        }
    }

    fn clause(kind: &str, pattern: &str, body_text: &str, line: usize) -> Clause {
        Clause {
            kind: kind.to_string(),
            pattern: pattern.to_string(),
            body_text: body_text.to_string(),
            span: span(line),
        }
    }

    fn empty_ast() -> ElixirAst {
        ElixirAst {
            file_path: "lib/sample.ex".to_string(),
            modules: Vec::new(),
            top_level_funcs: Vec::new(),
            top_level_calls: Vec::new(),
            top_level_clauses: Vec::new(),
            attrs: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn detects_unbounded_string_to_atom() {
        let mut ast = empty_ast();
        ast.top_level_calls
            .push(call(Some("String"), "to_atom", &["raw"], 1));
        ast.top_level_calls
            .push(call(Some("String"), "to_existing_atom", &["raw"], 2));

        let obs = check_oracle(&ast);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].kind, "elixir_ast");
        assert_eq!(obs[0].construct, "elixir_ast_unbounded_to_atom");
        assert!(obs[0].message.contains("String.to_existing_atom/1"));
    }

    #[test]
    fn detects_negative_index_wraparound() {
        let mut ast = empty_ast();
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "n - 1"], 1));
        ast.top_level_calls.push(call(
            Some("List"),
            "replace_at",
            &["items", "-1", "val"],
            2,
        ));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["n - 1"], 3));
        ast.top_level_calls
            .push(call(Some("List"), "replace_at", &["n - 1", "val"], 4));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "0"], 5));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "idx", "-1"], 6));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "n - 10"], 7));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "\"-1\""], 8));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "a -- 1"], 9));
        ast.top_level_calls
            .push(call(Some("Enum"), "at", &["items", "n - 1.0"], 10));

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_negative_index_wraparound")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 2, 3, 4]);
    }

    #[test]
    fn detects_verify_roundtrip_missing_transitions() {
        let mut ast = empty_ast();
        ast.top_level_funcs.push(func(
            "verify_roundtrip",
            "assert a.states == b.states and a.goals == b.goals",
            Vec::new(),
            1,
        ));
        ast.top_level_funcs.push(func(
            "verify_roundtrip",
            "assert a.states == b.states and a.transitions == b.transitions",
            Vec::new(),
            2,
        ));
        ast.top_level_funcs.push(func(
            "verify_roundtrip",
            "IO.puts(\"transitions\"); assert a.states == b.states and a.goals == b.goals",
            Vec::new(),
            3,
        ));
        ast.top_level_funcs.push(func(
            "verify_roundtrip",
            "assert a.all_states == b.all_states",
            Vec::new(),
            4,
        ));
        ast.top_level_funcs.push(func(
            "verify_roundtrip",
            "assert Map.get(a, :states) == Map.get(b, :states) and Map.get(a, :transitions) == Map.get(b, :transitions)",
            Vec::new(),
            5,
        ));

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_roundtrip_missing_transitions")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 3]);
    }

    #[test]
    fn detects_discarded_unresolved_checkpoint() {
        let mut ast = empty_ast();
        let mut bad_func = func("step", "", Vec::new(), 1);
        bad_func
            .else_clauses
            .push(clause("else", "{:pending, _unresolved}", ":ok", 2));
        let mut good_func = func("step_ok", "", Vec::new(), 3);
        good_func
            .else_clauses
            .push(clause("else", "{:pending, unresolved}", "unresolved", 4));
        ast.modules.push(ModuleDef {
            name: "M".to_string(),
            span: span(1),
            attrs: Vec::new(),
            funcs: vec![bad_func, good_func],
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        });

        let obs = check_oracle(&ast);
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0].construct,
            "elixir_ast_discarded_unresolved_checkpoint"
        );
        assert_eq!(obs[0].line, 2);
    }

    #[test]
    fn detects_unsorted_mapset_to_list_in_canonical_funcs() {
        let mut ast = empty_ast();
        ast.top_level_funcs.push(func(
            "canonical_digest",
            "MapSet.to_list(set)",
            vec![call(Some("MapSet"), "to_list", &["set"], 2)],
            1,
        ));
        ast.top_level_funcs.push(func(
            "seal_state",
            "set |> MapSet.to_list() |> Enum.sort()",
            vec![call(Some("MapSet"), "to_list", &["set"], 4)],
            3,
        ));
        ast.top_level_funcs.push(func(
            "encode_payload",
            "sort(MapSet.to_list(set))",
            vec![call(Some("MapSet"), "to_list", &["set"], 6)],
            5,
        ));
        ast.top_level_funcs.push(func(
            "debug_dump",
            "MapSet.to_list(set)",
            vec![call(Some("MapSet"), "to_list", &["set"], 8)],
            7,
        ));
        ast.top_level_funcs.push(func(
            "canonical_with_string_sort",
            "IO.puts(\"Enum.sort\"); MapSet.to_list(set)",
            vec![call(Some("MapSet"), "to_list", &["set"], 10)],
            9,
        ));
        ast.top_level_funcs.push(func(
            "hash_unsorted_helper",
            "unsort(MapSet.to_list(set))",
            vec![call(Some("MapSet"), "to_list", &["set"], 12)],
            11,
        ));
        ast.top_level_funcs.push(func(
            "digest_sorted_by",
            "set |> MapSet.to_list() |> Enum.sort_by(& &1)",
            vec![call(Some("MapSet"), "to_list", &["set"], 14)],
            13,
        ));

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_unsorted_mapset_to_list")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![2, 10, 12]);
    }

    #[test]
    fn detects_term_to_binary_without_deterministic_option() {
        let mut ast = empty_ast();
        ast.top_level_calls
            .push(call(Some(":erlang"), "term_to_binary", &["term"], 1));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[:compressed]"],
            2,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[:deterministic]"],
            3,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[deterministic: true]"],
            4,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[deterministic: false]"],
            5,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[\":deterministic\"]"],
            6,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[\"deterministic: true\"]"],
            7,
        ));
        ast.top_level_calls.push(call(
            Some(":erlang"),
            "term_to_binary",
            &["term", "[:deterministic_mode]"],
            8,
        ));

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_term_to_binary_nondet")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 2, 5, 6, 7, 8]);
    }

    #[test]
    fn detects_loud_skip_returning_ok() {
        let mut ast = empty_ast();
        let mut bad_rescue = func(
            "run",
            "Logger.warning(\"LOUD_SKIP\")\n:ok",
            Vec::new(),
            1,
        );
        bad_rescue
            .rescues
            .push(clause("rescue", "e", "Logger.warning(\"LOUD_SKIP\")\n:ok", 2));
        ast.top_level_funcs.push(bad_rescue);

        ast.top_level_funcs.push(func(
            "run_tuple",
            "IO.puts(\"LOUD_SKIP\"); {:ok, :skipped}",
            Vec::new(),
            3,
        ));
        ast.top_level_funcs.push(func(
            "run_raise",
            "IO.puts(\"LOUD_SKIP\"); raise \"fail\"; :ok",
            Vec::new(),
            4,
        ));
        ast.top_level_funcs.push(func(
            "run_halt",
            "IO.puts(\"LOUD_SKIP\"); System.halt(1); :ok",
            Vec::new(),
            5,
        ));
        ast.top_level_funcs.push(func(
            "run_err",
            "IO.puts(\"LOUD_SKIP\"); {:error, :skipped}",
            Vec::new(),
            6,
        ));
        ast.top_level_funcs.push(func(
            "run_case_clean",
            "case mode do\n  :skip ->\n    IO.puts(\"LOUD_SKIP\")\n    {:error, :skipped}\n  :run ->\n    {:ok, :ran}\nend",
            Vec::new(),
            7,
        ));
        ast.top_level_funcs.push(func(
            "run_case_mutant",
            "case mode do\n  :skip ->\n    IO.puts(\"LOUD_SKIP\")\n    :ok\n  :run ->\n    {:ok, :ran}\nend",
            Vec::new(),
            8,
        ));
        ast.top_level_funcs.push(func(
            "run_case_semi_clean",
            "case mode do :skip -> IO.puts(\"LOUD_SKIP\"); {:error, :skipped}; :run -> {:ok, :ran} end",
            Vec::new(),
            9,
        ));
        ast.top_level_funcs.push(func(
            "run_case_semi_mutant",
            "case mode do :skip -> IO.puts(\"LOUD_SKIP\"); :ok; :run -> {:ok, :ran} end",
            Vec::new(),
            10,
        ));
        ast.top_level_funcs.push(func(
            "run_if_else_mutant",
            "if ready? do run_gate() else Logger.warning(\"LOUD_SKIP\"); :ok end",
            Vec::new(),
            11,
        ));
        ast.top_level_funcs.push(func(
            "run_if_else_clean",
            "if ready? do {:ok, :ran} else Logger.warning(\"LOUD_SKIP\"); {:error, :skipped} end",
            Vec::new(),
            12,
        ));
        ast.top_level_funcs.push(func(
            "run_string_raise_mutant",
            "Logger.warning(\"LOUD_SKIP raise now\"); :ok",
            Vec::new(),
            13,
        ));
        ast.top_level_funcs.push(func(
            "run_string_halt_mutant",
            "Logger.warning(\"LOUD_SKIP System.halt(1)\"); :ok",
            Vec::new(),
            14,
        ));
        ast.top_level_funcs.push(func(
            "run_string_ok_clean",
            "Logger.warning(\"LOUD_SKIP :ok\")",
            Vec::new(),
            15,
        ));
        ast.top_level_funcs.push(func(
            "run_inherited_if_mutant",
            "Logger.warning(\"LOUD_SKIP\")\nif force? do\n  :ok\nelse\n  {:error, :skipped}\nend",
            Vec::new(),
            16,
        ));
        ast.top_level_funcs.push(func(
            "run_fn_closure_clean",
            "Logger.warning(\"LOUD_SKIP\")\nEnum.map(xs, fn x -> {:ok, x} end)\n{:error, :skipped}",
            Vec::new(),
            17,
        ));
        ast.top_level_funcs.push(func(
            "run_rescue_separate_clean",
            "Logger.warning(\"LOUD_SKIP\")\n{:error, :skipped}\nrescue\n  _ -> :ok",
            Vec::new(),
            18,
        ));
        ast.top_level_funcs.push(func(
            "run_try_raise_clean",
            "try do\n  IO.puts(\"LOUD_SKIP\")\n  raise \"fail\"\nrescue\n  _ -> :ok\nend",
            Vec::new(),
            19,
        ));

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_loud_skip_ok")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![2, 3, 8, 10, 11, 13, 14, 16]);
    }

    #[test]
    fn loud_skip_and_roundtrip_via_full_parser() {
        let src = r#"defmodule Demo.OracleTokens do
  def run_case_clean(mode) do
    case mode do
      :skip ->
        IO.puts("LOUD_SKIP omitted")
        {:error, :skipped}
      :run ->
        {:ok, :ran}
    end
  end

  def run_if_mutant(ready?) do
    if ready? do
      run_gate()
    else
      Logger.warning("LOUD_SKIP")
      :ok
    end
  end
end
"#;
        let ast = crate::parsers::elixir_ast::parse_elixir_source("lib/demo.ex", src);
        let obs = check_oracle(&ast);
        let loud_skips: Vec<&str> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_loud_skip_ok")
            .map(|o| o.context.as_str())
            .collect();
        assert_eq!(loud_skips.len(), 1, "got: {loud_skips:?}");
        assert!(loud_skips[0].starts_with("def run_if_mutant:"));
    }
}
}

pub mod checks_test_otp {
//! AST-only ExUnit test-quality and OTP safety checks for Elixir sources.
//!
//! Because every check inspects parsed [`ElixirAst`] nodes rather than raw text,
//! comments, string literals, `@doc`, and `@moduledoc` attributes are ignored.

use crate::observations::Observation;

use super::super::types::{Call, Clause, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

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
}

pub mod checks_backpressure {
    //! AST-level backpressure, boundedness, and retention checks for parsed Elixir code.
    //!
    //! Because these checks inspect structured [`ElixirAst`] nodes produced by the
    //! lexer and parser, they are immune to comments, string-only prose, `@doc`, and
    //! `@moduledoc` attributes.

    use super::super::{Call, ElixirAst, FuncDef, Span, Token, TokenKind};
    use crate::observations::Observation;

    const KIND: &str = "elixir_ast";

    const RETENTION_KEY_PATTERNS: &[&str] = &[
        "retention",
        "ttl",
        "expiry",
        "max_age",
        "timeout_ms",
        "buffer",
        "queue_size",
        "max_conn",
        "max_tasks",
    ];

    /// Runs backpressure, boundedness, and retention AST checks against `ast`.
    #[must_use]
    pub fn check_backpressure(ast: &ElixirAst) -> Vec<Observation> {
        let mut obs = Vec::new();
        let funcs = ast.all_funcs();

        check_cast_sync_file_io(ast, &funcs, &mut obs);
        check_uncapped_task_start(ast, &funcs, &mut obs);
        check_ets_list_prepend_rmw(ast, &funcs, &mut obs);
        check_infinity_retention_default(ast, &mut obs);

        obs
    }

    fn check_cast_sync_file_io(ast: &ElixirAst, funcs: &[&FuncDef], obs: &mut Vec<Observation>) {
        for func in funcs {
            if func.name != "handle_cast" || is_buffered_flush(func) {
                continue;
            }
            for call in &func.calls {
                if is_sync_file_write(call) {
                    let context = format!("def handle_cast: {}", format_call(call));
                    obs.push(make_obs(
                        ast,
                        call.span,
                        "elixir_ast_cast_sync_file_io",
                        &context,
                        "Synchronous file write inside handle_cast/2 — blocks the GenServer mailbox and drops backpressure; buffer and flush asynchronously or use handle_call",
                    ));
                }
            }
        }
    }

    fn check_uncapped_task_start(ast: &ElixirAst, funcs: &[&FuncDef], obs: &mut Vec<Observation>) {
        for func in funcs {
            if has_task_cap_guard(func) {
                continue;
            }
            for call in &func.calls {
                if is_task_supervisor_spawn(call) && !call_args_have_cap(call) {
                    let context = format!("def {}: {}", func.name, format_call(call));
                    obs.push(make_obs(
                        ast,
                        call.span,
                        "elixir_ast_uncapped_task_start",
                        &context,
                        "Task.Supervisor.start_child/async_nolink without count_children/max_children/max_concurrency/capacity guard — unbounded concurrency under load",
                    ));
                }
            }
        }

        for call in &ast.top_level_calls {
            check_bare_uncapped_task_start(ast, call, obs);
        }
        for module in ast.all_modules() {
            for call in &module.calls {
                check_bare_uncapped_task_start(ast, call, obs);
            }
        }
    }

    fn check_bare_uncapped_task_start(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
        if is_task_supervisor_spawn(call) && !call_args_have_cap(call) {
            let context = format_call(call);
            obs.push(make_obs(
                ast,
                call.span,
                "elixir_ast_uncapped_task_start",
                &context,
                "Task.Supervisor.start_child/async_nolink without count_children/max_children/max_concurrency/capacity guard — unbounded concurrency under load",
            ));
        }
    }

    fn check_ets_list_prepend_rmw(ast: &ElixirAst, funcs: &[&FuncDef], obs: &mut Vec<Observation>) {
        for func in funcs {
            let has_lookup = func.calls.iter().any(|c| is_ets_call(c, "lookup"));
            let insert_call = func.calls.iter().find(|c| is_ets_call(c, "insert"));
            let (true, Some(insert)) = (has_lookup, insert_call) else {
                continue;
            };
            if has_ets_list_cap(func) {
                continue;
            }
            if has_list_prepend(func) {
                let context = format!("def {}: {}", func.name, format_call(insert));
                obs.push(make_obs(
                    ast,
                    insert.span,
                    "elixir_ast_ets_list_prepend_rmw",
                    &context,
                    "ETS :ets.lookup + :ets.insert read-modify-write with [x | xs] list prepend and no Enum.take/cap/limit — unbounded list growth and O(n) copy per update",
                ));
            }
        }
    }

    fn check_infinity_retention_default(ast: &ElixirAst, obs: &mut Vec<Observation>) {
        for call in ast.all_calls() {
            if !is_config_get_call(call) {
                continue;
            }
            let [_, key_arg, default_arg, ..] = call.args_raw.as_slice() else {
                continue;
            };
            let Some(atom_name) = extract_atom_name(key_arg) else {
                continue;
            };
            let atom_lower = atom_name.to_ascii_lowercase();
            let is_retention_key = RETENTION_KEY_PATTERNS
                .iter()
                .any(|pat| atom_lower.contains(pat));
            if is_retention_key && default_arg.trim() == ":infinity" {
                let context = format_call(call);
                obs.push(make_obs(
                    ast,
                    call.span,
                    "elixir_ast_infinity_retention_default",
                    &context,
                    "Retention/TTL/timeout/capacity config lookup defaults to :infinity — enforce a finite bounded default",
                ));
            }
        }
    }

    fn is_sync_file_write(call: &Call) -> bool {
        match (call.receiver.as_deref(), call.name.as_str()) {
            (Some("File"), "write" | "write!" | "append") => true,
            (Some(":file"), "write") => true,
            _ => false,
        }
    }

    fn is_buffered_flush(func: &FuncDef) -> bool {
        func.args_raw
            .iter()
            .any(|arg| contains_word(arg, "flush"))
    }

    fn is_task_supervisor_spawn(call: &Call) -> bool {
        call.receiver.as_deref() == Some("Task.Supervisor")
            && matches!(call.name.as_str(), "start_child" | "async_nolink")
    }

    fn has_task_cap_guard(func: &FuncDef) -> bool {
        let body = &func.body_text;
        let guard = func.guard_raw.as_deref().unwrap_or("");
        let body_or_guard_has = [body.as_str(), guard].iter().any(|text| {
            text.contains("count_children")
                || text.contains("max_children")
                || text.contains("max_concurrency")
                || text.contains("capacity")
        });
        if body_or_guard_has {
            return true;
        }
        func.calls.iter().any(|c| {
            matches!(
                c.name.as_str(),
                "count_children" | "max_children" | "max_concurrency" | "capacity"
            )
        })
    }

    fn call_args_have_cap(call: &Call) -> bool {
        call.args_raw.iter().any(|arg| {
            arg.contains("count_children")
                || arg.contains("max_children")
                || arg.contains("max_concurrency")
                || arg.contains("capacity")
        })
    }

    fn is_ets_call(call: &Call, name: &str) -> bool {
        call.receiver.as_deref() == Some(":ets") && call.name == name
    }

    fn has_ets_list_cap(func: &FuncDef) -> bool {
        let has_enum_take = func.body_text.contains("Enum.take")
            || func
                .calls
                .iter()
                .any(|c| c.receiver.as_deref() == Some("Enum") && c.name == "take");
        has_enum_take
            || contains_word(&func.body_text, "cap")
            || contains_word(&func.body_text, "limit")
    }

    fn has_list_prepend(func: &FuncDef) -> bool {
        if !func.body_tokens.is_empty() {
            return tokens_have_list_prepend(&func.body_tokens);
        }
        text_has_list_prepend(&func.body_text)
    }

    fn tokens_have_list_prepend(tokens: &[Token]) -> bool {
        let mut bracket_depth: usize = 0;
        for tok in tokens {
            match &tok.kind {
                TokenKind::LBracket => bracket_depth += 1,
                TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                TokenKind::Op(op) if op == "|" && bracket_depth > 0 => return true,
                _ => {}
            }
        }
        false
    }

    fn text_has_list_prepend(text: &str) -> bool {
        let bytes = text.as_bytes();
        let mut bracket_depth: usize = 0;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'|' if bracket_depth > 0 => {
                    let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
                    let next = bytes.get(i + 1).copied();
                    if prev != Some(b'|') && next != Some(b'|') && next != Some(b'>') {
                        return true;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        false
    }

    fn is_config_get_call(call: &Call) -> bool {
        matches!(
            (call.receiver.as_deref(), call.name.as_str()),
            (Some("Application"), "get_env")
                | (Some("Keyword"), "get")
                | (Some("Map"), "get")
        )
    }

    fn extract_atom_name(raw: &str) -> Option<&str> {
        let trimmed = raw.trim();
        let rest = trimmed.strip_prefix(':')?;
        if rest.is_empty() || rest.starts_with(':') {
            return None;
        }
        let valid = rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@' || c == '?' || c == '!');
        if valid {
            Some(rest)
        } else {
            None
        }
    }

    fn contains_word(haystack: &str, word: &str) -> bool {
        let lower = haystack.to_ascii_lowercase();
        let target = word.to_ascii_lowercase();
        for (idx, _) in lower.match_indices(&target) {
            let prev = lower[..idx].chars().next_back();
            if matches!(prev, Some('_' | 'a'..='z' | 'A'..='Z' | '0'..='9')) {
                continue;
            }
            let next = lower[idx + target.len()..].chars().next();
            if !matches!(next, Some('_' | '?' | '!' | 'a'..='z' | 'A'..='Z' | '0'..='9')) {
                return true;
            }
        }
        false
    }

    fn format_call(call: &Call) -> String {
        let args = call.args_raw.join(", ");
        match &call.receiver {
            Some(recv) => format!("{recv}.{}({args})", call.name),
            None => format!("{}({args})", call.name),
        }
    }

    fn make_obs(
        ast: &ElixirAst,
        span: Span,
        construct: &str,
        context: &str,
        message: &str,
    ) -> Observation {
        Observation {
            file_path: ast.file_path.clone(),
            start_byte: span.start_byte,
            end_byte: span.end_byte,
            line: span.line,
            column: span.column,
            kind: KIND.to_string(),
            construct: construct.to_string(),
            context: context.chars().take(120).collect(),
            message: message.to_string(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::parsers::elixir_ast::parse_elixir_source;

        fn span(line: usize) -> Span {
            Span {
                start_byte: 0,
                end_byte: 10,
                line,
                column: 1,
            }
        }

        fn call(receiver: Option<&str>, name: &str, args: &[&str], line: usize) -> Call {
            Call {
                receiver: receiver.map(str::to_string),
                name: name.to_string(),
                args_raw: args.iter().map(|s| (*s).to_string()).collect(),
                has_do_block: false,
                span: span(line),
            }
        }

        fn func(name: &str, args: &[&str], body_text: &str, calls: Vec<Call>, line: usize) -> FuncDef {
            FuncDef {
                kind: "def".to_string(),
                name: name.to_string(),
                arity: args.len(),
                args_raw: args.iter().map(|s| (*s).to_string()).collect(),
                guard_raw: None,
                body_tokens: Vec::new(),
                body_text: body_text.to_string(),
                calls,
                rescues: Vec::new(),
                catches: Vec::new(),
                else_clauses: Vec::new(),
                span: span(line),
            }
        }

        fn empty_ast() -> ElixirAst {
            ElixirAst {
                file_path: "lib/sample.ex".to_string(),
                modules: Vec::new(),
                top_level_funcs: Vec::new(),
                top_level_calls: Vec::new(),
                top_level_clauses: Vec::new(),
                attrs: Vec::new(),
                errors: Vec::new(),
            }
        }

        #[test]
        fn detects_cast_sync_file_io_and_skips_in_memory_and_flush() {
            let mut ast = empty_ast();
            ast.top_level_funcs.push(func(
                "handle_cast",
                &["{:write, data}", "state"],
                "File.write(\"/tmp/a\", data)\n{:noreply, state}",
                vec![call(Some("File"), "write", &["\"/tmp/a\"", "data"], 2)],
                1,
            ));
            ast.top_level_funcs.push(func(
                "handle_cast",
                &["{:write!, data}", "state"],
                "File.write!(\"/tmp/b\", data)\n{:noreply, state}",
                vec![call(Some("File"), "write!", &["\"/tmp/b\"", "data"], 4)],
                3,
            ));
            ast.top_level_funcs.push(func(
                "handle_cast",
                &["{:append, data}", "state"],
                "File.append(\"/tmp/c\", data)\n{:noreply, state}",
                vec![call(Some("File"), "append", &["\"/tmp/c\"", "data"], 6)],
                5,
            ));
            ast.top_level_funcs.push(func(
                "handle_cast",
                &["{:raw, data}", "state"],
                ":file.write(fd, data)\n{:noreply, state}",
                vec![call(Some(":file"), "write", &["fd", "data"], 8)],
                7,
            ));
            // Negative control: pure in-memory cast.
            ast.top_level_funcs.push(func(
                "handle_cast",
                &["{:push, item}", "state"],
                "{:noreply, [item | state]}",
                Vec::new(),
                9,
            ));
            // Negative control: buffered flush.
            ast.top_level_funcs.push(func(
                "handle_cast",
                &[":flush", "state"],
                "File.write(\"/tmp/buf\", state.buf)\n{:noreply, %{state | buf: []}}",
                vec![call(Some("File"), "write", &["\"/tmp/buf\"", "state.buf"], 11)],
                10,
            ));
            // Negative control: handle_call is outside scope.
            ast.top_level_funcs.push(func(
                "handle_call",
                &["{:write, data}", "_from", "state"],
                "File.write(\"/tmp/d\", data)\n{:reply, :ok, state}",
                vec![call(Some("File"), "write", &["\"/tmp/d\"", "data"], 13)],
                12,
            ));

            let obs = check_backpressure(&ast);
            let lines: Vec<usize> = obs
                .iter()
                .filter(|o| o.construct == "elixir_ast_cast_sync_file_io")
                .map(|o| o.line)
                .collect();
            assert_eq!(lines, vec![2, 4, 6, 8]);
        }

        #[test]
        fn detects_uncapped_task_start_and_skips_capped() {
            let mut ast = empty_ast();
            ast.top_level_funcs.push(func(
                "spawn_job",
                &["job"],
                "Task.Supervisor.start_child(MySup, fn -> run(job) end)",
                vec![call(
                    Some("Task.Supervisor"),
                    "start_child",
                    &["MySup", "fun"],
                    2,
                )],
                1,
            ));
            ast.top_level_funcs.push(func(
                "async_job",
                &["job"],
                "Task.Supervisor.async_nolink(MySup, fn -> run(job) end)",
                vec![call(
                    Some("Task.Supervisor"),
                    "async_nolink",
                    &["MySup", "fun"],
                    4,
                )],
                3,
            ));
            // Negative controls with backpressure guards.
            ast.top_level_funcs.push(func(
                "spawn_checked",
                &["job"],
                "if DynamicSupervisor.count_children(MySup).active < 10 do Task.Supervisor.start_child(MySup, fun) end",
                vec![call(
                    Some("Task.Supervisor"),
                    "start_child",
                    &["MySup", "fun"],
                    6,
                )],
                5,
            ));
            ast.top_level_funcs.push(func(
                "spawn_max_children",
                &["job"],
                "if active < @max_children do Task.Supervisor.start_child(MySup, fun) end",
                vec![call(
                    Some("Task.Supervisor"),
                    "start_child",
                    &["MySup", "fun"],
                    8,
                )],
                7,
            ));
            ast.top_level_funcs.push(func(
                "spawn_max_concurrency",
                &["job"],
                "Task.Supervisor.async_nolink(MySup, fun, max_concurrency: 4)",
                vec![call(
                    Some("Task.Supervisor"),
                    "async_nolink",
                    &["MySup", "fun", "max_concurrency: 4"],
                    10,
                )],
                9,
            ));
            ast.top_level_funcs.push(func(
                "spawn_capacity",
                &["job"],
                "if has_capacity?(state) do Task.Supervisor.start_child(MySup, fun) end",
                vec![call(
                    Some("Task.Supervisor"),
                    "start_child",
                    &["MySup", "fun"],
                    12,
                )],
                11,
            ));

            let obs = check_backpressure(&ast);
            let lines: Vec<usize> = obs
                .iter()
                .filter(|o| o.construct == "elixir_ast_uncapped_task_start")
                .map(|o| o.line)
                .collect();
            assert_eq!(lines, vec![2, 4]);
        }

        #[test]
        fn detects_ets_list_prepend_rmw_and_skips_capped() {
            let mut ast = empty_ast();
            ast.top_level_funcs.push(func(
                "record",
                &["table", "key", "val"],
                "case :ets.lookup(table, key) do [{^key, xs}] -> :ets.insert(table, {key, [val | xs]}) end",
                vec![
                    call(Some(":ets"), "lookup", &["table", "key"], 2),
                    call(Some(":ets"), "insert", &["table", "{key, [val | xs]}"], 3),
                ],
                1,
            ));
            // Negative control: bounded with Enum.take.
            ast.top_level_funcs.push(func(
                "record_take",
                &["table", "key", "val"],
                "next = Enum.take([val | xs], 100)\n:ets.insert(table, {key, next})",
                vec![
                    call(Some(":ets"), "lookup", &["table", "key"], 5),
                    call(Some("Enum"), "take", &["[val | xs]", "100"], 6),
                    call(Some(":ets"), "insert", &["table", "{key, next}"], 7),
                ],
                4,
            ));
            // Negative control: bounded with cap.
            ast.top_level_funcs.push(func(
                "record_cap",
                &["table", "key", "val"],
                "next = apply_cap([val | xs], @cap)\n:ets.insert(table, {key, next})",
                vec![
                    call(Some(":ets"), "lookup", &["table", "key"], 9),
                    call(Some(":ets"), "insert", &["table", "{key, next}"], 10),
                ],
                8,
            ));
            // Negative control: bounded with limit.
            ast.top_level_funcs.push(func(
                "record_limit",
                &["table", "key", "val"],
                "if length(xs) < limit, do: :ets.insert(table, {key, [val | xs]})",
                vec![
                    call(Some(":ets"), "lookup", &["table", "key"], 12),
                    call(Some(":ets"), "insert", &["table", "{key, [val | xs]}"], 13),
                ],
                11,
            ));
            // Negative control: no list prepend (uses pipe operator `|>`).
            ast.top_level_funcs.push(func(
                "record_pipe",
                &["table", "key", "val"],
                "val |> transform() |> then(&:ets.insert(table, {key, &1}))",
                vec![
                    call(Some(":ets"), "lookup", &["table", "key"], 15),
                    call(Some(":ets"), "insert", &["table", "{key, val}"], 16),
                ],
                14,
            ));

            let obs = check_backpressure(&ast);
            let lines: Vec<usize> = obs
                .iter()
                .filter(|o| o.construct == "elixir_ast_ets_list_prepend_rmw")
                .map(|o| o.line)
                .collect();
            assert_eq!(lines, vec![3]);
        }

        #[test]
        fn detects_infinity_retention_default_and_skips_bounded_and_unrelated() {
            let mut ast = empty_ast();
            ast.top_level_calls.push(call(
                Some("Application"),
                "get_env",
                &[":my_app", ":retention_ms", ":infinity"],
                1,
            ));
            ast.top_level_calls.push(call(
                Some("Keyword"),
                "get",
                &["opts", ":ttl", ":infinity"],
                2,
            ));
            ast.top_level_calls.push(call(
                Some("Map"),
                "get",
                &["cfg", ":max_tasks", ":infinity"],
                3,
            ));
            ast.top_level_calls.push(call(
                Some("Keyword"),
                "get",
                &["opts", ":queue_size", ":infinity"],
                4,
            ));
            ast.top_level_calls.push(call(
                Some("Map"),
                "get",
                &["cfg", ":timeout_ms", ":infinity"],
                5,
            ));
            // Negative control: finite default.
            ast.top_level_calls.push(call(
                Some("Application"),
                "get_env",
                &[":my_app", ":retention_ms", "60_000"],
                6,
            ));
            // Negative control: unrelated key.
            ast.top_level_calls.push(call(
                Some("Keyword"),
                "get",
                &["opts", ":mode", ":infinity"],
                7,
            ));
            // Negative control: 2-arg call without default.
            ast.top_level_calls.push(call(
                Some("Application"),
                "get_env",
                &[":my_app", ":expiry"],
                8,
            ));

            let obs = check_backpressure(&ast);
            let lines: Vec<usize> = obs
                .iter()
                .filter(|o| o.construct == "elixir_ast_infinity_retention_default")
                .map(|o| o.line)
                .collect();
            assert_eq!(lines, vec![1, 2, 3, 4, 5]);
        }

        #[test]
        fn parses_real_elixir_source_and_ignores_comments_and_docs() {
            let src = r#"
defmodule MyApp.Worker do
  @moduledoc """
  File.write("/tmp/x", data)
  Task.Supervisor.start_child(MySup, fun)
  :ets.lookup(t, k)
  :ets.insert(t, {k, [v | xs]})
  Keyword.get(opts, :ttl, :infinity)
  """
  use GenServer

  def handle_cast({:log, line}, state) do
    # File.write("/tmp/comment", line)
    File.write("/tmp/app.log", line)
    {:noreply, state}
  end

  def handle_cast(:flush, state) do
    File.write("/tmp/app.log", state.buffer)
    {:noreply, %{state | buffer: []}}
  end

  def dispatch(job) do
    Task.Supervisor.start_child(MyApp.TaskSup, fn -> job.() end)
  end

  def push_event(table, key, event) do
    case :ets.lookup(table, key) do
      [{^key, events}] -> :ets.insert(table, {key, [event | events]})
      [] -> :ets.insert(table, {key, [event]})
    end
  end

  def ttl(opts) do
    Keyword.get(opts, :cache_ttl, :infinity)
  end
end
"#;
            let ast = parse_elixir_source("lib/worker.ex", src);
            let obs = check_backpressure(&ast);
            let constructs: Vec<&str> = obs.iter().map(|o| o.construct.as_str()).collect();
            assert!(constructs.contains(&"elixir_ast_cast_sync_file_io"));
            assert!(constructs.contains(&"elixir_ast_uncapped_task_start"));
            assert!(constructs.contains(&"elixir_ast_ets_list_prepend_rmw"));
            assert!(constructs.contains(&"elixir_ast_infinity_retention_default"));
            assert_eq!(obs.len(), 4, "got unexpected observations: {obs:?}");
        }
    }
}

pub mod checks_durability {
    //! AST-only durability checks for Elixir storage and persistence code.
    //!
    //! These checks inspect parsed [`ElixirAst`] nodes and token streams directly,
    //! making them immune to comments, `@doc`/`@moduledoc` prose, string literals,
    //! and heredocs:
    //! 1. `elixir_ast_unsynced_rename` — `File.rename` / `:file.rename` without a
    //!    sync call in the same function (skips test files and `*Test` modules).
    //! 2. `elixir_ast_dir_open_missing_directory_flag` — `:file.open(dir, opts)`
    //!    inside `*sync_dir*` / `*fsync_dir*` where the `opts` list lacks
    //!    `:directory` (catches the OTP 29 `:eisdir` bug).
    //! 3. `elixir_ast_swallowed_file_sync` — `_ = :file.sync(...)` or
    //!    `_ = sync_dir(...)` discarded match.
    //! 4. `elixir_ast_crc_skip` — CRC check (`crc32` / `crc_mismatch`) branch whose
    //!    fallback skips or continues recursively instead of failing closed with
    //!    `{:error, ...}` / `exit(...)` / `raise`.

    use crate::observations::Observation;

    use super::super::types::{token_display, Call, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

    const KIND_ELIXIR_AST: &str = "elixir_ast";
    const CONSTRUCT_UNSYNCED_RENAME: &str = "elixir_ast_unsynced_rename";
    const CONSTRUCT_DIR_OPEN_MISSING_FLAG: &str = "elixir_ast_dir_open_missing_directory_flag";
    const CONSTRUCT_SWALLOWED_FILE_SYNC: &str = "elixir_ast_swallowed_file_sync";
    const CONSTRUCT_CRC_SKIP: &str = "elixir_ast_crc_skip";
    const MAX_CONTEXT_CHARS: usize = 120;

    /// Runs durability checks over `ast`.
    #[must_use]
    pub fn check_durability(ast: &ElixirAst) -> Vec<Observation> {
        let mut obs = Vec::new();
        let skip_unsynced_rename = is_test_file(&ast.file_path);

        for func in &ast.top_level_funcs {
            check_func_durability(&ast.file_path, func, skip_unsynced_rename, &mut obs);
        }
        for module in &ast.modules {
            check_module_durability(&ast.file_path, module, skip_unsynced_rename, &mut obs);
        }

        obs
    }

    fn check_module_durability(
        file_path: &str,
        module: &ModuleDef,
        skip_unsynced_rename: bool,
        obs: &mut Vec<Observation>,
    ) {
        let skip_rename = skip_unsynced_rename || module.name.ends_with("Test");
        for func in &module.funcs {
            check_func_durability(file_path, func, skip_rename, obs);
        }
        for nested in &module.nested_modules {
            check_module_durability(file_path, nested, skip_rename, obs);
        }
    }

    fn check_func_durability(
        file_path: &str,
        func: &FuncDef,
        skip_unsynced_rename: bool,
        obs: &mut Vec<Observation>,
    ) {
        if func.kind != "def" && func.kind != "defp" {
            return;
        }

        if !skip_unsynced_rename {
            check_unsynced_rename(file_path, func, obs);
        }
        check_dir_open_missing_flag(file_path, func, obs);
        check_swallowed_file_sync(file_path, func, obs);
        check_crc_skip(file_path, func, obs);
    }

    fn check_unsynced_rename(file_path: &str, func: &FuncDef, obs: &mut Vec<Observation>) {
        let has_sync = func.calls.iter().any(is_durability_sync_call);
        if has_sync {
            return;
        }

        let sig = format!("{} {}/{}", func.kind, func.name, func.arity);
        for call in &func.calls {
            if is_file_rename_call(call) {
                let recv = call.receiver.as_deref().unwrap_or("");
                let ctx = format!("{sig} calls {recv}.{}", call.name);
                obs.push(make_obs(
                    file_path,
                    call.span,
                    CONSTRUCT_UNSYNCED_RENAME,
                    &ctx,
                    format!(
                        "Unsynced rename in '{sig}': calls {recv}.{} without any :file.sync, :file.datasync, sync_file, sync_dir, or atomic_write call in the same function",
                        call.name
                    ),
                ));
            }
        }
    }

    fn check_dir_open_missing_flag(file_path: &str, func: &FuncDef, obs: &mut Vec<Observation>) {
        if !func.name.contains("sync_dir") && !func.name.contains("fsync_dir") {
            return;
        }

        let sig = format!("{} {}/{}", func.kind, func.name, func.arity);
        for call in &func.calls {
            if call.receiver.as_deref() != Some(":file") || call.name != "open" {
                continue;
            }
            let Some(opts_raw) = call.args_raw.get(1) else {
                continue;
            };
            if !is_list_literal(opts_raw) {
                continue;
            }
            if !opts_list_contains_directory_atom(opts_raw) {
                let ctx = format!(":file.open({}, {})", call.args_raw.first().map_or("", String::as_str), opts_raw);
                obs.push(make_obs(
                    file_path,
                    call.span,
                    CONSTRUCT_DIR_OPEN_MISSING_FLAG,
                    &ctx,
                    format!(
                        "Directory open missing :directory flag in '{sig}': ':file.open' options '{opts_raw}' lack :directory (causes :eisdir on OTP 29+)"
                    ),
                ));
            }
        }
    }

    fn check_swallowed_file_sync(file_path: &str, func: &FuncDef, obs: &mut Vec<Observation>) {
        let tokens = &func.body_tokens;
        let mut i = 0;
        while i < tokens.len() {
            let is_underscore = matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "_");
            let is_match_op = matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Op(op)) if op == "=");
            if is_underscore && is_match_op {
                if let Some(matched_call) = match_sync_call_at(tokens, i + 2) {
                    let start_span = tokens.get(i).map(|t| t.span).unwrap_or(func.span);
                    let ctx = format!("_ = {matched_call}(...)");
                    obs.push(make_obs(
                        file_path,
                        start_span,
                        CONSTRUCT_SWALLOWED_FILE_SYNC,
                        &ctx,
                        format!(
                            "Swallowed file sync in '{} {}/{}': '{ctx}' discards sync result instead of checking for errors",
                            func.kind, func.name, func.arity
                        ),
                    ));
                }
            }
            i += 1;
        }
    }

    fn match_sync_call_at(tokens: &[Token], idx: usize) -> Option<String> {
        let first = tokens.get(idx)?;
        match &first.kind {
            // :file.sync(...) or :file.datasync(...)
            TokenKind::Atom(atom) if atom == "file" => {
                if matches!(tokens.get(idx + 1).map(|t| &t.kind), Some(TokenKind::Op(op)) if op == ".") {
                    if let Some(TokenKind::Ident(name)) = tokens.get(idx + 2).map(|t| &t.kind) {
                        if name == "sync" || name == "datasync" {
                            return Some(format!(":file.{name}"));
                        }
                    }
                }
                None
            }
            // sync_dir(...) / fsync_dir(...) / sync_file(...)
            TokenKind::Ident(name) if is_swallow_target_name(name) => Some(name.clone()),
            // Module.sync_dir(...) / :mod.sync_dir(...)
            TokenKind::Alias(mod_name) => match_qualified_sync_helper(tokens, idx, mod_name),
            TokenKind::Atom(mod_name) => {
                let prefix = format!(":{mod_name}");
                match_qualified_sync_helper(tokens, idx, &prefix)
            }
            _ => None,
        }
    }

    fn match_qualified_sync_helper(tokens: &[Token], start: usize, first_seg: &str) -> Option<String> {
        let mut path = first_seg.to_string();
        let mut pos = start + 1;
        while matches!(tokens.get(pos).map(|t| &t.kind), Some(TokenKind::Op(op)) if op == ".") {
            let next = tokens.get(pos + 1)?;
            match &next.kind {
                TokenKind::Alias(seg) => {
                    path.push('.');
                    path.push_str(seg);
                    pos += 2;
                }
                TokenKind::Ident(name) if is_swallow_target_name(name) => {
                    path.push('.');
                    path.push_str(name);
                    return Some(path);
                }
                _ => return None,
            }
        }
        None
    }

    fn is_swallow_target_name(name: &str) -> bool {
        matches!(name, "sync_dir" | "fsync_dir" | "sync_file")
    }

    fn check_crc_skip(file_path: &str, func: &FuncDef, obs: &mut Vec<Observation>) {
        let tokens = &func.body_tokens;
        let func_mentions_crc = slice_mentions_crc(tokens);

        if func_mentions_crc {
            for clause in &func.else_clauses {
                if is_crc_fallback_pattern(&clause.pattern)
                    && is_skip_or_continue_text(&clause.body_text, &func.name)
                {
                    let ctx = format!("{} -> {}", clause.pattern.trim(), clause.body_text.trim());
                    obs.push(make_obs(
                        file_path,
                        clause.span,
                        CONSTRUCT_CRC_SKIP,
                        &ctx,
                        format!(
                            "CRC mismatch branch skips/continues instead of failing closed in '{} {}/{}': '{ctx}'",
                            func.kind, func.name, func.arity
                        ),
                    ));
                }
            }
        }

        let mut i = 0;
        while i < tokens.len() {
            let Some(tok) = tokens.get(i) else {
                break;
            };
            if let TokenKind::Keyword(kw) = &tok.kind {
                if matches!(kw.as_str(), "case" | "cond" | "with") {
                    if let Some((do_idx, end_idx)) = find_do_end_bounds(tokens, i) {
                        let header = tokens.get(i + 1..do_idx).unwrap_or(&[]);
                        let body = tokens.get(do_idx + 1..end_idx).unwrap_or(&[]);
                        if slice_mentions_crc(header) || slice_mentions_crc(body) {
                            inspect_clause_branches(
                                file_path,
                                func,
                                kw,
                                body,
                                slice_mentions_crc(header),
                                obs,
                            );
                        }
                    }
                } else if kw == "if" || kw == "unless" {
                    if let Some((do_idx, end_idx)) = find_do_end_bounds(tokens, i) {
                        let header = tokens.get(i + 1..do_idx).unwrap_or(&[]);
                        if slice_mentions_crc(header) {
                            let body = tokens.get(do_idx + 1..end_idx).unwrap_or(&[]);
                            if let Some(else_idx) = find_top_level_keyword(body, "else") {
                                let fallback_slice = if kw == "if" {
                                    body.get(else_idx + 1..).unwrap_or(&[])
                                } else {
                                    body.get(..else_idx).unwrap_or(&[])
                                };
                                let fallback_span = fallback_slice
                                    .first()
                                    .map(|t| t.span)
                                    .unwrap_or(tok.span);
                                let fallback_text = render_tokens(fallback_slice);
                                if is_skip_or_continue_slice(fallback_slice, &func.name) {
                                    let ctx = format!("{kw} ... else {fallback_text}");
                                    obs.push(make_obs(
                                        file_path,
                                        fallback_span,
                                        CONSTRUCT_CRC_SKIP,
                                        &ctx,
                                        format!(
                                            "CRC check '{kw}' branch skips/continues instead of failing closed in '{} {}/{}'",
                                            func.kind, func.name, func.arity
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }

    fn inspect_clause_branches(
        file_path: &str,
        func: &FuncDef,
        kw: &str,
        body: &[Token],
        header_mentions_crc: bool,
        obs: &mut Vec<Observation>,
    ) {
        // For `with`, CRC mismatch fallbacks live in the `else` section; for `case`/`cond`,
        // they live directly in the `do` body.
        let target_slice = if kw == "with" {
            match find_top_level_keyword(body, "else") {
                Some(else_idx) => body.get(else_idx + 1..).unwrap_or(&[]),
                None => return,
            }
        } else {
            body
        };

        let branches = split_top_level_branches(target_slice);
        for branch in branches {
            let pattern_mentions_crc = slice_mentions_crc(branch.pattern);
            if !header_mentions_crc && !pattern_mentions_crc {
                continue;
            }
            let pattern_text = render_tokens(branch.pattern);
            let is_fallback = pattern_mentions_crc || is_crc_fallback_pattern(&pattern_text);
            if !is_fallback {
                continue;
            }
            if is_skip_or_continue_slice(branch.body, &func.name) {
                let body_text = render_tokens(branch.body);
                let ctx = format!("{} -> {}", pattern_text.trim(), body_text.trim());
                obs.push(make_obs(
                    file_path,
                    branch.span,
                    CONSTRUCT_CRC_SKIP,
                    &ctx,
                    format!(
                        "CRC mismatch branch skips/continues instead of failing closed in '{} {}/{}': '{ctx}'",
                        func.kind, func.name, func.arity
                    ),
                ));
            }
        }
    }

    struct BranchSlice<'a> {
        pattern: &'a [Token],
        body: &'a [Token],
        span: Span,
    }

    fn split_top_level_branches(tokens: &[Token]) -> Vec<BranchSlice<'_>> {
        let mut arrows = Vec::new();
        let mut depth_do = 0usize;
        let mut depth_delim = 0usize;

        for (idx, tok) in tokens.iter().enumerate() {
            match &tok.kind {
                TokenKind::Keyword(kw) if kw == "do" || kw == "fn" => depth_do += 1,
                TokenKind::Keyword(kw) if kw == "end" => depth_do = depth_do.saturating_sub(1),
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth_delim += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    depth_delim = depth_delim.saturating_sub(1);
                }
                TokenKind::Op(op) if op == "->" && depth_do == 0 && depth_delim == 0 => {
                    arrows.push(idx);
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        for (n, &arrow_idx) in arrows.iter().enumerate() {
            let pat_start = if n == 0 {
                0
            } else {
                let prev_arrow = arrows[n - 1];
                find_pattern_start_after_prev_body(tokens, prev_arrow + 1, arrow_idx)
            };
            let body_end = if n + 1 < arrows.len() {
                find_pattern_start_after_prev_body(tokens, arrow_idx + 1, arrows[n + 1])
            } else {
                tokens.len()
            };

            let pattern = trim_separators(tokens.get(pat_start..arrow_idx).unwrap_or(&[]));
            let body = trim_separators(tokens.get(arrow_idx + 1..body_end).unwrap_or(&[]));
            let span = pattern
                .first()
                .or_else(|| body.first())
                .or_else(|| tokens.get(arrow_idx))
                .map(|t| t.span)
                .unwrap_or_default();

            if !pattern.is_empty() && !body.is_empty() {
                out.push(BranchSlice {
                    pattern,
                    body,
                    span,
                });
            }
        }
        out
    }

    fn find_pattern_start_after_prev_body(tokens: &[Token], from: usize, next_arrow: usize) -> usize {
        let mut depth_do = 0usize;
        let mut depth_delim = 0usize;
        let mut last_sep = from;
        for idx in from..next_arrow {
            let Some(tok) = tokens.get(idx) else {
                break;
            };
            match &tok.kind {
                TokenKind::Keyword(kw) if kw == "do" || kw == "fn" => depth_do += 1,
                TokenKind::Keyword(kw) if kw == "end" => depth_do = depth_do.saturating_sub(1),
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth_delim += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    depth_delim = depth_delim.saturating_sub(1);
                }
                TokenKind::Newline | TokenKind::Semi if depth_do == 0 && depth_delim == 0 => {
                    last_sep = idx + 1;
                }
                _ => {}
            }
        }
        last_sep
    }

    fn trim_separators(slice: &[Token]) -> &[Token] {
        let start = slice
            .iter()
            .position(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi))
            .unwrap_or(slice.len());
        let end = slice
            .iter()
            .rposition(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi))
            .map_or(start, |i| i + 1);
        slice.get(start..end).unwrap_or(&[])
    }

    fn find_do_end_bounds(tokens: &[Token], kw_idx: usize) -> Option<(usize, usize)> {
        let mut depth_delim = 0usize;
        let mut do_idx = None;
        let mut j = kw_idx + 1;
        while j < tokens.len() {
            let tok = tokens.get(j)?;
            match &tok.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth_delim += 1,
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    depth_delim = depth_delim.saturating_sub(1);
                }
                TokenKind::Keyword(kw) if kw == "do" && depth_delim == 0 => {
                    do_idx = Some(j);
                    break;
                }
                TokenKind::Keyword(kw) if kw == "end" && depth_delim == 0 => return None,
                _ => {}
            }
            j += 1;
        }
        let do_idx = do_idx?;
        let mut depth = 1usize;
        let mut k = do_idx + 1;
        while k < tokens.len() {
            let tok = tokens.get(k)?;
            match &tok.kind {
                TokenKind::Keyword(kw) if kw == "do" || kw == "fn" => depth += 1,
                TokenKind::Keyword(kw) if kw == "end" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some((do_idx, k));
                    }
                }
                _ => {}
            }
            k += 1;
        }
        None
    }

    fn find_top_level_keyword(tokens: &[Token], target: &str) -> Option<usize> {
        let mut depth = 0usize;
        for (idx, tok) in tokens.iter().enumerate() {
            match &tok.kind {
                TokenKind::Keyword(kw) if kw == "do" || kw == "fn" => depth += 1,
                TokenKind::Keyword(kw) if kw == "end" => depth = depth.saturating_sub(1),
                TokenKind::Keyword(kw) if kw == target && depth == 0 => return Some(idx),
                _ => {}
            }
        }
        None
    }

    fn slice_mentions_crc(tokens: &[Token]) -> bool {
        tokens.iter().any(|tok| match &tok.kind {
            TokenKind::Ident(s) | TokenKind::Atom(s) | TokenKind::KwKey(s) => {
                s.contains("crc32") || s.contains("crc_mismatch")
            }
            _ => false,
        })
    }

    fn is_crc_fallback_pattern(pattern: &str) -> bool {
        let compact: String = pattern
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        compact == "_"
            || compact == "false"
            || compact == "true"
            || compact.contains("crc_mismatch")
            || compact.starts_with("{:error,")
    }

    fn is_skip_or_continue_slice(body: &[Token], func_name: &str) -> bool {
        if slice_fails_closed(body) {
            return false;
        }
        let has_recursive_call = body.windows(2).any(|w| {
            matches!(
                (&w[0].kind, &w[1].kind),
                (TokenKind::Ident(name), TokenKind::LParen) if name == func_name
            )
        });
        if has_recursive_call {
            return true;
        }
        let has_skip_call = body.iter().any(|t| match &t.kind {
            TokenKind::Ident(name) => is_skip_helper_name(name),
            TokenKind::Atom(atom) => matches!(atom.as_str(), "skip" | "continue" | "ignore"),
            _ => false,
        });
        if has_skip_call {
            return true;
        }
        let rendered = render_tokens(body);
        matches!(
            rendered.trim(),
            "acc" | "rest" | "nil" | "[]" | ":ok" | "{:ok, acc}" | "{:ok, rest}"
        )
    }

    fn is_skip_or_continue_text(body_text: &str, func_name: &str) -> bool {
        let trimmed = body_text.trim().trim_matches(';').trim();
        if text_fails_closed(trimmed) {
            return false;
        }
        let recursive_prefix = format!("{func_name}(");
        if trimmed.contains(&recursive_prefix) {
            return true;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("skip")
            || lower.contains("continue")
            || lower.contains("read_next")
            || lower.contains("next_frame")
            || lower.contains("scan_")
        {
            return true;
        }
        matches!(trimmed, "acc" | "rest" | "nil" | "[]" | ":ok")
    }

    fn slice_fails_closed(body: &[Token]) -> bool {
        if body.iter().any(|t| {
            matches!(
                &t.kind,
                TokenKind::Keyword(kw) | TokenKind::Ident(kw)
                    if matches!(kw.as_str(), "raise" | "exit" | "throw")
            )
        }) {
            return true;
        }
        body.windows(2).any(|w| {
            matches!(
                (&w[0].kind, &w[1].kind),
                (TokenKind::LBrace, TokenKind::Atom(a)) if a == "error"
            )
        })
    }

    fn text_fails_closed(text: &str) -> bool {
        text.contains("{:error")
            || text.contains("exit(")
            || text.contains("raise(")
            || text.contains("raise ")
            || text.contains("throw(")
    }

    fn is_skip_helper_name(name: &str) -> bool {
        name.starts_with("skip")
            || name.starts_with("continue")
            || name.starts_with("next_")
            || name.starts_with("read_next")
            || name.starts_with("scan_")
            || name.starts_with("loop")
            || name.starts_with("advance")
            || name == "drop"
            || name == "ignore"
    }

    fn is_file_rename_call(call: &Call) -> bool {
        matches!(call.receiver.as_deref(), Some("File") | Some(":file"))
            && matches!(call.name.as_str(), "rename" | "rename!")
    }

    fn is_durability_sync_call(call: &Call) -> bool {
        if call.receiver.as_deref() == Some(":file")
            && matches!(call.name.as_str(), "sync" | "datasync")
        {
            return true;
        }
        matches!(
            call.name.as_str(),
            "sync_file" | "sync_dir" | "fsync_dir" | "atomic_write"
        )
    }

    fn is_list_literal(raw: &str) -> bool {
        let trimmed = raw.trim();
        trimmed.starts_with('[') && trimmed.ends_with(']')
    }

    fn opts_list_contains_directory_atom(opts_raw: &str) -> bool {
        let needle = ":directory";
        let mut rest = opts_raw;
        while let Some(pos) = rest.find(needle) {
            let after = rest.get(pos + needle.len()..).unwrap_or("");
            let next_char = after.chars().next();
            let boundary_ok =
                next_char.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '?' && c != '!');
            if boundary_ok {
                return true;
            }
            rest = after;
        }
        false
    }

    fn render_tokens(tokens: &[Token]) -> String {
        let mut out = String::new();
        for (idx, tok) in tokens.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(&token_display(&tok.kind));
        }
        out
    }

    fn is_test_file(file_path: &str) -> bool {
        file_path.ends_with("_test.exs")
            || file_path.contains("/test/")
            || file_path.starts_with("test/")
            || file_path.contains("/tests/")
            || file_path.starts_with("tests/")
            || file_path.contains("/test_helper")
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::parsers::elixir_ast::parse_elixir_source;

        fn run(file_path: &str, src: &str) -> Vec<Observation> {
            let ast = parse_elixir_source(file_path, src);
            assert!(
                ast.errors.is_empty(),
                "unexpected parse errors in test fixture {file_path}: {:?}",
                ast.errors
            );
            check_durability(&ast)
        }

        #[test]
        fn unsynced_rename_positive_and_negative_controls() {
            let bad = r#"
defmodule Store do
  def commit(tmp, dst) do
    File.rename(tmp, dst)
  end

  def commit_erl(tmp, dst) do
    :file.rename(tmp, dst)
  end
end
"#;
            let obs = run("lib/store.ex", bad);
            let renames: Vec<_> = obs
                .iter()
                .filter(|o| o.construct == CONSTRUCT_UNSYNCED_RENAME)
                .collect();
            assert_eq!(renames.len(), 2);
            assert!(renames.iter().all(|o| o.kind == KIND_ELIXIR_AST));

            let good = r#"
defmodule Store do
  def commit_with_sync(tmp, dst, fd) do
    :ok = :file.sync(fd)
    File.rename(tmp, dst)
  end

  def commit_with_datasync(tmp, dst, fd) do
    :ok = :file.datasync(fd)
    File.rename(tmp, dst)
  end

  def commit_with_sync_dir(tmp, dst) do
    File.rename(tmp, dst)
    sync_dir(Path.dirname(dst))
  end

  def commit_with_sync_file(tmp, dst) do
    sync_file(tmp)
    File.rename(tmp, dst)
  end

  def commit_with_atomic_write(tmp, dst) do
    atomic_write(tmp, dst)
    :file.rename(tmp, dst)
  end
end
"#;
            let good_obs = run("lib/store.ex", good);
            assert!(
                good_obs
                    .iter()
                    .all(|o| o.construct != CONSTRUCT_UNSYNCED_RENAME),
                "expected no unsynced_rename findings, got: {good_obs:?}"
            );

            let test_obs = run("test/store_test.exs", bad);
            assert!(
                test_obs.is_empty(),
                "expected test/ files to be skipped, got: {test_obs:?}"
            );
        }

        #[test]
        fn dir_open_missing_directory_flag_positive_and_negative_controls() {
            let bad = r#"
defmodule Store.FS do
  def sync_dir(dir) do
    case :file.open(dir, [:read, :raw]) do
      {:ok, fd} ->
        :ok = :file.sync(fd)
        :file.close(fd)
      err ->
        err
    end
  end

  def fsync_dir_impl(dir) do
    :file.open(dir, [:read])
  end
end
"#;
            let obs = run("lib/store/fs.ex", bad);
            let dir_obs: Vec<_> = obs
                .iter()
                .filter(|o| o.construct == CONSTRUCT_DIR_OPEN_MISSING_FLAG)
                .collect();
            assert_eq!(dir_obs.len(), 2, "expected 2 findings, got: {obs:?}");

            let good = r#"
defmodule Store.FS do
  def sync_dir(dir) do
    case :file.open(dir, [:read, :directory]) do
      {:ok, fd} ->
        :ok = :file.sync(fd)
        :file.close(fd)
      err ->
        err
    end
  end

  def open_regular(path) do
    :file.open(path, [:read, :raw])
  end

  def sync_dir_with_var(dir, opts) do
    :file.open(dir, opts)
  end
end
"#;
            let good_obs = run("lib/store/fs.ex", good);
            assert!(
                good_obs
                    .iter()
                    .all(|o| o.construct != CONSTRUCT_DIR_OPEN_MISSING_FLAG),
                "expected no dir_open_missing_directory_flag findings, got: {good_obs:?}"
            );
        }

        #[test]
        fn swallowed_file_sync_positive_and_negative_controls() {
            let bad = r#"
defmodule Store.FS do
  def write_and_rename(fd, tmp, dst) do
    _ = :file.sync(fd)
    _ = sync_dir(Path.dirname(dst))
    _ = :file.datasync(fd)
    _ = Store.FS.sync_file(tmp)
    File.rename(tmp, dst)
  end
end
"#;
            let obs = run("lib/store/fs.ex", bad);
            let swallowed: Vec<_> = obs
                .iter()
                .filter(|o| o.construct == CONSTRUCT_SWALLOWED_FILE_SYNC)
                .collect();
            assert_eq!(swallowed.len(), 4, "expected 4 swallowed syncs, got: {obs:?}");

            let good = r#"
defmodule Store.FS do
  def write_and_rename(fd, tmp, dst) do
    :ok = :file.sync(fd)
    :ok = sync_dir(Path.dirname(dst))
    # _ = :file.sync(fd) inside comment must not trigger
    File.rename(tmp, dst)
  end
end
"#;
            let good_obs = run("lib/store/fs.ex", good);
            assert!(
                good_obs
                    .iter()
                    .all(|o| o.construct != CONSTRUCT_SWALLOWED_FILE_SYNC),
                "expected no swallowed_file_sync findings, got: {good_obs:?}"
            );
        }

        #[test]
        fn crc_skip_positive_and_negative_controls() {
            let bad = r#"
defmodule Wal do
  def decode(rest, acc, expected) do
    case :erlang.crc32(rest) do
      ^expected ->
        decode(rest, [:ok | acc], expected)
      _ ->
        decode(rest, acc, expected)
    end
  end

  def scan_if(data, expected, rest) do
    if :erlang.crc32(data) == expected do
      {:ok, data}
    else
      skip_corrupt(rest)
    end
  end
end
"#;
            let obs = run("lib/wal.ex", bad);
            let crc_obs: Vec<_> = obs
                .iter()
                .filter(|o| o.construct == CONSTRUCT_CRC_SKIP)
                .collect();
            assert_eq!(crc_obs.len(), 2, "expected 2 crc_skip findings, got: {obs:?}");

            let good = r#"
defmodule Wal do
  def decode(rest, acc, expected) do
    case :erlang.crc32(rest) do
      ^expected ->
        {:ok, acc}
      _ ->
        {:error, :crc_mismatch}
    end
  end

  def decode_raise(data, expected) do
    if :erlang.crc32(data) == expected do
      {:ok, data}
    else
      raise "crc mismatch"
    end
  end

  def decode_exit(data, expected) do
    case verify_crc(data, expected) do
      :ok -> {:ok, data}
      {:error, :crc_mismatch} -> exit(:corrupt_wal)
    end
  end
end
"#;
            let good_obs = run("lib/wal.ex", good);
            assert!(
                good_obs.iter().all(|o| o.construct != CONSTRUCT_CRC_SKIP),
                "expected no crc_skip findings, got: {good_obs:?}"
            );
        }
    }
}

pub mod checks_otp {
    //! OTP supervision, lifecycle, and process-hygiene AST checks for Elixir sources.
    //!
    //! All checks inspect parsed [`ElixirAst`] nodes and function body tokens rather
    //! than raw source text, so comments, string literals, `@doc`, and `@moduledoc`
    //! attributes are ignored.

    use crate::observations::Observation;

    use super::super::types::{Call, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

    /// Runs all OTP lifecycle and supervision AST checks against a parsed [`ElixirAst`].
    pub fn check_otp(ast: &ElixirAst) -> Vec<Observation> {
        let mut obs = Vec::new();

        for module in ast.all_modules() {
            check_genserver_missing_handle_info_catchall(ast, module, &mut obs);
            check_trap_exit_wildcard(ast, module, &mut obs);
        }

        check_start_link_resource_open(ast, &mut obs);
        check_unlinked_agent_start(ast, &mut obs);
        check_discarded_process_monitor(ast, &mut obs);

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

    fn format_call_context(call: &Call) -> String {
        let args = call.args_raw.join(", ");
        match &call.receiver {
            Some(recv) => format!("{recv}.{}({args})", call.name),
            None => format!("{}({args})", call.name),
        }
    }

    fn module_uses_genserver(module: &ModuleDef) -> bool {
        module.calls.iter().any(|call| {
            call.receiver.is_none()
                && call.name == "use"
                && call.args_raw.first().is_some_and(|arg| arg.trim() == "GenServer")
        })
    }

    fn is_bare_var_or_wildcard(pat: &str) -> bool {
        let trimmed = pat.trim();
        if trimmed == "_" {
            return true;
        }
        if trimmed.is_empty() || matches!(trimmed, "true" | "false" | "nil") {
            return false;
        }
        let mut chars = trimmed.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first == '_' || first.is_ascii_lowercase()) {
            return false;
        }
        chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    }

    fn is_catchall_handle_info(func: &FuncDef) -> bool {
        if func.guard_raw.as_deref().is_some_and(|guard| !guard.trim().is_empty()) {
            return false;
        }
        func.args_raw.first().is_some_and(|arg| is_bare_var_or_wildcard(arg))
    }

    // 1. elixir_ast_genserver_missing_handle_info_catchall
    fn check_genserver_missing_handle_info_catchall(
        ast: &ElixirAst,
        module: &ModuleDef,
        obs: &mut Vec<Observation>,
    ) {
        if !module_uses_genserver(module) {
            return;
        }

        let handle_info_clauses: Vec<&FuncDef> = module
            .funcs
            .iter()
            .filter(|func| func.kind == "def" && func.name == "handle_info" && func.arity == 2)
            .collect();

        let Some(first_clause) = handle_info_clauses.first() else {
            return;
        };

        if handle_info_clauses.iter().any(|func| is_catchall_handle_info(func)) {
            return;
        }

        let ctx = format!("module {} defines handle_info/2 without catch-all", module.name);
        obs.push(make_obs(
            &ast.file_path,
            first_clause.span,
            "elixir_ast_genserver_missing_handle_info_catchall",
            "handle_info",
            &ctx,
            format!(
                "GenServer module `{}` defines handle_info/2 without a bare-variable or wildcard catch-all clause",
                module.name
            ),
        ));
    }

    // 2. elixir_ast_start_link_resource_open
    fn check_start_link_resource_open(ast: &ElixirAst, obs: &mut Vec<Observation>) {
        for func in ast.all_funcs() {
            if func.kind != "def" || func.name != "start_link" {
                continue;
            }

            let closure_spans = fn_closure_spans(&func.body_tokens);
            for call in &func.calls {
                let Some(recv) = call.receiver.as_deref() else {
                    continue;
                };
                let is_resource_open = matches!(
                    (recv, call.name.as_str()),
                    (":dets", "open_file")
                        | (":file", "open")
                        | (":gen_tcp", "listen")
                        | (":ssl", "listen")
                );
                if !is_resource_open || span_inside_any(call.span, &closure_spans) {
                    continue;
                }

                let construct = format!("{recv}.{}", call.name);
                let ctx = format_call_context(call);
                obs.push(make_obs(
                    &ast.file_path,
                    call.span,
                    "elixir_ast_start_link_resource_open",
                    &construct,
                    &ctx,
                    format!(
                        "`def start_link` calls `{construct}` directly outside a closure; open resources in `init/1` or `handle_continue/2`"
                    ),
                ));
            }
        }
    }

    enum BlockKind {
        Do,
        Fn(usize),
    }

    fn fn_closure_spans(tokens: &[Token]) -> Vec<(usize, usize)> {
        let mut stack = Vec::new();
        let mut spans = Vec::new();

        for tok in tokens {
            match &tok.kind {
                TokenKind::Keyword(kw) if kw == "fn" => {
                    stack.push(BlockKind::Fn(tok.span.start_byte));
                }
                TokenKind::Keyword(kw) if kw == "do" => {
                    stack.push(BlockKind::Do);
                }
                TokenKind::Keyword(kw) if kw == "end" => {
                    if let Some(BlockKind::Fn(start)) = stack.pop() {
                        spans.push((start, tok.span.end_byte));
                    }
                }
                _ => {}
            }
        }

        if let Some(last) = tokens.last() {
            while let Some(frame) = stack.pop() {
                if let BlockKind::Fn(start) = frame {
                    spans.push((start, last.span.end_byte));
                }
            }
        }

        spans
    }

    fn span_inside_any(span: Span, ranges: &[(usize, usize)]) -> bool {
        ranges.iter().any(|&(start, end)| span.start_byte >= start && span.start_byte < end)
    }

    // 3. elixir_ast_trap_exit_wildcard
    fn check_trap_exit_wildcard(ast: &ElixirAst, module: &ModuleDef, obs: &mut Vec<Observation>) {
        let traps_exit = module
            .calls
            .iter()
            .chain(module.funcs.iter().flat_map(|func| func.calls.iter()))
            .any(is_trap_exit_enable);

        if !traps_exit {
            return;
        }

        for func in &module.funcs {
            if func.kind != "def" || func.name != "handle_info" || func.arity != 2 {
                continue;
            }
            let Some(first_arg) = func.args_raw.first() else {
                continue;
            };
            if let Some(pid_pat) = exit_ignored_pid_pattern(first_arg) {
                let ctx = format!("handle_info({}, ...)", first_arg.trim());
                obs.push(make_obs(
                    &ast.file_path,
                    func.span,
                    "elixir_ast_trap_exit_wildcard",
                    "handle_info",
                    &ctx,
                    format!(
                        "Module `{}` enables `:trap_exit` and handles `{{:EXIT, {pid_pat}, ...}}` while ignoring the sender PID",
                        module.name
                    ),
                ));
            }
        }
    }

    fn is_trap_exit_enable(call: &Call) -> bool {
        call.receiver.as_deref() == Some("Process")
            && call.name == "flag"
            && call.args_raw.len() >= 2
            && call.args_raw[0].trim() == ":trap_exit"
            && call.args_raw[1].trim() == "true"
    }

    /// If `pattern` is a 3-tuple `{:EXIT, pid_pat, reason_pat}` where `pid_pat` is
    /// a wildcard or underscore-prefixed ignored variable, returns that `pid_pat`.
    fn exit_ignored_pid_pattern(pattern: &str) -> Option<&str> {
        let trimmed = pattern.trim();
        let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
        let parts = split_top_level_commas(inner);
        if parts.len() != 3 {
            return None;
        }
        if parts[0].trim() != ":EXIT" {
            return None;
        }
        let pid_pat = parts[1].trim();
        if pid_pat.starts_with('_') && is_bare_var_or_wildcard(pid_pat) {
            Some(pid_pat)
        } else {
            None
        }
    }

    fn split_top_level_commas(input: &str) -> Vec<&str> {
        let mut parts = Vec::new();
        let mut paren: usize = 0;
        let mut bracket: usize = 0;
        let mut brace: usize = 0;
        let mut start = 0;

        for (idx, ch) in input.char_indices() {
            match ch {
                '(' => paren += 1,
                ')' => paren = paren.saturating_sub(1),
                '[' => bracket += 1,
                ']' => bracket = bracket.saturating_sub(1),
                '{' => brace += 1,
                '}' => brace = brace.saturating_sub(1),
                ',' if paren == 0 && bracket == 0 && brace == 0 => {
                    parts.push(&input[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
        parts.push(&input[start..]);
        parts
    }

    // 4. elixir_ast_unlinked_agent_start
    fn check_unlinked_agent_start(ast: &ElixirAst, obs: &mut Vec<Observation>) {
        for call in ast.all_calls() {
            if call.receiver.as_deref() == Some("Agent") && call.name == "start" {
                let ctx = format_call_context(call);
                obs.push(make_obs(
                    &ast.file_path,
                    call.span,
                    "elixir_ast_unlinked_agent_start",
                    "Agent.start",
                    &ctx,
                    "Unlinked `Agent.start` creates an unsupervised process; use `Agent.start_link` under a supervisor".to_string(),
                ));
            }
        }
    }

    // 5. elixir_ast_discarded_process_monitor
    fn check_discarded_process_monitor(ast: &ElixirAst, obs: &mut Vec<Observation>) {
        for func in ast.all_funcs() {
            scan_discarded_monitor_tokens(&ast.file_path, &func.body_tokens, obs);
        }
    }

    fn next_non_newline(tokens: &[Token], mut idx: usize) -> Option<usize> {
        while let Some(tok) = tokens.get(idx) {
            if matches!(tok.kind, TokenKind::Newline) {
                idx += 1;
            } else {
                return Some(idx);
            }
        }
        None
    }

    fn scan_discarded_monitor_tokens(file_path: &str, tokens: &[Token], obs: &mut Vec<Observation>) {
        let mut i = 0;
        while i < tokens.len() {
            let Some(tok0) = tokens.get(i) else {
                break;
            };
            if !matches!(&tok0.kind, TokenKind::Ident(s) if s == "_") {
                i += 1;
                continue;
            }

            // Skip attribute/field access like `foo._ = ...`.
            if i > 0
                && matches!(
                    tokens.get(i - 1).map(|t| &t.kind),
                    Some(TokenKind::Op(op)) if op == "."
                )
            {
                i += 1;
                continue;
            }

            let matched_end = (|| {
                let i1 = next_non_newline(tokens, i + 1)?;
                if !matches!(&tokens.get(i1)?.kind, TokenKind::Op(op) if op == "=") {
                    return None;
                }
                let i2 = next_non_newline(tokens, i1 + 1)?;
                if !matches!(&tokens.get(i2)?.kind, TokenKind::Alias(a) if a == "Process") {
                    return None;
                }
                let i3 = next_non_newline(tokens, i2 + 1)?;
                if !matches!(&tokens.get(i3)?.kind, TokenKind::Op(op) if op == ".") {
                    return None;
                }
                let i4 = next_non_newline(tokens, i3 + 1)?;
                if !matches!(&tokens.get(i4)?.kind, TokenKind::Ident(m) if m == "monitor") {
                    return None;
                }
                let i5 = next_non_newline(tokens, i4 + 1)?;
                if !matches!(&tokens.get(i5)?.kind, TokenKind::LParen) {
                    return None;
                }
                Some(i5)
            })();

            if let Some(end_idx) = matched_end {
                let end_span = tokens.get(end_idx).map(|t| t.span).unwrap_or(tok0.span);
                let span = Span {
                    start_byte: tok0.span.start_byte,
                    end_byte: end_span.end_byte,
                    line: tok0.span.line,
                    column: tok0.span.column,
                };
                obs.push(make_obs(
                    file_path,
                    span,
                    "elixir_ast_discarded_process_monitor",
                    "Process.monitor",
                    "_ = Process.monitor(...)",
                    "Return reference of `Process.monitor` is discarded with `_ =`, preventing later `Process.demonitor/2` cleanup".to_string(),
                ));
                i = end_idx + 1;
            } else {
                i += 1;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::parsers::elixir_ast::parse_elixir_source;

        fn kinds(obs: &[Observation]) -> Vec<&str> {
            obs.iter().map(|o| o.kind.as_str()).collect()
        }

        #[test]
        fn genserver_missing_handle_info_catchall_positive_and_negative() {
            let bad_src = r#"
defmodule BadServer do
  use GenServer

  def handle_info(:tick, state) do
    {:noreply, state}
  end

  def handle_info({:ping, from}, state) do
    {:noreply, state}
  end
end
"#;
            let bad_ast = parse_elixir_source("lib/bad_server.ex", bad_src);
            let bad_obs = check_otp(&bad_ast);
            assert_eq!(kinds(&bad_obs), vec!["elixir_ast_genserver_missing_handle_info_catchall"]);

            let guarded_src = r#"
defmodule GuardedServer do
  use GenServer

  def handle_info(msg, state) when is_atom(msg) do
    {:noreply, state}
  end
end
"#;
            let guarded_ast = parse_elixir_source("lib/guarded_server.ex", guarded_src);
            let guarded_obs = check_otp(&guarded_ast);
            assert_eq!(kinds(&guarded_obs), vec!["elixir_ast_genserver_missing_handle_info_catchall"]);

            let good_src = r#"
defmodule GoodServer do
  use GenServer

  def handle_info(:tick, state) do
    {:noreply, state}
  end

  def handle_info(_msg, state) do
    {:noreply, state}
  end
end
"#;
            let good_ast = parse_elixir_source("lib/good_server.ex", good_src);
            assert!(check_otp(&good_ast).is_empty());

            let non_genserver_src = r#"
defmodule PlainModule do
  def handle_info(:tick, state), do: {:noreply, state}
end
"#;
            let plain_ast = parse_elixir_source("lib/plain.ex", non_genserver_src);
            assert!(check_otp(&plain_ast).is_empty());
        }

        #[test]
        fn start_link_resource_open_outside_vs_inside_closure() {
            let bad_src = r#"
defmodule BadStarter do
  use GenServer

  def start_link(opts) do
    {:ok, _} = :dets.open_file(:cache, [])
    {:ok, _} = :file.open("x.log", [:write])
    {:ok, _} = :gen_tcp.listen(8080, [])
    {:ok, _} = :ssl.listen(8443, [])
    GenServer.start_link(__MODULE__, opts)
  end
end
"#;
            let bad_ast = parse_elixir_source("lib/bad_starter.ex", bad_src);
            let bad_obs = check_otp(&bad_ast);
            let found: Vec<&str> = bad_obs
                .iter()
                .filter(|o| o.kind == "elixir_ast_start_link_resource_open")
                .map(|o| o.construct.as_str())
                .collect();
            assert_eq!(found, vec![":dets.open_file", ":file.open", ":gen_tcp.listen", ":ssl.listen"]);

            let good_closure_src = r#"
defmodule GoodStarter do
  use GenServer

  def start_link(opts) do
    opener = fn -> :dets.open_file(:cache, []) end
    GenServer.start_link(__MODULE__, {opts, opener})
  end

  def init({opts, opener}) do
    {:ok, _} = opener.()
    {:ok, opts}
  end
end
"#;
            let good_ast = parse_elixir_source("lib/good_starter.ex", good_closure_src);
            assert!(check_otp(&good_ast).is_empty());
        }

        #[test]
        fn trap_exit_wildcard_positive_and_negative() {
            let bad_src = r#"
defmodule BadTrap do
  use GenServer

  def init(state) do
    Process.flag(:trap_exit, true)
    {:ok, state}
  end

  def handle_info({:EXIT, _pid, _reason}, state) do
    {:noreply, state}
  end

  def handle_info(_other, state), do: {:noreply, state}
end
"#;
            let bad_ast = parse_elixir_source("lib/bad_trap.ex", bad_src);
            let bad_obs = check_otp(&bad_ast);
            assert_eq!(kinds(&bad_obs), vec!["elixir_ast_trap_exit_wildcard"]);

            let good_src = r#"
defmodule GoodTrap do
  use GenServer

  def init(parent) do
    Process.flag(:trap_exit, true)
    {:ok, parent}
  end

  def handle_info({:EXIT, parent, reason}, parent) do
    {:stop, reason, parent}
  end

  def handle_info(_other, state), do: {:noreply, state}
end
"#;
            let good_ast = parse_elixir_source("lib/good_trap.ex", good_src);
            assert!(check_otp(&good_ast).is_empty());

            let no_trap_src = r#"
defmodule NoTrap do
  use GenServer

  def handle_info({:EXIT, _pid, _reason}, state) do
    {:noreply, state}
  end

  def handle_info(_other, state), do: {:noreply, state}
end
"#;
            let no_trap_ast = parse_elixir_source("lib/no_trap.ex", no_trap_src);
            assert!(check_otp(&no_trap_ast).is_empty());
        }

        #[test]
        fn unlinked_agent_start_positive_and_negative() {
            let bad_src = r#"
defmodule BadAgent do
  def boot do
    {:ok, pid} = Agent.start(fn -> %{} end, name: __MODULE__)
    pid
  end
end
"#;
            let bad_ast = parse_elixir_source("lib/bad_agent.ex", bad_src);
            let bad_obs = check_otp(&bad_ast);
            assert_eq!(kinds(&bad_obs), vec!["elixir_ast_unlinked_agent_start"]);

            let good_src = r#"
defmodule GoodAgent do
  def boot do
    Agent.start_link(fn -> %{} end, name: __MODULE__)
  end
end
"#;
            let good_ast = parse_elixir_source("lib/good_agent.ex", good_src);
            assert!(check_otp(&good_ast).is_empty());
        }

        #[test]
        fn discarded_process_monitor_positive_and_negative() {
            let bad_src = r#"
defmodule BadMonitor do
  def watch(pid) do
    _ = Process.monitor(pid)
    :ok
  end
end
"#;
            let bad_ast = parse_elixir_source("lib/bad_monitor.ex", bad_src);
            let bad_obs = check_otp(&bad_ast);
            assert_eq!(kinds(&bad_obs), vec!["elixir_ast_discarded_process_monitor"]);

            let good_src = r#"
defmodule GoodMonitor do
  def watch(pid) do
    ref = Process.monitor(pid)
    {:ok, ref}
  end

  def doc_example do
    "_ = Process.monitor(pid)"
  end
end
"#;
            let good_ast = parse_elixir_source("lib/good_monitor.ex", good_src);
            assert!(check_otp(&good_ast).is_empty());
        }
    }
}

pub mod checks_secrets {
    //! AST-level secret logging, unbounded exception inspection, and HTTP error leak checks.
    //!
    //! These checks walk parsed [`ElixirAst`] nodes and re-tokenize expression fragments
    //! (including `#{...}` string interpolations) using the native Elixir lexer rather than
    //! regexes, so comments and plain string prose are ignored.

    use std::collections::HashSet;

    use crate::observations::Observation;

    use super::super::lexer;
    use super::super::types::{Call, Clause, ElixirAst, Span, Token, TokenKind};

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
}

pub mod checks_wait {
    //! AST-only unbounded-wait and blocking-call checks for Elixir sources.
    //!
    //! Because every check inspects parsed [`ElixirAst`] nodes rather than raw text,
    //! comments, string literals, `@doc`, and `@moduledoc` attributes are ignored.

    use crate::observations::Observation;

    use super::super::types::{Call, ElixirAst, FuncDef, Span};

    /// Runs all unbounded-wait AST checks against a parsed [`ElixirAst`].
    pub fn check_wait(ast: &ElixirAst) -> Vec<Observation> {
        let mut obs = Vec::new();

        check_calls_in_scope(ast, &ast.top_level_calls, &ast.top_level_funcs, &mut obs);

        for module in ast.all_modules() {
            check_calls_in_scope(ast, &module.calls, &module.funcs, &mut obs);
        }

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

    fn format_call_context(call: &Call) -> String {
        let args = call.args_raw.join(", ");
        match &call.receiver {
            Some(recv) => format!("{recv}.{}({args})", call.name),
            None => format!("{}({args})", call.name),
        }
    }

    fn check_calls_in_scope(
        ast: &ElixirAst,
        scope_calls: &[Call],
        scope_funcs: &[FuncDef],
        obs: &mut Vec<Observation>,
    ) {
        for call in scope_calls {
            check_single_call(ast, call, None, obs);
        }

        for func in scope_funcs {
            for call in &func.calls {
                check_single_call(ast, call, Some(func), obs);
            }
        }
    }

    fn check_single_call(
        ast: &ElixirAst,
        call: &Call,
        enclosing_func: Option<&FuncDef>,
        obs: &mut Vec<Observation>,
    ) {
        // 1. elixir_ast_infinity_call_timeout
        check_infinity_call_timeout(ast, call, obs);

        // 2. elixir_ast_global_trans_infinity
        check_global_trans_infinity(ast, call, obs);

        // 3. elixir_ast_unbounded_system_cmd
        check_unbounded_system_cmd(ast, call, enclosing_func, obs);

        // 4. elixir_ast_gen_tcp_accept_unbounded
        check_gen_tcp_accept_unbounded(ast, call, obs);
    }

    fn check_infinity_call_timeout(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
        let (construct, timeout_idx) = match (call.receiver.as_deref(), call.name.as_str()) {
            (Some("GenServer"), "call") => ("GenServer.call", 2),
            (Some("Task"), "await") => ("Task.await", 1),
            (Some("Task"), "await_many") => ("Task.await_many", 1),
            (Some(":gen_statem"), "call") => (":gen_statem.call", 2),
            _ => return,
        };

        if call
            .args_raw
            .get(timeout_idx)
            .is_some_and(|arg| arg.trim() == ":infinity")
        {
            let ctx = format_call_context(call);
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_infinity_call_timeout",
                construct,
                &ctx,
                format!("{construct} called with literal `:infinity` timeout"),
            ));
        }
    }

    fn check_global_trans_infinity(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
        if call.receiver.as_deref() != Some(":global") || call.name != "trans" {
            return;
        }

        let arity = call.args_raw.len();
        let is_default_infinity = arity == 2 || arity == 3;
        let is_explicit_infinity = call
            .args_raw
            .get(3)
            .is_some_and(|arg| arg.trim() == ":infinity");

        if is_default_infinity || is_explicit_infinity {
            let ctx = format_call_context(call);
            let message = if is_explicit_infinity {
                ":global.trans called with literal `:infinity` retry count".to_string()
            } else {
                format!(
                    ":global.trans/{arity} omits the retry count argument (OTP defaults retries to `:infinity`)"
                )
            };
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_global_trans_infinity",
                ":global.trans",
                &ctx,
                message,
            ));
        }
    }

    fn check_unbounded_system_cmd(
        ast: &ElixirAst,
        call: &Call,
        enclosing_func: Option<&FuncDef>,
        obs: &mut Vec<Observation>,
    ) {
        if call.receiver.as_deref() != Some("System") || call.name != "cmd" {
            return;
        }

        let wrapped = enclosing_func
            .is_some_and(|func| func.calls.iter().any(is_bounded_cmd_wrapper));

        if !wrapped {
            let ctx = format_call_context(call);
            obs.push(make_obs(
                &ast.file_path,
                call.span,
                "elixir_ast_unbounded_system_cmd",
                "System.cmd",
                &ctx,
                "System.cmd called without a Task.async, spawn_monitor, or Smalt.Cmd wrapper in the enclosing function".to_string(),
            ));
        }
    }

    fn is_bounded_cmd_wrapper(call: &Call) -> bool {
        match (call.receiver.as_deref(), call.name.as_str()) {
            (Some("Task"), "async") => true,
            (None | Some("Kernel") | Some("Process"), "spawn_monitor") => true,
            (Some(recv), _) if recv == "Smalt.Cmd" || recv.starts_with("Smalt.Cmd.") => true,
            _ => false,
        }
    }

    fn check_gen_tcp_accept_unbounded(ast: &ElixirAst, call: &Call, obs: &mut Vec<Observation>) {
        let construct = match (call.receiver.as_deref(), call.name.as_str()) {
            (Some(":gen_tcp"), "accept") if call.args_raw.len() == 1 => ":gen_tcp.accept",
            (Some(":ssl"), "transport_accept") if call.args_raw.len() == 1 => ":ssl.transport_accept",
            _ => return,
        };

        let ctx = format_call_context(call);
        obs.push(make_obs(
            &ast.file_path,
            call.span,
            "elixir_ast_gen_tcp_accept_unbounded",
            construct,
            &ctx,
            format!("{construct}/1 called without a timeout argument"),
        ));
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::parsers::elixir_ast::types::ModuleDef;

        fn sp(start: usize, end: usize, line: usize) -> Span {
            Span {
                start_byte: start,
                end_byte: end,
                line,
                column: 1,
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

        fn lines_for(obs: &[Observation], kind: &str) -> Vec<usize> {
            obs.iter()
                .filter(|o| o.kind == kind)
                .map(|o| o.line)
                .collect()
        }

        #[test]
        fn detects_infinity_call_timeout_and_allows_bounded() {
            let mut ast = empty_ast("lib/worker.ex");
            ast.top_level_calls = vec![
                // Positive controls
                call(Some("GenServer"), "call", &["pid", ":ping", ":infinity"], 1),
                call(Some("Task"), "await", &["task", ":infinity"], 2),
                call(Some("Task"), "await_many", &["tasks", ":infinity"], 3),
                call(Some(":gen_statem"), "call", &["pid", ":ev", ":infinity"], 4),
                // Negative controls (finite timeout, omitted default timeout, or :infinity as request)
                call(Some("GenServer"), "call", &["pid", ":ping", "5_000"], 5),
                call(Some("GenServer"), "call", &["pid", ":infinity"], 6),
                call(Some("Task"), "await", &["task", "5_000"], 7),
                call(Some("Task"), "await", &["task"], 8),
                call(Some("Task"), "await_many", &["tasks", "5_000"], 9),
                call(Some("Task"), "await_many", &["tasks"], 10),
                call(Some(":gen_statem"), "call", &["pid", ":ev", "1_000"], 11),
                call(Some(":gen_statem"), "call", &["pid", ":infinity"], 12),
            ];

            let obs = check_wait(&ast);
            assert_eq!(lines_for(&obs, "elixir_ast_infinity_call_timeout"), vec![1, 2, 3, 4]);
        }

        #[test]
        fn detects_global_trans_infinity_and_default_arities() {
            let mut ast = empty_ast("lib/cluster.ex");
            ast.top_level_calls = vec![
                // Positive controls: arity 2, arity 3, arity 4 with :infinity
                call(Some(":global"), "trans", &["{:lock, id}", "fun"], 1),
                call(Some(":global"), "trans", &["{:lock, id}", "fun", "[node()]"], 2),
                call(
                    Some(":global"),
                    "trans",
                    &["{:lock, id}", "fun", "[node()]", ":infinity"],
                    3,
                ),
                // Negative controls: arity 4 with bounded retry count
                call(
                    Some(":global"),
                    "trans",
                    &["{:lock, id}", "fun", "[node()]", "5"],
                    4,
                ),
                call(
                    Some(":global"),
                    "trans",
                    &["{:lock, id}", "fun", "[node()]", "retries"],
                    5,
                ),
            ];

            let obs = check_wait(&ast);
            assert_eq!(lines_for(&obs, "elixir_ast_global_trans_infinity"), vec![1, 2, 3]);
        }

        #[test]
        fn detects_unbounded_system_cmd_and_allows_wrapped() {
            let mut bare_fn = empty_func("bare", 10);
            bare_fn.calls = vec![call(Some("System"), "cmd", &["\"ls\"", "[]"], 11)];

            let mut task_fn = empty_func("via_task", 20);
            task_fn.calls = vec![
                call(Some("Task"), "async", &["fn -> System.cmd(\"ls\", []) end"], 21),
                call(Some("System"), "cmd", &["\"ls\"", "[]"], 22),
            ];

            let mut spawn_fn = empty_func("via_spawn", 30);
            spawn_fn.calls = vec![
                call(None, "spawn_monitor", &["fn -> System.cmd(\"ls\", []) end"], 31),
                call(Some("System"), "cmd", &["\"ls\"", "[]"], 32),
            ];

            let mut smalt_fn = empty_func("via_smalt", 40);
            smalt_fn.calls = vec![
                call(Some("Smalt.Cmd"), "run", &["\"ls\"", "[]"], 41),
                call(Some("System"), "cmd", &["\"ls\"", "[]"], 42),
            ];

            let mut ast = empty_ast("lib/runner.ex");
            ast.top_level_calls = vec![call(Some("System"), "cmd", &["\"whoami\"", "[]"], 1)];
            ast.modules = vec![ModuleDef {
                name: "Runner".to_string(),
                span: sp(0, 1000, 1),
                attrs: Vec::new(),
                funcs: vec![bare_fn, task_fn, spawn_fn, smalt_fn],
                calls: Vec::new(),
                clauses: Vec::new(),
                nested_modules: Vec::new(),
            }];

            let obs = check_wait(&ast);
            assert_eq!(lines_for(&obs, "elixir_ast_unbounded_system_cmd"), vec![1, 11]);
        }

        #[test]
        fn detects_gen_tcp_and_ssl_accept_without_timeout() {
            let mut ast = empty_ast("lib/socket.ex");
            ast.top_level_calls = vec![
                // Positive controls: arity 1
                call(Some(":gen_tcp"), "accept", &["listen_sock"], 1),
                call(Some(":ssl"), "transport_accept", &["listen_sock"], 2),
                // Negative controls: arity 2 with timeout
                call(Some(":gen_tcp"), "accept", &["listen_sock", "5_000"], 3),
                call(Some(":ssl"), "transport_accept", &["listen_sock", "5_000"], 4),
            ];

            let obs = check_wait(&ast);
            assert_eq!(
                lines_for(&obs, "elixir_ast_gen_tcp_accept_unbounded"),
                vec![1, 2]
            );
        }

        #[test]
        fn scan_elixir_ast_wait_001_regression_through_parser_and_rules() {
            let src = r#"
defmodule Worker do
  def fetch(pid, task) do
    GenServer.call(pid, :ping, :infinity)
    Task.await(task, :infinity)
    Task.await_many([task], :infinity)
    GenServer.call(pid, :ping, 5_000)
    GenServer.call(pid, :infinity)
    Task.await(task, 5_000)
    Task.await_many([task], 5_000)
  end
end
"#;
            let obs = crate::parsers::elixir_ast::scan_elixir_ast("lib/worker.ex", src);
            let diags = crate::rules::core_rules::elixir_ast_rules::evaluate(&obs);
            let wait_001: Vec<(usize, bool)> = diags
                .iter()
                .filter(|d| d.code == "ANTI-LLM-ELIXIR-WAIT-001")
                .map(|d| (d.line, d.blocking))
                .collect();
            assert_eq!(wait_001, vec![(4, true), (5, true), (6, true)]);
        }
    }
}
