//! Consolidated core Elixir AST checks (`checks_hollow`, `checks_contract`,
//! `checks_oracle`, `checks_test_otp`).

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
