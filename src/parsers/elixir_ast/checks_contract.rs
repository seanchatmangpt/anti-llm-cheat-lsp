//! Contract, fail-open fallback, and authorization bypass checks over [`ElixirAst`].

use std::collections::HashSet;

use crate::observations::Observation;

use super::types::{Call, Clause, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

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
        let (tokens, _) = super::lexer::tokenize(arg);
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
            let key = (clause.span.start_byte, clause.span.line);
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
            let key = (span.start_byte, span.line);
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
    let (pat_tokens, _) = super::lexer::tokenize(pattern);
    let (body_tokens, _) = super::lexer::tokenize(body_text);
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
    let (pat_tokens, _) = super::lexer::tokenize(pattern);
    let Some(err_vars) = token_error_tuple_vars(&pat_tokens) else {
        return false;
    };
    let (body_tokens, _) = super::lexer::tokenize(body_text);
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
