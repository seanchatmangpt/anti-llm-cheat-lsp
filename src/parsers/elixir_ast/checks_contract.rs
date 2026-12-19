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
    if !func.body_tokens.is_empty() {
        return tokens_reference_alias(&func.body_tokens, target);
    }
    text_contains_alias(&func.body_text, target)
}

fn tokens_reference_alias(tokens: &[Token], target: &str) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        if let TokenKind::Alias(seg) = &tokens[i].kind {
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
            if normalized == target
                || (!target.contains('.') && normalized.ends_with(&format!(".{target}")))
            {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn text_contains_alias(text: &str, target: &str) -> bool {
    let stripped = strip_strings_and_comments(text);
    let mut start = 0;
    while let Some(pos) = stripped[start..].find(target) {
        let abs = start + pos;
        let end = abs + target.len();
        let prev_ok = stripped[..abs]
            .chars()
            .next_back()
            .is_none_or(|c| !is_alias_char(c));
        let next_ok = stripped[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_alias_char(c));
        if prev_ok && next_ok {
            return true;
        }
        start = abs + target.len();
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

    if !func.body_tokens.is_empty() {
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
    } else if text_has_nil_to_ok(&func.body_text) {
        let key = (func.span.start_byte, func.span.line);
        if seen.insert(key) {
            obs.push(make_obs(
                ast,
                func.span,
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

fn span_within(inner: Span, outer: Span) -> bool {
    outer.end_byte > outer.start_byte
        && inner.end_byte >= inner.start_byte
        && inner.start_byte >= outer.start_byte
        && inner.end_byte <= outer.end_byte
}

fn clause_matches_nil_returns_ok(pattern: &str, body_text: &str) -> bool {
    text_pattern_matches_nil(pattern) && text_body_is_ok(body_text)
}

fn text_pattern_matches_nil(pattern: &str) -> bool {
    let cleaned = strip_strings_and_comments(pattern);
    let trimmed = cleaned.trim();
    if trimmed == "nil" {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return split_top_level_commas(inner)
            .into_iter()
            .any(|part| part.trim() == "nil");
    }
    false
}

fn text_body_is_ok(body_text: &str) -> bool {
    let cleaned = strip_strings_and_comments(body_text);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    trimmed == ":ok"
}

fn text_has_nil_to_ok(body_text: &str) -> bool {
    let cleaned = strip_strings_and_comments(body_text);
    for part in cleaned.split("->").collect::<Vec<_>>().windows(2) {
        let lhs_pat = strip_clause_head_keyword(part[0]);
        let rhs_head = strip_clause_tail_end(part[1]);
        if text_pattern_matches_nil(lhs_pat) && rhs_head == ":ok" {
            return true;
        }
    }
    false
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
            let shift_calls: Vec<&Call> = func
                .calls
                .iter()
                .filter(|c| is_shift_zone_call(c))
                .collect();
            if shift_calls.is_empty() {
                continue;
            }
            if func_has_error_bare_var_fallback(func, &module.clauses) {
                for call in shift_calls {
                    emit_shift_zone(ast, call, &format!("{}.{}", module.name, func.name), &mut seen, obs);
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
                .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text))
        {
            for call in mod_shift_calls {
                emit_shift_zone(ast, call, &module.name, &mut seen, obs);
            }
        }
    }

    for func in &ast.top_level_funcs {
        let shift_calls: Vec<&Call> = func
            .calls
            .iter()
            .filter(|c| is_shift_zone_call(c))
            .collect();
        if !shift_calls.is_empty() && func_has_error_bare_var_fallback(func, &ast.top_level_clauses)
        {
            for call in shift_calls {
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

fn func_has_error_bare_var_fallback(func: &FuncDef, container_clauses: &[Clause]) -> bool {
    let structured_hit = func
        .else_clauses
        .iter()
        .chain(
            container_clauses
                .iter()
                .filter(|c| span_within(c.span, func.span)),
        )
        .any(|c| clause_error_returns_bare_var(&c.pattern, &c.body_text));
    if structured_hit {
        return true;
    }

    if !func.body_tokens.is_empty() {
        return extract_token_clauses(&func.body_tokens)
            .into_iter()
            .any(|(pat, body, _)| {
                let Some(err_vars) = token_error_tuple_vars(pat) else {
                    return false;
                };
                token_body_is_bare_non_error_var(body, &err_vars)
            });
    }

    text_has_error_bare_var_fallback(&func.body_text)
}

fn clause_error_returns_bare_var(pattern: &str, body_text: &str) -> bool {
    let Some(err_vars) = text_error_tuple_vars(pattern) else {
        return false;
    };
    let cleaned = strip_strings_and_comments(body_text);
    let trimmed = cleaned.trim().trim_end_matches(';').trim();
    is_bare_var_name(trimmed) && !err_vars.contains(trimmed)
}

fn text_error_tuple_vars(pattern: &str) -> Option<HashSet<String>> {
    let cleaned = strip_strings_and_comments(pattern);
    let trimmed = cleaned.trim();
    let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
    let parts = split_top_level_commas(inner);
    if parts.len() < 2 || parts[0].trim() != ":error" {
        return None;
    }
    let mut vars = HashSet::new();
    for part in &parts[1..] {
        let p = part.trim();
        if is_bare_var_name(p) {
            vars.insert(p.to_string());
        }
    }
    Some(vars)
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

fn text_has_error_bare_var_fallback(body_text: &str) -> bool {
    let cleaned = strip_strings_and_comments(body_text);
    for part in cleaned.split("->").collect::<Vec<_>>().windows(2) {
        let lhs_pat = strip_clause_head_keyword(part[0]);
        let rhs_head = strip_clause_tail_end(part[1]);
        if clause_error_returns_bare_var(lhs_pat, rhs_head) {
            return true;
        }
    }
    false
}

fn strip_clause_head_keyword(lhs: &str) -> &str {
    let mut s = lhs.rsplit(['\n', ';']).next().unwrap_or(lhs).trim();
    for kw in ["do", "else"] {
        if let Some(rest) = s.strip_prefix(kw) {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                s = rest.trim();
            }
        }
    }
    s
}

fn strip_clause_tail_end(rhs: &str) -> &str {
    let first = rhs.split(['\n', ';']).next().unwrap_or(rhs).trim();
    if let Some(prefix) = first.strip_suffix("end") {
        if prefix.is_empty() || prefix.ends_with(|c: char| c.is_ascii_whitespace()) {
            return prefix.trim();
        }
    }
    first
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
                if depth == 0 && (is_block_boundary_keyword(kw) || kw == "fn") =>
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
        .position(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi))
        .unwrap_or(tokens.len());
    let end = tokens
        .iter()
        .rposition(|t| !matches!(t.kind, TokenKind::Newline | TokenKind::Semi))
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

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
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
