//! AST-level oracle, determinism, and fail-closed checks for parsed Elixir code.
//!
//! Because these checks inspect structured [`ElixirAst`] nodes produced by the
//! lexer and parser, they are immune to comments, string-only prose, `@doc`, and
//! `@moduledoc` attributes.

use super::{lexer, Call, Clause, ElixirAst, FuncDef, Span, Token, TokenKind};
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
