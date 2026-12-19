//! AST-level oracle, determinism, and fail-closed checks for parsed Elixir code.
//!
//! Because these checks inspect structured [`ElixirAst`] nodes produced by the
//! lexer and parser, they are immune to comments, string-only prose, `@doc`, and
//! `@moduledoc` attributes.

use super::{Call, Clause, ElixirAst, FuncDef, Span};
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
        .any(|arg| arg.contains(":deterministic") || contains_deterministic_true(arg));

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
        let body = &func.body_text;
        let checks_states_or_goals = body.contains("states") || body.contains("goals");
        if checks_states_or_goals && !body.contains("transitions") {
            obs.push(make_obs(
                ast,
                func.span,
                "elixir_ast_roundtrip_missing_transitions",
                &format!("def verify_roundtrip: {}", body.trim()),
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
        let has_sort = func.body_text.contains("Enum.sort")
            || func.body_text.contains("sort(")
            || func
                .calls
                .iter()
                .any(|c| c.receiver.as_deref() == Some("Enum") && c.name == "sort");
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

fn check_discarded_unresolved_clauses(
    ast: &ElixirAst,
    clauses: &[&Clause],
    obs: &mut Vec<Observation>,
) {
    for clause in clauses {
        if clause.pattern.contains("_unresolved") {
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
        if is_loud_skip_ok(&clause.body_text) {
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
        if !is_loud_skip_ok(&func.body_text) {
            continue;
        }
        let covered_by_clause = func
            .rescues
            .iter()
            .chain(func.catches.iter())
            .chain(func.else_clauses.iter())
            .any(|c| {
                let trimmed = c.body_text.trim();
                !trimmed.is_empty()
                    && is_loud_skip_ok(&c.body_text)
                    && func.body_text.contains(trimmed)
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
    for (idx, _) in arg.match_indices('-') {
        let rest = &arg[idx + 1..];
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if let Some(after_one) = trimmed.strip_prefix('1') {
            let next = after_one.chars().next();
            if !matches!(next, Some('0'..='9' | '_' | '.')) {
                return true;
            }
        }
    }
    false
}

fn contains_deterministic_true(arg: &str) -> bool {
    arg.contains("deterministic: true") || arg.contains("deterministic:true")
}

fn is_loud_skip_ok(body: &str) -> bool {
    if !body.contains("LOUD_SKIP") || has_loud_exit(body) {
        return false;
    }
    // Check arrow-delimited case/cond clauses so a sibling branch returning
    // `{:ok, ...}` does not trigger a false positive on `:skip -> {:error, :skipped}`.
    let chunks: Vec<&str> = body.split("->").collect();
    if chunks.len() > 1 {
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.iter().enumerate().skip(1) {
            let effective = if idx < last_idx {
                let lines: Vec<&str> = chunk.lines().collect();
                if lines.len() > 1 {
                    lines[..lines.len() - 1].join("\n")
                } else {
                    (*chunk).to_string()
                }
            } else {
                (*chunk).to_string()
            };
            if effective.contains("LOUD_SKIP")
                && has_ok_atom(&effective)
                && !has_loud_exit(&effective)
            {
                return true;
            }
        }
        return false;
    }
    has_ok_atom(body)
}

fn has_ok_atom(body: &str) -> bool {
    for (idx, _) in body.match_indices(":ok") {
        let prev = body[..idx].chars().next_back();
        if matches!(prev, Some(':' | '_' | 'a'..='z' | 'A'..='Z' | '0'..='9')) {
            continue;
        }
        let next = body[idx + 3..].chars().next();
        if !matches!(next, Some('_' | '?' | '!' | 'a'..='z' | 'A'..='Z' | '0'..='9')) {
            return true;
        }
    }
    false
}

fn has_loud_exit(body: &str) -> bool {
    body.contains("System.halt") || contains_word(body, "raise")
}

fn contains_word(haystack: &str, word: &str) -> bool {
    for (idx, _) in haystack.match_indices(word) {
        let prev = haystack[..idx].chars().next_back();
        if matches!(prev, Some('_' | 'a'..='z' | 'A'..='Z' | '0'..='9')) {
            continue;
        }
        let next = haystack[idx + word.len()..].chars().next();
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
        FuncDef {
            kind: "def".to_string(),
            name: name.to_string(),
            arity: 0,
            args_raw: Vec::new(),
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

        let obs = check_oracle(&ast);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_ast_roundtrip_missing_transitions");
        assert_eq!(obs[0].line, 1);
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

        let obs = check_oracle(&ast);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_ast_unsorted_mapset_to_list");
        assert_eq!(obs[0].line, 2);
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

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_term_to_binary_nondet")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![1, 2, 5]);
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

        let obs = check_oracle(&ast);
        let lines: Vec<usize> = obs
            .iter()
            .filter(|o| o.construct == "elixir_ast_loud_skip_ok")
            .map(|o| o.line)
            .collect();
        assert_eq!(lines, vec![2, 3]);
    }
}
