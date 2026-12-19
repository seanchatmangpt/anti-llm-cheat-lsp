//! AST-only hollow-implementation and silent error-swallow checks for Elixir.
//!
//! Because these checks inspect parsed [`ElixirAst`] nodes directly rather than
//! raw source lines, they are immune to comments, `@doc`/`@moduledoc` prose,
//! string literals, and heredocs.

use crate::observations::Observation;

use super::types::{Call, ElixirAst, FuncDef, ModuleDef, Span};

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
