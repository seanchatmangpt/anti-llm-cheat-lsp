//! AST-only unbounded-wait and blocking-call checks for Elixir sources.
//!
//! Because every check inspects parsed [`ElixirAst`] nodes rather than raw text,
//! comments, string literals, `@doc`, and `@moduledoc` attributes are ignored.

use crate::observations::Observation;

use super::types::{Call, ElixirAst, FuncDef, Span};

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
            call(Some(":gen_statem"), "call", &["pid", ":ev", ":infinity"], 3),
            // Negative controls (finite timeout, omitted default timeout, or :infinity as request)
            call(Some("GenServer"), "call", &["pid", ":ping", "5_000"], 4),
            call(Some("GenServer"), "call", &["pid", ":infinity"], 5),
            call(Some("Task"), "await", &["task", "5_000"], 6),
            call(Some("Task"), "await", &["task"], 7),
            call(Some(":gen_statem"), "call", &["pid", ":ev", "1_000"], 8),
            call(Some(":gen_statem"), "call", &["pid", ":infinity"], 9),
        ];

        let obs = check_wait(&ast);
        assert_eq!(lines_for(&obs, "elixir_ast_infinity_call_timeout"), vec![1, 2, 3]);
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
}
