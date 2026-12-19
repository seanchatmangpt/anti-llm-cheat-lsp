//! AST-level backpressure, boundedness, and retention checks for parsed Elixir code.
//!
//! Because these checks inspect structured [`ElixirAst`] nodes produced by the
//! lexer and parser, they are immune to comments, string-only prose, `@doc`, and
//! `@moduledoc` attributes.

use super::{Call, ElixirAst, FuncDef, Span, Token, TokenKind};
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
