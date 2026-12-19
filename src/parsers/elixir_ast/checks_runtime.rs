//! Consolidated runtime AST checks for parsed Elixir sources.
//!
//! Aggregates backpressure, durability, OTP lifecycle, secret/leak, and
//! unbounded-wait checks into a single compilation unit while preserving
//! each submodule's public path via `pub use checks_runtime::*;` in `mod.rs`.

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
}
