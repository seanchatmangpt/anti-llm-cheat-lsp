//! OTP supervision, lifecycle, and process-hygiene AST checks for Elixir sources.
//!
//! All checks inspect parsed [`ElixirAst`] nodes and function body tokens rather
//! than raw source text, so comments, string literals, `@doc`, and `@moduledoc`
//! attributes are ignored.

use crate::observations::Observation;

use super::types::{Call, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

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
