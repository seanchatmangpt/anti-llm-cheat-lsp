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

use super::types::{token_display, Call, ElixirAst, FuncDef, ModuleDef, Span, Token, TokenKind};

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
