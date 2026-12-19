//! Consolidated Elixir AST frontend (`types`, `lexer`, `parser`).

pub use types::*;

pub mod types {
// AST, token, and span types for the native Elixir parser.

/// Byte and 1-based line/column span within an Elixir source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    /// Inclusive start byte offset in the source string.
    pub start_byte: usize,
    /// Exclusive end byte offset in the source string.
    pub end_byte: usize,
    /// 1-based start line number.
    pub line: usize,
    /// 1-based start column number.
    pub column: usize,
}

/// Lexical token kinds produced by the Elixir lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// Reserved Elixir keyword (for example `def`, `defmodule`, `do`, `end`).
    Keyword(String),
    /// Lowercase or underscore-prefixed identifier.
    Ident(String),
    /// Uppercase module alias segment (for example `GenServer`).
    Alias(String),
    /// Atom literal without the leading `:`.
    Atom(String),
    /// Keyword-list key without the trailing `:`.
    KwKey(String),
    /// String literal content.
    StringLit(String),
    /// Charlist literal content.
    CharlistLit(String),
    /// Sigil literal (for example `~r/pattern/i`).
    Sigil {
        /// Sigil identifier character.
        name: char,
        /// Raw sigil body content.
        content: String,
        /// Trailing sigil modifiers.
        modifiers: String,
    },
    /// Integer literal text.
    IntLit(String),
    /// Float literal text.
    FloatLit(String),
    /// Operator token text.
    Op(String),
    /// Opening parenthesis `(`.
    LParen,
    /// Closing parenthesis `)`.
    RParen,
    /// Opening bracket `[`.
    LBracket,
    /// Closing bracket `]`.
    RBracket,
    /// Opening brace `{`.
    LBrace,
    /// Closing brace `}`.
    RBrace,
    /// Percent sign `%`.
    Percent,
    /// Comma `,`.
    Comma,
    /// Semicolon `;`.
    Semi,
    /// Line terminator `\n`.
    Newline,
    /// End of input sentinel.
    Eof,
}

/// A token paired with its source [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Token kind and payload.
    pub kind: TokenKind,
    /// Source span covered by this token.
    pub span: Span,
}

/// A lexical or syntactic error recorded during parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Human-readable error message.
    pub message: String,
    /// Source span where the error occurred.
    pub span: Span,
}

/// Parsed representation of a single Elixir source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElixirAst {
    /// Path to the parsed source file.
    pub file_path: String,
    /// Top-level `defmodule` definitions.
    pub modules: Vec<ModuleDef>,
    /// Function definitions outside any module.
    pub top_level_funcs: Vec<FuncDef>,
    /// Calls outside any module or function.
    pub top_level_calls: Vec<Call>,
    /// Clauses outside any module or function.
    pub top_level_clauses: Vec<Clause>,
    /// Module attributes declared at file top level.
    pub attrs: Vec<Attr>,
    /// Parse and lex errors encountered while building the AST.
    pub errors: Vec<ParseError>,
}

/// A `defmodule` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDef {
    /// Fully qualified or local module name.
    pub name: String,
    /// Source span covering the module definition.
    pub span: Span,
    /// Module attributes declared directly in this module.
    pub attrs: Vec<Attr>,
    /// Function definitions declared directly in this module.
    pub funcs: Vec<FuncDef>,
    /// Calls declared directly in the module body.
    pub calls: Vec<Call>,
    /// Clauses declared directly in the module body.
    pub clauses: Vec<Clause>,
    /// Nested `defmodule` definitions inside this module.
    pub nested_modules: Vec<ModuleDef>,
}

/// A module attribute (for example `@moduledoc`, `@doc`, `@impl`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    /// Attribute name without the leading `@`.
    pub name: String,
    /// Reconstructed raw attribute value text.
    pub raw_value: String,
    /// Source span covering the attribute.
    pub span: Span,
}

/// A function or macro definition (`def`, `defp`, `defmacro`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncDef {
    /// Definition keyword (for example `def`, `defp`, `defmacro`).
    pub kind: String,
    /// Function name.
    pub name: String,
    /// Function arity derived from parameter list.
    pub arity: usize,
    /// Raw reconstructed text for each argument pattern.
    pub args_raw: Vec<String>,
    /// Optional raw `when` guard expression.
    pub guard_raw: Option<String>,
    /// Raw tokens comprising the function body.
    pub body_tokens: Vec<Token>,
    /// Reconstructed text of the function body.
    pub body_text: String,
    /// Calls found inside the function body.
    pub calls: Vec<Call>,
    /// `rescue` clauses attached to this function body.
    pub rescues: Vec<Clause>,
    /// `catch` clauses attached to this function body.
    pub catches: Vec<Clause>,
    /// `else` clauses attached to this function body.
    pub else_clauses: Vec<Clause>,
    /// Source span covering the function definition.
    pub span: Span,
}

/// A function or macro call expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Optional receiver module/expression before `.`.
    pub receiver: Option<String>,
    /// Called function or macro name.
    pub name: String,
    /// Raw reconstructed text for each argument.
    pub args_raw: Vec<String>,
    /// Whether the call includes a `do ... end` or `do:` block.
    pub has_do_block: bool,
    /// Source span covering the call expression.
    pub span: Span,
}

/// A branch clause such as `rescue`, `catch`, `else`, or `case`/`with` arm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    /// Clause kind (for example `"rescue"`, `"catch"`, `"else"`).
    pub kind: String,
    /// Raw reconstructed pattern text to the left of `->`.
    pub pattern: String,
    /// Raw reconstructed body text to the right of `->`.
    pub body_text: String,
    /// Source span covering the clause.
    pub span: Span,
}

impl ElixirAst {
    /// Returns references to all modules in the file, including nested modules,
    /// in pre-order traversal.
    pub fn all_modules(&self) -> Vec<&ModuleDef> {
        fn collect<'a>(module: &'a ModuleDef, out: &mut Vec<&'a ModuleDef>) {
            out.push(module);
            for nested in &module.nested_modules {
                collect(nested, out);
            }
        }

        let mut out = Vec::new();
        for module in &self.modules {
            collect(module, &mut out);
        }
        out
    }

    /// Returns references to all function definitions at top level and within
    /// all modules (including nested modules).
    pub fn all_funcs(&self) -> Vec<&FuncDef> {
        let mut out: Vec<&FuncDef> = self.top_level_funcs.iter().collect();
        for module in self.all_modules() {
            out.extend(module.funcs.iter());
        }
        out
    }

    /// Returns references to all calls at top level, within module bodies, and
    /// within function bodies.
    pub fn all_calls(&self) -> Vec<&Call> {
        let mut out: Vec<&Call> = self.top_level_calls.iter().collect();
        for module in self.all_modules() {
            out.extend(module.calls.iter());
            for func in &module.funcs {
                out.extend(func.calls.iter());
            }
        }
        for func in &self.top_level_funcs {
            out.extend(func.calls.iter());
        }
        out
    }

    /// Returns references to all clauses matching `kind` across top level,
    /// modules, and function `rescue`/`catch`/`else` lists.
    pub fn all_clauses(&self, kind: &str) -> Vec<&Clause> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for clause in &self.top_level_clauses {
            if clause.kind == kind && seen.insert((clause.span.start_byte, clause.span.end_byte)) {
                out.push(clause);
            }
        }
        for module in self.all_modules() {
            for clause in &module.clauses {
                if clause.kind == kind && seen.insert((clause.span.start_byte, clause.span.end_byte)) {
                    out.push(clause);
                }
            }
        }
        for func in self.all_funcs() {
            for clause in func
                .rescues
                .iter()
                .chain(func.catches.iter())
                .chain(func.else_clauses.iter())
            {
                if clause.kind == kind && seen.insert((clause.span.start_byte, clause.span.end_byte)) {
                    out.push(clause);
                }
            }
        }
        out
    }

    /// Returns references to all attributes matching `name` across top level
    /// and all modules (including nested modules).
    pub fn all_attrs(&self, name: &str) -> Vec<&Attr> {
        let mut out = Vec::new();
        for attr in &self.attrs {
            if attr.name == name {
                out.push(attr);
            }
        }
        for module in self.all_modules() {
            for attr in &module.attrs {
                if attr.name == name {
                    out.push(attr);
                }
            }
        }
        out
    }
}

/// Formats a [`TokenKind`] back into approximate Elixir source text for
/// reconstructing `body_text`, `args_raw`, and attribute values.
pub fn token_display(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Keyword(s) => s.clone(),
        TokenKind::Ident(s) => s.clone(),
        TokenKind::Alias(s) => s.clone(),
        TokenKind::Atom(s) => format!(":{s}"),
        TokenKind::KwKey(s) => format!("{s}:"),
        TokenKind::StringLit(s) => format!("\"{s}\""),
        TokenKind::CharlistLit(s) => format!("'{s}'"),
        TokenKind::Sigil {
            name,
            content,
            modifiers,
        } => format!("~{name}\"{content}\"{modifiers}"),
        TokenKind::IntLit(s) => s.clone(),
        TokenKind::FloatLit(s) => s.clone(),
        TokenKind::Op(s) => s.clone(),
        TokenKind::LParen => "(".to_string(),
        TokenKind::RParen => ")".to_string(),
        TokenKind::LBracket => "[".to_string(),
        TokenKind::RBracket => "]".to_string(),
        TokenKind::LBrace => "{".to_string(),
        TokenKind::RBrace => "}".to_string(),
        TokenKind::Percent => "%".to_string(),
        TokenKind::Comma => ",".to_string(),
        TokenKind::Semi => ";".to_string(),
        TokenKind::Newline => "\n".to_string(),
        TokenKind::Eof => String::new(),
    }
}
}

pub mod lexer {
// Hand-written Elixir 1.20 lexer with exact UTF-8 byte offsets and 1-based line/column spans.
//
// Comments are skipped without emitting tokens. Strings, charlists, heredocs, and sigils
// track escapes and `#{...}` interpolation nesting depth without regex hacks, panics,
// `unwrap()`, or `expect()`.

use super::types::{ParseError, Span, Token, TokenKind};

/// Maximum recursion depth for nested `#{...}` interpolations to prevent stack overflow
/// on adversarial input.
const MAX_INTERP_DEPTH: usize = 64;

/// Tokenize Elixir source code into a token stream ending with [`TokenKind::Eof`] and any
/// lexing errors encountered along the way.
#[must_use]
pub fn tokenize(src: &str) -> (Vec<Token>, Vec<ParseError>) {
    let mut lexer = Lexer::new(src);
    lexer.run();
    (lexer.tokens, lexer.errors)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteMode {
    Interpolated,
    Raw,
}

#[derive(Debug, Clone, Copy)]
enum SigilDelim {
    Single(char),
    Triple(char),
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    column: usize,
    interp_depth: usize,
    tokens: Vec<Token>,
    errors: Vec<ParseError>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            column: 1,
            interp_depth: 0,
            tokens: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn run(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch == '#' {
                self.skip_comment();
                continue;
            }
            if matches!(ch, ' ' | '\t' | '\r') {
                self.advance_char();
                continue;
            }
            if ch == '\n' {
                let start = self.mark();
                self.advance_char();
                self.emit(TokenKind::Newline, start);
                continue;
            }
            if ch == '?' && self.try_scan_char_literal() {
                continue;
            }
            if self.try_scan_quoted_or_heredoc() {
                continue;
            }
            if ch == '~' && self.try_scan_sigil() {
                continue;
            }
            if ch == ':' && self.try_scan_atom() {
                continue;
            }
            if ch.is_ascii_digit() {
                self.scan_number();
                continue;
            }
            if ch.is_ascii_uppercase() {
                self.scan_alias();
                continue;
            }
            if is_ident_start(ch) {
                self.scan_ident_or_keyword();
                continue;
            }
            if self.try_scan_operator() {
                continue;
            }
            if self.try_scan_delimiter(ch) {
                continue;
            }

            let start = self.mark();
            self.advance_char();
            self.push_error(format!("unexpected character {ch:?}"), start);
        }

        let eof = self.mark();
        self.emit(TokenKind::Eof, eof);
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn mark(&self) -> (usize, usize, usize) {
        (self.pos, self.line, self.column)
    }

    fn restore(&mut self, mark: (usize, usize, usize)) {
        self.pos = mark.0;
        self.line = mark.1;
        self.column = mark.2;
    }

    fn span_from(&self, start: (usize, usize, usize)) -> Span {
        Span { start_byte: start.0, end_byte: self.pos, line: start.1, column: start.2 }
    }

    fn emit(&mut self, kind: TokenKind, start: (usize, usize, usize)) {
        let span = self.span_from(start);
        self.tokens.push(Token { kind, span });
    }

    fn push_error(&mut self, message: String, start: (usize, usize, usize)) {
        let span = self.span_from(start);
        self.errors.push(ParseError { message, span });
    }

    fn advance_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(ch)
    }

    fn advance_n(&mut self, count: usize) {
        for _ in 0..count {
            if self.advance_char().is_none() {
                break;
            }
        }
    }

    fn skip_comment(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch == '\n' {
                break;
            }
            self.advance_char();
        }
    }

    /// Scans Elixir codepoint/char literals like `?a`, `?\s`, `?\n`, `?"`, `?#`, `?\\`, `?\x1f`, `?\u{1F600}`.
    fn try_scan_char_literal(&mut self) -> bool {
        let start = self.mark();
        let next_pos = self.pos.saturating_add(1);
        let Some(next_ch) = self.src.get(next_pos..).and_then(|s| s.chars().next()) else {
            return false;
        };
        // Whitespace right after `?` is not a char literal (e.g., `?` operator or error).
        if matches!(next_ch, ' ' | '\t' | '\n' | '\r') {
            return false;
        }
        self.advance_char(); // '?'
        if next_ch == '\\' {
            self.advance_char(); // '\\'
            if let Some(esc) = self.peek_char() {
                self.advance_char();
                if esc == 'x' {
                    if self.peek_byte() == Some(b'{') {
                        while let Some(c) = self.peek_char() {
                            self.advance_char();
                            if c == '}' {
                                break;
                            }
                        }
                    } else {
                        for _ in 0..2 {
                            if self.peek_byte().is_some_and(|b| b.is_ascii_hexdigit()) {
                                self.advance_char();
                            } else {
                                break;
                            }
                        }
                    }
                } else if esc == 'u' {
                    if self.peek_byte() == Some(b'{') {
                        while let Some(c) = self.peek_char() {
                            self.advance_char();
                            if c == '}' {
                                break;
                            }
                        }
                    } else {
                        for _ in 0..4 {
                            if self.peek_byte().is_some_and(|b| b.is_ascii_hexdigit()) {
                                self.advance_char();
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            self.advance_char();
        }
        let raw = self.src.get(start.0..self.pos).unwrap_or("?").to_owned();
        self.emit(TokenKind::IntLit(raw), start);
        true
    }

    fn try_scan_quoted_or_heredoc(&mut self) -> bool {
        let start = self.mark();
        if self.starts_with("\"\"\"") {
            self.advance_n(3);
            if let Some(content) = self.scan_heredoc('"', QuoteMode::Interpolated, start, "heredoc")
            {
                self.emit(TokenKind::StringLit(content), start);
            }
            return true;
        }
        if self.peek_byte() == Some(b'"') {
            self.advance_char();
            if let Some(content) =
                self.scan_delimited('"', QuoteMode::Interpolated, start, "string literal")
            {
                self.emit(TokenKind::StringLit(content), start);
            }
            return true;
        }
        if self.starts_with("'''") {
            self.advance_n(3);
            if let Some(content) =
                self.scan_heredoc('\'', QuoteMode::Interpolated, start, "charlist heredoc")
            {
                self.emit(TokenKind::CharlistLit(content), start);
            }
            return true;
        }
        if self.peek_byte() == Some(b'\'') {
            self.advance_char();
            if let Some(content) =
                self.scan_delimited('\'', QuoteMode::Interpolated, start, "charlist literal")
            {
                self.emit(TokenKind::CharlistLit(content), start);
            }
            return true;
        }
        false
    }

    fn try_scan_sigil(&mut self) -> bool {
        let Some(name_byte) = self.peek_byte_at(1) else {
            return false;
        };
        if !name_byte.is_ascii_alphabetic() {
            return false;
        }
        let name = char::from(name_byte);
        let Some(delim) = self.sigil_delim_at(2) else {
            return false;
        };

        let start = self.mark();
        self.advance_n(2);
        let mode = if name.is_ascii_uppercase() { QuoteMode::Raw } else { QuoteMode::Interpolated };

        let content = match delim {
            SigilDelim::Triple(quote) => {
                self.advance_n(3);
                self.scan_heredoc(quote, mode, start, "sigil heredoc")
            }
            SigilDelim::Single(open) => {
                self.advance_char();
                let close = sigil_close_delim(open);
                self.scan_delimited(close, mode, start, "sigil literal")
            }
        };

        let Some(content) = content else {
            return true;
        };

        let modifiers = self.scan_sigil_modifiers();
        self.emit(TokenKind::Sigil { name, content, modifiers }, start);
        true
    }

    fn sigil_delim_at(&self, offset: usize) -> Option<SigilDelim> {
        let tail = self.src.get(self.pos.saturating_add(offset)..)?;
        if tail.starts_with("\"\"\"") {
            return Some(SigilDelim::Triple('"'));
        }
        if tail.starts_with("'''") {
            return Some(SigilDelim::Triple('\''));
        }
        match tail.as_bytes().first().copied()? {
            b'(' => Some(SigilDelim::Single('(')),
            b'[' => Some(SigilDelim::Single('[')),
            b'{' => Some(SigilDelim::Single('{')),
            b'<' => Some(SigilDelim::Single('<')),
            b'/' => Some(SigilDelim::Single('/')),
            b'|' => Some(SigilDelim::Single('|')),
            b'"' => Some(SigilDelim::Single('"')),
            b'\'' => Some(SigilDelim::Single('\'')),
            _ => None,
        }
    }

    fn scan_sigil_modifiers(&mut self) -> String {
        let mut mods = String::new();
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_alphanumeric() {
                mods.push(ch);
                self.advance_char();
            } else {
                break;
            }
        }
        mods
    }

    fn scan_delimited(
        &mut self,
        close: char,
        mode: QuoteMode,
        start: (usize, usize, usize),
        label: &str,
    ) -> Option<String> {
        let mut buf = String::new();
        while let Some(ch) = self.peek_char() {
            if ch == close {
                self.advance_char();
                return Some(buf);
            }
            if ch == '\\' {
                self.advance_char();
                self.consume_escape(&mut buf, mode, Some(close));
                continue;
            }
            if mode == QuoteMode::Interpolated && self.starts_with("#{") {
                if !self.consume_interpolation(&mut buf, start, label) {
                    return None;
                }
                continue;
            }
            buf.push(ch);
            self.advance_char();
        }
        self.push_error(format!("unterminated {label}"), start);
        None
    }

    fn scan_heredoc(
        &mut self,
        quote: char,
        mode: QuoteMode,
        start: (usize, usize, usize),
        label: &str,
    ) -> Option<String> {
        let close_triplet = if quote == '"' { "\"\"\"" } else { "'''" };
        let escaped_triplet = if quote == '"' { "\\\"\"\"" } else { "\\'''" };
        let has_opening_newline = self.consume_heredoc_opening_newline();
        let mut buf = String::new();

        while let Some(ch) = self.peek_char() {
            if self.starts_with(close_triplet) {
                self.advance_n(3);
                return Some(finalize_heredoc(&mut buf, has_opening_newline));
            }
            if mode == QuoteMode::Raw && self.starts_with(escaped_triplet) {
                self.advance_n(4);
                buf.push_str(close_triplet);
                continue;
            }
            if ch == '\\' {
                self.advance_char();
                self.consume_escape(&mut buf, mode, Some(quote));
                continue;
            }
            if mode == QuoteMode::Interpolated && self.starts_with("#{") {
                if !self.consume_interpolation(&mut buf, start, label) {
                    return None;
                }
                continue;
            }
            buf.push(ch);
            self.advance_char();
        }
        self.push_error(format!("unterminated {label}"), start);
        None
    }

    fn consume_heredoc_opening_newline(&mut self) -> bool {
        let saved = self.mark();
        while matches!(self.peek_char(), Some(' ' | '\t')) {
            self.advance_char();
        }
        if self.peek_byte() == Some(b'\r') && self.peek_byte_at(1) == Some(b'\n') {
            self.advance_n(2);
            true
        } else if self.peek_byte() == Some(b'\n') {
            self.advance_char();
            true
        } else {
            self.restore(saved);
            false
        }
    }

    fn consume_escape(&mut self, buf: &mut String, mode: QuoteMode, close: Option<char>) {
        let Some(next) = self.peek_char() else {
            buf.push('\\');
            return;
        };

        if mode == QuoteMode::Raw {
            if next == '\\' {
                self.advance_char();
                buf.push('\\');
                buf.push('\\');
                return;
            }
            if Some(next) == close {
                self.advance_char();
                buf.push(next);
                return;
            }
            buf.push('\\');
            return;
        }

        self.advance_char();
        match next {
            'n' => buf.push('\n'),
            'r' => buf.push('\r'),
            't' => buf.push('\t'),
            '0' => buf.push('\0'),
            '\\' | '"' | '\'' | '#' => buf.push(next),
            other if Some(other) == close => buf.push(other),
            other => {
                buf.push('\\');
                buf.push(other);
            }
        }
    }

    fn consume_interpolation(
        &mut self,
        buf: &mut String,
        outer_start: (usize, usize, usize),
        label: &str,
    ) -> bool {
        if self.interp_depth >= MAX_INTERP_DEPTH {
            self.push_error(
                format!("interpolation nesting depth exceeded in {label}"),
                outer_start,
            );
            return false;
        }

        self.interp_depth += 1;
        let ok = self.consume_interpolation_inner(buf, outer_start, label);
        self.interp_depth -= 1;
        ok
    }

    fn consume_interpolation_inner(
        &mut self,
        buf: &mut String,
        outer_start: (usize, usize, usize),
        label: &str,
    ) -> bool {
        self.advance_n(2);
        buf.push_str("#{");
        let mut depth: usize = 1;
        let mut prev_was_ident = false;

        while let Some(ch) = self.peek_char() {
            if ch == '{' {
                self.advance_char();
                buf.push('{');
                depth += 1;
                prev_was_ident = false;
                continue;
            }
            if ch == '}' {
                self.advance_char();
                buf.push('}');
                depth -= 1;
                if depth == 0 {
                    return true;
                }
                prev_was_ident = false;
                continue;
            }
            if ch == '#' {
                while let Some(comment_ch) = self.peek_char() {
                    if comment_ch == '\n' {
                        break;
                    }
                    self.advance_char();
                    buf.push(comment_ch);
                }
                prev_was_ident = false;
                continue;
            }
            if ch == '?' && !prev_was_ident && self.consume_char_literal_in_interp(buf) {
                prev_was_ident = false;
                continue;
            }
            if self.try_consume_nested_quoted_in_interp(buf) {
                prev_was_ident = false;
                continue;
            }
            if ch == '~' && self.try_consume_nested_sigil_in_interp(buf) {
                prev_was_ident = false;
                continue;
            }
            self.advance_char();
            buf.push(ch);
            prev_was_ident = is_ident_continue(ch);
        }

        self.push_error(format!("unterminated interpolation in {label}"), outer_start);
        false
    }

    fn consume_char_literal_in_interp(&mut self, buf: &mut String) -> bool {
        let Some(next_byte) = self.peek_byte_at(1) else {
            return false;
        };
        if next_byte == b'\\' {
            self.advance_char();
            buf.push('?');
            if let Some(esc) = self.advance_char() {
                buf.push(esc);
            }
            if let Some(ch) = self.advance_char() {
                buf.push(ch);
            }
            return true;
        }
        if matches!(next_byte, b'{' | b'}' | b'"' | b'\'') {
            self.advance_char();
            buf.push('?');
            if let Some(ch) = self.advance_char() {
                buf.push(ch);
            }
            return true;
        }
        false
    }

    fn try_consume_nested_quoted_in_interp(&mut self, buf: &mut String) -> bool {
        let start = self.mark();
        if self.starts_with("\"\"\"") {
            self.advance_n(3);
            buf.push_str("\"\"\"");
            self.copy_nested_heredoc_in_interp(buf, '"', QuoteMode::Interpolated, start);
            return true;
        }
        if self.peek_byte() == Some(b'"') {
            self.advance_char();
            buf.push('"');
            self.copy_nested_delimited_in_interp(buf, '"', QuoteMode::Interpolated, start);
            return true;
        }
        if self.starts_with("'''") {
            self.advance_n(3);
            buf.push_str("'''");
            self.copy_nested_heredoc_in_interp(buf, '\'', QuoteMode::Interpolated, start);
            return true;
        }
        if self.peek_byte() == Some(b'\'') {
            self.advance_char();
            buf.push('\'');
            self.copy_nested_delimited_in_interp(buf, '\'', QuoteMode::Interpolated, start);
            return true;
        }
        false
    }

    fn try_consume_nested_sigil_in_interp(&mut self, buf: &mut String) -> bool {
        let Some(name_byte) = self.peek_byte_at(1) else {
            return false;
        };
        if !name_byte.is_ascii_alphabetic() {
            return false;
        }
        let Some(delim) = self.sigil_delim_at(2) else {
            return false;
        };

        let start = self.mark();
        let mode =
            if name_byte.is_ascii_uppercase() { QuoteMode::Raw } else { QuoteMode::Interpolated };
        if let Some(tilde) = self.advance_char() {
            buf.push(tilde);
        }
        if let Some(name) = self.advance_char() {
            buf.push(name);
        }

        match delim {
            SigilDelim::Triple(quote) => {
                let triplet = if quote == '"' { "\"\"\"" } else { "'''" };
                self.advance_n(3);
                buf.push_str(triplet);
                self.copy_nested_heredoc_in_interp(buf, quote, mode, start);
            }
            SigilDelim::Single(open) => {
                if let Some(open_ch) = self.advance_char() {
                    buf.push(open_ch);
                }
                let close = sigil_close_delim(open);
                self.copy_nested_delimited_in_interp(buf, close, mode, start);
            }
        }
        true
    }

    fn copy_nested_delimited_in_interp(
        &mut self,
        buf: &mut String,
        close: char,
        mode: QuoteMode,
        start: (usize, usize, usize),
    ) {
        while let Some(ch) = self.peek_char() {
            if ch == close {
                self.advance_char();
                buf.push(ch);
                return;
            }
            if ch == '\\' {
                self.advance_char();
                buf.push('\\');
                if let Some(esc) = self.advance_char() {
                    buf.push(esc);
                }
                continue;
            }
            if mode == QuoteMode::Interpolated && self.starts_with("#{") {
                if !self.consume_interpolation(buf, start, "nested literal") {
                    return;
                }
                continue;
            }
            self.advance_char();
            buf.push(ch);
        }
    }

    fn copy_nested_heredoc_in_interp(
        &mut self,
        buf: &mut String,
        quote: char,
        mode: QuoteMode,
        start: (usize, usize, usize),
    ) {
        let close_triplet = if quote == '"' { "\"\"\"" } else { "'''" };
        let escaped_triplet = if quote == '"' { "\\\"\"\"" } else { "\\'''" };
        while let Some(ch) = self.peek_char() {
            if self.starts_with(close_triplet) {
                self.advance_n(3);
                buf.push_str(close_triplet);
                return;
            }
            if mode == QuoteMode::Raw && self.starts_with(escaped_triplet) {
                self.advance_n(4);
                buf.push_str(escaped_triplet);
                continue;
            }
            if ch == '\\' {
                self.advance_char();
                buf.push('\\');
                if let Some(esc) = self.advance_char() {
                    buf.push(esc);
                }
                continue;
            }
            if mode == QuoteMode::Interpolated && self.starts_with("#{") {
                if !self.consume_interpolation(buf, start, "nested heredoc") {
                    return;
                }
                continue;
            }
            self.advance_char();
            buf.push(ch);
        }
    }

    fn try_scan_atom(&mut self) -> bool {
        let Some(next) = self.peek_byte_at(1) else {
            return false;
        };
        if next == b':' {
            return false;
        }

        let start = self.mark();
        if next == b'"' {
            self.advance_n(2);
            if let Some(content) =
                self.scan_delimited('"', QuoteMode::Interpolated, start, "quoted atom")
            {
                self.emit(TokenKind::Atom(content), start);
            }
            return true;
        }
        if next == b'\'' {
            self.advance_n(2);
            if let Some(content) =
                self.scan_delimited('\'', QuoteMode::Interpolated, start, "quoted atom")
            {
                self.emit(TokenKind::Atom(content), start);
            }
            return true;
        }

        let Some(next_ch) = self.src.get(self.pos.saturating_add(1)..).and_then(|s| s.chars().next())
        else {
            return false;
        };
        if !is_atom_start(next_ch) {
            return false;
        }

        self.advance_char();
        let name_start = self.pos;
        self.consume_atom_segment();
        self.consume_trailing_sigil_mark();

        let name = self.src.get(name_start..self.pos).unwrap_or("").to_owned();
        self.emit(TokenKind::Atom(name), start);
        true
    }

    fn consume_atom_segment(&mut self) {
        while let Some(ch) = self.peek_char() {
            if is_atom_continue(ch) {
                self.advance_char();
            } else {
                break;
            }
        }
    }

    fn scan_number(&mut self) {
        let start = self.mark();
        let start_byte = self.pos;

        if self.peek_byte() == Some(b'0') {
            if self.peek_byte_at(1) == Some(b'x')
                && matches!(self.peek_byte_at(2), Some(b) if b.is_ascii_hexdigit())
            {
                self.advance_n(2);
                self.consume_digits(|b| b.is_ascii_hexdigit());
                let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
                self.emit(TokenKind::IntLit(raw), start);
                return;
            }
            if self.peek_byte_at(1) == Some(b'b')
                && matches!(self.peek_byte_at(2), Some(b'0' | b'1'))
            {
                self.advance_n(2);
                self.consume_digits(|b| matches!(b, b'0' | b'1'));
                let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
                self.emit(TokenKind::IntLit(raw), start);
                return;
            }
            if self.peek_byte_at(1) == Some(b'o')
                && matches!(self.peek_byte_at(2), Some(b'0'..=b'7'))
            {
                self.advance_n(2);
                self.consume_digits(|b| matches!(b, b'0'..=b'7'));
                let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
                self.emit(TokenKind::IntLit(raw), start);
                return;
            }
        }

        self.consume_digits(|b| b.is_ascii_digit());

        let is_float = self.peek_byte() == Some(b'.')
            && matches!(self.peek_byte_at(1), Some(b) if b.is_ascii_digit());
        if is_float {
            self.advance_char();
            self.consume_digits(|b| b.is_ascii_digit());
            self.consume_float_exponent();
            let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
            self.emit(TokenKind::FloatLit(raw), start);
        } else {
            let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
            self.emit(TokenKind::IntLit(raw), start);
        }
    }

    fn consume_digits(&mut self, is_digit: fn(u8) -> bool) {
        while let Some(b) = self.peek_byte() {
            if is_digit(b) || b == b'_' {
                self.advance_char();
            } else {
                break;
            }
        }
    }

    fn consume_float_exponent(&mut self) {
        if !matches!(self.peek_byte(), Some(b'e' | b'E')) {
            return;
        }
        let mut lookahead = 1usize;
        if matches!(self.peek_byte_at(lookahead), Some(b'+' | b'-')) {
            lookahead += 1;
        }
        if !matches!(self.peek_byte_at(lookahead), Some(b) if b.is_ascii_digit()) {
            return;
        }
        self.advance_n(lookahead);
        self.consume_digits(|b| b.is_ascii_digit());
    }

    fn scan_alias(&mut self) {
        let start = self.mark();
        let start_byte = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.advance_char();
            } else {
                break;
            }
        }
        let raw = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();
        self.emit(TokenKind::Alias(raw), start);
    }

    fn scan_ident_or_keyword(&mut self) {
        let start = self.mark();
        let start_byte = self.pos;
        while let Some(ch) = self.peek_char() {
            if is_ident_continue(ch) {
                self.advance_char();
            } else {
                break;
            }
        }
        self.consume_trailing_sigil_mark();
        let word = self.src.get(start_byte..self.pos).unwrap_or("").to_owned();

        if self.is_kw_key_colon() {
            self.advance_char();
            self.emit(TokenKind::KwKey(word), start);
            return;
        }
        if is_keyword(&word) {
            self.emit(TokenKind::Keyword(word), start);
        } else {
            self.emit(TokenKind::Ident(word), start);
        }
    }

    fn consume_trailing_sigil_mark(&mut self) {
        match self.peek_byte() {
            Some(b'?') => {
                self.advance_char();
            }
            Some(b'!') if self.peek_byte_at(1) != Some(b'=') => {
                self.advance_char();
            }
            _ => {}
        }
    }

    fn is_kw_key_colon(&self) -> bool {
        if self.peek_byte() != Some(b':') {
            return false;
        }
        let after = self.peek_byte_at(1);
        if after == Some(b':') {
            return false;
        }
        matches!(after, None | Some(b' ' | b'\t' | b'\r' | b'\n'))
    }

    fn try_scan_operator(&mut self) -> bool {
        const OPS: &[&str] = &[
            // 4-char
            "..//", // 3-char
            "===", "!==", "<<<", ">>>", "...", "<|>", // 2-char
            "|>", "->", "<-", "\\\\", "::", "<>", "++", "--", "==", "!=", "<=", ">=", "&&", "||",
            "=~", "..", "//", "=>", "~>", "<~", "<<", ">>", // 1-char
            "+", "-", "*", "/", "=", "&", "@", ".", ":", "!", "<", ">", "|", "^", "~", "?",
        ];

        for &op in OPS {
            if self.starts_with(op) {
                let start = self.mark();
                self.advance_n(op.len());
                self.emit(TokenKind::Op(op.to_owned()), start);
                return true;
            }
        }
        false
    }

    fn try_scan_delimiter(&mut self, ch: char) -> bool {
        let kind = match ch {
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '%' => TokenKind::Percent,
            ',' => TokenKind::Comma,
            ';' => TokenKind::Semi,
            _ => return false,
        };
        let start = self.mark();
        self.advance_char();
        self.emit(kind, start);
        true
    }
}

fn sigil_close_delim(open: char) -> char {
    match open {
        '(' => ')',
        '[' => ']',
        '{' => '}',
        '<' => '>',
        other => other,
    }
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_ascii_lowercase() || (!ch.is_ascii() && ch.is_alphabetic() && !ch.is_uppercase())
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphanumeric() || (!ch.is_ascii() && ch.is_alphanumeric())
}

fn is_atom_start(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphabetic() || (!ch.is_ascii() && ch.is_alphabetic())
}

fn is_atom_continue(ch: char) -> bool {
    ch == '@' || is_ident_continue(ch)
}

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "defmodule"
            | "def"
            | "defp"
            | "defmacro"
            | "defmacrop"
            | "defguard"
            | "defguardp"
            | "defdelegate"
            | "defstruct"
            | "defprotocol"
            | "defimpl"
            | "do"
            | "end"
            | "when"
            | "case"
            | "cond"
            | "with"
            | "if"
            | "unless"
            | "try"
            | "rescue"
            | "catch"
            | "after"
            | "else"
            | "receive"
            | "for"
            | "fn"
            | "in"
            | "and"
            | "or"
            | "not"
            | "true"
            | "false"
            | "nil"
            | "quote"
            | "unquote"
    )
}

fn finalize_heredoc(buf: &mut String, has_opening_newline: bool) -> String {
    if !has_opening_newline {
        return std::mem::take(buf);
    }

    let indent_start = buf.rfind('\n').map_or(0, |idx| idx + 1);
    let tail = buf.get(indent_start..).unwrap_or("");
    if tail.is_empty() || !tail.bytes().all(|b| b == b' ' || b == b'\t') {
        return std::mem::take(buf);
    }

    let indent_len = tail.len();
    buf.truncate(indent_start);

    let mut out = String::with_capacity(buf.len());
    for segment in buf.split_inclusive('\n') {
        let mut skipped = 0usize;
        let mut byte_idx = 0usize;
        for ch in segment.chars() {
            if skipped >= indent_len {
                break;
            }
            if ch == ' ' || ch == '\t' {
                skipped += 1;
                byte_idx += ch.len_utf8();
            } else {
                break;
            }
        }
        if let Some(rest) = segment.get(byte_idx..) {
            out.push_str(rest);
        }
    }
    out
}
}

pub mod parser {
// Recursive-descent parser turning Elixir tokens into an [`ElixirAst`].

use super::types::{
    token_display, Attr, Call, Clause, ElixirAst, FuncDef, ModuleDef, ParseError, Span, Token,
    TokenKind,
};

/// Parses a slice of tokens produced by the Elixir lexer into an [`ElixirAst`].
///
/// Lexical errors are preserved verbatim in [`ElixirAst::errors`]. Malformed
/// or truncated input never panics; structural errors are recorded as
/// [`ParseError`] entries and parsing advances safely.
pub fn parse_tokens(file_path: &str, tokens: &[Token], lex_errors: Vec<ParseError>) -> ElixirAst {
    let mut ast = ElixirAst {
        file_path: file_path.to_string(),
        modules: Vec::new(),
        top_level_funcs: Vec::new(),
        top_level_calls: Vec::new(),
        top_level_clauses: Vec::new(),
        attrs: Vec::new(),
        errors: lex_errors,
    };

    let mut parser = Parser { errors: Vec::new() };
    let end_idx = trim_eof(tokens);
    let slice = tokens.get(..end_idx).unwrap_or(tokens);

    parser.parse_items(
        slice,
        Scope {
            modules: Some(&mut ast.modules),
            funcs: Some(&mut ast.top_level_funcs),
            attrs: Some(&mut ast.attrs),
            calls: &mut ast.top_level_calls,
            clauses: &mut ast.top_level_clauses,
            func_extras: None,
        },
    );

    ast.errors.extend(parser.errors);
    ast
}

struct Parser {
    errors: Vec<ParseError>,
}

struct FuncExtras {
    rescues: Vec<Clause>,
    catches: Vec<Clause>,
    else_clauses: Vec<Clause>,
}

struct Scope<'a> {
    modules: Option<&'a mut Vec<ModuleDef>>,
    funcs: Option<&'a mut Vec<FuncDef>>,
    attrs: Option<&'a mut Vec<Attr>>,
    calls: &'a mut Vec<Call>,
    clauses: &'a mut Vec<Clause>,
    func_extras: Option<&'a mut FuncExtras>,
}

struct BlockSection<'a> {
    kind: &'a str,
    tokens: &'a [Token],
}

impl Parser {
    fn push_error(&mut self, message: impl Into<String>, span: Span) {
        let msg = message.into();
        let duplicate = self
            .errors
            .iter()
            .any(|e| e.message == msg && e.span.start_byte == span.start_byte);
        if !duplicate {
            self.errors.push(ParseError { message: msg, span });
        }
    }

    fn parse_items(&mut self, tokens: &[Token], mut scope: Scope<'_>) {
        let mut i = 0;
        let len = tokens.len();

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };

            match &tok.kind {
                TokenKind::Newline | TokenKind::Semi | TokenKind::Eof => {
                    i += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    self.push_error(
                        format!("unexpected closing '{}'", token_display(&tok.kind)),
                        tok.span,
                    );
                    i += 1;
                }
                TokenKind::Keyword(kw) if kw == "end" && !prev_is_dot(tokens, i) => {
                    self.push_error("unexpected 'end' without matching 'do' or 'fn'", tok.span);
                    i += 1;
                }
                // Module attribute definitions at module or top level.
                TokenKind::Op(op) if op == "@" && scope.attrs.is_some() => {
                    let (attr_opt, value_slice, next_i, scan_value) =
                        self.parse_attr(tokens, i);
                    if let Some(attr) = attr_opt {
                        if let Some(attrs) = scope.attrs.as_deref_mut() {
                            attrs.push(attr);
                        }
                    }
                    if scan_value && !value_slice.is_empty() {
                        self.scan_expr(value_slice, &mut scope);
                    }
                    i = next_i.max(i + 1);
                }
                // `defmodule Foo.Bar do ... end`
                _ if is_defmodule_at(tokens, i) => {
                    let (module_opt, next_i) = self.parse_module(tokens, i, &mut scope);
                    if let Some(module) = module_opt {
                        if let Some(modules) = scope.modules.as_deref_mut() {
                            modules.push(module);
                        }
                    }
                    i = next_i.max(i + 1);
                }
                // `def`, `defp`, `defmacro`, `defmacrop`, `defguard`, `defguardp`, `defdelegate`
                _ if scope.funcs.is_some() && is_func_def_at(tokens, i) => {
                    let (func_opt, next_i) = self.parse_func_def(tokens, i, scope.clauses);
                    if let Some(func) = func_opt {
                        if let Some(funcs) = scope.funcs.as_deref_mut() {
                            funcs.push(func);
                        }
                    }
                    i = next_i.max(i + 1);
                }
                // Control blocks (`try`, `case`, `cond`, `with`, `if`, `unless`, `receive`, `for`)
                _ if is_control_keyword_at(tokens, i) => {
                    let next_i = self.parse_control_block(tokens, i, &mut scope);
                    i = next_i.max(i + 1);
                }
                // `fn ... -> ... end`
                _ if is_fn_keyword_at(tokens, i) => {
                    let next_i = self.parse_fn_block(tokens, i, &mut scope);
                    i = next_i.max(i + 1);
                }
                // Delimited groups — check balanced closing delimiters and recurse inside.
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    let (inner, next_i) = self.consume_delimited(tokens, i);
                    self.scan_expr(inner, &mut scope);
                    i = next_i.max(i + 1);
                }
                // Calls, pipelines, and everything else.
                _ => {
                    let next_i = self.parse_expr_step(tokens, i, &mut scope);
                    i = next_i.max(i + 1);
                }
            }
        }
    }

    fn scan_expr(&mut self, tokens: &[Token], scope: &mut Scope<'_>) {
        let mut i = 0;
        let len = tokens.len();

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };

            match &tok.kind {
                TokenKind::Newline | TokenKind::Semi | TokenKind::Eof => {
                    i += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    self.push_error(
                        format!("unexpected closing '{}'", token_display(&tok.kind)),
                        tok.span,
                    );
                    i += 1;
                }
                TokenKind::Keyword(kw) if kw == "end" && !prev_is_dot(tokens, i) => {
                    self.push_error("unexpected 'end' without matching 'do' or 'fn'", tok.span);
                    i += 1;
                }
                _ if is_control_keyword_at(tokens, i) => {
                    let next_i = self.parse_control_block(tokens, i, scope);
                    i = next_i.max(i + 1);
                }
                _ if is_fn_keyword_at(tokens, i) => {
                    let next_i = self.parse_fn_block(tokens, i, scope);
                    i = next_i.max(i + 1);
                }
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    let (inner, next_i) = self.consume_delimited(tokens, i);
                    self.scan_expr(inner, scope);
                    i = next_i.max(i + 1);
                }
                _ => {
                    let next_i = self.parse_expr_step(tokens, i, scope);
                    i = next_i.max(i + 1);
                }
            }
        }
    }

    /// Parses a single expression item starting at `i` (remote call, local call,
    /// pipeline RHS call, parenless keyword call, or lone `do ... end` block).
    fn parse_expr_step(&mut self, tokens: &[Token], i: usize, scope: &mut Scope<'_>) -> usize {
        let Some(tok) = tokens.get(i) else {
            return i + 1;
        };

        // Pipeline operator `|>` introduces a call on its right-hand side.
        if matches!(&tok.kind, TokenKind::Op(op) if op == "|>") {
            let rhs = skip_newlines(tokens, i + 1);
            if rhs < tokens.len() {
                return self.parse_pipe_rhs(tokens, rhs, scope);
            }
            return rhs.max(i + 1);
        }

        // Attribute read inside an expression (e.g. `@flag` or `@mod.call()`):
        // skip `@` and its name so `@ident` isn't mistaken for anything else.
        if matches!(&tok.kind, TokenKind::Op(op) if op == "@") {
            if let Some(next_tok) = tokens.get(i + 1) {
                if matches!(
                    &next_tok.kind,
                    TokenKind::Ident(_) | TokenKind::Keyword(_) | TokenKind::Alias(_)
                ) {
                    return i + 2;
                }
            }
            return i + 1;
        }

        // Remote call starting with `Alias.Sub.fun` or `:atom.fun` or `ident.fun(...)`.
        if let Some((receiver, name, name_idx, is_alias_or_atom_recv)) =
            try_match_remote_target(tokens, i)
        {
            if !prev_is_dot(tokens, i) {
                let after_name = name_idx + 1;
                let has_parens = matches!(
                    tokens.get(after_name).map(|t| &t.kind),
                    Some(TokenKind::LParen)
                );
                let is_capture_arity = is_function_capture_arity(tokens, after_name);

                if has_parens {
                    return self.parse_call_with_parens(
                        tokens,
                        i,
                        after_name,
                        Some(receiver),
                        name,
                        scope,
                    );
                }

                if is_alias_or_atom_recv && !is_capture_arity {
                    let arg_start = after_name;
                    if let Some(next_tok) = tokens.get(arg_start) {
                        if matches!(&next_tok.kind, TokenKind::Keyword(k) if k == "do") {
                            let call_span = tok.span;
                            let (body_sections, next_i) =
                                self.consume_do_end_sections(tokens, arg_start, "do");
                            let end_span = tokens
                                .get(next_i.saturating_sub(1))
                                .map(|t| t.span)
                                .unwrap_or(call_span);
                            scope.calls.push(Call {
                                receiver: Some(receiver),
                                name,
                                args_raw: Vec::new(),
                                has_do_block: true,
                                span: merge_span(call_span, end_span),
                            });
                            self.parse_sections(&body_sections, scope);
                            return next_i;
                        }
                        if is_parenless_arg_start(&next_tok.kind) {
                            return self.parse_parenless_call(
                                tokens,
                                i,
                                arg_start,
                                Some(receiver),
                                name,
                                scope,
                            );
                        }
                    }
                }
            }
        }

        // Local call with parentheses: `fun(...)`
        if !prev_is_dot(tokens, i) && !prev_is_at(tokens, i) {
            if let Some(name) = as_local_call_name(&tok.kind) {
                let after_name = i + 1;
                if matches!(
                    tokens.get(after_name).map(|t| &t.kind),
                    Some(TokenKind::LParen)
                ) && !is_control_word(&name)
                {
                    return self.parse_call_with_parens(
                        tokens, i, after_name, None, name, scope,
                    );
                }

                // Parenless keyword call (`use`, `import`, `alias`, `require`, `raise`, ...).
                if is_parenless_keyword_call(&name) && !is_function_capture_arity(tokens, after_name)
                {
                    // Avoid treating keyword-list-like or assignment target `send = 1` as a call.
                    let is_assign = matches!(
                        tokens.get(after_name).map(|t| &t.kind),
                        Some(TokenKind::Op(op)) if op == "="
                    );
                    if !is_assign {
                        return self.parse_parenless_call(
                            tokens, i, after_name, None, name, scope,
                        );
                    }
                }
            }
        }

        // Stray `do ... end` (e.g. from an unrecognized macro invocation).
        if matches!(&tok.kind, TokenKind::Keyword(k) if k == "do") && !prev_is_dot(tokens, i) {
            let (sections, next_i) = self.consume_do_end_sections(tokens, i, "do");
            self.parse_sections(&sections, scope);
            return next_i;
        }

        // Keep advancing cleanly.
        i + 1
    }

    fn parse_pipe_rhs(&mut self, tokens: &[Token], rhs: usize, scope: &mut Scope<'_>) -> usize {
        let Some(tok) = tokens.get(rhs) else {
            return rhs + 1;
        };

        // Remote call on RHS of `|>`: `Mod.fun(args)` or `Mod.fun` or `:erlang.term_to_binary`
        if let Some((receiver, name, name_idx, _)) = try_match_remote_target(tokens, rhs) {
            let after_name = name_idx + 1;
            if matches!(
                tokens.get(after_name).map(|t| &t.kind),
                Some(TokenKind::LParen)
            ) {
                return self.parse_call_with_parens(
                    tokens,
                    rhs,
                    after_name,
                    Some(receiver),
                    name,
                    scope,
                );
            }
            if is_parenless_arg_start_opt(tokens.get(after_name)) {
                return self.parse_parenless_call(
                    tokens,
                    rhs,
                    after_name,
                    Some(receiver),
                    name,
                    scope,
                );
            }
            let end_span = tokens.get(name_idx).map(|t| t.span).unwrap_or(tok.span);
            scope.calls.push(Call {
                receiver: Some(receiver),
                name,
                args_raw: Vec::new(),
                has_do_block: false,
                span: merge_span(tok.span, end_span),
            });
            return after_name;
        }

        // Local call on RHS of `|>`: `fun(args)` or `fun`
        if let TokenKind::Ident(name) = &tok.kind {
            let after_name = rhs + 1;
            if matches!(
                tokens.get(after_name).map(|t| &t.kind),
                Some(TokenKind::LParen)
            ) {
                return self.parse_call_with_parens(
                    tokens,
                    rhs,
                    after_name,
                    None,
                    name.clone(),
                    scope,
                );
            }
            if is_parenless_keyword_call(name)
                && is_parenless_arg_start_opt(tokens.get(after_name))
            {
                return self.parse_parenless_call(
                    tokens,
                    rhs,
                    after_name,
                    None,
                    name.clone(),
                    scope,
                );
            }
            scope.calls.push(Call {
                receiver: None,
                name: name.clone(),
                args_raw: Vec::new(),
                has_do_block: false,
                span: tok.span,
            });
            return after_name;
        }

        // Control or fn block on RHS of `|>` (for example `x |> case do ... end`).
        if is_control_keyword_at(tokens, rhs) {
            return self.parse_control_block(tokens, rhs, scope);
        }
        if is_fn_keyword_at(tokens, rhs) {
            return self.parse_fn_block(tokens, rhs, scope);
        }

        // Fall back to regular expression parsing (e.g. `|> fn x -> ... end.()`).
        self.parse_expr_step(tokens, rhs, scope)
    }

    fn parse_call_with_parens(
        &mut self,
        tokens: &[Token],
        start_idx: usize,
        lparen_idx: usize,
        receiver: Option<String>,
        name: String,
        scope: &mut Scope<'_>,
    ) -> usize {
        let start_span = tokens.get(start_idx).map(|t| t.span).unwrap_or_default();
        let (inner, after_rparen) = self.consume_delimited(tokens, lparen_idx);
        let arg_slices = split_top_level_commas(inner);
        let mut args_raw = Vec::new();
        let mut has_do_block = false;
        let mut inline_sections: Vec<BlockSection<'_>> = Vec::new();

        for arg in &arg_slices {
            if let Some((sec_kind, sec_tokens)) = extract_inline_block_kw(arg) {
                if sec_kind == "do" {
                    has_do_block = true;
                }
                inline_sections.push(BlockSection {
                    kind: sec_kind,
                    tokens: sec_tokens,
                });
            } else {
                let text = format_tokens(arg);
                if !text.is_empty() {
                    args_raw.push(text);
                }
            }
        }

        let mut next_i = after_rparen;
        let mut end_span = tokens
            .get(after_rparen.saturating_sub(1))
            .map(|t| t.span)
            .unwrap_or(start_span);

        // Check for trailing `do ... end` or `, do: ...`.
        if matches!(
            tokens.get(next_i).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "do"
        ) {
            has_do_block = true;
            let (sections, after_block) = self.consume_do_end_sections(tokens, next_i, "do");
            end_span = tokens
                .get(after_block.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
            scope.calls.push(Call {
                receiver,
                name,
                args_raw,
                has_do_block,
                span: merge_span(start_span, end_span),
            });
            for arg in &arg_slices {
                if extract_inline_block_kw(arg).is_none() {
                    self.scan_expr(arg, scope);
                }
            }
            for sec in &inline_sections {
                self.parse_section(sec.kind, sec.tokens, scope);
            }
            self.parse_sections(&sections, scope);
            return after_block;
        }

        if let Some((_after_comma_kw, kw_sections, consumed_end)) =
            try_consume_inline_do_sections(tokens, next_i)
        {
            has_do_block = true;
            next_i = consumed_end;
            end_span = tokens
                .get(next_i.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
            scope.calls.push(Call {
                receiver,
                name,
                args_raw,
                has_do_block,
                span: merge_span(start_span, end_span),
            });
            for arg in &arg_slices {
                if extract_inline_block_kw(arg).is_none() {
                    self.scan_expr(arg, scope);
                }
            }
            for sec in &inline_sections {
                self.parse_section(sec.kind, sec.tokens, scope);
            }
            self.parse_sections(&kw_sections, scope);
            return next_i;
        }

        scope.calls.push(Call {
            receiver,
            name,
            args_raw,
            has_do_block,
            span: merge_span(start_span, end_span),
        });

        for arg in &arg_slices {
            if extract_inline_block_kw(arg).is_none() {
                self.scan_expr(arg, scope);
            }
        }
        for sec in &inline_sections {
            self.parse_section(sec.kind, sec.tokens, scope);
        }

        next_i
    }

    fn parse_parenless_call(
        &mut self,
        tokens: &[Token],
        start_idx: usize,
        arg_start: usize,
        receiver: Option<String>,
        name: String,
        scope: &mut Scope<'_>,
    ) -> usize {
        let start_span = tokens.get(start_idx).map(|t| t.span).unwrap_or_default();
        let arg_end = self.find_parenless_call_arg_end(tokens, arg_start);
        let arg_tokens = tokens.get(arg_start..arg_end).unwrap_or(&[]);
        let arg_slices = split_top_level_commas(arg_tokens);
        let args_raw: Vec<String> = arg_slices
            .iter()
            .map(|s| format_tokens(s))
            .filter(|s| !s.is_empty())
            .collect();

        let mut next_i = arg_end;
        let mut has_do_block = false;
        let mut end_span = tokens
            .get(arg_end.saturating_sub(1))
            .map(|t| t.span)
            .unwrap_or(start_span);

        if matches!(
            tokens.get(next_i).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "do"
        ) {
            has_do_block = true;
            let (sections, after_block) = self.consume_do_end_sections(tokens, next_i, "do");
            end_span = tokens
                .get(after_block.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
            scope.calls.push(Call {
                receiver,
                name,
                args_raw,
                has_do_block,
                span: merge_span(start_span, end_span),
            });
            for arg in &arg_slices {
                self.scan_expr(arg, scope);
            }
            self.parse_sections(&sections, scope);
            return after_block;
        }

        if let Some((_first_kw, kw_sections, consumed_end)) =
            try_consume_inline_do_sections(tokens, next_i)
        {
            has_do_block = true;
            next_i = consumed_end;
            end_span = tokens
                .get(next_i.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
            scope.calls.push(Call {
                receiver,
                name,
                args_raw,
                has_do_block,
                span: merge_span(start_span, end_span),
            });
            for arg in &arg_slices {
                self.scan_expr(arg, scope);
            }
            self.parse_sections(&kw_sections, scope);
            return next_i;
        }

        scope.calls.push(Call {
            receiver,
            name,
            args_raw,
            has_do_block,
            span: merge_span(start_span, end_span),
        });
        for arg in &arg_slices {
            self.scan_expr(arg, scope);
        }

        next_i
    }

    fn find_parenless_call_arg_end(&self, tokens: &[Token], start: usize) -> usize {
        let mut i = start;
        let len = tokens.len();
        let mut paren_depth: usize = 0;
        let mut block_depth: usize = 0;

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };

            if paren_depth == 0 && block_depth == 0 {
                match &tok.kind {
                    TokenKind::Newline
                        if !prev_is_continuation(tokens, i)
                            && !next_is_leading_continuation(tokens, i) =>
                    {
                        return i;
                    }
                    TokenKind::Semi
                    | TokenKind::RParen
                    | TokenKind::RBracket
                    | TokenKind::RBrace
                    | TokenKind::Eof => {
                        return i;
                    }
                    TokenKind::Keyword(kw)
                        if matches!(
                            kw.as_str(),
                            "do" | "end" | "rescue" | "catch" | "after" | "else"
                        ) && !prev_is_dot(tokens, i) =>
                    {
                        return i;
                    }
                    TokenKind::Comma if comma_precedes_inline_block_kw(tokens, i) => {
                        return i;
                    }
                    // Pipeline ends the current parenless call's argument list.
                    TokenKind::Op(op) if op == "|>" => {
                        return i;
                    }
                    _ => {}
                }
            }

            match &tok.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    paren_depth += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                TokenKind::Keyword(kw)
                    if paren_depth == 0
                        && (kw == "do" || kw == "fn")
                        && !prev_is_dot(tokens, i) =>
                {
                    block_depth += 1;
                }
                TokenKind::Keyword(kw)
                    if paren_depth == 0 && kw == "end" && !prev_is_dot(tokens, i) =>
                {
                    block_depth = block_depth.saturating_sub(1);
                }
                _ => {}
            }

            i += 1;
        }

        i
    }

    /// Parses `@name <value>`. Returns `(attr, value_slice, next_idx, should_scan_value)`.
    fn parse_attr<'a>(
        &mut self,
        tokens: &'a [Token],
        at_idx: usize,
    ) -> (Option<Attr>, &'a [Token], usize, bool) {
        let at_span = tokens.get(at_idx).map(|t| t.span).unwrap_or_default();
        let Some(name_tok) = tokens.get(at_idx + 1) else {
            self.push_error("expected attribute name after '@'", at_span);
            return (None, &[], at_idx + 1, false);
        };

        let attr_name = match &name_tok.kind {
            TokenKind::Ident(s) | TokenKind::Keyword(s) | TokenKind::Alias(s) => s.clone(),
            _ => {
                self.push_error("expected attribute name after '@'", name_tok.span);
                return (None, &[], at_idx + 1, false);
            }
        };

        let val_start = at_idx + 2;
        let val_end = find_attr_value_end(tokens, val_start);
        let value_slice = tokens.get(val_start..val_end).unwrap_or(&[]);
        let raw_value = format_tokens(value_slice);
        let end_span = tokens
            .get(val_end.saturating_sub(1))
            .map(|t| t.span)
            .unwrap_or(name_tok.span);

        let attr = Attr {
            name: attr_name.clone(),
            raw_value,
            span: merge_span(at_span, end_span),
        };

        // Never parse docstrings, heredocs, typespecs, or metadata attrs as code calls/clauses.
        let skip_scan = is_non_code_attr(&attr_name);
        (Some(attr), value_slice, val_end, !skip_scan)
    }

    fn parse_module(
        &mut self,
        tokens: &[Token],
        kw_idx: usize,
        parent_scope: &mut Scope<'_>,
    ) -> (Option<ModuleDef>, usize) {
        let start_span = tokens.get(kw_idx).map(|t| t.span).unwrap_or_default();
        let mut i = kw_idx + 1;

        // Collect dotted module name: `Foo.Bar.Baz`
        let mut name_parts = Vec::new();
        while let Some(tok) = tokens.get(i) {
            match &tok.kind {
                TokenKind::Alias(s) => {
                    name_parts.push(s.clone());
                    i += 1;
                    if matches!(
                        tokens.get(i).map(|t| &t.kind),
                        Some(TokenKind::Op(op)) if op == "."
                    ) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                TokenKind::Ident(s) => {
                    name_parts.push(s.clone());
                    i += 1;
                    if matches!(
                        tokens.get(i).map(|t| &t.kind),
                        Some(TokenKind::Op(op)) if op == "."
                    ) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                TokenKind::Atom(s) => {
                    name_parts.push(format!(":{s}"));
                    i += 1;
                    break;
                }
                _ => break,
            }
        }

        if name_parts.is_empty() {
            self.push_error("expected module name after 'defmodule'", start_span);
            return (None, kw_idx + 1);
        }

        let mod_name = name_parts.join(".");
        let mut module = ModuleDef {
            name: mod_name,
            span: start_span,
            attrs: Vec::new(),
            funcs: Vec::new(),
            calls: Vec::new(),
            clauses: Vec::new(),
            nested_modules: Vec::new(),
        };

        let mut next_i = i;
        // defimpl Protocol, for: Target do ... end (including list targets like `[Integer, Float]`)
        if matches!(tokens.get(kw_idx).map(|t| as_word(&t.kind)), Some(Some("defimpl")))
            && matches!(tokens.get(next_i).map(|t| &t.kind), Some(TokenKind::Comma))
        {
            let mut scan = skip_newlines(tokens, next_i + 1);
            if matches!(tokens.get(scan).map(|t| &t.kind), Some(TokenKind::KwKey(k)) if k == "for") {
                scan = skip_newlines(tokens, scan + 1);
                let mut bdepth: usize = 0;
                while let Some(t) = tokens.get(scan) {
                    match &t.kind {
                        TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => bdepth += 1,
                        TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                            bdepth = bdepth.saturating_sub(1);
                        }
                        TokenKind::Comma if bdepth == 0 => break,
                        TokenKind::Keyword(k) if bdepth == 0 && k == "do" => break,
                        TokenKind::Newline if bdepth == 0 => break,
                        _ => {}
                    }
                    scan += 1;
                }
                next_i = skip_newlines(tokens, scan);
            }
        }
        let body_sections: Vec<BlockSection<'_>>;

        if matches!(
            tokens.get(next_i).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "do"
        ) {
            let (sections, after_block) = self.consume_do_end_sections(tokens, next_i, "do");
            body_sections = sections;
            next_i = after_block;
        } else if let Some((_kw, sections, consumed_end)) =
            try_consume_inline_do_sections(tokens, next_i)
        {
            body_sections = sections;
            next_i = consumed_end;
        } else {
            self.push_error(
                format!("expected 'do' block for defmodule {}", module.name),
                start_span,
            );
            return (Some(module), next_i);
        }

        let end_span = tokens
            .get(next_i.saturating_sub(1))
            .map(|t| t.span)
            .unwrap_or(start_span);
        module.span = merge_span(start_span, end_span);

        if parent_scope.modules.is_some() {
            let mut mod_scope = Scope {
                modules: Some(&mut module.nested_modules),
                funcs: Some(&mut module.funcs),
                attrs: Some(&mut module.attrs),
                calls: &mut module.calls,
                clauses: &mut module.clauses,
                func_extras: None,
            };
            for sec in &body_sections {
                if sec.kind == "do" {
                    self.parse_items(sec.tokens, Scope {
                        modules: mod_scope.modules.as_deref_mut(),
                        funcs: mod_scope.funcs.as_deref_mut(),
                        attrs: mod_scope.attrs.as_deref_mut(),
                        calls: &mut *mod_scope.calls,
                        clauses: &mut *mod_scope.clauses,
                        func_extras: None,
                    });
                } else {
                    self.parse_section(sec.kind, sec.tokens, &mut mod_scope);
                }
            }
            (Some(module), next_i)
        } else {
            // `defmodule` inside a function body (rare, e.g. test helper or `quote`):
            // still parse its body into the enclosing scope so no calls/clauses are lost.
            for sec in &body_sections {
                self.parse_section(sec.kind, sec.tokens, parent_scope);
            }
            (None, next_i)
        }
    }

    fn parse_func_def(
        &mut self,
        tokens: &[Token],
        kw_idx: usize,
        enclosing_clauses: &mut Vec<Clause>,
    ) -> (Option<FuncDef>, usize) {
        let Some(kw_tok) = tokens.get(kw_idx) else {
            return (None, kw_idx + 1);
        };
        let kind = as_word(&kw_tok.kind).unwrap_or("def").to_string();
        let start_span = kw_tok.span;
        let mut i = kw_idx + 1;

        let Some(name_tok) = tokens.get(i) else {
            self.push_error(format!("expected function name after '{kind}'"), start_span);
            return (None, i);
        };

        let func_name = match &name_tok.kind {
            TokenKind::Ident(s) | TokenKind::Keyword(s) => {
                i += 1;
                s.clone()
            }
            TokenKind::Op(op) => {
                i += 1;
                op.clone()
            }
            _ => {
                self.push_error(
                    format!("expected function name after '{kind}'"),
                    name_tok.span,
                );
                return (None, kw_idx + 1);
            }
        };

        let mut args_raw = Vec::new();
        let mut inline_sections: Vec<BlockSection<'_>> = Vec::new();
        let mut arg_token_slices: Vec<&[Token]> = Vec::new();

        // Parse parameter list: parenthesized `(a, b)`, parenless `a, b`, or none.
        if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::LParen)) {
            let (inner, after_rparen) = self.consume_delimited(tokens, i);
            i = after_rparen;
            let raw_args = split_top_level_commas(inner);
            for arg in raw_args {
                if let Some((sec_kind, sec_tokens)) = extract_inline_block_kw(arg) {
                    inline_sections.push(BlockSection {
                        kind: sec_kind,
                        tokens: sec_tokens,
                    });
                } else {
                    let text = format_tokens(arg);
                    if !text.is_empty() {
                        args_raw.push(text);
                        arg_token_slices.push(arg);
                    }
                }
            }
        } else {
            // Check for parenless args before `when`, `do`, `, do:`, newline, etc.
            let p_end = find_parenless_func_header_args_end(tokens, i);
            if p_end > i {
                let p_tokens = tokens.get(i..p_end).unwrap_or(&[]);
                for arg in split_top_level_commas(p_tokens) {
                    if let Some((sec_kind, sec_tokens)) = extract_inline_block_kw(arg) {
                        inline_sections.push(BlockSection {
                            kind: sec_kind,
                            tokens: sec_tokens,
                        });
                    } else {
                        let text = format_tokens(arg);
                        if !text.is_empty() {
                            args_raw.push(text);
                            arg_token_slices.push(arg);
                        }
                    }
                }
                i = p_end;
            }
        }

        let arity = args_raw.len();

        // Optional `when <guard>` (allow newlines before `when` for multi-line signatures).
        let mut guard_raw = None;
        let guard_probe = skip_newlines(tokens, i);
        if matches!(
            tokens.get(guard_probe).map(|t| as_word(&t.kind)),
            Some(Some("when"))
        ) {
            i = guard_probe;
            let guard_start = i + 1;
            let guard_end = find_guard_end(tokens, guard_start);
            let guard_slice = tokens.get(guard_start..guard_end).unwrap_or(&[]);
            let g = format_tokens(guard_slice);
            if !g.is_empty() {
                guard_raw = Some(g);
            }
            i = guard_end;
        }

        let mut body_tokens: Vec<Token> = Vec::new();
        let mut body_sections: Vec<BlockSection<'_>> = inline_sections;
        let mut next_i = i;
        let mut end_span = tokens
            .get(i.saturating_sub(1))
            .map(|t| t.span)
            .unwrap_or(start_span);

        if matches!(
            tokens.get(next_i).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "do"
        ) {
            let do_idx = next_i;
            let (sections, after_block) = self.consume_do_end_sections(tokens, do_idx, "do");
            let raw_body_end = after_block.saturating_sub(1);
            let raw_body = if do_idx + 1 <= raw_body_end {
                let slice = tokens.get(do_idx + 1..raw_body_end).unwrap_or(&[]);
                // Only exclude trailing `end` if the block was actually closed by `end`.
                if matches!(
                    tokens.get(raw_body_end).map(|t| &t.kind),
                    Some(TokenKind::Keyword(k)) if k == "end"
                ) {
                    slice
                } else {
                    tokens.get(do_idx + 1..after_block).unwrap_or(&[])
                }
            } else {
                &[]
            };
            body_tokens = trim_edge_newlines(raw_body).to_vec();
            body_sections.extend(sections);
            next_i = after_block;
            end_span = tokens
                .get(next_i.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
        } else if let Some((_kw, sections, consumed_end)) =
            try_consume_inline_do_sections(tokens, next_i)
        {
            if let Some(first) = sections.first() {
                body_tokens = trim_edge_newlines(first.tokens).to_vec();
            }
            body_sections.extend(sections);
            next_i = consumed_end;
            end_span = tokens
                .get(next_i.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
        } else if !body_sections.is_empty() {
            // Parenthesized inline `def foo(a, do: expr)`.
            if let Some(first) = body_sections.first() {
                body_tokens = trim_edge_newlines(first.tokens).to_vec();
            }
        } else if kind == "defdelegate"
            && matches!(tokens.get(next_i).map(|t| &t.kind), Some(TokenKind::Comma))
        {
            // `defdelegate foo(a, b), to: Mod[, as: bar]`
            let del_start = next_i + 1;
            let del_end = find_inline_expr_end(tokens, del_start);
            let del_slice = tokens.get(del_start..del_end).unwrap_or(&[]);
            body_tokens = trim_edge_newlines(del_slice).to_vec();
            next_i = del_end;
            end_span = tokens
                .get(next_i.saturating_sub(1))
                .map(|t| t.span)
                .unwrap_or(end_span);
        }
        // Otherwise: header-only definition (e.g. default args header `def foo(a, b \\ 1)`).

        let body_text = format_tokens(&body_tokens);
        let mut func_calls = Vec::new();
        let mut func_extras = FuncExtras {
            rescues: Vec::new(),
            catches: Vec::new(),
            else_clauses: Vec::new(),
        };

        {
            let mut func_scope = Scope {
                modules: None,
                funcs: None,
                attrs: None,
                calls: &mut func_calls,
                clauses: enclosing_clauses,
                func_extras: Some(&mut func_extras),
            };
            // Scan default argument expressions if any (skipping plain patterns).
            for arg_slice in arg_token_slices {
                if arg_slice
                    .iter()
                    .any(|t| matches!(&t.kind, TokenKind::Op(op) if op == "\\\\"))
                {
                    self.scan_expr(arg_slice, &mut func_scope);
                }
            }
            self.parse_sections(&body_sections, &mut func_scope);
        }

        let func = FuncDef {
            kind,
            name: func_name,
            arity,
            args_raw,
            guard_raw,
            body_tokens,
            body_text,
            calls: func_calls,
            rescues: func_extras.rescues,
            catches: func_extras.catches,
            else_clauses: func_extras.else_clauses,
            span: merge_span(start_span, end_span),
        };

        (Some(func), next_i)
    }

    fn parse_control_block(
        &mut self,
        tokens: &[Token],
        kw_idx: usize,
        scope: &mut Scope<'_>,
    ) -> usize {
        let Some(kw_tok) = tokens.get(kw_idx) else {
            return kw_idx + 1;
        };
        let kw = as_word(&kw_tok.kind).unwrap_or("do");
        let default_section_kind = match kw {
            "case" => "case",
            "cond" => "cond",
            "receive" => "receive",
            "with" => "with",
            "try" => "do",
            "if" => "do",
            "unless" => "do",
            "for" => "do",
            _ => "do",
        };

        let header_start = kw_idx + 1;
        let header_end = find_control_header_end(tokens, header_start);
        let header_tokens = tokens.get(header_start..header_end).unwrap_or(&[]);

        // Handle parenthesized control call: `if(cond, do: a, else: b)` or `case(x, do: ...)`.
        if matches!(
            header_tokens.first().map(|t| &t.kind),
            Some(TokenKind::LParen)
        ) && header_end == header_start + 1
            || (matches!(
                header_tokens.first().map(|t| &t.kind),
                Some(TokenKind::LParen)
            ) && contains_top_level_inline_block_kw_in_parens(header_tokens))
        {
            let (inner, after_rparen) = self.consume_delimited(tokens, header_start);
            let parts = split_top_level_commas(inner);
            let mut inline_sections = Vec::new();
            for part in &parts {
                if let Some((sec_kind, sec_tokens)) = extract_inline_block_kw(part) {
                    let mapped_kind = if sec_kind == "do" {
                        default_section_kind
                    } else {
                        sec_kind
                    };
                    inline_sections.push(BlockSection {
                        kind: mapped_kind,
                        tokens: sec_tokens,
                    });
                } else {
                    self.scan_expr(part, scope);
                }
            }
            if !inline_sections.is_empty() {
                self.parse_sections(&inline_sections, scope);
                if matches!(
                    tokens.get(after_rparen).map(|t| &t.kind),
                    Some(TokenKind::Keyword(k)) if k == "do"
                ) {
                    let (sections, next_i) =
                        self.consume_do_end_sections(tokens, after_rparen, default_section_kind);
                    self.parse_sections(&sections, scope);
                    return next_i;
                }
                return after_rparen;
            }
            // No inline `do:` inside parens — fall through to normal `do ... end` handling.
            if matches!(
                tokens.get(after_rparen).map(|t| &t.kind),
                Some(TokenKind::Keyword(k)) if k == "do"
            ) {
                let (sections, next_i) =
                    self.consume_do_end_sections(tokens, after_rparen, default_section_kind);
                self.parse_sections(&sections, scope);
                return next_i;
            }
            if let Some((_k, sections, next_i)) =
                try_consume_inline_do_sections_with_default(
                    tokens,
                    after_rparen,
                    default_section_kind,
                )
            {
                self.parse_sections(&sections, scope);
                return next_i;
            }
            return after_rparen;
        }

        // Scan the condition / subject / generator header for calls & nested blocks.
        if !header_tokens.is_empty() {
            self.scan_expr(header_tokens, scope);
        }

        let mut next_i = header_end;
        if matches!(
            tokens.get(next_i).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "do"
        ) {
            let (sections, after_block) =
                self.consume_do_end_sections(tokens, next_i, default_section_kind);
            self.parse_sections(&sections, scope);
            next_i = after_block;
        } else if let Some((_k, sections, consumed_end)) =
            try_consume_inline_do_sections_with_default(tokens, next_i, default_section_kind)
        {
            self.parse_sections(&sections, scope);
            next_i = consumed_end;
        }

        next_i
    }

    fn parse_fn_block(&mut self, tokens: &[Token], fn_idx: usize, scope: &mut Scope<'_>) -> usize {
        let fn_span = tokens.get(fn_idx).map(|t| t.span).unwrap_or_default();
        let (body, next_i) = self.consume_fn_end_block(tokens, fn_idx, fn_span);
        self.parse_clause_section("fn", body, scope);
        next_i
    }

    fn parse_sections(&mut self, sections: &[BlockSection<'_>], scope: &mut Scope<'_>) {
        for sec in sections {
            self.parse_section(sec.kind, sec.tokens, scope);
        }
    }

    fn parse_section(&mut self, kind: &str, tokens: &[Token], scope: &mut Scope<'_>) {
        let candidate = unwrap_outer_parens(trim_edge_newlines(tokens));
        if is_clause_section_kind(kind) && has_top_level_arrow(candidate) {
            self.parse_clause_section(kind, candidate, scope);
        } else {
            self.scan_expr(tokens, scope);
        }
    }

    fn parse_clause_section(&mut self, kind: &str, tokens: &[Token], scope: &mut Scope<'_>) {
        let raw_clauses = split_clauses(tokens);
        if raw_clauses.is_empty() {
            self.scan_expr(tokens, scope);
            return;
        }

        for (pat_tokens, body_tokens, span) in raw_clauses {
            let pattern = format_tokens(pat_tokens);
            let body_text = format_tokens(body_tokens);
            let clause = Clause {
                kind: kind.to_string(),
                pattern,
                body_text,
                span,
            };

            // Attach rescue/catch/else clauses to BOTH enclosing FuncDef AND ModuleDef/top-level.
            if let Some(extras) = scope.func_extras.as_deref_mut() {
                match kind {
                    "rescue" => extras.rescues.push(clause.clone()),
                    "catch" => extras.catches.push(clause.clone()),
                    "else" => extras.else_clauses.push(clause.clone()),
                    _ => {}
                }
            }
            scope.clauses.push(clause);

            // Scan guards/patterns and body tokens for nested calls and clauses.
            self.scan_expr(body_tokens, scope);
            if pat_tokens
                .iter()
                .any(|t| matches!(&t.kind, TokenKind::Keyword(k) if k == "when"))
            {
                if let Some(when_pos) = pat_tokens
                    .iter()
                    .position(|t| matches!(&t.kind, TokenKind::Keyword(k) if k == "when"))
                {
                    if let Some(guard_slice) = pat_tokens.get(when_pos + 1..) {
                        self.scan_expr(guard_slice, scope);
                    }
                }
            }
            // In `cond do foo() -> bar() end`, condition expressions on the left of `->` can call functions.
            if kind == "cond" {
                self.scan_expr(pat_tokens, scope);
            }
        }
    }

    /// Consumes a balanced `(...)`, `[...]`, or `{...}` starting at `open_idx`.
    /// Returns `(inner_slice, index_after_closing_delim)`.
    fn consume_delimited<'a>(&mut self, tokens: &'a [Token], open_idx: usize) -> (&'a [Token], usize) {
        let Some(open_tok) = tokens.get(open_idx) else {
            return (&[], open_idx + 1);
        };
        let open_span = open_tok.span;
        let open_char = match &open_tok.kind {
            TokenKind::LParen => '(',
            TokenKind::LBracket => '[',
            TokenKind::LBrace => '{',
            _ => return (&[], open_idx + 1),
        };

        let mut stack = vec![(open_char, open_span)];
        let mut i = open_idx + 1;
        let len = tokens.len();

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };
            match &tok.kind {
                TokenKind::LParen => stack.push(('(', tok.span)),
                TokenKind::LBracket => stack.push(('[', tok.span)),
                TokenKind::LBrace => stack.push(('{', tok.span)),
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    let close_char = match &tok.kind {
                        TokenKind::RParen => '(',
                        TokenKind::RBracket => '[',
                        _ => '{',
                    };
                    if let Some(&(top_char, _)) = stack.last() {
                        if top_char == close_char {
                            stack.pop();
                            if stack.is_empty() {
                                let inner = tokens.get(open_idx + 1..i).unwrap_or(&[]);
                                return (inner, i + 1);
                            }
                        } else {
                            self.push_error(
                                format!(
                                    "mismatched delimiter: expected closing for '{top_char}', got '{}'",
                                    token_display(&tok.kind)
                                ),
                                tok.span,
                            );
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }

        self.push_error(format!("unclosed '{open_char}'"), open_span);
        let inner = tokens.get(open_idx + 1..len).unwrap_or(&[]);
        (inner, len)
    }

    /// Consumes a `do ... [rescue|catch|after|else] ... end` block starting at `do_idx`.
    /// Splits top-level sections cleanly and emits a `ParseError` if unclosed.
    fn consume_do_end_sections<'a>(
        &mut self,
        tokens: &'a [Token],
        do_idx: usize,
        default_kind: &'a str,
    ) -> (Vec<BlockSection<'a>>, usize) {
        let do_span = tokens.get(do_idx).map(|t| t.span).unwrap_or_default();
        let mut sections = Vec::new();
        let mut current_kind: &'a str = default_kind;
        let mut section_start = do_idx + 1;
        let mut i = do_idx + 1;
        let len = tokens.len();
        let mut block_depth: usize = 1;
        let mut paren_depth: usize = 0;

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };

            match &tok.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    paren_depth += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                TokenKind::Keyword(kw) if paren_depth == 0 && !prev_is_dot(tokens, i) => {
                    match kw.as_str() {
                        "do" | "fn" => {
                            block_depth += 1;
                        }
                        "end" => {
                            block_depth = block_depth.saturating_sub(1);
                            if block_depth == 0 {
                                let sec_tokens = tokens.get(section_start..i).unwrap_or(&[]);
                                sections.push(BlockSection {
                                    kind: current_kind,
                                    tokens: sec_tokens,
                                });
                                return (sections, i + 1);
                            }
                        }
                        "rescue" | "catch" | "after" | "else" if block_depth == 1 => {
                            let sec_tokens = tokens.get(section_start..i).unwrap_or(&[]);
                            sections.push(BlockSection {
                                kind: current_kind,
                                tokens: sec_tokens,
                            });
                            current_kind = match kw.as_str() {
                                "rescue" => "rescue",
                                "catch" => "catch",
                                "after" => "after",
                                _ => "else",
                            };
                            section_start = i + 1;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }

            i += 1;
        }

        self.push_error("unclosed 'do' block", do_span);
        let sec_tokens = tokens.get(section_start..len).unwrap_or(&[]);
        sections.push(BlockSection {
            kind: current_kind,
            tokens: sec_tokens,
        });
        (sections, len)
    }

    /// Consumes a `fn ... end` block starting at `fn_idx`.
    fn consume_fn_end_block<'a>(
        &mut self,
        tokens: &'a [Token],
        fn_idx: usize,
        fn_span: Span,
    ) -> (&'a [Token], usize) {
        let mut i = fn_idx + 1;
        let len = tokens.len();
        let mut block_depth: usize = 1;
        let mut paren_depth: usize = 0;

        while i < len {
            let Some(tok) = tokens.get(i) else {
                break;
            };
            match &tok.kind {
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    paren_depth += 1;
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                TokenKind::Keyword(kw) if paren_depth == 0 && !prev_is_dot(tokens, i) => {
                    match kw.as_str() {
                        "do" | "fn" => block_depth += 1,
                        "end" => {
                            block_depth = block_depth.saturating_sub(1);
                            if block_depth == 0 {
                                let body = tokens.get(fn_idx + 1..i).unwrap_or(&[]);
                                return (body, i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            i += 1;
        }

        self.push_error("unclosed 'fn' block", fn_span);
        let body = tokens.get(fn_idx + 1..len).unwrap_or(&[]);
        (body, len)
    }
}

// ---------------------------------------------------------------------------
// Token & syntax helpers
// ---------------------------------------------------------------------------

fn trim_eof(tokens: &[Token]) -> usize {
    let mut end = tokens.len();
    while end > 0 {
        if matches!(tokens.get(end - 1).map(|t| &t.kind), Some(TokenKind::Eof)) {
            end -= 1;
        } else {
            break;
        }
    }
    end
}

fn trim_edge_newlines(tokens: &[Token]) -> &[Token] {
    let mut start = 0;
    let mut end = tokens.len();
    while start < end {
        if matches!(
            tokens.get(start).map(|t| &t.kind),
            Some(TokenKind::Newline | TokenKind::Semi)
        ) {
            start += 1;
        } else {
            break;
        }
    }
    while end > start {
        if matches!(
            tokens.get(end - 1).map(|t| &t.kind),
            Some(TokenKind::Newline | TokenKind::Semi)
        ) {
            end -= 1;
        } else {
            break;
        }
    }
    tokens.get(start..end).unwrap_or(&[])
}

fn skip_newlines(tokens: &[Token], mut idx: usize) -> usize {
    while matches!(
        tokens.get(idx).map(|t| &t.kind),
        Some(TokenKind::Newline)
    ) {
        idx += 1;
    }
    idx
}

fn merge_span(start: Span, end: Span) -> Span {
    Span {
        start_byte: start.start_byte,
        end_byte: end.end_byte.max(start.end_byte),
        line: start.line,
        column: start.column,
    }
}

fn as_word(kind: &TokenKind) -> Option<&str> {
    match kind {
        TokenKind::Keyword(s) | TokenKind::Ident(s) => Some(s.as_str()),
        _ => None,
    }
}

fn as_local_call_name(kind: &TokenKind) -> Option<String> {
    match kind {
        TokenKind::Ident(s) => Some(s.clone()),
        TokenKind::Keyword(s) if is_parenless_keyword_call(s) => Some(s.clone()),
        _ => None,
    }
}

fn prev_non_newline(tokens: &[Token], idx: usize) -> Option<&Token> {
    let mut j = idx;
    while j > 0 {
        j -= 1;
        if let Some(t) = tokens.get(j) {
            if !matches!(t.kind, TokenKind::Newline) {
                return Some(t);
            }
        }
    }
    None
}

fn next_non_newline(tokens: &[Token], idx: usize) -> Option<&Token> {
    let mut j = idx + 1;
    while let Some(t) = tokens.get(j) {
        if !matches!(t.kind, TokenKind::Newline) {
            return Some(t);
        }
        j += 1;
    }
    None
}

fn prev_is_dot(tokens: &[Token], idx: usize) -> bool {
    matches!(
        idx.checked_sub(1).and_then(|j| tokens.get(j)).map(|t| &t.kind),
        Some(TokenKind::Op(op)) if op == "."
    )
}

fn prev_is_at(tokens: &[Token], idx: usize) -> bool {
    matches!(
        idx.checked_sub(1).and_then(|j| tokens.get(j)).map(|t| &t.kind),
        Some(TokenKind::Op(op)) if op == "@"
    )
}

fn is_defmodule_at(tokens: &[Token], idx: usize) -> bool {
    !prev_is_dot(tokens, idx)
        && matches!(
            tokens.get(idx).map(|t| as_word(&t.kind)),
            Some(Some("defmodule" | "defprotocol" | "defimpl"))
        )
}

fn is_func_def_at(tokens: &[Token], idx: usize) -> bool {
    if prev_is_dot(tokens, idx) {
        return false;
    }
    matches!(
        tokens.get(idx).map(|t| as_word(&t.kind)),
        Some(Some(
            "def"
                | "defp"
                | "defmacro"
                | "defmacrop"
                | "defguard"
                | "defguardp"
                | "defdelegate"
        ))
    )
}

fn is_control_word(word: &str) -> bool {
    matches!(
        word,
        "try" | "case" | "cond" | "with" | "if" | "unless" | "receive" | "for"
    )
}

fn is_control_keyword_at(tokens: &[Token], idx: usize) -> bool {
    !prev_is_dot(tokens, idx)
        && matches!(
            tokens.get(idx).map(|t| as_word(&t.kind)),
            Some(Some(w)) if is_control_word(w)
        )
}

fn is_fn_keyword_at(tokens: &[Token], idx: usize) -> bool {
    !prev_is_dot(tokens, idx)
        && matches!(
            tokens.get(idx).map(|t| &t.kind),
            Some(TokenKind::Keyword(k)) if k == "fn"
        )
}

fn is_parenless_keyword_call(name: &str) -> bool {
    matches!(
        name,
        "use"
            | "import"
            | "alias"
            | "require"
            | "raise"
            | "throw"
            | "assert"
            | "refute"
            | "assert_raise"
            | "apply"
            | "send"
            | "spawn"
            | "test"
            | "setup"
            | "on_exit"
            | "describe"
    )
}

fn is_non_code_attr(name: &str) -> bool {
    matches!(
        name,
        "doc"
            | "moduledoc"
            | "typedoc"
            | "shortdoc"
            | "spec"
            | "type"
            | "typep"
            | "opaque"
            | "callback"
            | "macrocallback"
            | "optional_callbacks"
            | "impl"
            | "derive"
            | "behaviour"
            | "behavior"
    )
}

fn is_clause_section_kind(kind: &str) -> bool {
    matches!(
        kind,
        "rescue" | "catch" | "case" | "cond" | "with" | "else" | "receive" | "fn" | "after"
    )
}

fn is_function_capture_arity(tokens: &[Token], after_name: usize) -> bool {
    matches!(
        (
            tokens.get(after_name).map(|t| &t.kind),
            tokens.get(after_name + 1).map(|t| &t.kind),
        ),
        (Some(TokenKind::Op(op)), Some(TokenKind::IntLit(_))) if op == "/"
    )
}

fn is_parenless_arg_start(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Ident(_)
            | TokenKind::Alias(_)
            | TokenKind::Atom(_)
            | TokenKind::KwKey(_)
            | TokenKind::StringLit(_)
            | TokenKind::CharlistLit(_)
            | TokenKind::Sigil { .. }
            | TokenKind::IntLit(_)
            | TokenKind::FloatLit(_)
            | TokenKind::LBracket
            | TokenKind::LBrace
            | TokenKind::Percent
            | TokenKind::Keyword(_)
    ) && !matches!(
        kind,
        TokenKind::Keyword(k)
            if matches!(
                k.as_str(),
                "do" | "end" | "rescue" | "catch" | "after" | "else" | "when" | "and" | "or" | "in"
            )
    )
}

fn is_parenless_arg_start_opt(tok: Option<&Token>) -> bool {
    tok.is_some_and(|t| is_parenless_arg_start(&t.kind))
}

fn is_continuation_token(kind: &TokenKind) -> bool {
    match kind {
        TokenKind::Comma => true,
        TokenKind::Keyword(k) => matches!(k.as_str(), "when" | "and" | "or" | "in" | "not"),
        TokenKind::Op(op) => matches!(
            op.as_str(),
            "+"
                | "-"
                | "*"
                | "/"
                | "++"
                | "--"
                | "<>"
                | "|"
                | "||"
                | "|||"
                | "&&"
                | "&&&"
                | "="
                | "=="
                | "==="
                | "!="
                | "!=="
                | "<"
                | ">"
                | "<="
                | ">="
                | "|>"
                | "<-"
                | "=~"
                | "::"
                | "\\\\"
        ),
        _ => false,
    }
}

fn prev_is_continuation(tokens: &[Token], idx: usize) -> bool {
    prev_non_newline(tokens, idx).is_some_and(|t| is_continuation_token(&t.kind))
}

fn next_is_leading_continuation(tokens: &[Token], idx: usize) -> bool {
    next_non_newline(tokens, idx).is_some_and(|t| match &t.kind {
        TokenKind::Keyword(k) => matches!(k.as_str(), "when" | "and" | "or"),
        TokenKind::Op(op) => op == "|>",
        _ => false,
    })
}

fn is_inline_block_kw_name(s: &str) -> bool {
    matches!(s, "do" | "else" | "rescue" | "catch" | "after")
}

fn inline_block_kw_static(s: &str) -> Option<&'static str> {
    match s {
        "do" => Some("do"),
        "else" => Some("else"),
        "rescue" => Some("rescue"),
        "catch" => Some("catch"),
        "after" => Some("after"),
        _ => None,
    }
}

fn comma_precedes_inline_block_kw(tokens: &[Token], comma_idx: usize) -> bool {
    let next = skip_newlines(tokens, comma_idx + 1);
    matches!(
        tokens.get(next).map(|t| &t.kind),
        Some(TokenKind::KwKey(k)) if is_inline_block_kw_name(k)
    )
}

fn extract_inline_block_kw(tokens: &[Token]) -> Option<(&'static str, &[Token])> {
    let first = skip_newlines(tokens, 0);
    if let Some(TokenKind::KwKey(k)) = tokens.get(first).map(|t| &t.kind) {
        if let Some(sec_kind) = inline_block_kw_static(k) {
            return Some((sec_kind, tokens.get(first + 1..).unwrap_or(&[])));
        }
    }
    None
}

fn contains_top_level_inline_block_kw_in_parens(tokens: &[Token]) -> bool {
    let Some(TokenKind::LParen) = tokens.first().map(|t| &t.kind) else {
        return false;
    };
    let mut depth: usize = 0;
    for tok in tokens {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            TokenKind::KwKey(k) if depth == 1 && is_inline_block_kw_name(k) => return true,
            _ => {}
        }
    }
    false
}

/// Attempts to match a remote call target starting at `idx`:
/// - `Mod.Sub.fun` (alias chain ending in `Ident` or `Keyword`)
/// - `:atom.fun` (atom receiver followed by `.` and `Ident`)
/// - `var.fun` (local receiver followed by `.` and `Ident`, only marked non-alias)
///
/// Returns `(receiver, name, name_token_index, is_alias_or_atom_receiver)`.
fn try_match_remote_target(tokens: &[Token], idx: usize) -> Option<(String, String, usize, bool)> {
    let first = tokens.get(idx)?;

    match &first.kind {
        TokenKind::Alias(seg) => {
            let mut parts = vec![seg.clone()];
            let mut j = idx + 1;
            loop {
                if !matches!(
                    tokens.get(j).map(|t| &t.kind),
                    Some(TokenKind::Op(op)) if op == "."
                ) {
                    return None;
                }
                let next = tokens.get(j + 1)?;
                match &next.kind {
                    TokenKind::Alias(s) => {
                        parts.push(s.clone());
                        j += 2;
                    }
                    TokenKind::Ident(fn_name) | TokenKind::Keyword(fn_name) => {
                        return Some((parts.join("."), fn_name.clone(), j + 1, true));
                    }
                    _ => return None,
                }
            }
        }
        TokenKind::Atom(atom_name) => {
            if !matches!(
                tokens.get(idx + 1).map(|t| &t.kind),
                Some(TokenKind::Op(op)) if op == "."
            ) {
                return None;
            }
            let next = tokens.get(idx + 2)?;
            match &next.kind {
                TokenKind::Ident(fn_name) | TokenKind::Keyword(fn_name) => {
                    let recv = if atom_name.starts_with(':') {
                        atom_name.clone()
                    } else {
                        format!(":{atom_name}")
                    };
                    Some((recv, fn_name.clone(), idx + 2, true))
                }
                _ => None,
            }
        }
        TokenKind::Ident(var_name) => {
            if !matches!(
                tokens.get(idx + 1).map(|t| &t.kind),
                Some(TokenKind::Op(op)) if op == "."
            ) {
                return None;
            }
            let next = tokens.get(idx + 2)?;
            match &next.kind {
                TokenKind::Ident(fn_name) => {
                    Some((var_name.clone(), fn_name.clone(), idx + 2, false))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn find_attr_value_end(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    let len = tokens.len();
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };

        if paren_depth == 0 && block_depth == 0 {
            match &tok.kind {
                TokenKind::Newline
                    if !prev_is_continuation(tokens, i)
                        && !next_is_leading_continuation(tokens, i) =>
                {
                    return i;
                }
                TokenKind::Semi | TokenKind::Eof => return i,
                TokenKind::Keyword(k) if k == "end" && !prev_is_dot(tokens, i) => return i,
                _ => {}
            }
        }

        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            _ => {}
        }

        i += 1;
    }

    i
}

fn find_parenless_func_header_args_end(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    let len = tokens.len();
    let mut paren_depth: usize = 0;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };

        if paren_depth == 0 {
            match &tok.kind {
                TokenKind::Newline | TokenKind::Semi | TokenKind::Eof => return i,
                TokenKind::Keyword(k)
                    if matches!(k.as_str(), "when" | "do" | "end") && !prev_is_dot(tokens, i) =>
                {
                    return i;
                }
                TokenKind::Comma if comma_precedes_inline_block_kw(tokens, i) => return i,
                TokenKind::Comma
                    if matches!(
                        tokens.get(skip_newlines(tokens, i + 1)).map(|t| &t.kind),
                        Some(TokenKind::KwKey(k)) if k == "to"
                    ) =>
                {
                    return i;
                }
                _ => {}
            }
        }

        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            _ => {}
        }

        i += 1;
    }

    i
}

fn find_guard_end(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    let len = tokens.len();
    let mut paren_depth: usize = 0;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };

        if paren_depth == 0 {
            match &tok.kind {
                TokenKind::Newline
                    if !prev_is_continuation(tokens, i)
                        && !next_is_leading_continuation(tokens, i) =>
                {
                    return i;
                }
                TokenKind::Semi | TokenKind::Eof => return i,
                TokenKind::Keyword(k) if (k == "do" || k == "end") && !prev_is_dot(tokens, i) => {
                    return i;
                }
                TokenKind::Comma if comma_precedes_inline_block_kw(tokens, i) => return i,
                _ => {}
            }
        }

        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            _ => {}
        }

        i += 1;
    }

    i
}

fn find_control_header_end(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    let len = tokens.len();
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };

        if paren_depth == 0 && block_depth == 0 {
            match &tok.kind {
                TokenKind::Keyword(k) if k == "do" && !prev_is_dot(tokens, i) => return i,
                TokenKind::Keyword(k) if k == "end" && !prev_is_dot(tokens, i) => return i,
                TokenKind::Comma if comma_precedes_inline_block_kw(tokens, i) => return i,
                TokenKind::Semi | TokenKind::Eof => return i,
                TokenKind::Newline => {
                    // Allow `with` / `for` multi-line headers ending in `do` on a following line,
                    // or continuing with `<-`, `,`, or binary op.
                    let next = skip_newlines(tokens, i + 1);
                    let next_is_do = matches!(
                        tokens.get(next).map(|t| &t.kind),
                        Some(TokenKind::Keyword(k)) if k == "do"
                    );
                    if !prev_is_continuation(tokens, i)
                        && !next_is_leading_continuation(tokens, i)
                        && !next_is_do
                    {
                        return i;
                    }
                }
                _ => {}
            }
        }

        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            _ => {}
        }

        i += 1;
    }

    i
}

fn find_inline_expr_end(tokens: &[Token], start: usize) -> usize {
    let mut i = start;
    let len = tokens.len();
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    while i < len {
        let Some(tok) = tokens.get(i) else {
            break;
        };

        if paren_depth == 0 && block_depth == 0 {
            match &tok.kind {
                TokenKind::Newline
                    if !prev_is_continuation(tokens, i)
                        && !next_is_leading_continuation(tokens, i) =>
                {
                    return i;
                }
                TokenKind::Semi
                | TokenKind::RParen
                | TokenKind::RBracket
                | TokenKind::RBrace
                | TokenKind::Eof => return i,
                TokenKind::Keyword(k)
                    if matches!(k.as_str(), "end" | "rescue" | "catch" | "after" | "else")
                        && !prev_is_dot(tokens, i) =>
                {
                    return i;
                }
                TokenKind::Comma if comma_precedes_inline_block_kw(tokens, i) => return i,
                _ => {}
            }
        }

        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            _ => {}
        }

        i += 1;
    }

    i
}

/// Attempts to consume `, do: <expr> [, else: <expr> | , rescue: <expr> | ...]`.
fn try_consume_inline_do_sections(
    tokens: &[Token],
    idx: usize,
) -> Option<(&'static str, Vec<BlockSection<'_>>, usize)> {
    try_consume_inline_do_sections_with_default(tokens, idx, "do")
}

fn try_consume_inline_do_sections_with_default<'a>(
    tokens: &'a [Token],
    idx: usize,
    default_do_kind: &'a str,
) -> Option<(&'static str, Vec<BlockSection<'a>>, usize)> {
    if !matches!(tokens.get(idx).map(|t| &t.kind), Some(TokenKind::Comma)) {
        return None;
    }
    let kw_idx = skip_newlines(tokens, idx + 1);
    let first_kw = match tokens.get(kw_idx).map(|t| &t.kind) {
        Some(TokenKind::KwKey(k)) if k == "do" => "do",
        _ => return None,
    };

    let mut sections = Vec::new();
    let mut cur_kind: &'a str = default_do_kind;
    let mut val_start = kw_idx + 1;

    loop {
        let val_end = find_inline_expr_end(tokens, val_start);
        let val_slice = tokens.get(val_start..val_end).unwrap_or(&[]);
        sections.push(BlockSection {
            kind: cur_kind,
            tokens: val_slice,
        });

        if matches!(tokens.get(val_end).map(|t| &t.kind), Some(TokenKind::Comma))
            && comma_precedes_inline_block_kw(tokens, val_end)
        {
            let next_kw_idx = skip_newlines(tokens, val_end + 1);
            if let Some(TokenKind::KwKey(k)) = tokens.get(next_kw_idx).map(|t| &t.kind) {
                if let Some(sec_kind) = inline_block_kw_static(k) {
                    cur_kind = if sec_kind == "do" {
                        default_do_kind
                    } else {
                        sec_kind
                    };
                    val_start = next_kw_idx + 1;
                    continue;
                }
            }
        }

        return Some((first_kw, sections, val_end));
    }
}

fn split_top_level_commas(tokens: &[Token]) -> Vec<&[Token]> {
    let trimmed = trim_edge_newlines(tokens);
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut start = 0;
    let mut paren_depth: usize = 0;
    let mut bitstring_depth: usize = 0;
    let mut block_depth: usize = 0;

    for (i, tok) in trimmed.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Op(op) if op == "<<" => bitstring_depth += 1,
            TokenKind::Op(op) if op == ">>" => {
                bitstring_depth = bitstring_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0
                    && bitstring_depth == 0
                    && (k == "do" || k == "fn")
                    && !prev_is_dot(trimmed, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0
                    && bitstring_depth == 0
                    && k == "end"
                    && !prev_is_dot(trimmed, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            TokenKind::Comma if paren_depth == 0 && bitstring_depth == 0 && block_depth == 0 => {
                let part = trim_edge_newlines(trimmed.get(start..i).unwrap_or(&[]));
                if !part.is_empty() {
                    out.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }

    let last = trim_edge_newlines(trimmed.get(start..).unwrap_or(&[]));
    if !last.is_empty() {
        out.push(last);
    }
    out
}

fn unwrap_outer_parens(tokens: &[Token]) -> &[Token] {
    if tokens.len() < 2 {
        return tokens;
    }
    if !matches!(tokens.first().map(|t| &t.kind), Some(TokenKind::LParen))
        || !matches!(tokens.last().map(|t| &t.kind), Some(TokenKind::RParen))
    {
        return tokens;
    }
    let mut depth: usize = 0;
    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if i + 1 == tokens.len() {
                        return tokens.get(1..tokens.len() - 1).unwrap_or(tokens);
                    }
                    return tokens;
                }
            }
            _ => {}
        }
    }
    tokens
}

fn has_top_level_arrow(tokens: &[Token]) -> bool {
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            TokenKind::Op(op) if op == "->" && paren_depth == 0 && block_depth == 0 => {
                return true;
            }
            _ => {}
        }
    }

    false
}

/// Splits a clause-bearing section (`rescue`, `catch`, `case`, `cond`, `with`,
/// `else`, `receive`, `fn`, `after`) into `(pattern_tokens, body_tokens, span)` tuples.
fn split_clauses(tokens: &[Token]) -> Vec<(&[Token], &[Token], Span)> {
    let mut arrows = Vec::new();
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => paren_depth += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            TokenKind::Op(op) if op == "->" && paren_depth == 0 && block_depth == 0 => {
                arrows.push(i);
            }
            _ => {}
        }
    }

    if arrows.is_empty() {
        return Vec::new();
    }

    let mut pattern_starts = Vec::with_capacity(arrows.len());
    for (idx, &arrow_idx) in arrows.iter().enumerate() {
        let lower_bound = if idx == 0 { 0 } else { arrows[idx - 1] + 1 };
        let start = if idx == 0 {
            let mut s = 0;
            while s < arrow_idx
                && matches!(
                    tokens.get(s).map(|t| &t.kind),
                    Some(TokenKind::Newline | TokenKind::Semi)
                )
            {
                s += 1;
            }
            s
        } else {
            find_clause_pattern_start(tokens, arrow_idx, lower_bound)
        };
        pattern_starts.push(start);
    }

    let mut clauses = Vec::with_capacity(arrows.len());
    for (idx, &arrow_idx) in arrows.iter().enumerate() {
        let pat_start = pattern_starts[idx];
        let pat_slice = trim_edge_newlines(tokens.get(pat_start..arrow_idx).unwrap_or(&[]));
        let body_end = if idx + 1 < arrows.len() {
            pattern_starts[idx + 1]
        } else {
            tokens.len()
        };
        let body_slice = trim_edge_newlines(tokens.get(arrow_idx + 1..body_end).unwrap_or(&[]));

        let start_span = pat_slice
            .first()
            .or_else(|| tokens.get(arrow_idx))
            .map(|t| t.span)
            .unwrap_or_default();
        let end_span = body_slice
            .last()
            .or_else(|| tokens.get(arrow_idx))
            .map(|t| t.span)
            .unwrap_or(start_span);

        clauses.push((pat_slice, body_slice, merge_span(start_span, end_span)));
    }

    clauses
}

fn find_clause_pattern_start(tokens: &[Token], arrow_idx: usize, lower_bound: usize) -> usize {
    let mut i = arrow_idx;
    let mut paren_depth: usize = 0;
    let mut block_depth: usize = 0;

    while i > lower_bound {
        i -= 1;
        let Some(tok) = tokens.get(i) else {
            break;
        };

        match &tok.kind {
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => paren_depth += 1,
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && k == "end" && !prev_is_dot(tokens, i) =>
            {
                block_depth += 1;
            }
            TokenKind::Keyword(k)
                if paren_depth == 0 && (k == "do" || k == "fn") && !prev_is_dot(tokens, i) =>
            {
                block_depth = block_depth.saturating_sub(1);
            }
            TokenKind::Semi if paren_depth == 0 && block_depth == 0 => {
                return i + 1;
            }
            TokenKind::Newline if paren_depth == 0 && block_depth == 0 => {
                // Keep scanning back if the line after this newline starts with `when`
                // or the line before ends with a continuation operator.
                let continues = prev_is_continuation(tokens, i)
                    || next_non_newline(tokens, i).is_some_and(|t| {
                        matches!(&t.kind, TokenKind::Keyword(k) if k == "when")
                    });
                if !continues {
                    return i + 1;
                }
            }
            _ => {}
        }
    }

    lower_bound
}

/// Reconstructs approximate Elixir source text from tokens using [`token_display`].
fn format_tokens(tokens: &[Token]) -> String {
    let mut out = String::new();
    let mut prev: Option<&TokenKind> = None;

    for tok in tokens {
        match &tok.kind {
            TokenKind::Eof => continue,
            TokenKind::Newline => {
                if !out.is_empty() && !out.ends_with('\n') {
                    while out.ends_with(' ') {
                        out.pop();
                    }
                    out.push('\n');
                }
                prev = Some(&tok.kind);
                continue;
            }
            _ => {}
        }

        let disp = token_display(&tok.kind);
        if disp.is_empty() {
            continue;
        }

        if let Some(p) = prev {
            if needs_space_between(p, &tok.kind) && !out.is_empty() && !out.ends_with('\n') {
                out.push(' ');
            }
        }

        out.push_str(&disp);
        prev = Some(&tok.kind);
    }

    out.trim().to_string()
}

fn needs_space_between(prev: &TokenKind, curr: &TokenKind) -> bool {
    if matches!(prev, TokenKind::Newline) {
        return false;
    }
    if matches!(
        prev,
        TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace | TokenKind::Percent
    ) {
        return false;
    }
    if matches!(prev, TokenKind::Op(op) if matches!(op.as_str(), "." | "@" | "!" | "&" | "~" | "^")) {
        return false;
    }
    if matches!(
        curr,
        TokenKind::RParen
            | TokenKind::RBracket
            | TokenKind::RBrace
            | TokenKind::Comma
            | TokenKind::Semi
    ) {
        return false;
    }
    if matches!(curr, TokenKind::Op(op) if op == ".") {
        return false;
    }
    if matches!(curr, TokenKind::LParen)
        && matches!(
            prev,
            TokenKind::Ident(_) | TokenKind::Alias(_) | TokenKind::RParen
        )
    {
        return false;
    }
    if matches!(curr, TokenKind::LBracket)
        && matches!(
            prev,
            TokenKind::Ident(_)
                | TokenKind::Alias(_)
                | TokenKind::RParen
                | TokenKind::RBracket
        )
    {
        return false;
    }
    if matches!(curr, TokenKind::LBrace)
        && matches!(prev, TokenKind::Percent | TokenKind::Alias(_))
    {
        return false;
    }
    true
}
}
