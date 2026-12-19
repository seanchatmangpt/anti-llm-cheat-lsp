//! Hand-written Elixir 1.20 lexer with exact UTF-8 byte offsets and 1-based line/column spans.
//!
//! Comments are skipped without emitting tokens. Strings, charlists, heredocs, and sigils
//! track escapes and `#{...}` interpolation nesting depth without regex hacks, panics,
//! `unwrap()`, or `expect()`.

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
