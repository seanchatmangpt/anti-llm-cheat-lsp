//! AST, token, and span types for the native Elixir parser.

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
