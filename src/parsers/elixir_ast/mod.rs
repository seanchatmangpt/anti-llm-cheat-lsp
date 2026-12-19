//! Native Elixir lexer, recursive-descent AST parser, and anti-cheat checks.

pub mod checks_backpressure;
pub mod checks_contract;
pub mod checks_durability;
pub mod checks_hollow;
pub mod checks_oracle;
pub mod checks_otp;
pub mod checks_secrets;
pub mod checks_test_otp;
pub mod checks_wait;
pub mod lexer;
pub mod parser;
pub mod types;

pub use types::*;

use crate::observations::Observation;

/// Lexes and parses an Elixir source string into an [`ElixirAst`].
pub fn parse_elixir_source(file_path: &str, src: &str) -> ElixirAst {
    let (tokens, lex_errors) = lexer::tokenize(src);
    parser::parse_tokens(file_path, &tokens, lex_errors)
}

/// Parses an Elixir source string and runs all AST-level checks, emitting
/// `elixir_parse_error` observations followed by check observations.
pub fn scan_elixir_ast(file_path: &str, src: &str) -> Vec<Observation> {
    let ast = parse_elixir_source(file_path, src);
    let mut obs = Vec::new();

    for err in &ast.errors {
        obs.push(Observation {
            file_path: ast.file_path.clone(),
            start_byte: err.span.start_byte,
            end_byte: err.span.end_byte,
            line: err.span.line,
            column: err.span.column,
            kind: "elixir_parse_error".to_string(),
            construct: "elixir_parse_error".to_string(),
            context: err.message.chars().take(120).collect(),
            message: err.message.clone(),
        });
    }

    obs.extend(checks_hollow::check_hollow(&ast));
    obs.extend(checks_contract::check_contract(&ast));
    obs.extend(checks_oracle::check_oracle(&ast));
    obs.extend(checks_test_otp::check_test_otp(&ast));
    obs.extend(checks_secrets::check_secrets(&ast));
    obs.extend(checks_durability::check_durability(&ast));
    obs.extend(checks_wait::check_wait(&ast));
    obs.extend(checks_backpressure::check_backpressure(&ast));
    obs.extend(checks_otp::check_otp(&ast));
    obs
}
