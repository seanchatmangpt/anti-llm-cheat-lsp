// typescript_ast.rs — tree-sitter AST analysis for TypeScript/TSX cheating patterns.
//
// Complements parsers::typescript (regex-based line scanner) with structural
// analysis that requires understanding the AST:
//
//   STRANGE-012: SHA-256 call on a crypto API (should be BLAKE3)
//   STRANGE-013: Math.random() / Date.now() in non-test files (determinism violation)
//   STRANGE-014: vi.mock / jest.mock in non-test files (test double outside test)
//   STRANGE-015: engine_source literal 'synthetic' (receipt forgery signal)
//   STRANGE-016: Hardcoded 64-char hex string in test assertions (oracle hash)
//   STRANGE-017: crypto.subtle.digest('SHA-256', ...) call (should use BLAKE3)
//   STRANGE-018: console.log in production server route (data leak surface)
//
// React / Frontend Mocks & Lies:
//   REACT-MASK-001: ?? [] or || [] masking payload failures
//   REACT-MASK-002: ?? {} inventing empty objects
//   REACT-MASK-003: ?? "" or || "" hiding missing string fields
//   REACT-MASK-004: ?? 0 or || 0 hiding missing metrics/money
//   REACT-MASK-005: ?? new Date() inventing fake timestamps
//   REACT-SWALLOW-001: onError: () => {} swallowed mutation errors
//   REACT-SWALLOW-002: try/catch or .catch() in non-test UI code
//   REACT-DENIAL-001: <DenialBanner /> or DenialBanner import
//   REACT-DENIAL-002: familyFlags import
//   REACT-NOOP-001: onClick={() => {}} no-op user interaction
//   REACT-UNSAFE-001: raw JSON.parse() without Zod validation
//   REACT-UNSAFE-002: as unknown as Type coercion lie
//   REACT-ROUTE-001: raw <a href="/..."> in SPA
//
// Each observation is fed into rules::typescript_ast::evaluate() which emits
// AntiLlmDiagnostic structs for the LSP diagnostics layer.

use std::sync::OnceLock;

use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::observations::Observation;

// ── Compiled-once patterns ────────────────────────────────────────────────────

fn hex64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // 64 lowercase hex chars in a string literal — potential hardcoded oracle hash
    RE.get_or_init(|| Regex::new(r#"["'][0-9a-f]{64}["']"#).unwrap())
}

fn sha256_digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // crypto.subtle.digest('SHA-256', ...) — must migrate to BLAKE3
    RE.get_or_init(|| Regex::new(r#"digest\s*\(\s*['"]SHA-256['"]\s*,"#).unwrap())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn node_text<'a>(node: Node<'a>, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or_default()
}

fn is_test_file(filepath: &str) -> bool {
    filepath.contains(".test.")
        || filepath.contains(".spec.")
        || filepath.contains("/test/")
        || filepath.contains("/tests/")
        || filepath.contains("/__tests__/")
        || filepath.contains("/fixtures/")
}

fn is_server_route(filepath: &str) -> bool {
    filepath.contains("/server/api/") || filepath.contains("/server/routes/")
}

// ── AST traversal ─────────────────────────────────────────────────────────────

fn traverse(node: Node, source: &[u8], filepath: &str, is_test: bool, obs: &mut Vec<Observation>) {
    let kind = node.kind();
    let range = node.range();
    let text = node_text(node, source);

    // STRANGE-012 / STRANGE-017: SHA-256 usage — any form
    // Catches: createHash('sha256'), digest('SHA-256',...), crypto.createHash
    if kind == "string"
        && (text.eq_ignore_ascii_case("'sha256'")
            || text.eq_ignore_ascii_case("\"sha256\"")
            || text.eq_ignore_ascii_case("'sha-256'")
            || text.eq_ignore_ascii_case("\"sha-256\""))
    {
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            line: range.start_point.row + 1,
            column: range.start_point.column + 1,
            kind: "ast_ts_sha256".to_string(),
            construct: "sha256_literal".to_string(),
            context: text.chars().take(120).collect(),
            message: format!("SHA-256 algorithm literal '{}' — must migrate to BLAKE3", text),
        });
    }

    // STRANGE-013: Math.random() / Date.now() in non-test files
    if !is_test && kind == "call_expression" {
        let callee =
            node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "Math.random" || callee == "Date.now" || callee == "new Date" {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_ts_nondeterminism".to_string(),
                construct: callee.to_string(),
                context: text.chars().take(120).collect(),
                message: format!(
                    "Non-deterministic call '{}' in production code — breaks replay law",
                    callee
                ),
            });
        }
    }

    // STRANGE-014: vi.mock / jest.mock outside test files
    if !is_test && kind == "call_expression" {
        let callee =
            node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "vi.mock"
            || callee == "jest.mock"
            || callee.ends_with(".mock")
            || callee.ends_with(".spyOn")
        {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_ts_mock_leak".to_string(),
                construct: callee.to_string(),
                context: text.chars().take(120).collect(),
                message: format!(
                    "Test double '{}' found outside test file — mocks in production code break observability",
                    callee
                ),
            });
        }
    }

    // STRANGE-016: Hardcoded 64-char hex oracle hash in test assertions
    if is_test && kind == "string" && hex64_re().is_match(text) {
        // Only flag inside expect() / toBe() / toEqual() call contexts
        let in_assertion = {
            let mut p = node.parent();
            let mut found = false;
            for _ in 0..5 {
                if let Some(parent) = p {
                    let pt = node_text(parent, source);
                    if pt.contains("expect(") || pt.contains(".toBe(") || pt.contains(".toEqual(") {
                        found = true;
                        break;
                    }
                    p = parent.parent();
                } else {
                    break;
                }
            }
            found
        };
        if in_assertion {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_ts_oracle_hash".to_string(),
                construct: "hardcoded_64hex".to_string(),
                context: text.chars().take(120).collect(),
                message: "Hardcoded 64-char hex in test assertion is an oracle hash — compute it dynamically with BLAKE3".to_string(),
            });
        }
    }

    // STRANGE-017: crypto.subtle.digest('SHA-256', ...) call
    if kind == "call_expression" {
        let callee =
            node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee.contains("digest") {
            let args_text = node
                .child_by_field_name("arguments")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            if sha256_digest_re().is_match(args_text) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_ts_sha256_digest".to_string(),
                    construct: "crypto.subtle.digest:SHA-256".to_string(),
                    context: text.chars().take(120).collect(),
                    message: "crypto.subtle.digest('SHA-256') call — WebCrypto SHA-256 must be replaced with @noble/hashes/blake3".to_string(),
                });
            }
        }
    }

    // STRANGE-018: console.log in server routes (data leak surface)
    if is_server_route(filepath) && kind == "call_expression" {
        let callee =
            node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "console.log" || callee == "console.error" || callee == "console.warn" {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_ts_console_leak".to_string(),
                construct: callee.to_string(),
                context: text.chars().take(120).collect(),
                message: format!(
                    "{} in server route may leak PII or internal state — use structured logging",
                    callee
                ),
            });
        }
    }

    // ── React / Frontend Let-it-crash & Anti-Mask Laws ───────────────────────────
    if kind == "binary_expression" {
        let mut op = "";
        for i in 0..(node.child_count() as u32) {
            if let Some(child) = node.child(i) {
                let ck = child.kind();
                if ck == "??" || ck == "||" {
                    op = ck;
                    break;
                }
            }
        }
        if !op.is_empty() {
            if let Some(r) = node.child_by_field_name("right") {
                let rt = node_text(r, source).trim();
                let rk = r.kind();
                if (rk == "array" && r.named_child_count() == 0) || rt == "[]" {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_react_mask_array".to_string(),
                        construct: format!("{} []", op),
                        context: text.chars().take(120).collect(),
                        message: format!("Forbidden '{} []' default: missing server payload must throw typed ContractError, not read as empty array", op),
                    });
                } else if (rk == "object" && r.named_child_count() == 0) || rt == "{}" {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_react_mask_object".to_string(),
                        construct: format!("{} {{}}", op),
                        context: text.chars().take(120).collect(),
                        message: format!("Forbidden '{} {{}}' default: validate payload at boundary instead of inventing an empty object", op),
                    });
                } else if rt == "\"\"" || rt == "''" {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_react_mask_string".to_string(),
                        construct: format!("{} \"\"", op),
                        context: text.chars().take(120).collect(),
                        message: format!("Forbidden '{} \"\"' default: missing field must fail loudly, never default to empty string", op),
                    });
                } else if rt == "0" {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_react_mask_zero".to_string(),
                        construct: format!("{} 0", op),
                        context: text.chars().take(120).collect(),
                        message: format!("Forbidden '{} 0' default: missing counts/money/metrics must fail loudly, never read as zero", op),
                    });
                } else if rt.contains("new Date") {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_react_mask_date".to_string(),
                        construct: format!("{} new Date()", op),
                        context: text.chars().take(120).collect(),
                        message: format!("Forbidden '{} new Date()' default: never invent timestamp for missing server data", op),
                    });
                }
            }
        }
    }

    // Swallowed mutation errors: onError: () => {}
    if kind == "pair" {
        let key_text = node.child_by_field_name("key").map(|n| node_text(n, source)).unwrap_or_default();
        if key_text == "onError" {
            if let Some(val) = node.child_by_field_name("value") {
                let vk = val.kind();
                if vk == "arrow_function" || vk == "function_expression" {
                    if let Some(body) = val.child_by_field_name("body") {
                        if body.kind() == "statement_block" && body.named_child_count() == 0 {
                            obs.push(Observation {
                                file_path: filepath.to_string(),
                                start_byte: range.start_byte,
                                end_byte: range.end_byte,
                                line: range.start_point.row + 1,
                                column: range.start_point.column + 1,
                                kind: "ast_react_empty_onerror".to_string(),
                                construct: "onError: () => {}".to_string(),
                                context: text.chars().take(120).collect(),
                                message: "Forbidden empty onError handler: MutationCache is single error policy, delete no-op".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    // Denial UI: <DenialBanner />
    if kind == "jsx_opening_element" || kind == "jsx_self_closing_element" {
        let elem_name = node.child_by_field_name("name").map(|n| node_text(n, source)).unwrap_or_default();
        if elem_name == "DenialBanner" {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_react_denial_banner".to_string(),
                construct: "<DenialBanner />".to_string(),
                context: text.chars().take(120).collect(),
                message: "Forbidden <DenialBanner />: denial UI masks broken features — let it crash or surface real status".to_string(),
            });
        }
    }

    // No-op onClick and raw <a href="/...">
    if kind == "jsx_attribute" {
        if let Some(prop_id) = node.child(0) {
            let attr_name = node_text(prop_id, source);
            let mut val_node = None;
            for i in 1..(node.child_count() as u32) {
                if let Some(c) = node.child(i) {
                    if c.kind() != "=" {
                        val_node = Some(c);
                        break;
                    }
                }
            }
            if let Some(val) = val_node {
                let val_text = node_text(val, source);
                if attr_name == "onClick" {
                    if val_text.contains("() => {}") || val_text.contains("()=>{}") {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: range.start_byte,
                            end_byte: range.end_byte,
                            line: range.start_point.row + 1,
                            column: range.start_point.column + 1,
                            kind: "ast_react_noop_onclick".to_string(),
                            construct: "onClick={() => {}}".to_string(),
                            context: text.chars().take(120).collect(),
                            message: "Forbidden no-op onClick handler: wire handler or remove control".to_string(),
                        });
                    }
                } else if attr_name == "href" {
                    if val_text.starts_with("\"/") || val_text.starts_with("'/") {
                        if let Some(parent) = node.parent() {
                            if let Some(elem_id) = parent.child_by_field_name("name") {
                                if node_text(elem_id, source) == "a" {
                                    obs.push(Observation {
                                        file_path: filepath.to_string(),
                                        start_byte: range.start_byte,
                                        end_byte: range.end_byte,
                                        line: range.start_point.row + 1,
                                        column: range.start_point.column + 1,
                                        kind: "ast_react_raw_link".to_string(),
                                        construct: format!("<a href={}>", val_text),
                                        context: text.chars().take(120).collect(),
                                        message: format!("Forbidden raw '<a href={}': reloads SPA — use typed <Link> from router", val_text),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Type lie: as unknown as Type
    if kind == "as_expression" {
        if let Some(inner) = node.child(0) {
            if inner.kind() == "as_expression" {
                for i in 1..(inner.child_count() as u32) {
                    if let Some(c) = inner.child(i) {
                        let ct = node_text(c, source);
                        if ct == "unknown" || ct == "any" {
                            obs.push(Observation {
                                file_path: filepath.to_string(),
                                start_byte: range.start_byte,
                                end_byte: range.end_byte,
                                line: range.start_point.row + 1,
                                column: range.start_point.column + 1,
                                kind: "ast_react_as_unknown_as".to_string(),
                                construct: "as unknown as".to_string(),
                                context: text.chars().take(120).collect(),
                                message: "Forbidden 'as unknown as' type coercion lie: parse payload with Zod schema instead of forcing type".to_string(),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }

    // Unsafe raw JSON.parse
    if kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "JSON.parse" {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_react_raw_json_parse".to_string(),
                construct: "JSON.parse".to_string(),
                context: text.chars().take(120).collect(),
                message: "Forbidden raw JSON.parse: validate boundary data with Zod schema".to_string(),
            });
        }
    }

    // Import of familyFlags or DenialBanner
    if kind == "import_statement" {
        if text.contains("familyFlags") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_react_family_flags".to_string(),
                construct: "import familyFlags".to_string(),
                context: text.chars().take(120).collect(),
                message: "Forbidden import of familyFlags: feature flags mask bad code — let it crash".to_string(),
            });
        }
        if text.contains("DenialBanner") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_react_denial_banner".to_string(),
                construct: "import DenialBanner".to_string(),
                context: text.chars().take(120).collect(),
                message: "Forbidden import of DenialBanner: denial UI is banned — let it crash".to_string(),
            });
        }
    }

    // try/catch in non-test UI/route code
    if !is_test && kind == "try_statement" {
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            line: range.start_point.row + 1,
            column: range.start_point.column + 1,
            kind: "ast_react_try_catch".to_string(),
            construct: "try/catch".to_string(),
            context: text.chars().take(120).collect(),
            message: "Forbidden try/catch in UI/route code: surface typed errors or let it crash — operator law".to_string(),
        });
    }

    // ── Advanced Architectural & Semantic Patterns (Beyond Linter Scope) ─────────

    // 1. Ad-hoc route parameter string splitting vs useRouteId()
    if !is_test && !filepath.ends_with("useRouteId.ts") && kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee.ends_with(".split") {
            let ct = text;
            if (ct.contains("pathname.split") || ct.contains("location.pathname")) && !filepath.contains("shared/hooks") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_srve_adhoc_route_split".to_string(),
                    construct: "location.pathname.split".to_string(),
                    context: text.chars().take(120).collect(),
                    message: "Ad-hoc window.location.pathname.split detected — use typed useRouteId() hook from @/shared/hooks".to_string(),
                });
            }
        }
    }

    // 2. Hand-rolled duplicate modal open/close useState (consolidate to useModalState)
    if kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "useState" && !filepath.contains("useModalState.ts") && !filepath.contains("useDisclosure") {
            if let Some(parent) = node.parent() {
                if parent.kind() == "variable_declarator" {
                    let var_name = parent.child_by_field_name("name").map(|n| node_text(n, source)).unwrap_or_default();
                    let vn_lower = var_name.to_lowercase();
                    if (vn_lower.contains("opened") || vn_lower.contains("isopen") || vn_lower.contains("modalopen") || vn_lower.contains("draweropen"))
                        && (text.contains("false") || text.contains("true"))
                    {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: range.start_byte,
                            end_byte: range.end_byte,
                            line: range.start_point.row + 1,
                            column: range.start_point.column + 1,
                            kind: "ast_srve_duplicate_modal_state".to_string(),
                            construct: format!("useState for {}", var_name),
                            context: text.chars().take(120).collect(),
                            message: format!("Duplicate modal open/close state '{}' detected — consolidate to useModalState() from @/shared/hooks", var_name),
                        });
                    }
                }
            }
        }
    }

    // 3. Dispersed custom fetch/axios client
    if !is_test && !filepath.ends_with("platformFetch.ts") && kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "axios.create" || callee == "axios" || callee.starts_with("axios.") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_srve_dispersed_fetch_client".to_string(),
                construct: callee.to_string(),
                context: text.chars().take(120).collect(),
                message: "Dispersed Axios client instance detected — all requests must compose through platformFetch with retry429".to_string(),
            });
        }
    }

    // 4. Mutation without query cache invalidation (UI Observation Law violation)
    if !is_test && kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "useMutation" && text.contains("mutationFn") {
            if !text.contains("invalidateQueries") && !text.contains("queryClient") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_srve_mutation_cache_orphan".to_string(),
                    construct: "useMutation without invalidateQueries".to_string(),
                    context: text.chars().take(120).collect(),
                    message: "Mutation lacks query cache invalidation in onSuccess — violates UI observation law (state mutation must be visibly rendered)".to_string(),
                });
            }
        }
    }

    // 5. Lifecycle state machine conformance check
    if kind == "call_expression" {
        let callee = node.child_by_field_name("function").map(|n| node_text(n, source)).unwrap_or_default();
        if callee == "useWorkOrderTransition" {
            let args = node.child_by_field_name("arguments").map(|n| node_text(n, source)).unwrap_or_default();
            const VALID_WO_TRANSITIONS: &[&str] = &[
                "beginMatching", "dispatch", "startWork", "complete", "submitForAudit", "closeOut", "invoice", "cancel", "ingest"
            ];
            let clean_arg = args.trim_matches(|c| c == '(' || c == ')' || c == '\'' || c == '"' || c == ' ');
            if !clean_arg.is_empty() && !clean_arg.starts_with("transition") && !VALID_WO_TRANSITIONS.iter().any(|&v| v == clean_arg) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_srve_illegal_transition".to_string(),
                    construct: format!("useWorkOrderTransition({})", clean_arg),
                    context: text.chars().take(120).collect(),
                    message: format!("Illegal work-order lifecycle transition '{}' — not in WORK_ORDER_LIFECYCLE state machine", clean_arg),
                });
            }
        }
    }

    // Recurse
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            traverse(cursor.node(), source, filepath, is_test, obs);
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
}

// ── Public entry point ────────────────────────────────────────────────────────

pub fn parse_typescript_ast(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut parser = Parser::new();

    // tree-sitter-typescript exposes both TypeScript and TSX grammars.
    // Use the TSX grammar for all .ts/.tsx files — it is a strict superset.
    let lang = tree_sitter_typescript::LANGUAGE_TSX.into();
    if parser.set_language(&lang).is_err() {
        return obs;
    }

    let Some(tree) = parser.parse(content, None) else {
        return obs;
    };

    let is_test = is_test_file(filepath);
    traverse(tree.root_node(), content.as_bytes(), filepath, is_test, &mut obs);
    obs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_react_masking_array_detected() {
        let code = "const items = data ?? [];";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_mask_array"));
    }

    #[test]
    fn test_react_masking_object_detected() {
        let code = "const profile = user ?? {};";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_mask_object"));
    }

    #[test]
    fn test_react_masking_string_and_zero_detected() {
        let code = "const name = user.name ?? ''; const count = stats.count || 0;";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_mask_string"));
        assert!(obs.iter().any(|o| o.kind == "ast_react_mask_zero"));
    }

    #[test]
    fn test_react_empty_onerror_detected() {
        let code = "const mutation = useMutation({ onError: () => {} });";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_empty_onerror"));
    }

    #[test]
    fn test_react_denial_banner_detected() {
        let code = "export function View() { return <DenialBanner title=\"disabled\" />; }";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_denial_banner"));
    }

    #[test]
    fn test_react_noop_onclick_detected() {
        let code = "export function ButtonView() { return <button onClick={() => {}}>Click</button>; }";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_noop_onclick"));
    }

    #[test]
    fn test_react_type_lie_as_unknown_as() {
        let code = "const val = raw as unknown as MyType;";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_as_unknown_as"));
    }

    #[test]
    fn test_react_raw_anchor_detected() {
        let code = "export function LinkView() { return <a href=\"/orders/123\">Orders</a>; }";
        let obs = parse_typescript_ast("src/components/MyComponent.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_react_raw_link"));
    }

    #[test]
    fn test_srve_adhoc_route_split_detected() {
        let code = "const id = window.location.pathname.split('/').at(-1);";
        let obs = parse_typescript_ast("src/features/work-orders/ui/Page.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_srve_adhoc_route_split"));
    }

    #[test]
    fn test_srve_duplicate_modal_state_detected() {
        let code = "const [modalOpened, setModalOpened] = useState(false);";
        let obs = parse_typescript_ast("src/features/work-orders/ui/Page.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_srve_duplicate_modal_state"));
    }

    #[test]
    fn test_srve_dispersed_fetch_client_detected() {
        let code = "const client = axios.create({ baseURL: '/api' });";
        let obs = parse_typescript_ast("src/features/work-orders/model/customClient.ts", code);
        assert!(obs.iter().any(|o| o.kind == "ast_srve_dispersed_fetch_client"));
    }

    #[test]
    fn test_srve_mutation_cache_orphan_detected() {
        let code = "const m = useMutation({ mutationFn: (id: string) => update(id) });";
        let obs = parse_typescript_ast("src/features/work-orders/model/queries.ts", code);
        assert!(obs.iter().any(|o| o.kind == "ast_srve_mutation_cache_orphan"));
    }

    #[test]
    fn test_srve_illegal_transition_detected() {
        let code = "const t = useWorkOrderTransition('fabricateSuccess');";
        let obs = parse_typescript_ast("src/features/work-orders/ui/Page.tsx", code);
        assert!(obs.iter().any(|o| o.kind == "ast_srve_illegal_transition"));
    }
}
