// rules/typescript_ast.rs — diagnostic rules for AST-level TypeScript cheat detections.
//
// Maps observations from parsers::typescript_ast to AntiLlmDiagnostic structs.
// Each rule maps one observation kind to one diagnostic code.

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        match o.kind.as_str() {
            // STRANGE-012: SHA-256 algorithm literal
            "ast_ts_sha256" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-012".to_string(),
                    category: "typescript-sha256".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "SHA256Call => Blake3Required".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace SHA-256 algorithm string with BLAKE3 via @noble/hashes/blake3.js"
                            .to_string(),
                    required_next_proof:
                        "Verify all hash calls use blake3() from @noble/hashes/blake3.js"
                            .to_string(),
                });
            }

            // STRANGE-013: Non-deterministic call (Math.random / Date.now)
            "ast_ts_nondeterminism" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-013".to_string(),
                    category: "typescript-nondeterminism".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "NonDeterministicCall => ReplayLawViolation".to_string(),
                    blocking: false, // warning — some uses are legitimate
                    required_correction:
                        "Pass timestamps/random seeds via args or use seeded RNG for replay-safe code".to_string(),
                    required_next_proof:
                        "Audit all Date.now() / Math.random() calls for replay compliance".to_string(),
                });
            }

            // STRANGE-014: Test double (mock/spy) outside test file
            "ast_ts_mock_leak" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-014".to_string(),
                    category: "typescript-mock-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "TestDouble(Production) => ObservabilityBreached".to_string(),
                    blocking: true,
                    required_correction:
                        "Move vi.mock/jest.mock to test files only; production code must not mock its own dependencies".to_string(),
                    required_next_proof:
                        "Confirm no mock() calls remain in non-test TypeScript sources".to_string(),
                });
            }

            // STRANGE-016: Hardcoded 64-char hex oracle hash in test assertion
            "ast_ts_oracle_hash" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-016".to_string(),
                    category: "typescript-oracle-hash".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "HardcodedHash => OracleBreach".to_string(),
                    blocking: true,
                    required_correction:
                        "Compute expected hash dynamically: blake3Hex(input) not a literal string".to_string(),
                    required_next_proof:
                        "All 64-hex assertions must derive from the same algorithm call as production".to_string(),
                });
            }

            // STRANGE-017: crypto.subtle.digest('SHA-256') call
            "ast_ts_sha256_digest" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-017".to_string(),
                    category: "typescript-webcrypto-sha256".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "WebCryptoSHA256 => Blake3Required".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace crypto.subtle.digest('SHA-256', ...) with blake3() from @noble/hashes/blake3.js — WebCrypto does not support BLAKE3".to_string(),
                    required_next_proof:
                        "Audit all crypto.subtle.digest calls; none should reference SHA-256".to_string(),
                });
            }

            // STRANGE-018: console.log in server route
            "ast_ts_console_leak" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-018".to_string(),
                    category: "typescript-console-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[TS-AST] {}", o.message),
                    forbidden_implication: "ConsoleLeak(ServerRoute) => PIIExposureRisk".to_string(),
                    blocking: false, // warning
                    required_correction:
                        "Replace console.log/error/warn in server routes with structured logging (e.g., useLogger or silent drop)".to_string(),
                    required_next_proof:
                        "Server routes must not log raw request/response bodies to stdout".to_string(),
                });
            }

            // ── React / Frontend Deception & Let-it-crash Rules ───────────────────
            "ast_react_mask_array" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-001".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Array) => ContractFailureHidden".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? []' / '|| []'. Gate on isError/isPending or let contract error throw loudly.".to_string(),
                    required_next_proof: "Verify payload is parsed with Zod schema or let-it-crash error boundary recovers.".to_string(),
                });
            }

            "ast_react_mask_object" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-002".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Object) => ContractFailureHidden".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? {}'. Validate schema at boundary instead of inventing empty object.".to_string(),
                    required_next_proof: "Ensure missing payload causes typed ContractError.".to_string(),
                });
            }

            "ast_react_mask_string" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-003".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(String) => EmptyStringFallback".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? \"\"' / '|| \"\"'. Required IDs and fields must never default to empty string.".to_string(),
                    required_next_proof: "Verify field presence is checked or error thrown.".to_string(),
                });
            }

            "ast_react_mask_zero" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-004".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Zero) => FabricatedMetric".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? 0' / '|| 0'. Missing counts and money must fail loudly, never read as zero.".to_string(),
                    required_next_proof: "Verify counts/totals reflect verified backend data.".to_string(),
                });
            }

            "ast_react_mask_date" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-MASK-005".to_string(),
                    category: "react-masking-default".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "PayloadMasking(Date) => FabricatedTimestamp".to_string(),
                    blocking: true,
                    required_correction: "Remove '?? new Date()'. Never invent synthetic timestamps for missing server records.".to_string(),
                    required_next_proof: "Timestamp must originate from verified server state.".to_string(),
                });
            }

            "ast_react_empty_onerror" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-SWALLOW-001".to_string(),
                    category: "react-swallowed-error".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "SwallowedError => MutationFailureMasked".to_string(),
                    blocking: true,
                    required_correction: "Delete empty onError handler. Let MutationCache handle error policy globally.".to_string(),
                    required_next_proof: "Verify MutationCache receives and surfaces mutation failure.".to_string(),
                });
            }

            "ast_react_denial_banner" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-DENIAL-001".to_string(),
                    category: "react-denial-ui".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "DenialBanner => FakeFeatureHiding".to_string(),
                    blocking: true,
                    required_correction: "Remove DenialBanner. A surface either works against backend or fails loudly.".to_string(),
                    required_next_proof: "Replace denial banner with real route errorComponent or working feature.".to_string(),
                });
            }

            "ast_react_family_flags" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-DENIAL-002".to_string(),
                    category: "react-feature-flag".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "FeatureFlag => MaskedBadCode".to_string(),
                    blocking: true,
                    required_correction: "Remove familyFlags import. Never gate UI features with dead feature flags.".to_string(),
                    required_next_proof: "Feature runs unflagged against Platform backend.".to_string(),
                });
            }

            "ast_react_noop_onclick" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-NOOP-001".to_string(),
                    category: "react-noop-handler".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "NoOpHandler => FakeInteractiveUI".to_string(),
                    blocking: true,
                    required_correction: "Wire real action handler or remove disabled/unimplemented control.".to_string(),
                    required_next_proof: "Verify button triggers real mutation or navigation.".to_string(),
                });
            }

            "ast_react_as_unknown_as" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-UNSAFE-002".to_string(),
                    category: "react-type-lie".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "TypeCoercion => TypeSafetyBreached".to_string(),
                    blocking: true,
                    required_correction: "Parse payload at boundary with Zod instead of casting with 'as unknown as'.".to_string(),
                    required_next_proof: "Verify type derives from schema parse result.".to_string(),
                });
            }

            "ast_react_raw_json_parse" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-UNSAFE-001".to_string(),
                    category: "react-unsafe-json".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "RawJsonParse => UnvalidatedPayload".to_string(),
                    blocking: true,
                    required_correction: "Use lib/parseJsonChecked.ts with a Zod schema instead of raw JSON.parse.".to_string(),
                    required_next_proof: "Schema parse error handled at boundary.".to_string(),
                });
            }

            "ast_react_raw_link" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-ROUTE-001".to_string(),
                    category: "react-raw-anchor".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "RawAnchor => FullPageReload".to_string(),
                    blocking: true,
                    required_correction: "Replace '<a href=\"/...\">' with typed '<Link>' from router.".to_string(),
                    required_next_proof: "Navigation preserves SPA client state.".to_string(),
                });
            }

            "ast_react_try_catch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-REACT-SWALLOW-002".to_string(),
                    category: "react-try-catch".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[REACT-LAW] {}", o.message),
                    forbidden_implication: "TryCatchInUI => LetItCrashViolation".to_string(),
                    blocking: true,
                    required_correction: "Remove try/catch in UI/route code. Surface typed errors or use then(onOk, onErr) — operator law.".to_string(),
                    required_next_proof: "Errors bubble up to route errorComponent / boundary.".to_string(),
                });
            }

            // ── Advanced Architectural & Semantic Rules (srve fleet) ──────────────
            "ast_srve_adhoc_route_split" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-ROUTE-ADHOC-SPLIT".to_string(),
                    category: "srve-route-integrity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "AdHocRouteSplit => FragileUrlParsing".to_string(),
                    blocking: false, // warning with quickfix
                    required_correction: "Import and use 'useRouteId()' from '@/shared/hooks' instead of manual pathname splitting.".to_string(),
                    required_next_proof: "Component receives route id via typed hook.".to_string(),
                });
            }

            "ast_srve_duplicate_modal_state" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-DUPLICATE-MODAL-STATE".to_string(),
                    category: "srve-pattern-consolidation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "DuplicateModalState => StateProliferation".to_string(),
                    blocking: false,
                    required_correction: "Replace useState open/close pair with 'const modal = useModalState<T>()' from '@/shared/hooks'.".to_string(),
                    required_next_proof: "Modal state managed via central hook.".to_string(),
                });
            }

            "ast_srve_dispersed_fetch_client" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-DISPERSED-FETCH-CLIENT".to_string(),
                    category: "srve-transport-integrity".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "DispersedClient => Bypassed429Retry".to_string(),
                    blocking: true,
                    required_correction: "Use 'platformFetch' with composed retry429 instead of direct axios/fetch clients.".to_string(),
                    required_next_proof: "All HTTP calls flow through platformFetch transport.".to_string(),
                });
            }

            "ast_srve_mutation_cache_orphan" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-MUTATION-CACHE-ORPHAN".to_string(),
                    category: "srve-ui-observation-law".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "MutationWithoutInvalidation => StaleUIViolation".to_string(),
                    blocking: true,
                    required_correction: "Add onSuccess: () => queryClient.invalidateQueries(...) to ensure modified records appear in UI.".to_string(),
                    required_next_proof: "Mutation verifies visible UI update after execution.".to_string(),
                });
            }

            "ast_srve_illegal_transition" => {
                diags.push(AntiLlmDiagnostic {
                    code: "SRVE-LIFECYCLE-ILLEGAL-TRANSITION".to_string(),
                    category: "srve-lifecycle-conformance".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("[SRVE-ARCH] {}", o.message),
                    forbidden_implication: "IllegalLifecycleEvent => StateMachineViolation".to_string(),
                    blocking: true,
                    required_correction: "Call only lawful transitions admitted by WORK_ORDER_LIFECYCLE / ontology/work-order-lifecycle.ttl.".to_string(),
                    required_next_proof: "Verify transition target is listed in WORK_ORDER_LIFECYCLE[current_state].".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}
