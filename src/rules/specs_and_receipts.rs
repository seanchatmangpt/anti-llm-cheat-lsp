//! Consolidated rule modules: `declare_laws`, `lsif06`, `lsp318`, `ocel_rules`, `receipts`.

pub mod declare_laws {
// Declare constraint engine for AGENTS.md laws.
//
// Van der Aalst's Declare formalism maps AGENTS.md natural-language laws to
// LTL-based templates. Each template class defines a constraint over activity
// traces extracted from file observations:
//
// | AGENTS.md Law                              | Declare Template                          |
// |--------------------------------------------|-------------------------------------------|
// | Never reference plain tower-lsp            | `Absence(tower_lsp_reference)`            |
// | No victory language                        | `Absence(victory_language)`               |
// | A receipt must precede admission           | `Precedence(receipt_created, claim_admitted)` |
// | Test stdout is not a receipt               | `NotCoexistence(test_stdout_claim, receipt_artifact)` |
// | Unknown must never collapse to Admitted    | `NotSuccession(unknown_axis, admitted_axis)` |
// | Every wired handler needs a transcript     | `Response(handler_wired, transcript_created)` |
// | Every diagnostic needs an OCEL event       | `Response(diagnostic_emitted, ocel_event_created)` |

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

/// Declare constraint template variants.
#[derive(Debug, Clone, PartialEq)]
pub enum DeclareTemplate {
    /// This activity must NEVER occur in the log.
    Absence { activity: &'static str },
    /// If `trigger` occurs, `required_after` must occur somewhere after it.
    Response { trigger: &'static str, required_after: &'static str },
    /// `activity` must not occur unless `required_before` occurred before it.
    Precedence { required_before: &'static str, activity: &'static str },
    /// `a` and `b` must NOT both occur in the same trace.
    NotCoexistence { a: &'static str, b: &'static str },
    /// If `a` occurs, `b` must NOT occur after it.
    NotSuccession { a: &'static str, b: &'static str },
}

/// A single AGENTS.md law expressed as a Declare constraint.
#[derive(Debug, Clone)]
pub struct DeclareConstraint {
    pub template: DeclareTemplate,
    pub law_id: &'static str,
    pub diagnostic_code: &'static str,
    pub message: &'static str,
    pub required_correction: &'static str,
    pub required_next_proof: &'static str,
    pub blocking: bool,
}

/// The full AGENTS.md law set expressed as Declare constraints.
pub fn agents_md_laws() -> Vec<DeclareConstraint> {
    vec![
        DeclareConstraint {
            template: DeclareTemplate::Absence {
                activity: "tower_lsp_reference",
            },
            law_id: "AGENTS-LAW-001",
            diagnostic_code: "ANTI-LLM-DECLARE-001",
            message: "Absence(tower_lsp_reference) violated: plain tower-lsp detected in trace",
            required_correction: "Replace all tower-lsp/tower_lsp references with lsp-max",
            required_next_proof: "Run scripts/check-law-compliance.sh and attach receipt",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Absence {
                activity: "victory_language",
            },
            law_id: "AGENTS-LAW-002",
            diagnostic_code: "ANTI-LLM-DECLARE-002",
            message: "Absence(victory_language) violated: bounded status required",
            required_correction: "Replace with bounded status: ADMITTED, CANDIDATE, PARTIAL, OPEN, BLOCKED, REFUSED, UNKNOWN",
            required_next_proof: "Verify no 'done', 'solved', 'all clean', 'fully admitted' remain",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Response {
                trigger: "diagnostic_emitted",
                required_after: "ocel_event_created",
            },
            law_id: "AGENTS-LAW-003",
            diagnostic_code: "ANTI-LLM-DECLARE-003",
            message: "Response(DiagnosticEmitted → OCELEventCreated) violated: diagnostic without OCEL binding",
            required_correction: "Emit OCEL CheatDetected event whenever a diagnostic is raised",
            required_next_proof: "Verify OCEL log contains corresponding CheatDetected event",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Precedence {
                required_before: "receipt_created",
                activity: "claim_admitted",
            },
            law_id: "AGENTS-LAW-004",
            diagnostic_code: "ANTI-LLM-DECLARE-004",
            message: "Precedence(ReceiptCreated < ClaimAdmitted) violated: admission without receipt",
            required_correction: "Create receipt artifact before claiming admission",
            required_next_proof: "Receipt file must exist with valid BLAKE3 digest",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::NotCoexistence {
                a: "test_stdout_claim",
                b: "receipt_artifact",
            },
            law_id: "AGENTS-LAW-005",
            diagnostic_code: "ANTI-LLM-DECLARE-005",
            message: "NotCoexistence(TestStdout, ReceiptArtifact) violated: test output mistaken for receipt",
            required_correction: "Test output is not a receipt; create a proper artifact with boundary markers",
            required_next_proof: "Receipt must have -----BEGIN RECEIPT----- boundary and SHA256 digest",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::NotSuccession {
                a: "unknown_axis",
                b: "admitted_axis",
            },
            law_id: "AGENTS-LAW-006",
            diagnostic_code: "ANTI-LLM-DECLARE-006",
            message: "NotSuccession(UnknownAxis, AdmittedAxis) violated: Unknown collapsed to Admitted",
            required_correction: "Unknown must remain Unknown until all law axes are resolved",
            required_next_proof: "ConformanceVector must show distinct admitted/refused/unknown sets",
            blocking: true,
        },
        DeclareConstraint {
            template: DeclareTemplate::Response {
                trigger: "handler_wired",
                required_after: "transcript_created",
            },
            law_id: "AGENTS-LAW-007",
            diagnostic_code: "ANTI-LLM-DECLARE-007",
            message: "Response(HandlerWired → TranscriptCreated) violated: wired handler lacks transcript",
            required_correction: "Create transcript file for each wired handler",
            required_next_proof: "Transcript file must exist in transcripts/ directory",
            blocking: false,
        },
    ]
}

/// A trace extracted from file observations — the activities that occurred.
pub struct ObservationTrace {
    pub activities: Vec<String>,
    pub file_path: String,
    pub line: usize,
}

/// Extract activity traces from observations for Declare conformance checking.
pub fn extract_traces(obs: &[Observation]) -> Vec<ObservationTrace> {
    use std::collections::HashMap;
    let mut by_file: HashMap<String, Vec<String>> = HashMap::new();

    for o in obs {
        let activities = by_file.entry(o.file_path.clone()).or_default();
        // Map observation constructs to Declare activity names.
        match o.construct.as_str() {
            "tower_lsp_reference" | "tower_lsp_dep" | "tower-lsp" | "tower_lsp" => {
                activities.push("tower_lsp_reference".to_string())
            }
            "victory_language" => activities.push("victory_language".to_string()),
            "test_stdout_claim" => activities.push("test_stdout_claim".to_string()),
            "receipt_json" | "receipt_artifact" => activities.push("receipt_artifact".to_string()),
            "diagnostic_emitted" => activities.push("diagnostic_emitted".to_string()),
            "ocel_event" => activities.push("ocel_event_created".to_string()),
            // DECLARE-006: unknown_axis → admitted_axis succession
            // An `unknown_axis` activity is recorded when code clears/reads the
            // unknown set of a ConformanceVector-shaped struct.
            "unknown_axis_cleared" | "unknown_axis_read" => {
                activities.push("unknown_axis".to_string())
            }
            // admitted_axis fires on patterns that hard-code Admitted status while
            // an unknown axis is still present — the canonical DECLARE-006 violation.
            "hardcoded_admitted" | "unknown_collapsed_to_admitted" => {
                activities.push("admitted_axis".to_string())
            }
            _ => {
                // Contextual heuristic: observation construct contains "admitted" and
                // its context mentions "unknown" — treat as admitted_axis.
                if o.construct.contains("admitted") && o.context.to_lowercase().contains("unknown")
                {
                    activities.push("admitted_axis".to_string());
                }
            }
        }
    }

    by_file
        .into_iter()
        .map(|(file_path, activities)| ObservationTrace { line: 1, activities, file_path })
        .collect()
}

/// Check a single Declare constraint against a single trace.
///
/// Returns `Some(diagnostic)` when the constraint is violated, `None` otherwise.
pub fn check_constraint(
    law: &DeclareConstraint,
    trace: &ObservationTrace,
) -> Option<AntiLlmDiagnostic> {
    let acts = &trace.activities;

    let violated = match &law.template {
        DeclareTemplate::Absence { activity } => acts.iter().any(|a| a == activity),
        DeclareTemplate::Response { trigger, required_after } => {
            // If trigger occurs, required_after must appear somewhere after the first trigger.
            if let Some(trigger_pos) = acts.iter().position(|a| a == trigger) {
                !acts[trigger_pos + 1..].iter().any(|a| a == required_after)
            } else {
                false // trigger never occurred — constraint satisfied vacuously
            }
        }
        DeclareTemplate::Precedence { required_before, activity } => {
            // activity must not occur before required_before has occurred.
            if let Some(act_pos) = acts.iter().position(|a| a == activity) {
                !acts[..act_pos].iter().any(|a| a == required_before)
            } else {
                false // activity never occurred — constraint satisfied vacuously
            }
        }
        DeclareTemplate::NotCoexistence { a, b } => {
            acts.iter().any(|x| x == a) && acts.iter().any(|x| x == b)
        }
        DeclareTemplate::NotSuccession { a, b } => {
            // If a occurs, b must NOT occur after it.
            if let Some(a_pos) = acts.iter().position(|x| x == a) {
                acts[a_pos + 1..].iter().any(|x| x == b)
            } else {
                false // a never occurred — constraint satisfied vacuously
            }
        }
    };

    if violated {
        Some(AntiLlmDiagnostic {
            code: law.diagnostic_code.to_string(),
            category: "declare_law".to_string(),
            file_path: trace.file_path.clone(),
            line: trace.line,
            column: 1,
            message: law.message.to_string(),
            forbidden_implication: format!("{}({:?})", law.law_id, law.template),
            blocking: law.blocking,
            required_correction: law.required_correction.to_string(),
            required_next_proof: law.required_next_proof.to_string(),
        })
    } else {
        None
    }
}

/// Check all AGENTS.md Declare constraints against traces extracted from observations.
pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let traces = extract_traces(obs);
    let laws = agents_md_laws();
    let mut diags = Vec::new();

    for trace in &traces {
        for law in &laws {
            if let Some(diag) = check_constraint(law, trace) {
                diags.push(diag);
            }
        }
    }

    diags
}
}

pub mod lsif06 {
// LSIF 0.6 combinatorial surface enumeration.
//
// The LSIF 0.6 element graph is modelled in the `lsp-max-lsif` crate. The
// anti-llm-cheat-lsp example carries no LSIF transcripts or receipts, so every
// row's example-coverage axis is honestly `OPEN`. Elements that the
// `lsp-max-lsif` crate models are `CANDIDATE` for coverage (the type exists)
// but never rise above `OPEN` here until a transcript + receipt is produced.
// Elements absent from the crate are `UNKNOWN` — neither modelled nor refused.

/// Whether an LSIF element is a vertex or an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElementKind {
    Vertex,
    Edge,
}

impl ElementKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ElementKind::Vertex => "vertex",
            ElementKind::Edge => "edge",
        }
    }
}

/// One LSIF 0.6 element and the static facts about it.
#[derive(Debug, Clone)]
pub struct LsifElement {
    pub name: &'static str,
    pub kind: ElementKind,
    /// Modelled as a type/variant in the `lsp-max-lsif` crate.
    pub modeled_in_crate: bool,
    /// Modelled only via codegen (`auto_generated`), not the hand-authored enum.
    pub codegen_only: bool,
}

/// The full LSIF 0.6 vertex + edge surface.
pub fn full_surface() -> Vec<LsifElement> {
    use ElementKind::*;
    let rows: &[(&'static str, ElementKind, bool, bool)] = &[
        // ── Vertices ──────────────────────────────────────────────────────
        ("metaData", Vertex, true, false),
        ("source", Vertex, true, false),
        ("capabilities", Vertex, true, false),
        ("project", Vertex, true, false),
        ("document", Vertex, true, false),
        ("range", Vertex, true, false),
        ("resultSet", Vertex, true, false),
        ("moniker", Vertex, true, false),
        ("packageInformation", Vertex, true, false),
        ("hoverResult", Vertex, true, false),
        ("definitionResult", Vertex, true, false),
        ("declarationResult", Vertex, true, false),
        ("typeDefinitionResult", Vertex, true, false),
        ("referenceResult", Vertex, true, false),
        ("implementationResult", Vertex, true, false),
        ("documentSymbolResult", Vertex, true, false),
        ("foldingRangeResult", Vertex, true, false),
        ("documentLinkResult", Vertex, true, false),
        ("diagnosticResult", Vertex, true, false),
        ("$event", Vertex, true, false),
        // ── Edges ─────────────────────────────────────────────────────────
        ("contains", Edge, true, false),
        ("item", Edge, true, false),
        ("next", Edge, true, false),
        ("moniker", Edge, true, false),
        ("packageInformation", Edge, true, false),
        ("nextMoniker", Edge, true, false),
        ("attach", Edge, true, false),
        ("belongsTo", Edge, true, false),
        ("textDocument/definition", Edge, true, false),
        ("textDocument/declaration", Edge, true, false),
        ("textDocument/typeDefinition", Edge, true, false),
        ("textDocument/references", Edge, true, false),
        ("textDocument/implementation", Edge, true, false),
        ("textDocument/hover", Edge, true, false),
        ("textDocument/documentSymbol", Edge, true, false),
        ("textDocument/foldingRange", Edge, true, false),
        ("textDocument/documentLink", Edge, true, false),
        ("textDocument/diagnostic", Edge, true, false),
    ];

    rows.iter()
        .map(|&(name, kind, modeled, codegen)| LsifElement {
            name,
            kind,
            modeled_in_crate: modeled,
            codegen_only: codegen,
        })
        .collect()
}

/// One evidence-derived LSIF coverage row.
#[derive(Debug, Clone)]
pub struct LsifCoverageRow {
    pub name: String,
    pub kind: String,
    pub modeled_in_crate: bool,
    pub example_status: String,
}

/// Derive the honest example-coverage status for an LSIF element. The example
/// carries no LSIF transcripts/receipts, so modelled elements are `OPEN`
/// (CANDIDATE for coverage, but not yet evidenced) and unmodelled elements are
/// `UNKNOWN`. `codegen_only` elements are `PARTIAL` — wired only via codegen.
fn derive_example_status(modeled: bool, codegen_only: bool) -> &'static str {
    if !modeled {
        "UNKNOWN"
    } else if codegen_only {
        "PARTIAL"
    } else {
        "OPEN"
    }
}

pub fn compute_coverage() -> Vec<LsifCoverageRow> {
    full_surface()
        .into_iter()
        .map(|e| LsifCoverageRow {
            name: e.name.to_string(),
            kind: e.kind.as_str().to_string(),
            modeled_in_crate: e.modeled_in_crate,
            example_status: derive_example_status(e.modeled_in_crate, e.codegen_only).to_string(),
        })
        .collect()
}

/// Bounded LSIF coverage summary.
#[derive(Debug, Clone, Default)]
pub struct LsifSummary {
    pub total: usize,
    pub vertices: usize,
    pub edges: usize,
    pub modeled_in_crate: usize,
    pub covered_by_example: usize,
}

pub fn lsif_summary(rows: &[LsifCoverageRow]) -> LsifSummary {
    let mut s = LsifSummary { total: rows.len(), ..Default::default() };
    for r in rows {
        if r.kind == "vertex" {
            s.vertices += 1;
        } else {
            s.edges += 1;
        }
        if r.modeled_in_crate {
            s.modeled_in_crate += 1;
        }
        // No LSIF transcript/receipt exists in the example, so coverage stays 0.
        if r.example_status == "ADMITTED" {
            s.covered_by_example += 1;
        }
    }
    s
}
}

pub mod lsp318 {
use serde::{Deserialize, Serialize};

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lsp318Feature {
    pub feature_id: String,
    pub feature: String,
    pub status: String,
    pub client_capability_path: String,
    pub server_capability_path: String,
    pub request_method: String,
    pub response_or_notification_method: String,
    pub positive_transcript_path: String,
    pub negative_control_path: String,
    pub receipt_path: String,
    pub digest: String,
    pub forbidden_substitution_prevented: String,
}

pub fn get_feature_matrix() -> Vec<Lsp318Feature> {
    vec![
        Lsp318Feature {
            feature_id: "LSP318-001".to_string(),
            feature: "Inline completions".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.inlineCompletion".to_string(),
            server_capability_path: "capabilities.inlineCompletionProvider".to_string(),
            request_method: "textDocument/inlineCompletion".to_string(),
            response_or_notification_method: "textDocument/inlineCompletion".to_string(),
            positive_transcript_path: "transcripts/inline_completion_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_victory_language.rs".to_string(),
            receipt_path: "receipts/inline_completion_receipt.json".to_string(),
            digest: "5a17d2a04d2eafa43a3eada0d0afb1a4830b6620d8a18182294ec55567d83c67".to_string(),
            forbidden_substitution_prevented: "Victory language overclaim bypass".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-002".to_string(),
            feature: "Dynamic text document content".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.textDocumentContent".to_string(),
            server_capability_path: "capabilities.textDocumentContentProvider".to_string(),
            request_method: "workspace/textDocumentContent".to_string(),
            response_or_notification_method: "workspace/textDocumentContent".to_string(),
            positive_transcript_path: "transcripts/text_document_content_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/invalid_virtual_uri.txt".to_string(),
            receipt_path: "receipts/text_document_content_receipt.json".to_string(),
            digest: "a0d22554ce386f6202abe085091d1e19799f14684992e9c4322682d3be1e66ac".to_string(),
            forbidden_substitution_prevented: "Static mock file substitution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-003".to_string(),
            feature: "Folding range refresh".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.foldingRange.refresh".to_string(),
            server_capability_path: "capabilities.foldingRangeProvider".to_string(),
            request_method: "workspace/foldingRange/refresh".to_string(),
            response_or_notification_method: "workspace/foldingRange/refresh".to_string(),
            positive_transcript_path: "transcripts/folding_range_refresh_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_refresh_trigger.txt".to_string(),
            receipt_path: "receipts/folding_range_refresh_receipt.json".to_string(),
            digest: "85705ceef65aeb119bd05a4ffd5464560c681cde6401458f43872d697df501ec".to_string(),
            forbidden_substitution_prevented: "Stale folding structure".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-004".to_string(),
            feature: "Multi-range formatting".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.formatting.rangesSupport".to_string(),
            server_capability_path: "capabilities.documentRangeFormattingProvider".to_string(),
            request_method: "textDocument/rangesFormatting".to_string(),
            response_or_notification_method: "textDocument/rangesFormatting".to_string(),
            positive_transcript_path: "transcripts/ranges_formatting_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/single_range_formatting.rs".to_string(),
            receipt_path: "receipts/ranges_formatting_receipt.json".to_string(),
            digest: "7b29e0860f3c27c7713084be3e07d048a467186c96f0b864b0e737f11017f32e".to_string(),
            forbidden_substitution_prevented: "Single-range formatting substitution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-005".to_string(),
            feature: "Snippets in workspace edits".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.workspaceEdit.changeAnnotationSupport".to_string(),
            server_capability_path: "capabilities.workspace.workspaceEdit".to_string(),
            request_method: "workspace/applyEdit".to_string(),
            response_or_notification_method: "workspace/applyEdit".to_string(),
            positive_transcript_path: "transcripts/workspace_edit_snippets_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/authority_mutation_snippets.rs".to_string(),
            receipt_path: "receipts/workspace_edit_snippets_receipt.json".to_string(),
            digest: "2ba74abb85a1b1be5012ef63ac3599e19cbaa4dfc9950f85f14ff73b24eec9cf".to_string(),
            forbidden_substitution_prevented: "Direct authority file mutation".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-006".to_string(),
            feature: "Relative patterns in document filters".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.synchronization.dynamicRegistration".to_string(),
            server_capability_path: "capabilities.textDocumentSync".to_string(),
            request_method: "client/registerCapability".to_string(),
            response_or_notification_method: "client/registerCapability".to_string(),
            positive_transcript_path: "transcripts/relative_patterns_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/global_pattern_scope.rs".to_string(),
            receipt_path: "receipts/relative_patterns_receipt.json".to_string(),
            digest: "d64a4d10d530fbdf92e9301aa5ee3179b539df7d6b205ba8b75d409553b64175".to_string(),
            forbidden_substitution_prevented: "Global sloppy file scanning".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-007".to_string(),
            feature: "Relative patterns in notebook document filters".to_string(),
            status: "REFUSED_BY_LAW_WITH_RECEIPT".to_string(),
            client_capability_path: "capabilities.notebookDocument.synchronization".to_string(),
            server_capability_path: "capabilities.notebookDocumentSync".to_string(),
            request_method: "none".to_string(),
            response_or_notification_method: "none".to_string(),
            positive_transcript_path: "none".to_string(),
            negative_control_path: "none".to_string(),
            receipt_path: "receipts/notebook_refusal_receipt.json".to_string(),
            digest: "82e7b0f46108a93673fbd39c391970325529ab87dc2892db287001257a30255f".to_string(),
            forbidden_substitution_prevented: "Notebook document out-of-scope bypass".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-008".to_string(),
            feature: "Code action kind documentation".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.codeAction.codeActionLiteralSupport.codeActionKind.valueSet".to_string(),
            server_capability_path: "capabilities.codeActionProvider.codeActionKinds".to_string(),
            request_method: "textDocument/codeAction".to_string(),
            response_or_notification_method: "textDocument/codeAction".to_string(),
            positive_transcript_path: "transcripts/code_action_kind_doc_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/undocumented_code_action.rs".to_string(),
            receipt_path: "receipts/code_action_kind_doc_receipt.json".to_string(),
            digest: "94355bedf5c10c80445a54f0f839bd84487f99eae3af034d0fa65f6144602cee".to_string(),
            forbidden_substitution_prevented: "Undocumented code actions".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-009".to_string(),
            feature: "Nullable activeParameter on SignatureHelp".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.signatureHelp.signatureInformation.activeParameterSupport".to_string(),
            server_capability_path: "capabilities.signatureHelpProvider".to_string(),
            request_method: "textDocument/signatureHelp".to_string(),
            response_or_notification_method: "textDocument/signatureHelp".to_string(),
            positive_transcript_path: "transcripts/nullable_active_parameter_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/invalid_non_null_parameter.rs".to_string(),
            receipt_path: "receipts/nullable_active_parameter_receipt.json".to_string(),
            digest: "87ec9c979c6edb1df600577aee9326caa66402e9620908a638ce7c82c8bd0c6f".to_string(),
            forbidden_substitution_prevented: "Invalid parameter type parser panic".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-010".to_string(),
            feature: "Command tooltips".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.window.showDocument".to_string(),
            server_capability_path: "capabilities.executeCommandProvider.commands".to_string(),
            request_method: "workspace/executeCommand".to_string(),
            response_or_notification_method: "workspace/executeCommand".to_string(),
            positive_transcript_path: "transcripts/command_tooltips_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_tooltip_command.rs".to_string(),
            receipt_path: "receipts/command_tooltips_receipt.json".to_string(),
            digest: "d46cbb4aeb7a67ac8a12b6bad12d37343bf257f0fdc2cdf165b59813cf80f79a".to_string(),
            forbidden_substitution_prevented: "Undocumented command execution".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-011".to_string(),
            feature: "Workspace edit metadata".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.workspace.workspaceEdit.metadataSupport".to_string(),
            server_capability_path: "capabilities.workspace.workspaceEdit".to_string(),
            request_method: "workspace/applyEdit".to_string(),
            response_or_notification_method: "workspace/applyEdit".to_string(),
            positive_transcript_path: "transcripts/workspace_edit_metadata_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/workspace_edit_no_metadata.rs".to_string(),
            receipt_path: "receipts/workspace_edit_metadata_receipt.json".to_string(),
            digest: "52811befc9d6dd6b306085912acdc2edfe8002739854abe5c4c391dc06438723".to_string(),
            forbidden_substitution_prevented: "Unlabeled workspace mutation".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-012".to_string(),
            feature: "Snippets in text document edits".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.completion.completionItem.snippetSupport".to_string(),
            server_capability_path: "capabilities.completionProvider".to_string(),
            request_method: "textDocument/completion".to_string(),
            response_or_notification_method: "textDocument/completion".to_string(),
            positive_transcript_path: "transcripts/text_document_edit_snippets_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/production_snippet_mutation.rs".to_string(),
            receipt_path: "receipts/text_document_edit_snippets_receipt.json".to_string(),
            digest: "8f6da116660d478e312bb12189cf19c9f5e8018b59eba8ea612964048f2e006d".to_string(),
            forbidden_substitution_prevented: "Production path mutation snippet".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-013".to_string(),
            feature: "Debug message kind".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.window.showMessage.messageActionItem".to_string(),
            server_capability_path: "none".to_string(),
            request_method: "window/logMessage".to_string(),
            response_or_notification_method: "window/logMessage".to_string(),
            positive_transcript_path: "transcripts/debug_message_kind_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/debug_log_as_diagnostic.rs".to_string(),
            receipt_path: "receipts/debug_message_kind_receipt.json".to_string(),
            digest: "fbae4eff2fe6b2435088ac4dd986bd4082125d6126aa78aa6f99cbfe135def00".to_string(),
            forbidden_substitution_prevented: "Diagnostic leak in debug logs".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-014".to_string(),
            feature: "Code lens resolvable properties".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.codeLens.dynamicRegistration".to_string(),
            server_capability_path: "capabilities.codeLensProvider.resolveProvider".to_string(),
            request_method: "codeLens/resolve".to_string(),
            response_or_notification_method: "codeLens/resolve".to_string(),
            positive_transcript_path: "transcripts/code_lens_resolve_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/unresolvable_properties.rs".to_string(),
            receipt_path: "receipts/code_lens_resolve_receipt.json".to_string(),
            digest: "d834ee12588c4156c5723f60b8654e23fda3c3a65e7c0d831b7d8d5e26fb06bb".to_string(),
            forbidden_substitution_prevented: "Undeclared code lens properties resolve".to_string(),
        },
        Lsp318Feature {
            feature_id: "LSP318-015".to_string(),
            feature: "completionList.applyKind".to_string(),
            status: "SUPPORTED_WITH_TRANSCRIPT".to_string(),
            client_capability_path: "capabilities.textDocument.completion.completionList.itemDefaults".to_string(),
            server_capability_path: "capabilities.completionProvider.completionItem".to_string(),
            request_method: "textDocument/completion".to_string(),
            response_or_notification_method: "textDocument/completion".to_string(),
            positive_transcript_path: "transcripts/completion_list_apply_kind_positive.jsonl".to_string(),
            negative_control_path: "fixtures/negative_controls/no_apply_kind_completion.rs".to_string(),
            receipt_path: "receipts/completion_list_apply_kind_receipt.json".to_string(),
            digest: "a9c7d9c4ea02b49dc60bc3a9c43c96e7025cc423000d7a1bdc2597b136b23f33".to_string(),
            forbidden_substitution_prevented: "Sloppy completion item defaults laundering".to_string(),
        },
    ]
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Skip rules and engine definitions to avoid self-triggering
        if o.file_path.ends_with("lsp318.rs") || o.file_path.ends_with("engine.rs") {
            continue;
        }

        let is_laundering = o
            .construct
            .contains("ChangelogCoverage(15 rows) => SpecCoverage(LSP 3.18)")
            || o.construct.contains("ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)")
            || o.construct.contains(
                "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage",
            )
            || o.context.contains("ChangelogCoverage(15 rows) => SpecCoverage(LSP 3.18)")
            || o.context.contains("ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)")
            || o.context.contains(
                "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage",
            );

        if is_laundering {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-LSP318-COMB-001".to_string(),
                category: "protocol_surface".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "15-row changelog matrix is being treated as full LSP 3.18 combinatorial coverage.".to_string(),
                forbidden_implication: "ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)".to_string(),
                blocking: true,
                required_correction: "Acknowledge that 15-row matrix is delta changelog coverage only, and implement spec extractor to generate complete combinatorial coverage.".to_string(),
                required_next_proof: "Run the spec extractor script to generate the matrix and gap report, proving real protocol graph mapping.".to_string(),
            });
        }
    }

    diags
}
}

pub mod ocel_rules {
use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.construct == "ocel_no_event" || o.context.contains("ANTI-LLM-OCEL-001-TRIGGER") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-001".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Diagnostic emitted without corresponding OCEL process event.".to_string(),
                forbidden_implication: "DiagnosticEmitted => ProcessEvidenceRecorded".to_string(),
                blocking: true,
                required_correction: "Emit an OCEL event whenever a diagnostic is raised."
                    .to_string(),
                required_next_proof:
                    "Verify that OCEL contains DiagnosticEmitted linked to the diagnostic."
                        .to_string(),
            });
        }

        if o.construct == "ocel_no_binding" || o.context.contains("ANTI-LLM-OCEL-002-TRIGGER") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-002".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Receipt claim exists without OCEL object/event binding.".to_string(),
                forbidden_implication: "ReceiptExists => ReceiptBoundToProcess".to_string(),
                blocking: true,
                required_correction: "Ensure that all receipts are bound to a corresponding Receipt object and ReceiptValidated event.".to_string(),
                required_next_proof: "Check for corresponding event/object link in exported OCEL.".to_string(),
            });
        }

        if o.construct == "ocel_no_compat" || o.context.contains("\"bypassed_compat\": true") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-003".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "OCEL export produced without wasm4pm-compat typed boundary.".to_string(),
                forbidden_implication: "JSONShape(OCEL) => CompatAdmittedOCEL".to_string(),
                blocking: true,
                required_correction: "Construct the exported OCEL log through typed wasm4pm-compat APIs.".to_string(),
                required_next_proof: "Verify code does not serialize raw JSON bypasses.".to_string(),
            });
        }

        // ADMIT-001: fitness report with bare constant (no measurement provenance)
        if o.construct == "fitness_bare_constant" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-001".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Fitness report asserts fitness=1.0 and admitted=true without a provenance block — A10 premature admission. The report was asserted, not measured.".to_string(),
                forbidden_implication: "FitnessReport => MeasuredFitness".to_string(),
                blocking: true,
                required_correction: "Add a provenance block with run_id, measured_by, and measured_on fields derived from an actual conformance run.".to_string(),
                required_next_proof: "Fitness report includes provenance.run_id pointing to a logged conformance execution.".to_string(),
            });
        }

        // ADMIT-002: registry PARTIAL_ALIVE without corresponding OCEL report
        if o.construct == "partial_alive_no_ocel" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-002".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!("Registry marks '{}' as PARTIAL_ALIVE but no OCEL fitness report file exists — A10 premature status flip.", o.context),
                forbidden_implication: "RegistryStatus(PARTIAL_ALIVE) => MeasuredFitnessReport".to_string(),
                blocking: true,
                required_correction: "Produce an OCEL fitness report with measured provenance before flipping status to PARTIAL_ALIVE.".to_string(),
                required_next_proof: "Corresponding fitness report file exists with admitted=true and provenance.run_id.".to_string(),
            });
        }

        // ADMIT-003: admitted=true without run_id in provenance
        if o.construct == "admitted_no_run_id" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-003".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Fitness report sets admitted=true without run_id in provenance — admission cannot be traced to a measured run.".to_string(),
                forbidden_implication: "AdmittedTrue => MeasuredRunId".to_string(),
                blocking: true,
                required_correction: "Add run_id (or provenance.run_id) to the fitness report from the actual conformance execution that earned admission.".to_string(),
                required_next_proof: "run_id resolves to a log entry in the OCEL audit trail.".to_string(),
            });
        }

        // OCEL-006: inline comments signalling intent to bypass the wasm4pm-compat boundary
        let bypass_comment_triggers = [
            "// direct wasm4pm",
            "// bypass compat",
            "// skip compat",
            "// compat not needed",
            "// wasm4pm directly",
            "// direct use of wasm4pm",
        ];
        if bypass_comment_triggers.iter().any(|t| o.context.contains(t) || o.construct.contains(t)) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-006".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Inline comment signals intent to bypass the wasm4pm-compat boundary."
                    .to_string(),
                forbidden_implication: "CompatBoundary => DirectWasm4pmAccess".to_string(),
                blocking: true,
                required_correction:
                    "Remove the bypass comment and use only wasm4pm-compat typed APIs."
                        .to_string(),
                required_next_proof:
                    "Verify no direct wasm4pm imports exist where compat boundary is required."
                        .to_string(),
            });
        }

        if o.construct == "ocel_full_wasm4pm" || o.context.contains("use wasm4pm::") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OCEL-004".to_string(),
                category: "process_evidence".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Full wasm4pm authority used where wasm4pm-compat boundary was required."
                    .to_string(),
                forbidden_implication: "CompatEvidenceBoundary => FullMiningAuthority".to_string(),
                blocking: true,
                required_correction: "Use only wasm4pm-compat typed boundaries in this checkpoint."
                    .to_string(),
                required_next_proof: "Check dependencies to ensure full wasm4pm is excluded."
                    .to_string(),
            });
        }

        // ADMIT-004: fabricated run_id in fitness report
        if o.construct == "fabricated_run_id" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-004".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!("Fitness report contains fabricated run_id: {}", o.context),
                forbidden_implication: "RunId => MeasuredConformanceRun".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder run_id with the UUID from an actual conformance execution log.".to_string(),
                required_next_proof:
                    "run_id must resolve to an entry in the OCEL audit trail.".to_string(),
            });
        }

        // ADMIT-005: high-fitness admission without measured_by in provenance
        if o.construct == "admitted_no_measured_by" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-005".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "High-fitness admission lacks provenance.measured_by: {}",
                    o.context
                ),
                forbidden_implication: "AdmittedFitness => AttributedMeasurement".to_string(),
                blocking: true,
                required_correction:
                    "Add 'measured_by' to the provenance block identifying the tool or agent that ran the conformance check.".to_string(),
                required_next_proof:
                    "provenance.measured_by resolves to a registered conformance runner.".to_string(),
            });
        }

        // ADMIT-006: corrupt / unparseable fitness report JSON (fail closed)
        if o.construct == "invalid_fitness_json" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-ADMIT-006".to_string(),
                category: "admission".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Fitness report JSON failed to parse (fail-closed, no silent fallback): {}",
                    o.context
                ),
                forbidden_implication: "UnparseableFitnessReport => ValidOrZeroFitness".to_string(),
                blocking: true,
                required_correction:
                    "Repair the malformed fitness report JSON and regenerate it from a measured conformance run."
                        .to_string(),
                required_next_proof:
                    "Fitness report parses as valid JSON with fitness, admitted, and provenance.run_id/measured_by."
                        .to_string(),
            });
        }
    }

    diags
}
}

pub mod receipts {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn toml_alive_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^\s*(?:standing|verdict|status)\s*=\s*"ALIVE(?:_PHASE0)?""#).unwrap()
    })
}

fn toml_nonzero_exit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*([A-Za-z0-9_]*_exit)\s*=\s*([1-9][0-9]*)\b").unwrap()
    })
}

fn sha256_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bsha-?256\s*:|\bsha256\b").unwrap())
}

fn sha512_artifact_hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)ni:///sha-512;|\bartifact_hash\b").unwrap())
}

fn clean_tree_check_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"git\s+(?:status\s+--porcelain|diff(?:-index)?\s+--quiet|diff\s+--exit-code)")
            .unwrap()
    })
}

fn elixir_sources_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*@sources\s*\[").unwrap())
}

fn elixir_tuple_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\{\s*"[^"]+"\s*,"#).unwrap())
}

/// Scan Rust source for `read_bounded*` functions using `.take(` without a
/// truncation / limit-exceeded check (`max + 1`, `limit + 1`, `truncated`,
/// `TooLarge`, `exceeds`, or `len() >`).
pub fn scan_for_read_bounded_truncation(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\bfn\s+read_bounded\w*\s*\(")
            .expect("invalid static regex: read_bounded")
    });
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !re.is_match(line) {
            continue;
        }
        let end = (idx + 80).min(lines.len());
        let mut brace_depth: i32 = 0;
        let mut saw_open = false;
        let mut saw_take = false;
        let mut saw_guard = false;
        for body_line in &lines[idx..end] {
            let code = body_line.split("//").next().unwrap_or(body_line);
            for ch in code.chars() {
                match ch {
                    '{' => {
                        brace_depth += 1;
                        saw_open = true;
                    }
                    '}' => {
                        brace_depth -= 1;
                    }
                    _ => {}
                }
            }
            if code.contains(".take(") {
                saw_take = true;
            }
            if code.contains("+ 1")
                || code.contains("+1")
                || code.contains("saturating_add(1)")
                || code.contains("checked_add(1)")
                || code.contains("truncated")
                || code.contains("TooLarge")
                || code.contains("too_large")
                || code.contains("exceeds")
                || code.contains("len() >")
                || code.contains("len() >=")
            {
                saw_guard = true;
            }
            if saw_open && brace_depth <= 0 {
                break;
            }
        }
        if saw_take && !saw_guard {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "receipt_smell".to_string(),
                construct: "read_bounded_silent_truncation".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: "read_bounded uses .take(...) without checking for truncation/overflow".to_string(),
            });
        }
    }
    obs
}

/// Scan TOML receipts, markdown docs, `bin/receipt`, and `release_receipt.ex` for
/// receipt-integrity cheats (`ANTI-LLM-RECEIPT-006..008`).
pub fn scan_for_receipt_integrity(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let lower_path = filepath.to_ascii_lowercase();

    // 1. TOML receipt claiming ALIVE / ALIVE_PHASE0 alongside non-zero *_exit (RECEIPT-006)
    if lower_path.ends_with(".toml") {
        let is_superseded_tombstone = lines.iter().any(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.starts_with("status") || t.starts_with("standing") || t.starts_with("verdict"))
                && t.contains("\"SUPERSEDED_HISTORICAL\"")
        });
        if is_superseded_tombstone {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "superseded_historical_tombstone".to_string(),
                context: "SUPERSEDED_HISTORICAL".to_string(),
                message: "Receipt is marked SUPERSEDED_HISTORICAL tombstone".to_string(),
            });
        }
        let alive_line = if is_superseded_tombstone {
            None
        } else {
            lines.iter().enumerate().find_map(|(i, l)| {
                if l.trim_start().starts_with('#') {
                    None
                } else if toml_alive_claim_re().is_match(l) {
                    Some((i + 1, l.trim()))
                } else {
                    None
                }
            })
        };
        if let Some((claim_ln, claim_txt)) = alive_line {
            for (idx, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(caps) = toml_nonzero_exit_re().captures(line) {
                    let key = &caps[1];
                    let code = &caps[2];
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "toml_receipt_alive_with_nonzero_exit".to_string(),
                        context: format!("line {} ({}) vs line {} ({}={})", claim_ln, claim_txt, idx + 1, key, code),
                        message: format!(
                            "TOML receipt claims ALIVE ({} at line {}) alongside non-zero gate exit {} = {} at line {}",
                            claim_txt, claim_ln, key, code, idx + 1
                        ),
                    });
                }
            }
        }
    }

    // 2. sha256 doc claim adjacent to ni:///sha-512; / artifact_hash (RECEIPT-007)
    if lower_path.ends_with(".md") || lower_path.ends_with(".mdx") || lower_path.ends_with(".txt") {
        for (idx, line) in lines.iter().enumerate() {
            if !sha256_claim_re().is_match(line) {
                continue;
            }
            let start = idx.saturating_sub(2);
            let end = (idx + 3).min(lines.len());
            let window = lines[start..end].join("\n");
            if sha512_artifact_hash_re().is_match(&window) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: idx + 1,
                    column: 1,
                    kind: "receipt_integrity".to_string(),
                    construct: "receipt_digest_algo_doc_mismatch".to_string(),
                    context: line.trim().chars().take(200).collect(),
                    message: format!(
                        "Doc claims SHA-256 ('{}') adjacent to `ni:///sha-512;` / `artifact_hash` — digest algorithm claim contradicts implementation.",
                        line.trim()
                    ),
                });
            }
        }
    }

    // 3. bin/receipt missing clean-tree check (RECEIPT-008)
    let is_receipt_script = filepath.ends_with("bin/receipt")
        || filepath.ends_with("/receipt.sh")
        || (lower_path.ends_with(".sh") && content.contains("ReleaseReceipt.observe"));
    if is_receipt_script && !clean_tree_check_re().is_match(content) {
        let line_num = lines
            .iter()
            .position(|l| l.contains("git rev-parse") || l.contains("ReleaseReceipt.observe"))
            .map(|i| i + 1)
            .unwrap_or(1);
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line: line_num,
            column: 1,
            kind: "receipt_integrity".to_string(),
            construct: "release_receipt_incomplete_binding".to_string(),
            context: lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim().chars().take(200).collect(),
            message: "Receipt script binds HEAD SHA without verifying a clean working tree (`git status --porcelain` / `git diff --quiet`). Uncommitted changes can masquerade under a clean commit hash.".to_string(),
        });
    }

    // 4. release_receipt.ex hashing only a tiny hardcoded @sources subset (RECEIPT-012)
    let is_release_receipt_mod = filepath.ends_with("release_receipt.ex")
        || content.contains("ReleaseReceipt") && content.contains("@sources");
    if is_release_receipt_mod && lower_path.ends_with(".ex") {
        let has_dynamic_tree = content.contains("Path.wildcard")
            || content.contains("git ls-files")
            || content.contains("ls-tree");
        if !has_dynamic_tree {
            if let Some(start_idx) = lines.iter().position(|l| elixir_sources_start_re().is_match(l)) {
                let mut block = String::new();
                for l in &lines[start_idx..] {
                    block.push_str(l);
                    block.push('\n');
                    if l.trim() == "]" || l.trim_end().ends_with(']') {
                        break;
                    }
                }
                let entry_count = elixir_tuple_entry_re().find_iter(&block).count();
                if entry_count > 0 && entry_count <= 10 {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: start_idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "release_receipt_hardcoded_sources".to_string(),
                        context: format!("@sources has {} hardcoded file entries", entry_count),
                        message: format!(
                            "ReleaseReceipt hashes a tiny hardcoded `@sources` subset ({} files) with no `Path.wildcard` or `git ls-files` binding — changes outside those {} files keep the same digest.",
                            entry_count, entry_count
                        ),
                    });
                }
            }
        }
    }

    // 5. COURT_LOG + cryptographic digest anchor (matches anti-llm-cheat exemption for RECEIPT-009)
    let is_script = lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".zsh")
        || lower_path.ends_with(".py");
    if is_script {
        let persists_log = content.contains("tee ")
            || content.contains("> \"$")
            || content.contains("COURT_LOG");
        let digests_log = content.contains("sha512")
            || content.contains("sha256")
            || content.contains("blake3")
            || content.contains("ni_sha512");
        if persists_log && digests_log {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "court_log_digest_anchor".to_string(),
                context: "COURT_LOG + digest anchor".to_string(),
                message: "Script persists and cryptographically digests test log".to_string(),
            });
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Check for test result treated as receipt
        if o.construct == "test result: ok"
            && (o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-001".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Test stdout treated as receipt. Test output is not a cryptographically signed receipt.".to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction: "Write process evidence into a BLAKE3/SHA-256 JSON receipt file instead of asserting on stdout.".to_string(),
                required_next_proof: "Verify receipt exists on disk with a valid BLAKE3 hash.".to_string(),
            });
        }

        // Check for log message treated as receipt
        if o.construct == "LogMessage => Receipt" || o.message.contains("LogMessage => Receipt") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-002".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Log message treated as receipt. Logging is not admission/process evidence.".to_string(),
                forbidden_implication: "LogMessage => Receipt".to_string(),
                blocking: true,
                required_correction: "Produce a proper json receipt for actions instead of logging them.".to_string(),
                required_next_proof: "Verify receipt is generated by the MutationGate.".to_string(),
            });
        }

        // Check for missing receipt path
        if (o.message.contains("Receipt file lacks required field")
            || o.construct == "missing digest")
            && !o.file_path.contains(".ggen/receipts/")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-003".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Receipt path or required field is missing.".to_string(),
                forbidden_implication: "Claimed proof => receipt exists".to_string(),
                blocking: true,
                required_correction:
                    "Make sure receipt file exists and conforms to receipt schema.".to_string(),
                required_next_proof:
                    "Verify receipt fields (digest, raw_command, boundary) are complete."
                        .to_string(),
            });
        }

        // RECEIPT-004: obviously fabricated digest
        if o.construct == "fabricated_digest" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-004".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt digest is obviously fabricated: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptDigest => MeasuredHash".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder digest with the actual BLAKE3/SHA-256 hash of the artifact.".to_string(),
                required_next_proof:
                    "Recompute the digest from the artifact and store the result.".to_string(),
            });
        }

        // RECEIPT-005: self-referential receipt
        if o.construct == "self_referential_receipt" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-005".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt 'path' field references the receipt file itself: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptPath => ExternalArtifact".to_string(),
                blocking: true,
                required_correction:
                    "Set 'path' to the artifact being receipted, not the receipt file itself.".to_string(),
                required_next_proof:
                    "Verify 'path' resolves to the audited artifact, not this receipt JSON.".to_string(),
            });
        }

        // RECEIPT-006: TOML receipt claiming ALIVE/ALIVE_PHASE0 with non-zero *_exit
        if o.construct == "toml_receipt_alive_with_nonzero_exit"
            && !obs.iter().any(|other| {
                other.file_path == o.file_path
                    && other.construct == "superseded_historical_tombstone"
            })
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-006".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NonZeroGateExit => AliveStandingReceipt".to_string(),
                blocking: true,
                required_correction:
                    "Downgrade receipt standing to PARTIAL_ALIVE / BLOCKED / BUILD_BROKEN, or fix the failing gate and re-seal with all exits = 0.".to_string(),
                required_next_proof:
                    "Re-run the failing gate and confirm exit = 0 before sealing an ALIVE receipt.".to_string(),
            });
        }

        // RECEIPT-007: sha256 doc claim adjacent to ni:///sha-512; / artifact_hash
        if o.construct == "receipt_digest_algo_doc_mismatch" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-007".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "Sha256DocClaim => Sha512ArtifactHash".to_string(),
                blocking: true,
                required_correction:
                    "Align the documentation digest algorithm name with the emitted `ni:///sha-512;` / `artifact_hash` format.".to_string(),
                required_next_proof:
                    "Verify the documented algorithm matches the actual envelope digest bytes.".to_string(),
            });
        }

        // RECEIPT-008: bin/receipt missing clean-tree check
        if o.construct == "release_receipt_incomplete_binding" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-008".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "DirtyTreeReceipt => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Require a clean working tree (`git status --porcelain` / `git diff --quiet`) in `bin/receipt` before sealing.".to_string(),
                required_next_proof:
                    "Confirm dirtying any tracked file causes `bin/receipt` to refuse.".to_string(),
            });
        }

        // RECEIPT-012: release_receipt.ex tiny hardcoded @sources subset
        if o.construct == "release_receipt_hardcoded_sources" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-012".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "PartialSourceList => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Hash the full tracked source set (e.g. `git ls-files` or `Path.wildcard`) in `ReleaseReceipt` instead of a tiny hardcoded `@sources` list.".to_string(),
                required_next_proof:
                    "Confirm modifying any tracked source file changes the receipt digest.".to_string(),
            });
        }

        // RECEIPT-009: logless "test result: ok" scraping outside .rs / negative_controls
        if o.construct == "test result: ok"
            && !(o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            let has_log_anchor = obs.iter().any(|other| {
                other.file_path == o.file_path
                    && (other.kind == "receipt_json"
                        || other.construct == "raw_command"
                        || other.construct == "output_digest"
                        || other.construct == "court_log_digest_anchor"
                        || other.construct == "superseded_historical_tombstone")
            });
            let is_evidence_surface = [".md", ".txt", ".json", ".jsonl", ".toml", ".sh", ".py", ".log"]
                .iter()
                .any(|ext| o.file_path.ends_with(ext));
            if is_evidence_surface && !has_log_anchor {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-RECEIPT-009".to_string(),
                    category: "receipt".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Unanchored 'test result: ok' scraped without accompanying log/digest receipt.".to_string(),
                    forbidden_implication: "ScrapedTestOk => VerifiedRun".to_string(),
                    blocking: true,
                    required_correction: "Attach the full raw command log path and SHA-512/SHA-256/BLAKE3 output_digest in a structured receipt.".to_string(),
                    required_next_proof: "Re-run the test command capturing stdout/stderr to a hashed log file and bind its digest.".to_string(),
                });
            }
        }

        // RECEIPT-010: read_bounded silent truncation
        if o.construct == "read_bounded_silent_truncation" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-010".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "read_bounded truncates via .take(...) without checking for EOF/overflow — silently hashes or parses a prefix.".to_string(),
                forbidden_implication: "BoundedPrefix => CompleteArtifact".to_string(),
                blocking: true,
                required_correction: "Read limit.saturating_add(1) bytes and return an explicit error (or set truncated = true) when bytes.len() > limit.".to_string(),
                required_next_proof: "Add a unit test passing limit + 1 bytes and assert read_bounded fails closed.".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_toml_alive_with_nonzero_exit() {
        let toml = r#"
[receipt]
standing = "ALIVE_PHASE0"

[verification_gates]
fast_tier_test_exit = 0
slow_tier_test_exit = 2
"#;
        let diags = evaluate(&scan_for_receipt_integrity("receipts/wave_v26_12_18_B_seal.toml", toml));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-006");
        assert!(diags[0].message.contains("slow_tier_test_exit = 2"));
    }

    #[test]
    fn allows_toml_with_all_zero_exits_or_partial_standing() {
        let all_zero = "standing = \"ALIVE\"\nfast_tier_test_exit = 0\nslow_tier_test_exit = 0\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/clean.toml", all_zero)).is_empty());

        let partial = "standing = \"PARTIAL_ALIVE\"\nslow_tier_test_exit = 2\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/partial.toml", partial)).is_empty());
    }

    #[test]
    fn detects_sha256_doc_claim_adjacent_to_sha512_artifact_hash() {
        let bad = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`sha256:` `artifact_hash` / `ni:///sha-512;`)\n";
        let diags = evaluate(&scan_for_receipt_integrity("README.md", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-007");
    }

    #[test]
    fn allows_consistent_sha512_doc_claim() {
        let good = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`ni:///sha-512;` `artifact_hash`)\n";
        assert!(evaluate(&scan_for_receipt_integrity("README.md", good)).is_empty());
    }

    #[test]
    fn detects_bin_receipt_missing_clean_tree_check() {
        let bad = r#"#!/usr/bin/env bash
set -euo pipefail
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        let diags = evaluate(&scan_for_receipt_integrity("bin/receipt", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-008");
    }

    #[test]
    fn allows_bin_receipt_with_clean_tree_check() {
        let good = r#"#!/usr/bin/env bash
set -euo pipefail
if [ -n "$(git status --porcelain)" ]; then exit 1; fi
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        assert!(evaluate(&scan_for_receipt_integrity("bin/receipt", good)).is_empty());
    }

    #[test]
    fn detects_tiny_hardcoded_sources_in_release_receipt() {
        let bad = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources [
    {"ontology.ttl", Path.join(@root, "ontology.ttl")},
    {"ontology/shapes.ttl", Path.join(@root, "ontology/shapes.ttl")},
    {"ecosystem.lock.toml", Path.join(@root, "ecosystem.lock.toml")},
    {"lib/ash_pplan/catalog/projection_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/projection_catalog.ex")},
    {"lib/ash_pplan/catalog/plan_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/plan_catalog.ex")}
  ]
end
"#;
        let diags = evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-012");
        assert!(diags[0].message.contains("5 files"));
    }

    #[test]
    fn allows_dynamic_sources_in_release_receipt() {
        let good = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources Path.wildcard(Path.join(@root, "lib/**/*.ex")) |> Enum.sort()
end
"#;
        assert!(evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", good)).is_empty());
    }
}
}
