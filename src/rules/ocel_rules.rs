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
