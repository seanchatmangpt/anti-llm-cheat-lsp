use std::{collections::BTreeMap, fs, io::Write, path::Path};

use serde_json::{json, Value};
use wasm4pm_compat::ocel::{
    OCELEvent, OCELEventAttribute, OCELObject, OCELRelationship, OCELType, OCEL,
};

use crate::diagnostics::AntiLlmDiagnostic;

/// Object type registry for the ANTI-LLM OCEL 2.0 schema.
/// Six object types — each is a distinct dimension of cheat evidence.
pub fn ocel_object_types() -> Vec<OCELType> {
    vec![
        OCELType { name: "CaseFile".to_string(), attributes: vec![] },
        OCELType { name: "DetectionCode".to_string(), attributes: vec![] },
        OCELType { name: "LawAxis".to_string(), attributes: vec![] },
        OCELType { name: "Receipt".to_string(), attributes: vec![] },
        OCELType { name: "Gate".to_string(), attributes: vec![] },
        OCELType { name: "CodeSymbol".to_string(), attributes: vec![] },
    ]
}

/// Convert a slice of live detections to a proper OCEL 2.0 log.
/// Each `AntiLlmDiagnostic` becomes one `CheatDetected` event bound to at least
/// three object instances (CaseFile, DetectionCode, LawAxis). A summary
/// `ScanComplete` event is appended bound to every unique CaseFile object.
pub fn detections_to_ocel(diagnostics: &[AntiLlmDiagnostic]) -> OCEL {
    // Deduplicate CaseFile objects by file_path
    let mut case_files: BTreeMap<String, OCELObject> = BTreeMap::new();
    // Deduplicate DetectionCode objects by code
    let mut detection_codes: BTreeMap<String, OCELObject> = BTreeMap::new();
    // Deduplicate LawAxis objects by category
    let mut law_axes: BTreeMap<String, OCELObject> = BTreeMap::new();

    for d in diagnostics {
        case_files.entry(d.file_path.clone()).or_insert_with(|| {
            let id = format!("cf_{}", slug(&d.file_path));
            OCELObject::new(id, "CaseFile")
                .with_attribute(OCELEventAttribute::string("path", d.file_path.clone()))
        });

        detection_codes.entry(d.code.clone()).or_insert_with(|| {
            let id = format!("dc_{}", slug(&d.code));
            OCELObject::new(id, "DetectionCode")
                .with_attribute(OCELEventAttribute::string("code", d.code.clone()))
        });

        law_axes.entry(d.category.clone()).or_insert_with(|| {
            let id = format!("la_{}", slug(&d.category));
            OCELObject::new(id, "LawAxis")
                .with_attribute(OCELEventAttribute::string("category", d.category.clone()))
        });
    }

    // Build CheatDetected events — one per diagnostic
    let mut events: Vec<OCELEvent> = diagnostics
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let event_id = format!("ev_cheat_{i}");
            let cf_id = case_files[&d.file_path].id.clone();
            let dc_id = detection_codes[&d.code].id.clone();
            let la_id = law_axes[&d.category].id.clone();

            let mut ev = OCELEvent::new(event_id.clone(), "CheatDetected");
            ev.relationships
                .push(OCELRelationship::new(event_id.clone(), cf_id).qualified("case_file"));
            ev.relationships
                .push(OCELRelationship::new(event_id.clone(), dc_id).qualified("detection_code"));
            ev.relationships
                .push(OCELRelationship::new(event_id.clone(), la_id).qualified("law_axis"));
            ev
        })
        .collect();

    // ScanComplete — bound to every unique CaseFile
    let scan_id = "ev_scan_complete".to_string();
    let mut scan_ev = OCELEvent::new(scan_id.clone(), "ScanComplete");
    for obj in case_files.values() {
        scan_ev
            .relationships
            .push(OCELRelationship::new(scan_id.clone(), obj.id.clone()).qualified("case_file"));
    }
    events.push(scan_ev);

    let mut objects: Vec<OCELObject> = Vec::new();
    objects.extend(case_files.into_values());
    objects.extend(detection_codes.into_values());
    objects.extend(law_axes.into_values());

    let event_types = vec![
        OCELType { name: "CheatDetected".to_string(), attributes: vec![] },
        OCELType { name: "ScanComplete".to_string(), attributes: vec![] },
    ];

    OCEL { event_types, object_types: ocel_object_types(), events, objects }
}

/// Slugify a string to a valid identifier fragment (alphanumeric + underscore).
fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect()
}

/// Build the static compatibility OCEL schema log using `"."` as the
/// repository path placeholder. Prefer [`detections_to_ocel`] for live scan
/// findings and [`generate_anti_llm_ocel_log_for_dir`] when a root directory
/// is known.
pub fn generate_anti_llm_ocel_log() -> OCEL {
    generate_anti_llm_ocel_log_for_dir(".")
}

/// Build the compatibility OCEL schema log bound to `dir`.
///
/// Hardcoded host paths, fabricated digest values, and premature completion
/// statuses are intentionally omitted; digest verification lives in the
/// receipt written by [`write_ocel_outputs`].
pub fn generate_anti_llm_ocel_log_for_dir(dir: &str) -> OCEL {
    // 1. Create Objects
    let objects = vec![
        OCELObject::new("repo_lsp_max".to_string(), "Repository")
            .with_attribute(OCELEventAttribute::string("name", "lsp-max".to_string()))
            .with_attribute(OCELEventAttribute::string("path", dir.to_string())),
        OCELObject::new("crate_anti_llm_cheat_lsp".to_string(), "Crate")
            .with_attribute(OCELEventAttribute::string("name", "anti-llm-cheat-lsp".to_string())),
        OCELObject::new("file_server_rs".to_string(), "File").with_attribute(
            OCELEventAttribute::string(
                "path",
                "crates/anti-llm-cheat-lsp/src/server.rs".to_string(),
            ),
        ),
        OCELObject::new("range_server_rs_1".to_string(), "FileRange")
            .with_attribute(OCELEventAttribute::string(
                "file",
                "crates/anti-llm-cheat-lsp/src/server.rs".to_string(),
            ))
            .with_attribute(OCELEventAttribute::integer("line", 42)),
        OCELObject::new("cp_ocel_compat_001".to_string(), "Checkpoint")
            .with_attribute(OCELEventAttribute::string("name", "OCEL-COMPAT-001".to_string()))
            .with_attribute(OCELEventAttribute::string("status", "UNKNOWN".to_string())),
        OCELObject::new("diag_code_ocel_001".to_string(), "DiagnosticCode")
            .with_attribute(OCELEventAttribute::string("code", "ANTI-LLM-OCEL-001".to_string())),
        OCELObject::new("forbidden_imp_ocel_001".to_string(), "ForbiddenImplication")
            .with_attribute(OCELEventAttribute::string(
                "implication",
                "DiagnosticEmitted => ProcessEvidenceRecorded".to_string(),
            )),
        OCELObject::new("diag_instance_1".to_string(), "Diagnostic")
            .with_attribute(OCELEventAttribute::string("code", "ANTI-LLM-OCEL-001".to_string()))
            .with_attribute(OCELEventAttribute::string(
                "message",
                "Diagnostic emitted without corresponding OCEL process event".to_string(),
            )),
        OCELObject::new("receipt_ocel_json".to_string(), "Receipt").with_attribute(
            OCELEventAttribute::string(
                "path",
                "crates/anti-llm-cheat-lsp/ocel/anti_llm_cheat_lsp_ocel.receipt.json".to_string(),
            ),
        ),
        OCELObject::new("digest_ocel_json".to_string(), "Digest")
            .with_attribute(OCELEventAttribute::string("algorithm", "BLAKE3".to_string()))
            .with_attribute(OCELEventAttribute::string("value", "UNCOMPUTED".to_string())),
        OCELObject::new("feature_row_001".to_string(), "Lsp318FeatureRow").with_attribute(
            OCELEventAttribute::string("name", "lsp318-feature-row-001".to_string()),
        ),
        OCELObject::new("fixture_changelog_laundering".to_string(), "NegativeControlFixture")
            .with_attribute(OCELEventAttribute::string(
                "name",
                "fixture-changelog-laundering".to_string(),
            )),
    ];

    // 2. Create Events with E2O relationships embedded
    let mut ev_repo_scan = OCELEvent::new("ev_repo_scan".to_string(), "RepositoryScanned");
    ev_repo_scan.relationships.push(
        OCELRelationship::new("ev_repo_scan".to_string(), "repo_lsp_max".to_string())
            .qualified("repository"),
    );

    let mut ev_file_obs = OCELEvent::new("ev_file_obs".to_string(), "FileObserved");
    ev_file_obs.relationships.push(
        OCELRelationship::new("ev_file_obs".to_string(), "file_server_rs".to_string())
            .qualified("observed_file"),
    );

    let mut ev_diag_emit = OCELEvent::new("ev_diag_emit".to_string(), "DiagnosticEmitted");
    ev_diag_emit.relationships.push(
        OCELRelationship::new("ev_diag_emit".to_string(), "range_server_rs_1".to_string())
            .qualified("range"),
    );
    ev_diag_emit.relationships.push(
        OCELRelationship::new("ev_diag_emit".to_string(), "diag_code_ocel_001".to_string())
            .qualified("code"),
    );
    ev_diag_emit.relationships.push(
        OCELRelationship::new("ev_diag_emit".to_string(), "forbidden_imp_ocel_001".to_string())
            .qualified("forbidden_implication"),
    );
    ev_diag_emit.relationships.push(
        OCELRelationship::new("ev_diag_emit".to_string(), "cp_ocel_compat_001".to_string())
            .qualified("checkpoint"),
    );

    let mut ev_receipt_val = OCELEvent::new("ev_receipt_val".to_string(), "ReceiptValidated");
    ev_receipt_val.relationships.push(
        OCELRelationship::new("ev_receipt_val".to_string(), "receipt_ocel_json".to_string())
            .qualified("receipt"),
    );
    ev_receipt_val.relationships.push(
        OCELRelationship::new("ev_receipt_val".to_string(), "digest_ocel_json".to_string())
            .qualified("digest"),
    );
    ev_receipt_val.relationships.push(
        OCELRelationship::new("ev_receipt_val".to_string(), "cp_ocel_compat_001".to_string())
            .qualified("checkpoint"),
    );

    let mut ev_lsp318 = OCELEvent::new("ev_lsp318".to_string(), "Lsp318FeatureExercised");
    ev_lsp318.relationships.push(
        OCELRelationship::new("ev_lsp318".to_string(), "feature_row_001".to_string())
            .qualified("feature_row"),
    );

    let mut ev_neg_control =
        OCELEvent::new("ev_neg_control".to_string(), "NegativeControlExecuted");
    ev_neg_control.relationships.push(
        OCELRelationship::new(
            "ev_neg_control".to_string(),
            "fixture_changelog_laundering".to_string(),
        )
        .qualified("fixture"),
    );

    let ev_failset = OCELEvent::new("ev_failset".to_string(), "FailsetUpdated");

    let events = vec![
        ev_repo_scan,
        ev_file_obs,
        ev_diag_emit,
        ev_receipt_val,
        ev_lsp318,
        ev_neg_control,
        ev_failset,
    ];

    OCEL {
        event_types: vec![
            OCELType { name: "RepositoryScanned".to_string(), attributes: vec![] },
            OCELType { name: "FileObserved".to_string(), attributes: vec![] },
            OCELType { name: "DiagnosticEmitted".to_string(), attributes: vec![] },
            OCELType { name: "ReceiptValidated".to_string(), attributes: vec![] },
            OCELType { name: "Lsp318FeatureExercised".to_string(), attributes: vec![] },
            OCELType { name: "NegativeControlExecuted".to_string(), attributes: vec![] },
            OCELType { name: "FailsetUpdated".to_string(), attributes: vec![] },
        ],
        object_types: vec![
            OCELType { name: "Repository".to_string(), attributes: vec![] },
            OCELType { name: "Crate".to_string(), attributes: vec![] },
            OCELType { name: "File".to_string(), attributes: vec![] },
            OCELType { name: "FileRange".to_string(), attributes: vec![] },
            OCELType { name: "Checkpoint".to_string(), attributes: vec![] },
            OCELType { name: "DiagnosticCode".to_string(), attributes: vec![] },
            OCELType { name: "ForbiddenImplication".to_string(), attributes: vec![] },
            OCELType { name: "Diagnostic".to_string(), attributes: vec![] },
            OCELType { name: "Receipt".to_string(), attributes: vec![] },
            OCELType { name: "Digest".to_string(), attributes: vec![] },
            OCELType { name: "Lsp318FeatureRow".to_string(), attributes: vec![] },
            OCELType { name: "NegativeControlFixture".to_string(), attributes: vec![] },
        ],
        events,
        objects,
    }
}

/// Fallibly serialize an [`OCEL`] log to a JSON [`Value`].
pub fn try_serialize_ocel_log(log: &OCEL) -> Result<Value, serde_json::Error> {
    serde_json::to_value(log)
}

/// Serialize an [`OCEL`] log to a JSON [`Value`], returning [`Value::Null`] if
/// serialization fails. Prefer [`try_serialize_ocel_log`] when errors must be
/// surfaced.
pub fn serialize_ocel_log(log: &OCEL) -> Value {
    try_serialize_ocel_log(log).unwrap_or(Value::Null)
}

/// Atomically write `bytes` to `path` via sibling temp file, `sync_all`, and
/// `rename`. Removes the temp file on failure.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("output");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{}", std::process::id(), uuid::Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

pub fn write_ocel_outputs(dir: &str) -> Result<(), Box<dyn std::error::Error>> {
    let base_dir = Path::new(dir).join("ocel");
    fs::create_dir_all(&base_dir)?;

    // Serialize and validate OCEL before touching target files; hash the final
    // bytes so receipt and file are consistent.
    let ocel_json_path = base_dir.join("anti_llm_cheat_lsp_ocel.json");
    let ocel_log = generate_anti_llm_ocel_log_for_dir(dir);
    let ocel_json = try_serialize_ocel_log(&ocel_log)?;
    let ocel_content = serde_json::to_string_pretty(&ocel_json)?;
    parse_and_validate_ocel_json(&ocel_content).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("serialized OCEL JSON failed validation: {e}"),
        )
    })?;
    let hash_val = blake3::hash(ocel_content.as_bytes()).to_hex().to_string();
    write_file_atomic(&ocel_json_path, ocel_content.as_bytes())?;

    // Write Gap Report — honest status since this static export does not run gap analysis.
    let gap_report_path = base_dir.join("ocel_gap_report.md");
    let gap_report = "# OCEL Gap Report\n\nStatus: UNKNOWN\n\nGap analysis was not executed by this static OCEL template export. Run a full workspace scan to evaluate live findings.\n";
    write_file_atomic(&gap_report_path, gap_report.as_bytes())?;

    // Write Receipt — digest covers the exact bytes written to the OCEL JSON file.
    let receipt_path = base_dir.join("anti_llm_cheat_lsp_ocel.receipt.json");
    let receipt_json = json!({
        "digest": hash_val,
        "digest_algorithm": "BLAKE3",
        "boundary": "crates/anti-llm-cheat-lsp/ocel",
        "checkpoint": "OCEL-COMPAT-001",
        "status": "UNVERIFIED"
    });
    let receipt_content = serde_json::to_string_pretty(&receipt_json)?;
    write_file_atomic(&receipt_path, receipt_content.as_bytes())?;

    Ok(())
}

pub fn parse_and_validate_ocel_json(json_str: &str) -> Result<OCEL, String> {
    let val: Value = serde_json::from_str(json_str).map_err(|e| e.to_string())?;
    if !val.is_object() {
        return Err("OCEL payload must be a JSON object".to_string());
    }
    serde_json::from_value(val).map_err(|e| e.to_string())
}
