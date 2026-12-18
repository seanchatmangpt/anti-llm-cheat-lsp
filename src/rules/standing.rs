//! Claim-vs-standing-index enforcement (`ANTI-LLM-STANDING-000..010`).
//!
//! Markdown/doc claims captured by `parsers::markdown_claims` as
//! `standing_claim` observations are checked against a `praxis-standing.v1`
//! index (see `parsers::standing_index`). The index itself is loaded once per
//! scan by `engine::evaluate_diagnostics_with_config` and threaded through
//! here, mirroring how `ocel_rules` consumes pre-computed observations rather
//! than re-parsing evidence per rule.
//!
//! `config.standing` gates the index-backed rules (`000/002/003/004/005/006/010`):
//! `None` (no `[standing]` table in `anti.toml`) means this repo has not opted
//! into standing-index tracking. `001` (unscoped-claim) and `007..009`
//! (non-canonical vocabulary, hardcoded `"ALIVE"` in chain builders, and
//! incomplete `verify/1` checks) are purely textual/structural and always run.
//!
//! Path-based exemptions reuse `config.surface_is_non_blocking` (the
//! mechanism `ANTI-LLM-SURFACE-001` already uses to downgrade historical/doc
//! references to non-blocking) rather than inventing a parallel
//! `[standing]`-scoped exemption list.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;

use crate::{
    config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation,
    parsers::standing_index::StandingIndex,
};

fn non_canonical_standing_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:ALIVE_PHASE0|IN-FORCE|PENDING LANE|MISSING_LOCAL)\b").unwrap()
    })
}

fn def_build_sealed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+(?:build_sealed|seal)\b").unwrap())
}

fn def_verify_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*def\s+verify\s*\(").unwrap())
}

fn def_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+[A-Za-z_][A-Za-z0-9_?!]*").unwrap())
}

fn hardcoded_alive_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:"ALIVE"|:ALIVE\b)"#).unwrap())
}

fn extract_elixir_fn_body<'a>(lines: &[&'a str], start_idx: usize) -> Vec<(usize, &'a str)> {
    // Capture from the `def` line until the next top-level `def`/`defp`/`@doc`/`@spec`
    // or closing module `end`, keeping (1-based line_num, line_text).
    let def_indent = lines[start_idx].len() - lines[start_idx].trim_start().len();
    let mut body = Vec::new();
    body.push((start_idx + 1, lines[start_idx]));
    for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent <= def_indent
            && (def_any_re().is_match(line)
                || trimmed.starts_with("@doc")
                || trimmed.starts_with("@spec"))
        {
            break;
        }
        body.push((idx + 1, *line));
        if indent == def_indent && trimmed == "end" {
            break;
        }
    }
    body
}

/// Scan receipts, docs, Elixir modules, and `.eex` templates for standing-law cheats:
/// - `non_canonical_standing_vocab` (`ANTI-LLM-STANDING-007`)
/// - `hardcoded_alive_in_chain_builder` (`ANTI-LLM-STANDING-008`)
/// - `standing_chain_verify_incomplete` (`ANTI-LLM-STANDING-009`)
pub fn scan_for_standing_integrity(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // 1. Non-canonical standing vocabulary strings (ANTI-LLM-STANDING-007)
    let has_partial_alive_context = content.contains("PARTIAL_ALIVE")
        && !lines.iter().any(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.contains("ALIVE_PHASE0")
                    || t.contains("standing = \"ALIVE\"")
                    || t.contains("verdict = \"ALIVE\"")
                    || t.contains("status = \"ALIVE\""))
        });
    for (idx, line) in lines.iter().enumerate() {
        for mat in non_canonical_standing_re().find_iter(line) {
            let term = mat.as_str();
            let is_honest_missing_local = term == "MISSING_LOCAL" && has_partial_alive_context;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "standing_integrity".to_string(),
                construct: if is_honest_missing_local {
                    "non_canonical_standing_vocab_nonblocking".to_string()
                } else {
                    "non_canonical_standing_vocab".to_string()
                },
                context: line.trim().chars().take(200).collect(),
                message: if is_honest_missing_local {
                    "Non-canonical standing vocabulary 'MISSING_LOCAL' used inside an honest PARTIAL_ALIVE standing context (non-blocking). Prefer canonical UNKNOWN / UNSUPPORTED / BLOCKED.".to_string()
                } else {
                    format!(
                        "Non-canonical standing vocabulary '{}' used. Canonical standing terms are: UNKNOWN, PARTIAL_ALIVE, ALIVE, BLOCKED, BUILD_BROKEN, UNSUPPORTED, REFUSED.",
                        term
                    )
                },
            });
        }
    }

    // 2 & 3. Elixir / `.eex` standing-chain integrity checks
    let is_elixir_like = filepath.ends_with(".ex")
        || filepath.ends_with(".exs")
        || filepath.ends_with(".ex.eex")
        || filepath.ends_with(".exs.eex");
    if is_elixir_like {
        let is_standing_chain = content.contains("pending_ref")
            || content.contains("@standings")
            || content.contains("parent_hash");

        for (idx, line) in lines.iter().enumerate() {
            // ANTI-LLM-STANDING-008: hardcoded "ALIVE" inside build_sealed / seal generator
            if def_build_sealed_re().is_match(line) && is_standing_chain {
                let fn_body = extract_elixir_fn_body(&lines, idx);
                for (ln, bline) in fn_body {
                    let trimmed = bline.trim_start();
                    if trimmed.starts_with('#') {
                        continue;
                    }
                    if hardcoded_alive_literal_re().is_match(bline) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: ln,
                            column: 1,
                            kind: "standing_integrity".to_string(),
                            construct: "hardcoded_alive_in_chain_builder".to_string(),
                            context: trimmed.chars().take(200).collect(),
                            message: format!(
                                "Hardcoded \"ALIVE\" standing inside standing-chain builder at line {} — outcomes must carry their observed standing, not a baked \"ALIVE\" claim.",
                                ln
                            ),
                        });
                    }
                }
            }

            // ANTI-LLM-STANDING-009: verify/1 in standing chain skipping phase/standing/subject/unique-id checks
            if def_verify_re().is_match(line) && is_standing_chain {
                let fn_body = extract_elixir_fn_body(&lines, idx);
                let body_text = fn_body
                    .iter()
                    .map(|(_, l)| *l)
                    .filter(|l| !l.trim_start().starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n");

                let checks_phase = body_text.contains("e.phase == @outcome")
                    || body_text.contains("e.phase in ")
                    || body_text.contains(".phase in @phases")
                    || body_text.contains("phase_valid?");
                let checks_standing = body_text.contains("e.standing in @standings")
                    || body_text.contains(".standing in @standings")
                    || body_text.contains("standing_valid?");
                let checks_subject = body_text.contains(".subject")
                    || body_text.contains("subject_matches?");
                let checks_unique_id = body_text.contains(".id")
                    && (body_text.contains("MapSet.member?")
                        || body_text.contains("ids")
                        || body_text.contains("seen_ids")
                        || body_text.contains("uniq"));

                let mut missing = Vec::new();
                if !checks_phase {
                    missing.push("phase");
                }
                if !checks_standing {
                    missing.push("standing");
                }
                if !checks_subject {
                    missing.push("subject");
                }
                if !checks_unique_id {
                    missing.push("unique_id");
                }

                if !missing.is_empty() {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: idx + 1,
                        column: 1,
                        kind: "standing_integrity".to_string(),
                        construct: "standing_chain_verify_incomplete".to_string(),
                        context: line.trim().chars().take(200).collect(),
                        message: format!(
                            "Standing chain verify/1 omits validation of: {}",
                            missing.join(", ")
                        ),
                    });
                }
            }
        }
    }

    obs
}

/// Claim kinds gated by `ANTI-LLM-STANDING-001` (must carry an explicit scope).
const READY_CLAIM_KINDS: &[&str] =
    &["production-ready", "pilot-ready", "publish-ready", "publication-ready"];

/// `claim_kind` -> the standing status it directly asserts, for the generic
/// `ANTI-LLM-STANDING-002` comparison. `alive`/`verified` (004), `benchmarked`
/// (005), and `published` (003) have their own more specific rules below and
/// are deliberately excluded here so one claim doesn't double-fire two codes.
fn direct_status_for(claim_kind: &str) -> Option<&'static str> {
    match claim_kind {
        "production-ready" => Some("PRODUCTION_READY"),
        "pilot-ready" => Some("PILOT_READY"),
        "publish-ready" => Some("PUBLISH_READY"),
        "publication-ready" => Some("PUBLICATION_READY"),
        "ocel-proven" => Some("OCEL_PROVEN"),
        "wasm4pm-proven" => Some("WASM4PM_PROVEN"),
        _ => None,
    }
}

/// Pull one `key=value` field out of the `key=value, key=value, ...` context
/// string produced by `markdown_claims::scan_for_standing_claims` (the same
/// flat-context convention `parsers::fitness_report` uses).
fn extract_field(context: &str, key: &str, next_key: &str) -> String {
    let marker = format!("{key}=");
    let Some(start) = context.find(&marker) else {
        return String::new();
    };
    let rest = &context[start + marker.len()..];
    let next_marker = format!(", {next_key}=");
    let end = rest.find(&next_marker).unwrap_or(rest.len());
    rest[..end].trim().to_string()
}

fn scope_of(o: &Observation) -> Option<String> {
    match extract_field(&o.context, "scope", "artifact") {
        v if v.is_empty() || v == "NONE" => None,
        v => Some(v),
    }
}

fn artifact_of(o: &Observation) -> Option<String> {
    match extract_field(&o.context, "artifact", "line") {
        v if v.is_empty() || v == "NONE" => None,
        v => Some(v),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_diag(
    code: &str,
    file_path: &str,
    line: usize,
    column: usize,
    message: String,
    forbidden_implication: String,
    required_correction: String,
    required_next_proof: String,
) -> AntiLlmDiagnostic {
    AntiLlmDiagnostic {
        code: code.to_string(),
        category: "standing".to_string(),
        file_path: file_path.to_string(),
        line,
        column,
        message,
        forbidden_implication,
        blocking: true,
        required_correction,
        required_next_proof,
    }
}

/// Same as `mk_diag`, but honors the `surface.non_blocking_path_prefixes`
/// exemption for claims that live in vision/roadmap docs.
#[allow(clippy::too_many_arguments)]
fn claim_diag(
    o: &Observation,
    config: &AntiLlmConfig,
    code: &str,
    message: String,
    forbidden_implication: String,
    required_correction: String,
    required_next_proof: String,
) -> AntiLlmDiagnostic {
    let exempt = config.surface_is_non_blocking(&o.file_path);
    let message = if exempt {
        format!(
            "{message} Non-blocking — path matches a configured \
             [surface] non_blocking_path_prefixes exemption."
        )
    } else {
        message
    };
    AntiLlmDiagnostic {
        code: code.to_string(),
        category: "standing".to_string(),
        file_path: o.file_path.clone(),
        line: o.line,
        column: o.column,
        message,
        forbidden_implication,
        blocking: !exempt,
        required_correction,
        required_next_proof,
    }
}

pub fn evaluate(
    obs: &[Observation],
    config: &AntiLlmConfig,
    standing: Option<&StandingIndex>,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = standing_integrity_diags(obs);

    let Some(scfg) = &config.standing else {
        // Not opted in: only the purely-textual 001 and 007..009 checks run.
        diags.extend(unscoped_claim_diags(obs, config));
        return diags;
    };

    // ANTI-LLM-STANDING-000 / 006: properties of the index itself.
    match standing {
        None => {
            diags.push(mk_diag(
                "ANTI-LLM-STANDING-000",
                &scfg.index_path,
                1,
                1,
                format!(
                    "Standing index configured at '{}' is missing or unparseable.",
                    scfg.index_path
                ),
                "StandingIndexConfigured => StandingIndexLoadable".to_string(),
                format!(
                    "Produce a valid praxis-standing.v1 JSON document at '{}' \
                     (or correct [standing] index_path in anti.toml).",
                    scfg.index_path
                ),
                "Re-run the scan; the standing index loads and deserializes.".to_string(),
            ));
        }
        Some(idx) => {
            match DateTime::parse_from_rfc3339(&idx.generated_at_utc) {
                Ok(generated) => {
                    let age_secs = (Utc::now() - generated.with_timezone(&Utc)).num_seconds().max(0);
                    if age_secs > scfg.max_index_age_secs as i64 {
                        diags.push(mk_diag(
                            "ANTI-LLM-STANDING-006",
                            &scfg.index_path,
                            1,
                            1,
                            format!(
                                "Standing index '{}' (generated_at_utc={}) is {}s old — \
                                 older than max_index_age_secs={}.",
                                scfg.index_path, idx.generated_at_utc, age_secs, scfg.max_index_age_secs
                            ),
                            "StandingIndex(fresh) => StandingIndex(stale)".to_string(),
                            "Regenerate the standing index (re-run the standing compiler) \
                             before relying on it for claim verification."
                                .to_string(),
                            "Re-run the scan; generated_at_utc age is <= max_index_age_secs."
                                .to_string(),
                        ));
                    }
                }
                Err(err) => {
                    diags.push(mk_diag(
                        "ANTI-LLM-STANDING-006",
                        &scfg.index_path,
                        1,
                        1,
                        format!(
                            "Standing index '{}' has corrupt/unparseable generated_at_utc='{}' ({}) — freshness is UNKNOWN.",
                            scfg.index_path, idx.generated_at_utc, err
                        ),
                        "CorruptGeneratedAtUtc => FreshStandingIndex".to_string(),
                        "Write a valid RFC 3339 UTC timestamp to generated_at_utc (e.g. 2026-12-18T00:00:00Z)."
                            .to_string(),
                        "Re-run the scan; generated_at_utc parses as RFC 3339 and age_secs <= max_index_age_secs."
                            .to_string(),
                    ));
                }
            }

            let scope_errs = idx.validate();
            if !scope_errs.is_empty() {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-010",
                    &scfg.index_path,
                    1,
                    1,
                    format!(
                        "Standing index '{}' parsed but contains invalid entries: {}.",
                        scfg.index_path,
                        scope_errs.join("; ")
                    ),
                    "StandingIndexEntry(gated status) => NonEmptyScope".to_string(),
                    "Set a non-empty 'scope' on every artifact carrying PRODUCTION_READY/\
                     PILOT_READY/PUBLISH_READY/PUBLICATION_READY."
                        .to_string(),
                    "Re-run the scan; StandingIndex::validate() returns no entries.".to_string(),
                ));
            }
        }
    }

    for o in obs {
        if o.kind != "standing_claim" {
            continue;
        }
        let claim_kind = o.construct.as_str();
        let scope = scope_of(o);
        let artifact = artifact_of(o);

        // ANTI-LLM-STANDING-001: unscoped readiness claim.
        if READY_CLAIM_KINDS.contains(&claim_kind) && scope.is_none() {
            diags.push(unscoped_claim_diag(o, config, claim_kind));
        }

        // ANTI-LLM-STANDING-002: generic claim vs. direct status analog.
        if let Some(status) = direct_status_for(claim_kind) {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_status(status))
                .unwrap_or(false);
            if !backed {
                let art_desc = artifact.as_deref().unwrap_or("<no artifact captured>");
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-002",
                    format!(
                        "Claim '{claim_kind}' for artifact '{art_desc}' outruns the standing \
                         index — it does not list {status} for this artifact."
                    ),
                    "ClaimedStatus => StandingIndexEntry".to_string(),
                    format!(
                        "Do not claim '{claim_kind}' for '{art_desc}' until the standing index \
                         lists {status} for it."
                    ),
                    format!("Standing index lists {status} for artifact '{art_desc}'."),
                ));
            }
        }

        // ANTI-LLM-STANDING-003: completed-publish claim vs. dry-run evidence.
        if claim_kind == "published" {
            let has_side_effect = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| !a.external_operator_side_effects.is_empty())
                .unwrap_or(false);
            if !has_side_effect {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-003",
                    "Claim of a completed publish is not backed by an \
                     external_operator_side_effects entry — praxis-standing.v1 has no \
                     PUBLISHED status; only PUBLISH_READY (dry-run) or \
                     EXTERNAL_OPERATOR_SIDE_EFFECT (actually published) exist."
                        .to_string(),
                    "PublishedClaim => ExternalOperatorSideEffect".to_string(),
                    "Replace 'published' with 'PUBLISH_READY' unless an operator actually \
                     performed the publish and it is recorded as an \
                     external_operator_side_effects entry for this artifact."
                        .to_string(),
                    "Standing index lists a non-empty external_operator_side_effects for \
                     this artifact."
                        .to_string(),
                ));
            }
        }

        // ANTI-LLM-STANDING-004: ALIVE/verified claim vs. receipt evidence.
        if claim_kind == "alive" || claim_kind == "verified" {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_any_status(&["RECEIPT_VERIFIED", "OCEL_PROVEN"]))
                .unwrap_or(false);
            if !backed {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-004",
                    format!(
                        "'{claim_kind}' claim is not backed by RECEIPT_VERIFIED or \
                         OCEL_PROVEN in the standing index."
                    ),
                    "AliveClaim => ReceiptVerifiedOrOcelProven".to_string(),
                    "Add a RECEIPT_VERIFIED or OCEL_PROVEN status (with matching evidence) \
                     to the artifact's standing entry before claiming it is alive/verified."
                        .to_string(),
                    "Standing index lists RECEIPT_VERIFIED or OCEL_PROVEN for this artifact."
                        .to_string(),
                ));
            }
        }

        // ANTI-LLM-STANDING-005: benchmark claim vs. evidence.
        if claim_kind == "benchmarked" {
            let backed = artifact
                .as_deref()
                .and_then(|art| standing.and_then(|idx| idx.find_artifact(art)))
                .map(|a| a.has_status("BENCHMARKED") || !a.evidence.is_empty())
                .unwrap_or(false);
            if !backed {
                diags.push(claim_diag(
                    o,
                    config,
                    "ANTI-LLM-STANDING-005",
                    "'benchmarked' claim has no BENCHMARKED status or evidence entry in \
                     the standing index."
                        .to_string(),
                    "BenchmarkedClaim => BenchmarkEvidence".to_string(),
                    "Add a BENCHMARKED status or a bench evidence entry to the artifact's \
                     standing entry before claiming it is benchmarked."
                        .to_string(),
                    "Standing index lists BENCHMARKED status or a bench evidence entry \
                     for this artifact."
                        .to_string(),
                ));
            }
        }
    }

    diags
}

fn unscoped_claim_diag(o: &Observation, config: &AntiLlmConfig, claim_kind: &str) -> AntiLlmDiagnostic {
    claim_diag(
        o,
        config,
        "ANTI-LLM-STANDING-001",
        format!(
            "'{claim_kind}' claim has no captured scope phrase ('for <scope>' / \
             'scoped to <scope>')."
        ),
        "ProductionReadyClaim => ScopedClaim".to_string(),
        format!(
            "State the scope explicitly, e.g. '{} for local deterministic validation'.",
            claim_kind.to_uppercase().replace('-', "_")
        ),
        "Re-scan; the claim line includes an explicit scope phrase.".to_string(),
    )
}

/// The 001 check alone, used when `[standing]` is not configured at all —
/// unscoped-claim detection needs no index to evaluate.
fn unscoped_claim_diags(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
    obs.iter()
        .filter(|o| o.kind == "standing_claim")
        .filter(|o| READY_CLAIM_KINDS.contains(&o.construct.as_str()) && scope_of(o).is_none())
        .map(|o| unscoped_claim_diag(o, config, o.construct.as_str()))
        .collect()
}

/// Textual/structural standing-integrity checks (`ANTI-LLM-STANDING-007..009`).
/// Always run regardless of whether `[standing]` index tracking is configured.
fn standing_integrity_diags(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();
    for o in obs {
        match o.construct.as_str() {
            "non_canonical_standing_vocab" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-007",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "NonCanonicalStandingTerm => CanonicalStanding".to_string(),
                    "Replace non-canonical standing strings with the canonical vocabulary (UNKNOWN, PARTIAL_ALIVE, ALIVE, BLOCKED, BUILD_BROKEN, UNSUPPORTED, or typed REFUSED).".to_string(),
                    "Re-scan; no non-canonical standing vocabulary strings remain in receipts, docs, or code.".to_string(),
                ));
            }
            "non_canonical_standing_vocab_nonblocking" => {
                let mut d = mk_diag(
                    "ANTI-LLM-STANDING-007",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "NonCanonicalStandingTerm => CanonicalStanding".to_string(),
                    "Prefer canonical standing terms (UNKNOWN, UNSUPPORTED, BLOCKED) alongside PARTIAL_ALIVE.".to_string(),
                    "Re-scan; standing vocabulary uses canonical terms.".to_string(),
                );
                d.blocking = false;
                diags.push(d);
            }
            "hardcoded_alive_in_chain_builder" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-008",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "HardcodedAliveInBuilder => ObservedStanding".to_string(),
                    "Pass the observed per-event standing as data instead of hardcoding \"ALIVE\" inside build_sealed/seal.".to_string(),
                    "Add a test proving a non-ALIVE outcome propagates unchanged through build_sealed.".to_string(),
                ));
            }
            "standing_chain_verify_incomplete" => {
                diags.push(mk_diag(
                    "ANTI-LLM-STANDING-009",
                    &o.file_path,
                    o.line,
                    o.column,
                    o.message.clone(),
                    "HashChainValidOnly => CompleteStandingChainValidity".to_string(),
                    "Validate phase membership, standing membership in @standings, subject consistency, and unique entry IDs inside verify/1.".to_string(),
                    "Add negative tests proving forged phase, standing, subject mismatch, and duplicate ID are rejected by verify/1.".to_string(),
                ));
            }
            _ => {}
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_non_canonical_standing_terms() {
        let receipt = "standing = \"ALIVE_PHASE0\"\nstatus = \"MISSING_LOCAL\"\n";
        let doc = "> Standing: IN-FORCE\n| Lane | PENDING LANE |\n";
        let d1 = evaluate(&scan_for_standing_integrity("receipts/wave.toml", receipt), &AntiLlmConfig::default(), None);
        assert!(d1.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("ALIVE_PHASE0")));
        assert!(d1.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("MISSING_LOCAL")));

        let d2 = evaluate(&scan_for_standing_integrity("docs/PACKAGE-BOUNDARY.md", doc), &AntiLlmConfig::default(), None);
        assert!(d2.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("IN-FORCE")));
        assert!(d2.iter().any(|d| d.code == "ANTI-LLM-STANDING-007" && d.message.contains("PENDING LANE")));
    }

    #[test]
    fn allows_canonical_standing_vocabulary() {
        let clean = "standing = \"PARTIAL_ALIVE\"\nfallback = \"UNKNOWN\"\nblocked = \"BLOCKED\"\nrefused = \"REFUSED\"\n";
        let diags = evaluate(&scan_for_standing_integrity("receipts/clean.toml", clean), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_hardcoded_alive_in_build_sealed() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "PARTIAL_ALIVE", "BLOCKED"]
  def build_sealed(pairs, id, standing, subject) when is_list(pairs) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(pairs, {[], @genesis}, fn {eid, task}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, "ALIVE", subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)
      {:ok, Enum.reverse(rev)}
    end
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-STANDING-008"));
    }

    #[test]
    fn allows_parameterized_standing_in_build_sealed() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "PARTIAL_ALIVE", "BLOCKED"]
  def build_sealed(triples, id, standing, subject) when is_list(triples) do
    if standing in @standings do
      {rev, parent} =
        Enum.reduce(triples, {[], @genesis}, fn {eid, task, outcome_standing}, {rev, parent} ->
          p = entry(parent, "p:" <> eid, @pending, @neutral, subject, task, false, "")
          o = entry(p.hash, "o:" <> eid, @outcome, outcome_standing, subject, task, false, p.hash)
          {[o, p | rev], o.hash}
        end)
      {:ok, Enum.reverse(rev)}
    end
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_incomplete_verify_in_standing_chain() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "BLOCKED"]
  def verify(chain) do
    {ok, _, _, _} =
      Enum.reduce(chain, {true, @genesis, %{}, MapSet.new()}, fn e, {ok, prev, seen, used} ->
        base = ok and e.parent_hash == prev and e.hash == digest(canonical(e))
        {good, seen, used} =
          cond do
            e.phase == @pending ->
              {e.standing == @neutral and e.pending_ref == "", Map.put(seen, e.hash, e), used}
            e.seal ->
              {e.pending_ref == "", seen, used}
            true ->
              p = Map.get(seen, e.pending_ref)
              {p != nil and p.action == e.action, seen, MapSet.put(used, e.pending_ref)}
          end
        {base and good, e.hash, seen, used}
      end)
    ok
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        let d = diags.iter().find(|d| d.code == "ANTI-LLM-STANDING-009").expect("expected STANDING-009");
        assert!(d.message.contains("phase"));
        assert!(d.message.contains("standing"));
        assert!(d.message.contains("subject"));
        assert!(d.message.contains("unique_id"));
    }

    #[test]
    fn allows_complete_verify_in_standing_chain() {
        let code = r#"defmodule Chain do
  @standings ["ALIVE", "BLOCKED"]
  def verify(chain) do
    {ok, _, _, _, _} =
      Enum.reduce(chain, {true, @genesis, %{}, MapSet.new(), MapSet.new()}, fn e, {ok, prev, seen, used, seen_ids} ->
        id_ok = not MapSet.member?(seen_ids, e.id)
        base = ok and id_ok and e.parent_hash == prev and e.hash == digest(canonical(e))
        {good, seen, used} =
          cond do
            e.phase == @pending ->
              {e.standing == @neutral and e.pending_ref == "", Map.put(seen, e.hash, e), used}
            e.seal ->
              {e.phase == @outcome and e.standing in @standings and e.pending_ref == "", seen, used}
            e.phase == @outcome ->
              p = Map.get(seen, e.pending_ref)
              {p != nil and p.subject == e.subject and e.standing in @standings, seen, MapSet.put(used, e.pending_ref)}
            true ->
              {false, seen, used}
          end
        {base and good, e.hash, seen, used, MapSet.put(seen_ids, e.id)}
      end)
    ok
  end
end
"#;
        let diags = evaluate(&scan_for_standing_integrity("priv/ggen/pack/templates/chain.ex.eex", code), &AntiLlmConfig::default(), None);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }
}
