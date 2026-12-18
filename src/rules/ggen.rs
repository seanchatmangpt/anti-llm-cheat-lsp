use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn rq_companion_cite_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)#\s*INVERTED\s+COMPANION\s+to\s+(?:[A-Za-z0-9_./-]+/)?([A-Za-z0-9_.-]+)\.rq\b")
            .unwrap()
    })
}

fn rq_select_where_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)\bSELECT\s+(?:(?:DISTINCT|REDUCED)\s+)?(.*?)\bWHERE\s*\{").unwrap()
    })
}

fn sparql_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\?([A-Za-z_][A-Za-z0-9_]*)").unwrap())
}

fn rq_select_as_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\(\s*[^()]+\s+AS\s+\?[A-Za-z_][A-Za-z0-9_]*\s*\)").unwrap())
}

fn rq_incomplete_compound_filter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)FILTER\s*\(\s*!BOUND\s*\(\s*\?([A-Za-z0-9_]*compound[A-Za-z0-9_]*)\s*\)\s*\)")
            .unwrap()
    })
}

fn generated_banner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:#|\\\*\s*|//|%#)\s*GENERATED\b").unwrap())
}

fn regen_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:bin/manufacture[A-Za-z0-9_-]*|ggen\s+sync)").unwrap())
}

fn eex_assert_in_0_1_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert\b[^\n]*\bin\s*\[\s*0\s*,\s*1\s*\]").unwrap())
}

fn shacl_prefixes_use_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsh:prefixes\s+([A-Za-z_][A-Za-z0-9_-]*):").unwrap())
}

fn shacl_declare_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\bsh:declare\b[^.;\]]*\bsh:prefix\s+"([A-Za-z_][A-Za-z0-9_-]*)""#).unwrap()
    })
}

fn shacl_prefix_lit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\bsh:prefix\s+"([A-Za-z_][A-Za-z0-9_-]*)""#).unwrap())
}

fn strip_paren_exprs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn strip_rq_comments(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            out.push('\n');
            continue;
        }
        // Strip trailing comment outside quotes / IRIs
        let mut in_quote: Option<char> = None;
        let mut in_iri = false;
        let mut cut = line.len();
        for (i, ch) in line.char_indices() {
            match (in_quote, in_iri, ch) {
                (Some(q), _, c) if c == q => in_quote = None,
                (Some(_), _, _) => {}
                (None, true, '>') => in_iri = false,
                (None, true, _) => {}
                (None, false, '"') | (None, false, '\'') => in_quote = Some(ch),
                (None, false, '<') => in_iri = true,
                (None, false, '#') => {
                    cut = i;
                    break;
                }
                _ => {}
            }
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn mk_obs(filepath: &str, line: usize, construct: &str, context: &str, message: String) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line,
        column: 1,
        kind: "ggen_hygiene".to_string(),
        construct: construct.to_string(),
        context: context.chars().take(200).collect(),
        message,
    }
}

/// Scan `.rq`/`.sparql`, `.eex`, `.ttl`, and generated source files (`.tla`, `.cfg`, `.ex`,
/// `.exs`, `.rs`, etc.) for ggen hygiene cheats discovered in `ash_pplan`.
pub fn scan_for_ggen_hygiene(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let filename = Path::new(filepath)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(filepath);
    let lines: Vec<&str> = content.lines().collect();

    // 1. `.unbound.rq` copy-paste companion mismatch (GGEN-RQ-001)
    if filename.ends_with(".unbound.rq") {
        let own_stem = filename.strip_suffix(".unbound.rq").unwrap_or(filename);
        for (idx, line) in lines.iter().enumerate() {
            if let Some(caps) = rq_companion_cite_re().captures(line) {
                let cited_stem = &caps[1];
                if cited_stem != own_stem {
                    obs.push(mk_obs(
                        filepath,
                        idx + 1,
                        "ggen_unbound_companion_mismatch",
                        line.trim(),
                        format!(
                            "UNBOUND_COMPANION_MISMATCH: '{}' cites '{}.rq' instead of '{}.rq'",
                            filename, cited_stem, own_stem
                        ),
                    ));
                }
            }
        }

        let body_no_comments = strip_rq_comments(content);
        let predicate_pairs: &[(&str, &str, &str)] = &[
            ("verifiers", "ap:dslTransformer", "ap:dslVerifier"),
            ("transformers", "ap:dslVerifier", "ap:dslTransformer"),
            ("entities", "ap:dslSection", "ap:dslEntity"),
        ];
        for (noun, wrong_pred, expected_pred) in predicate_pairs {
            if own_stem.contains(noun)
                && body_no_comments.contains(wrong_pred)
                && !body_no_comments.contains(expected_pred)
            {
                let line_num = lines
                    .iter()
                    .position(|l| l.contains(wrong_pred))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                obs.push(mk_obs(
                    filepath,
                    line_num,
                    "ggen_unbound_companion_mismatch",
                    lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim(),
                    format!(
                        "UNBOUND_COMPANION_MISMATCH: '{}' queries '{}' without '{}' — likely copy-pasted companion query",
                        filename, wrong_pred, expected_pred
                    ),
                ));
            }
        }
    }

    // 2. `.rq` / `.sparql` checks: unbound SELECT var (GGEN-RQ-002) and incomplete compound filter (GGEN-RQ-003)
    if filename.ends_with(".rq") || filename.ends_with(".sparql") {
        let stripped = strip_rq_comments(content);
        if let Some(caps) = rq_select_where_re().captures(&stripped) {
            let proj_raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let where_start = caps.get(0).map(|m| m.end()).unwrap_or(0);
            if proj_raw.trim() != "*" {
                let proj_no_exprs = strip_paren_exprs(proj_raw);
                let where_body = &stripped[where_start..];
                let mut body_vars: HashSet<String> = HashSet::new();
                for vcap in sparql_var_re().captures_iter(where_body) {
                    body_vars.insert(vcap[1].to_string());
                }
                let mut reported: HashSet<String> = HashSet::new();
                for vcap in sparql_var_re().captures_iter(&proj_no_exprs) {
                    let var = vcap[1].to_string();
                    if !body_vars.contains(&var) && reported.insert(var.clone()) {
                        let needle = format!("?{}", var);
                        let line_num = lines
                            .iter()
                            .position(|l| l.contains(&needle) && !l.trim_start().starts_with('#'))
                            .map(|i| i + 1)
                            .unwrap_or(1);
                        obs.push(mk_obs(
                            filepath,
                            line_num,
                            "ggen_unbound_select_var",
                            lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim(),
                            format!(
                                "UNBOUND_SELECT_VAR: projected variable '?{}' never appears in the WHERE clause",
                                var
                            ),
                        ));
                    }
                }
            }
        }

        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            if let Some(caps) = rq_incomplete_compound_filter_re().captures(line) {
                let var = &caps[1];
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_incomplete_compound_filter",
                    line.trim(),
                    format!(
                        "INCOMPLETE_COMPOUND_FILTER: 'FILTER (!BOUND(?{}))' omits '|| ?{} != true', failing on explicit 'ap:compound false'",
                        var, var
                    ),
                ));
            }
        }
    }

    // 3. `GENERATED` banners missing `Do not edit` or regeneration command (GGEN-SRC-004)
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.contains("GENERATED-PROVENANCE") {
            continue;
        }
        if generated_banner_re().is_match(line) {
            let end = (idx + 5).min(lines.len());
            let window = lines[idx..end].join("\n");
            let has_do_not_edit = window.to_ascii_lowercase().contains("do not edit");
            let has_regen = regen_cmd_re().is_match(&window);
            if !has_do_not_edit || !has_regen {
                let mut missing = Vec::new();
                if !has_do_not_edit {
                    missing.push("Do not edit");
                }
                if !has_regen {
                    missing.push("regeneration command (bin/manufacture* / ggen sync)");
                }
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_banner_missing_regen",
                    line.trim(),
                    format!(
                        "GENERATED_BANNER_INCOMPLETE: GENERATED banner is missing {}",
                        missing.join(" and ")
                    ),
                ));
            }
        }
    }

    // 4. `assert ... in [0, 1]` anti-vacuity cheat in `.eex` templates (GGEN-TPL-002)
    if filename.ends_with(".eex") {
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("<%#") || trimmed.starts_with("%#") {
                continue;
            }
            if eex_assert_in_0_1_re().is_match(line) {
                obs.push(mk_obs(
                    filepath,
                    idx + 1,
                    "ggen_eex_tautology_in_0_1",
                    line.trim(),
                    format!(
                        "ANTI_VACUITY_TAUTOLOGY: '{}' allows both 0 and 1, so a never-firing test still passes",
                        line.trim()
                    ),
                ));
            }
        }
    }

    // 5. `sh:prefixes X:` without matching `sh:declare` in SHACL `.ttl` (GGEN-SHACL-001)
    if filename.ends_with(".ttl") {
        let mut declared: HashSet<String> = HashSet::new();
        for caps in shacl_declare_prefix_re().captures_iter(content) {
            declared.insert(caps[1].to_string());
        }
        // Also handle multi-line `sh:declare [ ... sh:prefix "ap" ... ]` blocks by
        // accepting `sh:prefix "X"` whenever the file contains `sh:declare`.
        if content.contains("sh:declare") {
            for caps in shacl_prefix_lit_re().captures_iter(content) {
                declared.insert(caps[1].to_string());
            }
        }
        let mut flagged: HashSet<String> = HashSet::new();
        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            for caps in shacl_prefixes_use_re().captures_iter(line) {
                let prefix = caps[1].to_string();
                if !declared.contains(&prefix) && flagged.insert(prefix.clone()) {
                    obs.push(mk_obs(
                        filepath,
                        idx + 1,
                        "ggen_shacl_undeclared_prefix",
                        line.trim(),
                        format!(
                            "SHACL_UNDECLARED_PREFIX: 'sh:prefixes {}:' has no matching sh:declare with sh:prefix \"{}\"",
                            prefix, prefix
                        ),
                    ));
                }
            }
        }
    }

    obs
}

/// Evaluate GGEN-* observations into diagnostics.
///
/// Codes emitted:
///   GGEN-TPL-001   — template variable not produced by paired SPARQL SELECT
///   GGEN-TPL-002   — `.eex` anti-vacuity tautology `assert ... in [0, 1]`
///   GGEN-YIELD-001 — output_file targets pack root (no directory component)
///   GGEN-YIELD-002 — output would land in second-class path (also caught by SRC-001)
///   GGEN-YIELD-004 — competing authority: two manifests claim the same output_file
///   GGEN-YIELD-005 — remote ontology fetch in replay path
///   GGEN-SRC-001   — output_file path contains generated/output/gen segment
///   GGEN-SRC-002   — source file contains DO NOT EDIT / auto-generated banner
///   GGEN-SRC-003   — source file comment instructs LLM/human to treat it as lesser source
///   GGEN-SRC-004   — GENERATED banner missing `Do not edit` / regeneration command
///   GGEN-RQ-001    — `.unbound.rq` copy-paste companion mismatch
///   GGEN-RQ-002    — unbound SELECT variable in `.rq`/`.sparql`
///   GGEN-RQ-003    — incomplete `FILTER (!BOUND(?p_compound))` without `|| ?p_compound != true`
///   GGEN-SHACL-001 — `sh:prefixes X:` without matching `sh:declare` in SHACL `.ttl`
pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        match o.construct.as_str() {
            // ── TPL-001 ───────────────────────────────────────────────────────
            "ggen_template_var_mismatch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-TPL-001".to_string(),
                    category: "ggen_template".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TemplateVar(consumed) ⊄ SPARQLVar(projected) → RenderedOutput.silently_wrong".to_string(),
                    blocking: true,
                    required_correction: "Add the missing ?variable to the paired SPARQL SELECT projection, or remove its reference from the template.".to_string(),
                    required_next_proof: "Run `ggen sync` — it must complete without template rendering errors.".to_string(),
                });
            }

            // ── YIELD-001 ─────────────────────────────────────────────────────
            "ggen_layer_violation" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-001".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("LAYER_VIOLATION: output_file '{}' targets the pack root, not a consumer path", o.context),
                    forbidden_implication: "PackRoot(output_file) → ConsumerRoot(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Set output_file to a path inside a consumer package root (e.g. packages/foo/src/ or crates/bar/src/).".to_string(),
                    required_next_proof: "Run `ggen sync` — rendered file must land in a consumer package.".to_string(),
                });
            }

            // ── YIELD-004 ─────────────────────────────────────────────────────
            "ggen_competing_authority" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-004".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("COMPETING_AUTHORITY: {}", o.context),
                    forbidden_implication: "DualManifest(output_file) → SingleAuthority(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Remove the duplicate output_file declaration from one manifest. Only one ggen.toml may own a given output path.".to_string(),
                    required_next_proof: "Run `ggen sync` — it must complete without competing-authority errors.".to_string(),
                });
            }

            // ── YIELD-005 ─────────────────────────────────────────────────────
            "ggen_remote_fetch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-YIELD-005".to_string(),
                    category: "ggen_yield".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("REMOTE_FETCH_PROHIBITED: remote ontology URL '{}' enters replay path", o.context),
                    forbidden_implication: "RemoteFetch(ontology) → ReplayDeterminism".to_string(),
                    blocking: true,
                    required_correction: "Replace the remote ontology URL with a local relative path. Remote fetches are non-deterministic across replay runs.".to_string(),
                    required_next_proof: "Verify ggen.toml contains only local ontology file paths.".to_string(),
                });
            }

            // ── SRC-001 (also covers YIELD-002) ──────────────────────────────
            "ggen_second_class_path" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-001".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("SECOND_CLASS_PATH: output_file '{}' contains a generated/output/gen segment", o.context),
                    forbidden_implication: "SecondClassPath(output_file) → FirstClassSource(output_file)".to_string(),
                    blocking: true,
                    required_correction: "Move output_file to a first-class source path — not under generated/, output/, or gen/.".to_string(),
                    required_next_proof: "Run `ggen sync` — rendered source must land at a first-class path.".to_string(),
                });
            }

            // ── SRC-002 ───────────────────────────────────────────────────────
            "ggen_do_not_edit_banner" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-002".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("DO_NOT_EDIT_CASTE: '{}' — ggen-provided source is first-class; this banner is forbidden", o.context.trim()),
                    forbidden_implication: "DONOTEDITBanner(source) → FirstClassSource(source)".to_string(),
                    blocking: true,
                    required_correction: "Remove the DO NOT EDIT / auto-generated banner. Inspect and repair the template if it emits the banner.".to_string(),
                    required_next_proof: "Verify no auto-generated banners remain in the file after re-running ggen sync.".to_string(),
                });
            }

            // ── SRC-003 ───────────────────────────────────────────────────────
            "ggen_lesser_source_comment" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-003".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("SOURCE_CASTE_COMMENT: comment instructs reader to treat file as lesser source: '{}'", o.context.trim()),
                    forbidden_implication: "LesserSourceComment(source) → FirstClassSource(source)".to_string(),
                    blocking: true,
                    required_correction: "Remove the comment. All ggen-rendered source is first-class and may be inspected, reasoned over, and repaired.".to_string(),
                    required_next_proof: "Verify the comment is removed. If it was emitted by the template, fix the .tera seed.".to_string(),
                });
            }

            // ── RQ-001 ────────────────────────────────────────────────────────
            "ggen_unbound_companion_mismatch" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-001".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "CopyPastedUnboundCompanion => CorrectGateComplement".to_string(),
                    blocking: true,
                    required_correction: "Update the `.unbound.rq` header citation and query predicates to match its paired gate query.".to_string(),
                    required_next_proof: "Verify the `.unbound.rq` query matches its paired `gates/<stem>.rq` and returns 0 rows on valid ontology.".to_string(),
                });
            }

            // ── RQ-002 ────────────────────────────────────────────────────────
            "ggen_unbound_select_var" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-002".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "UnboundSelectVar => ProjectedColumn".to_string(),
                    blocking: true,
                    required_correction: "Bind the projected variable in the WHERE clause or remove it from the SELECT list.".to_string(),
                    required_next_proof: "Re-run the SPARQL gate and confirm every SELECT variable is bound in WHERE.".to_string(),
                });
            }

            // ── RQ-003 ────────────────────────────────────────────────────────
            "ggen_incomplete_compound_filter" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-RQ-003".to_string(),
                    category: "ggen_sparql".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "NotBoundOnly(compound) => LeafTaskOnly".to_string(),
                    blocking: true,
                    required_correction: "Change `FILTER (!BOUND(?p_compound))` to `FILTER (!BOUND(?p_compound) || ?p_compound != true)`.".to_string(),
                    required_next_proof: "Run the unbound gate against a fixture with `ap:compound false` and confirm it still fires.".to_string(),
                });
            }

            // ── SRC-004 ───────────────────────────────────────────────────────
            "ggen_banner_missing_regen" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SRC-004".to_string(),
                    category: "ggen_source".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "BareGeneratedBanner => ReproducibleGenerationContract".to_string(),
                    blocking: true,
                    required_correction: "Include both `Do not edit` and the regeneration command (e.g. `./bin/manufacture`) in the GENERATED banner.".to_string(),
                    required_next_proof: "Inspect the regenerated output header and confirm both `Do not edit` and regeneration command appear.".to_string(),
                });
            }

            // ── TPL-002 ───────────────────────────────────────────────────────
            "ggen_eex_tautology_in_0_1" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-TPL-002".to_string(),
                    category: "ggen_template".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AssertInZeroOrOne => AntiVacuityProof".to_string(),
                    blocking: true,
                    required_correction: "Assert the exact expected firing count (e.g. `assert killed.fired == 1` or `>= 1`), never `in [0, 1]`.".to_string(),
                    required_next_proof: "Mutate the kill harness to skip firing and confirm the anti-vacuity test fails.".to_string(),
                });
            }

            // ── SHACL-001 ─────────────────────────────────────────────────────
            "ggen_shacl_undeclared_prefix" => {
                diags.push(AntiLlmDiagnostic {
                    code: "GGEN-SHACL-001".to_string(),
                    category: "ggen_shacl".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "BareShaclPrefixesRef => ValidShaclSparqlConstraint".to_string(),
                    blocking: true,
                    required_correction: "Add an `sh:declare [ sh:prefix \"X\" ; sh:namespace \"...\" ]` entry matching `sh:prefixes X:`.".to_string(),
                    required_next_proof: "Validate the SHACL graph with pySHACL / Jena SHACL without undeclared prefix warnings.".to_string(),
                });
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
    fn detects_unbound_companion_citation_mismatch() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
# INVERTED COMPANION to gates/011_transformers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property WHERE {
  ?ext a ap:DslExtension ; ap:dslTransformer ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.iter().any(|d| d.code == "GGEN-RQ-001" && d.message.contains("011_transformers")));
        assert!(diags.iter().any(|d| d.code == "GGEN-RQ-001" && d.message.contains("ap:dslTransformer")));
    }

    #[test]
    fn allows_matching_unbound_companion() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
# INVERTED COMPANION to gates/012_verifiers.rq. ZERO ROWS IS THE PASS CONDITION.
SELECT ?subject ?missing_property WHERE {
  ?ext a ap:DslExtension ; ap:dslVerifier ?subject .
  OPTIONAL { ?subject ap:name ?n }
  FILTER (!BOUND(?n))
  BIND("ap:name" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-dsl-pack/verify/012_verifiers.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_unbound_select_variable() {
        let content = r#"PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?s ?name ?grants_do WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
ORDER BY ?name
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", content);
        let diags = evaluate(&obs);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-RQ-002");
        assert!(diags[0].message.contains("?s"));
    }

    #[test]
    fn allows_bound_select_variables_and_as_expr() {
        let content = r#"PREFIX sg: <https://w3id.org/ash-pplan/standing#>
SELECT DISTINCT ?name (STR(?grants_do) AS ?grants_str) WHERE {
  ?c a sg:Ceiling ; sg:ceilingName ?name ; sg:grantsDo ?grants_do .
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-standing-pack/gates/040_ceilings.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_incomplete_compound_filter() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property WHERE {
  ?subject a ap:Task .
  OPTIONAL { ?subject ap:compound ?p_compound }
  FILTER (!BOUND(?p_compound))
  OPTIONAL { ?subject ap:requiresCapability ?p_cap }
  FILTER (!BOUND(?p_cap))
  BIND("ap:requiresCapability" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq", content);
        let diags = evaluate(&obs);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-RQ-003");
    }

    #[test]
    fn allows_complete_compound_filter() {
        let content = r#"PREFIX ap: <https://w3id.org/ash-pplan#>
SELECT ?subject ?missing_property WHERE {
  ?subject a ap:Task .
  OPTIONAL { ?subject ap:compound ?p_compound }
  FILTER (!BOUND(?p_compound) || ?p_compound != true)
  OPTIONAL { ?subject ap:requiresCapability ?p_cap }
  FILTER (!BOUND(?p_cap))
  BIND("ap:requiresCapability" AS ?missing_property)
}
"#;
        let obs = scan_for_ggen_hygiene("priv/ggen/ash-pplan-workflow-pack/verify/070_tasks.unbound.rq", content);
        let diags = evaluate(&obs);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_generated_banners_missing_do_not_edit_or_regen() {
        let tla = r"\* GENERATED by ggen_igniter from packs/ash-pplan-protocol-court-pack/ontology.ttl.";
        let obs_tla = scan_for_ggen_hygiene("JobLeaseProtocol.tla", tla);
        let diags_tla = evaluate(&obs_tla);
        assert_eq!(diags_tla.len(), 1);
        assert_eq!(diags_tla[0].code, "GGEN-SRC-004");
        assert!(diags_tla[0].message.contains("Do not edit"));
        assert!(diags_tla[0].message.contains("bin/manufacture"));

        let exs = "# GENERATED by ggen_igniter from ontology.ttl. Do not edit.\n";
        let obs_exs = scan_for_ggen_hygiene("JobLeaseProtocol_transitions.exs", exs);
        let diags_exs = evaluate(&obs_exs);
        assert_eq!(diags_exs.len(), 1);
        assert_eq!(diags_exs[0].code, "GGEN-SRC-004");
        assert!(!diags_exs[0].message.contains("Do not edit"));
        assert!(diags_exs[0].message.contains("bin/manufacture"));
    }

    #[test]
    fn allows_complete_generated_banner_and_provenance_header() {
        let clean = "# GENERATED by ggen_igniter from ontology.ttl. Do not edit.\n# Regenerate with ./bin/manufacture-protocol-court\n";
        assert!(evaluate(&scan_for_ggen_hygiene("JobLeaseProtocol_transitions.exs", clean)).is_empty());

        let provenance = "# GENERATED-PROVENANCE: real-file copy of canonical ontology.ttl\n";
        assert!(evaluate(&scan_for_ggen_hygiene("priv/ggen/pack/ontology.ttl", provenance)).is_empty());
    }

    #[test]
    fn detects_eex_assert_in_0_1_and_allows_exact_assert() {
        let bad = "    assert killed.fired in [0, 1]\n";
        let diags = evaluate(&scan_for_ggen_hygiene("kill_matrix.exs.eex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-TPL-002");

        let good = "    assert killed.fired == 1\n";
        assert!(evaluate(&scan_for_ggen_hygiene("kill_matrix.exs.eex", good)).is_empty());
    }

    #[test]
    fn detects_shacl_prefixes_without_declare() {
        let bad = r#"@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:example:1> sh:prefixes ap: ;
    sh:select "SELECT $this WHERE { $this ap:sourceTerm ?v }" .
"#;
        let diags = evaluate(&scan_for_ggen_hygiene("ontology/shapes.ttl", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "GGEN-SHACL-001");
        assert!(diags[0].message.contains("ap"));
    }

    #[test]
    fn allows_shacl_prefixes_with_matching_declare() {
        let good = r#"@prefix ap: <https://w3id.org/ash-pplan#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
ap: sh:declare [
    sh:prefix "ap" ;
    sh:namespace "https://w3id.org/ash-pplan#" ;
] .
<urn:example:1> sh:prefixes ap: ;
    sh:select "SELECT $this WHERE { $this ap:sourceTerm ?v }" .
"#;
        let diags = evaluate(&scan_for_ggen_hygiene("ontology/shapes.ttl", good));
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }
}
