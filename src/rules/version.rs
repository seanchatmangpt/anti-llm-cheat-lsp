//! CalVer version law (`ANTI-LLM-VERSION-*`): the workspace version must be
//! `YY.M.D`, not SemVer. For the rationale and a runnable witness that validates
//! the live `CARGO_PKG_VERSION` and rejects SemVer-shaped strings, see
//! `examples/calver_law_explained.rs` (`cargo run --example calver_law_explained`).

use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn calver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{2})\.(\d{1,2})\.(\d{1,2})\b").expect("calver regex"))
}

fn oid_arc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\b(?:urn:)?oid:\d+(?:\.\d+)+|\b(?:\d+\.)*0\.20(?:\.\d+){2,})\b")
            .expect("oid arc regex")
    })
}

fn cidr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}\b").expect("cidr regex")
    })
}

fn is_valid_ipv4_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    let Ok(bits) = prefix.parse::<u8>() else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let parts: Vec<&str> = ip.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

fn rfc_section_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"§\s*\d+(?:\.\d+)+").expect("rfc section regex"))
}

fn excluded_spans(line: &str) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = oid_arc_re()
        .find_iter(line)
        .map(|m| (m.start(), m.end()))
        .collect();
    spans.extend(
        cidr_re()
            .find_iter(line)
            .filter(|m| is_valid_ipv4_cidr(m.as_str()))
            .map(|m| (m.start(), m.end())),
    );
    spans.extend(rfc_section_re().find_iter(line).map(|m| (m.start(), m.end())));
    spans
}

fn overlaps_any(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| start < e && end > s)
}

fn explicit_project_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^\s*(?:(?:pub(?:\([^)]*\))?\s+)?(?:const|let|static)\s+)?["']?version["']?\s*[:=]\s*['"]?v?\d{1,2}\.\d{1,2}\.\d{1,2}|[{,]\s*["']version["']\s*:\s*['"]?v?\d{1,2}\.\d{1,2}\.\d{1,2})"#,
        )
        .expect("explicit project version regex")
    })
}

fn third_party_tool_version_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)[a-z0-9][a-z0-9_-]*[-_]version\s*[:=]\s*['"]?v?$"#)
            .expect("third-party tool version key regex")
    })
}

fn third_party_dep_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)([a-z][a-z0-9_.-]*)\s*(?:@|==|>=|<=|!=|~=|\^|~|\s+v?)$"#)
            .expect("third-party dep prefix regex")
    })
}

fn is_third_party_version_file(filepath: &str) -> bool {
    let path = std::path::Path::new(filepath);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(file_name.as_str(), "audit.toml" | "changelog.md" | "changelog.txt") {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yml" | "yaml"))
        .unwrap_or(false)
}

fn is_toml_file(filepath: &str) -> bool {
    std::path::Path::new(filepath)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("toml"))
        .unwrap_or(false)
}

fn is_toml_deps_header(trimmed: &str) -> bool {
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return false;
    }
    let inner = trimmed[1..trimmed.len() - 1]
        .trim()
        .trim_matches('[')
        .trim_matches(']');
    inner.split('.').any(|seg| {
        matches!(
            seg.trim(),
            "dependencies" | "dev-dependencies" | "build-dependencies"
        )
    })
}

fn is_explicit_project_version_line(line: &str) -> bool {
    explicit_project_version_re().is_match(line)
}

fn is_third_party_version_ref_at(line: &str, start: usize) -> bool {
    let prefix = &line[..start];
    if third_party_tool_version_key_re().is_match(prefix) {
        return true;
    }
    if let Some(cap) = third_party_dep_prefix_re().captures(prefix) {
        let token = cap[1].to_ascii_lowercase();
        if !matches!(token.as_str(), "version" | "ver" | "v" | "calver" | "release") {
            return true;
        }
    }
    false
}

/// Scan file content for CalVer-shaped strings with out-of-range or placeholder
/// components. Produces observations consumed by `evaluate` → VERSION-004 /
/// VERSION-005.
pub fn scan_for_calver_violations(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let third_party_file = is_third_party_version_file(filepath);
    let toml_file = is_toml_file(filepath);
    let mut in_toml_deps_section = false;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if toml_file && trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_toml_deps_section = is_toml_deps_header(trimmed);
            continue;
        }
        let is_project_version = is_explicit_project_version_line(line);
        if (third_party_file || in_toml_deps_section) && !is_project_version {
            continue;
        }
        if in_toml_deps_section {
            continue;
        }

        let excluded = excluded_spans(line);
        for cap in calver_re().captures_iter(line) {
            let full = cap.get(0).expect("full match");
            if overlaps_any(full.start(), full.end(), &excluded) {
                continue;
            }
            if !is_project_version && is_third_party_version_ref_at(line, full.start()) {
                continue;
            }
            let year: u32 = cap[1].parse().unwrap_or(0);
            let month: u32 = cap[2].parse().unwrap_or(0);
            let day: u32 = cap[3].parse().unwrap_or(0);
            let matched = full.as_str().to_string();

            // VERSION-004: component values outside plausible CalVer ranges
            if year < 25 || year > 30 || month > 12 || day > 31 {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "calver_scan".to_string(),
                    construct: "calver_out_of_range".to_string(),
                    context: format!("{matched} (year={year}, month={month}, day={day})"),
                    message: format!(
                        "CalVer component out of valid range in '{}': year={year}, month={month}, day={day}",
                        matched
                    ),
                });
            }

            // VERSION-005: X.1.1 placeholder or zero component
            let is_jan_first = month == 1 && day == 1;
            let has_zero_component = month == 0 || day == 0;
            if is_jan_first || has_zero_component {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "calver_scan".to_string(),
                    construct: "calver_placeholder".to_string(),
                    context: format!("{matched} (year={year}, month={month}, day={day})"),
                    message: format!(
                        "Static CalVer placeholder in '{}': Jan-1 default or zero component",
                        matched
                    ),
                });
            }
        }
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // v1.0.0 or version = "1.0.0" found
        let is_excluded_ref = {
            let ex = excluded_spans(&o.context);
            !ex.is_empty()
                && ["v1.0.0", "1.0.0"].iter().all(|needle| match o.context.find(needle) {
                    Some(pos) => overlaps_any(pos, pos + needle.len(), &ex),
                    None => true,
                })
        };
        if (o.construct == "version = \"1.0.0\""
            || o.context.contains("v1.0.0")
            || o.context.contains("1.0.0"))
            && !is_excluded_ref
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-001".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Default template version '1.0.0' or 'v1.0.0' found in project configuration.".to_string(),
                forbidden_implication: "Template default => release law".to_string(),
                blocking: true,
                required_correction: "Specify CalVer version (e.g. v26.6.5) instead of standard v1.0.0 template version.".to_string(),
                required_next_proof: "Check project Cargo.toml metadata.".to_string(),
            });
        }

        // PATH-DEP with explicit non-CalVer version
        if o.construct == "path_dep_with_semver_version"
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-002".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Path dependency declares explicit SemVer version; omit version field or use CalVer".to_string(),
                forbidden_implication: "Path dep version pin => calver law".to_string(),
                blocking: false,
                required_correction: "Remove the version field from the path dependency or replace with a CalVer string (YY.M.D).".to_string(),
                required_next_proof: "Check path dependency declarations in Cargo.toml.".to_string(),
            });
        }

        // [workspace.package] with non-CalVer version
        if o.construct == "workspace_semver_version" && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-003".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "Workspace root declares SemVer version; workspace must use CalVer (YY.M.D)"
                        .to_string(),
                forbidden_implication: "Workspace semver => calver law".to_string(),
                blocking: false,
                required_correction: "Replace workspace version with CalVer (e.g. 26.6.12)."
                    .to_string(),
                required_next_proof: "Check [workspace.package] version in root Cargo.toml."
                    .to_string(),
            });
        }

        // VERSION-004: CalVer-shaped string with out-of-range component values
        if o.construct == "calver_out_of_range" && !config.is_suppression_allowed(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-004".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "CalVer component out of valid range: {}",
                    o.context
                ),
                forbidden_implication: "CalVerShaped => ValidCalVerRange".to_string(),
                blocking: true,
                required_correction:
                    "Use a valid CalVer string (YY.M.D where 25<=YY<=30, 1<=M<=12, 1<=D<=31)."
                        .to_string(),
                required_next_proof:
                    "Verify the version string reflects an actual calendar date in range."
                        .to_string(),
            });
        }

        // VERSION-005: Static CalVer placeholder (X.1.1 / zero month or day)
        if o.construct == "calver_placeholder" && !config.is_suppression_allowed(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-VERSION-005".to_string(),
                category: "version".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Static CalVer placeholder detected: {}",
                    o.context
                ),
                forbidden_implication: "CalVerPlaceholder => MeasuredCalVer".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder CalVer with the actual release date (e.g. 26.6.30)."
                        .to_string(),
                required_next_proof:
                    "Confirm the version encodes a real sprint/release date, not a default."
                        .to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    fn diag_codes(filepath: &str, content: &str) -> Vec<String> {
        let obs = scan_for_calver_violations(filepath, content);
        let config = AntiLlmConfig::default();
        evaluate(&obs, &config)
            .into_iter()
            .map(|d| d.code)
            .collect()
    }

    #[test]
    fn excludes_urn_oid_and_oid_arcs() {
        let content = r#"
const OID_A: &str = "urn:oid:1.3.6.1.4.1.0.20.5.1";
const OID_B: &str = "oid:1.3.6.1.4.1.0.20.5.1";
const OID_C: &str = "1.3.6.1.4.1.0.20.5.1";
const OID_D: &str = "0.20.5.1";
const OID_E: &str = "urn:oid:1.2.840.113549.10.2.3";
"#;
        assert!(diag_codes("src/lib.rs", content).is_empty());
    }

    #[test]
    fn excludes_ipv4_cidr_prefixes() {
        let content = r#"
const CGNAT: &str = "100.64.0.0/10";
const RFC1918_A: &str = "10.0.0.0/8";
const RFC1918_B: &str = "172.16.0.0/12";
const RFC1918_C: &str = "192.168.0.0/16";
"#;
        assert!(diag_codes("src/net.rs", content).is_empty());
    }

    #[test]
    fn still_flags_genuine_bad_calver_strings() {
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "20.5.1""#),
            vec!["ANTI-LLM-VERSION-004"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.13.1""#),
            vec!["ANTI-LLM-VERSION-004"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.1.1""#),
            vec!["ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes("src/lib.rs", r#"version = "26.0.5""#),
            vec!["ANTI-LLM-VERSION-005"]
        );
    }

    #[test]
    fn flags_bad_calver_on_same_line_as_oid_or_cidr() {
        let line = r#"let x = ("urn:oid:1.3.6.1.4.1.0.20.5.1", "10.0.0.0/8", "26.1.1");"#;
        assert_eq!(diag_codes("src/lib.rs", line), vec!["ANTI-LLM-VERSION-005"]);
    }

    #[test]
    fn excludes_third_party_dependency_versions() {
        // Prose / crate versions in audit.toml, CHANGELOG.md, and YAML workflows
        assert!(diag_codes(
            ".cargo/audit.toml",
            r#"
[advisories]
ignore = [
    # wasmtime 48.0.7 patched in 48.0.10
    "RUSTSEC-2026-0001",
]
"#
        )
        .is_empty());

        assert!(diag_codes(
            "CHANGELOG.md",
            r#"
## 26.6.12
- Upgraded wasmtime from 48.0.7 to 48.0.10.
- Minimum npm version is now 11.5.1.
"#
        )
        .is_empty());

        assert!(diag_codes(
            ".github/workflows/publish-npm.yml",
            r#"
steps:
  - uses: actions/setup-node@v4
    with:
      node-version: "22.14.0"
  - run: npm install -g npm@11.5.1
  - run: echo "wasmtime 48.0.7"
"#
        )
        .is_empty());

        // TOML dependency tables
        assert!(diag_codes(
            "Cargo.toml",
            r#"
[dependencies]
wasmtime = "48.0.7"
serde = { version = "11.5.1" }
"#
        )
        .is_empty());

        // Inline third-party crate/tool references in ordinary source files
        assert!(diag_codes("src/lib.rs", "// requires wasmtime 48.0.7").is_empty());
        assert!(diag_codes("src/lib.rs", "// npm@11.5.1").is_empty());
        assert!(diag_codes("src/lib.rs", r#"node-version: "20.11.0""#).is_empty());
    }

    #[test]
    fn still_flags_project_version_assignments_everywhere() {
        assert_eq!(
            diag_codes("Cargo.toml", r#"version = "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes("CHANGELOG.md", r#"version = "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );
        assert_eq!(
            diag_codes(".github/workflows/publish-npm.yml", r#"version: "48.0.7""#),
            vec!["ANTI-LLM-VERSION-004", "ANTI-LLM-VERSION-005"]
        );

        // VERSION-001 ("1.0.0" placeholder) still fires cleanly.
        let obs = vec![Observation {
            file_path: "Cargo.toml".to_string(),
            start_byte: 0,
            end_byte: 17,
            line: 3,
            column: 1,
            kind: "version".to_string(),
            construct: r#"version = "1.0.0""#.to_string(),
            context: r#"version = "1.0.0""#.to_string(),
            message: "placeholder".to_string(),
        }];
        let codes: Vec<String> = evaluate(&obs, &AntiLlmConfig::default())
            .into_iter()
            .map(|d| d.code)
            .collect();
        assert_eq!(codes, vec!["ANTI-LLM-VERSION-001"]);
    }

    #[test]
    fn excludes_rfc_section_citations() {
        let content = r#"
# RFC 9110 §12.5.1: most specific matching media range governs `q`.
# See §9.1.1 and § 12.5.1 for details.
"#;
        assert!(
            diag_codes("lib/smalt/servengine_sim/spa_fallback_trap.ex", content).is_empty(),
            "RFC section citations must not trigger VERSION-004"
        );
        // Real bad CalVer on the same line as an RFC citation must still fire.
        let mixed = r#"# RFC 9110 §12.5.1; version = "20.5.1""#;
        assert_eq!(
            diag_codes("src/lib.rs", mixed),
            vec!["ANTI-LLM-VERSION-004"]
        );
    }
}
