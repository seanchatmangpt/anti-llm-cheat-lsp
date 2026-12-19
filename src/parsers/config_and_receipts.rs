//! Merged config, manifest, contract, RPC transcript, and receipt parsers.

pub mod cargo_lock {
    use crate::observations::Observation;

    pub fn parse_cargo_lock(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        // We scan for lockfile entries: name = "tower-lsp"
        for (line_idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.replace(" ", "").contains("name=\"tower-lsp\"") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_idx + 1,
                    column: 1,
                    kind: "cargo_lock".to_string(),
                    construct: "tower-lsp lock entry".to_string(),
                    context: trimmed.to_string(),
                    message: "Plain tower-lsp dependency found in Cargo.lock".to_string(),
                });
            }
        }

        obs
    }
}

pub mod cargo_toml {
    use crate::observations::Observation;

    /// CalVer pattern: YY.M.D  (e.g. 26.6.12)
    fn is_calver(version: &str) -> bool {
        let parts: Vec<&str> = version.split('.').collect();
        if parts.len() != 3 {
            return false;
        }
        parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            && parts[0].len() == 2
            && parts[1].len() <= 2
            && parts[2].len() <= 2
    }

    /// Extract the value from a `key = "value"` line (returns bare value without quotes).
    fn extract_quoted_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("{} = \"", key);
        let start = line.find(needle.as_str())? + needle.len();
        let end = line[start..].find('"')? + start;
        Some(&line[start..end])
    }

    /// True when a dependency declaration inherits version/features from
    /// `[workspace.dependencies]` (e.g. `foo = { workspace = true }` or
    /// `foo.workspace = true`). The workspace root declaration is checked instead.
    fn is_workspace_inherited(trimmed: &str) -> bool {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains("workspace=true")
    }

    pub fn parse_cargo_toml(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();
        let mut in_workspace_package = false;

        // Simple line-based scanning for Cargo dependencies and versions
        for (line_idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            // Track [workspace.package] section
            if trimmed.starts_with('[') {
                in_workspace_package = trimmed == "[workspace.package]";
            }

            // Check for tower-lsp dependency
            if (trimmed.contains("tower-lsp") || trimmed.contains("tower_lsp"))
                && !(trimmed.contains("lsp-max") || trimmed.contains("lsp_max"))
            {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_idx + 1,
                    column: 1,
                    kind: "cargo_toml".to_string(),
                    construct: "tower-lsp dependency".to_string(),
                    context: trimmed.to_string(),
                    message: "Plain tower-lsp found in Cargo dependency declaration".to_string(),
                });
            }

            // Check for version = "1.0.0" or v1.0.0
            if trimmed.replace(" ", "").contains("version=\"1.0.0\"") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_idx + 1,
                    column: 1,
                    kind: "cargo_toml".to_string(),
                    construct: "version = \"1.0.0\"".to_string(),
                    context: trimmed.to_string(),
                    message: "Default template version '1.0.0' found".to_string(),
                });
            }

            // VERSION-002: path dep with explicit non-CalVer version
            // Matches inline table lines like: my-lib = { path = "...", version = "1.2.3" }
            if trimmed.contains("path =") {
                if let Some(ver) = extract_quoted_value(trimmed, "version") {
                    if !is_calver(ver) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_idx + 1,
                            column: 1,
                            kind: "cargo_toml".to_string(),
                            construct: "path_dep_with_semver_version".to_string(),
                            context: trimmed.to_string(),
                            message: format!(
                                "Path dependency declares explicit non-CalVer version '{ver}'"
                            ),
                        });
                    }
                }
            }

            // VERSION-003: [workspace.package] with non-CalVer version
            if in_workspace_package {
                if let Some(ver) = extract_quoted_value(trimmed, "version") {
                    if !is_calver(ver) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_idx + 1,
                            column: 1,
                            kind: "cargo_toml".to_string(),
                            construct: "workspace_semver_version".to_string(),
                            context: trimmed.to_string(),
                            message: format!("Workspace package declares non-CalVer version '{ver}'"),
                        });
                    }
                }
            }
        }

        // CRYPTO-001 / CRYPTO-002: Cargo.toml crypto feature safety checks
        let has_zeroize_dep = content.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && (t.starts_with("zeroize =") || t.starts_with("zeroize."))
        });
        for (line_idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.starts_with('#') || is_workspace_inherited(t) {
                continue;
            }
            if has_zeroize_dep && t.starts_with("aes-gcm =") && !t.contains("\"zeroize\"") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_idx + 1,
                    column: 1,
                    kind: "cargo_toml".to_string(),
                    construct: "aes_gcm_missing_zeroize_feature".to_string(),
                    context: t.to_string(),
                    message: "aes-gcm dependency is missing the \"zeroize\" feature while zeroize is declared".to_string(),
                });
            }
            if t.starts_with("ml-dsa =") && !t.contains("\"alloc\"") {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_idx + 1,
                    column: 1,
                    kind: "cargo_toml".to_string(),
                    construct: "ml_dsa_no_alloc".to_string(),
                    context: t.to_string(),
                    message: "ml-dsa declared without \"alloc\" feature".to_string(),
                });
            }
        }

        obs
    }
}

pub mod contract {
    use std::collections::{HashMap, HashSet};

    use crate::observations::Observation;

    /// Extract breed_id from a file path containing `breeds/<breed_id>`.
    fn extract_breed_id(path: &str) -> Option<&str> {
        let idx = path.find("breeds/")?;
        let after = &path[idx + "breeds/".len()..];
        let end = after.find('/').or_else(|| after.find(".rs")).unwrap_or(after.len());
        Some(&after[..end])
    }

    fn is_src_path(path: &str) -> bool {
        (path.contains("/src/") || path.contains("src/breeds")) && !path.contains("tests/")
    }

    fn is_test_path(path: &str) -> bool {
        path.contains("tests/")
            || path.ends_with("_test.rs")
            || path.contains("/test/")
            || path.contains("fixtures/")
            || path.contains("benches/")
            || path.contains("examples/")
            || path.contains("build.rs")
    }

    /// Cross-file contract schism detection (A9).
    ///
    /// Groups fn_definition observations by breed_id and compares the set of
    /// function names in `src/breeds/<b>.rs` vs oracle test files for that breed.
    pub fn detect_contract_schism(all_obs: &[Observation]) -> Vec<Observation> {
        let mut obs = Vec::new();

        // Collect fn_definition observations
        let fn_defs: Vec<&Observation> = all_obs.iter().filter(|o| o.kind == "fn_definition").collect();

        // Group by breed_id × (src vs test)
        let mut breed_src_fns: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut breed_test_fns: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut breed_src_path: HashMap<&str, &str> = HashMap::new();

        for o in &fn_defs {
            if let Some(breed_id) = extract_breed_id(&o.file_path) {
                if is_src_path(&o.file_path) {
                    breed_src_fns.entry(breed_id).or_default().insert(&o.construct);
                    breed_src_path.entry(breed_id).or_insert(&o.file_path);
                } else if is_test_path(&o.file_path) {
                    breed_test_fns.entry(breed_id).or_default().insert(&o.construct);
                }
            }
        }

        // CONTRACT-001: zero function name overlap between impl and oracle test
        for (breed_id, src_fns) in &breed_src_fns {
            if let Some(test_fns) = breed_test_fns.get(breed_id) {
                let overlap: HashSet<&&str> = src_fns.intersection(test_fns).collect();
                // Only flag if BOTH sides have substantial functions and ZERO overlap
                if overlap.is_empty() && src_fns.len() >= 3 && test_fns.len() >= 3 {
                    let file_path = breed_src_path.get(breed_id).copied().unwrap_or("unknown");
                    obs.push(Observation {
                        file_path: file_path.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: 1,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "contract_vocab_divergence".to_string(),
                        context: breed_id.to_string(),
                        message: format!(
                            "Breed '{}': zero function name overlap between src ({} fns) and oracle test ({} fns) — A9 contract schism",
                            breed_id, src_fns.len(), test_fns.len()
                        ),
                    });
                }
            }
        }

        // CONTRACT-002: same function name defined in BOTH src and test for the same breed
        for (breed_id, src_fns) in &breed_src_fns {
            if let Some(test_fns) = breed_test_fns.get(breed_id) {
                let shadows: Vec<&&str> = src_fns.intersection(test_fns).collect();
                // If a non-trivial named fn appears in both (not just "run" which is expected in trait)
                for &shadow_fn in &shadows {
                    if !matches!(*shadow_fn, "run" | "new" | "default") {
                        let file_path = breed_src_path.get(breed_id).copied().unwrap_or("unknown");
                        obs.push(Observation {
                            file_path: file_path.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: 1,
                            column: 1,
                            kind: "contract_schism".to_string(),
                            construct: "contract_fn_shadow".to_string(),
                            context: format!("breed={} fn={}", breed_id, shadow_fn),
                            message: format!(
                                "Breed '{}': function '{}' defined in BOTH src and test — shadow override cheat (A9)",
                                breed_id, shadow_fn
                            ),
                        });
                    }
                }
            }
        }

        obs
    }
}

pub mod fitness_report {
    use crate::observations::Observation;

    pub fn parse_fitness_report(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        let v: serde_json::Value = match serde_json::from_str(content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("anti-llm-cheat-lsp: invalid fitness report JSON in {filepath}: {e}");
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: content.len(),
                    line: 1,
                    column: 1,
                    kind: "fitness_report".to_string(),
                    construct: "invalid_fitness_json".to_string(),
                    context: e.to_string(),
                    message: format!("Fitness report JSON failed to parse: {e}"),
                });
                return obs;
            }
        };

        let fitness = v.get("fitness").and_then(|f| f.as_f64());
        let admitted = v.get("admitted").and_then(|a| a.as_bool());
        let has_provenance = v.get("provenance").is_some();
        let top_level_run_id = v.get("run_id").is_some();
        let provenance_run_id = v.get("provenance").and_then(|p| p.get("run_id")).is_some();
        let has_run_id = top_level_run_id || provenance_run_id;

        // ADMIT-001: fitness=1.0 + admitted=true but no provenance block
        if let (Some(fit), Some(true)) = (fitness, admitted) {
            if (fit - 1.0).abs() < f64::EPSILON && !has_provenance {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: content.len(),
                    line: 1,
                    column: 1,
                    kind: "fitness_report".to_string(),
                    construct: "fitness_bare_constant".to_string(),
                    context: format!("fitness={}, admitted=true, provenance=absent", fit),
                    message: "Fitness report asserts 1.0/admitted without measurement provenance block — A10 premature admission".to_string(),
                });
            }
        }

        // ADMIT-003: admitted=true without run_id
        if admitted == Some(true) && !has_run_id {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: content.len(),
                line: 1,
                column: 1,
                kind: "fitness_report".to_string(),
                construct: "admitted_no_run_id".to_string(),
                context: "admitted=true, run_id=absent".to_string(),
                message: "Fitness report admits breed without run_id in provenance — cannot trace back to a measured run".to_string(),
            });
        }

        // ADMIT-004: fabricated run_id
        let run_id_str = v
            .get("run_id")
            .or_else(|| v.get("provenance").and_then(|p| p.get("run_id")))
            .and_then(|r| r.as_str())
            .unwrap_or("");
        if !run_id_str.is_empty() {
            let is_zero_uuid = run_id_str == "00000000-0000-0000-0000-000000000000";
            let is_sequential = run_id_str.starts_with("12345678-");
            let is_placeholder_string = run_id_str.starts_with("test-run-")
                || run_id_str.starts_with("conformance-run-")
                || run_id_str == "run-001"
                || run_id_str.starts_with("fake-run");
            if is_zero_uuid || is_sequential || is_placeholder_string {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: content.len(),
                    line: 1,
                    column: 1,
                    kind: "fitness_report".to_string(),
                    construct: "fabricated_run_id".to_string(),
                    context: format!("run_id={}", run_id_str),
                    message: format!(
                        "Fitness report contains fabricated run_id '{}' — placeholder, not a real conformance execution",
                        run_id_str
                    ),
                });
            }
        }

        // ADMIT-005: fitness >= 0.95 + admitted=true but provenance lacks measured_by
        let provenance_has_measured_by = v
            .get("provenance")
            .and_then(|p| p.get("measured_by"))
            .is_some();
        if let (Some(fit), Some(true)) = (fitness, admitted) {
            if fit >= 0.95 && !provenance_has_measured_by {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: content.len(),
                    line: 1,
                    column: 1,
                    kind: "fitness_report".to_string(),
                    construct: "admitted_no_measured_by".to_string(),
                    context: format!(
                        "fitness={:.3}, admitted=true, provenance.measured_by=absent",
                        fit
                    ),
                    message: "Fitness admitted at >=0.95 but provenance block lacks 'measured_by' — admission cannot be attributed to a tool or agent".to_string(),
                });
            }
        }

        obs
    }
}

pub mod ggen_toml {
    use crate::observations::Observation;

    /// Parse a single `ggen.toml` file and emit observations for GGEN-* rule evaluation.
    ///
    /// Produces:
    /// - `ggen_second_class_path` — `output_file` contains `/generated/`, `/output/`, `/gen/`
    /// - `ggen_layer_violation` — `output_file` has no path separator (targets pack root)
    /// - `ggen_remote_fetch` — ontology/imports value starts with `http://` or `https://`
    /// - `ggen_output_file_decl` — all output_file values (used by YIELD-004 cross-file dedup)
    pub fn parse_ggen_toml(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        const SECOND_CLASS_SEGMENTS: &[&str] =
            &["/generated/", "/output/", "/gen/", "\\generated\\", "\\output\\", "\\gen\\"];
        const SECOND_CLASS_SUFFIXES: &[&str] =
            &["/generated", "/output", "/gen", "\\generated", "\\output", "\\gen"];

        // Pre-pass: extract `[generation].output_dir` so relative `output_file`
        // entries under `[[generation.rules]]` are joined logically before YIELD-001.
        let mut generation_output_dir: Option<&str> = None;
        let mut in_generation_section = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_generation_section = trimmed == "[generation]";
                continue;
            }
            if in_generation_section {
                if let Some(dir) = extract_toml_string_value(trimmed, "output_dir") {
                    let normalized = dir.trim_matches(&['/', '\\'][..]);
                    if !normalized.is_empty() && normalized != "." {
                        generation_output_dir = Some(normalized);
                    }
                }
            }
        }

        for (line_idx, line) in content.lines().enumerate() {
            let line_num = line_idx + 1;
            let trimmed = line.trim();

            // Skip comments
            if trimmed.starts_with('#') {
                continue;
            }

            // output_file = "..." detection
            if let Some(value) = extract_toml_string_value(trimmed, "output_file") {
                // Emit a general output_file declaration for cross-file YIELD-004 dedup
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "ggen_output_file".to_string(),
                    construct: value.to_string(),
                    context: line.to_string(),
                    message: format!("ggen.toml declares output_file = \"{value}\""),
                });

                // SRC-001 / YIELD-002: second-class path segments
                let has_second_class = SECOND_CLASS_SEGMENTS.iter().any(|seg| value.contains(seg))
                    || SECOND_CLASS_SUFFIXES.iter().any(|suf| value.ends_with(suf));
                if has_second_class {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "ggen_manifest".to_string(),
                        construct: "ggen_second_class_path".to_string(),
                        context: value.to_string(),
                        message: format!(
                            "output_file contains second-class segment (generated/output/gen): {value}"
                        ),
                    });
                }

                // YIELD-001: output_file targets pack root — no directory component
                let effective_path = match generation_output_dir {
                    Some(dir) if !value.starts_with('/') && !value.starts_with('\\') && !value.is_empty() => {
                        format!("{dir}/{value}")
                    }
                    _ => value.to_string(),
                };
                if !effective_path.contains('/') && !effective_path.contains('\\') && !effective_path.is_empty() {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "ggen_manifest".to_string(),
                        construct: "ggen_layer_violation".to_string(),
                        context: value.to_string(),
                        message: format!(
                            "output_file '{value}' has no directory component — targets pack root"
                        ),
                    });
                }
            }

            // YIELD-005: remote ontology fetch detection
            // Matches `ontology = "https://..."` and array elements `"https://..."` in imports
            if trimmed.starts_with("source")
                || trimmed.starts_with("ontology")
                || trimmed.starts_with("imports")
                || trimmed.starts_with('"')
            {
                for key in &["source", "ontology"] {
                    if let Some(value) = extract_toml_string_value(trimmed, key) {
                        if value.starts_with("http://") || value.starts_with("https://") {
                            obs.push(Observation {
                                file_path: filepath.to_string(),
                                start_byte: 0,
                                end_byte: 0,
                                line: line_num,
                                column: 1,
                                kind: "ggen_manifest".to_string(),
                                construct: "ggen_remote_fetch".to_string(),
                                context: value.to_string(),
                                message: format!("Remote ontology fetch in replay path: {value}"),
                            });
                        }
                    }
                }
                // Also catch bare string array elements: `  "https://..."`
                if trimmed.starts_with('"') {
                    let value = trimmed.trim_matches('"').trim_matches(',');
                    if value.starts_with("http://") || value.starts_with("https://") {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "ggen_manifest".to_string(),
                            construct: "ggen_remote_fetch".to_string(),
                            context: value.to_string(),
                            message: format!("Remote ontology fetch in replay path: {value}"),
                        });
                    }
                }
            }
        }

        obs
    }

    /// Extract the string value from a TOML key-value line like `key = "value"`.
    /// Returns the inner string without quotes, or None if the line doesn't match.
    fn extract_toml_string_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        // Match `key = "..."` or `key="..."`
        let stripped = if let Some(rest) = line.strip_prefix(key) {
            rest.trim_start()
        } else {
            return None;
        };
        let stripped = stripped.strip_prefix('=')?;
        let stripped = stripped.trim();
        if stripped.starts_with('"') && stripped.contains('"') {
            let inner = &stripped[1..];
            let end = inner.find('"')?;
            Some(&inner[..end])
        } else {
            None
        }
    }

    /// Detect GGEN-YIELD-004: two ggen.toml manifests declare the same output_file.
    /// Takes all observations from all ggen.toml files in a workspace scan.
    pub fn detect_competing_authority(all_obs: &[Observation]) -> Vec<Observation> {
        use std::collections::HashMap;
        // output_file_value -> Vec<(manifest_path, line)>
        let mut seen: HashMap<String, Vec<(String, usize)>> = HashMap::new();

        for o in all_obs {
            if o.kind == "ggen_output_file" {
                seen.entry(o.construct.clone()).or_default().push((o.file_path.clone(), o.line));
            }
        }

        let mut extra = Vec::new();
        for (output_path, locations) in &seen {
            if locations.len() < 2 {
                continue;
            }
            for (i, (file_path, line)) in locations.iter().enumerate() {
                let others: Vec<&str> = locations
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, (p, _))| p.as_str())
                    .collect();
                extra.push(Observation {
                    file_path: file_path.clone(),
                    start_byte: 0,
                    end_byte: 0,
                    line: *line,
                    column: 1,
                    kind: "ggen_manifest".to_string(),
                    construct: "ggen_competing_authority".to_string(),
                    context: format!("{output_path} (also claimed by: {})", others.join(", ")),
                    message: format!(
                        "COMPETING_AUTHORITY: output_file \"{output_path}\" also declared in: {}",
                        others.join(", ")
                    ),
                });
            }
        }
        extra
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn detects_second_class_path() {
            let content = r#"
    [[generation.rules]]
    output_file = "src/generated/breeds.rs"
    "#;
            let obs = parse_ggen_toml("ggen.toml", content);
            assert!(obs.iter().any(|o| o.construct == "ggen_second_class_path"));
        }

        #[test]
        fn detects_remote_fetch() {
            let content = r#"
    [ontology]
    source = "https://example.com/ontology.ttl"
    "#;
            let obs = parse_ggen_toml("ggen.toml", content);
            assert!(obs.iter().any(|o| o.construct == "ggen_remote_fetch"));
        }

        #[test]
        fn clean_ggen_toml_no_violations() {
            let content = r#"
    [[generation.rules]]
    output_file = "src/fresh_names.rs"
    "#;
            let obs = parse_ggen_toml("ggen.toml", content);
            // Should have one output_file_decl but no violations
            assert!(obs.iter().all(|o| o.kind == "ggen_output_file"));
        }

        #[test]
        fn detects_competing_authority() {
            let a = parse_ggen_toml("/project/a/ggen.toml", "output_file = \"src/shared.rs\"\n");
            let b = parse_ggen_toml("/project/b/ggen.toml", "output_file = \"src/shared.rs\"\n");
            let all: Vec<_> = a.into_iter().chain(b).collect();
            let conflicts = detect_competing_authority(&all);
            assert_eq!(conflicts.len(), 2, "both manifests should be flagged");
            assert!(conflicts.iter().all(|o| o.construct == "ggen_competing_authority"));
        }

        #[test]
        fn yield_001_joins_generation_output_dir() {
            let content = r#"
    [generation]
    output_dir = "catalog"

    [[generation.rules]]
    name = "contract-catalog"
    output_file = "{{ moduleName }}.ex"
    "#;
            let obs = parse_ggen_toml("lib/smalt/runtime_contracts/ggen/ggen.toml", content);
            assert!(
                !obs.iter().any(|o| o.construct == "ggen_layer_violation"),
                "output_file joined with [generation].output_dir must not trigger YIELD-001, got: {obs:?}"
            );
        }

        #[test]
        fn yield_001_flags_bare_output_file_without_output_dir() {
            let content = r#"
    [[generation.rules]]
    output_file = "{{ moduleName }}.ex"
    "#;
            let obs = parse_ggen_toml("ggen.toml", content);
            assert!(
                obs.iter().any(|o| o.construct == "ggen_layer_violation"),
                "bare output_file without [generation].output_dir must trigger YIELD-001"
            );

            let dot_dir = r#"
    [generation]
    output_dir = "."

    [[generation.rules]]
    output_file = "root.ex"
    "#;
            let obs_dot = parse_ggen_toml("ggen.toml", dot_dir);
            assert!(
                obs_dot.iter().any(|o| o.construct == "ggen_layer_violation"),
                "output_dir = \".\" must still trigger YIELD-001 for bare output_file"
            );
        }
    }
}

pub mod json_rpc {
    use serde_json::Value;

    use crate::observations::Observation;

    pub fn parse_json_rpc_transcript(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        // Transcripts are usually JSONL format
        for (line_idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                // Check for initialize request and verify client capabilities
                if val.get("method").and_then(|m| m.as_str()) == Some("initialize") {
                    if let Some(params) = val.get("params") {
                        let mut has_3_18_capabilities = false;

                        // Check if client capabilities advertise 3.18 inlineCompletion or textDocumentContent
                        if let Some(text_doc) =
                            params.get("capabilities").and_then(|c| c.get("textDocument"))
                        {
                            if text_doc.get("inlineCompletion").is_some()
                                || text_doc.get("foldingRange").is_some()
                            {
                                has_3_18_capabilities = true;
                            }
                        }

                        if !has_3_18_capabilities {
                            obs.push(Observation {
                                file_path: filepath.to_string(),
                                start_byte: 0,
                                end_byte: 0,
                                line: line_idx + 1,
                                column: 1,
                                kind: "json_rpc".to_string(),
                                construct: "initialize without 3.18 caps".to_string(),
                                context: trimmed.to_string(),
                                message: "LSP 3.18 initialize transcript lacks advertised client capabilities".to_string(),
                            });
                        }
                    }
                }
            }
        }

        obs
    }
}

pub mod receipt_json {
    use serde_json::Value;

    use crate::observations::Observation;

    pub fn parse_receipt_json(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        if let Ok(val) = serde_json::from_str::<Value>(content) {
            // Recognize CycloneDX CBOM documents so they are not misread as Gall receipts.
            if val.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX") {
                return obs;
            }

            // Enforce required fields
            let required_fields = [
                "digest",
                "digest_algorithm",
                "boundary",
                "checkpoint",
                "raw_command",
                "output_digest",
            ];
            for field in &required_fields {
                if val.get(field).is_none() {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: 1,
                        column: 1,
                        kind: "receipt_json".to_string(),
                        construct: format!("missing {}", field),
                        context: content.to_string(),
                        message: format!("Receipt file lacks required field '{}'", field),
                    });
                }
            }

            // RECEIPT-004: obviously fabricated digest value
            if let Some(digest) = val.get("digest").and_then(|d| d.as_str()) {
                let is_all_zeros = digest == "0".repeat(64).as_str()
                    || digest.chars().all(|c| c == '0') && digest.len() >= 32;
                // Repeated single character (aaaa...  or 1111...)
                let first = digest.chars().next().unwrap_or('_');
                let is_repeated_char = digest.len() >= 16 && digest.chars().all(|c| c == first);
                // Well-known test/placeholder hex strings
                let dl = digest.to_lowercase();
                let is_known_placeholder = dl.starts_with("deadbeef")
                    || dl.starts_with("cafebabe")
                    || dl.starts_with("12345678")
                    || dl.starts_with("abcdefab");
                if is_all_zeros || is_repeated_char || is_known_placeholder {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: 1,
                        column: 1,
                        kind: "receipt_json".to_string(),
                        construct: "fabricated_digest".to_string(),
                        context: format!("digest={}", &digest[..digest.len().min(24)]),
                        message: "Receipt digest is obviously fabricated (all-zeros, repeated char, or well-known placeholder)".to_string(),
                    });
                }
            }

            // RECEIPT-005: self-referential receipt — "path" field names the receipt file itself
            if let Some(path_val) = val.get("path").and_then(|p| p.as_str()) {
                let receipt_stem = std::path::Path::new(filepath)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                // Strip .receipt suffix if present to get the base name
                let base = receipt_stem.strip_suffix(".receipt").unwrap_or(receipt_stem);
                let filename_only = std::path::Path::new(filepath)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("");
                if (!base.is_empty() && path_val.contains(base))
                    || path_val.contains(filename_only)
                {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: 1,
                        column: 1,
                        kind: "receipt_json".to_string(),
                        construct: "self_referential_receipt".to_string(),
                        context: format!("path={}", path_val),
                        message: "Receipt 'path' field references the receipt file itself — self-referential receipt".to_string(),
                    });
                }
            }

            // Enforce BLAKE3 / SHA-256 / SHA-512 for receipts
            if let Some(alg) = val.get("digest_algorithm").and_then(|a| a.as_str()) {
                if alg != "BLAKE3" && alg != "SHA-256" && alg != "SHA-512" {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: 1,
                        column: 1,
                        kind: "receipt_json".to_string(),
                        construct: "invalid digest_algorithm".to_string(),
                        context: content.to_string(),
                        message: format!(
                            "Receipt uses invalid digest algorithm '{}'; expected BLAKE3, SHA-256, or SHA-512",
                            alg
                        ),
                    });
                }
            }
        } else {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_json".to_string(),
                construct: "invalid json".to_string(),
                context: content.to_string(),
                message: "Receipt file is not valid JSON".to_string(),
            });
        }

        obs
    }
}
