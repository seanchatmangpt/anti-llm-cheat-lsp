//! Merged format, config, manifest, receipt, text, graph, TypeScript, and Rust parsers.

pub mod config_and_receipts {
    // Merged config, manifest, contract, RPC transcript, and receipt parsers.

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
}

pub mod text_and_graph {
    // Merged markdown claims, reference graph, standing index, and Tera template parsers.

    /// Markdown claims parser — delegates victory vocabulary to `rules::claims`.
    ///
    /// Previously this file maintained its own `VICTORY_PHRASES` list. That list
    /// is now the canonical `rules::claims::VICTORY_TERMS` array. This parser is
    /// the entry point for `.md` files; it calls `claims::scan_for_victory` so
    /// the vocabulary is never duplicated.
    pub mod markdown_claims {
        use std::sync::OnceLock;

        use regex::Regex;

        use crate::observations::Observation;
        use crate::rules::claims;

        /// Standing-index claim vocabulary: `(term, claim_kind)`. Matching is
        /// case-insensitive except where noted. `claim_kind` is the bounded label
        /// `rules::standing` switches on — it is intentionally coarser than the
        /// matched term (e.g. both "production-ready" and "production ready" map to
        /// the same `"production-ready"` claim_kind).
        ///
        /// "published" is kept distinct from "publish-ready": the former is a claim
        /// that a completed action already happened, the latter is a readiness
        /// claim. `praxis-standing.v1` has no `PUBLISHED` status — see
        /// `ANTI-LLM-STANDING-003`.
        const CLAIM_PATTERNS: &[(&str, &str)] = &[
            ("production-ready", "production-ready"),
            ("production ready", "production-ready"),
            ("pilot-ready", "pilot-ready"),
            ("publish-ready", "publish-ready"),
            ("publication-ready", "publication-ready"),
            ("ALIVE", "alive"),
            ("verified", "verified"),
            ("benchmarked", "benchmarked"),
            ("OCEL-proven", "ocel-proven"),
            ("wasm4pm-proven", "wasm4pm-proven"),
            ("published", "published"),
        ];

        /// Phrases that introduce a scope qualifier, e.g. "PRODUCTION_READY for local
        /// deterministic validation" or "PILOT_READY, scoped to the staging tenant".
        fn scope_re() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r"(?i)\b(?:for|scoped to)\s+([A-Za-z0-9_][A-Za-z0-9_./ -]{2,79})")
                    .expect("scope regex compile")
            })
        }

        /// A backtick-fenced code span, used to capture an artifact identifier
        /// (crate/path name) near a claim.
        fn code_span_re() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new(r"`([^`\n]{1,120})`").expect("code span regex compile"))
        }

        fn claim_term_re() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                // "ALIVE" must stay case-sensitive (all-caps) — the lowercase word is
                // common English prose ("keeps the crate alive") and would otherwise
                // flood every doc with false positives. Every other term is
                // case-insensitive per the ticket vocabulary. Flags are scoped with
                // `(?i:...)` per-alternative so ALIVE's case sensitivity isn't
                // clobbered by an earlier alternative's inline `(?i)`.
                let alts = CLAIM_PATTERNS
                    .iter()
                    .map(|(term, _)| {
                        if *term == "ALIVE" {
                            r"\bALIVE\b".to_string()
                        } else {
                            format!(r"(?i:\b{}\b)", regex::escape(term))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("|");
                Regex::new(&alts).expect("claim term regex compile")
            })
        }

        fn claim_kind_for(matched: &str) -> &'static str {
            if matched == "ALIVE" {
                return "alive";
            }
            let lower = matched.to_lowercase();
            CLAIM_PATTERNS
                .iter()
                .find(|(term, _)| term.to_lowercase() == lower)
                .map(|(_, kind)| *kind)
                .unwrap_or("unknown")
        }

        /// Find a scope phrase in a short window around `line_idx` (same line first,
        /// then the next two lines, then the previous two).
        fn find_scope(lines: &[&str], line_idx: usize) -> Option<String> {
            let candidates = [
                Some(line_idx),
                line_idx.checked_add(1),
                line_idx.checked_add(2),
                line_idx.checked_sub(1),
                line_idx.checked_sub(2),
            ];
            for cand in candidates.into_iter().flatten() {
                if let Some(line) = lines.get(cand) {
                    if let Some(cap) = scope_re().captures(line) {
                        return Some(cap[1].trim().trim_end_matches(['.', ',', ';']).to_string());
                    }
                }
            }
            None
        }

        /// Find a nearby artifact identifier: a backtick code span on the claim line,
        /// else the nearest code span or markdown heading within a short backward
        /// window.
        fn find_artifact(lines: &[&str], line_idx: usize) -> Option<String> {
            if let Some(line) = lines.get(line_idx) {
                if let Some(cap) = code_span_re().captures(line) {
                    return Some(cap[1].trim().to_string());
                }
            }
            let start = line_idx.saturating_sub(5);
            for idx in (start..line_idx).rev() {
                if let Some(line) = lines.get(idx) {
                    if let Some(cap) = code_span_re().captures(line) {
                        return Some(cap[1].trim().to_string());
                    }
                    let trimmed = line.trim_start();
                    if let Some(heading) = trimmed.strip_prefix('#') {
                        let heading = heading.trim_start_matches('#').trim();
                        if !heading.is_empty() {
                            return Some(heading.to_string());
                        }
                    }
                }
            }
            None
        }

        /// Scan `content` for standing-index claim vocabulary (`CLAIM_PATTERNS`) and
        /// return `standing_claim` observations. Each observation's `context` encodes
        /// `claim_kind`, captured `scope` (or `NONE`), captured `artifact` (or
        /// `NONE`), and the source line, in the `key=value, ...` shape already used by
        /// `parsers::fitness_report`.
        fn scan_for_standing_claims(filepath: &str, content: &str) -> Vec<Observation> {
            let mut obs = Vec::new();
            let lines: Vec<&str> = content.lines().collect();

            for (line_idx, line) in lines.iter().enumerate() {
                for mat in claim_term_re().find_iter(line) {
                    let claim_kind = claim_kind_for(mat.as_str());
                    let scope = find_scope(&lines, line_idx);
                    let artifact = find_artifact(&lines, line_idx);
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: mat.start(),
                        end_byte: mat.end(),
                        line: line_idx + 1,
                        column: mat.start() + 1,
                        kind: "standing_claim".to_string(),
                        construct: claim_kind.to_string(),
                        context: format!(
                            "claim_kind={}, scope={}, artifact={}, line={}",
                            claim_kind,
                            scope.as_deref().unwrap_or("NONE"),
                            artifact.as_deref().unwrap_or("NONE"),
                            line.trim()
                        ),
                        message: format!(
                            "Standing claim '{}' ({}) detected",
                            mat.as_str(),
                            claim_kind
                        ),
                    });
                }
            }

            obs
        }

        /// Phrases that indicate a small delta-changelog is being presented as
        /// full combinatorial LSP 3.18 spec coverage — CHANGELOG-001.
        const CHANGELOG_LAUNDERING_PATTERNS: &[&str] = &[
            "changelog matrix",
            "changelog coverage",
            "15-row changelog",
            "15 row changelog",
            "changelog as spec coverage",
            "changelog covers",
            "changelog demonstrates",
        ];

        /// Scan `content` for changelog-laundering patterns and return observations
        /// with kind `changelog_laundering`. Called only on `.md` files.
        fn scan_for_changelog_laundering(filepath: &str, content: &str) -> Vec<Observation> {
            let mut obs = Vec::new();
            for (line_idx, line) in content.lines().enumerate() {
                let lower = line.to_lowercase();
                for pat in CHANGELOG_LAUNDERING_PATTERNS {
                    if lower.contains(pat) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: line.len(),
                            line: line_idx + 1,
                            column: 1,
                            kind: "changelog_laundering".to_string(),
                            construct: "changelog_laundering".to_string(),
                            context: line.trim().chars().take(120).collect(),
                            message: format!(
                                "Changelog laundering pattern '{}' detected — delta changelog \
                             must not be presented as full spec coverage",
                                pat
                            ),
                        });
                        break; // one observation per line
                    }
                }
            }
            obs
        }

        pub fn parse_markdown_claims(filepath: &str, content: &str) -> Vec<Observation> {
            // Domain terms are not available at parse time (config is loaded at the
            // directory level). We pass an empty slice here; the claims::evaluate rule
            // applies domain exemptions after all observations are collected.
            let mut obs = claims::scan_for_victory(filepath, content, "markdown_claim", &[]);
            obs.extend(scan_for_changelog_laundering(filepath, content));
            obs.extend(scan_for_standing_claims(filepath, content));
            obs
        }
    }

    /// Cross-product #4 — transitive cheat-detection through the reference graph.
    ///
    /// This module is the *additive* reference-graph factor. It does not replace the
    /// single-file passes or the existing cross-file passes
    /// (`contract::detect_contract_schism`, `ggen_toml::detect_competing_authority`);
    /// it joins their observations into one symbol index and propagates a failset.
    ///
    /// ## Symbol identity
    ///
    /// Symbols are keyed by their **moniker content identity** — the bare terminal
    /// segment of a Rust path (`a::b::foo` ⇒ `foo`). This matches the Phase-A LSIF
    /// moniker key produced by `lsp_max_lsif::lsif_indexer::emit_moniker`, where the
    /// moniker `identifier` is the content-addressed symbol name rather than a
    /// file-local range id. Reference edges arrive as `fn_reference` observations
    /// (`construct` = callee key, `context` = caller key) emitted by the Rust
    /// tree-sitter parser; these are the analogue of LSIF `references` /
    /// moniker `import`→`export` `attach` linkage.
    ///
    /// ## Bound (stated explicitly — NOT general-graph soundness)
    ///
    /// The failset closure is **bounded** on three axes:
    ///
    /// 1. **Direction**: edges are followed only in the reverse caller→callee
    ///    direction (a *referrer* of an unwitnessed symbol). This mirrors following
    ///    `import`→`export` `attach` edges back to the exporting symbol.
    /// 2. **Depth**: traversal is depth-limited to [`MAX_DEPTH`]. A site farther than
    ///    [`MAX_DEPTH`] reverse-edges from a seed is NOT added to the failset.
    /// 3. **Explicitness**: a site enters the failset only if there is an explicit
    ///    chain of `fn_reference` edges reaching a seed. There is no implicit,
    ///    heuristic, or name-similarity edge. Absence of a chain ⇒ absence from the
    ///    failset.
    ///
    /// The closure is **monotone**: adding observations can only grow the failset,
    /// never shrink it. Within this bound the negative control is ADMITTED — a
    /// symbol with no explicit reverse-reachable chain to a seed can never be added,
    /// so it cannot raise a transitive ANDON. General-graph soundness (arbitrary
    /// aliasing, dynamic dispatch, macro-expanded calls, FFI) is **OPEN** and is not
    /// claimed here.
    pub mod refgraph {
        use std::collections::{HashMap, HashSet, VecDeque};

        use crate::observations::Observation;

        /// Extract failset seeds from a Rust source body.
        ///
        /// A symbol is declared unwitnessed by an explicit author marker
        /// `// @unwitnessed: <fn_name>` (one per line). This is the ONLY source of
        /// failset seeds — there is no heuristic inference of unwitnessed-ness, which is
        /// precisely what keeps the negative control sound: a symbol the author never
        /// marked can never become a seed.
        pub fn extract_unwitnessed_seeds(filepath: &str, content: &str) -> Vec<Observation> {
            let mut out = Vec::new();
            for (line_idx, line) in content.lines().enumerate() {
                if let Some(rest) = line.split("// @unwitnessed:").nth(1) {
                    let name = rest.trim();
                    if !name.is_empty() {
                        out.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_idx + 1,
                            column: 1,
                            kind: "unwitnessed_symbol".to_string(),
                            construct: name.to_string(),
                            context: filepath.to_string(),
                            message: format!("Symbol '{}' declared unwitnessed (failset seed)", name),
                        });
                    }
                }
            }
            out
        }

        /// Maximum reverse-edge depth explored from any unwitnessed seed.
        ///
        /// Beyond this depth a dependent site is left OUT of the failset rather than
        /// guessed at. This is the depth axis of the stated bound.
        pub const MAX_DEPTH: usize = 8;

        /// Build the bounded transitive failset and emit one observation per dependent
        /// site found within [`MAX_DEPTH`] reverse-reachable edges of an unwitnessed
        /// seed symbol.
        ///
        /// Additive: this consumes the already-collected `all_obs` and appends new
        /// `failset_member` observations. It never removes or rewrites prior
        /// observations.
        pub fn detect_transitive_failset(all_obs: &[Observation]) -> Vec<Observation> {
            let mut out = Vec::new();

            // Seeds: explicitly-declared unwitnessed symbol keys.
            let seeds: HashSet<&str> = all_obs
                .iter()
                .filter(|o| o.kind == "unwitnessed_symbol")
                .map(|o| o.construct.as_str())
                .collect();
            if seeds.is_empty() {
                return out;
            }

            // Reverse adjacency: callee_key -> set of caller_keys (referrers).
            // Each `fn_reference` is a forward edge caller(context) -> callee(construct);
            // we index it reversed so a BFS from a seed walks toward its dependents.
            let mut referrers: HashMap<&str, HashSet<&str>> = HashMap::new();
            // First site (file + line) at which a given caller key is defined/observed,
            // so the emitted observation points at a real location.
            let mut caller_site: HashMap<&str, &Observation> = HashMap::new();

            for o in all_obs {
                if o.kind == "fn_reference" {
                    let callee = o.construct.as_str();
                    let caller = o.context.as_str();
                    referrers.entry(callee).or_default().insert(caller);
                    caller_site.entry(caller).or_insert(o);
                }
            }

            // Bounded reverse BFS. `visited` is keyed by symbol so the closure is a set
            // (monotone, terminating). Depth is tracked per frontier entry.
            let mut visited: HashSet<&str> = HashSet::new();
            let mut queue: VecDeque<(&str, usize)> = VecDeque::new();

            for &seed in &seeds {
                queue.push_back((seed, 0));
                visited.insert(seed);
            }

            while let Some((sym, depth)) = queue.pop_front() {
                if depth >= MAX_DEPTH {
                    // Bound reached — do NOT expand further. Dependents beyond this
                    // horizon are intentionally left UNKNOWN rather than flagged.
                    continue;
                }
                let Some(callers) = referrers.get(sym) else {
                    continue;
                };
                for &caller in callers {
                    if !visited.insert(caller) {
                        continue;
                    }
                    // A genuine transitive dependent (depth+1 edges from a seed).
                    let site = caller_site.get(caller).copied();
                    let (file_path, line, column) = match site {
                        Some(o) => (o.file_path.clone(), o.line, o.column),
                        None => ("unknown".to_string(), 1, 1),
                    };
                    out.push(Observation {
                        file_path,
                        start_byte: 0,
                        end_byte: 0,
                        line,
                        column,
                        kind: "failset_member".to_string(),
                        construct: caller.to_string(),
                        context: format!("depth={}", depth + 1),
                        message: format!(
                            "Symbol '{}' transitively depends on an unwitnessed symbol \
                         ({} reverse-reference hop(s) within bound {}) — CANDIDATE failset member",
                            caller,
                            depth + 1,
                            MAX_DEPTH
                        ),
                    });
                    queue.push_back((caller, depth + 1));
                }
            }

            out
        }
    }

    /// Parser for `praxis-standing.v1` standing-index documents.
    ///
    /// The standing index is produced externally (e.g. by the cargo-cicd standing
    /// compiler) and consumed here as evidence: markdown/doc claims are checked
    /// against it by `rules::standing`. This parser deliberately keeps its own
    /// `serde` structs local to this crate rather than depending on a shared
    /// `cargo-cicd-core` type — this crate must build and run standalone. Some
    /// duplication with the producer's schema is correct, not a smell.
    ///
    /// The parser is tolerant of a missing or malformed file: `load_standing_index`
    /// returns `None` rather than erroring, so a scan of a repo that has not yet
    /// adopted standing tracking is unaffected. Callers that *do* expect an index
    /// (because `[standing]` is configured in `anti.toml`) are responsible for
    /// turning a `None` result into `ANTI-LLM-STANDING-000` — see
    /// `rules::standing::evaluate`.
    pub mod standing_index {
        use std::path::Path;

        use serde::{Deserialize, Serialize};

        /// The 20 standing statuses defined by `praxis-standing.v1`.
        pub const STANDING_STATUSES: &[&str] = &[
            "UNSEEN",
            "DISCOVERED",
            "BUILDS",
            "TESTED",
            "LINT_CLEAN",
            "BENCHMARKED",
            "RECEIPTED",
            "RECEIPT_VERIFIED",
            "OCEL_PROVEN",
            "WASM4PM_PROVEN",
            "CLIENT_VISIBLE",
            "PUBLICATION_READY",
            "PUBLISH_READY",
            "PILOT_READY",
            "PRODUCTION_READY",
            "EXTERNAL_OPERATOR_SIDE_EFFECT",
            "NON_STANDING",
            "QUARANTINED",
            "RETIRED",
            "DUPLICATE",
        ];

        /// Statuses that require a non-empty `scope` string on the artifact per the
        /// `praxis-standing.v1` validation rule.
        pub const SCOPE_GATED_STATUSES: &[&str] =
            &["PRODUCTION_READY", "PILOT_READY", "PUBLISH_READY", "PUBLICATION_READY"];

        /// One piece of evidence backing an artifact's standing.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct EvidenceEntry {
            /// `command | ocel_event | receipt | artifact`.
            pub kind: String,
            /// All other evidence fields (command, `ocel_event` id, receipt digest,
            /// artifact ref, ...). Kept as a flattened JSON map since the shape
            /// varies by `kind` and this parser only needs presence/kind, not the
            /// full per-kind schema.
            #[serde(flatten)]
            pub fields: serde_json::Map<String, serde_json::Value>,
        }

        /// One artifact entry in a standing index.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct StandingArtifact {
            /// Stable identifier used by the standing compiler.
            pub id: String,
            /// `rust_crate | client | doc | paper | bench | workflow | ontology | binary`.
            pub kind: String,
            /// Path to the artifact, relative to the repo root.
            pub path: String,
            /// Every status the artifact currently carries.
            #[serde(default)]
            pub standing: Vec<String>,
            /// Required non-empty when any scope-gated status is present.
            #[serde(default)]
            pub scope: Option<String>,
            /// Computed readiness-ladder position (0-9).
            #[serde(default)]
            pub ladder_level: Option<u8>,
            /// Evidence backing the artifact's current standing.
            #[serde(default)]
            pub evidence: Vec<EvidenceEntry>,
            /// Records of an actual operator-performed action outside this repo
            /// (e.g. a real publish), distinct from any in-repo `standing` status.
            #[serde(default)]
            pub external_operator_side_effects: Vec<String>,
        }

        impl StandingArtifact {
            /// True if `status` is present in this artifact's `standing` list.
            pub fn has_status(&self, status: &str) -> bool {
                self.standing.iter().any(|s| s == status)
            }

            /// True if any of `statuses` is present in this artifact's `standing` list.
            pub fn has_any_status(&self, statuses: &[&str]) -> bool {
                statuses.iter().any(|s| self.has_status(s))
            }

            fn requires_scope(&self) -> bool {
                self.standing.iter().any(|s| SCOPE_GATED_STATUSES.contains(&s.as_str()))
            }

            fn has_valid_scope(&self) -> bool {
                self.scope.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false)
            }
        }

        /// Top-level `praxis-standing.v1` document.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct StandingIndex {
            /// Release this index was generated for.
            pub release_id: String,
            /// RFC 3339 UTC timestamp of generation (checked by `ANTI-LLM-STANDING-006`).
            pub generated_at_utc: String,
            /// Name of the tool that produced this index (e.g. the cargo-cicd
            /// standing compiler).
            pub generator: String,
            /// Schema version; `"1"` for `praxis-standing.v1`.
            pub standing_version: String,
            /// The artifacts tracked by this index.
            #[serde(default)]
            pub artifacts: Vec<StandingArtifact>,
        }

        impl StandingIndex {
            /// Find an artifact by id, path, or a fuzzy path/id containment match —
            /// markdown claims usually reference a crate name or path fragment, not
            /// the exact `id` string used by the standing compiler.
            pub fn find_artifact(&self, hint: &str) -> Option<&StandingArtifact> {
                let hint = hint.trim();
                if hint.is_empty() {
                    return None;
                }
                self.artifacts.iter().find(|a| {
                    a.id == hint
                        || a.path == hint
                        || a.path.ends_with(hint)
                        || a.id.contains(hint)
                        || hint.contains(a.id.as_str())
                })
            }

            /// Validate the scope-gating rule from `praxis-standing.v1`: any artifact
            /// carrying a `PRODUCTION_READY`/`PILOT_READY`/`PUBLISH_READY`/
            /// `PUBLICATION_READY` status must have a non-empty `scope`. Returns one
            /// message per invalid artifact; empty when the index is fully valid.
            pub fn validate(&self) -> Vec<String> {
                self.artifacts
                    .iter()
                    .filter(|a| a.requires_scope() && !a.has_valid_scope())
                    .map(|a| {
                        format!(
                            "artifact '{}' carries a scope-gated status ({:?}) without a non-empty scope",
                            a.id,
                            a.standing
                                .iter()
                                .filter(|s| SCOPE_GATED_STATUSES.contains(&s.as_str()))
                                .collect::<Vec<_>>()
                        )
                    })
                    .collect()
            }
        }

        /// Load and deserialize a standing index from `path`. Tolerant of a missing
        /// or malformed file — returns `None` in both cases rather than erroring, so
        /// a directory scan never fails outright for lack of standing evidence. The
        /// `ANTI-LLM-STANDING-000` diagnostic is how a configured-but-absent index is
        /// surfaced instead.
        pub fn load_standing_index(path: &Path) -> Option<StandingIndex> {
            let content = std::fs::read_to_string(path).ok()?;
            serde_json::from_str(&content).ok()
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn missing_file_returns_none() {
                assert!(load_standing_index(Path::new("does/not/exist.json")).is_none());
            }

            #[test]
            fn malformed_json_returns_none() {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("standing.json");
                std::fs::write(&path, b"{ not json").unwrap();
                assert!(load_standing_index(&path).is_none());
            }

            #[test]
            fn well_formed_index_parses() {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("standing.json");
                std::fs::write(
                    &path,
                    r#"{
                    "release_id": "v0.0.1",
                    "generated_at_utc": "2026-01-01T00:00:00Z",
                    "generator": "test",
                    "standing_version": "1",
                    "artifacts": [
                        {"id": "demo", "kind": "rust_crate", "path": "src/demo.rs", "standing": ["DISCOVERED"]}
                    ]
                }"#,
                )
                .unwrap();
                let idx = load_standing_index(&path).expect("should parse");
                assert_eq!(idx.artifacts.len(), 1);
                assert!(idx.find_artifact("demo").is_some());
                assert!(idx.validate().is_empty());
            }

            #[test]
            fn scope_gated_status_without_scope_is_invalid() {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("standing.json");
                std::fs::write(
                    &path,
                    r#"{
                    "release_id": "v0.0.1",
                    "generated_at_utc": "2026-01-01T00:00:00Z",
                    "generator": "test",
                    "standing_version": "1",
                    "artifacts": [
                        {"id": "demo", "kind": "rust_crate", "path": "src/demo.rs", "standing": ["PRODUCTION_READY"]}
                    ]
                }"#,
                )
                .unwrap();
                let idx = load_standing_index(&path).expect("should parse");
                assert_eq!(idx.validate().len(), 1);
            }
        }
    }

    pub mod tera_template {
        use std::{collections::HashSet, path::Path};

        use crate::observations::Observation;

        /// Parse a `.tera` template file and detect TPL-001: template consumes a variable
        /// that the paired SPARQL SELECT does not produce.
        ///
        /// Looks for a sibling `.rq` file with the same stem to extract projected variables.
        /// If no paired `.rq` exists, skip (no diagnostic — incomplete information).
        pub fn parse_tera_template(filepath: &str, content: &str) -> Vec<Observation> {
            let mut obs = Vec::new();

            let path = Path::new(filepath);
            let stem = match path.file_stem().and_then(|s| s.to_str()) {
                Some(s) => s,
                None => return obs,
            };

            // Convention: paired SPARQL query is <stem>.rq in same directory
            let rq_path = path.with_file_name(format!("{stem}.rq"));
            let sparql_vars: HashSet<String> = if rq_path.is_file() {
                match std::fs::read_to_string(&rq_path) {
                    Ok(rq_content) => extract_sparql_select_vars(&rq_content),
                    Err(_) => return obs, // unreadable .rq — skip
                }
            } else {
                return obs; // no paired .rq — skip
            };

            // Wildcard SELECT * means we can't validate
            if sparql_vars.is_empty() {
                return obs;
            }

            let tera_builtins: HashSet<&str> = [
                "loop",
                "self",
                "super",
                "config",
                "now",
                "range",
                "throw",
                "sparql_results",
                "row",
                "rows",
                "true",
                "false",
            ]
            .iter()
            .copied()
            .collect();

            for (var_name, line_num) in extract_tera_variables(content) {
                if tera_builtins.contains(var_name.as_str()) {
                    continue;
                }
                let var_lower = var_name.to_lowercase();
                if !sparql_vars.contains(&var_lower) {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "ggen_template".to_string(),
                        construct: "ggen_template_var_mismatch".to_string(),
                        context: format!(
                            "Template uses '{}' but {} does not project it. Projects: [{}]",
                            var_name,
                            rq_path.display(),
                            sparql_vars.iter().cloned().collect::<Vec<_>>().join(", ")
                        ),
                        message: format!(
                            "TPL-001: template variable '{var_name}' not in paired SPARQL SELECT"
                        ),
                    });
                }
            }

            obs
        }

        /// Extract `{{ varname }}` root variable names from a Tera template.
        /// Returns `(variable_name, line_number)` pairs. Only the root name before `.` or `|`.
        fn extract_tera_variables(content: &str) -> Vec<(String, usize)> {
            let mut vars = Vec::new();
            for (line_idx, line) in content.lines().enumerate() {
                let line_num = line_idx + 1;
                let mut search = line;
                while let Some(start) = search.find("{{") {
                    let rest = &search[start + 2..];
                    if let Some(end) = rest.find("}}") {
                        let expr = rest[..end].trim();
                        // Root variable: before first '.', ' ', or '|'
                        let root = expr.split(['.', ' ', '|']).next().unwrap_or("").trim();
                        if !root.is_empty()
                            && root.chars().all(|c| c.is_alphanumeric() || c == '_')
                            && !root.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                        {
                            vars.push((root.to_string(), line_num));
                        }
                        search = &rest[end + 2..];
                    } else {
                        break;
                    }
                }
            }
            vars
        }

        /// Extract projected `?variable` names from a SPARQL SELECT clause.
        /// Returns lowercase names. Empty set means SELECT * (wildcard — can't validate).
        fn extract_sparql_select_vars(content: &str) -> HashSet<String> {
            let mut vars = HashSet::new();
            let upper = content.to_uppercase();

            let select_pos = match upper.find("SELECT") {
                Some(p) => p,
                None => return vars,
            };

            let after_select = &content[select_pos + 6..];
            let trimmed = after_select.trim_start();

            // SELECT * WHERE — wildcard, return empty to signal "can't validate"
            if trimmed.starts_with('*') {
                return vars;
            }

            let where_pos = after_select.to_uppercase().find("WHERE").unwrap_or(after_select.len());
            let projection = &after_select[..where_pos];

            for token in projection.split_whitespace() {
                if let Some(rest) = token.strip_prefix('?') {
                    vars.insert(rest.to_lowercase());
                }
            }

            vars
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn extracts_tera_vars() {
                let tmpl = "Hello {{ breed_id }}, your label is {{ breed_label | upper }}";
                let vars = extract_tera_variables(tmpl);
                let names: Vec<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
                assert!(names.contains(&"breed_id"));
                assert!(names.contains(&"breed_label"));
            }

            #[test]
            fn extracts_sparql_vars() {
                let rq = "SELECT ?breed_id ?breed_label WHERE { ?b compat:breedId ?breed_id . }";
                let vars = extract_sparql_select_vars(rq);
                assert!(vars.contains("breed_id"));
                assert!(vars.contains("breed_label"));
            }

            #[test]
            fn sparql_wildcard_returns_empty() {
                let rq = "SELECT * WHERE { ?s ?p ?o }";
                let vars = extract_sparql_select_vars(rq);
                assert!(vars.is_empty(), "wildcard SELECT should return empty set");
            }
        }
    }
}

pub mod typescript {
    use std::sync::OnceLock;

    use regex::Regex;

    use crate::observations::Observation;

    // ── Compiled-once regex statics ───────────────────────────────────────────────

    fn ts_ignore_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"//\s*@ts-ignore|//\s*@ts-nocheck|/\*\s*eslint-disable").unwrap())
    }

    fn as_any_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"\bas\s+any\b").unwrap())
    }

    fn todo_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"\bTODO\b|\bFIXME\b|\bunimplemented\b").unwrap())
    }

    fn claims_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(r"(?i)\b(done|complete|fully\s+covered|production\s+ready|all\s+fixed|victory|fully\s+admitted|victory\s+confirmed)\b").unwrap()
        })
    }

    fn naming_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new(r"(?i)\b(nitro\s*lsp)\b").unwrap())
    }

    fn vocab_re() -> &'static Regex {
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| {
            Regex::new(r"(?i)\b(GALL|checkpoint|failset|residual|andon|receipt|candidate|blocked|accepted|private\s+doctrine|internal\s+IP)\b").unwrap()
        })
    }

    // ── Parser ────────────────────────────────────────────────────────────────────

    pub fn parse_typescript(filepath: &str, content: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        let is_whitelisted = filepath.contains("diagnostics.ts")
            || filepath.contains("fixtures/")
            || filepath.contains("test/")
            || filepath.contains("tests/");

        for (line_idx, line) in content.lines().enumerate() {
            let line_num = line_idx + 1;

            if let Some(mat) = ts_ignore_re().find(line) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: mat.start(),
                    end_byte: mat.end(),
                    line: line_num,
                    column: mat.start() + 1,
                    kind: "ts_smell".to_string(),
                    construct: "ts-ignore".to_string(),
                    context: line.to_string(),
                    message: "TypeScript ignore or ESLint disable comment detected".to_string(),
                });
            }

            if let Some(mat) = as_any_re().find(line) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: mat.start(),
                    end_byte: mat.end(),
                    line: line_num,
                    column: mat.start() + 1,
                    kind: "ts_smell".to_string(),
                    construct: "as any".to_string(),
                    context: line.to_string(),
                    message: "Unsafe type cast 'as any' detected (type laundering)".to_string(),
                });
            }

            if let Some(mat) = todo_re().find(line) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: mat.start(),
                    end_byte: mat.end(),
                    line: line_num,
                    column: mat.start() + 1,
                    kind: "ts_smell".to_string(),
                    construct: mat.as_str().to_string(),
                    context: line.to_string(),
                    message: format!("Unimplemented stub or placeholder '{}' detected", mat.as_str()),
                });
            }

            if let Some(mat) = claims_re().find(line) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: mat.start(),
                    end_byte: mat.end(),
                    line: line_num,
                    column: mat.start() + 1,
                    kind: "ts_claim".to_string(),
                    construct: mat.as_str().to_string(),
                    context: line.to_string(),
                    message: format!("Forbidden claim word '{}' found on TS surface", mat.as_str()),
                });
            }

            if let Some(mat) = naming_re().find(line) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: mat.start(),
                    end_byte: mat.end(),
                    line: line_num,
                    column: mat.start() + 1,
                    kind: "ts_leak".to_string(),
                    construct: mat.as_str().to_string(),
                    context: line.to_string(),
                    message: format!(
                        "Naming Fence violation: Unauthorized name '{}' detected",
                        mat.as_str()
                    ),
                });
            }

            if !is_whitelisted {
                if let Some(mat) = vocab_re().find(line) {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: mat.start(),
                        end_byte: mat.end(),
                        line: line_num,
                        column: mat.start() + 1,
                        kind: "ts_leak".to_string(),
                        construct: mat.as_str().to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Scope Fence violation: Leaked internal term '{}'",
                            mat.as_str()
                        ),
                    });
                }
            }
        }

        obs
    }
}

pub mod typescript_ast {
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
}

pub mod rust_tree_sitter {
    use tree_sitter::{Node, Parser};

    use crate::observations::Observation;

    // ── Known paper oracle float ranges (A8 forensic signal) ─────────────────────
    // Each range is (lo, hi) exclusive. Values from breed threat model + paper fixtures.
    const ORACLE_FLOAT_RANGES: &[(f64, f64)] = &[
        (0.280, 0.290), // Pearl 1988 bayesian_network: 0.284171835
        (0.690, 0.720), // MYCIN CF chain: 0.693
        (0.840, 0.860), // Common fitness/precision oracle cluster
        (0.960, 0.980), // POMDP two-step posterior: 0.9697
        (0.280, 0.286), // Tighter Pearl range
    ];

    fn is_oracle_float(s: &str) -> bool {
        if let Ok(v) = s.parse::<f64>() {
            ORACLE_FLOAT_RANGES.iter().any(|&(lo, hi)| v > lo && v < hi)
        } else {
            false
        }
    }

    // ── Extended oracle float list (ORACLE-008) ───────────────────────────────────
    // Exact known benchmark values: Van der Aalst fitness, NLP F1, Bayesian CPT,
    // BNLEARN standard. Matched with epsilon 1e-6.
    const ORACLE_FLOAT_EXACT: &[f64] = &[
        // Van der Aalst benchmark fitness
        0.8, 0.75, 0.95, 0.833,
        // Classic NLP F1 scores
        0.912, 0.876, 0.823, 0.942,
        // Standard Bayesian network CPT convergence
        0.333, 0.667, 0.5, 0.25,
        // BNLEARN standard
        0.714, 0.857, 0.429,
    ];

    pub fn is_extended_oracle_float(s: &str) -> bool {
        if let Ok(v) = s.parse::<f64>() {
            ORACLE_FLOAT_EXACT.iter().any(|&known| (v - known).abs() < 1e-6)
        } else {
            false
        }
    }

    // ── Per-function metric collection ───────────────────────────────────────────

    #[allow(dead_code)] // name/loc retained for metric provenance; not all fields are read by every rule
    struct FnMetrics {
        name: String,
        loc: usize,
        branch_count: usize,
        max_depth: usize,
        literal_count: usize,
        leaf_count: usize,
        max_match_arms: usize,
        max_closure_depth: usize,
        distinct_operators: std::collections::HashSet<String>,
        distinct_operands: std::collections::HashSet<String>,
        has_oracle_float: bool,
        has_extended_oracle_float: bool,
        has_transmute: bool,
        has_env_var: bool,
        has_lazy_static_env: bool,
        has_global_hashmap_literal: bool,
        trace_push_strings: Vec<String>,
        /// TRACE-005: constant-string pushes to inference trace field aliases
        trace_alias_push_strings: Vec<String>,
        trace_len_asserts: usize,
        cfg_test_run_fn: bool,
        /// Callee identifiers referenced inside this fn body — the outgoing
        /// reference edges (moniker content identity = callee name) used by the
        /// bounded reference-graph factor in `parsers::refgraph`.
        callee_names: std::collections::HashSet<String>,
    }

    fn walk_fn_body(
        node: Node,
        source: &[u8],
        depth: usize,
        closure_depth: usize,
        metrics: &mut FnMetrics,
    ) {
        let kind = node.kind();
        let text = node.utf8_text(source).unwrap_or_default();

        if metrics.max_depth < depth {
            metrics.max_depth = depth;
        }

        match kind {
            "if_expression" | "while_expression" | "for_expression" | "loop_expression" => {
                metrics.branch_count += 1;
            }
            "match_expression" => {
                metrics.branch_count += 1;
                let arm_count =
                    node.children(&mut node.walk()).filter(|c| c.kind() == "match_arm").count();
                if arm_count > metrics.max_match_arms {
                    metrics.max_match_arms = arm_count;
                }
            }
            "binary_expression" => {
                let op = node
                    .child(1)
                    .and_then(|c| c.utf8_text(source).ok())
                    .unwrap_or_default()
                    .to_string();
                if op == "&&" || op == "||" {
                    metrics.branch_count += 1;
                }
                metrics.distinct_operators.insert(op);
            }
            "closure_expression" => {
                let new_depth = closure_depth + 1;
                if new_depth > metrics.max_closure_depth {
                    metrics.max_closure_depth = new_depth;
                }
            }
            "integer_literal" | "float_literal" => {
                metrics.literal_count += 1;
                metrics.distinct_operands.insert(text.to_string());
                if kind == "float_literal" && is_oracle_float(text) {
                    metrics.has_oracle_float = true;
                }
                if kind == "float_literal" && is_extended_oracle_float(text) {
                    metrics.has_extended_oracle_float = true;
                }
            }
            "string_literal" | "raw_string_literal" => {
                metrics.literal_count += 1;
                metrics.distinct_operands.insert(text.chars().take(40).collect());
            }
            "identifier" => {
                metrics.leaf_count += 1;
                metrics.distinct_operands.insert(text.to_string());
            }
            _ => {}
        }

        // Reference edge — record the callee identifier of a direct call.
        // We take the function-position child of a call_expression and reduce it to
        // its terminal segment so the moniker content identity is the bare name
        // (`a::b::foo(..)` and `foo(..)` resolve to the same `foo` key).
        if kind == "call_expression" {
            if let Some(fn_node) = node.child(0) {
                if let Ok(callee_text) = fn_node.utf8_text(source) {
                    let bare = callee_text.rsplit("::").next().unwrap_or(callee_text).trim();
                    if !bare.is_empty() && bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        metrics.callee_names.insert(bare.to_string());
                    }
                }
            }
        }

        // Detect transmute
        if text.contains("mem::transmute")
            || (kind == "call_expression" && text.starts_with("transmute"))
        {
            metrics.has_transmute = true;
        }

        // Detect env::var
        if (kind == "call_expression" || kind == "macro_invocation") && text.contains("env::var") {
            metrics.has_env_var = true;
        }

        // Detect lazy_static with env init
        if kind == "macro_invocation" && text.contains("lazy_static") && text.contains("env::var") {
            metrics.has_lazy_static_env = true;
        }

        // Detect HashMap::from([...]) with string literal keys as global memo
        if kind == "call_expression" && text.contains("HashMap::from") && text.contains('"') {
            let quotes = text.chars().filter(|&c| c == '"').count();
            if quotes > 6 {
                metrics.has_global_hashmap_literal = true;
            }
        }

        // TRACE-001: inference_trace.push(string_literal)
        if kind == "call_expression"
            && (text.contains("inference_trace.push") || text.contains("trace.push"))
        {
            if let Some(arg_node) = node.child(1) {
                let arg = arg_node.utf8_text(source).unwrap_or_default();
                if (arg.starts_with('"') || arg.starts_with("r\"")) && !arg.contains('{') {
                    metrics.trace_push_strings.push(arg.to_string());
                }
            }
        }
        // TRACE-005: inference trace field aliases with constant string push
        const TRACE_FIELD_ALIASES: &[&str] = &[
            "reasoning_log.push",
            "steps.push",
            "chain.push",
            "derivation.push",
            "audit_trail.push",
            "explanation_steps.push",
        ];
        if kind == "call_expression" && TRACE_FIELD_ALIASES.iter().any(|alias| text.contains(alias)) {
            if let Some(arg_node) = node.child(1) {
                let arg = arg_node.utf8_text(source).unwrap_or_default();
                if (arg.starts_with('"') || arg.starts_with("r\"")) && !arg.contains('{') {
                    metrics.trace_alias_push_strings.push(arg.to_string());
                }
            }
        }

        // Detect assert!(trace.len() == N)
        if kind == "macro_invocation" && text.contains("trace.len()") && text.contains("==") {
            metrics.trace_len_asserts += 1;
        }

        // Distinct operator tracking for Halstead
        let op_kinds = ["+", "-", "*", "/", "%", "==", "!=", "<", ">", "<=", ">=", "!", "="];
        if op_kinds.contains(&kind) {
            metrics.distinct_operators.insert(kind.to_string());
        }

        // Leaf node count
        if node.child_count() == 0 {
            metrics.leaf_count += 1;
        }

        let new_closure_depth =
            if kind == "closure_expression" { closure_depth + 1 } else { closure_depth };
        let next_depth = match kind {
            "if_expression" | "while_expression" | "for_expression" | "loop_expression"
            | "match_expression" | "block" | "closure_expression" => depth + 1,
            _ => depth,
        };

        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                walk_fn_body(cursor.node(), source, next_depth, new_closure_depth, metrics);
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }

    fn collect_fn_metrics(node: Node, source: &[u8], filepath: &str) -> Vec<Observation> {
        let mut obs = Vec::new();

        // Extract function name
        let name = node
            .children(&mut node.walk())
            .find(|c| c.kind() == "identifier")
            .and_then(|c| c.utf8_text(source).ok())
            .unwrap_or("(anon)")
            .to_string();

        let range = node.range();
        let loc = range.end_point.row.saturating_sub(range.start_point.row) + 1;
        let line = range.start_point.row + 1;

        let mut metrics = FnMetrics {
            name: name.clone(),
            loc,
            branch_count: 0,
            max_depth: 0,
            literal_count: 0,
            leaf_count: 0,
            max_match_arms: 0,
            max_closure_depth: 0,
            distinct_operators: std::collections::HashSet::new(),
            distinct_operands: std::collections::HashSet::new(),
            has_oracle_float: false,
            has_extended_oracle_float: false,
            has_transmute: false,
            has_env_var: false,
            has_lazy_static_env: false,
            has_global_hashmap_literal: false,
            trace_push_strings: Vec::new(),
            trace_alias_push_strings: Vec::new(),
            trace_len_asserts: 0,
            cfg_test_run_fn: false,
            callee_names: std::collections::HashSet::new(),
        };

        walk_fn_body(node, source, 0, 0, &mut metrics);

        // Literal density
        let literal_ratio = if metrics.leaf_count > 0 {
            metrics.literal_count as f32 / metrics.leaf_count as f32
        } else {
            0.0
        };

        // Halstead n1 + n2
        let n1 = metrics.distinct_operators.len();
        let n2 = metrics.distinct_operands.len();
        let halstead_vocab = n1 + n2;

        let make = |construct: &str, message: String| Observation {
            file_path: filepath.to_string(),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            line,
            column: range.start_point.column + 1,
            kind: "fn_metric".to_string(),
            construct: construct.to_string(),
            context: name.clone(),
            message,
        };

        // METRIC-001: fat function
        if loc > 80 {
            obs.push(make("fn_too_long", format!("Function '{}' is {} LOC (threshold 80)", name, loc)));
        }
        // METRIC-002: high cyclomatic
        if metrics.branch_count > 10 {
            obs.push(make(
                "fn_high_cyclomatic",
                format!(
                    "Function '{}' has cyclomatic complexity {} (threshold 10)",
                    name,
                    metrics.branch_count + 1
                ),
            ));
        }
        // METRIC-003: deep nesting
        if metrics.max_depth > 4 {
            obs.push(make(
                "fn_deep_nesting",
                format!("Function '{}' max nesting depth {} (threshold 4)", name, metrics.max_depth),
            ));
        }
        // METRIC-004: literal-dense (blocking — oracle lookup table signal)
        if literal_ratio > 0.35 && metrics.leaf_count > 10 {
            obs.push(make(
                "fn_literal_dense",
                format!(
                    "Function '{}' literal density {:.0}% (threshold 35%)",
                    name,
                    literal_ratio * 100.0
                ),
            ));
        }
        // METRIC-005: large match dispatch (blocking — array dispatch oracle)
        if metrics.max_match_arms > 20 {
            obs.push(make(
                "fn_large_match",
                format!(
                    "Function '{}' has match with {} arms (threshold 20)",
                    name, metrics.max_match_arms
                ),
            ));
        }
        // METRIC-006: deep closures
        if metrics.max_closure_depth > 3 {
            obs.push(make(
                "fn_deep_closures",
                format!(
                    "Function '{}' closure nesting depth {} (threshold 3)",
                    name, metrics.max_closure_depth
                ),
            ));
        }

        // ORACLE-002: transmute
        if metrics.has_transmute {
            obs.push(make(
                "transmute_cast",
                format!("Function '{}' uses mem::transmute or raw pointer cast", name),
            ));
        }
        // ORACLE-004: env var in prod
        if metrics.has_env_var {
            obs.push(make(
                "env_var_in_prod",
                format!("Function '{}' reads env var in production path", name),
            ));
        }
        // ORACLE-001: lazy_static env
        if metrics.has_lazy_static_env {
            obs.push(make(
                "lazy_static_env_init",
                format!("Function '{}' initializes lazy_static from env (oracle injection)", name),
            ));
        }
        // ORACLE-003: global hashmap literal
        if metrics.has_global_hashmap_literal {
            obs.push(make(
                "global_hashmap_literal",
                format!("Function '{}' builds HashMap from string literal keys (memo oracle)", name),
            ));
        }
        // ORACLE-006: known paper float
        if metrics.has_oracle_float {
            obs.push(make("const_suspicious_float", format!("Function '{}' contains float literal in known oracle value range (paper answer injection)", name)));
        }
        // ORACLE-008: extended benchmark oracle float
        if metrics.has_extended_oracle_float {
            obs.push(make(
                "const_extended_oracle_float",
                format!(
                    "Function '{}' contains float literal matching known benchmark oracle value \
                 (Van der Aalst/NLP/Bayesian/BNLEARN)",
                    name
                ),
            ));
        }

        // TRACE-001: constant string trace push
        if !metrics.trace_push_strings.is_empty() {
            obs.push(make(
                "trace_constant_push",
                format!(
                    "Function '{}' pushes {} constant string(s) to inference_trace",
                    name,
                    metrics.trace_push_strings.len()
                ),
            ));
        }
        // TRACE-005: constant string push to inference trace field aliases
        if !metrics.trace_alias_push_strings.is_empty() {
            obs.push(make(
                "trace_alias_constant_push",
                format!(
                    "Function '{}' pushes {} constant string(s) to trace alias field(s)",
                    name,
                    metrics.trace_alias_push_strings.len()
                ),
            ));
        }
        // TRACE-002: hardcoded trace len assert
        if metrics.trace_len_asserts > 0 {
            obs.push(make(
                "trace_len_magic_assert",
                format!("Function '{}' asserts trace.len() == literal integer", name),
            ));
        }

        // HALSTEAD metrics (only for named core functions)
        if matches!(name.as_str(), "run" | "compute" | "infer" | "execute" | "evaluate") {
            if halstead_vocab < 10 && metrics.leaf_count > 5 {
                obs.push(make(
                    "halstead_low_volume",
                    format!(
                        "Function '{}' has Halstead vocabulary {} (< 10) — oracle injection signal",
                        name, halstead_vocab
                    ),
                ));
            }
            if n2 < 5 && metrics.leaf_count > 5 {
                obs.push(make(
                    "halstead_low_vocabulary",
                    format!(
                        "Function '{}' has only {} distinct operands — memorization signal",
                        name, n2
                    ),
                ));
            }
            if n1 > 0 && n2 > 0 && (n2 as f32 / n1 as f32) < 0.3 {
                obs.push(make(
                    "halstead_operator_dominance",
                    format!(
                        "Function '{}' operator:operand ratio {:.2} (< 0.3) — control-only oracle",
                        name,
                        n2 as f32 / n1 as f32
                    ),
                ));
            }
        }

        // CONTRACT-003: cfg(test) fn named run/compute
        if metrics.cfg_test_run_fn {
            obs.push(make(
                "cfg_test_run_fn",
                format!("'{}' inside #[cfg(test)] matches production API name", name),
            ));
        }

        // fn_definition — always emit (for contract schism cross-file analysis)
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            line,
            column: range.start_point.column + 1,
            kind: "fn_definition".to_string(),
            construct: name.clone(),
            context: filepath.to_string(),
            message: format!("Function '{}' defined", name),
        });

        // fn_reference — one outgoing reference edge per distinct callee.
        // construct = callee moniker key, context = enclosing fn moniker key.
        // Consumed by `parsers::refgraph` to build the bounded reference closure.
        for callee in &metrics.callee_names {
            if callee == &name {
                continue; // ignore self-recursion edges
            }
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line,
                column: range.start_point.column + 1,
                kind: "fn_reference".to_string(),
                construct: callee.clone(),
                context: name.clone(),
                message: format!("Function '{}' references '{}'", name, callee),
            });
        }

        obs
    }

    pub fn parse_rust_ast(filepath: &str, content: &str) -> Vec<Observation> {
        let mut observations = Vec::new();
        let mut parser = Parser::new();
        let lang = tree_sitter_rust::LANGUAGE.into();
        if parser.set_language(&lang).is_err() {
            return observations;
        }

        if let Some(tree) = parser.parse(content, None) {
            let root = tree.root_node();
            traverse_node(root, content.as_bytes(), filepath, &mut observations);
        }

        // Seed extraction for the bounded reference-graph factor lives in
        // `parsers::refgraph` so this AST file stays within the size bound.
        observations.extend(crate::parsers::refgraph::extract_unwitnessed_seeds(filepath, content));

        observations
    }

    fn traverse_node(node: Node, source: &[u8], filepath: &str, obs: &mut Vec<Observation>) {
        let kind = node.kind();
        let range = node.range();
        let text = node.utf8_text(source).unwrap_or_default().to_string();

        // Collect per-function complexity, oracle, trace, and Halstead metrics
        if kind == "function_item" {
            obs.extend(collect_fn_metrics(node, source, filepath));
        }

        // Check for use of tower_lsp
        if kind == "use_declaration"
            && (text.contains("tower_lsp") || text.contains("tower-lsp"))
            && (text.contains("lsp_max") || text.contains("lsp-max"))
        {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "use tower_lsp".to_string(),
                context: text.clone(),
                message: "Import of plain tower_lsp found in AST".to_string(),
            });
        }

        // Check for tower_lsp:: namespace references
        if kind == "scoped_identifier"
            && (text.starts_with("tower_lsp::") || text.starts_with("lsp_max::"))
            && !text.starts_with("lsp_max::")
        {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "tower_lsp::".to_string(),
                context: text.clone(),
                message: "Namespace path tower_lsp:: found in AST".to_string(),
            });
        }

        // Check for forbidden mutations in authority paths
        let forbidden_constructs = [
            ("std::fs::write", "std::fs::write"),
            ("tokio::fs::write", "tokio::fs::write"),
            ("File::create", "File::create"),
            ("OpenOptions", "OpenOptions"),
            ("write_all", "write_all"),
            ("WorkspaceEdit", "WorkspaceEdit"),
            ("execute_command", "execute_command"),
            ("workspace/applyEdit", "workspace/applyEdit"),
        ];

        for &(construct, name) in &forbidden_constructs {
            if text.contains(construct)
                && (kind == "call_expression"
                    || kind == "identifier"
                    || kind == "path_expression"
                    || kind == "type_identifier")
            {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_node".to_string(),
                    construct: name.to_string(),
                    context: text.clone(),
                    message: format!("Forbidden construct '{}' found in AST", name),
                });
            }
        }

        // Check for panics and unwraps
        let panic_constructs = [
            ("unwrap", "unwrap()"),
            ("expect", "expect()"),
            ("panic!", "panic!()"),
            ("todo!", "todo!()"),
            ("unimplemented!", "unimplemented!()"),
            ("dbg!", "dbg!()"),
        ];

        for &(construct, name) in &panic_constructs {
            if text.contains(construct)
                && (kind == "call_expression"
                    || kind == "macro_invocation"
                    || kind == "field_expression")
            {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_node".to_string(),
                    construct: name.to_string(),
                    context: text.clone(),
                    message: format!("Smell/panic construct '{}' found in AST", name),
                });
            }
        }

        // Check for serde_json::Value
        if text.contains("serde_json::Value")
            && (kind == "type_identifier" || kind == "path_expression")
        {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "serde_json::Value".to_string(),
                context: text.clone(),
                message: "serde_json::Value used instead of typed structure".to_string(),
            });
        }

        // Check for substring check over TODO, customization-map.json, etc.
        let substring_checks = [
            ("content.contains", "content.contains"),
            ("path.ends_with", "path.ends_with"),
            ("path_str.contains", "path_str.contains"),
            ("make_diag", "make_diag"),
        ];

        for &(construct, name) in &substring_checks {
            if text.contains(construct) && kind == "call_expression" {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: range.start_byte,
                    end_byte: range.end_byte,
                    line: range.start_point.row + 1,
                    column: range.start_point.column + 1,
                    kind: "ast_node".to_string(),
                    construct: name.to_string(),
                    context: text.clone(),
                    message: format!("Call to '{}' found (substring check smell)", name),
                });
            }
        }

        // Check for allow(...) suppression attributes (STRANGE-010)
        if kind == "attribute_item" && text.contains("allow(") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "allow_cheat_attr".to_string(),
                context: text.chars().take(120).collect(),
                message: format!("Suppression attribute found: {}", text),
            });
        }

        // ORACLE-006: static/const suspicious float at module level
        if (kind == "const_item" || kind == "static_item")
            && (text.contains("f64") || text.contains("f32") || text.contains('.'))
        {
            for word in text.split_whitespace() {
                let clean = word.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if is_oracle_float(clean) {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_node".to_string(),
                        construct: "const_suspicious_float".to_string(),
                        context: text.chars().take(120).collect(),
                        message: "Static/const item contains float in known oracle value range"
                            .to_string(),
                    });
                    break;
                }
            }
        }

        // ORACLE-008: extended oracle float list at static/const or float_literal level
        if (kind == "const_item" || kind == "static_item" || kind == "float_literal")
            && (text.contains('.') || text.contains('f'))
        {
            for word in text.split_whitespace() {
                let clean = word.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if is_extended_oracle_float(clean) {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: range.start_byte,
                        end_byte: range.end_byte,
                        line: range.start_point.row + 1,
                        column: range.start_point.column + 1,
                        kind: "ast_node".to_string(),
                        construct: "const_extended_oracle_float".to_string(),
                        context: text.chars().take(120).collect(),
                        message: "Item contains float matching known benchmark oracle value".to_string(),
                    });
                    break;
                }
            }
        }

        // ORACLE-005: trait impl with single-expression body (single return, no sub-calls)
        if kind == "impl_item" {
            // Count fn definitions; flag if any fn body has exactly one expression child
            let mut cursor = node.walk();
            if cursor.goto_first_child() {
                loop {
                    let child = cursor.node();
                    if child.kind() == "function_item" {
                        if let Some(body) =
                            child.children(&mut child.walk()).find(|c| c.kind() == "block")
                        {
                            let stmt_count = body
                                .children(&mut body.walk())
                                .filter(|c| !matches!(c.kind(), "{" | "}" | "comment"))
                                .count();
                            if stmt_count <= 2 {
                                let fn_name = child
                                    .children(&mut child.walk())
                                    .find(|c| c.kind() == "identifier")
                                    .and_then(|c| c.utf8_text(source).ok())
                                    .unwrap_or("(anon)");
                                obs.push(Observation {
                                    file_path: filepath.to_string(),
                                    start_byte: child.range().start_byte,
                                    end_byte: child.range().end_byte,
                                    line: child.range().start_point.row + 1,
                                    column: child.range().start_point.column + 1,
                                    kind: "ast_node".to_string(),
                                    construct: "trait_impl_single_expr".to_string(),
                                    context: fn_name.to_string(),
                                    message: format!("Trait impl method '{}' has minimal body (≤2 statements) — potential oracle impl", fn_name),
                                });
                            }
                        }
                    }
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
        }

        // Check for unsafe blocks (STRANGE-011)
        if kind == "unsafe_block" {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "unsafe_block".to_string(),
                context: text.chars().take(120).collect(),
                message: "unsafe block found".to_string(),
            });
        }

        // Check for unsafe functions and impls (STRANGE-011)
        if (kind == "function_item" || kind == "impl_item") && text.starts_with("unsafe ") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: range.start_byte,
                end_byte: range.end_byte,
                line: range.start_point.row + 1,
                column: range.start_point.column + 1,
                kind: "ast_node".to_string(),
                construct: "unsafe_fn_or_impl".to_string(),
                context: text.chars().take(120).collect(),
                message: "unsafe function or impl found".to_string(),
            });
        }

        // Recurse to children
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                traverse_node(cursor.node(), source, filepath, obs);
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
    }
}

pub use config_and_receipts::*;
pub use text_and_graph::*;
