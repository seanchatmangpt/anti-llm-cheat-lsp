//! Merged markdown claims, reference graph, standing index, and Tera template parsers.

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
