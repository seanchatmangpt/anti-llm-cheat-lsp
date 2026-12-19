pub mod views {
    //! Consolidated virtual document generators.
    //!
    //! Absorbs the 11 former sibling modules under `src/virtual_docs/` into a
    //! single file while preserving every `crate::virtual_docs::<name>::*` path
    //! via `pub use views::*;` in `mod.rs`.

    pub mod checkpoint_status {
        pub fn generate_checkpoint_markdown() -> String {
            let mut out = String::new();
            out.push_str("# Checkpoint Verification Status\n\n");
            out.push_str("Status of Ostar Ontology Checkpoints (UNVERIFIED — no live verification data is bound to this virtual document):\n\n");
            out.push_str("| Checkpoint | Status | Validator | Verification Method |\n");
            out.push_str("| --- | --- | --- | --- |\n");
            out.push_str("| CP-001 (Boundary) | **UNKNOWN** | tree-sitter-rust | Traversal for mutation calls in read-only paths. |\n");
            out.push_str(
                "| CP-002 (Authority) | **UNKNOWN** | clap-noun-verb | Verify command routes. |\n",
            );
            out.push_str("| CP-003 (Receipt) | **UNKNOWN** | receipt_validator | Verify BLAKE3 JSON receipt existence and digest match. |\n");
            out.push_str("| CP-004 (Route) | **UNKNOWN** | route_evidence_checker | Match CodeAction -> MutationGate paths. |\n");
            out.push_str(
                "| CP-005 (SemVer Check) | **UNKNOWN** | cargo_toml_parser | Ensure CalVer usage. |\n",
            );
            out.push_str("| LSP318_COMBINATORIAL_MAXIMALISM | **UNKNOWN** | spec_extractor_tool | Verify full LSP 3.18 combinatorial coverage. |\n");
            out
        }
    }

    pub mod failset {
        use crate::diagnostics::AntiLlmDiagnostic;

        pub fn generate_failset_markdown(diags: &[AntiLlmDiagnostic]) -> String {
            let mut out = String::new();
            out.push_str("# Active Admissibility Failset\n\n");
            if diags.is_empty() {
                out.push_str(
                    "Status: **REPORTED_CLEAN_WITH_RAW_SCAN**\n\nNo blocking failset items detected.\n",
                );
            } else {
                out.push_str("Status: **FAILSET_NONEMPTY**\n\n");
                out.push_str(
                    "| Code | Category | Path | Line | Message | Forbidden Implication | Blocking |\n",
                );
                out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
                for d in diags {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} | {} | {} | {} |\n",
                        d.code,
                        d.category,
                        d.file_path,
                        d.line,
                        d.message,
                        d.forbidden_implication,
                        d.blocking
                    ));
                }
            }
            out
        }
    }

    pub mod forbidden_implications {
        pub fn generate_implications_markdown() -> String {
            let mut out = String::new();
            out.push_str("# Forbidden Implications Reference\n\n");
            out.push_str("Each diagnostic category enforces the prevention of specific invalid logical leaps typical of LLM-generated solutions:\n\n");

            let implications = [
                ("ANTI-LLM-SURFACE-001", "Pass(plain LSP) ⇒ Pass(LSP 3.18)", "Assuming basic compatibility proves LSP 3.18 capability conformance."),
                ("ANTI-LLM-SURFACE-003", "Pack observes surface ⇒ runtime uses surface", "Assuming static scanning proves runtime capability utilization."),
                ("ANTI-LLM-SURFACE-005", "Basic LSP transcript ⇒ LSP 3.18", "LSP 3.18 features require explicit capabilities negotiated in initialize."),
                ("ANTI-LLM-AUTH-002", "Elegant abstraction ⇒ existing authority", "Inventing elegant abstractions (e.g. fake CLAP) instead of referencing concrete clap-noun-verb code."),
                ("ANTI-LLM-AUTH-004", "StringShape(command) ⇒ command admission", "Treating a raw command string match as a validated authority command admission."),
                ("ANTI-LLM-RECEIPT-001", "TestStdout ⇒ Receipt", "Treating plain test output as a signed process receipt."),
                ("ANTI-LLM-RECEIPT-002", "LogMessage ⇒ Receipt", "Using plain logger trace messages as mutation receipts."),
                ("ANTI-LLM-RECEIPT-003", "Claimed proof ⇒ receipt exists", "Claiming code/ontological safety without producing a physical receipt file."),
                ("ANTI-LLM-ROUTE-001", "Log(RouteIntent) ⇒ RouteExecution", "Treating a print statement logging a route as route execution evidence."),
                ("ANTI-LLM-ROUTE-008", "¬KnownBadPath ⇒ AllMutation lawfully routed", "Substituting static file filters for actual dynamic route gates."),
                ("ANTI-LLM-MUT-001", "LSP observation ⇒ mutation authority", "Allowing LSP servers to directly write files instead of returning template intents."),
                ("ANTI-LLM-MUT-002", "WorkspaceEdit ⇒ admitted receipt mutation", "Directly binding WorkspaceEdit edits to final cryptographic receipts."),
                ("ANTI-LLM-TEST-001", "String assertion ⇒ authority proof", "Testing string outputs instead of actual state boundaries."),
                ("ANTI-LLM-TEST-003", "Positive case passes ⇒ law holds", "Claiming safety without verifying negative controls."),
                ("ANTI-LLM-STRANGE-001", "Debug scaffold ⇒ law diagnostic", "Deploying debug diagnostics into production environments."),
                ("ANTI-LLM-STRANGE-002", "Raw content dump ⇒ useful diagnostic", "Dumping complete file content inside warning diagnostics."),
                ("ANTI-LLM-STRANGE-003", "Raw path dump ⇒ law diagnostic", "Dumping absolute file paths in diagnostics, exposing environment detail."),
                ("ANTI-LLM-STRANGE-007", "SubstringMatch ⇒ Authority", "Using substring checks as the ultimate standard of validation."),
                ("ANTI-LLM-VERSION-001", "Template default ⇒ release law", "Deploying with standard v1.0.0 placeholder versions."),
                ("ANTI-LLM-CLAIM-004", "StatusWord(ADMITTED) ⇒ admitted", "Claiming 'fully admitted' or victory when active failsets remain open."),
                ("ANTI-LLM-LSP318-COMB-001", "ChangelogCoverage(15 rows) \u{21d2} SpecCoverage(LSP 3.18)", "Treating 15-row changelog matrix as full LSP 3.18 combinatorial coverage."),
            ];

            out.push_str("| Diagnostic Code | Forbidden Implication | Description |\n");
            out.push_str("| --- | --- | --- |\n");
            for &(code, imp, desc) in &implications {
                out.push_str(&format!("| {} | `{}` | {} |\n", code, imp, desc));
            }

            out
        }
    }

    pub mod ggen_render {
        //! Cross-product #3: the `ggen://` virtual-document scheme.
        //!
        //! Serves, on demand via `workspace/textDocumentContent`, a ggen-rendered
        //! artifact for an ontology URI that is NEVER written to disk. The served
        //! virtual document carries two load-bearing facts:
        //!
        //!   (a) its MONIKER identity using the Phase-A convention — the same
        //!       `scheme:identifier` content address an on-disk equivalent of the
        //!       same symbol would carry (see [`moniker_object_id`]); and
        //!   (b) a RECEIPT whose digest is computed over the actual rendered bytes.
        //!
        //! Live invocation of the real `ggen` binary at runtime is OUT OF SCOPE here:
        //! the rendering below is a deterministic representative artifact produced from
        //! an in-repo embedded ontology + template. The bounded status for live-ggen
        //! invocation is therefore `OPEN` (see [`LIVE_GGEN_STATUS`]). The receipt is
        //! NOT faked — its digest is taken over the bytes this module actually emits.

        /// Virtual-document scheme handled by this surface.
        pub const SCHEME: &str = "ggen";

        /// Bounded status of LIVE `ggen` binary invocation at runtime. This module
        /// renders a deterministic representative artifact from an embedded ontology;
        /// it does not shell out to a real `ggen`. Hence `OPEN`, never `ADMITTED`.
        pub const LIVE_GGEN_STATUS: &str = "OPEN";

        /// Embedded in-repo ontology (representative). Content-addressed; never read
        /// from disk so the virtual document has no on-disk dependency.
        pub const EMBEDDED_ONTOLOGY: &str = "\
@prefix ex: <https://example.org/onto#> .
ex:Widget a ex:Class ; ex:label \"Widget\" .
ex:Gadget a ex:Class ; ex:label \"Gadget\" .
";

        /// Embedded representative template. A real ggen run would consume the paired
        /// SPARQL projection; here we emit a deterministic projection of the ontology.
        pub const EMBEDDED_TEMPLATE: &str = "// rendered-from: {ontology_uri}\n{rows}\n";

        /// Phase-A content address for an ontology URI.
        ///
        /// This is the SAME formula an on-disk equivalent of the same symbol would
        /// use: the identity is a content address derived from the NORMALIZED ontology
        /// URI, never from any numeric vertex id, file path, or buffer location. A
        /// virtual document and an on-disk document describing the same ontology URI
        /// therefore reduce to one identity. The witness test pins exactly this.
        pub fn moniker_object_id(ontology_uri: &str) -> String {
            let normalized = normalize_uri(ontology_uri);
            let digest = blake3::hash(normalized.as_bytes()).to_hex();
            // Phase-A convention: `scheme:identifier` content address.
            format!("{SCHEME}:{digest}")
        }

        /// Normalize an ontology URI so that the content address is stable across
        /// trivial representational differences (trailing slash, surrounding space).
        /// Path-independent: a `file://` on-disk URI and a `ggen://` virtual URI for
        /// the SAME ontology symbol normalize to the same identifier.
        fn normalize_uri(uri: &str) -> String {
            let trimmed = uri.trim();
            let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
            // Strip the transport scheme so on-disk vs virtual transports collapse to
            // one symbol identity; the ontology authority+path is the symbol.
            let symbol = trimmed.split_once("://").map(|(_scheme, rest)| rest).unwrap_or(trimmed);
            symbol.to_string()
        }

        /// A rendered virtual document: the served text plus its moniker and receipt.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderedVirtualDoc {
            /// Phase-A moniker content address (`ggen:<digest>`).
            pub moniker: String,
            /// The rendered artifact bytes, as served to the client. Never on disk.
            pub text: String,
            /// Receipt over the rendered bytes (digest algorithm, digest, status).
            pub receipt: Receipt,
        }

        /// Receipt for a rendered virtual document. The digest is computed over the
        /// actual served bytes; `live_ggen` records that runtime ggen invocation is
        /// `OPEN`, so no live-rendering claim is made.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct Receipt {
            pub moniker: String,
            pub digest_algorithm: String,
            pub digest: String,
            pub boundary: String,
            pub live_ggen: String,
            pub status: String,
        }

        /// Render the deterministic representative artifact for an ontology URI.
        ///
        /// The same `ontology_uri` always yields the same moniker, text, and digest.
        pub fn render(ontology_uri: &str) -> RenderedVirtualDoc {
            let moniker = moniker_object_id(ontology_uri);
            let rows = project_ontology(EMBEDDED_ONTOLOGY);
            let text = EMBEDDED_TEMPLATE.replace("{ontology_uri}", ontology_uri).replace("{rows}", &rows);

            let digest = blake3::hash(text.as_bytes()).to_hex().to_string();
            let receipt = Receipt {
                moniker: moniker.clone(),
                digest_algorithm: "blake3".to_string(),
                digest,
                boundary: "virtual-document/ggen".to_string(),
                live_ggen: LIVE_GGEN_STATUS.to_string(),
                // Artifact bytes admitted with receipt; live-ggen path remains OPEN.
                status: "CANDIDATE".to_string(),
            };

            RenderedVirtualDoc { moniker, text, receipt }
        }

        /// Deterministic projection of the embedded ontology into template rows.
        /// Sorted so the rendered bytes (and thus the receipt digest) are stable.
        fn project_ontology(ontology: &str) -> String {
            let mut classes: Vec<&str> = ontology
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    line.strip_prefix("ex:")
                        .and_then(|rest| rest.split_whitespace().next())
                        .filter(|_| line.contains("a ex:Class"))
                })
                .collect();
            classes.sort_unstable();
            classes.dedup();
            classes.into_iter().map(|c| format!("class ex:{c}")).collect::<Vec<_>>().join("\n")
        }

        /// Render the virtual document as the markdown surface served over LSP. Carries
        /// the moniker identity and the receipt inline so the client sees both facts.
        pub fn generate_ggen_markdown(ontology_uri: &str) -> String {
            let doc = render(ontology_uri);
            let r = &doc.receipt;
            let mut out = String::new();
            out.push_str("# ggen:// Virtual Document\n\n");
            out.push_str(&format!("Ontology URI: `{ontology_uri}`\n\n"));
            out.push_str(&format!("Moniker (Phase-A): `{}`\n\n", doc.moniker));
            out.push_str("## Receipt\n\n");
            out.push_str("| Field | Value |\n| --- | --- |\n");
            out.push_str(&format!("| moniker | `{}` |\n", r.moniker));
            out.push_str(&format!("| digest_algorithm | {} |\n", r.digest_algorithm));
            out.push_str(&format!("| digest | `{}` |\n", r.digest));
            out.push_str(&format!("| boundary | {} |\n", r.boundary));
            out.push_str(&format!("| live_ggen | {} |\n", r.live_ggen));
            out.push_str(&format!("| status | {} |\n\n", r.status));
            out.push_str("## Rendered Artifact (never written to disk)\n\n");
            out.push_str("```\n");
            out.push_str(&doc.text);
            out.push_str("```\n");
            out
        }

        #[cfg(test)]
        mod witness {
            use super::*;

            /// WITNESS — moniker PARITY across transports.
            ///
            /// The virtual-doc path and an on-disk equivalent of the SAME ontology
            /// symbol must derive ONE identity. This reduces to the Phase-A
            /// content-address property: identity is a function of the normalized
            /// ontology symbol, NOT of the transport scheme or file path. The test
            /// FAILS if the virtual-doc path derives a different moniker than the
            /// on-disk path for the same symbol.
            #[test]
            fn moniker_parity_virtual_equals_on_disk() {
                // Same ontology symbol, two transports: a virtual `ggen://` URI and an
                // on-disk `file://` URI. Phase-A identity must collapse them.
                let virtual_uri = "ggen://example.org/onto/widgets";
                let on_disk_uri = "file://example.org/onto/widgets";

                let virtual_id = moniker_object_id(virtual_uri);
                let on_disk_id = moniker_object_id(on_disk_uri);

                assert_eq!(
                    virtual_id, on_disk_id,
                    "moniker PARITY violated: virtual-doc identity {virtual_id} \
                 diverged from on-disk identity {on_disk_id} for the same symbol"
                );

                // The served virtual document must carry exactly this identity.
                let doc = render(virtual_uri);
                assert_eq!(
                    doc.moniker, virtual_id,
                    "served virtual doc moniker {} did not match Phase-A identity {virtual_id}",
                    doc.moniker
                );
            }

            /// The receipt digest is taken over the ACTUAL served bytes — not faked.
            #[test]
            fn receipt_digest_covers_served_bytes() {
                let doc = render("ggen://example.org/onto/widgets");
                let recomputed = blake3::hash(doc.text.as_bytes()).to_hex().to_string();
                assert_eq!(
                    doc.receipt.digest, recomputed,
                    "receipt digest must be computed over the served bytes"
                );
                assert_eq!(doc.receipt.digest_algorithm, "blake3");
            }

            /// Live-ggen runtime invocation is bounded OPEN, never an admission.
            #[test]
            fn live_ggen_is_open_not_admitted() {
                let doc = render("ggen://example.org/onto/widgets");
                assert_eq!(doc.receipt.live_ggen, "OPEN");
                assert_ne!(doc.receipt.status, "ADMITTED");
            }

            /// Determinism: same symbol → identical moniker, text, and digest.
            #[test]
            fn render_is_deterministic() {
                let a = render("ggen://example.org/onto/widgets");
                let b = render("ggen://example.org/onto/widgets");
                assert_eq!(a, b);
            }
        }
    }

    pub mod lsif06_matrix {
        //! Live LSIF 0.6 combinatorial coverage matrix.
        //!
        //! Enumerates the full LSIF 0.6 vertex + edge surface and reports how the
        //! `lsp-max-lsif` crate models each element and what coverage the example
        //! carries. The example has no LSIF transcripts/receipts, so the example axis
        //! is honestly `OPEN`/`UNKNOWN`/`PARTIAL` — never inflated to ADMITTED.

        use crate::rules::lsif06::{compute_coverage, lsif_summary};

        pub fn generate_lsif06_matrix_markdown() -> String {
            let rows = compute_coverage();
            let summary = lsif_summary(&rows);

            let mut out = String::new();
            out.push_str("# LSIF 0.6 Combinatorial Coverage Matrix\n\n");
            out.push_str(
                "Surface enumerated from the LSIF 0.6 element graph. `modeled in crate` reflects the \
    `lsp-max-lsif` type surface; the example-coverage status is `OPEN` for modelled elements \
    (CANDIDATE for coverage, not yet evidenced by a transcript + receipt), `PARTIAL` for \
    codegen-only elements, and `UNKNOWN` for elements the crate does not model.\n\n",
            );

            out.push_str(&format!(
                "Surface — total: {} ({} vertices, {} edges); modelled in crate: {}; covered by example: {}.\n\n",
                summary.total,
                summary.vertices,
                summary.edges,
                summary.modeled_in_crate,
                summary.covered_by_example
            ));

            out.push_str("| Element | Kind | Modelled in crate | Example Coverage Status |\n");
            out.push_str("| --- | --- | --- | --- |\n");
            for r in &rows {
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    r.name,
                    r.kind,
                    if r.modeled_in_crate { "yes" } else { "no" },
                    r.example_status,
                ));
            }

            out
        }
    }

    pub mod lsp318_full_matrix {
        //! Live LSP 3.18 combinatorial coverage matrix.
        //!
        //! This is the extractor output that `ANTI-LLM-LSP318-COMB-001` requires: the
        //! full method surface with statuses derived from on-disk evidence, not the
        //! 15-row delta changelog. It is rendered on demand and never written to disk.

        use crate::rules::lsp318_coverage::{compute_coverage, conformance_summary};

        pub fn generate_full_matrix_markdown(workspace_root: &str) -> String {
            let rows = compute_coverage(workspace_root);
            let summary = conformance_summary(&rows);

            let mut out = String::new();
            out.push_str("# LSP 3.18 Combinatorial Coverage Matrix (extractor output)\n\n");
            out.push_str(
                "Every row's status is computed from on-disk evidence (transcript file present, \
    receipt artifact present), not from a hand-authored claim. A transcript without a wired \
    handler is `UNKNOWN`; a wired handler with a transcript reaches \
    `SUPPORTED_WITH_TRANSCRIPT` only while the receipt axis stays `OPEN`.\n\n",
            );

            out.push_str(&format!(
                "Conformance axes — total: {}, transcript-admitted: {}, refused: {}, unknown: {}, receipts present: {}.\n\n",
                summary.total, summary.admitted, summary.refused, summary.unknown, summary.receipts_present
            ));

            out.push_str(
                "| Method | Direction | Client Capability Path | Server Capability Path | Transcript | Receipt | Status |\n",
            );
            out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
            for r in &rows {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} |\n",
                    r.method,
                    r.direction,
                    if r.client_capability_path.is_empty() { "—" } else { &r.client_capability_path },
                    if r.server_capability_path.is_empty() { "—" } else { &r.server_capability_path },
                    if r.transcript_present { "present" } else { "NONE" },
                    if r.receipt_present { "present" } else { "OPEN" },
                    r.status,
                ));
            }

            out
        }
    }

    pub mod lsp318_matrix {
        use crate::rules::lsp318::get_feature_matrix;

        pub fn generate_matrix_markdown() -> String {
            let mut out = String::new();
            out.push_str("# LSP 3.18 Delta Changelog Coverage Matrix\n\n");
            out.push_str("NOTE: This matrix represents Delta Changelog Coverage only. It does not represent full LSP 3.18 combinatorial coverage. The full combinatorial surface, with statuses derived from on-disk evidence, is the extractor output at `anti-llm://lsp318-full-matrix`.\n\n");
            out.push_str("| Feature ID | Feature | Status | Client Capability Path | Server Capability Path | Method | Transcript Path | Receipt | Digest | Forbidden Implication Prevented |\n");
            out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
            for f in get_feature_matrix() {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                    f.feature_id,
                    f.feature,
                    f.status,
                    f.client_capability_path,
                    f.server_capability_path,
                    f.request_method,
                    f.positive_transcript_path,
                    f.receipt_path,
                    f.digest,
                    f.forbidden_substitution_prevented
                ));
            }
            out
        }
    }

    pub mod ocel_export {
        use crate::{diagnostics::AntiLlmDiagnostic, ocel::detections_to_ocel};

        /// Virtual document content for `anti-llm://ocel-log`.
        /// Returns OCEL 2.0 JSON derived from live detections.
        pub fn render(diagnostics: &[AntiLlmDiagnostic]) -> String {
            let log = detections_to_ocel(diagnostics);
            serde_json::to_string_pretty(&log).unwrap_or_else(|_| "{}".to_string())
        }
    }

    pub mod process_model {
        //! `anti-llm://process-model` virtual document.
        //!
        //! Renders the live Directly-Follows Graph (DFG) and Declare conformance report
        //! for the anti-llm detection pipeline, derived from the current set of
        //! `AntiLlmDiagnostic` observations.
        //!
        //! Process mining theory: W.M.P. van der Aalst, "Process Mining: Data Science in
        //! Action" (2nd ed., 2016). The DFG is the simplest discovery primitive — two
        //! activities A and B are connected by an arc A → B with frequency count f(A→B).

        use std::collections::HashMap;

        use crate::diagnostics::AntiLlmDiagnostic;

        // ─────────────────────────────────────────────────────────────────────────────
        // Activity extraction
        // ─────────────────────────────────────────────────────────────────────────────

        /// Map a diagnostic to its abstract activity name in the detection pipeline.
        fn activity_of(d: &AntiLlmDiagnostic) -> &'static str {
            if d.code.starts_with("ANTI-LLM-VICTORY") || d.code.starts_with("ANTI-LLM-CLAIMS") {
                "VictoryLanguageDetected"
            } else if d.code.starts_with("ANTI-LLM-RECEIPT") {
                "FakeReceiptDetected"
            } else if d.code.starts_with("ANTI-LLM-ROUTE") {
                "FakeRouteDetected"
            } else if d.code.starts_with("ANTI-LLM-VERSION") {
                "VersionViolationDetected"
            } else if d.code.starts_with("ANTI-LLM-TOWER") || d.code.starts_with("ANTI-LLM-LSP") {
                "ForbiddenRefDetected"
            } else if d.code.starts_with("WASM4PM") {
                "ProcessViolationDetected"
            } else if d.code.starts_with("GGEN") {
                "GgenViolationDetected"
            } else {
                "CheatDetected"
            }
        }

        /// Build per-case traces from diagnostics without fabricating synthetic
        /// `ScanComplete` events or empty placeholder cases.
        fn build_traces(diagnostics: &[AntiLlmDiagnostic]) -> HashMap<String, Vec<String>> {
            let mut case_activities: HashMap<String, Vec<String>> = HashMap::new();
            for d in diagnostics {
                case_activities.entry(d.file_path.clone()).or_default().push(activity_of(d).to_string());
            }
            case_activities
        }

        // ─────────────────────────────────────────────────────────────────────────────
        // DFG (inline, no external crate dep)
        // ─────────────────────────────────────────────────────────────────────────────

        struct Dfg {
            nodes: HashMap<String, usize>,
            edges: HashMap<(String, String), usize>,
            start_activities: HashMap<String, usize>,
            end_activities: HashMap<String, usize>,
        }

        fn build_dfg(traces: &HashMap<String, Vec<String>>) -> Dfg {
            let mut nodes: HashMap<String, usize> = HashMap::new();
            let mut edges: HashMap<(String, String), usize> = HashMap::new();
            let mut start_activities: HashMap<String, usize> = HashMap::new();
            let mut end_activities: HashMap<String, usize> = HashMap::new();

            for trace in traces.values() {
                if trace.is_empty() {
                    continue;
                }
                *start_activities.entry(trace[0].clone()).or_insert(0) += 1;
                *end_activities.entry(trace[trace.len() - 1].clone()).or_insert(0) += 1;
                for act in trace {
                    *nodes.entry(act.clone()).or_insert(0) += 1;
                }
                for pair in trace.windows(2) {
                    *edges.entry((pair[0].clone(), pair[1].clone())).or_insert(0) += 1;
                }
            }
            Dfg { nodes, edges, start_activities, end_activities }
        }

        // ─────────────────────────────────────────────────────────────────────────────
        // Declare conformance (inline)
        // ─────────────────────────────────────────────────────────────────────────────

        struct Violation {
            constraint: &'static str,
            case_id: String,
            detail: String,
        }

        fn check_conformance(traces: &HashMap<String, Vec<String>>) -> Vec<Violation> {
            let mut violations = Vec::new();
            for (case_id, trace) in traces {
                // responded_existence(CheatDetected*, ScanComplete)
                let has_cheat = trace.iter().any(|a| a.ends_with("Detected") && a != "ScanComplete");
                if has_cheat && !trace.contains(&"ScanComplete".to_string()) {
                    violations.push(Violation {
                        constraint: "responded_existence(Detected, ScanComplete)",
                        case_id: case_id.clone(),
                        detail: "detection event not followed by ScanComplete".to_string(),
                    });
                }

                // absence(VictoryLanguageEmitted) — victory language is forbidden in output
                if trace.contains(&"VictoryLanguageDetected".to_string()) {
                    violations.push(Violation {
                        constraint: "absence(VictoryLanguageEmitted)",
                        case_id: case_id.clone(),
                        detail: "victory language detected in case".to_string(),
                    });
                }
            }
            violations
        }

        // ─────────────────────────────────────────────────────────────────────────────
        // Mermaid rendering
        // ─────────────────────────────────────────────────────────────────────────────

        fn mermaid_id(name: &str) -> String {
            name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect()
        }

        fn render_mermaid(dfg: &Dfg) -> String {
            let mut md = String::from("```mermaid\nflowchart LR\n");

            let mut nodes: Vec<(&String, &usize)> = dfg.nodes.iter().collect();
            nodes.sort_by_key(|(n, _)| n.as_str());
            for (name, count) in &nodes {
                md.push_str(&format!("  {}[\"{}\\n(n={count})\"]\n", mermaid_id(name), name));
            }

            let mut starts: Vec<(&String, &usize)> = dfg.start_activities.iter().collect();
            starts.sort_by_key(|(n, _)| n.as_str());
            for (act, freq) in &starts {
                md.push_str(&format!("  START((▶)) -->|{freq}| {}\n", mermaid_id(act)));
            }

            let mut ends: Vec<(&String, &usize)> = dfg.end_activities.iter().collect();
            ends.sort_by_key(|(n, _)| n.as_str());
            for (act, freq) in &ends {
                md.push_str(&format!("  {} -->|{freq}| END(((◼)))\n", mermaid_id(act)));
            }

            let mut edges: Vec<(&(String, String), &usize)> = dfg.edges.iter().collect();
            edges.sort_by_key(|((a, b), _)| (a.as_str(), b.as_str()));
            for ((from, to), freq) in &edges {
                md.push_str(&format!("  {} -->|{freq}| {}\n", mermaid_id(from), mermaid_id(to)));
            }

            md.push_str("```\n");
            md
        }

        // ─────────────────────────────────────────────────────────────────────────────
        // Public render function
        // ─────────────────────────────────────────────────────────────────────────────

        /// Render the process model virtual document for `anti-llm://process-model`.
        ///
        /// Returns a markdown document containing:
        /// 1. DFG summary (nodes, edges, transitions)
        /// 2. Mermaid flowchart of the DFG
        /// 3. Declare conformance report
        /// 4. Fitness score against the normative anti-llm detection model
        pub fn render(diagnostics: &[AntiLlmDiagnostic]) -> String {
            let traces = build_traces(diagnostics);
            let dfg = build_dfg(&traces);
            let violations = check_conformance(&traces);

            let case_count = traces.len();
            let total_transitions: usize = dfg.edges.values().sum();

            // Fitness: UNKNOWN when no cases exist or when ScanComplete completion
            // evidence is missing (diagnostics alone do not carry completion events).
            let has_completion_evidence =
                !traces.is_empty() && traces.values().all(|t| t.iter().any(|a| a == "ScanComplete"));
            let violating_cases: std::collections::HashSet<&str> =
                violations.iter().map(|v| v.case_id.as_str()).collect();
            let (conformance_status, fitness_display) = if case_count == 0 {
                ("UNKNOWN", "UNKNOWN (no diagnostic observations provided)".to_string())
            } else if !has_completion_evidence {
                (
                    "PARTIAL",
                    "UNKNOWN (ScanComplete completion events not present in diagnostic input)".to_string(),
                )
            } else {
                let conformant_cases = case_count.saturating_sub(violating_cases.len());
                let fitness = conformant_cases as f64 / case_count as f64;
                let fitness_pct = (fitness * 100.0).round() as u32;
                let status = if violations.is_empty() { "CANDIDATE" } else { "PARTIAL" };
                (status, format!("{fitness_pct}%"))
            };

            let mut md = format!(
                "# Anti-LLM Detection Process Model\n\n\
             **Status:** {conformance_status}  \n\
             **Cases (files):** {case_count}  \n\
             **Activities (nodes):** {}  \n\
             **Arcs (edges):** {}  \n\
             **Transitions:** {total_transitions}  \n\
             **Fitness:** {fitness_display}  \n\n\
             > DFG extracted from {} live diagnostic observations via Van der Aalst DFG algorithm.\n\n",
                dfg.nodes.len(),
                dfg.edges.len(),
                diagnostics.len()
            );

            md.push_str("## Directly-Follows Graph\n\n");
            md.push_str(&render_mermaid(&dfg));
            md.push('\n');

            md.push_str("## Declare Conformance Report\n\n");
            if case_count == 0 {
                md.push_str("No diagnostic observations or scan-completion events were supplied. Status: UNKNOWN\n\n");
            } else if violations.is_empty() {
                md.push_str("No constraint violations observed in supplied traces. Status: CANDIDATE\n\n");
            } else {
                md.push_str(&format!(
                    "**{} violation(s) detected** across {} case(s). Status: PARTIAL\n\n",
                    violations.len(),
                    violating_cases.len()
                ));
                md.push_str("| Constraint | Case | Detail |\n");
                md.push_str("|---|---|---|\n");
                for v in &violations {
                    let short_case = v.case_id.split('/').next_back().unwrap_or(&v.case_id);
                    md.push_str(&format!("| `{}` | `{}` | {} |\n", v.constraint, short_case, v.detail));
                }
                md.push('\n');
            }

            md.push_str("## Normative Model (Declare)\n\n");
            md.push_str("The anti-llm detection pipeline must satisfy:\n\n");
            md.push_str("| # | Constraint | Meaning |\n");
            md.push_str("|---|---|---|\n");
            md.push_str("| 1 | `responded_existence(Detected, ScanComplete)` | Every detection must co-occur with a ScanComplete in the case |\n");
            md.push_str("| 2 | `absence(VictoryLanguageEmitted)` | Victory language is forbidden in all detection output |\n");
            md.push_str(
                "| 3 | `init(ScanComplete)` | ScanComplete is the canonical terminal activity per case |\n",
            );
            md.push('\n');

            md.push_str("## Activity Legend\n\n");
            md.push_str("| Activity | Source code prefix |\n");
            md.push_str("|---|---|\n");
            md.push_str("| `VictoryLanguageDetected` | `ANTI-LLM-VICTORY-*`, `ANTI-LLM-CLAIMS-*` |\n");
            md.push_str("| `FakeReceiptDetected` | `ANTI-LLM-RECEIPT-*` |\n");
            md.push_str("| `FakeRouteDetected` | `ANTI-LLM-ROUTE-*` |\n");
            md.push_str("| `VersionViolationDetected` | `ANTI-LLM-VERSION-*` |\n");
            md.push_str("| `ForbiddenRefDetected` | `ANTI-LLM-TOWER-*`, `ANTI-LLM-LSP-*` |\n");
            md.push_str("| `ProcessViolationDetected` | `WASM4PM-*` |\n");
            md.push_str("| `GgenViolationDetected` | `GGEN-*` |\n");
            md.push_str("| `CheatDetected` | (all other codes) |\n");
            md.push_str("| `ScanComplete` | Not emitted by `AntiLlmDiagnostic` alone — completion is UNKNOWN without real completion events |\n");

            md
        }
    }

    pub mod receipt_ledger {
        use std::fs;

        use serde_json::Value;

        pub fn generate_ledger_markdown(receipts_dir: &str) -> String {
            let mut out = String::new();
            out.push_str("# Receipt Ledger\n\n");
            out.push_str("| Receipt Path | Digest Algorithm | Digest | Boundary | Checkpoint | Raw Command | Status |\n");
            out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");

            if let Ok(entries) = fs::read_dir(receipts_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("json") {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path.to_string_lossy().into_owned());
                        match fs::read_to_string(&path) {
                            Ok(content) => match serde_json::from_str::<Value>(&content) {
                                Ok(val) => {
                                    let digest =
                                        val.get("digest").and_then(|d| d.as_str()).unwrap_or("unknown");
                                    let alg = val
                                        .get("digest_algorithm")
                                        .and_then(|d| d.as_str())
                                        .unwrap_or("unknown");
                                    let boundary =
                                        val.get("boundary").and_then(|d| d.as_str()).unwrap_or("unknown");
                                    let checkpoint =
                                        val.get("checkpoint").and_then(|d| d.as_str()).unwrap_or("unknown");
                                    let cmd =
                                        val.get("raw_command").and_then(|d| d.as_str()).unwrap_or("unknown");
                                    let status =
                                        val.get("status").and_then(|d| d.as_str()).unwrap_or("UNKNOWN");

                                    out.push_str(&format!(
                                        "| {} | {} | {} | {} | {} | {} | {} |\n",
                                        name, alg, digest, boundary, checkpoint, cmd, status
                                    ));
                                }
                                Err(_) => {
                                    out.push_str(&format!(
                                        "| {} | unknown | unknown | unknown | unknown | unknown | INVALID_JSON |\n",
                                        name
                                    ));
                                }
                            },
                            Err(_) => {
                                out.push_str(&format!(
                                    "| {} | unknown | unknown | unknown | unknown | unknown | UNREADABLE |\n",
                                    name
                                ));
                            }
                        }
                    }
                }
            }
            out
        }
    }

    pub mod srve_lifecycle {
        /// Virtual document generator for `srve://lifecycle-matrix` and `anti-llm://react-admissibility`.

        /// Generate markdown for the Work Order lifecycle state machine matrix.
        pub fn generate_lifecycle_matrix_markdown() -> String {
            let mut out = String::new();
            out.push_str("# SRVE Work Order Lifecycle State Machine Matrix\n\n");
            out.push_str("> [!IMPORTANT]\n");
            out.push_str("> This virtual document is generated by `anti-llm-cheat-lsp` as the single source of truth for UI lifecycle transitions.\n");
            out.push_str("> Client code must strictly adhere to valid transitions; any illegal transition triggers `SRVE-LIFECYCLE-ILLEGAL-TRANSITION`.\n\n");

            out.push_str("## Valid State Transitions\n\n");
            out.push_str("| Source State | Allowed Transitions | Transition Method | Target State |\n");
            out.push_str("| :--- | :--- | :--- | :--- |\n");
            out.push_str("| `draft` | `begin_matching`, `cancel` | `beginMatching`, `cancel` | `matching`, `cancelled` |\n");
            out.push_str("| `matching` | `dispatch`, `cancel` | `dispatch`, `cancel` | `dispatched`, `cancelled` |\n");
            out.push_str("| `dispatched` | `start_work`, `cancel` | `startWork`, `cancel` | `in_progress`, `cancelled` |\n");
            out.push_str("| `in_progress` | `complete`, `cancel` | `complete`, `cancel` | `completed`, `cancelled` |\n");
            out.push_str("| `completed` | `submit_for_audit` | `submitForAudit` | `under_audit` |\n");
            out.push_str("| `under_audit` | `close_out`, `invoice` | `closeOut`, `invoice` | `invoiced` |\n");
            out.push_str("| `invoiced` | *(Terminal)* | *(None)* | *(Terminal)* |\n");
            out.push_str("| `cancelled` | *(Terminal)* | *(None)* | *(Terminal)* |\n\n");

            out.push_str("## State Machine Graph\n\n");
            out.push_str("```mermaid\n");
            out.push_str("stateDiagram-v2\n");
            out.push_str("    [*] --> draft\n");
            out.push_str("    draft --> matching: beginMatching\n");
            out.push_str("    draft --> cancelled: cancel\n");
            out.push_str("    matching --> dispatched: dispatch\n");
            out.push_str("    matching --> cancelled: cancel\n");
            out.push_str("    dispatched --> in_progress: startWork\n");
            out.push_str("    dispatched --> cancelled: cancel\n");
            out.push_str("    in_progress --> completed: complete\n");
            out.push_str("    in_progress --> cancelled: cancel\n");
            out.push_str("    completed --> under_audit: submitForAudit\n");
            out.push_str("    under_audit --> invoiced: closeOut / invoice\n");
            out.push_str("    invoiced --> [*]\n");
            out.push_str("    cancelled --> [*]\n");
            out.push_str("```\n\n");

            out.push_str("## Banned Anti-Patterns\n\n");
            out.push_str("- Direct transition from `draft` to `completed` or `invoiced` without intermediate states.\n");
            out.push_str("- Bypassing audit (`completed` -> `invoiced` directly).\n");
            out.push_str("- Invoking mutations without cache invalidation (`SRVE-MUTATION-CACHE-ORPHAN`).\n");

            out
        }

        /// Generate markdown for the React Admissibility Law registry.
        pub fn generate_react_admissibility_markdown() -> String {
            let mut out = String::new();
            out.push_str("# React & TSX Admissibility Rules\n\n");
            out.push_str("> [!NOTE]\n");
            out.push_str("> Rules implemented in Tree-Sitter AST parser for TSX/TS (`anti-llm-cheat-lsp`).\n\n");

            out.push_str("## Rule Catalog\n\n");
            out.push_str("| Code | Severity | Description | Remediation |\n");
            out.push_str("| :--- | :--- | :--- | :--- |\n");
            out.push_str("| `ANTI-REACT-MASK-001` | Error | Forbidden `?? []` or `\\|\\| []` fallback | Handle empty/loading/error explicitly via query state |\n");
            out.push_str("| `ANTI-REACT-MASK-002` | Error | Forbidden `?? {}` or `\\|\\| {}` fallback | Parse and validate payload boundary with Zod |\n");
            out.push_str("| `ANTI-REACT-MASK-003` | Error | Forbidden `?? \"\"` or `\\|\\| \"\"` fallback | Render placeholder or handle null explicitly |\n");
            out.push_str("| `ANTI-REACT-MASK-004` | Error | Forbidden `?? 0` or `\\|\\| 0` numeric fallback | Show '-' or handle undefined value explicitly |\n");
            out.push_str("| `ANTI-REACT-MASK-005` | Error | Forbidden `?? new Date()` fallback | Missing timestamp must not be fabricated |\n");
            out.push_str("| `ANTI-REACT-SWALLOW-001` | Error | Empty `onError: () => {}` mutation handler | Report or surface error to UI/user |\n");
            out.push_str("| `ANTI-REACT-SWALLOW-002` | Error | `try/catch` block in UI / route components | Let it crash: rely on React ErrorBoundary |\n");
            out.push_str("| `ANTI-REACT-DENIAL-001` | Error | Fabricated `<DenialBanner />` component | Enforce server authorization instead of client denial |\n");
            out.push_str("| `ANTI-REACT-DENIAL-002` | Error | `familyFlags` feature flag bypass | Gate via authoritative Platform capability flags |\n");
            out.push_str("| `ANTI-REACT-NOOP-001` | Warning | Fake interactive control `onClick={() => {}}` | Wire action or remove non-functional button |\n");
            out.push_str("| `ANTI-REACT-UNSAFE-001` | Error | Raw `JSON.parse` without Zod schema validation | Validate boundary payload with `zod.parse()` |\n");
            out.push_str("| `ANTI-REACT-UNSAFE-002` | Error | Forced type lie `as unknown as Type` | Use type-safe schema parser or proper narrowing |\n");
            out.push_str("| `ANTI-REACT-ROUTE-001` | Warning | `<a href=\"/...\">` hard reload anchor | Use TanStack Router `<Link>` component |\n");
            out.push_str("| `SRVE-ROUTE-ADHOC-SPLIT` | Warning | Ad-hoc `window.location.pathname.split` | Use typed route params from `useRouteId()` |\n");
            out.push_str("| `SRVE-DUPLICATE-MODAL-STATE` | Info | Ad-hoc `useState(false)` modal control | Consolidate to `useModalState()` helper |\n");
            out.push_str("| `SRVE-DISPERSED-FETCH-CLIENT` | Error | Scattered Axios/fetch instance | Compose all HTTP via unified `platformFetch` |\n");
            out.push_str("| `SRVE-MUTATION-CACHE-ORPHAN` | Warning | `useMutation` missing `queryClient.invalidateQueries` | Invalidate query keys on mutation success |\n");
            out.push_str("| `SRVE-LIFECYCLE-ILLEGAL-TRANSITION` | Error | Illegal work order transition call | Check transition legality against lifecycle graph |\n");

            out
        }
    }
}

pub use views::*;
