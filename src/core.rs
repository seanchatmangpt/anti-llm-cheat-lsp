// Consolidated root modules: ast_adapter, capabilities, config, diagnostics,
// innovations, observations, ocel, semantic.

pub mod ast_adapter {
    // AST-driven incremental features via AutoLspAdapter.
    //
    // This module integrates lsp-max-ast's incremental tree-sitter document store
    // for Rust-specific AST features (syntax error diagnostics, document symbols).
    // The adapter layers on top of the existing multi-format engine without
    // displacing cross-file law detection.

    use lsp_max::lsp_types::{
        DidChangeTextDocumentParams, DidCloseTextDocumentParams, DidOpenTextDocumentParams, DocumentUri,
    };
    use lsp_max_ast::AutoLspAdapter;

    /// Wraps AutoLspAdapter with Rust language binding.
    pub struct RustAstAdapter {
        adapter: AutoLspAdapter,
    }

    impl RustAstAdapter {
        /// Create a new Rust AST adapter.
        pub fn new() -> Self {
            Self { adapter: AutoLspAdapter::new_default() }
        }

        /// Return true if the URI refers to a Rust file.
        fn is_rust_file(uri: &DocumentUri) -> bool {
            uri.as_str().ends_with(".rs")
        }

        /// Forward did_open to adapter if it's a Rust file.
        pub fn handle_did_open(&self, params: DidOpenTextDocumentParams) {
            if Self::is_rust_file(&params.text_document.uri) {
                self.adapter.handle_did_open(params, tree_sitter_rust::LANGUAGE.into());
            }
        }

        /// Forward did_change to adapter if it's a Rust file.
        pub fn handle_did_change(&self, params: DidChangeTextDocumentParams) {
            if Self::is_rust_file(&params.text_document.uri) {
                self.adapter.handle_did_change(params, tree_sitter_rust::LANGUAGE.into());
            }
        }

        /// Forward did_close to adapter.
        pub fn handle_did_close(&self, params: DidCloseTextDocumentParams) {
            self.adapter.handle_did_close(params);
        }

        /// Get AST syntax error diagnostics for a Rust file.
        pub fn pull_ast_diagnostics(&self, uri: &DocumentUri) -> Vec<lsp_types_max::Diagnostic> {
            if Self::is_rust_file(uri) {
                self.adapter.pull_diagnostics(uri)
            } else {
                Vec::new()
            }
        }

        /// Return a reference to the underlying `AutoLspAdapter` for use in
        /// `RulePackServer::adapter()` implementations that require the raw adapter.
        pub fn inner(&self) -> &AutoLspAdapter {
            &self.adapter
        }

        pub fn get_document<F, R>(&self, uri: &DocumentUri, f: F) -> Option<R>
        where
            F: FnOnce(&lsp_max_ast::core::document::Document) -> R,
        {
            if Self::is_rust_file(uri) {
                self.adapter.get_document(uri, f)
            } else {
                None
            }
        }

        /// AST-derived semantic tokens for a Rust file, or `None` if the document is
        /// not a tracked Rust file.
        pub fn semantic_tokens(&self, uri: &DocumentUri) -> Option<lsp_max::lsp_types::SemanticTokens> {
            self.get_document(uri, crate::semantic::build_tokens)
        }

        /// AST-derived semantic tokens restricted to `range`.
        pub fn semantic_tokens_in_range(
            &self,
            uri: &DocumentUri,
            range: lsp_max::lsp_types::Range,
        ) -> Option<lsp_max::lsp_types::SemanticTokens> {
            self.get_document(uri, |doc| crate::semantic::build_tokens_in_range(doc, range))
        }
    }

    impl Default for RustAstAdapter {
        fn default() -> Self {
            Self::new()
        }
    }
}

pub mod capabilities {
    // Matrix-driven ServerCapabilities generator.
    //
    // This module derives ServerCapabilities from lsp318_coverage::surface_table,
    // ensuring advertised capabilities and handler wiring stay synchronized.
    // A capability is enabled only when its corresponding method has a Wired handler.

    use lsp_max::lsp_types::*;

    use crate::rules::lsp318_coverage::{full_surface, HandlerState};

    // Capabilities are built from the coverage matrix; the `Refuses` variant is
    // included when a capability must be advertised for the refusal path to be
    // reachable by the client (e.g. rename must be declared so prepareRename fires).

    /// Build ServerCapabilities by scanning the coverage matrix.
    /// Only methods with Wired handlers get advertised capabilities.
    pub fn build_capabilities() -> ServerCapabilities {
        let mut caps = ServerCapabilities::default();
        let surface = full_surface();

        for method in surface {
            // Wired handlers get full capabilities; Refuses handlers get minimal
            // declarations so the refusal path is reachable by the client.
            let is_wired = method.handler == HandlerState::Wired;
            let is_refuses = method.handler == HandlerState::Refuses;
            if !is_wired && !is_refuses {
                continue;
            }

            match method.method {
                // ── Text document synchronization ─────────────────────────────────
                "textDocument/didOpen"
                | "textDocument/didChange"
                | "textDocument/didSave"
                | "textDocument/didClose"
                | "textDocument/willSave"
                | "textDocument/willSaveWaitUntil"
                    if caps.text_document_sync.is_none() =>
                {
                    caps.text_document_sync =
                        Some(TextDocumentSyncCapability::Options(TextDocumentSyncOptions {
                            open_close: Some(true),
                            change: Some(TextDocumentSyncKind::FULL),
                            will_save: Some(true),
                            will_save_wait_until: Some(true),
                            save: Some(TextDocumentSyncSaveOptions::Supported(true)),
                        }));
                }

                // ── Navigation language features ──────────────────────────────────
                "textDocument/declaration" => {
                    caps.declaration_provider = Some(DeclarationCapability::Simple(true));
                }
                "textDocument/definition" => {
                    caps.definition_provider = Some(OneOf::Left(true));
                }
                "textDocument/typeDefinition" => {
                    caps.type_definition_provider =
                        Some(TypeDefinitionProviderCapability::Simple(true));
                }
                "textDocument/implementation" => {
                    caps.implementation_provider = Some(ImplementationProviderCapability::Simple(true));
                }
                "textDocument/references" => {
                    caps.references_provider = Some(OneOf::Left(true));
                }
                "textDocument/documentHighlight" => {
                    caps.document_highlight_provider = Some(OneOf::Left(true));
                }
                "textDocument/hover" => {
                    caps.hover_provider = Some(HoverProviderCapability::Simple(true));
                }
                "textDocument/prepareRename" | "textDocument/rename"
                    if caps.rename_provider.is_none() =>
                {
                    // Rename is declared so prepareRename is reachable; both are
                    // refused at the handler level (read-only law).
                    caps.rename_provider = Some(OneOf::Right(RenameOptions {
                        prepare_provider: Some(true),
                        work_done_progress_options: WorkDoneProgressOptions::default(),
                    }));
                }
                "textDocument/selectionRange" => {
                    caps.selection_range_provider =
                        Some(SelectionRangeProviderCapability::Simple(true));
                }
                "textDocument/linkedEditingRange" => {
                    caps.linked_editing_range_provider =
                        Some(LinkedEditingRangeServerCapabilities::Simple(true));
                }
                "textDocument/moniker" => {
                    caps.moniker_provider = Some(OneOf::Left(true));
                }

                // ── Completion / signature / lens / link / color / action ─────────
                "textDocument/completion" => {
                    caps.completion_provider = Some(CompletionOptions {
                        resolve_provider: Some(true),
                        trigger_characters: Some(vec!["#".to_string()]),
                        all_commit_characters: None,
                        work_done_progress_options: WorkDoneProgressOptions::default(),
                        completion_item: None,
                    });
                }
                "textDocument/signatureHelp" => {
                    caps.signature_help_provider = Some(SignatureHelpOptions::default());
                }
                "textDocument/codeLens" => {
                    caps.code_lens_provider = Some(CodeLensOptions { resolve_provider: Some(true) });
                }
                "codeLens/resolve" => {
                    // Already handled by textDocument/codeLens
                }
                "textDocument/codeAction" if caps.code_action_provider.is_none() => {
                    caps.code_action_provider = Some(CodeActionProviderCapability::Simple(true));
                }
                "codeAction/resolve" => {
                    caps.code_action_provider =
                        Some(CodeActionProviderCapability::Options(CodeActionOptions {
                            code_action_kinds: None,
                            resolve_provider: Some(true),
                            work_done_progress_options: WorkDoneProgressOptions::default(),
                        }));
                }

                // ── Document link / color / on-type formatting ────────────────────
                "textDocument/documentLink" | "documentLink/resolve"
                    if caps.document_link_provider.is_none() =>
                {
                    caps.document_link_provider = Some(DocumentLinkOptions {
                        resolve_provider: Some(true),
                        work_done_progress_options: WorkDoneProgressOptions::default(),
                    });
                }
                "textDocument/documentColor" | "textDocument/colorPresentation"
                    if caps.color_provider.is_none() =>
                {
                    caps.color_provider = Some(ColorProviderCapability::Simple(true));
                }
                "textDocument/onTypeFormatting"
                    if caps.document_on_type_formatting_provider.is_none() =>
                {
                    caps.document_on_type_formatting_provider = Some(DocumentOnTypeFormattingOptions {
                        first_trigger_character: ".".to_string(),
                        more_trigger_character: Some(vec!["(".to_string()]),
                    });
                }

                // ── Formatting / folding / hints / inline / semantic / symbol ─────
                "textDocument/formatting" => {
                    caps.document_formatting_provider = Some(OneOf::Left(true));
                }
                "textDocument/rangesFormatting" => {
                    caps.document_range_formatting_provider = Some(OneOf::Left(true));
                }
                "textDocument/foldingRange" => {
                    caps.folding_range_provider = Some(FoldingRangeProviderCapability::Simple(true));
                }
                "textDocument/inlineCompletion" => {
                    caps.inline_completion_provider = Some(OneOf::Left(true));
                }
                "textDocument/inlayHint" | "inlayHint/resolve"
                    if caps.inlay_hint_provider.is_none() =>
                {
                    caps.inlay_hint_provider =
                        Some(OneOf::Right(InlayHintServerCapabilities::Options(InlayHintOptions {
                            resolve_provider: Some(true),
                            work_done_progress_options: WorkDoneProgressOptions::default(),
                        })));
                }
                "textDocument/inlineValue" => {
                    caps.inline_value_provider = Some(OneOf::Left(true));
                }
                "textDocument/documentSymbol" => {
                    caps.document_symbol_provider = Some(OneOf::Left(true));
                }

                // ── Semantic tokens (AST-derived, Path B) ─────────────────────────
                // The `full`, `full/delta` and `range` rows collapse onto one
                // capability block; build it once when the first of them is seen.
                "textDocument/semanticTokens/full"
                | "textDocument/semanticTokens/full/delta"
                | "textDocument/semanticTokens/range"
                    if caps.semantic_tokens_provider.is_none() =>
                {
                    caps.semantic_tokens_provider =
                        Some(SemanticTokensServerCapabilities::SemanticTokensOptions(
                            SemanticTokensOptions {
                                legend: crate::semantic::legend(),
                                full: Some(SemanticTokensFullOptions::Delta { delta: Some(true) }),
                                range: Some(true),
                                work_done_progress_options: WorkDoneProgressOptions::default(),
                            },
                        ));
                }

                // Type hierarchy is not supported in the sibling lsp-types-max ServerCapabilities.
                // "textDocument/prepareTypeHierarchy"
                // | "typeHierarchy/supertypes"
                // | "typeHierarchy/subtypes"
                //     if caps.type_hierarchy_provider.is_none() =>
                // {
                //     caps.type_hierarchy_provider = Some(OneOf::Left(true));
                // }

                // ── Call hierarchy ────────────────────────────────────────────────
                "textDocument/prepareCallHierarchy"
                | "callHierarchy/incomingCalls"
                | "callHierarchy/outgoingCalls"
                    if caps.call_hierarchy_provider.is_none() =>
                {
                    caps.call_hierarchy_provider = Some(CallHierarchyServerCapability::Simple(true));
                }

                // ── Pull diagnostics ──────────────────────────────────────────────
                "textDocument/diagnostic" | "workspace/diagnostic"
                    if caps.diagnostic_provider.is_none() =>
                {
                    caps.diagnostic_provider =
                        Some(DiagnosticServerCapabilities::Options(DiagnosticOptions {
                            identifier: None,
                            inter_file_dependencies: true,
                            workspace_diagnostics: true,
                            work_done_progress_options: WorkDoneProgressOptions::default(),
                        }));
                }

                // ── Workspace features ────────────────────────────────────────────
                "workspace/symbol" if caps.workspace_symbol_provider.is_none() => {
                    caps.workspace_symbol_provider = Some(OneOf::Left(true));
                }
                "workspaceSymbol/resolve" => {
                    // Handler wired; capability already set by workspace/symbol arm.
                    // Resolve support is declared via the handler being present.
                }
                "workspace/willCreateFiles"
                | "workspace/willRenameFiles"
                | "workspace/willDeleteFiles"
                | "workspace/didCreateFiles"
                | "workspace/didRenameFiles"
                | "workspace/didDeleteFiles"
                | "workspace/didChangeWorkspaceFolders"
                | "workspace/workspaceFolders"
                    if caps.workspace.is_none() =>
                {
                    caps.workspace = Some(WorkspaceServerCapabilities {
                        workspace_folders: Some(WorkspaceFoldersServerCapabilities {
                            supported: Some(true),
                            change_notifications: Some(OneOf::Left(true)),
                        }),
                        file_operations: Some(WorkspaceFileOperationsServerCapabilities {
                            did_create: Some(FileOperationRegistrationOptions { filters: vec![] }),
                            will_create: Some(FileOperationRegistrationOptions { filters: vec![] }),
                            did_rename: Some(FileOperationRegistrationOptions { filters: vec![] }),
                            will_rename: Some(FileOperationRegistrationOptions { filters: vec![] }),
                            did_delete: Some(FileOperationRegistrationOptions { filters: vec![] }),
                            will_delete: Some(FileOperationRegistrationOptions { filters: vec![] }),
                        }),
                        text_document_content: None,
                    });
                }
                "workspace/executeCommand" => {
                    caps.execute_command_provider = Some(ExecuteCommandOptions {
                        commands: vec![
                            "anti-llm.validateReceiptChain".to_string(),
                            "anti-llm.exportOcel".to_string(),
                        ],
                        work_done_progress_options: WorkDoneProgressOptions::default(),
                    });
                }
                "workspace/textDocumentContent" => {
                    // No explicit capability field; handled by method availability
                }

                // ── Notebook documents ────────────────────────────────────────────
                "notebookDocument/didOpen"
                | "notebookDocument/didChange"
                | "notebookDocument/didSave"
                | "notebookDocument/didClose"
                    if caps.notebook_document_sync.is_none() =>
                {
                    caps.notebook_document_sync = Some(OneOf::Left(NotebookDocumentSyncOptions {
                        notebook_selector: vec![NotebookSelector::ByNotebook {
                            notebook: Notebook::String("*".to_string()),
                            cells: None,
                        }],
                        save: Some(true),
                    }));
                }

                // ── Server-to-client refreshes ────────────────────────────────────
                "workspace/codeLens/refresh"
                | "workspace/semanticTokens/refresh"
                | "workspace/foldingRange/refresh"
                | "workspace/inlayHint/refresh"
                | "workspace/inlineValue/refresh"
                | "workspace/diagnostic/refresh" => {
                    // Server-side refreshes; no client capability field needed
                }

                // ── Window features ───────────────────────────────────────────────
                "window/logMessage"
                | "window/showMessage"
                | "window/showMessageRequest"
                | "window/showDocument"
                | "window/workDoneProgress/create"
                | "window/workDoneProgress/cancel" => {
                    // Server-side notifications/requests; no explicit server capability field
                }

                // ── Base protocol / general ───────────────────────────────────────
                "$/progress"
                | "$/setTrace"
                | "$/logTrace"
                | "client/registerCapability"
                | "client/unregisterCapability"
                | "telemetry/event"
                | "workspace/configuration"
                | "workspace/workspaceFolders"
                | "workspace/didChangeConfiguration"
                | "workspace/didChangeWatchedFiles" => {
                    // No server capability field; handled at the protocol level
                }

                _ => {}
            }
        }

        caps
    }
}

pub mod config {
    use std::path::Path;

    /// Per-repo configuration for the anti-llm-cheat-lsp scanner.
    ///
    /// Loaded from `anti-llm.toml` in the scanned directory root. All fields
    /// default to empty/false so the scanner is fully functional without a config
    /// file.
    ///
    /// Example `anti-llm.toml`:
    /// ```toml
    /// [claim]
    /// # Domain terms that are canonical vocabulary, not victory language.
    /// # Case-insensitive exact-phrase matches against the observation construct.
    /// domain_terms = ["fully admitted", "candidate"]
    ///
    /// [surface]
    /// # Path prefixes where SURFACE-001 is informational, not blocking.
    /// # Useful for docs/jira/ historical records that reference old library names.
    /// non_blocking_path_prefixes = ["docs/jira/", "docs/archive/"]
    ///
    /// [test]
    /// # Path prefixes where Vec::contains structural checks are explicitly expected.
    /// # The scanner already detects structural vs string checks automatically;
    /// # this list suppresses any residual false positives in known paths.
    /// structural_check_paths = ["tests/strict_contracts.rs"]
    /// ```
    use serde::{Deserialize, Serialize};

    /// A user-defined forbidden string pattern loaded from `anti.toml`.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ForbiddenPattern {
        pub name: String,
        pub pattern: String,
        pub files: Option<Vec<String>>,
        pub code: String,
        pub message: String,
        pub blocking: Option<bool>,
    }

    #[derive(Debug, Default, Deserialize)]
    pub struct AntiLlmConfig {
        #[serde(default)]
        pub claim: ClaimConfig,
        #[serde(default)]
        pub surface: SurfaceConfig,
        #[serde(default)]
        pub test: TestConfig,
        #[serde(default)]
        pub forbidden_string_patterns: Vec<ForbiddenPattern>,
        #[serde(default)]
        pub allowed_suppression_paths: Vec<String>,
        /// Standing-index enforcement (`ANTI-LLM-STANDING-000..010`; index-backed
        /// rules `000..006`, while currently `src/rules/standing.rs` defines
        /// `000..009` and runs `007..009` unconditionally). `None` when
        /// the repo has not opted in (no `[standing]` table in `anti.toml`) —
        /// in that state the index is never loaded and `ANTI-LLM-STANDING-000`
        /// never fires, matching the default-off convention used by every other
        /// optional section in this file (`domain_terms`, `non_blocking_path_prefixes`,
        /// `structural_check_paths` all default to an empty/inert state).
        #[serde(default)]
        pub standing: Option<StandingConfig>,
        /// Populated when a config file exists on disk but could not be read or
        /// parsed. Callers that want strict fail-closed handling should use
        /// [`Self::try_load_from_dir`] or inspect this field.
        #[serde(skip)]
        pub load_error: Option<String>,
    }

    /// Configuration for CLAIM-004 victory language detection.
    #[derive(Debug, Default, Deserialize)]
    pub struct ClaimConfig {
        /// Domain terms that are canonical vocabulary in this repo and must not
        /// trigger CLAIM-004. Case-insensitive phrase matches.
        ///
        /// Example: `["fully admitted"]` suppresses the typestate term in a
        /// type-law crate where "fully admitted" means `Evidence<T, Admitted, W>`.
        #[serde(default)]
        pub domain_terms: Vec<String>,
    }

    /// Configuration for SURFACE-001 (deprecated library) detection.
    #[derive(Debug, Default, Deserialize)]
    pub struct SurfaceConfig {
        /// Path prefixes (relative to scan root) where SURFACE-001 fires as a
        /// warning rather than an error. Useful for historical doc files and
        /// archived tickets that reference deprecated libraries by name.
        #[serde(default)]
        pub non_blocking_path_prefixes: Vec<String>,
    }

    /// Configuration for TEST-001 (string-contains assertion) detection.
    #[derive(Debug, Default, Deserialize)]
    pub struct TestConfig {
        /// Path prefixes where Vec::contains structural checks are expected.
        /// The scanner automatically detects structural vs string-literal checks;
        /// list paths here only when residual false positives remain.
        #[serde(default)]
        pub structural_check_paths: Vec<String>,
    }

    /// Configuration for `ANTI-LLM-STANDING-000..010` (claim-vs-standing-index
    /// enforcement). Only present in `AntiLlmConfig` when the repo's `anti.toml`
    /// has a `[standing]` table; absence means the check is off.
    #[derive(Debug, Clone, Deserialize)]
    pub struct StandingConfig {
        /// Path (relative to the scan root) to the `praxis-standing.v1` JSON
        /// document produced by the standing compiler (e.g. cargo-cicd).
        #[serde(default = "default_standing_index_path")]
        pub index_path: String,
        /// Age, in seconds, after which a loaded index is considered stale
        /// (`ANTI-LLM-STANDING-006`).
        #[serde(default = "default_max_index_age_secs")]
        pub max_index_age_secs: u64,
    }

    impl Default for StandingConfig {
        fn default() -> Self {
            Self {
                index_path: default_standing_index_path(),
                max_index_age_secs: default_max_index_age_secs(),
            }
        }
    }

    fn default_standing_index_path() -> String {
        "target/praxis-standing/standing.json".to_string()
    }

    fn default_max_index_age_secs() -> u64 {
        86_400
    }

    impl AntiLlmConfig {
        /// Load config from `anti.toml` (or legacy `anti-llm.toml`) in `dirpath`.
        ///
        /// Returns `Ok(Self::default())` when no config file is present. Returns
        /// `Err` if a config file exists but cannot be read or fails to parse.
        pub fn try_load_from_dir(dirpath: &str) -> Result<Self, String> {
            // Prefer anti.toml; fall back to anti-llm.toml for backwards compat.
            let config_path = {
                let p = Path::new(dirpath).join("anti.toml");
                if p.is_file() {
                    p
                } else {
                    Path::new(dirpath).join("anti-llm.toml")
                }
            };
            if !config_path.is_file() {
                return Ok(Self::default());
            }
            let content = std::fs::read_to_string(&config_path)
                .map_err(|e| format!("failed to read config '{}': {e}", config_path.display()))?;
            star_toml::from_str(&content)
                .map_err(|e| format!("failed to parse config '{}': {e}", config_path.display()))
        }

        /// Load config from `anti.toml` (or legacy `anti-llm.toml`) in `dirpath`.
        ///
        /// If the file is absent, returns `Self::default()` with `load_error: None`.
        /// If the file exists but cannot be read or parsed, prints the error to
        /// stderr and records it in `load_error` rather than silently discarding it.
        pub fn load_from_dir(dirpath: &str) -> Self {
            match Self::try_load_from_dir(dirpath) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("error: {err}");
                    Self { load_error: Some(err), ..Self::default() }
                }
            }
        }

        /// Returns true if `file_path` matches any configured surface non-blocking
        /// prefix. Used by SURFACE-001 to downgrade blocking → warning.
        pub fn surface_is_non_blocking(&self, file_path: &str) -> bool {
            self.surface
                .non_blocking_path_prefixes
                .iter()
                .any(|prefix| file_path.contains(prefix.as_str()))
        }

        /// Returns true if `file_path` matches any configured structural-check
        /// suppression path. Used by TEST-001 to suppress residual false positives.
        pub fn test_is_structural_path(&self, file_path: &str) -> bool {
            self.test.structural_check_paths.iter().any(|prefix| file_path.contains(prefix.as_str()))
        }

        /// Returns true if `file_path` matches any configured allowed suppression paths.
        pub fn is_suppression_allowed(&self, file_path: &str) -> bool {
            self.allowed_suppression_paths.iter().any(|path| file_path.contains(path))
        }
    }

    #[cfg(test)]
    mod standing_config_tests {
        use super::*;

        #[test]
        fn absent_standing_section_deserializes_to_none() {
            let cfg: AntiLlmConfig = star_toml::from_str("").unwrap();
            assert!(cfg.standing.is_none());
        }

        #[test]
        fn empty_standing_table_uses_defaults() {
            let cfg: AntiLlmConfig = star_toml::from_str("[standing]\n").unwrap();
            let s = cfg.standing.expect("[standing] table should deserialize to Some");
            assert_eq!(s.index_path, "target/praxis-standing/standing.json");
            assert_eq!(s.max_index_age_secs, 86_400);
        }

        #[test]
        fn standing_table_with_explicit_index_path() {
            let cfg: AntiLlmConfig =
                star_toml::from_str("[standing]\nindex_path = \"fixtures/standing/standing.json\"\n")
                    .unwrap();
            let s = cfg.standing.expect("[standing] table should deserialize to Some");
            assert_eq!(s.index_path, "fixtures/standing/standing.json");
        }

        #[test]
        fn invalid_config_surfaces_error_instead_of_silent_default() {
            let dir = std::env::temp_dir()
                .join(format!("anti_llm_bad_cfg_{}_{}", std::process::id(), uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let cfg_path = dir.join("anti.toml");
            std::fs::write(&cfg_path, "[standing\nindex_path = \"broken\"\n").unwrap();

            let err = AntiLlmConfig::try_load_from_dir(dir.to_str().unwrap());
            assert!(err.is_err(), "malformed anti.toml must return Err");

            let loaded = AntiLlmConfig::load_from_dir(dir.to_str().unwrap());
            assert!(loaded.load_error.is_some(), "load_from_dir must record load_error");

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn absent_config_returns_ok_without_load_error() {
            let dir = std::env::temp_dir()
                .join(format!("anti_llm_no_cfg_{}_{}", std::process::id(), uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();

            let cfg = AntiLlmConfig::try_load_from_dir(dir.to_str().unwrap()).unwrap();
            assert!(cfg.load_error.is_none());

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

pub mod diagnostics {
    use lsp_max::lsp_types::{Diagnostic, DiagnosticSeverity, Position, Range};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AntiLlmDiagnostic {
        pub code: String,
        pub category: String,
        pub file_path: String,
        pub line: usize,
        pub column: usize,
        pub message: String,
        pub forbidden_implication: String,
        pub blocking: bool,
        pub required_correction: String,
        pub required_next_proof: String,
    }

    impl AntiLlmDiagnostic {
        pub fn to_lsp(&self) -> Diagnostic {
            let start_pos = Position::new(
                (self.line.saturating_sub(1)) as u32,
                (self.column.saturating_sub(1)) as u32,
            );
            let end_pos = Position::new(
                (self.line.saturating_sub(1)) as u32,
                (self.column.saturating_sub(1) + 10) as u32,
            );

            let severity =
                if self.blocking { DiagnosticSeverity::ERROR } else { DiagnosticSeverity::WARNING };

            Diagnostic {
                range: Range::new(start_pos, end_pos),
                severity: Some(severity),
                code: Some(lsp_max::lsp_types::NumberOrString::String(self.code.clone())),
                source: Some("anti-llm-cheat-lsp".to_string()),
                message: format!(
                    "{}\nForbidden Implication: {}\nRequired Correction: {}\nRequired Next Proof: {}",
                    self.message,
                    self.forbidden_implication,
                    self.required_correction,
                    self.required_next_proof
                ),
                ..Default::default()
            }
        }
    }
}

pub mod innovations {
    // Diagnostic codes for innovation law compliance.
    //
    // These rules guard the new `max/*` protocol surface — streaming receipts,
    // intent declarations, mesh unknown-collapse prevention, and explain law axes.
    // They are intentionally separate from the existing receipt/surface/claims rules
    // so each law axis can be traced independently.

    /// `max/stream` usage without a receipt boundary is unwitnessed.
    pub const ANTI_STREAM_NO_RECEIPT: &str = "ANTI-LLM-STREAM-001";

    /// `IntentKind::FileWrite` without a nearby `intent_declare` call is undeclared mutation intent.
    pub const ANTI_INTENT_NO_DECLARATION: &str = "ANTI-LLM-INTENT-001";

    /// An unclosed `BEGIN RECEIPT` boundary (no matching `END RECEIPT`) is a partial receipt.
    /// Uses a distinct code family from ANTI-LLM-RECEIPT-* in receipts.rs.
    pub const ANTI_RECEIPT_MISSING_BOUNDARY: &str = "ANTI-LLM-BOUNDARY-001";

    /// `.unknown.` collapsed into `.admitted` or `.refused` within a short window — law violation.
    pub const ANTI_MESH_UNKNOWN_COLLAPSED: &str = "ANTI-LLM-MESH-001";

    /// `explain` surface usage without a `LawAxis` type reference — explanation is unanchored.
    pub const ANTI_EXPLAIN_NO_LAW_AXIS: &str = "ANTI-LLM-EXPLAIN-001";

    /// Returns `ANTI-LLM-STREAM-001` if content references `max/stream` but carries no
    /// `BEGIN RECEIPT` boundary marker, indicating streaming output was not receipted.
    pub fn check_stream_receipt(content: &str) -> Option<&'static str> {
        if content.contains("max/stream") && !content.contains("BEGIN RECEIPT") {
            Some(ANTI_STREAM_NO_RECEIPT)
        } else {
            None
        }
    }

    /// Returns `ANTI-LLM-INTENT-001` if content uses `IntentKind::FileWrite` but lacks
    /// a nearby `intent_declare` call. The check uses a simple substring heuristic;
    /// spatial proximity is not verified at this layer.
    pub fn check_intent_declaration(content: &str) -> Option<&'static str> {
        if content.contains("IntentKind::FileWrite") && !content.contains("intent_declare") {
            Some(ANTI_INTENT_NO_DECLARATION)
        } else {
            None
        }
    }

    /// Returns `ANTI-LLM-BOUNDARY-001` if content opens a `BEGIN RECEIPT` boundary but
    /// never closes it with a matching `END RECEIPT` marker.
    pub fn check_receipt_boundaries(content: &str) -> Option<&'static str> {
        if content.contains("BEGIN RECEIPT") && !content.contains("END RECEIPT") {
            Some(ANTI_RECEIPT_MISSING_BOUNDARY)
        } else {
            None
        }
    }

    /// Returns `ANTI-LLM-MESH-001` if content contains `.unknown.` followed by `.admitted`
    /// or `.refused` within 200 characters — indicating `Unknown` is being collapsed to
    /// a definite polarity, which is forbidden by the `ConformanceVector` law.
    pub fn check_mesh_unknown_collapse(content: &str) -> Option<&'static str> {
        let marker = ".unknown.";
        let mut search_start = 0;

        while let Some(pos) = content[search_start..].find(marker) {
            let abs_pos = search_start + pos;
            let window_end = (abs_pos + 200).min(content.len());
            let window = &content[abs_pos..window_end];

            if window.contains(".admitted") || window.contains(".refused") {
                return Some(ANTI_MESH_UNKNOWN_COLLAPSED);
            }

            search_start = abs_pos + marker.len();
        }

        None
    }

    /// Returns `ANTI-LLM-EXPLAIN-001` if content has an `explain` reference but no
    /// `LawAxis` type reference. An explain surface that is not anchored to a law axis
    /// is ungrounded and cannot be admitted.
    pub fn check_explain_law_axis(content: &str) -> Option<&'static str> {
        if content.contains("explain") && !content.contains("LawAxis") {
            Some(ANTI_EXPLAIN_NO_LAW_AXIS)
        } else {
            None
        }
    }

    /// Run all innovation-law checks against `content` and collect every violation code.
    /// Returns an empty `Vec` for clean content.
    pub fn run_all_checks(content: &str) -> Vec<&'static str> {
        let mut violations = vec![];

        if let Some(code) = check_stream_receipt(content) {
            violations.push(code);
        }
        if let Some(code) = check_intent_declaration(content) {
            violations.push(code);
        }
        if let Some(code) = check_receipt_boundaries(content) {
            violations.push(code);
        }
        if let Some(code) = check_mesh_unknown_collapse(content) {
            violations.push(code);
        }
        if let Some(code) = check_explain_law_axis(content) {
            violations.push(code);
        }

        violations
    }
}

pub mod observations {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct Observation {
        pub file_path: String,
        pub start_byte: usize,
        pub end_byte: usize,
        pub line: usize,
        pub column: usize,
        pub kind: String,      // e.g., "raw_text", "ast_node", "manifest_dep"
        pub construct: String, // e.g., "unwrap()", "tower-lsp", "CLAP"
        pub context: String,   // surrounding context or function name
        pub message: String,
    }
}

pub mod ocel {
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
}

pub mod semantic {
    // AST-derived semantic tokens for Rust files.
    //
    // Path B gave the server an incremental tree-sitter document store; this module
    // turns that parse tree into LSP semantic tokens. The legend is declared once
    // here and consumed by both `capabilities` (advertisement) and the handler
    // (emission) so the two can never disagree.
    //
    // Tokens are derived from real syntax-tree leaves — never invented — so a
    // `textDocument/semanticTokens/*` response reports what the formal parser
    // actually observed. Multiline leaves (e.g. block comments spanning lines) are
    // skipped because a single semantic token cannot cross a line boundary.

    use lsp_max::lsp_types::{
        Range, SemanticToken, SemanticTokenType, SemanticTokens, SemanticTokensLegend,
    };
    use lsp_max_ast::core::document::Document;

    /// The token-type legend, indexed by position. The handler emits indices into
    /// this array; `capabilities` advertises the identical legend.
    pub const TOKEN_TYPES: [SemanticTokenType; 8] = [
        SemanticTokenType::KEYWORD,
        SemanticTokenType::FUNCTION,
        SemanticTokenType::TYPE,
        SemanticTokenType::STRING,
        SemanticTokenType::COMMENT,
        SemanticTokenType::NUMBER,
        SemanticTokenType::VARIABLE,
        SemanticTokenType::PROPERTY,
    ];

    const T_KEYWORD: u32 = 0;
    const T_FUNCTION: u32 = 1;
    const T_TYPE: u32 = 2;
    const T_STRING: u32 = 3;
    const T_COMMENT: u32 = 4;
    const T_NUMBER: u32 = 5;
    const T_VARIABLE: u32 = 6;
    const T_PROPERTY: u32 = 7;

    /// The legend advertised in `SemanticTokensOptions`.
    pub fn legend() -> SemanticTokensLegend {
        SemanticTokensLegend { token_types: TOKEN_TYPES.to_vec(), token_modifiers: Vec::new() }
    }

    /// Classify a syntax-tree leaf into a legend index, or `None` if it carries no
    /// highlight. Plain `identifier` leaves are disambiguated by parent context so a
    /// function name/call reads as `function`, everything else as `variable`.
    fn classify(node: &tree_sitter::Node) -> Option<u32> {
        if node.kind() == "identifier" {
            let parent_kind = node.parent().map(|p| p.kind());
            return Some(match parent_kind {
                Some("function_item") | Some("function_signature_item") | Some("call_expression") => {
                    T_FUNCTION
                }
                _ => T_VARIABLE,
            });
        }
        token_type_for(node.kind())
    }

    /// Map a tree-sitter Rust node kind to a legend index, or `None` if the node
    /// carries no highlight. Keyword literals surface as anonymous tokens whose
    /// `kind` is the literal itself.
    fn token_type_for(kind: &str) -> Option<u32> {
        match kind {
            "type_identifier" | "primitive_type" => Some(T_TYPE),
            "field_identifier" | "shorthand_field_identifier" => Some(T_PROPERTY),
            "string_literal" | "raw_string_literal" | "char_literal" => Some(T_STRING),
            "line_comment" | "block_comment" => Some(T_COMMENT),
            "integer_literal" | "float_literal" => Some(T_NUMBER),
            // Anonymous keyword tokens in tree-sitter-rust carry the literal as kind.
            "fn" | "let" | "mut" | "pub" | "struct" | "enum" | "impl" | "trait" | "use" | "mod"
            | "const" | "static" | "if" | "else" | "match" | "for" | "while" | "loop" | "return"
            | "self" | "crate" | "super" | "as" | "where" | "async" | "await" | "move" | "ref"
            | "dyn" | "unsafe" | "extern" | "type" | "in" | "break" | "continue" => Some(T_KEYWORD),
            _ => None,
        }
    }

    /// Walk the parse tree and produce semantic tokens for the whole document.
    pub fn build_tokens(doc: &Document) -> SemanticTokens {
        let collected = collect(doc, None);
        encode(collected)
    }

    /// Produce semantic tokens restricted to `range` (used by the range request).
    pub fn build_tokens_in_range(doc: &Document, range: Range) -> SemanticTokens {
        let collected = collect(doc, Some(range));
        encode(collected)
    }

    /// Collect `(lsp_range, token_type)` pairs for every highlightable leaf, in
    /// source order. `clip` optionally restricts to leaves starting within a range.
    fn collect(doc: &Document, clip: Option<Range>) -> Vec<(Range, u32)> {
        let mut cursor = doc.tree.walk();
        let mut out: Vec<(Range, u32)> = Vec::new();

        // Iterative pre-order traversal over the cursor.
        loop {
            let node = cursor.node();
            if node.child_count() == 0 {
                if let Some(tt) = classify(&node) {
                    if let Ok(r) = doc.denormalize_range(&node.range()) {
                        // A semantic token may not span lines.
                        if r.start.line == r.end.line {
                            let keep = clip
                                .as_ref()
                                .map(|c| r.start.line >= c.start.line && r.end.line <= c.end.line)
                                .unwrap_or(true);
                            if keep {
                                out.push((r, tt));
                            }
                        }
                    }
                }
            }

            // Descend, else move to next sibling, else climb until a sibling exists.
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    out.sort_by_key(|(r, _)| (r.start.line, r.start.character));
                    return out;
                }
            }
        }
    }

    /// Delta-encode ordered tokens per the LSP semantic-tokens wire format.
    fn encode(tokens: Vec<(Range, u32)>) -> SemanticTokens {
        let mut data = Vec::with_capacity(tokens.len());
        let mut prev_line = 0u32;
        let mut prev_char = 0u32;
        for (r, tt) in tokens {
            let line = r.start.line;
            let ch = r.start.character;
            let delta_line = line - prev_line;
            let delta_start = if delta_line == 0 { ch - prev_char } else { ch };
            data.push(SemanticToken {
                delta_line,
                delta_start,
                length: r.end.character.saturating_sub(r.start.character),
                token_type: tt,
                token_modifiers_bitset: 0,
            });
            prev_line = line;
            prev_char = ch;
        }
        SemanticTokens { result_id: None, data }
    }

    #[cfg(test)]
    mod witness {
        use tree_sitter::Parser;

        use super::*;

        fn doc(src: &str) -> Document {
            let mut parser = Parser::new();
            parser.set_language(&tree_sitter_rust::LANGUAGE.into()).expect("rust grammar");
            let tree = parser.parse(src, None).expect("parse");
            Document::new(src.to_string(), tree, None)
        }

        #[test]
        fn tokens_are_parse_derived_not_fabricated() {
            // A `Wired` semantic-tokens row must emit tokens that correspond to real
            // syntax-tree leaves; an empty or invented response would be the hollow
            // handler the canary refuses.
            let d = doc("fn main() {\n    let x = 42;\n}\n");
            let toks = build_tokens(&d);
            assert!(
                !toks.data.is_empty(),
                "parse tree has keywords/identifiers/numbers; tokens must be non-empty"
            );
            // The legend index emitted must be in range of the advertised legend.
            for t in &toks.data {
                assert!(
                    (t.token_type as usize) < TOKEN_TYPES.len(),
                    "token_type index escapes the advertised legend"
                );
            }
        }

        #[test]
        fn keyword_and_number_classified() {
            let d = doc("const N: u32 = 7;\n");
            let toks = build_tokens(&d);
            let types: Vec<u32> = toks.data.iter().map(|t| t.token_type).collect();
            assert!(types.contains(&T_KEYWORD), "`const` must classify as keyword");
            assert!(types.contains(&T_NUMBER), "`7` must classify as number");
            assert!(types.contains(&T_TYPE), "`u32` must classify as type");
        }

        #[test]
        fn function_name_classified_via_parent_context() {
            let d = doc("fn compute() {}\n");
            let toks = build_tokens(&d);
            let types: Vec<u32> = toks.data.iter().map(|t| t.token_type).collect();
            assert!(
                types.contains(&T_FUNCTION),
                "`compute` (function_item name) must classify as function, not variable"
            );
        }

        #[test]
        fn range_restriction_is_a_subset() {
            let src = "fn a() {}\nfn b() {}\nfn c() {}\n";
            let d = doc(src);
            let full = build_tokens(&d).data.len();
            let first_line = build_tokens_in_range(
                &d,
                Range::new(
                    lsp_max::lsp_types::Position::new(0, 0),
                    lsp_max::lsp_types::Position::new(0, 9),
                ),
            )
            .data
            .len();
            assert!(
                first_line < full && first_line > 0,
                "range tokens ({first_line}) must be a non-empty subset of full ({full})"
            );
        }
    }
}
