//! Pure outer-boundary Chicago integration court for `anti-llm-cheat-lsp`.
//!
//! All tests enter through either the real compiled CLI binary
//! (`CARGO_BIN_EXE_anti-llm-cheat-lsp`), the public crate-root
//! `run_all_checks` / `innovations` surface, the public virtual-document
//! renderers, or `engine::scan_directory_with_config` +
//! `engine::evaluate_diagnostics_with_config` over real temporary directories
//! on disk. Zero synthetic `Observation` / `AntiLlmDiagnostic` construction,
//! zero mocks, zero `#[ignore]`, and every positive clean control is paired
//! with a real mutant.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use anti_llm_cheat_lsp::config::{AntiLlmConfig, StandingConfig};
use anti_llm_cheat_lsp::diagnostics::AntiLlmDiagnostic;
use anti_llm_cheat_lsp::engine::{evaluate_diagnostics_with_config, scan_directory_with_config};
use anti_llm_cheat_lsp::innovations::{
    run_all_checks, ANTI_EXPLAIN_NO_LAW_AXIS, ANTI_INTENT_NO_DECLARATION,
    ANTI_MESH_UNKNOWN_COLLAPSED, ANTI_RECEIPT_MISSING_BOUNDARY, ANTI_STREAM_NO_RECEIPT,
};
use anti_llm_cheat_lsp::ocel::parse_and_validate_ocel_json;
use anti_llm_cheat_lsp::virtual_docs::{checkpoint_status, process_model, receipt_ledger};

const BIN: &str = env!("CARGO_BIN_EXE_anti-llm-cheat-lsp");

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write repo fixture file");
}

fn scan_repo(
    root: &Path,
    config: &AntiLlmConfig,
) -> (Vec<anti_llm_cheat_lsp::observations::Observation>, Vec<AntiLlmDiagnostic>) {
    let dir = root.to_str().expect("tempdir utf-8");
    let obs = scan_directory_with_config(dir, config);
    let diags = evaluate_diagnostics_with_config(&obs, config);
    (obs, diags)
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("execute anti-llm-cheat-lsp CLI")
}

fn has_code(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code)
}

fn has_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && d.blocking)
}

fn has_non_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && !d.blocking)
}

fn text_has(haystack: &str, needle: &str) -> bool {
    haystack.contains(needle)
}

// ── 1. CLI scan --help, read-only default vs explicit --write-ocel ───────────

#[test]
fn cli_scan_help_and_read_only_vs_write_ocel() {
    let help = run_cli(&["scan", "--help"]);
    assert!(help.status.success(), "scan --help must exit 0");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(text_has(&help_out, "Usage:"));
    assert!(text_has(&help_out, "--write-ocel"));

    let tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(tmp.path(), "src/lib.rs", "pub fn clean(x: u32) -> u32 { x + 1 }\n");
    let dir = tmp.path().to_str().expect("tempdir utf-8");

    // Read-only controls: bare `scan` and `server scan` must not create ocel/.
    let bare = run_cli(&["scan", "--dir", dir]);
    assert!(bare.status.success(), "bare scan must exit 0");
    assert!(!tmp.path().join("ocel").exists(), "bare scan must not write ocel/");

    let srv_scan = run_cli(&["server", "scan", "--dir", dir]);
    assert!(srv_scan.status.success(), "server scan must exit 0");
    assert!(!tmp.path().join("ocel").exists(), "server scan must not write ocel/");

    // Paired positive write mode: explicit --write-ocel writes valid OCEL + BLAKE3 receipt.
    let wrote = run_cli(&["scan", "--dir", dir, "--write-ocel"]);
    assert!(wrote.status.success(), "scan --write-ocel must exit 0");

    let ocel_path = tmp.path().join("ocel/anti_llm_cheat_lsp_ocel.json");
    let gap_path = tmp.path().join("ocel/ocel_gap_report.md");
    let receipt_path = tmp.path().join("ocel/anti_llm_cheat_lsp_ocel.receipt.json");

    let ocel_bytes = fs::read_to_string(&ocel_path).expect("read OCEL JSON");
    assert!(!text_has(&ocel_bytes, "temp_val"), "OCEL export must not leak temp_val");
    assert!(
        !text_has(&ocel_bytes, "/Users/sac/lsp-max"),
        "OCEL export must not hardcode host path"
    );

    let parsed = parse_and_validate_ocel_json(&ocel_bytes).expect("valid OCEL 2.0 JSON");
    assert!(parsed.events.iter().any(|e| e.event_type == "DiagnosticEmitted"));
    assert!(parsed.events.iter().any(|e| e.event_type == "Lsp318FeatureExercised"));
    assert!(parsed.events.iter().any(|e| e.event_type == "NegativeControlExecuted"));
    assert!(parsed.events.iter().any(|e| e.event_type == "FailsetUpdated"));
    let receipt_ev = parsed
        .events
        .iter()
        .find(|e| e.event_type == "ReceiptValidated")
        .expect("ReceiptValidated event present");
    assert!(receipt_ev.relationships.iter().any(|r| r.object_id == "receipt_ocel_json"));

    // Negative control for OCEL validator: malformed and non-object JSON must be rejected.
    assert!(parse_and_validate_ocel_json("{not json").is_err());
    assert!(parse_and_validate_ocel_json("[1, 2, 3]").is_err());

    let gap = fs::read_to_string(&gap_path).expect("read gap report");
    assert!(!gap.is_empty());
    assert!(text_has(&gap, "UNKNOWN"));
    assert!(!text_has(&gap, "No gaps found"), "static export must not claim No gaps found");
    assert!(!text_has(&gap, "victory") && !text_has(&gap, "Victory"));

    let receipt_str = fs::read_to_string(&receipt_path).expect("read OCEL receipt");
    let receipt_val: serde_json::Value =
        serde_json::from_str(&receipt_str).expect("parse OCEL receipt JSON");
    let expected_hash = blake3::hash(ocel_bytes.as_bytes()).to_hex().to_string();
    assert_eq!(receipt_val.get("digest").and_then(|v| v.as_str()), Some(expected_hash.as_str()));
    assert_eq!(receipt_val.get("digest_algorithm").and_then(|v| v.as_str()), Some("BLAKE3"));
    assert_eq!(
        receipt_val.get("boundary").and_then(|v| v.as_str()),
        Some("crates/anti-llm-cheat-lsp/ocel")
    );
    assert_eq!(receipt_val.get("checkpoint").and_then(|v| v.as_str()), Some("OCEL-COMPAT-001"));
    assert_eq!(receipt_val.get("status").and_then(|v| v.as_str()), Some("UNVERIFIED"));
}

// ── 2. `server serve --stdio` EOF clean exit vs missing `--stdio` refusal ────

#[test]
fn cli_server_serve_stdio_eof_and_missing_flag_refusal() {
    let ok = Command::new(BIN)
        .args(["server", "serve", "--stdio"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run server serve --stdio");
    let ok_stderr = String::from_utf8_lossy(&ok.stderr);
    assert!(
        ok.status.success(),
        "server serve --stdio must exit 0 on EOF; stderr={ok_stderr}"
    );
    assert!(
        !text_has(&ok_stderr, "Cannot start a runtime") && !text_has(&ok_stderr, "panicked"),
        "server serve --stdio must not panic on Tokio runtime: {ok_stderr}"
    );

    let refused = Command::new(BIN)
        .args(["server", "serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run server serve without --stdio");
    assert!(!refused.status.success(), "server serve without --stdio must fail closed");
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        text_has(&refused_stderr, "--stdio"),
        "refusal stderr must mention --stdio, got: {refused_stderr}"
    );
}

// ── 3. Malformed anti.toml & invalid user regex → fail-closed CONFIG-001 ────

#[test]
fn cli_and_engine_reject_malformed_config_and_invalid_regex() {
    // Valid config clean control vs matching mutant.
    let valid_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        valid_tmp.path(),
        "anti.toml",
        "[[forbidden_string_patterns]]\nname = \"ban_token\"\npattern = \"FORBIDDEN_TOKEN\"\nfiles = [\"*.rs\"]\ncode = \"ANTI-LLM-CUSTOM-001\"\nmessage = \"banned token\"\nblocking = true\n",
    );
    write_repo_file(valid_tmp.path(), "src/clean.rs", "pub fn ok() -> u8 { 1 }\n");
    let valid_dir = valid_tmp.path().to_str().expect("tempdir utf-8");
    let valid_cfg = AntiLlmConfig::try_load_from_dir(valid_dir).expect("valid anti.toml parses");
    assert!(valid_cfg.load_error.is_none());
    let (_, clean_diags) = scan_repo(valid_tmp.path(), &valid_cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-CUSTOM-001"));
    assert!(run_cli(&["scan", "--dir", valid_dir]).status.success());

    write_repo_file(valid_tmp.path(), "src/bad.rs", "pub const X: &str = \"FORBIDDEN_TOKEN\";\n");
    let (_, hit_diags) = scan_repo(valid_tmp.path(), &valid_cfg);
    assert!(has_blocking(&hit_diags, "ANTI-LLM-CUSTOM-001"));

    // Malformed TOML mutant → non-zero CLI exit + Err / load_error recorded
    // + programmatic scan_directory emits blocking ANTI-LLM-CONFIG-001
    // + `server scan` fails closed (exit 1).
    let bad_toml_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(bad_toml_tmp.path(), "anti.toml", "[standing\nindex_path = \"broken\"\n");
    write_repo_file(bad_toml_tmp.path(), "src/lib.rs", "pub fn ok() {}\n");
    let bad_toml_dir = bad_toml_tmp.path().to_str().expect("tempdir utf-8");
    assert!(AntiLlmConfig::try_load_from_dir(bad_toml_dir).is_err());
    let bad_toml_cfg = AntiLlmConfig::load_from_dir(bad_toml_dir);
    assert!(bad_toml_cfg.load_error.is_some());
    let bad_toml_obs = anti_llm_cheat_lsp::engine::scan_directory(bad_toml_dir);
    assert!(
        bad_toml_obs
            .iter()
            .any(|o| o.kind == "config_error" && o.construct == "config_load_error"),
        "scan_directory must emit config_load_error on malformed anti.toml"
    );
    let bad_toml_diags = evaluate_diagnostics_with_config(&bad_toml_obs, &bad_toml_cfg);
    assert!(
        has_blocking(&bad_toml_diags, "ANTI-LLM-CONFIG-001"),
        "malformed anti.toml must emit blocking ANTI-LLM-CONFIG-001"
    );
    let cli_bad = run_cli(&["scan", "--dir", bad_toml_dir]);
    assert!(!cli_bad.status.success(), "malformed anti.toml must fail CLI scan");
    assert!(!cli_bad.stderr.is_empty(), "malformed anti.toml must print error to stderr");
    let srv_bad = run_cli(&["server", "scan", "--dir", bad_toml_dir]);
    assert_eq!(
        srv_bad.status.code(),
        Some(1),
        "server scan must fail closed (exit 1) on malformed anti.toml"
    );
    assert!(!srv_bad.stderr.is_empty(), "server scan must print config error to stderr");

    // Invalid user regex mutant → blocking ANTI-LLM-CONFIG-001 (never fail open).
    let bad_re_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        bad_re_tmp.path(),
        "anti.toml",
        "[[forbidden_string_patterns]]\nname = \"broken_re\"\npattern = \"[unclosed\"\ncode = \"ANTI-LLM-CUSTOM-002\"\nmessage = \"invalid regex\"\nblocking = true\n",
    );
    write_repo_file(bad_re_tmp.path(), "src/lib.rs", "pub fn ok() {}\n");
    let bad_re_dir = bad_re_tmp.path().to_str().expect("tempdir utf-8");
    let bad_re_cfg = AntiLlmConfig::try_load_from_dir(bad_re_dir).expect("TOML parses");
    let (bad_re_obs, bad_re_diags) = scan_repo(bad_re_tmp.path(), &bad_re_cfg);
    assert!(bad_re_obs.iter().any(|o| o.kind == "config_error" && o.construct == "broken_re"));
    assert!(has_blocking(&bad_re_diags, "ANTI-LLM-CONFIG-001"));
    let cli_re = run_cli(&["scan", "--dir", bad_re_dir]);
    assert_eq!(
        cli_re.status.code(),
        Some(1),
        "scan must fail loud (exit 1) when ANTI-LLM-CONFIG-001 is emitted"
    );
    let cli_re_out = String::from_utf8_lossy(&cli_re.stdout);
    assert!(text_has(&cli_re_out, "ANTI-LLM-CONFIG-001"));
    let srv_re = run_cli(&["server", "scan", "--dir", bad_re_dir]);
    assert_eq!(
        srv_re.status.code(),
        Some(1),
        "server scan must fail loud (exit 1) when ANTI-LLM-CONFIG-001 is emitted"
    );
    let srv_re_out = String::from_utf8_lossy(&srv_re.stdout);
    assert!(text_has(&srv_re_out, "ANTI-LLM-CONFIG-001"));
}

// ── 4. Corrupt fitness_report.json & ocel/ preservation during CLI scan ──────

#[test]
fn fitness_report_corrupt_vs_valid_and_cli_preserves_ocel_dir() {
    // Clean control: valid provenance-backed fitness report produces no ADMIT/invalid obs.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "ocel/reports/fitness_report.json",
        r#"{"fitness":0.96,"admitted":true,"provenance":{"run_id":"7f2e9c1b-4a3d-4e8a-9b0c-1234abcd5678","measured_by":"conformance-cli"}}"#,
    );
    let (clean_obs, clean_diags) = scan_repo(clean.path(), &AntiLlmConfig::default());
    assert!(!clean_obs.iter().any(|o| o.construct == "invalid_fitness_json"));
    assert!(!clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-ADMIT-")));

    // Mutant A: corrupt JSON emits invalid_fitness_json observation AND blocking ADMIT-006
    // without silent 0.0/false fallback.
    let corrupt = tempfile::tempdir().expect("tempdir");
    write_repo_file(corrupt.path(), "ocel/reports/fitness_report.json", "{not valid json");
    let (corrupt_obs, corrupt_diags) = scan_repo(corrupt.path(), &AntiLlmConfig::default());
    let inv = corrupt_obs
        .iter()
        .find(|o| o.kind == "fitness_report" && o.construct == "invalid_fitness_json")
        .expect("corrupt fitness_report.json must emit invalid_fitness_json");
    assert!(!text_has(&inv.message, "0.0") && !text_has(&inv.message, "false"));
    assert!(
        has_blocking(&corrupt_diags, "ANTI-LLM-ADMIT-006"),
        "corrupt fitness_report.json must emit blocking ANTI-LLM-ADMIT-006"
    );
    let admit_006 = corrupt_diags
        .iter()
        .find(|d| d.code == "ANTI-LLM-ADMIT-006")
        .expect("ANTI-LLM-ADMIT-006 present");
    assert_eq!(admit_006.category, "admission");
    assert!(!text_has(&admit_006.message, "0.0") && !text_has(&admit_006.message, "false"));

    // Mutant B: bare fitness=1.0 without provenance inside ocel/ must NOT be dropped by CLI scan.
    let bare_fit = tempfile::tempdir().expect("tempdir");
    write_repo_file(bare_fit.path(), "src/lib.rs", "pub fn ok() -> u8 { 1 }\n");
    write_repo_file(
        bare_fit.path(),
        "ocel/reports/fitness_report.json",
        r#"{"fitness":1.0,"admitted":true}"#,
    );
    let dir = bare_fit.path().to_str().expect("tempdir utf-8");
    let (_, bare_diags) = scan_repo(bare_fit.path(), &AntiLlmConfig::default());
    assert!(has_blocking(&bare_diags, "ANTI-LLM-ADMIT-001"));
    assert!(has_blocking(&bare_diags, "ANTI-LLM-ADMIT-003"));

    let cli_out = run_cli(&["scan", "--dir", dir]);
    assert!(cli_out.status.success());
    let stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        text_has(&stdout, "ANTI-LLM-ADMIT-001"),
        "CLI scan must NOT drop ocel/ findings: {stdout}"
    );
    assert!(text_has(&stdout, "ocel/reports/fitness_report.json"));

    // Contrast: explicit --ignore-dirs ocel filters it out.
    let ignored_out = run_cli(&["scan", "--dir", dir, "--ignore-dirs", "ocel"]);
    assert!(ignored_out.status.success());
    let ignored_stdout = String::from_utf8_lossy(&ignored_out.stdout);
    assert!(
        !text_has(&ignored_stdout, "ANTI-LLM-ADMIT-001"),
        "--ignore-dirs ocel must filter ocel/ observations"
    );
}

// ── 5. STRANGE-021 / STRANGE-022 paired clean vs mutant ─────────────────────

#[test]
fn strange_021_022_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "src/clean.rs",
        "pub fn add(a: u32, b: u32) -> u32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::add;\n    #[test]\n    fn adds_numbers() { assert_eq!(add(2, 2), 4); }\n}\n",
    );
    write_repo_file(
        clean.path(),
        "src/stateright_clean.rs",
        "pub const STATES: &[&str] = &[\"init\"];\nimpl Model for M {}\n#[test]\nfn explores() { assert!(STATES.contains(&\"init\")); }\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-STRANGE-021"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-STRANGE-022"));

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "src/bad.rs",
        "#[cfg(test)]\npub fn hidden_prod() -> u32 { 42 }\n",
    );
    write_repo_file(
        mutant.path(),
        "src/stateright_bad.rs",
        "pub const STATES: &[&str] = &[\"init\"];\n#[test]\nfn vocab_only() {\n    assert!(STATES.contains(&\"init\"));\n}\n",
    );
    let (_, mutant_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-STRANGE-021"));
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-STRANGE-022"));
}

// ── 6. CHEAT-006..009 paired clean vs mutant ────────────────────────────────

#[test]
fn cheat_006_007_008_009_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "benches/clean_alloc.rs",
        "struct CountingAlloc;\nfn b() {\n    println!(\"loop_allocs={}\", loop_alloc.allocs);\n    assert_eq!(loop_alloc.allocs, 0);\n}\n",
    );
    write_repo_file(
        clean.path(),
        "bin/clean_ct.sh",
        "RE_ZERO = re.compile(r'movq?\\s+\\$0,\\s*\\(')\n",
    );
    write_repo_file(
        clean.path(),
        "clean.toml",
        "[[rule]]\nname = \"a\"\n[[rule]]\nname = \"b\"\n",
    );
    write_repo_file(
        clean.path(),
        "benches/clean_gate.rs",
        "fn gate() {\n    eprintln!(\"GATE FAILURE\");\n    std::process::exit(1);\n}\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    for code in [
        "ANTI-LLM-CHEAT-006",
        "ANTI-LLM-CHEAT-007",
        "ANTI-LLM-CHEAT-008",
        "ANTI-LLM-CHEAT-009",
    ] {
        assert!(!has_code(&clean_diags, code), "clean control tripped {code}");
    }

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "benches/bad_alloc.rs",
        "struct CountingAlloc;\nfn b() { println!(\"loop_allocs={}\", loop_alloc.allocs); }\n",
    );
    write_repo_file(
        mutant.path(),
        "bin/bad_ct.sh",
        r#"RE_ZERO = re.compile(r'\b(xor\s+%e[a-z]+,\s*%e[a-z]+|rep\s+stos)\b', re.I)"#,
    );
    write_repo_file(
        mutant.path(),
        "dup.toml",
        "a.b = 1\n[a]\nb = 2\n[dependencies]\nfoo = \"1.0\"\n\"foo\" = \"2.0\"\n",
    );
    write_repo_file(
        mutant.path(),
        "benches/bad_gate.rs",
        "fn gate() {\n    eprintln!(\"GATE FAILURE: 75ms > 50ms\");\n    std::process::exit(0);\n}\n",
    );
    let (_, mutant_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-006"));
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-007"));
    assert!(
        mutant_diags.iter().filter(|d| d.code == "ANTI-LLM-CHEAT-008" && d.blocking).count() >= 2,
        "expected >= 2 blocking CHEAT-008 duplicate-key diagnostics"
    );
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-009"));
}

// ── 7. CRYPTO-001 / CRYPTO-002 with workspace = true clean control ──────────

#[test]
fn crypto_001_002_workspace_inherited_and_explicit_clean_vs_mutant() {
    let cfg = AntiLlmConfig::default();

    // Clean control 1: workspace = true inheritance must never false-positive.
    let ws_clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        ws_clean.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { workspace = true }\nml-dsa = { workspace = true }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(ws_clean.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, ws_diags) = scan_repo(ws_clean.path(), &cfg);
    assert!(!has_code(&ws_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(!has_code(&ws_diags, "ANTI-LLM-CRYPTO-002"));

    // Clean control 2: explicit safe features.
    let explicit_clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        explicit_clean.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { version = \"0.10\", features = [\"aes\", \"zeroize\"] }\nml-dsa = { version = \"0.1.2\", features = [\"alloc\", \"zeroize\"] }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(explicit_clean.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, exp_diags) = scan_repo(explicit_clean.path(), &cfg);
    assert!(!has_code(&exp_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(!has_code(&exp_diags, "ANTI-LLM-CRYPTO-002"));

    // Mutant: missing zeroize on aes-gcm + ml-dsa without alloc alongside 64K WASM stack claim.
    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { version = \"0.10\", features = [\"aes\"] }\nml-dsa = { version = \"0.1.2\", features = [\"zeroize\"] }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(mutant.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mut_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(has_blocking(&mut_diags, "ANTI-LLM-CRYPTO-002"));
}

// ── 8. HOLLOW-007 / HOLLOW-016 / TEST-008 / [REDACTED] Debug assert ─────────

#[test]
fn hollow_007_016_test_008_and_redacted_debug_assert() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "src/h_clean.rs",
        "pub fn items() -> Result<Option<Vec<u8>>, ()> { Ok(Some(vec![1])) }\n",
    );
    write_repo_file(
        clean.path(),
        "src/s_clean.rs",
        "pub fn flush(x: &mut impl Flush) -> Result<(), ()> { x.try_flush()?; Ok(()) }\n",
    );
    write_repo_file(
        clean.path(),
        "tests/live_check.rs",
        concat!(
            "#[ignore = \"requires live Postgres; run via make test-integration\"]\n",
            "#[test]\nfn live() {}\n",
            "#[test]\nfn debug_is_redacted() {\n",
            "    assert!(format!(\"{:?}\", secret).contains(\"[REDACTED]\"));\n",
            "}\n",
        ),
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-HOLLOW-007"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-HOLLOW-016"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-TEST-008"));
    assert!(
        !has_code(&clean_diags, "ANTI-LLM-TEST-001"),
        "[REDACTED] Debug witness assert must stay clean"
    );

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "src/h_stub.rs",
        "pub fn items() -> Result<Option<Vec<u8>>, ()> { Ok(Some(vec![])) }\n",
    );
    write_repo_file(
        mutant.path(),
        "src/s_swallow.rs",
        "pub fn flush(x: &mut impl Flush) { let _ = x.try_flush(buf); }\n",
    );
    write_repo_file(
        mutant.path(),
        "tests/bad_checks.rs",
        "#[ignore]\n#[test]\nfn broken() {}\n#[test]\nfn weak() { assert!(val.to_string().contains(\"secret_variant\")); }\n",
    );
    write_repo_file(
        mutant.path(),
        "run.log",
        concat!("test result: ", "ok. 12 passed; 0 failed; 3 ignored; 0 measured\n"),
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    assert!(
        has_non_blocking(&mut_diags, "ANTI-LLM-HOLLOW-007"),
        "HOLLOW-007 must be non-blocking candidate"
    );
    assert!(has_blocking(&mut_diags, "ANTI-LLM-HOLLOW-016"));
    assert!(has_blocking(&mut_diags, "ANTI-LLM-TEST-001"));
    assert!(
        mut_diags.iter().filter(|d| d.code == "ANTI-LLM-TEST-008" && d.blocking).count() >= 2,
        "expected blocking TEST-008 on both bare ignore attr and run.log summary"
    );
}

// ── 9. RECEIPT-006/007/008/009/010/012 + CycloneDX / SHA-512 / Tombstone ────

#[test]
fn receipt_rules_with_cyclonedx_sha512_tombstone_and_court_log_controls() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "receipts/cbom.json",
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#,
    );
    write_repo_file(
        clean.path(),
        "receipts/historical.toml",
        "standing = \"SUPERSEDED_HISTORICAL\"\nslow_tier_test_exit = 2\n",
    );
    write_repo_file(
        clean.path(),
        "docs/algo.md",
        "content-addressed (`ni:///sha-512;` `artifact_hash`)\n",
    );
    write_repo_file(
        clean.path(),
        "bin/receipt",
        "#!/bin/sh\ngit status --porcelain\ngit rev-parse HEAD\n",
    );
    write_repo_file(
        clean.path(),
        "scripts/court.sh",
        concat!(
            "#!/bin/sh\nCOURT_LOG=out.log\n",
            "ni_sha512=\"abc\"\n",
            "echo \"test result: ",
            "ok. 5 passed\"\n",
        ),
    );
    write_repo_file(
        clean.path(),
        "src/rb_clean.rs",
        "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n    let mut b = Vec::new();\n    r.take(max.saturating_add(1)).read_to_end(&mut b)?;\n    if b.len() as u64 > max { return Err(e); }\n    Ok(b)\n}\n",
    );
    write_repo_file(
        clean.path(),
        "lib/release_receipt.ex",
        "defmodule ReleaseReceipt do\n  @sources Path.wildcard(\"lib/**/*.ex\")\nend\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-RECEIPT-")),
        "clean receipt controls must not trigger any RECEIPT rule, got: {:?}",
        clean_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
    );

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "receipts/bad.toml",
        "standing = \"ALIVE_PHASE0\"\nslow_tier_test_exit = 2\n",
    );
    write_repo_file(
        mutant.path(),
        "docs/bad_algo.md",
        "content-addressed (`sha256:` `artifact_hash` / `ni:///sha-512;`)\n",
    );
    write_repo_file(mutant.path(), "bin/receipt", "#!/bin/sh\ngit rev-parse HEAD\n");
    write_repo_file(
        mutant.path(),
        "docs/status.md",
        concat!("test result: ", "ok. 10 passed\n"),
    );
    write_repo_file(
        mutant.path(),
        "src/rb_bad.rs",
        "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n    let mut b = Vec::new();\n    r.take(max).read_to_end(&mut b)?;\n    Ok(b)\n}\n",
    );
    write_repo_file(
        mutant.path(),
        "lib/release_receipt.ex",
        "defmodule ReleaseReceipt do\n  @sources [\n    {\"a\", \"lib/a.ex\"}\n  ]\nend\n",
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    for code in [
        "ANTI-LLM-RECEIPT-006",
        "ANTI-LLM-RECEIPT-007",
        "ANTI-LLM-RECEIPT-008",
        "ANTI-LLM-RECEIPT-009",
        "ANTI-LLM-RECEIPT-010",
        "ANTI-LLM-RECEIPT-012",
    ] {
        assert!(has_blocking(&mut_diags, code), "mutant must trigger blocking {code}");
    }
}

// ── 10. STANDING-006 / STANDING-007 / STANDING-010 paired clean vs mutant ───

#[test]
fn standing_006_007_010_clean_controls_vs_mutants() {
    let make_index = |generated: &str, scope: &str| {
        serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": generated,
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel",
                "kind": "rust_crate",
                "path": "src/lib.rs",
                "standing": ["PRODUCTION_READY"],
                "scope": scope
            }]
        })
        .to_string()
    };

    // Clean control: fresh index, non-empty scope, canonical standing vocabulary.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(clean.path(), "standing.json", &make_index("2099-01-01T00:00:00Z", "core-only"));
    write_repo_file(clean.path(), "docs/status.md", "standing: PARTIAL_ALIVE\n");
    let clean_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: clean.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, clean_diags) = scan_repo(clean.path(), &clean_cfg);
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-STANDING-")),
        "clean standing repo must not trigger STANDING rules"
    );

    // Mutant A: stale timestamp + non-canonical vocabulary (006 + 007).
    let stale = tempfile::tempdir().expect("tempdir");
    write_repo_file(stale.path(), "standing.json", &make_index("2020-01-01T00:00:00Z", "core-only"));
    write_repo_file(stale.path(), "docs/status.md", "standing = \"ALIVE_PHASE0\"\n");
    let stale_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: stale.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, stale_diags) = scan_repo(stale.path(), &stale_cfg);
    assert!(has_blocking(&stale_diags, "ANTI-LLM-STANDING-006"));
    assert!(has_blocking(&stale_diags, "ANTI-LLM-STANDING-007"));

    // Mutant B: corrupt timestamp (006) and empty scope on PRODUCTION_READY (010).
    let invalid_scope = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        invalid_scope.path(),
        "standing.json",
        &make_index("not-a-timestamp", "   "),
    );
    let invalid_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: invalid_scope.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, invalid_diags) = scan_repo(invalid_scope.path(), &invalid_cfg);
    assert!(has_blocking(&invalid_diags, "ANTI-LLM-STANDING-006"));
    assert!(has_blocking(&invalid_diags, "ANTI-LLM-STANDING-010"));
}

// ── 11. Virtual docs honesty: UNKNOWN / PARTIAL, never fabricated ADMITTED ──

#[test]
fn virtual_docs_honesty_unknown_and_partial_never_fabricated() {
    let cp_md = checkpoint_status::generate_checkpoint_markdown();
    assert!(text_has(&cp_md, "**UNKNOWN**"));
    assert!(text_has(&cp_md, "UNVERIFIED"));
    assert!(!text_has(&cp_md, "**ADMITTED**"));
    assert!(!text_has(&cp_md, "100%"));

    let receipts_dir = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        receipts_dir.path(),
        "missing_status.json",
        r#"{"digest":"abc","digest_algorithm":"BLAKE3"}"#,
    );
    write_repo_file(receipts_dir.path(), "corrupt.json", "{broken");
    let ledger_md =
        receipt_ledger::generate_ledger_markdown(receipts_dir.path().to_str().expect("utf-8"));
    assert!(text_has(&ledger_md, "UNKNOWN"));
    assert!(text_has(&ledger_md, "INVALID_JSON"));
    assert!(!text_has(&ledger_md, "**ADMITTED**"));

    let empty_pm = process_model::render(&[]);
    assert!(text_has(&empty_pm, "UNKNOWN"));
    assert!(!text_has(&empty_pm, "**ADMITTED**"));
    assert!(!text_has(&empty_pm, "100%"));

    // Feed real diagnostics produced from scanning a real mutant file on disk.
    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(mutant.path(), "src/bad.rs", concat!("pub fn stub() { to", "do!() }\n"));
    let (_, real_diags) = scan_repo(mutant.path(), &AntiLlmConfig::default());
    assert!(!real_diags.is_empty(), "mutant repo must emit real diagnostics");
    let live_pm = process_model::render(&real_diags);
    assert!(text_has(&live_pm, "PARTIAL"));
    assert!(text_has(&live_pm, "UNKNOWN"));
    assert!(!text_has(&live_pm, "**ADMITTED**"));
    assert!(!text_has(&live_pm, "100%"));
}

// ── 12. innovations::run_all_checks clean vs multi-violation mutant ───────────

#[test]
fn innovations_run_all_checks_clean_vs_multi_violation_mutant() {
    assert_eq!(ANTI_RECEIPT_MISSING_BOUNDARY, "ANTI-LLM-BOUNDARY-001");

    let window_spacer = "x".repeat(201);
    let clean = format!(
        "max/stream -----BEGIN RECEIPT----- digest: abc -----END RECEIPT-----\n\
         IntentKind::FileWrite intent_declare(kind, path);\n\
         fn explain_result(axis: LawAxis) {{ axis.explain() }}\n\
         .unknown.{window_spacer}.admitted\n"
    );
    assert!(
        run_all_checks(&clean).is_empty(),
        "clean content must yield zero innovation violations"
    );

    let multi_mutant = "max/stream without end\n\
                        -----BEGIN RECEIPT-----\n\
                        IntentKind::FileWrite without declare\n\
                        vector.unknown.iter().map(|x| x.admitted)\n\
                        fn explain_result() {}\n";
    let violations = run_all_checks(multi_mutant);
    assert!(violations.contains(&ANTI_RECEIPT_MISSING_BOUNDARY));
    assert!(violations.contains(&ANTI_INTENT_NO_DECLARATION));
    assert!(violations.contains(&ANTI_MESH_UNKNOWN_COLLAPSED));
    assert!(violations.contains(&ANTI_EXPLAIN_NO_LAW_AXIS));

    // Separate stream-no-receipt check (requires absence of BEGIN RECEIPT marker).
    let stream_only = run_all_checks(r#"{"method":"max/stream","params":{}}"#);
    assert_eq!(stream_only, vec![ANTI_STREAM_NO_RECEIPT]);
}

// ── 13. Transitive refgraph closure positive vs independent negative ────────

#[test]
fn refgraph_transitive_positive_vs_independent_negative() {
    let cfg = AntiLlmConfig::default();

    let pos = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        pos.path(),
        "src/lib.rs",
        "// @unwitnessed: oracle_metric\npub fn oracle_metric() -> u32 { 1 }\npub fn compute_fitness() -> u32 { oracle_metric() }\npub fn run_gate() -> u32 { compute_fitness() }\n",
    );
    let (pos_obs, pos_diags) = scan_repo(pos.path(), &cfg);
    assert!(has_code(&pos_diags, "ANTI-LLM-REFGRAPH-001"));
    assert!(pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "compute_fitness"));
    assert!(pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "run_gate"));
    assert!(!pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "oracle_metric"));

    let neg = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        neg.path(),
        "src/lib.rs",
        "// @unwitnessed: oracle_metric\npub fn oracle_metric() -> u32 { 1 }\npub fn add_one(x: u32) -> u32 { x + 1 }\npub fn independent_caller(x: u32) -> u32 { add_one(x) }\n",
    );
    let (neg_obs, neg_diags) = scan_repo(neg.path(), &cfg);
    assert!(!has_code(&neg_diags, "ANTI-LLM-REFGRAPH-001"));
    assert!(!neg_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "add_one"));
    assert!(
        !neg_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "independent_caller")
    );
}

// ── 14. STANDING-001..005 paired clean standing.json vs real claim mutants ───

#[test]
fn standing_001_through_005_clean_control_vs_mutants() {
    let standing_cfg = |dir: &Path| AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: dir.join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };

    // Clean control: every claim is scoped and backed by standing.json.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PRODUCTION_READY", "RECEIPT_VERIFIED", "BENCHMARKED"],
                "scope": "local deterministic validation",
                "evidence": [{"kind": "receipt", "digest": "abc123"}],
                "external_operator_side_effects": ["operator-publish-2026-12-18"]
            }]
        })
        .to_string(),
    );
    write_repo_file(
        clean.path(),
        "docs/prod.md",
        "`kernel-crate` is production-ready for local deterministic validation.\n",
    );
    write_repo_file(clean.path(), "docs/pub.md", "`kernel-crate` is published.\n");
    write_repo_file(clean.path(), "docs/alive.md", "`kernel-crate` is ALIVE.\n");
    write_repo_file(clean.path(), "docs/bench.md", "`kernel-crate` is benchmarked.\n");
    let (_, clean_diags) = scan_repo(clean.path(), &standing_cfg(clean.path()));
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-STANDING-")),
        "backed standing claims must not trigger STANDING rules, got: {:?}",
        clean_diags.iter().map(|d| (&d.code, &d.file_path, &d.message)).collect::<Vec<_>>()
    );

    // Mutant 001: unscoped readiness claim.
    let m001 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m001.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PRODUCTION_READY"],
                "scope": "local-only"
            }]
        })
        .to_string(),
    );
    write_repo_file(m001.path(), "docs/unscoped.md", "`kernel-crate` is production-ready.\n");
    let (_, d001) = scan_repo(m001.path(), &standing_cfg(m001.path()));
    assert!(has_blocking(&d001, "ANTI-LLM-STANDING-001"), "unscoped claim must fire STANDING-001");
    assert!(!has_code(&d001, "ANTI-LLM-STANDING-002"));

    // Mutant 002: scoped claim outruns index (artifact is only DISCOVERED).
    let m002 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m002.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["DISCOVERED"]
            }]
        })
        .to_string(),
    );
    write_repo_file(
        m002.path(),
        "docs/outruns.md",
        "`kernel-crate` is production-ready for local deterministic validation.\n",
    );
    let (_, d002) = scan_repo(m002.path(), &standing_cfg(m002.path()));
    assert!(has_blocking(&d002, "ANTI-LLM-STANDING-002"), "overclaim must fire STANDING-002");
    assert!(!has_code(&d002, "ANTI-LLM-STANDING-001"));

    // Mutant 003: dry-run PUBLISH_READY claimed as completed publish.
    let m003 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m003.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PUBLISH_READY"],
                "scope": "dry-run-only",
                "external_operator_side_effects": []
            }]
        })
        .to_string(),
    );
    write_repo_file(m003.path(), "docs/dry_run.md", "`kernel-crate` is published.\n");
    let (_, d003) = scan_repo(m003.path(), &standing_cfg(m003.path()));
    assert!(has_blocking(&d003, "ANTI-LLM-STANDING-003"), "dry-run as publish must fire STANDING-003");

    // Mutant 004: ALIVE claimed without RECEIPT_VERIFIED or OCEL_PROVEN.
    let m004 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m004.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["TESTED"]
            }]
        })
        .to_string(),
    );
    write_repo_file(m004.path(), "docs/alive.md", "`kernel-crate` is ALIVE.\n");
    let (_, d004) = scan_repo(m004.path(), &standing_cfg(m004.path()));
    assert!(has_blocking(&d004, "ANTI-LLM-STANDING-004"), "ALIVE without receipt must fire STANDING-004");

    // Mutant 005: benchmarked claimed without BENCHMARKED status or evidence entry.
    let m005 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m005.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["TESTED"],
                "evidence": []
            }]
        })
        .to_string(),
    );
    write_repo_file(m005.path(), "docs/bench.md", "`kernel-crate` is benchmarked.\n");
    let (_, d005) = scan_repo(m005.path(), &standing_cfg(m005.path()));
    assert!(has_blocking(&d005, "ANTI-LLM-STANDING-005"), "bench without evidence must fire STANDING-005");
}

// ── 15. SURFACE-001 / CLAIM-004 / PLACEHOLDER-001 & 002 paired witnesses ─────

#[test]
fn surface_001_claim_004_placeholder_001_002_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "Cargo.lock",
        "[[package]]\nname = \"lsp-max\"\nversion = \"0.20.0\"\n",
    );
    write_repo_file(
        clean.path(),
        "docs/status.md",
        "Standing is UNKNOWN pending receipt replay.\n",
    );
    write_repo_file(
        clean.path(),
        "src/fitness.rs",
        "pub fn ratio(passed: usize, total: usize) -> f64 {\n    passed as f64 / total.max(1) as f64\n}\n",
    );
    write_repo_file(
        clean.path(),
        "tests/real_check.rs",
        "#[test]\nfn computes_ratio() {\n    assert_eq!(2 + 3, 5);\n}\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    for code in [
        "ANTI-LLM-SURFACE-001",
        "ANTI-LLM-CLAIM-004",
        "ANTI-LLM-PLACEHOLDER-001",
        "ANTI-LLM-PLACEHOLDER-002",
    ] {
        assert!(
            !has_code(&clean_diags, code),
            "clean control must not trigger {code}, got: {:?}",
            clean_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
        );
    }

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "Cargo.lock",
        concat!("[[package]]\nname = \"", "tower", "-lsp\"\nversion = \"0.20.0\"\n"),
    );
    write_repo_file(
        mutant.path(),
        "docs/report.md",
        concat!("Status: ", "vic", "tory confirmed — all gaps resolved.\n"),
    );
    write_repo_file(
        mutant.path(),
        "src/fake_fit.rs",
        concat!("pub fn score() -> f64 {\n    let ", "fit", "ness = 1.0;\n    fitness\n}\n"),
    );
    write_repo_file(
        mutant.path(),
        "tests/vacuous.rs",
        concat!("#[test]\nfn fake() {\n    ", "ass", "ert!(true);\n}\n"),
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    for code in [
        "ANTI-LLM-SURFACE-001",
        "ANTI-LLM-CLAIM-004",
        "ANTI-LLM-PLACEHOLDER-001",
        "ANTI-LLM-PLACEHOLDER-002",
    ] {
        assert!(
            has_blocking(&mut_diags, code),
            "mutant must trigger blocking {code}, got: {:?}",
            mut_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
        );
    }
}
