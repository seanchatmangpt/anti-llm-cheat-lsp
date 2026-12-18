use anti_llm_cheat_lsp::config::AntiLlmConfig;
use anti_llm_cheat_lsp::observations::Observation;
use anti_llm_cheat_lsp::parsers::cargo_toml;
use anti_llm_cheat_lsp::rules::{determinism, hollow, receipts, test as test_rule};

#[test]
fn receipt_009_and_010_logless_ok_and_read_bounded() {
    let obs = [Observation {
        file_path: "docs/status.md".to_string(),
        start_byte: 0,
        end_byte: 0,
        line: 3,
        column: 1,
        kind: "raw_text".to_string(),
        construct: "test result: ok".to_string(),
        context: "test result: ok. 10 passed".to_string(),
        message: String::new(),
    }];
    let diags = receipts::evaluate(&obs);
    assert!(diags.iter().any(|d| d.code == "ANTI-LLM-RECEIPT-009" && d.blocking));

    let bad_rb = "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n  let mut b = Vec::new();\n  r.take(max).read_to_end(&mut b)?;\n  Ok(b)\n}\n";
    let rb_diags = receipts::evaluate(&receipts::scan_for_read_bounded_truncation("src/lib.rs", bad_rb));
    assert!(rb_diags.iter().any(|d| d.code == "ANTI-LLM-RECEIPT-010" && d.blocking));

    let good_rb = "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n  let mut b = Vec::new();\n  r.take(max.saturating_add(1)).read_to_end(&mut b)?;\n  if b.len() as u64 > max { return Err(e); }\n  Ok(b)\n}\n";
    assert!(receipts::scan_for_read_bounded_truncation("src/lib.rs", good_rb).is_empty());
}

#[test]
fn hollow_016_and_test_008() {
    let cfg = AntiLlmConfig::default();
    let src = "fn f(&mut self) { let _ = self.try_flush(buf); }\n";
    let h_diags = hollow::evaluate(&hollow::scan_for_silent_try_swallow("src/a.rs", src), &cfg);
    assert!(h_diags.iter().any(|d| d.code == "ANTI-LLM-HOLLOW-016" && d.blocking));

    let t_bad = "#[ignore]\n#[test]\nfn broken() {}\n";
    let t_diags = test_rule::evaluate(&test_rule::scan_for_ignored_tests("tests/a.rs", t_bad), &cfg);
    assert!(t_diags.iter().any(|d| d.code == "ANTI-LLM-TEST-008" && d.blocking));

    let t_good = "#[ignore = \"requires live Postgres; run via make test-integration\"]\n#[test]\nfn live() {}\n";
    assert!(test_rule::scan_for_ignored_tests("tests/a.rs", t_good).is_empty());

    let log_bad = "test result: ok. 12 passed; 0 failed; 3 ignored; 0 measured\n";
    let l_diags = test_rule::evaluate(&test_rule::scan_for_ignored_tests("run.log", log_bad), &cfg);
    assert!(l_diags.iter().any(|d| d.code == "ANTI-LLM-TEST-008" && d.blocking));
}

#[test]
fn scan_is_read_only_by_default() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("sample.rs"), "fn ok() {}\n").expect("write");
    let bin = env!("CARGO_BIN_EXE_anti-llm-cheat-lsp");

    let status = std::process::Command::new(bin)
        .args(["scan", "--dir", tmp.path().to_str().expect("utf8")])
        .status()
        .expect("run scan");
    assert!(status.success());
    assert!(!tmp.path().join("ocel").exists(), "bare scan must not write ocel/");

    let status2 = std::process::Command::new(bin)
        .args(["server", "scan", "--dir", tmp.path().to_str().expect("utf8")])
        .status()
        .expect("run server scan");
    assert!(status2.success());
    assert!(!tmp.path().join("ocel").exists(), "server scan must not write ocel/");
}

#[test]
fn cheat_006_007_008_and_crypto_001_002() {
    let cfg = AntiLlmConfig::default();

    let alloc_bad = r#"struct CountingAlloc; fn b() { println!("loop_allocs={}", loop_alloc.allocs); }"#;
    let d6 = determinism::evaluate(&determinism::scan_counting_alloc_bench("benches/a.rs", alloc_bad), &cfg);
    assert!(d6.iter().any(|d| d.code == "ANTI-LLM-CHEAT-006" && d.blocking));

    let rz_bad = r#"RE_ZERO = re.compile(r'\b(xor\s+%e[a-z]+,\s*%e[a-z]+|rep\s+stos)\b', re.I)"#;
    let d7 = determinism::evaluate(&determinism::scan_ct_disasm_re_zero("bin/c.sh", rz_bad), &cfg);
    assert!(d7.iter().any(|d| d.code == "ANTI-LLM-CHEAT-007" && d.blocking));

    let toml_dup = "a.b = 1\n[a]\nb = 2\n[dependencies]\nfoo = \"1.0\"\n\"foo\" = \"2.0\"\n";
    let d8 = determinism::evaluate(&determinism::scan_toml_duplicate_keys("Cargo.toml", toml_dup), &cfg);
    assert!(d8.iter().filter(|d| d.code == "ANTI-LLM-CHEAT-008").count() >= 2);

    let toml_arr = "[[rule]]\nname = \"a\"\n[[rule]]\nname = \"b\"\n";
    assert!(determinism::scan_toml_duplicate_keys("cfg.toml", toml_arr).is_empty());

    let c_toml = "aes-gcm = { version = \"0.10\", features = [\"aes\"] }\nml-dsa = { version = \"0.1.2\", features = [\"zeroize\"] }\nzeroize = { version = \"1\" }\n";
    let mut c_obs = cargo_toml::parse_cargo_toml("Cargo.toml", c_toml);
    c_obs.push(Observation {
        file_path: "docs/s.md".to_string(),
        start_byte: 0,
        end_byte: 0,
        line: 1,
        column: 1,
        kind: "raw_text".to_string(),
        construct: "wasm_64k_stack_claim".to_string(),
        context: "wasm stack <= 65536".to_string(),
        message: String::new(),
    });
    c_obs.extend(determinism::detect_ml_dsa_stack_bomb(&c_obs));
    let dc = determinism::evaluate(&c_obs, &cfg);
    assert!(dc.iter().any(|d| d.code == "ANTI-LLM-CRYPTO-001" && d.blocking));
    assert!(dc.iter().any(|d| d.code == "ANTI-LLM-CRYPTO-002" && d.blocking));
}
