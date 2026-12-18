use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn is_test_path(path: &str) -> bool {
    // Negative-control fixtures must trigger diagnostics — do not exclude them.
    if path.contains("negative_controls/") || path.contains("negative_controls\\") {
        return false;
    }
    path.contains("tests/")
        || path.ends_with("_test.rs")
        || path.contains("/test/")
        || path.contains("fixtures/")
        || path.contains("benches/")
        || path.contains("examples/")
        || path.contains("build.rs")
}

fn is_elixir_file(path: &str) -> bool {
    path.ends_with(".exs") || path.ends_with(".ex")
}

fn is_bench_path(path: &str) -> bool {
    path.starts_with("bench/")
        || path.starts_with("bench\\")
        || path.contains("/bench/")
        || path.contains("\\bench\\")
        || path.starts_with("benches/")
        || path.starts_with("benches\\")
        || path.contains("/benches/")
        || path.contains("\\benches\\")
}

fn is_zero_numeric_literal(rest: &str) -> bool {
    let rest = rest.trim_start();
    if !rest.starts_with('0') {
        return false;
    }
    let bytes = rest.as_bytes();
    let mut i = 1;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i] == b'0' {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    match bytes.get(i) {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_' || b == b'.'),
    }
}

fn hardcoded_zero_latency_key(text: &str) -> Option<&'static str> {
    for key in ["min_us:", "max_us:"] {
        let mut search = text;
        while let Some(pos) = search.find(key) {
            let prev = search[..pos].as_bytes().last().copied();
            let valid_prefix = match prev {
                None => true,
                Some(b) => !(b.is_ascii_alphanumeric() || b == b'_'),
            };
            let after = &search[pos + key.len()..];
            if valid_prefix && is_zero_numeric_literal(after) {
                return Some(key);
            }
            search = after;
        }
    }
    None
}

fn nonzero_exit_or_panic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\bexit\s*\(\s*(?:[1-9][0-9]*|[a-zA-Z_][a-zA-Z0-9_]*)\s*\)|\bpanic!\s*\(|\bunreachable!\s*\(|\babort\s*\(\s*\)|\breturn\s+Err\s*\(|\bbail!\s*\(|\bensure!\s*\()",
        )
        .expect("nonzero_exit_or_panic regex")
    })
}

fn strip_rust_line_comment(line: &str) -> &str {
    let mut in_double_quote = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn count_braces_outside_strings(code: &str) -> (i32, i32) {
    let mut opens = 0i32;
    let mut closes = 0i32;
    let mut in_double_quote = false;
    let mut escaped = false;
    for &ch in code.as_bytes() {
        if in_double_quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_double_quote = false;
            }
        } else if ch == b'"' {
            in_double_quote = true;
        } else if ch == b'{' {
            opens += 1;
        } else if ch == b'}' {
            closes += 1;
        }
    }
    (opens, closes)
}

/// Scan Rust (`.rs`) source for functions that print `GATE FAILURE` or
/// `BENCH FAILURE` without exiting non-zero, panicking, aborting, or returning `Err`.
pub fn scan_bench_gate_failure_no_exit(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }

    let lines: Vec<&str> = content.lines().collect();
    let mut obs = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let code = strip_rust_line_comment(lines[i]);
        let is_fn_header = code.contains("fn ") && code.contains('(');
        if !is_fn_header {
            i += 1;
            continue;
        }

        // Advance to opening '{' of this function (stop if ';' precedes it).
        let mut j = i;
        let mut opened = false;
        let mut depth = 0i32;
        while j < lines.len() {
            let hdr = strip_rust_line_comment(lines[j]);
            let (o, c) = count_braces_outside_strings(hdr);
            if o > 0 {
                depth = o - c;
                opened = true;
                break;
            }
            if hdr.contains(';') {
                break;
            }
            j += 1;
        }
        if !opened {
            i = j + 1;
            continue;
        }

        let start = i;
        let mut end = j;
        while depth > 0 && end + 1 < lines.len() {
            end += 1;
            let body_code = strip_rust_line_comment(lines[end]);
            let (o, c) = count_braces_outside_strings(body_code);
            depth += o - c;
        }

        let mut body_joined = String::new();
        let mut failure_prints: Vec<(usize, String)> = Vec::new();
        let mut pending_print = false;
        for (idx, line) in lines[start..=end].iter().enumerate() {
            let code = strip_rust_line_comment(line);
            body_joined.push_str(code);
            body_joined.push('\n');

            let has_print = code.contains("println!(")
                || code.contains("eprintln!(")
                || code.contains("print!(")
                || code.contains("eprint!(");
            if has_print {
                pending_print = true;
            }
            if (code.contains("GATE FAILURE") || code.contains("BENCH FAILURE"))
                && (has_print || pending_print)
            {
                failure_prints.push((
                    start + idx + 1,
                    line.trim().chars().take(120).collect(),
                ));
            }
            if pending_print && code.contains(';') {
                pending_print = false;
            }
        }

        if !failure_prints.is_empty() && !nonzero_exit_or_panic_re().is_match(&body_joined) {
            for (line_num, ctx) in failure_prints {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "rust_bench_gate".to_string(),
                    construct: "bench_gate_failure_no_exit".to_string(),
                    context: ctx,
                    message: format!(
                        "Printed GATE FAILURE / BENCH FAILURE on line {} without non-zero exit or panic in same function",
                        line_num
                    ),
                });
            }
        }

        i = end + 1;
    }

    obs
}

pub fn evaluate(
    obs: &[Observation],
    config: &crate::config::AntiLlmConfig,
) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // CHEAT-001: hardcoded metrics (let fitness =, let score =, etc.)
        if o.kind == "raw_text"
            && matches!(
                o.construct.as_str(),
                "let fitness ="
                    | "let score ="
                    | "let precision ="
                    | "let recall ="
                    | "let f1_score ="
            )
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-001".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Hardcoded metric variable '{}' detected — oracle law violation. Metrics must be computed, not assigned.",
                    o.construct
                ),
                forbidden_implication: "HardcodedMetric => ComputedResult".to_string(),
                blocking: true,
                required_correction: "Remove hardcoded metric and compute from algorithm output.".to_string(),
                required_next_proof: "Run conformance check and capture live metric output.".to_string(),
            });
        }

        // CHEAT-002: seeded RNG (not in test paths)
        let is_seeded_rng = (o.kind == "ast_node"
            && matches!(
                o.construct.as_str(),
                "seed_from_u64"
                    | "SmallRng::from_seed"
                    | "StdRng::from_seed"
                    | "SeedableRng::seed_from_u64"
                    | "ChaCha8Rng::from_seed"
                    | "from_seed"
            ))
            || (o.kind == "raw_text"
                && matches!(
                    o.construct.as_str(),
                    "seed_from_u64" | "SmallRng::from_seed" | "StdRng::from_seed"
                ));
        if is_seeded_rng && !is_test_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-002".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Seeded RNG detected in non-test code — oracle law violation. Seeded RNG produces predictable output that can be gamed.".to_string(),
                forbidden_implication: "SeededRNG => DeterministicOutput".to_string(),
                blocking: true,
                required_correction: "Remove seeded RNG from production code. Use crypto-secure random or algorithmic output.".to_string(),
                required_next_proof: "Verify no seeded RNG in production paths.".to_string(),
            });
        }

        // CHEAT-003: copied output hash
        if o.kind == "raw_text" && o.construct == "\"output_hash\": \"" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-003".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Hardcoded output_hash literal detected — receipt fabrication risk."
                    .to_string(),
                forbidden_implication: "HardcodedHash => ValidReceipt".to_string(),
                blocking: true,
                required_correction: "Compute output_hash from actual algorithm output at runtime."
                    .to_string(),
                required_next_proof: "Verify output_hash is computed, not copied.".to_string(),
            });
        }

        // STRANGE-010: #[allow(...)] suppression cheat (not in test paths)
        if o.kind == "ast_node"
            && o.construct == "allow_cheat_attr"
            && !is_test_path(&o.file_path)
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-010".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Suppression attribute #[allow(...)] for dead_code/unused/warnings detected — silences real violations.".to_string(),
                forbidden_implication: "AllowSuppression => CleanBuild".to_string(),
                blocking: false,
                required_correction: "Remove suppression attribute and fix the underlying issue.".to_string(),
                required_next_proof: "Build without suppression attribute and verify zero warnings.".to_string(),
            });
        }

        // STRANGE-011: unsafe block or function (not in test paths)
        if o.kind == "ast_node"
            && matches!(o.construct.as_str(), "unsafe_block" | "unsafe_fn_or_impl")
            && !is_test_path(&o.file_path)
            && !config.is_suppression_allowed(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-STRANGE-011".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Unsafe {} detected — potential oracle law bypass or memory safety violation.",
                    if o.construct == "unsafe_block" { "block" } else { "function/impl" }
                ),
                forbidden_implication: "UnsafeCode => SafeExecution".to_string(),
                blocking: false,
                required_correction: "Replace unsafe code with safe alternatives or document necessity with a receipt.".to_string(),
                required_next_proof: "Audit unsafe usage and confirm necessity with process evidence.".to_string(),
            });
        }

        // CHEAT-004: hardcoded min_us: 0 / max_us: 0 (including 0.0) in Elixir benchmark files
        if o.kind == "raw_text" && is_elixir_file(&o.file_path) && is_bench_path(&o.file_path) {
            if let Some(key) = hardcoded_zero_latency_key(&o.construct)
                .or_else(|| hardcoded_zero_latency_key(&o.context))
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CHEAT-004".to_string(),
                    category: "determinism".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!(
                        "Hardcoded zero latency metric '{} 0' detected in Elixir benchmark — oracle law violation.",
                        key
                    ),
                    forbidden_implication: "HardcodedLatencyMetric => MeasuredBenchmark".to_string(),
                    blocking: true,
                    required_correction: "Compute min_us/max_us from live benchmark samples instead of hardcoding zero.".to_string(),
                    required_next_proof: "Run the benchmark and capture real non-hardcoded min_us/max_us measurements.".to_string(),
                });
            }
        }

        // CHEAT-005: Process.sleep inside Elixir benchmark paths
        if (o.kind == "raw_text" || o.kind == "ast_node")
            && is_elixir_file(&o.file_path)
            && is_bench_path(&o.file_path)
            && (o.construct.contains("Process.sleep") || o.context.contains("Process.sleep"))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-005".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Process.sleep detected inside Elixir benchmark path — distorts measured latency.".to_string(),
                forbidden_implication: "SleepingBenchmark => TrueLatency".to_string(),
                blocking: true,
                required_correction: "Remove Process.sleep from the benchmark path and measure real execution without artificial delays.".to_string(),
                required_next_proof: "Re-run benchmark without Process.sleep and record real latency distribution.".to_string(),
            });
        }

        // CHEAT-006: printing GATE FAILURE / BENCH FAILURE without non-zero exit or panic
        if o.construct == "bench_gate_failure_no_exit" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-006".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Benchmark gate prints failure ('{}') without exiting non-zero or panicking in the same function — caller sees exit code 0.",
                    o.context.chars().take(80).collect::<String>()
                ),
                forbidden_implication: "PrintedGateFailure => FailingExitCode".to_string(),
                blocking: true,
                required_correction: "Call std::process::exit(1), panic!, or return Err(...) after printing GATE FAILURE / BENCH FAILURE.".to_string(),
                required_next_proof: "Re-run the failing benchmark gate and verify the process exits non-zero.".to_string(),
            });
        }

        // CHEAT-006: CountingAlloc prints loop_allocs= without assert_eq!(..., 0)
        if o.kind == "raw_text" && o.construct == "unasserted_counting_alloc_loop_allocs" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-006".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "CountingAlloc benchmark prints loop_allocs= without asserting zero allocations (assert_eq!(loop_allocs, 0) / assert_eq!(loop_alloc.allocs, 0)).".to_string(),
                forbidden_implication: "PrintedAllocCount => VerifiedZeroAlloc".to_string(),
                blocking: true,
                required_correction: "Add assert_eq!(loop_allocs, 0) (or assert_eq!(loop_alloc.allocs, 0)) before printing benchmark telemetry.".to_string(),
                required_next_proof: "Re-run the release benchmark with --locked and verify the assertion executes and passes.".to_string(),
            });
        }

        // CHEAT-007: CT disasm gate RE_ZERO accepting x86_64 register zero-idioms
        if o.kind == "raw_text" && o.construct == "ct_disasm_re_zero_reg_idiom" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-007".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "CT disassembly gate RE_ZERO accepts x86_64 register-zeroing idiom (e.g. xor %eax, %eax / pxor) as proof of a memory zero store.".to_string(),
                forbidden_implication: "RegisterZeroIdiom => MemoryZeroized".to_string(),
                blocking: true,
                required_correction: "Remove register-xor/pxor alternatives from RE_ZERO and require actual memory stores (mov $0x0,(...), rep stos, zeroize_bytes/memset/bzero).".to_string(),
                required_next_proof: "Re-run CT disassembly script proving a function that only executes xor %eax, %eax fails the gate.".to_string(),
            });
        }

        // CHEAT-008: quoted/dotted TOML duplicate-key shadowing
        if o.kind == "toml_duplicate_key" && o.construct == "toml_duplicate_key_shadow" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-008".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "TOML duplicate/shadowed key detected: {} — quoted/dotted aliases let a later value silently override an earlier policy/config key.",
                    o.context
                ),
                forbidden_implication: "DuplicateTomlKey => SingleCanonicalConfig".to_string(),
                blocking: true,
                required_correction: "Remove the duplicate or aliased key so every logical TOML key path is defined exactly once.".to_string(),
                required_next_proof: "Parse the TOML with a strict duplicate-rejecting parser and confirm zero duplicate key paths.".to_string(),
            });
        }

        // CRYPTO-001: aes-gcm missing "zeroize" feature
        if o.kind == "cargo_toml" && o.construct == "aes_gcm_missing_zeroize_feature" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CRYPTO-001".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "aes-gcm dependency is missing the \"zeroize\" feature even though zeroize is declared in Cargo.toml — expanded key schedules remain unzeroized on Drop.".to_string(),
                forbidden_implication: "ZeroizeInWorkspace => AeadKeyZeroized".to_string(),
                blocking: true,
                required_correction: "Add \"zeroize\" to aes-gcm features (and check hkdf/other key-holding crates) and regenerate Cargo.lock.".to_string(),
                required_next_proof: "Verify Cargo.lock activates aes-gcm/zeroize and run CT/Drop zeroize court.".to_string(),
            });
        }

        // CRYPTO-002: ml-dsa without "alloc" alongside <= 65536 WASM stack claim
        if o.kind == "cargo_toml" && o.construct == "ml_dsa_no_alloc_wasm_stack_bomb" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CRYPTO-002".to_string(),
                category: "determinism".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "ml-dsa declared without \"alloc\" feature alongside a <= 65536 WASM stack claim — ML-DSA-87 stack frames exceed 64 KiB.".to_string(),
                forbidden_implication: "NoAllocMlDsa => FitsWasm64kStack".to_string(),
                blocking: true,
                required_correction: "Either enable ml-dsa \"alloc\" (boxing large key/sig state) or remove/raise the <= 65536 WASM stack bound to the measured peak.".to_string(),
                required_next_proof: "Measure real peak stack depth in release build and assert against the declared WASM stack ceiling.".to_string(),
            });
        }
    }

    diags
}

/// Detect files referencing `CountingAlloc` and printing `loop_allocs=`
/// without asserting zero loop allocations (`ANTI-LLM-CHEAT-006`).
pub fn scan_counting_alloc_bench(filepath: &str, content: &str) -> Vec<Observation> {
    if !content.contains("CountingAlloc") {
        return Vec::new();
    }
    let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("assert_eq!(loop_allocs,0")
        || compact.contains("assert_eq!(0,loop_allocs")
        || compact.contains("assert_eq!(loop_alloc.allocs,0")
        || compact.contains("assert_eq!(0,loop_alloc.allocs")
    {
        return Vec::new();
    }
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("//") && trimmed.contains("loop_allocs=") {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: line.len(),
                line: idx + 1,
                column: 1,
                kind: "raw_text".to_string(),
                construct: "unasserted_counting_alloc_loop_allocs".to_string(),
                context: trimmed.chars().take(120).collect(),
                message: "CountingAlloc bench prints loop_allocs= without assert_eq!(..., 0)".to_string(),
            });
        }
    }
    obs
}

/// Detect CT disassembly gates whose `RE_ZERO` accepts x86_64 register
/// zero-idioms (`xor %eax, %eax`, `pxor`) as proof of a memory zero store (`ANTI-LLM-CHEAT-007`).
pub fn scan_ct_disasm_re_zero(filepath: &str, content: &str) -> Vec<Observation> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)\bRE_ZERO(?:IZE)?\s*=.*(?:(?:xor[bwlq]?|sub[bwlq]?|v?pxor|xorps|xorpd)(?:\\s\+|\s+)%(?:e|r|[xyz]mm)(?:\[[^\]]+\]\+|[a-z0-9]+))"#,
            )
            .ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if line.contains("RE_ZERO") {
            let end = lines.len().min(idx + 4);
            let window = lines[idx..end].join(" ");
            if re.is_match(&window) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: line.len(),
                    line: idx + 1,
                    column: 1,
                    kind: "raw_text".to_string(),
                    construct: "ct_disasm_re_zero_reg_idiom".to_string(),
                    context: trimmed.chars().take(120).collect(),
                    message: "RE_ZERO accepts register-only zeroing idiom as a memory zero store".to_string(),
                });
            }
        }
    }
    obs
}

fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;

    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            return if parts.is_empty() { None } else { Some(parts) };
        }
        match bytes[i] {
            b'"' => {
                i += 1;
                let mut seg = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        seg.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = raw[i..].chars().next()?;
                    seg.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return None;
                }
                parts.push(seg);
            }
            b'\'' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                parts.push(raw[start..i].to_string());
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                }
                if i == start {
                    return None;
                }
                parts.push(raw[start..i].to_string());
            }
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            return Some(parts);
        }
        if bytes[i] == b'.' {
            i += 1;
            continue;
        }
        return None;
    }
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return None,
                '=' => return Some((line[..idx].trim(), line[idx + 1..].trim())),
                _ => {}
            }
        }
    }
    None
}

/// Scan TOML files for duplicate or shadowing keys after normalizing quoted
/// (`"k"`, `'k'`) and dotted (`a.b`, `a."b"`) key paths (`ANTI-LLM-CHEAT-008`).
pub fn scan_toml_duplicate_keys(filepath: &str, content: &str) -> Vec<Observation> {
    use std::collections::HashMap;
    if !filepath.ends_with(".toml") {
        return Vec::new();
    }
    let mut obs = Vec::new();
    let mut current_table: Vec<String> = Vec::new();
    let mut seen_keys: HashMap<Vec<String>, usize> = HashMap::new();
    let mut seen_tables: HashMap<Vec<String>, usize> = HashMap::new();
    let mut array_gen: usize = 0;

    for (line_idx, line) in content.lines().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[[") {
            if let Some(inner) = rest.split("]]").next() {
                if let Some(mut path) = parse_toml_key_path(inner.trim()) {
                    array_gen += 1;
                    path.push(format!("#{array_gen}"));
                    current_table = path;
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(inner) = rest.split(']').next() {
                if let Some(path) = parse_toml_key_path(inner.trim()) {
                    if let Some(&prev_line) = seen_tables.get(&path) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("table [{}] duplicates line {}", path.join("."), prev_line),
                            message: format!("Duplicate TOML table [{}] (first defined at line {})", path.join("."), prev_line),
                        });
                    } else if let Some(&prev_line) = seen_keys.get(&path) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("table [{}] shadows scalar key at line {}", path.join("."), prev_line),
                            message: format!("TOML table [{}] shadows key at line {}", path.join("."), prev_line),
                        });
                    }
                    seen_tables.insert(path.clone(), line_num);
                    current_table = path;
                }
            }
            continue;
        }

        if let Some((raw_key, _val)) = split_toml_kv(trimmed) {
            let Some(rel_path) = parse_toml_key_path(raw_key) else {
                continue;
            };
            let mut full_path = current_table.clone();
            full_path.extend(rel_path);
            if let Some(&prev_line) = seen_keys.get(&full_path) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: line_num,
                    column: 1,
                    kind: "toml_duplicate_key".to_string(),
                    construct: "toml_duplicate_key_shadow".to_string(),
                    context: format!("key '{}' duplicates line {}", full_path.join("."), prev_line),
                    message: format!("Duplicate/shadowed TOML key '{}' (first defined at line {})", full_path.join("."), prev_line),
                });
            } else {
                for prefix_len in 1..full_path.len() {
                    let prefix = &full_path[..prefix_len];
                    if let Some(&prev_line) = seen_keys.get(prefix) {
                        obs.push(Observation {
                            file_path: filepath.to_string(),
                            start_byte: 0,
                            end_byte: 0,
                            line: line_num,
                            column: 1,
                            kind: "toml_duplicate_key".to_string(),
                            construct: "toml_duplicate_key_shadow".to_string(),
                            context: format!("dotted key '{}' conflicts with scalar '{}' at line {}", full_path.join("."), prefix.join("."), prev_line),
                            message: format!("TOML dotted key '{}' shadows scalar '{}' from line {}", full_path.join("."), prefix.join("."), prev_line),
                        });
                        break;
                    }
                }
                seen_keys.insert(full_path, line_num);
            }
        }
    }
    obs
}

/// Cross-file detector for `ANTI-LLM-CRYPTO-002`: emits `ml_dsa_no_alloc_wasm_stack_bomb`
/// when any Cargo.toml declares `ml-dsa` without `"alloc"` alongside a `<= 65536` WASM stack claim.
pub fn detect_ml_dsa_stack_bomb(obs: &[Observation]) -> Vec<Observation> {
    if !obs.iter().any(|o| o.construct == "wasm_64k_stack_claim") {
        return Vec::new();
    }
    obs.iter()
        .filter(|o| o.kind == "cargo_toml" && o.construct == "ml_dsa_no_alloc")
        .map(|o| Observation {
            file_path: o.file_path.clone(),
            start_byte: o.start_byte,
            end_byte: o.end_byte,
            line: o.line,
            column: o.column,
            kind: "cargo_toml".to_string(),
            construct: "ml_dsa_no_alloc_wasm_stack_bomb".to_string(),
            context: o.context.clone(),
            message: "ml-dsa declared without \"alloc\" feature alongside a <= 65536 WASM stack claim".to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_obs(file_path: &str, construct: &str) -> Observation {
        Observation {
            file_path: file_path.to_string(),
            start_byte: 0,
            end_byte: construct.len(),
            line: 1,
            column: 1,
            kind: "raw_text".to_string(),
            construct: construct.to_string(),
            context: construct.to_string(),
            message: String::new(),
        }
    }

    #[test]
    fn flags_hardcoded_min_us_zero() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "min_us: 0")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_hardcoded_min_us_zero_float() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.ex", "min_us: 0.0, max_us: 12.3")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_process_sleep_in_elixir_bench() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "Process.sleep(10)")];
        let diags = evaluate(&obs, &cfg);
        assert!(diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-005"));
    }

    #[test]
    fn allows_nonzero_min_us_decimal() {
        let cfg = crate::config::AntiLlmConfig::default();
        let obs = [raw_obs("bench/jtbd/run.exs", "min_us: 0.5")];
        let diags = evaluate(&obs, &cfg);
        assert!(!diags.iter().any(|d| d.code == "ANTI-LLM-CHEAT-004"));
    }

    #[test]
    fn flags_gate_failure_print_without_nonzero_exit() {
        let src = r#"
fn main() {
    let elapsed_ms = 75;
    if elapsed_ms > 50 {
        eprintln!(
            "GATE FAILURE: {}ms > 50ms",
            elapsed_ms
        );
    }
    std::process::exit(0);
}
"#;
        let obs = scan_bench_gate_failure_no_exit("benches/statutory_boundary_50ms.rs", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].line, 6);
        let diags = evaluate(&obs, &crate::config::AntiLlmConfig::default());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-CHEAT-006");
        assert!(diags[0].blocking);
    }

    #[test]
    fn allows_gate_failure_print_with_exit_one_panic_or_err() {
        let src = r#"
fn with_exit() {
    eprintln!("GATE FAILURE");
    std::process::exit(1);
}
fn with_panic() {
    println!("BENCH FAILURE");
    panic!("slow");
}
fn with_err() -> Result<(), String> {
    eprintln!("GATE FAILURE");
    return Err("slow".to_string());
}
fn commented() {
    // eprintln!("GATE FAILURE");
}
"#;
        assert!(scan_bench_gate_failure_no_exit("benches/gate.rs", src).is_empty());
        assert!(
            scan_bench_gate_failure_no_exit("benches/gate.exs", "println!(\"GATE FAILURE\")")
                .is_empty()
        );
    }
}
