use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn bare_is_ok_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!\s*\(.*\.\s*is_ok\s*\(\s*\)\s*[,)]").unwrap())
}

/// Returns true if a test assertion verifies secret redaction via a Debug
/// witness check such as `format!("{:?}", val).contains("[REDACTED]")`.
fn is_redacted_debug_witness_assert(context: &str) -> bool {
    let compact: String = context.chars().filter(|c| !c.is_whitespace()).collect();
    (compact.contains("format!(\"{:?}\",") || compact.contains("format!(\"{:#?}\","))
        && compact.contains(".contains(\"[REDACTED]\")")
}

/// Returns true if a line is a bare `assert!(expr.is_ok())` (or with message)
/// with no value extraction, and NOT an `is_ok_and(...)` predicate check.
pub fn is_bare_is_ok_assert(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("//") || !trimmed.starts_with("assert!(") {
        return false;
    }
    if trimmed.contains(".is_ok_and(")
        || trimmed.contains(".unwrap()")
        || trimmed.contains(".map(")
        || trimmed.contains(".and_then(")
        || trimmed.contains("unwrap_or")
    {
        return false;
    }
    bare_is_ok_assert_re().is_match(trimmed)
}

fn vacuous_assert_true_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bassert!?\s*\(\s*true\b(?:\s*[,)])").unwrap())
}

fn is_elixir_test_or_bench_file(filepath: &str) -> bool {
    let lower = filepath.to_ascii_lowercase().replace('\\', "/");
    let is_elixir = lower.ends_with(".ex") || lower.ends_with(".exs");
    if !is_elixir {
        return false;
    }

    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.ends_with("_test.ex")
        || file_name.ends_with("_test.exs")
        || file_name.ends_with("_bench.ex")
        || file_name.ends_with("_bench.exs")
        || file_name == "test_helper.exs"
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("bench/")
        || lower.starts_with("benchmarks/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/bench/")
        || lower.contains("/benchmarks/")
}

fn is_def_head(trimmed_line: &str) -> bool {
    for kw in ["def", "defp"] {
        if let Some(rest) = trimmed_line.strip_prefix(kw) {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                return true;
            }
        }
    }
    false
}

fn has_preceding_hash_comment(line_prefix: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line_prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return true,
            _ => {}
        }
    }
    false
}

fn byte_offset_to_line_col(content: &str, offset: usize) -> (usize, usize) {
    let prefix = &content[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => prefix[pos + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

/// Scan Elixir (`.ex`/`.exs`) test and bench files for vacuous
/// `assert(true)` / `assert!(true, ...)` / multiline `assert(\n  true\n)` call sites.
///
/// Excludes `def` / `defp` function definition heads and `#` comments.
pub fn scan_for_vacuous_assert_true(filepath: &str, content: &str) -> Vec<Observation> {
    if !is_elixir_test_or_bench_file(filepath) {
        return Vec::new();
    }

    let mut obs = Vec::new();
    for m in vacuous_assert_true_re().find_iter(content) {
        let start = m.start();
        let line_start = content[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let line_end = content[start..]
            .find('\n')
            .map(|p| start + p)
            .unwrap_or(content.len());
        let line_text = &content[line_start..line_end];
        let trimmed = line_text.trim_start();

        if trimmed.starts_with('#') || is_def_head(trimmed) {
            continue;
        }
        if has_preceding_hash_comment(&content[line_start..start]) {
            continue;
        }

        let (line, column) = byte_offset_to_line_col(content, start);
        let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: start,
            end_byte: m.end(),
            line,
            column,
            kind: "raw_text".to_string(),
            construct: "assert_vacuous_true".to_string(),
            context: trimmed.to_string(),
            message: format!(
                "Vacuous true assertion '{}' detected on line {}",
                collapsed, line
            ),
        });
    }

    obs
}

/// Scan Rust source files for unjustified `#[ignore]` attributes and non-Rust
/// logs/reports claiming `test result: ok` with non-zero ignored test counts.
pub fn scan_for_ignored_tests(filepath: &str, content: &str) -> Vec<Observation> {
    if filepath.ends_with(".rs") {
        static RE: OnceLock<Regex> = OnceLock::new();
        let re = RE.get_or_init(|| {
            Regex::new(r#"(?m)^[ \t]*#\[\s*ignore(?:\s*=\s*"([^"]*)")?\s*\]"#)
                .expect("invalid static regex: ignore attribute")
        });
        let mut obs = Vec::new();
        let lines: Vec<&str> = content.lines().collect();
        for cap in re.captures_iter(content) {
            let Some(m) = cap.get(0) else { continue };
            let (line, column) = byte_offset_to_line_col(content, m.start());
            let reason = cap.get(1).map(|r| r.as_str().trim()).unwrap_or("");
            let fn_name = lines
                .get(line..lines.len().min(line + 5))
                .and_then(|slice| slice.iter().find(|l| l.contains("fn ")))
                .map(|l| l.trim().to_string())
                .unwrap_or_default();
            let is_unjustified = reason.is_empty()
                || reason.eq_ignore_ascii_case("todo")
                || reason.eq_ignore_ascii_case("flaky")
                || reason.eq_ignore_ascii_case("wip");
            if is_unjustified {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: m.start(),
                    end_byte: m.end(),
                    line,
                    column,
                    kind: "test_smell".to_string(),
                    construct: "ignored_test_reported_ok".to_string(),
                    context: if fn_name.is_empty() {
                        m.as_str().trim().to_string()
                    } else {
                        format!("{} -> {}", m.as_str().trim(), fn_name)
                    },
                    message: format!(
                        "Ignored test attribute '{}' on line {} has no concrete external-dependency reason — cargo test reports it as ignored/ok",
                        m.as_str().trim(),
                        line
                    ),
                });
            }
        }
        return obs;
    }

    static LOG_RE: OnceLock<Regex> = OnceLock::new();
    let log_re = LOG_RE.get_or_init(|| {
        Regex::new(r"test result:\s*ok\..*?\b([1-9][0-9]*)\s+ignored\b")
            .expect("invalid static regex: ignored test summary")
    });
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if let Some(cap) = log_re.captures(line) {
            let count = cap.get(1).map(|c| c.as_str()).unwrap_or("?");
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: line.len(),
                line: idx + 1,
                column: 1,
                kind: "test_smell".to_string(),
                construct: "ignored_test_reported_ok".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: format!(
                    "Test summary reports 'ok' while skipping {count} #[ignore] test(s)"
                ),
            });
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
        // assert_contains_string: .contains("literal") — Display/string cheat
        // assert_contains: unknown receiver type — flag conservatively
        // assert_contains_structural: .contains(&EnumVariant) — acceptable, no diagnostic
        if (o.construct == "assert_contains_string" || o.construct == "assert_contains")
            && !config.test_is_structural_path(&o.file_path)
            && !is_redacted_debug_witness_assert(&o.context)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-001".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "String assertion in test file. Tests must verify structural \
                    properties instead of substring search on Display outputs."
                    .to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction:
                    "Replace assert!(x.to_string().contains(\"Name\")) with \
                    assert_eq!(x, Enum::Variant). For Vec membership use \
                    assert!(vec.contains(&Enum::Variant)) — the scanner detects that as structural."
                        .to_string(),
                required_next_proof: "Run cargo test to verify structural assertions hold."
                    .to_string(),
            });
        }

        // assert_contains_structural: Vec::contains(&EnumVariant) — no diagnostic.
        // The scanner emits this construct so call sites can see it was classified,
        // but no CHEAT diagnostic fires.

        // TEST-002: assert!(expr.is_ok()) with no value extraction.
        // Guard against false positives on assert!(x.is_ok_and(...)).
        if o.construct == "assert_is_ok_only"
            && !config.test_is_structural_path(&o.file_path)
            && (o.context.is_empty() || is_bare_is_ok_assert(&o.context))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-002".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert!(expr.is_ok()) proves absence of panic, not correctness. \
                    Couple with a structural check on the Ok payload or post-call state \
                    (e.g. assert_eq!(engine.current_zone(), Zone::X))."
                    .to_string(),
                forbidden_implication: "NoErrorRaised => BehaviorCorrect".to_string(),
                blocking: false,
                required_correction:
                    "Extract the Ok value and assert a structural property on it, \
                    OR assert state change on the system under test after the call."
                        .to_string(),
                required_next_proof: "Test still passes after removing the is_ok() and replacing \
                    with a check that would fail if the SUT returned a wrong-but-Ok value."
                    .to_string(),
            });
        }

        // TEST-004: error-swallowing unwrap_or_default() / unwrap_or() in test code.
        if o.construct == "test_unwrap_or_swallow" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-004".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "unwrap_or_default() / unwrap_or() in test helper silently converts \
                    SUT errors into empty/zero values — downstream assertions pass \
                    vacuously when the SUT actually failed."
                    .to_string(),
                forbidden_implication: "HelperReturnsDefault => SUTSucceeded".to_string(),
                blocking: true,
                required_correction: "Use .expect(\"descriptive message\") or propagate the \
                    error with ?. The test must fail loudly when the SUT returns Err."
                    .to_string(),
                required_next_proof: "Replace unwrap_or_default() with expect(); cargo test \
                    still passes for the passing case and fails for injected error case."
                    .to_string(),
            });
        }

        // TEST-005: count-match assertion assert_eq!(X.len(), N).
        if o.construct.starts_with("assert_len_literal_")
            && !config.test_is_structural_path(&o.file_path)
        {
            let n = o.construct.trim_start_matches("assert_len_literal_");
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-005".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "assert_eq!(...len(), {n}) verifies quantity not quality — an LLM that \
                    generates exactly {n} items trivially passes this. Combine with at least \
                    one structural check on a specific element."
                ),
                forbidden_implication: "CountMatchesSpec => ElementsAreCorrect".to_string(),
                blocking: false,
                required_correction: format!(
                    "Add an assertion on a specific element: e.g. assert_eq!(items[0].kind, \
                    ExpectedKind::X) alongside the assert_eq!(items.len(), {n})."
                ),
                required_next_proof: "Injecting a wrong-typed element at index 0 causes the \
                    new structural assertion to fail while the len() assertion still passes."
                    .to_string(),
            });
        }

        // TEST-006: snapshot-as-spec — assert_snapshot! / assert_yaml_snapshot!
        // without a structural assert_eq!/assert_ne! on the same binding creates
        // circular specs where LLM output is promoted to expected value.
        if o.construct == "assert_snapshot_no_eq" && !config.test_is_structural_path(&o.file_path)
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-006".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "assert_snapshot!/assert_yaml_snapshot! without a structural \
                    assert_eq!/assert_ne! creates a circular spec: the LLM's own output \
                    becomes the expected value, making the test unfalsifiable."
                    .to_string(),
                forbidden_implication: "SnapshotAccepted => OutputCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Add assert_eq!(binding, ExpectedType::Variant) alongside the snapshot \
                    call, or replace the snapshot entirely with a structural assertion that \
                    would fail if the SUT returned a wrong-but-serializable value."
                        .to_string(),
                required_next_proof:
                    "Injecting a wrong value into the SUT causes the structural assertion \
                    to fail even though the snapshot would still match."
                        .to_string(),
            });
        }

        if o.construct == "negative_control_reference" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-003".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Standard test references or verifies negative controls directly. \
                    This is prohibited except in authorized dogfooding tests."
                    .to_string(),
                forbidden_implication: "Positive case passes => law holds".to_string(),
                blocking: true,
                required_correction:
                    "Remove negative control directory or fixture references from standard tests."
                        .to_string(),
                required_next_proof:
                    "Run test suite to verify tests use mocked or isolated test fixtures."
                        .to_string(),
            });
        }

        // TEST-007: vacuous assert(true) / assert!(true, ...) call sites in Elixir test/bench files.
        if o.construct == "assert_vacuous_true" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-007".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Vacuous assert(true) / assert!(true, ...) call site cannot fail \
                    regardless of SUT behavior."
                    .to_string(),
                forbidden_implication: "VacuousTrueAssertion => BehaviorCorrect".to_string(),
                blocking: true,
                required_correction:
                    "Replace the literal true argument with a falsifiable structural assertion \
                    on the SUT output or resulting state."
                        .to_string(),
                required_next_proof:
                    "Inject a fault in the SUT and confirm the updated assertion fails."
                        .to_string(),
            });
        }

        // TEST-008: #[ignore] test without concrete reason, or "test result: ok ... N ignored" (N > 0).
        if o.construct == "ignored_test_reported_ok" && !config.test_is_structural_path(&o.file_path) {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-TEST-008".to_string(),
                category: "test".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "IgnoredTestPassedOk => BehaviorVerified".to_string(),
                blocking: true,
                required_correction:
                    "Remove #[ignore] and fix the test, or supply a concrete environment-gated reason and record ignored count separately from passing count.".to_string(),
                required_next_proof:
                    "Run cargo test -- --ignored (or document the explicit standing ceiling with skipped test names).".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AntiLlmConfig;

    #[test]
    fn vacuous_assert_true_single_line_hit() {
        let src = "\
test \"vacuous\" do
  assert(true)
  assert!(true, counter)
  BenchHelper.assert!(true, assertions)
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/sample_bench.exs", src);
        assert_eq!(obs.len(), 3);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 3);
        assert_eq!(obs[2].line, 4);
        assert!(obs.iter().all(|o| o.construct == "assert_vacuous_true"));

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 3);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007" && d.blocking));
    }

    #[test]
    fn vacuous_assert_true_multiline_hit() {
        let src = "\
test \"multiline\" do
  assert(
    true
  )
  assert!(
    true,
    counter
  )
end
";
        let obs = scan_for_vacuous_assert_true("test/sample_test.exs", src);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].line, 2);
        assert_eq!(obs[1].line, 5);

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert_eq!(diags.len(), 2);
        assert!(diags.iter().all(|d| d.code == "ANTI-LLM-TEST-007"));
    }

    #[test]
    fn vacuous_assert_true_excludes_def_and_defp_heads() {
        let src = "\
defmodule BenchHelper do
  def assert!(true, counter), do: :counters.add(counter, 1, 1)
  defp assert!(true, _), do: :ok
end
";
        let obs = scan_for_vacuous_assert_true("bench/jtbd/aws_s3_worm_bench.exs", src);
        assert!(obs.is_empty(), "expected no hits for def/defp heads, got: {obs:?}");

        let diags = evaluate(&obs, &AntiLlmConfig::default());
        assert!(diags.is_empty());
    }

    #[test]
    fn vacuous_assert_true_excludes_comments() {
        let src = "\
# assert(true)
  # assert!(true, counter)
x = 1 # assert(true)
";
        let obs = scan_for_vacuous_assert_true("test/comments_test.exs", src);
        assert!(obs.is_empty(), "expected no hits for comments, got: {obs:?}");
    }

    #[test]
    fn vacuous_assert_true_excludes_non_vacuous_and_non_test_files() {
        let non_vacuous = "\
assert(true == result)
assert(true_flag)
";
        assert!(scan_for_vacuous_assert_true("test/ok_test.exs", non_vacuous).is_empty());
        assert!(scan_for_vacuous_assert_true("lib/my_app.ex", "assert(true)").is_empty());
    }

    #[test]
    fn test_002_catches_bare_is_ok_and_skips_is_ok_and() {
        // Positive cases
        assert!(is_bare_is_ok_assert("assert!(res.is_ok());"));
        assert!(is_bare_is_ok_assert("assert!(do_work().is_ok(), \"should succeed\");"));

        // Negative cases (must NOT trigger)
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|v| v == 42));"));
        assert!(!is_bare_is_ok_assert("assert!(res.is_ok_and(|inner| inner.is_ok()));"));
        assert!(!is_bare_is_ok_assert("assert!(res.map(|v| v + 1).is_ok());"));
        assert!(!is_bare_is_ok_assert("// assert!(res.is_ok());"));

        // Evaluate suppresses false-positive assert_is_ok_only observation on is_ok_and
        let mk_obs = |ctx: &str| Observation {
            file_path: "tests/sample.rs".to_string(),
            start_byte: 0,
            end_byte: 0,
            line: 10,
            column: 1,
            kind: "test_smell".to_string(),
            construct: "assert_is_ok_only".to_string(),
            context: ctx.to_string(),
            message: String::new(),
        };
        let cfg = AntiLlmConfig::default();
        let diags_hit = evaluate(&[mk_obs("assert!(res.is_ok());")], &cfg);
        assert_eq!(diags_hit.len(), 1);
        assert_eq!(diags_hit[0].code, "ANTI-LLM-TEST-002");

        let diags_fp = evaluate(&[mk_obs("assert!(res.is_ok_and(|inner| inner.is_ok()));")], &cfg);
        assert!(diags_fp.is_empty(), "is_ok_and must not trigger TEST-002");
    }
}
