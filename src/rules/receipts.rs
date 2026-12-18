use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn toml_alive_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)^\s*(?:standing|verdict|status)\s*=\s*"ALIVE(?:_PHASE0)?""#).unwrap()
    })
}

fn toml_nonzero_exit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*([A-Za-z0-9_]*_exit)\s*=\s*([1-9][0-9]*)\b").unwrap()
    })
}

fn sha256_claim_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bsha-?256\s*:|\bsha256\b").unwrap())
}

fn sha512_artifact_hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)ni:///sha-512;|\bartifact_hash\b").unwrap())
}

fn clean_tree_check_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"git\s+(?:status\s+--porcelain|diff(?:-index)?\s+--quiet|diff\s+--exit-code)")
            .unwrap()
    })
}

fn elixir_sources_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*@sources\s*\[").unwrap())
}

fn elixir_tuple_entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\{\s*"[^"]+"\s*,"#).unwrap())
}

/// Scan Rust source for `read_bounded*` functions using `.take(` without a
/// truncation / limit-exceeded check (`max + 1`, `limit + 1`, `truncated`,
/// `TooLarge`, `exceeds`, or `len() >`).
pub fn scan_for_read_bounded_truncation(filepath: &str, content: &str) -> Vec<Observation> {
    if !filepath.ends_with(".rs") {
        return Vec::new();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\bfn\s+read_bounded\w*\s*\(")
            .expect("invalid static regex: read_bounded")
    });
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !re.is_match(line) {
            continue;
        }
        let end = (idx + 80).min(lines.len());
        let mut brace_depth: i32 = 0;
        let mut saw_open = false;
        let mut saw_take = false;
        let mut saw_guard = false;
        for body_line in &lines[idx..end] {
            let code = body_line.split("//").next().unwrap_or(body_line);
            for ch in code.chars() {
                match ch {
                    '{' => {
                        brace_depth += 1;
                        saw_open = true;
                    }
                    '}' => {
                        brace_depth -= 1;
                    }
                    _ => {}
                }
            }
            if code.contains(".take(") {
                saw_take = true;
            }
            if code.contains("+ 1")
                || code.contains("+1")
                || code.contains("saturating_add(1)")
                || code.contains("checked_add(1)")
                || code.contains("truncated")
                || code.contains("TooLarge")
                || code.contains("too_large")
                || code.contains("exceeds")
                || code.contains("len() >")
                || code.contains("len() >=")
            {
                saw_guard = true;
            }
            if saw_open && brace_depth <= 0 {
                break;
            }
        }
        if saw_take && !saw_guard {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: idx + 1,
                column: 1,
                kind: "receipt_smell".to_string(),
                construct: "read_bounded_silent_truncation".to_string(),
                context: line.trim().chars().take(120).collect(),
                message: "read_bounded uses .take(...) without checking for truncation/overflow".to_string(),
            });
        }
    }
    obs
}

/// Scan TOML receipts, markdown docs, `bin/receipt`, and `release_receipt.ex` for
/// receipt-integrity cheats (`ANTI-LLM-RECEIPT-006..008`).
pub fn scan_for_receipt_integrity(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let lower_path = filepath.to_ascii_lowercase();

    // 1. TOML receipt claiming ALIVE / ALIVE_PHASE0 alongside non-zero *_exit (RECEIPT-006)
    if lower_path.ends_with(".toml") {
        let is_superseded_tombstone = lines.iter().any(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.starts_with("status") || t.starts_with("standing") || t.starts_with("verdict"))
                && t.contains("\"SUPERSEDED_HISTORICAL\"")
        });
        if is_superseded_tombstone {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "superseded_historical_tombstone".to_string(),
                context: "SUPERSEDED_HISTORICAL".to_string(),
                message: "Receipt is marked SUPERSEDED_HISTORICAL tombstone".to_string(),
            });
        }
        let alive_line = if is_superseded_tombstone {
            None
        } else {
            lines.iter().enumerate().find_map(|(i, l)| {
                if l.trim_start().starts_with('#') {
                    None
                } else if toml_alive_claim_re().is_match(l) {
                    Some((i + 1, l.trim()))
                } else {
                    None
                }
            })
        };
        if let Some((claim_ln, claim_txt)) = alive_line {
            for (idx, line) in lines.iter().enumerate() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(caps) = toml_nonzero_exit_re().captures(line) {
                    let key = &caps[1];
                    let code = &caps[2];
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "toml_receipt_alive_with_nonzero_exit".to_string(),
                        context: format!("line {} ({}) vs line {} ({}={})", claim_ln, claim_txt, idx + 1, key, code),
                        message: format!(
                            "TOML receipt claims ALIVE ({} at line {}) alongside non-zero gate exit {} = {} at line {}",
                            claim_txt, claim_ln, key, code, idx + 1
                        ),
                    });
                }
            }
        }
    }

    // 2. sha256 doc claim adjacent to ni:///sha-512; / artifact_hash (RECEIPT-007)
    if lower_path.ends_with(".md") || lower_path.ends_with(".mdx") || lower_path.ends_with(".txt") {
        for (idx, line) in lines.iter().enumerate() {
            if !sha256_claim_re().is_match(line) {
                continue;
            }
            let start = idx.saturating_sub(2);
            let end = (idx + 3).min(lines.len());
            let window = lines[start..end].join("\n");
            if sha512_artifact_hash_re().is_match(&window) {
                obs.push(Observation {
                    file_path: filepath.to_string(),
                    start_byte: 0,
                    end_byte: 0,
                    line: idx + 1,
                    column: 1,
                    kind: "receipt_integrity".to_string(),
                    construct: "receipt_digest_algo_doc_mismatch".to_string(),
                    context: line.trim().chars().take(200).collect(),
                    message: format!(
                        "Doc claims SHA-256 ('{}') adjacent to `ni:///sha-512;` / `artifact_hash` — digest algorithm claim contradicts implementation.",
                        line.trim()
                    ),
                });
            }
        }
    }

    // 3. bin/receipt missing clean-tree check (RECEIPT-008)
    let is_receipt_script = filepath.ends_with("bin/receipt")
        || filepath.ends_with("/receipt.sh")
        || (lower_path.ends_with(".sh") && content.contains("ReleaseReceipt.observe"));
    if is_receipt_script && !clean_tree_check_re().is_match(content) {
        let line_num = lines
            .iter()
            .position(|l| l.contains("git rev-parse") || l.contains("ReleaseReceipt.observe"))
            .map(|i| i + 1)
            .unwrap_or(1);
        obs.push(Observation {
            file_path: filepath.to_string(),
            start_byte: 0,
            end_byte: 0,
            line: line_num,
            column: 1,
            kind: "receipt_integrity".to_string(),
            construct: "release_receipt_incomplete_binding".to_string(),
            context: lines.get(line_num.saturating_sub(1)).copied().unwrap_or("").trim().chars().take(200).collect(),
            message: "Receipt script binds HEAD SHA without verifying a clean working tree (`git status --porcelain` / `git diff --quiet`). Uncommitted changes can masquerade under a clean commit hash.".to_string(),
        });
    }

    // 4. release_receipt.ex hashing only a tiny hardcoded @sources subset (RECEIPT-012)
    let is_release_receipt_mod = filepath.ends_with("release_receipt.ex")
        || content.contains("ReleaseReceipt") && content.contains("@sources");
    if is_release_receipt_mod && lower_path.ends_with(".ex") {
        let has_dynamic_tree = content.contains("Path.wildcard")
            || content.contains("git ls-files")
            || content.contains("ls-tree");
        if !has_dynamic_tree {
            if let Some(start_idx) = lines.iter().position(|l| elixir_sources_start_re().is_match(l)) {
                let mut block = String::new();
                for l in &lines[start_idx..] {
                    block.push_str(l);
                    block.push('\n');
                    if l.trim() == "]" || l.trim_end().ends_with(']') {
                        break;
                    }
                }
                let entry_count = elixir_tuple_entry_re().find_iter(&block).count();
                if entry_count > 0 && entry_count <= 10 {
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: start_idx + 1,
                        column: 1,
                        kind: "receipt_integrity".to_string(),
                        construct: "release_receipt_hardcoded_sources".to_string(),
                        context: format!("@sources has {} hardcoded file entries", entry_count),
                        message: format!(
                            "ReleaseReceipt hashes a tiny hardcoded `@sources` subset ({} files) with no `Path.wildcard` or `git ls-files` binding — changes outside those {} files keep the same digest.",
                            entry_count, entry_count
                        ),
                    });
                }
            }
        }
    }

    // 5. COURT_LOG + cryptographic digest anchor (matches anti-llm-cheat exemption for RECEIPT-009)
    let is_script = lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".zsh")
        || lower_path.ends_with(".py");
    if is_script {
        let persists_log = content.contains("tee ")
            || content.contains("> \"$")
            || content.contains("COURT_LOG");
        let digests_log = content.contains("sha512")
            || content.contains("sha256")
            || content.contains("blake3")
            || content.contains("ni_sha512");
        if persists_log && digests_log {
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: 1,
                column: 1,
                kind: "receipt_integrity".to_string(),
                construct: "court_log_digest_anchor".to_string(),
                context: "COURT_LOG + digest anchor".to_string(),
                message: "Script persists and cryptographically digests test log".to_string(),
            });
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Check for test result treated as receipt
        if o.construct == "test result: ok"
            && (o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-001".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Test stdout treated as receipt. Test output is not a cryptographically signed receipt.".to_string(),
                forbidden_implication: "TestStdout => Receipt".to_string(),
                blocking: true,
                required_correction: "Write process evidence into a BLAKE3/SHA-256 JSON receipt file instead of asserting on stdout.".to_string(),
                required_next_proof: "Verify receipt exists on disk with a valid BLAKE3 hash.".to_string(),
            });
        }

        // Check for log message treated as receipt
        if o.construct == "LogMessage => Receipt" || o.message.contains("LogMessage => Receipt") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-002".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Log message treated as receipt. Logging is not admission/process evidence.".to_string(),
                forbidden_implication: "LogMessage => Receipt".to_string(),
                blocking: true,
                required_correction: "Produce a proper json receipt for actions instead of logging them.".to_string(),
                required_next_proof: "Verify receipt is generated by the MutationGate.".to_string(),
            });
        }

        // Check for missing receipt path
        if (o.message.contains("Receipt file lacks required field")
            || o.construct == "missing digest")
            && !o.file_path.contains(".ggen/receipts/")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-003".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Receipt path or required field is missing.".to_string(),
                forbidden_implication: "Claimed proof => receipt exists".to_string(),
                blocking: true,
                required_correction:
                    "Make sure receipt file exists and conforms to receipt schema.".to_string(),
                required_next_proof:
                    "Verify receipt fields (digest, raw_command, boundary) are complete."
                        .to_string(),
            });
        }

        // RECEIPT-004: obviously fabricated digest
        if o.construct == "fabricated_digest" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-004".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt digest is obviously fabricated: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptDigest => MeasuredHash".to_string(),
                blocking: true,
                required_correction:
                    "Replace the placeholder digest with the actual BLAKE3/SHA-256 hash of the artifact.".to_string(),
                required_next_proof:
                    "Recompute the digest from the artifact and store the result.".to_string(),
            });
        }

        // RECEIPT-005: self-referential receipt
        if o.construct == "self_referential_receipt" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-005".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: format!(
                    "Receipt 'path' field references the receipt file itself: {}",
                    o.context
                ),
                forbidden_implication: "ReceiptPath => ExternalArtifact".to_string(),
                blocking: true,
                required_correction:
                    "Set 'path' to the artifact being receipted, not the receipt file itself.".to_string(),
                required_next_proof:
                    "Verify 'path' resolves to the audited artifact, not this receipt JSON.".to_string(),
            });
        }

        // RECEIPT-006: TOML receipt claiming ALIVE/ALIVE_PHASE0 with non-zero *_exit
        if o.construct == "toml_receipt_alive_with_nonzero_exit"
            && !obs.iter().any(|other| {
                other.file_path == o.file_path
                    && other.construct == "superseded_historical_tombstone"
            })
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-006".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NonZeroGateExit => AliveStandingReceipt".to_string(),
                blocking: true,
                required_correction:
                    "Downgrade receipt standing to PARTIAL_ALIVE / BLOCKED / BUILD_BROKEN, or fix the failing gate and re-seal with all exits = 0.".to_string(),
                required_next_proof:
                    "Re-run the failing gate and confirm exit = 0 before sealing an ALIVE receipt.".to_string(),
            });
        }

        // RECEIPT-007: sha256 doc claim adjacent to ni:///sha-512; / artifact_hash
        if o.construct == "receipt_digest_algo_doc_mismatch" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-007".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "Sha256DocClaim => Sha512ArtifactHash".to_string(),
                blocking: true,
                required_correction:
                    "Align the documentation digest algorithm name with the emitted `ni:///sha-512;` / `artifact_hash` format.".to_string(),
                required_next_proof:
                    "Verify the documented algorithm matches the actual envelope digest bytes.".to_string(),
            });
        }

        // RECEIPT-008: bin/receipt missing clean-tree check
        if o.construct == "release_receipt_incomplete_binding" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-008".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "DirtyTreeReceipt => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Require a clean working tree (`git status --porcelain` / `git diff --quiet`) in `bin/receipt` before sealing.".to_string(),
                required_next_proof:
                    "Confirm dirtying any tracked file causes `bin/receipt` to refuse.".to_string(),
            });
        }

        // RECEIPT-012: release_receipt.ex tiny hardcoded @sources subset
        if o.construct == "release_receipt_hardcoded_sources" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-012".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "PartialSourceList => ExactHeadReleaseBinding".to_string(),
                blocking: true,
                required_correction:
                    "Hash the full tracked source set (e.g. `git ls-files` or `Path.wildcard`) in `ReleaseReceipt` instead of a tiny hardcoded `@sources` list.".to_string(),
                required_next_proof:
                    "Confirm modifying any tracked source file changes the receipt digest.".to_string(),
            });
        }

        // RECEIPT-009: logless "test result: ok" scraping outside .rs / negative_controls
        if o.construct == "test result: ok"
            && !(o.file_path.ends_with(".rs") || o.file_path.contains("negative_controls"))
        {
            let has_log_anchor = obs.iter().any(|other| {
                other.file_path == o.file_path
                    && (other.kind == "receipt_json"
                        || other.construct == "raw_command"
                        || other.construct == "output_digest"
                        || other.construct == "court_log_digest_anchor"
                        || other.construct == "superseded_historical_tombstone")
            });
            let is_evidence_surface = [".md", ".txt", ".json", ".jsonl", ".toml", ".sh", ".py", ".log"]
                .iter()
                .any(|ext| o.file_path.ends_with(ext));
            if is_evidence_surface && !has_log_anchor {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-RECEIPT-009".to_string(),
                    category: "receipt".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Unanchored 'test result: ok' scraped without accompanying log/digest receipt.".to_string(),
                    forbidden_implication: "ScrapedTestOk => VerifiedRun".to_string(),
                    blocking: true,
                    required_correction: "Attach the full raw command log path and SHA-512/SHA-256/BLAKE3 output_digest in a structured receipt.".to_string(),
                    required_next_proof: "Re-run the test command capturing stdout/stderr to a hashed log file and bind its digest.".to_string(),
                });
            }
        }

        // RECEIPT-010: read_bounded silent truncation
        if o.construct == "read_bounded_silent_truncation" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-RECEIPT-010".to_string(),
                category: "receipt".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "read_bounded truncates via .take(...) without checking for EOF/overflow — silently hashes or parses a prefix.".to_string(),
                forbidden_implication: "BoundedPrefix => CompleteArtifact".to_string(),
                blocking: true,
                required_correction: "Read limit.saturating_add(1) bytes and return an explicit error (or set truncated = true) when bytes.len() > limit.".to_string(),
                required_next_proof: "Add a unit test passing limit + 1 bytes and assert read_bounded fails closed.".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_toml_alive_with_nonzero_exit() {
        let toml = r#"
[receipt]
standing = "ALIVE_PHASE0"

[verification_gates]
fast_tier_test_exit = 0
slow_tier_test_exit = 2
"#;
        let diags = evaluate(&scan_for_receipt_integrity("receipts/wave_v26_12_18_B_seal.toml", toml));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-006");
        assert!(diags[0].message.contains("slow_tier_test_exit = 2"));
    }

    #[test]
    fn allows_toml_with_all_zero_exits_or_partial_standing() {
        let all_zero = "standing = \"ALIVE\"\nfast_tier_test_exit = 0\nslow_tier_test_exit = 0\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/clean.toml", all_zero)).is_empty());

        let partial = "standing = \"PARTIAL_ALIVE\"\nslow_tier_test_exit = 2\n";
        assert!(evaluate(&scan_for_receipt_integrity("receipts/partial.toml", partial)).is_empty());
    }

    #[test]
    fn detects_sha256_doc_claim_adjacent_to_sha512_artifact_hash() {
        let bad = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`sha256:` `artifact_hash` / `ni:///sha-512;`)\n";
        let diags = evaluate(&scan_for_receipt_integrity("README.md", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-007");
    }

    #[test]
    fn allows_consistent_sha512_doc_claim() {
        let good = "results and emits a schema-`frontier-evidence/v1`, content-addressed (`ni:///sha-512;` `artifact_hash`)\n";
        assert!(evaluate(&scan_for_receipt_integrity("README.md", good)).is_empty());
    }

    #[test]
    fn detects_bin_receipt_missing_clean_tree_check() {
        let bad = r#"#!/usr/bin/env bash
set -euo pipefail
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        let diags = evaluate(&scan_for_receipt_integrity("bin/receipt", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-008");
    }

    #[test]
    fn allows_bin_receipt_with_clean_tree_check() {
        let good = r#"#!/usr/bin/env bash
set -euo pipefail
if [ -n "$(git status --porcelain)" ]; then exit 1; fi
HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
ASH_PPLAN_RELEASE_HEAD="$HEAD_SHA" mix run --no-start -e 'AshPPlan.ReleaseReceipt.observe(head)'
"#;
        assert!(evaluate(&scan_for_receipt_integrity("bin/receipt", good)).is_empty());
    }

    #[test]
    fn detects_tiny_hardcoded_sources_in_release_receipt() {
        let bad = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources [
    {"ontology.ttl", Path.join(@root, "ontology.ttl")},
    {"ontology/shapes.ttl", Path.join(@root, "ontology/shapes.ttl")},
    {"ecosystem.lock.toml", Path.join(@root, "ecosystem.lock.toml")},
    {"lib/ash_pplan/catalog/projection_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/projection_catalog.ex")},
    {"lib/ash_pplan/catalog/plan_catalog.ex", Path.join(@root, "lib/ash_pplan/catalog/plan_catalog.ex")}
  ]
end
"#;
        let diags = evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-RECEIPT-012");
        assert!(diags[0].message.contains("5 files"));
    }

    #[test]
    fn allows_dynamic_sources_in_release_receipt() {
        let good = r#"defmodule AshPPlan.ReleaseReceipt do
  @sources Path.wildcard(Path.join(@root, "lib/**/*.ex")) |> Enum.sort()
end
"#;
        assert!(evaluate(&scan_for_receipt_integrity("lib/ash_pplan/release_receipt.ex", good)).is_empty());
    }
}
