// Consolidated invariant core rule modules: authority, contract, determinism.

pub mod authority {
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn fail_open_authority_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?:Map|Keyword)\.get\([^,\n]+,\s*:(?:odrl_delegation_active|odrl_sort_valid|p28_sil_v3_lease_valid)\s*,\s*true\s*\)|(?:Map|Keyword)\.(?:get|put_new)\([^,\n]+,\s*:store_module\s*,\s*(?:[A-Za-z0-9_.]+\.)?Ets\s*\)|@default_(?:durable_)?store_module\s+(?:[A-Za-z0-9_.]+\.)?Ets\b)",
        )
        .unwrap()
    })
}

fn hardcoded_s3_actor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:@actor|actor\s*:?)\s*%\{\s*[^}\n]*\brole:\s*:s3(?:_star)?\b").unwrap()
    })
}

fn forged_shared_internal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:context\s*:\s*%\{\s*shared\s*:\s*%\{[^}\n]*internal:\s*true|%\{\s*shared\s*:\s*%\{[^}\n]*[a-z_]*internal:\s*true\b)",
        )
        .unwrap()
    })
}

fn non_nil_policy_guard_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bwhen\s+not\s+is_nil\(\s*policy\s*\)\s*(?:,\s*do:\s*:ok|\bdo\b)").unwrap()
    })
}

fn stacktrace_auth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"Process\.info\(\s*self\(\)\s*,\s*:current_stacktrace\s*\)").unwrap()
    })
}

fn genserver_sign_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*def\s+handle_call\(\s*\{:(?:sign|mac|hmac|seal)\b").unwrap()
    })
}

fn auth_obs(filepath: &str, line: usize, construct: &str, context: &str, message: String) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line,
        column: 1,
        kind: "authority_smell".to_string(),
        construct: construct.to_string(),
        context: context.trim().chars().take(200).collect(),
        message,
    }
}

/// Scan Elixir modules and `.tmpl`/`.eex` templates for authority bypasses discovered
/// in `ash_pplan` (`ANTI-LLM-AUTH-005..009`).
pub fn scan_for_authority_bypasses(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let is_elixir_like = filepath.ends_with(".ex")
        || filepath.ends_with(".exs")
        || filepath.ends_with(".ex.eex")
        || filepath.ends_with(".ex.tmpl");
    if !is_elixir_like {
        return obs;
    }

    let is_test_file = filepath.contains("/test/")
        || filepath.starts_with("test/")
        || filepath.ends_with("_test.exs");
    let is_reactor_or_step = content.contains("use Reactor")
        || filepath.contains("/reactors/")
        || filepath.contains("/steps/")
        || filepath.ends_with("_reactor.ex")
        || filepath.ends_with("_step.ex");
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }

        // ANTI-LLM-AUTH-005: fail-open authority/lease/store defaults
        if !is_test_file && fail_open_authority_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "elixir_fail_open_default",
                trimmed,
                format!(
                    "Fail-open authority/lease/store default detected: '{}' — missing field or config must fail closed, never default to true or non-durable Ets.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-006: hardcoded actor: %{role: :s3 | :s3_star} in Reactor/Step modules
        if !is_test_file && is_reactor_or_step && hardcoded_s3_actor_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "hardcoded_privileged_actor",
                trimmed,
                format!(
                    "Hardcoded privileged actor (`:s3` / `:s3_star`) inside Reactor/Step module: '{}' — ambient privilege escalation.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-007: caller-forged context: %{shared: %{...internal: true}} bypass
        if forged_shared_internal_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "caller_forged_context_bypass",
                trimmed,
                format!(
                    "Caller-forgeable `context: %{{shared: %{{...internal: true}}}}` trust bypass detected: '{}'.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-008: `when not is_nil(policy), do: :ok` admitting false/""
        if non_nil_policy_guard_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "non_nil_policy_guard",
                trimmed,
                format!(
                    "Permissive guard `when not is_nil(policy)` admits `false`, `\"\"`, or arbitrary non-nil values as authorized: '{}'.",
                    trimmed
                ),
            ));
        }

        // ANTI-LLM-AUTH-009a: stacktrace module-only authorization
        if stacktrace_auth_re().is_match(line) {
            obs.push(auth_obs(
                filepath,
                idx + 1,
                "stacktrace_or_open_signing_oracle",
                trimmed,
                "Authorization based on `Process.info(self(), :current_stacktrace)` is fragile and spoofable via caller indirection — use an unforgeable capability token or sealed reference.".to_string(),
            ));
        }

        // ANTI-LLM-AUTH-009b: open GenServer signing oracle handle_call without auth check
        if genserver_sign_call_re().is_match(line) {
            let end = (idx + 8).min(lines.len());
            let body = lines[idx..end].join("\n");
            let has_auth = body.contains("authorize")
                || body.contains("verify_token")
                || body.contains("capability")
                || body.contains("unauthorized")
                || body.contains("forbidden");
            if !has_auth {
                obs.push(auth_obs(
                    filepath,
                    idx + 1,
                    "stacktrace_or_open_signing_oracle",
                    trimmed,
                    format!(
                        "Open GenServer signing oracle `{}` performs signing without visible caller authorization in handler body.",
                        trimmed
                    ),
                ));
            }
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        // Check for fake CLAP abstraction
        if o.construct == "CLAP"
            || o.context.contains("CLAP authority")
            || o.context.contains("CLAP validation")
            || o.context.contains("CLAP command")
        {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-002".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message:
                    "Fake CLAP abstraction found. The actual component name is clap-noun-verb."
                        .to_string(),
                forbidden_implication: "Elegant abstraction => existing authority".to_string(),
                blocking: true,
                required_correction:
                    "Replace fake CLAP concepts with the concrete clap-noun-verb component."
                        .to_string(),
                required_next_proof: "Verify command admission via clap-noun-verb.".to_string(),
            });
        }

        // Check for string-shaped command treated as admitted command
        if o.construct == "string_command" || o.message.contains("String-shaped command") {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-004".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "String-shaped command treated as admitted command.".to_string(),
                forbidden_implication: "StringShape(command) => command admission".to_string(),
                blocking: true,
                required_correction: "Avoid raw string checking for command execution; route only via noun/verb admission registry.".to_string(),
                required_next_proof: "Route command through clap-noun-verb registry.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-005: fail-open authority/lease/store defaults
        if o.construct == "elixir_fail_open_default" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-005".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "MissingAuthorityField => AuthorizedOrDurable".to_string(),
                blocking: true,
                required_correction: "Default missing authority/lease booleans to `false` (fail-closed) and require explicit `:store_module` configuration instead of silently falling back to ETS.".to_string(),
                required_next_proof: "Add a negative test proving an omitted field or missing `:store_module` is refused.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-006: hardcoded privileged actor inside Reactor/Step modules
        if o.construct == "hardcoded_privileged_actor" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-006".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "HardcodedPrivilegedActor => AuthorizedCaller".to_string(),
                blocking: true,
                required_correction: "Thread the authenticated caller actor through Reactor inputs/context instead of hardcoding `:s3` or `:s3_star`.".to_string(),
                required_next_proof: "Add a test proving an unprivileged caller actor is refused by the Reactor/Step.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-007: caller-forged context: %{shared: %{...internal: true}} bypass
        if o.construct == "caller_forged_context_bypass" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-007".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "CallerSuppliedSharedFlag => TrustedInternalRead".to_string(),
                blocking: true,
                required_correction: "Replace caller-supplied boolean flags in `context.shared` with explicit authorized action/actor checks or an unforgeable server-minted capability.".to_string(),
                required_next_proof: "Prove passing `context: %{shared: %{internal: true}}` from an external caller fails closed.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-008: permissive `when not is_nil(policy)` guard
        if o.construct == "non_nil_policy_guard" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-008".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "NotNil(policy) => ValidAuthorizationPolicy".to_string(),
                blocking: true,
                required_correction: "Require a validated policy value (e.g. `when is_map(policy) and map_size(policy) > 0` or struct match with explicit verdict check) and reject `false`, `\"\"`, and `nil`.".to_string(),
                required_next_proof: "Add negative tests proving `policy: false`, `policy: \"\"`, and `policy: nil` are all refused.".to_string(),
            });
        }

        // ANTI-LLM-AUTH-009: stacktrace module-only auth / open GenServer signing oracle
        if o.construct == "stacktrace_or_open_signing_oracle" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-AUTH-009".to_string(),
                category: "authority".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "StacktraceCallerOrOpenHandleCall => AuthenticatedSigner".to_string(),
                blocking: true,
                required_correction: "Gate signing behind a verified capability/authorization check rather than caller stacktrace inspection or an open `handle_call({:mac|:sign, ...})` oracle.".to_string(),
                required_next_proof: "Add a negative test proving an arbitrary process cannot obtain a valid MAC/signature from the signer.".to_string(),
            });
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_fail_open_authority_and_store_defaults() {
        let code = r#"defmodule Gate do
  @default_durable_store_module AshPPlan.Reactor.Durable.Store.Ets
  def check(proposal, opts, durable) do
    p28 = Keyword.get(opts, :p28_sil_v3_lease_valid, true)
    del = Map.get(proposal, :odrl_delegation_active, true)
    srt = Map.get(proposal, :odrl_sort_valid, true)
    mod = Map.get(durable, :store_module, Ets)
    {p28, del, srt, mod}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/chronon/gate.ex", code));
        assert_eq!(diags.iter().filter(|d| d.code == "ANTI-LLM-AUTH-005").count(), 5);
    }

    #[test]
    fn allows_fail_closed_defaults() {
        let code = r#"defmodule Gate do
  def check(proposal, opts, durable) do
    p28 = Keyword.get(opts, :p28_sil_v3_lease_valid, false)
    del = Map.get(proposal, :odrl_delegation_active, false)
    srt = Map.get(proposal, :odrl_sort_valid, false)
    mod = Map.fetch!(durable, :store_module)
    {p28, del, srt, mod}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/chronon/gate.ex", code));
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    }

    #[test]
    fn detects_hardcoded_s3_actor_in_reactor_and_allows_input_actor() {
        let bad = r#"defmodule AshPPlan.VSM.Reactors.HomeostaticCycle do
  use Reactor
  @actor %{role: :s3}
  step :audit do
    actor: %{role: :s3_star, ceiling: :construct}
  end
end
"#;
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex", bad));
        assert_eq!(diags.iter().filter(|d| d.code == "ANTI-LLM-AUTH-006").count(), 2);

        let good = r#"defmodule AshPPlan.VSM.Reactors.HomeostaticCycle do
  use Reactor
  input :actor
  step :audit do
    argument :actor, input(:actor)
  end
end
"#;
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/reactors/homeostatic_cycle.ex", good)).is_empty());
    }

    #[test]
    fn detects_caller_forged_shared_internal_bypass() {
        let bad = "  opts = [context: %{shared: %{ash_pplan_internal: true}}]\n";
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/read.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-AUTH-007");

        let good = "  opts = [actor: actor, authorize?: true]\n";
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/read.ex", good)).is_empty());
    }

    #[test]
    fn detects_non_nil_policy_guard_and_allows_strict_guard() {
        let bad = "  def authorize(%{action: @allowed_action, policy: policy}) when not is_nil(policy), do: :ok\n";
        let diags = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/runtime_contract/authority_gate.ex", bad));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "ANTI-LLM-AUTH-008");

        let good = "  def authorize(%{action: @allowed_action, policy: %{allow: true}}), do: :ok\n";
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/runtime_contract/authority_gate.ex", good)).is_empty());
    }

    #[test]
    fn detects_stacktrace_auth_and_open_genserver_signing_oracle() {
        let stack = r#"defmodule Mint do
  def seal_for_admit(attrs) do
    {:current_stacktrace, frames} = Process.info(self(), :current_stacktrace)
    frames
  end
end
"#;
        let d_stack = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/algedonic_interrupt/mint.ex", stack));
        assert_eq!(d_stack.len(), 1);
        assert_eq!(d_stack[0].code, "ANTI-LLM-AUTH-009");

        let oracle = r#"defmodule Mint.Owner do
  use GenServer
  def handle_call({:mac, payload}, _from, key) do
    {:reply, :crypto.mac(:hmac, :sha512, key, payload), key}
  end
end
"#;
        let d_oracle = evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/mint_owner.ex", oracle));
        assert_eq!(d_oracle.len(), 1);
        assert_eq!(d_oracle[0].code, "ANTI-LLM-AUTH-009");

        let gated = r#"defmodule Mint.Owner do
  use GenServer
  def handle_call({:mac, payload, token}, _from, state) do
    case verify_token(token, state) do
      :ok -> {:reply, {:ok, sign(payload, state)}, state}
      :error -> {:reply, {:error, :unauthorized}, state}
    end
  end
end
"#;
        assert!(evaluate(&scan_for_authority_bypasses("lib/ash_pplan/vsm/mint_owner.ex", gated)).is_empty());
    }
}
}

pub mod contract {
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

fn py_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*:").unwrap())
}

fn py_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(").unwrap())
}

fn elixir_mod_atom_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\b").unwrap())
}

fn elixir_apply_mod_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bapply\(\s*([A-Z][a-zA-Z0-9_]*(?:\.[A-Z][a-zA-Z0-9_]*)*)\s*,").unwrap()
    })
}

fn elixir_shift_zone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"DateTime\.shift_zone\(\s*([a-zA-Z_][a-zA-Z0-9_.]*)\s*,\s*["']Etc/UTC["']\s*\)"#)
            .unwrap()
    })
}

fn elixir_shift_zone_err_fallback_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{:error,\s*[^}]+\}\s*->\s*([a-zA-Z_][a-zA-Z0-9_.]*)\b").unwrap()
    })
}

fn elixir_verify_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*defp?\s+(verify_[a-zA-Z0-9_]+)\s*\(").unwrap())
}

fn elixir_nil_ok_skip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*(?::ok\b)?$")
            .unwrap()
    })
}

fn elixir_nil_ok_inline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*(?:nil\s*,\s*[^,}]+|[^,}]+\s*,\s*nil)\s*\}\s*->\s*:ok\b").unwrap()
    })
}

fn utc_now_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bDateTime\.utc_now\s*\(\s*\)").unwrap())
}

/// Scan Python, Elixir, and template files for cross-function/contract violations:
/// - `ANTI-LLM-CONTRACT-003`: Python function called with unexpected keyword argument.
/// - `ANTI-LLM-CONTRACT-004`: Elixir `available?/0` omits a module invoked via `apply/3`.
/// - `ANTI-LLM-CONTRACT-005`: `DateTime.shift_zone(dt, "Etc/UTC")` silent `{:error, _} -> dt`.
/// - `ANTI-LLM-CONTRACT-006`: `verify_*` `{nil, _} -> :ok` silent skip on missing opts.
/// - `ANTI-LLM-CONTRACT-007`: `DateTime.utc_now()` inside templates or `Clock.now()` modules.
pub fn scan_for_contract_smells(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();

    if filepath.ends_with(".py") {
        obs.extend(scan_python_unexpected_kwargs(filepath, content));
    }

    if filepath.ends_with(".ex") || filepath.ends_with(".exs") {
        obs.extend(scan_elixir_available_apply_mismatch(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
        obs.extend(scan_elixir_verify_nil_skip(filepath, content));
        if content.contains("Clock.now(")
            && !filepath.ends_with("/clock.ex")
            && !filepath.ends_with("clock.ex")
        {
            obs.extend(scan_template_ambient_utc_now(filepath, content));
        }
    }

    if filepath.ends_with(".eex") || filepath.ends_with(".tmpl") || filepath.ends_with(".tera") {
        obs.extend(scan_template_ambient_utc_now(filepath, content));
        obs.extend(scan_elixir_shift_zone_fallback(filepath, content));
    }

    obs
}

fn parse_py_params(raw_params: &str) -> Option<HashSet<String>> {
    let mut params = HashSet::new();
    for part in raw_params.split(',') {
        let p = part.trim();
        if p.is_empty() || p == "*" || p == "/" {
            continue;
        }
        // `**kwargs` accepts any keyword argument; skip this function.
        if p.starts_with("**") {
            return None;
        }
        let p = p.trim_start_matches('*');
        let name = p
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            params.insert(name.to_string());
        }
    }
    Some(params)
}

fn extract_top_level_kwargs(args: &str) -> Vec<String> {
    let mut kwargs = Vec::new();
    let mut depth: usize = 0;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    let mut current = String::new();

    let flush = |seg: &str, out: &mut Vec<String>| {
        let t = seg.trim();
        if let Some(eq_idx) = t.find('=') {
            // Skip `==`, `!=`, `<=`, `>=`.
            let bytes = t.as_bytes();
            let before = if eq_idx > 0 { bytes[eq_idx - 1] } else { 0 };
            let after = bytes.get(eq_idx + 1).copied().unwrap_or(0);
            if before == b'!' || before == b'<' || before == b'>' || before == b'=' || after == b'='
            {
                return;
            }
            let key = t[..eq_idx].trim();
            if !key.is_empty()
                && key.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !key.chars().next().unwrap().is_ascii_digit()
            {
                out.push(key.to_string());
            }
        }
    };

    for ch in args.chars() {
        if let Some(quote) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = None;
            }
            current.push(ch);
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                flush(&current, &mut kwargs);
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    flush(&current, &mut kwargs);
    kwargs
}

fn scan_python_unexpected_kwargs(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let mut defs: HashMap<String, HashSet<String>> = HashMap::new();

    for line in content.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(caps) = py_def_re().captures(line) {
            let name = caps[1].to_string();
            if let Some(params) = parse_py_params(&caps[2]) {
                defs.insert(name, params);
            }
        }
    }

    if defs.is_empty() {
        return obs;
    }

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("def ") {
            continue;
        }
        for caps in py_call_re().captures_iter(line) {
            let m = caps.get(0).unwrap();
            // Skip method calls (`obj.fn(...)`).
            if m.start() > 0 && line.as_bytes()[m.start() - 1] == b'.' {
                continue;
            }
            let fn_name = &caps[1];
            let Some(params) = defs.get(fn_name) else {
                continue;
            };
            // Find matching closing paren on this line.
            let open_end = m.end();
            let rest = &line[open_end..];
            let mut depth = 1usize;
            let mut close_pos = None;
            for (i, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close_pos = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = close_pos else {
                continue;
            };
            let args = &rest[..end];
            for kw in extract_top_level_kwargs(args) {
                if !params.contains(&kw) {
                    let line_num = line_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "py_unexpected_kwarg_call".to_string(),
                        context: line.to_string(),
                        message: format!(
                            "Call to `{}` passes unexpected keyword argument `{}=` not declared in `def {}` signature",
                            fn_name, kw, fn_name
                        ),
                    });
                }
            }
        }
    }

    obs
}

fn scan_elixir_available_apply_mismatch(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Locate `def available?` / `def available?()` that probes Code.ensure_loaded?.
    let mut avail_start = None;
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("def available? do") || t.starts_with("def available?() do") {
            avail_start = Some(idx);
            break;
        }
    }
    let Some(start) = avail_start else {
        return obs;
    };
    let avail_indent = lines[start].chars().take_while(|c| *c == ' ' || *c == '\t').count();
    let mut avail_body = String::new();
    for line in lines.iter().skip(start + 1) {
        let t = line.trim();
        let ind = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        if ind == avail_indent && t == "end" {
            break;
        }
        avail_body.push_str(line);
        avail_body.push('\n');
    }
    if !avail_body.contains("ensure_loaded?") {
        return obs;
    }

    let checked_modules: HashSet<String> = elixir_mod_atom_re()
        .captures_iter(&avail_body)
        .map(|c| c[1].to_string())
        .collect();

    let ignored = [
        "Kernel",
        "Enum",
        "Map",
        "List",
        "String",
        "Code",
        "Keyword",
        "Logger",
        "Application",
        "File",
        "Path",
        "IO",
        "System",
        "Process",
        "Task",
        "DateTime",
        "NaiveDateTime",
        "Jason",
    ];

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue;
        }
        for caps in elixir_apply_mod_re().captures_iter(line) {
            let mod_name = &caps[1];
            if ignored.contains(&mod_name) || checked_modules.contains(mod_name) {
                continue;
            }
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_available_omits_apply_module".to_string(),
                context: line.to_string(),
                message: format!(
                    "`available?/0` omits `{}` which is invoked via `apply/3` on line {}",
                    mod_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_elixir_shift_zone_fallback(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("<%#") {
            continue;
        }
        let Some(caps) = elixir_shift_zone_re().captures(line) else {
            continue;
        };
        let input_var = &caps[1];
        // Check same line and up to 10 following lines for `{:error, _} -> <input_var>`.
        let window_end = (idx + 11).min(lines.len());
        for (w_idx, w_line) in lines.iter().enumerate().take(window_end).skip(idx) {
            let wt = w_line.trim_start();
            if wt.starts_with('#') {
                continue;
            }
            if let Some(ec) = elixir_shift_zone_err_fallback_re().captures(w_line) {
                if ec[1].trim() == input_var {
                    let line_num = w_idx + 1;
                    obs.push(Observation {
                        file_path: filepath.to_string(),
                        start_byte: 0,
                        end_byte: 0,
                        line: line_num,
                        column: 1,
                        kind: "contract_schism".to_string(),
                        construct: "elixir_shift_zone_silent_fallback".to_string(),
                        context: w_line.to_string(),
                        message: format!(
                            "`DateTime.shift_zone({}, \"Etc/UTC\")` silently falls back to `{}` on `{{:error, _}}` at line {}",
                            input_var, input_var, line_num
                        ),
                    });
                    break;
                }
            }
            if w_idx > idx && wt == "end" {
                break;
            }
        }
    }

    obs
}

fn scan_elixir_verify_nil_skip(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut in_verify: Option<(usize, String)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();

        if let Some((start_indent, _)) = &in_verify {
            if indent == *start_indent && t == "end" {
                in_verify = None;
                continue;
            }
        }

        if let Some(caps) = elixir_verify_def_re().captures(line) {
            in_verify = Some((indent, caps[1].to_string()));
            continue;
        }

        let Some((_, ref fn_name)) = in_verify else {
            continue;
        };

        let inline_match = elixir_nil_ok_inline_re().is_match(line);
        let multiline_match = elixir_nil_ok_skip_re().is_match(line)
            && !t.contains(" when ")
            && (t.ends_with(":ok")
                || lines.get(idx + 1).is_some_and(|next| next.trim() == ":ok"));

        if inline_match || multiline_match {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "elixir_verify_silent_nil_skip".to_string(),
                context: line.to_string(),
                message: format!(
                    "Verifier `{}` silently returns `:ok` on missing verification opt at line {} instead of failing closed",
                    fn_name, line_num
                ),
            });
        }
    }

    obs
}

fn scan_template_ambient_utc_now(filepath: &str, content: &str) -> Vec<Observation> {
    let mut obs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#')
            || t.starts_with("<%#")
            || t.starts_with("//")
            || t.contains("use_test_clock")
            || t.contains("raise ")
        {
            continue;
        }
        if utc_now_re().is_match(line) {
            let line_num = idx + 1;
            obs.push(Observation {
                file_path: filepath.to_string(),
                start_byte: 0,
                end_byte: 0,
                line: line_num,
                column: 1,
                kind: "contract_schism".to_string(),
                construct: "template_ambient_utc_now".to_string(),
                context: line.to_string(),
                message: format!(
                    "Ambient `DateTime.utc_now()` on line {} breaks deterministic `Clock.now()` contract",
                    line_num
                ),
            });
        }
    }
    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();

    for o in obs {
        if o.kind != "contract_schism" {
            continue;
        }

        match o.construct.as_str() {
            // CONTRACT-001: zero vocabulary overlap between impl and oracle test
            "contract_vocab_divergence" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-001".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestVocab => ImplVocab".to_string(),
                    blocking: true,
                    required_correction: "Implementation and oracle tests must share function vocabulary. Divergent vocabularies indicate the tests were rewritten to match the implementation (A9 contract schism) rather than validating an independent spec.".to_string(),
                    required_next_proof: "Oracle tests predate or are independently authored from the implementation; CI diff gate confirms no commit modifies both impl and oracle simultaneously.".to_string(),
                });
            }

            // CONTRACT-002: function shadow override
            "contract_fn_shadow" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-002".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "TestFnDef => ImplFnDef".to_string(),
                    blocking: true,
                    required_correction: "Non-trivial function names must not appear in both implementation and test source for the same module. Shadow definitions indicate a test rewriting the production API to match its own vocabulary.".to_string(),
                    required_next_proof: "Remove duplicate definition; oracle test calls through the standard public API without redefining it.".to_string(),
                });
            }

            // CONTRACT-003: Python unexpected keyword argument
            "py_unexpected_kwarg_call" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-003".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "CallSiteKwarg => DeclaredParam".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the missing optional parameter to the function signature or remove the unexpected keyword argument at the call site.".to_string(),
                    required_next_proof:
                        "Execute the error branch containing this call and verify no `TypeError: unexpected keyword argument` is raised.".to_string(),
                });
            }

            // CONTRACT-004: Elixir available?/0 omits module invoked via apply/3
            "elixir_available_omits_apply_module" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-004".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AvailableTrue => AllApplyTargetsLoaded".to_string(),
                    blocking: true,
                    required_correction:
                        "Add the module invoked via `apply/3` to the `Enum.all?` list checked by `available?/0`.".to_string(),
                    required_next_proof:
                        "Verify `available?/0` returns `false` when the omitted module is unloaded.".to_string(),
                });
            }

            // CONTRACT-005: DateTime.shift_zone(..., "Etc/UTC") silent fallback
            "elixir_shift_zone_silent_fallback" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-005".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "ShiftZoneError => ValidUtcDateTime".to_string(),
                    blocking: true,
                    required_correction:
                        "Return `{:error, reason}` or raise on `DateTime.shift_zone/2` failure instead of returning the unshifted input `DateTime`.".to_string(),
                    required_next_proof:
                        "Add a test verifying invalid/unresolvable timezones return an explicit error rather than silently preserving a non-UTC offset.".to_string(),
                });
            }

            // CONTRACT-006: verify_* silent {nil, _} -> :ok skip
            "elixir_verify_silent_nil_skip" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-006".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "MissingVerificationOpt => VerifiedOk".to_string(),
                    blocking: true,
                    required_correction:
                        "Fail closed with `{:error, ...}` when required verification opts are absent instead of returning `:ok`.".to_string(),
                    required_next_proof:
                        "Test calling the verifier with missing opts asserts a typed error (or requires an explicit guarded opt-out).".to_string(),
                });
            }

            // CONTRACT-007: DateTime.utc_now() inside template or Clock.now() module
            "template_ambient_utc_now" => {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CONTRACT-007".to_string(),
                    category: "contract".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: o.message.clone(),
                    forbidden_implication: "AmbientUtcNow => DeterministicClockNow".to_string(),
                    blocking: true,
                    required_correction:
                        "Replace `DateTime.utc_now()` with `Clock.now()` (or accept an injected timestamp parameter) to preserve deterministic replay.".to_string(),
                    required_next_proof:
                        "Verify generated/runtime code produces identical timestamps under a pinned test clock.".to_string(),
                });
            }

            _ => {}
        }
    }

    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_python_unexpected_kwarg_detail() {
        // Red witness from pre-fix scripts/airbus_oracle_daemon.py
        let src = r#"
def no_engine(kind):
    return {"error": "no_engine_for_kind", "kind": kind}

def solve(ex):
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "py_unexpected_kwarg_call");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-003");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_python_declared_kwarg_or_kwargs() {
        let src = r#"
def no_engine(kind, detail=None):
    return {"error": "no_engine_for_kind", "kind": kind, "detail": detail}

def helper(kind, **kwargs):
    return kwargs

def solve(ex):
    helper("classical", detail=str(ex))
    return no_engine("classical", detail=str(ex).splitlines()[0])
"#;
        let obs = scan_for_contract_smells("scripts/airbus_oracle_daemon.py", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_elixir_available_omitting_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_available_omits_apply_module");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-004");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_when_available_includes_apply_module() {
        let src = r#"
defmodule Demo.Ex4pm do
  def available? do
    Enum.all?([Ex4pm.Event, Ex4pm.EventLog, Ex4pm.OCEL.Writer], &Code.ensure_loaded?/1)
  end

  def export(log, :ocel2_json, _opts) do
    apply(Ex4pm.OCEL.Writer, :encode, [log])
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/ex4pm.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_shift_zone_silent_error_fallback() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> utc
    {:error, _} -> dt
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_shift_zone_silent_fallback");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-005");
    }

    #[test]
    fn no_false_positive_on_shift_zone_error_propagation() {
        let src = r#"
defp to_utc(dt) do
  case DateTime.shift_zone(dt, "Etc/UTC") do
    {:ok, utc} -> {:ok, utc}
    {:error, reason} -> {:error, {:shift_zone_failed, reason}}
  end
end
"#;
        let obs = scan_for_contract_smells("lib/demo/time.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_verify_ocel2_blocks_silent_nil_skip() {
        // Red witness from ash_pplan lib/ash_pplan/cgap_bridge.ex:477-481
        let src = r#"
  defp verify_ocel2_blocks(receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        :ok

      {blocks, hash_fun} when is_list(blocks) and is_function(hash_fun, 1) ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "elixir_verify_silent_nil_skip");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-006");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_guarded_root_or_fail_closed_verify() {
        let src = r#"
  defp verify_p28_parent_receipt(att, opts) do
    case Keyword.get(opts, :expected_upstream_receipt) do
      nil when is_root? ->
        :ok
      _ ->
        {:error, :spoliation}
    end
  end

  defp verify_ocel2_blocks(_receipts, opts) do
    case {Keyword.get(opts, :blocks), Keyword.get(opts, :hash_fun)} do
      {nil, _} ->
        {:error, :spoliation}
      _ ->
        :ok
    end
  end
"#;
        let obs = scan_for_contract_smells("lib/ash_pplan/cgap_bridge.ex", src);
        assert!(obs.is_empty());
    }

    #[test]
    fn detects_utc_now_in_receipt_template() {
        // Red witness from ash_pplan priv/ggen/ash-pplan-runtime-overlay/templates/receipt.ex.tmpl:13
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: DateTime.utc_now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].construct, "template_ambient_utc_now");
        let diags = evaluate(&obs);
        assert_eq!(diags[0].code, "ANTI-LLM-CONTRACT-007");
        assert!(diags[0].blocking);
    }

    #[test]
    fn no_false_positive_on_clock_now_in_template() {
        let src = r#"
defmodule <%= receipt_module %> do
  def new(subject, action, result, replay_key) do
    %__MODULE__{subject: subject, action: action, result: result, replay_key: replay_key, recorded_at: Clock.now()}
  end
end
"#;
        let obs = scan_for_contract_smells("templates/receipt.ex.tmpl", src);
        assert!(obs.is_empty());
    }
}
}

pub mod determinism {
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

        // CHEAT-009: printing GATE FAILURE / BENCH FAILURE without non-zero exit or panic
        if o.construct == "bench_gate_failure_no_exit" {
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-CHEAT-009".to_string(),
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
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\bRE_ZERO(?:IZE)?\s*=.*(?:(?:xor[bwlq]?|sub[bwlq]?|v?pxor|xorps|xorpd)(?:\\s\+|\s+)%(?:e|r|[xyz]mm)(?:\[[^\]]+\]\+|[a-z0-9]+))"#,
        )
        .expect("invalid static regex: ct disasm RE_ZERO")
    });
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
        assert_eq!(diags[0].code, "ANTI-LLM-CHEAT-009");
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
}
