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
