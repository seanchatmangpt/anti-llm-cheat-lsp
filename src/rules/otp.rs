use std::sync::OnceLock;

use regex::Regex;

use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation, rules::hollow};

fn make_obs(filepath: &str, line: usize, construct: &str, context: &str, msg: &str) -> Observation {
    Observation {
        file_path: filepath.to_string(),
        start_byte: 0,
        end_byte: 0,
        line,
        column: 1,
        kind: "elixir_otp".to_string(),
        construct: construct.to_string(),
        context: context.to_string(),
        message: msg.to_string(),
    }
}

/// Scan Elixir (`.ex`/`.exs`) files for OTP supervision/monitoring smells:
/// - `ANTI-LLM-OTP-004` (warning): unlinked `Agent.start(`
/// - `ANTI-LLM-OTP-006` (blocking): discarded `_ = Process.monitor(` ref
pub fn scan_elixir_otp(filepath: &str, content: &str) -> Vec<Observation> {
    if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
        return Vec::new();
    }

    static RE_AGENT_START: OnceLock<Regex> = OnceLock::new();
    static RE_DISCARDED_MONITOR: OnceLock<Regex> = OnceLock::new();

    let re_agent_start =
        RE_AGENT_START.get_or_init(|| Regex::new(r"\bAgent\.start\s*\(").expect("static regex: agent start"));
    let re_discarded_monitor = RE_DISCARDED_MONITOR.get_or_init(|| {
        Regex::new(r"\b_\s*=\s*Process\.monitor\s*\(").expect("static regex: discarded monitor")
    });

    let orig_lines: Vec<&str> = content.lines().collect();
    let stripped = hollow::strip_elixir_comments_and_strings(content);
    let mut obs = Vec::new();

    for (idx, sline) in stripped.lines().enumerate() {
        let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");
        if re_agent_start.is_match(sline) {
            obs.push(make_obs(
                filepath,
                idx + 1,
                "ANTI-LLM-OTP-004",
                orig_ctx,
                "Unlinked Agent.start/1-2 bypasses supervision tree",
            ));
        }
        if re_discarded_monitor.is_match(sline) {
            obs.push(make_obs(
                filepath,
                idx + 1,
                "ANTI-LLM-OTP-006",
                orig_ctx,
                "Discarded Process.monitor ref prevents demonitor/correlation",
            ));
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();
    for o in obs {
        if o.kind != "elixir_otp" {
            continue;
        }
        match o.construct.as_str() {
            "ANTI-LLM-OTP-004" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OTP-004".to_string(),
                category: "otp_supervision".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Unlinked Agent.start() used — orphaned process outside supervision.".to_string(),
                forbidden_implication: "UnlinkedAgent => UnsupervisedLifecycle".to_string(),
                blocking: false,
                required_correction: "Use Agent.start_link/2 under a supervisor instead of Agent.start/2.".to_string(),
                required_next_proof: "Verify Agent lifecycle is tied to its supervisor.".to_string(),
            }),
            "ANTI-LLM-OTP-006" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-OTP-006".to_string(),
                category: "otp_supervision".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Process.monitor() reference discarded with `_ = Process.monitor(...)`.".to_string(),
                forbidden_implication: "DiscardedMonitorRef => UncorrelatedDownOrLeak".to_string(),
                blocking: true,
                required_correction: "Bind and store the monitor reference so :DOWN messages can be matched and demonitored.".to_string(),
                required_next_proof: "Verify :DOWN handling matches the stored ref and calls Process.demonitor/2.".to_string(),
            }),
            _ => {}
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_otp_rules_and_ignores_start_link_and_bound_ref() {
        let src = "\
def demo(pid) do
  {:ok, _} = Agent.start(fn -> %{} end)
  {:ok, _} = Agent.start_link(fn -> %{} end)
  _ = Process.monitor(pid)
  ref = Process.monitor(pid)
  ref
end
";
        let obs = scan_elixir_otp("lib/otp.ex", src);
        let diags = evaluate(&obs);
        let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
        assert_eq!(
            codes,
            vec![("ANTI-LLM-OTP-004", false), ("ANTI-LLM-OTP-006", true)]
        );
    }
}
