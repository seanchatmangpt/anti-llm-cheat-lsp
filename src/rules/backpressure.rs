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
        kind: "elixir_backpressure".to_string(),
        construct: construct.to_string(),
        context: context.to_string(),
        message: msg.to_string(),
    }
}

/// Scan Elixir (`.ex`/`.exs`) files for backpressure and unbounded-growth smells:
/// - `ANTI-LLM-BP-001` (blocking): sync `File.write`/`File.append`/`:file.write` inside `def handle_cast(`
/// - `ANTI-LLM-BP-002` (warning): `Task.Supervisor.start_child` without nearby `count_children`/`max_concurrency`/`max_children`
/// - `ANTI-LLM-BP-004` (warning): `Application.get_env`/`Keyword.get` with retention/ttl/timeout key defaulting to `:infinity`
pub fn scan_elixir_backpressure(filepath: &str, content: &str) -> Vec<Observation> {
    if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
        return Vec::new();
    }

    static RE_SYNC_FILE_WRITE: OnceLock<Regex> = OnceLock::new();
    static RE_INFINITY_DEFAULT: OnceLock<Regex> = OnceLock::new();

    let re_sync_write = RE_SYNC_FILE_WRITE.get_or_init(|| {
        Regex::new(r"(?:\bFile\.(?:write|append)!?|:file\.write)\s*\(")
            .expect("static regex: sync file write")
    });
    let re_inf_default = RE_INFINITY_DEFAULT.get_or_init(|| {
        Regex::new(
            r"(?:Application\.get_env|Keyword\.get)\s*\([^)]*(?:retention|ttl|timeout)[^)]*,\s*:infinity\b",
        )
        .expect("static regex: infinity default")
    });

    let orig_lines: Vec<&str> = content.lines().collect();
    let stripped = hollow::strip_elixir_comments_and_strings(content);
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let mut obs = Vec::new();

    let mut in_handle_cast = false;

    for (idx, sline) in stripped_lines.iter().enumerate() {
        let t = sline.trim_start();
        let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");

        if t.starts_with("def handle_cast(") {
            in_handle_cast = true;
        } else if in_handle_cast
            && (t.starts_with("def ") || t.starts_with("defp ") || t.starts_with("@impl"))
        {
            in_handle_cast = false;
        }

        if in_handle_cast && re_sync_write.is_match(sline) {
            obs.push(make_obs(
                filepath,
                idx + 1,
                "ANTI-LLM-BP-001",
                orig_ctx,
                "Synchronous file write inside handle_cast/2",
            ));
        }

        if sline.contains("Task.Supervisor.start_child(") {
            let start = idx.saturating_sub(15);
            let end = (idx + 16).min(stripped_lines.len());
            let nearby = stripped_lines[start..end].join(" ");
            if !nearby.contains("count_children")
                && !nearby.contains("max_concurrency")
                && !nearby.contains("max_children")
            {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-BP-002",
                    orig_ctx,
                    "Task.Supervisor.start_child without nearby concurrency bound check",
                ));
            }
        }

        if re_inf_default.is_match(sline) {
            obs.push(make_obs(
                filepath,
                idx + 1,
                "ANTI-LLM-BP-004",
                orig_ctx,
                "Retention/TTL/timeout config defaults to :infinity",
            ));
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();
    for o in obs {
        if o.kind != "elixir_backpressure" {
            continue;
        }
        match o.construct.as_str() {
            "ANTI-LLM-BP-001" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-BP-001".to_string(),
                category: "backpressure".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Synchronous File.write/File.append/:file.write inside def handle_cast/2 blocks the GenServer mailbox.".to_string(),
                forbidden_implication: "SyncIoInHandleCast => UnboundedMailboxGrowth".to_string(),
                blocking: true,
                required_correction: "Offload disk I/O to a bounded writer/task or use handle_call/2 for backpressure.".to_string(),
                required_next_proof: "Demonstrate mailbox stays bounded under sustained write load.".to_string(),
            }),
            "ANTI-LLM-BP-002" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-BP-002".to_string(),
                category: "backpressure".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Task.Supervisor.start_child invoked without nearby count_children/max_concurrency/max_children guard.".to_string(),
                forbidden_implication: "UnboundedTaskSpawn => ProcessExhaustion".to_string(),
                blocking: false,
                required_correction: "Check Task.Supervisor.count_children/1 or enforce max_children/max_concurrency.".to_string(),
                required_next_proof: "Test that spawning beyond the limit is rejected or queued.".to_string(),
            }),
            "ANTI-LLM-BP-004" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-BP-004".to_string(),
                category: "backpressure".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "Application.get_env/Keyword.get defaults a retention/ttl/timeout setting to :infinity.".to_string(),
                forbidden_implication: "UnboundedRetentionOrTimeoutDefault => ResourceLeak".to_string(),
                blocking: false,
                required_correction: "Provide a finite bounded default value for retention, TTL, or timeout.".to_string(),
                required_next_proof: "Verify default config value is a finite positive integer.".to_string(),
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
    fn detects_bp_rules() {
        let src = "\
def handle_cast({:log, data}, state) do
  File.write!(\"/tmp/x\", data)
  {:noreply, state}
end

def spawn(sup, fun) do
  Task.Supervisor.start_child(sup, fun)
end

def cfg(opts) do
  Keyword.get(opts, :request_timeout, :infinity)
  Application.get_env(:app, :retention_ms, :infinity)
end
";
        let obs = scan_elixir_backpressure("lib/bp.ex", src);
        let diags = evaluate(&obs);
        let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
        assert_eq!(
            codes,
            vec![
                ("ANTI-LLM-BP-001", true),
                ("ANTI-LLM-BP-002", false),
                ("ANTI-LLM-BP-004", false),
                ("ANTI-LLM-BP-004", false),
            ]
        );
    }

    #[test]
    fn ignores_bounded_task_supervisor_and_finite_defaults() {
        let src = "\
def spawn(sup, fun) do
  %{active: n} = Task.Supervisor.count_children(sup)
  if n < 10, do: Task.Supervisor.start_child(sup, fun), else: {:error, :overloaded}
end

def cfg(opts) do
  Keyword.get(opts, :request_timeout, 5_000)
end
";
        let obs = scan_elixir_backpressure("lib/bp_ok.ex", src);
        assert!(evaluate(&obs).is_empty());
    }
}
