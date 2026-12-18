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
        kind: "elixir_wait".to_string(),
        construct: construct.to_string(),
        context: context.to_string(),
        message: msg.to_string(),
    }
}

/// Scan Elixir (`.ex`/`.exs`) files for unbounded wait / timeout smells:
/// - `ANTI-LLM-WAIT-001` (blocking): `GenServer.call`/`Task.await` with explicit `:infinity`
/// - `ANTI-LLM-WAIT-002` (blocking): `:global.trans` with explicit `:infinity`
/// - `ANTI-LLM-WAIT-003` (warning): `System.cmd` without nearby `Task.yield`/`Task.shutdown`
/// - `ANTI-LLM-WAIT-005` (blocking): `:gen_tcp.accept/1` arity 1 without timeout
pub fn scan_elixir_wait(filepath: &str, content: &str) -> Vec<Observation> {
    if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
        return Vec::new();
    }

    static RE_WAIT_005: OnceLock<Regex> = OnceLock::new();
    let re_wait_005 = RE_WAIT_005.get_or_init(|| {
        Regex::new(r":gen_tcp\.accept\s*\([^,)]+\)").expect("static regex: wait 005")
    });

    let orig_lines: Vec<&str> = content.lines().collect();
    let stripped = hollow::strip_elixir_comments_and_strings(content);
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let mut obs = Vec::new();

    for (idx, sline) in stripped_lines.iter().enumerate() {
        let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");
        if sline.contains("GenServer.call") || sline.contains("Task.await") {
            let call_win = if sline.matches('(').count() > sline.matches(')').count() {
                stripped_lines[idx..].iter().take(3).copied().collect::<Vec<_>>().join(" ")
            } else {
                (*sline).to_string()
            };
            if call_win.contains(":infinity") {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-WAIT-001",
                    orig_ctx,
                    "GenServer.call/Task.await uses explicit :infinity timeout",
                ));
            }
        }

        if sline.contains(":global.trans") {
            let trans_win = if sline.matches('(').count() > sline.matches(')').count() {
                stripped_lines[idx..].iter().take(6).copied().collect::<Vec<_>>().join(" ")
            } else {
                (*sline).to_string()
            };
            if trans_win.contains(":infinity") {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-WAIT-002",
                    orig_ctx,
                    ":global.trans uses explicit :infinity timeout/retries",
                ));
            }
        }

        if sline.contains("System.cmd(") || sline.contains("System.cmd (") {
            let start = idx.saturating_sub(10);
            let end = (idx + 12).min(stripped_lines.len());
            let nearby = stripped_lines[start..end].join(" ");
            if !nearby.contains("Task.yield") && !nearby.contains("Task.shutdown") {
                obs.push(make_obs(
                    filepath,
                    idx + 1,
                    "ANTI-LLM-WAIT-003",
                    orig_ctx,
                    "System.cmd without nearby Task.yield/Task.shutdown timeout wrapper",
                ));
            }
        }

        if re_wait_005.is_match(sline) {
            obs.push(make_obs(
                filepath,
                idx + 1,
                "ANTI-LLM-WAIT-005",
                orig_ctx,
                ":gen_tcp.accept/1 blocks indefinitely without timeout",
            ));
        }
    }

    obs
}

pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
    let mut diags = Vec::new();
    for o in obs {
        if o.kind != "elixir_wait" {
            continue;
        }
        match o.construct.as_str() {
            "ANTI-LLM-WAIT-001" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-WAIT-001".to_string(),
                category: "unbounded_wait".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "GenServer.call or Task.await called with explicit :infinity timeout.".to_string(),
                forbidden_implication: "UnboundedWait => DeadlockOrHungProcess".to_string(),
                blocking: true,
                required_correction: "Pass an explicit bounded millisecond timeout and handle timeout exits.".to_string(),
                required_next_proof: "Test that a stalled callee triggers a bounded timeout.".to_string(),
            }),
            "ANTI-LLM-WAIT-002" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-WAIT-002".to_string(),
                category: "unbounded_wait".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: ":global.trans called with explicit :infinity.".to_string(),
                forbidden_implication: "UnboundedGlobalLock => ClusterWideDeadlock".to_string(),
                blocking: true,
                required_correction: "Specify a bounded retry count instead of :infinity.".to_string(),
                required_next_proof: "Test lock contention resolves with a bounded failure.".to_string(),
            }),
            "ANTI-LLM-WAIT-003" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-WAIT-003".to_string(),
                category: "unbounded_wait".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: "System.cmd invoked without a nearby Task.yield/Task.shutdown timeout wrapper.".to_string(),
                forbidden_implication: "UnboundedSubprocess => HungCaller".to_string(),
                blocking: false,
                required_correction: "Wrap System.cmd in Task.async + Task.yield/Task.shutdown with a bounded timeout.".to_string(),
                required_next_proof: "Verify a slow subprocess is terminated after the deadline.".to_string(),
            }),
            "ANTI-LLM-WAIT-005" => diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-WAIT-005".to_string(),
                category: "unbounded_wait".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: ":gen_tcp.accept/1 called without an explicit timeout argument.".to_string(),
                forbidden_implication: "UnboundedSocketAccept => StuckAcceptor".to_string(),
                blocking: true,
                required_correction: "Use :gen_tcp.accept(listen_socket, timeout_ms) and handle {:error, :timeout}.".to_string(),
                required_next_proof: "Test acceptor handles {:error, :timeout} and remains responsive.".to_string(),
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
    fn detects_wait_rules_and_respects_bounded_forms() {
        let src = "\
def demo(pid, task, ls) do
  GenServer.call(pid, :ping, :infinity)
  Task.await(task, :infinity)
  :global.trans({__MODULE__, :lock}, fn -> :ok end, [node()], :infinity)
  :gen_tcp.accept(ls)
  # bounded ok:
  GenServer.call(pid, :ping, 5_000)
  :gen_tcp.accept(ls, 5_000)
end

def bad_cmd do
  System.cmd(\"echo\", [\"hi\"])
end
";
        let obs = scan_elixir_wait("lib/wait_demo.ex", src);
        let diags = evaluate(&obs);
        let codes: Vec<(&str, bool)> = diags.iter().map(|d| (d.code.as_str(), d.blocking)).collect();
        assert_eq!(
            codes,
            vec![
                ("ANTI-LLM-WAIT-001", true),
                ("ANTI-LLM-WAIT-001", true),
                ("ANTI-LLM-WAIT-002", true),
                ("ANTI-LLM-WAIT-005", true),
                ("ANTI-LLM-WAIT-003", false),
            ]
        );

        let wrapped = "\
def good_cmd do
  t = Task.async(fn -> System.cmd(\"sleep\", [\"1\"]) end)
  Task.yield(t, 500) || Task.shutdown(t)
end
";
        assert!(evaluate(&scan_elixir_wait("lib/wait_ok.ex", wrapped)).is_empty());
    }
}
