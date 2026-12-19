// Consolidated runtime and small rule modules.
// Each original file is wrapped in `pub mod <orig_name>` so
// `pub use runtime_and_small::*;` in `rules/mod.rs` preserves all paths and tests.

pub mod backpressure {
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
}

pub mod elixir_secrets {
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
            kind: "elixir_secret".to_string(),
            construct: construct.to_string(),
            context: context.to_string(),
            message: msg.to_string(),
        }
    }

    /// Scan Elixir (`.ex`/`.exs`) files for secret logging and error-leak patterns:
    /// - `SECRET-LOG-001` (blocking): raw sensitive var (`body`/`token`/`secret`/`password`/`pem`/`der`) inside `Logger.*` `inspect(...)`
    /// - `UNBOUNDED-INSPECT-001` (blocking): raw `inspect(e|reason)` / `Exception.message(e)` in `rescue`/`catch` `Logger.*` without `.__struct__` or `safe_reason_class`
    /// - `HTTP-ERR-LEAK-001` (blocking): `Exception.message` / `inspect` inside `send_json` error response
    pub fn scan_elixir_secrets(filepath: &str, content: &str) -> Vec<Observation> {
        if !(filepath.ends_with(".ex") || filepath.ends_with(".exs")) {
            return Vec::new();
        }

        static RE_LOGGER: OnceLock<Regex> = OnceLock::new();
        static RE_SENSITIVE_INSPECT: OnceLock<Regex> = OnceLock::new();
        static RE_UNBOUNDED_ERR_LOG: OnceLock<Regex> = OnceLock::new();
        static RE_SEND_JSON: OnceLock<Regex> = OnceLock::new();
        static RE_ERR_LEAK: OnceLock<Regex> = OnceLock::new();

        let re_logger = RE_LOGGER.get_or_init(|| {
            Regex::new(r"\bLogger\.(?:debug|info|warn|warning|error|notice|critical|alert|emergency)\b")
                .expect("static regex: logger")
        });
        let re_sensitive_inspect = RE_SENSITIVE_INSPECT.get_or_init(|| {
            Regex::new(
                r"\binspect\s*\(\s*(?:[a-z_][a-z0-9_]*_)?(?:body|token|secret|password|pem|der)\b\s*(?:,|\))",
            )
            .expect("static regex: sensitive inspect")
        });
        let re_unbounded_err_log = RE_UNBOUNDED_ERR_LOG.get_or_init(|| {
            Regex::new(r"(?:\binspect\s*\(\s*(?:_?(?:e|err|error|reason))\s*(?:,|\))|\bException\.message\s*\()")
                .expect("static regex: unbounded err log")
        });
        let re_send_json =
            RE_SEND_JSON.get_or_init(|| Regex::new(r"\bsend_json\s*\(").expect("static regex: send_json"));
        let re_err_leak = RE_ERR_LEAK.get_or_init(|| {
            Regex::new(r"(?:\bException\.message\s*\(|\binspect\s*\()").expect("static regex: err leak")
        });

        let orig_lines: Vec<&str> = content.lines().collect();
        let stripped = hollow::strip_elixir_comments_and_strings(content);
        let stripped_lines: Vec<&str> = stripped.lines().collect();
        let mut obs = Vec::new();

        let mut in_rescue_or_catch = false;
        let mut rescue_indent: usize = 0;

        for (idx, sline) in stripped_lines.iter().enumerate() {
            let t = sline.trim_start();
            let indent = sline.len().saturating_sub(t.len());

            if t == "rescue"
                || t.starts_with("rescue ")
                || t == "catch"
                || t.starts_with("catch ")
            {
                in_rescue_or_catch = true;
                rescue_indent = indent;
            } else if in_rescue_or_catch
                && (t == "after"
                    || t == "else"
                    || (t == "end" && indent <= rescue_indent)
                    || t.starts_with("def ")
                    || t.starts_with("defp "))
            {
                in_rescue_or_catch = false;
            }

            let window: String = {
                let mut parts: Vec<&str> = vec![*sline];
                if !sline.contains(')') || sline.matches('(').count() > sline.matches(')').count() {
                    for extra in stripped_lines[idx + 1..].iter().take(2) {
                        parts.push(*extra);
                        if extra.contains(')') {
                            break;
                        }
                    }
                }
                parts.join(" ")
            };
            let orig_ctx = orig_lines.get(idx).copied().unwrap_or("");

            if re_logger.is_match(sline) {
                if re_sensitive_inspect.is_match(&window)
                    && !window.contains(".__struct__")
                    && !window.contains("safe_reason_class")
                {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "SECRET-LOG-001",
                        orig_ctx,
                        "Raw sensitive variable inspected inside Logger call",
                    ));
                }
                if in_rescue_or_catch
                    && re_unbounded_err_log.is_match(&window)
                    && !window.contains(".__struct__")
                    && !window.contains("safe_reason_class")
                {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "UNBOUNDED-INSPECT-001",
                        orig_ctx,
                        "Raw exception/reason logged via inspect() or Exception.message() inside rescue/catch",
                    ));
                }
            }

            if re_send_json.is_match(sline) {
                let json_win = stripped_lines[idx..].iter().take(4).copied().collect::<Vec<_>>().join(" ");
                let looks_like_error_response = json_win.contains(":error")
                    || json_win.contains("error:")
                    || json_win.contains(" 4")
                    || json_win.contains(" 5")
                    || json_win.contains(",4")
                    || json_win.contains(",5");
                if looks_like_error_response && re_err_leak.is_match(&json_win) {
                    obs.push(make_obs(
                        filepath,
                        idx + 1,
                        "HTTP-ERR-LEAK-001",
                        orig_ctx,
                        "Exception.message() or inspect() leaked inside send_json error response",
                    ));
                }
            }
        }

        obs
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();
        for o in obs {
            if o.kind != "elixir_secret" {
                continue;
            }
            match o.construct.as_str() {
                "SECRET-LOG-001" => diags.push(AntiLlmDiagnostic {
                    code: "SECRET-LOG-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Logger call inspects a raw sensitive variable (body/token/secret/password/pem/der).".to_string(),
                    forbidden_implication: "SensitiveValueLogged => SecretMaterialExposed".to_string(),
                    blocking: true,
                    required_correction: "Log only redacted metadata (e.g. byte_size, digest prefix, or struct type) instead of inspect(sensitive_var).".to_string(),
                    required_next_proof: "Verify secret material does not appear in logs during a failing request test.".to_string(),
                }),
                "UNBOUNDED-INSPECT-001" => diags.push(AntiLlmDiagnostic {
                    code: "UNBOUNDED-INSPECT-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Logger call inside rescue/catch uses raw inspect(e|reason) or Exception.message(e) without .__struct__ or safe_reason_class.".to_string(),
                    forbidden_implication: "UnboundedErrorInspectLogged => PayloadOrSecretLeak".to_string(),
                    blocking: true,
                    required_correction: "Log e.__struct__ or safe_reason_class(reason) instead of raw inspect/Exception.message.".to_string(),
                    required_next_proof: "Trigger the rescue/catch branch with sensitive data in the exception and verify only the class is logged.".to_string(),
                }),
                "HTTP-ERR-LEAK-001" => diags.push(AntiLlmDiagnostic {
                    code: "HTTP-ERR-LEAK-001".to_string(),
                    category: "secret_leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "send_json error response embeds Exception.message() or inspect() output.".to_string(),
                    forbidden_implication: "InternalExceptionSerializedInHttpResponse => InformationDisclosure".to_string(),
                    blocking: true,
                    required_correction: "Return a stable, typed error code/message instead of raw Exception.message or inspect output.".to_string(),
                    required_next_proof: "Verify HTTP error responses contain only bounded error codes.".to_string(),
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
        fn detects_secret_log_unbounded_inspect_and_http_err_leak() {
            let src = "\
def handle(conn, body, token) do
  Logger.info(\"req=#{inspect(body)}\")
  Logger.debug(\"tok=#{inspect(token)}\")
  try do
    do_work()
  rescue
    e ->
      Logger.error(\"boom=#{inspect(e)}\")
      Logger.error(\"safe=#{inspect(e.__struct__)}\")
      send_json(conn, 500, %{error: Exception.message(e)})
  end
end
";
            let obs = scan_elixir_secrets("lib/web.ex", src);
            let diags = evaluate(&obs);
            let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
            assert_eq!(
                codes,
                vec!["SECRET-LOG-001", "SECRET-LOG-001", "UNBOUNDED-INSPECT-001", "HTTP-ERR-LEAK-001"]
            );
            assert!(diags.iter().all(|d| d.blocking));
        }

        #[test]
        fn ignores_safe_logging_and_comments() {
            let src = "\
# Logger.info(\"#{inspect(token)}\")
def handle(conn, e) do
  Logger.info(\"bytes=#{byte_size(body)}\")
  try do
    work()
  rescue
    e ->
      Logger.error(\"class=#{inspect(e.__struct__)}\")
      Logger.error(\"cls=#{safe_reason_class(e)}\")
      send_json(conn, 500, %{error: :internal_error})
  end
end
";
            let obs = scan_elixir_secrets("lib/clean.ex", src);
            assert!(evaluate(&obs).is_empty());
        }
    }
}

pub mod otp {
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
}

pub mod wait {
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
}

pub mod mutation {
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
            || path.contains("crates/chicago-tdd-lsp/")
            || path.contains("spec-harness/")
            || path.contains("src/observability/ocel/collector.rs")
            || path.contains("src/observability/weaver/types.rs")
            || path.contains("src/testing/effects.rs")
    }

    pub fn evaluate(
        obs: &[Observation],
        config: &crate::config::AntiLlmConfig,
    ) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            // Direct file write in LSP authority path
            if (o.construct == "std::fs::write"
                || o.construct == "tokio::fs::write"
                || o.construct == "File::create"
                || o.construct == "OpenOptions"
                || o.construct == "write_all")
                && !is_test_path(&o.file_path)
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-MUT-001".to_string(),
                    category: "mutation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Direct file write or file creation found in LSP authority path. The server is read-only by default.".to_string(),
                    forbidden_implication: "LSP observation => mutation authority".to_string(),
                    blocking: true,
                    required_correction: "Remove direct file write call. Route mutation requests via CodeAction to PackPlan intent instead.".to_string(),
                    required_next_proof: "Verify with read-only permission checks.".to_string(),
                });
            }

            // WorkspaceEdit used as receipt binding
            if (o.construct == "WorkspaceEdit"
                || o.message.contains("WorkspaceEdit used as receipt binding"))
                && !is_test_path(&o.file_path)
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-MUT-002".to_string(),
                    category: "mutation".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "WorkspaceEdit used directly as receipt binding or mutation proof.".to_string(),
                    forbidden_implication: "WorkspaceEdit => admitted receipt mutation".to_string(),
                    blocking: true,
                    required_correction: "WorkspaceEdit must represent a read-only template intent, not the final mutation receipt.".to_string(),
                    required_next_proof: "Enforce MutationGate and sign receipts independently.".to_string(),
                });
            }
        }

        diags
    }
}

pub mod refgraph {
    // Rule for cross-product #4 — transitive failset over the reference graph.
    //
    // Emits `ANTI-LLM-REFGRAPH-001` for each site that the bounded reference
    // closure (`parsers::refgraph`) proved to transitively depend on an
    // unwitnessed symbol. The diagnostic is a CANDIDATE-level signal: it is raised
    // only on explicit reverse-reachability within the stated depth bound, so a
    // site with no chain to a seed is never flagged.

    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.kind != "failset_member" {
                continue;
            }
            diags.push(AntiLlmDiagnostic {
                code: "ANTI-LLM-REFGRAPH-001".to_string(),
                category: "refgraph".to_string(),
                file_path: o.file_path.clone(),
                line: o.line,
                column: o.column,
                message: o.message.clone(),
                forbidden_implication: "DependentSite => Witnessed".to_string(),
                blocking: true,
                required_correction: "This symbol is reverse-reachable, within the bounded reference closure, from a symbol declared unwitnessed (`// @unwitnessed:`). A dependent of an unwitnessed symbol inherits its UNKNOWN status; it must not be treated as ADMITTED. Either discharge the seed symbol's witness or sever the reference dependency.".to_string(),
                required_next_proof: "Seed symbol carries an admitted witness (receipt with path/digest/boundary/negative-control), OR the reference edge to the seed is removed and re-scan shows the site absent from the failset.".to_string(),
            });
        }

        diags
    }
}

pub mod routes {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            // Route log treated as route execution
            if o.construct == "Routing to PackPlan"
                || o.context.contains("Routing to PackPlan -> Staging")
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ROUTE-001".to_string(),
                    category: "route".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Route log treated as route execution. A print or log of the route does not prove execution.".to_string(),
                    forbidden_implication: "Log(RouteIntent) => RouteExecution".to_string(),
                    blocking: true,
                    required_correction: "Collect concrete evidence at each step of the route (CodeAction, clap admission, PackPlan, Staging, MutationGate, Receipt).".to_string(),
                    required_next_proof: "Require active receipt matching the checkpoint.".to_string(),
                });
            }

            // Static scan substituted for route proof
            if (o.message.contains("static scan") && o.message.contains("route proof"))
                || o.construct == "static scan as route proof"
            {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-ROUTE-008".to_string(),
                    category: "route".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Static scan substituted for route proof. Lack of bad strings does not prove mutation was safely routed.".to_string(),
                    forbidden_implication: "¬KnownBadPath => AllMutation lawfully routed".to_string(),
                    blocking: true,
                    required_correction: "Use dynamic mutation gate check instead of static text scan checks.".to_string(),
                    required_next_proof: "Prove MutationGate denial handles unadmitted paths.".to_string(),
                });
            }
        }

        diags
    }
}

pub mod surface {
    use crate::{config::AntiLlmConfig, diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation], config: &AntiLlmConfig) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.construct.contains("tower-lsp") || o.construct.contains("tower_lsp") {
                // Downgrade to non-blocking for doc paths (historical references, archived tickets).
                let blocking = !config.surface_is_non_blocking(&o.file_path);
                let message = if blocking {
                    "Plain tower-lsp found in codebase. All tower LSP hosts must migrate to lsp-max."
                        .to_string()
                } else {
                    format!(
                        "Historical tower-lsp reference in documentation ({}). \
                    Non-blocking — update prose when convenient.",
                        o.file_path
                    )
                };
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-001".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message,
                    forbidden_implication: "Pass(plain LSP) => Pass(LSP 3.18)".to_string(),
                    blocking,
                    required_correction: "Replace plain 'tower-lsp' dependency and use 'lsp-max'. \
                    For doc-only references, add the path prefix to anti-llm.toml \
                    [surface] non_blocking_path_prefixes."
                        .to_string(),
                    required_next_proof: "Run cargo check / cargo test to verify lsp-max integration."
                        .to_string(),
                });
            }

            if o.construct == "PackObserver" || o.message.contains("observer dependency") {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-003".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: "Pack observer dependency treated as runtime authority.".to_string(),
                    forbidden_implication: "Pack observes surface => runtime uses surface".to_string(),
                    blocking: true,
                    required_correction:
                        "Do not use PackObserver/static analyzer results as runtime authority."
                            .to_string(),
                    required_next_proof: "Verify with active capability checks.".to_string(),
                });
            }

            if o.construct == "initialize without 3.18 caps" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-SURFACE-005".to_string(),
                    category: "surface".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message:
                        "LSP 3.18 claimed but initialize capability transcript lacks 3.18 support."
                            .to_string(),
                    forbidden_implication: "Basic LSP transcript => LSP 3.18".to_string(),
                    blocking: true,
                    required_correction: "Negotiate and log 3.18 inlineCompletion/foldingRange \
                    capability in initialize transcript."
                        .to_string(),
                    required_next_proof: "Provide a client-to-server initialize handshake transcript."
                        .to_string(),
                });
            }
        }

        diags
    }
}

pub mod trace {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    fn is_test_path(path: &str) -> bool {
        path.contains("tests/")
            || path.ends_with("_test.rs")
            || path.contains("/test/")
            || path.contains("fixtures/")
            || path.contains("benches/")
            || path.contains("examples/")
            || path.contains("build.rs")
    }

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            match o.construct.as_str() {
                // TRACE-001: inference_trace.push with constant string literal
                "trace_constant_push" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-001".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "inference_trace.push() with constant string literal in '{}' — fabricated trace evidence.",
                            o.context
                        ),
                        forbidden_implication: "TraceEntry => ComputedEvidence".to_string(),
                        blocking: true,
                        required_correction: "Replace constant string trace entries with dynamically constructed messages that include computed values (e.g., rule IDs, confidence scores, matched predicates). Static strings prove nothing.".to_string(),
                        required_next_proof: "Trace entries include computed values; step count equals algorithm-derived structural count (e.g., rule firings, decomposition depth).".to_string(),
                    });
                }

                // TRACE-002: hardcoded trace length assertion
                "trace_len_magic_assert" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-002".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "assert!(trace.len() == N) with literal integer in '{}' — hardcoded trace count.",
                            o.context
                        ),
                        forbidden_implication: "LenAssertion => DynamicTrace".to_string(),
                        blocking: true,
                        required_correction: "Derive expected step count from algorithm structure (e.g., rule count, composition table size) rather than embedding a magic literal. The count must vary with algorithm parameters.".to_string(),
                        required_next_proof: "Expected step count is computed from the input; hidden oracle with different parameters produces different step count.".to_string(),
                    });
                }

                // TRACE-003: format!() with no {} placeholders in trace push
                "trace_static_format" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-003".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "format!() with no {{}} interpolation in trace push in '{}' — static trace masquerading as computed.",
                            o.context
                        ),
                        forbidden_implication: "FormatCall => DynamicContent".to_string(),
                        blocking: true,
                        required_correction: "format!() calls in trace entries must inject computed values via {} placeholders. A format! with no interpolation is a string literal with extra ceremony.".to_string(),
                        required_next_proof: "All trace format strings contain at least one {} with a computed value (rule id, score, predicate, etc.).".to_string(),
                    });
                }

                // TRACE-004: uniform trace push across match arms
                "trace_uniform_arms" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-004".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "Identical trace entries across multiple match arms in '{}' — trace does not discriminate between cases.",
                            o.context
                        ),
                        forbidden_implication: "UniformTrace => CaseDiscrimination".to_string(),
                        blocking: true,
                        required_correction: "Each match arm must produce a trace entry that reflects the specific case matched (rule applied, conclusion drawn, etc.). Identical entries across arms mean the trace carries no algorithmic information.".to_string(),
                        required_next_proof: "Trace entries vary across match arms; inspector can reconstruct the execution path from the trace alone.".to_string(),
                    });
                }

                // TRACE-005: constant string push to inference trace field aliases
                "trace_alias_constant_push" if !is_test_path(&o.file_path) => {
                    diags.push(AntiLlmDiagnostic {
                        code: "ANTI-LLM-TRACE-005".to_string(),
                        category: "trace".to_string(),
                        file_path: o.file_path.clone(),
                        line: o.line,
                        column: o.column,
                        message: format!(
                            "Trace alias field push with constant string in '{}' — fabricated trace evidence via alias (reasoning_log, steps, chain, derivation, audit_trail, explanation_steps).",
                            o.context
                        ),
                        forbidden_implication: "AliasTraceEntry => ComputedEvidence".to_string(),
                        blocking: true,
                        required_correction: "Replace constant string trace entries with dynamically constructed messages including computed values (rule IDs, confidence scores, matched predicates). Field name aliases do not exempt from the no-static-trace law.".to_string(),
                        required_next_proof: "Trace alias entries include computed values; entries vary with algorithm inputs.".to_string(),
                    });
                }

                _ => {}
            }
        }

        diags
    }
}

pub mod typescript {
    use crate::{diagnostics::AntiLlmDiagnostic, observations::Observation};

    pub fn evaluate(obs: &[Observation]) -> Vec<AntiLlmDiagnostic> {
        let mut diags = Vec::new();

        for o in obs {
            if o.kind == "ts_smell" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-STRANGE-009".to_string(),
                    category: "typescript-smell".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("TypeScript code smell or stub detected: {}.", o.message),
                    forbidden_implication: "TypeScriptStub => AdmissibleCode".to_string(),
                    blocking: true,
                    required_correction:
                        "Remove ts-ignore, eslint-disable, unsafe casting (as any), or TODO stubs."
                            .to_string(),
                    required_next_proof: "Ensure typescript compiles strictly and uses explicit types."
                        .to_string(),
                });
            }

            if o.kind == "ts_claim" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CLAIM-005".to_string(),
                    category: "typescript-claim".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("Forbidden victory/done claim: {}.", o.message),
                    forbidden_implication: "StatusWord(CLAIMED) => Admitted".to_string(),
                    blocking: true,
                    required_correction: "Remove forbidden done/complete/victory words and replace with bounded status vocabulary.".to_string(),
                    required_next_proof: "Admissibility audit checks TS surfaces.".to_string(),
                });
            }

            if o.kind == "ts_leak" {
                diags.push(AntiLlmDiagnostic {
                    code: "ANTI-LLM-CLAIM-006".to_string(),
                    category: "typescript-leak".to_string(),
                    file_path: o.file_path.clone(),
                    line: o.line,
                    column: o.column,
                    message: format!("Vocabulary or naming fence violation in TypeScript: {}.", o.message),
                    forbidden_implication: "InternalTermLeak => PublicSurface".to_string(),
                    blocking: true,
                    required_correction: "Sanitize internal vocabulary terms (GALL, checkpoint, failset, etc.) or unauthorized naming (Nitro LSP) from TypeScript files.".to_string(),
                    required_next_proof: "Verify all file paths and contents comply with the public-facing language boundary.".to_string(),
                });
            }
        }

        diags
    }
}
