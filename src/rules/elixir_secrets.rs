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
