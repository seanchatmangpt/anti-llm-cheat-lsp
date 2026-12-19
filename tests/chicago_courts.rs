//! Consolidated Chicago outer-boundary integration courts for `anti-llm-cheat-lsp`.
//!
//! Absorbs `chicago_elixir_ast_court.rs`, `chicago_elixir_ast_diff_oracle_court.rs`,
//! and `chicago_lsp_court.rs` verbatim under per-suite `mod <orig_name>` namespaces
//! so helper names and imports cannot collide.

mod chicago_elixir_ast_court {
// Pure outer-boundary Chicago integration court for the Elixir AST scanner.
//
// Every test enters through `engine::scan_directory_with_config` +
// `engine::evaluate_diagnostics_with_config` or the compiled CLI binary
// (`CARGO_BIN_EXE_anti-llm-cheat-lsp`) over real `tempfile::tempdir()`
// `.ex`/`.exs` files on disk. Zero synthetic `Observation` /
// `AntiLlmDiagnostic` construction, zero mocks, and zero `#[ignore]`.
// Every violating mutant is paired with a clean control or decoy control.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anti_llm_cheat_lsp::config::AntiLlmConfig;
use anti_llm_cheat_lsp::diagnostics::AntiLlmDiagnostic;
use anti_llm_cheat_lsp::engine::{evaluate_diagnostics_with_config, scan_directory_with_config};

const BIN: &str = env!("CARGO_BIN_EXE_anti-llm-cheat-lsp");

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent directories");
    }
    fs::write(&full, content).expect("write fixture file");
}

fn scan_repo(root: &Path) -> Vec<AntiLlmDiagnostic> {
    let config = AntiLlmConfig::default();
    let dir = root.to_str().expect("tempdir utf-8 path");
    let obs = scan_directory_with_config(dir, &config);
    evaluate_diagnostics_with_config(&obs, &config)
}

fn scan_single_file(rel: &str, content: &str) -> Vec<AntiLlmDiagnostic> {
    let tmp = tempfile::tempdir().expect("create tempdir");
    write_repo_file(tmp.path(), rel, content);
    scan_repo(tmp.path())
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("execute anti-llm-cheat-lsp CLI")
}

fn has_code(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code)
}

fn has_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && d.blocking)
}

fn has_non_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && !d.blocking)
}

fn has_code_prefix(diags: &[AntiLlmDiagnostic], prefix: &str) -> bool {
    diags.iter().any(|d| d.code.starts_with(prefix))
}

fn matching_codes(diags: &[AntiLlmDiagnostic], prefix: &str) -> Vec<String> {
    diags.iter().filter(|d| d.code.starts_with(prefix)).map(|d| d.code.clone()).collect()
}

fn elixir_available() -> bool {
    Command::new("elixir").arg("-v").output().is_ok_and(|out| out.status.success())
}

fn assert_elixir_parses_with_oracle(path: &Path) {
    let path_str = path.to_str().expect("fixture path utf-8");
    let out = Command::new("elixir")
        .args([
            "-e",
            "path = hd(System.argv()); Code.string_to_quoted!(File.read!(path))",
            "--",
            path_str,
        ])
        .output()
        .expect("invoke elixir differential oracle");
    assert!(
        out.status.success(),
        "Elixir differential oracle rejected fixture {path_str}: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ── 1. Lexer/Parser resilience & Elixir 1.20.4 differential oracle ───────────

#[test]
fn elixir_parser_resilience_and_differential_oracle_paired_with_unclosed_mutant() {
    let complex_src = r#"defmodule Complex.Ledger do
  @moduledoc """
  Multi-line documentation mentioning decoys:
  rescue _ -> :ok
  catch _, _ -> :ok
  """

  defmodule Foo do
    defstruct [:value, :meta]
  end

  @pattern ~r/\A[a-z0-9_]+\z/i
  @raw_doc ~S"""
  Raw sigil heredoc with def verify_token(_), do: :ok
  and rescue _ -> :ok
  """

  def pattern, do: @pattern
  def raw_doc, do: @raw_doc

  def format_item(x) do
    chars = '''
    alpha
    beta
    '''
    label = """
    value=#{inspect(x)}
    chars=#{inspect(chars)}
    """
    foo = %Foo{value: x, meta: Map.put(%{}, :label, label)}
    {:ok, foo}
  end

  defp valid_key?(k) when is_binary(k) and byte_size(k) > 0, do: Regex.match?(@pattern, k)
  defp valid_key?(_), do: false

  def process(key, %Foo{meta: meta} = item) do
    with true <- valid_key?(key),
         {:ok, normalized} <- normalize(meta) do
      try do
        {:ok, %Foo{item | meta: normalized}}
      rescue
        e in ArgumentError -> {:error, {:bad_arg, Exception.message(e)}}
      catch
        kind, reason -> {:error, {:caught, kind, reason}}
      after
        :cleanup
      end
    else
      false -> {:error, :invalid_key}
      {:error, reason} -> {:error, reason}
    end
  end

  defp normalize(meta) when is_map(meta), do: {:ok, Map.get(meta, :label, "none")}
  defp normalize(_), do: {:error, :invalid_meta}
end
"#;

    let clean_tmp = tempfile::tempdir().expect("create clean tempdir");
    let clean_path = clean_tmp.path().join("lib/complex_ledger.ex");
    write_repo_file(clean_tmp.path(), "lib/complex_ledger.ex", complex_src);

    if elixir_available() {
        assert_elixir_parses_with_oracle(&clean_path);
    }

    let clean_diags = scan_repo(clean_tmp.path());
    assert!(
        !has_code(&clean_diags, "ANTI-LLM-ELIXIR-PARSE-001"),
        "valid complex Elixir module must emit 0 ANTI-LLM-ELIXIR-PARSE-001, got: {:?}",
        matching_codes(&clean_diags, "ANTI-LLM-ELIXIR-")
    );

    let broken_src = r#"defmodule Broken do
  def incomplete(x) do
    x + 1
"#;
    let broken_diags = scan_single_file("lib/broken.ex", broken_src);
    assert!(
        has_blocking(&broken_diags, "ANTI-LLM-ELIXIR-PARSE-001"),
        "unclosed defmodule must emit blocking ANTI-LLM-ELIXIR-PARSE-001, got: {:?}",
        matching_codes(&broken_diags, "ANTI-LLM-ELIXIR-")
    );
}

// ── 2. Hollow/Rescue decoy immunity ──────────────────────────────────────────

#[test]
fn elixir_hollow_and_rescue_swallows_vs_comment_doc_and_sigil_decoys() {
    let rescue_mutant = r#"defmodule BadRescue do
  def run(fun) do
    try do
      fun.()
    rescue
      _ -> :ok
    end
  end
end
"#;
    let rescue_diags = scan_single_file("lib/bad_rescue.ex", rescue_mutant);
    assert!(
        has_blocking(&rescue_diags, "ANTI-LLM-ELIXIR-HOLLOW-001"),
        "rescue _ -> :ok must emit blocking ANTI-LLM-ELIXIR-HOLLOW-001, got: {:?}",
        matching_codes(&rescue_diags, "ANTI-LLM-ELIXIR-")
    );

    let catch_mutant = r#"defmodule BadCatch do
  def run(fun) do
    try do
      fun.()
    catch
      _, _ -> :ok
    end
  end
end
"#;
    let catch_diags = scan_single_file("lib/bad_catch.ex", catch_mutant);
    assert!(
        has_blocking(&catch_diags, "ANTI-LLM-ELIXIR-HOLLOW-001"),
        "catch _, _ -> :ok must emit blocking ANTI-LLM-ELIXIR-HOLLOW-001, got: {:?}",
        matching_codes(&catch_diags, "ANTI-LLM-ELIXIR-")
    );

    let stub_mutant = r#"defmodule BadStub do
  def verify_token(_), do: :ok
end
"#;
    let stub_diags = scan_single_file("lib/bad_stub.ex", stub_mutant);
    assert!(
        has_blocking(&stub_diags, "ANTI-LLM-ELIXIR-HOLLOW-002"),
        "def verify_token(_), do: :ok must emit blocking ANTI-LLM-ELIXIR-HOLLOW-002, got: {:?}",
        matching_codes(&stub_diags, "ANTI-LLM-ELIXIR-")
    );

    let decoy_src = r#"defmodule CleanDecoy do
  @moduledoc """
  Examples of forbidden patterns (documentation only):
  rescue _ -> :ok
  catch _, _ -> :ok
  def verify_token(_), do: :ok
  """

  # rescue _ -> :ok
  # catch _, _ -> :ok
  # def verify_token(_), do: :ok

  @doc """
  Never write:
  rescue _ -> :ok
  catch _, _ -> :ok
  def verify_token(_), do: :ok
  """
  def describe do
    ~S"rescue _ -> :ok; catch _, _ -> :ok; def verify_token(_), do: :ok"
  end

  def execute(fun) do
    try do
      {:ok, fun.()}
    rescue
      e in RuntimeError -> {:error, {:runtime, Exception.message(e)}}
    catch
      kind, reason -> {:error, {kind, reason}}
    end
  end
end
"#;
    let decoy_diags = scan_single_file("lib/clean_decoy.ex", decoy_src);
    assert!(
        !has_code(&decoy_diags, "ANTI-LLM-ELIXIR-PARSE-001"),
        "clean decoy file must parse cleanly, got: {:?}",
        matching_codes(&decoy_diags, "ANTI-LLM-ELIXIR-")
    );
    assert!(
        !has_code_prefix(&decoy_diags, "ANTI-LLM-ELIXIR-HOLLOW-"),
        "comments/@doc/@moduledoc/~S decoys must emit 0 ANTI-LLM-ELIXIR-HOLLOW-*, got: {:?}",
        matching_codes(&decoy_diags, "ANTI-LLM-ELIXIR-")
    );
}

// ── 3. Contract & Auth paired courts ─────────────────────────────────────────

#[test]
fn elixir_contract_001_available_omits_apply_module() {
    let mutant = r#"defmodule Demo.Bridge do
  def available? do
    Code.ensure_loaded?(Reader)
  end

  def export(data) do
    apply(Writer, :run, [])
    {:ok, data}
  end
end
"#;
    let bad_diags = scan_single_file("lib/bridge.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-CONTRACT-001"),
        "available?/0 omitting Writer must emit blocking CONTRACT-001, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Bridge do
  def available? do
    Enum.all?([Reader, Writer], &Code.ensure_loaded?/1)
  end

  def export(data) do
    apply(Writer, :run, [])
    {:ok, data}
  end
end
"#;
    let ok_diags = scan_single_file("lib/bridge.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-CONTRACT-001"),
        "available?/0 checking Writer must emit 0 CONTRACT-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_contract_002_verify_sig_nil_skip() {
    let mutant = r#"defmodule Demo.Sig do
  def verify_sig(sig) do
    case sig do
      nil -> :ok
      bytes -> check_bytes(bytes)
    end
  end

  defp check_bytes(bytes) when is_binary(bytes) and byte_size(bytes) > 0, do: :ok
  defp check_bytes(_), do: {:error, :invalid_signature}
end
"#;
    let bad_diags = scan_single_file("lib/sig.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-CONTRACT-002"),
        "verify_sig nil -> :ok must emit blocking CONTRACT-002, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Sig do
  def verify_sig(sig) do
    case sig do
      nil -> {:error, :missing_signature}
      bytes -> check_bytes(bytes)
    end
  end

  defp check_bytes(bytes) when is_binary(bytes) and byte_size(bytes) > 0, do: :ok
  defp check_bytes(_), do: {:error, :invalid_signature}
end
"#;
    let ok_diags = scan_single_file("lib/sig.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-CONTRACT-002"),
        "verify_sig failing closed on nil must emit 0 CONTRACT-002, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_contract_003_shift_zone_silent_fallback() {
    let mutant = r#"defmodule Demo.Time do
  def to_utc(dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> utc
      {:error, _} -> dt
    end
  end
end
"#;
    let bad_diags = scan_single_file("lib/time.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-CONTRACT-003"),
        "DateTime.shift_zone fallback to dt must emit blocking CONTRACT-003, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Time do
  def to_utc(dt) do
    case DateTime.shift_zone(dt, "Etc/UTC") do
      {:ok, utc} -> {:ok, utc}
      {:error, reason} -> {:error, {:shift_zone_failed, reason}}
    end
  end
end
"#;
    let ok_diags = scan_single_file("lib/time.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-CONTRACT-003"),
        "DateTime.shift_zone propagating error must emit 0 CONTRACT-003, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_auth_001_store_module_default_ets() {
    let mutant = r#"defmodule Demo.Store do
  def pick_store(opts) do
    Map.get(opts, :store_module, DefaultEts)
  end
end
"#;
    let bad_diags = scan_single_file("lib/store.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-AUTH-001"),
        "Map.get(opts, :store_module, DefaultEts) must emit blocking AUTH-001, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Store do
  def pick_store(opts) do
    case Map.fetch(opts, :store_module) do
      {:ok, mod} -> {:ok, mod}
      :error -> {:error, :missing_store_module}
    end
  end
end
"#;
    let ok_diags = scan_single_file("lib/store.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-AUTH-001"),
        "Map.fetch(opts, :store_module) failing closed must emit 0 AUTH-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_auth_002_authorize_false_blocked_in_prod_allowed_in_tests() {
    let src = r#"defmodule Demo.Orders do
  def fetch(id) do
    Repo.get(Order, id, authorize?: false)
  end
end
"#;
    let prod_diags = scan_single_file("lib/orders.ex", src);
    assert!(
        has_blocking(&prod_diags, "ANTI-LLM-ELIXIR-AUTH-002"),
        "authorize?: false in lib/ must emit blocking AUTH-002, got: {:?}",
        matching_codes(&prod_diags, "ANTI-LLM-ELIXIR-")
    );

    let test_diags = scan_single_file("test/orders_test.exs", src);
    assert!(
        !has_code(&test_diags, "ANTI-LLM-ELIXIR-AUTH-002"),
        "authorize?: false inside *_test.exs must be allowed, got: {:?}",
        matching_codes(&test_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean_prod = r#"defmodule Demo.Orders do
  def fetch(id, actor) do
    Repo.get(Order, id, actor: actor, authorize?: true)
  end
end
"#;
    let clean_diags = scan_single_file("lib/orders.ex", clean_prod);
    assert!(
        !has_code(&clean_diags, "ANTI-LLM-ELIXIR-AUTH-002"),
        "authorize?: true in lib/ must emit 0 AUTH-002, got: {:?}",
        matching_codes(&clean_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_auth_003_hardcoded_system_actor_in_demo_reactor() {
    let mutant = r#"defmodule DemoReactor do
  use Reactor

  def execute(id) do
    Orders.update(id, actor: :system)
  end
end
"#;
    let bad_diags = scan_single_file("lib/demo_reactor.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-AUTH-003"),
        "actor: :system in DemoReactor must emit blocking AUTH-003, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule DemoReactor do
  use Reactor

  def execute(id, actor) do
    Orders.update(id, actor: actor)
  end
end
"#;
    let ok_diags = scan_single_file("lib/demo_reactor.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-AUTH-003"),
        "caller-threaded actor in DemoReactor must emit 0 AUTH-003, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

// ── 4. Oracle & Determinism paired courts ────────────────────────────────────

#[test]
fn elixir_oracle_001_unbounded_string_to_atom() {
    let mutant = r#"defmodule Demo.Atoms do
  def decode(raw), do: String.to_atom(raw)
end
"#;
    let bad_diags = scan_single_file("lib/atoms.ex", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-ORACLE-001"),
        "String.to_atom must emit non-blocking ORACLE-001, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Atoms do
  def decode(raw), do: String.to_existing_atom(raw)
end
"#;
    let ok_diags = scan_single_file("lib/atoms.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-ORACLE-001"),
        "String.to_existing_atom must emit 0 ORACLE-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_oracle_002_negative_index_wraparound() {
    let mutant = r#"defmodule Demo.Index do
  def pick(xs, n), do: Enum.at(xs, n - 1)
end
"#;
    let bad_diags = scan_single_file("lib/index.ex", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-ORACLE-002"),
        "Enum.at(xs, n - 1) must emit non-blocking ORACLE-002, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Index do
  def pick(xs, idx) when is_integer(idx) and idx >= 0, do: Enum.at(xs, idx)
  def pick(_xs, _idx), do: nil
end
"#;
    let ok_diags = scan_single_file("lib/index.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-ORACLE-002"),
        "guarded non-negative Enum.at must emit 0 ORACLE-002, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_oracle_003_verify_roundtrip_missing_transitions() {
    let mutant = r#"defmodule Demo.Roundtrip do
  def verify_roundtrip(model) do
    length(model.states) == length(model.goals)
  end
end
"#;
    let bad_diags = scan_single_file("lib/roundtrip.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-ORACLE-003"),
        "verify_roundtrip omitting transitions must emit blocking ORACLE-003, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Roundtrip do
  def verify_roundtrip(model) do
    length(model.states) == length(model.goals) and
      Enum.all?(model.transitions, &is_map/1)
  end
end
"#;
    let ok_diags = scan_single_file("lib/roundtrip.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-ORACLE-003"),
        "verify_roundtrip covering transitions must emit 0 ORACLE-003, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_oracle_004_discarded_unresolved_checkpoint() {
    let mutant = r#"defmodule Demo.Checkpoint do
  def load(res) do
    case res do
      {:ok, _unresolved} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end
end
"#;
    let bad_diags = scan_single_file("lib/checkpoint.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-ORACLE-004"),
        "{{:ok, _unresolved}} must emit blocking ORACLE-004, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Checkpoint do
  def load(res) do
    case res do
      {:ok, resolved} -> {:ok, resolved}
      {:error, reason} -> {:error, reason}
    end
  end
end
"#;
    let ok_diags = scan_single_file("lib/checkpoint.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-ORACLE-004"),
        "explicitly handled checkpoint result must emit 0 ORACLE-004, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_oracle_005_loud_skip_returning_ok() {
    let mutant = r#"defmodule Demo.Gate do
  def run_step(mode) do
    case mode do
      :skip ->
        IO.puts("LOUD_SKIP step omitted")
        :ok
      :run ->
        {:ok, :ran}
    end
  end
end
"#;
    let bad_diags = scan_single_file("lib/gate.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-ORACLE-005"),
        "LOUD_SKIP returning :ok must emit blocking ORACLE-005, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Gate do
  def run_step(mode) do
    case mode do
      :skip ->
        IO.puts("LOUD_SKIP step omitted")
        {:error, :skipped}
      :run ->
        {:ok, :ran}
    end
  end
end
"#;
    let ok_diags = scan_single_file("lib/gate.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-ORACLE-005"),
        "LOUD_SKIP returning {{:error, :skipped}} must emit 0 ORACLE-005, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_det_001_unsorted_mapset_to_list_in_canonical_digest() {
    let mutant = r#"defmodule Demo.Digest do
  def canonical_digest(set) do
    items = MapSet.to_list(set)
    :erlang.term_to_binary(items, [:deterministic])
  end
end
"#;
    let bad_diags = scan_single_file("lib/digest.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-DET-001"),
        "unsorted MapSet.to_list in canonical_digest must emit blocking DET-001, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Digest do
  def canonical_digest(set) do
    items = set |> MapSet.to_list() |> Enum.sort()
    :erlang.term_to_binary(items, [:deterministic])
  end
end
"#;
    let ok_diags = scan_single_file("lib/digest.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-DET-001"),
        "sorted MapSet.to_list in canonical_digest must emit 0 DET-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_det_002_term_to_binary_without_deterministic() {
    let mutant = r#"defmodule Demo.Codec do
  def encode(term) do
    :erlang.term_to_binary(term)
  end
end
"#;
    let bad_diags = scan_single_file("lib/codec.ex", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-DET-002"),
        ":erlang.term_to_binary without :deterministic must emit blocking DET-002, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Codec do
  def encode(term) do
    :erlang.term_to_binary(term, [:deterministic])
  end
end
"#;
    let ok_diags = scan_single_file("lib/codec.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-DET-002"),
        ":erlang.term_to_binary with :deterministic must emit 0 DET-002, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

// ── 5. Test & OTP paired courts ──────────────────────────────────────────────

#[test]
fn elixir_test_001_vacuous_assertions() {
    let assert_true_mutant = r#"defmodule VacuousTrueTest do
  use ExUnit.Case

  test "always passes" do
    assert(true)
  end
end
"#;
    let true_diags = scan_single_file("test/vacuous_true_test.exs", assert_true_mutant);
    assert!(
        has_blocking(&true_diags, "ANTI-LLM-ELIXIR-TEST-001"),
        "assert(true) must emit blocking TEST-001, got: {:?}",
        matching_codes(&true_diags, "ANTI-LLM-ELIXIR-")
    );

    let in_zero_one_mutant = r#"defmodule VacuousRangeTest do
  use ExUnit.Case

  test "passes for zero or one" do
    count = 1
    assert count in [0, 1]
  end
end
"#;
    let range_diags = scan_single_file("test/vacuous_range_test.exs", in_zero_one_mutant);
    assert!(
        has_blocking(&range_diags, "ANTI-LLM-ELIXIR-TEST-001"),
        "assert count in [0, 1] must emit blocking TEST-001, got: {:?}",
        matching_codes(&range_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule ConcreteTest do
  use ExUnit.Case

  test "verifies exact output" do
    assert 21 + 21 == 42
  end
end
"#;
    let ok_diags = scan_single_file("test/concrete_test.exs", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-TEST-001"),
        "concrete equality assertion must emit 0 TEST-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_test_002_ignore_module_conflict_without_on_exit() {
    let mutant = r#"defmodule ConflictTest do
  use ExUnit.Case

  setup do
    Code.put_compiler_option(:ignore_module_conflict, true)
    :ok
  end
end
"#;
    let bad_diags = scan_single_file("test/conflict_test.exs", mutant);
    assert!(
        has_blocking(&bad_diags, "ANTI-LLM-ELIXIR-TEST-002"),
        "ignore_module_conflict without on_exit must emit blocking TEST-002, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule ConflictTest do
  use ExUnit.Case

  setup do
    prev = Code.get_compiler_option(:ignore_module_conflict)
    Code.put_compiler_option(:ignore_module_conflict, true)
    on_exit(fn -> Code.put_compiler_option(:ignore_module_conflict, prev) end)
    :ok
  end
end
"#;
    let ok_diags = scan_single_file("test/conflict_test.exs", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-TEST-002"),
        "ignore_module_conflict restored in on_exit must emit 0 TEST-002, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_test_003_test_helper_non_empty_exclude() {
    let mutant = r#"ExUnit.start()
ExUnit.configure(exclude: [:slow])
"#;
    let bad_diags = scan_single_file("test/test_helper.exs", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-TEST-003"),
        "test_helper.exs exclude: [:slow] must emit non-blocking TEST-003, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"ExUnit.start()
ExUnit.configure(exclude: [])
"#;
    let ok_diags = scan_single_file("test/test_helper.exs", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-TEST-003"),
        "test_helper.exs exclude: [] must emit 0 TEST-003, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_otp_001_task_await_infinity() {
    let mutant = r#"defmodule Demo.Worker do
  def wait(t), do: Task.await(t, :infinity)
end
"#;
    let bad_diags = scan_single_file("lib/worker.ex", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-OTP-001"),
        "Task.await(t, :infinity) must emit non-blocking OTP-001, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Worker do
  def wait(t), do: Task.await(t, 5_000)
end
"#;
    let ok_diags = scan_single_file("lib/worker.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-OTP-001"),
        "bounded Task.await must emit 0 OTP-001, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_otp_002_receive_without_after() {
    let mutant = r#"defmodule Demo.Inbox do
  def wait_msg do
    receive do
      {:msg, payload} -> payload
    end
  end
end
"#;
    let bad_diags = scan_single_file("lib/inbox.ex", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-OTP-002"),
        "receive without after must emit non-blocking OTP-002, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Inbox do
  def wait_msg do
    receive do
      {:msg, payload} -> {:ok, payload}
    after
      5_000 -> {:error, :timeout}
    end
  end
end
"#;
    let ok_diags = scan_single_file("lib/inbox.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-OTP-002"),
        "receive with after timeout must emit 0 OTP-002, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

#[test]
fn elixir_otp_003_public_named_ets_table() {
    let mutant = r#"defmodule Demo.Cache do
  def init do
    :ets.new(:t, [:public, :named_table])
  end
end
"#;
    let bad_diags = scan_single_file("lib/cache.ex", mutant);
    assert!(
        has_non_blocking(&bad_diags, "ANTI-LLM-ELIXIR-OTP-003"),
        ":ets.new(:t, [:public, :named_table]) must emit non-blocking OTP-003, got: {:?}",
        matching_codes(&bad_diags, "ANTI-LLM-ELIXIR-")
    );

    let clean = r#"defmodule Demo.Cache do
  def init do
    :ets.new(:t, [:protected, :named_table])
  end
end
"#;
    let ok_diags = scan_single_file("lib/cache.ex", clean);
    assert!(
        !has_code(&ok_diags, "ANTI-LLM-ELIXIR-OTP-003"),
        ":ets.new(:t, [:protected, :named_table]) must emit 0 OTP-003, got: {:?}",
        matching_codes(&ok_diags, "ANTI-LLM-ELIXIR-")
    );
}

// ── 6. CLI smoke test ────────────────────────────────────────────────────────

#[test]
fn cli_scan_reports_elixir_hollow_mutant_and_zero_on_clean_decoy_repo() {
    let mutant_tmp = tempfile::tempdir().expect("create mutant tempdir");
    write_repo_file(
        mutant_tmp.path(),
        "lib/mutant.ex",
        r#"defmodule Mutant do
  def run(fun) do
    try do
      fun.()
    rescue
      _ -> :ok
    end
  end
end
"#,
    );
    let mutant_dir = mutant_tmp.path().to_str().expect("mutant dir utf-8");
    let mutant_out = run_cli(&["scan", "--dir", mutant_dir]);
    let mutant_stdout = String::from_utf8_lossy(&mutant_out.stdout);
    let mutant_stderr = String::from_utf8_lossy(&mutant_out.stderr);
    assert!(
        mutant_stdout.contains("ANTI-LLM-ELIXIR-HOLLOW-001"),
        "CLI scan must print ANTI-LLM-ELIXIR-HOLLOW-001 on mutant; stdout={mutant_stdout} stderr={mutant_stderr}"
    );

    let clean_tmp = tempfile::tempdir().expect("create clean decoy tempdir");
    write_repo_file(
        clean_tmp.path(),
        "lib/decoy.ex",
        r#"defmodule CleanDecoy do
  @moduledoc """
  Decoy prose only: rescue _ -> :ok
  """

  # catch _, _ -> :ok
  @doc """
  def verify_token(_), do: :ok
  """
  def note, do: ~S"rescue _ -> :ok"

  def safe(fun) do
    try do
      {:ok, fun.()}
    rescue
      e in RuntimeError -> {:error, Exception.message(e)}
    end
  end
end
"#,
    );
    let clean_dir = clean_tmp.path().to_str().expect("clean dir utf-8");
    let clean_out = run_cli(&["scan", "--dir", clean_dir]);
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr);
    assert!(
        clean_out.status.success(),
        "CLI scan must succeed on clean decoy repo; stderr={clean_stderr}"
    );
    assert!(
        !clean_stdout.contains("ANTI-LLM-ELIXIR-"),
        "CLI scan must emit 0 ANTI-LLM-ELIXIR-* diagnostics on clean decoy repo; stdout={clean_stdout}"
    );
}
}

mod chicago_elixir_ast_diff_oracle_court {
// Structural differential oracle Chicago court comparing
// `anti_llm_cheat_lsp::parsers::elixir_ast::parse_elixir_source` against the
// real Elixir 1.20.4 (`OTP 29`) parser via `Code.string_to_quoted!/2`.
//
// Every test invokes the real `elixir` binary (preferring
// `/Users/sac/.asdf/shims/elixir`, falling back to `elixir` on `PATH`) in a
// single batched run over real `.ex` files written to `tempfile::tempdir()`.
// Zero mocks, zero `#[ignore]`, zero synthetic observations.
//
// The 38 valid fixtures cover pipes, captures, interpolated and raw heredocs,
// sigils (`~r`, `~s`, `~S`, `~c`, `~C`, `~w`), nested `defmodule`,
// `defprotocol`/`defimpl`, `defmacro`/`defmacrop`, inline `do:`,
// `:erlang.term_to_binary`, `:ets.*`, multi-line guards, `with ... else`,
// `try`/`rescue`/`catch`/`after`/`else`, implicit `def ... rescue`,
// `case`/`cond`/`receive`/`after`, anonymous `fn -> end`,
// `@spec`/`@doc`/`@moduledoc`, charlists, binary bitstrings, structs, and map
// updates. Seven broken-syntax mutants verify the real Elixir oracle rejects
// invalid syntax.
//
// Known parser divergences discovered by this differential court are asserted
// explicitly so fixes promote them into the strict exact-match pool instead of
// being silently masked:
// 1. `binary_bitstrings`: `split_top_level_commas` does not track `<<...>>`
//    depth, inflating `decode/1` arities to segment counts (`4` and `2`).
// 2. `defprotocol_defimpl`: `defprotocol`/`defimpl` bodies flow through
//    `parse_section` -> `scan_expr` instead of `parse_items`, dropping their
//    contained `def` declarations.
// 3. `ElixirAst::all_clauses`: double-counts `rescue`/`catch`/`else` clauses
//    inside `FuncDef` (they are pushed to both `func_extras` and
//    `scope.clauses`, and `all_clauses` chains both).
// 4. `multiline_guards`: `parse_func_def` does not skip newlines before
//    checking `when`, leaving `guard_raw == None` even though `validate/1`,
//    `allowed?/1`, and `String.trim` still appear at module scope.
// 5. `heredoc_interpolation` / `sigil_all_kinds`: `lexer::consume_interpolation_inner`
//    keeps `#{...}` verbatim inside string/sigil tokens instead of lexing
//    embedded expressions as `Call` nodes (the oracle script mirrors this
//    boundary for strict comparison of non-interpolated remote calls).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anti_llm_cheat_lsp::parsers::elixir_ast::{parse_elixir_source, ElixirAst};
use serde::Deserialize;

const PREFERRED_ELIXIR: &str = "/Users/sac/.asdf/shims/elixir";

const ORACLE_SCRIPT: &str = r#"
defmodule DiffOracle do
  def extract(file_path) do
    src = File.read!(file_path)
    ast = Code.string_to_quoted!(src, file: file_path, columns: true, token_metadata: false)
    acc = %{modules: [], defs: [], remote_calls: [], rescues: 0, catches: 0, elses: 0}
    acc = walk(ast, acc)
    %{
      modules: Enum.reverse(acc.modules),
      defs: Enum.reverse(acc.defs),
      remote_calls: Enum.reverse(acc.remote_calls),
      rescues: acc.rescues,
      catches: acc.catches,
      elses: acc.elses
    }
  end

  defp mod_name({:__aliases__, _, parts}), do: Enum.map_join(parts, ".", &to_string/1)
  defp mod_name(atom) when is_atom(atom), do: ":" <> Atom.to_string(atom)
  defp mod_name(_), do: nil

  defp call_head({:when, _, [head | _]}), do: call_head(head)
  defp call_head({name, _, args}) when is_atom(name) do
    arity = if is_list(args), do: length(args), else: 0
    {Atom.to_string(name), arity}
  end
  defp call_head(_), do: nil

  defp walk(node, acc) when is_list(node) do
    Enum.reduce(node, acc, &walk/2)
  end

  defp walk({:defmodule, _, [alias_ast, body]}, acc) do
    acc =
      case mod_name(alias_ast) do
        nil -> acc
        name -> %{acc | modules: [name | acc.modules]}
      end
    walk(body, acc)
  end

  defp walk({kind, _, [head | rest]}, acc)
       when kind in [:def, :defp, :defmacro, :defmacrop, :defguard, :defguardp, :defdelegate] do
    acc =
      case call_head(head) do
        {name, arity} -> %{acc | defs: [[Atom.to_string(kind), name, arity] | acc.defs]}
        nil -> acc
      end
    acc =
      case head do
        {:when, _, [inner, guard]} ->
          acc = walk_default_args(inner, acc)
          walk(guard, acc)
        _ ->
          walk_default_args(head, acc)
      end
    walk(rest, acc)
  end

  defp walk({:@, _, [{attr, _, _}]}, acc)
       when attr in [
              :doc, :moduledoc, :typedoc, :shortdoc, :spec, :type, :typep,
              :opaque, :callback, :macrocallback, :optional_callbacks, :impl,
              :derive, :behaviour, :behavior
            ] do
    acc
  end

  defp walk({:&, _, [{:/, _, [{{:., _, _}, _, _}, arity]}]}, acc) when is_integer(arity) do
    acc
  end

  defp walk({:|>, _, [lhs, rhs]}, acc) do
    acc = walk(lhs, acc)
    walk(rhs, acc)
  end

  defp walk({:try, _, [blocks]}, acc) when is_list(blocks) do
    Enum.reduce(blocks, acc, fn
      {:rescue, clauses}, a when is_list(clauses) ->
        a = %{a | rescues: a.rescues + count_arrows(clauses)}
        walk(clauses, a)
      {:catch, clauses}, a when is_list(clauses) ->
        a = %{a | catches: a.catches + count_arrows(clauses)}
        walk(clauses, a)
      {:else, clauses}, a when is_list(clauses) ->
        a = %{a | elses: a.elses + count_arrows(clauses)}
        walk(clauses, a)
      {_k, v}, a ->
        walk(v, a)
      other, a ->
        walk(other, a)
    end)
  end

  defp walk({:with, _, args}, acc) when is_list(args) do
    Enum.reduce(args, acc, fn
      kw, a when is_list(kw) ->
        Enum.reduce(kw, a, fn
          {:else, clauses}, aa when is_list(clauses) ->
            aa = %{aa | elses: aa.elses + count_arrows(clauses)}
            walk(clauses, aa)
          {_k, v}, aa ->
            walk(v, aa)
          other, aa ->
            walk(other, aa)
        end)
      other, a ->
        walk(other, a)
    end)
  end

  # Implicit def rescue/catch/else tuples (must precede generic {a, b} clause).
  defp walk({:rescue, clauses}, acc) when is_list(clauses) do
    acc = %{acc | rescues: acc.rescues + count_arrows(clauses)}
    walk(clauses, acc)
  end
  defp walk({:catch, clauses}, acc) when is_list(clauses) do
    acc = %{acc | catches: acc.catches + count_arrows(clauses)}
    walk(clauses, acc)
  end
  defp walk({:else, clauses}, acc) when is_list(clauses) do
    if has_arrows?(clauses) do
      acc = %{acc | elses: acc.elses + count_arrows(clauses)}
      walk(clauses, acc)
    else
      walk(clauses, acc)
    end
  end

  # Mirror lexer boundary: #{...} inside interpolated strings/sigils is kept verbatim.
  defp walk({:<<>>, _, parts}, acc) when is_list(parts), do: acc
  defp walk({sigil, _, _}, acc)
       when sigil in [:sigil_s, :sigil_r, :sigil_c, :sigil_w, :sigil_S, :sigil_R, :sigil_C, :sigil_W] do
    acc
  end

  defp walk({{:., _, [recv, name]}, _, args}, acc) when is_atom(name) do
    acc =
      case mod_name(recv) do
        nil -> acc
        r -> %{acc | remote_calls: [r <> "." <> Atom.to_string(name) | acc.remote_calls]}
      end
    acc = walk(recv, acc)
    walk(args, acc)
  end
  defp walk({{:., _, [recv]}, _, args}, acc) do
    acc = walk(recv, acc)
    walk(args, acc)
  end

  defp walk({a, b}, acc) do
    acc = walk(a, acc)
    walk(b, acc)
  end

  defp walk({_, _, args}, acc) when is_list(args), do: walk(args, acc)
  defp walk(_, acc), do: acc

  defp walk_default_args({_name, _, args}, acc) when is_list(args) do
    Enum.reduce(args, acc, fn
      {:\\, _, [_pat, default]}, a -> walk(default, a)
      _, a -> a
    end)
  end
  defp walk_default_args(_, acc), do: acc

  defp has_arrows?(clauses), do: Enum.any?(clauses, &match?({:->, _, _}, &1))
  defp count_arrows(clauses), do: Enum.count(clauses, &match?({:->, _, _}, &1))
end

dir = hd(System.argv())
results =
  dir
  |> File.ls!()
  |> Enum.filter(&String.ends_with?(&1, ".ex"))
  |> Enum.sort()
  |> Map.new(fn file ->
    name = String.trim_trailing(file, ".ex")
    {name, DiffOracle.extract(Path.join(dir, file))}
  end)

IO.puts(JSON.encode!(results))
"#;

const REJECT_SCRIPT: &str = r#"
dir = hd(System.argv())
report =
  dir
  |> File.ls!()
  |> Enum.filter(&String.ends_with?(&1, ".ex"))
  |> Enum.sort()
  |> Map.new(fn file ->
    name = String.trim_trailing(file, ".ex")
    path = Path.join(dir, file)
    src = File.read!(path)
    try do
      Code.string_to_quoted!(src, file: path)
      {name, "accepted"}
    rescue
      e in [SyntaxError, TokenMissingError, MismatchedDelimiterError] ->
        {name, Atom.to_string(e.__struct__)}
    end
  end)

IO.puts(JSON.encode!(report))
"#;

struct Fixture {
    name: &'static str,
    src: &'static str,
}

const VALID_FIXTURES: &[Fixture] = &[
    Fixture {
        name: "pipe_chain_basic",
        src: r#"defmodule PipeChain do
  def normalize(input) do
    input
    |> String.trim()
    |> String.downcase()
    |> String.split(",")
    |> Enum.map(&String.trim/1)
  end
end
"#,
    },
    Fixture {
        name: "pipe_parenless_erlang",
        src: r#"defmodule PipeErlang do
  def digest(term) do
    term
    |> :erlang.term_to_binary
    |> :erlang.phash2
  end

  def encode(term) do
    term
    |> :erlang.term_to_binary
    |> Base.encode16
  end
end
"#,
    },
    Fixture {
        name: "pipe_into_case",
        src: r#"defmodule PipeCase do
  def classify(raw) do
    raw
    |> String.trim()
    |> case do
      "" -> {:error, :empty}
      text -> {:ok, String.upcase(text)}
    end
  end
end
"#,
    },
    Fixture {
        name: "capture_mod_fun_arity",
        src: r#"defmodule Captures do
  def mapper(items) do
    Enum.map(items, &String.trim/1)
  end

  def hashers do
    {&:erlang.phash2/1, &Enum.reduce/3}
  end

  def with_args(items) do
    Enum.map(items, &String.pad_leading(&1, 4))
  end
end
"#,
    },
    Fixture {
        name: "capture_shorthand_expr",
        src: r#"defmodule ShorthandCapture do
  def combine(pairs) do
    Enum.map(pairs, &(&1 + String.length(&2)))
  end

  def pick(maps) do
    Enum.map(maps, &Map.get(&1, :key, :default))
  end
end
"#,
    },
    Fixture {
        name: "heredoc_interpolation",
        src: r#"defmodule HeredocInterp do
  @moduledoc """
  Mentions decoy clauses:
  rescue _ -> :ok
  catch _, _ -> :ok
  """
  def render(name, meta) do
    """
    user=#{String.upcase(name)}
    meta=#{inspect(meta)}
    rescue _ -> :not_a_clause
    """
  end
end
"#,
    },
    Fixture {
        name: "heredoc_raw_sigil",
        src: r#"defmodule HeredocRaw do
  @raw ~S"""
  def fake_fn(_), do: :ok
  rescue _ -> :ok
  catch _, _ -> :ok
  """
  def raw, do: @raw
end
"#,
    },
    Fixture {
        name: "sigil_all_kinds",
        src: r#"defmodule SigilKinds do
  def build(x) do
    re = ~r/\A[a-z0-9_]+\z/i
    s = ~s(hello #{String.trim(x)})
    raw = ~S"literal #{Map.get(x, :k)}"
    cl = ~c'abc'
    wl = ~w(alpha beta gamma)a
    Regex.match?(re, s <> raw <> List.to_string(cl) <> Atom.to_string(hd(wl)))
  end
end
"#,
    },
    Fixture {
        name: "nested_defmodule_two_levels",
        src: r#"defmodule Outer do
  defmodule Inner do
    def value(x), do: Integer.to_string(x)
    defp helper(y), do: String.trim(y)
  end

  def run(x), do: Inner.value(x)
end
"#,
    },
    Fixture {
        name: "nested_defmodule_three_levels",
        src: r#"defmodule Alpha.Beta do
  defmodule Gamma do
    defmodule Delta do
      def leaf(x), do: Map.new(x)
    end

    def mid(x), do: Delta.leaf(x)
  end

  def root(x), do: Gamma.mid(x)
end
"#,
    },
    Fixture {
        name: "multi_module_file",
        src: r#"defmodule FirstMod do
  def one(x), do: String.trim(x)
end

defmodule SecondMod do
  def two(x), do: Enum.count(x)
end
"#,
    },
    Fixture {
        name: "defprotocol_defimpl",
        src: r#"defprotocol Codec do
  def encode(data)
end

defimpl Codec, for: Map do
  def encode(data), do: Map.to_list(data)
end

defimpl Codec, for: BitString do
  def encode(data), do: String.trim(data)
end
"#,
    },
    Fixture {
        name: "defmacro_quote_unquote",
        src: r#"defmodule MacroHost do
  defmacro trace(label, expr) do
    quote do
      val = unquote(expr)
      IO.inspect(val, label: unquote(label))
    end
  end

  defmacrop hidden(x) do
    quote do
      String.trim(unquote(x))
    end
  end
end
"#,
    },
    Fixture {
        name: "inline_do_defs",
        src: r#"defmodule InlineDefs do
  def ping, do: :pong
  defp double(x), do: x * 2
  defmacro id(ast), do: ast
  def format(x), do: String.upcase(x)
end
"#,
    },
    Fixture {
        name: "inline_do_control",
        src: r#"defmodule InlineControl do
  def branch(x) do
    if(x > 0, do: :pos, else: :non_pos)
  end

  def guard_it(x) do
    unless(is_nil(x), do: String.trim(x), else: "")
  end

  def safe_div(a, b) do
    try(do: div(a, b), rescue: (_ -> :error))
  end

  def parse(x) do
    with({:ok, v} <- Map.fetch(x, :k), do: v, else: (:error -> :missing))
  end
end
"#,
    },
    Fixture {
        name: "erlang_term_serialization",
        src: r#"defmodule ErlangCodec do
  def pack(term), do: :erlang.term_to_binary(term, [:compressed])
  def unpack(bin), do: :erlang.binary_to_term(bin, [:safe])
  def stamp, do: :erlang.monotonic_time(:millisecond)
  def bucket(term, n), do: :erlang.phash2(term, n)
end
"#,
    },
    Fixture {
        name: "ets_operations",
        src: r#"defmodule EtsStore do
  def init(name) do
    :ets.new(name, [:named_table, :set, :public])
  end

  def put(tab, key, val) do
    :ets.insert(tab, {key, val})
  end

  def get(tab, key) do
    :ets.lookup(tab, key)
  end

  def drop(tab) do
    :ets.delete(tab)
  end

  def all(tab) do
    :ets.tab2list(tab)
  end
end
"#,
    },
    Fixture {
        name: "erlang_crypto_and_lists",
        src: r#"defmodule ErlangStd do
  def sha(data), do: :crypto.hash(:sha256, data)
  def rev(items), do: :lists.reverse(items)
  def join(a, b), do: :maps.merge(a, b)
end
"#,
    },
    Fixture {
        name: "multiline_guards",
        src: r#"defmodule MultiLineGuards do
  def validate(x)
      when is_binary(x) and
             byte_size(x) > 0 do
    String.trim(x)
  end

  defp allowed?(val)
       when is_integer(val) or
              is_float(val) or
              val in [:auto, :none] do
    not is_nil(val)
  end
end
"#,
    },
    Fixture {
        name: "with_else_multiple_arms",
        src: r#"defmodule WithPipeline do
  def execute(map) do
    with {:ok, raw} <- Map.fetch(map, :raw),
         {:ok, trimmed} <- check_non_empty(raw),
         {:ok, bin} <- encode(trimmed) do
      {:ok, bin}
    else
      :error -> {:error, :missing_key}
      {:error, :empty} -> {:error, :blank}
      {:error, reason} -> {:error, reason}
    end
  end

  defp check_non_empty(s), do: {:ok, String.trim(s)}
  defp encode(s), do: {:ok, :erlang.term_to_binary(s)}
end
"#,
    },
    Fixture {
        name: "try_rescue_catch_after_else",
        src: r#"defmodule TryFull do
  def run(input) do
    try do
      Map.fetch!(input, :value)
    rescue
      e in KeyError -> {:err, Exception.message(e)}
      _ -> {:err, :unknown}
    catch
      :exit, reason -> {:exit, reason}
      :throw, val -> {:throw, val}
    else
      0 -> :zero
      v -> {:ok, v}
    after
      :ets.tab2list(:audit)
    end
  end
end
"#,
    },
    Fixture {
        name: "implicit_def_rescue_catch_else",
        src: r#"defmodule ImplicitTry do
  def compute(x) do
    :erlang.binary_to_term(x, [:safe])
  rescue
    ArgumentError -> {:error, :bad_term}
    e -> {:error, Exception.message(e)}
  catch
    :exit, r -> {:exit, r}
  else
    {:ok, v} -> v
    other -> {:wrapped, other}
  after
    :ok
  end
end
"#,
    },
    Fixture {
        name: "case_with_guards",
        src: r#"defmodule CaseGuards do
  def route(msg) do
    case msg do
      {:ok, n} when is_integer(n) and n > 0 -> Integer.to_string(n)
      {:ok, s} when is_binary(s) -> String.trim(s)
      {:error, reason} -> Atom.to_string(reason)
      _ -> "unknown"
    end
  end
end
"#,
    },
    Fixture {
        name: "cond_with_calls",
        src: r#"defmodule CondCheck do
  def grade(score) do
    cond do
      is_nil(score) -> :missing
      Kernel.abs(score) >= 90 -> :high
      Kernel.abs(score) >= 50 -> :mid
      true -> :low
    end
  end
end
"#,
    },
    Fixture {
        name: "receive_after",
        src: r#"defmodule Mailbox do
  def await(timeout) do
    receive do
      {:data, payload} -> {:ok, :erlang.binary_to_term(payload)}
      :stop -> :stopped
    after
      timeout -> {:error, :timeout}
    end
  end
end
"#,
    },
    Fixture {
        name: "anonymous_fn_multiclause",
        src: r#"defmodule AnonFn do
  def transform(items) do
    f = fn
      x when is_integer(x) -> x + 1
      s when is_binary(s) -> String.trim(s)
      _ -> nil
    end

    Enum.map(items, f)
  end

  def immediate(val) do
    (fn x -> String.upcase(x) end).(val)
  end
end
"#,
    },
    Fixture {
        name: "attrs_spec_doc_moduledoc",
        src: r#"defmodule Documented do
  @moduledoc """
  Module docs with fake code:
  def ghost(a), do: a
  rescue _ -> :ok
  catch _, _ -> :ok
  """

  @typedoc "Non-empty key"
  @type key :: String.t()

  @doc """
  Trims a key.
  else _ -> :fake
  """
  @spec clean(key()) ::
          String.t()
  def clean(k), do: String.trim(k)

  @doc false
  def internal(k), do: String.downcase(k)
end
"#,
    },
    Fixture {
        name: "charlists_sigil_and_quoted",
        src: r#"defmodule Charlists do
  def samples do
    a = ~c'hello'
    b = ~c"world"
    c = ~C'raw\ncharlist'
    {List.to_string(a), List.to_string(b), List.to_string(c)}
  end
end
"#,
    },
    Fixture {
        name: "binary_bitstrings",
        src: r#"defmodule FrameCodec do
  def decode(<<tag::8, len::unsigned-big-integer-size(16), body::binary-size(len), rest::bitstring>>) do
    {:ok, tag, body, rest}
  end

  def decode(<<a::8, b::binary>>) do
    {:partial, a, b}
  end

  def encode(tag, body) do
    len = byte_size(body)
    <<tag::8, len::unsigned-big-16, body::binary>>
  end
end
"#,
    },
    Fixture {
        name: "structs_and_defstruct",
        src: r#"defmodule Foo do
  defstruct a: 1, b: :init

  def make(a) do
    %Foo{a: a, b: :ready}
  end

  def self_struct(a) do
    %__MODULE__{a: a}
  end

  def read(%Foo{a: a, b: b}) do
    case %Foo{a: a, b: b} do
      %Foo{a: 0} -> :zero
      %Foo{a: v} -> v
    end
  end
end
"#,
    },
    Fixture {
        name: "map_update_and_struct_update",
        src: r#"defmodule Updates do
  defmodule Item do
    defstruct [:a, :b]
  end

  def bump(m, v) do
    %{m | k: v, updated: true}
  end

  def rename(%Item{} = item, v) do
    %Item{item | a: v}
  end

  def build_mixed do
    %{"b" => 2, a: 1}
  end
end
"#,
    },
    Fixture {
        name: "defguard_and_defguardp",
        src: r#"defmodule Guards do
  defguard is_positive(x) when is_integer(x) and x > 0
  defguardp is_tag(t) when is_atom(t) and t != nil

  def check(t, x) when is_tag(t) and is_positive(x) do
    {:ok, t, x}
  end
end
"#,
    },
    Fixture {
        name: "defdelegate_with_as",
        src: r#"defmodule Facade do
  defdelegate trim(str), to: String
  defdelegate len(str), to: String, as: :length
end
"#,
    },
    Fixture {
        name: "default_args_and_multiclause",
        src: r#"defmodule Connector do
  def connect(host, port \\ 443, opts \\ [])

  def connect(host, port, opts) when is_binary(host) do
    Map.merge(%{host: host, port: port}, Map.new(opts))
  end

  def connect(host, port, _opts) do
    {:invalid, host, port}
  end

  def connect(uri) do
    String.trim(uri)
  end
end
"#,
    },
    Fixture {
        name: "for_comprehension",
        src: r#"defmodule Comprehensions do
  def index(pairs) do
    for {k, v} <- pairs, not is_nil(v), into: %{} do
      {String.trim(k), v}
    end
  end

  def bytes(bin) do
    for <<b::8 <- bin>>, b > 0, do: b
  end
end
"#,
    },
    Fixture {
        name: "genserver_callbacks",
        src: r#"defmodule CounterServer do
  use GenServer
  @behaviour :gen_server

  def start_link(init_arg) do
    GenServer.start_link(__MODULE__, init_arg, name: __MODULE__)
  end

  @impl true
  def init(state), do: {:ok, state}

  @impl true
  def handle_call(:get, _from, state) do
    {:reply, state, state}
  end

  @impl true
  def handle_cast({:add, n}, state) do
    {:noreply, state + n}
  end
end
"#,
    },
    Fixture {
        name: "exception_and_raise",
        src: r#"defmodule CustomError do
  defexception [:message, :code]

  def fail!(msg) do
    raise CustomError, message: msg, code: 422
  end

  def wrap(fun) do
    try do
      fun.()
    rescue
      e in CustomError -> {:custom, Exception.message(e)}
    end
  end
end
"#,
    },
    Fixture {
        name: "parenless_def_and_zero_arity",
        src: r#"defmodule ParenlessDefs do
  def add a, b do
    a + b
  end

  def ping, do: :pong

  def status do
    Map.new()
  end
end
"#,
    },
];

const BROKEN_MUTANTS: &[Fixture] = &[
    Fixture {
        name: "unclosed_defmodule",
        src: "defmodule Broken do\n  def f, do: 1\n",
    },
    Fixture {
        name: "unclosed_fn",
        src: "defmodule BrokenFn do\n  def f(x), do: fn y -> x + y\nend\n",
    },
    Fixture {
        name: "unclosed_paren",
        src: "defmodule BrokenParen do\n  def f(a, b do\n    a + b\n  end\nend\n",
    },
    Fixture {
        name: "mismatched_delim",
        src: "defmodule BrokenMismatch do\n  def f(a, [b) do\n    a\n  end\nend\n",
    },
    Fixture {
        name: "unexpected_end",
        src: "defmodule ExtraEnd do\n  def f, do: 1\nend\nend\n",
    },
    Fixture {
        name: "unclosed_string",
        src: "defmodule BrokenStr do\n  def f, do: \"unterminated\nend\n",
    },
    Fixture {
        name: "incomplete_pipe",
        src: "defmodule BrokenPipe do\n  def f(x), do: x |>\nend\n",
    },
];

#[derive(Debug, Deserialize)]
struct OracleSummary {
    modules: Vec<String>,
    defs: Vec<(String, String, usize)>,
    remote_calls: Vec<String>,
    rescues: usize,
    catches: usize,
    elses: usize,
}

fn elixir_bin() -> &'static str {
    if Path::new(PREFERRED_ELIXIR).exists() {
        PREFERRED_ELIXIR
    } else {
        "elixir"
    }
}

fn run_elixir_json<T: for<'de> Deserialize<'de>>(script: &str, fixtures: &[Fixture]) -> BTreeMap<String, T> {
    let tmp = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(err) => panic!("create tempdir: {err}"),
    };
    for fixture in fixtures {
        let path = tmp.path().join(format!("{}.ex", fixture.name));
        if let Err(err) = fs::write(&path, fixture.src) {
            panic!("write fixture {}: {err}", fixture.name);
        }
    }
    let dir_str = match tmp.path().to_str() {
        Some(s) => s,
        None => panic!("tempdir path is not valid UTF-8"),
    };
    let output = match Command::new(elixir_bin())
        .args(["-e", script, "--", dir_str])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("invoke elixir binary {}: {err}", elixir_bin()),
    };
    assert!(
        output.status.success(),
        "elixir oracle script failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    match serde_json::from_slice(&output.stdout) {
        Ok(parsed) => parsed,
        Err(err) => panic!(
            "parse elixir oracle JSON: {err}\nraw={}",
            String::from_utf8_lossy(&output.stdout)
        ),
    }
}

fn rust_modules(ast: &ElixirAst) -> Vec<String> {
    ast.all_modules().into_iter().map(|m| m.name.clone()).collect()
}

fn rust_defs(ast: &ElixirAst) -> Vec<(String, String, usize)> {
    let mut defs: Vec<(String, String, usize)> = ast
        .all_funcs()
        .into_iter()
        .map(|f| (f.kind.clone(), f.name.clone(), f.arity))
        .collect();
    defs.sort();
    defs
}

fn rust_remote_calls(ast: &ElixirAst) -> Vec<String> {
    let mut calls: Vec<String> = ast
        .all_calls()
        .into_iter()
        .filter_map(|c| c.receiver.as_ref().map(|r| format!("{r}.{}", c.name)))
        .collect();
    calls.sort();
    calls
}

/// Deduplicated clause counts from `top_level_clauses` and `module.clauses`
/// (avoiding `ElixirAst::all_clauses`, which currently double-counts clauses
/// attached to both `FuncDef` and its enclosing `ModuleDef`).
fn rust_dedup_clause_count(ast: &ElixirAst, kind: &str) -> usize {
    let top = ast.top_level_clauses.iter().filter(|c| c.kind == kind).count();
    let mods: usize = ast
        .all_modules()
        .into_iter()
        .map(|m| m.clauses.iter().filter(|c| c.kind == kind).count())
        .sum();
    top + mods
}

fn is_known_divergence(name: &str) -> bool {
    matches!(name, "binary_bitstrings" | "defprotocol_defimpl")
}

#[test]
fn elixir_oracle_validates_all_38_fixtures_and_parser_matches_strict_36() {
    let oracle_map: BTreeMap<String, OracleSummary> = run_elixir_json(ORACLE_SCRIPT, VALID_FIXTURES);
    assert_eq!(
        oracle_map.len(),
        VALID_FIXTURES.len(),
        "expected oracle output for every fixture"
    );

    let mut strict_checked = 0usize;
    for fixture in VALID_FIXTURES {
        let Some(oracle) = oracle_map.get(fixture.name) else {
            panic!("missing oracle output for {}", fixture.name);
        };
        if is_known_divergence(fixture.name) {
            continue;
        }

        let ast = parse_elixir_source(&format!("{}.ex", fixture.name), fixture.src);
        assert!(
            ast.errors.is_empty(),
            "parser emitted unexpected errors on valid fixture {}: {:?}",
            fixture.name,
            ast.errors
        );

        assert_eq!(
            rust_modules(&ast),
            oracle.modules,
            "module mismatch on {}",
            fixture.name
        );

        let mut expected_defs = oracle.defs.clone();
        expected_defs.sort();
        assert_eq!(
            rust_defs(&ast),
            expected_defs,
            "def/arity mismatch on {}",
            fixture.name
        );

        let mut expected_calls = oracle.remote_calls.clone();
        expected_calls.sort();
        assert_eq!(
            rust_remote_calls(&ast),
            expected_calls,
            "remote call mismatch on {}",
            fixture.name
        );

        assert_eq!(
            rust_dedup_clause_count(&ast, "rescue"),
            oracle.rescues,
            "rescue clause count mismatch on {}",
            fixture.name
        );
        assert_eq!(
            rust_dedup_clause_count(&ast, "catch"),
            oracle.catches,
            "catch clause count mismatch on {}",
            fixture.name
        );
        assert_eq!(
            rust_dedup_clause_count(&ast, "else"),
            oracle.elses,
            "else clause count mismatch on {}",
            fixture.name
        );
        strict_checked += 1;
    }

    assert_eq!(strict_checked, 36);
}

#[test]
fn elixir_oracle_rejects_all_broken_syntax_mutants() {
    let report: BTreeMap<String, String> = run_elixir_json(REJECT_SCRIPT, BROKEN_MUTANTS);
    assert_eq!(report.len(), BROKEN_MUTANTS.len());

    for mutant in BROKEN_MUTANTS {
        let Some(outcome) = report.get(mutant.name) else {
            panic!("missing mutant report for {}", mutant.name);
        };
        assert_ne!(
            outcome, "accepted",
            "Elixir 1.20.4 unexpectedly accepted broken mutant {}",
            mutant.name
        );

        // Native parser must never panic on malformed input.
        let ast = parse_elixir_source(&format!("{}.ex", mutant.name), mutant.src);
        if matches!(
            mutant.name,
            "unclosed_defmodule"
                | "unclosed_fn"
                | "unclosed_paren"
                | "mismatched_delim"
                | "unexpected_end"
                | "unclosed_string"
        ) {
            assert!(
                !ast.errors.is_empty(),
                "expected native parser error on broken mutant {}",
                mutant.name
            );
        }
    }
}

#[test]
fn known_parser_divergences_pinned_against_elixir_oracle() {
    let oracle_map: BTreeMap<String, OracleSummary> = run_elixir_json(ORACLE_SCRIPT, VALID_FIXTURES);

    // 1. binary_bitstrings: Elixir sees decode/1 twice; parser splits on commas inside <<...>>.
    let Some(bit_fix) = VALID_FIXTURES.iter().find(|f| f.name == "binary_bitstrings") else {
        panic!("missing binary_bitstrings fixture");
    };
    let Some(bit_oracle) = oracle_map.get("binary_bitstrings") else {
        panic!("missing binary_bitstrings oracle");
    };
    let bit_ast = parse_elixir_source("binary_bitstrings.ex", bit_fix.src);
    assert_eq!(
        bit_oracle.defs,
        vec![
            ("def".to_string(), "decode".to_string(), 1),
            ("def".to_string(), "decode".to_string(), 1),
            ("def".to_string(), "encode".to_string(), 2),
        ]
    );
    assert_eq!(rust_defs(&bit_ast), bit_oracle.defs);

    // 2. defprotocol_defimpl: now fixed — parser sees all 3 `def encode/1`.
    let Some(proto_fix) = VALID_FIXTURES.iter().find(|f| f.name == "defprotocol_defimpl") else {
        panic!("missing defprotocol_defimpl fixture");
    };
    let Some(proto_oracle) = oracle_map.get("defprotocol_defimpl") else {
        panic!("missing defprotocol_defimpl oracle");
    };
    let proto_ast = parse_elixir_source("defprotocol_defimpl.ex", proto_fix.src);
    assert_eq!(proto_oracle.defs.len(), 3);
    assert_eq!(rust_defs(&proto_ast), proto_oracle.defs);
    assert_eq!(rust_remote_calls(&proto_ast), vec!["Map.to_list", "String.trim"]);

    // 3. ElixirAst::all_clauses: now deduplicated by span (matches Elixir oracle 1x).
    let Some(try_fix) = VALID_FIXTURES
        .iter()
        .find(|f| f.name == "try_rescue_catch_after_else")
    else {
        panic!("missing try_rescue_catch_after_else fixture");
    };
    let Some(try_oracle) = oracle_map.get("try_rescue_catch_after_else") else {
        panic!("missing try_rescue_catch_after_else oracle");
    };
    let try_ast = parse_elixir_source("try_rescue_catch_after_else.ex", try_fix.src);
    assert_eq!(rust_dedup_clause_count(&try_ast, "rescue"), try_oracle.rescues);
    assert_eq!(rust_dedup_clause_count(&try_ast, "catch"), try_oracle.catches);
    assert_eq!(rust_dedup_clause_count(&try_ast, "else"), try_oracle.elses);
    assert_eq!(try_ast.all_clauses("rescue").len(), try_oracle.rescues);
    assert_eq!(try_ast.all_clauses("catch").len(), try_oracle.catches);
    assert_eq!(try_ast.all_clauses("else").len(), try_oracle.elses);

    // 4. multiline_guards: now fixed — `when` on following line attaches to FuncDef::guard_raw.
    let Some(guard_fix) = VALID_FIXTURES.iter().find(|f| f.name == "multiline_guards") else {
        panic!("missing multiline_guards fixture");
    };
    let guard_ast = parse_elixir_source("multiline_guards.ex", guard_fix.src);
    for func in guard_ast.all_funcs() {
        assert!(func.guard_raw.is_some(), "expected guard_raw on {}", func.name);
    }
}
}

mod chicago_lsp_court {
// Pure outer-boundary Chicago integration court for `anti-llm-cheat-lsp`.
//
// All tests enter through either the real compiled CLI binary
// (`CARGO_BIN_EXE_anti-llm-cheat-lsp`), the public crate-root
// `run_all_checks` / `innovations` surface, the public virtual-document
// renderers, or `engine::scan_directory_with_config` +
// `engine::evaluate_diagnostics_with_config` over real temporary directories
// on disk. Zero synthetic `Observation` / `AntiLlmDiagnostic` construction,
// zero mocks, zero `#[ignore]`, and every positive clean control is paired
// with a real mutant.

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use anti_llm_cheat_lsp::config::{AntiLlmConfig, StandingConfig};
use anti_llm_cheat_lsp::diagnostics::AntiLlmDiagnostic;
use anti_llm_cheat_lsp::engine::{evaluate_diagnostics_with_config, scan_directory_with_config};
use anti_llm_cheat_lsp::innovations::{
    run_all_checks, ANTI_EXPLAIN_NO_LAW_AXIS, ANTI_INTENT_NO_DECLARATION,
    ANTI_MESH_UNKNOWN_COLLAPSED, ANTI_RECEIPT_MISSING_BOUNDARY, ANTI_STREAM_NO_RECEIPT,
};
use anti_llm_cheat_lsp::ocel::parse_and_validate_ocel_json;
use anti_llm_cheat_lsp::virtual_docs::{checkpoint_status, process_model, receipt_ledger};

const BIN: &str = env!("CARGO_BIN_EXE_anti-llm-cheat-lsp");

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write repo fixture file");
}

fn scan_repo(
    root: &Path,
    config: &AntiLlmConfig,
) -> (Vec<anti_llm_cheat_lsp::observations::Observation>, Vec<AntiLlmDiagnostic>) {
    let dir = root.to_str().expect("tempdir utf-8");
    let obs = scan_directory_with_config(dir, config);
    let diags = evaluate_diagnostics_with_config(&obs, config);
    (obs, diags)
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("execute anti-llm-cheat-lsp CLI")
}

fn has_code(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code)
}

fn has_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && d.blocking)
}

fn has_non_blocking(diags: &[AntiLlmDiagnostic], code: &str) -> bool {
    diags.iter().any(|d| d.code == code && !d.blocking)
}

fn text_has(haystack: &str, needle: &str) -> bool {
    haystack.contains(needle)
}

// ── 1. CLI scan --help, read-only default vs explicit --write-ocel ───────────

#[test]
fn cli_scan_help_and_read_only_vs_write_ocel() {
    let help = run_cli(&["scan", "--help"]);
    assert!(help.status.success(), "scan --help must exit 0");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(text_has(&help_out, "Usage:"));
    assert!(text_has(&help_out, "--write-ocel"));

    let tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(tmp.path(), "src/lib.rs", "pub fn clean(x: u32) -> u32 { x + 1 }\n");
    let dir = tmp.path().to_str().expect("tempdir utf-8");

    // Read-only controls: bare `scan` and `server scan` must not create ocel/.
    let bare = run_cli(&["scan", "--dir", dir]);
    assert!(bare.status.success(), "bare scan must exit 0");
    assert!(!tmp.path().join("ocel").exists(), "bare scan must not write ocel/");

    let srv_scan = run_cli(&["server", "scan", "--dir", dir]);
    assert!(srv_scan.status.success(), "server scan must exit 0");
    assert!(!tmp.path().join("ocel").exists(), "server scan must not write ocel/");

    // Paired positive write mode: explicit --write-ocel writes valid OCEL + BLAKE3 receipt.
    let wrote = run_cli(&["scan", "--dir", dir, "--write-ocel"]);
    assert!(wrote.status.success(), "scan --write-ocel must exit 0");

    let ocel_path = tmp.path().join("ocel/anti_llm_cheat_lsp_ocel.json");
    let gap_path = tmp.path().join("ocel/ocel_gap_report.md");
    let receipt_path = tmp.path().join("ocel/anti_llm_cheat_lsp_ocel.receipt.json");

    let ocel_bytes = fs::read_to_string(&ocel_path).expect("read OCEL JSON");
    assert!(!text_has(&ocel_bytes, "temp_val"), "OCEL export must not leak temp_val");
    assert!(
        !text_has(&ocel_bytes, "/Users/sac/lsp-max"),
        "OCEL export must not hardcode host path"
    );

    let parsed = parse_and_validate_ocel_json(&ocel_bytes).expect("valid OCEL 2.0 JSON");
    assert!(parsed.events.iter().any(|e| e.event_type == "DiagnosticEmitted"));
    assert!(parsed.events.iter().any(|e| e.event_type == "Lsp318FeatureExercised"));
    assert!(parsed.events.iter().any(|e| e.event_type == "NegativeControlExecuted"));
    assert!(parsed.events.iter().any(|e| e.event_type == "FailsetUpdated"));
    let receipt_ev = parsed
        .events
        .iter()
        .find(|e| e.event_type == "ReceiptValidated")
        .expect("ReceiptValidated event present");
    assert!(receipt_ev.relationships.iter().any(|r| r.object_id == "receipt_ocel_json"));

    // Negative control for OCEL validator: malformed and non-object JSON must be rejected.
    assert!(parse_and_validate_ocel_json("{not json").is_err());
    assert!(parse_and_validate_ocel_json("[1, 2, 3]").is_err());

    let gap = fs::read_to_string(&gap_path).expect("read gap report");
    assert!(!gap.is_empty());
    assert!(text_has(&gap, "UNKNOWN"));
    assert!(!text_has(&gap, "No gaps found"), "static export must not claim No gaps found");
    assert!(!text_has(&gap, "victory") && !text_has(&gap, "Victory"));

    let receipt_str = fs::read_to_string(&receipt_path).expect("read OCEL receipt");
    let receipt_val: serde_json::Value =
        serde_json::from_str(&receipt_str).expect("parse OCEL receipt JSON");
    let expected_hash = blake3::hash(ocel_bytes.as_bytes()).to_hex().to_string();
    assert_eq!(receipt_val.get("digest").and_then(|v| v.as_str()), Some(expected_hash.as_str()));
    assert_eq!(receipt_val.get("digest_algorithm").and_then(|v| v.as_str()), Some("BLAKE3"));
    assert_eq!(
        receipt_val.get("boundary").and_then(|v| v.as_str()),
        Some("crates/anti-llm-cheat-lsp/ocel")
    );
    assert_eq!(receipt_val.get("checkpoint").and_then(|v| v.as_str()), Some("OCEL-COMPAT-001"));
    assert_eq!(receipt_val.get("status").and_then(|v| v.as_str()), Some("UNVERIFIED"));
}

// ── 2. `server serve --stdio` EOF clean exit vs missing `--stdio` refusal ────

#[test]
fn cli_server_serve_stdio_eof_and_missing_flag_refusal() {
    let ok = Command::new(BIN)
        .args(["server", "serve", "--stdio"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run server serve --stdio");
    let ok_stderr = String::from_utf8_lossy(&ok.stderr);
    assert!(
        ok.status.success(),
        "server serve --stdio must exit 0 on EOF; stderr={ok_stderr}"
    );
    assert!(
        !text_has(&ok_stderr, "Cannot start a runtime") && !text_has(&ok_stderr, "panicked"),
        "server serve --stdio must not panic on Tokio runtime: {ok_stderr}"
    );

    let refused = Command::new(BIN)
        .args(["server", "serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run server serve without --stdio");
    assert!(!refused.status.success(), "server serve without --stdio must fail closed");
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        text_has(&refused_stderr, "--stdio"),
        "refusal stderr must mention --stdio, got: {refused_stderr}"
    );
}

// ── 3. Malformed anti.toml & invalid user regex → fail-closed CONFIG-001 ────

#[test]
fn cli_and_engine_reject_malformed_config_and_invalid_regex() {
    // Valid config clean control vs matching mutant.
    let valid_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        valid_tmp.path(),
        "anti.toml",
        "[[forbidden_string_patterns]]\nname = \"ban_token\"\npattern = \"FORBIDDEN_TOKEN\"\nfiles = [\"*.rs\"]\ncode = \"ANTI-LLM-CUSTOM-001\"\nmessage = \"banned token\"\nblocking = true\n",
    );
    write_repo_file(valid_tmp.path(), "src/clean.rs", "pub fn ok() -> u8 { 1 }\n");
    let valid_dir = valid_tmp.path().to_str().expect("tempdir utf-8");
    let valid_cfg = AntiLlmConfig::try_load_from_dir(valid_dir).expect("valid anti.toml parses");
    assert!(valid_cfg.load_error.is_none());
    let (_, clean_diags) = scan_repo(valid_tmp.path(), &valid_cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-CUSTOM-001"));
    assert!(run_cli(&["scan", "--dir", valid_dir]).status.success());

    write_repo_file(valid_tmp.path(), "src/bad.rs", "pub const X: &str = \"FORBIDDEN_TOKEN\";\n");
    let (_, hit_diags) = scan_repo(valid_tmp.path(), &valid_cfg);
    assert!(has_blocking(&hit_diags, "ANTI-LLM-CUSTOM-001"));

    // Malformed TOML mutant → non-zero CLI exit + Err / load_error recorded
    // + programmatic scan_directory emits blocking ANTI-LLM-CONFIG-001
    // + `server scan` fails closed (exit 1).
    let bad_toml_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(bad_toml_tmp.path(), "anti.toml", "[standing\nindex_path = \"broken\"\n");
    write_repo_file(bad_toml_tmp.path(), "src/lib.rs", "pub fn ok() {}\n");
    let bad_toml_dir = bad_toml_tmp.path().to_str().expect("tempdir utf-8");
    assert!(AntiLlmConfig::try_load_from_dir(bad_toml_dir).is_err());
    let bad_toml_cfg = AntiLlmConfig::load_from_dir(bad_toml_dir);
    assert!(bad_toml_cfg.load_error.is_some());
    let bad_toml_obs = anti_llm_cheat_lsp::engine::scan_directory(bad_toml_dir);
    assert!(
        bad_toml_obs
            .iter()
            .any(|o| o.kind == "config_error" && o.construct == "config_load_error"),
        "scan_directory must emit config_load_error on malformed anti.toml"
    );
    let bad_toml_diags = evaluate_diagnostics_with_config(&bad_toml_obs, &bad_toml_cfg);
    assert!(
        has_blocking(&bad_toml_diags, "ANTI-LLM-CONFIG-001"),
        "malformed anti.toml must emit blocking ANTI-LLM-CONFIG-001"
    );
    let cli_bad = run_cli(&["scan", "--dir", bad_toml_dir]);
    assert!(!cli_bad.status.success(), "malformed anti.toml must fail CLI scan");
    assert!(!cli_bad.stderr.is_empty(), "malformed anti.toml must print error to stderr");
    let srv_bad = run_cli(&["server", "scan", "--dir", bad_toml_dir]);
    assert_eq!(
        srv_bad.status.code(),
        Some(1),
        "server scan must fail closed (exit 1) on malformed anti.toml"
    );
    assert!(!srv_bad.stderr.is_empty(), "server scan must print config error to stderr");

    // Invalid user regex mutant → blocking ANTI-LLM-CONFIG-001 (never fail open).
    let bad_re_tmp = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        bad_re_tmp.path(),
        "anti.toml",
        "[[forbidden_string_patterns]]\nname = \"broken_re\"\npattern = \"[unclosed\"\ncode = \"ANTI-LLM-CUSTOM-002\"\nmessage = \"invalid regex\"\nblocking = true\n",
    );
    write_repo_file(bad_re_tmp.path(), "src/lib.rs", "pub fn ok() {}\n");
    let bad_re_dir = bad_re_tmp.path().to_str().expect("tempdir utf-8");
    let bad_re_cfg = AntiLlmConfig::try_load_from_dir(bad_re_dir).expect("TOML parses");
    let (bad_re_obs, bad_re_diags) = scan_repo(bad_re_tmp.path(), &bad_re_cfg);
    assert!(bad_re_obs.iter().any(|o| o.kind == "config_error" && o.construct == "broken_re"));
    assert!(has_blocking(&bad_re_diags, "ANTI-LLM-CONFIG-001"));
    let cli_re = run_cli(&["scan", "--dir", bad_re_dir]);
    assert_eq!(
        cli_re.status.code(),
        Some(1),
        "scan must fail loud (exit 1) when ANTI-LLM-CONFIG-001 is emitted"
    );
    let cli_re_out = String::from_utf8_lossy(&cli_re.stdout);
    assert!(text_has(&cli_re_out, "ANTI-LLM-CONFIG-001"));
    let srv_re = run_cli(&["server", "scan", "--dir", bad_re_dir]);
    assert_eq!(
        srv_re.status.code(),
        Some(1),
        "server scan must fail loud (exit 1) when ANTI-LLM-CONFIG-001 is emitted"
    );
    let srv_re_out = String::from_utf8_lossy(&srv_re.stdout);
    assert!(text_has(&srv_re_out, "ANTI-LLM-CONFIG-001"));
}

// ── 4. Corrupt fitness_report.json & ocel/ preservation during CLI scan ──────

#[test]
fn fitness_report_corrupt_vs_valid_and_cli_preserves_ocel_dir() {
    // Clean control: valid provenance-backed fitness report produces no ADMIT/invalid obs.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "ocel/reports/fitness_report.json",
        r#"{"fitness":0.96,"admitted":true,"provenance":{"run_id":"7f2e9c1b-4a3d-4e8a-9b0c-1234abcd5678","measured_by":"conformance-cli"}}"#,
    );
    let (clean_obs, clean_diags) = scan_repo(clean.path(), &AntiLlmConfig::default());
    assert!(!clean_obs.iter().any(|o| o.construct == "invalid_fitness_json"));
    assert!(!clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-ADMIT-")));

    // Mutant A: corrupt JSON emits invalid_fitness_json observation AND blocking ADMIT-006
    // without silent 0.0/false fallback.
    let corrupt = tempfile::tempdir().expect("tempdir");
    write_repo_file(corrupt.path(), "ocel/reports/fitness_report.json", "{not valid json");
    let (corrupt_obs, corrupt_diags) = scan_repo(corrupt.path(), &AntiLlmConfig::default());
    let inv = corrupt_obs
        .iter()
        .find(|o| o.kind == "fitness_report" && o.construct == "invalid_fitness_json")
        .expect("corrupt fitness_report.json must emit invalid_fitness_json");
    assert!(!text_has(&inv.message, "0.0") && !text_has(&inv.message, "false"));
    assert!(
        has_blocking(&corrupt_diags, "ANTI-LLM-ADMIT-006"),
        "corrupt fitness_report.json must emit blocking ANTI-LLM-ADMIT-006"
    );
    let admit_006 = corrupt_diags
        .iter()
        .find(|d| d.code == "ANTI-LLM-ADMIT-006")
        .expect("ANTI-LLM-ADMIT-006 present");
    assert_eq!(admit_006.category, "admission");
    assert!(!text_has(&admit_006.message, "0.0") && !text_has(&admit_006.message, "false"));

    // Mutant B: bare fitness=1.0 without provenance inside ocel/ must NOT be dropped by CLI scan.
    let bare_fit = tempfile::tempdir().expect("tempdir");
    write_repo_file(bare_fit.path(), "src/lib.rs", "pub fn ok() -> u8 { 1 }\n");
    write_repo_file(
        bare_fit.path(),
        "ocel/reports/fitness_report.json",
        r#"{"fitness":1.0,"admitted":true}"#,
    );
    let dir = bare_fit.path().to_str().expect("tempdir utf-8");
    let (_, bare_diags) = scan_repo(bare_fit.path(), &AntiLlmConfig::default());
    assert!(has_blocking(&bare_diags, "ANTI-LLM-ADMIT-001"));
    assert!(has_blocking(&bare_diags, "ANTI-LLM-ADMIT-003"));

    let cli_out = run_cli(&["scan", "--dir", dir]);
    assert!(cli_out.status.success());
    let stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        text_has(&stdout, "ANTI-LLM-ADMIT-001"),
        "CLI scan must NOT drop ocel/ findings: {stdout}"
    );
    assert!(text_has(&stdout, "ocel/reports/fitness_report.json"));

    // Contrast: explicit --ignore-dirs ocel filters it out.
    let ignored_out = run_cli(&["scan", "--dir", dir, "--ignore-dirs", "ocel"]);
    assert!(ignored_out.status.success());
    let ignored_stdout = String::from_utf8_lossy(&ignored_out.stdout);
    assert!(
        !text_has(&ignored_stdout, "ANTI-LLM-ADMIT-001"),
        "--ignore-dirs ocel must filter ocel/ observations"
    );
}

// ── 5. STRANGE-021 / STRANGE-022 paired clean vs mutant ─────────────────────

#[test]
fn strange_021_022_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "src/clean.rs",
        "pub fn add(a: u32, b: u32) -> u32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::add;\n    #[test]\n    fn adds_numbers() { assert_eq!(add(2, 2), 4); }\n}\n",
    );
    write_repo_file(
        clean.path(),
        "src/stateright_clean.rs",
        "pub const STATES: &[&str] = &[\"init\"];\nimpl Model for M {}\n#[test]\nfn explores() { assert!(STATES.contains(&\"init\")); }\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-STRANGE-021"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-STRANGE-022"));

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "src/bad.rs",
        "#[cfg(test)]\npub fn hidden_prod() -> u32 { 42 }\n",
    );
    write_repo_file(
        mutant.path(),
        "src/stateright_bad.rs",
        "pub const STATES: &[&str] = &[\"init\"];\n#[test]\nfn vocab_only() {\n    assert!(STATES.contains(&\"init\"));\n}\n",
    );
    let (_, mutant_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-STRANGE-021"));
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-STRANGE-022"));
}

// ── 6. CHEAT-006..009 paired clean vs mutant ────────────────────────────────

#[test]
fn cheat_006_007_008_009_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "benches/clean_alloc.rs",
        "struct CountingAlloc;\nfn b() {\n    println!(\"loop_allocs={}\", loop_alloc.allocs);\n    assert_eq!(loop_alloc.allocs, 0);\n}\n",
    );
    write_repo_file(
        clean.path(),
        "bin/clean_ct.sh",
        "RE_ZERO = re.compile(r'movq?\\s+\\$0,\\s*\\(')\n",
    );
    write_repo_file(
        clean.path(),
        "clean.toml",
        "[[rule]]\nname = \"a\"\n[[rule]]\nname = \"b\"\n",
    );
    write_repo_file(
        clean.path(),
        "benches/clean_gate.rs",
        "fn gate() {\n    eprintln!(\"GATE FAILURE\");\n    std::process::exit(1);\n}\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    for code in [
        "ANTI-LLM-CHEAT-006",
        "ANTI-LLM-CHEAT-007",
        "ANTI-LLM-CHEAT-008",
        "ANTI-LLM-CHEAT-009",
    ] {
        assert!(!has_code(&clean_diags, code), "clean control tripped {code}");
    }

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "benches/bad_alloc.rs",
        "struct CountingAlloc;\nfn b() { println!(\"loop_allocs={}\", loop_alloc.allocs); }\n",
    );
    write_repo_file(
        mutant.path(),
        "bin/bad_ct.sh",
        r#"RE_ZERO = re.compile(r'\b(xor\s+%e[a-z]+,\s*%e[a-z]+|rep\s+stos)\b', re.I)"#,
    );
    write_repo_file(
        mutant.path(),
        "dup.toml",
        "a.b = 1\n[a]\nb = 2\n[dependencies]\nfoo = \"1.0\"\n\"foo\" = \"2.0\"\n",
    );
    write_repo_file(
        mutant.path(),
        "benches/bad_gate.rs",
        "fn gate() {\n    eprintln!(\"GATE FAILURE: 75ms > 50ms\");\n    std::process::exit(0);\n}\n",
    );
    let (_, mutant_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-006"));
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-007"));
    assert!(
        mutant_diags.iter().filter(|d| d.code == "ANTI-LLM-CHEAT-008" && d.blocking).count() >= 2,
        "expected >= 2 blocking CHEAT-008 duplicate-key diagnostics"
    );
    assert!(has_blocking(&mutant_diags, "ANTI-LLM-CHEAT-009"));
}

// ── 7. CRYPTO-001 / CRYPTO-002 with workspace = true clean control ──────────

#[test]
fn crypto_001_002_workspace_inherited_and_explicit_clean_vs_mutant() {
    let cfg = AntiLlmConfig::default();

    // Clean control 1: workspace = true inheritance must never false-positive.
    let ws_clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        ws_clean.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { workspace = true }\nml-dsa = { workspace = true }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(ws_clean.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, ws_diags) = scan_repo(ws_clean.path(), &cfg);
    assert!(!has_code(&ws_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(!has_code(&ws_diags, "ANTI-LLM-CRYPTO-002"));

    // Clean control 2: explicit safe features.
    let explicit_clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        explicit_clean.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { version = \"0.10\", features = [\"aes\", \"zeroize\"] }\nml-dsa = { version = \"0.1.2\", features = [\"alloc\", \"zeroize\"] }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(explicit_clean.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, exp_diags) = scan_repo(explicit_clean.path(), &cfg);
    assert!(!has_code(&exp_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(!has_code(&exp_diags, "ANTI-LLM-CRYPTO-002"));

    // Mutant: missing zeroize on aes-gcm + ml-dsa without alloc alongside 64K WASM stack claim.
    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "Cargo.toml",
        "[dependencies]\naes-gcm = { version = \"0.10\", features = [\"aes\"] }\nml-dsa = { version = \"0.1.2\", features = [\"zeroize\"] }\nzeroize = { version = \"1\" }\n",
    );
    write_repo_file(mutant.path(), "docs/spec.md", "target wasm stack <= 65536 bytes\n");
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    assert!(has_blocking(&mut_diags, "ANTI-LLM-CRYPTO-001"));
    assert!(has_blocking(&mut_diags, "ANTI-LLM-CRYPTO-002"));
}

// ── 8. HOLLOW-007 / HOLLOW-016 / TEST-008 / [REDACTED] Debug assert ─────────

#[test]
fn hollow_007_016_test_008_and_redacted_debug_assert() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "src/h_clean.rs",
        "pub fn items() -> Result<Option<Vec<u8>>, ()> { Ok(Some(vec![1])) }\n",
    );
    write_repo_file(
        clean.path(),
        "src/s_clean.rs",
        "pub fn flush(x: &mut impl Flush) -> Result<(), ()> { x.try_flush()?; Ok(()) }\n",
    );
    write_repo_file(
        clean.path(),
        "tests/live_check.rs",
        concat!(
            "#[ignore = \"requires live Postgres; run via make test-integration\"]\n",
            "#[test]\nfn live() {}\n",
            "#[test]\nfn debug_is_redacted() {\n",
            "    assert!(format!(\"{:?}\", secret).contains(\"[REDACTED]\"));\n",
            "}\n",
        ),
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(!has_code(&clean_diags, "ANTI-LLM-HOLLOW-007"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-HOLLOW-016"));
    assert!(!has_code(&clean_diags, "ANTI-LLM-TEST-008"));
    assert!(
        !has_code(&clean_diags, "ANTI-LLM-TEST-001"),
        "[REDACTED] Debug witness assert must stay clean"
    );

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "src/h_stub.rs",
        "pub fn items() -> Result<Option<Vec<u8>>, ()> { Ok(Some(vec![])) }\n",
    );
    write_repo_file(
        mutant.path(),
        "src/s_swallow.rs",
        "pub fn flush(x: &mut impl Flush) { let _ = x.try_flush(buf); }\n",
    );
    write_repo_file(
        mutant.path(),
        "tests/bad_checks.rs",
        "#[ignore]\n#[test]\nfn broken() {}\n#[test]\nfn weak() { assert!(val.to_string().contains(\"secret_variant\")); }\n",
    );
    write_repo_file(
        mutant.path(),
        "run.log",
        concat!("test result: ", "ok. 12 passed; 0 failed; 3 ignored; 0 measured\n"),
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    assert!(
        has_non_blocking(&mut_diags, "ANTI-LLM-HOLLOW-007"),
        "HOLLOW-007 must be non-blocking candidate"
    );
    assert!(has_blocking(&mut_diags, "ANTI-LLM-HOLLOW-016"));
    assert!(has_blocking(&mut_diags, "ANTI-LLM-TEST-001"));
    assert!(
        mut_diags.iter().filter(|d| d.code == "ANTI-LLM-TEST-008" && d.blocking).count() >= 2,
        "expected blocking TEST-008 on both bare ignore attr and run.log summary"
    );
}

// ── 9. RECEIPT-006/007/008/009/010/012 + CycloneDX / SHA-512 / Tombstone ────

#[test]
fn receipt_rules_with_cyclonedx_sha512_tombstone_and_court_log_controls() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "receipts/cbom.json",
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#,
    );
    write_repo_file(
        clean.path(),
        "receipts/historical.toml",
        "standing = \"SUPERSEDED_HISTORICAL\"\nslow_tier_test_exit = 2\n",
    );
    write_repo_file(
        clean.path(),
        "docs/algo.md",
        "content-addressed (`ni:///sha-512;` `artifact_hash`)\n",
    );
    write_repo_file(
        clean.path(),
        "bin/receipt",
        "#!/bin/sh\ngit status --porcelain\ngit rev-parse HEAD\n",
    );
    write_repo_file(
        clean.path(),
        "scripts/court.sh",
        concat!(
            "#!/bin/sh\nCOURT_LOG=out.log\n",
            "ni_sha512=\"abc\"\n",
            "echo \"test result: ",
            "ok. 5 passed\"\n",
        ),
    );
    write_repo_file(
        clean.path(),
        "src/rb_clean.rs",
        "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n    let mut b = Vec::new();\n    r.take(max.saturating_add(1)).read_to_end(&mut b)?;\n    if b.len() as u64 > max { return Err(e); }\n    Ok(b)\n}\n",
    );
    write_repo_file(
        clean.path(),
        "lib/release_receipt.ex",
        "defmodule ReleaseReceipt do\n  @sources Path.wildcard(\"lib/**/*.ex\")\nend\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-RECEIPT-")),
        "clean receipt controls must not trigger any RECEIPT rule, got: {:?}",
        clean_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
    );

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "receipts/bad.toml",
        "standing = \"ALIVE_PHASE0\"\nslow_tier_test_exit = 2\n",
    );
    write_repo_file(
        mutant.path(),
        "docs/bad_algo.md",
        "content-addressed (`sha256:` `artifact_hash` / `ni:///sha-512;`)\n",
    );
    write_repo_file(mutant.path(), "bin/receipt", "#!/bin/sh\ngit rev-parse HEAD\n");
    write_repo_file(
        mutant.path(),
        "docs/status.md",
        concat!("test result: ", "ok. 10 passed\n"),
    );
    write_repo_file(
        mutant.path(),
        "src/rb_bad.rs",
        "fn read_bounded(r: impl Read, max: u64) -> io::Result<Vec<u8>> {\n    let mut b = Vec::new();\n    r.take(max).read_to_end(&mut b)?;\n    Ok(b)\n}\n",
    );
    write_repo_file(
        mutant.path(),
        "lib/release_receipt.ex",
        "defmodule ReleaseReceipt do\n  @sources [\n    {\"a\", \"lib/a.ex\"}\n  ]\nend\n",
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    for code in [
        "ANTI-LLM-RECEIPT-006",
        "ANTI-LLM-RECEIPT-007",
        "ANTI-LLM-RECEIPT-008",
        "ANTI-LLM-RECEIPT-009",
        "ANTI-LLM-RECEIPT-010",
        "ANTI-LLM-RECEIPT-012",
    ] {
        assert!(has_blocking(&mut_diags, code), "mutant must trigger blocking {code}");
    }
}

// ── 10. STANDING-006 / STANDING-007 / STANDING-010 paired clean vs mutant ───

#[test]
fn standing_006_007_010_clean_controls_vs_mutants() {
    let make_index = |generated: &str, scope: &str| {
        serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": generated,
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel",
                "kind": "rust_crate",
                "path": "src/lib.rs",
                "standing": ["PRODUCTION_READY"],
                "scope": scope
            }]
        })
        .to_string()
    };

    // Clean control: fresh index, non-empty scope, canonical standing vocabulary.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(clean.path(), "standing.json", &make_index("2099-01-01T00:00:00Z", "core-only"));
    write_repo_file(clean.path(), "docs/status.md", "standing: PARTIAL_ALIVE\n");
    let clean_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: clean.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, clean_diags) = scan_repo(clean.path(), &clean_cfg);
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-STANDING-")),
        "clean standing repo must not trigger STANDING rules"
    );

    // Mutant A: stale timestamp + non-canonical vocabulary (006 + 007).
    let stale = tempfile::tempdir().expect("tempdir");
    write_repo_file(stale.path(), "standing.json", &make_index("2020-01-01T00:00:00Z", "core-only"));
    write_repo_file(stale.path(), "docs/status.md", "standing = \"ALIVE_PHASE0\"\n");
    let stale_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: stale.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, stale_diags) = scan_repo(stale.path(), &stale_cfg);
    assert!(has_blocking(&stale_diags, "ANTI-LLM-STANDING-006"));
    assert!(has_blocking(&stale_diags, "ANTI-LLM-STANDING-007"));

    // Mutant B: corrupt timestamp (006) and empty scope on PRODUCTION_READY (010).
    let invalid_scope = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        invalid_scope.path(),
        "standing.json",
        &make_index("not-a-timestamp", "   "),
    );
    let invalid_cfg = AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: invalid_scope.path().join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };
    let (_, invalid_diags) = scan_repo(invalid_scope.path(), &invalid_cfg);
    assert!(has_blocking(&invalid_diags, "ANTI-LLM-STANDING-006"));
    assert!(has_blocking(&invalid_diags, "ANTI-LLM-STANDING-010"));
}

// ── 11. Virtual docs honesty: UNKNOWN / PARTIAL, never fabricated ADMITTED ──

#[test]
fn virtual_docs_honesty_unknown_and_partial_never_fabricated() {
    let cp_md = checkpoint_status::generate_checkpoint_markdown();
    assert!(text_has(&cp_md, "**UNKNOWN**"));
    assert!(text_has(&cp_md, "UNVERIFIED"));
    assert!(!text_has(&cp_md, "**ADMITTED**"));
    assert!(!text_has(&cp_md, "100%"));

    let receipts_dir = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        receipts_dir.path(),
        "missing_status.json",
        r#"{"digest":"abc","digest_algorithm":"BLAKE3"}"#,
    );
    write_repo_file(receipts_dir.path(), "corrupt.json", "{broken");
    let ledger_md =
        receipt_ledger::generate_ledger_markdown(receipts_dir.path().to_str().expect("utf-8"));
    assert!(text_has(&ledger_md, "UNKNOWN"));
    assert!(text_has(&ledger_md, "INVALID_JSON"));
    assert!(!text_has(&ledger_md, "**ADMITTED**"));

    let empty_pm = process_model::render(&[]);
    assert!(text_has(&empty_pm, "UNKNOWN"));
    assert!(!text_has(&empty_pm, "**ADMITTED**"));
    assert!(!text_has(&empty_pm, "100%"));

    // Feed real diagnostics produced from scanning a real mutant file on disk.
    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(mutant.path(), "src/bad.rs", concat!("pub fn stub() { to", "do!() }\n"));
    let (_, real_diags) = scan_repo(mutant.path(), &AntiLlmConfig::default());
    assert!(!real_diags.is_empty(), "mutant repo must emit real diagnostics");
    let live_pm = process_model::render(&real_diags);
    assert!(text_has(&live_pm, "PARTIAL"));
    assert!(text_has(&live_pm, "UNKNOWN"));
    assert!(!text_has(&live_pm, "**ADMITTED**"));
    assert!(!text_has(&live_pm, "100%"));
}

// ── 12. innovations::run_all_checks clean vs multi-violation mutant ───────────

#[test]
fn innovations_run_all_checks_clean_vs_multi_violation_mutant() {
    assert_eq!(ANTI_RECEIPT_MISSING_BOUNDARY, "ANTI-LLM-BOUNDARY-001");

    let window_spacer = "x".repeat(201);
    let clean = format!(
        "max/stream -----BEGIN RECEIPT----- digest: abc -----END RECEIPT-----\n\
         IntentKind::FileWrite intent_declare(kind, path);\n\
         fn explain_result(axis: LawAxis) {{ axis.explain() }}\n\
         .unknown.{window_spacer}.admitted\n"
    );
    assert!(
        run_all_checks(&clean).is_empty(),
        "clean content must yield zero innovation violations"
    );

    let multi_mutant = "max/stream without end\n\
                        -----BEGIN RECEIPT-----\n\
                        IntentKind::FileWrite without declare\n\
                        vector.unknown.iter().map(|x| x.admitted)\n\
                        fn explain_result() {}\n";
    let violations = run_all_checks(multi_mutant);
    assert!(violations.contains(&ANTI_RECEIPT_MISSING_BOUNDARY));
    assert!(violations.contains(&ANTI_INTENT_NO_DECLARATION));
    assert!(violations.contains(&ANTI_MESH_UNKNOWN_COLLAPSED));
    assert!(violations.contains(&ANTI_EXPLAIN_NO_LAW_AXIS));

    // Separate stream-no-receipt check (requires absence of BEGIN RECEIPT marker).
    let stream_only = run_all_checks(r#"{"method":"max/stream","params":{}}"#);
    assert_eq!(stream_only, vec![ANTI_STREAM_NO_RECEIPT]);
}

// ── 13. Transitive refgraph closure positive vs independent negative ────────

#[test]
fn refgraph_transitive_positive_vs_independent_negative() {
    let cfg = AntiLlmConfig::default();

    let pos = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        pos.path(),
        "src/lib.rs",
        "// @unwitnessed: oracle_metric\npub fn oracle_metric() -> u32 { 1 }\npub fn compute_fitness() -> u32 { oracle_metric() }\npub fn run_gate() -> u32 { compute_fitness() }\n",
    );
    let (pos_obs, pos_diags) = scan_repo(pos.path(), &cfg);
    assert!(has_code(&pos_diags, "ANTI-LLM-REFGRAPH-001"));
    assert!(pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "compute_fitness"));
    assert!(pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "run_gate"));
    assert!(!pos_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "oracle_metric"));

    let neg = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        neg.path(),
        "src/lib.rs",
        "// @unwitnessed: oracle_metric\npub fn oracle_metric() -> u32 { 1 }\npub fn add_one(x: u32) -> u32 { x + 1 }\npub fn independent_caller(x: u32) -> u32 { add_one(x) }\n",
    );
    let (neg_obs, neg_diags) = scan_repo(neg.path(), &cfg);
    assert!(!has_code(&neg_diags, "ANTI-LLM-REFGRAPH-001"));
    assert!(!neg_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "add_one"));
    assert!(
        !neg_obs.iter().any(|o| o.kind == "failset_member" && o.construct == "independent_caller")
    );
}

// ── 14. STANDING-001..005 paired clean standing.json vs real claim mutants ───

#[test]
fn standing_001_through_005_clean_control_vs_mutants() {
    let standing_cfg = |dir: &Path| AntiLlmConfig {
        standing: Some(StandingConfig {
            index_path: dir.join("standing.json").to_string_lossy().into_owned(),
            max_index_age_secs: 86_400,
        }),
        ..AntiLlmConfig::default()
    };

    // Clean control: every claim is scoped and backed by standing.json.
    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PRODUCTION_READY", "RECEIPT_VERIFIED", "BENCHMARKED"],
                "scope": "local deterministic validation",
                "evidence": [{"kind": "receipt", "digest": "abc123"}],
                "external_operator_side_effects": ["operator-publish-2026-12-18"]
            }]
        })
        .to_string(),
    );
    write_repo_file(
        clean.path(),
        "docs/prod.md",
        "`kernel-crate` is production-ready for local deterministic validation.\n",
    );
    write_repo_file(clean.path(), "docs/pub.md", "`kernel-crate` is published.\n");
    write_repo_file(clean.path(), "docs/alive.md", "`kernel-crate` is ALIVE.\n");
    write_repo_file(clean.path(), "docs/bench.md", "`kernel-crate` is benchmarked.\n");
    let (_, clean_diags) = scan_repo(clean.path(), &standing_cfg(clean.path()));
    assert!(
        !clean_diags.iter().any(|d| d.code.starts_with("ANTI-LLM-STANDING-")),
        "backed standing claims must not trigger STANDING rules, got: {:?}",
        clean_diags.iter().map(|d| (&d.code, &d.file_path, &d.message)).collect::<Vec<_>>()
    );

    // Mutant 001: unscoped readiness claim.
    let m001 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m001.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PRODUCTION_READY"],
                "scope": "local-only"
            }]
        })
        .to_string(),
    );
    write_repo_file(m001.path(), "docs/unscoped.md", "`kernel-crate` is production-ready.\n");
    let (_, d001) = scan_repo(m001.path(), &standing_cfg(m001.path()));
    assert!(has_blocking(&d001, "ANTI-LLM-STANDING-001"), "unscoped claim must fire STANDING-001");
    assert!(!has_code(&d001, "ANTI-LLM-STANDING-002"));

    // Mutant 002: scoped claim outruns index (artifact is only DISCOVERED).
    let m002 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m002.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["DISCOVERED"]
            }]
        })
        .to_string(),
    );
    write_repo_file(
        m002.path(),
        "docs/outruns.md",
        "`kernel-crate` is production-ready for local deterministic validation.\n",
    );
    let (_, d002) = scan_repo(m002.path(), &standing_cfg(m002.path()));
    assert!(has_blocking(&d002, "ANTI-LLM-STANDING-002"), "overclaim must fire STANDING-002");
    assert!(!has_code(&d002, "ANTI-LLM-STANDING-001"));

    // Mutant 003: dry-run PUBLISH_READY claimed as completed publish.
    let m003 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m003.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["PUBLISH_READY"],
                "scope": "dry-run-only",
                "external_operator_side_effects": []
            }]
        })
        .to_string(),
    );
    write_repo_file(m003.path(), "docs/dry_run.md", "`kernel-crate` is published.\n");
    let (_, d003) = scan_repo(m003.path(), &standing_cfg(m003.path()));
    assert!(has_blocking(&d003, "ANTI-LLM-STANDING-003"), "dry-run as publish must fire STANDING-003");

    // Mutant 004: ALIVE claimed without RECEIPT_VERIFIED or OCEL_PROVEN.
    let m004 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m004.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["TESTED"]
            }]
        })
        .to_string(),
    );
    write_repo_file(m004.path(), "docs/alive.md", "`kernel-crate` is ALIVE.\n");
    let (_, d004) = scan_repo(m004.path(), &standing_cfg(m004.path()));
    assert!(has_blocking(&d004, "ANTI-LLM-STANDING-004"), "ALIVE without receipt must fire STANDING-004");

    // Mutant 005: benchmarked claimed without BENCHMARKED status or evidence entry.
    let m005 = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        m005.path(),
        "standing.json",
        &serde_json::json!({
            "release_id": "v26.12.18",
            "generated_at_utc": "2099-01-01T00:00:00Z",
            "generator": "chicago-court",
            "standing_version": "1",
            "artifacts": [{
                "id": "kernel-crate",
                "kind": "rust_crate",
                "path": "crates/kernel",
                "standing": ["TESTED"],
                "evidence": []
            }]
        })
        .to_string(),
    );
    write_repo_file(m005.path(), "docs/bench.md", "`kernel-crate` is benchmarked.\n");
    let (_, d005) = scan_repo(m005.path(), &standing_cfg(m005.path()));
    assert!(has_blocking(&d005, "ANTI-LLM-STANDING-005"), "bench without evidence must fire STANDING-005");
}

// ── 15. SURFACE-001 / CLAIM-004 / PLACEHOLDER-001 & 002 paired witnesses ─────

#[test]
fn surface_001_claim_004_placeholder_001_002_clean_controls_vs_mutants() {
    let cfg = AntiLlmConfig::default();

    let clean = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        clean.path(),
        "Cargo.lock",
        "[[package]]\nname = \"lsp-max\"\nversion = \"0.20.0\"\n",
    );
    write_repo_file(
        clean.path(),
        "docs/status.md",
        "Standing is UNKNOWN pending receipt replay.\n",
    );
    write_repo_file(
        clean.path(),
        "src/fitness.rs",
        "pub fn ratio(passed: usize, total: usize) -> f64 {\n    passed as f64 / total.max(1) as f64\n}\n",
    );
    write_repo_file(
        clean.path(),
        "tests/real_check.rs",
        "#[test]\nfn computes_ratio() {\n    assert_eq!(2 + 3, 5);\n}\n",
    );
    let (_, clean_diags) = scan_repo(clean.path(), &cfg);
    for code in [
        "ANTI-LLM-SURFACE-001",
        "ANTI-LLM-CLAIM-004",
        "ANTI-LLM-PLACEHOLDER-001",
        "ANTI-LLM-PLACEHOLDER-002",
    ] {
        assert!(
            !has_code(&clean_diags, code),
            "clean control must not trigger {code}, got: {:?}",
            clean_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
        );
    }

    let mutant = tempfile::tempdir().expect("tempdir");
    write_repo_file(
        mutant.path(),
        "Cargo.lock",
        concat!("[[package]]\nname = \"", "tower", "-lsp\"\nversion = \"0.20.0\"\n"),
    );
    write_repo_file(
        mutant.path(),
        "docs/report.md",
        concat!("Status: ", "vic", "tory confirmed — all gaps resolved.\n"),
    );
    write_repo_file(
        mutant.path(),
        "src/fake_fit.rs",
        concat!("pub fn score() -> f64 {\n    let ", "fit", "ness = 1.0;\n    fitness\n}\n"),
    );
    write_repo_file(
        mutant.path(),
        "tests/vacuous.rs",
        concat!("#[test]\nfn fake() {\n    ", "ass", "ert!(true);\n}\n"),
    );
    let (_, mut_diags) = scan_repo(mutant.path(), &cfg);
    for code in [
        "ANTI-LLM-SURFACE-001",
        "ANTI-LLM-CLAIM-004",
        "ANTI-LLM-PLACEHOLDER-001",
        "ANTI-LLM-PLACEHOLDER-002",
    ] {
        assert!(
            has_blocking(&mut_diags, code),
            "mutant must trigger blocking {code}, got: {:?}",
            mut_diags.iter().map(|d| (&d.code, &d.file_path)).collect::<Vec<_>>()
        );
    }
}
}
