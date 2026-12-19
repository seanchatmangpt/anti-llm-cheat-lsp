//! Pure outer-boundary Chicago integration court for the Elixir AST scanner.
//!
//! Every test enters through `engine::scan_directory_with_config` +
//! `engine::evaluate_diagnostics_with_config` or the compiled CLI binary
//! (`CARGO_BIN_EXE_anti-llm-cheat-lsp`) over real `tempfile::tempdir()`
//! `.ex`/`.exs` files on disk. Zero synthetic `Observation` /
//! `AntiLlmDiagnostic` construction, zero mocks, and zero `#[ignore]`.
//! Every violating mutant is paired with a clean control or decoy control.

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
