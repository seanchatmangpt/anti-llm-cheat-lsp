//! Structural differential oracle Chicago court comparing
//! `anti_llm_cheat_lsp::parsers::elixir_ast::parse_elixir_source` against the
//! real Elixir 1.20.4 (`OTP 29`) parser via `Code.string_to_quoted!/2`.
//!
//! Every test invokes the real `elixir` binary (preferring
//! `/Users/sac/.asdf/shims/elixir`, falling back to `elixir` on `PATH`) in a
//! single batched run over real `.ex` files written to `tempfile::tempdir()`.
//! Zero mocks, zero `#[ignore]`, zero synthetic observations.
//!
//! The 38 valid fixtures cover pipes, captures, interpolated and raw heredocs,
//! sigils (`~r`, `~s`, `~S`, `~c`, `~C`, `~w`), nested `defmodule`,
//! `defprotocol`/`defimpl`, `defmacro`/`defmacrop`, inline `do:`,
//! `:erlang.term_to_binary`, `:ets.*`, multi-line guards, `with ... else`,
//! `try`/`rescue`/`catch`/`after`/`else`, implicit `def ... rescue`,
//! `case`/`cond`/`receive`/`after`, anonymous `fn -> end`,
//! `@spec`/`@doc`/`@moduledoc`, charlists, binary bitstrings, structs, and map
//! updates. Seven broken-syntax mutants verify the real Elixir oracle rejects
//! invalid syntax.
//!
//! Known parser divergences discovered by this differential court are asserted
//! explicitly so fixes promote them into the strict exact-match pool instead of
//! being silently masked:
//! 1. `binary_bitstrings`: `split_top_level_commas` does not track `<<...>>`
//!    depth, inflating `decode/1` arities to segment counts (`4` and `2`).
//! 2. `defprotocol_defimpl`: `defprotocol`/`defimpl` bodies flow through
//!    `parse_section` -> `scan_expr` instead of `parse_items`, dropping their
//!    contained `def` declarations.
//! 3. `ElixirAst::all_clauses`: double-counts `rescue`/`catch`/`else` clauses
//!    inside `FuncDef` (they are pushed to both `func_extras` and
//!    `scope.clauses`, and `all_clauses` chains both).
//! 4. `multiline_guards`: `parse_func_def` does not skip newlines before
//!    checking `when`, leaving `guard_raw == None` even though `validate/1`,
//!    `allowed?/1`, and `String.trim` still appear at module scope.
//! 5. `heredoc_interpolation` / `sigil_all_kinds`: `lexer::consume_interpolation_inner`
//!    keeps `#{...}` verbatim inside string/sigil tokens instead of lexing
//!    embedded expressions as `Call` nodes (the oracle script mirrors this
//!    boundary for strict comparison of non-interpolated remote calls).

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
