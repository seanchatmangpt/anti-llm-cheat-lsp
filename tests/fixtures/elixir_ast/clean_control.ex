defmodule Fixtures.CleanControl do
  use GenServer
  require Logger

  @default_timeout_ms 5_000
  @default_retention_ms 60_000

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  def fetch(server, key, timeout \\ @default_timeout_ms) do
    GenServer.call(server, {:fetch, key}, timeout)
  end

  def retention_ms do
    Application.get_env(:fixtures, :retention_ms, @default_retention_ms)
  end

  def sync_dir(dir) do
    with {:ok, fd} <- :file.open(dir, [:read, :directory]) do
      result = :file.sync(fd)
      :file.close(fd)
      result
    end
  end

  def run_bounded_cmd(cmd, args, opts \\ []) do
    Smalt.Cmd.run(cmd, args, @default_timeout_ms, opts)
  end

  @impl true
  def init(opts) do
    heir = Keyword.get(opts, :heir, self())
    table = :ets.new(:clean_control_cache, [:named_table, :protected, {:heir, heir, :transferred}])
    {:ok, %{table: table, monitors: %{}}}
  end

  @impl true
  def handle_call({:fetch, key}, _from, state) do
    case :ets.lookup(state.table, key) do
      [{^key, val}] -> {:reply, {:ok, val}, state}
      [] -> {:reply, {:error, :not_found}, state}
    end
  rescue
    e ->
      Logger.error("fetch failed class=#{Smalt.SafeLog.reason_class(e)}")
      {:reply, {:error, :internal_error}, state}
  end

  @impl true
  def handle_call({:watch, pid}, _from, state) do
    ref = Process.monitor(pid)
    {:reply, {:ok, ref}, %{state | monitors: Map.put(state.monitors, ref, pid)}}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, reason}, state) do
    Process.demonitor(ref, [:flush])
    Logger.warning("monitored exit class=#{Smalt.SafeLog.reason_class(reason)}")
    {:noreply, %{state | monitors: Map.delete(state.monitors, ref)}}
  end

  @impl true
  def handle_info(msg, state) do
    Logger.debug("ignored message class=#{Smalt.SafeLog.reason_class(msg)}")
    {:noreply, state}
  end
end
