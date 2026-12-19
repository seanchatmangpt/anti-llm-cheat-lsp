defmodule Fixtures.BadOtp do
  use GenServer

  def start_link(opts) do
    path = Keyword.fetch!(opts, :path)
    {:ok, _table} = :dets.open_file(:bad_otp_store, file: String.to_charlist(path))
    GenServer.start_link(__MODULE__, opts)
  end

  @impl true
  def init(state) do
    Process.flag(:trap_exit, true)
    {:ok, state}
  end

  @impl true
  def handle_info({:EXIT, _pid, _reason}, state) do
    {:noreply, state}
  end

  def spawn_unlinked_agent do
    Agent.start(fn -> %{} end)
  end

  def watch_untracked(pid) do
    _ = Process.monitor(pid)
    :ok
  end
end
