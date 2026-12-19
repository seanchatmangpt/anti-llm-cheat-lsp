defmodule Fixtures.BadBackpressure do
  use GenServer

  def init(state), do: {:ok, state}

  def handle_cast({:write, data}, state) do
    File.write!(state.path, data)
    {:noreply, state}
  end

  def spawn_unbounded(sup, work_fn) do
    Task.Supervisor.start_child(sup, work_fn)
  end

  def prepend_event(table, key, event) do
    existing =
      case :ets.lookup(table, key) do
        [{^key, list}] -> list
        [] -> []
      end

    :ets.insert(table, {key, [event | existing]})
  end

  def retention_ms do
    Application.get_env(:fixtures, :retention_ms, :infinity)
  end
end
