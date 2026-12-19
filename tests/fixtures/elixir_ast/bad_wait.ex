defmodule Fixtures.BadWait do
  def call_forever(server, req) do
    GenServer.call(server, req, :infinity)
  end

  def lock_forever(fun) do
    :global.trans({__MODULE__, :lock}, fun, [node()], :infinity)
  end

  def run_unbounded_cmd(arg) do
    System.cmd("echo", [arg])
  end

  def accept_forever(listen_socket) do
    :gen_tcp.accept(listen_socket)
  end
end
