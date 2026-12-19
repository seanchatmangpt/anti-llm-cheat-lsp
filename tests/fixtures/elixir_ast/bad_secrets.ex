defmodule Fixtures.BadSecrets do
  require Logger

  def handle_request(conn, body, token) do
    Logger.info("incoming body=#{inspect(body)}")
    Logger.debug("auth token=#{inspect(token)}")

    try do
      {:ok, process(body, token)}
    rescue
      e ->
        Logger.error("request failed: #{inspect(e)}")
        send_json(conn, 500, %{error: Exception.message(e)})
    end
  end

  defp process(body, _token), do: byte_size(body)
  defp send_json(conn, status, payload), do: {conn, status, payload}
end
