defmodule Fixtures.BadDurability do
  def write_atomic_unsynced(path, data) do
    tmp = path <> ".tmp"
    File.write!(tmp, data)
    File.rename!(tmp, path)
  end

  def sync_dir(dir) do
    with {:ok, fd} <- :file.open(dir, [:read]) do
      _ = :file.sync(fd)
      :file.close(fd)
    end
  end

  def write_unchecked_sync(fd, data) do
    :ok = :file.write(fd, data)
    _ = :file.sync(fd)
    :ok
  end

  def verify_crc(_payload, nil), do: :ok
  def verify_crc(payload, expected), do: :erlang.crc32(payload) == expected
end
