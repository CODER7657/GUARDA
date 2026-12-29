defmodule GuardaWeb.AuditController do
  @moduledoc """
  API controller for querying the audit log.

  Callers only see the entries they have access to, see `Guarda.AuditLog.search/2`.
  """
  use GuardaWeb, :controller

  @default_count 50
  @max_count 500

  @doc """
  GET /api/audit

  Query parameters:
    * `count` - Number of entries to return (default: 50, max: 500)
    * `user` - Filter by user identifier
    * `provider` - Filter by provider type
    * `status` - Filter by status ("ok" or "error")
    * `since` - Leave out entries before this ISO 8601 time
  """
  def index(conn, params) do
    with {:ok, count} <- parse_count(Map.get(params, "count")),
         {:ok, filters} <- parse_filters(params) do
      entries = Guarda.AuditLog.search(visible(conn, filters), count)

      json(conn, %{
        status: "success",
        data: %{entries: Enum.map(entries, &serialize_entry/1), count: length(entries)}
      })
    else
      {:error, message} -> bad_request(conn, message)
    end
  end

  @doc "GET /api/audit/stats, with the same filters as GET /api/audit"
  def stats(conn, params) do
    case parse_filters(params) do
      {:ok, filters} ->
        json(conn, %{status: "success", data: Guarda.AuditLog.stats(visible(conn, filters))})

      {:error, message} ->
        bad_request(conn, message)
    end
  end

  defp visible(conn, filters), do: Map.put(filters, :visible_to, conn.assigns[:current_user])

  defp bad_request(conn, message) do
    conn |> put_status(:bad_request) |> json(%{error: message})
  end

  defp parse_count(nil), do: {:ok, @default_count}

  defp parse_count(value) do
    case is_binary(value) and Integer.parse(value) do
      {count, ""} when count > 0 -> {:ok, min(count, @max_count)}
      _ -> {:error, "'count' must be a positive integer"}
    end
  end

  # A filter that cannot be read is an error. Without it the answer would look complete but be wrong.
  defp parse_filters(params) do
    params
    |> Map.take(["user", "provider", "status", "since"])
    |> Enum.reduce_while({:ok, %{}}, fn {name, value}, {:ok, filters} ->
      case parse_filter(name, value) do
        {:ok, key, parsed} -> {:cont, {:ok, Map.put(filters, key, parsed)}}
        {:error, message} -> {:halt, {:error, message}}
      end
    end)
  end

  defp parse_filter("user", user) when is_binary(user), do: {:ok, :user, user}

  defp parse_filter("provider", provider) when is_binary(provider),
    do: {:ok, :provider, String.downcase(provider)}

  defp parse_filter("status", "ok"), do: {:ok, :status, :ok}
  defp parse_filter("status", "error"), do: {:ok, :status, :error}
  defp parse_filter("status", _), do: {:error, "'status' must be \"ok\" or \"error\""}

  defp parse_filter("since", since) when is_binary(since) do
    case DateTime.from_iso8601(since) do
      {:ok, time, _offset} -> {:ok, :since, time}
      _ -> {:error, "'since' must be an ISO 8601 time such as 2026-01-31T08:00:00Z"}
    end
  end

  defp parse_filter(name, _), do: {:error, "'#{name}' must be a string"}

  defp serialize_entry(entry) do
    %{
      id: entry.id,
      user: entry.user,
      org_id: entry.org_id,
      provider: entry.provider,
      query: entry.query,
      duration_ms: entry.duration_ms,
      status: to_string(entry.status),
      reason: entry.metadata[:reason],
      cached: entry.metadata[:cached] || false,
      timestamp: DateTime.to_iso8601(entry.timestamp)
    }
  end
end
