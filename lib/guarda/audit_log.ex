defmodule Guarda.AuditLog do
  @moduledoc """
  GenServer-backed query audit logger.

  Records every federated query execution with:
  - User identity and organization
  - Provider type
  - Query text/filter
  - Timestamp and duration
  - Result status (success/error) and the reason of a failure

  Entries live in an ordered ETS table, newest last. Once it holds 10,000 entries,
  each new one replaces the oldest.

  Entries hold the text of other people's queries, so anything that shows them to a
  caller must pass the `:visible_to` filter. See `search/2`.
  """
  use GenServer
  require Logger

  alias Guarda.Tenant

  @table_name :guarda_audit_log
  @max_entries 10_000
  @max_text_length 500

  # --- Client API ---

  def start_link(_opts) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  @doc """
  Logs a query execution event.

  ## Parameters
    * `caller` - The claims set by `GuardaWeb.AuthPlug`, or a user identifier
    * `provider` - Provider type string (e.g., "postgres")
    * `query` - The query that was executed
    * `duration_ms` - Execution time in milliseconds
    * `status` - :ok or :error
    * `metadata` - Additional metadata map (optional). `:reason` says why a query failed,
      `:cached` marks a result that came from the cache
  """
  def log_query(caller, provider, query, duration_ms, status, metadata \\ %{}) do
    entry = %{
      id: System.unique_integer([:positive, :monotonic]),
      user: user_of(caller),
      org_id: Tenant.user_org(caller),
      provider: String.downcase(provider),
      query: to_text(query),
      duration_ms: duration_ms,
      status: status,
      timestamp: DateTime.utc_now(),
      metadata: clean_reason(metadata)
    }

    GenServer.cast(__MODULE__, {:log, entry})
  end

  @doc """
  Runs `fun`, logs how it went, and returns its result.

  `fun` must return `{:ok, result}` or `{:error, reason}`. If it raises or exits, that is
  logged as an error and passed on.
  """
  def track(caller, provider, query, fun) when is_function(fun, 0) do
    start_time = System.monotonic_time(:millisecond)

    log = fn status, metadata ->
      duration = System.monotonic_time(:millisecond) - start_time
      log_query(caller, provider, query, duration, status, metadata)
    end

    try do
      fun.()
    catch
      kind, reason ->
        log.(:error, %{reason: crash_reason(kind, reason)})
        :erlang.raise(kind, reason, __STACKTRACE__)
    else
      {:ok, _} = result ->
        log.(:ok, %{})
        result

      {:error, reason} = result ->
        log.(:error, %{reason: reason})
        result
    end
  end

  @doc "Returns the most recent `count` audit log entries of all users, newest first."
  def recent(count \\ 50), do: search(%{}, count)

  @doc """
  Returns the most recent `count` entries that match all filters, newest first.

  ## Filters
    * `:user`, `:provider`, `:status` - Exact match
    * `:since` - A `DateTime`. Older entries are left out
    * `:visible_to` - The claims of a caller. Leaves out what that caller may not see:
      * the organization `"admin"` sees everything, as in `Guarda.Tenant.authorize_tenant/2`
      * a caller with an `org_id` sees the entries of that organization
      * any other caller sees their own entries
  """
  def search(filters \\ %{}, count \\ 1000) do
    newest_first() |> Stream.filter(matcher(filters)) |> Enum.take(count)
  end

  @doc "Returns aggregate stats of all entries that match the filters of `search/2`."
  def stats(filters \\ %{}) do
    entries = search(filters, @max_entries)
    # Answers from the cache would hide how long the sources take.
    durations = for entry <- entries, !entry.metadata[:cached], do: entry.duration_ms

    %{
      total_queries: length(entries),
      by_provider: Enum.frequencies_by(entries, & &1.provider),
      by_status: Enum.frequencies_by(entries, & &1.status),
      avg_duration_ms:
        if(durations == [], do: 0, else: div(Enum.sum(durations), length(durations)))
    }
  end

  # --- GenServer Callbacks ---

  @impl true
  def init(_) do
    :ets.new(@table_name, [:ordered_set, :protected, :named_table, read_concurrency: true])
    Logger.info("Audit log initialized.")
    {:ok, %{}}
  end

  @impl true
  def handle_cast({:log, entry}, state) do
    :ets.insert(@table_name, {entry.id, entry})

    if :ets.info(@table_name, :size) > @max_entries do
      :ets.delete(@table_name, :ets.first(@table_name))
    end

    {:noreply, state}
  end

  # --- Private Helpers ---

  # Walks the table from its end, so a request for a few entries does not copy all of them.
  # An entry can be evicted while we walk; `:ets.prev/2` still works, the lookup finds nothing.
  defp newest_first do
    :ets.last(@table_name)
    |> Stream.iterate(&:ets.prev(@table_name, &1))
    |> Stream.take_while(&(&1 != :"$end_of_table"))
    |> Stream.flat_map(fn id -> for {_, entry} <- :ets.lookup(@table_name, id), do: entry end)
  end

  defp matcher(filters) do
    checks = Enum.map(filters, &check/1)
    fn entry -> Enum.all?(checks, & &1.(entry)) end
  end

  # An unknown filter must fail here. Ignoring it would return more than was asked for.
  defp check({:user, user}), do: &(&1.user == user)
  defp check({:provider, provider}), do: &(&1.provider == provider)
  defp check({:status, status}), do: &(&1.status == status)
  defp check({:since, since}), do: &(DateTime.compare(&1.timestamp, since) != :lt)

  defp check({:visible_to, caller}) do
    case {Tenant.user_org(caller), user_of(caller)} do
      {"admin", _} -> fn _ -> true end
      {nil, user} when user in ["unknown", "anonymous"] -> fn _ -> false end
      {nil, user} -> &(&1.org_id == nil and &1.user == user)
      {org_id, _} -> &(&1.org_id == org_id)
    end
  end

  defp user_of(nil), do: "anonymous"
  defp user_of(user) when is_binary(user), do: user
  defp user_of(user) when is_integer(user), do: Integer.to_string(user)

  defp user_of(claims) when is_map(claims) do
    case Map.get(claims, "user_id") || Map.get(claims, :user_id) do
      id when is_binary(id) or is_integer(id) -> to_string(id)
      _ -> "unknown"
    end
  end

  defp user_of(_), do: "unknown"

  defp crash_reason(:exit, {:timeout, _}), do: "timeout"
  defp crash_reason(_, _), do: "crash"

  defp clean_reason(%{reason: reason} = metadata), do: %{metadata | reason: reason_text(reason)}
  defp clean_reason(metadata), do: metadata

  defp reason_text(%{__exception__: true} = error), do: error |> Exception.message() |> to_text()
  defp reason_text(reason) when is_binary(reason), do: to_text(reason)
  defp reason_text(reason) when is_atom(reason), do: Atom.to_string(reason)
  # Other terms come from a crashed provider and can hold its config, including the password.
  defp reason_text(_), do: "provider failed"

  defp to_text(text) when is_binary(text) do
    if String.length(text) > @max_text_length do
      String.slice(text, 0, @max_text_length) <> "..."
    else
      text
    end
  end

  defp to_text(term), do: term |> inspect() |> to_text()
end
