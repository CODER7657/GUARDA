defmodule Guarda.AuditLogTest do
  # The audit log is one global table. Every test uses its own user, so other tests do not matter.
  use ExUnit.Case, async: true

  alias Guarda.AuditLog

  setup do
    {:ok, user: "audit_#{System.unique_integer([:positive])}"}
  end

  defp log(caller, attrs \\ []) do
    AuditLog.log_query(
      caller,
      Keyword.get(attrs, :provider, "postgres"),
      Keyword.get(attrs, :query, "SELECT 1"),
      Keyword.get(attrs, :duration, 10),
      Keyword.get(attrs, :status, :ok),
      Keyword.get(attrs, :metadata, %{})
    )

    # The write is a cast. This returns once it has been handled.
    :sys.get_state(AuditLog)
  end

  defp queries(entries), do: Enum.map(entries, & &1.query)

  test "returns logged entries, newest first", %{user: user} do
    for n <- 1..3, do: log(user, query: "SELECT #{n}")

    assert queries(AuditLog.search(%{user: user})) == ["SELECT 3", "SELECT 2", "SELECT 1"]
    assert queries(AuditLog.search(%{user: user}, 2)) == ["SELECT 3", "SELECT 2"]
    assert [%{id: newest}, %{id: older}] = AuditLog.recent(2)
    assert newest > older
  end

  test "filters by provider, status and time", %{user: user} do
    log(user, provider: "MySQL", query: "old")
    [%{timestamp: old}] = AuditLog.search(%{user: user})
    log(user, status: :error, query: "failed")

    assert queries(AuditLog.search(%{user: user, provider: "mysql"})) == ["old"]
    assert queries(AuditLog.search(%{user: user, status: :error})) == ["failed"]

    after_old = DateTime.add(old, 1, :microsecond)
    assert queries(AuditLog.search(%{user: user, since: after_old})) == ["failed"]
  end

  test "an unknown filter is an error instead of being ignored" do
    assert_raise FunctionClauseError, fn -> AuditLog.search(%{usr: "alice"}) end
  end

  test "stats leave cached answers out of the average duration", %{user: user} do
    log(user, duration: 100)
    log(user, duration: 200, status: :error, provider: "mongo")
    log(user, duration: 0, metadata: %{cached: true})

    assert AuditLog.stats(%{user: user}) == %{
             total_queries: 3,
             by_provider: %{"postgres" => 2, "mongo" => 1},
             by_status: %{ok: 2, error: 1},
             avg_duration_ms: 150
           }

    assert AuditLog.stats(%{user: "nobody"}).avg_duration_ms == 0
  end

  test "shortens long queries, also those that are not text", %{user: user} do
    long = String.duplicate("x", 600)
    log(user, query: long)
    log(user, query: %{collection: "patients", filter: %{"name" => long}})

    assert [map_query, text_query] = queries(AuditLog.search(%{user: user}))
    assert String.length(text_query) == 503
    assert String.length(map_query) == 503
  end

  describe "visible_to" do
    test "a caller without an organization sees only their own entries", %{user: user} do
      log(%{"user_id" => user}, query: "mine")
      log(%{"user_id" => user <> "_other"}, query: "someone else's")
      log(%{"user_id" => user, "org_id" => "org_" <> user}, query: "same name in an organization")

      assert queries(AuditLog.search(%{visible_to: %{"user_id" => user}})) == ["mine"]
      assert queries(AuditLog.search(%{visible_to: %{user_id: user}})) == ["mine"]
    end

    test "members of an organization see its entries, admins see all", %{user: user} do
      org = "org_" <> user
      log(%{"user_id" => "a", "org_id" => org}, query: "from a")
      log(%{"user_id" => "b", "org_id" => org}, query: "from b")
      log(%{"user_id" => "a", "org_id" => org <> "_other"}, query: "other organization")

      member = %{"user_id" => "a", "org_id" => org}
      assert queries(AuditLog.search(%{visible_to: member})) == ["from b", "from a"]

      seen = AuditLog.search(%{visible_to: %{"org_id" => "admin"}}, 10_000)
      assert Enum.any?(seen, &(&1.org_id == org))
      assert Enum.any?(seen, &(&1.org_id == org <> "_other"))
    end

    test "a caller that cannot be identified sees nothing" do
      log(%{"label" => "no user_id"})

      assert AuditLog.search(%{visible_to: %{"label" => "another key without user_id"}}) == []
      assert AuditLog.search(%{visible_to: nil}) == []
    end
  end

  describe "track/4" do
    test "returns the result and logs it", %{user: user} do
      assert AuditLog.track(user, "mysql", "good", fn -> {:ok, 1} end) == {:ok, 1}
      error = {:error, %RuntimeError{message: "no such table"}}
      assert AuditLog.track(user, "mysql", "bad", fn -> error end) == error
      :sys.get_state(AuditLog)

      assert [bad, good] = AuditLog.search(%{user: user})
      assert %{status: :ok, query: "good"} = good
      assert %{status: :error, query: "bad", metadata: %{reason: "no such table"}} = bad
    end

    test "does not log the config that a crashed provider leaves in its error", %{user: user} do
      crash = {:error, {:function_clause, [{Postgrex, :start_link, [[password: "secret"]], []}]}}
      assert AuditLog.track(user, "postgres", "q", fn -> crash end) == crash
      :sys.get_state(AuditLog)

      assert [%{metadata: %{reason: "provider failed"}}] = AuditLog.search(%{user: user})
    end

    test "logs a timeout or crash without its details and passes it on", %{user: user} do
      timeout = {:timeout, {GenServer, :call, ["password"]}}

      assert catch_exit(AuditLog.track(user, "mysql", "slow", fn -> exit(timeout) end)) == timeout

      assert_raise RuntimeError, fn ->
        AuditLog.track(user, "mysql", "q", fn -> raise "password" end)
      end

      :sys.get_state(AuditLog)

      assert [%{metadata: %{reason: "crash"}}, %{metadata: %{reason: "timeout"}}] =
               AuditLog.search(%{user: user, status: :error})
    end
  end
end

defmodule Guarda.AuditLogLimitTest do
  # Replaces every entry in the log, so it must not run next to other tests.
  use ExUnit.Case, async: false

  test "drops the oldest entries once the log is full" do
    user = "limit_#{System.unique_integer([:positive])}"
    for n <- 1..10_005, do: Guarda.AuditLog.log_query(user, "http", "#{n}", 1, :ok)
    :sys.get_state(Guarda.AuditLog)

    entries = Guarda.AuditLog.search(%{}, 20_000)
    assert length(entries) == 10_000
    assert hd(entries).query == "10005"
    assert List.last(entries).query == "6"
  end
end
