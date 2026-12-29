defmodule GuardaWeb.AuditControllerTest do
  use GuardaWeb.ConnCase, async: false

  # Stands in for a remote HTTP data source.
  defmodule Source do
    import Plug.Conn
    def init(opts), do: opts
    def call(conn, _opts), do: send_resp(conn, 200, "rows")
  end

  # Nothing listens on port 1. The short queue settings make the pool give up quickly.
  @unreachable %{
    "provider" => "postgres",
    "config" => %{
      "hostname" => "127.0.0.1",
      "port" => 1,
      "database" => "none",
      "password" => "db-secret",
      "queue_target" => 10,
      "queue_interval" => 10
    },
    "query" => "SELECT name FROM patients"
  }

  setup do
    user = "auditor_#{System.unique_integer([:positive])}"
    {:ok, user: user, key: new_key(%{"user_id" => user})}
  end

  defp new_key(claims) do
    key = "test_audit_#{System.unique_integer([:positive])}"
    :ok = Guarda.APIKeys.register_key(key, claims)
    on_exit(fn -> Guarda.APIKeys.revoke_key(key) end)
    key
  end

  defp api(key) do
    build_conn()
    |> put_req_header("x-api-key", key)
    |> put_req_header("content-type", "application/json")
  end

  defp run_query(key, path, body) do
    conn = key |> api() |> post(path, Jason.encode!(body))
    :sys.get_state(Guarda.QueryCache)
    conn
  end

  defp entries(key, params \\ %{}) do
    :sys.get_state(Guarda.AuditLog)
    json_response(get(api(key), ~p"/api/audit", params), 200)["data"]["entries"]
  end

  defp http_query do
    server =
      start_supervised!({Bandit, plug: Source, ip: {127, 0, 0, 1}, port: 0, startup_log: false})

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    config = %{"base_url" => "http://127.0.0.1:#{port}"}
    %{"provider" => "http", "config" => config, "query" => "/patients"}
  end

  describe "what is recorded" do
    test "a query and a later answer from the cache", %{user: user, key: key} do
      body = http_query()
      assert json_response(run_query(key, ~p"/api/query", body), 200)["cached"] == false
      assert json_response(run_query(key, ~p"/api/query", body), 200)["cached"] == true

      assert [%{"cached" => true}, %{"cached" => false} = first] = entries(key)
      assert %{"user" => ^user, "provider" => "http", "query" => "/patients"} = first
      assert %{"status" => "ok", "reason" => nil, "org_id" => nil} = first
    end

    test "a failed query with its reason but without the credentials", %{key: key} do
      run_query(key, ~p"/api/query", @unreachable)

      assert [%{"status" => "error", "reason" => reason, "query" => query}] = entries(key)
      assert query == @unreachable["query"]
      assert reason =~ "connection not available"
      refute reason =~ "db-secret"
    end

    test "a streamed query", %{key: key} do
      run_query(key, ~p"/api/query/stream", @unreachable)
      assert [%{"provider" => "postgres", "status" => "error"}] = entries(key)
    end

    test "both sides of a federated query", %{user: user, key: key} do
      run_query(key, ~p"/api/query/federated", %{
        "left" => @unreachable,
        "right" => Map.put(@unreachable, "query", "SELECT id FROM visits"),
        "join_on" => %{"left_key" => "id", "right_key" => "id"}
      })

      assert [%{"user" => ^user}, %{"user" => ^user}] = found = entries(key)

      assert found |> Enum.map(& &1["query"]) |> Enum.sort() ==
               ["SELECT id FROM visits", "SELECT name FROM patients"]
    end

    test "an async query", %{key: key} do
      %{"query_id" => id} = json_response(run_query(key, ~p"/api/query/async", http_query()), 202)

      Enum.find(1..200, fn _ ->
        Process.sleep(10)

        match?({:ok, %{status: :completed}}, Guarda.AsyncQuery.get_status(id)) and
          entries(key) != []
      end)

      assert [%{"query" => "/patients", "status" => "ok"}] = entries(key)
    end
  end

  describe "who sees what" do
    test "a caller does not see the queries of others", %{user: user, key: key} do
      run_query(key, ~p"/api/query", @unreachable)
      other = new_key(%{"user_id" => "other_" <> user})

      assert entries(other) == []
      assert entries(other, %{"user" => user}) == []

      assert json_response(get(api(other), ~p"/api/audit/stats"), 200)["data"]["total_queries"] ==
               0

      assert json_response(get(api(key), ~p"/api/audit/stats"), 200)["data"]["total_queries"] == 1
    end

    test "an admin can look up any user", %{user: user, key: key} do
      run_query(key, ~p"/api/query", @unreachable)
      admin = new_key(%{"user_id" => "root", "org_id" => "admin"})

      assert [%{"user" => ^user}] = entries(admin, %{"user" => user})
    end
  end

  describe "query parameters" do
    test "count also limits filtered results", %{user: user, key: key} do
      for n <- 1..3, do: Guarda.AuditLog.log_query(user, "mysql", "SELECT #{n}", 1, :ok)

      assert [%{"query" => "SELECT 3"}] = entries(key, %{"count" => "1", "provider" => "MySQL"})
      assert length(entries(key, %{"count" => "9999"})) == 3
      assert entries(key, %{"since" => "2999-01-01T00:00:00Z"}) == []
    end

    test "values that cannot be read are rejected", %{key: key} do
      for {name, value} <- [
            {"count", "abc"},
            {"count", "-5"},
            {"count", "10x"},
            {"count", ["1"]},
            {"status", "failed"},
            {"since", "yesterday"},
            {"user", %{"a" => "b"}}
          ] do
        conn = get(api(key), ~p"/api/audit", %{name => value})
        assert json_response(conn, 400)["error"] =~ "'#{name}' must be"
      end

      assert json_response(get(api(key), ~p"/api/audit/stats", %{"status" => "x"}), 400)
    end
  end
end
