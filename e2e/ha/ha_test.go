//go:build e2e

package ha

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"

	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stephnangue/warden/physical/postgresql"
)

// TestLeaderSIGKILL verifies new leader elected after SIGKILL (T13).
func TestLeaderSIGKILL(t *testing.T) {
	oldLeader := h.GetLeaderPort(t)
	nodeNum := h.NodeNumberForPort(oldLeader)

	h.KillNode(t, nodeNum, "KILL")
	time.Sleep(12 * time.Second) // advisory lock timeout

	newLeader := h.WaitForLeader(t, 10, 2*time.Second)
	if newLeader == oldLeader {
		t.Fatalf("leader did not change: still on port %d", oldLeader)
	}

	h.RestartNode(t, nodeNum)
	h.WaitForCluster(t, 15, 2*time.Second)
}

// TestCascadingFailure verifies cluster survives two successive leader kills (T14).
func TestCascadingFailure(t *testing.T) {
	// Kill first leader
	leader1 := h.GetLeaderPort(t)
	node1 := h.NodeNumberForPort(leader1)
	h.KillNode(t, node1, "TERM")
	time.Sleep(8 * time.Second)

	// Kill second leader
	leader2 := h.WaitForLeader(t, 10, 2*time.Second)
	node2 := h.NodeNumberForPort(leader2)
	h.KillNode(t, node2, "TERM")
	time.Sleep(8 * time.Second)

	// Third leader should exist
	_ = h.WaitForLeader(t, 10, 2*time.Second)

	// Restore cluster
	h.RestartNode(t, node1)
	h.RestartNode(t, node2)
	h.WaitForCluster(t, 15, 2*time.Second)
}

// TestStandbyLocalEndpoints verifies standby serves health and leader locally (T15).
func TestStandbyLocalEndpoints(t *testing.T) {
	standby := h.GetStandbyPort(t)

	healthStatus, _ := h.DoRequest(t, "GET", h.NodeURL(standby)+"/v1/sys/health", nil, "")
	if healthStatus != 429 {
		t.Fatalf("expected 429 for standby health, got %d", healthStatus)
	}

	leaderStatus, _ := h.DoRequest(t, "GET", h.NodeURL(standby)+"/v1/sys/leader", nil, "")
	if leaderStatus != 200 {
		t.Fatalf("expected 200 for standby /sys/leader, got %d", leaderStatus)
	}
}

// TestDeletionDurability verifies deletion persists after failover (T16).
func TestDeletionDurability(t *testing.T) {
	leader := h.GetLeaderPort(t)
	nodeNum := h.NodeNumberForPort(leader)

	// Cleanup stale
	h.APIRequest(t, "DELETE", "sys/providers/e2e-ci-del", leader, "")

	// Create then delete
	h.APIRequest(t, "POST", "sys/providers/e2e-ci-del", leader, `{"type":"vault"}`)
	h.APIRequest(t, "DELETE", "sys/providers/e2e-ci-del", leader, "")

	// Kill leader
	h.KillNode(t, nodeNum, "TERM")
	time.Sleep(8 * time.Second)

	// Verify deletion persisted on new leader
	newLeader := h.WaitForLeader(t, 10, 2*time.Second)
	readStatus, _ := h.APIRequest(t, "GET", "sys/providers/e2e-ci-del", newLeader, "")
	if readStatus == 200 {
		t.Fatal("expected non-200 (resource should be deleted), got 200")
	}

	// Restore cluster
	h.RestartNode(t, nodeNum)
	h.WaitForCluster(t, 15, 2*time.Second)
}

// TestRapidKillRestartCycle verifies node survives 3 rapid kill/restart cycles (T20).
func TestRapidKillRestartCycle(t *testing.T) {
	standby := h.GetStandbyPort(t)
	nodeNum := h.NodeNumberForPort(standby)

	for i := 0; i < 3; i++ {
		h.KillNode(t, nodeNum, "TERM")
		time.Sleep(2 * time.Second)
		h.RestartNode(t, nodeNum)
		time.Sleep(3 * time.Second)
	}

	// Wait for node to stabilize
	for i := 0; i < 15; i++ {
		status, _ := h.TryRequest("GET", h.NodeURL(standby)+"/v1/sys/health", nil, "")
		if status == 429 || status == 200 {
			h.WaitForCluster(t, 15, 2*time.Second)
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("node did not stabilize after rapid kill/restart cycles")
}

// TestStorageSchemaNames verifies the storage's tables and the names in their
// schema. The cluster's leader holds its lock in the ha_table its config
// names, e2e_ha_locks. In a database of their own, two backends whose tables
// share the schema both start, each with constraints and an index named after
// its tables; a table created under the old fixed names (pkey,
// parent_path_idx) gets no second index on parent_path, and a table created by
// hand without one gets it.
func TestStorageSchemaNames(t *testing.T) {
	var held int
	if err := h.OpenPostgres(t, "warden").QueryRow(
		`SELECT count(*) FROM e2e_ha_locks WHERE ha_key = 'core/lock' AND valid_until > now()`).Scan(&held); err != nil {
		t.Fatalf("read the cluster's lock from its ha_table: %v", err)
	}
	if held != 1 {
		t.Fatalf("the leader's lock in e2e_ha_locks: %d rows, want 1", held)
	}

	const scratch = "warden_schema_names"
	admin := h.OpenPostgres(t, "warden")
	drop := func() {
		if _, err := admin.Exec("DROP DATABASE IF EXISTS " + scratch + " WITH (FORCE)"); err != nil {
			t.Fatalf("drop %s: %v", scratch, err)
		}
	}
	drop()
	if _, err := admin.Exec("CREATE DATABASE " + scratch); err != nil {
		t.Fatalf("create %s: %v", scratch, err)
	}
	t.Cleanup(drop)
	db := h.OpenPostgres(t, scratch)
	for _, stmt := range []string{
		`CREATE TABLE c_kv (parent_path TEXT COLLATE "C" NOT NULL, path TEXT COLLATE "C", key TEXT COLLATE "C", value BYTEA,` +
			` CONSTRAINT pkey PRIMARY KEY (path, key))`,
		`CREATE INDEX parent_path_idx ON c_kv (parent_path)`,
		`CREATE TABLE d_kv (parent_path TEXT COLLATE "C" NOT NULL, path TEXT COLLATE "C", key TEXT COLLATE "C", value BYTEA,` +
			` PRIMARY KEY (path, key))`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	open := func(conf map[string]string) physical.Backend {
		t.Helper()
		conf["connection_url"] = h.PostgresURL(scratch)
		b, err := postgresql.NewPostgreSQLBackend(conf, hclog.NewNullLogger())
		if err != nil {
			t.Fatalf("open the backend on %s: %v", conf["table"], err)
		}
		return b
	}
	open(map[string]string{"table": "a_kv", "ha_table": "a_ha", "ha_enabled": "true"})
	b := open(map[string]string{"table": "b_kv", "ha_table": "b_ha", "ha_enabled": "true"})
	open(map[string]string{"table": "c_kv"})
	open(map[string]string{"table": "d_kv"})
	open(map[string]string{"table": "a_kv", "ha_table": "a_ha", "ha_enabled": "true"})

	ctx := context.Background()
	if err := b.Put(ctx, &physical.Entry{Key: "dir/entry", Value: []byte("v")}); err != nil {
		t.Fatalf("put on b_kv: %v", err)
	}
	if keys, err := b.List(ctx, "dir/"); err != nil || !reflect.DeepEqual(keys, []string{"entry"}) {
		t.Fatalf("list on b_kv: %v, %v", keys, err)
	}

	rows, err := db.Query(`SELECT tablename, indexname FROM pg_indexes WHERE schemaname = current_schema() ORDER BY 1, 2`)
	if err != nil {
		t.Fatalf("list the indexes: %v", err)
	}
	defer rows.Close()
	got := map[string][]string{}
	for rows.Next() {
		var table, index string
		if err := rows.Scan(&table, &index); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got[table] = append(got[table], index)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list the indexes: %v", err)
	}
	want := map[string][]string{
		"a_kv": {"a_kv_idx", "a_kv_pkey"},
		"a_ha": {"a_ha_pkey"},
		"b_kv": {"b_kv_idx", "b_kv_pkey"},
		"b_ha": {"b_ha_pkey"},
		"c_kv": {"parent_path_idx", "pkey"},
		"d_kv": {"d_kv_idx", "d_kv_pkey"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("indexes: got %v, want %v", got, want)
	}
}
