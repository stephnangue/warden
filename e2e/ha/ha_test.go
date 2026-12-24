//go:build e2e

package ha

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"

	h "github.com/stephnangue/warden/e2e/helpers"
	wardenphysical "github.com/stephnangue/warden/physical"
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

// staticRole is a static role of the dev server's database engine: a user of
// the suite's Postgres server whose password the engine rotates.
const (
	staticRoleMount = "e2e-storage-db"
	staticRole      = "warden-storage"
	staticRoleUser  = "e2e_storage"
	staticRolePath  = staticRoleMount + "/static-creds/" + staticRole
)

// vaultRoot makes a request to the dev server as root and fails the test
// unless it succeeds.
func vaultRoot(t *testing.T, method, path string, body any) []byte {
	t.Helper()
	payload := ""
	if body != nil {
		payload = h.JSON(t, body)
	}
	status, resp := h.VaultDirectRequest(t, method, path, payload)
	if status < 200 || status > 299 {
		t.Fatalf("%s %s: %d: %s", method, path, status, resp)
	}
	return resp
}

// setUpStaticRole makes the database user the owner of database, a static
// role for it, rotated every period seconds, and what a node signs in to the
// dev server with: a token of a platform the test plays, in a file. It returns
// the custodian block that uses them.
func setUpStaticRole(t *testing.T, database string, period int) string {
	t.Helper()
	admin := h.OpenPostgres(t, "warden")
	for _, stmt := range []string{
		"DROP ROLE IF EXISTS " + staticRoleUser,
		"CREATE ROLE " + staticRoleUser + " LOGIN PASSWORD 'before-the-engine'",
		"ALTER DATABASE " + database + " OWNER TO " + staticRoleUser,
	} {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	const authMount, audience = "e2e-storage-platform", "http://127.0.0.1:8200"
	for _, m := range []string{"sys/mounts/" + staticRoleMount, "sys/auth/" + authMount} {
		h.VaultDirectRequest(t, "DELETE", m, "") // an earlier run's
		t.Cleanup(func() { h.VaultDirectRequest(t, "DELETE", m, "") })
	}
	vaultRoot(t, "POST", "sys/mounts/"+staticRoleMount, map[string]any{"type": "database"})
	vaultRoot(t, "POST", staticRoleMount+"/config/postgres", map[string]any{
		"plugin_name":    "postgresql-database-plugin",
		"allowed_roles":  staticRole,
		"connection_url": "postgresql://{{username}}:{{password}}@postgres-warden:5432/warden?sslmode=disable",
		"username":       "warden",
		"password":       "wardenpassword",
	})
	setRotationPeriod(t, period)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	vaultRoot(t, "POST", "sys/auth/"+authMount, map[string]any{"type": "jwt"})
	vaultRoot(t, "POST", "auth/"+authMount+"/config", map[string]any{
		"jwt_validation_pubkeys": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))},
	})
	vaultRoot(t, "PUT", "sys/policies/acl/"+staticRole, map[string]any{
		"policy": `path "` + staticRolePath + `" { capabilities = ["read"] }`,
	})
	vaultRoot(t, "POST", "auth/"+authMount+"/role/"+staticRole, map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{audience}, "bound_subject": "warden",
		"token_policies": []string{staticRole}, "token_no_default_policy": false, "token_ttl": "10m",
	})

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := josejwt.Signed(signer).Claims(josejwt.Claims{
		Subject: "warden", Audience: josejwt.Audience{audience},
		IssuedAt: josejwt.NewNumericDate(time.Now()), Expiry: josejwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`custodian "vault" {
  auth_method = "token_file"
  address     = %q
  auth_mount  = %q
  audience    = %[1]q
  token_file  = %[3]q

  badge "database" "storage" {
    auth_role      = %[4]q
    static_role    = %[4]q
    database_mount = %[5]q
  }
}
`, audience, authMount, tokenFile, staticRole, staticRoleMount)
}

func setRotationPeriod(t *testing.T, seconds int) {
	t.Helper()
	vaultRoot(t, "POST", staticRoleMount+"/static-roles/"+staticRole, map[string]any{
		"db_name": "postgres", "username": staticRoleUser, "rotation_period": seconds,
	})
}

func staticRolePassword(t *testing.T) string {
	t.Helper()
	return h.JSONString(t, vaultRoot(t, "GET", staticRolePath, nil), "data.password")
}

// TestStorageStaticRole runs a cluster whose storage signs in with a database
// badge: no node's config holds a password. It serves, and goes on once its
// connections are cut, each time with another password: rotated by hand ahead
// of its time, rotated at its time, and, last, past its time with the server
// that rotates it frozen.
func TestStorageStaticRole(t *testing.T) {
	// A run that was killed leaves the server frozen. This fails otherwise.
	_ = exec.Command("docker", "unpause", "e2e-vault").Run()
	// Runs last, once the cluster's database, which the user owns, is dropped.
	t.Cleanup(func() {
		if _, err := h.OpenPostgres(t, "warden").Exec("DROP ROLE IF EXISTS " + staticRoleUser); err != nil {
			t.Errorf("drop the static role's user: %v", err)
		}
	})
	certFile, keyFile := h.OperatorCertFiles()
	operator, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load the operator's certificate: %v", err)
	}
	c := h.NewBootstrapCluster(t, &h.BootstrapBlock{
		Auths: []h.BootstrapAuth{{Type: "cert", Path: "operators", Config: map[string]any{
			"trusted_ca_pem": "file://" + filepath.Join(filepath.Dir(certFile), "client-ca.crt"),
		}}},
		AutoAuthPath: "auth/operators/",
		Groups: []h.BootstrapGroup{{Name: "operators", Roles: []string{"warden-admin"},
			Rules: []map[string][]string{{"mount": {"auth/operators/"}, "cn": {"e2e-operator"}}}}},
	})
	custodian := setUpStaticRole(t, h.BootstrapDatabase, 3600)
	c.SetStorage(custodian + `
storage "postgres" {
  badge                = "storage"
  connection_url       = "postgres://localhost:5433/` + h.BootstrapDatabase + `?sslmode=disable"
  max_idle_connections = 8
  ha_enabled           = "true"
}`)
	c.Start()
	c.WaitUnsealed()

	// Every write is read back through the node it is made on.
	writes := 0
	serve := func(when string) {
		t.Helper()
		writes++
		path := fmt.Sprintf("/v1/sys/providers/static-role-%d", writes)
		headers := map[string]string{"X-Warden-Role": "warden-admin"}
		var status int
		var body []byte
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			node := h.NodeURL(h.BootstrapDirectPort(c.WaitActive()))
			if status, body = h.DoMTLSRequest(t, "POST", node+path, headers, `{"type":"vault"}`, operator); status > 299 {
				continue
			}
			if status, body = h.DoMTLSRequest(t, "GET", node+path, headers, "", operator); status == 200 {
				return
			}
		}
		t.Fatalf("%s: the cluster doesn't serve: %d: %s", when, status, body)
	}
	serve("at start")
	if log := c.Log(1); !strings.Contains(log, `database "storage" (auth role: warden-storage, reads: `+staticRolePath+`, used by: storage "postgres")`) {
		t.Errorf("the banner doesn't name the badge")
	}

	// The connections are the static role's, and cutting them makes the nodes
	// sign in again.
	admin := h.OpenPostgres(t, "warden")
	cut := func(when string) {
		t.Helper()
		var others, own int
		if err := admin.QueryRow(`SELECT count(*) FILTER (WHERE usename <> $1), count(pg_terminate_backend(pid)) FILTER (WHERE usename = $1)
			FROM pg_stat_activity WHERE datname = $2`, staticRoleUser, h.BootstrapDatabase).Scan(&others, &own); err != nil {
			t.Fatalf("%s: cut the connections: %v", when, err)
		}
		if others != 0 || own == 0 {
			t.Fatalf("%s: %d connections of the static role's user, %d of others", when, own, others)
		}
	}

	first := staticRolePassword(t)
	vaultRoot(t, "POST", staticRoleMount+"/rotate-role/"+staticRole, nil)
	if staticRolePassword(t) == first {
		t.Fatal("the password wasn't rotated")
	}
	serve("on the connections open since before the rotation")
	cut("rotated by hand")
	serve("rotated by hand")

	setRotationPeriod(t, 15)
	nextRotation := func() {
		t.Helper()
		before := staticRolePassword(t)
		for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
			if staticRolePassword(t) != before {
				return
			}
		}
		t.Fatal("the engine rotated nothing in 40 s")
	}
	nextRotation()
	cut("rotated at its time")
	serve("rotated at its time")

	// The nodes read the last password by themselves: no connection is opened
	// between this rotation and the outage. A rotation may be 5 s late, and the
	// nodes, which back off meanwhile, have read it well within 8 s more.
	nextRotation()
	time.Sleep(8 * time.Second)

	// Frozen, not stopped: the dev server keeps nothing, and other suites use
	// it. A frozen server accepts a connection and answers nothing.
	if out, err := exec.Command("docker", "pause", "e2e-vault").CombinedOutput(); err != nil {
		t.Fatalf("freeze the vault server: %v: %s", err, out)
	}
	unpause := sync.OnceFunc(func() {
		if out, err := exec.Command("docker", "unpause", "e2e-vault").CombinedOutput(); err != nil {
			t.Errorf("unfreeze the vault server: %v: %s", err, out)
		}
	})
	t.Cleanup(unpause)
	time.Sleep(16 * time.Second) // past the password's time
	cut("during the outage")
	serve("during the outage")
	kept := false
	for n := 1; n <= 3; n++ {
		kept = kept || strings.Contains(c.Log(n), "could not read the database login; the one held is used")
	}
	if !kept {
		t.Error("no node read the static role during the outage")
	}
	unpause()

	nextRotation()
	cut("after the outage")
	serve("after the outage")
	for n := 1; n <= 3; n++ {
		if log := c.Log(n); strings.Contains(log, first) || strings.Contains(log, staticRolePassword(t)) || strings.Contains(log, "hvs.") {
			t.Errorf("node %d logged a password or a token", n)
		}
	}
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
		b, err := postgresql.NewPostgreSQLBackend(conf, hclog.NewNullLogger(), wardenphysical.Options{})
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
