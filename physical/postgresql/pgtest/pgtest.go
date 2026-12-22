// Package pgtest gives a test PostgreSQL storage on a real database.
package pgtest

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"maps"
	"net/url"
	"os"
	"testing"

	log "github.com/hashicorp/go-hclog"

	"github.com/stephnangue/warden/physical"
	"github.com/stephnangue/warden/physical/postgresql"
)

// URLEnv names the database the tests use, as a postgres:// URL.
const URLEnv = "WARDEN_TEST_POSTGRES_URL"

// statementTimeout, in milliseconds, makes a statement that waits on a lock
// its own test holds fail rather than hang.
const statementTimeout = "30000"

// NewBackend returns a backend on tables of its own, dropped when the test
// ends. conf is added to its config. The test is skipped when URLEnv isn't
// set; a database that is named but can't be used fails it.
func NewBackend(t testing.TB, conf map[string]string) *postgresql.PostgreSQLBackend {
	t.Helper()

	config := Config(t, conf)
	backend, err := postgresql.NewPostgreSQLBackend(config, log.NewNullLogger(), physical.Options{})
	if err != nil {
		t.Fatalf("open the PostgreSQL storage %s names: %v", URLEnv, err)
	}
	pg := backend.(*postgresql.PostgreSQLBackend)
	t.Cleanup(func() {
		if err := pg.Close(); err != nil {
			t.Errorf("close the PostgreSQL storage: %v", err)
		}
	})
	return pg
}

// Config returns the config NewBackend opens a backend with: tables of its
// own, dropped when the test ends, and conf added. The test is skipped when
// URLEnv isn't set. A test that opens several backends at once opens them with
// it, since NewBackend fails the test from the goroutine that calls it.
func Config(t testing.TB, conf map[string]string) map[string]string {
	t.Helper()

	connURL := databaseURL(t)
	table := TableName(t)
	config := map[string]string{
		"connection_url": connURL,
		"table":          table,
		"ha_table":       table + "_ha",
		// Many backends share the server's connections.
		"max_parallel": "8",
	}
	maps.Copy(config, conf)

	// Registered first, so it runs after the backend is closed, and also when
	// building it fails partway.
	t.Cleanup(func() { dropTables(t, connURL, config["table"], config["ha_table"]) })
	return config
}

func databaseURL(t testing.TB) string {
	t.Helper()

	raw := os.Getenv(URLEnv)
	if raw == "" {
		t.Skipf("%s is not set", URLEnv)
	}
	// The backend prefers this variable to its config, so the test would run
	// on whatever database it names.
	if os.Getenv("WARDEN_PG_CONNECTION_URL") != "" {
		t.Fatalf("unset WARDEN_PG_CONNECTION_URL: it overrides %s", URLEnv)
	}

	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatalf("%s must be a postgres:// URL", URLEnv)
	}
	query := u.Query()
	query.Set("statement_timeout", statementTimeout)
	u.RawQuery = query.Encode()
	return u.String()
}

// TableName returns a name no other test uses, to give several backends the
// same tables.
func TableName(t testing.TB) string {
	t.Helper()

	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "wt_" + hex.EncodeToString(b)
}

func dropTables(t testing.TB, connURL string, tables ...string) {
	t.Helper()

	db, err := sql.Open("pgx", connURL)
	if err != nil {
		t.Errorf("open the database to drop the test's tables: %v", err)
		return
	}
	defer db.Close()

	for _, table := range tables {
		if _, err := db.Exec(`DROP TABLE IF EXISTS "` + table + `"`); err != nil {
			t.Errorf("drop table %s: %v", table, err)
		}
	}
}
