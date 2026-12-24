package postgresql

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/physical"
)

// The user and the password a connection URL names, in both its forms, and not
// those pgx adds from the environment.
func TestURLLogin(t *testing.T) {
	t.Setenv("PGUSER", "env-user")
	t.Setenv("PGPASSWORD", "env-password")
	for _, tc := range []struct {
		url      string
		user     string
		password bool
	}{
		{"", "", false},
		{"postgres://db.example.com:5432/warden?sslmode=verify-full", "", false},
		{"postgresql://db.example.com/warden", "", false},
		{"postgres:///warden?host=/var/run/postgresql", "", false},
		{"postgres://warden@db/warden", "warden", false},
		{"postgres://warden:@db/warden", "warden", false},
		{"postgres://w%40x:p%2Fw@db/warden", "w@x", true},
		{"postgres://:pw@db/warden", "", true},
		{"postgres://a,b:5433/warden", "", false},
		{"postgres://db/warden?user=warden", "warden", false},
		{"postgres://other@db/warden?user=warden", "warden", false},
		{"postgres://db/warden?password=pw", "", true},
		{"postgres://db/warden?application_name=a@b:c", "", false},
		{"host=db dbname=warden sslmode=disable", "", false},
		{"host=db user=warden dbname=warden", "warden", false},
		{"host=db user=warden password='p w' dbname=warden", "warden", true},
		// The driver's own rules, which aren't those of a web URL.
		{"postgres://db/warden? password=pw", "", true},
		{"postgres://db/warden?sslmode=disable&password =pw", "", true},
		{"postgres://db/warden?%70assword=pw", "", true},
		{"postgres://db?password=a@b/warden", "db?password=a", false},
		{"postgres://db/warden?user=a+b", "a+b", false},
		{"postgres://db/warden?user=a&user=b", "b", false},
		{"postgres:// warden @db/warden", "warden", false},
		{"postgres://db/warden?options=-c%20a%3Db;x", "", false},
		{"  host = db  user = 'a\\'b\\\\' ", `a'b\`, false},
		{`host=db user=a\ b password=p\'w`, "a b", true},
		{"host=db user=a user=b", "b", false},
	} {
		user, password, err := urlLogin(tc.url)
		require.NoError(t, err, tc.url)
		assert.Equal(t, tc.user, user, tc.url)
		assert.Equal(t, tc.password, password, tc.url)

		// What is said here is what pgx makes of the URL.
		config, err := pgx.ParseConfig(tc.url)
		require.NoError(t, err, tc.url)
		if tc.user != "" {
			assert.Equal(t, config.User, user, tc.url)
		} else {
			assert.Equal(t, "env-user", config.User, tc.url)
		}
		assert.Equal(t, config.Password != "env-password", password, tc.url)
	}

	for _, bad := range []string{"postgres://a%zz:s3cret@db/x", "postgres://db/x?password=s3cret%zz", "host=db password='s3cret"} {
		_, _, err := urlLogin(bad)
		require.Error(t, err, bad)
		assert.NotContains(t, err.Error(), "s3cret")
	}

	// The files it names are on the server, not where the config is checked.
	t.Setenv("PGSERVICE", "nosuch")
	for _, url := range []string{
		"postgres://db/warden?sslmode=verify-full&sslrootcert=/nonexistent/ca.pem",
		"host=db sslmode=verify-full sslrootcert=/nonexistent/ca.pem",
	} {
		assert.NoError(t, CheckLoginURL(map[string]string{"connection_url": url}), url)
	}
}

// Beside a login, a password in the URL is refused before any connection, and
// the error says where it is without quoting it.
func TestLogin_PasswordInTheURL(t *testing.T) {
	login := func(context.Context, *physical.Login) (physical.Login, error) {
		t.Error("no connection is opened")
		return physical.Login{}, nil
	}
	conf := map[string]string{"connection_url": "postgres://warden:s3cret@127.0.0.1:1/warden"}
	const want = "connection_url holds a password, and the storage's badge gives it one; take it out of the URL"
	_, err := NewPostgreSQLBackend(conf, hclog.NewNullLogger(), physical.Options{Login: login})
	assert.EqualError(t, err, "failed to connect to postgres: "+want)
	assert.EqualError(t, CheckLoginURL(conf), want)

	conf["connection_url"] = "postgres://127.0.0.1:1/warden"
	assert.NoError(t, CheckLoginURL(conf))
	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://warden:s3cret@127.0.0.1:1/warden")
	assert.EqualError(t, CheckLoginURL(conf), "WARDEN_PG_CONNECTION_URL holds a password, and the storage's badge gives it one; take it out of the URL")
}

func TestLoginRefused(t *testing.T) {
	assert.True(t, loginRefused(fmt.Errorf("connect: %w", &pgconn.PgError{Code: "28P01"})))
	assert.True(t, loginRefused(&pgconn.PgError{Code: "28000"}))
	assert.False(t, loginRefused(&pgconn.PgError{Code: "53300"}), "too many connections")
	assert.False(t, loginRefused(errors.New("28P01")))
	assert.False(t, loginRefused(nil))

	login := physical.Login{User: "warden", Password: "s3cret"}
	assert.Equal(t, "warden warden warden", fmt.Sprintf("%v %+v %#v", login, login, login))
}

// A refused login is presented once: a second attempt takes another login, and
// there is no third.
func TestLoginConnector_Attempts(t *testing.T) {
	// A database that refuses every login.
	database, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer database.Close()
	var attempts atomic.Int32
	go func() {
		for {
			conn, err := database.Accept()
			if err != nil {
				return
			}
			attempts.Add(1)
			backend := pgproto3.NewBackend(conn, conn)
			_, _ = backend.ReceiveStartupMessage()
			backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01"})
			_ = backend.Flush()
			conn.Close()
		}
	}()
	for next, want := range map[string]int32{"pw-1": 1, "pw-2": 2} {
		attempts.Store(0)
		c := &loginConnector{connURL: "postgres://" + database.Addr().String() + "/warden?sslmode=disable", login: func(_ context.Context, refused *physical.Login) (physical.Login, error) {
			if refused == nil {
				return physical.Login{User: "warden", Password: "pw-1"}, nil
			}
			return physical.Login{User: "warden", Password: next}, nil
		}}
		_, err := c.Connect(t.Context())
		require.ErrorContains(t, err, "28P01")
		assert.Equal(t, want, attempts.Load(), next)
	}
}

// The files the URL names are read for each connection: a CA bundle is replaced
// under a running server.
func TestLoginConnector_ReadsTheFilesAgain(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	c := &loginConnector{
		connURL: "postgres://127.0.0.1:1/warden?sslmode=verify-full&sslrootcert=" + ca,
		login: func(context.Context, *physical.Login) (physical.Login, error) {
			return physical.Login{User: "warden", Password: "pw-1"}, nil
		},
	}
	_, err := c.Connect(t.Context())
	require.ErrorContains(t, err, "unable to read CA file")
	require.NoError(t, os.WriteFile(ca, []byte("not a certificate"), 0o600))
	_, err = c.Connect(t.Context())
	require.ErrorContains(t, err, "unable to add CA to cert pool")
}

// WARDEN_PG_CONNECTION_URL overrides the config's connection_url, which the
// server has already resolved when it was a reference.
func TestConnectionURL_EnvOverridesField(t *testing.T) {
	conf := map[string]string{"connection_url": "postgres://field/db"}
	assert.Equal(t, "postgres://field/db", connectionURL(conf))

	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://env/db")
	assert.Equal(t, "postgres://env/db", connectionURL(conf))
}

// ha_enabled takes any boolean the other settings take, and is off when it
// isn't set. A value that isn't one is refused before any connection.
func TestParseHAEnabled(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, "True": true, "1": true} {
		got, err := parseHAEnabled(map[string]string{"ha_enabled": raw})
		require.NoError(t, err, "%q", raw)
		assert.Equal(t, want, got, "%q", raw)
	}
	got, err := parseHAEnabled(nil)
	require.NoError(t, err)
	assert.False(t, got)

	_, err = NewPostgreSQLBackend(map[string]string{"ha_enabled": "yes please"}, hclog.NewNullLogger(), physical.Options{})
	require.ErrorContains(t, err, "failed to parse value for `ha_enabled`")
}

// brokenRows yields keys, then fails.
type brokenRows struct {
	keys []string
	err  error
}

func (r *brokenRows) Next() bool { return len(r.keys) > 0 }

func (r *brokenRows) Scan(dest ...any) error {
	*dest[0].(*string), r.keys = r.keys[0], r.keys[1:]
	return nil
}

func (r *brokenRows) Err() error { return r.err }

// A list that fails partway is an error, not the keys read so far.
func TestScanKeys_FailurePartway(t *testing.T) {
	keys, err := scanKeys(&brokenRows{keys: []string{"a", "b"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, keys)

	lost := errors.New("connection lost")
	keys, err = scanKeys(&brokenRows{keys: []string{"a", "b"}, err: lost})
	require.ErrorIs(t, err, lost)
	assert.Nil(t, keys)
}

// The tables' names come from table and ha_table, and the constraints' and
// the index's from their table's, so two backends whose tables share a schema
// don't clash. haTable names the HA table only when ha_table doesn't, with a
// warning. A name holding a double quote stays one identifier.
func TestResolveSchemaNames(t *testing.T) {
	for _, tc := range []struct {
		name    string
		conf    map[string]string
		want    schemaNames
		warning bool
	}{
		{
			name: "defaults",
			conf: map[string]string{},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"warden_ha_locks"`, haTableConstraint: `"warden_ha_locks_pkey"`},
		},
		{
			name: "table and ha_table",
			conf: map[string]string{"table": "a_kv", "ha_table": "a_ha"},
			want: schemaNames{table: `"a_kv"`, tableConstraint: `"a_kv_pkey"`, index: `"a_kv_idx"`,
				haTable: `"a_ha"`, haTableConstraint: `"a_ha_pkey"`},
		},
		{
			name: "haTable alone",
			conf: map[string]string{"haTable": "legacy_ha"},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"legacy_ha"`, haTableConstraint: `"legacy_ha_pkey"`},
			warning: true,
		},
		{
			name: "ha_table wins over haTable",
			conf: map[string]string{"ha_table": "a_ha", "haTable": "legacy_ha"},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"a_ha"`, haTableConstraint: `"a_ha_pkey"`},
		},
		{
			name: "a double quote",
			conf: map[string]string{"table": `kv"x`},
			want: schemaNames{table: `"kv""x"`, tableConstraint: `"kv""x_pkey"`, index: `"kv""x_idx"`,
				haTable: `"warden_ha_locks"`, haTableConstraint: `"warden_ha_locks_pkey"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, warning := resolveSchemaNames(tc.conf)
			assert.Equal(t, tc.want, got)
			if tc.warning {
				assert.Contains(t, warning, "name it with ha_table")
			} else {
				assert.Empty(t, warning)
			}
		})
	}
}

// execDB is a database that answers each statement with the rows exec says it
// changed.
type execDB struct {
	driver.Conn
	exec func(ctx context.Context, query string) (int64, error)
}

func (d *execDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d *execDB) Driver() driver.Driver                        { return nil }
func (d *execDB) Close() error                                 { return nil }
func (d *execDB) ExecContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	rows, err := d.exec(ctx, query)
	return driver.RowsAffected(rows), err
}

// newTestLock returns a lock on a database that takes acquire to give it, and
// answers a renewal with renew, which is told the time since the lock was asked
// for. Its logs go to logs.
func newTestLock(t *testing.T, acquire time.Duration, logs io.Writer, renew func(ctx context.Context, at time.Duration) (int64, error)) *PostgreSQLLock {
	t.Helper()
	var asked time.Time
	db := sql.OpenDB(&execDB{exec: func(ctx context.Context, query string) (int64, error) {
		switch query {
		case "acquire":
			asked = time.Now()
			time.Sleep(acquire)
			return 1, nil
		case "renew":
			return renew(ctx, time.Since(asked))
		default:
			return 1, nil
		}
	}})
	t.Cleanup(func() { _ = db.Close() })
	backend := &PostgreSQLBackend{
		client: db, logger: hclog.New(&hclog.LoggerOptions{Output: logs}),
		haUpsertLockIdentityExec: "acquire", haRenewLockIdentityExec: "renew", haDeleteLockExec: "delete",
	}
	lock, err := backend.LockWith("core/lock", "node-1")
	require.NoError(t, err)
	return lock.(*PostgreSQLLock)
}

// The node stays active through a failure to renew the lock that ends while the
// lock is still its own. It stops being so 10 s after the last renewal that
// worked, 5 s before another node can take the lock, and at once when another
// node has it.
func TestLock_Renewal(t *testing.T) {
	down := errors.New("the database is down")
	const kept = time.Duration(-1)
	// downFrom is a database that is down between two times.
	downFrom := func(from, to time.Duration) func(context.Context, time.Duration) (int64, error) {
		return func(_ context.Context, at time.Duration) (int64, error) {
			if at >= from && at < to {
				return 0, down
			}
			return 1, nil
		}
	}
	// hangsFrom is one that doesn't answer between two times.
	hangsFrom := func(from, to time.Duration) func(context.Context, time.Duration) (int64, error) {
		return func(ctx context.Context, at time.Duration) (int64, error) {
			if at >= from && at < to {
				<-ctx.Done()
				return 0, ctx.Err()
			}
			return 1, nil
		}
	}
	for _, tc := range []struct {
		name    string
		acquire time.Duration
		renew   func(ctx context.Context, at time.Duration) (int64, error)
		lost    time.Duration // since the lock was asked for
		logs    []string
	}{
		{name: "renewed", renew: downFrom(0, 0), lost: kept},
		{name: "down between two renewals", renew: downFrom(5*time.Second+1, 10*time.Second), lost: kept},
		{name: "down for one renewal", renew: downFrom(5*time.Second, 5*time.Second+1), lost: kept,
			logs: []string{"could not renew the lock", "renewed the lock after failing"}},
		{name: "down until the last attempt", renew: downFrom(5*time.Second, 9500*time.Millisecond), lost: kept},
		{name: "down for good", renew: downFrom(0, time.Hour), lost: 10 * time.Second,
			logs: []string{"could not renew the lock", "lock renewal failed", down.Error()}},
		{name: "down later on", renew: downFrom(32*time.Second, time.Hour), lost: 40 * time.Second},
		{name: "one attempt hangs", renew: hangsFrom(5*time.Second, 6*time.Second), lost: kept},
		{name: "hangs for good", renew: hangsFrom(5*time.Second, time.Hour), lost: 10 * time.Second,
			logs: []string{"lock renewal failed"}},
		{name: "asked for 4 s before it was given", acquire: 4 * time.Second, renew: downFrom(0, time.Hour), lost: 10 * time.Second},
		{name: "another node's", lost: 5 * time.Second,
			renew: func(context.Context, time.Duration) (int64, error) { return 0, nil }},
		{name: "another node's once the database is back", lost: 7 * time.Second,
			renew: func(_ context.Context, at time.Duration) (int64, error) {
				if at < 7*time.Second {
					return 0, down
				}
				return 0, nil
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				l := newTestLock(t, tc.acquire, &logs, tc.renew)
				lost, err := l.Lock(nil)
				require.NoError(t, err)
				asked := time.Now().Add(-tc.acquire)
				got := kept
				select {
				case <-lost:
					got = time.Since(asked)
				case <-time.After(time.Minute):
				}
				assert.Equal(t, tc.lost, got)

				// The bubble fails the test if a goroutine is left.
				require.NoError(t, l.Unlock())
				synctest.Wait()
				if tc.lost == kept && tc.logs == nil {
					assert.NotContains(t, logs.String(), "lock renewal failed")
				}
				for _, want := range tc.logs {
					assert.Contains(t, logs.String(), want)
				}
			})
		})
	}
}

// Releasing the lock ends its renewal, even one that is being tried again: it
// must not be renewed once released. The node isn't told it lost the lock.
func TestLock_UnlockStopsTheRenewal(t *testing.T) {
	for name, hangs := range map[string]bool{"between two attempts": false, "during an attempt": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var attempts atomic.Int32
				l := newTestLock(t, 0, io.Discard, func(ctx context.Context, _ time.Duration) (int64, error) {
					attempts.Add(1)
					if hangs {
						<-ctx.Done()
						return 0, ctx.Err()
					}
					return 0, errors.New("the database is down")
				})
				lost, err := l.Lock(nil)
				require.NoError(t, err)
				time.Sleep(5*time.Second + 100*time.Millisecond)
				require.Equal(t, int32(1), attempts.Load())

				require.NoError(t, l.Unlock())
				time.Sleep(time.Minute)
				assert.Equal(t, int32(1), attempts.Load())
				select {
				case <-lost:
					t.Error("told that the lock was lost")
				default:
				}
			})
		})
	}
}
