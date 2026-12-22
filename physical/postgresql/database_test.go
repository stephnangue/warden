// The tests here run on a real database, named by pgtest.URLEnv, and are
// skipped without one.
package postgresql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"sync"
	"testing"
	"time"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	wardenphysical "github.com/stephnangue/warden/physical"
	"github.com/stephnangue/warden/physical/postgresql"
	"github.com/stephnangue/warden/physical/postgresql/pgtest"
)

// The backend passes the SDK's suites, which every storage must.
func TestBackend_Conformance(t *testing.T) {
	t.Run("backend", func(t *testing.T) {
		physical.ExerciseBackend(t, pgtest.NewBackend(t, nil))
	})
	t.Run("list prefix", func(t *testing.T) {
		physical.ExerciseBackend_ListPrefix(t, pgtest.NewBackend(t, nil))
	})
	t.Run("transactions", func(t *testing.T) {
		if raceEnabled {
			t.Skip("slows the packages tested beside it under the race detector; CI runs it without")
		}
		// The suite runs 100 writers at once.
		conf := map[string]string{"max_parallel": "48", "max_idle_connections": "48"}
		physical.ExerciseTransactionalBackend(t, pgtest.NewBackend(t, conf))
	})
	t.Run("ha", func(t *testing.T) {
		// Two nodes on the same tables.
		table := pgtest.TableName(t)
		conf := map[string]string{"table": table, "ha_table": table + "_ha", "ha_enabled": "true"}
		physical.ExerciseHABackend(t, pgtest.NewBackend(t, conf), pgtest.NewBackend(t, conf))
	})
}

// A node that registered its lock writes while it holds it. Once it doesn't,
// its writes and its transactions' commits are refused, and only a write
// marked unfenced passes.
func TestFence_RefusesWritesOnceTheLockIsLost(t *testing.T) {
	ctx := context.Background()
	backend := pgtest.NewBackend(t, map[string]string{"ha_enabled": "true"})
	lock, err := backend.LockWith("core/lock", "node-1")
	require.NoError(t, err)
	lost, err := lock.Lock(nil)
	require.NoError(t, err)
	require.NotNil(t, lost)
	require.NoError(t, backend.RegisterActiveNodeLock(lock))

	entry := &physical.Entry{Key: "k", Value: []byte("held")}
	require.NoError(t, backend.Put(ctx, entry))
	txn, err := backend.BeginTx(ctx)
	require.NoError(t, err)
	require.NoError(t, txn.Put(ctx, &physical.Entry{Key: "k", Value: []byte("lost")}))

	// Unlocking deletes the row, as another node taking it over would change it.
	require.NoError(t, lock.Unlock())

	refused := physical.ErrFencedWriteFailed
	require.ErrorContains(t, txn.Commit(ctx), refused)
	require.ErrorContains(t, backend.Put(ctx, &physical.Entry{Key: "k", Value: []byte("lost")}), refused)
	require.ErrorContains(t, backend.Delete(ctx, "k"), refused)
	got, err := backend.Get(ctx, "k")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "held", string(got.Value))

	require.NoError(t, backend.Delete(physical.UnfencedWriteCtx(ctx), "k"))
}

// A list holds what is under its prefix only, when the prefix has characters
// LIKE gives a meaning to, outside a transaction and in one.
func TestList_PrefixIsLiteral(t *testing.T) {
	ctx := context.Background()
	backend := pgtest.NewBackend(t, nil)
	for _, key := range []string{
		"a_b/mine/k", "aXb/theirs/k",
		"c%d/mine/k", "cXXd/theirs/k",
		`e\_f/mine/k`, "e_f/theirs/k",
	} {
		require.NoError(t, backend.Put(ctx, &physical.Entry{Key: key, Value: []byte("v")}))
	}
	txn, err := backend.BeginReadOnlyTx(ctx)
	require.NoError(t, err)
	defer txn.Rollback(ctx) //nolint:errcheck

	for name, storage := range map[string]physical.Backend{"direct": backend, "transaction": txn} {
		for _, prefix := range []string{"a_b/", "c%d/", `e\_f/`} {
			t.Run(name+" "+prefix, func(t *testing.T) {
				keys, err := storage.List(ctx, prefix)
				require.NoError(t, err)
				assert.Equal(t, []string{"mine/"}, keys, "List")

				for _, limit := range []int{-1, 10} {
					keys, err = storage.ListPage(ctx, prefix, "", limit)
					require.NoError(t, err)
					assert.Equal(t, []string{"mine/"}, keys, "ListPage, limit %d", limit)
				}
			})
		}
	}
}

// Nodes started together on a new database create its tables at the same
// time. PostgreSQL refuses all but one of their CREATE ... IF NOT EXISTS, with
// a unique violation or "relation already exists" depending on the timing.
// Every node starts all the same, on the tables the first one created.
//
// The nodes start a few milliseconds apart: started at once, every one but
// the first gets the unique violation, and the other errors need a node to
// begin just as another commits.
func TestCreateTables_NodesStartedTogether(t *testing.T) {
	// Without the lock, about one round in fifteen fails.
	const rounds, nodes = 100, 8
	for round := range rounds {
		t.Run(fmt.Sprint("round ", round), func(t *testing.T) {
			conf := pgtest.Config(t, map[string]string{"ha_enabled": "true", "max_parallel": "2"})

			start := make(chan struct{})
			backends := make([]physical.Backend, nodes)
			errs := make([]error, nodes)
			var wg sync.WaitGroup
			for i := range nodes {
				wg.Go(func() {
					<-start
					time.Sleep(time.Duration(rand.IntN(40)) * time.Millisecond)
					backends[i], errs[i] = postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{})
				})
			}
			close(start)
			wg.Wait()
			for _, b := range backends {
				if b != nil {
					t.Cleanup(func() { _ = b.(*postgresql.PostgreSQLBackend).Close() })
				}
			}
			for i, err := range errs {
				require.NoError(t, err, "node %d", i)
			}

			// The tables are whole: storage, and the HA lock table.
			ctx := context.Background()
			first := backends[0].(*postgresql.PostgreSQLBackend)
			require.NoError(t, first.Put(ctx, &physical.Entry{Key: "k", Value: []byte("v")}))
			got, err := backends[nodes-1].Get(ctx, "k")
			require.NoError(t, err)
			require.NotNil(t, got)
			lock, err := first.LockWith("core/lock", "node-1")
			require.NoError(t, err)
			held, _, err := lock.Value()
			require.NoError(t, err)
			assert.False(t, held)
		})
	}
}

// rotatingUser is a database user whose password the tests change, and the
// login a storage is given for it.
type rotatingUser struct {
	name  string
	admin *sql.DB

	mu       sync.Mutex
	password string // what the login holds, right or not
	next     string // what it holds after a refusal, "" for no other
	calls    int
	refusals int
}

func newRotatingUser(t testing.TB, adminURL string) *rotatingUser {
	t.Helper()
	admin, err := sql.Open("pgx", adminURL)
	require.NoError(t, err)
	u := &rotatingUser{name: pgtest.TableName(t) + "_user", admin: admin, password: "pw-1"}
	u.exec(t, `CREATE ROLE "`+u.name+`" LOGIN PASSWORD 'pw-1'`)
	u.exec(t, `GRANT CREATE ON SCHEMA public TO "`+u.name+`"`)
	// Before the storage's own cleanup, which drops the tables this one holds.
	t.Cleanup(func() {
		u.exec(t, `DROP OWNED BY "`+u.name+`"`)
		u.exec(t, `DROP ROLE "`+u.name+`"`)
		admin.Close()
	})
	return u
}

func (u *rotatingUser) exec(t testing.TB, stmt string) {
	t.Helper()
	_, err := u.admin.Exec(stmt)
	require.NoError(t, err, stmt)
}

func (u *rotatingUser) alter(t testing.TB, password string) {
	t.Helper()
	u.exec(t, `ALTER ROLE "`+u.name+`" PASSWORD '`+password+`'`)
}

func (u *rotatingUser) login(_ context.Context, refused *wardenphysical.Login) (wardenphysical.Login, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if refused == nil {
		u.calls++
	} else {
		u.refusals++
		if u.next != "" {
			u.password = u.next
		}
	}
	return wardenphysical.Login{User: u.name, Password: u.password}, nil
}

// counts returns the logins asked for and the refusals since the last call.
func (u *rotatingUser) counts() (calls, refusals int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	calls, refusals = u.calls, u.refusals
	u.calls, u.refusals = 0, 0
	return calls, refusals
}

// urlWithout returns rawURL with user as its only userinfo, none when empty.
func urlWithout(t testing.TB, rawURL, user string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	u.User = nil
	if user != "" {
		u.User = url.User(user)
	}
	return u.String()
}

// With a login, each new connection signs in with what it gives then: a
// password changed under an open pool breaks no connection that is open, and a
// new one that is refused is tried once more, with another login only.
func TestLogin_EachNewConnection(t *testing.T) {
	// Neither may apply.
	t.Setenv("PGUSER", "env-user")
	t.Setenv("PGPASSWORD", "env-password")
	conf := pgtest.Config(t, map[string]string{"max_idle_connections": "2"})
	user := newRotatingUser(t, conf["connection_url"])
	conf["connection_url"] = urlWithout(t, conf["connection_url"], "")

	opened, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{Login: user.login})
	require.NoError(t, err)
	backend := opened.(*postgresql.PostgreSQLBackend)
	t.Cleanup(func() { _ = backend.Close() })
	ctx := context.Background()
	require.NoError(t, backend.Put(ctx, &physical.Entry{Key: "k", Value: []byte("v")}))
	calls, refusals := user.counts()
	assert.Equal(t, 1, calls, "one connection served it all")
	assert.Zero(t, refusals)

	// Each transaction holds a connection of its own.
	begin := func() (physical.Transaction, error) { return backend.BeginReadOnlyTx(ctx) }
	held, err := begin()
	require.NoError(t, err)
	defer held.Rollback(ctx) //nolint:errcheck

	user.alter(t, "pw-2")
	got, err := held.Get(ctx, "k")
	require.NoError(t, err, "an open connection survives the change")
	require.NotNil(t, got)

	// The login still holds the old password, and has no other.
	user.counts()
	_, err = begin()
	require.ErrorContains(t, err, "28P01")
	assert.NotContains(t, err.Error(), "pw-1")
	calls, refusals = user.counts()
	assert.Equal(t, [2]int{1, 1}, [2]int{calls, refusals})

	// Told of the refusal, it has the new one.
	user.mu.Lock()
	user.next = "pw-2"
	user.mu.Unlock()
	second, err := begin()
	require.NoError(t, err)
	defer second.Rollback(ctx) //nolint:errcheck
	calls, refusals = user.counts()
	assert.Equal(t, [2]int{1, 1}, [2]int{calls, refusals})

	// Another wrong one is tried once, not for ever.
	user.mu.Lock()
	user.password, user.next = "wrong", "wrong-too"
	user.mu.Unlock()
	_, err = begin()
	require.ErrorContains(t, err, "28P01")
	calls, refusals = user.counts()
	assert.Equal(t, [2]int{1, 1}, [2]int{calls, refusals})
}

// A user in the URL must be the login's own.
func TestLogin_UserInTheURL(t *testing.T) {
	conf := pgtest.Config(t, nil)
	user := newRotatingUser(t, conf["connection_url"])
	base := conf["connection_url"]

	conf["connection_url"] = urlWithout(t, base, "someone")
	_, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{Login: user.login})
	require.ErrorContains(t, err, `connection_url names the user "someone", and the storage's badge signs in as "`+user.name+`"`)

	conf["connection_url"] = urlWithout(t, base, user.name)
	backend, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{Login: user.login})
	require.NoError(t, err)
	_ = backend.(*postgresql.PostgreSQLBackend).Close()
}

// A login that can't be had is the connection's error.
func TestLogin_Fails(t *testing.T) {
	conf := pgtest.Config(t, nil)
	conf["connection_url"] = urlWithout(t, conf["connection_url"], "")
	down := errors.New("the custodian is down")
	_, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{
		Login: func(context.Context, *wardenphysical.Login) (wardenphysical.Login, error) {
			return wardenphysical.Login{}, down
		}})
	require.ErrorIs(t, err, down)
}

// A node on a read-only database starts, creating nothing: the lock nodes
// take to create the tables is granted in a read-only transaction.
func TestCreateTables_ReadOnlyDatabase(t *testing.T) {
	conf := pgtest.Config(t, nil)
	conf["connection_url"] += "&default_transaction_read_only=on"
	backend, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger(), wardenphysical.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.(*postgresql.PostgreSQLBackend).Close() })

	_, err = backend.Get(context.Background(), "k")
	require.ErrorContains(t, err, "does not exist", "no table was created")
}
