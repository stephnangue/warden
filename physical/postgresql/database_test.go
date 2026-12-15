// The tests here run on a real database, named by pgtest.URLEnv, and are
// skipped without one.
package postgresql_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
					backends[i], errs[i] = postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger())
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

// A node on a read-only database starts, creating nothing: the lock nodes
// take to create the tables is granted in a read-only transaction.
func TestCreateTables_ReadOnlyDatabase(t *testing.T) {
	conf := pgtest.Config(t, nil)
	conf["connection_url"] += "&default_transaction_read_only=on"
	backend, err := postgresql.NewPostgreSQLBackend(conf, log.NewNullLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.(*postgresql.PostgreSQLBackend).Close() })

	_, err = backend.Get(context.Background(), "k")
	require.ErrorContains(t, err, "does not exist", "no table was created")
}
