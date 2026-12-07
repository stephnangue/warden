// The tests here run on a real database, named by pgtest.URLEnv, and are
// skipped without one.
package postgresql_test

import (
	"context"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/physical/postgresql/pgtest"
)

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
