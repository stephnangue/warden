package crosstest

import (
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stack is a storage and what is on it.
type stack struct {
	Backend
	Layers
}

// forEachStack runs test on each storage, under each way to layer it.
func forEachStack(t *testing.T, test func(t *testing.T, b physical.TransactionalBackend, s stack)) {
	for _, backend := range Backends {
		for _, layers := range AllLayers {
			// What the disk changes is under the layers.
			if backend.Slow && layers != AllLayers[0] {
				continue
			}
			t.Run(backend.Name+"/"+layers.Name, func(t *testing.T) {
				b, ok := layers.Wrap(t, backend.Open(t)).(physical.TransactionalBackend)
				require.True(t, ok, "the layers lost the storage's transactions")
				test(t, b, stack{backend, layers})
			})
		}
	}
}

// The layers pass the SDK's suites, outside a transaction and in one.
func TestLayers_Conformance(t *testing.T) {
	suites := func(t *testing.T, b physical.Backend) {
		physical.ExerciseBackend(t, b)
		physical.ExerciseBackend_ListPrefix(t, b)
	}
	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		suites(t, b)
		txn, err := b.BeginTx(t.Context())
		require.NoError(t, err)
		defer txn.Rollback(t.Context()) //nolint:errcheck
		suites(t, txn)
	})
}

// Any operations give the same results on every storage, outside a
// transaction and in one, and leave the same data.
func TestRandomOps(t *testing.T) {
	ops := RandomOps(t, NewRand(t))

	t.Run("without transactions", func(t *testing.T) {
		for _, layers := range AllLayers {
			t.Run(layers.Name, func(t *testing.T) {
				reference, tested := FromPhysical(NewReference(t)), FromPhysical(layers.Wrap(t, NewReference(t)))
				Compare(t, reference, tested, ops)
				CompareContents(t, reference, tested)
			})
		}
	})

	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		reference, tested := FromPhysical(NewReference(t)), FromPhysical(b)
		half := len(ops) / 2
		Compare(t, reference, tested, ops[:half])

		txn, err := b.BeginTx(t.Context())
		require.NoError(t, err)
		defer txn.Rollback(t.Context()) //nolint:errcheck
		Compare(t, reference, FromPhysical(txn), ops[half:])
		CompareContents(t, reference, FromPhysical(txn))

		// The cache still holds what it read before the transaction.
		require.NoError(t, txn.Commit(t.Context()))
		CompareContents(t, reference, tested)
	})
}

// A read-only transaction gives the same results, and refuses every write.
func TestReadOnlyTransaction(t *testing.T) {
	ops := RandomOps(t, NewRand(t))
	var reads, writes []Op
	for _, op := range ops {
		if op.Writes() {
			writes = append(writes, op)
		} else {
			reads = append(reads, op)
		}
	}

	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		reference, tested := FromPhysical(NewReference(t)), FromPhysical(b)
		Compare(t, reference, tested, writes[:len(writes)/2])

		txn, err := b.BeginReadOnlyTx(t.Context())
		require.NoError(t, err)
		defer txn.Rollback(t.Context()) //nolint:errcheck
		for _, op := range writes[len(writes)/2:] {
			_, err := op.run(t.Context(), FromPhysical(txn))
			require.ErrorIs(t, err, physical.ErrTransactionReadOnly, op)
		}
		Compare(t, reference, FromPhysical(txn), reads)
		require.NoError(t, txn.Commit(t.Context()))
		CompareContents(t, reference, tested)
	})
}

// The encoding layer refuses the keys it checks for, outside a transaction and
// in one.
func TestEncoding_RefusesKeys(t *testing.T) {
	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, s stack) {
		if !s.Encoding {
			t.Skip("no encoding layer")
		}
		txn, err := b.BeginTx(t.Context())
		require.NoError(t, err)
		defer txn.Rollback(t.Context()) //nolint:errcheck

		for _, storage := range []physical.Backend{b, txn} {
			for key, want := range map[string]error{
				"a/\xff":   physical.ErrNonUTF8,
				"a/\x00b":  physical.ErrNonPrintable,
				"a/\u200b": physical.ErrNonPrintable,
			} {
				assert.ErrorIs(t, storage.Put(t.Context(), &physical.Entry{Key: key, Value: []byte("v")}), want, "put %q", key)
				assert.ErrorIs(t, storage.Delete(t.Context(), key), want, "delete %q", key)
			}
		}
	})
}

// The layers keep a storage's transactions, and add none to one that has
// none. A transaction can't begin another.
func TestLayers_Transactions(t *testing.T) {
	for _, layers := range AllLayers {
		_, ok := layers.Wrap(t, NewReference(t)).(physical.TransactionalBackend)
		assert.False(t, ok, layers.Name)
	}

	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		ctx := t.Context()
		get := func(s physical.Backend, key string) string {
			value, found, err := FromPhysical(s).Get(ctx, key)
			require.NoError(t, err)
			if !found {
				return "none"
			}
			return string(value)
		}
		require.NoError(t, b.Put(ctx, &physical.Entry{Key: "changed", Value: []byte("old")}))
		require.NoError(t, b.Put(ctx, &physical.Entry{Key: "deleted", Value: []byte("old")}))

		for _, commit := range []bool{false, true} {
			// Read first, for the cache to hold them.
			require.Equal(t, []string{"old", "old", "none"}, []string{get(b, "changed"), get(b, "deleted"), get(b, "added")})

			txn, err := b.BeginTx(ctx)
			require.NoError(t, err)
			_, nested := txn.(physical.TransactionalBackend)
			assert.False(t, nested)
			require.NoError(t, txn.Put(ctx, &physical.Entry{Key: "changed", Value: []byte("new")}))
			require.NoError(t, txn.Put(ctx, &physical.Entry{Key: "added", Value: []byte("new")}))
			require.NoError(t, txn.Delete(ctx, "deleted"))

			assert.Equal(t, []string{"new", "none", "new"}, []string{get(txn, "changed"), get(txn, "deleted"), get(txn, "added")})
			assert.Equal(t, []string{"old", "old", "none"}, []string{get(b, "changed"), get(b, "deleted"), get(b, "added")})

			if !commit {
				require.NoError(t, txn.Rollback(ctx))
				continue
			}
			require.NoError(t, txn.Commit(ctx))
			assert.Equal(t, []string{"new", "none", "new"}, []string{get(b, "changed"), get(b, "deleted"), get(b, "added")})
		}
	})
}
