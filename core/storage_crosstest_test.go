package core

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/physical/crosstest"
)

// storageViews are the views core gives its stores and its mounts. Each comes
// with one beside it, whose prefix a SQL pattern would take for the same.
var storageViews = map[string]func(barrier logical.Storage) (view, beside BarrierView){
	"barrier view": func(barrier logical.Storage) (BarrierView, BarrierView) {
		return NewBarrierView(barrier, "sto_re/"), NewBarrierView(barrier, "sto-re/")
	},
	"root namespace": func(barrier logical.Storage) (BarrierView, BarrierView) {
		root := NamespaceView(barrier, namespace.RootNamespace)
		return root.SubView("logical/u_id/"), root.SubView("logical/u-id/")
	},
	"namespace": func(barrier logical.Storage) (BarrierView, BarrierView) {
		return NamespaceView(barrier, &namespace.Namespace{ID: "one", UUID: "u_id"}),
			NamespaceView(barrier, &namespace.Namespace{ID: "two", UUID: "u-id"})
	},
	"namespace mount": func(barrier logical.Storage) (BarrierView, BarrierView) {
		ns := NamespaceView(barrier, &namespace.Namespace{ID: "one", UUID: "uuid"})
		return ns.SubView("logical/").SubView("u_id/"), ns.SubView("logical/").SubView("u-id/")
	},
}

// newStorageBarrier returns an unsealed barrier on b.
func newStorageBarrier(t *testing.T, b physical.Backend) SecurityBarrier {
	t.Helper()

	barrier, err := NewAESGCMBarrier(b)
	require.NoError(t, err)
	key, err := barrier.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, barrier.Initialize(t.Context(), key, nil, rand.Reader))
	require.NoError(t, barrier.Unseal(t.Context(), key))
	return barrier
}

// Any steps of transactions give the same results through core's whole stack,
// from the cache to a view, on every storage. One at a time, they are compared
// to a bare storage, which shares no code with the stack. Several at once, to
// one behind a barrier: it encrypts a value differently each time, so writing
// one again is a change, and other commits are refused.
func TestStorageViews_Transactions(t *testing.T) {
	rnd := crosstest.NewRand(t)
	serial, interleaved := crosstest.RandomSteps(t, rnd, 1), crosstest.RandomSteps(t, rnd, 10)
	layers := crosstest.Layers{Cache: true, Encoding: true}

	for _, backend := range crosstest.Backends {
		// What the disk changes is under the layers.
		if backend.Slow {
			continue
		}
		for name, views := range storageViews {
			t.Run(backend.Name+"/"+name, func(t *testing.T) {
				view, beside := views(newStorageBarrier(t, layers.Wrap(t, backend.Open(t))))
				for _, key := range []string{"a", "a/b", "beside"} {
					require.NoError(t, beside.Put(t.Context(), &logical.StorageEntry{Key: key, Value: []byte("beside")}))
				}

				tested := newLogicalStore(t, view)
				crosstest.CompareSteps(t, crosstest.FromTransactional(crosstest.NewTxReference(t)), tested, serial)
				if !backend.OwnRules {
					behind, _ := storageViews["barrier view"](newStorageBarrier(t, crosstest.NewTxReference(t)))
					reference := newLogicalStore(t, behind)
					crosstest.CompareSteps(t, crosstest.FromTransactional(crosstest.NewTxReference(t)), reference, serial)
					crosstest.CompareSteps(t, reference, tested, interleaved)
				}

				names, err := beside.List(t.Context(), "")
				require.NoError(t, err)
				assert.Equal(t, []string{"a", "a/", "beside"}, names)
				for _, key := range []string{"a", "a/b", "beside"} {
					entry, err := beside.Get(t.Context(), key)
					require.NoError(t, err)
					require.NotNil(t, entry, key)
					assert.Equal(t, "beside", string(entry.Value), key)
				}
			})
		}
	}
}

// A view has transactions when its storage does, and only then. A transaction
// can't begin another.
func TestStorageViews_KeepTransactions(t *testing.T) {
	layers := crosstest.Layers{Cache: true, Encoding: true}
	for name, views := range storageViews {
		t.Run(name, func(t *testing.T) {
			view, _ := views(newStorageBarrier(t, layers.Wrap(t, crosstest.NewReference(t))))
			_, ok := view.(logical.TransactionalStorage)
			assert.False(t, ok, "a storage without transactions")

			view, _ = views(newStorageBarrier(t, layers.Wrap(t, crosstest.NewTxReference(t))))
			transactional, ok := view.(logical.TransactionalStorage)
			require.True(t, ok)
			txn, err := transactional.BeginTx(t.Context())
			require.NoError(t, err)
			_, ok = txn.(logical.TransactionalStorage)
			assert.False(t, ok, "a transaction")
			require.NoError(t, txn.Rollback(t.Context()))
		})
	}
}

// logicalStore is a logical storage, or one of its transactions, as the
// cross-tests see it.
type logicalStore struct{ logical.Storage }

func (s logicalStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	entry, err := s.Storage.Get(ctx, key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	if entry.Key != key {
		return nil, false, fmt.Errorf("asked for key %q, got %q", key, entry.Key)
	}
	return entry.Value, true, nil
}

func (s logicalStore) Put(ctx context.Context, key string, value []byte) error {
	return s.Storage.Put(ctx, &logical.StorageEntry{Key: key, Value: value})
}

type logicalTxStore struct {
	logicalStore
	storage logical.TransactionalStorage
}

func newLogicalStore(t *testing.T, storage logical.Storage) crosstest.TxStore {
	t.Helper()

	transactional, ok := storage.(logical.TransactionalStorage)
	require.True(t, ok, "the layers lost the storage's transactions")
	return logicalTxStore{logicalStore{storage}, transactional}
}

func (s logicalTxStore) Begin(ctx context.Context, writable bool) (crosstest.Tx, error) {
	begin := s.storage.BeginReadOnlyTx
	if writable {
		begin = s.storage.BeginTx
	}
	txn, err := begin(ctx)
	if err != nil {
		return nil, err
	}
	return logicalTx{logicalStore{txn}, txn}, nil
}

type logicalTx struct {
	logicalStore
	txn logical.Transaction
}

func (t logicalTx) Commit(ctx context.Context) error   { return t.txn.Commit(ctx) }
func (t logicalTx) Rollback(ctx context.Context) error { return t.txn.Rollback(ctx) }
