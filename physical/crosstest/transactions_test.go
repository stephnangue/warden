package crosstest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Any steps of several transactions at once give the same results as on
// inmem: the same reads, and the same commits refused.
func TestTransactions_Interleaved(t *testing.T) {
	steps := RandomSteps(t, NewRand(t), 10)
	var committed, refused int
	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, s stack) {
		if s.OwnRules {
			t.Skip("its commits have other rules")
		}
		reference := FromTransactional(openInmem(t).(physical.TransactionalBackend))
		committed, refused = CompareSteps(t, reference, FromTransactional(b), steps)
	})
	t.Logf("%d commits, %d refused", committed, refused)
	// Fewer steps, or a run of some subtests, may have none.
	if committed+refused > 50 {
		assert.NotZero(t, committed)
		assert.NotZero(t, refused)
	}
}

// One transaction at a time gives the same results on every storage.
func TestTransactions_Serial(t *testing.T) {
	steps := RandomSteps(t, NewRand(t), 1)
	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		reference := FromTransactional(openInmem(t).(physical.TransactionalBackend))
		_, refused := CompareSteps(t, reference, FromTransactional(b), steps)
		assert.Zero(t, refused)
	})
}

// forEachConcurrent runs test on each storage, bare and with every layer.
func forEachConcurrent(t *testing.T, test func(t *testing.T, b physical.TransactionalBackend, s stack)) {
	forEachStack(t, func(t *testing.T, b physical.TransactionalBackend, s stack) {
		if s.Cache != s.Encoding {
			t.Skip("covered by both layers together")
		}
		test(t, b, s)
	})
}

// isConflict reports whether a transaction failed because of another, and can
// be tried again.
func isConflict(err error) bool {
	return errors.Is(err, physical.ErrTransactionCommitFailure) ||
		// A serialization failure, from a PostgreSQL write.
		strings.Contains(err.Error(), "SQLSTATE 40001")
}

// transact runs do in transactions until one commits.
func transact(ctx context.Context, b physical.TransactionalBackend, do func(txn physical.Transaction) error) error {
	for {
		err := func() error {
			txn, err := b.BeginTx(ctx)
			if err != nil {
				return err
			}
			defer txn.Rollback(ctx) //nolint:errcheck
			if err := do(txn); err != nil {
				return err
			}
			return txn.Commit(ctx)
		}()
		if err == nil || !isConflict(err) {
			return err
		}
	}
}

func getInt(ctx context.Context, b physical.Backend, key string) (int, error) {
	entry, err := b.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	if entry == nil {
		return 0, fmt.Errorf("%s has no value", key)
	}
	return strconv.Atoi(string(entry.Value))
}

func putInt(ctx context.Context, b physical.Backend, key string, n int) error {
	return b.Put(ctx, &physical.Entry{Key: key, Value: []byte(strconv.Itoa(n))})
}

// Transactions that add to the same number lose none of what they add.
func TestTransactions_NoLostUpdate(t *testing.T) {
	const workers, rounds = 8, 25
	forEachConcurrent(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		ctx := t.Context()
		require.NoError(t, putInt(ctx, b, "n", 0))
		var group sync.WaitGroup
		for range workers {
			group.Go(func() {
				for range rounds {
					assert.NoError(t, transact(ctx, b, func(txn physical.Transaction) error {
						n, err := getInt(ctx, txn, "n")
						if err != nil {
							return err
						}
						return putInt(ctx, txn, "n", n+1)
					}))
				}
			})
		}
		group.Wait()

		n, err := getInt(ctx, b, "n")
		require.NoError(t, err)
		assert.Equal(t, workers*rounds, n)
	})
}

// A transaction sees the whole of another's writes, or none.
func TestTransactions_ConsistentReads(t *testing.T) {
	const accounts, workers, rounds = 4, 4, 25
	account := func(i int) string { return fmt.Sprintf("account/%d", i%accounts) }
	forEachConcurrent(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		ctx := t.Context()
		for i := range accounts {
			require.NoError(t, putInt(ctx, b, account(i), 100))
		}

		var group sync.WaitGroup
		for worker := range workers {
			group.Go(func() {
				for round := range rounds {
					from, to := account(worker+round), account(worker+round+1+round%(accounts-1))
					assert.NoError(t, transact(ctx, b, func(txn physical.Transaction) error {
						changes := map[string]int{from: -1, to: 1}
						// In order: PostgreSQL takes a second to see a deadlock.
						for _, key := range slices.Sorted(maps.Keys(changes)) {
							n, err := getInt(ctx, txn, key)
							if err != nil {
								return err
							}
							if err := putInt(ctx, txn, key, n+changes[key]); err != nil {
								return err
							}
						}
						return nil
					}))
				}
			})
			group.Go(func() {
				for range rounds {
					txn, err := b.BeginReadOnlyTx(ctx)
					if !assert.NoError(t, err) {
						return
					}
					sum := 0
					for i := range accounts {
						n, err := getInt(ctx, txn, account(i))
						assert.NoError(t, err)
						sum += n
					}
					assert.Equal(t, accounts*100, sum)
					assert.NoError(t, txn.Commit(ctx))
				}
			})
		}
		group.Wait()
	})
}

// Of two transactions that each change what the other read, one commits.
func TestTransactions_NoWriteSkew(t *testing.T) {
	forEachConcurrent(t, func(t *testing.T, b physical.TransactionalBackend, s stack) {
		if s.OwnRules {
			t.Skip("it allows this")
		}
		ctx := t.Context()
		for range 50 {
			require.NoError(t, putInt(ctx, b, "a", 1))
			require.NoError(t, putInt(ctx, b, "b", 1))
			var txns [2]physical.Transaction
			for i, key := range []string{"a", "b"} {
				txn, err := b.BeginTx(ctx)
				require.NoError(t, err)
				for _, read := range []string{"a", "b"} {
					n, err := getInt(ctx, txn, read)
					require.NoError(t, err)
					require.Equal(t, 1, n)
				}
				require.NoError(t, putInt(ctx, txn, key, 0))
				txns[i] = txn
			}

			var errs [2]error
			var group sync.WaitGroup
			for i, txn := range txns {
				group.Go(func() { errs[i] = txn.Commit(ctx) })
			}
			group.Wait()
			require.True(t, (errs[0] == nil) != (errs[1] == nil), "%v, %v", errs[0], errs[1])
			require.ErrorIs(t, errors.Join(errs[:]...), physical.ErrTransactionCommitFailure)
		}
	})
}

// Transactions on keys of their own never get in each other's way.
func TestTransactions_NoFalseConflict(t *testing.T) {
	const workers, rounds = 32, 25
	forEachConcurrent(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		ctx := t.Context()
		var group sync.WaitGroup
		for worker := range workers {
			group.Go(func() {
				prefix := fmt.Sprintf("worker/%d/", worker)
				for round := range rounds {
					txn, err := b.BeginTx(ctx)
					if !assert.NoError(t, err) {
						return
					}
					names, err := txn.List(ctx, prefix)
					assert.NoError(t, err)
					assert.Len(t, names, 2*round)
					assert.NoError(t, putInt(ctx, txn, fmt.Sprintf("%sa-%d", prefix, round), round))
					assert.NoError(t, putInt(ctx, txn, fmt.Sprintf("%sb-%d", prefix, round), round))
					assert.NoError(t, txn.Commit(ctx))
				}
			})
		}
		group.Wait()
	})
}

// A transaction that read a key doesn't overwrite what was written to it since,
// outside a transaction.
func TestTransactions_DirectWriteIsKept(t *testing.T) {
	const workers, rounds = 4, 100
	forEachConcurrent(t, func(t *testing.T, b physical.TransactionalBackend, _ stack) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		require.NoError(t, b.Put(ctx, &physical.Entry{Key: "k", Value: []byte("start")}))

		// The workers only add to the value, so it starts with what was last
		// written directly.
		var group sync.WaitGroup
		defer group.Wait()
		done := make(chan struct{})
		defer close(done)
		for range workers {
			group.Go(func() {
				for {
					select {
					case <-done:
						return
					default:
					}
					assert.NoError(t, transact(ctx, b, func(txn physical.Transaction) error {
						entry, err := txn.Get(ctx, "k")
						if err != nil {
							return err
						}
						return txn.Put(ctx, &physical.Entry{Key: "k", Value: []byte(string(entry.Value) + "+")})
					}))
				}
			})
		}
		for round := range rounds {
			written := fmt.Sprintf("%d:", round)
			require.NoError(t, b.Put(ctx, &physical.Entry{Key: "k", Value: []byte(written)}))
			for range 3 {
				entry, err := b.Get(ctx, "k")
				require.NoError(t, err)
				require.True(t, strings.HasPrefix(string(entry.Value), written), "wrote %q, then read %q", written, entry.Value)
			}
		}
	})
}
