package crosstest

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
)

const (
	// benchKeys is how many keys the storage holds, in folders of 100.
	benchKeys = 10_000
	// benchCallers is how many goroutines per CPU a parallel benchmark has:
	// most of them wait for the disk, or the database.
	benchCallers = 8
)

func benchKey(i int) string { return fmt.Sprintf("folder/%02d/%02d", i/100%100, i%100) }

func benchEntry(key string) *physical.Entry {
	return &physical.Entry{Key: key, Value: make([]byte, 256)}
}

// benchEach runs bench on each storage, which holds benchKeys keys.
func benchEach(b *testing.B, bench func(b *testing.B, storage physical.TransactionalBackend)) {
	for _, backend := range Backends {
		b.Run(backend.Name, func(b *testing.B) {
			storage := backend.Open(b).(physical.TransactionalBackend)
			txn, err := storage.BeginTx(b.Context())
			if err != nil {
				b.Fatal(err)
			}
			for i := range benchKeys {
				if err := txn.Put(b.Context(), benchEntry(benchKey(i))); err != nil {
					b.Fatal(err)
				}
			}
			if err := txn.Commit(b.Context()); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			bench(b, storage)
		})
	}
}

// benchParallel runs do from many goroutines. n is different each time.
func benchParallel(b *testing.B, do func(ctx context.Context, n int) error) {
	var last atomic.Int64
	b.SetParallelism(benchCallers)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := do(b.Context(), int(last.Add(1))); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

// commit writes keys in a transaction.
func commit(ctx context.Context, storage physical.TransactionalBackend, keys ...string) error {
	txn, err := storage.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer txn.Rollback(ctx) //nolint:errcheck
	for _, key := range keys {
		if err := txn.Put(ctx, benchEntry(key)); err != nil {
			return err
		}
	}
	return txn.Commit(ctx)
}

func BenchmarkGet(b *testing.B) {
	benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
		benchParallel(b, func(ctx context.Context, n int) error {
			entry, err := storage.Get(ctx, benchKey(n))
			if err == nil && entry == nil {
				err = fmt.Errorf("%s is missing", benchKey(n))
			}
			return err
		})
	})
}

func BenchmarkPut(b *testing.B) {
	benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
		for i := 0; b.Loop(); i++ {
			if err := storage.Put(b.Context(), benchEntry(benchKey(i))); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPutParallel(b *testing.B) {
	benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
		benchParallel(b, func(ctx context.Context, n int) error { return storage.Put(ctx, benchEntry(benchKey(n))) })
	})
}

// BenchmarkList lists a folder of 100 keys, and one of 100 folders, which hold
// every key.
func BenchmarkList(b *testing.B) {
	for name, prefix := range map[string]string{"keys": "folder/00/", "folders": "folder/"} {
		b.Run(name, func(b *testing.B) {
			benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
				for b.Loop() {
					names, err := storage.List(b.Context(), prefix)
					if err != nil || len(names) != 100 {
						b.Fatalf("%d names, error %v", len(names), err)
					}
				}
			})
		})
	}
}

// BenchmarkCommit writes two keys in a transaction, as storing a token does.
func BenchmarkCommit(b *testing.B) {
	benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
		for i := 0; b.Loop(); i++ {
			if err := commit(b.Context(), storage, fmt.Sprintf("a/%d", i), fmt.Sprintf("b/%d", i)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCommitParallel(b *testing.B) {
	benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
		benchParallel(b, func(ctx context.Context, n int) error {
			return commit(ctx, storage, fmt.Sprintf("a/%d", n), fmt.Sprintf("b/%d", n))
		})
	})
}

// BenchmarkCommitAfterList commits a transaction that listed a folder, when
// something else was written since it began: the list must be made again.
func BenchmarkCommitAfterList(b *testing.B) {
	for name, prefix := range map[string]string{"none": "", "100": "folder/00/"} {
		b.Run(name, func(b *testing.B) {
			benchEach(b, func(b *testing.B, storage physical.TransactionalBackend) {
				for b.Loop() {
					txn, err := storage.BeginTx(b.Context())
					if err != nil {
						b.Fatal(err)
					}
					if prefix != "" {
						if _, err := txn.List(b.Context(), prefix); err != nil {
							b.Fatal(err)
						}
					}
					if err := txn.Put(b.Context(), benchEntry("a")); err != nil {
						b.Fatal(err)
					}
					if err := storage.Put(b.Context(), benchEntry("b")); err != nil {
						b.Fatal(err)
					}
					if err := txn.Commit(b.Context()); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
