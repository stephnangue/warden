package pebbledb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"

	"github.com/cockroachdb/pebble"
	"github.com/openbao/openbao/sdk/v2/physical"
)

// ErrTransactionTooLarge is returned by a write that would make a transaction
// larger than it may be. The transaction stays open, without that write.
var ErrTransactionTooLarge = errors.New("transaction is too large")

var _ physical.Transaction = (*Transaction)(nil)

// Transaction reads from a snapshot of the database, and holds its writes in
// memory until Commit.
//
// Commit succeeds when what the transaction saw still holds: each key it read
// or wrote has the value it has in the snapshot, and each of its lists gives
// the same names. Otherwise it fails with ErrTransactionCommitFailure. The
// values are compared, not the writes made in between, so a key rewritten with
// the value it had is no conflict. A transaction that wrote nothing always
// commits.
type Transaction struct {
	b        *Backend
	snapshot *snapshot
	cleanup  runtime.Cleanup
	writable bool
	// version is the backend's, read before the snapshot was taken.
	version uint64

	mu       sync.Mutex
	finished bool
	// writes is what Commit applies, of which size is the batch's, or more.
	writes overlay
	size   int
	// touched holds the keys read or written.
	touched map[string]struct{}
	// log holds the lists and the writes that can change one, in order: a list
	// is checked with the writes that came before it.
	log []operation
}

// operation is a list, or a write. A write's value is left out: lists don't
// depend on it, and the log would keep those that were overwritten.
type operation struct {
	list *page

	key     string
	deleted bool
}

// snapshot is a transaction's, closed once: Pebble panics the second time.
type snapshot struct {
	*pebble.Snapshot
	once sync.Once
}

// BeginTx begins a transaction that can write.
func (b *Backend) BeginTx(ctx context.Context) (physical.Transaction, error) {
	return b.begin(ctx, true)
}

// BeginReadOnlyTx begins a transaction that can't.
func (b *Backend) BeginReadOnlyTx(ctx context.Context) (physical.Transaction, error) {
	return b.begin(ctx, false)
}

func (b *Backend) begin(ctx context.Context, writable bool) (physical.Transaction, error) {
	if err := b.enter(ctx); err != nil {
		return nil, err
	}
	defer b.life.RUnlock()

	// In this order, a write the snapshot misses always changes the version. One
	// it holds may too, and then costs a check that passes.
	version := b.version.Load()
	s := &snapshot{Snapshot: b.db.NewSnapshot()}

	b.snapshotsMu.Lock()
	b.snapshots[s] = struct{}{}
	b.snapshotsMu.Unlock()

	t := &Transaction{b: b, snapshot: s, writable: writable, version: version}
	// The snapshot of a transaction its owner dropped would keep old data on
	// disk for as long as the process runs.
	t.cleanup = runtime.AddCleanup(t, b.releaseAbandoned, s)
	return t, nil
}

// release closes s, unless it already is. The caller holds life.
func (b *Backend) release(s *snapshot) (err error) {
	s.once.Do(func() {
		b.snapshotsMu.Lock()
		delete(b.snapshots, s)
		b.snapshotsMu.Unlock()

		err = s.Close()
	})
	return err
}

func (b *Backend) releaseAbandoned(s *snapshot) {
	b.life.RLock()
	defer b.life.RUnlock()

	// Close released them all.
	if b.closed {
		return
	}
	b.logger.Warn("a transaction was neither committed nor rolled back")
	if err := b.release(s); err != nil {
		b.logger.Warn("failed to close an abandoned transaction's snapshot", "error", err)
	}
}

func (b *Backend) openSnapshots() []*snapshot {
	b.snapshotsMu.Lock()
	defer b.snapshotsMu.Unlock()

	open := make([]*snapshot, 0, len(b.snapshots))
	for s := range b.snapshots {
		open = append(open, s)
	}
	return open
}

// enter begins an operation on an unfinished transaction. The caller calls
// leave when err is nil.
func (t *Transaction) enter(ctx context.Context) error {
	if err := t.b.enter(ctx); err != nil {
		return err
	}
	t.mu.Lock()
	if t.finished {
		t.leave()
		return physical.ErrTransactionAlreadyCommitted
	}
	return nil
}

func (t *Transaction) leave() {
	t.mu.Unlock()
	t.b.life.RUnlock()
}

// finish ends the transaction, whose snapshot is no longer read.
func (t *Transaction) finish() error {
	t.finished = true
	t.cleanup.Stop()
	err := t.b.release(t.snapshot)
	t.writes, t.touched, t.log = nil, nil, nil
	// Stop only holds for a transaction that is still reachable after it.
	runtime.KeepAlive(t)
	return err
}

// Put stores an entry when the transaction commits.
func (t *Transaction) Put(ctx context.Context, entry *physical.Entry) error {
	value := make([]byte, len(entry.Value))
	copy(value, entry.Value)
	return t.write(ctx, entry.Key, value)
}

// Delete removes an entry, if there is one, when the transaction commits.
func (t *Transaction) Delete(ctx context.Context, key string) error {
	return t.write(ctx, key, nil)
}

func (t *Transaction) write(ctx context.Context, key string, value []byte) error {
	if !t.writable {
		return physical.ErrTransactionReadOnly
	}
	if err := t.enter(ctx); err != nil {
		return err
	}
	defer t.leave()

	if writeSize(key, value) > maxWriteBytes {
		return errors.New(physical.ErrValueTooLarge)
	}
	size := t.size + writeSize(key, value)
	previous, rewritten := t.writes[key]
	if rewritten {
		size -= writeSize(key, previous)
	}
	if size > maxWriteBytes {
		return ErrTransactionTooLarge
	}

	t.touch(key)
	if t.writes == nil {
		t.writes = make(overlay)
	}
	t.writes[key] = value
	t.size = size
	// Writing a key again changes no list, unless it was deleted or now is.
	if !rewritten || (previous == nil) != (value == nil) {
		t.log = append(t.log, operation{key: key, deleted: value == nil})
	}
	return nil
}

func (t *Transaction) touch(key string) {
	if t.touched == nil {
		t.touched = make(map[string]struct{})
	}
	t.touched[key] = struct{}{}
}

// Get returns an entry as the transaction wrote it, or as the snapshot holds
// it.
func (t *Transaction) Get(ctx context.Context, key string) (*physical.Entry, error) {
	if err := t.enter(ctx); err != nil {
		return nil, err
	}
	defer t.leave()

	if value, ok := t.writes[key]; ok {
		if value == nil {
			return nil, nil
		}
		// A copy, never nil: the caller may change it.
		return &physical.Entry{Key: key, Value: append([]byte{}, value...)}, nil
	}

	entry, err := getEntry(t.snapshot, key)
	if err == nil && t.writable {
		t.touch(key)
	}
	return entry, err
}

// List is Backend.List, on the snapshot with the transaction's writes over it.
func (t *Transaction) List(ctx context.Context, prefix string) ([]string, error) {
	return t.ListPage(ctx, prefix, "", -1)
}

// ListPage is Backend.ListPage, on the snapshot with the transaction's writes
// over it.
func (t *Transaction) ListPage(ctx context.Context, prefix string, after string, limit int) ([]string, error) {
	if err := t.enter(ctx); err != nil {
		return nil, err
	}
	defer t.leave()

	p := page{prefix: prefix, after: after, limit: limit}
	names, err := list(ctx, t.snapshot, t.writes, p)
	if err == nil && t.writable {
		t.log = append(t.log, operation{list: &p})
	}
	return names, err
}

// Rollback drops the transaction's writes.
func (t *Transaction) Rollback(context.Context) error {
	// Whatever the caller's context: a cancelled request rolls back too.
	if err := t.enter(context.Background()); err != nil {
		return err
	}
	defer t.leave()

	return t.finish()
}

// Commit applies the transaction's writes, all or none, and returns once they
// are on disk. Whatever it returns, the transaction is finished.
func (t *Transaction) Commit(ctx context.Context) error {
	if err := t.enter(context.Background()); err != nil {
		return err
	}
	defer t.leave()

	if len(t.writes) == 0 {
		return t.finish()
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, t.finish())
	}

	batch, err := t.batch()
	if err != nil {
		return errors.Join(err, t.finish())
	}
	if err := t.checkAndApply(ctx, batch); err != nil {
		return errors.Join(err, batch.Close(), t.finish())
	}

	err = t.b.sync(batch)
	// The writes are stored: nothing that fails from here on is a failure to
	// commit.
	if err = errors.Join(err, t.finish()); err != nil {
		t.b.logger.Warn("failed to clean up after a commit", "error", err)
	}
	return nil
}

func (t *Transaction) batch() (*pebble.Batch, error) {
	batch := t.b.db.NewBatchWithSize(t.size)
	for key, value := range t.writes {
		var err error
		if value == nil {
			err = batch.Delete([]byte(key), nil)
		} else {
			err = batch.Set([]byte(key), value, nil)
		}
		if err != nil {
			return nil, errors.Join(err, batch.Close())
		}
	}
	return batch, nil
}

// checkAndApply applies batch if the transaction has no conflict. Nothing is
// written in between.
func (t *Transaction) checkAndApply(ctx context.Context, batch *pebble.Batch) error {
	t.b.commitMu.Lock()
	defer t.b.commitMu.Unlock()

	if t.b.version.Load() != t.version {
		holds, err := t.stillHolds(ctx)
		if err != nil {
			return fmt.Errorf("failed to check the transaction for conflicts: %w", err)
		}
		// Keys are left out of the error: they name what is stored.
		if !holds {
			return fmt.Errorf("what the transaction read has changed: %w", physical.ErrTransactionCommitFailure)
		}
	}

	t.b.apply(batch)
	return nil
}

// stillHolds reports whether the database still gives the transaction what its
// snapshot did. The caller holds commitMu exclusively.
func (t *Transaction) stillHolds(ctx context.Context) (bool, error) {
	for key := range t.touched {
		same, err := t.sameValue([]byte(key))
		if err != nil || !same {
			return false, err
		}
	}

	written := make(overlay, len(t.writes))
	for _, op := range t.log {
		if op.list == nil {
			if op.deleted {
				written[op.key] = nil
			} else {
				written[op.key] = []byte{}
			}
			continue
		}
		before, err := list(ctx, t.snapshot, written, *op.list)
		if err != nil {
			return false, err
		}
		now, err := list(ctx, t.b.db, written, *op.list)
		if err != nil || !slices.Equal(before, now) {
			return false, err
		}
	}
	return true, nil
}

// sameValue reports whether the database and the snapshot hold the same value
// for key, or both none.
func (t *Transaction) sameValue(key []byte) (same bool, err error) {
	before, closeBefore, err := t.snapshot.Get(key)
	if err != nil && !errors.Is(err, pebble.ErrNotFound) {
		return false, err
	}
	if closeBefore != nil {
		defer func() { err = errors.Join(err, closeBefore.Close()) }()
	}
	now, closeNow, err := t.b.db.Get(key)
	if err != nil && !errors.Is(err, pebble.ErrNotFound) {
		return false, err
	}
	if closeNow != nil {
		defer func() { err = errors.Join(err, closeNow.Close()) }()
	}
	return (closeBefore == nil) == (closeNow == nil) && bytes.Equal(before, now), nil
}
