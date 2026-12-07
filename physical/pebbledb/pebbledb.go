// Package pebbledb provides storage in a local directory, for a single node.
// Its name and its path setting are those of OpenBao's backend.
//
// Every write is synced to disk before it is acknowledged. Like any Pebble
// database, it shows a write to readers as soon as it is applied, before its
// sync ends: a machine that crashes in between loses a write that a reader may
// have seen, but none that was acknowledged.
//
// A write that can't reach the disk stops the process. Pebble can't go on from
// there, and whether the write will survive is unknown.
package pebbledb

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/cockroachdb/pebble"
	"github.com/cockroachdb/pebble/vfs"
	log "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/openbao/openbao/sdk/v2/physical"
)

const (
	// inMemoryPath is the path that keeps the data in memory.
	inMemoryPath = ":memory:"

	// maxWriteBytes caps a transaction's writes, and a direct one. Pebble
	// panics on a batch over 4 GiB, and a batch is held in memory whole.
	maxWriteBytes = 64 << 20

	// writeOverhead is more than a batch adds to a key and its value.
	writeOverhead = 16
)

// ErrClosed is returned by an operation on a closed backend, or on one of its
// transactions.
var ErrClosed = errors.New("storage is closed")

var (
	_ physical.Backend              = (*Backend)(nil)
	_ physical.TransactionalBackend = (*Backend)(nil)
)

// Backend is storage in a Pebble database.
//
// Its locks are taken in this order: life, a transaction's mu, commitMu. None
// is taken twice by one operation: a second RLock would deadlock behind a
// waiting writer.
type Backend struct {
	db     *pebble.DB
	lock   *pebble.Lock
	logger log.Logger

	// life is held shared by every operation, and exclusively by Close.
	life   sync.RWMutex
	closed bool

	// commitMu is held exclusively while a transaction is checked against the
	// stored state and applied, and shared while a direct write is applied. It
	// isn't held while a write waits for its sync, so concurrent writes share
	// one. Pebble still syncs a log under it when it starts another, which a
	// batch of over half a memtable makes it do.
	commitMu sync.RWMutex

	// version counts the writes applied. It is incremented under commitMu,
	// after the write is applied. A transaction that finds the version it began
	// with knows that nothing was written since its snapshot.
	version atomic.Uint64

	// snapshots holds those of the unfinished transactions, for Close: Pebble
	// can't close cleanly with one open.
	snapshotsMu sync.Mutex
	snapshots   map[*snapshot]struct{}
}

// NewBackend opens the database in the directory conf's path names, created if
// needed.
func NewBackend(conf map[string]string, logger log.Logger) (physical.Backend, error) {
	path, err := parseConfig(conf)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.NewNullLogger()
	}

	if path == inMemoryPath {
		logger.Warn("the storage is in memory: its data will not survive a restart")
		return asBackend(open("", vfs.NewMem(), logger))
	}

	path, err = filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve the database directory: %w", err)
	}
	if err := createDir(vfs.Default, path); err != nil {
		return nil, fmt.Errorf("failed to create the database directory: %w", err)
	}
	// Within a process, Pebble tells two databases apart by their path as
	// written, so a directory must have one spelling.
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve the database directory: %w", err)
	}
	return asBackend(open(path, nil, logger))
}

// createDir creates the directory at path, an absolute one, and the missing
// ones above it. Each is synced in the one that holds it, which Pebble doesn't
// do: a crash could otherwise take the directory away with all it holds.
func createDir(fs vfs.FS, path string) error {
	info, err := fs.Stat(path)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	parent := fs.PathDir(path)
	if parent == path {
		return err
	}
	if err := createDir(fs, parent); err != nil {
		return err
	}
	if err := fs.MkdirAll(path, 0o700); err != nil {
		return err
	}
	dir, err := fs.OpenDir(parent)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// asBackend keeps a nil b from becoming an interface that isn't nil.
func asBackend(b *Backend, err error) (physical.Backend, error) {
	if err != nil {
		return nil, err
	}
	return b, nil
}

// parseConfig returns the database's path. A setting that doesn't apply is an
// error: the node would run, but not as its config says.
func parseConfig(conf map[string]string) (string, error) {
	for _, key := range slices.Sorted(maps.Keys(conf)) {
		switch key {
		case "type", "path", "ha_enabled":
		default:
			return "", fmt.Errorf("unknown parameter %q for pebbledb storage", key)
		}
	}

	path := conf["path"]
	if path == "" {
		return "", errors.New("missing or empty parameter 'path'")
	}

	if raw := conf["ha_enabled"]; raw != "" {
		enabled, err := parseutil.ParseBool(raw)
		if err != nil {
			return "", fmt.Errorf("failed to parse value for `ha_enabled`: %w", err)
		}
		if enabled {
			return "", errors.New("pebbledb does not support high availability: remove ha_enabled or use the postgres backend")
		}
	}
	return path, nil
}

// open opens the database at path on fs, the operating system's when nil.
func open(path string, fs vfs.FS, logger log.Logger) (*Backend, error) {
	lockFS := fs
	if lockFS == nil {
		lockFS = vfs.Default
	}
	// Locked here, rather than by pebble.Open, to tell this failure from the
	// others.
	lock, err := pebble.LockDirectory(path, lockFS)
	if err != nil {
		return nil, fmt.Errorf("failed to lock the database directory %q (is another process using it?): %w", path, err)
	}

	db, err := pebble.Open(path, &pebble.Options{
		FS:   fs,
		Lock: lock,
		// The oldest format Pebble v2 opens, and one v1 doesn't default to.
		FormatMajorVersion: pebble.FormatFlushableIngest,
		Logger:             pebbleLogger{logger},
		EventListener:      eventListener(logger),
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to open the database at %q: %w", path, err), lock.Close())
	}

	return &Backend{
		db:        db,
		lock:      lock,
		logger:    logger,
		snapshots: make(map[*snapshot]struct{}),
	}, nil
}

// Close closes the database and releases its directory, once the operations
// under way are done. Transactions still open are rolled back.
func (b *Backend) Close() error {
	b.life.Lock()
	defer b.life.Unlock()

	if b.closed {
		return nil
	}
	b.closed = true

	var err error
	for _, s := range b.openSnapshots() {
		err = errors.Join(err, b.release(s))
	}
	return errors.Join(err, b.db.Close(), b.lock.Close())
}

// enter begins an operation. The caller calls b.life.RUnlock when err is nil.
func (b *Backend) enter(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.life.RLock()
	if b.closed {
		b.life.RUnlock()
		return ErrClosed
	}
	return nil
}

// Put stores an entry.
func (b *Backend) Put(ctx context.Context, entry *physical.Entry) error {
	if writeSize(entry.Key, entry.Value) > maxWriteBytes {
		return errors.New(physical.ErrValueTooLarge)
	}
	return b.writeOne(ctx, func(batch *pebble.Batch) error {
		return batch.Set([]byte(entry.Key), entry.Value, nil)
	})
}

// Delete removes an entry, if there is one.
func (b *Backend) Delete(ctx context.Context, key string) error {
	return b.writeOne(ctx, func(batch *pebble.Batch) error {
		return batch.Delete([]byte(key), nil)
	})
}

func (b *Backend) writeOne(ctx context.Context, fill func(*pebble.Batch) error) error {
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer b.life.RUnlock()

	batch := b.db.NewBatch()
	if err := fill(batch); err != nil {
		return errors.Join(err, batch.Close())
	}

	b.commitMu.RLock()
	b.apply(batch)
	b.commitMu.RUnlock()

	return b.sync(batch)
}

// apply writes batch to the log and makes it visible, without waiting for the
// disk. The caller holds commitMu, and calls sync once it has released it.
func (b *Backend) apply(batch *pebble.Batch) {
	// Pebble panics when the log fails, holding locks that nothing releases. A
	// handler that recovered from it would leave every later write stuck.
	defer func() {
		if r := recover(); r != nil {
			failStop(b.logger, fmt.Sprintf("%v\n%s", r, debug.Stack()))
		}
	}()

	if err := b.db.ApplyNoSyncWait(batch, pebble.Sync); err != nil {
		failStop(b.logger, err.Error())
	}
	b.version.Add(1)
}

// sync waits until batch, which was applied, is on disk.
func (b *Backend) sync(batch *pebble.Batch) error {
	if err := batch.SyncWait(); err != nil {
		failStop(b.logger, err.Error())
	}
	return batch.Close()
}

// Get returns an entry, nil when there is none.
func (b *Backend) Get(ctx context.Context, key string) (*physical.Entry, error) {
	if err := b.enter(ctx); err != nil {
		return nil, err
	}
	defer b.life.RUnlock()

	return getEntry(b.db, key)
}

// List returns the names directly under prefix, sorted. A folder's ends with a
// slash.
func (b *Backend) List(ctx context.Context, prefix string) ([]string, error) {
	return b.ListPage(ctx, prefix, "", -1)
}

// ListPage returns the first limit names of List that come after after. There
// is no limit when it isn't positive.
func (b *Backend) ListPage(ctx context.Context, prefix string, after string, limit int) ([]string, error) {
	if err := b.enter(ctx); err != nil {
		return nil, err
	}
	defer b.life.RUnlock()

	return list(ctx, b.db, nil, page{prefix: prefix, after: after, limit: limit})
}

// getEntry reads an entry from the database, or from a snapshot of it.
func getEntry(r pebble.Reader, key string) (*physical.Entry, error) {
	stored, closer, err := r.Get([]byte(key))
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// The stored value is valid until closer is closed.
	value := make([]byte, len(stored))
	copy(value, stored)
	if err := closer.Close(); err != nil {
		return nil, err
	}
	return &physical.Entry{Key: key, Value: value}, nil
}

func writeSize(key string, value []byte) int {
	return len(key) + len(value) + writeOverhead
}

// failStop ends the process: the database can't take another write, nor be
// closed. The reason also goes to stderr, for a logger that still buffers.
func failStop(logger log.Logger, reason string) {
	logger.Error("the storage can't be written to; stopping", "error", reason)
	fmt.Fprintf(os.Stderr, "warden: the pebbledb storage can't be written to; stopping: %s\n", reason)
	os.Exit(1)
}

// pebbleLogger gives Pebble's messages to the storage's logger.
type pebbleLogger struct{ logger log.Logger }

func (l pebbleLogger) Infof(format string, args ...any) {
	if l.logger.IsDebug() {
		l.logger.Debug(fmt.Sprintf(format, args...))
	}
}

// Fatalf must not return: Pebble would report the failed write as done.
func (l pebbleLogger) Fatalf(format string, args ...any) {
	failStop(l.logger, fmt.Sprintf(format, args...))
}

// eventListener logs what an operator must know of. Pebble retries the flushes
// and compactions that fail.
//
// Each message has its goroutine. Pebble calls these with its main lock held,
// or from what watches the disk, and the log may be on that same disk.
func eventListener(logger log.Logger) *pebble.EventListener {
	return &pebble.EventListener{
		BackgroundError: func(err error) { go logger.Error("background error", "error", err) },
		WriteStallBegin: func(info pebble.WriteStallBeginInfo) {
			go logger.Warn("writes are stalled", "reason", info.Reason)
		},
		WriteStallEnd: func() { go logger.Warn("writes are no longer stalled") },
		DiskSlow: func(info pebble.DiskSlowInfo) {
			go logger.Warn("the disk is slow", "operation", info.OpType.String(), "duration", info.Duration.String())
		},
	}
}
