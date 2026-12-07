package pebbledb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/vfs"
	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// childEnv tells a test that it runs in a process of its own, and on which
// directory.
const childEnv = "WARDEN_TEST_PEBBLEDB_CHILD"

func openPath(t *testing.T, path string) *Backend {
	t.Helper()
	b, err := NewBackend(map[string]string{"path": path}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, b.(*Backend).Close()) })
	return b.(*Backend)
}

func openFS(t *testing.T, fs vfs.FS) *Backend {
	t.Helper()
	b, err := open("", fs, log.NewNullLogger())
	require.NoError(t, err)
	return b
}

func put(t *testing.T, b physical.Backend, key, value string) {
	t.Helper()
	require.NoError(t, b.Put(context.Background(), &physical.Entry{Key: key, Value: []byte(value)}))
}

func del(t *testing.T, b physical.Backend, key string) {
	t.Helper()
	require.NoError(t, b.Delete(context.Background(), key))
}

// get returns key's value, "<none>" when it has none.
func get(t *testing.T, b physical.Backend, key string) string {
	t.Helper()
	entry, err := b.Get(context.Background(), key)
	require.NoError(t, err)
	if entry == nil {
		return "<none>"
	}
	return string(entry.Value)
}

func names(t *testing.T, b physical.Backend, p page) []string {
	t.Helper()
	got, err := b.ListPage(context.Background(), p.prefix, p.after, p.limit)
	require.NoError(t, err)
	return got
}

func begin(t *testing.T, b *Backend) physical.Transaction {
	t.Helper()
	txn, err := b.BeginTx(context.Background())
	require.NoError(t, err)
	return txn
}

// runChild runs the test that calls it in a process of its own, with dir.
func runChild(t *testing.T, dir string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), childEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The backend passes the SDK's suites, which every storage must.
func TestBackend_Conformance(t *testing.T) {
	for name, path := range map[string]func(t *testing.T) string{
		"memory": func(*testing.T) string { return inMemoryPath },
		"disk":   func(t *testing.T) string { return filepath.Join(t.TempDir(), "new", "data") },
	} {
		t.Run(name+" backend", func(t *testing.T) { physical.ExerciseBackend(t, openPath(t, path(t))) })
		t.Run(name+" list prefix", func(t *testing.T) { physical.ExerciseBackend_ListPrefix(t, openPath(t, path(t))) })
		t.Run(name+" transactions", func(t *testing.T) {
			if raceEnabled {
				t.Skip("takes minutes under the race detector; CI runs it without")
			}
			physical.ExerciseTransactionalBackend(t, openPath(t, path(t)))
		})
	}
}

func TestNewBackend_Config(t *testing.T) {
	for name, tc := range map[string]struct {
		conf map[string]string
		want string
	}{
		"no path":        {map[string]string{"type": "pebbledb"}, "missing or empty parameter 'path'"},
		"ha":             {map[string]string{"path": inMemoryPath, "ha_enabled": "1"}, "does not support high availability"},
		"ha not a bool":  {map[string]string{"path": inMemoryPath, "ha_enabled": "maybe"}, "`ha_enabled`"},
		"another type's": {map[string]string{"path": inMemoryPath, "table": "t", "connection_url": "u"}, `unknown parameter "connection_url"`},
		"ha off":         {map[string]string{"type": "pebbledb", "path": inMemoryPath, "ha_enabled": "false"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := NewBackend(tc.conf, nil)
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
				assert.True(t, b == nil)
				return
			}
			require.NoError(t, err)
			_, ha := b.(physical.HABackend)
			assert.False(t, ha)
			require.NoError(t, b.(*Backend).Close())
		})
	}
}

// What was written is there after the directory is closed and opened again,
// and the directory is the owner's alone.
func TestNewBackend_Reopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	b := openPath(t, dir)
	put(t, b, "direct", "1")
	txn := begin(t, b)
	put(t, txn, "committed", "2")
	require.NoError(t, txn.Commit(context.Background()))
	require.NoError(t, b.Close())

	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}

	b = openPath(t, dir)
	assert.Equal(t, "1", get(t, b, "direct"))
	assert.Equal(t, "2", get(t, b, "committed"))
}

// The directories created for a database survive a crash of the machine. A
// file in their place is an error.
func TestCreateDir(t *testing.T) {
	fs := vfs.NewStrictMem()
	require.NoError(t, createDir(fs, "/var/lib/data"))
	require.NoError(t, createDir(fs, "/var/lib/data"))
	fs.ResetToSyncedState()
	info, err := fs.Stat("/var/lib/data")
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for _, path := range []string{file, filepath.Join(file, "data")} {
		_, err := NewBackend(map[string]string{"path": path}, nil)
		require.ErrorContains(t, err, "failed to create the database directory", path)
	}
}

// A directory is opened once, however its path is written and whichever
// process asks.
func TestNewBackend_DirectoryInUse(t *testing.T) {
	if dir := os.Getenv(childEnv); dir != "" {
		_, err := NewBackend(map[string]string{"path": dir}, nil)
		require.ErrorContains(t, err, "is another process using it?")
		return
	}

	root := t.TempDir()
	dir := filepath.Join(root, "data")
	b := openPath(t, dir)

	paths := []string{dir, root + "/./data/"}
	if link := filepath.Join(root, "link"); os.Symlink(dir, link) == nil {
		paths = append(paths, link)
	}
	for _, path := range paths {
		_, err := NewBackend(map[string]string{"path": path}, nil)
		require.ErrorContains(t, err, "is another process using it?", path)
	}
	out, err := runChild(t, dir)
	require.NoError(t, err, out)

	require.NoError(t, b.Close())
	openPath(t, dir)
}

// A write that was acknowledged survives a crash of the machine.
func TestBackend_AcknowledgedWritesSurviveACrash(t *testing.T) {
	ctx := context.Background()
	fs := vfs.NewStrictMem()
	b := openFS(t, fs)
	// Over half a memtable, a batch takes another way through Pebble. It comes
	// first, as it also syncs what was written before it.
	large := strings.Repeat("x", 5<<20)
	txn := begin(t, b)
	put(t, txn, "large", large)
	require.NoError(t, txn.Commit(ctx))

	put(t, b, "kept", "1")
	put(t, b, "deleted", "1")
	del(t, b, "deleted")
	txn = begin(t, b)
	put(t, txn, "committed", "1")
	require.NoError(t, txn.Commit(ctx))

	// The crash: what isn't synced by now never is.
	fs.SetIgnoreSyncs(true)
	put(t, b, "after", "1")
	require.NoError(t, b.Close())
	fs.ResetToSyncedState()
	fs.SetIgnoreSyncs(false)

	b = openFS(t, fs)
	defer b.Close() //nolint:errcheck
	assert.Equal(t, "1", get(t, b, "kept"))
	assert.Equal(t, "<none>", get(t, b, "deleted"))
	assert.Equal(t, "1", get(t, b, "committed"))
	assert.True(t, large == get(t, b, "large"))
	assert.Equal(t, "<none>", get(t, b, "after"))
}

// logSyncFS calls onSync before each sync of Pebble's write-ahead log, which
// fails with its error.
type logSyncFS struct {
	vfs.FS
	onSync func() error
}

func (fs logSyncFS) Create(name string) (vfs.File, error) {
	return fs.wrap(name)(fs.FS.Create(name))
}

func (fs logSyncFS) ReuseForWrite(oldname, newname string) (vfs.File, error) {
	return fs.wrap(newname)(fs.FS.ReuseForWrite(oldname, newname))
}

func (fs logSyncFS) wrap(name string) func(vfs.File, error) (vfs.File, error) {
	return func(file vfs.File, err error) (vfs.File, error) {
		if err != nil || !strings.HasSuffix(name, ".log") {
			return file, err
		}
		return logFile{file, fs.onSync}, nil
	}
}

type logFile struct {
	vfs.File
	onSync func() error
}

func (f logFile) Sync() error     { return errors.Join(f.onSync(), f.File.Sync()) }
func (f logFile) SyncData() error { return errors.Join(f.onSync(), f.File.SyncData()) }

// While small writes wait for their sync, other writes and commits are applied:
// no lock is held meanwhile. None is acknowledged before its own sync.
func TestBackend_NoLockIsHeldDuringASync(t *testing.T) {
	const writers = 8
	ctx := context.Background()
	var gated atomic.Bool
	gate := make(chan struct{})
	b := openFS(t, logSyncFS{vfs.NewMem(), func() error {
		if gated.Load() {
			<-gate
		}
		return nil
	}})
	defer b.Close() //nolint:errcheck

	gated.Store(true)
	before := b.version.Load()
	done := make(chan error, 2*writers)
	for i := range writers {
		go func() {
			done <- b.Put(ctx, &physical.Entry{Key: fmt.Sprintf("direct-%d", i), Value: []byte("v")})
		}()
		go func() {
			txn, err := b.BeginTx(ctx)
			if err == nil {
				err = txn.Put(ctx, &physical.Entry{Key: fmt.Sprintf("txn-%d", i), Value: []byte("v")})
			}
			if err == nil {
				err = txn.Commit(ctx)
			}
			done <- err
		}()
	}

	applied := assert.Eventually(t, func() bool { return b.version.Load() == before+2*writers },
		time.Minute, time.Millisecond, "a write waits for another's sync")
	acknowledged := len(done)
	gated.Store(false)
	close(gate)
	for range 2 * writers {
		require.NoError(t, <-done)
	}
	require.True(t, applied)
	assert.Zero(t, acknowledged, "a write was acknowledged before its sync")
}

// A log that can't be synced ends the process: the write isn't acknowledged,
// and nothing is left waiting.
func TestBackend_LogFailureStopsTheProcess(t *testing.T) {
	if os.Getenv(childEnv) != "" {
		ctx := context.Background()
		var failing atomic.Bool
		b := openFS(t, logSyncFS{vfs.NewMem(), func() error {
			if failing.Load() {
				return errors.New("injected failure")
			}
			return nil
		}})
		put(t, b, "k", "stored")
		failing.Store(true)
		err := b.Put(ctx, &physical.Entry{Key: "k", Value: []byte("lost")})
		fmt.Println("the write returned:", err)
		return
	}

	out, err := runChild(t, "unused")
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, out)
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, out, "the pebbledb storage can't be written to; stopping")
	assert.Contains(t, out, "injected failure")
	assert.NotContains(t, out, "the write returned")
}

// Values belong to whoever holds them: changing one changes nothing stored.
func TestBackend_ValuesAreCopied(t *testing.T) {
	ctx := context.Background()
	b := openPath(t, inMemoryPath)
	txn := begin(t, b)
	defer txn.Rollback(ctx) //nolint:errcheck

	for name, storage := range map[string]physical.Backend{"direct": b, "transaction": txn} {
		value := []byte("value")
		require.NoError(t, storage.Put(ctx, &physical.Entry{Key: name, Value: value}))
		value[0] = 'X'
		entry, err := storage.Get(ctx, name)
		require.NoError(t, err)
		require.Equal(t, "value", string(entry.Value), name)
		entry.Value[0] = 'X'
		assert.Equal(t, "value", get(t, storage, name), name)

		// An empty value is one, not a deletion.
		require.NoError(t, storage.Put(ctx, &physical.Entry{Key: name}))
		assert.Equal(t, "", get(t, storage, name), name)
	}
}

func TestBackend_SizeCap(t *testing.T) {
	ctx := context.Background()
	b := openPath(t, inMemoryPath)
	half := make([]byte, maxWriteBytes/2)

	err := b.Put(ctx, &physical.Entry{Key: "k", Value: make([]byte, maxWriteBytes)})
	require.EqualError(t, err, physical.ErrValueTooLarge)

	txn := begin(t, b)
	err = txn.Put(ctx, &physical.Entry{Key: "k", Value: make([]byte, maxWriteBytes)})
	require.EqualError(t, err, physical.ErrValueTooLarge)
	// The same key counts once, however often it is written.
	for range 3 {
		require.NoError(t, txn.Put(ctx, &physical.Entry{Key: "a", Value: half}))
	}
	assert.Len(t, txn.(*Transaction).log, 1)
	require.ErrorIs(t, txn.Put(ctx, &physical.Entry{Key: "b", Value: half}), ErrTransactionTooLarge)
	assert.Equal(t, "<none>", get(t, txn, "b"))
	put(t, txn, "c", "small")
	require.NoError(t, txn.Commit(ctx))
	assert.Equal(t, []string{"a", "c"}, names(t, b, page{}))
}

// Lists are the SDK's in-memory backend's, for any page, outside a transaction
// and in one whose writes are part of what it lists.
func TestList_MatchesInmem(t *testing.T) {
	ctx := context.Background()
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewPCG(seed, 0))

	// Few names, around the slash in byte order, so that they collide.
	segments := []string{"a", "a-", "a.", "a0", "aa", "b", "\xff", "\xff\xff"}
	randomKey := func() string {
		parts := make([]string, 1+rnd.IntN(3))
		for i := range parts {
			parts[i] = segments[rnd.IntN(len(segments))]
		}
		return strings.Join(parts, "/")
	}

	for range 30 {
		model, err := inmem.NewInmem(nil, log.NewNullLogger())
		require.NoError(t, err)
		b := openPath(t, inMemoryPath)

		write := func(storage physical.Backend, n int) {
			for range n {
				key := randomKey()
				if rnd.IntN(3) == 0 {
					del(t, storage, key)
					del(t, model, key)
				} else {
					put(t, storage, key, "v")
					put(t, model, key, "v")
				}
			}
		}
		compare := func(storage physical.Backend) {
			for range 100 {
				var p page
				switch rnd.IntN(4) {
				case 0:
				case 1:
					// Part of a name, or a whole key.
					p.prefix = randomKey()
				default:
					p.prefix = randomKey() + "/"
				}
				if rnd.IntN(2) == 0 {
					p.after = randomKey()
					if rnd.IntN(2) == 0 {
						p.after += "/"
					}
				}
				p.limit = rnd.IntN(6) - 1
				want, err := model.ListPage(ctx, p.prefix, p.after, p.limit)
				require.NoError(t, err)
				got := names(t, storage, p)
				require.True(t, len(want) == len(got) && (len(want) == 0 || assert.ObjectsAreEqual(want, got)),
					"%+q: want %q, got %q", p, want, got)
			}
		}

		write(b, 60)
		compare(b)
		txn := begin(t, b)
		write(txn, 40)
		compare(txn)
		require.NoError(t, txn.Commit(ctx))
		compare(b)
	}
}

// A list doesn't go through the keys of the folders it returns.
func TestList_SkipsWhatFoldersHold(t *testing.T) {
	ctx := context.Background()
	b := openPath(t, inMemoryPath)
	txn := begin(t, b)
	for folder := range 3 {
		for key := range 2000 {
			put(t, txn, fmt.Sprintf("%d/%d", folder, key), "v")
		}
	}
	require.NoError(t, txn.Commit(ctx))

	iter, err := b.db.NewIter(nil)
	require.NoError(t, err)
	defer iter.Close() //nolint:errcheck
	got, err := listIter(ctx, iter, nil, page{})
	require.NoError(t, err)
	assert.Equal(t, []string{"0/", "1/", "2/"}, got)
	stats := iter.Stats()
	assert.Less(t, stats.ForwardStepCount[0]+stats.ForwardSeekCount[0], 20)
}

// A commit fails when what the transaction saw has changed, and only then.
func TestTransaction_Conflicts(t *testing.T) {
	ctx := context.Background()
	type step = func(t *testing.T, b physical.Backend)
	doPut := func(key, value string) step {
		return func(t *testing.T, b physical.Backend) { put(t, b, key, value) }
	}
	doDelete := func(key string) step {
		return func(t *testing.T, b physical.Backend) { del(t, b, key) }
	}
	doGet := func(key string) step { return func(t *testing.T, b physical.Backend) { get(t, b, key) } }
	doList := func(p page) step { return func(t *testing.T, b physical.Backend) { names(t, b, p) } }
	all := func(steps ...step) step {
		return func(t *testing.T, b physical.Backend) {
			for _, s := range steps {
				s(t, b)
			}
		}
	}

	for name, tc := range map[string]struct {
		txn, outside step
		conflict     bool
	}{
		"a key it read changed":                 {doGet("d/a"), doPut("d/a", "2"), true},
		"a key it read is gone":                 {doGet("d/a"), doDelete("d/a"), true},
		"a key it missed appeared":              {doGet("d/new"), doPut("d/new", "2"), true},
		"a key it missed appeared, empty":       {doGet("d/new"), doPut("d/new", ""), true},
		"a key it wrote changed":                {doPut("d/a", "3"), doPut("d/a", "2"), true},
		"a key it deleted changed":              {doDelete("d/a"), doPut("d/a", "2"), true},
		"a key it read was rewritten as it was": {doGet("d/a"), doPut("d/a", "1"), false},
		"a key it read changed and back":        {doGet("d/a"), all(doPut("d/a", "2"), doPut("d/a", "1")), false},
		"another key changed":                   {doGet("d/a"), doPut("d/b", "2"), false},
		"its list gained a key":                 {doList(page{prefix: "d/"}), doPut("d/new", "2"), true},
		"its list lost a key":                   {doList(page{prefix: "d/"}), doDelete("d/a"), true},
		"its list gained a folder":              {doList(page{prefix: "d/"}), doPut("d/new/deep/k", "2"), true},
		"its root list gained a folder":         {doList(page{}), doPut("new/deep/k", "2"), true},
		"its root list lost a folder":           {doList(page{}), doDelete("e/only"), true},
		"a folder it listed gained a key":       {doList(page{}), doPut("d/new", "2"), false},
		"a value changed under its list":        {doList(page{prefix: "d/"}), doPut("d/a", "2"), false},
		"a key appeared past its page":          {doList(page{prefix: "d/", limit: 1}), doPut("d/new", "2"), false},
		"a key appeared before its page":        {doList(page{prefix: "d/", after: "a"}), doPut("d/0", "2"), false},
		"its page gained a key":                 {doList(page{prefix: "d/", limit: 1}), doPut("d/0", "2"), true},
		"its write then list, another key": {
			all(doPut("d/mine", "1"), doList(page{prefix: "d/"})), doPut("d/new", "2"), true,
		},
		"its list, then its own write": {
			all(doList(page{prefix: "d/"}), doPut("d/mine", "1")), doPut("other", "2"), false,
		},
		"a folder it had added gained a key": {
			all(doPut("f/mine", "1"), doList(page{})), doPut("f/theirs", "2"), false,
		},
		"a folder it added after its list appeared": {
			all(doList(page{}), doPut("f/mine", "1")), doPut("f/theirs", "2"), true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := openPath(t, inMemoryPath)
			for _, key := range []string{"d/a", "d/b", "e/only"} {
				put(t, b, key, "1")
			}
			txn := begin(t, b)
			readOnly, err := b.BeginReadOnlyTx(ctx)
			require.NoError(t, err)
			put(t, txn, "written", "1")
			tc.txn(t, txn)
			tc.outside(t, b)

			err = txn.Commit(ctx)
			if tc.conflict {
				require.ErrorIs(t, err, physical.ErrTransactionCommitFailure)
				assert.Equal(t, "<none>", get(t, b, "written"))
			} else {
				require.NoError(t, err)
				assert.Equal(t, "1", get(t, b, "written"))
			}

			// Without a write, what was read may have changed.
			assert.Equal(t, "1", get(t, readOnly, "d/a"))
			require.NoError(t, readOnly.Commit(ctx))
		})
	}
}

// A writable transaction that wrote nothing commits, whatever changed.
func TestTransaction_CommitWithoutWrites(t *testing.T) {
	b := openPath(t, inMemoryPath)
	txn := begin(t, b)
	assert.Equal(t, "<none>", get(t, txn, "k"))
	put(t, b, "k", "1")
	require.NoError(t, txn.Commit(context.Background()))
}

func TestTransaction_UseAfterItEnds(t *testing.T) {
	ctx := context.Background()
	b := openPath(t, inMemoryPath)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	for name, end := range map[string]func(txn physical.Transaction) error{
		"commit":   func(txn physical.Transaction) error { return txn.Commit(ctx) },
		"rollback": func(txn physical.Transaction) error { return txn.Rollback(cancelled) },
		"cancelled commit": func(txn physical.Transaction) error {
			if err := txn.Commit(cancelled); !errors.Is(err, context.Canceled) {
				return fmt.Errorf("got %v", err)
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			txn := begin(t, b)
			put(t, txn, name, "v")
			require.NoError(t, end(txn))
			_, err := txn.Get(ctx, "k")
			assert.ErrorIs(t, err, physical.ErrTransactionAlreadyCommitted)
			_, err = txn.List(ctx, "")
			assert.ErrorIs(t, err, physical.ErrTransactionAlreadyCommitted)
			_, err = txn.ListPage(ctx, "", "", 1)
			assert.ErrorIs(t, err, physical.ErrTransactionAlreadyCommitted)
			for _, err := range []error{
				txn.Put(ctx, &physical.Entry{Key: "k"}), txn.Delete(ctx, "k"), txn.Commit(ctx), txn.Rollback(ctx),
			} {
				assert.ErrorIs(t, err, physical.ErrTransactionAlreadyCommitted)
			}
		})
	}
	assert.Equal(t, []string{"commit"}, names(t, b, page{}))

	readOnly, err := b.BeginReadOnlyTx(ctx)
	require.NoError(t, err)
	assert.ErrorIs(t, readOnly.Delete(ctx, "k"), physical.ErrTransactionReadOnly)
	require.NoError(t, readOnly.Commit(ctx))
	assert.ErrorIs(t, readOnly.Put(ctx, &physical.Entry{Key: "k"}), physical.ErrTransactionReadOnly)
	assert.Empty(t, b.openSnapshots())
}

// The snapshot of a transaction that was dropped is closed, and the log says
// so.
func TestTransaction_Abandoned(t *testing.T) {
	var out lockedBuffer
	b, err := open("", vfs.NewMem(), log.New(&log.LoggerOptions{Output: &out}))
	require.NoError(t, err)
	defer b.Close() //nolint:errcheck

	func() { put(t, begin(t, b), "k", "v") }()
	require.Eventually(t, func() bool {
		runtime.GC()
		return len(b.openSnapshots()) == 0
	}, time.Minute, time.Millisecond)
	assert.Contains(t, out.String(), "neither committed nor rolled back")
	assert.Equal(t, "<none>", get(t, b, "k"))
}

// Close ends the open transactions, and may be called again. What comes after
// it is refused.
func TestBackend_Close(t *testing.T) {
	ctx := context.Background()
	b := openPath(t, t.TempDir())
	txn := begin(t, b)
	put(t, txn, "k", "v")
	require.NoError(t, b.Close())
	require.NoError(t, b.Close())

	_, err := b.Get(ctx, "k")
	assert.ErrorIs(t, err, ErrClosed)
	_, err = b.List(ctx, "")
	assert.ErrorIs(t, err, ErrClosed)
	opened, err := b.BeginTx(ctx)
	assert.ErrorIs(t, err, ErrClosed)
	assert.True(t, opened == nil)
	for _, err := range []error{
		b.Put(ctx, &physical.Entry{Key: "k"}), b.Delete(ctx, "k"), txn.Commit(ctx), txn.Rollback(ctx),
	} {
		assert.ErrorIs(t, err, ErrClosed)
	}
}

// Operations under way when Close is called end, or are refused.
func TestBackend_CloseDuringOperations(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		b := openPath(t, inMemoryPath)
		var group sync.WaitGroup
		started := make(chan struct{}, 8)
		for i := range 8 {
			group.Go(func() {
				key := fmt.Sprintf("k-%d", i)
				for n := 0; ; n++ {
					err := func() error {
						txn, err := b.BeginTx(ctx)
						if err != nil {
							return err
						}
						defer txn.Rollback(ctx) //nolint:errcheck
						if _, err := txn.List(ctx, key); err != nil {
							return err
						}
						if err := txn.Put(ctx, &physical.Entry{Key: key}); err != nil {
							return err
						}
						if err := txn.Commit(ctx); err != nil {
							return err
						}
						return b.Delete(ctx, key)
					}()
					if n == 0 {
						started <- struct{}{}
					}
					if err != nil {
						assert.ErrorIs(t, err, ErrClosed)
						return
					}
				}
			})
		}
		<-started
		assert.NoError(t, b.Close())
		group.Wait()
	}
}

// lockedBuffer is a buffer that can be read while it is written to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
