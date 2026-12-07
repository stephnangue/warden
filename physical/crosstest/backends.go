package crosstest

import (
	"io"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"

	"github.com/stephnangue/warden/logger"
	phy "github.com/stephnangue/warden/physical"
	"github.com/stephnangue/warden/physical/pebbledb"
	"github.com/stephnangue/warden/physical/postgresql/pgtest"
)

// Backend is a storage to test.
type Backend struct {
	Name string
	// Open returns an empty storage, closed when the test ends. It skips the
	// test when what the storage needs isn't there.
	Open func(t testing.TB) physical.Backend
	// Slow marks a storage that syncs each write to a disk.
	Slow bool
	// OwnRules marks a storage that doesn't refuse the commits the others do.
	// It waits for another transaction's write, can fail a write rather than
	// the commit, and lets two transactions each change what the other read.
	OwnRules bool
}

// Backends are the storages with transactions.
var Backends = []Backend{
	{Name: "inmem", Open: func(t testing.TB) physical.Backend { return NewTxReference(t) }},
	{Name: "pebbledb", Open: func(t testing.TB) physical.Backend { return openPebble(t, ":memory:") }},
	{Name: "pebbledb-disk", Open: func(t testing.TB) physical.Backend { return openPebble(t, t.TempDir()) }, Slow: true},
	{Name: "postgres", Open: func(t testing.TB) physical.Backend { return pgtest.NewBackend(t, nil) }, OwnRules: true},
}

// NewReference returns the storage the others are compared to: the simplest,
// without transactions.
func NewReference(t testing.TB) physical.Backend {
	t.Helper()
	return newInmem(t, map[string]string{"disable_transactions": "true"})
}

// NewTxReference returns the storage whose transactions the others' are
// compared to.
func NewTxReference(t testing.TB) physical.TransactionalBackend {
	t.Helper()
	return newInmem(t, nil).(physical.TransactionalBackend)
}

func newInmem(t testing.TB, conf map[string]string) physical.Backend {
	t.Helper()

	b, err := inmem.NewInmem(conf, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func openPebble(t testing.TB, path string) physical.Backend {
	t.Helper()

	b, err := pebbledb.NewBackend(map[string]string{"path": path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.(io.Closer).Close(); err != nil {
			t.Errorf("close the storage: %v", err)
		}
	})
	return b
}

// Layers is what core puts on a storage. Both are optional there.
type Layers struct {
	Name            string
	Cache, Encoding bool
}

// AllLayers are the ways core stacks them.
var AllLayers = []Layers{
	{Name: "plain"},
	{Name: "cache", Cache: true},
	{Name: "encoding", Encoding: true},
	{Name: "cache+encoding", Cache: true, Encoding: true},
}

// Wrap puts the layers on b, in core's order.
func (l Layers) Wrap(t testing.TB, b physical.Backend) physical.Backend {
	t.Helper()

	if l.Cache {
		gated, _ := logger.NewGatedLogger(&logger.Config{Level: logger.ErrorLevel, Outputs: []io.Writer{io.Discard}}, logger.GatedWriterConfig{})
		cache := phy.NewCache(b, 0, gated, nil)
		// It starts disabled, and would only pass the operations on.
		cache.SetEnabled(true)
		b = cache
	}
	if l.Encoding {
		b = physical.NewStorageEncoding(b)
	}
	return b
}
