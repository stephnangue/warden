// Package crosstest runs the same random operations on two storages, which
// must give the same results.
package crosstest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
)

const (
	// SeedEnv replays the run that logged the seed it holds.
	SeedEnv = "WARDEN_CROSSTEST_SEED"
	// OpsEnv is how many operations a run has.
	OpsEnv = "WARDEN_CROSSTEST_OPS"

	defaultOps      = 1000
	defaultShortOps = 200

	// shownOps is how many of the last operations a failure shows.
	shownOps = 20
)

// Store is a storage of any layer, as the operations see it.
type Store interface {
	// Get returns a value, and whether there is one.
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
	ListPage(ctx context.Context, prefix, after string, limit int) ([]string, error)
}

// FromPhysical makes a Store of a physical storage, or of one of its
// transactions.
func FromPhysical(b physical.Backend) Store { return physicalStore{b} }

type physicalStore struct{ physical.Backend }

func (s physicalStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	entry, err := s.Backend.Get(ctx, key)
	if err != nil || entry == nil {
		return nil, false, err
	}
	if entry.Key != key {
		return nil, false, fmt.Errorf("asked for key %q, got %q", key, entry.Key)
	}
	return entry.Value, true, nil
}

func (s physicalStore) Put(ctx context.Context, key string, value []byte) error {
	return s.Backend.Put(ctx, &physical.Entry{Key: key, Value: value})
}

// Op is an operation on a Store.
type Op struct {
	Kind OpKind
	// Key is the prefix of a list.
	Key   string
	Value string
	After string
	Limit int
}

// OpKind is which of a Store's methods an Op calls.
type OpKind int

const (
	OpGet OpKind = iota
	OpList
	OpListPage
	OpPut
	OpDelete
)

// Writes reports whether the operation changes what is stored.
func (o Op) Writes() bool { return o.Kind == OpPut || o.Kind == OpDelete }

func (o Op) String() string {
	switch o.Kind {
	case OpGet:
		return fmt.Sprintf("get %q", o.Key)
	case OpList:
		return fmt.Sprintf("list %q", o.Key)
	case OpListPage:
		return fmt.Sprintf("list %q after %q limit %d", o.Key, o.After, o.Limit)
	case OpPut:
		return fmt.Sprintf("put %q = %q", o.Key, o.Value)
	case OpDelete:
		return fmt.Sprintf("delete %q", o.Key)
	}
	return "unknown"
}

// run returns what the operation gives on s, in a form that can be compared.
// An empty list and a nil one are the same.
func (o Op) run(ctx context.Context, s Store) (string, error) {
	switch o.Kind {
	case OpGet:
		value, found, err := s.Get(ctx, o.Key)
		if err != nil || !found {
			return "none", err
		}
		return fmt.Sprintf("%q", value), nil
	case OpList:
		names, err := s.List(ctx, o.Key)
		return fmt.Sprintf("%q", names), err
	case OpListPage:
		names, err := s.ListPage(ctx, o.Key, o.After, o.Limit)
		return fmt.Sprintf("%q", names), err
	case OpPut:
		return "", s.Put(ctx, o.Key, []byte(o.Value))
	case OpDelete:
		return "", s.Delete(ctx, o.Key)
	}
	return "", fmt.Errorf("unknown operation %d", o.Kind)
}

// NewRand returns a generator whose seed is logged with how to replay the run.
func NewRand(t testing.TB) *rand.Rand {
	t.Helper()

	seed := rand.Uint64()
	if raw := os.Getenv(SeedEnv); raw != "" {
		var err error
		if seed, err = strconv.ParseUint(raw, 10, 64); err != nil {
			t.Fatalf("%s: %v", SeedEnv, err)
		}
	}
	t.Logf("replay with %s=%d %s=%d go test -run '^%s$'", SeedEnv, seed, OpsEnv, OpCount(t), t.Name())
	return rand.New(rand.NewPCG(seed, 0))
}

// OpCount returns how many operations a run has.
func OpCount(t testing.TB) int {
	t.Helper()

	if raw := os.Getenv(OpsEnv); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			t.Fatalf("%s must be a positive number, not %q", OpsEnv, raw)
		}
		return n
	}
	if testing.Short() {
		return defaultShortOps
	}
	return defaultOps
}

// segments are what keys are made of: few, so that operations meet, with
// characters that sort around the slash and one that SQL patterns give a
// meaning to.
var segments = []string{"a", "a-", "a_b", "axb", "a0", "b", "c"}

// RandomKey returns a key, which any storage takes: printable, and without an
// empty segment.
func RandomKey(rnd *rand.Rand) string {
	parts := make([]string, 1+rnd.IntN(3))
	for i := range parts {
		parts[i] = segments[rnd.IntN(len(segments))]
	}
	return strings.Join(parts, "/")
}

// RandomOp returns an operation that any storage supports. A list's prefix is
// empty or ends with a slash: storages differ on others, which core never
// asks for.
func RandomOp(rnd *rand.Rand) Op {
	op := Op{Key: RandomKey(rnd)}
	switch n := rnd.IntN(10); {
	case n < 4:
		op.Kind = OpPut
		// A value may be empty, or the one that is already there.
		op.Value = strings.Repeat("v", rnd.IntN(4))
	case n < 6:
		op.Kind = OpDelete
	case n < 8:
		op.Kind = OpGet
	case n < 9:
		op.Kind = OpList
	default:
		op.Kind = OpListPage
		op.Limit = rnd.IntN(6) - 1
		if rnd.IntN(3) > 0 {
			op.After = segments[rnd.IntN(len(segments))]
			if rnd.IntN(2) == 0 {
				op.After += "/"
			}
		}
	}

	if op.Kind == OpList || op.Kind == OpListPage {
		if i := strings.LastIndexByte(op.Key, '/'); i >= 0 {
			op.Key = op.Key[:i+1]
		} else {
			op.Key = ""
		}
	}
	return op
}

// RandomOps returns as many operations as a run has.
func RandomOps(t testing.TB, rnd *rand.Rand) []Op {
	t.Helper()

	ops := make([]Op, OpCount(t))
	for i := range ops {
		ops[i] = RandomOp(rnd)
	}
	return ops
}

// Compare runs ops on both storages, which hold the same data, and fails the
// test at the first that gives another result than the reference does.
func Compare(t testing.TB, reference, tested Store, ops []Op) {
	t.Helper()

	for i, op := range ops {
		want, err := op.run(t.Context(), reference)
		if err != nil {
			t.Fatalf("operation %d, %s, failed on the reference: %v", i, op, err)
		}
		got, err := op.run(t.Context(), tested)
		if err != nil || got != want {
			var last strings.Builder
			for j := max(0, i-shownOps+1); j <= i; j++ {
				fmt.Fprintf(&last, "\n%5d  %s", j, ops[j])
			}
			t.Fatalf("operation %d, %s: want %s, got %s, error %v; the last operations:%s", i, op, want, got, err, &last)
		}
	}
}

// CompareContents fails the test unless both storages hold the same data.
func CompareContents(t testing.TB, reference, tested Store) {
	t.Helper()

	want, got := contents(t, reference, ""), contents(t, tested, "")
	if !slices.Equal(want, got) {
		t.Fatalf("the contents differ:\nwant %q\ngot  %q", want, got)
	}
}

// contents returns the keys under prefix, each with its value.
func contents(t testing.TB, s Store, prefix string) []string {
	t.Helper()

	names, err := s.List(t.Context(), prefix)
	if err != nil {
		t.Fatalf("list %q: %v", prefix, err)
	}
	var all []string
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			all = append(all, contents(t, s, prefix+name)...)
			continue
		}
		value, found, err := s.Get(t.Context(), prefix+name)
		if err != nil || !found {
			t.Fatalf("get %q, which is listed: found %v, error %v", prefix+name, found, err)
		}
		all = append(all, prefix+name+"="+string(value))
	}
	return all
}
