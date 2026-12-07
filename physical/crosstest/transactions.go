package crosstest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/physical"
)

// TxStore is a Store with transactions.
type TxStore interface {
	Store
	Begin(ctx context.Context, writable bool) (Tx, error)
}

// Tx is a transaction on a Store.
type Tx interface {
	Store
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// FromTransactional makes a TxStore of a physical storage.
func FromTransactional(b physical.TransactionalBackend) TxStore {
	return physicalTxStore{physicalStore{b}, b}
}

type physicalTxStore struct {
	physicalStore
	backend physical.TransactionalBackend
}

type physicalTx struct {
	physicalStore
	txn physical.Transaction
}

func (s physicalTxStore) Begin(ctx context.Context, writable bool) (Tx, error) {
	begin := s.backend.BeginReadOnlyTx
	if writable {
		begin = s.backend.BeginTx
	}
	txn, err := begin(ctx)
	if err != nil {
		return nil, err
	}
	return physicalTx{physicalStore{txn}, txn}, nil
}

func (t physicalTx) Commit(ctx context.Context) error   { return t.txn.Commit(ctx) }
func (t physicalTx) Rollback(ctx context.Context) error { return t.txn.Rollback(ctx) }

// Step is an operation among several transactions.
type Step struct {
	Kind StepKind
	// Tx is which transaction it is for. 0 is none: the storage itself.
	Tx int
	// Op is what a StepOp does.
	Op Op
}

// StepKind is what a Step does.
type StepKind int

const (
	StepOp StepKind = iota
	StepBegin
	StepBeginReadOnly
	StepCommit
	StepRollback
)

func (s Step) String() string {
	target := "storage"
	if s.Tx > 0 {
		target = fmt.Sprintf("tx %d", s.Tx)
	}
	switch s.Kind {
	case StepOp:
		return target + ": " + s.Op.String()
	case StepBegin:
		return target + ": begin"
	case StepBeginReadOnly:
		return target + ": begin read-only"
	case StepCommit:
		return target + ": commit"
	case StepRollback:
		return target + ": rollback"
	}
	return "unknown"
}

// RandomSteps returns as many steps as a run has, with up to maxOpen
// transactions open at once. With one, nothing else touches the storage while
// it is open, so no commit can fail.
func RandomSteps(t testing.TB, rnd *rand.Rand, maxOpen int) []Step {
	t.Helper()

	steps := make([]Step, 0, OpCount(t))
	var open []int
	for last := 0; len(steps) < cap(steps); {
		switch n := rnd.IntN(20); {
		case n < 3 && len(open) < maxOpen:
			last++
			open = append(open, last)
			kind := StepBegin
			if rnd.IntN(5) == 0 {
				kind = StepBeginReadOnly
			}
			steps = append(steps, Step{Kind: kind, Tx: last})
		case n < 6 && len(open) > 0:
			i := rnd.IntN(len(open))
			kind := StepCommit
			if rnd.IntN(5) == 0 {
				kind = StepRollback
			}
			steps = append(steps, Step{Kind: kind, Tx: open[i]})
			open = append(open[:i], open[i+1:]...)
		default:
			step := Step{Kind: StepOp, Op: RandomOp(rnd)}
			if direct := maxOpen > 1 && rnd.IntN(10) == 0; len(open) > 0 && !direct {
				step.Tx = open[rnd.IntN(len(open))]
			}
			steps = append(steps, step)
		}
	}
	return steps
}

// CompareSteps runs steps on both storages, which hold the same data, and
// fails the test at the first that gives another result than the reference
// does, a refused commit being one. It returns how many commits each result
// had.
func CompareSteps(t testing.TB, reference, tested TxStore, steps []Step) (committed, refused int) {
	t.Helper()

	wantRun, gotRun := newStepRunner(t, reference), newStepRunner(t, tested)
	for i, step := range steps {
		want, err := wantRun.run(step)
		if err != nil {
			t.Fatalf("step %d, %s, failed on the reference: %v", i, step, err)
		}
		got, err := gotRun.run(step)
		if err != nil || got != want {
			var last strings.Builder
			for j := max(0, i-shownOps+1); j <= i; j++ {
				fmt.Fprintf(&last, "\n%5d  %s", j, steps[j])
			}
			t.Fatalf("step %d, %s: want %s, got %s, error %v; the last steps:%s", i, step, want, got, err, &last)
		}

		if step.Kind == StepCommit {
			if want == resultRefused {
				refused++
			} else {
				committed++
			}
		}
	}
	wantRun.rollback()
	gotRun.rollback()
	CompareContents(t, reference, tested)
	return committed, refused
}

const (
	resultRefused  = "commit refused"
	resultReadOnly = "write refused"
)

// stepRunner runs steps on a storage, and holds the open transactions.
type stepRunner struct {
	t     testing.TB
	store TxStore
	open  map[int]Tx
}

func newStepRunner(t testing.TB, store TxStore) *stepRunner {
	r := &stepRunner{t: t, store: store, open: make(map[int]Tx)}
	// For a test that fails partway: some storages can't close otherwise.
	t.Cleanup(r.rollback)
	return r
}

// run returns the step's result. The errors that are one are part of it.
func (r *stepRunner) run(step Step) (result string, err error) {
	ctx := r.t.Context()
	switch step.Kind {
	case StepBegin, StepBeginReadOnly:
		r.open[step.Tx], err = r.store.Begin(ctx, step.Kind == StepBegin)
		return "", err
	case StepCommit:
		err = r.open[step.Tx].Commit(ctx)
		delete(r.open, step.Tx)
		if errors.Is(err, physical.ErrTransactionCommitFailure) {
			return resultRefused, nil
		}
		return "", err
	case StepRollback:
		err = r.open[step.Tx].Rollback(ctx)
		delete(r.open, step.Tx)
		return "", err
	}

	var target Store = r.store
	if step.Tx > 0 {
		target = r.open[step.Tx]
	}
	result, err = step.Op.run(ctx, target)
	if errors.Is(err, physical.ErrTransactionReadOnly) {
		return resultReadOnly, nil
	}
	return result, err
}

func (r *stepRunner) rollback() {
	for id, tx := range r.open {
		if tx != nil {
			// The test's context is cancelled by the time its cleanup runs.
			if err := tx.Rollback(context.Background()); err != nil {
				r.t.Errorf("roll back transaction %d: %v", id, err)
			}
		}
		delete(r.open, id)
	}
}
