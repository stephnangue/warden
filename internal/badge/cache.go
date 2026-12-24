package badge

import (
	"context"
	"errors"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/logger"
)

const (
	// fetchTimeout bounds one fetch, whoever waits on it.
	fetchTimeout = 15 * time.Second

	// expiryMargin is how long before it expires a value stops being served,
	// so that it doesn't expire on its way to the service.
	expiryMargin = 10 * time.Second

	// After a failure the next fetch ahead of expiry waits minRetryWait,
	// doubling to maxRetryWait. A reader left with no value asks again after
	// minRetryWait whatever the streak: a service that is back is used at once.
	minRetryWait = time.Second
	maxRetryWait = 30 * time.Second

	// refusalFloor is the age under which a refused value is not replaced: a
	// service that refuses each new value, as one whose policy is wrong does,
	// would otherwise cause a fetch per call.
	refusalFloor = 5 * time.Second
)

// ErrForgotten is what a reader waiting on a fetch gets when Forget runs
// before it ends.
var ErrForgotten = errors.New("forgotten while it was being obtained")

// Cache holds the one value a badge obtains, such as a token, and obtains the
// next one ahead of its expiry. A read of a valid value is one atomic load and
// one clock comparison: no lock and no allocation. It is safe for concurrent
// use.
//
// A value is fetched because something reads it: a cache nobody reads has no
// timer and no goroutine.
type Cache[T comparable] struct {
	name    string
	fetch   func(ctx context.Context) (T, time.Duration, error)
	release func(value T, refused bool)
	log     *logger.GatedLogger
	calls   *flight.Group[T]

	current atomic.Pointer[entry[T]]
	failed  atomic.Pointer[failure] // nil once a fetch succeeds

	// mu orders the writes of current and failed with Forget. It is never
	// held across a fetch, and no read of a valid value takes it.
	mu sync.Mutex
	// generation counts the calls of Forget. A fetch that began under an
	// earlier one stores nothing.
	generation uint64
}

// entry is a value and its times. Only refreshing and released change once it
// is stored.
type entry[T any] struct {
	value      T
	generation uint64
	obtained   time.Time
	refreshAt  time.Time
	serveUntil time.Time
	expires    time.Time

	// refreshing is true from the start of the fetch that replaces the entry,
	// and false again if that fails.
	refreshing atomic.Bool
	// released is true once the value was let go of.
	released atomic.Bool
}

func (e *entry[T]) valid(now time.Time) bool { return e != nil && now.Before(e.serveUntil) }

// failure is a streak of failed fetches, as of the last one.
type failure struct {
	err     error
	at      time.Time
	retryAt time.Time
	streak  int
	// out is whether the streak was logged as leaving no valid value.
	out bool
}

// NewCache returns a cache of what fetch obtains: a value and how long it
// lives. name says whose value it is, in logs.
//
// release, which may be nil, is given each value Forget lets go of, so that
// it can be revoked, and each one that was replaced since the service refused
// it, with refused true: the service may no longer know it. It is called with
// no lock held, once per value. A value replaced at its time is not released,
// since a reader may still be using it, nor is one that has expired.
//
// Neither the value nor anything it was obtained with may be in fetch's error,
// which is logged. log may be nil.
func NewCache[T comparable](name string, log *logger.GatedLogger, fetch func(ctx context.Context) (T, time.Duration, error), release func(value T, refused bool)) *Cache[T] {
	return &Cache[T]{
		name:    name,
		fetch:   fetch,
		release: release,
		log:     log,
		calls:   flight.New[T](name, fetchTimeout, log),
	}
}

// Get returns the value, fetching one when none is valid. Once a third of the
// value's lifetime is left, the first reader starts the fetch of the next one
// and doesn't wait for it: only a reader with no valid value waits, on the
// same fetch as every other.
func (c *Cache[T]) Get(ctx context.Context) (T, error) {
	e, now := c.current.Load(), time.Now()
	if e.valid(now) {
		if !now.Before(e.refreshAt) {
			c.refresh(e, now)
		}
		return e.value, nil
	}
	return c.replace(ctx, e)
}

// Refused reports that the service refused value before it expired, and
// returns the value to try instead. It returns value itself when there is no
// better one: value was obtained moments ago, so the next would be refused too.
func (c *Cache[T]) Refused(ctx context.Context, value T) (T, error) {
	e, now := c.current.Load(), time.Now()
	if e.valid(now) && (e.value != value || now.Sub(e.obtained) < refusalFloor) {
		return e.value, nil
	}
	next, err := c.replace(ctx, e)
	if err == nil && e != nil && e.value == value && next != value {
		// A service that refuses every value would leave one behind per floor.
		// The caller doesn't wait: it has its value.
		go c.letGo(e, true)
	}
	return next, err
}

// Forget drops the value and releases it. A fetch in flight stores nothing:
// what it obtains is released as it ends, and its readers get ErrForgotten.
// The next Get starts afresh.
func (c *Cache[T]) Forget() {
	c.mu.Lock()
	c.generation++
	e := c.current.Swap(nil)
	c.failed.Store(nil)
	c.mu.Unlock()
	if e != nil {
		c.letGo(e, false)
	}
}

// letGo releases e's value, unless it was already or has expired.
func (c *Cache[T]) letGo(e *entry[T], refused bool) {
	if c.release != nil && time.Now().Before(e.expires) && e.released.CompareAndSwap(false, true) {
		c.release(e.value, refused)
	}
}

// refresh starts the fetch of the value after e, unless one runs or the last
// one failed too recently.
func (c *Cache[T]) refresh(e *entry[T], now time.Time) {
	if f := c.failed.Load(); f != nil && now.Before(f.retryAt) {
		return
	}
	if !e.refreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		// Not the reader's context: its values are its request's. The failure
		// is kept and logged by store.
		if _, err := c.call(context.Background(), e, e.generation); err != nil {
			e.refreshing.Store(false)
		}
	}()
}

// replace waits for the value after e, the one the caller can't use.
func (c *Cache[T]) replace(ctx context.Context, e *entry[T]) (T, error) {
	c.mu.Lock()
	generation := c.generation
	c.mu.Unlock()
	return c.call(ctx, e, generation)
}

// call shares one obtain between its callers. Its key is the generation, so a
// reader that comes after Forget never waits on a fetch from before it.
func (c *Cache[T]) call(ctx context.Context, seen *entry[T], generation uint64) (T, error) {
	return c.calls.Do(ctx, strconv.FormatUint(generation, 10), func(ctx context.Context) (T, error) {
		return c.obtain(ctx, seen, generation)
	})
}

// obtain fetches a value and stores it. One runs at a time per generation.
func (c *Cache[T]) obtain(ctx context.Context, seen *entry[T], generation uint64) (T, error) {
	var zero T
	start := time.Now()

	// What was true when the caller looked may have changed since.
	c.mu.Lock()
	stale := c.generation != generation
	e, f := c.current.Load(), c.failed.Load()
	c.mu.Unlock()
	switch {
	case stale:
		return zero, ErrForgotten
	case e != seen && e.valid(start):
		return e.value, nil
	case f != nil && start.Before(f.at.Add(minRetryWait)):
		return zero, f.err
	}

	returned := false
	defer func() {
		// A panic is a failure too, or the next reader would fetch at once.
		// The group logs it and gives it to the readers as an error.
		if !returned {
			c.store(generation, nil, flight.ErrPanicked)
		}
	}()
	value, lifetime, err := c.fetch(ctx)
	returned = true
	if err == nil && lifetime <= 0 {
		// Served, it would have to be fetched again at each read.
		err = errors.New("what was obtained has no lifetime")
	}
	obtained := newEntry(value, generation, start, lifetime)
	if !c.store(generation, obtained, err) {
		if err == nil {
			c.letGo(obtained, false)
		}
		return zero, ErrForgotten
	}
	if err != nil {
		return zero, err
	}
	return value, nil
}

// store keeps what a fetch ended with: e, or err when it isn't nil. It
// returns false, and keeps nothing, when Forget ran since the fetch began.
func (c *Cache[T]) store(generation uint64, e *entry[T], err error) bool {
	c.mu.Lock()
	if c.generation != generation {
		c.mu.Unlock()
		return false
	}
	last := c.failed.Load()
	var f *failure
	if err != nil {
		f = nextFailure(last, err, time.Now(), c.current.Load())
	} else {
		c.current.Store(e)
	}
	c.failed.Store(f)
	c.mu.Unlock()
	c.logOutcome(last, f)
	return true
}

// newEntry is value's entry, its lifetime counted from start, when it was
// asked for: when the service began counting isn't known.
func newEntry[T any](value T, generation uint64, start time.Time, lifetime time.Duration) *entry[T] {
	return &entry[T]{
		value:      value,
		generation: generation,
		obtained:   start,
		refreshAt:  start.Add(lifetime - lifetime/3),
		// A short lifetime keeps half of its last third to fetch the next in.
		serveUntil: start.Add(lifetime - min(expiryMargin, lifetime/6)),
		expires:    start.Add(lifetime),
	}
}

// nextFailure is the failure that follows last, nil for none, while current is
// the entry held.
func nextFailure[T any](last *failure, err error, now time.Time, current *entry[T]) *failure {
	f := &failure{err: err, at: now, streak: 1, out: !current.valid(now)}
	if last != nil {
		f.streak = last.streak + 1
		f.out = f.out || last.out
	}
	f.retryAt = now.Add(RetryWait(f.streak))
	return f
}

// RetryWait is the wait after the streak-th failure in a row, up to a fifth
// longer at random so that nodes that failed together don't retry together.
func RetryWait(streak int) time.Duration {
	wait := maxRetryWait
	if shift := streak - 1; shift < 5 { // 1, 2, 4, 8 and 16 s
		wait = minRetryWait << shift
	}
	return wait + rand.N(wait/5)
}

// logOutcome logs a fetch that failed, once per streak while the value held is
// still valid and once more when it isn't, and the one that ends the streak.
func (c *Cache[T]) logOutcome(last, f *failure) {
	if c.log == nil {
		return
	}
	switch {
	case f == nil && last != nil:
		c.log.Info("signed in again after failing", logger.String("badge", c.name), logger.Int("failures", last.streak))
	case f == nil:
	case f.out && (last == nil || !last.out):
		c.log.Error("sign-in failed, and no valid credential is left", logger.String("badge", c.name), logger.Err(f.err))
	case !f.out && last == nil:
		c.log.Warn("sign-in failed; the current credential is used until it expires", logger.String("badge", c.name), logger.Err(f.err))
	}
}
