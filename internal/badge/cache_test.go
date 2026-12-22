package badge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/logger"
)

// issuer hands out token-1, token-2 and so on, each for lifetime, taking
// delay for each and failing with err while it is set.
type issuer struct {
	mu       sync.Mutex
	calls    int
	lifetime time.Duration
	delay    time.Duration
	err      error
	released []string
}

func (i *issuer) fetch(context.Context) (string, time.Duration, error) {
	i.mu.Lock()
	i.calls++
	token, lifetime, delay, err := fmt.Sprintf("token-%d", i.calls), i.lifetime, i.delay, i.err
	i.mu.Unlock()
	time.Sleep(delay)
	return token, lifetime, err
}

func (i *issuer) release(token string, refused bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if refused {
		token += " refused"
	}
	i.released = append(i.released, token)
}

func (i *issuer) set(delay time.Duration, err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.delay, i.err = delay, err
}

func (i *issuer) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.calls
}

func mustGet(t *testing.T, c *Cache[string]) string {
	t.Helper()
	token, err := c.Get(t.Context())
	require.NoError(t, err)
	return token
}

// One value serves every reader until a third of its life is left. The first
// reader from then on starts the next fetch, and none waits for it.
func TestCache_FetchesAheadOfExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour}
		c := NewCache("b", nil, i.fetch, i.release)
		assert.Equal(t, "token-1", mustGet(t, c))
		time.Sleep(40*time.Minute - time.Second)
		assert.Equal(t, "token-1", mustGet(t, c))
		synctest.Wait()
		assert.Equal(t, 1, i.count())

		i.set(5*time.Second, nil)
		time.Sleep(time.Second)
		before := time.Now()
		for range 50 {
			assert.Equal(t, "token-1", mustGet(t, c))
		}
		assert.Equal(t, before, time.Now(), "no reader waits")
		time.Sleep(6 * time.Second)
		assert.Equal(t, "token-2", mustGet(t, c))
		assert.Equal(t, 2, i.count(), "one fetch for every reader")
		assert.Empty(t, i.released, "a reader may still use the value replaced")

		// Nothing reads it: nothing is fetched.
		time.Sleep(24 * time.Hour)
		assert.Equal(t, 2, i.count())
		assert.Equal(t, "token-3", mustGet(t, c))
	})
}

// With no valid value every reader waits on the same fetch, each on its own
// context.
func TestCache_ReadersShareAFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour, delay: 2 * time.Second}
		c := NewCache("b", nil, i.fetch, nil)

		hurried, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() {
			_, err := c.Get(hurried)
			assert.ErrorIs(t, err, context.DeadlineExceeded)
		})
		synctest.Wait()
		for range 20 {
			wg.Go(func() { assert.Equal(t, "token-1", mustGet(t, c)) })
		}
		wg.Wait()
		assert.Equal(t, 1, i.count())
	})
}

// A value stops being served before it expires: 10 s, or less when it is
// short-lived, so that one is still served and fetched ahead.
func TestCache_StopsServingBeforeExpiry(t *testing.T) {
	for lifetime, served := range map[time.Duration]time.Duration{
		time.Hour:        time.Hour - 10*time.Second,
		time.Minute:      50 * time.Second,
		12 * time.Second: 10 * time.Second,
	} {
		synctest.Test(t, func(t *testing.T) {
			i := &issuer{lifetime: lifetime}
			c := NewCache("b", nil, i.fetch, nil)
			mustGet(t, c)
			i.set(0, errors.New("down"))
			time.Sleep(served - time.Millisecond)
			assert.Equal(t, "token-1", mustGet(t, c), lifetime)
			time.Sleep(2 * time.Second)
			_, err := c.Get(t.Context())
			assert.EqualError(t, err, "down", lifetime)
		})
	}
}

// The lifetime counts from when the value was asked for, not from when it
// arrived.
func TestCache_LifetimeCountsFromTheRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Minute, delay: 14 * time.Second}
		c := NewCache("b", nil, i.fetch, nil)
		mustGet(t, c)
		i.set(0, nil)
		time.Sleep(36 * time.Second) // 50 s after the request
		assert.Equal(t, "token-2", mustGet(t, c))
	})
}

func TestCache_NoLifetimeIsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCache("b", nil, (&issuer{}).fetch, nil)
		_, err := c.Get(t.Context())
		assert.EqualError(t, err, "what was obtained has no lifetime")
	})
}

// A failed fetch keeps the current value, and the next one waits: about 1, 2,
// 4, 8, 16, then 30 s apart.
func TestCache_FailureKeepsTheValueAndBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts []time.Time
		i := &issuer{lifetime: time.Hour}
		c := NewCache("b", nil, func(ctx context.Context) (string, time.Duration, error) {
			attempts = append(attempts, time.Now())
			return i.fetch(ctx)
		}, nil)
		mustGet(t, c)
		i.set(0, errors.New("down"))
		time.Sleep(40 * time.Minute)
		for range 1500 { // 150 s, a read every 100 ms
			assert.Equal(t, "token-1", mustGet(t, c))
			synctest.Wait()
			time.Sleep(100 * time.Millisecond)
		}
		require.GreaterOrEqual(t, len(attempts), 8)
		for n, want := range []time.Duration{1, 2, 4, 8, 16, 30} {
			want *= time.Second
			gap := attempts[n+2].Sub(attempts[n+1])
			assert.GreaterOrEqual(t, gap, want, "after failure %d", n+1)
			assert.LessOrEqual(t, gap, want*6/5+100*time.Millisecond, "after failure %d", n+1)
		}

		// One that works ends the streak.
		i.set(0, nil)
		time.Sleep(36 * time.Second)
		mustGet(t, c)
		synctest.Wait()
		assert.NotEqual(t, "token-1", mustGet(t, c))
		assert.Nil(t, c.failed.Load())
	})
}

// With no value left, readers are given the last failure, and the service is
// asked at most once a second: often enough to use it as soon as it is back.
func TestCache_FailureWithNoValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour, err: errors.New("down")}
		c := NewCache("b", nil, i.fetch, nil)
		for range 600 { // a minute, ten reads a second
			_, err := c.Get(t.Context())
			assert.EqualError(t, err, "down")
			time.Sleep(100 * time.Millisecond)
		}
		assert.Equal(t, 60, i.count())

		i.set(0, nil)
		time.Sleep(time.Second)
		assert.Equal(t, "token-61", mustGet(t, c))
	})
}

// A panic counts as a failure: its readers get an error, and the next fetch
// waits as after any other.
func TestCache_PanicIsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		c := NewCache("b", nil, func(context.Context) (string, time.Duration, error) {
			calls++
			panic("bug")
		}, nil)
		for range 3 {
			_, err := c.Get(t.Context())
			assert.ErrorIs(t, err, flight.ErrPanicked)
		}
		assert.Equal(t, 1, calls)
	})
}

// A fetch is bounded, though no reader's context bounds it.
func TestCache_FetchIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		c := NewCache("b", nil, func(ctx context.Context) (string, time.Duration, error) {
			<-ctx.Done()
			return "", 0, ctx.Err()
		}, nil)
		_, err := c.Get(context.Background())
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, fetchTimeout, time.Since(start))
	})
}

// A value the service refuses is replaced once for all who report it, and not
// at all when it was just obtained.
func TestCache_Refused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour, delay: time.Second}
		c := NewCache("b", nil, i.fetch, i.release)
		first := mustGet(t, c)
		time.Sleep(time.Minute)

		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				token, err := c.Refused(t.Context(), first)
				assert.NoError(t, err)
				assert.Equal(t, "token-2", token)
			})
		}
		wg.Wait()
		assert.Equal(t, 2, i.count())
		late, err := c.Refused(t.Context(), first)
		require.NoError(t, err)
		assert.Equal(t, "token-2", late, "already replaced")

		// The service refuses the new one too: it is given back, so its reader
		// knows there is no better, and no fetch per call follows.
		time.Sleep(2 * time.Second)
		for range 10 {
			same, err := c.Refused(t.Context(), "token-2")
			require.NoError(t, err)
			assert.Equal(t, "token-2", same)
		}
		assert.Equal(t, 2, i.count())
		time.Sleep(refusalFloor)
		next, err := c.Refused(t.Context(), "token-2")
		require.NoError(t, err)
		assert.Equal(t, "token-3", next)
		synctest.Wait()
		assert.Equal(t, []string{"token-1 refused", "token-2 refused"}, i.released, "each one replaced, once")

		i.set(0, errors.New("down"))
		time.Sleep(time.Minute)
		_, err = c.Refused(t.Context(), "token-3")
		assert.EqualError(t, err, "down")
		synctest.Wait()
		assert.Len(t, i.released, 2, "nothing replaces it")
		c.Forget()
		assert.Equal(t, "token-3", i.released[2])
	})
}

// A reader that found no valid value, and asks once another's fetch is over,
// gets what that one obtained.
func TestCache_LateReaderGetsTheNewValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour}
		c := NewCache("b", nil, i.fetch, nil)
		seen := c.current.Load()
		mustGet(t, c)
		token, err := c.replace(t.Context(), seen)
		require.NoError(t, err)
		assert.Equal(t, "token-1", token)
		assert.Equal(t, 1, i.count())
	})
}

// Forget releases the value, and the cache can be used again.
func TestCache_Forget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour}
		c := NewCache("b", nil, i.fetch, i.release)
		c.Forget()
		assert.Empty(t, i.released, "nothing was held")
		mustGet(t, c)
		c.Forget()
		assert.Equal(t, []string{"token-1"}, i.released)
		assert.Equal(t, "token-2", mustGet(t, c))

		// A failure is forgotten too: the next reader asks at once.
		c.Forget()
		i.set(0, errors.New("down"))
		_, err := c.Get(t.Context())
		require.Error(t, err)
		i.set(0, nil)
		c.Forget()
		assert.Equal(t, "token-4", mustGet(t, c))

		// One no longer served can still be released, until it expires.
		time.Sleep(time.Hour - time.Second)
		c.Forget()
		assert.Equal(t, []string{"token-1", "token-2", "token-4"}, i.released)
		mustGet(t, c)
		time.Sleep(time.Hour)
		c.Forget()
		assert.Len(t, i.released, 3)
	})
}

// What a fetch in flight obtains after Forget is released, not stored, and a
// reader that comes after Forget doesn't wait on it.
func TestCache_ForgetDuringAFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour, delay: 5 * time.Second}
		c := NewCache("b", nil, i.fetch, i.release)
		var wg sync.WaitGroup
		wg.Go(func() {
			_, err := c.Get(t.Context())
			assert.ErrorIs(t, err, ErrForgotten)
		})
		synctest.Wait()
		c.Forget()
		i.set(0, nil)
		start := time.Now()
		assert.Equal(t, "token-2", mustGet(t, c))
		assert.Zero(t, time.Since(start))
		wg.Wait()
		assert.Equal(t, []string{"token-1"}, i.released)
		assert.Equal(t, "token-2", mustGet(t, c))
	})
}

// A refresh that Forget overtakes before it begins fetches nothing: a node
// that stepped down signs in no more.
func TestCache_ForgetBeforeARefreshBegins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &issuer{lifetime: time.Hour}
		c := NewCache("b", nil, i.fetch, i.release)
		mustGet(t, c)
		time.Sleep(45 * time.Minute)
		e := c.current.Load()
		c.Forget()
		c.refresh(e, time.Now())
		synctest.Wait()
		assert.Equal(t, 1, i.count())
		assert.Nil(t, c.current.Load())
		assert.Nil(t, c.failed.Load())
	})
}

// One warning per streak while the value held is valid, one error once it
// isn't, and a line when the streak ends.
func TestCache_LogsOncePerStreak(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.InfoLevel, Format: logger.JSONFormat, Outputs: []io.Writer{&out}},
			logger.GatedWriterConfig{Underlying: &out, InitialState: logger.GateOpen})
		i := &issuer{lifetime: time.Hour}
		c := NewCache("warden-seal", log, i.fetch, nil)
		mustGet(t, c)
		i.set(0, errors.New("down"))
		time.Sleep(40 * time.Minute)
		read := func(d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(time.Second) {
				_, _ = c.Get(t.Context())
				synctest.Wait()
			}
		}
		const warned, lost, back = "sign-in failed; the current credential is used until it expires",
			"sign-in failed, and no valid credential is left", "signed in again after failing"
		read(10 * time.Minute)
		assert.Equal(t, 1, strings.Count(out.String(), warned))
		assert.NotContains(t, out.String(), lost)
		read(15 * time.Minute)
		assert.Equal(t, 1, strings.Count(out.String(), warned))
		assert.Equal(t, 1, strings.Count(out.String(), lost))
		i.set(0, nil)
		read(2 * time.Second)
		assert.Equal(t, 1, strings.Count(out.String(), back))
		assert.Contains(t, out.String(), "warden-seal")
		assert.NotContains(t, out.String(), "token-")
	})
}

// Readers, refusals and Forget at once, in real time, for the race detector. A
// reader gets a value or ErrForgotten, and nothing is held after the last
// Forget.
func TestCache_Concurrent(t *testing.T) {
	var calls atomic.Int64
	c := NewCache("b", nil, func(context.Context) (int64, time.Duration, error) {
		return calls.Add(1), 3 * time.Millisecond, nil
	}, func(int64, bool) {})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				v, err := c.Get(context.Background())
				if err != nil {
					assert.ErrorIs(t, err, ErrForgotten)
					continue
				}
				_, _ = c.Refused(context.Background(), v)
			}
		})
	}
	wg.Go(func() {
		for range 200 {
			c.Forget()
			time.Sleep(50 * time.Microsecond)
		}
	})
	wg.Wait()
	c.Forget()
	assert.Nil(t, c.current.Load())
}

func TestCache_ValidReadAllocatesNothing(t *testing.T) {
	c := NewCache("b", nil, (&issuer{lifetime: time.Hour}).fetch, nil)
	ctx := context.Background()
	_, err := c.Get(ctx)
	require.NoError(t, err)
	assert.Zero(t, testing.AllocsPerRun(1000, func() { _, _ = c.Get(ctx) }))
}

func BenchmarkCacheGetValid(b *testing.B) {
	c := NewCache("b", nil, (&issuer{lifetime: time.Hour}).fetch, nil)
	ctx := context.Background()
	if _, err := c.Get(ctx); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = c.Get(ctx)
		}
	})
}

// The value is past two thirds of its life and the next one never arrives: a
// read costs what a valid one does, and one fetch runs.
func BenchmarkCacheGetRefreshDue(b *testing.B) {
	done := make(chan struct{})
	var calls atomic.Int64
	c := NewCache("b", nil, func(context.Context) (string, time.Duration, error) {
		if calls.Add(1) > 1 {
			<-done
		}
		return "token", time.Hour, nil
	}, nil)
	ctx := context.Background()
	if _, err := c.Get(ctx); err != nil {
		b.Fatal(err)
	}
	e := newEntry("token", 0, time.Now().Add(-45*time.Minute), time.Hour)
	c.current.Store(e)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = c.Get(ctx)
		}
	})
	b.StopTimer()
	close(done)
	if n := calls.Load(); n > 2 {
		b.Fatalf("%d fetches, want one refresh", n-1)
	}
}
