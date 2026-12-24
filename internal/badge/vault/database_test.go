package vaultbadge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/listener/api"
	"github.com/stephnangue/warden/logger"
)

// engine is a vault server with a database engine whose static role is
// rotated by the tests. It is a transport, so that it runs on a test's fake
// clock: no socket, and no goroutine of its own.
type engine struct {
	mu       sync.Mutex
	user     string
	password string
	rotated  time.Time
	period   time.Duration

	// delay is how long a read takes. fail, when set, is its error, and code,
	// when set, its status. refuse is the token a read is refused with.
	delay  time.Duration
	fail   error
	code   int
	refuse string

	logins   int
	reads    int
	requests []string
}

func newEngine() *engine {
	return &engine{user: "warden", password: "pw-1", rotated: time.Now(), period: 24 * time.Hour}
}

func (e *engine) set(fn func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn()
}

// rotate gives the role another password now.
func (e *engine) rotate(password string) {
	e.set(func() { e.password, e.rotated = password, time.Now() })
}

func (e *engine) readCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reads
}

func (e *engine) RoundTrip(r *http.Request) (*http.Response, error) {
	answer := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	e.mu.Lock()
	e.requests = append(e.requests, r.Method+" "+r.URL.Path)
	if strings.HasSuffix(r.URL.Path, "/login") {
		defer e.mu.Unlock()
		e.logins++
		return answer(200, fmt.Sprintf(`{"auth":{"client_token":"hvs.%d","lease_duration":3600}}`, e.logins))
	}
	if r.Method != http.MethodGet {
		defer e.mu.Unlock()
		return answer(204, "")
	}
	e.reads++
	delay, fail, code := e.delay, e.fail, e.code
	if e.refuse != "" && r.Header.Get("X-Vault-Token") == e.refuse {
		code = 403
	}
	ttl := max(0, time.Until(e.rotated.Add(e.period)).Round(time.Second))
	body := fmt.Sprintf(`{"data":{"username":%q,"password":%q,"ttl":%d,"rotation_period":%d,"last_vault_rotation":%q}}`,
		e.user, e.password, int(ttl.Seconds()), int(e.period.Seconds()), e.rotated.Format(time.RFC3339Nano))
	e.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	switch {
	case fail != nil:
		return nil, fail
	case code != 0:
		return answer(code, `{"errors":["what-the-server-said"]}`)
	}
	return answer(200, body)
}

// custodianOver is a custodian whose requests to its server go through next.
func custodianOver(tb testing.TB, next http.RoundTripper, log *logger.GatedLogger) *custodian {
	tb.Helper()
	made, err := CustodianType{}.NewCustodian(map[string]string{
		"auth_method": "client_cert", "address": "https://vault.example.com:8200", "auth_mount": "cert",
		"tls_client_cert": "/tls.crt", "tls_client_key": "/tls.key",
	}, badge.Options{Log: log})
	require.NoError(tb, err)
	c := made.(*custodian)
	c.conn = &connection{http: &http.Client{Transport: next}}
	return c
}

func newDatabase(tb testing.TB, e *engine, log *logger.GatedLogger) *databaseBadge {
	tb.Helper()
	b, err := custodianOver(tb, e, log).NewBadge(badge.TypeDatabase, "warden-storage", map[string]string{"auth_role": "storage-role", "static_role": "warden"})
	require.NoError(tb, err)
	return b.(*databaseBadge)
}

func login(t *testing.T, b *databaseBadge) string {
	t.Helper()
	l, err := b.Login(t.Context())
	require.NoError(t, err)
	return l.Password
}

func refused(t *testing.T, b *databaseBadge, password string) string {
	t.Helper()
	l, err := b.LoginRefused(t.Context(), badge.Login{User: "warden", Password: password})
	require.NoError(t, err)
	return l.Password
}

// Nothing in a database badge's block can make it read another path than a
// static role's.
func TestDatabase_Attributes(t *testing.T) {
	c, err := CustodianType{}.NewCustodian(attrsFor(t, "http://127.0.0.1:1"), badge.Options{})
	require.NoError(t, err)
	for want, attrs := range map[string]map[string]string{
		"auth_role, static_role are required": nil,
		"static_role is required":             {"auth_role": "r"},
		"unknown attribute path; a database badge takes auth_role, database_mount, static_role": {"auth_role": "r", "path": "p"},
		`static_role "../creds/x": want the role's name, with no slash`:                         {"auth_role": "r", "static_role": "../creds/x"},
		`static_role "x/": want the role's name, with no slash`:                                 {"auth_role": "r", "static_role": "x/"},
		`static_role "..": want a path`:                                                         {"auth_role": "r", "static_role": ".."},
		`static_role "x?y": want a path`:                                                        {"auth_role": "r", "static_role": "x?y"},
		`database_mount "db/../sys": want a path`:                                               {"auth_role": "r", "static_role": "x", "database_mount": "db/../sys"},
		`database_mount "/db": want a path`:                                                     {"auth_role": "r", "static_role": "x", "database_mount": "/db"},
	} {
		b, err := c.NewBadge(badge.TypeDatabase, "x", attrs)
		assert.ErrorContains(t, err, want)
		assert.Nil(t, b, want)
	}

	for want, mount := range map[string]string{"database/static-creds/x": "", "team/db/static-creds/x": "team/db/"} {
		b, err := c.NewBadge(badge.TypeDatabase, "x", map[string]string{"auth_role": "r", "static_role": "x", "database_mount": mount})
		require.NoError(t, err)
		assert.Equal(t, "auth role: r, reads: "+want, b.Describe())
	}
}

// The login is read once, at that one path, and used until its rotation. Then
// it is read once more, whatever the number of connections waiting.
func TestDatabase_ReadsOncePerRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		warnings, err := b.SignIn(t.Context())
		require.NoError(t, err)
		assert.Empty(t, warnings)
		assert.Equal(t, []string{"POST /v1/auth/cert/login", "GET /v1/database/static-creds/warden"}, e.requests)

		time.Sleep(24*time.Hour - time.Second)
		assert.Equal(t, "pw-1", login(t, b))
		assert.Equal(t, 1, e.readCount())

		e.rotate("pw-2")
		e.set(func() { e.delay = time.Second })
		time.Sleep(time.Second)
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() { assert.Equal(t, "pw-2", login(t, b)) })
		}
		wg.Wait()
		assert.Equal(t, 2, e.readCount())
	})
}

// A connection that found the login due, and asks for a read once another's
// has ended, uses what that one brought.
func TestDatabase_ReadSinceTheCallerLooked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		login(t, b)
		seen := b.current.Load()
		e.rotate("pw-2")
		time.Sleep(24 * time.Hour)
		login(t, b)

		for _, refused := range []bool{false, true} {
			l, err := b.renew(t.Context(), seen, refused)
			require.NoError(t, err)
			assert.Equal(t, "pw-2", l.Password)
		}
		assert.Equal(t, 2, e.readCount())
	})
}

// A role with no time left is being rotated: its login is used, and read again
// until the rotation is done, less and less often if it never is.
func TestDatabase_RotationUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		assert.Equal(t, "pw-1", login(t, b))
		time.Sleep(24 * time.Hour)
		assert.Equal(t, "pw-1", login(t, b))
		assert.Equal(t, "pw-1", login(t, b))
		assert.Equal(t, 2, e.readCount())
		e.rotate("pw-2")
		time.Sleep(2 * time.Second)
		assert.Equal(t, "pw-2", login(t, b))
		assert.Equal(t, 3, e.readCount())
		time.Sleep(time.Hour)
		login(t, b)
		assert.Equal(t, 3, e.readCount())

		// The engine can't rotate it any more.
		time.Sleep(23*time.Hour + 10*time.Minute)
		assert.Equal(t, "pw-2", login(t, b))
		assert.InDelta(t, 3+1+5+17, e.readCount(), 5)
	})
}

// A storage that opens no connection for days still has the last password when
// the server goes down.
func TestDatabase_ReadsWithNoConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		login(t, b)
		for n := 2; n <= 4; n++ {
			time.Sleep(24 * time.Hour)
			e.rotate(fmt.Sprint("pw-", n))
		}
		time.Sleep(time.Minute)
		e.set(func() { e.fail = errors.New("connection refused") })
		assert.Equal(t, "pw-4", login(t, b))
		assert.LessOrEqual(t, e.readCount(), 1+3*2)
	})
}

// A server that is down rotates nothing: the login held stays in use, and the
// reads back off.
func TestDatabase_FailedReadKeepsTheLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		var out bytes.Buffer
		log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.TraceLevel, Format: logger.JSONFormat, Outputs: []io.Writer{&out}},
			logger.GatedWriterConfig{Underlying: &out, InitialState: logger.GateOpen})
		b := newDatabase(t, e, log)
		login(t, b)
		e.set(func() { e.fail = errors.New("connection refused") })
		time.Sleep(24 * time.Hour)
		for range 10 * 60 {
			assert.Equal(t, "pw-1", login(t, b))
			time.Sleep(time.Second)
		}
		synctest.Wait() // for the timer's read, if any, to be logged
		// 1, 2, 4, 8 and 16 s, then 30 s, each up to a fifth longer.
		assert.InDelta(t, 1+5+17, e.readCount(), 5)
		assert.Equal(t, 1, strings.Count(out.String(), "could not read the database login"), "once per streak")

		e.set(func() { e.fail = nil })
		e.rotate("pw-2")
		time.Sleep(time.Minute)
		assert.Equal(t, "pw-2", login(t, b))
		synctest.Wait()
		assert.Contains(t, out.String(), "read the database login again after failing")
		assert.NotContains(t, out.String(), "pw-")
		assert.NotContains(t, out.String(), "hvs.")
	})
}

// A connection waits for a server that doesn't answer for renewTimeout only,
// then uses the login held, and the next ones don't wait. One the database then
// refuses waits as long again, which leaves a request the time to answer. The
// first read, which has no login to fall back on, is given longer.
func TestDatabase_ReadIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		e.set(func() { e.delay = time.Hour })
		start := time.Now()
		_, err := b.Login(t.Context())
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, loginTimeout, time.Since(start))

		e.set(func() { e.delay = 0 })
		login(t, b)
		e.set(func() { e.delay = time.Hour })
		time.Sleep(time.Until(b.current.Load().readAt))
		start = time.Now()

		// One whose own time is shorter doesn't wait longer than that.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = b.Login(ctx)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, time.Second, time.Since(start))

		assert.Equal(t, "pw-1", login(t, b))
		assert.Equal(t, renewTimeout, time.Since(start))
		assert.Equal(t, "pw-1", refused(t, b, "pw-1"))
		assert.Equal(t, 2*renewTimeout, time.Since(start))
		assert.Less(t, 2*renewTimeout, api.DefaultWriteTimeout)

		for range 600 {
			start = time.Now()
			assert.Equal(t, "pw-1", login(t, b))
			assert.Zero(t, time.Since(start))
			time.Sleep(time.Second)
		}
		b.Forget()
	})
}

// A login the database refuses is read again at once, but no more than once
// every five seconds.
func TestDatabase_Refused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		login(t, b)

		// Rotated by hand, long before its time.
		time.Sleep(time.Hour)
		e.rotate("pw-2")
		e.set(func() { e.delay = time.Second })
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { assert.Equal(t, "pw-2", refused(t, b, "pw-1")) })
		}
		wg.Wait()
		assert.Equal(t, 2, e.readCount())
		assert.Equal(t, "pw-2", refused(t, b, "pw-1"), "a late refusal of the last login gets the one held")
		assert.Equal(t, "pw-2", login(t, b))
		assert.Equal(t, 2, e.readCount())

		// The one held is refused too: the database is at fault.
		for range 60 {
			assert.Equal(t, "pw-2", refused(t, b, "pw-2"))
			time.Sleep(100 * time.Millisecond)
		}
		assert.Equal(t, 3, e.readCount(), "one read in six seconds")

		// The server is down as well: what is held comes back, as refused.
		e.set(func() { e.fail = errors.New("connection refused") })
		time.Sleep(refusedLoginFloor)
		assert.Equal(t, "pw-2", refused(t, b, "pw-2"))
		assert.Equal(t, 4, e.readCount())
	})
}

// An answer older than the login held, from a server that lags, doesn't
// replace it.
func TestDatabase_OlderAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		time.Sleep(time.Hour)
		e.rotate("pw-2")
		login(t, b)
		e.set(func() { e.password, e.rotated = "pw-1", e.rotated.Add(-time.Hour) })
		time.Sleep(24 * time.Hour)
		assert.Equal(t, "pw-2", login(t, b))
		assert.Equal(t, "pw-2", login(t, b))
		assert.Equal(t, 2, e.readCount(), "a failure, so the next read waits")
	})
}

// The storage's tables belong to the first user: once the role names another,
// new connections fail and say why, until it names the first again.
func TestDatabase_UserChanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		login(t, b)
		e.rotate("pw-2")
		e.set(func() { e.user = "intruder" })
		time.Sleep(24 * time.Hour)
		const want = `custodian "vault": badge "database" "warden-storage": the static role names another database user, "intruder", than the "warden" this server started with; restart the server if that is meant`
		for range 3 {
			l, err := b.Login(t.Context())
			assert.EqualError(t, err, want)
			assert.Zero(t, l)
		}
		assert.Equal(t, 2, e.readCount())
		_, err := b.LoginRefused(t.Context(), badge.Login{User: "warden", Password: "pw-1"})
		assert.EqualError(t, err, want)

		// A failed read in between changes nothing.
		e.set(func() { e.fail = errors.New("connection refused") })
		time.Sleep(time.Minute)
		_, err = b.Login(t.Context())
		assert.EqualError(t, err, want)

		e.set(func() { e.user, e.fail = "warden", nil })
		time.Sleep(time.Minute)
		assert.Equal(t, "pw-2", login(t, b))
	})
}

// A token the server refuses is replaced once: it may have been revoked. A
// policy that doesn't allow the path refuses the next one too.
func TestDatabase_TokenRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		e.period = time.Minute
		b := newDatabase(t, e, nil)
		login(t, b)
		e.set(func() { e.refuse = "hvs.1" })
		time.Sleep(time.Minute - time.Second)

		// Not for a read that has ended: its token may be one Forget revoked.
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		assert.True(t, isStatus(b.read(ended, b.path, nil), http.StatusForbidden))
		assert.Equal(t, 1, e.logins)

		e.rotate("pw-2")
		time.Sleep(time.Second)
		assert.Equal(t, "pw-2", login(t, b))
		assert.Equal(t, 2, e.logins)

		e.set(func() { e.code = 403 })
		time.Sleep(time.Until(b.current.Load().readAt))
		assert.Equal(t, "pw-2", login(t, b), "the login held")
		assert.Equal(t, 3, e.logins, "one more sign-in for the read")
	})
}

// At start nothing is held, so what is wrong with the static role stops it.
func TestDatabase_SignInFailures(t *testing.T) {
	const prefix = `custodian "vault": badge "database" "warden-storage": database/static-creds/warden: `
	for name, tc := range map[string]struct {
		set  func(*engine)
		want string
	}{
		"refused":           {func(e *engine) { e.code = 403 }, prefix + `the server answered 403; the policy of the auth role "storage-role" must allow reading this path`},
		"an unknown role":   {func(e *engine) { e.code = 400 }, prefix + "the server answered 400; check that database_mount is right and holds this static role"},
		"an unknown mount":  {func(e *engine) { e.code = 404 }, prefix + "the server answered 404; check that database_mount is right and holds this static role"},
		"a server error":    {func(e *engine) { e.code = 500 }, prefix + "the server answered 500"},
		"no password":       {func(e *engine) { e.password = "" }, prefix + "the answer holds no username and password"},
		"no user":           {func(e *engine) { e.user = "" }, prefix + "the answer holds no username and password"},
		"no server":         {func(e *engine) { e.fail = errors.New("connection refused") }, "connection refused"},
		"a role not on SQL": {func(e *engine) { e.code = 200 }, prefix + "the answer holds no username and password"},
	} {
		e := newEngine()
		tc.set(e)
		b := newDatabase(t, e, nil)
		warnings, err := b.SignIn(t.Context())
		require.Error(t, err, name)
		assert.True(t, strings.HasPrefix(err.Error(), `custodian "vault": badge "database" "warden-storage": `), name)
		assert.True(t, strings.HasSuffix(err.Error(), tc.want), "%s: %v", name, err)
		assert.Empty(t, warnings, name)
		assert.Equal(t, 1, e.logins, name)
	}
}

func TestDatabase_ShortRotationWarns(t *testing.T) {
	e := newEngine()
	e.period = 5 * time.Minute
	warnings, err := newDatabase(t, e, nil).SignIn(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"the static role's password rotates every 5m0s, and new connections need the server after each rotation; set its rotation_period to an hour or more"}, warnings)
}

// Forget drops the login and revokes the token. A read under way, be it the
// first, brings neither back, though the server refuses the token by then; nor
// does the timer. The badge can be used again.
func TestDatabase_Forget(t *testing.T) {
	for _, first := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			e := newEngine()
			var out bytes.Buffer
			log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.TraceLevel, Format: logger.JSONFormat, Outputs: []io.Writer{&out}},
				logger.GatedWriterConfig{Underlying: &out, InitialState: logger.GateOpen})
			b := newDatabase(t, e, log)
			if first {
				e.set(func() { e.delay = time.Second })
			} else {
				login(t, b)
				e.set(func() { e.delay = time.Second })
				time.Sleep(time.Until(b.current.Load().readAt))
			}
			go b.Login(context.Background()) //nolint:errcheck
			synctest.Wait()
			logins, reads := e.logins, e.readCount()
			e.set(func() { e.refuse = fmt.Sprint("hvs.", logins) })
			b.Forget()
			time.Sleep(48 * time.Hour)
			synctest.Wait()
			assert.Nil(t, b.current.Load())
			assert.Equal(t, logins, e.logins)
			assert.Equal(t, reads, e.readCount())
			assert.Contains(t, e.requests, "POST /v1/auth/token/revoke-self")
			assert.NotContains(t, out.String(), "could not read")

			assert.Equal(t, "pw-1", login(t, b))
			assert.Equal(t, logins+1, e.logins)
			b.Forget()
		})
	}
}

// A connection that looked before Forget ran has its login, and nothing is
// read or held for it.
func TestDatabase_ForgottenSinceTheCallerLooked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		b := newDatabase(t, e, nil)
		login(t, b)
		seen := b.current.Load()
		b.Forget()
		l, err := b.renew(t.Context(), seen, false)
		require.NoError(t, err)
		assert.Equal(t, "pw-1", l.Password)
		assert.Equal(t, 1, e.readCount())
		assert.Nil(t, b.current.Load())
	})
}

// Under the race detector: connections, refusals and rotations together.
func TestDatabase_Concurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine()
		e.period = 10 * time.Second
		b := newDatabase(t, e, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				for ctx.Err() == nil {
					l, err := b.Login(context.Background())
					assert.NoError(t, err)
					if i%2 == 0 {
						_, err = b.LoginRefused(context.Background(), l)
						assert.NoError(t, err)
					}
					time.Sleep(time.Duration(50+i) * time.Millisecond)
				}
			})
		}
		for n := range 30 {
			time.Sleep(10 * time.Second)
			e.rotate(fmt.Sprint("pw-r", n))
		}
		wg.Wait()
		time.Sleep(11 * time.Second)
		assert.Equal(t, "pw-r29", login(t, b))
	})
}

func TestDatabase_CachedLoginAllocatesNothing(t *testing.T) {
	b := newDatabase(t, newEngine(), nil)
	login(t, b)
	ctx := context.Background()
	assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = b.Login(ctx) }))
}

func BenchmarkStaticRoleLoginCached(b *testing.B) {
	d := newDatabase(b, newEngine(), nil)
	ctx := context.Background()
	if _, err := d.Login(ctx); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = d.Login(ctx)
		}
	})
}

// The first connection after a rotation: one read, on a transport with no
// network.
func BenchmarkStaticRoleLoginDue(b *testing.B) {
	d := newDatabase(b, newEngine(), nil)
	ctx := context.Background()
	if _, err := d.Login(ctx); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		due := *d.current.Load()
		due.readAt = time.Time{}
		d.current.Store(&due)
		if _, err := d.Login(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
