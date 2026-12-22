package vaultbadge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

const (
	// defaultDatabaseMount is where the server mounts its database engine
	// unless told otherwise.
	defaultDatabaseMount = "database"

	// loginTimeout bounds the first read of the static role, its sign-in
	// included.
	loginTimeout = 10 * time.Second

	// renewTimeout bounds the reads after it. A request may be waiting on the
	// new connection, twice over when the database refuses the login held, and
	// its answer must be out before the listener's write timeout, 10 s unless
	// set.
	renewTimeout = 3 * time.Second

	// minLoginAge is the time left under which a login's rotation is due: it is
	// read again as after a failure, until the rotation is done.
	minLoginAge = time.Second

	// refusedLoginFloor is the least time between two reads that the database's
	// refusals cause.
	refusedLoginFloor = 5 * time.Second

	// shortRotation is the rotation period under which a badge draws a warning.
	shortRotation = time.Hour
)

// databaseBadge yields the user and the password of a static role: one
// database user, whose password the server's database engine rotates. It reads
// that one path and no other.
//
// The login read is kept until the engine's next rotation, and past it for as
// long as the server can't be read: a server that is down rotates nothing.
// It isn't read ahead of its time, since the next password doesn't exist yet.
// At its time it is read whether or not a connection needs it: a storage may
// open none for days, and must have the last password when the server is down.
type databaseBadge struct {
	*session
	badgeName string
	path      string
	reads     *flight.Group[badge.Login] // one read at a time

	// current is replaced as a whole, with mu held, and loaded without it.
	current atomic.Pointer[heldLogin]

	mu    sync.Mutex
	life  context.Context // ends at the next Forget
	end   context.CancelFunc
	timer *time.Timer // reads again at current's readAt
}

var _ badge.DatabaseLogin = (*databaseBadge)(nil)

// heldLogin is the login held and what was last learned of it. It never
// changes once stored.
type heldLogin struct {
	login   badge.Login
	rotated time.Time
	period  time.Duration

	// err is why the login can't be used, nil when it can.
	err error
	// readAt is when the static role is read again.
	readAt time.Time
	// failures counts the reads in a row that brought no login since this one.
	failures int
	// late counts the reads in a row that found the rotation due and not done.
	late int
	// refusedAt is when a refusal of the database last caused a read.
	refusedAt time.Time
}

func (h *heldLogin) use() (badge.Login, error) {
	if h.err != nil {
		return badge.Login{}, h.err
	}
	return h.login, nil
}

func newDatabaseBadge(c *custodian, name string, attrs map[string]string) (*databaseBadge, error) {
	role := attrs["static_role"]
	if strings.Contains(role, "/") {
		return nil, fmt.Errorf("static_role %q: want the role's name, with no slash", role)
	}
	role, err := parsePath("static_role", role)
	if err != nil {
		return nil, err
	}
	mount := attrs["database_mount"]
	if mount == "" {
		mount = defaultDatabaseMount
	}
	if mount, err = parsePath("database_mount", mount); err != nil {
		return nil, err
	}
	b := &databaseBadge{
		session:   newSession(c, badge.TypeDatabase, name, attrs["auth_role"]),
		badgeName: name,
		path:      mount + "/static-creds/" + role,
	}
	b.life, b.end = context.WithCancel(context.Background())
	b.reads = flight.New[badge.Login](b.name, loginTimeout, c.log, flight.WithLifetime(b.lifetime))
	return b, nil
}

func (b *databaseBadge) Type() badge.Type { return badge.TypeDatabase }
func (b *databaseBadge) Name() string     { return b.badgeName }

// Describe implements badge.Badge.
func (b *databaseBadge) Describe() string {
	return fmt.Sprintf("auth role: %s, reads: %s", b.role, b.path)
}

// SignIn implements badge.Badge: it signs in and reads the static role.
func (b *databaseBadge) SignIn(ctx context.Context) (warnings []string, err error) {
	if _, err := b.Login(ctx); err != nil {
		return nil, err
	}
	// Nil when Forget ran since.
	if h := b.current.Load(); h != nil && h.period > 0 && h.period < shortRotation {
		warnings = append(warnings, fmt.Sprintf(
			"the static role's password rotates every %s, and new connections need the server after each rotation; set its rotation_period to an hour or more", h.period))
	}
	return warnings, nil
}

// Login implements badge.DatabaseLogin. It is one atomic load, but at the time
// of a rotation, when connections wait on the read under way. Once that has
// failed they don't wait on the next ones, which may bring nothing either.
func (b *databaseBadge) Login(ctx context.Context) (badge.Login, error) {
	h := b.current.Load()
	if h != nil && (h.failures > 0 || time.Now().Before(h.readAt)) {
		return h.use()
	}
	return b.renew(ctx, h, false)
}

// LoginRefused implements badge.DatabaseLogin. The password was rotated ahead
// of its time, or the read raced its rotation.
func (b *databaseBadge) LoginRefused(ctx context.Context, refused badge.Login) (badge.Login, error) {
	h := b.current.Load()
	if h != nil && (h.login != refused || time.Since(h.refusedAt) < refusedLoginFloor) {
		return h.use()
	}
	return b.renew(ctx, h, true)
}

// Forget implements badge.Badge. A read under way ends, and leaves nothing.
func (b *databaseBadge) Forget() {
	b.mu.Lock()
	b.end()
	b.life, b.end = context.WithCancel(context.Background())
	b.current.Store(nil)
	if b.timer != nil {
		b.timer.Stop()
	}
	b.mu.Unlock()
	b.session.Forget()
}

func (b *databaseBadge) lifetime() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.life
}

// hold makes next the login held and has it read again at its time, unless
// Forget ran since life began. It reports whether it did.
func (b *databaseBadge) hold(life context.Context, next *heldLogin) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if life.Err() != nil {
		return false
	}
	b.current.Store(next)
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = time.AfterFunc(time.Until(next.readAt), func() { _, _ = b.renew(life, next, false) })
	return true
}

// renew reads the static role and returns the login to use after seen, the one
// the caller has: a new one, or seen's own when there is none.
func (b *databaseBadge) renew(ctx context.Context, seen *heldLogin, refused bool) (badge.Login, error) {
	return b.reads.Do(ctx, "", func(ctx context.Context) (badge.Login, error) {
		life, h := b.lifetime(), b.current.Load()
		switch {
		case h == seen:
		case h != nil:
			return h.use() // read since the caller looked
		default:
			return seen.use() // forgotten since: nothing is read for it
		}
		if h != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, renewTimeout)
			defer cancel()
		}
		start := time.Now()
		next, err := b.readStaticRole(ctx, start)
		if err == nil {
			err = checkNext(h, next)
		}
		if err != nil {
			if h == nil {
				return badge.Login{}, b.wrap(err)
			}
			next = h.afterFailure(b.wrap(err), time.Now())
		}
		if h != nil {
			next.refusedAt = h.refusedAt
			if err == nil && next.late > 0 {
				next.late += h.late
				next.readAt = start.Add(badge.RetryWait(next.late))
			}
		}
		if refused {
			next.refusedAt = start
		}
		if b.hold(life, next) {
			b.logOutcome(h, next, err)
		}
		return next.use()
	})
}

// errUserChanged is wrapped in the error of a static role that names another
// user than the first time.
var errUserChanged = errors.New("the static role names another database user")

// checkNext refuses next as the login that follows h, nil for none.
func checkNext(h, next *heldLogin) error {
	switch {
	case h == nil:
		return nil
	case next.login.User != h.login.User:
		// The storage's tables belong to the first.
		return fmt.Errorf("%w, %q, than the %q this server started with; restart the server if that is meant",
			errUserChanged, next.login.User, h.login.User)
	case !next.rotated.IsZero() && next.rotated.Before(h.rotated):
		// From a server that lags behind the one that answered before.
		return errors.New("the answer is older than the password held")
	}
	return nil
}

// afterFailure is h once a read brought no login. h's own stays in use, unless
// the static role names another user now.
func (h *heldLogin) afterFailure(err error, now time.Time) *heldLogin {
	next := *h
	next.failures++
	next.readAt = now.Add(badge.RetryWait(next.failures))
	if errors.Is(err, errUserChanged) {
		next.err = err
	}
	return &next
}

// readStaticRole reads the static role. start is when.
func (b *databaseBadge) readStaticRole(ctx context.Context, start time.Time) (*heldLogin, error) {
	var answer struct {
		Data struct {
			Username       string    `json:"username"`
			Password       string    `json:"password"`
			TTL            float64   `json:"ttl"`
			RotationPeriod float64   `json:"rotation_period"`
			LastRotation   time.Time `json:"last_vault_rotation"`
		} `json:"data"`
	}
	if err := b.read(ctx, b.path, &answer); err != nil {
		if isStatus(err, http.StatusBadRequest, http.StatusNotFound) {
			return nil, fmt.Errorf("%w; check that database_mount is right and holds this static role", err)
		}
		return nil, err
	}
	data := answer.Data
	if data.Username == "" || data.Password == "" {
		return nil, fmt.Errorf("%s: the answer holds no username and password", b.path)
	}
	next := &heldLogin{
		login:   badge.Login{User: data.Username, Password: data.Password},
		rotated: data.LastRotation,
		period:  seconds(data.RotationPeriod),
		readAt:  start.Add(seconds(data.TTL)),
	}
	if next.readAt.Sub(start) < minLoginAge {
		next.late = 1
		next.readAt = start.Add(minLoginAge)
	}
	return next, nil
}

// seconds is a number of seconds the server gives, capped so that no answer
// overflows.
func seconds(n float64) time.Duration {
	return time.Duration(min(n, maxLifetime.Seconds()) * float64(time.Second))
}

// logOutcome logs the read that failed after h, once per streak, and the one
// that ends the streak.
func (b *databaseBadge) logOutcome(h, next *heldLogin, err error) {
	log := b.custodian.log
	switch {
	case log == nil || h == nil:
	case err == nil && h.failures > 0:
		log.Info("read the database login again after failing", logger.String("badge", b.name), logger.Int("failures", h.failures))
	case err == nil:
	case next.err != nil && h.err == nil:
		log.Error("new connections to the database fail", logger.String("badge", b.name), logger.Err(err))
	case h.failures == 0:
		log.Warn("could not read the database login; the one held is used", logger.String("badge", b.name), logger.Err(err))
	}
}
