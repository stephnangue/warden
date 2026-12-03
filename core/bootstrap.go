package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"

	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// The active node applies the server config's bootstrap block: it creates,
// configures and owns the auth mounts and groups the block declares, and
// root's auto_auth_path, through the request path, each write audited as the
// same write from the CLI would be. Ownership is read from the objects at
// every run; nothing is trusted from an earlier one.

const (
	// bootstrapRetryBase and bootstrapRetryMax bound the wait before a run
	// tries again what a transient failure left waiting: doubling from the
	// first to the second, with bootstrapRetryJitter either way.
	bootstrapRetryBase   = 5 * time.Second
	bootstrapRetryMax    = 5 * time.Minute
	bootstrapRetryJitter = 0.2

	// bootstrapWriteTimeout bounds each write, an IdP round trip included.
	bootstrapWriteTimeout = 30 * time.Second

	// bootstrapCompareAttempts is how many times a run compares a group again
	// when its write finds it changed since the comparison.
	bootstrapCompareAttempts = 3

	// bootstrapHashVersion versions the encoding declarations are hashed in.
	// A new encoding reads as a difference, and the object is written once.
	bootstrapHashVersion = "bootstrap-v1"

	// bootstrapPrincipalID and bootstrapTokenType name the run's writes in the
	// audit. No token type registers the second, so no caller can produce it.
	bootstrapPrincipalID = "warden-bootstrap"
	bootstrapTokenType   = "bootstrap"
)

// What a run reports per object.
const (
	bootstrapKindAuth    = "auth"
	bootstrapKindGroup   = "group"
	bootstrapKindSetting = "setting"

	bootstrapApplied  = "applied"
	bootstrapFailed   = "failed"
	bootstrapBlocked  = "blocked"
	bootstrapConflict = "conflict"
	// bootstrapRemoved is an owned object the block no longer declares,
	// revoked or released; its note says which.
	bootstrapRemoved = "removed"
)

// bootstrapObject is one object's outcome in a run, as sys/bootstrap shows it
// and the status cache keeps it. It holds names, types and the handlers'
// messages, never a config value.
type bootstrapObject struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Type is an auth mount's method.
	Type   string `json:"type,omitempty"`
	Status string `json:"status"`
	// Since is when the object entered Status; zero while it is pending.
	Since time.Time `json:"since,omitzero"`
	// Error says why it failed, or what the conflict is.
	Error string `json:"error,omitempty"`
	// BlockedOn is what a blocked object waits on: the mount it trusts,
	// auth/<path>/; or, for a mount kept owned because something owned still
	// goes through it, that object by kind and name ("group admins").
	BlockedOn string `json:"blocked_on,omitempty"`
	Note      string `json:"note,omitempty"`
	// Warnings are the ones the object's last write returned, word for word.
	Warnings []string `json:"warnings,omitempty"`

	// transient marks a failure a retry may fix: an IdP that can't be
	// reached, a 5xx, a reference that doesn't resolve. A blocked object is
	// transient when its mount is.
	transient bool

	// ownedMount marks an auth mount in conflict that the block still owns,
	// with its old type and config: its groups keep their roles, as for a
	// failed mount, since the API doesn't control it.
	ownedMount bool
}

func (o *bootstrapObject) key() string { return o.Kind + "\x00" + o.Name }

// final reports whether o ended a run for good: a conflict, or a failure
// only a new file fixes. Retries carry it over untried.
func (o *bootstrapObject) final() bool {
	return o.Status == bootstrapConflict || (o.Status == bootstrapFailed && !o.transient)
}

// bootstrapReport is a run's outcome: the hash of the block it applied, when
// it ended, the node that ran it (its api_addr; Warden has no node name), and
// each object's outcome.
type bootstrapReport struct {
	Hash    string             `json:"applied_hash"`
	At      time.Time          `json:"applied_at"`
	By      string             `json:"applied_by"`
	Objects []*bootstrapObject `json:"objects"`
}

// The status cache: the last run's report, kept in storage so that a node
// that becomes active shows it until its own run ends, and names it in the
// log line of that run. It decides nothing: ownership, removal and drift are
// read from the objects. A missing or unreadable entry, or one of a format
// this binary doesn't know, costs that log line's second half, and the next
// run that changes something writes it again.
const (
	bootstrapStatusPath   = "core/bootstrap/status"
	bootstrapStatusFormat = 1
)

type bootstrapStatusCache struct {
	Format int `json:"format"`
	bootstrapReport
}

// bootstrapper applies the bootstrap block on the active node, one worker per
// active term.
type bootstrapper struct {
	c *Core

	// block is the block as preflight checked it, nil for a config without
	// one; hash is its hash, hex, "" without one.
	block   *config.BootstrapBlock
	hash    string
	methods map[string]authhelper.Description

	// names are the names the block declares, which an API create may not
	// take; nil without a block.
	names *bootstrapNames

	// retryBase and retryMax are the retry waits. Tests shorten them.
	retryBase, retryMax time.Duration

	mu   sync.Mutex
	term *bootstrapTerm

	// last is the last run's report, nil before the first.
	last atomic.Pointer[bootstrapReport]
}

// bootstrapTerm is the worker of one active term. It lives for the term: once
// a run ends it waits for its retry timer, or for sys/bootstrap/apply's kick.
type bootstrapTerm struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// kick asks the worker for a run now, everything tried again.
	kick chan struct{}

	// ran is closed once the term's first run has ended; first is that run's
	// report, written before ran closes, nil if the run stopped on a panic.
	ran   chan struct{}
	first *bootstrapReport

	// running is set while a run is going, or about to: a start while it is
	// set starts nothing.
	running atomic.Bool
}

// newBootstrapTerm returns a term's worker state, a run about to start.
func newBootstrapTerm(ctx context.Context, cancel context.CancelFunc) *bootstrapTerm {
	t := &bootstrapTerm{ctx: ctx, cancel: cancel, done: make(chan struct{}), kick: make(chan struct{}, 1), ran: make(chan struct{})}
	t.running.Store(true)
	return t
}

func newBootstrapper(c *Core, block *config.BootstrapBlock, methods map[string]authhelper.Description) *bootstrapper {
	return &bootstrapper{
		c: c, block: block, hash: bootstrapBlockHash(block), methods: methods, names: newBootstrapNames(block),
		retryBase: bootstrapRetryBase, retryMax: bootstrapRetryMax,
	}
}

// BootstrapConfigured reports whether the server config holds a bootstrap
// block, an empty one included: such a server initializes itself, and
// sys/init is closed on it.
func (c *Core) BootstrapConfigured() bool {
	return c.bootstrap != nil && c.bootstrap.block != nil
}

// internalPrincipal is an in-process caller with the root policy, for setup
// the server makes itself. It is built for one request and never stored,
// cached or returned: no token value exists for it, so nothing outside the
// process can present it. principalID and tokenType name its writes in the
// audit; no token type registers tokenType, so no caller can produce it. It
// is not the root token, which is recognized by its principal
// (TokenStore.isRootTokenEntry).
func internalPrincipal(principalID, tokenType string) *logical.TokenEntry {
	return &logical.TokenEntry{
		PrincipalID:   principalID,
		NamespaceID:   namespace.RootNamespaceID,
		NamespacePath: namespace.RootNamespace.Path,
		Policies:      []string{"root"},
		Type:          tokenType,
	}
}

// bootstrapPrincipal is the authority the bootstrap block is applied with.
// Its root policy is the root CBP: what bounds the run is the four path shapes
// it builds, not a policy, since the run must get past a deny written into a
// built-in policy to serve as the break-glass. What marks its writes as the
// block's is the bootstrap marker on their context, not the principal.
func bootstrapPrincipal() *logical.TokenEntry {
	return internalPrincipal(bootstrapPrincipalID, bootstrapTokenType)
}

// startBootstrap starts the bootstrap worker of the term activeCtx belongs to,
// on the node that has just become active and serves requests. It starts one
// goroutine and does nothing else: it reads nothing and holds no lock for the
// worker, and never fails, so the bootstrap never stops an unseal or an
// activation. A worker already running in the term is left alone.
func (c *Core) startBootstrap(activeCtx context.Context) {
	b := c.bootstrap
	if b == nil || activeCtx == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.term != nil {
		return
	}
	ctx, cancel := context.WithCancel(activeCtx)
	t := newBootstrapTerm(ctx, cancel)
	b.term = t
	// A report of this node's from an earlier term is older than the status
	// cache, which another node's run may have written since: until this
	// term's first run ends, sys/bootstrap shows the cache.
	b.last.Store(nil)
	go b.work(t)
}

// WaitBootstrap waits for the first bootstrap run of the node's active term
// to end, and fails naming every object it didn't apply or remove: dev mode
// serves nothing before its block is applied. It reads that run's own
// report, never a later one's, nor an earlier worker's, which a worker
// started again after a panic would find. Without a block it returns at
// once.
func (c *Core) WaitBootstrap(ctx context.Context) error {
	b := c.bootstrap
	if b == nil || b.block == nil {
		return nil
	}
	b.mu.Lock()
	t := b.term
	b.mu.Unlock()
	if t == nil {
		return errors.New("no bootstrap run: the node isn't active")
	}
	select {
	case <-t.ran:
	case <-t.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	// The worker writes first before it closes ran, and never after; one that
	// stopped before its first run ended leaves ran open.
	var report *bootstrapReport
	select {
	case <-t.ran:
		report = t.first
	default:
	}
	if report == nil {
		return errors.New("the bootstrap run stopped before it ended")
	}
	var failed []string
	for _, o := range report.Objects {
		if o.Status == bootstrapApplied || o.Status == bootstrapRemoved {
			continue
		}
		line := o.Kind + " " + o.Name + ": " + o.Status
		if o.Error != "" {
			line += ": " + o.Error
		}
		failed = append(failed, line)
	}
	if len(failed) > 0 {
		return errors.New("the bootstrap block was not applied:\n" + strings.Join(failed, "\n"))
	}
	return nil
}

// applyBootstrap asks the term's worker for a run now, with the block this
// node loaded, every object tried again, final failures included: what
// sys/bootstrap/apply does when the IdP is back and the retry timer is far
// off. The run lives on the term's context, never the request's, so it
// outlives the response. A run already going is left alone, and started is
// false.
func (c *Core) applyBootstrap() (started bool, err error) {
	b := c.bootstrap
	if b == nil || b.block == nil {
		return false, logical.ErrBadRequest("this server's config has no bootstrap block: there is nothing to apply")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.term
	if t == nil || t.ctx.Err() != nil {
		return false, logical.ErrServiceUnavailable("a bootstrap run starts on the active node once it serves requests")
	}
	if !t.running.CompareAndSwap(false, true) {
		return false, nil
	}
	select {
	case <-t.done:
		// The worker stopped on a panic: a new one, on the same term.
		next := newBootstrapTerm(t.ctx, t.cancel)
		b.term = next
		go b.work(next)
	default:
		select {
		case t.kick <- struct{}{}:
		default:
		}
	}
	return true, nil
}

// stopBootstrap stops the term's worker, if any: it cancels the run and its
// retry timer, and waits for the goroutine, bounded by the goroutine shutdown
// timeout. preSeal calls it before anything else is torn down: once the audit
// devices are gone the broker lets requests through, so a write still in
// flight would grant operator access with no audit entry. The next term
// always starts its own worker.
func (c *Core) stopBootstrap() {
	b := c.bootstrap
	if b == nil {
		return
	}
	b.mu.Lock()
	t := b.term
	b.term = nil
	b.mu.Unlock()
	if t == nil {
		return
	}
	t.cancel()
	timeout := c.clusterConfig.GoroutineShutdownTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-t.done:
	case <-timer.C:
		c.logger.Warn("bootstrap: timed out waiting for the run to stop", logger.Duration("timeout", timeout))
	}
}

// work is the term's worker: without a block, one warning naming the owned
// objects, and nothing else. With one, a run, then, for the rest of the term,
// a retry with backoff while an object waits on a transient failure, and a
// run of everything at each kick of sys/bootstrap/apply, which also cuts a
// retry's wait short. While an object ended final and nobody holds an
// operator role, so that nobody can call apply, everything is tried again,
// with the same backoff: on a first boot, an IdP behind an ingress that
// answers 404 until the IdP is up would otherwise leave the cluster with no
// operator until a restart.
func (b *bootstrapper) work(t *bootstrapTerm) {
	defer func() {
		if r := recover(); r != nil {
			b.c.logger.Error("bootstrap: the worker stopped on a panic", logger.Any("panic", r))
		}
		// done first: an apply that finds running cleared then finds the
		// worker gone, and starts another, rather than kicking this one.
		close(t.done)
		t.running.Store(false)
	}()
	ctx := namespace.ContextWithNamespace(t.ctx, namespace.RootNamespace)
	if b.block == nil {
		b.warnOwned(ctx)
		return
	}
	var prev *bootstrapReport
	wait := b.retryBase
	for first := true; ; first = false {
		report, retry := b.runOnce(ctx, prev)
		t.running.Store(false)
		if first {
			t.first = report
			close(t.ran)
		}
		if ctx.Err() != nil {
			return
		}
		retryAll := report.hasFinal() && !b.c.operatorGranted(ctx)
		var retryC <-chan time.Time
		var timer *time.Timer
		if retry || retryAll {
			d := jitter(wait, bootstrapRetryJitter)
			if retryAll {
				b.c.logger.Warn("bootstrap: no group grants warden-admin or warden-root, so nobody can call "+
					"sys/bootstrap/apply: everything is tried again", logger.Duration("in", d))
			} else {
				b.c.logger.Info("bootstrap: a transient failure is retried", logger.Duration("in", d))
			}
			timer = time.NewTimer(d)
			retryC = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-retryC:
			// A kick that set running first runs next; this one runs anyway.
			t.running.Store(true)
			prev, wait = report, min(2*wait, b.retryMax)
			if retryAll {
				prev = nil // what apply would do, since nobody can call it
			}
		case <-t.kick:
			// apply: everything tried again, final failures included. The
			// kick may outlive the run it was sent for, which cleared running.
			t.running.Store(true)
			if timer != nil {
				timer.Stop()
			}
			prev, wait = nil, b.retryBase
		}
	}
}

// runOnce is run with a panic recovered: logged, and treated as a transient
// failure of the whole run, tried again with backoff. A panic no longer ends
// the term's retries.
func (b *bootstrapper) runOnce(ctx context.Context, prev *bootstrapReport) (report *bootstrapReport, retry bool) {
	defer func() {
		if r := recover(); r != nil {
			b.c.logger.Error("bootstrap: the run stopped on a panic; it is tried again", logger.Any("panic", r))
			report, retry = prev, true
		}
	}()
	return b.run(ctx, prev)
}

// hasFinal reports whether an object of r ended final. A nil report has none.
func (r *bootstrapReport) hasFinal() bool {
	if r == nil {
		return false
	}
	for _, o := range r.Objects {
		if o.final() {
			return true
		}
	}
	return false
}

// operatorGranted reports whether anyone can call sys/bootstrap/apply: a root
// token exists, or a group of root, owned or not, grants warden-admin or
// warden-root and hasn't passed its valid_until. Whether its members exist is
// not known; a group that grants the role is enough to stop the retries.
func (c *Core) operatorGranted(ctx context.Context) bool {
	if c.tokenStore != nil && c.tokenStore.rootTokenManager.HasRootToken() {
		return true
	}
	if c.identityStore == nil {
		return false
	}
	groups, _, err := c.identityStore.ListGroups(ctx, "")
	if err != nil {
		return true // unknown: no retries on a guess
	}
	now := time.Now()
	for _, g := range groups {
		if !g.ValidUntil.IsZero() && now.After(g.ValidUntil) {
			continue
		}
		if slices.Contains(g.Roles, "warden-admin") || slices.Contains(g.Roles, builtinRootRole) {
			return true
		}
	}
	return false
}

// jitter returns d spread by up to frac either way.
func jitter(d time.Duration, frac float64) time.Duration {
	return time.Duration(float64(d) * (1 + frac*(2*mathrand.Float64()-1)))
}

// warnOwned logs, once, the objects a bootstrap block owns while this
// server's config has none. They are left as they are: a file that is merely
// missing must never take operator access away. Nothing is logged when there
// are none.
func (b *bootstrapper) warnOwned(ctx context.Context) {
	c := b.c
	var owned []string
	c.authLock.RLock()
	if c.auth != nil {
		for _, e := range c.auth.Entries {
			if e.Class == mountClassAuth && e.ownershipState() == mountOwned {
				owned = append(owned, "auth mount "+authRoutePrefix+e.Path)
			}
		}
	}
	c.authLock.RUnlock()
	if c.identityStore != nil {
		groups, _, _ := c.identityStore.ListGroups(ctx, "")
		for _, g := range groups {
			if g.Declarative {
				owned = append(owned, fmt.Sprintf("group %q", g.Name))
			}
		}
		if cfg, err := c.identityStore.IdentityConfig(ctx); err == nil && cfg.AutoAuthDeclared {
			owned = append(owned, "root's auto_auth_path")
		}
	}
	if len(owned) == 0 {
		return
	}
	c.logger.Warn(fmt.Sprintf("bootstrap: %d objects are owned by a bootstrap block and this server's config has none; "+
		"they are left as they are. To revoke them, declare an empty bootstrap { }", len(owned)),
		logger.String("objects", strings.Join(owned, ", ")))
}

// bootstrapRun is one run: the block applied once, in order.
type bootstrapRun struct {
	b   *bootstrapper
	c   *Core
	ctx context.Context

	// id is six hex digits drawn per run, so no two runs share a request ID;
	// seq numbers the run's writes.
	id  string
	seq int

	// flipped is set when the run released or re-adopted a mount, which no
	// request does.
	flipped bool

	// prev is the last run's outcome in this term, by key.
	prev    map[string]*bootstrapObject
	objects []*bootstrapObject

	// mounts are the declared auth mounts' outcomes, by path ("operators/").
	mounts map[string]*bootstrapObject
}

// run applies the block once and reports it, and whether an object waits on a
// transient failure. prev is the last run's report in this term, nil for the
// first. An object it ended final is carried over untried, since retrying it
// would call the IdP and write an audit entry at every retry;
// sys/bootstrap/apply tries everything again, and so does the worker while
// nobody can call it (work). A removal it reported stays in the report: it is
// done, and the retry finds nothing left to remove.
//
// The order: revoke the owned groups the block no longer declares, so a
// removed grant is gone first; the auth mounts; root's auto_auth_path; the
// groups; then release the owned mounts, and auto_auth_path, the block no
// longer declares.
//
// A run whose context ends stops at the next object and reports nothing, a
// nil report: what it didn't send would fail for that reason alone, and a
// report of those failures would outlive the term.
func (b *bootstrapper) run(ctx context.Context, prev *bootstrapReport) (*bootstrapReport, bool) {
	r := &bootstrapRun{b: b, c: b.c, ctx: ctx, id: randomHex(3), prev: map[string]*bootstrapObject{}, mounts: map[string]*bootstrapObject{}}
	if prev != nil {
		for _, o := range prev.Objects {
			r.prev[o.key()] = o
		}
	}
	if last := b.c.readBootstrapStatus(ctx); last != nil {
		b.c.logger.Info(fmt.Sprintf("bootstrap: applying %s over %s (applied by %s at %s)", shortHash(b.hash),
			shortHash(last.Hash), last.By, last.At.UTC().Format(time.RFC3339)))
	} else {
		b.c.logger.Info("bootstrap: applying " + shortHash(b.hash))
	}

	declaredGroups := make(map[string]bool, len(b.block.Groups))
	for _, g := range b.block.Groups {
		declaredGroups[g.Name] = true
	}
	r.revokeGroups(declaredGroups)
	for _, a := range b.block.Auths {
		if ctx.Err() != nil {
			break
		}
		r.auth(a)
	}
	if ctx.Err() == nil {
		r.autoAuthPath()
	}
	for _, g := range b.block.Groups {
		if ctx.Err() != nil {
			break
		}
		r.group(g)
	}
	if ctx.Err() == nil {
		r.releaseMounts()
	}
	if ctx.Err() != nil {
		b.c.logger.Info("bootstrap: the run stopped with the term", logger.Int("writes", r.seq))
		return nil, false
	}
	if prev != nil {
		seen := make(map[string]bool, len(r.objects))
		for _, o := range r.objects {
			seen[o.key()] = true
		}
		for _, o := range prev.Objects {
			if o.Status == bootstrapRemoved && !seen[o.key()] {
				r.objects = append(r.objects, o)
			}
		}
	}

	report := &bootstrapReport{Hash: b.hash, At: time.Now().UTC(), By: b.c.redirectAddr, Objects: r.objects}
	b.last.Store(report)
	if r.seq > 0 || r.flipped {
		b.c.writeBootstrapStatus(ctx, report)
	}
	counts := map[string]int{}
	retry := false
	for _, o := range r.objects {
		counts[o.Status]++
		if o.transient && (o.Status == bootstrapFailed || o.Status == bootstrapBlocked) {
			retry = true
		}
	}
	b.c.logger.Info("bootstrap: run done", logger.String("hash", shortHash(b.hash)),
		logger.Int("applied", counts[bootstrapApplied]), logger.Int("failed", counts[bootstrapFailed]),
		logger.Int("blocked", counts[bootstrapBlocked]), logger.Int("conflict", counts[bootstrapConflict]),
		logger.Int("removed", counts[bootstrapRemoved]), logger.Int("writes", r.seq))
	return report, retry
}

// carried returns o's outcome in the last run when that ended it final, or nil.
func (r *bootstrapRun) carried(o *bootstrapObject) *bootstrapObject {
	if p := r.prev[o.key()]; p != nil && p.final() {
		return p
	}
	return nil
}

// record keeps o's outcome, dates it, and logs it unless it is a plain
// applied. The warnings go to the log too: on a first boot nobody can read
// the status yet.
func (r *bootstrapRun) record(o *bootstrapObject) {
	o.Since = time.Now().UTC()
	if p := r.prev[o.key()]; p != nil && p.Status == o.Status {
		o.Since = p.Since
	}
	r.objects = append(r.objects, o)
	fields := []logger.TypedField{logger.String("kind", o.Kind), logger.String("name", o.Name), logger.String("status", o.Status)}
	if o.Error != "" {
		fields = append(fields, logger.String("error", o.Error))
	}
	if o.BlockedOn != "" {
		fields = append(fields, logger.String("blocked_on", o.BlockedOn))
	}
	if o.Note != "" {
		fields = append(fields, logger.String("note", o.Note))
	}
	switch {
	case o.Status == bootstrapFailed || o.Status == bootstrapConflict:
		r.c.logger.Warn("bootstrap: "+o.Kind+" "+o.Name, fields...)
	case o.Status != bootstrapApplied || o.Note != "":
		r.c.logger.Info("bootstrap: "+o.Kind+" "+o.Name, fields...)
	}
	for _, w := range o.Warnings {
		r.c.logger.Warn("bootstrap: " + o.Kind + " " + o.Name + ": " + w)
	}
}

// fail records o as failed by res: transient for a 5xx, final otherwise. A
// create answered 409 is a conflict: the name was taken, or the path overlaps
// another mount's.
func (r *bootstrapRun) fail(o *bootstrapObject, res bootstrapResult, create bool) {
	o.Error = res.message()
	switch {
	case create && res.code == http.StatusConflict:
		o.Status = bootstrapConflict
	default:
		o.Status, o.transient = bootstrapFailed, res.transient()
	}
	r.record(o)
}

// conflict records o as a conflict for reason.
func (r *bootstrapRun) conflict(o *bootstrapObject, reason string) {
	o.Status, o.Error = bootstrapConflict, reason
	r.record(o)
}

// failTransient records o as failed for err, to be retried.
func (r *bootstrapRun) failTransient(o *bootstrapObject, err error) {
	o.Status, o.Error, o.transient = bootstrapFailed, err.Error(), true
	r.record(o)
}

// bootstrapResult is what a write answered.
type bootstrapResult struct {
	code     int
	err      error
	warnings []string
}

func (res bootstrapResult) ok() bool        { return res.err == nil && res.code < 400 }
func (res bootstrapResult) transient() bool { return res.code >= 500 }

func (res bootstrapResult) message() string {
	if res.err == nil {
		return http.StatusText(res.code)
	}
	return strings.Join(logical.ErrorMessages(res.err), "; ")
}

// send makes one write of the run through HandleRequest, as the CLI would: an
// HTTP request with a JSON body, under the bootstrap principal and with the
// marker ctx carries, within bootstrapWriteTimeout. replace asks a config
// handler to start from an empty config. The body may hold a resolved secret;
// it lives for this one request and is never logged.
func (r *bootstrapRun) send(ctx context.Context, op logical.Operation, path string, query url.Values, body map[string]any, replace bool) bootstrapResult {
	raw, err := json.Marshal(body)
	if err != nil {
		return bootstrapResult{code: http.StatusInternalServerError, err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, bootstrapWriteTimeout)
	defer cancel()
	method := map[logical.Operation]string{logical.CreateOperation: http.MethodPost, logical.UpdateOperation: http.MethodPut,
		logical.DeleteOperation: http.MethodDelete}[op]
	target := "/v1/" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	hr := httptest.NewRequest(method, target, bytes.NewReader(raw)).WithContext(ctx)
	hr.Header.Set("Content-Type", "application/json")
	hr.RemoteAddr = "127.0.0.1:0"
	r.seq++
	req := &logical.Request{
		Path: path, Operation: op, HTTPRequest: hr, ClientIP: "127.0.0.1", Replace: replace,
		RequestID: fmt.Sprintf("bootstrap-%s-%s-%02d", r.b.hash[:8], r.id, r.seq),
	}
	req.SetTokenEntry(bootstrapPrincipal())
	resp, err := r.c.HandleRequest(ctx, req)

	res := bootstrapResult{code: http.StatusOK}
	switch {
	case resp != nil && resp.IsError():
		res.err = resp.Error()
		res.code = resp.StatusCode
		if res.code < 400 {
			res.code = logical.GetErrorCode(res.err)
		}
	case err != nil:
		res.err, res.code = err, logical.GetErrorCode(err)
	}
	if res.err != nil && res.code < 400 {
		res.code = http.StatusInternalServerError
	}
	if resp != nil {
		// The data's warnings, then the response's own (a key of the
		// declaration the endpoint ignored), each once: an endpoint may put
		// the same warning in both. Clipped, so appending never writes into
		// an array the handler may still hold.
		data, _ := resp.Data["warnings"].([]string)
		res.warnings = slices.Clip(data)
		for _, w := range resp.Warnings {
			if !slices.Contains(res.warnings, w) {
				res.warnings = append(res.warnings, w)
			}
		}
	}
	return res
}

// auth applies one declared auth mount: created and marked owned in the same
// write, then configured in replace mode; compared, and configured again when
// the declaration, the stored config or a secret differs; re-adopted when the
// block released it untouched. A path the API holds, or another type at the
// path, is a conflict.
func (r *bootstrapRun) auth(a *config.BootstrapAuth) {
	path := strings.TrimSuffix(a.Path, "/") + "/"
	o := &bootstrapObject{Kind: bootstrapKindAuth, Name: a.Path, Type: a.Type}
	r.mounts[path] = o
	if p := r.carried(o); p != nil {
		r.mounts[path] = p
		r.objects = append(r.objects, p)
		return
	}
	hash := bootstrapHash(bootstrapKindAuth, map[string]any{"type": a.Type, "path": path, "config": a.Config})
	ctx := withBootstrapWrite(r.ctx, hash)

	entry, state, mark := r.c.rootAuthMount(path)
	switch {
	case entry == nil:
		res := r.send(ctx, logical.CreateOperation, "sys/auth/"+path, nil, map[string]any{"type": a.Type}, false)
		if !res.ok() {
			r.fail(o, res, true)
			return
		}
		if entry, state, mark = r.c.rootAuthMount(path); entry == nil || state != mountOwned {
			r.failTransient(o, errors.New("the mount is not owned after its create"))
			return
		}
	case state == mountAPI:
		r.conflict(o, "exists and was not created by the bootstrap block")
		return
	case entry.Type != a.Type:
		o.ownedMount = state == mountOwned
		r.conflict(o, fmt.Sprintf("an auth mount's type cannot change (it is %s); declare a new path", entry.Type))
		return
	case state == mountReleased:
		readopted, err := r.c.readoptAuthMount(r.ctx, entry, r.b.hash)
		if err != nil {
			r.failTransient(o, err)
			return
		}
		if !readopted {
			r.conflict(o, "exists and was not created by the bootstrap block")
			return
		}
		o.Note, r.flipped = "re-adopted", true
		_, _, mark = r.c.rootAuthMount(path)
	}

	desc := r.b.methods[a.Type]
	secrets, err := resolveSecrets(a, desc)
	if err != nil {
		r.failTransient(o, err)
		return
	}
	stored, err := r.c.storedAuthConfig(r.ctx, path, desc.StoredConfigKey)
	if err != nil {
		r.failTransient(o, err)
		return
	}
	drift := false
	if mark != nil && mark.Hash == hash && len(mark.Salt) > 0 {
		sameConfig := digestEqual(mark.ConfigDigest, keyedDigest(mark.Salt, stored))
		sameSecrets := digestEqual(mark.SecretsHMAC, secretsDigest(mark.Salt, secrets))
		if sameConfig && sameSecrets {
			o.Status = bootstrapApplied
			r.record(o)
			return
		}
		drift = !sameConfig && sameSecrets
	}

	body := make(map[string]any, len(a.Config))
	for k, v := range a.Config {
		body[k] = v
	}
	for k, v := range secrets {
		body[k] = v
	}
	res := r.send(ctx, logical.UpdateOperation, authRoutePrefix+path+"config", nil, body, true)
	if !res.ok() {
		r.fail(o, res, false)
		return
	}
	o.Warnings = res.warnings

	// The salt is drawn when the mark is first written and kept after that.
	var salt []byte
	if mark != nil {
		salt = mark.Salt
	}
	if len(salt) == 0 {
		salt = randomBytes(32)
	}
	if stored, err = r.c.storedAuthConfig(r.ctx, path, desc.StoredConfigKey); err != nil {
		r.failTransient(o, err)
		return
	}
	next := &logical.DeclaredMark{Hash: hash, Salt: salt, ConfigDigest: keyedDigest(salt, stored), SecretsHMAC: secretsDigest(salt, secrets)}
	if err := r.c.markAuthMount(r.ctx, entry, next); err != nil {
		r.failTransient(o, err)
		return
	}
	if drift && o.Note == "" {
		o.Note = "drift repaired"
	}
	o.Status = bootstrapApplied
	r.record(o)
}

// autoAuthPath points root's auto_auth_path at the mount the block declares
// for it, marked in the same write, once that mount is applied; it never
// points root at a mount the block doesn't own and hasn't configured. A value
// the API set is replaced.
func (r *bootstrapRun) autoAuthPath() {
	want := r.b.block.AutoAuthPath
	if want == "" {
		return
	}
	o := &bootstrapObject{Kind: bootstrapKindSetting, Name: "auto_auth_path"}
	if p := r.carried(o); p != nil {
		r.objects = append(r.objects, p)
		return
	}
	path := strings.TrimSuffix(strings.TrimPrefix(want, authRoutePrefix), "/") + "/"
	if m := r.mounts[path]; m == nil || m.Status != bootstrapApplied {
		o.Status, o.BlockedOn = bootstrapBlocked, authRoutePrefix+path
		o.transient = m != nil && m.transient
		r.record(o)
		return
	}
	entry, _, _ := r.c.rootAuthMount(path)
	cfg, err := r.c.identityStore.IdentityConfig(r.ctx)
	if err != nil || entry == nil {
		r.failTransient(o, fmt.Errorf("the identity config can't be read: %v", err))
		return
	}
	if cfg.AutoAuthMount == entry.Accessor && cfg.AutoAuthDeclared {
		o.Status = bootstrapApplied
		r.record(o)
		return
	}
	hash := bootstrapHash(bootstrapKindSetting, authRoutePrefix+path)
	res := r.send(withBootstrapWrite(r.ctx, hash), logical.UpdateOperation, "sys/identity/config", nil,
		map[string]any{"auto_auth_path": authRoutePrefix + path}, false)
	if !res.ok() {
		r.fail(o, res, false)
		return
	}
	o.Warnings = res.warnings
	if cfg.AutoAuthPath != "" && cfg.AutoAuthMount != entry.Accessor {
		o.Note = "replaced " + cfg.AutoAuthPath
	}
	o.Status = bootstrapApplied
	r.record(o)
}

// group applies one declared group, a virtual group of the root namespace:
// created owned, compared by content hash, updated in full with the hash it
// was compared against, re-adopted when the block released it untouched. A
// group is blocked while a mount it trusts isn't applied; the declared group
// isn't written then, and what is stored is judged instead (keepBlocked).
func (r *bootstrapRun) group(g *config.BootstrapGroup) {
	o := &bootstrapObject{Kind: bootstrapKindGroup, Name: g.Name}
	if p := r.carried(o); p != nil {
		r.objects = append(r.objects, p)
		return
	}
	want, err := declaredGroup(g)
	if err != nil {
		o.Status, o.Error = bootstrapFailed, err.Error()
		r.record(o)
		return
	}

	// A trusted mount in conflict that the block doesn't own is not retried:
	// the API controls its config until the file or the mount changes. One
	// still owned (its type changed in the file) keeps its old config.
	lost := false
	for _, rule := range g.Rules {
		for _, m := range rule[selector.NameMount] {
			mo := r.mounts[ruleMountPath(m)]
			if mo == nil || mo.Status == bootstrapApplied {
				continue
			}
			conflict := mo.Status == bootstrapConflict && !mo.ownedMount
			if o.BlockedOn == "" || conflict {
				o.BlockedOn = authRoutePrefix + ruleMountPath(m)
			}
			o.transient = o.transient || mo.transient
			lost = lost || conflict
		}
	}
	if o.BlockedOn == "" {
		r.writeGroup(o, want, bootstrapHash(bootstrapKindGroup, groupBody(want)), "")
		return
	}
	o.Status = bootstrapBlocked
	if lost {
		o.transient = false
	}
	r.keepBlocked(o, want)
}

// keepBlocked judges what is stored of a group whose declared form can't be
// written yet, since a mount it trusts isn't applied. Only an owned group is
// touched, and only ever narrowed. One whose stored rules name a mount the
// block doesn't own loses its roles, its rules kept: the API controls that
// mount's config. One that grants through owned mounts only keeps its rules,
// and those of its roles the file still declares: a role the file removed goes
// at once. Its rules change once its mount is applied, since a rule the file
// loosened may count on that mount's new config. The mounts its stored rules
// name stay owned meanwhile (mountUsers).
func (r *bootstrapRun) keepBlocked(o *bootstrapObject, want *logical.Group) {
	existing, _, err := r.c.identityStore.GetGroup(r.ctx, want.Name)
	if err != nil || !existing.Declarative {
		r.record(o)
		return
	}
	kept := existing.Clone()
	var note string
	if r.ownsRuleMounts(existing) {
		kept.Roles = slices.DeleteFunc(slices.Clone(existing.Roles), func(role string) bool {
			return !slices.Contains(want.Roles, role)
		})
		if len(kept.Roles) == len(existing.Roles) {
			r.record(o)
			return
		}
		note = "roles the file removed are removed; its rules change once its mount is applied"
	} else {
		kept.Roles, note = nil, "roles removed: its mount is not owned"
	}
	// The mark holds the hash of what is written: emptied of roles, the
	// group's return to its roles is no drift.
	r.writeGroup(o, kept, bootstrapHash(bootstrapKindGroup, groupBody(kept)), note)
}

// ownsRuleMounts reports whether every mount g's rules name is an auth mount
// of root the block owns.
func (r *bootstrapRun) ownsRuleMounts(g *logical.Group) bool {
	for _, rule := range g.Rules {
		for _, m := range rule[selector.NameMount] {
			if _, state, _ := r.c.rootAuthMount(ruleMountPath(m)); state != mountOwned {
				return false
			}
		}
	}
	return true
}

// ruleMountPath is the mount a rule's mount value names, as a path of the
// auth table: "auth/ci/" and "auth/ci" are "ci/".
func ruleMountPath(m string) string {
	return strings.TrimSuffix(strings.TrimPrefix(m, authRoutePrefix), "/") + "/"
}

// writeGroup makes the group stored as want, comparing first; status is
// what to report once it is (o.Status when blocked), note what to add.
func (r *bootstrapRun) writeGroup(o *bootstrapObject, want *logical.Group, hash, note string) {
	status := bootstrapApplied
	if o.Status == bootstrapBlocked {
		status = bootstrapBlocked
	}
	ctx := withBootstrapWrite(r.ctx, hash)
	path := "sys/identity/group/" + want.Name
	for attempt := 1; ; attempt++ {
		existing, existingHash, err := r.c.identityStore.GetGroup(r.ctx, want.Name)
		switch {
		case errors.Is(err, ErrGroupNotFound):
			if status == bootstrapBlocked {
				r.record(o)
				return
			}
			res := r.send(ctx, logical.CreateOperation, path, nil, groupBody(want), false)
			if !res.ok() {
				r.fail(o, res, true)
				return
			}
			o.Warnings = res.warnings
		case err != nil:
			r.failTransient(o, err)
			return
		case !existing.Declarative && existing.Declared == nil:
			r.conflict(o, "exists and was not created by the bootstrap block")
			return
		case existing.Declarative && existingHash == want.Hash():
		default:
			body := groupBody(want)
			body["expected_hash"] = existingHash
			res := r.send(ctx, logical.UpdateOperation, path, nil, body, false)
			if res.code == http.StatusConflict && attempt < bootstrapCompareAttempts {
				continue // changed since the comparison: compare again
			}
			if res.code == http.StatusConflict {
				// Changed at every comparison: tried again at the next retry.
				r.failTransient(o, errors.New(res.message()))
				return
			}
			if !res.ok() {
				r.fail(o, res, false)
				return
			}
			o.Warnings = res.warnings
			switch {
			case !existing.Declarative:
				o.Note = "re-adopted"
			case note == "" && existing.Declared != nil && existing.Declared.Hash == hash:
				o.Note = "drift repaired"
			}
		}
		if note != "" {
			o.Note = note
		}
		// What a write of root's identity config says, said at every run.
		if cfg, err := r.c.identityStore.IdentityConfig(r.ctx); err == nil {
			if w := r.c.denyWarning(r.ctx, cfg, &logical.Group{Name: want.Name, Rules: want.Rules, Roles: want.Roles, Declarative: true}); w != "" {
				o.Warnings = append(o.Warnings, w)
			}
		}
		o.Status = status
		r.record(o)
		return
	}
}

// revokeGroups revokes each owned group of root the block doesn't declare:
// deleted, or, when it sponsors entities or is a pending handover, emptied of
// roles and released, keeping its ID so its entities keep their sponsor.
// Either way its roles are gone.
func (r *bootstrapRun) revokeGroups(declared map[string]bool) {
	groups, _, err := r.c.identityStore.ListGroups(r.ctx, "")
	if err != nil {
		return
	}
	for _, g := range groups {
		if r.ctx.Err() != nil {
			return
		}
		if !g.Declarative || declared[g.Name] {
			continue
		}
		o := &bootstrapObject{Kind: bootstrapKindGroup, Name: g.Name}
		if p := r.carried(o); p != nil {
			r.objects = append(r.objects, p)
			continue
		}
		r.revokeGroup(o, g)
	}
}

func (r *bootstrapRun) revokeGroup(o *bootstrapObject, g *logical.Group) {
	hash := ""
	if g.Declared != nil {
		hash = g.Declared.Hash
	}
	path := "sys/identity/group/" + g.Name
	for attempt := 1; ; attempt++ {
		current, currentHash, err := r.c.identityStore.GetGroup(r.ctx, g.Name)
		if errors.Is(err, ErrGroupNotFound) || (err == nil && !current.Declarative) {
			return // gone, or no longer owned: nothing to revoke
		}
		if err != nil {
			r.failTransient(o, err)
			return
		}
		res := r.send(withBootstrapWrite(r.ctx, hash), logical.DeleteOperation, path,
			url.Values{"type": {string(logical.GroupTypeVirtual)}, "expected_hash": {currentHash}}, nil, false)
		if res.ok() {
			o.Status, o.Note = bootstrapRemoved, "deleted"
			r.record(o)
			return
		}
		if errors.As(res.err, new(*GroupSponsorsError)) {
			res = r.send(withBootstrapRelease(r.ctx, hash), logical.UpdateOperation, path, nil,
				map[string]any{"type": string(logical.GroupTypeVirtual), "roles": []string{}, "expected_hash": currentHash}, false)
			if res.ok() {
				o.Status, o.Note, o.Warnings = bootstrapRemoved, "roles removed and released", res.warnings
				r.record(o)
				return
			}
		}
		if res.code == http.StatusConflict && attempt < bootstrapCompareAttempts {
			continue
		}
		if res.code == http.StatusConflict {
			r.failTransient(o, errors.New(res.message()))
			return
		}
		r.fail(o, res, false)
		return
	}
}

// releaseMounts releases each owned auth mount of root the block doesn't
// declare, and root's auto_auth_path when the block no longer declares it.
// A released mount keeps its config and its sessions, and the API may write it
// from now on; deleting it would end every session it issued. Release is
// reversible: declared again, the mount is re-adopted.
//
// A mount something owned still goes through stays owned, and blocked: an
// owned group whose move to another mount didn't land, or root's declared
// auto_auth_path. Released, its config would be the API's while an owned
// grant still went through it. The run that moves them releases it. So
// auto_auth_path is released first: a mount it alone held goes with it.
func (r *bootstrapRun) releaseMounts() {
	r.releaseAutoAuthPath()

	var release []*MountEntry
	r.c.authLock.RLock()
	if r.c.auth != nil {
		for _, e := range r.c.auth.Entries {
			if e.Class == mountClassAuth && e.NamespaceID == namespace.RootNamespaceID && e.ownershipState() == mountOwned && r.mounts[e.Path] == nil {
				release = append(release, e)
			}
		}
	}
	r.c.authLock.RUnlock()
	var users map[string]*bootstrapObject
	if len(release) > 0 {
		users = r.mountUsers()
	}
	for _, e := range release {
		if r.ctx.Err() != nil {
			return
		}
		o := &bootstrapObject{Kind: bootstrapKindAuth, Name: strings.TrimSuffix(e.Path, "/"), Type: e.Type}
		if u := users[e.Path]; u != nil {
			o.Status, o.BlockedOn, o.transient = bootstrapBlocked, u.Kind+" "+u.Name, u.transient
			r.record(o)
			continue
		}
		released, err := r.c.releaseAuthMount(r.ctx, e, r.b.hash)
		switch {
		case err != nil:
			r.failTransient(o, err)
		case released:
			o.Status, o.Note, r.flipped = bootstrapRemoved, "released", true
			r.record(o)
		}
	}
}

// releaseAutoAuthPath releases root's auto_auth_path when the block no longer
// declares it: the value stays, and the API may change it from now on.
func (r *bootstrapRun) releaseAutoAuthPath() {
	if r.b.block.AutoAuthPath != "" {
		return
	}
	cfg, err := r.c.identityStore.IdentityConfig(r.ctx)
	if err != nil || !cfg.AutoAuthDeclared {
		return
	}
	o := &bootstrapObject{Kind: bootstrapKindSetting, Name: "auto_auth_path"}
	if p := r.carried(o); p != nil {
		r.objects = append(r.objects, p)
		return
	}
	res := r.send(withBootstrapRelease(r.ctx, ""), logical.UpdateOperation, "sys/identity/config", nil, map[string]any{}, false)
	if !res.ok() {
		r.fail(o, res, false)
		return
	}
	o.Status, o.Note = bootstrapRemoved, "released"
	r.record(o)
}

// mountUsers returns, by path ("operators/"), the owned object that still goes
// through each of root's auth mounts, as this run reports it: an owned group
// whose rule names the mount, or root's auto_auth_path while the block
// declares it. An object this run didn't report (a group it left alone) is
// reported by kind and name, and isn't transient. Block groups name their
// mounts exactly (preflight refuses a pattern), so a lookup by path finds them.
func (r *bootstrapRun) mountUsers() map[string]*bootstrapObject {
	reported := func(kind, name string) *bootstrapObject {
		for _, o := range r.objects {
			if o.Kind == kind && o.Name == name {
				return o
			}
		}
		return &bootstrapObject{Kind: kind, Name: name}
	}
	out := map[string]*bootstrapObject{}
	groups, _, _ := r.c.identityStore.ListGroups(r.ctx, "")
	for _, g := range groups {
		if !g.Declarative {
			continue
		}
		for _, rule := range g.Rules {
			for _, m := range rule["mount"] {
				if path := ruleMountPath(m); out[path] == nil {
					out[path] = reported(bootstrapKindGroup, g.Name)
				}
			}
		}
	}
	if cfg, err := r.c.identityStore.IdentityConfig(r.ctx); err == nil && cfg.AutoAuthDeclared {
		if path := strings.TrimPrefix(cfg.AutoAuthPath, authRoutePrefix); out[path] == nil {
			out[path] = reported(bootstrapKindSetting, "auto_auth_path")
		}
	}
	return out
}

// rootAuthMount returns root's auth mount at path ("operators/"), its
// ownership and the block's mark on it, read together under the auth table's
// lock; nil when there is none.
func (c *Core) rootAuthMount(path string) (*MountEntry, uint32, *logical.DeclaredMark) {
	c.authLock.RLock()
	defer c.authLock.RUnlock()
	if c.auth == nil {
		return nil, mountAPI, nil
	}
	e, _ := c.auth.findByPath(namespace.RootContext(context.Background()), path)
	if e == nil || e.Class != mountClassAuth {
		return nil, mountAPI, nil
	}
	return e, e.ownershipState(), e.Declared
}

// readBootstrapStatus returns the last run's report from the status cache;
// nil when there is none, it can't be read, or a binary of another format
// wrote it.
func (c *Core) readBootstrapStatus(ctx context.Context) *bootstrapReport {
	e, err := c.barrier.Get(ctx, bootstrapStatusPath)
	if err != nil || e == nil {
		return nil
	}
	var cache bootstrapStatusCache
	if err := json.Unmarshal(e.Value, &cache); err != nil || cache.Format != bootstrapStatusFormat {
		return nil
	}
	return &cache.bootstrapReport
}

// writeBootstrapStatus keeps report in the status cache, over whatever it
// held. A failure is logged: it costs the next run's log line, nothing else.
func (c *Core) writeBootstrapStatus(ctx context.Context, report *bootstrapReport) {
	raw, err := json.Marshal(bootstrapStatusCache{Format: bootstrapStatusFormat, bootstrapReport: *report})
	if err == nil {
		err = c.barrier.Put(ctx, &sdklogical.StorageEntry{Key: bootstrapStatusPath, Value: raw})
	}
	if err != nil {
		c.logger.Warn("bootstrap: the status cache can't be written", logger.Err(err))
	}
}

// storedAuthConfig returns the bytes of the entry the auth mount at path
// stores its config under (key, from the method's description), nil when it
// has none. Read from the mount's storage, with no request and no IdP call:
// the digest is over what is stored, secrets included, which a read masks.
func (c *Core) storedAuthConfig(ctx context.Context, path, key string) ([]byte, error) {
	if key == "" {
		key = "config"
	}
	view := c.router.MatchingStorageByAPIPath(ctx, authRoutePrefix+path)
	if view == nil {
		return nil, fmt.Errorf("no storage for %s%s", authRoutePrefix, path)
	}
	e, err := view.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("the stored config of %s%s can't be read", authRoutePrefix, path)
	}
	if e == nil {
		return nil, nil
	}
	return e.Value, nil
}

// markAuthMount stores mark on entry, a mount the block owns, after its
// config write, under the auth table's lock. A mount that left the table or
// the block's ownership meanwhile is an error.
func (c *Core) markAuthMount(ctx context.Context, entry *MountEntry, mark *logical.DeclaredMark) error {
	c.authLock.Lock()
	defer c.authLock.Unlock()
	if entry.ownershipState() != mountOwned || c.auth == nil || !slices.Contains(c.auth.Entries, entry) {
		return errors.New("the mount changed during the run")
	}
	prev := entry.Declared
	entry.setOwnership(true, mark)
	if err := c.persistAuth(ctx, nil, c.auth, entry.UUID); err != nil {
		entry.setOwnership(true, prev)
		return errors.New("the mount's mark can't be stored")
	}
	return nil
}

// readoptAuthMount marks entry, a mount the block released and the API hasn't
// written since, owned again: no request, a log line. false when it isn't
// released any more.
func (c *Core) readoptAuthMount(ctx context.Context, entry *MountEntry, blockHash string) (bool, error) {
	c.authLock.Lock()
	defer c.authLock.Unlock()
	if entry.ownershipState() != mountReleased || c.auth == nil || !slices.Contains(c.auth.Entries, entry) {
		return false, nil
	}
	prev := entry.Declared
	next := prev.Clone()
	next.ReleasedAt = time.Time{}
	entry.setOwnership(true, next)
	if err := c.persistAuth(ctx, nil, c.auth, entry.UUID); err != nil {
		entry.setOwnership(false, prev)
		return false, errors.New("the mount's mark can't be stored")
	}
	c.logger.Info("bootstrap: auth mount re-adopted", logger.String("path", authRoutePrefix+entry.Path),
		logger.String("hash", shortHash(blockHash)))
	return true, nil
}

// releaseAuthMount releases entry, a mount the block owns and no longer
// declares: its mark stays, with the time of the release, and the API may
// write it from now on. No request, a log line. false when it isn't owned any
// more.
func (c *Core) releaseAuthMount(ctx context.Context, entry *MountEntry, blockHash string) (bool, error) {
	c.authLock.Lock()
	defer c.authLock.Unlock()
	if entry.ownershipState() != mountOwned || c.auth == nil || !slices.Contains(c.auth.Entries, entry) {
		return false, nil
	}
	prev := entry.Declared
	next := prev.Clone()
	if next == nil {
		next = &logical.DeclaredMark{}
	}
	next.ReleasedAt = time.Now().UTC()
	entry.setOwnership(false, next)
	if err := c.persistAuth(ctx, nil, c.auth, entry.UUID); err != nil {
		entry.setOwnership(true, prev)
		return false, errors.New("the mount's mark can't be stored")
	}
	c.logger.Info("bootstrap: auth mount released", logger.String("path", authRoutePrefix+entry.Path),
		logger.String("hash", shortHash(blockHash)))
	return true, nil
}

// resolveSecrets resolves the references of a's sensitive config fields, the
// ones desc lists, for one write or one comparison: field to value. A
// reference that doesn't resolve is an error naming the field and the
// reference, never a value, and is retried.
func resolveSecrets(a *config.BootstrapAuth, desc authhelper.Description) (map[string]string, error) {
	var out map[string]string
	for _, field := range desc.SensitiveFields {
		v, ok := a.Config[field].(string)
		if !ok {
			continue
		}
		resolved, _, err := config.ResolveValue(field, v)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = map[string]string{}
		}
		out[field] = resolved
	}
	return out, nil
}

// declaredGroup is the group g declares as the store would hold it: roles
// sorted and without repeats, valid_until an instant in UTC, no empty
// metadata. Its Hash is what the stored group's is once written.
func declaredGroup(g *config.BootstrapGroup) (*logical.Group, error) {
	roles, err := normalizeGroupRoles(g.Roles)
	if err != nil {
		return nil, err
	}
	until, err := parseValidUntil(g.ValidUntil)
	if err != nil {
		return nil, err
	}
	if !until.IsZero() {
		until = until.Round(0).UTC()
	}
	rules := make([]logical.GroupRule, len(g.Rules))
	for i, rule := range g.Rules {
		rules[i] = logical.GroupRule(rule).Clone()
	}
	out := &logical.Group{Name: g.Name, Type: logical.GroupTypeVirtual, Description: g.Description,
		Roles: roles, Rules: rules, ValidUntil: until}
	if len(g.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(g.Metadata))
		for k, v := range g.Metadata {
			out.Metadata[k] = v
		}
	}
	return out, nil
}

// groupBody is the body of a write of g: every attribute, one the block
// leaves out sent empty, so nothing is left to merge.
func groupBody(g *logical.Group) map[string]any {
	roles := g.Roles
	if roles == nil {
		roles = []string{}
	}
	until := ""
	if !g.ValidUntil.IsZero() {
		until = g.ValidUntil.UTC().Format(time.RFC3339Nano)
	}
	metadata := g.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	return map[string]any{
		"type":        string(logical.GroupTypeVirtual),
		"description": g.Description,
		"roles":       roles,
		"rules":       g.Rules,
		"valid_until": until,
		"metadata":    metadata,
	}
}

// bootstrapBlockHash is the hash of a block as preflight checked it, hex: a
// versioned, canonical encoding of what it declares. The block holds
// references, never a secret, so its hash reveals nothing.
func bootstrapBlockHash(b *config.BootstrapBlock) string {
	if b == nil {
		return ""
	}
	type auth struct {
		Type   string         `json:"type"`
		Path   string         `json:"path"`
		Config map[string]any `json:"config"`
	}
	type group struct {
		Name        string                `json:"name"`
		Roles       []string              `json:"roles"`
		Rules       []map[string][]string `json:"rules"`
		Description string                `json:"description"`
		ValidUntil  string                `json:"valid_until"`
		Metadata    map[string]string     `json:"metadata"`
	}
	doc := struct {
		AutoAuthPath string  `json:"auto_auth_path"`
		Auths        []auth  `json:"auths"`
		Groups       []group `json:"groups"`
	}{AutoAuthPath: b.AutoAuthPath}
	for _, a := range b.Auths {
		doc.Auths = append(doc.Auths, auth{a.Type, a.Path, a.Config})
	}
	for _, g := range b.Groups {
		doc.Groups = append(doc.Groups, group{g.Name, g.Roles, g.Rules, g.Description, g.ValidUntil, g.Metadata})
	}
	return bootstrapHash("block", doc)
}

// bootstrapHash hashes v, of kind, in the versioned canonical encoding: JSON,
// whose maps encode with their keys sorted.
func bootstrapHash(kind string, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(err.Error())
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", bootstrapHashVersion, kind)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// keyedDigest is HMAC-SHA256 over b keyed with salt, hex.
func keyedDigest(salt, b []byte) string {
	m := hmac.New(sha256.New, salt)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// secretsDigest is HMAC-SHA256 keyed with salt over the resolved secrets, in
// field order, each length-prefixed; "" for none.
func secretsDigest(salt []byte, secrets map[string]string) string {
	if len(secrets) == 0 {
		return ""
	}
	fields := make([]string, 0, len(secrets))
	for f := range secrets {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	m := hmac.New(sha256.New, salt)
	for _, f := range fields {
		fmt.Fprintf(m, "%d:%s%d:%s", len(f), f, len(secrets[f]), secrets[f])
	}
	return hex.EncodeToString(m.Sum(nil))
}

// digestEqual compares two digests in constant time.
func digestEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// shortHash is the first 12 digits of a hash, as the log shows it.
func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randomHex(n int) string { return hex.EncodeToString(randomBytes(n)) }
