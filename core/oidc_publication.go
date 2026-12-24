package core

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/stephnangue/warden/credential"
)

const (
	// oidcPublishRetryMin and oidcPublishRetryMax bound the wait before a failed
	// publish is tried again: it doubles from one to the other.
	oidcPublishRetryMin = time.Second
	oidcPublishRetryMax = 5 * time.Minute
)

// A setup of the issuer waits on its publish no longer than this, and leaves
// the rest to the rotation loop, which has no such bound. A publish may be slow
// and work: Entra ID can take a minute to accept a new client secret. They are
// vars so that tests can shorten them.
var (
	// oidcUnsealPublishTimeout is for a node that becomes active, and serves no
	// request until it has.
	oidcUnsealPublishTimeout = 5 * time.Second
	// oidcWritePublishTimeout is for a config write, whose client waits.
	oidcWritePublishTimeout = 25 * time.Second
)

// errNextKeysUnpublished means a rotation can't promote the next keys: no
// verifier can have them yet.
var errNextKeysUnpublished = errors.New("oidc issuer: the next signing keys aren't published yet; the current ones go on signing until they are")

// oidcPublication is what the active node has published of its issuer's
// documents with one publisher. Each setup of the issuer begins a new one, and
// publishes: another publisher may have none of the keys. So nothing of it is
// stored.
//
// Its publishes are made one at a time, by the setup and then by the rotation
// loop, so an older key set never replaces a newer one. The mutex is for the
// readers of its status. A nil publication is that of an issuer with no
// publisher: it publishes nothing, and has nothing pending.
type oidcPublication struct {
	publisher JWKSPublisher

	mu sync.Mutex
	// nextSince is when the issuer's next keys were first published, zero while
	// they aren't.
	nextSince time.Time
	status    oidcPublicationStatus
}

// oidcPublicationStatus is how publishing goes, for the read API.
type oidcPublicationStatus struct {
	LastPublishedAt time.Time
	// LastError and LastErrorAt are those of the last publish, when it failed.
	LastError   string
	LastErrorAt time.Time
}

// newOIDCPublication returns the publication of publisher, nil when there is
// none.
func newOIDCPublication(publisher JWKSPublisher) *oidcPublication {
	if publisher == nil {
		return nil
	}
	return &oidcPublication{publisher: publisher}
}

// unusablePublisher stands in for the publisher that this node couldn't build,
// and fails with the reason.
type unusablePublisher struct{ err error }

func (unusablePublisher) Type() string { return "unusable" }

// Publish implements JWKSPublisher.
func (p unusablePublisher) Publish(context.Context, []byte, []byte) error { return p.err }

// publish publishes issuer's documents. It does nothing while the issuer isn't
// ready. A JWT the publisher signs to obtain its token is recorded for ctx's
// request, a config write's, or else under the publish trigger.
func (p *oidcPublication) publish(ctx context.Context, issuer *OIDCIssuer) error {
	if p == nil || issuer == nil || !issuer.Ready() {
		return nil
	}
	err := p.send(ctx, issuer)

	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if err != nil {
		p.status.LastError, p.status.LastErrorAt = err.Error(), now
		return err
	}
	p.status = oidcPublicationStatus{LastPublishedAt: now}
	if p.nextSince.IsZero() {
		p.nextSince = now
	}
	return nil
}

func (p *oidcPublication) send(ctx context.Context, issuer *OIDCIssuer) error {
	ctx = credential.WithAssertionTrigger(ctx, credential.TriggerPublish)
	discovery, err := issuer.DiscoveryDocument(issuer.IssuerURL() + "/" + oidcJWKSObjectPath)
	if err != nil {
		return err
	}
	jwks, err := issuer.JWKS()
	if err != nil {
		return err
	}
	return p.publisher.Publish(ctx, discovery, jwks)
}

// nextKeysReplaced says that the issuer has new next keys, not published yet.
func (p *oidcPublication) nextKeysReplaced() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nextSince = time.Time{}
}

// nextKeysSince returns when the next keys were first published, zero while
// they aren't.
func (p *oidcPublication) nextKeysSince() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.nextSince
}

// pending reports whether the issuer has keys that aren't published.
func (p *oidcPublication) pending() bool {
	return p != nil && p.nextKeysSince().IsZero()
}

// outcome returns how publishing goes.
func (p *oidcPublication) outcome() oidcPublicationStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status
}

// oidcPublishRetryWait is the wait after the failures-th failure in a row.
func oidcPublishRetryWait(failures int) time.Duration {
	wait := oidcPublishRetryMax
	if shift := failures - 1; shift < 9 { // 1 s to 256 s
		wait = oidcPublishRetryMin << shift
	}
	return jitterDuration(wait, 0.2)
}

// oidcPublishError is a setup's failure to publish an issuer that is otherwise
// set up, and that goes on trying to.
type oidcPublishError struct{ err error }

func (e *oidcPublishError) Error() string {
	return "issuer configured but publishing failed; it is tried again until it succeeds: " + e.err.Error()
}

func (e *oidcPublishError) Unwrap() error { return e.err }
