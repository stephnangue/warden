package vaultbadge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

const (
	// maxAnswer bounds an answer of the server.
	maxAnswer = 1 << 20

	// revokeTimeout bounds the revocation of a token, which a step-down or a
	// shutdown waits on.
	revokeTimeout = 3 * time.Second

	// maxLifetime caps the lifetime the server gives a token or a password, so
	// that no answer overflows.
	maxLifetime = 365 * 24 * time.Hour
)

// session is one sign-in to the server as one role, and the token it holds.
// Every badge has its own, so its own policy on the server.
//
// A token is never renewed: a new sign-in replaces it, which its maximum
// lifetime doesn't stop, and which needs no permission.
type session struct {
	custodian *custodian
	role      string
	// name is the badge in full, for logs and errors.
	name  string
	cache *badge.Cache[string]
}

func newSession(c *custodian, typ badge.Type, name, role string) *session {
	s := &session{
		custodian: c,
		role:      role,
		name:      fmt.Sprintf(`custodian "vault": badge %q %q`, typ, name),
	}
	s.cache = badge.NewCache(s.name, c.log, s.login, s.release)
	return s
}

func (s *session) Token(ctx context.Context) (string, error) {
	return s.named(s.cache.Get(ctx))
}

func (s *session) TokenRefused(ctx context.Context, token string) (string, error) {
	return s.named(s.cache.Refused(ctx, token))
}

func (s *session) named(token string, err error) (string, error) {
	if err != nil {
		return "", s.wrap(signInFailed(err))
	}
	return token, nil
}

// Forget implements badge.Badge.
func (s *session) Forget() { s.cache.Forget() }

// login signs in with what the server's platform gives it now.
func (s *session) login(ctx context.Context) (string, time.Duration, error) {
	proof, err := s.custodian.proof(s.role)
	if err != nil {
		return "", 0, err
	}
	path := "auth/" + s.custodian.authMount + "/login"
	var answer struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := s.custodian.call(ctx, http.MethodPost, path, "", proof, &answer); err != nil {
		if isStatus(err, http.StatusBadRequest, http.StatusForbidden) {
			return "", 0, fmt.Errorf("%w; %s", err, s.custodian.refusedHint(s.role))
		}
		return "", 0, err
	}
	if answer.Auth.ClientToken == "" {
		return "", 0, fmt.Errorf("%s: the answer holds no token", path)
	}
	if answer.Auth.LeaseDuration <= 0 {
		return "", 0, fmt.Errorf("%s: the token has no lifetime; set one on the role %q", path, s.role)
	}
	seconds := min(answer.Auth.LeaseDuration, int64(maxLifetime/time.Second))
	return answer.Auth.ClientToken, time.Duration(seconds) * time.Second, nil
}

// revoke revokes token, best effort: it expires soon anyway.
func (s *session) revoke(token string) { s.release(token, false) }

// release is revoke, of a token that refused says the server refused: it may
// have been one that is no longer valid, which it then refuses to revoke too.
func (s *session) release(token string, refused bool) {
	// The server keeps no record of a batch token, and refuses to revoke one.
	if strings.HasPrefix(token, "hvb.") || strings.HasPrefix(token, "b.") {
		return
	}
	// Whoever forgets the badge may be stopping, its own context done.
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	err := s.custodian.call(ctx, http.MethodPost, "auth/token/revoke-self", token, nil, nil)
	if refused && isStatus(err, http.StatusForbidden) {
		return
	}
	if err != nil && s.custodian.log != nil {
		s.custodian.log.Warn("could not revoke a token; it is valid until it expires", logger.String("badge", s.name), logger.Err(err))
	}
}

// read reads path into out with the session's token. A token the server refuses
// is replaced once: it may have been revoked. A second refusal is the policy's.
// The error doesn't name the badge.
func (s *session) read(ctx context.Context, path string, out any) error {
	token, err := s.cache.Get(ctx)
	if err != nil {
		return signInFailed(err)
	}
	err = s.custodian.call(ctx, http.MethodGet, path, token, nil, out)
	// A read that has ended signs in no more: Forget, which ends it, revokes the
	// token.
	if !isStatus(err, http.StatusForbidden) || ctx.Err() != nil {
		return err
	}
	next, refusedErr := s.cache.Refused(ctx, token)
	if refusedErr != nil {
		return signInFailed(refusedErr)
	}
	// A token obtained moments ago comes back as it is.
	if next != token {
		if err = s.custodian.call(ctx, http.MethodGet, path, next, nil, out); !isStatus(err, http.StatusForbidden) {
			return err
		}
	}
	return fmt.Errorf("%w; the policy of the auth role %q must allow reading this path", err, s.role)
}

func signInFailed(err error) error { return fmt.Errorf("sign-in failed: %w", err) }

// wrap names the badge in err.
func (s *session) wrap(err error) error { return fmt.Errorf("%s: %w", s.name, err) }

// isStatus reports whether err is an answer with one of codes.
func isStatus(err error, codes ...int) bool {
	var answered *statusError
	return errors.As(err, &answered) && slices.Contains(codes, answered.code)
}

// statusError is an answer that isn't a success. It holds the status alone:
// what the server says may quote what it was sent.
type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string {
	if e.code >= 300 && e.code < 400 {
		return fmt.Sprintf("%s: the server redirects elsewhere (%d), which is not followed; a cluster does so while it has no leader, and if it goes on, set address to the server that answers", e.path, e.code)
	}
	return fmt.Sprintf("%s: the server answered %d", e.path, e.code)
}

// call sends body, unless it is nil, to path, with token when it isn't empty,
// and decodes the answer into out unless it is nil.
func (c *custodian) call(ctx context.Context, method, path, token string, body, out any) error {
	conn, err := c.connect()
	if err != nil {
		return err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.address.JoinPath("v1", path).String(), bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	// A connection keeps the certificate it was opened with. Kept open from one
	// sign-in to the next, it would show the server one that has been renewed
	// since, and go on doing so once that has expired.
	req.Close = c.clientCert != nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// An agent in front of the server may ask for it, against forged requests.
	req.Header.Set("X-Vault-Request", "true")
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := conn.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &statusError{path: path, code: resp.StatusCode}
	}
	if err != nil {
		return fmt.Errorf("%s: the answer broke off: %w", path, err)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		// Not the decoder's own error, which may quote the answer.
		return fmt.Errorf("%s: the answer is not the JSON expected", path)
	}
	return nil
}

// tokenBadge yields the session itself, for a consumer that talks to the
// server with a client of its own.
type tokenBadge struct {
	*session
	badgeName string
}

var _ badge.TokenSession = (*tokenBadge)(nil)

func newTokenBadge(c *custodian, name, role string) *tokenBadge {
	return &tokenBadge{session: newSession(c, badge.TypeToken, name, role), badgeName: name}
}

func (b *tokenBadge) Type() badge.Type { return badge.TypeToken }
func (b *tokenBadge) Name() string     { return b.badgeName }

// Describe implements badge.Badge.
func (b *tokenBadge) Describe() string { return "auth role: " + b.role }

// SignIn implements badge.Badge.
func (b *tokenBadge) SignIn(ctx context.Context) ([]string, error) {
	_, err := b.Token(ctx)
	return nil, err
}

// Address implements badge.TokenSession.
func (b *tokenBadge) Address() string { return b.custodian.address.String() }

// Namespace implements badge.TokenSession.
func (b *tokenBadge) Namespace() string { return b.custodian.namespace }

// Transport implements badge.TokenSession.
func (b *tokenBadge) Transport() (http.RoundTripper, error) {
	conn, err := b.custodian.connect()
	if err != nil {
		return nil, b.wrap(err)
	}
	return &signedIn{session: b.session, next: conn.consumers}, nil
}

// signedIn is a transport that gives each request the session's token. It is
// safe for concurrent use, as next is.
type signedIn struct {
	session *session
	next    http.RoundTripper
}

// RoundTrip implements http.RoundTripper. A token the server refuses is
// replaced once: it may have been revoked. A second refusal is the policy's,
// and the server's answer.
func (t *signedIn) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.token(req)
	if err != nil {
		closeBody(req)
		return nil, err
	}
	resp, err := t.send(req, req.Body, token)
	// A request that has ended signs in no more: its consumer may have stopped,
	// and the token been revoked for that.
	if err != nil || resp.StatusCode != http.StatusForbidden || req.Context().Err() != nil {
		return resp, err
	}
	// The body is spent.
	if req.GetBody == nil && req.Body != nil && req.Body != http.NoBody {
		return resp, nil
	}
	next, err := t.session.TokenRefused(req.Context(), token)
	// A token obtained moments ago comes back as it is. A sign-in that fails is
	// logged by the cache, and the refusal stays the answer.
	if err != nil || next == token {
		return resp, nil
	}
	var body io.ReadCloser
	if req.GetBody != nil {
		if body, err = req.GetBody(); err != nil {
			return resp, nil
		}
	}
	// Read to its end, so that the connection is used again.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswer))
	resp.Body.Close()
	return t.send(req, body, next)
}

// token returns the token for req, which must be for the server itself.
func (t *signedIn) token(req *http.Request) (string, error) {
	if err := req.Context().Err(); err != nil {
		return "", err
	}
	if to := t.session.custodian.address; req.URL.Scheme != to.Scheme || req.URL.Host != to.Host {
		return "", t.session.wrap(fmt.Errorf("a request to %s://%s: the token is for %s only", req.URL.Scheme, req.URL.Host, to))
	}
	return t.session.Token(req.Context())
}

// send sends a copy of req with body and token: a transport may not change the
// request it is given.
func (t *signedIn) send(req *http.Request, body io.ReadCloser, token string) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Body = body
	out.Header.Set("X-Vault-Token", token)
	resp, err := t.next.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	// The consumer's client may follow a redirect, or take it for an answer.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, t.session.wrap(&statusError{path: req.URL.Path, code: resp.StatusCode})
	}
	return resp, nil
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close()
	}
}
