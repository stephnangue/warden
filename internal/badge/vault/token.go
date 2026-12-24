package vaultbadge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

	// maxTokenLifetime caps the lifetime the server gives a token, so that no
	// answer overflows.
	maxTokenLifetime = 365 * 24 * time.Hour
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
		return "", fmt.Errorf("%s: sign-in failed: %w", s.name, err)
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
	if err := s.custodian.call(ctx, path, "", proof, &answer); err != nil {
		var refused *statusError
		if errors.As(err, &refused) && (refused.code == http.StatusBadRequest || refused.code == http.StatusForbidden) {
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
	seconds := min(answer.Auth.LeaseDuration, int64(maxTokenLifetime/time.Second))
	return answer.Auth.ClientToken, time.Duration(seconds) * time.Second, nil
}

// release revokes token, best effort: it expires soon anyway. A token that
// refused says the server refused may have been one that is no longer valid,
// which it then refuses to revoke too.
func (s *session) release(token string, refused bool) {
	// The server keeps no record of a batch token, and refuses to revoke one.
	if strings.HasPrefix(token, "hvb.") || strings.HasPrefix(token, "b.") {
		return
	}
	// Whoever forgets the badge may be stopping, its own context done.
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	err := s.custodian.call(ctx, "auth/token/revoke-self", token, nil, nil)
	var status *statusError
	if refused && errors.As(err, &status) && status.code == http.StatusForbidden {
		return
	}
	if err != nil && s.custodian.log != nil {
		s.custodian.log.Warn("could not revoke a token; it is valid until it expires", logger.String("badge", s.name), logger.Err(err))
	}
}

// statusError is an answer that isn't a success. It holds the status alone:
// what the server says may quote what it was sent.
type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string {
	if e.code >= 300 && e.code < 400 {
		return fmt.Sprintf("%s: the server redirects elsewhere (%d), which is not followed; set address to the server that answers", e.path, e.code)
	}
	return fmt.Sprintf("%s: the server answered %d", e.path, e.code)
}

// call posts body to path, with token when it isn't empty, and decodes the
// answer into out unless it is nil.
func (c *custodian) call(ctx context.Context, path, token string, body, out any) error {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address.JoinPath("v1", path).String(), bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	// A connection keeps the certificate it was opened with. Kept open from one
	// sign-in to the next, it would show the server one that has been renewed
	// since, and go on doing so once that has expired.
	req.Close = c.clientCert != nil
	req.Header.Set("Content-Type", "application/json")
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

// tokenBadge yields the session's token itself, for a consumer that talks to
// the server with a client of its own.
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

// Address implements badge.TokenSession.
func (b *tokenBadge) Address() string { return b.custodian.address.String() }

// Namespace implements badge.TokenSession.
func (b *tokenBadge) Namespace() string { return b.custodian.namespace }

// TLS implements badge.TokenSession.
func (b *tokenBadge) TLS() (*tls.Config, error) {
	conn, err := b.custodian.connect()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.name, err)
	}
	return conn.tls.Clone(), nil
}
