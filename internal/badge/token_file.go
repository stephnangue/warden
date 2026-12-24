package badge

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/helper"
)

// maxTokenFile bounds a token file: a signed token is a few KiB.
const maxTokenFile = 64 << 10

// defaultTokenDirs hold the service-account token every pod gets, under the
// two names of one directory. That token is for the cluster's own API:
// whoever received it could present it there.
var defaultTokenDirs = []string{
	"/var/run/secrets/kubernetes.io/serviceaccount/",
	"/run/secrets/kubernetes.io/serviceaccount/",
}

// ErrNotJWT is wrapped in the error of a token file that holds something else,
// so that a custodian may name the token an operator likely put there instead.
var ErrNotJWT = errors.New("want a signed token from the platform (a JWT)")

// TokenFile is a file that holds a signed token the platform issues the
// server and replaces before it expires, such as a projected service-account
// token. It keeps nothing of the file, and is safe for concurrent use.
type TokenFile struct {
	path     string
	audience string
}

// NewTokenFile checks path and audience, the one audience the token must
// carry. It does no I/O.
func NewTokenFile(path, audience string) (*TokenFile, error) {
	fail := func(reason string) error { return fmt.Errorf("token_file %s: %s", path, reason) }
	if !filepath.IsAbs(path) {
		// Not the value: it may be the token itself.
		return nil, errors.New("token_file: not an absolute path")
	}
	for _, dir := range defaultTokenDirs {
		if strings.HasPrefix(filepath.Clean(path), dir) {
			return nil, fail("this is the pod's default token, which the cluster's own API accepts; project one with the custodian's audience")
		}
	}
	if audience == "" {
		return nil, errors.New("audience is required with token_file")
	}
	return &TokenFile{path: path, audience: audience}, nil
}

// Path returns the file's path.
func (f *TokenFile) Path() string { return f.path }

// Read returns the token the file holds now: each sign-in reads it again,
// since the platform replaces it. It checks what a sign-in would otherwise be
// refused for with no reason given: that the content is a JWT, has not
// expired, and is for this audience and no other. It verifies no signature.
//
// The error names the file and never holds the token.
func (f *TokenFile) Read() (string, error) {
	b, err := config.ReadBoundedFile(f.path, maxTokenFile)
	if err != nil {
		return "", fmt.Errorf("token_file %s: %w", f.path, err)
	}
	token := strings.TrimSpace(string(b))
	if err := f.check(token, time.Now()); err != nil {
		return "", fmt.Errorf("token_file %s: %w", f.path, err)
	}
	return token, nil
}

func (f *TokenFile) check(token string, now time.Time) error {
	if token == "" {
		return errors.New("empty")
	}
	_, claims, err := helper.ParseJWTUnverified(token)
	if err != nil {
		return ErrNotJWT
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		return errors.New("the token has no expiry (exp)")
	}
	if exp <= float64(now.Unix()) {
		return fmt.Errorf("the token expired at %s; the platform no longer replaces it",
			time.Unix(int64(exp), 0).UTC().Format(time.RFC3339))
	}
	// aud is a string, or a list of them.
	audiences, ok := claims["aud"].([]any)
	if !ok {
		audiences = []any{claims["aud"]}
	}
	if len(audiences) != 1 || audiences[0] != f.audience {
		return fmt.Errorf("the token's audience is not %q alone; whoever else it names would accept it too", f.audience)
	}
	return nil
}
