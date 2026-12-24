package vaultbadge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/internal/badge"
)

// This file is the badges that a secrets engine of a cloud yields: each read of
// their path issues a new credential, which ends soon.

// minTokenLife is what a cloud's access token must have left for its consumer
// to use it.
const minTokenLife = time.Minute

// checkAWSPath checks that path issues credentials of the aws engine.
func checkAWSPath(path string) error {
	if s := strings.Split(path, "/"); len(s) < 3 || s[len(s)-2] != "creds" && s[len(s)-2] != "sts" {
		return errors.New("want <mount>/creds/<role> or <mount>/sts/<role>, as the aws engine has it")
	}
	return nil
}

// gcpAccounts are what the gcp engine issues tokens for.
var gcpAccounts = []string{"roleset", "static-account", "impersonated-account"}

// checkGCPPath checks that path issues access tokens of the gcp engine, and not
// keys, which last.
func checkGCPPath(path string) error {
	s := strings.Split(path, "/")
	if len(s) >= 4 && slices.Contains(gcpAccounts, s[len(s)-3]) {
		switch s[len(s)-1] {
		case "token":
			return nil
		case "key":
			return errors.New("it issues a service account's key, which lasts; want the same path with /token")
		}
	}
	return fmt.Errorf("want <mount>/<%s>/<name>/token, as the gcp engine has it", strings.Join(gcpAccounts, "|"))
}

// issue reads the path, whose answer is a credential of its engine, into data.
// It gives the sign-in up at once: neither a session of AWS's nor an access
// token of Google's ends with it. An IAM user's key does, which is as well: it
// is refused.
func (b *pathBadge) issue(ctx context.Context, data any) error {
	err := b.readOnce(ctx, &struct {
		Data any `json:"data"`
	}{data})
	switch {
	case isStatus(err, http.StatusBadRequest):
		return fmt.Errorf("%w; check that the engine has this role, and that the role issues what the path asks for", err)
	case isStatus(err, http.StatusNotFound):
		return fmt.Errorf("%w; there is no %s secrets engine at this path", err, b.typ)
	}
	return err
}

// awsBadge yields the sessions a role of the aws engine issues.
type awsBadge struct{ *pathBadge }

var _ badge.AWSCredentials = awsBadge{}

// SignIn implements badge.Badge: it signs in and has a session issued.
func (b awsBadge) SignIn(ctx context.Context) ([]string, error) {
	_, err := b.Keys(ctx)
	return nil, err
}

// Keys implements badge.AWSCredentials.
func (b awsBadge) Keys(ctx context.Context) (badge.AWSKeys, error) {
	var data struct {
		AccessKey    string `json:"access_key"`
		SecretKey    string `json:"secret_key"`
		SessionToken string `json:"session_token"`
		// SecurityToken is the session token's name in older answers.
		SecurityToken string `json:"security_token"`
	}
	if err := b.issue(ctx, &data); err != nil {
		return badge.AWSKeys{}, b.wrap(err)
	}
	keys := badge.AWSKeys{AccessKeyID: data.AccessKey, SecretAccessKey: data.SecretKey, SessionToken: data.SessionToken}
	if keys.SessionToken == "" {
		keys.SessionToken = data.SecurityToken
	}
	switch {
	case keys.AccessKeyID == "" || keys.SecretAccessKey == "":
		return badge.AWSKeys{}, b.wrap(fmt.Errorf("%s: the answer holds no access_key or no secret_key", b.path))
	case keys.SessionToken == "":
		return badge.AWSKeys{}, b.wrap(fmt.Errorf("%s: the answer holds no session_token, so the key is an IAM user's; use a role whose credential_type is assumed_role", b.path))
	}
	return keys, nil
}

// gcpBadge yields the access tokens the gcp engine issues for an account.
type gcpBadge struct{ *pathBadge }

var _ badge.GCPToken = gcpBadge{}

// SignIn implements badge.Badge: it signs in and has a token issued.
func (b gcpBadge) SignIn(ctx context.Context) ([]string, error) {
	_, _, err := b.AccessToken(ctx)
	return nil, err
}

// AccessToken implements badge.GCPToken.
func (b gcpBadge) AccessToken(ctx context.Context) (string, time.Time, error) {
	var data struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at_seconds"`
	}
	if err := b.issue(ctx, &data); err != nil {
		return "", time.Time{}, b.wrap(err)
	}
	expiry := time.Unix(data.ExpiresAt, 0)
	switch {
	case data.Token == "" || data.ExpiresAt <= 0:
		return "", time.Time{}, b.wrap(fmt.Errorf("%s: the answer holds no token or no expires_at_seconds", b.path))
	case time.Until(expiry) < minTokenLife:
		return "", time.Time{}, b.wrap(fmt.Errorf("%s: the token expires at %s, in less than %s; check the role's ttl, and this machine's clock",
			b.path, expiry.UTC().Format(time.RFC3339), minTokenLife))
	}
	return data.Token, expiry, nil
}
