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

// checkAzurePath checks that path issues credentials of the azure engine.
func checkAzurePath(path string) error {
	if s := strings.Split(path, "/"); len(s) < 3 || s[len(s)-2] != "creds" {
		return errors.New("want <mount>/creds/<role>, as the azure engine has it")
	}
	return nil
}

// issue reads the path, whose answer is a credential of its engine, into data.
// It gives the sign-in up at once: neither a session of AWS's nor an access
// token of Google's ends with it. An IAM user's key does, which is as well: it
// is refused.
func (b *pathBadge) issue(ctx context.Context, data any) error {
	return b.notIssued(b.readOnce(ctx, &struct {
		Data any `json:"data"`
	}{data}))
}

// notIssued says where to look for the cause of err, if there is one.
func (b *pathBadge) notIssued(err error) error {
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

// azureBadge yields the client secrets a role of the azure engine issues.
//
// The engine deletes a secret as its lease ends, or the token it was issued
// under. But Entra ID may not find a secret that it created moments ago, which
// the engine takes for one that is deleted: the secret then stays, for years.
// So this badge revokes no token. The secret goes once the token or the lease
// expires, when Entra ID has long known it.
type azureBadge struct{ *pathBadge }

var _ badge.AzureClientSecret = azureBadge{}

// minSecretLife is what a client secret must have before the engine deletes it:
// time for Entra ID to know it everywhere, and for the caller to use it.
const minSecretLife = 5 * time.Minute

// azureRetryWaits are the waits before the engine is asked again after it
// answered 500: Entra ID often refuses a new secret, for "concurrent requests",
// and then has created none. A var so that tests can shorten them.
var azureRetryWaits = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 3 * time.Second}

// SignIn implements badge.Badge: it signs in and has a client secret issued.
func (b azureBadge) SignIn(ctx context.Context) ([]string, error) {
	_, err := b.ClientSecret(ctx)
	return nil, err
}

// ClientSecret implements badge.AzureClientSecret.
func (b azureBadge) ClientSecret(ctx context.Context) (badge.AzureSecret, error) {
	token, life, err := b.login(ctx)
	if err != nil {
		return badge.AzureSecret{}, b.wrap(signInFailed(err))
	}
	if life < minSecretLife {
		b.revoke(token) // nothing is issued under it
		return badge.AzureSecret{}, b.wrap(fmt.Errorf("the token of the auth role %q lasts %s, and the client secret no longer; give the role a token_ttl of %s or more", b.role, life, minSecretLife))
	}

	var answer struct {
		LeaseDuration int64 `json:"lease_duration"`
		Data          struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		} `json:"data"`
	}
	err = b.readWith(ctx, token, &answer)
	for _, wait := range azureRetryWaits {
		if !isStatus(err, http.StatusInternalServerError) {
			break
		}
		select {
		case <-ctx.Done():
			return badge.AzureSecret{}, b.wrap(err)
		case <-time.After(wait):
		}
		err = b.readWith(ctx, token, &answer)
	}
	lease := time.Duration(min(answer.LeaseDuration, int64(maxLifetime/time.Second))) * time.Second
	switch {
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		return badge.AzureSecret{}, b.wrap(fmt.Errorf("%w; a role that creates an application at each read may be too slow: name an existing one in the role's application_object_id", err))
	case err != nil:
		return badge.AzureSecret{}, b.wrap(b.notIssued(err))
	case answer.Data.ClientID == "" || answer.Data.ClientSecret == "":
		return badge.AzureSecret{}, b.wrap(fmt.Errorf("%s: the answer holds no client_id or no client_secret", b.path))
	case lease < minSecretLife:
		return badge.AzureSecret{}, b.wrap(fmt.Errorf("%s: the client secret's lease lasts %s; give the engine's role a ttl of %s or more", b.path, lease, minSecretLife))
	}
	return badge.AzureSecret{ClientID: answer.Data.ClientID, ClientSecret: answer.Data.ClientSecret}, nil
}
