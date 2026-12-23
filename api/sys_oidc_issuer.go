package api

import (
	"context"
	"net/http"
	"time"
)

const oidcIssuerConfigPath = "/v1/sys/oidc-issuer/config"

// OIDCIssuerConfig is the OIDC issuer's configuration as the server returns it.
// The issuer is global: only the root namespace reads or writes it. Until it is
// first configured only Enabled is set, to false.
type OIDCIssuerConfig struct {
	Enabled   bool
	IssuerURL string
	// Ready reports whether the issuer has a key to sign with.
	Ready bool

	// The durations in effect, defaults included; a zero KeyRotationPeriod
	// means signing keys are not rotated.
	AssertionTTL      time.Duration
	KeyRotationPeriod time.Duration
	JWKSCacheTTL      time.Duration
	RetiredKeyGrace   time.Duration

	// Publisher is the publisher's configuration, each secret shown as the
	// mask; nil when there is no publisher.
	Publisher map[string]string

	// PublisherError is why the active node can't use the publisher, empty when
	// it can: its config doesn't declare the badge the publisher names, say.
	// The node then serves the documents from its own endpoint only.
	PublisherError string

	// Publication is how publishing goes on the active node since the issuer was
	// last set up there; nil when nothing has been published or has failed.
	Publication *OIDCPublication

	// KeyRotation is the signing-key rotation's state, set while keys are
	// rotated; PublisherRotation is the publisher credential's, set while that
	// is rotated.
	KeyRotation       *OIDCRotationStatus
	PublisherRotation *OIDCRotationStatus

	// Signer says where the active signing key is held.
	Signer *OIDCSigner

	Warnings []string
}

// OIDCPublication is how publishing the issuer's documents goes. LastError and
// LastErrorAt are those of the last publish, when it failed: it is tried again
// until it succeeds, which clears them. A time that isn't known is zero.
type OIDCPublication struct {
	LastPublishedAt time.Time `json:"last_published_at"`
	LastError       string    `json:"last_error"`
	LastErrorAt     time.Time `json:"last_error_at"`
}

// OIDCRotationStatus is the state of a rotation. A time the server has not
// recorded is zero.
type OIDCRotationStatus struct {
	Running       bool      `json:"running"`
	LastRotatedAt time.Time `json:"last_rotated_at"`
	NextRotation  time.Time `json:"next_rotation"`
	LastError     string    `json:"last_error"`
	LastErrorAt   time.Time `json:"last_error_at"`
}

// OIDCSigner says where the issuer's active signing key is held: Mode is
// "in_process" or "external_kms", and Backend names the KMS for the latter.
type OIDCSigner struct {
	Mode    string `json:"mode"`
	Backend string `json:"backend"`
}

// oidcIssuerConfigWire is the read as sent: durations in whole seconds.
type oidcIssuerConfigWire struct {
	Enabled           bool                `json:"enabled"`
	IssuerURL         string              `json:"issuer_url"`
	Ready             bool                `json:"ready"`
	AssertionTTL      int64               `json:"assertion_ttl"`
	KeyRotationPeriod int64               `json:"key_rotation_period"`
	JWKSCacheTTL      int64               `json:"jwks_cache_ttl"`
	RetiredKeyGrace   int64               `json:"retired_key_grace"`
	Publisher         map[string]string   `json:"publisher"`
	PublisherError    string              `json:"publisher_error"`
	Publication       *OIDCPublication    `json:"publication"`
	KeyRotation       *OIDCRotationStatus `json:"key_rotation"`
	PublisherRotation *OIDCRotationStatus `json:"publisher_rotation"`
	Signer            *OIDCSigner         `json:"signer"`
	Warnings          []string            `json:"warnings"`
}

// OIDCIssuerConfigInput is the body of an OIDC issuer configuration write. The
// write is partial: a nil field keeps the stored value. Durations are sent in
// whole seconds, a fraction of a second dropped. A zero AssertionTTL,
// JWKSCacheTTL or RetiredKeyGrace resets it to the default; a zero
// KeyRotationPeriod stops signing-key rotation.
type OIDCIssuerConfigInput struct {
	Enabled           *bool
	IssuerURL         *string
	AssertionTTL      *time.Duration
	KeyRotationPeriod *time.Duration
	JWKSCacheTTL      *time.Duration
	RetiredKeyGrace   *time.Duration

	// Publisher is merged key by key over the stored publisher: a key left
	// out keeps its value, and a change of type drops the old type's keys. A
	// secret sent empty, or as the mask a read shows, keeps the stored secret,
	// so a publisher read back can be sent as it is with one key changed. A
	// "badge" drops the stored credentials, and one sent empty clears it.
	Publisher map[string]string
}

// body renders in as the request body, sending only the fields it sets.
func (in *OIDCIssuerConfigInput) body() map[string]any {
	out := map[string]any{}
	if in == nil {
		return out
	}
	if in.Enabled != nil {
		out["enabled"] = *in.Enabled
	}
	if in.IssuerURL != nil {
		out["issuer_url"] = *in.IssuerURL
	}
	for key, d := range map[string]*time.Duration{
		"assertion_ttl":       in.AssertionTTL,
		"key_rotation_period": in.KeyRotationPeriod,
		"jwks_cache_ttl":      in.JWKSCacheTTL,
		"retired_key_grace":   in.RetiredKeyGrace,
	} {
		if d != nil {
			out[key] = int64(*d / time.Second)
		}
	}
	if in.Publisher != nil {
		out["publisher"] = in.Publisher
	}
	return out
}

// OIDCIssuerConfigWriteOutput is what a configuration write answers. Read the
// configuration back for the rest of it.
type OIDCIssuerConfigWriteOutput struct {
	Enabled   bool     `json:"enabled"`
	IssuerURL string   `json:"issuer_url"`
	Ready     bool     `json:"ready"`
	Warnings  []string `json:"warnings,omitempty"`
}

// ReadOIDCIssuerConfig reads the OIDC issuer's configuration.
func (c *Sys) ReadOIDCIssuerConfig() (*OIDCIssuerConfig, error) {
	return c.ReadOIDCIssuerConfigWithContext(context.Background())
}

// ReadOIDCIssuerConfigWithContext reads the OIDC issuer's configuration with
// context.
func (c *Sys) ReadOIDCIssuerConfigWithContext(ctx context.Context) (*OIDCIssuerConfig, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	var w oidcIssuerConfigWire
	r := c.c.NewRequest(http.MethodGet, oidcIssuerConfigPath)
	if err := c.dataRequest(ctx, r, &w, "OIDC issuer configuration"); err != nil {
		return nil, err
	}
	return &OIDCIssuerConfig{
		Enabled:           w.Enabled,
		IssuerURL:         w.IssuerURL,
		Ready:             w.Ready,
		AssertionTTL:      time.Duration(w.AssertionTTL) * time.Second,
		KeyRotationPeriod: time.Duration(w.KeyRotationPeriod) * time.Second,
		JWKSCacheTTL:      time.Duration(w.JWKSCacheTTL) * time.Second,
		RetiredKeyGrace:   time.Duration(w.RetiredKeyGrace) * time.Second,
		Publisher:         w.Publisher,
		PublisherError:    w.PublisherError,
		Publication:       w.Publication,
		KeyRotation:       w.KeyRotation,
		PublisherRotation: w.PublisherRotation,
		Signer:            w.Signer,
		Warnings:          w.Warnings,
	}, nil
}

// WriteOIDCIssuerConfig writes the fields input sets to the OIDC issuer's
// configuration.
func (c *Sys) WriteOIDCIssuerConfig(input *OIDCIssuerConfigInput) (*OIDCIssuerConfigWriteOutput, error) {
	return c.WriteOIDCIssuerConfigWithContext(context.Background(), input)
}

// WriteOIDCIssuerConfigWithContext writes the OIDC issuer's configuration with
// context.
func (c *Sys) WriteOIDCIssuerConfigWithContext(ctx context.Context, input *OIDCIssuerConfigInput) (*OIDCIssuerConfigWriteOutput, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPut, oidcIssuerConfigPath)
	if err := r.SetJSONBody(input.body()); err != nil {
		return nil, err
	}
	var out OIDCIssuerConfigWriteOutput
	if err := c.dataRequest(ctx, r, &out, "OIDC issuer configuration"); err != nil {
		return nil, err
	}
	return &out, nil
}
