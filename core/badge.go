package core

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/oauth2"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

// This file is the only one of core that knows badges: one signs in as the
// server itself, which nothing that serves a request may do.

// BadgeSet is the badges of the server's config. The publisher's is looked up
// here and not at the server's start, since its config is stored.
type BadgeSet interface {
	Lookup(name string, c badge.Consumer) (badge.Badge, error)
}

// publisherBadgeTypes are the badge types that each publisher type takes: that
// of its cloud, whose credentials are short-lived, before kv.
var publisherBadgeTypes = map[string][]badge.Type{
	"s3":         {badge.TypeAWS, badge.TypeKV},
	"gcs":        {badge.TypeGCP, badge.TypeKV},
	"azure_blob": {badge.TypeAzure, badge.TypeKV},
	"http_put":   {badge.TypeKV},
}

// publisherKVFields are the fields that each publisher type reads through a kv
// badge. They are named as in the publisher's own config.
var publisherKVFields = map[string][]string{
	"s3":         {"access_key_id", "secret_access_key"},
	"gcs":        {"credentials_json"},
	"azure_blob": {"client_id", "client_secret"},
	"http_put":   {"auth_value"},
}

// badgePublisher is a publisher whose credentials a badge yields. They are
// obtained at each publish and dropped after it: a publish is rare, and one made
// after they were replaced uses the new ones. So it holds nothing to rotate.
type badgePublisher struct {
	config       publisherConfig
	cacheControl string
	gate         *credential.AssertionGate
	badge        badge.Badge
}

// newPublisher builds the publisher that cfg describes, nil for none. With a
// badge it checks all but the credentials, and doesn't obtain them.
func (c *Core) newPublisher(cfg publisherConfig, cacheControl string) (JWKSPublisher, error) {
	if cfg.Badge == "" {
		return newJWKSPublisher(cfg, cacheControl, c.assertionGate)
	}
	if err := cfg.checkTarget(); err != nil {
		return nil, err
	}
	badges := c.badges
	if badges == nil {
		badges = &badge.Set{}
	}
	b, err := badges.Lookup(cfg.Badge, badge.Consumer{Kind: "publisher", Type: cfg.Type, Takes: publisherBadgeTypes[cfg.Type]})
	if err != nil {
		return nil, err
	}
	return &badgePublisher{config: cfg, cacheControl: cacheControl, gate: c.assertionGate, badge: b}, nil
}

// standbyCheckTimeout bounds what a node does before it first contends for
// leadership.
const standbyCheckTimeout = 5 * time.Second

// checkPublisherBadge logs an error when this node can't use the badge that the
// stored publisher names. A node calls it as it becomes a standby: it sets the
// issuer up only once it is active, and whoever runs it should know before.
func (c *Core) checkPublisherBadge() {
	ctx, cancel := context.WithTimeout(context.Background(), standbyCheckTimeout)
	defer cancel()
	cfg, err := loadIssuerConfig(ctx, NewBarrierView(c.barrier, oidcIssuerStorePrefix))
	if err != nil {
		c.logger.Debug("oidc issuer: the publisher's badge isn't checked before this node is active", logger.Err(err))
		return
	}
	if cfg == nil || !cfg.Enabled || cfg.Publisher.Badge == "" {
		return
	}
	if _, err := c.newPublisher(cfg.Publisher, ""); err != nil {
		c.logger.Error("oidc issuer: the publisher can't be used on this node; once active, it will serve from the built-in endpoint only, and rotate no signing key", logger.Err(err))
	}
}

func (p *badgePublisher) Type() string { return p.config.Type }

// Publish implements JWKSPublisher.
func (p *badgePublisher) Publish(ctx context.Context, discovery, jwks []byte) error {
	keyed, err := p.keyed(ctx)
	if err != nil {
		return err
	}
	return keyed.Publish(ctx, discovery, jwks)
}

// keyed obtains the credentials and returns the publisher that uses them, for
// the caller alone.
func (p *badgePublisher) keyed(ctx context.Context) (JWKSPublisher, error) {
	cfg := p.config
	// The badge implements the interface of its type: the set of badges checks
	// it. And its type is one that publisherBadgeTypes has for the publisher's.
	switch typ := p.badge.Type(); typ {
	case badge.TypeKV:
		fields, err := p.badge.(badge.KVEntry).Entry(ctx, publisherKVFields[cfg.Type]...)
		if err != nil {
			return nil, fmt.Errorf("oidc publisher: %w", err)
		}
		for name, value := range fields {
			if err := setPublisherField(&cfg, name, value); err != nil {
				return nil, err
			}
		}
		return newJWKSPublisher(cfg, p.cacheControl, p.gate)

	case badge.TypeAWS:
		keys, err := p.badge.(badge.AWSCredentials).Keys(ctx)
		if err != nil {
			return nil, fmt.Errorf("oidc publisher: %w", err)
		}
		cfg.AccessKeyID, cfg.SecretAccessKey = keys.AccessKeyID, keys.SecretAccessKey
		return newS3SessionPublisher(cfg, keys.SessionToken, p.cacheControl)

	case badge.TypeGCP:
		token, expiry, err := p.badge.(badge.GCPToken).AccessToken(ctx)
		if err != nil {
			return nil, fmt.Errorf("oidc publisher: %w", err)
		}
		return newGCSTokenPublisher(cfg, &oauth2.Token{AccessToken: token, Expiry: expiry}, p.cacheControl), nil

	case badge.TypeAzure:
		secret, err := p.badge.(badge.AzureClientSecret).ClientSecret(ctx)
		if err != nil {
			return nil, fmt.Errorf("oidc publisher: %w", err)
		}
		cfg.ClientID, cfg.ClientSecret = secret.ClientID, secret.ClientSecret
		return newAzureBlobNewSecretPublisher(cfg, p.cacheControl)

	default:
		return nil, fmt.Errorf("internal: publisher %q: no way to use %s", cfg.Type, badge.ABadge(typ))
	}
}
