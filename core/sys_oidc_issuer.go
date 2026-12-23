package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/internal/remotesign"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// validateIssuerURL enforces the transport for the issuer_url. Real cloud OIDC
// providers (AWS/GCP/Azure STS) require https, so it is mandatory in general — but
// http is permitted for loopback hosts (127.0.0.1, ::1, localhost) so a dev/test
// Warden can federate a local upstream (e.g. an OpenBao dev server, which accepts an
// http loopback jwks_url) without standing up TLS.
func validateIssuerURL(raw string) error {
	return validateExternalHTTPSURL(raw, "issuer_url",
		"AWS/GCP/Azure require HTTPS OIDC providers")
}

// validateExternalHTTPSURL checks that raw is an absolute https:// URL suitable
// for publication to an external party. field names the config key in error
// messages; httpsReason explains, in the caller's terms, why plain http is not
// acceptable.
//
// http is permitted for loopback hosts (127.0.0.1, ::1, localhost) so a dev/test
// Warden can serve a local consumer without standing up TLS.
func validateExternalHTTPSURL(raw, field, httpsReason string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL: %w", field, err)
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("%s must include a host", field)
		}
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("%s must be https:// (http:// is allowed only for loopback hosts like 127.0.0.1 or localhost)", field)
	default:
		return fmt.Errorf("%s must be https:// (%s)", field, httpsReason)
	}
}

// pathOIDCIssuer exposes the OIDC issuer configuration. The issuer is a single
// GLOBAL trust root shared by every namespace, so — unlike credential sources —
// this path is writable/readable only in the ROOT namespace. A child-namespace
// admin must not be able to rewrite the issuer URL, or keys.
func (b *SystemBackend) pathOIDCIssuer() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "oidc-issuer/config",
			Fields: map[string]*framework.FieldSchema{
				"enabled": {
					Type:        framework.TypeBool,
					Description: "Enable the OIDC issuer (Workload Identity Federation).",
				},
				"issuer_url": {
					Type:        framework.TypeString,
					Description: "Public HTTPS URL upstreams fetch discovery/JWKS from and the `iss` claim of minted assertions.",
				},
				"assertion_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Lifetime of a minted identity assertion (default 5m).",
				},
				"key_rotation_period": {
					Type:        framework.TypeDurationSecond,
					Description: "Signing-key rotation cadence. 0 disables automatic rotation.",
				},
				"jwks_cache_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Cache-Control max-age of the published JWKS; also the minimum time a new signing key is pre-published before it signs. Default 1m.",
				},
				"retired_key_grace": {
					Type:        framework.TypeDurationSecond,
					Description: "Safety margin kept beyond the assertion TTL before a retired key is pruned from the JWKS (retired keys stay verifiable for assertion_ttl + this). Default 1h.",
				},
				"publisher": {
					Type:        framework.TypeMap,
					Description: "Optional publisher pushing discovery+JWKS to a bucket/CDN. Keys: type (local_file|http_put|s3|azure_blob|gcs), badge (http_put, s3, azure_blob, gcs: the badge of the server's config that yields the credentials, in place of storing them), dir, base_url, auth_header, auth_value, bucket, region, prefix, access_key_id, secret_access_key, account_name, container, tenant_id, client_id, client_secret, secret_id, endpoint, credentials_json, rotation_period (gcs, s3, azure_blob). Cache-Control is derived from jwks_cache_ttl.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleOIDCIssuerConfigRead,
					Summary:  "Read the OIDC issuer configuration",
				},
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleOIDCIssuerConfigWrite,
					Summary:  "Configure the OIDC issuer",
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.handleOIDCIssuerConfigWrite,
					Summary:  "Configure the OIDC issuer",
				},
			},
			HelpSynopsis: "Configure Warden as an OIDC issuer for Workload Identity Federation",
			HelpDescription: "Root-namespace-only. Enables the issuer and sets the public issuer URL, " +
				"assertion TTL, signing-key rotation timings, and publisher. A write is a PARTIAL update: " +
				"only the fields present in the request change; omitted fields keep their current values. " +
				"Clear or disable a field by setting it explicitly (e.g. key_rotation_period=0). Cross-tenant isolation is " +
				"enforced by the namespace-scoped `sub` claim (wid:{namespaceID}:{mountAccessor}:{principalID}); " +
				"upstream trust policies MUST condition on `sub` (or `warden_namespace`), never on `aud` alone.",
		},
	}
}

// oidcIssuerReady reports whether the issuer is configured and has an active key.
func oidcIssuerReady(c *Core) bool {
	iss := c.OIDCIssuer()
	return iss != nil && iss.Ready()
}

// requireRootNamespace returns an error response unless the request is in the
// root namespace. subject names the configuration in the error, so an operator
// who lands in the wrong namespace is told which global setting they hit.
func (b *SystemBackend) requireRootNamespace(ctx context.Context, subject string) (*logical.Response, bool) {
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		return logical.ErrorResponse(logical.ErrBadRequest("no namespace in context")), false
	}
	if ns.ID != namespace.RootNamespaceID {
		return logical.ErrorResponse(logical.ErrForbiddenf(
			"%s is global and can only be configured in the root namespace", subject)), false
	}
	return nil, true
}

func (b *SystemBackend) handleOIDCIssuerConfigRead(ctx context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if resp, ok := b.requireRootNamespace(ctx, "the OIDC issuer"); !ok {
		return resp, nil
	}

	storage := NewBarrierView(b.core.barrier, oidcIssuerStorePrefix)
	cfg, err := loadIssuerConfig(ctx, storage)
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	if cfg == nil {
		return b.respondSuccess(map[string]any{"enabled": false}), nil
	}

	data := map[string]any{
		"enabled":             cfg.Enabled,
		"issuer_url":          cfg.IssuerURL,
		"assertion_ttl":       int64(cfg.assertionTTL().Seconds()),
		"key_rotation_period": int64(cfg.keyRotationPeriod().Seconds()),
		"jwks_cache_ttl":      int64(cfg.jwksCacheTTL().Seconds()),
		"retired_key_grace":   int64(cfg.retiredKeyGrace().Seconds()),
		"ready":               oidcIssuerReady(b.core),
	}
	// Signing-key rotation runtime status (distinct from the publisher-credential rotation
	// below). Only when automatic rotation is enabled, mirroring publisher_rotation's gating.
	if cfg.keyRotationPeriod() > 0 {
		kr := map[string]any{"running": b.core.oidcKeyRotationActive()}
		st, _ := loadOIDCKeyRotationState(ctx, storage)
		anchor := time.Time{}
		switch {
		case st != nil && !st.LastRotatedAt.IsZero():
			anchor = st.LastRotatedAt
		default:
			// State not seeded yet (e.g. upgrade of an already-enabled issuer): fall back to
			// the issuer's schedule anchor so the block is still populated.
			if iss := b.core.OIDCIssuer(); iss != nil {
				if a, ok := iss.NextKeyCreatedAt(); ok {
					anchor = a
				}
			}
		}
		if !anchor.IsZero() {
			kr["last_rotated_at"] = anchor.UTC().Format(time.RFC3339)
			kr["next_rotation"] = anchor.Add(cfg.keyRotationPeriod()).UTC().Format(time.RFC3339)
		}
		if st != nil && st.LastError != "" {
			kr["last_error"] = st.LastError
			if !st.LastErrorAt.IsZero() {
				kr["last_error_at"] = st.LastErrorAt.UTC().Format(time.RFC3339)
			}
		}
		data["key_rotation"] = kr
	}
	if cfg.Publisher.Type != "" {
		data["publisher"] = maskedPublisher(cfg.Publisher)
	}
	if err := b.core.oidcPublisherError(); err != nil {
		data["publisher_error"] = err.Error()
	}
	if status := b.publicationStatus(); len(status) > 0 {
		data["publication"] = status
	}
	// Publisher-credential rotation runtime status (separate from the config above), so an
	// operator can see rotation health without tailing logs. Only when rotation is enabled.
	if cfg.Publisher.rotationPeriod() > 0 {
		rot := map[string]any{"running": b.core.publisherRotationActive()}
		if st, serr := loadPublisherRotationState(ctx, storage); serr == nil && st != nil {
			if !st.LastRotatedAt.IsZero() {
				rot["last_rotated_at"] = st.LastRotatedAt.UTC().Format(time.RFC3339)
				rot["next_rotation"] = st.LastRotatedAt.Add(cfg.Publisher.rotationPeriod()).UTC().Format(time.RFC3339)
			}
			if st.LastError != "" {
				rot["last_error"] = st.LastError
				if !st.LastErrorAt.IsZero() {
					rot["last_error_at"] = st.LastErrorAt.UTC().Format(time.RFC3339)
				}
			}
		}
		data["publisher_rotation"] = rot
	}
	data["signer"] = b.signerSummary()
	return b.respondSuccess(data), nil
}

// oidcPublisherError returns why this node couldn't build the stored publisher
// when it last set the issuer up, nil when it could or there is none.
func (c *Core) oidcPublisherError() error {
	c.oidcMu.RLock()
	defer c.oidcMu.RUnlock()
	return c.oidcPublisherErr
}

// publicationStatus describes how publishing goes on this node since the issuer
// was last set up: when it last succeeded, and the last error unless a publish has
// succeeded since. Empty on a node that hasn't published, a standby's for one.
func (b *SystemBackend) publicationStatus() map[string]any {
	b.core.oidcMu.RLock()
	publication := b.core.oidcPublication
	b.core.oidcMu.RUnlock()
	if publication == nil {
		return nil
	}
	out := map[string]any{}
	st := publication.outcome()
	if !st.LastPublishedAt.IsZero() {
		out["last_published_at"] = st.LastPublishedAt.UTC().Format(time.RFC3339)
	}
	if st.LastError != "" {
		out["last_error"] = st.LastError
		out["last_error_at"] = st.LastErrorAt.UTC().Format(time.RFC3339)
	}
	return out
}

// signerSummary describes where the issuer's active signing key is held: the mode
// (in-process vs external KMS) and, for a KMS, its backend type — both read from the
// live active key, so they can't disagree and are correct on any node (a standby's
// verification-only key retains the backend type). No KMS topology or token.
func (b *SystemBackend) signerSummary() map[string]any {
	out := map[string]any{"mode": "in_process"}
	if iss := b.core.OIDCIssuer(); iss != nil {
		for _, ks := range iss.Keys() {
			if ks == nil || ks.active == nil {
				continue
			}
			if rs, ok := ks.active.key.(*remotesign.Signer); ok {
				out["mode"] = "external_kms"
				out["backend"] = rs.BackendType()
				break
			}
		}
	}
	return out
}

func (b *SystemBackend) handleOIDCIssuerConfigWrite(ctx context.Context, _ *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if resp, ok := b.requireRootNamespace(ctx, "the OIDC issuer"); !ok {
		return resp, nil
	}

	// Load-modify-save under oidcConfigMu so a concurrent rotation persist (which also
	// writes the config doc) cannot lost-update this write, and vice versa. The lock is
	// scoped to this closure and released before setupOIDCIssuer below — setup joins the
	// rotation loop, which itself takes oidcConfigMu, so holding it across setup would
	// deadlock. On a validation failure the closure returns (resp, true) to short-circuit.
	cfg := &issuerConfig{}
	var warnings []string
	if resp, done := func() (*logical.Response, bool) {
		b.core.oidcConfigMu.Lock()
		defer b.core.oidcConfigMu.Unlock()

		storage := NewBarrierView(b.core.barrier, oidcIssuerStorePrefix)
		prior, lerr := loadIssuerConfig(ctx, storage)
		if lerr != nil {
			// Do NOT fall through on a read error: a nil prior would turn this partial
			// update into a destructive overwrite that wipes issuer_url and the whole
			// publisher block (including the stored write credential).
			return logical.ErrorResponse(lerr), true
		}

		// Partial update: start from the current config (or an empty one on first
		// write) and overlay ONLY the fields the request actually set, so changing one
		// setting never silently reverts the others to their defaults. A field is
		// cleared/disabled by setting it explicitly (e.g. key_rotation_period=0).
		if prior != nil {
			*cfg = *prior
		}
		if v, ok := d.GetOk("enabled"); ok {
			cfg.Enabled = v.(bool)
		}
		if v, ok := d.GetOk("issuer_url"); ok {
			cfg.IssuerURL = strings.TrimSpace(v.(string))
		}
		if v, ok := d.GetOk("assertion_ttl"); ok {
			ttl := time.Duration(v.(int)) * time.Second
			// The same floor as the spec-level assertion_ttl: this value caps every
			// spec's assertion, so a too-short one here makes every spec's assertion
			// arrive expired. Checked only against the value supplied in THIS write
			// — not the merged config — so an issuer already stored with a shorter
			// TTL does not start rejecting unrelated issuer-config edits. Zero is
			// left alone: the reader treats it as "use the default".
			if ttl > 0 && ttl < credential.MinAssertionTTL {
				return logical.ErrorResponse(logical.ErrBadRequestf(
					"assertion_ttl (%s) must be at least %s, the verifier clock-skew the issuer tolerates (a shorter assertion can be expired on arrival)",
					ttl, credential.MinAssertionTTL)), true
			}
			cfg.TTL = ttl.String()
		}
		if v, ok := d.GetOk("key_rotation_period"); ok {
			cfg.KeyRotationPeriod = (time.Duration(v.(int)) * time.Second).String()
		}
		if v, ok := d.GetOk("jwks_cache_ttl"); ok {
			cfg.JWKSCacheTTL = (time.Duration(v.(int)) * time.Second).String()
		}
		if v, ok := d.GetOk("retired_key_grace"); ok {
			cfg.RetiredKeyGrace = (time.Duration(v.(int)) * time.Second).String()
		}
		if v, ok := d.GetOk("publisher"); ok {
			// Field-level merge over the current publisher: unset fields keep their
			// value, a type switch clears the old type's fields, and a field set for
			// the wrong type is rejected rather than silently ignored.
			merged, err := mergePublisherConfig(cfg.Publisher, v.(map[string]any))
			if err != nil {
				return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), true
			}
			cfg.Publisher = merged
		}

		// Validate the MERGED result (not just the request), so enabling without
		// re-supplying an already-stored issuer_url still passes.
		if cfg.Enabled {
			if cfg.IssuerURL == "" {
				return logical.ErrorResponse(logical.ErrBadRequest("issuer_url is required when the issuer is enabled")), true
			}
			if err := validateIssuerURL(cfg.IssuerURL); err != nil {
				return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), true
			}
		}

		// A rotation cadence must comfortably outlast the JWKS cache TTL, otherwise the
		// pre-published next key would not have been cacheable for a full period before
		// it signs — this guarantees the rotation-time propagation floor is a no-op in
		// the steady state. (The published JWKS Cache-Control max-age is derived from
		// the same value, so a cached JWKS is always refreshed before a new key signs.)
		if p := cfg.keyRotationPeriod(); p > 0 && p <= cfg.jwksCacheTTL() {
			return logical.ErrorResponse(logical.ErrBadRequestf("key_rotation_period (%s) must exceed jwks_cache_ttl (%s)", p, cfg.jwksCacheTTL())), true
		}

		// Validate the publisher builds BEFORE persisting, so an invalid config can
		// never be stored (a persisted-but-invalid publisher would otherwise degrade
		// every subsequent unseal to endpoint-only with a warning). Only a write to
		// the publisher is judged: on a node that can't use the stored one, the
		// issuer can still be tuned or disabled.
		_, publisherWritten := d.GetOk("publisher")
		publisher, err := b.core.newPublisher(cfg.Publisher, "")
		if err != nil && publisherWritten {
			return logical.ErrorResponse(logical.ErrBadRequestf("invalid publisher config: %v", err)), true
		}

		// Validate rotation_period strictly (the stored value is trusted by the lenient
		// rotationPeriod() reader, so a typo must be caught here, not silently disable
		// rotation). An empty value or "0" disables it; anything else must parse as a Go
		// duration and clear a floor that keeps rotation from hammering the provider API.
		if rp := strings.TrimSpace(cfg.Publisher.RotationPeriod); rp != "" {
			dur, err := time.ParseDuration(rp)
			if err != nil {
				return logical.ErrorResponse(logical.ErrBadRequestf("invalid rotation_period %q: use a Go duration like 720h, or 0 to disable", rp)), true
			}
			switch {
			case dur == 0:
				cfg.Publisher.RotationPeriod = "" // normalize "0" to unset so reads stay clean
			case dur < minPublisherRotationPeriod:
				return logical.ErrorResponse(logical.ErrBadRequestf("rotation_period (%s) must be at least %s", dur, minPublisherRotationPeriod)), true
			}
			if cfg.Publisher.RotationPeriod != "" && cfg.Publisher.Badge != "" {
				return logical.ErrorResponse(logical.ErrBadRequestf(
					"rotation_period can't be set beside badge: Warden rotates only a credential it stores, and badge %q yields this one", cfg.Publisher.Badge)), true
			}
			// Fail fast: an s3 publisher can only self-rotate a permanent IAM-user key
			// (AKIA…); temporary STS credentials (ASIA…) cannot create/delete keys. Reject
			// at write time rather than silently never rotating.
			if cfg.Publisher.RotationPeriod != "" && cfg.Publisher.Type == "s3" &&
				!strings.HasPrefix(cfg.Publisher.AccessKeyID, "AKIA") {
				return logical.ErrorResponse(logical.ErrBadRequest("rotation_period on an s3 publisher requires a permanent IAM user access key (access_key_id must start with AKIA); temporary STS credentials cannot self-rotate")), true
			}
		}

		// Likewise, an issuer whose publisher holds a secret from before the level
		// was raised can still be tuned or disabled.
		if publisherWritten {
			keyless, err := b.core.checkKeyless(keylessKindPublisher, cfg.Publisher.Type, cfg.Publisher.storedSecrets())
			if err != nil {
				return logical.ErrorResponse(err), true
			}
			warnings = append(warnings, keyless...)
		}

		var was publisherConfig
		if prior != nil {
			was = prior.Publisher
		}
		// A badge that the write names is read before anything is stored: the
		// write may drop a secret that works, and a disabled issuer publishes
		// nothing that would tell. Later writes don't need the badge's server.
		if p, ok := publisher.(*badgePublisher); ok && (cfg.Publisher.Badge != was.Badge || cfg.Publisher.Type != was.Type) {
			if _, err := p.keyed(ctx); err != nil {
				return logical.ErrorResponse(logical.ErrBadRequestf("invalid publisher config: %v", err)), true
			}
		}
		if cfg.Publisher.Badge != "" && len(was.storedSecrets()) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"the %s publisher's stored credential was dropped for badge %q; it is still valid where it was issued: revoke it there",
				was.Type, cfg.Publisher.Badge))
		}

		if err := saveIssuerConfig(ctx, storage, cfg); err != nil {
			return logical.ErrorResponse(err), true
		}
		return nil, false
	}(); done {
		return resp, nil
	}
	// Logged too: an answer that is an error carries no warning.
	for _, w := range warnings {
		b.logger.Warn("oidc issuer: " + w)
	}

	// Activate the change: reload the issuer from the just-written config. On the
	// active node this generates and persists a signing key on first enable,
	// builds the publisher (a misconfigured publisher fails here), and publishes.
	if err := b.core.setupOIDCIssuer(ctx, b.core.Standby(), true); err != nil {
		// A publish failure surfaces at config time (unseal only warns).
		var unpublished *oidcPublishError
		switch {
		case !errors.As(err, &unpublished):
			return logical.ErrorResponse(err), nil
		case errors.Is(err, credential.ErrAssertionNotRecorded):
			// The publisher signed a JWT for its token that no audit device
			// recorded, and did not send it: the write is refused as a request no
			// device records.
			b.logger.Error("oidc issuer configured but not published: no audit device recorded a JWT the publisher signed",
				logger.Err(err))
			return logical.ErrorResponse(ErrInternalError), nil
		default:
			return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
		}
	}

	b.logger.Info("oidc issuer configured", logger.Bool("enabled", cfg.Enabled), logger.String("issuer_url", cfg.IssuerURL))
	// The setup has logged it.
	if err := b.core.oidcPublisherError(); err != nil {
		warnings = append(warnings, fmt.Sprintf(
			"the publisher can't be used on this node, which publishes nothing and rotates no signing key until it can: %v", err))
	}

	data := map[string]any{
		"enabled":    cfg.Enabled,
		"issuer_url": cfg.IssuerURL,
		"ready":      oidcIssuerReady(b.core),
	}
	appendWarnings(data, warnings...)
	return b.respondSuccess(data), nil
}

// publisherFieldOwners maps each type-specific publisher field to the publisher
// type(s) it belongs to. A field set for any other type is a misconfiguration
// (e.g. `dir` under an s3 publisher would be silently ignored). A field may be
// shared by more than one type (e.g. `prefix` for both s3 and azure_blob).
var publisherFieldOwners = map[string][]string{
	"badge":             {"s3", "gcs", "azure_blob", "http_put"},
	"dir":               {"local_file"},
	"base_url":          {"http_put"},
	"auth_header":       {"http_put"},
	"auth_value":        {"http_put"},
	"bucket":            {"s3", "gcs"},
	"region":            {"s3"},
	"prefix":            {"s3", "azure_blob", "gcs"},
	"access_key_id":     {"s3"},
	"secret_access_key": {"s3"},
	"account_name":      {"azure_blob"},
	"container":         {"azure_blob"},
	"tenant_id":         {"azure_blob"},
	"client_id":         {"azure_blob"},
	"client_secret":     {"azure_blob"},
	"secret_id":         {"azure_blob"},
	"endpoint":          {"azure_blob", "gcs", "s3"},
	"credentials_json":  {"gcs"},
	"rotation_period":   {"gcs", "s3", "azure_blob"},
}

// ownedBy reports whether field is valid for the given publisher type.
func ownedBy(owners []string, typ string) bool {
	for _, o := range owners {
		if o == typ {
			return true
		}
	}
	return false
}

// mergePublisherConfig overlays the request "publisher" map onto the prior
// publisher config (a field-level partial update, matching the top-level config
// semantics), and returns an error when a request explicitly sets a field that
// does not belong to the selected type. The type is carried forward from prior
// when the request omits it; changing the type drops the previous type's fields
// so no inert leftovers remain. Masked/empty secrets are preserved from prior
// when the type is unchanged, so an update need not re-send them.
//
// A badge takes the place of the credentials: one that the request sets beside
// it, other than to what a read shows, is an error, whether the badge is the
// request's or stored, and the stored ones are dropped, with their rotation.
func mergePublisherConfig(prior publisherConfig, raw map[string]any) (publisherConfig, error) {
	get := func(k string) (string, bool) {
		if v, ok := raw[k].(string); ok {
			return strings.TrimSpace(v), true
		}
		return "", false
	}

	effType := prior.Type
	if t, ok := get("type"); ok && t != "" {
		effType = t
	}

	// Reject fields the request explicitly set that belong to another type.
	for field, owners := range publisherFieldOwners {
		if v, ok := get(field); ok && v != "" && v != maskValue && !ownedBy(owners, effType) {
			return publisherConfig{}, fmt.Errorf(
				"publisher field %q is only valid for type(s) %s, not %q", field, strings.Join(owners, "|"), effType)
		}
	}

	// Keep the prior fields only when the type is unchanged; a type change starts
	// fresh so the previous type's fields are cleared rather than lingering inert.
	pc := publisherConfig{Type: effType}
	if effType == prior.Type {
		pc = prior
		pc.Type = effType
	}

	// Overlay provided fields owned by the effective type (foreign ones already
	// errored above; a provided-empty value is a no-op for a non-owned field).
	if v, ok := get("badge"); ok {
		pc.Badge = v
	}
	if v, ok := get("dir"); ok {
		pc.Dir = v
	}
	if v, ok := get("base_url"); ok {
		pc.BaseURL = v
	}
	if v, ok := get("auth_header"); ok {
		pc.Autheader = v
	}
	if v, ok := get("bucket"); ok {
		pc.Bucket = v
	}
	if v, ok := get("region"); ok {
		pc.Region = v
	}
	if v, ok := get("prefix"); ok {
		pc.Prefix = v
	}
	if v, ok := get("access_key_id"); ok {
		pc.AccessKeyID = v
	}
	if v, ok := get("account_name"); ok {
		pc.AccountName = v
	}
	if v, ok := get("container"); ok {
		pc.Container = v
	}
	if v, ok := get("tenant_id"); ok {
		pc.TenantID = v
	}
	if v, ok := get("client_id"); ok {
		pc.ClientID = v
	}
	if v, ok := get("secret_id"); ok {
		pc.SecretID = v
	}
	if v, ok := get("endpoint"); ok {
		pc.Endpoint = v
	}
	if v, ok := get("rotation_period"); ok {
		pc.RotationPeriod = v
	}
	// Secrets: overlay only a real value; an omitted/empty/masked secret keeps the
	// prior one (carried via pc=prior when the type is unchanged).
	if v, ok := get("auth_value"); ok && v != "" && v != maskValue {
		pc.AuthValue = v
	}
	if v, ok := get("secret_access_key"); ok && v != "" && v != maskValue {
		pc.SecretAccessKey = v
	}
	if v, ok := get("client_secret"); ok && v != "" && v != maskValue {
		pc.ClientSecret = v
	}
	if v, ok := get("credentials_json"); ok && v != "" && v != maskValue {
		pc.CredentialsJSON = v
	}

	if pc.Badge == "" {
		return pc, nil
	}
	// A value that is what a read shows sets nothing: a publisher read back may
	// be sent as it is, with the badge added.
	shown := maskedPublisher(prior)
	for _, field := range publisherCredentialFields {
		if v, ok := get(field); ok && v != "" && v != maskValue && v != shown[field] {
			return publisherConfig{}, fmt.Errorf(
				`publisher field %q can't be set beside badge: badge %q yields the credentials; to store them instead, send "badge": "" with them`, field, pc.Badge)
		}
		if err := setPublisherField(&pc, field, ""); err != nil {
			return publisherConfig{}, err
		}
	}
	if v, ok := get("rotation_period"); !ok || v == shown["rotation_period"] {
		pc.RotationPeriod = ""
	}
	return pc, nil
}

// maskedPublisher renders a publisher config for read, masking secrets.
func maskedPublisher(pc publisherConfig) map[string]any {
	m := map[string]any{"type": pc.Type}
	if pc.Badge != "" {
		m["badge"] = pc.Badge
	}
	if pc.Dir != "" {
		m["dir"] = pc.Dir
	}
	if pc.BaseURL != "" {
		m["base_url"] = pc.BaseURL
	}
	if pc.Autheader != "" {
		m["auth_header"] = pc.Autheader
	}
	if pc.AuthValue != "" {
		m["auth_value"] = maskValue
	}
	if pc.Bucket != "" {
		m["bucket"] = pc.Bucket
	}
	if pc.Region != "" {
		m["region"] = pc.Region
	}
	if pc.Prefix != "" {
		m["prefix"] = pc.Prefix
	}
	if pc.AccessKeyID != "" {
		m["access_key_id"] = pc.AccessKeyID
	}
	if pc.SecretAccessKey != "" {
		m["secret_access_key"] = maskValue
	}
	if pc.AccountName != "" {
		m["account_name"] = pc.AccountName
	}
	if pc.Container != "" {
		m["container"] = pc.Container
	}
	if pc.TenantID != "" {
		m["tenant_id"] = pc.TenantID
	}
	if pc.ClientID != "" {
		m["client_id"] = pc.ClientID
	}
	if pc.ClientSecret != "" {
		m["client_secret"] = maskValue
	}
	if pc.SecretID != "" {
		m["secret_id"] = pc.SecretID
	}
	if pc.Endpoint != "" {
		m["endpoint"] = pc.Endpoint
	}
	if pc.CredentialsJSON != "" {
		m["credentials_json"] = maskValue
	}
	if pc.RotationPeriod != "" {
		m["rotation_period"] = pc.RotationPeriod
	}
	return m
}
