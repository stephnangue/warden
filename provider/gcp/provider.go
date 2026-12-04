package gcp

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// gcpBackend is the streaming backend for GCP provider operations
type gcpBackend struct {
	*framework.StreamingBackend

	// mu guards the TLS settings and the host allowlist, which a config
	// write replaces while a config read or a gateway request reads them.
	mu            sync.RWMutex
	tlsSkipVerify bool
	caData        string
	allowedHosts  []string

	// configWriteMu serializes config writes, so each one validates, persists
	// and applies against the configuration the previous one left.
	configWriteMu sync.Mutex
}

// tlsSettings is the TLS configuration of the transport to GCP.
func (b *gcpBackend) tlsSettings() (skipVerify bool, caData string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.tlsSkipVerify, b.caData
}

// setTLSSettings replaces the TLS settings.
func (b *gcpBackend) setTLSSettings(skipVerify bool, caData string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tlsSkipVerify, b.caData = skipVerify, caData
}

// defaultAllowedHostSuffixes are the hosts a GCP mount forwards to when the
// operator names none: Google's API endpoints, regional ones included.
var defaultAllowedHostSuffixes = []string{".googleapis.com"}

// hostAllowlist is the allowlist of target hosts in force: the operator's, or
// the default when the operator named none. The slice is replaced, never
// changed in place, so a caller may read it after the lock is released.
func (b *gcpBackend) hostAllowlist() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.allowedHosts) == 0 {
		return defaultAllowedHostSuffixes
	}
	return b.allowedHosts
}

// configuredHostAllowlist is the operator's allowlist, nil when they named
// none. It is what is persisted, so a mount on the default follows it.
func (b *gcpBackend) configuredHostAllowlist() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.allowedHosts
}

// setHostAllowlist replaces the operator's allowlist; an empty one restores
// the default.
func (b *gcpBackend) setHostAllowlist(allowlist []string) {
	if len(allowlist) == 0 {
		allowlist = nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.allowedHosts = allowlist
}

// extractTokens resolves the two principals on a GCP gateway request.
//
// The only agent channel is X-Warden-Token. On a protected-resource mount an
// agent presented out of band — X-Warden-Agent-Token or a trusted client
// certificate — frees Authorization to carry the user.
//
// Extraction matrix. "-" means nothing extracted; an empty agent under a
// client certificate means the certificate authenticates the agent
// downstream. Off the user leg there is never a user.
//
//	request carries                     agent(off)  agent(on)  user(on)
//	Authorization: Bearer u             u           u          -
//	X-Warden-Token: w + Bearer u        w           w          -
//	X-Warden-Agent-Token: a + Bearer u  u           a          u
//	client cert + Bearer u              u           -          u
//	client cert only                    -           -          -
func extractTokens(r *http.Request, userLeg bool) (agent, user string) {
	return logical.ExtractTokensWithChannels(r, userLeg, "X-Warden-Token")
}

// Factory creates a new GCP provider backend using the logical.Factory pattern
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &gcpBackend{}

	// Create the streaming backend with gateway path for streaming
	b.StreamingBackend = &framework.StreamingBackend{
		StreamingPaths: []*framework.StreamingPath{
			{
				Pattern:         "gateway",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "GCP Gateway proxy",
				HelpDescription: "Proxies requests to Google Cloud APIs with Bearer token injection",
			},
			{
				Pattern:         "gateway/.*",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "GCP Gateway proxy",
				HelpDescription: "Proxies requests to Google Cloud APIs with Bearer token injection",
			},
			// Role-based gateway paths for implicit auth
			{
				Pattern:         "role/[^/]+/gateway",
				Handler:         b.handleTransparentGatewayStreaming,
				HelpSynopsis:    "GCP Transparent Gateway proxy",
				HelpDescription: "Proxies requests to Google Cloud APIs with role embedded in URL path",
			},
			{
				Pattern:         "role/[^/]+/gateway/.*",
				Handler:         b.handleTransparentGatewayStreaming,
				HelpSynopsis:    "GCP Transparent Gateway proxy",
				HelpDescription: "Proxies requests to Google Cloud APIs with role embedded in URL path",
			},
		},
		Backend: &framework.Backend{
			Help:           gcpBackendHelp,
			BackendType:    "gcp",
			BackendClass:   logical.ClassProvider,
			TokenExtractor: extractTokens,
			Paths:          b.paths(),
		},
	}

	// Set common fields
	b.Logger = conf.Logger.WithSubsystem("gcp")
	b.StorageView = conf.StorageView

	// Seed an empty transparent config so isTransparentRequest can route
	// once auto_auth_path is configured via handleConfigWrite.
	b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{})

	// Initialize reverse proxy with GCP transport (lazily created on first use)
	initTransport()
	b.StreamingBackend.InitProxy(sharedTransport)

	// Register transport shutdown hook for process-level cleanup
	if conf.RegisterShutdownHook != nil {
		conf.RegisterShutdownHook("gcp-transport", ShutdownHTTPTransport)
	}

	if err := b.StreamingBackend.Setup(ctx, conf); err != nil {
		return nil, err
	}

	// Set defaults
	b.SetMaxBodySize(framework.DefaultMaxBodySize)
	b.SetTimeout(framework.DefaultTimeout)

	// Apply configuration if provided
	if len(conf.Config) > 0 {
		if err := ValidateConfig(conf.Config); err != nil {
			return nil, fmt.Errorf("invalid configuration: %w", err)
		}
		parsedConfig := parseConfig(conf.Config)
		b.SetMaxBodySize(parsedConfig.MaxBodySize)
		b.SetTimeout(parsedConfig.Timeout)
		b.setTLSSettings(parsedConfig.TLSSkipVerify, parsedConfig.CAData)
		b.setHostAllowlist(parsedConfig.AllowedHosts)

		if parsedConfig.TLSSkipVerify || parsedConfig.CAData != "" {
			transport, err := newTransportWithTLS(parsedConfig.CAData, parsedConfig.TLSSkipVerify)
			if err != nil {
				return nil, fmt.Errorf("invalid TLS configuration: %w", err)
			}
			b.SetTransport(transport)
		}

		b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{
			AutoAuthPath:    parsedConfig.AutoAuthPath,
			UserAuthPath:    parsedConfig.UserAuthPath,
			DefaultAuthRole: parsedConfig.DefaultAuthRole,

			UserAuthRoleStored: parsedConfig.UserAuthRoleStored,
		})
	}

	return b, nil
}

// Initialize loads persisted config from storage
func (b *gcpBackend) Initialize(ctx context.Context) error {
	if b.StorageView == nil {
		return nil
	}
	// The mount is routed before it is initialized, so a config write can
	// arrive now; it must not interleave with loading or seeding the stored
	// config, or the seeded defaults could overwrite what it persisted.
	b.configWriteMu.Lock()
	defer b.configWriteMu.Unlock()

	// Load persisted config from storage
	entry, err := b.StorageView.Get(ctx, "config")
	if err != nil {
		return fmt.Errorf("failed to read config from storage: %w", err)
	}
	if entry != nil {
		var config struct {
			MaxBodySize     int64  `json:"max_body_size"`
			Timeout         string `json:"timeout"`
			TLSSkipVerify   bool   `json:"tls_skip_verify"`
			CAData          string `json:"ca_data"`
			AutoAuthPath    string `json:"auto_auth_path"`
			UserAuthPath    string `json:"user_auth_path"`
			DefaultAuthRole string `json:"default_role"`
			AllowedHosts    any    `json:"allowed_host_suffixes"`
		}
		if err := entry.DecodeJSON(&config); err != nil {
			return fmt.Errorf("failed to decode config: %w", err)
		}
		// Writes are validated, so a bad stored allowlist means the entry was
		// changed behind them. The default is the narrowest list there is: fall
		// back to it rather than leave the rest of the config unloaded.
		allowedHosts, err := framework.ParseHostAllowlist(config.AllowedHosts)
		if err != nil {
			b.Logger.Warn("ignoring invalid stored host allowlist; keeping the default", logger.Err(err))
			allowedHosts = nil
		}
		b.SetMaxBodySize(config.MaxBodySize)
		b.setTLSSettings(config.TLSSkipVerify, config.CAData)
		b.setHostAllowlist(allowedHosts)
		if config.Timeout != "" {
			// A stored zero keeps the default: the timeout is the only bound
			// on how long an upstream may take.
			if timeout, err := time.ParseDuration(config.Timeout); err == nil && timeout > 0 {
				b.SetTimeout(timeout)
			} else if err == nil {
				b.Logger.Warn("ignoring stored timeout that is not positive; keeping the default",
					logger.String("timeout", config.Timeout),
					logger.String("default", b.Timeout().String()))
			}
		}

		if config.TLSSkipVerify || config.CAData != "" {
			transport, err := newTransportWithTLS(config.CAData, config.TLSSkipVerify)
			if err != nil {
				return fmt.Errorf("invalid TLS configuration: %w", err)
			}
			b.SetTransport(transport)
		}

		b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{
			AutoAuthPath:    config.AutoAuthPath,
			UserAuthPath:    config.UserAuthPath,
			DefaultAuthRole: config.DefaultAuthRole,

			UserAuthRoleStored: framework.StoredUserAuthRole(entry),
		})
	} else {
		// No persisted config — persist the defaults so a newly enabled
		// GCP provider is immediately configured and readable.
		tc := b.TransparentConfig()
		skipVerify, caData := b.tlsSettings()
		defaultEntry, err := sdklogical.StorageEntryJSON("config", map[string]any{
			"max_body_size":   b.MaxBodySize(),
			"timeout":         b.Timeout().String(),
			"tls_skip_verify": skipVerify,
			"ca_data":         caData,
			"auto_auth_path":  tc.AutoAuthPath,
			"default_role":    tc.DefaultAuthRole,
			"user_auth_path":  tc.UserAuthPath,

			framework.HostAllowlistKey: b.configuredHostAllowlist(),
		})
		if err != nil {
			return fmt.Errorf("failed to create default config entry: %w", err)
		}
		if err := b.StorageView.Put(ctx, defaultEntry); err != nil {
			return fmt.Errorf("failed to persist default config: %w", err)
		}
		b.Logger.Info("persisted default configuration for new GCP provider")
	}
	return nil
}

// paths returns the configuration paths for the GCP provider
func (b *gcpBackend) paths() []*framework.Path {
	return []*framework.Path{
		b.pathConfig(),
	}
}

// handleGatewayStreaming handles streaming gateway requests
func (b *gcpBackend) handleGatewayStreaming(ctx context.Context, req *logical.Request, fd *framework.FieldData) error {
	b.handleGateway(ctx, req)
	return nil
}

// handleTransparentGatewayStreaming handles gateway requests with implicit auth.
// The implicit auth has already been performed by the core request handler.
// This method rewrites the path and delegates to the standard gateway handler.
func (b *gcpBackend) handleTransparentGatewayStreaming(ctx context.Context, req *logical.Request, fd *framework.FieldData) error {
	// Rewrite the path: /role/{role}/gateway/... -> /gateway/...
	// The original path in req.Path is relative to the mount point
	req.Path = b.StreamingBackend.RewriteTransparentPath(req.Path)

	// Also update the HTTP request URL path for the proxy
	if req.HTTPRequest != nil && req.HTTPRequest.URL != nil {
		req.HTTPRequest.URL.Path = b.StreamingBackend.RewriteTransparentPath(req.HTTPRequest.URL.Path)
	}

	// Delegate to standard gateway handler
	b.handleGateway(ctx, req)
	return nil
}

// ValidateConfig validates GCP provider-specific configuration
func ValidateConfig(config map[string]any) error {
	if err := framework.ValidateAllowedKeys(config,
		"max_body_size", "timeout", "tls_skip_verify", "ca_data",
		// user_auth_role was removed; a mount enabled with it still loads and
		// fails closed on user credentials (framework.HasUserAuthRole).
		"auto_auth_path", "default_role", "user_auth_path", "user_auth_role",
		framework.HostAllowlistKey); err != nil {
		return err
	}
	if _, err := framework.ParseHostAllowlist(config[framework.HostAllowlistKey]); err != nil {
		return err
	}
	if err := framework.ValidateCommonConfig(config); err != nil {
		return err
	}
	// Validate the secondary (user) auth fields at mount-enable too, not only
	// on the config-write endpoint.
	if err := framework.ValidateUserAuthConfig(config); err != nil {
		return err
	}
	return framework.ValidateTLSConfig(config)
}

// SensitiveConfigFields returns the list of config fields that should be masked in output
func (b *gcpBackend) SensitiveConfigFields() []string {
	// None: ca_data is a public certificate, readable so the authority the
	// mount trusts can be checked.
	return nil
}

const gcpBackendHelp = `
The GCP provider enables proxying requests to Google Cloud APIs with automatic
credential management and Bearer token injection.

Warden performs implicit authentication on every request and obtains a GCP
OAuth2 access token from the credential manager — minted by exchanging the
source's service account key, or by impersonating a target service account
via the IAM Credentials API — and injects it into the proxied request's
Authorization header. This allows Warden to broker Google Cloud access
without exposing service account keys to clients.

The gateway path format is:
  /gcp/gateway/{googleapis-host}/{path}

The {googleapis-host} segment determines which Google Cloud API receives the
request. Only hosts in allowed_host_suffixes are reached (default: any
*.googleapis.com host); the provider proxies to them over HTTPS.

Examples:
  /gcp/gateway/storage.googleapis.com/storage/v1/b/my-bucket
  /gcp/gateway/compute.googleapis.com/compute/v1/projects/my-project/zones
  /gcp/gateway/secretmanager.googleapis.com/v1/projects/my-project/secrets
  /gcp/gateway/container.googleapis.com/v1/projects/my-project/locations/-/clusters
  /gcp/gateway/bigquery.googleapis.com/bigquery/v2/projects/my-project/datasets

The role can be provided via the X-Warden-Role header, or embedded in
the URL path:
  /gcp/role/{role}/gateway/{googleapis-host}/{path}

Supported Google Cloud APIs (non-exhaustive):
- Cloud Storage (storage.googleapis.com)
- Compute Engine (compute.googleapis.com)
- BigQuery (bigquery.googleapis.com)
- Cloud Resource Manager (cloudresourcemanager.googleapis.com)
- IAM (iam.googleapis.com)
- Secret Manager (secretmanager.googleapis.com)
- Container Engine (container.googleapis.com)
- Any other *.googleapis.com endpoint

Credential mint methods:
- access_token: Exchange source SA key for an OAuth2 token (default)
- impersonated_access_token: Impersonate a target SA via IAM Credentials API

Configuration:
- max_body_size: Maximum request body size (default: 10MB, max: 100MB)
- timeout: Request timeout duration (e.g., '30s', '5m')
- auto_auth_path: Auth mount path for implicit authentication (e.g., 'auth/jwt/')
- default_role: Fallback role when not specified in the URL path
- allowed_host_suffixes: Hosts the gateway forwards to, each with a leading
  dot; '.example.com' allows example.com and every host under it
  (default: .googleapis.com)
`
