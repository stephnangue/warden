package drivers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/hashicorp/vault/api"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/logger"
)

// vaultAuthMethodApprole and vaultAuthMethodOIDCFederation select how the source
// authenticates to the upstream Vault/OpenBao. approle holds a long-lived secret_id
// (rotatable); oidc_federation holds no secret and authenticates per request by
// exchanging a caller-presented Warden identity assertion at Vault's JWT auth method.
// An empty auth_method means the server environment's token; writes refuse it, so
// only a source stored before auth_method became required can still have one.
const (
	vaultAuthMethodApprole        = "approle"
	vaultAuthMethodOIDCFederation = "oidc_federation"

	// defaultVaultJWTMount is the conventional Vault JWT/OIDC auth mount path used
	// when a federation source does not set jwt_mount.
	defaultVaultJWTMount = "jwt"
)

// Compile-time interface assertions
var _ credential.SourceDriver = (*VaultDriver)(nil)
var _ credential.Rotatable = (*VaultDriver)(nil)
var _ credential.RotationManagedConfig = (*VaultDriverFactory)(nil)
var _ credential.ExchangeMinter = (*VaultDriver)(nil)

// VaultDriver fetches credentials from HashiCorp Vault
// Supports: KV, AWS engine, GCP engine, IBM engine, OAuth2 engine, Vault tokens
type VaultDriver struct {
	vault         *api.Client
	credSource    *credential.CredSource
	logger        *logger.GatedLogger
	httpClient    *http.Client // HTTP client for external API calls (e.g., IBM IAM token exchange)
	tokenExpireAt time.Time    // Tracks when the current token expires
	authMu        sync.Mutex   // Protects tokenExpireAt and authentication

	// configMu guards the credSource.Config field, which rotation replaces. It is
	// separate from authMu because loginViaApprole reads config while authMu is
	// already held, so reading under authMu would deadlock. configMu is only ever
	// held long enough to read or replace one map header, never across another
	// lock, so the two cannot deadlock in either order.
	configMu sync.RWMutex
}

// VaultDriverFactory creates VaultDriver instances
type VaultDriverFactory struct{}

// Type returns the driver type
func (f *VaultDriverFactory) Type() string {
	return credential.SourceTypeVault
}

// Create instantiates a new VaultDriver
func (f *VaultDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	authMethod := credential.GetString(config, "auth_method", "")

	apiClient, err := newVaultAPIClient(config)
	if err != nil {
		return nil, err
	}

	credSource := &credential.CredSource{
		Type:   credential.SourceTypeVault,
		Config: config,
	}

	// HTTP client for external API calls (e.g., IBM IAM token exchange for dynamic_ibm).
	// Honors ca_data/tls_skip_verify from the source config so custom CAs work.
	httpClient, err := BuildHTTPClient(config, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS configuration: %w", err)
	}

	driver := &VaultDriver{
		vault:      apiClient,
		credSource: credSource,
		logger:     log.WithSubsystem(credential.SourceTypeVault),
		httpClient: httpClient,
	}

	if authMethod == "" {
		driver.logger.Warn("vault source has no auth_method and logs in with the server environment's VAULT_TOKEN; "+
			"set auth_method, which any edit of this source now requires",
			logger.String("vault_address", credential.GetString(config, "vault_address", "")))
	}

	// The login and the role check share one deadline. Each request is otherwise
	// bounded only by the client's per-request timeout, retried, so an upstream that
	// accepts connections and never answers held the source's first mint for minutes.
	probeCtx, cancel := context.WithTimeout(context.Background(), vaultCreateProbeTimeout)
	defer cancel()

	// Perform initial authentication
	if authMethod != "" {
		if err := driver.authenticate(probeCtx); err != nil {
			_ = driver.Cleanup(context.Background())
			return nil, fmt.Errorf("Vault authentication failed: %w", err)
		}
	}

	// Verify the AppRole role exists in Vault
	if authMethod == "approle" {
		roleName := credential.GetString(config, "role_name", "")
		approleMount := credential.GetString(config, "approle_mount", "")
		if roleName != "" && approleMount != "" {
			rolePath := fmt.Sprintf("auth/%s/role/%s", approleMount, roleName)
			secret, err := apiClient.Logical().ReadWithContext(probeCtx, rolePath)
			if err != nil {
				_ = driver.Cleanup(context.Background())
				return nil, fmt.Errorf("failed to verify AppRole role '%s': %w", roleName, err)
			}
			if secret == nil || secret.Data == nil {
				_ = driver.Cleanup(context.Background())
				return nil, fmt.Errorf("AppRole role '%s' does not exist at path '%s'", roleName, rolePath)
			}
		}
	}

	return driver, nil
}

// vaultAPITimeout bounds each request the source's Vault client makes, as the
// library's own default does.
const vaultAPITimeout = 60 * time.Second

// vaultCreateProbeTimeout bounds the login and role check a source runs when its
// driver is built. A var so tests can shorten it.
var vaultCreateProbeTimeout = 30 * time.Second

// newVaultAPIClient builds the source's Vault client from the source config alone.
//
// It never starts from api.DefaultConfig, which reads the server process's
// VAULT_* environment: VAULT_SKIP_VERIFY and VAULT_CACERT would set this
// source's TLS trust, VAULT_AGENT_ADDR would send its requests elsewhere, and
// ConfigureTLS cannot undo either, since it only ever adds settings. api.NewClient
// still reads VAULT_TOKEN, VAULT_NAMESPACE and VAULT_HEADERS whatever Config it is
// given, so those are cleared after it returns, and the wrapping lookup is pinned
// so VAULT_WRAP_TTL cannot wrap a response the driver then fails to read.
//
// A source with no auth_method is the exception: it has no credential of its
// own and logs in with the environment's VAULT_TOKEN, so it keeps the
// environment-derived client. Writes refuse to create such a source, and refuse
// to edit one until it sets auth_method; a stored one keeps minting meanwhile.
func newVaultAPIClient(config credential.Config) (*api.Client, error) {
	address := credential.GetString(config, "vault_address", "")
	namespace := credential.GetString(config, "vault_namespace", "")

	if credential.GetString(config, "auth_method", "") == "" {
		apiCfg := api.DefaultConfig()
		apiCfg.Address = address
		client, err := api.NewClient(apiCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create Vault client: %w", err)
		}
		pinNoResponseWrapping(client)
		if namespace != "" {
			client.SetNamespace(namespace)
		}
		return client, nil
	}

	httpClient, err := BuildHTTPClient(config, vaultAPITimeout)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS configuration: %w", err)
	}
	// The library handles redirects itself — one hop, never https to http — and
	// expects net/http not to follow them first, as api.DefaultConfig arranges.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	client, err := api.NewClient(&api.Config{
		Address:    address,
		HttpClient: httpClient,
		Timeout:    vaultAPITimeout,
		MaxRetries: 2,
		Backoff:    retryablehttp.RateLimitLinearJitterBackoff,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create Vault client: %w", err)
	}
	client.ClearToken()
	client.ClearNamespace()
	client.SetHeaders(http.Header{api.RequestHeaderName: []string{"true"}})
	pinNoResponseWrapping(client)
	if namespace != "" {
		client.SetNamespace(namespace)
	}
	return client, nil
}

// pinNoResponseWrapping stops VAULT_WRAP_TTL from wrapping this client's
// responses: with no lookup of its own, the library consults that variable on
// every request, and a wrapped response hides the secret the driver reads. A
// clone does not inherit the lookup, so each clone is pinned again.
func pinNoResponseWrapping(client *api.Client) {
	client.SetWrappingLookupFunc(func(string, string) string { return "" })
}

// ValidateConfig validates Vault driver configuration using declarative schema
func (f *VaultDriverFactory) ValidateConfig(config credential.Config) error {
	// auth_method is required: without one the source would log in with the
	// server environment's VAULT_TOKEN, sending Warden's own token to whatever
	// vault_address the source's author chose. Only a source stored before this
	// rule can still lack one (see newVaultAPIClient).
	if err := credential.ValidateSchema(config,
		credential.StringField("vault_address").
			Required().
			Custom(validateVaultAddress).
			Describe("Vault server address").
			Example("https://vault.example.com"),

		credential.StringField("auth_method").
			Required().
			OneOf(vaultAuthMethodApprole, vaultAuthMethodOIDCFederation).
			Describe("Authentication method: 'approle' (secret_id) or 'oidc_federation' (keyless JWT auth)").
			Example(vaultAuthMethodOIDCFederation),

		credential.StringField("ca_data").
			Custom(ValidateCAData).
			Describe("Base64-encoded PEM CA certificate for custom/self-signed CAs").
			Example(""),

		credential.BoolField("tls_skip_verify").
			Describe("Skip TLS certificate verification, and allow an http:// vault_address (development only)").
			Example("false"),
	); err != nil {
		return err
	}
	if !credential.GetBool(config, "tls_skip_verify", false) &&
		strings.HasPrefix(strings.ToLower(credential.GetString(config, "vault_address", "")), "http://") {
		return fmt.Errorf("vault_address must use https:// (set tls_skip_verify=true for a development server over http://)")
	}

	authMethod := credential.GetString(config, "auth_method", "")
	switch authMethod {
	case vaultAuthMethodApprole:
		// AppRole requires the login + rotation fields.
		if err := credential.ValidateSchema(config,
			credential.StringField("role_id").
				Required().
				Describe("AppRole role ID").
				Example("role-id-uuid"),

			credential.StringField("secret_id").
				Required().
				Describe("AppRole secret ID").
				Example("secret-id-uuid"),

			credential.StringField("approle_mount").
				Required().
				Describe("AppRole auth mount path").
				Example("approle"),

			credential.StringField("role_name").
				Required().
				Describe("AppRole role name for rotation").
				Example("warden-source-role"),
		); err != nil {
			return err
		}
		// Reject keyless-federation config on an approle source so a
		// misconfiguration cannot silently mix modes.
		for _, k := range []string{"jwt_role", "jwt_mount", "audience"} {
			if config.Get(k) != "" {
				return fmt.Errorf("field '%s' is only valid for auth_method=%s", k, vaultAuthMethodOIDCFederation)
			}
		}

	case vaultAuthMethodOIDCFederation:
		// Keyless: the source holds no secret and authenticates per request by
		// exchanging a Warden identity assertion at Vault's JWT auth method.
		if err := credential.ValidateSchema(config,
			credential.StringField("jwt_role").
				Required().
				Describe("Vault JWT-auth role name the assertion logs in as").
				Example("warden-agents"),

			credential.StringField("jwt_mount").
				Describe("Vault JWT/OIDC auth mount path (default 'jwt')").
				Example("jwt"),

			credential.StringField("audience").
				Describe("Assertion audience; must equal the Vault role's bound_audiences").
				Example("https://vault.example.com/warden"),
		); err != nil {
			return err
		}
		// Reject approle/token secrets on a keyless source (symmetric guard).
		for _, k := range []string{"role_id", "secret_id", "secret_id_accessor", "approle_mount", "role_name", "token"} {
			if config.Get(k) != "" {
				return fmt.Errorf("field '%s' must not be set for auth_method=%s", k, vaultAuthMethodOIDCFederation)
			}
		}
	}

	return nil
}

// validateVaultAddress validates that the vault_address is a well-formed URL
func validateVaultAddress(addr string) error {
	parsed, err := url.Parse(addr)
	if err != nil {
		return fmt.Errorf("invalid vault_address: %w", err)
	}

	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("vault_address must use http:// or https:// scheme, got: %s", parsed.Scheme)
	}

	if parsed.Host == "" {
		return fmt.Errorf("vault_address must include a host")
	}

	return nil
}

// SensitiveConfigFields returns the list of config keys that should be masked in output
func (f *VaultDriverFactory) SensitiveConfigFields() []string {
	return []string{"token", "secret_id", "secret_id_accessor"}
}

// RotationManagedFields names the keys PrepareRotation rewrites: the new
// AppRole secret id and its accessor.
func (f *VaultDriverFactory) RotationManagedFields() (source, spec []string) {
	return []string{"secret_id", "secret_id_accessor"}, nil
}

// StoredSecrets reports the secrets this source holds. secret_id_accessor is
// masked but is only a handle, so it is not reported. A source with no
// auth_method logs in with no stored secret of its own: its client takes the
// token from the server's environment (api.DefaultConfig in Create), which is a
// long-lived secret all the same.
func (f *VaultDriverFactory) StoredSecrets(config credential.Config) []string {
	held := config.Present("secret_id", "token")
	if len(held) == 0 && credential.GetString(config, "auth_method", "") == "" {
		return []string{"vault token from the server environment"}
	}
	return held
}

// InferCredentialType infers the credential type from the spec's mint_method.
func (f *VaultDriverFactory) InferCredentialType(specConfig credential.Config) (string, error) {
	mintMethod := specConfig.Get("mint_method")
	switch mintMethod {
	case "static_aws", "dynamic_aws":
		return credential.TypeAWSAccessKeys, nil
	case "static_apikey":
		return credential.TypeAPIKey, nil
	case "kv2_read":
		return credential.TypeKeyValue, nil
	case "dynamic_gcp":
		return credential.TypeGCPAccessToken, nil
	case "dynamic_ibm":
		return credential.TypeIBMCloudKeys, nil
	case "oauth2":
		return credential.TypeOAuthBearerToken, nil
	case "vault_token", "":
		return credential.TypeVaultToken, nil
	case mintMethodTransitSigner:
		// A multi-field payload with no single primary field, which is what makes a
		// consumer read it by name rather than having one value picked out for it.
		return credential.TypeKeyValue, nil
	default:
		return "", fmt.Errorf("cannot infer credential type for mint_method %q", mintMethod)
	}
}

// sourceConfig returns the current config map. Rotation swaps in a whole new map
// rather than writing into the live one, so the result is a stable snapshot.
// An operation that reads more than one key must take one snapshot and read every
// value from it. Calling this per key is correct for a single value and wrong for
// a set: a rotation between two calls yields values from two generations.
func (d *VaultDriver) sourceConfig() credential.Config {
	d.configMu.RLock()
	defer d.configMu.RUnlock()
	return d.credSource.Config
}

// getAuthMethod returns the source's configured auth_method ("" for a pre-set token).
func (d *VaultDriver) getAuthMethod() string {
	return credential.GetString(d.sourceConfig(), "auth_method", "")
}

// authenticate performs Vault authentication only if needed (thread-safe)
func (d *VaultDriver) authenticate(ctx context.Context) error {
	switch d.getAuthMethod() {
	case vaultAuthMethodApprole:
		d.authMu.Lock()
		defer d.authMu.Unlock()
		return d.ensureApproleTokenLocked(ctx)
	case vaultAuthMethodOIDCFederation:
		// Keyless: there is no shared source session to establish. Each request
		// logs in with its own caller assertion via MintCredentialWithExchange, so
		// the driver-level authenticate is a no-op.
		return nil
	case "":
		// No auth method, assume token is already set
		return nil
	default:
		return fmt.Errorf("unsupported auth method: %s", d.getAuthMethod())
	}
}

// ensureApproleTokenLocked keeps the current AppRole token while it is neither near
// its recorded expiry nor refused by lookup-self, and logs in again otherwise. The
// caller holds authMu.
func (d *VaultDriver) ensureApproleTokenLocked(ctx context.Context) error {
	if time.Now().Add(30*time.Second).Before(d.tokenExpireAt) && d.isTokenValid(ctx) {
		return nil
	}
	return d.loginViaApprole(ctx)
}

// isTokenValid checks if the current token is still valid with Vault
func (d *VaultDriver) isTokenValid(ctx context.Context) bool {
	// Use token lookup-self as a lightweight validation
	_, err := d.vault.Auth().Token().LookupSelfWithContext(ctx)
	return err == nil
}

// loginViaApprole authenticates to Vault using AppRole
func (d *VaultDriver) loginViaApprole(ctx context.Context) error {
	// One snapshot: secret_id is what rotation replaces, so reading it separately
	// from role_id would let a login pair a role with a secret issued for a
	// different generation of it.
	//
	// That cannot happen today — every caller holds authMu, and the only writer
	// holds it too — but that is an argument spanning three functions, and it stops
	// holding the moment someone adds a caller that does not take authMu. The
	// snapshot makes the guarantee local.
	config := d.sourceConfig()
	roleID := credential.GetString(config, "role_id", "")
	secretID := credential.GetString(config, "secret_id", "")
	approleMount := credential.GetString(config, "approle_mount", "")

	data := map[string]interface{}{
		"role_id":   roleID,
		"secret_id": secretID,
	}

	path := fmt.Sprintf("auth/%s/login", approleMount)

	secret, err := d.vault.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		return fmt.Errorf("AppRole login failed: %w", err)
	}

	if secret == nil || secret.Auth == nil {
		return fmt.Errorf("no auth info returned from AppRole login")
	}

	d.vault.SetToken(secret.Auth.ClientToken)

	// Track token expiration time
	if secret.Auth.LeaseDuration > 0 {
		d.tokenExpireAt = time.Now().Add(time.Duration(secret.Auth.LeaseDuration) * time.Second)
	} else {
		// If no lease duration, assume 1 hour default
		d.tokenExpireAt = time.Now().Add(1 * time.Hour)
	}

	if d.logger != nil {
		d.logger.Trace("authenticated to Vault via AppRole",
			logger.String("approle_mount", approleMount),
			logger.String("token_expires_at", d.tokenExpireAt.Format(time.RFC3339)),
		)
	}

	return nil
}

// MintCredential mints credential using Hashicorp Vault based on mint_method
func (d *VaultDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	// A keyless federation source has no shared session and mints only by exchanging
	// a caller assertion — fail closed here (before authenticate) so it surfaces the
	// real reason rather than a generic "unsupported auth method".
	if d.getAuthMethod() == vaultAuthMethodOIDCFederation {
		return nil, nil, 0, "", fmt.Errorf("vault: source uses auth_method=%s; the spec must set subject_token_source (e.g. %s or agent_identity) to mint over the exchange path", vaultAuthMethodOIDCFederation, credential.SourceWardenIdentity)
	}

	// Re-authenticate if needed
	if err := d.authenticate(ctx); err != nil {
		return nil, nil, 0, "", fmt.Errorf("authentication failed: %w", err)
	}

	mintMethod := credential.GetString(spec.Config, "mint_method", "")

	switch mintMethod {
	case "static_aws", "static_apikey", "kv2_read":
		// Non-federation path carries neither principal's claims; a templated
		// secret_path here fails closed in resolveSecretPath (nothing to satisfy
		// {{user.…}} or {{agent.…}} with).
		return d.fetchStaticKVSecret(ctx, d.vault, spec, nil, nil)
	case "dynamic_aws":
		return d.fetchDynamicAWSCreds(ctx, d.vault, spec)
	case "dynamic_gcp":
		return d.fetchDynamicGCPCreds(ctx, d.vault, spec)
	case "dynamic_ibm":
		return d.fetchDynamicIBMCreds(ctx, d.vault, spec)
	case "vault_token":
		return d.fetchDynamicVaultToken(ctx, d.vault, spec)
	case "oauth2":
		// Non-federation path carries neither principal's claims; a templated
		// credential_name here fails closed in resolveClaimTemplate (nothing to
		// satisfy {{user.…}} or {{agent.…}} with).
		return d.fetchOAuth2Creds(ctx, d.vault, spec, nil, nil)
	case mintMethodTransitSigner:
		// Refused rather than served from the shared source session: the capability is
		// minted as the caller so it can be pinned to a narrow per-caller role, and the
		// signing key stays reachable by nothing that outlives the request.
		return nil, nil, 0, "", fmt.Errorf(
			"vault: mint_method=%s requires auth_method=%s on the source and subject_token_source on the spec, so the capability is minted as the caller",
			mintMethodTransitSigner, vaultAuthMethodOIDCFederation)
	default:
		return nil, nil, 0, "", fmt.Errorf("unsupported mint_method '%s' for Vault driver; supported: 'static_aws', 'static_apikey', 'kv2_read', 'dynamic_aws', 'dynamic_gcp', 'dynamic_ibm', 'vault_token', 'oauth2', 'transit_signer'", mintMethod)
	}
}

// MintCredentialWithExchange mints a credential over Workload Identity Federation by
// exchanging the caller's verified Warden identity assertion at Vault's JWT auth
// method for a per-request, per-identity Vault token, then vending either that token
// (mint_method=vault_token) or a downstream secret brokered with it.
//
// Every path returns an EMPTY leaseID: a keyless source holds no session with
// authority over the login token's leases, so credentials expire by TTL, and a
// dynamic lease — a child of the login token — is revoked by Vault when that token
// expires. For dynamic engines the vended TTL is therefore capped to the login
// token's remaining lifetime.
//
// Batch and service login tokens are both supported: a batch token cannot be revoked
// but Vault constrains any lease it creates to expire no later than the token itself,
// so the TTL cap still bounds the credential; the static-path login-token cleanup is
// simply skipped for a batch token (see revokeLoginToken).
func (d *VaultDriver) MintCredentialWithExchange(ctx context.Context, spec *credential.CredSpec, inputs *credential.ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if d.getAuthMethod() != vaultAuthMethodOIDCFederation {
		return nil, nil, 0, "", fmt.Errorf("vault: workload identity federation requires auth_method=%s on the source", vaultAuthMethodOIDCFederation)
	}
	if inputs == nil || inputs.SubjectToken == "" {
		return nil, nil, 0, "", fmt.Errorf("vault: no subject token in exchange inputs")
	}
	mintMethod := credential.GetString(spec.Config, "mint_method", "")

	// Checked BEFORE logging in, not inside the mint: the login is what obtains the
	// token, so a check that ran afterwards would already have minted one under
	// whatever role the source names — the broad token this requirement exists to
	// prevent — and only then refused to use it.
	if err := validateTransitSignerSpec(mintMethod, spec); err != nil {
		return nil, nil, 0, "", err
	}

	// Exchange the assertion for a per-request Vault token on an isolated client.
	client, loginAuth, err := d.loginViaJWT(ctx, spec, inputs.SubjectToken)
	if err != nil {
		return nil, nil, 0, "", err
	}
	loginTTL := time.Duration(loginAuth.LeaseDuration) * time.Second

	// The JWT-login token itself is the credential — never revoke it here.
	if mintMethod == "vault_token" {
		if loginTTL <= 0 {
			// A role that issues a no-expiry token: give the cache/lease layer a
			// positive lifetime rather than a zero (which would read as "static").
			loginTTL = 1 * time.Hour
		}
		// The token's real validity is fixed by the Vault role, but the lease/cache
		// lifetime must not exceed the spec's MaxTTL (mirrors the GCP federated path).
		if spec.MaxTTL > 0 && loginTTL > spec.MaxTTL {
			loginTTL = spec.MaxTTL
		}
		rawData := map[string]interface{}{
			"token":        loginAuth.ClientToken,
			"client_token": loginAuth.ClientToken,
			"accessor":     loginAuth.Accessor,
			"policies":     loginAuth.Policies,
			"renewable":    loginAuth.Renewable,
		}
		metadata := map[string]interface{}{"role": d.effectiveJWTRole(spec)}
		if loginAuth.EntityID != "" {
			metadata["subject"] = loginAuth.EntityID
		}
		if d.logger != nil {
			d.logger.Debug("minted federated Vault token",
				logger.String("spec", spec.Name),
				logger.String("jwt_role", d.effectiveJWTRole(spec)),
				logger.String("accessor", loginAuth.Accessor),
				logger.String("ttl", loginTTL.String()),
			)
		}
		return rawData, metadata, loginTTL, "", nil
	}

	// Like vault_token, the login token is itself the credential — it carries the
	// capability — so this returns before the revoke-on-exit paths below.
	if mintMethod == mintMethodTransitSigner {
		return d.mintTransitSigner(ctx, client, spec, loginAuth, loginTTL, inputs.UserClaims, inputs.AgentClaims)
	}

	// Downstream engines: broker with the per-request login token.
	var (
		rawData  map[string]interface{}
		metadata map[string]interface{}
		leaseTTL time.Duration
	)
	switch mintMethod {
	case "static_aws", "static_apikey", "kv2_read":
		rawData, metadata, leaseTTL, _, err = d.fetchStaticKVSecret(ctx, client, spec, inputs.UserClaims, inputs.AgentClaims)
		// A static read holds no lease that depends on the login token — best-effort
		// revoke it so a transient session is not left behind.
		defer d.revokeLoginToken(loginAuth.Accessor, client)
	case "dynamic_aws":
		rawData, metadata, leaseTTL, _, err = d.fetchDynamicAWSCreds(ctx, client, spec)
	case "dynamic_gcp":
		rawData, metadata, leaseTTL, _, err = d.fetchDynamicGCPCreds(ctx, client, spec)
	case "dynamic_ibm":
		rawData, metadata, leaseTTL, _, err = d.fetchDynamicIBMCreds(ctx, client, spec)
	case "oauth2":
		rawData, metadata, leaseTTL, _, err = d.fetchOAuth2Creds(ctx, client, spec, inputs.UserClaims, inputs.AgentClaims)
	default:
		return nil, nil, 0, "", fmt.Errorf("vault: mint_method %q is not supported over auth_method=%s (supported: vault_token, transit_signer, static_aws, static_apikey, kv2_read, dynamic_aws, dynamic_gcp, dynamic_ibm, oauth2)", mintMethod, vaultAuthMethodOIDCFederation)
	}
	if err != nil {
		return nil, nil, 0, "", err
	}

	// Cap a dynamic lease to the login token's remaining lifetime (a child lease
	// cannot outlive its parent). A static read returns leaseTTL=0 (no lease); leave
	// it untouched so the fetched secret is not turned into a short-lived one.
	if leaseTTL > 0 && loginTTL > 0 && loginTTL < leaseTTL {
		leaseTTL = loginTTL
	}
	// Never serve a credential (or cache entry) beyond the spec's MaxTTL.
	if leaseTTL > 0 && spec.MaxTTL > 0 && leaseTTL > spec.MaxTTL {
		leaseTTL = spec.MaxTTL
	}
	return rawData, metadata, leaseTTL, "", nil
}

// effectiveJWTRole returns the JWT-auth role for this mint: a per-spec jwt_role
// override falls back to the source's jwt_role.
func (d *VaultDriver) effectiveJWTRole(spec *credential.CredSpec) string {
	if r := credential.GetString(spec.Config, "jwt_role", ""); r != "" {
		return r
	}
	return credential.GetString(d.sourceConfig(), "jwt_role", "")
}

// loginViaJWT builds a per-request, token-isolated Vault client and logs in at the
// source's JWT auth mount with the caller assertion, returning the client (with the
// login token set) and the login auth info.
func (d *VaultDriver) loginViaJWT(ctx context.Context, spec *credential.CredSpec, assertion string) (*api.Client, *api.SecretAuth, error) {
	// CloneWithHeaders reuses the shared transport (connection pooling) and copies the
	// namespace header, but gives an independent token field so the per-request
	// identity never mutates d.vault. SetToken("") drops any env-inherited VAULT_TOKEN
	// so it is not sent on the login request.
	client, err := d.vault.CloneWithHeaders()
	if err != nil {
		return nil, nil, fmt.Errorf("vault: failed to clone client for JWT login: %w", err)
	}
	client.SetToken("")
	pinNoResponseWrapping(client)

	jwtRole := d.effectiveJWTRole(spec)
	if jwtRole == "" {
		return nil, nil, fmt.Errorf("vault: jwt_role is required for auth_method=%s", vaultAuthMethodOIDCFederation)
	}
	jwtMount := credential.GetString(d.sourceConfig(), "jwt_mount", defaultVaultJWTMount)

	path := fmt.Sprintf("auth/%s/login", jwtMount)
	secret, err := client.Logical().WriteWithContext(ctx, path, map[string]interface{}{
		"role": jwtRole,
		"jwt":  assertion,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("vault: JWT login failed at mount %q role %q: %w", jwtMount, jwtRole, err)
	}
	if secret == nil || secret.Auth == nil {
		return nil, nil, fmt.Errorf("vault: no auth info returned from JWT login at mount %q", jwtMount)
	}
	client.SetToken(secret.Auth.ClientToken)
	return client, secret.Auth, nil
}

// isBatchToken reports whether a Vault token is a batch token (by prefix). Batch
// tokens cannot be revoked (Vault rejects it) and expire on their own; any lease they
// create is constrained by Vault to expire no later than the token itself. So there is
// nothing to revoke and no cleanup to attempt.
func isBatchToken(token string) bool {
	return strings.HasPrefix(token, consts.BatchTokenPrefix) ||
		strings.HasPrefix(token, consts.LegacyBatchTokenPrefix)
}

// revokeLoginToken best-effort revokes the per-request JWT-login token that `client`
// holds, used after a static read that created no lease depending on it. It uses
// revoke-self (which the default policy always grants — revoke-accessor would need an
// extra grant the login token normally lacks) on its own short timeout and a fresh
// context so it fires even if the caller's context is done; failures are logged only.
// accessor is passed for logging only.
func (d *VaultDriver) revokeLoginToken(accessor string, client *api.Client) {
	// A batch-token login cannot be revoked (Vault would reject it) and self-expires,
	// so skip the guaranteed-failing call rather than log a warning on every read.
	if isBatchToken(client.Token()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil && d.logger != nil {
		d.logger.Warn("failed to revoke federated JWT-login token after static read",
			logger.String("accessor", truncateID(accessor, 8)),
			logger.Err(err),
		)
	}
}

// resolveSecretPath returns the KV secret path for a kv2_read, substituting any
// {{user.<claim>}} or {{agent.<claim>}} token from the projected claims. See
// resolveClaimTemplate for the fail-closed rules.
func resolveSecretPath(rawPath string, userClaims, agentClaims map[string]string) (string, error) {
	return resolveClaimTemplate(rawPath, userClaims, agentClaims, "secret_path")
}

// fetchStaticKVSecret fetches static secrets from Vault KV v2. userClaims and
// agentClaims, when non-nil, supply the values for any {{user.<claim>}} or
// {{agent.<claim>}} token in secret_path, so the read is scoped to one
// principal's secret.
func (d *VaultDriver) fetchStaticKVSecret(ctx context.Context, client *api.Client, spec *credential.CredSpec, userClaims, agentClaims map[string]string) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	kv2Mount := credential.GetString(spec.Config, "kv2_mount", "")
	rawPath := credential.GetString(spec.Config, "secret_path", "")

	if kv2Mount == "" || rawPath == "" {
		return nil, nil, 0, "", fmt.Errorf("kv2_mount and secret_path are required for static KV credentials")
	}

	secretPath, err := resolveSecretPath(rawPath, userClaims, agentClaims)
	if err != nil {
		return nil, nil, 0, "", err
	}

	// A spec may pin a numbered revision; without one it reads the current revision.
	// Pinning does not follow rotation — a pinned spec keeps vending the revision it
	// names until an operator moves it.
	kv := client.KVv2(kv2Mount)
	secretVersion := credential.GetInt(spec.Config, "secret_version", 0)

	var secret *api.KVSecret
	if secretVersion > 0 {
		secret, err = kv.GetVersion(ctx, secretPath, secretVersion)
	} else {
		secret, err = kv.Get(ctx, secretPath)
	}
	if err != nil {
		if secretVersion > 0 {
			return nil, nil, 0, "", fmt.Errorf("failed to read version %d of KV secret: %w", secretVersion, err)
		}
		return nil, nil, 0, "", fmt.Errorf("failed to read KV secret: %w", err)
	}

	if secret == nil || secret.Data == nil {
		// A deleted revision still answers, carrying its metadata and no data. The
		// path is fine in that case, so blaming the path would send the operator
		// looking in the wrong place. Either way it is a 404: the request is
		// refused until an operator stores the secret, not retried.
		if secretVersion > 0 {
			return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("version %d of the secret at path '%s' on mount '%s' holds no data (the revision may have been deleted)", secretVersion, secretPath, kv2Mount)}
		}
		return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("no secret found at path '%s' on mount '%s'", secretPath, kv2Mount)}
	}

	if d.logger != nil {
		d.logger.Trace("fetched static secret from Vault KV",
			logger.String("spec", spec.Name),
			logger.String("mount", kv2Mount),
			logger.String("path", secretPath),
			logger.Int("secret_version", secretVersion),
		)
	}

	// Project through the spec's field selection, when it declares one. A stored
	// secret may hold more keys than this spec should vend, and their names are
	// chosen by whoever wrote the secret rather than by the credential type.
	data := credential.ApplyKeyMap(secret.Data, credential.GetString(spec.Config, "json_key_map", ""))

	// Return raw data (static, no lease)
	return data, nil, 0, "", nil
}

// fetchDynamicAWSCreds fetches dynamic AWS credentials from Vault AWS engine
func (d *VaultDriver) fetchDynamicAWSCreds(ctx context.Context, client *api.Client, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	awsMount := credential.GetString(spec.Config, "aws_mount", "")
	roleName := credential.GetString(spec.Config, "role_name", "")

	if awsMount == "" || roleName == "" {
		return nil, nil, 0, "", fmt.Errorf("aws_mount and role_name are required for dynamic AWS credentials")
	}

	// Build request path and data
	path := fmt.Sprintf("%s/creds/%s", awsMount, roleName)
	data := make(map[string]interface{})

	// Add optional parameters
	roleArn := credential.GetString(spec.Config, "role_arn", "")
	if roleArn != "" {
		data["role_arn"] = roleArn
	}
	roleSessionName := credential.GetString(spec.Config, "role_session_name", "")
	if roleSessionName != "" {
		data["role_session_name"] = roleSessionName
	}
	ttl := credential.GetString(spec.Config, "ttl", "")
	if ttl != "" {
		// Parse and validate TTL against min/max bounds
		parsedTTL, err := time.ParseDuration(ttl)
		if err != nil {
			return nil, nil, 0, "", fmt.Errorf("invalid ttl format '%s': %w", ttl, err)
		}

		// Validate TTL against spec bounds
		if spec.MinTTL > 0 && parsedTTL < spec.MinTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s is below minimum %s", parsedTTL, spec.MinTTL)
		}
		if spec.MaxTTL > 0 && parsedTTL > spec.MaxTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s exceeds maximum %s", parsedTTL, spec.MaxTTL)
		}

		data["ttl"] = parsedTTL.String()
	}

	var secret *api.Secret
	var err error

	if len(data) > 0 {
		// POST request with parameters
		secret, err = client.Logical().WriteWithContext(ctx, path, data)
	} else {
		// GET request without parameters
		secret, err = client.Logical().ReadWithContext(ctx, path)
	}

	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("failed to generate AWS credentials: %w", err)
	}

	if secret == nil || secret.Data == nil {
		// Nothing to serve at this path: a 404, so the request is refused until an
		// operator creates the role, not retried.
		return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("no credentials returned for role '%s' on mount '%s'", roleName, awsMount)}
	}

	leaseTTL := time.Duration(secret.LeaseDuration) * time.Second

	// Validate lease TTL is positive
	if leaseTTL <= 0 {
		return nil, nil, 0, "", fmt.Errorf("Vault returned invalid lease duration for AWS credentials on mount '%s'", awsMount)
	}

	// Add credential source
	rawData := make(map[string]interface{})
	for k, v := range secret.Data {
		rawData[k] = v
	}
	rawData["cred_source"] = client.Address()

	if d.logger != nil {
		d.logger.Debug("generated dynamic AWS credentials from Vault",
			logger.String("spec", spec.Name),
			logger.String("mount", awsMount),
			logger.String("vault_role", roleName),
			logger.String("lease_id", secret.LeaseID),
			logger.String("lease_ttl", leaseTTL.String()),
		)
	}

	return rawData, nil, leaseTTL, secret.LeaseID, nil
}

// fetchDynamicGCPCreds fetches dynamic GCP credentials from Vault GCP secret engine
func (d *VaultDriver) fetchDynamicGCPCreds(ctx context.Context, client *api.Client, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	gcpMount := credential.GetString(spec.Config, "gcp_mount", "")
	roleName := credential.GetString(spec.Config, "role_name", "")

	if gcpMount == "" || roleName == "" {
		return nil, nil, 0, "", fmt.Errorf("gcp_mount and role_name are required for dynamic GCP credentials")
	}

	// Build path based on role_type (roleset or static-account)
	roleType := credential.GetString(spec.Config, "role_type", "roleset")
	var path string
	switch roleType {
	case "roleset":
		path = fmt.Sprintf("%s/roleset/%s/token", gcpMount, roleName)
	case "static-account":
		path = fmt.Sprintf("%s/static-account/%s/token", gcpMount, roleName)
	default:
		return nil, nil, 0, "", fmt.Errorf("unsupported role_type '%s'; use 'roleset' or 'static-account'", roleType)
	}

	secret, err := client.Logical().ReadWithContext(ctx, path)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("failed to generate GCP credentials: %w", err)
	}

	if secret == nil || secret.Data == nil {
		return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("no credentials returned for role '%s' on mount '%s'", roleName, gcpMount)}
	}

	leaseTTL := time.Duration(secret.LeaseDuration) * time.Second

	// GCP tokens may have zero lease duration; use token_ttl from response if available
	if leaseTTL <= 0 {
		if ttlStr, ok := secret.Data["token_ttl"].(string); ok && ttlStr != "" {
			if parsed, err := time.ParseDuration(ttlStr); err == nil {
				leaseTTL = parsed
			}
		}
		// Default to 1 hour if still zero (GCP access tokens expire in ~1h)
		if leaseTTL <= 0 {
			leaseTTL = 1 * time.Hour
		}
	}

	rawData := make(map[string]interface{})
	for k, v := range secret.Data {
		rawData[k] = v
	}

	if d.logger != nil {
		d.logger.Debug("generated dynamic GCP credentials from Vault",
			logger.String("spec", spec.Name),
			logger.String("mount", gcpMount),
			logger.String("vault_role", roleName),
			logger.String("role_type", roleType),
			logger.String("lease_ttl", leaseTTL.String()),
		)
	}

	return rawData, nil, leaseTTL, secret.LeaseID, nil
}

// fetchOAuth2Creds fetches OAuth2 credentials from an OpenBao/Vault OAuth2 secret engine
// (compatible with openbao-plugin-secrets-oauthapp)
func (d *VaultDriver) fetchOAuth2Creds(ctx context.Context, client *api.Client, spec *credential.CredSpec, userClaims, agentClaims map[string]string) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	oauth2Mount := credential.GetString(spec.Config, "oauth2_mount", "")
	rawCredentialName := credential.GetString(spec.Config, "credential_name", "")

	if oauth2Mount == "" || rawCredentialName == "" {
		return nil, nil, 0, "", fmt.Errorf("oauth2_mount and credential_name are required for oauth2 credentials")
	}

	// credential_name may template {{user.<claim>}} (per-user OAuth engine credentials) or
	// {{agent.<claim>}} (per-agent ones): the federation login resolves it to the caller's
	// own credential, scoped by a templated policy on the store side. Both maps are nil on
	// the non-federation path, where a templated name fails closed.
	credentialName, err := resolveClaimTemplate(rawCredentialName, userClaims, agentClaims, "credential_name")
	if err != nil {
		return nil, nil, 0, "", err
	}

	path := fmt.Sprintf("%s/creds/%s", oauth2Mount, credentialName)
	secret, err := client.Logical().ReadWithContext(ctx, path)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("failed to fetch OAuth2 credentials: %w", err)
	}

	if secret == nil || secret.Data == nil {
		// No grant stored under this name, such as a person who never connected
		// their account: a refusal, not a server error.
		return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("no credentials returned for '%s' on mount '%s'", credentialName, oauth2Mount)}
	}

	// Compute TTL from expire_time if available (RFC3339 timestamp from oauthapp plugin)
	leaseTTL := time.Duration(secret.LeaseDuration) * time.Second
	if expireTime, ok := secret.Data["expire_time"].(string); ok && expireTime != "" {
		if parsed, err := time.Parse(time.RFC3339, expireTime); err == nil {
			remaining := time.Until(parsed)
			if remaining > 0 {
				leaseTTL = remaining
			}
		}
	}

	rawData := make(map[string]interface{})
	for k, v := range secret.Data {
		rawData[k] = v
	}

	if d.logger != nil {
		d.logger.Debug("fetched OAuth2 credentials from Vault",
			logger.String("spec", spec.Name),
			logger.String("mount", oauth2Mount),
			logger.String("credential_name", credentialName),
			logger.String("lease_ttl", leaseTTL.String()),
		)
	}

	return rawData, nil, leaseTTL, secret.LeaseID, nil
}

// fetchDynamicIBMCreds fetches dynamic IBM Cloud credentials from Vault IBM secrets engine,
// exchanges the API key for an IAM bearer token, and optionally includes COS HMAC keys.
func (d *VaultDriver) fetchDynamicIBMCreds(ctx context.Context, client *api.Client, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	ibmMount := credential.GetString(spec.Config, "ibm_mount", "")
	roleName := credential.GetString(spec.Config, "role_name", "")

	if ibmMount == "" || roleName == "" {
		return nil, nil, 0, "", fmt.Errorf("ibm_mount and role_name are required for dynamic IBM credentials")
	}

	// Step 1: Fetch dynamic API key from Vault IBM secrets engine
	path := fmt.Sprintf("%s/creds/%s", ibmMount, roleName)

	data := make(map[string]interface{})
	ttl := credential.GetString(spec.Config, "ttl", "")
	if ttl != "" {
		parsedTTL, err := time.ParseDuration(ttl)
		if err != nil {
			return nil, nil, 0, "", fmt.Errorf("invalid ttl format '%s': %w", ttl, err)
		}
		if spec.MinTTL > 0 && parsedTTL < spec.MinTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s is below minimum %s", parsedTTL, spec.MinTTL)
		}
		if spec.MaxTTL > 0 && parsedTTL > spec.MaxTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s exceeds maximum %s", parsedTTL, spec.MaxTTL)
		}
		data["ttl"] = parsedTTL.String()
	}

	var secret *api.Secret
	var err error
	if len(data) > 0 {
		secret, err = client.Logical().WriteWithContext(ctx, path, data)
	} else {
		secret, err = client.Logical().ReadWithContext(ctx, path)
	}
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("failed to generate IBM credentials from Vault: %w", err)
	}
	if secret == nil || secret.Data == nil {
		return nil, nil, 0, "", &httputil.StatusError{Status: http.StatusNotFound, Err: fmt.Errorf("no credentials returned for role '%s' on mount '%s'", roleName, ibmMount)}
	}

	// Extract API key from Vault response
	apiKey, _ := secret.Data["api_key"].(string)
	if apiKey == "" {
		return nil, nil, 0, "", fmt.Errorf("Vault IBM engine did not return an api_key for role '%s'", roleName)
	}

	vaultLeaseTTL := time.Duration(secret.LeaseDuration) * time.Second

	// Step 2: Exchange API key for IAM bearer token.
	// If this fails, revoke the Vault lease to avoid leaking a dynamic API key
	// that Warden can't use. Use a fresh context for revocation so it still fires
	// if the caller's context is already canceled.
	iamEndpoint := credential.GetString(spec.Config, "iam_endpoint", defaultIBMIAMEndpoint)
	accessToken, tokenExpiry, err := exchangeIBMAPIKeyForIAMToken(ctx, d.httpClient, apiKey, iamEndpoint, d.logger)
	if err != nil {
		if secret.LeaseID != "" {
			revokeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if revokeErr := client.Sys().RevokeWithContext(revokeCtx, secret.LeaseID); revokeErr != nil && d.logger != nil {
				d.logger.Warn("failed to revoke orphaned Vault lease after IAM token exchange failure",
					logger.String("lease_id", secret.LeaseID),
					logger.Err(revokeErr),
				)
			}
			cancel()
		}
		return nil, nil, 0, "", fmt.Errorf("failed to exchange IBM API key for IAM token: %w", err)
	}

	// Step 3: Build result with IAM token
	rawData := map[string]interface{}{
		"access_token": accessToken,
	}

	// Add optional COS HMAC keys from spec config
	accessKeyID := credential.GetString(spec.Config, "access_key_id", "")
	secretAccessKey := credential.GetString(spec.Config, "secret_access_key", "")
	if accessKeyID != "" && secretAccessKey != "" {
		rawData["access_key_id"] = accessKeyID
		rawData["secret_access_key"] = secretAccessKey
	}

	// Step 4: Compute TTL as min(vault_lease, iam_token_expiry)
	iamTTL := time.Until(tokenExpiry)
	leaseTTL := vaultLeaseTTL
	if leaseTTL <= 0 || (iamTTL > 0 && iamTTL < leaseTTL) {
		leaseTTL = iamTTL
	}
	if leaseTTL <= 0 {
		return nil, nil, 0, "", fmt.Errorf("Vault returned invalid lease duration for IBM credentials on mount '%s'", ibmMount)
	}

	if d.logger != nil {
		hasCOS := accessKeyID != "" && secretAccessKey != ""
		d.logger.Debug("generated dynamic IBM credentials from Vault",
			logger.String("spec", spec.Name),
			logger.String("mount", ibmMount),
			logger.String("vault_role", roleName),
			logger.String("lease_id", secret.LeaseID),
			logger.String("lease_ttl", leaseTTL.String()),
			logger.Bool("has_cos", hasCOS),
		)
	}

	return rawData, nil, leaseTTL, secret.LeaseID, nil
}

// fetchDynamicVaultToken generates a Vault token via auth/token/create/{role}
func (d *VaultDriver) fetchDynamicVaultToken(ctx context.Context, client *api.Client, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	tokenRole := credential.GetString(spec.Config, "token_role", "")

	if tokenRole == "" {
		return nil, nil, 0, "", fmt.Errorf("token_role is required for dynamic Vault token generation")
	}

	// Build request path
	path := fmt.Sprintf("auth/token/create/%s", tokenRole)

	// Build request data with optional parameters
	data := make(map[string]interface{})

	// Add optional TTL
	ttl := credential.GetString(spec.Config, "ttl", "")
	if ttl != "" {
		parsedTTL, err := time.ParseDuration(ttl)
		if err != nil {
			return nil, nil, 0, "", fmt.Errorf("invalid ttl format '%s': %w", ttl, err)
		}

		// Validate TTL against spec bounds
		if spec.MinTTL > 0 && parsedTTL < spec.MinTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s is below minimum %s", parsedTTL, spec.MinTTL)
		}
		if spec.MaxTTL > 0 && parsedTTL > spec.MaxTTL {
			return nil, nil, 0, "", fmt.Errorf("requested TTL %s exceeds maximum %s", parsedTTL, spec.MaxTTL)
		}

		data["ttl"] = parsedTTL.String()
	}

	// Add optional display name
	displayName := credential.GetString(spec.Config, "display_name", "")
	if displayName != "" {
		data["display_name"] = displayName
	}

	// Add optional metadata
	meta := credential.GetString(spec.Config, "meta", "")
	if meta != "" {
		data["meta"] = meta
	}

	// Create the token
	secret, err := client.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("failed to create Vault token: %w", err)
	}

	if secret == nil || secret.Auth == nil {
		return nil, nil, 0, "", fmt.Errorf("no token returned for role '%s'", tokenRole)
	}

	// Extract token TTL from auth response
	leaseTTL := time.Duration(secret.Auth.LeaseDuration) * time.Second

	// Validate lease TTL is positive
	if leaseTTL <= 0 {
		return nil, nil, 0, "", fmt.Errorf("Vault returned invalid lease duration for token role '%s'", tokenRole)
	}

	// Build raw data with token
	rawData := map[string]interface{}{
		"token":        secret.Auth.ClientToken,
		"client_token": secret.Auth.ClientToken, // Alternative field name
		"accessor":     secret.Auth.Accessor,
		"policies":     secret.Auth.Policies,
		"renewable":    secret.Auth.Renewable,
	}

	// Non-secret subject identity for clear audit logging: the token role it was
	// minted from and the Vault entity it resolves to. The token itself stays in
	// the HMAC-salted rawData.
	metadata := map[string]interface{}{
		"role": tokenRole,
	}
	// EntityID is empty for tokens not tied to an entity; include it only when present.
	if secret.Auth.EntityID != "" {
		metadata["subject"] = secret.Auth.EntityID
	}

	if d.logger != nil {
		d.logger.Debug("generated dynamic Vault token",
			logger.String("spec", spec.Name),
			logger.String("token_role", tokenRole),
			logger.String("accessor", secret.Auth.Accessor),
			logger.String("lease_ttl", leaseTTL.String()),
			logger.Bool("renewable", secret.Auth.Renewable),
		)
	}

	// Vault tokens don't have a lease ID in the traditional sense
	// The token itself is the credential; revocation is done via token/revoke
	return rawData, metadata, leaseTTL, secret.Auth.Accessor, nil
}

// Revoke revokes a Vault lease or token accessor
func (d *VaultDriver) Revoke(ctx context.Context, leaseID string) error {
	if leaseID == "" {
		return nil // Nothing to revoke
	}

	// A keyless federation source holds no session with authority over the
	// per-request login token's leases, so it cannot revoke on demand. Its mint
	// paths return an empty leaseID (credentials expire by TTL, and dynamic leases
	// are revoked when their parent login token expires), so a non-empty leaseID
	// here is unexpected — treat it as a no-op rather than erroring on authenticate.
	if d.getAuthMethod() == vaultAuthMethodOIDCFederation {
		return nil
	}

	if err := d.authenticate(ctx); err != nil {
		return fmt.Errorf("authentication failed before revocation: %w", err)
	}

	// Check if this is a token accessor (Vault tokens use accessor for revocation)
	// Token accessors are typically shorter and don't contain slashes like lease IDs
	if !containsSlash(leaseID) {
		// Try to revoke as token accessor
		err := d.vault.Auth().Token().RevokeAccessorWithContext(ctx, leaseID)
		if isTokenGone(err) {
			return fmt.Errorf("token accessor %s: %w", leaseID, credential.ErrLeaseGone)
		}
		if err != nil {
			return fmt.Errorf("failed to revoke token accessor %s: %w", leaseID, err)
		}

		if d.logger != nil {
			d.logger.Debug("revoked Vault token via accessor",
				logger.String("accessor", leaseID),
			)
		}
		return nil
	}

	// Revoke as standard lease
	err := d.vault.Sys().RevokeWithContext(ctx, leaseID)
	if err != nil {
		return fmt.Errorf("failed to revoke lease %s: %w", leaseID, err)
	}

	if d.logger != nil {
		d.logger.Debug("revoked Vault lease",
			logger.String("lease_id", leaseID),
		)
	}

	return nil
}

// isTokenGone reports whether revoking an accessor failed because its token no
// longer exists: a 400 reading "token not found". An accessor nobody knows is a
// 200, so this is the expired-or-revoked token whose accessor is still indexed.
func isTokenGone(err error) bool {
	var refused *api.ResponseError
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, msg := range refused.Errors {
		if msg == "token not found" {
			return true
		}
	}
	return false
}

// containsSlash checks if a string contains a forward slash
func containsSlash(s string) bool {
	return strings.Contains(s, "/")
}

// Type returns the driver type
func (d *VaultDriver) Type() string {
	return credential.SourceTypeVault
}

// Cleanup releases resources
func (d *VaultDriver) Cleanup(ctx context.Context) error {
	if d.httpClient != nil {
		d.httpClient.CloseIdleConnections()
	}
	// The API client pools its own connections. CloneConfig copies its http.Client
	// but shares the transport, so this closes the pool the client itself uses.
	if d.vault != nil {
		if hc := d.vault.CloneConfig().HttpClient; hc != nil {
			hc.CloseIdleConnections()
		}
	}
	return nil
}

// SupportsRotation returns true if this driver instance can rotate its credentials.
// Currently only AppRole authentication supports rotation.
func (d *VaultDriver) SupportsRotation() bool {
	config := d.sourceConfig()
	if credential.GetString(config, "auth_method", "") != "approle" {
		return false
	}

	// AppRole rotation requires role_name to generate new secret_id
	return credential.GetString(config, "role_name", "") != ""
}

// PrepareRotation generates a new AppRole secret_id WITHOUT destroying the old one.
// Both old and new secret_ids remain valid during the overlap period.
// Returns activateAfter=0 since Vault has immediate consistency.
func (d *VaultDriver) PrepareRotation(ctx context.Context) (map[string]string, map[string]string, time.Duration, error) {
	d.authMu.Lock()
	defer d.authMu.Unlock()

	// One snapshot for everything this rotation derives from the current config, so
	// the role it generates against and the accessor it retires describe the same
	// generation.
	config := d.sourceConfig()

	authMethod := credential.GetString(config, "auth_method", "")
	if authMethod != "approle" {
		return nil, nil, 0, fmt.Errorf("rotation only supported for approle auth method, got: %s", authMethod)
	}

	approleMount := credential.GetString(config, "approle_mount", "")
	roleName := credential.GetString(config, "role_name", "")
	oldAccessor := credential.GetString(config, "secret_id_accessor", "")

	if roleName == "" {
		return nil, nil, 0, fmt.Errorf("role_name is required for AppRole rotation")
	}

	// Only a mint renews the session, and a source's AppRole token commonly lives
	// minutes without renewal. Rotation runs on its own schedule, so a driver last
	// used by a mint hours ago would present an expired token: 403 on every attempt
	// until a mint happens to land just before one. Log in again first if needed.
	if err := d.ensureApproleTokenLocked(ctx); err != nil {
		return nil, nil, 0, fmt.Errorf("failed to authenticate before generating a new secret_id: %w", err)
	}

	// Generate new secret_id (old one still valid - no disruption). Sent once: the
	// client retries a 5xx or a lost answer, either of which can follow a secret_id
	// already generated, and a replay would leave a second one that nothing tracks.
	// A clone, so the shared client keeps its retries for everything else.
	once, err := d.vault.CloneWithHeaders()
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to prepare the secret_id request: %w", err)
	}
	once.SetToken(d.vault.Token())
	once.SetMaxRetries(0)
	pinNoResponseWrapping(once)

	generatePath := fmt.Sprintf("auth/%s/role/%s/secret-id", approleMount, roleName)
	secret, err := once.Logical().WriteWithContext(ctx, generatePath, nil)
	if err != nil {
		var refused *api.ResponseError
		if errors.As(err, &refused) && refused.StatusCode < 500 {
			return nil, nil, 0, fmt.Errorf("failed to generate new secret_id: %w", err)
		}
		return nil, nil, 0, fmt.Errorf("failed to generate new secret_id; one may still have been generated on role %q, "+
			"so list its secret_id accessors and destroy any not in use: %w", roleName, err)
	}

	if secret == nil || secret.Data == nil {
		return nil, nil, 0, fmt.Errorf("no data returned when generating new secret_id")
	}

	newSecretID, ok := secret.Data["secret_id"].(string)
	if !ok || newSecretID == "" {
		return nil, nil, 0, fmt.Errorf("secret_id not found in response")
	}

	newAccessor, ok := secret.Data["secret_id_accessor"].(string)
	if !ok || newAccessor == "" {
		return nil, nil, 0, fmt.Errorf("secret_id_accessor not found in response")
	}

	// Build new config (both old and new are valid at this point), from the same
	// snapshot the checks above used rather than re-reading the live field.
	newConfig := make(map[string]string, config.Len())
	for k, v := range config.All() {
		newConfig[k] = v
	}
	newConfig["secret_id"] = newSecretID
	newConfig["secret_id_accessor"] = newAccessor

	// Build cleanup config with data needed to destroy old credentials
	cleanupConfig := map[string]string{
		"secret_id_accessor": oldAccessor,
		"approle_mount":      approleMount,
		"role_name":          roleName,
	}

	if d.logger != nil {
		d.logger.Debug("prepared new secret_id for rotation",
			logger.String("role_name", roleName),
			logger.String("new_accessor", truncateID(newAccessor, 8)),
		)
	}

	// Vault has immediate consistency — no propagation delay needed
	return newConfig, cleanupConfig, 0, nil
}

// CommitRotation activates the new credentials in driver state.
//
// Thread-safety: authMu serializes this against authentication, and configMu guards
// the config field itself. Both are needed. The rotated fields (secret_id,
// secret_id_accessor) are only read inside loginViaApprole, which runs under authMu,
// and the other fields hold the same value before and after a rotation — but equal
// values do not make an unsynchronized field write safe. Readers elsewhere take
// configMu, so the swap must too.
func (d *VaultDriver) CommitRotation(ctx context.Context, newConfig map[string]string) error {
	d.authMu.Lock()
	defer d.authMu.Unlock()

	d.configMu.Lock()
	d.credSource.Config = credential.NewConfig(newConfig)
	d.configMu.Unlock()

	// Re-authenticate with new credentials
	if err := d.loginViaApprole(ctx); err != nil {
		return fmt.Errorf("failed to authenticate with new secret_id: %w", err)
	}

	roleName := newConfig["role_name"]
	newAccessor := newConfig["secret_id_accessor"]

	if d.logger != nil {
		d.logger.Debug("committed rotated AppRole secret_id",
			logger.String("role_name", roleName),
			logger.String("new_accessor", truncateID(newAccessor, 8)),
		)
	}

	return nil
}

// CleanupRotation destroys the old secret_id using the accessor from cleanupConfig.
// Returns error if cleanup fails (will be retried by RotationManager).
func (d *VaultDriver) CleanupRotation(ctx context.Context, cleanupConfig map[string]string) error {
	oldAccessor := cleanupConfig["secret_id_accessor"]
	if oldAccessor == "" {
		return nil // No old accessor to clean up
	}

	d.authMu.Lock()
	defer d.authMu.Unlock()

	// A cleanup that failed inline is retried later, by then on an expired token
	// too (see PrepareRotation). The login uses the committed, current secret_id.
	if d.getAuthMethod() == vaultAuthMethodApprole {
		if err := d.ensureApproleTokenLocked(ctx); err != nil {
			return fmt.Errorf("failed to authenticate before destroying the old secret_id: %w", err)
		}
	}

	approleMount := cleanupConfig["approle_mount"]
	roleName := cleanupConfig["role_name"]

	destroyPath := fmt.Sprintf("auth/%s/role/%s/secret-id-accessor/destroy", approleMount, roleName)
	_, err := d.vault.Logical().WriteWithContext(ctx, destroyPath, map[string]interface{}{
		"secret_id_accessor": oldAccessor,
	})
	if err != nil {
		if d.logger != nil {
			d.logger.Warn("failed to destroy old secret_id during cleanup",
				logger.Err(err),
				logger.String("accessor", truncateID(oldAccessor, 8)),
			)
		}
		return fmt.Errorf("failed to destroy old secret_id: %w", err)
	}

	if d.logger != nil {
		d.logger.Debug("destroyed old secret_id",
			logger.String("accessor", truncateID(oldAccessor, 8)),
		)
	}
	return nil
}
