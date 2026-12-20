package drivers

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/logger"
)

// githubMaxResponseBodySize limits response body reads to prevent OOM
const githubMaxResponseBodySize = 1 << 20 // 1MB

// githubMaxRetryAttempts for retryable API operations
const githubMaxRetryAttempts = 3

// Compile-time interface assertions
// Note: GitHubDriver does not implement credential.Rotatable.
// App mode tokens are ephemeral (1h TTL), and GitHub has no API to rotate PATs.
var _ credential.SourceDriver = (*GitHubDriver)(nil)
var _ credential.SpecVerifier = (*GitHubDriver)(nil)
var _ credential.ChainedSecretMinter = (*GitHubDriver)(nil)
var _ credential.GatedDriverFactory = (*GitHubDriverFactory)(nil)

// appTokenCache holds a cached GitHub App installation token. assertionIDs names
// the App JWT that obtained it, for every caller served the token to note: the mint
// that signed it is shared, and the token outlives it in the cache. Never written
// once stored.
type appTokenCache struct {
	token        string
	expiresAt    time.Time
	assertionIDs []string
}

// appTokenCacheKey keys a cached installation token by the inputs it was minted
// from, rather than by the spec that asked for it.
//
// The spec name alone was sound only while those inputs were fixed for the life of
// the spec. Two things break that. A chained private key is resolved per mint and
// can differ between callers, so the first caller's token would be served to the
// second without their key ever being exercised — and a key revoked upstream would
// go on working for whoever shares the spec. And the key or installation can change
// under an unchanged spec name, with nothing here to notice: unlike sources, a spec
// update does not rebuild the driver, and this driver has no rotation hook to clear
// a cache from.
//
// Deriving the key from the content instead makes both cases self-correcting — any
// change of input is simply a different entry. The inputs are hashed, so a private
// key never sits in a map key, and length-prefixed so no two input sets can collide
// by concatenating differently.
//
// The requested scope (repositories, permissions) is part of the inputs: without
// it, two specs on one installation that ask for different scopes would share
// whichever token was minted first, and a narrowly scoped spec could be served a
// token for the whole installation. The scope goes in as the raw config strings,
// not their parsed form, so a cache hit never has to parse them; two spellings of
// one scope merely mint a token each.
//
// SHA-256 rather than a password KDF, deliberately: this derives a cache key, not a
// stored verifier. No digest is kept, nothing is ever compared against one, and the
// result never leaves this process. The slowness a KDF buys is protection against
// guessing a low-entropy human password from a stolen digest — here the input is an
// RSA private key, and anything able to read this key can already read the key it
// was derived from, so that slowness would cost every lookup and protect nothing.
func appTokenCacheKey(appID, installationID, keyPEM, repositories, permissions string) string {
	h := sha256.New()
	for _, field := range []string{appID, installationID, keyPEM, repositories, permissions} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		h.Write(length[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GitHubDriver mints credentials from GitHub.
//
// The source config holds only connection info (github_url). Auth credentials
// (PAT token, App private key, app_id, installation_id) live in the credential
// spec config and are read at MintCredential time. This allows multiple specs
// with different PATs or App installations to share one source.
//
// Two mint methods are supported (configured per-spec via mint_method):
//   - App mode (mint_method=app): Uses a GitHub App private key to mint
//     short-lived installation access tokens (1h TTL)
//   - PAT mode (mint_method=pat): Uses a static Personal Access Token
type GitHubDriver struct {
	credSource *credential.CredSource
	logger     *logger.GatedLogger
	httpClient *http.Client

	// App installation token cache, keyed by appTokenCacheKey over the inputs each
	// token was minted from. appTokenMu guards the map only and is never held across
	// I/O; appTokenFlight coalesces concurrent misses for the same inputs.
	appTokens      map[string]*appTokenCache
	appTokenMu     sync.Mutex
	appTokenFlight flight.Group[*appTokenCache]

	// gate releases every App JWT the driver signs, once an audit device has
	// recorded it. Nil for a driver built without one, which mints no App token.
	// Set when the driver is built and never written after.
	gate *credential.BoundGate
}

// GitHubDriverFactory creates GitHubDriver instances
type GitHubDriverFactory struct{}

// Type returns the driver type
func (f *GitHubDriverFactory) Type() string {
	return credential.SourceTypeGitHub
}

// ValidateConfig validates GitHub source configuration using declarative schema.
// The source only holds connection info (github_url). Auth credentials are
// validated at spec level by GitHubTokenCredType.ValidateConfig.
func (f *GitHubDriverFactory) ValidateConfig(config credential.Config) error {
	return credential.ValidateSchema(config,
		credential.StringField("github_url").
			Custom(func(v string) error {
				return validateGitHubURL(v, credential.GetBool(config, "tls_skip_verify", false))
			}).
			Describe("GitHub API URL (use default for github.com, or specify GitHub Enterprise URL)").
			Example("https://api.github.com"),

		credential.StringField("ca_data").
			Custom(ValidateCAData).
			Describe("Base64-encoded PEM CA certificate for custom/self-signed CAs").
			Example("LS0tLS1CRUdJTi..."),

		credential.BoolField("tls_skip_verify").
			Describe("Skip TLS certificate verification (development only)").
			Example("false"),
	)
}

// SensitiveConfigFields returns the list of source config keys that should be masked.
// No secrets are stored on the source — they live in the spec config.
func (f *GitHubDriverFactory) SensitiveConfigFields() []string {
	return nil
}

// StoredSecrets reports nothing. The source holds only the API URL; a PAT or App key lives on the spec.
func (f *GitHubDriverFactory) StoredSecrets(_ credential.Config) []string {
	return nil
}

// InferCredentialType always returns github_token for GitHub sources.
func (f *GitHubDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return credential.TypeGitHubToken, nil
}

// Create instantiates a new GitHubDriver with no gate to the audit devices: it
// serves PATs, and fails every App mint, which signs. The registry builds drivers
// with CreateWithGate.
func (f *GitHubDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return f.CreateWithGate(context.Background(), config, log, nil)
}

// CreateWithGate instantiates a new GitHubDriver that releases the App JWTs it
// signs through gate. The driver only needs the github_url from source config.
// Auth credentials are provided per-spec at MintCredential time, so building it
// signs nothing.
func (f *GitHubDriverFactory) CreateWithGate(_ context.Context, config credential.Config, log *logger.GatedLogger, gate *credential.BoundGate) (credential.SourceDriver, error) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: config,
		},
		logger:    log.WithSubsystem(credential.SourceTypeGitHub),
		appTokens: make(map[string]*appTokenCache),
		gate:      gate,
	}

	httpClient, err := BuildHTTPClient(config, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS configuration: %w", err)
	}
	driver.httpClient = httpClient

	return driver, nil
}

// getGitHubURL returns the GitHub API base URL from source config
func (d *GitHubDriver) getGitHubURL() string {
	return strings.TrimRight(credential.GetString(d.credSource.Config, "github_url", "https://api.github.com"), "/")
}

// githubMintMethod resolves the spec's mint_method. It rejects the pre-rename
// auth_method key so a spec persisted before the rename (which skips create-time
// validation on load) fails with a clear migration message rather than a confusing
// downstream error (e.g. a PAT parsed as an App private key).
//
// It also refuses the scope keys a stored spec can carry without having been
// checked: the singular 'repository', which never narrowed anything and must not
// go on minting tokens for the whole installation, and a scope on a PAT, which
// cannot be narrowed here.
func githubMintMethod(spec *credential.CredSpec) (string, error) {
	if spec.Config.Get("auth_method") != "" {
		return "", fmt.Errorf("github: 'auth_method' is no longer supported; use 'mint_method' (app or pat)")
	}
	if spec.Config.Get("repository") != "" {
		return "", fmt.Errorf("github: %w", types.ErrGitHubLegacyRepository)
	}
	mintMethod := credential.GetString(spec.Config, "mint_method", "app")
	if mintMethod != "app" && types.HasGitHubScopeKeys(spec.Config) {
		return "", fmt.Errorf("github: %w", types.ErrGitHubScopeRequiresApp)
	}
	return mintMethod, nil
}

// MintCredential returns a GitHub token for the given spec, minting directly from
// the secret in spec.Config. Chained specs (secret_spec set) mint through
// MintFromSecret instead — the Manager routes them there and never calls this — so
// reaching here with secret_spec set is a misuse and fails closed rather than
// reading a missing inline secret. Non-chained specs are unaffected.
func (d *GitHubDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if spec.Config.Get(credential.ConfigSecretSpec) != "" {
		return nil, nil, 0, "", fmt.Errorf("github: spec uses secret_spec (credential chaining); it must mint from fetched secret material, not directly")
	}
	mintMethod, err := githubMintMethod(spec)
	if err != nil {
		return nil, nil, 0, "", err
	}
	switch mintMethod {
	case "app":
		return d.mintAppCredentialWithKey(ctx, spec, credential.GetString(spec.Config, "private_key", ""), false)
	case "pat":
		return d.mintPATFromToken(credential.GetString(spec.Config, "token", ""))
	default:
		return nil, nil, 0, "", fmt.Errorf("unsupported mint_method '%s'", mintMethod)
	}
}

// MintFromSecret mints a GitHub token from secret material fetched via credential
// chaining: app mode signs an installation token with the fetched private key; pat
// mode injects the fetched token.
//
// Per-caller authorization is enforced before this runs — the referenced spec was
// minted as the caller, and a caller who may not do that never reaches here. What
// that does not establish is that the fetched key is the one a cached token was
// minted from, which is why the cache in mintAppCredentialWithKey keys on the key
// itself rather than on the spec.
func (d *GitHubDriver) MintFromSecret(ctx context.Context, spec *credential.CredSpec, material credential.SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	mintMethod, err := githubMintMethod(spec)
	if err != nil {
		return nil, nil, 0, "", err
	}
	switch mintMethod {
	case "app":
		keyPEM := material.Secret()
		// Fall back to the conventional key name ONLY when no field was resolved
		// (single-key auto-detect failed / no secret_field). If a field WAS resolved
		// but is empty, that's a misconfigured secret_field — fail loudly rather than
		// silently substituting a different key.
		if keyPEM == "" && material.Field == "" {
			keyPEM = material.Data["private_key"]
		}
		if keyPEM == "" {
			if material.Field != "" {
				return nil, nil, 0, "", fmt.Errorf("github: secret_field %q is empty or absent in the fetched secret material", material.Field)
			}
			return nil, nil, 0, "", fmt.Errorf("github: no private key in fetched secret material (set secret_field, or store it under 'private_key')")
		}
		return d.mintAppCredentialWithKey(ctx, spec, keyPEM, true)
	case "pat":
		token := material.Secret()
		if token == "" && material.Field == "" {
			token = material.Data["token"]
		}
		if token == "" {
			if material.Field != "" {
				return nil, nil, 0, "", fmt.Errorf("github: secret_field %q is empty or absent in the fetched secret material", material.Field)
			}
			return nil, nil, 0, "", fmt.Errorf("github: no token in fetched secret material (set secret_field, or store it under 'token')")
		}
		return d.mintPATFromToken(token)
	default:
		return nil, nil, 0, "", fmt.Errorf("unsupported mint_method '%s'", mintMethod)
	}
}

// mintAppCredentialWithKey mints a GitHub App installation access token from the
// given private-key PEM. chained says where that PEM came from: spec config for a
// direct mint, or credential chaining — which decides whether a refusal from the
// API is worth marking as retryable.
//
// Concurrent misses for the same inputs are coalesced into one request to GitHub.
// The credential manager caches per caller, so without this every agent using a
// spec would mint its own installation token. Misses for different inputs run in
// parallel: the cache lock is never held across the key parse or the HTTP call.
// The request runs detached from any one caller's context (bounded by the HTTP
// client's timeout), so a caller that gives up does not fail the others waiting on
// the same mint; each caller still returns as soon as its own context ends.
//
// The App JWT obtains the token: every caller that receives the token, from the
// mint or from the cache, notes the JWT on the scope its ctx carries. The JWT is
// recorded for the caller that started the mint.
func (d *GitHubDriver) mintAppCredentialWithKey(ctx context.Context, spec *credential.CredSpec, keyPEM string, chained bool) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	appID := credential.GetString(spec.Config, "app_id", "")
	installationID := credential.GetString(spec.Config, "installation_id", "")
	cacheKey := appTokenCacheKey(appID, installationID, keyPEM,
		spec.Config.Get("repositories"), spec.Config.Get("permissions"))

	if cached, ok := d.cachedAppToken(cacheKey); ok {
		credential.NoteAssertions(ctx, cached.assertionIDs...)
		return appTokenRawData(cached), nil, time.Until(cached.expiresAt), "", nil
	}

	// Where the key came from is part of the flight key but not the cache key: a
	// token is the same whichever way its key arrived, but chained decides how a
	// refusal is classified, and an inline caller must not receive a chained
	// caller's error. The mint signs for its starter, so it is shared only among
	// callers whose signing is audited alike.
	keyFrom := "inline"
	if chained {
		keyFrom = "chained"
	}
	flightKey := cacheKey + "|" + keyFrom + "|" + credential.SigningClass(ctx)
	// The mint runs detached from the request that started it and is bounded by the
	// group's default timeout; each caller waits on its own ctx.
	entry, err := d.appTokenFlight.Do(ctx, flightKey, func(ctx context.Context) (*appTokenCache, error) {
		// A mint that finished just before this one started has already stored
		// the token this caller missed.
		if cached, ok := d.cachedAppToken(cacheKey); ok {
			return cached, nil
		}

		// Parsed here, on a miss, rather than on every request. A stored spec
		// skips create-time validation, so a bad scope is caught here too; it
		// never mints, so it never reaches the hit path above.
		scope, err := types.ParseGitHubTokenScope(spec.Config)
		if err != nil {
			return nil, fmt.Errorf("github: %w", err)
		}

		key, err := parseRSAPrivateKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}

		// Callers that joined the mint share its result, so the JWT it signs is
		// noted on a scope of its own and handed to each in the entry.
		ctx, signed := credential.WithChildScope(ctx)
		token, expiresAt, err := d.mintInstallationToken(ctx, key, appID, installationID, scope, chained)
		if err != nil {
			return nil, fmt.Errorf("failed to mint installation token: %w", err)
		}

		entry := &appTokenCache{token: token, expiresAt: expiresAt, assertionIDs: signed.IDs()}
		d.storeAppToken(cacheKey, entry)

		if d.logger != nil {
			d.logger.Debug("minted GitHub App installation token",
				logger.String("spec", spec.Name),
				logger.String("installation_id", installationID),
				logger.String("ttl", time.Until(expiresAt).String()),
			)
		}
		return entry, nil
	})
	if err != nil {
		return nil, nil, 0, "", err
	}
	ttl := time.Until(entry.expiresAt)
	if ttl <= 0 {
		return nil, nil, 0, "", fmt.Errorf("GitHub installation token already expired or has an invalid expiration time")
	}
	credential.NoteAssertions(ctx, entry.assertionIDs...)
	return appTokenRawData(entry), nil, ttl, "", nil
}

// appTokenRefreshBuffer is how long before expiry a cached installation token stops
// being served, so a caller never receives one about to lapse mid-request.
const appTokenRefreshBuffer = 5 * time.Minute

// cachedAppToken returns the cached token for key if it outlives the refresh buffer.
// Entries are never mutated once stored, so the returned pointer is safe to read
// after the lock is released.
func (d *GitHubDriver) cachedAppToken(key string) (*appTokenCache, bool) {
	d.appTokenMu.Lock()
	defer d.appTokenMu.Unlock()
	cached, ok := d.appTokens[key]
	if !ok || !time.Now().Add(appTokenRefreshBuffer).Before(cached.expiresAt) {
		return nil, false
	}
	return cached, true
}

// storeAppToken caches entry under key.
func (d *GitHubDriver) storeAppToken(key string, entry *appTokenCache) {
	d.appTokenMu.Lock()
	defer d.appTokenMu.Unlock()
	// Entries keyed by content are never read again once any input changes, so
	// sweep what a read would already refuse rather than leaving one behind per
	// rotation. This runs only on a cache miss, off the hit path.
	now := time.Now()
	for k, e := range d.appTokens {
		if now.After(e.expiresAt) {
			delete(d.appTokens, k)
		}
	}
	d.appTokens[key] = entry
}

// appTokenRawData is the credential data handed back for an installation token.
func appTokenRawData(entry *appTokenCache) map[string]interface{} {
	return map[string]interface{}{
		"token":      entry.token,
		"expires_at": entry.expiresAt.Format(time.RFC3339),
	}
}

// mintPATFromToken returns the given PAT as a credential (from spec config for a
// direct mint, or fetched via credential chaining).
func (d *GitHubDriver) mintPATFromToken(token string) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if token == "" {
		return nil, nil, 0, "", fmt.Errorf("no GitHub PAT configured")
	}

	rawData := map[string]interface{}{
		"token": token,
	}

	// PATs are static - no TTL, no lease
	return rawData, nil, 0, "", nil
}

// mintInstallationToken creates a new installation access token via the GitHub API.
// A non-zero scope narrows the token to those repositories and permissions; the
// zero scope sends no body and gets everything the installation has.
func (d *GitHubDriver) mintInstallationToken(ctx context.Context, key *rsa.PrivateKey, appID, installationID string, scope types.GitHubTokenScope, chained bool) (string, time.Time, error) {
	// Generate JWT for GitHub App authentication
	jwt, err := generateAppJWT(ctx, d.gate, key, appID)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to generate JWT: %w", err)
	}

	// POST /app/installations/{installation_id}/access_tokens
	path := fmt.Sprintf("/app/installations/%s/access_tokens", url.PathEscape(installationID))

	var body io.Reader
	if !scope.IsZero() {
		payload, err := json.Marshal(struct {
			Repositories []string          `json:"repositories,omitempty"`
			Permissions  map[string]string `json:"permissions,omitempty"`
		}{scope.Repositories, scope.Permissions})
		if err != nil {
			return "", time.Time{}, fmt.Errorf("failed to encode token scope: %w", err)
		}
		body = bytes.NewReader(payload)
	}

	apiURL := d.getGitHubURL() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, body)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("installation token request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, githubMaxResponseBodySize))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode != http.StatusCreated {
		// A key rotated where it is held leaves the chain handing over one the app
		// no longer recognises. Marking that refusal is what lets the minting layer
		// treat its cached copy as stale, evict it and retry once with a fresh
		// fetch; unmarked, every request under that spec fails until the entry ages
		// out on its own. Only the chained path can be retried this way — an inline
		// key has no fresher copy to fetch — so the caller decides by passing
		// chained.
		if chained && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return "", time.Time{}, &httputil.StatusError{Status: resp.StatusCode,
				Err: fmt.Errorf("github: installation token request rejected: %w (status %d: %s)",
					credential.ErrChainedSecretRejected, resp.StatusCode, string(respBody))}
		}
		// GitHub answers 422 both for a scope beyond what the App was granted or
		// installed on and for rate limiting, so point at the scope without
		// claiming it was the cause.
		if resp.StatusCode == http.StatusUnprocessableEntity && !scope.IsZero() {
			return "", time.Time{}, &httputil.StatusError{Status: resp.StatusCode,
				Err: fmt.Errorf("github: installation token request returned 422; if repositories/permissions ask for more than the App was granted or installed on, narrow them: %s", string(respBody))}
		}
		return "", time.Time{}, &httputil.StatusError{Status: resp.StatusCode,
			Err: fmt.Errorf("GitHub API returned status %d: %s", resp.StatusCode, string(respBody))}
	}

	var result struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", time.Time{}, fmt.Errorf("failed to parse response: %w", err)
	}

	if result.Token == "" {
		return "", time.Time{}, fmt.Errorf("GitHub API returned empty token")
	}

	expiresAt, err := time.Parse(time.RFC3339, result.ExpiresAt)
	if err != nil {
		// Default to 1 hour if parsing fails
		expiresAt = time.Now().Add(1 * time.Hour)
	}

	return result.Token, expiresAt, nil
}

// Revoke revokes an installation access token
func (d *GitHubDriver) Revoke(ctx context.Context, leaseID string) error {
	// Installation tokens can be revoked, but we don't track lease IDs for them
	// since they are short-lived (1h). This is a no-op.
	if d.logger != nil {
		d.logger.Debug("GitHub tokens expire naturally, skipping revocation",
			logger.String("lease_id", leaseID),
		)
	}
	return nil
}

// Type returns the driver type
func (d *GitHubDriver) Type() string {
	return credential.SourceTypeGitHub
}

// Cleanup releases resources
func (d *GitHubDriver) Cleanup(_ context.Context) error {
	d.httpClient.CloseIdleConnections()
	return nil
}

// VerifySpec validates spec credentials by making a lightweight API call.
// For App mode, MintCredential already calls the GitHub API (covered by the
// trial mint in ValidateSpec). For PAT mode, we verify with GET /user.
func (d *GitHubDriver) VerifySpec(ctx context.Context, spec *credential.CredSpec) error {
	mintMethod, err := githubMintMethod(spec)
	if err != nil {
		return err
	}
	if mintMethod != "pat" {
		// App mode is verified by the trial MintCredential in ValidateSpec
		return nil
	}

	token := credential.GetString(spec.Config, "token", "")
	if token == "" {
		return fmt.Errorf("no GitHub PAT configured in spec")
	}

	if _, err := d.doGitHubRequest(ctx, http.MethodGet, "/user", nil, token); err != nil {
		return fmt.Errorf("GitHub PAT verification failed: %w", err)
	}

	return nil
}

// --- HTTP helpers ---

// doGitHubRequest executes an authenticated HTTP request to the GitHub API.
func (d *GitHubDriver) doGitHubRequest(ctx context.Context, method, path string, body []byte, authToken string) ([]byte, error) {
	apiURL := d.getGitHubURL() + path

	// Prepare headers
	headers := map[string]string{
		"Accept":        "application/vnd.github+json",
		"Authorization": "token " + authToken,
	}
	if body != nil {
		headers["Content-Type"] = "application/json"
	}

	// Configure retry behavior (retry on 429 and 5xx)
	retryConfig := httputil.HTTPRetryConfig{
		MaxAttempts:       githubMaxRetryAttempts,
		MaxBodySize:       githubMaxResponseBodySize,
		RetryableStatuses: []int{http.StatusTooManyRequests, 500}, // 429 and all 5xx
		BaseBackoff:       1 * time.Second,
		JitterPercent:     20,
	}

	httpReq := httputil.HTTPRequest{
		Method:  method,
		URL:     apiURL,
		Body:    body,
		Headers: headers,
	}

	respBody, _, err := httputil.ExecuteWithRetry(ctx, d.httpClient, httpReq, retryConfig)
	if err != nil && d.logger != nil {
		d.logger.Warn("GitHub API request failed", logger.String("error", err.Error()))
	}
	return respBody, err
}

// --- JWT generation ---

// generateAppJWT creates a signed JWT for GitHub App authentication, and returns it
// once gate has recorded it. The JWT is used to authenticate as the App and request
// installation tokens: a client assertion, though GitHub takes it as a bearer token.
// Format: RS256, iss=app_id, iat=now-60, exp=now+600 (10min max per GitHub docs).
// It carries no jti, so its entry's id is one the recorder makes.
func generateAppJWT(ctx context.Context, gate *credential.BoundGate, key *rsa.PrivateKey, appID string) (string, error) {
	now := time.Now()
	payload := map[string]interface{}{
		"iss": appID,
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	}

	// The header is exactly {"alg":"RS256","typ":"JWT"}: signRS256JWT sets both, and
	// a nil key fails there with "private key not configured".
	jwt, err := signRS256JWT(key, nil, payload)
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT: %w", err)
	}
	return releaseClientAssertion(ctx, gate, jwt, payload, "RS256", "", "", credential.SignerRef{Backend: credential.SignerLocal})
}

// --- Helper functions ---

// parseRSAPrivateKey parses a PEM-encoded RSA private key
func parseRSAPrivateKey(pemData string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in private key")
	}

	// Try PKCS1 first, then PKCS8
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		return key, nil
	}

	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key (tried PKCS1 and PKCS8): %w", err)
	}

	rsaKey, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not RSA")
	}

	return rsaKey, nil
}

// ValidatePEMBlock checks that a PEM string contains a valid PEM block.
// This is a lightweight check for spec-level validation without full RSA parsing.
func ValidatePEMBlock(pemData string) error {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return fmt.Errorf("no PEM block found in private key")
	}
	return nil
}

// validateGitHubURL validates that the github_url is a well-formed HTTPS URL.
// When tlsSkipVerify is true, http:// is also accepted for dev/test environments.
func validateGitHubURL(rawURL string, tlsSkipVerify bool) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid github_url: %w", err)
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && tlsSkipVerify) {
		return fmt.Errorf("github_url must use https:// scheme, got: %s", parsed.Scheme)
	}
	if parsed.Host == "" {
		return fmt.Errorf("github_url must include a host")
	}
	return nil
}
