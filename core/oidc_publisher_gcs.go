package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/stephnangue/warden/internal/googlesa"
	"golang.org/x/oauth2"
)

// gcsUploadTimeout bounds a single object upload, matching the other cloud
// publishers' per-upload timeout so a slow/flaky endpoint cannot stall a rotation
// (which runs off the request path and has no outer deadline).
const gcsUploadTimeout = 15 * time.Second

// gcsDefaultEndpoint is the public Cloud Storage host; Endpoint overrides it for a
// private endpoint or a test server.
const gcsDefaultEndpoint = "https://storage.googleapis.com"

// gcsScope is the OAuth2 scope needed to write objects.
const gcsScope = "https://www.googleapis.com/auth/devstorage.read_write"

// gcsPublisher uploads the documents to a Google Cloud Storage bucket over the
// single-request upload API, authenticated by an OAuth2 token minted from a stored
// static service-account JSON key. Like the S3/Azure publishers this is an
// infra-scoped write credential used only on rotation (rare), distinct from the
// per-agent secrets WIF removes. The key does not expire; regenerating and swapping
// it is a planned rotation follow-on. Uploading directly rather than via the cloud
// SDK keeps the credential path identical to the source drivers and avoids a large
// dependency for two small PUTs.
//
// Each publish and each rotation step mints its own token, so the JWT the key
// signs for it is recorded as signed for that publish or step: a token source
// kept across them would sign whenever its token expired, for whatever happened
// to ask.
type gcsPublisher struct {
	// mu guards credentialsJSON, which CommitRotation swaps in place while Publish
	// may be reading it concurrently.
	mu              sync.RWMutex
	credentialsJSON string // raw SA key JSON

	// issued is the token to upload with when there is no key: one issued for a
	// single publish.
	issued *oauth2.Token

	// gate releases the grants the key signs.
	gate         googlesa.Gate
	endpoint     string
	bucket       string
	prefix       string
	cacheControl string
	client       *http.Client
}

func newGCSPublisher(cfg publisherConfig, cacheControl string, gate googlesa.Gate) (JWKSPublisher, error) {
	if cfg.CredentialsJSON == "" {
		return nil, fmt.Errorf("oidc publisher: gcs requires 'credentials_json'")
	}
	// Pin the credential type to a service-account key. Accepting an unvalidated
	// config here is a security risk: an external_account/workload-identity JSON
	// could point token minting at an attacker-controlled URL, so anything but a
	// service account is rejected.
	if err := googlesa.Validate(cfg.CredentialsJSON); err != nil {
		return nil, fmt.Errorf("oidc publisher: gcs credentials: %w", err)
	}
	p := gcsPublisherTo(cfg, cacheControl)
	p.credentialsJSON, p.gate = cfg.CredentialsJSON, gate
	return p, nil
}

// newGCSTokenPublisher returns the publisher that uploads with token, for as
// long as it is valid, and signs nothing.
func newGCSTokenPublisher(cfg publisherConfig, token *oauth2.Token, cacheControl string) JWKSPublisher {
	p := gcsPublisherTo(cfg, cacheControl)
	p.issued = token
	return p
}

// gcsPublisherTo returns a publisher to cfg's bucket that has yet to be given
// what it uploads with.
func gcsPublisherTo(cfg publisherConfig, cacheControl string) *gcsPublisher {
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = gcsDefaultEndpoint
	}
	return &gcsPublisher{
		endpoint:     strings.TrimRight(endpoint, "/"),
		bucket:       cfg.Bucket,
		prefix:       strings.Trim(cfg.Prefix, "/"),
		cacheControl: cacheControl,
		client:       &http.Client{},
	}
}

func (p *gcsPublisher) Type() string { return "gcs" }

func (p *gcsPublisher) Publish(ctx context.Context, discovery, jwks []byte) error {
	token := p.issued
	if token == nil {
		p.mu.RLock()
		credJSON := p.credentialsJSON
		p.mu.RUnlock()
		var err error
		if token, err = p.token(ctx, credJSON, gcsScope); err != nil {
			return fmt.Errorf("oidc publisher: gcs token: %w", err)
		}
	}
	if err := p.put(ctx, token, oidcDiscoveryObjectPath, discovery); err != nil {
		return err
	}
	return p.put(ctx, token, oidcJWKSObjectPath, jwks)
}

func (p *gcsPublisher) put(ctx context.Context, token *oauth2.Token, name string, body []byte) error {
	object := name
	if p.prefix != "" {
		object = p.prefix + "/" + name
	}
	ctx, cancel := context.WithTimeout(ctx, gcsUploadTimeout)
	defer cancel()
	// Single-request upload: PUT {endpoint}/{bucket}/{object}. Object names may
	// contain '/', which stays a path separator in the URL.
	url := p.endpoint + "/" + p.bucket + "/" + object
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("oidc publisher: gcs build PUT %s: %w", object, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if p.cacheControl != "" {
		req.Header.Set("Cache-Control", p.cacheControl)
	}
	token.SetAuthHeader(req)
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc publisher: gcs upload %s: %w", object, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("oidc publisher: gcs upload %s returned status %d", object, resp.StatusCode)
	}
	return nil
}

// GCS credential rotation (implements RotatablePublisher).
//
// Warden self-rotates the stored service-account key: it mints a fresh key via the IAM
// API using the current key, verifies the new key can mint a token, swaps it in, and
// deletes the old key. This requires the service account to hold
// iam.serviceAccountKeys.create/delete on itself (roles/iam.serviceAccountKeyAdmin).

var _ RotatablePublisher = (*gcsPublisher)(nil)

const (
	// gcsIAMScope is the OAuth2 scope needed to manage the service account's own keys.
	gcsIAMScope = "https://www.googleapis.com/auth/iam"
	// gcsRotationMaxResponseBody caps IAM API response reads.
	gcsRotationMaxResponseBody = 1 << 20 // 1MB
)

// gcsRotationVerifyTimeout bounds how long we retry proving a brand-new key is usable
// (a freshly created key can be briefly invalid_grant while it propagates). It is a var
// so tests can shorten it.
var gcsRotationVerifyTimeout = 60 * time.Second

// gcsTokenHTTPTimeout bounds a single OAuth2 token exchange. The x/oauth2 JWT flow neither
// honors context cancellation nor sets a client timeout on the token POST, so a
// black-holed token endpoint would otherwise wedge a token fetch forever — hanging the
// rotation goroutine and, through it, seal and config writes that join the loop. We bound
// it by minting every token over gcsTokenClient, whose timeout covers each request.
const gcsTokenHTTPTimeout = 15 * time.Second

// gcsTokenClient is the HTTP client OAuth2 token exchanges run over.
var gcsTokenClient = &http.Client{Timeout: gcsTokenHTTPTimeout}

// token mints an access token for scope with the key credJSON. The grant the key
// signs for it is released through the publisher's gate as signed for ctx: for a
// config write's request, or under the publish or rotation trigger.
func (p *gcsPublisher) token(ctx context.Context, credJSON, scope string) (*oauth2.Token, error) {
	return googlesa.Token(ctx, gcsTokenClient, p.gate, credJSON, scope)
}

// gcsIAMEndpoint is the IAM API host. It is a package-level var (not operator config)
// so tests can point key create/delete at an httptest server; the operator-facing
// storage endpoint override targets object storage, which does not serve the IAM APIs.
var gcsIAMEndpoint = "https://iam.googleapis.com"

// gcsServiceAccountKey is the subset of a GCP service-account JSON key Warden needs to
// address the key for rotation.
type gcsServiceAccountKey struct {
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	ClientEmail  string `json:"client_email"`
}

func parseGCSServiceAccountKey(s string) (*gcsServiceAccountKey, error) {
	var k gcsServiceAccountKey
	if err := json.Unmarshal([]byte(s), &k); err != nil {
		return nil, fmt.Errorf("invalid service-account key JSON: %w", err)
	}
	if k.ProjectID == "" || k.ClientEmail == "" || k.PrivateKeyID == "" {
		return nil, fmt.Errorf("service-account key JSON missing project_id/client_email/private_key_id")
	}
	return &k, nil
}

func (p *gcsPublisher) SupportsRotation() bool { return true }

// PrepareRotation mints and verifies a new SA key, leaving the current key untouched.
func (p *gcsPublisher) PrepareRotation(ctx context.Context) (map[string]string, map[string]string, map[string]string, error) {
	p.mu.RLock()
	curJSON := p.credentialsJSON
	p.mu.RUnlock()

	saKey, err := parseGCSServiceAccountKey(curJSON)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("oidc publisher: gcs rotation parse current key: %w", err)
	}

	iamTok, err := p.token(ctx, curJSON, gcsIAMScope)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("oidc publisher: gcs rotation iam token: %w", err)
	}
	iamToken := iamTok.AccessToken

	newJSON, err := p.createSAKey(ctx, iamToken, saKey.ProjectID, saKey.ClientEmail)
	if err != nil {
		return nil, nil, nil, err
	}

	// Verify the new key can mint a storage token before we hand it back to be
	// persisted and swapped. If it never becomes usable, delete it so a failed
	// rotation does not leak toward the 10-key-per-SA quota. But when verification
	// failed only because the caller's context was cancelled (node sealing/demoting),
	// skip the delete: the loop is being torn down and a synchronous best-effort call
	// here would block seal for up to the delete timeout — a leftover key is a
	// tolerated orphan. The delete runs on a detached context (its own timeout) so a
	// genuine verify failure still cleans up even though verifyKey exhausted ctx.
	if err := p.verifyKey(ctx, newJSON); err != nil {
		if ctx.Err() == nil {
			if newKey, perr := parseGCSServiceAccountKey(newJSON); perr == nil {
				delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gcsUploadTimeout)
				_ = p.deleteSAKey(delCtx, iamToken, newKey.ProjectID, newKey.ClientEmail, newKey.PrivateKeyID)
				cancel()
			}
		}
		return nil, nil, nil, fmt.Errorf("oidc publisher: gcs rotation verify new key: %w", err)
	}

	newFields := map[string]string{"credentials_json": newJSON}
	prevFields := map[string]string{"credentials_json": curJSON}
	cleanup := map[string]string{
		"old_key_id":            saKey.PrivateKeyID,
		"service_account_email": saKey.ClientEmail,
		"project_id":            saKey.ProjectID,
		// Delete the old key authenticating AS the old key: it has been live all period
		// and is fully propagated, so it mints reliably — unlike the brand-new key, whose
		// public half may not yet be recognized across Google's replicas (a transient
		// "Invalid JWT Signature"). The token stays valid even after the key is deleted.
		"old_credentials_json": curJSON,
	}
	return newFields, prevFields, cleanup, nil
}

// CommitRotation swaps the live key to the newly persisted one.
func (p *gcsPublisher) CommitRotation(newFields map[string]string) error {
	newJSON := newFields["credentials_json"]
	if newJSON == "" {
		return fmt.Errorf("oidc publisher: gcs rotation commit: missing credentials_json")
	}
	if err := googlesa.Validate(newJSON); err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation commit credentials: %w", err)
	}
	p.mu.Lock()
	p.credentialsJSON = newJSON
	p.mu.Unlock()
	return nil
}

// CleanupRotation deletes the superseded key. It authenticates AS the old key (which is
// fully propagated) rather than the just-committed new key (whose public half may not have
// propagated yet), falling back to the live credential if the old key JSON is absent.
func (p *gcsPublisher) CleanupRotation(ctx context.Context, cleanup map[string]string) error {
	oldKeyID := cleanup["old_key_id"]
	if oldKeyID == "" {
		return nil
	}
	authJSON := cleanup["old_credentials_json"]
	if authJSON == "" {
		p.mu.RLock()
		authJSON = p.credentialsJSON
		p.mu.RUnlock()
	}
	iamToken, err := p.iamTokenWithRetry(ctx, authJSON)
	if err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation cleanup iam token: %w", err)
	}
	if err := p.deleteSAKey(ctx, iamToken, cleanup["project_id"], cleanup["service_account_email"], oldKeyID); err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation delete old key: %w", err)
	}
	return nil
}

// RollbackRotation deletes a prepared-but-uncommitted new key. It authenticates with the
// current (still the OLD) key, since the new key was never committed to the live state.
func (p *gcsPublisher) RollbackRotation(ctx context.Context, newFields map[string]string) error {
	newJSON := newFields["credentials_json"]
	if newJSON == "" {
		return nil
	}
	nk, err := parseGCSServiceAccountKey(newJSON)
	if err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation rollback parse new key: %w", err)
	}
	p.mu.RLock()
	curJSON := p.credentialsJSON
	p.mu.RUnlock()
	iamToken, err := p.iamTokenWithRetry(ctx, curJSON)
	if err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation rollback iam token: %w", err)
	}
	if err := p.deleteSAKey(ctx, iamToken, nk.ProjectID, nk.ClientEmail, nk.PrivateKeyID); err != nil {
		return fmt.Errorf("oidc publisher: gcs rotation rollback delete new key: %w", err)
	}
	return nil
}

// iamTokenWithRetry mints an IAM-scoped token, retrying briefly to absorb
// eventual-consistency lag in GCP's key propagation: a recently created key can
// transiently return "Invalid JWT Signature" from the token endpoint before its public
// half is recognized across all replicas. Abortable via ctx.
func (p *gcsPublisher) iamTokenWithRetry(ctx context.Context, credJSON string) (string, error) {
	var err error
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		var tok *oauth2.Token
		if tok, err = p.token(ctx, credJSON, gcsIAMScope); err == nil {
			return tok.AccessToken, nil
		}
		if attempt >= 4 {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 8*time.Second {
			backoff *= 2
		}
	}
}

// verifyKey proves a key can mint a storage-scoped token, retrying (with backoff, and
// abortable via ctx) up to gcsRotationVerifyTimeout to absorb brand-new-key propagation.
func (p *gcsPublisher) verifyKey(ctx context.Context, credJSON string) error {
	ctx, cancel := context.WithTimeout(ctx, gcsRotationVerifyTimeout)
	defer cancel()
	// Each attempt is bounded by the token client's timeout. x/oauth2 posts with
	// no context, so the verify window is checked between attempts.
	var err error
	backoff := time.Second
	for {
		if _, terr := p.token(ctx, credJSON, gcsScope); terr == nil {
			return nil
		} else {
			err = terr
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("new key not usable within %s: %w", gcsRotationVerifyTimeout, err)
		case <-time.After(backoff):
		}
		if backoff < 8*time.Second {
			backoff *= 2
		}
	}
}

// createSAKey creates a new key for the service account via the IAM API and returns the
// decoded JSON key file. Mirrors the GCP source driver's single-request key creation.
func (p *gcsPublisher) createSAKey(ctx context.Context, iamToken, projectID, saEmail string) (string, error) {
	api := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts/%s/keys",
		gcsIAMEndpoint, url.PathEscape(projectID), url.PathEscape(saEmail))
	reqBody, _ := json.Marshal(map[string]string{
		"privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE",
		"keyAlgorithm":   "KEY_ALG_RSA_2048",
	})
	respBody, err := p.doIAMRequest(ctx, http.MethodPost, api, iamToken, reqBody)
	if err != nil {
		return "", fmt.Errorf("oidc publisher: gcs create key: %w", err)
	}
	var keyResp struct {
		PrivateKeyData string `json:"privateKeyData"` // base64(std) JSON key file
	}
	if err := json.Unmarshal(respBody, &keyResp); err != nil {
		return "", fmt.Errorf("oidc publisher: gcs create key: decode response: %w", err)
	}
	if keyResp.PrivateKeyData == "" {
		return "", fmt.Errorf("oidc publisher: gcs create key: response missing privateKeyData")
	}
	keyJSON, err := base64.StdEncoding.DecodeString(keyResp.PrivateKeyData)
	if err != nil {
		return "", fmt.Errorf("oidc publisher: gcs create key: decode privateKeyData: %w", err)
	}
	if _, err := parseGCSServiceAccountKey(string(keyJSON)); err != nil {
		return "", fmt.Errorf("oidc publisher: gcs create key: %w", err)
	}
	return string(keyJSON), nil
}

// deleteSAKey deletes a specific key from the service account via the IAM API.
func (p *gcsPublisher) deleteSAKey(ctx context.Context, iamToken, projectID, saEmail, keyID string) error {
	api := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts/%s/keys/%s",
		gcsIAMEndpoint, url.PathEscape(projectID), url.PathEscape(saEmail), url.PathEscape(keyID))
	if _, err := p.doIAMRequest(ctx, http.MethodDelete, api, iamToken, nil); err != nil {
		return fmt.Errorf("oidc publisher: gcs delete key: %w", err)
	}
	return nil
}

// doIAMRequest performs a bearer-authenticated IAM API call and returns the response
// body on a 2xx, or an error carrying the status. It bounds each call with its own
// timeout so a black-holed IAM endpoint cannot stall a rotation cycle indefinitely
// (which runs off the request path and has no outer deadline).
func (p *gcsPublisher) doIAMRequest(ctx context.Context, method, api, bearer string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gcsUploadTimeout)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, api, r)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, gcsRotationMaxResponseBody))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}
