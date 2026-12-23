package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSysOIDCIssuerConfig(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	write := func(ctx context.Context, raw map[string]any) *logical.Response {
		resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}
	read := func(ctx context.Context) *logical.Response {
		resp, err := backend.handleOIDCIssuerConfigRead(ctx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), createFieldData(schema, nil))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}

	// Disabled by default: read before any config.
	resp := read(ctx)
	assert.Equal(t, false, resp.Data["enabled"])
	assert.Nil(t, core.OIDCIssuer())

	// Validation on a fresh config (no issuer_url stored yet): enabling without an
	// issuer_url fails, and a non-HTTPS URL fails. Neither is persisted, so the
	// real enable below still starts clean.
	assert.True(t, write(ctx, map[string]any{"enabled": true}).IsError())
	assert.True(t, write(ctx, map[string]any{"enabled": true, "issuer_url": "http://insecure"}).IsError())

	// Enable it: the issuer becomes ready and mints.
	resp = write(ctx, map[string]any{
		"enabled":       true,
		"issuer_url":    "https://warden-oidc.example",
		"assertion_ttl": 300,
	})
	require.False(t, resp.IsError(), "enable should succeed: %+v", resp.Data)
	require.NotNil(t, core.OIDCIssuer())
	assert.True(t, core.OIDCIssuer().Ready())

	// Read back.
	resp = read(ctx)
	assert.Equal(t, true, resp.Data["enabled"])
	assert.Equal(t, "https://warden-oidc.example", resp.Data["issuer_url"])
	assert.Equal(t, true, resp.Data["ready"])
	assert.Equal(t, int64(300), resp.Data["assertion_ttl"])

	// Default signing keys are generated in process, so the signer block reports
	// in_process with no backend.
	sgn, ok := resp.Data["signer"].(map[string]any)
	require.True(t, ok, "signer block present")
	assert.Equal(t, "in_process", sgn["mode"])
	assert.NotContains(t, sgn, "backend", "no backend for in-process keys")

	// Partial update: changing one field must NOT reset the others. Enabling and
	// the issuer_url are carried forward from the stored config.
	resp = write(ctx, map[string]any{"key_rotation_period": "24h"})
	require.False(t, resp.IsError(), "partial update should succeed: %+v", resp.Data)
	resp = read(ctx)
	assert.Equal(t, true, resp.Data["enabled"], "enabled preserved")
	assert.Equal(t, "https://warden-oidc.example", resp.Data["issuer_url"], "issuer_url preserved")
	assert.Equal(t, int64(300), resp.Data["assertion_ttl"], "assertion_ttl preserved")
	assert.Equal(t, int64(24*3600), resp.Data["key_rotation_period"], "rotation period updated")

	// Enabling rotation surfaces a key_rotation status block, anchored on the key age, so
	// last_rotated_at/next_rotation are populated and running is true on this active node.
	kr, ok := resp.Data["key_rotation"].(map[string]any)
	require.True(t, ok, "key_rotation block present when rotation enabled")
	assert.Equal(t, true, kr["running"], "rotation loop running on the active node")
	assert.NotEmpty(t, kr["last_rotated_at"])
	assert.NotEmpty(t, kr["next_rotation"])
	assert.NotContains(t, kr, "last_error")

	// A recorded rotation failure surfaces in the block without advancing the anchor.
	prevRotatedAt := kr["last_rotated_at"]
	core.recordOIDCKeyRotationOutcome(ctx, fmt.Errorf("generate ES256 signing key: boom"))
	kr = read(ctx).Data["key_rotation"].(map[string]any)
	assert.Equal(t, "generate ES256 signing key: boom", kr["last_error"])
	assert.NotEmpty(t, kr["last_error_at"])
	assert.Equal(t, prevRotatedAt, kr["last_rotated_at"], "a failure must not advance the anchor")

	// key_rotation is gated on rotation being enabled: disabling it (period=0) hides the block.
	resp = write(ctx, map[string]any{"key_rotation_period": 0})
	require.False(t, resp.IsError())
	assert.NotContains(t, read(ctx).Data, "key_rotation", "block hidden when rotation disabled")

	// Disable: a partial write of just enabled=false tears the issuer down while
	// keeping the rest of the config for a later re-enable.
	resp = write(ctx, map[string]any{"enabled": false})
	require.False(t, resp.IsError())
	assert.Nil(t, core.OIDCIssuer())
	assert.Equal(t, "https://warden-oidc.example", read(ctx).Data["issuer_url"], "issuer_url retained while disabled")
}

// TestSysOIDCIssuerConfig_SignerExternalKMS checks that the read signer block reports an
// external-KMS key location, derived from the live active key (not config): after installing
// KMS-backed keysets, the block reads external_kms with the backend's discriminator.
func TestSysOIDCIssuerConfig_SignerExternalKMS(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", map[string]any{
		"enabled":    true,
		"issuer_url": "https://warden-oidc.example",
	}), createFieldData(schema, map[string]any{"enabled": true, "issuer_url": "https://warden-oidc.example"}))
	require.NoError(t, err)
	require.False(t, resp.IsError(), "enable should succeed: %+v", resp.Data)
	require.NotNil(t, core.OIDCIssuer())

	// Swap the in-process keysets for KMS-backed ones (the live active key is the
	// signer block's source of truth).
	fake := newFakeSignBackend(t)
	src := remoteKeySource{backend: fake, timeout: time.Second}
	keysets := map[string]*algKeyset{}
	for _, alg := range oidcSupportedAlgs {
		active, next, err := src.bootstrap(ctx, alg)
		require.NoError(t, err)
		keysets[alg] = &algKeyset{active: active, next: next}
	}
	core.OIDCIssuer().RestoreKeys(keysets)

	read, err := backend.handleOIDCIssuerConfigRead(ctx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), createFieldData(schema, nil))
	require.NoError(t, err)
	sgn, ok := read.Data["signer"].(map[string]any)
	require.True(t, ok, "signer block present")
	assert.Equal(t, "external_kms", sgn["mode"])
	assert.Equal(t, "transit", sgn["backend"])
}

func TestSysOIDCIssuerConfig_Publisher(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields
	write := func(raw map[string]any) *logical.Response {
		resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}
	read := func() *logical.Response {
		resp, err := backend.handleOIDCIssuerConfigRead(ctx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), createFieldData(schema, nil))
		require.NoError(t, err)
		return resp
	}

	// local_file publisher: enabling publishes the documents to the directory.
	dir := t.TempDir()
	resp := write(map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "local_file", "dir": dir},
	})
	require.False(t, resp.IsError(), "enable+publish should succeed: %+v", resp.Data)
	_, err := os.Stat(filepath.Join(dir, ".well-known", "openid-configuration"))
	require.NoError(t, err, "discovery must be published")
	_, err = os.Stat(filepath.Join(dir, "oidc", "jwks"))
	require.NoError(t, err, "jwks must be published")

	// http_put publisher with a secret auth header, pointed at a test origin.
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	resp = write(map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "http_put", "base_url": srv.URL, "auth_value": "Bearer tok1"},
	})
	require.False(t, resp.IsError(), "http_put enable should succeed: %+v", resp.Data)
	assert.Equal(t, "Bearer tok1", gotAuth, "auth header must be sent on publish")

	// Read masks the secret.
	pub := read().Data["publisher"].(map[string]any)
	assert.Equal(t, maskValue, pub["auth_value"])

	// Update without re-sending auth_value preserves the stored secret.
	gotAuth = ""
	resp = write(map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "http_put", "base_url": srv.URL},
	})
	require.False(t, resp.IsError(), "%+v", resp.Data)
	assert.Equal(t, "Bearer tok1", gotAuth, "auth_value must be preserved across an update that omits it")

	// The secret is preserved in storage, not wiped.
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	cfg, _ := loadIssuerConfig(ctx, storage)
	require.NotNil(t, cfg)
	assert.Equal(t, "Bearer tok1", cfg.Publisher.AuthValue)
}

// TestSysOIDCIssuerConfig_InvalidPublisherNotPersisted verifies a publisher that
// fails to build is rejected at write time and never reaches storage (so it can
// never brick a later unseal).
func TestSysOIDCIssuerConfig_InvalidPublisherNotPersisted(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	raw := map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "s3", "bucket": "b", "region": "r"}, // missing keys
	}
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError(), "invalid publisher must be rejected")
	assert.Contains(t, resp.Err.Error(), "invalid publisher")

	// Nothing persisted, issuer not enabled.
	cfg, _ := loadIssuerConfig(ctx, NewBarrierView(core.barrier, oidcIssuerStorePrefix))
	assert.Nil(t, cfg, "the invalid config must not be persisted")
	assert.Nil(t, core.OIDCIssuer())
}

// TestSysOIDCIssuerConfig_PublishFailureSurfaces verifies a publish failure at
// config time is returned to the operator (not silently swallowed), shows in a
// read, and is made good without another write.
func TestSysOIDCIssuerConfig_PublishFailureSurfaces(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	var refused atomic.Int32
	var accepts atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if !accepts.Load() {
			refused.Add(1)
			w.WriteHeader(http.StatusForbidden) // origin rejects the write
		}
	}))
	defer srv.Close()
	defer core.stopOIDCKeyRotation()
	publication := func() map[string]any {
		t.Helper()
		resp, err := backend.handleOIDCIssuerConfigRead(ctx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), nil)
		require.NoError(t, err)
		require.False(t, resp.IsError())
		out, _ := resp.Data["publication"].(map[string]any)
		return out
	}

	raw := map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "http_put", "base_url": srv.URL, "auth_value": "Bearer x"},
	}
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError(), "a publish failure must surface at config time")
	assert.Contains(t, resp.Err.Error(), "publishing failed")
	assert.EqualValues(t, 1, refused.Load(), "a write publishes once")

	status := publication()
	assert.Contains(t, status["last_error"], "403")
	assert.NotEmpty(t, status["last_error_at"])
	assert.NotContains(t, status, "last_published_at")

	accepts.Store(true)
	require.Eventually(t, func() bool { return publication()["last_published_at"] != nil }, 10*time.Second, 50*time.Millisecond)
	assert.NotContains(t, publication(), "last_error")
}

// An issuer config write whose GCS publisher signs a grant no audit device
// records is answered as a request no device records: 500, not a publish
// failure. The grant is never sent, so no object is uploaded.
func TestSysOIDCIssuerConfig_UnrecordedPublishGrantIsAnInternalError(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields
	gate, log := testGate()
	log.err = errors.New("device down")
	core.assertionGate = gate

	tokenSrv, received := grantTokenServer(t, log)
	stg, puts := countingStorage(t)
	defer core.stopOIDCKeyRotation()
	raw := map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher": map[string]any{
			"type":             "gcs",
			"bucket":           "b",
			"endpoint":         stg.URL,
			"credentials_json": genTestSAKeyJSON(t, tokenSrv.URL, "proj", "sa@proj", "K1"),
		},
	}
	// The request handler attaches the write's audit entry.
	ctx = credential.WithAssertionOrigin(ctx, &audit.LogEntry{Request: &audit.Request{ID: "req-1"}})
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError())
	assert.ErrorIs(t, resp.Err, ErrInternalError)
	grants, _ := received()
	assert.Empty(t, grants, "a grant no device recorded never leaves")
	assert.Zero(t, puts.Load())
}

// TestSetupOIDCIssuer_BadPublisherDoesNotFailUnseal verifies that a persisted
// config whose publisher no longer builds degrades to endpoint-only instead of
// failing setup (which runs during unseal).
func TestSetupOIDCIssuer_BadPublisherDoesNotFailUnseal(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)

	// Persist a config with a structurally-invalid publisher directly (simulating
	// a config that became invalid, or an older/looser write path).
	require.NoError(t, saveIssuerConfig(ctx, storage, &issuerConfig{
		Enabled:   true,
		IssuerURL: "https://iss.example",
		Publisher: publisherConfig{Type: "s3", Bucket: "b", Region: "r"}, // missing keys
	}))

	// Setup (as unseal would) must NOT fail; the issuer comes up, and publishes
	// nothing.
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	defer core.stopOIDCKeyRotation()
	iss := core.OIDCIssuer()
	require.NotNil(t, iss)
	assert.True(t, iss.Ready())
	assert.ErrorContains(t, core.oidcPublisherError(), "access_key_id")

	// Verifiers read what was last published, so no other key starts to sign.
	assert.True(t, core.oidcPublication.pending())
	assert.Contains(t, core.oidcPublication.outcome().LastError, "access_key_id")
	before, _, _ := rs256Keys(iss)
	for range 2 {
		err := core.rotateOIDCKey(ctx, localKeySource{}, iss, core.oidcPublication, 0, defaultRetiredKeyGrace)
		assert.ErrorIs(t, err, errNextKeysUnpublished)
	}
	after, _, _ := rs256Keys(iss)
	assert.Equal(t, before.kid, after.kid)
}

// A node whose config doesn't declare the publisher's badge says so in its log
// as a standby. Once active it comes up, serves the documents itself and says
// why. The error goes once the badge is declared, or the issuer is off.
func TestSetupOIDCIssuer_BadgeMissingOnThisNode(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	defer core.stopOIDCKeyRotation()
	var logs bytes.Buffer
	core.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.TraceLevel, Format: logger.JSONFormat, Outputs: []io.Writer{&logs}},
		logger.GatedWriterConfig{Underlying: &logs, InitialState: logger.GateOpen})
	asStandby := func() string {
		logs.Reset()
		core.checkPublisherBadge()
		return logs.String()
	}
	assert.Empty(t, asStandby(), "no issuer yet")
	u := newUpstream(t)
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	cfg := &issuerConfig{
		Enabled:   true,
		IssuerURL: "https://iss.example",
		Publisher: publisherConfig{Type: "http_put", BaseURL: u.URL, Badge: "jwks"},
	}
	require.NoError(t, saveIssuerConfig(ctx, storage, cfg))
	read := func() map[string]any {
		t.Helper()
		resp, err := backend.handleOIDCIssuerConfigRead(ctx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), nil)
		require.NoError(t, err)
		require.False(t, resp.IsError())
		return resp.Data
	}
	const want = `publisher "http_put": no badge named "jwks" in this server's config; declared: none`

	line := asStandby()
	assert.Contains(t, line, `"level":"error"`)
	assert.Contains(t, line, `no badge named \"jwks\" in this server's config`)
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	assert.Equal(t, want, read()["publisher_error"])
	assert.Equal(t, true, read()["ready"])
	assert.Equal(t, map[string]any{"type": "http_put", "base_url": u.URL, "badge": "jwks"}, read()["publisher"])
	assert.Equal(t, want, read()["publication"].(map[string]any)["last_error"])
	assert.Empty(t, u.taken())

	// The issuer can still be tuned there, but not its publisher.
	write := func(raw map[string]any) *logical.Response {
		t.Helper()
		schema := backend.pathOIDCIssuer()[0].Fields
		resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		return resp
	}
	resp := write(map[string]any{"assertion_ttl": 600})
	require.False(t, resp.IsError(), "%v", resp.Err)
	assert.Equal(t, []string{"the publisher can't be used on this node, which publishes nothing and rotates no signing key until it can: " + want}, resp.Data["warnings"])
	assert.EqualValues(t, 600, read()["assertion_ttl"])
	resp = write(map[string]any{"publisher": map[string]any{"auth_header": "X"}})
	require.True(t, resp.IsError())
	assert.EqualError(t, resp.Err, "invalid publisher config: "+want)
	resp = write(map[string]any{"enabled": false})
	require.False(t, resp.IsError(), "%v", resp.Err)
	assert.NotContains(t, resp.Data, "warnings", "an issuer that is off needs no publisher")
	require.False(t, write(map[string]any{"enabled": true}).IsError())

	k := &kvBadges{}
	k.set("jwks", map[string]string{"auth_value": "Bearer 1"})
	core.badges = badgeSet(t, k, "jwks")
	assert.Empty(t, asStandby())
	assert.Zero(t, k.readCount(), "a standby reads nothing")
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	assert.NotContains(t, read(), "publisher_error")
	assert.Equal(t, []string{"PUT Bearer 1", "PUT Bearer 1"}, u.taken())

	core.badges = nil
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	require.Error(t, core.oidcPublisherError())
	cfg.Enabled = false
	require.NoError(t, saveIssuerConfig(ctx, storage, cfg))
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	assert.NoError(t, core.oidcPublisherError())
	assert.Empty(t, asStandby(), "an issuer that is off")
}

// A setup waits on its publish for a time only, a node that becomes active for
// less than a config write. The rotation loop publishes once Entra ID accepts a
// client secret.
func TestSetupOIDCIssuer_SlowPublish(t *testing.T) {
	az := &fakeAzure{failTokenForSecret: "new", failTokenRemaining: 1 << 30}
	srv := httptest.NewServer(az.handler())
	defer srv.Close()
	withAzureFake(t, srv.URL)
	withAzureVerifyTimeout(t, 20*time.Second)
	unseal, write := oidcUnsealPublishTimeout, oidcWritePublishTimeout
	defer func() { oidcUnsealPublishTimeout, oidcWritePublishTimeout = unseal, write }()

	core := createTestCore(t)
	defer core.tokenStore.Close()
	defer core.stopOIDCKeyRotation()
	k := &kvBadges{}
	k.set("jwks", map[string]string{"client_id": "app", "client_secret": "new"})
	core.badges = badgeSet(t, k, "azure:jwks")
	require.NoError(t, saveIssuerConfig(t.Context(), NewBarrierView(core.barrier, oidcIssuerStorePrefix), &issuerConfig{
		Enabled: true, IssuerURL: "https://iss.example",
		Publisher: publisherConfig{Type: "azure_blob", AccountName: "a", Container: "c", TenantID: "t", Endpoint: srv.URL, Badge: "jwks"},
	}))

	start := time.Now()
	oidcUnsealPublishTimeout, oidcWritePublishTimeout = 50*time.Millisecond, time.Hour
	require.NoError(t, core.setupOIDCIssuer(t.Context(), false, false))
	assert.True(t, core.OIDCIssuer().Ready())
	assert.True(t, core.oidcPublication.pending())
	assert.Contains(t, core.oidcPublication.outcome().LastError, "no token with a new client secret: ")
	core.stopOIDCKeyRotation()

	oidcUnsealPublishTimeout, oidcWritePublishTimeout = time.Hour, 50*time.Millisecond
	var unpublished *oidcPublishError
	require.ErrorAs(t, core.setupOIDCIssuer(t.Context(), false, true), &unpublished)
	assert.ErrorContains(t, unpublished, "secret not yet valid")
	assert.Less(t, time.Since(start), 10*time.Second)

	az.mu.Lock()
	az.failTokenRemaining = 0
	az.mu.Unlock()
	require.Eventually(t, func() bool { return !core.oidcPublication.pending() }, 10*time.Second, 10*time.Millisecond)
	az.mu.Lock()
	defer az.mu.Unlock()
	assert.Equal(t, []string{"/c/.well-known/openid-configuration", "/c/oidc/jwks"}, az.uploads)
}

// A write that names a badge reads it before it stores anything. It drops the
// stored credentials and says so, and from then on they are refused.
func TestSysOIDCIssuerConfig_Badge(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	defer core.stopOIDCKeyRotation()
	schema := backend.pathOIDCIssuer()[0].Fields
	write := func(raw map[string]any) *logical.Response {
		t.Helper()
		resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		return resp
	}
	publisher := func(fields map[string]any) *logical.Response {
		t.Helper()
		return write(map[string]any{"publisher": fields})
	}
	stored := func() publisherConfig {
		t.Helper()
		cfg, err := loadIssuerConfig(ctx, NewBarrierView(core.barrier, oidcIssuerStorePrefix))
		require.NoError(t, err)
		return cfg.Publisher
	}
	refused := func(resp *logical.Response, want string) {
		t.Helper()
		require.True(t, resp.IsError())
		assert.ErrorContains(t, resp.Err, want)
	}

	u := newUpstream(t)
	k := &kvBadges{}
	core.badges = badgeSet(t, k, "jwks", "other")
	s3 := map[string]any{"type": "s3", "bucket": "b", "region": "auto", "endpoint": u.URL,
		"access_key_id": "AKIA1", "secret_access_key": "s1", "rotation_period": "720h"}
	resp := write(map[string]any{"enabled": true, "issuer_url": "https://iss.example", "publisher": s3})
	require.False(t, resp.IsError(), "%v", resp.Err)
	keyed := stored()

	// Refused, with the stored key kept.
	refused(publisher(map[string]any{"badge": "jwsk"}), "invalid publisher config: publisher \"s3\": no badge named \"jwsk\" in this server's config; declared: free, jwks, other, warden-seal")
	refused(publisher(map[string]any{"badge": "jwks"}), "invalid publisher config: oidc publisher: the entry has no field access_key_id")
	k.set("jwks", map[string]string{"access_key_id": "ID1", "secret_access_key": "s2"})
	refused(publisher(map[string]any{"badge": "jwks", "rotation_period": "700h"}), "rotation_period can't be set beside badge")
	refused(publisher(map[string]any{"badge": "jwks", "secret_access_key": "s3"}), `publisher field "secret_access_key" can't be set beside badge`)
	assert.Equal(t, keyed, stored())

	// The publisher as a read shows it, with the badge added.
	u.taken()
	asRead := maskedPublisher(keyed)
	require.Equal(t, "AKIA1", asRead["access_key_id"])
	require.Equal(t, "720h", asRead["rotation_period"])
	asRead["badge"] = "jwks"
	resp = publisher(asRead)
	require.False(t, resp.IsError(), "%v", resp.Err)
	assert.Equal(t, []string{`the s3 publisher's stored credential was dropped for badge "jwks"; it is still valid where it was issued: revoke it there`}, resp.Data["warnings"])
	assert.Equal(t, publisherConfig{Type: "s3", Bucket: "b", Region: "auto", Endpoint: u.URL, Badge: "jwks"}, stored())
	with := u.taken()
	require.Len(t, with, 2)
	assert.Contains(t, with[0], "Credential=ID1/")
	assert.False(t, core.publisherRotationActive())

	// A later write leaves the badge as it is, and doesn't depend on its server.
	refused(publisher(map[string]any{"access_key_id": "AKIA2"}), `send "badge": "" with them`)
	refused(publisher(map[string]any{"rotation_period": "720h"}), "rotation_period can't be set beside badge")
	require.False(t, publisher(map[string]any{"rotation_period": "0"}).IsError())
	k.failWith(errors.New("the server is down"))
	resp = write(map[string]any{"assertion_ttl": 600})
	refused(resp, "publishing failed")
	refused(publisher(map[string]any{"badge": "other"}), "invalid publisher config: oidc publisher: the server is down")
	assert.Equal(t, "jwks", stored().Badge)
	k.failWith(nil)
	resp = publisher(map[string]any{"prefix": "p"})
	require.False(t, resp.IsError(), "%v", resp.Err)
	assert.NotContains(t, resp.Data, "warnings")

	// Another type reads other fields of it.
	refused(publisher(map[string]any{"type": "http_put", "base_url": u.URL, "badge": "jwks"}), "the entry has no field auth_value")

	// Back to a stored key.
	refused(publisher(map[string]any{"badge": ""}), "s3 requires 'access_key_id'")
	resp = publisher(map[string]any{"badge": "", "access_key_id": "AKIA2", "secret_access_key": "s4"})
	require.False(t, resp.IsError(), "%v", resp.Err)
	assert.Len(t, keylessWarnings(resp), 1)
	assert.Len(t, resp.Data["warnings"], 1)
	assert.Equal(t, "s4", stored().SecretAccessKey)
	assert.Empty(t, stored().Badge)

	// An issuer that is off publishes nothing, and its badge is read all the same.
	k.set("other", map[string]string{"access_key_id": "ID2"})
	refused(write(map[string]any{"enabled": false, "publisher": map[string]any{"badge": "other"}}), "the entry has no field secret_access_key")
	assert.Empty(t, stored().Badge)
}

// TestSysOIDCIssuerConfig_RotationValidation verifies a rotation period that does
// not exceed the JWKS cache TTL is rejected.
func TestSysOIDCIssuerConfig_RotationValidation(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	raw := map[string]any{
		"enabled":             true,
		"issuer_url":          "https://iss.example",
		"key_rotation_period": 30,
		"jwks_cache_ttl":      60, // period <= cache TTL
	}
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError())
	assert.Contains(t, resp.Err.Error(), "must exceed jwks_cache_ttl")
}

// TestSysOIDCIssuerConfig_AssertionTTLFloor pins the issuer-level assertion_ttl
// floor. The issuer's value caps every spec's assertion, so one below
// credential.MinAssertionTTL would make every spec's assertion arrive expired.
func TestSysOIDCIssuerConfig_AssertionTTLFloor(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields
	write := func(raw map[string]any) *logical.Response {
		resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}
	base := func(ttlSeconds int) map[string]any {
		return map[string]any{"issuer_url": "https://iss.example", "assertion_ttl": ttlSeconds}
	}

	for _, below := range []int{1, 30, 59} {
		resp := write(base(below))
		require.True(t, resp.IsError(), "assertion_ttl=%ds must be rejected", below)
		assert.Contains(t, resp.Err.Error(), "assertion_ttl")
		assert.Contains(t, resp.Err.Error(), "must be at least")
	}

	// The boundary and above are accepted.
	assert.False(t, write(base(60)).IsError(), "60s is the floor itself")
	assert.False(t, write(base(300)).IsError())

	// Zero is left alone: the reader treats it as "use the default".
	assert.False(t, write(base(0)).IsError(), "0 means default and must stay writable")
}

// TestSysOIDCIssuerConfig_AssertionTTLFloorChecksOnlyTheSuppliedValue is why the
// floor is checked against the value in THIS write, not the merged config: an issuer
// already stored with a shorter TTL (written before the floor existed) must not start
// rejecting unrelated issuer-config edits.
func TestSysOIDCIssuerConfig_AssertionTTLFloorChecksOnlyTheSuppliedValue(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	// A pre-floor config, stored directly as an older build would have written it.
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	require.NoError(t, saveIssuerConfig(ctx, storage, &issuerConfig{
		IssuerURL: "https://iss.example",
		TTL:       (30 * time.Second).String(),
	}))

	// An unrelated edit — no assertion_ttl in the request — goes through.
	raw := map[string]any{"retired_key_grace": 7200}
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.False(t, resp.IsError(), "an unrelated edit must not be blocked by a stored pre-floor TTL: %v", resp.Err)
}

func TestSysOIDCIssuerConfig_RootNamespaceOnly(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	childCtx := namespace.ContextWithNamespace(context.Background(), &namespace.Namespace{ID: "child", Path: "/child/"})
	raw := map[string]any{"enabled": true, "issuer_url": "https://warden-oidc.example"}

	// A child namespace can neither write nor read the global issuer config.
	resp, err := backend.handleOIDCIssuerConfigWrite(childCtx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError())
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	resp, err = backend.handleOIDCIssuerConfigRead(childCtx, createTestRequest(logical.ReadOperation, "oidc-issuer/config", nil), createFieldData(schema, nil))
	require.NoError(t, err)
	require.True(t, resp.IsError())
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

// TestMergePublisherConfig covers the publisher field-merge: cross-type fields
// are rejected, a type switch clears the previous type's fields, an omitted type
// is inherited, and masked/omitted secrets are preserved.
func TestMergePublisherConfig(t *testing.T) {
	// A field belonging to another type is rejected, not silently ignored.
	_, err := mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "s3", "bucket": "b", "region": "r", "dir": "/x",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only valid for type")

	_, err = mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "local_file", "dir": "/x", "base_url": "https://y",
	})
	require.Error(t, err)

	// A clean s3 config passes and carries no foreign fields.
	pc, err := mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "s3", "bucket": "b", "region": "r",
	})
	require.NoError(t, err)
	assert.Equal(t, "s3", pc.Type)
	assert.Equal(t, "b", pc.Bucket)
	assert.Empty(t, pc.BaseURL)

	// A type switch drops the previous type's fields (and its secret).
	prior := publisherConfig{Type: "http_put", BaseURL: "https://old", Autheader: "X", AuthValue: "sekret"}
	pc, err = mergePublisherConfig(prior, map[string]any{"type": "s3", "bucket": "b", "region": "r"})
	require.NoError(t, err)
	assert.Equal(t, "s3", pc.Type)
	assert.Empty(t, pc.BaseURL, "old http_put base_url must be cleared on a type switch")
	assert.Empty(t, pc.AuthValue, "old secret must be cleared on a type switch")
	assert.Equal(t, "b", pc.Bucket)

	// A partial edit that omits the type inherits it and preserves the rest.
	prior = publisherConfig{Type: "s3", Bucket: "b", Region: "r", AccessKeyID: "a", SecretAccessKey: "s"}
	pc, err = mergePublisherConfig(prior, map[string]any{"prefix": "p"})
	require.NoError(t, err)
	assert.Equal(t, "s3", pc.Type, "type inherited when omitted")
	assert.Equal(t, "p", pc.Prefix)
	assert.Equal(t, "b", pc.Bucket, "other fields preserved")
	assert.Equal(t, "s", pc.SecretAccessKey, "secret preserved")

	// A foreign field on an inherited-type partial edit is still rejected.
	_, err = mergePublisherConfig(prior, map[string]any{"base_url": "https://y"})
	require.Error(t, err)

	// A masked secret keeps the prior one (an update need not re-send it).
	prior = publisherConfig{Type: "http_put", BaseURL: "https://y", AuthValue: "sekret"}
	pc, err = mergePublisherConfig(prior, map[string]any{"type": "http_put", "auth_value": maskValue})
	require.NoError(t, err)
	assert.Equal(t, "sekret", pc.AuthValue)

	// A clean azure_blob (service-principal) config passes; prefix is shared with s3.
	pc, err = mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "azure_blob", "account_name": "wardenoidc", "container": "jwks", "prefix": "prod",
		"tenant_id": "t", "client_id": "ci", "client_secret": "cs", "secret_id": "sid",
		"endpoint": "https://wardenoidc.blob.core.usgovcloudapi.net/",
	})
	require.NoError(t, err)
	assert.Equal(t, "azure_blob", pc.Type)
	assert.Equal(t, "wardenoidc", pc.AccountName)
	assert.Equal(t, "jwks", pc.Container)
	assert.Equal(t, "prod", pc.Prefix)
	assert.Equal(t, "t", pc.TenantID)
	assert.Equal(t, "ci", pc.ClientID)
	assert.Equal(t, "cs", pc.ClientSecret)
	assert.Equal(t, "sid", pc.SecretID)
	assert.Equal(t, "https://wardenoidc.blob.core.usgovcloudapi.net/", pc.Endpoint)

	// Read masks the client secret but renders the non-secret fields plainly.
	masked := maskedPublisher(pc)
	assert.Equal(t, "wardenoidc", masked["account_name"])
	assert.Equal(t, "jwks", masked["container"])
	assert.Equal(t, "prod", masked["prefix"])
	assert.Equal(t, "t", masked["tenant_id"])
	assert.Equal(t, "ci", masked["client_id"])
	assert.Equal(t, "sid", masked["secret_id"])
	assert.Equal(t, maskValue, masked["client_secret"])

	// An s3 field under azure_blob is rejected.
	_, err = mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "azure_blob", "account_name": "a", "container": "c", "bucket": "b",
	})
	require.Error(t, err)

	// A masked client_secret keeps the prior one.
	prior = publisherConfig{Type: "azure_blob", AccountName: "a", Container: "c", ClientSecret: "realsecret"}
	pc, err = mergePublisherConfig(prior, map[string]any{"type": "azure_blob", "client_secret": maskValue})
	require.NoError(t, err)
	assert.Equal(t, "realsecret", pc.ClientSecret)

	// A clean gcs config passes; bucket/prefix/endpoint are shared and accepted here.
	pc, err = mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "gcs", "bucket": "my-jwks", "prefix": "prod",
		"credentials_json": `{"type":"service_account"}`, "endpoint": "https://storage.example",
	})
	require.NoError(t, err)
	assert.Equal(t, "gcs", pc.Type)
	assert.Equal(t, "my-jwks", pc.Bucket)
	assert.Equal(t, "prod", pc.Prefix)
	assert.Equal(t, `{"type":"service_account"}`, pc.CredentialsJSON)
	assert.Equal(t, "https://storage.example", pc.Endpoint)

	// Read masks the credentials but renders the non-secret fields plainly.
	masked = maskedPublisher(pc)
	assert.Equal(t, "my-jwks", masked["bucket"])
	assert.Equal(t, "prod", masked["prefix"])
	assert.Equal(t, "https://storage.example", masked["endpoint"])
	assert.Equal(t, maskValue, masked["credentials_json"])

	// An azure_blob field under gcs is rejected.
	_, err = mergePublisherConfig(publisherConfig{}, map[string]any{
		"type": "gcs", "bucket": "b", "credentials_json": "c", "account_name": "a",
	})
	require.Error(t, err)

	// Masked credentials_json keeps the prior one.
	prior = publisherConfig{Type: "gcs", Bucket: "b", CredentialsJSON: "realkey"}
	pc, err = mergePublisherConfig(prior, map[string]any{"type": "gcs", "credentials_json": maskValue})
	require.NoError(t, err)
	assert.Equal(t, "realkey", pc.CredentialsJSON)

	// A badge takes the place of every credential, of each type that takes one.
	for typ, field := range map[string]string{
		"s3": "access_key_id", "azure_blob": "secret_id", "gcs": "credentials_json", "http_put": "auth_value",
	} {
		full := publisherConfig{Type: typ, Prefix: "p", RotationPeriod: "720h", AccessKeyID: "1", SecretAccessKey: "2",
			CredentialsJSON: "3", ClientID: "4", ClientSecret: "5", SecretID: "6", AuthValue: "7"}
		pc, err = mergePublisherConfig(full, map[string]any{"badge": " jwks "})
		require.NoError(t, err, typ)
		assert.Equal(t, publisherConfig{Type: typ, Prefix: "p", Badge: "jwks"}, pc)
		assert.Equal(t, map[string]any{"type": typ, "prefix": "p", "badge": "jwks"}, maskedPublisher(pc))
		_, err = mergePublisherConfig(full, map[string]any{field: "x", "badge": "jwks"})
		assert.ErrorContains(t, err, fmt.Sprintf(`publisher field %q can't be set beside badge`, field))
		_, err = mergePublisherConfig(pc, map[string]any{field: "x"})
		assert.EqualError(t, err, fmt.Sprintf(`publisher field %q can't be set beside badge: badge "jwks" yields the credentials; to store them instead, send "badge": "" with them`, field))
		pc, err = mergePublisherConfig(pc, map[string]any{field: "x", "badge": ""})
		require.NoError(t, err)
		assert.Empty(t, pc.Badge)
	}

	// It goes with the type, and local_file takes none.
	pc, err = mergePublisherConfig(publisherConfig{Type: "s3", Badge: "jwks"}, map[string]any{"type": "gcs", "bucket": "b"})
	require.NoError(t, err)
	assert.Empty(t, pc.Badge)
	_, err = mergePublisherConfig(publisherConfig{}, map[string]any{"type": "local_file", "dir": "/x", "badge": "jwks"})
	assert.EqualError(t, err, `publisher field "badge" is only valid for type(s) s3|gcs|azure_blob|http_put, not "local_file"`)
}

// TestSysOIDCIssuerConfig_PublisherCrossTypeRejected verifies a cross-type
// publisher field is rejected at write time and nothing is persisted.
func TestSysOIDCIssuerConfig_PublisherCrossTypeRejected(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	schema := backend.pathOIDCIssuer()[0].Fields

	raw := map[string]any{
		"enabled":    true,
		"issuer_url": "https://iss.example",
		"publisher":  map[string]any{"type": "s3", "bucket": "b", "region": "r", "dir": "/x"},
	}
	resp, err := backend.handleOIDCIssuerConfigWrite(ctx, createTestRequest(logical.UpdateOperation, "oidc-issuer/config", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.True(t, resp.IsError())
	assert.Contains(t, resp.Err.Error(), "only valid for type")

	// Rejected before persistence: no config stored.
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	cfg, _ := loadIssuerConfig(ctx, storage)
	assert.Nil(t, cfg, "a rejected write must not persist")
}

// TestValidateIssuerURL covers the transport rule: https always allowed, http only
// for loopback hosts (dev/test), everything else rejected.
func TestValidateIssuerURL(t *testing.T) {
	cases := []struct {
		url string
		ok  bool
	}{
		{"https://warden.example.com", true},
		{"https://127.0.0.1:8400", true},
		{"http://127.0.0.1:8400", true},
		{"http://localhost:8400", true},
		{"http://[::1]:8400", true},
		{"http://insecure", false},
		{"http://warden.example.com", false},
		{"ftp://127.0.0.1", false},
		{"://bad", false},
	}
	for _, c := range cases {
		err := validateIssuerURL(c.url)
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error: %v", c.url, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: expected an error, got nil", c.url)
		}
	}
}
