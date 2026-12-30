package core

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	jwtmethod "github.com/stephnangue/warden/auth/method/jwt"
	oidcmethod "github.com/stephnangue/warden/auth/method/oidc"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createHVaultSource is a helper that creates an hvault source for testing vault_token specs
func createHVaultSource(t *testing.T, backend *SystemBackend, ctx context.Context, name string) {
	t.Helper()
	sourceSchema := backend.pathCredentials()[0].Fields
	sourceRaw := map[string]interface{}{
		"name": name,
		"type": "hvault",
		"config": map[string]interface{}{
			"vault_address":   "http://localhost:8200",
			"tls_skip_verify": true,
			"auth_method":     "oidc_federation",
			"jwt_role":        "warden",
		},
	}
	sourceReq := createTestRequest(logical.CreateOperation, "cred/sources/"+name, sourceRaw)
	sourceFieldData := createFieldData(sourceSchema, sourceRaw)
	resp, err := backend.handleCredentialSourceCreate(ctx, sourceReq, sourceFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	if resp.Err != nil {
		t.Fatalf("Source creation failed: %v", resp.Err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Source creation returned status %d (expected 201), data: %+v", resp.StatusCode, resp.Data)
	}
}

func TestSystemBackend_PathCredentials(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	paths := backend.pathCredentials()
	require.Len(t, paths, 12) // sources CRUD, sources list, specs CRUD, specs list, specs authorize, specs connect, keyless plans, types

	// Check sources/{name} path
	assert.Equal(t, "cred/sources/"+framework.GenericNameRegex("name"), paths[0].Pattern)

	// Check sources/ list path
	assert.Equal(t, "cred/sources/?$", paths[1].Pattern)

	// Check specs/{name} path
	assert.Equal(t, "cred/specs/"+framework.GenericNameRegex("name"), paths[2].Pattern)

	// Check specs/ list path
	assert.Equal(t, "cred/specs/?$", paths[3].Pattern)

	// Check specs connect-flow paths
	assert.Equal(t, "cred/specs/"+framework.GenericNameRegex("name")+"/authorize", paths[4].Pattern)
	assert.Equal(t, "cred/specs/"+framework.GenericNameRegex("name")+"/connect", paths[5].Pattern)

	// Check keyless-plan paths
	assert.Equal(t, "cred/sources/"+framework.GenericNameRegex("name")+"/keyless-plan", paths[6].Pattern)
	assert.Equal(t, "cred/specs/"+framework.GenericNameRegex("name")+"/keyless-plan", paths[7].Pattern)

	// Check the type paths
	assert.Equal(t, "cred/source-types/"+framework.GenericNameRegex("name"), paths[8].Pattern)
	assert.Equal(t, "cred/source-types/?$", paths[9].Pattern)
	assert.Equal(t, "cred/spec-types/"+framework.GenericNameRegex("name"), paths[10].Pattern)
	assert.Equal(t, "cred/spec-types/?$", paths[11].Pattern)
}

func TestSystemBackend_HandleCredentialSourceCreate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{
		"name":   "test-source",
		"type":   "local",
		"config": map[string]interface{}{"key": "value"},
	}

	req := createTestRequest(logical.CreateOperation, "cred/sources/test-source", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleCredentialSourceCreate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "test-source", resp.Data["name"])
	assert.Equal(t, "local", resp.Data["type"])
}

func TestSystemBackend_HandleCredentialSourceRead(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a source
	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{
		"name": "test-source",
		"type": "local",
	}

	req := createTestRequest(logical.CreateOperation, "cred/sources/test-source", raw)
	fieldData := createFieldData(schema, raw)

	_, err := backend.handleCredentialSourceCreate(ctx, req, fieldData)
	require.NoError(t, err)

	// Now read it
	resp, err := backend.handleCredentialSourceRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "test-source", resp.Data["name"])
}

// A source holding a certificate shows its expiry and thumbprints on read, while
// its private key stays masked.
func TestSystemBackend_HandleCredentialSourceRead_CertificateInfo(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	notAfter := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "warden-entra"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	// The source's connection test reaches this, never the real Entra ID.
	entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
	}))
	defer entra.Close()

	require.NoError(t, backend.core.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "entra-cert", Type: credential.SourceTypeAzure,
		Config: credential.NewConfig(map[string]string{
			"auth_method":    "certificate",
			"tenant_id":      "00000000-0000-0000-0000-000000000001",
			"client_id":      "11111111-1111-1111-1111-111111111111",
			"certificate":    certPEM,
			"private_key":    keyPEM,
			"login_endpoint": entra.URL,
		}),
	}))

	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{"name": "entra-cert"}
	resp, err := backend.handleCredentialSourceRead(ctx,
		createTestRequest(logical.ReadOperation, "cred/sources/entra-cert", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	info, ok := resp.Data["certificate_info"].(map[string]any)
	require.True(t, ok, "certificate_info is shown: %+v", resp.Data)
	assert.Equal(t, "CN=warden-entra", info["subject"])
	assert.Equal(t, notAfter.UTC().Format(time.RFC3339), info["not_after"])
	assert.Equal(t, 9, info["days_remaining"])
	s256 := sha256.Sum256(der)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(s256[:]), info["x5t_s256"])
	assert.Len(t, info["thumbprint_sha1"], 40)

	cfg := resp.Data["config"].(map[string]string)
	assert.Equal(t, certPEM, cfg["certificate"], "the certificate is public")
	assert.NotContains(t, cfg["private_key"], "PRIVATE KEY", "the private key is masked")
	assert.NotContains(t, info, "private_key")
	assert.Equal(t, []string{"private_key"}, resp.Data["stored_secrets"], "a local key is a stored secret")

	// So keyless enforcement refuses a certificate source as it does a static one.
	backend.core.keylessEnforcement = KeylessEnforcementEnforce
	createRaw := map[string]interface{}{
		"name": "entra-cert-2", "type": "azure",
		"config": map[string]interface{}{
			"auth_method": "certificate", "tenant_id": "00000000-0000-0000-0000-000000000001",
			"client_id": "11111111-1111-1111-1111-111111111111", "certificate": certPEM,
			"private_key": keyPEM, "login_endpoint": entra.URL,
		},
	}
	createResp, err := backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/entra-cert-2", createRaw), createFieldData(schema, createRaw))
	require.NoError(t, err)
	assert.NotEqual(t, http.StatusCreated, createResp.StatusCode, "enforce refuses a stored private key")
}

func TestSystemBackend_HandleCredentialSourceRead_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{
		"name": "nonexistent",
	}

	req := createTestRequest(logical.ReadOperation, "cred/sources/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleCredentialSourceRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleCredentialSourceUpdate_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{
		"name":   "nonexistent",
		"config": map[string]interface{}{"key": "value"},
	}

	req := createTestRequest(logical.UpdateOperation, "cred/sources/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleCredentialSourceUpdate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleCredentialSourceUpdate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a source
	schema := backend.pathCredentials()[0].Fields
	createRaw := map[string]interface{}{
		"name":   "test-source",
		"type":   "local",
		"config": map[string]interface{}{"key": "value1"},
	}

	req := createTestRequest(logical.CreateOperation, "cred/sources/test-source", createRaw)
	fieldData := createFieldData(schema, createRaw)

	_, err := backend.handleCredentialSourceCreate(ctx, req, fieldData)
	require.NoError(t, err)

	// Now update it
	updateRaw := map[string]interface{}{
		"name":   "test-source",
		"config": map[string]interface{}{"key": "value2"},
	}
	fieldData = createFieldData(schema, updateRaw)

	resp, err := backend.handleCredentialSourceUpdate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully updated")
}

// An update naming another type is refused, not ignored: the source would
// otherwise keep its type while the write reported success. The same type, as
// a read gives it, is accepted.
func TestSystemBackend_HandleCredentialSourceUpdate_TypeCantChange(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathCredentials()[0].Fields
	createRaw := map[string]interface{}{
		"name":   "test-source",
		"type":   "local",
		"config": map[string]interface{}{"key": "value1"},
	}
	_, err := backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/test-source", createRaw),
		createFieldData(schema, createRaw))
	require.NoError(t, err)

	update := func(raw map[string]interface{}) *logical.Response {
		t.Helper()
		resp, err := backend.handleCredentialSourceUpdate(ctx,
			createTestRequest(logical.UpdateOperation, "cred/sources/test-source", raw),
			createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}

	resp := update(map[string]interface{}{
		"name":   "test-source",
		"type":   "aws",
		"config": map[string]interface{}{"key": "value2"},
	})
	require.NotNil(t, resp.Err, "a type change must be refused")
	assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
	assert.Contains(t, resp.Err.Error(), "type can't change")
	assert.Contains(t, resp.Err.Error(), `"local"`)

	// Nothing of the refused write was stored.
	source, err := backend.core.credConfigStore.GetSource(ctx, "test-source")
	require.NoError(t, err)
	assert.Equal(t, "local", source.Type)
	assert.Equal(t, "value1", source.Config.Get("key"))

	resp = update(map[string]interface{}{
		"name":   "test-source",
		"type":   "local",
		"config": map[string]interface{}{"key": "value2"},
	})
	require.Nil(t, resp.Err, "the same type must be accepted")
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// An empty type is no type, as if left out.
	resp = update(map[string]interface{}{"name": "test-source", "type": ""})
	require.Nil(t, resp.Err, "an empty type must be accepted")

	// A missing source is not found before its type is compared.
	missing := map[string]interface{}{"name": "no-such-source", "type": "aws"}
	resp, err = backend.handleCredentialSourceUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/sources/no-such-source", missing),
		createFieldData(schema, missing))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Equal(t, http.StatusNotFound, logical.GetErrorCode(resp.Err))
}

// A config-only update must not disturb the rotation period — that is what lets an
// ordinary edit leave rotation alone — but a caller that names it must be able to
// change it, including to zero. Without the second half, a rotating source can
// never be converted to draw its secret from a referenced spec: such a source is
// refused a rotation_period, and delete-and-recreate is blocked while specs
// reference it.
func TestSystemBackend_HandleCredentialSourceUpdate_RotationPeriod(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathCredentials()[0].Fields

	createRaw := map[string]interface{}{
		"name":   "rotating-source",
		"type":   "local",
		"config": map[string]interface{}{"key": "value1"},
		// Above DefaultMinCredSourceRotationPeriod; a shorter one is refused, and the
		// handler reports that as a response rather than an error.
		"rotation_period": int(48 * time.Hour / time.Second),
	}
	req := createTestRequest(logical.CreateOperation, "cred/sources/rotating-source", createRaw)
	createResp, err := backend.handleCredentialSourceCreate(ctx, req, createFieldData(schema, createRaw))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, createResp.StatusCode, "create failed: %v", createResp.Data)

	readBack := func(t *testing.T) time.Duration {
		t.Helper()
		src, err := backend.core.credConfigStore.GetSource(ctx, "rotating-source")
		require.NoError(t, err)
		return src.RotationPeriod
	}
	require.Equal(t, 48*time.Hour, readBack(t))

	t.Run("absent leaves it alone", func(t *testing.T) {
		raw := map[string]interface{}{
			"name":   "rotating-source",
			"config": map[string]interface{}{"key": "value2"},
		}
		_, err := backend.handleCredentialSourceUpdate(ctx, req, createFieldData(schema, raw))
		require.NoError(t, err)
		assert.Equal(t, 48*time.Hour, readBack(t))
	})

	t.Run("supplied changes it", func(t *testing.T) {
		raw := map[string]interface{}{
			"name":            "rotating-source",
			"rotation_period": int(72 * time.Hour / time.Second),
		}
		_, err := backend.handleCredentialSourceUpdate(ctx, req, createFieldData(schema, raw))
		require.NoError(t, err)
		assert.Equal(t, 72*time.Hour, readBack(t))
	})

	// The case the chaining migration needs.
	t.Run("zero clears it", func(t *testing.T) {
		raw := map[string]interface{}{
			"name":            "rotating-source",
			"rotation_period": 0,
		}
		_, err := backend.handleCredentialSourceUpdate(ctx, req, createFieldData(schema, raw))
		require.NoError(t, err)
		assert.Zero(t, readBack(t))
	})
}

func TestSystemBackend_HandleCredentialSourceDelete(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a source
	schema := backend.pathCredentials()[0].Fields
	raw := map[string]interface{}{
		"name": "test-source",
		"type": "local",
	}

	req := createTestRequest(logical.CreateOperation, "cred/sources/test-source", raw)
	fieldData := createFieldData(schema, raw)

	_, err := backend.handleCredentialSourceCreate(ctx, req, fieldData)
	require.NoError(t, err)

	// Now delete it
	resp, err := backend.handleCredentialSourceDelete(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully deleted")
}

func TestSystemBackend_HandleCredentialSourceDelete_WithReferences(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	// Create a spec that references the source
	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "test-spec",
		"type":   "vault_token",
		"source": "test-source",
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}

	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)

	specResp, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, specResp)
	if specResp.Err != nil {
		t.Fatalf("Spec creation failed: %v", specResp.Err)
	}
	if specResp.StatusCode != http.StatusCreated {
		t.Fatalf("Spec creation returned status %d, expected 201", specResp.StatusCode)
	}

	// Try to delete the source - should fail
	sourceSchema := backend.pathCredentials()[0].Fields
	sourceRaw := map[string]interface{}{
		"name": "test-source",
	}
	req := createTestRequest(logical.DeleteOperation, "cred/sources/test-source", sourceRaw)
	fieldData := createFieldData(sourceSchema, sourceRaw)

	resp, err := backend.handleCredentialSourceDelete(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), "still referenced")
}

// Deleting a source revokes the credentials it issued. One that cannot be revoked
// is reported and no longer tracked. Other sources keep theirs.
func TestSystemBackend_HandleCredentialSourceDelete_LiveCredentials(t *testing.T) {
	_, ctx, c := setupTestSystemBackend(t)
	storage := &sdklogical.InmemStorage{}
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(c, log, storage)
	m.Start()
	t.Cleanup(m.Stop)
	c.expirationManager = m

	var mu sync.Mutex
	var revoked []string
	gitlab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := path.Base(r.URL.Path)
		switch {
		case r.Method != http.MethodDelete:
			_, _ = w.Write([]byte(`{"id":1,"active":true}`)) // the source's own token
		case token == "58":
			w.WriteHeader(http.StatusForbidden)
		default:
			mu.Lock()
			defer mu.Unlock()
			revoked = append(revoked, token)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(gitlab.Close)
	for _, name := range []string{"gl", "other"} {
		require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: name, Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address": gitlab.URL, "tls_skip_verify": "true", "personal_access_token": "glpat-source",
			})}))
	}

	issue := func(ctx context.Context, source, token string) {
		t.Helper()
		require.NoError(t, m.RegisterCredential(ctx, token, "key-"+token, time.Hour,
			"project_access_token:6:"+token, source, credential.SourceTypeGitLab, "spec", true))
	}
	issue(ctx, "gl", "57")
	issue(ctx, "gl", "58")
	issue(ctx, "gl", "59")
	issue(ctx, "other", "60")
	issue(createTestNamespaceContext("ns-1"), "gl", "61")
	// Revoking this one failed too often before.
	key := buildKey(ExpirationTypeCredential, "59")
	pi, _ := m.pending.Load(key)
	m.markIrrevocable(key, pi.(*pendingInfo).entry, errors.New("gitlab was down"))

	tracked := func() []string {
		t.Helper()
		keys, err := sdklogical.CollectKeys(ctx, storage)
		require.NoError(t, err)
		for i := range keys {
			keys[i] = path.Base(keys[i])
		}
		slices.Sort(keys)
		return keys
	}
	require.Equal(t, []string{"57", "58", "59", "60", "61"}, tracked())

	resp := roleRequest(t, c, ctx, logical.DeleteOperation, "cred/sources/gl", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	require.Len(t, respWarnings(resp), 1)
	assert.Contains(t, respWarnings(resp)[0], "1 credential(s) issued by the source could not be revoked")
	assert.ElementsMatch(t, []string{"57", "59"}, revoked)
	assert.Equal(t, []string{"60", "61"}, tracked())

	resp = roleRequest(t, c, ctx, logical.DeleteOperation, "cred/sources/other", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Empty(t, respWarnings(resp))
	assert.ElementsMatch(t, []string{"57", "59", "60"}, revoked)
	assert.Equal(t, []string{"61"}, tracked())
	assert.Equal(t, int64(1), m.GetPendingCredentialCount())
	assert.Zero(t, m.GetIrrevocableCredentialCount())
}

// A credential whose source is gone is dropped when its time comes, and so is one
// given up on before.
func TestExpirationManager_CredentialOfDeletedSource(t *testing.T) {
	_, ctx, c := setupTestSystemBackend(t)
	storage := &sdklogical.InmemStorage{}
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(c, log, storage)
	m.Start()
	t.Cleanup(m.Stop)

	require.NoError(t, m.RegisterCredential(ctx, "due", "key", time.Millisecond, "lease", "gone", "gitlab", "spec", true))
	require.NoError(t, m.RegisterCredential(ctx, "stuck", "key", time.Hour, "lease", "gone", "gitlab", "spec", true))
	key := buildKey(ExpirationTypeCredential, "stuck")
	pi, _ := m.pending.Load(key)
	stuck := pi.(*pendingInfo).entry
	stuck.ExpiresAt = time.Now().Add(-2 * IrrevocableMinAge)
	m.markIrrevocable(key, stuck, errors.New("source not found"))

	select {
	case <-m.revocationDoneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("the credential that expired is still tracked")
	}
	m.attemptIrrevocableRetry()

	assert.Zero(t, m.GetPendingCredentialCount())
	assert.Zero(t, m.GetIrrevocableCredentialCount())
	keys, err := sdklogical.CollectKeys(ctx, storage)
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestSystemBackend_HandleCredentialSourceList(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create some sources
	schema := backend.pathCredentials()[0].Fields
	for _, name := range []string{"source1", "source2", "source3"} {
		raw := map[string]interface{}{
			"name": name,
			"type": "local",
		}
		fieldData := createFieldData(schema, raw)
		req := createTestRequest(logical.CreateOperation, "cred/sources/"+name, raw)
		_, err := backend.handleCredentialSourceCreate(ctx, req, fieldData)
		require.NoError(t, err)
	}

	// List sources
	listSchema := backend.pathCredentials()[1].Fields
	listRaw := map[string]interface{}{}
	req := createTestRequest(logical.ListOperation, "cred/sources/", listRaw)
	fieldData := createFieldData(listSchema, listRaw)

	resp, err := backend.handleCredentialSourceList(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	sources, ok := resp.Data["sources"].([]map[string]any)
	require.True(t, ok)
	// Expect 4 sources: 1 default "local" source + 3 created sources
	assert.Len(t, sources, 4)
}

func TestSystemBackend_HandleCredentialSpecCreate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	// Now create a spec
	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":    "test-spec",
		"type":    "vault_token",
		"source":  "test-source",
		"min_ttl": 3600,
		"max_ttl": 86400,
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}

	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)

	resp, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Logf("Spec creation failed - status: %d, err: %v, data: %+v", resp.StatusCode, resp.Err, resp.Data)
	}
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "test-spec", resp.Data["name"])
	assert.Equal(t, "vault_token", resp.Data["type"])
	assert.Equal(t, int64(3600), resp.Data["min_ttl"])
	assert.Equal(t, int64(86400), resp.Data["max_ttl"])
}

func TestSystemBackend_HandleCredentialSpecCreate_InvalidTTL(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a source
	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	// Create spec with invalid TTL (min > max)
	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":    "test-spec",
		"type":    "vault_token",
		"source":  "test-source",
		"min_ttl": 86400, // Greater than max_ttl
		"max_ttl": 3600,
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}

	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)

	resp, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestSystemBackend_HandleCredentialSpec_AssertionTTLWarning pins that a spec
// requesting a longer assertion_ttl than the issuer's is ACCEPTED (the issuer caps it
// at mint, and a rejection would go stale once the issuer's value changes) but is
// told so, in the response data where the operator will actually see it.
func TestSystemBackend_HandleCredentialSpec_AssertionTTLWarning(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.Equal(t, defaultAssertionTTL, core.OIDCIssuer().AssertionTTL(), "precondition: 5m ceiling")
	require.NoError(t, core.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation", "region": "us-east-1"}),
	}))

	schema := backend.pathCredentials()[2].Fields
	specRaw := func(name, ttl string) map[string]interface{} {
		return map[string]interface{}{
			"name":   name,
			"type":   "aws_access_keys",
			"source": "aws-fed",
			"config": map[string]interface{}{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				credential.ConfigAssertionAudience:  "sts.amazonaws.com",
				credential.ConfigAssertionTTL:       ttl,
				"mint_method":                       "sts_assume_role",
				"role_arn":                          "arn:aws:iam::123456789012:role/OrdersReader",
			},
		}
	}
	create := func(name, ttl string) *logical.Response {
		raw := specRaw(name, ttl)
		resp, err := backend.handleCredentialSpecCreate(ctx,
			createTestRequest(logical.CreateOperation, "cred/specs/"+name, raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Nil(t, resp.Err, "an above-ceiling assertion_ttl is accepted, not rejected")
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		return resp
	}

	// Above the ceiling: accepted, with a warning naming both values.
	resp := create("ttl-long", "2h")
	warnings, ok := resp.Data["warnings"].([]string)
	require.True(t, ok, "an above-ceiling request must carry warnings in the response data")
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "2h0m0s exceeds the issuer's assertion_ttl 5m0s")
	assert.Contains(t, warnings[0], "minted with 5m0s")

	// Within the ceiling: no warnings key at all, so every other response is unchanged.
	resp = create("ttl-short", "90s")
	_, present := resp.Data["warnings"]
	assert.False(t, present, "a request the issuer honours must not warn")

	// Update raises the ceiling-crossing the same way.
	upRaw := map[string]interface{}{
		"name":   "ttl-short",
		"config": specRaw("ttl-short", "3h")["config"],
	}
	upResp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/ttl-short", upRaw), createFieldData(schema, upRaw))
	require.NoError(t, err)
	require.NotNil(t, upResp)
	require.Nil(t, upResp.Err)
	upWarnings, ok := upResp.Data["warnings"].([]string)
	require.True(t, ok, "update must carry the warning too")
	assert.Contains(t, upWarnings[0], "3h0m0s exceeds")
}

// Writing a warden_assertion spec says what its upstream has to check beside the
// issuer and the audience, and reading it returns the same values; with the issuer
// off, the write says requests will fail and the read has no trust to return.
func TestSystemBackend_HandleCredentialSpec_WardenAssertionTrust(t *testing.T) {
	const issuerURL, audience = "https://warden-oidc.example", "https://forge.example.com/warden"
	backend, ctx, core := setupTestSystemBackend(t)
	require.NoError(t, core.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion}))
	schema := backend.pathCredentials()[2].Fields

	write := func(t *testing.T, op logical.Operation, name string, config map[string]interface{}) string {
		t.Helper()
		raw := map[string]interface{}{"name": name, "config": config}
		handle := backend.handleCredentialSpecUpdate
		if op == logical.CreateOperation {
			raw["type"], raw["source"] = credential.TypeOAuthBearerToken, "signed"
			handle = backend.handleCredentialSpecCreate
		}
		resp, err := handle(ctx, createTestRequest(op, "cred/specs/"+name, raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NoError(t, resp.Err)
		warnings, _ := resp.Data["warnings"].([]string)
		require.Len(t, warnings, 1)
		return warnings[0]
	}
	read := func(t *testing.T, name string) map[string]any {
		t.Helper()
		raw := map[string]interface{}{"name": name}
		resp, err := backend.handleCredentialSpecRead(ctx, createTestRequest(logical.ReadOperation, "cred/specs/"+name, raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NoError(t, resp.Err)
		return resp.Data
	}
	config := func(subject, profile string) map[string]interface{} {
		cfg := map[string]interface{}{
			credential.ConfigSubjectTokenSource: subject,
			credential.ConfigAssertionAudience:  audience,
		}
		if profile != "" {
			cfg[credential.ConfigAssertionProfile] = profile
		}
		return cfg
	}

	assert.Contains(t, write(t, logical.CreateOperation, "early", config(credential.SourceWardenIdentity, "")), "the OIDC issuer is not enabled")
	assert.NotContains(t, read(t, "early"), "trust")

	core.oidcIssuer = newReadyIssuer(t, issuerURL)
	assert.Contains(t, write(t, logical.UpdateOperation, "early", config(credential.SourceWardenIdentity, "")), "receives the JWT itself")

	for _, tc := range []struct {
		name, subject, profile, subjectPrefix, rolePrefix string
	}{
		{"native", credential.SourceWardenIdentity, "", "wid:root:", "root/"},
		{"entity", credential.SourceWardenEntity, "", "wfe:root:", "root/"},
		{"minimal", credential.SourceWardenIdentity, profiles.MinimalProfileName, "wid:root:", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warning := write(t, logical.CreateOperation, tc.name, config(tc.subject, tc.profile))
			assert.Contains(t, warning, strconv.Quote(tc.subjectPrefix))
			want := map[string]string{"issuer": issuerURL, "jwks_uri": issuerURL + "/oidc/jwks", "audience": audience, "subject_prefix": tc.subjectPrefix}
			if tc.rolePrefix != "" {
				want["role_prefix"] = tc.rolePrefix
				assert.Contains(t, warning, "warden_role")
			} else {
				assert.NotContains(t, warning, "warden_role", "the minimal profile renders no role")
			}
			assert.Equal(t, want, read(t, tc.name)["trust"])
		})
	}

	// A spec that exchanges the JWT for something else has no such trust to show.
	require.NoError(t, core.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation", "region": "us-east-1"})}))
	require.NoError(t, core.credConfigStore.CreateSpec(ctx, &credential.CredSpec{Name: "aws", Type: "aws_access_keys", Source: "aws-fed",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			"mint_method":                       "sts_assume_role",
			"role_arn":                          "arn:aws:iam::123456789012:role/OrdersReader",
		})}))
	assert.NotContains(t, read(t, "aws"), "trust")
}

func TestCore_AssertionTTLWarnings(t *testing.T) {
	cfg := func(ttl string) credential.Config {
		return credential.NewConfig(map[string]string{credential.ConfigAssertionTTL: ttl})
	}

	// No issuer configured: nothing to compare against, so no warning.
	noIssuer := &Core{}
	assert.Nil(t, noIssuer.assertionTTLWarnings(cfg("2h")))

	c := &Core{}
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")

	assert.Nil(t, c.assertionTTLWarnings(credential.Config{}), "unset: nothing requested")
	assert.Nil(t, c.assertionTTLWarnings(cfg("90s")), "below the ceiling")
	assert.Nil(t, c.assertionTTLWarnings(cfg("5m")), "at the ceiling is not capped")
	assert.Len(t, c.assertionTTLWarnings(cfg("5m1s")), 1, "just above the ceiling is capped")
}

func TestSystemBackend_HandleCredentialSpecRead(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "test-spec",
		"type":   "vault_token",
		"source": "test-source",
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}
	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)
	createResp, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, createResp)
	if createResp.Err != nil {
		t.Fatalf("Spec creation failed: %v", createResp.Err)
	}
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("Spec creation returned status %d (expected 201)", createResp.StatusCode)
	}

	// Read spec
	resp, err := backend.handleCredentialSpecRead(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Logf("Spec read failed - status: %d, err: %v, data: %+v", resp.StatusCode, resp.Err, resp.Data)
	}
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "test-spec", resp.Data["name"])
}

func TestSystemBackend_HandleCredentialSpecRead_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathCredentials()[2].Fields
	raw := map[string]interface{}{
		"name": "nonexistent",
	}

	req := createTestRequest(logical.ReadOperation, "cred/specs/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleCredentialSpecRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleCredentialSpecUpdate_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathCredentials()[2].Fields
	raw := map[string]interface{}{
		"name":    "nonexistent",
		"min_ttl": 3600,
	}

	req := createTestRequest(logical.UpdateOperation, "cred/specs/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleCredentialSpecUpdate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleCredentialSpecUpdate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":    "test-spec",
		"type":    "vault_token",
		"source":  "test-source",
		"min_ttl": 3600,
		"max_ttl": 86400,
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}
	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)
	_, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)

	// Update spec
	updateRaw := map[string]interface{}{
		"name":    "test-spec",
		"min_ttl": 7200,
		"max_ttl": 172800,
	}
	updateFieldData := createFieldData(specSchema, updateRaw)

	resp, err := backend.handleCredentialSpecUpdate(ctx, specReq, updateFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully updated")
}

// An update naming another type or source is refused, not ignored: the spec
// would otherwise keep both while the write reported success. The same values,
// as a read gives them, are accepted.
func TestSystemBackend_HandleCredentialSpecUpdate_TypeAndSourceCantChange(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createHVaultSource(t, backend, ctx, "test-source")
	createHVaultSource(t, backend, ctx, "other-source")

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "test-spec",
		"type":   "vault_token",
		"source": "test-source",
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}
	_, err := backend.handleCredentialSpecCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw),
		createFieldData(specSchema, specRaw))
	require.NoError(t, err)

	update := func(raw map[string]interface{}) *logical.Response {
		t.Helper()
		resp, err := backend.handleCredentialSpecUpdate(ctx,
			createTestRequest(logical.UpdateOperation, "cred/specs/test-spec", raw),
			createFieldData(specSchema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}

	for _, tc := range []struct{ field, value, want string }{
		{"type", "aws_access_keys", `type can't change: credential spec "test-spec" is of type "vault_token"`},
		{"source", "other-source", `source can't change: credential spec "test-spec" uses source "test-source"`},
	} {
		resp := update(map[string]interface{}{
			"name":    "test-spec",
			tc.field:  tc.value,
			"max_ttl": 172800,
		})
		require.NotNil(t, resp.Err, "a %s change must be refused", tc.field)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
		assert.Contains(t, resp.Err.Error(), tc.want)
	}

	// Nothing of the refused writes was stored.
	spec, err := backend.core.credConfigStore.GetSpec(ctx, "test-spec")
	require.NoError(t, err)
	assert.Equal(t, "vault_token", spec.Type)
	assert.Equal(t, "test-source", spec.Source)
	assert.NotEqual(t, 172800*time.Second, spec.MaxTTL)

	resp := update(map[string]interface{}{
		"name":    "test-spec",
		"type":    "vault_token",
		"source":  "test-source",
		"max_ttl": 172800,
	})
	require.Nil(t, resp.Err, "the same type and source must be accepted")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestSystemBackend_HandleCredentialSpecUpdate_MaskedValueIsNotPersisted pins the
// read-edit-resend flow. Reads mask sensitive config, so a caller who reads a spec,
// changes one field and sends the whole map back is holding the mask sentinel for
// every field they did not touch. Persisting it would replace the secret with
// "***********" and break every subsequent mint, while the API reported success.
func TestSystemBackend_HandleCredentialSpecUpdate_MaskedValueIsNotPersisted(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// An apikey source declaring the adjunct, because the spec below sets one and
	// only that source type carries anything beyond the credential's own field.
	sourceSchema := backend.pathCredentials()[0].Fields
	sourceRaw := map[string]interface{}{
		"name":   "apikey-src",
		"type":   "apikey",
		"config": map[string]interface{}{"credential_fields": "organization_id"},
	}
	sourceFieldData := createFieldData(sourceSchema, sourceRaw)
	_, err := backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/apikey-src", sourceRaw), sourceFieldData)
	require.NoError(t, err)

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "masked-spec",
		"type":   "api_key",
		"source": "apikey-src",
		"config": map[string]interface{}{
			"api_key":         "sk-real-secret",
			"organization_id": "org-1",
		},
	}
	specReq := createTestRequest(logical.CreateOperation, "cred/specs/masked-spec", specRaw)
	_, err = backend.handleCredentialSpecCreate(ctx, specReq, createFieldData(specSchema, specRaw))
	require.NoError(t, err)

	// Read it back the way a client would: api_key comes out masked.
	readRaw := map[string]interface{}{"name": "masked-spec"}
	readResp, err := backend.handleCredentialSpecRead(ctx,
		createTestRequest(logical.ReadOperation, "cred/specs/masked-spec", readRaw),
		createFieldData(specSchema, readRaw))
	require.NoError(t, err)
	readConfig, ok := readResp.Data["config"].(map[string]string)
	require.True(t, ok, "config in read response: %#v", readResp.Data["config"])
	require.Equal(t, maskValue, readConfig["api_key"], "read must mask api_key, else this test proves nothing")

	// Send that config straight back, editing only the non-secret field.
	resend := make(map[string]interface{}, len(readConfig))
	for k, v := range readConfig {
		resend[k] = v
	}
	resend["organization_id"] = "org-2"

	updateRaw := map[string]interface{}{"name": "masked-spec", "config": resend}
	updateResp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/masked-spec", updateRaw),
		createFieldData(specSchema, updateRaw))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, updateResp.StatusCode)

	// The stored secret must survive; the edited field must land.
	stored, err := backend.core.credConfigStore.GetSpec(ctx, "masked-spec")
	require.NoError(t, err)
	assert.Equal(t, "sk-real-secret", stored.Config.Get("api_key"), "resending the mask destroyed the stored secret")
	assert.Equal(t, "org-2", stored.Config.Get("organization_id"))

	// A mask with nothing stored behind it stands for nothing: an update
	// refuses it for an unset key, and a create, which has nothing stored, for
	// any. Stored, it would become the secret.
	refused := func(resp *logical.Response, err error) {
		t.Helper()
		require.NoError(t, err)
		require.NotNil(t, resp.Err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
		assert.Contains(t, resp.Err.Error(), "none is stored behind it")
	}
	unbacked := map[string]interface{}{"name": "masked-spec", "config": map[string]interface{}{"other_secret": maskValue}}
	refused(backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/masked-spec", unbacked),
		createFieldData(specSchema, unbacked)))

	recreated := map[string]interface{}{"name": "copy", "type": "api_key", "source": "apikey-src", "config": resend}
	refused(backend.handleCredentialSpecCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/specs/copy", recreated),
		createFieldData(specSchema, recreated)))
	_, err = backend.core.credConfigStore.GetSpec(ctx, "copy")
	assert.ErrorIs(t, err, ErrSpecNotFound, "nothing was created")

	source := map[string]interface{}{"name": "copy-src", "type": "apikey", "config": map[string]interface{}{"api_key": maskValue}}
	refused(backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/copy-src", source),
		createFieldData(sourceSchema, source)))
}

// An aws_access_keys spec on a local source holds the IAM user's secret key
// inline. Reads and lists mask it, and a read sent back keeps it: before, both
// returned it in clear.
func TestSystemBackend_InlineAWSKeysAreMasked(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

	sourceSchema := backend.pathCredentials()[0].Fields
	sourceRaw := map[string]interface{}{"name": "inline-aws", "type": "local"}
	_, err := backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/inline-aws", sourceRaw), createFieldData(sourceSchema, sourceRaw))
	require.NoError(t, err)

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "inline-keys",
		"type":   "aws_access_keys",
		"source": "inline-aws",
		"config": map[string]interface{}{
			"access_key_id":     "AKIAIOSFODNN7EXAMPLE",
			"secret_access_key": secret,
		},
	}
	resp, err := backend.handleCredentialSpecCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/specs/inline-keys", specRaw), createFieldData(specSchema, specRaw))
	require.NoError(t, err)
	require.False(t, resp.IsError(), "create: %v", resp.Data)
	// The create response shows the config as a read does.
	assert.Equal(t, maskValue, resp.Data["config"].(map[string]string)["secret_access_key"])

	readRaw := map[string]interface{}{"name": "inline-keys"}
	readResp, err := backend.handleCredentialSpecRead(ctx,
		createTestRequest(logical.ReadOperation, "cred/specs/inline-keys", readRaw), createFieldData(specSchema, readRaw))
	require.NoError(t, err)
	readConfig := readResp.Data["config"].(map[string]string)
	assert.Equal(t, maskValue, readConfig["secret_access_key"])
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", readConfig["access_key_id"], "the key id is an identifier, not a secret")

	listResp, err := backend.handleCredentialSpecList(ctx,
		createTestRequest(logical.ListOperation, "cred/specs", nil), createFieldData(specSchema, map[string]interface{}{}))
	require.NoError(t, err)
	listed := false
	for _, spec := range listResp.Data["specs"].([]map[string]any) {
		if spec["name"] != "inline-keys" {
			continue
		}
		listed = true
		assert.Equal(t, maskValue, spec["config"].(map[string]string)["secret_access_key"], "list returned the secret key")
	}
	require.True(t, listed, "the spec is not in the list")

	// Send the read back: the secret survives.
	resend := map[string]interface{}{}
	for k, v := range readConfig {
		resend[k] = v
	}
	updateRaw := map[string]interface{}{"name": "inline-keys", "config": resend}
	updateResp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/inline-keys", updateRaw), createFieldData(specSchema, updateRaw))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, updateResp.StatusCode)
	stored, err := backend.core.credConfigStore.GetSpec(ctx, "inline-keys")
	require.NoError(t, err)
	assert.Equal(t, secret, stored.Config.Get("secret_access_key"))
}

// TestSystemBackend_HandleCredentialSourceUpdate_MaskedValueIsNotPersisted is the
// same hazard on the source path, where the sensitive fields are the driver's.
func TestSystemBackend_HandleCredentialSourceUpdate_MaskedValueIsNotPersisted(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	sourceSchema := backend.pathCredentials()[0].Fields
	sourceRaw := map[string]interface{}{
		"name":            "vault-src",
		"type":            "hvault",
		"rotation_period": 86400,
		"config":          keyedHvaultConfig(),
	}
	_, err := backend.handleCredentialSourceCreate(ctx,
		createTestRequest(logical.CreateOperation, "cred/sources/vault-src", sourceRaw),
		createFieldData(sourceSchema, sourceRaw))
	require.NoError(t, err)

	readRaw := map[string]interface{}{"name": "vault-src"}
	readResp, err := backend.handleCredentialSourceRead(ctx,
		createTestRequest(logical.ReadOperation, "cred/sources/vault-src", readRaw),
		createFieldData(sourceSchema, readRaw))
	require.NoError(t, err)
	readConfig, ok := readResp.Data["config"].(map[string]string)
	require.True(t, ok, "config in read response: %#v", readResp.Data["config"])
	require.Equal(t, maskValue, readConfig["secret_id"], "read must mask secret_id, else this test proves nothing")

	resend := make(map[string]interface{}, len(readConfig))
	for k, v := range readConfig {
		resend[k] = v
	}
	resend["role_name"] = "renamed-role"

	updateRaw := map[string]interface{}{"name": "vault-src", "config": resend}
	_, err = backend.handleCredentialSourceUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/sources/vault-src", updateRaw),
		createFieldData(sourceSchema, updateRaw))
	require.NoError(t, err)

	stored, err := backend.core.credConfigStore.GetSource(ctx, "vault-src")
	require.NoError(t, err)
	assert.Equal(t, "real-secret-id", stored.Config.Get("secret_id"), "resending the mask destroyed the stored secret")
	assert.Equal(t, "renamed-role", stored.Config.Get("role_name"))
}

func TestSystemBackend_HandleCredentialSpecDelete(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// A vault_token spec needs an hvault source; a local one is rejected. This used
	// to be a "local" source, and the spec creation below failed 400 without the
	// test noticing — the handler reports that in the response, not as a Go error.
	// The delete then succeeded against a spec that had never been created, because
	// deleting something absent returned 200.
	createHVaultSource(t, backend, ctx, "test-source")

	specSchema := backend.pathCredentials()[2].Fields
	specRaw := map[string]interface{}{
		"name":   "test-spec",
		"type":   "vault_token",
		"source": "test-source",
		"config": map[string]interface{}{
			"mint_method": "vault_token",
			"token_role":  "test-role",
		},
	}
	specReq := createTestRequest(logical.CreateOperation, "cred/specs/test-spec", specRaw)
	specFieldData := createFieldData(specSchema, specRaw)
	createResp, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, createResp)
	require.Equal(t, http.StatusCreated, createResp.StatusCode,
		"spec creation must succeed before the delete is meaningful: %+v", createResp.Data)

	// Delete spec
	resp, err := backend.handleCredentialSpecDelete(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully deleted")

	// Deleting it again must now report not-found rather than success.
	resp, err = backend.handleCredentialSpecDelete(ctx, specReq, specFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleCredentialSpecList(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create hvault source (required for vault_token type)
	createHVaultSource(t, backend, ctx, "test-source")

	// Create multiple specs
	specSchema := backend.pathCredentials()[2].Fields
	for _, name := range []string{"spec1", "spec2", "spec3"} {
		specRaw := map[string]interface{}{
			"name":   name,
			"type":   "vault_token",
			"source": "test-source",
			"config": map[string]interface{}{
				"mint_method": "vault_token",
				"token_role":  "test-role",
			},
		}
		specReq := createTestRequest(logical.CreateOperation, "cred/specs/"+name, specRaw)
		specFieldData := createFieldData(specSchema, specRaw)
		_, err := backend.handleCredentialSpecCreate(ctx, specReq, specFieldData)
		require.NoError(t, err)
	}

	// List specs
	listSchema := backend.pathCredentials()[3].Fields
	listRaw := map[string]interface{}{}
	listReq := createTestRequest(logical.ListOperation, "cred/specs/", listRaw)
	listFieldData := createFieldData(listSchema, listRaw)

	resp, err := backend.handleCredentialSpecList(ctx, listReq, listFieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	specs, ok := resp.Data["specs"].([]map[string]any)
	require.True(t, ok)
	assert.Len(t, specs, 3)
}

// =============================================================================
// OAuth2 connect endpoints
// =============================================================================

// createOAuth2Source creates an oauth2 source with the given auth/token URLs.
func createOAuth2Source(t *testing.T, backend *SystemBackend, ctx context.Context, name, authURL, tokenURL string, tlsSkipVerify bool) {
	t.Helper()
	cfg := map[string]interface{}{"auth_url": authURL, "token_url": tokenURL}
	if tlsSkipVerify {
		cfg["tls_skip_verify"] = "true"
	}
	raw := map[string]interface{}{"name": name, "type": "oauth2", "config": cfg, "rotation_period": 0}
	schema := backend.pathCredentials()[0].Fields
	resp, err := backend.handleCredentialSourceCreate(ctx, createTestRequest(logical.CreateOperation, "cred/sources/"+name, raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "source create: %+v", resp.Data)
}

// createAuthCodeSpec creates an empty authorization_code spec.
func createAuthCodeSpec(t *testing.T, backend *SystemBackend, ctx context.Context, name, source string, extraConfig map[string]string) {
	t.Helper()
	cfg := map[string]interface{}{"auth_method": "authorization_code", "client_id": "cid", "client_secret": "csecret"}
	for k, v := range extraConfig {
		cfg[k] = v
	}
	raw := map[string]interface{}{"name": name, "type": "oauth_bearer_token", "source": source, "config": cfg}
	schema := backend.pathCredentials()[2].Fields
	resp, err := backend.handleCredentialSpecCreate(ctx, createTestRequest(logical.CreateOperation, "cred/specs/"+name, raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "spec create: %+v", resp.Data)
}

func TestSystemBackend_HandleCredentialSpecAuthorize(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", false)
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", map[string]string{"scopes": "repo,read:org"})

	schema := backend.pathCredentials()[4].Fields // .../authorize
	raw := map[string]interface{}{
		"name":           "gh",
		"redirect_uri":   "http://127.0.0.1:8765/callback",
		"state":          "the-state",
		"code_challenge": "the-challenge",
	}
	resp, err := backend.handleCredentialSpecAuthorize(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/authorize", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Nil(t, resp.Err, "authorize error: %+v", resp.Data)

	authorizeURL, _ := resp.Data["authorize_url"].(string)
	u, err := url.Parse(authorizeURL)
	require.NoError(t, err)
	assert.Equal(t, "github.com", u.Host)
	q := u.Query()
	assert.Equal(t, "code", q.Get("response_type"))
	assert.Equal(t, "cid", q.Get("client_id"))
	assert.Equal(t, "http://127.0.0.1:8765/callback", q.Get("redirect_uri"))
	assert.Equal(t, "the-state", q.Get("state"))
	assert.Equal(t, "repo read:org", q.Get("scope"))
	assert.Equal(t, "the-challenge", q.Get("code_challenge"))
}

func TestSystemBackend_HandleCredentialSpecAuthorize_NotConnectGated(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "cc-src", "https://idp/authorize", "https://idp/token", false)
	// A client_credentials spec is not connect-gated.
	raw := map[string]interface{}{"name": "cc", "type": "oauth_bearer_token", "source": "cc-src", "config": map[string]interface{}{"client_id": "x", "client_secret": "y"}}
	createResp, err := backend.handleCredentialSpecCreate(ctx, createTestRequest(logical.CreateOperation, "cred/specs/cc", raw), createFieldData(backend.pathCredentials()[2].Fields, raw))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, createResp.StatusCode, "%+v", createResp.Data)

	schema := backend.pathCredentials()[4].Fields
	areq := map[string]interface{}{"name": "cc", "redirect_uri": "http://127.0.0.1:1/callback"}
	resp, err := backend.handleCredentialSpecAuthorize(ctx, createTestRequest(logical.CreateOperation, "cred/specs/cc/authorize", areq), createFieldData(schema, areq))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), "does not use an interactive connect flow")
}

func TestSystemBackend_HandleCredentialSpecAuthorize_BadRedirectURI(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", false)
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", nil)

	schema := backend.pathCredentials()[4].Fields
	raw := map[string]interface{}{"name": "gh", "redirect_uri": "https://evil.example.com/callback"} // not loopback
	resp, err := backend.handleCredentialSpecAuthorize(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/authorize", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), "loopback")
}

func TestSystemBackend_HandleCredentialSpecConnect(t *testing.T) {
	// Mock token endpoint returns a refresh token.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "authorization_code", r.Form.Get("grant_type"))
		assert.Equal(t, "the-code", r.Form.Get("code"))
		assert.Equal(t, "csecret", r.Form.Get("client_secret")) // server holds the secret
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at", "refresh_token": "rt-sealed", "expires_in": 28800})
	}))
	defer server.Close()

	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", server.URL, true)
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", nil)

	schema := backend.pathCredentials()[5].Fields // .../connect
	raw := map[string]interface{}{
		"name":          "gh",
		"code":          "the-code",
		"redirect_uri":  "http://127.0.0.1:8765/callback",
		"code_verifier": "the-verifier",
	}
	resp, err := backend.handleCredentialSpecConnect(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/connect", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Nil(t, resp.Err, "connect error: %+v", resp.Data)
	assert.Equal(t, true, resp.Data["connected"])
	assert.Equal(t, false, resp.Data["reconnected"])

	// The refresh token is sealed into the spec.
	spec, err := backend.core.credConfigStore.GetSpec(ctx, "gh")
	require.NoError(t, err)
	assert.Equal(t, "rt-sealed", spec.Config.Get("refresh_token"))

	// Re-running reports reconnected=true.
	resp2, err := backend.handleCredentialSpecConnect(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/connect", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Nil(t, resp2.Err)
	assert.Equal(t, true, resp2.Data["reconnected"])
}

func TestSystemBackend_HandleCredentialSpecConnect_MissingCode(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", false)
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", nil)

	schema := backend.pathCredentials()[5].Fields
	raw := map[string]interface{}{"name": "gh", "redirect_uri": "http://127.0.0.1:8765/callback"} // no code
	resp, err := backend.handleCredentialSpecConnect(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/connect", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), "code is required")
}

func TestSystemBackend_HandleCredentialSpecConnect_ExchangeError(t *testing.T) {
	// Provider rejects the code (GitHub-style HTTP 200 with an error body).
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"error": "bad_verification_code", "error_description": "The code passed is incorrect or expired."})
	}))
	defer server.Close()

	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", server.URL, true)
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", nil)

	schema := backend.pathCredentials()[5].Fields
	raw := map[string]interface{}{"name": "gh", "code": "stale-code", "redirect_uri": "http://127.0.0.1:8765/callback"}
	resp, err := backend.handleCredentialSpecConnect(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/connect", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err, "exchange failure must surface as an error response")

	// The spec must NOT be marked connected after a failed exchange.
	spec, err := backend.core.credConfigStore.GetSpec(ctx, "gh")
	require.NoError(t, err)
	assert.Empty(t, spec.Config.Get("refresh_token"))
}

func TestSystemBackend_HandleCredentialSpecAuthorize_PinnedRedirectURI(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "gh-src", "https://github.com/login/oauth/authorize", "https://github.com/login/oauth/access_token", false)
	// Pin a fixed loopback redirect_uri on the spec.
	createAuthCodeSpec(t, backend, ctx, "gh", "gh-src", map[string]string{"redirect_uri": "http://127.0.0.1:8765/callback"})

	schema := backend.pathCredentials()[4].Fields

	// Matching redirect_uri is accepted.
	ok := map[string]interface{}{"name": "gh", "redirect_uri": "http://127.0.0.1:8765/callback", "state": "s"}
	resp, err := backend.handleCredentialSpecAuthorize(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/authorize", ok), createFieldData(schema, ok))
	require.NoError(t, err)
	require.Nil(t, resp.Err, "pinned match must succeed: %+v", resp.Data)

	// A different loopback port is rejected even though it is loopback.
	bad := map[string]interface{}{"name": "gh", "redirect_uri": "http://127.0.0.1:9999/callback", "state": "s"}
	resp, err = backend.handleCredentialSpecAuthorize(ctx, createTestRequest(logical.CreateOperation, "cred/specs/gh/authorize", bad), createFieldData(schema, bad))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), "does not match")
}

// --- sealed spec-config keys ---

// connectedOAuthSpec creates an authorization_code spec and runs a real connect
// against a mock token endpoint, so the sealed keys arrive the way the server
// writes them rather than the way a test would.
func connectedOAuthSpec(t *testing.T, backend *SystemBackend, ctx context.Context, name string) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "at", "refresh_token": "rt-sealed", "expires_in": 28800})
	}))
	t.Cleanup(server.Close)

	createOAuth2Source(t, backend, ctx, name+"-src", "https://example.com/authorize", server.URL, true)
	createAuthCodeSpec(t, backend, ctx, name, name+"-src", nil)

	schema := backend.pathCredentials()[5].Fields // .../connect
	raw := map[string]interface{}{
		"name":          name,
		"code":          "the-code",
		"redirect_uri":  "http://127.0.0.1:8765/callback",
		"code_verifier": "the-verifier",
	}
	resp, err := backend.handleCredentialSpecConnect(ctx, createTestRequest(logical.CreateOperation, "cred/specs/"+name+"/connect", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	require.Nil(t, resp.Err, "connect must still work — enforcement guards the operator path only: %+v", resp.Data)
}

// TestSystemBackend_HandleCredentialSpecCreate_RejectsSealedKeys pins that the
// keys documented as sealed at connect time cannot be supplied at create. Before
// this guard a hand-written access_token made a spec report itself connected and
// mint that token verbatim, so a documented invariant was not one.
func TestSystemBackend_HandleCredentialSpecCreate_RejectsSealedKeys(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	createOAuth2Source(t, backend, ctx, "oauth-src", "https://example.com/authorize", "https://example.com/token", false)

	schema := backend.pathCredentials()[2].Fields
	for _, key := range []string{"refresh_token", "access_token", "refresh_token_expires_at", "access_token_expires_at"} {
		t.Run(key, func(t *testing.T) {
			raw := map[string]interface{}{
				"name":   "forged-" + key,
				"type":   "oauth_bearer_token",
				"source": "oauth-src",
				"config": map[string]interface{}{
					"auth_method": "authorization_code",
					"client_id":   "cid",
					key:           "forged-value",
				},
			}
			resp, err := backend.handleCredentialSpecCreate(ctx,
				createTestRequest(logical.CreateOperation, "cred/specs/forged", raw),
				createFieldData(schema, raw))
			require.NoError(t, err)
			require.NotNil(t, resp.Err, "create must be refused")
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
			assert.Contains(t, resp.Err.Error(), key)

			// And nothing was stored under that name.
			_, err = backend.core.credConfigStore.GetSpec(ctx, "forged-"+key)
			assert.Error(t, err)
		})
	}
}

// TestSystemBackend_HandleCredentialSpecUpdate_RejectsSealedKeys pins the same
// on update, where the stored value is what an operator would be overwriting.
func TestSystemBackend_HandleCredentialSpecUpdate_RejectsSealedKeys(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	connectedOAuthSpec(t, backend, ctx, "gh")

	schema := backend.pathCredentials()[2].Fields
	raw := map[string]interface{}{
		"name":   "gh",
		"config": map[string]interface{}{"refresh_token": "rt-forged"},
	}
	resp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/gh", raw),
		createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err, "update must be refused")
	assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
	assert.Contains(t, resp.Err.Error(), "refresh_token")

	// The sealed value is untouched.
	spec, err := backend.core.credConfigStore.GetSpec(ctx, "gh")
	require.NoError(t, err)
	assert.Equal(t, "rt-sealed", spec.Config.Get("refresh_token"))
}

// TestSystemBackend_HandleCredentialSpecUpdate_SealedKeysSurviveResend is the
// over-rejection guard: a caller who reads a spec, edits one field and sends the
// whole map back is holding the mask sentinel for the sealed secret. Refusing
// that would make read-edit-resend impossible on every connected spec.
func TestSystemBackend_HandleCredentialSpecUpdate_SealedKeysSurviveResend(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	connectedOAuthSpec(t, backend, ctx, "gh")

	schema := backend.pathCredentials()[2].Fields
	readRaw := map[string]interface{}{"name": "gh"}
	readResp, err := backend.handleCredentialSpecRead(ctx,
		createTestRequest(logical.ReadOperation, "cred/specs/gh", readRaw),
		createFieldData(schema, readRaw))
	require.NoError(t, err)
	readConfig, ok := readResp.Data["config"].(map[string]string)
	require.True(t, ok, "config in read response: %#v", readResp.Data["config"])
	require.Equal(t, maskValue, readConfig["refresh_token"], "read must mask refresh_token, else this test proves nothing")

	// Resend the read verbatim, changing only a field the operator owns.
	resend := make(map[string]interface{}, len(readConfig))
	for k, v := range readConfig {
		resend[k] = v
	}
	resend["scope"] = "read:everything"
	updateRaw := map[string]interface{}{"name": "gh", "config": resend}
	resp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/gh", updateRaw),
		createFieldData(schema, updateRaw))
	require.NoError(t, err)
	require.Nil(t, resp.Err, "resending a masked read must be accepted: %+v", resp.Data)

	spec, err := backend.core.credConfigStore.GetSpec(ctx, "gh")
	require.NoError(t, err)
	assert.Equal(t, "rt-sealed", spec.Config.Get("refresh_token"), "the secret must survive the round trip")
	assert.Equal(t, "read:everything", spec.Config.Get("scope"))
}

// TestSystemBackend_HandleCredentialSpecUpdate_SealedKeyCanBeCleared keeps the
// one operator lever that does not forge anything: emptying a sealed key
// disconnects the spec without deleting it.
func TestSystemBackend_HandleCredentialSpecUpdate_SealedKeyCanBeCleared(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	connectedOAuthSpec(t, backend, ctx, "gh")

	schema := backend.pathCredentials()[2].Fields
	raw := map[string]interface{}{
		"name":   "gh",
		"config": map[string]interface{}{"refresh_token": ""},
	}
	resp, err := backend.handleCredentialSpecUpdate(ctx,
		createTestRequest(logical.UpdateOperation, "cred/specs/gh", raw),
		createFieldData(schema, raw))
	require.NoError(t, err)
	require.Nil(t, resp.Err, "clearing must stay possible: %+v", resp.Data)

	spec, err := backend.core.credConfigStore.GetSpec(ctx, "gh")
	require.NoError(t, err)
	assert.Empty(t, spec.Config.Get("refresh_token"))
}

// readCredentialType reads sys/cred/<kind>-types/<name>, kind being "source" or
// "spec".
func readCredentialType(t *testing.T, backend *SystemBackend, ctx context.Context, kind, name string) *logical.Response {
	t.Helper()
	raw := map[string]any{"name": name}
	req := createTestRequest(logical.ReadOperation, "cred/"+kind+"-types/"+name, raw)
	var resp *logical.Response
	var err error
	if kind == "source" {
		resp, err = backend.handleCredentialSourceTypeRead(ctx, req, createFieldData(backend.pathCredentials()[8].Fields, raw))
	} else {
		resp, err = backend.handleCredentialSpecTypeRead(ctx, req, createFieldData(backend.pathCredentials()[10].Fields, raw))
	}
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp
}

// The type routes list the registered types, sorted, and name the keys a read
// of one masks; an unknown type is not found.
func TestSystemBackend_CredentialTypes(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	resp, err := backend.handleCredentialSourceTypeList(ctx, createTestRequest(logical.ListOperation, "cred/source-types", nil), createFieldData(nil, nil))
	require.NoError(t, err)
	sources := resp.Data["keys"].([]string)
	assert.Contains(t, sources, credential.SourceTypeVault)
	assert.True(t, slices.IsSorted(sources))

	resp, err = backend.handleCredentialSpecTypeList(ctx, createTestRequest(logical.ListOperation, "cred/spec-types", nil), createFieldData(nil, nil))
	require.NoError(t, err)
	specs := resp.Data["keys"].([]string)
	assert.Contains(t, specs, credential.TypeAPIKey)
	assert.Contains(t, specs, credential.TypeAWSAccessKeys)
	assert.True(t, slices.IsSorted(specs))

	assert.Equal(t, map[string]any{
		"type":                        credential.SourceTypeVault,
		"sensitive_fields":            []string{"secret_id", "secret_id_accessor", "token"},
		"undeclared_fields_sensitive": false,
		"declared_fields":             []string{},
	}, readCredentialType(t, backend, ctx, "source", credential.SourceTypeVault).Data)

	assert.Equal(t, map[string]any{
		"type":                        credential.TypeAWSAccessKeys,
		"sensitive_fields":            []string{"secret_access_key"},
		"undeclared_fields_sensitive": false,
		"declared_fields":             []string{},
	}, readCredentialType(t, backend, ctx, "spec", credential.TypeAWSAccessKeys).Data)

	// api_key masks every key it does not declare; a declared key is masked
	// only when sensitive_fields names it.
	apiKey := readCredentialType(t, backend, ctx, "spec", credential.TypeAPIKey).Data
	assert.Equal(t, []string{"api_key", "application_key"}, apiKey["sensitive_fields"])
	assert.Equal(t, true, apiKey["undeclared_fields_sensitive"])
	declared := apiKey["declared_fields"].([]string)
	assert.Subset(t, declared, []string{"api_key", "application_key", "workspace_id", "secret_path"})
	assert.True(t, slices.IsSorted(declared))

	for _, kind := range []string{"source", "spec"} {
		resp := readCredentialType(t, backend, ctx, kind, "no-such-type")
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, kind)
	}
}

// The guard: for every registered type, a read masks exactly the keys its type
// route predicts. A type that changes its masking, or a stored secret its list
// misses, without the route following fails here.
func TestSystemBackend_CredentialTypes_PredictMasking(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	predict := func(desc map[string]any, key string) bool {
		if slices.Contains(desc["sensitive_fields"].([]string), key) {
			return true
		}
		return desc["undeclared_fields_sensitive"].(bool) && !slices.Contains(desc["declared_fields"].([]string), key)
	}
	check := func(desc map[string]any, full, masked map[string]string) {
		t.Helper()
		for key := range full {
			assert.Equal(t, predict(desc, key), masked[key] == maskValue, "%s: key %q", desc["type"], key)
		}
	}

	// Specs: every field the type's schema knows, its secrets, the reserved
	// names, and two keys no type declares.
	for _, name := range core.credentialTypeRegistry.ListTypes() {
		credType, err := core.credentialTypeRegistry.GetByName(name)
		require.NoError(t, err)
		full := map[string]string{"undeclared_probe": "x", "__probe": "x"}
		for _, field := range credType.ConfigSchema() {
			full[field.FieldName()] = "x"
		}
		for _, field := range credType.SensitiveConfigFields() {
			full[field] = "x"
		}
		for _, field := range credential.ReservedSpecConfigNames() {
			full[field] = "x"
		}
		check(readCredentialType(t, backend, ctx, "spec", name).Data, full, backend.maskSpecConfig(name, full))
	}

	// Sources have no schema: every field any driver masks, the secrets a
	// driver could hold without listing them, and a key none declares.
	full := map[string]string{"auth_method": "x", "undeclared_probe": "x"}
	for _, name := range core.credentialDriverRegistry.ListFactories() {
		factory, err := core.credentialDriverRegistry.GetFactory(name)
		require.NoError(t, err)
		for _, field := range factory.SensitiveConfigFields() {
			full[field] = "x"
		}
	}
	for _, field := range []string{
		"secret_access_key", "access_key_secret", "client_secret", "private_key", "service_account_key",
		"api_key", "token", "secret_id", "admin_token", "personal_access_token", "application_secret",
		"management_secret_key", "password", "refresh_token", "access_token",
	} {
		full[field] = "x"
	}
	for _, name := range core.credentialDriverRegistry.ListFactories() {
		check(readCredentialType(t, backend, ctx, "source", name).Data, full, backend.maskSourceConfig(name, full))
	}

	// An empty value is never masked, whatever the rule says of its key.
	masked := backend.maskSpecConfig(credential.TypeAPIKey, map[string]string{"api_key": "", "undeclared_probe": ""})
	assert.Equal(t, map[string]string{"api_key": "", "undeclared_probe": ""}, masked)
}

// actingUserDriver mints for a user, or as itself when a spec has none. userErr,
// when set, is what it answers for a user.
type actingUserDriver struct {
	testDriver
	ownMints atomic.Int32
	userErr  error
}

func (d *actingUserDriver) MintCredential(context.Context, *credential.CredSpec) (map[string]any, map[string]any, time.Duration, string, error) {
	d.ownMints.Add(1)
	return map[string]any{"token": "own"}, nil, 0, "", nil
}

func (d *actingUserDriver) MintCredentialForUser(_ context.Context, _ *credential.CredSpec, user *credential.ActingUser) (map[string]any, map[string]any, time.Duration, string, error) {
	return map[string]any{"token": "for " + user.Value}, nil, 0, "", d.userErr
}

// actingUserFactory's specs act for a user when their mint_method says so.
type actingUserFactory struct{ entityChainFactory }

func (actingUserFactory) ActsForUser(specConfig credential.Config) bool {
	return specConfig.Get("mint_method") == "as_user"
}

// setupActingUser returns a core with a source "acting" of actingUserDriver, a
// human jwt mount auth/jwt-users/, an agent one auth/jwt-agents/, and an oidc one
// auth/oidc/.
func setupActingUser(t *testing.T) (*Core, *actingUserDriver) {
	t.Helper()
	e := newJWTEnv(t, "")
	c := e.c
	c.authMethods["jwt"] = jwtmethod.Factory
	c.authMethods["oidc"] = oidcmethod.Factory
	for path, typ := range map[string]string{"jwt-users/": "jwt", "jwt-agents/": "jwt", "oidc/": "oidc"} {
		require.NoError(t, c.mount(rootCtx(), &MountEntry{Class: mountClassAuth, Type: typ, Path: path}))
	}
	for path, kind := range map[string]string{"jwt-users": logical.EntityKindHuman, "jwt-agents": logical.EntityKindAgent} {
		resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/auth/"+path+"/config", map[string]any{
			"jwt_validation_pubkeys": []string{e.pubPEM}, "bound_audiences": "warden", "entity_kind": kind,
		})
		require.Less(t, resp.StatusCode, 300, "%v", resp.Err)
	}

	driver := &actingUserDriver{}
	require.NoError(t, c.credentialDriverRegistry.RegisterFactory(actingUserFactory{entityChainFactory{driver}}))
	require.NoError(t, c.credentialTypeRegistry.Register(&testCredentialType{typeName: "acting_test"}))
	require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "acting", Type: driver.Type()}))
	return c, driver
}

// actingUserBody is the write of a spec that acts for a user of mount, with
// config entries changed by overrides.
func actingUserBody(mount string, overrides map[string]any) map[string]any {
	config := map[string]any{
		"mint_method":                        "as_user",
		credential.DelegatedUserAuthMountKey: mount,
		credential.DelegatedUserClaimKey:     "sub",
	}
	maps.Copy(config, overrides)
	return map[string]any{"type": "acting_test", "source": "acting", "config": config}
}

// A spec that acts for a user names its auth mount by path, keeps the mount's
// accessor, and shows the path again: what is read can be written back.
func TestSystemBackend_CredentialSpec_ActingUserMount(t *testing.T) {
	c, driver := setupActingUser(t)
	c.credConfigStore.config.SkipSpecVerification = false
	accessor := accessorOf(t, c, "jwt-users/")
	pin := func(config any) string { return config.(map[string]string)[credential.DelegatedUserAuthMountKey] }
	stored := func() *credential.CredSpec {
		spec, err := c.credConfigStore.GetSpec(rootCtx(), "as-user")
		require.NoError(t, err)
		return spec
	}

	resp := roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/as-user", actingUserBody("auth/jwt-users", nil))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)
	assert.Zero(t, driver.ownMints.Load(), "there is no user to mint for yet, and it is not minted as the source instead")
	assert.Equal(t, accessor, stored().Config.Get(credential.DelegatedUserAuthMountKey))
	assert.Equal(t, "auth/jwt-users/", pin(resp.Data["config"]))
	require.Len(t, respWarnings(resp), 1)
	assert.Contains(t, respWarnings(resp)[0], "no provider mount has user_auth_path auth/jwt-users/ yet")

	read := roleRequest(t, c, rootCtx(), logical.ReadOperation, "cred/specs/as-user", nil)
	assert.Equal(t, "auth/jwt-users/", pin(read.Data["config"]))
	list := roleRequest(t, c, rootCtx(), logical.ListOperation, "cred/specs/", nil)
	assert.Equal(t, "auth/jwt-users/", pin(list.Data["specs"].([]map[string]any)[0]["config"]))

	// Written back as read, and by accessor: nothing changes.
	before := stored().Config.Hash()
	for _, mount := range []string{pin(read.Data["config"]), accessor} {
		resp = roleRequest(t, c, rootCtx(), logical.UpdateOperation, "cred/specs/as-user",
			map[string]any{"config": map[string]any{credential.DelegatedUserAuthMountKey: mount}})
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
		assert.Len(t, respWarnings(resp), 1)
		assert.Equal(t, before, stored().Config.Hash())
	}

	// A provider mount takes its users from the pinned mount: no warning is left.
	c.providers["user-leg"] = func(context.Context, *logical.BackendConfig) (logical.Backend, error) {
		return &mockUnauthPathBackend{userAuthPath: "auth/jwt-users"}, nil
	}
	require.NoError(t, c.mount(rootCtx(), &MountEntry{Class: mountClassProvider, Type: "user-leg", Path: "upstream/"}))
	resp = roleRequest(t, c, rootCtx(), logical.UpdateOperation, "cred/specs/as-user", map[string]any{"max_ttl": 3600})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Empty(t, respWarnings(resp))

	// A mount enabled again at the same path is another mount: the spec shows the
	// accessor it keeps, and an edit has to name a mount that is there.
	require.NoError(t, c.unmount(rootCtx(), "jwt-users/", mountClassAuth))
	require.NoError(t, c.mount(rootCtx(), &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "jwt-users/"}))
	read = roleRequest(t, c, rootCtx(), logical.ReadOperation, "cred/specs/as-user", nil)
	assert.Equal(t, accessor, pin(read.Data["config"]))
	resp = roleRequest(t, c, rootCtx(), logical.UpdateOperation, "cred/specs/as-user", map[string]any{"max_ttl": 1800})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// A gitlab spec reads the user's claim as a GitLab user ID only when the users of
// its auth mount sign in with that GitLab. Writing the spec checks it, and so does
// moving the source to another GitLab, but not saving a rotated token.
func TestSystemBackend_CredentialSpec_GitLabUserLookup(t *testing.T) {
	c, _ := setupActingUser(t)
	issuer := func(url string) {
		t.Helper()
		resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/auth/jwt-users/config", map[string]any{"bound_issuer": url})
		require.Less(t, resp.StatusCode, 300, "%v", resp.Err)
	}
	gitlab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":1,"active":true}`)) // the source's own token
	}))
	t.Cleanup(gitlab.Close)
	sourceConfig := func(extra map[string]string) credential.Config {
		return credential.NewConfig(map[string]string{
			"gitlab_address": gitlab.URL, "tls_skip_verify": "true", "gitlab_external_url": "https://gitlab.example.com",
			"personal_access_token": "glpat-admin", "user_tokens_enabled": "true",
		}).WithAll(extra)
	}
	update := func(extra map[string]string) error {
		return c.credConfigStore.UpdateSource(rootCtx(), &credential.CredSource{Name: "gl", Type: credential.SourceTypeGitLab, Config: sourceConfig(extra)})
	}
	require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "gl", Type: credential.SourceTypeGitLab, Config: sourceConfig(nil)}))
	require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "gl-plain", Type: credential.SourceTypeGitLab,
		Config: sourceConfig(map[string]string{"user_tokens_enabled": ""})}))

	write := func(name, source string, overrides map[string]any) *logical.Response {
		config := map[string]any{
			"mint_method": "impersonation_token", "project_ids": "6", "permissions": "read_job",
			"delegated_user_auth_mount": "auth/jwt-users/", "delegated_user_claim": "sub", "gitlab_user_lookup": "id",
		}
		maps.Copy(config, overrides)
		return roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/"+name,
			map[string]any{"type": credential.TypeGitLabAccessToken, "source": source, "config": config})
	}
	refused := func(resp *logical.Response, want string) {
		t.Helper()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.ErrorContains(t, resp.Err, want)
	}

	const signIn = "requires users to sign in with GitLab itself"
	refused(write("by-id", "gl", nil), signIn+": the delegated_user_auth_mount names no issuer")
	issuer("https://idp.example.com")
	refused(write("by-id", "gl", nil), signIn+`: the issuer of the delegated_user_auth_mount is "https://idp.example.com"`)
	issuer("https://gitlab.example.com/other-app")
	refused(write("by-id", "gl", nil), signIn)
	issuer("https://gitlab.example.com/")
	refused(write("by-id", "gl-plain", nil), "requires a gitlab source with user_tokens_enabled=true")
	refused(write("by-id", "gl", map[string]any{"delegated_user_auth_mount": ""}), "'delegated_user_auth_mount' is required")
	refused(write("by-id", "gl", map[string]any{"delegated_user_auth_mount": "auth/jwt-agents/"}), "is not a human auth mount")

	resp := write("by-id", "gl", nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)
	keyless := keylessWarnings(resp)
	require.Len(t, keyless, 1)
	assert.Contains(t, keyless[0], "has no keyless form")
	assert.NotContains(t, keyless[0], "secret_spec")

	err := update(map[string]string{"gitlab_external_url": "https://other.example.com"})
	assert.ErrorContains(t, err, `spec "by-id"`)
	assert.ErrorContains(t, err, signIn)
	assert.ErrorContains(t, update(map[string]string{"user_tokens_enabled": "false"}), "requires a gitlab source with user_tokens_enabled=true")
	assert.NoError(t, update(map[string]string{"gitlab_address": gitlab.URL + "/moved"}))

	// The mount now trusts another issuer. The next edit of the spec says so; the
	// source's new token is saved all the same.
	issuer("https://idp.example.com")
	assert.NoError(t, update(map[string]string{"gitlab_address": gitlab.URL + "/moved", "personal_access_token": "glpat-rotated"}))
	refused(roleRequest(t, c, rootCtx(), logical.UpdateOperation, "cred/specs/by-id", map[string]any{"max_ttl": 1800}), signIn)

	resp = write("by-identity", "gl", map[string]any{"gitlab_user_lookup": "identity", "gitlab_identity_provider": "openid_connect"})
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)

	// enforce refuses the spec: its source has to store a secret.
	c.keylessEnforcement = KeylessEnforcementEnforce
	refused(write("enforced", "gl", map[string]any{"gitlab_user_lookup": "identity", "gitlab_identity_provider": "openid_connect"}), "has no keyless form")
}

// What a spec that acts for a user may not be written as.
func TestSystemBackend_CredentialSpec_ActingUserRefusals(t *testing.T) {
	c, _ := setupActingUser(t)
	users := accessorOf(t, c, "jwt-users/")
	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, c.namespaceStore.SetNamespace(rootCtx(), child))
	childMount := &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "jwt-team/"}
	require.NoError(t, c.mount(namespace.ContextWithNamespace(context.Background(), child), childMount))

	for _, tt := range []struct {
		name      string
		mount     string
		overrides map[string]any
		rotation  int
		want      string
	}{
		{name: "no mount at the path", mount: "auth/nope/", want: `no auth mount at "auth/nope/"`},
		{name: "a path without auth/", mount: "jwt-users/", want: "give its path, as in auth/jwt-users/"},
		{name: "an unknown accessor", mount: "auth_jwt_00000000", want: "no auth mount"},
		{name: "an accessor with more after it", mount: users + "0", want: "no auth mount"},
		{name: "another namespace's mount", mount: childMount.Accessor, want: "no auth mount"},
		{name: "a mount that takes no presented credential", mount: "auth/oidc/", want: "can't be a user_auth_path"},
		{name: "an agent mount", mount: "auth/jwt-agents/", want: "is not a human auth mount"},
		{name: "no mount", mount: "", want: "'delegated_user_auth_mount' is required"},
		{name: "a method that acts for no one", mount: users, overrides: map[string]any{"mint_method": "own"}, want: "is not supported by this source type and mint_method"},
		{name: "no claim", mount: users, overrides: map[string]any{credential.DelegatedUserClaimKey: ""}, want: "'delegated_user_claim' is required"},
		{name: "a rotation period", mount: users, rotation: 86400, want: "rotation_period is not supported"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := actingUserBody(tt.mount, tt.overrides)
			body["rotation_period"] = tt.rotation
			resp := roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/as-user", body)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.ErrorContains(t, resp.Err, tt.want)
		})
	}

	t.Run("a driver that cannot mint for a user", func(t *testing.T) {
		c.credConfigStore.config.SkipSpecVerification = false
		defer func() { c.credConfigStore.config.SkipSpecVerification = true }()
		require.NoError(t, c.credentialDriverRegistry.RegisterFactory(actingUserFactory{entityChainFactory{entityConsumerDriver{}}}))
		require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "cannot", Type: "entityconsumer"}))
		body := actingUserBody(users, nil)
		body["source"] = "cannot"
		resp := roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/as-user", body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.ErrorContains(t, resp.Err, "does not mint credentials that act for a user")
	})

	t.Run("a source that moves its secret behind a secret_spec", func(t *testing.T) {
		resp := roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/as-user", actingUserBody(users, nil))
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)
		require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "kv", Type: "local"}))
		require.NoError(t, c.credConfigStore.CreateSpec(rootCtx(), &credential.CredSpec{
			Name: "secret", Type: "acting_test", Source: "kv",
			Config: credential.NewConfig(map[string]string{credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity}),
		}))
		resp = roleRequest(t, c, rootCtx(), logical.UpdateOperation, "cred/sources/acting",
			map[string]any{"config": map[string]any{credential.ConfigSecretSpec: "secret"}})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.ErrorContains(t, resp.Err, `spec "as-user": 'delegated_user_auth_mount' does not combine with 'secret_spec'`)
	})
}

// signingDriver signs a client assertion through its gate on every mint, as a
// driver that authenticates with private_key_jwt does.
type signingDriver struct {
	typ  string
	gate *credential.BoundGate
}

func (d *signingDriver) Type() string { return d.typ }
func (d *signingDriver) MintCredential(ctx context.Context, _ *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if _, err := signClientAssertionFor(ctx, d.gate); err != nil {
		return nil, nil, 0, "", err
	}
	return map[string]interface{}{"api_key": "k"}, nil, time.Hour, "", nil
}
func (d *signingDriver) Revoke(context.Context, string) error { return nil }
func (d *signingDriver) Cleanup(context.Context) error        { return nil }

func signClientAssertionFor(ctx context.Context, gate *credential.BoundGate) (string, error) {
	return gate.Release(ctx, &credential.SignedAssertion{
		Kind:   credential.AssertionKindClient,
		Signer: credential.SignerRef{Backend: credential.SignerLocal},
		Alg:    "RS256",
		Typ:    "JWT",
		JWT:    opaque.New("header.claims.signature"),
		Claims: opaque.New(map[string]any{"jti": "assertion-1"}),
	})
}

// verifyingDriver signs only when it verifies a spec, as a driver whose
// verification calls its upstream does.
type verifyingDriver struct{ signingDriver }

func (d *verifyingDriver) MintCredential(context.Context, *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return map[string]interface{}{"api_key": "k"}, nil, time.Hour, "", nil
}
func (d *verifyingDriver) VerifySpec(ctx context.Context, _ *credential.CredSpec) error {
	_, err := signClientAssertionFor(ctx, d.gate)
	return err
}

// signingFactory builds signingDrivers with the gate the registry hands it. With
// probe set, building one signs a client assertion too, as a driver that logs
// in when it is built does. With verifies set, it builds verifyingDrivers.
type signingFactory struct {
	entityChainFactory
	probe, verifies bool
}

func newSigningFactory(typ string, probe, verifies bool) signingFactory {
	return signingFactory{entityChainFactory{&signingDriver{typ: typ}}, probe, verifies}
}

func (f signingFactory) CreateWithGate(ctx context.Context, _ credential.Config, _ *logger.GatedLogger, gate *credential.BoundGate) (credential.SourceDriver, error) {
	if f.probe {
		if _, err := signClientAssertionFor(ctx, gate); err != nil {
			return nil, err
		}
	}
	if f.verifies {
		return &verifyingDriver{signingDriver{typ: f.Type(), gate: gate}}, nil
	}
	return &signingDriver{typ: f.Type(), gate: gate}, nil
}

// A JWT that checking a source or spec write signs is recorded as signed for
// that write, under the name being written. One no audit device took refuses
// the write as an internal error, and nothing is stored.
func TestSystemBackend_CredentialWrite_CheckSignsForTheWrite(t *testing.T) {
	writes := []struct {
		name   string
		path   string
		body   map[string]any
		source string
		spec   string
		stored func(c *Core) bool
	}{
		{
			name: "a source whose build signs", path: "sys/cred/sources/idp",
			body:   map[string]any{"type": "probing"},
			source: "idp",
			stored: func(c *Core) bool {
				s, err := c.credConfigStore.GetSource(rootCtx(), "idp")
				return err == nil && s != nil
			},
		},
		{
			name: "a spec whose test mint signs", path: "sys/cred/specs/api",
			body:   map[string]any{"type": "signing_test", "source": "signer"},
			source: "signer", spec: "api",
			stored: func(c *Core) bool {
				s, err := c.credConfigStore.GetSpec(rootCtx(), "api")
				return err == nil && s != nil
			},
		},
		{
			name: "a spec whose verification signs", path: "sys/cred/specs/checked",
			body:   map[string]any{"type": "signing_test", "source": "verifier"},
			source: "verifier", spec: "checked",
			stored: func(c *Core) bool {
				s, err := c.credConfigStore.GetSpec(rootCtx(), "checked")
				return err == nil && s != nil
			},
		},
	}
	setup := func(t *testing.T, rec *assertionAudit) *Core {
		t.Helper()
		c := createTestCore(t)
		c.credConfigStore.config.SkipSpecVerification = false
		require.NoError(t, c.credentialDriverRegistry.RegisterFactory(newSigningFactory("probing", true, false)))
		require.NoError(t, c.credentialDriverRegistry.RegisterFactory(newSigningFactory("signing", false, false)))
		require.NoError(t, c.credentialDriverRegistry.RegisterFactory(newSigningFactory("verifying", false, true)))
		require.NoError(t, c.credentialTypeRegistry.Register(&testCredentialType{typeName: "signing_test"}))
		require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "signer", Type: "signing"}))
		require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "verifier", Type: "verifying"}))
		c.auditManager = rec
		return c
	}

	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			rec := &assertionAudit{ok: true}
			c := setup(t, rec)
			resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/"+w.path, w.body)
			require.NoError(t, resp.Err)

			entries := rec.recorded()
			require.Len(t, entries, 1)
			own := rec.requestEntry(t, w.path)
			assert.Same(t, own.Request, entries[0].Request, "the write's own request")
			assert.Same(t, own.Auth, entries[0].Auth, "the write's own auth")
			assert.Empty(t, entries[0].Assertion.Trigger)
			assert.Equal(t, w.source, entries[0].Assertion.SourceName)
			assert.Equal(t, w.spec, entries[0].Assertion.SpecName, "named for the stand-in it is minted as")
			assert.True(t, w.stored(c))
		})

		t.Run(w.name+", no device took it", func(t *testing.T) {
			rec := &assertionAudit{ok: true, err: errors.New("device down")}
			c := setup(t, rec)
			resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/"+w.path, w.body)
			require.Error(t, resp.Err)
			assert.Equal(t, http.StatusInternalServerError, logical.GetErrorCode(resp.Err))
			assert.Len(t, rec.recorded(), 1)
			assert.False(t, w.stored(c), "a write refused for its audit was stored")
		})
	}
}

// The client assertion a connect callback's code exchange signs is recorded
// with the callback's request, for the spec being connected. One no audit
// device took answers 500: nothing reaches the token endpoint, and the spec
// stays unconnected.
func TestSystemBackend_CredentialSpecConnect_RecordsItsClientAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	const connectPath = "sys/cred/specs/gh/connect"
	connect := map[string]any{"code": "the-code", "redirect_uri": "http://127.0.0.1:8765/callback", "code_verifier": "the-verifier"}

	// setup returns a core with an authorization_code spec "gh" whose client
	// authenticates with a key, then audits through rec, and the count of codes
	// its token endpoint received.
	setup := func(t *testing.T, rec *assertionAudit) (*Core, *atomic.Int32) {
		t.Helper()
		var exchanges atomic.Int32
		idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ParseForm() == nil && r.Form.Get("grant_type") == "authorization_code" {
				exchanges.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "refresh_token": "rt-sealed", "expires_in": 3600})
		}))
		t.Cleanup(idp.Close)

		_, _, c := setupTestSystemBackend(t)
		resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/sys/cred/sources/idp", map[string]any{
			"type": "oauth2",
			"config": map[string]any{
				"auth_url": "https://idp.example.com/authorize", "token_url": idp.URL,
				"tls_skip_verify": "true", "client_auth": "private_key_jwt",
			},
		})
		require.NoError(t, resp.Err)
		resp = roleHTTP(t, c, asRoot, http.MethodPost, "/v1/sys/cred/specs/gh", map[string]any{
			"type": "oauth_bearer_token", "source": "idp",
			"config": map[string]any{"auth_method": "authorization_code", "client_id": "cid", "private_key": keyPEM},
		})
		require.NoError(t, resp.Err)
		c.auditManager = rec
		return c, &exchanges
	}
	refreshToken := func(t *testing.T, c *Core) string {
		t.Helper()
		spec, err := c.credConfigStore.GetSpec(rootCtx(), "gh")
		require.NoError(t, err)
		return spec.Config.Get("refresh_token")
	}

	rec := &assertionAudit{ok: true}
	c, exchanges := setup(t, rec)
	resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/"+connectPath, connect)
	require.NoError(t, resp.Err)
	entries := rec.recorded()
	require.Len(t, entries, 1)
	own := rec.requestEntry(t, connectPath)
	assert.Same(t, own.Request, entries[0].Request, "the callback's own request")
	assert.Equal(t, "gh", entries[0].Assertion.SpecName)
	assert.Equal(t, "idp", entries[0].Assertion.SourceName)
	assert.EqualValues(t, 1, exchanges.Load())
	assert.Equal(t, "rt-sealed", refreshToken(t, c))

	t.Run("no device took it", func(t *testing.T) {
		rec := &assertionAudit{ok: true, err: errors.New("device down")}
		c, exchanges := setup(t, rec)
		resp := roleHTTP(t, c, asRoot, http.MethodPost, "/v1/"+connectPath, connect)
		require.Error(t, resp.Err)
		assert.Equal(t, http.StatusInternalServerError, logical.GetErrorCode(resp.Err))
		assert.Len(t, rec.recorded(), 1)
		assert.Zero(t, exchanges.Load(), "the token endpoint received a code with an unrecorded assertion")
		assert.Empty(t, refreshToken(t, c), "the spec was connected")
	})
}
