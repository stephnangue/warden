package drivers

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestRSAKey generates a PEM-encoded RSA private key for testing
func generateTestRSAKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyBytes := x509.MarshalPKCS1PrivateKey(key)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: keyBytes,
	}
	return string(pem.EncodeToMemory(pemBlock))
}

func TestGitHubDriverFactory_Type(t *testing.T) {
	factory := &GitHubDriverFactory{}
	assert.Equal(t, credential.SourceTypeGitHub, factory.Type())
}

func TestGitHubDriverFactory_SensitiveConfigFields(t *testing.T) {
	factory := &GitHubDriverFactory{}
	assert.Empty(t, factory.SensitiveConfigFields(), "no secret is stored on the source, and ca_data is public")
}

func TestGitHubDriverFactory_ValidateConfig(t *testing.T) {
	factory := &GitHubDriverFactory{}

	tests := []struct {
		name    string
		config  credential.Config
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid default github_url",
			config:  credential.NewConfig(map[string]string{}),
			wantErr: false,
		},
		{
			name:    "valid explicit github_url",
			config:  credential.NewConfig(map[string]string{"github_url": "https://api.github.com"}),
			wantErr: false,
		},
		{
			name:    "valid GHE URL",
			config:  credential.NewConfig(map[string]string{"github_url": "https://github.example.com/api/v3"}),
			wantErr: false,
		},
		{
			name:    "invalid github_url scheme",
			config:  credential.NewConfig(map[string]string{"github_url": "http://api.github.com"}),
			wantErr: true,
			errMsg:  "must use https://",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := factory.ValidateConfig(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGitHubDriverFactory_Create(t *testing.T) {
	factory := &GitHubDriverFactory{}
	log, _ := logger.NewGatedLogger(nil, logger.GatedWriterConfig{})
	config := credential.NewConfig(map[string]string{
		"github_url": "https://api.github.com",
	})
	driver, err := factory.Create(config, log)
	require.NoError(t, err)
	assert.NotNil(t, driver)
	assert.Equal(t, credential.SourceTypeGitHub, driver.Type())
	assert.Nil(t, driver.(*GitHubDriver).gate, "Create builds a driver that signs nothing")

	// The registry builds it with a gate, which every App JWT it signs goes through.
	gate := testGate(&gateRecorder{})
	gated, err := factory.CreateWithGate(context.Background(), config, log, gate)
	require.NoError(t, err)
	assert.Same(t, gate, gated.(*GitHubDriver).gate)
}

func TestGitHubDriver_Type(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	assert.Equal(t, credential.SourceTypeGitHub, driver.Type())
}

func TestGitHubDriver_Cleanup(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{}),
		},
		httpClient: &http.Client{},
	}
	err := driver.Cleanup(context.Background())
	assert.NoError(t, err)
}

func TestGitHubDriver_Revoke_NoOp(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	// GitHub tokens expire naturally - revoke is a no-op
	err := driver.Revoke(context.Background(), "any-lease-id")
	assert.NoError(t, err)

	err = driver.Revoke(context.Background(), "")
	assert.NoError(t, err)
}

func TestGitHubDriver_NotRotatable(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	// GitHubDriver should not implement Rotatable
	var sd credential.SourceDriver = driver
	_, ok := sd.(credential.Rotatable)
	assert.False(t, ok, "GitHubDriver should not implement credential.Rotatable")
}

func TestGitHubDriver_MintPATCredential(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"}),
		},
		appTokens: make(map[string]*appTokenCache),
	}

	spec := &credential.CredSpec{
		Name: "test-pat",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "pat",
			"token":       "ghp_test123",
		}),
	}

	rawData, _, ttl, leaseID, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghp_test123", rawData["token"])
	assert.Equal(t, time.Duration(0), ttl)
	assert.Equal(t, "", leaseID)
}

func TestGitHubDriver_MintPATCredential_EmptyToken(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"}),
		},
		appTokens: make(map[string]*appTokenCache),
	}

	spec := &credential.CredSpec{
		Name: "test-pat",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "pat",
			"token":       "",
		}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no GitHub PAT configured")
}

func TestGitHubDriver_MintCredential_FailsClosedWhenChained(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"})},
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
	spec := &credential.CredSpec{
		Name: "chained",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":               "pat",
			credential.ConfigSecretSpec: "gh-secret",
		}),
	}
	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "secret_spec")
}

func TestGitHubDriver_MintFromSecret_PAT(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"})},
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
	spec := &credential.CredSpec{
		Name:   "chained-pat",
		Type:   credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{"mint_method": "pat", credential.ConfigSecretSpec: "gh-secret"}),
	}
	material := credential.SecretMaterial{Data: map[string]string{"token": "ghp_fetched"}, Field: "token"}

	rawData, _, ttl, leaseID, err := driver.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "ghp_fetched", rawData["token"])
	assert.Equal(t, time.Duration(0), ttl)
	assert.Equal(t, "", leaseID)
}

// A resolved secret_field that is empty/absent must fail loudly rather than silently
// falling back to the conventional key name (which would mask the misconfiguration).
func TestGitHubDriver_MintFromSecret_MisconfiguredFieldFailsClosed(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"})},
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
	spec := &credential.CredSpec{
		Name:   "chained-pat",
		Type:   credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{"mint_method": "pat", credential.ConfigSecretSpec: "gh-secret"}),
	}
	// secret_field points at "wrong", but the payload carries the token under the
	// conventional "token" key. The old fallback would have used it silently.
	material := credential.SecretMaterial{Data: map[string]string{"token": "ghp_fetched"}, Field: "wrong"}

	_, _, _, _, err := driver.MintFromSecret(context.Background(), spec, material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wrong")
}

func TestGitHubDriver_MintFromSecret_App(t *testing.T) {
	testKey := generateTestRSAKey(t)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Contains(t, r.URL.Path, "/app/installations/67890/access_tokens")
		assert.Contains(t, r.Header.Get("Authorization"), "Bearer ")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_from_fetched_key",
			"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": server.URL})},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
	// App identifiers inline (non-secret); private key comes from fetched material.
	spec := &credential.CredSpec{
		Name: "chained-app",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":               "app",
			"app_id":                    "12345",
			"installation_id":           "67890",
			credential.ConfigSecretSpec: "gh-secret",
		}),
	}
	material := credential.SecretMaterial{Data: map[string]string{"private_key": testKey}, Field: "private_key"}

	rawData, _, ttl, _, err := driver.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "ghs_from_fetched_key", rawData["token"])
	assert.True(t, ttl > 0)
}

func TestGitHubDriver_MintCredential_UnsupportedMintMethod(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"}),
		},
		appTokens: make(map[string]*appTokenCache),
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "unknown",
		}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mint_method")
}

// A spec persisted before the auth_method -> mint_method rename skips create-time
// validation on load, so the mint paths themselves must reject the legacy key with
// a migration message rather than defaulting to "app" and failing obscurely.
func TestGitHubDriver_MintPaths_RejectLegacyAuthMethod(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com"})},
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
	spec := &credential.CredSpec{
		Name:   "legacy",
		Type:   credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{"auth_method": "pat", "token": "ghp_legacy"}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth_method' is no longer supported")

	_, _, _, _, err = driver.MintFromSecret(context.Background(), spec,
		credential.SecretMaterial{Data: map[string]string{"token": "ghp_x"}, Field: "token"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth_method' is no longer supported")

	require.ErrorContains(t, driver.VerifySpec(context.Background(), spec), "auth_method' is no longer supported")
}

// VerifySpec dispatches on mint_method: pat verifies with GET /user; app is a no-op
// (verified by the trial mint in ValidateSpec).
func TestGitHubDriver_VerifySpec_Dispatch(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Equal(t, "/user", r.URL.Path)
		assert.Equal(t, "token ghp_verify", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{"login": "octocat"})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": server.URL})},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	// pat mode → hits GET /user
	patSpec := &credential.CredSpec{Name: "v-pat", Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{"mint_method": "pat", "token": "ghp_verify"})}
	require.NoError(t, driver.VerifySpec(context.Background(), patSpec))
	assert.Equal(t, 1, calls, "pat mode verifies via GET /user")

	// app mode → no-op, no API call
	appSpec := &credential.CredSpec{Name: "v-app", Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{"mint_method": "app", "app_id": "1", "installation_id": "2"})}
	require.NoError(t, driver.VerifySpec(context.Background(), appSpec))
	assert.Equal(t, 1, calls, "app mode makes no verification call")
}

func TestGitHubDriver_MintAppCredential(t *testing.T) {
	testKey := generateTestRSAKey(t)

	// Mock server to return installation token
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Contains(t, r.URL.Path, "/app/installations/67890/access_tokens")
		assert.Contains(t, r.Header.Get("Authorization"), "Bearer ")
		assert.Equal(t, "application/vnd.github+json", r.Header.Get("Accept"))

		expiresAt := time.Now().Add(1 * time.Hour).Format(time.RFC3339)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_installation_token_123",
			"expires_at": expiresAt,
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": server.URL}),
		},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	spec := &credential.CredSpec{
		Name: "test-app",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "67890",
		}),
	}

	rawData, _, ttl, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_installation_token_123", rawData["token"])
	assert.NotEmpty(t, rawData["expires_at"])
	assert.True(t, ttl > 0, "TTL should be positive for installation tokens")
}

func TestGitHubDriver_MintAppCredential_Cached(t *testing.T) {
	testKey := generateTestRSAKey(t)

	callCount := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		expiresAt := time.Now().Add(1 * time.Hour).Format(time.RFC3339)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_cached_token",
			"expires_at": expiresAt,
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": server.URL}),
		},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	spec := &credential.CredSpec{
		Name: "test-app",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "67890",
		}),
	}

	// First call mints
	rawData1, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_cached_token", rawData1["token"])
	assert.Equal(t, 1, callCount)

	// Second call should use cache (no additional HTTP call)
	rawData2, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_cached_token", rawData2["token"])
	assert.Equal(t, 1, callCount, "should use cached token, not call API again")
}

func TestGitHubDriver_MintAppCredential_PerSpecCache(t *testing.T) {
	testKey := generateTestRSAKey(t)

	callCount := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		expiresAt := time.Now().Add(1 * time.Hour).Format(time.RFC3339)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_token_" + r.URL.Path,
			"expires_at": expiresAt,
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": server.URL}),
		},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	specA := &credential.CredSpec{
		Name: "spec-a",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "111",
		}),
	}
	specB := &credential.CredSpec{
		Name: "spec-b",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "222",
		}),
	}

	// Mint for spec A
	_, _, _, _, err := driver.MintCredential(context.Background(), specA)
	require.NoError(t, err)
	assert.Equal(t, 1, callCount)

	// Mint for spec B — should call API again (different spec)
	_, _, _, _, err = driver.MintCredential(context.Background(), specB)
	require.NoError(t, err)
	assert.Equal(t, 2, callCount, "different specs should not share cache")

	// Mint for spec A again — should use cache
	_, _, _, _, err = driver.MintCredential(context.Background(), specA)
	require.NoError(t, err)
	assert.Equal(t, 2, callCount, "same spec should use cached token")
}

func TestGitHubDriver_MintInstallationToken_APIError(t *testing.T) {
	testKey := generateTestRSAKey(t)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"Bad credentials"}`))
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": server.URL}),
		},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	spec := &credential.CredSpec{
		Name: "test-app",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "67890",
		}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to mint installation token")
}

func TestGitHubDriver_MintInstallationToken_EmptyToken(t *testing.T) {
	testKey := generateTestRSAKey(t)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "",
			"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": server.URL}),
		},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	spec := &credential.CredSpec{
		Name: "test-app",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":     "app",
			"app_id":          "12345",
			"private_key":     testKey,
			"installation_id": "67890",
		}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty token")
}

func TestGitHubDriver_GetGitHubURL(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{"github_url": "https://api.github.com/"}),
		},
	}
	// getGitHubURL trims trailing slash
	assert.Equal(t, "https://api.github.com", driver.getGitHubURL())
}

func TestGitHubDriver_GetGitHubURL_Default(t *testing.T) {
	driver := &GitHubDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitHub,
			Config: credential.NewConfig(map[string]string{}),
		},
	}
	assert.Equal(t, "https://api.github.com", driver.getGitHubURL())
}

func TestParseRSAPrivateKey_PKCS1(t *testing.T) {
	pemKey := generateTestRSAKey(t) // PKCS1 format
	key, err := parseRSAPrivateKey(pemKey)
	require.NoError(t, err)
	assert.NotNil(t, key)
}

func TestParseRSAPrivateKey_PKCS8(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyBytes, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)

	pemBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyBytes,
	}
	pemKey := string(pem.EncodeToMemory(pemBlock))

	key, err := parseRSAPrivateKey(pemKey)
	require.NoError(t, err)
	assert.NotNil(t, key)
}

func TestParseRSAPrivateKey_Invalid(t *testing.T) {
	_, err := parseRSAPrivateKey("not-a-pem")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no PEM block found")
}

func TestValidateGitHubURL(t *testing.T) {
	tests := []struct {
		url     string
		wantErr bool
		errMsg  string
	}{
		{"https://api.github.com", false, ""},
		{"https://github.example.com/api/v3", false, ""},
		{"http://api.github.com", true, "must use https://"},
		{"ftp://api.github.com", true, "must use https://"},
		{"https://", true, "must include a host"},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			err := validateGitHubURL(tt.url, false)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateGitHubURL_TLSSkipVerify(t *testing.T) {
	// HTTP allowed when tlsSkipVerify is true
	require.NoError(t, validateGitHubURL("http://github.local", true))
	// HTTPS still works
	require.NoError(t, validateGitHubURL("https://github.local", true))
	// FTP still rejected
	require.Error(t, validateGitHubURL("ftp://github.local", true))
}

func TestGenerateAppJWT(t *testing.T) {
	testKey := generateTestRSAKey(t)
	key, err := parseRSAPrivateKey(testKey)
	require.NoError(t, err)

	rec := &gateRecorder{}
	jwt, err := generateAppJWT(context.Background(), testGate(rec), key, "12345")
	require.NoError(t, err)
	assert.NotEmpty(t, jwt)

	// JWT should have 3 parts separated by dots
	parts := splitJWT(jwt)
	require.Len(t, parts, 3)

	// GitHub expects exactly alg and typ: no kid, nothing else.
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var hdr map[string]string
	require.NoError(t, json.Unmarshal(headerJSON, &hdr))
	assert.Equal(t, map[string]string{"alg": "RS256", "typ": "JWT"}, hdr)

	// Its entry describes it as signed: a client assertion, by a key Warden
	// holds, with no jti added for the entry's sake.
	entries := rec.recorded()
	require.Len(t, entries, 1)
	a := entries[0]
	assert.Equal(t, credential.AssertionKindClient, a.Kind)
	assert.Equal(t, credential.SignerRef{Backend: credential.SignerLocal}, a.Signer)
	assert.Equal(t, "RS256", a.Alg)
	assert.Equal(t, "JWT", a.Typ)
	assert.Empty(t, a.Kid)
	assert.Empty(t, a.SubOf, "the App's own id repeats no field of the request")
	assert.Equal(t, "test-source", a.SourceName)
	assert.Equal(t, jwt, opaque.Reveal(a.JWT))
	claims := opaque.Reveal(a.Claims)
	assert.Equal(t, "12345", claims["iss"])
	assert.NotContains(t, claims, "jti")
}

func TestGenerateAppJWT_NilKey(t *testing.T) {
	rec := &gateRecorder{}
	_, err := generateAppJWT(context.Background(), testGate(rec), nil, "12345")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "private key not configured")
	assert.Empty(t, rec.recorded(), "nothing was signed")
}

// TestGenerateAppJWT_NotRecorded: an App JWT no audit device took is not handed
// out, nor is one signed by a driver built without a gate.
func TestGenerateAppJWT_NotRecorded(t *testing.T) {
	key, err := parseRSAPrivateKey(generateTestRSAKey(t))
	require.NoError(t, err)

	rec := &gateRecorder{}
	rec.refuse(errors.New("audit down"))
	ctx := credential.WithAssertionOrigin(context.Background(), &mintFor{"req-1"})
	jwt, err := generateAppJWT(ctx, testGate(rec), key, "12345")
	require.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	assert.Empty(t, jwt)

	jwt, err = generateAppJWT(ctx, nil, key, "12345")
	require.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	assert.Empty(t, jwt)
}

func TestValidatePEMBlock(t *testing.T) {
	testKey := generateTestRSAKey(t)
	assert.NoError(t, ValidatePEMBlock(testKey))
	assert.Error(t, ValidatePEMBlock("not-a-pem"))
}

// splitJWT splits a JWT string into its parts
func splitJWT(token string) []string {
	parts := []string{}
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

// --- app installation token cache keying ---

// assertionSignedBy reports whether the App JWT was signed with keyPEM. The
// stand-in API never sees the private key itself, only what it signed, so this is
// how a test tells which caller's key actually reached GitHub.
func assertionSignedBy(t *testing.T, assertion, keyPEM string) bool {
	t.Helper()

	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}

	key, err := parseRSAPrivateKey(keyPEM)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig) == nil
}

// newCachingGitHubDriver builds a driver against a stand-in API that maps each
// signing key to its own installation token, so a test can tell which key a
// returned token was minted from. keyForToken is consulted per request.
func newCachingGitHubDriver(t *testing.T, tokenFor func(jwtAssertion string) (string, int)) (*GitHubDriver, *int) {
	t.Helper()

	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		token, status := tokenFor(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if status != http.StatusCreated {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      token,
			"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
		})
	}))
	t.Cleanup(server.Close)

	return &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": server.URL})},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}, &calls
}

func githubAppSpec(name string) *credential.CredSpec {
	return &credential.CredSpec{
		Name: name,
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":               "app",
			"app_id":                    "12345",
			"installation_id":           "67890",
			credential.ConfigSecretSpec: "gh-key",
		}),
	}
}

// TestGitHubDriver_AppTokenCacheIsKeyedByKey is the crux: two callers of the same
// spec whose chained private key resolves differently must each mint with their own
// key. Keyed by spec name, the second is served the first's token and its key is
// never exercised at all.
func TestGitHubDriver_AppTokenCacheIsKeyedByKey(t *testing.T) {
	keyA := generateTestRSAKey(t)
	keyB := generateTestRSAKey(t)

	// The stand-in cannot see the key, only the assertion signed with it, so it
	// distinguishes callers by which key verifies the JWT signature.
	driver, calls := newCachingGitHubDriver(t, func(assertion string) (string, int) {
		switch {
		case assertionSignedBy(t, assertion, keyA):
			return "ghs_from_key_a", http.StatusCreated
		case assertionSignedBy(t, assertion, keyB):
			return "ghs_from_key_b", http.StatusCreated
		default:
			return "", http.StatusUnauthorized
		}
	})

	spec := githubAppSpec("shared-spec")
	mintWith := func(keyPEM string) map[string]interface{} {
		rawData, _, _, _, err := driver.MintFromSecret(context.Background(), spec,
			credential.SecretMaterial{Data: map[string]string{"private_key": keyPEM}, Field: "private_key"})
		require.NoError(t, err)
		return rawData
	}

	assert.Equal(t, "ghs_from_key_a", mintWith(keyA)["token"])

	// Same key again must be served from cache.
	assert.Equal(t, "ghs_from_key_a", mintWith(keyA)["token"])
	assert.Equal(t, 1, *calls, "a repeated key must reuse the cached token")

	// A different key must mint its own token, not inherit the first caller's.
	assert.Equal(t, "ghs_from_key_b", mintWith(keyB)["token"])
	assert.Equal(t, 2, *calls, "a different key must mint its own token")
}

// TestGitHubDriver_AppTokenCacheFollowsSpecConfig covers the direct path: a spec
// edited to point at another installation must not keep serving the old one's
// token. A spec update does not rebuild the driver, so nothing else would notice.
func TestGitHubDriver_AppTokenCacheFollowsSpecConfig(t *testing.T) {
	key := generateTestRSAKey(t)

	var lastInstallation string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastInstallation = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/app/installations/"), "/access_tokens")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_for_installation_" + lastInstallation,
			"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer server.Close()

	driver := &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": server.URL})},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}

	spec := &credential.CredSpec{
		Name: "edited-spec",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "app", "app_id": "12345",
			"installation_id": "111", "private_key": key,
		}),
	}
	rawData, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_for_installation_111", rawData["token"])

	spec.Config = spec.Config.With("installation_id", "222")
	rawData, _, _, _, err = driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_for_installation_222", rawData["token"],
		"a spec repointed at another installation must not be served the old one's token")
}

// TestGitHubDriver_ChainedKeyRejectionIsRetryable pins the marking that lets the
// minting layer evict a stale chained key and retry. Without it a key rotated where
// it is held fails every request under the spec until the entry ages out.
func TestGitHubDriver_ChainedKeyRejectionIsRetryable(t *testing.T) {
	driver, _ := newCachingGitHubDriver(t, func(string) (string, int) {
		return "", http.StatusUnauthorized
	})

	_, _, _, _, err := driver.MintFromSecret(context.Background(), githubAppSpec("chained-spec"),
		credential.SecretMaterial{Data: map[string]string{"private_key": generateTestRSAKey(t)}, Field: "private_key"})
	require.Error(t, err)
	assert.ErrorIs(t, err, credential.ErrChainedSecretRejected)
}

// An inline key has no fresher copy to fetch, so marking its refusal would buy a
// retry of the identical credentials.
func TestGitHubDriver_InlineKeyRejectionIsNotRetryable(t *testing.T) {
	driver, _ := newCachingGitHubDriver(t, func(string) (string, int) {
		return "", http.StatusUnauthorized
	})

	spec := &credential.CredSpec{
		Name: "inline-spec",
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "app", "app_id": "12345",
			"installation_id": "67890", "private_key": generateTestRSAKey(t),
		}),
	}
	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.NotErrorIs(t, err, credential.ErrChainedSecretRejected)
}

func TestGitHubAppTokenCacheKey(t *testing.T) {
	base := appTokenCacheKey("a", "i", "k", "", "")
	assert.Equal(t, base, appTokenCacheKey("a", "i", "k", "", ""))
	assert.NotEqual(t, base, appTokenCacheKey("a", "i", "k2", "", ""))
	assert.NotEqual(t, base, appTokenCacheKey("a", "i2", "k", "", ""))
	assert.NotEqual(t, base, appTokenCacheKey("a2", "i", "k", "", ""))
	// A scope, either part of it, is a different token.
	assert.NotEqual(t, base, appTokenCacheKey("a", "i", "k", "backend", ""))
	assert.NotEqual(t, base, appTokenCacheKey("a", "i", "k", "", "contents:read"))
	// Fields that would collide under plain concatenation must not.
	assert.NotEqual(t, appTokenCacheKey("ab", "c", "d", "", ""), appTokenCacheKey("a", "bc", "d", "", ""))
	assert.NotEqual(t, appTokenCacheKey("a", "i", "k", "backend", ""), appTokenCacheKey("a", "i", "k", "", "backend"))
	assert.NotEqual(t, appTokenCacheKey("a", "i", "k", "ab", "c"), appTokenCacheKey("a", "i", "k", "a", "bc"))

	assert.NotContains(t, appTokenCacheKey("app", "inst", "SECRETKEY", "", ""), "SECRETKEY",
		"the private key must not sit in a map key")
}

// --- app installation token scoping ---

func scopedAppSpec(name, keyPEM string, scope map[string]string) *credential.CredSpec {
	spec := inlineAppSpec(name, "67890", keyPEM)
	for k, v := range scope {
		spec.Config = spec.Config.With(k, v)
	}
	return spec
}

func TestGitHubDriver_MintAppCredential_SendsScope(t *testing.T) {
	key := generateTestRSAKey(t)
	var gotContentType string
	var gotBody struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		writeInstallationToken(w, "ghs_scoped")
	})

	spec := scopedAppSpec("scoped", key, map[string]string{
		"repositories": " frontend, backend ,frontend,",
		"permissions":  "pull_requests:write, contents:read",
	})
	rawData, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_scoped", rawData["token"])

	assert.Equal(t, "application/json", gotContentType)
	assert.Equal(t, []string{"backend", "frontend"}, gotBody.Repositories, "repositories are trimmed, deduplicated and sorted")
	assert.Equal(t, map[string]string{"contents": "read", "pull_requests": "write"}, gotBody.Permissions)
}

// Only permissions set: the body must not carry an empty repositories list, which
// GitHub could read as "no repositories".
func TestGitHubDriver_MintAppCredential_PermissionsOnlyOmitsRepositories(t *testing.T) {
	key := generateTestRSAKey(t)
	var gotBody map[string]json.RawMessage
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		writeInstallationToken(w, "ghs_perms_only")
	})

	_, _, _, _, err := driver.MintCredential(context.Background(),
		scopedAppSpec("perms-only", key, map[string]string{"permissions": "contents:read"}))
	require.NoError(t, err)
	assert.NotContains(t, gotBody, "repositories")
	assert.Contains(t, gotBody, "permissions")
}

func TestGitHubDriver_MintAppCredential_UnscopedSendsNoBody(t *testing.T) {
	key := generateTestRSAKey(t)
	var gotBody []byte
	var gotContentType string
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		writeInstallationToken(w, "ghs_unscoped")
	})

	_, _, _, _, err := driver.MintCredential(context.Background(), inlineAppSpec("unscoped", "67890", key))
	require.NoError(t, err)
	assert.Empty(t, gotBody, "an unscoped spec must keep sending no body")
	assert.Empty(t, gotContentType)
}

// The crux of keying the cache on scope: a narrow spec must never be served the
// token minted for a broader one on the same installation, whichever mints first.
func TestGitHubDriver_AppTokenCacheIsKeyedByScope(t *testing.T) {
	key := generateTestRSAKey(t)
	broad := inlineAppSpec("broad", "67890", key)
	backend := scopedAppSpec("backend", key, map[string]string{"repositories": "backend"})
	frontend := scopedAppSpec("frontend", key, map[string]string{"repositories": "frontend"})

	// newDriver answers each request with a token named after the scope it asked
	// for, so a test can tell which scope a returned token was minted for.
	newDriver := func(t *testing.T) (func(*credential.CredSpec) interface{}, *atomic.Int32) {
		var calls atomic.Int32
		driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var body struct {
				Repositories []string `json:"repositories"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Repositories) == 0 {
				writeInstallationToken(w, "ghs_whole_installation")
				return
			}
			writeInstallationToken(w, "ghs_only_"+strings.Join(body.Repositories, "_"))
		})
		return func(spec *credential.CredSpec) interface{} {
			rawData, _, _, _, err := driver.MintCredential(context.Background(), spec)
			require.NoError(t, err)
			return rawData["token"]
		}, &calls
	}

	t.Run("broad first", func(t *testing.T) {
		mint, calls := newDriver(t)
		assert.Equal(t, "ghs_whole_installation", mint(broad))
		assert.Equal(t, "ghs_only_backend", mint(backend), "a scoped spec must not inherit the broad token")
		assert.Equal(t, "ghs_only_frontend", mint(frontend), "different scopes must not share a token")
		assert.Equal(t, int32(3), calls.Load())

		// Each is now cached under its own scope.
		assert.Equal(t, "ghs_only_backend", mint(backend))
		assert.Equal(t, "ghs_whole_installation", mint(broad))
		assert.Equal(t, int32(3), calls.Load(), "a repeated scope must reuse its cached token")
	})

	t.Run("narrow first", func(t *testing.T) {
		mint, calls := newDriver(t)
		assert.Equal(t, "ghs_only_backend", mint(backend))
		assert.Equal(t, "ghs_whole_installation", mint(broad), "an unscoped spec must not inherit a narrow token")
		assert.Equal(t, "ghs_only_backend", mint(backend), "and the narrow spec must keep its own")
		assert.Equal(t, int32(2), calls.Load())
	})
}

func TestGitHubDriver_MintAppCredential_Scope422(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"The permissions requested are not granted to this installation."}`))
	})
	spec := scopedAppSpec("too-broad", key, map[string]string{"permissions": "administration:write"})

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "if repositories/permissions ask for more than the App was granted")
	assert.Contains(t, err.Error(), "The permissions requested are not granted")
	var statusErr *httputil.StatusError
	require.ErrorAs(t, err, &statusErr)
	assert.Equal(t, http.StatusUnprocessableEntity, statusErr.Status)

	// The chained path must not mark a 422 as a stale key worth re-fetching.
	chainedSpec := githubAppSpec("too-broad-chained")
	chainedSpec.Config = chainedSpec.Config.With("permissions", "administration:write")
	_, _, _, _, err = driver.MintFromSecret(context.Background(), chainedSpec,
		credential.SecretMaterial{Data: map[string]string{"private_key": key}, Field: "private_key"})
	require.Error(t, err)
	assert.NotErrorIs(t, err, credential.ErrChainedSecretRejected)

	// Not cached: the next attempt asks GitHub again.
	_, _, _, _, err = driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Equal(t, int32(3), calls.Load())
}

// Stored specs skip create-time validation, so the driver must refuse what
// ValidateConfig would have, before any request leaves.
func TestGitHubDriver_RefusesUnvalidatedScope(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeInstallationToken(w, "ghs_should_not_mint")
	})
	material := credential.SecretMaterial{Data: map[string]string{"private_key": key}, Field: "private_key"}

	tests := []struct {
		name    string
		config  map[string]string
		wantErr string
	}{
		{"legacy repository", map[string]string{"repository": "acme/backend"}, "'repository' is no longer supported"},
		{"unparseable permissions", map[string]string{"permissions": "contents"}, "must be name:level"},
		{"bad level", map[string]string{"permissions": "contents:owner"}, "level must be read, write or admin"},
		{"owner in repository name", map[string]string{"repositories": "acme/backend"}, "must be a bare repository name"},
		{"scope on a pat", map[string]string{"mint_method": "pat", "token": "ghp_x", "repositories": "backend"}, "apply only to mint_method=app"},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/direct", func(t *testing.T) {
			spec := scopedAppSpec("stored", key, tt.config)
			_, _, _, _, err := driver.MintCredential(context.Background(), spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
		t.Run(tt.name+"/chained", func(t *testing.T) {
			spec := githubAppSpec("stored-chained")
			for k, v := range tt.config {
				if k == "token" {
					continue // a chained PAT is fetched, not stored inline
				}
				spec.Config = spec.Config.With(k, v)
			}
			_, _, _, _, err := driver.MintFromSecret(context.Background(), spec, material)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
	assert.Equal(t, int32(0), calls.Load(), "a refused scope must never reach GitHub")
}

// --- app installation token mint concurrency ---

// newGitHubDriverWithHandler builds a driver against a stand-in API served by h.
// Unlike newCachingGitHubDriver it leaves call counting to the handler, so a test
// driving concurrent mints can count safely.
func newGitHubDriverWithHandler(t *testing.T, h http.HandlerFunc) *GitHubDriver {
	t.Helper()
	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)
	return &GitHubDriver{
		credSource: &credential.CredSource{Type: credential.SourceTypeGitHub, Config: credential.NewConfig(map[string]string{"github_url": server.URL})},
		httpClient: server.Client(),
		appTokens:  make(map[string]*appTokenCache),
		gate:       testGate(&gateRecorder{}),
	}
}

func writeInstallationToken(w http.ResponseWriter, token string) {
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"token":      token,
		"expires_at": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
	})
}

func inlineAppSpec(name, installationID, keyPEM string) *credential.CredSpec {
	return &credential.CredSpec{
		Name: name,
		Type: credential.TypeGitHubToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "app", "app_id": "12345",
			"installation_id": installationID, "private_key": keyPEM,
		}),
	}
}

// newGate returns a channel stand-in handlers block on and the func that opens it.
// Opening is idempotent; register it with t.Cleanup after the driver is built so it
// runs before the server's Close, which otherwise waits forever on a handler a
// failed test never released.
func newGate() (<-chan struct{}, func()) {
	ch := make(chan struct{})
	return ch, sync.OnceFunc(func() { close(ch) })
}

// waitFor fails the test if ch does not deliver within d.
func waitFor[T any](t *testing.T, ch <-chan T, d time.Duration, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(d):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// The credential manager caches per caller, so N agents on one spec reach the
// driver as N misses. They must cost one installation token, not N. This guards
// the outcome, not the mechanism: a driver that serializes every mint behind one
// lock passes too. DistinctKeysRunInParallel is what rules that driver out.
//
// They cost one App JWT too, and every caller, whether it joined the mint or was
// served the token it cached, names that JWT.
func TestGitHubDriver_AppMint_CoalescesConcurrentMisses(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	arrived := make(chan struct{}, 1)
	release, openGate := newGate()
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
		writeInstallationToken(w, "ghs_shared")
	})
	t.Cleanup(openGate)
	rec := &gateRecorder{}
	driver.gate = testGate(rec)

	spec := inlineAppSpec("shared", "67890", key)
	type result struct {
		token interface{}
		ids   []string
		err   error
	}
	const n = 16
	results := make(chan result, n)
	for i := 0; i < n; i++ {
		go func() {
			ctx, scope := credential.WithAssertionScope(context.Background(), spec.Name)
			rawData, _, _, _, err := driver.MintCredential(ctx, spec)
			results <- result{rawData["token"], scope.IDs(), err}
		}()
	}

	waitFor(t, arrived, 5*time.Second, "the first mint to reach the API")
	openGate()
	for i := 0; i < n; i++ {
		res := waitFor(t, results, 5*time.Second, "a mint to return")
		require.NoError(t, res.err)
		assert.Equal(t, "ghs_shared", res.token)
		assert.Equal(t, []string{"generated-1"}, res.ids, "every caller names the App JWT that obtained its token")
	}
	assert.Equal(t, int32(1), calls.Load(), "concurrent misses for the same inputs must share one upstream call")
	assert.Len(t, rec.recorded(), 1, "one App JWT for the one upstream call")
}

// Mints for unrelated inputs must not wait on each other. Each request here is
// held until both have arrived, so a driver that serializes mints never sees the
// second one and the test fails on the timeout.
func TestGitHubDriver_AppMint_DistinctKeysRunInParallel(t *testing.T) {
	key := generateTestRSAKey(t)
	arrived := make(chan string, 2)
	release, openGate := newGate()
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		installation := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/app/installations/"), "/access_tokens")
		arrived <- installation
		<-release
		writeInstallationToken(w, "ghs_for_"+installation)
	})
	t.Cleanup(openGate)

	errs := make(chan error, 2)
	for _, installation := range []string{"111", "222"} {
		spec := inlineAppSpec("spec-"+installation, installation, key)
		go func() {
			_, _, _, _, err := driver.MintCredential(context.Background(), spec)
			errs <- err
		}()
	}

	got := map[string]bool{}
	timeout := time.After(5 * time.Second)
	for len(got) < 2 {
		select {
		case installation := <-arrived:
			got[installation] = true
		case <-timeout:
			t.Fatalf("mints for different installations were serialized: only %v reached the API", got)
		}
	}
	openGate()
	for i := 0; i < 2; i++ {
		require.NoError(t, waitFor(t, errs, 5*time.Second, "a mint to return"))
	}
}

// A caller that gives up returns at once, but the mint it started keeps going for
// the others waiting on it: one caller's cancelled request must not fail theirs or
// cost a second installation token.
func TestGitHubDriver_AppMint_CallerCancelDoesNotAbortFlight(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	arrived := make(chan struct{}, 2)
	release, openGate := newGate()
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		arrived <- struct{}{}
		<-release
		writeInstallationToken(w, "ghs_survivor")
	})
	t.Cleanup(openGate)
	spec := inlineAppSpec("shared", "67890", key)

	ctxA, cancelA := context.WithCancel(context.Background())
	errA := make(chan error, 1)
	go func() {
		_, _, _, _, err := driver.MintCredential(ctxA, spec)
		errA <- err
	}()
	waitFor(t, arrived, 5*time.Second, "caller A's mint to reach the API")

	type result struct {
		token interface{}
		err   error
	}
	resB := make(chan result, 1)
	go func() {
		rawData, _, _, _, err := driver.MintCredential(context.Background(), spec)
		resB <- result{rawData["token"], err}
	}()

	cancelA()
	assert.ErrorIs(t, waitFor(t, errA, 5*time.Second, "caller A to return after cancel"), context.Canceled)

	openGate()
	b := waitFor(t, resB, 5*time.Second, "caller B to return")
	require.NoError(t, b.err)
	assert.Equal(t, "ghs_survivor", b.token)
	assert.Equal(t, int32(1), calls.Load(), "caller A's cancel must not abort the shared mint")
}

// chained decides whether a refusal is marked retryable. A chained and an inline
// caller presenting the same key must each get their own classification, so they
// must not share a mint even though they share a cache key.
func TestGitHubDriver_AppMint_ChainedAndInlineDoNotShareErrors(t *testing.T) {
	key := generateTestRSAKey(t)
	arrived := make(chan struct{}, 2)
	release, openGate := newGate()
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
	})
	t.Cleanup(openGate)

	chainedErr := make(chan error, 1)
	inlineErr := make(chan error, 1)
	go func() {
		_, _, _, _, err := driver.MintFromSecret(context.Background(), githubAppSpec("chained"),
			credential.SecretMaterial{Data: map[string]string{"private_key": key}, Field: "private_key"})
		chainedErr <- err
	}()
	go func() {
		_, _, _, _, err := driver.MintCredential(context.Background(), inlineAppSpec("inline", "67890", key))
		inlineErr <- err
	}()

	waitFor(t, arrived, 5*time.Second, "the first mint to reach the API")
	waitFor(t, arrived, 5*time.Second, "the second mint to reach the API (chained and inline must not share a flight)")
	openGate()

	assert.ErrorIs(t, waitFor(t, chainedErr, 5*time.Second, "the chained mint"), credential.ErrChainedSecretRejected)
	err := waitFor(t, inlineErr, 5*time.Second, "the inline mint")
	require.Error(t, err)
	assert.NotErrorIs(t, err, credential.ErrChainedSecretRejected)
}

func TestGitHubDriver_AppMint_ErrorNotCached(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeInstallationToken(w, "ghs_second_try")
	})
	spec := inlineAppSpec("flaky", "67890", key)

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)

	rawData, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "ghs_second_try", rawData["token"])
	assert.Equal(t, int32(2), calls.Load(), "a failed mint must not be cached")
}

// An installation token whose expires_at is already past would carry a lease of
// zero or less: served, it reads as static or as expired at once. The mint fails.
func TestGitHubDriver_AppMint_RefusesATokenAlreadyExpired(t *testing.T) {
	key := generateTestRSAKey(t)
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"token":      "ghs_stale",
			"expires_at": time.Now().Add(-time.Minute).Format(time.RFC3339),
		})
	})

	_, _, _, _, err := driver.MintCredential(context.Background(), inlineAppSpec("stale", "67890", key))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already expired")
}

// --- App JWT audit entries ---

// The App JWT is recorded for the request that started the mint, for its spec
// and source, and is the JWT GitHub received. A later caller served the cached
// token signs nothing and names the JWT that obtained it.
func TestGitHubDriver_CachedAppTokenNamesItsAssertion(t *testing.T) {
	key := generateTestRSAKey(t)
	var mu sync.Mutex
	var sent []string
	driver, calls := newCachingGitHubDriver(t, func(jwt string) (string, int) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, jwt)
		return "ghs_token", http.StatusCreated
	})
	rec := &gateRecorder{}
	driver.gate = testGate(rec)
	spec := inlineAppSpec("app-spec", "67890", key)

	req := &mintFor{"req-1"}
	ctx, first := credential.WithAssertionScope(credential.WithAssertionOrigin(context.Background(), req), spec.Name)
	_, _, _, _, err := driver.MintCredential(ctx, spec)
	require.NoError(t, err)

	entries := rec.recorded()
	require.Len(t, entries, 1)
	assert.Same(t, req, entries[0].Origin)
	assert.Equal(t, "app-spec", entries[0].SpecName)
	assert.Equal(t, "test-source", entries[0].SourceName)
	mu.Lock()
	require.Len(t, sent, 1)
	assert.Equal(t, sent[0], opaque.Reveal(entries[0].JWT), "the JWT GitHub received is the one recorded")
	mu.Unlock()
	assert.Equal(t, []string{"generated-1"}, first.IDs())

	ctx, second := credential.WithAssertionScope(credential.WithAssertionOrigin(context.Background(), &mintFor{"req-2"}), spec.Name)
	_, _, _, _, err = driver.MintCredential(ctx, spec)
	require.NoError(t, err)
	assert.Equal(t, 1, *calls, "served from the cache")
	assert.Len(t, rec.recorded(), 1, "nothing signed for a cached token")
	assert.Equal(t, []string{"generated-1"}, second.IDs(), "the cached token names the JWT that obtained it")
}

// An App JWT no audit device recorded is never sent for a request, and no token
// is cached for it: once a device takes entries again, the next mint signs anew.
func TestGitHubDriver_AppJWTNoDeviceRecordsIsNotSent(t *testing.T) {
	key := generateTestRSAKey(t)
	driver, calls := newCachingGitHubDriver(t, func(string) (string, int) { return "ghs_token", http.StatusCreated })
	rec := &gateRecorder{}
	driver.gate = testGate(rec)
	spec := inlineAppSpec("app-spec", "67890", key)
	ctx := credential.WithAssertionOrigin(context.Background(), &mintFor{"req-1"})

	rec.refuse(errors.New("device down"))
	_, _, _, _, err := driver.MintCredential(ctx, spec)
	require.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	assert.Equal(t, 0, *calls, "GitHub never received the JWT")

	rec.refuse(nil)
	_, _, _, _, err = driver.MintCredential(ctx, spec)
	require.NoError(t, err)
	assert.Equal(t, 1, *calls)
	assert.Len(t, rec.recorded(), 2)
}

// A mint for a request and one with no request never share a flight: the JWT is
// signed for whoever starts the mint, and the other would be served a token its
// own signing did not obtain. Each signs its own, recorded for its own caller.
func TestGitHubDriver_AppMint_RequestAndBackgroundMintApart(t *testing.T) {
	key := generateTestRSAKey(t)
	var calls atomic.Int32
	release, openGate := newGate()
	driver := newGitHubDriverWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
		writeInstallationToken(w, "ghs_token")
	})
	t.Cleanup(openGate)
	rec := &gateRecorder{}
	driver.gate = testGate(rec)
	spec := inlineAppSpec("app-spec", "67890", key)

	req := &mintFor{"req-1"}
	var wg sync.WaitGroup
	for _, ctx := range []context.Context{credential.WithAssertionOrigin(context.Background(), req), backgroundContext()} {
		wg.Add(1)
		go func(ctx context.Context) {
			defer wg.Done()
			_, _, _, _, err := driver.MintCredential(ctx, spec)
			assert.NoError(t, err)
		}(ctx)
	}
	require.Eventually(t, func() bool { return calls.Load() == 2 }, 5*time.Second, 5*time.Millisecond,
		"a request and a rotation shared one mint")
	openGate()
	wg.Wait()

	var forRequest, forRotation int
	for _, e := range rec.recorded() {
		switch {
		case e.Origin == req:
			forRequest++
		case e.Origin == nil && e.Trigger == credential.TriggerRotation:
			forRotation++
		}
	}
	assert.Equal(t, 1, forRequest, "the request's mint")
	assert.Equal(t, 1, forRotation, "the rotation's mint")
}
