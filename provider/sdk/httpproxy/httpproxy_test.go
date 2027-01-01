package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- test helpers ---

type inmemStorage struct {
	mu   sync.RWMutex
	data map[string]*sdklogical.StorageEntry
}

func newInmemStorage() *inmemStorage {
	return &inmemStorage{data: make(map[string]*sdklogical.StorageEntry)}
}

func (s *inmemStorage) List(_ context.Context, prefix string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var keys []string
	for k := range s.data {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			keys = append(keys, k[len(prefix):])
		}
	}
	return keys, nil
}

func (s *inmemStorage) Get(_ context.Context, key string) (*sdklogical.StorageEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data[key], nil
}

func (s *inmemStorage) Put(_ context.Context, entry *sdklogical.StorageEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[entry.Key] = entry
	return nil
}

func (s *inmemStorage) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *inmemStorage) ListPage(_ context.Context, prefix string, _ string, _ int) ([]string, error) {
	return s.List(context.Background(), prefix)
}

func testLogger() *logger.GatedLogger {
	config := &logger.Config{Level: logger.TraceLevel, Format: logger.DefaultFormat}
	gateConfig := logger.GatedWriterConfig{InitialState: logger.GateOpen}
	gl, _ := logger.NewGatedLogger(config, gateConfig)
	return gl
}

func testSpec() *ProviderSpec {
	return &ProviderSpec{
		Name:               "testprovider",
		DefaultURL:         "https://api.test.com",
		URLConfigKey:       "test_url",
		DefaultTimeout:     30 * time.Second,
		ParseStreamBody:    true,
		HelpText:           "Test provider help",
		ExtractCredentials: BearerAPIKeyExtractor,
		NewTransport: func() (*http.Transport, func()) {
			t := NewTransport()
			return t, func() { t.CloseIdleConnections() }
		},
	}
}

func setupBackend(t *testing.T, spec *ProviderSpec) logical.Backend {
	t.Helper()
	factory := NewFactory(spec)
	b, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
	})
	require.NoError(t, err)
	return b
}

func mustNewRequest(t *testing.T, method, target string, headers map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

// --- DefaultTokenExtractor tests ---

func TestDefaultTokenExtractor(t *testing.T) {
	tests := []struct {
		name     string
		headers  map[string]string
		expected string
	}{
		{"X-Warden-Token header", map[string]string{"X-Warden-Token": "warden-token-123"}, "warden-token-123"},
		{"Bearer token", map[string]string{"Authorization": "Bearer my-bearer-token"}, "my-bearer-token"},
		{"X-Warden-Token takes priority", map[string]string{"X-Warden-Token": "warden", "Authorization": "Bearer bearer"}, "warden"},
		{"No token", map[string]string{}, ""},
		{"Lowercase bearer", map[string]string{"Authorization": "bearer my-token"}, "my-token"},
		{"Non-Bearer auth ignored", map[string]string{"Authorization": "Basic abc"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := mustNewRequest(t, "GET", "/", tc.headers)
			agent, user := DefaultTokenExtractor(req, false)
			assert.Equal(t, tc.expected, agent)
			assert.Empty(t, user)
		})
	}
}

// --- Credential extractor tests ---

func TestBearerAPIKeyExtractor(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		headers, err := BearerAPIKeyExtractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "Bearer sk-test", headers["Authorization"])
	})
	t.Run("nil credential", func(t *testing.T) {
		_, err := BearerAPIKeyExtractor(&logical.Request{})
		assert.ErrorContains(t, err, "no credential")
	})
	t.Run("wrong type", func(t *testing.T) {
		_, err := BearerAPIKeyExtractor(&logical.Request{Credential: &credential.Credential{Type: "other"}})
		assert.ErrorContains(t, err, "unsupported credential type")
	})
	t.Run("missing api_key", func(t *testing.T) {
		_, err := BearerAPIKeyExtractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{}},
		})
		assert.ErrorContains(t, err, "missing api_key")
	})
}

func TestHeaderAPIKeyExtractor(t *testing.T) {
	extractor := HeaderAPIKeyExtractor("x-api-key")
	t.Run("valid", func(t *testing.T) {
		headers, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "sk-test", headers["x-api-key"])
	})
	t.Run("nil credential", func(t *testing.T) {
		_, err := extractor(&logical.Request{})
		assert.Error(t, err)
	})
	t.Run("wrong type", func(t *testing.T) {
		_, err := extractor(&logical.Request{Credential: &credential.Credential{Type: "other"}})
		assert.ErrorContains(t, err, "unsupported credential type")
	})
	t.Run("missing api_key", func(t *testing.T) {
		_, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{}},
		})
		assert.ErrorContains(t, err, "missing api_key")
	})
}

func TestTypedTokenExtractor(t *testing.T) {
	extractor := TypedTokenExtractor(credential.TypeGitHubToken, "token", "Authorization", "token ")
	t.Run("nil credential", func(t *testing.T) {
		_, err := extractor(&logical.Request{})
		assert.ErrorContains(t, err, "no credential")
	})
	t.Run("valid", func(t *testing.T) {
		headers, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeGitHubToken, Data: map[string]string{"token": "ghp_abc"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "token ghp_abc", headers["Authorization"])
	})
	t.Run("wrong type", func(t *testing.T) {
		_, err := extractor(&logical.Request{Credential: &credential.Credential{Type: credential.TypeAPIKey}})
		assert.ErrorContains(t, err, "unsupported credential type")
	})
	t.Run("missing field", func(t *testing.T) {
		_, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeGitHubToken, Data: map[string]string{}},
		})
		assert.ErrorContains(t, err, "missing token")
	})
	t.Run("no prefix", func(t *testing.T) {
		ext := TypedTokenExtractor("custom", "key", "X-Key", "")
		headers, err := ext(&logical.Request{
			Credential: &credential.Credential{Type: "custom", Data: map[string]string{"key": "val"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "val", headers["X-Key"])
	})
}

func TestMultiTypeTokenExtractor(t *testing.T) {
	extractor := MultiTypeTokenExtractor(map[string]string{
		credential.TypeGitLabAccessToken: "access_token",
		credential.TypeAPIKey:            "api_key",
	}, "Authorization", "Bearer ")
	for _, tc := range []struct {
		name, header, err string
		cred              *credential.Credential
	}{
		{"nil credential", "", "no credential available", nil},
		{"first type", "Bearer glpat-minted", "", &credential.Credential{Type: credential.TypeGitLabAccessToken, Data: map[string]string{"access_token": "glpat-minted"}}},
		{"second type", "Bearer glpat-stored", "", &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "glpat-stored"}}},
		{"another type's field", "", "missing api_key field", &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"access_token": "glpat"}}},
		{"unlisted type", "", "unsupported credential type: " + credential.TypeGitHubToken, &credential.Credential{Type: credential.TypeGitHubToken, Data: map[string]string{"token": "ghp"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers, err := extractor(&logical.Request{Credential: tc.cred})
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"Authorization": tc.header}, headers)
		})
	}
}

func TestMultiFieldAPIKeyExtractor(t *testing.T) {
	extractor := MultiFieldAPIKeyExtractor(
		map[string]string{"api_key": "X-Api-Key"},
		map[string]string{"org_id": "X-Org"},
	)
	t.Run("all fields", func(t *testing.T) {
		headers, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "key1", "org_id": "org1"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "key1", headers["X-Api-Key"])
		assert.Equal(t, "org1", headers["X-Org"])
	})
	t.Run("optional missing", func(t *testing.T) {
		headers, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "key1"}},
		})
		require.NoError(t, err)
		assert.Equal(t, "key1", headers["X-Api-Key"])
		assert.Empty(t, headers["X-Org"])
		// Omitted rather than emitted empty: an empty header still reaches the
		// upstream as a set value.
		assert.NotContains(t, headers, "X-Org")
	})
	t.Run("required missing", func(t *testing.T) {
		_, err := extractor(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{}},
		})
		assert.ErrorContains(t, err, "missing api_key")
	})
	t.Run("nil credential", func(t *testing.T) {
		_, err := extractor(&logical.Request{})
		assert.ErrorContains(t, err, "no credential")
	})
	t.Run("wrong type", func(t *testing.T) {
		_, err := extractor(&logical.Request{Credential: &credential.Credential{Type: "other"}})
		assert.ErrorContains(t, err, "unsupported credential type")
	})
}

// --- Config tests ---

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		conf    map[string]any
		wantErr string
	}{
		{"empty is valid", map[string]any{}, ""},
		{"valid URL", map[string]any{"api_url": "https://api.example.com"}, ""},
		{"HTTP rejected", map[string]any{"api_url": "http://api.example.com"}, "https://"},
		{"invalid timeout", map[string]any{"timeout": "bad"}, "invalid timeout"},
		{"zero max_body_size", map[string]any{"max_body_size": 0}, "greater than 0"},
		{"negative max_body_size", map[string]any{"max_body_size": -1}, "greater than 0"},
		{"oversized max_body_size", map[string]any{"max_body_size": 200000000}, "100MB"},
		{"valid string timeout", map[string]any{"timeout": "30s"}, ""},
		{"valid int timeout", map[string]any{"timeout": 30}, ""},
		{"valid float timeout", map[string]any{"timeout": 30.0}, ""},
		{"negative float timeout", map[string]any{"timeout": -1.0}, "at least 1s"},
		{"zero int timeout", map[string]any{"timeout": 0}, "at least 1s"},
		{"zero string timeout", map[string]any{"timeout": "0s"}, "greater than 0"},
		{"bad timeout type", map[string]any{"timeout": true}, "duration string"},
		{"auto_auth_path not string", map[string]any{"auto_auth_path": 123}, "must be a string"},
		{"default_role not string", map[string]any{"default_role": 123}, "must be a string"},
		{"max_body_size bad type", map[string]any{"max_body_size": true}, "must be an integer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateConfig(tc.conf, "api_url")
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestValidateURL(t *testing.T) {
	tests := []struct {
		name          string
		addr          string
		tlsSkipVerify bool
		wantErr       bool
	}{
		{"empty is valid", "", false, false},
		{"valid HTTPS", "https://api.example.com", false, false},
		{"HTTP rejected without tls_skip_verify", "http://api.example.com", false, true},
		{"HTTP allowed with tls_skip_verify", "http://api.example.com", true, false},
		{"no scheme", "api.example.com", false, true},
		{"no host", "https://", false, true},
		{"FTP rejected even with tls_skip_verify", "ftp://api.example.com", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := framework.ValidateURL(tc.addr, "api_url", tc.tlsSkipVerify)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestParseConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		c := ParseConfig(map[string]any{}, "api_url", "https://default.com", 30*time.Second)
		assert.Equal(t, "https://default.com", c.ProviderURL)
		assert.Equal(t, framework.DefaultMaxBodySize, c.MaxBodySize)
		assert.Equal(t, 30*time.Second, c.Timeout)
	})
	t.Run("custom values", func(t *testing.T) {
		c := ParseConfig(map[string]any{"api_url": "https://custom.com", "timeout": "60s"}, "api_url", "https://default.com", 30*time.Second)
		assert.Equal(t, "https://custom.com", c.ProviderURL)
		assert.Equal(t, 60*time.Second, c.Timeout)
	})
	t.Run("integer timeout", func(t *testing.T) {
		c := ParseConfig(map[string]any{"timeout": 45}, "u", "https://d.com", 30*time.Second)
		assert.Equal(t, 45*time.Second, c.Timeout)
	})
	t.Run("float timeout", func(t *testing.T) {
		c := ParseConfig(map[string]any{"timeout": 45.0}, "u", "https://d.com", 30*time.Second)
		assert.Equal(t, 45*time.Second, c.Timeout)
	})
	t.Run("auth settings", func(t *testing.T) {
		c := ParseConfig(map[string]any{"auto_auth_path": "auth/jwt/", "default_role": "reader"}, "u", "https://d.com", 30*time.Second)
		assert.Equal(t, "auth/jwt/", c.AutoAuthPath)
		assert.Equal(t, "reader", c.DefaultAuthRole)
	})
}

// --- Transport tests ---

func TestNewTransport(t *testing.T) {
	transport := NewTransport()
	assert.NotNil(t, transport)
	assert.Equal(t, 100, transport.MaxIdleConns)
	assert.Equal(t, 50, transport.MaxIdleConnsPerHost)
	assert.True(t, transport.ForceAttemptHTTP2)
	assert.Equal(t, 90*time.Second, transport.IdleConnTimeout)
	// No header timeout of its own: the mount's timeout bounds the request,
	// and a fixed one would cut a long non-streaming generation short of it.
	assert.Zero(t, transport.ResponseHeaderTimeout)

	tlsTransport, err := NewTransportWithTLS("", true)
	require.NoError(t, err)
	assert.Zero(t, tlsTransport.ResponseHeaderTimeout)
}

func TestShutdownTransport(t *testing.T) {
	transport := NewTransport()
	ShutdownTransport(transport)
}

func TestDefaultNewTransport(t *testing.T) {
	transport, shutdown := DefaultNewTransport()
	assert.NotNil(t, transport)
	assert.NotNil(t, shutdown)
	shutdown()
}

func TestNewFactory_NilNewTransport(t *testing.T) {
	spec := testSpec()
	spec.NewTransport = nil
	b := setupBackend(t, spec)
	assert.NotNil(t, b)
}

// --- NewFactory tests ---

func TestNewFactory(t *testing.T) {
	spec := testSpec()
	b := setupBackend(t, spec)
	assert.Equal(t, "testprovider", b.Type())
	assert.Equal(t, logical.ClassProvider, b.Class())
}

func TestNewFactory_WithConfig(t *testing.T) {
	spec := testSpec()
	factory := NewFactory(spec)
	b, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		Config: map[string]any{
			"test_url":       "https://custom.test.com",
			"timeout":        "60s",
			"auto_auth_path": "auth/jwt/",
			"default_role":   "reader",
		},
	})
	require.NoError(t, err)
	pb := b.(*proxyBackend)
	assert.Equal(t, "https://custom.test.com", pb.providerURL)
	assert.Equal(t, 60*time.Second, pb.Timeout())
}

func TestNewFactory_InvalidConfig(t *testing.T) {
	spec := testSpec()
	factory := NewFactory(spec)
	_, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		Config:      map[string]any{"test_url": "http://insecure.com"},
	})
	assert.ErrorContains(t, err, "https://")
}

func TestNewFactory_ValidateExtraConfig(t *testing.T) {
	spec := testSpec()
	spec.ValidateExtraConfig = func(conf map[string]any) error {
		if _, ok := conf["required_field"]; !ok {
			return assert.AnError
		}
		return nil
	}
	factory := NewFactory(spec)
	_, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		Config:      map[string]any{"test_url": "https://ok.com"},
	})
	assert.Error(t, err)
}

func TestNewFactory_CustomTokenExtractor(t *testing.T) {
	spec := testSpec()
	spec.ExtractToken = func(r *http.Request, userLeg bool) (string, string) {
		return r.Header.Get("X-Custom-Token"), ""
	}
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	assert.NotNil(t, pb.StreamingBackend.Backend.TokenExtractor)
}

func TestNewFactory_OnInitialize(t *testing.T) {
	spec := testSpec()
	spec.OnInitialize = func(config map[string]any, state map[string]any) map[string]any {
		if v, ok := config["extra_field"].(string); ok {
			state["extra_field"] = v
		}
		return state
	}
	factory := NewFactory(spec)
	b, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		Config:      map[string]any{"test_url": "https://ok.com", "extra_field": "hello", "auto_auth_path": "auth/jwt/"},
	})
	require.NoError(t, err)
	pb := b.(*proxyBackend)
	assert.Equal(t, "hello", pb.extraState["extra_field"])
}

// user_auth_role was removed. A mount enabled with it, or a stored config
// that names it, loads and refuses every user credential; a config write
// naming it is refused; any other write stores the config without it.
func TestUserAuthRole_Removed(t *testing.T) {
	ctx := context.Background()
	factory := NewFactory(testSpec())

	enabled, err := factory(ctx, &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		Config: map[string]any{
			"test_url": "https://ok.com", "auto_auth_path": "auth/jwt/",
			"user_auth_path": "auth/user-jwt/", "user_auth_role": "slack-user",
		},
	})
	require.NoError(t, err, "a mount enabled with it still loads")
	assert.ErrorIs(t, enabled.(*proxyBackend).UserAuthRefusal(), framework.ErrUserAuthRoleRemoved)

	storage := newInmemStorage()
	entry, err := sdklogical.StorageEntryJSON("config", map[string]any{
		"test_url": "https://ok.com", "auto_auth_path": "auth/jwt/",
		"user_auth_path": "auth/user-jwt/", "user_auth_role": "slack-user",
	})
	require.NoError(t, err)
	require.NoError(t, storage.Put(ctx, entry))
	b, err := factory(ctx, &logical.BackendConfig{StorageView: storage, Logger: testLogger()})
	require.NoError(t, err)
	pb := b.(*proxyBackend)
	require.NoError(t, pb.Initialize(ctx))
	assert.ErrorIs(t, pb.UserAuthRefusal(), framework.ErrUserAuthRoleRemoved)

	write := func(raw map[string]any) *logical.Response {
		resp, _ := pb.handleConfigWrite(ctx, nil, &framework.FieldData{Raw: raw, Schema: pb.pathConfig().Fields})
		return resp
	}
	resp := write(map[string]any{"user_auth_role": "slack-user"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.EqualError(t, resp.Err, framework.ErrUserAuthRoleRemoved.Error())
	assert.ErrorIs(t, pb.UserAuthRefusal(), framework.ErrUserAuthRoleRemoved, "a refused write changes nothing")

	require.Equal(t, http.StatusOK, write(map[string]any{"timeout": 60}).StatusCode)
	assert.NoError(t, pb.UserAuthRefusal())
	assert.Equal(t, "auth/user-jwt/", pb.GetUserAuthPath())
	stored, err := storage.Get(ctx, "config")
	require.NoError(t, err)
	assert.False(t, framework.StoredUserAuthRole(stored))
}

func TestNewFactory_ShutdownHook(t *testing.T) {
	spec := testSpec()
	var hookCalled bool
	factory := NewFactory(spec)
	_, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: newInmemStorage(),
		Logger:      testLogger(),
		RegisterShutdownHook: func(name string, fn func()) {
			hookCalled = true
			assert.Equal(t, "testprovider-transport", name)
		},
	})
	require.NoError(t, err)
	assert.True(t, hookCalled)
}

// --- Initialize tests ---

func TestInitialize_NoStorage(t *testing.T) {
	spec := testSpec()
	factory := NewFactory(spec)
	b, err := factory(context.Background(), &logical.BackendConfig{
		Logger: testLogger(),
	})
	require.NoError(t, err)
	pb := b.(*proxyBackend)
	pb.StorageView = nil
	assert.NoError(t, pb.Initialize(context.Background()))
}

func TestInitialize_EmptyStorage(t *testing.T) {
	spec := testSpec()
	storage := newInmemStorage()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.StorageView = storage

	require.NoError(t, pb.Initialize(context.Background()))

	// Should have persisted defaults
	entry, err := storage.Get(context.Background(), "config")
	require.NoError(t, err)
	assert.NotNil(t, entry)
}

func TestInitialize_ExistingConfig(t *testing.T) {
	spec := testSpec()
	storage := newInmemStorage()
	entry, _ := sdklogical.StorageEntryJSON("config", map[string]any{
		"test_url":       "https://saved.test.com",
		"max_body_size":  float64(5242880),
		"timeout":        "45s",
		"auto_auth_path": "auth/cert/",
		"default_role":   "admin",
	})
	_ = storage.Put(context.Background(), entry)

	// Create backend with this pre-populated storage
	factory := NewFactory(spec)
	b, err := factory(context.Background(), &logical.BackendConfig{
		StorageView: storage,
		Logger:      testLogger(),
	})
	require.NoError(t, err)
	pb := b.(*proxyBackend)

	require.NoError(t, pb.Initialize(context.Background()))
	assert.Equal(t, "https://saved.test.com", pb.providerURL)
	assert.Equal(t, int64(5242880), pb.MaxBodySize())
	assert.Equal(t, 45*time.Second, pb.Timeout())
	tc := pb.TransparentConfig()
	assert.Equal(t, "auth/cert/", tc.AutoAuthPath)
	assert.Equal(t, "admin", tc.DefaultAuthRole)
}

func TestInitialize_WithExtraState(t *testing.T) {
	spec := testSpec()
	spec.OnInitialize = func(config map[string]any, state map[string]any) map[string]any {
		if v, ok := config["version"].(string); ok {
			state["version"] = v
		}
		return state
	}
	spec.OnConfigRead = func(state map[string]any) map[string]any {
		return map[string]any{"version": state["version"]}
	}

	storage := newInmemStorage()
	entry, _ := sdklogical.StorageEntryJSON("config", map[string]any{
		"test_url": "https://saved.com",
		"timeout":  "30s",
		"version":  "v2",
	})
	_ = storage.Put(context.Background(), entry)

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.StorageView = storage

	require.NoError(t, pb.Initialize(context.Background()))
	assert.Equal(t, "v2", pb.extraState["version"])
}

// OnFirstConfig runs only for a mount with no persisted config, and what it stamps is
// persisted. A mount whose persisted config predates the key keeps it absent.
func TestInitialize_OnFirstConfig(t *testing.T) {
	newSpec := func(calls *int) *ProviderSpec {
		spec := testSpec()
		spec.OnFirstConfig = func(state map[string]any) map[string]any {
			*calls++
			if _, ok := state["feature"]; !ok {
				state["feature"] = true
			}
			return state
		}
		spec.OnInitialize = func(config map[string]any, state map[string]any) map[string]any {
			if v, ok := config["feature"].(bool); ok {
				state["feature"] = v
			}
			return state
		}
		spec.OnConfigRead = func(state map[string]any) map[string]any {
			v, _ := state["feature"].(bool)
			return map[string]any{"feature": v}
		}
		return spec
	}

	t.Run("new mount gets the default and persists it", func(t *testing.T) {
		var calls int
		storage := newInmemStorage()
		pb := setupBackend(t, newSpec(&calls)).(*proxyBackend)
		pb.StorageView = storage

		require.NoError(t, pb.Initialize(context.Background()))
		assert.Equal(t, 1, calls)
		assert.Equal(t, true, pb.extraState["feature"])

		entry, err := storage.Get(context.Background(), "config")
		require.NoError(t, err)
		var persisted map[string]any
		require.NoError(t, entry.DecodeJSON(&persisted))
		assert.Equal(t, true, persisted["feature"])
	})

	t.Run("existing mount without the key stays off", func(t *testing.T) {
		var calls int
		storage := newInmemStorage()
		entry, _ := sdklogical.StorageEntryJSON("config", map[string]any{"test_url": "https://saved.com"})
		require.NoError(t, storage.Put(context.Background(), entry))
		pb := setupBackend(t, newSpec(&calls)).(*proxyBackend)
		pb.StorageView = storage

		require.NoError(t, pb.Initialize(context.Background()))
		assert.Equal(t, 0, calls, "OnFirstConfig must not run for a mount with persisted config")
		_, present := pb.extraState["feature"]
		assert.False(t, present)
	})

	t.Run("mount-time config wins over the default", func(t *testing.T) {
		var calls int
		storage := newInmemStorage()
		b, err := NewFactory(newSpec(&calls))(context.Background(), &logical.BackendConfig{
			StorageView: storage,
			Logger:      testLogger(),
			Config:      map[string]any{"test_url": "https://ok.com", "feature": false},
		})
		require.NoError(t, err)
		pb := b.(*proxyBackend)

		require.NoError(t, pb.Initialize(context.Background()))
		assert.Equal(t, 1, calls)
		assert.Equal(t, false, pb.extraState["feature"])
	})
}

// StreamBodyLimit reports the cap the gateway will enforce for the request, so core
// parses no more than would be forwarded.
func TestStreamBodyLimit(t *testing.T) {
	upload := httptest.NewRequest(http.MethodPost, "/v1/test/gateway/upload", nil)
	other := httptest.NewRequest(http.MethodPost, "/v1/test/gateway/items", nil)

	t.Run("mount max_body_size", func(t *testing.T) {
		pb := setupBackend(t, testSpec()).(*proxyBackend)
		pb.SetMaxBodySize(2048)
		assert.Equal(t, int64(2048), pb.StreamBodyLimit(other))
	})

	t.Run("default when the mount sets none", func(t *testing.T) {
		pb := setupBackend(t, testSpec()).(*proxyBackend)
		pb.SetMaxBodySize(0)
		assert.Equal(t, framework.DefaultMaxBodySize, pb.StreamBodyLimit(other))
	})

	t.Run("dispatch override for this request", func(t *testing.T) {
		spec := testSpec()
		spec.ResolveUpstream = func(r *http.Request, _ string, _ map[string]any) (Dispatch, bool) {
			if strings.HasSuffix(r.URL.Path, "/upload") {
				return Dispatch{MaxBodySize: 50 << 20}, true
			}
			return Dispatch{}, true
		}
		pb := setupBackend(t, spec).(*proxyBackend)
		pb.SetMaxBodySize(2048)
		assert.Equal(t, int64(50<<20), pb.StreamBodyLimit(upload))
		assert.Equal(t, int64(2048), pb.StreamBodyLimit(other))
		assert.Equal(t, int64(2048), pb.StreamBodyLimit(nil), "no request: the mount cap")
	})
}

// --- SensitiveConfigFields tests ---

func TestSensitiveConfigFields(t *testing.T) {
	b := setupBackend(t, testSpec())
	type sf interface{ SensitiveConfigFields() []string }
	assert.Empty(t, b.(sf).SensitiveConfigFields(), "ca_data is a public certificate")
}

// --- Config CRUD tests ---

func TestConfigRead(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "https://api.test.com", resp.Data["test_url"])
	assert.Equal(t, framework.DefaultMaxBodySize, resp.Data["max_body_size"])
	assert.Equal(t, "30s", resp.Data["timeout"])
}

func TestConfigRead_WithExtraFields(t *testing.T) {
	spec := testSpec()
	spec.OnConfigRead = func(state map[string]any) map[string]any {
		return map[string]any{"version": "v1"}
	}
	b := setupBackend(t, spec)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
	})
	require.NoError(t, err)
	assert.Equal(t, "v1", resp.Data["version"])
}

func TestConfigWrite(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"test_url":       "https://custom.test.com",
			"timeout":        120,
			"auto_auth_path": "auth/jwt/",
			"default_role":   "reader",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Read back
	resp, err = b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
	})
	require.NoError(t, err)
	assert.Equal(t, "https://custom.test.com", resp.Data["test_url"])
	assert.Equal(t, "auth/jwt/", resp.Data["auto_auth_path"])
}

func TestConfigWrite_InvalidURL(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"test_url":       "http://insecure.com",
			"auto_auth_path": "auth/jwt/",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestConfigWrite_ZeroMaxBodySize(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"max_body_size":  int64(0),
			"auto_auth_path": "auth/jwt/",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// The timeout is the only bound on how long an upstream may take, so a write
// that would remove it is refused. "500ms" truncates to zero seconds.
func TestConfigWrite_ZeroTimeout(t *testing.T) {
	for _, timeout := range []any{0, "0s", "500ms"} {
		b := setupBackend(t, testSpec())
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Data: map[string]any{
				"timeout":        timeout,
				"auto_auth_path": "auth/jwt/",
			},
		})
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "timeout %v", timeout)
		assert.Contains(t, resp.Err.Error(), "timeout must be at least 1s")
		assert.Equal(t, testSpec().DefaultTimeout, b.(*proxyBackend).Timeout())
	}
}

// A zero timeout already in storage keeps the spec's default rather than
// leaving the mount with no deadline.
func TestInitialize_StoredZeroTimeoutKeepsDefault(t *testing.T) {
	spec := testSpec()
	storage := newInmemStorage()
	entry, _ := sdklogical.StorageEntryJSON("config", map[string]any{
		"timeout":        "0s",
		"auto_auth_path": "auth/jwt/",
	})
	_ = storage.Put(context.Background(), entry)

	b, err := NewFactory(spec)(context.Background(), &logical.BackendConfig{
		StorageView: storage,
		Logger:      testLogger(),
	})
	require.NoError(t, err)
	pb := b.(*proxyBackend)
	require.NoError(t, pb.Initialize(context.Background()))
	assert.Equal(t, spec.DefaultTimeout, pb.Timeout())
}

func TestConfigWrite_OversizedMaxBodySize(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"max_body_size":  int64(200000000),
			"auto_auth_path": "auth/jwt/",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestConfigWrite_MissingAutoAuthPath(t *testing.T) {
	b := setupBackend(t, testSpec())
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"test_url": "https://ok.com",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestConfigWrite_WithExtraFields(t *testing.T) {
	spec := testSpec()
	spec.ExtraConfigFields = map[string]*framework.FieldSchema{
		"version": {Type: framework.TypeString, Default: "v1"},
	}
	spec.OnConfigWrite = func(d *framework.FieldData, state map[string]any) (map[string]any, error) {
		if val, ok := d.GetOk("version"); ok {
			state["version"] = val.(string)
		}
		return state, nil
	}
	spec.OnConfigRead = func(state map[string]any) map[string]any {
		return map[string]any{"version": state["version"]}
	}

	b := setupBackend(t, spec)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Data: map[string]any{
			"auto_auth_path": "auth/jwt/",
			"version":        "v2",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	resp, _ = b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
	})
	assert.Equal(t, "v2", resp.Data["version"])
}

// failingStorage refuses every write.
type failingStorage struct{ *inmemStorage }

func (failingStorage) Put(context.Context, *sdklogical.StorageEntry) error {
	return errors.New("storage unavailable")
}

// A write the provider's own hook refuses, or one that cannot be persisted,
// changes nothing: not the URL, the limits, the TLS settings, the transparent
// config, nor the provider's extra state. Before, everything but the extra
// state was live by the time the hook refused, and everything was by the time
// the storage write failed.
func TestConfigWrite_RefusedOrUnpersistedChangesNothing(t *testing.T) {
	spec := testSpec()
	spec.ExtraConfigFields = map[string]*framework.FieldSchema{
		"version": {Type: framework.TypeString},
	}
	spec.OnConfigWrite = func(d *framework.FieldData, state map[string]any) (map[string]any, error) {
		if val, ok := d.GetOk("version"); ok {
			if val.(string) == "bad" {
				return nil, errors.New("unsupported version")
			}
			state["version"] = val.(string)
		}
		return state, nil
	}
	write := func(b logical.Backend, data map[string]any) *logical.Response {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Data: data,
		})
		require.NoError(t, err)
		return resp
	}
	unchanged := func(t *testing.T, pb *proxyBackend) {
		t.Helper()
		pb.mu.RLock()
		defer pb.mu.RUnlock()
		assert.Equal(t, "https://original.example.com", pb.providerURL)
		assert.False(t, pb.tlsSkipVerify)
		assert.Equal(t, "v1", pb.extraState["version"])
		assert.Equal(t, 30*time.Second, pb.Timeout())
		assert.Equal(t, "auth/jwt/", pb.TransparentConfig().AutoAuthPath)
	}
	change := map[string]any{
		"test_url": "https://changed.example.com", "timeout": 99, "tls_skip_verify": true,
		"auto_auth_path": "auth/other/",
	}

	t.Run("hook refuses", func(t *testing.T) {
		b := setupBackend(t, spec)
		require.Equal(t, http.StatusOK, write(b, map[string]any{
			"test_url": "https://original.example.com", "auto_auth_path": "auth/jwt/", "version": "v1",
		}).StatusCode)

		data := map[string]any{"version": "bad"}
		for k, v := range change {
			data[k] = v
		}
		require.Equal(t, http.StatusBadRequest, write(b, data).StatusCode)
		unchanged(t, b.(*proxyBackend))
	})

	t.Run("storage fails", func(t *testing.T) {
		b := setupBackend(t, spec)
		require.Equal(t, http.StatusOK, write(b, map[string]any{
			"test_url": "https://original.example.com", "auto_auth_path": "auth/jwt/", "version": "v1",
		}).StatusCode)
		pb := b.(*proxyBackend)
		pb.StorageView = failingStorage{newInmemStorage()}

		data := map[string]any{"version": "v2"}
		for k, v := range change {
			data[k] = v
		}
		require.Equal(t, http.StatusInternalServerError, write(b, data).StatusCode)
		unchanged(t, pb)
	})
}

// --- Gateway proxy tests ---

func TestHandleGateway_Success(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Received-Path", r.URL.Path)
		w.Header().Set("X-Received-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	spec := testSpec()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test/gateway/v1/endpoint", strings.NewReader(`{"data":"test"}`))
	httpReq.URL, _ = url.Parse(upstream.URL + "/test/gateway/v1/endpoint")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	}

	pb.handleGateway(context.Background(), req)
	assert.Equal(t, http.StatusOK, rec.Code)
	body, _ := io.ReadAll(rec.Result().Body)
	assert.Contains(t, string(body), `"ok":true`)
}

// The gateway removes what the client's Connection lines name before it sets
// its own headers, so the credential and the headers Warden sets reach the
// upstream, and a name on the second line is removed too.
func TestHandleGateway_ConnectionCannotDropWardenHeaders(t *testing.T) {
	var got http.Header
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.DefaultHeaders = map[string]string{"X-Default": "warden"}
	spec.DynamicHeaders = func(map[string]any) map[string]string { return map[string]string{"X-Api-Version": "v2"} }
	pb := setupBackend(t, spec).(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	httpReq := httptest.NewRequest("GET", "/test/gateway/v1/endpoint", nil)
	httpReq.Header["Connection"] = []string{"Authorization, X-Default", "X-Api-Version, X-Second-Line"}
	httpReq.Header.Set("X-Second-Line", "client")
	rec := httptest.NewRecorder()
	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	})

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Bearer sk-test", got.Get("Authorization"))
	assert.Equal(t, "warden", got.Get("X-Default"))
	assert.Equal(t, "v2", got.Get("X-Api-Version"))
	assert.Empty(t, got.Values("X-Second-Line"))
}

// The cost of removing a request's inbound headers, on a request as an agent
// sends one: without a Connection header, and with one naming a header.
func BenchmarkStripInboundHeaders(b *testing.B) {
	spec := testSpec()
	base := http.Header{
		"Authorization":   {"Bearer warden-jwt"},
		"Content-Type":    {"application/json"},
		"Accept":          {"application/json"},
		"User-Agent":      {"agent/1.0"},
		"X-Forwarded-For": {"203.0.113.7"},
		"X-Warden-Role":   {"reader"},
	}
	for _, bc := range []struct {
		name  string
		extra http.Header
	}{
		{"no Connection header", nil},
		{"Connection names a header", http.Header{"Connection": {"keep-alive, X-Hop"}, "X-Hop": {"1"}}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			h := make(http.Header, len(base)+len(bc.extra))
			b.ReportAllocs()
			for b.Loop() {
				maps.Copy(h, base)
				maps.Copy(h, bc.extra)
				spec.StripInboundHeaders(h)
			}
		})
	}
}

func TestHandleGateway_NoCredential(t *testing.T) {
	spec := testSpec()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test/gateway/v1/endpoint", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestHandleGateway_StreamUnauthenticated_BypassesCredExtractor(t *testing.T) {
	var sawAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		w.Header().Set("WWW-Authenticate", "Basic realm=upstream")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		t.Fatal("credential extractor must not be called on StreamUnauthenticated requests")
		return nil, nil
	}
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/test/gateway/owner/repo.git/info/refs", nil)
	httpReq.URL, _ = url.Parse(upstream.URL + "/test/gateway/owner/repo.git/info/refs")

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:           httpReq,
		ResponseWriter:        rec,
		StreamUnauthenticated: true,
	})

	assert.Empty(t, sawAuth, "no Authorization may be injected on unauthenticated pass-through")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "Basic realm=upstream", rec.Header().Get("WWW-Authenticate"),
		"upstream's WWW-Authenticate must propagate so the client knows to retry")
}

func TestProxyBackend_IsUnauthenticatedPath_ConsultsSpecHook(t *testing.T) {
	spec := testSpec()
	spec.IsUnauthenticatedRequest = func(r *http.Request, path string) bool {
		return r != nil && r.Header.Get("X-Probe") == "1"
	}
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	r := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)
	r.Header.Set("X-Probe", "1")
	assert.True(t, pb.IsUnauthenticatedPath(r, "gateway/foo"),
		"spec hook returning true short-circuits to true")

	r2 := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)
	assert.False(t, pb.IsUnauthenticatedPath(r2, "gateway/foo"),
		"spec hook returning false does NOT veto — falls through to (empty) static list")
}

func TestProxyBackend_IsUnauthenticatedPath_FallsThroughToStaticList(t *testing.T) {
	spec := testSpec()
	spec.IsUnauthenticatedRequest = func(r *http.Request, path string) bool { return false }
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.StreamingBackend.UnauthenticatedPaths = []string{"v1/+/ca/pem"}
	pb.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{}) // resets cache

	r := httptest.NewRequest("GET", "/v1/test/gateway/v1/pki/ca/pem", nil)
	assert.True(t, pb.IsUnauthenticatedPath(r, "gateway/v1/pki/ca/pem"),
		"hook=false must fall through to static list — both mechanisms compose")
}

func TestProxyBackend_IsUnauthenticatedPath_NoHook_UsesStaticList(t *testing.T) {
	spec := testSpec() // IsUnauthenticatedRequest intentionally nil
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.StreamingBackend.UnauthenticatedPaths = []string{"v1/+/ca/pem"}
	pb.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{})

	r := httptest.NewRequest("GET", "/v1/test/gateway/v1/pki/ca/pem", nil)
	assert.True(t, pb.IsUnauthenticatedPath(r, "gateway/v1/pki/ca/pem"))
	assert.False(t, pb.IsUnauthenticatedPath(r, "gateway/v1/secret/data/k"))
}

func TestProxyBackend_IsUnauthenticatedPath_HookFalse_NoMatchInList(t *testing.T) {
	spec := testSpec()
	spec.IsUnauthenticatedRequest = func(r *http.Request, path string) bool { return false }
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	// No UnauthenticatedPaths set
	r := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)
	assert.False(t, pb.IsUnauthenticatedPath(r, "gateway/foo"))
}

func TestHandleGateway_InvalidGatewayPath(t *testing.T) {
	spec := testSpec()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test/v1/endpoint", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	})
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestHandleGatewayStreaming(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	spec := testSpec()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test/gateway/v1/chat", nil)
	httpReq.URL, _ = url.Parse(upstream.URL + "/test/gateway/v1/chat")

	err := pb.handleGatewayStreaming(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	}, nil)
	assert.NoError(t, err)
}

func TestHandleTransparentGatewayStreaming(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	spec := testSpec()
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("POST", "/test/role/reader/gateway/v1/chat", nil)
	httpReq.URL, _ = url.Parse(upstream.URL + "/test/role/reader/gateway/v1/chat")

	req := &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
		Path:           "role/reader/gateway/v1/chat",
		Credential:     &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
	}

	err := pb.handleTransparentGatewayStreaming(context.Background(), req, nil)
	assert.NoError(t, err)
	assert.Contains(t, req.Path, "gateway")
	assert.NotContains(t, req.Path, "role/reader")
}

// --- buildTargetURL tests ---

func TestBuildTargetURL(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		path     string
		query    string
		expected string
		wantErr  bool
	}{
		{"standard path", "https://api.test.com", "/test/gateway/v1/endpoint", "", "https://api.test.com/v1/endpoint", false},
		{"with query", "https://api.test.com", "/test/gateway/v1/endpoint", "page=1", "https://api.test.com/v1/endpoint?page=1", false},
		// The client's trailing slash is preserved, not forced. For a host-only
		// upstream a bare "/gateway" yields no path (net/http sends it as "/").
		{"bare gateway preserves empty suffix", "https://api.test.com", "/test/gateway", "", "https://api.test.com", false},
		{"trailing slash preserved", "https://api.test.com", "/test/gateway/", "", "https://api.test.com/", false},
		// Path-bearing upstream (e.g. Slack MCP at /mcp): a bare "/gateway" must
		// NOT append a trailing slash, which strict servers 301-redirect.
		{"path upstream bare gateway", "https://mcp.slack.com/mcp", "/slack-mcp/role/r/gateway", "", "https://mcp.slack.com/mcp", false},
		{"path upstream trailing slash", "https://mcp.slack.com/mcp", "/slack-mcp/role/r/gateway/", "", "https://mcp.slack.com/mcp/", false},
		{"path upstream subpath", "https://mcp.slack.com/mcp", "/slack-mcp/role/r/gateway/extra", "", "https://mcp.slack.com/mcp/extra", false},
		{"no gateway marker", "https://api.test.com", "/test/v1/endpoint", "", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := buildTargetURL(tc.provider, tc.path, tc.query, 0)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, result.String())
			}
		})
	}
}

// A provider may drop leading segments that address the upstream; the rest of
// the authorized path is forwarded as it is.
func TestBuildTargetURL_DropSegments(t *testing.T) {
	const path = "/ws/role/r/gateway/gmail.googleapis.com/gmail/v1/users/me/messages"
	tests := []struct {
		name     string
		provider string
		path     string
		drop     int
		query    string
		expected string
		wantErr  bool
	}{
		{name: "the host segment", provider: "https://gmail.googleapis.com", path: path, drop: 1, query: "maxResults=10",
			expected: "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10"},
		{name: "two segments", provider: "https://gmail.googleapis.com", path: path, drop: 2,
			expected: "https://gmail.googleapis.com/v1/users/me/messages"},
		{name: "onto a base with a path", provider: "https://stub.test/base", path: path, drop: 1,
			expected: "https://stub.test/base/gmail/v1/users/me/messages"},
		{name: "nothing left", provider: "https://gmail.googleapis.com", path: "/ws/gateway/gmail.googleapis.com", drop: 1,
			expected: "https://gmail.googleapis.com"},
		{name: "a slash left", provider: "https://gmail.googleapis.com", path: "/ws/gateway/gmail.googleapis.com/", drop: 1,
			expected: "https://gmail.googleapis.com/"},
		{name: "more than there are", provider: "https://gmail.googleapis.com", path: "/ws/gateway/gmail.googleapis.com", drop: 2, wantErr: true},
		{name: "nothing to drop", provider: "https://gmail.googleapis.com", path: "/ws/gateway", drop: 1, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := buildTargetURL(tc.provider, tc.path, tc.query, tc.drop)
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, result.String())
		})
	}
}

// Only a whole "/gateway" segment is the gateway: a mount named "gateway-tools"
// is not.
func TestPathAfterGateway(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"/v1/m/gateway/a/b", "/a/b", true},
		{"/v1/m/role/r/gateway/a", "/a", true},
		{"/v1/m/gateway", "", true},
		{"/v1/m/gateway/", "/", true},
		{"/v1/gateway-tools/role/r/gateway/a/b", "/a/b", true},
		{"/v1/gateways/gateway/a", "/a", true},
		{"/v1/m/gatewayx", "", false},
		{"/v1/m/role/r", "", false},
	}
	for _, tc := range tests {
		got, ok := PathAfterGateway(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
}

// The path a provider shortens reaches the upstream as authorized, escaped once.
// A path whose first "/gateway" is not the routed one is refused before anything
// is sent: the segments the provider dropped, and the host it built from them,
// would not be the request's.
func TestHandleGateway_ResolveUpstream_DropSegments(t *testing.T) {
	var gotURI string
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotURI = r.RequestURI
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	var resolved bool
	spec := testSpec()
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer test"}, nil
	}
	spec.ResolveUpstream = func(r *http.Request, _ string, _ map[string]any) (Dispatch, bool) {
		// The host segment addresses the upstream; this stub serves every host.
		return Dispatch{UpstreamURL: upstream.URL, DropSegments: 1}, resolved
	}
	pb := setupBackend(t, spec).(*proxyBackend)

	call := func(target, auditPath string) int {
		rec := httptest.NewRecorder()
		pb.handleGateway(context.Background(), &logical.Request{
			HTTPRequest: httptest.NewRequest("GET", target, nil), ResponseWriter: rec, AuditPath: auditPath,
		})
		return rec.Code
	}

	resolved = true
	// "x%2525 y" was authorized as "x%25 y": it leaves escaped exactly once, so the
	// upstream sees that same segment — never decoded a second time into "x% y".
	assert.Equal(t, 200, call("/v1/ws/gateway/drive.googleapis.com/drive/v3/files/x%2525%20y?fields=id",
		"gateway/drive.googleapis.com/drive/v3/files/x%25 y"))
	assert.Equal(t, "/drive/v3/files/x%2525%20y?fields=id", gotURI)

	// A mount named like the gateway is not mistaken for it.
	assert.Equal(t, 200, call("/v1/gateway-ws/role/r/gateway/drive.googleapis.com/drive/v3/files",
		"role/r/gateway/drive.googleapis.com/drive/v3/files"))
	assert.Equal(t, "/drive/v3/files", gotURI)

	hits = 0
	for _, tc := range []struct{ name, target, audit string }{
		{"a role named gateway", "/v1/ws/role/gateway/gateway/drive.googleapis.com/drive/v3/files",
			"role/gateway/gateway/drive.googleapis.com/drive/v3/files"},
		{"a mount named gateway", "/v1/gateway/gateway/drive.googleapis.com/drive/v3/files",
			"gateway/drive.googleapis.com/drive/v3/files"},
		{"a path in no gateway shape", "/v1/ws/role/a/b/gateway/drive.googleapis.com/drive/v3/files",
			"role/a/b/gateway/drive.googleapis.com/drive/v3/files"},
	} {
		assert.Equal(t, http.StatusInternalServerError, call(tc.target, tc.audit), tc.name)
	}
	assert.Zero(t, hits, "an ambiguous cut is never forwarded")

	// A dispatch the provider did not claim drops nothing.
	resolved = false
	pb.providerURL = upstream.URL
	assert.Equal(t, 200, call("/v1/ws/gateway/drive.googleapis.com/drive/v3/files",
		"gateway/drive.googleapis.com/drive/v3/files"))
	assert.Equal(t, "/drive.googleapis.com/drive/v3/files", gotURI)
}

// --- prepareHeaders tests ---

func TestPrepareHeaders(t *testing.T) {
	spec := testSpec()
	spec.ExtraHeadersToRemove = []string{"X-Custom-Remove"}
	spec.DefaultHeaders = map[string]string{"X-Default": "val"}
	spec.DefaultAccept = "text/plain"
	spec.UserAgent = "test-agent"

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	t.Run("removes security headers and injects credentials", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		req.Header.Set("Authorization", "Bearer warden-token")
		req.Header.Set("X-Warden-Token", "warden-token")
		req.Header.Set("X-Warden-Subject-Token", "eyJ.subject")
		req.Header.Set("X-Warden-Actor-Token", "eyJ.actor")
		req.Header.Set("X-Warden-User-Token", "user-credential")
		req.Header.Set("X-Warden-Namespace", "team-payments")
		req.Header.Set("X-Warden-Agent", "billing-agent")
		req.Header.Set("X-Custom-Remove", "should-go")
		req.Header.Set("X-Keep", "keep-me")

		pb.prepareHeaders(req, map[string]string{"Authorization": "Bearer real-key"}, Dispatch{})
		// The namespace selector names a tenant the upstream has no use for.
		assert.Empty(t, req.Header.Get("X-Warden-Namespace"))

		assert.Equal(t, "Bearer real-key", req.Header.Get("Authorization"))
		assert.Empty(t, req.Header.Get("X-Warden-Token"))
		// Token-exchange inputs are internal secrets and must never reach upstream.
		assert.Empty(t, req.Header.Get("X-Warden-Subject-Token"))
		assert.Empty(t, req.Header.Get("X-Warden-Actor-Token"))
		// The secondary user credential is a bearer secret and must not proxy upstream.
		assert.Empty(t, req.Header.Get("X-Warden-User-Token"))
		// Reserved for agent selection; no upstream may come to rely on it.
		assert.Empty(t, req.Header.Get("X-Warden-Agent"))
		assert.Empty(t, req.Header.Get("X-Custom-Remove"))
		assert.Equal(t, "keep-me", req.Header.Get("X-Keep"))
	})

	t.Run("sets default and static headers", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		pb.prepareHeaders(req, map[string]string{"Authorization": "Bearer key"}, Dispatch{})

		assert.Equal(t, "val", req.Header.Get("X-Default"))
		assert.Equal(t, "text/plain", req.Header.Get("Accept"))
		assert.Equal(t, "test-agent", req.Header.Get("User-Agent"))
	})

	t.Run("preserves client-set Accept", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		req.Header.Set("Accept", "text/event-stream")
		pb.prepareHeaders(req, map[string]string{}, Dispatch{})
		assert.Equal(t, "text/event-stream", req.Header.Get("Accept"))
	})

	t.Run("removes hop-by-hop headers", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		req.Header.Set("Connection", "keep-alive")
		req.Header.Set("Transfer-Encoding", "chunked")
		req.Header.Set("Proxy-Authorization", "Basic abc")
		pb.prepareHeaders(req, map[string]string{}, Dispatch{})
		assert.Empty(t, req.Header.Get("Connection"))
		assert.Empty(t, req.Header.Get("Transfer-Encoding"))
		assert.Empty(t, req.Header.Get("Proxy-Authorization"))
	})

	t.Run("removes Connection-listed headers", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		req.Header.Set("Connection", "X-Custom-Hop")
		req.Header.Set("X-Custom-Hop", "should-be-removed")
		pb.prepareHeaders(req, map[string]string{}, Dispatch{})
		assert.Empty(t, req.Header.Get("X-Custom-Hop"))
	})

	t.Run("removes proxy headers", func(t *testing.T) {
		req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
		req.Header.Set("X-Forwarded-For", "10.0.0.1")
		req.Header.Set("X-Real-Ip", "10.0.0.1")
		req.Header.Set("Forwarded", "for=10.0.0.1")
		pb.prepareHeaders(req, map[string]string{}, Dispatch{})
		assert.Empty(t, req.Header.Get("X-Forwarded-For"))
		assert.Empty(t, req.Header.Get("X-Real-Ip"))
		assert.Empty(t, req.Header.Get("Forwarded"))
	})
}

// A header family whose names the client chooses is stripped by prefix, whatever
// the case it arrives in; a name that only shares the stem is kept.
func TestPrepareHeaders_RemovesHeaderPrefixes(t *testing.T) {
	spec := testSpec()
	spec.ExtraHeaderPrefixesToRemove = []string{"Impersonate-Extra-"}
	pb := setupBackend(t, spec).(*proxyBackend)

	req, _ := http.NewRequest("GET", "https://api.test.com/api/v1/pods", nil)
	req.Header.Set("Impersonate-Extra-Scopes", "admin")
	req.Header.Add("Impersonate-Extra-Scopes", "root")
	req.Header.Set("Impersonate-Extra-Reason", "x")
	// Not canonicalised, as a header set by key would be.
	req.Header["impersonate-extra-acme.com/project"] = []string{"y"}
	req.Header.Set("Impersonate-Extras", "keep-me")
	req.Header.Set("X-Keep", "keep-me")

	pb.prepareHeaders(req, nil, Dispatch{})

	for name := range req.Header {
		assert.NotContains(t, strings.ToLower(name), "impersonate-extra-", "header %q reached the upstream", name)
	}
	assert.Equal(t, "keep-me", req.Header.Get("Impersonate-Extras"))
	assert.Equal(t, "keep-me", req.Header.Get("X-Keep"))
}

func TestPrepareHeaders_DynamicHeaders(t *testing.T) {
	spec := testSpec()
	spec.DynamicHeaders = func(state map[string]any) map[string]string {
		ver, _ := state["version"].(string)
		if ver == "" {
			ver = "v1"
		}
		return map[string]string{"X-Api-Version": ver}
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.extraState["version"] = "v2"

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{})
	assert.Equal(t, "v2", req.Header.Get("X-Api-Version"))
}

func TestPrepareHeaders_DynamicHeaders_NotOverrideClient(t *testing.T) {
	spec := testSpec()
	spec.DynamicHeaders = func(state map[string]any) map[string]string {
		return map[string]string{"X-Api-Version": "v2"}
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	req.Header.Set("X-Api-Version", "client-v1")
	pb.prepareHeaders(req, map[string]string{}, Dispatch{})
	assert.Equal(t, "client-v1", req.Header.Get("X-Api-Version"))
}

func TestPrepareHeaders_DefaultUserAgent(t *testing.T) {
	spec := testSpec()
	spec.UserAgent = "" // use default

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{})
	assert.Equal(t, "warden-testprovider-proxy", req.Header.Get("User-Agent"))
}

// --- Dispatch tests (per-request override hooks) ---

func TestPrepareHeaders_Dispatch_SkipDynamicHeaders(t *testing.T) {
	spec := testSpec()
	spec.DynamicHeaders = func(state map[string]any) map[string]string {
		return map[string]string{"X-Api-Version": "v2"}
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{SkipDynamicHeaders: true})
	assert.Empty(t, req.Header.Get("X-Api-Version"),
		"dynamic headers must not be injected when dispatch.SkipDynamicHeaders is set")
}

func TestPrepareHeaders_Dispatch_AcceptOverride(t *testing.T) {
	spec := testSpec()
	spec.DefaultAccept = "text/plain"

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{Accept: "application/x-git-upload-pack-result"})
	assert.Equal(t, "application/x-git-upload-pack-result", req.Header.Get("Accept"),
		"dispatch.Accept must override spec.DefaultAccept")
}

func TestPrepareHeaders_Dispatch_SkipDefaultAccept(t *testing.T) {
	// SkipDefaultAccept + empty dispatch.Accept = "do not inject any Accept default."
	// Required for protocols that negotiate their own Accept.
	spec := testSpec()
	spec.DefaultAccept = "application/json"

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{SkipDefaultAccept: true})
	assert.Empty(t, req.Header.Get("Accept"),
		"Accept must not be injected when dispatch.SkipDefaultAccept is set with empty dispatch.Accept")
}

func TestPrepareHeaders_Dispatch_SkipDynamicHeaders_KeepsAcceptDefault(t *testing.T) {
	// SkipDynamicHeaders alone must NOT suppress Accept defaulting — that's
	// SkipDefaultAccept's job. The two fields are independent.
	spec := testSpec()
	spec.DefaultAccept = "application/json"

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{SkipDynamicHeaders: true})
	assert.Equal(t, "application/json", req.Header.Get("Accept"),
		"SkipDynamicHeaders must not affect Accept defaulting")
}

func TestPrepareHeaders_Dispatch_Zero_PreservesSpecDefaults(t *testing.T) {
	// A zero Dispatch{} must produce identical behaviour to the pre-Dispatch
	// world: spec.DefaultAccept applies, spec.DynamicHeaders injects.
	spec := testSpec()
	spec.DefaultAccept = "text/plain"
	spec.DynamicHeaders = func(state map[string]any) map[string]string {
		return map[string]string{"X-Api-Version": "v2"}
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	req, _ := http.NewRequest("POST", "https://api.test.com/v1/chat", nil)
	pb.prepareHeaders(req, map[string]string{}, Dispatch{})
	assert.Equal(t, "text/plain", req.Header.Get("Accept"))
	assert.Equal(t, "v2", req.Header.Get("X-Api-Version"))
}

// --- TransparentAuthRoleExtractor delegation tests ---

func TestGetAuthRoleFromRequest_HookNil_ReturnsEmpty(t *testing.T) {
	spec := testSpec() // no GetAuthRoleFromRequest set
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	role := pb.GetAuthRoleFromRequest(httptest.NewRequest("GET", "/", nil))
	assert.Equal(t, "", role,
		"with hook unset, proxyBackend must return empty so the core flow falls back to default_role")
}

func TestGetAuthRoleFromRequest_HookReturnsRole(t *testing.T) {
	spec := testSpec()
	spec.GetAuthRoleFromRequest = func(r *http.Request) string {
		return "from-hook"
	}
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	role := pb.GetAuthRoleFromRequest(httptest.NewRequest("GET", "/", nil))
	assert.Equal(t, "from-hook", role)
}

func TestGetAuthRoleFromRequest_HookReturnsEmpty(t *testing.T) {
	spec := testSpec()
	spec.GetAuthRoleFromRequest = func(r *http.Request) string {
		return ""
	}
	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)

	role := pb.GetAuthRoleFromRequest(httptest.NewRequest("GET", "/", nil))
	assert.Equal(t, "", role,
		"hook returning empty string signals no role contribution — core flow falls back to default_role")
}

// --- ResolveUpstream tests (via handleGateway) ---

func TestHandleGateway_ResolveUpstream_OverridesUpstreamURL(t *testing.T) {
	// Stand up two upstream servers; one is the spec default, the other is what
	// ResolveUpstream returns. Assert the request lands on the override.
	defaultUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Hit", "default")
		w.WriteHeader(200)
	}))
	defer defaultUpstream.Close()

	overrideUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Hit", "override")
		w.WriteHeader(200)
	}))
	defer overrideUpstream.Close()

	spec := testSpec()
	spec.DefaultURL = defaultUpstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer test"}, nil
	}
	spec.ResolveUpstream = func(r *http.Request, providerURL string, _ map[string]any) (Dispatch, bool) {
		return Dispatch{UpstreamURL: overrideUpstream.URL}, true
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = defaultUpstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})

	assert.Equal(t, "override", rec.Header().Get("X-Hit"),
		"request should land on the override upstream, not the spec default")
}

func TestHandleGateway_ResolveUpstream_OverridesCredentialExtractor(t *testing.T) {
	// Default extractor returns one Authorization; override returns another.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.DefaultURL = upstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer default-cred"}, nil
	}
	spec.ResolveUpstream = func(r *http.Request, providerURL string, _ map[string]any) (Dispatch, bool) {
		return Dispatch{
			ExtractCredentials: func(req *logical.Request) (map[string]string, error) {
				return map[string]string{"Authorization": "Basic override-cred"}, nil
			},
		}, true
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})

	assert.Equal(t, "Basic override-cred", rec.Header().Get("X-Got-Auth"))
}

func TestHandleGateway_ResolveUpstream_MaxBodySizeOverride(t *testing.T) {
	// Cap is enforced by http.MaxBytesReader — sending body > cap fails the read.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Got-Bytes", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.DefaultURL = upstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer test"}, nil
	}
	spec.ResolveUpstream = func(r *http.Request, providerURL string, _ map[string]any) (Dispatch, bool) {
		return Dispatch{MaxBodySize: 1024}, true // tight cap for this request
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.SetMaxBodySize(10 * 1024 * 1024) // 10MB default

	// Body of 100 bytes — under the dispatch cap, should reach upstream.
	rec := httptest.NewRecorder()
	body := strings.NewReader(strings.Repeat("x", 100))
	httpReq := httptest.NewRequest("POST", "/v1/test/gateway/foo", body)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})

	assert.Equal(t, "100", rec.Header().Get("X-Got-Bytes"))
}

func TestHandleGateway_ResolveUpstream_FallthroughOnFalse(t *testing.T) {
	// When ResolveUpstream returns ok=false, all spec defaults must apply.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.DefaultURL = upstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer default-cred"}, nil
	}
	resolveCalled := false
	spec.ResolveUpstream = func(r *http.Request, providerURL string, _ map[string]any) (Dispatch, bool) {
		resolveCalled = true
		return Dispatch{}, false
	}

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})

	assert.True(t, resolveCalled, "ResolveUpstream should have been consulted")
	assert.Equal(t, "Bearer default-cred", rec.Header().Get("X-Got-Auth"),
		"with ok=false, default credentials must be used")
}

func TestHandleGateway_NoResolveUpstream_UsesDefaults(t *testing.T) {
	// Existing providers (no ResolveUpstream set) must behave exactly as before.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Got-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(200)
	}))
	defer upstream.Close()

	spec := testSpec()
	spec.DefaultURL = upstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer default-cred"}, nil
	}
	// spec.ResolveUpstream intentionally nil

	b := setupBackend(t, spec)
	pb := b.(*proxyBackend)
	pb.providerURL = upstream.URL

	rec := httptest.NewRecorder()
	httpReq := httptest.NewRequest("GET", "/v1/test/gateway/foo", nil)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httpReq,
		ResponseWriter: rec,
	})

	assert.Equal(t, "Bearer default-cred", rec.Header().Get("X-Got-Auth"))
}

// --- ReadInt64Config tests ---

func TestReadInt64Config(t *testing.T) {
	t.Run("int64", func(t *testing.T) {
		v, ok := ReadInt64Config(int64(1024 * 1024 * 100))
		assert.True(t, ok)
		assert.Equal(t, int64(1024*1024*100), v)
	})
	t.Run("float64 (JSON round-trip)", func(t *testing.T) {
		v, ok := ReadInt64Config(float64(2147483648))
		assert.True(t, ok)
		assert.Equal(t, int64(2147483648), v)
	})
	t.Run("json.Number", func(t *testing.T) {
		v, ok := ReadInt64Config(json.Number("1073741824"))
		assert.True(t, ok)
		assert.Equal(t, int64(1073741824), v)
	})
	t.Run("malformed json.Number rejected", func(t *testing.T) {
		_, ok := ReadInt64Config(json.Number("not a number"))
		assert.False(t, ok)
	})
	t.Run("zero rejected", func(t *testing.T) {
		_, ok := ReadInt64Config(int64(0))
		assert.False(t, ok)
	})
	t.Run("negative rejected", func(t *testing.T) {
		_, ok := ReadInt64Config(int64(-1))
		assert.False(t, ok)
	})
	t.Run("string rejected", func(t *testing.T) {
		_, ok := ReadInt64Config("not a number")
		assert.False(t, ok)
	})
	t.Run("nil rejected", func(t *testing.T) {
		_, ok := ReadInt64Config(nil)
		assert.False(t, ok)
	})
}

func TestCloneExtraState(t *testing.T) {
	t.Run("nil input", func(t *testing.T) {
		assert.Nil(t, cloneExtraState(nil))
	})
	t.Run("mutation of clone does not affect original", func(t *testing.T) {
		src := map[string]any{"a": int64(1), "b": "two"}
		dst := cloneExtraState(src)
		dst["a"] = int64(99)
		dst["c"] = "added"
		assert.Equal(t, int64(1), src["a"], "original must not be mutated")
		_, hasC := src["c"]
		assert.False(t, hasC, "original must not gain new keys")
	})
}

// =============================================================================
// SelectTimeout — per-request deadline by request shape
// =============================================================================

// selectTimeoutProbe stands up a backend whose credential extractor reports
// the deadline actually in force. The extractor runs after handleGateway has
// applied the timeout to the outgoing request, so it observes the deadline
// the proxied call will really live under.
func selectTimeoutProbe(t *testing.T, spec *ProviderSpec) (*proxyBackend, *time.Duration) {
	t.Helper()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	var seen time.Duration
	spec.DefaultURL = upstream.URL
	spec.ExtractCredentials = func(req *logical.Request) (map[string]string, error) {
		if dl, ok := req.HTTPRequest.Context().Deadline(); ok {
			seen = time.Until(dl)
		}
		return map[string]string{"Authorization": "Bearer test"}, nil
	}

	pb := setupBackend(t, spec).(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.SetTimeout(30 * time.Second)
	return pb, &seen
}

func gatewayCall(pb *proxyBackend, calls ...string) *logical.Request {
	desc := &logical.MCPRequestDescriptor{}
	for i, m := range calls {
		desc.Calls = append(desc.Calls, logical.MCPCall{Method: m, BatchIndex: i})
	}
	req := &logical.Request{
		HTTPRequest:    httptest.NewRequest("POST", "/v1/test/gateway/", nil),
		ResponseWriter: httptest.NewRecorder(),
		MCPDescriptor:  desc,
	}
	pb.handleGateway(context.Background(), req)
	return req
}

func TestHandleGateway_SelectTimeout_ListenTakesTheLongerDeadline(t *testing.T) {
	spec := testSpec()
	spec.SelectTimeout = SelectListenTimeout
	pb, seen := selectTimeoutProbe(t, spec)
	pb.extraState = map[string]any{ListenTimeoutKey: time.Hour}

	req := gatewayCall(pb, "subscriptions/listen")

	assert.Greater(t, *seen, 55*time.Minute,
		"a subscriptions/listen stream must answer to listen_timeout, not the unary ceiling")
	assert.True(t, req.OpenEnded, "listen_timeout is how the stream ends")
}

// This is the row that fails if the shape-aware deadline is ever collapsed
// back into a single knob: a hung tool call on the same mount must still die
// at the unary timeout, whatever listen_timeout says.
func TestHandleGateway_SelectTimeout_UnaryKeepsTheMountTimeout(t *testing.T) {
	spec := testSpec()
	spec.SelectTimeout = SelectListenTimeout
	pb, seen := selectTimeoutProbe(t, spec)
	pb.extraState = map[string]any{ListenTimeoutKey: time.Hour}

	req := gatewayCall(pb, "tools/call")

	assert.Greater(t, *seen, 20*time.Second)
	assert.LessOrEqual(t, *seen, 30*time.Second)
	assert.False(t, req.OpenEnded, "a call cut by the timeout has lost its result")
}

// A batch is not characterised by one of its elements, and the body-less
// GET/DELETE sentinel carries no method at all. Both take the unary ceiling.
func TestHandleGateway_SelectTimeout_BatchAndSentinelKeepTheMountTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls []string
	}{
		{"batch containing a listen", []string{"tools/call", "subscriptions/listen"}},
		{"empty sentinel", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			spec.SelectTimeout = SelectListenTimeout
			pb, seen := selectTimeoutProbe(t, spec)
			pb.extraState = map[string]any{ListenTimeoutKey: time.Hour}

			req := gatewayCall(pb, tc.calls...)

			assert.LessOrEqual(t, *seen, 30*time.Second)
			assert.False(t, req.OpenEnded)
		})
	}
}

// Every non-MCP provider leaves the hook unset and must be untouched.
func TestHandleGateway_SelectTimeout_UnsetHookIsANoOp(t *testing.T) {
	spec := testSpec()
	require.Nil(t, spec.SelectTimeout)
	pb, seen := selectTimeoutProbe(t, spec)

	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest:    httptest.NewRequest("POST", "/v1/test/gateway/", nil),
		ResponseWriter: httptest.NewRecorder(),
	})

	assert.Greater(t, *seen, 20*time.Second)
	assert.LessOrEqual(t, *seen, 30*time.Second)
}

// Returning 0 is the hook's "keep the mount timeout" answer, and must not be
// mistaken for "no deadline".
func TestHandleGateway_SelectTimeout_ZeroKeepsTheMountTimeout(t *testing.T) {
	spec := testSpec()
	spec.SelectTimeout = func(*logical.Request, map[string]any) time.Duration { return 0 }
	pb, seen := selectTimeoutProbe(t, spec)

	gatewayCall(pb, "subscriptions/listen")

	assert.Greater(t, *seen, 20*time.Second)
	assert.LessOrEqual(t, *seen, 30*time.Second)
}

// A request the spec refuses is answered in the gateway with the spec's status,
// before any credential is extracted and without reaching the upstream; one it
// lets through carries on as usual.
func TestHandleGateway_RefuseRequest(t *testing.T) {
	var hits int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	refusal := fmt.Errorf("not through this gateway")
	var gotURL string
	spec := testSpec()
	spec.RefuseRequest = func(req *logical.Request, providerURL string, _ map[string]any) (int, error) {
		gotURL = providerURL
		if strings.HasSuffix(req.HTTPRequest.URL.Path, "/refused") {
			return http.StatusBadRequest, refusal
		}
		return 0, nil
	}
	pb := setupBackend(t, spec).(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)

	send := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		pb.handleGateway(context.Background(), &logical.Request{
			HTTPRequest: httptest.NewRequest("GET", path, nil), ResponseWriter: rec,
			// A credential the extractor rejects proves the refusal comes first.
			Credential: &credential.Credential{Type: "unknown"},
		})
		return rec
	}

	rec := send("/test/gateway/v1/refused")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), refusal.Error())
	assert.Equal(t, 0, hits, "a refused request never reaches the upstream")
	assert.Equal(t, upstream.URL, gotURL, "the hook sees the resolved upstream")

	// Let through: it reaches credential extraction, which fails here (401).
	rec = send("/test/gateway/v1/fine")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, 0, hits)
}

// A spec that replaces the Content-Type forwards only a body policy read as
// that type.
func TestHandleGateway_ReplacedContentType(t *testing.T) {
	const jsonAPI = "application/vnd.api+json"
	const body = `{"data":{"type":"runs"}}`
	var hits int
	var gotType, gotBody string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		b, _ := io.ReadAll(r.Body)
		gotType, gotBody = r.Header.Get("Content-Type"), string(b)
	}))
	defer upstream.Close()

	jsonSpec := func(s *ProviderSpec) { s.DefaultHeaders = map[string]string{"Content-Type": jsonAPI} }
	formSpec := func(s *ProviderSpec) {
		s.DefaultHeaders = map[string]string{"content-type": "application/x-www-form-urlencoded"}
	}
	for _, tc := range []struct {
		name, method, label, body string
		chunked                   bool
		spec                      func(*ProviderSpec)
		refused                   bool
	}{
		{name: "the spec's own type", method: "POST", label: jsonAPI, body: body, spec: jsonSpec},
		{name: "the spec's type with a parameter", method: "POST", label: "Application/VND.api+json; charset=utf-8", body: body, spec: jsonSpec},
		{name: "another JSON type", method: "PATCH", label: "application/json", body: body, spec: jsonSpec},
		{name: "no type is JSON to core", method: "POST", body: body, spec: jsonSpec},
		{name: "no body", method: "POST", label: "text/plain", spec: jsonSpec},
		{name: "a DELETE body is not read for policy", method: "DELETE", label: "text/plain", body: body, spec: jsonSpec},
		{name: "text", method: "POST", label: "text/plain", body: body, spec: jsonSpec, refused: true},
		{name: "text on PUT", method: "PUT", label: "text/plain", body: body, spec: jsonSpec, refused: true},
		{name: "text on PATCH", method: "PATCH", label: "text/plain", body: body, spec: jsonSpec, refused: true},
		{name: "text, chunked", method: "POST", label: "text/plain", body: body, chunked: true, spec: jsonSpec, refused: true},
		{name: "form", method: "POST", label: "application/x-www-form-urlencoded", body: "a=b", spec: jsonSpec, refused: true},
		{name: "multipart", method: "POST", label: "multipart/form-data; boundary=b", body: body, spec: jsonSpec, refused: true},
		{name: "octet-stream", method: "PUT", label: "application/octet-stream", body: body, spec: jsonSpec, refused: true},
		{name: "form spec, form body", method: "POST", label: "application/x-www-form-urlencoded", body: "a=b", spec: formSpec},
		{name: "form spec, JSON body", method: "POST", label: "application/json", body: body, spec: formSpec, refused: true},
		{name: "a spec that keeps the client's type", method: "POST", label: "text/plain", body: body, spec: func(*ProviderSpec) {}},
		{name: "a spec that parses no body", method: "POST", label: "text/plain", body: body, spec: func(s *ProviderSpec) {
			jsonSpec(s)
			s.ParseStreamBody = false
		}},
		{name: "a dispatch that bypasses parsing", method: "POST", label: "text/plain", body: body, spec: func(s *ProviderSpec) {
			jsonSpec(s)
			s.ResolveUpstream = func(*http.Request, string, map[string]any) (Dispatch, bool) {
				return Dispatch{BypassBodyParsing: true}, true
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			tc.spec(spec)
			pb := setupBackend(t, spec).(*proxyBackend)
			pb.providerURL = upstream.URL
			pb.StreamingBackend.InitProxy(upstream.Client().Transport)

			hits, gotType, gotBody = 0, "", ""
			r := httptest.NewRequest(tc.method, "/test/gateway/api/v2/runs", strings.NewReader(tc.body))
			if tc.chunked {
				r.ContentLength = -1
			}
			if tc.label != "" {
				r.Header.Set("Content-Type", tc.label)
			}
			rec := httptest.NewRecorder()
			pb.handleGateway(context.Background(), &logical.Request{
				HTTPRequest: r, ResponseWriter: rec,
				Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "k"}},
			})

			if tc.refused {
				assert.Equal(t, http.StatusUnsupportedMediaType, rec.Code)
				assert.Contains(t, rec.Body.String(), "this gateway sends every request body as ")
				assert.Zero(t, hits, "a refused request never reaches the upstream")
				return
			}
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, tc.body, gotBody)
			want := tc.label
			for _, v := range spec.DefaultHeaders {
				want = v
			}
			assert.Equal(t, want, gotType)
		})
	}

	t.Run("allocates nothing", func(t *testing.T) {
		spec := testSpec()
		jsonSpec(spec)
		pb := setupBackend(t, spec).(*proxyBackend)
		r := httptest.NewRequest("POST", "/test/gateway/api/v2/runs", strings.NewReader(body))
		r.Header.Set("Content-Type", jsonAPI)
		assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = pb.refuseBodyLabel(r, Dispatch{}) }))
	})
}

// unreadBody fails the test when the gateway reads it.
type unreadBody struct{ t *testing.T }

func (b unreadBody) Read([]byte) (int, error) {
	b.t.Error("the body was read")
	return 0, io.EOF
}
func (unreadBody) Close() error { return nil }

// A spec that checks forms forwards the form the gateway read, or nothing.
func TestHandleGateway_CheckForm(t *testing.T) {
	type forwarded struct {
		contentType, body, trailer string
		length                     int64
	}
	var mu sync.Mutex
	var got []forwarded
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, forwarded{r.Header.Get("Content-Type"), string(b), r.Trailer.Get("X-Sum"), r.ContentLength})
	}))
	defer upstream.Close()
	// sent returns what reached the upstream since the last call.
	sent := func() []forwarded {
		mu.Lock()
		defer mu.Unlock()
		defer func() { got = nil }()
		return got
	}

	errRefused := errors.New("not this form")
	mount := func(t *testing.T, edit func(*ProviderSpec)) *proxyBackend {
		spec := testSpec()
		spec.CheckForm = func(_ *logical.Request, form *Form, _ map[string]any) (int, error) {
			for _, p := range form.Parts {
				if p.Name == "refused" {
					return http.StatusForbidden, errRefused
				}
			}
			return 0, nil
		}
		if edit != nil {
			edit(spec)
		}
		pb := setupBackend(t, spec).(*proxyBackend)
		pb.providerURL = upstream.URL
		return pb
	}
	key := &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "k"}}
	request := func(body string) *http.Request {
		r := httptest.NewRequest("POST", "/test/gateway/v1/upload", strings.NewReader(body))
		r.Header.Set("Content-Type", formType)
		return r
	}
	serve := func(pb *proxyBackend, req *logical.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req.ResponseWriter = rec
		if req.Credential == nil {
			req.Credential = key
		}
		pb.handleGateway(context.Background(), req)
		return rec
	}
	// rewritten asserts one form reached the upstream, that it is body under a
	// boundary the client did not choose, and that its length was announced.
	rewritten := func(t *testing.T, body string) {
		t.Helper()
		all := sent()
		require.Len(t, all, 1)
		boundary, ok := strings.CutPrefix(all[0].contentType, "multipart/form-data; boundary=")
		require.True(t, ok, all[0].contentType)
		assert.Len(t, boundary, 26)
		assert.Equal(t, strings.ReplaceAll(body, "--b", "--"+boundary), all[0].body)
		assert.EqualValues(t, len(all[0].body), all[0].length)
		assert.Empty(t, all[0].trailer)
	}

	field := formBody("b", formData+`name="a"`)
	_, upload := uploadBody(1 << 20)
	pb := mount(t, nil)

	t.Run("forwarded", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: request(field)}).Code)
		rewritten(t, field)
	})
	t.Run("the hook refuses", func(t *testing.T) {
		rec := serve(pb, &logical.Request{HTTPRequest: request(formBody("b", formData+`name="refused"`))})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), errRefused.Error())
		assert.Empty(t, sent())
	})
	t.Run("the hook refuses with a status that is no error", func(t *testing.T) {
		pb := mount(t, func(s *ProviderSpec) {
			s.CheckForm = func(*logical.Request, *Form, map[string]any) (int, error) { return http.StatusOK, errRefused }
		})
		assert.Equal(t, http.StatusBadRequest, serve(pb, &logical.Request{HTTPRequest: request(field)}).Code)
		assert.Empty(t, sent())
	})
	t.Run("not a form the gateway reads", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, serve(pb, &logical.Request{HTTPRequest: request("x" + field)}).Code)
		assert.Empty(t, sent())
	})
	t.Run("another multipart type", func(t *testing.T) {
		r := request(field)
		r.Header.Set("Content-Type", "multipart/mixed; boundary=b")
		assert.Equal(t, http.StatusUnsupportedMediaType, serve(pb, &logical.Request{HTTPRequest: r}).Code)
		assert.Empty(t, sent())
	})
	t.Run("a second Content-Type that is multipart", func(t *testing.T) {
		r := request(field)
		r.Header["Content-Type"] = []string{"text/plain", formType}
		assert.Equal(t, http.StatusBadRequest, serve(pb, &logical.Request{HTTPRequest: r}).Code)
		assert.Empty(t, sent())
	})
	t.Run("a refusal is rendered", func(t *testing.T) {
		pb := mount(t, func(s *ProviderSpec) {
			s.RenderGatewayError = func(_ *http.Request, f *logical.GatewayFailure) *logical.Response {
				return &logical.Response{StatusCode: f.Status, Body: []byte("rendered: " + f.Err.Error())}
			}
		})
		rec := serve(pb, &logical.Request{HTTPRequest: request("x")})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "rendered: "+errFormFraming.Error(), rec.Body.String())
	})

	t.Run("order", func(t *testing.T) {
		pb := mount(t, func(s *ProviderSpec) {
			s.RefuseRequest = func(*logical.Request, string, map[string]any) (int, error) {
				return http.StatusTeapot, errRefused
			}
		})
		r := request(field)
		r.Body = unreadBody{t}
		assert.Equal(t, http.StatusTeapot, serve(pb, &logical.Request{HTTPRequest: r}).Code, "RefuseRequest answers first")

		// This credential would be answered 401.
		req := &logical.Request{HTTPRequest: request("x"), Credential: &credential.Credential{Type: "unknown"}}
		assert.Equal(t, http.StatusBadRequest, serve(mount(t, nil), req).Code, "the form is read before the credential")
		assert.Empty(t, sent())
	})

	t.Run("over the cap", func(t *testing.T) {
		pb := mount(t, nil)
		pb.SetMaxBodySize(int64(len(field)))
		assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: request(field)}).Code, "at the cap")
		rewritten(t, field)
		pb.SetMaxBodySize(int64(len(field)) - 1)

		r := request(field)
		r.Body = unreadBody{t}
		assert.Equal(t, http.StatusRequestEntityTooLarge, serve(pb, &logical.Request{HTTPRequest: r}).Code, "refused by its length, unread")

		r = request(field)
		r.ContentLength = -1
		assert.Equal(t, http.StatusRequestEntityTooLarge, serve(pb, &logical.Request{HTTPRequest: r}).Code, "of unknown length")

		// Core buffers under its own cap.
		req := &logical.Request{HTTPRequest: request(field)}
		req.SetBufferedBody([]byte(field))
		assert.Equal(t, http.StatusRequestEntityTooLarge, serve(pb, req).Code, "buffered by core")
		assert.Empty(t, sent())
	})

	t.Run("a body core buffered is not read again", func(t *testing.T) {
		r := request(field)
		r.Body = unreadBody{t}
		req := &logical.Request{HTTPRequest: r}
		req.SetBufferedBody([]byte(field))
		assert.Equal(t, http.StatusOK, serve(pb, req).Code)
		rewritten(t, field)
	})
	t.Run("an unauthenticated request is read", func(t *testing.T) {
		req := &logical.Request{HTTPRequest: request("x"), StreamUnauthenticated: true}
		assert.Equal(t, http.StatusBadRequest, serve(pb, req).Code)
		assert.Empty(t, sent())
	})
	t.Run("a dispatch that bypasses parsing is not", func(t *testing.T) {
		pb := mount(t, func(s *ProviderSpec) {
			s.ResolveUpstream = func(*http.Request, string, map[string]any) (Dispatch, bool) {
				return Dispatch{BypassBodyParsing: true}, true
			}
		})
		assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: request("not a form")}).Code)
		assert.Equal(t, []forwarded{{contentType: formType, body: "not a form", length: 10}}, sent())
	})
	t.Run("another type and no body are left alone", func(t *testing.T) {
		r := request("text")
		r.Header.Set("Content-Type", "text/plain")
		assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: r}).Code)
		assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: request("")}).Code)
		assert.Equal(t, []forwarded{{contentType: "text/plain", body: "text", length: 4}, {contentType: formType}}, sent())
	})

	t.Run("concurrent forms keep apart", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				for j := range 25 {
					body := formBody("b", fmt.Sprintf(`%sname="n%d-%d"`, formData, i, j))
					assert.Equal(t, http.StatusOK, serve(pb, &logical.Request{HTTPRequest: request(body)}).Code)
				}
			})
		}
		wg.Wait()
		names := map[string]bool{}
		for _, f := range sent() {
			_, name, _ := strings.Cut(f.body, `name="`)
			name, _, _ = strings.Cut(name, `"`)
			names[name] = true
		}
		assert.Len(t, names, 16*25)
	})

	// Over real connections: what net/http does with the body and its deadline.
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pb.handleGateway(r.Context(), &logical.Request{HTTPRequest: r, ResponseWriter: w, Credential: key})
	}))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()
	const target = "/test/gateway/v1/upload"

	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		client := front.Client()
		if proto == "HTTP/1.1" {
			tr := client.Transport.(*http.Transport).Clone()
			tr.ForceAttemptHTTP2, tr.TLSClientConfig.NextProtos = false, []string{"http/1.1"}
			client = &http.Client{Transport: tr}
			defer tr.CloseIdleConnections()
		}
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, unknown length %v", proto, chunked), func(t *testing.T) {
				r, err := http.NewRequest("POST", front.URL+target, strings.NewReader(string(upload)))
				require.NoError(t, err)
				r.Header.Set("Content-Type", formType)
				if chunked {
					r.ContentLength = -1
					r.Trailer = http.Header{"X-Sum": {"1"}}
				}
				resp, err := client.Do(r)
				require.NoError(t, err)
				resp.Body.Close()
				assert.Equal(t, proto, resp.Proto)
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				rewritten(t, string(upload))
			})
		}
	}

	dial := func(t *testing.T) (net.Conn, *bufio.Reader) {
		c, err := tls.Dial("tcp", front.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		require.NoError(t, err)
		t.Cleanup(func() { c.Close() })
		require.NoError(t, c.SetDeadline(time.Now().Add(10*time.Second)))
		return c, bufio.NewReader(c)
	}
	status := func(t *testing.T, br *bufio.Reader) int {
		resp, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		return resp.StatusCode
	}
	head := func(contentType, headers string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: x\r\nContent-Type: " + contentType + "\r\n" + headers + "\r\n"
	}

	t.Run("Expect: 100-continue", func(t *testing.T) {
		expect := fmt.Sprintf("Expect: 100-continue\r\nContent-Length: %d\r\n", len(field))
		c, br := dial(t)
		_, _ = io.WriteString(c, head(formType, expect))
		assert.Equal(t, http.StatusContinue, status(t, br))
		_, _ = io.WriteString(c, field)
		// The upstream may send a 100 of its own, which the proxy relays.
		code := status(t, br)
		for code == http.StatusContinue {
			code = status(t, br)
		}
		assert.Equal(t, http.StatusOK, code)
		rewritten(t, field)

		c, br = dial(t)
		_, _ = io.WriteString(c, head("multipart/mixed; boundary=b", expect))
		assert.Equal(t, http.StatusUnsupportedMediaType, status(t, br), "refused by its label: the body is not asked for")
	})
	t.Run("a cut chunked body", func(t *testing.T) {
		c, br := dial(t)
		_, _ = fmt.Fprintf(c, "%s%x\r\n%s\r\n", head(formType, "Transfer-Encoding: chunked\r\n"), len(field), field)
		require.NoError(t, c.(*tls.Conn).CloseWrite())
		assert.Equal(t, http.StatusBadRequest, status(t, br))
		assert.Empty(t, sent())
	})
	t.Run("a stalled client", func(t *testing.T) {
		pb.SetTimeout(200 * time.Millisecond)
		defer pb.SetTimeout(30 * time.Second)
		for _, headers := range []string{fmt.Sprintf("Content-Length: %d\r\n", len(field)), "Transfer-Encoding: chunked\r\n"} {
			c, br := dial(t)
			_, _ = io.WriteString(c, head(formType, headers)+"3\r\n")
			assert.Equal(t, http.StatusRequestTimeout, status(t, br), headers)
		}
		// A form refused before it is read is answered too.
		c, br := dial(t)
		_, _ = io.WriteString(c, head("multipart/mixed; boundary=b", "Content-Length: 1000\r\n")+"abc")
		assert.Equal(t, http.StatusUnsupportedMediaType, status(t, br), "refused by its label")
		pb.SetMaxBodySize(999)
		defer pb.SetMaxBodySize(framework.DefaultMaxBodySize)
		c, br = dial(t)
		_, _ = io.WriteString(c, head(formType, "Content-Length: 1000\r\n")+"abc")
		assert.Equal(t, http.StatusRequestEntityTooLarge, status(t, br), "refused by its length")
		assert.Empty(t, sent())
	})
	t.Run("the read deadline", func(t *testing.T) {
		read := func(body string, timeout time.Duration) []time.Time {
			r := request(body)
			r.ContentLength = int64(len(field))
			if timeout > 0 {
				ctx, cancel := context.WithTimeout(r.Context(), timeout)
				defer cancel()
				r = r.WithContext(ctx)
			}
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			_, _ = pb.readForm(&logical.Request{HTTPRequest: r, ResponseWriter: w}, nil, 1<<20)
			return w.deadlines
		}
		got := read(field, time.Hour)
		require.Len(t, got, 2)
		assert.WithinDuration(t, time.Now().Add(time.Hour), got[0], time.Minute, "the mount's timeout")
		assert.Zero(t, got[1], "cleared once the body is read")

		got = read(field[:3], 0)
		require.Len(t, got, 1, "kept when the read fails")
		assert.WithinDuration(t, time.Now().Add(formReadWindow), got[0], 30*time.Second, "a mount without a timeout")

		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		req := &logical.Request{HTTPRequest: request(field), ResponseWriter: w}
		req.SetBufferedBody([]byte(field))
		_, err := pb.readForm(req, nil, 1<<20)
		require.NoError(t, err)
		assert.Empty(t, w.deadlines, "none for a body core buffered")
	})
	t.Run("what described the body as sent is dropped", func(t *testing.T) {
		r := request(field)
		r.ContentLength, r.TransferEncoding, r.Trailer = -1, []string{"chunked"}, http.Header{"X-Sum": {"1"}}
		for _, name := range []string{"Trailer", "Content-Length", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "X-Kept"} {
			r.Header.Set(name, "x")
		}
		_, err := pb.readForm(&logical.Request{HTTPRequest: r}, nil, 1<<20)
		require.NoError(t, err)
		assert.Nil(t, r.TransferEncoding)
		assert.Nil(t, r.Trailer)
		assert.Equal(t, http.Header{"Content-Type": r.Header["Content-Type"], "X-Kept": {"x"}}, r.Header)
	})
}

// deadlineRecorder records the read deadlines set on the connection.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

// The rewrite prefix is the client's own gateway URL: Warden's configured base,
// the namespace and mount, and the role segment only when the client put it in
// the path. Without a base there is nothing to rewrite onto.
func TestRewritePrefix(t *testing.T) {
	const base = "https://warden.example.com"
	pb := &proxyBackend{externalBaseURL: func(context.Context) string { return base + "/" }}
	root := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	child := namespace.ContextWithNamespace(context.Background(), &namespace.Namespace{ID: "c", Path: "team-a/"})

	cases := []struct {
		ctx       context.Context
		auditPath string
		want      string
	}{
		{root, "role/m365/gateway/v1.0/me/messages", base + "/v1/msgraph/role/m365/gateway"},
		{root, "gateway/v1.0/me", base + "/v1/msgraph/gateway"},
		{root, "role/gateway/gateway/v1.0/me", base + "/v1/msgraph/role/gateway/gateway"},
		{child, "gateway/v1.0/me", base + "/v1/team-a/msgraph/gateway"},
		{root, "gateway", base + "/v1/msgraph/gateway"},
		{root, "role/m365/gateway", base + "/v1/msgraph/role/m365/gateway"},
		{root, "config", ""},
		{root, "role//gateway/v1.0", ""},
		{root, "role/m365/gateway-prod/v1.0", ""},
	}
	for _, tc := range cases {
		ns, err := namespace.FromContext(tc.ctx)
		require.NoError(t, err)
		// As the router sets it: the mount point carries the namespace.
		got := pb.rewritePrefix(tc.ctx, &logical.Request{MountPoint: ns.Path + "msgraph/", AuditPath: tc.auditPath})
		assert.Equal(t, tc.want, got, tc.auditPath)
	}

	assert.Empty(t, (&proxyBackend{}).rewritePrefix(root, &logical.Request{MountPoint: "m/", AuditPath: "gateway/x"}),
		"no external base: nothing to rewrite onto")
	empty := &proxyBackend{externalBaseURL: func(context.Context) string { return "" }}
	assert.Empty(t, empty.rewritePrefix(root, &logical.Request{MountPoint: "m/", AuditPath: "gateway/x"}))
}

// A spec that asks for it gets the upstream response, with the prefix, through
// the proxy's response hook; without an external base the response is untouched
// unless the spec set RewriteWithoutPrefix, when the hook decides.
func TestHandleGateway_RewriteResponse(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"next":"upstream"}`))
	}))
	defer upstream.Close()

	var seen []RewriteContext
	var acceptEncoding []string
	spec := testSpec()
	spec.RewriteResponse = func(r *http.Request, _ map[string]any) bool { return r.Method == http.MethodGet }
	spec.ModifyResponse = func(resp *http.Response, rc RewriteContext) error {
		seen = append(seen, rc)
		acceptEncoding = append(acceptEncoding, resp.Request.Header.Get("Accept-Encoding"))
		if rc.Prefix == "" {
			// What a spec deciding the unrewritable case may do: refuse it.
			return fmt.Errorf("nothing to rewrite onto")
		}
		resp.Body = io.NopCloser(strings.NewReader(`{"next":"rewritten"}`))
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		return nil
	}

	call := func(pb *proxyBackend) (int, string) {
		rec := httptest.NewRecorder()
		ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
		httpReq := httptest.NewRequest(http.MethodGet, "/test/role/r/gateway/v1/list", nil).WithContext(ctx)
		httpReq.Header.Set("Accept-Encoding", "identity")
		pb.handleGateway(ctx, &logical.Request{
			HTTPRequest: httpReq, ResponseWriter: rec,
			MountPoint: "test/", AuditPath: "role/r/gateway/v1/list",
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "sk-test"}},
		})
		return rec.Code, rec.Body.String()
	}

	pb := setupBackend(t, spec).(*proxyBackend)
	pb.providerURL = upstream.URL
	pb.StreamingBackend.InitProxy(upstream.Client().Transport)
	pb.installMCPListFilter()
	pb.extraState = map[string]any{"setting": "value"}
	_, body := call(pb)
	assert.JSONEq(t, `{"next":"upstream"}`, body, "no external base: untouched")
	assert.Empty(t, seen, "and the hook is not called")

	pb.externalBaseURL = func(context.Context) string { return "https://warden.example.com" }
	_, body = call(pb)
	assert.JSONEq(t, `{"next":"rewritten"}`, body)
	require.Len(t, seen, 1)
	assert.Equal(t, "https://warden.example.com/v1/test/role/r/gateway", seen[0].Prefix)
	assert.Equal(t, upstream.URL, seen[0].UpstreamBase)
	assert.Equal(t, "value", seen[0].State["setting"], "the mount's state, as RewriteResponse saw it")
	assert.Positive(t, seen[0].MaxBodySize)
	assert.Empty(t, acceptEncoding[0], "the body is read, so it arrives uncompressed")

	// A spec that decides the unrewritable case is called with no prefix, gets
	// the response as the client asked for it, and may refuse it.
	pb.spec.RewriteWithoutPrefix = true
	pb.externalBaseURL = nil
	status, _ := call(pb)
	assert.Equal(t, http.StatusBadGateway, status)
	require.Len(t, seen, 2)
	assert.Empty(t, seen[1].Prefix)
	assert.Equal(t, "value", seen[1].State["setting"])
	assert.Positive(t, seen[1].MaxBodySize)
	assert.Equal(t, "identity", acceptEncoding[1], "nothing to rewrite onto, so the client's encoding is kept")
}

// A provider that asks for it gets the client's escaping of the gateway path
// on the wire; without it, the decoded path is escaped once, as before.
func TestHandleGateway_PreserveEscapedPath(t *testing.T) {
	var target string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target = r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	for _, on := range []bool{true, false} {
		spec := testSpec()
		spec.PreserveEscapedPath = func(map[string]any) bool { return on }
		pb := setupBackend(t, spec).(*proxyBackend)
		pb.providerURL = upstream.URL + "/root"
		pb.StreamingBackend.InitProxy(upstream.Client().Transport)

		for _, tc := range []struct{ sent, kept, decoded string }{
			{"projects/team%2Fproject?page=2", "/root/api/v4/projects/team%2Fproject?page=2", "/root/api/v4/projects/team/project?page=2"},
			{"projects/team%2fproject", "/root/api/v4/projects/team%2fproject", "/root/api/v4/projects/team/project"},
			{"projects/12/repository/files/lib%2Fclass%2Erb/raw", "/root/api/v4/projects/12/repository/files/lib%2Fclass%2Erb/raw", "/root/api/v4/projects/12/repository/files/lib/class.rb/raw"},
			{"user", "/root/api/v4/user", "/root/api/v4/user"},
		} {
			r := httptest.NewRequest(http.MethodGet, "/v1/test/role/r/gateway/api/v4/"+tc.sent, nil)
			rec := httptest.NewRecorder()
			pb.handleGateway(context.Background(), &logical.Request{
				HTTPRequest: r, ResponseWriter: rec,
				Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "test"}},
			})
			require.Equal(t, http.StatusNoContent, rec.Code, tc.sent)
			want := tc.decoded
			if on {
				want = tc.kept
			}
			assert.Equal(t, want, target, "on=%v %s", on, tc.sent)
		}
	}
}

// With a renderer the refusal is answered in the provider's error shape.
func TestHandleGateway_RefuseRequestRendered(t *testing.T) {
	spec := testSpec()
	spec.RefuseRequest = func(*logical.Request, string, map[string]any) (int, error) {
		return http.StatusBadRequest, fmt.Errorf("no")
	}
	var got *logical.GatewayFailure
	spec.RenderGatewayError = func(_ *http.Request, f *logical.GatewayFailure) *logical.Response {
		got = f
		return &logical.Response{StatusCode: f.Status, Body: []byte(`{"rendered":true}`)}
	}
	pb := setupBackend(t, spec).(*proxyBackend)

	rec := httptest.NewRecorder()
	pb.handleGateway(context.Background(), &logical.Request{
		HTTPRequest: httptest.NewRequest("GET", "/test/gateway/v1/x", nil), ResponseWriter: rec,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.JSONEq(t, `{"rendered":true}`, rec.Body.String())
	require.NotNil(t, got)
	assert.Equal(t, logical.GatewayFailureBadRequest, got.Class)
}

// A mount, namespace or role whose name only starts with "gateway" is not the
// gateway: the upstream gets the path after the real one.
func TestPathAfterGateway_NameStartingWithGateway(t *testing.T) {
	for path, want := range map[string]string{
		"/v1/gateway-prod/gateway/v1.0/me":        "/v1.0/me",
		"/v1/graph/role/gateways/gateway/v1.0/me": "/v1.0/me",
		"/v1/gateways/graph/gateway/v1.0/me":      "/v1.0/me",
	} {
		got, ok := PathAfterGateway(path)
		assert.True(t, ok, path)
		assert.Equal(t, want, got, path)
	}
	_, ok := PathAfterGateway("/v1/gateway-prod/config")
	assert.False(t, ok, "no segment is the gateway")
}

// A provider that carries no git says so of every request, and one that does is
// asked.
func TestProxyBackend_GitPush(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/x/gateway/o/r.git/git-receive-pack", nil)
	_, push := (&proxyBackend{spec: &ProviderSpec{}}).GitPush(r)
	assert.False(t, push)

	canonical, push := (&proxyBackend{spec: &ProviderSpec{
		GitPush: func(got *http.Request) (func(string) (string, string, bool), bool) {
			return func(option string) (string, string, bool) { return option, "", true }, got == r
		},
	}}).GitPush(r)
	assert.True(t, push)
	assert.NotNil(t, canonical)
}
