package forgejo

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newBackend(t *testing.T, config map[string]any) (logical.Backend, error) {
	t.Helper()
	gl, _ := logger.NewGatedLogger(&logger.Config{Level: logger.ErrorLevel, Format: logger.DefaultFormat}, logger.GatedWriterConfig{InitialState: logger.GateOpen})
	return Factory(t.Context(), &logical.BackendConfig{
		StorageView: &sdklogical.InmemStorage{}, Logger: gl, Config: config,
		ExternalBaseURL: func(context.Context) string { return "https://warden.example.com" },
	})
}

func TestSpec_Config(t *testing.T) {
	for addr, valid := range map[string]bool{
		"https://git.example.com":            true,
		"https://git.example.com/":           true,
		"https://example.com/forge":          true,
		"":                                   false,
		"git.example.com":                    false,
		"http://git.example.com":             false,
		"https://git.example.com/api/v1":     false,
		"https://git.example.com/api/v1/":    false,
		"https://example.com/forge/api/v1//": false,
	} {
		_, err := newBackend(t, map[string]any{"forgejo_url": addr, "auto_auth_path": "auth/jwt/"})
		assert.Equal(t, valid, err == nil, "%q: %v", addr, err)
	}
	_, err := newBackend(t, map[string]any{"auto_auth_path": "auth/jwt/"})
	assert.ErrorContains(t, err, "forgejo_url is required")

	b, err := newBackend(t, map[string]any{"forgejo_url": "https://git.example.com/", "auto_auth_path": "auth/jwt/"})
	require.NoError(t, err)
	require.NoError(t, b.Initialize(t.Context()))
	config := func(op logical.Operation, data map[string]any) *logical.Response {
		resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: "config", Data: data})
		require.NoError(t, err)
		return resp
	}

	resp := config(logical.UpdateOperation, map[string]any{"forgejo_url": "https://git.example.com/api/v1/", "git_max_body_size": 5 << 20})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.ErrorContains(t, resp.Err, "without /api/v1")
	got := config(logical.ReadOperation, nil).Data
	assert.Equal(t, "https://git.example.com", got["forgejo_url"])
	assert.EqualValues(t, int64(2<<30), got["git_max_body_size"], "a refused write changes nothing")

	resp = config(logical.UpdateOperation, map[string]any{"forgejo_url": "https://forge.example.com", "git_max_body_size": 5 << 20})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	got = config(logical.ReadOperation, nil).Data
	assert.Equal(t, "https://forge.example.com", got["forgejo_url"])
	assert.EqualValues(t, int64(5<<20), got["git_max_body_size"])
	assert.Equal(t, true, got["rewrite_links"], "on unless turned off")
	assert.Equal(t, "", got["forgejo_external_url"])

	resp = config(logical.UpdateOperation, map[string]any{"rewrite_links": false, "forgejo_external_url": "https://git.example.com/forge/"})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	got = config(logical.ReadOperation, nil).Data
	assert.Equal(t, false, got["rewrite_links"])
	assert.Equal(t, "https://git.example.com/forge", got["forgejo_external_url"])
	for bad, want := range map[string]string{
		"https://git.example.com/api/v1/": "forgejo_external_url is the address of Forgejo itself, without /api/v1",
		"git.example.com":                 "forgejo_external_url must be an http or https URL",
	} {
		resp = config(logical.UpdateOperation, map[string]any{"rewrite_links": true, "forgejo_external_url": bad})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, bad)
		assert.ErrorContains(t, resp.Err, want)
		assert.Equal(t, false, config(logical.ReadOperation, nil).Data["rewrite_links"], "a refused write changes nothing")
		_, err = newBackend(t, map[string]any{"forgejo_url": "https://git.example.com", "auto_auth_path": "auth/jwt/", "forgejo_external_url": bad})
		assert.ErrorContains(t, err, want)
	}
}

// The mount takes its two principals as githttp.ExtractTokens does: a
// certificate frees the password for the user only when there is a user leg.
func TestSpec_ExtractToken(t *testing.T) {
	r := httptest.NewRequest("GET", "/v1/forgejo/gateway/acme/widgets.git/info/refs", nil)
	r.SetBasicAuth("forgejo-dev", "eyJ.a.b")
	r = r.WithContext(listener.WithForwardedClientCert(r.Context(), &x509.Certificate{}))
	agent, user := Spec.ExtractToken(r, false)
	assert.Equal(t, [2]string{"eyJ.a.b", ""}, [2]string{agent, user})
	agent, user = Spec.ExtractToken(r, true)
	assert.Equal(t, [2]string{"", "eyJ.a.b"}, [2]string{agent, user})
}

// Forgejo receives the credential Warden injects and none of the client's own,
// on REST and on Git.
func TestGateway_ClientCredentialsAreNotForwarded(t *testing.T) {
	var got *http.Request
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	b, err := newBackend(t, map[string]any{
		"forgejo_url": upstream.URL + "/forge", "auto_auth_path": "auth/jwt/", "tls_skip_verify": true,
	})
	require.NoError(t, err)

	own := []string{"Cookie", "Signature", "X-Ssh-Certificate", "X-Webauth-User", "X-Webauth-Email", "X-Webauth-Fullname"}
	for path, want := range map[string]string{
		"api/v1/user":                "Bearer secret",
		"acme/widgets.git/info/refs": "Basic d2FyZGVuOnNlY3JldA==",
	} {
		r := httptest.NewRequest("GET", "/v1/forgejo/gateway/"+path, nil)
		if strings.HasSuffix(path, "/info/refs") {
			r.URL.RawQuery = "service=git-upload-pack"
		}
		r.Header.Set("Authorization", "Bearer client")
		r.Header.Set("Accept-Language", "fr")
		for _, name := range own {
			r.Header.Set(name, "client")
		}
		w := httptest.NewRecorder()
		_, err := b.HandleRequest(t.Context(), &logical.Request{
			Path: "gateway/" + path, HTTPRequest: r, ResponseWriter: w, Streamed: true,
			Credential: &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "secret"}},
		})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", path, w.Body)
		assert.Equal(t, "/forge/"+path, got.URL.Path)
		assert.Equal(t, []string{want}, got.Header["Authorization"], path)
		assert.Equal(t, "fr", got.Header.Get("Accept-Language"), path)
		for _, name := range own {
			assert.Empty(t, got.Header.Get(name), "%s: %s", path, name)
		}
	}
}

// A REST body is read for policy; Git's is not.
func TestGateway_BodyParsing(t *testing.T) {
	b, err := newBackend(t, map[string]any{"forgejo_url": forgejoURL, "auto_auth_path": "auth/jwt/"})
	require.NoError(t, err)
	parses := func(path string) bool {
		r := httptest.NewRequest("POST", "/v1/forgejo/role/r/gateway/"+path, strings.NewReader("{}"))
		return b.(logical.StreamBodyParser).ShouldParseStreamBody(r)
	}
	assert.True(t, parses("api/v1/repos/acme/widgets/issues"))
	assert.True(t, parses("api/v1/repos/acme/widgets/contents/x.git/git-receive-pack"), "a file named like a Git path")
	assert.False(t, parses("acme/widgets.git/git-receive-pack"))
	assert.Equal(t, framework.DefaultMaxBodySize, b.(logical.StreamBodyLimiter).StreamBodyLimit(
		httptest.NewRequest("POST", "/v1/forgejo/gateway/api/v1/repos/acme/widgets/issues", nil)))
}
