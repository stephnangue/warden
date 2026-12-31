package githttp

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/hashicorp/go-multierror"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsSmartHTTPPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/owner/repo.git/info/refs", true},
		{"/owner/repo.git/git-upload-pack", true},
		{"/owner/repo.git/git-receive-pack", true},
		{"/nested/group/repo.git/info/refs", true},
		// Non-git
		{"/repos/owner/repo", false},
		{"/user", false},
		{"/repos/owner/repo.git", false},          // no smart-HTTP suffix
		{"/repos/owner/repo.git/contents", false}, // arbitrary subpath
		{"", false},
		{"/", false},
		// A REST path that ends like a Git one
		{"/api/v4/projects/1/repository/files/x.git/info/refs", false},
		{"/api/v4/projects/1/repository/files/x.git/git-receive-pack", false},
		{"/api/v3/repos/o/r/contents/x.git/git-upload-pack", false},
		{"/api/v10/x.git/info/refs", false},
		// Close to a REST path, but a repository
		{"/api/v4.git/info/refs", true},
		{"/api/v/repo.git/info/refs", true},
		{"/api/v4x/repo.git/info/refs", true},
		{"/api/repo.git/info/refs", true},
		{"/group/api/v4/repo.git/info/refs", true},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, IsSmartHTTPPath(tc.path))
			assert.Zero(t, testing.AllocsPerRun(100, func() { IsSmartHTTPPath(tc.path) }))
		})
	}
}

// The three hooks take a request for Git by one rule: a method Git sends, to a
// Git path. Any other is a REST request: core reads its body for policy.
func TestBuildHooks_GitRequest(t *testing.T) {
	h := testHooks(t)
	const (
		gitPath  = "/v1/github/gateway/owner/repo.git/info/refs"
		restPath = "/v1/github/gateway/api/v4/projects/1/repository/files/x.git%2Finfo%2Frefs"
	)
	for _, tc := range []struct {
		method, path string
		git          bool
	}{
		{"GET", gitPath, true},
		{"HEAD", gitPath, true},
		{"POST", gitPath, true},
		{"PUT", gitPath, false},
		{"PATCH", gitPath, false},
		{"DELETE", gitPath, false},
		{"OPTIONS", gitPath, false},
		{"post", gitPath, false},
		{"GET", restPath, false},
		{"POST", restPath, false},
		{"PUT", restPath, false},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			assert.Equal(t, tc.git, h.IsUnauthenticatedRequest(r, r.URL.Path))

			d, ok := h.ResolveUpstream(r, "https://api.github.com", nil)
			assert.Equal(t, tc.git, ok)
			assert.Equal(t, tc.git, d.BypassBodyParsing)

			r.SetBasicAuth("contributor", "jwt")
			assert.Equal(t, tc.git, h.GetAuthRoleFromRequest(r) == "contributor")
		})
	}
}

// A POST to a Git smart-HTTP path carries the one Content-Type Git sends there.
func TestCheckRequestType(t *testing.T) {
	const (
		upload  = "application/x-git-upload-pack-request"
		receive = "application/x-git-receive-pack-request"
		form    = "application/x-www-form-urlencoded"

		uploadPath  = "/v1/gitlab/gateway/group/repo.git/git-upload-pack"
		receivePath = "/v1/gitlab/gateway/group/repo.git/git-receive-pack"
		refsPath    = "/v1/gitlab/gateway/group/repo.git/info/refs"
	)
	request := func(method, path string, labels ...string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader("x"))
		if labels != nil {
			r.Header["Content-Type"] = labels
		}
		return r
	}
	gzipped := request("POST", uploadPath, upload)
	gzipped.Header.Set("Content-Encoding", "gzip")

	for _, tc := range []struct {
		name    string
		r       *http.Request
		refused bool
	}{
		{"fetch", request("POST", uploadPath, upload), false},
		{"push", request("POST", receivePath, receive), false},
		{"push, role in the path", request("POST", "/v1/gitlab/role/r/gateway/group/repo.git/git-receive-pack", receive), false},
		{"fetch, gzip", gzipped, false},
		{"GET info/refs", request("GET", refsPath), false},
		{"GET with a form label", request("GET", receivePath, form), false},
		{"form on a REST path", request("POST", "/v1/gitlab/gateway/api/v4/projects/1/issues", form), false},
		{"a trailing slash is not a Git path", request("POST", receivePath+"/", form), false},
		{"JSON on a REST path that ends like a Git one", request("POST", "/v1/gitlab/gateway/api/v4/projects/1/repository/files/x.git%2Fgit-receive-pack", "application/json"), false},

		{"the other service's type on a push", request("POST", receivePath, upload), true},
		{"the other service's type on a fetch", request("POST", uploadPath, receive), true},
		{"a parameter", request("POST", receivePath, receive+"; charset=utf-8"), true},
		{"another letter case", request("POST", receivePath, "application/x-Git-receive-pack-request"), true},
		{"two headers", request("POST", receivePath, receive, form), true},
		{"no header", request("POST", receivePath), true},
		{"form", request("POST", receivePath, form), true},
		{"form, role in the path", request("POST", "/v1/gitlab/role/r/gateway/group/repo.git/git-receive-pack", form), true},
		{"multipart", request("POST", uploadPath, "multipart/form-data; boundary=b"), true},
		{"JSON", request("POST", receivePath, "application/json"), true},
		{"POST info/refs", request("POST", refsPath, upload), true},
		{"POST info/refs, no header", request("POST", refsPath), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, err := CheckRequestType(tc.r)
			if tc.refused {
				assert.Equal(t, http.StatusUnsupportedMediaType, status)
				assert.ErrorIs(t, err, errRequestType)
				return
			}
			assert.Zero(t, status)
			assert.NoError(t, err)
			assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = CheckRequestType(tc.r) }))
		})
	}

	// Every path whose body core skips is one the check covers.
	for _, suffix := range smartHTTPSuffixes {
		status, err := CheckRequestType(request("POST", "/v1/gitlab/gateway/group/repo"+suffix, form))
		assert.Equal(t, http.StatusUnsupportedMediaType, status, suffix)
		assert.Error(t, err, suffix)
	}
}

func TestPathAfterGateway(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"/v1/github/gateway/owner/repo.git/info/refs", "/owner/repo.git/info/refs"},
		{"/v1/github/role/foo/gateway/owner/repo.git/info/refs", "/owner/repo.git/info/refs"},
		{"/v1/github/gateway/", "/"},
		{"/v1/github/gateway", ""},
		// No /gateway segment — returned unchanged (defensive)
		{"/v1/github/something", "/v1/github/something"},
		{"", ""},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, pathAfterGateway(tc.in))
		})
	}
}

// TestExtractTokens is the matrix of ExtractTokens' comment, row by row.
func TestExtractTokens(t *testing.T) {
	const jwt = "eyJ.a.b"
	for _, tc := range []struct {
		name, warden, agentToken, bearer, password string
		cert                                       bool
		agentOff, agentOn, userOn                  string
	}{
		{name: "Bearer", bearer: "u", agentOff: "u", agentOn: "u"},
		{name: "Warden token and Bearer", warden: "w", bearer: "u", agentOff: "w", agentOn: "w"},
		{name: "agent token and Bearer", agentToken: "a", bearer: "u", agentOff: "u", agentOn: "a", userOn: "u"},
		{name: "certificate and Bearer", cert: true, bearer: "u", agentOff: "u", userOn: "u"},
		{name: "certificate only", cert: true},
		{name: "JWT password", password: jwt, agentOff: jwt, agentOn: jwt},
		{name: "certificate and JWT password", cert: true, password: jwt, agentOff: jwt, userOn: jwt},
		{name: "placeholder password", password: "x", agentOff: "x", agentOn: "x"},
		{name: "certificate and placeholder password", cert: true, password: "x", agentOff: "x"},
		{name: "agent token and JWT password", agentToken: "a", password: jwt, agentOff: jwt, agentOn: "a", userOn: jwt},
		{name: "nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/github/gateway/owner/repo.git/info/refs", nil)
			if tc.password != "" {
				r.SetBasicAuth("role", tc.password)
			}
			for header, value := range map[string]string{
				"X-Warden-Token": tc.warden, "X-Warden-Agent-Token": tc.agentToken,
			} {
				if value != "" {
					r.Header.Set(header, value)
				}
			}
			if tc.bearer != "" {
				r.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			if tc.cert {
				r = r.WithContext(listener.WithForwardedClientCert(r.Context(), &x509.Certificate{}))
			}
			agent, user := ExtractTokens(r, false)
			assert.Equal(t, [2]string{tc.agentOff, ""}, [2]string{agent, user}, "user leg off")
			agent, user = ExtractTokens(r, true)
			assert.Equal(t, [2]string{tc.agentOn, tc.userOn}, [2]string{agent, user}, "user leg on")
		})
	}
}

// hooks for tests: a GitHub-flavoured Options that the helper functions reuse.
func testHooks(t *testing.T) Hooks {
	t.Helper()
	return BuildHooks(Options{
		BasicAuthUsername: "x-access-token",
		Tokens:            map[string]string{credential.TypeGitHubToken: "token"},
		DeriveGitURL: func(s string) string {
			if s == "https://api.github.com" {
				return "https://github.com"
			}
			if strings.HasSuffix(s, "/api/v3") {
				return strings.TrimSuffix(s, "/api/v3")
			}
			return s
		},
	})
}

func TestBuildHooks_CredentialExtractor(t *testing.T) {
	h := testHooks(t)

	t.Run("PAT formatted as Basic with configured username", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		require.True(t, ok)

		headers, err := d.ExtractCredentials(&logical.Request{
			Credential: &credential.Credential{
				Type: credential.TypeGitHubToken,
				Data: map[string]string{"token": "ghp_abc123"},
			},
		})
		require.NoError(t, err)
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghp_abc123"))
		assert.Equal(t, expected, headers["Authorization"])
	})

	t.Run("nil credential rejected", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		require.True(t, ok)
		_, err := d.ExtractCredentials(&logical.Request{})
		assert.ErrorContains(t, err, "no credential available")
	})

	t.Run("wrong credential type rejected", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		require.True(t, ok)
		_, err := d.ExtractCredentials(&logical.Request{
			Credential: &credential.Credential{Type: credential.TypeAPIKey},
		})
		assert.ErrorContains(t, err, "unsupported credential type")
	})

	t.Run("missing token field rejected", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		require.True(t, ok)
		_, err := d.ExtractCredentials(&logical.Request{
			Credential: &credential.Credential{
				Type: credential.TypeGitHubToken,
				Data: map[string]string{},
			},
		})
		assert.ErrorContains(t, err, "credential missing token field")
	})
}

// Each type in Options.Tokens is read from its own field.
func TestBuildHooks_CredentialTypes(t *testing.T) {
	h := BuildHooks(Options{
		BasicAuthUsername: "oauth2",
		Tokens: map[string]string{
			credential.TypeGitLabAccessToken: "access_token",
			credential.TypeAPIKey:            "api_key",
		},
	})
	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
	d, ok := h.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)

	for credType, field := range map[string]string{credential.TypeGitLabAccessToken: "access_token", credential.TypeAPIKey: "api_key"} {
		headers, err := d.ExtractCredentials(&logical.Request{
			Credential: &credential.Credential{Type: credType, Data: map[string]string{field: "glpat"}},
		})
		require.NoError(t, err, credType)
		assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("oauth2:glpat")), headers["Authorization"], credType)

		_, err = d.ExtractCredentials(&logical.Request{
			Credential: &credential.Credential{Type: credType, Data: map[string]string{"token": "glpat"}},
		})
		assert.ErrorContains(t, err, "credential missing "+field+" field", credType)
	}
	_, err := d.ExtractCredentials(&logical.Request{
		Credential: &credential.Credential{Type: credential.TypeGitHubToken, Data: map[string]string{"token": "ghp"}},
	})
	assert.ErrorContains(t, err, "unsupported credential type")
}

func TestBuildHooks_ResolveUpstream(t *testing.T) {
	h := testHooks(t)

	t.Run("git path → dispatch with binary-safe defaults", func(t *testing.T) {
		state := map[string]any{"git_max_body_size": int64(3 * 1024 * 1024 * 1024)}
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", state)
		require.True(t, ok)
		assert.Equal(t, "https://github.com", d.UpstreamURL)
		assert.NotNil(t, d.ExtractCredentials)
		assert.True(t, d.SkipDefaultAccept)
		assert.True(t, d.SkipDynamicHeaders)
		assert.True(t, d.BypassBodyParsing)
		assert.Equal(t, int64(3*1024*1024*1024), d.MaxBodySize)
	})

	t.Run("empty state uses default body-size cap", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/github/gateway/owner/repo.git/git-receive-pack", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		require.True(t, ok)
		assert.Equal(t, DefaultMaxBodySize, d.MaxBodySize)
	})

	t.Run("REST path → ok=false, empty dispatch", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/repos/owner/repo", nil)
		d, ok := h.ResolveUpstream(r, "https://api.github.com", map[string]any{})
		assert.False(t, ok)
		assert.Equal(t, httpproxy.Dispatch{}, d)
	})

	t.Run("DeriveGitURL closure invoked with providerURL", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/org/repo.git/info/refs", nil)
		d, ok := h.ResolveUpstream(r, "https://ghe.example.com/api/v3", map[string]any{})
		require.True(t, ok)
		assert.Equal(t, "https://ghe.example.com", d.UpstreamURL)
	})
}

func TestBuildHooks_NilDeriveGitURLSubstitutesIdentity(t *testing.T) {
	h := BuildHooks(Options{
		BasicAuthUsername: "oauth2",
		Tokens:            map[string]string{credential.TypeGitLabAccessToken: "access_token"},
		// DeriveGitURL intentionally nil.
	})
	r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
	d, ok := h.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)
	assert.Equal(t, "https://gitlab.com", d.UpstreamURL, "nil DeriveGitURL must substitute identity, not panic")
}

func TestBuildHooks_GetAuthRoleFromRequest(t *testing.T) {
	h := testHooks(t)

	t.Run("git path with Basic Auth user → returns role", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/owner/repo.git/info/refs", nil)
		r.SetBasicAuth("contributor", "jwt-or-placeholder")
		assert.Equal(t, "contributor", h.GetAuthRoleFromRequest(r))
	})

	t.Run("git path without Basic Auth → empty", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/owner/repo.git/info/refs", nil)
		assert.Empty(t, h.GetAuthRoleFromRequest(r))
	})

	t.Run("git path with empty Basic Auth user → empty", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/owner/repo.git/info/refs", nil)
		r.SetBasicAuth("", "jwt")
		assert.Empty(t, h.GetAuthRoleFromRequest(r))
	})

	t.Run("REST path with Basic Auth user → empty (username not consumed for REST)", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/github/gateway/user", nil)
		r.SetBasicAuth("contributor", "jwt")
		assert.Empty(t, h.GetAuthRoleFromRequest(r))
	})
}

func TestBuildHooks_IsUnauthenticatedRequest(t *testing.T) {
	h := testHooks(t)
	gitPath := "gateway/owner/repo.git/info/refs"
	roleGitPath := "role/admin/gateway/owner/repo.git/info/refs"

	t.Run("mount-relative git path without Authorization → true", func(t *testing.T) {
		assert.True(t, h.IsUnauthenticatedRequest(httptest.NewRequest("GET", "/"+gitPath, nil), gitPath))
	})
	t.Run("mount-relative role/X/gateway git path without Authorization → true", func(t *testing.T) {
		assert.True(t, h.IsUnauthenticatedRequest(httptest.NewRequest("GET", "/"+roleGitPath, nil), roleGitPath))
	})
	t.Run("git path with Basic Authorization → false", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/"+gitPath, nil)
		r.SetBasicAuth("role", "jwt")
		assert.False(t, h.IsUnauthenticatedRequest(r, gitPath))
	})
	t.Run("git path with Bearer → false", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/"+gitPath, nil)
		r.Header.Set("Authorization", "Bearer xyz")
		assert.False(t, h.IsUnauthenticatedRequest(r, gitPath))
	})
	t.Run("git path with empty Basic password → false (edge case)", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/"+gitPath, nil)
		r.SetBasicAuth("role", "")
		assert.False(t, h.IsUnauthenticatedRequest(r, gitPath))
	})
	t.Run("non-git mount-relative path → false", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/gateway/user", nil)
		assert.False(t, h.IsUnauthenticatedRequest(r, "gateway/user"))
	})
	t.Run("nil request → false", func(t *testing.T) {
		assert.False(t, h.IsUnauthenticatedRequest(nil, gitPath))
	})
	t.Run("git-upload-pack endpoint → true", func(t *testing.T) {
		p := "gateway/owner/repo.git/git-upload-pack"
		assert.True(t, h.IsUnauthenticatedRequest(httptest.NewRequest("POST", "/"+p, nil), p))
	})
	t.Run("git-receive-pack endpoint → true", func(t *testing.T) {
		p := "gateway/owner/repo.git/git-receive-pack"
		assert.True(t, h.IsUnauthenticatedRequest(httptest.NewRequest("POST", "/"+p, nil), p))
	})
	t.Run("URL-shape path also works (shape-robust)", func(t *testing.T) {
		urlPath := "/v1/github/gateway/owner/repo.git/info/refs"
		assert.True(t, h.IsUnauthenticatedRequest(httptest.NewRequest("GET", urlPath, nil), urlPath))
	})
}

// --- config helpers ---

func makeFieldData(raw map[string]interface{}) *framework.FieldData {
	return &framework.FieldData{
		Raw: raw,
		Schema: map[string]*framework.FieldSchema{
			"git_max_body_size": MaxBodySizeField(),
		},
	}
}

func TestMaxBodySizeField(t *testing.T) {
	f := MaxBodySizeField()
	assert.Equal(t, framework.TypeInt64, f.Type)
	assert.Equal(t, DefaultMaxBodySize, f.Default)
	assert.Contains(t, f.Description, "Git smart-HTTP")
}

func TestReadMaxBodySize(t *testing.T) {
	t.Run("set value returned as-is", func(t *testing.T) {
		state := map[string]any{"git_max_body_size": int64(3 * 1024 * 1024 * 1024)}
		assert.Equal(t, int64(3*1024*1024*1024), ReadMaxBodySize(state))
	})
	t.Run("missing key → default", func(t *testing.T) {
		assert.Equal(t, DefaultMaxBodySize, ReadMaxBodySize(map[string]any{}))
	})
	t.Run("zero value → default", func(t *testing.T) {
		state := map[string]any{"git_max_body_size": int64(0)}
		assert.Equal(t, DefaultMaxBodySize, ReadMaxBodySize(state))
	})
	t.Run("negative value → default", func(t *testing.T) {
		state := map[string]any{"git_max_body_size": int64(-1)}
		assert.Equal(t, DefaultMaxBodySize, ReadMaxBodySize(state))
	})
}

func TestWriteMaxBodySize(t *testing.T) {
	t.Run("valid value written to state", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{"git_max_body_size": int64(3 * 1024 * 1024 * 1024)})
		state := map[string]any{}
		require.NoError(t, WriteMaxBodySize(d, state))
		assert.Equal(t, int64(3*1024*1024*1024), state["git_max_body_size"])
	})
	t.Run("absent field is no-op", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{})
		state := map[string]any{}
		require.NoError(t, WriteMaxBodySize(d, state))
		assert.NotContains(t, state, "git_max_body_size")
	})
	t.Run("below minimum rejected", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{"git_max_body_size": int64(1024)})
		state := map[string]any{}
		err := WriteMaxBodySize(d, state)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "at least")
		assert.NotContains(t, state, "git_max_body_size", "rejected write must not mutate state")
	})
	t.Run("above maximum rejected", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{"git_max_body_size": int64(20 * 1024 * 1024 * 1024)})
		state := map[string]any{}
		err := WriteMaxBodySize(d, state)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not exceed")
		assert.NotContains(t, state, "git_max_body_size")
	})
	t.Run("exact minimum accepted", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{"git_max_body_size": MinMaxBodySize})
		state := map[string]any{}
		require.NoError(t, WriteMaxBodySize(d, state))
		assert.Equal(t, MinMaxBodySize, state["git_max_body_size"])
	})
	t.Run("exact maximum accepted", func(t *testing.T) {
		d := makeFieldData(map[string]interface{}{"git_max_body_size": MaxMaxBodySize})
		state := map[string]any{}
		require.NoError(t, WriteMaxBodySize(d, state))
		assert.Equal(t, MaxMaxBodySize, state["git_max_body_size"])
	})
}

func TestInitializeMaxBodySize(t *testing.T) {
	t.Run("config value loaded into state", func(t *testing.T) {
		config := map[string]any{"git_max_body_size": int64(5 * 1024 * 1024 * 1024)}
		state := map[string]any{}
		InitializeMaxBodySize(config, state)
		assert.Equal(t, int64(5*1024*1024*1024), state["git_max_body_size"])
	})
	t.Run("missing config falls back to default", func(t *testing.T) {
		state := map[string]any{}
		InitializeMaxBodySize(map[string]any{}, state)
		assert.Equal(t, DefaultMaxBodySize, state["git_max_body_size"])
	})
}

// ---- The head of a push ----

const (
	zeroID = "0000000000000000000000000000000000000000"
	idA    = "0a53e9ddeaddad63ad106860237bbf53411d11a7"
	idB    = "441b40d833fdfa93eb2908e52742248faf0ee993"
	zero64 = zeroID + "000000000000000000000000"
	id64   = idA + "0123456789abcdef01234567"

	// stockCaps is what git 2.50 sends, with its leading space.
	stockCaps = " report-status-v2 side-band-64k object-format=sha1 agent=git/2.50.1"
	optCaps   = " report-status-v2 side-band-64k push-options object-format=sha1 agent=git/2.50.1"

	pack = "PACK\x00\x00\x00\x02 not read 0000"
)

func pkt(payload string) string { return fmt.Sprintf("%04x%s", len(payload)+4, payload) }

func pkts(payloads ...string) string {
	var b strings.Builder
	for _, p := range payloads {
		b.WriteString(pkt(p))
	}
	return b.String()
}

// signedPush is a push certificate as send-pack.c writes one, with the given
// lines after its header.
func signedPush(caps string, lines ...string) string {
	return pkts("push-cert\x00"+caps,
		"certificate version 0.1\n", "pusher key 1766000000 +0000\n", "nonce 1-abc\n", "\n") +
		pkts(lines...)
}

const (
	sigStart = "-----BEGIN SSH SIGNATURE-----\n"
	sigBody  = "U1NIU0lHAAAAAQ==\n"
	sigEnd   = "-----END SSH SIGNATURE-----\n"
	certEnd  = "push-cert-end\n"
)

type pushHeadCase struct {
	name string
	head string
	want logical.GitPushDescriptor // when refused is empty
	// refused is a part of the message of the refusal.
	refused string
}

func pushHeadCases() []pushHeadCase {
	create := logical.GitRefUpdate{Ref: "refs/heads/agent/x", Old: zeroID, New: idA, Action: logical.GitRefActionCreate}
	update := logical.GitRefUpdate{Ref: "refs/heads/main", Old: idA, New: idB, Action: logical.GitRefActionUpdate}
	remove := logical.GitRefUpdate{Ref: "refs/tags/v1", Old: idA, New: zeroID, Action: logical.GitRefActionDelete}
	line := func(u logical.GitRefUpdate) string { return u.Old + " " + u.New + " " + u.Ref }
	updates := func(u ...logical.GitRefUpdate) logical.GitPushDescriptor {
		return logical.GitPushDescriptor{Updates: u, ReportStatus: true, SideBand: true}
	}
	signed := func(u ...logical.GitRefUpdate) logical.GitPushDescriptor {
		d := updates(u...)
		d.Signed = true
		return d
	}
	with := func(d logical.GitPushDescriptor, options ...logical.GitPushOption) logical.GitPushDescriptor {
		d.Options = options
		return d
	}
	first := line(create) + "\x00" + stockCaps
	firstOpt := line(create) + "\x00" + optCaps
	ref := func(name string) string { return pkt(idA+" "+idB+" "+name+"\x00"+stockCaps) + "0000" }
	caps := func(list string) string { return pkt(line(create)+"\x00"+list) + "0000" }
	option := func(o string) string { return pkt(firstOpt) + "0000" + pkt(o) + "0000" }

	const (
		notUpdate = "not a ref update"
		badRef    = "ref git does not accept"
		badLength = "invalid length"
		badCaps   = "invalid capability list"
		badOption = "invalid push option"
		cut       = "ends inside its head"
	)
	return []pushHeadCase{
		{name: "one update", head: pkt(first) + "0000", want: updates(create)},
		{name: "create, update and delete", head: pkts(first, line(update), line(remove)) + "0000", want: updates(create, update, remove)},
		{name: "both ids zero is a delete", head: pkt(zeroID+" "+zeroID+" refs/heads/x\x00"+stockCaps) + "0000",
			want: updates(logical.GitRefUpdate{Ref: "refs/heads/x", Old: zeroID, New: zeroID, Action: logical.GitRefActionDelete})},
		{name: "SHA-256 ids", head: pkt(zero64+" "+id64+" refs/heads/x\x00"+stockCaps) + "0000",
			want: updates(logical.GitRefUpdate{Ref: "refs/heads/x", Old: zero64, New: id64, Action: logical.GitRefActionCreate})},
		{name: "an upper-case length", head: "006B" + idA + " " + idB + " refs/heads/x\x00 atomic\n" + "0000",
			want: logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{{Ref: "refs/heads/x", Old: idA, New: idB, Action: logical.GitRefActionUpdate}}}},
		{name: "a packet of git's size", head: caps(" " + strings.Repeat("a", maxPktSize-pktHeaderSize-len(line(create))-2)),
			want: logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{create}}},
		{name: "ref names keep their case", head: ref("refs/heads/Main"),
			want: updates(logical.GitRefUpdate{Ref: "refs/heads/Main", Old: idA, New: idB, Action: logical.GitRefActionUpdate})},
		{name: "shallow lines", head: pkts("shallow "+idB+"\n", "shallow "+idA, first) + "0000", want: updates(create)},
		{name: "shallow lines and no update", head: pkt("shallow "+idB+"\n") + "0000"},
		{name: "the probe", head: "0000"},
		{name: "no capabilities", head: pkt(line(create)) + "0000", want: logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{create}}},
		{name: "no leading space in the capabilities", head: caps("report-status side-band-64k"), want: updates(create)},
		{name: "a capability of another's name", head: caps(" no-report-status side-band push-options-x x=push-options"),
			want: logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{create}}},
		{name: "one newline ends a packet", head: pkts(first+"\n", line(update)+"\n") + "0000", want: updates(create, update)},
		{name: "a name right under refs/, deleted", head: pkt(idA+" "+zeroID+" refs/stash\x00"+stockCaps) + "0000",
			want: updates(logical.GitRefUpdate{Ref: "refs/stash", Old: idA, New: zeroID, Action: logical.GitRefActionDelete})},

		{name: "push options", head: pkt(firstOpt) + "0000" + pkts("ci.skip", "ci.variable=A=b c", "title=\n") + "0000",
			want: with(updates(create), logical.GitPushOption{Name: "ci.skip", Known: true},
				logical.GitPushOption{Name: "ci.variable", Value: "A=b c", Known: true}, logical.GitPushOption{Name: "title", Known: true})},
		{name: "push options announced, none sent", head: pkt(firstOpt) + "00000000", want: updates(create)},
		{name: "push options announced with a value", head: caps(" push-options=1") + pkt("ci.skip") + "0000",
			want: with(logical.GitPushDescriptor{Updates: []logical.GitRefUpdate{create}}, logical.GitPushOption{Name: "ci.skip", Known: true})},
		{name: "a dot in the value of an option", head: option("title=See the docs. Then merge"),
			want: with(updates(create), logical.GitPushOption{Name: "title", Value: "See the docs. Then merge", Known: true})},

		{name: "signed", head: signedPush(stockCaps, line(create)+"\n", line(remove)+"\n", sigStart, sigBody, "\n", sigEnd, certEnd) + "0000", want: signed(create, remove)},
		{name: "signed, with options", head: signedPush(optCaps, line(create)+"\n", "-----BEGIN PGP SIGNATURE-----\n", sigBody, certEnd) + "0000" + pkt("ci.skip") + "0000",
			want: with(signed(create), logical.GitPushOption{Name: "ci.skip", Known: true})},
		{name: "signed as a PGP message", head: signedPush(stockCaps, line(create)+"\n", "-----BEGIN PGP MESSAGE-----\n", certEnd) + "0000", want: signed(create)},
		{name: "signed with X.509", head: signedPush(stockCaps, line(create)+"\n", "-----BEGIN SIGNED MESSAGE-----\n", certEnd) + "0000", want: signed(create)},

		// git takes a packet that starts with "ERR " for an error, and stops.
		{name: "an error packet for an option", head: option("ERR x"), refused: "error packet"},
		{name: "an error packet in a certificate", head: signedPush(stockCaps, line(create)+"\n", sigStart, "ERR x\n", certEnd) + "0000", refused: "error packet"},

		// Lengths
		{name: "an empty body", head: "", refused: cut},
		{name: "a length of three digits", head: "009", refused: cut},
		{name: "a length that is not hex", head: "00zz" + first, refused: badLength},
		{name: "a signed length", head: "+0af" + first, refused: badLength},
		{name: "0001", head: pkt(first) + "0001", refused: badLength},
		{name: "0002", head: pkt(first) + "0002", refused: badLength},
		{name: "0003", head: pkt(first) + "0003", refused: badLength},
		{name: "an empty packet", head: pkt(first) + "00040000", refused: badLength},
		{name: "a packet over git's size", head: fmt.Sprintf("%04x", maxPktSize+1) + strings.Repeat("a", maxPktSize), refused: "too long"},
		{name: "cut inside a packet", head: pkt(first)[:60], refused: cut},
		{name: "cut before the flush", head: pkt(first), refused: cut},
		{name: "cut inside the options", head: pkt(firstOpt) + "0000" + pkt("ci.skip"), refused: cut},

		// Updates
		{name: "one id", head: pkt(idA+" refs/heads/x") + "0000", refused: notUpdate},
		{name: "a short id", head: pkt(idA[1:]+" "+idB+" refs/heads/x") + "0000", refused: notUpdate},
		{name: "an id that is not hex", head: pkt("g"+idA[1:]+" "+idB+" refs/heads/x") + "0000", refused: notUpdate},
		{name: "an upper-case id", head: pkt(strings.ToUpper(idA)+" "+idB+" refs/heads/x") + "0000", refused: notUpdate},
		{name: "ids of two lengths in one update", head: pkt(idA+" "+id64+" refs/heads/x") + "0000", refused: notUpdate},
		{name: "ids of two lengths in two updates", head: pkts(first, zero64+" "+id64+" refs/heads/x") + "0000", refused: "two lengths"},
		{name: "no ref", head: pkt(idA+" "+idB) + "0000", refused: notUpdate},
		{name: "a newline alone", head: pkt("\n") + "0000", refused: notUpdate},
		{name: "capabilities on a later line", head: pkts(first, line(update)+"\x00 push-options") + "0000", refused: "capabilities after its first update"},
		{name: "two newlines at the end", head: pkts(first, line(update)+"\n\n") + "0000", refused: badRef},
		{name: "a newline before the capabilities", head: pkt(line(create)+"\n\x00"+stockCaps) + "0000", refused: badRef},

		// Ref names
		{name: "HEAD", head: ref("HEAD"), refused: badRef},
		{name: "not under refs/", head: ref("heads/x"), refused: badRef},
		{name: "refs/ in capitals", head: ref("REFS/heads/x"), refused: badRef},
		{name: "a name right under refs/, moved", head: ref("refs/stash"), refused: badRef},
		{name: "refs/@", head: pkt(idA+" "+zeroID+" refs/@") + "0000", refused: badRef},
		{name: "an empty component", head: ref("refs/heads//x"), refused: badRef},
		{name: "a trailing slash", head: ref("refs/heads/x/"), refused: badRef},
		{name: "a trailing dot", head: ref("refs/heads/x."), refused: badRef},
		{name: "a leading dot", head: ref("refs/heads/.x"), refused: badRef},
		{name: "two dots", head: ref("refs/heads/a..b"), refused: badRef},
		{name: "a trailing .lock", head: ref("refs/heads/a.lock"), refused: badRef},
		{name: "a .lock inside", head: ref("refs/heads/a.lock/b"), refused: badRef},
		{name: "@{", head: ref("refs/heads/a@{1}"), refused: badRef},
		{name: "a space", head: ref("refs/heads/a b"), refused: badRef},
		{name: "a colon", head: ref("refs/heads/a:b"), refused: badRef},
		{name: "a question mark", head: ref("refs/heads/a?b"), refused: badRef},
		{name: "a bracket", head: ref("refs/heads/a[b"), refused: badRef},
		{name: "a backslash", head: ref(`refs/heads/a\b`), refused: badRef},
		{name: "a caret", head: ref("refs/heads/a^b"), refused: badRef},
		{name: "a tilde", head: ref("refs/heads/a~b"), refused: badRef},
		{name: "a star", head: ref("refs/heads/*"), refused: badRef},
		{name: "a control character", head: ref("refs/heads/a\x1bb"), refused: badRef},
		{name: "a DEL", head: ref("refs/heads/a\x7fb"), refused: badRef},

		// Capabilities
		{name: "capabilities two spaces apart", head: caps(" report-status  push-options"), refused: badCaps},
		{name: "capabilities a tab apart", head: caps(" agent=x\tpush-options"), refused: badCaps},
		{name: "capabilities a newline apart", head: caps(" agent=x\npush-options"), refused: badCaps},
		{name: "a second NUL", head: caps(" agent=x\x00push-options"), refused: badCaps},
		{name: "a capability with a DEL", head: caps(" agent=\x7f"), refused: badCaps},
		{name: "a capability outside ASCII", head: caps(" agent=\u00e9"), refused: badCaps},

		// Shallow lines
		{name: "a shallow line with a NUL", head: pkts("shallow "+idA+"\x00 push-options", first) + "0000", refused: "invalid shallow"},
		{name: "a shallow line with more text", head: pkts("shallow "+idA+" x", first) + "0000", refused: "invalid shallow"},
		{name: "a shallow line after an update", head: pkts(first, "shallow "+idA) + "0000", refused: "invalid shallow"},

		// Push options
		{name: "an option with a leading space", head: option(" ci.skip"), refused: badOption},
		{name: "an option with a trailing space", head: option("ci.skip "), refused: badOption},
		{name: "an option with a space before its dot", head: option("ci .skip"), refused: badOption},
		{name: "an option with a tab after its dot", head: option("ci.\tskip"), refused: badOption},
		{name: "an option with a space before its =", head: option("ci.variable =A"), refused: badOption},
		{name: "an option with a space after its =", head: option("ci.variable= A"), refused: badOption},
		{name: "an option with a vertical tab at its end", head: option("ci.skip\v"), refused: badOption},
		{name: "an option with a form feed at its end", head: option("ci.skip\f"), refused: badOption},
		{name: "an option with a leading dot", head: option(".mr.auto_merge"), refused: badOption},
		{name: "an option with leading dots and tabs", head: option("..\tmr\t.auto_merge"), refused: badOption},
		{name: "an option that is not UTF-8", head: option("\xffmr.auto_merge"), refused: badOption},
		{name: "an option with a NUL", head: option("ci.skip\x00x"), refused: badOption},
		{name: "an option with a newline", head: option("ci.skip\nx"), refused: badOption},
		{name: "an option of a newline", head: option("\n"), refused: badOption},

		// Certificates
		{name: "unsigned updates, then a certificate", head: pkt(line(create)) + signedPush("", line(update)+"\n", sigStart, certEnd) + "0000", refused: "capabilities after its first update"},
		{name: "unsigned updates, then a bare certificate", head: pkts(first, "push-cert", "v\n", "\n", line(update)+"\n", sigStart, certEnd) + "0000", refused: "both a certificate and unsigned"},
		{name: "a certificate, then an unsigned update", head: signedPush(stockCaps, line(create)+"\n", sigStart, certEnd) + pkt(line(update)) + "0000", refused: "packet after its certificate"},
		{name: "two certificates", head: signedPush(stockCaps, line(create)+"\n", sigStart, certEnd) + signedPush("", line(update)+"\n", sigStart, certEnd) + "0000", refused: "packet after its certificate"},
		{name: "a certificate, then a shallow line", head: signedPush(stockCaps, line(create)+"\n", sigStart, certEnd) + pkt("shallow "+idA) + "0000", refused: "invalid shallow"},
		{name: "a certificate cut by a flush", head: signedPush(stockCaps, line(create)+"\n", sigStart) + "0000", refused: "ends inside its certificate"},
		{name: "a certificate line with no newline", head: signedPush(stockCaps, line(create), "\n", sigStart, certEnd) + "0000", refused: "not one line"},
		{name: "a certificate line with two", head: signedPush(stockCaps, line(create)+"\n"+line(update)+"\n", sigStart, certEnd) + "0000", refused: "not one line"},
		{name: "a certificate line with a NUL", head: signedPush(stockCaps, line(create)+"\x00\n", sigStart, certEnd) + "0000", refused: "not one line"},
		{name: "a certificate with no header", head: pkts("push-cert\x00"+stockCaps, "\n", line(create)+"\n", "\n", line(update)+"\n", sigStart, certEnd) + "0000", refused: "no header"},
		{name: "a certificate that is all header", head: pkts("push-cert\x00"+stockCaps, "v\n", certEnd) + "0000", refused: "no signature"},
		{name: "a signature in the header", head: pkts("push-cert\x00"+stockCaps, "v\n", sigStart, "\n", line(create)+"\n", certEnd) + "0000", refused: "signature in its header"},
		{name: "a certificate with no signature", head: signedPush(stockCaps, line(create)+"\n", certEnd) + "0000", refused: "no signature"},
		{name: "a certificate with no update", head: signedPush(stockCaps, sigStart, sigBody, certEnd) + "0000", refused: "no update"},
		{name: "an update after the signature starts", head: signedPush(stockCaps, line(create)+"\n", sigStart, line(update)+"\n", certEnd) + "0000", refused: "update after its signature"},
		{name: "two signatures", head: signedPush(stockCaps, line(create)+"\n", sigStart, sigBody, sigStart, certEnd) + "0000", refused: "two signatures"},
		{name: "a signature of a kind git does not know", head: signedPush(stockCaps, line(create)+"\n", "-----BEGIN X SIGNATURE-----\n", certEnd) + "0000", refused: notUpdate},
	}
}

func TestParsePushHead(t *testing.T) {
	for _, tc := range pushHeadCases() {
		t.Run(tc.name, func(t *testing.T) {
			pack := pack
			if tc.refused == "ends inside its head" || tc.refused == "" && len(tc.want.Updates) == 0 {
				pack = ""
			}
			r := strings.NewReader(tc.head + pack)
			whole := r.Len()

			head, push, err := ParsePushHead(r, MaxPushHeadSize, nil)
			require.NoError(t, err)
			require.NotNil(t, push)

			rest, _ := io.ReadAll(r)
			assert.Equal(t, whole, len(head)+len(rest), "every byte read is given back")

			if tc.refused != "" {
				require.NotNil(t, push.ParseErr)
				assert.Equal(t, logical.GitPushParseKindMalformed, push.ParseErr.Kind)
				assert.Contains(t, push.ParseErr.Msg, tc.refused)
				assert.Empty(t, push.Updates, "a refused head reports no update")
				return
			}
			require.Nil(t, push.ParseErr)
			assert.Equal(t, tc.want, *push)
			assert.Equal(t, tc.head, string(head))
			assert.Equal(t, pack, string(rest), "the pack is not read")
			requireGitAgrees(t, tc.head+pack, push, len(head))
		})
	}
}

// A push with no update ends at its flush: one that goes on is refused, and one
// whose end can't be seen is not accepted either.
func TestParsePushHead_NoUpdateEnds(t *testing.T) {
	for _, head := range []string{"0000", pkt("shallow "+idA) + "0000"} {
		for _, more := range []string{"0", pack, pkt(zeroID+" "+idA+" refs/heads/x\x00"+stockCaps) + "0000"} {
			r := strings.NewReader(head + more)
			got, push, err := ParsePushHead(r, MaxPushHeadSize, nil)
			require.NoError(t, err)
			require.NotNil(t, push.ParseErr)
			assert.Equal(t, logical.GitPushParseKindMalformed, push.ParseErr.Kind)
			assert.Contains(t, push.ParseErr.Msg, "more after its head")
			rest, _ := io.ReadAll(r)
			assert.Equal(t, head+more, string(got)+string(rest), "every byte read is given back")
		}
		_, push, err := ParsePushHead(strings.NewReader(head), len(head), nil)
		require.NoError(t, err)
		require.NotNil(t, push.ParseErr)
		assert.Equal(t, logical.GitPushParseKindTooLarge, push.ParseErr.Kind)

		boom := errors.New("boom")
		_, _, err = ParsePushHead(io.MultiReader(strings.NewReader(head), iotest.ErrReader(boom)), MaxPushHeadSize, nil)
		assert.ErrorIs(t, err, boom)
	}
}

func TestParsePushHead_Limit(t *testing.T) {
	line := idA + " " + idB + " refs/heads/x"
	head := pkt(line+"\x00"+stockCaps) + strings.Repeat(pkt(line), 20) + "0000"

	t.Run("a head of the limit", func(t *testing.T) {
		_, push, err := ParsePushHead(strings.NewReader(head+pack), len(head), nil)
		require.NoError(t, err)
		require.Nil(t, push.ParseErr)
		assert.Len(t, push.Updates, 21)
	})
	// Wherever the limit falls: inside a packet, a length, or the flush.
	t.Run("a head over the limit", func(t *testing.T) {
		for limit := range len(head) {
			r := strings.NewReader(head + pack)
			got, push, err := ParsePushHead(r, limit, nil)
			require.NoError(t, err)
			require.NotNil(t, push.ParseErr, "limit %d", limit)
			require.Equal(t, logical.GitPushParseKindTooLarge, push.ParseErr.Kind, "limit %d", limit)
			require.LessOrEqual(t, len(head+pack)-r.Len(), limit, "never reads past the limit")
			require.LessOrEqual(t, cap(got), max(limit, 0), "never holds more than the limit")
		}
	})
	t.Run("the options count", func(t *testing.T) {
		head := pkt(line+"\x00"+optCaps) + "0000" + pkt("ci.skip") + "0000"
		_, push, err := ParsePushHead(strings.NewReader(head), len(head)-1, nil)
		require.NoError(t, err)
		require.NotNil(t, push.ParseErr)
		assert.Equal(t, logical.GitPushParseKindTooLarge, push.ParseErr.Kind)
	})
}

func TestParsePushHead_OptionCount(t *testing.T) {
	head := func(options int) string {
		return pkt(zeroID+" "+idA+" refs/heads/x\x00"+optCaps) + "0000" + strings.Repeat(pkt("x"), options) + "0000"
	}
	_, push, err := ParsePushHead(strings.NewReader(head(maxPushOptions)), MaxPushHeadSize, nil)
	require.NoError(t, err)
	require.Nil(t, push.ParseErr)
	assert.Len(t, push.Options, maxPushOptions)

	_, push, err = ParsePushHead(strings.NewReader(head(maxPushOptions+1)), MaxPushHeadSize, nil)
	require.NoError(t, err)
	require.NotNil(t, push.ParseErr)
	assert.Contains(t, push.ParseErr.Msg, "too many push options")
}

// A reader that fails is not a malformed push. One that ends early is.
func TestParsePushHead_ReadError(t *testing.T) {
	boom := errors.New("boom")
	head := pkt(zeroID + " " + idA + " refs/heads/x\x00" + stockCaps)
	for _, sent := range []string{"", "00", head[:50], head} {
		r := io.MultiReader(strings.NewReader(sent), iotest.ErrReader(boom))
		got, push, err := ParsePushHead(r, MaxPushHeadSize, nil)
		assert.ErrorIs(t, err, boom)
		assert.Nil(t, push)
		assert.Equal(t, sent, string(got))
	}
}

func TestParsePushHead_CanonicalOption(t *testing.T) {
	canonical := func(option string) (string, string, bool) {
		if option == "mr.merge=1" {
			return "merge_request.auto_merge", "1", true
		}
		return "ignored", "ignored", false
	}
	head := pkt(zeroID+" "+idA+" refs/heads/x\x00"+optCaps) + "0000" + pkts("mr.merge=1", "x.token=secret") + "0000"
	_, push, err := ParsePushHead(iotest.OneByteReader(strings.NewReader(head)), MaxPushHeadSize, canonical)
	require.NoError(t, err)
	require.Nil(t, push.ParseErr)
	assert.Equal(t, []logical.GitPushOption{
		{Name: "merge_request.auto_merge", Value: "1", Known: true},
		{Name: "x.token"},
	}, push.Options)
}

// gitPushRead is what git's receive-pack reads from a push.
type gitPushRead struct {
	commands []string // "<old> <new> <ref>"
	options  []string
	read     int

	signed, report, sideBand bool
}

// gitReadsPush is receive-pack's own reading of a push, ported line by line from
// git 2b8f67cf (builtin/receive-pack.c read_head_info, queue_command,
// queue_commands_from_cert, read_push_options; pkt-line.c; connect.c
// parse_feature_value; gpg-interface.c parse_signed_buffer). ok is false where
// git dies. idSize is the object id length of the repository.
func gitReadsPush(body string, idSize int) (got gitPushRead, ok bool) {
	type status int
	const (
		normal status = iota
		stop
		flush
	)
	cString := func(s string) string { s, _, _ = strings.Cut(s, "\x00"); return s }
	read := func(chomp bool) (string, status, bool) {
		if len(body)-got.read < 4 {
			return "", stop, false
		}
		size, err := strconv.ParseUint(body[got.read:got.read+4], 16, 32)
		if err != nil {
			return "", stop, false
		}
		got.read += 4
		switch {
		case size == 0:
			return "", flush, true
		case size < 3:
			return "", stop, true
		case size == 3 || size-4 >= 65520 || len(body)-got.read < int(size-4):
			return "", stop, false
		}
		line := body[got.read : got.read+int(size-4)]
		got.read += len(line)
		if chomp {
			line = strings.TrimSuffix(line, "\n")
		}
		return line, normal, !strings.HasPrefix(line, "ERR ")
	}
	isHex := func(s string) bool { return strings.Trim(s, "0123456789abcdefABCDEF") == "" }
	queue := func(line string) bool {
		if len(line) < 2*idSize+2 || !isHex(line[:idSize]) || line[idSize] != ' ' ||
			!isHex(line[idSize+1:2*idSize+1]) || line[2*idSize+1] != ' ' {
			return false
		}
		got.commands = append(got.commands, line)
		return true
	}
	isSpace := func(c byte) bool { return strings.IndexByte(" \t\n\r", c) >= 0 }
	hasFeature := func(list, feature string) bool {
		for from := 0; ; {
			i := strings.Index(list[from:], feature)
			if i < 0 {
				return false
			}
			at, end := from+i, from+i+len(feature)
			if (at == from || isSpace(list[at-1])) && (end == len(list) || isSpace(list[end]) || list[end] == '=') {
				return true
			}
			from = at + 1
		}
	}

	var cert strings.Builder
	useOptions := false
commands:
	for {
		line, st, alive := read(true)
		if !alive {
			return got, false
		}
		if st != normal {
			break
		}
		if len(line) > 8 && strings.HasPrefix(line, "shallow ") {
			if id := line[8:]; len(id) < idSize || !isHex(id[:idSize]) {
				return got, false
			}
			continue
		}
		command := cString(line)
		if len(command) < len(line) {
			list := cString(line[len(command)+1:])
			useOptions = useOptions || hasFeature(list, "push-options")
			got.report = got.report || hasFeature(list, "report-status") || hasFeature(list, "report-status-v2")
			got.sideBand = got.sideBand || hasFeature(list, "side-band-64k")
		}
		if command == "push-cert" {
			got.signed = true
			for {
				line, st, alive := read(false)
				if !alive || st == stop {
					return got, false
				}
				if st == flush {
					break commands
				}
				if cString(line) == "push-cert-end\n" {
					break
				}
				cert.WriteString(cString(line))
			}
			continue
		}
		if !queue(command) {
			return got, false
		}
	}

	if text := cert.String(); text != "" {
		_, commands, found := strings.Cut(text, "\n\n")
		if !found {
			return got, false
		}
		end, at := len(text), 0
		for line := range strings.Lines(text) {
			for _, start := range []string{"-----BEGIN PGP SIGNATURE-----", "-----BEGIN PGP MESSAGE-----", "-----BEGIN SIGNED MESSAGE-----", "-----BEGIN SSH SIGNATURE-----"} {
				if strings.HasPrefix(line, start) {
					end = at
				}
			}
			at += len(line)
		}
		if start := len(text) - len(commands); start < end {
			for line := range strings.Lines(text[start:end]) {
				if !queue(strings.TrimSuffix(line, "\n")) {
					return got, false
				}
			}
		}
	}

	if len(got.commands) > 0 && useOptions {
		for {
			line, st, alive := read(true)
			if !alive {
				return got, false
			}
			if st != normal {
				break
			}
			got.options = append(got.options, cString(line))
		}
	}
	return got, true
}

// requireGitAgrees checks that git reads an accepted head as Warden did: the
// same updates, the same options, and the pack from the same byte.
func requireGitAgrees(t *testing.T, body string, push *logical.GitPushDescriptor, headLen int) {
	t.Helper()
	var commands []string
	for _, u := range push.Updates {
		commands = append(commands, u.Old+" "+u.New+" "+u.Ref)
	}
	idSize := 40
	if len(push.Updates) > 0 {
		idSize = len(push.Updates[0].Old)
	}
	for _, size := range []int{40, 64} {
		got, ok := gitReadsPush(body, size)
		if !ok && len(push.Updates) == 0 && strings.Contains(body[:headLen], "shallow ") {
			continue // a shallow line of the other id length
		}
		if !ok && size == idSize && strings.Contains(body[:headLen], "shallow ") {
			// The shallow lines and the updates have ids of two lengths: git
			// stops, whichever its repository has.
			_, other := gitReadsPush(body, 104-size)
			require.False(t, other)
			continue
		}
		require.Equal(t, size == idSize || len(push.Updates) == 0, ok, "git with ids of %d", size)
		if !ok {
			continue
		}
		require.Equal(t, commands, got.commands)
		require.Equal(t, headLen, got.read)
		require.Equal(t, got.signed, push.Signed)
		require.Equal(t, got.report, push.ReportStatus)
		require.Equal(t, got.sideBand, push.SideBand)
		require.Len(t, push.Options, len(got.options))
		for i, option := range got.options {
			name, value, _ := strings.Cut(option, "=")
			require.Equal(t, logical.GitPushOption{Name: name, Value: value, Known: true}, push.Options[i])
		}
	}
}

func FuzzParsePushHead(f *testing.F) {
	for _, tc := range pushHeadCases() {
		f.Add(tc.head + pack)
	}
	f.Fuzz(func(t *testing.T, body string) {
		const limit = 4096
		r := strings.NewReader(body)
		head, push, err := ParsePushHead(r, limit, nil)
		require.NoError(t, err)
		require.LessOrEqual(t, len(head), limit)
		require.Equal(t, len(head), len(body)-r.Len())
		require.Equal(t, body[:len(head)], string(head))
		if push.ParseErr == nil {
			requireGitAgrees(t, body, push, len(head))
		}
	})
}

func TestIsRefPattern(t *testing.T) {
	for pattern, want := range map[string]bool{
		"*":                       true,
		"refs/*":                  true,
		"refs/heads/*":            true,
		"refs/heads/main":         true,
		"refs/heads/release/*":    true,
		"refs/tags/v*":            true,
		"refs/tags/v1.*":          true,
		"refs/heads/a.lock*":      true, // a.lock1
		"refs/heads/caf\u00e9":    true,
		"refs/heads/@":            true,
		"":                        false,
		"main":                    false,
		"heads/*":                 false,
		"refs*":                   false,
		"Refs/heads/main":         false,
		"refs/heads":              false,
		"refs/heads/":             false,
		"refs/heads/release/":     false,
		"refs/heads/main ":        false,
		"refs/heads/a.lock":       false,
		"refs/heads/a.lock/*":     false,
		"refs/heads//*":           false,
		"refs/heads/.*":           false,
		"refs/heads/@{x}":         false,
		"refs/heads/a@{*":         false,
		"refs/heads/a*b":          false,
		"refs/heads/a**":          false,
		"refs/heads/*/x":          false,
		"refs/tags/v1..2":         false,
		"refs/tags/v1..*":         false,
		"refs/heads/refs/heads/x": true, // a legal, if odd, branch name
	} {
		assert.Equal(t, want, IsRefPattern(pattern), "%q", pattern)
	}
}

func TestIsPushOptionPattern(t *testing.T) {
	for pattern, want := range map[string]bool{
		"*":                           true,
		"ci.skip":                     true,
		"merge_request.*":             true,
		"merge_request.title=a title": true,
		"merge_request.title=a *":     true,
		"merge_request.target=v1/*":   true,
		"ci.variable=A=1":             true,
		"ci.skip=":                    true,
		"custom":                      true,
		"":                            false,
		"ci.skip ":                    false,
		" ci.skip":                    false,
		"ci .skip":                    false,
		"ci. *":                       false, // "ci. x"
		"ci.variable= A":              false,
		".skip":                       false,
		".*":                          false,
		"=":                           false,
		"=x":                          false,
		"=*":                          false,
		"ci.*=x":                      false,
		"ci.**":                       false,
		"a\nb":                        false,
		"a\xff":                       false,
	} {
		assert.Equal(t, want, IsPushOptionPattern(pattern), "%q", pattern)
	}
}

// readPkts reads packets up to a flush, and returns what follows it.
func readPkts(t *testing.T, s string) (payloads []string, rest string) {
	t.Helper()
	for {
		size, err := strconv.ParseUint(s[:4], 16, 32)
		require.NoError(t, err)
		if size == 0 {
			return payloads, s[4:]
		}
		require.LessOrEqual(t, int(size), maxPktSize)
		payloads = append(payloads, s[4:size])
		s = s[size:]
	}
}

func TestPushStatusReport(t *testing.T) {
	push := func(sideBand bool, refs ...string) *logical.GitPushDescriptor {
		d := &logical.GitPushDescriptor{ReportStatus: true, SideBand: sideBand}
		for _, ref := range refs {
			d.Updates = append(d.Updates, logical.GitRefUpdate{Ref: ref})
		}
		return d
	}

	t.Run("plain", func(t *testing.T) {
		body, ok := PushStatusReport(push(false, "refs/heads/a", "refs/tags/v1"), []string{"no", "not applied"})
		require.True(t, ok)
		assert.Equal(t, "000eunpack ok\n"+"0017ng refs/heads/a no\n"+"0020ng refs/tags/v1 not applied\n"+"0000", string(body))
	})
	t.Run("side-band", func(t *testing.T) {
		body, ok := PushStatusReport(push(true, "refs/heads/a"), []string{"no"})
		require.True(t, ok)
		assert.Equal(t, "002e\x01"+"000eunpack ok\n"+"0017ng refs/heads/a no\n"+"0000"+"0000", string(body))
	})
	t.Run("a report of many packets", func(t *testing.T) {
		var refs, reasons, want []string
		want = append(want, "unpack ok\n")
		for i := range 5000 {
			refs = append(refs, fmt.Sprintf("refs/heads/branch-%d", i))
			reasons = append(reasons, fmt.Sprintf("reason %d", i))
			want = append(want, "ng "+refs[i]+" "+reasons[i]+"\n")
		}
		body, ok := PushStatusReport(push(true, refs...), reasons)
		require.True(t, ok)
		assert.Equal(t, len(body), cap(body), "sized once")

		bands, rest := readPkts(t, string(body))
		assert.Empty(t, rest)
		assert.Greater(t, len(bands), 1)
		var report strings.Builder
		for _, band := range bands {
			require.Equal(t, byte(1), band[0])
			report.WriteString(band[1:])
		}
		lines, rest := readPkts(t, report.String())
		assert.Empty(t, rest)
		assert.Equal(t, want, lines)
	})
	t.Run("a line of one whole packet, and one byte more", func(t *testing.T) {
		ref := "refs/heads/a"
		reason := strings.Repeat("r", maxPktSize-4-len("ng "+ref+" \n"))
		_, ok := PushStatusReport(push(true, ref), []string{reason})
		assert.True(t, ok)
		_, ok = PushStatusReport(push(true, ref), []string{reason + "r"})
		assert.False(t, ok)
	})
	t.Run("a reason that would break its line", func(t *testing.T) {
		for _, reason := range []string{"a\nb", "a\x00b", "a\x1b[2J", "a\x7fb", "a\u009bb", "a\x9bb"} {
			_, ok := PushStatusReport(push(true, "refs/heads/a"), []string{reason})
			assert.False(t, ok, "%q", reason)
		}
	})
	t.Run("a client that asked for no report", func(t *testing.T) {
		quiet := push(true, "refs/heads/a")
		quiet.ReportStatus = false
		_, ok := PushStatusReport(quiet, []string{"no"})
		assert.False(t, ok)
	})
	t.Run("a reason for every update", func(t *testing.T) {
		_, ok := PushStatusReport(push(true, "refs/heads/a", "refs/heads/b"), []string{"no"})
		assert.False(t, ok)
	})
}

func pushHeadOf(updates int) string {
	var b strings.Builder
	b.WriteString(pkt(zeroID + " " + idA + " refs/heads/agent/fix-0\x00" + stockCaps))
	for i := 1; i < updates; i++ {
		b.WriteString(pkt(fmt.Sprintf("%s %s refs/heads/agent/fix-%d", zeroID, idA, i)))
	}
	return b.String() + "0000"
}

// A push is parsed before its caller is known, so what it can make Warden
// allocate is pinned: the head, a copy as a string, the updates, the descriptor.
func TestParsePushHead_Allocations(t *testing.T) {
	r := strings.NewReader("")
	head := pushHeadOf(1)
	assert.LessOrEqual(t, testing.AllocsPerRun(100, func() {
		r.Reset(head)
		if _, push, err := ParsePushHead(r, MaxPushHeadSize, nil); err != nil || push.ParseErr != nil {
			t.Fatal("refused")
		}
	}), 4.0)

	// The room for updates is bounded by the size of the head, not by its number
	// of packets: 5,000 blank lines here.
	update := zeroID + " " + idA + " refs/heads/x\n"
	head = signedPush(stockCaps, append([]string{update, sigStart}, strings.Split(strings.Repeat("\n,", 5000)+certEnd, ",")...)...) + "0000"
	_, push, err := ParsePushHead(strings.NewReader(head), MaxPushHeadSize, nil)
	require.NoError(t, err)
	require.Nil(t, push.ParseErr)
	assert.Len(t, push.Updates, 1)
	assert.Less(t, cap(push.Updates), 500)
}

func BenchmarkParsePushHead(b *testing.B) {
	update := zeroID + " " + idA + " refs/heads/agent/fix"
	for _, bc := range []struct{ name, head string }{
		{"1 update", pushHeadOf(1)},
		{"100 updates", pushHeadOf(100)},
		{"8000 updates", pushHeadOf(8000)}, // near the limit
		{"signed", signedPush(stockCaps, update+"\n", sigStart, sigBody, sigEnd, certEnd) + "0000"},
		{"options", pkt(update+"\x00"+optCaps) + "0000" + pkts("ci.skip", "ci.variable=A=b") + "0000"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			r := strings.NewReader("")
			b.ReportAllocs()
			b.SetBytes(int64(len(bc.head)))
			for b.Loop() {
				r.Reset(bc.head)
				if _, push, err := ParsePushHead(r, MaxPushHeadSize, nil); err != nil || push.ParseErr != nil {
					b.Fatal("refused")
				}
			}
		})
	}
}

// Whatever a host could run as a push is one that core judges, or is refused.
func TestCheckPushPath(t *testing.T) {
	const push = "/v1/github/gateway/owner/repo.git/git-receive-pack"
	hooks := testHooks(t)
	for _, tc := range []struct {
		method, path string
		push         bool
		status       int
	}{
		{"POST", push, true, 0},
		{"POST", "/v1/github/role/r/gateway/owner/repo.git/git-receive-pack", true, 0},
		{"POST", "/v1/ns/github/gateway/group/sub/repo.git/git-receive-pack", true, 0},
		{"POST", "/v1/github/gateway/owner/repo.git%2Fgit-receive-pack", true, 0},
		{"POST", "/v1/github/gateway/owner/repo%2Egit/git-receive-pac%6B", true, 0},

		{"GET", push, false, 405},
		{"HEAD", push, false, 405},
		{"PUT", push, false, 405},
		{"PATCH", push, false, 405},
		{"DELETE", push, false, 405},
		{"post", push, false, 405},

		{"POST", "/v1/github/gateway/owner/repo/git-receive-pack", false, 400},
		{"POST", "/v1/github/gateway/owner/repo.GIT/git-receive-pack", false, 400},
		{"POST", "/v1/github/gateway/owner/repo.git/GIT-Receive-Pack", false, 400},
		{"POST", push + "/", false, 400},
		{"POST", "/v1/github/gateway/git-receive-pack", false, 400},
		{"POST", "/v1/github/gateway/api/v3/git-receive-pack", false, 400},
		{"POST", "/v1/github/gateway/api/v3/git-receive-pack/", false, 400},

		{"GET", "/v1/github/gateway/owner/repo/git-receive-pack", false, 0},
		{"GET", "/v1/github/gateway/owner/repo.git/info/refs", false, 0},
		{"POST", "/v1/github/gateway/owner/repo.git/git-upload-pack", false, 0},
		{"POST", "/v1/github/gateway/repos/owner/repo/git/refs", false, 0},
		{"POST", "/v1/github/gateway/owner/repo.git/not-git-receive-pack", false, 0},
		// A file's name in the REST API.
		{"POST", "/v1/gitlab/gateway/api/v4/projects/1/repository/files/git-receive-pack", false, 0},
		{"POST", "/v1/gitlab/gateway/api/v4/projects/1/repository/files/x.git%2Fgit-receive-pack", false, 0},
		{"PUT", "/v1/gitlab/gateway/api/v4/projects/1/repository/files/x.git%2Fgit-receive-pack", false, 0},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.path, nil)
			r.Method = tc.method
			_, push := hooks.GitPush(r)
			assert.Equal(t, tc.push, push)
			status, err := CheckPushPath(r)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
			assert.Zero(t, testing.AllocsPerRun(100, func() {
				_, _ = CheckPushPath(r)
				_, _ = hooks.GitPush(r)
			}))

			// A push is forwarded as Git, with its body left for the push reader.
			if tc.push {
				d, ok := hooks.ResolveUpstream(r, "https://api.github.com", nil)
				assert.True(t, ok && d.BypassBodyParsing)
			}
		})
	}
	_, isPush := hooks.GitPush(nil)
	assert.False(t, isPush)
}

// policyRefusal is a push refused by git policies: refs holds why each update was,
// "" for one they allow, and push why the push was.
type policyRefusal struct {
	push string
	refs []string
}

func (e *policyRefusal) Error() string              { return "permission denied" }
func (e *policyRefusal) GitDenyDescription() string { return e.push }
func (e *policyRefusal) GitRefDenyDescription(i int, _ *logical.GitRefUpdate) string {
	return e.refs[i]
}

func TestRenderGatewayError(t *testing.T) {
	const refs, receive = "/v1/github/gateway/acme/app.git/info/refs", "/v1/github/gateway/acme/app.git/git-receive-pack"
	request := func(method, target string, push *logical.GitPushDescriptor) *http.Request {
		r := httptest.NewRequest(method, target, nil)
		if push == nil {
			return r
		}
		return httpproxy.WithGitPush(&logical.Request{HTTPRequest: r, GitPush: push})
	}
	refused := func(err error) *logical.GatewayFailure {
		return &logical.GatewayFailure{Class: logical.GatewayFailureDenied, Status: http.StatusForbidden, Err: err, Authenticated: true}
	}
	push := func(refs ...string) *logical.GitPushDescriptor {
		d := &logical.GitPushDescriptor{ReportStatus: true, SideBand: true}
		for _, ref := range refs {
			d.Updates = append(d.Updates, logical.GitRefUpdate{Ref: ref, Action: logical.GitRefActionUpdate})
		}
		return d
	}
	// report is the lines of the status report in resp.
	report := func(t *testing.T, resp *logical.Response) []string {
		t.Helper()
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "application/x-git-receive-pack-result", resp.Headers.Get("Content-Type"))
		bands, rest := readPkts(t, string(resp.Body))
		assert.Empty(t, rest)
		var inner strings.Builder
		for _, band := range bands {
			require.Equal(t, byte(1), band[0])
			inner.WriteString(band[1:])
		}
		lines, rest := readPkts(t, inner.String())
		assert.Empty(t, rest)
		require.Equal(t, "unpack ok\n", lines[0])
		return lines[1:]
	}
	denied := multierror.Append(nil, sdklogical.ErrPermissionDenied)

	t.Run("git policies, two of three refs refused", func(t *testing.T) {
		err := multierror.Append(nil, &policyRefusal{push: "update of branch main is not allowed",
			refs: []string{"", "update of branch main is not allowed", "update of branch b is not allowed"}})
		assert.Equal(t, []string{
			"ng refs/heads/a Warden git policy: not applied because update of branch main is not allowed\n",
			"ng refs/heads/main Warden git policy: update of branch main is not allowed\n",
			"ng refs/heads/b Warden git policy: update of branch b is not allowed\n",
		}, report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a", "refs/heads/main", "refs/heads/b")), refused(err))))
	})
	t.Run("git policies, a long reason is cut on the other refs", func(t *testing.T) {
		long := "update of branch " + strings.Repeat("b", 500) + " is not allowed"
		err := &policyRefusal{push: long, refs: []string{"", long}}
		lines := report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a", "refs/heads/b")), refused(err)))
		require.Len(t, lines, 2)
		other := strings.TrimSuffix(strings.TrimPrefix(lines[0], "ng refs/heads/a "), "\n")
		assert.LessOrEqual(t, len(other), maxOtherReasonSize)
		assert.True(t, strings.HasPrefix(other, "Warden git policy: not applied because update of branch bbb"), other)
		assert.True(t, strings.HasSuffix(other, "b..."), other)
		assert.Equal(t, "ng refs/heads/b Warden git policy: "+long+"\n", lines[1])
	})
	t.Run("git policies, a push option refused", func(t *testing.T) {
		err := &policyRefusal{push: "push option ci.skip is not allowed", refs: []string{"", ""}}
		assert.Equal(t, []string{
			"ng refs/heads/a Warden git policy: push option ci.skip is not allowed\n",
			"ng refs/heads/b Warden git policy: push option ci.skip is not allowed\n",
		}, report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a", "refs/heads/b")), refused(err))))
	})
	t.Run("refused by anything else", func(t *testing.T) {
		for want, err := range map[string]error{
			"Warden: permission denied: this role's policies don't allow this push": denied,
			`Warden: role "x" not found`: logical.ErrForbidden(`role "x" not found`),
			"Warden: permission denied: this role's policies don't allow this push; again": multierror.Append(nil, sdklogical.ErrPermissionDenied, errors.New("again")),
			"Warden: two  lines \ufffd [2J": errors.New("two\r\nlines \xff\x1b[2J"),
		} {
			assert.Equal(t, []string{"ng refs/heads/a " + want + "\n", "ng refs/tags/v1 " + want + "\n"},
				report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a", "refs/tags/v1")), refused(err))))
		}
	})
	t.Run("a long reason is cut between two characters", func(t *testing.T) {
		for _, s := range []string{strings.Repeat("é", 2000), "x" + strings.Repeat("é", 2000)} {
			lines := report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a")), refused(errors.New(s))))
			reason := strings.TrimSuffix(strings.TrimPrefix(lines[0], "ng refs/heads/a "), "\n")
			assert.LessOrEqual(t, len(reason), 1000)
			assert.Greater(t, len(reason), 995)
			assert.True(t, strings.HasSuffix(reason, "é..."), reason[len(reason)-10:])
		}
		exact := strings.Repeat("a", 1000-len("Warden: "))
		assert.Equal(t, []string{"ng refs/heads/a Warden: " + exact + "\n"},
			report(t, RenderGatewayError(request("POST", receive, push("refs/heads/a")), refused(errors.New(exact)))))
	})
	t.Run("a client that reads no side band", func(t *testing.T) {
		d := push("refs/heads/a")
		d.SideBand = false
		resp := RenderGatewayError(request("POST", receive, d), refused(errors.New("no")))
		require.NotNil(t, resp)
		assert.Equal(t, "000eunpack ok\n001fng refs/heads/a Warden: no\n0000", string(resp.Body))
	})
	t.Run("the push before a large one", func(t *testing.T) {
		resp := RenderGatewayError(request("POST", receive, &logical.GitPushDescriptor{}), refused(denied))
		require.NotNil(t, resp)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.NotNil(t, resp.Body, "nil would send Warden's error in its place")
		assert.Empty(t, resp.Body)
	})
	t.Run("info/refs", func(t *testing.T) {
		for status, class := range map[int]logical.GatewayFailureClass{401: logical.GatewayFailureAuth, 403: logical.GatewayFailureDenied} {
			resp := RenderGatewayError(request("GET", refs+"?service=git-receive-pack", nil),
				&logical.GatewayFailure{Class: class, Status: status, Err: errors.New("the agent is suspended")})
			require.NotNil(t, resp)
			assert.Equal(t, status, resp.StatusCode)
			assert.Equal(t, "text/plain; charset=utf-8", resp.Headers.Get("Content-Type"))
			assert.Equal(t, "Warden: the agent is suspended\n", string(resp.Body))
		}
		for authenticated, want := range map[bool]string{
			true:  "Warden: permission denied: this role's policies don't allow this push\n",
			false: "Warden: permission denied: Warden did not accept this credential\n",
		} {
			f := refused(denied)
			f.Authenticated = authenticated
			resp := RenderGatewayError(request("GET", refs+"?service=git-receive-pack", nil), f)
			require.NotNil(t, resp)
			assert.Equal(t, want, string(resp.Body))
		}
	})
	t.Run("a push that needs a credential git can't be asked for", func(t *testing.T) {
		unsigned := &logical.GatewayFailure{Class: logical.GatewayFailureAuth, Status: http.StatusUnauthorized,
			Err: errors.New("a user is needed"), Authenticated: true}
		unsized := func(names ...string) *logical.GitPushDescriptor {
			d := push(names...)
			d.Unsized = true
			return d
		}
		assert.Equal(t, []string{"ng refs/heads/a Warden: a user is needed: git can't ask for a credential on a push this large, " +
			"so run it with -c http.proactiveAuth=basic\n"},
			report(t, RenderGatewayError(request("POST", receive, unsized("refs/heads/a")), unsigned)))

		// git asks for one on the push before a large one.
		assert.Nil(t, RenderGatewayError(request("POST", receive, unsized()), unsigned))
		// It is the caller's own credential that is missing.
		unknown := *unsigned
		unknown.Authenticated = false
		assert.Nil(t, RenderGatewayError(request("POST", receive, unsized("refs/heads/a")), &unknown))
		// A push that Warden decompressed has no length left, but came with one.
		r := request("POST", receive, push("refs/heads/a"))
		r.ContentLength = -1
		assert.Nil(t, RenderGatewayError(r, unsigned))
	})
	t.Run("Warden's own answer is kept", func(t *testing.T) {
		noReport := push("refs/heads/a")
		noReport.ReportStatus = false
		unread := push("refs/heads/a")
		unread.ParseErr = &logical.GitPushParseError{Kind: logical.GitPushParseKindMalformed}
		failure := func(class logical.GatewayFailureClass, status int) *logical.GatewayFailure {
			return &logical.GatewayFailure{Class: class, Status: status, Err: errors.New("no"), Authenticated: true}
		}
		for name, tc := range map[string]struct {
			r *http.Request
			f *logical.GatewayFailure
		}{
			"a push with no report":           {request("POST", receive, noReport), refused(denied)},
			"a push that was not read":        {request("POST", receive, unread), refused(denied)},
			"a ref too long for a report":     {request("POST", receive, push("refs/heads/"+strings.Repeat("a", 65500))), refused(denied)},
			"a push that needs a credential":  {request("POST", receive, push("refs/heads/a")), failure(logical.GatewayFailureAuth, 401)},
			"a push, no credential minted":    {request("POST", receive, push("refs/heads/a")), failure(logical.GatewayFailureMint, 403)},
			"a push, Warden unavailable":      {request("POST", receive, push("refs/heads/a")), failure(logical.GatewayFailureUnavailable, 503)},
			"the first push, a fault":         {request("POST", receive, push()), failure(logical.GatewayFailureInternal, 500)},
			"info/refs, no credential minted": {request("GET", refs+"?service=git-receive-pack", nil), failure(logical.GatewayFailureMint, 403)},
			"info/refs of a fetch":            {request("GET", refs+"?service=git-upload-pack", nil), refused(denied)},
			"info/refs of neither":            {request("GET", refs, nil), refused(denied)},
			"info/refs, another method":       {request("POST", refs+"?service=git-receive-pack", nil), refused(denied)},
			"a REST request":                  {request("GET", "/v1/github/gateway/user?service=git-receive-pack", nil), refused(denied)},
			"a REST file of that name": {request("GET", "/v1/gitlab/gateway/api/v4/projects/1/repository/files/x.git/info/refs?service=git-receive-pack", nil),
				refused(denied)},
		} {
			assert.Nil(t, RenderGatewayError(tc.r, tc.f), name)
		}
	})
}
