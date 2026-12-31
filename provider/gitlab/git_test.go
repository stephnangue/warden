package gitlab

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractToken(t *testing.T) {
	t.Run("PRIVATE-TOKEN wins over everything", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
		r.Header.Set("PRIVATE-TOKEN", "private-token-value")
		r.Header.Set("Authorization", "Bearer bearer-token")
		r.Header.Set("X-Warden-Token", "warden-token")
		assert.Equal(t, "private-token-value", extractToken(r))
	})

	t.Run("Bearer wins over X-Warden-Token and Basic password", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
		r.Header.Set("Authorization", "Bearer bearer-token")
		r.Header.Set("X-Warden-Token", "warden-token")
		assert.Equal(t, "bearer-token", extractToken(r))
	})

	t.Run("X-Warden-Token wins over Basic password", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
		r.Header.Set("X-Warden-Token", "warden-token")
		r.SetBasicAuth("role-name", "basic-password")
		// SetBasicAuth writes Authorization: Basic ...; extractToken sees
		// no Bearer, then checks X-Warden-Token before falling through to
		// Basic.
		assert.Equal(t, "warden-token", extractToken(r))
	})

	t.Run("Basic password returned without cert and without higher-precedence headers", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		r.SetBasicAuth("role-name", "jwt-as-password")
		assert.Equal(t, "jwt-as-password", extractToken(r))
	})

	t.Run("Basic password stays the agent even under a client cert", func(t *testing.T) {
		// An explicitly-presented credential beats an ambient one. A mesh
		// sidecar puts a cert on nearly every request; letting it suppress a
		// JWT the client deliberately placed in the password slot would
		// mis-attribute the workload to the sidecar. The certificate only takes
		// over as the agent on a protected-resource mount, where it is presented
		// to free the slot for the user.
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		r.SetBasicAuth("role-name", "jwt-as-password")
		assert.Equal(t, "jwt-as-password", extractToken(withClientCert(r)))
	})

	t.Run("raw cert headers do not suppress Basic", func(t *testing.T) {
		// The listener middleware strips these before any provider runs, so a
		// forged header must not influence extraction.
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		r.SetBasicAuth("role-name", "jwt-as-password")
		r.Header.Set("X-SSL-Client-Cert", "<pem>")
		assert.Equal(t, "jwt-as-password", extractToken(r))
	})

	t.Run("empty Basic password → empty (no token extracted)", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		r.SetBasicAuth("role-name", "")
		assert.Empty(t, extractToken(r))
	})

	t.Run("no auth → empty", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
		assert.Empty(t, extractToken(r))
	})
}

// TestSpec_ResolveUpstream covers the GitLab dispatch surface through the
// public Spec interface — confirms gitHooks is wired with identity URL
// derivation and the GitLab credential type. SDK-level behaviour (suffix
// detection, body-size defaults, credential format) is exercised directly
// in provider/sdk/githttp.
func TestSpec_ResolveUpstream(t *testing.T) {
	t.Run("git path → identity-derived upstream with overridden body cap", func(t *testing.T) {
		state := map[string]any{"git_max_body_size": int64(3 * 1024 * 1024 * 1024)}
		r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
		d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", state)
		require.True(t, ok)
		assert.Equal(t, "https://gitlab.com", d.UpstreamURL)
		assert.NotNil(t, d.ExtractCredentials)
		assert.True(t, d.SkipDefaultAccept)
		assert.True(t, d.SkipDynamicHeaders)
		assert.True(t, d.BypassBodyParsing)
		assert.Equal(t, int64(3*1024*1024*1024), d.MaxBodySize)
	})

	t.Run("git path with empty state uses default cap from SDK", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-receive-pack", nil)
		d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
		require.True(t, ok)
		assert.Equal(t, githttp.DefaultMaxBodySize, d.MaxBodySize)
	})

	t.Run("self-hosted host: REST URL = Git URL (identity derivation)", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		d, ok := Spec.ResolveUpstream(r, "https://gitlab.example.com", map[string]any{})
		require.True(t, ok)
		assert.Equal(t, "https://gitlab.example.com", d.UpstreamURL)
	})

	t.Run("REST path → ok=false, spec defaults apply", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/projects", nil)
		d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
		assert.False(t, ok)
		assert.Equal(t, httpproxy.Dispatch{}, d)
	})

	// The repository files API takes the file's path as one segment, so a REST
	// path can end like a Git one.
	t.Run("REST path that ends like a Git one → REST, body read for policy", func(t *testing.T) {
		gl, _ := logger.NewGatedLogger(&logger.Config{Level: logger.ErrorLevel, Format: logger.DefaultFormat}, logger.GatedWriterConfig{InitialState: logger.GateOpen})
		b, err := httpproxy.NewFactory(Spec)(t.Context(), &logical.BackendConfig{StorageView: &sdklogical.InmemStorage{}, Logger: gl})
		require.NoError(t, err)
		for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
			for _, file := range []string{"x.git%2Finfo%2Frefs", "x.git%2Fgit-upload-pack", "x.git%2Fgit-receive-pack"} {
				r := httptest.NewRequest(method, "/v1/gitlab/role/r/gateway/api/v4/projects/1/repository/files/"+file, strings.NewReader("{}"))
				r.Header.Set("Content-Type", "application/json")
				assert.True(t, b.(logical.StreamBodyParser).ShouldParseStreamBody(r), "%s %s", method, file)
				assert.Equal(t, framework.DefaultMaxBodySize, b.(logical.StreamBodyLimiter).StreamBodyLimit(r), "%s %s", method, file)
				_, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, "https://gitlab.com", nil)
				assert.NoError(t, err, "%s %s", method, file)
			}
		}
	})
}

// TestSpec_DispatchExtractorRoundTrip verifies the credential extractor
// returned by Spec.ResolveUpstream produces "Basic oauth2:<token>" —
// proving the GitLab-specific BasicAuthUsername is wired through the SDK
// closure.
func TestSpec_DispatchExtractorRoundTrip(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
	d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)

	headers, err := d.ExtractCredentials(&logical.Request{
		Credential: &credential.Credential{
			Type: credential.TypeGitLabAccessToken,
			Data: map[string]string{"access_token": "glpat_test"},
		},
	})
	require.NoError(t, err)

	auth := headers["Authorization"]
	require.True(t, len(auth) > 6 && auth[:6] == "Basic ", "expected Basic auth, got %q", auth)
	decoded, err := base64.StdEncoding.DecodeString(auth[6:])
	require.NoError(t, err)
	assert.Equal(t, "oauth2:glpat_test", string(decoded))
}

// TestSpec_StoredToken: a GitLab token read from a store as an api_key goes out
// as a minted one does, to the REST API and to Git.
func TestSpec_StoredToken(t *testing.T) {
	req := &logical.Request{Credential: &credential.Credential{
		Type: credential.TypeAPIKey,
		Data: map[string]string{"api_key": "glpat_stored"},
	}}
	headers, err := Spec.ExtractCredentials(req)
	require.NoError(t, err)
	assert.Equal(t, "Bearer glpat_stored", headers["Authorization"])

	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
	d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)
	headers, err = d.ExtractCredentials(req)
	require.NoError(t, err)
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("oauth2:glpat_stored")), headers["Authorization"])
}

func TestSpec_DispatchExtractor_NilCredentialRejected(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
	d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)
	_, err := d.ExtractCredentials(&logical.Request{})
	assert.ErrorContains(t, err, "no credential available")
}

func TestSpec_DispatchExtractor_WrongTypeRejected(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-upload-pack", nil)
	d, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	require.True(t, ok)
	_, err := d.ExtractCredentials(&logical.Request{
		Credential: &credential.Credential{Type: credential.TypeGitHubToken},
	})
	assert.ErrorContains(t, err, "unsupported credential type")
}

func TestSpec_GetAuthRoleFromRequest(t *testing.T) {
	t.Run("git path with Basic Auth user → returns role", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/group/repo.git/info/refs", nil)
		r.SetBasicAuth("contributor", "jwt-or-placeholder")
		assert.Equal(t, "contributor", Spec.GetAuthRoleFromRequest(r))
	})

	t.Run("REST path with Basic Auth user → empty (username not consumed for REST)", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
		r.SetBasicAuth("contributor", "jwt")
		assert.Empty(t, Spec.GetAuthRoleFromRequest(r))
	})
}

func TestSpec_IsUnauthenticatedRequest(t *testing.T) {
	t.Run("git probe without Authorization → true", func(t *testing.T) {
		p := "gateway/group/repo.git/info/refs"
		assert.True(t, Spec.IsUnauthenticatedRequest(httptest.NewRequest("GET", "/"+p, nil), p))
	})

	t.Run("git path with Basic Authorization → false (retry, not probe)", func(t *testing.T) {
		p := "gateway/group/repo.git/info/refs"
		r := httptest.NewRequest("GET", "/"+p, nil)
		r.SetBasicAuth("role", "jwt")
		assert.False(t, Spec.IsUnauthenticatedRequest(r, p))
	})

	t.Run("REST path → false", func(t *testing.T) {
		p := "gateway/api/v4/projects"
		assert.False(t, Spec.IsUnauthenticatedRequest(httptest.NewRequest("GET", "/"+p, nil), p))
	})
}

// TestSpec_WiringSanity asserts the spec carries the three git hooks and
// that the dispatch is opt-in (REST paths return ok=false).
func TestSpec_WiringSanity(t *testing.T) {
	assert.NotNil(t, Spec.ResolveUpstream, "Spec.ResolveUpstream must be set so git smart-HTTP can dispatch")
	assert.NotNil(t, Spec.GetAuthRoleFromRequest, "Spec.GetAuthRoleFromRequest must be set so Basic Auth user becomes role")
	assert.NotNil(t, Spec.IsUnauthenticatedRequest, "Spec.IsUnauthenticatedRequest must be set so the first Git smart-HTTP probe bypasses auth")

	r := httptest.NewRequest("GET", "/v1/gitlab/gateway/api/v4/user", nil)
	_, ok := Spec.ResolveUpstream(r, "https://gitlab.com", map[string]any{})
	assert.False(t, ok, "REST path must NOT trigger the git dispatch")

	var _ *httpproxy.ProviderSpec = Spec
}

// TestSpec_Settings: preserve_escaped_path and rewrite_links read from a
// mount-time string and from a stored bool; a new mount keeps escaped paths,
// a stored config without the key does not; links are rewritten unless off.
func TestSpec_Settings(t *testing.T) {
	state := Spec.OnInitialize(map[string]any{"preserve_escaped_path": "true", "rewrite_links": "false"}, map[string]any{})
	assert.True(t, preserveEscapedPath(state), "mount-time string")
	assert.False(t, links.Enabled(state), "mount-time string")

	state = Spec.OnInitialize(map[string]any{"preserve_escaped_path": false}, map[string]any{})
	assert.False(t, preserveEscapedPath(state), "stored bool")

	assert.False(t, preserveEscapedPath(map[string]any{}), "a mount created before the setting keeps the decoded path")
	assert.True(t, preserveEscapedPath(Spec.OnFirstConfig(map[string]any{})), "a new mount keeps escaped paths")
	assert.False(t, preserveEscapedPath(Spec.OnFirstConfig(map[string]any{"preserve_escaped_path": false})), "mount-time config wins")
	assert.Equal(t, true, Spec.OnConfigRead(map[string]any{})["rewrite_links"], "links are rewritten by default")

	require.Error(t, Spec.ValidateExtraConfig(map[string]any{"gitlab_address": "https://gitlab.example.com", "rewrite_links": "maybe"}))

	// gitlab_external_url: empty by default, a trailing slash dropped, checked
	// at mount time and on a config write.
	assert.Equal(t, "", Spec.OnConfigRead(map[string]any{})["gitlab_external_url"])
	state = Spec.OnInitialize(map[string]any{"gitlab_external_url": "https://gitlab.example.com/"}, map[string]any{})
	assert.Equal(t, "https://gitlab.example.com", Spec.OnConfigRead(state)["gitlab_external_url"])
	addr := map[string]any{"gitlab_address": "http://10.0.0.5:8929"}
	for value, valid := range map[any]bool{"https://gitlab.example.com": true, "": true, "gitlab.example.com": false, "https://gitlab.example.com?a=1": false, true: false} {
		conf := map[string]any{"gitlab_external_url": value}
		for k, v := range addr {
			conf[k] = v
		}
		assert.Equal(t, valid, Spec.ValidateExtraConfig(conf) == nil, "%v", value)
	}
	write := func(raw map[string]any) (map[string]any, error) {
		return Spec.OnConfigWrite(&framework.FieldData{Raw: raw, Schema: Spec.ExtraConfigFields}, map[string]any{})
	}
	state, err := write(map[string]any{"gitlab_external_url": "https://forge.example.com/gitlab/"})
	require.NoError(t, err)
	assert.Equal(t, "https://forge.example.com/gitlab", links.ExternalURL(state))
	state, err = write(map[string]any{"gitlab_external_url": ""})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gitlab_external_url": ""}, state, "written empty, it clears")
	_, err = write(map[string]any{"gitlab_external_url": "ftp://gitlab.example.com"})
	assert.Error(t, err)
	state, err = write(map[string]any{"rewrite_links": false})
	require.NoError(t, err)
	assert.Equal(t, false, Spec.OnConfigRead(state)["rewrite_links"])
}

// TestSpec_Links: the mount moves GitLab's REST links, under either address, and
// is wired to do so without reading the body.
func TestSpec_Links(t *testing.T) {
	const prefix = "https://warden.example.com/v1/gitlab/role/reviewer/gateway"
	assert.True(t, Spec.RewriteHeadersOnly)
	assert.True(t, Spec.RewriteResponse(httptest.NewRequest("GET", "/", nil), map[string]any{}))
	resp := &http.Response{Header: http.Header{
		"Link":     {`<https://gitlab.example.com/api/v4/projects?page=2>; rel="next"`},
		"Location": {"http://10.0.0.5:8929/api/v4/projects/42"},
	}}
	require.NoError(t, Spec.ModifyResponse(resp, httpproxy.RewriteContext{
		Prefix: prefix, UpstreamBase: "http://10.0.0.5:8929", State: map[string]any{"gitlab_external_url": "https://gitlab.example.com"},
	}))
	assert.Equal(t, `<`+prefix+`/api/v4/projects?page=2>; rel="next"`, resp.Header.Get("Link"))
	assert.Equal(t, prefix+"/api/v4/projects/42", resp.Header.Get("Location"))
}

// TestRefuseRequest_GraphQLShape: GraphQL is one POST, with no query string, of
// a JSON object with a string query and known fields only. Read from req.Data,
// as core parsed it.
func TestRefuseRequest_GraphQLShape(t *testing.T) {
	const gql = "/v1/gitlab/role/r/gateway/api/graphql"
	query := map[string]any{"query": "query { currentUser { id } }"}
	cases := []struct {
		name, method, path, contentType string
		data                            map[string]any
		status                          int
	}{
		{"allowed", "POST", gql, "application/json", query, 0},
		{"with variables and operationName", "POST", gql, "application/json; charset=utf-8", map[string]any{"query": "q", "variables": map[string]any{"a": "b"}, "operationName": "Q"}, 0},
		{"REST is not checked", "GET", "/v1/gitlab/role/r/gateway/api/v4/user", "", nil, 0},
		{"a longer path", "POST", gql + "/x", "application/json", query, 400},
		{"GET", "GET", gql, "", query, 405},
		{"form", "POST", gql, "application/x-www-form-urlencoded", query, 415},
		{"an array body leaves no query", "POST", gql, "application/json", map[string]any{}, 400},
		{"a query that is not a string", "POST", gql, "application/json", map[string]any{"query": []any{"q"}}, 400},
		{"a _json batch", "POST", gql, "application/json", map[string]any{"query": "q", "_json": []any{}}, 400},
		{"an unknown field", "POST", gql, "application/json", map[string]any{"query": "q", "private_token": "x"}, 400},
		{"a query string beside a batch", "POST", gql + "?query=q", "application/json", map[string]any{"query": "q"}, 400},
		{"a query string with a semicolon", "POST", gql + "?x=1;query=q", "application/json", query, 400},
		{"remove_deprecated in the URL", "POST", gql + "?remove_deprecated=true", "application/json", map[string]any{"query": "q", "remove_deprecated": "true"}, 400},
		{"remove_deprecated in the body", "POST", gql, "application/json", map[string]any{"query": "q", "remove_deprecated": true}, 0},
		{"an empty query string", "POST", gql + "?", "application/json", query, 0},
		{"the GLQL endpoint", "POST", "/v1/gitlab/role/r/gateway/api/glql", "application/json", query, 400},
		{"the GLQL endpoint, GET", "GET", "/v1/gitlab/role/r/gateway/api/glql", "", query, 400},
		{"reading tokens", "POST", gql, "application/json", map[string]any{"query": "{ currentUser { personalAccessTokens { nodes { id } } } }"}, 0},
		{"creating a token", "POST", gql, "application/json", map[string]any{"query": "mutation { personalAccessTokenCreate(input: {name: \"x\"}) { token } }"}, 403},
		{"rotating one, under an alias", "POST", gql, "application/json", map[string]any{"query": "mutation{a:personalAccessTokenRotate(input:$i){token}}"}, 403},
		{"revoking one, in a second operation", "POST", gql, "application/json", map[string]any{"query": "query A{currentUser{id}} mutation B{personalAccessTokenRevoke(input:$i){errors}}", "operationName": "B"}, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r, Data: tc.data}, "https://gitlab.example.com", nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
	t.Run("allocates nothing", func(t *testing.T) {
		for _, path := range []string{gql, gql + "?query=q"} {
			r := httptest.NewRequest("POST", path, nil)
			r.Header.Set("Content-Type", "application/json")
			req := &logical.Request{HTTPRequest: r, Data: query}
			assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = Spec.RefuseRequest(req, "", nil) }), path)
		}
	})
}

// TestRefuseRequest_OwnCredentials: a request that creates, rotates or revokes
// a credential of the injected token's user is refused, however it spells the
// route; reads, other tokens and look-alike paths pass. The injected token's id
// is 58.
func TestRefuseRequest_OwnCredentials(t *testing.T) {
	cred := &credential.Credential{Type: credential.TypeGitLabAccessToken, Data: map[string]string{"access_token": "glpat", "token_id": "58"}}
	keep := map[string]any{"preserve_escaped_path": true}
	refuse := func(method, api string, cred *credential.Credential, state map[string]any) int {
		r := httptest.NewRequest(method, "/v1/gitlab/role/r/gateway/api/v4/"+api, nil)
		status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r, Credential: cred}, "https://gitlab.example.com", state)
		assert.Equal(t, status != 0, err != nil)
		return status
	}

	for _, tc := range []struct {
		method, api string
		status      int
	}{
		{"POST", "personal_access_tokens/self/rotate", 403},
		{"POST", "personal_access_tokens/self/rotate.json", 403},
		{"POST", "personal_access_tokens/self/rotate/", 403},
		{"POST", "personal_access_tokens/%73elf/rotate", 403},
		{"DELETE", "personal_access_tokens/self", 403},
		{"DELETE", "personal_access_tokens/self.json", 403},
		{"POST", "personal_access_tokens/self", 403}, // X-HTTP-Method-Override
		{"POST", "personal_access_tokens/58/rotate", 403},
		{"DELETE", "personal_access_tokens/58", 403},
		{"DELETE", "personal_access_tokens/58.json", 403},
		{"DELETE", "personal_access_tokens/058", 403},
		{"DELETE", "personal_access_tokens/+58", 403},
		{"DELETE", "personal_access_tokens/%2058", 403},
		{"DELETE", "personal_access_tokens/5_8", 403},
		{"DELETE", "personal_access_tokens/59", 0},
		{"POST", "personal_access_tokens/580/rotate", 0},
		{"GET", "personal_access_tokens/self", 0},
		{"HEAD", "personal_access_tokens/58", 0},

		{"POST", "user/personal_access_tokens", 403},
		{"POST", "user/personal_access_tokens/", 403},
		{"POST", "user/personal_access_tokens.json", 403},
		{"POST", "user/keys", 403},
		{"POST", "user/keys.json", 403},
		{"DELETE", "user/keys/3", 0},
		{"GET", "user/keys", 0},
		{"PUT", "user/status", 0},

		{"POST", "projects/1/access_tokens/self/rotate", 403},
		{"POST", "projects/team%2Fproject/access_tokens/self/rotate", 403},
		{"POST", "projects/team%2Fsub%2Fproject/%61ccess_tokens/%73elf/rotate.json", 403},
		{"POST", "groups/team/access_tokens/self/rotate", 403},
		{"DELETE", "projects/team%2Fproject/access_tokens/58", 403},
		{"DELETE", "groups/7/access_tokens/58", 403},
		{"DELETE", "projects/1/access_tokens/59", 0},
		{"POST", "projects/1/access_tokens", 0},
		{"POST", "projects/1/access_tokens/", 0},
		{"GET", "projects/1/access_tokens/self", 0},

		{"POST", "projects/1/service_accounts/9/personal_access_tokens/58/rotate", 403},
		{"POST", "projects/team%2Fproject/service_accounts/9/personal_access_tokens/58/rotate.json", 403},
		{"POST", "projects/1/%73ervice_accounts/9/personal%5Faccess_tokens/%358/rotate", 403},
		{"DELETE", "projects/1/service_accounts/9/personal_access_tokens/058", 403},
		{"POST", "groups/team%2Fsub/service_accounts/9/personal_access_tokens/58/rotate", 403},
		{"DELETE", "groups/7/service_accounts/9/personal_access_tokens/58", 403},
		{"POST", "projects/1/service_accounts/9/personal_access_tokens/59/rotate", 0},
		{"POST", "projects/1/service_accounts/9/personal_access_tokens", 0},
		{"POST", "projects/1/service_accounts", 0},
		{"DELETE", "groups/7/service_accounts/58", 0},
		{"DELETE", "groups/7/service_accounts/9/ssh_keys/58", 0},
		{"GET", "projects/1/service_accounts/9/personal_access_tokens/58", 0},
		{"POST", "groups/7/manage/personal_access_tokens/58/rotate", 403},
		{"DELETE", "groups/7/manage/resource_access_tokens/58", 403},
		{"DELETE", "groups/7/manage/personal_access_tokens/59", 0},
		{"DELETE", "groups/7/manage/ssh_keys/58", 0},
		{"DELETE", "users/9/impersonation_tokens/58", 403},
		{"DELETE", "users/9/impersonation_tokens/59", 0},
		{"POST", "users/9/impersonation_tokens", 0},
		{"DELETE", "users/9/keys/58", 0},

		// A file, a branch or a project may be named like the route.
		{"PUT", "projects/1/repository/files/access_tokens%2Fself", 0},
		{"PUT", "projects/1/repository/files/service_accounts%2F9%2Fpersonal_access_tokens%2F58", 0},
		{"POST", "projects/team%2Fservice_accounts/issues/9/personal_access_tokens/58", 0},
		{"POST", "projects/team%2Faccess_tokens/issues", 0},
		{"POST", "projects/1/issues", 0},
	} {
		t.Run(tc.method+" "+tc.api, func(t *testing.T) {
			assert.Equal(t, tc.status, refuse(tc.method, tc.api, cred, keep))
		})
	}

	t.Run("escaping not kept", func(t *testing.T) {
		assert.Equal(t, 403, refuse("POST", "projects/1%2Faccess_tokens/self/rotate", cred, nil), "forwarded as projects/1/access_tokens/self/rotate")
		assert.Equal(t, 0, refuse("POST", "projects/1%2Faccess_tokens/self/rotate", cred, keep), "forwarded as one segment, which names no such route")
	})
	t.Run("no credential", func(t *testing.T) {
		assert.Equal(t, 403, refuse("DELETE", "personal_access_tokens/self", nil, keep))
		assert.Equal(t, 0, refuse("DELETE", "personal_access_tokens/58", nil, keep))
	})
	// Without a token_id any id may be the injected token's, so none passes.
	t.Run("a credential without an id", func(t *testing.T) {
		for _, cred := range []*credential.Credential{
			{Type: credential.TypeGitLabAccessToken, Data: map[string]string{"access_token": "glpat"}},
			{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "glpat"}},
		} {
			for _, tc := range []struct {
				method, api string
				status      int
			}{
				{"DELETE", "personal_access_tokens/self", 403},
				{"DELETE", "personal_access_tokens/58", 403},
				{"POST", "personal_access_tokens/58/rotate", 403},
				{"DELETE", "projects/1/access_tokens/58", 403},
				{"POST", "projects/team%2Fproject/access_tokens/58/rotate", 403},
				{"DELETE", "groups/7/access_tokens/58", 403},
				{"POST", "groups/team/access_tokens/58/rotate", 403},
				{"POST", "projects/1/service_accounts/9/personal_access_tokens/58/rotate", 403},
				{"DELETE", "groups/7/service_accounts/9/personal_access_tokens/58", 403},
				{"POST", "groups/7/manage/resource_access_tokens/58/rotate", 403},
				{"DELETE", "users/9/impersonation_tokens/58", 403},
				{"POST", "projects/1/service_accounts/9/personal_access_tokens", 0},
				{"GET", "personal_access_tokens/58", 0},
				{"POST", "projects/1/access_tokens", 0},
				{"POST", "projects/1/issues", 0},
			} {
				assert.Equal(t, tc.status, refuse(tc.method, tc.api, cred, keep), "%s: %s %s", cred.Type, tc.method, tc.api)
			}
		}
	})
	t.Run("a stored token with its id", func(t *testing.T) {
		cred := &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "glpat", "token_id": "58"}}
		assert.Equal(t, 403, refuse("DELETE", "personal_access_tokens/58", cred, keep))
		assert.Equal(t, 0, refuse("DELETE", "personal_access_tokens/59", cred, keep))
	})
	t.Run("allocates nothing", func(t *testing.T) {
		for _, api := range []string{"projects/1/issues", "projects/1/access_tokens/59", "projects/1/service_accounts/9/personal_access_tokens/59", "personal_access_tokens/59", "user/status"} {
			req := &logical.Request{HTTPRequest: httptest.NewRequest("POST", "/v1/gitlab/role/r/gateway/api/v4/"+api, nil), Credential: cred}
			assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = Spec.RefuseRequest(req, "", keep) }), api)
		}
	})
}

// TestRefuseRequest_MethodField: GitLab runs a form POST as the method its
// _method field names, and reads a POST body with no Content-Type as a form.
// Neither is forwarded.
func TestRefuseRequest_MethodField(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		name, method, contentType, body string
		data                            map[string]any
		status                          int
	}{
		{"form", "POST", form, "x", map[string]any{"_method": "put"}, 400},
		{"form, charset and case", "POST", "Application/X-WWW-Form-Urlencoded; charset=utf-8", "x", map[string]any{"_method": "put"}, 400},
		{"form, repeated", "POST", form, "x", map[string]any{"_method": []string{"post", "put"}}, 400},
		{"form, a space before the name", "POST", form, "x", map[string]any{" _method": "put"}, 400},
		{"form, a name in brackets", "POST", form, "x", map[string]any{"[_method]": "put"}, 400},
		{"another field", "POST", form, "x", map[string]any{"merge_method": "ff", "title": "_method"}, 0},
		{"JSON", "POST", "application/json", "x", map[string]any{"_method": "put"}, 0},
		{"PUT", "PUT", form, "x", map[string]any{"_method": "delete"}, 0},
		{"no Content-Type", "POST", "", "x", nil, 415},
		{"no Content-Type, no body", "POST", "", "", nil, 0},
		{"no Content-Type, PUT", "PUT", "", "x", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/v1/gitlab/role/r/gateway/api/v4/projects/1/issues/3", strings.NewReader(tc.body))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r, Data: tc.data}, "https://gitlab.example.com", nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
}

// TestCheckForm_MethodField: a multipart POST may not carry a _method field
// either. A file named after it passes, and so does another method.
func TestCheckForm_MethodField(t *testing.T) {
	for _, tc := range []struct {
		name, method string
		part         httpproxy.FormPart
		status       int
	}{
		{"_method", "POST", httpproxy.FormPart{Name: "_method", Content: []byte("delete")}, 400},
		{"a space before the name", "POST", httpproxy.FormPart{Name: " _method", Content: []byte("delete")}, 400},
		{"a name in brackets", "POST", httpproxy.FormPart{Name: "[_method]", Content: []byte("put")}, 400},
		{"a file part of that name", "POST", httpproxy.FormPart{Name: "_method", FileName: "x.txt", IsFile: true, Content: []byte("delete")}, 400},
		{"an upload", "POST", httpproxy.FormPart{Name: "file", FileName: "hello.txt", IsFile: true, Content: []byte("hello")}, 0},
		{"an upload of test_method.go", "POST", httpproxy.FormPart{Name: "file", FileName: "test_method.go", IsFile: true, Content: []byte("package p")}, 0},
		{"another field", "POST", httpproxy.FormPart{Name: "merge_method", Content: []byte("_method")}, 0},
		{"PUT", "PUT", httpproxy.FormPart{Name: "_method", Content: []byte("delete")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/v1/gitlab/role/r/gateway/api/v4/projects/1/uploads", nil)
			form := &httpproxy.Form{Parts: []httpproxy.FormPart{{Name: "title", Content: []byte("t")}, tc.part}}
			status, err := Spec.CheckForm(&logical.Request{HTTPRequest: r}, form, nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
	t.Run("empty form", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/v1/gitlab/role/r/gateway/api/v4/projects/1/uploads", nil)
		status, err := Spec.CheckForm(&logical.Request{HTTPRequest: r}, &httpproxy.Form{}, nil)
		assert.Equal(t, 0, status)
		assert.NoError(t, err)
	})
}

// TestRefuseRequest_GitRequestType: a POST to a Git path is forwarded only when
// it is a Git request.
func TestRefuseRequest_GitRequestType(t *testing.T) {
	for _, tc := range []struct {
		name, service, contentType string
		status                     int
	}{
		{"fetch", "git-upload-pack", "application/x-git-upload-pack-request", 0},
		{"push", "git-receive-pack", "application/x-git-receive-pack-request", 0},
		{"form", "git-receive-pack", "application/x-www-form-urlencoded", 415},
		{"multipart", "git-receive-pack", "multipart/form-data; boundary=b", 415},
		{"no Content-Type", "git-upload-pack", "", 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/gitlab/role/r/gateway/group/repo.git/"+tc.service, strings.NewReader("x"))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, "https://gitlab.example.com", nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
}

func TestSpec_GitPush(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo.git/git-receive-pack", nil)
	r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	canonical, push := Spec.GitPush(r)
	assert.True(t, push)
	status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, "https://gitlab.com", nil)
	assert.NoError(t, err)
	assert.Zero(t, status)

	r = httptest.NewRequest("POST", "/v1/gitlab/gateway/group/repo/git-receive-pack", nil)
	status, err = Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, "https://gitlab.com", nil)
	assert.Error(t, err)
	assert.Equal(t, 400, status)

	// Each option by the name GitLab's code acts on, whatever name was sent.
	for option, want := range map[string][2]string{
		"ci.skip":                                      {"ci.skip", ""},
		"ci.variable=A=1":                              {"ci.variable", "A=1"},
		"merge_request.auto_merge":                     {"merge_request.auto_merge", ""},
		"merge_request.auto_merge=1":                   {"merge_request.auto_merge", "1"},
		"mr.auto_merge":                                {"merge_request.auto_merge", ""},
		"mr.target=release/1.0":                        {"merge_request.target", "release/1.0"},
		"mr.merge_when_pipeline_succeeds":              {"merge_request.auto_merge", ""},
		"merge_request.merge_when_pipeline_succeeds=1": {"merge_request.auto_merge", "1"},
		"secret_detection.skip_all":                    {"secret_push_protection.skip_all", ""},
		"secret_push_protection.skip_all":              {"secret_push_protection.skip_all", ""},
	} {
		name, value, ok := canonical(option)
		assert.True(t, ok, option)
		assert.Equal(t, want, [2]string{name, value}, option)
	}
	for _, option := range []string{"", "ci", "ci.", "CI.skip", "ci.Skip", "merge_request", "merge_request.merge", "mr.", "mr", "mr.mr.create", "topic=a", "x=ci.skip", "ci.skip.x"} {
		_, _, ok := canonical(option)
		assert.False(t, ok, "%q", option)
	}
}

// A policy names an option by the name this provider gives policy, and no other:
// a rule on another name would match nothing.
func TestPushOptions_PolicyTakesMainNamesOnly(t *testing.T) {
	written := map[string]string{} // each name GitLab reads -> its main name
	for option, main := range pushOptions {
		written[option] = main
		if key, ok := strings.CutPrefix(option, "merge_request."); ok {
			written["mr."+key] = main
		}
	}
	for option, main := range written {
		name, _, ok := canonicalPushOption(option)
		assert.True(t, ok && name == main, option)

		for _, pattern := range []string{option, option + "=1", option + "=*"} {
			_, err := core.ParseGitPolicy(namespace.RootNamespace,
				"path \"gitlab/gateway/*\" {\n  push_options {\n    denied = [\""+pattern+"\"]\n  }\n}")
			if option == main {
				assert.NoError(t, err, pattern)
			} else {
				assert.ErrorContains(t, err, `use "`+main, pattern)
			}
		}
	}
}
