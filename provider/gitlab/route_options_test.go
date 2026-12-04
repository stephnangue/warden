package gitlab

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const route = "/v1/team/gitlab/role/reviewer/gateway/"
const docs = `[{"document":"query($path: ID!) { project(fullPath: $path) { id } }","variables":{"path":{"type":"ID","required":true,"allowed_values":["team/project"]}}}]`

func TestEscapedRoute(t *testing.T) {
	good := []string{
		"api/v4/projects/team%2Fproject",
		"api/v4/projects/team%2fproject",
		"api/v4/projects/team%2Fsub%2Fproject",
		"api/v4/projects/12/repository/files/.gitlab%2Fmerge-policy.json/raw",
		"api/v4/projects/12/repository/branches/feature%2Fx",
		"api/v4/projects/team%2Fproject/repository/files/.gitlab%2Fmerge-policy.json/raw",
		"api/v4/projects/12/jobs/34/artifacts/proof%2Freport.json",
		"team/sub/project.git/info/refs",
	}
	for _, p := range good {
		t.Run(p, func(t *testing.T) { require.NoError(t, checkEscapedRoute(httptest.NewRequest("GET", route+p, nil))) })
	}
	bad := []string{
		"api/v4/projects/team%252Fproject",
		"api/v4/projects/%2e%2e",
		"api/v4/projects/team%2F..",
		"api/v4/projects/12/merge_requests%2F2",
		"api/v4/projects//user",
		"api/v4/projects/12/repository/files/%2e%2e/raw",
		"api/v4/user/", // core authorizes the trimmed path; this wire target must be refused.
	}
	for _, p := range bad {
		t.Run(p, func(t *testing.T) { assert.Error(t, checkEscapedRoute(httptest.NewRequest("GET", route+p, nil))) })
	}
	r := httptest.NewRequest("GET", route+"api/v4/projects/team%2Fproject", nil)
	r.Header.Set("X-Warden-Role", "writer")
	assert.Error(t, checkEscapedRoute(r))
}

func TestGraphQLAllowlist(t *testing.T) {
	good := `{"query":"query($path: ID!) { project(fullPath: $path) { id } }","variables":{"path":"team/project"}}`
	request := func(body string) *http.Request {
		r := httptest.NewRequest("POST", route+"api/graphql", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json; charset=utf-8")
		return r
	}
	r := request(good)
	require.NoError(t, checkGraphQL(r, docs))
	forwarded, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	assert.JSONEq(t, good, string(forwarded))
	bad := []string{
		`[`, good + good,
		`[{"query":"query($path: ID!) { project(fullPath: $path) { id } }"}]`,
		`{"query":"mutation { deleteProject }","variables":{}}`,
		`{"query":"query($path: ID!) { project(fullPath: $path) { id } }","variables":{"path":"outside/project"}}`,
		`{"query":"query($path: ID!) { project(fullPath: $path) { id } }","variables":{"path":"team/project","extra":1}}`,
		`{"query":"query($path: ID!) { project(fullPath: $path) { id } }","query":"same","variables":{"path":"team/project"}}`,
		`{"query":"query($path: ID!) { project(fullPath: $path) { id } }","variables":{"path":"team/project"},"operationName":"other"}`,
		strings.Repeat(" ", 65537),
	}
	for i, body := range bad {
		t.Run(string(rune('a'+i)), func(t *testing.T) { assert.Error(t, checkGraphQL(request(body), docs)) })
	}
	r = request(good)
	r.URL.RawQuery = "query=mutation"
	assert.Error(t, checkGraphQL(r, docs))
	r = request(good)
	r.Header.Set("Content-Encoding", "gzip")
	assert.Error(t, checkGraphQL(r, docs))
	r = request(good)
	r.Header.Set("Content-Type", "text/plain")
	assert.Error(t, checkGraphQL(r, docs))
	assert.Error(t, func() error {
		_, err := parseDocuments(`[{"document":"query { a } query { b }","variables":{}}]`)
		return err
	}())
}

func TestRewriteLinkHeader(t *testing.T) {
	req := httptest.NewRequest("GET", "https://forge.example/api/v4/projects/team%2Fproject?per_page=2", nil)
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Request: req}
	resp.Header.Set("Link", `<https://forge.example/api/v4/projects/team%2fproject?page=2&cursor=a%2Fb>; rel="next"`)
	rc := httpproxy.RewriteContext{
		Prefix:         "https://route.example/v1/team/gitlab/role/reviewer/gateway",
		GatewayAPIPath: "/api/v4/projects/team/project", UpstreamBaseURL: "https://forge.example",
	}
	require.NoError(t, rewriteResponse(resp, rc))
	assert.Equal(t, `<https://route.example/v1/team/gitlab/role/reviewer/gateway/api/v4/projects/team%2fproject?page=2&cursor=a%2Fb>; rel="next"`, resp.Header.Get("Link"))
	resp.Header.Set("Link", `<https://forge.example/api/v4/projects?page=2>; rel=next, <https://forge.example/api/v4/projects?page=5>; rel="last"`)
	require.NoError(t, rewriteResponse(resp, rc))
	assert.Equal(t, []string{
		`<https://route.example/v1/team/gitlab/role/reviewer/gateway/api/v4/projects?page=2>; rel=next`,
		`<https://route.example/v1/team/gitlab/role/reviewer/gateway/api/v4/projects?page=5>; rel="last"`,
	}, resp.Header.Values("Link"))
	for _, link := range []string{
		`<https://other.example/api/v4/user>; rel="next"`, `<https://forge.example/admin>; rel="next"`,
		`broken`, `<https://forge.example/api/v4/user> broken`,
		`<https://forge.example/api/v4/%252e>; rel="next"`,
		`<https://forge.example/api/v4/projects?page=2>; rel=next <https://outside.example/collect>`,
		`<https://forge.example/api/v4/projects?page=2>; rel`,
	} {
		resp.Header.Set("Link", link)
		require.NoError(t, rewriteResponse(resp, rc))
		assert.Empty(t, resp.Header.Get("Link"))
	}
	longLink := `<https://forge.example/api/v4/projects?cursor=` + strings.Repeat("a", maxLinkHeaderBytes) + `>; rel=next`
	resp.Header.Set("Link", longLink)
	require.NoError(t, rewriteResponse(resp, rc))
	assert.Empty(t, resp.Header.Get("Link"), "an oversized Link value is dropped")
	resp.Header["Link"] = []string{
		`<https://forge.example/api/v4/projects?cursor=` + strings.Repeat("a", maxLinkHeaderBytes/2) + `>; rel=next`,
		`<https://forge.example/api/v4/projects?cursor=` + strings.Repeat("b", maxLinkHeaderBytes/2) + `>; rel=last`,
	}
	require.NoError(t, rewriteResponse(resp, rc))
	assert.Empty(t, resp.Header.Get("Link"), "Link values exceeding the combined limit are dropped")
	manyLinks := make([]string, maxLinkHeaderValues+1)
	for i := range manyLinks {
		manyLinks[i] = `<https://forge.example/api/v4/projects?page=2>; rel=next`
	}
	resp.Header["Link"] = manyLinks
	require.NoError(t, rewriteResponse(resp, rc))
	assert.Empty(t, resp.Header.Get("Link"), "too many Link values are dropped")
	resp.StatusCode = 302
	assert.Error(t, rewriteResponse(resp, rc))
}

func TestRewriteLinkHeader_PathBearingUpstream(t *testing.T) {
	request := httptest.NewRequest("GET", "https://forge.example/gitlab/api/v4/projects", nil)
	response := &http.Response{StatusCode: 200, Header: http.Header{}, Request: request}
	response.Header.Set("Link", `<https://forge.example/gitlab/api/v4/projects?page=2>; rel=next`)
	rc := httpproxy.RewriteContext{
		Prefix:         "https://route.example/v1/team/gitlab/role/reviewer/gateway",
		GatewayAPIPath: "/api/v4/projects", UpstreamBaseURL: "https://forge.example/gitlab",
	}
	require.NoError(t, rewriteResponse(response, rc))
	assert.Equal(t, `<https://route.example/v1/team/gitlab/role/reviewer/gateway/api/v4/projects?page=2>; rel=next`, response.Header.Get("Link"))
	response.Header.Set("Link", `<https://forge.example/api/v4/projects?page=2>; rel=next`)
	require.NoError(t, rewriteResponse(response, rc))
	assert.Empty(t, response.Header.Get("Link"), "a link outside the configured relative URL root is dropped")
	response.Header.Set("Link", `<https://forge.example/gitlab/api/v4/projects?page=2>; rel=next`)
	rc.GatewayAPIPath = "/gitlab/api/v4/projects"
	require.NoError(t, rewriteResponse(response, rc))
	assert.Empty(t, response.Header.Get("Link"), "classification uses the gateway API path")
}

func TestRewriteLinkHeader_PathBearingProxyResponse(t *testing.T) {
	var upstream *httptest.Server
	upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/gitlab/api/v4/projects", r.URL.Path)
		w.Header().Set("Link", "<"+upstream.URL+`/gitlab/api/v4/projects?page=2>; rel=next`)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	spec := *Spec
	spec.NewTransport = func() (*http.Transport, func()) {
		transport := upstream.Client().Transport.(*http.Transport).Clone()
		return transport, transport.CloseIdleConnections
	}
	log, _ := logger.NewGatedLogger(&logger.Config{
		Level: logger.ErrorLevel, Format: logger.DefaultFormat, Outputs: []io.Writer{io.Discard},
	}, logger.GatedWriterConfig{InitialState: logger.GateOpen})
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	backend, err := httpproxy.NewFactory(&spec)(ctx, &logical.BackendConfig{
		Logger:          log,
		Config:          map[string]any{"gitlab_address": upstream.URL + "/gitlab", "rewrite_link_headers": true},
		ExternalBaseURL: func(context.Context) string { return "https://route.example" },
	})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/v1/gitlab/role/reviewer/gateway/api/v4/projects", nil)
	path := "role/reviewer/gateway/api/v4/projects"
	response, err := backend.HandleRequest(ctx, &logical.Request{
		Path: path, AuditPath: path, MountPoint: "gitlab/", Streamed: true,
		HTTPRequest: r, ResponseWriter: rec,
		Credential: &credential.Credential{Type: credential.TypeGitLabAccessToken, Data: map[string]string{"access_token": "test"}},
	})
	require.NoError(t, err)
	require.True(t, response.Streamed)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, `<https://route.example/v1/gitlab/role/reviewer/gateway/api/v4/projects?page=2>; rel=next`, rec.Header().Get("Link"))
}
