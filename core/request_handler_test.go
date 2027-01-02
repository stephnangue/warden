package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/cap/jwt"
	"github.com/stephnangue/warden/audit"
	jwtmethod "github.com/stephnangue/warden/auth/method/jwt"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHandleRequest_SealedCore tests that requests are rejected when core is sealed
func TestHandleRequest_SealedCore(t *testing.T) {
	core := createTestCore(t)

	// Seal the core
	core.Seal()

	req := &logical.Request{
		Path:        "sys/mounts",
		Operation:   logical.ReadOperation,
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/sys/mounts", nil),
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

// TestHandleRequest_StandbyNode tests that requests return ErrStandby when the
// node has transitioned to standby and the active context is canceled.
func TestHandleRequest_StandbyNode(t *testing.T) {
	core := createTestCore(t)

	// Simulate standby transition: cancel active context, set standby flag
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	core.activeContext = ctx
	core.standby.Store(true)

	req := &logical.Request{
		Path:        "sys/mounts",
		Operation:   logical.ReadOperation,
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/sys/mounts", nil),
	}

	resp, err := core.HandleRequest(context.Background(), req)
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, ErrStandby)
}

// TestCheckToken_StandbyNode tests that CheckToken returns ErrStandby when a
// token lookup fails on a standby node.
func TestCheckToken_StandbyNode(t *testing.T) {
	core := createTestCore(t)

	// Set node to standby
	core.standby.Store(true)

	req := &logical.Request{
		Path:        "sys/mounts",
		Operation:   logical.ReadOperation,
		ClientToken: "invalid-token-that-will-fail-lookup",
	}

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	_, _, _, err := core.CheckToken(ctx, req, false)
	assert.ErrorIs(t, err, ErrStandby)
}

// A refusal by a deny stanza names its policy on the Auth the audit is built from.
func TestCheckToken_RecordsDenyingPolicy(t *testing.T) {
	c := createTestCore(t)
	ctx := rootCtx()
	storeTestPolicy(t, c, "closed", PolicyTypeCBP, `path "kv/*" { capabilities = ["deny"] }`)

	te := &logical.TokenEntry{ID: "tok-denied", NamespaceID: namespace.RootNamespaceID, Policies: []string{"closed"}}
	req := &logical.Request{Path: "kv/x", Operation: logical.ReadOperation, ClientToken: te.ID}
	req.SetTokenEntry(te)

	auth, _, _, err := c.CheckToken(ctx, req, false)
	require.Error(t, err)
	require.NotNil(t, auth)
	assert.False(t, auth.PolicyResults.Allowed)
	assert.Equal(t, "closed", auth.DenyingPolicy)
}

// TestHandleRequest_NamespaceNotFound tests that requests fail when namespace is not found
func TestHandleRequest_NamespaceNotFound(t *testing.T) {
	core := createTestCore(t)

	req := &logical.Request{
		Path:        "nonexistent-ns/sys/mounts",
		Operation:   logical.ReadOperation,
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/nonexistent-ns/sys/mounts", nil),
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestHandleRequest_NoHandlerForPath tests that requests fail when no backend handles the path
func TestHandleRequest_NoHandlerForPath(t *testing.T) {
	core := createTestCore(t)

	req := &logical.Request{
		Path:        "nonexistent/path",
		Operation:   logical.ReadOperation,
		HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/nonexistent/path", nil),
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestHandleRequest_RestrictedSysAPIs tests that restricted sys APIs are blocked in non-root namespaces
func TestHandleRequest_RestrictedSysAPIs(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// First create a child namespace
	childNs := &namespace.Namespace{
		Path: "child/",
	}
	err := core.namespaceStore.SetNamespace(ctx, childNs)
	require.NoError(t, err)

	// Try to access restricted API in child namespace
	req := &logical.Request{
		Path:        "child/sys/seal",
		Operation:   logical.UpdateOperation,
		HTTPRequest: httptest.NewRequest(http.MethodPost, "/v1/child/sys/seal", nil),
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHandleRequest_NamespaceHeader tests that X-Warden-Namespace header is respected
func TestHandleRequest_NamespaceHeader(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create a child namespace
	testNs := &namespace.Namespace{
		Path: "test-ns/",
	}
	err := core.namespaceStore.SetNamespace(ctx, testNs)
	require.NoError(t, err)

	// Request with namespace header - sys/namespaces requires auth
	httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/namespaces", nil)
	httpReq.Header.Set("X-Warden-Namespace", "test-ns")

	req := &logical.Request{
		Path:        "sys/namespaces",
		Operation:   logical.ListOperation,
		HTTPRequest: httpReq,
	}

	resp, err := core.HandleRequest(context.Background(), req)
	// The request should be processed (namespace header respected)
	// It may fail with permission denied since we don't have a token
	// The key thing is that the namespace was resolved correctly
	require.NotNil(t, resp)
	// Either succeeds, permission denied, or error - all are acceptable
	// as long as we didn't get "namespace not found"
	assert.NotEqual(t, http.StatusNotFound, resp.StatusCode,
		"namespace should have been found via header")
	_ = err // err may contain permission denied
}

// TestHandleRequest_NamespaceBeingDeleted tests that a request inside a
// namespace being created or deleted answers 409 naming the namespace, named
// by path or by header, read or write. The HTTP layer answers with the status
// and messages of the returned error; the audit log records the response's
// status, and the two agree.
func TestHandleRequest_NamespaceBeingDeleted(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	require.NoError(t, core.namespaceStore.SetNamespace(ctx, &namespace.Namespace{Path: "team-a/"}))
	teamA, err := core.namespaceStore.GetNamespaceByPath(ctx, "team-a/")
	require.NoError(t, err)

	// What DeleteNamespace and a create in progress both set.
	core.namespaceStore.lock.Lock()
	core.namespaceStore.creationDeletionMap[teamA.UUID] = true
	core.namespaceStore.lock.Unlock()

	cases := []struct {
		name   string
		method string
		path   string
		header bool
		op     logical.Operation
	}{
		{"read by path", http.MethodGet, "sys/policies/cbp/default", false, logical.ReadOperation},
		{"read by header", http.MethodGet, "sys/policies/cbp/default", true, logical.ReadOperation},
		{"list", http.MethodGet, "sys/providers", false, logical.ListOperation},
		{"write", http.MethodPost, "sys/policies/cbp/p1", false, logical.CreateOperation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqPath := "team-a/" + tc.path
			if tc.header {
				reqPath = tc.path
			}
			httpReq := httptest.NewRequest(tc.method, "/v1/"+reqPath, nil)
			httpReq.Header.Set("X-Warden-Token", rootToken)
			if tc.header {
				httpReq.Header.Set("X-Warden-Namespace", "team-a")
			}

			resp, err := core.HandleRequest(context.Background(), &logical.Request{
				Path: reqPath, Operation: tc.op, HTTPRequest: httpReq,
			})
			require.Error(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusConflict, logical.GetErrorCode(err), "the client's status")
			assert.Equal(t, http.StatusConflict, resp.StatusCode, "the audit log's status, the same")
			assert.Equal(t, []string{`namespace "team-a/" is being created or deleted`}, logical.ErrorMessages(err))
		})
	}
}

// TestSynthesizeGatewayPath covers the normalization rules for the
// X-Warden-Provider header value and the role-empty / role-present
// branches of the path-synthesis helper.
func TestSynthesizeGatewayPath(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		role     string
		apiPath  string
		want     string
		wantErr  bool
	}{
		// Successful normalisations.
		{"single segment", "github", "repo-reader", "repos/org/repo", "github/role/repo-reader/gateway/repos/org/repo", false},
		{"trailing slash stripped", "github/", "repo-reader", "repos/org/repo", "github/role/repo-reader/gateway/repos/org/repo", false},
		{"leading slash stripped", "/github", "repo-reader", "repos/org/repo", "github/role/repo-reader/gateway/repos/org/repo", false},
		{"multi-segment mount", "gitlab/prod", "ci", "api/v4/projects/1", "gitlab/prod/role/ci/gateway/api/v4/projects/1", false},
		{"multi-segment with trailing slash", "gitlab/prod/", "ci", "api/v4/projects/1", "gitlab/prod/role/ci/gateway/api/v4/projects/1", false},
		{"role empty", "github", "", "repos/org/repo", "github/gateway/repos/org/repo", false},
		{"api path with leading slash", "github", "r", "/repos/org/repo", "github/role/r/gateway/repos/org/repo", false},
		{"double-dot infix is OK", "gitlab/..eu-west", "r", "p", "gitlab/..eu-west/role/r/gateway/p", false},

		// Malformed values that must error.
		{"empty provider", "", "r", "p", "", true},
		{"slash only", "/", "r", "p", "", true},
		{"empty middle segment", "gitlab//prod", "r", "p", "", true},
		{"bare double-dot", "..", "r", "p", "", true},
		{"trailing double-dot", "gitlab/..", "r", "p", "", true},
		{"bare dot", ".", "r", "p", "", true},
		{"dot segment", "gitlab/./prod", "r", "p", "", true},
		{"whitespace only passes synthesis", "   ", "r", "p", "   /role/r/gateway/p", false},
	}
	// Whitespace is not stripped or rejected per-segment; the helper trusts
	// that no real mount has whitespace-only names, so the request lands on
	// the existing 404 path rather than 400. The case above documents that.

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, err := synthesizeGatewayPath(tc.provider, tc.role, tc.apiPath)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestHandleRequest_ProviderHeader_SysRejected verifies that a request
// carrying X-Warden-Provider against a /v1/sys/... URL is rejected with
// 400, regardless of whether the named mount exists.
func TestHandleRequest_ProviderHeader_SysRejected(t *testing.T) {
	core := createTestCore(t)

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/mounts", nil)
	httpReq.Header.Set("X-Warden-Provider", "github")

	req := &logical.Request{
		Path:        "sys/mounts",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHandleRequest_ProviderHeader_SysRejected_WithNamespace confirms the
// sys-backend exclusion fires after namespace strip, not just when the raw
// URL begins with /v1/sys/.
func TestHandleRequest_ProviderHeader_SysRejected_WithNamespace(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	childNs := &namespace.Namespace{Path: "tenant-a/"}
	require.NoError(t, core.namespaceStore.SetNamespace(ctx, childNs))

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/tenant-a/sys/mounts", nil)
	httpReq.Header.Set("X-Warden-Provider", "github")

	req := &logical.Request{
		Path:        "tenant-a/sys/mounts",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHandleRequest_ProviderHeader_Malformed verifies that a structurally
// malformed X-Warden-Provider value returns 400 (not 404).
func TestHandleRequest_ProviderHeader_Malformed(t *testing.T) {
	core := createTestCore(t)

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/repos/org/repo", nil)
	httpReq.Header.Set("X-Warden-Provider", "gitlab/..")

	req := &logical.Request{
		Path:        "repos/org/repo",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestHandleRequest_ProviderHeader_NoSuchMount verifies that a well-formed
// X-Warden-Provider value naming an unmounted provider returns 404, not 400.
// This is the error-class split: 400 = malformed header, 404 = unknown mount.
func TestHandleRequest_ProviderHeader_NoSuchMount(t *testing.T) {
	core := createTestCore(t)

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/repos/org/repo", nil)
	httpReq.Header.Set("X-Warden-Provider", "doesnotexist")

	req := &logical.Request{
		Path:        "repos/org/repo",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	resp, err := core.HandleRequest(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestHandleRequest_ProviderHeader_SigV4Rejected verifies that combining
// X-Warden-Provider with a SigV4-shaped Authorization header is rejected
// with 400. The synthesis rewrites URL.Path, which would silently invalidate
// the client's signature under SigV4 — better to fail loudly with a clear
// error than to surface as a confusing 401. The error names the mount's
// gateway URL, which every provider that takes a signed request routes; the
// aws provider routes no URL with a role in it.
func TestHandleRequest_ProviderHeader_SigV4Rejected(t *testing.T) {
	core := createTestCore(t)

	cases := []struct{ name, authz string }{
		{"AWS SigV4", "AWS4-HMAC-SHA256 Credential=anything/20260101/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef"},
		{"Alicloud ACS3", "ACS3-HMAC-SHA256 Credential=anything,SignedHeaders=host,Signature=deadbeef"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			httpReq := httptest.NewRequest(http.MethodPost, "/v1/sts/", nil)
			httpReq.Header.Set("X-Warden-Provider", "aws")
			httpReq.Header.Set("Authorization", tc.authz)

			req := &logical.Request{
				Path:        "sts/",
				Operation:   logical.CreateOperation,
				HTTPRequest: httpReq,
			}

			resp, err := core.HandleRequest(context.Background(), req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			require.Error(t, resp.Err)
			assert.Contains(t, resp.Err.Error(), "/v1/<mount>/gateway/<api>")
			assert.NotContains(t, resp.Err.Error(), "/role/")
		})
	}
}

// routedGateway is a gateway provider on the real streaming backend, routing
// the paths the providers route. It answers each request itself and keeps what
// its handler was given.
type routedGateway struct {
	*framework.StreamingBackend
	// roleOf reads the role from the request, as the git and SigV4 providers do.
	roleOf func(*http.Request) string

	reached                int
	path, urlPath, rawPath string
}

func (g *routedGateway) GetAuthRoleFromRequest(r *http.Request) string {
	if g.roleOf == nil {
		return ""
	}
	return g.roleOf(r)
}

// newRoutedGateway returns a gateway authenticating through auth/jwt/ that
// routes gateway paths, with a role in them too when roleRoute is set.
func newRoutedGateway(t *testing.T, c *Core, roleRoute bool) *routedGateway {
	t.Helper()
	g := &routedGateway{}
	handler := func(_ context.Context, req *logical.Request, _ *framework.FieldData) error {
		g.reached++
		g.path, g.urlPath, g.rawPath = req.Path, req.HTTPRequest.URL.Path, req.HTTPRequest.URL.RawPath
		req.ResponseWriter.WriteHeader(http.StatusOK)
		return nil
	}
	patterns := []string{"gateway", "gateway/.*"}
	if roleRoute {
		patterns = append(patterns, "role/[^/]+/gateway", "role/[^/]+/gateway/.*")
	}
	g.StreamingBackend = &framework.StreamingBackend{
		Backend: &framework.Backend{BackendType: "routed", BackendClass: logical.ClassProvider},
	}
	for _, p := range patterns {
		g.StreamingPaths = append(g.StreamingPaths, &framework.StreamingPath{Pattern: p, Handler: handler})
	}
	require.NoError(t, g.Setup(rootCtx(), &logical.BackendConfig{Logger: c.logger}))
	g.SetTransparentConfig(&framework.TransparentConfig{AutoAuthPath: "auth/jwt/"})
	return g
}

// routedGatewayEnv is a jwtEnv whose role "reader" may do anything through the
// mounts under gw, and an audit recorder.
type routedGatewayEnv struct {
	*jwtEnv
	audit *accessAuditRecorder
	jwt   string
}

func newRoutedGatewayEnv(t *testing.T, nsPath string) *routedGatewayEnv {
	t.Helper()
	e := &routedGatewayEnv{jwtEnv: newJWTEnv(t, nsPath), audit: &accessAuditRecorder{}}
	e.c.auditManager = e.audit
	e.jwtEnv.mount("jwt/", nil)
	p, err := ParseCBPPolicy(e.ns, `path "gw*" { capabilities = ["create", "read", "update"] }`)
	require.NoError(t, err)
	p.Name, p.Type = "open", PolicyTypeCBP
	require.NoError(t, e.c.policyStore.SetPolicy(e.ctx, p, nil))
	require.NoError(t, e.c.credConfigStore.CreateSource(e.ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, e.c.credConfigStore.CreateSpec(e.ctx, &credential.CredSpec{
		Name: "spec", Type: credential.TypeAPIKey, Source: "src",
		Config: credential.NewConfig(map[string]string{"api_key": "k"}),
	}))
	grantRole(t, e.c, e.ctx, testGrant{Role: "reader", Policies: []string{"open"}, Spec: "spec", Mount: "auth/jwt/"})
	e.jwt = e.token("agent-1", "")
	return e
}

// gateway mounts g at path in namespace ns.
func (e *routedGatewayEnv) gateway(ns *namespace.Namespace, path string, g *routedGateway) *routedGateway {
	e.t.Helper()
	id := strings.ReplaceAll(ns.Path+path, "/", "-")
	require.NoError(e.t, e.c.router.Mount(path, g, &MountEntry{
		Path: path, Type: "routed", Class: mountClassProvider, UUID: id + "uuid", Accessor: id + "acc",
		NamespaceID: ns.ID, namespace: ns,
	}, &mockBarrierView{prefix: "provider/" + id + "uuid/"}))
	return g
}

// send runs target, an escaped path with no leading slash, through
// HandleRequest as the HTTP layer hands it over.
func (e *routedGatewayEnv) send(method, target string, headers map[string]string) (*logical.Request, *logical.Response, error) {
	e.t.Helper()
	hr := httptest.NewRequest(method, "/v1/"+target, nil)
	for k, v := range headers {
		hr.Header.Set(k, v)
	}
	op := logical.ReadOperation
	if method == http.MethodPost {
		op = logical.UpdateOperation
	}
	req := &logical.Request{
		Path: strings.TrimPrefix(hr.URL.Path, "/v1/"), Operation: op, HTTPRequest: hr,
		ResponseWriter: httptest.NewRecorder(), RequestID: "req-routed",
	}
	resp, err := e.c.HandleRequest(context.Background(), req)
	return req, resp, err
}

// Routing records how a gateway request's path reads, whatever names its role,
// and changes nothing else: the handler and the audit get the path as it was
// routed, escapes included.
func TestHandleRequest_GatewayPath_RoleSources(t *testing.T) {
	const api = "repos/acme%2Fwidgets/x"
	const decoded = "repos/acme/widgets/x"
	e := newRoutedGatewayEnv(t, "")
	plain := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))

	byDefault := e.gateway(e.ns, "gwd/", newRoutedGateway(t, e.c, true))
	byDefault.SetTransparentConfig(&framework.TransparentConfig{AutoAuthPath: "auth/jwt/", DefaultAuthRole: "reader"})

	basic := newRoutedGateway(t, e.c, true)
	basic.roleOf = func(r *http.Request) string { user, _, _ := r.BasicAuth(); return user }
	basic.TokenExtractor = func(r *http.Request, _ bool) (string, string) { _, jwt, _ := r.BasicAuth(); return jwt, "" }
	e.gateway(e.ns, "gwb/", basic)

	signed := newRoutedGateway(t, e.c, false)
	signed.roleOf = func(r *http.Request) string {
		_, rest, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
		key, _, _ := strings.Cut(rest, "/")
		return key
	}
	signed.TokenExtractor = func(r *http.Request, _ bool) (string, string) { return r.Header.Get("X-Amz-Security-Token"), "" }
	e.gateway(e.ns, "gws/", signed)

	bearer := func(more ...string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + e.jwt}
		for i := 0; i < len(more); i += 2 {
			h[more[i]] = more[i+1]
		}
		return h
	}
	short := func(mount string, roleRoute bool) logical.GatewayPath {
		return logical.GatewayPath{Shape: logical.GatewayShapeShort, RoleRoute: roleRoute, Head: mount, Tail: "gateway/" + decoded}
	}
	role := logical.GatewayPath{Shape: logical.GatewayShapeRole, RoleRoute: true, Head: "gw/", Role: "reader", Tail: "gateway/" + decoded}

	for _, tc := range []struct {
		name, target string
		g            *routedGateway
		headers      map[string]string
		want         logical.GatewayPath
		rel          string // the routed path, escaped, after the mount
	}{
		{"the URL", "gw/role/reader/gateway/" + api, plain, bearer(), role, "role/reader/gateway/" + api},
		{"X-Warden-Role", "gw/gateway/" + api, plain, bearer("X-Warden-Role", "reader"), short("gw/", true), "gateway/" + api},
		{"X-Warden-Role over the URL's", "gw/role/other/gateway/" + api, plain, bearer("X-Warden-Role", "reader"), role, "role/reader/gateway/" + api},
		{"X-Warden-Provider and X-Warden-Role", api, plain, bearer("X-Warden-Provider", "gw", "X-Warden-Role", "reader"), role, "role/reader/gateway/" + api},
		{"X-Warden-Provider and default_role", api, byDefault, bearer("X-Warden-Provider", "gwd"), short("gwd/", true), "gateway/" + api},
		{"default_role", "gwd/gateway/" + api, byDefault, bearer(), short("gwd/", true), "gateway/" + api},
		{"the Basic username", "gwb/gateway/" + api, basic,
			map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("reader:"+e.jwt))}, short("gwb/", true), "gateway/" + api},
		{"the SigV4 access key", "gws/gateway/" + api, signed,
			map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=reader/20261225/us-east-1/s3/aws4_request", "X-Amz-Security-Token": e.jwt}, short("gws/", false), "gateway/" + api},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.audit.requests, tc.g.reached = nil, 0
			req, resp, err := e.send(http.MethodGet, tc.target, tc.headers)
			require.NoError(t, err)
			require.NoError(t, resp.Err)
			assert.Equal(t, tc.want, *req.GatewayPath())
			assert.Equal(t, "reader", req.RoleGrant().Role.Name)

			rel := strings.ReplaceAll(tc.rel, "%2F", "/")
			assert.Equal(t, 1, tc.g.reached)
			assert.Equal(t, rel, tc.g.path, "the path the handler gets")
			assert.Equal(t, "/v1/"+tc.want.Head+rel, tc.g.urlPath)
			assert.Equal(t, "/v1/"+tc.want.Head+tc.rel, tc.g.rawPath)
			assert.Equal(t, rel, req.AuditPath)
			e.audit.requestFor(t, rel)
		})
	}
}

// The path is read against the mount's own path, in a child namespace, on a
// mount of two segments, and whatever a write does to the mount point later.
func TestHandleRequest_GatewayPath_NestedMountInNamespace(t *testing.T) {
	e := newRoutedGatewayEnv(t, "team-a/")
	g := e.gateway(e.ns, "gw/gateway-prod/", newRoutedGateway(t, e.c, true))
	headers := map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "reader"}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for target, want := range map[string]logical.GatewayPath{
			"gateway/x":             {Shape: logical.GatewayShapeShort, RoleRoute: true, GatewayNamed: true, Head: "gw/gateway-prod/", Tail: "gateway/x"},
			"gateway":               {Shape: logical.GatewayShapeShort, RoleRoute: true, GatewayNamed: true, Head: "gw/gateway-prod/", Tail: "gateway"},
			"role/reader/gateway/x": {Shape: logical.GatewayShapeRole, RoleRoute: true, GatewayNamed: true, Head: "gw/gateway-prod/", Role: "reader", Tail: "gateway/x"},
			"role/reader/gateway":   {Shape: logical.GatewayShapeRole, RoleRoute: true, GatewayNamed: true, Head: "gw/gateway-prod/", Role: "reader", Tail: "gateway"},
		} {
			t.Run(method+" "+target, func(t *testing.T) {
				g.reached = 0
				req, resp, err := e.send(method, "team-a/gw/gateway-prod/"+target, headers)
				require.NoError(t, err)
				require.NoError(t, resp.Err)
				assert.Equal(t, want, *req.GatewayPath())
				assert.Equal(t, 1, g.reached)
				assert.Equal(t, target, g.path)
			})
		}
	}
}

// A streaming path the gateway routes do not route is recorded as no gateway
// path, and the backend answers it as before: a role path on a mount that
// routes none, too.
func TestHandleRequest_GatewayPath_Unrouted(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	routed := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
	// It streams role/<role>/other, so the router streams its role/* paths, and
	// it routes no gateway path with a role.
	shortOnly := newRoutedGateway(t, e.c, false)
	shortOnly.StreamingPaths = append(shortOnly.StreamingPaths, &framework.StreamingPath{Pattern: "role/[^/]+/other"})
	e.gateway(e.ns, "gwo/", shortOnly)

	for _, tc := range []struct {
		g      *routedGateway
		target string
	}{
		{routed, "gw/role/a/b/gateway/x"},
		{routed, "gw/role/reader/gateway-prod/x"},
		{shortOnly, "gwo/role/reader/gateway/x"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			req, resp, err := e.send(http.MethodGet, tc.target, map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "reader"})
			assert.True(t, req.Streamed)
			assert.Equal(t, logical.GatewayPath{Shape: logical.GatewayShapeOther}, *req.GatewayPath())
			assert.Zero(t, tc.g.reached)
			assert.True(t, err != nil || resp.Err != nil, "the backend routes no such path")
			assert.NotErrorIs(t, err, ErrInternalError)
		})
	}

	// The reading itself: the request's record, without the request path.
	for _, tc := range []struct {
		rel       string
		roleRoute bool
		want      logical.GatewayShape
	}{
		{"role/a/b/gateway/x", true, logical.GatewayShapeOther},
		{"role/reader/gateway-prod/x", true, logical.GatewayShapeOther},
		{"mcp", true, logical.GatewayShapeOther},
		{"role/reader/gateway/x", false, logical.GatewayShapeOther},
		{"role/reader/gateway/x", true, logical.GatewayShapeRole},
		{"role/gateway/gateway/x", true, logical.GatewayShapeRole},
		{"gateway/x", false, logical.GatewayShapeShort},
	} {
		req := &logical.Request{Path: "gw/" + tc.rel, MountPoint: "gw/"}
		entry := &MountEntry{Path: "gw/", NamespaceID: e.ns.ID, namespace: e.ns}
		require.NoError(t, readGatewayPath(e.ctx, req, entry, tc.roleRoute, false))
		assert.Equal(t, tc.want, req.GatewayPath().Shape, "%s, roleRoute %v", tc.rel, tc.roleRoute)
	}
}

// A path that does not start with its mount, and a mount that is gone, are
// internal errors: the path is never read as if it had no mount.
func TestReadGatewayPath_MountMismatch(t *testing.T) {
	entry := &MountEntry{Path: "gw/", NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace}
	for name, tc := range map[string]struct {
		mountPoint string
		entry      *MountEntry
	}{
		"another mount": {"other/", entry},
		"no mount":      {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			req := &logical.Request{Path: "gw/gateway/x", MountPoint: tc.mountPoint}
			require.ErrorIs(t, readGatewayPath(rootCtx(), req, tc.entry, true, false), ErrInternalError)
			assert.Equal(t, logical.GatewayShapeUnset, req.GatewayPath().Shape)
		})
	}
}

// Reading the path allocates nothing on either shape.
func TestReadGatewayPath_Allocations(t *testing.T) {
	ctx := rootCtx()
	entry := &MountEntry{Path: "gw/", NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace}
	for _, path := range []string{"gw/gateway/repos/acme/x", "gw/role/reader/gateway/repos/acme/x"} {
		req := &logical.Request{Path: path, MountPoint: "gw/", HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/"+path, nil)}
		require.NoError(t, readGatewayPath(ctx, req, entry, true, false))
		assert.Zero(t, testing.AllocsPerRun(1000, func() { _ = readGatewayPath(ctx, req, entry, true, false) }), path)
	}
}

func BenchmarkReadGatewayPath(b *testing.B) {
	ctx := rootCtx()
	entry := &MountEntry{Path: "gw/", NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace}
	for name, path := range map[string]string{"short": "gw/gateway/repos/acme/x", "role": "gw/role/reader/gateway/repos/acme/x"} {
		b.Run(name, func(b *testing.B) {
			req := &logical.Request{Path: path, MountPoint: "gw/", HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/"+path, nil)}
			b.ReportAllocs()
			for b.Loop() {
				_ = readGatewayPath(ctx, req, entry, true, false)
			}
		})
	}
}

func BenchmarkDoRouting(b *testing.B) {
	c := createTestCore(b)
	require.NoError(b, c.router.Mount("gw/", &mockUnauthPathBackend{}, &MountEntry{
		Path: "gw/", Type: "fake", Class: mountClassProvider, UUID: "gw-uuid", Accessor: "gw-acc",
		NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace,
	}, &mockBarrierView{prefix: "provider/gw-uuid/"}))
	ctx := rootCtx()
	for name, streamed := range map[string]bool{"streamed": true, "not streamed": false} {
		b.Run(name, func(b *testing.B) {
			req := &logical.Request{Streamed: streamed}
			b.ReportAllocs()
			for b.Loop() {
				req.Path = "gw/gateway/x"
				_, _ = c.doRouting(ctx, req)
			}
		})
	}
}

// X-Warden-Provider names a mount of the request's own namespace. One naming a
// mount of a child namespace is told how to name it, and is not authenticated;
// the same mount named through its namespace is served.
func TestHandleRequest_ProviderHeader_OtherNamespaceMount(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	child := &namespace.Namespace{Path: "gw-team/"}
	require.NoError(t, e.c.namespaceStore.SetNamespace(rootCtx(), child))
	g := e.gateway(child, "gh/", newRoutedGateway(t, e.c, true))

	for name, more := range map[string]string{"with a role": "reader", "with none": ""} {
		t.Run(name, func(t *testing.T) {
			h := map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Provider": "gw-team/gh"}
			if more != "" {
				h["X-Warden-Role"] = more
			}
			req, resp, err := e.send(http.MethodGet, "repos/acme/x", h)
			require.NoError(t, err)
			require.Error(t, resp.Err)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Contains(t, resp.Err.Error(), `"gw-team/"`)
			assert.Contains(t, resp.Err.Error(), "X-Warden-Namespace")
			assert.Zero(t, g.reached)
			assert.Nil(t, req.RoleGrant(), "refused before the credential is looked at")
			assert.Equal(t, logical.GatewayShapeUnset, req.GatewayPath().Shape)
		})
	}

	t.Run("named through its namespace", func(t *testing.T) {
		req, _, _ := e.send(http.MethodGet, "repos/acme/x", map[string]string{
			"Authorization": "Bearer " + e.jwt, "X-Warden-Namespace": "gw-team", "X-Warden-Provider": "gh", "X-Warden-Role": "reader",
		})
		assert.Equal(t, logical.GatewayPath{Shape: logical.GatewayShapeRole, RoleRoute: true, Head: "gh/", Role: "reader", Tail: "gateway/repos/acme/x"}, *req.GatewayPath())
	})
}

// The first segment "gateway" of the URL is the one routed: a URL with another
// before it is refused, whatever names the role and before the credential is
// looked at. One after it is part of the upstream's path.
func TestHandleRequest_GatewayPath_FirstGatewaySegment(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	g := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
	named := e.gateway(e.ns, "gateway/", newRoutedGateway(t, e.c, true))
	nested := e.gateway(e.ns, "acme/gateway/prod/", newRoutedGateway(t, e.c, true))

	for _, tc := range []struct {
		name, target, role, provider string
		g                            *routedGateway
	}{
		{"a role", "gw/role/gateway/gateway/x", "", "", g},
		{"a role, X-Warden-Role naming another", "gw/role/gateway/gateway/x", "reader", "", g},
		{"a role, no API path", "gw/role/gateway/gateway", "reader", "", g},
		{"a role, a trailing slash", "gw/role/gateway/gateway/", "reader", "", g},
		{"a role, the API path starting the same", "gw/role/gateway/gateway/gateway/x", "reader", "", g},
		{"a role in X-Warden-Role", "x", "gateway", "gw", g},
		{"a mount", "gateway/gateway/x", "reader", "", named},
		{"a mount, with a role", "gateway/role/reader/gateway/x", "", "", named},
		{"a mount, in X-Warden-Provider", "x", "reader", "gateway", named},
		{"a mount of several segments", "acme/gateway/prod/gateway/x", "reader", "", nested},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.g.reached = 0
			h := map[string]string{"Authorization": "Bearer " + e.jwt}
			if tc.role != "" {
				h["X-Warden-Role"] = tc.role
			}
			if tc.provider != "" {
				h["X-Warden-Provider"] = tc.provider
			}
			req, resp, err := e.send(http.MethodGet, tc.target, h)
			require.NoError(t, err)
			require.Error(t, resp.Err)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Contains(t, resp.Err.Error(), `a segment "gateway" before its gateway segment`)
			assert.Zero(t, tc.g.reached)
			assert.Nil(t, req.RoleGrant(), "refused before the credential is looked at")
			assert.Equal(t, logical.GatewayShapeUnset, req.GatewayPath().Shape)
		})
	}

	for target, tail := range map[string]string{
		"gw/gateway/":                          "gateway",
		"gw/gateway/x/":                        "gateway/x",
		"gw/gateway/gateway":                   "gateway/gateway",
		"gw/gateway/gateway/":                  "gateway/gateway",
		"gw/gateway/gateway/x":                 "gateway/gateway/x",
		"gw/gateway/role/gateway/gateway/x":    "gateway/role/gateway/gateway/x",
		"gw/role/reader/gateway/gateway/x":     "gateway/gateway/x",
		"gw/role/reader/gateway/a%2Fgateway/x": "gateway/a/gateway/x",
		"gw/role/gateway-bot/gateway/x":        "gateway/x",
	} {
		t.Run(target, func(t *testing.T) {
			g.reached = 0
			req, resp, err := e.send(http.MethodGet, target, map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "reader"})
			require.NoError(t, err)
			require.NoError(t, resp.Err)
			assert.Equal(t, 1, g.reached)
			assert.Equal(t, tail, req.GatewayPath().Tail)
		})
	}
}

// stored puts a capability policy into storage as the version before left it, and
// grants a role of the same name that carries it.
func (e *routedGatewayEnv) stored(name, rules string) {
	e.t.Helper()
	putRawPolicy(e.t, e.c, e.ns, name, PolicyTypeCBP, rules)
	grantRole(e.t, e.c, e.ctx, testGrant{Role: name, Policies: []string{name}, Spec: "spec", Mount: "auth/jwt/"})
}

// written writes a capability policy, and grants a role of the same name that
// carries it.
func (e *routedGatewayEnv) written(name, rules string) {
	e.t.Helper()
	p, err := ParseCBPPolicy(e.ns, rules)
	require.NoError(e.t, err)
	p.Name, p.Type = name, PolicyTypeCBP
	require.NoError(e.t, e.c.policyStore.SetPolicy(e.ctx, p, nil))
	grantRole(e.t, e.c, e.ctx, testGrant{Role: name, Policies: []string{name}, Spec: "spec", Mount: "auth/jwt/"})
}

// onRolePath reports whether a request carrying the policy is judged on its role
// path too, as the store hands the policy out.
func (e *routedGatewayEnv) onRolePath(name string) bool {
	e.t.Helper()
	cbp, err := e.c.policyStore.CBP(e.ctx, map[string][]string{e.ns.ID: {name}})
	require.NoError(e.t, err)
	return cbp.rolePaths
}

// ask sends a request with the env's JWT, and role in X-Warden-Role unless it is
// "". It reports whether g's handler got it, and what was audited; a request that
// does not get there is refused with 403.
func (e *routedGatewayEnv) ask(g *routedGateway, method, target, role string) (bool, *audit.LogEntry) {
	e.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + e.jwt}
	if role != "" {
		h["X-Warden-Role"] = role
	}
	return e.askWith(g, method, target, h)
}

func (e *routedGatewayEnv) askWith(g *routedGateway, method, target string, headers map[string]string) (bool, *audit.LogEntry) {
	e.t.Helper()
	g.reached, e.audit.requests = 0, nil
	_, resp, _ := e.send(method, target, headers)
	require.NotNil(e.t, resp)
	if g.reached == 0 {
		assert.Equal(e.t, http.StatusForbidden, resp.StatusCode, "%s %s", method, target)
	}
	// An implicit login, when the request causes one, is audited before it.
	require.NotEmpty(e.t, e.audit.requests, "%s %s", method, target)
	return g.reached == 1, e.audit.requests[len(e.audit.requests)-1]
}

// A deny refuses a gateway request whatever names its role, in the form it was
// written in and under a policy of either version; what it does not cover is
// forwarded. The audit entry says when the role path decided.
func TestHandleRequest_GatewayPolicy_DenyOnEveryRoleSource(t *testing.T) {
	const all = `{ capabilities = ["create", "read", "update"] }`
	const deny = `{ capabilities = ["deny"] }`
	const byRole = audit.PolicyPathFormRole
	for _, tc := range []struct {
		name, rules string
		written     bool
		onRolePath  bool
		// The audited policy_path_form of the refusal and of the allow.
		denyForm, allowForm string
	}{
		{"stored, a deny on the role path", `
path "+/gateway*" ` + all + `
path "+/role/+/gateway*" ` + all + `
path "+/role/+/gateway/repos/acme/secret/*" ` + deny, false, true, byRole, ""},
		{"stored, a deny on the short path", `
path "+/gateway*" ` + all + `
path "+/role/+/gateway*" ` + all + `
path "+/gateway/repos/acme/secret/*" ` + deny, false, true, "", ""},
		{"stored, a deny that names the role", `
path "+/gateway*" ` + all + `
path "+/role/deploy/gateway/repos/acme/secret/*" ` + deny, false, true, byRole, ""},
		{"stored, a conditional deny under a grant on the role path", `
path "+/role/+/gateway*" ` + all + `
path "+/gateway/repos/acme/secret/*" {
  capabilities = ["deny"]
  condition    = "agent.role == 'deploy'"
}`, false, true, "", byRole},
		{"stored, the short form", `
path "+/gateway*" ` + all + `
path "+/gateway/repos/acme/secret/*" ` + deny, false, false, "", ""},
		{"written, the short form", `
path "+/gateway*" ` + all + `
path "+/gateway/repos/acme/secret/*" ` + deny, true, false, "", ""},
		{"written, a condition on a wide deny", `
path "gw*" ` + all + `
path "gw*" {
  capabilities = ["deny"]
  condition    = "request.path.contains('/gateway/repos/acme/secret/')"
}`, true, false, "", ""},
		{"written, a condition that names the role", `
path "gw*" ` + all + `
path "*" {
  capabilities = ["deny"]
  condition    = "request.path.contains('/deploy/gateway/repos/acme/secret/')"
}`, true, true, byRole, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRoutedGatewayEnv(t, "")
			if tc.written {
				e.written("deploy", tc.rules)
			} else {
				e.stored("deploy", tc.rules)
			}

			plain := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
			byDefault := e.gateway(e.ns, "gwd/", newRoutedGateway(t, e.c, true))
			byDefault.SetTransparentConfig(&framework.TransparentConfig{AutoAuthPath: "auth/jwt/", DefaultAuthRole: "deploy"})
			basic := newRoutedGateway(t, e.c, true)
			basic.roleOf = func(r *http.Request) string { user, _, _ := r.BasicAuth(); return user }
			basic.TokenExtractor = func(r *http.Request, _ bool) (string, string) { _, jwt, _ := r.BasicAuth(); return jwt, "" }
			e.gateway(e.ns, "gwb/", basic)

			bearer := map[string]string{"Authorization": "Bearer " + e.jwt}
			header := map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "deploy"}
			provider := map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "deploy", "X-Warden-Provider": "gw"}
			git := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("deploy:"+e.jwt))}

			// Asked again once the policy is read back from storage.
			for _, from := range []string{"cache", "storage"} {
				if from == "storage" {
					e.c.policyStore.tokenPoliciesLRU.Purge()
				}
				assert.Equal(t, tc.onRolePath, e.onRolePath("deploy"), from)
				for _, source := range []struct {
					name    string
					g       *routedGateway
					prefix  string
					headers map[string]string
				}{
					{"the URL", plain, "gw/role/deploy/gateway/", bearer},
					{"X-Warden-Role", plain, "gw/gateway/", header},
					{"X-Warden-Role over the URL's", plain, "gw/role/other/gateway/", header},
					{"X-Warden-Provider", plain, "", provider},
					{"default_role", byDefault, "gwd/gateway/", bearer},
					{"the URL, over default_role", byDefault, "gwd/role/deploy/gateway/", bearer},
					{"the Basic username", basic, "gwb/gateway/", git},
				} {
					for _, method := range []string{http.MethodGet, http.MethodPost} {
						at := from + ", " + source.name + ", " + method
						reached, entry := e.askWith(source.g, method, source.prefix+"repos/acme/secret/x", source.headers)
						assert.False(t, reached, at)
						require.NotNil(t, entry.Auth, at)
						require.NotNil(t, entry.Auth.PolicyResults, at)
						assert.Equal(t, "deploy", entry.Auth.PolicyResults.DenyingPolicy, at)
						assert.Equal(t, tc.denyForm, entry.Auth.PolicyResults.PolicyPathForm, at)

						reached, entry = e.askWith(source.g, method, source.prefix+"repos/acme/widgets/x", source.headers)
						assert.True(t, reached, at)
						assert.Equal(t, tc.allowForm, entry.Auth.PolicyResults.PolicyPathForm, at)
						assert.Equal(t, []string{"deploy"}, entry.Auth.PolicyResults.GrantingPolicies, at)
					}
				}
			}
		})
	}
}

// A policy stored in the role form keeps granting, now on the short URL too and
// under the role granted alone. Written again in the short form, it is judged on
// the short path only.
func TestHandleRequest_GatewayPolicy_StoredRoleForm(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	g := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
	const rules = `
path "gw/role/+/gateway*" { capabilities = ["read"] }
path "gw/role/writer/gateway" { capabilities = ["read", "update"] }
path "gw/role/writer/gateway/releases*" { capabilities = ["read", "update"] }`
	e.stored("old", rules)
	grantRole(t, e.c, e.ctx, testGrant{Role: "writer", Policies: []string{"old"}, Spec: "spec", Mount: "auth/jwt/"})
	require.True(t, e.onRolePath("old"))

	for _, tc := range []struct {
		method, target, role string
		want                 bool
	}{
		{http.MethodGet, "gw/role/old/gateway/x", "", true},
		{http.MethodGet, "gw/gateway/x", "old", true},
		{http.MethodPost, "gw/role/writer/gateway/releases", "", true},
		{http.MethodPost, "gw/gateway/releases", "writer", true},
		{http.MethodPost, "gw/role/old/gateway/releases", "", false},
		{http.MethodPost, "gw/gateway/releases", "old", false},
		// The URL's role is not the one granted.
		{http.MethodPost, "gw/role/writer/gateway/releases", "old", false},
		{http.MethodPost, "gw/role/old/gateway/releases", "writer", true},
		// Nor is it with no API path, where the header doesn't rewrite the URL.
		{http.MethodPost, "gw/role/writer/gateway", "old", false},
		{http.MethodPost, "gw/role/old/gateway", "writer", true},
	} {
		reached, _ := e.ask(g, tc.method, tc.target, tc.role)
		assert.Equal(t, tc.want, reached, "%s %s as %q", tc.method, tc.target, tc.role)
	}

	p, err := ParseCBPPolicy(e.ns, `path "gw/gateway*" { capabilities = ["read"] }`)
	require.NoError(t, err)
	p.Name, p.Type = "old", PolicyTypeCBP
	require.NoError(t, e.c.policyStore.SetPolicy(e.ctx, p, nil))
	assert.False(t, e.onRolePath("old"))
	for target, role := range map[string]string{"gw/role/old/gateway/x": "", "gw/gateway/x": "old"} {
		reached, _ := e.ask(g, http.MethodGet, target, role)
		assert.True(t, reached, target)
	}
}

// A stanza that takes in both forms decides as it did under a stored policy, and
// on the short path alone once the policy is written again: there the narrower
// stanza beside it wins, whatever the URL.
func TestHandleRequest_GatewayPolicy_WideStanza(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	g := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
	const rules = `
path "gw/*" { capabilities = ["read", "update"] }
path "gw/gateway/repos/*" { capabilities = ["read"] }`
	e.stored("stored", rules)
	e.written("written", rules)
	for role, want := range map[string]bool{"stored": true, "written": false} {
		assert.Equal(t, want, e.onRolePath(role), role)
		for target, header := range map[string]string{"gw/role/" + role + "/gateway/repos/x": "", "gw/gateway/repos/x": role} {
			reached, _ := e.ask(g, http.MethodPost, target, header)
			assert.Equal(t, want, reached, "POST %s", target)
			reached, _ = e.ask(g, http.MethodGet, target, header)
			assert.True(t, reached, "GET %s", target)
		}
	}
}

// On a mount that routes no role path, a stanza for role paths decides nothing.
func TestHandleRequest_GatewayPolicy_NoRoleRoute(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	g := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, false))
	e.stored("shared", `
path "gw/gateway*" { capabilities = ["read"] }
path "+/role/+/gateway*" { capabilities = ["read", "update"] }
path "+/role/+/gateway/x" { capabilities = ["deny"] }`)
	reached, _ := e.ask(g, http.MethodGet, "gw/gateway/x", "shared")
	assert.True(t, reached)
	reached, _ = e.ask(g, http.MethodPost, "gw/gateway/x", "shared")
	assert.False(t, reached)
}

// In a child namespace, on a mount of two segments, for a write too, which moves
// the mount point of the request. On a mount named after the gateway, a stanza's
// text can't tell the mount's segment from the gateway's: its requests are
// judged on both paths whatever the policy looks to need.
func TestHandleRequest_GatewayPolicy_NestedMountInNamespace(t *testing.T) {
	for _, tc := range []struct {
		mount, deny string
		onRolePath  bool
	}{
		{"gw/prod/", `path "gw/prod/role/+/gateway/secret/*" { capabilities = ["deny"] }`, true},
		{"gw/gateway-prod/", `path "gw/gateway*" {
  capabilities = ["deny"]
  condition    = "request.path.contains('/role/deploy/gateway/secret/')"
}`, false},
	} {
		mount := tc.mount
		t.Run(mount, func(t *testing.T) {
			e := newRoutedGatewayEnv(t, "team-a/")
			g := e.gateway(e.ns, mount, newRoutedGateway(t, e.c, true))
			e.stored("deploy", `
path "`+mount+`gateway*" { capabilities = ["read", "update"] }
`+tc.deny)
			assert.Equal(t, tc.onRolePath, e.onRolePath("deploy"))
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				for _, url := range []string{"gateway/", "role/deploy/gateway/"} {
					reached, entry := e.ask(g, method, "team-a/"+mount+url+"secret/x", "deploy")
					assert.False(t, reached, "%s %s", method, url)
					assert.Equal(t, "deploy", entry.Auth.PolicyResults.DenyingPolicy)
					reached, _ = e.ask(g, method, "team-a/"+mount+url+"pub/x", "deploy")
					assert.True(t, reached, "%s %s", method, url)
				}
			}
		})
	}
}

// A condition reads the path its stanza is judged on, and that is the path the
// audit shows it was given. The entry's own path stays the one sent.
func TestHandleRequest_GatewayPolicy_ConditionPath(t *testing.T) {
	e := newRoutedGatewayEnv(t, "")
	g := e.gateway(e.ns, "gw/", newRoutedGateway(t, e.c, true))
	e.stored("deploy", `
path "gw/role/+/gateway/repos/*" {
  capabilities = ["read"]
  condition    = "request.path.startsWith('gw/role/deploy/gateway/repos/')"
}
path "gw/gateway/short/*" {
  capabilities = ["read"]
  condition    = "request.path.startsWith('gw/gateway/short/')"
}
path "gw/*" {
  capabilities = ["deny"]
  condition    = "request.path.startsWith('gw/role/deploy/gateway/repos/admin/')"
}
path "gw/*" {
  capabilities = ["deny"]
  condition    = "request.path.contains('/gateway/repos/secret/')"
}`)
	for _, tc := range []struct {
		api, input string
		want       bool
	}{
		{"repos/x", "gw/role/deploy/gateway/repos/x", true},
		{"short/x", "gw/gateway/short/x", true},
		{"repos/admin/x", "gw/role/deploy/gateway/repos/admin/x", false},
		{"repos/secret/x", "gw/gateway/repos/secret/x", false},
	} {
		for _, url := range []string{"gateway/", "role/deploy/gateway/"} {
			reached, entry := e.ask(g, http.MethodGet, "gw/"+url+tc.api, "deploy")
			assert.Equal(t, tc.want, reached, "%s%s", url, tc.api)
			assert.Equal(t, url+tc.api, entry.Request.Path)
			require.NotNil(t, entry.Auth.PolicyResults.Condition, "%s%s", url, tc.api)
			assert.Equal(t, tc.input, entry.Auth.PolicyResults.Condition.Inputs["request.path"], "%s%s", url, tc.api)
		}
	}
}

// TestApplyRoleHeader covers the role-segment rewrite used in path-routing
// mode when X-Warden-Role is set.
func TestApplyRoleHeader(t *testing.T) {
	cases := []struct {
		name string
		path string
		role string
		want string
	}{
		{"rewrites mount-level role segment", "vault/role/old/gateway/v1/secret", "new", "vault/role/new/gateway/v1/secret"},
		{"multi-segment mount path", "gitlab/prod/role/old/gateway/api/v4/projects", "new", "gitlab/prod/role/new/gateway/api/v4/projects"},
		{"no role segment is a no-op", "vault/gateway/v1/secret", "new", "vault/gateway/v1/secret"},
		{"empty role is a no-op", "vault/role/old/gateway/v1/secret", "", "vault/role/old/gateway/v1/secret"},
		{"only the leftmost segment is rewritten", "vault/role/old/gateway/role/embedded/gateway/api", "new", "vault/role/new/gateway/role/embedded/gateway/api"},
		{"role without /gateway/ suffix is a no-op", "vault/role/whatever/other", "new", "vault/role/whatever/other"},
		// "role/a/gateway/" inside the mount name "myrole/a" is not a role
		// segment: rewriting it would send the request to mount "myrole/new".
		{"a mount name ending in role is not a role segment", "myrole/a/gateway/v1/secret", "new", "myrole/a/gateway/v1/secret"},
		{"a role segment after such a mount is", "myrole/a/role/old/gateway/v1/secret", "new", "myrole/a/role/new/gateway/v1/secret"},
		{"a role segment at the start", "role/old/gateway/v1/secret", "new", "role/new/gateway/v1/secret"},
		// With no role segment, the first gateway is the mount's; a
		// role/x/gateway/ after it is the upstream's API path, not Warden's.
		{"a role segment inside the API path is left alone", "vault/gateway/v1/auth/role/old/gateway/x", "new", "vault/gateway/v1/auth/role/old/gateway/x"},
		{"a gateway with nothing after it is left alone", "vault/role/old/gateway", "new", "vault/role/old/gateway"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := applyRoleHeader(tc.path, tc.role)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestSetRoutedPath: a routing header rewrites what comes before the gateway
// segment and keeps the client's escaping of what follows it, so an upstream
// that reads "%2F" inside an identifier still receives it. RawPath is always
// a valid encoding of Path, or empty.
func TestSetRoutedPath(t *testing.T) {
	cases := []struct {
		name, sent, routed, wantRaw string
	}{
		{"role header keeps %2F", "/v1/gitlab/role/a/gateway/api/v4/projects/team%2Fproject", "/v1/gitlab/role/b/gateway/api/v4/projects/team/project", "/v1/gitlab/role/b/gateway/api/v4/projects/team%2Fproject"},
		{"lower-case escape kept as sent", "/v1/gitlab/role/a/gateway/api/v4/projects/team%2fproject", "/v1/gitlab/role/b/gateway/api/v4/projects/team/project", "/v1/gitlab/role/b/gateway/api/v4/projects/team%2fproject"},
		{"provider header keeps %2F", "/v1/api/v4/projects/team%2Fproject", "/v1/gitlab/gateway/api/v4/projects/team/project", "/v1/gitlab/gateway/api/v4/projects/team%2Fproject"},
		{"no escape leaves RawPath empty", "/v1/gitlab/role/a/gateway/api/v4/user", "/v1/gitlab/role/b/gateway/api/v4/user", ""},
		{"a tail that does not line up is not kept", "/v1/gitlab/role/a/gateway/api/v4/projects/team%2Fproject", "/v1/gitlab/role/b/gateway/api/v4/other", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.ParseRequestURI(tc.sent)
			require.NoError(t, err)
			setRoutedPath(u, tc.routed)
			assert.Equal(t, tc.routed, u.Path)
			assert.Equal(t, tc.wantRaw, u.RawPath)
			if tc.wantRaw != "" {
				assert.Equal(t, tc.wantRaw, u.EscapedPath(), "RawPath must be a valid encoding of Path")
			}
		})
	}
}

// TestHandleRequest_RoleHeaderMustBeARoleName: X-Warden-Role is spliced into
// the path policies are matched against, after the HTTP layer checked that
// path, so a value that adds or walks a segment is refused in both routing
// modes before anything is rewritten.
func TestHandleRequest_RoleHeaderMustBeARoleName(t *testing.T) {
	core := createTestCore(t)

	for _, role := range []string{"..", ".", "a/b", "../../other", "-x"} {
		for _, provider := range []string{"", "somemount"} {
			path := "somemount/role/old-role/gateway/v1/secret"
			target := "/v1/" + path
			if provider != "" {
				path, target = "v1/secret", "/v1/v1/secret"
			}
			httpReq := httptest.NewRequest(http.MethodGet, target, nil)
			httpReq.Header.Set("X-Warden-Role", role)
			if provider != "" {
				httpReq.Header.Set("X-Warden-Provider", provider)
			}
			req := &logical.Request{Path: path, Operation: logical.ReadOperation, HTTPRequest: httpReq}

			resp, err := core.HandleRequest(context.Background(), req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "role %q, provider %q", role, provider)
			require.Error(t, resp.Err)
			assert.Contains(t, resp.Err.Error(), "invalid X-Warden-Role", "role %q, provider %q", role, provider)
			assert.Equal(t, path, req.Path, "nothing is rewritten for role %q", role)
		}
	}
}

// TestHandleRequest_RoleHeaderRewritesPath verifies that in path-routing
// mode (no X-Warden-Provider), an X-Warden-Role header rewrites the role
// segment of req.Path AND the underlying HTTPRequest.URL.Path so the
// streaming backend's path-based role parser sees the same role the auth
// resolver chooses.
func TestHandleRequest_RoleHeaderRewritesPath(t *testing.T) {
	core := createTestCore(t)

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/somemount/role/old-role/gateway/v1/secret/data/foo", nil)
	httpReq.Header.Set("X-Warden-Role", "new-role")

	req := &logical.Request{
		Path:        "somemount/role/old-role/gateway/v1/secret/data/foo",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	// We only care that the path rewrite occurred; the mount doesn't exist so
	// the request lands on the 404 path, but req.Path / URL.Path are mutated
	// before the lookup.
	_, _ = core.HandleRequest(context.Background(), req)

	assert.Equal(t, "somemount/role/new-role/gateway/v1/secret/data/foo", req.Path,
		"req.Path should carry the header role after rewrite")
	assert.Equal(t, "/v1/somemount/role/new-role/gateway/v1/secret/data/foo", req.HTTPRequest.URL.Path,
		"HTTPRequest.URL.Path should be realigned with req.Path")
}

// A Bedrock inference profile ARN carries an escaped '/'. Under X-Warden-Role
// the rewritten URL keeps the client's escaping of the API path, so the
// provider still forwards the ARN as one segment.
func TestHandleRequest_RoleHeaderKeepsEscapedARN(t *testing.T) {
	core := createTestCore(t)

	const arn = "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.amazon.nova-lite-v1%3A0/converse"
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/somemount/role/old-role/gateway"+arn, nil)
	httpReq.Header.Set("X-Warden-Role", "new-role")
	req := &logical.Request{
		Path:        strings.TrimPrefix(httpReq.URL.Path, "/v1/"),
		Operation:   logical.UpdateOperation,
		HTTPRequest: httpReq,
	}

	_, _ = core.HandleRequest(context.Background(), req)

	const decoded = "/model/arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.amazon.nova-lite-v1:0/converse"
	assert.Equal(t, "somemount/role/new-role/gateway"+decoded, req.Path)
	assert.Equal(t, "/v1/somemount/role/new-role/gateway"+decoded, req.HTTPRequest.URL.Path)
	assert.Equal(t, "/v1/somemount/role/new-role/gateway"+arn, req.HTTPRequest.URL.EscapedPath())
}

// TestHandleRequest_RoleHeader_NoOpWhenPathHasNoRoleSegment confirms that
// the rewrite is idempotent: when the URL has no role/<x>/gateway/ segment,
// req.Path and URL.Path are left untouched and the header role flows
// through the auth resolver instead.
func TestHandleRequest_RoleHeader_NoOpWhenPathHasNoRoleSegment(t *testing.T) {
	core := createTestCore(t)

	httpReq := httptest.NewRequest(http.MethodGet, "/v1/somemount/gateway/v1/secret/data/foo", nil)
	httpReq.Header.Set("X-Warden-Role", "new-role")

	req := &logical.Request{
		Path:        "somemount/gateway/v1/secret/data/foo",
		Operation:   logical.ReadOperation,
		HTTPRequest: httpReq,
	}

	_, _ = core.HandleRequest(context.Background(), req)

	assert.Equal(t, "somemount/gateway/v1/secret/data/foo", req.Path,
		"req.Path should be unchanged when there is no role segment to rewrite")
	assert.Equal(t, "/v1/somemount/gateway/v1/secret/data/foo", req.HTTPRequest.URL.Path,
		"URL.Path should be unchanged when there is no role segment to rewrite")
}

// TestParseRequestBody tests the parseRequestBody function
func TestParseRequestBody(t *testing.T) {
	core := createTestCore(t)

	t.Run("nil HTTPRequest", func(t *testing.T) {
		req := &logical.Request{}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Nil(t, req.Data)
	})

	t.Run("query params only", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/test?foo=bar&baz=qux", nil)
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "bar", req.Data["foo"])
		assert.Equal(t, "qux", req.Data["baz"])
	})

	t.Run("multiple values for same param", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/test?tags=a&tags=b&tags=c", nil)
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		tags, ok := req.Data["tags"].([]string)
		require.True(t, ok)
		assert.Equal(t, []string{"a", "b", "c"}, tags)
	})

	t.Run("GET request ignores body", func(t *testing.T) {
		body := `{"should": "be ignored"}`
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/test?query=value", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "value", req.Data["query"])
		assert.Nil(t, req.Data["should"])
	})

	t.Run("DELETE request ignores body", func(t *testing.T) {
		body := `{"should": "be ignored"}`
		httpReq := httptest.NewRequest(http.MethodDelete, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Nil(t, req.Data["should"])
	})

	t.Run("POST request parses JSON body", func(t *testing.T) {
		body := `{"name": "test", "value": 123}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "test", req.Data["name"])
		assert.Equal(t, float64(123), req.Data["value"])
	})

	t.Run("PUT request parses JSON body", func(t *testing.T) {
		body := `{"key": "updated"}`
		httpReq := httptest.NewRequest(http.MethodPut, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "updated", req.Data["key"])
	})

	t.Run("body overwrites query params", func(t *testing.T) {
		body := `{"name": "from-body"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test?name=from-query", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "from-body", req.Data["name"])
	})

	t.Run("empty body is OK", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(""))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
	})

	t.Run("form-urlencoded content type is parsed", func(t *testing.T) {
		body := `name=test&value=123`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "test", req.Data["name"])
		assert.Equal(t, "123", req.Data["value"])
	})

	t.Run("form-urlencoded multi-value fields", func(t *testing.T) {
		body := `tag=a&tag=b&tag=c`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		tags, ok := req.Data["tag"].([]string)
		require.True(t, ok)
		assert.Equal(t, []string{"a", "b", "c"}, tags)
	})

	t.Run("form-urlencoded body is restored after parsing", func(t *testing.T) {
		body := `key=value`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		restoredBody, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, body, string(restoredBody))
	})

	t.Run("form-urlencoded overwrites query params", func(t *testing.T) {
		body := `name=from-body`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test?name=from-query", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		assert.Equal(t, "from-body", req.Data["name"])
	})

	// curl -d sends JSON labelled a form. An upstream reads such a body by its
	// own rules, so a forwarded request must label it; Warden reads it as JSON.
	t.Run("forwarded request refuses JSON labelled a form", func(t *testing.T) {
		for _, tc := range []struct{ name, body string }{
			{"an object", `{"model": "x"}`},
			{"an array after JSON whitespace", "\r\n \t[{\"a\": 1}]"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpReq := httptest.NewRequest(http.MethodPost, "/v1/rest/gateway/chat", strings.NewReader(tc.body))
				httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				err := core.parseRequestBodyLimit(&logical.Request{HTTPRequest: httpReq}, maxRequestBodySize, true)
				require.ErrorIs(t, err, errFormBodyIsJSON)
			})
		}
	})

	t.Run("forwarded request reads a form whose values hold braces", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/rest/gateway/chat", strings.NewReader(`a={x}&b=[y]`))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{HTTPRequest: httpReq}
		require.NoError(t, core.parseRequestBodyLimit(req, maxRequestBodySize, true))
		assert.Equal(t, "{x}", req.Data["a"])
		assert.Equal(t, "[y]", req.Data["b"])
	})

	t.Run("request to Warden itself reads JSON labelled a form as JSON", func(t *testing.T) {
		body := `{"type": "file", "config": {"file_path": "/x"}}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/sys/audit/file?page=2", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{HTTPRequest: httpReq}
		require.NoError(t, core.parseRequestBody(req))
		assert.Equal(t, map[string]any{
			"page":   "2",
			"type":   "file",
			"config": map[string]any{"file_path": "/x"},
		}, req.Data)
		restored, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, body, string(restored))
	})

	t.Run("request to Warden itself refuses JSON labelled a form that it can't read", func(t *testing.T) {
		for _, tc := range []struct{ name, body, msg string }{
			{"invalid JSON", `{oops`, "request body is not valid JSON"},
			{"a repeated key", `{"a": 1, "a": 2}`, "request body repeats a key"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpReq := httptest.NewRequest(http.MethodPost, "/v1/sys/audit/file", strings.NewReader(tc.body))
				httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				err := core.parseRequestBody(&logical.Request{HTTPRequest: httpReq})
				require.Error(t, err)
				assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
				assert.Equal(t, tc.msg, err.Error())
			})
		}
	})

	// A forwarded request is read by policy and by the upstream, which may not
	// agree on which spelling of a field wins: there it may have only one.
	t.Run("forwarded request refuses a field in its URL and its body", func(t *testing.T) {
		for _, tc := range []struct{ contentType, body string }{
			{"application/json", `{"query": "from-body"}`},
			{"application/x-www-form-urlencoded", `query=from-body`},
		} {
			httpReq := httptest.NewRequest(http.MethodPost, "/v1/gitlab/gateway/api/graphql?query=from-url", strings.NewReader(tc.body))
			httpReq.Header.Set("Content-Type", tc.contentType)
			err := core.parseRequestBodyLimit(&logical.Request{HTTPRequest: httpReq}, maxRequestBodySize, true)
			require.ErrorIs(t, err, errFieldInURLAndBody, tc.contentType)
		}
	})

	t.Run("forwarded request keeps different fields from its URL and its body", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/gitlab/gateway/api/graphql?page=2", strings.NewReader(`{"query": "from-body"}`))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{HTTPRequest: httpReq}
		require.NoError(t, core.parseRequestBodyLimit(req, maxRequestBodySize, true))
		assert.Equal(t, "2", req.Data["page"])
		assert.Equal(t, "from-body", req.Data["query"])
	})

	// A forwarded request's query string reaches the upstream as received, so
	// Go must read all of it.
	t.Run("forwarded request refuses a query string Go can't read in full", func(t *testing.T) {
		for _, tc := range []struct{ name, method, query string }{
			{"a semicolon", http.MethodPost, "x=1;channel=a"},
			{"a bad escape, on a read", http.MethodGet, "channel=%zz"},
			{"over the parameter cap", http.MethodPost, strings.Repeat("a=1&", 10000) + "channel=a"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpReq := httptest.NewRequest(tc.method, "/v1/slack/gateway/chat.postMessage?"+tc.query, strings.NewReader(`{"text": "hi"}`))
				httpReq.Header.Set("Content-Type", "application/json")
				err := core.parseRequestBodyLimit(&logical.Request{HTTPRequest: httpReq}, maxRequestBodySize, true)
				require.ErrorIs(t, err, errQueryNotRead)
			})
		}
	})

	t.Run("forwarded request reads an escaped semicolon as part of a value", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/slack/gateway/conversations.history?channel=a%3Bb", nil)
		req := &logical.Request{HTTPRequest: httpReq}
		require.NoError(t, core.parseRequestBodyLimit(req, maxRequestBodySize, true))
		assert.Equal(t, "a;b", req.Data["channel"])
	})

	// An upstream may nest a query's or a form's fields by the brackets in their
	// names, where req.Data keeps the names as sent.
	forward := func(method, query, contentType, body string) (*logical.Request, error) {
		httpReq := httptest.NewRequest(method, "/v1/gitlab/gateway/api/v4/projects?"+query, strings.NewReader(body))
		if contentType != "" {
			httpReq.Header.Set("Content-Type", contentType)
		}
		req := &logical.Request{HTTPRequest: httpReq}
		return req, core.parseRequestBodyLimit(req, maxRequestBodySize, true)
	}
	const formType = "application/x-www-form-urlencoded"
	badNames := map[string]string{
		"a leading space":            "a=1& name=x",
		"an escaped leading space":   "%20name=x",
		"a bracket first":            "a=1&[name]=x",
		"a closing bracket alone":    "name]=x",
		"an open bracket at the end": "name[=x",
		"an open bracket":            "name[a=x",
		"text after a bracket":       "name[a]b=x",
		"a bracket closed twice":     "name[a]]=x",
		"a bracket in a bracket":     "name[[a]]=x",
		"a list in a list":           "name[][]=x",
		"too many keys":              "name" + strings.Repeat("[a]", maxFieldNesting+1) + "=x",
	}

	t.Run("forwarded request refuses a field name that isn't plain", func(t *testing.T) {
		for name, fields := range badNames {
			t.Run(name, func(t *testing.T) {
				_, err := forward(http.MethodPost, "", formType, fields)
				require.ErrorIs(t, err, errFieldName, "in a form")
				// net/http reads no unescaped space in a request line.
				fields = strings.ReplaceAll(fields, " ", "%20")
				_, err = forward(http.MethodPost, fields, "application/json", `{"b": 1}`)
				require.ErrorIs(t, err, errFieldName, "in the URL of a write")
				_, err = forward(http.MethodGet, fields, "", "")
				require.ErrorIs(t, err, errFieldName, "in the URL of a read")
			})
		}
		assert.Contains(t, errFieldName.Error(), fmt.Sprintf("at most %d keys", maxFieldNesting))
	})

	t.Run("forwarded request refuses a field sent as a value and with keys", func(t *testing.T) {
		for _, fields := range []string{
			"labels[]=a&labels=b",
			"labels=b&labels[]=a",
			"data[a]=1&data=2",
			"data[a][b]=1&data[a]=2",
			"data[a][b][c]=1&data[a]=2",
		} {
			_, err := forward(http.MethodPost, "", formType, fields)
			require.ErrorIs(t, err, errFieldTwice, fields)
			_, err = forward(http.MethodGet, fields, "", "")
			require.ErrorIs(t, err, errFieldTwice, fields)
		}
	})

	t.Run("forwarded request refuses keys of one field in its URL and its body", func(t *testing.T) {
		for _, tc := range []struct{ query, contentType, body string }{
			{"data[a]=1", "application/json", `{"data": {"a": 2}}`},
			{"data[a]=1", formType, "data[b]=2"},
			{"data[a]=1", formType, "data=2"},
			{"data=1", formType, "data[b]=2"},
		} {
			_, err := forward(http.MethodPost, tc.query, tc.contentType, tc.body)
			require.ErrorIs(t, err, errFieldInURLAndBody, "%s with %s", tc.query, tc.body)
		}
	})

	t.Run("forwarded request reads plain nested names", func(t *testing.T) {
		deepest := "deep" + strings.Repeat("[a]", maxFieldNesting)
		req, err := forward(http.MethodPost, "page[size]=5&match[]=m&filter[workspace][name]=w", formType,
			"labels[]=a&labels[]=b&variables[][key]=k&position[new_line]=3&first name=n&"+deepest+"=d")
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"page[size]":              "5",
			"match[]":                 "m",
			"filter[workspace][name]": "w",
			"labels[]":                []string{"a", "b"},
			"variables[][key]":        "k",
			"position[new_line]":      "3",
			"first name":              "n",
			deepest:                   "d",
		}, req.Data)

		req, err = forward(http.MethodPost, "page[size]=5", "application/json", `{"data": {"a": 1}, "[x]": 2}`)
		require.NoError(t, err, "a JSON key is taken as written")
		assert.Equal(t, map[string]any{"page[size]": "5", "data": map[string]any{"a": 1.0}, "[x]": 2.0}, req.Data)
	})

	t.Run("request to Warden itself keeps its field names as sent", func(t *testing.T) {
		for name, fields := range badNames {
			httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(fields))
			httpReq.Header.Set("Content-Type", formType)
			require.NoError(t, core.parseRequestBody(&logical.Request{HTTPRequest: httpReq}), name)
		}
	})

	t.Run("checking field names allocates nothing", func(t *testing.T) {
		req := &logical.Request{}
		fields := url.Values{"page": {"2"}, "filter[workspace][name]": {"w"}, "labels[]": {"a"}}
		assert.Zero(t, testing.AllocsPerRun(1000, func() { _ = core.checkFieldNames(req, fields) }))
	})

	t.Run("request to Warden itself keeps what Go reads of its query string", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test?x=1;channel=a&page=2", strings.NewReader(`{"name": "n"}`))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{HTTPRequest: httpReq}
		require.NoError(t, core.parseRequestBody(req))
		assert.Equal(t, map[string]any{"page": "2", "name": "n"}, req.Data)
	})

	t.Run("binary content type skips body parsing", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("binary data"))
		httpReq.Header.Set("Content-Type", "application/octet-stream")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		// Data map is initialized (for query params) but body is not parsed into it
		assert.Empty(t, req.Data)
	})

	t.Run("xml content type skips body parsing", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("<root/>"))
		httpReq.Header.Set("Content-Type", "application/xml")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)
		// Data map is initialized (for query params) but body is not parsed into it
		assert.Empty(t, req.Data)
	})

	t.Run("invalid JSON returns error", func(t *testing.T) {
		body := `{"invalid json`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.Error(t, err)
	})

	t.Run("body is restored after reading", func(t *testing.T) {
		body := `{"test": "data"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
		}
		err := core.parseRequestBody(req)
		require.NoError(t, err)

		// Body should be re-readable
		restoredBody, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, body, string(restoredBody))
	})
}

// TestParseJSONBody tests the parseJSONBody function
func TestParseJSONBody(t *testing.T) {
	core := createTestCore(t)

	t.Run("nil body", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", nil)
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)
	})

	t.Run("complex JSON object is flattened", func(t *testing.T) {
		body := `{
			"string": "value",
			"number": 42,
			"float": 3.14,
			"bool": true,
			"null": null,
			"array": [1, 2, 3],
			"nested": {"key": "value"}
		}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)

		// Scalar leaf values are unchanged
		assert.Equal(t, "value", req.Data["string"])
		assert.Equal(t, float64(42), req.Data["number"])
		assert.Equal(t, 3.14, req.Data["float"])
		assert.Equal(t, true, req.Data["bool"])
		assert.Nil(t, req.Data["null"])
		// Arrays are treated as leaf values
		assert.Equal(t, []interface{}{float64(1), float64(2), float64(3)}, req.Data["array"])
		// Nested maps are preserved as-is for TypeMap field support
		assert.Equal(t, map[string]interface{}{"key": "value"}, req.Data["nested"])
	})

	t.Run("deep nesting is preserved", func(t *testing.T) {
		body := `{"a": {"b": {"c": "deep"}}}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)

		nested := req.Data["a"].(map[string]interface{})
		inner := nested["b"].(map[string]interface{})
		assert.Equal(t, "deep", inner["c"])
	})

	t.Run("mixed flat and nested keys", func(t *testing.T) {
		body := `{"ttl": "1h", "data": {"username": "admin", "password": "secret"}}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)

		assert.Equal(t, "1h", req.Data["ttl"])
		nested := req.Data["data"].(map[string]interface{})
		assert.Equal(t, "admin", nested["username"])
		assert.Equal(t, "secret", nested["password"])
	})

	t.Run("empty nested object is preserved", func(t *testing.T) {
		body := `{"a": {}, "b": "kept"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)

		assert.Equal(t, map[string]interface{}{}, req.Data["a"])
		assert.Equal(t, "kept", req.Data["b"])
		assert.Equal(t, 2, len(req.Data))
	})

	t.Run("array of objects is a leaf value", func(t *testing.T) {
		body := `{"messages": [{"role": "user", "content": "hello"}], "model": "test"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			HTTPRequest: httpReq,
			Data:        make(map[string]any),
		}
		err := core.parseJSONBody(req, maxRequestBodySize, nil)
		require.NoError(t, err)

		assert.Equal(t, "test", req.Data["model"])
		// Array is preserved as-is, not flattened
		msgs, ok := req.Data["messages"].([]interface{})
		require.True(t, ok)
		assert.Len(t, msgs, 1)
	})
}

// TestParseJSONBody_NonObjectTopLevel covers the request shapes that used to die
// against req.Data's map type: a top-level array — the body of a batch, a bulk write,
// a metrics series submission, a JSON-RPC batch — and top-level scalars. None of them
// can contribute fields to a map keyed by string, so none of them does; what matters
// is that they parse, leave the query params alone, and reach the upstream unchanged.
func TestParseJSONBody_NonObjectTopLevel(t *testing.T) {
	core := createTestCore(t)

	cases := []struct {
		name string
		body string
	}{
		{"array of objects", `[{"any":"array"}]`},
		{"jsonrpc batch", `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`},
		{"empty array", `[]`},
		{"string", `"scalar"`},
		{"number", `42`},
		{"bool", `true`},
		{"null", `null`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpReq := httptest.NewRequest(http.MethodPost, "/v1/test?q=1", strings.NewReader(tc.body))
			httpReq.Header.Set("Content-Type", "application/json")
			req := &logical.Request{HTTPRequest: httpReq}

			require.NoError(t, core.parseRequestBody(req))
			assert.Equal(t, map[string]any{"q": "1"}, req.Data,
				"a non-object body contributes no fields, and invents none")

			restored, err := io.ReadAll(req.HTTPRequest.Body)
			require.NoError(t, err)
			assert.Equal(t, tc.body, string(restored), "the upstream must receive the body unchanged")
		})
	}
}

// TestParseRequestBody_ErrorsAreCodedAndOpaque pins both halves of the answer a caller
// gets for a body Warden will not take: a status that says whose fault it is, and a
// message that does not hand them a Go type name as an API contract.
func TestParseRequestBody_ErrorsAreCodedAndOpaque(t *testing.T) {
	core := createTestCore(t)

	t.Run("malformed JSON is 400", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(`{"invalid json`))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{HTTPRequest: httpReq}

		err := core.parseRequestBody(req)
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		assert.NotContains(t, err.Error(), "map[string]")
		assert.NotContains(t, err.Error(), "interface {}")
	})

	t.Run("malformed form body is 400", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(`name=%zz`))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req := &logical.Request{HTTPRequest: httpReq}

		err := core.parseRequestBody(req)
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
	})

	// 413, not 400: the request is well-formed, it is only too big, and the caller
	// needs to know shrinking it is the remedy. An uncoded error here would reach the
	// wire as a 500 and blame Warden for the caller's payload.
	t.Run("oversized body is 413", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test",
			bytes.NewReader(bytes.Repeat([]byte("a"), maxRequestBodySize+1)))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{HTTPRequest: httpReq}

		err := core.parseRequestBody(req)
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, logical.GetErrorCode(err))
	})
}

func TestParseRequestBody_MediaTypeSpellings(t *testing.T) {
	core := createTestCore(t)
	post := func(contentType, body string) *logical.Request {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", contentType)
		return &logical.Request{HTTPRequest: httpReq}
	}

	for _, ct := range []string{"Application/JSON", "text/json", "application/vnd.api+json"} {
		t.Run(ct+" is parsed", func(t *testing.T) {
			req := post(ct, `{"amount":500}`)
			require.NoError(t, core.parseRequestBody(req))
			assert.Equal(t, float64(500), req.Data["amount"])
		})
		t.Run(ct+" that is not JSON is refused", func(t *testing.T) {
			err := core.parseRequestBody(post(ct, "not json"))
			require.Error(t, err)
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		})
	}

	t.Run("Application/X-WWW-Form-Urlencoded is parsed", func(t *testing.T) {
		req := post("Application/X-WWW-Form-Urlencoded", "amount=500")
		require.NoError(t, core.parseRequestBody(req))
		assert.Equal(t, "500", req.Data["amount"])
	})

	t.Run("text/plain is left alone", func(t *testing.T) {
		req := post("text/plain", `{"amount":500}`)
		require.NoError(t, core.parseRequestBody(req))
		assert.NotContains(t, req.Data, "amount")
	})
}

// encoding/json keeps the last of a repeated key; an upstream may keep the first.
// A body that repeats one is refused, so policy and upstream read the same values.
func TestParseRequestBody_DuplicateKeys(t *testing.T) {
	core := createTestCore(t)
	post := func(body string) *logical.Request {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		return &logical.Request{HTTPRequest: httpReq}
	}

	for name, body := range map[string]string{
		"at the top":                  `{"to":"ok@corp.example","to":"evil@x.example"}`,
		"in a child":                  `{"message":{"to":"ok@corp.example","to":"evil@x.example"}}`,
		"in an array of objects":      `{"recipients":[{"address":"a","address":"b"}]}`,
		"in a top-level array":        `[{"id":1,"id":2}]`,
		"spelled with an escape":      "{\"to\":\"ok\",\"\\u0074o\":\"evil\"}",
		"invalid UTF-8 decoded alike": "{\"a\xff\":1,\"a\xfe\":2}",
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			err := core.parseRequestBody(post(body))
			require.Error(t, err)
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
			assert.Contains(t, err.Error(), "repeats a key")
		})
	}

	t.Run("the same key in sibling objects is fine", func(t *testing.T) {
		req := post(`{"a":{"id":1},"b":{"id":2},"list":[{"id":3},{"id":4}]}`)
		require.NoError(t, core.parseRequestBody(req))
		assert.Contains(t, req.Data, "list")
	})
	t.Run("keys differing in case are distinct", func(t *testing.T) {
		req := post(`{"Name":"a","name":"b"}`)
		require.NoError(t, core.parseRequestBody(req))
		assert.Equal(t, "a", req.Data["Name"])
		assert.Equal(t, "b", req.Data["name"])
	})
}

// Core reads the first Content-Type, and the media type before ';' lowercased and
// trimmed; an upstream sees the header as sent. A label the two could read apart is
// refused before the body is parsed.
func TestParseRequestBody_ContentTypeLabels(t *testing.T) {
	core := createTestCore(t)
	send := func(method, body string, labels ...string) *logical.Request {
		httpReq := httptest.NewRequest(method, "/v1/test", strings.NewReader(body))
		if labels != nil {
			httpReq.Header["Content-Type"] = labels
		}
		return &logical.Request{HTTPRequest: httpReq}
	}

	for _, tc := range []struct {
		name   string
		labels []string
	}{
		{"a second label", []string{"application/json", "application/x-www-form-urlencoded"}},
		{"a list in one label", []string{"application/x-www-form-urlencoded, application/x+json"}},
		{"a list after a parameter", []string{"application/x-www-form-urlencoded; a=b, application/json"}},
		{"a list after an empty parameter", []string{"application/x-www-form-urlencoded;, application/json"}},
		{"a list after a json parameter", []string{"application/json; a=b, application/x-www-form-urlencoded"}},
		{"a parameter with no value", []string{"application/json; charset"}},
		{"a parameter with an empty value", []string{"application/json; charset="}},
		{"an unclosed quoted value", []string{`application/json; charset="utf-8`}},
		{"a word after a quoted value", []string{`application/json; charset="utf-8" x`}},
		{"a no-break space trimming drops", []string{" application/json"}},
		{"a letter lowercasing folds into ASCII", []string{"applİcation/json"}},
		{"an empty label", []string{""}},
		{"no subtype", []string{"json"}},
		{"an empty subtype", []string{"application/"}},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			err := core.parseRequestBody(send(http.MethodPost, `"&amount=500&"`, tc.labels...))
			require.Error(t, err)
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		})
	}

	t.Run("no label is still JSON", func(t *testing.T) {
		req := send(http.MethodPost, `{"amount":500}`)
		require.NoError(t, core.parseRequestBody(req))
		assert.Equal(t, float64(500), req.Data["amount"])
	})
	for _, label := range []string{
		"application/json; charset=utf-8",
		"application/json;charset=UTF-8",
		"application/json ;charset=utf-8",
		"application/json; charset = utf-8", // spaces mime.ParseMediaType accepts
		"application/json;",
		"application/json;; charset=utf-8;",
		`application/json; charset="utf-8"`,
		`application/json; x="a \"quoted\"; value, with a comma"`,
	} {
		t.Run(label+" is a media type", func(t *testing.T) {
			req := send(http.MethodPost, `{"amount":500}`, label)
			require.NoError(t, core.parseRequestBody(req))
			assert.Equal(t, float64(500), req.Data["amount"])
		})
	}
	t.Run("a body core does not parse may carry any one label", func(t *testing.T) {
		require.NoError(t, core.parseRequestBody(send(http.MethodPost, "--b--", "multipart/form-data; boundary=b")))
	})
	t.Run("no body, no refusal", func(t *testing.T) {
		require.NoError(t, core.parseRequestBody(send(http.MethodPost, "", "application/json", "text/plain")))
	})
	t.Run("a read is not parsed", func(t *testing.T) {
		require.NoError(t, core.parseRequestBody(send(http.MethodGet, "{}", "application/json", "text/plain")))
	})

	r := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	assert.Zero(t, testing.AllocsPerRun(100, func() { _ = checkBodyLabel(r) }), "checking a label allocates nothing")
}

// limitedBackend is a backend that reports a body cap, as a streaming backend does.
type limitedBackend struct {
	logical.Backend
	limit int64
}

func (b limitedBackend) StreamBodyLimit(*http.Request) int64 { return b.limit }

// A streamed body is parsed up to the backend's own cap, so core never buffers more
// than the backend would forward, and a mount configured above core's default can
// still have its larger bodies parsed.
func TestStreamBodyParseLimit(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/bank-api/gateway/x", nil)

	assert.Equal(t, int64(maxRequestBodySize), streamBodyParseLimit(struct{ logical.Backend }{}, r), "a backend reporting no cap keeps core's")
	assert.Equal(t, int64(maxRequestBodySize), streamBodyParseLimit(limitedBackend{limit: 0}, r), "a zero cap keeps core's")
	assert.Equal(t, int64(1024), streamBodyParseLimit(limitedBackend{limit: 1024}, r))
	assert.Equal(t, int64(64<<20), streamBodyParseLimit(limitedBackend{limit: 64 << 20}, r), "a cap above core's default is honoured")
}

func TestParseRequestBodyLimit(t *testing.T) {
	core := createTestCore(t)
	const limit = 64

	jsonReq := func(body string) *logical.Request {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		return &logical.Request{HTTPRequest: httpReq}
	}

	t.Run("under the cap is parsed", func(t *testing.T) {
		req := jsonReq(`{"amount":50}`)
		require.NoError(t, core.parseRequestBodyLimit(req, limit, true))
		assert.Equal(t, float64(50), req.Data["amount"])
	})

	t.Run("over the cap is 413 and names the cap", func(t *testing.T) {
		req := jsonReq(`{"amount":50,"memo":"` + strings.Repeat("x", limit) + `"}`)
		err := core.parseRequestBodyLimit(req, limit, true)
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, logical.GetErrorCode(err))
		assert.Contains(t, err.Error(), "64 bytes")
	})

	t.Run("form bodies use the same cap", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/test", strings.NewReader("memo="+strings.Repeat("x", limit)))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		err := core.parseRequestBodyLimit(&logical.Request{HTTPRequest: httpReq}, limit, true)
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, logical.GetErrorCode(err))
	})
}

// TestIsStreamingRequest tests the isStreamingRequest function
func TestIsStreamingRequest(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Mount a backend with streaming paths
	backend := &mockBackendWithStreamingPaths{}
	entry := &MountEntry{
		Path:        "aws/",
		Type:        "aws",
		Class:       mountClassProvider,
		UUID:        "aws-uuid",
		Accessor:    "aws_12345678",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}
	view := &mockBarrierView{prefix: "provider/aws-uuid/"}
	err := core.router.Mount("aws/", backend, entry, view)
	require.NoError(t, err)

	t.Run("streaming path returns true", func(t *testing.T) {
		isStreaming := core.isStreamingRequest(ctx, "aws/gateway/s3/bucket")
		assert.True(t, isStreaming)
	})

	t.Run("non-streaming path returns false", func(t *testing.T) {
		isStreaming := core.isStreamingRequest(ctx, "aws/config")
		assert.False(t, isStreaming)
	})

	t.Run("non-existent path returns false", func(t *testing.T) {
		isStreaming := core.isStreamingRequest(ctx, "nonexistent/path")
		assert.False(t, isStreaming)
	})
}

// TestCheckToken_UnauthenticatedRequest tests CheckToken with unauthenticated requests
func TestCheckToken_UnauthenticatedRequest(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("unauthenticated without token succeeds", func(t *testing.T) {
		req := &logical.Request{
			Path:      "auth/jwt/login",
			Operation: logical.UpdateOperation,
		}
		auth, cbp, te, err := core.CheckToken(ctx, req, true)
		require.NoError(t, err)
		require.NotNil(t, auth)
		assert.Nil(t, cbp)
		assert.Nil(t, te)
	})
}

// TestCheckToken_MissingToken tests CheckToken when token is required but missing
func TestCheckToken_MissingToken(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	req := &logical.Request{
		Path:        "sys/mounts",
		Operation:   logical.ReadOperation,
		ClientToken: "",
	}
	_, _, _, err := core.CheckToken(ctx, req, false)
	require.Error(t, err)
}

// TestPopulateTokenEntry tests the PopulateTokenEntry function
func TestPopulateTokenEntry(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("empty token does nothing", func(t *testing.T) {
		req := &logical.Request{
			ClientToken: "",
		}
		err := core.PopulateTokenEntry(ctx, req)
		require.NoError(t, err)
		assert.Empty(t, req.ClientTokenAccessor)
		assert.Empty(t, req.ClientTokenID)
	})

	t.Run("invalid token does not error", func(t *testing.T) {
		req := &logical.Request{
			ClientToken: "invalid-token",
		}
		err := core.PopulateTokenEntry(ctx, req)
		require.NoError(t, err)
		// Token entry not found, but no error
	})
}

// TestLoginCreateToken tests the LoginCreateToken function
func TestLoginCreateToken(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("root token rejected", func(t *testing.T) {
		resp := &logical.Response{
			Auth: &logical.Auth{
				Policies: []string{"root"},
			},
		}
		result, err := core.LoginCreateToken(ctx, nil, resp)
		require.Error(t, err)
		require.NotNil(t, result)
		assert.Equal(t, http.StatusForbidden, result.StatusCode)
	})

	t.Run("non-assignable policy rejected", func(t *testing.T) {
		resp := &logical.Response{
			Auth: &logical.Auth{
				Policies: []string{"response-wrapping"},
			},
		}
		result, err := core.LoginCreateToken(ctx, nil, resp)
		require.Error(t, err)
		require.NotNil(t, result)
		// Should be forbidden (403) for policy rejection
		assert.True(t, result.StatusCode == http.StatusForbidden || result.StatusCode == http.StatusInternalServerError,
			"expected Forbidden or InternalServerError, got %d", result.StatusCode)
	})
}

// failingTokenType is a token type whose Generate always fails, to reach the error
// path of LoginCreateToken.
type failingTokenType struct{}

func (failingTokenType) Metadata() TokenTypeMetadata {
	return TokenTypeMetadata{Name: "failing_token", IDPrefix: "fail_", Description: "always fails"}
}
func (failingTokenType) Generate(context.Context, *AuthData, *TokenEntry) (map[string]string, error) {
	return nil, errors.New("token storage unavailable")
}
func (failingTokenType) ValidateValue(string) bool { return false }
func (failingTokenType) ComputeID(v string) string { return "fail_" + v }
func (failingTokenType) LookupKey() string         { return "token" }

// A login whose token cannot be generated is logged for the operator, but never
// with the login credential itself — the caller's JWT, kept in the auth data as
// TokenValue — nor the login claims it carries in Metadata.
func TestLoginCreateToken_FailureLogsNoCredential(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	require.NoError(t, core.tokenStore.RegisterTokenType(failingTokenType{}))

	var buf bytes.Buffer
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{Underlying: &buf, InitialState: logger.GateOpen})
	core.logger = log

	const loginJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhZ2VudC0xIn0.login-credential-signature"
	resp := &logical.Response{Auth: &logical.Auth{
		TokenType:   "failing_token",
		ClientToken: loginJWT,
		PrincipalID: "agent-1",
		Policies:    []string{"default"},
		TokenTTL:    time.Hour,
		Metadata:    map[string]string{"email": "alice@example.com"},
	}}
	result, err := core.LoginCreateToken(ctx, nil, resp)
	require.Error(t, err)
	assert.Equal(t, http.StatusInternalServerError, result.StatusCode)

	out := buf.String()
	require.Contains(t, out, "Failed to generate token", "the failure must still be logged")
	assert.Contains(t, out, "token storage unavailable", "the cause is what an operator needs")
	assert.Contains(t, out, "agent-1")
	assert.NotContains(t, out, "role_name", "a login carries no role to log")
	assert.NotContains(t, out, loginJWT)
	assert.NotContains(t, out, "login-credential-signature")
	assert.NotContains(t, out, "alice@example.com", "login claims stay out of the log")
}

// TestHandleLoginRequest tests the handleLoginRequest function
func TestHandleLoginRequest(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("sets unauthenticated flag", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/auth/test/login", bytes.NewReader([]byte(`{}`)))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			Path:        "sys/namespaces",
			Operation:   logical.ListOperation,
			HTTPRequest: httpReq,
		}

		resp, auth, err := core.handleLoginRequest(ctx, req, false)
		// The path might not exist, but we're testing that Unauthenticated is set
		assert.True(t, req.Unauthenticated)
		// Response depends on whether the path exists
		_ = resp
		_ = auth
		_ = err
	})
}

// TestHandleLoginRequest_InternalLoginIgnoresCallerBody pins the boundary between an
// internal login's resolved Data and the caller's HTTP request.
//
// An internal login is built with Data already holding the credential and role that
// the gateway request's own auth precedence resolved, and it reuses that request's
// *http.Request for its TLS and forwarded-cert context. Parsing the body here would
// merge the caller's query params and body keys into that resolved map, letting a
// request body pick the role the login authenticates against. The substitution would
// be invisible: unlike X-Warden-Role or a /role/{name}/ path segment, it never reaches
// req.Path, so neither policy nor the audit entry would record which role was used.
func TestHandleLoginRequest_InternalLoginIgnoresCallerBody(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	cases := []struct {
		name   string
		target string
		body   string
	}{
		{"role in body", "/v1/gw/gateway/mcp", `{"role":"escalated"}`},
		{"role in query", "/v1/gw/gateway/mcp?role=escalated", `{}`},
		{"jwt in body", "/v1/gw/gateway/mcp", `{"jwt":"attacker-supplied"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The shape resolveTransparentIdentity builds.
			httpReq := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			httpReq.Header.Set("Content-Type", "application/json")
			req := &logical.Request{
				Path:        "auth/jwt/login",
				Operation:   logical.UpdateOperation,
				HTTPRequest: httpReq,
				Data:        map[string]any{"jwt": "resolved-jwt", "role": "resolved-role"},
			}

			// The login itself fails — no mount is registered here — but the parse
			// decision is made before that, which is what this asserts.
			_, _, _ = core.handleLoginRequest(ctx, req, true)

			assert.Equal(t, "resolved-role", req.Data["role"])
			assert.Equal(t, "resolved-jwt", req.Data["jwt"])
			assert.Len(t, req.Data, 2, "internal login Data must carry only what Warden resolved")
		})
	}
}

// TestHandleLoginRequest_ExplicitLoginParsesBody is the counterpart, and guards
// against fixing the above too broadly: a real POST to auth/<mount>/login arrives with
// no Data at all, and its body is the only place its credentials can come from.
func TestHandleLoginRequest_ExplicitLoginParsesBody(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	httpReq := httptest.NewRequest(http.MethodPost, "/v1/auth/jwt/login",
		strings.NewReader(`{"jwt":"caller-jwt","role":"caller-role"}`))
	httpReq.Header.Set("Content-Type", "application/json")
	req := &logical.Request{
		Path:        "auth/jwt/login",
		Operation:   logical.UpdateOperation,
		HTTPRequest: httpReq,
	}

	_, _, _ = core.handleLoginRequest(ctx, req, false)

	assert.Equal(t, "caller-jwt", req.Data["jwt"])
	assert.Equal(t, "caller-role", req.Data["role"])
}

// signingLoginBackend is an auth mount whose login signs a JWT through the gate
// core built it with, as an oidc mount's callback signs its client assertion. It
// keeps the request each JWT was signed for and what the gate answered.
type signingLoginBackend struct {
	*factsBackend
	gate *credential.AssertionGate

	mu      sync.Mutex
	origins []any
	errs    []error
}

func (b *signingLoginBackend) HandleRequest(ctx context.Context, _ *logical.Request) (*logical.Response, error) {
	_, err := b.gate.Release(ctx, &credential.SignedAssertion{
		Kind:   credential.AssertionKindClient,
		Signer: credential.SignerRef{Backend: credential.SignerLocal},
		Alg:    "RS256",
		Typ:    "JWT",
		JWT:    opaque.New("header.payload.signature"),
		Claims: opaque.New(map[string]any{"jti": "login-assertion"}),
	})
	b.mu.Lock()
	b.origins = append(b.origins, credential.AssertionOrigin(ctx))
	b.errs = append(b.errs, err)
	b.mu.Unlock()
	return &logical.Response{StatusCode: http.StatusUnauthorized, Err: errors.New("refused")}, nil
}

// A JWT an explicit login signs is recorded with the login request's own audit
// entry. An internal login, inside a gateway request, attaches none: a method
// that signed there would be refused rather than recorded for no request.
func TestHandleLoginRequest_SignsForTheLoginRequest(t *testing.T) {
	core := createTestCore(t)
	b := &signingLoginBackend{factsBackend: &factsBackend{typ: "signer-fake"}}
	core.authMethods["signer-fake"] = func(_ context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		b.gate = conf.AssertionGate
		return b, nil
	}
	require.NoError(t, core.mount(rootCtx(), &MountEntry{Class: mountClassAuth, Type: "signer-fake", Path: "signer/"}))

	login := func(internal bool) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/auth/signer/login", strings.NewReader(`{}`))
		httpReq.Header.Set("Content-Type", "application/json")
		_, _, _ = core.handleLoginRequest(rootCtx(), &logical.Request{
			Path: "auth/signer/login", Operation: logical.UpdateOperation, HTTPRequest: httpReq,
		}, internal)
	}
	login(false)
	login(true)

	b.mu.Lock()
	defer b.mu.Unlock()
	require.Len(t, b.origins, 2)
	entry, ok := b.origins[0].(*audit.LogEntry)
	require.True(t, ok, "an explicit login signs for its request, not for %T", b.origins[0])
	require.NotNil(t, entry.Request)
	assert.Equal(t, "auth/signer/login", entry.Request.Path)
	assert.NoError(t, b.errs[0], "recorded with the login's entry")

	assert.Nil(t, b.origins[1], "an internal login attaches no request")
	assert.ErrorIs(t, b.errs[1], credential.ErrAssertionNotRecorded)
}

// TestHandleNonLoginRequest_ParsesBody tests that handleNonLoginRequest parses body before CheckToken
func TestHandleNonLoginRequest_ParsesBody(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	body := `{"key": "value"}`
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/sys/test", strings.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")
	req := &logical.Request{
		Path:        "sys/test",
		Operation:   logical.CreateOperation,
		HTTPRequest: httpReq,
	}

	// This will fail due to missing token, but req.Data should be populated
	_, _, _ = core.handleNonLoginRequest(ctx, req)

	// Verify body was parsed
	assert.Equal(t, "value", req.Data["key"])
}

// TestMintCredentialForRequest tests the mintCredentialForRequest function
func TestMintCredentialForRequest(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("nil token entry returns 500", func(t *testing.T) {
		req := &logical.Request{}
		err := core.mintCredentialForRequest(ctx, req, nil, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusInternalServerError, logical.GetErrorCode(err))
		assert.Nil(t, req.Credential)
	})

	t.Run("empty credential spec returns 400", func(t *testing.T) {
		req := &logical.Request{}
		te := &logical.TokenEntry{
			ID:             "test-token",
			CredentialSpec: "",
		}
		err := core.mintCredentialForRequest(ctx, req, te, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		assert.Nil(t, req.Credential)
	})
}

// TestLogical_ErrorResponse_StatusCodes tests that ErrorResponse returns correct status codes
func TestLogical_ErrorResponse_StatusCodes(t *testing.T) {
	testCases := []struct {
		name           string
		err            error
		expectedStatus int
	}{
		{
			name:           "service unavailable",
			err:            logical.ErrServiceUnavailable("service down"),
			expectedStatus: http.StatusServiceUnavailable,
		},
		{
			name:           "not found",
			err:            logical.ErrNotFound("not found"),
			expectedStatus: http.StatusNotFound,
		},
		{
			name:           "bad request",
			err:            logical.ErrBadRequest("invalid input"),
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "forbidden",
			err:            logical.ErrForbidden("access denied"),
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "internal error",
			err:            logical.ErrInternal("internal error"),
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "conflict",
			err:            logical.ErrConflict("conflict"),
			expectedStatus: http.StatusConflict,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := logical.ErrorResponse(tc.err)
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

// TestRestrictedSysAPIs_Paths tests that restrictedSysAPIs contains expected paths
func TestRestrictedSysAPIs_Paths(t *testing.T) {
	restrictedPaths := []string{
		"seal",
		"unseal",
		"init",
		"audit",
		"key-status",
		"rotate",
	}

	for _, path := range restrictedPaths {
		t.Run(path, func(t *testing.T) {
			assert.True(t, restrictedSysAPIs.HasPathSegments(path),
				"path %s should be restricted", path)
		})
	}
}

// TestRestrictedSysAPIs_AllowedPaths tests that non-restricted paths are allowed
func TestRestrictedSysAPIs_AllowedPaths(t *testing.T) {
	allowedPaths := []string{
		"namespaces",
		"providers",
		"auth",
		"policies",
		"credentials",
	}

	for _, path := range allowedPaths {
		t.Run(path, func(t *testing.T) {
			assert.False(t, restrictedSysAPIs.HasPathSegments(path),
				"path %s should be allowed", path)
		})
	}
}

// mockTransparentModeProvider implements both logical.Backend and logical.TransparentModeProvider
type mockTransparentModeProvider struct {
	mockProvider
	transparentMode bool
	autoAuthPath    string
	defaultAuthRole string
}

func (m *mockTransparentModeProvider) IsTransparentMode() bool {
	return m.transparentMode
}

func (m *mockTransparentModeProvider) GetAutoAuthPath() string {
	return m.autoAuthPath
}

func (m *mockTransparentModeProvider) GetAuthRole(path string, _ *logical.Request) string {
	// Simple pattern matching for testing: role/{role}/gateway...
	if strings.HasPrefix(path, "role/") {
		parts := strings.Split(path, "/")
		if len(parts) >= 3 && parts[2] == "gateway" {
			return parts[1]
		}
	}
	return ""
}

func (m *mockTransparentModeProvider) GetDefaultAuthRole() string {
	return m.defaultAuthRole
}

func (m *mockTransparentModeProvider) IsTransparentPath(path string) bool {
	return strings.HasPrefix(path, "gateway") || strings.Contains(path, "/gateway")
}

func (m *mockTransparentModeProvider) IsUnauthenticatedPath(_ *http.Request, _ string) bool {
	return false
}

func (m *mockTransparentModeProvider) SpecialPaths() *logical.Paths {
	return &logical.Paths{
		Stream: []string{
			"gateway/*",
			"role/*/gateway/*",
		},
	}
}

// mockExtractorBackend adds TransparentAuthRoleExtractor to the base
// mockTransparentModeProvider so role-precedence tests can exercise the
// extractor branch.
type mockExtractorBackend struct {
	mockTransparentModeProvider
	extractedRole string
}

func (m *mockExtractorBackend) GetAuthRoleFromRequest(_ *http.Request) string {
	return m.extractedRole
}

// TestIsTransparentRequest tests the isTransparentRequest function
func TestIsTransparentRequest(t *testing.T) {
	core := createTestCore(t)

	t.Run("returns false for backend without TransparentModeProvider", func(t *testing.T) {
		backend := &mockProvider{}
		req := &logical.Request{Path: "role/terraform/gateway/v1/secret"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.False(t, isTransparent)
		assert.Empty(t, role)
	})

	t.Run("returns false when auth config is not set", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: false,
			autoAuthPath:    "auth/jwt/",
			defaultAuthRole: "default",
		}
		req := &logical.Request{Path: "role/terraform/gateway/v1/secret"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.False(t, isTransparent)
		assert.Empty(t, role)
	})

	t.Run("returns false when path does not match transparent pattern", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
			defaultAuthRole: "", // No default role
		}
		req := &logical.Request{Path: "config"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.False(t, isTransparent)
		assert.Empty(t, role)
	})

	t.Run("returns true with role for matching path", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		req := &logical.Request{Path: "role/terraform/gateway/v1/secret/data/foo"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "terraform", role)
	})

	t.Run("returns true with default role when path does not match but default is set", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
			defaultAuthRole: "default-role",
		}
		req := &logical.Request{Path: "gateway/v1/secret"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "default-role", role)
	})

	t.Run("returns header role when no URL role prefix", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Role", "terraform")
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "terraform", role)
	})

	t.Run("header role overrides URL role", func(t *testing.T) {
		// This is a behavior change from earlier versions: X-Warden-Role
		// previously yielded to a role embedded in the URL. The two headers
		// (provider, role) now obey the same rule — header wins.
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/role/terraform/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Role", "operator")
		req := &logical.Request{
			Path:        "role/terraform/gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "operator", role)
	})

	t.Run("header role takes precedence over default role", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
			defaultAuthRole: "fallback",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Role", "terraform")
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "terraform", role)
	})

	t.Run("extractor role takes precedence over default role", func(t *testing.T) {
		// Key behavioural guard for the role-precedence fix: when a provider's
		// transparent extractor returns a role, it must win over the mount's
		// default_role. Pre-fix, default_role won via GetAuthRole's internal
		// fallback before the extractor was ever consulted.
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
				defaultAuthRole: "from-default",
			},
			extractedRole: "from-extractor",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-extractor", role, "extractor must win over default_role")
	})

	t.Run("default role used when extractor returns empty", func(t *testing.T) {
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
				defaultAuthRole: "from-default",
			},
			extractedRole: "",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-default", role)
	})

	t.Run("path role wins over extractor", func(t *testing.T) {
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
				defaultAuthRole: "from-default",
			},
			extractedRole: "from-extractor",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/role/from-path/gateway/v1/secret", nil)
		req := &logical.Request{
			Path:        "role/from-path/gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-path", role)
	})

	t.Run("X-Warden-Role header wins over extractor", func(t *testing.T) {
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
			},
			extractedRole: "from-extractor",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Role", "from-header")
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-header", role)
	})

	t.Run("path role wins over default role", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
			defaultAuthRole: "from-default",
		}
		req := &logical.Request{Path: "role/from-path/gateway/v1/secret"}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-path", role)
	})

	t.Run("full precedence chain: header > path > extractor > default_role", func(t *testing.T) {
		// All four sources populated simultaneously. Walk the chain by
		// removing the highest-precedence source each iteration and assert
		// the next one takes over.
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
				defaultAuthRole: "from-default",
			},
			extractedRole: "from-extractor",
		}

		// All four set → header wins
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/role/from-path/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Role", "from-header")
		req := &logical.Request{
			Path:        "role/from-path/gateway/v1/secret",
			HTTPRequest: httpReq,
		}
		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-header", role, "header should win when all four are set")

		// Drop header → path wins
		httpReq.Header.Del("X-Warden-Role")
		isTransparent, role = core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-path", role, "path should win once header is removed")

		// Drop path → extractor wins
		req.Path = "gateway/v1/secret"
		httpReq = httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		req.HTTPRequest = httpReq
		isTransparent, role = core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-extractor", role, "extractor should win once path is removed")

		// Drop extractor → default_role wins
		backend.extractedRole = ""
		isTransparent, role = core.isTransparentRequest(req, backend)
		assert.True(t, isTransparent)
		assert.Equal(t, "from-default", role, "default_role should win once extractor is removed")
	})

	t.Run("X-Warden-Token presence skips transparent auth", func(t *testing.T) {
		// Operators may hit a gateway mount with an explicit Warden token
		// (X-Warden-Token) instead of the protocol's transparent credential.
		// The transparent-auth flow must yield so the standard token-
		// validation path can run; otherwise providers whose extractor can't
		// contribute a role (AWS without SigV4, etc.) would fall into "no
		// valid credential" inside performImplicitAuth.
		backend := &mockExtractorBackend{
			mockTransparentModeProvider: mockTransparentModeProvider{
				transparentMode: true,
				autoAuthPath:    "auth/jwt/",
				defaultAuthRole: "from-default",
			},
			extractedRole: "",
		}
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/vault/gateway/v1/secret", nil)
		httpReq.Header.Set("X-Warden-Token", "cvs.some-warden-token")
		req := &logical.Request{
			Path:        "gateway/v1/secret",
			HTTPRequest: httpReq,
		}

		isTransparent, role := core.isTransparentRequest(req, backend)
		assert.False(t, isTransparent, "X-Warden-Token must short-circuit transparent auth")
		assert.Empty(t, role)
	})
}

// TestHandleTransparentAuth tests the handleTransparentAuth function
func TestHandleTransparentAuth(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	jwtMount := mountStubAuthMethod(t, core, "jwt/", "jwt")

	t.Run("returns error when no credential provided", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		req := &logical.Request{
			ClientToken: "",
		}

		err := core.handleTransparentAuth(ctx, req, backend, "terraform")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires a JWT and the request presents none")
	})

	t.Run("returns error for non-JWT non-cert token", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		req := &logical.Request{
			ClientToken: "wds.not-a-jwt-token",
		}

		err := core.handleTransparentAuth(ctx, req, backend, "terraform")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires a JWT and the credential presented is not one")
	})

	t.Run("uses existing JWT token when found in cache", func(t *testing.T) {
		// Create an identity token for the JWT using GenerateToken.
		// MountAccessor must match the mount's accessor so the cache write and
		// the subsequent transparent-auth lookup hash to the same key.
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.test-sig"

		authData := &AuthData{
			TokenValue:    sampleJWT,
			MountAccessor: jwtMount.Accessor,
			PrincipalID:   "test-user",
			ExpireAt:      time.Now().Add(24 * time.Hour),
		}
		te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, authData)
		require.NoError(t, err)
		require.NotNil(t, te)

		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/jwt/",
		}
		req := &logical.Request{
			ClientToken: sampleJWT,
		}

		err = core.handleTransparentAuth(ctx, req, backend, "terraform")
		require.NoError(t, err)
		assert.NotNil(t, req.TokenEntry())
		assert.Equal(t, te.ID, req.TokenEntry().ID)
	})

	t.Run("returns error when implicit auth fails - unmounted auth path", func(t *testing.T) {
		backend := &mockTransparentModeProvider{
			transparentMode: true,
			autoAuthPath:    "auth/never-mounted/",
		}
		// Use a JWT that won't be found in the token store
		req := &logical.Request{
			ClientToken: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature",
			HTTPRequest: httptest.NewRequest(http.MethodPost, "/v1/vault/role/terraform/gateway", nil),
		}

		err := core.handleTransparentAuth(ctx, req, backend, "terraform")
		// Should fail with the new mount-existence guard, naming the path to
		// the log only.
		require.Error(t, err)
		assert.Equal(t, "no auth mount is registered where implicit auth is configured", err.Error())
		var refusal *authMountRefusal
		require.ErrorAs(t, err, &refusal)
		assert.Equal(t, "auth/never-mounted/", refusal.path)
		assert.Empty(t, refusal.method, "there is no mount, so no method")
	})
}

// spiffeFakeCert returns a certificate with the given raw DER bytes and the hex
// SHA-256 fingerprint the spiffe dispatch computes from it.
func spiffeFakeCert(der string) (*x509.Certificate, string) {
	cert := &x509.Certificate{Raw: []byte(der)}
	h := sha256.Sum256(cert.Raw)
	return cert, hex.EncodeToString(h[:])
}

func spiffeReqWithCert(cert *x509.Certificate, clientToken string) *logical.Request {
	httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/role/api/gateway", nil)
	httpReq = httpReq.WithContext(listener.WithForwardedClientCert(httpReq.Context(), cert))
	return &logical.Request{HTTPRequest: httpReq, ClientToken: clientToken}
}

// TestHandleTransparentAuth_Spiffe drives the full performImplicitAuth dispatch
// for a "spiffe" mount: a pre-seeded identity token is resolved through the
// spiffe credential format branch for both the JWT-SVID and the X.509-SVID credential,
// including the JWT-wins precedence and the stray-bearer ClientToken reset.
func TestHandleTransparentAuth_Spiffe(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	mount := mountStubAuthMethod(t, core, "spiffe/", "spiffe")
	provider := func() *mockTransparentModeProvider {
		return &mockTransparentModeProvider{transparentMode: true, autoAuthPath: "auth/spiffe/"}
	}
	seed := func(t *testing.T, tokenValue string) *TokenEntry {
		t.Helper()
		te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
			TokenValue: tokenValue, MountAccessor: mount.Accessor,
			PrincipalID: "spiffe://example.org/sa/api", ExpireAt: time.Now().Add(time.Hour),
		})
		require.NoError(t, err)
		return te
	}
	spiffeJWT := mintK8sJWT(`{"sub":"spiffe://example.org/ns/default/sa/api"}`)

	t.Run("JWT-SVID bearer resolves the cached token", func(t *testing.T) {
		te := seed(t, spiffeJWT)
		req := &logical.Request{ClientToken: spiffeJWT}
		require.NoError(t, core.handleTransparentAuth(ctx, req, provider(), "api"))
		require.NotNil(t, req.TokenEntry())
		assert.Equal(t, te.ID, req.TokenEntry().ID)
	})

	t.Run("X.509-SVID forwarded cert resolves the cached token and sets ClientToken", func(t *testing.T) {
		cert, fingerprint := spiffeFakeCert("der-x509-svid")
		te := seed(t, fingerprint)
		req := spiffeReqWithCert(cert, "")
		require.NoError(t, core.handleTransparentAuth(ctx, req, provider(), "api"))
		require.NotNil(t, req.TokenEntry())
		assert.Equal(t, te.ID, req.TokenEntry().ID)
		assert.Equal(t, te.ID, req.ClientToken)
	})

	// A-5: with both a JWT-SVID and a forwarded cert present, the JWT wins. Only
	// the JWT token is seeded; cert-first would miss the cache and fail logging
	// into the stub mount.
	t.Run("JWT-SVID wins over an ambient cert", func(t *testing.T) {
		cert, _ := spiffeFakeCert("ambient-mesh-cert")
		te := seed(t, spiffeJWT)
		req := spiffeReqWithCert(cert, spiffeJWT)
		require.NoError(t, core.handleTransparentAuth(ctx, req, provider(), "api"))
		assert.Equal(t, te.ID, req.TokenEntry().ID)
	})

	// A-6: a stray non-SVID bearer must not shadow the cert-minted token.
	t.Run("stray non-SVID bearer does not shadow the cert token", func(t *testing.T) {
		cert, fingerprint := spiffeFakeCert("der-with-stray-bearer")
		te := seed(t, fingerprint)
		stray := mintK8sJWT(`{"sub":"1234567890"}`) // generic JWT, not a JWT-SVID
		req := spiffeReqWithCert(cert, stray)
		require.NoError(t, core.handleTransparentAuth(ctx, req, provider(), "api"))
		assert.Equal(t, te.ID, req.TokenEntry().ID)
		assert.Equal(t, te.ID, req.ClientToken, "stray bearer must be replaced by the cert-minted token ID")
	})

	t.Run("no credential errors", func(t *testing.T) {
		req := &logical.Request{ClientToken: ""}
		err := core.handleTransparentAuth(ctx, req, provider(), "api")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "X.509-SVID")
	})
}

// TestHandleTransparentAuth_Singleflight tests that concurrent requests with the same JWT token
// all resolve to the same cached token entry
func TestHandleTransparentAuth_Singleflight(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	jwtMount := mountStubAuthMethod(t, core, "jwt/", "jwt")

	// Create a JWT token using GenerateToken. Must use the mount's accessor
	// so the cache key matches what the transparent-auth lookup will compute.
	sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzaW5nbGVmbGlnaHQtdXNlciJ9.test-sig"

	authData := &AuthData{
		TokenValue:    sampleJWT,
		MountAccessor: jwtMount.Accessor,
		PrincipalID:   "test-user-singleflight",
		ExpireAt:      time.Now().Add(24 * time.Hour),
	}
	te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, authData)
	require.NoError(t, err)
	require.NotNil(t, te)

	backend := &mockTransparentModeProvider{
		transparentMode: true,
		autoAuthPath:    "auth/jwt/",
	}

	// Simulate multiple concurrent requests with the same JWT token
	const numGoroutines = 10
	var wg sync.WaitGroup
	results := make(chan *TokenEntry, numGoroutines)
	errors := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := &logical.Request{
				ClientToken: sampleJWT,
			}
			err := core.handleTransparentAuth(ctx, req, backend, "terraform")
			if err != nil {
				errors <- err
				return
			}
			results <- req.TokenEntry()
		}()
	}

	wg.Wait()
	close(results)
	close(errors)

	// Check no errors occurred
	for err := range errors {
		t.Errorf("unexpected error: %v", err)
	}

	// All requests should get the same token (verified by ID and accessor)
	var firstTE *TokenEntry
	resultCount := 0
	for result := range results {
		resultCount++
		if firstTE == nil {
			firstTE = result
		} else {
			// Check same ID - proves all requests resolved to the same token
			assert.Equal(t, firstTE.ID, result.ID, "all requests should get the same token ID")
			assert.Equal(t, firstTE.Accessor, result.Accessor, "all requests should get the same token accessor")
		}
	}

	// Verify we got results from all goroutines
	assert.Equal(t, numGoroutines, resultCount, "should have received results from all goroutines")
}

// TestHandleTransparentAuth_JWTCacheKey tests that one JWT at one mount is one
// admission token, whatever role a request asks for, and two at two mounts.
func TestHandleTransparentAuth_JWTCacheKey(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Sample JWT for testing (format is valid but signature is not verified in tests)
	sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"

	t.Run("LookupTransparentToken returns error for non-existent JWT token", func(t *testing.T) {
		sampleJWT2 := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.test"

		_, err := core.LookupTransparentToken(ctx, sampleJWT2, "test-accessor")
		assert.Error(t, err, "Looking up non-existent JWT token should return error")
	})

	t.Run("LookupValue and ComputeID match token creation ID", func(t *testing.T) {
		// Simulate token creation: Generate stores hash of (accessor, JWT) in entry.Data["credential"]
		entry := &TokenEntry{
			Data: map[string]string{},
		}
		authData := &AuthData{TokenValue: sampleJWT, MountAccessor: "acc1"}
		_, err := identityTokenType.Generate(context.Background(), authData, entry)
		require.NoError(t, err)

		// Verify the stored value is a hash of (accessor, JWT) — not raw value
		expectedHash := sha256.Sum256([]byte("acc1:" + sampleJWT))
		assert.Equal(t, hex.EncodeToString(expectedHash[:]), entry.Data["credential"])

		// Token ID is computed from the stored hash
		tokenID := identityTokenType.ComputeID(entry.Data["credential"])

		// Lookup: hash first, then compute ID - should match
		lookupHash := identityTokenType.LookupValue(sampleJWT, "acc1")
		lookupID := identityTokenType.ComputeID(lookupHash)

		assert.Equal(t, tokenID, lookupID, "Token creation and lookup should produce same ID")
	})

	t.Run("same JWT on different mounts produces different token IDs", func(t *testing.T) {
		hashA := identityTokenType.LookupValue(sampleJWT, "accessor-A")
		hashB := identityTokenType.LookupValue(sampleJWT, "accessor-B")
		assert.NotEqual(t, hashA, hashB, "Same JWT on two mounts must not share a cache entry")
		assert.NotEqual(t, identityTokenType.ComputeID(hashA), identityTokenType.ComputeID(hashB))
	})

	t.Run("requests for two roles resolve one cached entry", func(t *testing.T) {
		mount := mountStubAuthMethod(t, core, "jwt-key/", "jwt")
		te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
			TokenValue: sampleJWT, MountAccessor: mount.Accessor,
			PrincipalID: "test-user", ExpireAt: time.Now().Add(time.Hour),
		})
		require.NoError(t, err)
		backend := &mockTransparentModeProvider{transparentMode: true, autoAuthPath: "auth/jwt-key/"}
		for _, role := range []string{"reader", "writer"} {
			req := &logical.Request{ClientToken: sampleJWT}
			require.NoError(t, core.handleTransparentAuth(ctx, req, backend, role))
			assert.Equal(t, te.ID, req.TokenEntry().ID, "role %q", role)
			assert.Equal(t, role, req.RequestedRole)
		}
	})
}

// mockStreamBodyParserBackend implements logical.Backend and logical.StreamBodyParser
type mockStreamBodyParserBackend struct {
	mockBackendWithStreamingPaths
	parseStreamBody bool
}

func (m *mockStreamBodyParserBackend) ShouldParseStreamBody(_ *http.Request) bool {
	return m.parseStreamBody
}

// deadlineRecordingWriter records the connection deadlines set on it.
// httptest.ResponseRecorder supports neither, so it cannot tell "cleared"
// apart from "never attempted".
type deadlineRecordingWriter struct {
	http.ResponseWriter
	read  []time.Time
	write []time.Time
}

func newDeadlineRecordingWriter() *deadlineRecordingWriter {
	return &deadlineRecordingWriter{ResponseWriter: httptest.NewRecorder()}
}

func (d *deadlineRecordingWriter) SetReadDeadline(t time.Time) error {
	d.read = append(d.read, t)
	return nil
}

func (d *deadlineRecordingWriter) SetWriteDeadline(t time.Time) error {
	d.write = append(d.write, t)
	return nil
}

// bodyReadRecordingBackend records the deadlines in force at the moment the
// request body is buffered, which is the ordering the fix depends on and
// which asserting only the end state would not catch.
type bodyReadRecordingBackend struct {
	*mockStreamBodyParserBackend
	w             *deadlineRecordingWriter
	readAtBuffer  []time.Time
	writeAtBuffer []time.Time
}

func (b *bodyReadRecordingBackend) ShouldParseStreamBody(r *http.Request) bool {
	b.readAtBuffer = append([]time.Time{}, b.w.read...)
	b.writeAtBuffer = append([]time.Time{}, b.w.write...)
	return b.mockStreamBodyParserBackend.ShouldParseStreamBody(r)
}

// TestHandleNonLoginRequest_StreamingClearsConnectionDeadlines pins the fix
// for the listener deadlines severing proxied traffic, including the ordering
// it turns on: the write deadline goes immediately, while the read deadline
// is held to a finite window across the pre-authentication body buffering and
// only removed once the body is in hand. Clearing the read deadline up front
// would leave an unauthenticated dribbler unbounded; leaving it armed would
// tear down an idle stream.
func TestHandleNonLoginRequest_StreamingClearsConnectionDeadlines(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	w := newDeadlineRecordingWriter()
	backend := &bodyReadRecordingBackend{
		mockStreamBodyParserBackend: &mockStreamBodyParserBackend{parseStreamBody: true},
		w:                           w,
	}
	entry := &MountEntry{
		Path:        "vault/",
		Type:        "vault",
		Class:       mountClassProvider,
		UUID:        "vault-deadline-uuid",
		Accessor:    "vault_deadline",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}
	view := &mockBarrierView{prefix: "provider/vault-deadline-uuid/"}
	require.NoError(t, core.router.Mount("vault/", backend, entry, view))

	t.Run("streaming request sheds the write deadline and windows the read", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/pki/issue/my-role", strings.NewReader(`{"key":"value"}`))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			Path:           "vault/gateway/v1/pki/issue/my-role",
			Operation:      logical.CreateOperation,
			HTTPRequest:    httpReq,
			ResponseWriter: logical.NewStatusRecordingWriter(w),
		}

		// Authorization fails after this point; the deadline work is all
		// ahead of it.
		_, _, _ = core.handleNonLoginRequest(ctx, req)

		require.True(t, req.Streamed)

		require.Len(t, w.write, 1, "the write deadline truncates a proxied response mid-flight")
		assert.True(t, w.write[0].IsZero())

		require.Len(t, w.read, 2, "the read deadline is windowed across the buffering, then removed")
		assert.False(t, w.read[0].IsZero(), "an unauthenticated dribbler must stay bounded while the body is read")
		assert.True(t, w.read[1].IsZero(), "an armed read deadline tears down an idle stream")

		// The ordering is the point: at the moment the body was buffered the
		// window was already in force and had not yet been lifted.
		require.Len(t, backend.writeAtBuffer, 1, "the write deadline must be gone before the body is read")
		require.Len(t, backend.readAtBuffer, 1, "the body must be read inside the window, not after it lifts")
		assert.False(t, backend.readAtBuffer[0].IsZero())
	})

	t.Run("control-plane request keeps its caps", func(t *testing.T) {
		w := newDeadlineRecordingWriter()
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/seal-status", nil)
		req := &logical.Request{
			Path:           "sys/seal-status",
			Operation:      logical.ReadOperation,
			HTTPRequest:    httpReq,
			ResponseWriter: logical.NewStatusRecordingWriter(w),
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)

		assert.False(t, req.Streamed)
		assert.Empty(t, w.write, "clearing the write deadline for the whole API would remove the control plane's bound")
		assert.Empty(t, w.read)
	})
}

// TestHandleNonLoginRequest_StreamingBodyParsing tests opt-in body parsing for streaming requests
func TestHandleNonLoginRequest_StreamingBodyParsing(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Mount backend that opts into stream body parsing
	backend := &mockStreamBodyParserBackend{parseStreamBody: true}
	entry := &MountEntry{
		Path:        "vault/",
		Type:        "vault",
		Class:       mountClassProvider,
		UUID:        "vault-uuid",
		Accessor:    "vault_12345678",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}
	view := &mockBarrierView{prefix: "provider/vault-uuid/"}
	err := core.router.Mount("vault/", backend, entry, view)
	require.NoError(t, err)

	t.Run("streaming request with JSON body populates req.Data", func(t *testing.T) {
		body := `{"key": "value", "ttl": "1h"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/pki/issue/my-role", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/v1/pki/issue/my-role",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		// Will fail auth, but req.Data should be populated before that
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Streamed)
		assert.Equal(t, "value", req.Data["key"])
		assert.Equal(t, "1h", req.Data["ttl"])
	})

	t.Run("streaming request with form-urlencoded body populates req.Data", func(t *testing.T) {
		body := `name=test&ttl=2h`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/secret/data/mykey", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/v1/secret/data/mykey",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Streamed)
		assert.Equal(t, "test", req.Data["name"])
		assert.Equal(t, "2h", req.Data["ttl"])
	})

	t.Run("streaming request with JSON labelled a form is refused", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/secret/data/mykey", strings.NewReader(`{"data": {"k": "v"}}`))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/v1/secret/data/mykey",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Error())
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Error()))
		assert.Contains(t, resp.Error().Error(), "send it as application/json")
	})

	t.Run("streaming request body is restored after parsing", func(t *testing.T) {
		body := `{"key": "value"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/test",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		restoredBody, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, body, string(restoredBody))
	})

	t.Run("streaming request with binary content type skips parsing", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/upload", strings.NewReader("binary data"))
		httpReq.Header.Set("Content-Type", "application/octet-stream")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/upload",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Streamed)
		// Data map is initialized (for query params) but binary body is not parsed into it
		assert.Empty(t, req.Data)
	})

	t.Run("streaming request whose query string Go can't read in full is refused", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/secret/data/mykey?x=1;version=2", strings.NewReader(`{"key": "value"}`))
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/v1/secret/data/mykey",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Error())
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Error()))
		assert.Contains(t, resp.Error().Error(), "query string can't be read in full")
	})

	t.Run("streaming request with a field name that isn't plain is refused", func(t *testing.T) {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/gateway/v1/secret/data/mykey", strings.NewReader("key=a&[key]=b"))
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		httpReq.Header.Set("X-Vault-Token", "test-token")
		req := &logical.Request{
			Path:        "vault/gateway/v1/secret/data/mykey",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Error())
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Error()))
		assert.Contains(t, resp.Error().Error(), "field name Warden can't read for certain")
	})

	t.Run("streaming request to a backend that parses nothing is not checked", func(t *testing.T) {
		noParse := &MountEntry{
			Path: "noparse/", Type: "mcp", Class: mountClassProvider,
			UUID: "noparse-uuid", Accessor: "mcp_12345678",
			NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace,
		}
		require.NoError(t, core.router.Mount("noparse/", &mockStreamBodyParserBackend{}, noParse, &mockBarrierView{prefix: "provider/noparse-uuid/"}))
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/noparse/gateway/x?x=1;version=2&[key]=a", strings.NewReader(`{"key": "value"}`))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			Path:        "noparse/gateway/x",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Streamed)
		assert.Empty(t, req.Data, "nothing from the URL reaches policy")
		if resp != nil && resp.Error() != nil {
			assert.NotContains(t, resp.Error().Error(), "query string")
			assert.NotContains(t, resp.Error().Error(), "field name")
		}
	})
}

// A gateway removes the headers Connection names, so a gateway request that
// names Content-Type there is refused, before its body is read and whether or
// not the backend parses bodies.
func TestHandleNonLoginRequest_StreamingConnectionNamesContentType(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	for name, parses := range map[string]bool{"parses": true, "noparse": false} {
		entry := &MountEntry{
			Path: name + "/", Type: "vault", Class: mountClassProvider,
			UUID: name + "-uuid", Accessor: "vault_" + name,
			NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace,
		}
		require.NoError(t, core.router.Mount(name+"/", &mockStreamBodyParserBackend{parseStreamBody: parses}, entry, &mockBarrierView{prefix: "provider/" + name + "-uuid/"}))
	}
	send := func(mount, method, contentType string, connection ...string) (*logical.Request, *logical.Response) {
		httpReq := httptest.NewRequest(method, "/v1/"+mount+"/gateway/x", strings.NewReader(`{"key": "value"}`))
		httpReq.Header.Set("Content-Type", contentType)
		httpReq.Header["Connection"] = connection
		req := &logical.Request{Path: mount + "/gateway/x", Operation: logical.CreateOperation, HTTPRequest: httpReq}
		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		return req, resp
	}

	for _, tc := range []struct {
		name, mount, method, contentType string
		connection                       []string
	}{
		{"parsed body", "parses", http.MethodPost, "application/json", []string{"Content-Type"}},
		{"label core doesn't parse", "parses", http.MethodPost, "multipart/form-data; boundary=b", []string{"Content-Type"}},
		{"any case, on a later line", "parses", http.MethodPut, "application/json", []string{"keep-alive", "close, content-type"}},
		{"backend that parses nothing", "noparse", http.MethodPost, "application/json", []string{"Content-Type"}},
		{"method core parses no body on", "parses", http.MethodDelete, "application/json", []string{"Content-Type"}},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			req, resp := send(tc.mount, tc.method, tc.contentType, tc.connection...)
			require.NotNil(t, resp)
			require.ErrorIs(t, resp.Error(), errConnectionNamesContentType)
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Error()))
			assert.Empty(t, req.Data)
			body, err := io.ReadAll(req.HTTPRequest.Body)
			require.NoError(t, err)
			assert.Equal(t, `{"key": "value"}`, string(body), "refused before the body is read")
		})
	}

	t.Run("other names are not", func(t *testing.T) {
		req, resp := send("parses", http.MethodPost, "application/json", "keep-alive, X-Trace", "Upgrade")
		assert.Equal(t, "value", req.Data["key"])
		if resp != nil {
			assert.NotErrorIs(t, resp.Error(), errConnectionNamesContentType)
		}
	})
}

// limitedStreamBodyParserBackend is a body-parsing streaming backend that reports its
// own body cap, as an httpproxy mount does.
type limitedStreamBodyParserBackend struct {
	mockStreamBodyParserBackend
	limit int64
}

func (b *limitedStreamBodyParserBackend) StreamBodyLimit(*http.Request) int64 { return b.limit }

// Through handleNonLoginRequest: the backend's own cap, not core's 32 MB, governs how
// much of a streamed body is buffered for policy, in both directions.
func TestHandleNonLoginRequest_StreamingBodyParsingUsesTheBackendCap(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	mount := func(t *testing.T, name string, limit int64) {
		t.Helper()
		backend := &limitedStreamBodyParserBackend{mockStreamBodyParserBackend: mockStreamBodyParserBackend{parseStreamBody: true}, limit: limit}
		entry := &MountEntry{
			Path: name + "/", Type: "rest", Class: mountClassProvider,
			UUID: name + "-uuid", Accessor: "rest_" + name,
			NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace,
		}
		require.NoError(t, core.router.Mount(name+"/", backend, entry, &mockBarrierView{prefix: "provider/" + name + "-uuid/"}))
	}
	streamed := func(path, body string) *logical.Request {
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/"+path, strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		return &logical.Request{Path: path, Operation: logical.CreateOperation, HTTPRequest: httpReq}
	}

	t.Run("a cap below core's refuses what it would have parsed", func(t *testing.T) {
		mount(t, "small", 64)
		req := streamed("small/gateway/x", `{"memo":"`+strings.Repeat("x", 128)+`"}`)
		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Error())
		assert.Equal(t, http.StatusRequestEntityTooLarge, logical.GetErrorCode(resp.Error()))
		assert.Contains(t, resp.Error().Error(), "64 bytes")
	})

	t.Run("a cap above core's parses a body core's would have refused", func(t *testing.T) {
		mount(t, "large", 40<<20)
		pad := strings.Repeat("x", 33<<20)
		req := streamed("large/gateway/x", `{"amount":50,"pad":"`+pad+`"}`)
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.Equal(t, float64(50), req.Data["amount"], "a 33 MB body on a 40 MB mount reaches policy")
	})
}

// TestCheckToken_ConcurrentRequests tests that multiple concurrent requests
// with the same valid root token all succeed. This reproduces a bug where
// only the first concurrent request succeeds and subsequent ones get 403.
func TestCheckToken_ConcurrentRequests(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Generate root token
	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)
	require.NotEmpty(t, rootToken)

	const numGoroutines = 10
	var wg sync.WaitGroup
	errs := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := &logical.Request{
				Path:        "sys/providers",
				Operation:   logical.ReadOperation,
				ClientToken: rootToken,
			}
			_, _, _, err := core.CheckToken(ctx, req, false)
			if err != nil {
				errs <- err
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent CheckToken failed: %v", err)
	}
}

// TestHandleRequest_ConcurrentWithRootToken tests that concurrent HandleRequest
// calls with a valid root token all succeed end-to-end through the HTTP pipeline.
func TestHandleRequest_ConcurrentWithRootToken(t *testing.T) {
	core := createTestCore(t)

	// Generate root token
	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	const numGoroutines = 10
	var wg sync.WaitGroup
	results := make(chan int, numGoroutines) // collect status codes

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/providers?warden-list=true", nil)
			httpReq.Header.Set("X-Warden-Token", rootToken)
			req := &logical.Request{
				Path:        "sys/providers",
				Operation:   logical.ListOperation,
				HTTPRequest: httpReq,
			}
			resp, err := core.HandleRequest(context.Background(), req)
			if err != nil {
				results <- -1
				return
			}
			if resp == nil {
				results <- 0
				return
			}
			results <- resp.StatusCode
		}()
	}

	wg.Wait()
	close(results)

	failures := 0
	for code := range results {
		// 200 or 0 (StatusCode not explicitly set = OK) are acceptable
		if code != http.StatusOK && code != 0 {
			failures++
			t.Errorf("concurrent HandleRequest returned unexpected status: %d", code)
		}
	}
	if failures > 0 {
		t.Errorf("%d out of %d concurrent requests failed", failures, numGoroutines)
	}
}

// TestTransparentOps_NonStreamingPath tests transparent operations on non-gateway endpoints
func TestTransparentOps_NonStreamingPath(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	jwtMount := mountStubAuthMethod(t, core, "jwt/", "jwt")
	_ = mountStubAuthMethod(t, core, "cert/", "cert")

	// withAutoAuth returns a context in a namespace at path, with a stub auth
	// mount of type typ at auth/<typ>/ that the namespace names its
	// auto_auth_path, and the mount.
	withAutoAuth := func(t *testing.T, id, path, typ string) (context.Context, *MountEntry) {
		ns := &namespace.Namespace{ID: id, UUID: id, Path: path}
		nsCtx := namespace.ContextWithNamespace(context.Background(), ns)
		m := mountStubAuthMethodInNamespace(t, core, typ+"/", typ, ns)
		setAutoAuthPath(t, core, nsCtx, authRoutePrefix+typ+"/")
		return nsCtx, m
	}

	t.Run("X-Warden-Token skips transparent ops", func(t *testing.T) {
		// When X-Warden-Token is set, transparent ops should be skipped entirely,
		// even if namespace has auto_auth_path configured.
		rootToken, err := core.tokenStore.GenerateRootToken()
		require.NoError(t, err)

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/providers?warden-list=true", nil)
		httpReq.Header.Set("X-Warden-Token", rootToken)
		httpReq.Header.Set("X-Warden-Role", "operator")
		req := &logical.Request{
			Path:        "sys/providers",
			Operation:   logical.ListOperation,
			HTTPRequest: httpReq,
		}

		resp, _, err := core.handleNonLoginRequest(ctx, req)
		// Should succeed with root token — transparent ops was skipped
		assert.Nil(t, err)
		if resp != nil {
			assert.NotEqual(t, http.StatusUnauthorized, resp.StatusCode)
		}
		// Transparent flag should NOT be set
		assert.False(t, req.Transparent)
	})

	t.Run("no auth path means normal flow - Bearer treated as Warden token", func(t *testing.T) {
		// No X-Warden-Token, no namespace auto_auth_path.
		// Authorization: Bearer should be treated as a Warden token (normal flow).
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/providers", nil)
		httpReq.Header.Set("Authorization", "Bearer some-warden-token")
		req := &logical.Request{
			Path:        "sys/providers",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		// Should NOT be marked transparent
		assert.False(t, req.Transparent)
		// ClientToken should be the Bearer value (extracted by extractToken)
		assert.Equal(t, "some-warden-token", req.ClientToken)
	})

	t.Run("JWT transparent ops with namespace auto_auth_path triggers implicit auth", func(t *testing.T) {
		// Sends Authorization: Bearer <JWT> with namespace auto_auth_path configured.
		// The stub mount handles no login, so this fails — but it proves
		// transparent ops was triggered (req.Transparent is set).
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.test-sig-ops"

		nsCtx, _ := withAutoAuth(t, "test-ns-trigger", "trigger/", "jwt")

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		httpReq.Header.Set("Authorization", "Bearer "+sampleJWT)
		httpReq.Header.Set("X-Warden-Role", "operator")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(nsCtx, req)
		// Should fail because the stub mount handles no login, but transparent flag is set
		require.NotNil(t, resp)
		assert.True(t, req.Transparent, "request should be marked as transparent")
	})

	t.Run("JWT transparent ops with cached token succeeds", func(t *testing.T) {
		// Pre-create a cached token in root namespace, then verify transparent ops finds it.
		// The cache must be populated with the mount's accessor so the lookup hash matches.
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjYWNoZWQtdXNlciJ9.cached-sig"

		authData := &AuthData{
			TokenValue:    sampleJWT,
			MountAccessor: jwtMount.Accessor,
			PrincipalID:   "cached-user",
			ExpireAt:      time.Now().Add(24 * time.Hour),
		}
		te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, authData)
		require.NoError(t, err)
		require.NotNil(t, te)

		// The root namespace names its auto_auth_path to trigger transparent ops.
		setAutoAuthPath(t, core, ctx, "auth/jwt/")
		t.Cleanup(func() { setAutoAuthPath(t, core, ctx, "") })

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		httpReq.Header.Set("Authorization", "Bearer "+sampleJWT)
		httpReq.Header.Set("X-Warden-Role", "ops-reader")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Transparent)
		assert.NotNil(t, req.TokenEntry())
		assert.Equal(t, te.ID, req.TokenEntry().ID)
	})

	t.Run("no credential with auto_auth_path returns auth error", func(t *testing.T) {
		// No JWT, no cert — namespace points at a mounted cert auth method
		// but no client cert was forwarded, so transparent-auth bails with
		// the credential-mismatch error from the mount-type-keyed dispatch.
		nsCtx, _ := withAutoAuth(t, "test-ns-nocred", "nocred/", "cert")

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		httpReq.Header.Set("X-Warden-Role", "agent")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		resp, _, _ := core.handleNonLoginRequest(nsCtx, req)
		require.NotNil(t, resp)
		assert.True(t, req.Transparent)
		assert.NotNil(t, resp.Err)
		assert.Contains(t, resp.Err.Error(), "requires a TLS client certificate and the request presents none")
	})

	t.Run("namespace auto_auth_path triggers transparent ops", func(t *testing.T) {
		// A namespace whose identity config names its auto_auth_path.
		nsCtx, _ := withAutoAuth(t, "test-ns-id", "team-a/", "jwt")

		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJucy11c2VyIn0.ns-sig"

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		httpReq.Header.Set("Authorization", "Bearer "+sampleJWT)
		httpReq.Header.Set("X-Warden-Role", "operator")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(nsCtx, req)
		assert.True(t, req.Transparent)
	})

	t.Run("role query param takes precedence over X-Warden-Role header", func(t *testing.T) {
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwcmVjLXVzZXIifQ.prec-sig"

		// A non-root namespace naming the jwt auth method mounted there.
		nsCtx, precMount := withAutoAuth(t, "test-ns-prec", "prec/", "jwt")

		// Pre-create the cached admission token: one for the credential at
		// the mount, whatever role a request asks for. Token namespace is root
		// (the fake `prec/` namespace isn't in the namespace store, so token
		// resolution would fail), but the cache key uses the per-mount
		// accessor — which is what performImplicitAuth threads in.
		_, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
			TokenValue:    sampleJWT,
			MountAccessor: precMount.Accessor,
			PrincipalID:   "prec-user",
			ExpireAt:      time.Now().Add(24 * time.Hour),
		})
		require.NoError(t, err)

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources?role=from-query", nil)
		httpReq.Header.Set("Authorization", "Bearer "+sampleJWT)
		httpReq.Header.Set("X-Warden-Role", "from-header")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(nsCtx, req)
		assert.True(t, req.Transparent)
		require.NotNil(t, req.TokenEntry())
		assert.Equal(t, "from-query", req.RequestedRole)
	})

	t.Run("X-Warden-Role header used when no role query param", func(t *testing.T) {
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmYWxsYmFjay11c2VyIn0.fallback-sig"

		nsCtx, fallbackMount := withAutoAuth(t, "test-ns-fallback", "fallback/", "jwt")

		authData := &AuthData{
			TokenValue:    sampleJWT,
			MountAccessor: fallbackMount.Accessor,
			PrincipalID:   "fallback-user",
			ExpireAt:      time.Now().Add(24 * time.Hour),
		}
		// Token namespace is root (the fake `fallback/` namespace isn't in
		// the namespace store); cache key uses the per-mount accessor.
		_, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, authData)
		require.NoError(t, err)

		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		httpReq.Header.Set("Authorization", "Bearer "+sampleJWT)
		httpReq.Header.Set("X-Warden-Role", "from-header")
		req := &logical.Request{
			Path:        "sys/cred/sources",
			Operation:   logical.ReadOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(nsCtx, req)
		assert.True(t, req.Transparent)
		require.NotNil(t, req.TokenEntry())
		assert.Equal(t, "from-header", req.RequestedRole)
	})

	// operate sends a control-plane request in root with bearer and role.
	operate := func(t *testing.T, bearer, role string) (*logical.Request, *logical.Response) {
		httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/cred/sources", nil)
		if bearer != "" {
			httpReq.Header.Set("Authorization", "Bearer "+bearer)
		}
		if role != "" {
			httpReq.Header.Set("X-Warden-Role", role)
		}
		req := &logical.Request{Path: "sys/cred/sources", Operation: logical.ReadOperation, HTTPRequest: httpReq}
		resp, _, _ := core.handleNonLoginRequest(ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Err)
		return req, resp
	}

	// A mount enabled again at the named path is another accessor: it isn't
	// adopted by its path, and the request is refused saying why. With no
	// role, or no credential, the request is refused as before.
	t.Run("a mount disabled and enabled again is refused", func(t *testing.T) {
		mountRawCredentialBackend(t, core, ctx, "ci-fake", "ci/", "")
		setAutoAuthPath(t, core, ctx, "auth/ci/")
		t.Cleanup(func() { setAutoAuthPath(t, core, ctx, "") })
		require.NoError(t, core.unmount(ctx, "ci/", mountClassAuth))
		mountRawCredentialBackend(t, core, ctx, "ci-fake", "ci/", "")
		sampleJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZ2Fpbi11c2VyIn0.again-sig"
		warnings := &lockedBuffer{}
		quiet := core.logger
		core.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{warnings}},
			logger.GatedWriterConfig{InitialState: logger.GateOpen})
		t.Cleanup(func() { core.logger = quiet })
		const failed = "transparent operations auth failed"

		req, resp := operate(t, sampleJWT, "operator")
		assert.False(t, req.Transparent, "no mount is called")
		assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
		assert.Contains(t, resp.Err.Error(), `the namespace's auto_auth_path names no auth mount now`)
		assert.NotContains(t, resp.Err.Error(), "auth/ci/", "the path is the log's, not the caller's")
		assert.Equal(t, 1, strings.Count(warnings.String(), failed))
		assert.Contains(t, warnings.String(), "auth/ci/")

		// No role, no credential: a scanner's requests, logged at debug.
		_, resp = operate(t, sampleJWT, "")
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
		assert.Contains(t, resp.Err.Error(), noRoleSelectedOperations)

		_, resp = operate(t, "", "")
		assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
		assert.Contains(t, resp.Err.Error(), errNoImplicitCredential.Error())
		assert.Equal(t, 1, strings.Count(warnings.String(), failed), "neither is a warning")
	})

	// The identity config names an auth mount; one that names a provider
	// mount, written past the API's check, admits nothing.
	t.Run("a provider mount is refused", func(t *testing.T) {
		mountGateway(t, core, "gw/", &gwProvider{mockTransparentModeProvider{transparentMode: true}})
		gw := core.router.MatchingMountEntry(ctx, "gw/")
		require.NotNil(t, gw)
		require.NoError(t, core.identityStore.SetIdentityConfig(ctx, &identityConfig{AutoAuthMount: gw.Accessor, AutoAuthPath: "gw/"}))
		t.Cleanup(func() { setAutoAuthPath(t, core, ctx, "") })

		e, named := core.namespaceAuthMount(ctx, namespace.RootNamespace)
		assert.Nil(t, e)
		assert.Equal(t, "gw/", named)
		req, resp := operate(t, "eyJ.any.token", "operator")
		assert.False(t, req.Transparent)
		assert.Contains(t, resp.Err.Error(), `auto_auth_path names no auth mount now`)
	})

	t.Run("the lookup allocates nothing in root", func(t *testing.T) {
		setAutoAuthPath(t, core, ctx, "auth/jwt/")
		t.Cleanup(func() { setAutoAuthPath(t, core, ctx, "") })
		e, _ := core.namespaceAuthMount(ctx, namespace.RootNamespace)
		require.NotNil(t, e)
		assert.Equal(t, jwtMount.Accessor, e.Accessor)
		assert.Zero(t, testing.AllocsPerRun(1000, func() { core.namespaceAuthMount(ctx, namespace.RootNamespace) }))
	})
}

// authNSEnv is a root namespace whose auto_auth_path is a real jwt mount, a
// virtual group of root granting warden-admin to every agent it admits, and
// the namespaces acme/, acme/dev/ and beta/, which name none.
type authNSEnv struct {
	*jwtEnv
	audit *accessAuditRecorder
	jwt   string
	acme  *namespace.Namespace
}

func newAuthNSEnv(t *testing.T) *authNSEnv {
	t.Helper()
	e := &authNSEnv{jwtEnv: newJWTEnv(t, ""), audit: &accessAuditRecorder{}}
	e.c.auditManager = e.audit
	e.mount("jwt/", nil)
	setAutoAuthPath(t, e.c, e.ctx, "auth/jwt/")
	_, err := e.c.identityStore.CreateGroup(e.ctx, &logical.Group{Name: "platform", Type: logical.GroupTypeVirtual,
		Roles: []string{"warden-admin"}, Rules: []logical.GroupRule{{"mount": {"auth/jwt/"}}}})
	require.NoError(t, err)
	for _, p := range []string{"acme/", "acme/dev/", "beta/"} {
		require.NoError(t, e.c.namespaceStore.SetNamespace(rootCtx(), &namespace.Namespace{Path: p}))
	}
	e.acme, err = e.c.namespaceStore.GetNamespaceByPath(rootCtx(), "acme/")
	require.NoError(t, err)
	e.jwt = e.token("terraform", "")
	return e
}

// do sends op on path (namespace prefix included) through the request path,
// with the env's JWT as a bearer and the role warden-admin, then headers; an
// empty value removes a header.
func (e *authNSEnv) do(op logical.Operation, path string, headers map[string]string) (*logical.Response, *logical.Request) {
	e.t.Helper()
	method := map[logical.Operation]string{logical.ReadOperation: http.MethodGet, logical.CreateOperation: http.MethodPost}[op]
	hr := httptest.NewRequest(method, "/v1/"+path, nil)
	hr.Header.Set("Authorization", "Bearer "+e.jwt)
	hr.Header.Set("X-Warden-Role", "warden-admin")
	for k, v := range headers {
		if v == "" {
			hr.Header.Del(k)
		} else {
			hr.Header.Set(k, v)
		}
	}
	req := &logical.Request{Path: path, Operation: op, HTTPRequest: hr}
	resp, _ := e.c.HandleRequest(context.Background(), req)
	return resp, req
}

// X-Warden-Auth-Namespace: a raw credential is checked in the ancestor the
// request names, whose auto_auth_path admits it and whose groups grant its
// role; that role's policy reaches down, as a ticket's does. Without the
// header nothing changes. The header is refused with 400 for a namespace that
// isn't the request's own or an ancestor, one that names no auto_auth_path,
// next to a ticket or a Warden token, and on a provider's gateway or access
// paths.
func TestTransparentOps_AuthNamespace(t *testing.T) {
	e := newAuthNSEnv(t)
	root := map[string]string{"X-Warden-Auth-Namespace": "/"}

	t.Run("an agent of root writes in acme/, and is refused without the header", func(t *testing.T) {
		resp, req := e.do(logical.CreateOperation, "acme/sys/namespaces/team", root)
		require.Nil(t, resp.Err)
		assert.Equal(t, http.StatusCreated, status(resp))
		require.NotNil(t, req.RoleGrant())
		assert.True(t, req.RoleGrant().Granted(), req.RoleGrant().DeniedReason)
		team, err := e.c.namespaceStore.GetNamespaceByPath(rootCtx(), "acme/team/")
		require.NoError(t, err)
		assert.NotNil(t, team)

		entry := e.audit.requestFor(t, "sys/namespaces/team")
		assert.Equal(t, e.acme.ID, entry.Request.NamespaceID)
		require.NotNil(t, entry.Auth)
		assert.Equal(t, namespace.RootNamespaceID, entry.Auth.NamespaceID, "the namespace the credential was checked in")
		assert.Equal(t, "warden-admin", entry.Auth.RoleName)

		resp, req = e.do(logical.CreateOperation, "acme/sys/namespaces/other", nil)
		assert.Equal(t, http.StatusForbidden, status(resp), "acme/ names no auto_auth_path: the bearer is not a Warden token")
		assert.False(t, req.Transparent)
	})

	t.Run("a namespace that isn't the request's own or an ancestor is 400", func(t *testing.T) {
		for _, name := range []string{"beta", "acme/dev", "ac", "nope"} {
			resp, req := e.do(logical.CreateOperation, "acme/sys/namespaces/x", map[string]string{"X-Warden-Auth-Namespace": name})
			assert.Equal(t, http.StatusBadRequest, status(resp), name)
			require.Error(t, resp.Err, name)
			assert.Equal(t, fmt.Sprintf("X-Warden-Auth-Namespace: namespace %q is neither this namespace nor one of its ancestors", name),
				resp.Err.Error(), name)
			assert.Nil(t, req.TokenEntry(), name)
		}
		resp, _ := e.do(logical.CreateOperation, "acme/dev/sys/namespaces/x", map[string]string{"X-Warden-Auth-Namespace": "acme"})
		assert.Equal(t, http.StatusBadRequest, status(resp))
		assert.Equal(t, `X-Warden-Auth-Namespace names namespace "acme", which sets no auto_auth_path`, resp.Err.Error())
	})

	t.Run("next to a ticket or a Warden token it is 400", func(t *testing.T) {
		for name, h := range map[string]map[string]string{
			"a ticket as a bearer":   {"Authorization": "Bearer " + ticketValuePrefix + "x"},
			"a ticket on the header": {"Authorization": "", "X-Warden-Token": ticketValuePrefix + "x"},
			"a Warden token":         {"Authorization": "", "X-Warden-Token": "wds_x"},
		} {
			h["X-Warden-Auth-Namespace"] = "/"
			resp, req := e.do(logical.CreateOperation, "acme/sys/namespaces/x", h)
			assert.Equal(t, http.StatusBadRequest, status(resp), name)
			assert.Equal(t, "X-Warden-Auth-Namespace is not taken with a Warden token or a ticket: they name their own namespace",
				resp.Err.Error(), name)
			assert.Nil(t, req.TokenEntry(), name)
		}
	})

	t.Run("on a provider's gateway or access path it is 400", func(t *testing.T) {
		mountGateway(t, e.c, "gw/", &gwProvider{mockTransparentModeProvider{transparentMode: true, autoAuthPath: "auth/jwt/"}})
		mountAccessTestBackend(t, e.c, "auth/jwt/")
		for _, path := range []string{"gw/gateway/x", "db/access/ro"} {
			hr := httptest.NewRequest(http.MethodGet, "/v1/"+path, nil)
			hr.Header.Set("Authorization", "Bearer "+e.jwt)
			hr.Header.Set("X-Warden-Role", "reader")
			hr.Header.Set("X-Warden-Auth-Namespace", "/")
			req := &logical.Request{Path: path, Operation: logical.ReadOperation, HTTPRequest: hr}
			resp, _, _ := e.c.handleNonLoginRequest(e.ctx, req)
			require.NotNil(t, resp, path)
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err), path)
			assert.Contains(t, resp.Err.Error(), "is not taken on a provider's gateway or access paths", path)
			assert.Nil(t, req.TokenEntry(), path)
		}
	})

	t.Run("discovery in acme/ lists the roles root's groups grant", func(t *testing.T) {
		resp, _ := e.do(logical.ReadOperation, "acme/sys/introspect/roles", root)
		require.NoError(t, resp.Err)
		assert.Equal(t, []string{"warden-admin"}, roleNames(resp.Data["roles"].([]admittedRole)))
		// As for a ticket of an ancestor, the role-less entry runs under the
		// request's built-in policies, and names the mount that admitted it.
		entry := e.audit.requestFor(t, "sys/introspect/roles")
		assert.Equal(t, e.acme.ID, entry.Auth.NamespaceID)
		require.NotNil(t, entry.Auth.Discovery)
		require.Len(t, entry.Auth.Discovery.AdmittedBy, 1)
		assert.Equal(t, "jwt/", entry.Auth.Discovery.AdmittedBy[0].Mount)

		resp, _ = e.do(logical.ReadOperation, "acme/sys/introspect/roles", nil)
		assert.Equal(t, http.StatusUnauthorized, status(resp), "acme/ admits the credential nowhere")
	})

	t.Run("a namespace with its own value uses it without the header", func(t *testing.T) {
		acmeCtx := namespace.ContextWithNamespace(context.Background(), e.acme)
		require.NoError(t, e.c.mount(acmeCtx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "jwt/"}))
		e.writeConfig(e.created, map[string]any{"jwt_validation_pubkeys": []string{e.pubPEM}, "bound_audiences": "warden"})
		setAutoAuthPath(t, e.c, acmeCtx, "auth/jwt/")

		_, req := e.do(logical.CreateOperation, "acme/sys/namespaces/own", nil)
		assert.True(t, req.Transparent)
		assert.Equal(t, e.acme.ID, e.audit.requestFor(t, "sys/namespaces/own").Auth.NamespaceID, "admitted through acme/'s own mount")

		_, req = e.do(logical.CreateOperation, "acme/sys/namespaces/own-root", root)
		assert.True(t, req.Transparent)
		assert.Equal(t, namespace.RootNamespaceID, e.audit.requestFor(t, "sys/namespaces/own-root").Auth.NamespaceID,
			"and through root's when it names root")
	})

	t.Run("without the header it allocates nothing", func(t *testing.T) {
		req := &logical.Request{HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/sys/providers", nil)}
		req.HTTPRequest.Header.Set("Authorization", "Bearer "+e.jwt)
		assert.Zero(t, testing.AllocsPerRun(1000, func() { _, _ = e.c.authNamespace(e.ctx, req, false) }))
	})
}

// On a path whose handler declares a role field, role= is the handler's
// parameter and X-Warden-Role selects: an agent filtering the group list by a
// role it doesn't hold lists, where it was refused as that role. Elsewhere
// role= still selects. Deciding allocates nothing in root.
func TestTransparentOps_RoleFilterIsNotASelector(t *testing.T) {
	e := newAuthNSEnv(t)
	_, err := e.c.roleStore.Create(e.ctx, &logical.Role{Name: "reader"})
	require.NoError(t, err)
	_, err = e.c.identityStore.CreateGroup(e.ctx, &logical.Group{Name: "readers", Type: logical.GroupTypeVirtual,
		Roles: []string{"reader"}, Rules: []logical.GroupRule{{"mount": {"auth/jwt/"}, "sub": {"nobody"}}}})
	require.NoError(t, err)

	list := func(path string) (*logical.Response, *logical.Request) {
		hr := httptest.NewRequest(http.MethodGet, "/v1/"+path+"?list=true&role=reader", nil)
		hr.Header.Set("Authorization", "Bearer "+e.jwt)
		hr.Header.Set("X-Warden-Role", "warden-admin")
		req := &logical.Request{Path: path, Operation: logical.ListOperation, HTTPRequest: hr,
			Data: map[string]any{"role": "reader"}}
		resp, _ := e.c.HandleRequest(context.Background(), req)
		return resp, req
	}

	resp, req := list("sys/identity/group")
	require.NotNil(t, resp)
	require.Nil(t, resp.Err)
	assert.Equal(t, "warden-admin", req.RoleGrant().RoleName, "X-Warden-Role selects")
	assert.Equal(t, []string{"readers"}, resp.Data["keys"], "role= filters")

	resp, _ = list("sys/providers")
	assert.Equal(t, http.StatusForbidden, status(resp), "sys/providers declares no role: role= selects reader, not granted")

	// With no X-Warden-Role, the refusal says role= is the path's filter,
	// rather than ask for the role= the caller sent.
	hr := httptest.NewRequest(http.MethodGet, "/v1/sys/identity/group?list=true&role=reader", nil)
	hr.Header.Set("Authorization", "Bearer "+e.jwt)
	resp, _ = e.c.HandleRequest(context.Background(), &logical.Request{Path: "sys/identity/group",
		Operation: logical.ListOperation, HTTPRequest: hr, Data: map[string]any{"role": "reader"}})
	assert.Equal(t, http.StatusBadRequest, status(resp))
	assert.ErrorContains(t, resp.Err, noRoleSelectedFilter)

	req = &logical.Request{Path: "sys/identity/group", HTTPRequest: httptest.NewRequest(http.MethodGet, "/v1/sys/identity/group", nil),
		Data: map[string]any{"role": "reader"}}
	req.HTTPRequest.Header.Set("X-Warden-Role", "warden-admin")
	assert.Equal(t, "warden-admin", e.c.operationsRole(e.ctx, req))
	if !raceEnabled {
		assert.Zero(t, testing.AllocsPerRun(1000, func() { _ = e.c.operationsRole(e.ctx, req) }))
	}

	// In a child namespace too, the path relative to it.
	acmeCtx := namespace.ContextWithNamespace(context.Background(), e.acme)
	assert.Equal(t, "warden-admin", e.c.operationsRole(acmeCtx, req))
	req.Path = "sys/providers"
	assert.Equal(t, "reader", e.c.operationsRole(acmeCtx, req))
}

// TestHandleNonLoginRequest_StreamingWithoutBodyParsing tests that backends without
// StreamBodyParser do not get body parsing on streaming requests
func TestHandleNonLoginRequest_StreamingWithoutBodyParsing(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Mount backend that does NOT opt into stream body parsing (default)
	backend := &mockBackendWithStreamingPaths{}
	entry := &MountEntry{
		Path:        "aws/",
		Type:        "aws",
		Class:       mountClassProvider,
		UUID:        "aws-uuid-2",
		Accessor:    "aws_87654321",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}
	view := &mockBarrierView{prefix: "provider/aws-uuid-2/"}
	err := core.router.Mount("aws/", backend, entry, view)
	require.NoError(t, err)

	t.Run("streaming request without opt-in does not parse body", func(t *testing.T) {
		body := `{"key": "value"}`
		httpReq := httptest.NewRequest(http.MethodPost, "/v1/aws/gateway/test", strings.NewReader(body))
		httpReq.Header.Set("Content-Type", "application/json")
		req := &logical.Request{
			Path:        "aws/gateway/test",
			Operation:   logical.CreateOperation,
			HTTPRequest: httpReq,
		}

		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.Streamed)
		// req.Data should be nil - body was NOT parsed
		assert.Nil(t, req.Data)
	})
}

// exchangeResolveEnv wires a credential config store into a minimal Core and
// creates a local source plus a token_exchange source, so resolveExchangeInputs
// can read seeded specs. Actor specs must bind to the token_exchange source
// (only that driver consumes an actor token — enforced by ValidateSpec), so use
// seedExchangeSpec for those.
func exchangeResolveEnv(t *testing.T) (*Core, context.Context) {
	t.Helper()
	store, ctx := setupTestCredentialConfigStore(t)
	c := store.core
	c.credConfigStore = store
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "local-src", Type: "local"}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))
	return c, ctx
}

func seedSpec(t *testing.T, c *Core, ctx context.Context, name string, config map[string]string) {
	t.Helper()
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name:   name,
		Type:   "vault_token",
		Source: "local-src",
		Config: credential.NewConfig(config),
	}))
}

// seedExchangeSpec seeds a spec bound to the token_exchange source, required for
// any spec that sets an actor token source.
func seedExchangeSpec(t *testing.T, c *Core, ctx context.Context, name string, config map[string]string) {
	t.Helper()
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name:   name,
		Type:   "vault_token",
		Source: "sts-src",
		Config: credential.NewConfig(config),
	}))
}

// requestWith builds a request carrying the given inbound Warden token and headers.
func requestWith(clientToken string, headers map[string]string) *logical.Request {
	httpReq := httptest.NewRequest("POST", "/v1/x/gateway/foo", nil)
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	return &logical.Request{ClientToken: clientToken, HTTPRequest: httpReq}
}

// teForSpec builds the minimal token entry resolveExchangeInputs needs: the
// bound credential spec name.
func teForSpec(spec string) *logical.TokenEntry {
	return &logical.TokenEntry{CredentialSpec: spec}
}

func TestCreateSpec_RejectsInvalidExchangeConfig(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	// An actor token source without subject_token_source=user_identity is rejected by
	// validateSpec: an actor is only meaningful in the delegation shape.
	err := c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name:   "bad-spec",
		Type:   "vault_token",
		Source: "local-src",
		Config: credential.NewConfig(map[string]string{credential.ConfigActorTokenSource: credential.SourceAgentIdentity}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token-exchange config")
}

// resolveExchangeInputsForTest adapts the pre-chaining calling convention
// (spec taken from te.CredentialSpec) to the per-spec signature these tests target.
func resolveExchangeInputsForTest(c *Core, ctx context.Context, req *logical.Request, te *logical.TokenEntry) (*credential.ExchangeInputs, error) {
	return c.resolveExchangeInputs(ctx, req, te, te.CredentialSpec)
}

func TestResolveExchangeInputs_NoExchangeConfig(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	seedSpec(t, c, ctx, "plain", map[string]string{})

	inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("opaque-token", nil), teForSpec("plain"))
	require.NoError(t, err)
	assert.Nil(t, inputs, "non-exchange specs must yield nil inputs")
}

func TestResolveExchangeInputs_AgentIdentity_JWT(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	seedSpec(t, c, ctx, "auth-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity,
	})

	inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("eyJhbGciOi.payload.sig", nil), teForSpec("auth-spec"))
	require.NoError(t, err)
	require.NotNil(t, inputs)
	assert.Equal(t, "eyJhbGciOi.payload.sig", inputs.SubjectToken)
	assert.Equal(t, credential.TokenTypeJWT, inputs.SubjectTokenType)
	assert.Nil(t, inputs.ResolveSubjectToken, "non-warden_identity sources resolve eagerly")
}

func TestResolveExchangeInputs_AgentIdentity_OpaqueFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	seedSpec(t, c, ctx, "auth-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity,
	})

	_, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque-session-token", nil), teForSpec("auth-spec"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not JWT-authenticated")
}

func TestResolveExchangeInputs_UserIdentity(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	// user_identity forwards the secondary user's validated credential, so it pins to
	// a token_exchange source.
	seedExchangeSpec(t, c, ctx, "user-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
	})

	req := requestWith("opaque-token", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.caller.subject"}
	inputs, err := resolveExchangeInputsForTest(c, ctx, req, teForSpec("user-spec"))
	require.NoError(t, err)
	require.NotNil(t, inputs)
	assert.Equal(t, "eyJ.caller.subject", inputs.SubjectToken)
	assert.Nil(t, inputs.ResolveSubjectToken, "non-warden_identity sources resolve eagerly")
	assert.Empty(t, inputs.ActorToken)
}

func TestResolveExchangeInputs_UserIdentity_MissingFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	seedExchangeSpec(t, c, ctx, "user-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
	})

	// No user principal on the request: user_identity fails closed rather than
	// silently falling back to the agent's identity.
	_, err := resolveExchangeInputsForTest(c, ctx, requestWith("opaque-token", nil), teForSpec("user-spec"))
	require.Error(t, err)
	// The sentinel is what carries the 401 and the WWW-Authenticate challenge, so
	// assert on it rather than on prose.
	assert.ErrorIs(t, err, credential.ErrUserRequired)
}

func TestResolveExchangeInputs_ActorAgentIdentity(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	// Delegation: the user is the subject, the agent's verified inbound JWT is the actor.
	seedExchangeSpec(t, c, ctx, "deleg-auth", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceAgentIdentity,
	})

	req := requestWith("eyJ.agent-jwt", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.user"}
	inputs, err := resolveExchangeInputsForTest(c, ctx, req, teForSpec("deleg-auth"))
	require.NoError(t, err)
	require.NotNil(t, inputs)
	assert.Equal(t, "eyJ.user", inputs.SubjectToken)
	assert.Equal(t, "eyJ.agent-jwt", inputs.ActorToken, "the agent's inbound JWT is reused as the actor")
	assert.Equal(t, credential.TokenTypeJWT, inputs.ActorTokenType)
}

func TestResolveExchangeInputs_ActorAgentIdentity_OpaqueFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	seedExchangeSpec(t, c, ctx, "deleg-auth", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceAgentIdentity,
	})

	// Non-JWT (opaque) inbound token cannot serve as the actor.
	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.user"}
	_, err := resolveExchangeInputsForTest(c, ctx, req, teForSpec("deleg-auth"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not JWT-authenticated")
}

func TestResolveExchangeInputs_WardenIdentity_MintDeferred(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})

	te := &logical.TokenEntry{
		CredentialSpec: "wid-spec",
		PrincipalID:    "spiffe://acme/agent/bot",
		NamespaceID:    "ns1",
		MountAccessor:  "auth_jwt_1",
	}
	// The inbound token is opaque (not a JWT): warden_identity does not reuse it.
	req := requestWith("s.opaque-session", nil)

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
	require.NoError(t, err)
	require.NotNil(t, inputs)

	// The RS256 mint is DEFERRED to a credential-cache miss: no assertion bytes
	// are produced here, but the eager metadata + the lazy provider are set so the
	// cache key is stable and the mint runs only when actually needed.
	assert.Empty(t, inputs.SubjectToken, "assertion must not be minted eagerly")
	require.NotNil(t, inputs.ResolveSubjectToken, "a lazy subject-token provider must be set")
	assert.Equal(t, credential.TokenTypeJWT, inputs.SubjectTokenType)
	assert.Equal(t, wardenSubject(te)+"\x00"+"https://sts.example/aud", inputs.SubjectCacheIdentity)

	// Invoking the provider mints a real JWT assertion (what the Manager does on a miss).
	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tok, "eyJ"), "the provider must mint a JWT assertion")

	// The cache identity is stable across requests and needs no mint to compute.
	inputs2, err := resolveExchangeInputsForTest(c, ctx, req, te)
	require.NoError(t, err)
	assert.Equal(t, inputs.SubjectCacheIdentity, inputs2.SubjectCacheIdentity, "cache identity must be stable")
}

// TestResolveExchangeInputs_ActorWardenIdentity_MintDeferred covers the
// delegation shape: an eager user_identity subject (the user) paired with a
// lazily-minted warden_identity actor (the agent), so the STS receives sub=user,
// act=agent.
func TestResolveExchangeInputs_ActorWardenIdentity_MintDeferred(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedExchangeSpec(t, c, ctx, "obo-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})

	te := &logical.TokenEntry{
		CredentialSpec: "obo-spec",
		PrincipalID:    "spiffe://acme/agent/bot",
		NamespaceID:    "ns1",
		MountAccessor:  "auth_cert_1",
	}
	// cert/SPIFFE agent: the user principal carries the subject token; the agent's own
	// inbound token is an opaque session, distinct from the user token.
	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.user"}

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
	require.NoError(t, err)
	require.NotNil(t, inputs)

	// Subject: the user principal's token — eager.
	assert.Equal(t, "eyJ.user", inputs.SubjectToken)
	assert.Nil(t, inputs.ResolveSubjectToken, "the user_identity subject resolves eagerly")

	// Actor: warden_identity — minted lazily, keyed on the agent identity.
	assert.Empty(t, inputs.ActorToken, "the actor assertion must not be minted eagerly")
	require.NotNil(t, inputs.ResolveActorToken, "a lazy actor-token provider must be set")
	assert.Equal(t, credential.TokenTypeJWT, inputs.ActorTokenType)
	assert.Equal(t, wardenSubject(te)+"\x00"+"https://sts.example/aud", inputs.ActorCacheIdentity)

	// Invoking the provider mints a real JWT whose sub is the agent (the act.sub).
	tok, err := inputs.ResolveActorToken(ctx)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tok, "eyJ"), "the provider must mint a JWT assertion")
	assert.Equal(t, wardenSubject(te), decodeAssertionClaims(t, tok)["sub"])
}

// The actor assertion of a delegation is recorded as signed for the actor slot
// of its spec and source. It names the agent: its sub repeats the principal,
// and it asserts no act chain.
func TestResolveExchangeInputs_ActorAssertionIsRecordedForItsSlot(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	gate, log := testGate()
	c.oidcIssuer = newReadyIssuerWithGate(t, "https://warden-oidc.example", gate)
	seedExchangeSpec(t, c, ctx, "obo-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})
	te := &logical.TokenEntry{CredentialSpec: "obo-spec", PrincipalID: "spiffe://acme/agent/bot", NamespaceID: "ns1", MountAccessor: "auth_cert_1"}
	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{PrincipalID: "alice"}, RawToken: "eyJ.user"}

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
	require.NoError(t, err)
	require.NotNil(t, inputs)
	jwt, err := inputs.ResolveActorToken(ctx)
	require.NoError(t, err)

	got := log.recorded()
	require.Len(t, got, 1)
	a := got[0]
	assert.Equal(t, credential.AssertionKindIdentity, a.Kind)
	assert.Equal(t, "obo-spec", a.SpecName)
	assert.Equal(t, "sts-src", a.SourceName)
	assert.Equal(t, "actor", a.Slot)
	assert.Equal(t, credential.RepeatsPrincipal, a.SubOf)
	assert.Empty(t, a.ActOf)
	assert.Equal(t, jwt, opaque.Reveal(a.JWT))
}

// TestResolveExchangeInputs_WardenIdentity_ResourceDerived proves the resource is
// auto-derived from the federation source/spec config, folded into the cache
// identity, and emitted as the warden_resource claim — all without building a live
// driver, so nothing touches the network on the request path.
func TestResolveExchangeInputs_WardenIdentity_ResourceDerived(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "wid-res", Type: "vault_token", Source: "aws-fed",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			// warden_resource is a default-profile claim, and a new AWS federated
			// spec defaults to aws, which never emits it — so name default.
			credential.ConfigAssertionProfile: credential.DefaultAssertionProfileName,
			"mint_method":                     "secrets_manager",
			"secret_id":                       "prod/db",
		}),
	}))

	te := &logical.TokenEntry{CredentialSpec: "wid-res", PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}
	inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.NoError(t, err)
	require.NotNil(t, inputs)

	const wantRes = "aws-secretsmanager:prod/db"
	assert.Equal(t, wardenSubject(te)+"\x00"+"sts.amazonaws.com"+"\x00res="+wantRes, inputs.SubjectCacheIdentity)

	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	assert.Equal(t, wantRes, decodeAssertionClaims(t, tok)["warden_resource"])
}

// TestResolveExchangeInputs_WardenIdentity_ResourceOverrideAndOptOut verifies the
// explicit assertion_resource override wins over derivation (emitted verbatim,
// colon and all) and that assertion_resource=none suppresses the claim even when
// the spec would otherwise derive one.
// TestResolveExchangeInputs_WardenIdentity_AssertionTTL drives the spec-level
// assertion_ttl through the real setup → mint path: the spec's value is a REQUEST
// the issuer caps at its own AssertionTTL(), so a spec can shorten its assertions
// but never lengthen them past the retired-key pruning window. Unset keeps today's
// behavior exactly — the issuer's lifetime.
func TestResolveExchangeInputs_WardenIdentity_AssertionTTL(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.Equal(t, defaultAssertionTTL, c.oidcIssuer.AssertionTTL(), "precondition: default 5m ceiling")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-ttl", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))

	lifetime := func(name, ttl string) time.Duration {
		t.Helper()
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}
		if ttl != "" {
			cfg[credential.ConfigAssertionTTL] = ttl
		}
		require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
			Name: name, Type: "vault_token", Source: "aws-ttl", Config: credential.NewConfig(cfg),
		}))
		te := &logical.TokenEntry{CredentialSpec: name, PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}
		inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
		require.NoError(t, err)
		tok, err := inputs.ResolveSubjectToken(ctx)
		require.NoError(t, err)
		claims := decodeAssertionClaims(t, tok)
		return time.Duration(claims["exp"].(float64)-claims["iat"].(float64)) * time.Second
	}

	assert.Equal(t, defaultAssertionTTL, lifetime("ttl-unset", ""),
		"unset must keep the issuer's lifetime, exactly as before")
	assert.Equal(t, 90*time.Second, lifetime("ttl-short", "90s"),
		"a spec may request a shorter lifetime")
	assert.Equal(t, defaultAssertionTTL, lifetime("ttl-long", "2h"),
		"a spec asking to outlive the issuer's lifetime is capped, not honoured")
}

func TestResolveExchangeInputs_WardenIdentity_ResourceOverrideAndOptOut(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed2", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	newSpecTE := func(name string, resourceCfg string) *logical.TokenEntry {
		require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
			Name: name, Type: "vault_token", Source: "aws-fed2",
			Config: credential.NewConfig(map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				credential.ConfigAssertionAudience:  "sts.amazonaws.com",
				// assertion_resource is a default-profile feature; a new AWS federated
				// spec defaults to aws, which rejects it — so name default.
				credential.ConfigAssertionProfile:  credential.DefaultAssertionProfileName,
				credential.ConfigAssertionResource: resourceCfg,
				"mint_method":                      "secrets_manager",
				"secret_id":                        "prod/db",
			}),
		}))
		return &logical.TokenEntry{CredentialSpec: name, PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}
	}

	// Explicit override wins over derivation, verbatim.
	teOv := newSpecTE("wid-override", "custom:thing")
	inOv, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), teOv)
	require.NoError(t, err)
	assert.Contains(t, inOv.SubjectCacheIdentity, "\x00res=custom:thing")
	tokOv, err := inOv.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	assert.Equal(t, "custom:thing", decodeAssertionClaims(t, tokOv)["warden_resource"])

	// Opt-out suppresses the claim despite a derivable secret_id.
	teNone := newSpecTE("wid-none", credential.AssertionResourceNone)
	inNone, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), teNone)
	require.NoError(t, err)
	assert.Equal(t, wardenSubject(teNone)+"\x00"+"sts.amazonaws.com", inNone.SubjectCacheIdentity)
	tokNone, err := inNone.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	_, present := decodeAssertionClaims(t, tokNone)["warden_resource"]
	assert.False(t, present, "warden_resource must be absent when opted out")
}

// decodeAssertionClaims base64-decodes the payload segment of a compact JWS so a
// test can inspect the minted assertion's claims without a full JWKS round-trip.
func decodeAssertionClaims(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "expected a compact JWS with three segments")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]interface{}
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

// decodeAssertionHeader base64-decodes the header segment of a compact JWS.
func decodeAssertionHeader(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "expected a compact JWS with three segments")
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var header map[string]interface{}
	require.NoError(t, json.Unmarshal(hdr, &header))
	return header
}

// TestResolveExchangeInputs_WardenIdentity_Algorithm verifies the spec's
// assertion_algorithm selects the signing algorithm (default RS256, opt into
// ES256), reflected in the minted assertion's JWS header.
func TestResolveExchangeInputs_WardenIdentity_Algorithm(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	te := &logical.TokenEntry{CredentialSpec: "", PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}

	cases := []struct {
		name    string
		cfgAlg  string
		wantAlg string
	}{
		{"default is RS256", "", "RS256"},
		{"explicit RS256", "RS256", "RS256"},
		{"explicit ES256", "ES256", "ES256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				credential.ConfigAssertionAudience:  "https://sts.example/aud",
			}
			if tc.cfgAlg != "" {
				cfg[credential.ConfigAssertionAlgorithm] = tc.cfgAlg
			}
			specName := "wid-" + tc.wantAlg + tc.cfgAlg
			seedSpec(t, c, ctx, specName, cfg)
			te.CredentialSpec = specName

			inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
			require.NoError(t, err)
			require.NotNil(t, inputs.ResolveSubjectToken)

			tok, err := inputs.ResolveSubjectToken(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.wantAlg, decodeAssertionHeader(t, tok)["alg"], "assertion header alg")
		})
	}
}

// TestAssertionAlgConstantsMatch guards the string coupling between the credential
// package's spec-config algorithm values and the issuer's supported-alg constants:
// they must be identical, or a spec's algorithm would never match a keyset and the
// mint would fail closed.
func TestAssertionAlgConstantsMatch(t *testing.T) {
	assert.Equal(t, oidcAlgRS256, credential.AssertionAlgRS256)
	assert.Equal(t, oidcAlgES256, credential.AssertionAlgES256)
}

func TestResolveExchangeInputs_WardenIdentity_MetadataProjected(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource:      credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:       "https://sts.example/aud",
		credential.ConfigAssertionMetadataClaims: "team,env",
	})

	teProd := &logical.TokenEntry{
		CredentialSpec: "wid-spec",
		PrincipalID:    "spiffe://acme/agent/bot",
		NamespaceID:    "ns1",
		MountAccessor:  "auth_jwt_1",
		// email is NOT allowlisted and must not reach the assertion.
		Metadata: map[string]string{"team": "payments", "env": "prod", "email": "a@b.co"},
	}
	req := requestWith("s.opaque-session", nil)

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, teProd)
	require.NoError(t, err)
	require.NotNil(t, inputs.ResolveSubjectToken)

	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)
	md, ok := claims["warden_metadata"].(map[string]interface{})
	require.True(t, ok, "warden_metadata claim missing: %v", claims["warden_metadata"])
	assert.Equal(t, "payments", md["team"])
	assert.Equal(t, "prod", md["env"])
	_, leaked := md["email"]
	assert.False(t, leaked, "non-allowlisted metadata must not be projected")
	assert.Len(t, md, 2)

	// A token differing only in projected metadata must get a DIFFERENT cache
	// identity, so it cannot be handed another identity's cached credential.
	teStaging := &logical.TokenEntry{
		CredentialSpec: "wid-spec",
		PrincipalID:    "spiffe://acme/agent/bot",
		NamespaceID:    "ns1",
		MountAccessor:  "auth_jwt_1",
		Metadata:       map[string]string{"team": "payments", "env": "staging"},
	}
	inputsStaging, err := resolveExchangeInputsForTest(c, ctx, req, teStaging)
	require.NoError(t, err)
	assert.NotEqual(t, inputs.SubjectCacheIdentity, inputsStaging.SubjectCacheIdentity,
		"differing projected metadata must isolate the credential cache")
}

func TestResolveExchangeInputs_WardenIdentity_MetadataOverCapFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource:      credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:       "https://sts.example/aud",
		credential.ConfigAssertionMetadataClaims: "blob",
	})

	te := &logical.TokenEntry{
		CredentialSpec: "wid-spec",
		PrincipalID:    "spiffe://acme/agent/bot",
		NamespaceID:    "ns1",
		MountAccessor:  "auth_jwt_1",
		Metadata:       map[string]string{"blob": strings.Repeat("x", maxAssertionMetadataBytes+1)},
	}
	req := requestWith("s.opaque-session", nil)

	_, err := resolveExchangeInputsForTest(c, ctx, req, te)
	require.Error(t, err, "an over-cap metadata projection must fail closed")
	assert.Contains(t, err.Error(), "assertion metadata exceeds")
}

func TestResolveExchangeInputs_WardenIdentity_IssuerNotReadyFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = nil // disabled
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})

	te := &logical.TokenEntry{CredentialSpec: "wid-spec", PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}
	_, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not enabled/ready")
}

// parseJWTClaimsForTest decodes a JWT's (unverified) claim set for assertions.
func parseJWTClaimsForTest(t *testing.T, token string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]interface{}
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

// TestResolveExchangeInputs_WardenUserClaims covers the per-user federation path:
// a warden_identity subject spec with assertion_user_claims projects the user into
// inputs.UserClaims (for driver templating) and discloses it to the assertion,
// which under the default profile makes the user the subject and the agent its
// actor. It also covers the sub-only opt-in and the fail-closed cases.
func TestResolveExchangeInputs_WardenUserClaims(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-user", map[string]string{
		credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:   "https://vault.example/aud",
		credential.ConfigAssertionUserClaims: "username",
	})
	seedSpec(t, c, ctx, "wid-subonly", map[string]string{
		credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:   "https://vault.example/aud",
		credential.ConfigAssertionUserClaims: "sub",
	})

	agentTE := &logical.TokenEntry{CredentialSpec: "wid-user", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1"}
	userTE := &logical.TokenEntry{PrincipalID: "alice-sub", NamespaceID: "ns1", MountAccessor: "auth_user", Metadata: map[string]string{"username": "alice"}}

	t.Run("projects user claims and names the user as sub, the agent as act", func(t *testing.T) {
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE}
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
		require.NoError(t, err)
		require.NotNil(t, inputs)
		// UserClaims (driver templating): projected metadata + the user's raw principal.
		assert.Equal(t, "alice", inputs.UserClaims["username"])
		assert.Equal(t, "alice-sub", inputs.UserClaims["sub"], "the projected sub is the user's raw principal")

		tok, err := inputs.ResolveSubjectToken(ctx)
		require.NoError(t, err)
		claims := parseJWTClaimsForTest(t, tok)
		assert.Equal(t, "alice-sub", claims["sub"], "{{user.sub}} templates exactly the sub a verifier binds")
		assert.Equal(t, map[string]interface{}{"username": "alice"}, claims["warden_metadata"])
		act, ok := claims["act"].(map[string]interface{})
		require.True(t, ok, "act missing: %v", claims["act"])
		assert.Equal(t, wardenSubject(agentTE), act["sub"], "the agent, by its composite")
	})

	t.Run("sub-only opt-in yields identity-only user claims", func(t *testing.T) {
		subOnlyAgent := &logical.TokenEntry{CredentialSpec: "wid-subonly", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1"}
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE}
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, subOnlyAgent)
		require.NoError(t, err)
		require.Equal(t, map[string]string{"sub": "alice-sub"}, inputs.UserClaims, "sub-only opt-in needs no metadata key named sub")
	})

	t.Run("assertion_user_claims set but no user principal fails closed", func(t *testing.T) {
		req := requestWith("s.opaque-session", nil) // no req.User
		_, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
		require.Error(t, err)
		assert.ErrorIs(t, err, credential.ErrUserRequired)
	})

	t.Run("absent named claim fails closed", func(t *testing.T) {
		seedSpec(t, c, ctx, "wid-missing", map[string]string{
			credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:   "https://vault.example/aud",
			credential.ConfigAssertionUserClaims: "department",
		})
		missAgent := &logical.TokenEntry{CredentialSpec: "wid-missing", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1"}
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE} // has username, not department
		_, err := resolveExchangeInputsForTest(c, ctx, req, missAgent)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "department")
	})
}

// TestResolveExchangeInputs_RetiredSourceFailsClosedAtMint verifies the migration
// promise: a spec PERSISTED before PR3 with a retired subject/actor source (e.g.
// "header") — which the schema now rejects at create/update but a persisted spec
// can still carry — fails CLOSED at mint via the switch default arms, rather than
// silently minting without exchange/delegation. persistSpec bypasses validation to
// simulate the pre-upgrade on-disk spec.
func TestResolveExchangeInputs_RetiredSourceFailsClosedAtMint(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	ns, err := namespace.FromContext(ctx)
	require.NoError(t, err)

	require.NoError(t, c.credConfigStore.persistSpec(ns.UUID, &credential.CredSpec{
		Name: "retired-subject", Type: "vault_token", Source: "local-src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSubjectTokenSource: "header"}),
	}))
	require.NoError(t, c.credConfigStore.persistSpec(ns.UUID, &credential.CredSpec{
		Name: "retired-actor", Type: "vault_token", Source: "sts-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
			credential.ConfigActorTokenSource:   "header",
		}),
	}))

	t.Run("retired subject source fails closed, names the value", func(t *testing.T) {
		_, err := resolveExchangeInputsForTest(c, ctx, requestWith("agent-tok", nil), teForSpec("retired-subject"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "header")
	})

	t.Run("retired actor source fails closed, names the value", func(t *testing.T) {
		req := requestWith("agent-tok", nil)
		req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "user-raw-cred"}
		_, err := resolveExchangeInputsForTest(c, ctx, req, teForSpec("retired-actor"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "header")
	})
}

// TestResolveExchangeInputs_WardenIdentity_RoleIsolatesCacheIdentity pins the role
// fragment. The assertion asserts warden_role and a downstream is invited to
// authorize on it, so two roles can get different answers from the same store while
// subject, audience, resource and metadata are identical — and the chained-secret
// cache shares a fetch across an agent's sessions rather than asking again. Without
// this fragment those two roles are one agent to it.
func TestResolveExchangeInputs_WardenIdentity_RoleIsolatesCacheIdentity(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})

	req := requestWith("s.opaque-session", nil)
	entry := func(role string) *logical.TokenEntry {
		return &logical.TokenEntry{
			CredentialSpec: "wid-spec",
			PrincipalID:    "spiffe://acme/agent/bot",
			NamespaceID:    "ns1",
			MountAccessor:  "auth_jwt_1",
			RoleName:       role,
		}
	}
	identityFor := func(te *logical.TokenEntry) *credential.ExchangeInputs {
		t.Helper()
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
		require.NoError(t, err)
		return inputs
	}

	readTE, writeTE := entry("reader"), entry("writer")
	read, write := identityFor(readTE), identityFor(writeTE)

	assert.Equal(t,
		wardenSubject(readTE)+"\x00"+"https://sts.example/aud"+"\x00role=reader",
		read.SubjectCacheIdentity)
	assert.NotEqual(t, read.SubjectCacheIdentity, write.SubjectCacheIdentity,
		"one principal under two roles must not share a cache identity")

	// The fingerprint is what the caches actually key on, so the isolation has to
	// survive that far — a fragment the fingerprint ignored would prove nothing.
	assert.NotEqual(t, read.Fingerprint(), write.Fingerprint())

	// A token carrying no role keeps the pre-fragment bytes. This is the byte
	// stability the conditional buys, and what lets every older pinned literal in
	// this file stand unchanged.
	noRole := entry("")
	assert.Equal(t,
		wardenSubject(noRole)+"\x00"+"https://sts.example/aud",
		identityFor(noRole).SubjectCacheIdentity)
}

// A role value shaped like another fragment's lead must not be readable as that
// fragment. Each carries a fixed, mutually non-prefix prefix for exactly this.
func TestResolveExchangeInputs_WardenIdentity_RoleCannotImpersonateAnotherFragment(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "wid-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
		credential.ConfigAssertionResource:  "https://api.example/db",
	})

	req := requestWith("s.opaque-session", nil)
	base := func(role string) *logical.TokenEntry {
		return &logical.TokenEntry{
			CredentialSpec: "wid-spec",
			PrincipalID:    "spiffe://acme/agent/bot",
			NamespaceID:    "ns1",
			MountAccessor:  "auth_jwt_1",
			RoleName:       role,
		}
	}
	identity := func(te *logical.TokenEntry) string {
		t.Helper()
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
		require.NoError(t, err)
		return inputs.SubjectCacheIdentity
	}

	// Ordering is part of the contract: role precedes the resource fragment.
	spoof := base("x\x00res=https://api.example/other")
	assert.Equal(t,
		wardenSubject(spoof)+"\x00"+"https://sts.example/aud"+
			"\x00role=x\x00res=https://api.example/other"+
			"\x00res=https://api.example/db",
		identity(spoof),
		"a role carrying another fragment's lead must still sit behind its own prefix")

	assert.NotEqual(t, identity(base("x")), identity(spoof))
}

// The delegation shape keys the actor on the same identity, so the fragment has to
// reach it too — the agent whose role varies is the actor there, not the subject.
func TestResolveExchangeInputs_ActorWardenIdentity_RoleIsolatesCacheIdentity(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	// An actor token requires a token_exchange source, so seed that shape.
	seedExchangeSpec(t, c, ctx, "deleg-spec", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})

	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.user"}

	actorIdentity := func(role string) string {
		t.Helper()
		te := &logical.TokenEntry{
			CredentialSpec: "deleg-spec",
			PrincipalID:    "spiffe://acme/agent/bot",
			NamespaceID:    "ns1",
			MountAccessor:  "auth_jwt_1",
			RoleName:       role,
		}
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, te)
		require.NoError(t, err)
		return inputs.ActorCacheIdentity
	}

	assert.NotEqual(t, actorIdentity("reader"), actorIdentity("writer"),
		"the actor slot keys on the same identity, so the role must isolate it too")
}

// TestResolveExchangeInputs_ChainedReferencedSpec_CarriesCallerRole pins the seam
// the per-role isolation actually depends on.
//
// A chained mint resolves the REFERENCED spec's inputs through the caller closure,
// with a spec name that is not the caller's own. The manager keys the chained-secret
// cache on whatever identity that returns, and treats it opaquely — so if this
// resolution ever stopped carrying the live token entry (re-fetching it, or
// rebuilding one from principal and mount without the role), two roles would collapse
// to one cached secret again while every other test stayed green: the direct-path
// tests would still pass, and the manager's own tests build identities by hand.
func TestResolveExchangeInputs_ChainedReferencedSpec_CarriesCallerRole(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")

	// The consumer chains; the referenced spec is what mints the assertion.
	seedSpec(t, c, ctx, "referenced-secret", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})
	seedSpec(t, c, ctx, "consumer", map[string]string{
		credential.ConfigSecretSpec: "referenced-secret",
	})

	req := requestWith("s.opaque-session", nil)
	referencedInputs := func(role string) *credential.ExchangeInputs {
		t.Helper()
		te := &logical.TokenEntry{
			CredentialSpec: "consumer",
			PrincipalID:    "spiffe://acme/agent/bot",
			NamespaceID:    "ns1",
			MountAccessor:  "auth_jwt_1",
			RoleName:       role,
		}
		// Through the caller the mint pipeline actually builds, resolving the
		// REFERENCED spec rather than the caller's own — the shape the closure
		// exists for. Calling resolveExchangeInputs directly would bypass the very
		// seam this pins.
		inputs, err := c.callerFor(req, te, time.Hour, nil).ResolveInputs(ctx, "referenced-secret")
		require.NoError(t, err)
		require.NotNil(t, inputs)
		return inputs
	}

	reader, writer := referencedInputs("reader"), referencedInputs("writer")

	// Format-independent: the manager only ever sees the fingerprint, so that is
	// what has to diverge. Asserting bytes here would restate core's own literals.
	assert.NotEqual(t, reader.Fingerprint(), writer.Fingerprint(),
		"a chained fetch must resolve a different identity per caller role")
	assert.Equal(t, reader.Fingerprint(), referencedInputs("reader").Fingerprint(),
		"the same role must resolve a stable identity, or the cache could never share")
}

// The caller core hands the mint pipeline carries the entity the request resolved,
// the one dimension the manager keys on that no token id or subject reflects: a
// native identity moved to another entity keeps both. An unclaimed caller carries
// none, so its keys stay as they were.
func TestCallerFor_CarriesTheEntity(t *testing.T) {
	c, _ := exchangeResolveEnv(t)
	req := requestWith("s.opaque-session", nil)

	claimed := &logical.TokenEntry{ID: "tok", Entity: &logical.Entity{ID: "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b"}}
	assert.Equal(t, "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b", c.callerFor(req, claimed, time.Hour, nil).EntityID)

	unclaimed := &logical.TokenEntry{ID: "tok"}
	assert.Empty(t, c.callerFor(req, unclaimed, time.Hour, nil).EntityID)
}

// shapeProfile is a registrable non-default profile for cache-fragment tests. It
// emits a correct claim set so the issuer's guard passes and the test is only about
// the cache key.
type shapeProfile struct{ name string }

func (s shapeProfile) Name() string                         { return s.name }
func (s shapeProfile) Typ() string                          { return "JWT" }
func (s shapeProfile) ValidateSpec(credential.Config) error { return nil }
func (s shapeProfile) Claims(req credential.AssertionRequest) (map[string]any, error) {
	return map[string]any{
		"iss": req.Issuer,
		"sub": req.Identity.Subject(),
		"aud": req.Audience,
		"iat": req.IssuedAt.Unix(),
		"nbf": req.NotBefore.Unix(),
		"exp": req.ExpiresAt.Unix(),
		"jti": req.JTI,
	}, nil
}

// TestCacheIdentity_ProfileFragment pins that the profile fragment is appended
// AFTER every existing fragment, and that the default profile appends nothing.
//
// The "after" part is contract, not taste: the sibling test
// ...RoleCannotImpersonateAnotherFragment relies on fragment order, and the golden
// cacheIdentity literals in the ...MintDeferred, ...ResourceDerived,
// ...ResourceOverrideAndOptOut and ...RoleIsolatesCacheIdentity tests above are the
// byte-for-byte proof that keys predating this fragment did not move.
func TestCacheIdentity_ProfileFragment(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")

	// Register a non-default profile so a spec may legitimately name it.
	require.NoError(t, c.assertionProfileRegistry.Register(shapeProfile{name: "x"}))

	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-prof", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))

	newSpecTE := func(name, profileName string) *logical.TokenEntry {
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			credential.ConfigAssertionResource:  credential.AssertionResourceNone,
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}
		spec := &credential.CredSpec{Name: name, Type: "vault_token", Source: "aws-prof"}
		if profileName != "" {
			cfg[credential.ConfigAssertionProfile] = profileName
			spec.Config = credential.NewConfig(cfg)
			require.NoError(t, c.credConfigStore.CreateSpec(ctx, spec))
		} else {
			// "Unset" can only mean a spec stored BEFORE the create-time default
			// existed: a new AWS federated spec is given assertion_profile=aws.
			spec.Config = credential.NewConfig(cfg)
			createSpecAsLegacy(t, c.credConfigStore, ctx, spec)
		}
		return &logical.TokenEntry{
			CredentialSpec: name, PrincipalID: "p", NamespaceID: "n",
			MountAccessor: "m", RoleName: "reader",
		}
	}

	// A spec stored before profiles existed (no key) → no fragment at all, so the
	// key is byte-identical to a pre-profile key: upgrading moves no cache entry.
	teUnset := newSpecTE("prof-unset", "")
	inUnset, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), teUnset)
	require.NoError(t, err)
	wantBase := wardenSubject(teUnset) + "\x00sts.amazonaws.com\x00role=reader"
	assert.Equal(t, wantBase, inUnset.SubjectCacheIdentity,
		"an unset profile must leave the cache key byte-for-byte unchanged")

	// Explicitly "default" → also no fragment, so it cannot split the cache from unset.
	teDefault := newSpecTE("prof-default", credential.DefaultAssertionProfileName)
	inDefault, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), teDefault)
	require.NoError(t, err)
	assert.Equal(t, wardenSubject(teDefault)+"\x00sts.amazonaws.com\x00role=reader",
		inDefault.SubjectCacheIdentity,
		"assertion_profile=default must key identically to an unset profile")

	// A non-default profile → "prof=" appended after every existing fragment.
	teX := newSpecTE("prof-x", "x")
	inX, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), teX)
	require.NoError(t, err)
	assert.Equal(t, wardenSubject(teX)+"\x00sts.amazonaws.com\x00role=reader\x00prof=x",
		inX.SubjectCacheIdentity)

	// And it genuinely separates the two answers.
	assert.NotEqual(t, inUnset.SubjectCacheIdentity, inX.SubjectCacheIdentity,
		"two profiles must not share a cache identity")
}

// TestCacheIdentity_ProfileFragmentAfterAllFragments pins the ordering against a
// fully-populated key — role, resource and metadata all present.
func TestCacheIdentity_ProfileFragmentAfterAllFragments(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.assertionProfileRegistry.Register(shapeProfile{name: "x"}))

	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-prof-all", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "prof-all", Type: "vault_token", Source: "aws-prof-all",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource:      credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:       "sts.amazonaws.com",
			credential.ConfigAssertionResource:       "custom:thing",
			credential.ConfigAssertionMetadataClaims: "team",
			credential.ConfigAssertionProfile:        "x",
			"mint_method":                            "secrets_manager",
			"secret_id":                              "prod/db",
		}),
	}))

	te := &logical.TokenEntry{
		CredentialSpec: "prof-all", PrincipalID: "p", NamespaceID: "n",
		MountAccessor: "m", RoleName: "reader",
		Metadata: map[string]string{"team": "payments"},
	}
	in, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.NoError(t, err)

	// prof= is last, after role=, res= and the metadata fingerprint — and the
	// metadata fragment's '{' lead is pinned too, since the lead-byte discipline
	// documented in buildAssertionSetup relies on it.
	assert.Regexp(t,
		`^.*\x00sts\.amazonaws\.com\x00role=reader\x00res=custom:thing\x00\{.+\}\x00prof=x$`,
		in.SubjectCacheIdentity)
}

// TestResolveAssertionProfile_NilRegistry pins the nil-registry case explicitly,
// because the issuer's nil-Profile fallback would otherwise hide it.
//
// Spec-create validation passes on a nil registry, so a spec naming a non-default
// profile CAN be persisted by a test or bootstrap setup. Such a spec must NOT then
// quietly mint the default shape — a caller that asked for a different claim set
// silently getting the old one is exactly what the registry exists to prevent.
// TestResolveExchangeInputs_AWSProfile drives the real aws profile end to end
// through the request path: the cache identity gains "\x00prof=aws" after every
// other fragment, and the minted assertion carries the composite sub plus the role
// and projected metadata as AWS session tags — and no warden_* claim, not even
// warden_resource, which this spec would otherwise derive.
func TestResolveExchangeInputs_AWSProfile(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-e2e", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "orders-reader", Type: "vault_token", Source: "aws-e2e",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource:      credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:       "sts.amazonaws.com",
			credential.ConfigAssertionProfile:        profiles.AWSProfileName,
			credential.ConfigAssertionMetadataClaims: "team,env",
			"mint_method":                            "secrets_manager",
			"secret_id":                              "prod/db", // derives a resource aws must not emit
		}),
	}))

	te := &logical.TokenEntry{
		CredentialSpec: "orders-reader", PrincipalID: "agent-checkout-7", NamespaceID: "ns-3f2a1b",
		MountAccessor: "auth_jwt_9c1e", RoleName: "orders-reader",
		Metadata: map[string]string{"team": "payments", "env": "prod", "unlisted": "never projected"},
	}
	inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.NoError(t, err)

	assert.True(t, strings.HasSuffix(inputs.SubjectCacheIdentity, "\x00prof=aws"),
		"the aws profile must key its own cache dimension, last: %q", inputs.SubjectCacheIdentity)

	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)

	assert.Equal(t, "wid:ns-3f2a1b:auth_jwt_9c1e:agent-checkout-7", claims["sub"])
	assert.Equal(t, "sts.amazonaws.com", claims["aud"])
	assert.Equal(t, map[string]any{
		"principal_tags": map[string]any{
			"warden_role": []any{"ns-3f2a1b/orders-reader"},
			"team":        []any{"payments"},
			"env":         []any{"prod"},
		},
	}, claims["https://aws.amazon.com/tags"], "only the listed metadata keys become tags")
	for claim := range claims {
		assert.False(t, strings.HasPrefix(claim, "warden_"), "aws must not emit %s", claim)
	}

	header := decodeAssertionHeader(t, tok)
	assert.Equal(t, "JWT", header["typ"])
}

// TestResolveExchangeInputs_DefaultDelegation drives the default profile's
// delegation shape through the real setup and issuer: the user at the top level by
// raw id with its own namespace, the agent in act by its composite, and the user
// token's own act chain nested beneath the agent.
func TestResolveExchangeInputs_DefaultDelegation(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "as-user", map[string]string{
		credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:   "https://orders.example/aud",
		credential.ConfigAssertionUserClaims: "sub,username",
	})

	agentTE := &logical.TokenEntry{
		CredentialSpec: "as-user", PrincipalID: "agent-checkout-7", NamespaceID: "ns1",
		NamespacePath: "team-payments/", MountAccessor: "auth_jwt_1", RoleName: "orders-reader",
	}
	userTE := &logical.TokenEntry{
		PrincipalID: "alice", NamespaceID: "ns1", NamespacePath: "team-payments/", MountAccessor: "auth_oidc_2",
		Metadata: map[string]string{"username": "alice"},
		Actors: []logical.ActorRef{
			{Subject: "broker-beta", Issuer: "https://idp.example"},
			{Subject: "agents/alpha"},
		},
	}

	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: userTE}
	inputs, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
	require.NoError(t, err)
	assert.NotContains(t, inputs.SubjectCacheIdentity, "prof=", "default keys with no profile fragment")

	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)

	assert.Equal(t, "alice", claims["sub"], "sub is the USER's raw principal, with no Warden namespace or mount")
	assert.Equal(t, "team-payments/", claims["warden_namespace"], "the user's namespace qualifies sub")
	assert.NotContains(t, claims, "warden_role", "a user runs under no role; the agent's is in act")
	assert.Contains(t, inputs.SubjectCacheIdentity, `user={"username":"alice"}`,
		"the user's projected claims key the cache")
	assert.Equal(t, map[string]any{"username": "alice"}, claims["warden_metadata"], "the user's claims, without sub")
	assert.Equal(t, map[string]any{
		"sub":         wardenSubject(agentTE),
		"iss":         "https://warden-oidc.example",
		"warden_role": "ns1/orders-reader",
		"act": map[string]any{
			"sub": "broker-beta",
			"iss": "https://idp.example",
			"act": map[string]any{"sub": "agents/alpha"},
		},
	}, claims["act"], "the agent by its composite, with no warden_namespace")
	for _, gone := range []string{"warden_sub", "warden_user", "warden_auth_mount"} {
		assert.NotContains(t, claims, gone)
	}

	// The token entry's chain was copied, not aliased, into the assertion request.
	assert.Equal(t, "broker-beta", userTE.Actors[0].Subject)
}

// TestResolveExchangeInputs_DefaultWithholdsUser pins the two places the core does
// NOT disclose a user to the profile although the spec lists assertion_user_claims:
// the actor slot of a two-token exchange (the token service builds act from the
// actor token's sub, so it must name the agent), and a source whose verifier binds
// only iss/sub/aud (a raw user sub could not be tenant-qualified there). Both mint
// the agent shape — composite sub, no act, no user claims — while the user's claims
// still reach templating.
func TestResolveExchangeInputs_DefaultWithholdsUser(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	userTE := &logical.TokenEntry{
		PrincipalID: "alice", NamespaceID: "ns1", MountAccessor: "auth_oidc_2", RoleName: "users",
		Metadata: map[string]string{"username": "alice"},
	}
	assertAgentShape := func(t *testing.T, tok string, agent *logical.TokenEntry) {
		t.Helper()
		claims := decodeAssertionClaims(t, tok)
		assert.Equal(t, wardenSubject(agent), claims["sub"], "the agent, by its composite")
		assert.NotContains(t, claims, "act")
		assert.NotContains(t, claims, "warden_namespace")
		assert.NotContains(t, claims, "warden_metadata", "the user's claims are not rendered")
	}

	t.Run("actor slot of a two-token exchange", func(t *testing.T) {
		seedExchangeSpec(t, c, ctx, "delegate", map[string]string{
			credential.ConfigSubjectTokenSource:  credential.SourceUserIdentity,
			credential.ConfigActorTokenSource:    credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:   "https://sts.example/aud",
			credential.ConfigAssertionUserClaims: "sub,username",
		})
		agentTE := &logical.TokenEntry{CredentialSpec: "delegate", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1", RoleName: "r"}
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE, RawToken: "user-raw-cred"}

		inputs, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
		require.NoError(t, err)
		assert.Equal(t, "alice", inputs.UserClaims["username"], "templating still sees the user")
		tok, err := inputs.ResolveActorToken(ctx)
		require.NoError(t, err)
		assertAgentShape(t, tok, agentTE)

		// An agent carrying its own act chain is not refused here: no user is
		// disclosed, so the actor token makes no delegation claim to misstate.
		acted := agentTE.Copy()
		acted.Actors = []logical.ActorRef{{Subject: "orchestrator"}}
		_, err = resolveExchangeInputsForTest(c, ctx, req, acted)
		require.NoError(t, err)
	})

	t.Run("source whose verifier binds only sub", func(t *testing.T) {
		require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
			Name: "aws-fed", Type: credential.SourceTypeAWS,
			Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
		}))
		require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
			Name: "aws-as-user", Type: "vault_token", Source: "aws-fed",
			Config: credential.NewConfig(map[string]string{
				credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
				credential.ConfigAssertionAudience:   "sts.amazonaws.com",
				credential.ConfigAssertionProfile:    credential.DefaultAssertionProfileName,
				credential.ConfigAssertionUserClaims: "sub,username",
				"mint_method":                        "secrets_manager",
				"secret_id":                          "users/{{user.username}}",
			}),
		}))
		agentTE := &logical.TokenEntry{CredentialSpec: "aws-as-user", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1", RoleName: "r"}
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE}

		inputs, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
		require.NoError(t, err)
		assert.Equal(t, "alice", inputs.UserClaims["username"], "templating still sees the user")
		tok, err := inputs.ResolveSubjectToken(ctx)
		require.NoError(t, err)
		assertAgentShape(t, tok, agentTE)
	})
}

// TestResolveExchangeInputs_OpenAIDisclosesUser pins that openai is not a sub-only
// verifier: its service account mappings can bind warden_namespace beside sub (a
// CEL attribute over the assertion), so a delegation spec on an openai source gets
// the delegation shape — the user as subject, the agent as act.
func TestResolveExchangeInputs_OpenAIDisclosesUser(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "openai-wif", Type: credential.SourceTypeOpenAI,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "openai-as-user", Type: "vault_token", Source: "openai-wif",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:   "https://warden.example.com/openai",
			credential.ConfigAssertionUserClaims: "sub,username",
		}),
	}))
	userTE := &logical.TokenEntry{
		PrincipalID: "alice", NamespaceID: "ns1", MountAccessor: "auth_oidc_2", RoleName: "users",
		Metadata: map[string]string{"username": "alice"},
	}
	agentTE := &logical.TokenEntry{CredentialSpec: "openai-as-user", PrincipalID: "agent-bot", NamespaceID: "ns1", MountAccessor: "auth_jwt_1", RoleName: "r"}
	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: userTE}

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, agentTE)
	require.NoError(t, err)
	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)
	assert.Equal(t, "alice", claims["sub"], "the user, by her raw id")
	assert.Contains(t, claims, "warden_namespace", "the namespace that qualifies the raw id")
	act, ok := claims["act"].(map[string]interface{})
	require.True(t, ok, "act missing: %v", claims["act"])
	assert.Equal(t, wardenSubject(agentTE), act["sub"], "the agent, by its composite")
}

// TestResolveExchangeInputs_DefaultRefusesActedAgentBeforeCache pins where the
// agent-chain refusal happens: in setup, so resolveExchangeInputs returns no inputs,
// and with no inputs there is no fingerprint to key a cache with. The other half —
// that the manager resolves inputs before touching the shared chained-secret cache,
// so a refused session is refused even when another session of the same agent has
// filled the entry — is TestChaining_RefusedInputsNeverReachSharedCache.
func TestResolveExchangeInputs_DefaultRefusesActedAgentBeforeCache(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "as-user", map[string]string{
		credential.ConfigSubjectTokenSource:  credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:   "https://orders.example/aud",
		credential.ConfigAssertionUserClaims: "sub",
	})
	userTE := &logical.TokenEntry{PrincipalID: "alice", NamespaceID: "ns1", MountAccessor: "auth_oidc_2"}
	agent := func(actors []logical.ActorRef) *logical.TokenEntry {
		return &logical.TokenEntry{
			CredentialSpec: "as-user", PrincipalID: "agent-checkout-7", NamespaceID: "ns1",
			MountAccessor: "auth_jwt_1", RoleName: "orders-reader", Actors: actors,
		}
	}
	withUser := func() *logical.Request {
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: userTE}
		return req
	}

	t.Run("act-free agent session resolves", func(t *testing.T) {
		_, err := resolveExchangeInputsForTest(c, ctx, withUser(), agent(nil))
		require.NoError(t, err)
	})

	t.Run("same agent carrying act is refused before any cache key exists", func(t *testing.T) {
		inputs, err := resolveExchangeInputsForTest(c, ctx, withUser(), agent([]logical.ActorRef{{Subject: "broker-x"}}))
		require.Error(t, err)
		assert.Nil(t, inputs, "no inputs means no fingerprint, so no cache lookup can happen")
		assert.Contains(t, err.Error(), "act chain")
		assert.Contains(t, err.Error(), `"default"`)
	})

	t.Run("user principal with the reserved agent prefix is refused before any cache key exists", func(t *testing.T) {
		req := requestWith("s.opaque-session", nil)
		req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{
			PrincipalID: "wid:root:auth_jwt_1:victim", NamespaceID: "ns1", MountAccessor: "auth_oidc_2",
		}}
		inputs, err := resolveExchangeInputsForTest(c, ctx, req, agent(nil))
		assert.ErrorIs(t, err, credential.ErrReservedPrincipal)
		assert.Nil(t, inputs, "no inputs means no fingerprint, so no cache lookup can happen")
		assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(exchangeInputError(err)))
	})

	t.Run("no user principal fails closed", func(t *testing.T) {
		_, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque-session", nil), agent(nil))
		assert.ErrorIs(t, err, credential.ErrUserRequired)
	})
}

// TestResolveExchangeInputs_LegacyAWSSpecMintsDefault is the upgrade guarantee at
// mint: an AWS federated spec stored before the create-time default existed carries
// no assertion_profile, and unset still means default at mint — so it keeps emitting
// exactly the claims its trust policy was written against, with no session tags (a
// tagged token would be refused by any role lacking sts:TagSession).
func TestResolveExchangeInputs_LegacyAWSSpecMintsDefault(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-legacy", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	createSpecAsLegacy(t, c.credConfigStore, ctx, &credential.CredSpec{
		Name: "legacy", Type: "vault_token", Source: "aws-legacy",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}),
	})

	te := &logical.TokenEntry{CredentialSpec: "legacy", PrincipalID: "p", NamespaceID: "n", MountAccessor: "m", RoleName: "reader"}
	inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.NoError(t, err)
	assert.NotContains(t, inputs.SubjectCacheIdentity, "prof=", "a legacy spec keys as default")

	tok, err := inputs.ResolveSubjectToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)
	assert.Equal(t, wardenSubject(te), claims["sub"], "the agent's composite sub, byte-identical to before the upgrade")
	assert.Equal(t, "n/reader", claims["warden_role"])
	assert.NotContains(t, claims, "https://aws.amazon.com/tags", "no session tags on a legacy spec")
}

func TestResolveAssertionProfile_NilRegistry(t *testing.T) {
	c := &Core{}
	require.Nil(t, c.assertionProfileRegistry)

	// Unset (which resolves to "default") and an explicit "default" both work.
	got, err := c.resolveAssertionProfile(credential.DefaultAssertionProfileName)
	require.NoError(t, err)
	assert.Equal(t, profiles.Default().Name(), got.Name())

	// Any other name fails closed.
	_, err = c.resolveAssertionProfile("x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unavailable")
	assert.Contains(t, err.Error(), "x")
}

func TestResolveAssertionProfile_UnknownName(t *testing.T) {
	c, _ := exchangeResolveEnv(t)
	require.NotNil(t, c.assertionProfileRegistry)

	got, err := c.resolveAssertionProfile(credential.DefaultAssertionProfileName)
	require.NoError(t, err)
	assert.Equal(t, credential.DefaultAssertionProfileName, got.Name())

	_, err = c.resolveAssertionProfile("nope")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown assertion profile: nope")
	// Every builtin, sorted.
	assert.Contains(t, err.Error(), "available profiles: [aws default minimal]")
}

// A spec naming a profile this build lacks must fail BEFORE any cache interaction,
// in buildAssertionSetup rather than at signing time.
func TestResolveExchangeInputs_UnknownProfileFailsClosed(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")

	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{
		Name: "aws-gone", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	// Register the profile, create the spec, then drop the registry entry — the
	// shape of "a profile removed from a later build".
	require.NoError(t, c.assertionProfileRegistry.Register(shapeProfile{name: "retired"}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "prof-gone", Type: "vault_token", Source: "aws-gone",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			credential.ConfigAssertionProfile:   "retired",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}),
	}))
	c.assertionProfileRegistry = credential.NewAssertionProfileRegistry()
	require.NoError(t, profiles.RegisterBuiltinProfiles(c.assertionProfileRegistry))

	te := &logical.TokenEntry{
		CredentialSpec: "prof-gone", PrincipalID: "p", NamespaceID: "n", MountAccessor: "m",
	}
	_, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.opaque", nil), te)
	require.Error(t, err, "a spec naming an absent profile must fail closed, not mint the default shape")
	assert.Contains(t, err.Error(), "unknown assertion profile: retired")
}

const testEntityID = "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b"

// entityCaller is an agent request through native identity (mount, principal),
// claimed by the governed, active entity billing-agent and granted role billing.
func entityCaller(spec, mount, principal string) *logical.TokenEntry {
	return &logical.TokenEntry{
		CredentialSpec: spec, PrincipalID: principal, NamespaceID: "k3Rb9Q", MountAccessor: mount, RoleName: "billing",
		Metadata:  map[string]string{"repository": "corp/billing-agent"},
		Admission: &logical.Admission{MountPath: "auth/" + mount + "/", MountAccessor: mount, AliasName: principal, Kind: logical.EntityKindAgent},
		Entity: &logical.Entity{
			ID: testEntityID, Name: "billing-agent", Description: "Bills customers", State: logical.EntityStateActive,
			Sponsor: &logical.EntitySponsor{Type: logical.SponsorTypeGroup},
		},
	}
}

// A warden_entity subject names the entity, not the native identity: two native
// identities of one agent get the same subject, claims and cache identity, and
// nothing native — the login metadata, the principal — reaches the assertion or
// the templates.
func TestResolveExchangeInputs_WardenEntity_OneSubjectPerAgent(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "billing-kv", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "kv.example.com",
	})

	viaCI, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.ci", nil),
		entityCaller("billing-kv", "auth_jwt_8f3a", "repo:corp/billing-agent:ref:refs/heads/main"))
	require.NoError(t, err)
	viaK8s, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.k8s", nil),
		entityCaller("billing-kv", "auth_kubernetes_5d2e", "system:serviceaccount:billing:agent"))
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(viaCI.SubjectCacheIdentity, "wfe:k3Rb9Q:"+testEntityID+"\x00"),
		"the cache identity is headed by the subject the assertion names: %q", viaCI.SubjectCacheIdentity)
	assert.Equal(t, viaCI.SubjectCacheIdentity, viaK8s.SubjectCacheIdentity)
	assert.Equal(t, viaCI.Fingerprint(), viaK8s.Fingerprint())
	assert.Equal(t, map[string]string{"entity_id": testEntityID}, viaCI.AgentClaims,
		"templates see the entity alone, never the native principal")
	assert.Equal(t, viaCI.AgentClaims, viaK8s.AgentClaims)

	for _, inputs := range []*credential.ExchangeInputs{viaCI, viaK8s} {
		tok, err := inputs.ResolveSubjectToken(ctx)
		require.NoError(t, err)
		claims := decodeAssertionClaims(t, tok)
		assert.Equal(t, "wfe:k3Rb9Q:"+testEntityID, claims["sub"])
		assert.Equal(t, "k3Rb9Q/billing", claims["warden_role"])
		assert.NotContains(t, claims, "warden_metadata", "no login metadata under an entity's subject")
		assert.NotContains(t, claims, "warden_entity", "the entity's name is not a claim: a rename would change it under a cached subject")
	}
}

// warden_entity never falls back to the native identity: a caller without a
// governed, active entity is refused before anything is minted or keyed, with a
// 403 that says why in terms of the caller itself.
func TestResolveExchangeInputs_WardenEntity_RefusesWithoutAnEntity(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "billing-kv", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "kv.example.com",
	})

	unclaimed := entityCaller("billing-kv", "auth_jwt_8f3a", "repo:corp/scratch:ref:refs/heads/test")
	unclaimed.Entity = nil
	// A human admitted on the request carries no recorded kind: its mount's naming
	// says it is human. A ticket records the kind it was admitted as.
	humanMount := &logical.MountFacts{}
	humanMount.Publish(&logical.MountNaming{Kind: logical.EntityKindHuman})
	human := entityCaller("billing-kv", "auth_oidc_1", "ada@example.com")
	human.Entity = nil
	human.Admission.Kind = ""
	human.Admission.Mount = humanMount
	humanTicket := entityCaller("billing-kv", "auth_oidc_1", "ada@example.com")
	humanTicket.Entity = nil
	humanTicket.Admission.Kind = logical.EntityKindHuman
	noID := entityCaller("billing-kv", "auth_jwt_8f3a", "repo:corp/billing-agent:ref:refs/heads/main")
	noID.Entity.ID = ""
	root := &logical.TokenEntry{CredentialSpec: "billing-kv", PrincipalID: "root", NamespaceID: "root"}
	suspended := entityCaller("billing-kv", "auth_jwt_8f3a", "repo:corp/billing-agent:ref:refs/heads/main")
	suspended.Entity.State = logical.EntityStateSuspended
	ungoverned := entityCaller("billing-kv", "auth_jwt_8f3a", "repo:corp/billing-agent:ref:refs/heads/main")
	ungoverned.Entity.Sponsor = nil

	for name, tc := range map[string]struct {
		te   *logical.TokenEntry
		want string
	}{
		"unclaimed":    {unclaimed, "subject_token_source=warden_entity: native identity (auth/auth_jwt_8f3a/, repo:corp/scratch:ref:refs/heads/test) is not claimed by an entity"},
		"human":        {human, "subject_token_source=warden_entity: a human has no entity; warden_entity is for agents"},
		"human ticket": {humanTicket, "subject_token_source=warden_entity: a human has no entity; warden_entity is for agents"},
		"no entity id": {noID, "which is not active and governed"},
		"root":         {root, "subject_token_source=warden_entity: this token has no entity"},
		"suspended":    {suspended, `belongs to entity "billing-agent", which is not active and governed`},
		"ungoverned":   {ungoverned, `belongs to entity "billing-agent", which is not active and governed`},
	} {
		t.Run(name, func(t *testing.T) {
			inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.x", nil), tc.te)
			require.Error(t, err)
			assert.Nil(t, inputs, "nothing is resolved, so nothing can be keyed or served")
			assert.ErrorIs(t, err, credential.ErrEntityRequired)
			assert.Contains(t, err.Error(), tc.want)
			assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(exchangeInputError(err)))
			assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err),
				"a chained secret_spec surfaces the bare error, so it must map to 403 on its own")
		})
	}
}

// The spec write refuses assertion_metadata_claims beside warden_entity; a spec
// that reached storage any other way is refused again where the assertion is
// built, before anything native is projected under the entity's subject.
func TestBuildAssertionSetup_WardenEntity_RefusesStoredMetadataClaims(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	spec := &credential.CredSpec{Name: "stored", Type: "vault_token", Source: "local-src", Config: credential.NewConfig(map[string]string{
		credential.ConfigSubjectTokenSource:      credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:       "kv.example.com",
		credential.ConfigAssertionMetadataClaims: "repository",
	})}
	noSource := func() (*credential.CredSource, error) { return nil, errors.New("not loaded") }

	for _, slot := range []assertionSlot{assertionSubjectSlot, assertionActorSlot} {
		_, err := c.buildAssertionSetup(ctx, "stored", spec, entityCaller("stored", "auth_jwt_8f3a", "p"), nil,
			slot, credential.SourceWardenEntity, noSource)
		require.Error(t, err, slot.configKey())
		assert.Contains(t, err.Error(), "assertion_metadata_claims is not available with warden_entity", slot.configKey())
	}
}

// Concurrent mints for two entities each name their own: the entity is captured
// per request, at setup, and the mint reads nothing shared that could cross them.
// Run under -race.
func TestResolveExchangeInputs_WardenEntity_ConcurrentEntitiesNeverCross(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedSpec(t, c, ctx, "billing-kv", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "kv.example.com",
	})
	callerOf := func(id string) *logical.TokenEntry {
		te := entityCaller("billing-kv", "auth_jwt_8f3a", "agent-"+id)
		te.Entity = &logical.Entity{ID: id, Name: id, Description: "d", State: logical.EntityStateActive,
			Sponsor: &logical.EntitySponsor{Type: logical.SponsorTypeGroup}}
		return te
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		id := []string{"entity-a", "entity-b"}[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			inputs, err := resolveExchangeInputsForTest(c, ctx, requestWith("s.x", nil), callerOf(id))
			if !assert.NoError(t, err) {
				return
			}
			tok, err := inputs.ResolveSubjectToken(ctx)
			if !assert.NoError(t, err) {
				return
			}
			assert.Equal(t, "wfe:k3Rb9Q:"+id, decodeAssertionClaims(t, tok)["sub"])
			assert.Equal(t, map[string]string{"entity_id": id}, inputs.AgentClaims)
		}()
	}
	wg.Wait()
}

// entityKVDriver is a referenced spec's driver that reads a secret as the caller,
// through its exchange inputs, and counts the reads.
type entityKVDriver struct{ fetches *sync.Map }

func (d entityKVDriver) MintCredential(context.Context, *credential.CredSpec) (map[string]any, map[string]any, time.Duration, string, error) {
	return nil, nil, 0, "", errors.New("entitykv: exchange required")
}
func (d entityKVDriver) MintCredentialWithExchange(_ context.Context, _ *credential.CredSpec, inputs *credential.ExchangeInputs) (map[string]any, map[string]any, time.Duration, string, error) {
	n, _ := d.fetches.LoadOrStore("n", new(int))
	*(n.(*int))++
	return map[string]any{"token": "kv-secret"}, nil, 0, "", nil
}
func (d entityKVDriver) Revoke(context.Context, string) error { return nil }
func (d entityKVDriver) Type() string                         { return "entitykv" }
func (d entityKVDriver) Cleanup(context.Context) error        { return nil }

// entityConsumerDriver is a chained consumer: it mints from the secret its
// secret_spec fetched.
type entityConsumerDriver struct{}

func (entityConsumerDriver) MintCredential(context.Context, *credential.CredSpec) (map[string]any, map[string]any, time.Duration, string, error) {
	return nil, nil, 0, "", errors.New("entityconsumer: chained only")
}
func (entityConsumerDriver) MintFromSecret(_ context.Context, _ *credential.CredSpec, material credential.SecretMaterial) (map[string]any, map[string]any, time.Duration, string, error) {
	return map[string]any{"token": "consumer:" + material.Secret()}, nil, 0, "", nil
}
func (entityConsumerDriver) Revoke(context.Context, string) error { return nil }
func (entityConsumerDriver) Type() string                         { return "entityconsumer" }
func (entityConsumerDriver) Cleanup(context.Context) error        { return nil }

// entityChainFactory builds one of the two drivers above.
type entityChainFactory struct{ driver credential.SourceDriver }

func (f entityChainFactory) Type() string                                          { return f.driver.Type() }
func (f entityChainFactory) ValidateConfig(credential.Config) error                { return nil }
func (f entityChainFactory) SensitiveConfigFields() []string                       { return nil }
func (f entityChainFactory) StoredSecrets(credential.Config) []string              { return nil }
func (f entityChainFactory) InferCredentialType(credential.Config) (string, error) { return "", nil }
func (f entityChainFactory) Create(credential.Config, *logger.GatedLogger) (credential.SourceDriver, error) {
	return f.driver, nil
}

// A chained secret_spec minted as the caller's entity, driven through the mint
// pipeline: a caller without a governed, active entity is refused with a 403 —
// before the referenced secret is read, and even when the same native identity
// warmed both caches as an entity a moment before — and answered as a refusal,
// not as an issuance failure an upstream would be blamed for. The entity's
// fetch is keyed by role and by user, so neither is served another's.
func TestMintSpecForRequest_ChainedWardenEntity(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	fetches := &sync.Map{}
	require.NoError(t, c.credentialDriverRegistry.RegisterFactory(entityChainFactory{entityKVDriver{fetches}}))
	require.NoError(t, c.credentialDriverRegistry.RegisterFactory(entityChainFactory{entityConsumerDriver{}}))
	require.NoError(t, c.credentialTypeRegistry.Register(&testCredentialType{typeName: "entity_test"}))
	fetched := func() int {
		n, ok := fetches.Load("n")
		if !ok {
			return 0
		}
		return *(n.(*int))
	}

	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "kv-src", Type: "entitykv"}))
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "consumer-src", Type: "entityconsumer"}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "agent-secret", Type: "entity_test", Source: "kv-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
			credential.ConfigAssertionAudience:  "kv.example.com",
		}),
	}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "consumer", Type: "entity_test", Source: "consumer-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSecretSpec:     "agent-secret",
			credential.ConfigSecretCacheTTL: "5m",
		}),
	}))
	mint := func(te *logical.TokenEntry) (*logical.Request, error) {
		req := requestWith("s.x", nil)
		return req, c.mintSpecForRequest(ctx, req, te, "consumer", nil)
	}
	caller := func(tokenID, role string) *logical.TokenEntry {
		te := entityCaller("consumer", "auth_jwt_8f3a", "repo:corp/billing-agent:ref:refs/heads/main")
		te.ID, te.RoleName = tokenID, role
		return te
	}

	// The entity reads its secret, and the consumer mints from it.
	req, err := mint(caller("tok-ci", "billing"))
	require.NoError(t, err)
	assert.Equal(t, "consumer:kv-secret", req.Credential.Data["token"])
	require.Equal(t, 1, fetched())

	// Refused, and nothing read, though the entity's fetch is warm in the chained
	// cache: the same native identity released from its entity (the same token,
	// whose primary entry ":e:" no longer matches), and callers whose entity is
	// suspended or ungoverned. Those two never reach the mint with a warm primary
	// entry of their own: the role grant refuses a suspended entity in every mode
	// and gives an ungoverned one no role, so no spec, before any cache is read.
	released := caller("tok-ci", "billing")
	released.Entity = nil
	suspended := caller("tok-other", "billing")
	suspended.Entity.State = logical.EntityStateSuspended
	ungoverned := caller("tok-other", "billing")
	ungoverned.Entity.Sponsor = nil
	for name, te := range map[string]*logical.TokenEntry{
		"released":   released,
		"suspended":  suspended,
		"ungoverned": ungoverned,
	} {
		_, err := mint(te)
		require.Error(t, err, name)
		assert.ErrorIs(t, err, credential.ErrEntityRequired, name)
		assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err), name)
		var issue *logical.CredentialIssueError
		assert.False(t, errors.As(err, &issue), "%s: a refusal is not an issuance failure", name)
		assert.Equal(t, 1, fetched(), "%s: refused before the referenced secret is read or served", name)
	}

	// Another role of the same entity is another fetch: the role keys the entry.
	_, err = mint(caller("tok-ci-2", "auditor"))
	require.NoError(t, err)
	assert.Equal(t, 2, fetched())

	// So is another user: the user keys the entry.
	te := caller("tok-ci-3", "billing")
	req = requestWith("s.x", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{ID: "user-tok", PrincipalID: "ada"}}
	require.NoError(t, c.credConfigStore.UpdateSpec(ctx, &credential.CredSpec{
		Name: "agent-secret", Type: "entity_test", Source: "kv-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource:  credential.SourceWardenEntity,
			credential.ConfigAssertionAudience:   "kv.example.com",
			credential.ConfigAssertionUserClaims: "sub",
		}),
	}))
	require.NoError(t, c.mintSpecForRequest(ctx, req, te, "consumer", nil))
	assert.Equal(t, 3, fetched())
}

// subjectDriver exchanges the subject token it is handed, and keeps it.
type subjectDriver struct {
	mu  sync.Mutex
	got []string
}

func (d *subjectDriver) MintCredential(context.Context, *credential.CredSpec) (map[string]any, map[string]any, time.Duration, string, error) {
	return nil, nil, 0, "", errors.New("subjectx: exchange required")
}
func (d *subjectDriver) MintCredentialWithExchange(_ context.Context, _ *credential.CredSpec, in *credential.ExchangeInputs) (map[string]any, map[string]any, time.Duration, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.got = append(d.got, in.SubjectToken)
	return map[string]any{"token": "exchanged"}, nil, 0, "", nil
}
func (d *subjectDriver) Revoke(context.Context, string) error { return nil }
func (d *subjectDriver) Type() string                         { return "subjectx" }
func (d *subjectDriver) Cleanup(context.Context) error        { return nil }

// exchanged returns the subject tokens the driver was handed.
func (d *subjectDriver) exchanged() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.got...)
}

// assertionMintEnv is a core whose audit manager is rec, signing assertions
// for a spec "as-agent" as signsAssertions wires it.
func assertionMintEnv(t *testing.T, rec *assertionAudit) (*Core, context.Context, *subjectDriver) {
	t.Helper()
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	c.auditManager = rec
	return c, ctx, signsAssertions(t, c, ctx, "as-agent")
}

// signsAssertions gives c an issuer that records what it signs through c's
// audit manager, as the server wires it, and a spec of the given name that
// exchanges the agent's warden_identity assertion through the returned driver.
func signsAssertions(t testing.TB, c *Core, ctx context.Context, spec string) *subjectDriver {
	t.Helper()
	c.oidcIssuer = newReadyIssuerWithGate(t, "https://warden-oidc.example", credential.NewAssertionGate(c, c.logger))
	driver := &subjectDriver{}
	require.NoError(t, c.credentialDriverRegistry.RegisterFactory(entityChainFactory{driver}))
	require.NoError(t, c.credentialTypeRegistry.Register(&testCredentialType{typeName: "subject_test"}))
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "sts-src", Type: "subjectx"}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: spec, Type: "subject_test", Source: "sts-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "https://sts.example",
		}),
	}))
	return driver
}

// assertionAgent is the token entry of an agent whose assertion is signed.
func assertionAgent() *logical.TokenEntry {
	return &logical.TokenEntry{ID: "tok-1", PrincipalID: "agent-7", RoleName: "reader", NamespaceID: "root", MountAccessor: "auth_jwt_1"}
}

// A JWT signed for a request is recorded as signed for it: its entry carries
// the request's own entry's request and auth, and names the spec, source and
// slot it is signed for; the upstream receives the JWT recorded. One no audit
// device took answers the request with an internal error, reaches no
// upstream, and leaves nothing cached.
func TestMintSpecForRequest_RecordsTheAssertionsItSigns(t *testing.T) {
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}, Auth: &audit.Auth{PrincipalID: "agent-7"}}

	rec := &assertionAudit{ok: true}
	c, ctx, driver := assertionMintEnv(t, rec)
	require.NoError(t, c.mintSpecForRequest(ctx, requestWith("s.x", nil), assertionAgent(), "as-agent", origin))
	entries := rec.recorded()
	require.Len(t, entries, 1)
	e := entries[0]
	assert.Same(t, origin.Request, e.Request)
	assert.Same(t, origin.Auth, e.Auth)
	assert.Equal(t, "identity", e.Assertion.Kind)
	assert.Equal(t, "as-agent", e.Assertion.SpecName)
	assert.Equal(t, "sts-src", e.Assertion.SourceName)
	assert.Equal(t, "subject", e.Assertion.Slot)
	assert.Equal(t, credential.RepeatsPrincipal, e.Assertion.SubOf)
	sent := driver.exchanged()
	require.Len(t, sent, 1)
	assert.Equal(t, sent[0], opaque.Reveal(e.Assertion.Token), "the upstream receives the JWT recorded")
	claims := decodeAssertionClaims(t, sent[0])
	assert.Equal(t, claims["jti"], e.Assertion.ID)
	assert.Equal(t, claims["nbf"].(float64)+defaultClockSkewLeeway.Seconds(), claims["iat"], "a JWT to exchange keeps the time it was signed")

	for name, refusal := range map[string]*assertionAudit{
		"no device enabled": {ok: false},
		"no device took it": {ok: true, err: errors.New("device down")},
	} {
		t.Run(name, func(t *testing.T) {
			c, ctx, driver := assertionMintEnv(t, refusal)
			for range 2 {
				req := requestWith("s.x", nil)
				err := c.mintSpecForRequest(ctx, req, assertionAgent(), "as-agent", origin)
				assert.ErrorIs(t, err, ErrInternalError)
				assert.Equal(t, http.StatusInternalServerError, logical.GetErrorCode(err))
				assert.Nil(t, req.Credential)
			}
			assert.Empty(t, driver.exchanged(), "no upstream receives a JWT no device recorded")
			assert.Len(t, refusal.recorded(), 2, "nothing was cached: the next request signs again")
		})
	}
}

// A request that stops waiting while a JWT is signed for it still has the JWT
// recorded as signed for it, and the credential the JWT obtained serves the
// next request without signing another.
func TestMintSpecForRequest_StarterGoneIsStillRecorded(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	closeRelease := func() { once.Do(func() { close(release) }) }
	t.Cleanup(closeRelease)
	rec := &assertionAudit{ok: true, entered: make(chan struct{}, 2), release: release}
	c, ctx, driver := assertionMintEnv(t, rec)
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}, Auth: &audit.Auth{PrincipalID: "agent-7"}}

	starterCtx, starterGone := context.WithCancel(ctx)
	starter := make(chan error, 1)
	go func() {
		starter <- c.mintSpecForRequest(starterCtx, requestWith("s.x", nil), assertionAgent(), "as-agent", origin)
	}()
	select {
	case <-rec.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the assertion entry")
	}
	starterGone()
	select {
	case err := <-starter:
		assert.ErrorIs(t, err, context.Canceled, "the starter stops waiting")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the starter to stop")
	}
	closeRelease()

	require.Eventually(t, func() bool { return len(driver.exchanged()) == 1 }, 5*time.Second, 10*time.Millisecond,
		"the mint goes on without the starter")
	entries := rec.recorded()
	require.Len(t, entries, 1)
	assert.Same(t, origin.Request, entries[0].Request, "recorded as signed for the request that stopped waiting")

	req := requestWith("s.x", nil)
	require.NoError(t, c.mintSpecForRequest(ctx, req, assertionAgent(), "as-agent", &audit.LogEntry{}))
	assert.Equal(t, "exchanged", req.Credential.Data["token"])
	assert.Len(t, rec.recorded(), 1, "the next request signs nothing")
	assert.Len(t, driver.exchanged(), 1)
}

// The credential a JWT obtained names it, on the request it was signed for
// and on every request the cache serves it to after.
func TestMintSpecForRequest_CredentialNamesTheAssertionsItWasObtainedWith(t *testing.T) {
	rec := &assertionAudit{ok: true}
	c, ctx, _ := assertionMintEnv(t, rec)

	first := requestWith("s.x", nil)
	require.NoError(t, c.mintSpecForRequest(ctx, first, assertionAgent(), "as-agent", &audit.LogEntry{Request: &audit.Request{ID: "req-1"}}))
	entries := rec.recorded()
	require.Len(t, entries, 1)
	assert.Equal(t, []string{entries[0].Assertion.ID}, first.Credential.AssertionIDs)

	hit := requestWith("s.x", nil)
	require.NoError(t, c.mintSpecForRequest(ctx, hit, assertionAgent(), "as-agent", &audit.LogEntry{Request: &audit.Request{ID: "req-2"}}))
	require.Len(t, rec.recorded(), 1, "precondition: the cache served the second request")
	assert.Equal(t, []string{entries[0].Assertion.ID}, hit.Credential.AssertionIDs)
}

// answeringGateway is a transparent gateway that answers every request it
// handles, and counts them.
type answeringGateway struct {
	gwProvider
	handled atomic.Int32
}

func (g *answeringGateway) HandleRequest(context.Context, *logical.Request) (*logical.Response, error) {
	g.handled.Add(1)
	return &logical.Response{StatusCode: http.StatusOK}, nil
}

// signedThroughPipeline is a request that had a JWT signed for it, sent
// through the whole request pipeline. Its request entry records path.
type signedThroughPipeline struct {
	path   string
	req    *logical.Request
	resp   *logical.Response
	driver *subjectDriver
	// gateway is the gateway the request was for; nil for an access backend,
	// which answers before its grant's spec is minted.
	gateway *answeringGateway
}

// A JWT signed for a request sent through the whole pipeline is recorded with
// that request's own entry: on a gateway request, which streams, and on an
// access backend's, which mints its grant's spec. One no audit device took
// answers the request with an internal error: no upstream receives it, and the
// gateway never handles the request.
func TestHandleRequest_RecordsTheAssertionsItSigns(t *testing.T) {
	surfaces := map[string]func(t *testing.T, rec *assertionAudit) signedThroughPipeline{
		"gateway": func(t *testing.T, rec *assertionAudit) signedThroughPipeline {
			e := newJWTEnv(t, "")
			e.mount("jwt/", nil)
			e.c.auditManager = rec
			driver := signsAssertions(t, e.c, e.ctx, "as-agent")
			p, err := ParseCBPPolicy(e.ns, `path "gw/*" { capabilities = ["read"] }`)
			require.NoError(t, err)
			p.Name, p.Type = "gw-read", PolicyTypeCBP
			require.NoError(t, e.c.policyStore.SetPolicy(e.ctx, p, nil))
			grantRole(t, e.c, e.ctx, testGrant{Role: "reader", Policies: []string{"gw-read"}, Spec: "as-agent", Mount: "auth/jwt/"})
			gw := &answeringGateway{gwProvider: gwProvider{mockTransparentModeProvider{transparentMode: true, autoAuthPath: "auth/jwt/"}}}
			mountGateway(t, e.c, "gw/", gw)

			hr := httptest.NewRequest(http.MethodGet, "/v1/gw/gateway/x", nil)
			hr.Header.Set("Authorization", "Bearer "+e.token("agent-1", ""))
			hr.Header.Set("X-Warden-Role", "reader")
			req := &logical.Request{Path: "gw/gateway/x", Operation: logical.ReadOperation, HTTPRequest: hr, RequestID: "req-gw"}
			resp, err := e.c.handleCancelableRequest(e.ctx, req)
			require.NoError(t, err)
			// A streamed request's entry records the path within its mount.
			return signedThroughPipeline{path: "gateway/x", req: req, resp: resp, driver: driver, gateway: gw}
		},
		"access backend": func(t *testing.T, rec *assertionAudit) signedThroughPipeline {
			env := newAccessEnv(t, "auth/jwt/")
			env.c.auditManager = rec
			ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
			require.NoError(t, env.c.credConfigStore.DeleteSpec(ctx, "access-ro"))
			driver := signsAssertions(t, env.c, ctx, "access-ro")
			te, err := env.c.tokenStore.GenerateToken(ctx, TypeServiceToken, &AuthData{
				PrincipalID: "operator", ExpireAt: time.Now().Add(time.Hour), Policies: []string{"access-reader"},
			})
			require.NoError(t, err)

			resp, req, err := env.get(t, "db/access/ro", map[string]string{"X-Warden-Token": te.Data["token"]})
			require.NoError(t, err)
			return signedThroughPipeline{path: "db/access/ro", req: req, resp: resp, driver: driver}
		},
	}

	for name, surface := range surfaces {
		t.Run(name, func(t *testing.T) {
			rec := &assertionAudit{ok: true}
			r := surface(t, rec)
			require.NotNil(t, r.resp)
			require.NoError(t, r.resp.Err)
			entries := rec.recorded()
			require.Len(t, entries, 1)
			own := rec.requestEntry(t, r.path)
			assert.Same(t, own.Request, entries[0].Request, "the request entry's own request")
			assert.Same(t, own.Auth, entries[0].Auth, "the request entry's own auth")
			sent := r.driver.exchanged()
			require.Len(t, sent, 1)
			assert.Equal(t, sent[0], opaque.Reveal(entries[0].Assertion.Token), "the upstream receives the JWT recorded")
			if r.gateway != nil {
				assert.EqualValues(t, 1, r.gateway.handled.Load())
			}
		})

		t.Run(name+", no device took it", func(t *testing.T) {
			rec := &assertionAudit{ok: true, err: errors.New("device down")}
			r := surface(t, rec)
			require.NotNil(t, r.resp)
			require.Error(t, r.resp.Err)
			assert.Equal(t, http.StatusInternalServerError, logical.GetErrorCode(r.resp.Err))
			assert.Len(t, rec.recorded(), 1)
			assert.Empty(t, r.driver.exchanged(), "no upstream receives a JWT no device recorded")
			if r.gateway != nil {
				assert.Zero(t, r.gateway.handled.Load(), "the gateway never handles the request")
			}
		})
	}
}

// A spec that acts for a user is minted for the verified user of the request. A
// request without one is told to authenticate, and a user the spec does not act
// for is refused: neither is a bad request, nor the upstream's failure.
func TestMintSpecForRequest_ActsForUser(t *testing.T) {
	c, driver := setupActingUser(t)
	users := accessorOf(t, c, "jwt-users/")
	resp := roleRequest(t, c, rootCtx(), logical.CreateOperation, "cred/specs/as-user",
		actingUserBody(users, map[string]any{credential.DelegatedUserClaimKey: "uid"}))
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)

	mint := func(user *logical.TokenEntry) (*logical.Request, error) {
		req := requestWith("s.x", nil)
		if user != nil {
			req.User = &logical.UserPrincipal{TokenEntry: user}
		}
		return req, c.mintSpecForRequest(rootCtx(), req, &logical.TokenEntry{ID: "agent-tok", PrincipalID: "agent"}, "as-user", nil)
	}
	user := func(id, principal, mount, uid string) *logical.TokenEntry {
		return &logical.TokenEntry{ID: id, PrincipalID: principal, MountAccessor: mount, Metadata: map[string]string{"uid": uid}}
	}

	for _, uid := range []string{"42", "43"} {
		req, err := mint(user("user-tok-"+uid, "ada", users, uid))
		require.NoError(t, err)
		assert.Equal(t, "for "+uid, req.Credential.Data["token"])
	}

	for _, tt := range []struct {
		name string
		user *logical.TokenEntry
		want int
	}{
		{"no user", nil, http.StatusUnauthorized},
		{"another mount", user("u1", "ada", accessorOf(t, c, "jwt-agents/"), "42"), http.StatusForbidden},
		{"no claim", user("u2", "ada", users, ""), http.StatusForbidden},
		{"an agent's subject", user("u3", credential.WardenSubjectPrefix+"x", users, "42"), http.StatusForbidden},
	} {
		req, err := mint(tt.user)
		require.Error(t, err, tt.name)
		assert.Equal(t, tt.want, logical.GetErrorCode(err), "%s: %v", tt.name, err)
		assert.Nil(t, req.Credential, tt.name)
	}

	driver.userErr = fmt.Errorf("the upstream has no such user: %w", credential.ErrUserNotAllowed)
	_, err := mint(user("u4", "ada", users, "44"))
	assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err))
	assert.Zero(t, driver.ownMints.Load())
}

// The same from the user's own JWT, admitted by a real auth mount, in the root
// namespace and in a child one. The mount that admits it and the claims it maps
// now decide who the credential acts for; the JWT stays the same throughout.
func TestMintSpecForRequest_ActsForUser_UserLeg(t *testing.T) {
	for _, nsPath := range []string{"", "team-a/"} {
		t.Run("namespace "+nsPath, func(t *testing.T) {
			e := newJWTEnv(t, nsPath)
			c := e.c
			c.authMethods["jwt"] = jwtmethod.Factory
			configure := func(path string, config map[string]any) {
				resp, err := c.router.MatchingBackend(e.ctx, path).HandleRequest(e.ctx,
					&logical.Request{Operation: logical.UpdateOperation, Path: "config", Data: config})
				require.NoError(t, err)
				require.Less(t, resp.StatusCode, 300, "%v", resp.Err)
			}
			for _, path := range []string{"jwt-users/", "jwt-others/"} {
				require.NoError(t, c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: path}))
				configure("auth/"+path, map[string]any{
					"jwt_validation_pubkeys": []string{e.pubPEM}, "bound_audiences": "warden",
					"entity_kind": logical.EntityKindHuman, "facts": map[string]any{"sub": "uid"},
				})
			}
			driver := &actingUserDriver{}
			require.NoError(t, c.credentialDriverRegistry.RegisterFactory(actingUserFactory{entityChainFactory{driver}}))
			require.NoError(t, c.credentialTypeRegistry.Register(&testCredentialType{typeName: "acting_test"}))
			require.NoError(t, c.credConfigStore.CreateSource(e.ctx, &credential.CredSource{Name: "acting", Type: driver.Type()}))
			resp := roleRequest(t, c, e.ctx, logical.CreateOperation, "cred/specs/as-user",
				actingUserBody("auth/jwt-users/", map[string]any{credential.DelegatedUserClaimKey: "uid"}))
			require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", resp.Err)

			jwt := e.token("ada", "")
			mint := func(userAuthPath string) (*logical.Request, error) {
				req := requestWith("s.x", nil)
				req.MountPoint = nsPath + "upstream/"
				require.NoError(t, c.captureUserContext(e.ctx, req, userAuthPath, nil, jwt))
				return req, c.mintSpecForRequest(e.ctx, req, &logical.TokenEntry{ID: "agent-tok", PrincipalID: "agent"}, "as-user", nil)
			}

			first, err := mint("auth/jwt-users/")
			require.NoError(t, err)
			assert.Equal(t, "for ada", first.Credential.Data["token"])
			again, err := mint("auth/jwt-users/")
			require.NoError(t, err)
			assert.Same(t, first.Credential, again.Credential)

			_, err = mint("auth/jwt-others/")
			assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err), "another mount: %v", err)

			configure("auth/jwt-users/", map[string]any{"facts": map[string]any{"aud": "uid"}})
			remapped, err := mint("auth/jwt-users/")
			require.NoError(t, err)
			assert.Equal(t, first.User.TokenEntry.ID, remapped.User.TokenEntry.ID, "so the cache key is the same")
			assert.Equal(t, "for warden", remapped.Credential.Data["token"])
		})
	}
}

// wardenAssertionEnv is a core whose issuer records through rec, with a
// warden_assertion spec named "signed".
func wardenAssertionEnv(t testing.TB, iss func(*credential.AssertionGate) *OIDCIssuer, rec *assertionAudit) (*Core, context.Context) {
	t.Helper()
	c, ctx := createTestCore(t), rootCtx()
	c.auditManager = rec
	if iss != nil {
		c.oidcIssuer = iss(credential.NewAssertionGate(c, c.logger))
	}
	require.NoError(t, c.credConfigStore.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion}))
	require.NoError(t, c.credConfigStore.CreateSpec(ctx, wardenAssertionSpec("signed", nil)))
	return c, ctx
}

// The credential of a warden_assertion spec is the JWT itself: it verifies against
// the published keys for the spec's audience, one signature serves every request
// until its lease ends, and the next request then gets another.
func TestMintSpecForRequest_WardenAssertion(t *testing.T) {
	const issuerURL = "https://warden-oidc.example"
	ready := func(gate *credential.AssertionGate) *OIDCIssuer { return newReadyIssuerWithGate(t, issuerURL, gate) }
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}}
	mint := func(c *Core, ctx context.Context) (*credential.Credential, error) {
		req := requestWith("s.x", nil)
		err := c.mintSpecForRequest(ctx, req, assertionAgent(), "signed", origin)
		return req.Credential, err
	}

	t.Run("verifies and is reused", func(t *testing.T) {
		rec := &assertionAudit{ok: true}
		c, ctx := wardenAssertionEnv(t, ready, rec)
		cred, err := mint(c, ctx)
		require.NoError(t, err)

		keySet, err := jwt.NewJSONWebKeySet(ctx, serveJWKS(t, c.oidcIssuer).URL, "")
		require.NoError(t, err)
		validator, err := jwt.NewValidator(keySet)
		require.NoError(t, err)
		claims, err := validator.Validate(ctx, cred.Data["api_key"], jwt.Expected{
			Issuer: issuerURL, Audiences: []string{"https://forge.example.com/warden"}, SigningAlgorithms: []jwt.Alg{jwt.RS256},
		})
		require.NoError(t, err)
		assert.Equal(t, "wid:root:auth_jwt_1:agent-7", claims["sub"])
		assert.Equal(t, "root/reader", claims["warden_role"])
		assert.Equal(t, claims["nbf"], claims["iat"], "an upstream whose clock is behind accepts it")
		assert.Greater(t, cred.LeaseTTL, time.Duration(0))
		assert.LessOrEqual(t, cred.LeaseTTL, defaultAssertionTTL, "never served past its exp")

		again, err := mint(c, ctx)
		require.NoError(t, err)
		assert.Same(t, cred, again)
		entries := rec.recorded()
		require.Len(t, entries, 1, "the second request signs nothing")
		assert.Equal(t, "credential", entries[0].Assertion.Slot, "it is exchanged for nothing")
		assert.Equal(t, "signed", entries[0].Assertion.SourceName)
		assert.Equal(t, cred.Data["api_key"], opaque.Reveal(entries[0].Assertion.Token), "the upstream receives the JWT recorded")
		assert.Equal(t, []string{entries[0].Assertion.ID}, cred.AssertionIDs, "the request names it")
	})

	t.Run("another is signed once the lease ends", func(t *testing.T) {
		rec := &assertionAudit{ok: true}
		c, ctx := wardenAssertionEnv(t, ready, rec)
		first, err := mint(c, ctx)
		require.NoError(t, err)
		first.IssuedAt = first.IssuedAt.Add(-2 * defaultAssertionTTL)
		require.True(t, first.IsExpired(), "precondition")

		second, err := mint(c, ctx)
		require.NoError(t, err)
		assert.NotEqual(t, decodeAssertionClaims(t, first.Data["api_key"])["jti"], decodeAssertionClaims(t, second.Data["api_key"])["jti"])
		assert.Len(t, rec.recorded(), 2)
	})

	t.Run("a burst signs once", func(t *testing.T) {
		rec := &assertionAudit{ok: true}
		c, ctx := wardenAssertionEnv(t, ready, rec)
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := mint(c, ctx)
				assert.NoError(t, err)
			}()
		}
		wg.Wait()
		assert.Len(t, rec.recorded(), 1)
	})

	t.Run("no issuer, no credential", func(t *testing.T) {
		rec := &assertionAudit{ok: true}
		c, ctx := wardenAssertionEnv(t, nil, rec)
		cred, err := mint(c, ctx)
		require.Error(t, err)
		assert.Nil(t, cred)
		assert.Empty(t, rec.recorded())
	})
}

// BenchmarkMintSpecForRequest_AssertionHit is a request served from the cache, for
// a spec whose JWT is the credential and for one that exchanges it: the first
// must cost no more than the second.
func BenchmarkMintSpecForRequest_AssertionHit(b *testing.B) {
	c, ctx := wardenAssertionEnv(b, nil, &assertionAudit{ok: true})
	signsAssertions(b, c, ctx, "exchanged")
	origin := &audit.LogEntry{Request: &audit.Request{ID: "req-1"}}
	req, te := requestWith("s.x", nil), assertionAgent()
	for _, spec := range []string{"signed", "exchanged"} {
		b.Run(spec, func(b *testing.B) {
			require.NoError(b, c.mintSpecForRequest(ctx, req, te, spec, origin))
			b.ReportAllocs()
			for b.Loop() {
				_ = c.mintSpecForRequest(ctx, req, te, spec, origin)
			}
		})
	}
}

// In the delegation shape the entity acts: the actor token Warden mints names the
// entity, with the namespace-qualified role.
func TestResolveExchangeInputs_WardenEntity_Actor(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	seedExchangeSpec(t, c, ctx, "for-user", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:   credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "https://sts.example/aud",
	})
	req := requestWith("s.opaque-session", nil)
	req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{}, RawToken: "eyJ.user"}

	inputs, err := resolveExchangeInputsForTest(c, ctx, req, entityCaller("for-user", "auth_jwt_8f3a", "p"))
	require.NoError(t, err)
	assert.Equal(t, "eyJ.user", inputs.SubjectToken)
	assert.True(t, strings.HasPrefix(inputs.ActorCacheIdentity, "wfe:k3Rb9Q:"+testEntityID+"\x00"))

	tok, err := inputs.ResolveActorToken(ctx)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)
	assert.Equal(t, "wfe:k3Rb9Q:"+testEntityID, claims["sub"])
	assert.Equal(t, "k3Rb9Q/billing", claims["warden_role"])
}

// The entity prefix is reserved like the native one: a user whose IdP subject
// reads "wfe:…" would pass as an agent to a verifier trusting "wfe:<ns>:*", so the
// user is refused, the prefix named, on either minting source.
func TestResolveExchangeInputs_UserWithEntityPrefixIsRefused(t *testing.T) {
	c, ctx := exchangeResolveEnv(t)
	c.oidcIssuer = newReadyIssuer(t, "https://warden-oidc.example")
	for _, src := range []string{credential.SourceWardenIdentity, credential.SourceWardenEntity} {
		t.Run(src, func(t *testing.T) {
			seedSpec(t, c, ctx, "as-user-"+src, map[string]string{
				credential.ConfigSubjectTokenSource:  src,
				credential.ConfigAssertionAudience:   "https://orders.example/aud",
				credential.ConfigAssertionUserClaims: "sub",
			})
			req := requestWith("s.opaque-session", nil)
			req.User = &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{PrincipalID: "wfe:k3Rb9Q:" + testEntityID}}

			_, err := resolveExchangeInputsForTest(c, ctx, req, entityCaller("as-user-"+src, "auth_jwt_8f3a", "p"))
			require.Error(t, err)
			assert.ErrorIs(t, err, credential.ErrReservedPrincipal)
			assert.Contains(t, err.Error(), `"wfe:"`)
			assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err))
		})
	}
}

// The control-path ownership check allocates nothing on every path that
// passes: a mount the block never owned (one atomic load, whatever the
// operation), a read of an owned mount, and the bootstrap's own write to it.
// A gateway request never calls it: a provider's entry fails the class test
// before it.
func TestAuthMountWrite_Allocations(t *testing.T) {
	c := createTestCore(t)
	c.authMethods["mock"] = MockProviderFactory
	ctx := rootCtx()
	require.NoError(t, c.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "mock", Path: "api/"}))
	require.NoError(t, c.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "mock", Path: "operators/"}))
	api := c.router.MatchingMountEntry(ctx, "auth/api/")
	owned := ownAuthMount(t, c, ctx, "operators/", true, &logical.DeclaredMark{Hash: "h"})
	bootstrap := withBootstrapWrite(ctx, "h")

	for name, f := range map[string]func() error{
		"an API mount":                     func() error { return c.authMountWrite(ctx, api, logical.UpdateOperation) },
		"a read of an owned mount":         func() error { return c.authMountWrite(ctx, owned, logical.ReadOperation) },
		"the bootstrap's write to its own": func() error { return c.authMountWrite(bootstrap, owned, logical.UpdateOperation) },
	} {
		require.NoError(t, f(), name)
		assert.Zero(t, testing.AllocsPerRun(1000, func() { _ = f() }), name)
	}
}

// The declared-names check costs a create a pointer load without a block, and
// a map lookup or a few prefix compares with one; it allocates nothing unless
// it refuses.
func TestDeclaredNames_Allocations(t *testing.T) {
	c := createTestCore(t)
	ctx := rootCtx()
	check := func() {
		_ = c.refuseDeclaredMount(ctx, "other/")
		_ = c.refuseDeclaredGroup(ctx, namespace.RootNamespace, "other")
	}
	require.NoError(t, c.refuseDeclaredMount(ctx, "operators/"))
	assert.Zero(t, testing.AllocsPerRun(1000, check), "no block")

	c.bootstrap = newBootstrapper(c, &config.BootstrapBlock{
		Auths:  []*config.BootstrapAuth{{Type: "jwt", Path: "operators"}},
		Groups: []*config.BootstrapGroup{{Name: "admins"}},
	}, nil)
	require.Error(t, c.refuseDeclaredMount(ctx, "operators/"))
	assert.Zero(t, testing.AllocsPerRun(1000, check), "a block, other names")
}

func BenchmarkAuthMountWrite(b *testing.B) {
	c := createTestCore(b)
	c.authMethods["mock"] = MockProviderFactory
	ctx := rootCtx()
	require.NoError(b, c.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "mock", Path: "api/"}))
	api := c.router.MatchingMountEntry(ctx, "auth/api/")
	b.ReportAllocs()
	for b.Loop() {
		_ = c.authMountWrite(ctx, api, logical.UpdateOperation)
	}
}
