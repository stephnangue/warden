package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hashicorp/go-multierror"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renderingProvider is a streaming (gateway) provider that renders gateway
// failures, recording what core handed it.
type renderingProvider struct {
	mockTransparentModeProvider
	decline bool
	headers http.Header

	mu    sync.Mutex
	calls int
	got   *logical.GatewayFailure
}

var _ logical.GatewayErrorRenderer = (*renderingProvider)(nil)

// SpecialPaths declares gateway* as streaming, as real providers do, so core
// takes the gateway (streamed) branch for it.
func (p *renderingProvider) SpecialPaths() *logical.Paths {
	return &logical.Paths{Stream: []string{"gateway*"}}
}

func (p *renderingProvider) RenderGatewayError(req *logical.Request, f *logical.GatewayFailure) *logical.Response {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.got = f
	if p.decline {
		return nil
	}
	h := http.Header{"Content-Type": {"text/xml"}}
	for k, v := range p.headers {
		h[k] = v
	}
	return &logical.Response{StatusCode: http.StatusTeapot, Headers: h, Body: []byte("<rendered/>")}
}

// recordingAuditManager captures response audit entries.
type recordingAuditManager struct {
	mockAuditManager
	mu        sync.Mutex
	responses []*audit.LogEntry
}

func (m *recordingAuditManager) LogResponse(_ context.Context, e *audit.LogEntry) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.responses = append(m.responses, e)
	return true, nil
}

func mountGateway(t *testing.T, c *Core, path string, backend logical.Backend) {
	t.Helper()
	require.NoError(t, c.router.Mount(path, backend, &MountEntry{
		Path:        path,
		Type:        "fake",
		Class:       mountClassProvider,
		UUID:        path + "-uuid",
		Accessor:    path + "acc",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}, &mockBarrierView{prefix: "provider/" + path + "-uuid/"}))
}

// TestRenderGatewayFailure_ThroughCore drives a real gateway failure — a
// transparent-auth failure, one of the two errors seen live — through
// handleCancelableRequest, so the hook's wiring and the audit are both covered:
// the client gets the renderer's answer, and the audit records that same status
// while keeping the original error text.
func TestRenderGatewayFailure_ThroughCore(t *testing.T) {
	c := createTestCore(t)
	rec := &recordingAuditManager{}
	c.auditManager = rec
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// autoAuthPath names a mount that does not exist, so the implicit login fails.
	p := &renderingProvider{mockTransparentModeProvider: mockTransparentModeProvider{
		transparentMode: true, autoAuthPath: "auth/agent-jwt/",
	}}
	mountGateway(t, c, "fakegw/", p)

	hr := httptest.NewRequest(http.MethodGet, "/v1/fakegw/gateway/thing", nil)
	hr.Header.Set("X-Warden-Role", "reader") // a role is selected, so admission is attempted
	resp, err := c.handleCancelableRequest(ctx, &logical.Request{
		Path: "fakegw/gateway/thing", Operation: logical.ReadOperation,
		HTTPRequest: hr, RequestID: "req-123",
	})

	require.NoError(t, err, "a rendered failure is an answer, not an error for the HTTP layer to format")
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusTeapot, resp.StatusCode)
	assert.Equal(t, "<rendered/>", string(resp.Body))
	assert.Equal(t, "text/xml", resp.Headers.Get("Content-Type"))

	require.Equal(t, 1, p.calls)
	assert.Equal(t, logical.GatewayFailureAuth, p.got.Class)
	assert.Equal(t, http.StatusUnauthorized, p.got.Status)
	assert.Equal(t, "req-123", p.got.RequestID)
	require.Error(t, p.got.Err)

	require.Len(t, rec.responses, 1)
	entry := rec.responses[0]
	require.NotNil(t, entry.Response)
	assert.Equal(t, http.StatusTeapot, entry.Response.StatusCode,
		"the audit must record the status the client received")
	assert.Equal(t, p.got.Err.Error(), entry.Error, "the audit must keep the original error text")
}

// TestRenderGatewayFailure_PolicyDenialThroughCore drives the other failure seen
// live, a token the policy check refuses, through handleCancelableRequest, so the
// shape CheckToken really returns (a 403 response and a multierror) is the one
// classified.
func TestRenderGatewayFailure_PolicyDenialThroughCore(t *testing.T) {
	c := createTestCore(t)
	rec := &recordingAuditManager{}
	c.auditManager = rec
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := &renderingProvider{}
	mountGateway(t, c, "fakegw/", p)

	hr := httptest.NewRequest(http.MethodGet, "/v1/fakegw/gateway/thing", nil)
	resp, err := c.handleCancelableRequest(ctx, &logical.Request{
		Path: "fakegw/gateway/thing", Operation: logical.ReadOperation,
		HTTPRequest: hr, RequestID: "req-456", ClientToken: "not-a-token",
	})

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusTeapot, resp.StatusCode)

	require.Equal(t, 1, p.calls)
	assert.Equal(t, logical.GatewayFailureDenied, p.got.Class)
	assert.Equal(t, http.StatusForbidden, p.got.Status)
	assert.ErrorIs(t, p.got.Err, sdklogical.ErrPermissionDenied)

	require.Len(t, rec.responses, 1)
	assert.Equal(t, http.StatusTeapot, rec.responses[0].Response.StatusCode)
	assert.Equal(t, auditErrorText(p.got.Err), rec.responses[0].Error)
	assert.Equal(t, "permission denied", rec.responses[0].Error, "the failure's message, not the multierror's bulleted text")
}

// A failure that comes back after routing still finds its renderer: routing
// leaves req.Path relative to the mount, so the hook resolves the backend from
// the path it was handed instead.
func TestRenderGatewayFailure_AfterRouting(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := &renderingProvider{}
	mountGateway(t, c, "fakegw/", p)

	req := &logical.Request{Path: "fakegw/gateway/x", Streamed: true, RequestID: "rid"}
	_, err := c.doRouting(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "gateway/x", req.Path, "routing leaves req.Path relative to the mount")

	out, err := c.renderGatewayFailure(ctx, req, "fakegw/gateway/x",
		logical.ErrorResponse(logical.ErrBadRequest("failed after routing")), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusTeapot, out.StatusCode)
	assert.Equal(t, 1, p.calls)
}

// TestRenderGatewayFailure_Classes drives each failure shape core produces for a
// gateway request, and checks the renderer is handed the right class and status.
func TestRenderGatewayFailure_Classes(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := &renderingProvider{}
	mountGateway(t, c, "fakegw/", p)
	req := func() *logical.Request {
		return &logical.Request{Path: "fakegw/gateway/x", Streamed: true, RequestID: "rid"}
	}

	issue := &logical.CredentialIssueError{Spec: "s", Err: errors.New("upstream said no")}
	for _, tc := range []struct {
		name       string
		resp       *logical.Response
		err        error
		wantClass  logical.GatewayFailureClass
		wantStatus int
	}{
		{
			// CheckToken's shape: a 403 response AND a multierror-wrapped sentinel.
			name:       "policy denial (error exit)",
			resp:       logical.ErrorResponse(sdklogical.ErrPermissionDenied),
			err:        multierror.Append(nil, sdklogical.ErrPermissionDenied),
			wantClass:  logical.GatewayFailureDenied,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "transparent auth (response exit)",
			resp:       logical.ErrorResponse(logical.ErrUnauthorized("bad jwt")),
			wantClass:  logical.GatewayFailureAuth,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "credential issuance (response exit)",
			resp:       logical.ErrorResponse(issue),
			wantClass:  logical.GatewayFailureMint,
			wantStatus: http.StatusInternalServerError,
		},
		{
			// The upstream refused the credential Warden presented: a
			// status clients do not retry, since every retry would ask again.
			name: "credential refused by the upstream",
			resp: logical.ErrorResponse(&logical.CredentialIssueError{Spec: "s",
				Err: &httputil.StatusError{Status: http.StatusBadRequest, Err: errors.New("invalid_grant")}}),
			wantClass:  logical.GatewayFailureMint,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "credential upstream unavailable",
			resp: logical.ErrorResponse(&logical.CredentialIssueError{Spec: "s",
				Err: &httputil.StatusError{Status: http.StatusBadGateway, Err: errors.New("bad gateway")}}),
			wantClass:  logical.GatewayFailureMint,
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "bad request",
			resp:       logical.ErrorResponse(logical.ErrBadRequest("no spec bound")),
			wantClass:  logical.GatewayFailureBadRequest,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "internal error",
			err:        ErrInternalError,
			wantClass:  logical.GatewayFailureInternal,
			wantStatus: http.StatusInternalServerError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := c.renderGatewayFailure(ctx, req(), "fakegw/gateway/x", tc.resp, tc.err)
			require.NoError(t, err)
			require.NotNil(t, out)
			assert.Equal(t, http.StatusTeapot, out.StatusCode)
			assert.Equal(t, tc.wantClass, p.got.Class)
			assert.Equal(t, tc.wantStatus, p.got.Status)
			assert.Equal(t, "rid", p.got.RequestID)
			// The original error is kept on the answer, for the audit.
			assert.Equal(t, p.got.Err, out.Err)
		})
	}
}

// Headers core attached to the original answer (a challenge, say) survive, but
// the renderer wins where it set the same header.
func TestRenderGatewayFailure_MergesHeaders(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := &renderingProvider{headers: http.Header{"X-Both": {"renderer"}}}
	mountGateway(t, c, "fakegw/", p)

	orig := logical.ErrorResponse(logical.ErrUnauthorized("bad jwt"))
	orig.Headers = http.Header{
		"Www-Authenticate": {`Basic realm="warden"`},
		"X-Both":           {"core"},
	}
	out, err := c.renderGatewayFailure(ctx,
		&logical.Request{Path: "fakegw/gateway/x", Streamed: true}, "fakegw/gateway/x", orig, nil)
	require.NoError(t, err)
	assert.Equal(t, `Basic realm="warden"`, out.Headers.Get("WWW-Authenticate"))
	assert.Equal(t, "renderer", out.Headers.Get("X-Both"))
	assert.Equal(t, "text/xml", out.Headers.Get("Content-Type"))
}

// Everything the hook must leave alone, returned exactly as given and with the
// renderer not consulted where it has no business being.
func TestRenderGatewayFailure_NoOps(t *testing.T) {
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := &renderingProvider{}
	mountGateway(t, c, "fakegw/", p)
	mountGateway(t, c, "plaingw/", &mockProvider{}) // does not implement the renderer
	declining := &renderingProvider{decline: true}
	mountGateway(t, c, "declinegw/", declining)

	failure := logical.ErrorResponse(logical.ErrUnauthorized("bad jwt"))
	for _, tc := range []struct {
		name string
		req  *logical.Request
		resp *logical.Response
		err  error
	}{
		{"not a gateway request", &logical.Request{Path: "fakegw/config"}, failure, nil},
		{"backend already wrote the response",
			&logical.Request{Path: "fakegw/gateway/x", Streamed: true},
			&logical.Response{Streamed: true, StatusCode: http.StatusBadGateway}, nil},
		{"standby redirect must reach the HTTP layer",
			&logical.Request{Path: "fakegw/gateway/x", Streamed: true}, nil, fmt.Errorf("wrap: %w", ErrStandby)},
		{"success", &logical.Request{Path: "fakegw/gateway/x", Streamed: true},
			&logical.Response{StatusCode: http.StatusOK}, nil},
		{"no response and no error", &logical.Request{Path: "fakegw/gateway/x", Streamed: true}, nil, nil},
		{"backend does not render",
			&logical.Request{Path: "plaingw/gateway/x", Streamed: true}, failure, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := p.calls
			out, err := c.renderGatewayFailure(ctx, tc.req, tc.req.Path, tc.resp, tc.err)
			assert.Same(t, tc.resp, out)
			assert.Equal(t, tc.err, err)
			assert.Equal(t, before, p.calls, "the renderer must not be consulted")
		})
	}

	t.Run("renderer declines", func(t *testing.T) {
		out, err := c.renderGatewayFailure(ctx,
			&logical.Request{Path: "declinegw/gateway/x", Streamed: true}, "declinegw/gateway/x", failure, nil)
		assert.Same(t, failure, out)
		assert.NoError(t, err)
		assert.Equal(t, 1, declining.calls, "consulted, and its nil respected")
	})
}

// Every push Warden refuses reaches git with its reason, whatever refused it, on
// each of the three requests a push is made of. Nothing goes to the host, no
// credential is minted, and the audit keeps the error.
func TestRenderGatewayFailure_RefusedPush(t *testing.T) {
	const receive, refs = "gateway/team/notes.git/git-receive-pack", "gateway/team/notes.git/info/refs"
	const noGrant = "permission denied: this role's policies don't allow this push"
	const noRole = `role "stranger" not found`
	type want struct {
		status      int
		body        string // what the answer holds; "" is an empty one
		contentType string
		drained     bool
	}
	report := func(lines ...string) want {
		body := "000eunpack ok\n"
		for _, l := range lines {
			body += fmt.Sprintf("%04xng %s\n", len("ng "+l+"\n")+4, l)
		}
		body += "0000"
		return want{200, fmt.Sprintf("%04x\x01%s0000", len(body)+5, body), "application/x-git-receive-pack-result", true}
	}
	empty := want{status: 200, contentType: "application/x-git-receive-pack-result", drained: true}
	text := func(status int, reason string) want {
		return want{status, "Warden: " + reason + "\n", "text/plain; charset=utf-8", false}
	}
	const pack = "PACK and what follows"
	const created = "create refs/heads/agent/a"

	for _, tc := range []struct {
		name, role, body string // body "" is info/refs
		want             want
		audited          string
	}{
		{"a git policy", "pusher", gitPushBody(created, "update refs/heads/main") + pack, report(
			"refs/heads/agent/a Warden git policy: not applied because update of branch main is not allowed",
			"refs/heads/main Warden git policy: update of branch main is not allowed"), "permission denied"},
		{"a git policy, an option", "pusher", gitPushBody(created, "-o ci.variable=TOKEN=s3cret") + pack, report(
			"refs/heads/agent/a Warden git policy: push option ci.variable is not allowed"), "permission denied"},
		{"a git policy, a ref and an option", "pusher", gitPushBody(created, "update refs/heads/main", "-o ci.skip") + pack, report(
			"refs/heads/agent/a Warden git policy: push option ci.skip is not allowed",
			"refs/heads/main Warden git policy: update of branch main is not allowed"), "permission denied"},
		{"no git policy", "unruled", gitPushBody(created, "create refs/tags/v1") + pack, report(
			"refs/heads/agent/a Warden git policy: no git policy covers this path",
			"refs/tags/v1 Warden git policy: no git policy covers this path"), "permission denied"},
		{"no git policy, the push before a large one", "unruled", "0000", empty, "permission denied"},
		{"no grant", "cloner", gitPushBody(created) + pack, report("refs/heads/agent/a Warden: " + noGrant), "permission denied"},
		{"no grant, the push before a large one", "cloner", "0000", empty, "permission denied"},
		{"no grant on info/refs", "nothing", "", text(403, noGrant), "permission denied"},
		{"a role that is not granted", "stranger", gitPushBody(created) + pack, report("refs/heads/agent/a Warden: " + noRole), noRole},
		{"a role that is not granted, the push before a large one", "stranger", "0000", empty, noRole},
		{"a role that is not granted, on info/refs", "stranger", "", text(403, noRole), noRole},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, b := gitPushEnv(t)
			b.native = nativeGitRefusals(t)
			require.NoError(t, setRawPolicy(t, e.c.policyStore, "clone-only", PolicyTypeCBP, `path "gl/gateway/*" { capabilities = ["read"] }`))
			require.NoError(t, setRawPolicy(t, e.c.policyStore, "elsewhere", PolicyTypeCBP, `path "other/*" { capabilities = ["read"] }`))
			grantRole(t, e.c, e.ctx, testGrant{Role: "cloner", Policies: []string{"clone-only"}, Spec: "push-token", Mount: "auth/jwt/"})
			grantRole(t, e.c, e.ctx, testGrant{Role: "nothing", Policies: []string{"elsewhere"}, Spec: "push-token", Mount: "auth/jwt/"})
			rec := &recordingAuditManager{}
			e.c.auditManager = rec

			var req *logical.Request
			if tc.body == "" {
				req = gitRequest(http.MethodGet, refs+"?service=git-receive-pack", "", nil)
				req.Path = "gl/" + refs
				req.HTTPRequest.SetBasicAuth(tc.role, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
			} else {
				req = pushRequest(receive, tc.body, tc.role)
			}
			body := req.HTTPRequest.Body
			resp, err := e.c.handleCancelableRequest(e.ctx, req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, tc.want.status, resp.StatusCode)
			assert.Equal(t, tc.want.body, string(resp.Body))
			assert.NotNil(t, resp.Body)
			assert.Equal(t, tc.want.contentType, resp.Headers.Get("Content-Type"))
			if tc.want.drained {
				left, err := io.ReadAll(body)
				require.NoError(t, err)
				assert.Empty(t, left, "git reads no answer before it has sent the push")
			}

			assert.Zero(t, b.forwarded)
			assert.Nil(t, req.Credential, "no credential is minted")
			require.Len(t, rec.responses, 1)
			assert.Equal(t, tc.want.status, rec.responses[0].Response.StatusCode)
			assert.Equal(t, tc.audited, rec.responses[0].Error)
		})
	}

	t.Run("info/refs with no role keeps its 401 and its challenge", func(t *testing.T) {
		e, b := gitPushEnv(t)
		b.native = nativeGitRefusals(t)
		req := gitRequest(http.MethodGet, refs+"?service=git-receive-pack", "", nil)
		req.Path = "gl/" + refs
		req.HTTPRequest.SetBasicAuth("", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
		resp, err := e.c.handleCancelableRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, `Basic realm="warden"`, resp.Headers.Get("WWW-Authenticate"))
		assert.Equal(t, "text/plain; charset=utf-8", resp.Headers.Get("Content-Type"))
		assert.Contains(t, string(resp.Body), "Warden: ")
		assert.Zero(t, b.forwarded)
	})
	t.Run("an agent whose identity holds no role reads why", func(t *testing.T) {
		e, b := gitPushEnv(t)
		b.native = nativeGitRefusals(t)
		require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, &identityConfig{UnknownAliases: unknownAliasesDeny}))
		req := pushRequest(receive, gitPushBody(created)+pack, "pusher")
		resp, err := e.c.handleCancelableRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, string(resp.Body),
			"ng refs/heads/agent/a Warden: the credential presents no native identity through auth/jwt/; unknown_aliases=deny")
		assert.Zero(t, b.forwarded)
	})
	t.Run("a push with no credential keeps its 401 and is not drained", func(t *testing.T) {
		e, b := gitPushEnv(t)
		b.native = nativeGitRefusals(t)
		req := pushRequest("role/pusher/"+receive, gitPushBody(created)+pack, "")
		body := req.HTTPRequest.Body
		resp, err := e.c.handleCancelableRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, `Basic realm="warden"`, resp.Headers.Get("WWW-Authenticate"))
		assert.Nil(t, resp.Body)
		left, err := io.ReadAll(body)
		require.NoError(t, err)
		assert.Equal(t, pack, string(left))
	})
	t.Run("a push with a token Warden doesn't know is not drained", func(t *testing.T) {
		e, b := gitPushEnv(t)
		b.native = nativeGitRefusals(t)
		req := pushRequest(receive, gitPushBody(created)+pack, "")
		req.HTTPRequest.Header.Set("X-Warden-Token", "unknown")
		req.ClientToken = "unknown"
		body := req.HTTPRequest.Body
		resp, err := e.c.handleCancelableRequest(e.ctx, req)
		assert.True(t, resp == nil || resp.StatusCode != http.StatusOK, "it reads as a push that was judged")
		if err == nil {
			require.NotNil(t, resp)
			err = resp.Err
		}
		require.Error(t, err)
		left, err := io.ReadAll(body)
		require.NoError(t, err)
		assert.Equal(t, pack, string(left))
		assert.Zero(t, b.forwarded)
	})
	// git asks for a credential on the 401 of a push it can send again, one with a
	// length, and could do nothing about the 401 of another.
	t.Run("a push that needs a user", func(t *testing.T) {
		for _, tc := range []struct{ chunked, gzipped bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
			e, b := gitPushEnv(t, func(b *gitPushBackend) { b.userAuthPath = "auth/user-jwt/" })
			b.native = nativeGitRefusals(t)
			body := gitPushBody("create refs/heads/mine/ana") + pack
			if tc.gzipped {
				body = gzipped(t, body)
			}
			req := pushRequest(receive, body, "")
			req.HTTPRequest.Header.Set("X-Warden-Agent-Token", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
			req.HTTPRequest.Header.Set("X-Warden-Role", "pusher")
			if tc.gzipped {
				req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			}
			if tc.chunked {
				req.HTTPRequest.ContentLength = -1
			}
			resp, err := e.c.handleCancelableRequest(e.ctx, req)
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Zero(t, b.forwarded)
			if !tc.chunked {
				assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
				assert.Contains(t, resp.Headers.Get("WWW-Authenticate"), `Basic realm="warden"`)
				continue
			}
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Contains(t, string(resp.Body), "ng refs/heads/mine/ana Warden: ")
			assert.Contains(t, string(resp.Body), "run it with -c http.proactiveAuth=basic\n")
		}
	})
	t.Run("a push that can't be read keeps its 403", func(t *testing.T) {
		e, b := gitPushEnv(t)
		b.native = nativeGitRefusals(t)
		_, err := e.c.handleCancelableRequest(e.ctx, pushRequest(receive, "not a push", "pusher"))
		var gitErr *ErrGitPolicyDenied
		require.ErrorAs(t, err, &gitErr)
	})
}
