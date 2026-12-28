package core

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockUnauthPathBackend declares every path unauthenticated, the way a provider
// with a configured unauthenticated-path pattern behaves. The base
// StreamingBackend implementation is pattern-only and never inspects the
// request, so it cannot itself tell a credential-less probe from a
// cert-authenticated request.
type mockUnauthPathBackend struct {
	mockTransparentModeProvider
	userAuthPath string
	// userAuthRefusal is what UserAuthRefusal answers.
	userAuthRefusal error
}

func (m *mockUnauthPathBackend) IsUnauthenticatedPath(_ *http.Request, _ string) bool { return true }

// GetUserAuthPath makes the mount a protected resource when non-empty, which is
// what turns an empty agent into "the cert is the agent".
func (m *mockUnauthPathBackend) GetUserAuthPath() string { return m.userAuthPath }
func (m *mockUnauthPathBackend) UserAuthRefusal() error  { return m.userAuthRefusal }

// ExtractTokens replaces the base mock's stub, which returns no credentials at
// all. The gate now turns on the extracted user credential, so a stub would
// make every case look credential-less and the test would pass regardless of
// what the gate does.
func (m *mockUnauthPathBackend) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	return logical.ExtractTokensDefault(r, userLeg)
}

// TestStreamUnauthenticatedGate pins what disqualifies a request from
// passthrough: an extracted user credential, not a client certificate.
//
// The gate is entered on ClientToken == "", which used to imply "no credential
// at all". On a protected-resource mount that is now routine, since an empty
// agent there means "the certificate is the agent" — so a request carrying a
// user credential must not be marked StreamUnauthenticated and skip CheckToken,
// minting, user capture and audit.
//
// A certificate alone must not disqualify it. Git's opening info/refs probe is
// exactly that shape — cert agent, no Authorization — and it has to reach the
// upstream to collect the WWW-Authenticate that teaches the client to retry
// with credentials. Gating on the certificate broke every cert-agent git clone.
func TestStreamUnauthenticatedGate(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	mount := func(t *testing.T, path, uuid, userAuthPath string) {
		t.Helper()
		backend := &mockUnauthPathBackend{userAuthPath: userAuthPath}
		entry := &MountEntry{
			Path:        path,
			Type:        "mcp",
			Class:       mountClassProvider,
			UUID:        uuid,
			Accessor:    uuid + "_acc",
			NamespaceID: namespace.RootNamespaceID,
			namespace:   namespace.RootNamespace,
		}
		require.NoError(t, core.router.Mount(path, backend, entry, &mockBarrierView{prefix: "provider/" + uuid + "/"}))
	}
	mount(t, "protected/", "protected-uuid", "auth/user-jwt/")
	mount(t, "plain/", "plain-uuid", "")

	newReq := func(mountPath string, withCert bool, authz string) *logical.Request {
		p := mountPath + "gateway/messages"
		hr := httptest.NewRequest(http.MethodPost, "/v1/"+p, nil)
		if authz != "" {
			hr.Header.Set("Authorization", authz)
		}
		if withCert {
			hr = hr.WithContext(listener.WithForwardedClientCert(hr.Context(), &x509.Certificate{}))
		}
		return &logical.Request{Path: p, Operation: logical.CreateOperation, HTTPRequest: hr}
	}

	t.Run("protected resource: no credential and no cert is still unauthenticated", func(t *testing.T) {
		req := newReq("protected/", false, "")
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.StreamUnauthenticated,
			"a genuinely credential-less probe must keep passing through")
	})

	t.Run("protected resource: a cert with no user credential still passes through", func(t *testing.T) {
		// The git probe shape. Nothing is minted or injected, so the upstream
		// sees an unauthenticated request and answers with the challenge the
		// client needs. Requiring auth here fails for want of a role, because
		// for git the role travels in the Basic username the probe has not sent.
		req := newReq("protected/", true, "")
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.StreamUnauthenticated,
			"a credential-less probe must reach the upstream even under a certificate")
	})

	t.Run("protected resource: a cert plus a user credential disqualifies it", func(t *testing.T) {
		// The actual hazard: passthrough here would skip CheckToken, minting,
		// user capture and audit for a request that carried a principal we are
		// meant to record.
		req := newReq("protected/", true, "Bearer user-jwt")
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.False(t, req.StreamUnauthenticated,
			"a user credential must never be dropped by an unauthenticated-path match")
	})

	t.Run("plain mount: a trusted cert does not disqualify it", func(t *testing.T) {
		// 0.19 behaviour, preserved. A cert cannot yield an empty agent here, so
		// an empty ClientToken still means "no credential" — and public
		// token-less endpoints must keep working behind mTLS or a mesh proxy.
		req := newReq("plain/", true, "")
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.True(t, req.StreamUnauthenticated,
			"non-opted-in mounts stay byte-identical")
	})

	t.Run("plain mount: Authorization is the agent, so it does not disqualify it", func(t *testing.T) {
		// Off the user leg Authorization resolves to the agent, so ClientToken
		// is non-empty and the gate is never entered — the same outcome as 0.19
		// but for the agent's sake, not the user's.
		req := newReq("plain/", false, "Bearer agent-jwt")
		_, _, _ = core.handleNonLoginRequest(ctx, req)
		assert.False(t, req.StreamUnauthenticated,
			"an agent credential off the user leg must still be authenticated")
	})
}

// gitProbeBackend is a git provider as the gate sees it: the githttp hooks
// decide what passes as git's probe (a smart-HTTP request without
// Authorization) and read the role from the Basic username, and off the user
// leg the agent is read as the git providers read it, the Basic password when
// one is set.
type gitProbeBackend struct {
	mockUnauthPathBackend
	// staticUnauth stands in for a provider's static unauthenticated-path
	// list: every path passes, git's or not.
	staticUnauth bool
}

var gitProbeHooks = githttp.BuildHooks(githttp.Options{})

func (b *gitProbeBackend) IsUnauthenticatedPath(r *http.Request, path string) bool {
	return b.staticUnauth || gitProbeHooks.IsUnauthenticatedRequest(r, path)
}

// SpecialPaths streams role paths as a streaming backend does, by the prefix
// "role/*": the router takes no wildcard in mid-path.
func (b *gitProbeBackend) SpecialPaths() *logical.Paths {
	return &logical.Paths{Stream: []string{"gateway/*", "role/*"}}
}

func (b *gitProbeBackend) GetAuthRoleFromRequest(r *http.Request) string {
	return gitProbeHooks.GetAuthRoleFromRequest(r)
}

func (b *gitProbeBackend) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	if _, pwd, ok := r.BasicAuth(); ok && pwd != "" && !userLeg {
		return pwd, ""
	}
	return logical.ExtractTokensDefault(r, userLeg)
}

// gitGateEnv is a core with a git provider mounted at gl/, whose
// auto_auth_path is a login stub granting the roles "dev" and "writer" to
// whatever it admits, and a policy that lets those roles read through gl/.
type gitGateEnv struct {
	c    *Core
	ctx  context.Context
	stub *loginStub
}

func newGitGateEnv(t *testing.T, authType string, backend logical.Backend) *gitGateEnv {
	t.Helper()
	c := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	p := testParsePolicy(t, `path "gl/*" { capabilities = ["read", "create"] }`)
	p.Name = "access-reader"
	p.Type = PolicyTypeCBP
	require.NoError(t, c.policyStore.SetPolicy(ctx, p, nil))
	stub := mountLoginStub(t, c, authType, "dev", "writer")
	mountGateway(t, c, "gl/", backend)
	return &gitGateEnv{c: c, ctx: ctx, stub: stub}
}

// gitBackend is a gitProbeBackend whose auto_auth_path is auth/<authType>/.
func gitBackend(authType string) *gitProbeBackend {
	b := &gitProbeBackend{}
	b.transparentMode = true
	b.autoAuthPath = "auth/" + authType + "/"
	return b
}

// gitRequest is a request on gl/ for path, carrying cert as a handshake or a
// forwarded certificate (cert "" carries none), and the given headers.
func gitRequest(method, path, cert string, headers map[string]string) *logical.Request {
	p := "gl/" + path
	hr := httptest.NewRequest(method, "/v1/"+p, nil)
	for k, v := range headers {
		hr.Header.Set(k, v)
	}
	if cert != "" {
		c, _ := spiffeFakeCert("git-agent-" + path + "-" + cert)
		if cert == "handshake" {
			hr = hr.WithContext(listener.WithHandshakeClientCert(hr.Context(), c))
		} else {
			hr = hr.WithContext(listener.WithForwardedClientCert(hr.Context(), c))
		}
	}
	op := logical.ReadOperation
	if method == http.MethodPost {
		op = logical.CreateOperation
	}
	return &logical.Request{Path: p, Operation: op, HTTPRequest: hr}
}

// TestStreamUnauthenticatedGate_GitCertAgentWithRole pins when a git request
// carrying a client certificate is authenticated rather than passed through as
// git's credential-less probe: when the provider's auth mount reads the
// certificate and the request names its role in the path or in X-Warden-Role.
// Git's first request then succeeds, and the clone needs no password.
//
// Every other shape stays a probe, so that the upstream's challenge brings git
// back with what its URL carries: a certificate with no role (the role rides in
// the Basic username, which only a challenge brings), default_role alone (the
// Basic username outranks it), a mount that cannot read the certificate, a
// spiffe mount's forwarded certificate (a JWT-SVID wins there), and a mount
// with user_auth_path (the challenge brings the user).
func TestStreamUnauthenticatedGate_GitCertAgentWithRole(t *testing.T) {
	const refs = "team/notes.git/info/refs"

	authenticated := func(t *testing.T, e *gitGateEnv, req *logical.Request, resp *logical.Response, role string) {
		t.Helper()
		assert.False(t, req.StreamUnauthenticated, "the certificate agent must not pass through as a probe")
		assert.NotNil(t, req.TokenEntry(), "implicit auth must have admitted the certificate")
		assert.Equal(t, role, req.RequestedRole)
		assert.EqualValues(t, 1, e.stub.logins.Load())
		if resp != nil && resp.Err != nil {
			assert.NotEqual(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err), resp.Err.Error())
		}
	}
	probe := func(t *testing.T, e *gitGateEnv, req *logical.Request) {
		t.Helper()
		assert.True(t, req.StreamUnauthenticated, "the request must pass through for the upstream's challenge")
		assert.Zero(t, e.stub.logins.Load(), "a probe logs nothing in")
	}

	for _, tc := range []struct {
		name, authType, path, cert string
		headers                    map[string]string
		method                     string
		configure                  func(*gitProbeBackend)
		role                       string // "" for a probe
	}{
		{name: "cert mount, role in the path", authType: "cert", path: "role/dev/gateway/" + refs, cert: "forwarded", role: "dev"},
		{name: "cert mount, role in X-Warden-Role", authType: "cert", path: "gateway/" + refs, cert: "forwarded",
			headers: map[string]string{"X-Warden-Role": "dev"}, role: "dev"},
		{name: "cert mount, a handshake certificate", authType: "cert", path: "role/dev/gateway/" + refs, cert: "handshake", role: "dev"},
		{name: "spiffe mount, a handshake certificate", authType: "spiffe", path: "role/dev/gateway/" + refs, cert: "handshake", role: "dev"},
		{name: "the upload-pack POST after it", authType: "cert", path: "role/dev/gateway/team/notes.git/git-upload-pack",
			cert: "forwarded", method: http.MethodPost, role: "dev"},

		{name: "a certificate and no role", authType: "cert", path: "gateway/" + refs, cert: "forwarded"},
		{name: "default_role alone", authType: "cert", path: "gateway/" + refs, cert: "forwarded",
			configure: func(b *gitProbeBackend) { b.defaultAuthRole = "dev" }},
		{name: "no certificate", authType: "cert", path: "role/dev/gateway/" + refs},
		{name: "a certificate header the middleware did not accept", authType: "cert", path: "role/dev/gateway/" + refs,
			headers: map[string]string{"X-SSL-Client-Cert": "-----BEGIN%20CERTIFICATE-----"}},
		{name: "a JWT mount", authType: "jwt", path: "role/dev/gateway/" + refs, cert: "handshake"},
		{name: "auto_auth_path names no mount", authType: "cert", path: "role/dev/gateway/" + refs, cert: "forwarded",
			configure: func(b *gitProbeBackend) { b.autoAuthPath = "auth/missing/" }},
		{name: "spiffe mount, a forwarded certificate", authType: "spiffe", path: "role/dev/gateway/" + refs, cert: "forwarded"},
		{name: "a mount with user_auth_path", authType: "cert", path: "role/dev/gateway/" + refs, cert: "handshake",
			configure: func(b *gitProbeBackend) { b.userAuthPath = "auth/user-jwt/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := gitBackend(tc.authType)
			if tc.configure != nil {
				tc.configure(b)
			}
			e := newGitGateEnv(t, tc.authType, b)
			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			req := gitRequest(method, tc.path, tc.cert, tc.headers)
			resp, _, _ := e.c.handleNonLoginRequest(e.ctx, req)
			if tc.role != "" {
				authenticated(t, e, req, resp, tc.role)
			} else {
				probe(t, e, req)
			}
		})
	}

	t.Run("default_role does not displace the role git's retry names", func(t *testing.T) {
		// The retry after the probe's challenge: the Basic username outranks
		// default_role, as it did before the certificate could end the probe.
		b := gitBackend("cert")
		b.defaultAuthRole = "dev"
		e := newGitGateEnv(t, "cert", b)
		req := gitRequest(http.MethodGet, "gateway/"+refs, "forwarded", nil)
		req.HTTPRequest.SetBasicAuth("writer", "x")
		resp, _, _ := e.c.handleNonLoginRequest(e.ctx, req)
		authenticated(t, e, req, resp, "writer")
	})

	t.Run("a certificate the mount refuses draws git's Basic challenge", func(t *testing.T) {
		// Not a bare 401: git retries with whatever its URL carries.
		e := newGitGateEnv(t, "cert", gitBackend("cert"))
		e.stub.refuse = true
		req := gitRequest(http.MethodGet, "role/dev/gateway/"+refs, "forwarded", nil)
		resp, _, _ := e.c.handleNonLoginRequest(e.ctx, req)
		require.NotNil(t, resp)
		require.Error(t, resp.Err)
		assert.False(t, req.StreamUnauthenticated)
		assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
		assert.Equal(t, `Basic realm="warden"`, resp.Headers.Get("WWW-Authenticate"))
	})

	t.Run("a static unauthenticated path stays public behind a certificate", func(t *testing.T) {
		// Not a git path: a provider's public endpoints keep passing through
		// whatever certificate and role the request carries.
		b := gitBackend("cert")
		b.staticUnauth = true
		e := newGitGateEnv(t, "cert", b)
		req := gitRequest(http.MethodGet, "role/dev/gateway/v1/pki/ca", "forwarded", nil)
		_, _, _ = e.c.handleNonLoginRequest(e.ctx, req)
		probe(t, e, req)
	})
}

// mcpUnauthPathBackend is the combination no shipped provider produces today:
// a backend that declares its paths unauthenticated AND enforces MCP policy.
// The two are independent opt-ins, so nothing but convention keeps them apart —
// httpproxy's shared backend already implements both interfaces, and only the
// spec hooks decide which providers turn each on.
type mcpUnauthPathBackend struct {
	mockUnauthPathBackend
}

func (m *mcpUnauthPathBackend) ShouldEnforceMCPPolicy(_ *logical.Request) (bool, int64) {
	return true, 1 << 20
}

// TestStreamUnauthenticatedGate_MCPBodyIsRefused pins the guard that keeps an
// MCP-shaped body from skipping policy evaluation entirely.
//
// The unauthenticated streaming path exists for credential-less protocol probes
// and bypasses CheckToken, and with it every gate including the tool contract.
// A JSON-RPC body arriving there would be proxied having answered to nothing —
// precisely the invariant the absence deny exists to hold. It fails closed and
// loudly rather than passing traffic silently, so the day a provider sets both
// hooks it surfaces as a refusal instead of a quiet hole.
func TestStreamUnauthenticatedGate_MCPBodyIsRefused(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	backend := &mcpUnauthPathBackend{}
	entry := &MountEntry{
		Path:        "mcp-unauth/",
		Type:        "mcp",
		Class:       mountClassProvider,
		UUID:        "mcp-unauth-uuid",
		Accessor:    "mcp-unauth-uuid_acc",
		NamespaceID: namespace.RootNamespaceID,
		namespace:   namespace.RootNamespace,
	}
	require.NoError(t, core.router.Mount("mcp-unauth/", backend, entry,
		&mockBarrierView{prefix: "provider/mcp-unauth-uuid/"}))

	newReq := func(body string) *logical.Request {
		p := "mcp-unauth/gateway/messages"
		hr := httptest.NewRequest(http.MethodPost, "/v1/"+p, strings.NewReader(body))
		hr.Header.Set("Content-Type", "application/json")
		return &logical.Request{Path: p, Operation: logical.CreateOperation, HTTPRequest: hr}
	}

	t.Run("a JSON-RPC body is refused", func(t *testing.T) {
		req := newReq(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"},"id":1}`)
		resp, _, err := core.handleNonLoginRequest(ctx, req)
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.NotNil(t, resp.Err)
		assert.Contains(t, resp.Err.Error(), "unauthenticated streaming paths")
		assert.True(t, req.StreamUnauthenticated,
			"the request did take the unauthenticated path — the guard is what stops it")
	})

	t.Run("a malformed body is refused too", func(t *testing.T) {
		// A parse failure is still a populated descriptor, so it must not slip
		// past on the grounds that no call could be extracted from it.
		req := newReq(`{"jsonrpc":"2.0","method":`)
		resp, _, err := core.handleNonLoginRequest(ctx, req)
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.NotNil(t, resp.Err)
		assert.Contains(t, resp.Err.Error(), "unauthenticated streaming paths")
	})
}
