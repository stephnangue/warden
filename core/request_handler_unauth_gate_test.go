package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/github"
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

// gitPushBackend is a git provider that takes pushes, and keeps what it gets to
// forward.
type gitPushBackend struct {
	gitProbeBackend
	forwarded int
	body      string
	started   chan struct{} // closed once the first byte of the body is read, when set
	native    logical.GatewayErrorRenderer
}

func (b *gitPushBackend) GitPush(r *http.Request) (func(string) (string, string, bool), bool) {
	return gitProbeHooks.GitPush(r)
}

// RoutesStreamingPath routes the paths with a role, as the git providers do.
func (b *gitPushBackend) RoutesStreamingPath(path string) bool {
	return strings.HasPrefix(path, "gateway") || strings.HasPrefix(path, "role/")
}

func (b *gitPushBackend) HandleRequest(_ context.Context, req *logical.Request) (*logical.Response, error) {
	b.forwarded++
	if b.started != nil {
		_, _ = io.ReadFull(req.HTTPRequest.Body, make([]byte, 1))
		close(b.started)
	}
	body, err := io.ReadAll(req.HTTPRequest.Body)
	b.body = string(body)
	return &logical.Response{StatusCode: http.StatusOK, Streamed: true}, err
}

// gitPushEnv is a gitGateEnv whose role "pusher" also has the git policy "push",
// which lets it create branches under agent/. "role-pusher" has it beside a grant
// on the path with the role, and "unruled" has no git policy.
func gitPushEnv(t *testing.T, configure ...func(*gitPushBackend)) (*gitGateEnv, *gitPushBackend) {
	t.Helper()
	b := &gitPushBackend{gitProbeBackend: *gitBackend("jwt")}
	for _, c := range configure {
		c(b)
	}
	e := newGitGateEnv(t, "jwt", b)
	require.NoError(t, setRawPolicy(t, e.c.policyStore, "push", PolicyTypeGit, `
path "gl/gateway/team/*" {
  branch "agent/*" { allowed = ["create"] }
  branch "mine/*" {
    allowed   = ["create"]
    condition = "user.present && ref.short == 'mine/' + user.principal"
  }
}`))
	// As an older version stored it: it grants on the path with the role alone.
	putRawPolicy(t, e.c, namespace.RootNamespace, "role-path", PolicyTypeCBP, `path "gl/role/+/gateway/*" { capabilities = ["create"] }`)
	require.NoError(t, e.c.credConfigStore.CreateSource(e.ctx, &credential.CredSource{Name: "push-src", Type: "local"}))
	require.NoError(t, e.c.credConfigStore.CreateSpec(e.ctx, &credential.CredSpec{
		Name: "push-token", Type: credential.TypeAPIKey, Source: "push-src",
		Config: credential.NewConfig(map[string]string{"api_key": "secret"}),
	}))
	for role, policies := range map[string][]string{
		"pusher": {"access-reader", "push"}, "role-pusher": {"role-path", "push"}, "unruled": {"access-reader"},
	} {
		grantRole(t, e.c, e.ctx, testGrant{Role: role, Policies: policies, Spec: "push-token", Mount: "auth/jwt/"})
	}
	return e, b
}

func pushRequest(path, body, role string) *logical.Request {
	req := gitRequest(http.MethodPost, path, "", nil)
	req.HTTPRequest.Body = io.NopCloser(strings.NewReader(body))
	req.HTTPRequest.ContentLength = int64(len(body))
	if role != "" {
		req.HTTPRequest.SetBasicAuth(role, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
	}
	return req
}

// A push through the whole request path: it is forwarded byte for byte when git
// policies allow it, and never when they don't.
func TestGitPush_Enforced(t *testing.T) {
	const path = "gateway/team/notes.git/git-receive-pack"
	const pack = "PACK and what follows"
	allowed, refused := gitPushBody("create refs/heads/agent/a")+pack, gitPushBody("create refs/heads/agent/a", "update refs/heads/main")+pack

	denied := func(t *testing.T, b *gitPushBackend, auth *logical.Auth, err error, ruleType, description string) {
		t.Helper()
		require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
		assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err))
		var gitErr *ErrGitPolicyDenied
		require.ErrorAs(t, err, &gitErr)
		assert.Equal(t, ruleType, gitErr.Decision.RuleType)
		assert.Equal(t, description, gitErr.GitDenyDescription())
		assert.Same(t, gitErr.Decision, auth.GitDecision)
		assert.Zero(t, b.forwarded)
	}

	// One stanza answers for every way to name the role.
	for name, tc := range map[string]struct {
		path, user string
		role       string // in X-Warden-Role
		configure  func(*gitPushBackend)
	}{
		"role as the user name":  {path: path, user: "pusher"},
		"role in the path":       {path: "role/pusher/" + path, user: "x"},
		"role in X-Warden-Role":  {path: path, user: "x", role: "pusher"},
		"default_role":           {path: path, user: "", configure: func(b *gitPushBackend) { b.defaultAuthRole = "pusher" }},
		"granted on a role path": {path: path, user: "role-pusher"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, body := range []string{allowed, refused} {
				configure := tc.configure
				if configure == nil {
					configure = func(*gitPushBackend) {}
				}
				e, b := gitPushEnv(t, configure)
				req := pushRequest(tc.path, body, "x")
				req.HTTPRequest.SetBasicAuth(tc.user, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
				if tc.role != "" {
					req.HTTPRequest.Header.Set("X-Warden-Role", tc.role)
				}
				_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
				if body == refused {
					denied(t, b, auth, err, "ref_not_allowed", "update of branch main is not allowed")
					assert.False(t, auth.PolicyRoleForm)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, body, b.body)
				require.NotNil(t, auth.GitDecision)
				assert.Equal(t, "push", auth.GitDecision.PolicyName)
			}
		})
	}

	t.Run("the push before a large one is forwarded", func(t *testing.T) {
		e, b := gitPushEnv(t)
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, "0000", "pusher"))
		require.NoError(t, err)
		assert.Equal(t, "0000", b.body)
		assert.Equal(t, "no_update", auth.GitDecision.RuleType)
	})
	t.Run("no git policy in scope", func(t *testing.T) {
		for _, body := range []string{allowed, "0000"} {
			e, b := gitPushEnv(t)
			_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, body, "unruled"))
			denied(t, b, auth, err, "no_git_policy", "no git policy covers this path")
		}
		// The rest of git goes on without one.
		e, b := gitPushEnv(t)
		for _, req := range []*logical.Request{
			pushRequest("gateway/team/notes.git/git-upload-pack", "0032want", "unruled"),
			gitRequest(http.MethodGet, "gateway/team/notes.git/info/refs?service=git-receive-pack", "", nil),
		} {
			req.Path, _, _ = strings.Cut(req.Path, "?")
			req.HTTPRequest.SetBasicAuth("unruled", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
			_, _, err := e.c.handleNonLoginRequest(e.ctx, req)
			require.NoError(t, err, req.Path)
		}
		assert.Equal(t, 2, b.forwarded)
	})
	t.Run("a push that can't be read, with no git policy either", func(t *testing.T) {
		for kind, body := range map[string]string{"malformed_push": "", "encoded_body": refused} {
			for _, role := range []string{"pusher", "unruled"} {
				e, b := gitPushEnv(t)
				req := pushRequest(path, body, role)
				if kind == "encoded_body" {
					req.HTTPRequest.Header.Set("Content-Encoding", "deflate")
				}
				_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
				description := map[string]string{"malformed_push": "the push is not one that git sends", "encoded_body": "a push can't have a Content-Encoding other than gzip"}[kind]
				denied(t, b, auth, err, kind, description)
			}
		}
	})
	t.Run("a gzipped push answers to them too", func(t *testing.T) {
		for body, lands := range map[string]bool{allowed: true, refused: false} {
			e, b := gitPushEnv(t)
			req := pushRequest(path, gzipped(t, body), "pusher")
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
			if !lands {
				denied(t, b, auth, err, "ref_not_allowed", "update of branch main is not allowed")
				continue
			}
			require.NoError(t, err)
			assert.Equal(t, body, b.body)
		}
	})
	t.Run("a capability denial comes first", func(t *testing.T) {
		e, b := gitPushEnv(t)
		require.NoError(t, setRawPolicy(t, e.c.policyStore, "access-reader", PolicyTypeCBP, `path "gl/*" { capabilities = ["read"] }`))
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, allowed, "pusher"))
		require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
		var gitErr *ErrGitPolicyDenied
		assert.False(t, errors.As(err, &gitErr))
		assert.Nil(t, auth.GitDecision)
		assert.Zero(t, b.forwarded)
	})
	t.Run("a fetch answers to no git policy", func(t *testing.T) {
		e, b := gitPushEnv(t)
		req := pushRequest("gateway/team/notes.git/git-upload-pack", "0032want", "pusher")
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, "0032want", b.body)
		assert.Nil(t, req.GitPush)
		assert.Nil(t, auth.GitDecision)
	})
	t.Run("a client that stops sending", func(t *testing.T) {
		e, b := gitPushEnv(t)
		req := pushRequest(path, "", "pusher")
		req.HTTPRequest.Body = io.NopCloser(iotest.ErrReader(errors.New("i/o timeout")))
		resp, _, err := e.c.handleNonLoginRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
		assert.Zero(t, b.forwarded)
	})

	t.Run("a condition that needs a user asks for one", func(t *testing.T) {
		mine := gitPushBody("create refs/heads/mine/ana")
		for _, tc := range []struct {
			name, body string
			userLeg    bool
			challenged bool
		}{
			{"on a mount with a user", mine, true, true},
			{"on a mount without one", mine, false, false},
			{"not when a user would not help", gitPushBody("create refs/heads/mine/ana", "update refs/heads/main"), true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, b := gitPushEnv(t, func(b *gitPushBackend) {
					if tc.userLeg {
						b.userAuthPath = "auth/user-jwt/"
					}
				})
				req := pushRequest(path, tc.body, "pusher")
				if tc.userLeg { // the password is the user's then
					req.HTTPRequest.Header.Del("Authorization")
					req.HTTPRequest.Header.Set("X-Warden-Agent-Token", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
					req.HTTPRequest.Header.Set("X-Warden-Role", "pusher")
				}
				resp, _, err := e.c.handleNonLoginRequest(e.ctx, req)
				assert.Zero(t, b.forwarded)
				if !tc.challenged {
					require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
				assert.Contains(t, resp.Headers.Get("WWW-Authenticate"), `Basic realm="warden"`)
			})
		}
	})
}

// The request entry and the response entry of a push both say what it asked for
// and what the git policies answered.
func TestGitPush_Audited(t *testing.T) {
	const path = "gateway/team/notes.git/git-receive-pack"
	const created = `"action":"create","old":"0000000000000000000000000000000000000000","new":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	const agentA = `{"ref":"refs/heads/agent/a",` + created + `,"decision":"allow","matched_rule":"branch \"agent/*\"","policy_name":"push"}`
	const mainRefused = `{"ref":"refs/heads/main","action":"update","old":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"new":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","decision":"deny"}`

	for name, tc := range map[string]struct {
		body, role string
		responses  bool // no request entry: the request was answered before it
		decision   string
		push       string
	}{
		"allowed": {
			body: gitPushBody("create refs/heads/agent/a"), role: "pusher",
			decision: `{"decision":"allow","rule_type":"allowed_ref","policy_name":"push","matched_rule":"branch \"agent/*\"","ref":"refs/heads/agent/a","action":"create"}`,
			push:     `{"updates":[` + agentA + `],"signed":false}`,
		},
		"one of two refused, and an option": {
			body: gitPushBody("create refs/heads/agent/a", "update refs/heads/main", "-o ci.variable=TOKEN=s3cret"), role: "pusher",
			decision: `{"decision":"deny","rule_type":"ref_not_allowed","policy_name":"push","ref":"refs/heads/main","action":"update"}`,
			push:     `{"updates":[` + agentA + `,` + mainRefused + `],"push_options":["ci.variable"],"signed":false}`,
		},
		"no git policy in scope": {
			body: gitPushBody("create refs/heads/agent/a"), role: "unruled",
			decision: `{"decision":"deny","rule_type":"no_git_policy"}`,
			push:     `{"updates":[{"ref":"refs/heads/agent/a",` + created + `,"decision":"deny"}],"signed":false}`,
		},
		"not one git sends": {
			body: "s3cret", role: "pusher",
			decision: `{"decision":"deny","rule_type":"malformed_push"}`,
		},
		"the push before a large one": {
			body: "0000", role: "pusher",
			decision: `{"decision":"allow","rule_type":"no_update"}`,
		},
		"no credential": {
			body: gitPushBody("create refs/heads/agent/a"), responses: true,
			push: `{"updates":[{"ref":"refs/heads/agent/a",` + created + `}],"signed":false}`,
		},
		"the push before a large one, with no credential": {
			body: "0000", responses: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := gitPushEnv(t)
			rec := &entryCapture{}
			e.c.auditManager = rec
			req := pushRequest(path, tc.body, tc.role)
			if tc.role == "" {
				req = pushRequest("role/pusher/"+path, tc.body, "")
			}
			_, _ = e.c.handleCancelableRequest(e.ctx, req)

			seen := map[string]int{}
			for _, line := range rec.written(t) {
				assert.NotContains(t, line, "s3cret")
				var entry struct {
					Type    string
					Request struct{ Path string }
					Auth    struct {
						PolicyResults *struct {
							GitDecision json.RawMessage `json:"git_decision"`
							GitPush     json.RawMessage `json:"git_push"`
						} `json:"policy_results"`
					}
				}
				require.NoError(t, json.Unmarshal([]byte(line), &entry))
				if !strings.HasSuffix(entry.Request.Path, "git-receive-pack") {
					continue // the agent's login
				}
				seen[entry.Type]++
				if tc.decision == "" && tc.push == "" {
					assert.Nil(t, entry.Auth.PolicyResults)
					continue
				}
				require.NotNil(t, entry.Auth.PolicyResults, line)
				assert.Equal(t, tc.decision, string(entry.Auth.PolicyResults.GitDecision))
				assert.Equal(t, tc.push, string(entry.Auth.PolicyResults.GitPush))
			}
			want := map[string]int{"request": 1, "response": 1}
			if tc.responses {
				want = map[string]int{"response": 1}
			}
			assert.Equal(t, want, seen)
		})
	}
}

// A push with no credential is not passed to the host, unless it moves nothing.
func TestGitPush_Unauthenticated(t *testing.T) {
	const path = "role/pusher/gateway/team/notes.git/git-receive-pack"
	for name, body := range map[string]string{
		"allowed":             gitPushBody("create refs/heads/agent/a"),
		"refused":             gitPushBody("update refs/heads/main"),
		"unreadable":          "not a push",
		"no update, and more": "0000" + gitPushBody("update refs/heads/main"),
	} {
		t.Run(name, func(t *testing.T) {
			e, b := gitPushEnv(t)
			resp, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, body, ""))
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
			assert.Equal(t, `Basic realm="warden"`, resp.Headers.Get("WWW-Authenticate"))
			assert.Zero(t, b.forwarded)
		})
	}
	t.Run("another spelling of the path", func(t *testing.T) {
		for _, body := range []string{"0000", gitPushBody("update refs/heads/main")} {
			e, b := gitPushEnv(t)
			resp, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest("role/pusher/gateway/team/notes/git-receive-pack", body, ""))
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
			assert.Zero(t, b.forwarded)
		}
	})
	t.Run("the push before a large one", func(t *testing.T) {
		e, b := gitPushEnv(t)
		_, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, "0000", ""))
		require.NoError(t, err)
		assert.Equal(t, 1, b.forwarded)
		assert.Equal(t, "0000", b.body)
	})
}

// The pack streams: the backend reads it while the client is still sending.
func TestGitPush_PackStreams(t *testing.T) {
	e, b := gitPushEnv(t, func(b *gitPushBackend) { b.started = make(chan struct{}) })
	head, pack := gitPushBody("create refs/heads/agent/a"), strings.Repeat("0123456789abcdef", 4<<20/16)
	r, w := io.Pipe()
	req := pushRequest("gateway/team/notes.git/git-receive-pack", "", "pusher")
	req.HTTPRequest.Body, req.HTTPRequest.ContentLength = r, int64(len(head)+len(pack))

	go func() {
		_, _ = io.WriteString(w, head)
		select {
		case <-b.started:
			_, _ = io.WriteString(w, pack)
			_ = w.Close()
		case <-time.After(10 * time.Second):
			_ = w.CloseWithError(errors.New("nothing was forwarded before the pack was sent"))
		}
	}()
	_, _, err := e.c.handleNonLoginRequest(e.ctx, req)
	require.NoError(t, err)
	assert.True(t, head[1:]+pack == b.body, "the push is forwarded byte for byte")
}

// RenderGatewayError answers as the provider in native does, when set.
func (b *gitPushBackend) RenderGatewayError(req *logical.Request, f *logical.GatewayFailure) *logical.Response {
	if b.native == nil {
		return nil
	}
	return b.native.RenderGatewayError(req, f)
}

// nativeGitRefusals is the real github provider, for the answers it gives to
// failures.
func nativeGitRefusals(t *testing.T) logical.GatewayErrorRenderer {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	b, err := github.Factory(context.Background(), &logical.BackendConfig{Logger: log, StorageView: &sdklogical.InmemStorage{}})
	require.NoError(t, err)
	return b.(logical.GatewayErrorRenderer)
}
