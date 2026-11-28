package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
)

// admitStub is a controller for auth mounts that serve introspect/admit
// through the real authhelper.AdmitPath, admitting every presented credential
// as fixed claims. Mounts are keyed by the router mount point ("auth/jwt/", or
// "team/auth/jwt/" in a namespace).
type admitStub struct {
	mu     sync.Mutex
	mounts map[string]*admitStubMount
	// nextFormat is the credential format the next mount created reports,
	// as a real transparent auth method does; zero means JWT.
	nextFormat logical.CredentialFormat
}

type admitStubMount struct {
	mf       *logical.MountFacts
	claims   map[string]any // nil: the credential is not admitted
	err      error          // set: the mount cannot decide
	needCert bool           // admit only a forwarded client certificate
	calls    atomic.Int64   // introspect/admit requests that reached the backend
	admits   atomic.Int64   // admission checks run (only for internal requests)

	mu   sync.Mutex
	made []*logical.Admission // every admission handed out
}

func newAdmitStub() *admitStub { return &admitStub{mounts: map[string]*admitStubMount{}} }

// at returns the mount at mountPoint, creating it as an agent mount mapping
// "repository" to "repo" and admitting the env's claims.
func (s *admitStub) at(t testing.TB, mountPoint string) *admitStubMount {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mounts[mountPoint]
	if m == nil {
		m = &admitStubMount{mf: &logical.MountFacts{}, claims: discClaims()}
		m.mf.Publish(testNaming(t, "", map[string]string{"repository": "repo"}))
		s.mounts[mountPoint] = m
	}
	return m
}

func (s *admitStub) get(mountPoint string) *admitStubMount {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mounts[mountPoint]
}

func discClaims() map[string]any {
	return map[string]any{"sub": "agent-1", "repository": "acme/infra"}
}

type admitStubBackend struct {
	*framework.Backend
	stub   *admitStub
	format logical.CredentialFormat
}

// CredentialFormat implements logical.CredentialFormatProvider.
func (b *admitStubBackend) CredentialFormat() logical.CredentialFormat { return b.format }

func (s *admitStub) factory() logical.Factory {
	return func(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		s.mu.Lock()
		format := s.nextFormat
		s.mu.Unlock()
		if format == "" {
			format = logical.CredentialFormatJWT
		}
		b := &admitStubBackend{stub: s, format: format}
		b.Backend = &framework.Backend{
			BackendType:  "jwt",
			BackendClass: logical.ClassAuth,
			Paths:        []*framework.Path{authhelper.AdmitPath(b.admit)},
		}
		if err := b.Backend.Setup(ctx, conf); err != nil {
			return nil, err
		}
		return b, nil
	}
}

func (b *admitStubBackend) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	if m := b.stub.get(req.MountPoint); m != nil && req.Path == authhelper.AdmitPattern {
		m.calls.Add(1)
	}
	return b.Backend.HandleRequest(ctx, req)
}

func (b *admitStubBackend) admit(_ context.Context, req *logical.Request, _ time.Time) (*logical.Admission, error) {
	m := b.stub.get(req.MountPoint)
	if m == nil {
		return nil, nil
	}
	m.admits.Add(1)
	if m.err != nil {
		return nil, m.err
	}
	if m.claims == nil {
		return nil, nil
	}
	if m.needCert && (req.HTTPRequest == nil || listener.ForwardedClientCert(req.HTTPRequest.Context()) == nil) {
		return nil, nil
	}
	adm := &logical.Admission{Facts: selector.NewClaims(maps.Clone(m.claims)), Mount: m.mf}
	adm.PrincipalID, _ = m.claims["sub"].(string)
	m.mu.Lock()
	m.made = append(m.made, adm)
	m.mu.Unlock()
	return adm, nil
}

// discEnv is a core with admitStub auth mounts in one namespace.
type discEnv struct {
	t        *testing.T
	c        *Core
	ns       *namespace.Namespace
	ctx      context.Context
	stub     *admitStub
	srv      *httptest.Server // the discovery server, started on first use
	autoAuth string           // the auto_auth_path mountAuth sets
}

// newDiscEnv returns an env in the root namespace, or in a new namespace at
// nsPath when it is set. The namespace's auto_auth_path is set to
// autoAuthPath when mountAuth enables the mount there: the config names only
// a mount that exists.
func newDiscEnv(t *testing.T, nsPath, autoAuthPath string) *discEnv {
	t.Helper()
	c := createTestCore(t)
	e := &discEnv{t: t, c: c, ns: namespace.RootNamespace, ctx: rootCtx(), stub: newAdmitStub(), autoAuth: autoAuthPath}
	if nsPath != "" {
		ns := &namespace.Namespace{Path: nsPath}
		require.NoError(t, c.namespaceStore.SetNamespace(rootCtx(), ns))
		e.ns = ns
		e.ctx = namespace.ContextWithNamespace(context.Background(), ns)
	}
	c.authMethods["jwt"] = e.stub.factory()
	return e
}

// sibling returns an env on e's core in a new namespace at nsPath, or in the
// root namespace when nsPath is empty.
func (e *discEnv) sibling(nsPath string) *discEnv {
	e.t.Helper()
	s := &discEnv{t: e.t, c: e.c, ns: namespace.RootNamespace, ctx: rootCtx(), stub: e.stub}
	if nsPath != "" {
		s.ns = &namespace.Namespace{Path: nsPath}
		require.NoError(e.t, e.c.namespaceStore.SetNamespace(rootCtx(), s.ns))
		s.ctx = namespace.ContextWithNamespace(context.Background(), s.ns)
	}
	return s
}

// mountAuth mounts an admitStub auth mount at path ("jwt/") and returns it,
// and names it the namespace's auto_auth_path when the env says so.
func (e *discEnv) mountAuth(path string) *admitStubMount {
	e.t.Helper()
	m := e.stub.at(e.t, e.ns.Path+authRoutePrefix+path)
	require.NoError(e.t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: path}))
	if authRoutePrefix+path == e.autoAuth {
		setAutoAuthPath(e.t, e.c, e.ctx, e.autoAuth)
	}
	return m
}

func (e *discEnv) provider(typ, path, autoAuthPath string) {
	e.t.Helper()
	mountDiscoveryProvider(e.t, e.c, e.ctx, typ, path, autoAuthPath, "")
}

// role creates a role described as "the <name> role".
func (e *discEnv) role(name, providerPath, skill string) {
	e.t.Helper()
	e.createRole(&logical.Role{Name: name, Description: "the " + name + " role", ProviderPath: providerPath, Skill: skill})
}

// createRole creates r with a policy.
func (e *discEnv) createRole(r *logical.Role) {
	e.t.Helper()
	r.Policies = []string{"p"}
	_, err := e.c.roleStore.Create(e.ctx, r)
	require.NoError(e.t, err)
}

func (e *discEnv) group(name string, roles []string, validUntil time.Time, rules ...logical.GroupRule) {
	e.t.Helper()
	_, err := e.c.identityStore.CreateGroup(e.ctx, &logical.Group{
		Name: name, Type: logical.GroupTypeVirtual, Roles: roles, Rules: rules, ValidUntil: validUntil,
	})
	require.NoError(e.t, err)
}

// grant creates roles and a group named group granting all of them to every
// credential admitted at the auth mounts listed (router paths, "auth/jwt/").
func (e *discEnv) grant(group string, mounts []string, roles ...*logical.Role) {
	e.t.Helper()
	names := make([]string, len(roles))
	for i, r := range roles {
		e.createRole(r)
		names[i] = r.Name
	}
	e.group(group, names, time.Time{}, discRule(mounts))
}

func bearerRequest(bearer string) *logical.Request {
	httpReq := httptest.NewRequest(http.MethodGet, "/v1/sys/introspect/roles", nil)
	if bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearer)
	}
	return &logical.Request{Operation: logical.ReadOperation, Path: "introspect/roles", HTTPRequest: httpReq}
}

// handshakeCertRequest is bearerRequest with a client certificate from a TLS
// handshake.
func handshakeCertRequest(bearer string) *logical.Request {
	req := bearerRequest(bearer)
	cert := &x509.Certificate{Raw: []byte("client-cert")}
	req.HTTPRequest = req.HTTPRequest.WithContext(listener.WithHandshakeClientCert(req.HTTPRequest.Context(), cert))
	return req
}

// forwardedCertRequest is bearerRequest with a client certificate a proxy
// passed in a header.
func forwardedCertRequest(bearer string) *logical.Request {
	req := bearerRequest(bearer)
	cert := &x509.Certificate{Raw: []byte("client-cert")}
	req.HTTPRequest = req.HTTPRequest.WithContext(listener.WithForwardedClientCert(req.HTTPRequest.Context(), cert))
	return req
}

// rolesAs is the names of the roles sys/introspect/roles lists for req.
func (e *discEnv) rolesAs(req *logical.Request) []string {
	e.t.Helper()
	resp, err := e.introspectAs(req)
	require.NoError(e.t, err)
	require.NotNil(e.t, resp)
	require.NoError(e.t, resp.Err)
	return roleNames(resp.Data["roles"].([]admittedRole))
}

// introspectAs reads sys/introspect/roles through the request path, in the
// env's namespace, with req's HTTP request.
func (e *discEnv) introspectAs(req *logical.Request) (*logical.Response, error) {
	return e.c.HandleRequest(context.Background(), &logical.Request{
		Operation:   logical.ReadOperation,
		Path:        e.ns.Path + "sys/introspect/roles",
		HTTPRequest: req.HTTPRequest,
	})
}

// introspect reads sys/introspect/roles with a bearer through the request
// path and returns its response, which must succeed.
func (e *discEnv) introspect() *logical.Response {
	e.t.Helper()
	resp, err := e.introspectAs(bearerRequest("eyJ.any.token"))
	require.NoError(e.t, err)
	require.NotNil(e.t, resp)
	require.NoError(e.t, resp.Err)
	return resp
}

// introspectJSON is the encoded body of introspect.
func (e *discEnv) introspectJSON() string {
	e.t.Helper()
	b, err := json.Marshal(e.introspect().Data)
	require.NoError(e.t, err)
	return string(b)
}

func (e *discEnv) introspectRoles() []admittedRole {
	e.t.Helper()
	return e.introspect().Data["roles"].([]admittedRole)
}

// server returns the env's discovery server.
func (e *discEnv) server() *httptest.Server {
	if e.srv == nil {
		e.srv = startMCPTestServer(e.t, e.c, nil)
	}
	return e.srv
}

// headers returns the headers a discovery client in the env's namespace sends
// with bearer.
func (e *discEnv) headers(bearer string) map[string]string {
	return map[string]string{
		"Authorization":      bearerHeader(bearer),
		"X-Warden-Namespace": strings.TrimSuffix(e.ns.Path, "/"),
	}
}

// listRoles calls list_roles on the discovery server with bearer, in the
// env's namespace. A tool error is returned as an error.
func (e *discEnv) listRoles(bearer string) ([]mcpRole, []string, error) {
	e.t.Helper()
	session := connectMCPWithHeaders(e.t, e.server(), e.headers(bearer))
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_roles"})
	require.NoError(e.t, err)
	if res.IsError {
		return nil, nil, errors.New(res.Content[0].(*mcp.TextContent).Text)
	}
	out := decodeListRoles(e.t, res)
	return out.Roles, out.Warnings, nil
}

// listRolesRefused calls list_roles with bearer and returns the transport
// error the request path refused it with (an HTTP status the SDK client
// surfaces as its error), failing if the call was answered instead.
func (e *discEnv) listRolesRefused(bearer string) error {
	e.t.Helper()
	session := connectMCPWithHeaders(e.t, e.server(), e.headers(bearer))
	_, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_roles"})
	require.Error(e.t, err, "list_roles must be refused before the tool runs")
	return err
}

// listRolesJSON is the encoded structured output of list_roles.
func (e *discEnv) listRolesJSON() string {
	e.t.Helper()
	roles, warnings, err := e.listRoles("eyJ.any.token")
	require.NoError(e.t, err)
	b, err := json.Marshal(listRolesOutput{Roles: roles, Warnings: warnings})
	require.NoError(e.t, err)
	return string(b)
}

func roleNames(roles []admittedRole) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = r.Name
	}
	return out
}

func discRule(mounts []string, repos ...string) logical.GroupRule {
	r := logical.GroupRule{"mount": mounts}
	if len(repos) > 0 {
		r["repo"] = repos
	}
	return r
}

// A key_proof_only role is judged at its own target mount, by the credential
// that mount would take from the request, however many mounts admit it.
func TestDiscoveryAdmit_KeyProofPerTarget(t *testing.T) {
	e := newDiscEnv(t, "", "")
	e.stub.nextFormat = logical.CredentialFormatCert
	e.mountAuth("cert/").needCert = true
	e.stub.nextFormat = logical.CredentialFormatJWT
	e.mountAuth("jwt/")
	e.stub.nextFormat = logical.CredentialFormatSPIFFE
	e.mountAuth("spiffe/")
	e.provider("vault", "vault-cert/", "auth/cert/")
	e.provider("vault", "vault-jwt/", "auth/jwt/")
	e.provider("vault", "vault-spiffe/", "auth/spiffe/")
	e.grant("all", []string{"auth/cert/", "auth/jwt/", "auth/spiffe/"},
		&logical.Role{Name: "via-cert", ProviderPath: "vault-cert/", KeyProofOnly: true},
		&logical.Role{Name: "via-jwt", ProviderPath: "vault-jwt/", KeyProofOnly: true},
		&logical.Role{Name: "via-spiffe", ProviderPath: "vault-spiffe/", KeyProofOnly: true})

	assert.Equal(t, []string{"via-cert", "via-spiffe"}, e.rolesAs(handshakeCertRequest("")))
	assert.Equal(t, []string{"via-cert", "via-spiffe"}, e.rolesAs(handshakeCertRequest("eyJ.any.token")),
		"the JWT mount takes the bearer; a SPIFFE mount takes the certificate over a JWT that is no SVID")

	svid := mintK8sJWT(`{"sub":"spiffe://example.org/ns/default/sa/api"}`)
	assert.Equal(t, []string{"via-cert"}, e.rolesAs(handshakeCertRequest(svid)),
		"a SPIFFE mount prefers a JWT-SVID to the certificate beside it")
}

// A role is listed when the target mount admits the credential and a group
// grants the role there; the output names roles only.
func TestDiscoveryAdmit_GrantedRoles(t *testing.T) {
	e := newDiscEnv(t, "", "")
	jwt := e.mountAuth("jwt/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.role("other", "vault/", "")
	e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
	e.group("outsiders", []string{"other"}, time.Time{}, discRule([]string{"auth/jwt/"}, "other/*"))

	resp := e.introspect()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []admittedRole{{Name: "deploy", Description: "the deploy role", ProviderPath: "vault/"}},
		resp.Data["roles"])
	assert.Equal(t, []string{}, resp.Data["warnings"])
	assert.Equal(t, int64(1), jwt.calls.Load())

	body := e.introspectJSON()
	for _, secret := range []string{"deployers", "outsiders", "repo", "acme", "agent-1", "auth/", "jwt/", "auth_path", "admission", "admitted"} {
		assert.NotContains(t, body, secret)
	}

	roles, warnings, err := e.listRoles("eyJ.any.token")
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, []mcpRole{{Name: "deploy", Description: "the deploy role", Provider: "vault",
		URL: "/v1/vault/role/deploy/gateway/"}}, roles)
	list := e.listRolesJSON()
	for _, secret := range []string{"deployers", "repo", "acme", "agent-1", "auth/", "auth_path", "admission", "admitted"} {
		assert.NotContains(t, list, secret)
	}
}

// Each distinct target mount admits once per call; a mount no role targets is
// never asked; a role is evaluated at its own target only.
func TestDiscoveryAdmit_OncePerDistinctTarget(t *testing.T) {
	e := newDiscEnv(t, "", "")
	jwt, jwtB, jwtC := e.mountAuth("jwt/"), e.mountAuth("jwt-b/"), e.mountAuth("jwt-c/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.provider("aws", "aws/", "auth/jwt/")
	e.provider("github", "gh/", "auth/jwt-b/")
	for _, r := range [][2]string{{"r-vault", "vault/"}, {"r-vault2", "vault/"}, {"r-aws", "aws/"}, {"r-gh", "gh/"}, {"pinned", "gh/"}} {
		e.role(r[0], r[1], "")
	}
	e.group("all", []string{"r-vault", "r-vault2", "r-aws", "r-gh"}, time.Time{},
		discRule([]string{"auth/jwt/", "auth/jwt-b/"}, "acme/*"))
	// Granted through auth/jwt/ only, but its provider admits through auth/jwt-b/.
	e.group("jwt-only", []string{"pinned"}, time.Time{}, discRule([]string{"auth/jwt/"}))

	assert.Equal(t, []string{"r-aws", "r-gh", "r-vault", "r-vault2"}, roleNames(e.introspectRoles()))
	assert.Equal(t, int64(1), jwt.calls.Load())
	assert.Equal(t, int64(1), jwtB.calls.Load())
	assert.Equal(t, int64(0), jwtC.calls.Load(), "no fan-out to mounts no role targets")
	assert.Equal(t, jwt.calls.Load(), jwt.admits.Load(), "every call was internal")
	assert.Equal(t, jwtB.calls.Load(), jwtB.admits.Load())
}

// An admitted credential matching no group yields byte for byte what a
// namespace with no groups yields, and what a group past its valid_until, a
// group pinned to another mount, or a target that does not admit yields, on
// both live endpoints.
func TestDiscoveryAdmit_NoDisclosure(t *testing.T) {
	setup := func(t *testing.T) (*discEnv, *admitStubMount) {
		e := newDiscEnv(t, "", "")
		m := e.mountAuth("jwt/")
		e.provider("vault", "vault/", "auth/jwt/")
		e.role("deploy", "vault/", "")
		e.role("other", "vault/", "")
		return e, m
	}
	states := map[string]func(t *testing.T, e *discEnv, m *admitStubMount){
		"no groups": func(*testing.T, *discEnv, *admitStubMount) {},
		"groups exist, none match": func(t *testing.T, e *discEnv, _ *admitStubMount) {
			e.group("outsiders", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "other/*"))
		},
		"group past valid_until": func(t *testing.T, e *discEnv, _ *admitStubMount) {
			e.group("deployers", []string{"deploy"}, time.Now().Add(-time.Minute), discRule([]string{"auth/jwt/"}, "acme/*"))
		},
		"group pinned to another mount": func(t *testing.T, e *discEnv, _ *admitStubMount) {
			e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/elsewhere/"}, "acme/*"))
		},
		"group grants a missing role": func(t *testing.T, e *discEnv, _ *admitStubMount) {
			e.group("deployers", []string{"ghost"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
		},
	}

	const want = `{"roles":[],"warnings":[]}`
	for name, apply := range states {
		t.Run(name, func(t *testing.T) {
			e, m := setup(t)
			apply(t, e, m)
			assert.Equal(t, want, e.introspectJSON())
			assert.Equal(t, want, e.listRolesJSON())
			assert.Equal(t, int64(2), m.calls.Load(), "the target was asked in every state")
		})
	}

	// A credential no target admits is unauthenticated, not ungranted: both
	// endpoints admit it before answering and refuse it, naming no mount.
	t.Run("target does not admit", func(t *testing.T) {
		e, m := setup(t)
		e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
		m.claims = nil
		e.assertIntrospectUnauthorized(errRolelessNotAdmitted)
		assert.ErrorContains(t, e.listRolesRefused("eyJ.any.token"), "Unauthorized")
	})

	// Control: the same setup with a matching group lists the role.
	e, _ := setup(t)
	e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
	assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
}

// A target whose live naming is human grants nothing, and admits no caller on
// either discovery endpoint, as the agent leg never admits through a human
// mount; flipping it to agent grants on the next call.
func TestDiscoveryAdmit_HumanTargetSkipped(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	m.mf.Publish(testNaming(t, logical.EntityKindHuman, map[string]string{"repository": "repo"}))
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))

	e.assertIntrospectUnauthorized(errRolelessNotAdmitted)
	assert.ErrorContains(t, e.listRolesRefused("eyJ.any.token"), "Unauthorized")
	assert.Equal(t, int64(2), m.calls.Load())

	m.mf.Publish(testNaming(t, logical.EntityKindAgent, map[string]string{"repository": "repo"}))
	assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))

	m.mf.Publish(nil)
	e.assertIntrospectUnauthorized(errRolelessNotAdmitted)
}

// assertIntrospectUnauthorized reads sys/introspect/roles with a bearer and
// asserts the role-less leg refused it with want: a 401 with the challenge.
func (e *discEnv) assertIntrospectUnauthorized(want error) {
	e.t.Helper()
	resp, err := e.introspectAs(bearerRequest("eyJ.any.token"))
	require.NoError(e.t, err)
	require.NotNil(e.t, resp)
	require.Error(e.t, resp.Err)
	assert.Equal(e.t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(e.t, resp.Err.Error(), want.Error())
	assert.Equal(e.t, rolelessChallenge, resp.Headers.Get("WWW-Authenticate"))
}

// A role write warns when list_roles can never offer the role to an agent,
// and only then: the warning follows the resolution the menu follows.
func TestRoleWrite_WarnsWhenAgentsCannotFindIt(t *testing.T) {
	write := func(e *discEnv, name, providerPath string) []string {
		resp := tokenRequest(t, e.c, e.ctx, rootEntry, logical.CreateOperation, "roles/"+name,
			map[string]any{"policies": []string{"p"}, "provider_path": providerPath})
		require.False(t, resp.IsError(), "%v", resp.Data)
		w, _ := resp.Data["warnings"].([]string)
		return w
	}
	unlisted := func(t *testing.T, warnings []string) string {
		for _, w := range warnings {
			if strings.Contains(w, "agents cannot find it with list_roles") {
				return w
			}
		}
		return ""
	}

	t.Run("no namespace auto_auth_path", func(t *testing.T) {
		e := newDiscEnv(t, "", "")
		e.mountAuth("jwt/")
		e.provider("vault", "vault/", "auth/jwt/")
		e.provider("github", "github/", "")
		assert.Empty(t, unlisted(t, write(e, "deploy", "vault/")), "a provider that names an auth mount")
		assert.Contains(t, unlisted(t, write(e, "recipe", "")), "it has no provider_path")
		assert.Contains(t, unlisted(t, write(e, "broken", "missing/")), `its provider "missing/" names no auth mount`)
		assert.Contains(t, unlisted(t, write(e, "no-auto", "github/")), `its provider "github/" names no auth mount`)
	})

	t.Run("namespace auto_auth_path set", func(t *testing.T) {
		e := newDiscEnv(t, "team/", "auth/jwt/")
		e.mountAuth("jwt/")
		assert.Empty(t, unlisted(t, write(e, "recipe", "")), "found at the namespace's auto_auth_path")
	})
}

// A role without a usable provider is evaluated at the namespace's
// auto_auth_path and listed without a URL; without one it is left out.
func TestDiscoveryAdmit_RolesWithoutProvider(t *testing.T) {
	setup := func(e *discEnv) *admitStubMount {
		m := e.mountAuth("jwt/")
		e.provider("vault", "vault/", "auth/jwt/")
		seedTestSkill(t, e.c, rootCtx(), "gh-repo-creator")
		e.role("recipe", "", "gh-repo-creator")
		e.role("broken", "missing/", "")
		e.role("deploy", "vault/", "")
		e.group("all", []string{"recipe", "broken", "deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}))
		return m
	}

	t.Run("namespace auto_auth_path set", func(t *testing.T) {
		e := newDiscEnv(t, "team/", "auth/jwt/")
		m := setup(e)
		assert.Equal(t, []string{"broken", "deploy", "recipe"}, roleNames(e.introspectRoles()))
		assert.Equal(t, int64(1), m.calls.Load(), "one target: the provider's and the namespace's are the same mount")

		roles, warnings, err := e.listRoles("eyJ.any.token")
		require.NoError(t, err)
		byName := map[string]mcpRole{}
		for _, r := range roles {
			byName[r.Name] = r
		}
		assert.Equal(t, mcpRole{Name: "recipe", Description: "the recipe role", Skill: "skill://gh-repo-creator/SKILL.md"}, byName["recipe"])
		assert.Equal(t, mcpRole{Name: "broken", Description: "the broken role"}, byName["broken"])
		assert.Equal(t, "/v1/team/vault/role/deploy/gateway/", byName["deploy"].URL)
		assert.Equal(t, []string{`role "broken": provider_path "missing/" is not a provider mount in this namespace`}, warnings)
	})

	t.Run("no namespace auto_auth_path", func(t *testing.T) {
		e := newDiscEnv(t, "", "")
		setup(e)
		assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
	})

	t.Run("namespace auto_auth_path is its own target", func(t *testing.T) {
		e := newDiscEnv(t, "team/", "auth/jwt-ns/")
		m := setup(e)
		nsMount := e.mountAuth("jwt-ns/")
		// The group pins auth/jwt/ only: roles evaluated at auth/jwt-ns/ are not granted.
		assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
		assert.Equal(t, int64(1), m.calls.Load())
		assert.Equal(t, int64(1), nsMount.calls.Load())
	})

	t.Run("namespace auto_auth_path names a disabled mount", func(t *testing.T) {
		e := newDiscEnv(t, "team/", "auth/gone/")
		setup(e)
		e.mountAuth("gone/")
		require.NoError(t, e.c.unmount(e.ctx, "gone/", mountClassAuth))
		assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
	})

	t.Run("namespace auto_auth_path names a mount enabled again", func(t *testing.T) {
		e := newDiscEnv(t, "team/", "auth/jwt/")
		setup(e)
		require.NoError(t, e.c.unmount(e.ctx, "jwt/", mountClassAuth))
		e.autoAuth = ""
		e.mountAuth("jwt/")
		// The provider names its mount by path and reaches the new one; the
		// namespace named the old accessor, and the new one isn't adopted.
		assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
	})
}

// An agent in root is offered the built-in roles it is granted once root names
// an auto_auth_path: they have no provider, so they are found there only.
func TestDiscoveryAdmit_BuiltinRolesInRoot(t *testing.T) {
	e := newDiscEnv(t, "", "auth/jwt/")
	e.mountAuth("jwt/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.group("operators", []string{"deploy", "warden-admin", "warden-viewer"}, time.Time{}, discRule([]string{"auth/jwt/"}))

	assert.Equal(t, []string{"deploy", "warden-admin", "warden-viewer"}, roleNames(e.introspectRoles()))

	setAutoAuthPath(t, e.c, e.ctx, "")
	assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()), "found at the provider's mount only")
}

// list_roles gives a role a URL only when it was granted at its own provider's
// auth mount; a role reached at the namespace's auto_auth_path because its
// provider is unusable is listed without one, with a warning saying why.
func TestDiscoveryAdmit_ListRolesURLDecision(t *testing.T) {
	e := newDiscEnv(t, "team/", "auth/jwt/")
	e.mountAuth("jwt/")
	e.mountAuth("jwt-b/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.provider("github", "github/", "")
	e.provider("slack", "slack/", "auth/jwt")
	e.provider("aws", "aws/", "auth/jwt-b/")
	e.role("served", "vault/", "")
	e.role("no-auto-auth", "github/", "")
	e.role("no-auth-mount", "slack/", "")
	e.role("elsewhere", "aws/", "")
	// One group at the namespace's mount: "elsewhere" is never granted at
	// its provider's mount, so it is not listed at all.
	e.group("all", []string{"served", "no-auto-auth", "no-auth-mount", "elsewhere"}, time.Time{},
		discRule([]string{"auth/jwt/"}))

	roles, warnings, err := e.listRoles("eyJ.any.token")
	require.NoError(t, err)
	assert.Equal(t, []mcpRole{
		{Name: "no-auth-mount", Description: "the no-auth-mount role"},
		{Name: "no-auto-auth", Description: "the no-auto-auth role"},
		{Name: "served", Description: "the served role", Provider: "vault", URL: "/v1/team/vault/role/served/gateway/"},
	}, roles)
	assert.Equal(t, []string{
		`role "no-auth-mount": provider "slack/": auto_auth_path "auth/jwt" names no auth mount`,
		`role "no-auto-auth": provider "github/" has no auto_auth_path, so no role can be used through it`,
	}, warnings)
	assert.NotContains(t, strings.Join(warnings, "\n"), "jwt-b/", "the mount a role was not granted at is never named")
}

// A target that fails yields its per-mount warning and nothing else; the
// others still list.
func TestDiscoveryAdmit_MountFailureWarning(t *testing.T) {
	e := newDiscEnv(t, "", "")
	e.mountAuth("jwt/")
	bad := e.mountAuth("jwt-b/")
	bad.err = errors.New("storage unavailable")
	e.provider("vault", "vault/", "auth/jwt/")
	e.provider("github", "gh/", "auth/jwt-b/")
	e.role("r-vault", "vault/", "")
	e.role("r-gh", "gh/", "")
	e.group("all", []string{"r-vault", "r-gh"}, time.Time{}, discRule([]string{"auth/jwt/", "auth/jwt-b/"}))

	resp := e.introspect()
	assert.Equal(t, []string{"r-vault"}, roleNames(resp.Data["roles"].([]admittedRole)))
	assert.Equal(t, []string{`mount "jwt-b/": could not decide`}, resp.Data["warnings"])

	roles, warnings, err := e.listRoles("eyJ.any.token")
	require.NoError(t, err)
	assert.Len(t, roles, 1)
	assert.Equal(t, []string{`mount "jwt-b/": could not decide`}, warnings)
}

// A failed target is reported by the class of its error, in a fixed phrase:
// never the error's own text, which may name the verifier's host, its status
// or its reply, since discovery answers any bearer holder.
func TestDiscoveryAdmit_MountFailurePhrases(t *testing.T) {
	const (
		host   = "10.0.0.1:6443"
		detail = "x509: certificate signed by unknown authority"
	)
	upstream := fmt.Errorf("Post \"https://%s/apis/authentication.k8s.io/v1/tokenreviews\": %s (status 503)", host, detail)
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"not configured": {
			authhelper.AdmitError(authhelper.ErrAdmitNotConfigured, "kubernetes auth method is not configured at "+host),
			"not configured",
		},
		"agent audiences": {
			fmt.Errorf("%w: on %s", authhelper.ErrAgentAudiencesRequired, host),
			"bound_audiences is required on agent mounts",
		},
		"no audiences": {
			authhelper.AdmitError(authhelper.ErrAdmitNoAudiences, "bound_audiences is not set: no JWT-SVID can be admitted"),
			"bound_audiences is not set",
		},
		"verifier unreachable": {
			fmt.Errorf("%w: %w", authhelper.AdmitError(authhelper.ErrAdmitUnverified, "TokenReview call failed"), upstream),
			"could not verify the credential",
		},
		"no trust bundle": {
			authhelper.AdmitError(authhelper.ErrAdmitNoTrustBundle, "no SPIFFE trust bundles loaded from "+host),
			"no trust bundle",
		},
		"no trusted CA": {
			authhelper.AdmitError(authhelper.ErrAdmitNoTrustedCA, "no trusted CA certificates configured"),
			"no trusted CA",
		},
		"unclassified": {upstream, "could not decide"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newDiscEnv(t, "", "")
			e.mountAuth("jwt/").err = tc.err
			e.provider("vault", "vault/", "auth/jwt/")
			e.role("deploy", "vault/", "")
			e.group("all", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}))

			want := `mount "jwt/": ` + tc.want

			// Both endpoints admit the caller first: with its only mount
			// unable to decide, that is an outage (503), and the refusal
			// names the mount by its fixed phrase.
			resp, err := e.introspectAs(bearerRequest("eyJ.any.token"))
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Error(t, resp.Err)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Contains(t, resp.Err.Error(), want)

			status, raw := e.postDiscoveryRaw("eyJ.any.token", "2025-11-25",
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_roles","arguments":{}}}`)
			assert.Equal(t, http.StatusServiceUnavailable, status)
			var refusal struct {
				Errors []string `json:"errors"`
			}
			require.NoError(t, json.Unmarshal(raw, &refusal), "body: %s", raw)
			require.Len(t, refusal.Errors, 1)
			assert.Contains(t, refusal.Errors[0], want)

			body := resp.Err.Error() + string(raw)
			for _, leak := range []string{host, detail, "TokenReview", "SPIFFE", "certificates configured"} {
				assert.NotContains(t, body, leak)
			}
		})
	}
}

// The bearer scheme is matched case-insensitively, as the gateway matches it:
// a credential the gateway admits with "bearer <jwt>" is discovered with it,
// through a real jwt mount.
func TestDiscoveryAdmit_BearerSchemeCaseInsensitive(t *testing.T) {
	e := newJWTEnv(t, "")
	e.mount("jwt/", nil)
	mountDiscoveryProvider(t, e.c, e.ctx, "vault", "vault/", "auth/jwt/", "")
	_, err := e.c.roleStore.Create(e.ctx, &logical.Role{Name: "reader", Policies: []string{"read"}, ProviderPath: "vault/"})
	require.NoError(t, err)
	grantRole(t, e.c, e.ctx, testGrant{Role: "reader", Mount: "auth/jwt/"})
	token := e.token("agent-1", "")

	for _, scheme := range []string{"Bearer ", "bearer ", "BEARER "} {
		t.Run(scheme, func(t *testing.T) {
			req := bearerRequest("")
			req.HTTPRequest.Header.Set("Authorization", scheme+token)
			assert.True(t, hasDiscoveryCredential(req))
			d, err := e.c.discoverFromAdmissions(e.ctx, req)
			require.NoError(t, err)
			assert.Empty(t, d.warnings)
			require.Len(t, d.granted, 1)
			assert.Equal(t, "reader", d.granted[0].Name)
		})
	}
}

// A discovery that panics fails the call that ran it and every later call
// sharing its memo with an error, never with neither a discovery nor an error;
// the panic is not re-raised.
func TestDiscoveryMemo_PanicBecomesError(t *testing.T) {
	c := createTestCore(t)
	memo := &discoveryMemo{}
	var runs atomic.Int64
	panicking := func() (*admissionDiscovery, error) {
		runs.Add(1)
		panic("injected discovery panic")
	}

	d, err := memo.get(c.logger, panicking)
	assert.Nil(t, d)
	require.ErrorIs(t, err, errDiscoveryFailed)
	assert.NotContains(t, err.Error(), "injected", "the panic value is logged, not returned")

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := memo.get(c.logger, panicking)
			assert.Nil(t, d)
			assert.ErrorIs(t, err, errDiscoveryFailed)
		}()
	}
	wg.Wait()
	assert.Equal(t, int64(1), runs.Load(), "the memo runs discovery once")

	// A discovery that returns neither a result nor an error is an error too.
	d, err = (&discoveryMemo{}).get(c.logger, func() (*admissionDiscovery, error) { return nil, nil })
	assert.Nil(t, d)
	assert.ErrorIs(t, err, errDiscoveryFailed)
}

// No credential is a 401 on sys/introspect/roles and on list_roles, both
// refused by the request path before the handler runs, and no mount is asked.
func TestDiscoveryAdmit_NoCredential(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")

	const msg = "introspection requires a JWT bearer token or TLS client certificate"
	for name, header := range map[string]string{
		"no header":    "",
		"basic auth":   "Basic dXNlcg==",
		"empty bearer": "Bearer ",
	} {
		t.Run(name, func(t *testing.T) {
			req := bearerRequest("")
			if header != "" {
				req.HTTPRequest.Header.Set("Authorization", header)
			}
			resp, err := e.introspectAs(req)
			if err == nil {
				require.NotNil(t, resp)
				assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
				require.Error(t, resp.Err)
				err = resp.Err
			}
			assert.Contains(t, err.Error(), msg)
		})
	}

	status, raw := e.postDiscoveryRaw("", "2025-11-25",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_roles","arguments":{}}}`)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Contains(t, string(raw), msg)
	assert.Zero(t, m.calls.Load())
}

// introspect/admit is refused through the real request path, root token
// included: the HTTP layer never marks a request internal, and the admission
// check never runs.
func TestDiscoveryAdmit_HTTPCallRefused(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	rootToken, err := e.c.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	for name, token := range map[string]string{"root token": rootToken, "no token": ""} {
		t.Run(name, func(t *testing.T) {
			httpReq := httptest.NewRequest(http.MethodGet, "/v1/auth/jwt/introspect/admit", nil)
			httpReq.Header.Set("Authorization", "Bearer eyJ.any.token")
			if token != "" {
				httpReq.Header.Set("X-Warden-Token", token)
			}
			resp, err := e.c.HandleRequest(rootCtx(), &logical.Request{
				Path: "auth/jwt/introspect/admit", Operation: logical.ReadOperation, HTTPRequest: httpReq,
			})
			refused := err != nil || (resp != nil && resp.StatusCode == http.StatusForbidden)
			assert.True(t, refused, "status %v, err %v", resp, err)
			if resp != nil {
				assert.NotContains(t, resp.Data, authhelper.AdmissionKey)
			}
		})
	}
	assert.Zero(t, m.admits.Load(), "refused before admitting")
}

// The per-method introspect/roles paths are gone: an auth mount no longer
// serves them.
func TestDiscoveryAdmit_PerMountIntrospectGone(t *testing.T) {
	e := newDiscEnv(t, "", "")
	e.mountAuth("jwt/")
	_, err := e.c.router.Route(e.ctx, &logical.Request{
		Operation: logical.ReadOperation, Path: "auth/jwt/introspect/roles", HTTPRequest: bearerRequest("eyJ.any.token").HTTPRequest,
	})
	require.Error(t, err)
}

// postDiscovery POSTs body to the discovery server in the env's namespace with
// bearer, as a client of protocol revision version, and returns the decoded
// JSON-RPC responses (one per call of a batch).
func (e *discEnv) postDiscovery(bearer, version, body string) []map[string]any {
	e.t.Helper()
	status, raw := e.postDiscoveryRaw(bearer, version, body)
	require.Equal(e.t, http.StatusOK, status, "body: %s", raw)
	var out []map[string]any
	if strings.HasPrefix(strings.TrimSpace(string(raw)), "[") {
		require.NoError(e.t, json.Unmarshal(raw, &out), "body: %s", raw)
	} else {
		var one map[string]any
		require.NoError(e.t, json.Unmarshal(raw, &one), "body: %s", raw)
		out = []map[string]any{one}
	}
	return out
}

// postDiscoveryRaw POSTs body like postDiscovery and returns the status and
// the raw answer, whatever they are.
func (e *discEnv) postDiscoveryRaw(bearer, version, body string) (int, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.server().URL+"/v1/sys/mcp", strings.NewReader(body))
	require.NoError(e.t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", version)
	for k, v := range e.headers(bearer) {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp.StatusCode, raw
}

// One discovery-server request costs at most one admission per distinct
// target mount, however many calls it carries and whether or not the
// credential is admitted: list_roles, skills/list, skills/get, resources/read
// and read_skill in one JSON-RPC batch share one discovery.
func TestDiscoveryAdmit_OneAdmissionPerTargetPerRequest(t *testing.T) {
	e := newDiscEnv(t, "", "")
	jwt, jwtB := e.mountAuth("jwt/"), e.mountAuth("jwt-b/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.provider("github", "gh/", "auth/jwt-b/")
	seedTestSkill(t, e.c, e.ctx, "vault")
	e.role("r-vault", "vault/", "")
	e.role("r-gh", "gh/", "")
	e.group("all", []string{"r-vault", "r-gh"}, time.Time{}, discRule([]string{"auth/jwt/", "auth/jwt-b/"}))

	const batch = `[
		{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_roles","arguments":{}}},
		{"jsonrpc":"2.0","id":2,"method":"skills/list","params":{}},
		{"jsonrpc":"2.0","id":3,"method":"skills/list","params":{}},
		{"jsonrpc":"2.0","id":4,"method":"skills/get","params":{"uri":"skill://vault/SKILL.md"}},
		{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"skill://vault/SKILL.md"}},
		{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_skill","arguments":{"uri":"skill://vault/SKILL.md"}}}
	]`
	admits := func() (int64, int64) { return jwt.admits.Load(), jwtB.admits.Load() }

	t.Run("admitted credential, one batch", func(t *testing.T) {
		a0, b0 := admits()
		out := e.postDiscovery("eyJ.any.token", "2025-03-26", batch)
		require.Len(t, out, 6)
		for _, r := range out {
			assert.Contains(t, r, "result", "%v", r)
		}
		a1, b1 := admits()
		assert.Equal(t, int64(1), a1-a0)
		assert.Equal(t, int64(1), b1-b0)
	})

	t.Run("one skills/list", func(t *testing.T) {
		session := connectSkillsClient(t, e.server(), "eyJ.any.token")
		a0, b0 := admits()
		assert.Equal(t, []string{"vault"}, skillNames(listSkills(t, session)))
		a1, b1 := admits()
		assert.Equal(t, int64(1), a1-a0)
		assert.Equal(t, int64(1), b1-b0)
	})

	t.Run("credential no target admits, one batch", func(t *testing.T) {
		jwt.claims, jwtB.claims = nil, nil
		defer func() { jwt.claims, jwtB.claims = discClaims(), discClaims() }()
		a0, b0 := admits()
		status, raw := e.postDiscoveryRaw("not-a-credential", "2025-03-26", batch)
		assert.Equal(t, http.StatusUnauthorized, status, "the batch is refused whole: %s", raw)
		a1, b1 := admits()
		assert.Equal(t, int64(1), a1-a0, "an unadmitted caller costs no more than one admission per target")
		assert.Equal(t, int64(1), b1-b0)
	})

	t.Run("each request discovers afresh", func(t *testing.T) {
		a0, _ := admits()
		e.postDiscovery("eyJ.any.token", "2025-11-25", `{"jsonrpc":"2.0","id":1,"method":"skills/list","params":{}}`)
		e.postDiscovery("eyJ.any.token", "2025-11-25", `{"jsonrpc":"2.0","id":1,"method":"skills/list","params":{}}`)
		a1, _ := admits()
		assert.Equal(t, int64(2), a1-a0)
	})
}

// Concurrent discovery while groups and the namespace's auto_auth_path are
// published: every call sees one snapshot, and no admission's membership cache
// is ever written (compute, never membership). Run with -race.
func TestDiscoveryAdmit_ConcurrentWithPublish(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.role("recipe", "", "")
	e.group("deployers", []string{"deploy", "recipe"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
	jwt := accessorOf(t, e.c, "jwt/")

	stop := make(chan struct{})
	var publisher sync.WaitGroup
	publisher.Add(1)
	go func() {
		defer publisher.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			repo := "acme/*"
			if i%2 == 1 {
				repo = "other/*"
			}
			_, err := e.c.identityStore.UpdateGroup(e.ctx, &logical.Group{
				Name: "deployers", Type: logical.GroupTypeVirtual, Roles: []string{"deploy", "recipe"},
				Rules: []logical.GroupRule{discRule([]string{"auth/jwt/"}, repo)},
			}, "")
			assert.NoError(t, err)
			cfg := &identityConfig{}
			if i%3 == 0 {
				cfg.AutoAuthMount, cfg.AutoAuthPath = jwt, "auth/jwt/"
			}
			assert.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, cfg))
		}
	}()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				resp, err := e.introspectAs(bearerRequest("eyJ.any.token"))
				if !assert.NoError(t, err) {
					return
				}
				// recipe has no provider: listed only while root names its mount.
				got := roleNames(resp.Data["roles"].([]admittedRole))
				assert.True(t, len(got) == 0 || reflect.DeepEqual(got, []string{"deploy"}) ||
					reflect.DeepEqual(got, []string{"deploy", "recipe"}), "%v", got)
			}
		}()
	}
	wg.Wait()
	close(stop)
	publisher.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	require.Len(t, m.made, 200)
	for _, adm := range m.made {
		assert.Nil(t, adm.LoadMembership(), "discovery never caches a membership")
		assert.Equal(t, "auth/jwt/", adm.MountPath)
	}
}

// Only core marks a request internal, and only where it routes introspect/admit
// in process: no other package, the HTTP layer included, sets the field.
func TestRequestInternal_OnlyCoreSetsIt(t *testing.T) {
	root, err := filepath.Abs("..")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var writers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name != "." && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "site") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.KeyValueExpr:
					if id, ok := n.Key.(*ast.Ident); ok && id.Name == "Internal" {
						writers = append(writers, rel+":"+fn.Name.Name)
					}
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Internal" {
							writers = append(writers, rel+":"+fn.Name.Name)
						}
					}
				}
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join("core", "discovery_admit.go") + ":admitAt"}, writers)

	f, ok := reflect.TypeOf(logical.Request{}).FieldByName("Internal")
	require.True(t, ok)
	assert.Equal(t, "-", f.Tag.Get("json"))
}
