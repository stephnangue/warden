package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockUserAuthProvider extends the transparent-mode mock with the secondary
// (user) auth config, so captureUserContext / resolveUserAuthConfig can read
// user_auth_path etc. off the backend via logical.UserAuthConfigProvider.
type mockUserAuthProvider struct {
	mockTransparentModeProvider
	userAuthPath string
	refusal      error
}

func (m *mockUserAuthProvider) GetUserAuthPath() string { return m.userAuthPath }
func (m *mockUserAuthProvider) UserAuthRefusal() error  { return m.refusal }

// userAdmission is what a jwt-like user mount at mountPath admits of claims:
// sub, iss and aud built in, "department" mapped to "dept", entity kind human.
// bound records whether the mount checked the audience at admission. The
// returned MountFacts is the mount's, for a test to publish a mapping edit.
func userAdmission(t testing.TB, mountPath string, claims map[string]any, bound bool) (*logical.Admission, *logical.MountFacts) {
	t.Helper()
	mf := &logical.MountFacts{}
	mf.Publish(testNaming(t, logical.EntityKindHuman, map[string]string{"department": "dept"}))
	return &logical.Admission{
		MountPath:     mountPath,
		Facts:         selector.NewClaims(claims),
		Mount:         mf,
		AudienceBound: bound,
	}, mf
}

// seedUserToken caches a transparent JWT admission token on the given mount so a
// later resolveTransparentIdentity call resolves it from cache without a login.
// Its admission's audience was bound by the mount.
func seedUserToken(t *testing.T, core *Core, ctx context.Context, mount *MountEntry, jwt, principal string) *TokenEntry {
	t.Helper()
	adm, _ := userAdmission(t, "auth/"+mount.Path, map[string]any{"sub": principal}, true)
	return seedUserTokenWith(t, core, ctx, mount, jwt, principal, adm)
}

// seedUserTokenWith is seedUserToken with the admission given.
func seedUserTokenWith(t *testing.T, core *Core, ctx context.Context, mount *MountEntry, jwt, principal string, adm *logical.Admission) *TokenEntry {
	t.Helper()
	te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
		TokenValue:    jwt,
		MountAccessor: mount.Accessor,
		PrincipalID:   principal,
		ExpireAt:      time.Now().Add(time.Hour),
		Admission:     adm,
	})
	require.NoError(t, err)
	return te
}

// TestResolveTransparentIdentity_NoRequestMutation asserts the factored resolver
// performs NONE of performImplicitAuth's request mutations: it must not set
// req.Transparent, must not write req.ClientToken, and must not set the primary
// token entry. Those belong to the primary principal alone — leaking any would
// promote the secondary (user) principal to primary.
func TestResolveTransparentIdentity_NoRequestMutation(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	mount := mountStubAuthMethod(t, core, "user-jwt/", "jwt")
	userJWT := mintK8sJWT(`{"sub":"alice"}`)
	userTE := seedUserToken(t, core, ctx, mount, userJWT, "alice")

	const agentToken = "agent-primary-token" // opaque; resolver never reads it
	req := &logical.Request{
		ClientToken: agentToken,
		HTTPRequest: httptest.NewRequest(http.MethodPost, "/v1/slack-mcp/role/agent/gateway", nil),
	}

	te, clearClientToken, err := core.resolveTransparentIdentity(ctx, req, "auth/user-jwt/", userJWT)
	require.NoError(t, err)
	require.NotNil(t, te)
	assert.Equal(t, userTE.ID, te.ID)
	assert.False(t, clearClientToken, "the JWT path never signals a ClientToken clear")

	// No request mutation.
	assert.Nil(t, req.TokenEntry(), "must not set the primary token entry")
	assert.False(t, req.Transparent, "must not mark the request transparent")
	assert.Equal(t, agentToken, req.ClientToken, "must not overwrite the agent ClientToken")
	assert.Nil(t, req.User, "resolveTransparentIdentity does not attach req.User")
}

// TestPerformImplicitAuth_CertClearsStrayBearer asserts a cert-authenticated
// primary principal ends up with its cert-minted token ID in ClientToken even when
// the request also carries a stray Authorization bearer (e.g. a secondary user
// token). Without the clear, that bearer would pollute ClientToken and, among
// other things, false-trip the secondary-user "must differ from the agent
// credential" guard for the documented Authorization opt-in.
func TestPerformImplicitAuth_CertClearsStrayBearer(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	mount := mountStubAuthMethod(t, core, "cert/", "cert")
	cert, fingerprint := spiffeFakeCert("agent-cert-der")
	te, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
		TokenValue:    fingerprint,
		MountAccessor: mount.Accessor,
		PrincipalID:   "cn=agent",
		ExpireAt:      time.Now().Add(time.Hour),
	})
	require.NoError(t, err)

	httpReq := httptest.NewRequest(http.MethodPost, "/v1/vault/role/agent/gateway", nil)
	httpReq = httpReq.WithContext(listener.WithForwardedClientCert(httpReq.Context(), cert))
	strayBearer := mintK8sJWT(`{"sub":"stray-user-token"}`)
	req := &logical.Request{HTTPRequest: httpReq, ClientToken: strayBearer}

	backend := &mockTransparentModeProvider{transparentMode: true, autoAuthPath: "auth/cert/"}
	require.NoError(t, core.handleTransparentAuth(ctx, req, backend, "agent"))
	require.NotNil(t, req.TokenEntry())
	assert.Equal(t, te.ID, req.TokenEntry().ID)
	assert.Equal(t, te.ID, req.ClientToken, "cert auth must set ClientToken to the token ID, not the stray bearer")
}

// TestCaptureUserContext exercises the secondary-user capture fail-closed matrix
// and the identity-only guarantee.
func TestCaptureUserContext(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	userMount := mountStubAuthMethod(t, core, "user-jwt/", "jwt")
	userJWT := mintK8sJWT(`{"sub":"alice"}`)
	userTE := seedUserToken(t, core, ctx, userMount, userJWT, "alice")

	newReq := func(agentToken string, headers map[string]string) *logical.Request {
		hr := httptest.NewRequest(http.MethodPost, "/v1/slack-mcp/role/agent/gateway", nil)
		for k, v := range headers {
			hr.Header.Set(k, v)
		}
		return &logical.Request{ClientToken: agentToken, HTTPRequest: hr}
	}

	t.Run("feature off when no user_auth_path", func(t *testing.T) {
		req := newReq("agent-tok", nil)
		require.NoError(t, core.captureUserContext(ctx, req, "", nil, userJWT))
		assert.Nil(t, req.User, "unconfigured feature is a no-op")
	})

	t.Run("absent user credential is not an error", func(t *testing.T) {
		req := newReq("agent-tok", nil)
		require.NoError(t, core.captureUserContext(ctx, req, "auth/user-jwt/", nil, ""))
		assert.Nil(t, req.User, "no user credential → req.User stays nil, no error")
	})

	t.Run("valid user credential attaches req.User (identity only)", func(t *testing.T) {
		req := newReq("agent-primary-token", map[string]string{"Authorization": "Bearer " + userJWT})
		require.NoError(t, core.captureUserContext(ctx, req, "auth/user-jwt/", nil, userJWT))
		require.NotNil(t, req.User)
		assert.Equal(t, userTE.ID, req.User.TokenEntry.ID)
		assert.Equal(t, "alice", req.User.TokenEntry.PrincipalID)
		assert.Equal(t, userJWT, req.User.RawToken)
		// Identity-only: the primary principal is untouched.
		assert.Nil(t, req.TokenEntry(), "user capture must not set the primary token entry")
		assert.False(t, req.Transparent)
		assert.Equal(t, "agent-primary-token", req.ClientToken)
		// The user is granted nothing: no role grant, no role, no policies.
		assert.Nil(t, req.RoleGrant(), "the user leg resolves no role grant")
		assert.Empty(t, req.User.TokenEntry.RoleName)
		assert.Empty(t, req.User.TokenEntry.Policies)
		assert.Empty(t, req.User.TokenEntry.CredentialSpec)
		// The raw user credential is scrubbed from the request so it can't proxy
		// upstream or land in an audit header copy (req.User.RawToken retains it).
		assert.Empty(t, req.HTTPRequest.Header.Get("Authorization"), "Authorization must be stripped after capture")
	})

	t.Run("git Basic password as the user credential is scrubbed", func(t *testing.T) {
		// Cert agent + git smart-HTTP: the Basic password slot carries the user
		// while the username still names the AGENT's role. Both live in
		// Authorization, so the same scrub covers them.
		req := newReq("agent-cert-token-id", nil)
		req.HTTPRequest.SetBasicAuth("agent-role", userJWT)
		require.NoError(t, core.captureUserContext(ctx, req, "auth/user-jwt/", nil, userJWT))
		require.NotNil(t, req.User)
		assert.Equal(t, userTE.ID, req.User.TokenEntry.ID)
		assert.Empty(t, req.HTTPRequest.Header.Get("Authorization"), "the Basic slot carrying the user must be stripped after capture")
	})

	t.Run("user credential equal to the agent credential fails closed", func(t *testing.T) {
		// The two legs occupy different wire slots now, but a client that
		// defensively sets both to the same JWT must not have the agent
		// double-resolved as its own user.
		req := newReq(userJWT, map[string]string{"Authorization": "Bearer " + userJWT})
		err := core.captureUserContext(ctx, req, "auth/user-jwt/", nil, userJWT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must differ from the agent credential")
		assert.Nil(t, req.User)
	})

	t.Run("non-bearer user credential fails closed", func(t *testing.T) {
		req := newReq("agent-tok", nil)
		err := core.captureUserContext(ctx, req, "auth/user-jwt/", nil, "not-a-jwt")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user authentication failed")
		assert.Nil(t, req.User)
	})

	t.Run("cert-format user mount rejected (a token required)", func(t *testing.T) {
		mountStubAuthMethod(t, core, "user-cert/", "cert")
		req := newReq("agent-tok", nil)
		err := core.captureUserContext(ctx, req, "auth/user-cert/", nil, userJWT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `auth method "cert" at "auth/user-cert/" admits only a TLS client certificate, and a user credential cannot be one`)
		assert.Nil(t, req.User)
	})

	t.Run("a user token without an admission fails closed", func(t *testing.T) {
		bare := mintK8sJWT(`{"sub":"bob"}`)
		_, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, &AuthData{
			TokenValue:    bare,
			MountAccessor: userMount.Accessor,
			PrincipalID:   "bob",
			ExpireAt:      time.Now().Add(time.Hour),
		})
		require.NoError(t, err)
		req := newReq("agent-tok", nil)
		err = core.captureUserContext(ctx, req, "auth/user-jwt/", nil, bare)
		require.ErrorIs(t, err, errUserNoAdmission)
		assert.Nil(t, req.User)
	})
}

// TestResolveUserAuthConfig covers the mount-only resolution of the
// secondary-user auth configuration.
func TestResolveUserAuthConfig(t *testing.T) {
	core := createTestCore(t)

	t.Run("mount config drives it", func(t *testing.T) {
		ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
		backend := &mockUserAuthProvider{userAuthPath: "auth/prov/", refusal: framework.ErrUserAuthRoleRemoved}
		p, refusal := core.resolveUserAuthConfig(ctx, backend)
		assert.Equal(t, "auth/prov/", p)
		assert.ErrorIs(t, refusal, framework.ErrUserAuthRoleRemoved)
	})

	t.Run("namespace metadata is NOT consulted", func(t *testing.T) {
		// user_auth_path marks THIS mount a protected resource: it decides
		// whether Authorization carries the user, and binds one resource to one
		// identity provider and audience. A namespace-wide fallback would opt in
		// every mount in the namespace, so it is deliberately absent — unlike
		// auto_auth_path, where namespace scope is correct.
		ns := &namespace.Namespace{ID: "ns1", Path: "ns1/", CustomMetadata: map[string]string{
			"user_auth_path": "auth/nsuser/",
		}}
		ctx := namespace.ContextWithNamespace(context.Background(), ns)
		p, refusal := core.resolveUserAuthConfig(ctx, &mockUserAuthProvider{}) // mount unset
		assert.Empty(t, p, "namespace metadata must not opt a mount into the user leg")
		assert.NoError(t, refusal)
	})

	t.Run("backend not implementing the interface yields empty", func(t *testing.T) {
		ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
		p, _ := core.resolveUserAuthConfig(ctx, &mockTransparentModeProvider{})
		assert.Empty(t, p, "no mount config → feature off")
	})
}

// TestStampUserAttribution verifies the first observable consumer of req.User:
// the request audit entry records the user identity for attribution, and never
// the raw user credential.
func TestStampUserAttribution(t *testing.T) {
	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	userMount := mountStubAuthMethod(t, core, "user-jwt/", "jwt")
	userJWT := mintK8sJWT(`{"sub":"alice"}`)
	userTE := seedUserToken(t, core, ctx, userMount, userJWT, "alice")

	t.Run("stamps the user identity when req.User is set", func(t *testing.T) {
		req := &logical.Request{
			User: &logical.UserPrincipal{TokenEntry: userTE, RawToken: userJWT},
		}
		entry := core.buildRequestAuditEntry(ctx, req, &logical.Auth{}, nil, nil)
		require.NotNil(t, entry.Auth)
		require.NotNil(t, entry.Auth.User)
		// Subject is the user's raw principal (JWT sub), not the wid composite —
		// it matches the sub of a default-profile delegation assertion.
		assert.Equal(t, userTE.PrincipalID, entry.Auth.User.Subject)
		assert.NotContains(t, entry.Auth.User.Subject, "wid:", "user attribution must be the raw sub, not the wid composite")
		require.NotEmpty(t, userMount.Accessor)
		assert.Equal(t, userMount.Accessor, entry.Auth.User.MountAccessor)
		assert.Equal(t, userTE.ID, entry.Auth.User.TokenID)
		assert.Equal(t, userTE.NamespaceID, entry.Auth.User.NamespaceID)

		// The raw user credential must never be serialized into an audit record.
		blob, err := json.Marshal(entry)
		require.NoError(t, err)
		assert.NotContains(t, string(blob), userJWT, "raw user credential must never be serialized")
	})

	// The user's namespace path and its token's own act chain, issuers included,
	// are recorded — the namespace and prior actors a delegation assertion asserts.
	// The chain is copied, never aliased: the token entry is shared by the cache.
	t.Run("stamps the user's namespace path and act chain", func(t *testing.T) {
		chained := userTE.Copy()
		chained.NamespacePath = "team-payments/orders/"
		chained.Actors = []logical.ActorRef{
			{Subject: "broker-beta", Issuer: "https://idp.example.com"},
			{Subject: "agents/alpha"},
		}
		req := &logical.Request{User: &logical.UserPrincipal{TokenEntry: chained, RawToken: userJWT}}

		entry := core.buildRequestAuditEntry(ctx, req, &logical.Auth{}, nil, nil)
		require.NotNil(t, entry.Auth)
		require.NotNil(t, entry.Auth.User)
		assert.Equal(t, "team-payments/orders/", entry.Auth.User.NamespacePath)
		assert.Equal(t, []audit.ActorRef{
			{Subject: "broker-beta", Issuer: "https://idp.example.com"},
			{Subject: "agents/alpha"},
		}, entry.Auth.User.Actors)

		entry.Auth.User.Actors[0].Subject = "modified"
		assert.Equal(t, "broker-beta", chained.Actors[0].Subject, "the entry aliases the token entry's chain")
	})

	t.Run("no user attribution when req.User is nil", func(t *testing.T) {
		req := &logical.Request{}
		entry := core.buildRequestAuditEntry(ctx, req, &logical.Auth{}, nil, nil)
		if entry.Auth != nil {
			assert.Nil(t, entry.Auth.User)
		}
	})
}

// TestProjectUserClaims covers the fail-closed user-claim projection: absent keys
// deny (unlike the metadata projection, which skips), and the size cap holds.
func TestProjectUserClaims(t *testing.T) {
	md := map[string]string{"username": "alice", "email": "alice@example.com"}

	t.Run("empty keys projects nothing", func(t *testing.T) {
		got, fingerprint, err := projectUserClaims(md, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Empty(t, fingerprint, "nothing projected adds nothing to a cache key")
	})
	t.Run("projects named keys", func(t *testing.T) {
		got, fingerprint, err := projectUserClaims(md, []string{"username"})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"username": "alice"}, got)
		assert.Equal(t, `{"username":"alice"}`, fingerprint)
	})
	t.Run("the fingerprint follows the values", func(t *testing.T) {
		_, before, err := projectUserClaims(md, []string{"username"})
		require.NoError(t, err)
		_, after, err := projectUserClaims(map[string]string{"username": "alice2"}, []string{"username"})
		require.NoError(t, err)
		assert.NotEqual(t, before, after)
	})
	t.Run("absent key fails closed", func(t *testing.T) {
		_, _, err := projectUserClaims(md, []string{"username", "department"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "department")
	})
	t.Run("oversized projection fails closed", func(t *testing.T) {
		big := map[string]string{"k": strings.Repeat("x", maxAssertionMetadataBytes)}
		_, _, err := projectUserClaims(big, []string{"k"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceed")
	})
}

// TestProjectAgentClaims covers the primary principal's template map. Unlike the
// user projection it skips absent keys rather than denying — it shares
// projectAssertionMetadata's semantics so the two subject sources compose the same
// map, and a named-but-missing claim fails at template time in the driver instead,
// and only when a path actually references it.
func TestProjectAgentClaims(t *testing.T) {
	te := &logical.TokenEntry{
		PrincipalID: "build-runner",
		Metadata:    map[string]string{"team": "platform", "env": "prod"},
	}

	t.Run("sub needs no allow-list", func(t *testing.T) {
		got, err := projectAgentClaims(te, nil)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sub": "build-runner"}, got)
	})
	t.Run("projects allow-listed metadata alongside sub", func(t *testing.T) {
		got, err := projectAgentClaims(te, []string{"team"})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sub": "build-runner", "team": "platform"}, got)
	})
	t.Run("unlisted metadata is not templatable", func(t *testing.T) {
		got, err := projectAgentClaims(te, []string{"team"})
		require.NoError(t, err)
		assert.NotContains(t, got, "env",
			"a claim outside the allow-list is outside mdFingerprint, so templating it would escape the cache key")
	})
	t.Run("absent key is skipped, not denied", func(t *testing.T) {
		got, err := projectAgentClaims(te, []string{"team", "missing"})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sub": "build-runner", "team": "platform"}, got)
	})
	t.Run("identity sub wins over a metadata key named sub", func(t *testing.T) {
		shadowed := &logical.TokenEntry{
			PrincipalID: "build-runner",
			Metadata:    map[string]string{"sub": "not-the-principal"},
		}
		got, err := projectAgentClaims(shadowed, []string{"sub"})
		require.NoError(t, err)
		assert.Equal(t, "build-runner", got["sub"],
			"{{agent.sub}} must mean the principal, the trailing segment of the agent's composite sub")
	})
	t.Run("oversized projection fails closed", func(t *testing.T) {
		big := &logical.TokenEntry{
			PrincipalID: "a",
			Metadata:    map[string]string{"k": strings.Repeat("x", maxAssertionMetadataBytes)},
		}
		_, err := projectAgentClaims(big, []string{"k"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceed")
	})
}

// The two subject sources must compose the same map from the same inputs, or one
// spec would template differently depending on how its subject travels.
func TestAgentTemplateClaims_ComposesIdenticallyForBothSources(t *testing.T) {
	projected := map[string]string{"team": "platform"}
	te := &logical.TokenEntry{
		PrincipalID: "build-runner",
		Metadata:    map[string]string{"team": "platform"},
		Entity:      &logical.Entity{ID: "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b"},
	}

	fromAssertion := agentTemplateClaims(projected, te, false)

	fromForwardedToken, err := projectAgentClaims(te, []string{"team"})
	require.NoError(t, err)

	assert.Equal(t, fromAssertion, fromForwardedToken)
}

// {{agent.entity_id}} names the caller's entity, on either subject source, and
// only the entity can supply it: a login metadata key of the same name never
// stands in for it, so an unclaimed caller has none and a template naming it
// fails closed. That key still reaches the assertion's metadata untouched.
func TestAgentTemplateClaims_EntityID(t *testing.T) {
	const entityID = "7c1e2f4a-5b6d-4e8f-9a0b-1c2d3e4f5a6b"

	t.Run("claimed caller", func(t *testing.T) {
		te := &logical.TokenEntry{PrincipalID: "build-runner", Entity: &logical.Entity{ID: entityID}}
		got, err := projectAgentClaims(te, nil)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sub": "build-runner", "entity_id": entityID}, got)
	})

	t.Run("unclaimed caller has none, whatever its login says", func(t *testing.T) {
		te := &logical.TokenEntry{
			PrincipalID: "build-runner",
			Metadata:    map[string]string{"entity_id": "spoofed"},
		}
		got, err := projectAgentClaims(te, []string{"entity_id"})
		require.NoError(t, err)
		assert.NotContains(t, got, "entity_id")
	})

	t.Run("claimed caller's entity wins over a metadata key of that name", func(t *testing.T) {
		projected := map[string]string{"entity_id": "spoofed", "team": "platform"}
		te := &logical.TokenEntry{PrincipalID: "build-runner", Entity: &logical.Entity{ID: entityID}}
		got := agentTemplateClaims(projected, te, false)
		assert.Equal(t, entityID, got["entity_id"])
		assert.Equal(t, "platform", got["team"])
		assert.Equal(t, "spoofed", projected["entity_id"],
			"the projection is also the assertion's metadata, so it is never written")
	})
}
