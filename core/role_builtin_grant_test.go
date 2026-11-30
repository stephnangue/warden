package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/go-uuid"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/helper/dpop"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// builtinEnv is a core with namespaces acme/ (built-in roles on), acme/dev/
// and beta/ (off), an oidc mount in acme/ whose group "operators" grants every
// built-in to the humans it admits with the app role Warden.Operator, and one
// live acme ticket, bound to a key as warden login binds one.
type builtinEnv struct {
	*ticketEnv
	audit            *accessAuditRecorder
	acme, dev, beta  *namespace.Namespace
	acmeCtx          context.Context
	acmeTicket       string
	acmeIssuerAccess string
	// keys are the proof keys of the bound tickets the env issued, by ticket:
	// do proves the key of each, as the CLI does.
	keys map[string]*dpop.Key
}

func newBuiltinEnv(t *testing.T) *builtinEnv {
	t.Helper()
	e := &builtinEnv{ticketEnv: newTicketEnv(t), audit: &accessAuditRecorder{}, keys: map[string]*dpop.Key{}}
	e.c.auditManager = e.audit
	e.acme = e.namespace("acme/", true)
	e.dev = e.namespace("acme/dev/", false)
	e.beta = e.namespace("beta/", false)
	e.acmeCtx = namespace.ContextWithNamespace(context.Background(), e.acme)

	b, me := e.mountIssuer(e.acmeCtx, "oidc/")
	e.acmeIssuerAccess = me.Accessor
	e.grantBuiltins(e.acmeCtx)
	e.acmeTicket = e.loginKeyed(e.acmeCtx, b, me)
	return e
}

// loginKeyed signs in through b at me with a ticket bound to a new key, and
// keeps the key so that do proves it.
func (e *builtinEnv) loginKeyed(ctx context.Context, b *ticketIssuer, me *MountEntry) string {
	e.t.Helper()
	key, err := dpop.GenerateKey()
	require.NoError(e.t, err)
	ticket, _ := e.loginBound(ctx, b, me, time.Hour, key.Thumbprint())
	e.keys[ticket] = key
	return ticket
}

func (e *builtinEnv) namespace(path string, builtins bool) *namespace.Namespace {
	e.t.Helper()
	require.NoError(e.t, e.c.namespaceStore.SetNamespace(rootCtx(), &namespace.Namespace{Path: path, EnableBuiltinRoles: builtins}))
	ns, err := e.c.namespaceStore.GetNamespaceByPath(rootCtx(), path)
	require.NoError(e.t, err)
	require.NotNil(e.t, ns)
	return ns
}

// grantBuiltins writes, in ctx's namespace, the virtual group granting every
// built-in to the humans auth/oidc/ admits as Warden.Operator.
func (e *builtinEnv) grantBuiltins(ctx context.Context) {
	e.t.Helper()
	_, err := e.c.identityStore.CreateGroup(ctx, &logical.Group{
		Name: "operators", Type: logical.GroupTypeVirtual,
		Roles: []string{"warden-admin", "warden-provider-admin", "warden-security-admin", "warden-viewer"},
		Rules: []logical.GroupRule{{"mount": {"auth/oidc/"}, "kind": {"human"}, "roles": {"Warden.Operator"}}},
	})
	require.NoError(e.t, err)
}

// do runs op on path (namespace prefix included) with the ticket and role,
// proving the ticket's key when the env issued it bound.
func (e *builtinEnv) do(op logical.Operation, path, ticket, role string) (*logical.Response, *logical.Request, error) {
	e.t.Helper()
	method := map[logical.Operation]string{logical.ReadOperation: http.MethodGet, logical.ListOperation: "LIST",
		logical.UpdateOperation: http.MethodPut, logical.CreateOperation: http.MethodPost, logical.DeleteOperation: http.MethodDelete}[op]
	hr := httptest.NewRequest(method, "/v1/"+path, nil)
	hr.Header.Set(logical.HeaderWardenToken, ticket)
	if key := e.keys[ticket]; key != nil {
		hr.Header.Set(dpop.HeaderName, signProof(e.t, key, ticket, hr, "", time.Now()))
	}
	req := &logical.Request{Path: path, Operation: op, HTTPRequest: hr, RequestID: "req-builtin",
		Data: map[string]any{"role": role}}
	resp, err := e.c.HandleRequest(context.Background(), req)
	return resp, req, err
}

func status(resp *logical.Response) int {
	if resp == nil {
		return 0
	}
	if resp.StatusCode != 0 {
		return resp.StatusCode
	}
	return http.StatusOK
}

// A human ticket of acme/ granted warden-admin is the admin of acme/ and of
// every namespace below it, sudo included, and of nothing else: not root, not
// a sibling, not the root-only paths.
func TestBuiltinGrant_TenantAdmin(t *testing.T) {
	e := newBuiltinEnv(t)

	for _, path := range []string{"acme/sys/roles/x", "acme/dev/sys/roles/x"} {
		resp, req, err := e.do(logical.ReadOperation, path, e.acmeTicket, "warden-admin")
		require.NotNil(t, req.RoleGrant(), path)
		assert.True(t, req.RoleGrant().Granted(), "%s: %s", path, req.RoleGrant().DeniedReason)
		assert.Equal(t, http.StatusNotFound, status(resp), "%s: authorized (sudo on a Root path), the role does not exist: %v", path, err)
	}
	resp, _, _ := e.do(logical.ReadOperation, "acme/sys/namespaces/dev", e.acmeTicket, "warden-admin")
	assert.Equal(t, http.StatusOK, status(resp))

	// Root and a sibling: the token store refuses the ticket before any role.
	for _, path := range []string{"sys/roles/x", "beta/sys/roles/x"} {
		resp, req, _ := e.do(logical.ReadOperation, path, e.acmeTicket, "warden-admin")
		assert.Equal(t, http.StatusForbidden, status(resp), path)
		assert.Nil(t, req.TokenEntry(), "%s: refused before any role", path)
	}

	// The root-only paths stay root-only.
	for _, tc := range []struct {
		op   logical.Operation
		path string
	}{{logical.ListOperation, "acme/sys/audit"}, {logical.UpdateOperation, "acme/sys/step-down"}} {
		resp, _, _ := e.do(tc.op, tc.path, e.acmeTicket, "warden-admin")
		assert.Equal(t, http.StatusBadRequest, status(resp), tc.path)
		require.NotNil(t, resp.Err, tc.path)
		assert.Contains(t, resp.Err.Error(), "operation unavailable in namespaces", tc.path)
	}
}

// The audit names the built-in as the role and as the granting policy, the
// virtual group behind a human's grant, and no stored policy.
func TestBuiltinGrant_Audit(t *testing.T) {
	e := newBuiltinEnv(t)
	_, _, _ = e.do(logical.ReadOperation, "acme/dev/sys/roles/x", e.acmeTicket, "warden-admin")

	entry := e.audit.requestFor(t, "sys/roles/x")
	require.NotNil(t, entry.Auth)
	assert.Equal(t, "warden-admin", entry.Auth.RoleName)
	assert.Equal(t, "virtual", entry.Auth.RoleGroupType)
	assert.Empty(t, entry.Auth.Policies, "a built-in grants through its body, not stored policies")
	require.NotNil(t, entry.Auth.PolicyResults)
	assert.Equal(t, []string{"warden-admin"}, entry.Auth.PolicyResults.GrantingPolicies)
	raw, err := json.Marshal(entry.Auth)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `"policies":`, "omitted, not an empty list")
}

// A built-in resolves only where its namespace has them: never in a namespace
// without enable_builtin_roles, even for a ticket of a parent that has them.
func TestBuiltinGrant_OnlyWhereEnabled(t *testing.T) {
	e := newBuiltinEnv(t)

	// beta/ is off: its own oidc mount and group grant nothing built in.
	betaCtx := namespace.ContextWithNamespace(context.Background(), e.beta)
	b, me := e.mountIssuer(betaCtx, "oidc/")
	e.grantBuiltins(betaCtx)
	betaTicket := e.loginKeyed(betaCtx, b, me)
	resp, req, err := e.do(logical.ReadOperation, "beta/sys/roles/x", betaTicket, "warden-admin")
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, status(resp))
	assert.Equal(t, logical.RoleDeniedNotFound, req.RoleGrant().DeniedReason)

	// acme/dev/ is off too: a ticket issued there gets nothing, though acme/
	// has them.
	devCtx := namespace.ContextWithNamespace(context.Background(), e.dev)
	b, me = e.mountIssuer(devCtx, "oidc/")
	e.grantBuiltins(devCtx)
	devTicket := e.loginKeyed(devCtx, b, me)
	_, req, err = e.do(logical.ReadOperation, "acme/dev/sys/roles/x", devTicket, "warden-admin")
	require.Error(t, err)
	assert.Equal(t, logical.RoleDeniedNotFound, req.RoleGrant().DeniedReason)

	// Turned on, the next request of the same ticket is granted.
	_, err = e.c.namespaceStore.ModifyNamespaceByPath(rootCtx(), "beta", func(_ context.Context, ns *namespace.Namespace) (*namespace.Namespace, error) {
		ns.EnableBuiltinRoles = true
		return ns, nil
	})
	require.NoError(t, err)
	resp, req, _ = e.do(logical.ReadOperation, "beta/sys/roles/x", betaTicket, "warden-admin")
	assert.True(t, req.RoleGrant().Granted())
	assert.Equal(t, http.StatusNotFound, status(resp))
}

// The narrower built-ins hold to their bodies through the whole request path.
func TestBuiltinGrant_NarrowerRoles(t *testing.T) {
	e := newBuiltinEnv(t)
	for _, tc := range []struct {
		role string
		op   logical.Operation
		path string
		want int
	}{
		{"warden-viewer", logical.ReadOperation, "acme/sys/roles/x", http.StatusNotFound},
		{"warden-viewer", logical.ReadOperation, "acme/sys/namespaces/dev", http.StatusOK},
		{"warden-viewer", logical.ReadOperation, "acme/sys/identity/config", http.StatusOK},
		{"warden-viewer", logical.DeleteOperation, "acme/sys/roles/x", http.StatusForbidden},
		{"warden-viewer", logical.ReadOperation, "acme/auth/oidc/config", http.StatusForbidden},
		{"warden-provider-admin", logical.ReadOperation, "acme/sys/roles/x", http.StatusForbidden},
		{"warden-provider-admin", logical.ReadOperation, "acme/sys/identity/group/operators", http.StatusForbidden},
		{"warden-provider-admin", logical.ListOperation, "acme/sys/providers", http.StatusOK},
		{"warden-security-admin", logical.ReadOperation, "acme/sys/identity/group/operators", http.StatusOK},
		{"warden-security-admin", logical.ListOperation, "acme/sys/providers", http.StatusForbidden},
	} {
		resp, _, _ := e.do(tc.op, tc.path, e.acmeTicket, tc.role)
		assert.Equal(t, tc.want, status(resp), "%s: %s %s", tc.role, tc.op, tc.path)
	}
}

// No built-in reaches a data plane: a gateway path and an access path, whose
// backend mints its grant's spec, are refused before anything is routed or
// minted, whatever the role's policy body allows there.
func TestBuiltinGrant_NoDataPlane(t *testing.T) {
	e := newTicketRequestEnv(t)
	backend := mountAccessTestBackend(t, e.c, "")
	_ = backend
	_, err := e.c.identityStore.CreateGroup(e.ctx, &logical.Group{
		Name: "operators", Type: logical.GroupTypeVirtual,
		Roles: []string{"warden-admin", "warden-provider-admin", "warden-security-admin", "warden-viewer"},
		Rules: []logical.GroupRule{{"mount": {"auth/oidc/"}, "kind": {"human"}, "roles": {"Warden.Operator"}}},
	})
	require.NoError(t, err)

	for _, role := range []string{"warden-admin", "warden-provider-admin", "warden-security-admin", "warden-viewer"} {
		for _, path := range []string{"db/access/ro?role=" + role, "fakegw/role/" + role + "/gateway/x"} {
			// A ticket bound to its key, proved: the operator roles need it.
			// On a provider's surface it names its role in X-Warden-Role.
			resp, req, _ := e.doProved(path, map[string]string{"X-Warden-Role": role})
			require.NotNil(t, resp, "%s %s", role, path)
			assert.True(t, req.DataPlane, "%s %s", role, path)
			if role == "warden-admin" {
				// Only warden-admin's body allows the path; the refusal is the
				// data-plane check's, not the policy's.
				assert.Equal(t, http.StatusBadRequest, status(resp), "%s %s", role, path)
				require.NotNil(t, resp.Err)
				assert.Contains(t, resp.Err.Error(), `role "warden-admin" is a built-in operator role and has no data plane`)
			} else {
				assert.Contains(t, []int{http.StatusBadRequest, http.StatusForbidden}, status(resp), "%s %s", role, path)
			}
			assert.NotContains(t, resp.Data, "secret", "%s %s: nothing minted", role, path)
		}
	}
}

// The reserved space: no stored role can take a name starting "warden-", in
// any case, in any namespace; a built-in is read only; a role stored under a
// reserved name before the space was reserved loads, grants nothing (the
// built-in wins), and can be deleted.
func TestBuiltinGrant_ReservedNames(t *testing.T) {
	e := newBuiltinEnv(t)
	for _, ctx := range []context.Context{rootCtx(), e.acmeCtx} {
		for _, name := range []string{"warden-ops", "Warden-Admin", "warden-admin", "WARDEN-viewer"} {
			_, err := e.c.roleStore.Create(ctx, &logical.Role{Name: name})
			require.Error(t, err, name)
			assert.Regexp(t, `reserved for built-in roles|is built-in and read-only`, err.Error(), name)
		}
	}

	b := e.c.systemBackend
	fields := b.pathRoles()[0].Fields
	update := func(name string) *logical.Response {
		raw := map[string]any{"name": name, "governed_only": true}
		resp, err := b.handleRoleUpdate(e.acmeCtx, createTestRequest(logical.UpdateOperation, "roles/"+name, raw), createFieldData(fields, raw))
		require.NoError(t, err)
		return resp
	}
	resp := update("warden-admin")
	require.NotNil(t, resp.Error())
	assert.Equal(t, `role "warden-admin" is built-in and read-only; copy policy_document to a policy and a role of your own`, resp.Error().Error())
	resp = update("warden-ops")
	require.NotNil(t, resp.Error())
	assert.Equal(t, `role names starting "warden-" are reserved for built-in roles; choose another name`, resp.Error().Error())

	raw := map[string]any{"name": "warden-admin"}
	resp, err := b.handleRoleDelete(e.acmeCtx, createTestRequest(logical.DeleteOperation, "roles/warden-admin", raw), createFieldData(fields, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Error())
	assert.Contains(t, resp.Error().Error(), "is built-in and read-only")
	betaCtx := namespace.ContextWithNamespace(context.Background(), e.beta)
	resp, err = b.handleRoleDelete(betaCtx, createTestRequest(logical.DeleteOperation, "roles/warden-admin", raw), createFieldData(fields, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Error())
	assert.Contains(t, resp.Error().Error(), `role "warden-admin" not found`, "nothing built in where the namespace has none")

	// A legacy record, written before the space was reserved: its policies
	// are never granted, the built-in is.
	e.storeLegacyRole(e.acme, &logical.Role{Name: "warden-admin", Policies: []string{"legacy-everything"}})
	resp2, req, _ := e.do(logical.ReadOperation, "acme/sys/roles/x", e.acmeTicket, "warden-admin")
	assert.Equal(t, http.StatusNotFound, status(resp2))
	assert.Nil(t, req.RoleGrant().Role.Policies, "the built-in, not the legacy record")
	resp, err = b.handleRoleDelete(e.acmeCtx, createTestRequest(logical.DeleteOperation, "roles/warden-admin", raw), createFieldData(fields, raw))
	require.NoError(t, err)
	assert.Nil(t, resp.Error(), "the legacy record is deleted")
	_, _, err = e.c.roleStore.Get(e.acmeCtx, "warden-admin")
	assert.ErrorIs(t, err, ErrRoleNotFound)
}

// storeLegacyRole writes role into ns's storage, past validation, and reloads
// the role store, as a role written by an earlier release would load.
func (e *builtinEnv) storeLegacyRole(ns *namespace.Namespace, role *logical.Role) {
	e.t.Helper()
	s := e.c.roleStore
	data, err := json.Marshal(&StoredRole{Version: storedRoleVersion, Role: role, Hash: role.Hash()})
	require.NoError(e.t, err)
	require.NoError(e.t, s.storage.Put(context.Background(), &sdklogical.StorageEntry{Key: roleStorageKey(ns.UUID, role.Name), Value: data}))
	s.mu.Lock()
	snap, _, err := s.loadAllLocked(context.Background())
	if err == nil {
		s.snapshot.Store(snap)
	}
	s.mu.Unlock()
	require.NoError(e.t, err)
	_, _, err = s.Get(namespace.ContextWithNamespace(context.Background(), ns), role.Name)
	require.NoError(e.t, err, "the legacy record loaded")
}

// An agent reaches a built-in through a static group only, once it is claimed:
// granted while its entity is governed and listed, with the static group on
// the grant; refused when only a virtual group lists it, and when the entity is
// suspended. An unclaimed agent is granted through a virtual group.
func TestBuiltinGrant_Agents(t *testing.T) {
	e := newIdentityEnv(t)
	g, hash, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	g.Roles = append(g.Roles, "warden-admin")
	_, err = e.c.identityStore.UpdateGroup(e.ctx, g, hash)
	require.NoError(t, err)

	req, _, te, err := e.check("warden-admin")
	requireGrantedBy(t, req, te, err, "warden-admin", "group:deployers", logical.GroupTypeVirtual)

	e.claim("terraform-runner")
	e.govern("terraform-runner")
	req, _, _, err = e.check("warden-admin")
	requireDenied(t, req, err, logical.RoleDeniedNotAssumable)

	en, _, err := e.c.identityStore.GetEntity(e.ctx, "terraform-runner")
	require.NoError(t, err)
	_, err = e.c.identityStore.CreateGroup(e.ctx, &logical.Group{Name: "terraform-runners", Type: logical.GroupTypeStatic,
		Roles: []string{"warden-admin"}, Members: []logical.GroupMember{{ID: en.ID}}})
	require.NoError(t, err)
	req, _, te, err = e.check("warden-admin")
	requireGrantedBy(t, req, te, err, "warden-admin", "group:terraform-runners", logical.GroupTypeStatic)
	assert.Nil(t, te.Policies)
	assert.Empty(t, te.CredentialSpec)

	e.setState("terraform-runner", logical.EntityStateSuspended)
	req, _, _, err = e.check("warden-admin")
	requireDenied(t, req, err, logical.RoleDeniedEntitySuspended)
}

// A built-in grant allocates nothing in the grant itself, like every other;
// compiling the CBP adds no allocation for the body once it is cached.
func TestBuiltinGrant_Allocations(t *testing.T) {
	e := newIdentityEnv(t)
	g, hash, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	g.Roles = append(g.Roles, "warden-admin")
	_, err = e.c.identityStore.UpdateGroup(e.ctx, g, hash)
	require.NoError(t, err)

	req := mustTransparent(e, e.token, "warden-admin")
	te := req.TokenEntry()
	now := time.Now()
	e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now)
	require.True(t, req.RoleGrant().Granted(), req.RoleGrant().DeniedReason)
	assert.Zero(t, testing.AllocsPerRun(1000, func() { e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now) }))

	plain := &logical.TokenEntry{NamespaceID: namespace.RootNamespaceID, Policies: []string{"deploy"}}
	build := func(role int) func() {
		return func() {
			if _, err := e.c.buildCBP(e.ctx, plain, namespace.RootNamespace, true, role); err != nil {
				t.Fatal(err)
			}
		}
	}
	build(-1)()
	build(0)()
	without := testing.AllocsPerRun(200, build(-1))
	with := testing.AllocsPerRun(200, build(0))
	assert.LessOrEqual(t, with-without, 2.0, "warden-admin's one stanza: measured %v without, %v with", without, with)
}

// operatorHumans is the rule matching the humans a ticket env's oidc mount
// admits with the app role Warden.Operator.
var operatorHumans = []logical.GroupRule{{"mount": {"auth/oidc/"}, "kind": {"human"}, "roles": {"Warden.Operator"}}}

// storeGroupUnchecked stores g in ctx's namespace past the API's checks, as a
// group stored by an earlier release would be, compiled as it is on load.
func storeGroupUnchecked(t *testing.T, c *Core, ctx context.Context, g *logical.Group) {
	t.Helper()
	ns, err := namespace.FromContext(ctx)
	require.NoError(t, err)
	id, err := uuid.GenerateUUID()
	require.NoError(t, err)
	now := time.Now().UTC()
	g.ID, g.CreatedAt, g.UpdatedAt = id, now, now
	cg, err := compileGroup(g)
	require.NoError(t, err)
	s := c.identityStore
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NoError(t, s.commitLocked(ctx, ns, s.namespaceIndex(ns.ID), g, cg))
}

// declareGroup creates g in ctx's namespace as the server's bootstrap block
// does: through the store's checks, with the bootstrap marker, so the group
// is owned.
func declareGroup(t *testing.T, c *Core, ctx context.Context, g *logical.Group) {
	t.Helper()
	_, err := c.identityStore.CreateGroup(withBootstrapWrite(ctx, "test-declaration"), g)
	require.NoError(t, err)
}

// newBreakGlassEnv is a ticketRequestEnv (root namespace) whose operators are
// granted every built-in by the group "breakglass", which the bootstrap block
// declares.
func newBreakGlassEnv(t *testing.T) *ticketRequestEnv {
	t.Helper()
	e := newTicketRequestEnv(t)
	declareGroup(t, e.c, e.ctx, &logical.Group{
		Name: "breakglass", Type: logical.GroupTypeVirtual, ValidUntil: time.Now().Add(24 * time.Hour),
		Roles: []string{"warden-admin", "warden-provider-admin", "warden-root", "warden-security-admin", "warden-viewer"},
		Rules: operatorHumans,
	})
	return e
}

// A ticket proves its key for every built-in that can change Warden, and not
// for warden-viewer: an unbound ticket is refused the four and offered none of
// them; a bound ticket that proves its key is granted and offered all.
func TestBuiltinGrant_TicketKeyProof(t *testing.T) {
	e := newBreakGlassEnv(t)
	operators := []string{"warden-admin", "warden-provider-admin", "warden-root", "warden-security-admin"}
	for _, role := range operators {
		_, req, _ := e.doProved("sys/providers?role="+role, nil)
		require.NotNil(t, req.RoleGrant(), role)
		assert.True(t, req.RoleGrant().Granted(), "%s: %s", role, req.RoleGrant().DeniedReason)

		_, req, _ = e.do("sys/providers?role="+role, wardenToken(e.value))
		require.NotNil(t, req.RoleGrant(), role)
		assert.Equal(t, logical.RoleDeniedKeyProofRequired, req.RoleGrant().DeniedReason, role)
	}
	_, req, _ := e.do("sys/providers?role=warden-viewer", wardenToken(e.value))
	assert.True(t, req.RoleGrant().Granted(), "warden-viewer needs no key proof: %s", req.RoleGrant().DeniedReason)

	resp, _, err := e.doProved("sys/introspect/roles", nil)
	require.NoError(t, err)
	assert.Equal(t, append(append([]string{"operator"}, operators...), "warden-viewer"),
		roleNames(resp.Data["roles"].([]admittedRole)), "a proved ticket is offered all")
	resp, _, err = e.do("sys/introspect/roles", wardenToken(e.value))
	require.NoError(t, err)
	assert.Equal(t, []string{"operator", "warden-viewer"}, roleNames(resp.Data["roles"].([]admittedRole)),
		"an unbound ticket is offered none of the four")
}

// A raw workload credential holds warden-admin, warden-provider-admin and
// warden-security-admin with no key proof, and needs one for warden-root:
// proved, as a certificate from the TLS handshake proves it, it is granted
// warden-root, whose grant is the root policy; unproved, as a bearer token or
// a certificate a proxy forwarded, it is refused.
func TestBuiltinGrant_WorkloadCredentials(t *testing.T) {
	e := newGrantEnv(t)
	g, hash, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	g.Roles = append(g.Roles, "warden-admin", "warden-provider-admin", "warden-security-admin")
	_, err = e.c.identityStore.UpdateGroup(e.ctx, g, hash)
	require.NoError(t, err)
	declareGroup(t, e.c, e.ctx, &logical.Group{Name: "breakglass", Type: logical.GroupTypeVirtual,
		ValidUntil: time.Now().Add(time.Hour), Roles: []string{"warden-root"}, Rules: deployersGroup().Rules})

	now := time.Now()
	for _, role := range []string{"warden-admin", "warden-provider-admin", "warden-security-admin"} {
		req := mustTransparent(e, e.token, role)
		e.c.resolveRoleGrant(req, req.TokenEntry(), namespace.RootNamespace, now)
		assert.True(t, req.RoleGrant().Granted(), "%s: %s", role, req.RoleGrant().DeniedReason)
	}

	req := mustTransparent(e, e.token, "warden-root")
	te := req.TokenEntry()
	e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now)
	assert.Equal(t, logical.RoleDeniedKeyProofRequired, req.RoleGrant().DeniedReason, "a bearer credential")

	req.ProofOfPossession = true // what a certificate from the TLS handshake sets
	e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now)
	require.True(t, req.RoleGrant().Granted(), req.RoleGrant().DeniedReason)
	assert.Equal(t, []string{"root"}, te.Policies, "the grant is the root policy")
}

// warden-root is the root policy. With path "sys/*" denied in root's
// default-cbp, a request granted warden-root still reads and writes
// sys/policies, built like a root token's, while warden-admin is refused as
// before. The identity paths take no role, so the deny still refuses them to
// the same person, whatever role they name. Like every built-in, warden-root
// has no data plane.
func TestBuiltinGrant_RootRole(t *testing.T) {
	e := newBreakGlassEnv(t)
	denied := testParsePolicy(t, builtinCBPBody+"\npath \"sys/*\" {\n  capabilities = [\"deny\"]\n}\n")
	denied.Name, denied.Type = builtinCBPPolicy, PolicyTypeCBP
	require.NoError(t, e.c.policyStore.SetPolicy(e.ctx, denied, nil))

	resp, req, err := e.doProved("sys/policies/cbp/default-cbp?role=warden-root", nil)
	require.NoError(t, err)
	require.Nil(t, resp.Err)
	assert.True(t, req.RoleGrant().Granted())
	entry := e.audit.requestFor(t, "sys/policies/cbp/default-cbp")
	require.NotNil(t, entry.Auth)
	assert.Equal(t, "warden-root", entry.Auth.RoleName)
	assert.Equal(t, []string{"root"}, entry.Auth.PolicyResults.GrantingPolicies, "granted as a root token is, past default-cbp")

	resp, _, err = e.doBound(http.MethodPost, "sys/policies/cbp/repair",
		map[string]string{"X-Warden-Role": "warden-root", "Content-Type": "application/json"},
		`{"policy": "path \"secret/*\" { capabilities = [\"read\"] }"}`, true, nil)
	require.NoError(t, err)
	assert.Nil(t, resp.Err, "the repair is written")

	_, req, err = e.doProved("sys/policies/cbp/default-cbp?role=warden-admin", nil)
	require.Error(t, err, "warden-admin answers to the deny")
	assert.True(t, req.RoleGrant().Granted(), "granted, then refused by the policy")

	for _, path := range []string{"sys/introspect/roles", "sys/introspect/roles?role=warden-root"} {
		resp, _, _ = e.doProved(path, nil)
		assert.Equal(t, http.StatusForbidden, status(resp), "%s: an identity path takes no role", path)
	}

	resp, _, _ = e.doProved("fakegw/role/warden-root/gateway/x", map[string]string{"X-Warden-Role": "warden-root"})
	assert.Equal(t, http.StatusBadRequest, status(resp))
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), `role "warden-root" is a built-in operator role and has no data plane`)
}

// No group written through the API grants warden-root: a create listing it is
// refused in root and in a child namespace with built-in roles. A group stored
// with it before the upgrade grants nothing through it, and keeps granting its
// other roles; an update that sends no roles keeps the stored ones and is
// refused, saying to send roles without it, and one that does passes.
func TestBuiltinGrant_RootRoleGroupWrites(t *testing.T) {
	e := newBuiltinEnv(t)
	for _, ctx := range []context.Context{rootCtx(), e.acmeCtx} {
		_, err := e.c.identityStore.CreateGroup(ctx, &logical.Group{Name: "root-ops", Type: logical.GroupTypeVirtual,
			ValidUntil: time.Now().Add(time.Hour), Roles: []string{"warden-root"}, Rules: operatorHumans})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `role "warden-root" is granted only by a group the server's bootstrap block declares; send roles without it`)
	}

	storeGroupUnchecked(t, e.c, rootCtx(), &logical.Group{Name: "legacy-root", Type: logical.GroupTypeVirtual,
		Roles: []string{"warden-root", "warden-viewer"}, Rules: operatorHumans})
	rootTicket := e.loginKeyed(e.ctx, e.issuer, e.mount)
	_, req, _ := e.do(logical.ReadOperation, "sys/roles/x", rootTicket, "warden-root")
	assert.Equal(t, logical.RoleDeniedNotAssumable, req.RoleGrant().DeniedReason, "the stored grant counts for nothing")
	_, req, _ = e.do(logical.ReadOperation, "sys/roles/x", rootTicket, "warden-viewer")
	assert.True(t, req.RoleGrant().Granted(), "the group's other roles still grant: %s", req.RoleGrant().DeniedReason)

	resp := roleRequest(t, e.c, rootCtx(), logical.UpdateOperation, "identity/group/legacy-root",
		map[string]any{"type": "virtual", "description": "kept"})
	require.NotNil(t, resp.Error())
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, resp.Error().Error(), "send roles without it")
	resp = roleRequest(t, e.c, rootCtx(), logical.UpdateOperation, "identity/group/legacy-root",
		map[string]any{"type": "virtual", "roles": []string{"warden-viewer"}})
	assert.Nil(t, resp.Error())
}

// A group the bootstrap block declares grants warden-root until its
// valid_until, and nothing after it, to the same token. The store refuses a
// declared group granting it with no valid_until, or with one more than 7
// days after the write, the bootstrap's own write included; 7 days passes. A
// group holding the block's mark without its ownership (released) grants
// nothing through it.
func TestBuiltinGrant_RootRoleDeclaredGroup(t *testing.T) {
	e := newGrantEnv(t)
	breakglass := func(name string, until time.Time) *logical.Group {
		return &logical.Group{Name: name, Type: logical.GroupTypeVirtual, ValidUntil: until,
			Roles: []string{"warden-root"}, Rules: deployersGroup().Rules}
	}
	until := time.Now().Add(time.Hour)
	declareGroup(t, e.c, e.ctx, breakglass("breakglass", until))

	req := mustTransparent(e, e.token, "warden-root")
	req.ProofOfPossession = true
	te := req.TokenEntry()
	e.c.resolveRoleGrant(req, te, namespace.RootNamespace, time.Now())
	require.True(t, req.RoleGrant().Granted(), req.RoleGrant().DeniedReason)
	e.c.resolveRoleGrant(req, te, namespace.RootNamespace, until.Add(time.Second))
	assert.Equal(t, logical.RoleDeniedNotAssumable, req.RoleGrant().DeniedReason, "past valid_until, the same token is refused")

	bootstrap := withBootstrapWrite(e.ctx, "test-declaration")
	_, err := e.c.identityStore.CreateGroup(bootstrap, breakglass("forever", time.Time{}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `a group granting "warden-root" ends on its own: set valid_until, at most 7 days ahead`)
	_, err = e.c.identityStore.CreateGroup(bootstrap, breakglass("too-long", time.Now().Add(7*24*time.Hour+time.Second)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is more than 7 days after this write")
	_, err = e.c.identityStore.CreateGroup(bootstrap, breakglass("a-week", time.Now().Add(7*24*time.Hour)))
	require.NoError(t, err, "7 days is the cap")

	for _, name := range []string{"breakglass", "a-week"} {
		_, err = e.c.identityStore.DeleteGroup(bootstrap, name, logical.GroupTypeVirtual, "", false)
		require.NoError(t, err)
	}
	released := breakglass("released", until)
	released.Declared = &logical.DeclaredMark{Hash: "test-declaration", ReleasedAt: time.Now()}
	storeGroupUnchecked(t, e.c, e.ctx, released)
	req = mustTransparent(e, e.token, "warden-root")
	req.ProofOfPossession = true
	e.c.resolveRoleGrant(req, req.TokenEntry(), namespace.RootNamespace, time.Now())
	assert.Equal(t, logical.RoleDeniedNotAssumable, req.RoleGrant().DeniedReason, "a released group grants nothing through warden-root")
}

// warden-root resolves in the root namespace alone: in a child namespace with
// built-in roles it is not found, not listed and never granted, and never a
// 500. A read in root shows it with no body, the root policy and a note; the
// operator built-ins show that a ticket must prove its key, warden-viewer
// that it needn't.
func TestBuiltinGrant_RootRoleIsRootOnly(t *testing.T) {
	e := newBuiltinEnv(t)
	resp := roleRead(t, e.c, e.acmeCtx, "warden-root")
	require.NotNil(t, resp.Error())
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.NotContains(t, roleList(t, e.c, e.acmeCtx, "").Data["keys"], "warden-root")
	_, req, _ := e.do(logical.ReadOperation, "acme/sys/roles/x", e.acmeTicket, "warden-root")
	assert.Equal(t, logical.RoleDeniedNotFound, req.RoleGrant().DeniedReason)

	read := roleRead(t, e.c, rootCtx(), "warden-root")
	require.Nil(t, read.Error())
	assert.Equal(t, "", read.Data["policy_document"])
	assert.Equal(t, builtinRootRoleNote, read.Data["note"])
	assert.Equal(t, []string{"root"}, read.Data["policies"])
	assert.Equal(t, true, read.Data["key_proof_only"])
	assert.Equal(t, true, roleRead(t, e.c, rootCtx(), "warden-admin").Data["ticket_key_proof"])
	assert.Equal(t, false, roleRead(t, e.c, rootCtx(), "warden-viewer").Data["ticket_key_proof"])

	resp = roleRequest(t, e.c, rootCtx(), logical.UpdateOperation, "roles/warden-root", map[string]any{"governed_only": true})
	require.NotNil(t, resp.Error())
	assert.Contains(t, resp.Error().Error(), "grants the root policy", "no copy of a body is offered")
}
