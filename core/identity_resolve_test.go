package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// Every cell of the identity verdict: rows A–D under observe and deny, with
// and without an exempt mount, and a human admission, never judged. Under
// observe, rows A, B and D carry the reason deny would refuse them for and
// refuse nothing; C refuses in every mode.
func TestIdentityVerdict_Rows(t *testing.T) {
	agent := &logical.MountNaming{Kind: logical.EntityKindAgent}
	human := &logical.MountNaming{Kind: logical.EntityKindHuman}
	governed := &logical.Entity{Name: "a", Description: "x", State: logical.EntityStateActive,
		Sponsor: &logical.EntitySponsor{Type: logical.SponsorTypeGroup}}
	ungoverned := &logical.Entity{Name: "a", State: logical.EntityStateActive}
	suspended := &logical.Entity{Name: "a", Description: "x", State: logical.EntityStateSuspended, Sponsor: governed.Sponsor}
	retired := &logical.Entity{Name: "a", State: logical.EntityStateRetired}

	deny := &identityConfig{UnknownAliases: unknownAliasesDeny}
	denyExempt := &identityConfig{UnknownAliases: unknownAliasesDeny, ExemptMounts: []string{"acc"}}
	type row struct {
		alias  string
		entity *logical.Entity
	}
	rows := map[string]row{
		"A no native identity":  {"", nil},
		"B unclaimed":           {"repo:x", nil},
		"C suspended":           {"repo:x", suspended},
		"C retired":             {"repo:x", retired},
		"D claimed, ungoverned": {"repo:x", ungoverned},
		"governed and active":   {"repo:x", governed},
	}
	type verdict struct {
		reason  string
		refused bool
	}
	admit := verdict{}
	none := logical.RoleDeniedIdentityNone
	unclaimed := logical.RoleDeniedIdentityUnclaimed
	notGoverned := logical.RoleDeniedEntityNotGoverned
	kill := func(r string) map[string]verdict {
		return map[string]verdict{"observe": {r, true}, "deny": {r, true}, "deny+exempt": {r, true}}
	}
	want := map[string]map[string]verdict{ // row -> config -> verdict
		"A no native identity":  {"observe": {none, false}, "deny": {none, true}, "deny+exempt": admit},
		"B unclaimed":           {"observe": {unclaimed, false}, "deny": {unclaimed, true}, "deny+exempt": admit},
		"C suspended":           kill(logical.RoleDeniedEntitySuspended),
		"C retired":             kill(logical.RoleDeniedEntityRetired),
		"D claimed, ungoverned": {"observe": {notGoverned, false}, "deny": {notGoverned, true}, "deny+exempt": admit},
		"governed and active":   {"observe": admit, "deny": admit, "deny+exempt": admit},
	}
	configs := map[string]*identityConfig{"observe": nil, "deny": deny, "deny+exempt": denyExempt}
	judge := func(cfg *identityConfig, adm *logical.Admission, m *logical.Membership) verdict {
		reason, refused := identityVerdict(cfg, adm, m)
		return verdict{reason, refused}
	}
	for name, r := range rows {
		for cname, cfg := range configs {
			adm := &logical.Admission{MountAccessor: "acc", AliasName: r.alias}
			assert.Equal(t, want[name][cname], judge(cfg, adm, &logical.Membership{Naming: agent, Entity: r.entity}), "%s under %s", name, cname)

			// A human is never judged, in any mode.
			assert.Equal(t, admit, judge(cfg, adm, &logical.Membership{Naming: human, Entity: r.entity}), "human, %s under %s", name, cname)
			humanAdm := &logical.Admission{MountAccessor: "acc", AliasName: r.alias, Kind: logical.EntityKindHuman}
			assert.Equal(t, admit, judge(cfg, humanAdm, &logical.Membership{Naming: agent, Entity: r.entity}), "ticket, %s under %s", name, cname)
		}
	}
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		identityVerdict(deny, &logical.Admission{AliasName: "x"}, &logical.Membership{Naming: agent, Entity: suspended})
	}))
}

// identityEnv is a grantEnv whose admission presents the native identity
// (auth/jwt/, agent-1).
func newIdentityEnv(t *testing.T) *grantEnv {
	t.Helper()
	e := newGrantEnv(t)
	e.adm.AliasName, e.adm.MountAccessor = "agent-1", grantAccessor
	return e
}

func (e *grantEnv) claim(name string) {
	e.t.Helper()
	require.NoError(e.t, e.c.identityStore.CreateEntity(e.ctx, &logical.Entity{
		Name: name, Aliases: []logical.EntityAlias{{MountAccessor: grantAccessor, Name: "agent-1"}},
	}))
}

func (e *grantEnv) govern(name string) {
	e.t.Helper()
	ent, _, err := e.c.identityStore.GetEntity(e.ctx, name)
	require.NoError(e.t, err)
	ent.Description = "Deploys acme/infra"
	require.NoError(e.t, e.c.identityStore.UpdateEntity(e.ctx, name, ent, ""))
	proposeSponsor(e.t, e.c, e.ctx, e.ctx, name, "infra-leads", true)
}

// staticDeploy lists entity name in the static group local-ops, which grants
// deploy, creating the group the first time.
func (e *grantEnv) staticDeploy(name string) {
	e.t.Helper()
	en, _, err := e.c.identityStore.GetEntity(e.ctx, name)
	require.NoError(e.t, err)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "local-ops")
	if errors.Is(err, ErrGroupNotFound) {
		_, err = e.c.identityStore.CreateGroup(e.ctx, &logical.Group{Name: "local-ops", Type: logical.GroupTypeStatic,
			Roles: []string{"deploy"}, Members: []logical.GroupMember{{ID: en.ID}}})
		require.NoError(e.t, err)
		return
	}
	require.NoError(e.t, err)
	g.Members = append(g.Members, logical.GroupMember{ID: en.ID})
	_, err = e.c.identityStore.UpdateGroup(e.ctx, g, "")
	require.NoError(e.t, err)
}

// requireGrantedBy asserts a request for role was granted it through the
// group labelled label, of type typ.
func requireGrantedBy(t *testing.T, req *logical.Request, te *logical.TokenEntry, err error, role, label string, typ logical.GroupType) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, req.RoleGrant())
	assert.Equal(t, label, req.RoleGrant().GrantedBy)
	assert.Equal(t, typ, req.RoleGrant().GroupType)
	assert.Empty(t, req.RoleGrant().DeniedReason)
	assert.Equal(t, role, te.RoleName)
}

func (e *grantEnv) setState(name string, st logical.EntityState) {
	e.t.Helper()
	require.NoError(e.t, e.c.identityStore.SetEntityState(e.ctx, name, st, nil, ""))
}

func (e *grantEnv) setConfig(cfg *identityConfig) {
	e.t.Helper()
	require.NoError(e.t, e.c.identityStore.SetIdentityConfig(e.ctx, cfg))
}

// Through CheckToken, with the cached admission: the entity resolves on the
// next request after every identity write, the kill switch refuses in every
// mode, and deny refuses the unknown and the ungoverned unless exempt.
// Under observe the identity status is deny's dry run: recorded, refusing
// nothing; under deny it refuses with the same value; once accounted for it
// is empty. Audit carries it either way.
func TestIdentityResolution_StatusDryRun(t *testing.T) {
	e := newIdentityEnv(t)
	status := func(want, label string, typ logical.GroupType) {
		t.Helper()
		req, _, te, err := e.check("deploy")
		requireGrantedBy(t, req, te, err, "deploy", label, typ)
		assert.Equal(t, want, req.RoleGrant().IdentityStatus)
		var entry audit.LogEntry
		stampRoleGrant(&entry, req)
		assert.Equal(t, want, entry.Auth.IdentityStatus)
		assert.Equal(t, string(typ), entry.Auth.RoleGroupType)
		assert.Empty(t, entry.Auth.RoleDeniedReason)
	}
	status(logical.RoleDeniedIdentityUnclaimed, "group:deployers", logical.GroupTypeVirtual)

	// Claimed and ungoverned: no role in any mode (the claim rule), with the
	// same status.
	e.claim("infra-agent")
	for _, cfg := range []*identityConfig{nil, {UnknownAliases: unknownAliasesDeny}} {
		e.setConfig(cfg)
		req, _, _, err := e.check("deploy")
		requireDenied(t, req, err, logical.RoleDeniedEntityNotGoverned)
		assert.Equal(t, logical.RoleDeniedEntityNotGoverned, req.RoleGrant().IdentityStatus)
	}

	e.govern("infra-agent")
	e.staticDeploy("infra-agent")
	status("", "group:local-ops", logical.GroupTypeStatic)
	e.setConfig(nil)
	status("", "group:local-ops", logical.GroupTypeStatic)

	// On an exempt mount, a claimed entity that is not governed still holds no
	// role, and is told why, though deny would not refuse it (no status).
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny, ExemptMounts: []string{grantAccessor}})
	require.NoError(t, e.c.identityStore.ClearSponsor(e.ctx, "infra-agent", ""))
	req, _, _, err := e.check("deploy")
	rerr := requireDenied(t, req, err, logical.RoleDeniedEntityNotGoverned)
	assert.Contains(t, rerr.Message, "which is not governed; it holds no role until it is")
	assert.Empty(t, req.RoleGrant().IdentityStatus)

	// An exempt mount's unclaimed caller is not one deny would refuse.
	_, err = e.c.identityStore.DeleteEntity(e.ctx, "infra-agent", "", false)
	require.NoError(t, err)
	e.setConfig(&identityConfig{ExemptMounts: []string{grantAccessor}})
	status("", "group:deployers", logical.GroupTypeVirtual)
}

func TestIdentityResolution_RequestPath(t *testing.T) {
	e := newIdentityEnv(t)

	// Unclaimed, default config: granted, no entity.
	req, _, te, err := e.check("deploy")
	requireGranted(t, req, te, err, "deploy")
	assert.Nil(t, te.Entity)

	// Claimed: the entity resolves on the next request, and the virtual group
	// that granted deploy no longer applies to it (the claim rule): an
	// ungoverned entity holds no role, in the default mode too.
	e.claim("infra-agent")
	req, _, te, err = e.check("deploy")
	rerr := requireDenied(t, req, err, logical.RoleDeniedEntityNotGoverned)
	assert.Equal(t, `native identity (auth/jwt/, agent-1) belongs to entity "infra-agent", which is not governed; it holds no role until it is`,
		rerr.Message, "the agent is not told what its entity lacks")
	require.NotNil(t, te.Entity)
	assert.Equal(t, "infra-agent", te.Entity.Name)
	assert.Empty(t, req.RoleGrant().Groups, "no virtual group, whatever its rules match")

	// Governed, but in no static group: still no role, and the message says
	// what a claimed caller needs.
	e.govern("infra-agent")
	req, _, _, err = e.check("deploy")
	rerr = requireDenied(t, req, err, logical.RoleDeniedNotAssumable)
	assert.Equal(t, `role "deploy" is not assumable: the caller's entity holds no static group granting it`, rerr.Message)

	// A static group listing it grants deploy.
	e.staticDeploy("infra-agent")
	req, _, te, err = e.check("deploy")
	requireGrantedBy(t, req, te, err, "deploy", "group:local-ops", logical.GroupTypeStatic)
	assert.Equal(t, "warden", te.Entity.GovernedBy())

	// The kill switch, in the default mode.
	e.setState("infra-agent", logical.EntityStateSuspended)
	req, _, _, err = e.check("deploy")
	rerr = requireDenied(t, req, err, logical.RoleDeniedEntitySuspended)
	assert.Equal(t, `native identity (auth/jwt/, agent-1) belongs to entity "infra-agent", which is suspended`, rerr.Message)
	e.setState("infra-agent", logical.EntityStateActive)
	req, _, te, err = e.check("deploy")
	requireGrantedBy(t, req, te, err, "deploy", "group:local-ops", logical.GroupTypeStatic)

	// deny changes nothing for a governed, active entity.
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
	req, _, te, err = e.check("deploy")
	requireGrantedBy(t, req, te, err, "deploy", "group:local-ops", logical.GroupTypeStatic)

	// The suspension beats every exemption.
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny, ExemptMounts: []string{grantAccessor}})
	e.setState("infra-agent", logical.EntityStateSuspended)
	req, _, _, err = e.check("deploy")
	requireDenied(t, req, err, logical.RoleDeniedEntitySuspended)

	// Unclaimed under deny: refused; through an exempt mount, granted.
	_, err = e.c.identityStore.DeleteEntity(e.ctx, "infra-agent", "", false)
	require.NoError(t, err)
	req, _, te, err = e.check("deploy")
	requireGranted(t, req, te, err, "deploy")
	assert.Nil(t, te.Entity, "a deleted entity resolves no more")
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
	req, _, _, err = e.check("deploy")
	rerr = requireDenied(t, req, err, logical.RoleDeniedIdentityUnclaimed)
	assert.Equal(t, "native identity (auth/jwt/, agent-1) is unclaimed; unknown_aliases=deny", rerr.Message)

	// No native identity under deny.
	e.adm.AliasName = ""
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny}) // a new generation: the membership computes again
	req, _, _, err = e.check("deploy")
	rerr = requireDenied(t, req, err, logical.RoleDeniedIdentityNone)
	assert.Contains(t, rerr.Message, "presents no native identity through auth/jwt/")

	// Back to the defaults: granted.
	e.setConfig(nil)
	req, _, te, err = e.check("deploy")
	requireGranted(t, req, te, err, "deploy")
}

// An identity refusal fails closed by construction: the refused grant leaves
// the token no policies and the CBP no built-ins, so with the role verdict
// skipped the CBP alone still refuses.
func TestIdentityResolution_FailsClosedWithoutVerdict(t *testing.T) {
	e := newIdentityEnv(t)
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
	testHookSkipRoleVerdict = true
	defer func() { testHookSkipRoleVerdict = false }()
	req, _, te, err := e.check("deploy")
	require.Error(t, err)
	assert.False(t, req.RoleGrant().Granted())
	assert.Equal(t, logical.RoleDeniedIdentityUnclaimed, req.RoleGrant().DeniedReason)
	assert.Empty(t, te.Policies, "no policies to authorize with")
	assert.Empty(t, te.RoleName)
}

// A retired entity refuses in every mode; the refusal is the identity's, ahead
// of any role, even one that does not exist.
func TestIdentityResolution_RetiredBeforeRole(t *testing.T) {
	e := newIdentityEnv(t)
	e.claim("old-agent")
	e.setState("old-agent", logical.EntityStateRetired)
	for _, role := range []string{"deploy", "nope", ""} {
		req, _, _, err := e.check(role)
		requireDenied(t, req, err, logical.RoleDeniedEntityRetired)
	}
}

// The verdict changes nothing for a token no mount issued, nor for a human
// admission: a ticket's role is its groups' alone, whatever unknown_aliases
// says.
func TestIdentityResolution_HumansAndRootUntouched(t *testing.T) {
	e := newTicketRequestEnv(t)
	require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, &identityConfig{UnknownAliases: unknownAliasesDeny}))
	resp, req, err := e.do("sys/providers?role=operator", wardenToken(e.value))
	require.NoError(t, err)
	require.Nil(t, resp.Err)
	assert.Equal(t, "group:humans", req.RoleGrant().GrantedBy)
	assert.Empty(t, e.audit.requestFor(t, "sys/providers").Auth.EntityID, "a human is never resolved to an entity")
}

// Resolving the entity and judging it allocate nothing on a steady
// membership, granted or refused.
func TestIdentityResolution_DoesNotAllocate(t *testing.T) {
	for name, setup := range map[string]func(e *grantEnv){
		"claimed and governed, deny": func(e *grantEnv) {
			e.claim("a")
			e.govern("a")
			e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
		},
		"claimed, granted by a static group": func(e *grantEnv) {
			e.claim("a")
			e.govern("a")
			e.staticDeploy("a")
		},
		"suspended": func(e *grantEnv) {
			e.claim("a")
			e.setState("a", logical.EntityStateSuspended)
		},
		"unclaimed, deny": func(e *grantEnv) {
			e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newIdentityEnv(t)
			setup(e)
			req := mustTransparent(e, e.token, "deploy")
			te := req.TokenEntry()
			now := time.Now()
			e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now)
			assert.Zero(t, testing.AllocsPerRun(1000, func() { e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now) }))
		})
	}
}

// A condition reads the agent's entity and native identity; one reading an
// entity the caller does not have fails closed.
func TestIdentityResolution_CEL(t *testing.T) {
	e := newIdentityEnv(t)
	e.setPolicy("deploy", `path "secret/*" {
  capabilities = ["read"]
  condition    = "agent.entity.name == 'infra-agent' && agent.entity.state == 'active' && agent.alias == 'agent-1'"
}`)
	_, _, _, err := e.check("deploy")
	require.Error(t, err, "no entity: the condition fails closed")

	e.claim("infra-agent")
	e.govern("infra-agent")
	e.staticDeploy("infra-agent")
	_, _, _, err = e.check("deploy")
	require.NoError(t, err)

	in := celAgentInput(&logical.Request{}, &logical.TokenEntry{
		Admission: &logical.Admission{AliasName: "agent-1"},
		Entity: &logical.Entity{ID: "e1", Name: "infra-agent", Kind: "agent", State: logical.EntityStateActive,
			Profile: &logical.AgentProfile{Runtime: "langgraph"}},
	}, time.Now())
	m := buildPrincipalNS(in, fieldSet{all: true}, legAgent)
	assert.Equal(t, "agent-1", m["alias"])
	ent := m["entity"].(map[string]any)
	assert.Equal(t, "infra-agent", ent["name"])
	assert.Equal(t, "", ent["governed_by"])
	assert.Equal(t, map[string]string{"runtime": "langgraph"}, ent["profile"])
	assert.NotContains(t, buildPrincipalNS(celPrincipalInput{}, fieldSet{all: true}, legAgent), "entity")
	assert.NotContains(t, buildPrincipalNS(in, fieldSet{all: true}, legUser), "entity", "the agent's alone")
}

// The audit names the entity a request resolved.
func TestIdentityResolution_Audit(t *testing.T) {
	ent := &logical.Entity{ID: "e1", Name: "infra-agent", Description: "x", Sponsor: &logical.EntitySponsor{Type: logical.SponsorTypeGroup}}
	a := buildAuditAuth(nil, &logical.TokenEntry{ID: "t", Entity: ent})
	assert.Equal(t, "e1", a.EntityID)
	assert.Equal(t, "infra-agent", a.EntityName)
	assert.Equal(t, "warden", a.GovernedBy)
	a = buildAuditAuth(nil, &logical.TokenEntry{ID: "t"})
	assert.Empty(t, a.EntityID)
}

// Discovery applies the verdict per admitted mount: a refused identity is
// admitted but granted nothing, so its menu is empty, and the menu says
// nothing about why.
func TestIdentityResolution_Discovery(t *testing.T) {
	e := newDiscEnv(t, "", "")
	m := e.mountAuth("jwt/")
	n := testNaming(t, "", map[string]string{"repository": "repo"})
	n.AliasSource = "sub"
	m.mf.Publish(n)
	e.provider("vault", "vault/", "auth/jwt/")
	e.role("deploy", "vault/", "")
	e.group("deployers", []string{"deploy"}, time.Time{}, discRule([]string{"auth/jwt/"}, "acme/*"))
	assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()))
	unclaimed := e.introspectJSON()

	accessor := accessorOf(t, e.c, "jwt/")
	ent := &logical.Entity{Name: "infra-agent", Aliases: []logical.EntityAlias{{MountAccessor: accessor, Name: "agent-1"}}}
	require.NoError(t, e.c.identityStore.CreateEntity(e.ctx, ent))
	require.NotEmpty(t, ent.ID)
	rec := &auditCapture{}
	e.c.auditManager = rec
	assert.Empty(t, e.introspectRoles(), "claimed and ungoverned: the virtual group no longer applies")
	claimedNoGroups := e.introspectJSON()
	entry := introspectEntry(t, rec)
	require.NotNil(t, entry.Auth.Discovery)
	require.Len(t, entry.Auth.Discovery.AdmittedBy, 1)
	assert.Equal(t, ent.ID, entry.Auth.Discovery.AdmittedBy[0].EntityID, "admitted_by names the claiming entity")

	// Governed and listed by a static group: exactly its static grants.
	ent.Description = "Deploys acme/infra"
	require.NoError(t, e.c.identityStore.UpdateEntity(e.ctx, "infra-agent", ent, ""))
	sponsorAccepted(t, e.c, e.ctx, "infra-agent", "infra-leads")
	_, err := e.c.identityStore.CreateGroup(e.ctx, &logical.Group{Name: "local-ops", Type: logical.GroupTypeStatic,
		Roles: []string{"deploy"}, Members: []logical.GroupMember{{ID: ent.ID}}})
	require.NoError(t, err)
	assert.Equal(t, []string{"deploy"}, roleNames(e.introspectRoles()), "a claimed member sees its static grants")

	require.NoError(t, e.c.identityStore.SetEntityState(e.ctx, "infra-agent", logical.EntityStateSuspended, nil, ""))
	assert.Empty(t, e.introspectRoles(), "a suspended entity's menu is empty")

	// Governed, active, in no static group: empty, under deny too.
	require.NoError(t, e.c.identityStore.SetEntityState(e.ctx, "infra-agent", logical.EntityStateActive, nil, ""))
	_, err = e.c.identityStore.DeleteGroup(e.ctx, "local-ops", "", "", false)
	require.NoError(t, err)
	require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, &identityConfig{UnknownAliases: unknownAliasesDeny}))
	assert.Empty(t, e.introspectRoles(), "claimed, in no static group")

	_, err = e.c.identityStore.DeleteEntity(e.ctx, "infra-agent", "", false)
	require.NoError(t, err)
	refused := e.introspectJSON()
	assert.Empty(t, e.introspectRoles(), "unclaimed, under deny")
	assert.Equal(t, claimedNoGroups, refused, "claimed with no groups reads as unclaimed and refused")

	require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, &identityConfig{UnknownAliases: unknownAliasesDeny, ExemptMounts: []string{accessor}}))
	assert.Equal(t, unclaimed, e.introspectJSON(), "an exempt mount lists as before")

	// An empty menu reads the same whatever the cause.
	e.group("deployers-2", nil, time.Time{}, discRule([]string{"auth/jwt/"}, "nobody/*"))
	require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, nil))
	_, err = e.c.identityStore.DeleteGroup(e.ctx, "deployers", "", "", false)
	require.NoError(t, err)
	assert.Equal(t, refused, e.introspectJSON(), "refused and no-match menus are byte-identical")
}

// sys/identity/config: defaults, a write of the fields it names, exempt mounts
// by path in and accessor stored, warnings, reset, reload, namespace clear.
func TestIdentityConfig_Paths(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	cfgReq := func(op logical.Operation, data map[string]any) *logical.Response {
		return tokenRequest(t, c, ctx, rootEntry, op, "identity/config", data)
	}
	resp := cfgReq(logical.ReadOperation, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "observe", resp.Data["unknown_aliases"])
	assert.Empty(t, resp.Data["exempt_mounts"])

	resp = cfgReq(logical.UpdateOperation, map[string]any{"unknown_aliases": "deny", "exempt_mounts": []string{"auth/jwt/", "auth/humans/"}})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "deny", resp.Data["unknown_aliases"])
	assert.Len(t, resp.Data["exempt_mounts"], 2)
	assert.Equal(t, []string{"exempt mount auth/humans/ admits humans, whom unknown_aliases never refuses; it has no effect"},
		respWarnings(resp))

	// A field left out keeps its value.
	resp = cfgReq(logical.UpdateOperation, map[string]any{"exempt_mounts": []string{"auth/jwt/"}})
	assert.Equal(t, "deny", resp.Data["unknown_aliases"])
	assert.Equal(t, []map[string]any{{"mount": "auth/jwt/", "mount_accessor": accessorOf(t, c, "jwt/")}}, resp.Data["exempt_mounts"])

	for name, body := range map[string]map[string]any{
		"bad mode":       {"unknown_aliases": "ignore"},
		"no such mount":  {"exempt_mounts": []string{"auth/nope/"}},
		"not auth mount": {"exempt_mounts": []string{"sys/"}},
	} {
		assert.Equal(t, http.StatusBadRequest, cfgReq(logical.UpdateOperation, body).StatusCode, name)
	}

	// Stored: a reload keeps it.
	c.identityStore.Unload()
	require.NoError(t, c.identityStore.Load(ctx))
	cfg, err := c.identityStore.IdentityConfig(ctx)
	require.NoError(t, err)
	assert.Equal(t, unknownAliasesDeny, cfg.mode())
	assert.True(t, cfg.exempt(accessorOf(t, c, "jwt/")))

	// A mount disabled since is shown by accessor and warned about.
	require.Equal(t, http.StatusOK, roleRequest(t, c, ctx, logical.DeleteOperation, "auth/jwt", nil).StatusCode)
	resp = cfgReq(logical.ReadOperation, nil)
	assert.Equal(t, "", resp.Data["exempt_mounts"].([]map[string]any)[0]["mount"])
	assert.Contains(t, respWarnings(resp)[0], "names no auth mount any more")

	// Reset removes the stored record.
	resp = cfgReq(logical.DeleteOperation, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "observe", resp.Data["unknown_aliases"])
	entry, err := c.identityStore.storage.Get(ctx, identityConfigKey(namespace.RootNamespace.UUID))
	require.NoError(t, err)
	assert.Nil(t, entry)

	// ClearNamespace removes it too.
	cfgReq(logical.UpdateOperation, map[string]any{"unknown_aliases": "deny"})
	require.NoError(t, c.identityStore.ClearNamespace(ctx))
	entry, err = c.identityStore.storage.Get(ctx, identityConfigKey(namespace.RootNamespace.UUID))
	require.NoError(t, err)
	assert.Nil(t, entry)
	assert.Same(t, emptyNSIndex, c.identityStore.namespaceIndex(namespace.RootNamespaceID))

	assert.True(t, c.router.RootPath(ctx, "sys/identity/config"), "sudo")
}

// rawCredentialBackend is a factsBackend that takes a raw credential (a JWT),
// as a jwt, kubernetes, cert or spiffe mount does and an oidc mount doesn't.
type rawCredentialBackend struct{ *factsBackend }

func (b *rawCredentialBackend) CredentialFormat() logical.CredentialFormat {
	return logical.CredentialFormatJWT
}

// mountRawCredentialBackend mounts a rawCredentialBackend of type typ at
// auth/<path> in ctx's namespace, admitting kind ("" for agents).
func mountRawCredentialBackend(t *testing.T, c *Core, ctx context.Context, typ, path, kind string) *rawCredentialBackend {
	t.Helper()
	b := &rawCredentialBackend{&factsBackend{typ: typ, names: []string{"sub"}, kind: kind, aliasSource: "sub"}}
	c.authMethods[typ] = func(context.Context, *logical.BackendConfig) (logical.Backend, error) { return b, nil }
	require.NoError(t, c.mount(ctx, &MountEntry{Class: mountClassAuth, Type: typ, Path: path}))
	return b
}

// setAutoAuthPath sets the auto_auth_path of the namespace in ctx to the mount
// at path ("auth/jwt/"), stored as an identity/config write stores it: by the
// mount's accessor and its path. It skips the write's checks, so a stub mount
// does. "" clears it.
func setAutoAuthPath(t *testing.T, c *Core, ctx context.Context, path string) {
	t.Helper()
	cfg, err := c.identityStore.IdentityConfig(ctx)
	require.NoError(t, err)
	cfg.AutoAuthMount, cfg.AutoAuthPath = "", ""
	if path != "" {
		e := c.router.MatchingMountEntry(ctx, path)
		require.NotNil(t, e, "no mount at %s", path)
		cfg.AutoAuthMount, cfg.AutoAuthPath = e.Accessor, path
	}
	require.NoError(t, c.identityStore.SetIdentityConfig(ctx, cfg))
}

// auto_auth_path: written by path, slash normalized, stored by accessor and
// path, read back with its accessor, kept by a write that leaves it out and by
// a reload, cleared by "" and by a reset. Refused for a mount that is missing,
// not an auth mount, another namespace's, one that takes no raw credential (an
// oidc mount), or one that admits humans. A read warns of a mount turned to
// admit humans since, and of one disabled since.
func TestIdentityConfig_AutoAuthPath(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	ci := mountRawCredentialBackend(t, c, ctx, "ci-fake", "ci/", "")
	mountRawCredentialBackend(t, c, ctx, "staff-fake", "staff/", logical.EntityKindHuman)
	cfgReq := func(op logical.Operation, data map[string]any) *logical.Response {
		return tokenRequest(t, c, ctx, rootEntry, op, "identity/config", data)
	}

	resp := cfgReq(logical.ReadOperation, nil)
	assert.Equal(t, "", resp.Data["auto_auth_path"], "none by default")

	resp = cfgReq(logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	acc := accessorOf(t, c, "ci/")
	assert.Equal(t, "auth/ci/", resp.Data["auto_auth_path"], "the slash is normalized")
	assert.Equal(t, acc, resp.Data["auto_auth_mount_accessor"])
	assert.Empty(t, respWarnings(resp))

	resp = cfgReq(logical.UpdateOperation, map[string]any{"unknown_aliases": "deny"})
	assert.Equal(t, "auth/ci/", resp.Data["auto_auth_path"], "a write that leaves it out keeps it")
	c.identityStore.Unload()
	require.NoError(t, c.identityStore.Load(ctx))
	cfg, err := c.identityStore.IdentityConfig(ctx)
	require.NoError(t, err)
	assert.Equal(t, acc, cfg.AutoAuthMount, "stored by accessor")
	assert.Equal(t, "auth/ci/", cfg.AutoAuthPath)

	for name, tc := range map[string]struct{ path, want string }{
		"no such mount":       {"auth/nope/", "no auth mount"},
		"not an auth mount":   {"sys/", "no auth mount"},
		"another namespace's": {"acme/auth/ci/", "no auth mount"},
		"no raw credential":   {"auth/jwt/", "takes no raw credential"},
		"admits humans":       {"auth/staff/", "admits humans"},
	} {
		resp := cfgReq(logical.UpdateOperation, map[string]any{"auto_auth_path": tc.path})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
		require.NotNil(t, resp.Err, name)
		assert.Contains(t, resp.Err.Error(), tc.want, name)
	}
	assert.Equal(t, "auth/ci/", cfgReq(logical.ReadOperation, nil).Data["auto_auth_path"], "a refused write changes nothing")

	ci.kind = logical.EntityKindHuman
	assert.Contains(t, respWarnings(cfgReq(logical.ReadOperation, nil)), "auto_auth_path auth/ci/ admits humans now; implicit auth admits agents only, so nothing is admitted through it")
	ci.kind = ""

	require.Equal(t, http.StatusOK, roleRequest(t, c, ctx, logical.DeleteOperation, "auth/ci", nil).StatusCode)
	resp = cfgReq(logical.ReadOperation, nil)
	assert.Equal(t, "auth/ci/", resp.Data["auto_auth_path"], "still named, by the accessor it was set with")
	assert.Equal(t, acc, resp.Data["auto_auth_mount_accessor"])
	assert.Contains(t, respWarnings(resp), "auto_auth_path auth/ci/ names no auth mount any more (it was disabled); "+
		"no raw credential is admitted through it until it is set again")

	resp = cfgReq(logical.UpdateOperation, map[string]any{"auto_auth_path": ""})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "", resp.Data["auto_auth_path"], "cleared")
	assert.Equal(t, "", resp.Data["auto_auth_mount_accessor"])

	mountRawCredentialBackend(t, c, ctx, "ci-fake-2", "ci/", "")
	require.Equal(t, http.StatusOK, cfgReq(logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"}).StatusCode)
	assert.NotEqual(t, acc, cfgReq(logical.ReadOperation, nil).Data["auto_auth_mount_accessor"], "a mount enabled again is a new accessor")
	resp = cfgReq(logical.DeleteOperation, nil)
	assert.Equal(t, "", resp.Data["auto_auth_path"], "a reset clears it")
}

// Root's auto_auth_path while the bootstrap block declares it: the block's own
// write marks it, and a read shows that. A write through the API changing or
// clearing it is refused with the ownership wording, and so is a reset, whose
// refusal says what to write instead; a write of the declared value, or of
// other fields alone, passes and keeps the mark, across a reload. The store
// refuses past the handler too. A config stored without the mark (the block
// released it, or an older binary rewrote it) keeps its value, which the API
// may change.
func TestIdentityConfig_DeclaredAutoAuthPath(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	mountRawCredentialBackend(t, c, ctx, "ci-fake", "ci/", "")
	mountRawCredentialBackend(t, c, ctx, "other-fake", "other/", "")
	cfgReq := func(ctx context.Context, op logical.Operation, data map[string]any) *logical.Response {
		return tokenRequest(t, c, ctx, rootEntry, op, "identity/config", data)
	}

	resp := cfgReq(withBootstrapWrite(ctx, "test-declaration"), logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, true, resp.Data["auto_auth_path_declarative"])
	assert.Equal(t, true, cfgReq(ctx, logical.ReadOperation, nil).Data["auto_auth_path_declarative"])

	const refusal = `auto_auth_path auth/ci/ is owned by the server's bootstrap block; edit the server config and restart instead`
	for _, path := range []string{"auth/other/", ""} {
		resp = cfgReq(ctx, logical.UpdateOperation, map[string]any{"auto_auth_path": path})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
		require.NotNil(t, resp.Err, path)
		assert.Contains(t, resp.Err.Error(), refusal, path)
	}
	resp = cfgReq(ctx, logical.DeleteOperation, nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, resp.Err.Error(), `auto_auth_path auth/ci/ is owned by the server's bootstrap block, and a reset `+
		`would clear it; write the other fields back to their defaults instead (unknown_aliases=observe, exempt_mounts="")`)

	resp = cfgReq(ctx, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "the declared value: %v", resp.Err)
	assert.Equal(t, true, resp.Data["auto_auth_path_declarative"])
	resp = cfgReq(ctx, logical.UpdateOperation, map[string]any{"unknown_aliases": "deny"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "deny", resp.Data["unknown_aliases"])
	assert.Equal(t, true, resp.Data["auto_auth_path_declarative"], "other fields keep the mark")

	c.identityStore.Unload()
	require.NoError(t, c.identityStore.Load(ctx))
	cfg, err := c.identityStore.IdentityConfig(ctx)
	require.NoError(t, err)
	assert.True(t, cfg.AutoAuthDeclared, "stored with the mark")
	cfg.AutoAuthMount, cfg.AutoAuthPath = "", ""
	assert.ErrorContains(t, c.identityStore.SetIdentityConfig(ctx, cfg), refusal)
	assert.ErrorContains(t, c.identityStore.SetIdentityConfig(ctx, nil), "a reset would clear it")

	raw := fmt.Sprintf(`{"version":1,"config":{"unknown_aliases":"deny","exempt_mounts":null,"auto_auth_mount":%q,"auto_auth_path":"auth/ci/"}}`,
		accessorOf(t, c, "ci/"))
	require.NoError(t, c.identityStore.storage.Put(ctx, &sdklogical.StorageEntry{
		Key: identityConfigKey(namespace.RootNamespace.UUID), Value: []byte(raw)}))
	c.identityStore.Unload()
	require.NoError(t, c.identityStore.Load(ctx))
	resp = cfgReq(ctx, logical.ReadOperation, nil)
	assert.Equal(t, "auth/ci/", resp.Data["auto_auth_path"], "the value stays")
	assert.Equal(t, false, resp.Data["auto_auth_path_declarative"])
	resp = cfgReq(ctx, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/other/"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, "auth/other/", resp.Data["auto_auth_path"])
}

// At unseal, a namespace's auto_auth_path left in its custom_metadata moves
// into its identity config when it names, exactly, an auth mount of the
// namespace that takes a raw credential and admits agents; the key leaves the
// record and the other labels stay. A value that admitted no one (no slash,
// no mount, a human mount, a provider) is left and admits no one still. A
// config that names a mount already keeps it, and one that can't be read is
// not replaced. An empty value is removed. A second run changes nothing.
func TestIdentityConfig_MovesLegacyAutoAuthPath(t *testing.T) {
	c := createTestCore(t)
	ctx := rootCtx()
	type nsEnv struct {
		ns  *namespace.Namespace
		ctx context.Context
	}
	envs := map[string]nsEnv{}
	for name, value := range map[string]string{
		"moved": "auth/ci/", "no-slash": "auth/ci", "missing": "auth/nope/", "human": "auth/staff/",
		"provider": "vault/", "preset": "auth/ci/", "unreadable": "auth/ci/", "empty": "",
	} {
		ns := &namespace.Namespace{Path: name + "/", CustomMetadata: map[string]string{legacyAutoAuthPathKey: value, "team": "ci"}}
		require.NoError(t, c.namespaceStore.SetNamespace(ctx, ns))
		nsCtx := namespace.ContextWithNamespace(context.Background(), ns)
		mountRawCredentialBackend(t, c, nsCtx, "ci-fake", "ci/", "")
		envs[name] = nsEnv{ns, nsCtx}
	}
	mountRawCredentialBackend(t, c, envs["human"].ctx, "staff-fake", "staff/", logical.EntityKindHuman)
	mountDiscoveryProvider(t, c, envs["provider"].ctx, "vault", "vault/", "", "")
	mountRawCredentialBackend(t, c, envs["preset"].ctx, "other-fake", "other/", "")
	setAutoAuthPath(t, c, envs["preset"].ctx, "auth/other/")
	unreadable := envs["unreadable"]
	require.NoError(t, c.identityStore.storage.Put(ctx, &sdklogical.StorageEntry{
		Key: identityConfigKey(unreadable.ns.UUID), Value: []byte(`{not json`),
	}))
	c.identityStore.Unload()
	require.NoError(t, c.identityStore.Load(ctx))

	check := func(run string) {
		metadata := func(name string) map[string]string {
			ns, err := c.namespaceStore.GetNamespaceByPath(ctx, name)
			require.NoError(t, err)
			return ns.CustomMetadata
		}
		config := func(name string) *identityConfig {
			cfg, err := c.identityStore.IdentityConfig(envs[name].ctx)
			require.NoError(t, err)
			return cfg
		}

		moved := envs["moved"]
		assert.Equal(t, map[string]string{"team": "ci"}, metadata("moved"), run)
		assert.Equal(t, "auth/ci/", config("moved").AutoAuthPath, run)
		e, _ := c.namespaceAuthMount(moved.ctx, moved.ns)
		require.NotNil(t, e, run)
		assert.Equal(t, e.Accessor, config("moved").AutoAuthMount, run)

		for name, value := range map[string]string{"no-slash": "auth/ci", "missing": "auth/nope/", "human": "auth/staff/", "provider": "vault/"} {
			assert.Equal(t, value, metadata(name)[legacyAutoAuthPathKey], "%s %s: left", run, name)
			e, named := c.namespaceAuthMount(envs[name].ctx, envs[name].ns)
			assert.Nil(t, e, "%s %s: admits no one", run, name)
			assert.Empty(t, named, "%s %s: the key isn't read", run, name)
		}

		assert.Equal(t, map[string]string{"team": "ci"}, metadata("preset"), run)
		assert.Equal(t, "auth/other/", config("preset").AutoAuthPath, "%s: the config keeps its mount", run)

		assert.Equal(t, "auth/ci/", metadata("unreadable")[legacyAutoAuthPathKey], run)
		assert.True(t, config("unreadable").unreadable, "%s: not replaced", run)

		assert.Equal(t, map[string]string{"team": "ci"}, metadata("empty"), run)
		assert.Empty(t, config("empty").AutoAuthMount, run)
	}

	c.moveLegacyAutoAuthPaths(ctx)
	check("first run")
	c.moveLegacyAutoAuthPaths(ctx)
	check("second run")
}

// A namespace that only has a config is published, and keeps it across group
// and entity publishes.
func TestIdentityConfig_SurvivesPublishes(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	require.NoError(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{UnknownAliases: unknownAliasesDeny}))
	assert.Equal(t, unknownAliasesDeny, c.identityStore.namespaceIndex(namespace.RootNamespaceID).config.mode())

	// An auto_auth_path alone is no default: it is stored and published.
	jwt := accessorOf(t, c, "jwt/")
	require.NoError(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{AutoAuthMount: jwt, AutoAuthPath: "auth/jwt/"}))
	assert.Equal(t, jwt, c.identityStore.namespaceIndex(namespace.RootNamespaceID).config.AutoAuthMount)
	require.NoError(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{UnknownAliases: unknownAliasesDeny,
		AutoAuthMount: jwt, AutoAuthPath: "auth/jwt/"}))
	_, err := c.identityStore.CreateGroup(ctx, humanGroup("g"))
	require.NoError(t, err)
	require.NoError(t, c.identityStore.CreateEntity(ctx, &logical.Entity{Name: "a"}))
	_, err = c.identityStore.DeleteGroup(ctx, "g", "", "", false)
	require.NoError(t, err)
	_, err = c.identityStore.DeleteEntity(ctx, "a", "", false)
	require.NoError(t, err)
	assert.Equal(t, unknownAliasesDeny, c.identityStore.namespaceIndex(namespace.RootNamespaceID).config.mode(),
		"the config outlives every group and entity")
	assert.Equal(t, jwt, c.identityStore.namespaceIndex(namespace.RootNamespaceID).config.AutoAuthMount,
		"auto_auth_path too")

	// Half of the pair is refused.
	assert.Error(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{AutoAuthMount: jwt}))
	assert.Error(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{AutoAuthPath: "auth/jwt/"}))
}

// A stored config that cannot be read loads as deny with nothing exempt, and a
// read says so, until a write or a reset replaces it.
func TestIdentityConfig_UnreadableFailsClosed(t *testing.T) {
	for name, record := range map[string]string{
		"garbage":        `{not json`,
		"future version": `{"version": 2, "config": {"unknown_aliases": "observe"}}`,
		"unknown mode":   `{"version": 1, "config": {"unknown_aliases": "allow-all"}}`,
		"half an auto_auth_path": `{"version": 1, "config": {"unknown_aliases": "observe", ` +
			`"auto_auth_mount": "auth_jwt_1a2b3c4d"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := setupEntityMounts(t)
			ctx := rootCtx()
			jwt := accessorOf(t, c, "jwt/")
			require.NoError(t, c.identityStore.SetIdentityConfig(ctx, &identityConfig{ExemptMounts: []string{jwt}}))
			require.NoError(t, c.identityStore.storage.Put(ctx, &sdklogical.StorageEntry{
				Key: identityConfigKey(namespace.RootNamespaceUUID), Value: []byte(record),
			}))
			c.identityStore.Unload()
			require.NoError(t, c.identityStore.Load(ctx))

			cfg := c.identityStore.namespaceIndex(namespace.RootNamespaceID).config
			assert.Equal(t, unknownAliasesDeny, cfg.mode())
			assert.False(t, cfg.exempt(jwt), "nothing is exempt")
			assert.Empty(t, cfg.AutoAuthMount, "no mount admits a raw credential")

			resp := tokenRequest(t, c, ctx, rootEntry, logical.ReadOperation, "identity/config", nil)
			require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
			assert.Equal(t, "deny", resp.Data["unknown_aliases"])
			require.NotEmpty(t, respWarnings(resp))
			assert.Contains(t, respWarnings(resp)[0], "cannot be read")

			// A write replaces it: no more warning, and it loads back as written.
			resp = tokenRequest(t, c, ctx, rootEntry, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "observe"})
			require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
			assert.Empty(t, respWarnings(resp))
			resp = tokenRequest(t, c, ctx, rootEntry, logical.ReadOperation, "identity/config", nil)
			assert.Empty(t, respWarnings(resp))
			c.identityStore.Unload()
			require.NoError(t, c.identityStore.Load(ctx))
			assert.Equal(t, unknownAliasesObserve, c.identityStore.namespaceIndex(namespace.RootNamespaceID).config.mode())
		})
	}
}

// The lockout guard: a config that would refuse its writer, and a write on the
// writer's own entity, need force; root is never guarded.
func TestIdentityResolution_LockoutGuard(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	jwt := accessorOf(t, c, "jwt/")
	require.NoError(t, c.identityStore.CreateEntity(ctx, &logical.Entity{
		Name: "ops-agent", Aliases: []logical.EntityAlias{{MountAccessor: jwt, Name: "ops"}},
	}))
	ent, _, err := c.identityStore.GetEntity(ctx, "ops-agent")
	require.NoError(t, err)
	mf := &logical.MountFacts{}
	mf.Publish(testNaming(t, "", nil))
	writer := &logical.TokenEntry{ID: "w", PrincipalID: "ops", MountAccessor: jwt, NamespaceID: namespace.RootNamespaceID,
		Admission: &logical.Admission{MountAccessor: jwt, AliasName: "ops", Mount: mf}, Entity: ent}

	// deny would refuse the writer (its entity is ungoverned).
	resp := tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "deny"})
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Contains(t, resp.Err.Error(), "would refuse the writer's own requests (entity not governed)")
	resp = tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "deny", "force": true})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Contains(t, respWarnings(resp)[0], "forced")
	resp = tokenRequest(t, c, ctx, rootEntry, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "observe"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "root is never guarded")

	// The writer's own entity.
	for path, body := range map[string]map[string]any{
		"identity/entity/ops-agent/state":          {"state": "suspended"},
		"identity/entity/ops-agent":                {"description": ""},
		"identity/entity/ops-agent/alias/remove":   {"mount": "auth/jwt/", "name": "ops"},
		"identity/entity/ops-agent/sponsor/remove": {},
	} {
		resp := tokenRequest(t, c, ctx, writer, logical.UpdateOperation, path, body)
		assert.Equal(t, http.StatusConflict, resp.StatusCode, path)
		assert.Contains(t, resp.Err.Error(), "is the writer's own", path)
	}
	resp = tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/entity/ops-agent/state", map[string]any{"state": "suspended", "force": true})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Contains(t, respWarnings(resp), `forced: entity "ops-agent" is the writer's own`)

	// Another entity, and root, are not guarded.
	require.NoError(t, c.identityStore.CreateEntity(ctx, &logical.Entity{Name: "other"}))
	resp = tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/entity/other/state", map[string]any{"state": "active"})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	resp = tokenRequest(t, c, ctx, rootEntry, logical.UpdateOperation, "identity/entity/ops-agent/state", map[string]any{"state": "active"})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)

	// Moving the writer's own native identity to another entity is guarded
	// too, though the target is not the writer's.
	move := map[string]any{"mount": "auth/jwt/", "name": "ops", "move": true}
	resp = tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/entity/other/alias", move)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	assert.Contains(t, resp.Err.Error(), "is the writer's own")
	move["force"] = true
	resp = tokenRequest(t, c, ctx, writer, logical.UpdateOperation, "identity/entity/other/alias", move)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Contains(t, respWarnings(resp), "forced: native identity (auth/jwt/, ops) is the writer's own")

	// Deleting the writer's own entity is guarded.
	resp = tokenRequest(t, c, ctx, writer, logical.DeleteOperation, "identity/entity/ops-agent", nil)
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
	resp = tokenRequest(t, c, ctx, writer, logical.DeleteOperation, "identity/entity/ops-agent", map[string]any{"force": true})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
}

// A parent namespace's token writing a child's config is judged by its own
// namespace's config, so the child's deny never needs force from it.
func TestIdentityConfig_ParentWriterNotJudgedByChild(t *testing.T) {
	c := setupEntityMounts(t)
	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, c.namespaceStore.SetNamespace(rootCtx(), child))
	cctx := namespace.ContextWithNamespace(rootCtx(), child)
	mf := &logical.MountFacts{}
	mf.Publish(testNaming(t, "", nil))
	jwt := accessorOf(t, c, "jwt/")
	parentAgent := &logical.TokenEntry{ID: "w", PrincipalID: "ops", MountAccessor: jwt, NamespaceID: namespace.RootNamespaceID,
		Admission: &logical.Admission{MountAccessor: jwt, AliasName: "ops", Mount: mf}}
	resp := tokenRequest(t, c, cctx, parentAgent, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "deny"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Empty(t, respWarnings(resp))
	// In its own namespace, the same write would refuse it.
	resp = tokenRequest(t, c, rootCtx(), parentAgent, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "deny"})
	assert.Equal(t, http.StatusConflict, resp.StatusCode)
}

// An agent admitted through the namespace's auto_auth_path is refused, with
// 409, a write that names another mount or none, and a reset, unless force:
// its own requests would be refused after. A write that keeps the mount is
// not caught, nor is an agent of another mount, a person, the root token, or
// a parent's writer.
func TestIdentityConfig_AutoAuthPathWriterLockout(t *testing.T) {
	c := setupEntityMounts(t)
	ctx := rootCtx()
	mountRawCredentialBackend(t, c, ctx, "ci-fake", "ci/", "")
	mountRawCredentialBackend(t, c, ctx, "ci2-fake", "ci2/", "")
	ci := accessorOf(t, c, "ci/")
	mf := &logical.MountFacts{}
	mf.Publish(testNaming(t, "", nil))
	agentAt := func(acc, nsID string) *logical.TokenEntry {
		return &logical.TokenEntry{ID: "w", PrincipalID: "ops", MountAccessor: acc, NamespaceID: nsID,
			Admission: &logical.Admission{MountAccessor: acc, AliasName: "ops", Mount: mf}}
	}
	agent := agentAt(ci, namespace.RootNamespaceID)
	cfgReq := func(ctx context.Context, te *logical.TokenEntry, op logical.Operation, data map[string]any) *logical.Response {
		return tokenRequest(t, c, ctx, te, op, "identity/config", data)
	}
	path := func() string {
		return cfgReq(ctx, rootEntry, logical.ReadOperation, nil).Data["auto_auth_path"].(string)
	}
	require.Equal(t, http.StatusOK, cfgReq(ctx, rootEntry, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"}).StatusCode)

	const reason = "(they are admitted through auto_auth_path auth/ci/, which it no longer names)"
	for name, tc := range map[string]struct {
		op   logical.Operation
		data map[string]any
		what string
	}{
		"another mount": {logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci2/"}, "this config"},
		"none":          {logical.UpdateOperation, map[string]any{"auto_auth_path": ""}, "this config"},
		"a reset":       {logical.DeleteOperation, map[string]any{}, "the defaults"},
	} {
		resp := cfgReq(ctx, agent, tc.op, tc.data)
		assert.Equal(t, http.StatusConflict, resp.StatusCode, name)
		require.Error(t, resp.Err, name)
		assert.Equal(t, tc.what+" would refuse the writer's own requests "+reason+"; pass force=true to write it anyway", resp.Err.Error(), name)
		assert.Equal(t, "auth/ci/", path(), "%s: nothing written", name)

		tc.data["force"] = true
		resp = cfgReq(ctx, agent, tc.op, tc.data)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %v", name, resp.Err)
		assert.Contains(t, respWarnings(resp), "forced: "+tc.what+" refuses the writer's own requests "+reason, name)
		require.Equal(t, http.StatusOK, cfgReq(ctx, rootEntry, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"}).StatusCode)
	}

	resp := cfgReq(ctx, agent, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/", "unknown_aliases": "observe"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "the same mount: %v", resp.Err)
	assert.Empty(t, respWarnings(resp))

	for name, te := range map[string]*logical.TokenEntry{
		"an agent of another mount": agentAt(accessorOf(t, c, "jwt/"), namespace.RootNamespaceID),
		"a person":                  {ID: "p", PrincipalID: "ada", MountAccessor: accessorOf(t, c, "humans/"), NamespaceID: namespace.RootNamespaceID},
		"the root token":            rootEntry,
	} {
		resp := cfgReq(ctx, te, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci2/"})
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %v", name, resp.Err)
		assert.Empty(t, respWarnings(resp), name)
		require.Equal(t, http.StatusOK, cfgReq(ctx, rootEntry, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"}).StatusCode)
	}

	// A parent's writer clearing a child's auto_auth_path is judged by the
	// parent's config, where it is admitted elsewhere.
	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, c.namespaceStore.SetNamespace(ctx, child))
	cctx := namespace.ContextWithNamespace(rootCtx(), child)
	mountRawCredentialBackend(t, c, cctx, "ci-fake", "ci/", "")
	require.Equal(t, http.StatusOK, cfgReq(cctx, rootEntry, logical.UpdateOperation, map[string]any{"auto_auth_path": "auth/ci/"}).StatusCode)
	resp = cfgReq(cctx, agent, logical.DeleteOperation, map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Empty(t, respWarnings(resp))
}

// Under deny, an exempt mount's unclaimed caller still meets the role row: the
// exemption is from the identity verdict, never from the role.
func TestIdentityResolution_RoleRowOnExemptMount(t *testing.T) {
	e := newIdentityEnv(t)
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny, ExemptMounts: []string{grantAccessor}})
	req, _, te, err := e.check("deploy")
	requireGranted(t, req, te, err, "deploy")
	req, _, _, err = e.check("other")
	requireDenied(t, req, err, logical.RoleDeniedNotAssumable)
}

// Resolution reads only the published index: thousands of unknown identities
// write nothing and never take the store's lock.
func TestIdentityResolution_NoStorageWrite(t *testing.T) {
	e := newIdentityEnv(t)
	e.setConfig(&identityConfig{UnknownAliases: unknownAliasesDeny})
	spy := &spyStorage{Storage: e.c.identityStore.storage}
	e.c.identityStore.storage = spy
	e.c.identityStore.mu.Lock() // held: a resolution that took it would deadlock the test
	defer e.c.identityStore.mu.Unlock()
	now := time.Now()
	for i := range 10000 {
		adm := e.admission(grantMount)
		adm.MountAccessor, adm.AliasName = grantAccessor, "unknown-"+strconv.Itoa(i)
		te := &logical.TokenEntry{ID: "t", MountAccessor: grantAccessor, NamespaceID: namespace.RootNamespaceID, Admission: adm}
		req := &logical.Request{Transparent: true, RequestedRole: "deploy"}
		e.c.resolveRoleGrant(req, te, namespace.RootNamespace, now)
		require.Equal(t, logical.RoleDeniedIdentityUnclaimed, req.RoleGrant().DeniedReason)
	}
	assert.Empty(t, spy.puts)
}
