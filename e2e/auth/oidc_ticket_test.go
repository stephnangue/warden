//go:build e2e

package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/audit"
	h "github.com/stephnangue/warden/e2e/helpers"
	"github.com/stephnangue/warden/internal/playground"
)

// People of the identity provider: Ada and Carol hold the operator app role,
// Bob holds none, and Big is in 200 groups, too many to fit in a session.
const (
	personAda   = "ada@e2e.example"
	personBob   = "bob@e2e.example"
	personBig   = "big@e2e.example"
	personCarol = "carol@e2e.example"
)

func oidcPeople() map[string]map[string]any {
	groups := make([]any, 200)
	for i := range groups {
		groups[i] = fmt.Sprintf("%08d-0000-0000-0000-000000000000", i)
	}
	return map[string]map[string]any{
		personAda:   {"roles": []any{"Warden.Operator"}},
		personBob:   {"roles": []any{}},
		personBig:   {"roles": []any{"Warden.Operator"}, "groups": groups},
		personCarol: {"roles": []any{"Warden.Operator"}},
	}
}

// operators is the rule granting a role to the people holding the operator
// app role.
var operators = h.Rule{"kind": {"human"}, "roles": {"Warden.Operator"}}

// humanEnv is an oidc mount at a fresh path against a fresh identity
// provider, with a role its operators are granted: a policy listing
// providers, in the root namespace and in a child namespace.
type humanEnv struct {
	port  int
	idp   *h.HumanIdP
	mount string // e.g. "oidc-e2e-1a2b3c4d"
	role  string
	child string // a child namespace
}

func newHumanEnv(t *testing.T, idpOpts ...func(*playground.AuthServerConfig)) *humanEnv {
	t.Helper()
	port := h.GetLeaderPort(t)
	e := &humanEnv{
		port:  port,
		idp:   h.StartHumanIdP(t, oidcPeople(), idpOpts...),
		mount: h.UniqueMount("oidc-e2e"),
		role:  h.UniqueMount("e2e-human-operator"),
		child: h.UniqueMount("e2e-oidc-child"),
	}
	h.EnableAuth(t, port, "", e.mount, "oidc", h.OIDCMountConfig(e.idp, nil))
	e.grant(t, e.role, fmt.Sprintf("path \"sys/providers\" {\n  capabilities = [\"list\"]\n}\n"+
		"path \"%s/sys/providers\" {\n  capabilities = [\"list\"]\n}\n", e.child), h.Role{
		Description: "Operators signed in through the e2e identity provider",
	})
	return e
}

// grant writes role with a policy of rules (none when empty) on top of r, and
// grants it to the mount's operators, until the test ends.
func (e *humanEnv) grant(t *testing.T, role, rules string, r h.Role) {
	t.Helper()
	if rules != "" {
		policy := role + "-policy"
		h.MustNS(t, e.port, "", "POST", "sys/policies/cbp/"+policy, h.JSON(t, map[string]any{"policy": rules}))
		t.Cleanup(func() { h.NSRequestBestEffort(e.port, "", "DELETE", "sys/policies/cbp/"+policy) })
		r.Policies = append(r.Policies, policy)
	}
	h.GrantRole(t, e.port, e.mount, role, r, operators)
	t.Cleanup(func() { h.RevokeRoleBestEffort(e.port, e.mount, role) })
}

func (e *humanEnv) login(t *testing.T, home, person string, args ...string) h.LoginRun {
	t.Helper()
	return h.OIDCLogin(t, e.port, home, person, nil, nil, append([]string{"-path=" + e.mount}, args...)...)
}

// asRole selects role on a request.
func asRole(role string) map[string]string { return map[string]string{"X-Warden-Role": role} }

// A person signs in with warden login, gets the role their identity
// provider's app role grants, and every node serves their commands under it.
// The session lives in the ticket alone: nothing reaches the token store.
func TestOIDCLogin_EndToEnd(t *testing.T) {
	e := newHumanEnv(t)
	home := t.TempDir()

	run := e.login(t, home, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, fmt.Sprintf("Using role %q", e.role))
	ticket := h.SessionTicket(t, home)

	// The session is the credential of warden commands against the node it
	// was signed in at (sessions are kept per Warden address)...
	_, stderr, err := h.SessionCLI(t, e.port, home, nil, "list", "sys/providers")
	require.NoError(t, err, stderr)
	// warden whoami says who the session is: a human's ticket, bound to the
	// session's key, granted the role it signed in with.
	out, stderr, err := h.SessionCLI(t, e.port, home, nil, "whoami", "-o", "json")
	require.NoError(t, err, stderr)
	var self map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &self), out)
	assert.Equal(t, "ticket", self["credential"])
	assert.Equal(t, "human", self["kind"])
	assert.Equal(t, true, self["key_bound"])
	assert.Equal(t, map[string]any{"name": e.role, "granted": true}, self["role"])
	// ...and its ticket is accepted through each standby, which forwards it.
	for _, port := range []int{8500, 8510, 8520} {
		status, body := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", port, ticket, asRole(e.role))
		assert.Equal(t, http.StatusOK, status, "node %d: %s", port, body)
	}
	// The role is chosen per request, on X-Warden-Role or on ?role=.
	status, body := h.TicketRequest(t, "GET", "sys/providers?warden-list=true&role="+e.role, e.port, ticket, nil)
	assert.Equal(t, http.StatusOK, status, "?role=: %s", body)

	// Discovery with the ticket names the role. The ticket is bound to the
	// session's key, so as a bearer token it is refused.
	status, body = h.TicketRequest(t, "GET", "sys/introspect/roles", e.port, ticket, nil)
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Contains(t, string(body), e.role)
	status, body, respHeaders := h.DoRequestWithResponseHeaders(t, "GET", h.NodeURL(e.port)+"/v1/sys/introspect/roles",
		map[string]string{"Authorization": "Bearer " + ticket}, "")
	assert.Equal(t, http.StatusUnauthorized, status, string(body))
	assert.Contains(t, respHeaders["Www-Authenticate"], `DPoP error="invalid_token", algs="ES256"`)

	// The role is granted by a group pinning the mount: core completed the
	// admission with its mount, accessor and alias. The requests above
	// decoded the ticket once and then hit the cache; TestOIDCLogin_Failover
	// decodes it on a node that never saw it.
	status, body = h.TicketRequest(t, "GET", "sys/providers?warden-list=true", e.port, ticket, asRole(e.role))
	require.Equal(t, http.StatusOK, status, string(body))
	// The audit device writes asynchronously: wait for this run's entry.
	var last *audit.LogEntry
	require.Eventually(t, func() bool {
		for _, entry := range h.ReadAuditEntries(t, h.NodeNumberForPort(e.port), e.role) {
			if entry.Type == "request" && entry.Auth != nil && entry.Auth.TokenType == "ticket_token" {
				last = &entry
			}
		}
		return last != nil
	}, 6*time.Second, 200*time.Millisecond, "no audit entry of a ticket request under %s", e.role)
	assert.Equal(t, "ticket_token", last.Auth.TokenType)
	assert.Equal(t, "human", last.Auth.EntityKind)
	assert.Equal(t, personAda, last.Auth.PrincipalID)
	assert.NotEmpty(t, last.Auth.MountAccessor)
	assert.NotZero(t, last.Auth.AuthTime)
	assert.Equal(t, "group:"+h.GrantGroup(e.mount, e.role), last.Auth.RoleGrantedBy)
	assert.False(t, h.GrepNodeLog(t, h.NodeNumberForPort(e.port), ticket[4:40]), "the ticket never reaches a log")

	// No ticket is stored: tokens are kept under core/token/id/ by ID, and a
	// ticket's ID starts with wdt_.
	for _, key := range h.OpenClusterStorage(t).List(t, "core/token/id/") {
		assert.False(t, strings.HasPrefix(key, "wdt_"), "ticket %s is in the token store's storage", key)
	}

	// Signing in again keeps the session.
	run = e.login(t, home, personAda)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, "Already signed in")
	assert.Equal(t, ticket, h.SessionTicket(t, home))
}

// An identity provider that signs a person in with no page, as dev mode's
// will: warden login signs in from the CLI itself, with no browser and no URL
// printed, and the session works as any other. The provider signs in its
// default person, since a silent sign-in names nobody.
func TestOIDCLogin_Silent(t *testing.T) {
	e := newHumanEnv(t, func(c *playground.AuthServerConfig) {
		c.Silent = true
		c.People[playground.DefaultPerson] = map[string]any{"roles": []any{"Warden.Operator"}}
	})
	home := t.TempDir()

	run := e.login(t, home, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, "with no browser")
	assert.NotContains(t, run.Stderr, "/authorize?", "no URL printed, no browser opened")
	assert.Contains(t, run.Stderr, fmt.Sprintf("Using role %q", e.role))

	_, stderr, err := h.SessionCLI(t, e.port, home, nil, "list", "sys/providers")
	require.NoError(t, err, stderr)
}

// warden role use switches the role the session's commands run under, with
// no new login.
func TestOIDCLogin_RoleUse(t *testing.T) {
	e := newHumanEnv(t)
	auditor := h.UniqueMount("e2e-human-auditor")
	e.grant(t, auditor, "path \"sys/policies/cbp\" {\n  capabilities = [\"list\"]\n}\n", h.Role{})
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)

	_, _, err := h.SessionCLI(t, e.port, home, nil, "list", "sys/policies/cbp")
	require.Error(t, err, "the operator role does not list policies")

	_, stderr, err := h.SessionCLI(t, e.port, home, nil, "role", "use", auditor)
	require.NoError(t, err, stderr)
	assert.Contains(t, stderr, fmt.Sprintf("Using role %q", auditor))
	_, stderr, err = h.SessionCLI(t, e.port, home, nil, "list", "sys/policies/cbp")
	require.NoError(t, err, stderr)
	_, _, err = h.SessionCLI(t, e.port, home, nil, "list", "sys/providers")
	assert.Error(t, err, "the auditor role does not list providers")
	assert.Equal(t, ticket, h.SessionTicket(t, home), "the role is the session's, not the ticket's")
}

// A session's ticket drives a provider's gateway on a role/<r>/ path, and the
// MCP discovery server lists the roles the session can assume.
func TestOIDCLogin_GatewayAndDiscovery(t *testing.T) {
	e := newHumanEnv(t)
	reader := h.UniqueMount("e2e-human-reader")
	e.grant(t, reader, "", h.Role{
		Policies:     []string{"vault-gateway-access"},
		CredSpec:     "vault-token-reader",
		ProviderPath: "vault",
		Description:  "read app secrets through Vault",
	})
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)

	// A bound ticket selects its role on a gateway with X-Warden-Role, which
	// its proof signs.
	status, body := h.TicketRequest(t, "GET", "vault/role/"+reader+"/gateway/v1/secret/data/e2e/app-config", e.port, ticket, asRole(reader))
	require.Equal(t, http.StatusOK, status, string(body))

	roles := map[string]h.TicketRole{}
	for _, r := range h.TicketListRoles(t, e.port, ticket) {
		roles[r.Name] = r
	}
	require.Contains(t, roles, e.role)
	require.Contains(t, roles, reader)
	assert.Equal(t, "vault", roles[reader].Provider)
	assert.Equal(t, "/v1/vault/role/"+reader+"/gateway/", roles[reader].URL)
}

// A person no group grants a role is signed in and can assume nothing.
func TestOIDCLogin_NoRoleGranted(t *testing.T) {
	e := newHumanEnv(t)
	home := t.TempDir()
	run := e.login(t, home, personBob)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, "no group grants you a role")

	_, stderr, err := h.SessionCLI(t, e.port, home, map[string]string{"WARDEN_ROLE": e.role}, "list", "sys/providers")
	assert.Error(t, err)
	assert.Contains(t, stderr, "is not assumable")
	assert.Contains(t, stderr, "no group grants it to this caller")
}

// A session survives a leader change, and a login started before one
// finishes after it: the pending login travels sealed in the state.
func TestOIDCLogin_Failover(t *testing.T) {
	e := newHumanEnv(t)
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)

	ticket := h.SessionTicket(t, home)
	h.StepDown(t, e.port)
	newLeader := h.WaitForLeader(t, 30, time.Second)
	status, body := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", newLeader, ticket, asRole(e.role))
	require.Equal(t, http.StatusOK, status, "the new leader decodes the ticket: %s", body)
	// The node signed in at, now a standby, forwards the session's commands.
	_, stderr, err := h.SessionCLI(t, e.port, home, nil, "list", "sys/providers")
	require.NoError(t, err, stderr)

	// Start a login, fail over before the browser comes back, finish it.
	home2 := t.TempDir()
	run := h.OIDCLogin(t, newLeader, home2, personAda, nil, func() error {
		_, err := h.FailOver(newLeader)
		return err
	}, "-path="+e.mount, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	h.SessionTicket(t, home2)
	h.AssertClusterHealthy(t)
}

// standbyOf returns a node other than the one at port.
func standbyOf(port int) int {
	for _, p := range h.NodePorts {
		if p != port {
			return p
		}
	}
	return port
}

// assertProofRefused asserts a 401 carrying the DPoP challenge.
func assertProofRefused(t *testing.T, what string, status int, body []byte, headers map[string][]string) {
	t.Helper()
	assert.Equal(t, http.StatusUnauthorized, status, "%s: %s", what, body)
	assert.Contains(t, headers["Www-Authenticate"], `DPoP error="invalid_dpop_proof", algs="ES256"`, what)
}

// A bound ticket's proof is checked on every request, keeping no record of
// proofs: an identical replay inside the window is accepted, and shows in the
// audit log as a repeated proof_id; a stale proof, and a replay that changes
// the role, the query or the body, are refused.
func TestOIDCLogin_DPoPReplay(t *testing.T) {
	e := newHumanEnv(t)
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)
	list := h.NodeURL(e.port) + "/v1/sys/providers?warden-list=true"

	signed := h.SignedTicketHeaders(t, ticket, "GET", list, asRole(e.role), "", time.Now())
	for range 2 {
		status, body := h.DoRequest(t, "GET", list, signed, "")
		require.Equal(t, http.StatusOK, status, string(body))
	}
	pid := h.ProofID(t, signed["DPoP"])
	require.Eventually(t, func() bool {
		n := 0
		for _, entry := range h.ReadAuditEntries(t, h.NodeNumberForPort(e.port), pid) {
			if entry.Type == "request" && entry.Auth != nil && entry.Auth.ProofID == pid {
				n++
			}
		}
		return n == 2
	}, 10*time.Second, 200*time.Millisecond, "the replay shows as a repeated proof_id")

	stale := h.SignedTicketHeaders(t, ticket, "GET", list, asRole(e.role), "", time.Now().Add(-45*time.Second))
	status, body, headers := h.DoRequestWithResponseHeaders(t, "GET", list, stale, "")
	assertProofRefused(t, "a stale proof", status, body, headers)

	otherRole := map[string]string{}
	for k, v := range signed {
		otherRole[k] = v
	}
	otherRole["X-Warden-Role"] = "warden-viewer"
	status, body, headers = h.DoRequestWithResponseHeaders(t, "GET", list, otherRole, "")
	assertProofRefused(t, "a replay with another role header", status, body, headers)

	byQuery := h.SignedTicketHeaders(t, ticket, "GET", list+"&role="+e.role, nil, "", time.Now())
	status, body, headers = h.DoRequestWithResponseHeaders(t, "GET", list+"&role=warden-viewer", byQuery, "")
	assertProofRefused(t, "a replay with another role in the query", status, body, headers)

	write := h.NodeURL(e.port) + "/v1/sys/policies/cbp/" + h.UniqueMount("e2e-dpop-denied")
	posted := h.SignedTicketHeaders(t, ticket, "POST", write, asRole(e.role), `{"policy":"a"}`, time.Now())
	status, body, _ = h.DoRequestWithResponseHeaders(t, "POST", write, posted, `{"policy":"a"}`)
	assert.Equal(t, http.StatusForbidden, status, "admitted, then denied by policy: %s", body)
	status, body, headers = h.DoRequestWithResponseHeaders(t, "POST", write, posted, `{"policy":"b"}`)
	assertProofRefused(t, "a replay with another body", status, body, headers)
}

// Every check holds on any node: a standby forwards the request as the client
// sent it, so the active node checks the proof over the same path, query and
// body, including a path the X-Warden-Provider header has core rewrite.
func TestOIDCLogin_DPoPThroughStandby(t *testing.T) {
	e := newHumanEnv(t)
	reader := h.UniqueMount("e2e-human-reader")
	e.grant(t, reader, "", h.Role{
		Policies:     []string{"vault-gateway-access"},
		CredSpec:     "vault-token-reader",
		ProviderPath: "vault",
	})
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)
	standby := standbyOf(e.port)

	write := h.NodeURL(standby) + "/v1/sys/policies/cbp/" + h.UniqueMount("e2e-dpop-denied") + "?x=1"
	posted := h.SignedTicketHeaders(t, ticket, "POST", write, asRole(e.role), `{"policy":"a"}`, time.Now())
	status, body, _ := h.DoRequestWithResponseHeaders(t, "POST", write, posted, `{"policy":"a"}`)
	assert.Equal(t, http.StatusForbidden, status, "the active node checked the proof, then policy denied: %s", body)
	status, body, headers := h.DoRequestWithResponseHeaders(t, "POST", write, posted, `{"policy":"b"}`)
	assertProofRefused(t, "another body through a standby", status, body, headers)

	for _, port := range []int{e.port, standby} {
		status, body := h.TicketRequest(t, "GET", "v1/secret/data/e2e/app-config", port, ticket,
			map[string]string{"X-Warden-Provider": "vault", "X-Warden-Role": reader})
		assert.Equal(t, http.StatusOK, status, "X-Warden-Provider on node %d: %s", port, body)
	}
}

// A mount with dpop_enabled=false issues bearer tickets, which any client can
// present. The setting decides only the tickets issued after it changes:
// turning it on leaves a bearer ticket working as one, and turning it off
// (which warns so) leaves a bound ticket requiring its proof.
func TestOIDCLogin_DPoPDisabled(t *testing.T) {
	e := newHumanEnv(t)
	bearerMount := h.UniqueMount("oidc-e2e-bearer")
	h.EnableAuth(t, e.port, "", bearerMount, "oidc", h.OIDCMountConfig(e.idp, map[string]any{"dpop_enabled": false}))
	role := h.UniqueMount("e2e-human-bearer")
	h.GrantRole(t, e.port, bearerMount, role, h.Role{Policies: []string{e.role + "-policy"}}, operators)
	t.Cleanup(func() { h.RevokeRoleBestEffort(e.port, bearerMount, role) })
	introspect := h.NodeURL(e.port) + "/v1/sys/introspect/roles"

	home := t.TempDir()
	require.NoError(t, h.OIDCLogin(t, e.port, home, personAda, nil, nil, "-path="+bearerMount, "-role="+role).Err)
	bearer := h.SessionTicket(t, home)
	status, body := h.DoRequest(t, "GET", introspect, map[string]string{"Authorization": "Bearer " + bearer}, "")
	require.Equal(t, http.StatusOK, status, "a bearer ticket as a bearer token: %s", body)
	assert.Contains(t, string(body), role)

	h.MustNS(t, e.port, "", "PUT", h.AuthMountPath(bearerMount)+"config", `{"dpop_enabled":true}`)
	status, body = h.DoRequest(t, "GET", introspect, map[string]string{"Authorization": "Bearer " + bearer}, "")
	assert.Equal(t, http.StatusOK, status, "turning binding on leaves an issued bearer ticket as it was: %s", body)

	home2 := t.TempDir()
	require.NoError(t, e.login(t, home2, personAda, "-role="+e.role).Err)
	bound := h.SessionTicket(t, home2)
	resp := h.MustNS(t, e.port, "", "PUT", h.AuthMountPath(e.mount)+"config", `{"dpop_enabled":false}`)
	assert.Contains(t, string(resp), "already issued stay bound")
	status, body, headers := h.DoRequestWithResponseHeaders(t, "GET", introspect, map[string]string{"Authorization": "Bearer " + bound}, "")
	assert.Equal(t, http.StatusUnauthorized, status, "a bound ticket stays bound: %s", body)
	assert.Contains(t, headers["Www-Authenticate"], `DPoP error="invalid_token", algs="ES256"`)
	status, body = h.TicketRequest(t, "GET", "sys/introspect/roles", e.port, bound, nil)
	assert.Equal(t, http.StatusOK, status, "with its proof: %s", body)
}

// A key_proof_only role is granted to a bound ticket whose proof was checked,
// on every node, and is on its menu. A bearer ticket proves nothing: from the
// next request after the flag is set it is refused the role and no longer
// finds it.
func TestOIDCLogin_KeyProofOnly(t *testing.T) {
	e := newHumanEnv(t)
	gateway := func(role string) string { return "vault/role/" + role + "/gateway/v1/secret/data/e2e/app-config" }
	listed := func(ticket, role string) bool {
		return slices.ContainsFunc(h.TicketListRoles(t, e.port, ticket), func(r h.TicketRole) bool { return r.Name == role })
	}
	access := h.Role{Policies: []string{"vault-gateway-access"}, CredSpec: "vault-token-reader", ProviderPath: "vault"}

	proven := h.UniqueMount("e2e-human-proven")
	flagged := access
	flagged.KeyProofOnly = true
	e.grant(t, proven, "", flagged)
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	bound := h.SessionTicket(t, home)
	for _, port := range []int{e.port, standbyOf(e.port)} {
		status, body := h.TicketRequest(t, "GET", gateway(proven), port, bound, asRole(proven))
		assert.Equal(t, http.StatusOK, status, "node %d: %s", port, body)
	}
	assert.True(t, listed(bound, proven), "a bound ticket finds the role")

	bearerMount := h.UniqueMount("oidc-e2e-bearer")
	h.EnableAuth(t, e.port, "", bearerMount, "oidc", h.OIDCMountConfig(e.idp, map[string]any{"dpop_enabled": false}))
	role := h.UniqueMount("e2e-human-bearer")
	h.GrantRole(t, e.port, bearerMount, role, access, operators)
	t.Cleanup(func() { h.RevokeRoleBestEffort(e.port, bearerMount, role) })
	home2 := t.TempDir()
	require.NoError(t, h.OIDCLogin(t, e.port, home2, personAda, nil, nil, "-path="+bearerMount, "-role="+role).Err)
	bearer := h.SessionTicket(t, home2)
	status, body := h.TicketRequest(t, "GET", gateway(role), e.port, bearer, asRole(role))
	require.Equal(t, http.StatusOK, status, "before the flag: %s", body)
	assert.True(t, listed(bearer, role), "before the flag")

	h.MustNS(t, e.port, "", "PUT", "sys/roles/"+role, `{"key_proof_only":true}`)
	status, body = h.TicketRequest(t, "GET", gateway(role), e.port, bearer, asRole(role))
	assert.Equal(t, http.StatusForbidden, status, "with the flag: %s", body)
	assert.Contains(t, h.ErrorText(body), "requires proof of key possession")
	assert.False(t, listed(bearer, role), "a bearer ticket no longer finds the role")
}

// Disabling the mount ends every session it issued, even once it is enabled
// again; warden login then notices and signs in anew.
func TestOIDCLogin_MountDisableEndsSessions(t *testing.T) {
	e := newHumanEnv(t)
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)

	// No identity can be claimed on a mount people sign in at, so no claim
	// holds the mount and it is disabled without force.
	status, body := h.APIRequest(t, "POST", "sys/identity/entity/"+h.UniqueMount("e2e-human-claim"), e.port,
		h.JSON(t, map[string]any{"aliases": []map[string]string{{"mount": "auth/" + e.mount + "/", "name": personAda}}}))
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), "admits human entities")
	path := "sys/auth/" + e.mount
	h.MustNS(t, e.port, "", "DELETE", path, "")
	status, _ = h.TicketRequest(t, "GET", "sys/introspect/roles", e.port, ticket, nil)
	assert.Equal(t, http.StatusUnauthorized, status, "disabled mount")

	h.MustNS(t, e.port, "", "POST", path, `{"type":"oidc"}`)
	h.MustNS(t, e.port, "", "PUT", "auth/"+e.mount+"/config", h.JSON(t, h.OIDCMountConfig(e.idp, nil)))
	status, _ = h.TicketRequest(t, "GET", "sys/introspect/roles", e.port, ticket, nil)
	assert.Equal(t, http.StatusUnauthorized, status, "a mount enabled again is a new accessor")

	run := e.login(t, home, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, "no longer accepted; signing in again")
	assert.NotEqual(t, ticket, h.SessionTicket(t, home))
}

// Deleting a namespace ends the sessions its mounts issued, even once a
// namespace of the same name exists again.
func TestOIDCLogin_NamespaceDeletionEndsSessions(t *testing.T) {
	port := h.GetLeaderPort(t)
	ns := h.UniqueMount("e2e-oidc-ns")
	h.MustNS(t, port, "", "POST", "sys/namespaces/"+ns, "")
	t.Cleanup(func() { h.NSRequestBestEffort(port, "", "DELETE", "sys/namespaces/"+ns) })
	mount, role := h.UniqueMount("oidc-e2e"), h.UniqueMount("e2e-ns-human")
	h.EnableAuth(t, port, ns, mount, "oidc", h.OIDCMountConfig(h.StartHumanIdP(t, oidcPeople()), nil))
	h.GrantRoleInNS(t, port, ns, mount, role, h.Role{}, operators)

	home := t.TempDir()
	run := h.OIDCLogin(t, port, home, personAda, map[string]string{"WARDEN_NAMESPACE": ns}, nil, "-path="+mount, "-role="+role)
	require.NoError(t, run.Err, run.Stderr)
	ticket := h.SessionTicket(t, home)
	inNS := map[string]string{"X-Warden-Namespace": ns}
	status, body := h.TicketRequest(t, "GET", "sys/introspect/roles", port, ticket, inNS)
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Contains(t, string(body), role)

	h.MustNS(t, port, "", "DELETE", "sys/namespaces/"+ns, "")
	require.Eventually(t, func() bool {
		status, _ := h.APIRequest(t, "POST", "sys/namespaces/"+ns, port, "")
		return status == http.StatusCreated
	}, 30*time.Second, time.Second, "namespace %s created again", ns)
	status, _ = h.TicketRequest(t, "GET", "sys/introspect/roles", port, ticket, inNS)
	assert.Equal(t, http.StatusUnauthorized, status)
}

// A session ends at its session_ttl.
func TestOIDCLogin_SessionExpires(t *testing.T) {
	e := newHumanEnv(t)
	h.MustNS(t, e.port, "", "PUT", "auth/"+e.mount+"/config", `{"session_ttl":"6s"}`)
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)
	ticket := h.SessionTicket(t, home)

	status, _ := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", e.port, ticket, asRole(e.role))
	require.Equal(t, http.StatusOK, status)
	require.Eventually(t, func() bool {
		status, _ := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", e.port, ticket, asRole(e.role))
		return status == http.StatusForbidden
	}, 15*time.Second, 250*time.Millisecond, "the ticket is refused once expired")
	_, stderr, _ := h.SessionCLI(t, e.port, home, nil, "list", "sys/providers")
	assert.Contains(t, stderr, "session expired; run warden login")
}

// A parent namespace's session serves its child namespace, under the
// parent's role, whose policy names the child's path.
func TestOIDCLogin_ChildNamespace(t *testing.T) {
	e := newHumanEnv(t)
	h.APIRequest(t, "POST", "sys/namespaces/"+e.child, e.port, "")
	t.Cleanup(func() { h.CleanupNamespaces(t, e.port, e.child) })
	home := t.TempDir()
	require.NoError(t, e.login(t, home, personAda, "-role="+e.role).Err)

	_, stderr, err := h.SessionCLI(t, e.port, home, map[string]string{"WARDEN_NAMESPACE": e.child}, "list", "sys/providers")
	require.NoError(t, err, stderr)
	assert.Contains(t, stderr, "using session from namespace root")
}

func TestOIDCLogin_Refusals(t *testing.T) {
	e := newHumanEnv(t)

	t.Run("a session too large for a ticket is refused at login", func(t *testing.T) {
		run := e.login(t, t.TempDir(), personBig)
		require.Error(t, run.Err)
		assert.Contains(t, run.Stderr, "limit 8000")
	})

	t.Run("an oversized or forged ticket", func(t *testing.T) {
		raw := make([]byte, 96)
		_, _ = rand.Read(raw)
		gateway := "vault/role/e2e-reader/gateway/v1/secret/data/e2e/app-config"
		for name, bad := range map[string]string{
			"oversized": "wdt." + strings.Repeat("A", 9*1024),
			"forged":    "wdt." + base64.RawURLEncoding.EncodeToString(raw),
		} {
			status, _ := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", e.port, bad, asRole(e.role))
			assert.Equal(t, http.StatusForbidden, status, "%s on a sys path", name)
			status, _ = h.TicketRequest(t, "GET", gateway, e.port, bad, nil)
			assert.Equal(t, http.StatusUnauthorized, status, "%s on a gateway", name)
			status, _ = h.TicketRequest(t, "GET", "sys/introspect/roles", e.port, bad, nil)
			assert.Equal(t, http.StatusUnauthorized, status, "%s on discovery", name)
		}
	})

	t.Run("a login offering no key on a binding mount", func(t *testing.T) {
		binding := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		status, body := h.DoRequest(t, "POST", fmt.Sprintf("%s/v1/auth/%s/auth_url", h.NodeURL(e.port), e.mount), nil,
			h.JSON(t, map[string]any{"redirect_uri": "http://localhost:8251/oidc/callback", "login_binding": binding}))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, string(body), "dpop_enabled")
	})

	t.Run("a callback without the login proof", func(t *testing.T) {
		binding := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		status, body := h.DoRequest(t, "POST", fmt.Sprintf("%s/v1/auth/%s/auth_url", h.NodeURL(e.port), e.mount), nil,
			h.JSON(t, map[string]any{"redirect_uri": "http://localhost:8251/oidc/callback", "login_binding": binding,
				"dpop_jkt": binding}))
		require.Equal(t, http.StatusOK, status, string(body))
		state := h.JSONString(t, body, "data.state")
		status, body = h.DoRequest(t, "POST", fmt.Sprintf("%s/v1/auth/%s/callback", h.NodeURL(e.port), e.mount), nil,
			h.JSON(t, map[string]any{"state": state, "code": "anything"}))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, string(body), "login_proof does not match")
	})
}

// mfaACRs are the authentication context classes people reach at the identity
// provider: Ada reaches phishing-resistant MFA (phr) and any MFA (mfa), Carol
// any MFA only, Bob neither. A login that asks for none gets the first.
func mfaACRs(c *playground.AuthServerConfig) {
	c.ACRs = map[string][]string{personAda: {"mfa", "phr"}, personCarol: {"mfa"}}
}

// setMFA writes the mount's mfa_options, with the acr claim published as a
// fact.
func (e *humanEnv) setMFA(t *testing.T, mfa map[string]any) {
	t.Helper()
	h.MustNS(t, e.port, "", "PUT", "auth/"+e.mount+"/config", h.JSON(t, map[string]any{
		"facts":       map[string]any{"roles": "roles", "groups": "groups", "acr": "acr"},
		"mfa_options": mfa,
	}))
}

func roleNames(roles []h.TicketRole) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = r.Name
	}
	return out
}

// mfa_options.require holds every sign-in to a floor, which the login asks the
// identity provider for; a tier above it is granted only through a group whose
// rule names it. reauthenticate_after asks for a new sign-in over an old
// session, and ends the session that long after it.
func TestOIDCLogin_MFAFloorAndTiers(t *testing.T) {
	e := newHumanEnv(t, mfaACRs)
	strong := h.UniqueMount("e2e-human-strong")
	h.GrantRole(t, e.port, e.mount, strong, h.Role{Description: "Operators signed in phishing-resistant"},
		h.Rule{"kind": {"human"}, "roles": {"Warden.Operator"}, "acr": {"phr"}})
	t.Cleanup(func() { h.RevokeRoleBestEffort(e.port, e.mount, strong) })
	e.setMFA(t, map[string]any{"require": map[string]any{"acr": []string{"phr", "mfa"}}})

	run := e.login(t, t.TempDir(), personBob)
	require.Error(t, run.Err, "Bob reaches neither")
	// The CLI prints the error as JSON: the message's quotes are escaped.
	assert.Contains(t, run.Stderr, `does not meet mfa_options.require: fact \"acr\" (claim \"acr\") holds none of: phr, mfa`)
	assert.Contains(t, run.Stderr, "ask an operator what this mount's mfa_options require", "a hint that fits")

	// The login asks for phr first, which Ada reaches: both roles.
	adaHome := t.TempDir()
	run = e.login(t, adaHome, personAda, "-role="+strong)
	require.NoError(t, run.Err, run.Stderr)
	names := roleNames(h.TicketListRoles(t, e.port, h.SessionTicket(t, adaHome)))
	assert.Contains(t, names, e.role)
	assert.Contains(t, names, strong)

	// Carol meets the floor with any MFA, not the tier.
	carolHome := t.TempDir()
	run = e.login(t, carolHome, personCarol)
	require.NoError(t, run.Err, run.Stderr)
	carol := h.SessionTicket(t, carolHome)
	names = roleNames(h.TicketListRoles(t, e.port, carol))
	assert.Contains(t, names, e.role)
	assert.NotContains(t, names, strong)
	status, body := h.TicketRequest(t, "GET", "sys/providers?warden-list=true", e.port, carol, asRole(strong))
	assert.Equal(t, http.StatusForbidden, status, string(body))

	// Over a session two hours old, the login asks for a new sign-in, and the
	// session ends reauthenticate_after past it rather than at session_ttl.
	e.idp.StartSession(personAda, time.Now().Add(-2*time.Hour))
	e.setMFA(t, map[string]any{"require": map[string]any{"acr": []string{"phr", "mfa"}}, "reauthenticate_after": "5m"})
	home := t.TempDir()
	before := time.Now()
	run = e.login(t, home, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.WithinDuration(t, before.Add(5*time.Minute), h.SessionExpiry(t, home), 15*time.Second)
}

// Turning mfa_options on, or tightening them, refuses sessions already issued
// from their next request, through every node and after a failover; warden
// login then signs in anew, and turning them off admits the old sessions
// again.
func TestOIDCLogin_MFAAppliesToLiveSessions(t *testing.T) {
	e := newHumanEnv(t, mfaACRs)
	e.setMFA(t, map[string]any{})
	adaHome, bobHome := t.TempDir(), t.TempDir()
	run := e.login(t, adaHome, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	run = e.login(t, bobHome, personBob)
	require.NoError(t, run.Err, run.Stderr)
	ada, bob := h.SessionTicket(t, adaHome), h.SessionTicket(t, bobHome)
	expect := func(what, ticket string, want int) {
		t.Helper()
		for _, port := range h.NodePorts {
			status, body := h.TicketRequest(t, "GET", "sys/introspect/roles", port, ticket, nil)
			assert.Equal(t, want, status, "%s, node %d: %s", what, port, body)
		}
	}
	expect("Ada", ada, http.StatusOK)
	expect("Bob", bob, http.StatusOK)

	// Ada signed in when nothing was asked: the identity provider gave her
	// mfa. Bob carries no acr.
	e.setMFA(t, map[string]any{"require": map[string]any{"acr": []string{"phr", "mfa"}}})
	expect("Ada under a floor she meets", ada, http.StatusOK)
	expect("Bob under a floor he does not meet", bob, http.StatusUnauthorized)
	e.setMFA(t, map[string]any{"require": map[string]any{"acr": "phr"}})
	expect("Ada under a tightened floor", ada, http.StatusUnauthorized)

	// A facts write that would leave the floor naming nothing is refused.
	status, body := h.APIRequest(t, "PUT", "auth/"+e.mount+"/config", e.port,
		h.JSON(t, map[string]any{"facts": map[string]any{"roles": "roles"}}))
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), `\"acr\" is not a fact this mount publishes`)

	// A new leader, which never saw the ticket, decodes it and refuses it too.
	h.StepDown(t, e.port)
	leader := h.WaitForLeader(t, 30, time.Second)
	status, body = h.TicketRequest(t, "GET", "sys/introspect/roles", leader, ada, nil)
	assert.Equal(t, http.StatusUnauthorized, status, "new leader: %s", body)

	// warden login notices and signs in again, asked for phr now.
	run = e.login(t, adaHome, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.Contains(t, run.Stderr, "no longer accepted; signing in again")
	fresh := h.SessionTicket(t, adaHome)
	assert.NotEqual(t, ada, fresh)
	expect("Ada signed in again", fresh, http.StatusOK)

	e.setMFA(t, map[string]any{})
	expect("Bob once mfa_options are cleared", bob, http.StatusOK)
	h.AssertClusterHealthy(t)
}

// An identity provider that keeps an old sign-in, whatever the login asks, is
// caught at the callback; a sign-in it kept that is recent enough is issued a
// session ending reauthenticate_after past it.
func TestOIDCLogin_MFAKeptSignIn(t *testing.T) {
	e := newHumanEnv(t, func(c *playground.AuthServerConfig) { c.IgnoreReauthentication = true })
	e.setMFA(t, map[string]any{"reauthenticate_after": "1h"})

	e.idp.StartSession(personAda, time.Now().Add(-2*time.Hour))
	run := e.login(t, t.TempDir(), personAda)
	require.Error(t, run.Err)
	assert.Contains(t, run.Stderr, "older than mfa_options.reauthenticate_after (1h0m0s): it kept an earlier sign-in")

	signedIn := time.Now().Add(-10 * time.Minute)
	e.idp.StartSession(personAda, signedIn)
	home := t.TempDir()
	run = e.login(t, home, personAda, "-role="+e.role)
	require.NoError(t, run.Err, run.Stderr)
	assert.WithinDuration(t, signedIn.Add(time.Hour), h.SessionExpiry(t, home), 5*time.Second)
}
