//go:build e2e

// Package bootstrap tests clusters whose config holds a bootstrap block, each
// on a cluster of its own (helpers.BootstrapCluster), so the root-token
// cluster the other suites share is never touched. No test here holds a root
// token: every request is a person's sign-in, a workload's credential, or the
// block itself.
package bootstrap

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// alice is the person the block makes an administrator.
const alice = "alice"

// operatorsBlock declares an oidc mount, operators, signing people in at idp,
// and a group granting alice warden-admin through it.
func operatorsBlock(idp *h.HumanIdP) *h.BootstrapBlock {
	return &h.BootstrapBlock{
		Auths: []h.BootstrapAuth{{Type: "oidc", Path: "operators", Config: h.OIDCMountConfig(idp, nil)}},
		Groups: []h.BootstrapGroup{{Name: "platform-admins", Roles: []string{"warden-admin"},
			Rules: []map[string][]string{{"mount": {"auth/operators/"}, "sub": {alice}}}}},
	}
}

// signIn signs person in through the operators mount of the node at port with
// the real CLI, asking for role, and returns the session's ticket, whose
// requests are signed with its key.
func signIn(t *testing.T, port int, person, role string, args ...string) string {
	t.Helper()
	home := t.TempDir()
	run := h.OIDCLogin(t, port, home, person, nil, nil, append([]string{"-path=operators", "-role=" + role}, args...)...)
	require.NoError(t, run.Err, "warden login:\n%s\n%s", run.Stdout, run.Stderr)
	return h.SessionTicket(t, home)
}

// as makes a request to the node at port presenting ticket under role.
func as(t *testing.T, port int, ticket, role, method, path, body string) (int, []byte) {
	t.Helper()
	return h.DoRequest(t, method, fmt.Sprintf("%s/v1/%s", h.NodeURL(port), path),
		map[string]string{"X-Warden-Token": ticket, "X-Warden-Role": role}, body)
}

// statusObject is one object of sys/bootstrap.
type statusObject struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Error     string   `json:"error"`
	BlockedOn string   `json:"blocked_on"`
	Note      string   `json:"note"`
	Warnings  []string `json:"warnings"`
}

// bootstrapStatus reads sys/bootstrap at port as ticket under role.
func bootstrapStatus(t *testing.T, port int, ticket, role string) (appliedBy string, objects map[string]statusObject) {
	t.Helper()
	status, body := as(t, port, ticket, role, http.MethodGet, "sys/bootstrap", "")
	require.Equal(t, http.StatusOK, status, "%s", body)
	var resp struct {
		Data struct {
			AppliedBy string         `json:"applied_by"`
			Objects   []statusObject `json:"objects"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &resp))
	objects = map[string]statusObject{}
	for _, o := range resp.Data.Objects {
		objects[o.Kind+" "+o.Name] = o
	}
	return resp.Data.AppliedBy, objects
}

// bootstrapWrites counts the bootstrap's own writes in node n's audit log:
// the entries of the token type no caller can present.
func bootstrapWrites(c *h.BootstrapCluster, n int) int {
	return strings.Count(c.Audit(n), `"token_type":"bootstrap"`)
}

// The first boot: three nodes started together on empty storage, one
// initializes, all unseal, and no node mints a root token. The active node
// applies the block: alice signs in with the real CLI and reads every object
// applied, through a standby too. sys/init is refused on every node. The
// owned mount and group refuse API writes, warden-admin's included, and a
// provider delete never reaches the auth mount. Killed, the leader is
// replaced by one whose run finds everything applied and writes nothing.
func TestBootstrapCluster_FirstBoot(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	c := h.NewBootstrapCluster(t, operatorsBlock(idp))
	out, err := c.Validate(1)
	require.NoError(t, err, "-validate-config:\n%s", out)

	c.Start()
	c.WaitUnsealed()
	leader := c.WaitActive()
	inits := 0
	for n := 1; n <= 3; n++ {
		assert.NotContains(t, c.Log(n), "root token generated", "node %d: no root token is minted", n)
		inits += len(c.LogEntries(n, "initialized from the bootstrap block"))
	}
	assert.Equal(t, 1, inits, "one node initialized")
	run := c.WaitLog(c.Node(leader), "bootstrap: run done", 0)
	assert.EqualValues(t, 2, run["applied"], "the mount and the group: %v", run)

	ticket := signIn(t, leader, alice, "warden-admin")
	appliedBy, objects := bootstrapStatus(t, leader, ticket, "warden-admin")
	assert.Equal(t, h.NodeURL(leader), appliedBy)
	for _, k := range []string{"auth operators", "group platform-admins"} {
		assert.Equal(t, "applied", objects[k].Status, "%s: %+v", k, objects[k])
	}
	for n := 1; n <= 3; n++ {
		if port := c.Port(n); port != leader {
			_, standby := bootstrapStatus(t, port, ticket, "warden-admin")
			assert.Equal(t, "applied", standby["auth operators"].Status, "forwarded by node %d", n)
		}
	}

	for n := 1; n <= 3; n++ {
		status, body := h.DoRequest(t, http.MethodPut, h.NodeURL(c.Port(n))+"/v1/sys/init", nil,
			`{"secret_shares": 1, "secret_threshold": 1}`)
		assert.Equal(t, http.StatusBadRequest, status, "node %d", n)
		assert.Contains(t, string(body), "this server initializes itself from its bootstrap block", "node %d", n)
	}

	owned := "is owned by the server's bootstrap block"
	for _, w := range []struct{ method, path, body string }{
		{http.MethodPut, "auth/operators/config", `{"session_ttl": "2h"}`},
		{http.MethodDelete, "sys/identity/group/platform-admins?type=virtual", ""},
		{http.MethodDelete, "sys/auth/operators", ""},
	} {
		status, body := as(t, leader, ticket, "warden-admin", w.method, w.path, w.body)
		assert.Equal(t, http.StatusBadRequest, status, "%s %s: %s", w.method, w.path, body)
		assert.Contains(t, string(body), owned, "%s %s", w.method, w.path)
	}
	status, body := as(t, leader, ticket, "warden-admin", http.MethodDelete, "sys/providers/operators", "")
	assert.Equal(t, http.StatusNotFound, status, "a provider delete never reaches the auth mount: %s", body)

	killed := c.Node(leader)
	require.Positive(t, bootstrapWrites(c, killed), "the first run's writes are audited under the bootstrap's token type")
	c.Kill(killed)
	var others []int
	for n := 1; n <= 3; n++ {
		if n != killed {
			others = append(others, n)
		}
	}
	next := c.Node(c.WaitActive(others...))
	run = c.WaitLog(next, "bootstrap: run done", 0)
	assert.EqualValues(t, 0, run["writes"], "the new leader finds everything applied: %v", run)
	assert.Zero(t, bootstrapWrites(c, next), "and writes nothing")
	c.Start(killed)
	c.WaitUnsealed()
}

// runDone waits for node n's next "bootstrap: run done" line after its first
// after ones.
func runDone(c *h.BootstrapCluster, n, after int) map[string]any {
	return c.WaitLog(n, "bootstrap: run done", after)
}

// runWhere waits for a "bootstrap: run done" line of node n, after its first
// after ones, for which ok holds, and returns it: a retry may come between
// the count and what the test waits for.
func runWhere(t *testing.T, c *h.BootstrapCluster, n, after int, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		es := c.LogEntries(n, "bootstrap: run done")
		for _, e := range es[min(after, len(es)):] {
			if ok(e) {
				return e
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("node %d logged no such run within 90s: %v", n, c.LogEntries(n, "bootstrap: run done"))
	return nil
}

// runs counts node n's "bootstrap: run done" lines so far.
func runs(c *h.BootstrapCluster, n int) int {
	return len(c.LogEntries(n, "bootstrap: run done"))
}

// standbys returns the running nodes but leader.
func standbys(c *h.BootstrapCluster, leader int) []int {
	var out []int
	for n := 1; n <= 3; n++ {
		if n != leader && c.Running(n) {
			out = append(out, n)
		}
	}
	return out
}

// rollOut gives every node block and restarts them one at a time, the
// standbys first, as a rolling update does. It returns the node active at the
// end and that node's first log line starting with msg since the leader's
// restart.
func rollOut(c *h.BootstrapCluster, block *h.BootstrapBlock, msg string) (int, map[string]any) {
	leader := c.Node(c.WaitActive())
	for n := 1; n <= 3; n++ {
		c.SetBlock(n, block)
	}
	for _, n := range standbys(c, leader) {
		c.Restart(n)
		c.WaitUnsealed(n)
	}
	var before [4]int
	for n := 1; n <= 3; n++ {
		before[n] = len(c.LogEntries(n, msg))
	}
	c.Restart(leader)
	c.WaitUnsealed(leader)
	active := c.Node(c.WaitActive())
	return active, c.WaitLog(active, msg, before[active])
}

// Manual init stays for one more release: a cluster whose config holds no
// bootstrap block starts uninitialized, sys/init initializes it and mints a
// root token, the nodes unseal from the stored key, and the token
// administers the cluster.
func TestBootstrapCluster_ManualInit(t *testing.T) {
	c := h.NewBootstrapCluster(t, nil)
	c.Start()
	port := c.Port(1)
	require.Eventually(t, func() bool { return c.Health(1) == http.StatusNotImplemented }, 30*time.Second, 200*time.Millisecond,
		"uninitialized, with no block to initialize from")

	status, body := h.DoRequest(t, http.MethodPut, h.NodeURL(port)+"/v1/sys/init", nil,
		`{"secret_shares": 1, "secret_threshold": 1}`)
	require.Equal(t, http.StatusOK, status, "sys/init: %s", body)
	root := h.JSONString(t, body, "root_token")
	require.True(t, strings.HasPrefix(root, "wds."), "a root token: %.4s...", root)
	assert.Contains(t, string(body), "manual init and the root token it mints are deprecated", "deprecated, and still mints the token")

	c.WaitUnsealed()
	leader := c.WaitActive()
	status, body = h.DoRequest(t, http.MethodGet, h.NodeURL(leader)+"/v1/sys/auth?warden-list=true",
		map[string]string{"X-Warden-Token": root}, "")
	assert.Equal(t, http.StatusOK, status, "the root token administers the cluster: %s", body)
}

// Nodes whose files differ: the node that becomes active applies its own
// file, and the last activation wins. A standby restarted with a block that
// adds a group applies it once it takes over, and says over which run; failing
// back to nodes with the first file removes that group again, with nothing in
// conflict.
func TestBootstrapCluster_DifferentFiles(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	c := h.NewBootstrapCluster(t, operatorsBlock(idp))
	c.Start()
	c.WaitUnsealed()
	first := c.Node(c.WaitActive())
	runDone(c, first, 0)

	second := operatorsBlock(idp)
	second.Groups = append(second.Groups, h.BootstrapGroup{Name: "auditors", Roles: []string{"warden-viewer"},
		Rules: []map[string][]string{{"mount": {"auth/operators/"}, "sub": {"bob"}}}})
	others := standbys(c, first)
	edited, other := others[0], others[1]
	c.SetBlock(edited, second)
	c.Restart(edited)
	c.WaitUnsealed(edited)

	c.Stop(other)
	c.Stop(first)
	require.Equal(t, c.Port(edited), c.WaitActive(edited))
	run := runDone(c, edited, 0)
	assert.EqualValues(t, 3, run["applied"], "%v", run)
	assert.EqualValues(t, 1, run["writes"], "only the added group is written: %v", run)
	applying := c.LogEntries(edited, "bootstrap: applying")
	require.NotEmpty(t, applying)
	assert.Contains(t, applying[len(applying)-1]["message"], "applied by "+h.NodeURL(c.Port(first)))

	ticket := signIn(t, c.Port(edited), alice, "warden-admin")
	appliedBy, objects := bootstrapStatus(t, c.Port(edited), ticket, "warden-admin")
	assert.Equal(t, h.NodeURL(c.Port(edited)), appliedBy)
	assert.Equal(t, "applied", objects["group auditors"].Status, "%+v", objects["group auditors"])

	before := [4]int{}
	for _, n := range []int{first, other} {
		before[n] = runs(c, n)
	}
	c.Start(first, other)
	c.WaitUnsealed(first, other)
	c.Stop(edited)
	back := c.Node(c.WaitActive(first, other))
	run = runDone(c, back, before[back])
	assert.EqualValues(t, 2, run["applied"], "%v", run)
	assert.EqualValues(t, 1, run["removed"], "%v", run)
	assert.EqualValues(t, 0, run["conflict"], "%v", run)
	applying = c.LogEntries(back, "bootstrap: applying")
	assert.Contains(t, applying[len(applying)-1]["message"], "applied by "+h.NodeURL(c.Port(edited)))

	appliedBy, objects = bootstrapStatus(t, c.Port(back), ticket, "warden-admin")
	assert.Equal(t, h.NodeURL(c.Port(back)), appliedBy)
	assert.Equal(t, "removed", objects["group auditors"].Status, "%+v", objects["group auditors"])
	for k, o := range objects {
		assert.NotEqual(t, "conflict", o.Status, "%s: %+v", k, o)
	}
}

// Nodes started before their IdP: the mount's config write can't reach it,
// so the mount is failed and the group blocked on it, and the run is retried
// until the IdP is up, when both are applied with no restart.
func TestBootstrapCluster_LateIdP(t *testing.T) {
	addr := h.FreeLoopbackAddr(t)
	c := h.NewBootstrapCluster(t, operatorsBlock(&h.HumanIdP{URL: "http://" + addr}))
	c.Start()
	c.WaitUnsealed()
	leader := c.Node(c.WaitActive())
	run := runDone(c, leader, 0)
	assert.EqualValues(t, 1, run["failed"], "%v", run)
	assert.EqualValues(t, 1, run["blocked"], "%v", run)
	mount := c.LogEntries(leader, "bootstrap: auth operators")
	require.NotEmpty(t, mount)
	assert.Equal(t, "failed", mount[0]["status"], "%v", mount[0])
	group := c.LogEntries(leader, "bootstrap: group platform-admins")
	require.NotEmpty(t, group)
	assert.Equal(t, "blocked", group[0]["status"], "%v", group[0])
	assert.Equal(t, "auth/operators/", group[0]["blocked_on"], "%v", group[0])

	tried := runs(c, leader)
	idp := h.StartHumanIdPAt(t, addr, map[string]map[string]any{alice: {}})
	require.Equal(t, "http://"+addr, idp.URL)
	runWhere(t, c, leader, tried, func(run map[string]any) bool { return run["applied"] == float64(2) })

	ticket := signIn(t, c.Port(leader), alice, "warden-admin")
	_, objects := bootstrapStatus(t, c.Port(leader), ticket, "warden-admin")
	for _, k := range []string{"auth operators", "group platform-admins"} {
		assert.Equal(t, "applied", objects[k].Status, "%s: %+v", k, objects[k])
	}
}

// Removing a block. A config rolled out with no block over owned objects
// changes nothing: the active node warns, naming them, and they stay owned.
// An empty block takes everything back: the group is removed and the mount
// released, writable from then on. alice keeps her access through a group
// she wrote through the API.
func TestBootstrapCluster_RemoveBlock(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	c := h.NewBootstrapCluster(t, operatorsBlock(idp))
	c.Start()
	c.WaitUnsealed()
	leader := c.WaitActive()
	runDone(c, c.Node(leader), 0)
	ticket := signIn(t, leader, alice, "warden-admin")
	status, body := as(t, leader, ticket, "warden-admin", http.MethodPost, "sys/identity/group/api-admins",
		`{"type": "virtual", "roles": ["warden-admin"], "rules": [{"mount": ["auth/operators/"], "sub": ["alice"]}]}`)
	require.Equal(t, http.StatusCreated, status, "%s", body)

	active, warn := rollOut(c, nil, "bootstrap: 2 objects are owned by a bootstrap block and this server's config has none")
	assert.Contains(t, warn["objects"], "auth mount auth/operators/")
	assert.Contains(t, warn["objects"], `group "platform-admins"`)
	port := c.Port(active)
	status, body = as(t, port, ticket, "warden-admin", http.MethodPut, "auth/operators/config", `{"session_ttl": "2h"}`)
	assert.Equal(t, http.StatusBadRequest, status, "still owned: %s", body)
	assert.Contains(t, string(body), "is owned by the server's bootstrap block")
	status, body = as(t, port, ticket, "warden-admin", http.MethodGet, "sys/identity/group/platform-admins?type=virtual", "")
	require.Equal(t, http.StatusOK, status, "%s", body)
	assert.Contains(t, string(body), `"declarative":true`)

	active, run := rollOut(c, &h.BootstrapBlock{}, "bootstrap: run done")
	assert.EqualValues(t, 2, run["removed"], "the group and the mount: %v", run)
	port = c.Port(active)
	_, objects := bootstrapStatus(t, port, ticket, "warden-admin")
	for k, note := range map[string]string{"group platform-admins": "deleted", "auth operators": "released"} {
		assert.Equal(t, "removed", objects[k].Status, "%s: %+v", k, objects[k])
		assert.Equal(t, note, objects[k].Note, "%s: %+v", k, objects[k])
	}
	status, body = as(t, port, ticket, "warden-admin", http.MethodGet, "sys/identity/group/platform-admins?type=virtual", "")
	assert.Equal(t, http.StatusNotFound, status, "%s", body)
	status, body = as(t, port, ticket, "warden-admin", http.MethodPut, "auth/operators/config", `{"session_ttl": "2h"}`)
	assert.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "released: %s", body)
	status, body = as(t, port, ticket, "warden-admin", http.MethodGet, "sys/auth/operators", "")
	require.Equal(t, http.StatusOK, status, "%s", body)
	assert.Contains(t, string(body), `"declarative":false`)
}

// lockOut writes a deny on sys/* into root's default-cbp as ticket under
// warden-admin, and returns the body it replaced.
func lockOut(t *testing.T, port int, ticket string) string {
	t.Helper()
	status, body := as(t, port, ticket, "warden-admin", http.MethodGet, "sys/policies/cbp/default-cbp", "")
	require.Equal(t, http.StatusOK, status, "%s", body)
	var read struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &read))
	require.NotEmpty(t, read.Data.Policy)
	locked, err := json.Marshal(map[string]string{"policy": read.Data.Policy + "\npath \"sys/*\" {\n  capabilities = [\"deny\"]\n}\n"})
	require.NoError(t, err)
	status, body = as(t, port, ticket, "warden-admin", http.MethodPut, "sys/policies/cbp/default-cbp", string(locked))
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "%s", body)
	status, body = as(t, port, ticket, "warden-admin", http.MethodGet, "sys/bootstrap", "")
	require.Equal(t, http.StatusForbidden, status, "the deny refuses warden-admin: %s", body)
	return read.Data.Policy
}

// rootGroup is a break-glass group granting warden-root to the rules, for
// two hours.
func rootGroup(rules ...map[string][]string) h.BootstrapGroup {
	return h.BootstrapGroup{Name: "break-glass", Roles: []string{"warden-root"}, Rules: rules,
		ValidUntil: time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)}
}

// A deny on sys/* written into default-cbp refuses every operator,
// warden-admin included. A group granting warden-root, declared with a short
// valid_until and rolled out, lets alice past it with the real CLI: her login
// asking for warden-root can't check the role, since the deny closes the list
// of roles, so it warns, keeps the role and exits 0; and her next command,
// the repair, is granted.
func TestBootstrapCluster_BreakGlass(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	c := h.NewBootstrapCluster(t, operatorsBlock(idp))
	c.Start()
	c.WaitUnsealed()
	leader := c.WaitActive()
	runDone(c, c.Node(leader), 0)
	ticket := signIn(t, leader, alice, "warden-admin")
	original := lockOut(t, leader, ticket)

	block := operatorsBlock(idp)
	block.Groups = append(block.Groups, rootGroup(map[string][]string{"mount": {"auth/operators/"}, "sub": {alice}}))
	active, run := rollOut(c, block, "bootstrap: run done")
	assert.EqualValues(t, 3, run["applied"], "%v", run)
	port := c.Port(active)

	home := t.TempDir()
	login := h.OIDCLogin(t, port, home, alice, nil, nil, "-path=operators", "-role=warden-root")
	require.NoError(t, login.Err, "warden login:\n%s\n%s", login.Stdout, login.Stderr)
	assert.Contains(t, login.Stderr, `could not check role "warden-root"`)
	file := filepath.Join(t.TempDir(), "default-cbp.hcl")
	require.NoError(t, os.WriteFile(file, []byte(original), 0o600))
	stdout, stderr, err := h.SessionCLI(t, port, home, nil, "policy", "write", "default-cbp", file)
	require.NoError(t, err, "warden policy write:\n%s\n%s", stdout, stderr)

	status, body := as(t, port, ticket, "warden-admin", http.MethodGet, "sys/bootstrap", "")
	assert.Equal(t, http.StatusOK, status, "the repair lets warden-admin back in: %s", body)
}

// responder is the common name of the certificate a test makes for an
// incident.
const responder = "incident-responder"

// certBlock is operatorsBlock with a cert mount, break-glass, trusting caPEM
// and named by auto_auth_path, so a certificate needs no login.
func certBlock(idp *h.HumanIdP, caPEM string) *h.BootstrapBlock {
	b := operatorsBlock(idp)
	b.AutoAuthPath = "auth/break-glass/"
	b.Auths = append(b.Auths, h.BootstrapAuth{Type: "cert", Path: "break-glass", Config: map[string]any{"trusted_ca_pem": caPEM}})
	return b
}

// asCert makes a request to the node at port under role, presenting cert in
// the TLS handshake on its listener without trusted_proxies, where the
// handshake proves the key.
func asCert(t *testing.T, port int, cert tls.Certificate, role, method, path, body string) (int, []byte) {
	t.Helper()
	return h.DoMTLSRequest(t, method, fmt.Sprintf("%s/v1/%s", h.NodeURL(h.BootstrapDirectPort(port)), path),
		map[string]string{"X-Warden-Role": role, "Content-Type": "application/json"}, body, cert)
}

// The break-glass of a cluster with no IdP: a group granting warden-root
// through the cert mount auto_auth_path names, to a certificate made for the
// incident. Under unknown_aliases = deny the certificate's identity is
// unclaimed: while the mount isn't exempt the group grants nobody, and its
// status says why. With the mount exempt, the certificate repairs a deny on
// sys/* in default-cbp over mTLS, on a listener without trusted_proxies,
// through a standby too. The same certificate forwarded by a proxy proves no
// key, and is refused warden-root; so is its handshake on a listener that
// trusts the client's address as a proxy's.
// (TestBootstrapCluster_BreakGlass rolls the group out after the lockout.)
func TestBootstrapCluster_CertBreakGlass(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	caPEM, caKey := h.LoadMTLSClientCA(t)
	certPEM, keyPEM := h.GenerateClientCert(t, caPEM, caKey, responder)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	require.NoError(t, err)

	c := h.NewBootstrapCluster(t, certBlock(idp, caPEM))
	c.Start()
	c.WaitUnsealed()
	leader := c.WaitActive()
	run := runDone(c, c.Node(leader), 0)
	assert.EqualValues(t, 4, run["applied"], "two mounts, auto_auth_path and the group: %v", run)
	ticket := signIn(t, leader, alice, "warden-admin")
	status, body := as(t, leader, ticket, "warden-admin", http.MethodPut, "sys/identity/config", `{"unknown_aliases": "deny"}`)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "%s", body)

	block := certBlock(idp, caPEM)
	block.Groups = append(block.Groups, rootGroup(map[string][]string{"mount": {"auth/break-glass/"}, "cn": {responder}}))
	active, run := rollOut(c, block, "bootstrap: run done")
	assert.EqualValues(t, 5, run["applied"], "%v", run)
	leader = c.Port(active)
	_, objects := bootstrapStatus(t, leader, ticket, "warden-admin")
	assert.Contains(t, strings.Join(objects["group break-glass"].Warnings, "\n"), "grants nobody",
		"%+v", objects["group break-glass"])
	status, body = asCert(t, leader, cert, "warden-root", http.MethodGet, "sys/bootstrap", "")
	assert.Equal(t, http.StatusForbidden, status, "unclaimed under deny: %s", body)
	assert.Contains(t, string(body), "is unclaimed; unknown_aliases=deny")

	status, body = as(t, leader, ticket, "warden-admin", http.MethodPut, "sys/identity/config", `{"exempt_mounts": ["auth/break-glass/"]}`)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "%s", body)
	original := lockOut(t, leader, ticket)
	repair, err := json.Marshal(map[string]string{"policy": original})
	require.NoError(t, err)
	standby := c.Port(standbys(c, active)[0])
	status, body = asCert(t, standby, cert, "warden-root", http.MethodPut, "sys/policies/cbp/default-cbp", string(repair))
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "the repair, through a standby: %s", body)
	status, body = asCert(t, leader, cert, "warden-root", http.MethodGet, "sys/bootstrap", "")
	assert.Equal(t, http.StatusOK, status, "and on the active node: %s", body)
	status, body = as(t, leader, ticket, "warden-admin", http.MethodGet, "sys/bootstrap", "")
	assert.Equal(t, http.StatusOK, status, "the repair lets warden-admin back in: %s", body)

	status, body = h.CertTransparentOpsRequest(t, http.MethodGet, "sys/bootstrap", leader, certPEM, "warden-root")
	assert.Equal(t, http.StatusForbidden, status, "a forwarded certificate proves no key: %s", body)
	assert.Contains(t, string(body), "requires proof of key possession")

	// Nor does the handshake on the listener that trusts 127.0.0.1 as a
	// proxy: a proxy's connection may carry the proxy's own certificate.
	status, body = h.DoMTLSRequest(t, http.MethodGet, h.NodeURL(leader)+"/v1/sys/bootstrap",
		map[string]string{"X-Warden-Role": "warden-root"}, "", cert)
	assert.Equal(t, http.StatusForbidden, status, "a handshake from a trusted proxy's address: %s", body)
	assert.Contains(t, string(body), "requires proof of key possession")
}

// Terraform's two identities: Hydra's client_credentials tokens carry the
// client ID as sub.
const (
	applySub = "e2e-pipeline"
	planSub  = "e2e-agent"
)

// terraformBlock is operatorsBlock with Terraform's way in: a jwt mount, ci,
// at Hydra, named by auto_auth_path, and the zero-touch groups granting the
// apply identity warden-admin and the plan identity warden-viewer.
func terraformBlock(idp *h.HumanIdP) *h.BootstrapBlock {
	b := operatorsBlock(idp)
	b.AutoAuthPath = "auth/ci/"
	// HydraJWTConfig sends mode, which the jwt method has no field for: an API
	// write ignores it, the block's preflight refuses it.
	ci := h.HydraJWTConfig(map[string]any{"max_age": "10m", "token_ttl": "10m"})
	delete(ci, "mode")
	b.Auths = append(b.Auths, h.BootstrapAuth{Type: "jwt", Path: "ci", Config: ci})
	b.Groups = append(b.Groups,
		h.BootstrapGroup{Name: "terraform-apply", Roles: []string{"warden-admin"},
			Rules: []map[string][]string{{"mount": {"auth/ci/"}, "sub": {applySub}}}},
		h.BootstrapGroup{Name: "terraform-plan", Roles: []string{"warden-viewer"},
			Rules: []map[string][]string{{"mount": {"auth/ci/"}, "sub": {planSub}}}})
	return b
}

// bearer makes a request to the node at port as Terraform does: the CI's
// token as a bearer, no login, and role, with headers added.
func bearer(t *testing.T, port int, jwt, role, method, path, body string, headers map[string]string) (int, []byte) {
	t.Helper()
	all := map[string]string{"Authorization": "Bearer " + jwt, "X-Warden-Role": role}
	for k, v := range headers {
		all[k] = v
	}
	return h.DoRequest(t, method, fmt.Sprintf("%s/v1/%s", h.NodeURL(port), path), all, body)
}

// Terraform's way in, on a cluster that never had a root token. Zero-touch:
// the block's groups grant the apply identity warden-admin, with which it
// creates a provider, a namespace, and a provider in that namespace when its
// token is checked in root; the plan identity reads and writes nothing; the
// apply identity is no root and can't move root's auto_auth_path. Registered:
// claiming the apply identity is refused while the block grants it, and
// forced ends that grant at once; sponsored by the block's admin group and
// listed in a static group, it operates again. The plan identity, registered
// the same way, is granted a custom role from the moment the apply identity
// creates it.
func TestBootstrapCluster_Terraform(t *testing.T) {
	idp := h.StartHumanIdP(t, map[string]map[string]any{alice: {}})
	c := h.NewBootstrapCluster(t, terraformBlock(idp))
	c.Start()
	c.WaitUnsealed()
	port := c.WaitActive()
	run := runDone(c, c.Node(port), 0)
	assert.EqualValues(t, 6, run["applied"], "two mounts, auto_auth_path and three groups: %v", run)
	applyJWT := h.GetJWT(t, applySub, "pipeline-secret")
	planJWT := h.GetJWT(t, planSub, "agent-secret")
	apply := func(method, path, body string, headers map[string]string) (int, []byte) {
		t.Helper()
		return bearer(t, port, applyJWT, "warden-admin", method, path, body, headers)
	}

	status, body := apply(http.MethodPost, "sys/providers/tf-vault", `{"type": "vault"}`, nil)
	require.Equal(t, http.StatusCreated, status, "%s", body)
	status, body = apply(http.MethodPost, "sys/namespaces/acme", "", nil)
	require.Contains(t, []int{http.StatusOK, http.StatusCreated, http.StatusNoContent}, status, "%s", body)
	inAcme := map[string]string{"X-Warden-Namespace": "acme"}
	status, body = apply(http.MethodPost, "sys/providers/acme-vault", `{"type": "vault"}`, inAcme)
	assert.Equal(t, http.StatusForbidden, status, "acme names no auto_auth_path: %s", body)
	inAcme["X-Warden-Auth-Namespace"] = "/"
	status, body = apply(http.MethodPost, "sys/providers/acme-vault", `{"type": "vault"}`, inAcme)
	assert.Equal(t, http.StatusCreated, status, "checked in root: %s", body)

	status, body = bearer(t, port, planJWT, "warden-viewer", http.MethodGet, "sys/providers?warden-list=true", "", nil)
	assert.Equal(t, http.StatusOK, status, "plan reads: %s", body)
	assert.Contains(t, string(body), "tf-vault")
	status, body = bearer(t, port, planJWT, "warden-viewer", http.MethodPost, "sys/providers/plan-vault", `{"type": "vault"}`, nil)
	assert.Equal(t, http.StatusForbidden, status, "plan writes nothing: %s", body)
	status, body = bearer(t, port, applyJWT, "warden-root", http.MethodGet, "sys/bootstrap", "", nil)
	assert.Equal(t, http.StatusForbidden, status, "apply is no root: %s", body)
	status, body = apply(http.MethodPut, "sys/identity/config", `{"auto_auth_path": ""}`, nil)
	assert.Equal(t, http.StatusBadRequest, status, "%s", body)
	assert.Contains(t, string(body), "is owned by the server's bootstrap block")

	home := t.TempDir()
	login := h.OIDCLogin(t, port, home, alice, nil, nil, "-path=operators", "-role=warden-admin")
	require.NoError(t, login.Err, "warden login:\n%s\n%s", login.Stdout, login.Stderr)
	asAlice := func(args ...string) (string, error) {
		t.Helper()
		stdout, stderr, err := h.SessionCLI(t, port, home, nil, args...)
		return stdout + stderr, err
	}
	claim := func(entity, sub string, force bool) (string, error) {
		t.Helper()
		payload := map[string]any{
			"description": "terraform " + strings.TrimPrefix(entity, "terraform-") + " for the platform repository",
			"aliases":     []map[string]string{{"mount": "auth/ci/", "name": sub}},
		}
		if force {
			payload["force"] = true
		}
		return asAlice("identity", "entity", "create", entity, "-json", h.JSON(t, payload))
	}
	// govern has the block's admin group sponsor entity, which alice's
	// membership accepts at once, and lists it in a static group granting
	// roles.
	govern := func(entity, group, description string, roles ...string) {
		t.Helper()
		out, err := asAlice("identity", "entity", "sponsor", "propose", entity, "-group", "platform-admins", "-group-namespace", "/")
		require.NoError(t, err, "sponsor %s: %s", entity, out)
		out, err = asAlice("identity", "group", "create", group, "-json", h.JSON(t, map[string]any{
			"type": "static", "description": description, "members": []string{entity}, "roles": roles,
		}))
		require.NoError(t, err, "group %s: %s", group, out)
	}

	out, err := claim("terraform-apply", applySub, false)
	require.Error(t, err, "a claim that ends the block's grant needs force: %s", out)
	assert.Contains(t, out, "this claim ends the roles the bootstrap group")
	assert.Contains(t, out, "(auth/ci/, "+applySub+")")
	out, err = claim("terraform-apply", applySub, true)
	require.NoError(t, err, "%s", out)
	assert.Contains(t, out, "forced: native identity (auth/ci/, "+applySub+") is claimed")
	status, body = apply(http.MethodPost, "sys/providers/tf-vault-2", `{"type": "vault"}`, nil)
	assert.Equal(t, http.StatusForbidden, status, "claimed, the block's group grants nothing: %s", body)
	govern("terraform-apply", "terraform-runners", "Pipelines that administer Warden", "warden-admin")
	status, body = apply(http.MethodPost, "sys/providers/tf-vault-2", `{"type": "vault"}`, nil)
	assert.Equal(t, http.StatusCreated, status, "registered: %s", body)

	out, err = claim("terraform-plan", planSub, true)
	require.NoError(t, err, "%s", out)
	govern("terraform-plan", "terraform-planners", "Pipelines that plan changes to Warden", "warden-viewer", "terraform-plan")
	plan := func() (int, []byte) {
		t.Helper()
		return bearer(t, port, planJWT, "terraform-plan", http.MethodGet, "auth/operators/config", "", nil)
	}
	status, body = plan()
	assert.Equal(t, http.StatusForbidden, status, "no terraform-plan role yet: %s", body)
	status, body = bearer(t, port, planJWT, "warden-viewer", http.MethodGet, "auth/operators/config", "", nil)
	assert.Equal(t, http.StatusForbidden, status, "warden-viewer never reads a mount's config: %s", body)
	status, body = apply(http.MethodPost, "sys/policies/cbp/terraform-plan",
		h.JSON(t, map[string]any{"policy": "path \"auth/+/config\" {\n  capabilities = [\"read\"]\n}\n"}), nil)
	require.Contains(t, []int{http.StatusOK, http.StatusCreated, http.StatusNoContent}, status, "%s", body)
	status, body = apply(http.MethodPost, "sys/roles/terraform-plan", `{"policies": ["terraform-plan"]}`, nil)
	require.Equal(t, http.StatusCreated, status, "%s", body)
	status, body = plan()
	assert.Equal(t, http.StatusOK, status, "granted from the moment apply created it: %s", body)
}
