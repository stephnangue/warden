package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/audit"
	authhelper "github.com/stephnangue/warden/auth/helper"
	jwtmethod "github.com/stephnangue/warden/auth/method/jwt"
	authk8s "github.com/stephnangue/warden/auth/method/kubernetes"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// bootstrapEnv is a test core with the real jwt and kubernetes auth methods
// and an audit recorder, and the bootstrap block it applies.
type bootstrapEnv struct {
	t      *testing.T
	c      *Core
	ctx    context.Context
	audit  *accessAuditRecorder
	pubPEM string
	seen   int
}

func newBootstrapEnv(t *testing.T) *bootstrapEnv {
	t.Helper()
	c := createTestCore(t)
	rec := &accessAuditRecorder{}
	c.auditManager = rec
	c.authMethods["jwt"] = jwtmethod.Factory
	c.authMethods["kubernetes"] = authk8s.Factory
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &bootstrapEnv{t: t, c: c, ctx: rootCtx(), audit: rec,
		pubPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

// declare makes b the block the env's core applies.
func (e *bootstrapEnv) declare(b *config.BootstrapBlock) {
	e.c.bootstrap = newBootstrapper(e.c, b, map[string]authhelper.Description{
		"jwt": jwtmethod.Description(), "kubernetes": authk8s.Description()})
	e.c.bootstrap.retryBase, e.c.bootstrap.retryMax = 10*time.Millisecond, 40*time.Millisecond
}

// apply runs the block once, as an activation does: its outcome by key, and
// whether a retry is due.
func (e *bootstrapEnv) apply() (map[string]*bootstrapObject, bool) {
	e.t.Helper()
	report, retry := e.c.bootstrap.run(e.ctx, nil)
	out := make(map[string]*bootstrapObject, len(report.Objects))
	for _, o := range report.Objects {
		out[o.key()] = o
	}
	return out, retry
}

// writes returns the bootstrap's request audit entries since the last call.
func (e *bootstrapEnv) writes() []*audit.LogEntry {
	e.audit.mu.Lock()
	defer e.audit.mu.Unlock()
	var out []*audit.LogEntry
	for _, entry := range e.audit.requests[e.seen:] {
		if entry.Auth != nil && entry.Auth.TokenType == bootstrapTokenType {
			out = append(out, entry)
		}
	}
	e.seen = len(e.audit.requests)
	return out
}

// jwtAuth declares a jwt mount at path trusting the env's key.
func (e *bootstrapEnv) jwtAuth(path string) *config.BootstrapAuth {
	return &config.BootstrapAuth{Type: "jwt", Path: path,
		Config: map[string]any{"jwt_validation_pubkeys": []any{e.pubPEM}, "bound_audiences": "warden"}}
}

// adminGroup declares a group granting warden-admin to the sub "deployer"
// through the mount at path.
func adminGroup(name, path string) *config.BootstrapGroup {
	return &config.BootstrapGroup{Name: name, Roles: []string{"warden-admin"},
		Rules: []map[string][]string{{"mount": {"auth/" + path + "/"}, "sub": {"deployer"}}}}
}

func objKey(kind, name string) string { return kind + "\x00" + name }

// The first run creates the mount, configures it, points root's
// auto_auth_path at it and creates the group, each owned and marked, the
// other identity-config fields kept; every write is audited under the
// bootstrap's token type with a request ID of its own. A second run with
// nothing changed makes no request at all.
func TestBootstrap_FirstRunThenNothing(t *testing.T) {
	e := newBootstrapEnv(t)
	require.NoError(t, e.c.identityStore.SetIdentityConfig(e.ctx, &identityConfig{UnknownAliases: unknownAliasesDeny}))
	e.declare(&config.BootstrapBlock{
		AutoAuthPath: "auth/ci/",
		Auths:        []*config.BootstrapAuth{e.jwtAuth("ci")},
		Groups:       []*config.BootstrapGroup{adminGroup("deployers", "ci")},
	})

	objects, retry := e.apply()
	assert.False(t, retry)
	for _, k := range []string{objKey("auth", "ci"), objKey("setting", "auto_auth_path"), objKey("group", "deployers")} {
		require.Contains(t, objects, k)
		assert.Equal(t, bootstrapApplied, objects[k].Status, "%s: %s", k, objects[k].Error)
	}
	assert.NotEmpty(t, objects[objKey("group", "deployers")].Warnings, "the write's warnings reach the status")

	entry, state, mark := e.c.rootAuthMount("ci/")
	require.NotNil(t, entry)
	assert.Equal(t, mountOwned, state)
	require.NotNil(t, mark)
	assert.Len(t, mark.Salt, 32)
	assert.NotEmpty(t, mark.ConfigDigest)
	assert.Empty(t, mark.SecretsHMAC, "a jwt mount has no secret")

	cfg, err := e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, entry.Accessor, cfg.AutoAuthMount)
	assert.True(t, cfg.AutoAuthDeclared)
	assert.Equal(t, unknownAliasesDeny, cfg.mode(), "the other fields keep their value")

	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.True(t, g.Declarative)

	writes := e.writes()
	paths := make([]string, len(writes))
	ids := map[string]bool{}
	for i, w := range writes {
		paths[i] = w.Request.Path
		assert.Equal(t, bootstrapPrincipalID, w.Auth.PrincipalID)
		assert.True(t, strings.HasPrefix(w.Request.ID, "bootstrap-"+e.c.bootstrap.hash[:8]+"-"), w.Request.ID)
		ids[w.Request.ID] = true
	}
	assert.Equal(t, []string{"sys/auth/ci", "auth/ci/config", "sys/identity/config", "sys/identity/group/deployers"}, paths,
		"the mount, its config, auto_auth_path after the mount and before the group")
	assert.Len(t, ids, len(writes), "every write has its own request ID")

	objects, retry = e.apply()
	assert.False(t, retry)
	assert.Empty(t, e.writes(), "nothing changed: no request")
	for _, o := range objects {
		assert.Equal(t, bootstrapApplied, o.Status, o.Name)
	}
}

// A changed group is updated in full, with the hash it was compared against:
// an attribute the block leaves out ends up empty. A changed mount config is
// replaced: a field dropped from the block reads as on a fresh mount. A group
// and a mount config changed behind the stores, with the block unchanged, are
// rewritten and noted drift repaired.
func TestBootstrap_UpdatesAndDrift(t *testing.T) {
	e := newBootstrapEnv(t)
	auth := e.jwtAuth("ci")
	auth.Config["max_age"] = "10m"
	group := adminGroup("deployers", "ci")
	group.Description, group.Metadata = "CI deployers", map[string]string{"owner": "platform"}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth}, Groups: []*config.BootstrapGroup{group}})
	_, _ = e.apply()
	e.writes()

	auth2 := e.jwtAuth("ci")
	group2 := adminGroup("deployers", "ci")
	group2.Description = "deployers"
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth2}, Groups: []*config.BootstrapGroup{group2}})
	objects, _ := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status)
	assert.Empty(t, objects[objKey("auth", "ci")].Note, "the block changed: not drift")
	writes := e.writes()
	require.Len(t, writes, 2)
	assert.Equal(t, "auth/ci/config", writes[0].Request.Path)
	assert.Equal(t, "sys/identity/group/deployers", writes[1].Request.Path)
	assert.Equal(t, "update", writes[1].Request.Operation)

	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, "deployers", g.Description)
	assert.Nil(t, g.Metadata, "left out of the block: empty")
	cfg := readAuthConfig(t, e.c, "ci/")
	assert.NotEqual(t, "10m", cfg["max_age"], "dropped from the block: as on a fresh mount")

	// Behind the stores, marks kept: the group straight into the store, the
	// mount's config through its backend.
	g.Description = "edited behind"
	storeGroupRaw(t, e.c, g)
	writeAuthConfigBehind(t, e.c, "ci/", map[string]any{"bound_audiences": "other"})
	objects, _ = e.apply()
	assert.Equal(t, "drift repaired", objects[objKey("group", "deployers")].Note)
	assert.Equal(t, "drift repaired", objects[objKey("auth", "ci")].Note)
	assert.Len(t, e.writes(), 2)
	g, _, err = e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, "deployers", g.Description)
	assert.Equal(t, []string{"warden"}, readAuthConfig(t, e.c, "ci/")["bound_audiences"])
}

// readAuthConfig reads the config of root's auth mount at path through its
// backend.
func readAuthConfig(t *testing.T, c *Core, path string) map[string]any {
	t.Helper()
	b := c.router.MatchingBackend(rootCtx(), authRoutePrefix+path)
	require.NotNil(t, b)
	resp, err := b.HandleRequest(rootCtx(), &logical.Request{Operation: logical.ReadOperation, Path: "config"})
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp.Data
}

// writeAuthConfigBehind writes data onto the config of root's auth mount at
// path through its backend, past core: what an older binary's API write did.
func writeAuthConfigBehind(t *testing.T, c *Core, path string, data map[string]any) {
	t.Helper()
	b := c.router.MatchingBackend(rootCtx(), authRoutePrefix+path)
	require.NotNil(t, b)
	resp, err := b.HandleRequest(rootCtx(), &logical.Request{Operation: logical.UpdateOperation, Path: "config", Data: data})
	require.NoError(t, err)
	require.False(t, resp != nil && resp.IsError(), "%v", resp)
}

// What the block never created is a conflict, left untouched and writable: an
// API group and an API mount at a declared name, a type change, a path that
// overlaps an API mount, and a group whose mark was dropped. An owned group
// whose mount changed type is left as it is: the mount is still owned, with
// its old config. One whose mount the API holds loses its roles, and gets
// them back once its mount is applied. A conflict is not retried.
func TestBootstrap_Conflicts(t *testing.T) {
	e := newBootstrapEnv(t)
	e.declare(&config.BootstrapBlock{
		Auths:  []*config.BootstrapAuth{e.jwtAuth("ci")},
		Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")},
	})
	_, _ = e.apply()

	_, err := e.c.identityStore.CreateGroup(e.ctx, virtualGroup("api-group", "deploy"))
	require.NoError(t, err)
	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "api/"}))
	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "nested/x/"}))
	e.writes()

	k8s := &config.BootstrapAuth{Type: "kubernetes", Path: "ci", Config: map[string]any{}}
	e.declare(&config.BootstrapBlock{
		Auths: []*config.BootstrapAuth{k8s, e.jwtAuth("api"), e.jwtAuth("nested")},
		Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci"), adminGroup("api-group", "api"),
			adminGroup("nested-admins", "nested")},
	})
	objects, retry := e.apply()
	assert.False(t, retry, "a conflict is not retried")
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "ci")].Status)
	assert.Contains(t, objects[objKey("auth", "ci")].Error, "an auth mount's type cannot change")
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "api")].Status)
	assert.Equal(t, "exists and was not created by the bootstrap block", objects[objKey("auth", "api")].Error)
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "nested")].Status, "the create overlaps an API mount: 409")
	assert.Equal(t, bootstrapBlocked, objects[objKey("group", "api-group")].Status)

	deployers := objects[objKey("group", "deployers")]
	assert.Equal(t, bootstrapBlocked, deployers.Status)
	assert.Equal(t, "auth/ci/", deployers.BlockedOn)
	assert.Empty(t, deployers.Note)
	assert.False(t, deployers.transient)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, []string{"warden-admin"}, g.Roles, "a type change leaves the group as it is")

	// The mount comes to the API, as one an older binary deleted and created
	// again: the owned group loses its roles.
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	ownAuthMount(t, e.c, e.ctx, "ci/", false, nil)
	objects, _ = e.apply()
	assert.Equal(t, "exists and was not created by the bootstrap block", objects[objKey("auth", "ci")].Error)
	deployers = objects[objKey("group", "deployers")]
	assert.Equal(t, bootstrapBlocked, deployers.Status)
	assert.Equal(t, "roles removed: its mount is not owned", deployers.Note)
	g, _, err = e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Empty(t, g.Roles)
	assert.True(t, g.Declarative)
	objects, _ = e.apply()
	assert.Equal(t, "roles removed: its mount is not owned", objects[objKey("group", "deployers")].Note, "still said at the next run")
	require.NoError(t, e.c.unmount(e.ctx, "ci/", mountClassAuth), "the API mount is removed, which nothing refuses")

	api, _, err := e.c.identityStore.GetGroup(e.ctx, "api-group")
	require.NoError(t, err)
	assert.Equal(t, []string{"deploy"}, api.Roles, "untouched")
	api.Description = "still mine"
	_, err = e.c.identityStore.UpdateGroup(e.ctx, api, "")
	assert.NoError(t, err, "a conflict object stays writable")

	// The block creates the mount again: applied, and the group's roles come
	// back.
	objects, _ = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status)
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "deployers")].Status)
	assert.Empty(t, objects[objKey("group", "deployers")].Note, "the roles coming back is no drift")
	g, _, err = e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, []string{"warden-admin"}, g.Roles)

	// A group whose mark was dropped, as an older binary drops it.
	g.Declarative, g.Declared = false, nil
	storeGroupRaw(t, e.c, g)
	objects, _ = e.apply()
	assert.Equal(t, bootstrapConflict, objects[objKey("group", "deployers")].Status)
}

// A group moved onto a mount the API holds keeps what it stores while that
// mount is a conflict: it still grants through the mount the block owns, and
// that mount stays owned, blocked by it. Here a rename, operators to sso, is
// rolled back after an API write made the released operators the API's: the
// admin group keeps warden-admin through sso, and rolled forward again, it is
// applied through sso. Moved straight onto an API mount, the same.
func TestBootstrap_GroupMovedOntoConflict(t *testing.T) {
	e := newBootstrapEnv(t)
	file := func(path string) *config.BootstrapBlock {
		return &config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth(path)},
			Groups: []*config.BootstrapGroup{adminGroup("admins", path)}}
	}
	keeps := func(step, path string) {
		t.Helper()
		g, _, err := e.c.identityStore.GetGroup(e.ctx, "admins")
		require.NoError(t, err, step)
		assert.Equal(t, []string{"warden-admin"}, g.Roles, step)
		assert.Equal(t, []string{"auth/" + path + "/"}, g.Rules[0]["mount"], step)
		_, state, _ := e.c.rootAuthMount(path + "/")
		assert.Equal(t, mountOwned, state, "%s: the mount it grants through stays owned", step)
	}

	e.declare(file("operators"))
	e.apply()
	e.declare(file("sso"))
	objects, _ := e.apply()
	require.Equal(t, bootstrapApplied, objects[objKey("group", "admins")].Status)
	ownAuthMount(t, e.c, e.ctx, "operators/", false, nil) // an API write to the released mount

	e.declare(file("operators"))
	objects, retry := e.apply()
	assert.False(t, retry)
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "operators")].Status)
	admins := objects[objKey("group", "admins")]
	assert.Equal(t, bootstrapBlocked, admins.Status)
	assert.Equal(t, "auth/operators/", admins.BlockedOn)
	assert.Empty(t, admins.Note)
	assert.Equal(t, bootstrapBlocked, objects[objKey("auth", "sso")].Status)
	assert.Equal(t, "group admins", objects[objKey("auth", "sso")].BlockedOn)
	keeps("rolled back", "sso")

	e.declare(file("sso"))
	objects, _ = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "admins")].Status)
	keeps("rolled forward", "sso")

	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "elsewhere/"}))
	e.declare(file("elsewhere"))
	objects, _ = e.apply()
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "elsewhere")].Status)
	assert.Equal(t, bootstrapBlocked, objects[objKey("group", "admins")].Status)
	keeps("moved onto an API mount", "sso")
}

// A group the file narrows while its mount's new config fails: the roles the
// file removed go at once, its rules stay as stored until the mount is
// applied, since a rule the file loosened may count on the mount's new config.
func TestBootstrap_BlockedGroupNarrowed(t *testing.T) {
	e := newBootstrapEnv(t)
	group := &config.BootstrapGroup{Name: "deployers", Roles: []string{"warden-admin", "warden-viewer"},
		Rules: []map[string][]string{{"mount": {"auth/ci/"}, "sub": {"deployer"}}}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{group}})
	e.apply()

	bad := &config.BootstrapAuth{Type: "jwt", Path: "ci", Config: map[string]any{"jwt_validation_pubkeys": []any{"not a key"}}}
	narrowed := &config.BootstrapGroup{Name: "deployers", Roles: []string{"warden-viewer"},
		Rules: []map[string][]string{{"mount": {"auth/ci/"}, "sub": {"deployer", "someone-else"}}}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{bad}, Groups: []*config.BootstrapGroup{narrowed}})
	objects, _ := e.apply()
	require.Equal(t, bootstrapFailed, objects[objKey("auth", "ci")].Status)
	deployers := objects[objKey("group", "deployers")]
	assert.Equal(t, bootstrapBlocked, deployers.Status)
	assert.Equal(t, "roles the file removed are removed; its rules change once its mount is applied", deployers.Note)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, []string{"warden-viewer"}, g.Roles)
	assert.Equal(t, []string{"deployer"}, g.Rules[0]["sub"], "the rules as stored")

	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{narrowed}})
	objects, _ = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "deployers")].Status)
	g, _, err = e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, []string{"deployer", "someone-else"}, g.Rules[0]["sub"], "the mount applied, the declared rules")
}

// storeGroupRaw stores g in root as it is, marks included or not, past the
// store's checks and its ownership stamp: what a write while no refusal was
// in force leaves, by an older binary for one.
func storeGroupRaw(t *testing.T, c *Core, g *logical.Group) {
	t.Helper()
	cg, err := compileGroup(g)
	require.NoError(t, err)
	s := c.identityStore
	s.mu.Lock()
	defer s.mu.Unlock()
	require.NoError(t, s.commitLocked(rootCtx(), namespace.RootNamespace, s.namespaceIndex(namespace.RootNamespaceID), g, cg))
}

// An IdP that can't be reached fails the mount for now and blocks its group,
// and is retried with backoff; a group that already exists keeps granting
// meanwhile. Once the IdP answers, a retry ends applied, with no restart. A
// write the handler refuses with 400 fails for good, and is not retried.
func TestBootstrap_TransientAndFinalFailures(t *testing.T) {
	e := newBootstrapEnv(t)
	var down atomic.Bool
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(idp.Close)
	auth := &config.BootstrapAuth{Type: "jwt", Path: "ci", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}
	block := &config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}}
	e.declare(block)
	objects, retry := e.apply()
	require.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status, objects[objKey("auth", "ci")].Error)
	require.False(t, retry)

	// The IdP goes down and the block changes the mount.
	down.Store(true)
	auth.Config["max_age"] = "10m"
	e.declare(block)
	objects, retry = e.apply()
	mount := objects[objKey("auth", "ci")]
	assert.Equal(t, bootstrapFailed, mount.Status)
	assert.True(t, mount.transient, "a 502 is retried")
	group := objects[objKey("group", "deployers")]
	assert.Equal(t, bootstrapBlocked, group.Status)
	assert.Equal(t, "auth/ci/", group.BlockedOn)
	assert.True(t, retry)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, []string{"warden-admin"}, g.Roles, "the existing group keeps granting")

	// The worker retries on its own and ends applied once the IdP is back.
	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	time.Sleep(30 * time.Millisecond)
	down.Store(false)
	require.Eventually(t, func() bool {
		r := e.c.bootstrap.last.Load()
		return r != nil && reportStatus(r, "auth", "ci") == bootstrapApplied && reportStatus(r, "group", "deployers") == bootstrapApplied
	}, 5*time.Second, 10*time.Millisecond)
	e.c.stopBootstrap()

	// A value the handler refuses: failed for good.
	bad := &config.BootstrapAuth{Type: "jwt", Path: "bad", Config: map[string]any{"jwt_validation_pubkeys": []any{"not a key"}}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{bad}})
	objects, retry = e.apply()
	assert.Equal(t, bootstrapFailed, objects[objKey("auth", "bad")].Status)
	assert.False(t, objects[objKey("auth", "bad")].transient)
	assert.False(t, retry, "a 400 is not retried")
}

func reportStatus(r *bootstrapReport, kind, name string) string {
	for _, o := range r.Objects {
		if o.Kind == kind && o.Name == name {
			return o.Status
		}
	}
	return ""
}

// A secret is read by reference at every write and comparison: configured
// with the file's value; the same file writes nothing; a changed file
// rewrites the config once, with a new secrets_hmac and the same salt; a write
// made for another reason still carries the secret. A file that goes missing
// writes nothing, fails naming the field and the file, and is retried. The
// secret is in no status and no audit entry.
func TestBootstrap_Secrets(t *testing.T) {
	e := newBootstrapEnv(t)
	logs := &lockedBuffer{}
	e.c.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.TraceLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	dir := t.TempDir()
	file := filepath.Join(dir, "reviewer")
	require.NoError(t, os.WriteFile(file, []byte("reviewer-secret-1\n"), 0o600))
	auth := &config.BootstrapAuth{Type: "kubernetes", Path: "k8s", Config: map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true, "bound_audiences": "warden",
		"token_reviewer_jwt": "file://" + file,
	}}
	block := &config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth}}
	e.declare(block)
	objects, _ := e.apply()
	require.Equal(t, bootstrapApplied, objects[objKey("auth", "k8s")].Status, objects[objKey("auth", "k8s")].Error)
	assert.Contains(t, storedConfigString(t, e.c, "k8s/"), "reviewer-secret-1", "configured with the file's value, trimmed")
	_, _, mark := e.c.rootAuthMount("k8s/")
	salt, secrets := mark.Salt, mark.SecretsHMAC
	require.NotEmpty(t, secrets)

	e.writes()
	_, _ = e.apply()
	assert.Empty(t, e.writes(), "the same file writes nothing")

	require.NoError(t, os.WriteFile(file, []byte("reviewer-secret-2"), 0o600))
	_, _ = e.apply()
	assert.Len(t, e.writes(), 1, "a changed secret is written once")
	_, _, mark = e.c.rootAuthMount("k8s/")
	assert.Equal(t, salt, mark.Salt)
	assert.NotEqual(t, secrets, mark.SecretsHMAC)
	_, _ = e.apply()
	assert.Empty(t, e.writes())

	// A stored secret changed behind the store, which a config read never
	// shows: the stored entry's digest finds it.
	writeAuthConfigBehind(t, e.c, "k8s/", map[string]any{"token_reviewer_jwt": "planted"})
	objects, _ = e.apply()
	assert.Equal(t, "drift repaired", objects[objKey("auth", "k8s")].Note)
	assert.Contains(t, storedConfigString(t, e.c, "k8s/"), "reviewer-secret-2")
	assert.NotContains(t, storedConfigString(t, e.c, "k8s/"), "planted")
	e.writes()

	auth.Config["max_age"] = "10m"
	e.declare(block)
	_, _ = e.apply()
	assert.Len(t, e.writes(), 1)
	assert.Contains(t, storedConfigString(t, e.c, "k8s/"), "reviewer-secret-2", "a replace for another reason carries the secret")

	require.NoError(t, os.Remove(file))
	before := storedConfigString(t, e.c, "k8s/")
	auth.Config["max_age"] = "20m"
	e.declare(block)
	objects, retry := e.apply()
	o := objects[objKey("auth", "k8s")]
	assert.Equal(t, bootstrapFailed, o.Status)
	assert.Equal(t, "token_reviewer_jwt: file "+file+": no such file", o.Error)
	assert.True(t, retry)
	assert.Empty(t, e.writes(), "nothing is written")
	assert.Equal(t, before, storedConfigString(t, e.c, "k8s/"), "the mount keeps its config")

	require.NoError(t, os.WriteFile(file, []byte("reviewer-secret-2"), 0o600))
	objects, retry = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "k8s")].Status)
	assert.False(t, retry)

	raw, err := json.Marshal(e.c.bootstrap.last.Load())
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "reviewer-secret")
	assert.Contains(t, logs.String(), "bootstrap: run done", "the log was captured")
	assert.NotContains(t, logs.String(), "reviewer-secret")
	e.audit.mu.Lock()
	raw, err = json.Marshal(e.audit.requests)
	e.audit.mu.Unlock()
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "reviewer-secret")
}

// An empty block takes everything back: a group is deleted; a group that
// sponsors an entity is emptied of roles and released, keeping its ID and its
// sponsorship; a mount is released, keeping its config and accessor, and the
// API may write it; root's auto_auth_path is released, its value kept.
// Declared again, a released mount is re-adopted with the same accessor and a
// released group with the same ID, and auto_auth_path keeps pointing at the
// same mount; a mount the API wrote after its release is a conflict.
func TestBootstrap_RemovalAndReadoption(t *testing.T) {
	e := newBootstrapEnv(t)
	full := &config.BootstrapBlock{
		AutoAuthPath: "auth/ci/",
		Auths:        []*config.BootstrapAuth{e.jwtAuth("ci"), e.jwtAuth("old")},
		Groups:       []*config.BootstrapGroup{adminGroup("deployers", "ci"), adminGroup("leads", "ci"), adminGroup("auditors", "ci")},
	}
	e.declare(full)
	_, _ = e.apply()
	ciEntry, _, _ := e.c.rootAuthMount("ci/")
	leads, _, err := e.c.identityStore.GetGroup(e.ctx, "leads")
	require.NoError(t, err)
	for entity, group := range map[string]string{"bot": "leads", "audit-bot": "auditors"} {
		require.Equal(t, http.StatusCreated, entityRequest(t, e.c, logical.CreateOperation, "entity/"+entity, map[string]any{"kind": "agent"}).StatusCode)
		_, err = e.c.identityStore.ProposeSponsor(e.ctx, entity, proposeEntry(t, e.c, e.ctx, group), true, nil, "")
		require.NoError(t, err)
	}

	e.declare(&config.BootstrapBlock{})
	objects, retry := e.apply()
	assert.False(t, retry)
	assert.Equal(t, "deleted", objects[objKey("group", "deployers")].Note)
	assert.Equal(t, "roles removed and released", objects[objKey("group", "leads")].Note)
	assert.Equal(t, "released", objects[objKey("auth", "ci")].Note)
	assert.Equal(t, "released", objects[objKey("setting", "auto_auth_path")].Note)

	_, _, err = e.c.identityStore.GetGroup(e.ctx, "deployers")
	assert.ErrorIs(t, err, ErrGroupNotFound)
	released, _, err := e.c.identityStore.GetGroup(e.ctx, "leads")
	require.NoError(t, err)
	assert.Equal(t, leads.ID, released.ID)
	assert.Empty(t, released.Roles)
	assert.False(t, released.Declarative)
	require.NotNil(t, released.Declared)
	assert.False(t, released.Declared.ReleasedAt.IsZero())
	bot, _, err := e.c.identityStore.GetEntity(e.ctx, "bot")
	require.NoError(t, err)
	assert.Equal(t, leads.ID, bot.Sponsor.GroupID, "the sponsorship stays")

	_, state, mark := e.c.rootAuthMount("ci/")
	assert.Equal(t, mountReleased, state)
	assert.False(t, mark.ReleasedAt.IsZero())
	cfg, err := e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, ciEntry.Accessor, cfg.AutoAuthMount, "the value stays")
	assert.False(t, cfg.AutoAuthDeclared)

	// The API writes the released "old" mount and the released "auditors"
	// group: they are the API's now.
	root := asRoot
	resp := roleHTTP(t, e.c, root, http.MethodPut, "/v1/auth/old/config", map[string]any{"bound_audiences": "mine"})
	require.Nil(t, resp.Err)
	resp = groupRequest(t, e.c, logical.UpdateOperation, "group/auditors", map[string]any{"type": "virtual", "description": "mine"})
	require.Nil(t, resp.Err)

	e.declare(full)
	objects, _ = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status)
	assert.Equal(t, "re-adopted", objects[objKey("auth", "ci")].Note)
	again, state, _ := e.c.rootAuthMount("ci/")
	assert.Equal(t, mountOwned, state)
	assert.Equal(t, ciEntry.Accessor, again.Accessor)
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "old")].Status, "written through the API after its release")
	assert.Equal(t, bootstrapConflict, objects[objKey("group", "auditors")].Status, "written through the API after its release")
	assert.Equal(t, "re-adopted", objects[objKey("group", "leads")].Note)
	leadsAgain, _, err := e.c.identityStore.GetGroup(e.ctx, "leads")
	require.NoError(t, err)
	assert.Equal(t, leads.ID, leadsAgain.ID)
	assert.True(t, leadsAgain.Declarative)
	assert.Equal(t, []string{"warden-admin"}, leadsAgain.Roles)
	assert.Equal(t, bootstrapApplied, objects[objKey("setting", "auto_auth_path")].Status)
	cfg, err = e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, ciEntry.Accessor, cfg.AutoAuthMount)
	assert.True(t, cfg.AutoAuthDeclared)
}

// Without a block the worker writes, deletes and releases nothing, over
// storage that holds owned objects, which stay refused API writes; it names
// them in one warning. Over storage with nothing owned it logs nothing.
func TestBootstrap_NoBlock(t *testing.T) {
	e := newBootstrapEnv(t)
	logs := &lockedBuffer{}
	e.c.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	e.declare(nil)
	e.c.startBootstrap(context.Background())
	e.c.stopBootstrap()
	assert.NotContains(t, logs.String(), "bootstrap", "nothing owned: nothing logged")

	e.declare(&config.BootstrapBlock{AutoAuthPath: "auth/ci/", Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	_, _ = e.apply()
	e.writes()

	e.declare(nil)
	e.c.startBootstrap(context.Background())
	e.c.stopBootstrap()
	assert.Contains(t, logs.String(), "bootstrap: 3 objects are owned by a bootstrap block and this server's config has none; "+
		"they are left as they are. To revoke them, declare an empty bootstrap { }")
	assert.Contains(t, logs.String(), `auth mount auth/ci/, group \"deployers\", root's auto_auth_path`)
	assert.Empty(t, e.writes())
	assert.Nil(t, e.c.bootstrap.last.Load(), "no run")
	_, state, _ := e.c.rootAuthMount("ci/")
	assert.Equal(t, mountOwned, state)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.True(t, g.Declarative)
	_, err = e.c.identityStore.DeleteGroup(e.ctx, "deployers", "", "", false)
	assert.ErrorContains(t, err, "is owned by the server's bootstrap block")
}

// Root's auto_auth_path: a value the API set is replaced and noted; a config
// rewritten without the mark is marked again; while its mount fails, the
// setting is blocked and the stored value untouched.
func TestBootstrap_AutoAuthPath(t *testing.T) {
	e := newBootstrapEnv(t)
	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "api/"}))
	setAutoAuthPath(t, e.c, e.ctx, "auth/api/")
	block := &config.BootstrapBlock{AutoAuthPath: "auth/ci/", Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}}
	e.declare(block)
	objects, _ := e.apply()
	assert.Equal(t, "replaced auth/api/", objects[objKey("setting", "auto_auth_path")].Note)

	cfg, err := e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	unmarked := fmt.Sprintf(`{"version":1,"config":{"unknown_aliases":"observe","exempt_mounts":null,"auto_auth_mount":%q,"auto_auth_path":"auth/ci/"}}`, cfg.AutoAuthMount)
	require.NoError(t, e.c.identityStore.storage.Put(e.ctx, &sdklogical.StorageEntry{Key: identityConfigKey(namespace.RootNamespace.UUID), Value: []byte(unmarked)}))
	e.c.identityStore.Unload()
	require.NoError(t, e.c.identityStore.Load(e.ctx))
	e.writes()
	objects, _ = e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("setting", "auto_auth_path")].Status)
	assert.Empty(t, objects[objKey("setting", "auto_auth_path")].Note, "the same mount: nothing replaced")
	assert.Len(t, e.writes(), 1)
	cfg, err = e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	assert.True(t, cfg.AutoAuthDeclared, "marked again")

	block.Auths[0] = &config.BootstrapAuth{Type: "jwt", Path: "ci", Config: map[string]any{"jwt_validation_pubkeys": []any{"not a key"}}}
	e.declare(block)
	objects, _ = e.apply()
	setting := objects[objKey("setting", "auto_auth_path")]
	assert.Equal(t, bootstrapBlocked, setting.Status)
	assert.Equal(t, "auth/ci/", setting.BlockedOn)
	after, err := e.c.identityStore.IdentityConfig(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, cfg.AutoAuthMount, after.AutoAuthMount, "untouched")
}

// A declared group is created past the namespace's caps, which an API create
// still meets. With the API's groups at the selector cap, a removed sponsor
// group is still emptied of its roles and released: no one who writes groups
// can keep a revoked grant alive by filling the cap.
func TestBootstrap_Caps(t *testing.T) {
	e := newBootstrapEnv(t)
	e.c.identityStore.maxVirtualGroups.Store(1)
	_, err := e.c.identityStore.CreateGroup(e.ctx, virtualGroup("api-group"))
	require.NoError(t, err)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	objects, _ := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "deployers")].Status, objects[objKey("group", "deployers")].Error)
	_, err = e.c.identityStore.CreateGroup(e.ctx, virtualGroup("another"))
	assert.ErrorIs(t, err, ErrTooManyVirtualGroups)

	require.Equal(t, http.StatusCreated, entityRequest(t, e.c, logical.CreateOperation, "entity/bot", map[string]any{"kind": "agent"}).StatusCode)
	_, err = e.c.identityStore.ProposeSponsor(e.ctx, "bot", proposeEntry(t, e.c, e.ctx, "deployers"), true, nil, "")
	require.NoError(t, err)
	e.c.identityStore.maxSelectors.Store(int64(e.c.identityStore.namespaceIndex(namespace.RootNamespaceID).apiSelectors()))
	e.declare(&config.BootstrapBlock{})
	objects, retry := e.apply()
	assert.False(t, retry)
	assert.Equal(t, "roles removed and released", objects[objKey("group", "deployers")].Note, objects[objKey("group", "deployers")].Error)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Empty(t, g.Roles)
	assert.False(t, g.Declarative)
}

// A mount the block stopped declaring stays owned while something owned still
// goes through it: a group whose move to another mount failed, and root's
// auto_auth_path, whose move is blocked too. It is blocked, and the API still
// can't write it. Once the new mount is applied, the group and the setting
// move and the old mount is released.
func TestBootstrap_ReleaseWaitsForItsUsers(t *testing.T) {
	e := newBootstrapEnv(t)
	e.declare(&config.BootstrapBlock{AutoAuthPath: "auth/a/",
		Auths: []*config.BootstrapAuth{e.jwtAuth("a")}, Groups: []*config.BootstrapGroup{adminGroup("admins", "a")}})
	_, _ = e.apply()

	bad := &config.BootstrapAuth{Type: "jwt", Path: "b", Config: map[string]any{"jwt_validation_pubkeys": []any{"not a key"}}}
	e.declare(&config.BootstrapBlock{AutoAuthPath: "auth/b/",
		Auths: []*config.BootstrapAuth{bad}, Groups: []*config.BootstrapGroup{adminGroup("admins", "b")}})
	objects, retry := e.apply()
	assert.False(t, retry, "b fails for good, and so waits everything on it")
	assert.Equal(t, bootstrapFailed, objects[objKey("auth", "b")].Status)
	assert.Equal(t, bootstrapBlocked, objects[objKey("group", "admins")].Status)
	assert.Equal(t, bootstrapBlocked, objects[objKey("setting", "auto_auth_path")].Status)
	kept := objects[objKey("auth", "a")]
	require.NotNil(t, kept)
	assert.Equal(t, bootstrapBlocked, kept.Status)
	assert.Equal(t, "group admins", kept.BlockedOn)
	_, state, _ := e.c.rootAuthMount("a/")
	assert.Equal(t, mountOwned, state, "still owned while the group goes through it")
	err := e.c.authMountWrite(e.ctx, func() *MountEntry { m, _, _ := e.c.rootAuthMount("a/"); return m }(), logical.UpdateOperation)
	assert.ErrorContains(t, err, "is owned by the server's bootstrap block")

	e.declare(&config.BootstrapBlock{AutoAuthPath: "auth/b/",
		Auths: []*config.BootstrapAuth{e.jwtAuth("b")}, Groups: []*config.BootstrapGroup{adminGroup("admins", "b")}})
	objects, _ = e.apply()
	for _, k := range []string{objKey("auth", "b"), objKey("group", "admins"), objKey("setting", "auto_auth_path")} {
		assert.Equal(t, bootstrapApplied, objects[k].Status, "%s: %s", k, objects[k].Error)
	}
	assert.Equal(t, "released", objects[objKey("auth", "a")].Note)
	_, state, _ = e.c.rootAuthMount("a/")
	assert.Equal(t, mountReleased, state)
}

// A retry carries over what the last run ended for good, untried, and keeps
// what it removed in its report: a refused mount config is not sent again,
// while a transient one is.
func TestBootstrap_RetryCarriesFinals(t *testing.T) {
	e := newBootstrapEnv(t)
	var down atomic.Bool
	down.Store(true)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(idp.Close)
	e.declare(&config.BootstrapBlock{Groups: []*config.BootstrapGroup{adminGroup("old", "ci")}, Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}})
	_, _ = e.apply()

	bad := &config.BootstrapAuth{Type: "jwt", Path: "bad", Config: map[string]any{"jwt_validation_pubkeys": []any{"not a key"}}}
	late := &config.BootstrapAuth{Type: "jwt", Path: "late", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci"), bad, late}})
	e.writes()
	first, retry := e.c.bootstrap.run(e.ctx, nil)
	require.True(t, retry)
	assert.Equal(t, "deleted", reportObject(first, "group", "old").Note)
	firstWrites := len(e.writes())

	down.Store(false)
	second, retry := e.c.bootstrap.run(e.ctx, first)
	assert.False(t, retry)
	writes := e.writes()
	for _, w := range writes {
		assert.NotEqual(t, "sys/auth/bad", w.Request.Path, "the refused mount is not created again")
		assert.NotEqual(t, "auth/bad/config", w.Request.Path, "nor configured again")
	}
	assert.Less(t, len(writes), firstWrites)
	assert.Equal(t, bootstrapApplied, reportObject(second, "auth", "late").Status)
	badObj := reportObject(second, "auth", "bad")
	assert.Equal(t, bootstrapFailed, badObj.Status, "carried over")
	assert.Equal(t, reportObject(first, "auth", "bad").Since, badObj.Since)
	assert.Equal(t, "deleted", reportObject(second, "group", "old").Note, "the removal stays in the report")
}

// The run creates a group granting warden-root with a valid_until within 7
// days, owned, so the grant counts. One without valid_until is refused by the
// store, the bootstrap's own write included, and fails for good.
func TestBootstrap_RootGroup(t *testing.T) {
	e := newBootstrapEnv(t)
	breakglass := adminGroup("breakglass", "ci")
	breakglass.Roles, breakglass.ValidUntil = []string{"warden-root"}, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)
	forever := adminGroup("forever", "ci")
	forever.Roles = []string{"warden-root"}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{breakglass, forever}})
	objects, retry := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "breakglass")].Status, objects[objKey("group", "breakglass")].Error)
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "breakglass")
	require.NoError(t, err)
	assert.True(t, rootGrantCounts(g))
	assert.Equal(t, bootstrapFailed, objects[objKey("group", "forever")].Status)
	assert.Contains(t, objects[objKey("group", "forever")].Error, `a group granting "warden-root" ends on its own`)
	assert.False(t, retry)
}

// A rename rolled out across nodes with different files flips at each
// failover and converges: operators to sso and back, twice. Every run ends
// applied, and each mount keeps its accessor: a released mount is re-adopted.
func TestBootstrap_RenameConverges(t *testing.T) {
	e := newBootstrapEnv(t)
	file := func(path string) *config.BootstrapBlock {
		return &config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth(path)}, Groups: []*config.BootstrapGroup{adminGroup("admins", path)}}
	}
	accessors := map[string]string{}
	for i, path := range []string{"operators", "sso", "operators", "sso"} {
		e.declare(file(path))
		objects, retry := e.apply()
		assert.False(t, retry, "step %d", i)
		for _, k := range []string{objKey("auth", path), objKey("group", "admins")} {
			assert.Equal(t, bootstrapApplied, objects[k].Status, "step %d %s: %s", i, k, objects[k].Error)
		}
		entry, state, _ := e.c.rootAuthMount(path + "/")
		require.NotNil(t, entry)
		assert.Equal(t, mountOwned, state)
		if prev, ok := accessors[path]; ok {
			assert.Equal(t, prev, entry.Accessor, "step %d: the same mount", i)
		}
		accessors[path] = entry.Accessor
	}
	_, state, _ := e.c.rootAuthMount("operators/")
	assert.Equal(t, mountReleased, state)
}

// unknown_aliases=deny in root, while a group of the bootstrap block grants
// through an agent mount that isn't exempt, is accepted with a warning naming
// the group: under deny it grants nobody. The group's status says the same
// after the next run. With the mount exempt, neither warns.
func TestBootstrap_DenyWarning(t *testing.T) {
	e := newBootstrapEnv(t)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	_, _ = e.apply()
	const want = `unknown_aliases=deny: the bootstrap group "deployers" grants through auth/ci/, which is not exempt, so it ` +
		`grants nobody: an unclaimed caller is refused, and virtual groups never apply to a claimed one; exempt the mount to keep its grant`

	resp := tokenRequest(t, e.c, e.ctx, rootEntry, logical.UpdateOperation, "identity/config", map[string]any{"unknown_aliases": "deny"})
	require.Nil(t, resp.Err, "accepted")
	assert.Contains(t, respWarnings(resp), want)
	objects, _ := e.apply()
	assert.Contains(t, objects[objKey("group", "deployers")].Warnings, want)

	resp = tokenRequest(t, e.c, e.ctx, rootEntry, logical.UpdateOperation, "identity/config", map[string]any{"exempt_mounts": "auth/ci/"})
	require.Nil(t, resp.Err)
	assert.NotContains(t, respWarnings(resp), want)
	objects, _ = e.apply()
	assert.NotContains(t, objects[objKey("group", "deployers")].Warnings, want)
}

// A key of a declaration that the endpoint ignores, a misspelling, is named
// on the object's status.
func TestBootstrap_IgnoredKeyWarns(t *testing.T) {
	e := newBootstrapEnv(t)
	a := e.jwtAuth("ci")
	a.Config["bound_audience"] = "warden"
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{a}})

	objects, _ := e.apply()
	require.Contains(t, objects, objKey("auth", "ci"))
	assert.Contains(t, objects[objKey("auth", "ci")].Warnings, "Endpoint ignored these unrecognized parameters: [bound_audience]")
}

// withBootstrapBlock configures a core built by createHACoreWith to apply
// block, with the real jwt method.
func withBootstrapBlock(block *config.BootstrapBlock) func(*CoreConfig) {
	return func(conf *CoreConfig) {
		conf.AuthMethods = map[string]logical.Factory{"jwt": jwtmethod.Factory}
		conf.AuthMethodDescriptions = map[string]authhelper.Description{"jwt": jwtmethod.Description()}
		conf.Bootstrap = block
	}
}

// Without HA the block applies once the node is unsealed, from the end of
// unsealInternal: the first boot's writes all land on the first run, with no
// retry (a retry waits 5 s, longer than the run is given here). A seal stops
// the worker, and the next unseal starts a new one.
func TestBootstrap_NonHAUnseal(t *testing.T) {
	e := newBootstrapEnv(t)
	physBackend, _ := newInmemHABackends(t)
	c := createHACoreWith(t, physBackend, nil, "http://node1:8400", withBootstrapBlock(&config.BootstrapBlock{
		AutoAuthPath: "auth/ci/",
		Auths:        []*config.BootstrapAuth{e.jwtAuth("ci")},
		Groups:       []*config.BootstrapGroup{adminGroup("deployers", "ci")},
	}))
	defer c.Shutdown()
	_, sealKey := initAndUnsealCore(t, c)
	term := c.bootstrap.term
	require.NotNil(t, term, "started by the unseal")
	require.Eventually(t, func() bool { return c.bootstrap.last.Load() != nil && !term.running.Load() },
		3*time.Second, 10*time.Millisecond, "the first run ends")
	report := c.bootstrap.last.Load()
	for _, o := range report.Objects {
		assert.Equal(t, bootstrapApplied, o.Status, "%s %s: %s", o.Kind, o.Name, o.Error)
	}

	require.NoError(t, c.Seal())
	assert.Nil(t, c.bootstrap.term, "the seal stopped the worker")
	unsealCore(t, c, sealKey)
	require.NotNil(t, c.bootstrap.term, "the next unseal starts a new one")
	assert.NotSame(t, term, c.bootstrap.term)
}

// A seal stops a run that is in flight before it returns: preSeal stops it
// first of all, before the audit devices are torn down.
func TestBootstrap_SealStopsTheRun(t *testing.T) {
	entered := make(chan struct{}, 1)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(idp.Close)
	physBackend, _ := newInmemHABackends(t)
	c := createHACoreWith(t, physBackend, nil, "http://node1:8400", withBootstrapBlock(&config.BootstrapBlock{
		Auths: []*config.BootstrapAuth{{Type: "jwt", Path: "ci", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}},
	}))
	defer c.Shutdown()
	initAndUnsealCore(t, c)
	term := c.bootstrap.term
	require.NotNil(t, term)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached the IdP")
	}
	require.NoError(t, c.Seal())
	select {
	case <-term.done:
	default:
		t.Fatal("the seal returned before the run stopped")
	}
}

func reportObject(r *bootstrapReport, kind, name string) *bootstrapObject {
	for _, o := range r.Objects {
		if o.Kind == kind && o.Name == name {
			return o
		}
	}
	return &bootstrapObject{}
}

// A group changed between the run's comparison and its write is not
// overwritten: the conditional update answers 409, and the run compares it
// again and ends applied.
func TestBootstrap_GroupChangedDuringWrite(t *testing.T) {
	e := newBootstrapEnv(t)
	group := adminGroup("deployers", "ci")
	block := &config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{group}}
	e.declare(block)
	_, _ = e.apply()

	group.Description = "new"
	e.declare(block)
	var once atomic.Bool
	e.c.identityStore.beforeGroupUpdate = func() {
		if once.CompareAndSwap(false, true) {
			g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
			require.NoError(t, err)
			g.Description = "racing"
			storeGroupRaw(t, e.c, g)
		}
	}
	e.writes()
	objects, _ := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("group", "deployers")].Status, objects[objKey("group", "deployers")].Error)
	assert.Len(t, e.writes(), 2, "the first update is refused, the second lands")
	g, _, err := e.c.identityStore.GetGroup(e.ctx, "deployers")
	require.NoError(t, err)
	assert.Equal(t, "new", g.Description)
}

// A mount created and not configured (a crash between the two, or an older
// binary that dropped the mark) is owned and configured again by the next
// run, with no second create. A create refused because the API took the path
// in between never ends in an adoption.
func TestBootstrap_CreatedNotConfigured(t *testing.T) {
	e := newBootstrapEnv(t)
	require.NoError(t, e.c.mount(withBootstrapWrite(e.ctx, "x"), &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "ci/"}))
	ownAuthMount(t, e.c, e.ctx, "ci/", true, nil)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}})
	objects, _ := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status)
	writes := e.writes()
	require.Len(t, writes, 1)
	assert.Equal(t, "auth/ci/config", writes[0].Request.Path)
	_, _, mark := e.c.rootAuthMount("ci/")
	assert.NotNil(t, mark)

	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "taken/"}))
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci"), e.jwtAuth("taken")}})
	objects, _ = e.apply()
	assert.Equal(t, bootstrapConflict, objects[objKey("auth", "taken")].Status)
	_, state, _ := e.c.rootAuthMount("taken/")
	assert.Equal(t, mountAPI, state, "never adopted")
}

// stopBootstrap returns once the run has stopped: a write in flight is
// cancelled, and the worker's goroutine has ended. A second start in the same
// term starts nothing.
func TestBootstrap_StopWaitsForTheRun(t *testing.T) {
	e := newBootstrapEnv(t)
	entered := make(chan struct{}, 1)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(idp.Close)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{{Type: "jwt", Path: "ci",
		Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}}})
	e.c.startBootstrap(context.Background())
	term := e.c.bootstrap.term
	e.c.startBootstrap(context.Background())
	assert.Same(t, term, e.c.bootstrap.term, "the same term's worker")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached the IdP")
	}
	e.c.stopBootstrap()
	select {
	case <-term.done:
	default:
		t.Fatal("stopBootstrap returned before the run stopped")
	}
	assert.Nil(t, e.c.bootstrap.term)

	// WaitBootstrap, on a run held at the IdP, ends with its context.
	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	assert.ErrorIs(t, e.c.WaitBootstrap(ctx), context.DeadlineExceeded)
}

// WaitBootstrap returns once the term's first run has ended: nil when it
// applied every object, else an error naming each other one. Without a block
// it returns at once; with one and no term, it says so.
func TestBootstrap_WaitBootstrap(t *testing.T) {
	ctx := context.Background()
	e := newBootstrapEnv(t)
	e.declare(nil)
	require.NoError(t, e.c.WaitBootstrap(ctx), "no block")

	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}})
	assert.ErrorContains(t, e.c.WaitBootstrap(ctx), "no bootstrap run: the node isn't active")
	e.c.startBootstrap(ctx)
	require.NoError(t, e.c.WaitBootstrap(ctx))
	e.c.stopBootstrap()

	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci"), {Type: "jwt", Path: "down",
		Config: map[string]any{"jwks_url": "http://127.0.0.1:1/keys", "bound_audiences": "warden"}}}})
	e.c.startBootstrap(ctx)
	t.Cleanup(e.c.stopBootstrap)
	err := e.c.WaitBootstrap(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the bootstrap block was not applied:\nauth down: failed: ")
	assert.NotContains(t, err.Error(), "auth ci", "applied")
	e.c.stopBootstrap()

	// A group the block no longer declares, removed, is what the run was for.
	b := e.c.bootstrap
	term := func() *bootstrapTerm {
		tm := newBootstrapTerm(context.Background(), func() {})
		b.mu.Lock()
		b.term = tm
		b.mu.Unlock()
		return tm
	}
	tm := term()
	tm.first = &bootstrapReport{Objects: []*bootstrapObject{
		{Kind: bootstrapKindAuth, Name: "ci", Status: bootstrapApplied},
		{Kind: bootstrapKindGroup, Name: "old", Status: bootstrapRemoved},
	}}
	close(tm.ran)
	require.NoError(t, e.c.WaitBootstrap(ctx))

	// A worker that stopped before its first run ended fails the wait, even
	// with an applied report from an earlier worker in hand.
	b.last.Store(tm.first)
	tm = term()
	close(tm.done)
	assert.ErrorContains(t, e.c.WaitBootstrap(ctx), "the bootstrap run stopped before it ended")
	b.mu.Lock()
	b.term = nil
	b.mu.Unlock()
}

// A final failure is tried again, with the transient backoff, while no group
// grants warden-admin or warden-root, since nobody can call sys/bootstrap/apply then:
// a first boot whose IdP sits behind an ingress answering 404 until the IdP is
// up ends applied with no restart. Once a group grants warden-admin, someone
// can call apply, and a final failure waits for it.
func TestBootstrap_FinalRetriedWhileNobodyCanApply(t *testing.T) {
	e := newBootstrapEnv(t)
	var up atomic.Bool
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusNotFound) // the ingress, before the IdP
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(idp.Close)
	auth := &config.BootstrapAuth{Type: "jwt", Path: "ci", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	objects, retry := e.apply()
	require.Equal(t, bootstrapFailed, objects[objKey("auth", "ci")].Status)
	require.False(t, objects[objKey("auth", "ci")].transient, "a 404 is final")
	require.False(t, retry)
	require.False(t, e.c.operatorGranted(e.ctx))

	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	time.Sleep(50 * time.Millisecond)
	up.Store(true)
	require.Eventually(t, func() bool {
		r := e.c.bootstrap.last.Load()
		return r != nil && reportStatus(r, "group", "deployers") == bootstrapApplied
	}, 5*time.Second, 10*time.Millisecond, "tried again with no apply")
	assert.True(t, e.c.operatorGranted(e.ctx))
	e.c.stopBootstrap()

	up.Store(false)
	bad := &config.BootstrapAuth{Type: "jwt", Path: "other", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{auth, bad},
		Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	e.c.startBootstrap(context.Background())
	require.Eventually(t, func() bool { return e.c.bootstrap.last.Load() != nil }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, bootstrapFailed, reportStatus(e.c.bootstrap.last.Load(), "auth", "other"))
	e.writes()
	time.Sleep(200 * time.Millisecond) // five times retryMax
	assert.Empty(t, e.writes(), "a group grants warden-admin: the failure waits for apply")
}

// A run whose term ends stops at the next object and reports nothing: what
// it didn't send would fail for that reason alone. A term starts with no
// report of this node's from an earlier term, which the status cache, another
// node's maybe, may have outdated.
func TestBootstrap_RunStoppedWithTheTerm(t *testing.T) {
	e := newBootstrapEnv(t)
	entered := make(chan struct{}, 1)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(idp.Close)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{
		{Type: "jwt", Path: "slow", Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}},
		e.jwtAuth("next"),
	}})
	e.c.bootstrap.last.Store(&bootstrapReport{Hash: "an earlier term's"})
	e.c.startBootstrap(context.Background())
	assert.Nil(t, e.c.bootstrap.last.Load(), "a new term shows the status cache, not an earlier term's report")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached the IdP")
	}
	e.c.stopBootstrap()
	assert.Nil(t, e.c.bootstrap.last.Load(), "no report")
	assert.Nil(t, e.c.readBootstrapStatus(e.ctx), "nothing cached")
	entry, _, _ := e.c.rootAuthMount("next/")
	assert.Nil(t, entry, "the next object was never tried")
}

// A run that panics is logged and tried again with backoff: the worker, and
// the term's retries, go on.
func TestBootstrap_PanicTriedAgain(t *testing.T) {
	e := newBootstrapEnv(t)
	logs := &lockedBuffer{}
	e.c.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.ErrorLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	e.declare(&config.BootstrapBlock{})
	e.c.bootstrap.block.Auths = []*config.BootstrapAuth{nil} // r.auth(nil) panics
	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	term := e.c.bootstrap.term
	require.Eventually(t, func() bool {
		return strings.Count(logs.String(), "bootstrap: the run stopped on a panic; it is tried again") >= 2
	}, 5*time.Second, 10*time.Millisecond)
	select {
	case <-term.done:
		t.Fatal("the worker stopped")
	default:
	}
}

// storedConfigString is the stored config entry of root's auth mount at path.
func storedConfigString(t *testing.T, c *Core, path string) string {
	t.Helper()
	b, err := c.storedAuthConfig(rootCtx(), path, "config")
	require.NoError(t, err)
	return string(b)
}

// sys/bootstrap shows the declared objects pending before any run, then the
// last run's outcome: the block's hash, when and by which node, and each
// object's status, with no config value. Both paths are refused outside the
// root namespace.
func TestBootstrap_Status(t *testing.T) {
	e := newBootstrapEnv(t)
	e.c.redirectAddr = "https://warden-1.example.com:8400"
	e.declare(&config.BootstrapBlock{AutoAuthPath: "auth/ci/",
		Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}, Groups: []*config.BootstrapGroup{adminGroup("deployers", "ci")}})
	read := func() map[string]any {
		t.Helper()
		resp := roleRequest(t, e.c, e.ctx, logical.ReadOperation, "bootstrap", nil)
		require.Nil(t, resp.Err)
		return resp.Data
	}

	data := read()
	assert.Equal(t, true, data["configured"])
	assert.NotContains(t, data, "applied_hash", "no run yet")
	var kinds []string
	for _, o := range data["objects"].([]*bootstrapObject) {
		kinds = append(kinds, o.Kind+" "+o.Name)
		assert.Equal(t, bootstrapPending, o.Status)
	}
	assert.Equal(t, []string{"auth ci", "setting auto_auth_path", "group deployers"}, kinds, "in the order a run reaches them")

	_, _ = e.apply()
	data = read()
	assert.Equal(t, shortHash(e.c.bootstrap.hash), data["applied_hash"])
	assert.Equal(t, "https://warden-1.example.com:8400", data["applied_by"])
	for _, o := range data["objects"].([]*bootstrapObject) {
		assert.Equal(t, bootstrapApplied, o.Status, o.Name)
		assert.False(t, o.Since.IsZero())
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `{"kind":"auth","name":"ci","type":"jwt","status":"applied","since":`)
	assert.NotContains(t, string(raw), "PUBLIC KEY", "no config value")
	assert.NotContains(t, string(raw), "jwt_validation_pubkeys")

	require.NoError(t, e.c.namespaceStore.SetNamespace(rootCtx(), &namespace.Namespace{Path: "acme/"}))
	root := asRoot
	for method, path := range map[string]string{http.MethodGet: "/v1/acme/sys/bootstrap", http.MethodPut: "/v1/acme/sys/bootstrap/apply"} {
		resp := roleHTTP(t, e.c, root, method, path, nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
		assert.ErrorContains(t, resp.Err, "operation unavailable in namespaces", path)
	}
}

// apply answers 400 without a block. Otherwise it starts one run, everything
// tried again. What preflight resolved at the start is what every run
// applies, never read again: a rewritten CA file changes nothing, while a
// rewritten secret is written by the next run.
func TestBootstrap_Apply(t *testing.T) {
	e := newBootstrapEnv(t)
	e.declare(nil)
	resp := roleRequest(t, e.c, e.ctx, logical.UpdateOperation, "bootstrap/apply", nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.ErrorContains(t, resp.Err, "this server's config has no bootstrap block: there is nothing to apply")

	dir := t.TempDir()
	caFile, secretFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "reviewer")
	_, _, caPEM := spiffeMintCA(t)
	_, _, otherCA := spiffeMintCA(t)
	require.NoError(t, os.WriteFile(caFile, []byte(caPEM), 0o600))
	require.NoError(t, os.WriteFile(secretFile, []byte("reviewer-1"), 0o600))
	pf := PreflightBootstrap(BootstrapPreflightInput{Audits: 1,
		Methods: map[string]authhelper.Description{"kubernetes": authk8s.Description()},
		Block: &config.BootstrapBlock{Auths: []*config.BootstrapAuth{{Type: "kubernetes", Path: "k8s", Config: map[string]any{
			"kubernetes_host": "https://10.0.0.1:6443", "kubernetes_ca_cert": "file://" + caFile,
			"token_reviewer_jwt": "file://" + secretFile, "bound_audiences": "warden",
		}}}},
	})
	require.NoError(t, pf.Err())
	assert.Equal(t, strings.TrimSpace(caPEM), pf.Checked.Auths[0].Config["kubernetes_ca_cert"], "resolved at the start")
	assert.Equal(t, "file://"+secretFile, pf.Checked.Auths[0].Config["token_reviewer_jwt"], "a secret stays a reference")
	e.declare(pf.Checked)
	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	term := e.c.bootstrap.term
	ran := func(before *bootstrapReport) {
		t.Helper()
		require.Eventually(t, func() bool { return e.c.bootstrap.last.Load() != before && !term.running.Load() },
			5*time.Second, 5*time.Millisecond)
	}
	apply := func() map[string]any {
		t.Helper()
		resp := roleRequest(t, e.c, e.ctx, logical.UpdateOperation, "bootstrap/apply", nil)
		require.Nil(t, resp.Err)
		return resp.Data
	}
	ran(nil)
	require.Len(t, e.writes(), 2, "the activation's run creates and configures the mount")

	before := e.c.bootstrap.last.Load()
	assert.Equal(t, true, apply()["started"])
	ran(before)
	assert.Empty(t, e.writes(), "nothing changed")

	require.NoError(t, os.WriteFile(caFile, []byte(otherCA), 0o600))
	before = e.c.bootstrap.last.Load()
	apply()
	ran(before)
	assert.Empty(t, e.writes(), "a non-sensitive file is read once, at the start")
	assert.Contains(t, readAuthConfig(t, e.c, "k8s/")["kubernetes_ca_cert"], strings.TrimSpace(caPEM)[30:90])

	require.NoError(t, os.WriteFile(secretFile, []byte("reviewer-2"), 0o600))
	before = e.c.bootstrap.last.Load()
	apply()
	ran(before)
	assert.Len(t, e.writes(), 1, "a secret is read at every run")
	assert.Contains(t, storedConfigString(t, e.c, "k8s/"), "reviewer-2")
}

// An apply while a run is going on starts none, and says so. The run is held
// at the IdP the declared jwt mount names, so the apply lands during it.
func TestBootstrap_ApplyDuringARun(t *testing.T) {
	e := newBootstrapEnv(t)
	entered := make(chan struct{}, 1)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(idp.Close)
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{{Type: "jwt", Path: "ci",
		Config: map[string]any{"jwks_url": idp.URL, "bound_audiences": "warden"}}}})
	e.c.startBootstrap(context.Background())
	t.Cleanup(e.c.stopBootstrap)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the run never reached the IdP")
	}

	resp := roleRequest(t, e.c, e.ctx, logical.UpdateOperation, "bootstrap/apply", nil)
	require.Nil(t, resp.Err)
	assert.Equal(t, false, resp.Data["started"])
	assert.Contains(t, respWarnings(resp), "a run is going on; none was started: read sys/bootstrap once it ends")
}

// The status cache carries the last run to the log line of the next run and
// to sys/bootstrap until a node's own run ends. It decides nothing: a missing
// or unreadable entry, or one of another format, changes nothing but the log
// line. A run that writes nothing leaves it as it is.
func TestBootstrap_StatusCache(t *testing.T) {
	e := newBootstrapEnv(t)
	logs := &lockedBuffer{}
	e.c.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.InfoLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	e.c.redirectAddr = "https://warden-1.example.com:8400"
	require.NoError(t, e.c.barrier.Put(e.ctx, &sdklogical.StorageEntry{Key: bootstrapStatusPath, Value: []byte("{")}))
	e.declare(&config.BootstrapBlock{Auths: []*config.BootstrapAuth{e.jwtAuth("ci")}})
	hash := shortHash(e.c.bootstrap.hash)

	objects, _ := e.apply()
	assert.Equal(t, bootstrapApplied, objects[objKey("auth", "ci")].Status, "an unreadable cache changes nothing")
	assert.Contains(t, logs.String(), "bootstrap: applying "+hash)
	assert.NotContains(t, logs.String(), " over ")
	cached := e.c.readBootstrapStatus(e.ctx)
	require.NotNil(t, cached, "written by a run that wrote")
	assert.Equal(t, "https://warden-1.example.com:8400", cached.By)
	assert.Equal(t, e.c.bootstrap.hash, cached.Hash)

	// Another node becomes active: until its own run ends, sys/bootstrap
	// shows the last one, from the cache, and its run names it.
	e.c.bootstrap.last.Store(nil)
	e.c.redirectAddr = "https://warden-2.example.com:8400"
	resp := roleRequest(t, e.c, e.ctx, logical.ReadOperation, "bootstrap", nil)
	require.Nil(t, resp.Err)
	assert.Equal(t, "https://warden-1.example.com:8400", resp.Data["applied_by"])
	_, _ = e.apply()
	assert.Contains(t, logs.String(), fmt.Sprintf("bootstrap: applying %s over %s (applied by https://warden-1.example.com:8400 at ", hash, hash))
	assert.Equal(t, "https://warden-1.example.com:8400", e.c.readBootstrapStatus(e.ctx).By, "a run that writes nothing leaves it")

	require.NoError(t, e.c.barrier.Put(e.ctx, &sdklogical.StorageEntry{Key: bootstrapStatusPath, Value: []byte(`{"format":2}`)}))
	assert.Nil(t, e.c.readBootstrapStatus(e.ctx), "another format is ignored")
}
