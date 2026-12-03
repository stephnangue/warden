package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	certmethod "github.com/stephnangue/warden/auth/method/cert"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSystemBackend_PathAuth(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	paths := backend.pathAuth()
	require.Len(t, paths, 2)

	// Check auth/{path} path
	assert.Equal(t, "auth/"+framework.MatchAllRegex("path"), paths[0].Pattern)
	assert.Contains(t, paths[0].Fields, "path")
	assert.Contains(t, paths[0].Fields, "type")
	assert.Contains(t, paths[0].Fields, "description")
	assert.Contains(t, paths[0].Fields, "config")

	// Check auth/ list path
	assert.Equal(t, "auth/?$", paths[1].Pattern)
}

func TestSystemBackend_HandleAuthCreate(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// Register mock auth backend factory
	core.authMethods["mock"] = MockProviderFactory

	schema := backend.pathAuth()[0].Fields
	raw := map[string]interface{}{
		"path":        "test-auth",
		"type":        "mock",
		"description": "Test auth method",
		"config":      map[string]interface{}{"key": "value"},
	}

	req := createTestRequest(logical.CreateOperation, "auth/test-auth", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleAuthCreate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Contains(t, resp.Data, "accessor")
	assert.Equal(t, "test-auth/", resp.Data["path"])
}

// An enable whose config holds the read mask is read output sent back: a new
// mount has nothing stored behind it, so it is refused rather than stored as
// the secret. Auth methods and providers alike.
func TestSystemBackend_EnableRefusesMaskedConfig(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.authMethods["mock"] = MockProviderFactory
	core.providers["mock"] = MockProviderFactory

	var authSchema map[string]*framework.FieldSchema
	for _, p := range backend.pathAuth() {
		if p.Fields["type"] != nil {
			authSchema = p.Fields
		}
	}
	require.NotNil(t, authSchema, "the enable path")
	raw := map[string]interface{}{
		"path":   "copied",
		"type":   "mock",
		"config": map[string]interface{}{"token_reviewer_jwt": maskMountConfigValue, "host": "https://kube"},
	}
	resp, err := backend.handleAuthCreate(ctx, createTestRequest(logical.CreateOperation, "auth/copied", raw),
		createFieldData(authSchema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
	assert.Contains(t, resp.Err.Error(), "config token_reviewer_jwt:")
	core.authLock.RLock()
	entry, err := core.auth.findByPath(ctx, "copied/")
	core.authLock.RUnlock()
	require.NoError(t, err)
	assert.Nil(t, entry, "nothing was mounted")

	raw["path"] = "copied-provider"
	resp, err = backend.handleProviderCreate(ctx, createTestRequest(logical.CreateOperation, "providers/copied-provider", raw),
		createFieldData(backend.pathProviders()[1].Fields, raw))
	require.NoError(t, err)
	require.NotNil(t, resp.Err)
	assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))

	assert.NoError(t, refuseMaskedMountConfig(map[string]any{"token_reviewer_jwt": "real", "n": 5}))
}

func TestSystemBackend_HandleAuthCreate_UnsupportedType(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathAuth()[0].Fields
	raw := map[string]interface{}{
		"path": "test-auth",
		"type": "unsupported",
	}

	req := createTestRequest(logical.CreateOperation, "auth/test-auth", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleAuthCreate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEqual(t, http.StatusCreated, resp.StatusCode)
}

func TestSystemBackend_HandleAuthRead(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// First create an auth mount
	core.authMethods["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassAuth,
		Type:        "mock",
		Path:        "test-auth/",
		Description: "Test auth",
	}
	err := core.mount(ctx, entry)
	require.NoError(t, err)

	// Now read it
	schema := backend.pathAuth()[0].Fields
	raw := map[string]interface{}{
		"path": "test-auth",
	}

	req := createTestRequest(logical.ReadOperation, "auth/test-auth", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleAuthRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "mock", resp.Data["type"])
	assert.Equal(t, "test-auth/", resp.Data["path"])
}

func TestSystemBackend_HandleAuthRead_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathAuth()[0].Fields
	raw := map[string]interface{}{
		"path": "nonexistent",
	}

	req := createTestRequest(logical.ReadOperation, "auth/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleAuthRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleAuthDelete(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// First create an auth mount
	core.authMethods["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassAuth,
		Type:        "mock",
		Path:        "test-auth/",
		Description: "Test auth",
	}
	err := core.mount(ctx, entry)
	require.NoError(t, err)
	// The namespace's auto_auth_path names another mount: no warning here.
	require.NoError(t, core.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "mock", Path: "ci/"}))
	setAutoAuthPath(t, core, ctx, "auth/ci/")

	// Now delete it
	schema := backend.pathAuth()[0].Fields
	del := func(path string) *logical.Response {
		raw := map[string]interface{}{"path": path}
		resp, err := backend.handleAuthDelete(ctx, createTestRequest(logical.DeleteOperation, "auth/"+path, raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}

	resp := del("test-auth")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully unmounted")
	assert.Empty(t, respWarnings(resp))

	// Disabling the namespace's auto_auth_path warns, and leaves the config
	// naming it: the mount is not refused, and the config is not written.
	resp = del("ci")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{"auth/ci/ is the namespace's auto_auth_path: no raw credential is admitted on the " +
		"namespace's own paths until auto_auth_path is set again with sys/identity/config (a mount enabled again " +
		"at the same path is a new mount, not named until then)"}, respWarnings(resp))
	cfg, err := core.identityStore.IdentityConfig(ctx)
	require.NoError(t, err)
	assert.Equal(t, "auth/ci/", cfg.AutoAuthPath)
}

// ownAuthMount sets the bootstrap block's ownership on the auth mount at path
// (relative to auth/) of ctx's namespace and stores it, as the block's run
// leaves it.
func ownAuthMount(t *testing.T, c *Core, ctx context.Context, path string, declarative bool, mark *logical.DeclaredMark) *MountEntry {
	t.Helper()
	entry := c.router.MatchingMountEntry(ctx, authRoutePrefix+path)
	require.NotNil(t, entry)
	c.authLock.Lock()
	defer c.authLock.Unlock()
	entry.setOwnership(declarative, mark)
	require.NoError(t, c.persistAuth(ctx, nil, c.auth, entry.UUID))
	return entry
}

// storedAuthEntry reads back the root namespace's auth mount entry uuid as
// storage holds it.
func storedAuthEntry(t *testing.T, c *Core, uuid string) *MountEntry {
	t.Helper()
	entry, err := c.fetchAndDecodeMountTableEntry(rootCtx(), NamespaceView(c.barrier, namespace.RootNamespace), coreAuthConfigPath, uuid)
	require.NoError(t, err)
	return entry
}

// An auth mount the bootstrap block owns is written by the block alone. A
// write to any of its control paths is refused with the ownership wording,
// root's included, once the request is authorized and audited, and never
// reaches the method; a token without the right gets 403. Its disable is
// refused by sys/auth and by any other route. A read passes, a sign-in
// through it works, and the bootstrap's own requests pass. Reads and lists
// show declarative. The first API write to a mount the block released drops
// the mark, in memory and in storage.
func TestSystemBackend_AuthMountOwnership(t *testing.T) {
	e := newJWTEnv(t, "")
	rec := &accessAuditRecorder{}
	e.c.auditManager = rec
	e.mount("jwt/", map[string]any{"facts": map[string]any{"sub": "sub"}})
	e.policy("read")
	grantRole(t, e.c, e.ctx, testGrant{Role: "reader", Policies: []string{"read"}, Mount: "auth/jwt/",
		Rule: map[string][]string{"sub": {"agent-*"}}})
	entry := ownAuthMount(t, e.c, e.ctx, "jwt/", true, &logical.DeclaredMark{Hash: "first-declaration"})
	root := asRoot

	send := func(ctx context.Context, method, path, token string, body string) (*logical.Response, error) {
		t.Helper()
		hr := httptest.NewRequest(method, "/v1/"+path, strings.NewReader(body))
		hr.Header.Set("Content-Type", "application/json")
		op := map[string]logical.Operation{http.MethodGet: logical.ReadOperation, http.MethodPut: logical.UpdateOperation,
			http.MethodDelete: logical.DeleteOperation}[method]
		req := &logical.Request{Operation: op, Path: path, HTTPRequest: hr}
		presentCredential(req, hr, token)
		return e.c.HandleRequest(ctx, req)
	}
	readConfig := func() map[string]any {
		t.Helper()
		resp, err := send(rootCtx(), http.MethodGet, "auth/jwt/config", root, "")
		require.NoError(t, err)
		require.Nil(t, resp.Err, "a read passes")
		return resp.Data
	}
	before := readConfig()

	const refusal = `auth mount "auth/jwt/" is owned by the server's bootstrap block; edit the server config and restart instead`
	for _, path := range []string{"auth/jwt/config", "auth/jwt/anything"} {
		resp, _ := send(rootCtx(), http.MethodPut, path, root, `{"bound_audiences": "other"}`)
		assert.Equal(t, http.StatusBadRequest, status(resp), path)
		require.NotNil(t, resp.Err, path)
		assert.Contains(t, resp.Err.Error(), refusal, path)
		assert.Equal(t, path, rec.requestFor(t, path).Request.Path, "%s: refused inside the audited request", path)
	}
	assert.Equal(t, before, readConfig(), "the method never saw the write")

	reader, err := e.c.tokenStore.GenerateToken(e.ctx, TypeServiceToken, &AuthData{
		PrincipalID: "reader", ExpireAt: time.Now().Add(time.Hour), Policies: []string{"read"}})
	require.NoError(t, err)
	resp, err := send(rootCtx(), http.MethodPut, "auth/jwt/config", reader.Data["token"], `{"bound_audiences": "other"}`)
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, status(resp), "no right to the path: refused before ownership is looked at")

	resp, _ = send(rootCtx(), http.MethodDelete, "sys/auth/jwt", root, "")
	assert.Equal(t, http.StatusBadRequest, status(resp))
	assert.Contains(t, resp.Err.Error(), refusal)
	assert.ErrorContains(t, e.c.unmount(e.ctx, "jwt/", mountClassAuth), refusal, "by any route")
	require.NotNil(t, e.c.router.MatchingMountEntry(e.ctx, "auth/jwt/"), "still mounted")

	req, _, err := e.request("jwt/", e.token("agent-1", ""), "reader")
	require.NoError(t, err, "a sign-in through an owned mount")
	assert.True(t, req.RoleGrant().Granted())

	resp = roleRequest(t, e.c, e.ctx, logical.ReadOperation, "auth/jwt", nil)
	assert.Equal(t, true, resp.Data["declarative"])
	require.NoError(t, e.c.mount(e.ctx, &MountEntry{Class: mountClassAuth, Type: "jwt", Path: "api/"}))
	resp = roleRequest(t, e.c, e.ctx, logical.ListOperation, "auth", nil)
	mounts := resp.Data["mounts"].(map[string]any)
	assert.Equal(t, true, mounts["jwt/"].(map[string]any)["declarative"])
	assert.Equal(t, false, mounts["api/"].(map[string]any)["declarative"])
	assert.NotContains(t, mounts["jwt/"], "declared", "the mark never leaves the entry")

	bootstrap := withBootstrapWrite(rootCtx(), "second-declaration")
	resp, err = send(bootstrap, http.MethodPut, "auth/jwt/config", root, `{"bound_audiences": "from-the-block"}`)
	require.NoError(t, err, "the bootstrap's own write")
	assert.Nil(t, resp.Err)

	// Released, while this server's block declares it: its run takes it
	// back, so an API write is refused, as a create of a declared name is.
	ownAuthMount(t, e.c, e.ctx, "jwt/", false, &logical.DeclaredMark{Hash: "second-declaration", ReleasedAt: time.Now().UTC()})
	noBlock := e.c.bootstrap
	e.c.bootstrap = newBootstrapper(e.c, &config.BootstrapBlock{Auths: []*config.BootstrapAuth{{Type: "jwt", Path: "jwt"}}}, nil)
	resp, _ = send(rootCtx(), http.MethodPut, "auth/jwt/config", root, `{"bound_audiences": "mine"}`)
	assert.Equal(t, http.StatusBadRequest, status(resp))
	require.NotNil(t, resp.Err)
	assert.Contains(t, resp.Err.Error(), `auth mount "auth/jwt/" is declared by the server's bootstrap block, whose run takes it back from its release`)
	assert.Equal(t, mountReleased, entry.ownershipState(), "the mark is kept")
	e.c.bootstrap = noBlock

	resp, err = send(rootCtx(), http.MethodPut, "auth/jwt/config", root, `{"bound_audiences": "mine"}`)
	require.NoError(t, err, "a released mount no block here declares is written through the API")
	assert.Nil(t, resp.Err)
	assert.Equal(t, mountAPI, entry.ownershipState())
	assert.Nil(t, entry.Declared)
	stored := storedAuthEntry(t, e.c, entry.UUID)
	assert.False(t, stored.Declarative)
	assert.Nil(t, stored.Declared, "dropped in storage too: never re-adopted")
	assert.NotEqual(t, before, readConfig())

	ownAuthMount(t, e.c, e.ctx, "jwt/", true, nil)
	require.NoError(t, e.c.unmount(withBootstrapWrite(e.ctx, "third-declaration"), "jwt/", mountClassAuth),
		"the bootstrap removes its own mount")
}

// An auth mount path the bootstrap block declares can't be created through
// the API, nor one under or above it: "operators" and "operators/" are one
// name. Any other path can, the same path in another namespace too, and the
// bootstrap's own create passes.
func TestSystemBackend_AuthMountDeclaredNames(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.authMethods["mock"] = MockProviderFactory
	core.bootstrap = newBootstrapper(core, &config.BootstrapBlock{Auths: []*config.BootstrapAuth{
		{Type: "mock", Path: "operators"}, {Type: "mock", Path: "team/sso"}}}, nil)
	create := func(ctx context.Context, path string) *logical.Response {
		t.Helper()
		raw := map[string]any{"path": path, "type": "mock"}
		resp, err := backend.handleAuthCreate(ctx, createTestRequest(logical.CreateOperation, "auth/"+path, raw),
			createFieldData(backend.pathAuth()[0].Fields, raw))
		require.NoError(t, err)
		return resp
	}

	declared := `auth mount "auth/operators/" is declared by the server's bootstrap block, which creates it; edit the server config and restart instead`
	for path, want := range map[string]string{
		"operators":   declared,
		"operators/":  declared,
		"operators/x": `auth mount "auth/operators/x/" overlaps "auth/operators/", which the server's bootstrap block declares and creates; edit the server config and restart instead`,
		"team":        `auth mount "auth/team/" overlaps "auth/team/sso/", which the server's bootstrap block declares and creates; edit the server config and restart instead`,
	} {
		resp := create(ctx, path)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
		require.NotNil(t, resp.Err, path)
		assert.Equal(t, want, resp.Err.Error(), path)
	}
	for _, path := range []string{"other", "operatorsx"} {
		assert.Equal(t, http.StatusCreated, create(ctx, path).StatusCode, path)
	}

	require.NoError(t, core.namespaceStore.SetNamespace(rootCtx(), &namespace.Namespace{Path: "acme/"}))
	acme, err := core.namespaceStore.GetNamespaceByPath(rootCtx(), "acme/")
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, create(namespace.ContextWithNamespace(context.Background(), acme), "operators").StatusCode,
		"another namespace's mount of the same path")
	assert.Equal(t, http.StatusCreated, create(withBootstrapWrite(ctx, "h"), "operators").StatusCode, "the bootstrap's own create")
}

// sensitiveAuth is an auth backend that lists client_secret as sensitive.
type sensitiveAuth struct{ *mockAuthMethod }

func (sensitiveAuth) SensitiveConfigFields() []string { return []string{"client_secret"} }

// A sys/auth read masks, in the config the mount was created with, the fields
// its method lists as sensitive, and only those. A cert mount's
// trusted_ca_pem holds public certificates and reads in clear.
func TestSystemBackend_HandleAuthRead_MasksSensitiveConfig(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.authMethods["secretive"] = func(context.Context, *logical.BackendConfig) (logical.Backend, error) {
		return sensitiveAuth{newMockAuthMethod()}, nil
	}
	core.authMethods["cert"] = certmethod.Factory
	_, _, caPEM := spiffeMintCA(t)
	require.NoError(t, core.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "secretive", Path: "idp/",
		Config: map[string]any{"client_secret": "s3cret", "client_id": "warden"}}))
	require.NoError(t, core.mount(ctx, &MountEntry{Class: mountClassAuth, Type: "cert", Path: "pki/",
		Config: map[string]any{"trusted_ca_pem": caPEM}}))

	read := func(path string) map[string]any {
		raw := map[string]any{"path": path}
		resp, err := backend.handleAuthRead(ctx, createTestRequest(logical.ReadOperation, "auth/"+path, raw),
			createFieldData(backend.pathAuth()[0].Fields, raw))
		require.NoError(t, err)
		require.Nil(t, resp.Err)
		return resp.Data["config"].(map[string]any)
	}
	assert.Equal(t, map[string]any{"client_secret": maskMountConfigValue, "client_id": "warden"}, read("idp"))
	assert.Equal(t, map[string]any{"trusted_ca_pem": caPEM}, read("pki"))
}

func TestSystemBackend_HandleAuthList(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// Create auth mounts
	core.authMethods["mock"] = MockProviderFactory

	entry1 := &MountEntry{
		Class:       mountClassAuth,
		Type:        "mock",
		Path:        "auth1/",
		Description: "Auth 1",
	}
	entry2 := &MountEntry{
		Class:       mountClassAuth,
		Type:        "mock",
		Path:        "auth2/",
		Description: "Auth 2",
	}
	require.NoError(t, core.mount(ctx, entry1))
	require.NoError(t, core.mount(ctx, entry2))

	// List auth mounts
	schema := backend.pathAuth()[1].Fields
	raw := map[string]interface{}{}

	req := createTestRequest(logical.ListOperation, "auth/", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleAuthList(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	mounts, ok := resp.Data["mounts"].(map[string]any)
	require.True(t, ok)
	assert.Len(t, mounts, 2)
}
