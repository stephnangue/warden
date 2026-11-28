package core

import (
	"context"
	"net/http"
	"testing"

	certmethod "github.com/stephnangue/warden/auth/method/cert"
	"github.com/stephnangue/warden/framework"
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
