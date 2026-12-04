package core

import (
	"net/http"
	"slices"
	"testing"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMountURL(t *testing.T) {
	cases := []struct {
		name      string
		ns        *namespace.Namespace
		mountPath string
		want      string
	}{
		{
			name:      "root namespace",
			ns:        namespace.RootNamespace,
			mountPath: "aws/",
			want:      "/v1/aws/",
		},
		{
			name:      "sub-namespace",
			ns:        &namespace.Namespace{Path: "team-data/"},
			mountPath: "aws/",
			want:      "/v1/team-data/aws/",
		},
		{
			name:      "nested namespace",
			ns:        &namespace.Namespace{Path: "team-data/sub-team/"},
			mountPath: "vault/",
			want:      "/v1/team-data/sub-team/vault/",
		},
		{
			name:      "nil namespace falls back to no prefix",
			ns:        nil,
			mountPath: "aws/",
			want:      "/v1/aws/",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mountURL(tc.ns, tc.mountPath)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSystemBackend_PathProviders(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	paths := backend.pathProviders()
	require.Len(t, paths, 3)

	// Check providers/{path}/tune path — must be first so it wins routing
	// against the generic providers/{path} pattern.
	assert.Equal(t, "providers/"+framework.MatchAllRegex("path")+"/tune", paths[0].Pattern)
	assert.Contains(t, paths[0].Fields, "path")
	assert.Contains(t, paths[0].Fields, "description")

	// Check providers/{path} path
	assert.Equal(t, "providers/"+framework.MatchAllRegex("path"), paths[1].Pattern)
	assert.Contains(t, paths[1].Fields, "path")
	assert.Contains(t, paths[1].Fields, "type")
	assert.Contains(t, paths[1].Fields, "description")
	assert.Contains(t, paths[1].Fields, "config")

	// Check providers/ list path
	assert.Equal(t, "providers/?$", paths[2].Pattern)
}

func TestSystemBackend_HandleProviderCreate(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// Register mock provider factory
	core.providers["mock"] = MockProviderFactory

	schema := backend.pathProviders()[1].Fields
	raw := map[string]interface{}{
		"path":        "test-provider",
		"type":        "mock",
		"description": "Test provider",
		"config":      map[string]interface{}{"key": "value"},
	}

	req := createTestRequest(logical.CreateOperation, "providers/test-provider", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderCreate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Contains(t, resp.Data, "accessor")
	assert.Equal(t, "test-provider/", resp.Data["path"])
}

func TestSystemBackend_HandleProviderCreate_InvalidPath(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathProviders()[1].Fields
	raw := map[string]interface{}{
		"path": "sys/invalid", // Reserved path
		"type": "mock",
	}

	req := createTestRequest(logical.CreateOperation, "providers/sys/invalid", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderCreate(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// A provider of a type the server does not have, or of no type, is a bad
// request, and nothing is mounted.
func TestSystemBackend_HandleProviderCreate_UnsupportedType(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathProviders()[1].Fields

	for _, tc := range []struct {
		name string
		typ  any
		want string
	}{
		{"unknown", "unsupported", "provider type not supported: unsupported"},
		{"empty", "", "type is required"},
		{"absent", nil, "type is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]any{"path": "test-provider"}
			if tc.typ != nil {
				raw["type"] = tc.typ
			}
			resp, err := backend.handleProviderCreate(ctx, createTestRequest(logical.CreateOperation, "providers/test-provider", raw),
				createFieldData(schema, raw))
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Contains(t, resp.Err.Error(), tc.want)
		})
	}

	entry, err := backend.core.mounts.findByPath(ctx, "test-provider/")
	require.NoError(t, err)
	assert.Nil(t, entry)
}

func TestSystemBackend_HandleProviderRead(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// First create a provider mount
	core.providers["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "test-provider/",
		Description: "Test provider",
	}
	err := core.mount(ctx, entry)
	require.NoError(t, err)

	// Now read it
	schema := backend.pathProviders()[1].Fields
	raw := map[string]interface{}{
		"path": "test-provider",
	}

	req := createTestRequest(logical.ReadOperation, "providers/test-provider", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "mock", resp.Data["type"])
	assert.Equal(t, "test-provider/", resp.Data["path"])
	// The agent-facing URL must come back with the namespace baked in so
	// agents don't have to do string surgery on $WARDEN_NAMESPACE + path.
	assert.Equal(t, "/v1/test-provider/", resp.Data["mount_url"])
}

func TestSystemBackend_HandleProviderRead_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathProviders()[1].Fields
	raw := map[string]interface{}{
		"path": "nonexistent",
	}

	req := createTestRequest(logical.ReadOperation, "providers/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderRead(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleProviderDelete(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// First create a provider mount
	core.providers["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "test-provider/",
		Description: "Test provider",
	}
	err := core.mount(ctx, entry)
	require.NoError(t, err)

	// Now delete it
	schema := backend.pathProviders()[1].Fields
	raw := map[string]interface{}{
		"path": "test-provider",
	}

	req := createTestRequest(logical.DeleteOperation, "providers/test-provider", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderDelete(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully unmounted")
}

// A provider delete disables a provider and nothing else: on a path that holds
// only an auth method it is 404 and the auth method stays. It used to fall
// through to the auth method, so warden-provider-admin could disable any auth
// method, and a delete repeated for a provider already gone disabled the auth
// method of the same name.
func TestSystemBackend_HandleProviderDelete_NeverAnAuthMethod(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.providers["mock"] = MockProviderFactory
	core.authMethods["mock"] = MockProviderFactory

	auth := &MountEntry{Class: mountClassAuth, Type: "mock", Path: "agents/"}
	require.NoError(t, core.mount(ctx, auth))
	provider := &MountEntry{Class: mountClassProvider, Type: "mock", Path: "kubernetes/"}
	require.NoError(t, core.mount(ctx, provider))
	sameName := &MountEntry{Class: mountClassAuth, Type: "mock", Path: "kubernetes/"}
	require.NoError(t, core.mount(ctx, sameName))

	deleteProvider := func(path string) *logical.Response {
		t.Helper()
		raw := map[string]interface{}{"path": path}
		resp, err := backend.handleProviderDelete(ctx,
			createTestRequest(logical.DeleteOperation, "providers/"+path, raw),
			createFieldData(backend.pathProviders()[1].Fields, raw))
		require.NoError(t, err)
		require.NotNil(t, resp)
		return resp
	}
	authExists := func(uuid string) bool {
		core.authLock.RLock()
		defer core.authLock.RUnlock()
		return slices.ContainsFunc(core.auth.Entries, func(e *MountEntry) bool { return e.UUID == uuid })
	}

	resp := deleteProvider("agents")
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "an auth method alone at the path")
	assert.True(t, authExists(auth.UUID), "the auth method stays")

	resp = deleteProvider("kubernetes")
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the provider of the shared name")
	assert.True(t, authExists(sameName.UUID), "the auth method of the same name stays")

	resp = deleteProvider("kubernetes")
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "the provider is already gone")
	assert.True(t, authExists(sameName.UUID), "a repeated provider delete never reaches the auth method")
}

func TestSystemBackend_HandleProviderList(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	// Create provider mounts
	core.providers["mock"] = MockProviderFactory

	entry1 := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "provider1/",
		Description: "Provider 1",
	}
	entry2 := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "provider2/",
		Description: "Provider 2",
	}
	require.NoError(t, core.mount(ctx, entry1))
	require.NoError(t, core.mount(ctx, entry2))

	// List provider mounts
	schema := backend.pathProviders()[2].Fields
	raw := map[string]interface{}{}

	req := createTestRequest(logical.ListOperation, "providers/", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handleProviderList(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	mounts, ok := resp.Data["mounts"].(map[string]any)
	require.True(t, ok)
	assert.Len(t, mounts, 2)

	// Every entry must carry a mount_url that agents can prepend
	// $WARDEN_ADDR to without further string manipulation, and a
	// `path` field that mirrors the map key so JSON-streaming
	// consumers can hand it straight to X-Warden-Provider.
	for path, entry := range mounts {
		em, ok := entry.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "/v1/"+path, em["mount_url"],
			"mount_url for %q should be /v1/%s", path, path)
		assert.Equal(t, path, em["path"],
			"path field for %q should equal the map key", path)
	}
}

func TestSystemBackend_HandleProviderTune(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.providers["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "test-provider/",
		Description: "old description",
	}
	require.NoError(t, core.mount(ctx, entry))

	// paths[0] is the tune schema (path + description).
	tuneSchema := backend.pathProviders()[0].Fields
	raw := map[string]interface{}{
		"path":        "test-provider",
		"description": "new description",
	}
	req := createTestRequest(logical.CreateOperation, "providers/test-provider/tune", raw)
	resp, err := backend.handleProviderTune(ctx, req, createFieldData(tuneSchema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "new description", resp.Data["description"])

	// The change must be visible to a subsequent read.
	readSchema := backend.pathProviders()[1].Fields
	readRaw := map[string]interface{}{"path": "test-provider"}
	readReq := createTestRequest(logical.ReadOperation, "providers/test-provider", readRaw)
	readResp, err := backend.handleProviderRead(ctx, readReq, createFieldData(readSchema, readRaw))
	require.NoError(t, err)
	assert.Equal(t, "new description", readResp.Data["description"])
}

func TestSystemBackend_HandleProviderTune_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	tuneSchema := backend.pathProviders()[0].Fields
	raw := map[string]interface{}{
		"path":        "nonexistent",
		"description": "x",
	}
	req := createTestRequest(logical.CreateOperation, "providers/nonexistent/tune", raw)
	resp, err := backend.handleProviderTune(ctx, req, createFieldData(tuneSchema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandleProviderTune_OmittedDescriptionNoOp(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.providers["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "test-provider/",
		Description: "keep me",
	}
	require.NoError(t, core.mount(ctx, entry))

	// No "description" key: the existing value must survive untouched.
	tuneSchema := backend.pathProviders()[0].Fields
	raw := map[string]interface{}{
		"path": "test-provider",
	}
	req := createTestRequest(logical.CreateOperation, "providers/test-provider/tune", raw)
	resp, err := backend.handleProviderTune(ctx, req, createFieldData(tuneSchema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "keep me", resp.Data["description"])
}

func TestSystemBackend_HandleProviderTune_ClearDescription(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)
	core.providers["mock"] = MockProviderFactory

	entry := &MountEntry{
		Class:       mountClassProvider,
		Type:        "mock",
		Path:        "test-provider/",
		Description: "remove me",
	}
	require.NoError(t, core.mount(ctx, entry))

	// An explicit empty description clears the field.
	tuneSchema := backend.pathProviders()[0].Fields
	raw := map[string]interface{}{
		"path":        "test-provider",
		"description": "",
	}
	req := createTestRequest(logical.CreateOperation, "providers/test-provider/tune", raw)
	resp, err := backend.handleProviderTune(ctx, req, createFieldData(tuneSchema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "", resp.Data["description"])
}
