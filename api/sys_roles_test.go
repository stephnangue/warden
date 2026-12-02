package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// roleServer answers every request with status and body and records the last
// request's method, path, query and decoded JSON body.
type roleServer struct {
	method, path string
	query        url.Values
	body         map[string]any
}

func newRoleServer(t *testing.T, status int, respBody string) (*Client, *roleServer) {
	t.Helper()
	rec := &roleServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.method, rec.path, rec.query = r.Method, r.URL.Path, r.URL.Query()
		rec.body = nil
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			require.NoError(t, json.Unmarshal(raw, &rec.body))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)

	cfg := DefaultConfig()
	cfg.Address = srv.URL
	client, err := NewClient(cfg)
	require.NoError(t, err)
	return client, rec
}

const deployRoleJSON = `{"data":{
	"name":"deploy",
	"description":"Deploys from acme CI",
	"policies":["deploy"],
	"cred_spec_name":"deploy-role",
	"skill":"aws",
	"provider_path":"aws/",
	"metadata":{"team":"platform"},
	"hash":"abc123",
	"created_at":"2026-10-20T10:00:00Z",
	"updated_at":"2026-10-20T10:00:00Z",
	"warnings":["policy \"deploy\" does not exist yet"]
}}`

func strPtr(s string) *string { return &s }

func TestSys_CreateRole(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusCreated, deployRoleJSON)

	role, err := client.Sys().CreateRole("deploy", &RoleInput{
		Description:  strPtr("Deploys from acme CI"),
		Policies:     []string{"deploy"},
		CredSpecName: strPtr("deploy-role"),
		ProviderPath: strPtr("aws/"),
		Metadata:     map[string]string{"team": "platform"},
	})
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, rec.method)
	assert.Equal(t, "/v1/sys/roles/deploy", rec.path)
	assert.Equal(t, map[string]any{
		"description":    "Deploys from acme CI",
		"policies":       []any{"deploy"},
		"cred_spec_name": "deploy-role",
		"provider_path":  "aws/",
		"metadata":       map[string]any{"team": "platform"},
	}, rec.body, "only the fields the input sets are sent")

	assert.Equal(t, "deploy", role.Name)
	assert.Equal(t, []string{"deploy"}, role.Policies)
	assert.Equal(t, "aws/", role.ProviderPath)
	assert.Equal(t, "aws", role.Skill)
	assert.Equal(t, map[string]string{"team": "platform"}, role.Metadata)
	assert.Equal(t, "abc123", role.Hash)
	assert.Equal(t, 2026, role.CreatedAt.Year())
	assert.Equal(t, []string{`policy "deploy" does not exist yet`}, role.Warnings)
}

func TestSys_ReadRole(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, deployRoleJSON)

	role, err := client.Sys().ReadRole("deploy")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/roles/deploy", rec.path)
	assert.Equal(t, "Deploys from acme CI", role.Description)
	assert.Equal(t, "deploy-role", role.CredSpecName)
}

func TestSys_ReadRole_NotFound(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusNotFound, `{"errors":["role \"deploy\" not found"]}`)

	_, err := client.Sys().ReadRole("deploy")
	require.Error(t, err)
	var respErr *ResponseError
	require.ErrorAs(t, err, &respErr)
	assert.Equal(t, http.StatusNotFound, respErr.StatusCode)
}

func TestSys_UpdateRole(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, deployRoleJSON)

	// An empty, non-nil list and an empty string clear; nil fields are not sent.
	_, err := client.Sys().UpdateRole("deploy", &RoleInput{
		Policies:     []string{},
		CredSpecName: strPtr(""),
		ExpectedHash: "abc123",
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, rec.method)
	assert.Equal(t, "/v1/sys/roles/deploy", rec.path)
	assert.Equal(t, map[string]any{
		"policies":       []any{},
		"cred_spec_name": "",
		"expected_hash":  "abc123",
	}, rec.body)
}

// GovernedOnly is sent when set, false included, and read back.
func TestSys_RoleGovernedOnly(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{"name":"prod-deploy","policies":[],"governed_only":true}}`)
	yes, no := true, false

	role, err := client.Sys().UpdateRole("prod-deploy", &RoleInput{GovernedOnly: &yes})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"governed_only": true}, rec.body)
	assert.True(t, role.GovernedOnly)

	_, err = client.Sys().UpdateRole("prod-deploy", &RoleInput{GovernedOnly: &no})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"governed_only": false}, rec.body)

	_, err = client.Sys().UpdateRole("prod-deploy", &RoleInput{Description: strPtr("x")})
	require.NoError(t, err)
	assert.NotContains(t, rec.body, "governed_only", "nil keeps the stored value")
}

func TestSys_RoleKeyProofOnly(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{"name":"prod-deploy","policies":[],"key_proof_only":true}}`)
	yes, no := true, false

	role, err := client.Sys().UpdateRole("prod-deploy", &RoleInput{KeyProofOnly: &yes})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"key_proof_only": true}, rec.body)
	assert.True(t, role.KeyProofOnly)

	_, err = client.Sys().UpdateRole("prod-deploy", &RoleInput{KeyProofOnly: &no})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"key_proof_only": false}, rec.body)

	_, err = client.Sys().UpdateRole("prod-deploy", &RoleInput{Description: strPtr("x")})
	require.NoError(t, err)
	assert.NotContains(t, rec.body, "key_proof_only", "nil keeps the stored value")
}

func TestSys_UpdateRole_Conflict(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusConflict, `{"errors":["role \"deploy\" changed since it was read"]}`)

	_, err := client.Sys().UpdateRole("deploy", &RoleInput{Description: strPtr("x"), ExpectedHash: "stale"})
	var respErr *ResponseError
	require.ErrorAs(t, err, &respErr)
	assert.Equal(t, http.StatusConflict, respErr.StatusCode)
}

func TestSys_DeleteRole(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{"name":"deploy"}}`)

	warnings, err := client.Sys().DeleteRole("deploy", "")
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, http.MethodDelete, rec.method)
	assert.Equal(t, "/v1/sys/roles/deploy", rec.path)
	assert.Empty(t, rec.query.Get("expected_hash"))

	_, err = client.Sys().DeleteRole("deploy", "abc123")
	require.NoError(t, err)
	assert.Equal(t, "abc123", rec.query.Get("expected_hash"))
}

func TestSys_DeleteRole_WarningsNameGroups(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusOK, `{"data":{"name":"deploy","warnings":[
		"groups still list \"deploy\": ci (they grant nothing until the role is re-created)"
	]}}`)

	warnings, err := client.Sys().DeleteRole("deploy", "")
	require.NoError(t, err)
	assert.Equal(t, []string{`groups still list "deploy": ci (they grant nothing until the role is re-created)`}, warnings)
}

// A delete that answers warnings alone, with no data, still returns them.
func TestSys_DeleteRole_WarningsWithoutData(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusOK, `{"warnings":["Endpoint ignored these unrecognized parameters: [force]"]}`)

	warnings, err := client.Sys().DeleteRole("deploy", "")
	require.NoError(t, err)
	assert.Equal(t, []string{"Endpoint ignored these unrecognized parameters: [force]"}, warnings)
}

// A typed write output carries the response's own warnings beside its data's,
// each once: a parameter the endpoint ignored is reported, not lost.
func TestSys_TypedWritesCarryResponseWarnings(t *testing.T) {
	const body = `{"data":{"name":"x","warnings":["in data"]},` +
		`"warnings":["in data","Endpoint ignored these unrecognized parameters: [max_age]"]}`
	want := []string{"in data", "Endpoint ignored these unrecognized parameters: [max_age]"}
	client, _ := newRoleServer(t, http.StatusOK, body)

	role, err := client.Sys().UpdateRole("x", &RoleInput{})
	require.NoError(t, err)
	assert.Equal(t, want, role.Warnings, "role")

	group, err := client.Sys().UpdateGroup("x", &GroupInput{})
	require.NoError(t, err)
	assert.Equal(t, want, group.Warnings, "group")

	entity, err := client.Sys().UpdateEntity("x", &EntityInput{})
	require.NoError(t, err)
	assert.Equal(t, want, entity.Warnings, "entity")

	cfg, err := client.Sys().WriteIdentityConfig(&IdentityConfigInput{})
	require.NoError(t, err)
	assert.Equal(t, want, cfg.Warnings, "identity config")
}

func TestSys_ListRoles(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{
		"keys":["deploy","read-secrets"],
		"roles":[
			{"name":"deploy","policies":["deploy"],"provider_path":"aws/"},
			{"name":"read-secrets","policies":[],"provider_path":"vault/"}
		]
	}}`)

	roles, err := client.Sys().ListRoles("")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/roles", rec.path)
	assert.Equal(t, "true", rec.query.Get("warden-list"))
	assert.Empty(t, rec.query.Get("provider_path"))
	require.Len(t, roles, 2)
	assert.Equal(t, "deploy", roles[0].Name)
	assert.Equal(t, "vault/", roles[1].ProviderPath)

	_, err = client.Sys().ListRoles("aws/")
	require.NoError(t, err)
	assert.Equal(t, "aws/", rec.query.Get("provider_path"))
}

func TestSys_ListRoles_Empty(t *testing.T) {
	client, _ := newRoleServer(t, http.StatusOK, `{"data":{"keys":[],"roles":[]}}`)

	roles, err := client.Sys().ListRoles("")
	require.NoError(t, err)
	assert.Empty(t, roles)
}
