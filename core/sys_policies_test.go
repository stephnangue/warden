package core

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"testing"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSystemBackend_PathPolicies(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	paths := backend.pathPolicies()
	// One CRUD path and one list path per policy type.
	require.Len(t, paths, 6)

	// Check policies/cbp/{name} path
	assert.Equal(t, "policies/cbp/"+framework.GenericNameRegex("name"), paths[0].Pattern)
	assert.Contains(t, paths[0].Fields, "name")
	assert.Contains(t, paths[0].Fields, "policy")
	assert.Contains(t, paths[0].Fields, "cas")

	// Check policies/cbp/ list path
	assert.Equal(t, "policies/cbp/?$", paths[1].Pattern)
	assert.Contains(t, paths[1].Fields, "prefix")

	// Check policies/mcp/{name} path
	assert.Equal(t, "policies/mcp/"+framework.GenericNameRegex("name"), paths[2].Pattern)
	assert.Contains(t, paths[2].Fields, "name")
	assert.Contains(t, paths[2].Fields, "policy")
	assert.Contains(t, paths[2].Fields, "cas")

	// Check policies/mcp/ list path
	assert.Equal(t, "policies/mcp/?$", paths[3].Pattern)
	assert.Contains(t, paths[3].Fields, "prefix")

	// Check policies/git/{name} path
	assert.Equal(t, "policies/git/"+framework.GenericNameRegex("name"), paths[4].Pattern)
	assert.Contains(t, paths[4].HelpDescription, "git push")

	// Check policies/git/ list path
	assert.Equal(t, "policies/git/?$", paths[5].Pattern)
}

// A git document goes through the real handlers to the git parser and the git
// view, and every write says that it is not enforced. A document of another type
// is refused there.
func TestSystemBackend_HandleGitPolicy(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)
	schema := backend.pathPolicies()[4].Fields
	const document = `
path "github/gateway/acme/*" {
  expiration = "2999-01-31T00:00:00Z"
  branch "main" {
    denied = ["update"]
  }
}
`
	raw := map[string]any{"name": "push", "policy": document}
	for op, h := range map[logical.Operation]framework.OperationFunc{
		logical.CreateOperation: backend.handlePolicyCreate(PolicyTypeGit), logical.UpdateOperation: backend.handlePolicyUpdate(PolicyTypeGit),
	} {
		resp, err := h(ctx, createTestRequest(op, "policies/git/push", raw), createFieldData(schema, raw))
		require.NoError(t, err)
		require.Nil(t, resp.Err, op)
		warnings, _ := resp.Data["warnings"].([]string)
		require.Len(t, warnings, 2, op)
		assert.Equal(t, gitPolicyNotEnforced, warnings[0])
		assert.Contains(t, warnings[1], "expires on 2999-01-31T00:00:00Z")

		wrong := map[string]any{"name": "wrong", "policy": testGatewayBody(PolicyTypeMCP, "github/gateway/*")}
		resp, err = h(ctx, createTestRequest(op, "policies/git/wrong", wrong), createFieldData(schema, wrong))
		require.NoError(t, err)
		require.NotNil(t, resp.Err, op)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, op)
	}

	read, err := backend.handlePolicyRead(PolicyTypeGit)(ctx, createTestRequest(logical.ReadOperation, "policies/git/push", raw), createFieldData(schema, raw))
	require.NoError(t, err)
	assert.Equal(t, document, read.Data["policy"])
	assert.Equal(t, 2, read.Data["data_version"])
	list, err := backend.handlePolicyList(PolicyTypeGit)(ctx, createTestRequest(logical.ListOperation, "policies/git", nil), createFieldData(backend.pathPolicies()[5].Fields, nil))
	require.NoError(t, err)
	assert.Equal(t, []string{"push"}, list.Data["keys"])
}

func TestSystemBackend_HandlePolicyCreate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathPolicies()[0].Fields
	raw := map[string]interface{}{
		"name": "test-policy",
		"policy": `
path "secret/*" {
  capabilities = ["read", "list"]
}
`,
	}

	req := createTestRequest(logical.CreateOperation, "policies/cbp/test-policy", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "test-policy", resp.Data["name"])
}

// TestSystemBackend_HandleMCPPolicyRoundTrip drives an MCP document through the
// real handlers rather than calling ParseMCPPolicy directly, so the type
// actually reaches the parser and the store. Without this, deleting the MCP arm
// of parsePolicyForType would fall through to the CBP parser unnoticed.
func TestSystemBackend_HandleMCPPolicyRoundTrip(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// paths[2] is the MCP CRUD path; see TestSystemBackend_PathPolicies.
	schema := backend.pathPolicies()[2].Fields
	document := `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
  tools   { allowed = ["get_repository"] }
}
`
	raw := map[string]interface{}{"name": "gw-tools", "policy": document}

	req := createTestRequest(logical.CreateOperation, "policies/mcp/gw-tools", raw)
	resp, err := backend.handlePolicyCreate(PolicyTypeMCP)(ctx, req, createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	// It must land in the MCP view, parsed by the MCP parser.
	stored, err := backend.core.policyStore.GetPolicy(ctx, "gw-tools", PolicyTypeMCP)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, PolicyTypeMCP, stored.Type)
	require.Len(t, stored.Paths, 1)
	require.Len(t, stored.Paths[0].Permissions.MCP, 1)
	assert.Equal(t, []string{"get_repository"}, stored.Paths[0].Permissions.MCP[0].AllowedTools)

	readReq := createTestRequest(logical.ReadOperation, "policies/mcp/gw-tools", raw)
	readResp, err := backend.handlePolicyRead(PolicyTypeMCP)(ctx, readReq, createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, readResp)
	assert.Equal(t, document, readResp.Data["policy"])
}

// TestSystemBackend_HandleMCPPolicyRejectsCBPGrammar proves the MCP endpoint is
// really parsed as MCP: a capabilities stanza is a valid CBP policy and must
// still be refused here.
func TestSystemBackend_HandleMCPPolicyRejectsCBPGrammar(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathPolicies()[2].Fields
	raw := map[string]interface{}{
		"name":   "wrong-grammar",
		"policy": "path \"mcp/gateway/*\" {\n  capabilities = [\"update\"]\n}\n",
	}

	req := createTestRequest(logical.CreateOperation, "policies/mcp/wrong-grammar", raw)
	resp, err := backend.handlePolicyCreate(PolicyTypeMCP)(ctx, req, createFieldData(schema, raw))
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, resp.Err, "a CBP document must not be accepted on the MCP endpoint")
}

// TestSystemBackend_HandleMCPPolicyNameConflict exercises the cross-type
// uniqueness guard through the wire mapping, so the operator-facing status is
// pinned alongside the store-level behavior.
func TestSystemBackend_HandleMCPPolicyNameConflict(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	cbpSchema := backend.pathPolicies()[0].Fields
	cbpRaw := map[string]interface{}{
		"name":   "shared",
		"policy": "path \"mcp/gateway/*\" {\n  capabilities = [\"update\"]\n}\n",
	}
	resp, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx,
		createTestRequest(logical.CreateOperation, "policies/cbp/shared", cbpRaw),
		createFieldData(cbpSchema, cbpRaw))
	require.NoError(t, err)
	require.Nil(t, resp.Err)

	mcpSchema := backend.pathPolicies()[2].Fields
	mcpRaw := map[string]interface{}{
		"name":   "shared",
		"policy": "path \"mcp/gateway/*\" {\n  methods { allowed = [\"tools/list\"] }\n}\n",
	}
	conflict, err := backend.handlePolicyCreate(PolicyTypeMCP)(ctx,
		createTestRequest(logical.CreateOperation, "policies/mcp/shared", mcpRaw),
		createFieldData(mcpSchema, mcpRaw))
	require.NoError(t, err)
	require.NotNil(t, conflict.Err)
	assert.Contains(t, conflict.Err.Error(), "already in use by a cbp policy")
}

func TestSystemBackend_HandlePolicyCreate_InvalidPolicy(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathPolicies()[0].Fields
	raw := map[string]interface{}{
		"name":   "test-policy",
		"policy": "this is not valid HCL {{{",
	}

	req := createTestRequest(logical.CreateOperation, "policies/cbp/test-policy", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotNil(t, resp.Err)
}

func TestSystemBackend_HandlePolicyRead(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a policy
	schema := backend.pathPolicies()[0].Fields
	raw := map[string]interface{}{
		"name": "test-policy",
		"policy": `
path "secret/*" {
  capabilities = ["read"]
}
`,
	}

	req := createTestRequest(logical.CreateOperation, "policies/cbp/test-policy", raw)
	fieldData := createFieldData(schema, raw)

	_, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)

	// Now read it
	resp, err := backend.handlePolicyRead(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "test-policy", resp.Data["name"])
	assert.Contains(t, resp.Data["policy"], "secret/*")
}

func TestSystemBackend_HandlePolicyRead_NotFound(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	schema := backend.pathPolicies()[0].Fields
	raw := map[string]interface{}{
		"name": "nonexistent",
	}

	req := createTestRequest(logical.ReadOperation, "policies/cbp/nonexistent", raw)
	fieldData := createFieldData(schema, raw)

	resp, err := backend.handlePolicyRead(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSystemBackend_HandlePolicyUpdate(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a policy
	schema := backend.pathPolicies()[0].Fields
	createRaw := map[string]interface{}{
		"name": "test-policy",
		"policy": `
path "secret/*" {
  capabilities = ["read"]
}
`,
	}

	req := createTestRequest(logical.CreateOperation, "policies/cbp/test-policy", createRaw)
	fieldData := createFieldData(schema, createRaw)

	_, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)

	// Now update it
	updateRaw := map[string]interface{}{
		"name": "test-policy",
		"policy": `
path "secret/*" {
  capabilities = ["read", "list", "create"]
}
`,
	}
	fieldData = createFieldData(schema, updateRaw)

	resp, err := backend.handlePolicyUpdate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully updated")
}

// A create or update in the role form is a 400 that says what to write instead,
// and a read of a policy stored in it warns. A path that only may be in that
// form is written, with a warning. One in the short form gets no warnings.
func TestSystemBackend_PolicyRoleForm(t *testing.T) {
	backend, ctx, core := setupTestSystemBackend(t)

	for i, policyType := range policyTypes {
		schema := backend.pathPolicies()[2*i].Fields
		path := "policies/" + policyType.String() + "/p"
		body := func(gateway string) map[string]any {
			return map[string]any{"name": "p-" + policyType.String(), "policy": testGatewayBody(policyType, gateway)}
		}
		type handler func(PolicyType) framework.OperationFunc
		call := func(h handler, op logical.Operation, raw map[string]any) *logical.Response {
			resp, err := h(policyType)(ctx, createTestRequest(op, path, raw), createFieldData(schema, raw))
			require.NoError(t, err)
			require.NotNil(t, resp)
			// What a write of a git policy always says is not what this is about.
			if warnings, _ := resp.Data["warnings"].([]string); len(warnings) > 0 && warnings[0] == gitPolicyNotEnforced {
				if resp.Data["warnings"] = warnings[1:]; len(warnings) == 1 {
					delete(resp.Data, "warnings")
				}
			}
			return resp
		}
		warned := func(resp *logical.Response, advice, what string) {
			t.Helper()
			require.Nil(t, resp.Err, what)
			warnings, _ := resp.Data["warnings"].([]string)
			if policyType == PolicyTypeGit { // it never applied to a role path, so nothing is deprecated
				assert.Equal(t, []string{advice}, warnings, what)
				return
			}
			require.Len(t, warnings, 2, what)
			assert.Contains(t, warnings[0], "is deprecated and stops working in v0.25.0", what)
			assert.Contains(t, warnings[0], "The URL /v1/<mount>/role/<role>/gateway/... is not deprecated", what)
			assert.Equal(t, advice, warnings[1], what)
		}
		const advice = `path "github/role/+/gateway*": write path "github/gateway*"`

		role, short, unclear := body("github/role/+/gateway*"), body("github/gateway*"), body("github/+/+/gateway*")
		for op, h := range map[logical.Operation]handler{
			logical.CreateOperation: backend.handlePolicyCreate, logical.UpdateOperation: backend.handlePolicyUpdate,
		} {
			resp := call(h, op, role)
			require.NotNil(t, resp.Err, op)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, op)
			assert.Contains(t, resp.Err.Error(), advice, op)
			assert.Contains(t, resp.Err.Error(), "The URL /v1/<mount>/role/<role>/gateway/... is not deprecated", op)
		}
		assert.Equal(t, http.StatusNotFound, call(backend.handlePolicyRead, logical.ReadOperation, role).StatusCode, "nothing was written")

		putRawPolicy(t, core, namespace.RootNamespace, "p-"+policyType.String(), policyType, role["policy"].(string))
		read := call(backend.handlePolicyRead, logical.ReadOperation, role)
		warned(read, advice, "read")
		assert.Equal(t, role["policy"], read.Data["policy"])

		mayBe := `path "github/+/+/gateway*" may stand for <mount>/role/<role>/gateway/...: if it does, write <mount>/gateway/... instead`
		if policyType == PolicyTypeGit {
			mayBe = `path "github/+/+/gateway*" does not match the role in the URL of a push: a push is judged as <mount>/gateway/..., whatever its URL. ` +
				`If the path is meant for role URLs, write <mount>/gateway/... instead`
		}
		warned(call(backend.handlePolicyCreate, logical.CreateOperation, unclear), mayBe, "create")
		warned(call(backend.handlePolicyUpdate, logical.UpdateOperation, unclear), mayBe, "update")
		warned(call(backend.handlePolicyRead, logical.ReadOperation, unclear), mayBe, "read")

		assert.NotContains(t, call(backend.handlePolicyUpdate, logical.UpdateOperation, short).Data, "warnings")
		assert.NotContains(t, call(backend.handlePolicyRead, logical.ReadOperation, short).Data, "warnings")
	}
}

func TestSystemBackend_HandlePolicyDelete(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// First create a policy
	schema := backend.pathPolicies()[0].Fields
	raw := map[string]interface{}{
		"name": "test-policy",
		"policy": `
path "secret/*" {
  capabilities = ["read"]
}
`,
	}

	req := createTestRequest(logical.CreateOperation, "policies/cbp/test-policy", raw)
	fieldData := createFieldData(schema, raw)

	_, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)

	// Now delete it
	resp, err := backend.handlePolicyDelete(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Data["message"], "Successfully deleted")
}

func TestSystemBackend_HandlePolicyList(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create some policies
	schema := backend.pathPolicies()[0].Fields
	for _, name := range []string{"policy1", "policy2", "policy3"} {
		raw := map[string]interface{}{
			"name": name,
			"policy": `
path "secret/*" {
  capabilities = ["read"]
}
`,
		}
		fieldData := createFieldData(schema, raw)
		req := createTestRequest(logical.CreateOperation, "policies/cbp/"+name, raw)
		_, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
		require.NoError(t, err)
	}

	// List policies
	listSchema := backend.pathPolicies()[1].Fields
	listRaw := map[string]interface{}{}
	req := createTestRequest(logical.ListOperation, "policies/cbp/", listRaw)
	fieldData := createFieldData(listSchema, listRaw)

	resp, err := backend.handlePolicyList(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	keys, ok := resp.Data["keys"].([]string)
	require.True(t, ok)
	// The three written, plus the seeded CBP built-ins.
	assert.ElementsMatch(t, []string{"default-cbp", "default-sponsor", "policy1", "policy2", "policy3"}, keys)
}

func TestSystemBackend_HandlePolicyList_WithPrefix(t *testing.T) {
	backend, ctx, _ := setupTestSystemBackend(t)

	// Create policies with different prefixes
	schema := backend.pathPolicies()[0].Fields
	for _, name := range []string{"app-policy1", "app-policy2", "other-policy"} {
		raw := map[string]interface{}{
			"name": name,
			"policy": `
path "secret/*" {
  capabilities = ["read"]
}
`,
		}
		fieldData := createFieldData(schema, raw)
		req := createTestRequest(logical.CreateOperation, "policies/cbp/"+name, raw)
		_, err := backend.handlePolicyCreate(PolicyTypeCBP)(ctx, req, fieldData)
		require.NoError(t, err)
	}

	// List policies with prefix
	listSchema := backend.pathPolicies()[1].Fields
	listRaw := map[string]interface{}{
		"prefix": "app-",
	}
	req := createTestRequest(logical.ListOperation, "policies/cbp/", listRaw)
	fieldData := createFieldData(listSchema, listRaw)

	resp, err := backend.handlePolicyList(PolicyTypeCBP)(ctx, req, fieldData)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	keys, ok := resp.Data["keys"].([]string)
	require.True(t, ok)
	assert.Len(t, keys, 2)
}

// Helper Response Tests

func TestSystemBackend_RespondSuccess(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	resp := backend.respondSuccess(map[string]any{"key": "value"})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "value", resp.Data["key"])
}

func TestSystemBackend_RespondCreated(t *testing.T) {
	backend, _, _ := setupTestSystemBackend(t)

	resp := backend.respondCreated(map[string]any{"key": "value"})
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "value", resp.Data["key"])
}

func TestLogical_ErrorResponse(t *testing.T) {
	testCases := []struct {
		name           string
		err            error
		expectedStatus int
	}{
		{
			name:           "bad request",
			err:            logical.ErrBadRequest("invalid input"),
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "not found",
			err:            logical.ErrNotFound("resource not found"),
			expectedStatus: http.StatusNotFound,
		},
		{
			name:           "conflict",
			err:            logical.ErrConflict("already exists"),
			expectedStatus: http.StatusConflict,
		},
		{
			name:           "forbidden",
			err:            logical.ErrForbidden("access denied"),
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "internal error",
			err:            logical.ErrInternal("something went wrong"),
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "service unavailable",
			err:            logical.ErrServiceUnavailable("service down"),
			expectedStatus: http.StatusServiceUnavailable,
		},
		{
			name:           "plain error defaults to 500",
			err:            newTestError("plain error"),
			expectedStatus: http.StatusInternalServerError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := logical.ErrorResponse(tc.err)
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestValidateMountPath(t *testing.T) {
	testCases := []struct {
		path    string
		wantErr bool
	}{
		{"valid-path", false},
		{"valid/nested/path", false},
		{"sys/invalid", true},   // Reserved prefix
		{"auth/invalid", true},  // Reserved prefix
		{"audit/invalid", true}, // Reserved prefix
		{"-invalid", true},      // Starts with hyphen
		{"_invalid", true},      // Starts with underscore
		{"valid-path/", false},  // Trailing slash is OK

		// Transparent mode reserved words
		{"role", true},            // Reserved segment
		{"role/admin", true},      // Path containing reserved segment
		{"my/role/path", true},    // Reserved segment in middle
		{"gateway", true},         // Reserved segment
		{"gateway/api", true},     // Path containing reserved segment
		{"my/gateway/path", true}, // Reserved segment in middle

		// Similar names that should be allowed
		{"myrole", false},          // Not a segment match
		{"rolename", false},        // Not a segment match
		{"mygateway", false},       // Not a segment match
		{"gatewayname", false},     // Not a segment match
		{"my-role-path", false},    // Hyphen prevents segment match
		{"my-gateway-path", false}, // Hyphen prevents segment match
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			err := ValidateMountPath(tc.path)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestConvertMetadataToStringMap(t *testing.T) {
	t.Run("nil input", func(t *testing.T) {
		result := convertMetadataToStringMap(nil)
		assert.Nil(t, result)
	})

	t.Run("string values", func(t *testing.T) {
		input := map[string]any{
			"key1": "value1",
			"key2": "value2",
		}
		result := convertMetadataToStringMap(input)
		assert.Equal(t, "value1", result["key1"])
		assert.Equal(t, "value2", result["key2"])
	})

	t.Run("non-string values", func(t *testing.T) {
		input := map[string]any{
			"int":   123,
			"bool":  true,
			"float": 1.5,
		}
		result := convertMetadataToStringMap(input)
		assert.Equal(t, "123", result["int"])
		assert.Equal(t, "true", result["bool"])
		assert.Equal(t, "1.5", result["float"])
	})
}

func TestConvertToStringMap(t *testing.T) {
	t.Run("nil input", func(t *testing.T) {
		result := convertToStringMap(nil)
		assert.Nil(t, result)
	})

	t.Run("mixed values", func(t *testing.T) {
		input := map[string]any{
			"string": "value",
			"int":    42,
		}
		result := convertToStringMap(input)
		assert.Equal(t, "value", result["string"])
		assert.Equal(t, "42", result["int"])
	})
}

// A number sent in a JSON body is stored with the digits it was sent with, for
// credential config and namespace metadata alike.
func TestJSONNumbersKeepTheirDigits(t *testing.T) {
	for sent, want := range map[string]string{
		"42":               "42",
		"999999":           "999999",
		"1000000":          "1000000",
		"58000123":         "58000123",
		"-2000000":         "-2000000",
		"123456789012":     "123456789012",
		"9007199254740991": "9007199254740991",
		"1.5":              "1.5",
		"1234567.5":        "1234567.5",
		"0.000001":         "0.000001",
		// Too large to have been decoded exactly.
		"9007199254740993": "9.007199254740992e+15",
	} {
		var body map[string]any
		require.NoError(t, json.Unmarshal([]byte(`{"n":`+sent+`}`), &body))
		assert.Equal(t, want, convertToStringMap(body)["n"], sent)
		assert.Equal(t, want, convertMetadataToStringMap(body)["n"], sent)
	}
}

// TestSystemBackend_PolicyNamesMustBeCanonical: the policy endpoints act on the
// name exactly as the path spells it. A deny on sys/policies/cbp/admin is
// matched against the raw path, so if .../Admin were folded to "admin" by the
// handler it would reach the policy the deny protects.
func TestSystemBackend_PolicyNamesMustBeCanonical(t *testing.T) {
	c := createTestCore(t)
	ctx := rootCtx()
	const body = `path "secret/*" { capabilities = ["read"] }`

	// The CBP matches the path as written and does not fold it: this is what
	// the handlers must not undo.
	guard, err := NewCBP(ctx, []*Policy{testParsePolicy(t, `
path "sys/policies/cbp/*"     { capabilities = ["create", "read", "update", "delete"] }
path "sys/policies/cbp/admin" { capabilities = ["deny"] }
`)})
	require.NoError(t, err)
	te := &logical.TokenEntry{}
	assert.False(t, guard.AllowOperation(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "sys/policies/cbp/admin"}, te, false).Allowed)
	assert.True(t, guard.AllowOperation(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "sys/policies/cbp/Admin"}, te, false).Allowed)

	for _, typ := range []string{"cbp", "mcp"} {
		policy := body
		if typ == "mcp" {
			policy = `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`
		}
		resp, err := c.systemBackend.HandleRequest(ctx, &logical.Request{
			Operation: logical.CreateOperation, Path: "policies/" + typ + "/admin",
			Data: map[string]any{"policy": policy},
		})
		require.NoError(t, err)
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%s: %v", typ, resp.Err)

		for _, op := range []logical.Operation{logical.CreateOperation, logical.ReadOperation, logical.UpdateOperation, logical.DeleteOperation} {
			resp, err := c.systemBackend.HandleRequest(ctx, &logical.Request{
				Operation: op, Path: "policies/" + typ + "/Admin",
				Data: map[string]any{"policy": policy},
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s %s", typ, op)
			require.Error(t, resp.Err)
			assert.Contains(t, resp.Err.Error(), `policy name "Admin" is not canonical: use "admin"`, "%s %s", typ, op)
		}

		// The canonical spelling still works, and the policy was not touched.
		resp, err = c.systemBackend.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "policies/" + typ + "/admin"})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, policy, resp.Data["policy"])
		assert.EqualValues(t, 1, resp.Data["data_version"])

		resp, err = c.systemBackend.HandleRequest(ctx, &logical.Request{Operation: logical.DeleteOperation, Path: "policies/" + typ + "/admin"})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

// TestPolicyHandlers_ReadNameThroughPolicyPathName pins every policy handler to
// policyPathName, so none reads the path's name raw and hands it to the store,
// which would fold its case. It is a tripwire, not a proof: it catches the
// d.Get("name") a handler would naturally write, not every way to read the
// name (GetOk, Raw, req.Path). TestSystemBackend_PolicyNamesMustBeCanonical
// checks the behaviour itself.
func TestPolicyHandlers_ReadNameThroughPolicyPathName(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sys_policies.go", nil, 0)
	require.NoError(t, err)

	handlers := map[string]bool{
		"handlePolicyCreate": false, "handlePolicyRead": false,
		"handlePolicyUpdate": false, "handlePolicyDelete": false,
	}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if _, ok := handlers[fd.Name.Name]; !ok {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "policyPathName" {
				handlers[fd.Name.Name] = true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" && len(call.Args) == 1 {
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Value == `"name"` {
					t.Errorf("%s reads the name field directly; use policyPathName", fd.Name.Name)
				}
			}
			return true
		})
	}
	for name, uses := range handlers {
		assert.True(t, uses, "%s must read the policy name through policyPathName", name)
	}
}
