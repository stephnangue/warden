// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/logical"
)

// TestMCPCond_BatchSharesOneNow guards that decideMCP evaluates every call in a
// batch against a single `now` snapshot. The condition holds only at the exact
// instant passed in; if a refactor re-read time.Now() per call, the calls would
// no longer match and the batch would deny.
func TestMCPCond_BatchSharesOneNow(t *testing.T) {
	env, err := mcpCELEnv()
	require.NoError(t, err)
	cond, err := compileCELCondition(env, `now == timestamp("1970-01-01T00:00:00Z")`)
	require.NoError(t, err)

	sets := []*CBPMCPRules{{
		AllowedMethods: []string{"tools/call"},
		AllowedTools:   []string{"pay"},
		Condition:      cond,
	}}
	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "mcp/gateway/",
		MCPDescriptor: &logical.MCPRequestDescriptor{Calls: []logical.MCPCall{
			{Method: "tools/call", Name: "pay", BatchIndex: 0, MatchArgs: map[string]logical.ParamValue{}},
			{Method: "tools/call", Name: "pay", BatchIndex: 1, MatchArgs: map[string]logical.ParamValue{}},
		}},
	}

	d := decideMCP(sets, nil, req, req.Path, nil, time.Unix(0, 0).UTC(), "")
	require.NotNil(t, d)
	assert.Equal(t, "allow", d.Decision, "both batch calls must see the same now snapshot")
}

// TestMCPCond_MultiSetConditionOR confirms cross-set OR at the condition level:
// a call denied by one set's condition but allowed by another's is allowed.
func TestMCPCond_MultiSetConditionOR(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["pay"] }
  condition = "call.args.amount <= 100"
}

path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["pay"] }
  condition = "call.args.amount <= 5000"
}
`)
	req := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"amount":1000}},"id":1}`)
	res := cbp.AllowOperation(testContext(), req, nil, false)
	assert.True(t, res.Allowed, "set A denies (>100) but set B allows (<=5000) → cross-set OR allows")
}

// mcpReq builds a streaming MCP request from a JSON-RPC body and runs the
// production extractor, leaving req.MCPDescriptor populated.
func mcpReq(t *testing.T, body string) *logical.Request {
	t.Helper()
	req := buildE2ERequest(t, body)
	runExtract(req, &mcpMockBackend{enforce: true, cap: 1 << 20})
	return req
}

func mcpAmountCapPolicy(t *testing.T) *CBP {
	t.Helper()
	return mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["create_payment"] }
  condition = "call.args.amount <= 1500"
}
`)
}

func TestMCPCond_NumericAllowDeny(t *testing.T) {
	cbp := mcpAmountCapPolicy(t)

	allow := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":1200}},"id":1}`)
	res := cbp.AllowOperation(testContext(), allow, nil, false)
	assert.True(t, res.Allowed)
	require.NotNil(t, res.MCPDecision)
	assert.Equal(t, "allow", res.MCPDecision.Decision)
	require.NotNil(t, res.MCPDecision.Condition)
	assert.Equal(t, "allow", res.MCPDecision.Condition.Decision)

	deny := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":2000}},"id":1}`)
	res = cbp.AllowOperation(testContext(), deny, nil, false)
	assert.False(t, res.Allowed)
	assert.Equal(t, "deny", res.MCPDecision.Decision)
	assert.Equal(t, mcpRuleTypeCondition, res.MCPDecision.RuleType)
	require.NotNil(t, res.MCPDecision.Condition)
	assert.Equal(t, "deny", res.MCPDecision.Condition.Decision)
	assert.Contains(t, res.MCPDecision.Condition.Expression, "call.args.amount")
}

// TestMCPCond_RecordsInputs confirms a per-call condition snapshots the
// referenced call.args value into MCPDecision.Condition.Inputs.
func TestMCPCond_RecordsInputs(t *testing.T) {
	cbp := mcpAmountCapPolicy(t)

	deny := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":2000}},"id":1}`)
	res := cbp.AllowOperation(testContext(), deny, nil, false)
	assert.False(t, res.Allowed)
	require.NotNil(t, res.MCPDecision.Condition)
	require.NotNil(t, res.MCPDecision.Condition.Inputs)
	assert.Equal(t, "2000", res.MCPDecision.Condition.Inputs["call.args.amount"])
}

// TestMCPCond_AgentNamespace confirms an MCP condition can read the agent
// namespace (threaded via the TokenEntry), not just call.*.
func TestMCPCond_AgentNamespace(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["create_payment"] }
  condition = "agent.metadata.env == 'prod'"
}
`)
	body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":1}},"id":1}`

	prod := cbp.AllowOperation(testContext(), mcpReq(t, body), &logical.TokenEntry{Metadata: map[string]string{"env": "prod"}}, false)
	assert.True(t, prod.Allowed)

	dev := cbp.AllowOperation(testContext(), mcpReq(t, body), &logical.TokenEntry{Metadata: map[string]string{"env": "dev"}}, false)
	assert.False(t, dev.Allowed)
	assert.Equal(t, mcpRuleTypeCondition, dev.MCPDecision.RuleType)
}

// TestMCPCond_BatchSingleFailAllFail confirms a batch is denied when any one
// call fails the condition, with BatchIndex stamping the offending call.
func TestMCPCond_BatchSingleFailAllFail(t *testing.T) {
	cbp := mcpAmountCapPolicy(t)
	req := mcpReq(t, `[
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":100}},"id":1},
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":9000}},"id":2}
	]`)
	res := cbp.AllowOperation(testContext(), req, nil, false)
	assert.False(t, res.Allowed)
	assert.Equal(t, mcpRuleTypeCondition, res.MCPDecision.RuleType)
	require.NotNil(t, res.MCPDecision.BatchIndex)
	assert.Equal(t, 1, *res.MCPDecision.BatchIndex, "second call (index 1) is the one over cap")
}

// TestMCPCond_TypeMismatchFailsClosed confirms a non-numeric argument against a
// numeric comparison denies (fail-closed) with a sanitized error category.
func TestMCPCond_TypeMismatchFailsClosed(t *testing.T) {
	cbp := mcpAmountCapPolicy(t)
	req := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":"2000"}},"id":1}`)
	res := cbp.AllowOperation(testContext(), req, nil, false)
	assert.False(t, res.Allowed)
	assert.Equal(t, mcpRuleTypeConditionError, res.MCPDecision.RuleType)
	require.NotNil(t, res.MCPDecision.Condition)
	assert.Equal(t, "deny", res.MCPDecision.Condition.Decision)
	assert.NotEmpty(t, res.MCPDecision.Condition.ErrorKind)
}

// TestMCPCond_MissingArgFailsClosed confirms an absent argument denies.
func TestMCPCond_MissingArgFailsClosed(t *testing.T) {
	cbp := mcpAmountCapPolicy(t)
	req := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{}},"id":1}`)
	res := cbp.AllowOperation(testContext(), req, nil, false)
	assert.False(t, res.Allowed)
	assert.Equal(t, mcpRuleTypeConditionError, res.MCPDecision.RuleType)
}

// TestMCPCond_AppliesToEveryMethodInSet locks an important semantic: a set's
// condition applies to EVERY method the set governs, not just tools/call. A
// condition that reads call.args therefore fail-closed-denies an argument-less
// method (e.g. tools/list) the same set allows. Authors must scope with
// call.method (e.g. `call.method != "tools/call" || call.args.amount <= 1500`).
func TestMCPCond_AppliesToEveryMethodInSet(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["create_payment"] }
  condition = "call.args.amount <= 1500"
}
`)
	// tools/list carries no args -> the args-referencing condition errors ->
	// fail-closed deny (NOT a silent allow).
	list := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	res := cbp.AllowOperation(testContext(), list, nil, false)
	assert.False(t, res.Allowed, "set-wide condition denies the argument-less method")
	assert.Equal(t, mcpRuleTypeConditionError, res.MCPDecision.RuleType)

	// A properly scoped condition lets tools/list through.
	scoped := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["create_payment"] }
  condition = "call.method != 'tools/call' || call.args.amount <= 1500"
}
`)
	list2 := mcpReq(t, `{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	assert.True(t, scoped.AllowOperation(testContext(), list2, nil, false).Allowed, "scoped condition admits tools/list")
}

// Benchmarks reuse one extracted request across iterations (the descriptor is
// read-only during evaluation), isolating the per-call decide cost.

func benchMCP(b *testing.B, mcpPolicy, body string, te *logical.TokenEntry) {
	b.Helper()
	cbp := mustCBPWithMCP(b, benchMCPGrant, mcpPolicy)
	req := buildE2ERequest(b, body)
	runExtract(req, &mcpMockBackend{enforce: true, cap: 1 << 20})
	ctx := testContext()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cbp.AllowOperation(ctx, req, te, false)
	}
}

const benchMCPGrant = `
path "mcp/gateway/*" {
  capabilities = ["update"]
}`

const benchMCPNoCond = `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["create_payment"] }
}`

const benchMCPWithCond = `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["create_payment"] }
  condition = "call.args.amount <= 1500"
}`

const benchMCPCall = `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":1200}},"id":1}`

const benchMCPBatch = `[
	{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":100}},"id":1},
	{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":200}},"id":2},
	{"jsonrpc":"2.0","method":"tools/call","params":{"name":"create_payment","arguments":{"amount":300}},"id":3}
]`

func BenchmarkMCPDecide_NoCondition(b *testing.B)   { benchMCP(b, benchMCPNoCond, benchMCPCall, nil) }
func BenchmarkMCPDecide_WithCondition(b *testing.B) { benchMCP(b, benchMCPWithCond, benchMCPCall, nil) }
func BenchmarkMCPDecide_Batch3_NoCondition(b *testing.B) {
	benchMCP(b, benchMCPNoCond, benchMCPBatch, nil)
}
func BenchmarkMCPDecide_Batch3_WithCondition(b *testing.B) {
	benchMCP(b, benchMCPWithCond, benchMCPBatch, nil)
}

// TestMCPCond_UserNamespace confirms the user leg reaches MCP policy condition, and
// that mcpConditionFields unions UsrFields across rule-sets.
//
// The union is the sharp edge here: it prunes the activation shared by every
// call in a batch, so a set whose UsrFields is dropped evaluates against a
// namespace missing the field it reads — a no-such-key deny with no compile
// error.
//
// Set ordering is load-bearing. mcpConditionFields seeds its field-sets from
// the first condition-carrying set and unions the rest, so the user-referencing
// set must come SECOND: put it first and it is seeded rather than unioned, and
// the test passes even with the union removed.
func TestMCPCond_UserNamespace(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["pay"] }
  condition = "call.args.amount <= 1"
}

path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["pay"] }
  condition = "user.present && user.metadata.acting_agent == agent.principal"
}
`)
	body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"amount":9000}},"id":1}`
	agentTE := &logical.TokenEntry{PrincipalID: "agent-gateway"}

	withUser := func(actingAgent string) *logical.Request {
		req := mcpReq(t, body)
		req.User = &logical.UserPrincipal{
			TokenEntry: &logical.TokenEntry{
				Metadata: map[string]string{"acting_agent": actingAgent},
			},
		}
		return req
	}

	bound := cbp.AllowOperation(testContext(), withUser("agent-gateway"), agentTE, false)
	assert.True(t, bound.Allowed, "user condition must resolve in an MCP policy condition")

	other := cbp.AllowOperation(testContext(), withUser("agent-other"), agentTE, false)
	assert.False(t, other.Allowed, "amount 9000 fails the amount set, mismatched agent fails the binding set")

	// No user credential. Asserting !Allowed alone proves nothing here — the
	// amount set already denies — so assert the binding set reached a clean
	// guard denial rather than erroring on a missing key.
	none := cbp.AllowOperation(testContext(), mcpReq(t, body), agentTE, false)
	assert.False(t, none.Allowed)
	require.NotNil(t, none.MCPDecision)
	require.NotNil(t, none.MCPDecision.Condition)
	assert.Empty(t, none.MCPDecision.Condition.ErrorKind,
		"user.present false is a policy decision, not an eval error")
}

// TestMCPCond_UserNamespaceSeeded covers the other arm of mcpConditionFields.
// TestMCPCond_UserNamespace puts the user-referencing set second so its
// UsrFields arrive via the union; that leaves the seed arm — where the first
// condition-carrying set is the one reading user.* — uncovered. A single
// user-binding rule-set is also the shape an operator writes first, so a
// seeding regression would deny every request.
func TestMCPCond_UserNamespaceSeeded(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["pay"] }
  condition = "user.present && user.metadata.acting_agent == agent.principal"
}
`)
	body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay","arguments":{"amount":1}},"id":1}`
	agentTE := &logical.TokenEntry{PrincipalID: "agent-gateway"}

	req := mcpReq(t, body)
	req.User = &logical.UserPrincipal{
		TokenEntry: &logical.TokenEntry{Metadata: map[string]string{"acting_agent": "agent-gateway"}},
	}
	assert.True(t, cbp.AllowOperation(testContext(), req, agentTE, false).Allowed)

	bad := mcpReq(t, body)
	bad.User = &logical.UserPrincipal{
		TokenEntry: &logical.TokenEntry{Metadata: map[string]string{"acting_agent": "agent-other"}},
	}
	assert.False(t, cbp.AllowOperation(testContext(), bad, agentTE, false).Allowed)
}
