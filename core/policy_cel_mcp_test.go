// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// gitCondRules is a git stanza allowing creates of agent branches under each of
// the given conditions, one rule for each: agent/0*, agent/1* and so on.
func gitCondRules(conditions ...string) string {
	var sb strings.Builder
	for i, c := range conditions {
		fmt.Fprintf(&sb, "branch \"agent/%d*\" {\nallowed = [\"create\"]\ncondition = %q\n}\n", i, c)
	}
	return testGitStanza(sb.String())
}

// What the condition of a git rule reads, and what is audited of it.
func TestGitCond_Variables(t *testing.T) {
	const zero, id = "0000000000000000000000000000000000000000", "441b40d833fdfa93eb2908e52742248faf0ee993"
	push := &logical.GitPushDescriptor{
		Updates: []logical.GitRefUpdate{
			{Ref: "refs/heads/agent/0", Old: zero, New: id, Action: logical.GitRefActionCreate},
			{Ref: "refs/heads/agent/0b", Old: zero, New: id, Action: logical.GitRefActionCreate},
		},
		Options: []logical.GitPushOption{{Name: "ci.variable", Value: "TOKEN=s3cret", Known: true}},
	}
	req := &logical.Request{ClientIP: "10.0.0.1", User: &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{PrincipalID: "alice"}}}
	te := &logical.TokenEntry{PrincipalID: "bot", RoleName: "pusher"}
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	for condition, inputs := range map[string]map[string]string{
		"ref.name.startsWith('refs/heads/agent/0')":                  {"ref.name": "refs/heads/agent/0"},
		"ref.short.startsWith('agent/0')":                            {"ref.short": "agent/0"},
		"ref.type == 'branch' && ref.action == 'create'":             {"ref.type": "branch", "ref.action": "create"},
		"ref.old == '" + zero + "' && ref.new == '" + id + "'":       {"ref.old": zero, "ref.new": id},
		"push.refs == ['refs/heads/agent/0', 'refs/heads/agent/0b']": {"push.refs": "[refs/heads/agent/0 refs/heads/agent/0b]"},
		"push.refs[1].endsWith('b')":                                 {"push.refs": "[refs/heads/agent/0 refs/heads/agent/0b]"},
		// The value of an option is nowhere: it can be a secret.
		"push.option_names == ['ci.variable']":                           {"push.option_names": "[ci.variable]"},
		"agent.principal == 'bot' && agent.role == 'pusher'":             {"agent.principal": "bot", "agent.role": "pusher"},
		"user.present && user.principal == 'alice'":                      {"user.present": "true", "user.principal": "alice"},
		"request.path == 'gateway/x' && request.client_ip == '10.0.0.1'": {"request.path": "gateway/x", "request.client_ip": "10.0.0.1"},
		"now == timestamp('2026-12-27T10:00:00Z')":                       nil,
	} {
		t.Run(condition, func(t *testing.T) {
			push := *push
			push.Options = append([]logical.GitPushOption(nil), push.Options...)
			cbp := mustGitCBP(t, gitCondRules(condition), testGitStanza("push_options {\nallowed = [\"ci.variable\"]\n}"))
			scope := cbp.gitScopeFor(testGitPath, now)
			d := decideGit(&scope, &push, req, "gateway/x", te, now, "")
			assert.Equal(t, "allow", d.Decision, "%+v", d.Condition)
			assert.Equal(t, &logical.ConditionResult{Decision: "allow", Expression: condition, Inputs: inputs}, d.Condition)
		})
	}

	for ref, want := range map[string][2]string{
		"refs/heads/a/b":          {"branch", "a/b"},
		"refs/tags/v1":            {"tag", "v1"},
		"refs/notes/commits":      {"other", "refs/notes/commits"},
		"refs/heads/refs/tags/v1": {"branch", "refs/tags/v1"},
	} {
		kind, short := splitRef(ref)
		assert.Equal(t, want, [2]string{kind, short}, ref)
	}
}

// A condition gates its own rule alone, and runs for the updates that rule would
// allow and nothing else allows. false and error both refuse.
func TestGitCond_GatesItsRule(t *testing.T) {
	const alice = "user.principal == 'alice'"
	allow := func(pattern string) string { return "branch \"" + pattern + "\" {\nallowed = [\"create\"]\n}\n" }
	for name, tc := range map[string]struct {
		documents []string
		push      []string
		ruleType  string
		ref       string // of the update that decided
		rule      string
		condition logical.ConditionResult // Decision empty for none
	}{
		"false": {
			[]string{gitCondRules("ref.short == 'agent/0a'")}, []string{"create refs/heads/agent/0a", "create refs/heads/agent/0b"},
			"condition", "refs/heads/agent/0b", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.short == 'agent/0a'", Inputs: map[string]string{"ref.short": "agent/0b"}},
		},
		"error": {
			[]string{gitCondRules("agent.metadata.team == 'x'")}, []string{"create refs/heads/agent/0"},
			"condition_error", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: "agent.metadata.team == 'x'", ErrorKind: "no_such_key"},
		},
		"another rule's": {
			[]string{gitCondRules("true", "false")}, []string{"create refs/heads/agent/0"},
			"allowed_ref", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "allow", Expression: "true"},
		},
		"each rule its own": {
			[]string{gitCondRules("true", "ref.short == 'x'")}, []string{"create refs/heads/agent/0", "create refs/heads/agent/1"},
			"condition", "refs/heads/agent/1", `branch "agent/1*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.short == 'x'", Inputs: map[string]string{"ref.short": "agent/1"}},
		},
		"not run for another action": {
			[]string{gitCondRules("agent.metadata.x == 'x'")}, []string{"delete refs/heads/agent/0"},
			"ref_not_allowed", "refs/heads/agent/0", "", logical.ConditionResult{},
		},
		"not run where another rule allows": {
			[]string{gitCondRules("agent.metadata.x == 'x'"), testGitStanza(allow("*"))}, []string{"create refs/heads/agent/0"},
			"allowed_ref", "refs/heads/agent/0", `branch "*"`, logical.ConditionResult{},
		},
		"the second one holds": {
			[]string{gitCondRules("ref.type == 'tag'"), gitCondRules("ref.type == 'branch'")}, []string{"create refs/heads/agent/0"},
			"allowed_ref", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "allow", Expression: "ref.type == 'branch'", Inputs: map[string]string{"ref.type": "branch"}},
		},
		"none holds: the first one": {
			[]string{gitCondRules("ref.type == 'tag'"), gitCondRules("agent.metadata.x == 'x'")}, []string{"create refs/heads/agent/0"},
			"condition", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.type == 'tag'", Inputs: map[string]string{"ref.type": "branch"}},
		},

		"a condition that holds for another action": {
			[]string{
				gitCondRules("ref.type == 'tag'"),
				testGitStanza("branch \"agent/*\" {\nallowed = [\"update\"]\ncondition = \"true\"\n}"),
			},
			[]string{"create refs/heads/agent/0"},
			"condition", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.type == 'tag'", Inputs: map[string]string{"ref.type": "branch"}},
		},
		"a missing allow is named before a condition": {
			[]string{gitCondRules("ref.type == 'tag'")}, []string{"create refs/heads/agent/0", "create refs/heads/main"},
			"ref_not_allowed", "refs/heads/main", "", logical.ConditionResult{},
		},

		// A user who signs in may change the answer, so the record says that one
		// is missing: but not when the push would be refused anyway.
		"no user": {
			[]string{gitCondRules(alice)}, []string{"create refs/heads/agent/0"},
			"condition", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: alice, UserAbsent: true, Inputs: map[string]string{"user.principal": ""}},
		},
		"no user, one condition of two": {
			[]string{gitCondRules("ref.type == 'tag'"), gitCondRules(alice)}, []string{"create refs/heads/agent/0"},
			"condition", "refs/heads/agent/0", `branch "agent/0*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.type == 'tag'", UserAbsent: true, Inputs: map[string]string{"ref.type": "branch"}},
		},
		"no user, and a ref no rule allows": {
			[]string{gitCondRules(alice)}, []string{"create refs/heads/agent/0", "create refs/heads/main"},
			"ref_not_allowed", "refs/heads/main", "", logical.ConditionResult{},
		},
		"no user, and a condition on something else": {
			[]string{gitCondRules(alice, "ref.type == 'tag'")}, []string{"create refs/heads/agent/0", "create refs/heads/agent/1"},
			"condition", "refs/heads/agent/1", `branch "agent/1*"`,
			logical.ConditionResult{Decision: "deny", Expression: "ref.type == 'tag'", Inputs: map[string]string{"ref.type": "branch"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := judgeGitPush(t, gitPush(tc.push...), tc.documents...)
			assert.Equal(t, []string{tc.ruleType, tc.ref, tc.rule}, []string{d.RuleType, d.Ref, d.MatchedRule})
			assert.Equal(t, tc.ruleType == "allowed_ref", d.Decision == "allow")
			if tc.condition.Decision == "" {
				assert.Nil(t, d.Condition)
				return
			}
			assert.Equal(t, &tc.condition, d.Condition)
		})
	}
}

// The conditions of a push share what they read, so each must find the fields it
// names whichever the others name. Here each reads its own, and must hold.
func TestGitCond_FieldsOfEveryRule(t *testing.T) {
	cbp := mustGitCBP(t,
		gitCondRules("agent.principal == 'bot'", "agent.role == 'pusher'", "request.client_ip == '10.0.0.1'"),
		gitCondRules("false", "false", "false", "request.path == 'x'", "user.principal == 'alice'", "user.metadata.team == 'infra'"))
	req := &logical.Request{ClientIP: "10.0.0.1", User: &logical.UserPrincipal{
		TokenEntry: &logical.TokenEntry{PrincipalID: "alice", Metadata: map[string]string{"team": "infra"}},
	}}
	te, now := &logical.TokenEntry{PrincipalID: "bot", RoleName: "pusher"}, time.Now()
	scope := cbp.gitScopeFor(testGitPath, now)
	push := gitPush("create refs/heads/agent/0", "create refs/heads/agent/1", "create refs/heads/agent/2",
		"create refs/heads/agent/3", "create refs/heads/agent/4", "create refs/heads/agent/5")
	d := decideGit(&scope, push, req, "x", te, now, "")
	assert.Equal(t, "allow", d.Decision, "%+v", d.Condition)

	// A user is there, so a condition on another one is not for want of a user.
	req.User.TokenEntry.PrincipalID = "eve"
	d = decideGit(&scope, push, req, "x", te, now, "")
	assert.Equal(t, []string{"condition", "refs/heads/agent/4"}, []string{d.RuleType, d.Ref})
	assert.False(t, d.Condition.UserAbsent)
}

// Each update gets its own answer, however a condition names it and whichever
// comes first: only an outcome that came out without reading the update is kept
// for the next one. Each condition here holds for agent/0a alone.
func TestGitCond_EachUpdate(t *testing.T) {
	const good, bad = "create refs/heads/agent/0a", "create refs/heads/agent/0b"
	for condition, inputs := range map[string][]string{
		"ref.name.endsWith('a')":                                         {"ref.name"},
		".ref.name.endsWith('a')":                                        {"ref.name"},
		"ref . short == 'agent/0a'":                                      {"ref.short"},
		"ref.`short` == 'agent/0a'":                                      {"ref.short"},
		"[ref.short][0] == 'agent/0a'":                                   {"ref.short"},
		"{'k': ref.short}['k'] == 'agent/0a'":                            {"ref.short"},
		"optional.of(ref.short).value() == 'agent/0a'":                   {"ref.short"},
		"!has(agent.x) && ref.short == 'agent/0a'":                       {"ref.short"},
		"['agent/0a'].exists(r, r == ref.short)":                         {"ref.short"},
		"push.refs[0] != '' && ref.short == 'agent/0a'":                  {"push.refs", "ref.short"},
		"(push.option_names != [] || ref.short == 'agent/0a') && !false": {"push.option_names", "ref.short"},
		// A variable the condition names ref hides the other, which is then .ref.
		"['agent/0a'].exists(ref, ref == .ref.short)":                                           {"ref.short"},
		"push.refs.all(ref, .ref.short == 'agent/0a')":                                          {"push.refs", "ref.short"},
		"[1].exists(push, .push.refs.size() == 2) && ref.short == 'agent/0a'":                   {"push.refs", "ref.short"},
		"[1].all(ref, [2].all(push, .ref.short == 'agent/0a' && .push.refs.size() == 2 * ref))": {"push.refs", "ref.short"},
	} {
		for _, push := range [][]string{{good, bad}, {bad, good}} {
			d := judgeGitPush(t, gitPush(push...), gitCondRules(condition))
			for i, item := range push {
				want := "condition"
				if item == good {
					want = "allowed_ref"
				}
				assert.Equal(t, want, d.Updates[i].RuleType, "%s: %s in %v", condition, item, push)
			}
			assert.Equal(t, []string{"deny", "refs/heads/agent/0b"}, []string{d.Decision, d.Ref}, condition)
			assert.ElementsMatch(t, inputs, slices.Collect(maps.Keys(d.Condition.Inputs)), "%s: audited inputs", condition)
		}
	}

	// A variable of its own that has a field called name is not the update.
	d := judgeGitPush(t, gitPush(good, bad), gitCondRules("[{'name': 'x'}].all(ref, ref.name == 'x')"))
	assert.Equal(t, "allow", d.Decision)
	assert.Empty(t, d.Condition.Inputs)
}

// What the conditions of a large push cost is bounded, and so is what is audited
// of its names.
func TestGitCond_LargePush(t *testing.T) {
	const updates = 5_000
	items := make([]string, updates)
	for i := range items {
		items[i] = fmt.Sprintf("create refs/heads/agent/0/%d", i)
	}
	push := gitPush(items...)

	// One that reads the update, and one that reads them all, once.
	for _, condition := range []string{"ref.short.startsWith('agent/')", "push.refs.all(r, r.startsWith('refs/heads/'))"} {
		d := judgeGitPush(t, push, gitCondRules(condition))
		assert.Equal(t, "allow", d.Decision, condition)
	}
	// Still once after another rule's condition has read an update.
	d := judgeGitPush(t, gitPush(append([]string{"create refs/heads/agent/1"}, items...)...),
		gitCondRules("push.refs.all(r, r.startsWith('refs/heads/'))", "ref.short == 'agent/1'"))
	assert.Equal(t, "allow", d.Decision)
	// Once, but for each rule: the outcome of one is not the outcome of another.
	mixed := append([]string{"create refs/heads/agent/1"}, items[:3]...)
	d = judgeGitPush(t, gitPush(mixed...), gitCondRules("push.option_names != []", "push.option_names == []"))
	assert.Equal(t, []string{"allowed_ref", "condition", "condition", "condition"},
		[]string{d.Updates[0].RuleType, d.Updates[1].RuleType, d.Updates[2].RuleType, d.Updates[3].RuleType})

	// One that goes through all of them for each of them: refused past the bound,
	// which is far enough for a push of 300.
	const both = "ref.name in push.refs"
	d = judgeGitPush(t, gitPush(items[:300]...), gitCondRules(both))
	assert.Equal(t, "allow", d.Decision)
	d = judgeGitPush(t, push, gitCondRules(both))
	assert.Equal(t, []string{"deny", "condition_error"}, []string{d.Decision, d.RuleType})
	assert.Equal(t, "cost_exceeded", d.Condition.ErrorKind)
	assert.Equal(t, "allowed_ref", d.Updates[0].RuleType)
	assert.Equal(t, "condition_error", d.Updates[updates-1].RuleType)

	// Any list counts: the options, the caller's groups, one the condition writes.
	// Only when it is gone through: its size costs nothing.
	withOptions := *push
	for range 1000 {
		withOptions.Options = append(withOptions.Options, logical.GitPushOption{Name: "o", Known: true})
	}
	d = judgeGitPush(t, &withOptions, gitCondRules("!(ref.name in push.option_names)"), testGitStanza("push_options {\nallowed = [\"*\"]\n}"))
	assert.Equal(t, "condition_error", d.RuleType)
	written := "['" + strings.Join(slices.Repeat([]string{"x"}, 300), "', '") + "'].all(x, x != ref.type)"
	d = judgeGitPush(t, push, gitCondRules(written))
	assert.Equal(t, "condition_error", d.RuleType)
	d = judgeGitPush(t, gitPush(items[:100]...), gitCondRules(written))
	assert.Equal(t, "allowed_ref", d.RuleType)
	d = judgeGitPush(t, push, gitCondRules("ref.action != 'delete' || push.refs.size() == 1"))
	assert.Equal(t, "allow", d.Decision)

	req := &logical.Request{}
	groups := make([]string, 300)
	req.SetRoleGrant(logical.RoleGrant{RoleName: "pusher", Role: &logical.Role{Name: "pusher"}, GrantedBy: "group:g", Groups: groups})
	now := time.Now()
	scope := mustGitCBP(t, gitCondRules("ref.type == 'branch' && !agent.groups.exists(g, g.startsWith('ci-'))")).gitScopeFor(testGitPath, now)
	d = decideGit(&scope, push, req, "x", &logical.TokenEntry{PrincipalID: "bot"}, now, "")
	assert.Equal(t, "condition_error", d.RuleType)

	refs := make([]string, updates)
	for i := range push.Updates {
		refs[i] = push.Updates[i].Ref
	}
	d = judgeGitPush(t, push, gitCondRules("push.refs.size() > 0"))
	assert.Equal(t, "["+strings.Join(refs[:100], " ")+" ...] (100 of 5000)", d.Condition.Inputs["push.refs"])

	long := strings.Repeat("x", 3000)
	for want, names := range map[string][]string{
		"[]":        {},
		"[a b]":     {"a", "b"},
		`["a b" c]`: {"a b", "c"},
		"[" + long + " " + long + " ...] (2 of 3)": {long, long, long},
		"[ ...] (0 of 1)":                          {strings.Repeat("x", 9000)},
	} {
		assert.Equal(t, want, formatNameList(names))
	}

	// One name is cut too, never inside a character, and says how long it is.
	name := "refs/heads/agent/0" + strings.Repeat("x", 9000)
	d = judgeGitPush(t, gitPush("create "+name), gitCondRules("ref.name != '' && ref.old == ''"))
	cut := name[:maxAuditedNameBytes] + "... (9018 bytes)"
	assert.Equal(t, []string{cut, cut}, []string{d.Ref, d.Condition.Inputs["ref.name"]})
	start := strings.Repeat("x", maxAuditedNameBytes-1)
	assert.Equal(t, start+"... (8193 bytes)", cutName(start+"é"))
	assert.Equal(t, start+"y", cutName(start+"y"))
}

// Nothing one push judges with is shared with another: run with -race.
func TestGitCond_Concurrent(t *testing.T) {
	cbp := mustGitCBP(t, gitCondRules("push.refs.size() == 2 && push.option_names == []", "ref.short == 'agent/1' + agent.principal"))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			principal := strconv.Itoa(i)
			push := gitPush("create refs/heads/agent/0", "create refs/heads/agent/1"+principal)
			for range 50 {
				now := time.Now()
				scope := cbp.gitScopeFor(testGitPath, now)
				d := decideGit(&scope, push, &logical.Request{}, testGitPath, &logical.TokenEntry{PrincipalID: principal}, now, "")
				if d.Decision != "allow" {
					t.Errorf("%s: %+v", principal, d)
					return
				}
			}
		})
	}
	wg.Wait()
}
