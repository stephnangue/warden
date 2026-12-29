// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// mustMCPIndex compiles the given MCP documents into a CBP and returns it.
func mustMCPIndex(t testing.TB, documents ...string) *CBP {
	t.Helper()
	policies := make([]*Policy, 0, len(documents))
	for i, doc := range documents {
		p := testParseMCPPolicy(t, doc)
		p.Name = fmt.Sprintf("p%d", i)
		policies = append(policies, p)
	}
	cbp, err := NewCBP(testContext(), policies)
	require.NoError(t, err)
	return cbp
}

func toolsOf(sets []*CBPMCPRules) []string {
	var out []string
	for _, s := range sets {
		out = append(out, s.AllowedTools...)
	}
	return out
}

func TestMCPIndex_ExactBeatsPrefix(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/gateway/tools" {
  tools { allowed = ["exact"] }
}

path "mcp/gateway/*" {
  tools { allowed = ["prefix"] }
}
`)
	assert.Equal(t, []string{"exact"}, toolsOf(cbp.mcpRulesForPath("mcp/gateway/tools")))
	assert.Equal(t, []string{"prefix"}, toolsOf(cbp.mcpRulesForPath("mcp/gateway/other")))
}

// TestMCPIndex_LongestPrefixWinsSingleWinner pins that differently-shaped
// stanzas do NOT union: one wins outright. Unioning would let a broad allow-all
// policy silently widen a deliberately narrow one.
func TestMCPIndex_LongestPrefixWinsSingleWinner(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/*" {
  tools { allowed = ["broad"] }
}

path "mcp/gateway/*" {
  tools { allowed = ["narrow"] }
}
`)
	got := toolsOf(cbp.mcpRulesForPath("mcp/gateway/call"))
	assert.Equal(t, []string{"narrow"}, got)
	assert.NotContains(t, got, "broad", "a broader stanza must not widen the winner")
}

// TestMCPIndex_SameKeyStanzasMerge is the other half of the rule: stanzas at
// the *same* normalized key are additive, so several documents covering one
// path all contribute and evaluateMCPCall's cross-set OR decides.
func TestMCPIndex_SameKeyStanzasMerge(t *testing.T) {
	cbp := mustMCPIndex(t,
		`
path "mcp/gateway/*" {
  tools { allowed = ["from-first"] }
}
`,
		`
path "mcp/gateway/*" {
  tools { allowed = ["from-second"] }
}
`)
	sets := cbp.mcpRulesForPath("mcp/gateway/call")
	require.Len(t, sets, 2, "same-key stanzas from separate policies both apply")
	assert.ElementsMatch(t, []string{"from-first", "from-second"}, toolsOf(sets))
}

// A deny-only stanza answers through the deny rules and is no entry in the
// index; a stanza with an allowed list is both.
func TestMCPIndex_DenyOnlyStanzaIsNotIndexed(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/deny-only" {
  tools { denied = ["delete_*"] }
}
path "mcp/mixed" {
  methods { allowed = ["tools/call"] }
  tools { denied = ["delete_*"] }
}
`)
	assert.Nil(t, cbp.mcpRulesForPath("mcp/deny-only"))
	assert.Len(t, cbp.mcpDeniesForPath("mcp/deny-only", ""), 1)

	assert.Len(t, cbp.mcpRulesForPath("mcp/mixed"), 1)
	assert.Len(t, cbp.mcpDeniesForPath("mcp/mixed", ""), 1)

	assert.Nil(t, cbp.mcpDeniesForPath("mcp/other", ""), "no allocation for a path no rule reaches")

	// A second path is asked too, and one stanza reaching both answers once.
	assert.Len(t, cbp.mcpDeniesForPath("mcp/other", "mcp/mixed"), 1)
	assert.Len(t, cbp.mcpDeniesForPath("mcp/deny-only", "mcp/mixed"), 2)
	wide := mustMCPIndex(t, `
path "*" {
  tools { denied = ["delete_*"] }
}
`)
	assert.Len(t, wide.mcpDeniesForPath("mcp/a", "mcp/b"), 1)
}

func TestMCPIndex_DenyRuleSegmentWildcard(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/role/+/gateway*" {
  tools { denied = ["delete_*"] }
}
`)
	assert.Len(t, cbp.mcpDeniesForPath("mcp/role/analyst/gateway/call", ""), 1)
	assert.Nil(t, cbp.mcpDeniesForPath("mcp/role/analyst/other/call", ""))
}

func TestMCPIndex_SegmentWildcard(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/role/+/gateway/*" {
  tools { allowed = ["role-scoped"] }
}
`)
	assert.Equal(t, []string{"role-scoped"},
		toolsOf(cbp.mcpRulesForPath("mcp/role/analyst/gateway/call")))
	assert.Nil(t, cbp.mcpRulesForPath("mcp/role/analyst/other/call"))
}

func TestMCPIndex_NoMatchReturnsNil(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/gateway/*" {
  tools { allowed = ["x"] }
}
`)
	assert.Nil(t, cbp.mcpRulesForPath("other/mount/call"))
}

func TestMCPIndex_ExpiredStanzaNotIndexed(t *testing.T) {
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { allowed = ["x"] }
}
`)
	// Expire the stanza after parsing, so the drop is the index's doing rather
	// than the parser's.
	p.Name = "expiring"
	p.Paths[0].Expiration = testPastTime()

	cbp, err := NewCBP(testContext(), []*Policy{p})
	require.NoError(t, err)
	assert.Nil(t, cbp.mcpRulesForPath("mcp/gateway/call"))
}

// TestMCPIndex_DoesNotTouchCapabilityIndex pins the separation: an MCP policy
// contributes no capabilities, so it can never grant on its own.
func TestMCPIndex_DoesNotTouchCapabilityIndex(t *testing.T) {
	cbp := mustMCPIndex(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools   { allowed = ["x"] }
}
`)
	assert.Nil(t, cbp.CheckAllowedFromNonExactPaths("mcp/gateway/call", false),
		"an MCP policy must contribute nothing to the capability index")

	_, exact := cbp.exactRules["mcp/gateway/call"]
	assert.False(t, exact)
	assert.Nil(t, cbp.exactRules, "no capability index is even allocated")
	assert.Nil(t, cbp.prefixRules)
}

// Indexes start nil and are allocated on first use, so a CBP with nothing in
// one of them — no policy at all, or MCP policies only — answers every read
// path without panicking: a nil *radix.Tree cannot be searched.
func TestCBP_EmptyIndexesAnswer(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	empty, err := NewCBP(ctx, nil)
	require.NoError(t, err)
	mcpOnly := mustMCPIndex(t, `
path "mcp/gateway/*" {
  tools {
    allowed = ["x"]
  }
}
`)
	for name, cbp := range map[string]*CBP{"no policy": empty, "MCP only": mcpOnly} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, []string{DenyCapability}, cbp.Capabilities(ctx, "secret/x"))
			assert.Nil(t, cbp.CheckAllowedFromNonExactPaths("secret/x", true))
			for _, op := range []logical.Operation{logical.ReadOperation, logical.ListOperation, logical.ScanOperation} {
				res := cbp.AllowOperation(ctx, &logical.Request{Path: "secret/x/", Operation: op}, nil, false)
				assert.False(t, res.Allowed, "%s", op)
			}
		})
	}
	assert.Nil(t, empty.mcpRulesForPath("mcp/gateway/call"))
	assert.NotEmpty(t, mcpOnly.mcpRulesForPath("mcp/gateway/call"))
}

// TestMCPIndex_MixedPoliciesIndexSeparately compiles a CBP grant and an MCP
// contract together — the normal configuration — and checks each lands in its
// own index, matching the same request path from differently-shaped stanzas.
func TestMCPIndex_MixedPoliciesIndexSeparately(t *testing.T) {
	cbpPolicy := testParsePolicy(t, `
path "mcp/gateway*" {
  capabilities = ["update"]
}
`)
	cbpPolicy.Name = "grant"

	mcpPolicy := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { allowed = ["get_repository"] }
}
`)
	mcpPolicy.Name = "contract"

	cbp, err := NewCBP(testContext(), []*Policy{cbpPolicy, mcpPolicy})
	require.NoError(t, err)

	// Both stanzas cover mcp/gateway/call despite different shapes, because the
	// common key is the request path rather than the stanza text.
	perms := cbp.CheckAllowedFromNonExactPaths("mcp/gateway/call", false)
	require.NotNil(t, perms)
	assert.NotZero(t, perms.CapabilitiesBitmap&UpdateCapabilityInt)
	assert.Empty(t, perms.MCP, "the capability node carries no MCP rules")

	assert.Equal(t, []string{"get_repository"},
		toolsOf(cbp.mcpRulesForPath("mcp/gateway/call")))
}

// TestMCPIndex_AllowOperationConsultsIndex is the other side of the grammar
// move: an attached contract now decides the call, where the capability grant
// alone used to. A path with no contract in scope still passes — that inversion
// is the absence deny-by-default, which lands separately.
func TestMCPIndex_AllowOperationConsultsIndex(t *testing.T) {
	cbpPolicy := testParsePolicy(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`)
	cbpPolicy.Name = "grant"

	mcpPolicy := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["permitted"] }
}
`)
	mcpPolicy.Name = "contract"

	withoutMCP, err := NewCBP(testContext(), []*Policy{cbpPolicy})
	require.NoError(t, err)
	withMCP, err := NewCBP(testContext(), []*Policy{cbpPolicy, mcpPolicy})
	require.NoError(t, err)

	denied := newMCPRequest(t, "mcp/gateway/",
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"forbidden"},"id":1}`)

	base := withoutMCP.AllowOperation(testContext(), denied, nil, false)
	assert.False(t, base.Allowed, "no contract in scope: nothing permits the call")
	require.NotNil(t, base.MCPDecision)
	assert.Equal(t, mcpRuleTypeNoMCPPolicy, base.MCPDecision.RuleType)

	gated := withMCP.AllowOperation(testContext(), denied, nil, false)
	assert.False(t, gated.Allowed, "the contract is consulted through the index")
	require.NotNil(t, gated.MCPDecision)
	assert.Equal(t, mcpRuleTypeAllowedTools, gated.MCPDecision.RuleType)

	permitted := newMCPRequest(t, "mcp/gateway/",
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"permitted"},"id":1}`)
	ok := withMCP.AllowOperation(testContext(), permitted, nil, false)
	assert.True(t, ok.Allowed)
}

// TestGetPolicyAnyType_ResolvesBothTypes covers the flat-name resolution that
// lets a token attach a CBP and an MCP policy in one list.
func TestGetPolicyAnyType_ResolvesBothTypes(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	cbpPolicy := testParsePolicy(t, `path "mcp/gateway/*" { capabilities = ["update"] }`)
	cbpPolicy.Name = "grant"
	require.NoError(t, ps.SetPolicy(ctx, cbpPolicy, nil))

	mcpPolicy := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { allowed = ["x"] }
}
`)
	mcpPolicy.Name = "contract"
	require.NoError(t, ps.SetPolicy(ctx, mcpPolicy, nil))

	got, err := ps.getPolicyAnyType(ctx, "grant")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, PolicyTypeCBP, got.Type)

	got, err = ps.getPolicyAnyType(ctx, "contract")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, PolicyTypeMCP, got.Type)

	missing, err := ps.getPolicyAnyType(ctx, "nobody")
	require.NoError(t, err)
	assert.Nil(t, missing, "a dangling name resolves to nothing, as before")
}

// TestGetPolicyAnyType_ResolvesRoot is the regression guard for the trap in
// this resolver: the root policy is synthesized, never stored. A version built
// on direct barrier reads returns nil here, NewCBP never sets a.root, and every
// root token is denied everywhere.
func TestGetPolicyAnyType_ResolvesRoot(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	got, err := ps.getPolicyAnyType(ctx, "root")
	require.NoError(t, err)
	require.NotNil(t, got, "the synthesized root policy must resolve")
	assert.Equal(t, "root", got.Name)
	assert.Equal(t, PolicyTypeCBP, got.Type)

	cbp, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"root"}})
	require.NoError(t, err)
	assert.True(t, cbp.root, "a root token must still get root privileges")

	res := cbp.AllowOperation(ctx, &logical.Request{
		Path:      "any/path/at/all",
		Operation: logical.UpdateOperation,
	}, nil, false)
	assert.True(t, res.Allowed)
	assert.True(t, res.IsRoot)
}

// TestCBP_CompilesAttachedMCPPolicy proves an MCP policy attached by name
// reaches the index through the store, not just through a hand-built CBP.
func TestCBP_CompilesAttachedMCPPolicy(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	cbpPolicy := testParsePolicy(t, `path "mcp/gateway/*" { capabilities = ["update"] }`)
	cbpPolicy.Name = "grant"
	require.NoError(t, ps.SetPolicy(ctx, cbpPolicy, nil))

	mcpPolicy := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { allowed = ["get_repository"] }
}
`)
	mcpPolicy.Name = "contract"
	require.NoError(t, ps.SetPolicy(ctx, mcpPolicy, nil))

	cbp, err := ps.CBP(ctx, map[string][]string{
		namespace.RootNamespaceID: {"grant", "contract"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{"get_repository"},
		toolsOf(cbp.mcpRulesForPath("mcp/gateway/call")))
}

// TestCBP_RepeatedCompileDoesNotAccumulate is the regression guard for the
// sharpest hazard in the index: CBP() hands out cached *Policy pointers from
// the LRU, so if the same-key merge appended to a CBPPermissions still owned by
// a cached policy, every compile would grow the rule-sets and corrupt the
// cache. Building the index twice from the same cached policies must be
// idempotent, and the source policies must come back unchanged.
func TestCBP_RepeatedCompileDoesNotAccumulate(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	for i, doc := range []string{
		`
path "mcp/gateway/*" {
  tools { allowed = ["first"] }
}
`,
		`
path "mcp/gateway/*" {
  tools { allowed = ["second"] }
}
`,
	} {
		p := testParseMCPPolicy(t, doc)
		p.Name = fmt.Sprintf("contract-%d", i)
		require.NoError(t, ps.SetPolicy(ctx, p, nil))
	}

	names := map[string][]string{
		namespace.RootNamespaceID: {"contract-0", "contract-1"},
	}

	first, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	require.Len(t, first.mcpRulesForPath("mcp/gateway/call"), 2)

	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	assert.Len(t, second.mcpRulesForPath("mcp/gateway/call"), 2,
		"a second compile over the same cached policies must not accumulate rule-sets")

	// And the cached policies themselves must still hold one rule-set each.
	for _, name := range []string{"contract-0", "contract-1"} {
		cached, err := ps.GetPolicy(ctx, name, PolicyTypeMCP)
		require.NoError(t, err)
		require.Len(t, cached.Paths, 1)
		assert.Len(t, cached.Paths[0].Permissions.MCP, 1,
			"compiling must not mutate the cached policy %q", name)
	}
}

// TestMCPIndex_NamespaceScoped covers the namespace-prefixed path key and the
// child-namespace MCP view, neither of which the root-namespace tests exercise.
func TestMCPIndex_NamespaceScoped(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	rootCtx := testContext()

	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, core.namespaceStore.SetNamespace(rootCtx, child))
	nsCtx := namespace.ContextWithNamespace(context.Background(), child)

	p, err := ParseMCPPolicy(child, `
path "mcp/gateway/*" {
  tools { allowed = ["scoped"] }
}
`)
	require.NoError(t, err)
	p.Name = "ns-contract"
	require.NoError(t, ps.SetPolicy(nsCtx, p, nil))

	// The stanza key carries the namespace path, so it matches only there.
	require.Len(t, p.Paths, 1)
	assert.Equal(t, "team-a/mcp/gateway/", p.Paths[0].Path)

	cbp, err := ps.CBP(nsCtx, map[string][]string{child.ID: {"ns-contract"}})
	require.NoError(t, err)

	assert.Equal(t, []string{"scoped"},
		toolsOf(cbp.mcpRulesForPath("team-a/mcp/gateway/call")))
	assert.Nil(t, cbp.mcpRulesForPath("mcp/gateway/call"),
		"a namespaced contract must not match the unprefixed path")
}

// TestNewCBP_RootWithMCPPolicy pins that an MCP policy alongside root is inert
// rather than fatal. Root bypasses the MCP gate entirely, so counting a
// contract as a competing grant would turn a harmless attachment into a 500 on
// every request the token makes.
func TestNewCBP_RootWithMCPPolicy(t *testing.T) {
	rootPolicy := &Policy{Name: "root", Type: PolicyTypeCBP, namespace: namespace.RootNamespace}

	contract := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { allowed = ["ignored"] }
}
`)
	contract.Name = "contract"

	cbp, err := NewCBP(testContext(), []*Policy{rootPolicy, contract})
	require.NoError(t, err, "an MCP policy must not collide with root")
	assert.True(t, cbp.root)

	// The contract is still indexed; root simply never consults it.
	assert.Equal(t, []string{"ignored"}, toolsOf(cbp.mcpRulesForPath("mcp/gateway/call")))

	res := cbp.AllowOperation(testContext(), &logical.Request{
		Path:      "mcp/gateway/call",
		Operation: logical.UpdateOperation,
	}, nil, false)
	assert.True(t, res.Allowed)
	assert.True(t, res.IsRoot)
}

// TestNewCBP_RootWithAnotherGrantStillRejected proves the exclusivity rule
// still holds for the case it was written for: a second capability policy.
func TestNewCBP_RootWithAnotherGrantStillRejected(t *testing.T) {
	rootPolicy := &Policy{Name: "root", Type: PolicyTypeCBP, namespace: namespace.RootNamespace}

	other := testParsePolicy(t, `path "secret/*" { capabilities = ["read"] }`)
	other.Name = "other"

	_, err := NewCBP(testContext(), []*Policy{rootPolicy, other})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "other policies present along with root")
}

// TestMCPDecision_PolicyName_MultiplePolicies pins what PolicyName means when
// several contracts cover one path — the case where a single name could
// mislead. It always names the source of the reported rule.
func TestMCPDecision_PolicyName_MultiplePolicies(t *testing.T) {
	grant := testParsePolicy(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`)
	grant.Name = "grant"

	narrow := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["alpha"] }
}
`)
	narrow.Name = "narrow-contract"

	wide := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["beta"] }
}
`)
	wide.Name = "wide-contract"

	cbp, err := NewCBP(testContext(), []*Policy{grant, narrow, wide})
	require.NoError(t, err)

	// Allowed by the second contract only: evaluation stops there, and the
	// record names the contract that permitted it.
	allowed := cbp.AllowOperation(testContext(),
		newMCPRequest(t, "mcp/gateway/",
			`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"beta"},"id":1}`),
		nil, false)
	require.True(t, allowed.Allowed)
	require.NotNil(t, allowed.MCPDecision)
	assert.Equal(t, "wide-contract", allowed.MCPDecision.PolicyName)

	// Denied by both: the reported rule comes from one of them, and PolicyName
	// agrees with it. It is the source of the reason, not the sole cause —
	// editing only that policy would not lift the denial.
	denied := cbp.AllowOperation(testContext(),
		newMCPRequest(t, "mcp/gateway/",
			`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"gamma"},"id":1}`),
		nil, false)
	require.False(t, denied.Allowed)
	require.NotNil(t, denied.MCPDecision)
	assert.Contains(t, []string{"narrow-contract", "wide-contract"},
		denied.MCPDecision.PolicyName)
	assert.Equal(t, mcpRuleTypeAllowedTools, denied.MCPDecision.RuleType)
}

// TestMCPDecision_PolicyName_EmptyOnStructuralDeny pins the carve-out: a body
// that never parses is refused before any contract is chosen, so there is no
// policy to name.
func TestMCPDecision_PolicyName_EmptyOnStructuralDeny(t *testing.T) {
	cbp := mustCBPWithMCP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
}
`)
	res := cbp.AllowOperation(testContext(),
		newMCPRequest(t, "mcp/gateway/", `{"jsonrpc":"2.0","method":`), nil, false)

	require.False(t, res.Allowed)
	require.NotNil(t, res.MCPDecision)
	assert.Equal(t, mcpRuleTypeMalformedJSONRPC, res.MCPDecision.RuleType)
	assert.Empty(t, res.MCPDecision.PolicyName)
}

// TestMCPAbsenceDeny_RootBypasses pins that a root token still reaches an
// MCP-shaped request with no contract in scope. Root is the break-glass path:
// making it answer to a contract would let a misconfigured MCP policy lock an
// operator out of the mount they need to fix it.
func TestMCPAbsenceDeny_RootBypasses(t *testing.T) {
	rootPolicy := &Policy{Name: "root", Type: PolicyTypeCBP, namespace: namespace.RootNamespace}
	cbp, err := NewCBP(testContext(), []*Policy{rootPolicy})
	require.NoError(t, err)

	req := newMCPRequest(t, "mcp/gateway/",
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"anything"},"id":1}`)
	res := cbp.AllowOperation(testContext(), req, nil, false)

	assert.True(t, res.Allowed)
	assert.True(t, res.IsRoot)
	assert.Nil(t, res.MCPDecision, "root returns before the MCP gate")
	assert.Nil(t, req.MCPListFilter)
}

// TestMCPAbsenceDeny_DescriptorStates walks the states the extractor can
// produce against a path with no contract, because only one of them denies.
func TestMCPAbsenceDeny_DescriptorStates(t *testing.T) {
	cbp := mustCBP(t, `
path "mcp/gateway/*" {
  capabilities = ["update"]
}
`)
	base := func() *logical.Request {
		return &logical.Request{Path: "mcp/gateway/", Operation: logical.UpdateOperation}
	}

	t.Run("nil descriptor passes", func(t *testing.T) {
		// Every non-MCP mount: the backend does not implement the marker.
		res := cbp.AllowOperation(testContext(), base(), nil, false)
		assert.True(t, res.Allowed)
		assert.Nil(t, res.MCPDecision)
	})

	t.Run("empty sentinel passes", func(t *testing.T) {
		// The body-less verbs on an MCP URL, and every httpproxy provider whose
		// spec leaves the enforcement hook unset.
		req := base()
		req.MCPDescriptor = &logical.MCPRequestDescriptor{}
		res := cbp.AllowOperation(testContext(), req, nil, false)
		assert.True(t, res.Allowed)
		assert.Nil(t, res.MCPDecision)
	})

	t.Run("populated denies", func(t *testing.T) {
		req := newMCPRequest(t, "mcp/gateway/",
			`{"jsonrpc":"2.0","method":"tools/list","id":1}`)
		res := cbp.AllowOperation(testContext(), req, nil, false)
		assert.False(t, res.Allowed)
		require.NotNil(t, res.MCPDecision)
		assert.Equal(t, mcpRuleTypeNoMCPPolicy, res.MCPDecision.RuleType)
	})

	t.Run("batch denies", func(t *testing.T) {
		// A batch is as MCP-shaped as a single call; nothing about the absence
		// deny depends on there being exactly one.
		req := newMCPRequest(t, "mcp/gateway/", `[
			{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a"},"id":1},
			{"jsonrpc":"2.0","method":"tools/call","params":{"name":"b"},"id":2}
		]`)
		res := cbp.AllowOperation(testContext(), req, nil, false)
		assert.False(t, res.Allowed)
		require.NotNil(t, res.MCPDecision)
		assert.Equal(t, mcpRuleTypeNoMCPPolicy, res.MCPDecision.RuleType)
	})

	t.Run("parse failure denies", func(t *testing.T) {
		// A malformed body is populated too, so it is refused rather than
		// proxied. It reports the absence, not the malformation — the contract
		// that would have judged the body does not exist.
		req := newMCPRequest(t, "mcp/gateway/", `{"jsonrpc":"2.0","method":`)
		res := cbp.AllowOperation(testContext(), req, nil, false)
		assert.False(t, res.Allowed)
		require.NotNil(t, res.MCPDecision)
		assert.Equal(t, mcpRuleTypeNoMCPPolicy, res.MCPDecision.RuleType)
	})
}

// TestMCPAbsenceDeny_NamespaceScoped covers the absence deny where the path key
// carries a namespace prefix. PR 4 is the first place absence itself decides an
// outcome, so the namespaced lookup is worth pinning on both sides: a contract
// in the namespace governs, and the same mount without one refuses.
func TestMCPAbsenceDeny_NamespaceScoped(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	rootCtx := testContext()

	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, core.namespaceStore.SetNamespace(rootCtx, child))
	nsCtx := namespace.ContextWithNamespace(context.Background(), child)

	grant, err := ParseCBPPolicy(child, `path "mcp/gateway/*" { capabilities = ["update"] }`)
	require.NoError(t, err)
	grant.Name = "ns-grant"
	require.NoError(t, ps.SetPolicy(nsCtx, grant, nil))

	// The request path is namespace-relative; AllowOperation prefixes it.
	req := func() *logical.Request {
		return newMCPRequest(t, "mcp/gateway/",
			`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"},"id":1}`)
	}

	ungoverned, err := ps.CBP(nsCtx, map[string][]string{child.ID: {"ns-grant"}})
	require.NoError(t, err)
	res := ungoverned.AllowOperation(nsCtx, req(), nil, false)
	assert.False(t, res.Allowed, "a namespaced mount with no contract refuses too")
	require.NotNil(t, res.MCPDecision)
	assert.Equal(t, mcpRuleTypeNoMCPPolicy, res.MCPDecision.RuleType)

	contract, err := ParseMCPPolicy(child, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
  tools { allowed = ["x"] }
}
`)
	require.NoError(t, err)
	contract.Name = "ns-contract"
	require.NoError(t, ps.SetPolicy(nsCtx, contract, nil))

	governed, err := ps.CBP(nsCtx, map[string][]string{child.ID: {"ns-grant", "ns-contract"}})
	require.NoError(t, err)
	ok := governed.AllowOperation(nsCtx, req(), nil, false)
	assert.True(t, ok.Allowed, "the namespaced contract governs the namespaced path")
	require.NotNil(t, ok.MCPDecision)
	assert.Equal(t, "allow", ok.MCPDecision.Decision)
}

func testPastTime() time.Time {
	return time.Now().Add(-time.Hour)
}

// mustGitCBP compiles the given git documents, named p0, p1 and so on.
func mustGitCBP(t testing.TB, documents ...string) *CBP {
	t.Helper()
	policies := make([]*Policy, 0, len(documents))
	for i, doc := range documents {
		p, err := ParseGitPolicy(namespace.RootNamespace, doc)
		require.NoError(t, err)
		p.Name = fmt.Sprintf("p%d", i)
		policies = append(policies, p)
	}
	cbp, err := NewCBP(testContext(), policies)
	require.NoError(t, err)
	return cbp
}

// gitScopeNames is what a scope holds, each stanza as its policy and first rule.
func gitScopeNames(scope gitScope) (allows, denies []string) {
	name := func(s gitStanza) string {
		if len(s.refs) == 0 {
			return s.policy
		}
		return s.policy + " " + s.refs[0].written
	}
	for _, s := range scope.allows {
		allows = append(allows, name(s))
	}
	for _, s := range scope.denies {
		denies = append(denies, name(s))
	}
	return allows, denies
}

// Which stanzas can allow a push and which can refuse it: the ones at the most
// specific path allow, and one that denies does so on every path it matches.
func TestGitScope(t *testing.T) {
	const push = "github/gateway/acme/app.git/git-receive-pack"
	stanza := func(path, body string) string { return fmt.Sprintf("path %q {\n%s\n}\n", path, body) }
	const (
		allow   = "branch \"a\" {\nallowed = [\"create\"]\n}"
		allow2  = "branch \"b\" {\nallowed = [\"create\"]\n}"
		deny    = "branch \"d\" {\ndenied = [\"create\"]\n}"
		mixed   = "branch \"m\" {\nallowed = [\"create\"]\ndenied = [\"delete\"]\n}"
		optAll  = "push_options {\nallowed = [\"*\"]\n}"
		optDeny = "push_options {\ndenied = [\"*\"]\n}"
	)
	for name, tc := range map[string]struct {
		documents      []string
		allows, denies []string
	}{
		"nothing matches":           {[]string{stanza("gitlab/gateway/*", allow+"\n"+deny)}, nil, nil},
		"exact over prefix":         {[]string{stanza("github/gateway/*", allow), stanza(push, allow2)}, []string{`p1 branch "b"`}, nil},
		"longest prefix":            {[]string{stanza("github/gateway/acme/*", allow), stanza("github/gateway/*", allow2)}, []string{`p0 branch "a"`}, nil},
		"prefix over wildcard":      {[]string{stanza("+/gateway/acme/app.git/*", allow), stanza("github/gateway/*", allow2)}, []string{`p1 branch "b"`}, nil},
		"same path, two policies":   {[]string{stanza("github/gateway/acme/*", allow), stanza("github/gateway/acme/*", allow2)}, []string{`p0 branch "a"`, `p1 branch "b"`}, nil},
		"same path, one policy":     {[]string{stanza("github/gateway/acme/*", allow) + stanza("github/gateway/acme/*", allow2)}, []string{`p0 branch "a"`, `p0 branch "b"`}, nil},
		"same wildcard path":        {[]string{stanza("+/gateway/acme/*", allow), stanza("+/gateway/acme/*", allow2)}, []string{`p0 branch "a"`, `p1 branch "b"`}, nil},
		"whole over prefix":         {[]string{stanza("github/gateway/+/app.git/git-receive-pack", allow), stanza("github/gateway/+/app.git/git-receive-*", allow2)}, []string{`p0 branch "a"`}, nil},
		"fewer wildcards":           {[]string{stanza("github/gateway/+/+/git-receive-pack", allow), stanza("github/gateway/+/app.git/git-receive-pack", allow2)}, []string{`p1 branch "b"`}, nil},
		"longer wildcard path":      {[]string{stanza("+/gateway/acme/*", allow), stanza("+/gateway/*", allow2)}, []string{`p0 branch "a"`}, nil},
		"a winner replaces several": {[]string{stanza("github/*", allow), stanza("github/*", allow2), stanza("github/gateway/*", allow)}, []string{`p2 branch "a"`}, nil},

		"a floor alone":                {[]string{stanza("*", deny)}, nil, []string{`p0 branch "d"`}},
		"a floor under a narrower one": {[]string{stanza("*", deny), stanza("github/gateway/*", allow)}, []string{`p1 branch "a"`}, []string{`p0 branch "d"`}},
		"a narrow deny doesn't win":    {[]string{stanza("github/gateway/*", allow), stanza(push, deny)}, []string{`p0 branch "a"`}, []string{`p1 branch "d"`}},
		"a narrow option deny neither": {[]string{stanza("github/gateway/*", allow), stanza(push, optDeny)}, []string{`p0 branch "a"`}, []string{"p1"}},
		"a mixed one that loses":       {[]string{stanza("github/*", mixed), stanza("github/gateway/*", allow)}, []string{`p1 branch "a"`}, []string{`p0 branch "m"`}},
		"a mixed one that wins":        {[]string{stanza("github/gateway/*", mixed)}, []string{`p0 branch "m"`}, []string{`p0 branch "m"`}},
		"an empty stanza wins":         {[]string{stanza("github/*", allow), stanza("github/gateway/*", "")}, []string{"p1"}, nil},
		"an options one wins":          {[]string{stanza("github/*", allow), stanza("github/gateway/*", optAll)}, []string{"p1"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cbp := mustGitCBP(t, tc.documents...)
			for range 2 { // asking leaves nothing behind
				allows, denies := gitScopeNames(cbp.gitScopeFor(push, time.Now()))
				assert.Equal(t, tc.allows, allows, "can allow")
				assert.Equal(t, tc.denies, denies, "can refuse")
			}
		})
	}

	// A stanza that expires after it was parsed is dropped, its denies too.
	cbp := mustGitCBP(t, stanza("github/gateway/*", mixed))
	cbp.gitPolicies[0].Paths[0].Expiration = testPastTime()
	scope := cbp.gitScopeFor(push, time.Now())
	assert.True(t, scope.empty())
	scope = cbp.gitScopeFor(push, testPastTime().Add(-time.Second))
	assert.False(t, scope.empty())
}

// The git stanzas are ranked without the indexes the other types use, so the two
// must pick the same winner, whatever the stanzas and the path.
func TestGitScope_RanksAsTheIndexDoes(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	segments := []string{"a", "ab", "abc", "b"}
	pick := func(from []string) string { return from[rnd.IntN(len(from))] }
	randomPath := func(patterns bool) string {
		parts := make([]string, 1+rnd.IntN(4))
		for i := range parts {
			if parts[i] = pick(segments); patterns && rnd.IntN(3) == 0 {
				parts[i] = "+"
			}
		}
		path := strings.Join(parts, "/")
		switch {
		case patterns && rnd.IntN(2) == 0 && parts[len(parts)-1] != "+":
			return path + "*"
		case patterns && rnd.IntN(4) == 0:
			return path + "/*"
		}
		return path + "/gateway/r.git/git-receive-pack" // a git policy takes no other exact path
	}

	matched, several := 0, 0
	for range 3000 {
		var gitDocs, mcpDocs []string
		for i := range 1 + rnd.IntN(8) {
			path := randomPath(true)
			gitDocs = append(gitDocs, fmt.Sprintf("path %q {\nbranch \"p%d\" {\nallowed = [\"create\"]\n}\n}\n", path, i))
			mcpDocs = append(mcpDocs, fmt.Sprintf("path %q {\ntools {\nallowed = [\"p%d\"]\n}\n}\n", path, i))
		}
		git, mcp := mustGitCBP(t, gitDocs...), mustMCPIndex(t, mcpDocs...)
		for range 5 {
			path := randomPath(false)
			var want, got []string
			for _, set := range mcp.mcpRulesForPath(path) {
				want = append(want, set.SourcePolicy)
			}
			for _, s := range git.gitScopeFor(path, time.Now()).allows {
				got = append(got, s.policy)
			}
			require.Equal(t, want, got, "path %q under\n%s", path, strings.Join(gitDocs, ""))
			if len(got) > 0 {
				matched++
			}
			if len(got) > 1 {
				several++
			}
		}
	}
	assert.Greater(t, matched, 1000, "paths that matched")
	assert.Greater(t, several, 100, "paths with several winners")
}
