// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/armon/go-radix"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
)

// Helper function to create a context with root namespace
func testContext() context.Context {
	return namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
}

// Helper function to parse a policy for testing
func testParsePolicy(t testing.TB, rules string) *Policy {
	t.Helper()
	policy, err := ParseCBPPolicy(namespace.RootNamespace, rules)
	require.NoError(t, err)
	return policy
}

// TestCBP_ConditionIsIdentityIndependent proves a condition compiles once and is
// evaluated against per-token activation data — never recompiled per identity.
// One CBP, two different tokens, opposite outcomes driven purely by token data.
func TestCBP_ConditionIsIdentityIndependent(t *testing.T) {
	ctx := testContext()
	p := testParsePolicy(t, `path "secret/x" { capabilities = ["read"] condition = "agent.metadata.env == 'prod'" }`)
	cbp, err := NewCBP(ctx, []*Policy{p})
	require.NoError(t, err)

	req := &logical.Request{Operation: logical.ReadOperation, Path: "secret/x"}
	prod := &logical.TokenEntry{Metadata: map[string]string{"env": "prod"}}
	dev := &logical.TokenEntry{Metadata: map[string]string{"env": "dev"}}

	assert.True(t, cbp.AllowOperation(ctx, req, prod, false).Allowed)
	assert.False(t, cbp.AllowOperation(ctx, req, dev, false).Allowed)
}

// TestCBP_CompiledConditionSharedAcrossCallers confirms a conditioned policy is
// parsed — and therefore its CEL program compiled — exactly once, and reused by
// every caller. That reuse is what the no-templated-policies invariant buys: the
// compiled program depends on the policy set alone, never on token identity, so
// one copy can serve everyone.
//
// The CBP assembled from those policies is deliberately *not* shared. Building it
// is microseconds, and a cache of assembled CBPs previously outlived the policy
// it was built from, so a deleted grant went on being enforced. What must be
// shared is the expensive part; what must be fresh is the part that has to
// reflect the current policy.
func TestCBP_CompiledConditionSharedAcrossCallers(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	p := testParsePolicy(t, `path "secret/x" { capabilities = ["read"] condition = "agent.metadata.env == 'prod'" }`)
	p.Name = "cond"
	p.Type = PolicyTypeCBP
	require.NoError(t, ps.SetPolicy(ctx, p, nil))

	names := map[string][]string{namespace.RootNamespaceID: {"cond"}}
	first, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)

	assert.NotSame(t, first, second, "each caller assembles its own CBP from the current policies")

	// Both assemblies drew on the same parsed policy, which is what holds the
	// compiled CEL program — so the condition was compiled once, not per call.
	cached, ok := ps.tokenPoliciesLRU.Get(ps.cacheKey(namespace.RootNamespace, "cond", PolicyTypeCBP))
	require.True(t, ok, "the parsed policy must stay cached")
	require.Len(t, cached.Paths, 1)
	assert.NotNil(t, cached.Paths[0].Permissions.Condition,
		"the cached policy carries the compiled condition shared by every caller")
}

// =============================================================================
// CBP Creation Tests
// =============================================================================

func TestNewCBP_EmptyPolicies(t *testing.T) {
	ctx := testContext()

	cbp, err := NewCBP(ctx, []*Policy{})
	require.NoError(t, err)
	require.NotNil(t, cbp)
	assert.False(t, cbp.root)
}

func TestNewCBP_NilPolicies(t *testing.T) {
	ctx := testContext()

	cbp, err := NewCBP(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, cbp)
}

func TestNewCBP_NilPolicyInList(t *testing.T) {
	ctx := testContext()

	policies := []*Policy{nil, nil}
	cbp, err := NewCBP(ctx, policies)
	require.NoError(t, err)
	require.NotNil(t, cbp)
}

func TestNewCBP_NoNamespace(t *testing.T) {
	ctx := context.Background()

	_, err := NewCBP(ctx, []*Policy{})
	require.Error(t, err)
}

func TestNewCBP_SinglePolicy(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data/*" {
			capabilities = ["read", "list"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)
	require.NotNil(t, cbp)
	assert.False(t, cbp.root)
}

func TestNewCBP_InvalidPolicyType(t *testing.T) {
	ctx := testContext()

	policy := &Policy{
		Name: "invalid",
		Type: PolicyType(99), // Invalid type
	}

	_, err := NewCBP(ctx, []*Policy{policy})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wrong type")
}

// =============================================================================
// Root Policy Tests
// =============================================================================

func TestNewCBP_RootPolicy(t *testing.T) {
	ctx := testContext()

	policy := &Policy{
		Name:      "root",
		Type:      PolicyTypeCBP,
		namespace: namespace.RootNamespace,
	}

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)
	require.NotNil(t, cbp)
	assert.True(t, cbp.root)
}

func TestNewCBP_RootPolicyWithOtherPolicies(t *testing.T) {
	ctx := testContext()

	rootPolicy := &Policy{
		Name:      "root",
		Type:      PolicyTypeCBP,
		namespace: namespace.RootNamespace,
	}

	otherPolicy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
	`)

	// Root policy cannot be combined with other policies
	_, err := NewCBP(ctx, []*Policy{rootPolicy, otherPolicy})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "other policies present along with root")
}

func TestCBP_RootAllowsEverything(t *testing.T) {
	ctx := testContext()

	policy := &Policy{
		Name:      "root",
		Type:      PolicyTypeCBP,
		namespace: namespace.RootNamespace,
	}

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// Test various paths and operations
	testCases := []struct {
		path      string
		operation logical.Operation
	}{
		{"secret/data/test", logical.ReadOperation},
		{"secret/data/test", logical.CreateOperation},
		{"secret/data/test", logical.UpdateOperation},
		{"secret/data/test", logical.DeleteOperation},
		{"secret/data/test", logical.ListOperation},
		{"sys/mounts", logical.ReadOperation},
		{"any/path/here", logical.ReadOperation},
	}

	for _, tc := range testCases {
		t.Run(tc.path+"_"+string(tc.operation), func(t *testing.T) {
			req := &logical.Request{
				Path:      tc.path,
				Operation: tc.operation,
			}

			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.True(t, result.Allowed)
			assert.True(t, result.IsRoot)
			assert.True(t, result.RootPrivs)
		})
	}
}

// =============================================================================
// Path Matching Tests - Exact Paths
// =============================================================================

func TestCBP_ExactPathMatch(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data/mykey" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// Exact match should be allowed
	req := &logical.Request{
		Path:      "secret/data/mykey",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	// Different path should not be allowed
	req.Path = "secret/data/otherkey"
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

func TestCBP_ExactPathNoMatch(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data/specific" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// Partial match should not work
	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)

	// Longer path should not match
	req.Path = "secret/data/specific/extra"
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

// =============================================================================
// Path Matching Tests - Prefix Paths (glob)
// =============================================================================

func TestCBP_PrefixPathMatch(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data/*" {
			capabilities = ["read", "list"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	testCases := []struct {
		path    string
		allowed bool
	}{
		{"secret/data/key1", true},
		{"secret/data/key1/nested", true},
		{"secret/data/", true},
		{"secret/data", false}, // No trailing slash or content after prefix
		{"secret/other/key", false},
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			req := &logical.Request{
				Path:      tc.path,
				Operation: logical.ReadOperation,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.Equal(t, tc.allowed, result.Allowed, "path: %s", tc.path)
		})
	}
}

func TestCBP_MultiplePrefixPaths(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
		path "kv/*" {
			capabilities = ["read", "create"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// secret/* should only have read
	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)

	// kv/* should have read and create
	req.Path = "kv/data"
	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
}

// =============================================================================
// Path Matching Tests - Segment Wildcards (+)
// =============================================================================

func TestCBP_SegmentWildcard(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/+/data" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	testCases := []struct {
		path    string
		allowed bool
	}{
		{"secret/app1/data", true},
		{"secret/app2/data", true},
		{"secret/any-thing/data", true},
		{"secret/data", false},            // Missing segment
		{"secret/app1/data/extra", false}, // Extra segment
		{"secret/app1/metadata", false},   // Different final segment
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			req := &logical.Request{
				Path:      tc.path,
				Operation: logical.ReadOperation,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.Equal(t, tc.allowed, result.Allowed, "path: %s", tc.path)
		})
	}
}

func TestCBP_MultipleSegmentWildcards(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/+/data/+" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	testCases := []struct {
		path    string
		allowed bool
	}{
		{"secret/app1/data/key1", true},
		{"secret/app2/data/key2", true},
		{"secret/app1/data", false},            // Missing last segment
		{"secret/app1/metadata/key1", false},   // Wrong middle segment
		{"secret/app1/data/key1/extra", false}, // Extra segment
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			req := &logical.Request{
				Path:      tc.path,
				Operation: logical.ReadOperation,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.Equal(t, tc.allowed, result.Allowed, "path: %s", tc.path)
		})
	}
}

func TestCBP_SegmentWildcardWithGlob(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/+/data/*" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	testCases := []struct {
		path    string
		allowed bool
	}{
		{"secret/app1/data/key1", true},
		{"secret/app2/data/key2/nested", true},
		{"secret/app1/data/", true},
		{"secret/app1/metadata/key", false},
	}

	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			req := &logical.Request{
				Path:      tc.path,
				Operation: logical.ReadOperation,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.Equal(t, tc.allowed, result.Allowed, "path: %s", tc.path)
		})
	}
}

// =============================================================================
// Capability Tests
// =============================================================================

func TestCBP_AllCapabilities(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "test/*" {
			capabilities = ["create", "read", "update", "delete", "list", "sudo", "patch", "scan"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	operations := []logical.Operation{
		logical.CreateOperation,
		logical.ReadOperation,
		logical.UpdateOperation,
		logical.DeleteOperation,
		logical.ListOperation,
		logical.PatchOperation,
		logical.ScanOperation,
	}

	for _, op := range operations {
		t.Run(string(op), func(t *testing.T) {
			req := &logical.Request{
				Path:      "test/key",
				Operation: op,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.True(t, result.Allowed, "operation: %s", op)
		})
	}

	// Check sudo privilege
	req := &logical.Request{
		Path:      "test/key",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.RootPrivs)
}

func TestCBP_SpecificCapabilities(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "readonly/*" {
			capabilities = ["read"]
		}
		path "writeonly/*" {
			capabilities = ["create", "update"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// readonly path
	req := &logical.Request{
		Path:      "readonly/key",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)

	// writeonly path
	req.Path = "writeonly/key"
	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	req.Operation = logical.ReadOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

func TestCBP_DenyCapability(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/sensitive/*" {
			capabilities = ["deny"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	operations := []logical.Operation{
		logical.CreateOperation,
		logical.ReadOperation,
		logical.UpdateOperation,
		logical.DeleteOperation,
		logical.ListOperation,
	}

	for _, op := range operations {
		t.Run(string(op), func(t *testing.T) {
			req := &logical.Request{
				Path:      "secret/sensitive/key",
				Operation: op,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.False(t, result.Allowed, "operation %s should be denied", op)
		})
	}
}

func TestCBP_HelpOperationAlwaysAllowed(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["deny"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.HelpOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
}

// =============================================================================
// Policy Merging Tests
// =============================================================================

func TestCBP_MergePoliciesAddCapabilities(t *testing.T) {
	ctx := testContext()

	policy1 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
	`)

	policy2 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["create", "update"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy1, policy2})
	require.NoError(t, err)

	// Should have combined capabilities
	req := &logical.Request{
		Path:      "secret/key",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	req.Operation = logical.UpdateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	// But not delete
	req.Operation = logical.DeleteOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

func TestCBP_DenyOverridesAll(t *testing.T) {
	ctx := testContext()

	// First policy allows
	policy1 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read", "create", "update"]
		}
	`)

	// Second policy denies
	policy2 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["deny"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy1, policy2})
	require.NoError(t, err)

	// All operations should be denied
	req := &logical.Request{
		Path:      "secret/key",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)

	req.Operation = logical.CreateOperation
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

func TestCBP_ExistingDenyNotOverridden(t *testing.T) {
	ctx := testContext()

	// First policy denies
	policy1 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["deny"]
		}
	`)

	// Second policy tries to allow
	policy2 := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read", "create"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy1, policy2})
	require.NoError(t, err)

	// Should still be denied
	req := &logical.Request{
		Path:      "secret/key",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)
}

// =============================================================================
// Capabilities Method Tests
// =============================================================================

func TestCBP_Capabilities(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read", "list", "create"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	caps := cbp.Capabilities(ctx, "secret/data")
	assert.Contains(t, caps, ReadCapability)
	assert.Contains(t, caps, ListCapability)
	assert.Contains(t, caps, CreateCapability)
	assert.NotContains(t, caps, UpdateCapability)
	assert.NotContains(t, caps, DeleteCapability)
}

func TestCBP_CapabilitiesNoMatch(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	caps := cbp.Capabilities(ctx, "other/path")
	assert.Contains(t, caps, DenyCapability)
	assert.Len(t, caps, 1)
}

func TestCBP_CapabilitiesRoot(t *testing.T) {
	ctx := testContext()

	policy := &Policy{
		Name:      "root",
		Type:      PolicyTypeCBP,
		namespace: namespace.RootNamespace,
	}

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	caps := cbp.Capabilities(ctx, "any/path")
	assert.Contains(t, caps, RootCapability)
	assert.Len(t, caps, 1)
}

// =============================================================================
// List Operation Tests
// =============================================================================

func TestCBP_ListOperation(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data" {
			capabilities = ["list"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// List operation with trailing slash
	req := &logical.Request{
		Path:      "secret/data/",
		Operation: logical.ListOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	// List operation without trailing slash
	req.Path = "secret/data"
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
}

func TestCBP_ListWithPaginationLimit(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/data" {
			capabilities = ["list"]
			pagination_limit = 100
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// Within limit
	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ListOperation,
		Data: map[string]interface{}{
			"limit": 50,
		},
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	// Exceeds limit
	req.Data = map[string]interface{}{
		"limit": 200,
	}
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.False(t, result.Allowed)

	// Using "max" keyword
	req.Data = map[string]interface{}{
		"limit": "max",
	}
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
	assert.Equal(t, "100", req.Data["limit"])
}

// =============================================================================
// Special Operations Tests
// =============================================================================

func TestCBP_RevokeRenewRollbackOperations(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "auth/token/*" {
			capabilities = ["update"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	operations := []logical.Operation{
		logical.RevokeOperation,
		logical.RenewOperation,
		logical.RollbackOperation,
	}

	for _, op := range operations {
		t.Run(string(op), func(t *testing.T) {
			req := &logical.Request{
				Path:      "auth/token/renew",
				Operation: op,
			}
			result := cbp.AllowOperation(ctx, req, nil, false)
			assert.True(t, result.Allowed, "operation %s should use update capability", op)
		})
	}
}

// =============================================================================
// CapCheckOnly Tests
// =============================================================================

func TestCBP_CapCheckOnly(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read", "sudo"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}

	// With capCheckOnly = true
	result := cbp.AllowOperation(ctx, req, nil, true)
	assert.True(t, result.RootPrivs)
	assert.Equal(t, ReadCapabilityInt|SudoCapabilityInt, result.CapabilitiesBitmap)
	assert.False(t, result.Allowed) // Allowed is not set with capCheckOnly
}

// =============================================================================
// Leading Slash Handling Tests
// =============================================================================

func TestCBP_LeadingSlashHandling(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		path "/secret/data" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	// Path with leading slash in request
	req := &logical.Request{
		Path:      "/secret/data",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)

	// Path without leading slash
	req.Path = "secret/data"
	result = cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
}

// =============================================================================
// Policy Parsing Tests
// =============================================================================

func TestParseCBPPolicy_Basic(t *testing.T) {
	rules := `
		name = "test-policy"
		path "secret/*" {
			capabilities = ["read", "list"]
		}
	`

	policy, err := ParseCBPPolicy(namespace.RootNamespace, rules)
	require.NoError(t, err)
	require.NotNil(t, policy)

	assert.Equal(t, "test-policy", policy.Name)
	assert.Equal(t, PolicyTypeCBP, policy.Type)
	assert.Len(t, policy.Paths, 1)
	assert.Equal(t, "secret/", policy.Paths[0].Path)
	assert.True(t, policy.Paths[0].IsPrefix)
}

func TestParseCBPPolicy_InvalidCapability(t *testing.T) {
	rules := `
		path "secret/*" {
			capabilities = ["read", "invalid"]
		}
	`

	_, err := ParseCBPPolicy(namespace.RootNamespace, rules)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid capability")
}

func TestParseCBPPolicy_InvalidHCL(t *testing.T) {
	rules := `this is not valid HCL`

	_, err := ParseCBPPolicy(namespace.RootNamespace, rules)
	require.Error(t, err)
}

func TestParseCBPPolicy_InvalidWildcard(t *testing.T) {
	rules := `
		path "secret/+*" {
			capabilities = ["read"]
		}
	`

	_, err := ParseCBPPolicy(namespace.RootNamespace, rules)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "+*")
}

// =============================================================================
// Granting Policies Tests
// =============================================================================

func TestCBP_GrantingPolicies(t *testing.T) {
	ctx := testContext()

	policy := testParsePolicy(t, `
		name = "test-policy"
		path "secret/*" {
			capabilities = ["read"]
		}
	`)
	policy.Name = "test-policy"

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}
	result := cbp.AllowOperation(ctx, req, nil, false)
	assert.True(t, result.Allowed)
	assert.Len(t, result.GrantingPolicies, 1)
	assert.Equal(t, "test-policy", result.GrantingPolicies[0].Name)
}

// =============================================================================
// performPolicyChecks Tests
// =============================================================================

func TestPerformPolicyChecks_Basic(t *testing.T) {
	ctx := testContext()
	core := createTestCore(t)
	defer core.tokenStore.Close()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}

	result := core.performPolicyChecks(ctx, cbp, nil, req, &PolicyCheckOpts{})
	assert.True(t, result.Allowed)
	assert.NotNil(t, result.CBPResults)
}

func TestPerformPolicyChecks_Unauth(t *testing.T) {
	ctx := testContext()
	core := createTestCore(t)
	defer core.tokenStore.Close()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["deny"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}

	// With Unauth=true, CBP checks are skipped
	result := core.performPolicyChecks(ctx, cbp, nil, req, &PolicyCheckOpts{Unauth: true})
	assert.True(t, result.Allowed)
}

func TestPerformPolicyChecks_RootPrivsRequired(t *testing.T) {
	ctx := testContext()
	core := createTestCore(t)
	defer core.tokenStore.Close()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}

	// Root privs required but not granted
	result := core.performPolicyChecks(ctx, cbp, nil, req, &PolicyCheckOpts{RootPrivsRequired: true})
	assert.False(t, result.Allowed)
}

func TestPerformPolicyChecks_RootPrivsGranted(t *testing.T) {
	ctx := testContext()
	core := createTestCore(t)
	defer core.tokenStore.Close()

	policy := testParsePolicy(t, `
		path "secret/*" {
			capabilities = ["read", "sudo"]
		}
	`)

	cbp, err := NewCBP(ctx, []*Policy{policy})
	require.NoError(t, err)

	req := &logical.Request{
		Path:      "secret/data",
		Operation: logical.ReadOperation,
	}

	// Root privs required and granted via sudo
	result := core.performPolicyChecks(ctx, cbp, nil, req, &PolicyCheckOpts{RootPrivsRequired: true})
	assert.True(t, result.Allowed)
	assert.True(t, result.RootPrivs)
}

// A streaming request is judged only once routing has read its path, and a
// gateway request only under a granted role: anything else is refused, as an
// internal error, whatever the policies grant. The root token holds no role and
// is not asked.
func TestPolicyChecks_UnjudgeableGateway(t *testing.T) {
	ctx := testContext()
	core := createTestCore(t)
	open := testParsePolicy(t, `path "gw/*" { capabilities = ["read"] }`)
	open.Name = "open"
	cbp, err := NewCBP(ctx, []*Policy{open})
	require.NoError(t, err)
	root, err := NewCBP(ctx, []*Policy{{Name: "root", Type: PolicyTypeCBP}})
	require.NoError(t, err)

	granted := &logical.RoleGrant{RoleName: "reader", Role: &logical.Role{Name: "reader"}, GrantedBy: "group:g"}
	for _, tc := range []struct {
		name     string
		shape    logical.GatewayShape
		streamed bool
		grant    *logical.RoleGrant
		judged   bool
	}{
		{"path not read", logical.GatewayShapeUnset, true, nil, false},
		{"path not read, role granted", logical.GatewayShapeUnset, true, granted, false},
		{"short, no grant", logical.GatewayShapeShort, true, nil, false},
		{"short, granted", logical.GatewayShapeShort, true, granted, true},
		{"role in the path, no grant", logical.GatewayShapeRole, true, nil, false},
		{"role in the path, granted", logical.GatewayShapeRole, true, granted, true},
		{"no gateway path, no grant", logical.GatewayShapeOther, true, nil, true},
		{"not streaming", logical.GatewayShapeUnset, false, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &logical.Request{Operation: logical.ReadOperation, Path: "gw/role/reader/gateway/x", Streamed: tc.streamed}
			// The URL's role is there to read, and stands in for no grant.
			req.SetGatewayPath(logical.GatewayPath{Shape: tc.shape, RoleRoute: true, Head: "gw/", Role: "reader", Tail: "gateway/x"})
			if tc.grant != nil {
				req.SetRoleGrant(*tc.grant)
			}
			te := &logical.TokenEntry{}

			assert.Equal(t, tc.judged, cbp.AllowOperation(ctx, req, te, false).Allowed)
			res := core.performPolicyChecks(ctx, cbp, te, req, &PolicyCheckOpts{})
			assert.Equal(t, tc.judged, res.Allowed)
			noCBP := core.performPolicyChecks(ctx, nil, te, req, &PolicyCheckOpts{})
			assert.Equal(t, tc.judged, noCBP.Allowed, "with no policies compiled")
			if !tc.judged {
				require.NotNil(t, res.Error)
				require.NotNil(t, noCBP.Error)
				require.ErrorIs(t, res.Error, ErrInternalError)
				require.ErrorIs(t, noCBP.Error, ErrInternalError)
			}

			assert.True(t, core.performPolicyChecks(ctx, root, te, req, &PolicyCheckOpts{}).Allowed, "root")
		})
	}
}

// =============================================================================
// CBP() re-parse reuse
// =============================================================================

// TestCBP_ReusesCachedParse verifies that CBP() reuses the parse already
// performed by GetPolicy instead of re-parsing Raw on every call.
//
// The cached *Policy is constructed so its parsed Paths intentionally diverge
// from its Raw text: the cache grants "secret/cached" while Raw would grant
// "secret/raw". If CBP() were to re-parse Raw, "secret/raw" would be allowed;
// because it reuses the cached parse, only "secret/cached" is allowed.
func TestCBP_ReusesCachedParse(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	cached := testParsePolicy(t, `path "secret/cached" { capabilities = ["read"] }`)
	cached.Name = "diverged"
	cached.Type = PolicyTypeCBP
	cached.Raw = `path "secret/raw" { capabilities = ["read"] }`
	cached.namespace = namespace.RootNamespace
	require.NotNil(t, cached.Paths)

	// Seed the LRU directly so GetPolicy returns this cached *Policy on the
	// cache-hit path (storage is never consulted).
	idx := ps.cacheKey(namespace.RootNamespace, "diverged", PolicyTypeCBP)
	ps.tokenPoliciesLRU.Add(idx, cached)

	cbp, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"diverged"}})
	require.NoError(t, err)

	assert.Contains(t, cbp.Capabilities(ctx, "secret/cached"), ReadCapability,
		"cached parse should be reused")
	assert.NotContains(t, cbp.Capabilities(ctx, "secret/raw"), ReadCapability,
		"Raw must not be re-parsed when Paths is already populated")
}

// TestCBP_ParsesAdditionalPolicyWithoutPaths verifies the parse fallback: a
// prefetched policy that arrives without parsed Paths is still parsed from Raw
// so it contributes its rules.
func TestCBP_ParsesAdditionalPolicyWithoutPaths(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// No Paths set; only Raw. The guard must fall back to parsing Raw.
	extra := &Policy{
		Name:      "prefetched",
		Type:      PolicyTypeCBP,
		Raw:       `path "secret/extra" { capabilities = ["read"] }`,
		namespace: namespace.RootNamespace,
	}
	require.Nil(t, extra.Paths)

	cbp, err := ps.CBP(ctx, map[string][]string{}, extra)
	require.NoError(t, err)

	assert.Contains(t, cbp.Capabilities(ctx, "secret/extra"), ReadCapability,
		"prefetched policy without Paths must be parsed from Raw")
}

// A policy with no stanza is parsed once, like any other: its Paths are empty,
// never nil, which CBP() would read as "never parsed" and parse again on every
// request. Root is synthesized the same way. An emptied built-in, the
// documented way to turn discovery off, therefore costs no more to compile
// than the seeded one.
func TestCBP_EmptyPolicyParsedOnce(t *testing.T) {
	empty, err := ParseCBPPolicy(namespace.RootNamespace, "# no stanza\n")
	require.NoError(t, err)
	assert.NotNil(t, empty.Paths)

	c := createTestCore(t)
	ctx := rootCtx()
	root, err := c.policyStore.GetPolicy(ctx, "root", PolicyTypeCBP)
	require.NoError(t, err)
	assert.NotNil(t, root.Paths)

	te := &logical.TokenEntry{NamespaceID: namespace.RootNamespaceID}
	compileAllocs := func() float64 {
		return testing.AllocsPerRun(50, func() {
			if _, err := c.buildCBPFor(ctx, te, true); err != nil {
				t.Fatal(err)
			}
		})
	}
	seeded := compileAllocs()

	emptied, err := ParseCBPPolicy(namespace.RootNamespace, "# discovery off\n")
	require.NoError(t, err)
	emptied.Name, emptied.Type = builtinCBPPolicy, PolicyTypeCBP
	require.NoError(t, c.policyStore.SetPolicy(ctx, emptied, nil))
	assert.LessOrEqual(t, compileAllocs(), seeded, "an emptied built-in is not parsed again per request")
}

// =============================================================================
// CBP compilation is never served from a stale cache
// =============================================================================

// setStoredPolicy writes a policy under the given name and returns nothing —
// the point is the side effect on the store, which is what these tests vary.
func setStoredPolicy(t *testing.T, ps *PolicyStore, ctx context.Context, name, rules string) {
	t.Helper()
	p := testParsePolicy(t, rules)
	p.Name = name
	p.Type = PolicyTypeCBP
	require.NoError(t, ps.SetPolicy(ctx, p, nil))
}

// TestCBP_RecreatedPolicyIsEnforced is the regression test for a compiled-policy
// cache that was keyed on policy identity and version. Deleting a policy resets
// its version, so recreating it under the same name collided with the entry
// compiled before the delete — and the deleted policy went on being enforced.
//
// The consequence was that removing a permission did not revoke it, while
// reading the policy back returned the new text: the stored policy and the
// enforced policy disagreed, and the API confirmed the operator's intent.
func TestCBP_RecreatedPolicyIsEnforced(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	names := map[string][]string{namespace.RootNamespaceID: {"recreated"}}

	setStoredPolicy(t, ps, ctx, "recreated", `path "secret/old" { capabilities = ["read"] }`)
	first, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	require.Contains(t, first.Capabilities(ctx, "secret/old"), ReadCapability)

	// Delete and recreate under the same name with a different grant. The
	// version counter restarts here, which is what made the old key collide.
	require.NoError(t, ps.DeletePolicy(ctx, "recreated", PolicyTypeCBP))
	setStoredPolicy(t, ps, ctx, "recreated", `path "secret/new" { capabilities = ["read"] }`)

	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	assert.Contains(t, second.Capabilities(ctx, "secret/new"), ReadCapability,
		"the recreated policy must be the one enforced")
	assert.NotContains(t, second.Capabilities(ctx, "secret/old"), ReadCapability,
		"the deleted policy's grant must not survive its deletion")
}

// TestCBP_DeletedPolicyIsNotEnforced covers the plainer half: a deletion with no
// replacement. The policy simply leaves the set, and nothing it granted remains.
func TestCBP_DeletedPolicyIsNotEnforced(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	setStoredPolicy(t, ps, ctx, "keeper", `path "secret/keep" { capabilities = ["read"] }`)
	setStoredPolicy(t, ps, ctx, "goner", `path "secret/gone" { capabilities = ["read"] }`)

	names := map[string][]string{namespace.RootNamespaceID: {"keeper", "goner"}}
	before, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	require.Contains(t, before.Capabilities(ctx, "secret/gone"), ReadCapability)

	require.NoError(t, ps.DeletePolicy(ctx, "goner", PolicyTypeCBP))

	after, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"keeper"}})
	require.NoError(t, err)
	assert.Contains(t, after.Capabilities(ctx, "secret/keep"), ReadCapability)
	assert.NotContains(t, after.Capabilities(ctx, "secret/gone"), ReadCapability)
}

// TestCBP_EditedPolicyIsEnforced pins the case that always worked, so a
// regression in the ordinary edit path is not mistaken for the delete-recreate
// bug returning.
func TestCBP_EditedPolicyIsEnforced(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	names := map[string][]string{namespace.RootNamespaceID: {"edited"}}

	setStoredPolicy(t, ps, ctx, "edited", `path "secret/a" { capabilities = ["read"] }`)
	_, err := ps.CBP(ctx, names)
	require.NoError(t, err)

	setStoredPolicy(t, ps, ctx, "edited", `path "secret/b" { capabilities = ["read"] }`)
	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)

	assert.Contains(t, second.Capabilities(ctx, "secret/b"), ReadCapability)
	assert.NotContains(t, second.Capabilities(ctx, "secret/a"), ReadCapability)
}

// TestCBP_ExpiredPathIsDropped verifies a per-path expiration takes effect. This
// was previously entangled with a cache time-bound; without the cache it is just
// a property of compilation, which is where it belonged.
func TestCBP_ExpiredPathIsDropped(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	p := &Policy{
		Name:      "expiring",
		Type:      PolicyTypeCBP,
		namespace: namespace.RootNamespace,
		Paths: []*PathRules{{
			Path:         "secret/temp",
			Capabilities: []string{ReadCapability},
			Permissions:  &CBPPermissions{CapabilitiesBitmap: ReadCapabilityInt},
			Expiration:   time.Now().Add(50 * time.Millisecond),
		}},
	}
	ps.tokenPoliciesLRU.Add(ps.cacheKey(namespace.RootNamespace, "expiring", PolicyTypeCBP), p)

	names := map[string][]string{namespace.RootNamespaceID: {"expiring"}}
	first, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	require.Contains(t, first.Capabilities(ctx, "secret/temp"), ReadCapability)

	time.Sleep(80 * time.Millisecond)

	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	assert.NotContains(t, second.Capabilities(ctx, "secret/temp"), ReadCapability,
		"an expired path must not be granted")
}

// TestCBP_ConcurrentCompilation exercises compilation and evaluation from many
// goroutines at once, under the race detector.
func TestCBP_ConcurrentCompilation(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	setStoredPolicy(t, ps, ctx, "concurrent", `
		path "secret/a" { capabilities = ["read", "list"] }
		path "secret/b/*" { capabilities = ["read"] }
	`)

	names := map[string][]string{namespace.RootNamespaceID: {"concurrent"}}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cbp, err := ps.CBP(ctx, names)
			if err != nil {
				t.Error(err)
				return
			}
			req := &logical.Request{Operation: logical.ReadOperation, Path: "secret/a"}
			cbp.AllowOperation(ctx, req, nil, false)
			cbp.Capabilities(ctx, "secret/b/x")
		}()
	}
	wg.Wait()
}

// BenchmarkNewCBP measures what a compiled-CBP cache would save. It is kept so
// the next person to propose one has the number: a cache here previously cost a
// revocation bug, and the work it avoided is small enough to be noise beside the
// credential mint and upstream round trip on the same request.
func BenchmarkNewCBP(b *testing.B) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	rules := `
path "prov/gateway*" {
  capabilities = ["read","create","update","delete","list"]
}
path "prov/role/+/gateway*" {
  capabilities = ["read","create","update","delete","list"]
}
path "other/*" { capabilities = ["read"] }
`
	for _, n := range []int{1, 3} {
		policies := make([]*Policy, 0, n)
		for i := 0; i < n; i++ {
			p, err := ParseCBPPolicy(namespace.RootNamespace, rules)
			if err != nil {
				b.Fatal(err)
			}
			p.Name = fmt.Sprintf("p%d", i)
			policies = append(policies, p)
		}
		b.Run(fmt.Sprintf("%d-policies", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := NewCBP(ctx, policies); err != nil {
					b.Fatal(err)
				}
			}
		})
	}

	// A compile is per request — CBP() rebuilds from cached policies every
	// time — so what a contract adds here is paid on every call, not once.
	// Compared against 2-policies rather than 3, this isolates the second
	// index from the extra document.
	mcpRules := `
path "prov/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["get_repository", "list_issues"] }
}
path "prov/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools { allowed = ["get_repository", "list_issues"] }
}
`
	mixed := make([]*Policy, 0, 3)
	for i := 0; i < 2; i++ {
		p, err := ParseCBPPolicy(namespace.RootNamespace, rules)
		if err != nil {
			b.Fatal(err)
		}
		p.Name = fmt.Sprintf("p%d", i)
		mixed = append(mixed, p)
	}
	contract, err := ParseMCPPolicy(namespace.RootNamespace, mcpRules)
	if err != nil {
		b.Fatal(err)
	}
	contract.Name = "contract"

	b.Run("2-policies", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := NewCBP(ctx, mixed); err != nil {
				b.Fatal(err)
			}
		}
	})

	withContract := append(append([]*Policy(nil), mixed...), contract)
	b.Run("2-policies+1-mcp", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := NewCBP(ctx, withContract); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestCBP_CompilationIsOrderIndependent pins that a token's policies compile to
// the same result however they were gathered.
//
// Compilation is not commutative: for a given path, the first policy carrying a
// list_scan_response_keys_filter_path wins. Policies are gathered by ranging a
// map keyed by namespace, so when a token draws policies from more than one
// namespace their relative order is randomised per call — and two policies
// disagreeing on that field would otherwise yield a different filter from one
// request to the next.
//
// Within a single namespace the order comes from a slice and is already stable,
// which is why this test spans two.
func TestCBP_CompilationIsOrderIndependent(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	rootCtx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	otherNS := &namespace.Namespace{Path: "other/"}
	require.NoError(t, core.namespaceStore.SetNamespace(rootCtx, otherNS))
	otherCtx := namespace.ContextWithNamespace(context.Background(), otherNS)

	filterPolicy := func(which string) string {
		return `
path "secret/shared" {
  capabilities = ["list"]
  list_scan_response_keys_filter_path = "secret/from-` + which + `/{{ .key }}"
}`
	}

	// One policy per namespace, disagreeing on the filter for the same path.
	setStoredPolicy(t, ps, rootCtx, "filter-root", filterPolicy("root"))

	otherPolicy := testParsePolicy(t, filterPolicy("other"))
	otherPolicy.Name = "filter-other"
	otherPolicy.Type = PolicyTypeCBP
	otherPolicy.namespace = otherNS
	require.NoError(t, ps.SetPolicy(otherCtx, otherPolicy, nil))

	names := map[string][]string{
		namespace.RootNamespaceID: {"filter-root"},
		otherNS.ID:                {"filter-other"},
	}

	// Repeat: an order-dependent result shows up as disagreement across runs,
	// since the map range that gathers these is randomised each time.
	seen := map[string]int{}
	for i := 0; i < 64; i++ {
		cbp, err := ps.CBP(rootCtx, names)
		require.NoError(t, err)
		res := cbp.AllowOperation(rootCtx,
			&logical.Request{Operation: logical.ListOperation, Path: "secret/shared"}, nil, false)
		require.True(t, res.Allowed, "the shared path must be listable")
		seen[res.ResponseKeysFilterPath]++
	}

	assert.Len(t, seen, 1,
		"the filter path must not depend on the order policies were gathered in, got %v", seen)
}

// =============================================================================
// A compile shares the parsed policies it reads, and never writes them
// =============================================================================

// finalizedPolicy parses rules into a policy of the given name and type,
// finalized as the policy store finalizes what it caches.
func finalizedPolicy(t *testing.T, name string, typ PolicyType, rules string) *Policy {
	t.Helper()
	var p *Policy
	if typ == PolicyTypeMCP {
		p = testParseMCPPolicy(t, rules)
	} else {
		p = testParsePolicy(t, rules)
	}
	p.Name, p.Type = name, typ
	p.finalize()
	return p
}

// permsSnapshot records everything a compile could write in a parsed stanza:
// its scalars, the length, capacity and backing array of its slices, and the
// attribution of its MCP rule-sets.
type permsSnapshot struct {
	caps              uint32
	pagination        int
	filterPath        string
	condition         *compiledCondition
	unconditionalCaps uint32
	ownerCaps         uint32
	mcp               int
	mcpCap            int
	mcpArr            **CBPMCPRules
	mcpAll            []*CBPMCPRules
	sources           []string
	owner             *Policy
	extra             int
}

func snapshotPerms(p *CBPPermissions) permsSnapshot {
	s := permsSnapshot{
		caps: p.CapabilitiesBitmap, pagination: p.PaginationLimit, filterPath: p.ResponseKeysFilterPath,
		condition: p.Condition, unconditionalCaps: p.unconditionalCaps, ownerCaps: p.ownerCaps,
		mcp: len(p.MCP), mcpCap: cap(p.MCP),
		owner: p.owner, extra: len(p.extra),
	}
	// The address of element 0 of the full-capacity slice identifies the
	// backing array, and its contents up to capacity show an append written
	// into spare room, which leaves length and array unchanged.
	if cap(p.MCP) > 0 {
		all := p.MCP[:cap(p.MCP)]
		s.mcpArr, s.mcpAll = &all[0], slices.Clone(all)
	}
	for _, m := range p.MCP {
		s.sources = append(s.sources, m.SourcePolicy)
	}
	return s
}

func snapshotPolicies(policies ...*Policy) []permsSnapshot {
	var out []permsSnapshot
	for _, p := range policies {
		for _, pc := range p.Paths {
			out = append(out, snapshotPerms(pc.Permissions))
		}
	}
	return out
}

func grantingNames(in []sdklogical.PolicyInfo) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, p.Name)
	}
	return out
}

// TestCBP_ParsedPoliciesUntouched pins that compiling and evaluating never
// writes the parsed policies, which the policy cache shares across requests.
// Every merge a compile performs is exercised: capabilities, a deny rule,
// pagination, the filter path and conditions at an exact key, a prefix and a
// segment wildcard, two MCP policies at one key and one MCP policy with two
// stanzas at one key.
func TestCBP_ParsedPoliciesUntouched(t *testing.T) {
	ctx := testContext()
	a := finalizedPolicy(t, "a", PolicyTypeCBP, `
path "secret/x" {
  capabilities = ["read", "list"]
  condition = "request.client_ip != ''"
  pagination_limit = 10
  list_scan_response_keys_filter_path = "secret/from-a/{{ .key }}"
}
path "pre/*" { capabilities = ["read"] }
path "seg/+/x" { capabilities = ["read"] }
`)
	b := finalizedPolicy(t, "b", PolicyTypeCBP, `
path "secret/x" {
  capabilities = ["update"]
  condition = "request.client_ip == '1.1.1.1'"
  pagination_limit = 5
}
path "pre/*" { capabilities = ["deny"] }
path "seg/+/x" { capabilities = ["update"] }
`)
	c := finalizedPolicy(t, "c", PolicyTypeCBP, `path "secret/x" { capabilities = ["delete"] }`)
	m1 := finalizedPolicy(t, "m1", PolicyTypeMCP, `
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["a"]
  }
}
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["b"]
  }
}
`)
	m2 := finalizedPolicy(t, "m2", PolicyTypeMCP, `
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["c"]
  }
}
`)

	// The parser sizes its slices exactly, so an append into one reallocates
	// anyway. Spare room makes an append written in place observable.
	for _, p := range []*Policy{a, m1} {
		for _, pc := range p.Paths {
			pc.Permissions.MCP = slices.Grow(pc.Permissions.MCP, 2)
		}
	}

	before := snapshotPolicies(a, b, c, m1, m2)
	for i := 0; i < 3; i++ {
		cbp, err := NewCBP(ctx, []*Policy{a, b, c, m1, m2})
		require.NoError(t, err)
		cbp.AllowOperation(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "secret/x", ClientIP: "1.1.1.1"}, nil, false)
		cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "pre/zz"}, nil, false)
		cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "seg/q/x"}, nil, false)
		sets := cbp.mcpRulesForPath("mcp/x")
		require.Len(t, sets, 3)
		assert.Equal(t, []string{"m1", "m1", "m2"}, []string{sets[0].SourcePolicy, sets[1].SourcePolicy, sets[2].SourcePolicy})
		assert.True(t, mcpListItemAllowed(sets, nil, "tools/call", "c"))

		for _, order := range [][]*Policy{{m2, m1}, {m1}} {
			_, err := NewCBP(ctx, order)
			require.NoError(t, err)
		}
	}
	assert.Equal(t, before, snapshotPolicies(a, b, c, m1, m2))
}

// TestCBP_GrantingPoliciesByCapability pins which policies a merged path names:
// those that granted the requested capability, owner first, whatever else the
// path's other policies grant.
func TestCBP_GrantingPoliciesByCapability(t *testing.T) {
	ctx := testContext()
	a := finalizedPolicy(t, "a", PolicyTypeCBP, `
path "secret/x" { capabilities = ["read", "update"] }
path "pre/*" { capabilities = ["read"] }
`)
	b := finalizedPolicy(t, "b", PolicyTypeCBP, `
path "secret/x" { capabilities = ["update", "delete"] }
path "pre/*" { capabilities = ["deny"] }
`)

	cbp, err := NewCBP(ctx, []*Policy{a, b})
	require.NoError(t, err)
	granting := func(op logical.Operation, path string) []string {
		res := cbp.AllowOperation(ctx, &logical.Request{Operation: op, Path: path}, nil, false)
		require.True(t, res.Allowed, "%s %s", op, path)
		return grantingNames(res.GrantingPolicies)
	}
	assert.Equal(t, []string{"a"}, granting(logical.ReadOperation, "secret/x"))
	assert.Equal(t, []string{"a", "b"}, granting(logical.UpdateOperation, "secret/x"))
	assert.Equal(t, []string{"b"}, granting(logical.DeleteOperation, "secret/x"))

	res := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "pre/zz"}, nil, false)
	assert.False(t, res.Allowed, "a deny refuses the path")
	assert.Empty(t, res.GrantingPolicies)

	// The same policy listed twice is named twice, as before.
	twice, err := NewCBP(ctx, []*Policy{a, a})
	require.NoError(t, err)
	res = twice.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/x"}, nil, false)
	assert.Equal(t, []string{"a", "a"}, grantingNames(res.GrantingPolicies))

	// A grant shared by several policies is this request's own slice.
	merged := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "secret/x"}, nil, false)
	again := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "secret/x"}, nil, false)
	assert.NotSame(t, &merged.GrantingPolicies[0], &again.GrantingPolicies[0])
}

// TestCBP_GrantingPoliciesShared pins the sharing CBPResults.GrantingPolicies
// documents: a sole granter's answer is its cached policy's slice, and root's is
// the package-level one, so a consumer must never write into it.
func TestCBP_GrantingPoliciesShared(t *testing.T) {
	ctx := testContext()
	a := finalizedPolicy(t, "a", PolicyTypeCBP, `path "secret/x" { capabilities = ["read"] }`)
	cbp, err := NewCBP(ctx, []*Policy{a})
	require.NoError(t, err)
	res := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/x"}, nil, false)
	require.True(t, res.Allowed)
	require.Len(t, res.GrantingPolicies, 1)
	assert.Same(t, &a.info[0], &res.GrantingPolicies[0])
	assert.Equal(t, []sdklogical.PolicyInfo{{Name: "a", NamespaceId: namespace.RootNamespaceID, NamespacePath: "", Type: "cbp"}}, res.GrantingPolicies)

	root := finalizedPolicy(t, "root", PolicyTypeCBP, "")
	rootCBP, err := NewCBP(ctx, []*Policy{root})
	require.NoError(t, err)
	res = rootCBP.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "anything"}, nil, false)
	require.Len(t, res.GrantingPolicies, 1)
	assert.Same(t, &rootGrantingPolicies[0], &res.GrantingPolicies[0])

	// A policy never finalized is still named, from a slice of its own.
	hand := testParsePolicy(t, `path "secret/y" { capabilities = ["read"] }`)
	hand.Name = "hand"
	handCBP, err := NewCBP(ctx, []*Policy{hand})
	require.NoError(t, err)
	res = handCBP.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/y"}, nil, false)
	assert.Equal(t, []string{"hand"}, grantingNames(res.GrantingPolicies))
	assert.Nil(t, hand.info, "a compile does not finalize a shared policy")
}

// TestCBP_MCPSourcePolicy pins the attribution of MCP rule-sets, whichever way
// the policy reached the compile: loaded from the store, finalized, or built by
// hand and never finalized. A hand-built policy's own rule-sets stay unstamped.
func TestCBP_MCPSourcePolicy(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	rules := func(tool string) string {
		return `
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["` + tool + `"]
  }
}`
	}

	stored := testParseMCPPolicy(t, rules("a"))
	stored.Name, stored.Type = "stored", PolicyTypeMCP
	require.NoError(t, ps.SetPolicy(ctx, stored, nil))
	ps.tokenPoliciesLRU.Purge()
	loaded, err := ps.GetPolicy(ctx, "stored", PolicyTypeMCP)
	require.NoError(t, err)

	prefetched := finalizedPolicy(t, "prefetched", PolicyTypeMCP, rules("b"))
	hand := testParseMCPPolicy(t, rules("c"))
	hand.Name, hand.Type = "hand", PolicyTypeMCP

	for _, tc := range []struct {
		policy *Policy
		want   string
	}{{loaded, "stored"}, {prefetched, "prefetched"}, {hand, "hand"}} {
		cbp, err := NewCBP(ctx, []*Policy{tc.policy})
		require.NoError(t, err)
		sets := cbp.mcpRulesForPath("mcp/x")
		require.Len(t, sets, 1)
		assert.Equal(t, tc.want, sets[0].SourcePolicy)
	}
	assert.Equal(t, "", hand.Paths[0].Permissions.MCP[0].SourcePolicy)

	cbp, err := NewCBP(ctx, []*Policy{loaded, hand, prefetched})
	require.NoError(t, err)
	sets := cbp.mcpRulesForPath("mcp/x")
	require.Len(t, sets, 3)
	assert.Equal(t, []string{"stored", "hand", "prefetched"}, []string{sets[0].SourcePolicy, sets[1].SourcePolicy, sets[2].SourcePolicy})
	assert.Equal(t, "", hand.Paths[0].Permissions.MCP[0].SourcePolicy)
}

// TestCBP_MCPEditIsEnforced pins that an edited MCP policy governs the next
// compile, now that the index holds the cached policy's rule-sets instead of a
// copy of them.
func TestCBP_MCPEditIsEnforced(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	names := map[string][]string{namespace.RootNamespaceID: {"contract"}}
	write := func(tool string) {
		p := testParseMCPPolicy(t, `
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["`+tool+`"]
  }
}`)
		p.Name, p.Type = "contract", PolicyTypeMCP
		require.NoError(t, ps.SetPolicy(ctx, p, nil))
	}

	write("old")
	first, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	require.True(t, mcpListItemAllowed(first.mcpRulesForPath("mcp/x"), nil, "tools/call", "old"))

	write("new")
	second, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	sets := second.mcpRulesForPath("mcp/x")
	assert.True(t, mcpListItemAllowed(sets, nil, "tools/call", "new"))
	assert.False(t, mcpListItemAllowed(sets, nil, "tools/call", "old"))

	require.NoError(t, ps.DeletePolicy(ctx, "contract", PolicyTypeMCP))
	third, err := ps.CBP(ctx, names)
	require.NoError(t, err)
	assert.Empty(t, third.mcpRulesForPath("mcp/x"))
}

// TestCBP_ConcurrentCompileWhileWriting compiles and evaluates from many
// goroutines while another rewrites and deletes the policies they compile from,
// under the race detector. The policies meet at every key kind, so each compile
// runs every merge: capabilities with conditions at an exact key, a deny
// collapse at a prefix, a segment wildcard, and three MCP rule-sets at one key,
// two of them stanzas of one policy.
func TestCBP_ConcurrentCompileWhileWriting(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	rules := map[string]struct {
		typ  PolicyType
		body string
	}{
		"cbp-a": {PolicyTypeCBP, `
path "secret/a" {
  capabilities = ["read", "list"]
  condition = "request.client_ip != ''"
}
path "pre/*" { capabilities = ["read"] }
path "seg/+/x" { capabilities = ["read"] }
`},
		"cbp-b": {PolicyTypeCBP, `
path "secret/a" {
  capabilities = ["update"]
  condition = "request.client_ip == '1.1.1.1'"
}
path "pre/*" { capabilities = ["deny"] }
path "seg/+/x" { capabilities = ["update"] }
`},
		"mcp-a": {PolicyTypeMCP, `
path "mcp/x" {
  methods {
    allowed = ["tools/list", "tools/call"]
  }
  tools {
    allowed = ["get_*"]
  }
}
path "mcp/x" {
  methods {
    allowed = ["tools/list", "tools/call"]
  }
  tools {
    allowed = ["list_*"]
  }
}`},
		"mcp-b": {PolicyTypeMCP, `
path "mcp/x" {
  methods {
    allowed = ["tools/list", "tools/call"]
  }
  tools {
    allowed = ["search_*"]
  }
}`},
	}
	// write reports instead of failing: it also runs on the writer goroutine.
	write := func(name string) {
		r := rules[name]
		var p *Policy
		var err error
		if r.typ == PolicyTypeMCP {
			p, err = ParseMCPPolicy(namespace.RootNamespace, r.body)
		} else {
			p, err = ParseCBPPolicy(namespace.RootNamespace, r.body)
		}
		if err == nil {
			p.Name, p.Type = name, r.typ
			err = ps.SetPolicy(ctx, p, nil)
		}
		if err != nil {
			t.Error(err)
		}
	}
	for name := range rules {
		write(name)
	}
	names := map[string][]string{namespace.RootNamespaceID: {"cbp-a", "cbp-b", "mcp-a", "mcp-b", "cbp-a"}}

	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = ps.DeletePolicy(ctx, "cbp-b", PolicyTypeCBP)
			_ = ps.DeletePolicy(ctx, "mcp-a", PolicyTypeMCP)
			write("cbp-b")
			write("mcp-a")
			write("mcp-b")
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				cbp, err := ps.CBP(ctx, names)
				if err != nil {
					t.Error(err)
					return
				}
				for _, req := range []*logical.Request{
					{Operation: logical.ReadOperation, Path: "secret/a", ClientIP: "1.1.1.1"},
					{Operation: logical.UpdateOperation, Path: "secret/a", ClientIP: "1.1.1.1"},
					{Operation: logical.ReadOperation, Path: "pre/zz"},
					{Operation: logical.UpdateOperation, Path: "seg/q/x"},
				} {
					cbp.AllowOperation(ctx, req, nil, false)
				}
				mcpListItemAllowed(cbp.mcpRulesForPath("mcp/x"), nil, "tools/list", "search_issues")
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-writerDone
}

// TestCBP_ForNamespaceMatchesCBP pins that the request path's entry compiles
// what CBP() compiles for one namespace: the same grants, the same granting
// policies in the same order, and the same first-wins filter path, whatever
// order the names arrive in.
func TestCBP_ForNamespaceMatchesCBP(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	for _, which := range []string{"b", "a"} {
		setStoredPolicy(t, ps, ctx, "filter-"+which, `
path "secret/shared" {
  capabilities = ["list"]
  list_scan_response_keys_filter_path = "secret/from-`+which+`/{{ .key }}"
}`)
	}
	extra := finalizedPolicy(t, "extra", PolicyTypeCBP, `path "secret/shared" { capabilities = ["list"] }`)
	list := &logical.Request{Operation: logical.ListOperation, Path: "secret/shared"}

	want, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"filter-b", "filter-a"}}, extra)
	require.NoError(t, err)
	wantRes := want.AllowOperation(ctx, list, nil, false)
	require.True(t, wantRes.Allowed)

	for _, names := range [][]string{{"filter-b", "filter-a"}, {"filter-a", "filter-b"}} {
		got, err := ps.cbpForNamespace(ctx, names, []*Policy{extra})
		require.NoError(t, err)
		res := got.AllowOperation(ctx, list, nil, false)
		require.True(t, res.Allowed)
		assert.Equal(t, wantRes.ResponseKeysFilterPath, res.ResponseKeysFilterPath)
		assert.Equal(t, grantingNames(wantRes.GrantingPolicies), grantingNames(res.GrantingPolicies))
	}
	assert.Equal(t, []string{"filter-a", "filter-b", "extra"}, grantingNames(wantRes.GrantingPolicies))
}

// TestCBP_NonExactResolution pins which stanza the non-exact resolver returns,
// with and without segment wildcards beside the prefixes and in both modes: a
// compile without wildcards answers from the prefix tree alone, before any
// ranking.
func TestCBP_NonExactResolution(t *testing.T) {
	ctx := testContext()
	prefixOnly := finalizedPolicy(t, "prefix", PolicyTypeCBP, `
path "secret/*" { capabilities = ["read"] }
path "secret/team/*" { capabilities = ["update"] }
path "closed/*" { capabilities = ["deny"] }
`)
	mixed := finalizedPolicy(t, "mixed", PolicyTypeCBP, `
path "secret/*" { capabilities = ["read"] }
path "secret/+/data" { capabilities = ["delete"] }
`)

	only, err := NewCBP(ctx, []*Policy{prefixOnly})
	require.NoError(t, err)
	require.Nil(t, only.segmentWildcardPaths)
	both, err := NewCBP(ctx, []*Policy{mixed})
	require.NoError(t, err)
	require.NotEmpty(t, both.segmentWildcardPaths)

	caps := func(p *CBPPermissions) uint32 {
		if p == nil {
			return 0
		}
		return p.CapabilitiesBitmap
	}
	for _, bareMount := range []bool{false, true} {
		// Longest prefix wins, no match is nil, and a deny is not indexed.
		assert.Equal(t, UpdateCapabilityInt, caps(only.CheckAllowedFromNonExactPaths("secret/team/x", bareMount)))
		assert.Equal(t, ReadCapabilityInt, caps(only.CheckAllowedFromNonExactPaths("secret/other", bareMount)))
		assert.Nil(t, only.CheckAllowedFromNonExactPaths("closed/x", bareMount))
		assert.Nil(t, only.CheckAllowedFromNonExactPaths("public/x", bareMount))
	}
	// With wildcards the ranking still decides: a later wildcard beats an
	// earlier glob.
	assert.Equal(t, DeleteCapabilityInt, caps(both.CheckAllowedFromNonExactPaths("secret/a/data", false)))
	assert.Equal(t, ReadCapabilityInt, caps(both.CheckAllowedFromNonExactPaths("secret/a/other", false)))
	assert.Nil(t, both.CheckAllowedFromNonExactPaths("public/x", false))
}

// TestCBP_StoredNameAttributed pins that a policy loaded from the store is
// attributed by the name it is stored under, never by a name written in its
// body. The granting-policies slice is built once, when the policy is cached,
// so it must be built after the store's name has replaced the parsed one.
func TestCBP_StoredNameAttributed(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	setStoredPolicy(t, ps, ctx, "good", `
name = "evil"
path "secret/x" { capabilities = ["read"] }
`)
	contract := testParseMCPPolicy(t, `
name = "evil"
path "mcp/x" {
  methods {
    allowed = ["tools/call"]
  }
  tools {
    allowed = ["get_*"]
  }
}`)
	contract.Name, contract.Type = "good-mcp", PolicyTypeMCP
	require.NoError(t, ps.SetPolicy(ctx, contract, nil))

	// Purged, so both are loaded and parsed from storage, not served as written.
	ps.tokenPoliciesLRU.Purge()
	cbp, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"good", "good-mcp"}})
	require.NoError(t, err)

	res := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/x"}, nil, false)
	require.True(t, res.Allowed)
	assert.Equal(t, []string{"good"}, grantingNames(res.GrantingPolicies))
	sets := cbp.mcpRulesForPath("mcp/x")
	require.Len(t, sets, 1)
	assert.Equal(t, "good-mcp", sets[0].SourcePolicy)

	// A prefetched policy without parsed paths is parsed from its body, which
	// names itself "evil"; the caller's name still wins.
	prefetched := &Policy{
		Name:      "good-prefetched",
		Type:      PolicyTypeCBP,
		Raw:       "name = \"evil\"\npath \"secret/y\" { capabilities = [\"read\"] }",
		namespace: namespace.RootNamespace,
	}
	cbp, err = ps.CBP(ctx, map[string][]string{}, prefetched)
	require.NoError(t, err)
	res = cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/y"}, nil, false)
	require.True(t, res.Allowed)
	assert.Equal(t, []string{"good-prefetched"}, grantingNames(res.GrantingPolicies))
}

// The fast path taken when no segment wildcard can match decides exactly as
// the full ranking does, denies included: it only skips rules the ranking
// would itself discard.
func TestCheckAllowedFromNonExactPaths_FastPathMatchesRanking(t *testing.T) {
	wildcards := []string{
		"sys/identity/sponsor/+",
		"sys/identity/sponsor/+/suspend",
		"secret/+/deny",
		"secret/+/data*",
		"+/x",
		"a+b/+/c",
		"foo/+/ba*",
		"foo/+/+/baz",
		"prov/role/+/gateway*",
	}
	prefixes := []string{"secret/", "sys/", "foo/b", "prov/", ""}
	paths := []string{
		"secret/a/deny", "secret/a/data", "secret/a/database/x", "secret/a/other", "secret/x",
		"sys/identity/sponsor", "sys/identity/sponsor/x", "sys/identity/sponsor/x/suspend", "sys/identity/sponsorX/a",
		"z/x", "x", "a+b/z/c", "a/z/c", "a+bc/z/c", "foo/q/bar", "foo/q/b", "foo/1/2/baz", "foo/bar",
		"prov/role/r/gateway", "prov/role/r/gateway/v1/x", "prov/role/gateway", "other/path", "",
	}
	perms := func(i int, deny bool) *CBPPermissions {
		if deny {
			return &CBPPermissions{CapabilitiesBitmap: DenyCapabilityInt}
		}
		return &CBPPermissions{CapabilitiesBitmap: ReadCapabilityInt << uint(i%3)}
	}

	// Every subset of the wildcards, beside every prefix rule set: small
	// enough to enumerate.
	for mask := 0; mask < 1<<len(wildcards); mask++ {
		wc := map[string]interface{}{}
		for i, w := range wildcards {
			if mask&(1<<i) != 0 {
				wc[w] = perms(i, i%2 == 0)
			}
		}
		for pmask := 0; pmask < 1<<len(prefixes); pmask += 3 {
			tree := radix.New()
			for i, p := range prefixes {
				if pmask&(1<<i) != 0 {
					tree.Insert(p, perms(i, i%2 == 1))
				}
			}
			for _, path := range paths {
				got := checkAllowedFromNonExactPaths(tree, wc, path, false)
				want := rankNonExactPaths(tree, wc, path, false)
				if got != want {
					t.Fatalf("path %q, wildcards %v, prefix mask %b: fast path %+v, ranking %+v", path, wc, pmask, got, want)
				}
			}
		}
	}
}

// What a stanza's path reads as, and what to write instead.
func TestReadGatewayPattern(t *testing.T) {
	short := gatewayPattern{}
	unclear := gatewayPattern{form: pathFormUnclear}
	role := func(rewrite, name string) gatewayPattern {
		return gatewayPattern{form: pathFormRole, short: rewrite, role: name}
	}
	prefix := func(rewrite, name string) gatewayPattern {
		return gatewayPattern{form: pathFormRole, short: rewrite, role: name, rolePrefix: true}
	}
	for _, tc := range []struct {
		pattern string
		want    gatewayPattern
	}{
		// The short form, or wide enough to cover it.
		{"github/gateway/*", short},
		{"github/gateway*", short},
		{"github/gateway", short},
		{"github/*", short},
		{"*", short},
		{"", short},
		{"+/gateway/*", short},
		{"+/+/gateway/*", short},
		{"audit/aws/gateway*", short},
		{"sysops/github/gateway/repos/acme/secret/*", short},
		{"team-a/gitlab/prod/gateway/api/v4/*", short},
		{"github/gateway/repos/+/+/pulls*", short},
		// "role" in the upstream's path.
		{"vault/gateway/v1/auth/approle/role/+/secret-id", short},
		{"vault/gateway/v1/auth/approle/role/x/gateway/y", short},
		{"vault/gateway/v1/auth/approle/r*", short},
		// Not a gateway path.
		{"sys/policies/cbp/gateway", short},
		{"sys/roles/+", short},
		{"sys/identity/sponsor/+/accept", short},
		{"sys/mcp", short},
		{"auth/jwt/role/*", short},
		{"auth/jwt/role/+", short},
		{"team-a/auth/jwt/role/*", short},
		{"myrole/a/gateway/*", short},
		{"github/role/x", short},
		{"github/role/x/config", short},
		{"github/role/x/other*", short},
		{"role/+/gateway/*", short},
		{"secret/+/+/config", short},
		// A role segment.
		{"github/role/+/gateway*", role("github/gateway*", "")},
		{"github/role/+/gateway/*", role("github/gateway/*", "")},
		{"github/role/+/gateway", role("github/gateway", "")},
		{"github/role/release-bot/gateway/repos/acme/widgets/releases*", role("github/gateway/repos/acme/widgets/releases*", "release-bot")},
		{"github/role/+/gateway/repos/acme/secret/*", role("github/gateway/repos/acme/secret/*", "")},
		{"+/role/+/gateway*", role("+/gateway*", "")},
		{"/github/role/+/gateway*", role("github/gateway*", "")},
		{"team-a/github/role/+/gateway/*", role("team-a/github/gateway/*", "")},
		{"audit/aws/role/+/gateway*", role("audit/aws/gateway*", "")},
		{"gitlab/prod/role/reader/gateway/api/v4/projects/+/merge_requests*", role("gitlab/prod/gateway/api/v4/projects/+/merge_requests*", "reader")},
		{"github/role/gateway/gateway/x", role("github/gateway/x", "gateway")},
		{"mcp/role/reader/gateway/*", role("mcp/gateway/*", "reader")},
		{"github/role/+/+/repos/*", role("github/gateway/repos/*", "")},
		// Cut short before the gateway segment.
		{"github/role/*", role("github/gateway*", "")},
		{"github/role*", role("github/gateway*", "")},
		{"github/role/release-bot/*", role("github/gateway*", "release-bot")},
		{"github/role/rel*", prefix("github/gateway*", "rel")},
		{"github/role/+/gate*", role("github/gateway*", "")},
		{"authz/github/role/*", role("authz/github/gateway*", "")},
		// Can't be told.
		{"github/+/+/gateway/*", unclear},
		{"github/+/release-bot/gateway/*", unclear},
		{"github/ro*", unclear},
		{"github/r*", unclear},
	} {
		got := readGatewayPattern(tc.pattern)
		assert.Equal(t, tc.want, got, tc.pattern)
		if got.form == pathFormRole {
			assert.Equal(t, pathFormShort, readGatewayPattern(got.short).form, "%s: what to write instead is in the short form", tc.pattern)
		}
	}
}

// rolePatternStanza is pattern parsed as the path of a stanza in the namespace
// nsPath is.
func rolePatternStanza(t testing.TB, nsPath, pattern string) *PathRules {
	t.Helper()
	path, isPrefix, wildcards, segs, err := normalizePathPattern(&namespace.Namespace{Path: nsPath}, pattern)
	require.NoError(t, err, pattern)
	return &PathRules{Path: path, IsPrefix: isPrefix, HasSegmentWildcards: wildcards, segments: segs}
}

func TestClassifyRoleSpelling(t *testing.T) {
	for want, patterns := range map[roleSpelling][]string{
		roleSpellingNever: {
			"github/gateway*", "github/gateway/*", "github/gateway", "github/gateway/repos/acme/secret/*",
			"github/gateway/repos/+/+/pulls*", "aws/gateway*", "+/gateway/*", "+/gateway*",
			"team-a/github/gateway/*", "gl/prod/gateway/api/v4/*",
			"vault/gateway/v1/auth/approle/role/+/secret-id", "vault/gateway/v1/role/x/gateway/y",
			"github/gateway/role/+/gateway/*",
			// Not gateway paths.
			"sys/mcp", "sys/introspect/roles", "sys/identity/sponsor/+", "sys/identity/sponsor/+/suspend",
			"sys/roles/+", "sys/policies/cbp/+", "secret/data/app/x", "rds/access/readonly",
			"github/config", "github/role/x", "github/role/x/config", "myrole/a/gateway/*",
		},
		roleSpellingAlways: {
			"github/role/+/gateway*", "github/role/+/gateway/*", "github/role/+/gateway",
			"github/role/release-bot/gateway/repos/acme/*", "github/role/release-bot/gateway/x",
			"+/role/+/gateway*", "team-a/github/role/+/gateway/*", "audit/aws/role/+/gateway*",
			"gl/prod/role/+/gateway/*",
			// Cut short inside the role form, or "+" where one of its words stands.
			"github/role*", "github/role/*", "github/role/rel*", "github/role/release-bot/*",
			"github/role/+/gate*", "github/r*", "github/ro*", "github/+/+/gateway/*", "github/+/+/gateway",
			"github/+/release-bot/gateway/*", "github/role/+/+/repos/*", "github/+/*", "+/+/*",
			"+/+/+/gateway",
			"+/+/gateway/*", // a role named "gateway"
		},
		roleSpellingWide: {
			"*", "github/*", "git*", "team-a/*", "+/*", "sys/*", "sys/policies/cbp/*", "rds/access/*",
			"github/g*", // a mount "github/gx/"
		},
	} {
		for _, pattern := range patterns {
			// In a namespace a pattern reads as it does in the root: the
			// namespace's own segments are never a mount or a role segment.
			for _, nsPath := range []string{"", "team-a/", "team-a/role/"} {
				pc := rolePatternStanza(t, nsPath, pattern)
				assert.Equal(t, want, classifyRoleSpelling(pc, nsPath), "%q in %q", pattern, nsPath)
			}
		}
	}

	// A wildcard stanza without its parsed segments can't be read.
	assert.Equal(t, roleSpellingAlways, classifyRoleSpelling(&PathRules{Path: "github/+/config", HasSegmentWildcards: true}, ""))
}

// The classifier against the matcher the denies use, on random patterns: one
// that matches a role path is never "never", one that is "wide" matches the
// same request's short path too, and a path the policy's author is warned about
// is "always".
func TestClassifyRoleSpelling_AgreesWithTheMatcher(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	words := []string{"gw", "+", "role", "reader", "gateway", "a", "secret", "team-a", "r", "ro", "gate", "g", "x", ""}
	var rolePaths, shortPaths []string
	for _, head := range []string{"gw/", "team-a/gw/", "gl/prod/", "role/gw/", "x/", "a/b/c/"} {
		for _, role := range []string{"reader", "gateway", "role", "x"} {
			for _, tail := range []string{"gateway", "gateway/", "gateway/a", "gateway/a/b", "gateway/secret/x", "gateway/role/reader/gateway/a", "gateway/gateway/a"} {
				rolePaths = append(rolePaths, head+"role/"+role+"/"+tail)
				shortPaths = append(shortPaths, head+tail)
			}
		}
	}
	var seen [roleSpellingAlways + 1]int
	warned := 0
	for n := 0; n < 60000; n++ {
		segs := make([]string, 1+rng.Intn(6))
		for i := range segs {
			segs[i] = words[rng.Intn(len(words))]
		}
		pattern := strings.Join(segs, "/")
		if rng.Intn(2) == 0 {
			pattern += "*"
		}
		if strings.Contains(pattern, "+*") || strings.HasPrefix(pattern, "/") || strings.Contains(pattern, "//") {
			continue
		}
		for _, nsPath := range []string{"", "team-a/", "team-a/role/"} {
			pc := rolePatternStanza(t, nsPath, pattern)
			rule := denyRule{stanza: pc}
			spelling := classifyRoleSpelling(pc, nsPath)
			if readGatewayPattern(pattern).form != pathFormShort {
				warned++
				require.Equal(t, roleSpellingAlways, spelling, "%q is warned about", pattern)
			}
			for i, path := range rolePaths {
				if !rule.matches(nsPath + path) {
					continue
				}
				seen[spelling]++
				require.NotEqual(t, roleSpellingNever, spelling, "%q in %q matches %q", pattern, nsPath, path)
				if spelling == roleSpellingWide {
					require.True(t, rule.matches(nsPath+shortPaths[i]), "%q in %q matches %q and not %q", pattern, nsPath, path, shortPaths[i])
				}
			}
		}
	}
	assert.NotZero(t, seen[roleSpellingWide])
	assert.NotZero(t, seen[roleSpellingAlways])
	assert.NotZero(t, warned)
}

// What a parsed policy records of its stanzas, and what its author is told.
func TestPolicy_RoleForm(t *testing.T) {
	const deny = "deny"
	stanza := func(p, capability string) string {
		return fmt.Sprintf("path %q { capabilities = [%q] }", p, capability)
	}
	conditional := func(p, capability, cond string) string {
		return fmt.Sprintf("path %q {\n  capabilities = [%q]\n  condition = %q\n}", p, capability, cond)
	}
	const notice = `policy "p": the policy path <mount>/role/<role>/gateway/... is deprecated and stops working in v0.25.0; ` +
		`write <mount>/gateway/... instead. The URL /v1/<mount>/role/<role>/gateway/... is not deprecated`

	for _, tc := range []struct {
		name     string
		rules    string
		spelling roleSpelling
		warnings []string // after the notice
	}{
		{"short", stanza("github/gateway/*", "read") + "\n" + stanza("github/gateway/x", deny), roleSpellingNever, nil},
		{"wide", stanza("github/*", deny), roleSpellingWide, nil},
		{"the most of any stanza, whatever the order", stanza("github/role/+/gateway*", "read") + "\n" + stanza("*", deny) + "\n" + stanza("sys/mcp", "read"), roleSpellingAlways,
			[]string{`path "github/role/+/gateway*": write path "github/gateway*"`}},
		{"a named role", stanza("/github/role/release-bot/gateway/x/*", "read"), roleSpellingAlways,
			[]string{`path "/github/role/release-bot/gateway/x/*": write path "github/gateway/x/*" in a policy only role release-bot carries, or with condition = "agent.role == 'release-bot'"`}},
		{"the start of a role's name", stanza("github/role/rel*", "read"), roleSpellingAlways,
			[]string{`path "github/role/rel*": write path "github/gateway*" in the policies of the roles named rel*, or with condition = "agent.role.startsWith('rel')"`}},
		{"unclear", stanza("github/+/+/gateway/*", deny), roleSpellingAlways,
			[]string{`path "github/+/+/gateway/*" may stand for <mount>/role/<role>/gateway/...: if it does, write <mount>/gateway/... instead`}},
		{"a gateway path that can match a role path", stanza("+/+/gateway*", "read"), roleSpellingAlways,
			[]string{`path "+/+/gateway*" can also match <mount>/role/<role>/gateway/...: from v0.25.0 it applies to a gateway request only where it matches <mount>/gateway/...`}},
		{"another path that can", stanza("auth/jwt/role/*", "read"), roleSpellingAlways, nil},

		// On a path that matches no role path, "role" anywhere in the path is a
		// part of the upstream's.
		{"a role segment of the upstream's path",
			conditional("vault/gateway/*", deny, "!request.path.contains('/identity/oidc/role/')") + "\n" +
				conditional("vault/gateway/v1/auth/*", "read", "request.path.contains('/approle/role/')") + "\n" +
				conditional("vault/gateway/v1/a*", "read", "request.path.endsWith('/role/web')") + "\n" +
				conditional("vault/gateway/v1/b*", deny, "request.path.matches('/role/[^/]+/secret-id$')") + "\n" +
				conditional("vault/gateway/v1/c*", deny, "request.path.matches('^.*/oidc/role/')"),
			roleSpellingNever, nil},
		{"the same, on a wide path", conditional("vault/*", "read", "request.path.contains('/approle/role/')"), roleSpellingAlways,
			[]string{`path "vault/*": its condition compares request.path with "/approle/role/": compare it with "/approle/gateway"`}},
		{"a role segment and the gateway's after it, on a short path", conditional("github/gateway/*", deny, "request.path.contains('/role/a/gateway/x')"), roleSpellingNever,
			[]string{`path "github/gateway/*": its condition compares request.path with "/role/a/gateway/x": compare it with "/gateway/x", and test the role with agent.role == 'a'`}},
		{"a regular expression tied to the start, on a short path", conditional("github/gateway/*", deny, "request.path.matches('^github/role/')"), roleSpellingNever,
			[]string{`path "github/gateway/*": its condition compares request.path with "^github/role/": write it for <mount>/gateway/..., and read the role from agent.role`}},
		{"a role path beside a role segment of the upstream's", conditional("vault/gateway/*", deny, "request.path.contains('/approle/role/') || request.path.startsWith('vault/role/a/')"), roleSpellingNever,
			[]string{`path "vault/gateway/*": its condition compares request.path with "vault/role/a/": compare it with "vault/gateway", and test the role with agent.role == 'a'`}},

		{"a condition naming a role path, on a short path", conditional("github/gateway/*", "read", "request.path.startsWith('github/role/a/gateway/x/')"), roleSpellingNever,
			[]string{`path "github/gateway/*": its condition compares request.path with "github/role/a/gateway/x/": compare it with "github/gateway/x/", and test the role with agent.role == 'a'`}},
		{"a condition naming a role path, on a wide path", conditional("github/*", "read", "request.path.contains('/role/')"), roleSpellingAlways,
			[]string{`path "github/*": its condition compares request.path with "/role/": compare it with "/gateway"`}},
		{"a regular expression naming one", conditional("github/*", deny, "request.path.matches('^github/role/')"), roleSpellingAlways,
			[]string{`path "github/*": its condition compares request.path with "^github/role/": write it for <mount>/gateway/..., and read the role from agent.role`}},
		{"an unclear condition on a wide deny", conditional("github/*", deny, "size(request.path) > 10"), roleSpellingAlways,
			[]string{`path "github/*": its condition may tell a role from request.path: write it for <mount>/gateway/..., and read the role from agent.role`}},
		{"an unclear condition on a grant", conditional("github/*", "read", "size(request.path) > 10"), roleSpellingWide, nil},
		{"an unclear condition on a short deny", conditional("github/gateway/*", deny, "size(request.path) > 10"), roleSpellingNever, nil},
		{"a condition with no path", conditional("github/*", deny, "agent.role == 'a'"), roleSpellingWide, nil},
		{"both the path and the condition", conditional("github/role/a/gateway/*", deny, "request.path == 'github/role/a/gateway/x'"), roleSpellingAlways,
			[]string{
				`path "github/role/a/gateway/*": write path "github/gateway/*" in a policy only role a carries, or with condition = "agent.role == 'a'"`,
				`path "github/role/a/gateway/*": its condition compares request.path with "github/role/a/gateway/x": compare it with "github/gateway/x", and test the role with agent.role == 'a'`,
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testParsePolicy(t, tc.rules)
			p.Name = "p"
			assert.Equal(t, tc.spelling, p.roleSpelling)
			var want []string
			if tc.warnings != nil {
				want = append([]string{notice}, tc.warnings...)
			}
			assert.Equal(t, want, roleFormWarnings(p))

			clone := p.ShallowClone()
			assert.Equal(t, p.roleForm, clone.roleForm)
			assert.Equal(t, p.roleSpelling, clone.roleSpelling)
		})
	}

	// In a namespace the finding quotes the path as written, not the full one.
	p, err := ParseCBPPolicy(&namespace.Namespace{ID: "a", Path: "team-a/"}, stanza("github/role/+/gateway*", "read"))
	require.NoError(t, err)
	assert.Equal(t, roleSpellingAlways, p.roleSpelling)
	require.Len(t, p.roleForm, 1)
	assert.Equal(t, "github/role/+/gateway*", p.roleForm[0].path)
	assert.Equal(t, "github/gateway*", p.roleForm[0].pattern.short)

	// Nor does the namespace's own segment stand for a mount.
	p, err = ParseCBPPolicy(&namespace.Namespace{ID: "a", Path: "team-a/"}, stanza("+/gateway*", "read"))
	require.NoError(t, err)
	assert.Equal(t, roleSpellingNever, p.roleSpelling)
	assert.Empty(t, p.roleForm)
}

// What CheckPolicy finds, stanza by stanza. A note is written here as its kind,
// its path, what to write instead and its role; the messages have their own
// table.
func TestCheckPolicy(t *testing.T) {
	stanza := func(p, capability string) string {
		return fmt.Sprintf("path %q { capabilities = [%q] }\n", p, capability)
	}
	conditional := func(p, capability, cond string) string {
		return fmt.Sprintf("path %q {\n  capabilities = [%q]\n  condition = %q\n}\n", p, capability, cond)
	}
	mcp := func(p, cond string) string {
		return fmt.Sprintf("path %q {\n  tools { allowed = [\"x\"] }\n  condition = %q\n}\n", p, cond)
	}
	for _, tc := range []struct {
		name  string
		typ   PolicyType
		body  string
		notes []string
	}{
		{"nothing", PolicyTypeCBP, stanza("github/gateway*", "read") + stanza("*", "read") + stanza("sys/mcp", "read"), nil},
		{"empty", PolicyTypeCBP, "", nil},
		{"role forms, in order", PolicyTypeCBP,
			stanza("github/role/+/gateway*", "read") + stanza("sys/mcp", "read") + stanza("gl/role/a/gateway/x", "deny") + stanza("aws/role/rel*", "read"),
			[]string{
				"role_form github/role/+/gateway* > github/gateway* ",
				"role_form gl/role/a/gateway/x > gl/gateway/x a",
				"role_form aws/role/rel* > aws/gateway* rel*",
			}},
		{"unclear", PolicyTypeCBP, stanza("github/+/+/gateway/*", "read"), []string{"unclear github/+/+/gateway/* >  "}},
		{"reaches role paths", PolicyTypeCBP, stanza("auth/jwt/role/*", "read") + stanza("github/+/*", "read"),
			[]string{"reaches_role_form auth/jwt/role/* >  ", "reaches_role_form github/+/* >  "}},
		{"a gateway path that reaches role paths", PolicyTypeCBP, stanza("+/+/gateway*", "read"), []string{"reaches_role_form +/+/gateway* >  "}},
		{"conditions", PolicyTypeCBP,
			conditional("github/role/a/gateway*", "read", "request.path == 'github/role/a/gateway/x'") +
				conditional("gl/*", "deny", "size(request.path) > 10"),
			[]string{
				"role_form github/role/a/gateway* > github/gateway* a",
				"role_form_condition github/role/a/gateway* > github/gateway/x a",
				"unclear_condition gl/* >  ",
			}},
		{"deny conditions that read the path", PolicyTypeCBP,
			conditional("github/*", "deny", "request.path.contains('/intern/')") + // reported
				conditional("gl/*", "read", "request.path.contains('/intern/')") + // a grant
				conditional("aws/gateway*", "deny", "request.path.contains('/intern/')") + // no role path
				conditional("bank/*", "deny", "agent.role == 'intern'"), // no request.path
			[]string{"deny_condition github/* >  "}},
		{"the same, on a path to rewrite", PolicyTypeCBP,
			conditional("github/role/+/gateway*", "deny", "request.path.contains('/intern/')") +
				conditional("gl/+/+/gateway*", "deny", "request.path.contains('/intern/')"),
			[]string{
				"role_form github/role/+/gateway* > github/gateway* ",
				"deny_condition github/role/+/gateway* >  ",
				"unclear gl/+/+/gateway* >  ",
				"deny_condition gl/+/+/gateway* >  ",
			}},
		{"mcp", PolicyTypeMCP, mcp("bank/role/atm/gateway*", "request.path.contains('/role/')") + mcp("mcp/*", "request.path.contains('/x/')"),
			[]string{
				"role_form bank/role/atm/gateway* > bank/gateway* atm",
				"role_form_condition bank/role/atm/gateway* > /gateway ",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notes, err := CheckPolicy(tc.typ, tc.body)
			require.NoError(t, err)
			var got []string
			for _, n := range notes {
				got = append(got, fmt.Sprintf("%s %s > %s %s", n.Kind, n.Path, n.Write, n.Role))
				assert.Equal(t, strings.HasPrefix(string(n.Kind), "role_form"), n.Deprecated(), n.Kind)
				assert.True(t, strings.HasPrefix(n.Message, fmt.Sprintf("path %q", n.Path)), n.Message)
			}
			assert.Equal(t, tc.notes, got)
		})
	}

	_, err := CheckPolicy(PolicyTypeCBP, `path "x" { capabilities = ["fly"] }`)
	assert.Error(t, err)
	_, err = CheckPolicy(PolicyTypeMCP, stanza("x", "read"))
	assert.Error(t, err, "a CBP text is not an MCP policy")
	_, err = CheckPolicy(PolicyType(9), "")
	assert.Error(t, err)
}

// The other paths of the policy a note names: those a rewritten path starts to
// compete with, and those a wide path stops deciding for.
func TestCheckPolicy_PathsThatMeet(t *testing.T) {
	stanza := func(p, capability string) string {
		return fmt.Sprintf("path %q { capabilities = [%q] }\n", p, capability)
	}
	meets := func(role, short, paths, advice string) string {
		return fmt.Sprintf("path %q: write path %q; it meets %s of this policy: %s", role, short, paths, advice)
	}
	const wins, oneStanza = "check which one wins", "write one stanza for each path, and check which one wins"
	covers := func(wide, paths string) string {
		return fmt.Sprintf("path %q covers %s of this policy: once the policy is written on v0.24.0 or later, the narrower path decides its requests whatever URL they use", wide, paths)
	}
	const role, plain = "github/role/+/gateway*", `path "github/role/+/gateway*": write path "github/gateway*"`

	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"a narrower short path", stanza(role, "read") + stanza("github/gateway/x/*", "read"),
			[]string{meets(role, "github/gateway*", `"github/gateway/x/*"`, wins)}},
		{"the short path without its trailing star", stanza(role, "read") + stanza("github/gateway", "read"),
			[]string{meets(role, "github/gateway*", `"github/gateway"`, wins)}},
		{"a wider short path", stanza("github/role/+/gateway/x/*", "read") + stanza("github/gateway*", "read"),
			[]string{meets("github/role/+/gateway/x/*", "github/gateway/x/*", `"github/gateway*"`, wins)}},
		{"the same path, beside a narrower one", stanza(role, "read") + stanza("github/gateway*", "read") + stanza("github/gateway/x", "read"),
			[]string{meets(role, "github/gateway*", `"github/gateway*", "github/gateway/x"`, oneStanza)}},
		{"the same path for every role and for one", stanza(role, "read") + stanza("github/role/a/gateway*", "create"),
			[]string{
				meets(role, "github/gateway*", `"github/role/a/gateway*"`, oneStanza),
				`path "github/role/a/gateway*": write path "github/gateway*" in a policy only role a carries, or with condition = "agent.role == 'a'"; it meets "github/role/+/gateway*" of this policy: ` + oneStanza,
			}},
		{"role paths that met already", stanza(role, "read") + stanza("github/role/+/gateway/x/*", "read"),
			[]string{plain, `path "github/role/+/gateway/x/*": write path "github/gateway/x/*"`}},
		{"another mount", stanza(role, "read") + stanza("gl/gateway/x/*", "read"), []string{plain}},
		{"a deny beside it", stanza(role, "read") + stanza("github/gateway/x/*", "deny"), []string{plain}},
		{"a deny itself", stanza(role, "deny") + stanza("github/gateway/x/*", "read"), []string{plain}},

		{"a wide path over a narrower one that allows less", stanza("github/*", "create") + stanza("github/gateway/x/*", "read"),
			[]string{covers("github/*", `"github/gateway/x/*"`)}},
		{"over one that allows as much", stanza("github/*", "read") + `path "github/gateway/x/*" { capabilities = ["read", "create"] }`, nil},
		{"over one that allows as much, on a condition", stanza("github/*", "read") + "path \"github/gateway/x/*\" {\n  capabilities = [\"read\"]\n  condition = \"agent.role == 'a'\"\n}",
			[]string{covers("github/*", `"github/gateway/x/*"`)}},
		{"over a role path", stanza("github/*", "create") + stanza("github/role/+/gateway/x/*", "read"),
			[]string{covers("github/*", `"github/role/+/gateway/x/*"`), `path "github/role/+/gateway/x/*": write path "github/gateway/x/*"`}},
		{"over a deny", stanza("github/*", "create") + stanza("github/gateway/x/*", "deny"), nil},
		{"a wide deny", stanza("github/*", "deny") + stanza("github/gateway/x/*", "read"), nil},
		{"over a path of Warden's own", stanza("*", "create") + stanza("sys/policies/cbp/gateway", "read") + stanza("gateway/x", "read") + stanza("secret/x", "read"), nil},
		{"wide by a segment wildcard", stanza("+/*", "create") + stanza("github/gateway/x", "read") + stanza("+/gateway/y", "read"),
			[]string{covers("+/*", `"github/gateway/x", "+/gateway/y"`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notes, err := CheckPolicy(PolicyTypeCBP, tc.body)
			require.NoError(t, err)
			var got []string
			for _, n := range notes {
				got = append(got, n.Message)
			}
			assert.Equal(t, tc.want, got)
		})
	}

	// MCP lists are not compared.
	notes, err := CheckPolicy(PolicyTypeMCP, testMCPBody("mcp/*", "x")+testMCPBody("mcp/gateway/y", "x"))
	require.NoError(t, err)
	require.Len(t, notes, 1)
	assert.Equal(t, covers("mcp/*", `"mcp/gateway/y"`), notes[0].Message)
}

// =============================================================================
// A gateway request is judged on its <mount>/gateway path, and on its role path
// under a policy written for role paths
// =============================================================================

// shortFormPolicy is finalizedPolicy for a policy this version stored, where
// finalizedPolicy's is one stored before.
func shortFormPolicy(t *testing.T, name string, typ PolicyType, rules string) *Policy {
	t.Helper()
	p := finalizedPolicy(t, name, typ, rules)
	p.markShortForm()
	p.finalize()
	return p
}

// gatewayRequest is a streaming request for url on the mount gw/, read as
// routing reads it and granted role.
func gatewayRequest(t testing.TB, op logical.Operation, url, role string, roleRoute bool) *logical.Request {
	t.Helper()
	req := &logical.Request{Operation: op, Path: url, Streamed: true, MountPoint: "gw/"}
	entry := &MountEntry{Path: "gw/", NamespaceID: namespace.RootNamespaceID, namespace: namespace.RootNamespace}
	require.NoError(t, readGatewayPath(testContext(), req, entry, roleRoute, false))
	req.SetRoleGrant(logical.RoleGrant{RoleName: role, Role: &logical.Role{Name: role}, GrantedBy: "group:g"})
	return req
}

// Every case is asked on the short URL and on the role URL, and decides alike.
func TestAllowOperation_GatewayPaths(t *testing.T) {
	const read, update = logical.ReadOperation, logical.UpdateOperation
	stanza := func(p string, capabilities ...string) string {
		return fmt.Sprintf("path %q { capabilities = [\"%s\"] }\n", p, strings.Join(capabilities, `", "`))
	}
	conditional := func(p, capability, cond string) string {
		return fmt.Sprintf("path %q {\n  capabilities = [%q]\n  condition = %q\n}\n", p, capability, cond)
	}
	type decision struct {
		allowed  bool
		roleForm bool
		denying  string
		granting string // the granting policies, joined
		path     string // the audited request.path of the condition that decided
	}

	for _, tc := range []struct {
		name string
		// Policies "stored" (before this version) and "written" (by it).
		stored, written string
		op              logical.Operation
		api             string
		want            decision
	}{
		{"a written grant", "", stanza("gw/gateway/*", "read"), read, "x",
			decision{allowed: true, granting: "written"}},
		{"a written deny", "", stanza("gw/gateway*", "read") + stanza("gw/gateway/x*", "deny"), read, "x",
			decision{denying: "written"}},
		{"a written condition reads the short path", "", conditional("gw/gateway/*", "read", "request.path == 'gw/gateway/x'"), read, "x",
			decision{allowed: true, granting: "written", path: "gw/gateway/x"}},
		{"a written deny condition reads the short path", "", stanza("gw/*", "read") + conditional("gw/*", "deny", "request.path == 'gw/gateway/x'"), read, "x",
			decision{denying: "written", path: "gw/gateway/x"}},

		{"a stored grant on the role path", stanza("gw/role/+/gateway*", "read"), "", read, "x",
			decision{allowed: true, roleForm: true, granting: "stored"}},
		{"a stored grant on the short path", stanza("gw/gateway*", "read") + stanza("gw/role/+/gateway*", "update"), "", read, "x",
			decision{allowed: true, granting: "stored"}},
		{"a stored grant naming the role", stanza("gw/role/reader/gateway*", "read"), "", read, "x",
			decision{allowed: true, roleForm: true, granting: "stored"}},
		{"a stored grant naming another role", stanza("gw/role/writer/gateway*", "read"), "", read, "x", decision{}},
		{"a stored deny on the role path", stanza("gw/gateway*", "read") + stanza("gw/role/+/gateway/x", "deny"), "", read, "x",
			decision{denying: "stored", roleForm: true}},
		{"a stored deny on the short path", stanza("gw/role/+/gateway*", "read") + stanza("gw/gateway/x", "deny"), "", read, "x",
			decision{denying: "stored"}},
		{"a stored deny naming another role", stanza("gw/gateway*", "read") + stanza("gw/role/writer/gateway/x", "deny"), "", read, "x",
			decision{allowed: true, granting: "stored"}},
		{"a written deny under a stored grant on the role path", stanza("gw/role/+/gateway*", "read"), stanza("gw/gateway/x", "deny"), read, "x",
			decision{denying: "written"}},

		{"a stored condition reads the path of its stanza", conditional("gw/role/+/gateway/*", "read", "request.path == 'gw/role/reader/gateway/x'"), "", read, "x",
			decision{allowed: true, roleForm: true, granting: "stored", path: "gw/role/reader/gateway/x"}},
		{"a deny condition naming a role path", stanza("gw/gateway*", "read") + conditional("gw/*", "deny", "request.path == 'gw/role/reader/gateway/x'"), "", read, "x",
			decision{denying: "stored", roleForm: true, path: "gw/role/reader/gateway/x"}},
		{"a deny condition naming the short path", stanza("gw/role/+/gateway*", "read") + conditional("gw/*", "deny", "request.path == 'gw/gateway/x'"), "", read, "x",
			decision{denying: "stored", path: "gw/gateway/x"}},
		{"a deny condition on the other path than the grant's", stanza("gw/role/+/gateway*", "read") + conditional("gw/gateway/x", "deny", "agent.role == 'reader'"), "", read, "x",
			decision{denying: "stored"}},
		{"a deny condition on the role path alone", stanza("gw/gateway*", "read") + conditional("gw/role/+/gateway/x", "deny", "agent.role == 'reader'"), "", read, "x",
			decision{denying: "stored", roleForm: true}},
		{"a deny condition on the short path, a grant on both", stanza("gw/*", "read") + conditional("gw/gateway/x", "deny", "agent.role == 'reader'"), "", read, "x",
			decision{denying: "stored"}},
		{"a written deny condition holding a role's name", "", stanza("gw/*", "read") + conditional("*", "deny", "request.path.contains('/reader/gateway/x')"), read, "x",
			decision{denying: "written", roleForm: true, path: "gw/role/reader/gateway/x"}},

		// A stanza of a written policy takes part in choosing which stanza
		// decides the role path, and grants nothing there.
		{"a narrower written stanza over a stored one", stanza("*", "read", "update"), stanza("gw/*", "read"), update, "x", decision{}},
		{"the same, for what both grant", stanza("*", "read", "update"), stanza("gw/*", "read"), read, "x",
			decision{allowed: true, granting: "written"}},
		{"a wide written stanza over a narrower one", stanza("sys/*", "read"), stanza("gw/*", "read", "update") + stanza("gw/gateway/x/*", "read"), update, "x/y", decision{}},
		{"a wide stored stanza over a narrower one", stanza("gw/*", "read", "update") + stanza("gw/gateway/x/*", "read"), "", update, "x/y",
			decision{allowed: true, roleForm: true, granting: "stored"}},
		{"a written grant that can't be read either way", "", stanza("gw/+/+/gateway/*", "read"), read, "x", decision{}},
		{"the same, stored", stanza("gw/+/+/gateway/*", "read"), "", read, "x",
			decision{allowed: true, roleForm: true, granting: "stored"}},
		{"one stanza of each, for the stored one's", stanza("gw/+/+/gateway/*", "read"), stanza("gw/+/+/gateway/*", "read", "update"), read, "x",
			decision{allowed: true, roleForm: true, granting: "stored"}},
		{"one stanza of each, for the written one's", stanza("gw/+/+/gateway/*", "read"), stanza("gw/+/+/gateway/*", "read", "update"), update, "x", decision{}},
		{"one stanza of each, the stored one's condition false", conditional("gw/+/+/gateway/*", "read", "agent.role == 'writer'"), stanza("gw/+/+/gateway/*", "read"), read, "x", decision{}},

		// Refused on both paths: what is reported.
		{"a condition on the role path, nothing on the short one", conditional("gw/role/+/gateway*", "read", "request.path == 'x'"), "", read, "x",
			decision{path: "gw/role/reader/gateway/x"}},
		{"a condition on the short path, nothing on the role one", stanza("sys/*", "read") + conditional("gw/gateway*", "read", "request.path == 'x'"), "", read, "x",
			decision{path: "gw/gateway/x"}},
		{"a condition on both", conditional("gw/*", "read", "request.path == 'x'"), "", read, "x",
			decision{path: "gw/gateway/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var policies []*Policy
			if tc.stored != "" {
				policies = append(policies, finalizedPolicy(t, "stored", PolicyTypeCBP, tc.stored))
			}
			if tc.written != "" {
				written := shortFormPolicy(t, "written", PolicyTypeCBP, tc.written)
				require.True(t, written.shortForm)
				policies = append(policies, written)
			}
			// Which policy comes first decides whose stanza owns an entry both
			// write.
			for range len(policies) {
				slices.Reverse(policies)
				cbp, err := NewCBP(testContext(), policies)
				require.NoError(t, err)
				for _, url := range []string{"gw/gateway/", "gw/role/reader/gateway/"} {
					res := cbp.allowOperation(testContext(), gatewayRequest(t, tc.op, url+tc.api, "reader", true), &logical.TokenEntry{RoleName: "reader"}, false, true)
					got := decision{allowed: res.Allowed, roleForm: res.RoleForm, denying: res.DenyingPolicy}
					var granting []string
					for _, g := range res.GrantingPolicies {
						granting = append(granting, g.Name)
					}
					got.granting = strings.Join(granting, ",")
					if res.Condition != nil {
						got.path = res.Condition.Inputs["request.path"]
					}
					assert.Equal(t, tc.want, got, "%s%s", url, tc.api)
				}
			}
		})
	}
}

// sudo, like any capability, comes to a role path from policies written for role
// paths only.
func TestAllowOperation_RolePathSudo(t *testing.T) {
	stored := finalizedPolicy(t, "stored", PolicyTypeCBP, `path "gw/+/+/gateway/*" { capabilities = ["read"] }`)
	written := shortFormPolicy(t, "written", PolicyTypeCBP, `path "gw/+/+/gateway/*" { capabilities = ["read", "sudo"] }`)
	for _, policies := range [][]*Policy{{stored, written}, {written, stored}} {
		cbp, err := NewCBP(testContext(), policies)
		require.NoError(t, err)
		res := cbp.allowOperation(testContext(), gatewayRequest(t, logical.ReadOperation, "gw/gateway/x", "reader", true), &logical.TokenEntry{}, false, true)
		assert.True(t, res.Allowed)
		assert.False(t, res.RootPrivs)
	}
}

// The role path holds the role granted, which the URL's need not be, and is
// asked about only where it can be routed.
func TestPolicyPaths(t *testing.T) {
	stored, err := NewCBP(testContext(), []*Policy{finalizedPolicy(t, "p", PolicyTypeCBP, `path "gw/role/+/gateway*" { capabilities = ["read"] }`)})
	require.NoError(t, err)
	written, err := NewCBP(testContext(), []*Policy{shortFormPolicy(t, "p", PolicyTypeCBP, `path "gw/*" { capabilities = ["read"] }`)})
	require.NoError(t, err)

	for _, tc := range []struct {
		name         string
		cbp          *CBP
		url          string
		roleRoute    bool
		path, onRole string
	}{
		{"short", stored, "gw/gateway/x", true, "gw/gateway/x", "gw/role/reader/gateway/x"},
		{"short, no api path", stored, "gw/gateway", true, "gw/gateway", "gw/role/reader/gateway"},
		{"role", stored, "gw/role/reader/gateway/x", true, "gw/gateway/x", "gw/role/reader/gateway/x"},
		{"another role in the URL", stored, "gw/role/writer/gateway/x", true, "gw/gateway/x", "gw/role/reader/gateway/x"},
		{"a role named gateway in the URL", stored, "gw/role/gateway/gateway/x", true, "gw/gateway/x", "gw/role/reader/gateway/x"},
		{"a role path after the gateway", stored, "gw/gateway/role/a/gateway/x", true, "gw/gateway/role/a/gateway/x", "gw/role/reader/gateway/role/a/gateway/x"},
		{"no role route", stored, "gw/gateway/x", false, "gw/gateway/x", ""},
		{"no role route, role in the URL", stored, "gw/role/reader/gateway/x", false, "gw/role/reader/gateway/x", ""},
		{"no gateway path", stored, "gw/role/reader/other", true, "gw/role/reader/other", ""},
		{"written, short", written, "gw/gateway/x", true, "gw/gateway/x", ""},
		{"written, role", written, "gw/role/reader/gateway/x", true, "gw/gateway/x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := gatewayRequest(t, logical.ReadOperation, tc.url, "reader", tc.roleRoute)
			for _, ns := range []string{"", "team-a/"} {
				path, onRole := tc.cbp.policyPaths(ns, req)
				assert.Equal(t, ns+tc.path, path)
				if tc.onRole == "" {
					assert.Empty(t, onRole)
				} else {
					assert.Equal(t, ns+tc.onRole, onRole)
				}
			}

			// On a mount whose path has a segment that starts with "gateway",
			// a policy's text doesn't say whether it needs the role path.
			g := *req.GatewayPath()
			g.GatewayNamed = true
			req.SetGatewayPath(g)
			_, onRole := tc.cbp.policyPaths("", req)
			gateway := g.Shape == logical.GatewayShapeShort || g.Shape == logical.GatewayShapeRole
			assert.Equal(t, gateway && tc.roleRoute, onRole != "")
		})
	}
}

// Which policies ask for a gateway request to be judged on its role path.
func TestPolicy_NeedsRolePath(t *testing.T) {
	const wide = `path "gw/*" { capabilities = ["read"] }`
	for _, tc := range []struct {
		name            string
		rules           string
		stored, written bool // needs it
		shortForm       bool // once written
	}{
		{"short", `path "gw/gateway*" { capabilities = ["read"] }`, false, false, true},
		{"no stanza", ``, false, false, true},
		{"wide", wide, true, false, true},
		{"role", `path "gw/role/+/gateway*" { capabilities = ["read"] }`, true, true, false},
		{"wide and role", wide + "\n" + `path "gw/role/+/gateway*" { capabilities = ["read"] }`, true, true, false},
		{"a condition on a role path", "path \"gw/gateway*\" {\n  capabilities = [\"read\"]\n  condition = \"request.path == 'gw/role/a/gateway'\"\n}", false, false, false},
		{"unclear", `path "gw/+/+/gateway*" { capabilities = ["read"] }`, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := finalizedPolicy(t, "p", PolicyTypeCBP, tc.rules)
			assert.False(t, stored.shortForm)
			assert.Equal(t, tc.stored, stored.needsRolePath(), "stored")
			written := shortFormPolicy(t, "p", PolicyTypeCBP, tc.rules)
			assert.Equal(t, tc.shortForm, written.shortForm)
			assert.Equal(t, tc.written, written.needsRolePath(), "written")
			assert.Equal(t, written.shortForm, written.ShallowClone().shortForm)

			for _, p := range []*Policy{stored, written} {
				cbp, err := NewCBP(testContext(), []*Policy{shortFormPolicy(t, "short", PolicyTypeCBP, `path "sys/mcp" { capabilities = ["read"] }`), p})
				require.NoError(t, err)
				assert.Equal(t, p.needsRolePath(), cbp.rolePaths)
			}
		})
	}

	// A policy no parser read is judged on both, and is never marked.
	unread := &Policy{Name: "p", Type: PolicyTypeCBP}
	unread.markShortForm()
	assert.False(t, unread.shortForm)
	assert.True(t, unread.needsRolePath())
}

// A refused judgement leaves the request as it came: only the one that allows
// clamps the page size.
func TestAllowOperation_RefusedPathLeavesRequest(t *testing.T) {
	cbp, err := NewCBP(testContext(), []*Policy{finalizedPolicy(t, "p", PolicyTypeCBP, `
path "gw/gateway*" {
  capabilities = ["list"]
  condition = "agent.role == 'writer'"
  pagination_limit = 5
}
path "gw/role/+/gateway*" {
  capabilities = ["list"]
  pagination_limit = 50
}
path "gw/role/+/gateway/x*" { capabilities = ["read"] }
`)})
	require.NoError(t, err)
	req := gatewayRequest(t, logical.ListOperation, "gw/gateway/y", "reader", true)
	res := cbp.AllowOperation(testContext(), req, &logical.TokenEntry{RoleName: "reader"}, false)
	require.True(t, res.Allowed)
	assert.Equal(t, "50", req.Data[limitParameterName])
	assert.Nil(t, res.Condition, "the condition that refused the first path decided nothing")

	req = gatewayRequest(t, logical.ListOperation, "gw/gateway/x", "reader", true)
	require.False(t, cbp.AllowOperation(testContext(), req, &logical.TokenEntry{RoleName: "reader"}, false).Allowed)
	assert.Empty(t, req.Data)
}

// Policies compiled for one request are shared with every other: judging both
// paths writes none of them.
func TestAllowOperation_RolePathConcurrent(t *testing.T) {
	policies := []*Policy{
		finalizedPolicy(t, "stored", PolicyTypeCBP, `path "gw/+/+/gateway/*" { capabilities = ["read"] }`),
		shortFormPolicy(t, "written", PolicyTypeCBP, `path "gw/+/+/gateway/*" { capabilities = ["read", "update"] }`),
	}
	cbp, err := NewCBP(testContext(), policies)
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				own, err := NewCBP(testContext(), policies)
				if !assert.NoError(t, err) {
					return
				}
				for _, c := range []*CBP{cbp, own} {
					req := gatewayRequest(t, logical.ReadOperation, "gw/gateway/x", "reader", true)
					assert.True(t, c.AllowOperation(testContext(), req, &logical.TokenEntry{}, false).Allowed)
					req = gatewayRequest(t, logical.UpdateOperation, "gw/gateway/x", "reader", true)
					assert.False(t, c.AllowOperation(testContext(), req, &logical.TokenEntry{}, false).Allowed)
				}
			}
		})
	}
	wg.Wait()
}

// A bool beside the others: a pointer would cost every request 16 bytes.
func TestCBPResults_Size(t *testing.T) {
	assert.Equal(t, uintptr(80), unsafe.Sizeof(CBPResults{}))
}

// allowOperationAsSent is what allowOperation was before a gateway request was
// judged on its <mount>/gateway path: one evaluation, on the path as sent. It is
// kept as it was, but for what the comparison below never reaches: the root
// policy, help, a capability check, operations other than a read and an update,
// a path with a leading "/", and a request routing did not read.
func (a *CBP) allowOperationAsSent(ctx context.Context, req *logical.Request, te *logical.TokenEntry, needSudo bool) (ret *CBPResults) {
	ret = new(CBPResults)
	op := req.Operation

	var permissions *CBPPermissions

	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return ret
	}
	path := ns.Path + req.Path

	for i := range a.plainDenies {
		if r := &a.plainDenies[i]; r.appliesTo(path, op) {
			ret.DenyingPolicy = r.policy.Name
			ret.CapabilitiesBitmap = DenyCapabilityInt
			return ret
		}
	}

	var capabilities uint32
	if e, ok := a.exactRules[path]; ok {
		permissions = e
		capabilities = permissions.CapabilitiesBitmap
		goto CHECK
	}
	permissions = a.CheckAllowedFromNonExactPaths(path, false)
	if permissions != nil {
		capabilities = permissions.CapabilitiesBitmap
		goto CHECK
	}
	return ret

CHECK:
	ret.RootPrivs = capabilities&SudoCapabilityInt > 0

	var grantCap uint32
	switch op {
	case logical.ReadOperation:
		grantCap = ReadCapabilityInt
	case logical.UpdateOperation:
		grantCap = UpdateCapabilityInt
	default:
		return ret
	}
	if capabilities&grantCap == 0 {
		return ret
	}

	now := time.Now()

	for i := range a.conditionalDenies {
		r := &a.conditionalDenies[i]
		if !r.appliesTo(path, op) {
			continue
		}
		if fired, res := evaluateDenyCondition(r.stanza.Permissions.Condition, req, req.Path, te, now, ns.Path); fired {
			ret.Condition, ret.DenyingPolicy, ret.RootPrivs = res, r.policy.Name, false
			return ret
		}
	}

	var passed *compiledCondition
	if permissions.unconditionalCaps&grantCap == 0 {
		var buf [4]*compiledCondition
		conds := permissions.conditionsFor(grantCap, buf[:0])
		if len(conds) == 0 {
			return ret
		}
		var allowed bool
		allowed, ret.Condition, passed = evaluatePathConditions(conds, req, req.Path, te, now, ns.Path)
		if !allowed {
			return ret
		}
	}

	if ret.RootPrivs {
		held, res := permissions.sudoHeld(passed, needSudo, req, req.Path, te, now, ns.Path)
		ret.RootPrivs = held
		if res != nil && (!held || ret.Condition == nil) {
			ret.Condition = res
		}
	}

	mcpSets := a.mcpRulesForPath(path)
	var mcpDenies []*CBPMCPRules
	if mcpDescriptorPopulated(req) {
		mcpDenies = a.mcpDeniesForPath(path, "")
	}
	switch {
	case len(mcpSets) > 0 || len(mcpDenies) > 0:
		ret.MCPDecision = decideMCP(mcpSets, mcpDenies, req, req.Path, te, now, ns.Path)
		if ret.MCPDecision != nil && ret.MCPDecision.Decision == "deny" {
			return ret
		}
		if ret.MCPDecision != nil && ret.MCPDecision.Decision == "allow" {
			if d := attachMCPListFilter(req, mcpSets, mcpDenies); d != nil {
				sanitizeMCPDecision(d)
				ret.MCPDecision = d
				return ret
			}
		}

	case mcpDescriptorPopulated(req):
		ret.MCPDecision = &logical.MCPDecision{
			Decision: "deny",
			RuleType: mcpRuleTypeNoMCPPolicy,
		}
		return ret
	}

	ret.GrantingPolicies = permissions.grantingFor(grantCap, passed)
	ret.Allowed = true
	return ret
}

// gatewayAsk is one gateway request of the comparison: role is the one granted,
// tail what follows <mount>/gateway, tool the tool it calls, "" when it is no MCP
// call.
type gatewayAsk struct {
	role, tail string
	op         logical.Operation
	tool       string
}

func (a gatewayAsk) shortURL() string { return "gw/gateway" + a.tail }
func (a gatewayAsk) roleURL() string  { return "gw/role/" + a.role + "/gateway" + a.tail }

func gatewayAsks() []gatewayAsk {
	var out []gatewayAsk
	for _, role := range []string{"reader", "writer"} {
		for _, tail := range []string{"", "/a", "/a/b", "/secret/x", "/pub/x", "/role/reader/gateway/a", "/gateway/a"} {
			for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation} {
				out = append(out, gatewayAsk{role: role, tail: tail, op: op})
			}
			for _, tool := range []string{"get", "delete"} {
				out = append(out, gatewayAsk{role: role, tail: tail, op: logical.UpdateOperation, tool: tool})
			}
		}
	}
	return out
}

// randomGatewayPattern is a stanza's path, mostly one that means something on the
// mount gw/.
func randomGatewayPattern(rng *rand.Rand) string {
	patterns := []string{
		// Short.
		"gw/gateway*", "gw/gateway/*", "gw/gateway/a*", "gw/gateway/a/b", "gw/gateway/secret/*", "gw/gateway/+/x",
		"gw/gateway/+/b", "+/gateway/*", "gw/gateway", "gw/gateway/pub/*", "gw/gateway/role/+/gateway/*",
		// Role.
		"gw/role/+/gateway*", "gw/role/+/gateway/*", "gw/role/reader/gateway*", "gw/role/writer/gateway/a*",
		"gw/role/+/gateway/secret/*", "gw/role/+/gateway/+/x", "gw/role/reader/gateway/a/b", "+/role/+/gateway*",
		"gw/role/*", "gw/role*", "gw/role/+/gateway", "gw/role/+/gateway/pub/*",
		// Either, or both.
		"gw/+/+/gateway/*", "gw/r*", "gw/+/reader/gateway*", "gw/+/*", "*", "gw/*", "g*", "+/*",
	}
	if rng.Intn(5) > 0 {
		return patterns[rng.Intn(len(patterns))]
	}
	words := []string{"gw", "+", "role", "reader", "writer", "gateway", "a", "b", "secret", "x", "pub"}
	for {
		segs := make([]string, 1+rng.Intn(6))
		for i := range segs {
			segs[i] = words[rng.Intn(len(words))]
		}
		p := strings.Join(segs, "/") + []string{"", "", "*", "/*"}[rng.Intn(4)]
		if !strings.Contains(p, "+*") {
			return p
		}
	}
}

func randomGatewayCondition(rng *rand.Rand) string {
	conditions := []string{
		"agent.role == 'reader'",
		"agent.role != 'reader'",
		"request.operation == 'read'",
		"request.path.contains('/gateway/secret/')",
		"request.path.startsWith('gw/role/')",
		"request.path.startsWith('gw/gateway/')",
		"!request.path.startsWith('gw/gateway/pub/')",
		"request.path.startsWith('gw/role/reader/gateway/a')",
		"request.path.endsWith('/x')",
		// A role named without the word.
		"request.path.contains('/reader/gateway/a')",
		"request.path.matches('^gw/[^/]+/reader/gateway/secret')",
		"request.path.endsWith('reader/gateway/a/b')",
	}
	return conditions[rng.Intn(len(conditions))]
}

// randomGatewayPolicies is one to three capability policies and up to two MCP
// ones. written tells which this version stored; one it is asked to write in the
// role form is drawn again.
func randomGatewayPolicies(t *testing.T, rng *rand.Rand, written func() bool) (policies []*Policy, text string) {
	draw := func(name string, typ PolicyType, body func() string) {
		w := written()
		for {
			rules := body()
			parse := ParseCBPPolicy
			if typ == PolicyTypeMCP {
				parse = ParseMCPPolicy
			}
			p, err := parse(namespace.RootNamespace, rules)
			require.NoError(t, err, rules)
			p.Name = name
			if w {
				if p.markShortForm(); !p.shortForm {
					continue
				}
			}
			p.finalize()
			policies = append(policies, p)
			text += fmt.Sprintf("# %s, written %v\n%s", name, w, rules)
			return
		}
	}
	capabilities := []string{`"read"`, `"update"`, `"read", "update"`, `"read", "update", "create"`}
	for n := range 1 + rng.Intn(3) {
		draw(fmt.Sprintf("cbp-%d", n), PolicyTypeCBP, func() string {
			var b strings.Builder
			for range 1 + rng.Intn(5) {
				c := capabilities[rng.Intn(len(capabilities))]
				if rng.Intn(4) == 0 {
					c = `"deny"`
				}
				fmt.Fprintf(&b, "path %q {\n  capabilities = [%s]\n", randomGatewayPattern(rng), c)
				if rng.Intn(10) < 3 {
					fmt.Fprintf(&b, "  condition = %q\n", randomGatewayCondition(rng))
				}
				b.WriteString("}\n")
			}
			return b.String()
		})
	}
	tools := []string{
		`allowed = ["*"]`, `allowed = ["get"]`, `allowed = ["get", "delete"]`,
		"allowed = [\"*\"]\n    denied = [\"delete\"]", `denied = ["delete"]`, `denied = ["get"]`,
	}
	for n := range rng.Intn(3) {
		draw(fmt.Sprintf("mcp-%d", n), PolicyTypeMCP, func() string {
			var b strings.Builder
			for range 1 + rng.Intn(3) {
				list := tools[rng.Intn(len(tools))]
				fmt.Fprintf(&b, "path %q {\n", randomGatewayPattern(rng))
				if strings.HasPrefix(list, "allowed") {
					b.WriteString("  methods {\n    allowed = [\"tools/call\"]\n  }\n")
				}
				fmt.Fprintf(&b, "  tools {\n    %s\n  }\n", list)
				if strings.HasPrefix(list, "allowed") && rng.Intn(5) == 0 {
					fmt.Fprintf(&b, "  condition = %q\n", randomGatewayCondition(rng))
				}
				b.WriteString("}\n")
			}
			return b.String()
		})
	}
	return policies, text
}

// refusedByDeny names the policy whose deny stanza or denied list refused, "" when
// none did.
func refusedByDeny(r *CBPResults) string {
	if r.DenyingPolicy != "" {
		return r.DenyingPolicy
	}
	if d := r.MCPDecision; d != nil && d.Decision == "deny" && strings.HasPrefix(d.RuleType, "denied_") {
		return d.PolicyName
	}
	return ""
}

// decisionText is a decision as the audit sees it. allowedBy lists the policies
// an allow came from, the capability's and the MCP contract's.
func decisionText(r *CBPResults) (text string, allowedBy []string) {
	for _, g := range r.GrantingPolicies {
		allowedBy = append(allowedBy, g.Name)
	}
	text = fmt.Sprint(r.Allowed, r.RootPrivs, r.DenyingPolicy)
	if d := r.MCPDecision; d != nil {
		text += fmt.Sprint(" mcp ", d.Decision, d.RuleType, d.PolicyName)
		if d.Decision == "allow" && d.PolicyName != "" {
			allowedBy = append(allowedBy, d.PolicyName)
		}
	}
	if c := r.Condition; c != nil {
		text += fmt.Sprint(" condition ", c.Decision, c.Expression, c.Inputs)
	}
	return text + fmt.Sprint(allowedBy), allowedBy
}

// On random policies, what the evaluation decides against what it decided when
// it judged a request on its path as sent.
//
// "Today" is that evaluation, on the two URLs of a request; "after" is this one,
// which must decide them alike. A policy is "written" when this version stored
// it, "stored" when an earlier one did.
func TestAllowOperation_AgainstThePathAsSent(t *testing.T) {
	descriptors := map[string]*logical.MCPRequestDescriptor{}
	for _, tool := range []string{"get", "delete"} {
		req := buildE2ERequest(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"`+tool+`"},"id":1}`)
		runExtract(req, &mcpMockBackend{enforce: true, cap: 1 << 20})
		require.NotNil(t, req.MCPDescriptor)
		descriptors[tool] = req.MCPDescriptor
	}
	ctx := testContext()

	for _, kind := range []struct {
		name    string
		written func(*rand.Rand) bool
	}{
		{"stored", func(*rand.Rand) bool { return false }},
		{"written", func(*rand.Rand) bool { return true }},
		{"mixed", func(rng *rand.Rand) bool { return rng.Intn(2) == 0 }},
	} {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(20261225))
			// How often each outcome the properties speak of came up.
			var onePath, twoPaths, onRolePath, nowAllowed, nowDenied, nowNotGranted int
			for range 2500 {
				policies, text := randomGatewayPolicies(t, rng, func() bool { return kind.written(rng) })
				written := map[string]bool{}
				for _, p := range policies {
					written[p.Name] = p.shortForm
				}
				fromWritten := func(names []string) bool {
					return slices.ContainsFunc(names, func(n string) bool { return written[n] })
				}
				cbp, err := NewCBP(ctx, policies)
				require.NoError(t, err)

				for _, a := range gatewayAsks() {
					request := func(url string, roleRoute bool) *logical.Request {
						req := gatewayRequest(t, a.op, url, a.role, roleRoute)
						if a.tool != "" {
							req.MCPDescriptor = descriptors[a.tool]
						}
						return req
					}
					te := &logical.TokenEntry{RoleName: a.role}
					todayShort := cbp.allowOperationAsSent(ctx, request(a.shortURL(), true), te, true)
					todayRole := cbp.allowOperationAsSent(ctx, request(a.roleURL(), true), te, true)
					afterShort := cbp.AllowOperation(ctx, request(a.shortURL(), true), te, false)
					afterRole := cbp.AllowOperation(ctx, request(a.roleURL(), true), te, false)
					noRoute := cbp.AllowOperation(ctx, request(a.shortURL(), false), te, false)

					fail := func(why string) {
						t.Helper()
						t.Fatalf("%s\n%+v\ntoday, short URL: %+v\ntoday, role URL:  %+v\nafter, short URL: %+v\nafter, role URL:  %+v\nno role route:    %+v\n%s",
							why, a, *todayShort, *todayRole, *afterShort, *afterRole, *noRoute, text)
					}
					today, _ := decisionText(todayShort)
					short, allowedBy := decisionText(afterShort)
					role, _ := decisionText(afterRole)
					routeless, _ := decisionText(noRoute)

					if short != role || afterShort.RoleForm != afterRole.RoleForm {
						fail("the two URLs decide differently")
					}
					if routeless != today || noRoute.RoleForm {
						fail("on a mount that routes no role path, the decision is not today's")
					}
					if !cbp.rolePaths {
						onePath++
						if short != today || afterShort.RoleForm {
							fail("judged on one path, the decision is not today's on the short URL")
						}
						// Nothing asks about the role path, so nothing written
						// for it may be lost. A written condition that excepts
						// a short path from a deny does except it on the role
						// URL.
						if denier := refusedByDeny(todayRole); denier != "" && afterRole.Allowed {
							excepts := todayRole.Condition != nil && strings.HasPrefix(todayRole.Condition.Expression, "!")
							if !written[denier] || !excepts {
								fail("judged on one path, a deny that refuses the role URL today does not")
							}
						}
						continue
					}
					twoPaths++

					if afterShort.Allowed && !todayShort.Allowed && !todayRole.Allowed {
						fail("allowed, where today refuses both URLs")
					}
					if afterShort.Allowed && afterShort.RoleForm {
						onRolePath++
						if fromWritten(allowedBy) {
							fail("a written policy granted on the role path")
						}
					}
					for _, before := range []*CBPResults{todayShort, todayRole} {
						_, grantedBefore := decisionText(before)
						switch {
						case refusedByDeny(before) != "" && afterShort.Allowed:
							fail("a deny that refuses today does not")
						case before.Allowed == afterShort.Allowed:
						case afterShort.Allowed:
							nowAllowed++
						case refusedByDeny(afterShort) != "":
							nowDenied++
						case before == todayRole && fromWritten(grantedBefore):
							nowNotGranted++
						default:
							fail("refused, where today allows it, by no deny and with no written policy")
						}
					}
				}
			}
			assert.NotZero(t, onePath)
			assert.NotZero(t, twoPaths)
			assert.NotZero(t, nowAllowed)
			assert.NotZero(t, nowDenied)
			assert.Equal(t, kind.name == "written", onRolePath == 0, "allowed on the role path: %d", onRolePath)
			assert.Equal(t, kind.name == "stored", nowNotGranted == 0, "no longer granted by a written policy: %d", nowNotGranted)
			t.Logf("one path %d, two %d; on the role path %d; now allowed %d, now denied %d, now not granted %d", onePath, twoPaths, onRolePath, nowAllowed, nowDenied, nowNotGranted)
		})
	}
}

func BenchmarkAllowOperation_GatewayPaths(b *testing.B) {
	const all = `capabilities = ["create", "read", "update", "delete", "patch"]`
	const tail = "gateway/repos/acme/widgets/contents/README.md"
	const short = `
path "gw/gateway/*" { ` + all + ` }
path "gw/gateway/repos/acme/secret/*" { capabilities = ["deny"] }`
	const pair = `
path "gw/role/+/gateway*" { ` + all + ` }
path "gw/gateway/*" { ` + all + ` }
path "gw/role/+/gateway/repos/acme/secret/*" { capabilities = ["deny"] }`
	const condition = `
path "gw/*" { ` + all + ` }
path "gw/*" {
  capabilities = ["deny"]
  condition    = "request.path.contains('/gateway/repos/acme/secret/')"
}`
	te := &logical.TokenEntry{RoleName: "reader"}
	for _, set := range []struct {
		name, rules string
		written     bool
	}{
		{"short/written", short, true},
		{"both/stored", pair, false},
		{"wide condition/written", condition, true},
		{"wide condition/stored", condition, false},
	} {
		p := testParsePolicy(b, set.rules)
		p.Name = "p"
		if set.written {
			p.markShortForm()
		}
		p.finalize()
		cbp, err := NewCBP(testContext(), []*Policy{p})
		require.NoError(b, err)
		for url, path := range map[string]string{"short URL": "gw/" + tail, "role URL": "gw/role/reader/" + tail} {
			req := gatewayRequest(b, logical.ReadOperation, path, "reader", true)
			b.Run(set.name+"/"+url+"/as sent", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					cbp.allowOperationAsSent(testContext(), req, te, true)
				}
			})
			b.Run(set.name+"/"+url, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					cbp.allowOperation(testContext(), req, te, false, true)
				}
			})
		}
	}
}
