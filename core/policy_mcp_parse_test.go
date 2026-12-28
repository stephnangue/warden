// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/namespace"
)

// testParseMCPPolicy parses an MCP policy document for testing.
func testParseMCPPolicy(t testing.TB, rules string) *Policy {
	t.Helper()
	policy, err := ParseMCPPolicy(namespace.RootNamespace, rules)
	require.NoError(t, err)
	return policy
}

func TestParseMCPPolicy_AllFields(t *testing.T) {
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
    methods {
      allowed = ["tools/list", "tools/call"]
      denied  = ["tools/dangerous"]
    }

    tools {
      allowed = ["get_repository", "list_issues"]
      denied  = ["delete_*"]
    }

    resources {
      allowed = ["github://repo/*"]
      denied  = ["github://secrets/*"]
    }

    prompts {
      allowed = ["*"]
      denied  = ["sudo_*"]
    }

    condition = "call.args.?env.orValue('') != 'prod'"
}
`)

	assert.Equal(t, PolicyTypeMCP, p.Type)
	require.Len(t, p.Paths, 1)

	pr := p.Paths[0]
	assert.Equal(t, "mcp/gateway/", pr.Path)
	assert.True(t, pr.IsPrefix)
	assert.False(t, pr.HasSegmentWildcards)

	// An MCP stanza grants nothing: the capability bitmap stays zero.
	assert.Zero(t, pr.Permissions.CapabilitiesBitmap)
	assert.Nil(t, pr.Permissions.Condition, "path-level conditions are a CBP concept")

	require.Len(t, pr.Permissions.MCP, 1)
	set := pr.Permissions.MCP[0]
	assert.Equal(t, []string{"tools/list", "tools/call"}, set.AllowedMethods)
	assert.Equal(t, []string{"tools/dangerous"}, set.DeniedMethods)
	assert.Equal(t, []string{"get_repository", "list_issues"}, set.AllowedTools)
	assert.Equal(t, []string{"delete_*"}, set.DeniedTools)
	assert.Equal(t, []string{"github://repo/*"}, set.AllowedResources)
	assert.Equal(t, []string{"github://secrets/*"}, set.DeniedResources)
	assert.Equal(t, []string{"*"}, set.AllowedPrompts)
	assert.Equal(t, []string{"sudo_*"}, set.DeniedPrompts)
	require.NotNil(t, set.Condition, "the per-call condition compiles against the MCP env")
}

func TestParseMCPPolicy_LowercasesEntries(t *testing.T) {
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
    methods { allowed = ["Tools/CALL"] }
    tools   { allowed = ["Get_Repository"] }
}
`)
	set := p.Paths[0].Permissions.MCP[0]
	assert.Equal(t, []string{"tools/call"}, set.AllowedMethods)
	assert.Equal(t, []string{"get_repository"}, set.AllowedTools)
}

func TestParseMCPPolicy_EmptyStanzaIsValid(t *testing.T) {
	// An empty stanza is a deliberate lock-down: with no allow lists, the
	// shipped deny-by-default gates refuse every non-lifecycle call.
	p := testParseMCPPolicy(t, `path "mcp/gateway/*" {}`)
	require.Len(t, p.Paths, 1)
	require.Len(t, p.Paths[0].Permissions.MCP, 1)
	assert.Empty(t, p.Paths[0].Permissions.MCP[0].AllowedMethods)
}

// TestParseMCPPolicy_EmptyBlockMatchesOmittedBlock pins that writing a family
// block with nothing in it says the same thing as leaving it out: both leave
// the family's lists nil, which denies everything in that family.
func TestParseMCPPolicy_EmptyBlockMatchesOmittedBlock(t *testing.T) {
	withEmpty := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
    methods { allowed = ["tools/list"] }
    tools {}
}
`)
	omitted := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
    methods { allowed = ["tools/list"] }
}
`)
	assert.Equal(t,
		omitted.Paths[0].Permissions.MCP[0],
		withEmpty.Paths[0].Permissions.MCP[0])
}

func TestParseMCPPolicy_RejectsCBPKeys(t *testing.T) {
	for _, key := range []string{
		`capabilities = ["update"]`,
		`pagination_limit = 10`,
		`allowed_params = { region = ["eu-west-1"] }`,
	} {
		_, err := ParseMCPPolicy(namespace.RootNamespace,
			fmt.Sprintf("path \"mcp/gateway/*\" {\n  %s\n}\n", key))
		require.Error(t, err, "MCP policies must reject the CBP key %q", key)
	}
}

// TestParseMCPPolicy_RejectsMisspelledFamilyKey is the reason this grammar is
// parsed with HCL v2. A typo in `denied` would leave the deny list empty and
// silently widen the policy; the v1 decoder ignores unknown keys, so the
// mistake would never surface.
func TestParseMCPPolicy_RejectsMisspelledFamilyKey(t *testing.T) {
	_, err := ParseMCPPolicy(namespace.RootNamespace, `
path "mcp/gateway/*" {
    tools {
      allowed = ["get_repository"]
      deined  = ["delete_repository"]
    }
}
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "deined", "the diagnostic must name the offending key")
}

func TestParseMCPPolicy_RejectsUnknownFamilyBlock(t *testing.T) {
	_, err := ParseMCPPolicy(namespace.RootNamespace, `
path "mcp/gateway/*" {
    toolz { allowed = ["get_repository"] }
}
`)
	require.Error(t, err)
}

// TestParseMCPPolicy_RejectsDuplicateFamilyBlock pins the other v2 property:
// a repeated block is an error rather than a silent field-wise merge, so an
// operator cannot lose half a rule set without being told.
func TestParseMCPPolicy_RejectsDuplicateFamilyBlock(t *testing.T) {
	_, err := ParseMCPPolicy(namespace.RootNamespace, `
path "mcp/gateway/*" {
    tools { denied = ["alpha"] }
    tools { denied = ["beta"] }
}
`)
	require.Error(t, err)
}

func TestParseMCPPolicy_RejectsBadPatterns(t *testing.T) {
	// Leading and internal wildcards are rejected; only a trailing * is a glob.
	for _, pattern := range []string{`"*_repo"`, `"get_*_repo"`} {
		_, err := ParseMCPPolicy(namespace.RootNamespace,
			fmt.Sprintf("path \"mcp/gateway/*\" {\n  tools { allowed = [%s] }\n}\n", pattern))
		require.Error(t, err, "pattern %s must be rejected", pattern)
	}
}

func TestParseMCPPolicy_TrailingStarAccepted(t *testing.T) {
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  tools { denied = ["delete_*"] }
}
`)
	assert.Equal(t, []string{"delete_*"}, p.Paths[0].Permissions.MCP[0].DeniedTools)
}

func TestParseMCPPolicy_BareStarAccepted(t *testing.T) {
	// The bare `*` is a zero-prefix trailing-star and matches everything. Used
	// to express "any value" without enumerating.
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  prompts { allowed = ["*"] }
}
`)
	assert.Equal(t, []string{"*"}, p.Paths[0].Permissions.MCP[0].AllowedPrompts)
}

// TestParseMCPPolicy_MultipleStanzasSamePath pins that two stanzas at one path
// each become their own PathRules carrying a one-entry rule-set. Folding them
// into a single slice is the index's job, not the parser's.
func TestParseMCPPolicy_MultipleStanzasSamePath(t *testing.T) {
	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["resources/read"] }
  resources { allowed = ["github://repo/A/*"] }
}

path "mcp/gateway/*" {
  methods { allowed = ["resources/list"] }
}
`)
	require.Len(t, p.Paths, 2)
	require.Len(t, p.Paths[0].Permissions.MCP, 1)
	require.Len(t, p.Paths[1].Permissions.MCP, 1)
	assert.Equal(t, []string{"resources/read"}, p.Paths[0].Permissions.MCP[0].AllowedMethods)
	assert.Equal(t, []string{"resources/list"}, p.Paths[1].Permissions.MCP[0].AllowedMethods)
}

// TestParseCBPPolicy_RejectsMCPBlock pins the removal itself: the old nested
// block must fail at parse with a message naming its replacement.
func TestParseCBPPolicy_RejectsMCPBlock(t *testing.T) {
	_, err := ParseCBPPolicy(namespace.RootNamespace, `
path "mcp/gateway/*" {
  capabilities = ["update"]
  mcp {
    allowed_tools = ["get_repository"]
  }
}
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has been removed from capability policies")
	assert.Contains(t, err.Error(), "sys/policies/mcp/")
}

// TestParseCBPPolicy_RejectsMCPBlockOnDenyStanza covers the case a check placed
// beside the other rule handling would miss: the deny capability jumps to
// PathFinished, skipping everything after it.
func TestParseCBPPolicy_RejectsMCPBlockOnDenyStanza(t *testing.T) {
	_, err := ParseCBPPolicy(namespace.RootNamespace, `
path "mcp/gateway/*" {
  capabilities = ["deny"]
  mcp {
    allowed_tools = ["get_repository"]
  }
}
`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has been removed from capability policies")
}

// TestParseMCPPolicy_JSONDocument covers the "HCL or JSON format" contract the
// policy API advertises, which the v2 parser serves from its own json package.
func TestParseMCPPolicy_JSONDocument(t *testing.T) {
	p := testParseMCPPolicy(t, `{
  "path": {
    "mcp/gateway/*": {
      "methods": { "allowed": ["tools/list"] },
      "tools":   { "allowed": ["get_repository"] }
    }
  }
}`)
	require.Len(t, p.Paths, 1)
	set := p.Paths[0].Permissions.MCP[0]
	assert.Equal(t, []string{"tools/list"}, set.AllowedMethods)
	assert.Equal(t, []string{"get_repository"}, set.AllowedTools)
}

// TestParseMCPPolicy_JSONRejectsMisspelledKey pins that the strictness which
// justifies the v2 parser survives the JSON path too — a document submitted as
// JSON must not be able to smuggle in a silently-ignored `deined`.
func TestParseMCPPolicy_JSONRejectsMisspelledKey(t *testing.T) {
	_, err := ParseMCPPolicy(namespace.RootNamespace, `{
  "path": {
    "mcp/gateway/*": {
      "tools": { "allowed": ["get_repository"], "deined": ["delete_repository"] }
    }
  }
}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "deined")
}

func TestParseMCPPolicy_ExpiredStanzaSkipped(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	p := testParseMCPPolicy(t, fmt.Sprintf(`
path "mcp/gateway/*" {
    expiration = %q
    methods { allowed = ["tools/list"] }
}
`, past))
	// Dropped at parse, mechanically as in CBP. The direction differs though:
	// this removes a restriction rather than a grant, so a lapsed contract is
	// only safe once absence of a matching stanza denies MCP-shaped requests.
	assert.Empty(t, p.Paths, "an expired stanza is dropped at parse")
}

func TestParseMCPPolicy_FutureExpirationKept(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	p := testParseMCPPolicy(t, fmt.Sprintf(`
path "mcp/gateway/*" {
    expiration = %q
    methods { allowed = ["tools/list"] }
}
`, future))
	require.Len(t, p.Paths, 1)
	assert.False(t, p.Paths[0].Expiration.IsZero())
}

// TestPathNormalizationParity is the guard against the two policy indexes
// disagreeing on a path key. A divergence here would make MCP stanzas silently
// miss the requests they were written for, so both parsers must agree exactly.
func TestPathNormalizationParity(t *testing.T) {
	for _, key := range []string{
		"mcp/gateway/*",
		"/mcp/gateway/*",
		"mcp/role/+/gateway*",
		// Exact paths that a git policy takes too.
		"mcp/gateway/a.git/git-receive-pack",
		"+/gateway/a.git/git-receive-pack",
	} {
		t.Run(key, func(t *testing.T) {
			cbp := testParsePolicy(t, fmt.Sprintf("path %q {\n  capabilities = [\"update\"]\n}\n", key))
			mcp := testParseMCPPolicy(t, fmt.Sprintf("path %q {\n  methods { allowed = [\"tools/list\"] }\n}\n", key))

			git, err := ParseGitPolicy(namespace.RootNamespace, fmt.Sprintf("path %q {}\n", key))
			require.NoError(t, err)

			require.Len(t, cbp.Paths, 1)
			for _, other := range []*Policy{mcp, git} {
				require.Len(t, other.Paths, 1)
				assert.Equal(t, cbp.Paths[0].Path, other.Paths[0].Path)
				assert.Equal(t, cbp.Paths[0].IsPrefix, other.Paths[0].IsPrefix)
				assert.Equal(t, cbp.Paths[0].HasSegmentWildcards, other.Paths[0].HasSegmentWildcards)
				assert.Equal(t, cbp.Paths[0].segments, other.Paths[0].segments)
			}
		})
	}
}

func TestPathNormalizationParity_RejectsSameBadWildcard(t *testing.T) {
	_, cbpErr := ParseCBPPolicy(namespace.RootNamespace, `path "mcp/+*" { capabilities = ["update"] }`)
	_, mcpErr := ParseMCPPolicy(namespace.RootNamespace, "path \"mcp/+*\" {\n  methods { allowed = [\"tools/list\"] }\n}\n")
	require.Error(t, cbpErr)
	require.Error(t, mcpErr)
}

// An MCP policy records its paths and conditions in the role form as a CBP
// policy does. A condition that can't be read is not one: it narrows an allowed
// list, never a denied one.
func TestParseMCPPolicy_RoleForm(t *testing.T) {
	stanza := func(path, cond string) string {
		return fmt.Sprintf("path %q {\n  tools { allowed = [\"x\"] }\n  condition = %q\n}\n", path, cond)
	}
	for _, tc := range []struct {
		rules      string
		spelling   roleSpelling
		paths      int
		conditions int
	}{
		{stanza("mcp/gateway*", "agent.role == 'a'"), roleSpellingNever, 0, 0},
		{stanza("mcp/*", "size(request.path) > 10"), roleSpellingWide, 0, 0},
		{stanza("mcp/role/+/gateway*", "true"), roleSpellingAlways, 1, 0},
		{stanza("mcp/*", "request.path.startsWith('mcp/role/a/')"), roleSpellingAlways, 0, 1},
		{stanza("mcp/gateway*", "true") + stanza("mcp/role/a/gateway", "request.path == 'mcp/role/a/gateway'"), roleSpellingAlways, 1, 1},
	} {
		p := testParseMCPPolicy(t, tc.rules)
		assert.Equal(t, tc.spelling, p.roleSpelling, tc.rules)
		paths, conditions := 0, 0
		for _, f := range p.roleForm {
			if f.condition {
				conditions++
			} else {
				paths++
			}
		}
		assert.Equal(t, []int{tc.paths, tc.conditions}, []int{paths, conditions}, tc.rules)
	}
}
