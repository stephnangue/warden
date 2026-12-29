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

// testGitStanza is a git policy with one stanza holding body.
func testGitStanza(body string) string {
	return "path \"github/gateway/acme/*\" {\n" + body + "\n}\n"
}

// Every part of the grammar, in HCL and in JSON: a branch and a tag rule are
// ref rules on the full name, and a rule keeps its own actions and condition.
func TestParseGitPolicy_Grammar(t *testing.T) {
	const hclDoc = `
name = "agent-push"
path "github/gateway/acme/*" {
  comment    = "agents push their own branches"
  expiration = "2999-01-31T00:00:00Z"

  branch "agent/*" {
    allowed   = ["create", "update"]
    condition = "ref.short.startsWith('agent/' + agent.principal + '/')"
  }
  branch "Main" { denied = ["create", "update", "delete"] }
  tag "v*" {
    allowed = ["create"]
    denied  = ["delete"]
  }
  ref "refs/notes/*" { allowed = ["update"] }
  ref "*" { denied = ["delete"] }
  push_options {
    allowed = ["ci.skip", "merge_request.*", "ci.variable=A=*"]
    denied  = ["merge_request.auto_merge"]
  }
}
path "gitlab/+/gateway/*" {}
`
	const jsonDoc = `{
  "name": "agent-push",
  "path": {
    "github/gateway/acme/*": {
      "comment": "agents push their own branches",
      "expiration": "2999-01-31T00:00:00Z",
      "branch": {
        "agent/*": {"allowed": ["create", "update"], "condition": "ref.short.startsWith('agent/' + agent.principal + '/')"},
        "Main": {"denied": ["create", "update", "delete"]}
      },
      "tag": {"v*": {"allowed": ["create"], "denied": ["delete"]}},
      "ref": {"refs/notes/*": {"allowed": ["update"]}, "*": {"denied": ["delete"]}},
      "push_options": {"allowed": ["ci.skip", "merge_request.*", "ci.variable=A=*"], "denied": ["merge_request.auto_merge"]}
    },
    "gitlab/+/gateway/*": {}
  }
}`
	const all = gitActionCreate | gitActionUpdate | gitActionDelete
	for format, doc := range map[string]string{"HCL": hclDoc, "JSON": jsonDoc} {
		p, err := ParseGitPolicy(&namespace.Namespace{Path: "team-a/"}, doc)
		require.NoError(t, err, format)
		assert.Equal(t, "agent-push", p.Name)
		assert.Equal(t, PolicyTypeGit, p.Type)
		assert.Equal(t, doc, p.Raw)
		require.Len(t, p.Paths, 2, format)

		pc := p.Paths[0]
		assert.Equal(t, "team-a/github/gateway/acme/", pc.Path)
		assert.True(t, pc.IsPrefix)
		assert.Equal(t, 2999, pc.Expiration.Year())
		require.NotNil(t, pc.Permissions, "what reads any stanza reads it")
		assert.Zero(t, pc.Permissions.CapabilitiesBitmap, "it grants nothing")
		require.Len(t, pc.git.refs, 5, format)
		require.NotNil(t, pc.git.refs[0].condition, format)
		pc.git.refs[0].condition = nil
		assert.Equal(t, []gitRefRule{
			{written: `branch "agent/*"`, pattern: "refs/heads/agent/*", allowed: gitActionCreate | gitActionUpdate},
			{written: `branch "Main"`, pattern: "refs/heads/Main", denied: all},
			{written: `tag "v*"`, pattern: "refs/tags/v*", allowed: gitActionCreate, denied: gitActionDelete},
			{written: `ref "refs/notes/*"`, pattern: "refs/notes/*", allowed: gitActionUpdate},
			{written: `ref "*"`, pattern: "*", denied: gitActionDelete},
		}, pc.git.refs, format)
		assert.Equal(t, []string{"ci.skip", "merge_request.*", "ci.variable=A=*"}, pc.git.allowedOptions)
		assert.Equal(t, []string{"merge_request.auto_merge"}, pc.git.deniedOptions)

		// A stanza with no rule is one all the same.
		empty := p.Paths[1]
		assert.True(t, empty.HasSegmentWildcards)
		require.NotNil(t, empty.git)
		assert.Empty(t, empty.git.refs)
	}

	// No stanza: parsed, and never parsed again.
	p, err := ParseGitPolicy(namespace.RootNamespace, "")
	require.NoError(t, err)
	assert.NotNil(t, p.Paths)
	assert.Empty(t, p.Paths)
}

// What a git policy may not say is refused when it is written, with what to
// write instead: a deny that would do nothing must not be found out later.
func TestParseGitPolicy_Refused(t *testing.T) {
	const at = `path "github/gateway/acme/*": `
	rule := func(label, body string) string { return testGitStanza(label + " {\n" + body + "\n}") }
	jsonRule := func(body string) string {
		return `{"path": {"github/gateway/acme/*": ` + body + `}}`
	}
	const (
		allow     = `allowed = ["create"]`
		condition = "a condition gates the allowed list, so it takes a rule with an allowed list and no denied one"
		nothing   = "allows and denies nothing: give it an allowed or a denied list"
	)
	for name, tc := range map[string]struct{ doc, want string }{
		"not a policy":           {"path {", "failed to parse policy"},
		"capabilities":           {testGitStanza(`capabilities = ["read"]`), `An argument named "capabilities" is not expected here`},
		"misspelled denied":      {rule(`branch "main"`, `deneid = ["update"]`), `An argument named "deneid" is not expected here`},
		"deny for denied":        {rule(`branch "main"`, `deny= ["update"]`), `An argument named "deny" is not expected here`},
		"deny for denied, JSON":  {jsonRule(`{"branch": {"main": {"allowed": ["create"], "deny" : ["update"]}}}`), `No argument or block type is named "deny"`},
		"unknown rule":           {rule(`head "main"`, allow), `Blocks of type "head" are not expected here`},
		"rule with no pattern":   {rule(`branch`, allow), "Missing pattern for branch"},
		"two push_options":       {testGitStanza("push_options {\nallowed = [\"a\"]\n}\npush_options {\ndenied = [\"b\"]\n}"), "Duplicate push_options block"},
		"two push_options, JSON": {jsonRule(`{"push_options": [{"allowed": ["a"]}, {"denied": ["b"]}]}`), "Duplicate push_options block"},
		"template":               {rule(`branch "agent/${agent.principal}/*"`, allow), "Template sequences are not allowed"},
		"expiration":             {testGitStanza(`expiration = "soon"`), at + "invalid expiration time"},
		"path":                   {"path \"github/+*\" {}\n", "invalid use of wildcards"},

		"push":           {rule(`branch "main"`, `allowed = ["push"]`), at + `branch "main": allowed: unknown action "push": use create, update or delete`},
		"case of action": {rule(`tag "v1"`, `denied = ["Delete"]`), at + `tag "v1": denied: unknown action "Delete": use create, update or delete`},
		"empty action":   {rule(`tag "v1"`, `allowed = [""]`), at + `tag "v1": allowed: unknown action ""`},

		"empty rule":                   {rule(`branch "main"`, ""), at + `branch "main": ` + nothing},
		"rule with empty lists":        {rule(`branch "main"`, "allowed = []\ndenied = []"), at + `branch "main": ` + nothing},
		"empty push_options":           {testGitStanza("push_options {}"), at + "push_options: " + nothing},
		"condition alone":              {rule(`branch "main"`, `condition = "true"`), at + `branch "main": ` + condition},
		"condition on a deny":          {rule(`branch "main"`, "denied = [\"update\"]\ncondition = \"true\""), at + `branch "main": ` + condition},
		"condition beside a deny":      {rule(`branch "main"`, allow+"\ndenied = [\"delete\"]\ncondition = \"true\""), at + `branch "main": ` + condition},
		"null condition":               {rule(`branch "main"`, allow+"\ncondition = null"), at + `branch "main": condition is null: give it a value, or leave it out`},
		"null condition, JSON":         {jsonRule(`{"branch": {"main": {"allowed": ["create"], "condition": null}}}`), at + `branch "main": condition is null`},
		"null denied":                  {rule(`branch "main"`, allow+"\ndenied = null"), at + `branch "main": denied is null`},
		"null allowed":                 {rule(`branch "main"`, "allowed = null\ndenied = [\"update\"]"), at + `branch "main": allowed is null`},
		"null option list":             {testGitStanza("push_options {\nallowed = [\"ci.*\"]\ndenied = null\n}"), at + `push_options: denied is null`},
		"null in a list":               {rule(`branch "main"`, `denied = ["update", null]`), "failed to parse policy"},
		"null expiration":              {testGitStanza(`expiration = null`), "failed to parse policy"},
		"list that is a string":        {rule(`branch "main"`, `denied = "update"`), "failed to parse policy"},
		"empty condition":              {rule(`branch "main"`, allow+"\ncondition = \"\""), at + `branch "main": condition: `},
		"condition on another request": {rule(`branch "main"`, allow+"\ncondition = \"call.args.x == 1\""), "undeclared reference to 'call'"},
		"no such variable":             {rule(`branch "main"`, allow+"\ncondition = \"ref.oid == 'x'\""), "reads ref.name, ref.short, ref.type, ref.action, ref.old, ref.new, push.refs and push.option_names"},
		"whether a push is signed":     {rule(`branch "main"`, allow+"\ncondition = \"push.signed\""), "undeclared reference to 'push'"},
		"variable read by key":         {rule(`branch "main"`, allow+"\ncondition = \"push['options'] == 'x'\""), "reads ref.name, "},
		"variable of another type":     {rule(`branch "main"`, allow+"\ncondition = \"ref.short\""), "condition must evaluate to bool"},

		"same rule twice":         {testGitStanza("branch \"main\" {\n" + allow + "\n}\nbranch \"main\" {\n" + allow + "\n}"), at + `branch "main" is written twice: write one rule for each pattern`},
		"same refs":               {testGitStanza("ref \"refs/heads/main\" {\n" + allow + "\n}\nbranch \"main\" {\n" + allow + "\n}"), at + `branch "main" and ref "refs/heads/main" are the same refs: write one rule for each pattern`},
		"same tags":               {testGitStanza("ref \"refs/tags/*\" {\n" + allow + "\n}\ntag \"*\" {\n" + allow + "\n}"), at + `tag "*" and ref "refs/tags/*" are the same refs`},
		"twice, JSON keys":        {jsonRule(`{"branch": {"main": {"allowed": ["create"]}, "main": {"denied": ["update"]}}}`), at + `branch "main" is written twice`},
		"twice, JSON rule arrays": {jsonRule(`{"branch": [{"main": {"allowed": ["create"]}}, {"main": {"denied": ["update"]}}]}`), at + `branch "main" is written twice`},
		"twice, JSON body arrays": {jsonRule(`{"branch": {"main": [{"allowed": ["create"]}, {"denied": ["update"]}]}}`), at + `branch "main" is written twice`},

		"empty branch":           {rule(`branch ""`, allow), `branch "": the pattern is empty: use branch "*" for every branch`},
		"empty ref":              {rule(`ref ""`, allow), `ref "": the pattern is empty: use ref "*" for every ref`},
		"star inside":            {rule(`branch "a*b"`, allow), `branch "a*b": "*" is allowed only at the end of a pattern`},
		"two stars":              {rule(`tag "v**"`, allow), `tag "v**": "*" is allowed only at the end of a pattern`},
		"full name in a branch":  {rule(`branch "refs/heads/agent/*"`, allow), `branch takes a branch name, not a full ref name: use ref "refs/heads/agent/*"`},
		"full name in a tag":     {rule(`tag "refs/tags/v1"`, allow), `tag takes a tag name, not a full ref name: use ref "refs/tags/v1"`},
		"short name in a ref":    {rule(`ref "main"`, allow), `ref takes a full name, starting with "refs/", or "*": use branch or tag for a short name`},
		"start of refs in a ref": {rule(`ref "ref*"`, allow), `ref takes a full name`},
		"trailing slash":         {rule(`branch "release/"`, allow), `branch "release/": no branch can match a name ending in "/": use "release/*"`},
		"trailing slash, JSON":   {jsonRule(`{"branch": {"release/": {"denied": ["update"]}}}`), `use "release/*"`},
		"trailing space":         {rule(`branch "main "`, allow), `branch "main ": git allows no branch of this name`},
		"two dots":               {rule(`tag "v1..2"`, allow), `tag "v1..2": git allows no tag of this name`},
		"two dots, prefix":       {rule(`tag "v1..*"`, allow), `git allows no tag of this name`},
		"lock":                   {rule(`ref "refs/heads/a.lock"`, allow), `git allows no ref of this name`},
		"name right under refs":  {rule(`ref "refs/heads"`, allow), `ref "refs/heads": a push can't create or update a ref of this name: use "refs/heads/*" for the refs under it`},

		"option star inside":   {testGitStanza("push_options {\nallowed = [\"a*b\"]\n}"), at + `push_options: allowed: "a*b": "*" is allowed only at the end of a pattern`},
		"empty option":         {testGitStanza("push_options {\ndenied = [\"\"]\n}"), at + `push_options: denied: no push option can match ""`},
		"option with a space":  {testGitStanza("push_options {\ndenied = [\"ci.skip \"]\n}"), at + `push_options: denied: no push option can match "ci.skip "`},
		"option with no name":  {testGitStanza("push_options {\ndenied = [\"=x\"]\n}"), at + `push_options: denied: no push option can match "=x"`},
		"second option of two": {testGitStanza("push_options {\ndenied = [\"ci.skip\", \".x\"]\n}"), at + `push_options: denied: no push option can match ".x"`},
		"option by an alias":   {testGitStanza("push_options {\ndenied = [\"mr.auto_merge\"]\n}"), at + `push_options: denied: "mr.auto_merge" is another name of a GitLab push option, and options are matched by their main name: use "merge_request.auto_merge"`},
		"alias of an alias":    {testGitStanza("push_options {\ndenied = [\"mr.merge_when_pipeline_succeeds=1\"]\n}"), `use "merge_request.auto_merge=1"`},
		"second option name":   {testGitStanza("push_options {\nallowed = [\"merge_request.merge_when_pipeline_succeeds\"]\n}"), `use "merge_request.auto_merge"`},
		"old namespace":        {testGitStanza("push_options {\ndenied = [\"secret_detection.*\"]\n}"), `use "secret_push_protection.*"`},
		"start of an alias":    {testGitStanza("push_options {\ndenied = [\"merge_request.merge*\"]\n}"), `"merge_request.merge*" would not match what GitLab also reads as "merge_request.merge_when_pipeline_succeeds*", and options are matched by their main name: use "merge_request.auto_merge*"`},
		"start of a namespace": {testGitStanza("push_options {\ndenied = [\"mr*\"]\n}"), `"mr*" would not match what GitLab also reads as "mr.*", and options are matched by their main name: use "merge_request.*"`},
		"another namespace":    {testGitStanza("push_options {\ndenied = [\"mr.*\"]\n}"), `"mr.*" is another name of a GitLab push option, and options are matched by their main name: use "merge_request.*"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseGitPolicy(namespace.RootNamespace, tc.doc)
			require.Error(t, err, tc.doc)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// A path with no "*" at its end is refused unless a push can be at it.
func TestParseGitPolicy_ExactPath(t *testing.T) {
	for path, matches := range map[string]bool{
		"github/gateway/acme/app.git/git-receive-pack":  true,
		"/github/gateway/acme/app.git/git-receive-pack": true,
		"a/b/gateway/app.git/git-receive-pack":          true,
		"github/gateway/+/+/git-receive-pack":           true,
		"+/gateway/acme/app.git/+":                      true,
		"+/+/+/+":                                       true,
		"github/gateway/acme/*":                         true,
		"github/acme/*":                                 true, // github/acme can be a mount
		"*":                                             true,
		"github/gateway/acme/app.git":                   false,
		"github/gateway/acme/app":                       false,
		"github/gateway/acme/app/git-receive-pack":      false,
		"github/gateway/acme/app.git/git-receive-pack/": false,
		"github/gateway/acme/app.git/info/refs":         false,
		"github/acme/app.git/git-receive-pack":          false,
		"gateway/acme/app.git/git-receive-pack":         false,
		"github/gateway/git-receive-pack":               false,
		"github/gateway.git/git-receive-pack":           false,
		"+/+/+":                                         false,
		"github":                                        false,
		"":                                              false,
		"github/gateway/acme/app.git/git-upload-pack":   false,
		"github/acme/+/git-receive-pack":                false,
		"/gateway/acme/app.git/git-receive-pack":        false,
	} {
		_, err := ParseGitPolicy(namespace.RootNamespace, fmt.Sprintf("path %q {}\n", path))
		if matches {
			assert.NoError(t, err, path)
			continue
		}
		assert.EqualError(t, err, fmt.Sprintf("path %q: no push can match this path: a push is at <mount>/gateway/<repository>.git/git-receive-pack, "+
			"so write <mount>/gateway/<repository>.git/* to cover a repository", path))
	}
}

// What a condition reads: the ref and the push, beside what every condition
// does. A name of its own hides none of it.
func TestParseGitPolicy_Condition(t *testing.T) {
	for _, cond := range []string{
		"ref.name.startsWith('refs/heads/') && ref.type == 'branch' && ref.action in ['create', 'update']",
		"ref.old != ref.new && ref.short.matches('^agent/[a-z]+$')",
		"push.refs.all(ref, ref.startsWith('refs/heads/')) && size(push.refs) < 10",
		"!push.option_names.exists(o, o.startsWith('ci.'))",
		"agent.role == 'pusher' && user.present && request.client_ip != '' && now > timestamp('2020-01-01T00:00:00Z')",
	} {
		_, err := ParseGitPolicy(namespace.RootNamespace, testGitStanza(fmt.Sprintf("branch \"x\" {\nallowed = [\"create\"]\ncondition = %q\n}", cond)))
		assert.NoError(t, err, cond)
	}

	// None of it exists in the conditions of the other types.
	_, err := ParseMCPPolicy(namespace.RootNamespace, `path "mcp/gateway*" { condition = "ref.short == 'x'" }`)
	assert.ErrorContains(t, err, "undeclared reference")
	_, err = ParseCBPPolicy(namespace.RootNamespace, "path \"github/gateway*\" {\n capabilities = [\"read\"]\n condition = \"size(push.refs) == 1\"\n}")
	assert.ErrorContains(t, err, "undeclared reference")
}

// An expired stanza is dropped. One that will expire is kept, and warned about
// when it denies anything: the deny goes with it.
func TestParseGitPolicy_Expiration(t *testing.T) {
	const deny = "branch \"main\" {\ndenied = [\"delete\"]\n}\n"
	p, err := ParseGitPolicy(namespace.RootNamespace, testGitStanza("expiration = \"2020-01-01T00:00:00Z\"\n"+deny)+testGitStanza(deny))
	require.NoError(t, err)
	require.Len(t, p.Paths, 1)
	assert.True(t, p.Paths[0].Expiration.IsZero())

	const expires = "expiration = \"2999-01-31T02:00:00+02:00\"\n"
	const warning = `path "github/gateway/acme/*" expires on 2999-01-31T00:00:00Z, and what it denies is no longer denied then: ` +
		"put a deny that must stay in a stanza with no expiration"
	for _, tc := range []struct {
		body string
		want []string
	}{
		{expires + deny, []string{gitPolicyNotEnforced, warning}},
		{expires + "push_options {\nallowed = [\"*\"]\ndenied = [\"ci.skip\"]\n}", []string{gitPolicyNotEnforced, warning}},
		{expires + "branch \"x\" {\nallowed = [\"create\"]\n}\npush_options {\nallowed = [\"*\"]\n}", []string{gitPolicyNotEnforced}},
		{deny, []string{gitPolicyNotEnforced}},
	} {
		p, err := ParseGitPolicy(&namespace.Namespace{Path: "team-a/"}, testGitStanza(tc.body))
		require.NoError(t, err, tc.body)
		assert.Equal(t, tc.want, gitPolicyWarnings(p), tc.body)
	}
	assert.Nil(t, gitPolicyWarnings(testParseMCPPolicy(t, testMCPBody("mcp/gateway*", "x"))))
}

// A git policy records its path and each of its rules' conditions in the role
// form, as the other types do.
func TestParseGitPolicy_RoleForm(t *testing.T) {
	const doc = `
path "github/role/+/gateway/*" {
  branch "a" {
    allowed   = ["create"]
    condition = "request.path.startsWith('github/role/x/gateway/')"
  }
  branch "b" { allowed = ["create"] }
  branch "c" {
    allowed   = ["create"]
    condition = "request.path == 'github/role/y/gateway/z'"
  }
}
`
	p, err := ParseGitPolicy(namespace.RootNamespace, doc)
	require.NoError(t, err)
	err = refuseRoleForm(p)
	require.Error(t, err)
	for _, want := range []string{
		`path "github/role/+/gateway/*": write path "github/gateway/*"`,
		`compare it with "github/gateway/", and test the role with agent.role == 'x'`,
		`compare it with "github/gateway/z", and test the role with agent.role == 'y'`,
	} {
		assert.Contains(t, err.Error(), want)
	}

	notes, err := CheckPolicy(PolicyTypeGit, doc)
	require.NoError(t, err)
	require.Len(t, notes, 3)
	assert.Equal(t, []PolicyNoteKind{PolicyNoteRoleForm, PolicyNoteRoleFormCondition, PolicyNoteRoleFormCondition},
		[]PolicyNoteKind{notes[0].Kind, notes[1].Kind, notes[2].Kind})

	// An exact one too, though no push can be at it.
	p, err = ParseGitPolicy(namespace.RootNamespace, `path "github/role/x/gateway/acme" {}`)
	require.NoError(t, err)
	assert.ErrorContains(t, refuseRoleForm(p), `write path "github/gateway/acme"`)

	// A path that may be meant for role URLs is told that it does not match them,
	// and nothing else is said of role paths.
	notes, err = CheckPolicy(PolicyTypeGit, `
path "github/+/+/gateway/*" {}
path "+/+/gateway*" {}
path "github/r*" {}
path "+/+/+/*" {}
path "github/*" {}
path "github/gateway/*" {}
`)
	require.NoError(t, err)
	require.Len(t, notes, 3)
	for i, path := range []string{"github/+/+/gateway/*", "+/+/gateway*", "github/r*"} {
		assert.Equal(t, path, notes[i].Path)
		assert.Equal(t, fmt.Sprintf("path %q does not match the role in the URL of a push: a push is judged as <mount>/gateway/..., whatever its URL. "+
			"If the path is meant for role URLs, write <mount>/gateway/... instead", path), notes[i].Message)
	}
}
