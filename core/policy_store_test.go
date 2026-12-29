// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

func TestPolicyStore_MCPRoundTrip(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`)
	p.Name = "gw-tools"
	require.NoError(t, ps.SetPolicy(ctx, p, nil))

	got, err := ps.GetPolicy(ctx, "gw-tools", PolicyTypeMCP)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, PolicyTypeMCP, got.Type)
	require.Len(t, got.Paths, 1)
	require.Len(t, got.Paths[0].Permissions.MCP, 1)
	assert.Equal(t, []string{"tools/list"}, got.Paths[0].Permissions.MCP[0].AllowedMethods)

	// The CBP view must not see it: the two types live in separate keyspaces.
	cbpGot, err := ps.GetPolicy(ctx, "gw-tools", PolicyTypeCBP)
	require.NoError(t, err)
	assert.Nil(t, cbpGot)

	names, err := ps.ListPolicies(ctx, PolicyTypeMCP, false)
	require.NoError(t, err)
	assert.Contains(t, names, "gw-tools")

	cbpNames, err := ps.ListPolicies(ctx, PolicyTypeCBP, false)
	require.NoError(t, err)
	assert.NotContains(t, cbpNames, "gw-tools")

	require.NoError(t, ps.DeletePolicy(ctx, "gw-tools", PolicyTypeMCP))
	gone, err := ps.GetPolicy(ctx, "gw-tools", PolicyTypeMCP)
	require.NoError(t, err)
	assert.Nil(t, gone)
}

// TestPolicyStore_CrossTypeNameUniqueness pins the guard that keeps a flat
// token policy list unambiguous: one name can only ever resolve to one policy.
func TestPolicyStore_CrossTypeNameUniqueness(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	cbp := testParsePolicy(t, `path "mcp/gateway/*" { capabilities = ["update"] }`)
	cbp.Name = "shared-name"
	require.NoError(t, ps.SetPolicy(ctx, cbp, nil))

	mcp := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`)
	mcp.Name = "shared-name"
	err := ps.SetPolicy(ctx, mcp, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in use by a cbp policy")

	// And the same in the other direction.
	other := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`)
	other.Name = "mcp-only"
	require.NoError(t, ps.SetPolicy(ctx, other, nil))

	clash := testParsePolicy(t, `path "mcp/gateway/*" { capabilities = ["update"] }`)
	clash.Name = "mcp-only"
	err = ps.SetPolicy(ctx, clash, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in use by a mcp policy")
}

// A name is used by one policy, whatever its type: a write of any other type
// under it is refused, and names the type that holds it.
func TestPolicyStore_NameHeldByAnyOtherType(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	for _, holder := range policyTypes {
		name := "held-" + holder.String()
		require.NoError(t, setRawPolicy(t, ps, name, holder, testGatewayBody(holder, "github/gateway/*")))
		for _, other := range policyTypes {
			err := setRawPolicy(t, ps, name, other, testGatewayBody(other, "github/gateway/x/*"))
			if other == holder {
				require.NoError(t, err)
				continue
			}
			var coded *logical.CodedError
			require.ErrorAs(t, err, &coded, "%s over %s", other, holder)
			assert.Equal(t, http.StatusBadRequest, coded.Status)
			assert.EqualError(t, err, `policy name "`+name+`" is already in use by a `+holder.String()+` policy; policy names are unique across types`)

			got, err := ps.GetPolicy(testContext(), name, other)
			require.NoError(t, err)
			assert.Nil(t, got, "nothing was written")
		}
	}
}

// A git policy is written, read back from the cache and from storage, listed and
// deleted, in a view of its own.
func TestPolicyStore_GitRoundTrip(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()
	const body = `
path "github/gateway/acme/*" {
  branch "agent/*" {
    allowed   = ["create", "update"]
    condition = "ref.short.startsWith('agent/' + agent.principal + '/')"
  }
  tag "*" {
    denied = ["delete"]
  }
}
`
	require.NoError(t, setRawPolicy(t, ps, "agent-push", PolicyTypeGit, body))

	// The type is stored as a number: another one would be read as another type.
	entry, err := core.systemBarrierView.SubView("policy/git/").Get(ctx, "agent-push")
	require.NoError(t, err)
	require.NotNil(t, entry)
	var stored PolicyEntry
	require.NoError(t, entry.DecodeJSON(&stored))
	assert.Equal(t, uint32(2), uint32(stored.Type))
	assert.Equal(t, body, stored.Raw)

	for _, from := range []string{"cache", "storage"} {
		if from == "storage" {
			ps.tokenPoliciesLRU.Purge()
		}
		// By its name alone, as a role names it. First, so that the lookup is
		// what loads it from storage.
		byName, err := ps.getPolicyAnyType(ctx, "agent-push")
		require.NoError(t, err)
		require.NotNil(t, byName, from)

		got, err := ps.GetPolicy(ctx, "agent-push", PolicyTypeGit)
		require.NoError(t, err)
		assert.Same(t, byName, got)
		assert.Equal(t, PolicyTypeGit, got.Type)
		require.Len(t, got.Paths, 1)
		require.NotNil(t, got.Paths[0].git, from)
		require.Len(t, got.Paths[0].git.refs, 2)
		assert.Equal(t, "refs/heads/agent/*", got.Paths[0].git.refs[0].pattern)
		assert.NotNil(t, got.Paths[0].git.refs[0].condition)
	}

	for _, policyType := range policyTypes {
		names, err := ps.ListPolicies(ctx, policyType, false)
		require.NoError(t, err)
		assert.Equal(t, policyType == PolicyTypeGit, slices.Contains(names, "agent-push"), policyType)
	}

	require.NoError(t, ps.DeletePolicy(ctx, "agent-push", PolicyTypeGit))
	gone, err := ps.GetPolicy(ctx, "agent-push", PolicyTypeGit)
	require.NoError(t, err)
	assert.Nil(t, gone)
}

// A git policy attached beside others changes nothing they decide for a request
// that is no push: the CBP compiles, answers as it does without it, and asks
// about no other path. A push it judges, loaded from the store or handed over
// unparsed.
func TestPolicyStore_GitPolicyJudgesPushesOnly(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()
	require.NoError(t, setRawPolicy(t, ps, "access", PolicyTypeCBP, `path "secret/a" { capabilities = ["read"] }`))
	require.NoError(t, setRawPolicy(t, ps, "push", PolicyTypeGit, testGatewayBody(PolicyTypeGit, "+/+/+/gateway/*")+testGatewayBody(PolicyTypeGit, "secret/*")))
	unparsed := &Policy{Name: "late", Type: PolicyTypeGit, namespace: namespace.RootNamespace, Raw: testGatewayBody(PolicyTypeGit, "secret/*")}

	for name, additional := range map[string][]*Policy{"stored": nil, "unparsed": {unparsed}} {
		cbp, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"access", "push"}}, additional...)
		require.NoError(t, err, name)
		assert.False(t, cbp.rolePaths, "%s: the git policy's path can match a role path", name)
		for path, want := range map[string]bool{"secret/a": true, "secret/b": false} {
			got := cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: path}, nil, false)
			assert.Equal(t, want, got.Allowed, "%s: %s", name, path)
		}
		push := gitPush("delete refs/heads/main")
		assert.False(t, cbp.AllowOperation(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "secret/a", GitPush: push}, nil, false).Allowed, name)
		if assert.NotNil(t, push.Decision, name) {
			assert.Equal(t, "deny", push.Decision.Decision, name)
		}
	}

	// One that can't be parsed is an error, not a policy left out.
	_, err := ps.CBP(ctx, nil, &Policy{Name: "late", Type: PolicyTypeGit, namespace: namespace.RootNamespace, Raw: "path {"})
	require.ErrorContains(t, err, `error parsing policy "late"`)

	// Beside root too, which stands alone among the policies that grant.
	cbp, err := ps.CBP(ctx, map[string][]string{namespace.RootNamespaceID: {"root", "push"}})
	require.NoError(t, err)
	assert.True(t, cbp.root)
}

// TestPolicyStore_UpdateOwnTypeStillWorks proves the uniqueness guard checks
// the *other* view only — overwriting a policy with itself must not trip it.
func TestPolicyStore_UpdateOwnTypeStillWorks(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	p := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`)
	p.Name = "gw-tools"
	require.NoError(t, ps.SetPolicy(ctx, p, nil))

	updated := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/call"] }
}
`)
	updated.Name = "gw-tools"
	require.NoError(t, ps.SetPolicy(ctx, updated, nil))

	got, err := ps.GetPolicy(ctx, "gw-tools", PolicyTypeMCP)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, []string{"tools/call"}, got.Paths[0].Permissions.MCP[0].AllowedMethods)
}

// TestPolicyStore_UnknownTypeErrors covers the delete path that previously
// reported success while deleting nothing.
func TestPolicyStore_UnknownTypeErrors(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	unknown := PolicyType(99)

	require.Error(t, ps.DeletePolicy(ctx, "whatever", unknown))

	_, err := ps.GetPolicy(ctx, "whatever", unknown)
	require.Error(t, err)

	_, err = ps.ListPolicies(ctx, unknown, false)
	require.Error(t, err)

	// Writing an unrouted type must fail rather than land in the CBP view,
	// which is what getBarrierView returning nil used to allow.
	stray := testParseMCPPolicy(t, `
path "mcp/gateway/*" {
  methods { allowed = ["tools/list"] }
}
`)
	stray.Name = "stray"
	stray.Type = unknown
	require.Error(t, ps.SetPolicy(ctx, stray, nil))
}

// TestPolicyStore_CacheKeySeparatesTypes proves two policies of different types
// cannot collide in the shared LRU.
func TestPolicyStore_CacheKeySeparatesTypes(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore

	keys := map[policyCacheKey]bool{}
	for _, policyType := range policyTypes {
		key := ps.cacheKey(namespace.RootNamespace, "same", policyType)
		assert.Equal(t, namespace.RootNamespace.UUID, key.nsUUID)
		keys[key] = true
	}
	assert.Len(t, keys, len(policyTypes))
}

// TestClearNamespaceResources_ClearsEveryPolicyType guards against MCP and git
// policies being orphaned in storage. The deletion job clears resources type by type and
// never wipes the namespace barrier prefix wholesale, so a policy type missing
// from that sweep survives its namespace forever.
func TestClearNamespaceResources_ClearsEveryPolicyType(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	ctx := testContext()

	target := &namespace.Namespace{Path: "sweep-test/"}
	require.NoError(t, core.namespaceStore.SetNamespace(ctx, target))
	nsCtx := namespace.ContextWithNamespace(context.Background(), target)

	for _, policyType := range policyTypes {
		p, err := parsePolicyForType(target, testGatewayBody(policyType, "mcp/gateway/*"), policyType)
		require.NoError(t, err)
		p.Name = "ns-" + policyType.String()
		require.NoError(t, ps.SetPolicy(nsCtx, p, nil))

		names, err := ps.ListPolicies(nsCtx, policyType, false)
		require.NoError(t, err)
		require.Contains(t, names, p.Name)
	}

	// Drive the production sweep, not a local reimplementation of it.
	require.NoError(t, core.namespaceStore.clearNamespaceResources(nsCtx, target))

	for _, policyType := range policyTypes {
		remaining, err := ps.ListPolicies(nsCtx, policyType, false)
		require.NoError(t, err)
		assert.Empty(t, remaining, "%s policies must not outlive their namespace", policyType)
	}
}

// testGatewayBody is a policy of the given type with one stanza on path.
func testGatewayBody(policyType PolicyType, path string) string {
	switch policyType {
	case PolicyTypeMCP:
		return testMCPBody(path, "x")
	case PolicyTypeGit:
		return "path \"" + path + "\" {\n  branch \"agent/*\" {\n    allowed = [\"create\"]\n  }\n}\n"
	}
	return `path "` + path + `" { capabilities = ["read"] }` + "\n"
}

// setRawPolicy parses body and writes it as an operator's write does.
func setRawPolicy(t *testing.T, ps *PolicyStore, name string, policyType PolicyType, body string) error {
	t.Helper()
	p, err := parsePolicyForType(namespace.RootNamespace, body, policyType)
	require.NoError(t, err)
	p.Name, p.Type = name, policyType
	return ps.SetPolicy(testContext(), p, nil)
}

// What the parser found comes back from the store, for a policy just written
// and for one read from storage.
func TestPolicyStore_CarriesRoleForm(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore

	for _, policyType := range policyTypes {
		written, stored := "written-"+policyType.String(), "stored-"+policyType.String()
		require.NoError(t, setRawPolicy(t, ps, written, policyType, testGatewayBody(policyType, "github/+/+/gateway*")))
		putRawPolicy(t, core, namespace.RootNamespace, stored, policyType, testGatewayBody(policyType, "github/role/+/gateway*"))

		for _, from := range []string{"cache", "storage"} {
			if from == "storage" {
				ps.tokenPoliciesLRU.Purge()
			}
			for name, form := range map[string]pathForm{written: pathFormUnclear, stored: pathFormRole} {
				got, err := ps.GetPolicy(testContext(), name, policyType)
				require.NoError(t, err)
				require.NotNil(t, got)
				assert.Equal(t, roleSpellingAlways, got.roleSpelling, name)
				require.Len(t, got.roleForm, 1, name)
				assert.Equal(t, form, got.roleForm[0].pattern.form, name)
				assert.Equal(t, form == pathFormUnclear, got.shortForm, name)
			}
		}
	}
}

// A write that holds the role form is refused as invalid input, whatever its
// shape and in every type. The answer names every path and condition to
// rewrite, and says that the URL is not deprecated. Nothing is written: a policy
// stored under the name stays, and keeps working.
func TestPolicyStore_RefusesRoleForm(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	const refusal = `policy "p" was not written: since v0.24.0 a policy can't hold the path <mount>/role/<role>/gateway/...; ` +
		"write <mount>/gateway/... instead. The URL /v1/<mount>/role/<role>/gateway/... is not deprecated."
	withCondition := func(policyType PolicyType, path, cond string) string {
		if policyType == PolicyTypeGit {
			return strings.Replace(testGatewayBody(policyType, path), "allow", "condition = \""+cond+"\"\n    allow", 1)
		}
		return strings.Replace(testGatewayBody(policyType, path), "{", "{\n  condition = \""+cond+"\"\n ", 1)
	}
	refused := func(t *testing.T, policyType PolicyType, body string, advice ...string) {
		t.Helper()
		err := setRawPolicy(t, ps, "p", policyType, strings.ReplaceAll(body, ` { capabilities = ["read"] }`, " {\n  capabilities = [\"read\"]\n}"))
		var coded *logical.CodedError
		require.ErrorAs(t, err, &coded)
		assert.Equal(t, http.StatusBadRequest, coded.Status)
		assert.Equal(t, strings.Join(append([]string{refusal}, advice...), "\n  "), err.Error())
	}

	for _, policyType := range policyTypes {
		t.Run(policyType.String(), func(t *testing.T) {
			for path, write := range map[string]string{
				"github/role/+/gateway*":                `"github/gateway*"`,
				"github/role/+/gateway/repos/*":         `"github/gateway/repos/*"`,
				"github/role/+/gateway":                 `"github/gateway"`,
				"+/role/+/gateway*":                     `"+/gateway*"`,
				"team-a/github/role/+/gateway/*":        `"team-a/github/gateway/*"`,
				"github/role/+/+/repos/*":               `"github/gateway/repos/*"`,
				"github/role*":                          `"github/gateway*"`,
				"github/role/*":                         `"github/gateway*"`,
				"github/role/+/gate*":                   `"github/gateway*"`,
				"github/role/release-bot/gateway/x":     `"github/gateway/x" in a policy only role release-bot carries, or with condition = "agent.role == 'release-bot'"`,
				"github/role/rel*":                      `"github/gateway*" in the policies of the roles named rel*, or with condition = "agent.role.startsWith('rel')"`,
				"github/role/+/gateway/role/x/gateway*": `"github/gateway/role/x/gateway*"`,
			} {
				refused(t, policyType, testGatewayBody(policyType, path), `path "`+path+`": write path `+write)
			}
			refused(t, policyType, withCondition(policyType, "github/*", "request.path.startsWith('github/role/intern/gateway/admin/')"),
				`path "github/*": its condition compares request.path with "github/role/intern/gateway/admin/": compare it with "github/gateway/admin/", and test the role with agent.role == 'intern'`)

			// Every one is named; what can't be read either way is not refused.
			refused(t, policyType, testGatewayBody(policyType, "github/role/+/gateway*")+testGatewayBody(policyType, "github/gateway/x/*")+
				testGatewayBody(policyType, "github/+/+/gateway/*")+testGatewayBody(policyType, "slack/role/a/gateway*"),
				`path "github/role/+/gateway*": write path "github/gateway*"`,
				`path "slack/role/a/gateway*": write path "slack/gateway*" in a policy only role a carries, or with condition = "agent.role == 'a'"`)

			got, err := ps.GetPolicy(testContext(), "p", policyType)
			require.NoError(t, err)
			assert.Nil(t, got, "nothing was written")

			// A policy an earlier version stored stays, and can be rewritten or
			// deleted.
			role := testGatewayBody(policyType, "github/role/+/gateway*")
			putRawPolicy(t, core, namespace.RootNamespace, "p", policyType, role)
			refused(t, policyType, testGatewayBody(policyType, "github/role/+/gateway/*"), `path "github/role/+/gateway/*": write path "github/gateway/*"`)
			got, err = ps.GetPolicy(testContext(), "p", policyType)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, role, got.Raw)
			assert.Equal(t, 1, got.DataVersion)
			assert.True(t, got.needsRolePath(), "still judged on the role path")
			require.NoError(t, setRawPolicy(t, ps, "p", policyType, testGatewayBody(policyType, "github/gateway*")))
			got, err = ps.GetPolicy(testContext(), "p", policyType)
			require.NoError(t, err)
			assert.False(t, got.needsRolePath())
			putRawPolicy(t, core, namespace.RootNamespace, "p", policyType, role)
			require.NoError(t, ps.DeletePolicy(testContext(), "p", policyType))

			// Not in the role form, and what each is judged on once written.
			for path, onRolePath := range map[string]bool{
				"github/gateway*": false, "github/gateway/role/x/*": false, "github/*": false, "*": false,
				"github/role/x/config*": false, "auth/jwt/role/*": true, "github/+/+/gateway/*": true, "github/r*": true,
			} {
				require.NoError(t, setRawPolicy(t, ps, "accepted", policyType, testGatewayBody(policyType, path)), path)
				for _, from := range []string{"cache", "storage"} {
					if from == "storage" {
						ps.tokenPoliciesLRU.Purge()
					}
					got, err := ps.GetPolicy(testContext(), "accepted", policyType)
					require.NoError(t, err)
					assert.Equal(t, onRolePath, got.needsRolePath(), "%s, from %s", path, from)
				}
			}
			require.NoError(t, ps.DeletePolicy(testContext(), "accepted", policyType))
		})
	}
}

// Loading a policy an earlier version stored in the role form logs it once, with
// what to write instead. A read from the cache logs nothing, nor does a policy
// written since.
func TestPolicyStore_LogsStoredRoleForm(t *testing.T) {
	core := createTestCore(t)
	ps := core.policyStore
	logs := &lockedBuffer{}
	ps.logger, _ = logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	child := &namespace.Namespace{Path: "team-a/"}
	require.NoError(t, core.namespaceStore.SetNamespace(testContext(), child))
	childCtx := namespace.ContextWithNamespace(context.Background(), child)

	read := func(name string) string {
		t.Helper()
		before := len(logs.String())
		got, err := ps.GetPolicy(childCtx, name, PolicyTypeCBP)
		require.NoError(t, err)
		require.NotNil(t, got)
		return logs.String()[before:]
	}
	putRawPolicy(t, core, child, "old", PolicyTypeCBP, testGatewayBody(PolicyTypeCBP, "github/role/+/gateway*")+testGatewayBody(PolicyTypeCBP, "slack/+/+/gateway*"))
	logged := read("old")
	assert.Equal(t, 1, strings.Count(logged, "stops working in v0.25.0"), logged)
	for _, want := range []string{"is not deprecated", "team-a/", "old", "cbp", "github/role/+/gateway*", "github/gateway*", "slack/+/+/gateway*"} {
		assert.Contains(t, logged, want)
	}
	assert.Empty(t, read("old"), "from the cache")
	ps.tokenPoliciesLRU.Purge()
	assert.Contains(t, read("old"), "stops working in v0.25.0", "loaded again")

	putRawPolicy(t, core, child, "short", PolicyTypeCBP, testGatewayBody(PolicyTypeCBP, "github/gateway*")+testGatewayBody(PolicyTypeCBP, "github/*"))
	assert.Empty(t, read("short"))

	p, err := ParseCBPPolicy(child, testGatewayBody(PolicyTypeCBP, "slack/+/+/gateway*"))
	require.NoError(t, err)
	p.Name, p.Type = "old", PolicyTypeCBP
	require.NoError(t, ps.SetPolicy(childCtx, p, nil))
	ps.tokenPoliciesLRU.Purge()
	assert.Empty(t, read("old"), "the write warned already")
}

// A policy this version writes is marked as written for short paths, and still
// is once read back from storage, with every MCP rule-set it brings. One stored
// by an earlier version is not, until it is written again.
func TestPolicyStore_MarksShortForm(t *testing.T) {
	ctx := testContext()
	for _, policyType := range policyTypes {
		t.Run(policyType.String(), func(t *testing.T) {
			core := createTestCore(t)
			ps := core.policyStore
			write := func(name, path string) {
				t.Helper()
				require.NoError(t, setRawPolicy(t, ps, name, policyType, testGatewayBody(policyType, path)))
			}
			check := func(name string, want bool) {
				t.Helper()
				for _, from := range []string{"cache", "storage"} {
					if from == "storage" {
						ps.tokenPoliciesLRU.Purge()
					}
					got, err := ps.GetPolicy(ctx, name, policyType)
					require.NoError(t, err)
					require.NotNil(t, got)
					assert.Equal(t, want, got.shortForm, "%s, from %s", name, from)
					for _, pc := range got.Paths {
						for _, m := range pc.Permissions.MCP {
							assert.Equal(t, want, m.shortForm, "%s, from %s", name, from)
						}
					}
				}
			}
			for _, path := range []string{"github/gateway*", "github/*"} {
				write("written", path)
				check("written", true)
			}
			putRawPolicy(t, core, namespace.RootNamespace, "stored", policyType, testGatewayBody(policyType, "github/*"))
			check("stored", false)
			write("stored", "github/*")
			check("stored", true)
		})
	}
}
