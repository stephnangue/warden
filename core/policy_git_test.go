package core

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

const testGitPath = "github/gateway/acme/app.git/git-receive-pack"

// gitPush is a push of the given updates ("create refs/heads/main") and options
// ("-o ci.skip", "-o ci.variable=A=1"). An option that starts with "?" is one its
// host would not recognise.
func gitPush(items ...string) *logical.GitPushDescriptor {
	push := &logical.GitPushDescriptor{}
	for _, item := range items {
		verb, rest, _ := strings.Cut(item, " ")
		if verb == "-o" {
			name, value, _ := strings.Cut(rest, "=")
			known := !strings.HasPrefix(name, "?")
			push.Options = append(push.Options, logical.GitPushOption{Name: strings.TrimPrefix(name, "?"), Value: value, Known: known})
			continue
		}
		push.Updates = append(push.Updates, logical.GitRefUpdate{Ref: rest, Action: logical.GitRefAction(verb)})
	}
	return push
}

// judgeGitPush puts push to the given git documents, named p0, p1 and so on.
func judgeGitPush(t testing.TB, push *logical.GitPushDescriptor, documents ...string) *logical.GitDecision {
	t.Helper()
	now := time.Now()
	scope := mustGitCBP(t, documents...).gitScopeFor(testGitPath, now)
	return decideGit(&scope, push, &logical.Request{}, testGitPath, nil, now, "")
}

// What a git policy answers to one update.
func TestGitEval_Update(t *testing.T) {
	const all = `["create", "update", "delete"]`
	const agents = `branch "agent/*" { allowed = ["create", "update"] }`
	for name, tc := range map[string]struct {
		rules, update  string
		ruleType, rule string
	}{
		"allowed":            {agents, "create refs/heads/agent/x", "allowed_ref", `branch "agent/*"`},
		"second action":      {agents, "update refs/heads/agent/x", "allowed_ref", `branch "agent/*"`},
		"action not listed":  {agents, "delete refs/heads/agent/x", "ref_not_allowed", ""},
		"unknown action":     {`ref "*" { allowed = ` + all + ` }`, "move refs/heads/agent/x", "ref_not_allowed", ""},
		"another ref":        {agents, "create refs/heads/main", "ref_not_allowed", ""},
		"the prefix alone":   {agents, "create refs/heads/agent/", "allowed_ref", `branch "agent/*"`},
		"short of prefix":    {agents, "create refs/heads/agent", "ref_not_allowed", ""},
		"case":               {agents, "create refs/heads/Agent/x", "ref_not_allowed", ""},
		"tag of that name":   {agents, "create refs/tags/agent/x", "ref_not_allowed", ""},
		"exact":              {`branch "main" { allowed = ["update"] }`, "update refs/heads/main", "allowed_ref", `branch "main"`},
		"exact, longer name": {`branch "main" { allowed = ["update"] }`, "update refs/heads/main2", "ref_not_allowed", ""},
		"tag":                {`tag "v*" { allowed = ["create"] }`, "create refs/tags/v1", "allowed_ref", `tag "v*"`},
		"tag made immutable": {`tag "v*" { allowed = ["create"] }`, "update refs/tags/v1", "ref_not_allowed", ""},
		"ref, long form":     {`ref "refs/heads/main" { allowed = ["update"] }`, "update refs/heads/main", "allowed_ref", `ref "refs/heads/main"`},
		"ref of no kind":     {`ref "refs/notes/*" { allowed = ["create"] }`, "create refs/notes/x", "allowed_ref", `ref "refs/notes/*"`},
		"every branch":       {`branch "*" { allowed = ["create"] }`, "create refs/notes/x", "ref_not_allowed", ""},
		"every ref":          {`ref "*" { allowed = ["create"] }`, "create refs/notes/x", "allowed_ref", `ref "*"`},

		"denied":                     {`branch "main" { denied = ` + all + ` }`, "update refs/heads/main", "denied_ref", `branch "main"`},
		"denied over a narrow allow": {"branch \"*\" {\ndenied = [\"update\"]\n}\nbranch \"main\" {\nallowed = [\"update\"]\n}", "update refs/heads/main", "denied_ref", `branch "*"`},
		"denied over a broad allow":  {"ref \"*\" {\nallowed = " + all + "\n}\nbranch \"main\" {\ndenied = [\"update\"]\n}", "update refs/heads/main", "denied_ref", `branch "main"`},
		"denied, with its case":      {`branch "Main" { denied = ` + all + ` }`, "update refs/heads/Main", "denied_ref", `branch "Main"`},
		"denied in another case":     {"ref \"*\" {\nallowed = " + all + "\n}\nbranch \"Main\" {\ndenied = [\"update\"]\n}", "update refs/heads/main", "allowed_ref", `ref "*"`},
		"another action denied":      {"ref \"*\" {\nallowed = " + all + "\n}\nbranch \"main\" {\ndenied = [\"delete\"]\n}", "update refs/heads/main", "allowed_ref", `ref "*"`},
		"both lists, allowed":        {"tag \"v*\" {\nallowed = [\"create\"]\ndenied = [\"delete\"]\n}", "create refs/tags/v1", "allowed_ref", `tag "v*"`},
		"both lists, denied":         {"tag \"v*\" {\nallowed = [\"create\"]\ndenied = [\"delete\"]\n}", "delete refs/tags/v1", "denied_ref", `tag "v*"`},
		"both lists, neither":        {"tag \"v*\" {\nallowed = [\"create\"]\ndenied = [\"delete\"]\n}", "update refs/tags/v1", "ref_not_allowed", ""},
		"a narrow rule narrows not":  {"branch \"agent/*\" {\nallowed = [\"create\"]\n}\nbranch \"agent/release-*\" {\nallowed = [\"update\"]\n}", "create refs/heads/agent/release-1", "allowed_ref", `branch "agent/*"`},
		"a broad rule allows too":    {"branch \"agent/*\" {\nallowed = [\"create\"]\n}\nbranch \"*\" {\nallowed = [\"update\"]\n}", "update refs/heads/agent/x", "allowed_ref", `branch "*"`},
		"no rule at all":             {"", "create refs/heads/x", "ref_not_allowed", ""},
		"options alone":              {"push_options {\nallowed = [\"*\"]\n}", "create refs/heads/x", "ref_not_allowed", ""},
	} {
		t.Run(name, func(t *testing.T) {
			d := judgeGitPush(t, gitPush(tc.update), testGitStanza(tc.rules))
			require.NotNil(t, d)
			decision := "deny"
			if tc.ruleType == "allowed_ref" {
				decision = "allow"
			}
			verb, ref, _ := strings.Cut(tc.update, " ")
			assert.Equal(t, &logical.GitDecision{
				Decision: decision, RuleType: tc.ruleType, PolicyName: "p0", MatchedRule: tc.rule,
				Ref: ref, Action: logical.GitRefAction(verb), Updates: d.Updates,
			}, d)
			require.Len(t, d.Updates, 1)
			perRef := logical.GitRefDecision{Decision: decision, RuleType: tc.ruleType, MatchedRule: tc.rule}
			if tc.rule != "" {
				perRef.PolicyName = "p0"
			}
			assert.Equal(t, perRef, d.Updates[0])
		})
	}
}

// A push is allowed whole or refused whole, by all the git policies in scope
// together, and the decision names the refusal that says the most.
func TestGitEval_Push(t *testing.T) {
	const (
		branches = "branch \"*\" {\nallowed = [\"create\", \"update\"]\n}"
		tags     = "tag \"*\" {\nallowed = [\"create\"]\n}"
		floor    = "path \"*\" {\nbranch \"main\" {\ndenied = [\"create\", \"update\", \"delete\"]\n}\npush_options {\ndenied = [\"merge_request.*\"]\n}\n}"
		anything = "path \"github/gateway/*\" {\nref \"*\" {\nallowed = [\"create\", \"update\", \"delete\"]\n}\npush_options {\nallowed = [\"*\"]\n}\n}"
	)
	answers := func(d *logical.GitDecision) (out []string) {
		for _, u := range d.Updates {
			out = append(out, strings.TrimSpace(u.RuleType+" "+u.PolicyName))
		}
		return out
	}
	for name, tc := range map[string]struct {
		documents []string
		push      []string
		want      logical.GitDecision
		updates   []string
	}{
		"nothing to judge": {
			[]string{testGitStanza(branches)}, nil,
			logical.GitDecision{Decision: "allow", RuleType: "no_update"}, nil,
		},
		"nothing to judge, only a deny in scope": {
			[]string{floor}, nil,
			logical.GitDecision{Decision: "allow", RuleType: "no_update"}, nil,
		},
		"two policies allow one each": {
			[]string{testGitStanza(branches), testGitStanza(tags)},
			[]string{"create refs/heads/x", "create refs/tags/v1"},
			logical.GitDecision{Decision: "allow", RuleType: "allowed_ref", PolicyName: "p0", MatchedRule: `branch "*"`, Ref: "refs/heads/x", Action: "create"},
			[]string{"allowed_ref p0", "allowed_ref p1"},
		},
		"one refused refuses all": {
			[]string{testGitStanza(branches), testGitStanza(tags)},
			[]string{"create refs/heads/x", "delete refs/tags/v1", "create refs/tags/v2"},
			logical.GitDecision{Decision: "deny", RuleType: "ref_not_allowed", PolicyName: "p0", Ref: "refs/tags/v1", Action: "delete"},
			[]string{"allowed_ref p0", "ref_not_allowed", "allowed_ref p1"},
		},
		"a deny is named before a missing allow": {
			[]string{floor, anything, testGitStanza(tags)},
			[]string{"create refs/heads/x", "update refs/heads/main"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_ref", PolicyName: "p0", MatchedRule: `branch "main"`, Ref: "refs/heads/main", Action: "update"},
			[]string{"ref_not_allowed", "denied_ref p0"},
		},
		"of two alike, the first": {
			[]string{testGitStanza(tags)},
			[]string{"create refs/heads/x", "create refs/heads/y"},
			logical.GitDecision{Decision: "deny", RuleType: "ref_not_allowed", PolicyName: "p0", Ref: "refs/heads/x", Action: "create"},
			[]string{"ref_not_allowed", "ref_not_allowed"},
		},
		"a floor under a policy that allows everything": {
			[]string{anything, floor},
			[]string{"create refs/heads/x", "delete refs/heads/main"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_ref", PolicyName: "p1", MatchedRule: `branch "main"`, Ref: "refs/heads/main", Action: "delete"},
			[]string{"allowed_ref p0", "denied_ref p1"},
		},
		"a floor alone allows nothing, and names no policy": {
			[]string{floor},
			[]string{"create refs/heads/x"},
			logical.GitDecision{Decision: "deny", RuleType: "ref_not_allowed", Ref: "refs/heads/x", Action: "create"},
			[]string{"ref_not_allowed"},
		},
		"a broader allow adds nothing": {
			[]string{anything, testGitStanza(tags)},
			[]string{"create refs/heads/x"},
			logical.GitDecision{Decision: "deny", RuleType: "ref_not_allowed", PolicyName: "p1", Ref: "refs/heads/x", Action: "create"},
			[]string{"ref_not_allowed"},
		},

		"an allowed option": {
			[]string{anything, floor},
			[]string{"create refs/heads/x", "-o ci.skip"},
			logical.GitDecision{Decision: "allow", RuleType: "allowed_ref", PolicyName: "p0", MatchedRule: `ref "*"`, Ref: "refs/heads/x", Action: "create"},
			[]string{"allowed_ref p0"},
		},
		"an option denied by a broader path": {
			[]string{anything, floor},
			[]string{"create refs/heads/x", "-o ci.skip", "-o merge_request.target=main"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_push_option", PolicyName: "p1", MatchedRule: "merge_request.*", PushOption: "merge_request.target"},
			[]string{"allowed_ref p0"},
		},
		"an option no rule allows": {
			[]string{testGitStanza(branches)},
			[]string{"create refs/heads/x", "-o ci.variable=TOKEN=s3cret"},
			logical.GitDecision{Decision: "deny", RuleType: "push_option_not_allowed", PolicyName: "p0", PushOption: "ci.variable"},
			[]string{"allowed_ref p0"},
		},
		"an option its host doesn't know": {
			[]string{anything},
			[]string{"create refs/heads/x", "-o ?mr.new"},
			logical.GitDecision{Decision: "deny", RuleType: "push_option_unknown", PushOption: "mr.new"},
			[]string{"allowed_ref p0"},
		},
		"an option on a push that moves nothing": {
			[]string{testGitStanza(branches)},
			[]string{"-o ci.skip"},
			logical.GitDecision{Decision: "deny", RuleType: "push_option_not_allowed", PolicyName: "p0", PushOption: "ci.skip"}, nil,
		},
		"a ref before an option": {
			[]string{floor},
			[]string{"-o merge_request.create", "delete refs/heads/main"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_ref", PolicyName: "p0", MatchedRule: `branch "main"`, Ref: "refs/heads/main", Action: "delete",
				RefusedOption: logical.GitOptionRefusal{Name: "merge_request.create", RuleType: "denied_push_option"}},
			[]string{"denied_ref p0"},
		},
		"a denied option before a missing allow": {
			[]string{floor},
			[]string{"create refs/heads/x", "-o merge_request.create"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_push_option", PolicyName: "p0", MatchedRule: "merge_request.*", PushOption: "merge_request.create"},
			[]string{"ref_not_allowed"},
		},
		"of several options, the one denied": {
			[]string{floor},
			[]string{"-o ci.skip", "-o merge_request.create", "-o ci.input"},
			logical.GitDecision{Decision: "deny", RuleType: "denied_push_option", PolicyName: "p0", MatchedRule: "merge_request.*", PushOption: "merge_request.create"}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := judgeGitPush(t, gitPush(tc.push...), tc.documents...)
			require.NotNil(t, d)
			assert.Equal(t, tc.updates, answers(d))
			d.Updates = nil
			if tc.want.PushOption != "" { // the option that decided is the one refused
				tc.want.RefusedOption = logical.GitOptionRefusal{Name: tc.want.PushOption, RuleType: tc.want.RuleType}
			}
			assert.Equal(t, tc.want, *d)
		})
	}

	// A push that no git policy covers is refused, the one with no update too. The
	// answer names no policy and no ref, since none decided, and is the same for
	// each update.
	const elsewhere = "path \"gitlab/gateway/*\" {\nref \"*\" {\nallowed = [\"create\"]\n}\npush_options {\nallowed = [\"*\"]\n}\n}"
	for _, documents := range [][]string{nil, {elsewhere}} {
		for updates, push := range []*logical.GitPushDescriptor{gitPush(), gitPush("create refs/heads/x", "-o ci.skip"), gitPush("create refs/heads/x", "create refs/tags/v1")} {
			d := judgeGitPush(t, push, documents...)
			require.Len(t, d.Updates, updates)
			for _, u := range d.Updates {
				assert.Equal(t, logical.GitRefDecision{Decision: "deny", RuleType: "no_git_policy"}, u)
			}
			d.Updates = nil
			assert.Equal(t, &logical.GitDecision{Decision: "deny", RuleType: "no_git_policy"}, d)
		}
	}

	// One that could not be read is refused whatever the policies.
	unread := &logical.GitPushDescriptor{ParseErr: &logical.GitPushParseError{Kind: logical.GitPushParseKindMalformed, Msg: "x"}}
	for _, documents := range [][]string{nil, {anything}} {
		assert.Equal(t, &logical.GitDecision{Decision: "deny", RuleType: "malformed_push"}, judgeGitPush(t, unread, documents...))
	}

	// Nothing a client wrote reaches the record with a control character in it.
	d := judgeGitPush(t, gitPush("create refs/heads/x", "-o ?a\nb"), anything)
	assert.Equal(t, "ab", d.PushOption)
	d = judgeGitPush(t, gitPush("create refs/heads/x\x1b[2J"), floor)
	assert.Equal(t, "refs/heads/x[2J", d.Ref)
	d = judgeGitPush(t, gitPush("create refs/heads/agent/0\x1b[2J"), gitCondRules("ref.short == 'x'"))
	assert.Equal(t, map[string]string{"ref.short": "agent/0[2J"}, d.Condition.Inputs)
	// Nor anything a policy says.
	cbp := mustGitCBP(t, testGitStanza("push_options {\ndenied = [\"a\\u001bb*\"]\n}"))
	cbp.gitPolicies[0].Name = "p\x1b0"
	scope := cbp.gitScopeFor(testGitPath, time.Now())
	d = decideGit(&scope, gitPush("-o a\x1bbc"), &logical.Request{}, testGitPath, nil, time.Now(), "")
	assert.Equal(t, []string{"denied_push_option", "ab*", "p0", "abc"}, []string{d.RuleType, d.MatchedRule, d.PolicyName, d.PushOption})
}

// A pattern with no "=" is on the name of an option, whatever its value; one
// with it is on the value of the option it names.
func TestMatchPushOption(t *testing.T) {
	for _, tc := range []struct {
		pattern, option string
		want            bool
	}{
		{"ci.skip", "ci.skip", true},
		{"ci.skip", "ci.skip=1", true},
		{"ci.skip", "ci.skipped", false},
		{"ci.skip", "CI.skip", false},
		{"ci.*", "ci.variable=A=1", true},
		{"ci.*", "merge_request.create", false},
		{"*", "anything=x", true},
		{"merge_request.target=main", "merge_request.target=main", true},
		{"merge_request.target=main", "merge_request.target=main2", false},
		{"merge_request.target=main", "merge_request.target", false},
		{"merge_request.target=agent/*", "merge_request.target=agent/x", true},
		{"merge_request.target=agent/*", "merge_request.target=main", false},
		{"merge_request.target=*", "merge_request.title=x", false},
		{"ci.variable=A=*", "ci.variable=A=1", true},
		{"ci.variable=A=*", "ci.variable=B=1", false},
	} {
		o := gitPush("-o " + tc.option).Options[0]
		want := ""
		if tc.want {
			want = tc.pattern
		}
		assert.Equal(t, want, matchPushOption(&o, []string{"other", tc.pattern}), "%s against %s", tc.option, tc.pattern)
	}
}

// BenchmarkGitDecide is what a push costs in policy: finding its stanzas, then
// judging each update against ten patterns.
func BenchmarkGitDecide(b *testing.B) {
	stanza := func(condition string) string {
		var sb strings.Builder
		for i := range 9 {
			fmt.Fprintf(&sb, "branch \"release-%d/*\" {\ndenied = [\"create\", \"update\", \"delete\"]\n}\n", i)
		}
		fmt.Fprintf(&sb, "branch \"agent/*\" {\nallowed = [\"create\"]\n%s\n}\n", condition)
		return testGitStanza(sb.String())
	}
	for _, bc := range []struct{ name, condition string }{
		{"no condition", ""},
		{"condition on the ref", `condition = "ref.short.startsWith('agent/' + agent.principal + '/')"`},
		{"condition on every ref", `condition = "push.refs.all(r, r.startsWith('refs/heads/'))"`},
		{"condition on both", `condition = "!(ref.new in push.refs)"`},
	} {
		cbp := mustGitCBP(b, stanza(bc.condition))
		for _, updates := range []int{1, 300, 10_000} {
			items := make([]string, updates)
			for i := range items {
				items[i] = fmt.Sprintf("create refs/heads/agent/bot/%d", i)
			}
			push, te, now := gitPush(items...), &logical.TokenEntry{PrincipalID: "bot"}, time.Now()
			b.Run(fmt.Sprintf("%s/%d", bc.name, updates), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					scope := cbp.gitScopeFor(testGitPath, now)
					decideGit(&scope, push, &logical.Request{}, testGitPath, te, now, "")
				}
			})
		}
	}
}

// The text a client reads for each refusal.
func TestGitDenyDescription(t *testing.T) {
	for want, d := range map[string]logical.GitDecision{
		"creation of branch agent/x is not allowed":                                      {RuleType: "ref_not_allowed", Ref: "refs/heads/agent/x", Action: logical.GitRefActionCreate},
		"deletion of tag v1 is not allowed":                                              {RuleType: "denied_ref", Ref: "refs/tags/v1", Action: logical.GitRefActionDelete},
		"update of ref refs/notes/x is not allowed: a condition on it does not hold":     {RuleType: "condition", Ref: "refs/notes/x", Action: logical.GitRefActionUpdate},
		"update of branch main is not allowed: a condition on it could not be evaluated": {RuleType: "condition_error", Ref: "refs/heads/main", Action: logical.GitRefActionUpdate},
		"push option ci.skip is not allowed":                                             {RuleType: "denied_push_option", PushOption: "ci.skip"},
		"push option ci.input is not allowed":                                            {RuleType: "push_option_not_allowed", PushOption: "ci.input"},
		"push option x is not one this host is known to take":                            {RuleType: "push_option_unknown", PushOption: "x"},
		"no git policy covers this path":                                                 {RuleType: "no_git_policy"},
		"the push is not one that git sends":                                             {RuleType: logical.GitPushParseKindMalformed},
		"the push has too many refs: push fewer at once":                                 {RuleType: logical.GitPushParseKindTooLarge},
		"a push can't have a Content-Encoding other than gzip":                           {RuleType: logical.GitPushParseKindEncoded},
		"the push is not allowed":                                                        {RuleType: "another"},
	} {
		err := &ErrGitPolicyDenied{Decision: &d}
		assert.Equal(t, want, err.GitDenyDescription())
		assert.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
		assert.Equal(t, sdklogical.ErrPermissionDenied.Error(), err.Error())
	}
}

// Each update has the reason it would be refused for if pushed alone, and none when
// it would not be. A push option comes with each of them.
func TestGitRefDenyDescription(t *testing.T) {
	err := &ErrGitPolicyDenied{Decision: &logical.GitDecision{Decision: "deny", Updates: []logical.GitRefDecision{
		{Decision: "allow", RuleType: "allowed_ref"}, {Decision: "deny", RuleType: "denied_ref"}, {Decision: "deny", RuleType: "condition"},
	}}}
	main := &logical.GitRefUpdate{Ref: "refs/heads/main", Action: logical.GitRefActionDelete}
	for i, want := range []string{
		"", "deletion of branch main is not allowed", "deletion of branch main is not allowed: a condition on it does not hold",
		"", // not judged
	} {
		assert.Equal(t, want, err.GitRefDenyDescription(i, main))
	}
	for ruleType, want := range map[string]string{
		"denied_push_option":  "push option ci.skip is not allowed",
		"push_option_unknown": "push option ci.skip is not one this host is known to take",
	} {
		err.Decision.RefusedOption = logical.GitOptionRefusal{Name: "ci.skip", RuleType: ruleType}
		assert.Equal(t, want, err.GitRefDenyDescription(0, main))
		assert.Equal(t, "deletion of branch main is not allowed", err.GitRefDenyDescription(1, main))
	}
	uncovered := &ErrGitPolicyDenied{Decision: &logical.GitDecision{Decision: "deny", RuleType: "no_git_policy",
		Updates: []logical.GitRefDecision{{Decision: "deny", RuleType: "no_git_policy"}}}}
	assert.Equal(t, "no git policy covers this path", uncovered.GitRefDenyDescription(0, main))
}

// What the capability policies decide comes first, and the git policies are asked
// about a push it allows alone.
func TestAllowOperation_GitPush(t *testing.T) {
	const grant = "path \"github/gateway/*\" {\n capabilities = [\"create\"]\n}"
	policies := func(t testing.TB, documents ...string) []*Policy {
		t.Helper()
		access, err := ParseCBPPolicy(namespace.RootNamespace, grant)
		require.NoError(t, err)
		access.Name = "access"
		all := []*Policy{access}
		for i, doc := range documents {
			p, err := ParseGitPolicy(namespace.RootNamespace, doc)
			require.NoError(t, err)
			p.Name = fmt.Sprintf("p%d", i)
			all = append(all, p)
		}
		return all
	}
	type answer struct {
		*CBPResults
		GitDecision *logical.GitDecision
	}
	ask := func(t *testing.T, all []*Policy, path string, push *logical.GitPushDescriptor, capCheckOnly bool) answer {
		t.Helper()
		cbp, err := NewCBP(testContext(), all)
		require.NoError(t, err)
		res := cbp.AllowOperation(testContext(), &logical.Request{Operation: logical.CreateOperation, Path: path, GitPush: push}, nil, capCheckOnly)
		if push == nil {
			return answer{res, nil}
		}
		return answer{res, push.Decision}
	}
	agents := testGitStanza(`branch "agent/*" { allowed = ["create"] }`)

	res := ask(t, policies(t, agents), testGitPath, gitPush("create refs/heads/agent/x"), false)
	assert.True(t, res.Allowed)
	assert.NotEmpty(t, res.GrantingPolicies)
	assert.Equal(t, "p0", res.GitDecision.PolicyName)

	res = ask(t, policies(t, agents), testGitPath, gitPush("create refs/heads/x"), false)
	assert.False(t, res.Allowed)
	assert.Empty(t, res.GrantingPolicies)
	assert.Equal(t, "ref_not_allowed", res.GitDecision.RuleType)

	res = ask(t, policies(t, agents), testGitPath, nil, false)
	assert.True(t, res.Allowed, "not a push")
	res = ask(t, policies(t, agents), "github/gateway/other/app.git/git-receive-pack", gitPush("create refs/heads/x"), false)
	assert.False(t, res.Allowed, "no git policy covers it")
	assert.Empty(t, res.GrantingPolicies)
	assert.Equal(t, "no_git_policy", res.GitDecision.RuleType)
	res = ask(t, policies(t), testGitPath, nil, false)
	assert.True(t, res.Allowed, "not a push, with no git policy at all")
	res = ask(t, policies(t, agents), "gitlab/gateway/acme/app.git/git-receive-pack", gitPush("create refs/heads/x"), false)
	assert.False(t, res.Allowed, "no grant")
	assert.Nil(t, res.GitDecision)
	res = ask(t, policies(t, agents), testGitPath, gitPush("create refs/heads/x"), true)
	assert.Nil(t, res.GitDecision, "a capability check judges no push")

	// One that could not be read is refused with no git policy at all, but root
	// answers to none of this.
	unread := &logical.GitPushDescriptor{ParseErr: &logical.GitPushParseError{Kind: logical.GitPushParseKindMalformed}}
	res = ask(t, policies(t), testGitPath, unread, false)
	assert.False(t, res.Allowed)
	assert.Equal(t, "malformed_push", res.GitDecision.RuleType)
	for _, push := range []*logical.GitPushDescriptor{unread, gitPush("create refs/heads/x")} {
		res = ask(t, []*Policy{{Name: "root"}}, testGitPath, push, false)
		assert.True(t, res.Allowed)
	}

	// Conditions in a namespace read the path without it, and the time.
	ns := &namespace.Namespace{ID: "team", Path: "team-a/"}
	access, err := ParseCBPPolicy(ns, grant)
	require.NoError(t, err)
	git, err := ParseGitPolicy(ns, testGitStanza("branch \"*\" {\nallowed = [\"create\"]\ncondition = \"request.path == '"+testGitPath+"' && now > timestamp('2020-01-01T00:00:00Z')\"\n}"))
	require.NoError(t, err)
	ctx := namespace.ContextWithNamespace(context.Background(), ns)
	cbp, err := NewCBP(ctx, []*Policy{access, git})
	require.NoError(t, err)
	assert.True(t, cbp.AllowOperation(ctx, &logical.Request{Operation: logical.CreateOperation, Path: testGitPath, GitPush: gitPush("create refs/heads/x")}, nil, false).Allowed)
}

func BenchmarkAllowOperation_GitPush(b *testing.B) {
	access, err := ParseCBPPolicy(namespace.RootNamespace, "path \"github/gateway/*\" {\n capabilities = [\"create\"]\n}")
	require.NoError(b, err)
	git, err := ParseGitPolicy(namespace.RootNamespace, testGitStanza(`branch "agent/*" { allowed = ["create"] }`))
	require.NoError(b, err)
	for _, bc := range []struct {
		name     string
		policies []*Policy
		push     *logical.GitPushDescriptor
	}{
		{"not a push, no git policy", []*Policy{access}, nil},
		{"not a push", []*Policy{access, git}, nil},
		{"one update", []*Policy{access, git}, gitPush("create refs/heads/agent/x")},
	} {
		b.Run(bc.name, func(b *testing.B) {
			cbp, err := NewCBP(testContext(), bc.policies)
			require.NoError(b, err)
			ctx, req := testContext(), &logical.Request{Operation: logical.CreateOperation, Path: testGitPath, GitPush: bc.push}
			b.ReportAllocs()
			for b.Loop() {
				if !cbp.AllowOperation(ctx, req, nil, false).Allowed {
					b.Fatal("refused")
				}
			}
		})
	}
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
