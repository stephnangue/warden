package core

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// msgraphCookbook is the policy cookbook the msgraph docs and skill publish. Each
// recipe must pass the same parse — HCL, CEL type check and cost estimate — that
// `warden policy write` runs, so the published policies cannot drift into ones
// an operator cannot write.
var msgraphCookbook = map[string]string{
	"read-only own data": `
path "msgraph/role/+/gateway/v1.0/me" {
  capabilities = ["read"]
  condition    = "user.present == true"
}

path "msgraph/role/+/gateway/v1.0/me/*" {
  capabilities = ["read"]
  condition    = "user.present == true"
}
`,
	"page size and projection": `
path "msgraph/role/+/gateway/v1.0/me/messages" {
  capabilities = ["read"]
  condition    = <<-CEL
    user.present &&
    '$select' in request.data && size(request.data['$select']) > 0 &&
    (!('$top' in request.data) || int(request.data['$top']) <= 25)
  CEL
}
`,
	"internal recipients only": `
path "msgraph/role/+/gateway/v1.0/me/sendMail" {
  capabilities = ["create"]
  condition    = <<-CEL
    user.present &&
    has(request.data.message) &&
    request.data.message.toRecipients.all(r, r.emailAddress.address.endsWith('@contoso.com')) &&
    (!has(request.data.message.ccRecipients) ||
      request.data.message.ccRecipients.all(r, r.emailAddress.address.endsWith('@contoso.com'))) &&
    (!has(request.data.message.bccRecipients) ||
      request.data.message.bccRecipients.all(r, r.emailAddress.address.endsWith('@contoso.com'))) &&
    size(request.data.message.toRecipients)
      + (has(request.data.message.ccRecipients) ? size(request.data.message.ccRecipients) : 0)
      + (has(request.data.message.bccRecipients) ? size(request.data.message.bccRecipients) : 0) <= 10
  CEL
}
`,
	"internal-only meetings": `
path "msgraph/role/+/gateway/v1.0/me/events" {
  capabilities = ["read", "create"]
  condition    = <<-CEL
    request.operation == 'read' || (
      user.present &&
      has(request.data.subject) &&
      (!has(request.data.attendees) ||
        request.data.attendees.all(a, a.emailAddress.address.endsWith('@contoso.com'))) &&
      !request.data.?isOnlineMeeting.orValue(false)
    )
  CEL
}

path "msgraph/role/+/gateway/v1.0/me/events/+" {
  capabilities = ["read", "patch"]
  condition    = <<-CEL
    request.operation == 'read' || (
      user.present &&
      (!has(request.data.attendees) ||
        request.data.attendees.all(a, a.emailAddress.address.endsWith('@contoso.com'))) &&
      !request.data.?isOnlineMeeting.orValue(false)
    )
  CEL
}
`,
	"teams one channel": `
path "msgraph/role/+/gateway/v1.0/teams/team-1/channels/channel-1/messages" {
  capabilities = ["read", "create"]
  condition    = <<-CEL
    request.operation == 'read' || (
      user.present &&
      has(request.data.body) &&
      request.data.body.contentType == 'text' &&
      size(request.data.body.content) <= 2000 &&
      !has(request.data.mentions) &&
      now.getDayOfWeek('Europe/Paris') in [1, 2, 3, 4, 5] &&
      now.getHours('Europe/Paris') >= 8 &&
      now.getHours('Europe/Paris') < 19
    )
  CEL
}

path "msgraph/role/+/gateway/v1.0/me/chats*" {
  capabilities = ["read"]
  condition    = "user.present == true"
}
`,
	"sharepoint one site": `
path "msgraph/role/+/gateway/v1.0/sites/site-1/*" {
  capabilities = ["read"]
  condition    = "user.present && user.metadata.department == 'Finance'"
}
`,
	"deletes from a dedicated role": `
path "msgraph/role/mail-janitor/gateway/v1.0/me/messages/+" {
  capabilities = ["read", "delete"]
  condition    = "request.operation == 'read' || (user.present && cidrContains('10.0.0.0/8', request.client_ip))"
}
`,
	"off beta and other users": `
path "msgraph/role/+/gateway/beta/*" {
  capabilities = ["deny"]
}

path "msgraph/role/+/gateway/v1.0/users/*" {
  capabilities = ["deny"]
}
`,
	"app-only reads, user-gated writes": `
path "msgraph/role/+/gateway/v1.0/groups/+/calendar/events*" {
  capabilities = ["read", "create"]
  condition    = "request.operation == 'read' || (user.present && user.metadata.client_app == 'app-1')"
}
`,
	"intune devices": `
path "msgraph/role/+/gateway/v1.0/deviceManagement/managedDevices*" {
  capabilities = ["read"]
  condition    = "user.present == true"
}

path "msgraph/role/+/gateway/v1.0/deviceManagement/managedDevices/+/syncDevice" {
  capabilities = ["create"]
  condition    = "user.present == true"
}

path "msgraph/role/intune-admin/gateway/v1.0/deviceManagement/managedDevices/+/retire" {
  capabilities = ["create"]
  condition    = <<-CEL
    user.present &&
    cidrContains('10.0.0.0/8', request.client_ip) &&
    now.getDayOfWeek('Europe/Paris') in [1, 2, 3, 4, 5]
  CEL
}

path "msgraph/role/+/gateway/beta/deviceManagement/deviceCompliancePolicies*" {
  capabilities = ["read"]
  condition    = "user.present == true"
}
`,
}

func TestMSGraphCookbookPoliciesCompile(t *testing.T) {
	for name, rules := range msgraphCookbook {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCBPPolicy(namespace.RootNamespace, rules)
			require.NoError(t, err)
		})
	}
}

// The rule the cookbook warns about: iterating an orValue() result has no size
// bound, so the cost estimate refuses it at write time. If this ever compiles,
// the cookbook's has()-guarded form is no longer needed and the warning is stale.
func TestMSGraphCookbook_IteratingOrValueIsRefused(t *testing.T) {
	_, err := ParseCBPPolicy(namespace.RootNamespace, `
path "msgraph/role/+/gateway/v1.0/me/sendMail" {
  capabilities = ["create"]
  condition    = "request.data.message.?ccRecipients.orValue([]).all(r, r.emailAddress.address.endsWith('@contoso.com'))"
}
`)
	require.Error(t, err)
}

// gitlabCookbook is the GraphQL allowlist the gitlab docs and skill publish:
// a role may send listed documents, verbatim, with variables of a given value
// or shape.
var gitlabCookbook = map[string]string{
	"one document, one project": gitlabOneDocument,
	"a variable of a given shape": `
path "gitlab/role/+/gateway/api/graphql" {
  capabilities = ["create"]
  condition    = <<-CEL
    request.data.query in [
      'query($path: ID!, $sha: String!) { project(fullPath: $path) { pipelines(sha: $sha) { nodes { status } } } }'
    ] &&
    request.data.variables.path in ['team/project'] &&
    request.data.variables.sha.matches('^[0-9a-f]{40}$') &&
    !has(request.data.operationName)
  CEL
}
`,
}

const gitlabOneDocument = `
path "gitlab/role/+/gateway/api/graphql" {
  capabilities = ["create"]
  condition    = <<-CEL
    request.data.query in [
      'query($path: ID!) { project(fullPath: $path) { id name } }'
    ] &&
    request.data.variables.path in ['team/project'] &&
    !has(request.data.operationName)
  CEL
}
`

func TestGitLabCookbookPoliciesCompile(t *testing.T) {
	for name, rules := range gitlabCookbook {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCBPPolicy(namespace.RootNamespace, rules)
			require.NoError(t, err)
		})
	}
}

// The allowlist matches the document byte for byte, and a request without one
// of the fields it reads is refused.
func TestGitLabCookbook_OneDocument(t *testing.T) {
	ctx := testContext()
	cbp, err := NewCBP(ctx, []*Policy{testParsePolicy(t, gitlabOneDocument)})
	require.NoError(t, err)

	const doc = "query($path: ID!) { project(fullPath: $path) { id name } }"
	vars := map[string]any{"path": "team/project"}
	for _, tc := range []struct {
		name  string
		data  map[string]any
		allow bool
	}{
		{"the listed document", map[string]any{"query": doc, "variables": vars}, true},
		{"another project", map[string]any{"query": doc, "variables": map[string]any{"path": "team/other"}}, false},
		{"the document with a trailing newline", map[string]any{"query": doc + "\n", "variables": vars}, false},
		{"another document", map[string]any{"query": "query($path: ID!) { project(fullPath: $path) { id } }", "variables": vars}, false},
		{"an operation name", map[string]any{"query": doc, "variables": vars, "operationName": "Q"}, false},
		{"no variables", map[string]any{"query": doc}, false},
		{"no query", map[string]any{"variables": vars}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := cbp.AllowOperation(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "gitlab/role/reviewer/gateway/api/graphql",
				Data:      tc.data,
			}, nil, false)
			assert.Equal(t, tc.allow, res.Allowed)
		})
	}
}

// gwsCookbook is the policy the Google Workspace guide publishes: read mail, add
// events with people of the company only, and upload files, for a user who named
// this agent.
const gwsCookbook = `
path "gws/role/+/gateway/gmail.googleapis.com/gmail/v1/users/me/messages*" {
  capabilities = ["read"]
  condition    = "user.present && user.metadata.authorized_agent == agent.principal"
}

path "gws/role/+/gateway/www.googleapis.com/calendar/v3/calendars/primary/events" {
  capabilities = ["create"]
  condition    = <<-CEL
    user.present &&
    user.metadata.authorized_agent == agent.principal &&
    (!has(request.data.attendees) ||
      request.data.attendees.all(a, a.email.endsWith('@example.com')))
  CEL
}

path "gws/role/+/gateway/www.googleapis.com/upload/drive/v3/files" {
  capabilities = ["create", "update"]
  condition    = "user.present && user.metadata.authorized_agent == agent.principal"
}
`

func TestGWSCookbook(t *testing.T) {
	ctx := testContext()
	cbp, err := NewCBP(ctx, []*Policy{testParsePolicy(t, gwsCookbook)})
	require.NoError(t, err)

	const (
		mail   = "gmail.googleapis.com/gmail/v1/users/me/messages"
		events = "www.googleapis.com/calendar/v3/calendars/primary/events"
		upload = "www.googleapis.com/upload/drive/v3/files"
	)
	attendees := func(emails ...string) map[string]any {
		list := make([]any, len(emails))
		for i, e := range emails {
			list[i] = map[string]any{"email": e}
		}
		return map[string]any{"attendees": list}
	}
	user := func(agent string) *logical.UserPrincipal {
		return &logical.UserPrincipal{TokenEntry: &logical.TokenEntry{
			PrincipalID: "alice",
			Metadata:    map[string]string{"authorized_agent": agent},
		}}
	}
	for _, tc := range []struct {
		name  string
		op    logical.Operation
		path  string
		data  map[string]any
		user  *logical.UserPrincipal
		allow bool
	}{
		{"list mail", logical.ReadOperation, mail, nil, user("assistant"), true},
		{"read one mail", logical.ReadOperation, mail + "/18c1", nil, user("assistant"), true},
		{"send mail", logical.CreateOperation, mail + "/send", nil, user("assistant"), false},
		{"a user who named another agent", logical.ReadOperation, mail, nil, user("other"), false},
		{"no user", logical.ReadOperation, mail, nil, nil, false},
		{"event alone", logical.CreateOperation, events, map[string]any{"summary": "Sync"}, user("assistant"), true},
		{"event inside the company", logical.CreateOperation, events, attendees("bob@example.com"), user("assistant"), true},
		{"event with one outsider", logical.CreateOperation, events, attendees("bob@example.com", "eve@example.org"), user("assistant"), false},
		{"attendee with no address", logical.CreateOperation, events, map[string]any{"attendees": []any{map[string]any{"id": "1"}}}, user("assistant"), false},
		{"open an upload", logical.CreateOperation, upload, nil, user("assistant"), true},
		{"send a chunk", logical.UpdateOperation, upload, nil, user("assistant"), true},
		{"list the upload path", logical.ReadOperation, upload, nil, user("assistant"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := cbp.AllowOperation(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "gws/role/workspace-agent/gateway/" + tc.path,
				Data:      tc.data,
				User:      tc.user,
			}, &logical.TokenEntry{PrincipalID: "assistant"}, false)
			assert.Equal(t, tc.allow, res.Allowed)
		})
	}
}

// gitCookbook is the policies the Git guide publishes for a role that pushes. A
// git policy answers for git push alone, so the capability policy beside it is
// what keeps the role from moving a ref through the host's API: it grants the API
// for reading, and a write only where the request names the branch.
const (
	gitCookbookGitHub = `
path "github/gateway/acme/widgets.git/info/refs"        { capabilities = ["read"] }
path "github/gateway/acme/widgets.git/git-upload-pack"  { capabilities = ["create"] }
path "github/gateway/acme/widgets.git/git-receive-pack" { capabilities = ["create"] }
path "github/gateway/repos/acme/widgets/*"              { capabilities = ["read", "list"] }
`
	gitCookbookGitLab = `
path "gitlab/gateway/team/app.git/info/refs"        { capabilities = ["read"] }
path "gitlab/gateway/team/app.git/git-upload-pack"  { capabilities = ["create"] }
path "gitlab/gateway/team/app.git/git-receive-pack" { capabilities = ["create"] }
path "gitlab/gateway/api/v4/projects/42/*"          { capabilities = ["read", "list"] }
`
	gitCookbookGitHubWrites = `
path "github/gateway/repos/acme/widgets/git/refs" {
  capabilities = ["create"]
  condition    = "request.data.ref.startsWith('refs/heads/agent/')"
}

path "github/gateway/repos/acme/widgets/git/refs/heads/agent/*" {
  capabilities = ["patch", "delete"]
}

path "github/gateway/repos/acme/widgets/contents/*" {
  capabilities = ["read", "update", "delete"]
  condition    = "request.operation == 'read' || request.data.branch.startsWith('agent/')"
}
`
	gitCookbookGitLabWrites = `
path "gitlab/gateway/api/v4/projects/42/repository/branches" {
  capabilities = ["read", "create"]
  condition    = "request.operation == 'read' || request.data.branch.startsWith('agent/')"
}

path "gitlab/gateway/api/v4/projects/42/repository/commits" {
  capabilities = ["read", "create"]
  condition    = "request.operation == 'read' || request.data.branch.startsWith('agent/')"
}

path "gitlab/gateway/api/v4/projects/42/repository/files/*" {
  capabilities = ["read", "create", "update", "delete"]
  condition    = "request.operation == 'read' || request.data.branch.startsWith('agent/')"
}
`
	// It writes issues and pull requests, which move no branch.
	gitCookbookForgejo = `
path "forgejo/gateway/api/v1/user"                        { capabilities = ["read"] }
path "forgejo/gateway/api/v1/repos/acme/widgets"          { capabilities = ["read"] }
path "forgejo/gateway/api/v1/repos/acme/widgets/*"        { capabilities = ["read"] }
path "forgejo/gateway/api/v1/repos/acme/widgets/issues"   { capabilities = ["read", "create"] }
path "forgejo/gateway/api/v1/repos/acme/widgets/issues/*" { capabilities = ["read", "create", "patch"] }
path "forgejo/gateway/api/v1/repos/acme/widgets/pulls"    { capabilities = ["read", "create"] }
path "forgejo/gateway/acme/widgets.git/info/refs"         { capabilities = ["read"] }
path "forgejo/gateway/acme/widgets.git/git-upload-pack"   { capabilities = ["create"] }
path "forgejo/gateway/acme/widgets.git/git-receive-pack"  { capabilities = ["create"] }
`
	// Forgejo writes a file to new_branch if the request has one, and otherwise to
	// branch. Policy does not see the body of a DELETE, so a file is not deleted
	// this way.
	gitCookbookForgejoWrites = `
path "forgejo/gateway/api/v1/repos/acme/widgets/branches" {
  capabilities = ["read", "create"]
  condition    = "request.operation == 'read' || request.data.new_branch_name.startsWith('agent/')"
}

path "forgejo/gateway/api/v1/repos/acme/widgets/branches/agent/*" {
  capabilities = ["read", "delete"]
}

path "forgejo/gateway/api/v1/repos/acme/widgets/contents" {
  capabilities = ["read", "create"]
  condition    = "request.operation == 'read' || (has(request.data.new_branch) ? request.data.new_branch : request.data.branch).startsWith('agent/')"
}

path "forgejo/gateway/api/v1/repos/acme/widgets/contents/*" {
  capabilities = ["read", "create", "update"]
  condition    = "request.operation == 'read' || (has(request.data.new_branch) ? request.data.new_branch : request.data.branch).startsWith('agent/')"
}
`
)

// apiRefWrites are the requests that move a ref through each host's API.
var apiRefWrites = map[string][]string{
	gitCookbookGitHub: {
		"create github/gateway/repos/acme/widgets/git/refs",
		"patch github/gateway/repos/acme/widgets/git/refs/heads/main",
		"delete github/gateway/repos/acme/widgets/git/refs/heads/main",
		"update github/gateway/repos/acme/widgets/contents/README.md",
		"delete github/gateway/repos/acme/widgets/contents/README.md",
		"create github/gateway/repos/acme/widgets/merges",
		"update github/gateway/repos/acme/widgets/pulls/7/merge",
		"update github/gateway/repos/acme/widgets/pulls/7/update-branch",
		"create github/gateway/repos/acme/widgets/merge-upstream",
		"create github/gateway/repos/acme/widgets/releases",
		"patch github/gateway/repos/acme/widgets/releases/1",
		"create github/gateway/repos/acme/widgets/branches/main/rename",
		"create github/gateway/repos/acme/widgets/actions/workflows/1/dispatches",
		"create github/gateway/graphql",
	},
	gitCookbookGitLab: {
		"create gitlab/gateway/api/v4/projects/42/repository/branches",
		"delete gitlab/gateway/api/v4/projects/42/repository/branches/main",
		"delete gitlab/gateway/api/v4/projects/42/repository/merged_branches",
		"create gitlab/gateway/api/v4/projects/42/repository/tags",
		"delete gitlab/gateway/api/v4/projects/42/repository/tags/v1",
		"create gitlab/gateway/api/v4/projects/42/repository/commits",
		"create gitlab/gateway/api/v4/projects/42/repository/commits/abc/cherry_pick",
		"create gitlab/gateway/api/v4/projects/42/repository/commits/abc/revert",
		"create gitlab/gateway/api/v4/projects/42/repository/files/README.md",
		"update gitlab/gateway/api/v4/projects/42/repository/files/README.md",
		"delete gitlab/gateway/api/v4/projects/42/repository/files/README.md",
		"update gitlab/gateway/api/v4/projects/42/repository/submodules/lib",
		"update gitlab/gateway/api/v4/projects/42/merge_requests/7/merge",
		"update gitlab/gateway/api/v4/projects/42/merge_requests/7/rebase",
		"create gitlab/gateway/api/v4/projects/42/releases",
		"create gitlab/gateway/api/graphql",
	},
	gitCookbookForgejo: {
		"create forgejo/gateway/api/v1/repos/acme/widgets/branches",
		"patch forgejo/gateway/api/v1/repos/acme/widgets/branches/main",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/branches/main",
		"create forgejo/gateway/api/v1/repos/acme/widgets/tags",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/tags/v1",
		"create forgejo/gateway/api/v1/repos/acme/widgets/contents",
		"create forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md",
		"update forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md",
		"create forgejo/gateway/api/v1/repos/acme/widgets/diffpatch",
		"create forgejo/gateway/api/v1/repos/acme/widgets/pulls/7/merge",
		"create forgejo/gateway/api/v1/repos/acme/widgets/pulls/7/update",
		"create forgejo/gateway/api/v1/repos/acme/widgets/releases",
		"patch forgejo/gateway/api/v1/repos/acme/widgets/releases/1",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/releases/1",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/releases/tags/v1",
		"create forgejo/gateway/api/v1/repos/acme/widgets/sync_fork",
		"create forgejo/gateway/api/v1/repos/acme/widgets/sync_fork/main",
		"create forgejo/gateway/api/v1/repos/acme/widgets/mirror-sync",
		"create forgejo/gateway/api/v1/repos/acme/widgets/git/notes/abc",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/git/notes/abc",
		"create forgejo/gateway/api/v1/repos/acme/widgets/actions/workflows/ci.yml/dispatches",
	},
}

func TestGitCookbook_API(t *testing.T) {
	ctx := testContext()
	allows := func(t *testing.T, rules, request string, data map[string]any) bool {
		t.Helper()
		cbp, err := NewCBP(ctx, []*Policy{testParsePolicy(t, rules)})
		require.NoError(t, err)
		op, path, _ := strings.Cut(request, " ")
		return cbp.AllowOperation(ctx, &logical.Request{Operation: logical.Operation(op), Path: path, Data: data}, nil, false).Allowed
	}

	// The role reads the API and uses git, and no API request moves a ref.
	for rules, writes := range apiRefWrites {
		for _, request := range writes {
			assert.False(t, allows(t, rules, request, map[string]any{"branch": "agent/x"}), request)
		}
	}
	for request, rules := range map[string]string{
		"read github/gateway/acme/widgets.git/info/refs":            gitCookbookGitHub,
		"create github/gateway/acme/widgets.git/git-upload-pack":    gitCookbookGitHub,
		"read github/gateway/repos/acme/widgets/pulls/7":            gitCookbookGitHub,
		"read gitlab/gateway/team/app.git/info/refs":                gitCookbookGitLab,
		"create gitlab/gateway/team/app.git/git-upload-pack":        gitCookbookGitLab,
		"read gitlab/gateway/api/v4/projects/42/merge_requests/7":   gitCookbookGitLab,
		"read github/gateway/repos/acme/widgets/contents/README":    gitCookbookGitHub + gitCookbookGitHubWrites,
		"read gitlab/gateway/api/v4/projects/42/repository/files/a": gitCookbookGitLab + gitCookbookGitLabWrites,

		"read forgejo/gateway/acme/widgets.git/info/refs":                    gitCookbookForgejo,
		"create forgejo/gateway/acme/widgets.git/git-upload-pack":            gitCookbookForgejo,
		"read forgejo/gateway/api/v1/repos/acme/widgets/pulls/7":             gitCookbookForgejo,
		"create forgejo/gateway/api/v1/repos/acme/widgets/pulls":             gitCookbookForgejo,
		"create forgejo/gateway/api/v1/repos/acme/widgets/issues/7/comments": gitCookbookForgejo,
		"read forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md":  gitCookbookForgejo + gitCookbookForgejoWrites,
		"delete forgejo/gateway/api/v1/repos/acme/widgets/branches/agent/x":  gitCookbookForgejo + gitCookbookForgejoWrites,
	} {
		assert.True(t, allows(t, rules, request, nil), request)
	}

	// With the stanzas for writes, a request that names a branch under agent/ is
	// allowed. One that names another, or none, is not: the host would take the
	// default branch.
	for _, tc := range []struct{ rules, request, field, prefix string }{
		{gitCookbookGitHub + gitCookbookGitHubWrites, "create github/gateway/repos/acme/widgets/git/refs", "ref", "refs/heads/"},
		{gitCookbookGitHub + gitCookbookGitHubWrites, "update github/gateway/repos/acme/widgets/contents/README.md", "branch", ""},
		{gitCookbookGitHub + gitCookbookGitHubWrites, "delete github/gateway/repos/acme/widgets/contents/README.md", "branch", ""},
		{gitCookbookGitLab + gitCookbookGitLabWrites, "create gitlab/gateway/api/v4/projects/42/repository/branches", "branch", ""},
		{gitCookbookGitLab + gitCookbookGitLabWrites, "create gitlab/gateway/api/v4/projects/42/repository/commits", "branch", ""},
		{gitCookbookGitLab + gitCookbookGitLabWrites, "create gitlab/gateway/api/v4/projects/42/repository/files/a", "branch", ""},
		{gitCookbookGitLab + gitCookbookGitLabWrites, "update gitlab/gateway/api/v4/projects/42/repository/files/a", "branch", ""},
		{gitCookbookGitLab + gitCookbookGitLabWrites, "delete gitlab/gateway/api/v4/projects/42/repository/files/a", "branch", ""},
		{gitCookbookForgejo + gitCookbookForgejoWrites, "create forgejo/gateway/api/v1/repos/acme/widgets/branches", "new_branch_name", ""},
		{gitCookbookForgejo + gitCookbookForgejoWrites, "create forgejo/gateway/api/v1/repos/acme/widgets/contents", "branch", ""},
		{gitCookbookForgejo + gitCookbookForgejoWrites, "create forgejo/gateway/api/v1/repos/acme/widgets/contents/a", "branch", ""},
		{gitCookbookForgejo + gitCookbookForgejoWrites, "update forgejo/gateway/api/v1/repos/acme/widgets/contents/a", "new_branch", ""},
	} {
		assert.True(t, allows(t, tc.rules, tc.request, map[string]any{tc.field: tc.prefix + "agent/x"}), tc.request)
		for _, value := range []any{"main", tc.prefix + "main", "", 1, []any{"agent/x"}} {
			assert.False(t, allows(t, tc.rules, tc.request, map[string]any{tc.field: value}), "%s: %v", tc.request, value)
		}
		assert.False(t, allows(t, tc.rules, tc.request, nil), tc.request)
	}
	for request, want := range map[string]bool{
		"patch github/gateway/repos/acme/widgets/git/refs/heads/agent/x":  true,
		"delete github/gateway/repos/acme/widgets/git/refs/heads/agent/x": true,
		"patch github/gateway/repos/acme/widgets/git/refs/heads/main":     false,
		"delete github/gateway/repos/acme/widgets/git/refs/tags/v1":       false,
		"update github/gateway/repos/acme/widgets/pulls/7/merge":          false,
	} {
		assert.Equal(t, want, allows(t, gitCookbookGitHub+gitCookbookGitHubWrites, request, nil), request)
	}

	// Forgejo: the branch written to is the one judged, whatever the other field says.
	const update = "update forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md"
	for _, tc := range []struct {
		branch, newBranch any
		want              bool
	}{
		{"main", "agent/x", true},
		{"agent/x", "main", false},
		{"agent/x", "", false}, // Forgejo would write to agent/x: refused all the same
		{"agent/x", nil, false},
	} {
		data := map[string]any{"branch": tc.branch, "new_branch": tc.newBranch}
		assert.Equal(t, tc.want, allows(t, gitCookbookForgejo+gitCookbookForgejoWrites, update, data), "%v", data)
	}
	for _, request := range []string{
		"delete forgejo/gateway/api/v1/repos/acme/widgets/contents/README.md",
		"delete forgejo/gateway/api/v1/repos/acme/widgets/branches/main",
		"patch forgejo/gateway/api/v1/repos/acme/widgets/branches/agent/x",
		"create forgejo/gateway/api/v1/repos/acme/widgets/pulls/7/merge",
	} {
		assert.False(t, allows(t, gitCookbookForgejo+gitCookbookForgejoWrites, request, nil), request)
	}
}

// The git policies the guide publishes, each with pushes it takes and refuses.
func TestGitCookbook_Push(t *testing.T) {
	const github, gitlab = "github/gateway/acme/widgets.git/git-receive-pack", "gitlab/gateway/team/app.git/git-receive-pack"
	const forgejo = "forgejo/gateway/acme/widgets.git/git-receive-pack"
	const agents = `
path "github/gateway/acme/*" {
  branch "agent/*" {
    allowed = ["create", "update"]
  }
}
`
	const floor = `
path "github/gateway/*" {
  branch "*"         { denied = ["delete"] }
  branch "main"      { denied = ["update"] }
  branch "release/*" { denied = ["create", "update"] }
  tag    "*"         { denied = ["update", "delete"] }
}
`
	const everything = `
path "github/gateway/*" {
  ref "*" { allowed = ["create", "update", "delete"] }
  push_options { allowed = ["*"] }
}
`
	const ownPrefix = `
path "gitlab/gateway/team/*" {
  branch "agent/*" {
    allowed   = ["create", "update", "delete"]
    condition = "ref.short.startsWith('agent/' + agent.principal + '/')"
  }
  push_options {
    allowed = ["merge_request.create", "merge_request.title", "merge_request.draft"]
  }
}
`
	const releases = `
path "github/gateway/acme/widgets.git/*" {
  tag "v*" {
    allowed = ["create"]
  }
}
`
	// A push to refs/for/<branch> opens a pull request on that branch, or updates
	// the one with the same topic. One to refs/pull/<n>/head moves a pull request
	// that exists.
	const forgejoDev = `
path "forgejo/gateway/acme/widgets.git/*" {
  branch "agent/*" {
    allowed = ["create", "update"]
  }
  ref "refs/for/main" {
    allowed = ["create"]
  }
  ref "refs/for/main/*" {
    allowed = ["create"]
  }
  push_options {
    allowed = ["topic", "title", "description"]
  }
}
`
	const forgejoFloor = `
path "forgejo/gateway/*" {
  ref "refs/pull/*" {
    denied = ["create", "update", "delete"]
  }
  push_options {
    denied = ["repo.*", "force-push"]
  }
}
`
	const forgejoEverything = `
path "forgejo/gateway/*" {
  ref "*" { allowed = ["create", "update", "delete"] }
  push_options { allowed = ["*"] }
}
`
	for name, tc := range map[string]struct {
		path          string
		policies      []string
		takes, others []string // a push of one update or option each
	}{
		"agents push their branches": {github, []string{agents},
			[]string{"create refs/heads/agent/x", "update refs/heads/agent/x"},
			[]string{"delete refs/heads/agent/x", "update refs/heads/main", "create refs/tags/v1", "-o ci.skip"}},
		"a floor under every other policy": {github, []string{floor, everything},
			[]string{"create refs/heads/x", "update refs/heads/x", "create refs/tags/v1", "-o ci.skip"},
			[]string{"delete refs/heads/x", "update refs/heads/main", "create refs/heads/release/1", "update refs/tags/v1", "delete refs/tags/v1"}},
		"the floor alone allows nothing": {github, []string{floor}, nil, []string{"create refs/heads/x"}},
		"releases": {github, []string{releases},
			[]string{"create refs/tags/v1"},
			[]string{"update refs/tags/v1", "delete refs/tags/v1", "create refs/tags/x", "create refs/heads/v1"}},
		"each agent its own prefix": {gitlab, []string{ownPrefix},
			[]string{"create refs/heads/agent/bot/x", "delete refs/heads/agent/bot/x", "-o merge_request.create"},
			[]string{"create refs/heads/agent/other/x", "create refs/heads/agent/bot", "-o merge_request.merge_when_pipeline_succeeds", "-o ci.skip"}},
		"everything": {github, []string{everything},
			[]string{"create refs/heads/x", "delete refs/heads/main", "update refs/tags/v1", "create refs/notes/x", "-o anything=1"},
			[]string{"-o ?unknown"}},
		"agents open pull requests by pushing": {forgejo, []string{forgejoFloor, forgejoDev},
			[]string{"create refs/heads/agent/x", "update refs/heads/agent/x", "create refs/for/main", "create refs/for/main/topic", "-o topic=x", "-o title=T"},
			[]string{"update refs/heads/main", "delete refs/heads/agent/x", "create refs/for/release", "create refs/for/main2", "create refs/tags/v1",
				"update refs/pull/7/head", "create refs/heads/for/main", "-o force-push=false", "-o repo.private=false", "-o ?unknown"}},
		"the Forgejo floor under every other policy": {forgejo, []string{forgejoFloor, forgejoEverything},
			[]string{"update refs/heads/main", "create refs/for/main", "-o topic=x"},
			[]string{"create refs/pull/7/head", "update refs/pull/7/head", "delete refs/pull/7/head", "-o force-push=false", "-o repo.template=true"}},
	} {
		t.Run(name, func(t *testing.T) {
			cbp, now := mustGitCBP(t, tc.policies...), time.Now()
			decision := func(item string) string {
				scope := cbp.gitScopeFor(tc.path, now)
				return decideGit(&scope, gitPush(item), &logical.Request{}, tc.path, &logical.TokenEntry{PrincipalID: "bot"}, now, "").Decision
			}
			for _, item := range tc.takes {
				assert.Equal(t, "allow", decision(item), item)
			}
			for _, item := range tc.others {
				assert.Equal(t, "deny", decision(item), item)
			}
		})
	}
}
