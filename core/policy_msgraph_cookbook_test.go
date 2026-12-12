package core

import (
	"testing"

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
