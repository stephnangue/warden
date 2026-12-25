package gitlab

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlockQuickActions_Config(t *testing.T) {
	assert.Equal(t, false, Spec.OnConfigRead(map[string]any{})[stateBlockQuickActions], "off by default")

	state, err := Spec.OnConfigWrite(&framework.FieldData{
		Raw:    map[string]any{stateBlockQuickActions: true},
		Schema: Spec.ExtraConfigFields,
	}, map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, true, Spec.OnConfigRead(state)[stateBlockQuickActions])

	assert.True(t, blockQuickActions(Spec.OnInitialize(map[string]any{stateBlockQuickActions: true}, map[string]any{})), "kept across a restart")

	assert.Error(t, Spec.ValidateExtraConfig(map[string]any{"gitlab_address": "https://gitlab.example.com", stateBlockQuickActions: "maybe"}))
}

// TestHasQuickActionLine: a line GitLab may run as a quick action, and text that
// only looks like one. GitLab's own pattern for the end of a command is
// (?:\s*\n|$), after an optional space and arguments.
func TestHasQuickActionLine(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"alone", "/merge", true},
		{"with an argument", "/assign @alice", true},
		{"with an underscore", "/assign_reviewer @alice", true},
		{"after text", "LGTM\n/merge", true},
		{"before text", "/merge\nLGTM", true},
		{"a tab after the name", "/merge\t\nLGTM", true},
		{"a form feed after the name", "/merge\f\nLGTM", true},
		{"CRLF", "ok\r\n/merge\r\n", true},
		{"a CR before", "\r/merge", true},
		{"a CR inside", "/mer\rge", true},
		{"indented", "  /approve", true},
		{"in a code block", "```\n/merge\n```", true},
		{"upper case", "/MERGE", true},
		{"a Kelvin sign for a k", "/loc\u212a", true},
		{"a name GitLab doesn't have yet", "/frobnicate now", true},

		{"plain", "Looks good to me.", false},
		{"empty", "", false},
		{"a slash inside a line", "see /usr/local/bin or https://example.com/a", false},
		{"a path", "/usr/local/bin/foo: not found", false},
		{"a path of one segment", "/tmp: no space left", false},
		{"a file", "/etc/hosts", false},
		{"a comment", "// merge", false},
		{"a slash alone", "/\n/ merge", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hasQuickActionLine(tc.text))
		})
	}
	text := "A long review.\n\nSee /usr/local/bin/foo: not found\n/usr/local/bin/foo: not found\n"
	assert.Zero(t, testing.AllocsPerRun(100, func() { hasQuickActionLine(text) }))
}

// TestRefuseRequest_QuickActions: on a mount that blocks them, a write that
// carries a quick action is refused, wherever core read the field from.
func TestRefuseRequest_QuickActions(t *testing.T) {
	const (
		notes = "projects/1/merge_requests/7/notes"
		mr    = "projects/1/merge_requests/7"
	)
	refuse := func(method, api string, data, state map[string]any) int {
		r := httptest.NewRequest(method, "/v1/gitlab/role/r/gateway/api/v4/"+api, strings.NewReader("x"))
		r.Header.Set("Content-Type", "application/json")
		status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r, Data: data}, "https://gitlab.example.com", state)
		assert.Equal(t, status != 0, err != nil)
		return status
	}
	on := map[string]any{stateBlockQuickActions: true, statePreserveEscapedPath: true}
	tfState := map[string]any{"resources": []any{map[string]any{"instances": []any{
		map[string]any{"attributes": map[string]any{"description": "/healthz returns ok"}},
	}}}}

	for _, tc := range []struct {
		name, method, api string
		data              map[string]any
		status            int
	}{
		{"note", "POST", notes, map[string]any{"body": "LGTM\n/merge"}, 400},
		{"note, edited", "PUT", notes + "/3", map[string]any{"body": "/merge"}, 400},
		{"description", "PUT", mr, map[string]any{"description": "Summary\n/assign @alice"}, 400},
		{"commit comment", "POST", "projects/1/repository/commits/abc/comments", map[string]any{"note": "/approve"}, 400},
		{"nested in JSON", "POST", notes, map[string]any{"note": map[string]any{"body": "/close"}}, 400},
		{"nested in a list", "POST", notes, map[string]any{"notes": []any{map[string]any{"body": "/close"}}}, 400},
		{"nested under the field", "POST", notes, map[string]any{"body": map[string]any{"text": "/close"}}, 400},
		{"nested in a form", "POST", notes, map[string]any{"note[body]": "/close"}, 400},
		{"repeated in a form", "POST", notes, map[string]any{"body[]": []string{"ok", "/close"}}, 400},
		{"no quick action", "POST", notes, map[string]any{"body": "Looks good to me."}, 0},
		{"another field", "POST", "projects/1/labels", map[string]any{"name": "/ops"}, 0},
		{"a title", "PUT", mr, map[string]any{"title": "/merge"}, 0},
		{"a file's content", "POST", "projects/1/repository/files/run.sh", map[string]any{"content": "/merge"}, 0},
		{"GET", "GET", notes, map[string]any{"body": "/merge"}, 0},

		{"a Terraform state", "POST", "projects/1/terraform/state/prod", tfState, 0},
		{"a Terraform state, project by its path", "POST", "projects/team%2Fproject/terraform/state/prod", tfState, 0},
		{"an npm package", "PUT", "projects/1/packages/npm/@team%2Fname", map[string]any{"description": "/name does this"}, 0},
		{"a project path that ends in packages", "POST", "projects/team%2Fpackages/issues", map[string]any{"description": "/close"}, 400},
		{"a project path that ends in terraform", "POST", "projects/team%2Fterraform/issues", map[string]any{"description": "/close"}, 400},
		{"packages further on", "POST", "projects/1/issues/packages/terraform", map[string]any{"body": "/close"}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.status, refuse(tc.method, tc.api, tc.data, on))
			assert.Equal(t, 0, refuse(tc.method, tc.api, tc.data, nil), "off by default")
		})
	}

	t.Run("allocates nothing when off", func(t *testing.T) {
		req := &logical.Request{HTTPRequest: httptest.NewRequest("POST", "/v1/gitlab/role/r/gateway/api/v4/"+notes, nil), Data: map[string]any{"body": "/merge"}}
		assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = Spec.RefuseRequest(req, "", nil) }))
	})
}

// TestRefuseRequest_QuickActionsUnreadBody: a body Warden can't read is refused
// where GitLab reads a note or a description, and passes elsewhere.
func TestRefuseRequest_QuickActionsUnreadBody(t *testing.T) {
	on := map[string]any{stateBlockQuickActions: true, statePreserveEscapedPath: true}
	const (
		form  = "application/x-www-form-urlencoded"
		plain = "text/plain"
		bytes = "application/octet-stream"
	)
	for _, tc := range []struct {
		name, method, api, contentType, encoding, body string
		status                                         int
	}{
		{"JSON", "POST", "projects/1/issues/2/notes", "application/json", "", "x", 0},
		{"form", "POST", "projects/1/issues/2/notes", form, "", "x", 0},
		{"multipart, read by CheckForm", "POST", "projects/1/issues/2/notes", "multipart/form-data; boundary=b", "", "x", 0},
		{"no body", "POST", "projects/1/issues/2/notes", "", "", "", 0},
		{"text", "POST", "projects/1/issues/2/notes", plain, "", "x", 415},
		{"no Content-Type", "PUT", "projects/1/merge_requests/2", "", "", "x", 415},
		{"encoded", "POST", "projects/1/issues/2/notes", "application/json", "gzip", "x", 415},

		{"a project by its path", "PUT", "projects/team%2Fproject/merge_requests/2", plain, "", "x", 415},
		{"a format", "POST", "projects/1/issues.json", plain, "", "x", 415},
		{"an epic", "POST", "groups/7/epics/2/notes", plain, "", "x", 415},
		{"a commit", "POST", "projects/1/repository/commits/abc/comments", plain, "", "x", 415},
		{"a work item", "POST", "projects/1/-/work_items", plain, "", "x", 415},

		{"a package", "PUT", "projects/1/packages/generic/notes/1.0/comments", bytes, "", "x", 0},
		{"a Terraform state named notes", "POST", "projects/1/terraform/state/notes", bytes, "", "x", 0},
		{"a repository file", "POST", "projects/1/repository/files/notes", plain, "", "x", 0},
		{"a project named issues", "PUT", "projects/issues", plain, "", "x", 0},
		{"a project path that ends like the route", "POST", "projects/team%2Fissues/variables", plain, "", "x", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/v1/gitlab/role/r/gateway/api/v4/"+tc.api, strings.NewReader(tc.body))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			status, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, "https://gitlab.example.com", on)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
}

// TestCheckForm_QuickActions: the same fields in a multipart form.
func TestCheckForm_QuickActions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		part   httpproxy.FormPart
		status int
	}{
		{"note", httpproxy.FormPart{Name: "body", Content: []byte("ok\r\n/merge")}, 400},
		{"nested", httpproxy.FormPart{Name: "note[body]", Content: []byte("/merge")}, 400},
		{"UTF-8, named", httpproxy.FormPart{Name: "body", ContentType: "text/plain; charset=UTF-8", Content: []byte("/merge")}, 400},
		{"another charset", httpproxy.FormPart{Name: "body", ContentType: "text/plain; charset=utf-16le", Content: []byte("/\x00m\x00")}, 415},
		{"no quick action", httpproxy.FormPart{Name: "body", ContentType: "text/plain", Content: []byte("ok")}, 0},
		{"another field", httpproxy.FormPart{Name: "name", Content: []byte("/merge")}, 0},
		{"a file", httpproxy.FormPart{Name: "body", FileName: "run.sh", IsFile: true, Content: []byte("/merge")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{"POST", "PUT"} {
				req := &logical.Request{HTTPRequest: httptest.NewRequest(method, "/v1/gitlab/role/r/gateway/api/v4/projects/1/issues/2/notes", nil)}
				form := &httpproxy.Form{Parts: []httpproxy.FormPart{{Name: "internal", Content: []byte("true")}, tc.part}}
				status, err := Spec.CheckForm(req, form, map[string]any{stateBlockQuickActions: true})
				assert.Equal(t, tc.status, status, method)
				assert.Equal(t, tc.status != 0, err != nil, method)
				status, err = Spec.CheckForm(req, form, nil)
				assert.Equal(t, 0, status, "off by default")
				assert.NoError(t, err)
			}
		})
	}
}

// TestCheckForm_QuickActionsStoredContent: a PyPI upload is a form with the
// package's description as a text part, which GitLab only stores.
func TestCheckForm_QuickActionsStoredContent(t *testing.T) {
	on := map[string]any{stateBlockQuickActions: true, statePreserveEscapedPath: true}
	for _, tc := range []struct {
		name, api, field string
		status           int
	}{
		{"a PyPI package", "projects/1/packages/pypi", "description", 0},
		{"a PyPI package, project by its path", "projects/team%2Fproject/packages/pypi", "description", 0},
		{"a project path that ends in packages", "projects/team%2Fpackages/issues", "description", 400},
		{"a _method field", "projects/1/packages/pypi", "_method", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &logical.Request{HTTPRequest: httptest.NewRequest("POST", "/v1/gitlab/role/r/gateway/api/v4/"+tc.api, nil)}
			form := &httpproxy.Form{Parts: []httpproxy.FormPart{{Name: tc.field, Content: []byte("/healthz returns ok")}}}
			status, err := Spec.CheckForm(req, form, on)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.status != 0, err != nil)
		})
	}
}
