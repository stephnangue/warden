package forgejo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jsonType   = "application/json"
	formType   = "application/x-www-form-urlencoded"
	uploadType = "multipart/form-data; boundary=b"
)

// newRequest is a gateway request as the provider gets it: core has read a JSON
// body into Data.
func newRequest(t testing.TB, method, target, contentType, body string) *logical.Request {
	t.Helper()
	r := httptest.NewRequest(method, "/v1/forgejo/role/r/gateway"+target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	req := &logical.Request{HTTPRequest: r}
	if body != "" && method != "DELETE" && method != "GET" && logical.IsJSONMediaType(logical.BodyMediaType(contentType)) {
		require.NoError(t, json.Unmarshal([]byte(body), &req.Data))
	}
	return req
}

func refusal(req *logical.Request) (int, string) {
	status, err := Spec.RefuseRequest(req, forgejoURL, nil)
	if err == nil {
		return status, ""
	}
	return status, err.Error()
}

// The mount serves the REST API and the three Git requests, each at one
// spelling of its path.
func TestRefuseRequest_Path(t *testing.T) {
	const (
		upload  = "application/x-git-upload-pack-request"
		receive = "application/x-git-receive-pack-request"
	)
	for _, tc := range []struct {
		method, target, contentType string
		status                      int
		err                         error
	}{
		{"GET", "/api/v1/user", "", 0, nil},
		{"HEAD", "/api/v1/repos/acme/widgets", "", 0, nil},
		{"GET", "/api/v1/repos/acme/widgets/raw/x.git/info/refs", "", 0, nil},
		{"GET", "/api/v1/", "", 400, errSlash},
		{"GET", "/api/v1/user/", "", 400, errSlash},
		{"GET", "/api/v1//user", "", 400, errSlash},
		{"GET", "/api/v1/repos//acme/widgets", "", 400, errSlash},
		{"GET", "/api/v1/repos/acme/widgets/contents/a%2F%2Fb", "", 400, errSlash},

		{"GET", "/acme/widgets.git/info/refs?service=git-upload-pack", "", 0, nil},
		{"GET", "/acme/widgets.git/info/refs?service=git-receive-pack", "", 0, nil},
		{"GET", "/acme/widgets.wiki.git/info/refs?service=git-upload-pack", "", 0, nil},
		{"POST", "/acme/widgets.git/git-upload-pack", upload, 0, nil},
		{"POST", "/acme/widgets.git/git-receive-pack", receive, 0, nil},

		{"GET", "/acme/widgets.git/info/refs", "", 400, errGitQuery},
		{"GET", "/acme/widgets.git/info/refs?service=git-upload-archive", "", 400, errGitQuery},
		{"GET", "/acme/widgets.git/info/refs?service=git-upload-pack&x=1", "", 400, errGitQuery},
		{"GET", "/acme/widgets.git/info/refs?service=git-upload-pack&token=x", "", 400, errCredential},
		{"HEAD", "/acme/widgets.git/info/refs?service=git-upload-pack", "", 405, errGitMethod},
		{"POST", "/acme/widgets.git/info/refs?service=git-upload-pack", "", 405, errGitMethod},
		{"GET", "/acme/widgets.git/git-upload-pack", "", 405, errGitMethod},
		{"PUT", "/acme/widgets.git/git-upload-pack", upload, 405, errGitMethod},
		{"POST", "/acme/widgets.git/git-upload-pack?x=1", upload, 400, errGitQuery},
		{"POST", "/acme/widgets.git/git-receive-pack?x=1", receive, 400, errGitQuery},

		{"GET", "/acme/widgets/info/refs?service=git-upload-pack", "", 400, errGitPath},
		{"POST", "/acme/widgets/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/widgets.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/acme/team/widgets.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/acme//widgets.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "//acme/widgets.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "//widgets.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/acme/.git/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/acme/widgets.GIT/git-upload-pack", upload, 400, errGitPath},
		{"POST", "/acme/widgets.git/git-upload-pack/", upload, 400, errSlash},
		{"POST", "/acme/widgets.git//git-upload-pack", upload, 400, errGitPath},

		{"POST", "/acme/widgets.git/info/lfs/objects/batch", "application/vnd.git-lfs+json", 404, errLFS},
		{"GET", "/acme/widgets/info/lfs/locks", "", 404, errLFS},

		{"GET", "", "", 404, errPath},
		{"GET", "/", "", 404, errPath},
		{"GET", "/acme/widgets", "", 404, errPath},
		{"GET", "/acme/widgets.git", "", 404, errPath},
		{"GET", "/acme/widgets.git/HEAD", "", 404, errPath},
		{"GET", "/acme/widgets/raw/branch/main/x", "", 404, errPath},
		{"POST", "/user/login", formType, 404, errPath},
		{"GET", "/api/v1", "", 404, errPath},
		{"GET", "/api/v2/user", "", 404, errPath},
		{"GET", "/API/v1/user", "", 404, errPath},
		{"PUT", "/api/packages/acme/generic/x/1/f", "", 404, errPath},
		{"POST", "/api/internal/hook/pre-receive/acme/widgets", jsonType, 404, errPath},
	} {
		status, message := refusal(newRequest(t, tc.method, tc.target, tc.contentType, ""))
		want := ""
		if tc.err != nil {
			want = tc.err.Error()
		}
		assert.Equal(t, tc.status, status, "%s %s", tc.method, tc.target)
		assert.Equal(t, want, message, "%s %s", tc.method, tc.target)
	}
}

// Warden supplies the credential: a request brings none, and names no user to
// act as.
func TestRefuseRequest_Credentials(t *testing.T) {
	for _, target := range []string{
		"/api/v1/user?token=x", "/api/v1/user?page=1&access_token=x", "/api/v1/user?sudo=root", "/api/v1/user?%74oken=x",
		"/acme/widgets.git/info/refs?token=x",
	} {
		status, message := refusal(newRequest(t, "GET", target, "", ""))
		assert.Equal(t, 400, status, target)
		assert.Equal(t, errCredential.Error(), message, target)
	}
	status, _ := refusal(newRequest(t, "GET", "/api/v1/repos/search?q=token", "", ""))
	assert.Zero(t, status)

	req := newRequest(t, "GET", "/api/v1/user", "", "")
	req.HTTPRequest.Header.Set("sudo", "root")
	status, message := refusal(req)
	assert.Equal(t, 400, status)
	assert.Equal(t, errSudo.Error(), message)

	for _, name := range []string{"token", "access_token", "sudo"} {
		status, err := Spec.CheckForm(nil, &httpproxy.Form{Parts: []httpproxy.FormPart{{Name: "attachment", IsFile: true}, {Name: name}}}, nil)
		assert.Equal(t, 400, status, name)
		assert.Equal(t, errCredential, err, name)
	}
	status, err := Spec.CheckForm(nil, &httpproxy.Form{Parts: []httpproxy.FormPart{{Name: "attachment", IsFile: true, FileName: "token"}, {Name: "external_url"}}}, nil)
	assert.NoError(t, err)
	assert.Zero(t, status)
}

func TestRefuseRequest_OwnCredentials(t *testing.T) {
	for _, route := range []string{
		"user/keys", "user/keys/7", "users/bot/tokens", "users/bot/tokens/7", "users/tokens/tokens",
		"admin/users/bot/keys", "admin/users/bot/keys/7", "admin/users/bot/tokens", "admin/users/bot/tokens/7",
	} {
		for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			status, message := refusal(newRequest(t, method, "/api/v1/"+route, "", ""))
			assert.Equal(t, 403, status, "%s %s", method, route)
			assert.Equal(t, errOwn.Error(), message, "%s %s", method, route)
		}
		status, _ := refusal(newRequest(t, "GET", "/api/v1/"+route, "", ""))
		assert.Zero(t, status, "GET %s", route)
	}
	for _, route := range []string{"user/gpg_keys", "repos/acme/widgets/keys", "repos/users/tokens/keys", "user/following/keys", "admin/users/bot/repos", "users/bot"} {
		status, _ := refusal(newRequest(t, "POST", "/api/v1/"+route, jsonType, "{}"))
		assert.Zero(t, status, route)
	}
}

// A write reaches Forgejo in the one form it is read in: JSON, but for the
// uploads and the few that take a query.
func TestRefuseRequest_Body(t *testing.T) {
	const (
		issues  = "/api/v1/repos/acme/widgets/issues"
		files   = "/api/v1/repos/acme/widgets/contents/a.txt"
		assets  = "/api/v1/repos/acme/widgets/issues/1/assets"
		release = "/api/v1/repos/acme/widgets/releases/1/assets"
	)
	for _, tc := range []struct {
		method, target, contentType, body string
		status                            int
	}{
		{"POST", issues, jsonType, `{"title":"x"}`, 0},
		{"POST", issues, "application/json; charset=utf-8", `{"title":"x"}`, 0},
		{"PATCH", issues + "/1", "application/merge-patch+json", `{"state":"closed"}`, 0},
		{"POST", issues, "", "", 0},
		{"DELETE", issues + "/1", "", "", 0},
		{"DELETE", files, jsonType, `{"sha":"x"}`, 0},
		{"POST", "/api/v1/markdown/raw", "text/plain", "# x", 0},

		{"POST", issues, "", `{"title":"x"}`, 415},
		{"PATCH", issues + "/1", "", `{"state":"closed"}`, 415},
		{"DELETE", files, "", `{"sha":"x"}`, 415},
		{"POST", issues, formType, "title=x", 415},
		{"POST", issues, formType, "", 415},
		{"PATCH", issues + "/1", formType, "state=closed", 415},
		{"DELETE", files, formType, "sha=x", 415},
		{"POST", issues, uploadType, "--b--", 415},
		{"PUT", assets, uploadType, "--b--", 415},
		{"POST", issues, "Multipart/Mixed; boundary=b", "--b--", 415},
		{"POST", issues, "application/json; x=form-urlencoded", `{}`, 415},
		{"POST", issues, "application/json; x=Form-Urlencoded", `{}`, 415},
		{"POST", issues, `application/json; x="multipart/form-data"`, `{}`, 415},
		{"POST", issues, "text/x-json", `{}`, 415},
		{"POST", issues, "text/plain; x=json", `{}`, 415},
		{"DELETE", files, "text/x-json", `{}`, 415},
		{"DELETE", files, "application/json, text/plain", `{}`, 400},
		{"GET", files, jsonType, `{}`, 400},
		{"GET", files, uploadType, "--b--", 400},
		{"GET", "/acme/widgets.git/info/refs?service=git-upload-pack", formType, "token=x", 400},

		// A write takes no query, whatever its body.
		{"POST", issues + "?title=x", jsonType, `{}`, 400},
		{"POST", issues + "?title=x", jsonType, "", 400},
		{"PATCH", issues + "/1?state=closed", "", "", 400},
		{"DELETE", files + "?branch=agent/x", jsonType, `{"branch":"main"}`, 400},
		{"DELETE", files + "?branch=agent/x", "", "", 400},

		// But for these, which take it and no body.
		{"PUT", "/api/v1/notifications?all=true", "", "", 0},
		{"PUT", "/api/v1/repos/acme/widgets/notifications?to-status=read", "", "", 0},
		{"PATCH", "/api/v1/notifications/threads/3?to-status=read", "", "", 0},
		{"POST", "/api/v1/repos/acme/widgets/hooks/3/tests?ref=main", "", "", 0},
		{"POST", "/api/v1/repos/acme/widgets/pulls/3/update?style=rebase", jsonType, "", 0},
		{"DELETE", "/api/v1/admin/users/bot?purge=true", "", "", 0},
		{"POST", "/api/v1/repos/acme/widgets/pulls/3/update", jsonType, `{"style":"rebase"}`, 400},
		{"PATCH", "/api/v1/repos/acme/widgets/pulls/3/update?style=rebase", "", "", 400},
		{"DELETE", "/api/v1/admin/users/bot/repos?purge=true", "", "", 400},

		{"POST", assets + "?name=a.txt", uploadType, "--b--", 0},
		{"POST", "/api/v1/repos/acme/widgets/issues/comments/1/assets", uploadType, "--b--", 0},
		{"POST", release + "?name=a.txt", uploadType, "--b--", 0},
		{"POST", release + "?name=a.txt", "application/octet-stream", "x", 0},
		{"POST", assets, "application/octet-stream", "x", 415},
		{"POST", assets, jsonType, `{}`, 415},
		{"POST", release, jsonType, `{}`, 415},
		{"POST", release, formType, "external_url=x", 415},
		{"POST", release, "", "", 415},
		{"PATCH", release + "/1", jsonType, `{"name":"x"}`, 0},
	} {
		status, message := refusal(newRequest(t, tc.method, tc.target, tc.contentType, tc.body))
		assert.Equal(t, tc.status, status, "%s %s %s %q: %s", tc.method, tc.target, tc.contentType, tc.body, message)
	}

	req := newRequest(t, "POST", issues, jsonType, `{}`)
	req.HTTPRequest.Header.Add("Content-Type", formType)
	status, _ := refusal(req)
	assert.Equal(t, 400, status, "two Content-Type headers")
}

// Forgejo matches a JSON field in any case. Policy reads the case sent.
func TestRefuseRequest_Keys(t *testing.T) {
	const (
		files    = "repos/acme/widgets/contents/a.txt"
		merge    = "repos/acme/widgets/pulls/1/merge"
		dispatch = "repos/acme/widgets/actions/workflows/ci.yml/dispatches"
	)
	for _, tc := range []struct {
		route, body string
		refused     bool
	}{
		{files, `{"branch":"agent/x","new_branch":"y"}`, false},
		{files, `{"Branch":"main"}`, true},
		{files, `{"branch":"agent/x","Branch":"main"}`, true},
		{files, `{"ſha":"x"}`, true},
		{files, "{\"\u212aey\":\"x\"}", true},
		{files, `{"Do":"merge"}`, true},
		{files, `{"author":{"Name":"b"}}`, true},
		{files, `{"author":{"name":"a","\u006eAme":"b"}}`, true},
		{files, `{"files":[{"path":"a"},{"Path":"b"}]}`, true},
		{files, `{"files":[[{"ſ":"c"}]]}`, true},
		{files, `{"files":[{"path":"a"},{"path":"b"}]}`, false},
		{files, `{"inputs":{"Version":"1"}}`, true},
		{dispatch, `{"ref":"main","inputs":{"Version":"1","version":"2","É":"1"}}`, false},
		{dispatch, `{"ref":"main","Inputs":{"version":"1"}}`, true},
		{dispatch, `{"ref":"main","other":{"Version":"1"}}`, true},

		{merge, `{"Do":"squash","MergeTitleField":"t","MergeMessageField":"m","MergeCommitID":"c","head_commit_id":"h","delete_branch_after_merge":true}`, false},
		{merge, `{"do":"squash"}`, true},
		{merge, `{"Do":"squash","DO":"merge"}`, true},
		{merge, `{"Do":"squash","Force_Merge":true}`, true},
		{merge, `{"Do":"squash","Text":"x"}`, true},
		{"markdown", `{"Text":"x","Mode":"gfm","Context":"acme/widgets","Wiki":false}`, false},
		{"repos/acme/widgets/markup", `{"Text":"x","FilePath":"a.md","BranchPath":"b"}`, false},
		{"repos/acme/widgets/markdown", `{"text":"x"}`, true},
		{"repos/acme/widgets/statuses/abc", `{"Context":"ci"}`, true},
	} {
		status, message := refusal(newRequest(t, "POST", "/api/v1/"+tc.route, jsonType, tc.body))
		if tc.refused {
			assert.Equal(t, 400, status, "%s %s", tc.route, tc.body)
			assert.Equal(t, errKeys.Error(), message, "%s %s", tc.route, tc.body)
		} else {
			assert.Zero(t, status, "%s %s: %s", tc.route, tc.body, message)
		}
	}
}

func TestRefuseRequest_Allocations(t *testing.T) {
	push := newRequest(t, "POST", "/acme/widgets.git/git-receive-pack", "application/x-git-receive-pack-request", "x")
	for name, req := range map[string]*logical.Request{
		"GET":      newRequest(t, "GET", "/api/v1/repos/acme/widgets/issues?state=open&page=2", "", ""),
		"POST":     newRequest(t, "POST", "/api/v1/repos/acme/widgets/issues", jsonType, `{"title":"x","labels":[1,2],"meta":{"a":{"b":"c"}}}`),
		"git POST": push,
	} {
		status, message := refusal(req)
		require.Zero(t, status, message)
		assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = Spec.RefuseRequest(req, forgejoURL, nil) }), name)
	}
}

// What the mount serves as Git, the shared code sends as Git, and nothing else
// is sent so: the two read a path apart from each other.
func FuzzRefuseRequest_Git(f *testing.F) {
	for _, path := range []string{
		"/acme/widgets.git/info/refs", "/acme/widgets.git/git-receive-pack", "/acme/widgets.git/git-upload-pack/",
		"/api/v1/x.git/info/refs", "/api/v1/repos/a/b/raw/x.git/git-upload-pack", "/api/v1.git/info/refs",
		"/a/b/c.git/info/refs", "/a//b.git/info/refs", "/a/b/git-receive-pack", "/a/.git/info/refs", "/gateway/x.git/info/refs",
	} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if !strings.HasPrefix(path, "/") {
			return
		}
		for method, query := range map[string]string{"GET": "service=git-upload-pack", "POST": ""} {
			r := httptest.NewRequest(method, "/", http.NoBody)
			r.URL.Path, r.URL.RawQuery = "/v1/forgejo/gateway"+path, query
			if method == "POST" {
				r.Header.Set("Content-Type", "application/x-git-upload-pack-request")
				if strings.HasSuffix(path, "/git-receive-pack") {
					r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
				}
			}
			_, sentAsGit := Spec.ResolveUpstream(r, forgejoURL, nil)
			_, push := Spec.GitPush(r)
			_, err := Spec.RefuseRequest(&logical.Request{HTTPRequest: r}, forgejoURL, nil)
			if err != nil {
				continue
			}
			if rest := strings.HasPrefix(path, apiPrefix); rest == sentAsGit {
				t.Fatalf("%s %q: served, REST %v, sent as Git %v", method, path, rest, sentAsGit)
			}
			if push != (method == "POST" && sentAsGit && strings.HasSuffix(path, "/git-receive-pack")) {
				t.Fatalf("%s %q: push %v", method, path, push)
			}
		}
	})
}
