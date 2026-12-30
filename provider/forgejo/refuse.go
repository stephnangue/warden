package forgejo

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// apiPrefix begins the path of the REST API.
const apiPrefix = "/api/v1/"

var (
	errPath    = errors.New("the forgejo gateway serves the API at /api/v1/ and Git at <owner>/<repo>.git/ only")
	errGitPath = errors.New("Git is served at <owner>/<repo>.git/ only")
	errLFS     = errors.New("Git LFS is not served through the gateway")
	errSlash   = errors.New("send the path without an empty segment or a slash at the end")

	errGitMethod = errors.New("info/refs takes a GET and git-upload-pack a POST")
	errGitQuery  = errors.New("info/refs takes the query service=git-upload-pack or service=git-receive-pack, and the other Git requests take none")
	errGetBody   = errors.New("a GET may not carry a body")

	errSudo       = errors.New("Sudo is not available through the gateway")
	errCredential = errors.New("a request may not carry a token, access_token or sudo parameter: Warden supplies the credential")
	errOwn        = errors.New("Warden manages this credential: creating or deleting a user's access tokens and SSH keys is not available through the gateway")

	errNoLabel     = errors.New("a request with a body needs a Content-Type")
	errLabel       = errors.New("a request carries one Content-Type, a single media type")
	errForm        = errors.New("a form is not accepted here: send the body as application/json")
	errJSONLabel   = errors.New("label a JSON body application/json")
	errUploadLabel = errors.New("an upload is sent as multipart/form-data")
	errQuery       = errors.New("this call takes its fields in the JSON body, not in the query")
	errQueryBody   = errors.New("this call takes its fields in the query, not in a body")
	errKeys        = errors.New("write each JSON field as Forgejo's API documents it, in lower case but for the few of the merge and markdown calls")
)

// refuseRequest refuses what the mount does not serve, and a request Forgejo
// could read another way than policy did. It reads the request and changes
// nothing. An ordinary request costs no allocation.
func refuseRequest(req *logical.Request, _ string, _ map[string]any) (int, error) {
	r := req.HTTPRequest
	if status, err := githttp.CheckPushPath(r); err != nil {
		return status, err
	}
	if len(r.Header["Sudo"]) != 0 {
		return http.StatusBadRequest, errSudo
	}
	if httpproxy.QueryHasName(r.URL.RawQuery, "token", "access_token", "sudo") {
		return http.StatusBadRequest, errCredential
	}
	path, _ := httpproxy.PathAfterGateway(r.URL.Path)
	if route, ok := strings.CutPrefix(path, apiPrefix); ok {
		return refuseREST(req, route)
	}
	return refuseGit(r, path)
}

// refuseGit judges a request outside the REST API: one of the three Git
// requests, in the one shape Git sends them, or nothing the mount serves.
func refuseGit(r *http.Request, path string) (int, error) {
	service, ok := gitService(path)
	if !ok {
		switch {
		case strings.Contains(path, "/info/lfs"):
			return http.StatusNotFound, errLFS
		case len(path) > 1 && path[len(path)-1] == '/':
			return http.StatusBadRequest, errSlash
		case strings.HasSuffix(path, "/info/refs"), strings.HasSuffix(path, "/git-upload-pack"):
			return http.StatusBadRequest, errGitPath
		}
		return http.StatusNotFound, errPath
	}
	if service == "info/refs" {
		switch {
		case r.Method != http.MethodGet:
			return http.StatusMethodNotAllowed, errGitMethod
		case r.URL.RawQuery != "service=git-upload-pack" && r.URL.RawQuery != "service=git-receive-pack":
			return http.StatusBadRequest, errGitQuery
		case r.ContentLength != 0:
			return http.StatusBadRequest, errGetBody
		}
		return 0, nil
	}
	if r.Method != http.MethodPost {
		return http.StatusMethodNotAllowed, errGitMethod
	}
	if r.URL.RawQuery != "" {
		return http.StatusBadRequest, errGitQuery
	}
	return githttp.CheckRequestType(r)
}

// gitService returns what follows the repository in a Git smart-HTTP path,
// /<owner>/<repo>.git/<service>. It takes no other path: Forgejo also serves
// Git without ".git", and drops extra slashes.
func gitService(path string) (service string, ok bool) {
	path, ok = strings.CutPrefix(path, "/")
	owner, rest, _ := strings.Cut(path, "/")
	repo, service, _ := strings.Cut(rest, "/")
	name, isRepo := strings.CutSuffix(repo, ".git")
	if !ok || owner == "" || name == "" || !isRepo {
		return "", false
	}
	switch service {
	case "info/refs", "git-upload-pack", "git-receive-pack":
		return service, true
	}
	return "", false
}

// queryRoutes are the writes whose fields Forgejo reads in the query, and not in
// a body. Every other write takes them in its body.
var queryRoutes = [...]struct{ method, route string }{
	{http.MethodPut, "notifications"},
	{http.MethodPut, "repos/*/*/notifications"},
	{http.MethodPatch, "notifications/threads/*"},
	{http.MethodPost, "repos/*/*/hooks/*/tests"},
	{http.MethodPost, "repos/*/*/pulls/*/update"},
	{http.MethodDelete, "admin/users/*"},
}

// The uploads. Each takes a form with the file, and its name in the query. A
// release also takes the file alone as the body.
var uploadRoutes = [...]string{
	"repos/*/*/issues/*/assets",
	"repos/*/*/issues/comments/*/assets",
	releaseUpload,
}

const releaseUpload = "repos/*/*/releases/*/assets"

// refuseREST judges a REST request, route being its path after /api/v1/.
//
// Forgejo takes the fields of a write from its query or its body, and from a
// form under other names than from JSON. Policy sees them all as one set. So
// each write is let through in the one form Forgejo reads: its query for
// queryRoutes, a form for uploadRoutes, and a JSON body for the rest.
//
// Policy does not see the body of a DELETE, which Forgejo reads on a few routes:
// a condition on a field is not met there.
func refuseREST(req *logical.Request, route string) (int, error) {
	r := req.HTTPRequest
	if route == "" || route[0] == '/' || route[len(route)-1] == '/' || strings.Contains(route, "//") {
		return http.StatusBadRequest, errSlash
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if r.ContentLength != 0 {
			return http.StatusBadRequest, errGetBody
		}
		return 0, nil
	}
	if managesCredentials(route) {
		return http.StatusForbidden, errOwn
	}

	if r.Method == http.MethodPost {
		for _, upload := range uploadRoutes {
			if matchRoute(route, upload) {
				return refuseUpload(r, upload)
			}
		}
	}
	for i := range queryRoutes {
		if q := &queryRoutes[i]; r.Method == q.method && matchRoute(route, q.route) {
			if r.ContentLength != 0 {
				return http.StatusBadRequest, errQueryBody
			}
			return 0, nil
		}
	}
	if r.URL.RawQuery != "" {
		return http.StatusBadRequest, errQuery
	}
	kind, status, err := bodyLabel(r)
	if err != nil {
		return status, err
	}
	switch kind {
	case labelForm, labelMultipart:
		return http.StatusUnsupportedMediaType, errForm
	case labelJSON:
		if !plainKeys(req.Data, route) {
			return http.StatusBadRequest, errKeys
		}
	}
	return 0, nil
}

// refuseUpload judges the label of an upload. checkForm reads the form.
func refuseUpload(r *http.Request, route string) (int, error) {
	kind, status, err := bodyLabel(r)
	switch {
	case err != nil:
		return status, err
	case kind == labelMultipart, kind == labelOther && route == releaseUpload:
		return 0, nil
	}
	return http.StatusUnsupportedMediaType, errUploadLabel
}

// checkForm refuses an upload with a part Forgejo would take a credential or a
// user from: it reads the three names from a form as from the query.
func checkForm(_ *logical.Request, form *httpproxy.Form, _ map[string]any) (int, error) {
	for i := range form.Parts {
		switch form.Parts[i].Name {
		case "token", "access_token", "sudo":
			return http.StatusBadRequest, errCredential
		}
	}
	return 0, nil
}

// managesCredentials reports whether a write to route creates or deletes an
// access token or an SSH key: of the user Warden's credential belongs to, or,
// for an administrator's, of any user. Which user it belongs to is not known
// here, so no user's are let through.
func managesCredentials(route string) bool {
	for _, own := range [...]string{
		"user/keys", "user/keys/*",
		"users/*/tokens", "users/*/tokens/*",
		"admin/users/*/keys", "admin/users/*/keys/*",
		"admin/users/*/tokens", "admin/users/*/tokens/*",
	} {
		if matchRoute(route, own) {
			return true
		}
	}
	return false
}

// matchRoute reports whether route has the segments of pattern, where "*" is
// any one segment. Forgejo compares the others with their case too.
func matchRoute(route, pattern string) bool {
	for {
		segment, routeRest, more := strings.Cut(route, "/")
		want, patternRest, wantMore := strings.Cut(pattern, "/")
		if (want != "*" && want != segment) || more != wantMore {
			return false
		}
		if !more {
			return true
		}
		route, pattern = routeRest, patternRest
	}
}

type label int

const (
	labelNone label = iota // no Content-Type, and no body
	labelJSON
	labelForm
	labelMultipart
	labelOther
)

// bodyLabel reads the Content-Type of a write. Forgejo picks its reader by
// looking for "form-urlencoded", "multipart/form-data" and "json", in that
// order, anywhere in the value, parameters included. So the first is a form
// wherever it stands, and "json" outside a type policy reads as JSON is
// refused.
func bodyLabel(r *http.Request) (label, int, error) {
	labels := r.Header["Content-Type"]
	switch {
	case len(labels) == 0:
		if r.ContentLength != 0 {
			return 0, http.StatusUnsupportedMediaType, errNoLabel
		}
		return labelNone, 0, nil
	case len(labels) > 1 || !logical.IsMediaTypeLabel(labels[0]):
		return 0, http.StatusBadRequest, errLabel
	}
	value, media := labels[0], logical.BodyMediaType(labels[0])
	switch {
	case containsFold(value, "form-urlencoded"):
		return labelForm, 0, nil
	case media == "multipart/form-data":
		return labelMultipart, 0, nil
	case containsFold(value, "multipart/"):
		return labelForm, 0, nil
	case logical.IsJSONMediaType(media):
		return labelJSON, 0, nil
	case containsFold(value, "json"):
		return 0, http.StatusUnsupportedMediaType, errJSONLabel
	}
	return labelOther, 0, nil
}

// containsFold reports whether s contains sub, ignoring the case of ASCII.
func containsFold(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}

// The JSON fields Forgejo's API writes with capitals.
var (
	mergeFields  = []string{"Do", "MergeTitleField", "MergeMessageField", "MergeCommitID"}
	markupFields = []string{"Text", "Mode", "Context", "Wiki", "FilePath", "BranchPath"}
)

// spelledFields returns the fields route takes with capitals.
func spelledFields(route string) []string {
	switch {
	case matchRoute(route, "repos/*/*/pulls/*/merge"):
		return mergeFields
	case matchRoute(route, "markdown"), matchRoute(route, "markup"),
		matchRoute(route, "repos/*/*/markdown"), matchRoute(route, "repos/*/*/markup"):
		return markupFields
	}
	return nil
}

// plainKeys reports whether Forgejo reads the fields of a JSON body under the
// names policy did. It matches a name in any case, Unicode folding included, at
// every depth. So a field is in lower case, but for those of spelledFields, which
// stand as they do there. The inputs of a workflow are no fields: a user chose
// their names, and Forgejo keeps each as it is written.
func plainKeys(data map[string]any, route string) bool {
	spelled := spelledFields(route)
	dispatch := matchRoute(route, "repos/*/*/actions/workflows/*/dispatches")
	for key, value := range data {
		plain := isLower(key)
		for _, field := range spelled {
			if strings.EqualFold(key, field) {
				plain = key == field
				break
			}
		}
		if !plain || !(dispatch && key == "inputs") && !lowerKeys(value) {
			return false
		}
	}
	return true
}

// lowerKeys reports whether every key of every object in value is in lower case.
func lowerKeys(value any) bool {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if !lowerKeys(item) {
				return false
			}
		}
	case map[string]any:
		for key, item := range value {
			if !isLower(key) || !lowerKeys(item) {
				return false
			}
		}
	}
	return true
}

// isLower reports whether key is ASCII without a capital. Two such keys never
// differ only by case.
func isLower(key string) bool {
	for i := 0; i < len(key); i++ {
		if key[i] >= utf8.RuneSelf || ('A' <= key[i] && key[i] <= 'Z') {
			return false
		}
	}
	return true
}
