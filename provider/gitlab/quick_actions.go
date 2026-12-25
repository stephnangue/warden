package gitlab

import (
	"errors"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// stateBlockQuickActions is the mount setting that refuses REST writes carrying
// a GitLab quick action.
const stateBlockQuickActions = "block_quick_actions"

var (
	errQuickAction         = errors.New("block_quick_actions is on: a line of a body, description or note may not start with /name, which GitLab runs as a quick action")
	errQuickActionEncoding = errors.New("block_quick_actions is on: a note or description may not be sent with a Content-Encoding")
	errQuickActionType     = errors.New("block_quick_actions is on: a note or description is sent as JSON or as a form")
	errQuickActionCharset  = errors.New("block_quick_actions is on: a form's body, description or note is UTF-8")
)

func blockQuickActions(state map[string]any) bool {
	v, _ := state[stateBlockQuickActions].(bool)
	return v
}

// refuseQuickActions refuses a REST write that carries a quick action, when the
// mount blocks them: GitLab runs a line such as /merge or /approve, in a comment
// or a description, with the rights of the injected token's user, so a role that
// may only comment could do what its policy doesn't grant.
//
// It reads req.Data, which core filled from the URL and from a JSON or urlencoded
// body. checkQuickActionPart covers a multipart body. On the paths that take a
// note or a description, a body neither of them reads is refused. What GitLab
// stores as it is (storesContent) is not checked.
func refuseQuickActions(req *logical.Request, api string, state map[string]any) (int, error) {
	if !blockQuickActions(state) {
		return 0, nil
	}
	r := req.HTTPRequest
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return 0, nil
	}
	if !strings.HasPrefix(api, "/api/v4/") {
		return 0, nil
	}
	path, escaped := forwardedPath(req, api, state)
	if storesContent(path, escaped) {
		return 0, nil
	}
	if carriesQuickAction(req.Data, false) {
		return http.StatusBadRequest, errQuickAction
	}
	if r.ContentLength == 0 || !takesQuickActions(path, escaped) {
		return 0, nil
	}
	if len(r.Header["Content-Encoding"]) != 0 {
		return http.StatusUnsupportedMediaType, errQuickActionEncoding
	}
	// An unlabeled body is JSON to core, and not to every reader.
	label := logical.BodyMediaType(r.Header.Get("Content-Type"))
	if label == "" || (!logical.IsJSONMediaType(label) && label != "application/x-www-form-urlencoded" && label != "multipart/form-data") {
		return http.StatusUnsupportedMediaType, errQuickActionType
	}
	return 0, nil
}

// checkQuickActionPart refuses a part of a multipart form that carries a quick
// action. A file part is content, not a comment, and passes.
func checkQuickActionPart(part httpproxy.FormPart) (int, error) {
	if part.IsFile || !isQuickActionField(part.Name) {
		return 0, nil
	}
	// GitLab reads the text in the charset its part names.
	if part.ContentType != "" {
		_, params, err := mime.ParseMediaType(part.ContentType)
		if charset := params["charset"]; err != nil || (charset != "" && !strings.EqualFold(charset, "utf-8")) {
			return http.StatusUnsupportedMediaType, errQuickActionCharset
		}
	}
	if hasQuickActionLine(string(part.Content)) {
		return http.StatusBadRequest, errQuickAction
	}
	return 0, nil
}

// storesContent reports whether a REST path is under a project's packages or its
// Terraform states. GitLab stores what it receives there and runs no quick action
// in it, so a package's description, or an attribute of a state, is any text.
//
// Only the slashes GitLab receives tell projects/team%2Fpackages/issues, which is
// checked, from projects/team/packages, so path is the forwardedPath.
func storesContent(path string, escaped bool) bool {
	rest, ok := strings.CutPrefix(path, "/api/v4/projects/")
	if !ok {
		return false
	}
	switch pathSegment(rest, 1, escaped) {
	case "packages", "terraform":
		return true
	}
	return false
}

// takesQuickActions reports whether a REST path is one whose note or description
// GitLab reads quick actions from: an issue, a merge request, an epic, a work
// item, a snippet, a commit, or a comment on one. The path of a repository file
// is the client's to name, so it is never one. path is the forwardedPath.
func takesQuickActions(path string, escaped bool) bool {
	path = strings.TrimPrefix(path, "/api/v4/")
	first := pathSegment(path, 0, escaped)
	n := 0
	if first == "projects" || first == "groups" {
		if pathSegment(path, 2, escaped) == "repository" {
			resource, _, _ := strings.Cut(pathSegment(path, 3, escaped), ".")
			return resource == "commits"
		}
		n = 2
	}
	for {
		segment := pathSegment(path, n, escaped)
		if segment == "" {
			return false
		}
		segment, _, _ = strings.Cut(segment, ".") // GitLab takes a format after a dot
		switch segment {
		case "issues", "merge_requests", "epics", "work_items", "snippets",
			"notes", "discussions", "draft_notes", "comments":
			return true
		}
		n++
	}
}

// carriesQuickAction reports whether v, a value of req.Data, holds a quick
// action in a field that takes them. inField marks a value found under such a
// field's name.
func carriesQuickAction(v any, inField bool) bool {
	switch v := v.(type) {
	case string:
		return inField && hasQuickActionLine(v)
	case []string:
		if inField {
			for _, s := range v {
				if hasQuickActionLine(s) {
					return true
				}
			}
		}
	case []any:
		for _, item := range v {
			if carriesQuickAction(item, inField) {
				return true
			}
		}
	case map[string]any:
		for name, item := range v {
			if carriesQuickAction(item, inField || isQuickActionField(name)) {
				return true
			}
		}
	}
	return false
}

// isQuickActionField reports whether a field name, or a key in its brackets, is
// one GitLab reads quick actions from: body (notes and discussions), note (commit
// comments and draft notes) or description.
func isQuickActionField(name string) bool {
	for name != "" {
		key := name
		if i := strings.IndexAny(name, "[]"); i >= 0 {
			key, name = name[:i], name[i+1:]
		} else {
			name = ""
		}
		switch key {
		case "body", "description", "note":
			return true
		}
	}
	return false
}

// hasQuickActionLine reports whether GitLab may run a line of text as a quick
// action. It drops every CR before it reads the lines, so the check does too. A
// line in a code block, or after an indent, counts although GitLab skips it.
func hasQuickActionLine(text string) bool {
	if strings.IndexByte(text, '/') < 0 {
		return false
	}
	text = strings.ReplaceAll(text, "\r", "")
	for more := true; more; {
		var line string
		line, text, more = strings.Cut(text, "\n")
		if isQuickActionLine(line) {
			return true
		}
	}
	return false
}

// isQuickActionLine reports whether a line is a slash, a name, then white space
// or the end of the line. GitLab takes any white space there, not only a space.
// Whatever its name, the action counts: GitLab adds new ones. So /merge does,
// while /usr/local/bin and /etc/hosts: do not.
//
// A name ends at the first ASCII character that is no letter, digit, _ or -.
// Others stay in the name: GitLab ignores case, and reads a Kelvin sign as a k.
func isQuickActionLine(line string) bool {
	name, ok := strings.CutPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "/")
	if !ok {
		return false
	}
	end := strings.IndexFunc(name, func(r rune) bool {
		return r < utf8.RuneSelf && r != '_' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if end < 0 {
		return name != ""
	}
	return end > 0 && unicode.IsSpace(rune(name[end]))
}
