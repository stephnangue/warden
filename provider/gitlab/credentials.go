package gitlab

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
)

var errOwnCredentials = errors.New("Warden manages this access token: creating, rotating or revoking its user's credentials is not available through the gateway")

// ownCredentialMutations are the GraphQL mutations that create, rotate or
// revoke a personal access token.
var ownCredentialMutations = [...]string{
	"personalAccessTokenCreate",
	"personalAccessTokenRotate",
	"personalAccessTokenRevoke",
}

// mutatesOwnCredentials reports whether a GraphQL document names one of
// ownCredentialMutations. A field name in a document has one spelling, with no
// escapes, and an alias stands beside it rather than in its place, so looking
// for the text finds every use. Text inside a string is found too, and refused
// all the same.
func mutatesOwnCredentials(query string) bool {
	for _, m := range ownCredentialMutations {
		if strings.Contains(query, m) {
			return true
		}
	}
	return false
}

// managesOwnCredentials reports whether a REST request creates, rotates or
// revokes a credential of the user the injected token belongs to:
//
//   - personal_access_tokens/self and, under a project or a group,
//     access_tokens/self: the injected token itself;
//   - the same by id, when the id is the injected token's or may be, there and
//     on the other routes that take one: a service account's tokens, a user's
//     impersonation tokens, and those a group manages for its users;
//   - user/personal_access_tokens and a POST to user/keys: another token, or
//     an SSH key, for that user.
//
// GET and HEAD only read, and pass. Another token's id passes when the
// credential says which id is its own (isOwnToken): a role may manage tokens
// that are not its own.
//
// api is the decoded path after the gateway segment. Nothing is allocated
// unless the path holds an escape that is forwarded.
func managesOwnCredentials(req *logical.Request, api string, state map[string]any) bool {
	method := req.HTTPRequest.Method
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	rest, ok := strings.CutPrefix(api, "/api/v4/")
	if !ok {
		return false
	}
	if token, ok := strings.CutPrefix(rest, "personal_access_tokens/"); ok {
		token, _, _ = strings.Cut(token, "/")
		return isOwnToken(req, token)
	}
	if route, ok := strings.CutPrefix(rest, "user/"); ok {
		route, _, _ = strings.Cut(route, "/")
		route, _, _ = strings.Cut(route, ".")
		return route == "personal_access_tokens" || (route == "keys" && method == http.MethodPost)
	}
	if !strings.HasPrefix(rest, "projects/") && !strings.HasPrefix(rest, "groups/") && !strings.HasPrefix(rest, "users/") {
		return false
	}

	// /api/v4/projects/<id>/access_tokens/<token>, and the longer routes below.
	// The id may be a path, and so may a file name further on: only the slashes
	// GitLab receives tell team%2Fproject/access_tokens/self from
	// files/access_tokens%2Fself. So the segments are those of the path as it is
	// forwarded, escaped when the gateway keeps the client's escaping.
	path, escaped := forwardedPath(req, api, state)
	var token string
	switch pathSegment(path, 4, escaped) {
	case "access_tokens", "impersonation_tokens":
		token = pathSegment(path, 5, escaped)
	case "service_accounts": // service_accounts/<user>/personal_access_tokens/<token>
		if pathSegment(path, 6, escaped) == "personal_access_tokens" {
			token = pathSegment(path, 7, escaped)
		}
	case "manage": // manage/personal_access_tokens/<token>
		switch pathSegment(path, 5, escaped) {
		case "personal_access_tokens", "resource_access_tokens":
			token = pathSegment(path, 6, escaped)
		}
	}
	// A path that ends before the token's segment creates one, which is for
	// policy to allow.
	return token != "" && isOwnToken(req, token)
}

// isOwnToken reports whether a path segment names the injected token: "self",
// or its id. GitLab takes a format after a dot (self.json), and reads other
// spellings of a number (+58, 058) as the id, so a segment that is not a plain
// number counts as the injected token's. So does every id when the credential
// has no token_id, as a stored api_key usually doesn't: any may be its own.
func isOwnToken(req *logical.Request, segment string) bool {
	id, _, _ := strings.Cut(segment, ".")
	if id == "" || id[0] == '0' {
		return true
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return true
		}
	}
	if req.Credential == nil {
		return false
	}
	own := req.Credential.Data["token_id"]
	return own == "" || own == id
}

// forwardedPath returns api, the decoded path after the gateway segment, as
// GitLab receives it: escaped when the gateway keeps the client's escaping.
func forwardedPath(req *logical.Request, api string, state map[string]any) (path string, escaped bool) {
	if u := req.HTTPRequest.URL; u.RawPath != "" && preserveEscapedPath(state) {
		if tail, ok := framework.EscapedTail(u, api); ok {
			return tail, true
		}
	}
	return api, false
}

// pathSegment returns segment n, counted from 0, of a path that starts with a
// slash, unescaped when the path is escaped, or "" when there is none.
func pathSegment(path string, n int, escaped bool) string {
	path = strings.TrimPrefix(path, "/")
	for ; n > 0; n-- {
		var ok bool
		if _, path, ok = strings.Cut(path, "/"); !ok {
			return ""
		}
	}
	segment, _, _ := strings.Cut(path, "/")
	if escaped {
		if s, err := url.PathUnescape(segment); err == nil {
			return s
		}
	}
	return segment
}
