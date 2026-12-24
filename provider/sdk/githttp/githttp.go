// Package githttp is the shared scaffolding for httpproxy providers that
// carry both REST and Git smart-HTTP traffic on the same mount. It packages
// the parts that are identical across git hosts — path-suffix detection,
// body-size constants, Basic Auth credential formatting, role extraction
// from the Basic Auth username, and the unauthenticated-probe gate — and
// exposes them through a single BuildHooks(Options) constructor that
// returns the three httpproxy.ProviderSpec hooks a git-aware provider must
// wire (ResolveUpstream, GetAuthRoleFromRequest, IsUnauthenticatedRequest).
//
// Each consumer supplies host-specific knobs via Options: the Basic Auth
// username (GitHub uses "x-access-token", GitLab uses "oauth2"), the
// credential type and token field name, and a closure that derives the
// git host URL from the configured REST URL. Everything else is provided
// by the SDK.
package githttp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// DefaultMaxBodySize is the default cap on Git request bodies (2 GiB).
// Big enough for most pushes; operators with larger repos bump it via the
// git_max_body_size config field.
const DefaultMaxBodySize int64 = 2 * 1024 * 1024 * 1024

// MinMaxBodySize is the lower bound for git_max_body_size validation.
// Below this, Git clones of even trivial repos start failing.
const MinMaxBodySize int64 = 1 * 1024 * 1024 // 1 MiB

// MaxMaxBodySize is the upper bound for git_max_body_size validation.
// Repos larger than this should be using LFS-aware infrastructure rather
// than the gateway.
const MaxMaxBodySize int64 = 10 * 1024 * 1024 * 1024 // 10 GiB

// smartHTTPSuffixes are the smart-HTTP endpoint suffixes that identify a
// Git-protocol request inside the gateway path. Unexported because the
// slice is mutable and consumers should call IsSmartHTTPPath instead of
// reading the list directly.
var smartHTTPSuffixes = []string{
	".git/info/refs",
	".git/git-upload-pack",
	".git/git-receive-pack",
}

// IsSmartHTTPPath reports whether apiPath (the portion of the URL after
// "/gateway") is a Git smart-HTTP endpoint. A path of the host's REST API is
// not one, whatever it ends in: a REST path can end in a file's name.
func IsSmartHTTPPath(apiPath string) bool {
	for _, suffix := range smartHTTPSuffixes {
		if strings.HasSuffix(apiPath, suffix) {
			return !isRESTPath(apiPath)
		}
	}
	return false
}

// isRESTPath reports whether apiPath is under /api/v<number>/, where the Git
// hosts serve their REST API. No repository is there: GitLab reserves the group
// name "api", and on the other hosts a repository's path has two segments.
func isRESTPath(apiPath string) bool {
	rest, ok := strings.CutPrefix(apiPath, "/api/v")
	if !ok {
		return false
	}
	version, _, _ := strings.Cut(rest, "/")
	return version != "" && strings.Trim(version, "0123456789") == ""
}

// isGitRequest reports whether r is a Git smart-HTTP request: a method Git
// sends, to a Git path. Any other method there is a REST request, whose body
// core reads for policy. apiPath is r's path after "/gateway".
func isGitRequest(r *http.Request, apiPath string) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
		return IsSmartHTTPPath(apiPath)
	}
	return false
}

// errRequestType answers a POST to a Git smart-HTTP path that is not labelled
// as the Git request its path takes.
var errRequestType = errors.New("a Git smart HTTP POST carries one Content-Type, application/x-git-upload-pack-request or application/x-git-receive-pack-request, as its path names")

// CheckRequestType refuses a POST to a Git smart-HTTP path whose Content-Type
// is not the one Git sends there: one header, the request type of the path's
// service, no parameter. info/refs takes no POST. Core parses no body on these
// paths (Dispatch.BypassBodyParsing), so nothing else reads the label. Any
// other path and any other method pass. The path is cut as ResolveUpstream
// cuts it. Allocates nothing.
func CheckRequestType(r *http.Request) (int, error) {
	if r.Method != http.MethodPost {
		return 0, nil
	}
	apiPath := pathAfterGateway(r.URL.Path)
	if !IsSmartHTTPPath(apiPath) {
		return 0, nil
	}
	// info/refs, and a suffix added to smartHTTPSuffixes without a case here,
	// has no request type: want stays empty and the POST is refused.
	var want string
	switch {
	case strings.HasSuffix(apiPath, ".git/git-upload-pack"):
		want = "application/x-git-upload-pack-request"
	case strings.HasSuffix(apiPath, ".git/git-receive-pack"):
		want = "application/x-git-receive-pack-request"
	}
	if labels := r.Header["Content-Type"]; want == "" || len(labels) != 1 || labels[0] != want {
		return http.StatusUnsupportedMediaType, errRequestType
	}
	return 0, nil
}

// UserCredential returns the user principal's credential from a git
// smart-HTTP request whose agent already arrived out of band (a trusted client
// certificate or X-Warden-Agent-Token). Both of the slots git can carry a
// secret in are then free for the user:
//
//   - Authorization: Bearer <token>, for clients configured via
//     http.extraHeader.
//   - The HTTP Basic password, which is the native git shape. The Basic
//     username keeps its usual meaning — the AGENT's auth role, read by
//     GetAuthRoleFromRequest — so "https://<agent-role>:<user-token>@host/..."
//     works with no client configuration at all.
//
// The two are alternatives, not a precedence: both ride the Authorization
// header, so a request can only ever carry one. Returns "" when it carries
// neither.
//
// The Basic password is only taken when it is JWT-shaped. Git mandates a
// password whenever it does Basic auth, so a cert-authenticated client with no
// user token still has to send something — conventionally a placeholder like
// "x". Treating that placeholder as a user credential would fail validation and
// 401 a request that should simply proceed agent-only, which is how the same
// request behaves on a mount without user_auth_path. Requiring the JWT shape
// costs nothing: the user leg is bearer-only and every mount format that can
// authenticate it (jwt, k8s_sa_jwt, a SPIFFE JWT-SVID) requires a JWT, so a
// non-JWT password could never have resolved to a user anyway.
//
// An explicit Authorization: Bearer is taken verbatim. That is unambiguous
// intent, so a malformed value there fails closed rather than being ignored.
func UserCredential(r *http.Request) string {
	if r == nil {
		return ""
	}
	if token := logical.StripBearer(r.Header.Get("Authorization")); token != "" {
		return token
	}
	if _, pwd, ok := r.BasicAuth(); ok && logical.IsJWT(pwd) {
		return pwd
	}
	return ""
}

// pathAfterGateway extracts the API-shaped path slice from a routed gateway
// request URL. Wraps the httpproxy helper with a fall-back to the input
// when no "/gateway" segment is present (defensive — routed gateway
// requests always contain one, but the hook is also consulted from
// ShouldParseStreamBody before the streaming layer parses the path).
func pathAfterGateway(path string) string {
	if api, ok := httpproxy.PathAfterGateway(path); ok {
		return api
	}
	return path
}

// Options configures the host-specific knobs BuildHooks needs to assemble
// the three ProviderSpec hooks.
type Options struct {
	// BasicAuthUsername is the username placed in HTTP Basic Auth for git
	// smart-HTTP requests. Examples: "x-access-token" (GitHub),
	// "oauth2" (GitLab).
	BasicAuthUsername string

	// CredentialType is the credential.Type string the extractor will
	// accept (e.g. credential.TypeGitHubToken).
	CredentialType string

	// TokenField is the credential.Data key holding the token string
	// (e.g. "token" for GitHub, "access_token" for GitLab).
	TokenField string

	// DeriveGitURL transforms the configured REST API URL into the git
	// host URL. Host-specific: GitHub strips "api." and "/api/v3"; GitLab
	// uses the same host root for both protocols. When nil, BuildHooks
	// substitutes identity (the REST URL is also the git URL).
	DeriveGitURL func(restURL string) string
}

// Hooks bundles the three ProviderSpec hooks a git-aware provider must
// wire. Returned by BuildHooks.
type Hooks struct {
	ResolveUpstream          func(r *http.Request, providerURL string, state map[string]any) (httpproxy.Dispatch, bool)
	GetAuthRoleFromRequest   func(r *http.Request) string
	IsUnauthenticatedRequest func(r *http.Request, path string) bool
}

// BuildHooks returns the three ProviderSpec hooks parameterised by opts.
// If opts.DeriveGitURL is nil, identity is substituted — the REST URL is
// used unchanged as the git host URL.
func BuildHooks(opts Options) Hooks {
	deriveGitURL := opts.DeriveGitURL
	if deriveGitURL == nil {
		deriveGitURL = func(s string) string { return s }
	}

	extractor := func(req *logical.Request) (map[string]string, error) {
		if req.Credential == nil {
			return nil, fmt.Errorf("no credential available")
		}
		if req.Credential.Type != opts.CredentialType {
			return nil, fmt.Errorf("unsupported credential type: %s", req.Credential.Type)
		}
		tok := req.Credential.Data[opts.TokenField]
		if tok == "" {
			return nil, fmt.Errorf("credential missing %s field", opts.TokenField)
		}
		basic := base64.StdEncoding.EncodeToString([]byte(opts.BasicAuthUsername + ":" + tok))
		return map[string]string{"Authorization": "Basic " + basic}, nil
	}

	resolveUpstream := func(r *http.Request, providerURL string, state map[string]any) (httpproxy.Dispatch, bool) {
		if !isGitRequest(r, pathAfterGateway(r.URL.Path)) {
			return httpproxy.Dispatch{}, false
		}
		maxBody, ok := state["git_max_body_size"].(int64)
		if !ok || maxBody <= 0 {
			maxBody = DefaultMaxBodySize
		}
		return httpproxy.Dispatch{
			UpstreamURL:        deriveGitURL(providerURL),
			ExtractCredentials: extractor,
			SkipDefaultAccept:  true,
			SkipDynamicHeaders: true,
			MaxBodySize:        maxBody,
			BypassBodyParsing:  true,
		}, true
	}

	roleFromBasicAuthUser := func(r *http.Request) string {
		if !isGitRequest(r, pathAfterGateway(r.URL.Path)) {
			return ""
		}
		user, _, _ := r.BasicAuth()
		return user
	}

	// isUnauthenticatedGitProbe reports whether r is a Git smart-HTTP
	// probe that should pass through to the upstream without authentication.
	//
	// Git's smart-HTTP protocol always probes <repo>.git/info/refs once
	// without an Authorization header; it requires the server's
	// WWW-Authenticate response to know that it must retry with Basic Auth.
	// A bare 401 from us breaks the negotiation because clients never learn
	// what credential scheme to use. Letting the probe reach the upstream
	// lets the upstream return its own WWW-Authenticate: Basic challenge;
	// git then retries with <role>:<JWT>, which lands on the second-pass
	// code path where the provider's ExtractToken pulls the JWT from the
	// Basic password slot and normal auth runs.
	//
	// Returns false (so normal auth runs) when r is nil, when r carries any
	// Authorization header, or when it is not a Git smart-HTTP request
	// (isGitRequest). The Authorization-header check looks redundant — core only
	// consults IsUnauthenticatedPath when ExtractTokens yielded no credential
	// of either kind. But several edge cases reach here with Authorization
	// set and still nothing extracted: malformed Bearer ("Bearer " with no
	// token), Basic with an empty password slot, and Negotiate (Kerberos) or
	// other unrecognised schemes. Without this guard those all silently get
	// probe-passthrough; with it they fall through to implicit-auth-fail →
	// 401, which is the honest answer. A certificate agent presenting a user
	// credential no longer reaches here at all — the extracted user stops it
	// at the gate.
	//
	// A certificate agent that names its role, in X-Warden-Role or in the
	// path, is not passed through either, though this hook still says true for
	// it: core authenticates it on git's first request, which then needs no
	// password. Core decides that case because only core knows what the hook
	// cannot see — whether the provider's auth mount reads the certificate,
	// and whether the mount carries a user leg, whose credential only the
	// challenge brings.
	isUnauthenticatedGitProbe := func(r *http.Request, path string) bool {
		if r == nil || r.Header.Get("Authorization") != "" {
			return false
		}
		return isGitRequest(r, pathAfterGateway(path))
	}

	return Hooks{
		ResolveUpstream:          resolveUpstream,
		GetAuthRoleFromRequest:   roleFromBasicAuthUser,
		IsUnauthenticatedRequest: isUnauthenticatedGitProbe,
	}
}
