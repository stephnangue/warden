package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/errwrap"
	"github.com/hashicorp/go-multierror"
	"github.com/openbao/openbao/sdk/v2/helper/pathmanager"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/drivers"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/jsonstrict"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	upstreamsdk "github.com/stephnangue/warden/provider/sdk/upstream"
)

const (
	// maxRequestBodySize is the maximum allowed size for JSON request bodies on sys/ API paths.
	// This prevents unbounded memory allocation from malicious large payloads.
	maxRequestBodySize = 32 << 20 // 32MB
)

var (
	// restrictedSysAPIs is the set of `sys/` APIs available only in the root namespace.
	restrictedSysAPIs = pathmanager.New()
)

func init() {
	restrictedSysAPIs.AddPaths([]string{
		"audit-hash",
		"audit",
		"bootstrap",
		"bootstrap/apply",
		"config/auditing",
		"config/cors",
		"config/reload",
		"config/state",
		"config/ui",
		"decode-token",
		"generate-recovery-token",
		"generate-root",
		"health",
		"host-info",
		"in-flight-req",
		"init",
		"internal/counters/activity",
		"internal/counters/activity/export",
		"internal/counters/activity/monthly",
		"internal/counters/config",
		"internal/inspect/router",
		"key-status",
		"loggers",
		"managed-keys",
		"metrics",
		"mfa/method",
		"monitor",
		"pprof",
		"quotas/config",
		"quotas/lease-count",
		"quotas/rate-limit",
		"raw",
		"rekey-recovery-key",
		"rekey",
		"replication/merkle-check",
		"replication/recover",
		"replication/reindex",
		"replication/status",
		"root-token",
		"root-token/revoke",
		"rotate",
		"rotate/root",
		"rotate/config",
		"rotate/keyring",
		"rotate/keyring/config",
		"seal",
		"sealwrap/rewrap",
		"step-down",
		"storage",
		"sync/config",
		"unseal",
	})
}

func (c *Core) CheckToken(ctx context.Context, req *logical.Request, unauth bool) (*logical.Auth, *CBP, *logical.TokenEntry, error) {
	var cbp *CBP
	var te *logical.TokenEntry

	// Even if unauth, if a token is provided, there's little reason not to
	// gather as much info as possible for the audit log
	if !unauth || (unauth && req.ClientToken != "") {
		var err error
		cbp, te, err = c.fetchCBPAndTokenEntry(ctx, req, unauth)
		// In the unauth case we don't want to fail the command, since it's
		// unauth, we just have no information to attach to the request, so
		// ignore errors...this was best-effort anyways
		if err != nil && !unauth {
			if c.standby.Load() || (c.activeContext != nil && c.activeContext.Err() != nil) {
				return nil, cbp, te, ErrStandby
			}
			return nil, cbp, te, err
		}
	}

	// For create/update operations, perform existence check to determine the actual operation
	if req.Operation == logical.CreateOperation || req.Operation == logical.UpdateOperation {
		existsResp, checkExists, resourceExists, err := c.router.RouteExistenceCheck(ctx, req)
		switch err {
		case sdklogical.ErrUnsupportedPath:
			// Backend doesn't support existence check, continue with original operation
			checkExists = false
		case nil:
			if existsResp != nil && existsResp.IsError() {
				return nil, cbp, te, existsResp.Error()
			}
		default:
			c.logger.Error("failed to run existence check", logger.Err(err))
			return nil, cbp, te, ErrInternalError
		}

		// Adjust operation based on existence check result
		if checkExists {
			if resourceExists {
				// Resource exists, this should be an update
				req.Operation = logical.UpdateOperation
			} else {
				// Resource doesn't exist, this should be a create
				req.Operation = logical.CreateOperation
			}
		}
	}

	// Check if this is a root protected path
	rootPath := c.router.RootPath(ctx, req.Path)
	if rootPath && unauth {
		return nil, nil, nil, errors.New("cannot access root path in unauthenticated request")
	}

	// Create the auth response
	auth := &logical.Auth{
		ClientToken:   req.ClientToken,
		TokenAccessor: req.ClientTokenAccessor,
	}

	if te != nil {
		auth.Policies = te.Policies
		auth.TokenType = te.Type
	}

	// Check the standard non-root CBPs. Return the token entry if it's not
	// allowed so we can decrement the use count (to be implemented in the future)
	accessControlResults := c.performPolicyChecks(ctx, cbp, te, req, &PolicyCheckOpts{
		Unauth:            unauth,
		RootPrivsRequired: rootPath,
	})

	auth.PolicyResults = &sdklogical.PolicyResults{
		Allowed: accessControlResults.Allowed,
	}
	// Carry the MCP decision (when an MCP rule-set was consulted)
	// through to buildAuditAuth — that's where it gets surfaced in the
	// audit record — and to the deny-response path below for the
	// typed-error wrap.
	if accessControlResults.CBPResults != nil && accessControlResults.CBPResults.MCPDecision != nil {
		auth.MCPDecision = accessControlResults.CBPResults.MCPDecision
	}
	if req.GitPush != nil {
		auth.GitDecision = req.GitPush.Decision
	}
	// Carry the path-level CEL condition decision through to buildAuditAuth.
	if accessControlResults.CBPResults != nil && accessControlResults.CBPResults.Condition != nil {
		auth.Condition = accessControlResults.CBPResults.Condition
	}
	if accessControlResults.CBPResults != nil {
		auth.DenyingPolicy = accessControlResults.CBPResults.DenyingPolicy
		auth.PolicyRoleForm = accessControlResults.CBPResults.RoleForm
	}

	if !accessControlResults.Allowed {
		retErr := accessControlResults.Error

		if accessControlResults.Error.ErrorOrNil() == nil || accessControlResults.DeniedError {
			// Wrap the permission-denied error with the MCP decision
			// when the denial came from an MCP gate, so the HTTP
			// layer can render the OAuth-shaped 403 body. Unwrap()
			// returns ErrPermissionDenied so every existing
			// errors.Is(err, ErrPermissionDenied) call site keeps
			// working unchanged.
			if auth.MCPDecision != nil && auth.MCPDecision.Decision == "deny" {
				// A header mismatch is a protocol-level disagreement, not an
				// authorization failure, and the HTTP layer renders it as
				// one. It must be split out here: both arrive as a deny
				// MCPDecision, and the generic wrapper below would send it
				// out as the OAuth-shaped 403 — which a dual-era client
				// reads as "not permitted" and answers by downgrading to
				// initialize, rather than by fixing its headers.
				if auth.MCPDecision.RuleType == mcpRuleTypeHeaderMismatch {
					retErr = multierror.Append(retErr, mcpHeaderMismatchError(req, auth.MCPDecision))
				} else {
					retErr = multierror.Append(retErr, &ErrMCPPolicyDenied{Decision: auth.MCPDecision})
				}
			} else if auth.GitDecision != nil && auth.GitDecision.Decision == "deny" {
				retErr = multierror.Append(retErr, &ErrGitPolicyDenied{Decision: auth.GitDecision})
			} else {
				retErr = multierror.Append(retErr, sdklogical.ErrPermissionDenied)
			}
		}
		return auth, cbp, te, retErr
	}

	if accessControlResults.CBPResults != nil && len(accessControlResults.CBPResults.GrantingPolicies) > 0 {
		auth.PolicyResults.GrantingPolicies = accessControlResults.CBPResults.GrantingPolicies
	}

	return auth, cbp, te, nil
}

// fetchCBPAndTokenEntry resolves the request's identity in three steps: the
// token entry (lookupTokenEntry), the role it runs under (resolveRoleGrant,
// which projects a per-request role onto the entry), then the CBP of the
// entry's policies (buildCBP). Verdicts stay in performPolicyChecks.
//
// An unauthenticated check (a login) grants no role: no verdict is rendered
// on it, so none is resolved, and its audit entry records none
// (withholdRoleGrant).
func (c *Core) fetchCBPAndTokenEntry(ctx context.Context, req *logical.Request, unauth bool) (*CBP, *logical.TokenEntry, error) {
	// Ensure there is a client token, or an entry already set without one: the
	// role-less leg's anonymous entry, the one request that runs with no token.
	if req.ClientToken == "" && req.TokenEntry() == nil {
		return nil, nil, sdklogical.ErrPermissionDenied
	}

	if c.tokenStore == nil && req.TokenEntry() == nil {
		c.logger.Error("token store is unavailable")
		return nil, nil, ErrInternalError
	}

	// Inject client IP into context so validateIPBinding can read it
	if req.ClientIP != "" {
		ctx = context.WithValue(ctx, logical.ClientIPKey, req.ClientIP)
	}

	te, err := c.lookupTokenEntry(ctx, req)
	if err != nil {
		return nil, nil, err
	}

	// Fetched once: the grant reads whether built-in roles resolve there, and
	// the CBP is compiled there.
	tokenNS, err := c.tokenNamespace(ctx, te)
	if err != nil {
		return nil, nil, err
	}

	if unauth {
		withholdRoleGrant(req, te)
	} else {
		c.resolveRoleGrant(req, te, tokenNS, time.Now())
	}

	// A refused role grant keeps no policies so that the CBP refuses it, and
	// that holds for the built-ins too: attached to it, they would authorize a
	// refused grant wherever they grant.
	rg := req.RoleGrant()
	withBuiltins := rg == nil || rg.Granted()

	// A built-in role's body is attached only to a grant this request made,
	// never to a name a token carries from elsewhere.
	builtinRole := -1
	if rg.Granted() && rg.Role != nil {
		builtinRole = builtinRoleIndex(rg.Role.Name)
	}

	cbp, err := c.buildCBP(ctx, te, tokenNS, withBuiltins, builtinRole)
	if err != nil {
		return nil, nil, err
	}
	return cbp, te, nil
}

// tokenNamespace returns the record of te's namespace.
func (c *Core) tokenNamespace(ctx context.Context, te *logical.TokenEntry) (*namespace.Namespace, error) {
	tokenNS, err := c.NamespaceByID(ctx, te.NamespaceID)
	if err != nil {
		c.logger.Error("failed to fetch token namespace", logger.Err(err))
		return nil, ErrInternalError
	}
	if tokenNS == nil {
		c.logger.Error("failed to fetch token namespace", logger.Err(namespace.ErrNoNamespace))
		return nil, ErrInternalError
	}
	return tokenNS, nil
}

// lookupTokenEntry returns the request's token entry: the one already set on
// req (implicit auth sets it), or the one req.ClientToken names, which it then
// sets. Either way it is this request's own copy.
func (c *Core) lookupTokenEntry(ctx context.Context, req *logical.Request) (*logical.TokenEntry, error) {
	var te *logical.TokenEntry
	switch req.TokenEntry() {
	case nil:
		var err error
		te, err = c.LookupToken(ctx, req.ClientToken)
		if err != nil {
			// Authentication/authorization failures should return permission denied
			if errors.Is(err, ErrTokenNamespaceMismatch) ||
				errors.Is(err, ErrTokenNotFound) ||
				errors.Is(err, ErrTokenExpired) ||
				errors.Is(err, ErrOriginViolation) ||
				errors.Is(err, ErrTypeNotFound) {
				c.logger.Warn("token lookup failed", logger.Err(err))
				return nil, sdklogical.ErrPermissionDenied
			}
			c.logger.Error("failed to lookup token", logger.Err(err))
			return nil, ErrInternalError
		}
		req.SetTokenEntry(te)
	default:
		te = req.TokenEntry()
	}

	// Ensure the token is valid
	if te == nil {
		return nil, sdklogical.ErrPermissionDenied
	}
	return te, nil
}

// buildCBP compiles the CBP of te's policies, in te's namespace tokenNS,
// together with that namespace's built-in policies when withBuiltins is set,
// unless te is a root token. builtinRole is the index in builtinRoles of the
// built-in role this request was granted, or -1: its body, compiled in
// tokenNS like every other policy, is attached last.
//
// This is the one place the built-ins are attached. A reserved name on the
// token is dropped first: a built-in it names is attached anyway, by type, and
// a policy left under another reserved name is given to no request. The names
// are gathered into a slice of their own, since te.Policies may be a role's
// shared slice. Root is recognised by its canonical name, as the policy store
// resolves it.
func (c *Core) buildCBP(ctx context.Context, te *logical.TokenEntry, tokenNS *namespace.Namespace, withBuiltins bool, builtinRole int) (*CBP, error) {
	// A fixed buffer: the names reach the heap only past eight.
	var nbuf [8]string
	names := nbuf[:0]
	isRoot := false
	for _, name := range te.Policies {
		canonical, ok := logical.CanonicalPolicyName(name)
		if ok && isReservedPolicyName(canonical) {
			continue
		}
		if ok && canonical == "root" {
			isRoot = true
		}
		names = append(names, name)
	}

	tokenCtx := namespace.ContextWithNamespace(ctx, tokenNS)

	// Construct the corresponding CBP object. CBP construction should be
	// performed on the token's namespace.
	if c.policyStore == nil {
		c.logger.Error("policy store is unavailable")
		return nil, ErrInternalError
	}

	// Root is the whole grant on its own and admits no other policy beside it.
	// The built-ins are gathered into a fixed buffer so the slice need not
	// reach the heap: the three built-in policies and a built-in role's body.
	var buf [4]*Policy
	builtins := buf[:0]
	var err error
	if withBuiltins && !isRoot {
		builtins, err = c.policyStore.appendDefaultPolicies(tokenCtx, builtins)
		if err != nil {
			c.logger.Error("failed to fetch built-in policies", logger.Err(err))
			return nil, ErrInternalError
		}
		if builtinRole >= 0 {
			body, err := c.builtinRolePolicies.policy(tokenNS, builtinRole)
			if err != nil {
				c.logger.Error("failed to compile a built-in role", logger.Err(err))
				return nil, ErrInternalError
			}
			builtins = append(builtins, body)
		}
	}
	cbp, err := c.policyStore.cbpForNamespace(tokenCtx, names, builtins)
	if err != nil {
		c.logger.Error("failed to construct CBP", logger.Err(err))
		return nil, ErrInternalError
	}
	return cbp, nil
}

func (c *Core) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	// Check if the core is sealed
	if c.Sealed() {
		return logical.ErrorResponse(logical.ErrServiceUnavailable("Warden is sealed")), nil
	}

	// Check if the core has an active context
	if c.activeContext == nil || c.activeContext.Err() != nil {
		if c.standby.Load() {
			return nil, ErrStandby
		}
		return logical.ErrorResponse(logical.ErrServiceUnavailable("server context canceled")), nil
	}

	// Extract namespace header from HTTP request
	var nsHeader string
	if req.HTTPRequest != nil {
		nsHeader = req.HTTPRequest.Header.Get("X-Warden-Namespace")
	}

	// Sanitize the request path.
	// Preserve trailing slash for help operations so mount-root help works
	// (e.g., "azure/" needs the slash to match mount key "azure/" in the router).
	requestPath := req.Path
	if req.Operation != logical.HelpOperation {
		requestPath = strings.TrimSuffix(req.Path, "/")
	}

	// Resolve namespace from header and request path
	// /v1/ns1/sys/namespaces/test1 -> ns1/ and sys/namespaces/test1
	// /v1/sys/namespaces/test1 with X-Warden-Namespace=ns1 -> ns1/ and sys/namespaces/test1
	ns, trimmedPath := c.namespaceStore.ResolveNamespaceFromRequest(nsHeader, requestPath)
	if ns == nil {
		if trimmedPath != "" {
			c.logger.Warn("namespace resolution failed",
				logger.String("trimmed_path", trimmedPath),
				logger.String("namespace_header", nsHeader),
				logger.String("request_path", req.Path))
		}
		return logical.ErrorResponse(logical.ErrNotFound("namespace not found")), nil
	}

	// Check for restricted APIs in non-root namespaces
	if ns.ID != namespace.RootNamespaceID {
		if strings.HasPrefix(trimmedPath, "sys/") &&
			restrictedSysAPIs.HasPathSegments(trimmedPath[len("sys/"):]) {
			return logical.ErrorResponse(logical.ErrBadRequest("operation unavailable in namespaces")), nil
		}
	}

	// Set the resolved path (the path relative to the namespace)
	req.Path = trimmedPath

	ctx = namespace.ContextWithNamespace(ctx, ns)
	activeCtx, cancel := context.WithCancel(c.activeContext)
	defer cancel()

	go func(activeCtx context.Context, reqCtx context.Context) {
		select {
		case <-activeCtx.Done():
		case <-reqCtx.Done():
			cancel()
		}
	}(activeCtx, ctx)

	// Header-based routing has two cases driven by which X-Warden-* headers
	// are present:
	//
	//   X-Warden-Provider present (header-routing mode):
	//     Treat the request URL as the literal upstream API path. Synthesize
	//     the canonical <provider>/role/<role>/gateway/<api> shape before
	//     mount lookup. Reject against the system backend (the header isn't
	//     a routing override for system endpoints) and against SigV4-signed
	//     requests (mutating the URL would invalidate the client signature
	//     and the failure would look like an authentication bug).
	//
	//   X-Warden-Provider absent, X-Warden-Role present:
	//     Path-routing mode where the role header overrides any role baked
	//     into the URL. Rewrite the role segment in req.Path so the
	//     streaming backend's role parser sees the same role the auth
	//     resolver chooses (see isTransparentRequest).
	//
	// In both cases HTTPRequest.URL.Path is realigned with req.Path so
	// providers that read URL.Path directly see a consistent shape.
	if req.HTTPRequest != nil {
		provider := req.HTTPRequest.Header.Get("X-Warden-Provider")
		headerRole := req.HTTPRequest.Header.Get("X-Warden-Role")

		// The role is spliced into the path policies are matched against,
		// after the HTTP layer checked that path, so it must be a role name
		// and nothing that adds or walks a segment.
		if headerRole != "" && !validSysName(headerRole) {
			return logical.ErrorResponse(logical.ErrBadRequestf("invalid X-Warden-Role %.64q: %s", headerRole, sysNameRule)), nil
		}

		switch {
		case provider != "":
			if strings.HasPrefix(req.Path, "sys/") {
				return logical.ErrorResponse(logical.ErrBadRequest("X-Warden-Provider is not honored on system backend paths")), nil
			}
			if isSigV4Authorization(req.HTTPRequest.Header.Get("Authorization")) {
				return logical.ErrorResponse(logical.ErrBadRequest("X-Warden-Provider is not compatible with SigV4 authentication; use the mount's gateway URL /v1/<mount>/gateway/<api> instead")), nil
			}
			synthesized, err := synthesizeGatewayPath(provider, headerRole, req.Path)
			if err != nil {
				return logical.ErrorResponse(logical.ErrBadRequest(err.Error())), nil
			}
			req.Path = synthesized
			setRoutedPath(req.HTTPRequest.URL, "/v1/"+synthesized)

		case headerRole != "":
			rewritten := applyRoleHeader(req.Path, headerRole)
			if rewritten != req.Path {
				req.Path = rewritten
				setRoutedPath(req.HTTPRequest.URL, "/v1/"+rewritten)
			}
		}
	}

	// For help operations, mount-root paths (e.g., "azure") may arrive without
	// a trailing slash because path.Join in the API client strips them.
	// Use the silent MatchingMount to probe with a trailing slash first,
	// so MatchingBackend doesn't log a spurious error on the initial miss.
	if req.Operation == logical.HelpOperation && !strings.HasSuffix(req.Path, "/") {
		if c.router.MatchingMount(ctx, req.Path) == "" && c.router.MatchingMount(ctx, req.Path+"/") != "" {
			req.Path = req.Path + "/"
		}
	}
	matchingBackend := c.router.MatchingBackend(ctx, req.Path)
	if matchingBackend == nil {
		c.logger.Warn("no backend mounted at path",
			logger.String("full_req_path", req.HTTPRequest.URL.Path),
			logger.String("relative_req_path", req.Path),
			logger.String("namespace", ns.Path),
		)
		return logical.ErrorResponse(logical.ErrNotFoundf("no handler for path %q", req.Path)), nil
	}

	resp, err := c.handleCancelableRequest(ctx, req)
	req.SetTokenEntry(nil)
	return resp, err
}

// sigV4AuthorizationPrefixes enumerates the SigV4 dialects whose canonical
// request includes the URL path. If any of these appears as the Authorization
// scheme, the header-routing path mutation would invalidate the client's
// signature — so we reject the request loudly instead of letting it fail as
// a confusing 401.
var sigV4AuthorizationPrefixes = []string{
	"AWS4-HMAC-SHA256",
	"ACS3-HMAC-SHA256",
}

// isSigV4Authorization reports whether the Authorization header value looks
// like a SigV4-family signature.
func isSigV4Authorization(authz string) bool {
	for _, prefix := range sigV4AuthorizationPrefixes {
		if strings.HasPrefix(authz, prefix) {
			return true
		}
	}
	return false
}

// applyRoleHeader rewrites the role/<role>/gateway/ segments in front of the
// routed gateway to name the given role. The routed gateway is the first
// segment that is exactly "gateway" (mounts, namespaces and roles may not be
// named so), and the two segments before it must be "role" and a name: the
// "role/a/gateway/" inside a mount named "myrole/a", or a role/x/gateway/ in
// the API path of a request with no role segment, is left alone. A path with no
// such segment is returned unchanged.
func applyRoleHeader(path, role string) string {
	if role == "" {
		return path
	}
	rest, ok := framework.AfterGatewaySegment(path)
	if !ok || !strings.HasPrefix(rest, "/") {
		return path
	}
	// before is everything ahead of the gateway segment: ".../role/<name>".
	before := strings.TrimSuffix(path[:len(path)-len(rest)-len("gateway")], "/")
	slash := strings.LastIndexByte(before, '/')
	if slash < 0 || slash == len(before)-1 {
		return path
	}
	head := before[:slash]
	if head != "role" && !strings.HasSuffix(head, "/role") {
		return path
	}
	return head + "/" + role + "/gateway" + rest
}

// setRoutedPath gives u the routed path a routing header produced, and keeps
// the client's escaping of what follows the gateway segment, which neither
// rewrite changes. RawPath is set only while it is a valid encoding of the new
// Path, and cleared otherwise, as before; a request with no escape in its path
// allocates nothing more.
func setRoutedPath(u *url.URL, routed string) {
	rawPath := ""
	if u.RawPath != "" {
		if tail, ok := framework.AfterGatewaySegment(routed); ok {
			// Read off the path the client sent, before it is replaced.
			if escaped, ok := framework.EscapedTail(u, tail); ok {
				rawPath = routed[:len(routed)-len(tail)] + escaped
			}
		}
	}
	u.Path, u.RawPath = routed, rawPath
	if rawPath != "" && u.EscapedPath() != rawPath {
		u.RawPath = ""
	}
}

// synthesizeGatewayPath builds the canonical gateway path from a provider
// mount value and optional role. The result matches the shape the router
// and streaming backend expect:
//
//	role present: <provider>/role/<role>/gateway/<api>
//	role empty:   <provider>/gateway/<api>
//
// One leading and one trailing slash on the provider value are tolerated
// and stripped. Empty path segments and bare "." and ".." segments are
// rejected: the result is the path policies are matched against.
// Whether the resolved mount exists is the caller's concern (the router's
// existing 404 path handles that).
func synthesizeGatewayPath(provider, role, apiPath string) (string, error) {
	provider = strings.TrimSuffix(provider, "/")
	provider = strings.TrimPrefix(provider, "/")
	if provider == "" {
		return "", fmt.Errorf("X-Warden-Provider value is empty")
	}
	for _, seg := range strings.Split(provider, "/") {
		if seg == "" {
			return "", fmt.Errorf("X-Warden-Provider value contains an empty path segment")
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("X-Warden-Provider value contains a dot segment")
		}
	}

	apiPath = strings.TrimPrefix(apiPath, "/")

	var b strings.Builder
	b.WriteString(provider)
	b.WriteString("/")
	if role != "" {
		b.WriteString("role/")
		b.WriteString(role)
		b.WriteString("/")
	}
	b.WriteString("gateway/")
	b.WriteString(apiPath)
	return b.String(), nil
}

// statusClientClosedRequest is nginx's non-standard 499 "Client Closed
// Request": the client disconnected before any response was written. It has no
// net/http constant.
const statusClientClosedRequest = 499

// streamedStatusCode resolves the status code to record for a streamed
// response. It returns the code the writer actually captured; when nothing was
// ever written to the client (captured == 0), it derives a code from why the
// stream ended so the audit distinguishes an aborted stream from an unknown
// outcome: a canceled context (client hung up) → 499, a deadline (upstream
// timeout) → 504. If nothing was written and there is no context error, the
// outcome is genuinely unknown and 0 is preserved.
func streamedStatusCode(captured int, ctxErr error) int {
	if captured != 0 {
		return captured
	}
	switch {
	case errors.Is(ctxErr, context.Canceled):
		return statusClientClosedRequest
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return http.StatusGatewayTimeout
	}
	return captured
}

func (c *Core) handleCancelableRequest(ctx context.Context, req *logical.Request) (resp *logical.Response, err error) {
	// MountPoint will not always be set at this point, so we ensure the req contains it
	req.MountPoint = c.router.MatchingMount(ctx, req.Path)
	// Routing rewrites req.Path; the gateway failure hook needs the original.
	routePath := req.Path

	err = c.PopulateTokenEntry(ctx, req)
	if err != nil {
		return nil, err
	}

	var auth *logical.Auth
	var te *logical.TokenEntry

	if c.isLoginRequest(ctx, req) {
		resp, auth, err = c.handleLoginRequest(ctx, req, false)
		te = req.TokenEntry()
	} else {
		resp, auth, err = c.handleNonLoginRequest(ctx, req)
		te = req.TokenEntry()
	}

	if resp != nil && resp.Streamed {
		if srw, ok := req.ResponseWriter.(*logical.StatusRecordingWriter); ok {
			var ctxErr error
			if req.HTTPRequest != nil {
				ctxErr = req.HTTPRequest.Context().Err()
			}
			resp.StatusCode = streamedStatusCode(srw.StatusCode(), ctxErr)
		}
	}

	// A gateway request Warden failed itself is answered in the owning
	// provider's native wire format when the provider renders one. Done before
	// the audit so the audit records what the client actually receives.
	resp, err = c.renderGatewayFailure(ctx, req, routePath, resp, err)

	// Create an audit trail of the response
	auditEntry := c.buildResponseAuditEntry(ctx, req, resp, auth, te, err)
	if auditOK, auditErr := c.auditManager.LogResponse(ctx, auditEntry); auditErr != nil {
		c.logger.Error("failed to audit response",
			logger.String("path", req.Path),
			logger.Err(auditErr),
		)
		// For non-streaming requests, audit failure = request failure
		if !req.Streamed {
			return nil, ErrInternalError
		}
	} else if !auditOK && !req.Streamed && !req.StreamUnauthenticated {
		// For non-streaming requests, block if no audit devices are configured.
		// Streaming requests are allowed through even without auditing because:
		// 1. The connection may already be established with data flowing
		// 2. Abruptly terminating would be more disruptive than missing audit
		// 3. The audit failure is still logged for operator awareness
		c.logger.Warn("response blocked: no audit devices configured",
			logger.String("path", req.Path),
		)
		return nil, ErrInternalError
	}

	return resp, err
}

func (c *Core) isLoginRequest(ctx context.Context, req *logical.Request) bool {
	return c.router.LoginPath(ctx, req.Path)
}

// handleLoginRequest is used to handle a login request, which is an
// unauthenticated request to the backend.
func (c *Core) handleLoginRequest(ctx context.Context, req *logical.Request, isInternalLogin bool) (retResp *logical.Response, retAuth *logical.Auth, retErr error) {

	req.Unauthenticated = true

	entry := c.router.MatchingMountEntry(ctx, req.Path)
	if entry != nil {
		// Set here so the audit log has it even if authorization fails
		req.MountType = entry.Type
		req.MountClass = entry.Class
		req.MountAccessor = entry.Accessor
	}

	// Parse request body before CheckToken since req.Data may be used during token validation.
	//
	// An internal login is exempt: its Data is not the caller's, it is the credential
	// this request's own implicit auth extracted, and the HTTP request it carries
	// belongs to the gateway call that triggered the login. Parsing here would merge
	// that caller's query params and body keys into the resolved map — a body of
	// {"jwt":"other"} would pick the credential the login admits, through a channel
	// that never reaches req.Path and so is invisible to both policy and the audit
	// log.
	if !isInternalLogin {
		if err := c.parseRequestBody(req); err != nil {
			return logical.ErrorResponse(err), nil, nil
		}
	}

	// Do an unauth check.
	var auth *logical.Auth
	//var cbp *CBP
	//var te *logical.TokenEntry
	var ctErr error
	auth, _, _, ctErr = c.CheckToken(ctx, req, true)

	if ctErr != nil {
		// If it is an internal error we return that, otherwise we
		// return invalid request so that the status codes can be correct
		var errType error
		switch ctErr {
		case ErrInternalError, sdklogical.ErrPermissionDenied:
			errType = ctErr
		default:
			errType = sdklogical.ErrInvalidRequest
		}

		// Audit the failed request
		auditEntry := c.buildRequestAuditEntry(ctx, req, auth, nil, ctErr)
		if _, auditErr := c.auditManager.LogRequest(ctx, auditEntry); auditErr != nil {
			c.logger.Error("failed to audit login request error",
				logger.String("path", req.Path),
				logger.Err(auditErr),
			)
		}

		if errType != nil {
			retErr = multierror.Append(retErr, errType)
		}

		// Build the error response
		var resp *logical.Response
		if ctErr == ErrInternalError {
			resp = nil
		} else {
			resp = logical.ErrorResponse(logical.ErrInternal(ctErr.Error()))
		}

		// No response audit here, for the same reason as the token-check denial
		// below: handleCancelableRequest audits the response of every request it
		// handles, so auditing here too would record this one twice.
		//
		// The other caller — the transparent-auth internal login — audits no
		// response at all, so this branch would have been that sub-request's only
		// response entry. Removing it matches how a *successful* internal login
		// already behaves (a request entry, no response entry), so the asymmetry
		// predates this and is not introduced by dropping the call.
		//
		// This branch is unreachable today in any case: CheckToken is called here
		// with unauth=true, which swallows every token/CBP fetch error and skips
		// the policy gate entirely, and its remaining exits need a backend that
		// either declares an ExistenceCheck (none does) or lists one path as both
		// Root and Unauthenticated (none does). It is kept rather than deleted so
		// that if a future backend makes it live, it fails as one audit entry
		// rather than silently as two.
		if ctErr == ErrInternalError {
			return nil, auth, retErr
		}
		return resp, auth, retErr
	}

	// Create an audit trail of the request
	auditEntry := c.buildRequestAuditEntry(ctx, req, auth, nil, nil)
	if auditOK, auditErr := c.auditManager.LogRequest(ctx, auditEntry); auditErr != nil {
		c.logger.Error("failed to audit login request",
			logger.String("path", req.Path),
			logger.Err(auditErr),
		)
		return nil, nil, ErrInternalError
	} else if !auditOK {
		c.logger.Warn("login request blocked: no audit devices configured",
			logger.String("path", req.Path),
		)
		return nil, nil, ErrInternalError
	}

	// A JWT a login signs (an OIDC mount's client assertion at callback) is
	// recorded with this request's entry. An internal login runs inside a
	// gateway request, for a transparent method that signs nothing, so it
	// attaches nothing.
	routeCtx := ctx
	if !isInternalLogin {
		routeCtx = credential.WithAssertionOrigin(ctx, auditEntry)
	}

	// Route the request
	resp, routeErr := c.doRouting(routeCtx, req)

	// If the response generated an authentication, then generate the token.
	// Transparent token types are reserved for the internal gateway auth flow
	// — reject explicit login attempts early. The set of transparent types is
	// determined by the registry rather than a hardcoded list so adding a new
	// transparent auth method does not require touching this guard.
	if resp != nil && resp.Auth != nil {
		if !isInternalLogin && c.tokenStore.IsTransparentType(resp.Auth.TokenType) {
			return logical.ErrorResponse(logical.ErrBadRequest("explicit login is not supported for transparent auth methods; clients authenticate implicitly via gateway requests")), nil, nil
		} else {
			respTokenCreate, errCreateToken := c.LoginCreateToken(ctx, req, resp)
			if errCreateToken != nil {
				return respTokenCreate, nil, errCreateToken
			}
			resp = respTokenCreate
			resp.MountClass = req.MountClass
		}
	}

	if routeErr != nil {
		retErr = multierror.Append(retErr, routeErr)
	}

	return resp, auth, routeErr
}

func (c *Core) LoginCreateToken(ctx context.Context, req *logical.Request, resp *logical.Response) (*logical.Response, error) {
	auth := resp.Auth

	// Prevent internal policies from being assigned to tokens.
	if err := logical.ValidateAssignablePolicies(auth.Policies); err != nil {
		return logical.ErrorResponse(logical.ErrForbidden(err.Error())), sdklogical.ErrInvalidRequest
	}

	// req.MountAccessor is populated by handleLoginRequest from the routed
	// mount entry. Carry it through so transparent token types can fold it
	// into their cache key (prevents cross-mount cache contamination when
	// two mounts of the same auth type are presented the same credential).
	var mountAccessor string
	if req != nil {
		mountAccessor = req.MountAccessor
	}

	if auth.Admission != nil {
		c.setAdmissionMount(ctx, req, auth.Admission)
	}

	// Only a ticket carries a key binding: a token of any other type issued
	// for a bound admission would be a bearer token, silently.
	if auth.Admission != nil && auth.Admission.Binding != nil && auth.TokenType != TypeTicketToken {
		c.logger.Error("a login bound to a key must issue a ticket",
			logger.String("token_type", auth.TokenType), logger.String("mount_accessor", mountAccessor))
		return logical.ErrorResponse(logical.ErrInternal("failed to generate token")), ErrInternalError
	}

	// A login is an admission: the token carries no role and no credential
	// spec, which are granted per request.
	now := time.Now()
	authData := logical.AuthData{
		PrincipalID:   auth.PrincipalID,
		ExpireAt:      now.Add(auth.TokenTTL),
		Policies:      auth.Policies,
		ClientIP:      auth.ClientIP,
		TokenValue:    auth.ClientToken,
		MountAccessor: mountAccessor,
		Actors:        auth.Actors,
		Metadata:      auth.Metadata,
		Admission:     auth.Admission,
	}

	// The issued entry may not be the one authData describes: a transparent
	// token already cached for this credential and mount is returned instead,
	// with its own admission. Anything read after this point is read from
	// tokenValue, never from auth.
	tokenValue, err := c.tokenStore.GenerateToken(ctx, auth.TokenType, &authData)

	if err != nil {
		// Named fields only: authData carries the login credential itself in
		// TokenValue (the caller's JWT, or a certificate fingerprint) and the
		// login claims in Metadata, neither of which belongs in a log.
		fields := []logger.TypedField{
			logger.Err(err),
			logger.String("token_type", auth.TokenType),
			logger.String("principal_id", authData.PrincipalID),
			logger.String("mount_accessor", authData.MountAccessor),
		}
		if ns, nsErr := namespace.FromContext(ctx); nsErr == nil {
			fields = append(fields, logger.String("namespace", ns.Path))
		}
		c.logger.Error("Failed to generate token", fields...)
		return logical.ErrorResponse(logical.ErrInternal("failed to generate token")), ErrInternalError
	}

	data := map[string]any{
		"token_type":     tokenValue.Type,
		"expire_at":      tokenValue.ExpireAt,
		"bound_ip":       tokenValue.CreatedByIP,
		"token_id":       tokenValue.ID,
		"token_assessor": tokenValue.Accessor,
		"namespace":      tokenValue.NamespacePath,
		"principal_id":   tokenValue.PrincipalID,
		"data":           tokenValue.Data,
		"policies":       tokenValue.Policies,
	}

	maps.Copy(resp.Data, data)

	// Remove internal fields that were needed for token generation
	// but should not be exposed to the client.
	delete(resp.Data, "fingerprint")

	resp.StatusCode = http.StatusCreated

	return resp, nil
}

// setAdmissionMount completes adm with what only core knows about the
// admitting mount, once per admission (a login, or a discovery admission),
// before the admission is shared: its accessor, the alias its credential
// presents, and its path relative to the namespace. An admission that arrives
// already completed is kept as it is.
//
// The alias is derived under the naming in force now, so a change to the
// mount's alias_name_source reaches credentials admitted afterwards. An alias
// that cannot be derived is left empty and logged once per mount; it never
// fails a login.
//
// MountPath is the form a selector pins: req.MountPoint carries the namespace
// prefix, which is cut off. When the mount cannot be named (no request, no
// namespace, a mount point outside the namespace) MountPath stays empty and
// the "mount" fact is absent, so no rule pinning a mount matches.
func (c *Core) setAdmissionMount(ctx context.Context, req *logical.Request, adm *logical.Admission) {
	if adm.MountPath != "" || adm.MountAccessor != "" || adm.AliasName != "" {
		c.logger.Warn("admission already names its mount; keeping it",
			logger.String("mount_path", adm.MountPath))
		return
	}
	var mountPoint string
	if req != nil {
		mountPoint = req.MountPoint
		adm.MountAccessor = req.MountAccessor
	}
	if n := adm.Mount.Load(); n != nil && n.AliasSource != "" {
		adm.AliasName = adm.DeriveAlias(n)
		if adm.AliasName == "" {
			c.logAliasUnderivedOnce(adm.MountAccessor, mountPoint, n.AliasSource)
		}
	}
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		c.logger.Warn("admission mount left unnamed: no namespace in context",
			logger.String("mount_point", mountPoint))
		return
	}
	rel, ok := strings.CutPrefix(mountPoint, ns.Path)
	if !ok || rel == "" {
		c.logger.Warn("admission mount left unnamed: mount point is not inside the namespace",
			logger.String("mount_point", mountPoint),
			logger.String("namespace", ns.Path))
		return
	}
	adm.MountPath = rel
}

// logAliasUnderivedOnce logs, once per mount accessor, that a credential the
// mount admitted carries no usable value for its alias source: the fact is
// absent, not a scalar, empty, too long, or not printable. Such a credential
// has no native identity; the login itself is not refused.
func (c *Core) logAliasUnderivedOnce(accessor, mountPoint, source string) {
	if _, seen := c.aliasUnderivedLogged.LoadOrStore(accessor, struct{}{}); seen {
		return
	}
	c.logger.Warn("credential admitted without a native identity: its alias source yields no usable value; "+
		"check alias_name_source on the mount (logged once per mount)",
		logger.String("mount_point", mountPoint),
		logger.String("mount_accessor", accessor),
		logger.String("alias_name_source", source))
}

func (c *Core) doRouting(ctx context.Context, req *logical.Request) (resp *logical.Response, err error) {
	if req.Streamed {
		defer c.recoverAbortedStream(ctx, req, &resp, &err)
	}
	return c.router.Route(ctx, req)
}

// What cut a streamed response, in the server log.
const (
	streamCutByClient   = "client"
	streamCutByTimeout  = "timeout"
	streamCutByUpstream = "upstream"
)

// recoverAbortedStream is deferred around the backend of a streamed request. A
// backend that has started a response and cannot finish it panics with
// http.ErrAbortHandler, as httputil.ReverseProxy does when copying the body
// fails. That panic alone is stopped here: the request goes on as a streamed
// one, and the HTTP layer aborts the response once core is done with it. Any
// other panic goes on unchanged.
//
// A response with no end of its own ends at its time limit, so that is not an
// interruption.
func (c *Core) recoverAbortedStream(ctx context.Context, req *logical.Request, resp **logical.Response, err *error) {
	r := recover()
	if r == nil {
		return
	}
	if r != http.ErrAbortHandler {
		panic(r)
	}
	*resp, *err = &logical.Response{Streamed: true}, nil

	cause := streamInterruptCause(ctx, req)
	if req.OpenEnded && cause == streamCutByTimeout {
		return
	}
	req.Interrupted = true

	log := c.logger.Warn
	if cause == streamCutByClient {
		log = c.logger.Debug
	}
	log("streamed response interrupted",
		logger.String("cause", cause),
		logger.String("mount", req.MountPoint),
		logger.String("path", req.AuditPath),
		logger.String("request_id", req.RequestID))
}

// streamInterruptCause says what most likely cut a streamed response. It is a
// best effort: a client that stops reading, for one, can be seen as a timeout.
//
// ctx is the context the request came with, which the HTTP server cancels when
// the client goes away. The request's own context is the one the backend
// forwarded with. The backend cancels it on return, whatever happened, so only
// its deadline says anything.
func streamInterruptCause(ctx context.Context, req *logical.Request) string {
	switch {
	case ctx.Err() != nil:
		return streamCutByClient
	case req.HTTPRequest != nil && errors.Is(req.HTTPRequest.Context().Err(), context.DeadlineExceeded):
		return streamCutByTimeout
	default:
		return streamCutByUpstream
	}
}

// readGatewayPath reads the path of a streaming request the way the gateway
// routes do and records it on req, with what the router said about the mount:
// whether its backend routes paths with a role, and whether its path or its
// namespace's has a segment that starts with "gateway". Nothing is allocated.
//
// The mount must be in the request's namespace. A URL names the namespace
// first, so only X-Warden-Provider can name a mount below it; that is a 400. Any
// other path that does not start with its mount is an internal error.
//
// A provider forwards what follows the first segment "gateway" of the URL, so
// that segment must be the one routed. A URL with one before it, as its role or
// in the name of a mount or a namespace, is a 400.
func readGatewayPath(ctx context.Context, req *logical.Request, entry *MountEntry, roleRoute, gatewayNamed bool) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil || entry == nil {
		return ErrInternalError
	}
	if entry.NamespaceID != ns.ID {
		return logical.ErrBadRequestf("the mount is in namespace %q: name the namespace in X-Warden-Namespace, and the mount alone in X-Warden-Provider",
			entry.Namespace().Path)
	}
	rel, ok := strings.CutPrefix(req.Path, req.MountPoint)
	if !ok {
		return ErrInternalError
	}

	role, tail, ok := framework.SplitGatewayPath(rel)
	if !ok || (role != "" && !roleRoute) {
		req.SetGatewayPath(logical.GatewayPath{Shape: logical.GatewayShapeOther})
		return nil
	}
	if req.HTTPRequest != nil {
		// The URL keeps the trailing slash req.Path lost.
		forwarded, _ := framework.AfterGatewaySegment(req.HTTPRequest.URL.Path)
		if rest, same := strings.CutPrefix(forwarded, tail[len("gateway"):]); !same || (rest != "" && rest != "/") {
			return logical.ErrBadRequest(`the URL has a segment "gateway" before its gateway segment: call /v1/<mount>/gateway/<api>, or /v1/<mount>/role/<role>/gateway/<api> with a role of another name`)
		}
	}
	shape := logical.GatewayShapeShort
	if role != "" {
		shape = logical.GatewayShapeRole
	}
	req.SetGatewayPath(logical.GatewayPath{
		Shape:        shape,
		RoleRoute:    roleRoute,
		GatewayNamed: gatewayNamed,
		Head:         req.Path[:len(req.Path)-len(rel)],
		Role:         role,
		Tail:         tail,
	})
	return nil
}

func (c *Core) handleNonLoginRequest(ctx context.Context, req *logical.Request) (retResp *logical.Response, retAuth *logical.Auth, retErr error) {
	entry := c.router.MatchingMountEntry(ctx, req.Path)
	if entry != nil {
		// Set here so the audit log has it even if authorization fails
		req.MountType = entry.Type
		req.MountClass = entry.Class
		req.MountAccessor = entry.Accessor
		req.MountPoint = entry.Path
	}

	// An identity path authorizes on the presented credential, with no role:
	// implicit auth and minting are skipped below, and without a service
	// token the role-less leg admits it before CheckToken. The request and
	// one discovery memo ride ctx, so the handler reuses those admissions.
	// Only the system backend declares identity paths (validateIdentityPaths),
	// so every other mount, gateway traffic first, skips the lookup.
	identityPath := req.HTTPRequest != nil && entry != nil &&
		(entry.Class == mountClassSystem || entry.Class == mountClassNSSystem) &&
		c.router.IdentityPath(ctx, req.Path)

	// Parse request body before CheckToken since req.Data may be used during policy evaluation.
	// Help requests are never streaming - they should return help text, not proxy upstream.
	isStreaming := c.isStreamingRequest(ctx, req.Path) && req.Operation != logical.HelpOperation

	// Resolved once, for policy (request.data_plane) and for the non-streaming
	// branch's implicit auth and ticket admission below.
	surface, dataPlane := c.dataPlane(ctx, req, entry, isStreaming)
	req.DataPlane = dataPlane

	// The ancestor a raw credential is checked in, when the request names one
	// (X-Warden-Auth-Namespace); nil for the request's own namespace.
	authNS, err := c.authNamespace(ctx, req, dataPlane)
	if err != nil {
		return logical.ErrorResponse(err), nil, nil
	}
	if identityPath {
		ctx = withDiscoveryRequest(ctx, req.HTTPRequest, authNS)
	}

	// Whether this mount is a protected resource — i.e. whether a user
	// credential can be presented at all. Resolved inside the streaming branch
	// below, but declared here so the policy-denial path can read it: a deny
	// that a user might remedy is answered with a challenge only when there is
	// somewhere to send the client.
	var userLegMount bool

	if !isStreaming {
		if err := c.parseRequestBody(req); err != nil {
			return logical.ErrorResponse(err), nil, nil
		}

		// A provider's transparent surface is not only its streaming gateway:
		// an access backend serves its access/ paths as ordinary requests. When
		// the provider authenticates this path implicitly, the agent credential
		// is extracted and logged in exactly as on a gateway path, the provider's
		// own auto_auth_path taking precedence over the namespace's below.
		provider, authRole, providerAuth := c.providerTransparentSurface(req, surface)
		if providerAuth {
			req.ClientToken, _ = provider.ExtractTokens(req.HTTPRequest, false)
		} else {
			req.ClientToken = extractToken(req.HTTPRequest)
		}

		// A ticket is admitted before anything else looks at the credential,
		// whatever surface the request is on (admitTicket). An access path is
		// its provider's surface for a ticket on either header: X-Warden-Token
		// opts out of implicit auth, not out of the surface.
		if refusal := c.admitTicket(ctx, req, identityPath, true, func() (string, bool, func(error) *logical.Response) {
			if surface != nil {
				return providerTicketSurface(req, surface, noRoleSelectedAccess)()
			}
			return c.operationsTicketSurface(ctx, req)()
		}); refusal != nil {
			return refusal, nil, nil
		}

		if providerAuth && req.TokenEntry() == nil {
			if failure := c.authenticateImplicitly(ctx, req, provider, authRole, noRoleSelectedAccess); failure != nil {
				return failure, nil, nil
			}
		}

		// Transparent operations: implicit auth on non-gateway endpoints.
		// Triggered when there's no explicit X-Warden-Token but an auth path
		// is configured on the namespace. The Authorization: Bearer value is
		// treated as a JWT credential, not a Warden token, unless it is a
		// ticket, which admitTicket admitted above.
		// Role precedence: ?role= query param > X-Warden-Role header
		// (operationsRole). There is no provider here, so no default_role: a
		// request selecting neither is refused before its credential is
		// admitted.
		if !providerAuth && !identityPath && req.TokenEntry() == nil && req.HTTPRequest != nil && req.HTTPRequest.Header.Get("X-Warden-Token") == "" {
			// The credential is checked in the request's namespace, or in the
			// ancestor it names, whose auto_auth_path admits it; the token it
			// gets is that namespace's, as a ticket is its issuer's.
			ns, _ := namespace.FromContext(ctx)
			authCtx := ctx
			if authNS != nil && ns != nil && authNS.ID != ns.ID {
				ns, authCtx = authNS, namespace.ContextWithNamespace(ctx, authNS)
			}
			var mount *MountEntry
			var named string
			if ns != nil {
				mount, named = c.namespaceAuthMount(authCtx, ns)
			}
			if named == "" && authNS != nil {
				return logical.ErrorResponse(logical.ErrBadRequestf("%s names namespace %q, which sets no auto_auth_path",
					logical.HeaderWardenAuthNamespace, req.HTTPRequest.Header.Get(logical.HeaderWardenAuthNamespace))), nil, nil
			}
			if named != "" {
				authRole := c.operationsRole(ctx, req)
				var err error
				if mount == nil {
					err = autoAuthUnresolvable(req, authRole)
				} else {
					err = c.performImplicitAuth(authCtx, req, authRoutePrefix+mount.Path, authRole)
				}
				if err != nil {
					// No credential, or no role: a scanner or a health check
					// in a namespace with an auto_auth_path, as a permission
					// denial is, kept out of the operational log's warnings.
					log := c.logger.Warn
					if errors.Is(err, errNoImplicitCredential) || errors.Is(err, errNoRoleSelected) {
						log = c.logger.Debug
					}
					fields := []logger.TypedField{
						logger.Err(err),
						logger.String("path", req.Path),
						logger.String("auth_namespace", ns.Path),
					}
					// A refusal at the mount names it, with its method;
					// anything else, the path the namespace names.
					if mount := authMountFields(err); mount != nil {
						fields = append(fields, mount...)
					} else {
						fields = append(fields, logger.String("auth_path", named))
					}
					log("transparent operations auth failed", fields...)
					return implicitAuthFailure(err, noRoleOperationsMessage(req)), nil, nil
				}
			}
		}
	} else {
		req.Streamed = true

		// Shed the listener's write deadline for the whole of this request. It
		// is armed when request headers are read and absolute from that
		// moment, so on a streaming path it caps the proxied call itself: a
		// response over it dies with a bare EOF and no status, and a stream is
		// truncated mid-flight. The mount's own timeout is the real ceiling
		// for this traffic. Control-plane requests take the branch above and
		// keep their caps.
		if err := logical.ClearStreamWriteDeadline(req.ResponseWriter); err != nil {
			c.logger.Warn("could not clear connection write deadline for streaming request",
				logger.Err(err),
				logger.String("path", req.Path),
			)
		}

		// The read deadline gets a window rather than a clear, because the
		// body buffering below runs BEFORE the caller is authenticated: the
		// stream-body parser, the MCP extractor and the reader of a push's head
		// read it, and the mount timeout that would otherwise bound them is not armed
		// until the backend handler runs. Clearing it here would let an
		// unauthenticated client dribble a body forever, holding a goroutine
		// and a buffer with nothing to push back. The window is generous
		// enough for a legitimately slow upload of a capped body and is
		// removed as soon as the body is in hand.
		//
		// This is also why the clear cannot live in the providers' gateway
		// handlers, where the plan first put it: by the time one runs, the
		// body has already been read under whatever deadline was in force.
		c.setStreamReadWindow(req, time.Now().Add(streamBodyBufferTimeout))

		// Set AuditPath for consistent audit logging between request and response entries.
		// For streaming requests, this is the path relative to the mount point
		// (e.g., "role/operator/gateway/v1/...") before routing transforms req.Path.
		if req.MountPoint != "" {
			req.AuditPath = strings.TrimPrefix(req.Path, req.MountPoint)
		} else {
			req.AuditPath = req.Path
		}

		matchingBackend, roleRoute, gatewayNamed := c.router.MatchingGatewayBackend(ctx, req.Path)
		if matchingBackend == nil {
			c.logger.Warn("no backend mounted at path",
				logger.String("full_req_path", req.HTTPRequest.URL.Path),
				logger.String("relative_req_path", req.Path),
			)
			return logical.ErrorResponse(logical.ErrNotFoundf("no handler for path %q", req.Path)), nil, logical.ErrNotFoundf("no handler for path %q", req.Path)
		}

		// How the path reads is recorded before any credential is looked at:
		// policy is asked about no streaming request without it.
		if err := readGatewayPath(ctx, req, entry, roleRoute, gatewayNamed); err != nil {
			if errors.Is(err, ErrInternalError) {
				c.logger.Error("streaming request does not match its mount",
					logger.String("path", req.Path),
					logger.String("mount_point", req.MountPoint),
				)
				return nil, nil, err
			}
			return logical.ErrorResponse(err), nil, nil
		}

		// A gateway removes the headers Connection names before it forwards a
		// request, so the upstream would get this body without the label core
		// and the provider read it by. Checked for every backend and every
		// body, parsed here or not: some are judged by their label alone.
		if req.HTTPRequest != nil && upstreamsdk.NamedByConnection(req.HTTPRequest.Header, "Content-Type") {
			return logical.ErrorResponse(errConnectionNamesContentType), nil, nil
		}

		// Opt-in body parsing for streaming requests.
		// Backends that implement StreamBodyParser and return true get req.Data
		// populated before policy evaluation. The body is restored after parsing
		// so the streaming handler can still read it.
		if parser, ok := matchingBackend.(logical.StreamBodyParser); ok && parser.ShouldParseStreamBody(req.HTTPRequest) {
			if err := c.parseRequestBodyLimit(req, streamBodyParseLimit(matchingBackend, req.HTTPRequest), true); err != nil {
				return logical.ErrorResponse(err), nil, nil
			}
		}

		// MCP body-authoritative policy enforcement: when the routed
		// backend opts into logical.MCPPolicyEnforced, buffer the
		// request body and strict-parse it into a descriptor before
		// CheckToken runs. The extractor restores the body so the
		// downstream proxy reads it unchanged. Non-MCP backends fail
		// the type assertion and skip the extractor entirely.
		c.extractMCPDescriptor(ctx, req, matchingBackend)

		// The head of a git push is read here for the same reason, under the same
		// window. The pack behind it streams.
		if err := extractGitPush(req, matchingBackend); err != nil {
			return logical.ErrorResponse(err), nil, nil
		}

		// The body is in hand, so the window closes: from here the response
		// may stream for as long as the mount allows, and an armed read
		// deadline would tear it down even while idle — net/http reads the
		// connection in the background once the body is drained and cancels
		// the request context when that read fails.
		c.setStreamReadWindow(req, time.Time{})

		// Resolve the secondary (user) auth config once, before extraction:
		// whether this mount is a protected resource decides how the extractor
		// reads Authorization. On a mount with no effective user_auth_path the
		// rule collapses to the pre-0.20 behaviour and userCred stays empty.
		userAuthPath, userAuthRefusal := c.resolveUserAuthConfig(ctx, matchingBackend)
		userLeg := userAuthPath != ""
		userLegMount = userLeg

		// Reject the one genuinely ambiguous credential combination rather than
		// resolving it silently. X-Warden-Token is the operator credential and
		// never carries a user (see logical.ExtractTokensDefault), while on a
		// protected-resource mount Authorization is where the user rides. A
		// request bearing both is mixing the operator and workload surfaces:
		// whichever way the provider's precedence falls, one of the two
		// credentials gets dropped without comment. Say so instead.
		//
		// Presenting X-Warden-Token alone stays valid — that is explicit
		// (non-transparent) agent auth, and it works here exactly as it does on
		// a mount that is not a protected resource.
		if userLeg && req.HTTPRequest != nil &&
			req.HTTPRequest.Header.Get(logical.HeaderWardenToken) != "" &&
			req.HTTPRequest.Header.Get("Authorization") != "" {
			c.logger.Warn("ambiguous credentials on a protected-resource mount",
				logger.String("path", req.Path),
				logger.String("request_id", req.RequestID),
			)
			return logical.ErrorResponse(logical.ErrBadRequest(
				"X-Warden-Token cannot be combined with an Authorization credential on a mount " +
					"with user_auth_path: it is the operator credential and carries no user principal. " +
					"Present the agent via X-Warden-Agent-Token or a client certificate to let " +
					"Authorization carry the user, or drop the Authorization header.")), nil, nil
		}

		var userCred string
		req.ClientToken, userCred = matchingBackend.ExtractTokens(req.HTTPRequest, userLeg)

		// A ticket is admitted before anything else looks at the credential
		// (admitTicket); implicit auth below then has nothing to do.
		if refusal := c.admitTicket(ctx, req, identityPath, false,
			providerTicketSurface(req, matchingBackend, noRoleSelectedGateway)); refusal != nil {
			return refusal, nil, nil
		}

		// Check for unauthenticated paths on streaming backends.
		//
		// A user credential is what makes passthrough unsafe: it would skip
		// CheckToken, minting, user capture and audit for a principal we must
		// record. A credential-less probe mints and injects nothing, so it
		// still passes through — git's opening info/refs carries no
		// Authorization and needs the upstream's challenge to learn to retry
		// with one. Providers declaring unauthenticated paths must therefore
		// surface Authorization-borne user credentials from ExtractTokens.
		//
		// A client certificate is a credential too when the provider's auth
		// mount reads it and the request names its role: git's request is then
		// authenticated rather than passed through, and needs no password
		// (gitCertAgentReady). A certificate alone is not: for git the role
		// rides in the Basic username, which only a challenge brings.
		if req.ClientToken == "" && userCred == "" {
			if tmp, ok := matchingBackend.(logical.TransparentModeProvider); ok {
				relativePath := req.Path
				if req.MountPoint != "" {
					relativePath = strings.TrimPrefix(req.Path, req.MountPoint)
				}
				if tmp.IsUnauthenticatedPath(req.HTTPRequest, relativePath) {
					if c.gitCertAgentReady(ctx, req, matchingBackend, userLeg) {
						c.logger.Trace("git request carries a certificate agent and names its role: authenticating it rather than passing it through",
							logger.String("path", req.Path),
						)
					} else {
						req.StreamUnauthenticated = true
						c.logger.Trace("unauthenticated streaming request",
							logger.String("path", req.Path),
						)
					}
				}
			}
		}

		// Perform implicit auth if needed
		// Skip if already marked as unauthenticated (handled above), and on an
		// identity path, which takes no role (the role-less leg admits it).
		if !req.StreamUnauthenticated && !identityPath && req.TokenEntry() == nil {
			if isTransparent, role := c.isTransparentRequest(req, matchingBackend); isTransparent {
				if failure := c.authenticateImplicitly(ctx, req, matchingBackend, role, noRoleSelectedGateway); failure != nil {
					return failure, nil, nil
				}
			}
		}

		// Secondary transparent authentication: validate the per-request USER
		// principal (identity only) already extracted above, when the provider
		// or namespace configures user_auth_path. It runs upfront — before
		// CheckToken and thus before the CBP decision — so the user is a
		// first-class, already-validated principal by the time authorization and
		// minting run. Skipped for stream-unauthenticated requests, which bypass
		// CheckToken, minting, and audit entirely.
		if !req.StreamUnauthenticated {
			if err := c.captureUserContext(ctx, req, userAuthPath, userAuthRefusal, userCred); err != nil {
				c.logger.Warn("secondary user authentication failed", append([]logger.TypedField{
					logger.Err(err),
					logger.String("path", req.Path),
					logger.String("request_id", req.RequestID),
				}, authMountFields(err)...)...)
				return c.userCaptureFailure(ctx, req, err), nil, nil
			}
		}
	}

	var auth *logical.Auth
	var te *logical.TokenEntry

	// An unauthenticated streaming path skips CheckToken, and with it every
	// policy gate — including the MCP contract. A JSON-RPC body reaching that
	// branch would be proxied having answered to nothing, which is exactly the
	// invariant the absence deny exists to hold.
	//
	// No provider produces this combination today. Unreachability rests on the
	// spec hooks rather than the interfaces: httpproxy's shared backend
	// implements both TransparentModeProvider and MCPPolicyEnforced, and only
	// forgejo, github and gitlab set IsUnauthenticatedRequest while only mcp
	// sets ShouldEnforceMCPPolicy. One future spec setting both makes this live,
	// so it fails closed and loudly rather than passing traffic silently.
	if req.StreamUnauthenticated && mcpDescriptorPopulated(req) {
		// Logged because this branch firing means one specific thing — a
		// provider spec now sets both IsUnauthenticatedRequest and
		// ShouldEnforceMCPPolicy — and the operator should learn it here
		// rather than from a client reporting refusals. Audit is skipped for
		// this path by design (no principal exists to attribute it to), so the
		// operational log is the only signal.
		c.logger.Warn("refusing MCP request on an unauthenticated streaming path",
			logger.String("path", req.Path))
		return logical.ErrorResponse(logical.ErrForbidden(
			"MCP requests cannot use unauthenticated streaming paths")), nil, nil
	}

	// A push that moves refs must answer to policy too, so one with no credential
	// is challenged here rather than passed to the host for the host's challenge.
	// git retries with a credential either way. The push with no update that git
	// sends before a large one still passes.
	if req.StreamUnauthenticated && gitPushMovesRefs(req) {
		resp := logical.ErrorResponse(logical.ErrUnauthorized("a git push needs a credential"))
		attachGitBasicChallenge(req, resp)
		return resp, nil, nil
	}

	// The role-less leg: an identity path without a service token is admitted
	// on the credential it presents and runs under the built-in policies.
	// Both branches above reach here, and the request's token entry is in
	// place before CheckToken looks for one. A ticket that needed the caller's
	// identity was admitted by admitTicket; one on an anonymous call runs
	// anonymously here, on whichever header it rides.
	if identityPath && req.TokenEntry() == nil &&
		(req.HTTPRequest.Header.Get(logical.HeaderWardenToken) == "" || isTicketValue(req.HTTPRequest.Header.Get(logical.HeaderWardenToken))) {
		// The sponsor paths admit a ticket only, which admitTicket admitted
		// above: no other credential can ever succeed there, so none is sent
		// to an auth mount, and every caller without one gets the one refusal
		// the handlers give.
		if isSponsorPath(req.Path) {
			return sponsorRefusal(), nil, nil
		}
		if refusal := c.admitRoleless(ctx, req); refusal != nil {
			return refusal, nil, nil
		}
	}

	// Validate the token (non-login requests require authentication)
	// Skip for unauthenticated streaming paths
	if !req.StreamUnauthenticated {
		var ctErr error
		auth, _, te, ctErr = c.CheckToken(ctx, req, false)
		if ctErr != nil {
			// A permission denial is an expected authorization outcome, not an
			// operational fault, and is already recorded in full in the audit
			// log — so it is kept out of the operational log entirely (even at
			// debug), or an MCP client probing capabilities (e.g. prompts/list
			// under a policy that doesn't allow it) would spam it. Genuine
			// failures (internal errors, malformed requests) still warn.
			permDenied := errwrap.Contains(ctErr, sdklogical.ErrPermissionDenied.Error()) &&
				!errwrap.Contains(ctErr, ErrInternalError.Error())
			if !permDenied {
				c.logger.Warn("error when checking token", logger.Err(ctErr))
			}
			switch {
			case ctErr == ErrInternalError,
				errwrap.Contains(ctErr, ErrInternalError.Error()),
				ctErr == sdklogical.ErrPermissionDenied,
				errwrap.Contains(ctErr, sdklogical.ErrPermissionDenied.Error()):
				switch ctErr.(type) {
				case *multierror.Error:
					retErr = ctErr
				default:
					retErr = multierror.Append(retErr, ctErr)
				}
			default:
				retErr = multierror.Append(retErr, sdklogical.ErrInvalidRequest)
			}

			// Audit the failed request even for internal errors
			auditEntry := c.buildRequestAuditEntry(ctx, req, auth, te, ctErr)
			if _, auditErr := c.auditManager.LogRequest(ctx, auditEntry); auditErr != nil {
				c.logger.Error("failed to audit token check failure",
					logger.String("path", req.Path),
					logger.Err(auditErr),
				)
			}

			// Build the error response
			var resp *logical.Response
			if errwrap.Contains(retErr, ErrInternalError.Error()) {
				resp = nil
			} else {
				resp = logical.ErrorResponse(ctErr)
			}

			// A policy denied because no user rode a request that could have
			// carried one. 403 is the wrong answer: nothing in a real client
			// stack acts on it, so the caller concludes it is forbidden when one
			// OAuth round trip away it might succeed. Answer 401 and name where
			// to authenticate, exactly as the credential layer already does when
			// a spec requires a user (see exchangeInputError).
			//
			// Swapping resp here rather than at the return is what keeps the
			// audit honest: handleCancelableRequest audits whatever this returns,
			// so the logged status is the 401 the client actually received. The
			// request entry still records the policy denial and its
			// ConditionResult, and user_absent on that record is what explains
			// why a denial went out as an invitation to authenticate.
			if challenge := c.userChallengeForDeny(ctx, req, auth, userLegMount); challenge != nil {
				resp = challenge
				retErr = nil
			}

			// No response audit here. handleCancelableRequest audits the response
			// of every request once this returns, so auditing again would record
			// a denial twice — and anything counting audit events (denial rate
			// limits, alerting, compliance tallies) would see two rejections
			// where one occurred.
			//
			// The caller's entry carries the same response, auth and token entry
			// (it re-reads req.TokenEntry(), which was set before any denial can
			// occur). For a permission denial its error IS this ctErr. For the
			// default class above — neither internal nor permission-denied —
			// retErr is a generic invalid-request instead, so that entry's Error
			// field is less specific than this one was; the exact ctErr is still
			// recorded on the request entry below and in the audited response
			// body, so nothing leaves the audit record.
			if errwrap.Contains(retErr, ErrInternalError.Error()) {
				return nil, auth, retErr
			}
			return resp, auth, retErr
		}
	}

	// Create an audit trail of the request.
	// Skip for unauthenticated streaming paths (e.g., public PKI certificates) because:
	// 1. No authentication context exists - no token, principal, or policies to audit
	// 2. These paths are explicitly marked as public by the backend
	// 3. High-volume public requests would create audit log noise without security value
	//
	// A JWT signed for the request is recorded with this entry's request and
	// auth.
	var auditEntry *audit.LogEntry
	if !req.StreamUnauthenticated {
		auditEntry = c.buildRequestAuditEntry(ctx, req, auth, te, nil)
		if auditOK, auditErr := c.auditManager.LogRequest(ctx, auditEntry); auditErr != nil {
			c.logger.Error("failed to audit request",
				logger.String("path", req.Path),
				logger.Err(auditErr),
			)
			retErr = multierror.Append(retErr, ErrInternalError)
			return nil, auth, retErr
		} else if !auditOK {
			c.logger.Warn("request blocked: no audit devices configured",
				logger.String("path", req.Path),
			)
			retErr = multierror.Append(retErr, ErrInternalError)
			return nil, auth, retErr
		}
	}

	// A built-in operator role has no data plane: it manages providers, it does
	// not call their upstreams. Refused here, after the request is audited and
	// before anything is minted or routed, on every data-plane surface: an
	// access backend mints its grant's spec, not the role's, so carrying no
	// spec is not enough.
	if req.DataPlane && te != nil && isBuiltinRoleName(te.RoleName) {
		return logical.ErrorResponse(logical.ErrBadRequestf(
			"role %q is a built-in operator role and has no data plane", te.RoleName)), auth, nil
	}

	// An auth mount the server's bootstrap block owns is written by the block
	// alone: a write to any of its control paths is refused here, once the
	// request is authorized and audited, and the first write to one it
	// released drops its mark. Its sign-in paths are login requests and never
	// get here, and a provider's entry fails the first test.
	if entry != nil && entry.Class == mountClassAuth {
		if err := c.authMountWrite(ctx, entry, req.Operation); err != nil {
			return logical.ErrorResponse(err), auth, nil
		}
	}

	// For streaming requests, mint credentials (unless StreamUnauthenticated).
	// An identity path never mints: it takes no role, so there is nothing to
	// mint for.
	if req.Streamed && !req.StreamUnauthenticated && !identityPath {
		if err := c.mintCredentialForRequest(ctx, req, te, auditEntry); err != nil {
			c.logger.Error("failed to mint credential for streaming request",
				logger.Err(err),
				logger.String("path", req.Path),
			)
			errResp := logical.ErrorResponse(err)
			c.attachUserRequiredChallenge(ctx, req, errResp, err)
			c.attachUpstreamUserChallenge(ctx, req, errResp, err)
			return errResp, auth, nil
		}
	}

	// A config write the backend can't judge alone is guarded here: a change
	// to how an auth mount derives aliases while native identities are
	// claimed on it, or turning off its tickets' key binding while groups
	// grant through it roles that need one. Only a write to an auth path can
	// be one: gateway and streaming traffic skips it on the first test. It
	// runs after CheckToken, so only an authorized writer learns what the
	// guards read.
	var forcedWarnings []string
	if !req.Streamed && strings.HasPrefix(req.Path, authRoutePrefix) {
		ws, err := c.guardAuthConfigWrite(ctx, req)
		if err != nil {
			return logical.ErrorResponse(err), auth, nil
		}
		forcedWarnings = ws
	}

	// A JWT a control-plane request signs (a spec's verification mint, a connect
	// callback's code exchange, an issuer config write's publish) is recorded with
	// this request's entry. A streamed
	// request signs only in its mint, whose caller carries the entry instead, so
	// the gateway path attaches nothing.
	routeCtx := ctx
	if !req.Streamed && auditEntry != nil {
		routeCtx = credential.WithAssertionOrigin(ctx, auditEntry)
	}

	// Route the request
	resp, routeErr := c.doRouting(routeCtx, req)

	// A forced guard says so on the write's response, when the write went
	// through.
	if len(forcedWarnings) > 0 && routeErr == nil && resp != nil && !resp.IsError() {
		if resp.Data == nil {
			resp.Data = map[string]any{}
		}
		appendWarnings(resp.Data, forcedWarnings...)
	}

	// A provider's config read also says, ahead of time, when its user leg
	// would refuse every user credential, or an auth path names a mount of the
	// wrong kind: only core sees the auth mounts and the protected-resource
	// configuration that decide it.
	if entry != nil && entry.Class == mountClassProvider && !req.Streamed &&
		req.Operation == logical.ReadOperation && req.Path == "config" && resp != nil && resp.Err == nil {
		if warnings := c.providerConfigWarnings(ctx, entry); len(warnings) > 0 {
			if resp.Data == nil {
				resp.Data = map[string]any{}
			}
			appendWarnings(resp.Data, warnings...)
		}
	}

	// A non-login request should not return an auth block
	if resp != nil && resp.Auth != nil {
		c.logger.Error("unexpected Auth response for non-login backend", logger.String("request_path", req.Path))
		retErr = multierror.Append(retErr, ErrInternalError)
		return nil, auth, retErr
	}

	// Access backend returned AccessData → mint credential + let backend format response
	if resp != nil && resp.AccessData != nil {
		ad := resp.AccessData
		if te == nil {
			c.logger.Error("AccessData returned but no token entry", logger.String("path", req.Path))
			retErr = multierror.Append(retErr, ErrInternalError)
			return nil, auth, retErr
		}
		if err := c.mintSpecForRequest(ctx, req, te, ad.CredentialSpec, auditEntry); err != nil {
			c.logger.Error("failed to mint credential for access request",
				logger.Err(err), logger.String("path", req.Path))
			return logical.ErrorResponse(accessPathMintError(err)), auth, nil
		}
		resp.Data = ad.ResponseBuilder(req.Credential)
		resp.AccessData = nil
	}

	// Return the response and error
	if routeErr != nil {
		retErr = multierror.Append(retErr, routeErr)
	}

	if resp != nil {
		resp.MountClass = req.MountClass
	}

	return resp, auth, retErr

}

// PopulateTokenEntry looks up req.ClientToken in the token store and uses
// it to set other fields in req.  Does nothing if ClientToken is empty
// or for tokens that don't exist in the token store.
// Should be called with read stateLock held.
func (c *Core) PopulateTokenEntry(ctx context.Context, req *logical.Request) error {
	if req.ClientToken == "" {
		return nil
	}

	token := req.ClientToken

	// Inject client IP into context so validateIPBinding can read it
	if req.ClientIP != "" {
		ctx = context.WithValue(ctx, logical.ClientIPKey, req.ClientIP)
	}

	te, err := c.LookupToken(ctx, token)
	if err == nil && te != nil {
		req.ClientTokenAccessor = te.Accessor
		req.ClientTokenID = te.ID
		req.SetTokenEntry(te)
	}
	return nil
}

// streamBodyBufferTimeout bounds the pre-authentication body buffering on a
// streaming path — the stream-body parser, the MCP extractor and the head of a
// git push. It is the only thing standing between an unauthenticated client and
// a goroutine plus a max_body_size buffer held open indefinitely, since the
// mount timeout is not armed until the backend handler runs. Generous enough
// that a capped body on a slow link finishes comfortably.
const streamBodyBufferTimeout = 60 * time.Second

// setStreamReadWindow moves the connection read deadline for a streaming
// request; the zero time removes it. Failure is logged, not fatal: the
// request is still correct without the adjustment, it is merely bounded by
// whatever the listener armed.
func (c *Core) setStreamReadWindow(req *logical.Request, deadline time.Time) {
	if err := logical.SetStreamReadDeadline(req.ResponseWriter, deadline); err != nil {
		c.logger.Warn("could not adjust connection read deadline for streaming request",
			logger.Err(err),
			logger.String("path", req.Path),
		)
	}
}

// isStreamingRequest checks if the request path is a streaming path
func (c *Core) isStreamingRequest(ctx context.Context, path string) bool {
	return c.router.StreamingPath(ctx, path)
}

// parseRequestBody parses query params and JSON body into req.Data, buffering at
// most maxRequestBodySize of the body.
func (c *Core) parseRequestBody(req *logical.Request) error {
	return c.parseRequestBodyLimit(req, maxRequestBodySize, false)
}

// streamBodyParseLimit returns how much of a streamed request body core may buffer
// to parse it for policy: the backend's own cap when it reports one, so core never
// holds more than the backend would forward, else maxRequestBodySize.
func streamBodyParseLimit(backend logical.Backend, r *http.Request) int64 {
	if l, ok := backend.(logical.StreamBodyLimiter); ok {
		if limit := l.StreamBodyLimit(r); limit > 0 {
			return limit
		}
	}
	return maxRequestBodySize
}

// parseRequestBodyLimit is parseRequestBody with the body cap supplied.
// forwarded marks a request whose body goes on to an upstream after policy has
// read it: such a request may carry a field in its URL or in its body, not in
// both, Go must read its query string in full, and the names of its query and
// form fields must read one way (checkFieldNames).
func (c *Core) parseRequestBodyLimit(req *logical.Request, limit int64, forwarded bool) error {
	if req.HTTPRequest == nil {
		return nil
	}

	// Initialize Data map
	if req.Data == nil {
		req.Data = make(map[string]any)
	}

	// Parse query params first. A forwarded request's query string goes on to
	// the upstream as received, so Go must read all of it: a pair it skips (one
	// with a ";", or a bad "%" escape) or a query over its parameter cap would
	// reach the upstream without reaching req.Data. Warden's own handlers act on
	// req.Data itself, so they keep what Go read, as URL.Query does.
	query, err := url.ParseQuery(req.HTTPRequest.URL.RawQuery)
	if err != nil && forwarded {
		c.logger.Debug("request's query string can't be read in full",
			logger.Err(err),
			logger.String("path", req.Path),
		)
		return errQueryNotRead
	}
	if forwarded {
		if err := c.checkFieldNames(req, query); err != nil {
			return err
		}
	}
	for k, v := range query {
		if len(v) == 1 {
			req.Data[k] = v[0]
		} else {
			req.Data[k] = v
		}
	}

	// For GET/DELETE/HEAD - query params only, no body
	method := req.HTTPRequest.Method
	if method == http.MethodGet || method == http.MethodDelete || method == http.MethodHead {
		return nil
	}

	if err := checkBodyLabel(req.HTTPRequest); err != nil {
		return err
	}

	// On a forwarded request, the body may not repeat a field of the URL.
	var urlFields url.Values
	if forwarded && len(query) > 0 {
		urlFields = topLevelFields(query)
	}

	// Parse body based on Content-Type (overwrites query params with same keys)
	return c.parseBody(req, limit, forwarded, urlFields)
}

// parseBody dispatches to the appropriate body parser based on Content-Type.
// Supports JSON (see logical.IsJSONMediaType) and application/x-www-form-urlencoded.
// Unknown content types are silently skipped (body left untouched). A body
// field also in urlFields, keyed by topLevelField, refuses the request; nil
// checks nothing. forwarded marks a request whose body goes on to an upstream.
func (c *Core) parseBody(req *logical.Request, limit int64, forwarded bool, urlFields url.Values) error {
	mediaType := logical.BodyMediaType(req.HTTPRequest.Header.Get("Content-Type"))

	switch {
	case logical.IsJSONMediaType(mediaType):
		return c.parseJSONBody(req, limit, urlFields)
	case mediaType == "application/x-www-form-urlencoded":
		return c.parseFormBody(req, limit, forwarded, urlFields)
	default:
		return nil
	}
}

// errFieldInURLAndBody answers a forwarded request that carries a field in
// both its URL and its body.
var errFieldInURLAndBody = logical.ErrBadRequest("request carries the same field in its URL and its body")

// errQueryNotRead answers a forwarded request whose query string Go can't read
// in full.
var errQueryNotRead = logical.ErrBadRequest("request's query string can't be read in full: separate its parameters with & and escape ; and % in them")

// errConnectionNamesContentType answers a gateway request whose Connection
// header names Content-Type.
var errConnectionNamesContentType = logical.ErrBadRequest("request's Connection header names Content-Type")

// errFieldName answers a forwarded request with a query or form field whose name
// isn't plain (isPlainFieldName).
var errFieldName = logical.ErrBadRequest("request carries a field name Warden can't read for certain: write it as name, name[key] or name[], at most 32 keys deep")

// errFieldTwice answers a forwarded request that sends a query or form field
// both as a value and with bracketed keys.
var errFieldTwice = logical.ErrBadRequest("request carries the same field as name and as name[key]")

// maxFieldNesting caps the bracketed keys of a field name. errFieldName names it.
const maxFieldNesting = 32

// checkFieldNames refuses a forwarded request whose query or form names a field
// in a way policy and the upstream could read apart. req.Data holds each field
// under the name sent, while an upstream may nest fields by the brackets in
// their names, so every name must be plain, and no field may be sent both as a
// value and with keys. Allocates nothing.
func (c *Core) checkFieldNames(req *logical.Request, fields url.Values) error {
	for name := range fields {
		var err error
		if !isPlainFieldName(name) {
			err = errFieldName
		} else if sentAsValueToo(name, fields) {
			err = errFieldTwice
		}
		if err != nil {
			c.logger.Debug("request's field names can't be read one way",
				logger.Err(err),
				logger.String("key", logPrefix(name, 64)),
				logger.String("path", req.Path),
			)
			return err
		}
	}
	return nil
}

// isPlainFieldName reports whether name is a field's name followed by nothing or
// by bracketed keys: name, name[key], name[], name[][key]. It begins with no
// space, its brackets pair up with nothing between or after them, no [] follows
// another, and it has at most maxFieldNesting keys.
func isPlainFieldName(name string) bool {
	if name == "" {
		return true
	}
	if name[0] == ' ' {
		return false
	}
	i := strings.IndexAny(name, "[]")
	if i < 0 {
		return true
	}
	if i == 0 {
		return false
	}
	for list, depth := false, 0; i < len(name); depth++ {
		if depth == maxFieldNesting || name[i] != '[' {
			return false
		}
		n := strings.IndexAny(name[i+1:], "[]")
		if n < 0 || name[i+1+n] != ']' || (n == 0 && list) {
			return false
		}
		list = n == 0
		i += n + 2
	}
	return true
}

// sentAsValueToo reports whether fields also holds, as a value, what the plain
// name name has keys for: data or data[a] beside data[a][b].
func sentAsValueToo(name string, fields url.Values) bool {
	for i := 0; i < len(name); i++ {
		if name[i] != '[' {
			continue
		}
		if _, ok := fields[name[:i]]; ok {
			return true
		}
	}
	return false
}

// topLevelField is the field a plain name belongs to: data for data[name].
func topLevelField(name string) string {
	if i := strings.IndexByte(name, '['); i > 0 {
		return name[:i]
	}
	return name
}

// topLevelFields is query keyed by topLevelField: query itself, unless a name in
// it has brackets.
func topLevelFields(query url.Values) url.Values {
	for name := range query {
		if topLevelField(name) == name {
			continue
		}
		top := make(url.Values, len(query))
		for name, v := range query {
			top[topLevelField(name)] = v
		}
		return top
	}
	return query
}

// refuseURLField reports whether key belongs to one of the URL's fields, logging
// it. urlFields is keyed by topLevelField.
func (c *Core) refuseURLField(req *logical.Request, urlFields url.Values, key string) bool {
	if _, ok := urlFields[topLevelField(key)]; !ok {
		return false
	}
	c.logger.Debug("request carries a field in its URL and its body",
		logger.String("key", logPrefix(key, 64)),
		logger.String("path", req.Path),
	)
	return true
}

// readAndRestoreBody buffers the request body under the size cap and puts it back, so
// everything downstream — the proxy to the upstream, the MCP extractor, audit — still
// reads it whole.
//
// Its errors are coded. A body Warden cannot buffer or parse is the caller's problem,
// and an uncoded error reaches the wire as a 500 that blames Warden for it.
func (c *Core) readAndRestoreBody(req *logical.Request, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(req.HTTPRequest.Body, limit+1))
	if err != nil {
		c.logger.Debug("failed to read request body",
			logger.Err(err),
			logger.String("path", req.Path),
		)
		return nil, logical.ErrBadRequest("failed to read request body")
	}
	req.HTTPRequest.Body.Close()

	if int64(len(body)) > limit {
		return nil, logical.ErrRequestEntityTooLargef("request body exceeds maximum size of %d bytes", limit)
	}

	// Restore body for potential re-reading (audit, streaming, etc.)
	req.HTTPRequest.Body = io.NopCloser(bytes.NewReader(body))
	req.SetBufferedBody(body)

	return body, nil
}

// parseJSONBody parses the JSON body of the request into req.Data.
//
// Only a top-level object contributes fields. A top-level array or scalar is
// legitimate JSON — it is the request shape for batch, bulk and series endpoints, and
// for JSON-RPC batches — so it parses successfully and contributes nothing: req.Data
// keeps the query params alone, and the body reaches the upstream as the bytes
// restored above. Decoding straight into req.Data would instead fail those requests
// against the map's shape, before they were even authorised.
func (c *Core) parseJSONBody(req *logical.Request, limit int64, urlFields url.Values) error {
	if req.HTTPRequest.Body == nil {
		return nil
	}

	if !logical.IsJSONMediaType(logical.BodyMediaType(req.HTTPRequest.Header.Get("Content-Type"))) {
		return nil // Not JSON, skip
	}

	body, err := c.readAndRestoreBody(req, limit)
	if err != nil {
		return err
	}

	return c.mergeJSONBody(req, body, urlFields)
}

// mergeJSONBody puts the fields of a buffered JSON body's top-level object in
// req.Data, as parseJSONBody describes.
func (c *Core) mergeJSONBody(req *logical.Request, body []byte, urlFields url.Values) error {
	if len(body) == 0 {
		return nil
	}

	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		// The decoder's message names Go types. That is a diagnostic, not an API
		// contract — keep it in the log and answer with a stable one.
		c.logger.Debug("request body is not valid JSON",
			logger.Err(err),
			logger.String("path", req.Path),
		)
		return logical.ErrBadRequest("request body is not valid JSON")
	}

	// The decode above keeps the last of a repeated key; an upstream may keep the
	// first, so policy would read one value and the upstream act on another.
	if key, dup := jsonstrict.DuplicateKey(body); dup {
		c.logger.Debug("request body repeats a key",
			logger.String("key", logPrefix(key, 64)),
			logger.String("path", req.Path),
		)
		return logical.ErrBadRequest("request body repeats a key")
	}

	obj, ok := root.(map[string]any)
	if !ok {
		return nil
	}
	for k, v := range obj {
		if c.refuseURLField(req, urlFields, k) {
			return errFieldInURLAndBody
		}
		req.Data[k] = v
	}

	return nil
}

// parseFormBody parses application/x-www-form-urlencoded body into req.Data.
// Like parseJSONBody, it reads the body with a size limit and restores it for re-reading.
//
// A form encoder escapes '{' and '[', so a body labelled a form that starts with
// either is JSON under the wrong label, as curl -d sends it. An upstream reads
// such a body by its own rules, as JSON or as a form, so a forwarded request is
// refused; Warden's own handlers read it as JSON.
func (c *Core) parseFormBody(req *logical.Request, limit int64, forwarded bool, urlFields url.Values) error {
	if req.HTTPRequest.Body == nil {
		return nil
	}

	body, err := c.readAndRestoreBody(req, limit)
	if err != nil {
		return err
	}

	if len(body) == 0 {
		return nil
	}

	if startsLikeJSON(body) {
		if forwarded {
			c.logger.Debug("request body is JSON but its Content-Type is a form",
				logger.String("path", req.Path),
			)
			return errFormBodyIsJSON
		}
		return c.mergeJSONBody(req, body, urlFields)
	}

	values, err := url.ParseQuery(string(body))
	if err != nil {
		c.logger.Debug("request body is not valid form data",
			logger.Err(err),
			logger.String("path", req.Path),
		)
		return logical.ErrBadRequest("request body is not valid form data")
	}

	if forwarded {
		if err := c.checkFieldNames(req, values); err != nil {
			return err
		}
	}
	for k, v := range values {
		if c.refuseURLField(req, urlFields, k) {
			return errFieldInURLAndBody
		}
		if len(v) == 1 {
			req.Data[k] = v[0]
		} else {
			req.Data[k] = v
		}
	}

	return nil
}

// errFormBodyIsJSON answers a forwarded request whose body is labelled a form
// but is JSON.
var errFormBodyIsJSON = logical.ErrBadRequest("request body is JSON but its Content-Type is a form: send it as application/json")

// startsLikeJSON reports whether body's first byte after JSON whitespace opens
// an object or an array. Allocates nothing.
func startsLikeJSON(body []byte) bool {
	for _, b := range body {
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		case '{', '[':
			return true
		default:
			return false
		}
	}
	return false
}

// checkBodyLabel refuses a body whose Content-Type core and an upstream could read
// apart. Core reads the first label, and of it the media type before ';',
// lowercased and trimmed. An upstream sees the header as sent, so a second label, a
// list in one ("…form-urlencoded, application/x+json" ends in +json), or a byte
// lowercasing folds into ASCII or trimming drops (U+0130, U+00A0) would have
// policy read the body as one type while the upstream reads another. A body with no
// label keeps the reading core has always given it: JSON. Allocates nothing.
func checkBodyLabel(r *http.Request) error {
	if r.ContentLength == 0 {
		return nil
	}
	labels := r.Header["Content-Type"]
	switch {
	case len(labels) == 0:
		return nil
	case len(labels) > 1:
		return logical.ErrBadRequest("request carries more than one Content-Type")
	case !logical.IsMediaTypeLabel(labels[0]):
		return logical.ErrBadRequest("request Content-Type is not a single media type")
	}
	return nil
}

// logPrefix returns at most n bytes of a caller-supplied string, cut at a rune
// boundary, so a log line does not carry a value as large as the body.
func logPrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// maxAssertionMetadataBytes bounds the JSON size of the metadata projected into a
// warden_identity assertion. The assertion is a bearer token presented to a
// third-party upstream (STS, an OAuth endpoint) that enforces its own token-size
// limits, so an oversized projection fails closed here rather than breaking the
// exchange downstream.
const maxAssertionMetadataBytes = 4 * 1024

// projectAssertionMetadata selects the operator-allowlisted keys from the token's
// login-derived metadata for embedding in a warden_identity assertion. Absent keys
// are skipped (as the auth-method extractors do). It returns the projected map plus
// a canonical fingerprint fragment (the marshalled JSON, whose object keys Go sorts
// deterministically) that isolates the credential cache per distinct projected
// metadata, so two tokens sharing subject+audience but differing in projected
// metadata never share a cached upstream credential. It fails closed when the
// projection exceeds maxAssertionMetadataBytes.
func projectAssertionMetadata(md map[string]string, keys []string) (map[string]string, string, error) {
	if len(keys) == 0 || len(md) == 0 {
		return nil, "", nil
	}
	projected := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := md[k]; ok {
			projected[k] = v
		}
	}
	if len(projected) == 0 {
		return nil, "", nil
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return nil, "", fmt.Errorf("marshal assertion metadata: %w", err)
	}
	if len(encoded) > maxAssertionMetadataBytes {
		return nil, "", fmt.Errorf("assertion metadata exceeds %d bytes", maxAssertionMetadataBytes)
	}
	return projected, string(encoded), nil
}

// projectAgentClaims builds the primary principal's {{agent.<claim>}} template map
// for a subject source that mints no assertion, and so has no projection to borrow.
//
// It mirrors what buildAssertionSetup composes for the warden_identity path — the
// allow-listed metadata plus an authoritative "sub" — so one spec templates the same
// way whichever source it uses. Absent keys are skipped rather than rejected, matching
// projectAssertionMetadata: a claim that is named but missing fails at template time in
// the driver, and only when a path actually references it.
func projectAgentClaims(te *logical.TokenEntry, keys []string) (map[string]string, error) {
	projected, _, err := projectAssertionMetadata(te.Metadata, keys)
	if err != nil {
		return nil, err
	}
	return agentTemplateClaims(projected, te, false), nil
}

// agentTemplateClaims composes the {{agent.<claim>}} map from an allow-listed
// metadata projection. Both subject sources compose through here so they cannot
// drift apart. The identity sub is authoritative and set last: a metadata key
// literally named "sub" still reaches the assertion, but never the template.
//
// entity_id is authoritative too, and stricter: a metadata key of that name is
// never copied, so for a caller no entity claims the claim is absent and a
// template naming it fails closed, rather than resolving to whatever the login
// put under that key. projected itself is never written: it is also the
// assertion's metadata, where such a key still belongs.
//
// For a warden_entity slot (entity) the map is the entity alone: entity_id, and
// no sub (the native principal) or login metadata, so nothing a template selects
// differs between the native identities of one agent. That a non-empty map lacks
// sub is also how the template resolver tells this case apart when it words a
// missing claim.
func agentTemplateClaims(projected map[string]string, te *logical.TokenEntry, entity bool) map[string]string {
	if entity {
		claims := make(map[string]string, 1)
		if te.Entity != nil {
			claims[agentEntityIDClaim] = te.Entity.ID
		}
		return claims
	}
	claims := make(map[string]string, len(projected)+2)
	for k, v := range projected {
		if k == agentEntityIDClaim {
			continue
		}
		claims[k] = v
	}
	claims["sub"] = te.PrincipalID
	if te.Entity != nil {
		claims[agentEntityIDClaim] = te.Entity.ID
	}
	return claims
}

// agentEntityIDClaim names the caller's entity of record in {{agent.<claim>}}
// templates: its ID, which a rename leaves unchanged, so a templated path never
// moves under an agent.
const agentEntityIDClaim = "entity_id"

// projectUserClaims selects the operator-allowlisted keys from the secondary
// (user) principal's metadata for the assertion's user level and for per-user
// secret_path templating. Unlike projectAssertionMetadata it FAILS CLOSED on an
// absent key: the user's claims scope a security-sensitive downstream path (a
// templated policy / a per-user secret path), so a named-but-missing claim must
// deny rather than silently widen the scope. Returns the projected map, which is
// empty-key → nil, and its JSON encoding, the fingerprint the credential cache
// keys it by ("" when nothing is projected).
func projectUserClaims(md map[string]string, keys []string) (map[string]string, string, error) {
	if len(keys) == 0 {
		return nil, "", nil
	}
	projected := make(map[string]string, len(keys))
	for _, k := range keys {
		v, ok := md[k]
		if !ok {
			return nil, "", fmt.Errorf("assertion_user_claims names %q but the user token has no such claim", k)
		}
		projected[k] = v
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return nil, "", fmt.Errorf("marshal user claims: %w", err)
	}
	if len(encoded) > maxAssertionMetadataBytes {
		return nil, "", fmt.Errorf("user claims exceed %d bytes", maxAssertionMetadataBytes)
	}
	return projected, string(encoded), nil
}

// resolveExchangeInputs derives the token-exchange inputs for the named spec on
// this request. specName is passed explicitly (rather than taken from te) so it can
// resolve inputs for a spec other than the caller's bound one — credential chaining
// reuses it to mint a referenced secret-spec as the same caller. It returns
// (nil, nil) when the spec does not opt into exchange, so the non-exchange mint path
// is completely unaffected.
//
// Every forwarded token is trusted at the source — a Warden-minted assertion, the
// agent's verified inbound JWT, or the user's auth-method-validated credential — so
// the driver forwards it without re-validating. Every configured-but-missing input
// fails the request closed rather than silently minting a non-exchange credential.
//
// A Warden-minted subject or actor (warden_identity, warden_entity) defers its
// assertion mint to a credential-cache miss (via inputs.ResolveSubjectToken /
// ResolveActorToken) so a cache hit pays no signing cost; the issuer-ready,
// entity and audience checks stay eager and fail closed. The subject and actor
// resolve independently — an eager user_identity subject can pair with a
// lazily-minted Warden actor.
func (c *Core) resolveExchangeInputs(ctx context.Context, req *logical.Request, te *logical.TokenEntry, specName string) (*credential.ExchangeInputs, error) {
	spec, err := c.credConfigStore.GetSpec(ctx, specName)
	if err != nil {
		return nil, fmt.Errorf("failed to load credential spec: %w", err)
	}
	if !credential.SpecRequestsExchange(spec.Config) {
		return nil, nil
	}

	inputs := &credential.ExchangeInputs{
		SubjectTokenType: spec.Config.Get(credential.ConfigSubjectTokenType),
		ActorTokenType:   spec.Config.Get(credential.ConfigActorTokenType),
	}
	if inputs.SubjectTokenType == "" {
		inputs.SubjectTokenType = credential.TokenTypeJWT
	}

	// loadSource fetches the spec's source at most once per request, only when a
	// warden_identity subject or actor derivation actually needs it (an unset
	// audience or unset assertion_resource). Shared across both switches so a spec
	// that derives from the source loads it once, not twice.
	var srcCached *credential.CredSource
	loadSource := func() (*credential.CredSource, error) {
		if srcCached == nil {
			s, err := c.credConfigStore.GetSource(ctx, spec.Source)
			if err != nil {
				return nil, fmt.Errorf("spec %q: failed to load source %q: %w", specName, spec.Source, err)
			}
			srcCached = s
		}
		return srcCached, nil
	}

	// The secondary (user) principal, when the request captured one, feeds the
	// assertion's user level and per-user secret_path templating. Read from the
	// request — the same object the chaining closure captures, so it is present for a
	// chained secret-spec too.
	var userTE *logical.TokenEntry
	if req.User != nil {
		userTE = req.User.TokenEntry
	}

	// An entity that cannot act is refused before the subject is resolved: the
	// user_identity subject beside it would otherwise send the user through an
	// OAuth round trip whose retry was always going to be refused.
	if spec.Config.Get(credential.ConfigActorTokenSource) == credential.SourceWardenEntity {
		if err := entityAssertionError(assertionActorSlot, te); err != nil {
			return nil, fmt.Errorf("spec %q: %w", specName, err)
		}
	}

	switch src := spec.Config.Get(credential.ConfigSubjectTokenSource); {
	case src == credential.SourceAgentIdentity:
		// Reuse the JWT Warden verified during inbound authentication. It lives
		// in ClientToken only for transparent JWT auth; an opaque session token
		// or a cert-authenticated request has no reusable JWT and fails closed.
		if !strings.HasPrefix(req.ClientToken, "eyJ") {
			return nil, fmt.Errorf("spec %q requires an inbound JWT subject token but the request was not JWT-authenticated", specName)
		}
		inputs.SubjectToken = req.ClientToken
		// No assertion is minted here, so nothing has projected the agent's claims
		// yet — do it for templating alone. Read the token entry rather than
		// re-parsing the JWT: the entry is the auth mount's already-verified view,
		// and a second parse could disagree with what authenticated the request.
		agentClaims, err := projectAgentClaims(te, credential.AssertionMetadataKeys(spec.Config))
		if err != nil {
			return nil, fmt.Errorf("spec %q: %w", specName, err)
		}
		inputs.AgentClaims = agentClaims
	case src == credential.SourceUserIdentity:
		// Forward the secondary (user) principal's own validated credential as the
		// RFC 8693 subject_token — the standard "agent acting for a user" delegation.
		// The credential was validated by the user's auth method (PR1), so Warden
		// forwards it as-is. Fail closed when no user principal was captured: this is
		// spec-opt-in delegation, never a silent fallback to the agent's identity.
		if req.User == nil || req.User.RawToken == "" {
			return nil, fmt.Errorf("spec %q requires subject_token_source=user_identity: %w", specName, credential.ErrUserRequired)
		}
		inputs.SubjectToken = req.User.RawToken
	case credential.MintsWardenAssertion(src):
		// Warden mints a fresh, short-lived assertion of the caller's resolved
		// identity as the subject (Workload Identity Federation) — Warden signed it.
		// Minted lazily on a cache miss; fails closed if the issuer is
		// disabled/not-ready or no audience is available.
		setup, err := c.buildAssertionSetup(ctx, specName, spec, te, userTE, assertionSubjectSlot, src, loadSource)
		if err != nil {
			return nil, err
		}
		inputs.SubjectTokenType = credential.TokenTypeJWT
		inputs.SubjectCacheIdentity = setup.cacheIdentity
		inputs.ResolveSubjectToken = setup.resolve
		// UserClaims/AgentClaims below alias maps the mint closure may marshal
		// concurrently (the chained path's fetchUncached branches mint per request
		// with no coalescing), so they are READ-ONLY from here on. The profile
		// interface documents the profile's half of that contract; this is core's.
		// Surface the projected user claims so the driver can template a per-user
		// request (e.g. kv2_read's secret_path) — the same projection the assertion's
		// user level carries when the user is disclosed to it. Nil unless the spec set
		// assertion_user_claims.
		inputs.UserClaims = setup.userClaims
		inputs.AgentClaims = setup.agentClaims
	default:
		// SpecRequestsExchange already excluded "none"/absent; any other value
		// (including a persisted, now-retired "header") fails closed at mint.
		return nil, fmt.Errorf("spec %q has an unsupported %s %q", specName, credential.ConfigSubjectTokenSource, spec.Config.Get(credential.ConfigSubjectTokenSource))
	}

	switch src := spec.Config.Get(credential.ConfigActorTokenSource); {
	case src == credential.SourceAgentIdentity:
		// The agent's verified inbound JWT acts as the actor (agent-acting-for-user).
		// Requires JWT auth; spec validation forbids subject_token_source=agent_identity
		// alongside it, so ClientToken is free to serve as the actor.
		if !strings.HasPrefix(req.ClientToken, "eyJ") {
			return nil, fmt.Errorf("spec %q requires an inbound JWT actor token but the request was not JWT-authenticated", specName)
		}
		inputs.ActorToken = req.ClientToken
		if inputs.ActorTokenType == "" {
			inputs.ActorTokenType = credential.TokenTypeJWT
		}
	case credential.MintsWardenAssertion(src):
		// Delegation: Warden signs the agent as the RFC 8693 actor (act), acting on
		// behalf of the user carried in the user_identity subject (spec validation
		// requires subject_token_source=user_identity here). Minted lazily on a cache
		// miss, like the subject assertion. The actor slot never discloses the user
		// to the profile: the token service builds act from this token's sub, so it
		// must name the agent.
		setup, err := c.buildAssertionSetup(ctx, specName, spec, te, userTE, assertionActorSlot, src, loadSource)
		if err != nil {
			return nil, err
		}
		inputs.ActorTokenType = credential.TokenTypeJWT
		inputs.ActorCacheIdentity = setup.cacheIdentity
		inputs.ResolveActorToken = setup.resolve
		inputs.UserClaims = setup.userClaims
		inputs.AgentClaims = setup.agentClaims
	case src == credential.SourceNone, src == "":
		// No actor requested: drop any default type so Validate's pairing holds.
		inputs.ActorTokenType = ""
	default:
		// A persisted spec with a retired actor source (e.g. "header") reaches here
		// at mint time — fail closed rather than silently minting without delegation.
		return nil, fmt.Errorf("spec %q has an unsupported %s %q", specName, credential.ConfigActorTokenSource, spec.Config.Get(credential.ConfigActorTokenSource))
	}

	if err := inputs.Validate(); err != nil {
		return nil, err
	}
	return inputs, nil
}

// assertionSetup holds the parts resolveExchangeInputs needs to configure a
// Warden-minted slot (subject or actor): a stable cache fragment that keys the
// credential cache in place of the per-request-volatile assertion bytes, the
// closure that mints the assertion lazily on a cache miss, and the projected
// secondary-user claims (empty when the spec discloses no user) that a driver
// templates its per-user request from.
type assertionSetup struct {
	cacheIdentity string
	resolve       func(ctx context.Context) (string, error)
	// userClaims is the projected assertion_user_claims map, surfaced so the driver
	// can template a per-user path from them. It is set whenever the spec lists
	// assertion_user_claims — including when the user is NOT disclosed to the
	// assertion (the actor slot, a sub-only verifier's source) — so templating never
	// depends on the claim shape. Nil when the spec sets no assertion_user_claims.
	userClaims map[string]string
	// agentClaims is the primary principal's template map: the projected
	// assertion_metadata_claims plus "sub" (the raw principal), and "entity_id" for
	// a claimed caller. The metadata is what the assertion's agent level carries as
	// warden_metadata, and the raw principal is the trailing segment of the agent's
	// composite sub; both are already inside cacheIdentity, via mdFingerprint and
	// its subject head respectively, and the entity is keyed by the manager's ":e:",
	// so templating from it discloses nothing the cache does not key. Under
	// warden_entity it is "entity_id" alone, inside the head's entity subject.
	// Never nil.
	agentClaims map[string]string
}

// assertionSlot is which token of an exchange a Warden assertion fills. It decides
// whether a user can be disclosed to the profile: only the subject token may name
// the user, since the actor token must name the party acting.
type assertionSlot int

const (
	assertionSubjectSlot assertionSlot = iota
	assertionActorSlot
	// assertionCredentialSlot is a subject assertion that nothing exchanges: on a
	// warden_assertion source, the upstream receives it as the credential. It is
	// told apart only when it is signed (slotSignedFor), for its audit entry and
	// its iat.
	assertionCredentialSlot
)

// configKey is the spec-config key that selects the slot's token source.
func (s assertionSlot) configKey() string {
	if s == assertionActorSlot {
		return credential.ConfigActorTokenSource
	}
	return credential.ConfigSubjectTokenSource
}

// String is the slot as an assertion's audit entry names it.
func (s assertionSlot) String() string {
	switch s {
	case assertionActorSlot:
		return "actor"
	case assertionCredentialSlot:
		return "credential"
	}
	return "subject"
}

// slotSignedFor returns slot, or assertionCredentialSlot when the source makes an
// assertion for that slot the credential itself. It reads the source, so it is
// called when an assertion is signed and never for a request the cache serves, on
// the mint's own context: the mint can outlive the request that started it.
func (c *Core) slotSignedFor(ctx context.Context, slot assertionSlot, sourceName string) (assertionSlot, error) {
	if slot != assertionSubjectSlot {
		return slot, nil
	}
	source, err := c.credConfigStore.GetSource(ctx, sourceName)
	if err != nil {
		return slot, fmt.Errorf("failed to load source %q: %w", sourceName, err)
	}
	if source.Type == credential.SourceTypeWardenAssertion {
		return assertionCredentialSlot, nil
	}
	return slot, nil
}

// entityAssertionError returns why a warden_entity slot cannot be minted for te,
// wrapping credential.ErrEntityRequired, or nil when te carries a governed, active
// entity to assert. The caller is told about itself only: the native identity it
// presented, or that it is a human or presented none.
//
// The entity's state and governance are checked here even though a role grant
// already refused a suspended or retired entity and gave an ungoverned one no
// role: under unknown_aliases=observe the entity is resolved before that verdict,
// and an assertion is not the place to rely on another layer's order.
func entityAssertionError(slot assertionSlot, te *logical.TokenEntry) error {
	var why string
	adm := te.Admission
	switch {
	case te.Entity != nil && te.Entity.ID != "" && te.Entity.State == logical.EntityStateActive && te.Entity.GovernedBy() != "":
		return nil
	case adm == nil:
		why = "this token has no entity"
	// A ticket records the kind it was admitted as; any other admission is
	// human when its mount names humans, as identityVerdict reads it.
	case adm.Kind == logical.EntityKindHuman || isHumanMount(adm):
		why = "a human has no entity; " + credential.SourceWardenEntity + " is for agents"
	case te.Entity == nil:
		why = fmt.Sprintf("native identity (%s, %s) is not claimed by an entity", adm.MountPath, adm.AliasName)
	default:
		why = fmt.Sprintf("native identity (%s, %s) belongs to entity %q, which is not active and governed",
			adm.MountPath, adm.AliasName, te.Entity.Name)
	}
	return fmt.Errorf("%s=%s: %s: %w", slot.configKey(), credential.SourceWardenEntity, why, credential.ErrEntityRequired)
}

// isHumanMount reports whether the mount that admitted adm names humans, by
// the naming in force.
func isHumanMount(adm *logical.Admission) bool {
	n := adm.Mount.Load()
	return n != nil && n.Kind == logical.EntityKindHuman
}

// resolveAssertionProfile maps a spec's assertion_profile name onto a registered
// profile, failing closed on a name this build does not have.
//
// The nil-registry case is pinned here rather than left to the issuer's nil-Profile
// fallback, which would otherwise hide it: spec-create validation passes on a nil
// registry, so a spec naming a non-default profile CAN be persisted by a test or
// bootstrap setup. Such a spec must not then quietly mint the default shape — a
// caller that asked for a different claim set getting the old one silently is
// exactly the failure the registry exists to prevent. So: nil registry accepts only
// the default name, and rejects everything else.
func (c *Core) resolveAssertionProfile(name string) (credential.AssertionProfile, error) {
	reg := c.assertionProfileRegistry
	if reg == nil {
		if name == credential.DefaultAssertionProfileName {
			return profiles.Default(), nil
		}
		return nil, fmt.Errorf("assertion profile %q is unavailable (no profile registry)", name)
	}

	return reg.Resolve(name)
}

// buildAssertionSetup validates the OIDC issuer is ready and derives the
// audience, resource, and projected metadata for a Warden-minted assertion of te
// (its native identity, or under src=warden_entity its entity), returning a
// stable cache fragment (subject + audience [+ role]
// [+ resource] [+ metadata]) and a lazy mint closure. The same setup serves a WIF
// subject (the agent IS the identity) and a delegation actor (the agent acts for
// the subject-header user); slot says which, and — with the source's type — decides
// whether the user is disclosed to the profile. loadSource is passed in so the
// spec's source is fetched at most once per request across both slots.
//
// It fails closed if the issuer is disabled/not-ready or no audience can be
// determined. The audience is an explicit spec value or, failing that, one
// derived from the source; resource is unset→derived, "none"→omitted, else
// verbatim; metadata is the operator-allowlisted projection (empty→no claim, so
// the cache key is byte-identical to the no-metadata case).
func (c *Core) buildAssertionSetup(ctx context.Context, specName string, spec *credential.CredSpec, te *logical.TokenEntry, userTE *logical.TokenEntry, slot assertionSlot, src string, loadSource func() (*credential.CredSource, error)) (*assertionSetup, error) {
	issuer := c.OIDCIssuer()
	if issuer == nil || !issuer.Ready() {
		return nil, fmt.Errorf("spec %q requires %s but the OIDC issuer is not enabled/ready", specName, src)
	}

	// Resolve the claim shape ONCE per request, here — off the signing path. The
	// resolved profile is snapshotted into the mint closure below, so signing takes
	// no registry lock, and a spec naming a profile this build lacks fails here,
	// before any cache interaction.
	profileName := credential.AssertionProfileName(spec.Config)
	profile, err := c.resolveAssertionProfile(profileName)
	if err != nil {
		return nil, fmt.Errorf("spec %q: %w", specName, err)
	}

	// A warden_entity slot asserts the caller's entity of record, so it is refused
	// for a caller without a governed, active one — here, before anything is
	// projected and before any cache is read, and never by falling back to the
	// native identity: a downstream trusting wfe: subjects trusts governed agents
	// only. It asserts the entity's subject and role alone; the spec write refuses
	// assertion_metadata_claims beside it, and that is checked again here so a spec
	// that reached storage any other way cannot put native facts under an entity's
	// subject.
	agent := identityFromTokenEntry(te)
	entity := src == credential.SourceWardenEntity
	if entity {
		if err := entityAssertionError(slot, te); err != nil {
			return nil, fmt.Errorf("spec %q: %w", specName, err)
		}
		if len(credential.AssertionMetadataKeys(spec.Config)) > 0 {
			return nil, fmt.Errorf("spec %q: %s is not available with %s: the entity's claims are its subject and role",
				specName, credential.ConfigAssertionMetadataClaims, credential.SourceWardenEntity)
		}
		agent.EntityID = te.Entity.ID
	}

	// The assertion audience: an explicit spec value wins; otherwise derive it
	// from the source (e.g. a GCP federation source derives it from its
	// workload_identity_provider). Fails closed if neither yields one.
	audience := spec.Config.Get(credential.ConfigAssertionAudience)
	if audience == "" {
		src, err := loadSource()
		if err != nil {
			return nil, err
		}
		audience, _ = drivers.DeriveAssertionAudience(src.Type, src.Config, spec.Config)
	}
	if audience == "" {
		return nil, fmt.Errorf("spec %q with %s requires %s", specName, src, credential.ConfigAssertionAudience)
	}

	// Resolve the single downstream resource to name in the assertion so a
	// verifier can pin it to one resource. Unset derives it from the source/spec
	// config (pure, network-free — no live driver is built here); "none" opts out;
	// any other value is emitted verbatim. Best-effort: a spec with no single
	// static resource simply carries no warden_resource claim.
	//
	// The gcp-dwd: prefix names the right to sign as a domain-wide delegating
	// account: a workload identity pool grants it on this claim. Spec writes refuse
	// the prefix, but a derivation for another source can still produce it (a vault
	// jwt_role is emitted bare) and a spec stored before the rule existed can still
	// name it, so it is refused here too, where every assertion's resource is
	// decided.
	var resource string
	switch r := spec.Config.Get(credential.ConfigAssertionResource); r {
	case credential.AssertionResourceNone:
		// opt-out: emit no warden_resource claim
	case "":
		src, err := loadSource()
		if err != nil {
			return nil, err
		}
		resource, _ = drivers.DeriveAssertionResource(src.Type, src.Config, spec.Config)
		if strings.HasPrefix(resource, credential.GCPDelegationResourcePrefix) &&
			!(src.Type == credential.SourceTypeGCP && drivers.GCPDelegatedAccess(spec.Type, spec.Config)) {
			return nil, fmt.Errorf("spec %q derives an assertion resource under the prefix %q, which only a gcp domain-wide delegation spec may carry",
				specName, credential.GCPDelegationResourcePrefix)
		}
	default:
		resource = r
		if strings.HasPrefix(resource, credential.GCPDelegationResourcePrefix) {
			return nil, fmt.Errorf("spec %q names an assertion resource under the prefix %q, which only a gcp domain-wide delegation spec may carry, as derived",
				specName, credential.GCPDelegationResourcePrefix)
		}
	}

	// Project only the operator-allowlisted metadata keys into the assertion.
	// Empty allowlist projects nothing (mdFingerprint is ""), so the assertion and
	// cache key are byte-for-byte what they were before this opt-in existed.
	projected, mdFingerprint, err := projectAssertionMetadata(te.Metadata, credential.AssertionMetadataKeys(spec.Config))
	if err != nil {
		return nil, fmt.Errorf("spec %q: %w", specName, err)
	}

	// The same projection serves the assertion claim and {{agent.<claim>}}
	// templating, so a template resolves exactly the value a downstream policy can
	// bind — the property the user side states below for the user's claims.
	agentClaims := agentTemplateClaims(projected, te, entity)

	// Project the secondary (user) principal, but only when the spec opts in via
	// assertion_user_claims — like assertion_metadata_claims, a spec that does not
	// ask never leaks user identity into its assertion. When it asks, a user
	// principal MUST be present and every named claim MUST resolve; both fail
	// closed, since the user's claims scope a security-sensitive downstream path.
	// userClaims (the projected values plus the user's raw principal as "sub") is
	// surfaced on the setup so a driver can template a per-user path from it.
	// Per-user cache isolation is the manager's ":u:" token-id dimension; the
	// user's projected claims enter cacheIdentity as well (userFingerprint),
	// because they are rendered per request from the user mount's naming in
	// force, so a mapping edit changes them under the same user token id.
	//
	// The same opt-in can also DISCLOSE the user to the profile (userIdentity:
	// namespace, mount, principal and the user token's own verified act chain),
	// which makes the user the assertion's subject and the agent its
	// actor. It is disclosed only for the subject slot — an actor token must name
	// the agent, since the token service builds act from its sub — and only when
	// the source's verifier can bind claims beyond iss, sub and aud
	// (subOnlyVerifierSources): the user's raw id needs its warden_namespace bound
	// beside it to be a tenant boundary. Withheld, the assertion keeps the agent's
	// composite sub, and userClaims still drives templating. Projected once, here,
	// and snapshotted into the mint closure.
	var userClaims map[string]string
	var userFingerprint string
	var userIdentity *credential.AssertionIdentity
	if userKeys := credential.AssertionUserClaimKeys(spec.Config); len(userKeys) > 0 {
		if userTE == nil {
			return nil, fmt.Errorf("spec %q sets assertion_user_claims: %w", specName, credential.ErrUserRequired)
		}
		// The raw principal becomes the assertion's sub once disclosed, and feeds
		// {{user.sub}} either way. Refused before both, so no slot, source or cache
		// path can let a user present an agent's subject.
		if err := credential.ReservedPrincipalError(userTE.PrincipalID); err != nil {
			return nil, fmt.Errorf("spec %q: %w", specName, err)
		}
		// "sub" names the user's identity principal, not a metadata key — exclude it
		// from the metadata projection so an operator can list it (to template
		// {{user.sub}}) without needing a metadata key literally named "sub".
		metaKeys := make([]string, 0, len(userKeys))
		for _, k := range userKeys {
			if k != "sub" {
				metaKeys = append(metaKeys, k)
			}
		}
		projectedUser, fingerprint, perr := projectUserClaims(userTE.Metadata, metaKeys)
		userFingerprint = fingerprint
		if perr != nil {
			return nil, fmt.Errorf("spec %q: %w", specName, perr)
		}
		// One map serves BOTH the assertion's user level and secret_path templating,
		// so {{user.sub}} templates exactly the value a verifier binds as sub. The
		// identity sub (the raw principal) is authoritative and set last.
		userClaims = make(map[string]string, len(projectedUser)+1)
		for k, v := range projectedUser {
			userClaims[k] = v
		}
		userClaims["sub"] = userTE.PrincipalID

		if slot == assertionSubjectSlot {
			src, err := loadSource()
			if err != nil {
				return nil, err
			}
			if !subOnlyVerifierSources[src.Type] {
				uid := identityFromTokenEntry(userTE)
				userIdentity = &uid
			}
		}
	}

	// A profile that cannot truthfully render this pair of principals refuses it
	// here, before cacheIdentity exists and so before any cache lookup. Refusing
	// only at mint would be skipped on a cache hit: the chained-secret cache is
	// identity-keyed and shared across an agent's sessions, so a session the
	// profile must refuse could be served what an acceptable session cached.
	if checker, ok := profile.(credential.AssertionProfileIdentityChecker); ok {
		if err := checker.CheckIdentities(agent, userIdentity); err != nil {
			return nil, fmt.Errorf("spec %q: assertion profile %q: %w", specName, profile.Name(), err)
		}
	}

	// Key the credential cache on the stable identity + audience, NOT the
	// freshly-minted assertion bytes (which change every request), so one identity
	// reuses its cached upstream credential. Fold in the resource (it can come from
	// source config, which can change under a fixed specName) and the projected-
	// metadata fingerprint. Each fragment is appended only when non-empty, so the
	// no-resource / no-metadata cache keys stay byte-for-byte unchanged; the
	// fragments carry mutually non-prefix leads — "role=", "res=", "user=",
	// "prof=", and the '{' of the marshalled metadata JSON — so one fragment's
	// start cannot be read as another's.
	//
	// That disambiguates starts, not contents: a value holding a NUL could spell a
	// later fragment that is itself absent. Nothing can reach it — role names are
	// restricted to word characters at creation, and audience and resource come from
	// one spec's config — so the alternative, length-prefixing every fragment, would
	// buy an unreachable case at the cost of changing every existing key.
	//
	// The role is folded in because the assertion asserts it (warden_role) and a
	// downstream is invited to authorize on it, so the answer it gives can differ
	// per role while subject, audience, resource and metadata are all identical.
	// Leaving it out let a caller be served a secret fetched under a role it never
	// presented — the chained-secret cache shares a fetch across an agent's
	// sessions by design, and without this fragment two roles are one agent to it.
	// Appended only when set. Minting needs a principal, not a role, so a role-less
	// entry can mint — and one does reach here: every auth method requires a role at
	// login, but a root token is not issued by an auth method and carries no role,
	// and the access path mints for whatever token it is handed. Role-less tokens
	// share one key and assert an empty role, which is consistent (they are
	// indistinguishable to the upstream too), and the conditional keeps every key
	// that predates this fragment byte-identical.
	//
	// The profile is folded in because it decides the claim SHAPE, so two specs with
	// identical identity, audience, role, resource and metadata can still assert
	// materially different things to the upstream — a different `sub`, a promoted
	// user, a dropped claim set — and must not share a cached answer.
	//
	// ONE fragment is enough, and it is worth saying why. Every input a profile can
	// read is already fingerprinted: identity and audience directly, role via
	// "role=", resource via "res=", projected metadata via mdFingerprint, the
	// user's projected claims via "user=", the caller's entity via the Manager's
	// ":e:" dimension (keyed there, beside the token id, because a native identity
	// keeps its token id when it moves to another entity), and the user via the
	// Manager's ":u:" token-id dimension. That last one covers the user's IDENTITY: namespace,
	// mount, principal and act chain are all fixed for the life of the user's token
	// entry, and a transparent user token's id hashes the very credential the act
	// chain was read from. (The agent's own act chain is read only to refuse, never rendered, so it
	// keys nothing.) A profile only changes how those are RENDERED, so its name is
	// the single new degree of freedom. Should a later profile ever read something
	// outside that set, it needs a fragment of its own — that is the moment to give
	// the interface a CacheFragment method, not before.
	//
	// This reaches every cache mechanically, with nothing further to remember:
	// cacheIdentity becomes inputs.Subject/ActorCacheIdentity, which
	// ExchangeInputs.Fingerprint() hashes, which keys both the primary cache entry
	// and (as its "fp" component) chainedSecretCacheKey.
	//
	// Appended only for a non-default profile, so every cache key that predates this
	// fragment stays byte-for-byte identical — the same discipline as the fragments
	// above.
	// Headed by the subject the assertion names: the native identity's, or under
	// warden_entity the entity's, so every native identity of one agent shares the
	// head as it shares the subject. (Nothing native is left to tell them apart: a
	// warden_entity slot projects no login metadata and templates no sub.)
	cacheIdentity := agent.Subject() + "\x00" + audience
	if te.RoleName != "" {
		cacheIdentity += "\x00role=" + te.RoleName
	}
	if resource != "" {
		cacheIdentity += "\x00res=" + resource
	}
	if mdFingerprint != "" {
		cacheIdentity += "\x00" + mdFingerprint
	}
	// The user's projected claims, which can change under one user token id:
	// they are rendered from the user mount's naming in force.
	if userFingerprint != "" {
		cacheIdentity += "\x00user=" + userFingerprint
	}
	// Keyed on the RESOLVED profile's Name(), not the config string that selected
	// it. Identical today, but it keeps an alias possible later: were two config
	// names ever to resolve to one profile (say, after a rename), they would share
	// one cache dimension rather than splitting it — which is the only objection
	// the naming rules raise against aliases.
	if name := profile.Name(); name != credential.DefaultAssertionProfileName {
		cacheIdentity += "\x00prof=" + name
	}

	// The spec selects the assertion signing algorithm (default RS256). The issuer
	// maintains a keyset per algorithm, so either is available with no cold start;
	// validation restricts it to a supported alg at spec-create. The mint itself is
	// deferred to a cache MISS (invoked by the Manager's singleflight leader), so at
	// most one assertion is minted per miss and none on the hot path.
	alg := credential.AssertionAlgorithm(spec.Config)
	// The spec may request a shorter assertion lifetime (assertion_ttl). It is only
	// a request: the issuer caps it at its own AssertionTTL(), so a spec can never
	// mint past the issuer's lifetime. Parsed once here (the spec config is
	// fixed for this request); the issuer default is read inside the closure, at
	// mint time, so a runtime change to it is honoured.
	//
	// Not a cache dimension: exp is volatile by design (see the claim roster), the
	// primary cache key already carries the spec name, and the chained key hashes
	// the spec config, so an edit to this value refills chained entries as it should.
	requestedTTL := credential.RequestedAssertionTTL(spec.Config)
	sourceName := spec.Source
	return &assertionSetup{
		cacheIdentity: cacheIdentity,
		userClaims:    userClaims,
		agentClaims:   agentClaims,
		resolve: func(ctx context.Context) (string, error) {
			ttl := requestedTTL
			if ttl == 0 {
				ttl = issuer.AssertionTTL()
			}
			signedFor, err := c.slotSignedFor(ctx, slot, sourceName)
			if err != nil {
				return "", fmt.Errorf("spec %q: %w", specName, err)
			}
			return issuer.MintIdentityAssertion(ctx, te, AssertionClaims{
				Audience:   audience,
				TTL:        ttl,
				Alg:        alg,
				Metadata:   projected,
				Resource:   resource,
				UserClaims: userClaims,
				User:       userIdentity,
				Profile:    profile,
				EntityID:   agent.EntityID,
				SpecName:   specName,
				SourceName: sourceName,
				Slot:       signedFor.String(),

				BackdateIssuedAt: signedFor == assertionCredentialSlot,
			})
		},
	}, nil
}

// mintCredentialForRequest mints credentials for requests using the credential manager
// callerFor carries the requesting identity through the mint pipeline so a chained
// secret-spec (credential chaining) is minted as this same caller.
//
// ResolveInputs resolves token-exchange inputs for an arbitrary spec as this caller
// (nil for non-exchange specs), reused both for the request's own spec and, by the
// Manager, for any referenced secret-spec. It must resolve from THIS token entry:
// the identity it derives keys the chained-secret cache, which shares one fetch
// across an agent's sessions rather than asking the store again, so an entry
// reconstructed from anything less than the live one — losing the role, say — would
// hand a caller a secret fetched under an identity it never presented.
func (c *Core) callerFor(req *logical.Request, te *logical.TokenEntry, tokenTTL time.Duration, userCtx *credential.UserContext) credential.Caller {
	var entityID string
	if te.Entity != nil {
		entityID = te.Entity.ID
	}
	return credential.Caller{
		TokenID:  te.ID,
		TokenTTL: tokenTTL,
		EntityID: entityID,
		User:     userCtx,
		ResolveInputs: func(ctx context.Context, specName string) (*credential.ExchangeInputs, error) {
			return c.resolveExchangeInputs(ctx, req, te, specName)
		},
	}
}

func (c *Core) mintCredentialForRequest(ctx context.Context, req *logical.Request, te *logical.TokenEntry, origin *audit.LogEntry) error {
	if te == nil {
		return logical.ErrInternal("cannot mint credential since token entry is nil")
	}
	return c.mintSpecForRequest(ctx, req, te, te.CredentialSpec, origin)
}

// mintSpecForRequest mints specName for the request, as the caller te
// identifies. The spec is a parameter, never written into te, because te may be
// shared: an implicit login coalesced through one flight hands the same entry to
// every request that waited on it, so a request-specific spec stored there (an
// access grant's, say) would race with the others and could mint one request's
// grant for another.
//
// origin is the request's audit entry, which the entry of every JWT the mint
// signs carries; nil for a request that has none.
func (c *Core) mintSpecForRequest(ctx context.Context, req *logical.Request, te *logical.TokenEntry, specName string, origin *audit.LogEntry) error {
	if te == nil {
		return logical.ErrInternal("cannot mint credential since token entry is nil")
	}
	if specName == "" {
		c.logger.Debug("no credential spec for token",
			logger.String("token_id", te.ID),
		)
		return logical.ErrBadRequest("cannot mint credential since no credential spec is bound to the token")
	}

	// Skip if credential manager not initialized
	if c.credentialManager == nil {
		return logical.ErrInternal("credential manager not initialized")
	}

	// Validate credential spec exists before attempting to issue
	if !c.credentialManager.SpecExists(ctx, specName) {
		c.logger.Warn("credential spec not found or disabled",
			logger.String("token_id", te.ID),
			logger.String("spec_name", specName),
		)
		return logical.ErrBadRequestf("credential spec %q not found or disabled", specName)
	}

	// Calculate token TTL for cache duration
	var tokenTTL time.Duration
	if !te.ExpireAt.IsZero() {
		tokenTTL = time.Until(te.ExpireAt)
		if tokenTTL <= 0 {
			return fmt.Errorf("token has expired")
		}
	} else {
		// Default TTL for tokens without expiration
		tokenTTL = 1 * time.Hour
	}

	// Identify the secondary (user) principal to the mint pipeline. The token id is
	// the ":u:" cache dimension, and the manager bounds the credential's cache
	// duration by BOTH principals' TTLs so revoking or expiring EITHER stops new
	// mints. The user TTL is computed exactly like the agent's above (1h default for
	// a non-expiring token; expired is an error). The identity is for a spec that
	// acts for the user (credential.ResolveActingUser); its claims are the map
	// userMetadata renders once and every request of that credential shares, which
	// nothing writes. The assertion's user level reads req.User instead.
	var userCtx *credential.UserContext
	if req.User != nil && req.User.TokenEntry != nil {
		ute := req.User.TokenEntry
		var userTTL time.Duration
		if !ute.ExpireAt.IsZero() {
			userTTL = time.Until(ute.ExpireAt)
			if userTTL <= 0 {
				return fmt.Errorf("user token has expired")
			}
		} else {
			userTTL = 1 * time.Hour
		}
		userCtx = &credential.UserContext{
			TokenID:       ute.ID,
			TokenTTL:      userTTL,
			Subject:       ute.PrincipalID,
			MountAccessor: ute.MountAccessor,
			Claims:        ute.Metadata,
		}
	}

	caller := c.callerFor(req, te, tokenTTL, userCtx)
	if origin != nil {
		caller.Origin = origin
	}

	// Resolve any caller-supplied token-exchange inputs the spec opts into.
	// Returns nil for non-exchange specs, leaving the mint path unchanged.
	inputs, err := caller.ResolveInputs(ctx, specName)
	if err != nil {
		return exchangeInputError(err)
	}

	// Issue credential using the credential manager
	// Credentials are cache-only (not persisted) - ExpirationEntry handles lease revocation
	cred, err := c.credentialManager.IssueCredential(ctx, caller, specName, inputs)
	if err != nil {
		// A JWT signed for the request whose audit entry no device took was not
		// sent: the request is refused as one no device records is.
		if errors.Is(err, credential.ErrAssertionNotRecorded) {
			c.logger.Error("credential not issued: no audit device recorded a JWT signed for it",
				logger.String("path", req.Path),
				logger.String("spec_name", specName),
				logger.Err(err),
			)
			return ErrInternalError
		}
		// A chained secret_spec resolves its own inputs inside the manager, so a
		// principal it refuses for what it is surfaces here. Nothing was issued
		// or asked of an upstream: it is answered as the request's own spec
		// would answer it, not as an issuance failure a renderer would blame on
		// the upstream.
		if errors.Is(err, credential.ErrEntityRequired) || errors.Is(err, credential.ErrReservedPrincipal) {
			return exchangeInputError(err)
		}
		// Typed so a gateway error renderer can tell a credential-issuance
		// failure from the others that share its status; Error() is unchanged.
		return &logical.CredentialIssueError{Spec: specName, Err: err}
	}

	// Inject credential into request
	req.Credential = cred

	return nil
}

// extractToken resolves the agent credential for a NON-streaming request. It
// checks X-Warden-Token first, then falls back to Authorization: Bearer.
//
// The two-principal rule deliberately does not apply here: nothing on the
// non-streaming path consumes a user credential (captureUserContext runs only in
// the streaming branch), so reinterpreting Authorization would change agent
// resolution — on provider config paths and transparent operations alike —
// while producing a user nobody reads. Streaming gateway requests, and requests
// on an access backend's transparent surface, use the routed backend's
// ExtractTokens instead.
func extractToken(r *http.Request) string {
	// Try X-Warden-Token header first
	if token := r.Header.Get(logical.HeaderWardenToken); token != "" {
		return token
	}
	// Fall back to Authorization: Bearer
	return stripBearer(r.Header.Get("Authorization"))
}

// stripBearer returns the token in an Authorization-style header value, matching
// the "Bearer " scheme case-insensitively and returning the remainder verbatim
// (no TrimSpace). It delegates to logical.StripBearer, the single source of
// truth for the strip, so core and every provider extractor agree byte-for-byte
// on where a token starts.
func stripBearer(authHeader string) string {
	return logical.StripBearer(authHeader)
}

// isTransparentRequest checks if this request needs implicit authentication.
// Returns true and the role name if the backend supports implicit auth,
// has an auth config, and the path is a gateway path.
// The role may be empty if no role is in the URL and no default role is configured.
func (c *Core) isTransparentRequest(req *logical.Request, backend logical.Backend) (bool, string) {
	if !implicitAuthApplies(req, backend) {
		return false, ""
	}
	return true, providerRole(req, backend)
}

// implicitAuthApplies reports whether backend authenticates req implicitly:
// the backend supports implicit auth, has an auth config, the path is on its
// transparent surface, and the request presents no explicit X-Warden-Token.
// It reads no role (isTransparentRequest does).
func implicitAuthApplies(req *logical.Request, backend logical.Backend) bool {
	// Check if backend supports implicit auth
	tmp, ok := backend.(logical.TransparentModeProvider)
	if !ok {
		return false
	}

	// Check if auth config is set
	if !tmp.IsTransparentMode() {
		return false
	}

	// Get the path relative to the mount point for pattern matching
	// req.Path at this point still includes the mount prefix (e.g., "vault-auto/role/terraform/gateway/...")
	// The transparent pattern expects paths relative to the mount (e.g., "role/terraform/gateway/...")
	relativePath := req.Path
	if req.MountPoint != "" {
		relativePath = strings.TrimPrefix(req.Path, req.MountPoint)
	}

	// Check if this path should trigger transparent auth (delegated to the backend).
	// Streaming backends match gateway paths; access backends match access/ paths.
	if !tmp.IsTransparentPath(relativePath) {
		return false
	}

	// Explicit X-Warden-Token means the client wants explicit auth — skip
	// transparent auth entirely so the standard token-validation path runs.
	// Mirrors the same short-circuit on the transparent-ops path at line 743.
	//
	// X-Warden-Agent-Token deliberately does NOT short-circuit here. It carries
	// a JWT or JWT-SVID that still needs a transparent login, and the token
	// store only looks tokens up — it never logs one in — so skipping this path
	// would fail every fresh credential presented on that header. An agent
	// holding an opaque session token has no reason to use it: X-Warden-Token
	// already frees Authorization for the user under extraction rule 1.
	return req.HTTPRequest == nil || req.HTTPRequest.Header.Get(logical.HeaderWardenToken) == ""
}

// providerRole returns the role a request on a provider's surface asks for.
// Precedence (highest wins):
//  1. X-Warden-Role header
//  2. Request-encoded role (URL path segment, query param)
//  3. Provider transparent extractor (SigV4 access key, Basic Auth user)
//  4. Provider default_role (a namespace role)
//
// Request-encoded role: path segment for streaming backends, query param for
// access backends. The provider decides what counts; a backend that is no
// TransparentModeProvider encodes none, so only the header selects a role.
func providerRole(req *logical.Request, backend logical.Backend) string {
	if role := explicitProviderRole(req, backend); role != "" {
		return role
	}
	tmp, ok := backend.(logical.TransparentModeProvider)
	if !ok {
		return ""
	}

	// Provider transparent extractor: SigV4 Authorization header (AWS,
	// Alibaba Cloud), Basic Auth username (Git smart-HTTP), etc.
	if req.HTTPRequest != nil {
		if ext, ok := backend.(logical.TransparentAuthRoleExtractor); ok {
			if role := ext.GetAuthRoleFromRequest(req.HTTPRequest); role != "" {
				return role
			}
		}
	}

	// Provider default_role.
	return tmp.GetDefaultAuthRole()
}

// explicitProviderRole returns the role a request on a provider's surface
// names itself: X-Warden-Role, else its request-encoded role. It is
// providerRole without the provider's fallbacks, the transparent extractor and
// default_role, or "" when the request names none.
//
// X-Warden-Role overrides everything. HandleRequest also rewrites the role
// segment of req.Path to match (see applyRoleHeader), so the auth resolver and
// the streaming backend always agree on which role is in force; a path with no
// role segment keeps none, so the header is read here as well.
func explicitProviderRole(req *logical.Request, backend logical.Backend) string {
	if req.HTTPRequest != nil {
		if headerRole := req.HTTPRequest.Header.Get("X-Warden-Role"); headerRole != "" {
			return headerRole
		}
	}
	tmp, ok := backend.(logical.TransparentModeProvider)
	if !ok {
		return ""
	}
	relativePath := req.Path
	if req.MountPoint != "" {
		relativePath = strings.TrimPrefix(req.Path, req.MountPoint)
	}
	return tmp.GetAuthRole(relativePath, req)
}

// operationsRole returns the role a request off a provider's transparent
// surface asks for: the role query parameter, else X-Warden-Role. An empty
// ?role= selects nothing, so it leaves the header in force. There is no
// provider here, so no default_role.
//
// A path whose handler declares a role field of its own keeps it, as
// sys/identity/group's filter: there role= is the handler's parameter, and
// only X-Warden-Role selects. Without that, filtering a list assumed the
// filtered role. The handler is looked up only when role= is set.
func (c *Core) operationsRole(ctx context.Context, req *logical.Request) string {
	if role, _ := req.Data["role"].(string); role != "" && !c.pathDeclaresField(ctx, req.Path, "role") {
		return role
	}
	if req.HTTPRequest != nil {
		return req.HTTPRequest.Header.Get("X-Warden-Role")
	}
	return ""
}

// noRoleOperationsMessage is the refusal of a request off a provider's
// transparent surface that selects no role. A role= set and still no role
// means the path's own role field took it (operationsRole): the refusal says
// so, rather than ask for the role= the caller sent.
func noRoleOperationsMessage(req *logical.Request) string {
	if role, _ := req.Data["role"].(string); role != "" {
		return noRoleSelectedFilter
	}
	return noRoleSelectedOperations
}

// fieldDeclarer is a backend that can say whether the path serving a request
// declares a field (framework.Backend.PathDeclaresField).
type fieldDeclarer interface {
	PathDeclaresField(path, name string) bool
}

// pathDeclaresField reports whether the handler of the namespace-relative
// path declares the field name. A backend that can't say is taken as one
// that doesn't.
func (c *Core) pathDeclaresField(ctx context.Context, path, name string) bool {
	if c.router == nil {
		return false
	}
	backend, sub := c.router.matchingBackendSubpath(ctx, path)
	fd, ok := backend.(fieldDeclarer)
	return ok && fd.PathDeclaresField(sub, name)
}

// handleTransparentAuth performs implicit authentication for gateway and access requests.
// It delegates to performImplicitAuth for credential detection and login. An
// empty authRole (no role in the request and no provider default_role) is
// refused there with errNoRoleSelected, before the credential is admitted.
func (c *Core) handleTransparentAuth(ctx context.Context, req *logical.Request, backend logical.Backend, authRole string) error {
	tmp := backend.(logical.TransparentModeProvider)
	autoAuthPath := tmp.GetAutoAuthPath()
	return c.performImplicitAuth(ctx, req, autoAuthPath, authRole)
}

// authenticateImplicitly is the one entry point for a provider's implicit
// authentication, whichever surface the request arrived on: a streaming gateway
// path or an access backend's access path. The caller has already decided, via
// isTransparentRequest, that backend authenticates this request implicitly and
// under which role. It returns nil once the agent is authenticated, or the
// response to answer with when it is not (providerImplicitAuthFailure): 400
// with noRole (the surface's own wording) for a request that selects no role,
// 401 for any other failure.
//
// A failure is logged as a warning, except git's sign-in attempt with an
// empty password (gitEmptyPasswordAttempt), which every clone, fetch and push
// makes before git asks its credential helper: that one is logged at debug.
// The response is the same either way.
func (c *Core) authenticateImplicitly(ctx context.Context, req *logical.Request, backend logical.Backend, authRole, noRole string) *logical.Response {
	err := c.handleTransparentAuth(ctx, req, backend, authRole)
	if err == nil {
		return nil
	}
	log, msg := c.logger.Warn, "implicit authentication failed"
	if gitEmptyPasswordAttempt(req) {
		log, msg = c.logger.Debug, "implicit authentication failed: git sent Basic auth with no password; expecting a retry with credentials"
	}
	fields := append([]logger.TypedField{
		logger.Err(err),
		logger.String("path", req.Path),
		logger.String("operation", string(req.Operation)),
		logger.String("request_id", req.RequestID),
	}, authMountFields(err)...)
	log(msg, fields...)
	return providerImplicitAuthFailure(req, err, noRole)
}

// providerTransparentSurface reports whether a request that takes the
// non-streaming branch is nonetheless served on its provider's transparent
// surface, so that the provider authenticates it implicitly. That is the case
// for an access backend's access paths: they vend credentials in an ordinary
// response, so they are not streaming paths, yet they are where agents call.
//
// It returns the routed provider and the auth role isTransparentRequest
// resolved, under the same rules as a gateway path: the provider must have an
// auto_auth_path, the path must be on its transparent surface, and an explicit
// X-Warden-Token opts out. surface is providerSurfaceBackend's answer for the
// request, nil off a provider's surface (system and auth paths, help
// requests, which are answered from the path schema and never authenticate
// implicitly, as on the streaming branch).
func (c *Core) providerTransparentSurface(req *logical.Request, surface logical.Backend) (logical.Backend, string, bool) {
	if surface == nil {
		return nil, "", false
	}
	backend := surface
	isTransparent, authRole := c.isTransparentRequest(req, backend)
	if !isTransparent {
		return nil, "", false
	}
	return backend, authRole, true
}

// dataPlane reports whether req is on a provider's data plane: a streaming
// gateway path of a provider mount, or an ordinary path the provider
// authenticates implicitly (an access backend's access/ paths), whether or not
// it has an auto_auth_path. Help requests, control paths and every
// non-provider mount (sys/mcp streams too) are not. For a non-streaming
// request it also returns that surface's backend (providerSurfaceBackend), so
// the caller resolves it once.
func (c *Core) dataPlane(ctx context.Context, req *logical.Request, entry *MountEntry, isStreaming bool) (logical.Backend, bool) {
	if isStreaming {
		return nil, entry != nil && entry.Class == mountClassProvider
	}
	surface := c.providerSurfaceBackend(ctx, req, entry)
	return surface, surface != nil
}

// providerSurfaceBackend returns the routed provider when a request that takes
// the non-streaming branch is on its gateway or access surface (the path is
// one the provider authenticates implicitly), or nil. Unlike
// providerTransparentSurface it ignores whether implicit auth would run (an
// auto_auth_path, no X-Warden-Token): a ticket is admitted on that surface
// whatever header carries it, and takes its role and refusals from it.
func (c *Core) providerSurfaceBackend(ctx context.Context, req *logical.Request, entry *MountEntry) logical.Backend {
	if entry == nil || entry.Class != mountClassProvider || req.Operation == logical.HelpOperation {
		return nil
	}
	backend := c.router.MatchingBackend(ctx, req.Path)
	tmp, ok := backend.(logical.TransparentModeProvider)
	if !ok {
		return nil
	}
	relativePath := req.Path
	if req.MountPoint != "" {
		relativePath = strings.TrimPrefix(req.Path, req.MountPoint)
	}
	if !tmp.IsTransparentPath(relativePath) {
		return nil
	}
	return backend
}

// captureUserContext resolves the request's secondary (user) principal and
// attaches it to req.User when the provider or namespace configures per-user auth
// (user_auth_path) AND the request actually carries a user credential. It runs
// upfront — before CheckToken, and therefore before the CBP decision — so the
// user is a first-class, already-validated principal by the time authorization
// and minting run. It is IDENTITY-ONLY: it never sets the request's primary token
// entry (never calls req.SetTokenEntry) and never authorizes the request; the
// primary/agent token alone does that.
//
// A missing user credential is NOT an error here: per-user auth being configured
// on a provider does not mean every request through it needs a user principal. An
// absent credential simply leaves req.User nil, and the credential/policy layer
// fails closed only for flows that actually require the user context (a spec with
// assertion_user_claims or a templated secret_path). This keeps user-less requests
// working. What IS fail-closed here is a user credential that is present but
// unusable: invalid/unauthenticable, cross-namespace, or identical to the agent's
// own credential. An unset user_auth_path is a no-op — req.User stays nil and the
// request is byte-identical to before the feature.
// The user credential is supplied by the caller rather than read here: the
// backend's ExtractTokens already decided which wire slot carries the user for
// this provider and this request shape, and the two must not disagree.
//
// The user is admitted like any credential, with no role, and is granted
// nothing: no role grant, no policies. What it carries is its principal (the
// user auth mount's claim, from the login) and its metadata, rendered from its
// admission under the user auth mount's naming in force (userMetadata). Its
// token's audience must be bound (checkUserAudience), and refusal, the
// provider's own reason to refuse every user credential, refuses this one.
// Both of those are a *userLegRefusal when no other credential would pass.
func (c *Core) captureUserContext(ctx context.Context, req *logical.Request, userAuthPath string, refusal error, userCred string) error {
	if userAuthPath == "" {
		return nil // per-user auth not configured — feature off
	}

	if userCred == "" {
		// No user credential presented. Leave req.User nil and let a downstream
		// flow that genuinely needs the user (assertion_user_claims, a templated
		// secret_path) fail closed on its own; a flow that does not is unaffected.
		return nil
	}

	if isTicketValue(userCred) {
		return errTicketInUserSlot
	}

	// Fail closed if the user credential is the agent's own token. The two legs
	// now occupy different wire slots, but a client that defensively sets both
	// X-Warden-Token and Authorization to the same JWT would otherwise have the
	// agent double-resolved as its own "user".
	if userCred == req.ClientToken {
		return fmt.Errorf("the user credential must differ from the agent credential")
	}

	// The user credential is a bearer secret riding Authorization (either as a
	// Bearer token or, for git smart-HTTP, in the Basic password slot). Strip the
	// header now that it is captured, so it never proxies to an upstream or lands
	// in an audit header copy — this covers any forwarding path without a Warden
	// strip list. req.User.RawToken retains the value for the RFC 8693
	// subject_token path.
	req.HTTPRequest.Header.Del("Authorization")

	if refusal != nil {
		return &userLegRefusal{err: refusal}
	}

	userTE, _, err := c.resolveTransparentIdentity(ctx, req, userAuthPath, userCred)
	if err != nil {
		return fmt.Errorf("user authentication failed: %w", err)
	}

	// Cross-namespace guard (defense-in-depth): the user must live in the
	// request's namespace. resolveTransparentIdentity routes through the mount in
	// the request namespace, so a mismatch should not arise — fail closed if it does.
	ns, nsErr := namespace.FromContext(ctx)
	if nsErr != nil || ns == nil {
		return fmt.Errorf("user authentication failed: no namespace in the request")
	}
	if userTE.NamespaceID != ns.ID {
		return fmt.Errorf("user token namespace %q does not match request namespace %q", userTE.NamespaceID, ns.ID)
	}

	// Every token the user mount issues is an admission token, and every
	// decision below reads its admission: one without is refused.
	adm := userTE.Admission
	if adm == nil {
		return errUserNoAdmission
	}
	if err := c.checkUserAudience(ctx, adm, ns.Path, req.MountPoint, userAuthPath); err != nil {
		return err
	}

	// userTE is this request's own copy, so the metadata set here reaches
	// this request alone.
	userTE.Metadata = userMetadata(adm)

	req.User = &logical.UserPrincipal{
		TokenEntry: userTE,
		RawToken:   userCred,
	}
	return nil
}

// userCaptureFailure is the response to a request whose user credential
// captureUserContext refused with err.
func (c *Core) userCaptureFailure(ctx context.Context, req *logical.Request, err error) *logical.Response {
	// The mount's configuration refuses every user credential: nothing the
	// client presents instead would pass, so there is no challenge to answer
	// with.
	var refused *userLegRefusal
	if errors.As(err, &refused) {
		return logical.ErrorResponse(logical.ErrForbidden(err.Error()))
	}
	// A user credential WAS presented and rejected, so the challenge carries
	// error="invalid_token" — the client should replace it rather than assume
	// it simply forgot to send one.
	errResp := logical.ErrorResponse(logical.ErrUnauthorized(err.Error()))
	c.attachUserChallenge(ctx, req, errResp, true)
	return errResp
}

// userLegRefusal is a user credential refused for the provider's configuration
// rather than for anything about the credential: no other credential would
// pass, so the request is refused without a challenge to obtain one.
type userLegRefusal struct{ err error }

func (r *userLegRefusal) Error() string { return r.err.Error() }
func (r *userLegRefusal) Unwrap() error { return r.err }

var (
	// errUserNoAdmission refuses a user token that carries no admission. The
	// user mount's logins always attach one, so this is defense in depth.
	errUserNoAdmission = errors.New("user authentication failed: the user token carries no admission")

	// errUserAudienceNotResource refuses a user token minted for another
	// resource than the one requested.
	errUserAudienceNotResource = errors.New("user token audience does not name this resource")
)

// factAudience is the fact naming a credential's audiences.
const factAudience = "aud"

// checkUserAudience decides whether a user token's audience is bound to this
// request's resource, in order:
//
//  1. the user auth mount checked it against its bound_audiences when it
//     admitted the token (adm.AudienceBound);
//  2. otherwise, with protected-resource metadata on (an external base is
//     configured; the mount opted in by setting user_auth_path), the token's
//     aud facts must contain this mount's resource identifier exactly
//     (resourceIDMatches), else errUserAudienceNotResource;
//  3. otherwise nothing binds it, and the request is refused as a
//     *userLegRefusal.
//
// mountPath is the request's namespace-relative mount ("github/"), nsPath its
// namespace path. It does not allocate unless it refuses.
func (c *Core) checkUserAudience(ctx context.Context, adm *logical.Admission, nsPath, mountPath, userAuthPath string) error {
	if adm.AudienceBound {
		return nil
	}
	base := c.externalBaseURL(ctx)
	if base == "" {
		return &userLegRefusal{err: fmt.Errorf("user token audience is not bound: set bound_audiences on %s or enable protected-resource metadata", userAuthPath)}
	}
	aud := adm.Lookup(adm.Mount.Load(), factAudience)
	for {
		v, ok := aud.Next()
		if !ok {
			return errUserAudienceNotResource
		}
		if v.Kind == selector.KindString && resourceIDMatches(v.S, base, nsPath, mountPath) {
			return nil
		}
	}
}

// userMetadata renders the user's metadata from its admission under the user
// auth mount's naming in force. It is cached on the admission through the
// membership mechanism, with no groups to match: the steady state is a pointer
// compare and does not allocate, and a mapping edit on the user mount (facts,
// entity_kind) renders afresh on the next request. The returned map is shared
// and must not be modified.
//
// It takes no instant and reads no clock: with no groups, nothing in the
// membership can expire (its ValidUntil is zero) and compute matches no rule,
// so the zero time decides nothing, and a request reads the clock for a
// membership once, for the agent leg's grant (resolveRoleGrant).
//
// When one agent-kind mount serves as both auto_auth_path and user_auth_path
// (a configuration its provider's config read warns about), a credential
// presented on both legs shares one admission, whose cached membership then
// alternates between the user leg's (no groups) and the agent leg's (the
// namespace's groups): each leg recomputes on the other's cache and the
// zero-allocation steady state is lost, but each request still gets the
// membership of its own leg, so correctness is not affected.
func userMetadata(adm *logical.Admission) map[string]string {
	return membership(adm, emptyNSIndex, time.Time{}).Metadata
}

// resolveUserAuthConfig resolves the secondary (user) auth configuration for a
// gateway request from the mount's own config (a backend that implements
// logical.UserAuthConfigProvider). Returns an empty path when per-user auth is
// not configured on this mount, and refusal, the provider's reason to refuse
// every user credential, when it has one.
//
// Deliberately mount-only, unlike auto_auth_path, which the namespace's
// identity config also sets. Agent identity genuinely is namespace-scoped —
// every workload in a namespace authenticates the same way — but user_auth_path
// marks THIS mount as a protected resource: it decides whether Authorization
// carries the user rather than the agent, and it binds one resource to one
// identity provider and audience. A namespace-wide fallback would opt in every
// mount in the namespace, including ones that never intended to reinterpret
// Authorization, and would bind one audience to every resource at once.
func (c *Core) resolveUserAuthConfig(_ context.Context, backend logical.Backend) (userAuthPath string, refusal error) {
	if p, ok := backend.(logical.UserAuthConfigProvider); ok {
		userAuthPath = p.GetUserAuthPath()
		refusal = p.UserAuthRefusal()
	}
	return userAuthPath, refusal
}

// providerConfigWarnings returns what the config read of the provider mounted
// at entry warns about: its user leg (userLegConfigWarnings), and an auth path
// naming a mount of the wrong kind (authMountKindWarnings).
func (c *Core) providerConfigWarnings(ctx context.Context, entry *MountEntry) []string {
	warnings := c.userLegConfigWarnings(ctx, entry)
	return append(warnings, c.authMountKindWarnings(ctx, c.router.MatchingBackend(ctx, entry.Path))...)
}

// authMountKindWarnings returns a warning when the provider backend's
// auto_auth_path names a human auth mount (the agent leg never admits through
// one, so every gateway request is refused), and one when its user_auth_path
// names an agent auth mount. Each path is resolved as the request path
// resolves it; a path naming no mount, or a mount that publishes no naming, is
// not warned about here.
func (c *Core) authMountKindWarnings(ctx context.Context, backend logical.Backend) []string {
	var warnings []string
	if tmp, ok := backend.(logical.TransparentModeProvider); ok {
		if path := tmp.GetAutoAuthPath(); path != "" && c.authMountKind(ctx, path) == logical.EntityKindHuman {
			warnings = append(warnings, fmt.Sprintf("auto_auth_path %q names a human auth mount: "+
				"agent credentials are never admitted through it, so every gateway request is refused", path))
		}
	}
	if path, _ := c.resolveUserAuthConfig(ctx, backend); path != "" &&
		c.authMountKind(ctx, normalizeAuthPath(path)) == logical.EntityKindAgent {
		warnings = append(warnings, fmt.Sprintf("user_auth_path %q names an agent auth mount: "+
			"user credentials are expected through a human auth mount", path))
	}
	return warnings
}

// authMountKind returns the entity kind the auth mount at path admits under
// its current configuration, or "" when path names no auth mount or the mount
// publishes no naming.
func (c *Core) authMountKind(ctx context.Context, path string) string {
	if e := c.router.MatchingMountEntry(ctx, path); e == nil || e.Class != mountClassAuth {
		return ""
	}
	if fp, ok := c.router.MatchingBackend(ctx, path).(logical.FactsProvider); ok {
		return fp.EntityKind()
	}
	return ""
}

// userLegConfigWarnings returns what the config read of the provider mounted
// at entry warns about its user leg: a stored configuration that refuses every
// user credential (UserAuthRefusal), or a user token audience nothing binds,
// neither the user auth mount's bound_audiences nor this mount's resource
// identifier (checkUserAudience refuses every user credential then). A
// provider with no user leg warns of nothing.
func (c *Core) userLegConfigWarnings(ctx context.Context, entry *MountEntry) []string {
	userAuthPath, refusal := c.resolveUserAuthConfig(ctx, c.router.MatchingBackend(ctx, entry.Path))
	if userAuthPath == "" {
		return nil
	}
	if refusal != nil {
		return []string{"user credentials are refused: " + refusal.Error()}
	}
	authPath := normalizeAuthPath(userAuthPath)
	if c.router.MatchingMountEntry(ctx, authPath) != nil {
		if binder, ok := c.router.MatchingBackend(ctx, authPath).(logical.AudienceBinder); ok && binder.BindsAudience() {
			return nil
		}
	}
	if c.externalBaseURL(ctx) != "" {
		return nil
	}
	return []string{fmt.Sprintf("user token audience is not bound: set bound_audiences on %s or enable "+
		"protected-resource metadata; until then every user credential is refused", authPath)}
}

// noRoleRefusal refuses implicit auth for a request that selects no role:
// errNoImplicitCredential when it carries no credential at all (the client
// must authenticate first), else errNoRoleSelected. Presence only, from the
// request alone: a token or a client certificate the listener already parsed.
// Nothing is verified.
func noRoleRefusal(req *logical.Request) error {
	if req.ClientToken == "" && extractTransparentClientCert(req) == nil {
		return errNoImplicitCredential
	}
	return errNoRoleSelected
}

// errAutoAuthUnresolvable refuses a request on a namespace whose
// auto_auth_path names a mount that isn't there any more. It names no path:
// the caller presented no verified credential yet, and the log line says
// which.
var errAutoAuthUnresolvable = errors.New("the namespace's auto_auth_path names no auth mount now " +
	"(disabled, or enabled again as another mount); set it again")

// autoAuthUnresolvable refuses a request on a namespace whose auto_auth_path
// names a mount that isn't there any more: disabled, or replaced by a mount of
// another accessor at the same path, which is never adopted by its path. A
// request that selects no role is refused first, as performImplicitAuth
// refuses it.
func autoAuthUnresolvable(req *logical.Request, authRole string) error {
	if authRole == "" {
		return noRoleRefusal(req)
	}
	return errAutoAuthUnresolvable
}

// performImplicitAuth performs implicit authentication for the PRIMARY principal
// (the agent) by routing the request's own credential through the auth mount the
// caller's namespace/provider points at. It delegates the credential→TokenEntry
// resolution to resolveTransparentIdentity and then applies the request mutations
// that mark the resolved token as this request's primary principal
// (req.Transparent, req.SetTokenEntry, and the ClientToken assignment). Used by
// both gateway requests and transparent operations.
//
// A request that selects no role is refused before the credential is admitted:
// nothing is logged in and nothing is cached. It is refused with
// errNoImplicitCredential when it carries no credential at all (the client
// must authenticate first), else with errNoRoleSelected. A
// credential admitted through a mount whose entity kind is human is refused
// with errHumanMountOnAgentLeg before the token is set on req: a human mount
// may admit without an audience binding of its own, so it never carries the
// agent leg.
func (c *Core) performImplicitAuth(ctx context.Context, req *logical.Request, autoAuthPath, authRole string) error {
	if authRole == "" {
		return noRoleRefusal(req)
	}

	// Mark request as implicit auth
	req.Transparent = true

	te, clearClientToken, err := c.resolveTransparentIdentity(ctx, req, autoAuthPath, "")
	if err != nil {
		return err
	}

	// One atomic load of the mount's naming in force: a mount flipped to
	// agent admits on the next request, one flipped to human is refused on
	// the next request, whatever its cached admissions. A mount publishing no
	// naming (facts that do not compile) answers no fact, so no group grants
	// through it and resolveRoleGrant refuses the request.
	if te.Admission != nil {
		if n := te.Admission.Mount.Load(); n != nil && n.Kind == logical.EntityKindHuman {
			return errHumanMountOnAgentLeg
		}
	}

	// A certificate (cert or X.509-SVID) is the credential: drop any stray
	// bearer so the cert-minted token ID becomes ClientToken below, and record
	// whether a handshake proved its key.
	if clearClientToken {
		req.ClientToken = ""
		req.ProofOfPossession = certFromHandshake(req)
	}
	req.SetTokenEntry(te)
	// The role this request asks for, for CheckToken to grant: the token is
	// an admission token, which carries no role of its own. With
	// req.Transparent, set above, it is also what tells CheckToken the token
	// came from admitting this request's own credential, not from a Warden
	// token presented explicitly. A string, so recording it allocates nothing.
	req.RequestedRole = authRole
	// Ensure ClientToken is set so downstream policy checks (fetchCBPAndTokenEntry)
	// don't short-circuit on the empty-token guard. For JWT transparent auth the
	// JWT string is already in ClientToken, but for cert transparent auth there is
	// no token in the request — only a certificate.
	if req.ClientToken == "" {
		req.ClientToken = te.ID
	}
	return nil
}

// resolveTransparentIdentity turns a credential into a cached-or-freshly-minted
// TokenEntry by routing through the auth mount at autoAuthPath: it resolves the
// mount, selects the registered TransparentTokenType, dispatches on the credential
// format, checks the transparent-token cache, and performs a singleflight login on
// a miss. It is the credential→TokenEntry core shared by performImplicitAuth (the
// primary/agent principal) and the secondary user-principal capture.
//
// It performs NO request mutation — no req.Transparent, no req.ClientToken write,
// no req.SetTokenEntry. Those belong to the primary principal alone and stay in
// performImplicitAuth; leaking any of them here would promote a secondary principal
// to primary. req is read only for the login HTTP context (TLS/forwarded cert),
// client IP, request ID, and cert extraction.
//
// credential, when non-empty, is the bearer token to authenticate — the secondary
// user path passes its header credential here, and the mount must be a bearer
// format (cert/X.509-SVID are rejected: a header can't carry a client cert). When
// empty, the credential is taken from the request the way the primary path expects
// (req.ClientToken for JWT/JWT-SVID, the forwarded/TLS cert for cert/X.509-SVID).
//
// clearClientToken is true when a certificate is the credential (cert or
// spiffe-cert); it signals the primary caller to drop a stray bearer so the
// cert-minted token ID becomes req.ClientToken. It is meaningless for (and
// ignored by) the secondary path.
//
// Transparent mode precedence rules:
//
//	Outer (handled before this function):
//	  - X-Warden-Token header → explicit auth, implicit auth skipped entirely.
//
//	Auth path (config only, no per-request override — resolved before calling):
//	  - Gateway and access paths: provider auto_auth_path config
//	  - Operations: the namespace's auto_auth_path, from its identity config
//
//	Inside this function:
//	  1. Resolve the mount and its backend at autoAuthPath, in one router
//	     lookup. Reject if no mount is registered.
//	  2. Ask the backend for its credential format
//	     (logical.CredentialFormatProvider). Reject if it reports none — that
//	     means the mount doesn't support implicit auth.
//	  3. Dispatch on that format to extract the credential the mount expects
//	     (TLS client cert vs JWT bearer). Reject with a specific error if the
//	     caller didn't present that credential.
//	  4. Look up the identity token cached for (mountAccessor, credential),
//	     falling through to an internal login on miss.
//
// The token is an admission token: one per credential and mount, whatever role
// a request asks for. The role is not part of the login, the cache key or the
// singleflight key; CheckToken grants it per request on the copy returned here
// (resolveRoleGrant), so requests for two roles share the one admission.
//
// Uses singleflight to prevent duplicate token creation when concurrent requests
// arrive with the same credential at the same mount. Every waiter gets its own
// copy of the entry, sharing the one *Admission.
func (c *Core) resolveTransparentIdentity(ctx context.Context, req *logical.Request, autoAuthPath, credential string) (te *TokenEntry, clearClientToken bool, err error) {
	// Inject client IP into context so validateIPBinding can read it
	// during cached token lookups. Without this, implicitly-authed tokens
	// bypass IP binding because the context has no client IP.
	if req.ClientIP != "" {
		ctx = context.WithValue(ctx, logical.ClientIPKey, req.ClientIP)
	}

	// Resolve the auth mount and its backend in one lookup. The backend names
	// the credential format it admits; the entry supplies the stable mount
	// accessor folded into the cache key.
	authMountEntry, authBackend := c.router.MatchingMountEntryAndBackend(ctx, autoAuthPath)
	if authMountEntry == nil {
		return nil, false, refusedAt("", autoAuthPath, "no auth mount is registered where implicit auth is configured")
	}
	mountAccessor := authMountEntry.Accessor

	// A backend that names no credential format is not a transparent auth
	// method: reject the request explicitly rather than silently falling back
	// to credential-format sniffing.
	formatProvider, ok := authBackend.(logical.CredentialFormatProvider)
	if !ok {
		return nil, false, refusedAt(authMountEntry.Type, autoAuthPath, "the auth mount does not support implicit auth")
	}
	credentialFormat := formatProvider.CredentialFormat()

	tc, err := transparentCredentialOf(req, credential, credentialFormat, authMountEntry.Type, autoAuthPath)
	if err != nil {
		return nil, false, err
	}
	credKey := tc.key // fingerprint or JWT — used for the post-login lookup
	// A credential authenticated by certificate, not by any bearer: signal the
	// primary caller to drop a stray Authorization bearer (ExtractToken falls
	// back to Authorization, so a cert request that also carries a bearer —
	// e.g. a secondary user token on Authorization — would otherwise leave that
	// bearer, not the cert-minted token ID, in ClientToken). This function
	// performs no request mutation.
	clearClientToken = tc.cert
	sfHash := sha256.Sum256([]byte(tc.kind + ":" + mountAccessor + ":" + credKey))
	singleflightKey := hex.EncodeToString(sfHash[:])
	loginData := map[string]any{}
	if !tc.cert {
		loginData["jwt"] = credKey
	}
	// lookupFunc takes its ctx rather than closing over the request's: inside the
	// singleflight it runs on the login's detached context.
	lookupFunc := func(ctx context.Context) (*TokenEntry, error) {
		return c.LookupTransparentToken(ctx, credKey, mountAccessor)
	}

	// Step 1: Try cached lookup
	// Note: cached tokens are returned without re-checking certificate revocation.
	// This is an accepted design trade-off — revocation is a best-effort signal and
	// the token TTL (default 1h) bounds the exposure window. Explicit login requests
	// always perform full revocation checks. To reduce exposure for revoked certs,
	// configure a shorter token_ttl on cert roles.
	te, err = lookupFunc(ctx)
	if err == nil && te != nil {
		return te, clearClientToken, nil
	}

	// IP binding violation means the token exists but the client IP doesn't match.
	// Return the error immediately — don't fall through and create a new token.
	if err == ErrOriginViolation {
		return nil, false, err
	}

	// Step 2: Token not found — perform the implicit auth, once for every request
	// presenting this credential to this mount. transparentAuthFlight runs it detached
	// from the request that started it, so that request's client going away does
	// not fail the others; the context keeps its values, the client IP set above
	// among them. Each caller waits on its own ctx.
	te, err = c.transparentAuthFlight.Do(ctx, singleflightKey, func(ctx context.Context) (*TokenEntry, error) {
		// Double-check: another goroutine may have just created the token
		checkTE, lookupErr := lookupFunc(ctx)
		if lookupErr == nil && checkTE != nil {
			return checkTE, nil
		}
		// Same as above: IP binding violation should not trigger re-login
		if lookupErr == ErrOriginViolation {
			return nil, lookupErr
		}

		// Build login request to the auto-auth path (e.g., auth/jwt/login or auth/cert/login)
		loginPath := strings.TrimSuffix(autoAuthPath, "/") + "/login"
		loginReq := &logical.Request{
			Operation:   logical.UpdateOperation,
			Path:        loginPath,
			HTTPRequest: req.HTTPRequest, // Carries TLS info and forwarded cert context
			Data:        loginData,
			ClientIP:    req.ClientIP,
			RequestID:   req.RequestID,
		}

		// Perform the login request
		loginResp, _, loginErr := c.handleLoginRequest(ctx, loginReq, true)
		if loginErr != nil {
			return nil, loginErr
		}

		if loginResp != nil && loginResp.Err != nil {
			return nil, loginResp.Err
		}

		if loginResp == nil || loginResp.Auth == nil {
			return nil, fmt.Errorf("implicit auth returned no auth data")
		}

		// Look the issued token up by its cache key, so the entry handed out
		// is the one the cache holds (a concurrent login for this credential
		// may have issued it), with that entry's admission.
		newTE, postErr := c.LookupTransparentToken(ctx, credKey, mountAccessor)
		if postErr != nil {
			return nil, fmt.Errorf("failed to lookup created token: %w", postErr)
		}

		return newTE, nil
	})
	if err != nil {
		return nil, false, err
	}
	// The flight hands one entry to every request that waited on it. Each gets
	// its own copy, since a request writes onto its entry (its role, or an
	// access backend's spec); the copies share the one *Admission, as every
	// copy of a token entry does. One allocation per waiter on a cache miss
	// (the flight's shared result is itself a copy).
	return te.Copy(), clearClientToken, nil
}

// transparentLoginTimeout bounds an implicit login, which runs detached from the
// requests waiting on it. It covers fetching the IdP's keys (OIDC discovery and
// JWKS) on a cold cache.
const transparentLoginTimeout = 30 * time.Second

// transparentLoginMaxDetached caps the implicit logins running detached at once.
// Their key is the credential presented, chosen before anyone has checked it, so
// without a cap every request sent with a fresh bearer and dropped would leave a
// login running for up to transparentLoginTimeout. Past the cap a login runs on
// the context of the request that started it, as before logins were detached. A
// node has far fewer distinct credentials logging in at once than this.
const transparentLoginMaxDetached = 256

// newTransparentAuthFlight builds the group implicit logins are coalesced through.
// A login still in flight ends with the node's active term, as the requests it
// serves do, instead of running on past a seal or a step-down.
func newTransparentAuthFlight(c *Core) *flight.Group[*TokenEntry] {
	return flight.New[*TokenEntry]("implicit login", transparentLoginTimeout, c.logger,
		flight.WithLifetime(func() context.Context { return c.activeContext }),
		flight.WithMaxDetached(transparentLoginMaxDetached))
}

// extractTransparentClientCert extracts the client certificate from a request.
// The cert forwarding middleware stores it in the request context after
// extracting it from either the header the listener names for its trusted
// proxies (trusted_proxy_client_cert_header) or, on a listener without
// trusted proxies, the TLS connection state (direct mTLS / LB passthrough).
// On cluster-forwarded requests (standby → leader), the header is
// re-forwarded and re-parsed, so ForwardedClientCert works correctly
// for all paths.
func extractTransparentClientCert(req *logical.Request) *x509.Certificate {
	if req.HTTPRequest == nil {
		return nil
	}

	return listener.ForwardedClientCert(req.HTTPRequest.Context())
}

// certFromHandshake reports whether the request's client certificate came from
// a TLS handshake with the client, which proves the client holds its key; one
// a proxy passed in a header proves nothing of the kind.
func certFromHandshake(req *logical.Request) bool {
	return req.HTTPRequest != nil && listener.ClientCertFromHandshake(req.HTTPRequest.Context())
}
