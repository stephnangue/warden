package httpproxy

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/upstream"
)

// defaultAcceptJSON is the Accept value injected when no spec or dispatch
// override is in force and Accept defaulting is not suppressed.
const defaultAcceptJSON = "application/json"

// refuseBodyLabel refuses a body whose Content-Type core reads apart from the
// one the spec's DefaultHeaders replace it with: policy reads a body by the
// client's label, the upstream by the spec's. The two agree when both are JSON
// to core, or the same media type.
//
// It checks only the bodies core reads for policy: none on GET, HEAD and
// DELETE, on a spec that parses no body, or on a dispatch that bypasses
// parsing. Allocates nothing for a request it lets through.
func (b *proxyBackend) refuseBodyLabel(r *http.Request, dispatch Dispatch) (int, error) {
	if !b.spec.ParseStreamBody || dispatch.BypassBodyParsing || r.ContentLength == 0 {
		return 0, nil
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		return 0, nil
	}
	for name, value := range b.spec.DefaultHeaders {
		if !strings.EqualFold(name, "Content-Type") {
			continue
		}
		sent, forced := logical.BodyMediaType(r.Header.Get("Content-Type")), logical.BodyMediaType(value)
		if sent != forced && !(logical.IsJSONMediaType(sent) && logical.IsJSONMediaType(forced)) {
			return http.StatusUnsupportedMediaType,
				fmt.Errorf("this gateway sends every request body as %s: send the body with that Content-Type", forced)
		}
	}
	return 0, nil
}

func (b *proxyBackend) handleGateway(ctx context.Context, req *logical.Request) {
	// Framework-side fields are atomic — read directly.
	timeout := b.Timeout()
	maxBody := b.MaxBodySize()
	// Provider-local fields still need the RLock. extraState comes out of the
	// same snapshot the spec hooks below read; it must not be mutated here.
	b.mu.RLock()
	providerURL := b.providerURL
	proxy := b.Proxy
	state := b.extraState
	b.mu.RUnlock()

	// A spec may pick a different deadline for this request shape than the
	// mount-wide one — an MCP subscription is open-ended where a tool call is
	// not. Zero means "keep the mount timeout".
	if b.spec.SelectTimeout != nil {
		if d := b.spec.SelectTimeout(req, state); d > 0 {
			timeout = d
		}
	}

	credExtractor := b.spec.ExtractCredentials
	var dispatch Dispatch
	if b.spec.ResolveUpstream != nil {
		if d, ok := b.spec.ResolveUpstream(req.HTTPRequest, providerURL, state); ok {
			dispatch = d
			if d.UpstreamURL != "" {
				providerURL = d.UpstreamURL
			}
			if d.ExtractCredentials != nil {
				credExtractor = d.ExtractCredentials
			}
			if d.MaxBodySize > 0 {
				maxBody = d.MaxBodySize
			}
		}
	}

	// A request the provider will not forward is answered here, before any
	// credential is extracted or the upstream is contacted.
	status, err := b.refuseBodyLabel(req.HTTPRequest, dispatch)
	if err == nil && b.spec.RefuseRequest != nil {
		status, err = b.spec.RefuseRequest(req, providerURL, state)
	}
	if err != nil {
		b.writeRefusal(req, status, err)
		return
	}

	// Apply timeout if configured
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
		req.HTTPRequest = req.HTTPRequest.WithContext(ctx)
	}

	// The failures written below, and the proxy's 502 and 504, answer the
	// call by its id on an MCP mount. Done after the timeout, whose context
	// is not derived from the request's own. Costs an allocation only on a
	// request that has a single call with an id.
	if b.spec.RenderGatewayError != nil {
		req.HTTPRequest = WithMCPCallID(req)
	}

	// Enforce max body size
	if maxBody <= 0 {
		maxBody = framework.DefaultMaxBodySize
	}
	req.HTTPRequest.Body = http.MaxBytesReader(req.ResponseWriter, req.HTTPRequest.Body, maxBody)

	// A spec that checks forms has every multipart body read here, whole and
	// under the cap just set, and forwards the form written from the parts it
	// read. A dispatch that bypasses body parsing keeps its body unread.
	if b.spec.CheckForm != nil && !dispatch.BypassBodyParsing && hasMultipartLabel(req.HTTPRequest.Header) {
		if status, err := b.readForm(req, state, maxBody); err != nil {
			b.writeRefusal(req, status, err)
			return
		}
	}

	// Extract credentials using provider-specific extractor.
	// Skip on stream-unauthenticated requests: core skipped credential
	// minting, so req.Credential is nil — the extractor would 401 a probe
	// that the backend has explicitly cleared for upstream pass-through
	// (e.g. Git smart-HTTP first probe → upstream WWW-Authenticate →
	// client retry with Basic Auth).
	var credHeaders map[string]string
	if !req.StreamUnauthenticated {
		var err error
		credHeaders, err = credExtractor(req)
		if err != nil {
			b.Logger.Warn("Failed to get credentials", logger.Err(err))
			// The credential Warden minted lacks what the extractor needs: Warden's
			// fault, not the caller's authentication, so it is classed internal.
			// The 401 is kept as it has always been answered.
			if !b.writeGatewayFailure(req.ResponseWriter, req.HTTPRequest, &logical.GatewayFailure{
				Class: logical.GatewayFailureInternal, Status: http.StatusUnauthorized, Err: errCredentialNotUsable,
				RequestID: req.RequestID,
			}) {
				http.Error(req.ResponseWriter, "Unauthorized", http.StatusUnauthorized)
			}
			return
		}
	}

	// Dropped segments are read off the first "/gateway" in the full path, as the
	// provider read them. Should a namespace, mount or role named "gateway" come
	// first, that cut is not the routed one, and the segments dropped (and the
	// host a provider built from them) would not be the request's; such a path
	// is refused rather than guessed at.
	if dispatch.DropSegments > 0 && req.AuditPath != "" {
		routed, ok := gatewayAPIFromAuditPath(req.AuditPath)
		if cut, _ := PathAfterGateway(req.HTTPRequest.URL.Path); !ok || cut != routed {
			b.Logger.Error("Gateway path is ambiguous: a path segment before it is named gateway",
				logger.String("audit_path", req.AuditPath))
			b.writeInternalFailure(req)
			return
		}
	}

	// Build target URL
	parsedURL, err := buildTargetURL(providerURL, req.HTTPRequest.URL.Path, req.HTTPRequest.URL.RawQuery, dispatch.DropSegments)
	if err != nil {
		b.Logger.Error("Failed to build target URL", logger.Err(err))
		b.writeInternalFailure(req)
		return
	}
	// The client's own escaping of the gateway path, for a provider that asks
	// for it. Only a request whose path carried an escape has one, and only one
	// that decodes to the authorized path is used; anything else keeps the URL
	// built above. Not combined with dropped segments: no provider needs both.
	if b.spec.PreserveEscapedPath != nil && dispatch.DropSegments == 0 &&
		req.HTTPRequest.URL.RawPath != "" && b.spec.PreserveEscapedPath(state) {
		if u, ok := escapedTargetURL(providerURL, req.HTTPRequest.URL); ok {
			parsedURL = u
		}
	}

	// Prepare request for proxying
	r := req.HTTPRequest
	r.URL = parsedURL
	r.Host = parsedURL.Host
	r.RequestURI = "" // Required for outgoing requests

	// Clean headers and inject credentials
	b.prepareHeaders(r, credHeaders, dispatch)

	// Mark this mount's traffic so ModifyResponse can declare the response
	// per-principal. Keyed on the spec opting into MCP enforcement, which is
	// the only thing that means "responses here are judged per principal".
	//
	// Deliberately NOT req.MCPDescriptor != nil: proxyBackend implements
	// MCPPolicyEnforced for every provider it backs, so core installs the
	// empty sentinel on github, openai and git traffic too. Reading that as
	// "governed" would mark the whole provider surface uncacheable by any
	// shared cache — a cost nothing here is asking anyone to pay.
	//
	// Being per-mount rather than per-request is the point: it covers the
	// listing where every item survived and no filter was attached, the
	// resources/read gated request-side, and resources/templates/list, which
	// is cacheable but is not a filterable family.
	if b.spec.ShouldEnforceMCPPolicy != nil {
		r = r.WithContext(withMCPGoverned(r.Context()))
	}

	// When the policy layer attached an MCP list filter, carry it into the
	// proxy's ModifyResponse via the request context, and strip Accept-Encoding
	// so the transport returns a decompressed body the filter can parse (a
	// gzip'd list response would otherwise fail closed on every call).
	if req.MCPListFilter != nil {
		r = r.WithContext(withMCPListFilter(r.Context(), req.MCPListFilter))
		r.Header.Del("Accept-Encoding")
	}

	// A spec that rewrites this response gets it through the same hook, with
	// where its links should point. Accept-Encoding is dropped so the body arrives
	// uncompressed and can be read; a request with no prefix to rewrite onto is
	// left exactly as it was, unless the spec asked to decide that case itself.
	if b.spec.ModifyResponse != nil && b.spec.RewriteResponse != nil && b.spec.RewriteResponse(r, state) {
		if prefix := b.rewritePrefix(ctx, req); prefix != "" {
			r = r.WithContext(withRewriteContext(r.Context(), RewriteContext{Prefix: prefix, UpstreamBase: providerURL, State: state, MaxBodySize: maxBody}))
			// A hook that rewrites headers only never reads the body, so the
			// client keeps whatever compression it asked for.
			if !b.spec.RewriteHeadersOnly {
				r.Header.Del("Accept-Encoding")
			}
		} else if b.spec.RewriteWithoutPrefix {
			r = r.WithContext(withRewriteContext(r.Context(), RewriteContext{UpstreamBase: providerURL, State: state, MaxBodySize: maxBody}))
		}
	}

	b.Logger.Trace("Proxying request",
		logger.String("provider", b.spec.Name),
		logger.String("path", r.URL.Path),
		logger.String("method", r.Method),
	)

	// Forward the request (body streams through without buffering unless an
	// MCP list filter is installed, which buffers only the list response)
	proxy.ServeHTTP(req.ResponseWriter, r)
}

// writeInternalFailure answers a request whose upstream address could not be
// built, rendered when the spec renders its errors.
func (b *proxyBackend) writeInternalFailure(req *logical.Request) {
	if !b.writeGatewayFailure(req.ResponseWriter, req.HTTPRequest, &logical.GatewayFailure{
		Class: logical.GatewayFailureInternal, Status: http.StatusInternalServerError, Err: errUpstreamAddress,
		RequestID: req.RequestID,
	}) {
		http.Error(req.ResponseWriter, "Internal server error", http.StatusInternalServerError)
	}
}

// writeRefusal answers a request the gateway will not forward, rendered when
// the spec renders its errors. A status outside 400-599 is answered as 400.
func (b *proxyBackend) writeRefusal(req *logical.Request, status int, err error) {
	if status < 400 || status > 599 {
		status = http.StatusBadRequest
	}
	if !b.writeGatewayFailure(req.ResponseWriter, req.HTTPRequest, &logical.GatewayFailure{
		Class: logical.ClassifyGatewayFailure(status, err), Status: status, Err: err,
		RequestID: req.RequestID,
	}) {
		http.Error(req.ResponseWriter, err.Error(), status)
	}
}

// buildTargetURL constructs the target URL from the gateway path. path is the
// decoded request path the request was authorized on; it is escaped once on
// the wire and never decoded again (see package upstream). dropSegments is a
// Dispatch.DropSegments: that many leading segments of the path after
// "/gateway" are not forwarded.
func buildTargetURL(providerURL, path, rawQuery string, dropSegments int) (*url.URL, error) {
	// Providers whose upstream is instance-specific (gitlab, kubernetes,
	// splunk, mcp, ...) ship an empty DefaultURL and require the operator
	// to configure one. Guard here so a request to an unconfigured mount fails
	// with a clear, logged error instead of forwarding to a schemeless URL
	// that surfaces as an opaque proxy-level 502.
	if providerURL == "" {
		return nil, fmt.Errorf("upstream URL not configured")
	}
	apiPath, ok := PathAfterGateway(path)
	if !ok {
		return nil, fmt.Errorf("invalid gateway path: %s", path)
	}
	// Preserve the client's path after "/gateway" verbatim, including whether it
	// ended in a slash. A bare ".../gateway" (empty suffix) targets the configured
	// upstream URL as-is; ".../gateway/" appends a slash. This lets a path-bearing
	// upstream such as https://mcp.slack.com/mcp be reached without a forced
	// trailing slash that strict servers 301-redirect; host-only upstreams are
	// unaffected since net/http sends an empty path as "/".

	for i := 0; i < dropSegments; i++ {
		// Each dropped segment is "/<segment>"; what follows it, from its own
		// "/", is the rest of the authorized path.
		if !strings.HasPrefix(apiPath, "/") {
			return nil, fmt.Errorf("gateway path has fewer than %d segments to drop", dropSegments)
		}
		next := strings.IndexByte(apiPath[1:], '/')
		if next == -1 {
			apiPath = ""
			continue
		}
		apiPath = apiPath[1+next:]
	}
	return upstream.URL(providerURL, apiPath, rawQuery)
}

// escapedTargetURL is the upstream URL with the client's escaping of the path
// after the gateway segment kept on the wire. ok is false when that escaping
// does not line up with the decoded path the request was authorized on
// (framework.EscapedTail); upstream.EscapedURL checks the same once more, so
// nothing policy did not see is ever forwarded.
func escapedTargetURL(providerURL string, u *url.URL) (*url.URL, bool) {
	apiPath, ok := PathAfterGateway(u.Path)
	if !ok {
		return nil, false
	}
	escaped, ok := framework.EscapedTail(u, apiPath)
	if !ok {
		return nil, false
	}
	target, err := upstream.EscapedURL(providerURL, apiPath, escaped, u.RawQuery)
	if err != nil {
		return nil, false
	}
	return target, true
}

// PathAfterGateway returns the portion of path that follows the first
// "/gateway" segment, with that segment stripped. Returns ok=false when no
// "/gateway" segment is present in the path. Exposed so providers
// implementing ResolveUpstream can extract the API-shaped path slice from
// req.URL.Path without re-implementing the strip rule.
//
// Only a whole segment matches (see framework.AfterGatewaySegment): a mount,
// namespace or role named "gateway-prod" or "gateways" is not the gateway.
func PathAfterGateway(path string) (string, bool) {
	return framework.AfterGatewaySegment(path)
}

// gatewayAPIFromAuditPath returns the path after the gateway segment of a
// mount-relative path, "gateway/..." or "role/<role>/gateway/...", the forms
// core routes to a gateway. ok is false for any other shape.
func gatewayAPIFromAuditPath(audit string) (string, bool) {
	rest := audit
	if r, ok := strings.CutPrefix(rest, "role/"); ok {
		slash := strings.IndexByte(r, '/')
		if slash <= 0 {
			return "", false
		}
		rest = r[slash+1:]
	}
	// A slice of audit, "" or "/...": nothing is allocated on the request path.
	if rest == "gateway" || strings.HasPrefix(rest, "gateway/") {
		return rest[len("gateway"):], true
	}
	return "", false
}

// resolveAcceptDefault returns the Accept value to inject when the client did
// not set one. Empty string means "do not inject anything."
//
// Precedence:
//  1. dispatch.Accept (non-empty) wins.
//  2. Otherwise, if dispatch.SkipDefaultAccept is set, suppress.
//  3. Otherwise, fall through to specDefault, defaulting to defaultAcceptJSON
//     when specDefault is empty.
func resolveAcceptDefault(specDefault string, dispatch Dispatch) string {
	if dispatch.Accept != "" {
		return dispatch.Accept
	}
	if dispatch.SkipDefaultAccept {
		return ""
	}
	if specDefault != "" {
		return specDefault
	}
	return defaultAcceptJSON
}

// prepareHeaders removes unwanted headers and injects credential + provider headers.
// The dispatch carries per-request overrides for Accept defaulting and dynamic-header
// injection; zero values mean "use the spec defaults."
func (b *proxyBackend) prepareHeaders(r *http.Request, credHeaders map[string]string, dispatch Dispatch) {
	b.spec.StripInboundHeaders(r.Header)

	// Inject credential headers
	for k, v := range credHeaders {
		r.Header.Set(k, v)
	}

	// Inject static default headers
	for k, v := range b.spec.DefaultHeaders {
		r.Header.Set(k, v)
	}

	// Inject dynamic headers as fallbacks — only set if the client didn't already
	// provide them. This differs from DefaultHeaders and credential headers which
	// always override. SkipDynamicHeaders lets per-request dispatches opt out.
	if b.spec.DynamicHeaders != nil && !dispatch.SkipDynamicHeaders {
		b.mu.RLock()
		state := b.extraState
		b.mu.RUnlock()
		for k, v := range b.spec.DynamicHeaders(state) {
			if r.Header.Get(k) == "" {
				r.Header.Set(k, v)
			}
		}
	}

	if r.Header.Get("Accept") == "" {
		if accept := resolveAcceptDefault(b.spec.DefaultAccept, dispatch); accept != "" {
			r.Header.Set("Accept", accept)
		}
	}

	// Set User-Agent if not already set
	if r.Header.Get("User-Agent") == "" {
		ua := "warden-" + b.spec.Name + "-proxy"
		if b.spec.UserAgent != "" {
			ua = b.spec.UserAgent
		}
		r.Header.Set("User-Agent", ua)
	}
}
