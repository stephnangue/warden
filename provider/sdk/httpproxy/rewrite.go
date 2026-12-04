package httpproxy

import (
	"context"
	"strings"

	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logical"
)

// RewriteContext is what a spec's ModifyResponse gets to rewrite a response with.
type RewriteContext struct {
	// Prefix is the external URL of this mount's gateway as the client addressed
	// it, through "/gateway" and without a trailing slash — for example
	// https://warden.example.com/v1/team-a/msgraph/role/m365/gateway. An upstream
	// URL rewritten onto it routes back through Warden under the same role.
	//
	// It is empty only for a spec that set RewriteWithoutPrefix, when the
	// external address cannot be determined: none is configured, it could not be
	// read, or the request path is not in a gateway shape. The body may then be
	// compressed; only the status and headers can be relied on.
	Prefix string

	// GatewayAPIPath is the path after the gateway segment before the proxy
	// replaces the request URL with the upstream URL. Empty means the gateway
	// shape could not be established unambiguously.
	GatewayAPIPath string

	// UpstreamBaseURL is the configured base selected for this request, before
	// the gateway path is appended. Providers use it to bound absolute links.
	UpstreamBaseURL string

	// MaxBodySize bounds how much of a response the hook may buffer.
	MaxBodySize int64
}

// rewriteGatewayAPIPath checks the mount-relative path core authorized before
// routing. A path with a gateway-named role or mount cannot be inferred by
// searching the outbound URL for the first "/gateway" segment.
func rewriteGatewayAPIPath(auditPath, inboundPath string) string {
	api, ok := PathAfterGateway(inboundPath)
	if !ok || auditPath == "" {
		return ""
	}
	rest := auditPath
	if rolePath, ok := strings.CutPrefix(rest, "role/"); ok {
		role, tail, found := strings.Cut(rolePath, "/")
		if !found || role == "" {
			return ""
		}
		rest = tail
	}
	if !strings.HasPrefix(rest, "gateway/") || rest[len("gateway"):] != api {
		return ""
	}
	return api
}

type rewriteCtxKeyT struct{}

var rewriteCtxKey = rewriteCtxKeyT{}

func withRewriteContext(ctx context.Context, rc RewriteContext) context.Context {
	return context.WithValue(ctx, rewriteCtxKey, rc)
}

func rewriteContextFrom(ctx context.Context) (RewriteContext, bool) {
	rc, ok := ctx.Value(rewriteCtxKey).(RewriteContext)
	return rc, ok
}

// rewritePrefix builds RewriteContext.Prefix for a request, or "" when it cannot:
// no external base is configured, or the gateway segment is not where a gateway
// path puts it.
//
// It is built from the path core recorded before routing (AuditPath), because by
// the time a response arrives the role-in-path form has been rewritten away; the
// prefix therefore keeps whichever form the client used — role in the path, or
// none with X-Warden-Role or default_role — and a link rewritten onto it is
// answered the way the original request was. The base comes from Warden's own
// configuration, never from the request.
func (b *proxyBackend) rewritePrefix(ctx context.Context, req *logical.Request) string {
	if b.externalBaseURL == nil {
		return ""
	}
	base := strings.TrimRight(b.externalBaseURL(ctx), "/")
	if base == "" {
		return ""
	}
	segs := strings.SplitN(strings.TrimPrefix(req.AuditPath, "/"), "/", 4)
	var gateway string
	switch {
	case len(segs) >= 1 && segs[0] == "gateway":
		gateway = "gateway"
	case len(segs) >= 3 && segs[0] == "role" && segs[1] != "" && segs[2] == "gateway":
		gateway = "role/" + segs[1] + "/gateway"
	default:
		return ""
	}
	nsPath := ""
	if ns, err := namespace.FromContext(ctx); err == nil && ns != nil {
		nsPath = ns.Path
	}
	return base + "/v1/" + nsPath + req.MountPoint + gateway
}
