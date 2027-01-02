package http

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/middleware"
	metrics "github.com/hashicorp/go-metrics/compat"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/helper/copybuf"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

const (
	// defaultForwardingTimeout is the maximum time for a forwarded request to
	// the active node before timing out, when not explicitly configured.
	defaultForwardingTimeout = 60 * time.Second

	// forwardingIdleConns is how many idle connections a standby keeps to
	// the active node: forwarded requests in flight at once, past this, open
	// a connection each and close it after, a full handshake every time.
	forwardingIdleConns = 100

	// sysMCPPath is Warden's own MCP discovery endpoint, served through the
	// /v1/sys/ catch-all like every system path. It is the one control-plane
	// path that can answer with an open-ended SSE stream
	// (subscriptions/listen), so the standby forwarder treats it specially
	// (isSysMCPPath), in every namespace.
	sysMCPPath = "/v1/sys/mcp"
)

// isSysMCPPath reports whether path names the discovery endpoint: in the root
// namespace, or in a child one by path ("/v1/team/sys/mcp"). The header-named
// namespace uses the root form.
func isSysMCPPath(path string) bool {
	return path == sysMCPPath || (strings.HasPrefix(path, "/v1/") && strings.HasSuffix(path, "/sys/mcp"))
}

// HandlerProperties contains configuration for the HTTP handler
type HandlerProperties struct {
	Core   *core.Core
	Logger *logger.GatedLogger

	// Version is the server build version surfaced in /v1/sys/health.
	// Empty means the version field is omitted from the response.
	Version string

	// ClusterTLSConfigFunc returns the current cluster mTLS config for
	// forwarding requests from standby to active. When nil, forwarding
	// uses plain HTTP (backward compatible).
	ClusterTLSConfigFunc func() *tls.Config

	// ForwardingTimeout overrides the default forwarding timeout.
	// Zero means use the default (60s).
	ForwardingTimeout time.Duration
}

// Handler creates and returns the main HTTP handler for Warden.
func Handler(props *HandlerProperties) http.Handler {
	// Create a shared forwarder for standby-to-active request forwarding.
	// Used both by the generic handler (pre-check) and the logical handler
	// (mid-request standby transition race).
	fwdTimeout := props.ForwardingTimeout
	if fwdTimeout == 0 {
		fwdTimeout = defaultForwardingTimeout
	}
	forwarder := newStandbyForwarder(props.Logger, props.ClusterTLSConfigFunc, fwdTimeout)
	forwarder.core = props.Core

	// Wrap with generic handler middleware
	return wrapGenericHandler(props.Core, newMux(props, forwarder), props.Logger, forwarder)
}

// routeKind says how a route reaches the core.
type routeKind int

const (
	// routeLogical routes through handleLogical into Core.HandleRequest: the
	// request path, which authenticates, authorizes and audits every request.
	routeLogical routeKind = iota

	// routeInfra is served before the request path, unauthenticated and
	// unaudited by design: cluster health and seal state, initialization, and
	// the origin-root discovery documents a client fetches before it holds a
	// credential. Nothing else may be one (TestRoutes_NoBypass).
	routeInfra
)

// route is one registration on Warden's mux.
type route struct {
	pattern string
	kind    routeKind
	handler http.Handler
}

// newMux registers routes on a new mux.
func newMux(props *HandlerProperties, forwarder *standbyForwarder) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range routes(props, forwarder) {
		mux.Handle(r.pattern, r.handler)
	}
	return mux
}

// routes is every registration on Warden's mux, each marked with how it
// reaches the core. Everything under /v1/ is the request path except the
// infrastructure endpoints, which must answer on standby and sealed nodes.
func routes(props *HandlerProperties, forwarder *standbyForwarder) []route {
	core := props.Core
	log := props.Logger
	logical := handleLogical(core, log, forwarder)
	return []route{
		// HA endpoints — must work on standby and sealed nodes.
		// Registered before the /v1/sys/ catch-all.
		{"/v1/sys/health", routeInfra, handleSysHealth(core, log, props.Version)},
		{"/v1/sys/ready", routeInfra, handleSysReady(core, log)},
		{"/v1/sys/leader", routeInfra, handleSysLeader(core, log)},
		{"/v1/sys/seal-status", routeInfra, handleSysSealStatus(core, log)},

		// System init endpoint - handles initialization before system is ready
		{"/v1/sys/init", routeInfra, handleSysInit(core, log)},

		// OIDC issuer discovery + JWKS (Workload Identity Federation). Served
		// at the origin root — not under /v1/ — so an upstream STS fetches
		// them at the standard well-known path. Unauthenticated;
		// wrapGenericHandler exempts these from the /v1/ prefix check.
		// Deliberately NOT in standbyAllowedPaths: only the active node holds
		// the signing key/config, so standbys forward.
		{oidcDiscoveryPath, routeInfra, handleOIDCDiscovery(core, log)},
		{oidcJWKSPath, routeInfra, handleOIDCJWKS(core, log)},

		// RFC 9728 protected resource metadata. Also origin-root and
		// unauthenticated — a client fetches it precisely because it has no
		// user credential yet. Registered twice: the bare path, and the
		// subtree, because the resource's own path is appended to the
		// well-known prefix.
		{prmPath, routeInfra, handlePRM(core, log)},
		{prmPath + "/", routeInfra, handlePRM(core, log)},

		// System backend endpoints - catch-all for /v1/sys/
		// Handles providers, auth, namespaces, credentials, etc.
		{"/v1/sys/", routeLogical, logical},

		// Logical backend endpoints - catch-all for /v1/
		// Handles provider-specific operations (e.g., /v1/aws/, /v1/provider/)
		{"/v1/", routeLogical, logical},
	}
}

// standbyAllowedPaths are paths that can be served directly by standby nodes
// without forwarding to the active node.
var standbyAllowedPaths = map[string]bool{
	"/v1/sys/health":      true,
	"/v1/sys/ready":       true,
	"/v1/sys/leader":      true,
	"/v1/sys/seal-status": true,
	"/v1/sys/init":        true,
}

// standbyForwarder manages reverse proxy forwarding from standby to active.
type standbyForwarder struct {
	mu                sync.RWMutex
	proxy             *httputil.ReverseProxy
	cachedClusterAddr string // cluster address of the last-known leader; used to detect leader changes and invalidate the cached proxy
	cachedServerName  string // cert CN of the last-known leader; used to detect cert rotation across leadership terms
	logger            *logger.GatedLogger
	tlsConfigFunc     func() *tls.Config // returns cluster mTLS config; nil = plain HTTP
	core              *core.Core         // used for fresh leader lookups in ErrorHandler
	forwardingTimeout time.Duration      // max time for a forwarded request
}

func newStandbyForwarder(log *logger.GatedLogger, tlsConfigFunc func() *tls.Config, forwardingTimeout time.Duration) *standbyForwarder {
	return &standbyForwarder{logger: log, tlsConfigFunc: tlsConfigFunc, forwardingTimeout: forwardingTimeout}
}

// getProxy returns a reverse proxy targeting the current leader's cluster
// address. It caches the proxy and recreates it if the leader changes.
// redirectAddr is the leader's API address used for 307 redirects when
// the proxy encounters an error (e.g., active node unreachable).
func (f *standbyForwarder) getProxy(clusterAddr, redirectAddr string) *httputil.ReverseProxy {
	// Read the current TLS cert CN before checking the cache.
	// Each leadership term generates a new cert, so the CN changes even
	// if the cluster address stays the same (e.g., same node re-elected).
	serverName := f.currentServerName()

	f.mu.RLock()
	if f.cachedClusterAddr == clusterAddr && f.cachedServerName == serverName && f.proxy != nil {
		proxy := f.proxy
		f.mu.RUnlock()
		return proxy
	}
	f.mu.RUnlock()

	f.mu.Lock()
	defer f.mu.Unlock()

	// Double-check after acquiring write lock
	if f.cachedClusterAddr == clusterAddr && f.cachedServerName == serverName && f.proxy != nil {
		return f.proxy
	}

	target, err := url.Parse(clusterAddr)
	if err != nil {
		f.logger.Error("failed to parse cluster address for forwarding", logger.Err(err))
		return nil
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: f.forwardingTimeout,
		IdleConnTimeout:       30 * time.Second,
		// The transport reaches one host, the active node, so all its idle
		// connections may be to it.
		MaxIdleConns:        forwardingIdleConns,
		MaxIdleConnsPerHost: forwardingIdleConns,
	}
	if f.tlsConfigFunc == nil {
		f.logger.Error("mTLS is required for request forwarding but no TLS config func was provided")
		return nil
	}
	tlsCfg := f.tlsConfigFunc()
	if tlsCfg == nil {
		f.logger.Error("mTLS is required for request forwarding but TLS config func returned nil")
		return nil
	}
	// Build a client-side TLS config from the cluster identity. We use
	// the same cert/key for mutual authentication and the same CA pool
	// for verifying the peer. All nodes share the same self-signed cert
	// (active advertises its cert+key, standbys load it). ServerName is
	// set to the cert's CN (fw-{uuid}) so standard hostname verification
	// passes without needing IP SANs.
	if serverName == "" {
		if len(tlsCfg.Certificates) > 0 && tlsCfg.Certificates[0].Leaf != nil {
			serverName = tlsCfg.Certificates[0].Leaf.Subject.CommonName
		}
	}
	transport.TLSClientConfig = &tls.Config{
		Certificates: tlsCfg.Certificates,
		RootCAs:      tlsCfg.RootCAs,
		ServerName:   serverName,
	}

	// Close idle connections from the old proxy's transport to prevent
	// leaking connections to a previous leader.
	if f.proxy != nil {
		if t, ok := f.proxy.Transport.(*http.Transport); ok {
			t.CloseIdleConnections()
		}
	}

	f.proxy = &httputil.ReverseProxy{
		// Every forwarded response is copied through a buffer; pooled, it is
		// not allocated per response.
		BufferPool: copybuf.ProxyPool,
		// Rewrite, not Director: it runs after ReverseProxy has removed the
		// hop-by-hop headers, the ones the client's Connection header names
		// among them, so a client cannot remove the headers set here. It
		// reads the client's request, in, and writes the one sent, out.
		Rewrite: func(pr *httputil.ProxyRequest) {
			in, out := pr.In, pr.Out
			out.URL.Scheme = target.Scheme
			out.URL.Host = target.Host
			restoreClientPath(out)
			// ReverseProxy re-encodes, before Rewrite, a query it finds
			// unparsable. The active node gets the query the client sent:
			// a SigV4 signature covers it, and the active node checks it
			// again.
			out.URL.RawQuery = in.URL.RawQuery
			// Do NOT rewrite out.Host — preserve the original Host header
			// so signature-sensitive protocols (e.g., AWS SigV4) that sign
			// the Host header are not broken by forwarding. out.URL.Host
			// handles connection routing; out.Host is the Host header sent
			// over the wire.

			// ReverseProxy removed Forwarded and the X-Forwarded headers
			// before Rewrite: each is set again below.
			//
			// Standard proxy header: original Host for backend awareness.
			out.Header.Set("X-Forwarded-Host", in.Host)

			// The active node takes the client's address from the rightmost
			// X-Forwarded-For entry: the address this node resolved, which
			// must therefore always be the last one, or the chain dropped —
			// otherwise the rightmost entry would be whatever the client
			// sent.
			if chain := forwardedFor(in.Header.Values("X-Forwarded-For"), in.RemoteAddr); chain != "" {
				out.Header.Set("X-Forwarded-For", chain)
			}
			// Forwarded goes on as the client sent it, as it did.
			if v := in.Header["Forwarded"]; len(v) > 0 {
				out.Header["Forwarded"] = slices.Clone(v)
			}
			// X-Real-IP is the client's own, never this node's view: a node
			// from before the address was resolved at the listener would
			// read it first.
			out.Header.Del("X-Real-IP")
			if in.TLS != nil {
				out.Header.Set("X-Forwarded-Proto", "https")
			} else if proto := in.Header.Get("X-Forwarded-Proto"); proto != "" {
				out.Header.Set("X-Forwarded-Proto", proto)
			} else {
				out.Header.Set("X-Forwarded-Proto", "http")
			}

			// Re-inject any forwarded client certificate that the API
			// middleware extracted and stripped: the active node's cluster
			// listener reads it from the hop's header.
			listener.SetClusterClientCert(in.Context(), out.Header)

			// Carry the request id this node assigned, so the active node
			// audits and answers the request under the same id rather than
			// none. It travels in an internal header, which the cluster
			// listener consumes: the client's own X-Request-Id is left as
			// sent. A client-sent copy of the internal header never goes on.
			out.Header.Del(listener.ForwardedRequestIDHeader)
			if id := middleware.GetReqID(in.Context()); id != "" {
				out.Header.Set(listener.ForwardedRequestIDHeader, id)
			}
		},
		Transport: transport,
		// On proxy error (active node unreachable, stepping down, etc.),
		// attempt a fresh leader lookup. If the leader changed, redirect
		// to the new leader. If unchanged or unavailable, return 503
		// instead of redirecting to a potentially dead address.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			f.logger.Warn("error forwarding request to active node",
				logger.Err(err),
				logger.String("path", r.URL.Path),
				logger.String("cluster_addr", clusterAddr))

			if isConnectionError(err) && f.core != nil {
				_, freshLeaderAddr, freshClusterAddr, leaderErr := f.core.Leader()
				if leaderErr != nil || freshLeaderAddr == "" {
					respondError(w, http.StatusServiceUnavailable, "active node unreachable and no new leader elected")
					return
				}
				if freshClusterAddr != clusterAddr || freshLeaderAddr != redirectAddr {
					// Leader changed — redirect to the new leader
					f.logger.Info("leader changed during forwarding error, redirecting to new leader",
						logger.String("new_leader", freshLeaderAddr))
					respondStandby(w, r, freshLeaderAddr)
					return
				}
				// Same leader address but unreachable — return 503
				respondError(w, http.StatusServiceUnavailable, "active node unreachable")
				return
			}

			// For non-connection errors (e.g., TLS handshake), do a fresh
			// leader lookup before redirecting to avoid stale addresses.
			if f.core != nil {
				_, freshLeaderAddr, _, leaderErr := f.core.Leader()
				if leaderErr == nil && freshLeaderAddr != "" {
					respondStandby(w, r, freshLeaderAddr)
					return
				}
			}
			respondStandby(w, r, redirectAddr)
		},
	}
	f.cachedClusterAddr = clusterAddr
	f.cachedServerName = serverName
	return f.proxy
}

// currentServerName returns the cert CN from the current cluster TLS config.
// This is cheap (pointer traversal, no crypto) and used to detect when the
// leader's TLS identity has changed across leadership terms.
func (f *standbyForwarder) currentServerName() string {
	if f.tlsConfigFunc == nil {
		return ""
	}
	tlsCfg := f.tlsConfigFunc()
	if tlsCfg == nil {
		return ""
	}
	if len(tlsCfg.Certificates) > 0 && tlsCfg.Certificates[0].Leaf != nil {
		return tlsCfg.Certificates[0].Leaf.Subject.CommonName
	}
	return ""
}

// wrapGenericHandler wraps the main handler with cross-cutting concerns:
//   - X-Warden-Provider /v1/ exemption (rewrite-then-validate)
//   - Path validation
//   - Standby request forwarding via reverse proxy with mTLS
//
// The X-Warden-Provider exemption lets clients (notably git clients
// using http.extraheader) send requests at the literal upstream path
// shape (e.g. /<owner>/<repo>.git/...) without the /v1/ prefix. The
// middleware prepends /v1/ so the downstream validation, mux, and core
// synthesis at core/request_handler.go:354-367 all see the canonical
// shape. Requests that already include /v1/ are passed through
// unchanged (idempotent).
//
// sys/-targeted requests are rejected up-front with 400, matching the
// existing core rejection at core/request_handler.go:355-357. Without
// this, /sys/health + X-Warden-Provider would rewrite to /v1/sys/health
// and reach handleSysHealth (which bypasses handleLogical), silently
// serving the health endpoint instead of rejecting the malformed
// routing intent.
//
// No SigV4 rejection here: core's existing check at
// request_handler.go:358-360 catches SigV4 + X-Warden-Provider
// combinations after the rewrite, and nothing between this middleware
// and that check observes the mutated URL in any persistent state.
func wrapGenericHandler(c *core.Core, handler http.Handler, log *logger.GatedLogger, forwarder *standbyForwarder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Origin-root well-known documents are resolved FIRST, before the
		// X-Warden-Provider rewrite below. Those documents live outside /v1/ by
		// specification, and a client that sets X-Warden-Provider as a
		// connection-wide default would otherwise have its discovery fetch
		// rewritten to /v1/.well-known/... and 404 — silently breaking the very
		// bootstrap the document exists to drive.
		//
		// A standby forwards: only the active node holds the signing key and the
		// live mount table these documents are derived from.
		if isOIDCIssuerPath(r.URL.Path) || isPRMPath(r.URL.Path) {
			if c != nil && c.Standby() {
				forwardToActive(c, forwarder, w, r)
				return
			}
			handler.ServeHTTP(w, r)
			return
		}

		// Whether the path arrived percent-encoded, read before the
		// X-Warden-Provider rewrite clears RawPath. Only such a path is
		// checked for dot and empty segments below: a literal one is
		// redirected to the clean path by the router behind this wrapper,
		// except under CONNECT, which the router does not clean and
		// handleLogical refuses before building a request from the path.
		// TestHandler_NoDotSegmentReachesALogicalRequest pins all three.
		encodedPath := r.URL.RawPath != ""

		// X-Warden-Provider /v1/ exemption. Only rewrites when the
		// header is non-empty AND the path is missing /v1/. Empty
		// header values (Header.Get returns "" for both absent and
		// present-but-empty) are treated as absent — the request
		// flows through to the /v1/ validation below, which is the
		// correct error.
		if provider := r.Header.Get("X-Warden-Provider"); provider != "" && !strings.HasPrefix(r.URL.Path, "/v1/") {
			// Reject sys/ targets before the rewrite. Without this,
			// /sys/health (with X-Warden-Provider) would rewrite to
			// /v1/sys/health and reach handleSysHealth — never hitting
			// core's sys/ rejection at request_handler.go:355-357.
			trimmed := strings.TrimPrefix(r.URL.Path, "/")
			if strings.HasPrefix(trimmed, "sys/") || trimmed == "sys" {
				respondError(w, http.StatusBadRequest, "X-Warden-Provider is not honored on system backend paths")
				return
			}
			// Rewrite. RawPath moves with Path: the same plain "/v1"
			// goes in front of both, so the client's escaping of the
			// rest (a "%2F" inside an identifier) is kept and RawPath
			// stays a valid encoding of Path.
			r.URL.Path = "/v1" + r.URL.Path
			if r.URL.RawPath != "" {
				r.URL.RawPath = "/v1" + r.URL.RawPath
			}
		}

		// Validate request path
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			respondError(w, http.StatusNotFound, "path must begin with /v1/")
			return
		}
		if encodedPath && !canonicalRequestPath(r.URL.Path) {
			respondError(w, http.StatusBadRequest, errNonCanonicalPath)
			return
		}

		// On standby nodes, forward requests to the active node
		// unless the path is explicitly allowed on standby.
		if c != nil && c.Standby() && !standbyAllowedPaths[r.URL.Path] {
			forwardToActive(c, forwarder, w, r)
			return
		}

		handler.ServeHTTP(w, r)
	})
}

// isForwardedGatewayRequest reports whether r is provider gateway traffic —
// what Warden proxies to an upstream, as opposed to its own control plane.
//
// Two shapes qualify, because a standby sees the request before core has
// canonicalised it. The path shape matches the segment rule the providers'
// own patterns use ("gateway" and "gateway/..."), so "/v1/mcp/gateway" and
// "/v1/mcp/role/agent/gateway/foo" qualify while a mount named
// "gateway-config" does not. The header shape catches header-routed clients:
// wrapGenericHandler only prepends "/v1" to those, and the
// "<mount>/role/<role>/gateway/<api>" path is synthesised later, on the
// active node — so a header-routed request reaches here carrying the bare
// upstream path and no gateway segment at all.
//
// sys/ is excluded outright: it is control plane whatever its last segment
// happens to be, and X-Warden-Provider is rejected on it upstream of here.
func isForwardedGatewayRequest(r *http.Request) bool {
	// The origin-root well-known documents are resolved and forwarded ahead
	// of the X-Warden-Provider rewrite, so they are the one shape that
	// reaches here carrying the header without having been through it. A
	// client that sets the header as a connection-wide default would
	// otherwise have its discovery fetch classified as gateway traffic.
	if isOIDCIssuerPath(r.URL.Path) || isPRMPath(r.URL.Path) {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/v1/sys/") || r.URL.Path == "/v1/sys" {
		return false
	}
	if r.Header.Get("X-Warden-Provider") != "" {
		return true
	}
	_, ok := framework.AfterGatewaySegment(r.URL.Path)
	return ok
}

// forwardedFor is the X-Forwarded-For a standby sends: the chain the request
// arrived with, then the address this node resolved for the client, last.
// remoteAddr is that address, with a port or bare; when it is neither, the
// chain is dropped and forwardedFor is empty.
func forwardedFor(chain []string, remoteAddr string) string {
	client, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		ip := net.ParseIP(remoteAddr)
		if ip == nil {
			return ""
		}
		client = ip.String()
	}
	if len(chain) == 0 {
		return client
	}
	n := len(client)
	for _, entry := range chain {
		n += len(entry) + len(", ")
	}
	var b strings.Builder
	b.Grow(n)
	for _, entry := range chain {
		b.WriteString(entry)
		b.WriteString(", ")
	}
	b.WriteString(client)
	return b.String()
}

// restoreClientPath puts back the path req's request line carried, which this
// node may have rewritten (the X-Warden-Provider prefix here, a role header in
// core). The active node serves the same handler, so it rewrites the path again
// itself; and a DPoP proof signs the path the client sent, which the active
// node must therefore see.
func restoreClientPath(req *http.Request) {
	if req.RequestURI == "" {
		return
	}
	u, err := url.ParseRequestURI(req.RequestURI)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return
	}
	req.URL.Path, req.URL.RawPath = u.Path, u.RawPath
}

// forwardToActive forwards a request to the active node via the shared
// reverse proxy. Falls back to a 307 redirect if the proxy is unavailable.
func forwardToActive(c *core.Core, forwarder *standbyForwarder, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	_, leaderAddr, clusterAddr, err := c.Leader()
	if err != nil || leaderAddr == "" {
		metrics.IncrCounter([]string{"ha", "forward", "error"}, 1)
		respondError(w, http.StatusServiceUnavailable, "node is standby and no active node found")
		return
	}

	if clusterAddr != "" {
		if proxy := forwarder.getProxy(clusterAddr, leaderAddr); proxy != nil {
			// Traffic proxied from a standby is written on the standby's own
			// listener, with the standby's deadlines armed. The active node
			// clears its own when it takes the streaming branch, but that says
			// nothing about this connection — without the same clear here an
			// HA stream still dies at the standby's http_write_timeout.
			//
			// Gateway traffic and the MCP discovery endpoint both qualify:
			// whatever the former proxies may run long, streaming or not, and
			// the latter answers subscriptions/listen with an open-ended SSE
			// stream. Both deadlines go, not just the write one — once the
			// body is forwarded, an armed read deadline cancels the request
			// context and tears down an idle stream. Everything else forwards
			// under the standby's caps.
			if isForwardedGatewayRequest(r) || isSysMCPPath(r.URL.Path) {
				if err := logical.ClearStreamDeadlines(w); err != nil {
					c.Logger().Warn("could not clear connection deadlines for forwarded request",
						logger.Err(err),
						logger.String("path", r.URL.Path),
					)
				}
			}
			serveForwarded(proxy, w, r)
			metrics.MeasureSince([]string{"ha", "forward", "duration"}, start)
			metrics.IncrCounter([]string{"ha", "forward", "success"}, 1)
			return
		}
	}

	metrics.IncrCounter([]string{"ha", "forward", "redirect"}, 1)
	respondStandby(w, r, leaderAddr)
}

// serveForwarded has proxy answer r. When the active node cuts its response
// short, proxy aborts this one, always after the status is written. What the
// active node sent is then flushed before the abort goes on, for the reason
// abortIfInterrupted gives.
func serveForwarded(proxy http.Handler, w http.ResponseWriter, r *http.Request) {
	defer func() {
		e := recover()
		if e == nil {
			return
		}
		if e == http.ErrAbortHandler {
			_ = http.NewResponseController(w).Flush()
		}
		panic(e)
	}()
	proxy.ServeHTTP(w, r)
}

// respondStandby issues a 307 Temporary Redirect to the active leader node.
// This allows the client to retry the request directly against the leader
func respondStandby(w http.ResponseWriter, r *http.Request, leaderAddr string) {
	target, err := url.Parse(leaderAddr)
	if err != nil {
		respondError(w, http.StatusServiceUnavailable, "invalid leader address")
		return
	}
	target.Path = r.URL.Path
	// The client's own encoding, so an encoded slash inside a segment (an ARN
	// in a model path) reaches the leader as one segment, not two. Empty after
	// the X-Warden-Provider rewrite, which is right for the rewritten path.
	target.RawPath = r.URL.RawPath
	target.RawQuery = r.URL.RawQuery
	http.Redirect(w, r, target.String(), http.StatusTemporaryRedirect)
}

// isConnectionError returns true if the error indicates the remote peer is
// unreachable (connection refused, reset, closed). These errors mean the
// active node is likely dead and a redirect to its address would fail too.
func isConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		// Only match dial errors (connection refused/timeout) and
		// read/write errors (connection reset). Exclude DNS, TLS, etc.
		return netErr.Op == "dial" || netErr.Op == "read" || netErr.Op == "write"
	}
	return false
}
