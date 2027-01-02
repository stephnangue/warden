package httpproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// TokenExtractorFunc resolves the agent and user principals carried by an
// incoming HTTP request. See logical.Backend.ExtractTokens for the contract
// every implementation must honor — in particular, when userLeg is false it
// MUST return user == "" and MUST resolve agent exactly as it did before the
// user leg existed.
type TokenExtractorFunc func(r *http.Request, userLeg bool) (agent, user string)

// Dispatch carries per-request overrides returned by ProviderSpec.ResolveUpstream.
// Zero values mean "fall through to the spec/mount default." Used by providers
// that carry multiple protocols on the same mount and need different upstreams,
// credential formats, header policies, or size caps depending on the path.
type Dispatch struct {
	// UpstreamURL overrides providerURL for this request.
	UpstreamURL string

	// DropSegments is how many leading segments of the path after "/gateway"
	// address the upstream rather than belong to it — a host named in the path,
	// say — and are not forwarded. The rest of the authorized path is forwarded
	// as it is, so a provider can shorten it but never forward another. A path
	// with fewer segments fails the request, and so does a gateway path whose
	// "/gateway" cut is ambiguous (a namespace, mount or role named "gateway"
	// before it), since the dropped segments might then not be the ones the
	// provider read. UpstreamURL should be built from the dropped segments.
	DropSegments int

	// ExtractCredentials overrides Spec.ExtractCredentials for this request.
	ExtractCredentials CredentialExtractor

	// Accept overrides Spec.DefaultAccept for this request. When empty, the
	// spec default applies unless SkipDefaultAccept is also set.
	Accept string

	// SkipDefaultAccept suppresses Accept injection entirely when Accept is
	// empty: no header is set and the client's own Accept negotiation is
	// preserved. Required for protocols whose clients negotiate their own
	// Accept and would be broken by a JSON default.
	SkipDefaultAccept bool

	// SkipDynamicHeaders disables Spec.DynamicHeaders injection for this
	// request. Used when the request targets a surface where the dynamic
	// headers are irrelevant or harmful.
	SkipDynamicHeaders bool

	// MaxBodySize overrides the per-mount max_body_size for this request when > 0.
	// Used by protocols that legitimately need larger caps than the REST default
	// (e.g. uploading large binary payloads). When 0, falls through to b.MaxBodySize.
	MaxBodySize int64

	// BypassBodyParsing suppresses the framework's request-body parsing step for
	// this request even when the backend has ParseStreamBody=true. Used by
	// protocols whose request bodies are binary (and would be wasteful or
	// harmful to parse as JSON / form-urlencoded). Honoured via the proxy
	// backend's request-aware ShouldParseStreamBody implementation, which
	// consults ResolveUpstream and inspects this field.
	BypassBodyParsing bool
}

// ProviderSpec fully describes an HTTP proxy provider.
// All shared behavior is handled by the httpproxy package; only provider-specific
// differences are captured here.
type ProviderSpec struct {
	// Name is the provider identifier (e.g., "openai", "anthropic").
	Name string

	// DefaultURL is the upstream API base URL (e.g., "https://api.openai.com").
	DefaultURL string

	// URLConfigKey is the config key for the URL (e.g., "openai_url").
	URLConfigKey string

	// DefaultTimeout is the default request timeout.
	DefaultTimeout time.Duration

	// ParseStreamBody enables request body parsing for policy evaluation.
	ParseStreamBody bool

	// UserAgent is the User-Agent string for proxied requests.
	// If empty, defaults to "warden-{Name}-proxy".
	UserAgent string

	// HelpText is the backend help description.
	HelpText string

	// ExtractCredentials extracts credentials from the request and returns
	// headers to inject into the proxied request.
	ExtractCredentials CredentialExtractor

	// ExtractToken optionally overrides token extraction from HTTP requests.
	// If nil, uses DefaultTokenExtractor (X-Warden-Token / Authorization: Bearer).
	ExtractToken TokenExtractorFunc

	// ExtraHeadersToRemove are provider-specific headers to strip beyond the base set.
	ExtraHeadersToRemove []string

	// ExtraHeaderPrefixesToRemove strips every header whose name begins with one
	// of these prefixes, compared case-insensitively — for a header family whose
	// names the client chooses, such as Kubernetes' Impersonate-Extra-<key>.
	ExtraHeaderPrefixesToRemove []string

	// DefaultHeaders are static headers always set on proxied requests (e.g., tfe's "Content-Type").
	// With a Content-Type here, a body the client labels as another type is
	// refused with 415: policy read it by the client's label.
	DefaultHeaders map[string]string

	// DynamicHeaders returns headers to set based on current config state.
	// Called on every request as fallbacks — only set if the client did not
	// already provide the header. Use DefaultHeaders for headers that must
	// always override client values.
	DynamicHeaders func(state map[string]any) map[string]string

	// DefaultAccept overrides the default Accept header (defaults to "application/json").
	DefaultAccept string

	// ExtraConfigFields defines additional config fields beyond the standard set.
	ExtraConfigFields map[string]*framework.FieldSchema

	// OnConfigRead is called during config read to add extra fields to the response.
	OnConfigRead func(state map[string]any) map[string]any

	// OnConfigWrite is called during config write to process extra fields.
	OnConfigWrite func(d *framework.FieldData, state map[string]any) (map[string]any, error)

	// OnInitialize is called during Initialize to load extra fields from persisted config.
	OnInitialize func(config map[string]any, state map[string]any) map[string]any

	// OnFirstConfig is called once in a mount's life: when Initialize finds no
	// persisted config, just before it persists the defaults. It stamps
	// create-time defaults into state, and only there, so a setting a new mount
	// gets on by default can stay off for a mount created before the setting
	// existed (whose persisted config simply lacks the key). It receives a copy
	// of the state and must leave keys already set (from mount-time config)
	// alone.
	OnFirstConfig func(state map[string]any) map[string]any

	// ValidateExtraConfig is called during config validation for extra fields.
	// If nil, no extra validation is performed beyond the standard fields.
	ValidateExtraConfig func(conf map[string]any) error

	// NewTransport creates the shared HTTP transport for this provider type.
	// Called lazily on first backend instantiation via sync.Once.
	// Returns the transport and a shutdown function.
	// If nil, DefaultNewTransport is used.
	NewTransport func() (*http.Transport, func())

	// ResolveUpstream optionally returns per-request overrides for upstream
	// URL, credential extraction, header policy, and body cap. When nil — or
	// when the call returns ok=false — the spec/mount defaults apply unchanged.
	// Used by providers that carry multiple protocols on the same mount and
	// need to route a subset of paths to a different upstream surface.
	//
	// state is the backend's extraState — the same map populated by
	// OnInitialize/OnConfigWrite and read by DynamicHeaders. The reference is
	// handed off after a read-lock snapshot; the closure must NOT mutate the
	// map (concurrent writers replace the reference under the write lock, so
	// in-place mutation here would race). Reads are safe because OnConfigWrite
	// receives a clone, so the live map is never mutated in place.
	//
	// It may run several times for one request (ShouldParseStreamBody,
	// StreamBodyLimit and the gateway each resolve it), so it must be cheap,
	// deterministic for a given request and state, and free of side effects.
	ResolveUpstream func(r *http.Request, providerURL string, state map[string]any) (Dispatch, bool)

	// RefuseRequest optionally refuses a request the provider will not forward —
	// an operation it does not support, or an upstream it no longer trusts — by
	// returning the status to answer with and the client-facing reason. A nil
	// error lets the request through, and so does an unset hook.
	//
	// It runs in the gateway, after authentication, policy and credential
	// issuance, with providerURL already resolved by ResolveUpstream and before
	// any credential is extracted, so nothing reaches the upstream for a refused
	// request. It only ever narrows what policy allowed. The same rules as
	// ResolveUpstream apply: cheap, side-effect free, state read and never mutated.
	// It gets the logical request so it can read what policy read (req.Data,
	// for a provider that parses bodies); req.HTTPRequest is the HTTP request.
	// Neither is written.
	RefuseRequest func(req *logical.Request, providerURL string, state map[string]any) (int, error)

	// CheckForm optionally checks the parts of a multipart/form-data body, and
	// makes the gateway forward the form it read. When set, the gateway reads
	// such a body whole, under the body cap, into a Form; refuses a body it does
	// not read, and any other multipart type; calls CheckForm; and forwards a
	// form written from the parts, under a new boundary. A non-nil error refuses
	// the request with the status returned, as for RefuseRequest.
	//
	// It runs after RefuseRequest, on a request RefuseRequest let through, and
	// before any credential is extracted, also for a request passed through
	// unauthenticated. It does not run on a dispatch with BypassBodyParsing,
	// whose body is forwarded unread, nor on a request without a body.
	//
	// The body is held in memory until the request ends: one buffer of its size,
	// part contents forwarded from it without a copy. A request that is not
	// multipart pays one header check and no allocation. The rules of
	// ResolveUpstream apply: cheap, state read and never mutated. The form and
	// its contents are read only, and not kept after the call. A spec with a
	// Content-Type in DefaultHeaders cannot set it.
	CheckForm func(req *logical.Request, form *Form, state map[string]any) (int, error)

	// PreserveEscapedPath opts a request into forwarding the client's own
	// escaping of the path after the gateway segment (a "%2F" inside an
	// identifier), when it decodes to exactly the path the request was
	// authorized on; otherwise the decoded path is sent, escaped once, as
	// without it. Nil means never. Read the state as for ResolveUpstream.
	PreserveEscapedPath func(state map[string]any) bool

	// RewriteResponse and ModifyResponse optionally let a provider rewrite an
	// upstream response — Graph's absolute paging links, say, back onto the
	// gateway. RewriteResponse decides per request (state as for ResolveUpstream:
	// read, never mutate); when it returns true and Warden knows its external base
	// URL, the gateway asks the upstream for an uncompressed body and hands the
	// response to ModifyResponse with a RewriteContext (see RewriteWithoutPrefix
	// for when it does not). Both must be set for either to take effect; a
	// provider that sets neither pays nothing.
	//
	// ModifyResponse runs on the proxy's response path for every rewritten
	// request, concurrently, so it must be safe for concurrent use. A body it
	// cannot rewrite is usually better passed through than refused; an error it
	// returns is answered by the proxy as a 502. It is not called on a response
	// an MCP list filter handles, so it is no enforcement point for MCP lists.
	RewriteResponse func(r *http.Request, state map[string]any) bool
	ModifyResponse  func(resp *http.Response, rc RewriteContext) error

	// RewriteWithoutPrefix has ModifyResponse run even when Warden's external
	// address cannot be determined, with an empty RewriteContext.Prefix, so the
	// provider decides what an unrewritable response means — refusing one that
	// would hand the client an upstream URL it reaches around Warden, say. Off,
	// such a response passes through untouched and costs nothing. With an empty
	// prefix the body is not asked for uncompressed: only the status and headers
	// can be relied on.
	RewriteWithoutPrefix bool

	// RewriteHeadersOnly says ModifyResponse rewrites headers only (paging
	// Link headers, a Location), so the body is not asked for uncompressed and
	// the client keeps its compression. The hook must then leave the body as
	// it is, since it may still be compressed, or check Content-Encoding first,
	// as one that reads the body of a rare error does.
	RewriteHeadersOnly bool

	// GetAuthRoleFromRequest optionally extracts the auth role from request
	// context. The shared httpproxy backend wires this into the core's
	// TransparentAuthRoleExtractor flow, so the spec hook is consulted only
	// when the path-based role lookup is empty and BEFORE the X-Warden-Role
	// header override but BEFORE the mount's default_role fallback.
	//
	// Return "" for "no role contribution — caller falls back to default_role";
	// this is also the default behaviour when the hook is unset. Return a
	// non-empty role to supply a role for this request.
	GetAuthRoleFromRequest func(r *http.Request) string

	// IsUnauthenticatedRequest optionally lets the provider declare that a
	// specific request should bypass authentication and pass through to the
	// upstream. Consulted by the shared httpproxy backend's
	// IsUnauthenticatedPath implementation; if the hook returns true the
	// request is treated as unauthenticated. If it returns false (or the hook
	// is unset), the static StreamingBackend.UnauthenticatedPaths list still
	// applies as a fallback — providers can rely on both mechanisms.
	//
	// Used by providers whose mount carries a protocol that probes for auth
	// (Git smart-HTTP first probe → upstream WWW-Authenticate → client retry
	// with Basic Auth) where the same path is "unauth" on the probe and
	// "auth-required" on the retry. The hook receives the parsed HTTP
	// request and the mount-relative path so it can correlate headers and
	// path shape.
	//
	// The handler still runs for unauthenticated requests; req.Credential
	// will be nil, so providers must ensure their gateway path is safe to
	// invoke without minted credentials (see gateway.go's
	// StreamUnauthenticated guard).
	IsUnauthenticatedRequest func(r *http.Request, path string) bool

	// ShouldEnforceMCPPolicy optionally opts this provider into
	// body-authoritative MCP policy enforcement. When set, the
	// core handler calls this hook on every request matched to this
	// backend; if it returns true the request body is buffered and
	// strict-parsed as JSON-RPC before policy evaluation runs. The
	// shared proxyBackend implements logical.MCPPolicyEnforced by
	// delegating to this hook.
	//
	// Returning true on traffic that is not a JSON-RPC POST will deny
	// the request at policy eval time (the parser fails closed on
	// non-JSON or empty bodies). MCP providers should gate on method +
	// Content-Type to leave SSE GETs and session-close DELETEs alone.
	//
	// MCP-enforcing specs MUST set ParseStreamBody: false. Opting into
	// the framework's stream-body parser would consume the body before
	// the MCP extractor runs.
	ShouldEnforceMCPPolicy func(req *logical.Request) bool

	// GitPush optionally reports that a request is a git push, so that core reads
	// its head and git policies judge it (logical.GitPushEnforced). canonical maps
	// a push option to the name and value the host reads; nil takes the text
	// around the option's first "=". A spec that sets it forwards such a request
	// with BypassBodyParsing, or core would read the body twice.
	GitPush func(r *http.Request) (canonical func(option string) (name, value string, ok bool), push bool)

	// SelectTimeout optionally picks a per-request deadline in place of the
	// mount's timeout, from whatever the gateway already knows about the
	// request — for MCP providers, the parsed method on req.MCPDescriptor.
	//
	// It is for a response with no end of its own: a request it picks a deadline
	// for is marked open-ended (logical.Request.OpenEnded), so that reaching the
	// deadline ends the response normally instead of interrupting it.
	//
	// Return 0 for "use the mount timeout"; that is also the behaviour when
	// the hook is unset, so a provider that does not set it is untouched.
	// state is the backend's extraState, handed off under the same read-lock
	// snapshot as ResolveUpstream and subject to the same rule: read it,
	// never mutate it.
	//
	// This exists so one mount can bound an open-ended subscription and an
	// ordinary call differently. Raising the mount timeout to hold a stream
	// open would instead give every hung call on the mount that same
	// ceiling.
	SelectTimeout func(req *logical.Request, state map[string]any) time.Duration

	// RenderGatewayError optionally answers a gateway request Warden failed
	// itself — authentication, policy, credential issuance — in the upstream's
	// native error shape, so the provider's SDKs read it as they would one of
	// the upstream's own errors instead of failing to parse Warden's generic
	// {"errors": [...]} body. It is never called for an error the upstream sent:
	// those pass through untouched.
	//
	// Return nil to keep Warden's generic body; that is also the behaviour when
	// the hook is unset, so a provider that does not set it is untouched. The
	// response must carry StatusCode, Headers and Body, and StatusCode must be
	// f.Status: the status is Warden's decision about retryability, and the
	// renderer only changes how it is worded. The one exception is a failure
	// whose protocol prescribes its own status, as MCP does a header
	// mismatch's 400, and git the 200 of a push it reports as refused; core
	// only ever raises those itself, never the gateway.
	//
	// It takes the HTTP request rather than the logical one so the gateway's
	// own failures, which have only the HTTP request, can be rendered by the
	// same hook. On an MCP mount that request carries the id of the call
	// being answered; see WithMCPCallID. When core refuses a git push it
	// carries what the push asked for; see GitPushOf.
	RenderGatewayError func(r *http.Request, f *logical.GatewayFailure) *logical.Response
}

// proxyBackend is the concrete backend type created by NewFactory.
type proxyBackend struct {
	*framework.StreamingBackend
	providerURL   string
	spec          *ProviderSpec
	extraState    map[string]any
	mu            sync.RWMutex
	tlsSkipVerify bool
	caData        string

	// externalBaseURL is core's ExternalBaseURL, for RewriteContext.Prefix. Nil
	// outside core, which turns response rewriting off.
	externalBaseURL func(ctx context.Context) string

	// configWriteMu serializes config writes, so each one validates, persists
	// and applies against the configuration the previous one left.
	configWriteMu sync.Mutex
}

// ValidateSpec checks that required ProviderSpec fields are set.
//
// DefaultURL is deliberately not required: an empty value is how a provider
// declares that its upstream is per-deployment and must be configured on the
// mount, and buildTargetURL refuses a request that arrives with neither.
func ValidateSpec(spec *ProviderSpec) error {
	if spec == nil {
		return fmt.Errorf("provider spec is nil")
	}
	if spec.Name == "" {
		return fmt.Errorf("provider spec Name is required")
	}
	if spec.URLConfigKey == "" {
		return fmt.Errorf("provider spec URLConfigKey is required")
	}
	if spec.ExtractCredentials == nil {
		return fmt.Errorf("provider spec ExtractCredentials is required")
	}
	// A spec relying on it to refuse what it cannot rewrite would otherwise
	// refuse nothing.
	if spec.RewriteWithoutPrefix && (spec.RewriteResponse == nil || spec.ModifyResponse == nil) {
		return fmt.Errorf("provider spec RewriteWithoutPrefix needs RewriteResponse and ModifyResponse")
	}
	if spec.RewriteHeadersOnly && (spec.RewriteResponse == nil || spec.ModifyResponse == nil) {
		return fmt.Errorf("provider spec RewriteHeadersOnly needs RewriteResponse and ModifyResponse")
	}
	// DefaultHeaders would replace the Content-Type of the form the gateway
	// wrote, and its boundary with it.
	if spec.CheckForm != nil {
		for name := range spec.DefaultHeaders {
			if strings.EqualFold(name, "Content-Type") {
				return fmt.Errorf("provider spec CheckForm cannot be set with a Content-Type in DefaultHeaders")
			}
		}
	}
	return nil
}

// NewFactory creates a logical.Factory from a ProviderSpec.
func NewFactory(spec *ProviderSpec) logical.Factory {
	if err := ValidateSpec(spec); err != nil {
		// Return a factory that always fails — catches spec bugs at mount time
		return func(_ context.Context, _ *logical.BackendConfig) (logical.Backend, error) {
			return nil, err
		}
	}

	newTransport := spec.NewTransport
	if newTransport == nil {
		newTransport = DefaultNewTransport
	}

	var (
		sharedTransport *http.Transport
		shutdownFn      func()
		transportOnce   sync.Once
	)

	return func(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		transportOnce.Do(func() {
			sharedTransport, shutdownFn = newTransport()
		})
		b := &proxyBackend{
			spec:            spec,
			extraState:      make(map[string]any),
			externalBaseURL: conf.ExternalBaseURL,
		}

		tokenExtractor := spec.ExtractToken
		if tokenExtractor == nil {
			tokenExtractor = DefaultTokenExtractor
		}

		b.StreamingBackend = &framework.StreamingBackend{
			StreamingPaths: []*framework.StreamingPath{
				{
					Pattern:         "gateway",
					Handler:         b.handleGatewayStreaming,
					HelpSynopsis:    spec.Name + " Gateway proxy",
					HelpDescription: "Proxies requests to " + spec.Name + " API with credential injection",
				},
				{
					Pattern:         "gateway/.*",
					Handler:         b.handleGatewayStreaming,
					HelpSynopsis:    spec.Name + " Gateway proxy",
					HelpDescription: "Proxies requests to " + spec.Name + " API with credential injection",
				},
				{
					Pattern:         "role/[^/]+/gateway",
					Handler:         b.handleTransparentGatewayStreaming,
					HelpSynopsis:    spec.Name + " Transparent Gateway proxy",
					HelpDescription: "Proxies requests to " + spec.Name + " API with role embedded in URL path",
				},
				{
					Pattern:         "role/[^/]+/gateway/.*",
					Handler:         b.handleTransparentGatewayStreaming,
					HelpSynopsis:    spec.Name + " Transparent Gateway proxy",
					HelpDescription: "Proxies requests to " + spec.Name + " API with role embedded in URL path",
				},
			},
			ParseStreamBody: spec.ParseStreamBody,
			Backend: &framework.Backend{
				Help:           spec.HelpText,
				BackendType:    spec.Name,
				BackendClass:   logical.ClassProvider,
				TokenExtractor: tokenExtractor,
				Paths:          b.paths(),
			},
		}

		// Set common fields
		b.Logger = conf.Logger.WithSubsystem(spec.Name)
		b.StorageView = conf.StorageView

		// Seed an empty transparent config; SetTransparentConfig below replaces it
		// if conf.Config carries non-empty values.
		b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{})

		// A spec that renders its errors answers the proxy's own failures (502,
		// 504) the same way. Set before InitProxy: the proxy reads it unlocked.
		if spec.RenderGatewayError != nil {
			b.StreamingBackend.ProxyErrorWriter = b.writeProxyFailure
		}

		// Initialize reverse proxy with provider-type shared transport
		b.StreamingBackend.InitProxy(sharedTransport)

		// Prune MCP list responses when the policy layer attaches a filter.
		// No-op for every request that carries none, so non-MCP providers are
		// unaffected.
		b.installMCPListFilter()

		// Register transport shutdown hook
		if conf.RegisterShutdownHook != nil && shutdownFn != nil {
			conf.RegisterShutdownHook(spec.Name+"-transport", shutdownFn)
		}

		if err := b.StreamingBackend.Setup(ctx, conf); err != nil {
			return nil, err
		}

		// Set defaults
		b.SetMaxBodySize(framework.DefaultMaxBodySize)
		b.SetTimeout(spec.DefaultTimeout)
		b.providerURL = spec.DefaultURL

		// Apply configuration if provided
		if len(conf.Config) > 0 {
			if err := ValidateConfig(conf.Config, spec.URLConfigKey); err != nil {
				return nil, fmt.Errorf("invalid configuration: %w", err)
			}
			if spec.ValidateExtraConfig != nil {
				if err := spec.ValidateExtraConfig(conf.Config); err != nil {
					return nil, fmt.Errorf("invalid configuration: %w", err)
				}
			}
			parsedConfig := ParseConfig(conf.Config, spec.URLConfigKey, spec.DefaultURL, spec.DefaultTimeout)
			b.providerURL = strings.TrimRight(parsedConfig.ProviderURL, "/")
			b.SetMaxBodySize(parsedConfig.MaxBodySize)
			b.SetTimeout(parsedConfig.Timeout)

			b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{
				AutoAuthPath:    parsedConfig.AutoAuthPath,
				DefaultAuthRole: parsedConfig.DefaultAuthRole,
				UserAuthPath:    parsedConfig.UserAuthPath,

				UserAuthRoleStored: parsedConfig.UserAuthRoleStored,
			})

			// Apply TLS configuration if provided
			if parsedConfig.CAData != "" || parsedConfig.TLSSkipVerify {
				transport, err := NewTransportWithTLS(parsedConfig.CAData, parsedConfig.TLSSkipVerify)
				if err != nil {
					return nil, fmt.Errorf("invalid TLS configuration: %w", err)
				}
				b.SetTransport(transport)
				b.tlsSkipVerify = parsedConfig.TLSSkipVerify
				b.caData = parsedConfig.CAData
			}

			// Process extra config fields
			if spec.OnInitialize != nil {
				b.extraState = spec.OnInitialize(conf.Config, b.extraState)
			}
		}

		return b, nil
	}
}

// Initialize loads persisted config from storage.
func (b *proxyBackend) Initialize(ctx context.Context) error {
	if b.StorageView == nil {
		return nil
	}
	// The mount is routed before it is initialized, so a config write can
	// arrive now; it must not interleave with loading the stored config.
	b.configWriteMu.Lock()
	defer b.configWriteMu.Unlock()

	entry, err := b.StorageView.Get(ctx, "config")
	if err != nil {
		return fmt.Errorf("failed to read config from storage: %w", err)
	}
	if entry != nil {
		var config map[string]any
		if err := entry.DecodeJSON(&config); err != nil {
			return fmt.Errorf("failed to decode config: %w", err)
		}

		b.mu.Lock()
		if urlVal, ok := config[b.spec.URLConfigKey].(string); ok && urlVal != "" {
			b.providerURL = strings.TrimRight(urlVal, "/")
		}

		// Parse max_body_size from persisted config
		if maxSize, ok := config["max_body_size"]; ok {
			if size, parsed := ReadInt64Config(maxSize); parsed {
				b.SetMaxBodySize(size)
			}
		}

		if timeoutStr, ok := config["timeout"].(string); ok && timeoutStr != "" {
			// A stored zero keeps the default: the timeout is the only bound
			// on how long an upstream may take.
			if timeout, err := time.ParseDuration(timeoutStr); err == nil && timeout > 0 {
				b.SetTimeout(timeout)
			} else if err == nil {
				b.Logger.Warn("ignoring stored timeout that is not positive; keeping the default",
					logger.String("timeout", timeoutStr),
					logger.String("default", b.Timeout().String()))
			}
		}

		autoAuthPath, _ := config["auto_auth_path"].(string)
		defaultRole, _ := config["default_role"].(string)
		userAuthPath, _ := config["user_auth_path"].(string)
		// A persisted user_token_header from a pre-0.20 config is ignored: the
		// user credential now always rides Authorization.
		if hdr, _ := config["user_token_header"].(string); hdr != "" {
			b.Logger.Warn("ignoring retired user_token_header config key; the user credential now rides Authorization",
				logger.String("user_token_header", hdr))
		}
		b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{
			AutoAuthPath:    autoAuthPath,
			DefaultAuthRole: defaultRole,
			UserAuthPath:    userAuthPath,

			UserAuthRoleStored: framework.HasUserAuthRole(config),
		})

		// Load TLS configuration
		skipVerify, _ := config["tls_skip_verify"].(bool)
		caData, _ := config["ca_data"].(string)
		if caData != "" || skipVerify {
			transport, err := NewTransportWithTLS(caData, skipVerify)
			if err != nil {
				b.mu.Unlock()
				return fmt.Errorf("failed to configure TLS: %w", err)
			}
			b.SetTransport(transport)
			b.tlsSkipVerify = skipVerify
			b.caData = caData
		}

		// Load extra state
		if b.spec.OnInitialize != nil {
			b.extraState = b.spec.OnInitialize(config, b.extraState)
		}
		b.mu.Unlock()
	} else {
		// No persisted config: this mount is new. Stamp the spec's create-time
		// defaults before persisting, so they land in storage and survive reloads.
		if b.spec.OnFirstConfig != nil {
			b.mu.Lock()
			b.extraState = b.spec.OnFirstConfig(cloneExtraState(b.extraState))
			b.mu.Unlock()
		}

		// No persisted config — persist defaults
		tc := b.TransparentConfig()
		b.mu.RLock()
		configData := map[string]any{
			b.spec.URLConfigKey: b.providerURL,
			"max_body_size":     b.MaxBodySize(),
			"timeout":           b.Timeout().String(),
			"auto_auth_path":    tc.AutoAuthPath,
			"default_role":      tc.DefaultAuthRole,
			"user_auth_path":    tc.UserAuthPath,
			"tls_skip_verify":   b.tlsSkipVerify,
			"ca_data":           b.caData,
		}

		// Add extra state defaults
		if b.spec.OnConfigRead != nil {
			for k, v := range b.spec.OnConfigRead(b.extraState) {
				configData[k] = v
			}
		}
		b.mu.RUnlock()

		defaultEntry, err := sdklogical.StorageEntryJSON("config", configData)
		if err != nil {
			return fmt.Errorf("failed to create default config entry: %w", err)
		}
		if err := b.StorageView.Put(ctx, defaultEntry); err != nil {
			return fmt.Errorf("failed to persist default config: %w", err)
		}
		b.Logger.Info("persisted default configuration for new " + b.spec.Name + " provider")
	}
	return nil
}

// paths returns the configuration paths for the provider.
func (b *proxyBackend) paths() []*framework.Path {
	return []*framework.Path{
		b.pathConfig(),
	}
}

// handleGatewayStreaming handles streaming gateway requests.
func (b *proxyBackend) handleGatewayStreaming(ctx context.Context, req *logical.Request, fd *framework.FieldData) error {
	b.handleGateway(ctx, req)
	return nil
}

// handleTransparentGatewayStreaming handles gateway requests with implicit auth.
func (b *proxyBackend) handleTransparentGatewayStreaming(ctx context.Context, req *logical.Request, fd *framework.FieldData) error {
	req.Path = b.StreamingBackend.RewriteTransparentPath(req.Path)
	b.handleGateway(ctx, req)
	return nil
}

// SensitiveConfigFields returns the list of config fields that should be masked in output.
func (b *proxyBackend) SensitiveConfigFields() []string {
	// None: ca_data is a public certificate, readable so the authority the
	// mount trusts can be checked.
	return nil
}

// Compile-time assertion that proxyBackend satisfies the role-extractor
// interface. The implementation delegates to spec.GetAuthRoleFromRequest;
// providers that leave the hook nil get "" — observationally equivalent to
// not implementing the interface.
var _ logical.TransparentAuthRoleExtractor = (*proxyBackend)(nil)

// Compile-time assertion that proxyBackend satisfies TransparentModeProvider.
// Satisfaction is inherited from the embedded StreamingBackend, but the
// override on IsUnauthenticatedPath shadows the embedded method — this
// assertion catches regressions where someone changes the override
// signature in a way that breaks interface satisfaction.
var _ logical.TransparentModeProvider = (*proxyBackend)(nil)

// Compile-time assertion that proxyBackend satisfies GatewayErrorRenderer. The
// implementation delegates to spec.RenderGatewayError; providers that leave the
// hook nil decline, which keeps Warden's generic error exactly as before.
var _ logical.GatewayErrorRenderer = (*proxyBackend)(nil)

// RenderGatewayError delegates to the optional spec hook. See
// ProviderSpec.RenderGatewayError for the contract. Core calls it only for a
// streamed gateway request, which always carries its HTTP request, and always
// with a failure.
func (b *proxyBackend) RenderGatewayError(req *logical.Request, f *logical.GatewayFailure) *logical.Response {
	if b.spec.RenderGatewayError == nil {
		return nil
	}
	if req.GitPush == nil {
		return b.spec.RenderGatewayError(WithMCPCallID(req), f)
	}
	if !f.Authenticated {
		return nil // nothing is read for a caller Warden does not know
	}
	resp := b.spec.RenderGatewayError(WithGitPush(req), f)
	if resp != nil && !b.drainPush(req) {
		return nil
	}
	return resp
}

type gitPushCtxKey struct{}

// WithGitPush returns the HTTP request of req, a git push, carrying what the push
// asked for, for a spec's RenderGatewayError to read with GitPushOf.
func WithGitPush(req *logical.Request) *http.Request {
	r := req.HTTPRequest
	return r.WithContext(context.WithValue(r.Context(), gitPushCtxKey{}, req.GitPush))
}

// GitPushOf returns what WithGitPush put on r, and nil when it was not called.
func GitPushOf(r *http.Request) *logical.GitPushDescriptor {
	push, _ := r.Context().Value(gitPushCtxKey{}).(*logical.GitPushDescriptor)
	return push
}

// drainPush reads what is left of a refused push and throws it away, and reports
// whether it got to the end. git goes on sending after a 200, and never reads the
// answer of a server that stops reading.
//
// Nothing of it is held in memory. It is bounded as a push that is forwarded: by
// the largest body the mount takes, here in bytes as they were sent, and by the
// mount's timeout. Only a push whose caller Warden has authenticated gets here
// (RenderGatewayError).
func (b *proxyBackend) drainPush(req *logical.Request) bool {
	limit, timeout := b.MaxBodySize(), b.Timeout()
	b.mu.RLock()
	providerURL, state := b.providerURL, b.extraState
	b.mu.RUnlock()
	if b.spec.ResolveUpstream != nil {
		if d, ok := b.spec.ResolveUpstream(req.HTTPRequest, providerURL, state); ok && d.MaxBodySize > 0 {
			limit = d.MaxBodySize
		}
	}
	if limit <= 0 {
		limit = framework.DefaultMaxBodySize
	}
	if timeout <= 0 {
		timeout = framework.DefaultTimeout
	}

	r := req.HTTPRequest
	if r.ContentLength > limit {
		return false
	}
	if err := logical.SetStreamReadDeadline(req.ResponseWriter, time.Now().Add(timeout)); err != nil {
		return false
	}
	rest := io.Reader(r.Body)
	if e, ok := rest.(logical.EncodedBody); ok {
		rest = e.Encoded() // nobody reads what it holds: don't pay to decode it
	}
	n, err := io.Copy(io.Discard, io.LimitReader(rest, limit+1))
	if err != nil || n > limit {
		// The deadline stays: it bounds what net/http still reads of the body once
		// the request is answered.
		return false
	}
	_ = logical.SetStreamReadDeadline(req.ResponseWriter, time.Time{})
	return true
}

// GetAuthRoleFromRequest delegates to the optional spec hook. See
// ProviderSpec.GetAuthRoleFromRequest for the contract.
func (b *proxyBackend) GetAuthRoleFromRequest(r *http.Request) string {
	if b.spec.GetAuthRoleFromRequest == nil {
		return ""
	}
	return b.spec.GetAuthRoleFromRequest(r)
}

// IsUnauthenticatedPath consults the spec's IsUnauthenticatedRequest hook
// (request-aware) before falling through to the static UnauthenticatedPaths
// list on the embedded StreamingBackend. Both mechanisms compose: a
// request that the hook declines (false) can still match the static list,
// preserving the invariant that any path in UnauthenticatedPaths is always
// unauth-passable.
func (b *proxyBackend) IsUnauthenticatedPath(r *http.Request, path string) bool {
	if b.spec.IsUnauthenticatedRequest != nil && b.spec.IsUnauthenticatedRequest(r, path) {
		return true
	}
	return b.StreamingBackend.IsUnauthenticatedPath(r, path)
}

// cloneExtraState returns a shallow copy of the given extraState map. Used
// by OnConfigWrite call sites so the hook can mutate the input safely while
// concurrent gateway reads see a stable snapshot until the new state is
// swapped in under the write lock.
func cloneExtraState(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// ReadInt64Config coerces a persisted config value to int64. Storage and
// JSON round-trip numeric values as float64 or json.Number depending on the
// decode path, so a value written as int64 may come back differently typed
// during OnInitialize / Initialize. Returns (value, true) on a successful
// coercion to a positive int64; (0, false) otherwise.
func ReadInt64Config(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, n > 0
	case float64:
		size := int64(n)
		return size, size > 0
	case json.Number:
		size, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return size, size > 0
	}
	return 0, false
}

// ConfigBool reads a boolean mount setting, which arrives as a bool from stored
// JSON and as a string from mount-time configuration. ok is false when v is
// neither.
func ConfigBool(v any) (b bool, ok bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		b, err := strconv.ParseBool(t)
		return b, err == nil
	}
	return false, false
}

// ShouldEnforceMCPPolicy implements logical.MCPPolicyEnforced by
// delegating to the spec's ShouldEnforceMCPPolicy hook. Returns the
// mount-configured MaxBodySize as the cap so the core extractor uses
// the same byte-cap the gateway will enforce at proxy time. Returns
// enforce=false with cap=0 when the spec did not set the hook — every
// other httpproxy-backed provider (github, openai, slack, anthropic,
// …) sees no MCP enforcement.
func (b *proxyBackend) ShouldEnforceMCPPolicy(req *logical.Request) (bool, int64) {
	if b.spec.ShouldEnforceMCPPolicy == nil {
		return false, 0
	}
	if !b.spec.ShouldEnforceMCPPolicy(req) {
		return false, 0
	}
	// MaxBodySize is atomic on StreamingBackend — race-detector clean
	// against concurrent reconfigures without holding b.mu.
	return true, b.MaxBodySize()
}

var _ logical.GitPushEnforced = (*proxyBackend)(nil)

// GitPush delegates to the optional spec hook. Without one, no request is a push.
func (b *proxyBackend) GitPush(r *http.Request) (canonical func(option string) (name, value string, ok bool), push bool) {
	if b.spec.GitPush == nil {
		return nil, false
	}
	return b.spec.GitPush(r)
}

// ShouldParseStreamBody overrides the embedded StreamingBackend's default to
// consult ResolveUpstream for a per-request BypassBodyParsing signal. Falls
// back to the static ParseStreamBody flag when no hook is set, when the hook
// returns ok=false, or when the returned Dispatch does not set
// BypassBodyParsing.
func (b *proxyBackend) ShouldParseStreamBody(r *http.Request) bool {
	if b.spec.ResolveUpstream != nil && r != nil {
		b.mu.RLock()
		providerURL := b.providerURL
		state := b.extraState
		b.mu.RUnlock()
		if d, ok := b.spec.ResolveUpstream(r, providerURL, state); ok && d.BypassBodyParsing {
			return false
		}
	}
	return b.ParseStreamBody
}

// Compile-time assertion that proxyBackend reports its body cap to core.
var _ logical.StreamBodyLimiter = (*proxyBackend)(nil)

// StreamBodyLimit overrides the embedded StreamingBackend's mount-wide cap with
// the cap the gateway will enforce for this request: a ResolveUpstream dispatch's
// MaxBodySize when it sets one, else the mount's max_body_size, else the default.
// It mirrors the gateway's own computation (handleGateway) so the bytes core
// buffers to parse for policy never exceed what the gateway would forward.
func (b *proxyBackend) StreamBodyLimit(r *http.Request) int64 {
	limit := b.MaxBodySize()
	if b.spec.ResolveUpstream != nil && r != nil {
		b.mu.RLock()
		providerURL := b.providerURL
		state := b.extraState
		b.mu.RUnlock()
		if d, ok := b.spec.ResolveUpstream(r, providerURL, state); ok && d.MaxBodySize > 0 {
			limit = d.MaxBodySize
		}
	}
	if limit <= 0 {
		limit = framework.DefaultMaxBodySize
	}
	return limit
}
