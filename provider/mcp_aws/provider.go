package mcp_aws

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// Compile-time assertion: mcp_aws opts into body-authoritative MCP policy
// enforcement. Without this assertion the core's request handler type-
// asserts to logical.MCPPolicyEnforced, fails silently, skips body extraction,
// and any MCP stanza covering an mcp_aws path becomes a no-op. The unit
// test in provider_test.go also asserts this at the type level so an
// accidental refactor that drops the method surfaces as a compile error in
// the test, not as a quiet over-permission at runtime.
var _ logical.MCPPolicyEnforced = (*mcpAWSBackend)(nil)

var _ logical.GatewayErrorRenderer = (*mcpAWSBackend)(nil)

// RenderGatewayError answers a call Warden failed itself — a policy refusal
// above all — as a JSON-RPC error for that call, so the client keeps its
// session. Same answer as the generic mcp provider's.
func (b *mcpAWSBackend) RenderGatewayError(req *logical.Request, f *logical.GatewayFailure) *logical.Response {
	return httpproxy.RenderMCPGatewayError(httpproxy.WithMCPCallID(req), f)
}

// ShouldEnforceMCPPolicy reports whether this request is subject to
// body-authoritative MCP policy enforcement. The gate matches the generic mcp
// provider exactly: every POST, the only verb that carries JSON-RPC. GET (SSE
// reconnect) and DELETE (session close) decline and pass through under
// credential-scope-only enforcement (IAM here, bearer-token scopes there). The
// Content-Type is not consulted: a POST labelled anything else is still handed to
// the strict JSON-RPC parser, which refuses a body that is not JSON-RPC, so a
// relabelled tools/call cannot slip past the MCP rules.
//
// The body cap returned is the backend's MaxBodySize as of THIS call, read
// through snapshot() to match the rest of the hot path. A config-write that
// lands between this call and the SigV4 read in handleGateway may produce
// different caps for the same request; both caps lead to the same correct
// decision under any operator-set value, so the brief inconsistency is
// harmless. The lock protects against tearing a torn-read of a partial
// int64 — not against config-write atomicity across the whole request.
func (b *mcpAWSBackend) ShouldEnforceMCPPolicy(req *logical.Request) (bool, int64) {
	if req == nil || req.HTTPRequest == nil {
		return false, 0
	}
	if req.HTTPRequest.Method != http.MethodPost {
		return false, 0
	}
	return true, b.snapshot().maxBody
}

// DefaultMCPAWSURL is the GA endpoint for AWS's hosted MCP Server.
const DefaultMCPAWSURL = "https://aws-mcp.us-east-1.api.aws/mcp"

// DefaultMCPAWSTimeout caps a single call other than subscriptions/listen.
// Streaming subscriptions answer to listen_timeout instead, so this is a
// unary ceiling; it matches the generic mcp provider so operators learn one
// knob across every MCP mount.
const DefaultMCPAWSTimeout = 60 * time.Second

// mcpAWSBackend is the streaming backend for mcp_aws.
//
// Implicit auth is wired by the embedded *framework.StreamingBackend via
// SetTransparentConfig: core populates req.Credential before handleGateway
// runs. The backend itself only consumes the credential and signs the
// outgoing request.
//
// Do NOT declare a local maxBodySize field — MaxBodySize is promoted from
// the embedded *framework.StreamingBackend; a lowercase shadow would
// silently desync the MCP policy body cap from the SigV4 body cap.
type mcpAWSBackend struct {
	*framework.StreamingBackend

	// signer is shared across requests. v4.Signer's derived-key cache is
	// keyed on (secretKey, date, region, service); one signer per mount
	// makes cache reuse a feature.
	signer *v4.Signer

	// configWriteMu serialises config writes and the storage load. A partial
	// write is a read-merge-persist-install sequence, so two racing would lose
	// one writer's keys against the other's snapshot. It is not on any request
	// path.
	configWriteMu sync.Mutex

	mu          sync.RWMutex
	upstreamURL *url.URL
	// configRegion is the operator-supplied region (empty if not set).
	// Persisted as-is so a URL-only update can re-infer region from the new
	// host instead of sticking to the previously resolved value.
	configRegion string
	// region is the resolved signing region: coalesce(configRegion, URL-inferred).
	// This is the value passed to sigv4.ResignRequest.
	region string
	// listenTimeout is the deadline for a subscriptions/listen stream. Held
	// here rather than on the embedded StreamingBackend, which carries only
	// the one mount-wide timeout.
	listenTimeout time.Duration
	tlsSkipVerify bool
	caData        string

	// installedTransport is the per-mount transport currently in use, or nil
	// when this mount rides the shared one. The framework's Transport() returns
	// a stable wrapper rather than what was installed, so a replacement cannot
	// otherwise be found again to close.
	installedTransport *http.Transport
}

// shared transport, initialized once per process.
var (
	sharedTransport   *http.Transport
	transportShutdown func()
	transportOnce     sync.Once
)

func initTransport() {
	transportOnce.Do(func() {
		sharedTransport, transportShutdown = httpproxy.DefaultNewTransport()
	})
}

// ShutdownHTTPTransport closes idle connections on the shared transport.
func ShutdownHTTPTransport() {
	if transportShutdown != nil {
		transportShutdown()
	}
}

// Factory creates a new mcp_aws provider backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &mcpAWSBackend{
		signer: v4.NewSigner(),
	}

	b.StreamingBackend = &framework.StreamingBackend{
		StreamingPaths: []*framework.StreamingPath{
			{
				Pattern:         "gateway",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS MCP gateway proxy",
				HelpDescription: "Proxies MCP traffic to AWS-hosted MCP endpoints with SigV4 signing.",
			},
			{
				Pattern:         "gateway/.*",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS MCP gateway proxy",
				HelpDescription: "Proxies MCP traffic to AWS-hosted MCP endpoints with SigV4 signing.",
			},
			{
				Pattern:         "role/[^/]+/gateway",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS MCP transparent gateway",
				HelpDescription: "Proxies MCP traffic with the role embedded in the URL path.",
			},
			{
				Pattern:         "role/[^/]+/gateway/.*",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS MCP transparent gateway",
				HelpDescription: "Proxies MCP traffic with the role embedded in the URL path.",
			},
		},
		// ParseStreamBody intentionally left at false. MCP-enforcing specs
		// must not pre-parse the body — the core's MCP extractor reads the
		// body itself when ShouldEnforceMCPPolicy returns true.
		Backend: &framework.Backend{
			Help:         mcpAWSBackendHelp,
			BackendType:  "mcp_aws",
			BackendClass: logical.ClassProvider,
			Paths: []*framework.Path{
				b.pathConfig(),
			},
		},
	}

	b.Logger = conf.Logger.WithSubsystem("mcp_aws")
	b.StorageView = conf.StorageView

	initTransport()
	b.StreamingBackend.InitProxy(sharedTransport)

	if conf.RegisterShutdownHook != nil {
		conf.RegisterShutdownHook("mcp_aws-transport", ShutdownHTTPTransport)
	}

	if err := b.StreamingBackend.Setup(ctx, conf); err != nil {
		return nil, err
	}

	// Seed an empty transparent config so isTransparentRequest can route
	// once auto_auth_path is configured via handleConfigWrite.
	b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{})

	// Defaults until Initialize loads persisted config.
	b.SetMaxBodySize(framework.DefaultMaxBodySize)
	b.SetTimeout(DefaultMCPAWSTimeout)
	b.listenTimeout = httpproxy.DefaultListenTimeout
	if u, err := url.Parse(DefaultMCPAWSURL); err == nil {
		b.upstreamURL = u
		_, b.region = serviceAndRegion(u)
	}

	if len(conf.Config) > 0 {
		if err := httpproxy.ValidateConfig(conf.Config, "mcp_aws_url"); err != nil {
			return nil, fmt.Errorf("invalid configuration: %w", err)
		}
		if _, err := b.applyParsedConfig(conf.Config); err != nil {
			return nil, err
		}
	}

	return b, nil
}

// resolvedConfig is a configuration resolved and built, ready to install: every
// step that can fail is behind it.
type resolvedConfig struct {
	upstreamURL   *url.URL
	configRegion  string
	region        string
	listenTimeout time.Duration
	tlsSkipVerify bool
	caData        string
	maxBody       int64
	timeout       time.Duration
	transport     http.RoundTripper
	// perMount is the transport built for this configuration's TLS settings,
	// or nil when it rides the shared one.
	perMount    *http.Transport
	transparent *framework.TransparentConfig
	// persist is the canonical data to store, computed from the input alone,
	// never from b.*.
	persist map[string]any
}

// discard releases what resolveConfig built, for a configuration that will
// not be installed. A transport that has served no request holds nothing yet;
// this keeps that true should resolving ever start to use it.
func (r *resolvedConfig) discard() {
	if r.perMount != nil {
		r.perMount.CloseIdleConnections()
	}
}

// applyParsedConfig resolves conf and installs it, returning the data to
// persist. Mount time and storage load go through it; a config write uses its
// two halves so it can persist in between.
func (b *mcpAWSBackend) applyParsedConfig(conf map[string]any) (map[string]any, error) {
	r, err := b.resolveConfig(conf)
	if err != nil {
		return nil, err
	}
	b.installConfig(r)
	return r.persist, nil
}

// resolveConfig parses conf, validates it and builds the new transport,
// without touching b.* — a malformed CA bundle or a region that cannot be
// resolved leaves the mount exactly as it was.
//
// TLS handling covers both directions: a config that drops tls_skip_verify
// or clears ca_data falls back to the shared default transport (the prior
// implementation only rebuilt when the NEW config had overrides, which left
// a stuck-state bug where toggling skip-verify off kept the old skip-verify
// transport in place).
func (b *mcpAWSBackend) resolveConfig(conf map[string]any) (*resolvedConfig, error) {
	parsed := httpproxy.ParseConfig(conf, "mcp_aws_url", DefaultMCPAWSURL, DefaultMCPAWSTimeout)
	u, err := url.Parse(parsed.ProviderURL)
	if err != nil {
		return nil, fmt.Errorf("invalid mcp_aws_url: %w", err)
	}
	// Strip a trailing slash on the upstream path so r.URL.Path = u.Path + tail
	// never produces "//" when tail begins with "/" (the gateway-suffix
	// extractor always returns "" or a leading-slash string).
	u.Path = strings.TrimRight(u.Path, "/")

	_, inferredRegion := serviceAndRegion(u)
	configRegion, _ := conf["region"].(string)
	configRegion = strings.TrimSpace(configRegion)
	resolvedRegion := configRegion
	if resolvedRegion == "" {
		resolvedRegion = inferredRegion
	}
	if resolvedRegion == "" {
		return nil, fmt.Errorf("region is required: upstream host %q does not yield a region; set the region config field", u.Host)
	}

	// Either branch yields a valid http.RoundTripper, so a config-write that
	// removes TLS overrides successfully falls back to sharedTransport.
	var (
		newTransport http.RoundTripper = sharedTransport
		perMount     *http.Transport
	)
	if parsed.TLSSkipVerify || parsed.CAData != "" {
		tr, err := httpproxy.NewTransportWithTLS(parsed.CAData, parsed.TLSSkipVerify)
		if err != nil {
			return nil, fmt.Errorf("invalid TLS configuration: %w", err)
		}
		newTransport = tr
		perMount = tr
	}

	maxBody := parsed.MaxBodySize
	if maxBody == 0 {
		maxBody = framework.DefaultMaxBodySize
	}
	timeout := parsed.Timeout
	if timeout == 0 {
		timeout = DefaultMCPAWSTimeout
	}
	listenTimeout := httpproxy.ParseListenTimeout(conf)

	persist := map[string]any{
		"mcp_aws_url":     u.String(),
		"region":          configRegion,
		"max_body_size":   maxBody,
		"timeout":         timeout.String(),
		"listen_timeout":  listenTimeout.String(),
		"auto_auth_path":  parsed.AutoAuthPath,
		"default_role":    parsed.DefaultAuthRole,
		"user_auth_path":  parsed.UserAuthPath,
		"tls_skip_verify": parsed.TLSSkipVerify,
		"ca_data":         parsed.CAData,
	}

	return &resolvedConfig{
		upstreamURL:   u,
		configRegion:  configRegion,
		region:        resolvedRegion,
		listenTimeout: listenTimeout,
		tlsSkipVerify: parsed.TLSSkipVerify,
		caData:        parsed.CAData,
		maxBody:       maxBody,
		timeout:       timeout,
		transport:     newTransport,
		perMount:      perMount,
		transparent: &framework.TransparentConfig{
			AutoAuthPath:    parsed.AutoAuthPath,
			DefaultAuthRole: parsed.DefaultAuthRole,
			UserAuthPath:    parsed.UserAuthPath,

			UserAuthRoleStored: parsed.UserAuthRoleStored,
		},
		persist: persist,
	}, nil
}

// installConfig makes r the live configuration. It cannot fail.
func (b *mcpAWSBackend) installConfig(r *resolvedConfig) {
	b.mu.Lock()
	outgoing := b.installedTransport
	b.upstreamURL = r.upstreamURL
	b.configRegion = r.configRegion
	b.region = r.region
	b.listenTimeout = r.listenTimeout
	b.tlsSkipVerify = r.tlsSkipVerify
	b.caData = r.caData
	b.installedTransport = r.perMount
	b.mu.Unlock()

	// Framework-side fields are atomic; no lock needed.
	b.SetMaxBodySize(r.maxBody)
	b.SetTimeout(r.timeout)
	b.SetTransport(r.transport)

	// SetTransparentConfig is the framework's own writer; it does its own
	// pointer swap on b.TransparentConfig. Concurrent readers see either the
	// old or new pointer, never a torn one — TransparentConfig is replaced
	// wholesale, not mutated in place.
	b.StreamingBackend.SetTransparentConfig(r.transparent)

	// Release the idle connections of the transport just replaced. Only a
	// per-mount one is ours to close — sharedTransport serves every other
	// mcp_aws mount. In-flight requests keep the connections they hold.
	if outgoing != nil && outgoing != r.perMount {
		outgoing.CloseIdleConnections()
	}
}

// Initialize loads persisted configuration from storage. The embedded
// StreamingBackend.Initialize only delegates to Backend.Initialize and does
// not load persisted config or call SetTransparentConfig — so this is a
// wholly custom override, not a partial extension.
func (b *mcpAWSBackend) Initialize(ctx context.Context) error {
	if b.StorageView == nil {
		return nil
	}

	// The mount is routed before it is initialized, so a config write can
	// already be under way; loading storage over it would undo it.
	b.configWriteMu.Lock()
	defer b.configWriteMu.Unlock()

	entry, err := b.StorageView.Get(ctx, "config")
	if err != nil {
		return fmt.Errorf("failed to read config from storage: %w", err)
	}
	if entry == nil {
		return nil
	}

	var stored map[string]any
	if err := entry.DecodeJSON(&stored); err != nil {
		return fmt.Errorf("failed to decode config: %w", err)
	}

	_, err = b.applyParsedConfig(stored)
	return err
}

// handleGatewayStreaming wraps handleGateway for the streaming path handler.
func (b *mcpAWSBackend) handleGatewayStreaming(ctx context.Context, req *logical.Request, _ *framework.FieldData) error {
	b.handleGateway(ctx, req)
	return nil
}

// backendSnapshot is the read-locked view consumed by handleGateway. Capturing
// every per-request field at one lock acquisition prevents tearing under a
// concurrent config-write.
type backendSnapshot struct {
	upstreamURL *url.URL
	region      string
	maxBody     int64
	timeout     time.Duration
	// listenTimeout caps a subscriptions/listen stream, which is open-ended
	// by design; every other call takes timeout above.
	listenTimeout time.Duration
	transport     http.RoundTripper
}

func (b *mcpAWSBackend) snapshot() backendSnapshot {
	b.mu.RLock()
	upstream := b.upstreamURL
	region := b.region
	listenTimeout := b.listenTimeout
	b.mu.RUnlock()
	// Framework-side fields are atomic; no lock needed.
	return backendSnapshot{
		upstreamURL:   upstream,
		region:        region,
		maxBody:       b.MaxBodySize(),
		timeout:       b.Timeout(),
		listenTimeout: listenTimeout,
		transport:     b.Transport(),
	}
}

// SensitiveConfigFields returns the list of config fields masked in output.
func (b *mcpAWSBackend) SensitiveConfigFields() []string {
	// None: ca_data is a public certificate, readable so the authority the
	// mount trusts can be checked.
	return nil
}

const mcpAWSBackendHelp = `
The mcp_aws provider proxies requests to AWS-hosted MCP endpoints, signing
the outgoing request with AWS SigV4 using credentials minted by the aws
source driver.

Two AWS deployment patterns are supported via the same provider:

  - AWS's hosted MCP Server product (aws-mcp.{region}.api.aws/mcp)
  - Customer-owned MCP servers on Bedrock AgentCore Runtime or Gateway
    (runtime|gateway.bedrock-agentcore.{region}.amazonaws.com/...)

The SigV4 service name and signing region are derived from the upstream
URL host using a structured DNS-label match. The mount's region is only
the signing region for the MCP endpoint itself; it does not restrict the
AWS region of API calls the agent makes — the agent selects target
regions inside the MCP tool arguments.

The gateway path format is:

  /mcp_aws/gateway/{mcp-path}
  /mcp_aws/role/{role}/gateway/{mcp-path}

JSON-RPC bodies, the Accept header, and the Mcp-Session-Id header pass
through unchanged. Streamable HTTP responses (JSON or SSE) stream
without buffering.

Mcp-Session-Id is legacy-era and is forwarded for the upstreams that still
use it; a server speaking 2026-07-28 holds no session and ignores it.

Deadlines are chosen by what the request is, not by how it responds.
subscriptions/listen — and the legacy SSE GET it replaced — take
listen_timeout, because a subscription is open-ended by design; everything
else takes timeout. A long-running tool call that streams progress is still
capped by timeout, and raising listen_timeout will not save it: the
alternative, raising timeout far enough to hold a stream open, would hand
every hung call on the mount the same ceiling. A severed stream is a
reconnect trigger, losing only the notifications in the gap.

Configuration:
- mcp_aws_url:    MCP endpoint base URL (default: https://aws-mcp.us-east-1.api.aws/mcp)
- region:         SigV4 signing region. Optional when the URL host yields one
                  via DNS-label inference; required for hosts that don't
                  (GovCloud, China partition, custom test hosts).
- max_body_size:  Maximum request body size (default: 10MB, max: 100MB)
- timeout:        Deadline for a single call — a tool call, a listing, a
                  resource read (default: 60s). It is also how long a hung
                  call on this mount keeps its goroutine and its two
                  connections alive.
- listen_timeout: Deadline for a subscriptions/listen stream (default: 10m).
                  It governs that method only: a long-running tool call
                  streaming progress is still capped by timeout.
- auto_auth_path: Auth mount path for implicit authentication (required)
- default_role:   Fallback role when not specified by header or URL path
`
