package aws

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/aws/processor"
	"github.com/stephnangue/warden/provider/aws/processor/s3"
	"github.com/stephnangue/warden/provider/sdk/sigv4"
)

// HostRewrite contains information about a rewritten virtual-hosted URL
type HostRewrite struct {
	Service string // The AWS service (s3, dynamodb, etc.)
	Prefix  string // The prefix extracted from hostname (bucket name, etc.)
	Region  string // The region if extracted from hostname
}

// awsBackend is the streaming backend for AWS provider operations
type awsBackend struct {
	*framework.StreamingBackend
	signer   *v4.Signer
	s3Signer *v4.Signer // Signer for S3/S3-Control with DisableURIPathEscaping

	// mu guards the three fields below, which a config write replaces while
	// a config read reports them.
	mu            sync.RWMutex
	proxyDomains  []string
	tlsSkipVerify bool
	caData        string

	// processorRegistry holds the request processors built for proxyDomains.
	// A config write replaces it whole while requests read it.
	processorRegistry atomic.Pointer[processor.ProcessorRegistry]

	// configWriteMu serializes config writes, so each one validates, persists
	// and applies against the configuration the previous one left.
	configWriteMu sync.Mutex
}

// settings is the configuration the processors and the transport are built
// from.
func (b *awsBackend) settings() (proxyDomains []string, skipVerify bool, caData string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.proxyDomains, b.tlsSkipVerify, b.caData
}

// setSettings replaces the configuration settings reports.
func (b *awsBackend) setSettings(proxyDomains []string, skipVerify bool, caData string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.proxyDomains, b.tlsSkipVerify, b.caData = proxyDomains, skipVerify, caData
}

// extractTokens resolves the principals on an AWS gateway request.
//
// Agent-only: the user leg is not wired for AWS in this cut. Structurally the
// slot exists — in cert-transparent mode X-Amz-Security-Token is empty and could
// carry a user JWT while the access_key_id keeps naming the agent's role — but
// AWS SDK clients have no 401 -> protected-resource-metadata -> OAuth loop, so
// they would gain the user leg without the interactive bootstrap that motivates
// it. Always returns user == "".
//
// Handles two implicit auth modes:
//   - JWT transparent: JWT in X-Amz-Security-Token (core detects "eyJ" prefix)
//   - Cert transparent: access_key_id (role name) from SigV4 header
//
// Extraction matrix. "-" means nothing extracted; an empty agent under a
// client certificate means the certificate authenticates the agent
// downstream. Off the user leg there is never a user.
//
//	request carries                     agent(off)  agent(on)  user(on)
//	Authorization: Bearer u             -           -          -
//	X-Warden-Token: w + Bearer u        -           -          -
//	X-Warden-Agent-Token: a + Bearer u  -           -          -
//	client cert + Bearer u              -           -          -
//	client cert only                    -           -          -
//	X-Amz-Security-Token: eyJn          eyJn        eyJn       -
//	X-Amz-Security-Token: eyJn + cert   eyJn        eyJn       -
func extractTokens(r *http.Request, _ bool) (agent, user string) {
	// JWT auth: JWT in X-Amz-Security-Token
	if secToken := r.Header.Get("X-Amz-Security-Token"); strings.HasPrefix(secToken, "eyJ") {
		return secToken, ""
	}
	// Cert transparent: access_key_id (role name) from SigV4 header
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256") {
		return "", ""
	}
	return sigv4.ExtractAccessKeyID(authHeader), ""
}

// Compile-time interface assertions
var (
	_ logical.TransparentAuthRoleExtractor = (*awsBackend)(nil)
	_ logical.RoleURLProvider              = (*awsBackend)(nil)
)

// RoleURLSuffix returns the mount-level gateway: an AWS SDK carries the role
// in its access key ID, so every role shares one URL.
func (b *awsBackend) RoleURLSuffix(string) string {
	return "gateway"
}

// GetAuthRoleFromRequest extracts the auth role from the SigV4 Authorization
// header. Returns the access_key_id (used as the role name) when present, or
// "" when no SigV4 header is on the request.
func (b *awsBackend) GetAuthRoleFromRequest(r *http.Request) string {
	return sigv4.ExtractAccessKeyID(r.Header.Get("Authorization"))
}

// Factory creates a new AWS provider backend using the logical.Factory pattern
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := &awsBackend{
		signer: v4.NewSigner(),
		// S3 and S3-Control services require DisableURIPathEscaping because
		// AWS SDKs sign these requests without additional path escaping.
		// Without this, paths with special characters (like ARNs with colons)
		// will have signature mismatches due to double-encoding.
		s3Signer: v4.NewSigner(func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		}),
	}

	// Create the streaming backend with gateway path for streaming
	b.StreamingBackend = &framework.StreamingBackend{
		StreamingPaths: []*framework.StreamingPath{
			{
				Pattern:         "gateway",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS Gateway proxy",
				HelpDescription: "Proxies requests to AWS services with signature verification",
			},
			{
				Pattern:         "gateway/.*",
				Handler:         b.handleGatewayStreaming,
				HelpSynopsis:    "AWS Gateway proxy",
				HelpDescription: "Proxies requests to AWS services with signature verification",
			},
		},
		Backend: &framework.Backend{
			Help:           awsBackendHelp,
			BackendType:    "aws",
			BackendClass:   logical.ClassProvider,
			TokenExtractor: extractTokens,
			Paths:          b.paths(),
		},
	}

	// Set common fields
	b.Logger = conf.Logger.WithSubsystem("aws")
	b.StorageView = conf.StorageView

	// Seed an empty transparent config so isTransparentRequest can route
	// once auto_auth_path is configured via handleConfigWrite.
	b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{})

	// Initialize reverse proxy with AWS transport (lazily created on first use)
	initTransport()
	b.StreamingBackend.InitProxy(sharedTransport)

	// Register transport shutdown hook for process-level cleanup
	if conf.RegisterShutdownHook != nil {
		conf.RegisterShutdownHook("aws-transport", ShutdownHTTPTransport)
	}

	if err := b.StreamingBackend.Setup(ctx, conf); err != nil {
		return nil, err
	}

	// Apply configuration if provided
	if len(conf.Config) > 0 {
		if err := ValidateConfig(conf.Config); err != nil {
			return nil, fmt.Errorf("invalid configuration: %w", err)
		}
		parsedConfig := parseConfig(conf.Config)
		b.setSettings(parsedConfig.ProxyDomains, parsedConfig.TLSSkipVerify, parsedConfig.CAData)
		b.SetMaxBodySize(parsedConfig.MaxBodySize)
		b.SetTimeout(parsedConfig.Timeout)
		b.initializeProcessors()

		// Update transport if custom TLS config is set
		if parsedConfig.TLSSkipVerify || parsedConfig.CAData != "" {
			transport, err := newTransportWithTLS(parsedConfig.CAData, parsedConfig.TLSSkipVerify)
			if err != nil {
				return nil, fmt.Errorf("invalid TLS configuration: %w", err)
			}
			b.SetTransport(transport)
		}
	}

	// Ensure defaults are set even when no config is provided
	if b.MaxBodySize() <= 0 {
		b.SetMaxBodySize(framework.DefaultMaxBodySize)
	}
	if b.Timeout() <= 0 {
		b.SetTimeout(framework.DefaultTimeout)
	}

	return b, nil
}

// Initialize loads persisted config from storage
func (b *awsBackend) Initialize(ctx context.Context) error {
	if b.StorageView == nil {
		return nil
	}
	// The mount is routed before it is initialized, so a config write can
	// arrive now; it must not interleave with loading the stored config.
	b.configWriteMu.Lock()
	defer b.configWriteMu.Unlock()

	// Load persisted config from storage
	entry, err := b.StorageView.Get(ctx, "config")
	if err != nil {
		return fmt.Errorf("failed to read config from storage: %w", err)
	}
	if entry != nil {
		var config struct {
			ProxyDomains    []string `json:"proxy_domains"`
			MaxBodySize     int64    `json:"max_body_size"`
			Timeout         string   `json:"timeout"`
			TLSSkipVerify   bool     `json:"tls_skip_verify"`
			CAData          string   `json:"ca_data"`
			AutoAuthPath    string   `json:"auto_auth_path"`
			DefaultAuthRole string   `json:"default_role"`
		}
		if err := entry.DecodeJSON(&config); err != nil {
			return fmt.Errorf("failed to decode config: %w", err)
		}
		b.setSettings(config.ProxyDomains, config.TLSSkipVerify, config.CAData)
		b.SetMaxBodySize(config.MaxBodySize)
		if config.Timeout != "" {
			// A stored zero keeps the default: the timeout is the only bound
			// on how long an upstream may take.
			if timeout, err := time.ParseDuration(config.Timeout); err == nil && timeout > 0 {
				b.SetTimeout(timeout)
			} else if err == nil {
				b.Logger.Warn("ignoring stored timeout that is not positive; keeping the default",
					logger.String("timeout", config.Timeout),
					logger.String("default", b.Timeout().String()))
			}
		}
		b.initializeProcessors()

		// Update transport if custom TLS config is set
		if config.TLSSkipVerify || config.CAData != "" {
			transport, err := newTransportWithTLS(config.CAData, config.TLSSkipVerify)
			if err != nil {
				return fmt.Errorf("invalid TLS configuration: %w", err)
			}
			b.SetTransport(transport)
		}

		b.StreamingBackend.SetTransparentConfig(&framework.TransparentConfig{
			AutoAuthPath:    config.AutoAuthPath,
			DefaultAuthRole: config.DefaultAuthRole,
		})
	}
	return nil
}

// paths returns the configuration paths for the AWS provider
func (b *awsBackend) paths() []*framework.Path {
	return []*framework.Path{
		b.pathConfig(),
	}
}

// handleGatewayStreaming handles streaming gateway requests
func (b *awsBackend) handleGatewayStreaming(ctx context.Context, req *logical.Request, fd *framework.FieldData) error {
	b.handleGateway(ctx, req)
	return nil
}

// initializeProcessors installs processors built for the current proxy
// domains.
func (b *awsBackend) initializeProcessors() {
	proxyDomains, _, _ := b.settings()
	b.processorRegistry.Store(newProcessorRegistry(proxyDomains, b.Logger))
}

// newProcessorRegistry builds the request processors for proxyDomains.
func newProcessorRegistry(proxyDomains []string, log *logger.GatedLogger) *processor.ProcessorRegistry {
	registry := processor.NewProcessorRegistry()
	registry.Register(s3.NewS3AccessPointProcessor(proxyDomains, log))
	registry.Register(s3.NewS3ControlProcessor(proxyDomains, log))
	registry.Register(s3.NewS3Processor(proxyDomains, log))
	// The service lookup tries a service's processors in registration order,
	// not by priority: a second "bedrock" processor must be ordered here.
	registry.Register(processor.NewBedrockRuntimeProcessor(proxyDomains, log))
	registry.Register(processor.NewGenericAWSProcessor(proxyDomains, log))
	return registry
}

// SensitiveConfigFields returns the list of config fields that should be masked in output
func (b *awsBackend) SensitiveConfigFields() []string {
	// None: ca_data is a public certificate, readable so the authority the
	// mount trusts can be checked.
	return nil
}

const awsBackendHelp = `
The AWS provider enables proxying requests to AWS services with automatic
credential management and SigV4 signature conversion.

Clients sign requests with their Warden-issued AWS access keys. The provider
verifies the incoming signature, re-signs the request with real AWS credentials
from the credential manager, and proxies it to the target AWS service. This
allows Warden to broker access without exposing real AWS credentials to clients.

The gateway path format is:
  /aws/gateway

Clients set the Host header or URL to the target AWS endpoint; the provider
reads the service and region from the SigV4 Authorization header.

Examples:
  PUT /aws/gateway  (Host: my-bucket.s3.us-east-1.amazonaws.com)
  POST /aws/gateway (Host: dynamodb.us-east-1.amazonaws.com)
  GET /aws/gateway  (Host: sts.amazonaws.com)

Service-specific processors handle URL rewriting for virtual-hosted S3 buckets,
S3-Control ARN paths, and other services that require special treatment.
Bedrock Runtime calls (Converse, InvokeModel and their streaming forms, async
invocations, guardrails) sign as "bedrock" like the control plane and are sent
to bedrock-runtime.<region> by their path.

Configuration:
- proxy_domains: Allowlist of permitted AWS service domains
- max_body_size: Maximum request body size (default: 10MB, max: 100MB)
- timeout: Request timeout duration (e.g., '30s', '5m')
`
