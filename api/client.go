package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"golang.org/x/net/http2"
	"golang.org/x/time/rate"
)

const (
	EnvWardenAddress       = "WARDEN_ADDR"
	EnvWardenCACert        = "WARDEN_CACERT"
	EnvWardenCACertBytes   = "WARDEN_CACERT_BYTES"
	EnvWardenCAPath        = "WARDEN_CAPATH"
	EnvWardenClientCert    = "WARDEN_CLIENT_CERT"
	EnvWardenClientKey     = "WARDEN_CLIENT_KEY"
	EnvWardenClientTimeout = "WARDEN_CLIENT_TIMEOUT"
	EnvWardenSRVLookup     = "WARDEN_SRV_LOOKUP"
	EnvWardenSkipVerify    = "WARDEN_SKIP_VERIFY"
	EnvWardenTLSServerName = "WARDEN_TLS_SERVER_NAME"
	EnvWardenMaxRetries    = "WARDEN_MAX_RETRIES"
	EnvWardenToken         = "WARDEN_TOKEN"
	EnvWardenNamespace     = "WARDEN_NAMESPACE"
	EnvRateLimit           = "WARDEN_RATE_LIMIT"
	EnvHTTPProxy           = "WARDEN_HTTP_PROXY"
	EnvWardenProxyAddr     = "WARDEN_PROXY_ADDR"
	EnvWardenRole          = "WARDEN_ROLE"
	EnvWardenAuthNamespace = "WARDEN_AUTH_NAMESPACE"

	// TokenHeaderName is the header name the client token is sent in
	TokenHeaderName = "X-Warden-Token"

	// NamespaceHeaderName is the header name used to specify the namespace
	NamespaceHeaderName = "X-Warden-Namespace"

	// RoleHeaderName is the header name used to specify the role
	RoleHeaderName = "X-Warden-Role"

	// AuthNamespaceHeaderName is the header name used to name the namespace
	// a raw credential (a client certificate or a JWT) is checked in: the
	// request's own namespace or one of its ancestors, "/" for the root
	// namespace.
	AuthNamespaceHeaderName = "X-Warden-Auth-Namespace"

	// ProviderHeaderName is the header name used to specify the provider mount.
	// When set, the server treats the request URL as a literal upstream API path
	// and synthesises the canonical /<provider>/role/<role>/gateway/<api-path>
	// shape before mount lookup.
	ProviderHeaderName = "X-Warden-Provider"

	// RequestHeaderName is the header that names the operation of a request
	// whose method cannot, "LIST" on a GET. A ticket's proof signs it.
	RequestHeaderName = "X-Warden-Request"

	// TicketRefusedMessage is the one message the server refuses a presented
	// ticket with, whatever check failed. Clients recognise a refused session
	// by it, across versions, so its wording never changes.
	TicketRefusedMessage = "the presented ticket is not valid here"

	TLSErrorString = "This error usually means that the server is running with TLS disabled\n" +
		"but the client is configured to use TLS. Please either enable TLS\n" +
		"on the server or run the client with -address set to an address\n" +
		"that uses the http protocol:\n\n" +
		"    warden <command> -address http://<address>\n\n" +
		"You can also set the WARDEN_ADDR environment variable:\n\n\n" +
		"    WARDEN_ADDR=http://<address> warden <command>\n\n" +
		"where <address> is replaced by the actual address to the server."
)

// Config is used to configure the creation of the client.
type Config struct {
	modifyLock sync.RWMutex
	// Address is the address of the Warden server. This should be a complete
	// URL such as "http://warden.example.com". If you need a custom SSL
	// cert or want to enable insecure mode, you need to specify a custom
	// HttpClient.
	Address string

	// HttpClient is the HTTP client to use. Warden sets sane defaults for the
	// http.Client and its associated http.Transport created in DefaultConfig.
	// If you must modify Warden's defaults, it is suggested that you start with
	// that client and modify as needed rather than start with an empty client
	// (or http.DefaultClient).
	HttpClient *http.Client

	// MinRetryWait controls the minimum time to wait before retrying when a 5xx
	// error occurs. Defaults to 1000 milliseconds.
	MinRetryWait time.Duration

	// MaxRetryWait controls the maximum time to wait before retrying when a 5xx
	// error occurs. Defaults to 1500 milliseconds.
	MaxRetryWait time.Duration

	// MaxRetries controls the maximum number of times to retry when a 5xx
	// error occurs. Set to 0 to disable retrying. Defaults to 2 (for a total
	// of three tries).
	MaxRetries int

	// If there is an error when creating the configuration, this will be the
	// error
	Error error

	// OutputCurlString causes the actual request to return an error of type
	// *OutputStringError. Type asserting the error message will allow
	// fetching a cURL-compatible string for the operation.
	//
	// Note: It is not thread-safe to set this and make concurrent requests
	// with the same client. Cloning a client will not clone this value.
	OutputCurlString bool

	// OutputPolicy causes the actual request to return an error of type
	// *OutputPolicyError. Type asserting the error message will display
	// an example of the required policy HCL needed for the operation.
	//
	// Note: It is not thread-safe to set this and make concurrent requests
	// with the same client. Cloning a client will not clone this value.
	OutputPolicy bool

	// curlCACert, curlCAPath, curlClientCert and curlClientKey are used to keep
	// track of the name of the TLS certs and keys when OutputCurlString is set.
	// Cloning a client will also not clone those values.
	curlCACert, curlCAPath        string
	curlClientCert, curlClientKey string

	// SRVLookup enables the client to lookup the host through DNS SRV lookup
	SRVLookup bool

	// Timeout, given a non-negative value, will apply the request timeout
	// to each request function unless an earlier deadline is passed to the
	// request function through context.Context.
	Timeout time.Duration

	// The Backoff function to use; a default is used if not provided
	Backoff retryablehttp.Backoff

	// The CheckRetry function to use; a default is used if not provided
	CheckRetry retryablehttp.CheckRetry

	// Logger is the leveled logger to provide to the retryable HTTP client.
	Logger retryablehttp.LeveledLogger

	// Limiter is the rate limiter used by the client.
	// If this pointer is nil, then there will be no limit set.
	// In contrast, if this pointer is set, even to an empty struct,
	// then that limiter will be used. Note that an empty Limiter
	// is equivalent blocking all events.
	Limiter *rate.Limiter

	clientTLSConfig *tls.Config

	// CloneHeaders ensures that the source client's headers are copied to
	// its clone.
	CloneHeaders bool
}

// TLSConfig contains the parameters needed to configure TLS on the HTTP client
// used to communicate with Warden.
type TLSConfig struct {
	// CACert is the path to a PEM-encoded CA cert file to use to verify the
	// Warden server SSL certificate. It takes precedence over CACertBytes
	// and CAPath.
	CACert string

	// CACertBytes is a PEM-encoded certificate or bundle. It takes precedence
	// over CAPath.
	CACertBytes []byte

	// CAPath is the path to a directory of PEM-encoded CA cert files to verify
	// the Warden server SSL certificate.
	CAPath string

	// ClientCert is the path to the certificate for Warden communication
	ClientCert string

	// ClientKey is the path to the private key for Warden communication
	ClientKey string

	// TLSServerName, if set, is used to set the SNI host when connecting via
	// TLS.
	TLSServerName string

	// Insecure enables or disables SSL verification
	Insecure bool
}

// DefaultConfig returns a default configuration for the client. It is
// safe to modify the return value of this function.
//
// The default Address is http://127.0.0.1:8400, but this can be overridden by
// setting the `WARDEN_ADDR` environment variable.
//
// If an error is encountered, the Error field on the returned *Config will be populated with the specific error.
func DefaultConfig() *Config {
	config := &Config{
		Address:      "http://127.0.0.1:8400",
		HttpClient:   cleanhttp.DefaultPooledClient(),
		Timeout:      time.Second * 60,
		MinRetryWait: time.Millisecond * 1000,
		MaxRetryWait: time.Millisecond * 1500,
		MaxRetries:   2,
		Backoff:      retryablehttp.RateLimitLinearJitterBackoff,
	}

	transport := config.HttpClient.Transport.(*http.Transport)
	transport.TLSHandshakeTimeout = 10 * time.Second
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if err := http2.ConfigureTransport(transport); err != nil {
		config.Error = err
		return config
	}

	if err := config.ReadEnvironment(); err != nil {
		config.Error = err
		return config
	}

	config.HttpClient.CheckRedirect = noFollowRedirects

	return config
}

// noFollowRedirects is the client's redirect policy: never follow. A followed
// redirect would carry the request's token and proof to the address it names,
// another host included, since Go strips only its own credential headers. The
// redirect comes back as a *RedirectError instead.
//
// Returning ErrUseLastResponse keeps the response with its body open and no
// error, so the retry client doesn't retry the redirect as a failure.
func noFollowRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// configureTLS is a lock free version of ConfigureTLS that can be used in
// ReadEnvironment where the lock is already hold
func (c *Config) configureTLS(t *TLSConfig) error {
	if c.HttpClient == nil {
		c.HttpClient = DefaultConfig().HttpClient
	}
	clientTLSConfig := c.HttpClient.Transport.(*http.Transport).TLSClientConfig

	var clientCert tls.Certificate
	foundClientCert := false

	switch {
	case t.ClientCert != "" && t.ClientKey != "":
		var err error
		clientCert, err = tls.LoadX509KeyPair(t.ClientCert, t.ClientKey)
		if err != nil {
			return err
		}
		foundClientCert = true
		c.curlClientCert = t.ClientCert
		c.curlClientKey = t.ClientKey
	case t.ClientCert != "" || t.ClientKey != "":
		return errors.New("both client cert and client key must be provided")
	}

	if t.CACert != "" || len(t.CACertBytes) != 0 || t.CAPath != "" {
		c.curlCACert = t.CACert
		c.curlCAPath = t.CAPath
		rootConfig := &certConfig{
			CAFile:        t.CACert,
			CACertificate: t.CACertBytes,
			CAPath:        t.CAPath,
		}
		if err := configureTLS(clientTLSConfig, rootConfig); err != nil {
			return err
		}
	}

	if t.Insecure {
		clientTLSConfig.InsecureSkipVerify = true
	}

	if foundClientCert {
		// We use this function to ignore the server's preferential list of
		// CAs, otherwise any CA used for the cert auth backend must be in the
		// server's CA pool
		clientTLSConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &clientCert, nil
		}
	}

	if t.TLSServerName != "" {
		clientTLSConfig.ServerName = t.TLSServerName
	}
	c.clientTLSConfig = clientTLSConfig

	return nil
}

func (c *Config) TLSConfig() *tls.Config {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	return c.clientTLSConfig.Clone()
}

// ConfigureTLS takes a set of TLS configurations and applies those to the
// HTTP client.
func (c *Config) ConfigureTLS(t *TLSConfig) error {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()

	return c.configureTLS(t)
}

// ReadEnvironment reads configuration information from the environment. If
// there is an error, no configuration value is updated.
func (c *Config) ReadEnvironment() error {
	var envAddress string
	var envCACert string
	var envCACertBytes []byte
	var envCAPath string
	var envClientCert string
	var envClientKey string
	var envClientTimeout time.Duration
	var envInsecure bool
	var envTLSServerName string
	var envMaxRetries *int
	var envSRVLookup bool
	var limit *rate.Limiter
	var envWardenProxy string

	// Parse the environment variables
	if v := ReadWardenVariable(EnvWardenAddress); v != "" {
		envAddress = v
	}
	if v := ReadWardenVariable(EnvWardenMaxRetries); v != "" {
		maxRetries, err := parseutil.SafeParseIntRange(v, 0, math.MaxInt)
		if err != nil {
			return err
		}
		mRetries := int(maxRetries)
		envMaxRetries = &mRetries
	}
	if v := ReadWardenVariable(EnvWardenCACert); v != "" {
		envCACert = v
	}
	if v := ReadWardenVariable(EnvWardenCACertBytes); v != "" {
		envCACertBytes = []byte(v)
	}
	if v := ReadWardenVariable(EnvWardenCAPath); v != "" {
		envCAPath = v
	}
	if v := ReadWardenVariable(EnvWardenClientCert); v != "" {
		envClientCert = v
	}
	if v := ReadWardenVariable(EnvWardenClientKey); v != "" {
		envClientKey = v
	}
	if v := ReadWardenVariable(EnvRateLimit); v != "" {
		rateLimit, burstLimit, err := parseRateLimit(v)
		if err != nil {
			return err
		}
		limit = rate.NewLimiter(rate.Limit(rateLimit), burstLimit)
	}
	if t := ReadWardenVariable(EnvWardenClientTimeout); t != "" {
		clientTimeout, err := parseutil.ParseDurationSecond(t)
		if err != nil {
			return fmt.Errorf("could not parse %q", EnvWardenClientTimeout)
		}
		envClientTimeout = clientTimeout
	}
	if v := ReadWardenVariable(EnvWardenSkipVerify); v != "" {
		var err error
		envInsecure, err = strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("could not parse %s", EnvWardenSkipVerify)
		}
	}
	if v := ReadWardenVariable(EnvWardenSRVLookup); v != "" {
		var err error
		envSRVLookup, err = strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("could not parse %s", EnvWardenSRVLookup)
		}
	}

	if v := ReadWardenVariable(EnvWardenTLSServerName); v != "" {
		envTLSServerName = v
	}

	if v := ReadWardenVariable(EnvHTTPProxy); v != "" {
		envWardenProxy = v
	}

	// WARDEN_PROXY_ADDR supersedes WARDEN_HTTP_PROXY
	if v := ReadWardenVariable(EnvWardenProxyAddr); v != "" {
		envWardenProxy = v
	}

	// Configure the HTTP clients TLS configuration.
	t := &TLSConfig{
		CACert:        envCACert,
		CACertBytes:   envCACertBytes,
		CAPath:        envCAPath,
		ClientCert:    envClientCert,
		ClientKey:     envClientKey,
		TLSServerName: envTLSServerName,
		Insecure:      envInsecure,
	}

	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()

	c.SRVLookup = envSRVLookup
	c.Limiter = limit

	if err := c.configureTLS(t); err != nil {
		return err
	}

	if envAddress != "" {
		c.Address = envAddress
	}

	if envMaxRetries != nil {
		c.MaxRetries = *envMaxRetries
	}

	if envClientTimeout != 0 {
		c.Timeout = envClientTimeout
	}

	if envWardenProxy != "" {
		u, err := url.Parse(envWardenProxy)
		if err != nil {
			return err
		}

		transport := c.HttpClient.Transport.(*http.Transport)
		transport.Proxy = http.ProxyURL(u)
	}

	return nil
}

// ParseAddress transforms the provided address into a url.URL and handles
// the case of Unix domain sockets by setting the DialContext in the
// configuration's HttpClient.Transport. This function must be called with
// c.modifyLock held for write access.
func (c *Config) ParseAddress(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}

	c.Address = address

	if strings.HasPrefix(address, "unix://") {
		// When the address begins with unix://, always change the transport's
		// DialContext (to match previous behaviour)
		socket := strings.TrimPrefix(address, "unix://")

		if transport, ok := c.HttpClient.Transport.(*http.Transport); ok {
			transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("unix", socket)
			}

			// Since the address points to a unix domain socket, the scheme in the
			// *URL would be set to `unix`. The *URL in the client is expected to
			// be pointing to the protocol used in the application layer and not to
			// the transport layer. Hence, setting the fields accordingly.
			u.Scheme = "http"
			u.Host = "localhost"
			u.Path = ""
		} else {
			return nil, errors.New("attempting to specify unix:// address with non-transport transport")
		}
	} else if strings.HasPrefix(c.Address, "unix://") {
		// When the address being set does not begin with unix:// but the previous
		// address in the Config did, change the transport's DialContext back to
		// use the default configuration that cleanhttp uses.

		if transport, ok := c.HttpClient.Transport.(*http.Transport); ok {
			transport.DialContext = cleanhttp.DefaultPooledTransport().DialContext
		}
	}

	return u, nil
}

func parseRateLimit(val string) (rate float64, burst int, err error) {
	_, err = fmt.Sscanf(val, "%f:%d", &rate, &burst)
	if err != nil {
		rate, err = strconv.ParseFloat(val, 64)
		if err != nil {
			err = fmt.Errorf("%v was provided but incorrectly formatted", EnvRateLimit)
		}
		burst = int(rate)
	}

	return rate, burst, err
}

// Client is the client to the Warden API. Create a client with NewClient.
type Client struct {
	modifyLock sync.RWMutex
	addr       *url.URL
	config     *Config
	token      string
	headers    http.Header
	signer     RequestSigner
}

// RequestSigner signs one attempt of a request before it is sent: every attempt
// afresh, retries included. It may set headers on req and reads its body
// through req.GetBody. An error stops the request, which is never sent
// unsigned: the client returns a *ProofError.
type RequestSigner func(req *http.Request) error

// SetRequestSigner makes s sign every request the client sends; nil stops
// signing. Like the token, it is not copied by Clone.
func (c *Client) SetRequestSigner(s RequestSigner) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.signer = s
}

// SetSession sets the token and the signer that proves it in one step, so no
// client state ever holds one without the other. A request already built
// keeps the token it was built with, and the signer signs only a request
// carrying its own ticket: one caught between the two is sent unsigned and
// refused, never signed for another ticket. A nil signer presents the token
// alone.
func (c *Client) SetSession(token string, s RequestSigner) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.token = token
	c.signer = s
}

// NewClient returns a new client for the given configuration.
//
// If the configuration is nil, Warden will use configuration from
// DefaultConfig(), which is the recommended starting configuration.
//
// If the environment variable `WARDEN_TOKEN` is present, the token will be
// automatically added to the client. Otherwise, you must manually call
// `SetToken()`.
func NewClient(c *Config) (*Client, error) {
	def := DefaultConfig()
	if def == nil {
		return nil, errors.New("could not create/read default configuration")
	}
	if def.Error != nil {
		return nil, fmt.Errorf("error encountered setting up default configuration: %w", def.Error)
	}

	if c == nil {
		c = def
	}

	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()

	if c.MinRetryWait == 0 {
		c.MinRetryWait = def.MinRetryWait
	}

	if c.MaxRetryWait == 0 {
		c.MaxRetryWait = def.MaxRetryWait
	}

	if c.HttpClient == nil {
		c.HttpClient = def.HttpClient
	}
	if c.HttpClient.CheckRedirect == nil {
		// A client of the caller's own with no redirect policy would follow
		// redirects. It gets the default's, on a copy, so the caller's client
		// is left as it was; a policy the caller set is kept.
		hc := *c.HttpClient
		hc.CheckRedirect = noFollowRedirects
		c.HttpClient = &hc
	}
	if c.HttpClient.Transport == nil {
		c.HttpClient.Transport = def.HttpClient.Transport
	}

	address := c.Address

	u, err := c.ParseAddress(address)
	if err != nil {
		return nil, err
	}

	client := &Client{
		addr:    u,
		config:  c,
		headers: make(http.Header),
	}

	if token := ReadWardenVariable(EnvWardenToken); token != "" {
		client.token = token
	}

	if ns := ReadWardenVariable(EnvWardenNamespace); ns != "" {
		client.setNamespace(ns)
	}

	if role := ReadWardenVariable(EnvWardenRole); role != "" {
		client.setRole(role)
	}

	if ns := ReadWardenVariable(EnvWardenAuthNamespace); ns != "" {
		client.setAuthNamespace(ns)
	}

	return client, nil
}

// SetAddress sets the address of Warden in the client. The format of address should be
// "<Scheme>://<Host>:<Port>". Setting this on a client will override the
// value of WARDEN_ADDR environment variable.
func (c *Client) SetAddress(addr string) error {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()

	parsedAddr, err := c.config.ParseAddress(addr)
	if err != nil {
		return fmt.Errorf("failed to set address: %w", err)
	}

	c.addr = parsedAddr
	return nil
}

// Address returns the Warden URL the client is configured to connect to
func (c *Client) Address() string {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()

	return c.addr.String()
}

// TLSConfig returns a copy of the TLS configuration the client verifies the
// Warden server with, nil when none was set: the roots it trusts, a client
// certificate when one is configured, and the rest.
func (c *Client) TLSConfig() *tls.Config {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	if c.config == nil {
		return nil
	}
	return c.config.TLSConfig()
}

// SetLimiter will set the rate limiter for this client.
// This method is thread-safe.
// rateLimit and burst are specified according to https://godoc.org/golang.org/x/time/rate#NewLimiter
func (c *Client) SetLimiter(rateLimit float64, burst int) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.Limiter = rate.NewLimiter(rate.Limit(rateLimit), burst)
}

func (c *Client) Limiter() *rate.Limiter {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.Limiter
}

// SetMinRetryWait sets the minimum time to wait before retrying in the case of certain errors.
func (c *Client) SetMinRetryWait(retryWait time.Duration) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.MinRetryWait = retryWait
}

func (c *Client) MinRetryWait() time.Duration {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.MinRetryWait
}

// SetMaxRetryWait sets the maximum time to wait before retrying in the case of certain errors.
func (c *Client) SetMaxRetryWait(retryWait time.Duration) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.MaxRetryWait = retryWait
}

func (c *Client) MaxRetryWait() time.Duration {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.MaxRetryWait
}

// SetMaxRetries sets the number of retries that will be used in the case of certain errors
func (c *Client) SetMaxRetries(retries int) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.MaxRetries = retries
}

func (c *Client) SetMaxIdleConnections(idle int) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.HttpClient.Transport.(*http.Transport).MaxIdleConns = idle
}

func (c *Client) MaxIdleConnections() int {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	return c.config.HttpClient.Transport.(*http.Transport).MaxIdleConns
}

func (c *Client) SetDisableKeepAlives(disable bool) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.HttpClient.Transport.(*http.Transport).DisableKeepAlives = disable
}

func (c *Client) DisableKeepAlives() bool {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.HttpClient.Transport.(*http.Transport).DisableKeepAlives
}

func (c *Client) MaxRetries() int {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.MaxRetries
}

func (c *Client) SetSRVLookup(srv bool) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.SRVLookup = srv
}

func (c *Client) SRVLookup() bool {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.SRVLookup
}

// SetCheckRetry sets the CheckRetry function to be used for future requests.
func (c *Client) SetCheckRetry(checkRetry retryablehttp.CheckRetry) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.CheckRetry = checkRetry
}

func (c *Client) CheckRetry() retryablehttp.CheckRetry {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.CheckRetry
}

// SetClientTimeout sets the client request timeout
func (c *Client) SetClientTimeout(timeout time.Duration) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.Timeout = timeout
}

func (c *Client) ClientTimeout() time.Duration {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.Timeout
}

func (c *Client) OutputCurlString() bool {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.OutputCurlString
}

func (c *Client) SetOutputCurlString(curl bool) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.OutputCurlString = curl
}

func (c *Client) OutputPolicy() bool {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.OutputPolicy
}

func (c *Client) SetOutputPolicy(isSet bool) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.OutputPolicy = isSet
}

// Token returns the access token being used by this client. It will
// return the empty string if there is no token set.
func (c *Client) Token() string {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	return c.token
}

// SetToken sets the token directly. This won't perform any auth
// verification, it simply sets the token properly for future requests.
func (c *Client) SetToken(v string) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.token = v
}

// ClearToken deletes the token if it is set or does nothing otherwise.
func (c *Client) ClearToken() {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.token = ""
}

// SetCloneHeaders to allow headers to be copied whenever the client is cloned.
func (c *Client) SetCloneHeaders(cloneHeaders bool) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.CloneHeaders = cloneHeaders
}

// CloneHeaders gets the configured CloneHeaders value.
func (c *Client) CloneHeaders() bool {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.RLock()
	defer c.config.modifyLock.RUnlock()

	return c.config.CloneHeaders
}

// Clone creates a new client with the same configuration. Note that the same
// underlying http.Client is used; modifying the client from more than one
// goroutine at once may not be safe, so modify the client as needed and then
// clone. The headers are cloned based on the CloneHeaders property of the
// source config
//
// Also, only the client's config is currently copied; this means items not in
// the api.Config struct, such as policy override and wrapping function
// behavior, must currently then be set as desired on the new client.
func (c *Client) Clone() (*Client, error) {
	return c.clone(c.config.CloneHeaders)
}

// CloneWithHeaders creates a new client similar to Clone, with the difference
// being that the  headers are always cloned
func (c *Client) CloneWithHeaders() (*Client, error) {
	return c.clone(true)
}

// clone creates a new client, with the headers being cloned based on the
// passed in cloneheaders boolean
func (c *Client) clone(cloneHeaders bool) (*Client, error) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()

	config := c.config
	config.modifyLock.RLock()
	defer config.modifyLock.RUnlock()

	newConfig := &Config{
		Address:      config.Address,
		HttpClient:   config.HttpClient,
		MinRetryWait: config.MinRetryWait,
		MaxRetryWait: config.MaxRetryWait,
		MaxRetries:   config.MaxRetries,
		Timeout:      config.Timeout,
		Backoff:      config.Backoff,
		CheckRetry:   config.CheckRetry,
		Logger:       config.Logger,
		Limiter:      config.Limiter,
		SRVLookup:    config.SRVLookup,
		CloneHeaders: config.CloneHeaders,
	}
	client, err := NewClient(newConfig)
	if err != nil {
		return nil, err
	}

	if cloneHeaders {
		client.SetHeaders(c.Headers().Clone())
	}

	return client, nil
}

// SetHeaders clears all previous headers and uses only the given
// ones going forward.
func (c *Client) SetHeaders(headers http.Header) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.headers = headers
}

// Headers gets the current set of headers used for requests. This returns a
// copy; to modify it call AddHeader or SetHeaders.
func (c *Client) Headers() http.Header {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()

	if c.headers == nil {
		return nil
	}

	ret := make(http.Header)
	for k, v := range c.headers {
		ret[k] = slices.Clone(v)
	}

	return ret
}

// SetNamespace sets the namespace supplied either via the environment variable
// or via the command line.
func (c *Client) SetNamespace(namespace string) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.setNamespace(namespace)
}

// setNamespace sets the namespace in the client headers. This method requires
// that the caller hold the client's modifyLock.
func (c *Client) setNamespace(namespace string) {
	if c.headers == nil {
		c.headers = make(http.Header)
	}

	c.headers.Set(NamespaceHeaderName, namespace)
}

// ClearNamespace removes the namespace header from the client if it exists.
func (c *Client) ClearNamespace() {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers != nil {
		c.headers.Del(NamespaceHeaderName)
	}
}

// Namespace returns the namespace currently set in this client. It will
// return an empty string if there is no namespace set.
func (c *Client) Namespace() string {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers == nil {
		return ""
	}
	return c.headers.Get(NamespaceHeaderName)
}

// shallowCopy returns a copy of c for the With methods, read under c's lock so
// it can run beside requests and setters. The copy shares c's address,
// configuration, token and signer, and has its own headers. A field added to
// Client is copied here too.
func (c *Client) shallowCopy() *Client {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	return &Client{
		addr:    c.addr,
		config:  c.config,
		token:   c.token,
		headers: c.headers.Clone(),
		signer:  c.signer,
	}
}

// WithNamespace makes a shallow copy of Client, modifies it to use
// the given namespace, and returns it. Passing an empty string will
// temporarily unset the namespace.
func (c *Client) WithNamespace(namespace string) *Client {
	c2 := c.shallowCopy()
	if namespace == "" {
		c2.ClearNamespace()
	} else {
		c2.SetNamespace(namespace)
	}
	return c2
}

// SetRole sets the role supplied either via the environment variable
// or via the command line.
func (c *Client) SetRole(role string) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.setRole(role)
}

// setRole sets the role in the client headers. This method requires
// that the caller hold the client's modifyLock.
func (c *Client) setRole(role string) {
	if c.headers == nil {
		c.headers = make(http.Header)
	}

	c.headers.Set(RoleHeaderName, role)
}

// ClearRole removes the role header from the client if it exists.
func (c *Client) ClearRole() {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers != nil {
		c.headers.Del(RoleHeaderName)
	}
}

// Role returns the role currently set in this client. It will
// return an empty string if there is no role set.
func (c *Client) Role() string {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers == nil {
		return ""
	}
	return c.headers.Get(RoleHeaderName)
}

// SetAuthNamespace names the namespace a raw credential is checked in: the
// request's own namespace or one of its ancestors, "/" for the root
// namespace. Its auto_auth_path admits the credential and its groups grant
// the role. It is refused next to a Warden token or a ticket, and on a
// provider's gateway or access paths.
func (c *Client) SetAuthNamespace(namespace string) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.setAuthNamespace(namespace)
}

// setAuthNamespace sets the auth namespace in the client headers. This
// method requires that the caller hold the client's modifyLock.
func (c *Client) setAuthNamespace(namespace string) {
	if c.headers == nil {
		c.headers = make(http.Header)
	}
	c.headers.Set(AuthNamespaceHeaderName, namespace)
}

// ClearAuthNamespace removes the auth namespace header from the client if
// it exists: the credential is checked in the request's own namespace.
func (c *Client) ClearAuthNamespace() {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers != nil {
		c.headers.Del(AuthNamespaceHeaderName)
	}
}

// AuthNamespace returns the auth namespace currently set in this client, or
// an empty string if there is none.
func (c *Client) AuthNamespace() string {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers == nil {
		return ""
	}
	return c.headers.Get(AuthNamespaceHeaderName)
}

// WithRole makes a shallow copy of Client, modifies it to use
// the given role, and returns it. Passing an empty string will
// temporarily unset the role.
func (c *Client) WithRole(role string) *Client {
	c2 := c.shallowCopy()
	if role == "" {
		c2.ClearRole()
	} else {
		c2.SetRole(role)
	}
	return c2
}

// SetProvider sets the provider mount on the client headers. Subsequent
// requests will be routed to that mount by the server; the request URL
// is treated as the literal upstream API path.
func (c *Client) SetProvider(provider string) {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	c.setProvider(provider)
}

// setProvider sets the provider in the client headers. This method requires
// that the caller hold the client's modifyLock.
func (c *Client) setProvider(provider string) {
	if c.headers == nil {
		c.headers = make(http.Header)
	}

	c.headers.Set(ProviderHeaderName, provider)
}

// ClearProvider removes the provider header from the client if it exists.
func (c *Client) ClearProvider() {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers != nil {
		c.headers.Del(ProviderHeaderName)
	}
}

// Provider returns the provider currently set in this client. It will
// return an empty string if there is no provider set.
func (c *Client) Provider() string {
	c.modifyLock.Lock()
	defer c.modifyLock.Unlock()
	if c.headers == nil {
		return ""
	}
	return c.headers.Get(ProviderHeaderName)
}

// WithProvider makes a shallow copy of Client, modifies it to use
// the given provider, and returns it. Passing an empty string will
// temporarily unset the provider.
func (c *Client) WithProvider(provider string) *Client {
	c2 := c.shallowCopy()
	if provider == "" {
		c2.ClearProvider()
	} else {
		c2.SetProvider(provider)
	}
	return c2
}

// SetBackoff sets the backoff function to be used for future requests.
func (c *Client) SetBackoff(backoff retryablehttp.Backoff) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.Backoff = backoff
}

func (c *Client) SetLogger(logger retryablehttp.LeveledLogger) {
	c.modifyLock.RLock()
	defer c.modifyLock.RUnlock()
	c.config.modifyLock.Lock()
	defer c.config.modifyLock.Unlock()

	c.config.Logger = logger
}

// NewRequest creates a new raw request object to query the Vault server
// configured for this client.
func (c *Client) NewRequest(method, requestPath string) *Request {
	// The headers are copied under the lock: a setter on this client writes
	// the map in place.
	c.modifyLock.RLock()
	addr := c.addr
	token := c.token
	headers := c.headers.Clone()
	c.modifyLock.RUnlock()

	host := addr.Host
	// if SRV records exist (see https://tools.ietf.org/html/draft-andrews-http-srv-02), lookup the SRV
	// record and take the highest match; this is not designed for high-availability, just discovery
	// Internet Draft specifies that the SRV record is ignored if a port is given
	if addr.Port() == "" && c.config.SRVLookup {
		_, addrs, err := net.LookupSRV("http", "tcp", addr.Hostname())
		if err == nil && len(addrs) > 0 {
			host = fmt.Sprintf("%s:%d", addrs[0].Target, addrs[0].Port)
		}
	}

	req := &Request{
		Method: method,
		URL: &url.URL{
			User:   addr.User,
			Scheme: addr.Scheme,
			Host:   host,
			Path:   path.Join(addr.Path, requestPath),
		},
		Host:        addr.Host,
		ClientToken: token,
		Params:      make(map[string][]string),
	}

	req.Headers = headers

	return req
}

func (c *Client) RawRequestWithContext(ctx context.Context, r *Request) (*Response, error) {
	// Note: we purposefully do not call cancel manually. The reason is
	// when canceled, the request.Body will EOF when reading due to the way
	// it streams data in. Cancel will still be run when the timeout is
	// hit, so this doesn't really harm anything.
	ctx, _ = c.withConfiguredTimeout(ctx)
	return c.rawRequestWithContext(ctx, r)
}

func (c *Client) rawRequestWithContext(ctx context.Context, r *Request) (*Response, error) {
	c.modifyLock.RLock()

	c.config.modifyLock.RLock()
	limiter := c.config.Limiter
	minRetryWait := c.config.MinRetryWait
	maxRetryWait := c.config.MaxRetryWait
	maxRetries := c.config.MaxRetries
	checkRetry := c.config.CheckRetry
	backoff := c.config.Backoff
	httpClient := c.config.HttpClient
	outputCurlString := c.config.OutputCurlString
	logger := c.config.Logger
	c.config.modifyLock.RUnlock()

	// Ensure that the most current namespace setting is used at the time of the call
	// e.g. calls using (*Client).WithNamespace
	// Only override if client has a namespace set - this preserves request-level namespace
	ns := c.headers.Get(NamespaceHeaderName)
	if ns != "" {
		r.Headers.Set(NamespaceHeaderName, ns)
	}
	signer := c.signer

	c.modifyLock.RUnlock()

	if limiter != nil {
		limiter.Wait(ctx)
	}

	req, err := r.toRetryableHTTP()
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("nil request created")
	}

	if outputCurlString {
		ose := &OutputStringError{
			Request:       req,
			TLSSkipVerify: c.config.HttpClient.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify,
			ClientCert:    c.config.curlClientCert,
			ClientKey:     c.config.curlClientKey,
			ClientCACert:  c.config.curlCACert,
			ClientCAPath:  c.config.curlCAPath,
		}
		return nil, ose
	}

	req.Request = req.Request.WithContext(ctx)

	if backoff == nil {
		backoff = retryablehttp.RateLimitLinearJitterBackoff
	}

	if checkRetry == nil {
		checkRetry = DefaultRetryPolicy
	}

	client := &retryablehttp.Client{
		HTTPClient:   httpClient,
		RetryWaitMin: minRetryWait,
		RetryWaitMax: maxRetryWait,
		RetryMax:     maxRetries,
		Backoff:      backoff,
		CheckRetry:   checkRetry,
		Logger:       logger,
		ErrorHandler: retryablehttp.PassthroughErrorHandler,
	}
	if signer != nil {
		// Each attempt is signed before its body is rewound. The signer reads
		// the body through GetBody, which for a seekable body is the reader the
		// attempt sends; the rewind that follows puts it back at its start. The
		// first attempt is signed here; a retry in PrepareRetry, on the copy of
		// the request retryablehttp makes, whose headers the copy still shares.
		if err := signer(req.Request); err != nil {
			return nil, &ProofError{Err: err}
		}
		client.PrepareRetry = func(r *http.Request) error {
			r.Header = r.Header.Clone()
			if err := signer(r); err != nil {
				return &ProofError{Err: err}
			}
			return nil
		}
	}

	var result *Response
	resp, err := client.Do(req)
	if resp != nil {
		result = &Response{Response: resp}
	}
	if err != nil {
		if strings.Contains(err.Error(), "tls: oversized") {
			err = fmt.Errorf("%w\n\n"+TLSErrorString, err) //nolint:staticcheck // user-facing error
		}
		return result, err
	}

	if err := result.Error(); err != nil {
		return result, err
	}

	return result, nil
}

// withConfiguredTimeout wraps the context with a timeout from the client configuration.
func (c *Client) withConfiguredTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := c.ClientTimeout()

	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}

	return ctx, func() {}
}

// DefaultRetryPolicy is the default retry policy used by new Client objects.
// It is the same as retryablehttp.DefaultRetryPolicy except that it also retries
// 412 requests, and explicitly does NOT retry 4xx client errors (except 429)
func DefaultRetryPolicy(ctx context.Context, resp *http.Response, err error) (bool, error) {
	// /v1/sys/health surfaces 429/501/503 as deterministic operational states
	// (standby / uninitialized / sealed). Retrying just delays the answer.
	if resp != nil && resp.Request != nil && resp.Request.URL.Path == "/v1/sys/health" {
		switch resp.StatusCode {
		case 429, 501, 503:
			return false, nil
		}
	}

	// Don't retry on client errors (4xx) except for specific cases
	if resp != nil {
		// Never retry validation errors and other client errors
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			// Only retry on 429 (rate limit) and 412 (precondition failed)
			if resp.StatusCode == 429 || resp.StatusCode == 412 {
				return true, nil
			}
			// Don't retry other 4xx errors (400, 401, 403, 404, 422, etc.)
			return false, nil
		}
	}

	// Use default policy for other cases (network errors, 5xx, etc.)
	retry, err := retryablehttp.DefaultRetryPolicy(ctx, resp, err)
	return retry, err
}
