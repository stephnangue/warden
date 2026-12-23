// Package vaultbadge is the vault custodian: the server signs in to a vault
// server with a proof its platform gives it, once per badge, and each badge
// yields what its own role on that server allows.
//
// It reads no environment variable but the proxy's: where the server's proof
// goes is written in the server config, and nowhere else.
package vaultbadge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

const (
	// requestTimeout bounds one call to the server. What makes a call has a
	// bound of its own too, on all it does.
	requestTimeout = 10 * time.Second

	// maxCAFile bounds the CA bundle.
	maxCAFile = 1 << 20
)

// CustodianType is the vault custodian type.
type CustodianType struct{}

// Issues implements badge.CustodianType.
func (CustodianType) Issues() []badge.Type {
	return []badge.Type{badge.TypeToken, badge.TypeDatabase, badge.TypeKV, badge.TypeAWS, badge.TypeGCP, badge.TypeAzure}
}

// The values of auth_method: what the server signs in with.
const (
	// authTokenFile is a signed token in a file, for the server's kubernetes
	// and jwt auth methods.
	authTokenFile = "token_file"
	// authClientCert is the client certificate of the connection, for its cert
	// auth method.
	authClientCert = "client_cert"
)

// methodAttrs are the attributes of the custodian block under each
// auth_method, by how they are needed. A client certificate is a setting of
// the connection: with a token file, it is for a listener that demands one.
var methodAttrs = map[string]struct{ required, optional []string }{
	authTokenFile: {
		required: []string{"auth_method", "address", "auth_mount", "audience", "token_file"},
		optional: []string{"namespace", "tls_ca_cert", "tls_client_cert", "tls_client_key", "tls_server_name"},
	},
	authClientCert: {
		required: []string{"auth_method", "address", "auth_mount", "tls_client_cert", "tls_client_key"},
		optional: []string{"namespace", "tls_ca_cert", "tls_server_name"},
	},
}

// NewCustodian implements badge.CustodianType.
func (CustodianType) NewCustodian(attrs map[string]string, opts badge.Options) (badge.Custodian, error) {
	method := attrs["auth_method"]
	takes, ok := methodAttrs[method]
	if !ok {
		methods := strings.Join(slices.Sorted(maps.Keys(methodAttrs)), ", ")
		if method == "" {
			return nil, fmt.Errorf("auth_method is required; this release has: %s", methods)
		}
		return nil, fmt.Errorf("unknown auth_method %q; this release has: %s", method, methods)
	}
	if err := checkAttrs(attrs, "a custodian with auth_method "+method, takes.required, takes.optional); err != nil {
		return nil, err
	}

	c := &custodian{
		log:        opts.Log,
		caFile:     attrs["tls_ca_cert"],
		serverName: attrs["tls_server_name"],
	}
	var err error
	if c.address, err = parseAddress(attrs["address"]); err != nil {
		return nil, err
	}
	if c.address.Scheme != "https" {
		for _, name := range slices.Sorted(maps.Keys(attrs)) {
			if strings.HasPrefix(name, "tls_") && attrs[name] != "" {
				return nil, fmt.Errorf("%s needs an https address", name)
			}
		}
	}
	if c.clientCert, err = newClientCert(attrs["tls_client_cert"], attrs["tls_client_key"]); err != nil {
		return nil, err
	}
	if c.caFile != "" && !filepath.IsAbs(c.caFile) {
		return nil, errors.New("tls_ca_cert: not an absolute path")
	}
	if c.authMount, err = parsePath("auth_mount", attrs["auth_mount"]); err != nil {
		return nil, err
	}
	if first, _, _ := strings.Cut(c.authMount, "/"); first == "auth" {
		return nil, fmt.Errorf("auth_mount %q: give the mount's own path, without auth/", attrs["auth_mount"])
	}
	if attrs["namespace"] != "" {
		if c.namespace, err = parsePath("namespace", attrs["namespace"]); err != nil {
			return nil, err
		}
	}
	if method == authTokenFile {
		if c.tokenFile, err = badge.NewTokenFile(attrs["token_file"], attrs["audience"]); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// checkAttrs refuses an attribute that is neither required nor optional, and
// a required one that is missing or empty. what says what takes them.
func checkAttrs(attrs map[string]string, what string, required, optional []string) error {
	takes := slices.Sorted(slices.Values(slices.Concat(required, optional)))
	for _, name := range slices.Sorted(maps.Keys(attrs)) {
		if !slices.Contains(takes, name) {
			return fmt.Errorf("unknown attribute %s; %s takes %s", name, what, strings.Join(takes, ", "))
		}
	}
	var missing []string
	for _, name := range required {
		if attrs[name] == "" {
			missing = append(missing, name)
		}
	}
	switch len(missing) {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%s is required", missing[0])
	default:
		return fmt.Errorf("%s are required", strings.Join(missing, ", "))
	}
}

// parseAddress returns the server's address. It is https, since the proof is
// sent there, or http on this machine: a local proxy, a server under test.
func parseAddress(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		// Not the value: a user and a password may be in it.
		return nil, errors.New("address: want a URL such as https://vault.example.com:8200, with no user, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("address %s: want https; http is for a loopback address only", address)
		}
	default:
		return nil, fmt.Errorf("address %s: want https", address)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// parsePath returns a path on the server, a mount or a namespace, without its
// trailing slash. Each segment stands for itself in a URL and in a header.
func parsePath(name, value string) (string, error) {
	p := strings.TrimSuffix(value, "/")
	for segment := range strings.SplitSeq(p, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsFunc(segment, notInPath) {
			return "", fmt.Errorf("%s %q: want a path of letters, digits and - _ . segments, with no leading slash", name, value)
		}
	}
	return p, nil
}

func notInPath(r rune) bool {
	return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("-_.", r))
}

// custodian is one vault server and the proof the server config shows it. It
// is safe for concurrent use.
type custodian struct {
	log        *logger.GatedLogger
	address    *url.URL
	authMount  string
	namespace  string
	caFile     string
	serverName string
	clientCert *clientCert      // nil for none
	tokenFile  *badge.TokenFile // nil when the certificate is the proof

	mu   sync.Mutex
	conn *connection // nil until the CA file is read
}

// connection is how every badge reaches the server.
type connection struct {
	// http is for the custodian's own calls, the sign-ins above all.
	http *http.Client

	// consumers is what the consumers' requests go through. It keeps its
	// connections open, each with the client certificate it began with, so a
	// sign-in must never go through it.
	consumers http.RoundTripper
}

// Check implements badge.Custodian: the CA bundle, the client certificate and
// the token file.
func (c *custodian) Check(context.Context) (warnings []string, err error) {
	if _, err := c.connect(); err != nil {
		return nil, err
	}
	if c.clientCert != nil {
		if warnings, err = c.clientCert.check(); err != nil {
			return nil, err
		}
	}
	if c.tokenFile != nil {
		if _, err := c.readToken(); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

// proof returns the body of a sign-in as role: the token the file holds now,
// or the role alone when the connection's certificate is the proof.
func (c *custodian) proof(role string) (map[string]string, error) {
	if c.tokenFile == nil {
		return map[string]string{"name": role}, nil
	}
	token, err := c.readToken()
	if err != nil {
		return nil, err
	}
	return map[string]string{"role": role, "jwt": token}, nil
}

// refusedHint is what to look at when the server refuses a sign-in as role.
func (c *custodian) refusedHint(role string) string {
	if c.tokenFile == nil {
		return fmt.Sprintf("check that auth_mount is right, that its role %q accepts this certificate, and that nothing in between ends the TLS connection", role)
	}
	return fmt.Sprintf("check that auth_mount is right, and that its role %q accepts this token's issuer, subject and audience", role)
}

// readToken reads the token file. A token of the server's own is what an
// operator likely put there by mistake, so the error names it.
func (c *custodian) readToken() (string, error) {
	token, err := c.tokenFile.Read()
	if errors.Is(err, badge.ErrNotJWT) {
		err = fmt.Errorf("%w, not a vault token", err)
	}
	return token, err
}

// connect returns the connection, built once. Reading the CA file may fail, so
// it isn't done when the config is only checked, and a failure isn't kept.
func (c *custodian) connect() (*connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	// No session cache: a session resumed keeps the client certificate it began
	// with, past its renewal.
	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: c.serverName,
	}
	if c.clientCert != nil {
		conf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return c.clientCert.read()
		}
	}
	if c.caFile != "" {
		pem, err := config.ReadBoundedFile(c.caFile, maxCAFile)
		if err != nil {
			return nil, fmt.Errorf("tls_ca_cert %s: %w", c.caFile, err)
		}
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls_ca_cert %s: holds no PEM certificate", c.caFile)
		}
	}
	// Each transport changes its configuration as it enables HTTP/2, so each
	// has its own.
	client := httputil.BuildHTTPClientTLS(conf.Clone(), requestTimeout)
	// A redirect would take the proof, or a token, to another address than the
	// one configured.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.conn = &connection{
		http: client,
		// The consumer's client bounds its own calls.
		consumers: httputil.BuildHTTPClientTLS(conf, 0).Transport,
	}
	return c.conn, nil
}

// Describe implements badge.Custodian.
func (c *custodian) Describe() string {
	if c.tokenFile == nil {
		return fmt.Sprintf("%s (auth mount: %s, client certificate: %s)", c.address, c.authMount, c.clientCert.certFile)
	}
	return fmt.Sprintf("%s (auth mount: %s, token file: %s)", c.address, c.authMount, c.tokenFile.Path())
}

// badgeAttrs are the attributes of a badge block by its type, beside
// auth_role, which every type requires.
var badgeAttrs = map[badge.Type]struct{ required, optional []string }{
	badge.TypeToken:    {},
	badge.TypeDatabase: {required: []string{"static_role"}, optional: []string{"database_mount"}},
	badge.TypeKV:       {required: []string{"path"}},
	badge.TypeAWS:      {required: []string{"path"}},
	badge.TypeGCP:      {required: []string{"path"}},
	badge.TypeAzure:    {required: []string{"path"}},
}

// NewBadge implements badge.Custodian.
func (c *custodian) NewBadge(typ badge.Type, name string, attrs map[string]string) (badge.Badge, error) {
	takes := badgeAttrs[typ]
	required := slices.Concat([]string{"auth_role"}, takes.required)
	if err := checkAttrs(attrs, badge.ABadge(typ), required, takes.optional); err != nil {
		return nil, err
	}
	switch typ {
	case badge.TypeToken:
		return newTokenBadge(c, name, attrs["auth_role"]), nil
	case badge.TypeDatabase:
		return newDatabaseBadge(c, name, attrs)
	case badge.TypeKV:
		b, err := newPathBadge(c, typ, name, attrs, checkKVPath)
		return kvBadge{b}, err
	case badge.TypeAWS:
		b, err := newPathBadge(c, typ, name, attrs, checkAWSPath)
		return awsBadge{b}, err
	case badge.TypeGCP:
		b, err := newPathBadge(c, typ, name, attrs, checkGCPPath)
		return gcpBadge{b}, err
	case badge.TypeAzure:
		b, err := newPathBadge(c, typ, name, attrs, checkAzurePath)
		return azureBadge{b}, err
	default:
		return nil, fmt.Errorf("internal: no %s badge", typ)
	}
}
