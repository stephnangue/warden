package listener

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type contextKey string

const ctxForwardedClientCert contextKey = "forwarded_client_cert"

// ForwardedCertHandshakeHeader tells the active node that the client
// certificate a standby forwards came from that standby's own TLS handshake
// with the client. It is internal to the cluster: the forwarding proxy sets it
// and the cluster listener consumes it. Its only accepted value is
// ForwardedCertHandshakeTrue; anything else, or nothing, is a certificate a
// header supplied.
const (
	ForwardedCertHandshakeHeader = "X-Warden-Forwarded-Cert-Handshake"
	ForwardedCertHandshakeTrue   = "true"
)

// clientCert is a request's client certificate and how Warden came by it.
// handshake is true only when the certificate came from a TLS handshake with
// the client, on this node or on the standby that forwarded the request: the
// client then proved it holds the certificate's key. It says nothing of
// whether the certificate is trusted, which is for the auth mount to decide.
type clientCert struct {
	cert      *x509.Certificate
	handshake bool
}

// ForwardedClientCert retrieves the client certificate stored in the context
// by the cert forwarding middleware. The cert may originate from the header
// a listener names for its trusted proxies, the TLS connection state of a
// listener without trusted proxies (direct mTLS / LB passthrough), or
// re-injection by the cluster listener on forwarded requests.
func ForwardedClientCert(ctx context.Context) *x509.Certificate {
	cc, _ := ctx.Value(ctxForwardedClientCert).(clientCert)
	return cc.cert
}

// ClientCertFromHandshake reports whether the context's client certificate came
// from a TLS handshake with the client (see clientCert). False when there is
// no certificate.
func ClientCertFromHandshake(ctx context.Context) bool {
	cc, _ := ctx.Value(ctxForwardedClientCert).(clientCert)
	return cc.handshake
}

// WithForwardedClientCert returns a new context holding a client certificate
// that a header supplied, which proves nothing about who holds its key.
func WithForwardedClientCert(ctx context.Context, cert *x509.Certificate) context.Context {
	return context.WithValue(ctx, ctxForwardedClientCert, clientCert{cert: cert})
}

// WithHandshakeClientCert returns a new context holding a client certificate
// that came from a TLS handshake with the client.
func WithHandshakeClientCert(ctx context.Context, cert *x509.Certificate) context.Context {
	return context.WithValue(ctx, ctxForwardedClientCert, clientCert{cert: cert, handshake: true})
}

// The request headers a client certificate is forwarded in, in canonical form,
// so a request's header map is read and cleared with no conversion per request.
var (
	xfccHeader          = http.CanonicalHeaderKey("X-Forwarded-Client-Cert")
	sslClientCertHeader = http.CanonicalHeaderKey("X-SSL-Client-Cert")
)

// The formats a forwarded client certificate header carries, as
// trusted_proxy_client_cert_format names them.
const (
	CertFormatXFCC          = "xfcc"           // Envoy's X-Forwarded-Client-Cert
	CertFormatURLEncodedPEM = "urlencoded-pem" // nginx's $ssl_client_escaped_cert
)

// CertHeaderNone, as trusted_proxy_client_cert_header, names no header: the
// listener's trusted proxies forward no client certificate. It is also what
// an unset value means.
const CertHeaderNone = "none"

var certDecoders = map[string]func(string) *x509.Certificate{
	CertFormatXFCC:          parseXFCC,
	CertFormatURLEncodedPEM: parseURLEncodedPEM,
}

// otherHeaders are headers Warden reads for something else, or HTTP itself
// uses for the connection or the message, which a listener cannot also take a
// certificate from, since it removes that header from every request; so are
// the headers starting with otherHeaderPrefixes. A source test fails on a
// header the server reads that is missing here.
var otherHeaders = []string{
	"accept", "api-key", "authorization", "connection", "content-encoding", "content-length", "content-type",
	"cookie", "date", "dpop", "forwarded", "host", "keep-alive", "link", "location", "mcp-method", "mcp-name",
	"mcp-protocol-version", "private-token", "proxy-authorization", "proxy-connection", "smithy-protocol",
	"sudo", "te", "trailer", "transfer-encoding", "upgrade", "user-agent", "x-amzn-query-mode", "x-api-key",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-request-id", "x-vault-token",
}

// otherHeaderPrefixes start Warden's own headers and the signed headers of
// the request-signing schemes it verifies and re-signs.
var otherHeaderPrefixes = []string{"x-warden-", "x-amz-", "x-acs-"}

// CertHeaders is how a listener takes a client certificate a proxy forwards in
// a request header, and which certificate headers it removes from every
// request. It is the only reader of those headers. It is built once per
// listener and never changed, so request goroutines share it without locking.
type CertHeaders struct {
	name    string                         // canonical; "" when no header is read
	decode  func(string) *x509.Certificate // nil when no header is read
	strip   []string                       // canonical names
	display string
}

// NewCertHeaders is the header a listener's trusted proxies forward the
// client certificate in, from trusted_proxy_client_cert_header and
// trusted_proxy_client_cert_format: the one place that configuration becomes
// behaviour. An empty header is "none", and reads none. The format may be left
// out for X-Forwarded-Client-Cert (xfcc) and X-SSL-Client-Cert
// (urlencoded-pem); another header needs it. Both of those headers, and the
// named one, are removed from every request.
func NewCertHeaders(header, format string) (CertHeaders, error) {
	strip := []string{xfccHeader, sslClientCertHeader}
	switch {
	case header == "" && format != "":
		return CertHeaders{}, errors.New("trusted_proxy_client_cert_format requires trusted_proxy_client_cert_header")
	case header == "" || strings.EqualFold(header, CertHeaderNone):
		if format != "" {
			return CertHeaders{}, fmt.Errorf("trusted_proxy_client_cert_format cannot be set when trusted_proxy_client_cert_header = %q", CertHeaderNone)
		}
		return CertHeaders{strip: strip, display: CertHeaderNone}, nil
	case !validHeaderName(header):
		return CertHeaders{}, fmt.Errorf("invalid trusted_proxy_client_cert_header %q: not a header name", header)
	}

	lower := strings.ToLower(header)
	if slices.Contains(otherHeaders, lower) ||
		slices.ContainsFunc(otherHeaderPrefixes, func(p string) bool { return strings.HasPrefix(lower, p) }) {
		return CertHeaders{}, fmt.Errorf("trusted_proxy_client_cert_header %q: Warden reads that header for something else", header)
	}
	if format == "" {
		switch lower {
		case "x-forwarded-client-cert":
			format = CertFormatXFCC
		case "x-ssl-client-cert":
			format = CertFormatURLEncodedPEM
		default:
			return CertHeaders{}, fmt.Errorf("trusted_proxy_client_cert_header %q needs trusted_proxy_client_cert_format: one of: %s, %s",
				header, CertFormatXFCC, CertFormatURLEncodedPEM)
		}
	}
	decode, ok := certDecoders[format]
	if !ok {
		return CertHeaders{}, fmt.Errorf("invalid trusted_proxy_client_cert_format %q: must be one of: %s, %s",
			format, CertFormatXFCC, CertFormatURLEncodedPEM)
	}

	name := http.CanonicalHeaderKey(header)
	if !slices.Contains(strip, name) {
		strip = append(strip, name)
	}
	return CertHeaders{name: name, decode: decode, strip: strip, display: lower + " (" + format + ")"}, nil
}

// CertHeadersNeedProxies refuses trusted_proxy_client_cert_header or
// trusted_proxy_client_cert_format on a listener without trusted_proxies,
// naming the one that is set.
func CertHeadersNeedProxies(trustedProxies []string, header, format string) error {
	switch {
	case len(trustedProxies) > 0:
		return nil
	case header != "":
		return errors.New("trusted_proxy_client_cert_header requires trusted_proxies")
	case format != "":
		return errors.New("trusted_proxy_client_cert_format requires trusted_proxies")
	}
	return nil
}

// validHeaderName reports whether s is an HTTP field name: one or more token
// characters (RFC 9110, section 5.6.2).
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// String is the header and its format, or "none", for the start-up summary.
func (c CertHeaders) String() string { return c.display }

// Reads reports whether a header is read: false for "none".
func (c CertHeaders) Reads() bool { return c.decode != nil }

// Take returns the certificate h carries, or nil, and removes every
// certificate header from h, so none reaches an auth method or an upstream.
// A header sent more than once carries no certificate: a proxy that sets it
// sends it once.
func (c CertHeaders) Take(h http.Header) *x509.Certificate {
	var cert *x509.Certificate
	if c.decode != nil {
		if v := h[c.name]; len(v) == 1 && v[0] != "" {
			cert = c.decode(v[0])
		}
	}
	c.Strip(h)
	return cert
}

// Strip removes every certificate header from h, unread.
func (c CertHeaders) Strip(h http.Header) {
	for _, name := range c.strip {
		delete(h, name)
	}
}

// clusterCertHeaders is the hop between cluster nodes: a forwarded request's
// client certificate travels in X-SSL-Client-Cert, beside
// ForwardedCertHandshakeHeader. The format is fixed, so nodes of different
// versions understand each other.
var clusterCertHeaders = CertHeaders{
	name:   sslClientCertHeader,
	decode: parseURLEncodedPEM,
	strip:  []string{xfccHeader, sslClientCertHeader},
}

// SetClusterClientCert writes ctx's client certificate into h for the active
// node, with the marker when it came from a handshake. The certificate
// headers and the marker already in h are removed first: the marker vouches
// for the certificate set here, and only for it.
func SetClusterClientCert(ctx context.Context, h http.Header) {
	clusterCertHeaders.Strip(h)
	h.Del(ForwardedCertHandshakeHeader)
	cc, _ := ctx.Value(ctxForwardedClientCert).(clientCert)
	if cc.cert == nil {
		return
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cc.cert.Raw})
	h[sslClientCertHeader] = []string{url.QueryEscape(string(pemBytes))}
	if cc.handshake {
		h.Set(ForwardedCertHandshakeHeader, ForwardedCertHandshakeTrue)
	}
}

// TakeClusterClientCert is the active node's side of SetClusterClientCert: it
// returns ctx holding the certificate h carries, from a handshake only when
// the marker says so, and removes the certificate headers and the marker from
// h. A node that sets no marker, an older one among them, passed on a
// certificate a header supplied.
func TakeClusterClientCert(ctx context.Context, h http.Header) context.Context {
	fromHandshake := h.Get(ForwardedCertHandshakeHeader) == ForwardedCertHandshakeTrue
	h.Del(ForwardedCertHandshakeHeader)
	switch cert := clusterCertHeaders.Take(h); {
	case cert == nil:
		return ctx
	case fromHandshake:
		return WithHandshakeClientCert(ctx, cert)
	default:
		return WithForwardedClientCert(ctx, cert)
	}
}

// parseXFCC reads the certificate of an X-Forwarded-Client-Cert value
// (Envoy/Istio format): elements separated by ",", one per proxy, each a list
// of key=value pairs separated by ";", keys in any case, and a value holding
// ",", ";" or "=" double-quoted (\" for a quote), e.g.
//
//	Hash=<hex-encoded SHA-256>;Cert="<URL-encoded PEM>";Subject="..."
//
// A proxy appends its element to those the request came with, so only the
// last element is read: the nearest proxy's. Without a Cert in it, with Cert
// or Hash twice, or with a quote left open, there is no certificate.
//
// When a Hash field is present, it is validated against the SHA-256 fingerprint
// of the extracted certificate. A mismatch returns nil (cert rejected).
func parseXFCC(xfcc string) *x509.Certificate {
	var element string
	if !eachXFCCPart(xfcc, ',', func(e string) { element = e }) {
		return nil // where the elements end cannot be told
	}

	var certValue, hashValue string
	var certs, hashes int
	eachXFCCPart(element, ';', func(pair string) {
		key, value, _ := strings.Cut(pair, "=")
		switch key = strings.TrimSpace(key); {
		case strings.EqualFold(key, "Cert"):
			certs++
			certValue = xfccValue(value)
		case strings.EqualFold(key, "Hash"):
			hashes++
			hashValue = xfccValue(value)
		}
	})

	if certs != 1 || hashes > 1 || certValue == "" {
		return nil
	}

	decoded, err := url.QueryUnescape(certValue)
	if err != nil {
		return nil
	}
	cert := parsePEMCertificate(decoded)
	if cert == nil {
		return nil
	}

	if hashValue != "" {
		fingerprint := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
		normalizedHash := strings.ToLower(strings.ReplaceAll(hashValue, ":", ""))
		if normalizedHash != fingerprint {
			if decoded, err := hex.DecodeString(normalizedHash); err == nil {
				expected := sha256.Sum256(cert.Raw)
				if subtle.ConstantTimeCompare(decoded, expected[:]) != 1 {
					return nil
				}
			} else {
				return nil
			}
		}
	}

	return cert
}

// eachXFCCPart calls yield with each part of s between the seps that are
// outside double quotes (inside them, a backslash escapes the next byte), and
// reports whether s closes every quote it opens.
func eachXFCCPart(s string, sep byte, yield func(part string)) bool {
	start, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && c == sep:
			yield(s[start:i])
			start = i + 1
		}
	}
	yield(s[start:])
	return !quoted
}

// xfccValue is an XFCC value without the double quotes around it. Cert and
// Hash values hold no quote, so nothing inside is unescaped.
func xfccValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

// parseURLEncodedPEM reads a URL-encoded PEM certificate, the form nginx's
// $ssl_client_escaped_cert gives. URL-encoded PEM has no comma, so a value
// with one is two values folded into one line, and carries no certificate.
func parseURLEncodedPEM(value string) *x509.Certificate {
	if strings.IndexByte(value, ',') >= 0 {
		return nil
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return nil
	}
	return parsePEMCertificate(decoded)
}

// parsePEMCertificate parses a PEM-encoded certificate string.
func parsePEMCertificate(pemData string) *x509.Certificate {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}
