package listener

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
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
// by the cert forwarding middleware. The cert may originate from a forwarding
// header (trusted proxy / LB), the TLS connection state (direct mTLS / LB
// passthrough), or re-injection by the cluster listener on forwarded requests.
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

// CertHeaders is how a listener takes a client certificate a proxy forwards in
// a request header, and which certificate headers it removes from every
// request. It is the only reader of those headers. It is built once per
// listener and never changed, so request goroutines share it without locking.
type CertHeaders struct {
	read  []certHeader // tried in order; the first that yields a certificate wins
	strip []string     // canonical names
}

// certHeader is one header a certificate is read from, and how its value is
// decoded.
type certHeader struct {
	name   string // canonical
	decode func(string) *x509.Certificate
}

// TrustedProxyCertHeaders reads what a trusted proxy forwards:
// X-Forwarded-Client-Cert first, then X-SSL-Client-Cert.
func TrustedProxyCertHeaders() CertHeaders {
	return CertHeaders{
		read: []certHeader{
			{name: xfccHeader, decode: parseXFCC},
			{name: sslClientCertHeader, decode: parseURLEncodedPEM},
		},
		strip: []string{xfccHeader, sslClientCertHeader},
	}
}

// Take returns the certificate h carries, or nil, and removes every
// certificate header from h, so none reaches an auth method or an upstream.
// Only the first value of a header is read.
func (c CertHeaders) Take(h http.Header) *x509.Certificate {
	var cert *x509.Certificate
	for _, ch := range c.read {
		if v := h[ch.name]; len(v) > 0 && v[0] != "" {
			if cert = ch.decode(v[0]); cert != nil {
				break
			}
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
	read:  []certHeader{{name: sslClientCertHeader, decode: parseURLEncodedPEM}},
	strip: []string{xfccHeader, sslClientCertHeader},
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
// $ssl_client_escaped_cert gives.
func parseURLEncodedPEM(value string) *x509.Certificate {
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
