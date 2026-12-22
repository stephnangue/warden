package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/middleware"
	"github.com/stephnangue/warden/listener"
)

// generateTestCert creates a self-signed certificate for testing.
func generateTestCert(t testing.TB, cn string) (certPEM string, cert *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-1 * time.Minute),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, _ = x509.ParseCertificate(certDER)
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return certPEM, cert
}

func TestCertForwardingMiddleware_TrustedProxyWithXSSLClientCert(t *testing.T) {
	certPEM, expectedCert := generateTestCert(t, "test-client")
	encodedPEM := url.QueryEscape(certPEM)

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-SSL-Client-Cert", encodedPEM)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert == nil {
		t.Fatal("expected certificate in context, got nil")
	}
	if extractedCert.Subject.CommonName != expectedCert.Subject.CommonName {
		t.Fatalf("expected CN %q, got %q", expectedCert.Subject.CommonName, extractedCert.Subject.CommonName)
	}

	// Header should be stripped
	if req.Header.Get("X-SSL-Client-Cert") != "" {
		t.Fatal("X-SSL-Client-Cert header should have been stripped")
	}
}

func TestCertForwardingMiddleware_TrustedProxyWithXFCC(t *testing.T) {
	certPEM, expectedCert := generateTestCert(t, "xfcc-client")
	encodedPEM := url.QueryEscape(certPEM)
	certHash := fmt.Sprintf("%x", sha256.Sum256(expectedCert.Raw))
	xfcc := "Hash=" + certHash + ";Cert=" + encodedPEM + ";Subject=\"CN=xfcc-client\""

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "x-forwarded-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "10.1.2.3:9999"
	req.Header.Set("X-Forwarded-Client-Cert", xfcc)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert == nil {
		t.Fatal("expected certificate in context from XFCC header, got nil")
	}
	if extractedCert.Subject.CommonName != expectedCert.Subject.CommonName {
		t.Fatalf("expected CN %q, got %q", expectedCert.Subject.CommonName, extractedCert.Subject.CommonName)
	}
}

func TestCertForwardingMiddleware_UntrustedProxyStripsHeaders(t *testing.T) {
	certPEM, _ := generateTestCert(t, "spoofed-client")
	encodedPEM := url.QueryEscape(certPEM)

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "192.168.1.1:12345" // Not in trusted range
	req.Header.Set("X-SSL-Client-Cert", encodedPEM)
	req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;Cert="+encodedPEM)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert != nil {
		t.Fatal("expected no certificate from untrusted proxy, got one")
	}
	// Headers should be stripped
	if req.Header.Get("X-SSL-Client-Cert") != "" {
		t.Fatal("X-SSL-Client-Cert header should have been stripped from untrusted request")
	}
	if req.Header.Get("X-Forwarded-Client-Cert") != "" {
		t.Fatal("X-Forwarded-Client-Cert header should have been stripped from untrusted request")
	}
}

func TestCertForwardingMiddleware_NoTrustedProxies(t *testing.T) {
	certPEM, _ := generateTestCert(t, "no-proxy-client")

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t), certHeaders(t, "", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-SSL-Client-Cert", url.QueryEscape(certPEM))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert != nil {
		t.Fatal("expected no cert when no trusted proxies configured")
	}
}

func TestCertForwardingMiddleware_TrustedProxyNoCertHeader(t *testing.T) {
	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	// No cert headers set

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert != nil {
		t.Fatal("expected no cert when no header present, got one")
	}
}

// The client's address is taken from forwarding headers only when the
// connection comes from a trusted proxy, and then from the rightmost
// X-Forwarded-For entry that is not itself a trusted proxy: entries to its
// left are whatever the client sent.
func TestTrustedForwardingMiddleware_ClientIP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		peer    string
		headers map[string][]string
		want    string
	}{
		{"untrusted peer: headers ignored", "192.0.2.10:5000",
			map[string][]string{"X-Real-Ip": {"10.1.1.1"}, "X-Forwarded-For": {"10.1.1.2"}}, "192.0.2.10:5000"},
		{"trusted peer: X-Forwarded-For", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"203.0.113.7"}}, "203.0.113.7:5000"},
		{"trusted peer: rightmost untrusted entry, not the client's leftmost", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, 203.0.113.7, 10.0.0.9"}}, "203.0.113.7:5000"},
		{"trusted peer: every entry trusted, the leftmost", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"10.0.0.8, 10.0.0.9"}}, "10.0.0.8:5000"},
		{"trusted peer: several X-Forwarded-For lines", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1", "203.0.113.7"}}, "203.0.113.7:5000"},
		{"trusted peer: X-Forwarded-For wins over X-Real-IP", "10.0.0.5:5000",
			map[string][]string{"X-Real-Ip": {"198.51.100.1"}, "X-Forwarded-For": {"203.0.113.7"}}, "203.0.113.7:5000"},
		{"trusted peer: X-Real-IP without X-Forwarded-For", "10.0.0.5:5000",
			map[string][]string{"X-Real-Ip": {"203.0.113.7"}}, "203.0.113.7:5000"},
		{"trusted peer: nothing valid, the peer", "10.0.0.5:5000",
			map[string][]string{"X-Real-Ip": {"not-an-ip"}}, "10.0.0.5:5000"},
		{"trusted peer: entries with ports", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, 203.0.113.7:4567"}}, "203.0.113.7:5000"},
		{"trusted peer: bracketed IPv6 with port", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, [2001:db8::7]:443"}}, "[2001:db8::7]:5000"},
		{"trusted peer: an unreadable entry stops the walk, not skipped", "10.0.0.5:5000",
			map[string][]string{"X-Forwarded-For": {"198.51.100.1, unknown"}}, "10.0.0.5:5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "", ""))(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RemoteAddr }))
			req := httptest.NewRequest("GET", "/test", nil)
			req.RemoteAddr = tc.peer
			for k, vs := range tc.headers {
				req.Header[k] = vs
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.want {
				t.Fatalf("RemoteAddr: got %q, want %q", got, tc.want)
			}
		})
	}
}

// A trusted proxy's id is refused when it is not shaped like one, so a header
// cannot put arbitrary text in the audit log; the cluster's internal id header
// never survives the public listener.
func TestTrustedForwardingMiddleware_RequestIDHygiene(t *testing.T) {
	for _, tc := range []struct {
		name, sent string
		kept       bool
	}{
		{"plausible", "lb-7f3a9c/abc-000042", true},
		{"too long", strings.Repeat("a", 129), false},
		{"spaces and quotes", `a "b" c`, false},
		{"newline", "a\nb", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id, internal string
			handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "", ""))(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					id = middleware.GetReqID(r.Context())
					internal = r.Header.Get(listener.ForwardedRequestIDHeader)
				}))
			req := httptest.NewRequest("GET", "/test", nil)
			req.RemoteAddr = "10.0.0.5:5000"
			req.Header["X-Request-Id"] = []string{tc.sent}
			req.Header.Set(listener.ForwardedRequestIDHeader, "forged")
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if tc.kept != (id == tc.sent) {
				t.Fatalf("id %q for sent %q, kept=%v", id, tc.sent, tc.kept)
			}
			if id == "" {
				t.Fatal("every request must have an id")
			}
			if internal != "" {
				t.Fatalf("the internal id header must not survive the public listener, got %q", internal)
			}
		})
	}
}

// A request id is taken from X-Request-Id only when a trusted proxy sent it;
// anyone else's request gets a new one. The header is left as sent either way,
// so it still reaches the upstream.
func TestTrustedForwardingMiddleware_RequestID(t *testing.T) {
	for _, tc := range []struct {
		name, peer string
		honoured   bool
	}{
		{"trusted proxy", "10.0.0.5:5000", true},
		{"anyone else", "192.0.2.10:5000", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id, header string
			handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "", ""))(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					id = middleware.GetReqID(r.Context())
					header = r.Header.Get("X-Request-Id")
				}))
			req := httptest.NewRequest("GET", "/test", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Request-Id", "sent-id")
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if header != "sent-id" {
				t.Fatalf("the X-Request-Id header must be left as sent, got %q", header)
			}
			if tc.honoured && id != "sent-id" {
				t.Fatalf("a trusted proxy's id must be kept, got %q", id)
			}
			if !tc.honoured && (id == "" || id == "sent-id") {
				t.Fatalf("an untrusted caller must get a new id, got %q", id)
			}
		})
	}
}

// trusted_proxies entries are CIDR ranges or bare addresses; anything else is
// refused, every such entry named.
func TestNewTrustedProxies(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		match   []string // addresses the entries must contain
		miss    []string // addresses they must not
		wantErr string
	}{
		{name: "single CIDR", input: []string{"10.0.0.0/8"}, match: []string{"10.1.2.3"}, miss: []string{"11.0.0.1"}},
		{name: "multiple CIDRs", input: []string{"10.0.0.0/8", "172.16.0.0/12"}, match: []string{"10.0.0.1", "172.20.0.1"}, miss: []string{"192.168.0.1"}},
		{name: "a CIDR with host bits", input: []string{"10.0.0.5/8"}, match: []string{"10.9.9.9"}},
		{name: "bare IPv4 address, itself alone", input: []string{"192.168.1.1"}, match: []string{"192.168.1.1"}, miss: []string{"192.168.1.2"}},
		{name: "IPv4-mapped bare address", input: []string{"::ffff:10.0.0.5"}, match: []string{"10.0.0.5", "::ffff:10.0.0.5"}, miss: []string{"::1", "10.0.0.6"}},
		{name: "bare IPv6 address, itself alone", input: []string{"2001:db8::7"}, match: []string{"2001:db8::7"}, miss: []string{"2001:db8::8"}},
		{name: "valid mixed", input: []string{"10.0.0.0/8", "127.0.0.1"}, match: []string{"127.0.0.1"}},
		{name: "empty", input: nil, miss: []string{"127.0.0.1"}},
		{name: "invalid entry", input: []string{"not-a-cidr"}, wantErr: "invalid trusted_proxies entries: [not-a-cidr]"},
		{name: "an empty string", input: []string{""}, wantErr: "invalid trusted_proxies entries: []"},
		{name: "mixed valid and invalid", input: []string{"10.0.0.0/8", "garbage", "127.0.0.1"}, wantErr: "invalid trusted_proxies entries: [garbage]"},
		{name: "multiple invalid", input: []string{"foo", "bar"}, wantErr: "invalid trusted_proxies entries: [foo bar]"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proxies, err := listener.NewTrustedProxies(tc.input)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("expected error %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if proxies.Empty() != (len(tc.input) == 0) {
				t.Fatalf("Empty() = %v for %v", proxies.Empty(), tc.input)
			}
			for _, a := range tc.match {
				if !proxies.Contains(net.ParseIP(a)) {
					t.Errorf("%v does not contain %s", tc.input, a)
				}
			}
			for _, a := range tc.miss {
				if proxies.Contains(net.ParseIP(a)) {
					t.Errorf("%v contains %s", tc.input, a)
				}
			}
		})
	}
}

func TestExtractRemoteIP(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		expected string
	}{
		{"host:port", "127.0.0.1:8080", "127.0.0.1"},
		{"bare IP", "192.168.1.1", "192.168.1.1"},
		{"IPv6 with port", "[::1]:8080", "::1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ip := extractRemoteIP(tc.addr)
			if ip == nil {
				t.Fatalf("expected IP, got nil for %q", tc.addr)
			}
			if ip.String() != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, ip.String())
			}
		})
	}
}

// --- Handshake certificate tests ---

func TestCertForwardingMiddleware_Handshake_NoProxies(t *testing.T) {
	_, tlsCert := generateTestCert(t, "direct-tls-client")

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t), certHeaders(t, "", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{tlsCert},
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert == nil {
		t.Fatal("expected cert from the handshake, got nil")
	}
	if extractedCert.Subject.CommonName != "direct-tls-client" {
		t.Fatalf("expected CN %q, got %q", "direct-tls-client", extractedCert.Subject.CommonName)
	}
}

// A trusted proxy's own TLS certificate is the proxy's, not the client's,
// whether the listener names a header or not.
func TestCertForwardingMiddleware_TrustedProxyTLSIsNotTheClients(t *testing.T) {
	_, tlsCert := generateTestCert(t, "proxy-own-cert")

	for _, header := range []string{"", "none", "x-ssl-client-cert"} {
		t.Run("header="+header, func(t *testing.T) {
			var extractedCert *x509.Certificate
			handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, header, ""))(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					extractedCert = listener.ForwardedClientCert(r.Context())
					w.WriteHeader(http.StatusOK)
				}),
			)

			req := httptest.NewRequest("GET", "/test", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.TLS = &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{tlsCert},
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if extractedCert != nil {
				t.Fatalf("expected no certificate from a trusted proxy's own TLS, got CN %q", extractedCert.Subject.CommonName)
			}
		})
	}
}

// A listener reads the one header it names, in its format, and only from a
// trusted proxy; unset reads none. Every certificate header leaves the
// request, read or not.
func TestCertForwardingMiddleware_NamedHeader(t *testing.T) {
	aPEM, _ := generateTestCert(t, "cert-a")
	bPEM, _ := generateTestCert(t, "cert-b")
	_, tlsCert := generateTestCert(t, "tls-cert")
	pemA, pemB := url.QueryEscape(aPEM), url.QueryEscape(bPEM)
	xfccA := `Cert="` + pemA + `"`

	type request struct {
		name    string
		headers [][2]string
		tls     bool
	}
	var (
		xfccOnly  = request{"XFCC only", [][2]string{{"X-Forwarded-Client-Cert", xfccA}}, false}
		sslOnly   = request{"X-SSL-Client-Cert only", [][2]string{{"X-SSL-Client-Cert", pemA}}, false}
		both      = request{"both, different certificates", [][2]string{{"X-Forwarded-Client-Cert", xfccA}, {"X-SSL-Client-Cert", pemB}}, false}
		custom    = request{"X-Client-Cert only", [][2]string{{"X-Client-Cert", pemA}}, false}
		sslTwice  = request{"X-SSL-Client-Cert twice", [][2]string{{"X-SSL-Client-Cert", pemA}, {"X-SSL-Client-Cert", pemA}}, false}
		sslFolded = request{"X-SSL-Client-Cert twice on one line", [][2]string{{"X-SSL-Client-Cert", pemA + "," + pemB}}, false}
		sslFolds  = request{"X-SSL-Client-Cert twice on one line, spaced", [][2]string{{"X-SSL-Client-Cert", pemA + ", " + pemB}}, false}
		pemInXFCC = request{"URL-encoded PEM in XFCC", [][2]string{{"X-Forwarded-Client-Cert", pemA}}, false}
		ownTLS    = request{"no header over the peer's own TLS", nil, true}
	)

	for _, tc := range []struct {
		header, format string
		req            request
		want           string // the certificate seen from a trusted peer
	}{
		{"x-forwarded-client-cert", "", xfccOnly, "cert-a"},
		{"x-forwarded-client-cert", "", sslOnly, ""},
		{"x-forwarded-client-cert", "", both, "cert-a"},
		{"x-forwarded-client-cert", "", pemInXFCC, ""},
		{"x-forwarded-client-cert", "urlencoded-pem", pemInXFCC, "cert-a"},
		{"x-forwarded-client-cert", "", ownTLS, ""},
		{"x-ssl-client-cert", "", sslOnly, "cert-a"},
		{"x-ssl-client-cert", "", xfccOnly, ""},
		{"x-ssl-client-cert", "", both, "cert-b"},
		{"x-ssl-client-cert", "", sslTwice, ""},
		{"x-ssl-client-cert", "", sslFolded, ""},
		{"x-ssl-client-cert", "", sslFolds, ""},
		{"x-ssl-client-cert", "", ownTLS, ""},
		{"X-Client-Cert", "urlencoded-pem", custom, "cert-a"},
		{"X-Client-Cert", "urlencoded-pem", sslOnly, ""},
		{"none", "", xfccOnly, ""},
		{"none", "", sslOnly, ""},
		{"none", "", ownTLS, ""},
		{"", "", xfccOnly, ""},
		{"", "", sslOnly, ""},
		{"", "", ownTLS, ""},
	} {
		for _, trusted := range []bool{true, false} {
			name := fmt.Sprintf("%s %s, %s, trusted=%v", tc.header, tc.format, tc.req.name, trusted)
			t.Run(name, func(t *testing.T) {
				var gotCN string
				var gotHandshake bool
				var left []string
				handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, tc.header, tc.format))(
					http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if cert := listener.ForwardedClientCert(r.Context()); cert != nil {
							gotCN = cert.Subject.CommonName
						}
						gotHandshake = listener.ClientCertFromHandshake(r.Context())
						for _, h := range []string{"X-Forwarded-Client-Cert", "X-SSL-Client-Cert", "X-Client-Cert"} {
							if len(r.Header.Values(h)) > 0 {
								left = append(left, h)
							}
						}
					}))
				req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
				req.RemoteAddr = "192.0.2.1:4000"
				if trusted {
					req.RemoteAddr = "10.0.0.5:4000"
				}
				for _, kv := range tc.req.headers {
					req.Header.Add(kv[0], kv[1])
				}
				if tc.req.tls {
					req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tlsCert}}
				}
				handler.ServeHTTP(httptest.NewRecorder(), req)

				want, wantHandshake := tc.want, false
				if !trusted {
					// No header is read from an untrusted peer; its own TLS
					// certificate is the client's, its key proven.
					want = ""
					if tc.req.tls {
						want, wantHandshake = "tls-cert", true
					}
				}
				if gotCN != want || gotHandshake != wantHandshake {
					t.Fatalf("expected certificate %q (handshake %v), got %q (handshake %v)", want, wantHandshake, gotCN, gotHandshake)
				}
				if len(left) > 0 {
					t.Fatalf("certificate headers left on the request: %v", left)
				}
			})
		}
	}
}

func TestCertForwardingMiddleware_HeaderWinsOverTLS(t *testing.T) {
	headerCertPEM, _ := generateTestCert(t, "header-cert")
	_, tlsCert := generateTestCert(t, "tls-cert")

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-SSL-Client-Cert", url.QueryEscape(headerCertPEM))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{tlsCert},
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert == nil {
		t.Fatal("expected cert, got nil")
	}
	if extractedCert.Subject.CommonName != "header-cert" {
		t.Fatalf("expected header cert (CN %q) to win over TLS cert, got CN %q", "header-cert", extractedCert.Subject.CommonName)
	}
}

func TestCertForwardingMiddleware_Handshake_UntrustedPeerHeadersStripped(t *testing.T) {
	_, tlsCert := generateTestCert(t, "untrusted-tls-client")

	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "10.0.0.0/8"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "192.168.1.1:12345" // Not in trusted range
	req.Header.Set("X-SSL-Client-Cert", "spoofed-value")
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{tlsCert},
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	// Headers should be stripped, but TLS cert should be used
	if extractedCert == nil {
		t.Fatal("expected cert from the handshake after header stripping, got nil")
	}
	if extractedCert.Subject.CommonName != "untrusted-tls-client" {
		t.Fatalf("expected CN %q, got %q", "untrusted-tls-client", extractedCert.Subject.CommonName)
	}
}

func TestCertForwardingMiddleware_NoCertAnywhere(t *testing.T) {
	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, "x-ssl-client-cert", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	// No headers, no TLS

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert != nil {
		t.Fatal("expected nil cert when no headers and no TLS, got one")
	}
}

func TestCertForwardingMiddleware_TLSWithEmptyPeerCerts(t *testing.T) {
	var extractedCert *x509.Certificate
	handler := trustedForwardingMiddleware(trustedProxies(t), certHeaders(t, "", ""))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedCert = listener.ForwardedClientCert(r.Context())
			w.WriteHeader(http.StatusOK)
		}),
	)

	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{}, // TLS but no client cert
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if extractedCert != nil {
		t.Fatal("expected nil cert when TLS has empty PeerCertificates")
	}
}

// certHeaders is a listener's trusted_proxy_client_cert_header and
// trusted_proxy_client_cert_format, which must be valid.
func certHeaders(t testing.TB, header, format string) listener.CertHeaders {
	t.Helper()
	c, err := listener.NewCertHeaders(header, format)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// trustedProxies is the listener's trusted_proxies, as entries configure it.
func trustedProxies(t testing.TB, entries ...string) listener.TrustedProxies {
	t.Helper()
	p, err := listener.NewTrustedProxies(entries)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// takeForwardedCert is the certificate a trusted proxy forwards in header, as
// a listener naming that header reads it.
func takeForwardedCert(t *testing.T, header, value string) *x509.Certificate {
	h := http.Header{}
	h.Set(header, value)
	return certHeaders(t, header, "").Take(h)
}

func TestParseXFCCHeader(t *testing.T) {
	certPEM, expectedCert := generateTestCert(t, "xfcc-parse-test")
	encodedPEM := url.QueryEscape(certPEM)
	correctHash := fmt.Sprintf("%x", sha256.Sum256(expectedCert.Raw))
	parse := func(value string) *x509.Certificate { return takeForwardedCert(t, "X-Forwarded-Client-Cert", value) }

	// Standard format with correct hash
	cert := parse("Hash=" + correctHash + ";Cert=" + encodedPEM + ";Subject=\"CN=test\"")
	if cert == nil {
		t.Fatal("expected cert from XFCC header with correct hash")
	}
	if cert.Subject.CommonName != expectedCert.Subject.CommonName {
		t.Fatalf("expected CN %q, got %q", expectedCert.Subject.CommonName, cert.Subject.CommonName)
	}

	// With quoted value and no hash (should pass — hash is optional)
	cert = parse("Cert=\"" + encodedPEM + "\"")
	if cert == nil {
		t.Fatal("expected cert from quoted XFCC header without hash")
	}

	// No Cert field
	cert = parse("Hash=abc;Subject=\"CN=test\"")
	if cert != nil {
		t.Fatal("expected nil cert when no Cert field in XFCC")
	}

	// Invalid cert data
	cert = parse("Cert=not-a-cert")
	if cert != nil {
		t.Fatal("expected nil cert for invalid data")
	}

	// Mismatched hash — cert should be rejected
	cert = parse("Hash=0000000000000000000000000000000000000000000000000000000000000000;Cert=" + encodedPEM)
	if cert != nil {
		t.Fatal("expected nil cert when hash does not match certificate")
	}

	// Invalid (non-hex) hash — cert should be rejected
	cert = parse("Hash=not-a-valid-hash;Cert=" + encodedPEM)
	if cert != nil {
		t.Fatal("expected nil cert when hash is not valid hex")
	}

	// A proxy appends its element to those the request came with: only the
	// last one, the nearest proxy's, is read.
	clientPEM, _ := generateTestCert(t, "client-written")
	earlier := `Cert="` + url.QueryEscape(clientPEM) + `"`
	last := `Cert="` + encodedPEM + `"`
	hash := "Hash=" + correctHash
	for _, tc := range []struct {
		name, value, wantCN string
	}{
		{"the last element's certificate", earlier + "," + hash + ";" + last, "xfcc-parse-test"},
		{"last element without Cert, starting with By", earlier + ",By=spiffe://proxy;" + hash + `;Subject="CN=proxy"`, ""},
		{"last element without Cert, starting with Hash", earlier + "," + hash + `;Subject="CN=proxy"`, ""},
		{"keys in any case", "hash=" + correctHash + ";cert=" + last[len("Cert="):], "xfcc-parse-test"},
		{"quoted , ; and = in a value", hash + ";" + last + `;Subject="CN=a,O=b;c"`, "xfcc-parse-test"},
		{"escaped quote in a quoted value", `Subject="CN=\"a,b\"";` + hash + ";" + last, "xfcc-parse-test"},
		{"a quote left open in an earlier element", earlier + `;Subject="CN=a,` + hash + ";" + last, ""},
		{"Cert twice in the element", hash + ";" + last + ";" + last, ""},
		{"Hash twice in the element", hash + ";" + hash + ";" + last, ""},
		{"a trailing comma", hash + ";" + last + ",", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			if cert := parse(tc.value); cert != nil {
				got = cert.Subject.CommonName
			}
			if got != tc.wantCN {
				t.Fatalf("expected certificate %q, got %q", tc.wantCN, got)
			}
		})
	}
}

func TestParseSSLClientCertHeader(t *testing.T) {
	certPEM, expectedCert := generateTestCert(t, "ssl-cert-test")
	parse := func(value string) *x509.Certificate { return takeForwardedCert(t, "X-SSL-Client-Cert", value) }

	cert := parse(url.QueryEscape(certPEM))
	if cert == nil {
		t.Fatal("expected cert from X-SSL-Client-Cert header")
	}
	if cert.Subject.CommonName != expectedCert.Subject.CommonName {
		t.Fatalf("expected CN %q, got %q", expectedCert.Subject.CommonName, cert.Subject.CommonName)
	}

	// Invalid URL encoding
	cert = parse("%zz-invalid")
	if cert != nil {
		t.Fatal("expected nil for invalid URL encoding")
	}

	// Valid URL encoding but not a cert
	cert = parse(url.QueryEscape("not a certificate"))
	if cert != nil {
		t.Fatal("expected nil for non-PEM data")
	}
}

// A client certificate reaches an auth method only through the listener: a
// proxy's header through listener.CertHeaders (the hop between nodes beside
// it), a connection's own certificate through trustedForwardingMiddleware,
// which knows whether the peer is a trusted proxy. This fails on a string
// naming a certificate header outside listener/cert_forwarding.go, and on a
// read of PeerCertificates outside listener/api/cert_forwarding.go. e2e/ is
// the client side, which writes those headers, and is skipped.
func TestCertificateHeadersAreReadOnlyByTheListener(t *testing.T) {
	headers := map[string]bool{"x-forwarded-client-cert": true, "x-ssl-client-cert": true}
	fset := token.NewFileSet()
	eachModuleGoFile(t, fset, func(rel string, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if n.Kind != token.STRING || rel == "listener/cert_forwarding.go" {
					return true
				}
				if s, err := strconv.Unquote(n.Value); err == nil && headers[strings.ToLower(s)] {
					t.Errorf("%s:%d names the certificate header %s: only listener.CertHeaders reads or writes it",
						rel, fset.Position(n.Pos()).Line, s)
				}
			case *ast.SelectorExpr:
				if n.Sel.Name == "PeerCertificates" && rel != "listener/api/cert_forwarding.go" {
					t.Errorf("%s:%d reads PeerCertificates: a client's certificate comes from listener.ForwardedClientCert",
						rel, fset.Position(n.Pos()).Line)
				}
			}
			return true
		})
	})
}

// A ReverseProxy in the server is built with Rewrite, never a Director:
// ReverseProxy removes the headers a client's Connection header names after a
// Director runs but before Rewrite runs, so a client could remove a header a
// Director sets, as it could the client certificate a standby forwards. This
// fails on a Director in a ReverseProxy literal, an assignment to a Director
// field, and NewSingleHostReverseProxy, which sets one.
func TestNoReverseProxyHasADirector(t *testing.T) {
	fset := token.NewFileSet()
	eachModuleGoFile(t, fset, func(rel string, file *ast.File) {
		httputil := ""
		for _, imp := range file.Imports {
			if imp.Path.Value == `"net/http/httputil"` {
				httputil = "httputil"
				if imp.Name != nil {
					httputil = imp.Name.Name
				}
			}
		}
		isHTTPUtil := func(e ast.Expr, name string) bool {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != name {
				return false
			}
			x, ok := sel.X.(*ast.Ident)
			return ok && httputil != "" && x.Name == httputil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			line := func() int { return fset.Position(n.Pos()).Line }
			switch n := n.(type) {
			case *ast.CompositeLit:
				if !isHTTPUtil(n.Type, "ReverseProxy") {
					return true
				}
				for _, elt := range n.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Director" {
							t.Errorf("%s:%d builds a ReverseProxy with a Director: use Rewrite", rel, line())
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Director" {
						t.Errorf("%s:%d sets a Director: build the ReverseProxy with Rewrite", rel, line())
					}
				}
			case *ast.CallExpr:
				if isHTTPUtil(n.Fun, "NewSingleHostReverseProxy") {
					t.Errorf("%s:%d calls NewSingleHostReverseProxy, which sets a Director: build the ReverseProxy with Rewrite",
						rel, line())
				}
			}
			return true
		})
	})
}

// A listener's trusted proxies cannot forward the certificate in a header the
// server reads for something else: that header would be removed from every
// request before its reader sees it. NewCertHeaders must refuse every header
// name the server code reads in Header.Get, Header.Values or Header[...], or
// declares as a token channel to ExtractTokensWithChannels, when the name is
// written as a string literal or a constant of the module. api/ and cmd/ are
// the client side and are skipped; so is listener/cert_forwarding.go, which
// reads the certificate headers themselves.
func TestCertHeaderRefusesHeadersWardenReads(t *testing.T) {
	type source struct {
		dir     string            // the package's directory, from the module root
		imports map[string]string // local name → directory, for the module's own packages
	}
	type constant struct {
		value ast.Expr
		in    source
	}
	type read struct {
		expr ast.Expr
		in   source
		at   string
	}
	modPath := certGuardModulePath(t)
	consts := map[string]map[string]constant{}
	var reads []read

	isHeader := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Header"
	}
	fset := token.NewFileSet()
	eachModuleGoFile(t, fset, func(rel string, file *ast.File) {
		in := source{dir: path.Dir(rel), imports: map[string]string{}}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(p, modPath+"/") {
				continue
			}
			local := path.Base(p)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			in.imports[local] = strings.TrimPrefix(p, modPath+"/")
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if consts[in.dir] == nil {
							consts[in.dir] = map[string]constant{}
						}
						consts[in.dir][name.Name] = constant{vs.Values[i], in}
					}
				}
			}
		}

		if strings.HasPrefix(rel, "api/") || strings.HasPrefix(rel, "cmd/") || rel == "listener/cert_forwarding.go" {
			return
		}
		add := func(e ast.Expr) {
			reads = append(reads, read{e, in, fmt.Sprintf("%s:%d", rel, fset.Position(e.Pos()).Line)})
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				fun, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch {
				case (fun.Sel.Name == "Get" || fun.Sel.Name == "Values") && isHeader(fun.X) && len(n.Args) == 1:
					add(n.Args[0])
				case fun.Sel.Name == "ExtractTokensWithChannels" && len(n.Args) > 2:
					for _, arg := range n.Args[2:] {
						add(arg)
					}
				}
			case *ast.IndexExpr:
				if isHeader(n.X) {
					add(n.Index)
				}
			}
			return true
		})
	})

	var resolve func(e ast.Expr, in source, depth int) (string, bool)
	resolve = func(e ast.Expr, in source, depth int) (string, bool) {
		if depth > 8 {
			return "", false
		}
		switch e := e.(type) {
		case *ast.BasicLit:
			if e.Kind == token.STRING {
				s, err := strconv.Unquote(e.Value)
				return s, err == nil
			}
		case *ast.Ident:
			if c, ok := consts[in.dir][e.Name]; ok {
				return resolve(c.value, c.in, depth+1)
			}
		case *ast.SelectorExpr:
			if pkg, ok := e.X.(*ast.Ident); ok {
				if c, ok := consts[in.imports[pkg.Name]][e.Sel.Name]; ok {
					return resolve(c.value, c.in, depth+1)
				}
			}
		}
		return "", false
	}

	seen := map[string]bool{}
	for _, r := range reads {
		name, ok := resolve(r.expr, r.in, 0)
		if !ok || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		if _, err := listener.NewCertHeaders(name, listener.CertFormatXFCC); err == nil {
			t.Errorf("%s reads the header %s, which trusted_proxy_client_cert_header accepts: add it to otherHeaders in listener/cert_forwarding.go",
				r.at, name)
		}
	}
	// The module reads a few dozen header names; far fewer means the walk is
	// broken, not that they went away.
	if len(seen) < 20 {
		t.Fatalf("found only %d header names read: %v", len(seen), seen)
	}
}

// eachModuleGoFile parses every non-test Go file of the module outside e2e/,
// the client side of the end-to-end tests, and calls fn with its path from
// the module root, slash-separated.
func eachModuleGoFile(t *testing.T, fset *token.FileSet, fn func(rel string, file *ast.File)) {
	t.Helper()
	root := certGuardModuleRoot(t)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata", "site":
				return filepath.SkipDir
			}
			if rel == "e2e" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, p, nil, 0)
		if perr != nil {
			return nil // the compiler reports it
		}
		fn(rel, file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// certGuardModulePath is the module path go.mod declares.
func certGuardModulePath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(certGuardModuleRoot(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(p)
		}
	}
	t.Fatal("no module line in go.mod")
	return ""
}

// certGuardModuleRoot is the directory of the go.mod above this package.
func certGuardModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the package directory")
		}
		dir = parent
	}
}

// Only a certificate taken from the handshake of a connection whose peer is
// not a trusted proxy is recorded as one: a trusted proxy's header never is,
// and its connection's own certificate, the proxy's, is not taken at all.
// Nobody outside the cluster can claim otherwise, so the internal marker is
// removed from every request, whoever sent it.
func TestCertForwardingMiddleware_HandshakeProvenance(t *testing.T) {
	headerPEM, _ := generateTestCert(t, "header-cert")
	_, tlsCert := generateTestCert(t, "tls-cert")
	encodedHeader := url.QueryEscape(headerPEM)

	const trustedPeer, untrustedPeer = "127.0.0.1:12345", "192.0.2.1:12345"
	tests := []struct {
		name          string
		peer          string
		header        string
		tls           bool
		wantCN        string
		wantHandshake bool
	}{
		{name: "direct mTLS", peer: untrustedPeer, tls: true, wantCN: "tls-cert", wantHandshake: true},
		// A trusted peer's own TLS certificate is the proxy's: it is not
		// taken as the client's.
		{name: "TLS from a trusted peer", peer: trustedPeer, tls: true},
		{name: "trusted proxy's header", peer: trustedPeer, header: encodedHeader, wantCN: "header-cert"},
		{name: "trusted proxy's header over its own TLS", peer: trustedPeer, header: encodedHeader, tls: true, wantCN: "header-cert"},
		{name: "unusable header over TLS", peer: trustedPeer, header: "not-a-cert", tls: true},
		{name: "untrusted peer's header", peer: untrustedPeer, header: encodedHeader},
		{name: "untrusted peer's header over TLS", peer: untrustedPeer, header: encodedHeader, tls: true, wantCN: "tls-cert", wantHandshake: true},
		{name: "no certificate", peer: untrustedPeer},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotCN, gotMarker string
			var gotHandshake bool
			handler := trustedForwardingMiddleware(trustedProxies(t, "127.0.0.1/32"), certHeaders(t, "x-ssl-client-cert", ""))(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if cert := listener.ForwardedClientCert(r.Context()); cert != nil {
						gotCN = cert.Subject.CommonName
					}
					gotHandshake = listener.ClientCertFromHandshake(r.Context())
					gotMarker = r.Header.Get(listener.ForwardedCertHandshakeHeader)
				}),
			)

			req := httptest.NewRequest("GET", "/test", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set(listener.ForwardedCertHandshakeHeader, listener.ForwardedCertHandshakeTrue)
			if tc.header != "" {
				req.Header.Set("X-SSL-Client-Cert", tc.header)
			}
			if tc.tls {
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tlsCert}}
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			if gotCN != tc.wantCN {
				t.Fatalf("expected CN %q, got %q", tc.wantCN, gotCN)
			}
			if gotHandshake != tc.wantHandshake {
				t.Fatalf("expected handshake %v, got %v", tc.wantHandshake, gotHandshake)
			}
			if gotMarker != "" {
				t.Fatalf("expected the internal marker removed, got %q", gotMarker)
			}
		})
	}
}

// The middleware is on every request's path: its cost for an untrusted peer,
// a trusted one forwarding no certificate, and a trusted one forwarding a
// certificate in the header the listener names, for each format.
func BenchmarkTrustedForwardingMiddleware(b *testing.B) {
	certPEM, _ := generateTestCert(b, "bench-client")
	encodedPEM := url.QueryEscape(certPEM)

	for _, bc := range []struct {
		name, named, peer, header, value string
	}{
		{"untrusted peer", "x-ssl-client-cert", "192.0.2.1:4000", "X-SSL-Client-Cert", encodedPEM},
		{"trusted, no certificate", "x-ssl-client-cert", "10.0.0.5:4000", "", ""},
		{"trusted, X-SSL-Client-Cert", "x-ssl-client-cert", "10.0.0.5:4000", "X-SSL-Client-Cert", encodedPEM},
		{"trusted, X-Forwarded-Client-Cert", "x-forwarded-client-cert", "10.0.0.5:4000", "X-Forwarded-Client-Cert", "Cert=" + encodedPEM},
	} {
		b.Run(bc.name, func(b *testing.B) {
			handler := trustedForwardingMiddleware(trustedProxies(b, "10.0.0.0/8"), certHeaders(b, bc.named, ""))(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
			req.Header.Set("X-Forwarded-For", "203.0.113.7")
			key, value := http.CanonicalHeaderKey(bc.header), []string{bc.value}
			w := httptest.NewRecorder()
			b.ReportAllocs()
			for b.Loop() {
				// The middleware removes the header and rewrites the
				// address: both are put back without allocating.
				if bc.header != "" {
					req.Header[key] = value
				}
				req.RemoteAddr = bc.peer
				handler.ServeHTTP(w, req)
			}
		})
	}
}
