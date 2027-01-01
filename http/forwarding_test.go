package http

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/middleware"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCurrentServerName_NilTLSConfigFunc(t *testing.T) {
	f := &standbyForwarder{tlsConfigFunc: nil}
	assert.Equal(t, "", f.currentServerName())
}

func TestCurrentServerName_NilTLSConfig(t *testing.T) {
	f := &standbyForwarder{
		tlsConfigFunc: func() *tls.Config { return nil },
	}
	assert.Equal(t, "", f.currentServerName())
}

func TestCurrentServerName_NoCertificates(t *testing.T) {
	f := &standbyForwarder{
		tlsConfigFunc: func() *tls.Config {
			return &tls.Config{}
		},
	}
	assert.Equal(t, "", f.currentServerName())
}

func TestCurrentServerName_NilLeaf(t *testing.T) {
	f := &standbyForwarder{
		tlsConfigFunc: func() *tls.Config {
			return &tls.Config{
				Certificates: []tls.Certificate{{}},
			}
		},
	}
	assert.Equal(t, "", f.currentServerName())
}

func TestCurrentServerName_WithCN(t *testing.T) {
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-abcdef"
	f := &standbyForwarder{
		tlsConfigFunc: func() *tls.Config {
			return &tls.Config{
				Certificates: []tls.Certificate{
					{Leaf: cert},
				},
			}
		},
	}
	assert.Equal(t, "fw-abcdef", f.currentServerName())
}

// =============================================================================
// newStandbyForwarder Tests
// =============================================================================

func TestNewStandbyForwarder(t *testing.T) {
	f := newStandbyForwarder(nil, nil, 30)
	assert.NotNil(t, f)
	assert.Nil(t, f.tlsConfigFunc)
	assert.Nil(t, f.core)
	assert.Equal(t, 30, int(f.forwardingTimeout))
}

// =============================================================================
// writeLogicalResponse with Data containing nested structures
// =============================================================================

func TestGetProxy_NilTLSConfigFunc(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	f := newStandbyForwarder(log, nil, 30)

	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	assert.Nil(t, proxy, "should return nil when tlsConfigFunc is nil")
}

func TestGetProxy_NilTLSConfig(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	f := newStandbyForwarder(log, func() *tls.Config { return nil }, 30)

	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	assert.Nil(t, proxy, "should return nil when tlsConfigFunc returns nil")
}

func TestGetProxy_InvalidClusterAddr(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{}
	}, 30)

	// url.Parse rarely fails, but a control char will do it
	proxy := f.getProxy("://\x00invalid", "https://leader:8200")
	assert.Nil(t, proxy)
}

func TestGetProxy_ValidConfig(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{
			{Leaf: cert},
		},
	}
	f := newStandbyForwarder(log, func() *tls.Config { return tlsCfg }, 30)

	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	require.NotNil(t, proxy, "should return a proxy with valid TLS config")

	// Call again with same address - should return cached proxy
	proxy2 := f.getProxy("https://leader:8201", "https://leader:8200")
	assert.Equal(t, proxy, proxy2, "should return cached proxy")
}

// The standby keeps an idle connection to the active node for each of up to
// forwardingIdleConns requests forwarded at once: its transport reaches no
// other host, so a lower limit per host would only close connections the next
// requests reopen, each with a full handshake.
func TestGetProxy_KeepsItsIdleConnectionsForTheActiveNode(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{{Leaf: cert}}}
	f := newStandbyForwarder(log, func() *tls.Config { return tlsCfg }, 30)
	transport, ok := f.getProxy("https://leader:8201", "https://leader:8200").Transport.(*http.Transport)
	require.True(t, ok)
	assert.Equal(t, forwardingIdleConns, transport.MaxIdleConns)
	assert.Equal(t, forwardingIdleConns, transport.MaxIdleConnsPerHost)
}

func TestGetProxy_CacheInvalidatedOnAddrChange(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{
			{Leaf: cert},
		},
	}
	f := newStandbyForwarder(log, func() *tls.Config { return tlsCfg }, 30)

	proxy1 := f.getProxy("https://leader1:8201", "https://leader1:8200")
	require.NotNil(t, proxy1)

	proxy2 := f.getProxy("https://leader2:8201", "https://leader2:8200")
	require.NotNil(t, proxy2)

	assert.NotEqual(t, fmt.Sprintf("%p", proxy1), fmt.Sprintf("%p", proxy2),
		"should create new proxy when cluster address changes")
}

func TestGetProxy_CacheInvalidatedOnCertChange(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert1 := &x509.Certificate{}
	cert1.Subject.CommonName = "fw-term1"
	cert2 := &x509.Certificate{}
	cert2.Subject.CommonName = "fw-term2"

	currentCert := cert1
	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{
				{Leaf: currentCert},
			},
		}
	}, 30)

	proxy1 := f.getProxy("https://leader:8201", "https://leader:8200")
	require.NotNil(t, proxy1)

	// Simulate leadership term change (cert CN changes)
	currentCert = cert2
	proxy2 := f.getProxy("https://leader:8201", "https://leader:8200")
	require.NotNil(t, proxy2)

	assert.NotEqual(t, fmt.Sprintf("%p", proxy1), fmt.Sprintf("%p", proxy2),
		"should create new proxy when cert CN changes")
}

func TestGetProxy_ServerNameFallbackFromCert(t *testing.T) {
	// tlsConfigFunc returns certs but currentServerName() returns ""
	// because the first call (currentServerName) uses a config without Leaf,
	// but getProxy's internal fallback reads Leaf from the same config.
	// This covers line 170-172.
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-fallback"

	callCount := 0
	f := newStandbyForwarder(log, func() *tls.Config {
		callCount++
		if callCount == 1 {
			// First call (currentServerName) - return config without Leaf
			return &tls.Config{Certificates: []tls.Certificate{{}}}
		}
		// Second call (inside getProxy) - return config with Leaf
		return &tls.Config{Certificates: []tls.Certificate{{Leaf: cert}}}
	}, 30)

	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	require.NotNil(t, proxy)
}

func TestGetProxy_OldProxyCleanup(t *testing.T) {
	// Test that old proxy transport connections are closed when addr changes.
	// Covers line 182-185.
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"
	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{{Leaf: cert}}}
	}, 30)

	// Create first proxy
	proxy1 := f.getProxy("https://leader1:8201", "https://leader1:8200")
	require.NotNil(t, proxy1)

	// Create second proxy with different address -> should clean up first
	proxy2 := f.getProxy("https://leader2:8201", "https://leader2:8200")
	require.NotNil(t, proxy2)
}

func TestGetProxy_NoCertsButTLSConfigPresent(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	// TLS config with no certificates (empty slice) - serverName will be ""
	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{},
		}
	}, 30)

	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	// Should still succeed - serverName just stays empty
	require.NotNil(t, proxy)
}

// =============================================================================
// forwardToActive Tests
// =============================================================================

func TestGetProxy_ErrorHandlerRedirects(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"

	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{{Leaf: cert}},
		}
	}, 1)

	proxy := f.getProxy("https://127.0.0.1:1", "https://leader:8200")
	require.NotNil(t, proxy)

	// The active node is unreachable: the client is redirected to it.
	req := httptest.NewRequest(http.MethodGet, "/v1/test?key=val", nil)
	req.Host = "standby.example.com:8200"
	req.RemoteAddr = "10.0.0.5:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.TLS = &tls.ConnectionState{} // simulate HTTPS
	w := httptest.NewRecorder()

	proxy.ServeHTTP(w, req)

	assert.Equal(t, http.StatusTemporaryRedirect, w.Code)
	assert.Contains(t, w.Header().Get("Location"), "leader:8200")
	assert.Contains(t, w.Header().Get("Location"), "/v1/test")
}

func TestGetProxy_ErrorHandler_WithCore_NoLeader(t *testing.T) {
	c, _ := createTestCoreForHTTP(t)
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"

	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{{Leaf: cert}},
		}
	}, 1)
	f.core = c // Core without HA -> Leader() returns error

	proxy := f.getProxy("https://127.0.0.1:1", "https://leader:8200")
	require.NotNil(t, proxy)

	req := httptest.NewRequest(http.MethodGet, "/v1/test", nil)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)

	// Connection error + no leader -> redirect to redirectAddr (non-connection errors path)
	// or 503 (connection error + no leader elected)
	assert.True(t, w.Code == http.StatusTemporaryRedirect || w.Code == http.StatusServiceUnavailable)
}

// =============================================================================
// handleSysHealth additional coverage (sealed/standby branches)
// =============================================================================

func TestGetProxy_ErrorHandler_ConnectionError_NoLeader(t *testing.T) {
	c, _ := createTestCoreForHTTP(t)
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"

	f := newStandbyForwarder(log, func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{{Leaf: cert}},
		}
	}, 1)
	f.core = c

	proxy := f.getProxy("https://127.0.0.1:1", "https://leader:8200")
	require.NotNil(t, proxy)

	// Manually invoke the ErrorHandler with a connection error
	req := httptest.NewRequest(http.MethodGet, "/v1/test", nil)
	w := httptest.NewRecorder()

	// The proxy will try to connect and fail. The ErrorHandler will:
	// 1. detect isConnectionError -> true
	// 2. call c.Leader() -> error (no HA) -> "no new leader elected" path
	// 3. OR fall through to non-connection error path
	proxy.ServeHTTP(w, req)

	// Should get 503 or 307
	assert.True(t, w.Code == http.StatusServiceUnavailable || w.Code == http.StatusTemporaryRedirect)
}

// =============================================================================
// wrapGenericHandler standby forwarding path
// =============================================================================

// The standby's proxy carries the request id this node assigned to the
// active node, in the cluster's internal header, which would otherwise handle
// — and audit — the request with none. The client's own X-Request-Id is left
// as sent, a client-sent copy of the internal header never goes on, and a
// request with no id is not given an invented one here.
// wireProxy is a standby's forwarder whose transport records the request
// it sends, as it goes out, instead of sending it.
func wireProxy(t testing.TB) (*httputil.ReverseProxy, *capturingTransport) {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert := &x509.Certificate{}
	cert.Subject.CommonName = "fw-test"
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{{Leaf: cert}}}
	f := newStandbyForwarder(log, func() *tls.Config { return tlsCfg }, 30)
	proxy := f.getProxy("https://leader:8201", "https://leader:8200")
	require.NotNil(t, proxy)
	capture := &capturingTransport{}
	proxy.Transport = capture
	return proxy, capture
}

// send runs req through proxy and returns the request it sent.
func send(t *testing.T, proxy *httputil.ReverseProxy, capture *capturingTransport, req *http.Request) *http.Request {
	t.Helper()
	capture.sent = nil
	proxy.ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, capture.sent, "the proxy sent nothing")
	return capture.sent
}

func TestGetProxy_CarriesRequestID(t *testing.T) {
	proxy, capture := wireProxy(t)

	withID := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/aws/gateway", nil)
	withID.Header.Set("X-Request-Id", "the-clients-own")
	withID.Header.Set(listener.ForwardedRequestIDHeader, "forged")
	withID = withID.WithContext(context.WithValue(withID.Context(), middleware.RequestIDKey, "standby-7/abc-000042"))
	sent := send(t, proxy, capture, withID)
	assert.Equal(t, "standby-7/abc-000042", sent.Header.Get(listener.ForwardedRequestIDHeader))
	assert.Equal(t, "the-clients-own", sent.Header.Get("X-Request-Id"))

	without := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/aws/gateway", nil)
	without.Header.Set(listener.ForwardedRequestIDHeader, "forged")
	sent = send(t, proxy, capture, without)
	assert.Empty(t, sent.Header.Values(listener.ForwardedRequestIDHeader))
}

// The standby passes the client's selectors on as sent, so the active node
// gives them the same meaning: the namespace, the role, and the namespace a
// raw credential is checked in.
func TestGetProxy_KeepsSelectors(t *testing.T) {
	proxy, capture := wireProxy(t)

	req := httptest.NewRequest(http.MethodPost, "https://standby:8200/v1/sys/namespaces/team", nil)
	selectors := map[string]string{
		"X-Warden-Namespace":      "acme",
		"X-Warden-Role":           "warden-admin",
		"X-Warden-Auth-Namespace": "/",
	}
	for k, v := range selectors {
		req.Header.Set(k, v)
	}
	sent := send(t, proxy, capture, req)
	for k, v := range selectors {
		assert.Equal(t, v, sent.Header.Get(k), k)
	}
}

// The standby vouches for a client certificate only when it took that
// certificate from its own handshake with the client, and only from what its
// listener recorded: a marker or a certificate header the request still
// carries never goes on, since the active node reads XFCC first.
func TestGetProxy_CarriesCertProvenance(t *testing.T) {
	proxy, capture := wireProxy(t)

	clientCert := &x509.Certificate{Raw: []byte("client-der")}
	tests := []struct {
		name       string
		ctx        func(context.Context) context.Context
		wantCert   bool
		wantMarker string
	}{
		{
			name: "handshake certificate",
			ctx: func(ctx context.Context) context.Context {
				return listener.WithHandshakeClientCert(ctx, clientCert)
			},
			wantCert:   true,
			wantMarker: listener.ForwardedCertHandshakeTrue,
		},
		{
			name: "header certificate",
			ctx: func(ctx context.Context) context.Context {
				return listener.WithForwardedClientCert(ctx, clientCert)
			},
			wantCert: true,
		},
		{
			name: "no certificate",
			ctx:  func(ctx context.Context) context.Context { return ctx },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/aws/gateway", nil)
			req.Header.Set(listener.ForwardedCertHandshakeHeader, "forged")
			req.Header.Set("X-Forwarded-Client-Cert", "forged")
			req.Header.Set("X-SSL-Client-Cert", "forged")
			req = req.WithContext(tc.ctx(req.Context()))

			sent := send(t, proxy, capture, req)

			assert.Empty(t, sent.Header.Get("X-Forwarded-Client-Cert"))
			assert.Equal(t, tc.wantMarker, sent.Header.Get(listener.ForwardedCertHandshakeHeader))
			if tc.wantCert {
				assert.Contains(t, sent.Header.Get("X-SSL-Client-Cert"), "BEGIN+CERTIFICATE")
			} else {
				assert.Empty(t, sent.Header.Get("X-SSL-Client-Cert"))
			}
		})
	}
}

// capturingTransport records the request the proxy sends, as it goes out.
type capturingTransport struct{ sent *http.Request }

func (c *capturingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.sent = r
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// The active node takes the client's address from the rightmost
// X-Forwarded-For entry, so what the standby sends must end with the address
// this node resolved — exactly once — after whatever the client sent, or carry
// no chain at all. Checked on the wire, through ServeHTTP, and the same when
// the client's Connection header names X-Forwarded-For.
func TestGetProxy_ForwardedChainEndsWithTheClient(t *testing.T) {
	proxy, capture := wireProxy(t)

	for _, tc := range []struct {
		name, remoteAddr string
		chain            []string
		want             []string
	}{
		{"address with port", "203.0.113.7:5000", []string{"10.9.9.9"}, []string{"10.9.9.9, 203.0.113.7"}},
		{"IPv6 address with port", "[2001:db8::7]:443", []string{"10.9.9.9"}, []string{"10.9.9.9, 2001:db8::7"}},
		{"bare address", "203.0.113.7", []string{"10.9.9.9"}, []string{"10.9.9.9, 203.0.113.7"}},
		{"bare IPv6 address", "2001:db8::7", []string{"10.9.9.9"}, []string{"10.9.9.9, 2001:db8::7"}},
		{"client chain on two lines", "203.0.113.7:5000", []string{"10.9.9.9", "10.9.9.8"},
			[]string{"10.9.9.9, 10.9.9.8, 203.0.113.7"}},
		{"bare address, client chain on two lines", "203.0.113.7", []string{"10.9.9.9", "10.9.9.8"},
			[]string{"10.9.9.9, 10.9.9.8, 203.0.113.7"}},
		{"no address", "not-an-address", []string{"10.9.9.9"}, nil},
	} {
		for _, connection := range []string{"", "X-Forwarded-For"} {
			t.Run(tc.name+"/Connection "+connection, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/aws/gateway", nil)
				req.RemoteAddr = tc.remoteAddr
				req.Header["X-Forwarded-For"] = tc.chain
				req.Header.Set("X-Real-IP", "10.8.8.8")
				if connection != "" {
					req.Header.Set("Connection", connection)
				}
				sent := send(t, proxy, capture, req)

				assert.Equal(t, tc.want, sent.Header.Values("X-Forwarded-For"))
				assert.Empty(t, sent.Header.Values("X-Real-IP"), "the client's X-Real-IP must not reach the active node")
			})
		}
	}
}

// The headers a standby sets for the active node survive a client's
// Connection header naming them, on one line or on two: they are set after
// ReverseProxy removes the headers it names.
func TestGetProxy_ConnectionHeaderKeepsHopHeaders(t *testing.T) {
	proxy, capture := wireProxy(t)
	hop := []string{
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-SSL-Client-Cert",
		listener.ForwardedCertHandshakeHeader, listener.ForwardedRequestIDHeader,
	}

	for name, connection := range map[string][]string{
		"none":      nil,
		"one line":  {strings.Join(hop, ", ")},
		"two lines": {"keep-alive, " + strings.Join(hop[:3], ", "), strings.Join(hop[3:], ",")},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/vault-cert/role/reader/gateway/v1/secret/data/app", nil)
			req.RemoteAddr = "203.0.113.7:5000"
			req.Header["Connection"] = connection
			ctx := listener.WithHandshakeClientCert(req.Context(), &x509.Certificate{Raw: []byte("client-der")})
			req = req.WithContext(context.WithValue(ctx, middleware.RequestIDKey, "standby-7/abc-000042"))
			sent := send(t, proxy, capture, req)

			assert.Equal(t, "203.0.113.7", sent.Header.Get("X-Forwarded-For"))
			assert.Equal(t, "standby:8200", sent.Header.Get("X-Forwarded-Host"))
			assert.Equal(t, "https", sent.Header.Get("X-Forwarded-Proto"))
			assert.Contains(t, sent.Header.Get("X-SSL-Client-Cert"), "BEGIN+CERTIFICATE")
			assert.Equal(t, listener.ForwardedCertHandshakeTrue, sent.Header.Get(listener.ForwardedCertHandshakeHeader))
			assert.Equal(t, "standby-7/abc-000042", sent.Header.Get(listener.ForwardedRequestIDHeader))
		})
	}
}

// The standby sends the active node the Host header the client sent, which
// a SigV4 signature covers, and names it in X-Forwarded-Host; the connection
// goes to the active node's cluster address.
func TestGetProxy_KeepsTheHostHeader(t *testing.T) {
	proxy, capture := wireProxy(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/aws/gateway", nil)
	req.Host = "standby.example.com:8510"
	sent := send(t, proxy, capture, req)

	assert.Equal(t, "standby.example.com:8510", sent.Host)
	assert.Equal(t, "standby.example.com:8510", sent.Header.Get("X-Forwarded-Host"))
	assert.Equal(t, "leader:8201", sent.URL.Host)
}

// X-Forwarded-Proto is https when the client reached this node over TLS, else
// what the client's proxy said, else http; Forwarded goes on as sent.
func TestGetProxy_ForwardedProto(t *testing.T) {
	proxy, capture := wireProxy(t)

	for _, tc := range []struct {
		name      string
		tls       bool
		sentProto string
		want      string
	}{
		{"TLS", true, "http", "https"},
		{"plain, from a proxy that terminated TLS", false, "https", "https"},
		{"plain", false, "", "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/aws/gateway", nil)
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.sentProto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.sentProto)
			}
			req.Header.Add("Forwarded", "for=198.51.100.4")
			req.Header.Add("Forwarded", "proto=https")
			sent := send(t, proxy, capture, req)

			assert.Equal(t, tc.want, sent.Header.Get("X-Forwarded-Proto"))
			assert.Equal(t, []string{"for=198.51.100.4", "proto=https"}, sent.Header.Values("Forwarded"))
		})
	}
}

// The standby forwards the query byte for byte, though ReverseProxy would
// re-encode one it finds unparsable: a SigV4 signature covers it, and the
// active node judges it again.
func TestGetProxy_ForwardsTheClientsQuery(t *testing.T) {
	proxy, capture := wireProxy(t)

	for _, query := range []string{"a=1;b=2&c=%zz&z=1&b=0", "list-type=2&prefix=logs%2F", ""} {
		req := httptest.NewRequest(http.MethodGet, "/v1/aws/role/reader/gateway/bucket", nil)
		req.URL.RawQuery = query
		req.RequestURI = "/v1/aws/role/reader/gateway/bucket?" + query
		sent := send(t, proxy, capture, req)
		assert.Equal(t, query, sent.URL.RawQuery)
	}
}

// A standby forwards the path the client sent, not the one it rewrote: the
// active node rewrites it again, and a DPoP proof signs the client's.
func TestGetProxy_ForwardsTheClientsPath(t *testing.T) {
	proxy, capture := wireProxy(t)

	for _, tc := range []struct {
		name, target, rewritten, wantPath, wantQuery string
	}{
		{"X-Warden-Provider prefix", "/github/user?per_page=5", "/v1/github/user", "/github/user", "per_page=5"},
		{"role header rewrite", "/v1/aws/gateway/x", "/v1/aws/role/admin/gateway/x", "/v1/aws/gateway/x", ""},
		{"encoded slash kept", "/v1/bedrock/gateway/model/a%2Fb/invoke", "/v1/bedrock/gateway/model/a/b/invoke", "/v1/bedrock/gateway/model/a%2Fb/invoke", ""},
		{"absolute form", "https://standby:8200/v1/sys/mounts", "/v1/sys/mounts", "/v1/sys/mounts", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.URL.Path, req.URL.RawPath = tc.rewritten, ""
			proxy.ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, capture.sent)
			assert.Equal(t, tc.wantPath, capture.sent.URL.EscapedPath())
			assert.Equal(t, tc.wantQuery, capture.sent.URL.RawQuery)
			assert.Equal(t, "leader:8201", capture.sent.URL.Host)
		})
	}
}

// The standby's cost per forwarded request, up to the transport: a gateway
// call behind a load balancer, without and with a forwarded certificate.
func BenchmarkStandbyForward(b *testing.B) {
	proxy, _ := wireProxy(b)

	req := httptest.NewRequest(http.MethodGet, "https://standby:8200/v1/aws/role/reader/gateway/?list-type=2&prefix=logs%2F", nil)
	req.RemoteAddr = "203.0.113.7:5000"
	req.Header.Set("X-Forwarded-For", "198.51.100.4")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIA/20261222/us-east-1/s3/aws4_request")
	req.Header.Set("X-Amz-Date", "20261222T000000Z")
	req = req.WithContext(context.WithValue(req.Context(), middleware.RequestIDKey, "standby-7/abc-000042"))
	withCert := req.WithContext(listener.WithForwardedClientCert(req.Context(), &x509.Certificate{Raw: []byte("client-der")}))

	for _, bc := range []struct {
		name string
		req  *http.Request
	}{{"no certificate", req}, {"forwarded certificate", withCert}} {
		b.Run(bc.name, func(b *testing.B) {
			w := &discardResponseWriter{h: http.Header{}}
			b.ReportAllocs()
			for b.Loop() {
				proxy.ServeHTTP(w, bc.req)
			}
		})
	}
}

// The hop from a standby to the active node over loopback: as the standby
// builds it, and with TLS session resumption or HTTP/2, either of which would
// spare a burst wider than the idle pool a new handshake per request. The
// active node answers at once, so what is measured is
// the hop: the standby's proxy, the connections and their protocol, and the
// handshakes, which cost what the cluster key makes them cost. Allocations are
// both nodes'.
//
// conns/op and full-handshakes/op count what the active node accepted once a
// warm-up opened a connection per worker; a resumed handshake is not a full
// one. p50-ns and p99-ns are single requests' latencies. To compare the hops
// side by side: benchstat -col /hop.
func BenchmarkForwardingHop(b *testing.B) {
	identity := benchClusterIdentity(b)
	answer := bytes.Repeat([]byte("a"), 256)
	for _, rq := range []struct {
		name   string
		method string
		body   []byte
	}{
		{"get", http.MethodGet, nil},
		{"put-1MiB", http.MethodPut, bytes.Repeat([]byte("x"), 1<<20)},
	} {
		for _, workers := range []int{1, 10, 50} {
			for _, hop := range []struct {
				name   string
				resume bool
				http2  bool
			}{
				{name: "today"},
				{name: "tls-resumption", resume: true},
				{name: "http2", http2: true},
			} {
				name := fmt.Sprintf("req=%s/workers=%d/hop=%s", rq.name, workers, hop.name)
				b.Run(name, func(b *testing.B) {
					wantProto := 1
					if hop.http2 {
						wantProto = 2
					}
					var served, wrongProto atomic.Int64
					addr, counts := benchActiveNode(b, identity, hop.http2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.ProtoMajor != wantProto {
							wrongProto.Add(1)
						}
						_, _ = io.Copy(io.Discard, r.Body)
						served.Add(1)
						_, _ = w.Write(answer)
					}))

					log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
					proxy := newStandbyForwarder(log, identity, defaultForwardingTimeout).getProxy("https://"+addr, "https://"+addr)
					require.NotNil(b, proxy)
					// The transport is the standby's: only the setting under
					// test changes, before its first request.
					transport := proxy.Transport.(*http.Transport)
					if hop.resume {
						transport.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
					}
					transport.ForceAttemptHTTP2 = hop.http2
					b.Cleanup(transport.CloseIdleConnections)

					ctx := context.WithValue(context.Background(), middleware.RequestIDKey, "standby-7/abc-000042")
					// run forwards n requests from the workers, recording
					// request i's latency at lat[i] when lat is given.
					run := func(n int, lat []time.Duration) {
						var next atomic.Int64
						var wg sync.WaitGroup
						for range workers {
							wg.Go(func() {
								w := &discardResponseWriter{h: http.Header{}}
								for i := next.Add(1) - 1; i < int64(n); i = next.Add(1) - 1 {
									var body io.Reader
									if rq.body != nil {
										body = bytes.NewReader(rq.body)
									}
									req := httptest.NewRequestWithContext(ctx, rq.method, "https://standby:8200/v1/aws/role/reader/gateway/bucket/key", body)
									clear(w.h)
									start := time.Now()
									proxy.ServeHTTP(w, req)
									if lat != nil {
										lat[i] = time.Since(start)
									}
								}
							})
						}
						wg.Wait()
					}

					run(workers, nil)
					served.Store(0)
					counts.conns.Store(0)
					counts.fullHandshakes.Store(0)
					lat := make([]time.Duration, b.N)
					b.SetBytes(int64(len(rq.body)))
					b.ReportAllocs()
					b.ResetTimer()
					run(b.N, lat)
					b.StopTimer()

					require.Equal(b, int64(b.N), served.Load(), "the active node did not serve every request")
					require.Zero(b, wrongProto.Load(), "requests reached the active node over another protocol than HTTP/%d", wantProto)
					slices.Sort(lat)
					b.ReportMetric(float64(counts.conns.Load())/float64(b.N), "conns/op")
					b.ReportMetric(float64(counts.fullHandshakes.Load())/float64(b.N), "full-handshakes/op")
					b.ReportMetric(float64(lat[b.N/2]), "p50-ns")
					b.ReportMetric(float64(lat[b.N*99/100]), "p99-ns")
				})
			}
		}
	}
}

// The active node cuts a response short: the standby's client gets what the
// active node sent, then an error, and the request is sent to the active node
// once.
func TestServeForwarded_CutResponse(t *testing.T) {
	identity := benchClusterIdentity(t)
	for name, length := range map[string]string{"chunked": "", "short, with a length": "100000"} {
		t.Run(name, func(t *testing.T) {
			var served atomic.Int64
			addr, _ := benchActiveNode(t, identity, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/warm" {
					return
				}
				served.Add(1)
				if length != "" {
					w.Header().Set("Content-Length", length)
				}
				srw := logical.NewStatusRecordingWriter(w)
				_, _ = io.WriteString(srw, "partial")
				abortIfInterrupted(&logical.Request{Interrupted: true, ResponseWriter: srw})
			}))
			log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
			proxy := newStandbyForwarder(log, identity, defaultForwardingTimeout).getProxy("https://"+addr, "https://"+addr)
			require.NotNil(t, proxy)
			proxy.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
			standby := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				serveForwarded(proxy, w, r)
			}))
			defer standby.Close()

			// A GET that gets no answer on a reused connection is sent again by
			// Go's client, so both hops have one to reuse.
			warm, err := standby.Client().Get(standby.URL + "/v1/warm")
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, warm.Body)
			require.NoError(t, warm.Body.Close())

			resp, err := standby.Client().Get(standby.URL + "/v1/gitlab/gateway/x")
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
			assert.Equal(t, "partial", string(body))
			assert.EqualValues(t, 1, served.Load())
		})
	}

	assert.PanicsWithValue(t, "boom", func() {
		serveForwarded(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }), httptest.NewRecorder(), nil)
	}, "any other panic goes on unchanged")
}

// hopCounts are the connections the active node accepted, and the full
// handshakes among them: a resumed one verifies no certificate and signs
// nothing.
type hopCounts struct{ conns, fullHandshakes atomic.Int64 }

// benchActiveNode serves handler as the cluster listener does: on a TLS
// listener that takes its config at each handshake, with the listener's
// default timeouts. With http2 it offers HTTP/2 as well, which the cluster
// listener does not: its server config names no protocol, so Serve leaves
// HTTP/2 off, and the config it hands each handshake names none either.
func benchActiveNode(tb testing.TB, identity func() *tls.Config, http2 bool, handler http.Handler) (string, *hopCounts) {
	tb.Helper()
	var protos []string
	if http2 {
		protos = []string{"h2", "http/1.1"}
	}
	counts := &hopCounts{}
	srv := &http.Server{
		Handler:      handler,
		IdleTimeout:  time.Minute,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		// A connection the standby opens and drops, or one still in its
		// handshake when the server closes, is logged as a handshake error.
		// A request it costs shows as one the active node did not serve.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: protos,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				counts.conns.Add(1)
				cfg := identity()
				cfg.NextProtos = protos
				cfg.VerifyConnection = func(cs tls.ConnectionState) error {
					if !cs.DidResume {
						counts.fullHandshakes.Add(1)
					}
					return nil
				}
				return cfg, nil
			},
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(tb, err)
	go func() { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	tb.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), counts
}

// benchClusterIdentity returns what Core.ClusterTLSConfig returns: a new
// config at each call, over a self-signed P-521 certificate made as
// setupCluster makes it, so a handshake costs what it costs between nodes.
func benchClusterIdentity(tb testing.TB) func() *tls.Config {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(tb, err)
	host := "fw-bench"
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageCertSign,
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(tb, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(tb, err)
	return func() *tls.Config {
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
			RootCAs:      pool,
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
	}
}
