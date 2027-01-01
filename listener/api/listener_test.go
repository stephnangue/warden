package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/middleware"
	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// NewApiListener Tests
// =============================================================================

func TestNewApiListener_PlainHTTP(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:     log,
		Address:    "127.0.0.1:0",
		TLSDisable: true,
	}, http.DefaultServeMux)

	require.NoError(t, err)
	require.NotNil(t, ln)
	assert.Equal(t, "127.0.0.1:0", ln.Addr())
	assert.Equal(t, "api", ln.Type())
	assert.True(t, ln.tlsDisable)
}

func TestNewApiListener_TLSEnabled(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:      log,
		Address:     "127.0.0.1:0",
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}, http.DefaultServeMux)

	require.NoError(t, err)
	require.NotNil(t, ln)
	assert.False(t, ln.tlsDisable)
	assert.NotNil(t, ln.server.TLSConfig)
	assert.Equal(t, uint16(tls.VersionTLS12), ln.server.TLSConfig.MinVersion)
}

func TestNewApiListener_TLSEnabled_MissingCertFile(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:     log,
		Address:    "127.0.0.1:0",
		TLSKeyFile: "/some/key.pem",
	}, http.DefaultServeMux)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "tls_cert_file")
	assert.Nil(t, ln)
}

func TestNewApiListener_TLSEnabled_MissingKeyFile(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:      log,
		Address:     "127.0.0.1:0",
		TLSCertFile: "/some/cert.pem",
	}, http.DefaultServeMux)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "tls_key_file")
	assert.Nil(t, ln)
}

func TestNewApiListener_TLSWithClientCA(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, caFile := generateTestCertFiles(t)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:          log,
		Address:         "127.0.0.1:0",
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		TLSClientCAFile: caFile,
	}, http.DefaultServeMux)

	require.NoError(t, err)
	require.NotNil(t, ln)
	assert.Equal(t, tls.RequireAndVerifyClientCert, ln.server.TLSConfig.ClientAuth)
	assert.NotNil(t, ln.server.TLSConfig.ClientCAs)
}

func TestNewApiListener_TLSWithInvalidClientCA(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	// Write a file with invalid PEM content
	badCA := filepath.Join(t.TempDir(), "bad-ca.pem")
	os.WriteFile(badCA, []byte("not a certificate"), 0o600)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:          log,
		Address:         "127.0.0.1:0",
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		TLSClientCAFile: badCA,
	}, http.DefaultServeMux)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no valid certificates")
	assert.Nil(t, ln)
}

func TestNewApiListener_TLSWithMissingClientCAFile(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:          log,
		Address:         "127.0.0.1:0",
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		TLSClientCAFile: "/nonexistent/ca.pem",
	}, http.DefaultServeMux)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read tls_client_ca_file")
	assert.Nil(t, ln)
}

// =============================================================================
// TLS Server Tests
// =============================================================================

func TestApiListener_HTTPS_AcceptsConnection(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:      log,
		Address:     addr,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	// Client trusting the test CA
	caCert, err := os.ReadFile(certFile)
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: caPool,
		}},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(fmt.Sprintf("https://%s/test", addr))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "ok", string(body))
}

func TestApiListener_HTTPS_RejectsPlainHTTP(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:      log,
		Address:     addr,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	// Plain HTTP to an HTTPS server should get a 400 Bad Request
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/test", addr))
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// =============================================================================
// mTLS Tests
// =============================================================================

func TestApiListener_mTLS_AcceptsValidClientCert(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, caFile := generateTestCertFiles(t)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "mtls-ok")
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:          log,
		Address:         addr,
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		TLSClientCAFile: caFile,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	// Load the same cert as client cert (self-signed CA scenario)
	clientCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)

	caCert, err := os.ReadFile(caFile)
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{clientCert},
			RootCAs:      caPool,
		}},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(fmt.Sprintf("https://%s/test", addr))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "mtls-ok", string(body))
}

func TestApiListener_mTLS_RejectsNoClientCert(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, caFile := generateTestCertFiles(t)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:          log,
		Address:         addr,
		TLSCertFile:     certFile,
		TLSKeyFile:      keyFile,
		TLSClientCAFile: caFile,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	// Client trusts the server but provides no client cert
	caCert, err := os.ReadFile(caFile)
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: caPool,
		}},
		Timeout: 5 * time.Second,
	}

	_, err = client.Get(fmt.Sprintf("https://%s/test", addr))
	assert.Error(t, err, "connection without client cert should be rejected")
}

// =============================================================================
// Stop Idempotent Test
// =============================================================================

func TestApiListener_StopIdempotent(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certFile, keyFile, _ := generateTestCertFiles(t)

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:      log,
		Address:     addr,
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
	}, http.DefaultServeMux)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)

	err = ln.Stop()
	assert.NoError(t, err)

	// Second stop should also succeed (idempotent)
	err = ln.Stop()
	assert.NoError(t, err)
}

func TestApiListener_PlainHTTP_Serves(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "plain-ok")
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:     log,
		Address:    addr,
		TLSDisable: true,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/test", addr))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "plain-ok", string(body))
}

// Bind binds the socket before Start: a request sent in between waits, and
// Start serves it. A bind error comes from Bind, and Stop closes a socket
// Start never served.
func TestApiListener_Bind(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "bound-ok") })
	addr := fmt.Sprintf("127.0.0.1:%d", getFreePort(t))
	ln, err := NewApiListener(ApiListenerConfig{Logger: log, Address: addr, TLSDisable: true}, handler)
	require.NoError(t, err)
	require.NoError(t, ln.Bind())
	require.NoError(t, ln.Bind(), "a second Bind keeps the socket")

	other, err := NewApiListener(ApiListenerConfig{Logger: log, Address: addr, TLSDisable: true}, handler)
	require.NoError(t, err)
	assert.Error(t, other.Bind(), "the address is taken")

	got := make(chan string, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
		if err != nil {
			got <- err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		got <- string(body)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ln.Start(ctx)
	select {
	case body := <-got:
		assert.Equal(t, "bound-ok", body)
	case <-time.After(5 * time.Second):
		t.Fatal("the request sent before Start was never served")
	}
	require.NoError(t, ln.Stop())

	never, err := NewApiListener(ApiListenerConfig{Logger: log, Address: fmt.Sprintf("127.0.0.1:%d", getFreePort(t)), TLSDisable: true}, handler)
	require.NoError(t, err)
	require.NoError(t, never.Bind())
	require.NoError(t, never.Stop())
	again, err := net.Listen("tcp", never.Addr())
	require.NoError(t, err, "Stop closed the socket Start never served")
	_ = again.Close()
}

// Under TLS, Start serves the socket Bind bound. One whose certificate won't
// load returns the error and closes the socket, so a client is refused rather
// than left waiting in its backlog.
func TestApiListener_BindTLS(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "tls-ok") })
	certFile, keyFile, _ := generateTestCertFiles(t)
	addr := fmt.Sprintf("127.0.0.1:%d", getFreePort(t))
	ln, err := NewApiListener(ApiListenerConfig{Logger: log, Address: addr, TLSCertFile: certFile, TLSKeyFile: keyFile}, handler)
	require.NoError(t, err)
	require.NoError(t, ln.Bind())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ln.Start(ctx)
	defer ln.Stop()
	caPEM, err := os.ReadFile(certFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := client.Get("https://" + addr + "/")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, "tls-ok", string(body))

	bad := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("not a certificate"), 0o600))
	broken, err := NewApiListener(ApiListenerConfig{Logger: log, Address: fmt.Sprintf("127.0.0.1:%d", getFreePort(t)),
		TLSCertFile: bad, TLSKeyFile: keyFile}, handler)
	require.NoError(t, err)
	require.NoError(t, broken.Bind())
	started := make(chan error, 1)
	go func() { started <- broken.Start(ctx) }()
	select {
	case err := <-started:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Start never reported the certificate")
	}
	_, err = net.DialTimeout("tcp", broken.Addr(), time.Second)
	assert.Error(t, err, "the socket is closed: the client is refused")
}

// TestApiListener_ForwardingHeadersTrust drives a real listener: forwarding
// headers sent by a caller that is not a trusted proxy say nothing — not the
// client certificate it would be logged in as, not the IP its token is bound
// to, not the id it is audited under — while a trusted proxy's are honoured.
// The certificate case is the regression test for the header check having
// run after RealIP had already replaced the peer address with X-Real-IP.
func TestApiListener_ForwardingHeadersTrust(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	certPEM, _ := generateTestCert(t, "victim")

	type seen struct{ clientIP, requestID, certCN string }
	serve := func(t *testing.T, trustedProxies []string, certHeader string) (string, *seen) {
		got := &seen{}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got.clientIP = listener.ClientIP(r)
			got.requestID = middleware.GetReqID(r.Context())
			if cert := listener.ForwardedClientCert(r.Context()); cert != nil {
				got.certCN = cert.Subject.CommonName
			}
		})
		addr := fmt.Sprintf("127.0.0.1:%d", getFreePort(t))
		ln, err := NewApiListener(ApiListenerConfig{
			Logger: log, Address: addr, TLSDisable: true, TrustedProxies: trustedProxies,
			TrustedProxyClientCertHeader: certHeader,
		}, handler)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go ln.Start(ctx)
		time.Sleep(200 * time.Millisecond)
		t.Cleanup(func() { ln.Stop() })
		return addr, got
	}
	send := func(t *testing.T, addr string) {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/v1/sys/health", addr), nil)
		require.NoError(t, err)
		req.Header.Set("X-Real-IP", "10.255.255.1")
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("X-SSL-Client-Cert", url.QueryEscape(certPEM))
		req.Header.Set("X-Request-Id", "chosen-by-caller")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		require.NoError(t, err)
		resp.Body.Close()
	}

	t.Run("caller that is not a trusted proxy", func(t *testing.T) {
		// X-Real-IP names an address inside trusted_proxies: the check must
		// be made against the connection, not against what the caller says.
		addr, got := serve(t, []string{"10.255.255.0/24"}, "x-ssl-client-cert")
		send(t, addr)
		assert.Empty(t, got.certCN, "a forged certificate header must not log the caller in")
		assert.Equal(t, "127.0.0.1", got.clientIP)
		assert.NotEmpty(t, got.requestID)
		assert.NotEqual(t, "chosen-by-caller", got.requestID)
	})

	t.Run("trusted proxy", func(t *testing.T) {
		addr, got := serve(t, []string{"127.0.0.1/32"}, "x-ssl-client-cert")
		send(t, addr)
		assert.Equal(t, "victim", got.certCN)
		assert.Equal(t, "203.0.113.7", got.clientIP)
		assert.Equal(t, "chosen-by-caller", got.requestID)
	})

	// The certificate is read only from the header the listener names; the
	// client's address still comes from the proxy.
	for _, header := range []string{"x-forwarded-client-cert", "none", ""} {
		t.Run("trusted proxy naming "+header, func(t *testing.T) {
			addr, got := serve(t, []string{"127.0.0.1/32"}, header)
			send(t, addr)
			assert.Empty(t, got.certCN, "X-SSL-Client-Cert is not the header the listener names")
			assert.Equal(t, "203.0.113.7", got.clientIP)
		})
	}
}

// A listener refuses a certificate header it cannot use, and reports the one
// it reads.
func TestNewApiListener_ProxyClientCertHeader(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	build := func(proxies []string, header, format string) (*ApiListener, error) {
		return NewApiListener(ApiListenerConfig{
			Logger: log, Address: "127.0.0.1:0", TLSDisable: true, TrustedProxies: proxies,
			TrustedProxyClientCertHeader: header, TrustedProxyClientCertFormat: format,
		}, http.NotFoundHandler())
	}

	for _, tc := range []struct {
		proxies        []string
		header, format string
		want           string
	}{
		{[]string{"10.0.0.0/8"}, "", "", "none"},
		{[]string{"10.0.0.0/8"}, "none", "", "none"},
		{[]string{"10.0.0.0/8"}, "NONE", "", "none"},
		{[]string{"10.0.0.0/8"}, "X-SSL-Client-Cert", "", "x-ssl-client-cert (urlencoded-pem)"},
		{[]string{"10.0.0.0/8"}, "x-forwarded-client-cert", "", "x-forwarded-client-cert (xfcc)"},
		{[]string{"10.0.0.0/8"}, "x-client-cert", "urlencoded-pem", "x-client-cert (urlencoded-pem)"},
		{nil, "", "", "none"},
	} {
		ln, err := build(tc.proxies, tc.header, tc.format)
		require.NoError(t, err, "%q %q", tc.header, tc.format)
		assert.Equal(t, tc.want, ln.ProxyClientCertHeader())
		assert.Equal(t, tc.want != "none", ln.proxyCerts.Reads(), "%q %q", tc.header, tc.format)
	}

	for _, tc := range []struct {
		proxies        []string
		header, format string
		want           string
	}{
		{nil, "x-ssl-client-cert", "", "trusted_proxy_client_cert_header requires trusted_proxies"},
		{nil, "", "xfcc", "trusted_proxy_client_cert_format requires trusted_proxies"},
		{[]string{"10.0.0.0/8"}, "x-client-cert", "", `trusted_proxy_client_cert_header "x-client-cert" needs trusted_proxy_client_cert_format`},
		{[]string{"10.0.0.0/8"}, "x-client-cert", "pem", `invalid trusted_proxy_client_cert_format "pem"`},
		{[]string{"10.0.0.0/8"}, "", "xfcc", "trusted_proxy_client_cert_format requires trusted_proxy_client_cert_header"},
		{[]string{"10.0.0.0/8"}, "none", "xfcc", `trusted_proxy_client_cert_format cannot be set when trusted_proxy_client_cert_header = "none"`},
		{[]string{"10.0.0.0/8"}, "None", "urlencoded-pem", `trusted_proxy_client_cert_format cannot be set when trusted_proxy_client_cert_header = "none"`},
		{[]string{"10.0.0.0/8"}, "x ssl cert", "", `invalid trusted_proxy_client_cert_header "x ssl cert": not a header name`},
		{[]string{"10.0.0.0/8"}, "X-Forwarded-For", "", `trusted_proxy_client_cert_header "X-Forwarded-For": Warden reads that header for something else`},
		{[]string{"10.0.0.0/8"}, "x-warden-role", "", "Warden reads that header for something else"},
	} {
		_, err := build(tc.proxies, tc.header, tc.format)
		require.Error(t, err, "%q %q", tc.header, tc.format)
		assert.Contains(t, err.Error(), tc.want)
	}
}

// =============================================================================
// Injected TLSConfig Tests
// =============================================================================

// loadTestServerCert loads the self-signed test cert/key into a tls.Certificate
// and returns it alongside a CA pool that trusts it.
func loadTestServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	certFile, keyFile, _ := generateTestCertFiles(t)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
	caPEM, err := os.ReadFile(certFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	return cert, pool
}

// TestNewApiListener_InjectedTLSConfig verifies that an injected tls.Config is
// used verbatim and that no cert/key files are required when one is supplied.
func TestNewApiListener_InjectedTLSConfig(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert, _ := loadTestServerCert(t)

	injected := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:    log,
		Address:   "127.0.0.1:0",
		TLSConfig: injected,
		// no TLSCertFile/TLSKeyFile: an injected config does not require them
	}, http.DefaultServeMux)

	require.NoError(t, err)
	require.NotNil(t, ln)
	assert.False(t, ln.tlsDisable)
	assert.Same(t, injected, ln.server.TLSConfig, "injected config must be used verbatim")
	assert.Empty(t, ln.tlsCertFile)
	assert.Empty(t, ln.tlsKeyFile)
}

// TestApiListener_InjectedTLSConfig_Serves drives a real handshake through an
// injected GetCertificate-only config and confirms Start() serves over TLS with
// empty cert/key paths (ListenAndServeTLS("","") path).
func TestApiListener_InjectedTLSConfig_Serves(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert, caPool := loadTestServerCert(t)

	var gotCertCalls int
	injected := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			gotCertCalls++
			return &cert, nil
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "spiffe-ok")
	})

	port := getFreePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:    log,
		Address:   addr,
		TLSConfig: injected,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go ln.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	defer ln.Stop()

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(fmt.Sprintf("https://%s/test", addr))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "spiffe-ok", string(body))
	assert.Positive(t, gotCertCalls, "GetCertificate should be consulted during the handshake")
}

// =============================================================================
// Helpers
// =============================================================================

// generateTestCertFiles creates a self-signed cert/key pair and writes them
// to temporary files. Returns paths to cert, key, and CA (same as cert for
// self-signed) files.
func generateTestCertFiles(t *testing.T) (certFile, keyFile, caFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "test-api-listener"},
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	dir := t.TempDir()

	// Write cert PEM
	certFile = filepath.Join(dir, "cert.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))

	// Write key PEM
	keyFile = filepath.Join(dir, "key.pem")
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	// CA file is the same as cert (self-signed)
	caFile = certFile

	return certFile, keyFile, caFile
}

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// =============================================================================
// HTTP deadline configuration
// =============================================================================

func TestNewApiListener_TimeoutDefaults(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:     log,
		Address:    "127.0.0.1:0",
		TLSDisable: true,
	}, http.DefaultServeMux)

	require.NoError(t, err)
	assert.Equal(t, DefaultReadTimeout, ln.server.ReadTimeout)
	assert.Equal(t, DefaultWriteTimeout, ln.server.WriteTimeout)
	assert.Equal(t, DefaultIdleTimeout, ln.server.IdleTimeout)
}

func TestNewApiListener_TimeoutOverrides(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	ln, err := NewApiListener(ApiListenerConfig{
		Logger:       log,
		Address:      "127.0.0.1:0",
		TLSDisable:   true,
		ReadTimeout:  11 * time.Second,
		WriteTimeout: 22 * time.Second,
		IdleTimeout:  33 * time.Second,
	}, http.DefaultServeMux)

	require.NoError(t, err)
	assert.Equal(t, 11*time.Second, ln.server.ReadTimeout)
	assert.Equal(t, 22*time.Second, ln.server.WriteTimeout)
	assert.Equal(t, 33*time.Second, ln.server.IdleTimeout)
}

// TestApiListener_WriteTimeoutSeversSlowHandler pins the bug this knob was
// added for: the write deadline is armed when request headers are read and is
// absolute from that moment, so it kills a handler that runs longer than it —
// the client gets a bare transport error, never a status. Reproducing this
// against the shipped 10s default took ~13 seconds of wall clock, which is
// most of why it survived; with the timeout configurable it is sub-second.
func TestApiListener_WriteTimeoutSeversSlowHandler(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "too late")
	})

	addr := fmt.Sprintf("127.0.0.1:%d", getFreePort(t))
	ln, err := NewApiListener(ApiListenerConfig{
		Logger:       log,
		Address:      addr,
		TLSDisable:   true,
		WriteTimeout: 200 * time.Millisecond,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ln.Start(ctx)
	defer ln.Stop()
	waitForListener(t, addr)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/slow", addr))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected the write deadline to sever the response, got %d", resp.StatusCode)
	}
	assert.NotErrorIs(t, err, context.DeadlineExceeded, "the client timed out, not the server deadline")
}

// TestApiListener_ClearedDeadlineSurvivesSlowHandler is the other half: a
// handler that sheds the deadlines the way streaming and proxied paths do
// completes normally past the same configured write timeout.
func TestApiListener_ClearedDeadlineSurvivesSlowHandler(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reported through the response rather than require.NoError: this
		// runs on the server's goroutine, where a failed require would
		// abort the wrong stack.
		if err := logical.ClearStreamDeadlines(w); err != nil {
			http.Error(w, "clear failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		time.Sleep(600 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "in time")
	})

	addr := fmt.Sprintf("127.0.0.1:%d", getFreePort(t))
	ln, err := NewApiListener(ApiListenerConfig{
		Logger:       log,
		Address:      addr,
		TLSDisable:   true,
		WriteTimeout: 200 * time.Millisecond,
	}, handler)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ln.Start(ctx)
	defer ln.Stop()
	waitForListener(t, addr)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/slow", addr))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "in time", string(body))
}

// A response its handler does not finish never reads as a whole one, over
// HTTP/1.1 and HTTP/2, whether the handler aborts it or panics with another
// value. Over HTTP/2 the connection's other requests go on.
func TestApiListener_UnfinishedResponseIsCut(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	cert, caPool := loadTestServerCert(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/whole" {
			_, _ = io.WriteString(w, "whole")
			return
		}
		if r.URL.Path == "/length" {
			w.Header().Set("Content-Length", "100")
		}
		_, _ = io.WriteString(w, "partial")
		_ = http.NewResponseController(w).Flush()
		if r.URL.Path == "/panic" {
			panic("boom")
		}
		panic(http.ErrAbortHandler)
	})

	for _, h2 := range []bool{false, true} {
		cfg := ApiListenerConfig{Logger: log, Address: fmt.Sprintf("127.0.0.1:%d", getFreePort(t)), TLSDisable: !h2}
		scheme, client := "http", &http.Client{Timeout: 5 * time.Second}
		if h2 {
			cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
			scheme = "https"
			client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}, ForceAttemptHTTP2: true}
		}
		ln, err := NewApiListener(cfg, handler)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go ln.Start(ctx)
		defer ln.Stop()
		waitForListener(t, cfg.Address)

		for _, path := range []string{"/chunked", "/length", "/panic", "/whole"} {
			t.Run(fmt.Sprintf("http2=%v%s", h2, path), func(t *testing.T) {
				resp, err := client.Get(scheme + "://" + cfg.Address + path)
				require.NoError(t, err)
				defer resp.Body.Close()
				assert.Equal(t, h2, resp.ProtoMajor == 2)
				body, err := io.ReadAll(resp.Body)
				if path == "/whole" {
					require.NoError(t, err)
					assert.Equal(t, "whole", string(body))
					return
				}
				assert.Equal(t, "partial", string(body))
				if h2 {
					assert.ErrorContains(t, err, "INTERNAL_ERROR")
				} else {
					assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
				}
			})
		}
	}
}

// waitForListener blocks until addr accepts a TCP connection, so a test does
// not race the listener goroutine's bind.
func waitForListener(t *testing.T, addr string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("listener at %s never came up", addr)
}
