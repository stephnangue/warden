package vaultbadge

import (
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
)

// certPair returns a self-signed certificate and its key, PEM.
func certPair(t *testing.T, name string, from, until time.Time) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: until}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// writeCert puts a certificate named name in dir, for an hour from now.
func writeCert(t *testing.T, dir, name string) {
	t.Helper()
	cert, key := certPair(t, name, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.crt"), cert, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600))
}

// newCertServer is a server that demands a client certificate, over HTTP/2
// when h2 is set, and shown returns the name in the one each login came with.
func newCertServer(t *testing.T, h2 bool) (srv *server, caFile string, shown func() []string) {
	t.Helper()
	var mu sync.Mutex
	var names []string
	srv = newServer(t, func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			names = append(names, fmt.Sprintf("%s over %s", r.TLS.PeerCertificates[0].Subject.CommonName, r.Proto))
			mu.Unlock()
			h.ServeHTTP(w, r)
		}))
		s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
		s.EnableHTTP2 = h2
		s.StartTLS()
		return s
	})
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	return srv, caFile, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

// The certificate is the sign-in, with the role as its name. One renewed on
// disk is shown at the very next sign-in, though the last was moments ago:
// neither a kept connection nor a resumed session brings the old one back.
func TestClientCert_SignIn(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv, ca, shown := newCertServer(t, h2)
		dir := t.TempDir()
		writeCert(t, dir, "first")
		b := newBadge(t, map[string]string{
			"auth_method":     "client_cert",
			"address":         srv.URL,
			"auth_mount":      "cert",
			"tls_ca_cert":     ca,
			"tls_client_cert": filepath.Join(dir, "tls.crt"),
			"tls_client_key":  filepath.Join(dir, "tls.key"),
		}, badge.Options{})
		_, err := b.Token(t.Context())
		require.NoError(t, err)
		requests := srv.seen()
		require.Len(t, requests, 1)
		assert.Equal(t, "/v1/auth/cert/login", requests[0].path)
		assert.JSONEq(t, `{"name":"seal-role"}`, requests[0].body)

		writeCert(t, dir, "second")
		b.(badge.Badge).Forget() // revokes, with the renewed certificate
		_, err = b.Token(t.Context())
		require.NoError(t, err)
		proto := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[h2]
		assert.Equal(t, []string{"first over " + proto, "second over " + proto, "second over " + proto}, shown())

		// A consumer's own client shows it too, and keeps its connection; the
		// next sign-in goes through one of its own, or it would show the old
		// certificate.
		client := clientOf(t, b)
		get := func() {
			resp, err := client.Get(srv.URL)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		get()
		writeCert(t, dir, "third")
		get()
		b.Forget()
		_, err = b.Token(t.Context())
		require.NoError(t, err)
		over := " over " + proto
		assert.Equal(t, []string{"second" + over, "second" + over, "third" + over, "third" + over}, shown()[3:])
	}
}

// With a token file the certificate is for the connection only.
func TestClientCert_BesideATokenFile(t *testing.T) {
	srv, ca, shown := newCertServer(t, false)
	attrs := attrsFor(t, srv.URL)
	attrs["tls_ca_cert"] = ca
	_, err := newBadge(t, attrs, badge.Options{}).Token(t.Context())
	require.Error(t, err, "the listener demands a certificate")

	dir := t.TempDir()
	writeCert(t, dir, "warden")
	attrs["tls_client_cert"], attrs["tls_client_key"] = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"warden over HTTP/1.1"}, shown())
	assert.Contains(t, srv.seen()[0].body, `"jwt"`)
}

func TestClientCert_Refused(t *testing.T) {
	srv, ca, _ := newCertServer(t, false)
	srv.respond(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) })
	dir := t.TempDir()
	writeCert(t, dir, "warden")
	_, err := newBadge(t, map[string]string{
		"auth_method": "client_cert", "address": srv.URL, "auth_mount": "cert", "tls_ca_cert": ca,
		"tls_client_cert": filepath.Join(dir, "tls.crt"), "tls_client_key": filepath.Join(dir, "tls.key"),
	}, badge.Options{}).Token(t.Context())
	assert.ErrorContains(t, err, `auth/cert/login: the server answered 400; check that auth_mount is right, that its role "seal-role" accepts this certificate, and that nothing in between ends the TLS connection`)
}

// The start checks the certificate, and warns of a long-lived one.
func TestClientCert_Check(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	c, err := CustodianType{}.NewCustodian(map[string]string{
		"auth_method": "client_cert", "address": "https://127.0.0.1:1", "auth_mount": "cert",
		"tls_client_cert": certFile, "tls_client_key": keyFile,
	}, badge.Options{})
	require.NoError(t, err)

	_, err = c.Check(t.Context())
	assert.EqualError(t, err, "tls_client_cert "+certFile+": no such file")

	cert, key := certPair(t, "warden", now.Add(-time.Hour), now.Add(90*day-time.Hour))
	_, otherKey := certPair(t, "other", now, now.Add(time.Hour))
	expired, expiredKey := certPair(t, "warden", now.Add(-2*time.Hour), now.Add(-time.Hour))
	early, earlyKey := certPair(t, "warden", now.Add(time.Hour), now.Add(2*time.Hour))
	long, longKey := certPair(t, "warden", now.Add(-time.Hour), now.Add(365*day-time.Hour))
	for name, tc := range map[string]struct {
		cert, key     []byte
		warning, want string
	}{
		"a good one":       {cert: cert, key: key},
		"a long-lived one": {cert: long, key: longKey, warning: "valid for 365 days; its key is a stored secret for as long, so issue one for 90 days at most and renew it"},
		"another's key":    {cert: cert, key: otherKey, want: "private key does not match public key"},
		"an expired one":   {cert: expired, key: expiredKey, want: "expired at " + now.Add(-time.Hour).UTC().Format(time.RFC3339)},
		"one for later":    {cert: early, key: earlyKey, want: "not valid before " + now.Add(time.Hour).UTC().Format(time.RFC3339)},
		"not PEM":          {cert: []byte("x"), key: key, want: "failed to find any PEM data"},
	} {
		require.NoError(t, os.WriteFile(certFile, tc.cert, 0o600))
		require.NoError(t, os.WriteFile(keyFile, tc.key, 0o600))
		warnings, err := c.Check(t.Context())
		if tc.want != "" {
			assert.ErrorContains(t, err, tc.want, name)
			assert.ErrorContains(t, err, certFile, name)
			continue
		}
		require.NoError(t, err, name)
		if tc.warning == "" {
			assert.Empty(t, warnings, name)
		} else {
			assert.Equal(t, []string{"tls_client_cert " + certFile + ": " + tc.warning}, warnings, name)
		}
	}
}
