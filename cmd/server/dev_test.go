package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	capoidc "github.com/hashicorp/cap/oidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core"
	wardenhttp "github.com/stephnangue/warden/http"
	"github.com/stephnangue/warden/internal/playground"
	log "github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/physical"
)

func TestIsLoopbackListenAddr(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8400", true},
		{"[::1]:8400", true},
		{"localhost:8400", true},
		{"LOCALHOST:8400", true},
		{"[::ffff:127.0.0.1]:8400", true},
		{"[::ffff:0.0.0.0]:8400", false},
		{"0.0.0.0:8400", false},
		{"[::]:8400", false},
		{":8400", false},
		{"10.0.0.5:8400", false},
		{"warden:8400", false},
		{"nonsense", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			assert.Equal(t, tt.want, isLoopbackListenAddr(tt.addr))
		})
	}
}

func TestDevClientAddr(t *testing.T) {
	tests := []struct {
		listenAddr string
		want       string
	}{
		{"127.0.0.1:8400", "https://127.0.0.1:8400"},
		{"0.0.0.0:9400", "https://127.0.0.1:9400"},
		{"[::]:8400", "https://127.0.0.1:8400"},
		{":8400", "https://127.0.0.1:8400"},
		{"10.0.0.5:8400", "https://10.0.0.5:8400"},
		{"[::1]:8400", "https://[::1]:8400"},
	}
	for _, tt := range tests {
		t.Run(tt.listenAddr, func(t *testing.T) {
			assert.Equal(t, tt.want, devClientAddr("https", tt.listenAddr))
		})
	}
}

// The banner says how to sign in, and prints no token and no key: dev mode
// mints none.
func TestPrintDevBanner_ListenAddr(t *testing.T) {
	var loopback bytes.Buffer
	printDevBanner(&loopback, "127.0.0.1:8400", "http", "")
	out := loopback.String()
	assert.NotContains(t, out, "beyond this host's loopback")
	assert.Contains(t, out, "  $ export WARDEN_ADDR=http://127.0.0.1:8400\n  $ warden login\n")
	assert.Contains(t, out, `as "dev" with the role warden-admin`)
	assert.Contains(t, out, "$(warden login -path=oidc-bearer -no-store)")
	assert.Contains(t, out, `-H "X-Warden-Role: warden-viewer"`)
	for _, gone := range []string{"Root Token", "Unseal Key", "WARDEN_TOKEN", "WARDEN_CACERT"} {
		assert.NotContains(t, out, gone)
	}

	var wide bytes.Buffer
	printDevBanner(&wide, "0.0.0.0:9400", "https", "/certs")
	out = wide.String()
	assert.Contains(t, out, "The dev listener binds 0.0.0.0:9400, beyond this host's loopback")
	assert.Contains(t, out, "Anyone who can reach it can sign in as warden-admin, with no\nsecret.")
	assert.Contains(t, out, "-p 127.0.0.1:9400:9400")
	assert.Contains(t, out, "  $ export WARDEN_CACERT=/certs/cert.pem\n  $ export WARDEN_ADDR=https://127.0.0.1:9400\n  $ warden login\n")
	assert.Contains(t, out, `$ curl --cacert "$WARDEN_CACERT" -H "X-Warden-Token: $TOKEN"`, "curl trusts the generated certificate")
	assert.Contains(t, loopback.String(), `$ curl -H "X-Warden-Token: $TOKEN"`)
}

func TestCheckDevFlags(t *testing.T) {
	for _, tt := range []struct {
		name    string
		flags   devFlags
		wantErr string
	}{
		{"plain dev", devFlags{dev: true, listenAddr: "127.0.0.1:8400"}, ""},
		{"every interface, as the image", devFlags{dev: true, listenAddr: "0.0.0.0:8400"}, ""},
		{"ipv6 every interface", devFlags{dev: true, listenAddr: "[::]:8400"}, ""},
		{"a client CA alone only asks for a certificate", devFlags{dev: true, listenAddr: "127.0.0.1:8400", tls: true, clientCAFile: "ca.pem"}, ""},
		{"required client cert without a CA has no effect", devFlags{dev: true, listenAddr: "127.0.0.1:8400", tls: true, requireClientCert: true}, ""},
		{"another host over TLS", devFlags{dev: true, listenAddr: "10.0.0.5:8400", tls: true}, ""},
		{"not dev", devFlags{spiffe: true, listenAddr: "10.0.0.5:8400"}, ""},
		{"the root token flag", devFlags{rootTokenSet: true}, "-dev-root-token is gone: dev mode mints no root token. Sign in with warden login"},
		{"spiffe", devFlags{dev: true, listenAddr: "127.0.0.1:8400", tls: true, spiffe: true}, "-dev-tls-spiffe: the listener's SVID names no host"},
		{"required client cert with a CA", devFlags{dev: true, listenAddr: "127.0.0.1:8400", tls: true, requireClientCert: true, clientCAFile: "ca.pem"},
			"-dev-tls-require-client-cert: dev mode's sign-in reaches the dev listener with no client certificate"},
		{"another host over http", devFlags{dev: true, listenAddr: "10.0.0.5:8400"},
			"-dev-listen-address 10.0.0.5:8400: dev mode's sign-in reaches its identity provider there over plain http"},
		{"a host name over http", devFlags{dev: true, listenAddr: "warden:8400"}, "serve TLS with -dev-tls, whose certificate names the listen host"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDevFlags(tt.flags)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// Dev mode's block passes preflight with no warning, the missing audit device
// included. A finding names the block, which has no position in a file.
func TestDevBootstrapBlock_Preflight(t *testing.T) {
	conf := config.DevConfig()
	conf.Bootstrap = devBootstrapBlock("http://127.0.0.1:8400/dev/idp", "")
	pf := preflightBootstrap(conf, false, false, true)
	errs, warnings := pfMessages(pf)
	assert.Empty(t, errs)
	assert.Empty(t, warnings)
	require.NotNil(t, pf.Checked)

	_, _, caPEM := testCert(t, true, nil, nil)
	conf.Bootstrap = devBootstrapBlock("https://127.0.0.1:8400/dev/idp", caPEM)
	conf.Listeners[0].TLSDisable = false
	errs, _ = pfMessages(preflightBootstrap(conf, false, false, true))
	assert.Empty(t, errs, "under TLS, trusting the listener's certificate")

	conf.Bootstrap = devBootstrapBlock("http://10.0.0.5:8400/dev/idp", "")
	err := preflightBootstrap(conf, false, false, true).Err()
	require.Error(t, err, "plain http beyond loopback")
	assert.Contains(t, err.Error(), "dev mode's bootstrap block: error: ")
}

// devCore is dev mode's core for a dev listener ln, built as run builds it:
// dev mode's seal, in-memory storage, and its block, issuing at issuer, as
// preflight checked it.
func devCore(t *testing.T, ln config.ListenerBlock, issuer string) *core.Core {
	t.Helper()
	conf := config.DevConfig()
	conf.Listeners[0] = ln
	conf.Bootstrap = devBootstrapBlock(issuer, "")
	pf := preflightBootstrap(conf, false, false, true)
	require.NoError(t, pf.Err())
	access, _ := core.NewTestSeal(nil)
	seal, err := core.NewAutoSeal(access)
	require.NoError(t, err)
	phys, err := storageBackends["inmem"](nil, nil, physical.Options{})
	require.NoError(t, err)
	logger, _ := log.NewGatedLogger(log.DefaultConfig(), log.GatedWriterConfig{})
	cc := createCoreConfig(logger, conf, phys, seal, nil, rand.Reader)
	cc.Bootstrap = pf.Checked
	c, err := core.NewCore(&cc)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Shutdown() })
	return c
}

// serveOn serves h on l until the test ends.
func serveOn(t *testing.T, l net.Listener, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// Dev mode starts in order: the dev listener serves its identity provider
// before the core initializes, and once devStart returns the block's first
// run has applied it. Until dev mode opens its API, a request to it gets 503.
// A block that can't be applied stops the start, naming what failed.
func TestDevStart(t *testing.T) {
	ctx := context.Background()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := config.ListenerBlock{Type: "tcp", Address: l.Addr().String(), TLSDisable: true}
	c := devCore(t, ln, devIdPIssuer(ln))
	mux, err := newDevMux(wardenhttp.Handler(&wardenhttp.HandlerProperties{Core: c, Logger: c.Logger()}), ln)
	require.NoError(t, err)
	srv := serveOn(t, l, mux)

	health := func() (int, string) {
		resp, err := http.Get(srv.URL + "/v1/sys/health")
		require.NoError(t, err)
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	status, body := health()
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Contains(t, body, "dev mode is starting")

	require.NoError(t, devStart(ctx, c, nil))
	assert.False(t, c.Sealed())
	require.NoError(t, c.WaitBootstrap(ctx), "every object applied")
	status, _ = health()
	assert.Equal(t, http.StatusServiceUnavailable, status, "closed until dev mode opens it")
	mux.ready.Store(true)
	status, body = health()
	assert.Equal(t, http.StatusOK, status, body)

	// An identity provider nobody serves: the first run can't configure the
	// mounts, and the start stops.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gone := config.ListenerBlock{Type: "tcp", Address: closed.Addr().String(), TLSDisable: true}
	require.NoError(t, closed.Close())
	err = devStart(ctx, devCore(t, gone, devIdPIssuer(gone)), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dev mode: the bootstrap block was not applied:\nauth oidc: failed")
}

// runDevStart returns the start's outcome; a listener's error, once one
// fails, with the start stopped; and errDevInterrupted for a start a signal
// stopped.
func TestRunDevStart(t *testing.T) {
	ctx := context.Background()
	assert.NoError(t, runDevStart(ctx, nil, func(context.Context) error { return nil }))
	assert.EqualError(t, runDevStart(ctx, nil, func(context.Context) error { return errors.New("block") }), "block")

	errs := make(chan error, 1)
	errs <- errors.New("tls: failed to find any PEM data in certificate input")
	stopped := false
	err := runDevStart(ctx, errs, func(ctx context.Context) error {
		<-ctx.Done()
		stopped = true
		return ctx.Err()
	})
	assert.EqualError(t, err, "dev listener failed to serve: tls: failed to find any PEM data in certificate input")
	assert.True(t, stopped, "the start was stopped and waited for")

	sig, cancel := context.WithCancel(ctx)
	cancel()
	err = runDevStart(sig, make(chan error), func(ctx context.Context) error {
		<-ctx.Done()
		return fmt.Errorf("dev mode: %w", ctx.Err())
	})
	assert.ErrorIs(t, err, errDevInterrupted)
}

func TestDevIdPIssuer(t *testing.T) {
	for _, tt := range []struct {
		ln   config.ListenerBlock
		want string
	}{
		{config.ListenerBlock{Address: "127.0.0.1:8400", TLSDisable: true}, "http://127.0.0.1:8400/dev/idp"},
		{config.ListenerBlock{Address: "0.0.0.0:8400", TLSDisable: true}, "http://127.0.0.1:8400/dev/idp"},
		{config.ListenerBlock{Address: "[::]:8400", TLSDisable: true}, "http://127.0.0.1:8400/dev/idp"},
		{config.ListenerBlock{Address: "localhost:9400", TLSDisable: true}, "http://localhost:9400/dev/idp"},
		{config.ListenerBlock{Address: "127.0.0.1:8400"}, "https://127.0.0.1:8400/dev/idp"},
	} {
		assert.Equal(t, tt.want, devIdPIssuer(tt.ln), tt.ln.Address)
	}
}

// The dev listener serves the dev identity provider under /dev/idp/, at the
// issuer its discovery names, and every other path with the API once dev mode
// opens it. An OpenID Connect client, as the oidc mount's, signs the dev
// person in through it with prompt=none: no page.
func TestDevHandler(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := config.ListenerBlock{Type: "tcp", Address: l.Addr().String(), TLSDisable: true}
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "api") })
	mux, err := newDevMux(api, ln)
	require.NoError(t, err)
	srv := serveOn(t, l, mux)

	ctx := context.Background()
	cfg, err := capoidc.NewConfig(devIdPIssuer(ln), playground.HumanClientID, "", []capoidc.Alg{capoidc.ES256},
		[]string{"http://127.0.0.1/oidc/callback"})
	require.NoError(t, err)
	p, err := capoidc.NewProvider(cfg)
	require.NoError(t, err, "discovery at the issuer")
	t.Cleanup(p.Done)
	v, err := capoidc.NewCodeVerifier()
	require.NoError(t, err)
	req, err := capoidc.NewRequest(time.Minute, "http://127.0.0.1:8251/oidc/callback", capoidc.WithPKCE(v))
	require.NoError(t, err)
	authURL, err := p.AuthURL(ctx, req)
	require.NoError(t, err)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(authURL + "&prompt=none")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	q := loc.Query()
	require.Empty(t, q.Get("error"), q.Get("error_description"))
	tk, err := p.Exchange(ctx, req, q.Get("state"), q.Get("code"))
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, tk.IDToken().Claims(&claims))
	assert.Equal(t, devPerson, claims["sub"], "served before the API opens")

	// A path under the identity provider that isn't clean is not found: the
	// provider's redirect to the cleaned path would drop /dev/idp.
	for _, path := range []string{"/dev/idp//jwks", "/dev/idp/./jwks", "/dev/idp/x/../jwks"} {
		resp, err := noRedirect.Get(srv.URL + path)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, path)
	}

	mux.ready.Store(true)
	for _, path := range []string{"/v1/sys/health", "/dev/idp", "/dev/idpx/jwks", "/"} {
		resp, err := http.Get(srv.URL + path)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, "api", string(body), path)
	}
}
