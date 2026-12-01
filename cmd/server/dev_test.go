package server

import (
	"bytes"
	"context"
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
	"github.com/stephnangue/warden/internal/playground"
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

func TestPrintDevBanner_ListenAddr(t *testing.T) {
	result := &core.InitResult{RootToken: "root"}

	var loopback bytes.Buffer
	printDevBanner(&loopback, result, "127.0.0.1:8400", "", false)
	assert.NotContains(t, loopback.String(), "beyond this host's loopback")

	var wide bytes.Buffer
	printDevBanner(&wide, result, "0.0.0.0:9400", "/certs", false)
	assert.Contains(t, wide.String(), "The dev listener binds 0.0.0.0:9400, beyond this host's loopback")
	assert.Contains(t, wide.String(), "export WARDEN_CACERT=/certs/cert.pem")
	assert.Contains(t, wide.String(), "export WARDEN_ADDR=https://127.0.0.1:9400")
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
// issuer its discovery names, and every other path with the API. An OpenID
// Connect client, as the oidc mount's, signs the dev person in through it with
// prompt=none: no page.
func TestDevHandler(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := config.ListenerBlock{Type: "tcp", Address: l.Addr().String(), TLSDisable: true}
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "api") })
	h, err := devHandler(api, ln)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(h)
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)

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
	assert.Equal(t, devPerson, claims["sub"])

	for _, path := range []string{"/v1/sys/health", "/dev/idp", "/dev/idpx/jwks", "/"} {
		resp, err := http.Get(srv.URL + path)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, "api", string(body), path)
	}
}
