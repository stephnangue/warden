package vaultbadge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

const testAudience = "https://vault.example.com:8200"

// platformToken is a token as the platform's file holds one; n tells one from
// another.
func platformToken(n int) string {
	payload, _ := json.Marshal(map[string]any{"aud": testAudience, "exp": time.Now().Add(time.Hour).Unix(), "n": n})
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(payload) + ".c2ln"
}

// request is what the server was sent.
type request struct {
	method, path string
	header       http.Header
	body         string
}

// server is a vault server that issues hvs.1, hvs.2 and so on, and keeps every
// request. answer replaces its answer to a login when it is set.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	requests []request
	logins   int
	answer   http.HandlerFunc
}

func newServer(t *testing.T, start func(http.Handler) *httptest.Server) *server {
	t.Helper()
	s := &server{}
	s.Server = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, request{r.Method, r.URL.Path, r.Header.Clone(), string(body)})
		login := strings.HasSuffix(r.URL.Path, "/login")
		if login {
			s.logins++
		}
		n, answer := s.logins, s.answer
		s.mu.Unlock()
		switch {
		case login && answer != nil:
			answer(w, r)
		case login:
			fmt.Fprintf(w, `{"auth":{"client_token":"hvs.%d","lease_duration":3600}}`, n)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) respond(h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = h
}

func (s *server) seen() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]request(nil), s.requests...)
}

// attrsFor are a custodian's attributes for the server at address, with a
// token file of its own.
func attrsFor(t *testing.T, address string) map[string]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(platformToken(1)), 0o600))
	return map[string]string{
		"auth_method": "token_file",
		"address":     address,
		"audience":    testAudience,
		"auth_mount":  "kubernetes",
		"token_file":  path,
	}
}

func newBadge(t *testing.T, attrs map[string]string, opts badge.Options) badge.TokenSession {
	t.Helper()
	c, err := CustodianType{}.NewCustodian(attrs, opts)
	require.NoError(t, err)
	b, err := c.NewBadge(badge.TypeToken, "warden-seal", map[string]string{"auth_role": "seal-role"})
	require.NoError(t, err)
	return b.(badge.TokenSession)
}

func TestNewCustodian_Attributes(t *testing.T) {
	good := map[string]string{
		"auth_method": "token_file",
		"address":     "https://vault.example.com:8200",
		"audience":    testAudience,
		"auth_mount":  "kubernetes",
		"token_file":  "/var/run/secrets/warden/vault/token",
	}
	with := func(kv ...string) map[string]string {
		attrs := maps.Clone(good)
		for i := 0; i < len(kv); i += 2 {
			attrs[kv[i]] = kv[i+1]
		}
		return attrs
	}
	for name, tc := range map[string]struct {
		attrs map[string]string
		want  string
	}{
		"no auth_method":         {with("auth_method", ""), "auth_method is required; this release has: client_cert, token_file"},
		"an unknown auth_method": {with("auth_method", "approle"), `unknown auth_method "approle"; this release has: client_cert, token_file`},
		"an unknown attribute":   {with("tls_skip_verify", "true"), "unknown attribute tls_skip_verify; a custodian with auth_method token_file takes address, audience, auth_method, auth_mount, namespace, tls_ca_cert, tls_client_cert, tls_client_key, tls_server_name, token_file"},
		"a certificate alone":    {with("tls_client_cert", "/tls.crt"), "tls_client_cert and tls_client_key go together"},
		"a key alone":            {with("tls_client_key", "/tls.key"), "tls_client_cert and tls_client_key go together"},
		"a relative certificate": {with("tls_client_cert", "tls.crt", "tls_client_key", "/tls.key"), "tls_client_cert: not an absolute path"},
		"a relative key":         {with("tls_client_cert", "/tls.crt", "tls_client_key", "tls.key"), "tls_client_key: not an absolute path"},
		"the key itself":         {with("tls_client_cert", "/tls.crt", "tls_client_key", "-----BEGIN s3cr3t"), "tls_client_key: not an absolute path"},
		"the token itself":       {with("token_file", "eyJ.s3cr3t"), "token_file: not an absolute path"},
		"a token file beside client_cert": {with("auth_method", "client_cert", "tls_client_cert", "/tls.crt", "tls_client_key", "/tls.key"),
			"unknown attribute audience; a custodian with auth_method client_cert takes address, auth_method, auth_mount, namespace, tls_ca_cert, tls_client_cert, tls_client_key, tls_server_name"},
		"no address":              {with("address", ""), "address is required"},
		"no address and no mount": {with("address", "", "auth_mount", ""), "address, auth_mount are required"},
		"no audience":             {with("audience", ""), "audience is required"},
		"http":                    {with("address", "http://vault.example.com:8200"), "address http://vault.example.com:8200: want https; http is for a loopback address only"},
		"a name like a loopback":  {with("address", "http://localhost.example.com"), "want https"},
		"another scheme":          {with("address", "unix:///run/vault.sock"), "address: want a URL"},
		"no scheme":               {with("address", "vault.example.com:8200"), "address: want a URL"},
		"a user in the address":   {with("address", "https://root:pw@vault.example.com"), "address: want a URL such as https://vault.example.com:8200, with no user, query or fragment"},
		"a query":                 {with("address", "https://vault.example.com?x=1"), "address: want a URL"},
		"a mount under auth/":     {with("auth_mount", "auth/kubernetes"), `auth_mount "auth/kubernetes": give the mount's own path, without auth/`},
		"a mount that climbs":     {with("auth_mount", "../sys"), `auth_mount "../sys": want a path`},
		"a leading slash":         {with("auth_mount", "/kubernetes"), `auth_mount "/kubernetes": want a path`},
		"a mount with a query":    {with("auth_mount", "k?x"), `auth_mount "k?x": want a path`},
		"a namespace that breaks": {with("namespace", "a\nb"), `namespace "a\nb": want a path`},
		"a relative CA":           {with("tls_ca_cert", "ca.pem"), "tls_ca_cert: not an absolute path"},
		"a CA over http":          {with("address", "http://127.0.0.1:8200", "tls_ca_cert", "/ca.pem"), "tls_ca_cert needs an https address"},
		"the pod's default token": {with("token_file", "/var/run/secrets/kubernetes.io/serviceaccount/token"), "this is the pod's default token"},
	} {
		c, err := CustodianType{}.NewCustodian(tc.attrs, badge.Options{})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.NotContains(t, err.Error(), "root:pw", name)
		assert.NotContains(t, err.Error(), "s3cr3t", name)
		assert.Nil(t, c, name)
	}

	// No file is read: these paths don't exist.
	for name, attrs := range map[string]map[string]string{
		"the least":          good,
		"everything":         with("namespace", "team/warden/", "auth_mount", "team/jwt/", "tls_ca_cert", "/ca.pem", "tls_server_name", "vault"),
		"http on localhost":  with("address", "http://localhost:8200"),
		"http on 127.0.0.1":  with("address", "http://127.0.0.1:8200/"),
		"http on ::1":        with("address", "http://[::1]:8200"),
		"a path in the URL":  with("address", "https://proxy.example.com/vault/"),
		"an empty namespace": with("namespace", ""),
	} {
		_, err := CustodianType{}.NewCustodian(attrs, badge.Options{})
		assert.NoError(t, err, name)
	}
}

func TestNewBadge_Attributes(t *testing.T) {
	c, err := CustodianType{}.NewCustodian(attrsFor(t, "http://127.0.0.1:1"), badge.Options{})
	require.NoError(t, err)
	_, err = c.NewBadge(badge.TypeToken, "x", nil)
	assert.EqualError(t, err, "auth_role is required")
	for _, name := range []string{"path", "static_role", "audience", "address", "token_file", "auth_mount", "namespace", "tls_ca_cert"} {
		_, err = c.NewBadge(badge.TypeToken, "x", map[string]string{"auth_role": "r", name: "v"})
		assert.EqualError(t, err, "unknown attribute "+name+"; a token badge takes auth_role")
	}
}

// The sign-in, exactly: one login with what the token file holds now, and no
// environment variable that changes where it goes or what it carries.
func TestToken_Login(t *testing.T) {
	for name, value := range map[string]string{
		"VAULT_ADDR": "http://127.0.0.1:1", "VAULT_TOKEN": "hvs.env", "VAULT_NAMESPACE": "env", "BAO_ADDR": "http://127.0.0.1:1", "BAO_TOKEN": "s.env",
	} {
		t.Setenv(name, value)
	}
	srv := newServer(t, httptest.NewServer)
	attrs := attrsFor(t, srv.URL+"/")
	attrs["namespace"] = "team/warden/"
	attrs["auth_mount"] = "team/jwt/"
	b := newBadge(t, attrs, badge.Options{})
	assert.Equal(t, srv.URL, b.Address())
	assert.Equal(t, "team/warden", b.Namespace())
	assert.Empty(t, srv.seen(), "nothing signs in before a token is asked for")

	for range 3 {
		token, err := b.Token(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "hvs.1", token)
	}
	requests := srv.seen()
	require.Len(t, requests, 1)
	r := requests[0]
	assert.Equal(t, http.MethodPost, r.method)
	assert.Equal(t, "/v1/auth/team/jwt/login", r.path)
	assert.JSONEq(t, fmt.Sprintf(`{"role":"seal-role","jwt":%q}`, platformToken(1)), r.body)
	assert.Equal(t, "team/warden", r.header.Get("X-Vault-Namespace"))
	assert.Equal(t, "true", r.header.Get("X-Vault-Request"))
	assert.Empty(t, r.header.Get("X-Vault-Token"))
}

// Two badges of one custodian sign in apart, each as its own role.
func TestToken_EachBadgeSignsInAlone(t *testing.T) {
	srv := newServer(t, httptest.NewServer)
	c, err := CustodianType{}.NewCustodian(attrsFor(t, srv.URL), badge.Options{})
	require.NoError(t, err)
	tokens := map[string]bool{}
	for _, role := range []string{"seal", "signer"} {
		b, err := c.NewBadge(badge.TypeToken, role, map[string]string{"auth_role": role})
		require.NoError(t, err)
		token, err := b.(badge.TokenSession).Token(t.Context())
		require.NoError(t, err)
		tokens[token] = true
		requests := srv.seen()
		assert.Contains(t, requests[len(requests)-1].body, fmt.Sprintf(`"role":%q`, role))
	}
	assert.Len(t, tokens, 2)
}

// The platform replaces its file: each sign-in reads it again.
func TestToken_ReadsTheFileAtEachSignIn(t *testing.T) {
	srv := newServer(t, httptest.NewServer)
	attrs := attrsFor(t, srv.URL)
	b := newBadge(t, attrs, badge.Options{})
	_, err := b.Token(t.Context())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(attrs["token_file"], []byte(platformToken(2)), 0o600))
	b.(badge.Badge).Forget()
	_, err = b.Token(t.Context())
	require.NoError(t, err)
	requests := srv.seen()
	assert.Contains(t, requests[len(requests)-1].body, platformToken(2))
}

// Forget revokes the token with itself.
func TestToken_ForgetRevokes(t *testing.T) {
	srv := newServer(t, httptest.NewServer)
	b := newBadge(t, attrsFor(t, srv.URL), badge.Options{})
	b.(badge.Badge).Forget()
	assert.Empty(t, srv.seen(), "nothing to revoke")
	_, err := b.Token(t.Context())
	require.NoError(t, err)
	b.(badge.Badge).Forget()
	requests := srv.seen()
	require.Len(t, requests, 2)
	assert.Equal(t, "/v1/auth/token/revoke-self", requests[1].path)
	assert.Equal(t, "hvs.1", requests[1].header.Get("X-Vault-Token"))

	// A batch token can't be revoked.
	srv.respond(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"auth":{"client_token":"hvb.x","lease_duration":3600}}`)
	})
	_, err = b.Token(t.Context())
	require.NoError(t, err)
	b.(badge.Badge).Forget()
	assert.Len(t, srv.seen(), 3, "a login and no revocation")
}

// A sign-in that fails says what to look at, and never what the server said,
// the token shown to it or the one it gave.
func TestToken_Failures(t *testing.T) {
	const prefix = `custodian "vault": badge "token" "warden-seal": sign-in failed: `
	const hint = `; check that auth_mount is right, and that its role "seal-role" accepts this token's issuer, subject and audience`
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			fmt.Fprint(w, `{"errors":["what-the-server-said"]}`)
		}
	}
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, s) }
	}
	for name, tc := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"refused":           {status(403), "auth/kubernetes/login: the server answered 403" + hint},
		"a bad request":     {status(400), "auth/kubernetes/login: the server answered 400" + hint},
		"sealed":            {status(503), "auth/kubernetes/login: the server answered 503"},
		"not JSON":          {body("<html>what-the-server-said"), "auth/kubernetes/login: the answer is not the JSON expected"},
		"no token":          {body(`{"auth":{"lease_duration":3600}}`), "auth/kubernetes/login: the answer holds no token"},
		"no auth":           {body(`{"auth":null}`), "auth/kubernetes/login: the answer holds no token"},
		"no lifetime":       {body(`{"auth":{"client_token":"hvs.what-the-server-said"}}`), `auth/kubernetes/login: the token has no lifetime; set one on the role "seal-role"`},
		"a lease in a word": {body(`{"auth":{"client_token":"hvs.what-the-server-said","lease_duration":"x"}}`), "auth/kubernetes/login: the answer is not the JSON expected"},
	} {
		srv := newServer(t, httptest.NewServer)
		srv.respond(tc.answer)
		_, err := newBadge(t, attrsFor(t, srv.URL), badge.Options{}).Token(t.Context())
		assert.EqualError(t, err, prefix+tc.want, name)
	}

	// A lifetime past what a duration holds is capped, not wrapped.
	srv := newServer(t, httptest.NewServer)
	srv.respond(body(`{"auth":{"client_token":"hvs.1","lease_duration":9223372036854775807}}`))
	_, err := newBadge(t, attrsFor(t, srv.URL), badge.Options{}).Token(t.Context())
	assert.NoError(t, err)

	// A vault token in the file is the likely mistake.
	attrs := attrsFor(t, srv.URL)
	require.NoError(t, os.WriteFile(attrs["token_file"], []byte("hvs.stored"), 0o600))
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	assert.EqualError(t, err, prefix+"token_file "+attrs["token_file"]+": want a signed token from the platform (a JWT), not a vault token")
}

// A redirect isn't followed: it would take the proof to another address.
func TestToken_FollowsNoRedirect(t *testing.T) {
	other := newServer(t, httptest.NewServer)
	srv := newServer(t, httptest.NewServer)
	srv.respond(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	})
	_, err := newBadge(t, attrsFor(t, srv.URL), badge.Options{}).Token(t.Context())
	assert.ErrorContains(t, err, "the server redirects elsewhere (307), which is not followed")
	assert.Empty(t, other.seen())
}

// The server is verified against the CA bundle, under the name configured.
func TestToken_TLS(t *testing.T) {
	srv := newServer(t, httptest.NewTLSServer)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))

	attrs := attrsFor(t, srv.URL)
	_, err := newBadge(t, attrs, badge.Options{}).Token(t.Context())
	assert.ErrorContains(t, err, "certificate", "the system's roots don't hold it")

	attrs["tls_ca_cert"] = ca
	b := newBadge(t, attrs, badge.Options{})
	_, err = b.Token(t.Context())
	require.NoError(t, err)

	// A consumer's own client reaches the server with the same settings, and
	// what it changes stays its own.
	conf, err := b.TLS()
	require.NoError(t, err)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	resp.Body.Close()
	conf.InsecureSkipVerify = true
	again, err := b.TLS()
	require.NoError(t, err)
	assert.False(t, again.InsecureSkipVerify)

	attrs["tls_server_name"] = "example.com" // the name in httptest's certificate
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	require.NoError(t, err)
	attrs["tls_server_name"] = "other.internal"
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	assert.ErrorContains(t, err, "other.internal")
}

// Check reads the CA bundle and the token file, and reaches no server.
func TestCustodian_Check(t *testing.T) {
	check := func(attrs map[string]string) error {
		c, err := CustodianType{}.NewCustodian(attrs, badge.Options{})
		require.NoError(t, err)
		warnings, err := c.Check(context.Background())
		assert.Empty(t, warnings)
		return err
	}
	attrs := attrsFor(t, "https://127.0.0.1:1")
	require.NoError(t, check(attrs))

	attrs["tls_ca_cert"] = filepath.Join(t.TempDir(), "ca.pem")
	assert.EqualError(t, check(attrs), "tls_ca_cert "+attrs["tls_ca_cert"]+": no such file")
	require.NoError(t, os.WriteFile(attrs["tls_ca_cert"], []byte("not PEM"), 0o600))
	assert.EqualError(t, check(attrs), "tls_ca_cert "+attrs["tls_ca_cert"]+": holds no PEM certificate")

	delete(attrs, "tls_ca_cert")
	require.NoError(t, os.WriteFile(attrs["token_file"], []byte("s.stored"), 0o600))
	assert.ErrorContains(t, check(attrs), "not a vault token")
}

// Neither the proof nor a token is logged, whatever fails.
func TestToken_LogsNoSecret(t *testing.T) {
	var out bytes.Buffer
	log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.TraceLevel, Format: logger.JSONFormat, Outputs: []io.Writer{&out}},
		logger.GatedWriterConfig{Underlying: &out, InitialState: logger.GateOpen})
	srv := newServer(t, httptest.NewServer)
	attrs := attrsFor(t, srv.URL)
	b := newBadge(t, attrs, badge.Options{Log: log})
	_, err := b.Token(t.Context())
	require.NoError(t, err)

	// The server refuses to revoke a token that is no longer valid. That is
	// news only of one it hadn't refused before.
	refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refuses.Close()
	refused := newBadge(t, attrsFor(t, refuses.URL), badge.Options{Log: log}).(*tokenBadge)
	refused.release("hvs.9", true)
	assert.Empty(t, out.String())
	refused.release("hvs.9", false)
	assert.Contains(t, out.String(), "could not revoke a token")
	assert.NotContains(t, out.String(), "hvs.")
	out.Reset()

	srv.Close()
	b.(badge.Badge).Forget()
	_, err = b.Token(t.Context())
	require.Error(t, err)
	for _, text := range []string{out.String(), err.Error()} {
		assert.NotContains(t, text, "hvs.")
		assert.NotContains(t, text, platformToken(1))
	}
	assert.Contains(t, out.String(), "could not revoke a token")
	assert.Contains(t, out.String(), "sign-in failed, and no valid credential is left")
	assert.Equal(t, 2, strings.Count(out.String(), "warden-seal"), "each line names the badge")
}
