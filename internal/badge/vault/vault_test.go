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
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/logger"
)

const testAudience = "https://vault.example.com:8200"

// tokenExpiry is read once, so that two calls of platformToken with the same n
// give the same token.
var tokenExpiry = time.Now().Add(time.Hour).Unix()

// platformToken is a token as the platform's file holds one; n tells one from
// another.
func platformToken(n int) string {
	payload, _ := json.Marshal(map[string]any{"aud": testAudience, "exp": tokenExpiry, "n": n})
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

// tokenSession is a token badge, with the token it keeps from its consumer.
type tokenSession interface {
	badge.Badge
	badge.TokenSession
	Token(context.Context) (string, error)
	TokenRefused(context.Context, string) (string, error)
}

func newBadge(t *testing.T, attrs map[string]string, opts badge.Options) tokenSession {
	t.Helper()
	c, err := CustodianType{}.NewCustodian(attrs, opts)
	require.NoError(t, err)
	b, err := c.NewBadge(badge.TypeToken, "warden-seal", map[string]string{"auth_role": "seal-role"})
	require.NoError(t, err)
	return b.(tokenSession)
}

// clientOf is a consumer's HTTP client.
func clientOf(t *testing.T, b badge.TokenSession) *http.Client {
	t.Helper()
	transport, err := b.Transport()
	require.NoError(t, err)
	return &http.Client{Transport: transport}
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
	assert.Equal(t, []badge.Type{"token", "database", "kv", "aws", "gcp", "azure"}, CustodianType{}.Issues())
	_, err = c.NewBadge("ssh", "x", map[string]string{"auth_role": "r"})
	assert.EqualError(t, err, "internal: no ssh badge")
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
		token, err := b.(tokenSession).Token(t.Context())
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

	// A consumer's own client reaches the server with the same settings.
	resp, err := clientOf(t, b).Get(srv.URL)
	require.NoError(t, err)
	resp.Body.Close()

	attrs["tls_server_name"] = "example.com" // the name in httptest's certificate
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	require.NoError(t, err)
	attrs["tls_server_name"] = "other.internal"
	_, err = newBadge(t, attrs, badge.Options{}).Token(t.Context())
	assert.ErrorContains(t, err, "other.internal")
}

// consumed is a vault server that a consumer calls, and that takes one token
// only, or none. It is a transport, for a test's fake clock.
type consumed struct {
	takes    string
	code     int // of an answer to a token it takes
	location string
	logins   int
	fail     bool // whether a login fails

	mu      sync.Mutex // a revocation may come beside a call
	calls   []string
	revoked []string
	open    int // the answers whose body isn't closed
}

func (s *consumed) RoundTrip(r *http.Request) (*http.Response, error) {
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		body = string(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := func(code int, text string) (*http.Response, error) {
		s.open++
		return &http.Response{
			StatusCode: code, Request: r, Header: http.Header{"Location": {s.location}},
			Body: struct {
				io.Reader
				io.Closer
			}{strings.NewReader(text), closer(func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.open--
			})},
		}, nil
	}
	switch {
	case r.URL.Path == "/v1/auth/cert/login" && s.fail:
		return answer(503, "")
	case r.URL.Path == "/v1/auth/cert/login":
		s.logins++
		return answer(200, fmt.Sprintf(`{"auth":{"client_token":"hvs.%d","lease_duration":60}}`, s.logins))
	}
	token := r.Header.Get("X-Vault-Token")
	if r.URL.Path == "/v1/auth/token/revoke-self" {
		s.revoked = append(s.revoked, token)
		return answer(204, "")
	}
	s.calls = append(s.calls, fmt.Sprintf("%s %s %s %s", r.Method, r.URL, token, body))
	if token != s.takes {
		return answer(403, "refused")
	}
	return answer(s.code, "taken")
}

type closer func()

func (c closer) Close() error { c(); return nil }

// newConsumed is a consumer's client for s, and the badge under it.
func newConsumed(tb testing.TB, s http.RoundTripper) (*http.Client, *tokenBadge) {
	tb.Helper()
	made, err := CustodianType{}.NewCustodian(map[string]string{
		"auth_method": "client_cert", "address": "https://vault.example.com:8200", "auth_mount": "cert",
		"tls_client_cert": "/tls.crt", "tls_client_key": "/tls.key",
	}, badge.Options{})
	require.NoError(tb, err)
	c := made.(*custodian)
	c.conn = &connection{http: &http.Client{Transport: s}, consumers: s}
	b, err := c.NewBadge(badge.TypeToken, "warden-seal", map[string]string{"auth_role": "seal-role"})
	require.NoError(tb, err)
	transport, err := b.(badge.TokenSession).Transport()
	require.NoError(tb, err)
	return &http.Client{Transport: transport}, b.(*tokenBadge)
}

// Each request of a consumer carries the token of the moment, whatever its
// client put there, across the token's expiry.
func TestTransport_SignsRequestsIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &consumed{takes: "hvs.1", code: 200}
		client, _ := newConsumed(t, s)
		send := func() string {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://vault.example.com:8200/v1/transit/encrypt/k", strings.NewReader("plain"))
			require.NoError(t, err)
			req.Header.Set("X-Vault-Token", "hvs.env")
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, "hvs.env", req.Header.Get("X-Vault-Token"), "the consumer's request is not changed")
			answer, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			return fmt.Sprintf("%d %s", resp.StatusCode, answer)
		}
		assert.Equal(t, "200 taken", send())
		assert.Equal(t, "200 taken", send())
		assert.Equal(t, 1, s.logins)
		time.Sleep(time.Minute)
		s.takes = "hvs.2"
		assert.Equal(t, "200 taken", send())
		const call = "PUT https://vault.example.com:8200/v1/transit/encrypt/k "
		assert.Equal(t, []string{call + "hvs.1 plain", call + "hvs.1 plain", call + "hvs.2 plain"}, s.calls)
		assert.Zero(t, s.open)
	})
}

// A token the server refuses is replaced once, and the request sent again whole.
func TestTransport_Refused(t *testing.T) {
	for name, tc := range map[string]struct {
		age    time.Duration // of the token refused
		takes  string
		body   io.Reader
		fail   bool
		ended  bool // whether the request ends as it is refused
		want   int
		calls  int
		logins int
	}{
		"revoked":                {time.Minute / 2, "hvs.2", strings.NewReader("plain"), false, false, 200, 2, 2},
		"revoked, with no body":  {time.Minute / 2, "hvs.2", nil, false, false, 200, 2, 2},
		"by the policy":          {time.Minute / 2, "", strings.NewReader("plain"), false, false, 403, 2, 2},
		"a new token":            {time.Second, "hvs.2", strings.NewReader("plain"), false, false, 403, 1, 1},
		"a body that is spent":   {time.Minute / 2, "hvs.2", io.MultiReader(strings.NewReader("plain")), false, false, 403, 1, 1},
		"no other token":         {time.Minute / 2, "hvs.2", strings.NewReader("plain"), true, false, 403, 1, 1},
		"a request that is over": {time.Minute / 2, "hvs.2", strings.NewReader("plain"), false, true, 403, 1, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &consumed{takes: tc.takes, code: 200}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, b := newConsumed(t, roundTripper(func(r *http.Request) (*http.Response, error) {
				resp, err := s.RoundTrip(r)
				if tc.ended && resp.StatusCode == http.StatusForbidden {
					cancel()
				}
				return resp, err
			}))
			_, err := b.Token(ctx)
			require.NoError(t, err)
			s.fail = tc.fail
			time.Sleep(tc.age)

			transport, err := b.Transport()
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://vault.example.com:8200/v1/transit/encrypt/k", tc.body)
			require.NoError(t, err)
			resp, err := transport.RoundTrip(req)
			require.NoError(t, err, name)
			assert.Equal(t, tc.want, resp.StatusCode, name)
			text, err := io.ReadAll(resp.Body)
			require.NoError(t, err, name)
			assert.NotEmpty(t, text, name+": the answer is whole")
			resp.Body.Close()
			synctest.Wait() // for a sign-in or a revocation nobody waits for
			var revoked []string
			if tc.logins == 2 {
				revoked = []string{"hvs.1"}
			}
			assert.Equal(t, revoked, s.revoked, name+": a token that is replaced is given up")
			assert.Zero(t, s.open, name)
			assert.Len(t, s.calls, tc.calls, name)
			assert.Equal(t, tc.logins, s.logins, name)
			for _, call := range s.calls {
				assert.Equal(t, tc.body != nil, strings.HasSuffix(call, " plain"), name)
			}
		})
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The token goes to the custodian's address and nowhere else, whatever address
// the consumer's client was given, and a request it can't sign in isn't sent.
func TestTransport_NotSent(t *testing.T) {
	s := &consumed{takes: "hvs.1", code: 200}
	client, b := newConsumed(t, s)
	for _, url := range []string{"http://vault.example.com:8200/v1/x", "https://vault.example.com/v1/x", "https://other.example.com:8200/v1/x"} {
		_, err := client.Get(url)
		assert.ErrorContains(t, err, `custodian "vault": badge "token" "warden-seal": a request to `, url)
		assert.ErrorContains(t, err, "the token is for https://vault.example.com:8200 only", url)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	transport, err := b.Transport()
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ended, http.MethodGet, "https://vault.example.com:8200/v1/x", nil)
	require.NoError(t, err)
	_, err = transport.RoundTrip(req)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, s.logins)

	s.code, s.location = 307, "https://other.example.com:8200/v1/x"
	_, err = client.Get("https://vault.example.com:8200/v1/x")
	assert.ErrorContains(t, err, `/v1/x: the server redirects elsewhere (307), which is not followed`)
	assert.Len(t, s.calls, 1)
	assert.Zero(t, s.open)

	b.Forget()
	s.fail = true
	_, err = client.Post("https://vault.example.com:8200/v1/x", "", strings.NewReader("plain"))
	assert.ErrorContains(t, err, `badge "token" "warden-seal": sign-in failed: auth/cert/login: the server answered 503`)
	assert.NotContains(t, strings.Join(s.calls, "\n"), "plain")
}

// What a badge adds to a request of its consumer's, each signature of the
// issuer's among them. It is compared with the transport alone.
func BenchmarkTransport(b *testing.B) {
	answers := roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/auth/cert/login" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"auth":{"client_token":"hvs.1","lease_duration":3600}}`))}, nil
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	client, _ := newConsumed(b, answers)
	for name, transport := range map[string]http.RoundTripper{"alone": answers, "badge": client.Transport} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				req, err := http.NewRequest(http.MethodPut, "https://vault.example.com:8200/v1/transit/sign/k", nil)
				if err != nil {
					b.Fatal(err)
				}
				for pb.Next() {
					if _, err := transport.RoundTrip(req); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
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
