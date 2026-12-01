//go:build e2e

package helpers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/api/dpop"
	clihelpers "github.com/stephnangue/warden/cmd/helpers"
	"github.com/stephnangue/warden/internal/playground"
)

// HumanIdP is the playground's authorization server on a free loopback port:
// an OpenID Connect provider people sign in to without being asked anything,
// as whoever the login_hint names among People. The e2e cluster's nodes run
// on this host, so they reach it.
type HumanIdP struct {
	URL string
	as  *playground.AuthServer
}

// StartHumanIdP serves an identity provider signing in people (subject to
// extra ID token claims) until the test ends. opts edit its configuration
// (the acr values people reach, whether it ignores requests for a new
// sign-in).
func StartHumanIdP(t *testing.T, people map[string]map[string]any, opts ...func(*playground.AuthServerConfig)) *HumanIdP {
	t.Helper()
	return StartHumanIdPAt(t, "", people, opts...)
}

// StartHumanIdPAt is StartHumanIdP listening at addr (host:port), so that a
// config can name the IdP before it runs (FreeLoopbackAddr); "" picks a free
// port.
func StartHumanIdPAt(t *testing.T, addr string, people map[string]map[string]any, opts ...func(*playground.AuthServerConfig)) *HumanIdP {
	t.Helper()
	var h atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Load().(http.Handler).ServeHTTP(w, r)
	}))
	if addr != "" {
		l, err := net.Listen("tcp", addr)
		require.NoError(t, err)
		require.NoError(t, srv.Listener.Close())
		srv.Listener = l
	}
	srv.Start()
	t.Cleanup(srv.Close)
	idp, err := playground.NewIdP(srv.URL)
	require.NoError(t, err)
	cfg := playground.AuthServerConfig{
		IdP: idp,
		// The token exchange is not used here; its keys are fetched lazily.
		WardenIssuer:  "https://warden.invalid",
		WardenJWKSURL: "https://warden.invalid/jwks",
		Audiences:     []string{"unused"},
		People:        people,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	as, err := playground.NewAuthServer(cfg)
	require.NoError(t, err)
	h.Store(as.Handler())
	return &HumanIdP{URL: srv.URL, as: as}
}

// StartSession records that person signed in at the identity provider at at,
// as an earlier sign-in would: the next login reuses that session unless it
// asks for a new one.
func (i *HumanIdP) StartSession(person string, at time.Time) {
	i.as.StartSession(person, at)
}

// OIDCMountConfig is the config of an oidc auth mount signing people in at
// idp, with extra merged over it: a public client (PKCE), ES256 ID tokens,
// the warden CLI's loopback redirect on any port, and the roles and groups
// claims published as facts.
func OIDCMountConfig(idp *HumanIdP, extra map[string]any) map[string]any {
	cfg := map[string]any{
		"oidc_discovery_url":    idp.URL,
		"client_id":             playground.HumanClientID,
		"client_auth":           "none",
		"supported_algs":        []string{"ES256"},
		"allowed_redirect_uris": []string{"http://localhost/oidc/callback"},
		"facts":                 map[string]any{"roles": "roles", "groups": "groups"},
		"session_ttl":           "1h",
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

// UnresolvedWardenToken is an X-Warden-Token that resolves to nothing: for the
// tests of a gate that looks at which headers are present before any of them
// is resolved.
const UnresolvedWardenToken = "wdt.e2e-resolves-to-nothing"

// BearerTicket signs DefaultPerson in, with warden login -no-store, at a new
// oidc mount whose tickets are bearer (DPoP off), so a plain X-Warden-Token
// header carries one with no proof, and grants that person, through the
// mount, each of roles, which must exist. It is the operator credential of a
// test that needs one which resolves and isn't the root token: it holds the
// roles granted here and no other. The mount and its groups go when the test
// ends.
func BearerTicket(t *testing.T, port int, roles ...string) string {
	t.Helper()
	idp := StartHumanIdP(t, nil)
	mount := UniqueMount("e2e-ticket")
	EnableAuth(t, port, "", mount, "oidc", OIDCMountConfig(idp, map[string]any{"dpop_enabled": false}))
	for _, role := range roles {
		GrantInNS(t, port, "", mount, role, Rule{"sub": {playground.DefaultPerson}})
		t.Cleanup(func() {
			NSRequestBestEffort(port, "", "DELETE", "sys/identity/group/"+GrantGroup(mount, role)+"?type=virtual")
		})
	}
	run := OIDCLogin(t, port, t.TempDir(), playground.DefaultPerson, nil, nil, "-path="+mount, "-no-store")
	require.NoError(t, run.Err, run.Stderr)
	ticket := strings.TrimSpace(run.Stdout)
	require.NotEmpty(t, ticket, run.Stderr)
	return ticket
}

// UniqueMount returns a mount path no earlier run left behind.
func UniqueMount(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// LoginRun is what warden login printed and how it ended.
type LoginRun struct {
	Stdout, Stderr string
	Err            error
}

// loginDeadline bounds one warden login run: the browser leg takes a second,
// so a login still running after this is stuck, and is killed.
const loginDeadline = 90 * time.Second

// OIDCLogin runs warden login against the node at port with HOME at home (so
// sessions are the test's own), as the browser would: it reads the
// authorization URL the CLI prints (-no-browser), calls beforeBrowser if set,
// opens the URL signed in as person, and follows the identity provider's
// redirect to the CLI's listener. args are extra flags; env overlays the
// environment (WARDEN_TOKEN and WARDEN_ROLE are cleared unless env sets them).
//
// beforeBrowser runs off the test goroutine, so it reports a failure as an
// error rather than failing the test: the login is then killed and the error
// fails the test here. A login never outlives loginDeadline nor the test.
func OIDCLogin(t *testing.T, port int, home, person string, env map[string]string, beforeBrowser func() error, args ...string) LoginRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), loginDeadline)
	defer cancel()
	flags := []string{"login", "-no-browser", "-callback-port=0", "-timeout=" + loginDeadline.String()}
	cmd := exec.CommandContext(ctx, WardenBin(), append(flags, args...)...)
	cmd.WaitDelay = 5 * time.Second
	// The session's key is kept in its file, never in the keychain of
	// whoever runs the suite, and SessionTicket reads it from there.
	cmd.Env = append(cmd.Environ(), "WARDEN_SKIP_VERIFY=true", "WARDEN_ADDR="+NodeURL(port), "HOME="+home,
		"WARDEN_TOKEN=", "WARDEN_ROLE=", "WARDEN_NAMESPACE=", clihelpers.EnvSessionKeystore+"="+clihelpers.KeyStoreFile)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	pipe, err := cmd.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	var stderr bytes.Buffer
	var browser sync.WaitGroup
	var browserErr error
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		line := scanner.Text()
		stderr.WriteString(line + "\n")
		u := strings.TrimSpace(line)
		if strings.HasPrefix(u, "http") && strings.Contains(u, "/authorize?") {
			browser.Add(1)
			go func() {
				defer browser.Done()
				if beforeBrowser != nil {
					if err := beforeBrowser(); err != nil {
						browserErr = err
						cancel()
						return
					}
				}
				openAsBrowser(u, person)
			}()
		}
	}
	err = cmd.Wait()
	browser.Wait()
	require.NoError(t, browserErr, "before opening the sign-in URL")
	require.NoError(t, ctx.Err(), "warden login still running after %s:\n%s", loginDeadline, stderr.String())
	return LoginRun{Stdout: stdout.String(), Stderr: stderr.String(), Err: err}
}

// FailOver makes the leader at port step down and waits for a leader, which
// it returns. It reports failures as errors, for use off the test goroutine
// (OIDCLogin's beforeBrowser).
func FailOver(port int) (int, error) {
	if out, err := runScript(filepath.Join(E2EDir(), "tools", "step_down.sh"), fmt.Sprintf("%d", port)); err != nil {
		return 0, fmt.Errorf("step_down.sh: %v\n%s", err, out)
	}
	for range 30 {
		for _, p := range NodePorts {
			if status, _ := TryRequest("GET", NodeURL(p)+"/v1/sys/health", nil, ""); status == http.StatusOK {
				return p, nil
			}
		}
		time.Sleep(time.Second)
	}
	return 0, errors.New("no leader within 30s of the step-down")
}

// openAsBrowser opens the authorization URL signed in as person; the default
// client follows the redirect to the CLI's loopback listener.
func openAsBrowser(authURL, person string) {
	if person != "" {
		authURL += "&login_hint=" + url.QueryEscape(person)
	}
	if resp, err := http.Get(authURL); err == nil {
		resp.Body.Close()
	}
}

// SessionTicket returns the ticket of the only session saved under home. A
// ticket bound to a key is recorded with it, so every request presenting it
// on X-Warden-Token is signed as the warden CLI signs it (signBoundTicket).
func SessionTicket(t *testing.T, home string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, ".warden", "sessions", "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1, "one session saved")
	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	var s struct {
		Token    string `json:"token"`
		Role     string `json:"role"`
		KeyStore string `json:"key_store"`
		Key      string `json:"key"`
	}
	require.NoError(t, json.Unmarshal(data, &s))
	require.True(t, strings.HasPrefix(s.Token, "wdt."), "a ticket")
	switch s.KeyStore {
	case "":
	case clihelpers.KeyStoreFile:
		raw, err := base64.RawURLEncoding.DecodeString(s.Key)
		require.NoError(t, err)
		k, err := dpop.ParseKey(raw)
		require.NoError(t, err)
		boundKeys.Store(s.Token, k)
	default:
		t.Fatalf("the session keeps its key in %q: e2e logins keep it in the file", s.KeyStore)
	}
	return s.Token
}

// SessionExpiry returns when the only session saved under home expires, as
// the server said at login.
func SessionExpiry(t *testing.T, home string) time.Time {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, ".warden", "sessions", "*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1, "one session saved")
	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	var s struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	require.NoError(t, json.Unmarshal(data, &s))
	require.False(t, s.ExpiresAt.IsZero(), "the session records its expiry")
	return s.ExpiresAt
}

// boundKeys holds the key of every bound ticket SessionTicket read.
var boundKeys sync.Map

// signBoundTicket signs r as the warden CLI does when it presents, on
// X-Warden-Token, a ticket whose key SessionTicket recorded. A ticket it does
// not know (a forged one, a bearer one) goes as it is, and so does a request
// that brings its own proof (SignedTicketHeaders): a replay, or a tampered
// one.
func signBoundTicket(r *http.Request) {
	ticket := r.Header.Get("X-Warden-Token")
	if ticket == "" || r.Header.Get(dpop.HeaderName) != "" {
		return
	}
	if k, ok := boundKeys.Load(ticket); ok {
		clihelpers.ProofSigner(r.URL.Scheme+"://"+r.URL.Host, k.(*dpop.Key), ticket)(r)
	}
}

// SignedTicketHeaders returns headers for a request of method to rawURL with
// body, presenting the bound ticket with a proof signed at iat as the warden
// CLI signs one: headers, X-Warden-Token, the Content-Type DoRequest adds to a
// body, and DPoP. Sending them again replays the proof; sending them with
// another request tampers with it.
func SignedTicketHeaders(t *testing.T, ticket, method, rawURL string, headers map[string]string, body string, iat time.Time) map[string]string {
	t.Helper()
	k, ok := boundKeys.Load(ticket)
	require.True(t, ok, "the ticket is bound to a key SessionTicket recorded")
	// Canonical names, as the request carries them and the signer reads them.
	out := map[string]string{"X-Warden-Token": ticket}
	for name, v := range headers {
		out[http.CanonicalHeaderKey(name)] = v
	}
	if body != "" && out["Content-Type"] == "" {
		out["Content-Type"] = "application/json"
	}
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	get := func(name string) string { return out[http.CanonicalHeaderKey(name)] }
	proof, err := k.(*dpop.Key).Sign(dpop.Claims{
		Method:   method,
		URL:      u.Scheme + "://" + u.Host + u.EscapedPath(),
		IssuedAt: iat,
		ATH:      dpop.Hash([]byte(ticket)),
		Context: &dpop.Context{
			Role:        get(api.RoleHeaderName),
			Namespace:   get(api.NamespaceHeaderName),
			Provider:    get(api.ProviderHeaderName),
			Request:     get(api.RequestHeaderName),
			ContentType: get("Content-Type"),
			Query:       dpop.Hash([]byte(u.RawQuery)),
			Body:        dpop.Hash([]byte(body)),
		},
	})
	require.NoError(t, err)
	out[dpop.HeaderName] = proof
	return out
}

// ProofID is the id the audit log records for proof: a truncated hash of its
// jti.
func ProofID(t *testing.T, proof string) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c struct {
		JTI string `json:"jti"`
	}
	require.NoError(t, json.Unmarshal(payload, &c))
	return dpop.Hash([]byte(c.JTI))[:16]
}

// SessionCLI runs a warden command against the node at port with the
// session saved under home: no WARDEN_TOKEN, so the session is the
// credential.
func SessionCLI(t *testing.T, port int, home string, env map[string]string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	all := map[string]string{"HOME": home, "WARDEN_TOKEN": "", "WARDEN_ROLE": "", "WARDEN_NAMESPACE": ""}
	for k, v := range env {
		all[k] = v
	}
	return WardenCLISplitWithPort(t, port, all, args...)
}

// TicketRequest makes a request to the node at port presenting ticket on
// X-Warden-Token, with extra headers.
func TicketRequest(t *testing.T, method, path string, port int, ticket string, headers map[string]string) (int, []byte) {
	t.Helper()
	h := map[string]string{"X-Warden-Token": ticket}
	for k, v := range headers {
		h[k] = v
	}
	return DoRequest(t, method, fmt.Sprintf("%s/v1/%s", NodeURL(port), path), h, "")
}

// TicketRole is a role list_roles returns.
type TicketRole struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Skill    string `json:"skill"`
	URL      string `json:"url"`
}

// TicketListRoles calls list_roles on the MCP discovery server of the node at
// port, presenting ticket on X-Warden-Token.
func TicketListRoles(t *testing.T, port int, ticket string) []TicketRole {
	t.Helper()
	roles, _ := TicketListRolesInNS(t, port, "", ticket)
	return roles
}

// TicketListRolesInNS calls list_roles on the MCP discovery server of
// namespace (root when empty) of the node at port, presenting ticket on
// X-Warden-Token, and returns the roles and the warnings.
func TicketListRolesInNS(t *testing.T, port int, namespace, ticket string) ([]TicketRole, []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	endpoint := NodeURL(port) + "/v1/sys/mcp"
	if namespace != "" {
		endpoint = NodeURL(port) + "/v1/" + strings.Trim(namespace, "/") + "/sys/mcp"
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-human", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{Transport: headerTransport{
			base:   &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // self-signed e2e cert
			header: "X-Warden-Token",
			value:  ticket,
		}},
		DisableStandaloneSSE: true,
	}, nil)
	require.NoError(t, err, "connect to /v1/sys/mcp with a ticket")
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_roles"})
	require.NoError(t, err)
	require.False(t, res.IsError, "list_roles: %v", res.Content)
	raw, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var out struct {
		Roles    []TicketRole `json:"roles"`
		Warnings []string     `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal(raw, &out))
	return out.Roles, out.Warnings
}

// headerTransport sets one header on every request, and signs it when it
// presents a bound ticket (signBoundTicket).
type headerTransport struct {
	base          http.RoundTripper
	header, value string
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(h.header, h.value)
	signBoundTicket(r)
	return h.base.RoundTrip(r)
}
