//go:build e2e

package fullchain

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// gitlab is the second of the two providers whose credential extractor is
// selected per request rather than per mount, and github_test.go notes its REST
// leg had never been driven end to end. It is also the only provider here that
// mints through a driver calling a real API, so the recording upstream stands in
// for GitLab itself: the source's gitlab_address and the mount's both point at
// it, and a handler answers the mint POST.
//
// That is what makes the keyless row below possible at all. Its point is the
// join no driver test can reach — a personal access token that exists only
// inside Vault travelling through federation, a KV read and MintFromSecret to
// authenticate a mint, whose result then comes back out as the credential the
// provider injects. Each half is covered in isolation; only a full chain shows
// them meeting.
//
// Unlike github, gitlab cannot borrow a local source: gitlab_access_token
// validates that its source is a gitlab one, so both rows here mint for real.
// The two differ only in where the driver's token comes from — inline config, or
// the chain — which is exactly the comparison worth drawing.

const (
	// The token the driver authenticates its mint with on the inline row.
	gitlabInlinePAT = "e2e-gl-inline-not-a-real-pat"

	// Written to secret/data/e2e/gitlab-pat by setup.sh, and the token the
	// driver authenticates with on the keyless row. It appears in no spec or
	// source config anywhere, so an assertion on it can only pass if the whole
	// chain ran.
	gitlabChainedPAT = "e2e-gl-chained-not-a-real-pat"

	// What the stand-in API returns from the mint call. Also present in no
	// config: it is minted, not stored.
	gitlabMintedToken = "glpat-e2e-minted-not-a-real-token"

	gitlabProjectID = "42"
	gitlabMintPath  = "/api/v4/projects/" + gitlabProjectID + "/access_tokens"

	// Test-local, the source included, for the reason credential_chaining_test.go
	// gives: a killed run skips t.Cleanup, and a spec left hanging off a shared
	// source would block that source from being deleted, failing the next run's
	// setup before it reaches the cleanup that would have cleared it.
	gitlabChainSecretSpec = "fc-gl-pat-from-vault"
	gitlabChainSource     = "fc-gl-keyless-src"
	gitlabChainSpec       = "fc-gl-keyless-cred"
	gitlabChainAgentRole  = "fc-gl-keyless-agent"

	// The cache row's own chain. It cannot share the keyless row's resources:
	// its source must carry secret_cache_ttl, and it needs two consuming specs
	// where that row needs one.
	gitlabCacheSecretSpec = "fc-gl-cache-pat-from-vault"
	gitlabCacheSource     = "fc-gl-cache-src"
	gitlabCacheSpecA      = "fc-gl-cache-cred-a"
	gitlabCacheSpecB      = "fc-gl-cache-cred-b"
	gitlabCacheAgentRoleA = "fc-gl-cache-agent-a"
	gitlabCacheAgentRoleB = "fc-gl-cache-agent-b"

	// What the Vault secret is rotated to mid-test on the cache row. Like the
	// seeded value, it appears in no config anywhere.
	gitlabRotatedPAT = "e2e-gl-rotated-not-a-real-pat"

	// Where setup.sh seeds the chained token in the harness Vault, as a KV2
	// data path. The cache row writes here to simulate a rotation happening at
	// the source, behind Warden's back.
	gitlabPATVaultPath = "secret/data/e2e/gitlab-pat"

	// --- oauth2 chaining ---

	// The application id a keyless oauth2 source authenticates as. Written to the
	// store beside its secret and absent from every config, because the two
	// authenticate as a pair and a chained source is refused either half.
	gitlabApplicationID = "e2e-gl-app-id"

	// Written to secret/data/e2e/gitlab-app-secret by setup.sh. Where the pat
	// rows' chained value authenticates the mint directly, this one is spent on
	// the token grant, and the bearer that grant returns authenticates the mint.
	gitlabChainedAppSecret = "e2e-gl-app-secret-not-a-real-secret"

	// What the stand-in grants for the seeded secret, and for the rotated one.
	// Neither is in any config: like the minted token, they are issued.
	gitlabAppBearer        = "e2e-gl-bearer-for-seeded-secret"
	gitlabRotatedAppBearer = "e2e-gl-bearer-for-rotated-secret"

	// What the application secret is rotated to mid-test on the oauth2 cache row.
	gitlabRotatedAppSecret = "e2e-gl-rotated-app-secret-not-a-real-secret"

	gitlabTokenPath          = "/oauth/token"
	gitlabAppSecretVaultPath = "secret/data/e2e/gitlab-app-secret"

	// The oauth2 rows' own chains, test-local for the same reason the pat ones are.
	gitlabOAuthSecretSpec = "fc-gl-oauth-secret-from-vault"
	gitlabOAuthSource     = "fc-gl-oauth-keyless-src"
	gitlabOAuthSpec       = "fc-gl-oauth-keyless-cred"
	gitlabOAuthAgentRole  = "fc-gl-oauth-keyless-agent"

	gitlabOAuthCacheSecretSpec = "fc-gl-oauth-cache-secret-from-vault"
	gitlabOAuthCacheSource     = "fc-gl-oauth-cache-src"
	gitlabOAuthCacheSpecA      = "fc-gl-oauth-cache-cred-a"
	gitlabOAuthCacheSpecB      = "fc-gl-oauth-cache-cred-b"
	gitlabOAuthCacheAgentRoleA = "fc-gl-oauth-cache-agent-a"
	gitlabOAuthCacheAgentRoleB = "fc-gl-oauth-cache-agent-b"
)

// setupGitLabEnv builds the mount and its inline source, per test rather than
// once for the package.
//
// The ordering is the reason. Creating a spec test-mints it, and gitlab's mint is
// a real API call, so the stand-in has to be answering before the spec is
// written — and the handler that answers it belongs to a test, not to the
// package. Every other provider mints from a local source that calls nothing, so
// none of them has this constraint and all of them are set up in ensureEnv.
//
// Recorded traffic is cleared last: setup's own calls — the source's auth check,
// the spec's test-mint — would otherwise be counted against the row's
// expectations.
func setupGitLabEnv(t *testing.T) h.ProviderEnv {
	t.Helper()

	serveGitLabMint(t)

	env := buildGitLabEnv(upstream.URL)
	h.SetupFullChainProvider(t, leaderPort, upstream.URL, env)
	t.Cleanup(func() { h.TeardownFullChainProviderBestEffort(leaderPort, env) })

	upstream.Reset()
	return env
}

// buildGitLabEnv needs the upstream's URL for the source config, not just the
// mount config, since the driver calls it to mint.
func buildGitLabEnv(upstreamURL string) h.ProviderEnv {
	return h.ProviderEnv{
		Mount:      "fc-gitlab",
		Type:       "gitlab",
		URLKey:     "gitlab_address",
		CredType:   "gitlab_access_token",
		SourceType: "gitlab",
		SourceConfig: map[string]string{
			"gitlab_address":        upstreamURL,
			"auth_method":           "pat",
			"personal_access_token": gitlabInlinePAT,
		},
		CredConfig: map[string]string{
			"mint_method":  "project_access_token",
			"project_id":   gitlabProjectID,
			"token_name":   "warden-e2e",
			"scopes":       "api",
			"access_level": "30",
			"ttl":          "24h",
		},
	}
}

// serveGitLabMint makes the upstream answer the driver's mint call, and leave
// every other path to the default probe response so the proxied request still
// behaves like every other row's.
func serveGitLabMint(t *testing.T) {
	t.Helper()
	upstream.SetHandler(t, answerGitLabMint)
}

func answerGitLabMint(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == gitlabMintPath {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":99,"token":"` + gitlabMintedToken + `"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// findGitLabMint returns the mint call the driver made, failing if it never
// happened — which is the interesting failure on the keyless row, since a chain
// that broke before the driver ran would otherwise present only as a 5xx.
func findGitLabMint(t *testing.T) h.UpstreamRequest {
	t.Helper()
	for _, req := range upstream.Requests() {
		if req.Method == http.MethodPost && req.Path == gitlabMintPath {
			return req
		}
	}
	t.Fatalf("upstream never received the mint call %s %s", http.MethodPost, gitlabMintPath)
	return h.UpstreamRequest{}
}

// TestGitLab_RESTLegInjectsMintedToken drives the REST half of the mount that
// github_test.go records as uncovered, and pins the inline baseline the keyless
// row is measured against: the driver authenticates its mint with the token in
// source config, and the token it mints back comes out as a Bearer credential.
//
// Three upstream calls, where every other provider here makes one. Unlike them
// the mint is itself a request, and an inline source makes two: constructing the
// driver checks the token it was configured with, then the mint spends it, then
// the proxied request goes out. The keyless row below makes two, and the missing
// one is that construction check — a chained source has no token to check yet.
//
// The Bearer value is minted rather than stored, so it can only be right if the
// mint response was actually parsed and carried through.
func TestGitLab_RESTLegInjectsMintedToken(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)

	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentCertPEM: agentCert(t),
		Bearer:       h.FullChainUserJWT(t),
		Role:         gitlabEnv.CertRole(),
	})

	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 3,
	})

	if got := findGitLabMint(t).Header.Get("PRIVATE-TOKEN"); got != gitlabInlinePAT {
		t.Errorf("mint call authenticated with %q, want the source's inline token %q", got, gitlabInlinePAT)
	}
}

// gitlabListingPath names a project by its path, as one escaped segment:
// GitLab answers 404 when team%2Fproject arrives as team/project.
const gitlabListingPath = "/api/v4/projects/team%2Fproject/merge_requests"

// gitlabListingCalls returns the recorded calls to the listing, in order.
func gitlabListingCalls() []h.UpstreamRequest {
	var found []h.UpstreamRequest
	for _, req := range upstream.Requests() {
		if req.Method == http.MethodGet && req.Path == "/api/v4/projects/team/project/merge_requests" {
			found = append(found, req)
		}
	}
	return found
}

// gitlabChainOpts presents the REST row's two principals under the cert role,
// for a request written out in full.
func gitlabChainOpts(t *testing.T, env h.ProviderEnv, requestURI string, headers map[string]string) h.ChainOpts {
	t.Helper()
	return h.ChainOpts{
		AgentCertPEM: agentCert(t),
		Bearer:       h.FullChainUserJWT(t),
		Role:         env.CertRole(),
		RequestURI:   requestURI,
		Headers:      headers,
	}
}

// TestGitLab_EscapedPathReachesUpstream: the escaped slash in a project path
// reaches GitLab as the client sent it, however the request names its mount
// and role, and through a standby, which forwards the request to the leader.
func TestGitLab_EscapedPathReachesUpstream(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	gateway := "/v1/" + gitlabEnv.Mount + "/gateway"

	for _, tc := range []struct {
		name    string
		port    func(*testing.T) int
		uri     string
		headers map[string]string
	}{
		{"role header", currentLeaderPort, gateway + gitlabListingPath, nil},
		{"role header over the role in the path", currentLeaderPort,
			"/v1/" + gitlabEnv.Mount + "/role/another/gateway" + gitlabListingPath, nil},
		{"provider header", currentLeaderPort, "/v1" + gitlabListingPath,
			map[string]string{"X-Warden-Provider": gitlabEnv.Mount}},
		{"through a standby", standbyPort, gateway + gitlabListingPath, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream.Reset()
			status, body, _ := h.ChainRequest(t, tc.port(t), gitlabEnv, gitlabChainOpts(t, gitlabEnv, tc.uri, tc.headers))
			if status != http.StatusOK {
				t.Fatalf("status %d: %s", status, body)
			}
			calls := gitlabListingCalls()
			if len(calls) != 1 {
				t.Fatalf("upstream received %d calls to the listing, want 1", len(calls))
			}
			if calls[0].RequestURI != gitlabListingPath {
				t.Errorf("upstream received %q, want %q", calls[0].RequestURI, gitlabListingPath)
			}
		})
	}
}

// TestGitLab_PagedListingIsFollowedThroughTheGateway: GitLab's Link names
// GitLab's own address. Warden rewrites it onto its external base, so a
// client that follows rel="next" stays on the gateway, and the second page
// keeps the escaped project path too.
func TestGitLab_PagedListingIsFollowedThroughTheGateway(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.RequestURI == gitlabListingPath {
			w.Header().Set("Link", "<"+upstream.URL+gitlabListingPath+"?page=2>; rel=\"next\"")
		}
		answerGitLabMint(w, r)
	})
	// Links are rewritten onto Warden's external base, the protected-resource
	// resource_url.
	h.EnableProtectedResourceMetadata(t, leaderPort)
	t.Cleanup(func() { h.DisableProtectedResourceMetadata(t, leaderPort) })

	gateway := "/v1/" + gitlabEnv.Mount + "/gateway"
	status, body, header := h.ChainRequest(t, leaderPort, gitlabEnv, gitlabChainOpts(t, gitlabEnv, gateway+gitlabListingPath, nil))
	if status != http.StatusOK {
		t.Fatalf("first page: status %d: %s", status, body)
	}
	next := h.UserLegResourceURL + gateway + gitlabListingPath + "?page=2"
	if got, want := header.Get("Link"), "<"+next+">; rel=\"next\""; got != want {
		t.Fatalf("Link = %q, want %q", got, want)
	}

	// Follow it where it points.
	u, err := url.Parse(next)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	upstream.Reset()
	status, body, _ = h.ChainRequest(t, port, gitlabEnv, gitlabChainOpts(t, gitlabEnv, u.RequestURI(), nil))
	if status != http.StatusOK {
		t.Fatalf("next page: status %d: %s", status, body)
	}
	calls := gitlabListingCalls()
	if len(calls) != 1 {
		t.Fatalf("upstream received %d calls to the listing, want 1", len(calls))
	}
	if want := gitlabListingPath + "?page=2"; calls[0].RequestURI != want {
		t.Errorf("upstream received %q, want %q", calls[0].RequestURI, want)
	}
}

// gitlabChainConsumer names one consuming spec and the agent role, granted at
// the JWT mount, bound to it, for setupGitLabChain.
type gitlabChainConsumer struct {
	spec, role string
}

// setupGitLabChain builds a keyless chain: a source holding no token, naming a
// spec that reads one out of Vault, and one consuming spec plus agent role per
// entry in consumers. cacheTTL, when non-empty, becomes the source's
// secret_cache_ttl, so every consumer under it shares the fetched token for
// that long.
//
// Order is load-bearing both ways — a source naming a secret_spec that does not
// exist is refused at create, and a referenced spec cannot be deleted while
// something names it — so cleanup runs consumer-first, and the same order clears
// whatever a killed run left behind.
// gitlabChainMode describes what a keyless source chains and how it spends it.
// The two modes differ only in which secret is fetched and which config keys the
// source carries; everything else about the chain is identical, which is the point
// worth holding constant between the pat rows and the oauth2 ones.
type gitlabChainMode struct {
	secretPath  string // KV2 path setup.sh seeded
	secretField string // which field of that secret holds the value
	authConfig  string // the source's auth keys, as a JSON fragment
}

var (
	gitlabPATChain = gitlabChainMode{
		secretPath:  "e2e/gitlab-pat",
		secretField: "pat",
		authConfig:  `"auth_method":"pat"`,
	}
	gitlabOAuth2Chain = gitlabChainMode{
		secretPath: "e2e/gitlab-app-secret",
		// secret_field names the secret; the id travels beside it under a
		// conventional key, because the two authenticate as a pair.
		secretField: "application_secret",
		// The source carries neither half — that is what makes one source able to
		// front several applications, since the pair is resolved per mint.
		authConfig: `"auth_method":"oauth2"`,
	}
)

func setupGitLabChain(t *testing.T, gitlabEnv h.ProviderEnv, mode gitlabChainMode, secretSpec, source, cacheTTL string, consumers []gitlabChainConsumer) {
	t.Helper()

	mustWrite := func(method, path, body, what string) {
		t.Helper()
		switch status, resp := h.APIRequest(t, method, path, leaderPort, body); status {
		case 200, 201, 204:
		default:
			t.Fatalf("%s (status %d): %s", what, status, resp)
		}
	}

	clear := func() {
		for _, c := range consumers {
			h.RevokeRole(t, leaderPort, "auth/jwt/", c.role)
			h.APIRequest(t, "DELETE", "sys/cred/specs/"+c.spec, leaderPort, "")
		}
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+source, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+secretSpec, leaderPort, "")
	}
	clear()
	t.Cleanup(clear)

	// The referenced spec. subject_token_source is not optional: a chained secret
	// must be minted as the session-pinned caller, and the store refuses the
	// reference otherwise.
	mustWrite("POST", "sys/cred/specs/"+secretSpec, fmt.Sprintf(`{
		"type":"key_value","source":"vault-fed-e2e","config":{
			"mint_method":"kv2_read","kv2_mount":"secret","secret_path":%q,
			"subject_token_source":"agent_identity"}}`, mode.secretPath),
		"create the referenced secret spec")

	// The keyless source: same address as the inline one, but carrying none of the
	// secret its auth method would normally need — validation rejects a source
	// that keeps one while also naming a chain.
	ttlField := ""
	if cacheTTL != "" {
		ttlField = fmt.Sprintf(`,"secret_cache_ttl":%q`, cacheTTL)
	}
	mustWrite("POST", "sys/cred/sources/"+source, fmt.Sprintf(`{
		"type":"gitlab","config":{
			"gitlab_address":%q,%s,
			"secret_spec":%q,"secret_field":%q%s}}`,
		upstream.URL, mode.authConfig, secretSpec, mode.secretField, ttlField),
		"create the keyless gitlab source")

	for _, c := range consumers {
		// The consuming spec is ordinary: it inherits the chain from its source and
		// carries no chaining config of its own, which is what source-level chaining
		// means.
		mustWrite("POST", "sys/cred/specs/"+c.spec, `{
			"type":"gitlab_access_token","source":"`+source+`","config":{
				"mint_method":"project_access_token","project_id":"`+gitlabProjectID+`",
				"token_name":"warden-e2e-keyless","scopes":"api","access_level":"30","ttl":"24h"}}`,
			"create the keyless consuming spec "+c.spec)

		// The role granted at the JWT mount binds its default spec, so each
		// consumer needs one bound to its own spec instead.
		h.GrantRole(t, leaderPort, "auth/jwt/", c.role,
			h.Role{Policies: []string{gitlabEnv.Policy()}, CredSpec: c.spec}, nil)
	}
}

// setupGitLabKeylessChain builds the single-consumer, uncached chain the
// keyless rows use.
func setupGitLabKeylessChain(t *testing.T, gitlabEnv h.ProviderEnv) {
	t.Helper()
	setupGitLabChain(t, gitlabEnv, gitlabPATChain, gitlabChainSecretSpec, gitlabChainSource, "",
		[]gitlabChainConsumer{{gitlabChainSpec, gitlabChainAgentRole}})
}

// TestGitLab_KeylessChainMintsWithVaultHeldToken is the row this file exists
// for: a source that stores no token still mints.
//
// Both asserted values are absent from every spec and source config — one lives
// only in Vault, the other only in the mint response — so the row fails if any
// link breaks: the federation login, the KV read, the material reaching
// MintFromSecret, the mint itself, or the extractor.
//
// A JWT agent leg rather than the usual certificate, because agent_identity
// forwards the agent's own inbound JWT as the exchange subject and fails closed
// on a cert-authenticated request.
func TestGitLab_KeylessChainMintsWithVaultHeldToken(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)
	setupGitLabKeylessChain(t, gitlabEnv)
	upstream.Reset()

	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: h.GetDefaultJWT(t),
		Role:       gitlabChainAgentRole,
	})

	// Two calls, not the inline row's three: no construction-time auth check,
	// because at construction a chained source has nothing to check with.
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 2,
	})

	// The half a driver test cannot show: the token the mint authenticated with
	// came out of Vault, not out of config.
	mint := findGitLabMint(t)
	if got := mint.Header.Get("PRIVATE-TOKEN"); got != gitlabChainedPAT {
		t.Errorf("mint call authenticated with %q, want the Vault-held token %q", got, gitlabChainedPAT)
	}
	// And it really was the chained path: a source keeping an inline token
	// alongside a chain is refused at create, so the inline value must be absent.
	if strings.Contains(string(mint.Body), gitlabInlinePAT) {
		t.Errorf("the inline token leaked into the keyless mint body: %s", mint.Body)
	}
}

// TestGitLab_KeylessSourceRefusesConfigThatContradictsIt pins the two shapes a
// keyless source must not take, at the point they are written rather than at
// first use.
//
// Both are cases where the config would read as sensible and behave as neither
// thing: a rotation_period asks Warden to rotate a secret it does not own, on
// behalf of whoever does; an inline token alongside a chain leaves a source that
// presents as keyless while still storing the very secret the chain exists to
// remove.
func TestGitLab_KeylessSourceRefusesConfigThatContradictsIt(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	setupGitLabKeylessChain(t, gitlabEnv)

	tests := []struct {
		name   string
		body   string
		errMsg string
	}{
		{
			name: "rotation_period on a source owning no secret",
			body: fmt.Sprintf(`{"type":"gitlab","rotation_period":86400,"config":{
				"gitlab_address":%q,"auth_method":"pat",
				"secret_spec":%q,"secret_field":"pat"}}`, upstream.URL, gitlabChainSecretSpec),
			errMsg: "rotation_period does not apply",
		},
		{
			name: "an inline token kept alongside the chain",
			body: fmt.Sprintf(`{"type":"gitlab","config":{
				"gitlab_address":%q,"auth_method":"pat","personal_access_token":%q,
				"secret_spec":%q,"secret_field":"pat"}}`, upstream.URL, gitlabInlinePAT, gitlabChainSecretSpec),
			errMsg: "must be omitted when secret_spec is set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "fc-gl-refused-" + strings.ReplaceAll(tt.name, " ", "-")
			t.Cleanup(func() { h.APIRequest(t, "DELETE", "sys/cred/sources/"+name, leaderPort, "") })

			status, body := h.APIRequest(t, "POST", "sys/cred/sources/"+name, leaderPort, tt.body)
			if status < 400 {
				t.Fatalf("got status %d, want a failure (body: %s)", status, body)
			}
			if !strings.Contains(string(body), tt.errMsg) {
				t.Errorf("error should mention %q, got: %s", tt.errMsg, body)
			}
		})
	}
}

// TestGitLab_StaleCachedSecretIsEvictedAndRetried covers the join that makes
// the driver's ErrChainedSecretRejected worth returning at all: the driver's
// unit test stops at the error value, and the minting layer's eviction tests
// reject from a fake driver, so no test anywhere shows a real 401 from the API
// turning into an eviction, a fresh Vault read and a mint that succeeds. Without
// that join, a token rotated at its source would fail every request under it
// until the cache entry aged out on its own.
//
// Two consuming specs on one source, deliberately. A minted credential is
// cached per (caller, spec), so a second request against the same spec would be
// answered from that cache and never reach the mint this row exists to observe;
// a different spec under the same caller misses it while still sharing the
// source-scoped secret cache, whose key carries no spec name.
//
// One JWT for both requests, also deliberately. The secret cache's per-agent
// dimension is the agent's inbound JWT itself, and Hydra issues a fresh token
// per call — fetched twice, the second request would read as a different agent
// and miss the cache, and the row would pass without the cache ever being hit.
func TestGitLab_StaleCachedSecretIsEvictedAndRetried(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)
	setupGitLabChain(t, gitlabEnv, gitlabPATChain, gitlabCacheSecretSpec, gitlabCacheSource, "5m",
		[]gitlabChainConsumer{
			{gitlabCacheSpecA, gitlabCacheAgentRoleA},
			{gitlabCacheSpecB, gitlabCacheAgentRoleB},
		})

	// The Vault secret is shared state: the other rows here, and every later
	// run, expect the seeded value. Registered before anything can rewrite it,
	// so a failure between the rotation below and the end of the test still
	// puts it back.
	t.Cleanup(func() {
		if status, resp := h.VaultDirectRequest(t, "POST", gitlabPATVaultPath,
			`{"data":{"pat":"`+gitlabChainedPAT+`"}}`); status >= 400 {
			t.Errorf("restoring the seeded gitlab pat in Vault failed (status %d): %s — later gitlab rows will mint with the wrong token", status, resp)
		}
	})

	// Unlike serveGitLabMint, this handler checks the mint's token: the whole
	// row turns on the upstream accepting only the token Vault currently holds,
	// so which value that is has to change mid-test when the secret rotates.
	// The guard is for the race detector — the handler runs on the server's
	// goroutines.
	var mu sync.Mutex
	acceptedPAT := gitlabChainedPAT
	setAcceptedPAT := func(pat string) { mu.Lock(); acceptedPAT = pat; mu.Unlock() }
	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == gitlabMintPath {
			mu.Lock()
			ok := r.Header.Get("PRIVATE-TOKEN") == acceptedPAT
			mu.Unlock()
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":99,"token":"` + gitlabMintedToken + `"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	upstream.Reset()

	jwt := h.GetDefaultJWT(t)

	// The first request populates the secret cache on its way through: the
	// token is fetched from Vault, cached under the chain's key, and spent on
	// the mint. Fresh fetches are not retried on rejection, so this request
	// proves nothing about eviction — it exists to plant the entry the second
	// request must trip over.
	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: jwt,
		Role:       gitlabCacheAgentRoleA,
	})
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 2,
	})
	if got := findGitLabMint(t).Header.Get("PRIVATE-TOKEN"); got != gitlabChainedPAT {
		t.Fatalf("cache-populating mint authenticated with %q, want the Vault-held token %q", got, gitlabChainedPAT)
	}

	// The rotation happens where a real one would: at the source, with Warden
	// not told. The upstream flips with it, because a rotated token's defining
	// property is that the old one stops working.
	if status, resp := h.VaultDirectRequest(t, "POST", gitlabPATVaultPath,
		`{"data":{"pat":"`+gitlabRotatedPAT+`"}}`); status >= 400 {
		t.Fatalf("rotating the gitlab pat in Vault failed (status %d): %s", status, resp)
	}
	setAcceptedPAT(gitlabRotatedPAT)
	upstream.Reset()

	// Three calls where the first request made two: the mint that fails, the
	// mint that succeeds after the eviction, and the proxied request. The
	// caller sees none of it — the retry has to make the rotation invisible.
	status, body, _ = h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: jwt,
		Role:       gitlabCacheAgentRoleB,
	})
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 3,
	})

	var mints []h.UpstreamRequest
	for _, req := range upstream.Requests() {
		if req.Method == http.MethodPost && req.Path == gitlabMintPath {
			mints = append(mints, req)
		}
	}
	if len(mints) != 2 {
		t.Fatalf("second request made %d mint attempts, want 2 (rejected then retried)", len(mints))
	}
	// The first attempt must carry the token Vault no longer holds. That is the
	// proof the cache was consulted at all — on a miss the fetch would have
	// found the rotated token and the mint would have succeeded first try, and
	// the row would pass against a build with no cache in it.
	if got := mints[0].Header.Get("PRIVATE-TOKEN"); got != gitlabChainedPAT {
		t.Errorf("first mint attempt authenticated with %q, want the stale cached token %q", got, gitlabChainedPAT)
	}
	// And the second must carry the rotated one, which it can only have gotten
	// by evicting the stale entry and reading Vault again.
	if got := mints[1].Header.Get("PRIVATE-TOKEN"); got != gitlabRotatedPAT {
		t.Errorf("retried mint authenticated with %q, want the freshly fetched token %q", got, gitlabRotatedPAT)
	}
}

// gitlabAppSecretPayload is the store payload a chained oauth2 source expects: the
// whole client credential, not just its secret half.
//
// A write to the store replaces the entry's data outright, so a rotation that sent
// only the secret would silently drop the id and leave the next mint unable to name
// an application at all.
func gitlabAppSecretPayload(secret string) string {
	return `{"data":{"application_id":"` + gitlabApplicationID + `","application_secret":"` + secret + `"}}`
}

// serveGitLabOAuth2 makes the stand-in behave like an OAuth application's GitLab:
// it grants a bearer to whoever presents the secret it currently accepts, and
// accepts on the mint only the bearer it last granted. Both halves move together
// through setAccepted, because a rotated secret's defining property is that the
// old one stops working — and so does anything granted from it.
//
// The guard is for the race detector: the handler runs on the server's goroutines
// while the test rotates from its own.
func serveGitLabOAuth2(t *testing.T, secret, bearer string) (setAccepted func(secret, bearer string)) {
	t.Helper()

	var mu sync.Mutex
	acceptedSecret, acceptedBearer := secret, bearer

	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == gitlabTokenPath:
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			ok := r.Form.Get("client_secret") == acceptedSecret
			granted := acceptedBearer
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"` + granted + `","token_type":"bearer","expires_in":7200}`))

		case r.Method == http.MethodPost && r.URL.Path == gitlabMintPath:
			mu.Lock()
			ok := r.Header.Get("Authorization") == "Bearer "+acceptedBearer
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":99,"token":"` + gitlabMintedToken + `"}`))

		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})

	return func(secret, bearer string) {
		mu.Lock()
		acceptedSecret, acceptedBearer = secret, bearer
		mu.Unlock()
	}
}

// gitlabGrantForm parses a recorded token-grant call's form body. The upstream
// records bodies byte for byte, so the grant's parameters have to be decoded here
// rather than read off a parsed request.
func gitlabGrantForm(t *testing.T, req h.UpstreamRequest) url.Values {
	t.Helper()
	form, err := url.ParseQuery(string(req.Body))
	if err != nil {
		t.Fatalf("token grant body is not a form: %v (body %q)", err, req.Body)
	}
	return form
}

// gitlabRequestsTo returns every recorded call to one path, in order.
func gitlabRequestsTo(path string) []h.UpstreamRequest {
	var found []h.UpstreamRequest
	for _, req := range upstream.Requests() {
		if req.Method == http.MethodPost && req.Path == path {
			found = append(found, req)
		}
	}
	return found
}

// TestGitLab_OAuth2KeylessChainMintsWithVaultHeldSecret is the oauth2 counterpart
// of the pat keyless row, and it proves the chain reaches one call further back.
//
// In pat mode the chained value authenticates the mint, so the mint's header is
// where the chain shows up. Here the chained value is spent on the token grant
// instead, and what authenticates the mint is a bearer the stand-in issued — so
// the row only passes if the secret travelled from Vault to the grant, and the
// grant's answer travelled on to the mint.
func TestGitLab_OAuth2KeylessChainMintsWithVaultHeldSecret(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)
	serveGitLabOAuth2(t, gitlabChainedAppSecret, gitlabAppBearer)
	setupGitLabChain(t, gitlabEnv, gitlabOAuth2Chain, gitlabOAuthSecretSpec, gitlabOAuthSource, "",
		[]gitlabChainConsumer{{gitlabOAuthSpec, gitlabOAuthAgentRole}})
	upstream.Reset()

	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: h.GetDefaultJWT(t),
		Role:       gitlabOAuthAgentRole,
	})

	// Three calls where the pat keyless row makes two. The extra one is the grant:
	// a pat source spends its chained secret directly, an oauth2 source has to
	// trade it for a bearer first. Still no construction-time check, which is what
	// keeps this at three rather than the inline row's four.
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 3,
	})

	grants := gitlabRequestsTo(gitlabTokenPath)
	if len(grants) != 1 {
		t.Fatalf("upstream received %d token grants, want exactly 1", len(grants))
	}
	// The half no driver test can show: BOTH halves the grant spent came out of the
	// store. Neither appears in any spec or source config, so the row fails if
	// either link breaks — and the id being fetched rather than configured is what
	// lets one source front several applications.
	form := gitlabGrantForm(t, grants[0])
	if got := form.Get("client_secret"); got != gitlabChainedAppSecret {
		t.Errorf("grant presented %q, want the store-held application secret %q", got, gitlabChainedAppSecret)
	}
	if got := form.Get("client_id"); got != gitlabApplicationID {
		t.Errorf("grant presented client_id %q, want the store-held application id %q", got, gitlabApplicationID)
	}

	// And the mint rode the bearer that grant returned, not the secret itself.
	mint := findGitLabMint(t)
	if got := mint.Header.Get("Authorization"); got != "Bearer "+gitlabAppBearer {
		t.Errorf("mint authenticated with %q, want the granted bearer %q", got, "Bearer "+gitlabAppBearer)
	}
	if strings.Contains(string(mint.Body), gitlabChainedAppSecret) {
		t.Errorf("the application secret leaked into the mint body: %s", mint.Body)
	}
}

// TestGitLab_OAuth2StaleCachedSecretIsEvictedAndRetried is the oauth2 counterpart
// of the pat stale-secret row, and it covers a join that mode does not have.
//
// Two caches sit between a rotation and a successful mint here, not one. The
// minting layer caches the fetched application secret for secret_cache_ttl, and
// the driver caches the bearer it granted from that secret for the grant's
// expires_in — which the stand-in sets long enough to outlive this test. So the
// first mint after a rotation goes out under a bearer that is doubly stale, and
// what this row pins is that the caller never sees it: the 401 is marked as a
// rejected chained secret, the minting layer evicts and refetches, and the retry
// succeeds.
//
// It does not pin the driver's own eviction of the refused bearer. Once the
// refetch returns the rotated secret the bearer cache key changes with it, so the
// grant re-runs whether or not the old entry was dropped. The eviction matters for
// a bearer refused while its secret is unchanged — no key rollover to save it —
// and that case is pinned in the driver's unit tests, where the secret is held
// constant.
//
// The two-specs-one-JWT arrangement is the pat row's, for the reasons it gives.
func TestGitLab_OAuth2StaleCachedSecretIsEvictedAndRetried(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)
	setAccepted := serveGitLabOAuth2(t, gitlabChainedAppSecret, gitlabAppBearer)
	setupGitLabChain(t, gitlabEnv, gitlabOAuth2Chain, gitlabOAuthCacheSecretSpec, gitlabOAuthCacheSource, "5m",
		[]gitlabChainConsumer{
			{gitlabOAuthCacheSpecA, gitlabOAuthCacheAgentRoleA},
			{gitlabOAuthCacheSpecB, gitlabOAuthCacheAgentRoleB},
		})

	// Shared state, restored before anything can rewrite it — see the pat row.
	t.Cleanup(func() {
		if status, resp := h.VaultDirectRequest(t, "POST", gitlabAppSecretVaultPath,
			gitlabAppSecretPayload(gitlabChainedAppSecret)); status >= 400 {
			t.Errorf("restoring the seeded gitlab client credential failed (status %d): %s — later gitlab rows will grant with the wrong secret", status, resp)
		}
	})
	upstream.Reset()

	jwt := h.GetDefaultJWT(t)

	// The priming request: fetches the secret from Vault into the minting layer's
	// cache, grants a bearer into the driver's, and spends it. It proves nothing
	// about eviction — it plants both entries the second request must trip over.
	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: jwt,
		Role:       gitlabOAuthCacheAgentRoleA,
	})
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 3,
	})

	// The rotation happens where a real one would: at the source, with Warden not
	// told. The stand-in stops honouring the old secret and the bearer granted
	// from it at the same moment.
	if status, resp := h.VaultDirectRequest(t, "POST", gitlabAppSecretVaultPath,
		gitlabAppSecretPayload(gitlabRotatedAppSecret)); status >= 400 {
		t.Fatalf("rotating the gitlab application secret in the store failed (status %d): %s", status, resp)
	}
	setAccepted(gitlabRotatedAppSecret, gitlabRotatedAppBearer)
	upstream.Reset()

	// Four calls where the priming request made three: the mint under the stale
	// bearer that fails, the grant that replaces it, the mint that succeeds, and
	// the proxied request. Note there is no grant before the first mint — the
	// driver had a cached bearer and saw no reason to ask for another, which is
	// exactly the state this row exists to get into.
	status, body, _ = h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: jwt,
		Role:       gitlabOAuthCacheAgentRoleB,
	})
	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Authorization": "Bearer " + gitlabMintedToken},
		UpstreamCalls: 4,
	})

	mints := gitlabRequestsTo(gitlabMintPath)
	if len(mints) != 2 {
		t.Fatalf("second request made %d mint attempts, want 2 (rejected then retried)", len(mints))
	}
	// The first attempt carrying the stale bearer is the proof both caches were
	// consulted: without the driver's, the mint would have been preceded by a
	// fresh grant and succeeded first try, and this row would pass against a
	// build that caches nothing.
	if got := mints[0].Header.Get("Authorization"); got != "Bearer "+gitlabAppBearer {
		t.Errorf("first mint attempt authenticated with %q, want the stale cached bearer %q", got, "Bearer "+gitlabAppBearer)
	}
	if got := mints[1].Header.Get("Authorization"); got != "Bearer "+gitlabRotatedAppBearer {
		t.Errorf("retried mint authenticated with %q, want the freshly granted bearer %q", got, "Bearer "+gitlabRotatedAppBearer)
	}

	// And exactly one grant, carrying the rotated secret — which the driver can
	// only have gotten by the minting layer evicting its cached copy and reading
	// Vault again.
	grants := gitlabRequestsTo(gitlabTokenPath)
	if len(grants) != 1 {
		t.Fatalf("second request made %d token grants, want exactly 1 (after the stale bearer was evicted)", len(grants))
	}
	if got := gitlabGrantForm(t, grants[0]).Get("client_secret"); got != gitlabRotatedAppSecret {
		t.Errorf("grant presented %q, want the freshly fetched application secret %q", got, gitlabRotatedAppSecret)
	}
}

// --- per-tenant OAuth applications via {{agent.sub}} ---

const (
	// One templated path, one client credential per agent beneath it. Each is a
	// DIFFERENT OAuth application: id and secret both vary, which is the shape the
	// pair-in-payload design exists to allow and a shared application_id could not
	// express.
	gitlabPerAgentKeyPath = "e2e/fc-gl-agent-clients"

	gitlabPerAgentSecretSpec = "fc-gl-per-agent-client"
	gitlabPerAgentSource     = "fc-gl-per-agent-src"
	gitlabPerAgentSpec       = "fc-gl-per-agent-cred"
	gitlabPerAgentRole       = "fc-gl-per-agent"

	gitlabAgentA = "e2e-agent"
	gitlabAgentB = "e2e-pipeline"
)

// gitlabClient is one tenant's OAuth application, as the stand-in sees it.
type gitlabClient struct {
	id, secret, bearer, minted string
}

// serveGitLabPerAgentOAuth2 grants a bearer only to a client whose id AND secret
// match one it knows, and answers the mint with a token tied to that same client.
//
// Matching on the pair is the point: a build that took the id from one place and the
// secret from another would present a mismatched pair here and be refused, and one
// that shared a bearer across tenants would mint the wrong tenant's token.
func serveGitLabPerAgentOAuth2(t *testing.T, clients []gitlabClient) {
	t.Helper()

	byBearer := make(map[string]gitlabClient, len(clients))
	for _, c := range clients {
		byBearer["Bearer "+c.bearer] = c
	}

	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == gitlabTokenPath:
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, c := range clients {
				if r.Form.Get("client_id") == c.id && r.Form.Get("client_secret") == c.secret {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"access_token":"` + c.bearer + `","token_type":"bearer","expires_in":7200}`))
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))

		case r.Method == http.MethodPost && r.URL.Path == gitlabMintPath:
			c, ok := byBearer[r.Header.Get("Authorization")]
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":99,"token":"` + c.minted + `"}`))

		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})
}

// setupGitLabPerAgentChain parks one client credential per agent under the templated
// path, then builds a single source and a single spec that both agents mint through.
func setupGitLabPerAgentChain(t *testing.T, gitlabEnv h.ProviderEnv, clientByAgent map[string]gitlabClient) {
	t.Helper()

	mustWrite := func(method, path, body, what string) {
		t.Helper()
		switch status, resp := h.APIRequest(t, method, path, leaderPort, body); status {
		case 200, 201, 204:
		default:
			t.Fatalf("%s (status %d): %s", what, status, resp)
		}
	}

	clear := func() {
		h.RevokeRole(t, leaderPort, "auth/jwt/", gitlabPerAgentRole)
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+gitlabPerAgentSpec, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+gitlabPerAgentSource, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+gitlabPerAgentSecretSpec, leaderPort, "")
	}
	clear()
	t.Cleanup(clear)

	for agent, c := range clientByAgent {
		path := "secret/data/" + gitlabPerAgentKeyPath + "/" + agent
		body := `{"data":{"application_id":"` + c.id + `","application_secret":"` + c.secret + `"}}`
		if status, resp := h.VaultDirectRequest(t, "POST", path, body); status >= 400 {
			t.Fatalf("parking %s's client credential (status %d): %s", agent, status, resp)
		}
	}

	// The templated referenced spec. {{agent.sub}} needs no assertion_metadata_claims
	// entry, and the principal it resolves is already inside the cache identity.
	mustWrite("POST", "sys/cred/specs/"+gitlabPerAgentSecretSpec, `{
		"type":"key_value","source":"vault-fed-e2e","config":{
			"mint_method":"kv2_read","kv2_mount":"secret",
			"secret_path":"`+gitlabPerAgentKeyPath+`/{{agent.sub}}",
			"subject_token_source":"agent_identity"}}`,
		"create the templated client-credential spec")

	// One source for every tenant — the consolidation the payload-carried id buys.
	// It holds neither half, so nothing about it names an application.
	mustWrite("POST", "sys/cred/sources/"+gitlabPerAgentSource, fmt.Sprintf(`{
		"type":"gitlab","config":{
			"gitlab_address":%q,"auth_method":"oauth2",
			"secret_spec":%q,"secret_field":"application_secret"}}`,
		upstream.URL, gitlabPerAgentSecretSpec),
		"create the per-agent gitlab source")

	mustWrite("POST", "sys/cred/specs/"+gitlabPerAgentSpec, `{
		"type":"gitlab_access_token","source":"`+gitlabPerAgentSource+`","config":{
			"mint_method":"project_access_token","project_id":"`+gitlabProjectID+`",
			"token_name":"warden-e2e-per-agent","scopes":"api","access_level":"30","ttl":"24h"}}`,
		"create the per-agent consuming spec")

	h.GrantRole(t, leaderPort, "auth/jwt/", gitlabPerAgentRole,
		h.Role{Policies: []string{gitlabEnv.Policy()}, CredSpec: gitlabPerAgentSpec}, nil)
}

// TestGitLab_PerAgentOAuthClient is the row that needs both halves of this work: a
// path templated on the agent, and a client credential carried whole in the payload.
//
// Its counterpart in github_test.go proves per-agent divergence through an App JWT
// signature. This proves it one hop further back, through a client-credentials
// grant: the id and secret both vary, so two agents authenticate as two different
// OAuth applications, and the pair has to arrive at the token endpoint intact — the
// source names no application at all, which is what lets it front both.
//
// What it does not pin is the id's part in the bearer cache key. These tenants
// differ in their secret too, so a key that ignored the id would still separate
// them; only a shared-secret pair isolates that dimension, which the driver's unit
// tests do. Here the grant assertions are the proof, and the injected tokens show
// the bearers were not crossed.
//
// Two agents, one role, one spec, one source.
func TestGitLab_PerAgentOAuthClient(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)

	clientA := gitlabClient{
		id: "gl-app-for-agent-a", secret: "gl-secret-a-not-real",
		bearer: "gl-bearer-a", minted: "glpat-e2e-minted-for-agent-a",
	}
	clientB := gitlabClient{
		id: "gl-app-for-agent-b", secret: "gl-secret-b-not-real",
		bearer: "gl-bearer-b", minted: "glpat-e2e-minted-for-agent-b",
	}

	serveGitLabPerAgentOAuth2(t, []gitlabClient{clientA, clientB})
	setupGitLabPerAgentChain(t, gitlabEnv, map[string]gitlabClient{
		gitlabAgentA: clientA,
		gitlabAgentB: clientB,
	})
	upstream.Reset()

	mintAs := func(clientID, secret string) {
		t.Helper()
		status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
			AgentToken: h.GetJWT(t, clientID, secret),
			Role:       gitlabPerAgentRole,
		})
		if status != 200 {
			t.Fatalf("%s got status %d: %s", clientID, status, body)
		}
	}

	// A first, warming every cache on the way, so B has something to be wrongly
	// served if any of them collapses the two.
	mintAs(gitlabAgentA, "agent-secret")
	mintAs(gitlabAgentB, "pipeline-secret")

	// Each agent's grant presented its own application — the pair reaching the token
	// endpoint together is what the source cannot supply and the payload must.
	grants := gitlabRequestsTo(gitlabTokenPath)
	if len(grants) != 2 {
		t.Fatalf("upstream received %d token grants, want one per agent", len(grants))
	}
	for i, want := range []gitlabClient{clientA, clientB} {
		form := gitlabGrantForm(t, grants[i])
		if got := form.Get("client_id"); got != want.id {
			t.Errorf("grant %d presented client_id %q, want %q", i, got, want.id)
		}
		if got := form.Get("client_secret"); got != want.secret {
			t.Errorf("grant %d presented client_secret %q, want %q", i, got, want.secret)
		}
	}

	// And each proxied request carried the token minted under its own agent's
	// application. B receiving A's would mean a bearer was shared across tenants.
	var injected []string
	for _, req := range upstream.Requests() {
		if req.Method == http.MethodPost && (req.Path == gitlabTokenPath || req.Path == gitlabMintPath) {
			continue
		}
		if got := req.Header.Get("Authorization"); got != "" {
			injected = append(injected, got)
		}
	}
	want := []string{"Bearer " + clientA.minted, "Bearer " + clientB.minted}
	if len(injected) != 2 || injected[0] != want[0] || injected[1] != want[1] {
		t.Errorf("proxied requests carried %v, want %v", injected, want)
	}
}

// --- fine-grained tokens ---

const (
	gitlabSelfMintPath = "/api/v4/user/personal_access_tokens"

	gitlabFineSecretSpec = "fc-gl-fine-pat-from-vault"
	gitlabFineSource     = "fc-gl-fine-src"
	gitlabFineSpec       = "fc-gl-fine-cred"
	gitlabFineAgentRole  = "fc-gl-fine-agent"

	// The source that acts for users holds an administrator's token of its own.
	gitlabAdminPAT   = "e2e-gl-admin-not-a-real-pat"
	gitlabUserSource = "fc-gl-user-src"

	// A second mount for people, with the first one's issuer.
	gitlabOtherUserMount = "fc-gl-other-user-jwt"
)

// gitlabUserIDs are the stand-in's accounts, by the subject of the person they
// belong to at the identity provider.
var gitlabUserIDs = map[string]int{"e2e-pipeline": 11, "e2e-agent": 12}

// gitlabUserSpecs are the specs that act for a user. Each has a role of the same
// name, granted to the agent certificate.
var gitlabUserSpecs = map[string]struct {
	method string
	maxTTL int // seconds; 0 leaves the token its ttl of an hour
}{
	"fc-gl-imp":       {method: "impersonation_token"},
	"fc-gl-imp-short": {method: "impersonation_token", maxTTL: 5},
	"fc-gl-pat-short": {method: "user_personal_access_token", maxTTL: 5},
}

// gitlabTokens is a stand-in for the part of GitLab that looks up users and creates
// fine-grained tokens. Each token it creates is new, and names who it acts as.
type gitlabTokens struct {
	mu      sync.Mutex // the handler runs on the server's goroutines
	lastID  int
	blocked bool // every account
}

func serveGitLabTokens(t *testing.T) *gitlabTokens {
	t.Helper()
	s := &gitlabTokens{lastID: 500}
	upstream.SetHandler(t, s.answer)
	return s
}

func (s *gitlabTokens) answer(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	owner := 0
	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v4/users/"); ok {
		id, _, _ := strings.Cut(rest, "/")
		owner, _ = strconv.Atoi(id)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v4/users":
		subject := r.URL.Query().Get("extern_uid")
		id, ok := gitlabUserIDs[subject]
		if !ok {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		state := "active"
		if s.blocked {
			state = "blocked"
		}
		_, _ = fmt.Fprintf(w, `[{"id":%d,"username":"user-%d","state":%q,"locked":false,"bot":false,"is_admin":false,
			"identities":[{"provider":"openid_connect","extern_uid":%q}]}]`, id, id, state, subject)
	case r.Method == http.MethodPost && (owner != 0 || r.URL.Path == gitlabSelfMintPath):
		s.lastID++
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":%d,"token":"glpat-e2e-user-%d-%d","user_id":%d,
			"granular_scopes":[{"access":"selected_memberships","permissions":["read_job"],"project_id":%s}]}`,
			s.lastID, owner, s.lastID, owner, gitlabProjectID)
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

func (s *gitlabTokens) blockEveryone() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked = true
}

// TestGitLab_KeylessChainMintsFineGrainedToken is the keyless row for a fine-grained
// token: the token held in Vault creates another for its own user, limited to what
// the spec names.
func TestGitLab_KeylessChainMintsFineGrainedToken(t *testing.T) {
	ensureEnv(t)
	gitlabEnv := setupGitLabEnv(t)
	useJWTAgentLeg(t, gitlabEnv)
	serveGitLabTokens(t)

	clear := func() {
		h.RevokeRole(t, leaderPort, "auth/jwt/", gitlabFineAgentRole)
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+gitlabFineSpec, leaderPort, "")
	}
	clear()
	setupGitLabChain(t, gitlabEnv, gitlabPATChain, gitlabFineSecretSpec, gitlabFineSource, "", nil)
	t.Cleanup(clear)
	if status, resp := h.APIRequest(t, "POST", "sys/cred/specs/"+gitlabFineSpec, leaderPort, `{
		"type":"gitlab_access_token","source":"`+gitlabFineSource+`","config":{
			"mint_method":"personal_access_token","project_ids":`+gitlabProjectID+`,
			"permissions":"read_job","ttl":"1h"}}`); status != http.StatusCreated {
		t.Fatalf("create the fine-grained spec (status %d): %s", status, resp)
	}
	h.GrantRole(t, leaderPort, "auth/jwt/", gitlabFineAgentRole,
		h.Role{Policies: []string{gitlabEnv.Policy()}, CredSpec: gitlabFineSpec}, nil)
	upstream.Reset()

	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentToken: h.GetDefaultJWT(t),
		Role:       gitlabFineAgentRole,
	})
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	mints := gitlabRequestsTo(gitlabSelfMintPath)
	if len(mints) != 1 {
		t.Fatalf("upstream received %d mints, want 1", len(mints))
	}
	if got := mints[0].Header.Get("PRIVATE-TOKEN"); got != gitlabChainedPAT {
		t.Errorf("mint authenticated with %q, want the Vault-held token %q", got, gitlabChainedPAT)
	}
	if want := `"granular_scopes":[{"access":"selected_memberships","permissions":["read_job"],"project_ids":[` + gitlabProjectID + `]}]`; !strings.Contains(string(mints[0].Body), want) {
		t.Errorf("mint asked for %s, want %s", mints[0].Body, want)
	}
	if got := upstream.Last(t).Header.Get("Authorization"); !strings.HasPrefix(got, "Bearer glpat-e2e-user-0-") {
		t.Errorf("proxied request carried %q, want the minted token", got)
	}
}

// setupGitLabUserTokens builds the source, specs and roles that act for the user of
// a request, on top of the usual mount, whose user leg is the pinned one.
func setupGitLabUserTokens(t *testing.T) (h.ProviderEnv, *gitlabTokens) {
	t.Helper()
	gitlabEnv := setupGitLabEnv(t)
	stub := serveGitLabTokens(t)

	mustCreate := func(path string, body string) {
		t.Helper()
		if status, resp := h.APIRequest(t, "POST", path, leaderPort, body); status != http.StatusCreated {
			t.Fatalf("create %s (status %d): %s", path, status, resp)
		}
	}
	clear := func() {
		for name := range gitlabUserSpecs {
			h.RevokeRole(t, leaderPort, "auth/cert/", name)
			h.APIRequest(t, "DELETE", "sys/cred/specs/"+name, leaderPort, "")
		}
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+gitlabUserSource, leaderPort, "")
	}
	clear()
	t.Cleanup(clear)

	mustCreate("sys/cred/sources/"+gitlabUserSource, fmt.Sprintf(`{"type":"gitlab","config":{
		"gitlab_address":%q,"auth_method":"pat","personal_access_token":%q,"user_tokens_enabled":"true"}}`,
		upstream.URL, gitlabAdminPAT))
	for name, spec := range gitlabUserSpecs {
		maxTTL := ""
		if spec.maxTTL > 0 {
			maxTTL = fmt.Sprintf(`"max_ttl":%d,`, spec.maxTTL)
		}
		mustCreate("sys/cred/specs/"+name, fmt.Sprintf(`{"type":"gitlab_access_token","source":%q,%s"config":{
			"mint_method":%q,"project_ids":%q,"permissions":"read_job",
			"delegated_user_auth_mount":%q,"delegated_user_claim":"sub",
			"gitlab_user_lookup":"identity","gitlab_identity_provider":"openid_connect"}}`,
			gitlabUserSource, maxTTL, spec.method, gitlabProjectID, h.FullChainUserAuthMount))
		h.GrantRole(t, leaderPort, "auth/cert/", name,
			h.Role{Policies: []string{gitlabEnv.Policy()}, CredSpec: name}, h.FullChainAgentRule)
	}
	upstream.Reset()
	return gitlabEnv, stub
}

// TestGitLab_EachUserGetsTheirOwnToken: one agent works for two people at once,
// through the leader and a standby. Every request reaches GitLab as the person who
// made it, and each person's token is created once.
func TestGitLab_EachUserGetsTheirOwnToken(t *testing.T) {
	ensureEnv(t)
	gitlabEnv, _ := setupGitLabUserTokens(t)
	cert, ports := agentCert(t), []int{currentLeaderPort(t), standbyPort(t)}
	users := []struct{ subject, jwt string }{
		{"e2e-pipeline", h.GetJWT(t, "e2e-pipeline", "pipeline-secret")},
		{"e2e-agent", h.GetJWT(t, "e2e-agent", "agent-secret")},
	}

	wantOwner := map[string]int{}
	t.Run("requests", func(t *testing.T) { // returns once every parallel request has
		for i := range 24 {
			user, port := users[i%2], ports[i/2%2]
			probe := h.ProbePath("gitlab-as-user")
			wantOwner["/"+probe] = gitlabUserIDs[user.subject]
			t.Run(fmt.Sprintf("%s-%d", user.subject, i), func(t *testing.T) {
				t.Parallel()
				status, body, _ := h.ChainRequest(t, port, gitlabEnv, h.ChainOpts{
					AgentCertPEM: cert, Bearer: user.jwt, Role: "fc-gl-imp", Path: probe,
				})
				if status != http.StatusOK {
					t.Errorf("status %d: %s", status, body)
				}
			})
		}
	})

	tokens, proxied := map[string]bool{}, 0
	for _, req := range upstream.Requests() {
		owner, ok := wantOwner[req.Path]
		if !ok {
			continue
		}
		proxied++
		got := req.Header.Get("Authorization")
		tokens[got] = true
		if !strings.HasPrefix(got, fmt.Sprintf("Bearer glpat-e2e-user-%d-", owner)) {
			t.Errorf("%s carried %q, want a token of user %d", req.Path, got, owner)
		}
	}
	if proxied != len(wantOwner) || len(tokens) != 2 {
		t.Errorf("%d of %d requests arrived, with %d tokens; want all of them, with 2", proxied, len(wantOwner), len(tokens))
	}
	for _, id := range gitlabUserIDs {
		mints := gitlabRequestsTo(fmt.Sprintf("/api/v4/users/%d/impersonation_tokens", id))
		if len(mints) != 1 {
			t.Errorf("user %d's token was created %d times, want once", id, len(mints))
			continue
		}
		if got := mints[0].Header.Get("PRIVATE-TOKEN"); got != gitlabAdminPAT {
			t.Errorf("mint authenticated with %q, want the source's token", got)
		}
	}
}

// TestGitLab_NoTokenForAnotherUser: without a user, with one whose account is
// blocked, or with one who signed in through another mount, no token is created and
// nothing is forwarded.
func TestGitLab_NoTokenForAnotherUser(t *testing.T) {
	ensureEnv(t)
	gitlabEnv, stub := setupGitLabUserTokens(t)

	refused := func(t *testing.T, jwt string, wantStatus int, wantText string) {
		t.Helper()
		upstream.Reset()
		probe := h.ProbePath("gitlab-refused")
		status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
			AgentCertPEM: agentCert(t), Bearer: jwt, Role: "fc-gl-imp", Path: probe,
		})
		if status != wantStatus || !strings.Contains(string(body), wantText) {
			t.Errorf("status %d: %s; want %d and %q", status, body, wantStatus, wantText)
		}
		for _, req := range upstream.Requests() {
			if req.Method == http.MethodPost || req.Path == "/"+probe {
				t.Errorf("GitLab received %s %s", req.Method, req.Path)
			}
		}
	}

	t.Run("no user", func(t *testing.T) {
		refused(t, "", http.StatusUnauthorized, "a user principal is required")
	})
	t.Run("another auth mount", func(t *testing.T) {
		unmount := func() { h.APIRequest(t, "DELETE", "sys/auth/"+gitlabOtherUserMount, leaderPort, "") }
		unmount()
		t.Cleanup(unmount)
		for _, write := range []struct{ method, path, body string }{
			{"POST", "sys/auth/" + gitlabOtherUserMount, `{"type":"jwt"}`},
			{"PUT", "auth/" + gitlabOtherUserMount + "/config", fmt.Sprintf(`{"mode":"oidc","oidc_discovery_url":%q,"bound_issuer":%q,
				"bound_audiences":[%q],"user_claim":"sub","entity_kind":"human"}`, h.HydraIssuer, h.HydraIssuer, h.HydraAudience)},
		} {
			if status, resp := h.APIRequest(t, write.method, write.path, leaderPort, write.body); status >= 300 {
				t.Fatalf("%s %s (status %d): %s", write.method, write.path, status, resp)
			}
		}
		h.SetFullChainLegs(t, leaderPort, upstream.URL, gitlabEnv, h.CertAgentPath, "auth/"+gitlabOtherUserMount+"/")
		t.Cleanup(func() { h.ResetFullChainLegs(t, leaderPort, upstream.URL, gitlabEnv) })
		refused(t, h.FullChainUserJWT(t), http.StatusForbidden, "did not sign in through its delegated_user_auth_mount")
	})
	t.Run("blocked", func(t *testing.T) {
		stub.blockEveryone()
		refused(t, h.FullChainUserJWT(t), http.StatusForbidden, "account is not active")
	})
}

// TestGitLab_TokenCannotManageItself: no request makes GitLab replace, extend or
// revoke the token Warden injects, however it is written. None is forwarded.
func TestGitLab_TokenCannotManageItself(t *testing.T) {
	ensureEnv(t)
	gitlabEnv, _ := setupGitLabUserTokens(t)
	opts := h.ChainOpts{AgentCertPEM: agentCert(t), Bearer: h.FullChainUserJWT(t), Role: "fc-gl-imp"}

	// The token is minted here, so that a call GitLab receives below is a leak.
	if status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, opts); status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	token := upstream.Last(t).Header.Get("Authorization")
	ownID := token[strings.LastIndex(token, "-")+1:]

	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/v4/personal_access_tokens/self/rotate", ""},
		{"DELETE", "/api/v4/personal_access_tokens/self", ""},
		{"POST", "/api/v4/personal_access_tokens/" + ownID + "/rotate", ""},
		{"POST", "/api/v4/projects/" + gitlabProjectID + "/access_tokens/self/rotate", ""},
		{"POST", "/api/v4/projects/team%2Fproject/access_tokens/self/rotate", ""},
		{"POST", gitlabSelfMintPath, `{"name":"another"}`},
		{"POST", "/api/graphql", `{"query":"mutation { mine: personalAccessTokenRotate(input: {id: \"gid://gitlab/PersonalAccessToken/` + ownID + `\"}) { errors } }"}`},
	} {
		upstream.Reset()
		o := opts
		o.Method, o.Body, o.RequestURI = tc.method, tc.body, "/v1/"+gitlabEnv.Mount+"/gateway"+tc.path
		status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, o)
		if status != http.StatusForbidden {
			t.Errorf("%s %s: status %d: %s; want 403", tc.method, tc.path, status, body)
		}
		if n := len(upstream.Requests()); n != 0 {
			t.Errorf("%s %s: GitLab received %d requests, want none", tc.method, tc.path, n)
		}
	}
}

// TestGitLab_AuditNamesTheUserTheTokenActsFor: GitLab only sees the user, so
// Warden's audit log is what ties the token to them and says what it may do.
func TestGitLab_AuditNamesTheUserTheTokenActsFor(t *testing.T) {
	ensureEnv(t)
	gitlabEnv, _ := setupGitLabUserTokens(t)

	probe := h.ProbePath("gitlab-audit")
	status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
		AgentCertPEM: agentCert(t), Bearer: h.FullChainUserJWT(t), Role: "fc-gl-imp", Path: probe,
	})
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	token := strings.TrimPrefix(upstream.Last(t).Header.Get("Authorization"), "Bearer ")
	port := currentLeaderPort(t)
	h.AssertAuditUser(t, port, probe, h.FullChainUserSubject)

	// The subject alone does not say who the user is: which mount verified it does.
	status, resp := h.APIRequest(t, "GET", "sys/"+strings.TrimSuffix(h.FullChainUserAuthMount, "/"), leaderPort, "")
	userMount := h.JSONString(t, resp, "data.accessor")
	if status != http.StatusOK || userMount == "" {
		t.Fatalf("read the user mount (status %d): %s", status, resp)
	}

	var metadata map[string]string
	for _, e := range h.ReadAuditEntries(t, h.NodeNumberForPort(port), probe) {
		if e.Auth != nil && e.Auth.User != nil && e.Auth.User.MountAccessor != userMount {
			t.Errorf("the %s entry says mount %q verified the user, want %q", e.Type, e.Auth.User.MountAccessor, userMount)
		}
		if e.Response != nil && e.Response.Credential != nil {
			metadata = e.Response.Credential.Metadata
		}
	}
	userID := strconv.Itoa(gitlabUserIDs[h.FullChainUserSubject])
	for key, want := range map[string]string{
		"delegated_user":  h.FullChainUserSubject,
		"gitlab_user_id":  userID,
		"gitlab_username": "user-" + userID,
		"token_kind":      "impersonation_token",
		"token_id":        token[strings.LastIndex(token, "-")+1:],
		"access":          "selected_memberships",
		"permissions":     "read_job",
		"project_ids":     gitlabProjectID,
	} {
		if metadata[key] != want {
			t.Errorf("audited %s = %q, want %q", key, metadata[key], want)
		}
	}
	if metadata["expires_at"] == "" {
		t.Error("the token's expires_at was not audited")
	}
	for key, value := range metadata {
		if strings.Contains(value, token) {
			t.Errorf("audited %s holds the token", key)
		}
	}
}

// TestGitLab_UserTokenIsRevokedWhenItsLeaseEnds: GitLab keeps a token until the end
// of a day, so Warden deletes it, each kind at its own address.
func TestGitLab_UserTokenIsRevokedWhenItsLeaseEnds(t *testing.T) {
	ensureEnv(t)
	gitlabEnv, _ := setupGitLabUserTokens(t)

	want := map[string]bool{}
	for role, tokens := range map[string]string{
		"fc-gl-imp-short": fmt.Sprintf("/api/v4/users/%d/impersonation_tokens/", gitlabUserIDs[h.FullChainUserSubject]),
		"fc-gl-pat-short": "/api/v4/personal_access_tokens/",
	} {
		status, body, _ := h.ChainRequest(t, leaderPort, gitlabEnv, h.ChainOpts{
			AgentCertPEM: agentCert(t), Bearer: h.FullChainUserJWT(t), Role: role,
		})
		if status != http.StatusOK {
			t.Fatalf("%s: status %d: %s", role, status, body)
		}
		token := upstream.Last(t).Header.Get("Authorization")
		want[tokens+token[strings.LastIndex(token, "-")+1:]] = true
	}

	deadline := time.Now().Add(45 * time.Second)
	for len(want) > 0 && time.Now().Before(deadline) {
		for _, req := range upstream.Requests() {
			if req.Method == http.MethodDelete {
				delete(want, req.Path)
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	for path := range want {
		t.Errorf("GitLab never received DELETE %s", path)
	}
}
