//go:build e2e

package fullchain

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	h "github.com/stephnangue/warden/e2e/helpers"
)

// A client assertion signed by a key Warden never holds.
//
// The unit tests prove the driver builds and sends the right assertion against a fake
// signer. What only a row here can prove is that the whole arrangement holds against a
// real store: a federated login pinned to a narrow role, a capability minted from it,
// carried through chaining, and spent on a signature that a relying party actually
// verifies against the key's public half. If any link produced plausible-but-wrong
// bytes — a DER signature where JWS wants R‖S, a kid naming the wrong version, a
// digest over the wrong input — the stand-in below refuses it, which a stand-in that
// merely recorded the assertion would not.
const (
	// Distinct from the issuer's own transit keys (warden-oidc-*), which live in this
	// same engine: colliding with those would corrupt the issuer and break every suite
	// that depends on it.
	kmsTransitKey = "e2e-tx-client-assertion"

	kmsSignerPolicy = "e2e-tx-signer"
	kmsSignerRole   = "e2e-tx-signer"

	kmsSignerSpec     = "fc-kms-signer"
	kmsExchangeSource = "fc-kms-tx-src"
	kmsExchangeSpec   = "fc-kms-tx-cred"
	kmsChainRole      = "fc-kms-tx"

	kmsClientID = "kms-tx-client"
	kmsBearer   = "kms-tx-bearer-not-real"
)

// kmsAssertion is one client assertion the stand-in received, after verification.
type kmsAssertion struct {
	verified bool
	reason   string
	kid      string
	alg      string
	iss      string
	sub      string
	aud      string
	clientID string
	jwt      string // the assertion as sent
}

// serveAssertionVerifyingSTS stands in for the authorization server, and unlike the
// secret-based stand-in it actually checks the assertion: signature against the key's
// published public half, then the claims that bind it to this client and this endpoint.
// Verification is the point — an STS that only recorded the assertion would pass against
// a signer that produced well-formed nonsense.
//
// pubPEM is fetched by the caller before the server starts, so the handler never has to
// reach the store (or call t.Fatalf off the test goroutine).
func serveAssertionVerifyingSTS(t *testing.T, pubPEM string) (*httptest.Server, func() []kmsAssertion) {
	t.Helper()

	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		t.Fatalf("the signing key's public half is not PEM: %q", pubPEM)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parsing the signing key's public half: %v", err)
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("the signing key is %T, want an RSA public key", parsed)
	}

	var (
		mu   sync.Mutex
		seen []kmsAssertion
	)
	record := func(a kmsAssertion) {
		mu.Lock()
		seen = append(seen, a)
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc(txTokenPath, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			record(kmsAssertion{reason: "unparsable form: " + err.Error()})
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assertion := r.Form.Get("client_assertion")
		a := kmsAssertion{clientID: r.Form.Get("client_id"), jwt: assertion}

		fail := func(reason string) {
			a.reason = reason
			record(a)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		}

		if got := r.Form.Get("client_assertion_type"); got != clientAssertionTypeJWTBearer {
			fail("client_assertion_type " + got)
			return
		}
		parts := strings.Split(assertion, ".")
		if len(parts) != 3 {
			fail(fmt.Sprintf("assertion has %d segments", len(parts)))
			return
		}

		var hdr map[string]string
		if raw, derr := base64.RawURLEncoding.DecodeString(parts[0]); derr != nil {
			fail("undecodable header: " + derr.Error())
			return
		} else if derr = json.Unmarshal(raw, &hdr); derr != nil {
			fail("unparsable header: " + derr.Error())
			return
		}
		a.kid, a.alg = hdr["kid"], hdr["alg"]

		var claims map[string]interface{}
		if raw, derr := base64.RawURLEncoding.DecodeString(parts[1]); derr != nil {
			fail("undecodable claims: " + derr.Error())
			return
		} else if derr = json.Unmarshal(raw, &claims); derr != nil {
			fail("unparsable claims: " + derr.Error())
			return
		}
		a.iss, _ = claims["iss"].(string)
		a.sub, _ = claims["sub"].(string)
		a.aud, _ = claims["aud"].(string)

		sig, derr := base64.RawURLEncoding.DecodeString(parts[2])
		if derr != nil {
			fail("undecodable signature: " + derr.Error())
			return
		}
		// The check that matters: the signature is over exactly the bytes on the wire,
		// and it was made by the key whose public half the store publishes.
		digest := crypto.SHA256.New()
		digest.Write([]byte(parts[0] + "." + parts[1]))
		if verr := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest.Sum(nil), sig); verr != nil {
			fail("signature does not verify: " + verr.Error())
			return
		}
		if a.iss != kmsClientID || a.sub != kmsClientID {
			fail(fmt.Sprintf("iss/sub %q/%q, want %q", a.iss, a.sub, kmsClientID))
			return
		}

		a.verified = true
		record(a)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + kmsBearer + `","token_type":"Bearer","expires_in":1800}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []kmsAssertion {
		mu.Lock()
		defer mu.Unlock()
		return append([]kmsAssertion(nil), seen...)
	}
}

// clientAssertionTypeJWTBearer is the RFC 7523 client-assertion type, repeated here so
// the stand-in checks the wire value rather than trusting the driver's constant.
const clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// provisionSigningKey creates the non-exportable signing key and returns the public half
// of its latest version, which is what the relying party would hold.
func provisionSigningKey(t *testing.T) (pubPEM string, version int) {
	t.Helper()

	// Idempotent: a create against an existing key is accepted and changes nothing.
	if status, resp := h.VaultDirectRequest(t, "POST", "transit/keys/"+kmsTransitKey,
		`{"type":"rsa-2048"}`); status >= 400 {
		t.Fatalf("creating the signing key (status %d): %s", status, resp)
	}

	status, body := h.VaultDirectRequest(t, "GET", "transit/keys/"+kmsTransitKey, "")
	if status != 200 {
		t.Fatalf("reading the signing key (status %d): %s", status, body)
	}
	var read struct {
		Data struct {
			Exportable    bool `json:"exportable"`
			LatestVersion int  `json:"latest_version"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &read); err != nil {
		t.Fatalf("parsing the signing key: %v (%s)", err, body)
	}
	if read.Data.Exportable {
		t.Fatal("the signing key is exportable; the whole arrangement assumes it cannot be read out")
	}
	version = read.Data.LatestVersion
	pubPEM = read.Data.Keys[fmt.Sprint(version)].PublicKey
	if pubPEM == "" {
		t.Fatalf("no public key for version %d: %s", version, body)
	}
	return pubPEM, version
}

// setupKMSAssertionChain provisions the narrow role the capability is minted under, then
// the three objects the chain needs: the signing-capability spec, the token_exchange
// source that references it, and the consuming spec a role binds to. signerMaxTTL, in
// seconds, bounds the capability's lifetime below the role's; 0 leaves the role's.
func setupKMSAssertionChain(t *testing.T, stsURL, signingAlg string, signerMaxTTL int) {
	t.Helper()

	mustWrite := func(method, path, body, what string) {
		t.Helper()
		switch status, resp := h.APIRequest(t, method, path, leaderPort, body); status {
		case 200, 201, 204:
		default:
			t.Fatalf("%s (status %d): %s", what, status, resp)
		}
	}
	mustVault := func(method, path, body, what string) {
		t.Helper()
		if status, resp := h.VaultDirectRequest(t, method, path, body); status >= 400 {
			t.Fatalf("%s (status %d): %s", what, status, resp)
		}
	}

	clear := func() {
		h.RevokeRole(t, leaderPort, "auth/jwt/", kmsChainRole)
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+kmsExchangeSpec, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+kmsExchangeSource, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+kmsSignerSpec, leaderPort, "")
	}
	clear()
	t.Cleanup(clear)

	// The capability may do exactly two things: sign with this one key, and read its
	// metadata. Everything the design claims about blast radius rests on this policy.
	policy := fmt.Sprintf(
		"path \"transit/sign/%s\" { capabilities = [\"update\"] }\n"+
			"path \"transit/keys/%s\" { capabilities = [\"read\"] }\n",
		kmsTransitKey, kmsTransitKey)
	policyBody, err := json.Marshal(map[string]string{"policy": policy})
	if err != nil {
		t.Fatalf("encoding the signing policy: %v", err)
	}
	mustVault("POST", "sys/policies/acl/"+kmsSignerPolicy, string(policyBody),
		"create the narrow signing policy")

	// A role of its own on the Warden-issuer mount, carrying only that policy. Batch
	// and short-lived: the capability is minted per request and never revoked, so a
	// tracked token would leave one behind on every mint. Claim bindings mirror the
	// broad role the same mount already carries.
	mustVault("POST", "auth/jwt-warden/role/"+kmsSignerRole, fmt.Sprintf(`{
		"role_type":"jwt","bound_audiences":["https://vault.e2e.warden"],
		"bound_claims_type":"glob","bound_claims":{"sub":["wid:root:*:%s","wid:root:*:%s"]},"user_claim":"sub",
		"token_policies":["%s"],"token_type":"batch","token_ttl":"120s"}`,
		txAgentA, txAgentB, kmsSignerPolicy),
		"create the narrow signing role")

	// The capability spec. Session-pinned, so it is minted as the caller and the login
	// happens under the narrow role rather than the source's broad one. client_id
	// travels in the payload because the consumer needs it and this driver only carries
	// it.
	mustWrite("POST", "sys/cred/specs/"+kmsSignerSpec, fmt.Sprintf(`{
		"type":"key_value","source":"vault-warden-fed-e2e","max_ttl":%d,"config":{
			"mint_method":"transit_signer",
			"jwt_role":%q,
			"transit_mount":"transit",
			"transit_key":%q,
			"signing_alg":%q,
			"payload.client_id":%q,
			"subject_token_source":"warden_identity"}}`,
		signerMaxTTL, kmsSignerRole, kmsTransitKey, signingAlg, kmsClientID),
		"create the signing-capability spec")

	// The source stores no key and no client id: both reach it through the chain. No
	// secret_cache_ttl, so each mint takes a fresh capability and none is held longer
	// than the exchange that uses it.
	mustWrite("POST", "sys/cred/sources/"+kmsExchangeSource, fmt.Sprintf(`{
		"type":"token_exchange","config":{
			"token_url":%q,"grant":"rfc8693","client_auth":"kms_private_key_jwt",
			"tls_skip_verify":"true","secret_spec":%q}}`,
		stsURL+txTokenPath, kmsSignerSpec),
		"create the token_exchange source")

	mustWrite("POST", "sys/cred/specs/"+kmsExchangeSpec, fmt.Sprintf(`{
		"type":"oauth_bearer_token","source":%q,"config":{
			"subject_token_source":"agent_identity",
			"audience":"https://api.internal.example.com"}}`, kmsExchangeSource),
		"create the consuming spec")

	h.GrantRole(t, leaderPort, "auth/jwt/", kmsChainRole,
		h.Role{Policies: []string{restEnv.Policy()}, CredSpec: kmsExchangeSpec}, nil)
}

// TestKMSClientAssertion_SignsWithAKeyWardenNeverHolds drives the whole chain: an agent
// request reaches a mount, which mints a downstream bearer by authenticating to an STS
// with an assertion signed inside the store. Nothing in Warden's configuration or
// storage holds the private key, and the relying party verifies the signature against
// the key's published public half before issuing anything.
func TestKMSClientAssertion_SignsWithAKeyWardenNeverHolds(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, version := provisionSigningKey(t)
	sts, assertions := serveAssertionVerifyingSTS(t, pubPEM)
	setupKMSAssertionChain(t, sts.URL, "RS256", 0)
	upstream.Reset()

	agentToken := h.GetJWT(t, txAgentA, "agent-secret")
	mint := func(what string) {
		t.Helper()
		status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
			AgentToken: agentToken,
			Role:       kmsChainRole,
		})
		if status != 200 {
			t.Fatalf("%s got status %d: %s", what, status, body)
		}
	}

	mint("first request")
	// The same caller again: the minted bearer is cached, so this must not cost another
	// exchange — and therefore not another signature.
	mint("second request")

	got := assertions()
	if len(got) == 0 {
		t.Fatal("the STS received no client assertion; the exchange never authenticated")
	}
	for i, a := range got {
		if !a.verified {
			t.Fatalf("assertion %d was refused: %s", i, a.reason)
		}
	}
	if len(got) != 1 {
		t.Errorf("the STS saw %d exchanges for one caller, want 1 (the minted bearer should be cached)", len(got))
	}

	a := got[0]
	if want := fmt.Sprintf("%s-v%d", kmsTransitKey, version); a.kid != want {
		t.Errorf("assertion kid %q, want %q — the kid must name the exact version that signed, or a relying party cannot select the right public key", a.kid, want)
	}
	if a.alg != "RS256" {
		t.Errorf("assertion alg %q, want RS256", a.alg)
	}
	if a.clientID != kmsClientID {
		t.Errorf("client_id %q on the wire, want %q", a.clientID, kmsClientID)
	}
	if want := sts.URL + txTokenPath; a.aud != want {
		t.Errorf("assertion aud %q, want the token endpoint %q", a.aud, want)
	}

	// And the bearer the STS issued for that assertion is what reached the upstream.
	var injected []string
	for _, req := range upstream.Requests() {
		if got := req.Header.Get("X-Custom-Auth"); got != "" {
			injected = append(injected, got)
		}
	}
	if len(injected) == 0 {
		t.Fatal("no proxied request carried an injected credential")
	}
	for i, v := range injected {
		if !strings.Contains(v, kmsBearer) {
			t.Errorf("proxied request %d carried %q, want the bearer minted against the signed assertion", i, v)
		}
	}
}

// TestKMSClientAssertion_RefusesAKeyItCannotUse: the capability is validated against the
// real key when it is minted, so an algorithm the key cannot sign fails there — naming
// the key — rather than as an assertion the STS rejects for reasons it will not explain.
func TestKMSClientAssertion_RefusesAKeyItCannotUse(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, _ := provisionSigningKey(t)
	sts, assertions := serveAssertionVerifyingSTS(t, pubPEM)
	// ES256 against an RSA key: a mismatch only the store can settle, so the chain is
	// built asking for it from the start rather than edited afterwards — a referenced
	// spec cannot be replaced while something points at it.
	setupKMSAssertionChain(t, sts.URL, "ES256", 0)
	upstream.Reset()

	status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
		AgentToken: h.GetJWT(t, txAgentA, "agent-secret"),
		Role:       kmsChainRole,
	})
	if status == 200 {
		t.Fatalf("the mint succeeded with an algorithm the key cannot sign: %s", body)
	}
	if !strings.Contains(string(body), kmsTransitKey) {
		t.Errorf("the failure did not name the key: %s", body)
	}
	if n := len(assertions()); n != 0 {
		t.Errorf("the STS saw %d assertions; the mismatch should have failed before anything was sent", n)
	}
}

// TestKMSClientAssertion_BearerOutlivesTheCapability: the capability is spent on the
// one assertion that earns the bearer, so the bearer is served for as long as the STS
// said it lives — not cut short to the capability's lifetime. The capability here lasts
// 15s (above the 10s it is treated as spent ahead of its expiry, or no mint could use
// it); the STS issues an 1800s bearer. A request after the capability lapsed is still
// served from the cached bearer, without another exchange.
func TestKMSClientAssertion_BearerOutlivesTheCapability(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, _ := provisionSigningKey(t)
	sts, assertions := serveAssertionVerifyingSTS(t, pubPEM)
	setupKMSAssertionChain(t, sts.URL, "RS256", 15)
	upstream.Reset()

	agentToken := h.GetJWT(t, txAgentA, "agent-secret")
	mint := func(what string) {
		t.Helper()
		status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
			AgentToken: agentToken,
			Role:       kmsChainRole,
		})
		if status != 200 {
			t.Fatalf("%s got status %d: %s", what, status, body)
		}
	}

	mint("first request")
	time.Sleep(16 * time.Second)
	mint("request after the capability lapsed")

	got := assertions()
	if len(got) != 1 {
		t.Fatalf("the STS saw %d exchanges, want 1 — the bearer was bounded by the capability's lifetime instead of its own", len(got))
	}
	if !got[0].verified {
		t.Fatalf("the assertion was refused: %s", got[0].reason)
	}
}

// Names for the cached-capability row. It needs its own source pointing at a counting
// proxy, so it cannot share the objects the rows above build.
const (
	kmsProxiedVaultSource   = "fc-kms-vault-proxied"
	kmsCachedSignerSpec     = "fc-kms-cached-signer"
	kmsCachedExchangeSource = "fc-kms-cached-tx-src"
	kmsCachedExchangeSpec   = "fc-kms-cached-tx-cred"
	kmsCachedRole           = "fc-kms-cached-tx"
)

// vaultCallCounts is what reached the store, by kind of call.
type vaultCallCounts struct {
	logins   int // federated logins: one per capability minted
	keyReads int // key validation: one per capability minted
	signs    int // signatures: one per assertion
}

// serveCountingVaultProxy forwards to the store and counts the calls that distinguish
// "minted a new capability" from "reused a cached one". Warden reaches the store only
// through the address on its source, so pointing a source here makes those counts
// observable — which they are not from the outside otherwise.
func serveCountingVaultProxy(t *testing.T) (*httptest.Server, func() vaultCallCounts) {
	t.Helper()

	target, err := url.Parse("http://127.0.0.1:8200")
	if err != nil {
		t.Fatalf("parsing the store address: %v", err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)

	var (
		mu sync.Mutex
		c  vaultCallCounts
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch {
		case strings.Contains(r.URL.Path, "/auth/jwt-warden/login"):
			c.logins++
		case strings.Contains(r.URL.Path, "/transit/sign/"):
			c.signs++
		case strings.Contains(r.URL.Path, "/transit/keys/"):
			c.keyReads++
		}
		mu.Unlock()
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	return srv, func() vaultCallCounts {
		mu.Lock()
		defer mu.Unlock()
		return c
	}
}

// setupCachedCapabilityChain builds the same arrangement as the rows above, but reaching
// the store through the counting proxy and with the consuming source opting into caching
// the fetched capability.
func setupCachedCapabilityChain(t *testing.T, stsURL, vaultProxyURL, secretCacheTTL string) {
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
		h.RevokeRole(t, leaderPort, "auth/jwt/", kmsCachedRole)
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+kmsCachedExchangeSpec, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+kmsCachedExchangeSource, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/specs/"+kmsCachedSignerSpec, leaderPort, "")
		h.APIRequest(t, "DELETE", "sys/cred/sources/"+kmsProxiedVaultSource, leaderPort, "")
	}
	clear()
	t.Cleanup(clear)

	// Same federation as the shared source, reached through the proxy so every call the
	// capability costs is counted. The narrow role is still pinned on the spec.
	mustWrite("POST", "sys/cred/sources/"+kmsProxiedVaultSource, fmt.Sprintf(`{
		"type":"hvault","config":{
			"vault_address":%q,"tls_skip_verify":true,"auth_method":"oidc_federation",
			"jwt_role":"warden-e2e-warden-fed","jwt_mount":"jwt-warden",
			"audience":"https://vault.e2e.warden"}}`, vaultProxyURL),
		"create the proxied federation source")

	mustWrite("POST", "sys/cred/specs/"+kmsCachedSignerSpec, fmt.Sprintf(`{
		"type":"key_value","source":%q,"config":{
			"mint_method":"transit_signer","jwt_role":%q,"transit_mount":"transit",
			"transit_key":%q,"signing_alg":"RS256","payload.client_id":%q,
			"subject_token_source":"warden_identity"}}`,
		kmsProxiedVaultSource, kmsSignerRole, kmsTransitKey, kmsClientID),
		"create the cached signing-capability spec")

	mustWrite("POST", "sys/cred/sources/"+kmsCachedExchangeSource, fmt.Sprintf(`{
		"type":"token_exchange","config":{
			"token_url":%q,"grant":"rfc8693","client_auth":"kms_private_key_jwt",
			"tls_skip_verify":"true","secret_spec":%q,"secret_cache_ttl":%q}}`,
		stsURL+txTokenPath, kmsCachedSignerSpec, secretCacheTTL),
		"create the caching token_exchange source")

	mustWrite("POST", "sys/cred/specs/"+kmsCachedExchangeSpec, fmt.Sprintf(`{
		"type":"oauth_bearer_token","source":%q,"config":{
			"subject_token_source":"agent_identity",
			"audience":"https://api.internal.example.com"}}`, kmsCachedExchangeSource),
		"create the cached consuming spec")

	h.GrantRole(t, leaderPort, "auth/jwt/", kmsCachedRole,
		h.Role{Policies: []string{restEnv.Policy()}, CredSpec: kmsCachedExchangeSpec}, nil)
}

// TestKMSClientAssertion_CachedCapabilityIsReusedAndStillSigns covers the arrangement the
// other rows deliberately avoid: secret_cache_ttl set, so one signing capability serves
// more than one exchange.
//
// It rests on the two caches being keyed differently. The minted bearer is keyed by
// session, so a second session misses it and must exchange again; the fetched capability
// is keyed by agent identity, so the same agent's second exchange hits it. Two sessions
// for one agent therefore mean two exchanges but one capability — which is only visible
// by counting what reached the store, hence the proxy.
//
// The property worth having is the second half: a capability that has been through the
// cache still signs, and the assertion it produces still verifies. Nothing about the
// round trip may disturb the token, the pinned version, or the key id.
func TestKMSClientAssertion_CachedCapabilityIsReusedAndStillSigns(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, version := provisionSigningKey(t)
	sts, assertions := serveAssertionVerifyingSTS(t, pubPEM)
	proxy, counts := serveCountingVaultProxy(t)
	// Far longer than the capability's own lifetime, so the clamp — not this value —
	// is what bounds the entry.
	setupCachedCapabilityChain(t, sts.URL, proxy.URL, "10m")
	upstream.Reset()

	// Two sessions, one agent: distinct session tokens miss the credential cache, while
	// the agent identity behind them hits the capability cache.
	for i, what := range []string{"first session", "second session"} {
		status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
			AgentToken: h.GetJWT(t, txAgentA, "agent-secret"),
			Role:       kmsCachedRole,
		})
		if status != 200 {
			t.Fatalf("%s (request %d) got status %d: %s", what, i+1, status, body)
		}
	}

	got := assertions()
	if len(got) != 2 {
		t.Fatalf("the STS saw %d exchanges, want 2 (one per session)", len(got))
	}
	for i, a := range got {
		if !a.verified {
			t.Fatalf("assertion %d was refused: %s — a capability that has been through the cache must still sign", i, a.reason)
		}
	}

	// Both exchanges presented the same key and version, which is what being served the
	// same capability means on the wire.
	wantKid := fmt.Sprintf("%s-v%d", kmsTransitKey, version)
	for i, a := range got {
		if a.kid != wantKid {
			t.Errorf("assertion %d carried kid %q, want %q", i, a.kid, wantKid)
		}
	}

	c := counts()
	if c.signs != 2 {
		t.Errorf("the store performed %d signatures, want 2 — one per exchange", c.signs)
	}
	if c.logins != 1 {
		t.Errorf("the store saw %d federated logins, want 1 — the second exchange should have reused the cached capability, not minted another", c.logins)
	}
	if c.keyReads != 1 {
		t.Errorf("the store saw %d key validations, want 1 — a reused capability is not re-validated", c.keyReads)
	}
}

// assertionTrail is what a node's audit log holds for one request: its request
// entry, its response entry, and the assertion entries of the JWTs signed for it,
// each with its place in the log.
type assertionTrail struct {
	node, responseAt int
	probe            string
	request          audit.LogEntry
	response         audit.LogEntry
	assertions       map[string]audit.LogEntry // by assertion id
	positions        map[string]int            // by assertion id
}

// readAssertionTrail waits for the response entry of the request to probe on node,
// the node that served it, and reads the request's entries.
func readAssertionTrail(t *testing.T, node int, probe string) assertionTrail {
	t.Helper()
	h.AwaitAuditEntries(t, node, probe, 1, func(e audit.LogEntry) bool { return e.Type == string(audit.EntryTypeResponse) })
	tr := assertionTrail{node: node, probe: probe, responseAt: -1,
		assertions: map[string]audit.LogEntry{}, positions: map[string]int{}}
	for i, e := range h.ReadAuditEntries(t, node, probe) {
		switch {
		case e.Request == nil:
		case e.Type == string(audit.EntryTypeRequest):
			tr.request = e
		case e.Type == string(audit.EntryTypeResponse):
			tr.response, tr.responseAt = e, i
		case e.Type == string(audit.EntryTypeAssertion) && e.Assertion != nil:
			tr.assertions[e.Assertion.ID], tr.positions[e.Assertion.ID] = e, i
		}
	}
	if tr.request.Request == nil || tr.response.Response == nil || tr.response.Response.Credential == nil {
		t.Fatalf("node %d audit log: no request entry, or no response entry with a credential, for %s", node, probe)
	}
	return tr
}

// signedFor returns the assertion entries of the JWTs the response's credential
// lists, by id, and fails unless each carries the request and precedes the response.
func (tr assertionTrail) signedFor(t *testing.T) map[string]audit.LogEntry {
	t.Helper()
	ids := tr.response.Response.Credential.AssertionIDs
	if len(ids) == 0 {
		t.Fatal("the response lists no assertion ids")
	}
	out := map[string]audit.LogEntry{}
	for _, id := range ids {
		e, ok := tr.assertions[id]
		switch {
		case !ok:
			t.Errorf("the response lists %s, but no assertion entry for the request has that id", id)
			continue
		case e.Request.ID != tr.request.Request.ID:
			t.Errorf("assertion %s names request %s, want %s", id, e.Request.ID, tr.request.Request.ID)
		case tr.positions[id] > tr.responseAt:
			t.Errorf("assertion %s was written after the response that lists it", id)
		}
		out[id] = e
	}
	return out
}

// ofKind returns the one entry of entries whose assertion is of kind, and its id.
func ofKind(t *testing.T, entries map[string]audit.LogEntry, kind string) (string, *audit.Assertion) {
	t.Helper()
	var id string
	for k, e := range entries {
		if e.Assertion.Kind != kind {
			continue
		}
		if id != "" {
			t.Fatalf("two %s assertions, %s and %s, want one", kind, id, k)
		}
		id = k
	}
	if id == "" {
		t.Fatalf("no %s assertion among %v", kind, entries)
	}
	return id, entries[id].Assertion
}

// TestKMSClientAssertion_EverySignedJWTIsAuditedBeforeItsResponse: the request signs
// two JWTs, the identity assertion that fetches the signing capability and the client
// assertion the capability signs. Each has an entry that carries the request and is
// written before the response, which lists both, and each entry names the key and
// version that signed. The assertion the STS received is found in the log by its
// token_hmac. A later request served from the cache signs nothing, and its response
// lists the same JWTs.
func TestKMSClientAssertion_EverySignedJWTIsAuditedBeforeItsResponse(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, version := provisionSigningKey(t)
	sts, assertions := serveAssertionVerifyingSTS(t, pubPEM)
	setupKMSAssertionChain(t, sts.URL, "RS256", 0)
	upstream.Reset()

	agentToken := h.GetJWT(t, txAgentA, "agent-secret")
	mint := func(what string) assertionTrail {
		t.Helper()
		probe := h.ProbePath("kms-assertion-trail")
		status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
			AgentToken: agentToken,
			Role:       kmsChainRole,
			Path:       probe,
		})
		if status != 200 {
			t.Fatalf("%s got status %d: %s", what, status, body)
		}
		return readAssertionTrail(t, h.NodeNumberForPort(currentLeaderPort(t)), probe)
	}

	first := mint("first request")
	signed := first.signedFor(t)
	if len(signed) != 2 {
		t.Fatalf("the response lists %d JWTs, want 2: the identity assertion and the client assertion", len(signed))
	}
	identityID, identity := ofKind(t, signed, "identity")
	clientID, client := ofKind(t, signed, "client")

	if identity.SpecName != kmsSignerSpec || identity.Signer.Backend != "transit" ||
		!strings.HasPrefix(identity.Signer.Key, "warden-oidc-") || identity.Signer.Version == "" {
		t.Errorf("the identity assertion's entry names spec %q and signer %+v, want %s and an issuer key in transit with its version",
			identity.SpecName, identity.Signer, kmsSignerSpec)
	}

	signer := client.Signer
	signer.Mount = strings.Trim(signer.Mount, "/")
	if want := (audit.Signer{Backend: "transit", Mount: "transit", Key: kmsTransitKey, Version: fmt.Sprint(version)}); signer != want {
		t.Errorf("the client assertion's signer is %+v, want %+v: the key and version transit signed with", client.Signer, want)
	}
	if client.SpecName != kmsExchangeSpec || client.SourceName != kmsExchangeSource {
		t.Errorf("the client assertion's entry names spec %q and source %q, want %s and %s",
			client.SpecName, client.SourceName, kmsExchangeSpec, kmsExchangeSource)
	}
	if client.Kid != fmt.Sprintf("%s-v%d", kmsTransitKey, version) || client.Iss != kmsClientID || client.Sub != kmsClientID ||
		!slices.Equal(client.Aud, audit.Audience{sts.URL + txTokenPath}) {
		t.Errorf("the client assertion's entry has kid %q, iss %q, sub %q, aud %q, want the assertion's own",
			client.Kid, client.Iss, client.Sub, client.Aud)
	}

	// The assertion on the wire is the one the entry records: its id is the jti, and
	// its token_hmac is what audit-hash gives for the assertion the STS received.
	wire := assertions()
	if len(wire) != 1 {
		t.Fatalf("the STS saw %d exchanges, want 1", len(wire))
	}
	if jti := jwtPart(wire[0].jwt, 1)["jti"]; jti != clientID {
		t.Errorf("the client assertion's entry has id %s, want the jti on the wire, %v", clientID, jti)
	}
	hmacs := h.AuditTokenHMACs(t, first.node, first.probe)
	if want := h.AuditHash(t, currentLeaderPort(t), "default", wire[0].jwt); hmacs[clientID] != want {
		t.Errorf("the client assertion's entry has token_hmac %q, want %q, the hash of the assertion the STS received", hmacs[clientID], want)
	}
	if hmacs[identityID] == "" || hmacs[identityID] == hmacs[clientID] {
		t.Errorf("the identity assertion's entry has token_hmac %q, want its own", hmacs[identityID])
	}

	// The same caller again: served from the cache, with nothing signed.
	second := mint("request served from the cache")
	if n := len(second.assertions); n != 0 {
		t.Errorf("a request served from the cache wrote %d assertion entries, want none", n)
	}
	was, now := first.response.Response.Credential, second.response.Response.Credential
	if now.CredentialID != was.CredentialID || !slices.Equal(now.AssertionIDs, was.AssertionIDs) {
		t.Errorf("the cached credential is %s listing %v, want %s listing %v",
			now.CredentialID, now.AssertionIDs, was.CredentialID, was.AssertionIDs)
	}
	if n := len(assertions()); n != 1 {
		t.Errorf("the STS saw %d exchanges, want 1: the second request is served from the cache", n)
	}
}

// TestKMSClientAssertion_SignedThroughAStandbyIsAuditedOnTheLeader: a request a
// follower forwards is minted on the leader, so the leader's log holds the JWTs signed
// for it, under the request id the leader gave it and before its response, and the
// follower's log holds nothing for it.
func TestKMSClientAssertion_SignedThroughAStandbyIsAuditedOnTheLeader(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, restEnv)

	pubPEM, _ := provisionSigningKey(t)
	sts, _ := serveAssertionVerifyingSTS(t, pubPEM)
	setupKMSAssertionChain(t, sts.URL, "RS256", 0)
	upstream.Reset()

	standby, probe := standbyPort(t), h.ProbePath("kms-assertion-standby")
	status, body, _ := h.ChainRequest(t, standby, restEnv, h.ChainOpts{
		AgentToken: h.GetJWT(t, txAgentA, "agent-secret"),
		Role:       kmsChainRole,
		Path:       probe,
	})
	if status != 200 {
		t.Fatalf("status %d: %s", status, body)
	}

	trail := readAssertionTrail(t, h.NodeNumberForPort(currentLeaderPort(t)), probe)
	if n := len(trail.signedFor(t)); n != 2 {
		t.Errorf("the response lists %d JWTs, want 2: the identity assertion and the client assertion", n)
	}
	if entries := h.ReadAuditEntries(t, h.NodeNumberForPort(standby), probe); len(entries) != 0 {
		t.Errorf("the follower audited a request it forwarded: %d entries", len(entries))
	}
}
