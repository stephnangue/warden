package core

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/cap/jwt"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyEqual reports whether two signing keys' private halves are equal. Both
// *rsa.PrivateKey and *ecdsa.PrivateKey implement Equal(crypto.PrivateKey).
func keyEqual(a, b crypto.Signer) bool {
	e, ok := a.(interface{ Equal(crypto.PrivateKey) bool })
	return ok && e.Equal(b)
}

// rs256Keyset wraps a single RS256 keyset as the per-algorithm map the issuer uses.
func rs256Keyset(active, next *signingKey, retired []*signingKey) map[string]*algKeyset {
	return map[string]*algKeyset{oidcAlgRS256: {active: active, next: next, retired: retired}}
}

// rs256Keys returns an issuer's RS256 active, next, and retired keys.
func rs256Keys(iss *OIDCIssuer) (active, next *signingKey, retired []*signingKey) {
	ks := iss.Keys()[oidcAlgRS256]
	if ks == nil {
		return nil, nil, nil
	}
	return ks.active, ks.next, ks.retired
}

// loadRS256 loads the persisted keyset and returns the RS256 keyset's active,
// next, and retired keys (all nil when none is persisted).
func loadRS256(ctx context.Context, storage sdklogical.Storage) (active, next *signingKey, retired []*signingKey, err error) {
	keysets, err := loadKeySet(ctx, storage, nil, 0, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	ks := keysets[oidcAlgRS256]
	if ks == nil {
		return nil, nil, nil, nil
	}
	return ks.active, ks.next, ks.retired, nil
}

// persistRS256 persists a single RS256 keyset (the pre-map helper shape).
func persistRS256(ctx context.Context, storage sdklogical.Storage, active, next *signingKey, retired []*signingKey) error {
	return persistKeySet(ctx, storage, rs256Keyset(active, next, retired))
}

// mustGen generates a signing key for alg or fails the test.
func mustGen(t testing.TB, alg string) *signingKey {
	t.Helper()
	k, err := generateSigningKey(alg)
	if err != nil {
		t.Fatalf("generateSigningKey(%s): %v", alg, err)
	}
	return k
}

// assertionLog is an assertion recorder that keeps what it is handed, or
// refuses all of it with err.
type assertionLog struct {
	mu  sync.Mutex
	got []*credential.SignedAssertion
	err error
}

func (l *assertionLog) RecordAssertion(_ context.Context, a *credential.SignedAssertion) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return "", l.err
	}
	l.got = append(l.got, a)
	return "recorded", nil
}

// recorded returns what the log took.
func (l *assertionLog) recorded() []*credential.SignedAssertion {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*credential.SignedAssertion(nil), l.got...)
}

// testGate returns a gate that records into a fresh log.
func testGate() (*credential.AssertionGate, *assertionLog) {
	log := &assertionLog{}
	return credential.NewAssertionGate(log, nil), log
}

// requestCtx is the context an assertion is signed under for a request: it
// carries the request's audit entry, as the request handler's mint does. The
// issuer a core wires refuses to sign for no request.
func requestCtx() context.Context {
	return credential.WithAssertionOrigin(context.Background(), &audit.LogEntry{Request: &audit.Request{ID: "req-1"}})
}

// acceptingGate returns a gate that records everything, for tests that do not
// read what it records.
func acceptingGate() *credential.AssertionGate {
	gate, _ := testGate()
	return gate
}

// newReadyIssuer returns a fully-ready issuer: an active key for EVERY supported
// algorithm (so Ready() is true). RS256-focused tests reach the RS256 key via
// rs256Keys; the extra ES256 key just rides along in the JWKS.
func newReadyIssuer(t *testing.T, issuerURL string) *OIDCIssuer {
	t.Helper()
	return newReadyIssuerWithGate(t, issuerURL, acceptingGate())
}

// newReadyIssuerWithGate is newReadyIssuer, handing what it signs to gate.
func newReadyIssuerWithGate(t testing.TB, issuerURL string, gate *credential.AssertionGate) *OIDCIssuer {
	t.Helper()
	iss := NewOIDCIssuer(issuerURL, gate)
	iss.RestoreKeys(map[string]*algKeyset{
		oidcAlgRS256: {active: mustGen(t, oidcAlgRS256)},
		oidcAlgES256: {active: mustGen(t, oidcAlgES256)},
	})
	return iss
}

// newReadyIssuerWithNext returns a fully-ready issuer with an active + pre-published
// next key for every supported algorithm, plus the RS256 active/next, for
// rotation-shaped tests.
func newReadyIssuerWithNext(t *testing.T, issuerURL string) (iss *OIDCIssuer, active, next *signingKey) {
	t.Helper()
	iss = NewOIDCIssuer(issuerURL, acceptingGate())
	active, next = mustGen(t, oidcAlgRS256), mustGen(t, oidcAlgRS256)
	iss.RestoreKeys(map[string]*algKeyset{
		oidcAlgRS256: {active: active, next: next},
		oidcAlgES256: {active: mustGen(t, oidcAlgES256), next: mustGen(t, oidcAlgES256)},
	})
	return iss, active, next
}

// serveJWKS stands up an httptest server returning the issuer's JWKS, so a real
// cap/jwt validator can fetch and verify against it exactly like an upstream STS.
func serveJWKS(t *testing.T, iss *OIDCIssuer) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, err := iss.JWKS()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// wardenSubject is the native-identity subject an assertion of te names. The
// implementation and its rationale live on credential.AssertionIdentity.
func wardenSubject(te *logical.TokenEntry) string {
	return identityFromTokenEntry(te).Subject()
}

// TestOIDCIssuer_Mint_VerifiesAgainstJWKS is the interoperability proof: a minted
// assertion validates against the published JWKS using the same verifier library
// (hashicorp/cap/jwt) an upstream would use, and carries the expected claims.
func TestOIDCIssuer_Mint_VerifiesAgainstJWKS(t *testing.T) {
	const issuerURL = "https://warden-oidc.example.com"
	iss := newReadyIssuer(t, issuerURL)
	jwks := serveJWKS(t, iss)

	te := &logical.TokenEntry{
		PrincipalID:   "spiffe://acme.internal/agent/refund-bot",
		RoleName:      "payments-agent",
		NamespaceID:   "ns-1234",
		NamespacePath: "/acme/prod/",
		MountAccessor: "auth_jwt_abc",
	}
	const audience = "https://sso.acme.internal/realms/acme"

	token, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256})
	if err != nil {
		t.Fatalf("MintIdentityAssertion: %v", err)
	}

	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	if err != nil {
		t.Fatalf("NewJSONWebKeySet: %v", err)
	}
	validator, err := jwt.NewValidator(keySet)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	claims, err := validator.Validate(ctx, token, jwt.Expected{
		Issuer:            issuerURL,
		Audiences:         []string{audience},
		SigningAlgorithms: []jwt.Alg{jwt.RS256},
	})
	if err != nil {
		t.Fatalf("validate minted assertion against JWKS: %v", err)
	}

	if got := claims["sub"]; got != "wid:ns-1234:auth_jwt_abc:spiffe://acme.internal/agent/refund-bot" {
		t.Errorf("sub = %v", got)
	}
	if got := claims["warden_role"]; got != "ns-1234/payments-agent" {
		t.Errorf("warden_role = %v", got)
	}
	// The agent's composite sub carries its namespace and mount, so neither is
	// stated again.
	for _, gone := range []string{"warden_namespace", "warden_auth_mount", "warden_sub"} {
		if got, ok := claims[gone]; ok {
			t.Errorf("%s = %v, want absent", gone, got)
		}
	}
}

// TestOIDCIssuer_Mint_WardenMetadataClaim verifies that projected metadata rides
// under a single nested "warden_metadata" claim, verifiable against the JWKS, and
// that an empty projection emits no such claim (byte-for-byte the prior behavior).
func TestOIDCIssuer_Mint_WardenMetadataClaim(t *testing.T) {
	const issuerURL = "https://warden-oidc.example.com"
	iss := newReadyIssuer(t, issuerURL)
	jwks := serveJWKS(t, iss)
	te := &logical.TokenEntry{PrincipalID: "p", RoleName: "r", NamespaceID: "n", MountAccessor: "m"}
	const audience = "sts.amazonaws.com"

	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	require.NoError(t, err)
	validator, err := jwt.NewValidator(keySet)
	require.NoError(t, err)
	expected := jwt.Expected{Issuer: issuerURL, Audiences: []string{audience}, SigningAlgorithms: []jwt.Alg{jwt.RS256}}

	// With metadata: exactly the passed keys appear, nested under warden_metadata.
	withMeta, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Metadata: map[string]string{"team": "payments", "env": "prod"}, Alg: oidcAlgRS256})
	require.NoError(t, err)
	claims, err := validator.Validate(ctx, withMeta, expected)
	require.NoError(t, err)
	md, ok := claims["warden_metadata"].(map[string]interface{})
	require.True(t, ok, "warden_metadata claim missing or wrong type: %v", claims["warden_metadata"])
	assert.Equal(t, "payments", md["team"])
	assert.Equal(t, "prod", md["env"])
	assert.Len(t, md, 2)

	// Empty projection: no warden_metadata claim at all.
	for _, empty := range []map[string]string{nil, {}} {
		noMeta, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Metadata: empty, Alg: oidcAlgRS256})
		require.NoError(t, err)
		claims, err := validator.Validate(ctx, noMeta, expected)
		require.NoError(t, err)
		_, present := claims["warden_metadata"]
		assert.False(t, present, "warden_metadata must be absent for empty projection %v", empty)
	}
}

// TestOIDCIssuer_Mint_WardenResourceClaim verifies that a named resource rides as
// the top-level "warden_resource" claim (verifiable against the JWKS), and that an
// empty resource emits no such claim (byte-for-byte the prior behavior).
func TestOIDCIssuer_Mint_WardenResourceClaim(t *testing.T) {
	const issuerURL = "https://warden-oidc.example.com"
	iss := newReadyIssuer(t, issuerURL)
	jwks := serveJWKS(t, iss)
	te := &logical.TokenEntry{PrincipalID: "p", RoleName: "r", NamespaceID: "n", MountAccessor: "m"}
	const audience = "sts.amazonaws.com"

	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	require.NoError(t, err)
	validator, err := jwt.NewValidator(keySet)
	require.NoError(t, err)
	expected := jwt.Expected{Issuer: issuerURL, Audiences: []string{audience}, SigningAlgorithms: []jwt.Alg{jwt.RS256}}

	// With a resource: the exact string appears as a top-level claim. A ':' in the
	// value is carried verbatim (the claim is opaque, never parsed).
	const resource = "aws-secretsmanager:prod/db"
	withRes, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256, Resource: resource})
	require.NoError(t, err)
	claims, err := validator.Validate(ctx, withRes, expected)
	require.NoError(t, err)
	assert.Equal(t, resource, claims["warden_resource"])

	// Empty resource: no warden_resource claim at all.
	noRes, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256})
	require.NoError(t, err)
	claims, err = validator.Validate(ctx, noRes, expected)
	require.NoError(t, err)
	_, present := claims["warden_resource"]
	assert.False(t, present, "warden_resource must be absent when no resource is named")
}

// TestOIDCIssuer_ES256_MintAndJWKS proves the ES256 path end-to-end: an ES256 key
// mints an assertion that verifies against the served JWKS via cap/jwt (which
// rejects a DER-encoded signature, so this guards the raw R‖S JWS encoding), and
// the JWKS renders a proper EC JWK.
func TestOIDCIssuer_ES256_MintAndJWKS(t *testing.T) {
	const issuerURL = "https://warden-oidc.example.com"
	iss := NewOIDCIssuer(issuerURL, acceptingGate())
	key, err := generateSigningKey(oidcAlgES256)
	require.NoError(t, err)
	iss.RestoreKeys(map[string]*algKeyset{oidcAlgES256: {active: key}})
	jwks := serveJWKS(t, iss)

	te := &logical.TokenEntry{PrincipalID: "p", RoleName: "r", NamespaceID: "n", MountAccessor: "m"}
	const audience = "sts.amazonaws.com"
	token, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgES256})
	require.NoError(t, err)

	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	require.NoError(t, err)
	validator, err := jwt.NewValidator(keySet)
	require.NoError(t, err)
	// Allow ONLY ES256: verification passing proves the header alg is ES256 and the
	// signature is a valid raw-R‖S ES256 signature (a DER signature would fail here).
	claims, err := validator.Validate(ctx, token, jwt.Expected{
		Issuer: issuerURL, Audiences: []string{audience}, SigningAlgorithms: []jwt.Alg{jwt.ES256},
	})
	require.NoError(t, err)
	assert.Equal(t, wardenSubject(te), claims["sub"])

	// The JWKS entry is a P-256 EC JWK (crv/x/y, no RSA n/e).
	body, err := iss.JWKS()
	require.NoError(t, err)
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(body, &set))
	require.Len(t, set.Keys, 1)
	k := set.Keys[0]
	assert.Equal(t, "EC", k["kty"])
	assert.Equal(t, "P-256", k["crv"])
	assert.Equal(t, "ES256", k["alg"])
	assert.Equal(t, key.kid, k["kid"])
	assert.NotEmpty(t, k["x"])
	assert.NotEmpty(t, k["y"])
	_, hasN := k["n"]
	assert.False(t, hasN, "EC JWK must not carry RSA n")

	// Discovery advertises the active key's algorithm.
	disc, err := iss.DiscoveryDocument(jwks.URL)
	require.NoError(t, err)
	var d struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	require.NoError(t, json.Unmarshal(disc, &d))
	assert.Equal(t, []string{"ES256"}, d.Algs)
}

// TestOIDCIssuer_ES256_StorageRoundTrip verifies an ES256 key survives the
// polymorphic PKCS#8 storage path (alg preserved, key reloads).
func TestOIDCIssuer_ES256_StorageRoundTrip(t *testing.T) {
	orig, err := generateSigningKey(oidcAlgES256)
	require.NoError(t, err)

	stored, err := toStored(orig)
	require.NoError(t, err)
	assert.Equal(t, "ES256", stored.Alg)

	loaded, err := fromStored(stored, nil, 0)
	require.NoError(t, err)
	assert.Equal(t, orig.kid, loaded.kid)
	assert.Equal(t, "ES256", loaded.alg)
	assert.True(t, keyEqual(loaded.key, orig.key), "reloaded ES256 key must equal the original")
}

// TestOIDCIssuer_KeyStorage_RejectsOldVersion ensures an unrecognized keyset
// version fails loudly rather than being silently regenerated over (which would
// destroy an existing keyset and orphan in-flight assertions).
func TestOIDCIssuer_KeyStorage_RejectsOldVersion(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)

	require.NoError(t, storage.Put(ctx, &sdklogical.StorageEntry{
		Key: oidcKeySetPath, Value: []byte(`{"version":2,"active":{}}`),
	}))
	_, err := loadKeySet(ctx, storage, nil, 0, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported keyset version 2")
}

// TestOIDCIssuer_JWKS_EmptyIsArray ensures the JWKS renders keys as [] (a valid
// RFC 7517 array), not null, when the issuer holds no keys.
func TestOIDCIssuer_JWKS_EmptyIsArray(t *testing.T) {
	body, err := NewOIDCIssuer("https://iss.example", acceptingGate()).JWKS()
	require.NoError(t, err)
	assert.JSONEq(t, `{"keys":[]}`, string(body))
}

// TestOIDCIssuer_AlgSpec_Extensible proves the algorithm descriptor table
// generalizes over BOTH a different hash (SHA-384) and a different EC curve (P-384):
// RS384 and ES384 — present in oidcAlgSpecs but not yet in oidcSupportedAlgs —
// generate, sign, and verify against the served JWKS end-to-end. Enabling either is
// then just adding its name to oidcSupportedAlgs and the credential OneOf.
func TestOIDCIssuer_AlgSpec_Extensible(t *testing.T) {
	cases := []struct {
		alg    string
		jwtAlg jwt.Alg
		kty    string
		crv    string
	}{
		{oidcAlgRS384, jwt.RS384, "RSA", ""},
		{oidcAlgES384, jwt.ES384, "EC", "P-384"},
	}
	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			const issuerURL = "https://iss.example"
			iss := NewOIDCIssuer(issuerURL, acceptingGate())
			iss.RestoreKeys(map[string]*algKeyset{tc.alg: {active: mustGen(t, tc.alg)}})
			jwks := serveJWKS(t, iss)

			te := &logical.TokenEntry{PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}
			tok, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: tc.alg})
			require.NoError(t, err)

			ctx := context.Background()
			keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
			require.NoError(t, err)
			validator, err := jwt.NewValidator(keySet)
			require.NoError(t, err)
			_, err = validator.Validate(ctx, tok, jwt.Expected{
				Issuer: issuerURL, Audiences: []string{"aud"}, SigningAlgorithms: []jwt.Alg{tc.jwtAlg},
			})
			require.NoError(t, err, "%s assertion must verify against the JWKS", tc.alg)

			// The JWKS renders the correct key type / curve for the new algorithm.
			body, err := iss.JWKS()
			require.NoError(t, err)
			var set struct {
				Keys []map[string]any `json:"keys"`
			}
			require.NoError(t, json.Unmarshal(body, &set))
			require.Len(t, set.Keys, 1)
			assert.Equal(t, tc.kty, set.Keys[0]["kty"])
			if tc.crv != "" {
				assert.Equal(t, tc.crv, set.Keys[0]["crv"])
			}
		})
	}
}

// TestOIDCIssuer_FailClosed covers the cases where minting must refuse.
func TestOIDCIssuer_FailClosed(t *testing.T) {
	te := &logical.TokenEntry{PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}

	// Not ready: no active key.
	notReady := NewOIDCIssuer("https://iss.example", acceptingGate())
	if notReady.Ready() {
		t.Fatal("issuer with no key must not be ready")
	}
	if _, err := notReady.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256}); err == nil {
		t.Error("mint must fail closed when no active key is installed")
	}

	ready := newReadyIssuer(t, "https://iss.example")
	if _, err := ready.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "", TTL: time.Minute, Alg: oidcAlgRS256}); err == nil {
		t.Error("mint must fail closed on empty audience")
	}
	if _, err := ready.MintIdentityAssertion(context.Background(), nil, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256}); err == nil {
		t.Error("mint must fail closed on nil token entry")
	}
	if _, err := ready.MintIdentityAssertion(context.Background(), &logical.TokenEntry{}, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256}); err == nil {
		t.Error("mint must fail closed when the principal is empty")
	}

	// A next key alone (no active) is not ready — the next key never signs until
	// it is promoted to active.
	// RS256 has a next key but no active (ES256 is complete, so the not-ready state
	// is caused specifically by RS256 lacking an active key, not by a missing alg).
	nextOnly := NewOIDCIssuer("https://iss.example", acceptingGate())
	nextOnly.RestoreKeys(map[string]*algKeyset{
		oidcAlgRS256: {next: mustGen(t, oidcAlgRS256)},
		oidcAlgES256: {active: mustGen(t, oidcAlgES256), next: mustGen(t, oidcAlgES256)},
	})
	if nextOnly.Ready() {
		t.Error("an issuer with only a next key for an alg must not be ready")
	}
	if _, err := nextOnly.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256}); err == nil {
		t.Error("mint must fail closed when the alg has only a next key")
	}
}

// TestOIDCIssuer_KeyStorage_RoundTrip verifies the signing key survives a
// persist/load cycle through a barrier view (so a promoted standby can reload the
// key an active node generated) and still signs a verifiable assertion.
func TestOIDCIssuer_KeyStorage_RoundTrip(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	ctx := context.Background()

	// No key yet -> (nil, nil, nil, nil).
	got, _, _, err := loadRS256(ctx, storage)
	if err != nil {
		t.Fatalf("loadKeySet (empty): %v", err)
	}
	if got != nil {
		t.Fatal("expected no signing key before one is persisted")
	}

	original, err := generateSigningKey(oidcAlgRS256)
	if err != nil {
		t.Fatalf("generateSigningKey (active): %v", err)
	}
	originalNext, err := generateSigningKey(oidcAlgRS256)
	if err != nil {
		t.Fatalf("generateSigningKey (next): %v", err)
	}

	// A keyset with no next key must be rejected.
	if err := persistRS256(ctx, storage, original, nil, nil); err == nil {
		t.Fatal("persistKeySet must reject a keyset with no next key")
	}

	if err := persistRS256(ctx, storage, original, originalNext, nil); err != nil {
		t.Fatalf("persistKeySet: %v", err)
	}

	loaded, loadedNext, _, err := loadRS256(ctx, storage)
	if err != nil {
		t.Fatalf("loadKeySet: %v", err)
	}
	if loaded == nil || loadedNext == nil {
		t.Fatal("expected both active and next keys after persist")
	}
	if loaded.kid != original.kid {
		t.Errorf("active kid mismatch: got %q want %q", loaded.kid, original.kid)
	}
	if !keyEqual(loaded.key, original.key) {
		t.Error("loaded active private key does not equal the persisted one")
	}
	if loadedNext.kid != originalNext.kid {
		t.Errorf("next kid mismatch: got %q want %q", loadedNext.kid, originalNext.kid)
	}
	if !keyEqual(loadedNext.key, originalNext.key) {
		t.Error("loaded next private key does not equal the persisted one")
	}

	// The reloaded key mints an assertion that verifies against the same key's JWKS.
	iss := NewOIDCIssuer("https://iss.example", acceptingGate())
	iss.RestoreKeys(rs256Keyset(loaded, loadedNext, nil))
	jwks := serveJWKS(t, iss)
	tok, err := iss.MintIdentityAssertion(context.Background(), &logical.TokenEntry{PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256})
	if err != nil {
		t.Fatalf("mint with reloaded key: %v", err)
	}
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	validator, err := jwt.NewValidator(keySet)
	if err != nil {
		t.Fatalf("validator: %v", err)
	}
	if _, err := validator.Validate(ctx, tok, jwt.Expected{
		Issuer: "https://iss.example", Audiences: []string{"aud"}, SigningAlgorithms: []jwt.Alg{jwt.RS256},
	}); err != nil {
		t.Errorf("assertion from reloaded key must verify: %v", err)
	}
}

// TestCore_setupOIDCIssuer covers the Core lifecycle wiring: disabled by
// default, active-node key generation, standby stays not-ready, and the key
// persists across setups.
func TestCore_setupOIDCIssuer(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)

	// Disabled by default: no config -> nil issuer.
	if err := core.setupOIDCIssuer(ctx, false, false); err != nil {
		t.Fatalf("setup (no config): %v", err)
	}
	if core.OIDCIssuer() != nil {
		t.Fatal("issuer must be disabled with no config")
	}

	// Config present but disabled -> still nil.
	if err := saveIssuerConfig(ctx, storage, &issuerConfig{Enabled: false, IssuerURL: "https://iss.example"}); err != nil {
		t.Fatalf("save disabled config: %v", err)
	}
	if err := core.setupOIDCIssuer(ctx, false, false); err != nil {
		t.Fatalf("setup (disabled): %v", err)
	}
	if core.OIDCIssuer() != nil {
		t.Fatal("issuer must stay disabled when Enabled=false")
	}

	// Enabled, no key yet, standby -> issuer present but not ready (cannot generate).
	if err := saveIssuerConfig(ctx, storage, &issuerConfig{Enabled: true, IssuerURL: "https://iss.example"}); err != nil {
		t.Fatalf("save enabled config: %v", err)
	}
	if err := core.setupOIDCIssuer(ctx, true /* standby */, false); err != nil {
		t.Fatalf("setup (standby): %v", err)
	}
	if iss := core.OIDCIssuer(); iss == nil || iss.Ready() {
		t.Fatal("standby with no key must produce a not-ready issuer")
	}
	if k, _, _, _ := loadRS256(ctx, storage); k != nil {
		t.Fatal("standby must not generate/persist a key")
	}

	// Enabled, active -> generates + persists a key, issuer ready and can mint.
	if err := core.setupOIDCIssuer(ctx, false /* active */, false); err != nil {
		t.Fatalf("setup (active): %v", err)
	}
	iss := core.OIDCIssuer()
	if iss == nil || !iss.Ready() {
		t.Fatal("active node must produce a ready issuer")
	}
	tok, err := iss.MintIdentityAssertion(requestCtx(), &logical.TokenEntry{PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}, AssertionClaims{Audience: "aud", TTL: time.Minute, Alg: oidcAlgRS256})
	if err != nil || tok == "" {
		t.Fatalf("ready issuer must mint: %v", err)
	}
	persisted, persistedNext, _, _ := loadRS256(ctx, storage)
	if persisted == nil || persistedNext == nil {
		t.Fatal("active node must persist both the active and next keys")
	}
	if persisted.kid == persistedNext.kid {
		t.Fatal("active and next keys must be distinct")
	}
	// The pre-published next key must be in the JWKS from the first setup.
	if kids := jwksKIDs(t, iss); !kids[persisted.kid] || !kids[persistedNext.kid] {
		t.Fatal("JWKS must contain both the active and next keys")
	}
	firstKid, firstNextKid := persisted.kid, persistedNext.kid

	// Re-setup (active) must reuse the persisted keys, not generate new ones.
	if err := core.setupOIDCIssuer(ctx, false, false); err != nil {
		t.Fatalf("setup (reuse): %v", err)
	}
	reloaded, reloadedNext, _, _ := loadRS256(ctx, storage)
	if reloaded == nil || reloaded.kid != firstKid {
		t.Fatal("re-setup must reuse the persisted active key")
	}
	if reloadedNext == nil || reloadedNext.kid != firstNextKid {
		t.Fatal("re-setup must reuse the persisted next key")
	}

	// Seal teardown clears the issuer.
	if err := core.stopOIDCIssuer(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if core.OIDCIssuer() != nil {
		t.Fatal("stopOIDCIssuer must clear the issuer")
	}
}

// jwksKIDs returns the set of key ids in an issuer's current JWKS.
func jwksKIDs(t *testing.T, iss *OIDCIssuer) map[string]bool {
	t.Helper()
	body, err := iss.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	out := map[string]bool{}
	for _, k := range set.Keys {
		out[k.Kid] = true
	}
	return out
}

// spyPublisher records the JWKS bytes of each Publish call that succeeds: all
// of them while err is nil.
type spyPublisher struct {
	discovery []byte // the last one published
	jwks      [][]byte
	tries     []time.Time

	mu  sync.Mutex
	err error
}

// fail makes the next publishes fail with err, or succeed when it is nil.
func (s *spyPublisher) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// seen returns when each publish was tried, and how many succeeded.
func (s *spyPublisher) seen() (tries []time.Time, successes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tries), len(s.jwks)
}

func (s *spyPublisher) Type() string { return "spy" }
func (s *spyPublisher) Publish(_ context.Context, discovery, jwks []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tries = append(s.tries, time.Now())
	if s.err != nil {
		return s.err
	}
	s.discovery = slices.Clone(discovery)
	s.jwks = append(s.jwks, append([]byte(nil), jwks...))
	return nil
}

// published is iss's publication through a publisher that has just taken it.
func published(t *testing.T, iss *OIDCIssuer) (*oidcPublication, *spyPublisher) {
	t.Helper()
	spy := &spyPublisher{}
	publication := newOIDCPublication(spy)
	require.NoError(t, publication.publish(context.Background(), iss))
	require.Len(t, spy.jwks, 1)
	return publication, spy
}

func enableIssuer(t *testing.T, core *Core) *OIDCIssuer {
	t.Helper()
	ctx := context.Background()
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	require.NoError(t, saveIssuerConfig(ctx, storage, &issuerConfig{Enabled: true, IssuerURL: "https://iss.example"}))
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	iss := core.OIDCIssuer()
	require.NotNil(t, iss)
	require.True(t, iss.Ready())
	if _, next, _ := rs256Keys(iss); next == nil {
		t.Fatal("enabled issuer must have a pre-published next key")
	}
	return iss
}

// TestCore_setupOIDCIssuer_GeneratesAllAlgs verifies enabling the issuer generates
// a keyset for every supported algorithm, so a spec can select either with no cold
// start: the JWKS carries an RSA and an EC key (active+next each) and discovery
// advertises both algorithms.
func TestCore_setupOIDCIssuer_GeneratesAllAlgs(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)

	keysets := iss.Keys()
	require.NotNil(t, keysets[oidcAlgRS256], "RS256 keyset")
	require.NotNil(t, keysets[oidcAlgES256], "ES256 keyset")
	assert.NotNil(t, keysets[oidcAlgRS256].active)
	assert.NotNil(t, keysets[oidcAlgES256].active)

	// 2 algorithms x (active + next).
	assert.Len(t, jwksKIDs(t, iss), 4)

	disc, err := iss.DiscoveryDocument("https://iss.example/oidc/jwks")
	require.NoError(t, err)
	var d struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	require.NoError(t, json.Unmarshal(disc, &d))
	assert.ElementsMatch(t, []string{"RS256", "ES256"}, d.Algs)
}

// TestRotateOIDCKey covers one rotation with no external publisher: the active
// key changes, the old key is retired (still in the JWKS), and the keyset is
// persisted.
func TestRotateOIDCKey(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	iss := enableIssuer(t, core)

	oldActive, oldNext, _ := rs256Keys(iss)

	require.NoError(t, core.rotateOIDCKey(ctx, localKeySource{}, iss, nil, 0, defaultRetiredKeyGrace))

	newActive, newNext, retired := rs256Keys(iss)
	assert.Equal(t, oldNext.kid, newActive.kid, "rotation must promote the next key to active")
	assert.NotEqual(t, newActive.kid, newNext.kid, "a fresh next key must be generated")
	assert.NotEqual(t, oldActive.kid, newNext.kid, "the new next key must be distinct from the old active")
	require.Len(t, retired, 1)
	assert.Equal(t, oldActive.kid, retired[0].kid, "the old active key must be retired")
	assert.False(t, retired[0].retiredAt.IsZero(), "retiredAt must be set")

	// JWKS carries active + next + retired.
	kids := jwksKIDs(t, iss)
	assert.True(t, kids[newActive.kid] && kids[newNext.kid] && kids[oldActive.kid], "JWKS must contain active, next, and retired keys")

	// Persisted keyset reflects the rotation.
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	pActive, pNext, pRetired, err := loadRS256(ctx, storage)
	require.NoError(t, err)
	assert.Equal(t, newActive.kid, pActive.kid)
	assert.Equal(t, newNext.kid, pNext.kid)
	require.Len(t, pRetired, 1)
	assert.Equal(t, oldActive.kid, pRetired[0].kid)
}

// TestOIDCIssuer_DerivedCacheControl verifies the Cache-Control is derived from
// the JWKS cache TTL and wired onto the issuer at setup.
func TestOIDCIssuer_DerivedCacheControl(t *testing.T) {
	assert.Equal(t, "public, max-age=120", oidcCacheControl(120*time.Second))
	assert.Equal(t, "public, max-age=0", oidcCacheControl(0))

	iss := NewOIDCIssuer("https://iss", acceptingGate())
	iss.SetCacheControl(90 * time.Second)
	assert.Equal(t, "public, max-age=90", iss.CacheControl())

	// Setup derives it from jwks_cache_ttl.
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	require.NoError(t, saveIssuerConfig(ctx, storage, &issuerConfig{
		Enabled: true, IssuerURL: "https://iss.example", JWKSCacheTTL: "150s",
	}))
	require.NoError(t, core.setupOIDCIssuer(ctx, false, false))
	assert.Equal(t, "public, max-age=150", core.OIDCIssuer().CacheControl())
}

// TestOIDCIssuer_PruneRetired verifies retired keys are pruned by cutoff.
func TestOIDCIssuer_PruneRetired(t *testing.T) {
	iss, _, _ := newReadyIssuerWithNext(t, "https://iss.example")
	k3, err := generateSigningKey(oidcAlgRS256)
	require.NoError(t, err)
	// Rotate with a far-past cutoff so the freshly-retired old active is kept.
	require.NoError(t, iss.Rotate(oidcAlgRS256, k3, time.Now().Add(-time.Hour)))
	_, _, retired := rs256Keys(iss)
	require.Len(t, retired, 1)

	// Cutoff in the past keeps a freshly-retired key.
	assert.Equal(t, 0, iss.PruneRetired(time.Now().Add(-time.Hour)))
	_, _, retired = rs256Keys(iss)
	assert.Len(t, retired, 1)

	// Cutoff in the future prunes it.
	assert.Equal(t, 1, iss.PruneRetired(time.Now().Add(time.Hour)))
	_, _, retired = rs256Keys(iss)
	assert.Len(t, retired, 0)
}

// TestRotateOIDCKey_NextPrePublished proves the pre-published-next property: the
// next key is already in the JWKS before it is promoted to active, so a verifier
// can fetch it ahead of the first assertion it signs.
func TestRotateOIDCKey_NextPrePublished(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := context.Background()
	iss := enableIssuer(t, core)

	_, oldNext, _ := rs256Keys(iss)

	// The next key is in the JWKS before it ever signs.
	assert.True(t, jwksKIDs(t, iss)[oldNext.kid], "the next key must be published before activation")

	require.NoError(t, core.rotateOIDCKey(ctx, localKeySource{}, iss, nil, 0, defaultRetiredKeyGrace))

	newActive, _, _ := rs256Keys(iss)
	assert.Equal(t, oldNext.kid, newActive.kid, "the pre-published next key must become active")
}

// TestRotateOIDCKey_CancelDuringFloorWait verifies that a context cancelled during
// the propagation-floor wait aborts the rotation without mutating state: the active
// key is unchanged and the durable next key stays present (in memory and storage).
func TestRotateOIDCKey_CancelDuringFloorWait(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)

	before, beforeNext, _ := rs256Keys(iss)
	publication, _ := published(t, iss)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: the floor-wait select returns immediately

	// A large cache TTL forces the floor to be active: the next key was just
	// published, less than the TTL ago, so the rotation must wait — and here the
	// cancelled context aborts that wait.
	err := core.rotateOIDCKey(ctx, localKeySource{}, iss, publication, time.Minute, defaultRetiredKeyGrace)
	require.Error(t, err)

	after, afterNext, retired := rs256Keys(iss)
	assert.Equal(t, before.kid, after.kid, "active key must be unchanged after an aborted rotation")
	assert.Equal(t, beforeNext.kid, afterNext.kid, "the durable next key must remain")
	assert.Len(t, retired, 0, "no key should be retired")

	// Persisted keyset still has the original active and next.
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	pActive, pNext, pRetired, _ := loadRS256(context.Background(), storage)
	assert.Equal(t, before.kid, pActive.kid)
	assert.Equal(t, beforeNext.kid, pNext.kid)
	assert.Len(t, pRetired, 0)
}

// countingKeySource is a localKeySource that counts the next keys asked of it.
type countingKeySource struct {
	localKeySource
	nextKeys int
}

func (s *countingKeySource) nextKey(ctx context.Context, alg string) (*signingKey, error) {
	s.nextKeys++
	return s.localKeySource.nextKey(ctx, alg)
}

// A node whose term has ended rotates nothing, with no propagation floor to wait
// out either: no key is asked for, and the keyset is unchanged.
func TestRotateOIDCKey_CancelledWithNoFloor(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)
	before, beforeNext, _ := rs256Keys(iss)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	source := &countingKeySource{}
	require.ErrorIs(t, core.rotateOIDCKey(ctx, source, iss, nil, 0, defaultRetiredKeyGrace), context.Canceled)
	assert.Zero(t, source.nextKeys, "a cancelled rotation must not create a key")

	after, afterNext, retired := rs256Keys(iss)
	assert.Equal(t, before.kid, after.kid)
	assert.Equal(t, beforeNext.kid, afterNext.kid)
	assert.Empty(t, retired)

	pActive, pNext, pRetired, err := loadRS256(context.Background(), NewBarrierView(core.barrier, oidcIssuerStorePrefix))
	require.NoError(t, err)
	assert.Equal(t, before.kid, pActive.kid)
	assert.Equal(t, beforeNext.kid, pNext.kid)
	assert.Empty(t, pRetired)
}

// A rotation already due when a node is promoted runs then, and once: the next
// promotion finds nothing due.
func TestOIDCKeyRotation_OverdueAtPromotion(t *testing.T) {
	origSleep := manualStepDownSleepPeriod
	manualStepDownSleepPeriod = 100 * time.Millisecond
	defer func() { manualStepDownSleepPeriod = origSleep }()

	active, standby, core1, core2, _ := setupTwoNodeHA(t)
	defer core1.Shutdown()
	defer core2.Shutdown()
	ctx := context.Background()

	const period = time.Hour
	storage := NewBarrierView(active.barrier, oidcIssuerStorePrefix)
	require.NoError(t, saveIssuerConfig(ctx, storage, &issuerConfig{
		Enabled: true, IssuerURL: "https://iss.example", KeyRotationPeriod: period.String(),
	}))
	require.NoError(t, active.setupOIDCIssuer(ctx, false, false))

	// The next keys are older than the period: the rotation is overdue.
	stored, err := loadKeySet(ctx, storage, nil, 0, nil)
	require.NoError(t, err)
	require.Len(t, stored, len(oidcSupportedAlgs))
	for _, ks := range stored {
		ks.next.createdAt = time.Now().Add(-2 * period)
	}
	require.NoError(t, persistKeySet(ctx, storage, stored))

	stepDownAt := time.Now()
	require.NoError(t, active.StepDown())
	require.Same(t, standby, waitForActiveNode(t, []*Core{standby}, 10*time.Second))

	// The state is written last, so the rotation is over once it shows.
	storage = NewBarrierView(standby.barrier, oidcIssuerStorePrefix)
	var state *oidcKeyRotationState
	require.Eventually(t, func() bool {
		state, err = loadOIDCKeyRotationState(ctx, storage)
		return err == nil && state != nil && state.LastRotatedAt.After(stepDownAt)
	}, 10*time.Second, 20*time.Millisecond, "the rotation loop must run at the promotion")
	assert.Empty(t, state.LastError)

	rotated, err := loadKeySet(ctx, storage, nil, 0, nil)
	require.NoError(t, err)
	live := standby.OIDCIssuer().Keys()
	for _, alg := range oidcSupportedAlgs {
		require.Equal(t, stored[alg].next.kid, rotated[alg].active.kid, "%s: the next key must be promoted", alg)
		assert.NotEqual(t, stored[alg].next.kid, rotated[alg].next.kid, "%s: a fresh next key must be stored", alg)
		require.Len(t, rotated[alg].retired, 1, alg)
		assert.Equal(t, stored[alg].active.kid, rotated[alg].retired[0].kid, "%s: the old active key must be retired", alg)
		assert.Equal(t, rotated[alg].active.kid, live[alg].active.kid, "%s: the node must sign with the stored key", alg)
	}

	// Back to the first node: the next rotation is a period away.
	require.NoError(t, standby.StepDown())
	require.Same(t, active, waitForActiveNode(t, []*Core{active}, 10*time.Second))
	live = active.OIDCIssuer().Keys()
	assert.Greater(t, oidcRotationFirstTick(live, period), period-time.Minute, "nothing must be due at the second promotion")
	for _, alg := range oidcSupportedAlgs {
		assert.Equal(t, rotated[alg].active.kid, live[alg].active.kid, "%s: the second promotion must not rotate", alg)
	}
}

// TestRotateOIDCKey_PublishesOnceWithFullKeyset checks a steady-state rotation
// (floor already satisfied) publishes exactly once, with the promoted active, the
// fresh next, and the retired old active.
func TestRotateOIDCKey_PublishesOnceWithFullKeyset(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)
	publication, spy := published(t, iss)
	oldActive, oldNext, _ := rs256Keys(iss)

	// cacheTTL=0 -> no floor wait; one publish after the flip.
	require.NoError(t, core.rotateOIDCKey(context.Background(), localKeySource{}, iss, publication, 0, defaultRetiredKeyGrace))
	newActive, newNext, _ := rs256Keys(iss)

	require.Len(t, spy.jwks, 2, "rotation must publish exactly once")
	var last struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(spy.jwks[len(spy.jwks)-1], &last))
	got := map[string]bool{}
	for _, k := range last.Keys {
		got[k.Kid] = true
	}
	assert.Equal(t, oldNext.kid, newActive.kid, "the next key must be promoted to active")
	assert.True(t, got[newActive.kid], "final JWKS must contain the new active key")
	assert.True(t, got[newNext.kid], "final JWKS must contain the new next key")
	assert.True(t, got[oldActive.kid], "final JWKS must retain the retired old key")
}

// TestOIDCKeyRotation_Lifecycle checks the goroutine lifecycle: a standby starts
// no loop; the active node starts one; and stop joins it.
func TestOIDCKeyRotation_Lifecycle(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)

	// Standby -> no loop.
	core.startOIDCKeyRotation(true, localKeySource{}, time.Hour, time.Hour, iss, nil, time.Minute, time.Hour)
	assert.Nil(t, core.oidcRotationCancel, "standby must not start a rotation loop")

	// period 0 -> no loop.
	core.startOIDCKeyRotation(false, localKeySource{}, 0, 0, iss, nil, time.Minute, time.Hour)
	assert.Nil(t, core.oidcRotationCancel)

	// Nor once everything is published; but a failed publish needs the loop.
	publication, spy := published(t, iss)
	core.startOIDCKeyRotation(false, localKeySource{}, 0, 0, iss, publication, time.Minute, time.Hour)
	assert.Nil(t, core.oidcRotationCancel)
	core.startOIDCKeyRotation(false, localKeySource{}, 0, 0, iss, newOIDCPublication(spy), time.Minute, time.Hour)
	assert.NotNil(t, core.oidcRotationCancel, "a failed publish must be tried again without rotation")

	// Active + positive period -> loop started, with a far-future first tick so it
	// never fires during the test.
	core.startOIDCKeyRotation(false, localKeySource{}, time.Hour, time.Hour, iss, nil, time.Minute, time.Hour)
	require.NotNil(t, core.oidcRotationCancel, "active node must start the loop")
	require.NotNil(t, core.oidcRotationDone)
	done := core.oidcRotationDone

	// Stop joins the goroutine (done is closed) and clears the handles.
	core.stopOIDCKeyRotation()
	select {
	case <-done:
	default:
		t.Fatal("stopOIDCKeyRotation must join the loop (done not closed)")
	}
	assert.Nil(t, core.oidcRotationCancel)
	assert.Nil(t, core.oidcRotationDone)
}

// A failed publish is tried again, less and less often, and a next key signs only
// once it has been published for the cache TTL, however late its rotation is.
func TestOIDCKeyRotationLoop_FailedPublish(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)
	storage := NewBarrierView(core.barrier, oidcIssuerStorePrefix)
	const period, cacheTTL = time.Hour, time.Minute

	synctest.Test(t, func(t *testing.T) {
		spy := &spyPublisher{err: errors.New("the bucket is down")}
		publication := newOIDCPublication(spy)
		require.Error(t, publication.publish(t.Context(), iss))
		first, second, _ := rs256Keys(iss)
		active := func() string {
			synctest.Wait()
			key, _, _ := rs256Keys(iss)
			return key.kid
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go core.oidcKeyRotationLoop(ctx, done, localKeySource{}, period, 10*time.Minute, iss, publication, cacheTTL, defaultRetiredKeyGrace)
		defer func() { cancel(); <-done }()

		// The rotation is due after ten minutes, and waits.
		time.Sleep(40 * time.Minute)
		assert.Equal(t, first.kid, active(), "an unpublished key must not sign")
		st, err := loadOIDCKeyRotationState(ctx, storage)
		require.NoError(t, err)
		assert.Contains(t, st.LastError, "aren't published yet")
		tries, _ := spy.seen()
		assert.Greater(t, len(tries), 12)
		want := time.Second
		for i := 1; i < len(tries); i++ {
			gap := tries[i].Sub(tries[i-1])
			assert.GreaterOrEqual(t, gap, want, "try %d", i)
			assert.Less(t, gap, want+want/5, "try %d", i)
			want = min(2*want, 5*time.Minute)
		}

		// Published, the key signs a cache TTL later.
		spy.fail(nil)
		for successes := 0; successes == 0; _, successes = spy.seen() {
			time.Sleep(time.Second)
			synctest.Wait()
		}
		time.Sleep(cacheTTL - 2*time.Second)
		assert.Equal(t, first.kid, active(), "verifiers may still hold the keys published before")
		time.Sleep(3 * time.Second)
		assert.Equal(t, second.kid, active(), "the rotation that was due must take place")
		_, successes := spy.seen()
		assert.Equal(t, 2, successes)
		st, err = loadOIDCKeyRotationState(ctx, storage)
		require.NoError(t, err)
		assert.Empty(t, st.LastError)

		// The publish of the next rotation fails: its keys had been published, those
		// it makes haven't, and wait in turn.
		spy.fail(errors.New("the bucket is down again"))
		_, third, _ := rs256Keys(iss)
		time.Sleep(period + time.Second)
		assert.Equal(t, third.kid, active())
		_, fourth, _ := rs256Keys(iss)
		time.Sleep(3 * period)
		assert.Equal(t, third.kid, active(), "an unpublished key must not sign")
		spy.fail(nil)
		time.Sleep(6*time.Minute + cacheTTL + time.Second)
		assert.Equal(t, fourth.kid, active())

		// Nothing is left to try again.
		before, _ := spy.seen()
		time.Sleep(period / 2)
		synctest.Wait()
		after, _ := spy.seen()
		assert.Len(t, after, len(before))
	})
}

// With no rotation, the loop publishes what couldn't be and rotates nothing.
func TestOIDCKeyRotationLoop_NoRotation(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)
	before, _, _ := rs256Keys(iss)

	synctest.Test(t, func(t *testing.T) {
		spy := &spyPublisher{err: errors.New("the bucket is down")}
		publication := newOIDCPublication(spy)
		require.Error(t, publication.publish(t.Context(), iss))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go core.oidcKeyRotationLoop(ctx, done, localKeySource{}, 0, 0, iss, publication, time.Minute, defaultRetiredKeyGrace)
		time.Sleep(10 * time.Second)
		spy.fail(nil)
		time.Sleep(24 * time.Hour)
		cancel()
		<-done
		assert.Len(t, spy.jwks, 1)
	})
	after, _, _ := rs256Keys(iss)
	assert.Equal(t, before.kid, after.kid)
}

// TestOIDCIssuer_Rotation checks that installing a new active key retires the old
// one and both remain in the JWKS so in-flight assertions still verify.
func TestOIDCIssuer_Rotation(t *testing.T) {
	iss, _, _ := newReadyIssuerWithNext(t, "https://iss.example")
	te := &logical.TokenEntry{PrincipalID: "p", NamespaceID: "n", MountAccessor: "m"}

	// Sign with key 1 (active), then rotate to promote the next key (key 2).
	tok1, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "aud", TTL: 5 * time.Minute, Alg: oidcAlgRS256})
	if err != nil {
		t.Fatalf("mint 1: %v", err)
	}

	key3, err := generateSigningKey(oidcAlgRS256)
	if err != nil {
		t.Fatalf("generate key 3: %v", err)
	}
	// Far-past cutoff keeps the freshly-retired key 1 in the JWKS.
	require.NoError(t, iss.Rotate(oidcAlgRS256, key3, time.Now().Add(-time.Hour)))

	jwks := serveJWKS(t, iss)
	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	if err != nil {
		t.Fatalf("keyset: %v", err)
	}
	validator, err := jwt.NewValidator(keySet)
	if err != nil {
		t.Fatalf("validator: %v", err)
	}

	// The assertion signed by the retired key still verifies (grace window).
	if _, err := validator.Validate(ctx, tok1, jwt.Expected{
		Issuer: "https://iss.example", Audiences: []string{"aud"}, SigningAlgorithms: []jwt.Alg{jwt.RS256},
	}); err != nil {
		t.Errorf("assertion from retired key must still verify during the grace window: %v", err)
	}

	// A new assertion signed by the active key verifies too.
	tok2, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{Audience: "aud", TTL: 5 * time.Minute, Alg: oidcAlgRS256})
	if err != nil {
		t.Fatalf("mint 2: %v", err)
	}
	if _, err := validator.Validate(ctx, tok2, jwt.Expected{
		Issuer: "https://iss.example", Audiences: []string{"aud"}, SigningAlgorithms: []jwt.Alg{jwt.RS256},
	}); err != nil {
		t.Errorf("assertion from active key must verify: %v", err)
	}
}

// TestOIDCIssuer_Rotate_NoNext verifies Rotate/PendingRotation refuse and leave
// state untouched when there is no next key to promote.
func TestOIDCIssuer_Rotate_NoNext(t *testing.T) {
	iss := newReadyIssuer(t, "https://iss.example") // active only, no next
	activeBefore, nextBefore, _ := rs256Keys(iss)
	require.NotNil(t, activeBefore)
	require.Nil(t, nextBefore)

	newNext, err := generateSigningKey(oidcAlgRS256)
	require.NoError(t, err)

	_, _, perr := iss.PendingRotation(oidcAlgRS256, time.Now())
	assert.Error(t, perr, "PendingRotation must error without a next key")

	assert.Error(t, iss.Rotate(oidcAlgRS256, newNext, time.Now()), "Rotate must error without a next key")

	activeAfter, nextAfter, retired := rs256Keys(iss)
	assert.Equal(t, activeBefore.kid, activeAfter.kid, "active must be unchanged")
	assert.Nil(t, nextAfter, "next must remain nil")
	assert.Len(t, retired, 0)
}

// TestOIDCKeyRotation_FirstTickAnchor is the restart-churn regression guard: the
// first rotation must be scheduled off the NEXT key's age, not the active key's.
// A restarted node whose active key is ~one period old but whose next key is recent
// must NOT rotate immediately.
func TestOIDCKeyRotation_FirstTickAnchor(t *testing.T) {
	const period = time.Hour
	active, err := generateSigningKey(oidcAlgRS256)
	require.NoError(t, err)
	next, err := generateSigningKey(oidcAlgRS256)
	require.NoError(t, err)

	// Simulate a restart shortly after a rotation: the active key was minted a full
	// period ago (as the previous cycle's next); the next key was minted just now.
	active.createdAt = time.Now().Add(-period)
	next.createdAt = time.Now()

	firstTick := oidcRotationFirstTick(rs256Keyset(active, next, nil), period)

	// Anchored on next.createdAt+period, the first tick is ~a full period out, NOT ~0.
	assert.Greater(t, firstTick, period-time.Minute, "first tick must anchor on the next key, not fire immediately")

	// Sanity: anchoring on the active key would (wrongly) be ~0 or negative.
	assert.LessOrEqual(t, time.Until(active.createdAt.Add(period)), time.Minute)
}

// TestRotateOIDCKey_AppliesFloor is the one end-to-end check that the computed floor is
// actually waited out: a next key published ~now must delay rotation by most of the cache
// TTL. It asserts only a LOWER bound, so a slow/parallel runner can't
// make it flaky. The floor's *no-wait* cases (which conflated "no floor" with "rotation is
// fast" and were flaky on loaded runners) are covered deterministically — no wall-clock, no
// RSA keygen — by TestPropagationFloor below.
func TestRotateOIDCKey_AppliesFloor(t *testing.T) {
	const cacheTTL = 600 * time.Millisecond
	core := createTestCore(t)
	defer core.tokenStore.Close()
	iss := enableIssuer(t, core)
	start := time.Now()
	publication, _ := published(t, iss)
	require.NoError(t, core.rotateOIDCKey(context.Background(), localKeySource{}, iss, publication, cacheTTL, defaultRetiredKeyGrace))
	assert.GreaterOrEqual(t, time.Since(start), 450*time.Millisecond, "a next key just published must wait out most of the floor")
}

// TestPropagationFloor covers the floor computation deterministically: 0 with no publisher /
// non-positive TTL / next keys published long enough ago, the remaining TTL for next keys
// published since, and an error for those never published or for a missing one.
func TestPropagationFloor(t *testing.T) {
	const cacheTTL = 600 * time.Millisecond
	now := time.Now()

	// keysets builds a next key per supported alg, all created long ago: only when
	// they were published counts.
	keysets := func() map[string]*algKeyset {
		m := make(map[string]*algKeyset, len(oidcSupportedAlgs))
		for _, alg := range oidcSupportedAlgs {
			m[alg] = &algKeyset{next: &signingKey{createdAt: now.Add(-time.Hour)}}
		}
		return m
	}
	publishedFor := func(d time.Duration) *oidcPublication {
		return &oidcPublication{publisher: &spyPublisher{}, nextSince: now.Add(-d)}
	}

	t.Run("no publisher means no floor", func(t *testing.T) {
		wait, err := propagationFloor(now, keysets(), nil, cacheTTL)
		require.NoError(t, err)
		assert.Zero(t, wait)
	})
	t.Run("non-positive cacheTTL means no floor", func(t *testing.T) {
		wait, err := propagationFloor(now, keysets(), publishedFor(0), 0)
		require.NoError(t, err)
		assert.Zero(t, wait)
	})
	t.Run("next keys published long enough ago do not wait", func(t *testing.T) {
		wait, err := propagationFloor(now, keysets(), publishedFor(time.Hour), cacheTTL)
		require.NoError(t, err)
		assert.Zero(t, wait)
	})
	t.Run("next keys published since wait out the remaining TTL", func(t *testing.T) {
		wait, err := propagationFloor(now, keysets(), publishedFor(200*time.Millisecond), cacheTTL)
		require.NoError(t, err)
		assert.Equal(t, 400*time.Millisecond, wait)
	})
	t.Run("next keys never published are an error, whatever the TTL", func(t *testing.T) {
		for _, ttl := range []time.Duration{0, cacheTTL} {
			_, err := propagationFloor(now, keysets(), newOIDCPublication(&spyPublisher{}), ttl)
			assert.ErrorIs(t, err, errNextKeysUnpublished)
		}
	})
	t.Run("missing next key is an error", func(t *testing.T) {
		m := keysets()
		m[oidcAlgES256].next = nil
		_, err := propagationFloor(now, m, publishedFor(0), cacheTTL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "next")
	})
}

// TestOIDCIssuer_Mint_UserDisclosure verifies, through the signed and JWKS-validated
// token, that the default profile decides the subject from AssertionClaims.User and
// never from UserClaims: with no user, or with UserClaims but no User (how the core
// withholds a user), sub is the agent's composite and no act is emitted; with a User,
// sub is the user's raw id and the agent moves to act.
func TestOIDCIssuer_Mint_UserDisclosure(t *testing.T) {
	const issuerURL = "https://warden-oidc.example.com"
	iss := newReadyIssuer(t, issuerURL)
	jwks := serveJWKS(t, iss)
	te := &logical.TokenEntry{PrincipalID: "agent-principal", RoleName: "r", NamespaceID: "n", MountAccessor: "m"}
	const audience = "https://vault.example.com"

	ctx := context.Background()
	keySet, err := jwt.NewJSONWebKeySet(ctx, jwks.URL, "")
	require.NoError(t, err)
	validator, err := jwt.NewValidator(keySet)
	require.NoError(t, err)
	expected := jwt.Expected{Issuer: issuerURL, Audiences: []string{audience}, SigningAlgorithms: []jwt.Alg{jwt.RS256}}

	userClaims := map[string]string{"sub": "alice-raw-sub", "username": "alice"}
	for name, c := range map[string]AssertionClaims{
		"no user":                    {Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256},
		"user claims, user withheld": {Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256, UserClaims: userClaims},
	} {
		tok, err := iss.MintIdentityAssertion(ctx, te, c)
		require.NoError(t, err, name)
		claims, err := validator.Validate(ctx, tok, expected)
		require.NoError(t, err, name)
		assert.Equal(t, wardenSubject(te), claims["sub"], "%s: sub must be the agent's composite", name)
		for _, absent := range []string{"act", "warden_metadata", "warden_namespace", "warden_sub", "warden_user"} {
			assert.NotContains(t, claims, absent, name)
		}
	}

	// With User disclosed: the user is sub, and the agent is act.
	delegated, err := iss.MintIdentityAssertion(ctx, te, AssertionClaims{
		Audience: audience, TTL: 5 * time.Minute, Alg: oidcAlgRS256,
		UserClaims: userClaims,
		User:       &credential.AssertionIdentity{PrincipalID: "alice-raw-sub", NamespacePath: "n/", RoleName: "users"},
	})
	require.NoError(t, err)
	claims, err := validator.Validate(ctx, delegated, expected)
	require.NoError(t, err)
	assert.Equal(t, "alice-raw-sub", claims["sub"])
	assert.Equal(t, "n/", claims["warden_namespace"])
	assert.Equal(t, map[string]any{"username": "alice"}, claims["warden_metadata"])
	act, ok := claims["act"].(map[string]any)
	require.True(t, ok, "act missing or wrong type: %v", claims["act"])
	assert.Equal(t, wardenSubject(te), act["sub"])
	assert.Equal(t, issuerURL, act["iss"])
}

// profileRoster records, per assertion profile, exactly which claims that profile
// emits and which cache dimension covers each one. It is the doc-comment table that
// used to live above this test, turned into data so the tripwire can be driven off
// the registry instead of off one hardcoded mint.
type profileRoster struct {
	// claims is the exact, sorted claim set a fully-populated mint must produce.
	claims []string
	// coverage maps each claim to the cache dimension that covers it. Every entry
	// must be non-empty: "which dimension covers this?" is the question the
	// tripwire exists to force an answer to.
	coverage map[string]string
}

// assertionRosters is the tripwire's data, not a behaviour fixture.
//
// Every claim here is something a downstream may bind its authorization to, so every
// one of them has to be inside a cache key — otherwise a cached answer can be served
// to a caller who would have been told something different. warden_role was exactly
// that defect: minted, documented as bindable, and in no key, so one principal's two
// roles shared a chained-secret entry.
//
// Adding a claim, or a whole profile, without a matching cache dimension re-opens
// that class and nothing else would notice. The test below fails if a registered
// profile has no roster here, if a roster names an unregistered profile, if a
// profile's minted claims differ from its roster, or if any claim's coverage is
// blank — so whoever adds either has to come here and record the dimension.
//
// It can only see what the mint below emits, so a claim gated behind a new input
// would ship past it silently: populate every optional field in the mint, or the
// tripwire is blind to exactly the case it exists for.
var assertionRosters = map[string]profileRoster{
	// The mint below discloses a user, so this is the DELEGATION branch: the top
	// level is the user and act the agent. The no-user branch emits the agent's
	// sub and warden_metadata at the top level, so each coverage below names both
	// principals where a name serves both, and the agent's warden_role, which in
	// this branch rides act (covered there): a user runs under no role.
	credential.DefaultAssertionProfileName: {
		// No warden_sub, warden_user or warden_auth_mount, and no warden_namespace at
		// the agent's level: its composite sub carries the namespace.
		claims: []string{
			"act", "aud", "exp", "iat", "iss", "jti", "nbf", "sub",
			"warden_metadata", "warden_namespace", "warden_resource",
		},
		coverage: map[string]string{
			// Volatile or constant by design — the reason cacheIdentity exists at
			// all, rather than keying on the assertion bytes.
			"iss": "volatile/constant by design",
			"iat": "volatile/constant by design",
			"nbf": "volatile/constant by design",
			"exp": "volatile/constant by design",
			"jti": "volatile/constant by design",

			// The user's raw principal, fixed for the life of the user's token entry,
			// so the user token id keys it; with no user, the agent's composite.
			"sub": "the user via the \":u:\" token-id dimension on the manager's cache keys; " +
				"the agent via cacheIdentity's first fragment (wardenSubject)",
			"aud": "cacheIdentity's second fragment",
			// The agent's composite sub, its role and projected metadata, the issuer
			// URL (constant), and the user token's own act chain, read from the same
			// credential the user token id hashes, so fixed per user token.
			"act": "the agent's sub via cacheIdentity's first fragment (wardenSubject), its role via the " +
				"\"role=\" fragment, its metadata via the metadata fingerprint, the nested user chain via " +
				"the \":u:\" token-id dimension",
			// The user's namespace, fixed for the life of the user's token entry.
			"warden_namespace": "the \":u:\" token-id dimension on the manager's cache keys (the user's namespace)",
			"warden_resource":  "cacheIdentity's \"res=\" fragment",
			// The user's projected claims, rendered per request from the user
			// mount's naming, so keyed by their own fingerprint (see
			// buildAssertionSetup); with no user, the agent's projected metadata.
			"warden_metadata": "the user via cacheIdentity's \"user=\" fragment; " +
				"the agent via cacheIdentity's metadata fingerprint",
		},
	},
	profiles.AWSProfileName: {
		// No warden_resource: the mint below populates a Resource, and aws must
		// still not emit it.
		claims: []string{
			"aud", "exp", "https://aws.amazon.com/tags", "iat", "iss", "jti", "nbf", "sub",
		},
		coverage: map[string]string{
			"iss": "volatile/constant by design",
			"iat": "volatile/constant by design",
			"nbf": "volatile/constant by design",
			"exp": "volatile/constant by design",
			"jti": "volatile/constant by design",

			// The same composite as default's agent, so the same fragment covers it.
			"sub": "cacheIdentity's first fragment (wardenSubject)",
			"aud": "cacheIdentity's second fragment",
			// The session tags carry the role and the projected metadata. Both are
			// already dimensions; the fact that they are rendered as AWS tags at all
			// is what the "prof=aws" fragment keys.
			"https://aws.amazon.com/tags": "the role via cacheIdentity's \"role=\" fragment, the metadata " +
				"via its metadata fingerprint, and the tag shape itself via \"prof=aws\"",
		},
	},
	profiles.MinimalProfileName: {
		// Registered claims only: the mint below populates metadata, a resource and
		// user claims, and minimal must emit none of them.
		claims: []string{"aud", "exp", "iat", "iss", "jti", "nbf", "sub"},
		coverage: map[string]string{
			"iss": "volatile/constant by design",
			"iat": "volatile/constant by design",
			"nbf": "volatile/constant by design",
			"exp": "volatile/constant by design",
			"jti": "volatile/constant by design",

			// The same composite as default's agent, so the same fragment covers it.
			"sub": "cacheIdentity's first fragment (wardenSubject)",
			"aud": "cacheIdentity's second fragment",
		},
	},
}

func TestMintIdentityAssertion_ClaimRoster(t *testing.T) {
	reg := credential.NewAssertionProfileRegistry()
	require.NoError(t, profiles.RegisterBuiltinProfiles(reg))

	registered := reg.ListProfiles()

	// Every registered profile must have a roster. This is the tripwire's teeth: a
	// new profile cannot land without recording its claims and their cache coverage.
	for _, name := range registered {
		_, ok := assertionRosters[name]
		assert.True(t, ok,
			"profile %q is registered but has no roster entry: add one to assertionRosters recording each claim's cache dimension", name)
	}
	// And every roster must name a registered profile, so a removed profile does not
	// leave a stale roster that silently asserts nothing.
	for name := range assertionRosters {
		assert.True(t, reg.HasProfile(name),
			"roster entry %q names no registered profile (available: %v)", name, registered)
	}

	te := &logical.TokenEntry{
		PrincipalID:   "spiffe://acme.internal/agent/refund-bot",
		RoleName:      "payments-agent",
		NamespaceID:   "ns-1234",
		NamespacePath: "/acme/prod/",
		MountAccessor: "auth_jwt_abc",
	}

	for _, name := range registered {
		roster, ok := assertionRosters[name]
		if !ok {
			continue // already reported above
		}
		t.Run(name, func(t *testing.T) {
			profile, err := reg.GetByName(name)
			require.NoError(t, err)

			iss := newReadyIssuer(t, "https://warden-oidc.example")

			// Every optional claim populated, so the roster is the full surface
			// rather than whatever a minimal mint happens to emit.
			token, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{
				Audience:   "https://sts.example/aud",
				TTL:        5 * time.Minute,
				Alg:        oidcAlgRS256,
				Metadata:   map[string]string{"team": "payments"},
				Resource:   "https://api.example/db",
				UserClaims: map[string]string{"sub": "alice", "username": "alice"},
				User: &credential.AssertionIdentity{
					PrincipalID: "alice", NamespaceID: "ns-1234", MountAccessor: "auth_oidc_def",
					Actors: []credential.AssertionActor{{Subject: "broker-beta", Issuer: "https://idp.example"}},
				},
				Profile: profile,
			})
			require.NoError(t, err)

			claims := decodeAssertionClaims(t, token)

			got := make([]string, 0, len(claims))
			for k := range claims {
				got = append(got, k)
			}
			sort.Strings(got)

			want := append([]string(nil), roster.claims...)
			sort.Strings(want)

			assert.Equal(t, want, got,
				"profile %q's claims changed: put the new claim in a cache dimension, then update its roster", name)

			// Every rostered claim needs a non-blank dimension recorded.
			for _, claim := range roster.claims {
				dimension, ok := roster.coverage[claim]
				assert.True(t, ok, "profile %q claim %q has no cache-coverage entry", name, claim)
				assert.NotEmpty(t, dimension,
					"profile %q claim %q records a blank cache dimension", name, claim)
			}
			// And no STALE rows: a coverage entry for a claim the profile no longer
			// emits would otherwise linger, quietly asserting nothing while making
			// the roster look complete.
			for claim := range roster.coverage {
				assert.Contains(t, roster.claims, claim,
					"profile %q records cache coverage for %q, which it does not emit", name, claim)
			}
		})
	}
}

// mintedLifetime mints with the requested TTL and returns exp - iat, the lifetime
// the issuer actually granted.
func mintedLifetime(t *testing.T, iss *OIDCIssuer, requested time.Duration) time.Duration {
	t.Helper()
	c := profileTestClaims(nil)
	c.TTL = requested
	tok, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(), c)
	require.NoError(t, err)
	claims := decodeAssertionClaims(t, tok)
	// JSON numbers decode as float64.
	exp, iat := claims["exp"].(float64), claims["iat"].(float64)
	return time.Duration(exp-iat) * time.Second
}

// Only BackdateIssuedAt moves iat, back to nbf, and it leaves exp where the TTL
// puts it: an assertion must not outlive its key for being dated back.
func TestMintIdentityAssertion_BackdateIssuedAt(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")
	reg := credential.NewAssertionProfileRegistry()
	require.NoError(t, profiles.RegisterBuiltinProfiles(reg))
	for _, name := range reg.ListProfiles() {
		profile, err := reg.GetByName(name)
		require.NoError(t, err)
		for label, backdate := range map[string]bool{"exact": false, "backdated": true} {
			t.Run(name+"/"+label, func(t *testing.T) {
				c := profileTestClaims(profile)
				c.TTL, c.BackdateIssuedAt = 90*time.Second, backdate
				before := time.Now().Unix()
				tok, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(), c)
				after := time.Now().Unix()
				require.NoError(t, err)

				claims := decodeAssertionClaims(t, tok)
				at := func(name string) int64 { return int64(claims[name].(float64)) }
				signed := at("exp") - 90
				assert.GreaterOrEqual(t, signed, before, "exp counts from the mint")
				assert.LessOrEqual(t, signed, after, "exp counts from the mint")
				assert.Equal(t, signed-60, at("nbf"))
				if backdate {
					assert.Equal(t, at("nbf"), at("iat"))
				} else {
					assert.Equal(t, signed, at("iat"))
				}
			})
		}
	}
}

// TestMinAssertionTTL_CoversClockSkewLeeway is the drift guard for the spec-level
// assertion_ttl floor. credential.MinAssertionTTL cannot reference the issuer's
// leeway (credential cannot import core), so this pins the premise it is derived
// from: the issuer backdates nbf by clockSkewLeeway because a verifier's clock may
// lag by that much, so by the same premise it may lead by that much — and an
// assertion shorter than the leeway can be judged expired on arrival. Lower the
// floor below the leeway, or raise the leeway above it, and this fails.
func TestMinAssertionTTL_CoversClockSkewLeeway(t *testing.T) {
	assert.GreaterOrEqual(t, credential.MinAssertionTTL, defaultClockSkewLeeway,
		"MinAssertionTTL (%s) must be at least the issuer's clock-skew leeway (%s)",
		credential.MinAssertionTTL, defaultClockSkewLeeway)
}

// TestMintIdentityAssertion_CapsTTLAtIssuerTTL pins that the issuer, not its
// callers, enforces the premise retired-key pruning rests on: no assertion outlives
// the issuer's own AssertionTTL(). An assertion allowed to would outlive its signing
// key once the key is pruned, and fail verification upstream — intermittently,
// gated on rotation timing.
func TestMintIdentityAssertion_CapsTTLAtIssuerTTL(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")
	require.Equal(t, defaultAssertionTTL, iss.AssertionTTL(), "precondition: default 5m ceiling")

	// Longer than the ceiling → capped at the ceiling.
	assert.Equal(t, defaultAssertionTTL, mintedLifetime(t, iss, 2*time.Hour),
		"a request above the issuer's AssertionTTL must be capped, not honoured")

	// Shorter than the ceiling → honoured as-is: a spec may narrow.
	assert.Equal(t, 90*time.Second, mintedLifetime(t, iss, 90*time.Second))

	// Exactly the ceiling → unchanged (today's only production path).
	assert.Equal(t, defaultAssertionTTL, mintedLifetime(t, iss, defaultAssertionTTL))
}

// TestMintIdentityAssertion_CapFollowsRuntimeTTLChange is why the cap CAPS rather
// than rejects: AssertionTTL() can change at runtime, so a caller that read the old
// value just before an operator lowered it must still get a (shorter) assertion,
// not an error. The ceiling is read under the same lock the mint already takes.
func TestMintIdentityAssertion_CapFollowsRuntimeTTLChange(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")

	stale := iss.AssertionTTL() // a caller reads 5m...
	iss.SetAssertionTTL(time.Minute)

	// ...and mints after the operator lowered it to 1m: capped, not failed.
	assert.Equal(t, time.Minute, mintedLifetime(t, iss, stale))

	// Raising the ceiling lets a longer request through, up to the new ceiling.
	iss.SetAssertionTTL(time.Hour)
	assert.Equal(t, 30*time.Minute, mintedLifetime(t, iss, 30*time.Minute))
	assert.Equal(t, time.Hour, mintedLifetime(t, iss, 3*time.Hour))
}

func profileTestTokenEntry() *logical.TokenEntry {
	return &logical.TokenEntry{
		PrincipalID:   "agent-checkout-7",
		RoleName:      "orders-reader",
		NamespaceID:   "ns-3f2a1b",
		NamespacePath: "team-payments/",
		MountAccessor: "auth_jwt_9c1e",
	}
}

func profileTestClaims(p credential.AssertionProfile) AssertionClaims {
	return AssertionClaims{
		Audience:   "sts.amazonaws.com",
		TTL:        5 * time.Minute,
		Alg:        oidcAlgRS256,
		Metadata:   map[string]string{"team": "payments"},
		Resource:   "aws-iam:arn:aws:iam::1:role/OrdersReader",
		UserClaims: map[string]string{"sub": "alice@example.com"},
		Profile:    p,
	}
}

// decodeAssertionHeader and decodeAssertionClaims are shared with
// request_handler_test.go.

// TestMintIdentityAssertion_NilProfileMatchesDefault pins that the issuer's nil
// fallback and the registered default profile mint identically — i.e. that "no
// profile" and "profile=default" cannot drift apart at the issuer.
//
// It is NOT the proof of the default shape itself: both sides run the same code, and
// nil resolves to profiles.Default(), so the comparison is circular for that purpose.
// The shape is pinned by the hand-written expected maps of
// TestDefaultProfile_Claims_AgentOnly / _Delegation in credential/profiles (keys,
// int64 times, the opt-in claims), plus Typ()=="JWT" for the header.
func TestMintIdentityAssertion_NilProfileMatchesDefault(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")
	te := profileTestTokenEntry()

	implicit, err := iss.MintIdentityAssertion(context.Background(), te, profileTestClaims(nil))
	require.NoError(t, err)
	explicit, err := iss.MintIdentityAssertion(context.Background(), te, profileTestClaims(profiles.Default()))
	require.NoError(t, err)

	assert.Equal(t, decodeAssertionHeader(t, implicit), decodeAssertionHeader(t, explicit),
		"a nil Profile must sign with the same header as the default profile")

	implicitClaims := decodeAssertionClaims(t, implicit)
	explicitClaims := decodeAssertionClaims(t, explicit)

	// jti is random and the time claims move between the two mints, so compare the
	// claim NAMES exactly and the stable values exactly.
	assert.ElementsMatch(t, mapKeys(implicitClaims), mapKeys(explicitClaims))
	for _, k := range []string{
		"iss", "sub", "aud", "warden_role", "warden_metadata", "warden_resource",
	} {
		require.Contains(t, explicitClaims, k, "claim %q is not minted, so comparing it proves nothing", k)
		assert.Equal(t, implicitClaims[k], explicitClaims[k], "claim %q differs", k)
	}
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// brokenProfile lets each test bend exactly one part of the contract.
type brokenProfile struct {
	name    string
	typ     string
	claims  func(credential.AssertionRequest) map[string]any
	claimsE error
}

func (b brokenProfile) Name() string { return b.name }
func (b brokenProfile) Typ() string {
	if b.typ == "" {
		return "JWT"
	}
	if b.typ == "<empty>" {
		return ""
	}
	return b.typ
}
func (b brokenProfile) ValidateSpec(credential.Config) error { return nil }
func (b brokenProfile) Claims(req credential.AssertionRequest) (map[string]any, error) {
	if b.claimsE != nil {
		return nil, b.claimsE
	}
	return b.claims(req), nil
}

// goodClaims is what a correct profile returns, for a test to then break one field of.
func goodClaims(req credential.AssertionRequest) map[string]any {
	return map[string]any{
		"iss": req.Issuer,
		"sub": req.Identity.Subject(),
		"aud": req.Audience,
		"iat": req.IssuedAt.Unix(),
		"nbf": req.NotBefore.Unix(),
		"exp": req.ExpiresAt.Unix(),
		"jti": req.JTI,
	}
}

// TestMintIdentityAssertion_ProfileGuard is the fail-closed guard: a buggy profile
// must never get an assertion signed. Each case returns no token and names the real
// defect, so a contributor debugging a profile is not sent hunting.
func TestMintIdentityAssertion_ProfileGuard(t *testing.T) {
	tests := []struct {
		name    string
		profile credential.AssertionProfile
		wantErr string
	}{
		{
			name: "drops exp",
			profile: brokenProfile{name: "no_exp", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				delete(c, "exp")
				return c
			}},
			wantErr: `claim "exp" is missing`,
		},
		{
			name: "stretches exp",
			profile: brokenProfile{name: "long_exp", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["exp"] = req.ExpiresAt.Add(24 * time.Hour).Unix()
				return c
			}},
			wantErr: `claim "exp" must be`,
		},
		{
			// A profile emitting the right number in the wrong type must be told
			// that, not handed the misleading "exp mismatch" a bare interface
			// comparison would report.
			name: "emits exp as int not int64",
			profile: brokenProfile{name: "int_exp", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["exp"] = int(req.ExpiresAt.Unix())
				return c
			}},
			wantErr: `claim "exp" must be int64 Unix seconds, got int`,
		},
		{
			name: "wrong iss",
			profile: brokenProfile{name: "bad_iss", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["iss"] = "https://attacker.example"
				return c
			}},
			wantErr: `claim "iss" must be`,
		},
		{
			name: "drops sub",
			profile: brokenProfile{name: "no_sub", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				delete(c, "sub")
				return c
			}},
			wantErr: `claim "sub" is missing`,
		},
		{
			name: "empty sub",
			profile: brokenProfile{name: "blank_sub", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["sub"] = ""
				return c
			}},
			wantErr: `claim "sub" must not be empty`,
		},
		{
			name: "wrong aud",
			profile: brokenProfile{name: "bad_aud", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["aud"] = "https://elsewhere.example"
				return c
			}},
			wantErr: `claim "aud" must be`,
		},
		{
			name: "wrong jti",
			profile: brokenProfile{name: "bad_jti", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["jti"] = "attacker-chosen"
				return c
			}},
			wantErr: `claim "jti" must be`,
		},
		{
			name: "shifts nbf",
			profile: brokenProfile{name: "bad_nbf", claims: func(req credential.AssertionRequest) map[string]any {
				c := goodClaims(req)
				c["nbf"] = req.NotBefore.Add(-time.Hour).Unix()
				return c
			}},
			wantErr: `claim "nbf" must be`,
		},
		{
			name:    "empty typ",
			profile: brokenProfile{name: "no_typ", typ: "<empty>", claims: goodClaims},
			wantErr: "blank typ header",
		},
		{
			// Whitespace is blank: a typ of " " would sign `"typ":" "` into a header
			// a verifier may reject. The registry refuses it too, but Profile is an
			// exported field an unregistered profile can arrive through.
			name:    "whitespace-only typ",
			profile: brokenProfile{name: "space_typ", typ: "  ", claims: goodClaims},
			wantErr: "blank typ header",
		},
		{
			name:    "returns no claims",
			profile: brokenProfile{name: "nil_claims", claims: func(credential.AssertionRequest) map[string]any { return nil }},
			wantErr: "returned no claims",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			iss := newReadyIssuer(t, "https://warden-oidc.example")
			token, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(),
				profileTestClaims(tc.profile))

			require.Error(t, err, "a broken profile must not get an assertion signed")
			assert.Empty(t, token, "no token may be returned alongside the error")
			assert.Contains(t, err.Error(), tc.wantErr)
			// The profile is named, so the operator knows which one to fix.
			assert.Contains(t, err.Error(), tc.profile.Name())
		})
	}
}

// iat and nbf are OPTIONAL per RFC 7519, so a profile that omits them still mints.
func TestMintIdentityAssertion_ProfileMayOmitIatNbf(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")

	p := brokenProfile{name: "no_iat_nbf", claims: func(req credential.AssertionRequest) map[string]any {
		c := goodClaims(req)
		delete(c, "iat")
		delete(c, "nbf")
		return c
	}}

	token, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(), profileTestClaims(p))
	require.NoError(t, err)

	claims := decodeAssertionClaims(t, token)
	assert.NotContains(t, claims, "iat")
	assert.NotContains(t, claims, "nbf")
	assert.Contains(t, claims, "exp", "exp stays mandatory")
}

// A profile's own error is surfaced, wrapped with its name, and mints nothing.
func TestMintIdentityAssertion_ProfileClaimsError(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")

	p := brokenProfile{name: "angry_shape", claimsE: assert.AnError}
	token, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(), profileTestClaims(p))

	require.Error(t, err)
	assert.Empty(t, token)
	assert.ErrorIs(t, err, assert.AnError)
	assert.Contains(t, err.Error(), "angry_shape")
}

// The profile controls typ, and it reaches the signed header.
func TestMintIdentityAssertion_ProfileControlsTyp(t *testing.T) {
	iss := newReadyIssuer(t, "https://warden-oidc.example")

	p := brokenProfile{name: "rfc9068_shape", typ: "at+jwt", claims: goodClaims}
	token, err := iss.MintIdentityAssertion(context.Background(), profileTestTokenEntry(), profileTestClaims(p))
	require.NoError(t, err)

	header := decodeAssertionHeader(t, token)
	assert.Equal(t, "at+jwt", header["typ"])
	// alg and kid stay the issuer's: a profile controls claims and typ, nothing else.
	assert.Equal(t, oidcAlgRS256, header["alg"])
	assert.NotEmpty(t, header["kid"])
}

// The issuer hands every assertion it signs to its gate before handing it out:
// the JWT and its claims as signed, what it is signed for, the key that
// signed it, and the fields of the request's audit entry its sub and its
// first actor repeat, which follow what the profile rendered.
func TestMintIdentityAssertion_RecordsWhatItSigns(t *testing.T) {
	gate, log := testGate()
	iss := newReadyIssuerWithGate(t, "https://warden-oidc.example", gate)
	active, _, _ := rs256Keys(iss)
	te := &logical.TokenEntry{PrincipalID: "agent-7", RoleName: "reader", NamespaceID: "root", MountAccessor: "auth_jwt_1"}
	user := &credential.AssertionIdentity{PrincipalID: "alice", RoleName: "users"}
	awsProfile := &profiles.AWSProfile{}
	minimal := profiles.MinimalProfile{}

	cases := []struct {
		name         string
		entity       string
		user         *credential.AssertionIdentity
		profile      credential.AssertionProfile
		subOf, actOf string
	}{
		{name: "the agent", subOf: credential.RepeatsPrincipal},
		{name: "its entity", entity: "ent-1", subOf: credential.RepeatsEntity},
		{name: "a user the agent acts for", user: user, subOf: credential.RepeatsUser, actOf: credential.RepeatsPrincipal},
		{name: "a user the entity acts for", entity: "ent-1", user: user, subOf: credential.RepeatsUser, actOf: credential.RepeatsEntity},
		{name: "a user the profile does not render", user: user, profile: awsProfile, subOf: credential.RepeatsPrincipal},
		{name: "the agent, by the minimal profile", profile: minimal, subOf: credential.RepeatsPrincipal},
		{name: "a user the minimal profile does not render", entity: "ent-1", user: user, profile: minimal, subOf: credential.RepeatsEntity},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jwt, err := iss.MintIdentityAssertion(context.Background(), te, AssertionClaims{
				Audience: "https://sts.example", TTL: time.Minute, Alg: oidcAlgRS256,
				EntityID: tc.entity, User: tc.user, Profile: tc.profile,
				SpecName: "api-as-agent", SourceName: "idp-exchange", Slot: "subject",
			})
			require.NoError(t, err)
			got := log.recorded()
			require.Len(t, got, i+1)
			a := got[i]

			profile := tc.profile
			if profile == nil {
				profile = profiles.Default()
			}
			assert.Equal(t, credential.AssertionKindIdentity, a.Kind)
			assert.Equal(t, "api-as-agent", a.SpecName)
			assert.Equal(t, "idp-exchange", a.SourceName)
			assert.Equal(t, "subject", a.Slot)
			assert.Equal(t, profile.Name(), a.Profile)
			assert.Equal(t, credential.SignerRef{Backend: credential.SignerLocal}, a.Signer)
			assert.Equal(t, oidcAlgRS256, a.Alg)
			assert.Equal(t, active.kid, a.Kid)
			assert.Equal(t, decodeAssertionHeader(t, jwt)["typ"], a.Typ)
			assert.Equal(t, tc.subOf, a.SubOf)
			assert.Equal(t, tc.actOf, a.ActOf)
			assert.Equal(t, jwt, opaque.Reveal(a.JWT), "the JWT recorded is the one handed out")
			signed := decodeAssertionClaims(t, jwt)
			assert.Equal(t, signed["jti"], opaque.Reveal(a.Claims)["jti"])
			assert.Equal(t, signed["sub"], opaque.Reveal(a.Claims)["sub"])
		})
	}
}

// An assertion signed for a request is not handed out when no audit device
// took its entry, nor by an issuer no gate records for.
func TestMintIdentityAssertion_UnrecordedIsNotHandedOut(t *testing.T) {
	te := &logical.TokenEntry{PrincipalID: "agent-7", RoleName: "reader", NamespaceID: "root", MountAccessor: "auth_jwt_1"}
	c := AssertionClaims{Audience: "https://sts.example", TTL: time.Minute, Alg: oidcAlgRS256}
	forRequest := requestCtx()

	gate, log := testGate()
	log.err = errors.New("no device took it")
	jwt, err := newReadyIssuerWithGate(t, "https://warden-oidc.example", gate).MintIdentityAssertion(forRequest, te, c)
	assert.Empty(t, jwt)
	assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
	assert.ErrorIs(t, err, log.err)

	jwt, err = newReadyIssuerWithGate(t, "https://warden-oidc.example", nil).MintIdentityAssertion(forRequest, te, c)
	assert.Empty(t, jwt)
	assert.ErrorIs(t, err, credential.ErrAssertionNotRecorded)
}

// TestIdentityFromTokenEntry pins the projection that lets package credential stay
// free of a logical import.
func TestIdentityFromTokenEntry(t *testing.T) {
	te := profileTestTokenEntry()
	id := identityFromTokenEntry(te)

	assert.Equal(t, credential.AssertionIdentity{
		PrincipalID:   "agent-checkout-7",
		RoleName:      "orders-reader",
		NamespaceID:   "ns-3f2a1b",
		NamespacePath: "team-payments/",
		MountAccessor: "auth_jwt_9c1e",
	}, id)

	// wardenSubject is now a thin wrapper over the moved method; the two must agree,
	// because cacheIdentity uses the wrapper while the default profile uses the method.
	assert.Equal(t, id.Subject(), wardenSubject(te))
}

// identityFromTokenEntry must COPY the act chain: the token entry is shared across
// requests by the token cache, so a profile must never hold its slice. And no chain
// means a nil slice, so the common path allocates nothing.
func TestIdentityFromTokenEntry_CopiesActors(t *testing.T) {
	te := &logical.TokenEntry{
		PrincipalID: "alice", NamespaceID: "ns1", MountAccessor: "auth_oidc_2",
		Actors: []logical.ActorRef{{Subject: "broker-beta", Issuer: "https://idp.example"}, {Subject: "agents/alpha"}},
	}
	id := identityFromTokenEntry(te)
	assert.Equal(t, []credential.AssertionActor{
		{Subject: "broker-beta", Issuer: "https://idp.example"},
		{Subject: "agents/alpha"},
	}, id.Actors)

	te.Actors[0].Subject = "tampered"
	assert.Equal(t, "broker-beta", id.Actors[0].Subject, "the identity aliases the token entry's chain")

	assert.Nil(t, identityFromTokenEntry(&logical.TokenEntry{PrincipalID: "p"}).Actors)
}
