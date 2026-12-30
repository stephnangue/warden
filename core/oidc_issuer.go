package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/remotesign"
	"github.com/stephnangue/warden/logical"
)

// OIDCIssuer makes Warden its own OpenID Connect issuer: it mints short-lived
// JWT assertions of a calling agent's resolved identity and publishes the public
// keys (JWKS) + discovery document that an upstream (AWS STS, an OAuth token
// endpoint, …) uses to verify them. This is the "one place" every agent's
// identity flows through for Workload Identity Federation, regardless of how the
// agent authenticated to Warden.
//
// The private signing key never leaves Warden. Key generation and rotation
// happen only on the active node; a promoted standby loads the key from storage.
// The issuer is inert until an active signing key is installed, so the
// warden_identity and warden_entity mint paths fail closed when it is not ready.
type OIDCIssuer struct {
	mu sync.RWMutex

	// issuerURL is the public URL an upstream fetches discovery/JWKS from and the
	// `iss` claim of every minted assertion. Normally the published bucket/CDN URL.
	issuerURL string

	// keysets holds one keyset per supported signing algorithm (RS256, ES256),
	// keyed by the JWS alg. A spec selects which algorithm signs its assertion; the
	// JWKS publishes every keyset's keys so a verifier picks by kid+alg. Empty until
	// keys are installed (issuer not ready).
	keysets map[string]*algKeyset

	// clockSkewLeeway is subtracted from a minted assertion's nbf, and from its iat
	// under AssertionClaims.BackdateIssuedAt, to tolerate modest clock skew at the
	// verifier.
	clockSkewLeeway time.Duration

	// assertionTTL is the configured lifetime of a minted assertion.
	assertionTTL time.Duration

	// cacheControl is the Cache-Control header served on the JWKS/discovery, and
	// pushed to the publisher. Derived from the JWKS cache TTL so a cached JWKS is
	// always refreshed before a newly published key starts signing.
	cacheControl string

	// gate records every assertion the issuer signs to the audit devices before
	// handing it out. Set once, at construction.
	gate *credential.AssertionGate
}

// oidcCacheControl derives the Cache-Control header from the JWKS cache TTL.
func oidcCacheControl(cacheTTL time.Duration) string {
	secs := int(cacheTTL.Seconds())
	if secs < 0 {
		secs = 0
	}
	return fmt.Sprintf("public, max-age=%d", secs)
}

// signingKey is a signing keypair (RSA or ECDSA) plus its algorithm and stable
// JWKS key id.
type signingKey struct {
	key       crypto.Signer // *rsa.PrivateKey (RS256) or *ecdsa.PrivateKey (ES256)
	alg       string        // oidcAlgRS256 | oidcAlgES256
	kid       string
	createdAt time.Time
	// retiredAt is set when the key stops being active. It stays in the JWKS until
	// every assertion it signed has expired, then is pruned. Zero for the active key.
	retiredAt time.Time
}

// JWS signing algorithm names. RS* are RSA + PKCS#1 v1.5; ES* are ECDSA. A
// verifier selects a key by kid+alg from the token, so any mix coexists in one JWKS.
const (
	oidcAlgRS256 = "RS256"
	oidcAlgRS384 = "RS384"
	oidcAlgES256 = "ES256"
	oidcAlgES384 = "ES384"
)

// algSpec describes how to generate a key for one JWS algorithm. The generate /
// JWK / thumbprint code is driven by this table; how to sign with each algorithm
// lives in remotesign, which signs for local and remote keys alike. ADDING an
// algorithm is an entry here and one in remotesign's alg table. Enabling it for
// the issuer additionally means adding the name to oidcSupportedAlgs (below) and
// to the credential package's assertion_algorithm OneOf validation.
type algSpec struct {
	curve   elliptic.Curve // the EC curve for ES*, or nil for RSA
	rsaBits int            // RSA modulus size for RS*, 0 for EC
}

var oidcAlgSpecs = map[string]algSpec{
	oidcAlgRS256: {rsaBits: 2048},
	oidcAlgRS384: {rsaBits: 3072},
	oidcAlgES256: {curve: elliptic.P256()},
	oidcAlgES384: {curve: elliptic.P384()},
}

// oidcSupportedAlgs is the subset of oidcAlgSpecs the issuer actually maintains a
// keyset for: it generates, rotates, and publishes a keyset per entry, and a spec
// may select any of them (RS256 by default). The others are supported by the
// signing code but dormant until enabled here.
var oidcSupportedAlgs = []string{oidcAlgRS256, oidcAlgES256}

// algKeyset is the active/next/retired triple for one signing algorithm. active
// signs; next is the pre-published successor promoted on rotation; retired keys
// stay in the JWKS until their assertions expire, then are pruned.
type algKeyset struct {
	active  *signingKey
	next    *signingKey
	retired []*signingKey
}

// copyKeysets deep-copies the map (and each retired slice) so callers cannot
// mutate the issuer's live state through a returned/stored reference.
func copyKeysets(src map[string]*algKeyset) map[string]*algKeyset {
	dst := make(map[string]*algKeyset, len(src))
	for alg, ks := range src {
		if ks == nil {
			continue
		}
		dst[alg] = &algKeyset{
			active:  ks.active,
			next:    ks.next,
			retired: append([]*signingKey(nil), ks.retired...),
		}
	}
	return dst
}

// defaultClockSkewLeeway backdates nbf so a verifier with a slightly slow clock
// does not reject a freshly minted assertion.
const defaultClockSkewLeeway = 60 * time.Second

// NewOIDCIssuer returns an issuer with no signing key installed (not ready).
// Call RestoreKeys (from storage, or with freshly generated keys) to activate it.
// gate records what it signs; with a nil gate it signs nothing it hands out.
func NewOIDCIssuer(issuerURL string, gate *credential.AssertionGate) *OIDCIssuer {
	return &OIDCIssuer{
		issuerURL:       issuerURL,
		keysets:         make(map[string]*algKeyset),
		clockSkewLeeway: defaultClockSkewLeeway,
		assertionTTL:    defaultAssertionTTL,
		cacheControl:    oidcCacheControl(defaultJWKSCacheTTL),
		gate:            gate,
	}
}

// SetCacheControl sets the served/published Cache-Control from the JWKS cache TTL.
func (i *OIDCIssuer) SetCacheControl(cacheTTL time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.cacheControl = oidcCacheControl(cacheTTL)
}

// CacheControl returns the Cache-Control header value for the JWKS/discovery.
func (i *OIDCIssuer) CacheControl() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.cacheControl
}

// SetAssertionTTL configures the minted-assertion lifetime. A non-positive value
// keeps the default.
func (i *OIDCIssuer) SetAssertionTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.assertionTTL = ttl
}

// AssertionTTL returns the configured assertion lifetime.
func (i *OIDCIssuer) AssertionTTL() time.Duration {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.assertionTTL
}

// Ready reports whether every supported algorithm has an active signing key. The
// mint path must fail closed when this is false.
func (i *OIDCIssuer) Ready() bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, alg := range oidcSupportedAlgs {
		if ks := i.keysets[alg]; ks == nil || ks.active == nil {
			return false
		}
	}
	return true
}

// JWKSURI returns the public address of the key set, under the issuer URL
// whatever its path. The discovery document and whatever tells an operator
// where the keys are must both use it, so that they agree.
func (i *OIDCIssuer) JWKSURI() string {
	return issuerDocumentURL(i.IssuerURL(), oidcJWKSObjectPath)
}

// issuerDocumentURL returns the address of a public document of the issuer: its
// path under the issuer URL, which may end in a slash.
func issuerDocumentURL(issuerURL, path string) string {
	return strings.TrimRight(issuerURL, "/") + "/" + path
}

// IssuerURL returns the configured issuer URL (the `iss` claim value).
func (i *OIDCIssuer) IssuerURL() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.issuerURL
}

// RestoreKeys installs the full per-algorithm keyset map loaded from storage (or
// freshly generated), used on unseal / standby promotion so in-flight assertions
// signed by a retired key still verify and each pre-published next key survives a
// restart.
func (i *OIDCIssuer) RestoreKeys(keysets map[string]*algKeyset) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keysets = copyKeysets(keysets)
}

// Keys returns a deep copy of the per-algorithm keyset map, for persistence.
func (i *OIDCIssuer) Keys() map[string]*algKeyset {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return copyKeysets(i.keysets)
}

// PruneRetired drops, across every algorithm, retired keys retired before cutoff
// (their assertions have all expired) and returns how many were removed.
func (i *OIDCIssuer) PruneRetired(cutoff time.Time) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	removed := 0
	for _, ks := range i.keysets {
		before := len(ks.retired)
		ks.retired = prunedRetired(ks.retired, cutoff)
		removed += before - len(ks.retired)
	}
	return removed
}

// prunedRetired returns retired keys not yet past cutoff (a fresh copy).
func prunedRetired(retired []*signingKey, cutoff time.Time) []*signingKey {
	out := make([]*signingKey, 0, len(retired))
	for _, k := range retired {
		if k.retiredAt.Before(cutoff) {
			continue
		}
		out = append(out, k)
	}
	return out
}

// NextKeyCreatedAt returns the earliest creation time of the pre-published next key
// across supported algorithms (falling back to the active key for a keyset without a
// next). This is the anchor the rotation loop schedules its next tick from, and the
// moment of the last rotation (or of enable, before the first rotation). ok is false when
// the issuer holds no keys.
func (i *OIDCIssuer) NextKeyCreatedAt() (time.Time, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	var anchor time.Time
	for _, ks := range i.keysets {
		k := ks.next
		if k == nil {
			k = ks.active
		}
		if k == nil {
			continue
		}
		if anchor.IsZero() || k.createdAt.Before(anchor) {
			anchor = k.createdAt
		}
	}
	if anchor.IsZero() {
		return time.Time{}, false
	}
	return anchor, true
}

// PendingRotation returns the (active, retired) state that Rotate(alg, cutoff)
// would produce for one algorithm, WITHOUT mutating the issuer, so the rotation
// loop can persist it before flipping in memory (nothing signs with a key not yet
// in storage). The returned active is that algorithm's current next key. It errors
// when the algorithm has no next key to promote.
func (i *OIDCIssuer) PendingRotation(alg string, cutoff time.Time) (active *signingKey, retired []*signingKey, err error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	ks := i.keysets[alg]
	if ks == nil || ks.next == nil {
		return nil, nil, fmt.Errorf("oidc issuer: no next %s key to promote", alg)
	}
	next := append([]*signingKey(nil), ks.retired...)
	if ks.active != nil && ks.active.kid != ks.next.kid {
		// Copy so the persisted retiredAt does not mutate the live active key.
		old := *ks.active
		old.retiredAt = time.Now()
		next = append(next, &old)
	}
	return ks.next, prunedRetired(next, cutoff), nil
}

// Rotate retires one algorithm's active key, promotes its next key to active,
// installs newNext as the new next, and prunes that algorithm's retired keys past
// cutoff. It errors (leaving the issuer untouched) when the algorithm has no next
// key to promote.
func (i *OIDCIssuer) Rotate(alg string, newNext *signingKey, cutoff time.Time) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	ks := i.keysets[alg]
	if ks == nil || ks.next == nil {
		return fmt.Errorf("oidc issuer: no next %s key to promote", alg)
	}
	if ks.active != nil && ks.active.kid != ks.next.kid {
		// Copy before stamping retiredAt so a signingKey is never mutated in place
		// (any Keys() snapshot or JWKS reader that shares the pointer stays stable),
		// matching PendingRotation.
		old := *ks.active
		old.retiredAt = time.Now()
		ks.retired = append(ks.retired, &old)
	}
	ks.active = ks.next
	ks.next = newNext
	ks.retired = prunedRetired(ks.retired, cutoff)
	return nil
}

// generateSigningKey creates a fresh keypair for alg (per its algSpec: RS* → RSA of
// the spec's size, ES* → ECDSA on the spec's curve) and its stable RFC 7638 key id.
func generateSigningKey(alg string) (*signingKey, error) {
	spec, ok := oidcAlgSpecs[alg]
	if !ok {
		return nil, fmt.Errorf("oidc issuer: unsupported signing algorithm %q", alg)
	}
	if spec.curve != nil {
		key, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("oidc issuer: generate %s signing key: %w", alg, err)
		}
		kid, err := ecThumbprint(&key.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("oidc issuer: %s key id: %w", alg, err)
		}
		return &signingKey{key: key, alg: alg, kid: kid, createdAt: time.Now()}, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, spec.rsaBits)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: generate %s signing key: %w", alg, err)
	}
	return &signingKey{key: key, alg: alg, kid: rsaThumbprint(&key.PublicKey), createdAt: time.Now()}, nil
}

// AssertionClaims carries the per-mint inputs for MintIdentityAssertion beyond
// the token identity: the target audience, TTL, signing algorithm, optional
// projected metadata, and an optional named resource.
type AssertionClaims struct {
	// Audience is the `aud` — the upstream the assertion is minted for. Required.
	Audience string
	// TTL is the REQUESTED assertion lifetime. Must be positive. The issuer mints
	// with min(TTL, its own AssertionTTL()), so `exp` = the time of the mint + that
	// minimum: a caller can shorten an assertion but never lengthen it past the
	// issuer's lifetime at mint time.
	TTL time.Duration
	// BackdateIssuedAt dates `iat` back by the clock-skew leeway, as `nbf` always
	// is; `exp` does not move. It is for an assertion the upstream itself verifies
	// on every request: some refuse an `iat` ahead of their own clock with no
	// leeway, so one a few milliseconds behind Warden's would refuse a JWT it is
	// sent right after signing. A token endpoint keeps the exact time: it may cap
	// exp - iat, which this lengthens by the leeway.
	BackdateIssuedAt bool
	// Alg selects the signing key/algorithm (e.g. RS256, ES256).
	Alg string
	// Metadata is the agent's projected login metadata offered to the profile. Under
	// the DEFAULT profile it is embedded under a single nested "warden_metadata"
	// claim at the agent's level (never splatted, so it cannot clobber a registered
	// or warden_* claim); another profile may render it elsewhere or drop it. The
	// caller chooses and bounds what it contains: the assertion crosses a trust
	// boundary, so only operator-allowlisted, size-capped attributes should reach
	// this point.
	Metadata map[string]string
	// Resource, when non-empty, is emitted as the top-level "warden_resource"
	// claim naming the single downstream resource the assertion targets, so a
	// verifier evaluating bound claims can pin it to one resource. Opaque string.
	Resource string
	// UserClaims are the secondary (user) principal's projected claims — its
	// identity "sub" plus operator-allowlisted, size-capped attributes. They are set
	// whenever the spec lists assertion_user_claims, including when the user is NOT
	// disclosed (User nil), so a profile must decide what to render from User, never
	// from UserClaims. Under the DEFAULT profile, with User set, they become the
	// user level's warden_metadata (minus sub); with User nil they are not rendered.
	UserClaims map[string]string
	// User is the user principal's identity (namespace, mount, principal, role and
	// its own verified act chain), DISCLOSED to the profile only for the subject
	// slot of a spec that lists assertion_user_claims on a source whose verifier
	// can bind claims beyond iss, sub and aud; nil otherwise. A profile that renders
	// the user as a principal reads it from here: the DEFAULT profile then names the
	// user as sub and moves the agent to an RFC 8693 act claim. Projected once per
	// request, off the signing path.
	User *credential.AssertionIdentity
	// Profile selects the claim SHAPE. A nil Profile selects the default profile.
	//
	// The nil fallback is compatibility, not fail-open: a spec naming a profile this
	// build does not have fails closed in buildAssertionSetup, before any cache
	// interaction, so nil here only ever means "no caller opinion".
	Profile credential.AssertionProfile
	// EntityID, when set, makes the assertion name the caller's entity of record
	// (a warden_entity slot) rather than its native identity. It is captured once
	// at setup, beside the cache identity it heads, so a mint run later or apart
	// from the request names the same subject the cache entry was keyed on.
	EntityID string
	// SpecName, SourceName and Slot name what the assertion is signed for in its
	// audit entry: the spec and source it is minted for, and the token-exchange
	// slot it fills ("subject" or "actor"), or "credential" when it fills none.
	// The JWT does not carry them.
	SpecName   string
	SourceName string
	Slot       string
}

// MintIdentityAssertion signs a short-lived JWT with the alg-selected signing key,
// asserting te's identity for presentation to the upstream named by c.Audience. It
// fails closed when the issuer has no active key for c.Alg or when c.Audience is
// empty (an assertion without an audience is replayable at any upstream whose trust
// policy does not pin `aud`).
//
// c.Profile chooses the CLAIM SHAPE; nil selects the default profile. The issuer
// computes iss/aud/iat/nbf/exp/jti and then re-checks them against what the profile
// rendered (validateProfileClaims), so a buggy profile cannot mint an assertion
// with no exp, a foreign iss or a stretched lifetime.
func (i *OIDCIssuer) MintIdentityAssertion(ctx context.Context, te *logical.TokenEntry, c AssertionClaims) (string, error) {
	if te == nil {
		return "", fmt.Errorf("oidc issuer: nil token entry")
	}
	if te.PrincipalID == "" {
		return "", fmt.Errorf("oidc issuer: token entry has no principal")
	}
	if c.Audience == "" {
		return "", fmt.Errorf("oidc issuer: assertion audience is required")
	}
	if c.TTL <= 0 {
		return "", fmt.Errorf("oidc issuer: assertion ttl must be positive")
	}

	i.mu.RLock()
	var active *signingKey
	if ks := i.keysets[c.Alg]; ks != nil {
		active = ks.active
	}
	issuerURL := i.issuerURL
	leeway := i.clockSkewLeeway
	// Cap the requested lifetime at the issuer's own. Retired signing keys are
	// pruned once they have been retired for assertionTTL + grace, on the premise
	// that no assertion they signed can still be live — so an assertion allowed to
	// outlive assertionTTL could outlive its key and fail verification upstream,
	// intermittently, gated on rotation timing. With the cap, no mint can exceed the
	// issuer's lifetime as it stands AT MINT, whatever the caller passes.
	//
	// What the cap does NOT cover: pruning reads assertionTTL as it stands AT PRUNE
	// time. Lower the issuer TTL by more than the retired-key grace, and assertions
	// minted under the old, longer value can still outlive their key. Closing that
	// needs pruning to track the longest lifetime a key actually signed — a
	// rotation-side change, out of scope here.
	//
	// Capped rather than rejected, and read under this same lock: assertionTTL can
	// change at runtime, so a caller that read the old value just before an
	// operator lowered it would otherwise fail a legitimate request. A shorter
	// lifetime is always safe.
	ttl := min(c.TTL, i.assertionTTL)
	i.mu.RUnlock()

	if active == nil {
		return "", fmt.Errorf("oidc issuer: no active %s signing key (issuer not ready)", c.Alg)
	}

	jti, err := randomJTI()
	if err != nil {
		return "", fmt.Errorf("oidc issuer: %w", err)
	}

	profile := c.Profile
	if profile == nil {
		profile = profiles.Default()
	}
	// The registry refuses a blank typ at registration, but Profile is an exported
	// field a core caller can populate with an unregistered profile, so re-check
	// here. Whitespace counts as blank: a typ of " " is functionally no typ.
	typ := profile.Typ()
	if strings.TrimSpace(typ) == "" {
		return "", fmt.Errorf("oidc issuer: assertion profile %q has a blank typ header", profile.Name())
	}

	// The time fields and jti are the ISSUER's to compute; the profile only formats
	// them. That is what lets validateProfileClaims below compare them exactly.
	now := time.Now()
	issuedAt := now
	if c.BackdateIssuedAt {
		issuedAt = now.Add(-leeway)
	}
	identity := identityFromTokenEntry(te)
	if c.EntityID != "" {
		// The assertion speaks for the entity: the native principal and mount it
		// authenticated through are withheld from the profile, so no shape can
		// render them under a subject every native identity of the agent shares
		// (and whose cache entry they would not key). Actors stay: a profile reads
		// them only to refuse.
		identity.EntityID = c.EntityID
		identity.PrincipalID, identity.MountAccessor = "", ""
	}
	req := credential.AssertionRequest{
		Issuer:     issuerURL,
		Identity:   identity,
		Audience:   c.Audience,
		IssuedAt:   issuedAt,
		NotBefore:  now.Add(-leeway),
		ExpiresAt:  now.Add(ttl),
		JTI:        jti,
		Metadata:   c.Metadata,
		Resource:   c.Resource,
		UserClaims: c.UserClaims,
		User:       c.User,
	}

	claims, err := profile.Claims(req)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: assertion profile %q: %w", profile.Name(), err)
	}
	if err := validateProfileClaims(claims, req); err != nil {
		return "", fmt.Errorf("oidc issuer: assertion profile %q: %w", profile.Name(), err)
	}

	// No alg here: signJWT sets it from the key, so the header cannot name another.
	header := map[string]string{"typ": typ, "kid": active.kid}

	jwt, err := signJWT(ctx, active, header, claims)
	if err != nil {
		return "", err
	}

	// Handed out only once its audit entry is recorded.
	subOf, actOf := assertionRepeats(claims, identity, c.User)
	jwt, err = i.gate.Release(ctx, &credential.SignedAssertion{
		Kind:       credential.AssertionKindIdentity,
		SpecName:   c.SpecName,
		SourceName: c.SourceName,
		Slot:       c.Slot,
		Profile:    profile.Name(),
		Signer:     signerRef(active.key),
		Alg:        active.alg,
		Kid:        active.kid,
		Typ:        typ,
		SubOf:      subOf,
		ActOf:      actOf,
		JWT:        opaque.New(jwt),
		Claims:     opaque.New(claims),
	})
	if err != nil {
		return "", fmt.Errorf("oidc issuer: %w", err)
	}
	return jwt, nil
}

// assertionRepeats names the fields of the request's audit entry that an
// identity assertion's sub, and the first actor of its act, repeat: the user,
// when a profile rendered the disclosed user as the subject, with the agent
// as the actor; otherwise the agent, by its principal or by the entity it
// speaks for.
func assertionRepeats(claims map[string]any, agent credential.AssertionIdentity, user *credential.AssertionIdentity) (subOf, actOf string) {
	agentOf := credential.RepeatsPrincipal
	if agent.EntityID != "" {
		agentOf = credential.RepeatsEntity
	}
	if sub, _ := claims["sub"].(string); user != nil && sub == user.PrincipalID {
		return credential.RepeatsUser, agentOf
	}
	return agentOf, ""
}

// signerRef names the key that signs for k, as its signer names it: the
// backend, namespace, mount, key and version of a remote key, or a local key.
func signerRef(k crypto.Signer) credential.SignerRef {
	rs, ok := k.(*remotesign.Signer)
	if !ok {
		return credential.SignerRef{Backend: credential.SignerLocal}
	}
	ref := rs.Ref()
	return credential.SignerRef{
		Backend:   rs.BackendType(),
		Namespace: rs.Namespace(),
		Mount:     rs.Mount(),
		Key:       ref.KeyName,
		Version:   ref.Version,
	}
}

// identityFromTokenEntry projects a token entry onto the plain identity struct a
// profile renders. It exists because package credential cannot import logical
// (logical imports credential), so the profile interface must not name TokenEntry.
//
// The act chain is COPIED, so a profile can never alias the token entry's slice,
// which the token cache shares across requests. The copy is made only when a chain
// exists, so the common path allocates nothing.
func identityFromTokenEntry(te *logical.TokenEntry) credential.AssertionIdentity {
	var actors []credential.AssertionActor
	if len(te.Actors) > 0 {
		actors = make([]credential.AssertionActor, len(te.Actors))
		for i, a := range te.Actors {
			actors[i] = credential.AssertionActor{Subject: a.Subject, Issuer: a.Issuer}
		}
	}
	return credential.AssertionIdentity{
		PrincipalID:   te.PrincipalID,
		RoleName:      te.RoleName,
		NamespaceID:   te.NamespaceID,
		NamespacePath: te.NamespacePath,
		MountAccessor: te.MountAccessor,
		Actors:        actors,
	}
}

// validateProfileClaims is the fail-closed guard between a profile and the signer,
// so a buggy profile can never mint an assertion with no `exp`, a foreign `iss`, or
// a stretched lifetime. Every check is an EXACT match against the issuer-computed
// value — the profile formats those values, it does not choose them.
//
// The checks are type switches rather than bare `==` against an `any` so a profile
// that emits the right number in the wrong type gets told that, instead of the
// misleading "exp mismatch" an interface comparison would report.
//
// `sub` is deliberately the exception: its format is the profile's whole point, so
// only presence and non-emptiness are checked, never content. iat and nbf are
// optional per RFC 7519, but must match when present.
//
// Scope: this guards against a BUGGY profile, not a hostile one. Profiles are
// compiled in, so profile code is as trusted as the issuer itself; there is
// deliberately no allowlist of emittable claim names, because inventing claims
// (`act`, a packed `sub`) is the entire feature. What it does guarantee is that no
// profile can widen a security property the issuer owns — the issuer's `iss`, the
// caller's `aud`, the configured lifetime, or the replay id.
func validateProfileClaims(claims map[string]any, req credential.AssertionRequest) error {
	if claims == nil {
		return fmt.Errorf("returned no claims")
	}

	if err := requireStringClaim(claims, "iss", req.Issuer); err != nil {
		return err
	}
	if err := requireStringClaim(claims, "aud", req.Audience); err != nil {
		return err
	}
	if err := requireStringClaim(claims, "jti", req.JTI); err != nil {
		return err
	}

	// sub: present and a non-empty string; format is the profile's to choose.
	rawSub, ok := claims["sub"]
	if !ok {
		return fmt.Errorf("claim %q is missing", "sub")
	}
	sub, ok := rawSub.(string)
	if !ok {
		return fmt.Errorf("claim %q must be string, got %T", "sub", rawSub)
	}
	if sub == "" {
		return fmt.Errorf("claim %q must not be empty", "sub")
	}

	// exp is mandatory and exact: TTL is not profile scope, so a profile that
	// stretches (or shortens) the lifetime is buggy by definition.
	if err := requireTimeClaim(claims, "exp", req.ExpiresAt, true); err != nil {
		return err
	}
	// iat and nbf are OPTIONAL (RFC 7519 marks both so), but exact when present.
	if err := requireTimeClaim(claims, "iat", req.IssuedAt, false); err != nil {
		return err
	}
	if err := requireTimeClaim(claims, "nbf", req.NotBefore, false); err != nil {
		return err
	}

	return nil
}

// requireStringClaim asserts that claims[name] is present and exactly want.
func requireStringClaim(claims map[string]any, name, want string) error {
	raw, ok := claims[name]
	if !ok {
		return fmt.Errorf("claim %q is missing", name)
	}
	got, ok := raw.(string)
	if !ok {
		return fmt.Errorf("claim %q must be string, got %T", name, raw)
	}
	if got != want {
		return fmt.Errorf("claim %q must be %q, got %q", name, want, got)
	}
	return nil
}

// requireTimeClaim asserts that claims[name], if required or present, is an int64
// Unix-second encoding of want. A non-int64 numeric type is named as the type
// defect it is rather than reported as a value mismatch.
func requireTimeClaim(claims map[string]any, name string, want time.Time, required bool) error {
	raw, ok := claims[name]
	if !ok {
		if required {
			return fmt.Errorf("claim %q is missing", name)
		}
		return nil
	}
	got, ok := raw.(int64)
	if !ok {
		return fmt.Errorf("claim %q must be int64 Unix seconds, got %T", name, raw)
	}
	if got != want.Unix() {
		return fmt.Errorf("claim %q must be %d, got %d", name, want.Unix(), got)
	}
	return nil
}

// JWKS returns the JSON Web Key Set (the active key, the pre-published next key,
// and retired-but-unpruned keys) that a verifier fetches to validate a minted
// assertion.
func (i *OIDCIssuer) JWKS() ([]byte, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	keys := make([]jwk, 0, 2*len(i.keysets))
	appendJWK := func(sk *signingKey) error {
		if sk == nil {
			return nil
		}
		j, err := publicJWK(sk)
		if err != nil {
			return err
		}
		keys = append(keys, j)
		return nil
	}
	// Publish every keyset the issuer holds (sorted by alg for a deterministic
	// order), so a verifier can validate a token signed by any of them.
	for _, alg := range sortedKeys(i.keysets) {
		ks := i.keysets[alg]
		if err := appendJWK(ks.active); err != nil {
			return nil, err
		}
		if err := appendJWK(ks.next); err != nil {
			return nil, err
		}
		for _, r := range ks.retired {
			if err := appendJWK(r); err != nil {
				return nil, err
			}
		}
	}
	return json.Marshal(struct {
		Keys []jwk `json:"keys"`
	}{Keys: keys})
}

// sortedKeys returns the keyset map's algorithm keys in sorted order.
func sortedKeys(keysets map[string]*algKeyset) []string {
	algs := make([]string, 0, len(keysets))
	for alg := range keysets {
		algs = append(algs, alg)
	}
	sort.Strings(algs)
	return algs
}

// DiscoveryDocument returns the minimal OIDC discovery metadata an upstream reads
// at /.well-known/openid-configuration to locate the JWKS and confirm the signing
// algorithm.
func (i *OIDCIssuer) DiscoveryDocument(jwksURI string) ([]byte, error) {
	// Advertise every algorithm that currently has an active key.
	i.mu.RLock()
	issuerURL := i.issuerURL
	var algs []string
	for _, alg := range sortedKeys(i.keysets) {
		if ks := i.keysets[alg]; ks.active != nil {
			algs = append(algs, alg)
		}
	}
	i.mu.RUnlock()
	if len(algs) == 0 {
		algs = []string{oidcAlgRS256}
	}

	doc := map[string]interface{}{
		"issuer":                                issuerURL,
		"jwks_uri":                              jwksURI,
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": algs,
	}
	return json.Marshal(doc)
}

// jwk is a public signing key in JWK form — RSA (n,e) or EC (crv,x,y).
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// publicJWK renders a signing key's public half as a JWK, dispatching on key type.
func publicJWK(sk *signingKey) (jwk, error) {
	j := jwk{Use: "sig", Alg: sk.alg, Kid: sk.kid}
	switch pub := sk.key.Public().(type) {
	case *rsa.PublicKey:
		j.Kty = "RSA"
		j.N = base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		j.E = base64.RawURLEncoding.EncodeToString(bigEndianExponent(pub.E))
	case *ecdsa.PublicKey:
		x, y, err := ecPublicXY(pub)
		if err != nil {
			return jwk{}, err
		}
		j.Kty = "EC"
		j.Crv = pub.Curve.Params().Name
		j.X, j.Y = x, y
	default:
		return jwk{}, fmt.Errorf("oidc issuer: unsupported public key type %T", pub)
	}
	return j, nil
}

// ecPublicXY returns the base64url-encoded, fixed-width X and Y coordinates of an
// EC public key, taken from its SEC 1 uncompressed encoding (0x04 || X || Y). It
// uses PublicKey.Bytes rather than the deprecated big.Int PublicKey.X/Y fields.
func ecPublicXY(pub *ecdsa.PublicKey) (x, y string, err error) {
	b, err := pub.Bytes()
	if err != nil {
		return "", "", fmt.Errorf("oidc issuer: encode EC public key: %w", err)
	}
	n := ecByteLen(pub.Curve)
	if len(b) != 1+2*n || b[0] != 4 {
		return "", "", fmt.Errorf("oidc issuer: unexpected EC point encoding (%d bytes)", len(b))
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(b[1 : 1+n]), enc.EncodeToString(b[1+n:]), nil
}

// rsaThumbprint computes the RFC 7638 JWK thumbprint (SHA-256 over the canonical
// {"e","kty","n"} JSON) as the key id, so the kid is a stable function of the key.
func rsaThumbprint(pub *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(bigEndianExponent(pub.E))
	// RFC 7638: members in lexicographic order, no whitespace.
	canonical := fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ecThumbprint computes the RFC 7638 JWK thumbprint (always SHA-256, independent of
// the key's signing hash, over the canonical {"crv","kty","x","y"} JSON) as the key
// id for an EC key of any supported curve.
func ecThumbprint(pub *ecdsa.PublicKey) (string, error) {
	x, y, err := ecPublicXY(pub)
	if err != nil {
		return "", err
	}
	// RFC 7638: members in lexicographic order, no whitespace.
	canonical := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, pub.Curve.Params().Name, x, y)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ecByteLen is the byte width of a coordinate on curve c (e.g. 32 for P-256, 48
// for P-384).
func ecByteLen(c elliptic.Curve) int {
	return (c.Params().BitSize + 7) / 8
}

// bigEndianExponent renders an RSA public exponent as a minimal big-endian byte
// slice (e.g. 65537 -> {0x01,0x00,0x01}).
func bigEndianExponent(e int) []byte {
	b := []byte{byte(e >> 24), byte(e >> 16), byte(e >> 8), byte(e)}
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// signJWT signs header+claims as a compact JWS with the key's algorithm. The
// encoding is remotesign's, the one path a local in-process key and a remote KMS
// signer both go through, so the two cannot drift apart in header handling or
// ECDSA width. The alg header always comes from sk.alg, and the mint request's
// deadline/cancellation reaches the KMS round-trip of a signer that honors context.
func signJWT(ctx context.Context, sk *signingKey, header map[string]string, claims map[string]interface{}) (string, error) {
	jws, err := remotesign.SignCompactJWS(ctx, sk.key, sk.alg, header, claims)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: %w", err)
	}
	return jws, nil
}

// randomJTI returns a random assertion identifier.
func randomJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
