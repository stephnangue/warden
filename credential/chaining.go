package credential

import (
	"context"
	"time"
)

// Credential-chaining config keys. A consuming source/spec that needs a standing
// secret does not store it; it names another cred spec whose minted credential IS
// that secret ("secret_spec"), and Warden mints that spec as the same caller at
// use time, extracts the material, and hands it to the consuming driver.
const (
	// ConfigSecretSpec names a cred spec that yields the secret material. It may sit
	// on the consuming spec (spec-level, wins) or its source (source-level).
	ConfigSecretSpec = "secret_spec"

	// ConfigSecretField names which key of the referenced credential's Data carries
	// the single secret value. Optional: a single-key payload auto-detects, and a
	// typed referenced credential can fall back to its primary field.
	//
	// It modifies a reference rather than standing alone, so a source-level value
	// applies only while it still describes the payload being fetched: not when the
	// source names a secret_spec and a spec on it overrides that with a different
	// one. See sourceModifiersApply.
	ConfigSecretField = "secret_field"

	// MaxSecretChainDepth bounds chaining: a referenced secret-spec may not itself
	// chain (one hop only). This also breaks any config-drift reference cycle rather
	// than letting the recursive mint recurse unboundedly.
	MaxSecretChainDepth = 1

	// ConfigSecretCacheTTL opts a chained consumer into source-scoped caching of the
	// fetched secret material for the given duration (parsed with GetDuration, e.g.
	// "30m"). It may sit on the consuming spec (spec-level, wins) or its source. Unset
	// or <=0 means no caching — the referenced secret-spec is re-minted on every
	// consuming-credential cache miss (the default, and the correct choice for a
	// rotation-sensitive referenced secret such as a single-use refresh token). When
	// set, the fetched material is shared across a caller's requests (per agent
	// identity, and per user when the referenced fetch is user-scoped) for the TTL.
	//
	// Like ConfigSecretField it modifies a reference: a caching policy is chosen for
	// one secret's rotation profile, so a source-level value does not carry onto a
	// spec that overrode the source's secret_spec with a different one. See
	// sourceModifiersApply.
	ConfigSecretCacheTTL = "secret_cache_ttl"
)

// SecretMaterial carries the referenced secret-spec's minted data to a consuming
// driver's MintFromSecret. Data is the full key/value map (so a multi-secret driver
// can read several named keys directly); Field is the resolved single-secret key
// (may be empty when the consumer reads Data directly).
type SecretMaterial struct {
	Data  map[string]string
	Field string
}

// Secret returns the selected single secret value (Data[Field]), or "" when no
// field was resolved. Multi-secret consumers ignore this and read Data by name.
func (m SecretMaterial) Secret() string {
	if m.Field == "" {
		return ""
	}
	return m.Data[m.Field]
}

// Caller carries the requesting principal through the mint pipeline so a chained
// mint can re-mint a referenced secret-spec AS that caller (same tokenID for cache
// scoping, same identity for the assertion). Built by core; the credential package
// never derives it from caller-supplied input.
type Caller struct {
	// TokenID is the session token the minted credential is bound to and cached under.
	TokenID string
	// TokenTTL bounds a dynamic credential's cache/lease lifetime.
	TokenTTL time.Duration
	// EntityID is the entity of record the request resolved the caller to, or ""
	// for a caller no entity claims. It keys every cached credential, because a
	// native identity moved to another entity keeps its token id, and a credential
	// fetched as one entity must never answer for another.
	EntityID string
	// ResolveInputs builds ExchangeInputs for an arbitrary spec name as this caller
	// (a nil result means the spec does not request exchange). Set only by core; it
	// is nil on non-request code paths, in which case a chained secret-spec that
	// needs exchange fails closed at mint time.
	ResolveInputs func(ctx context.Context, specName string) (*ExchangeInputs, error)

	// User is the secondary (user) principal, or nil for an agent-only request. It
	// scopes the cache for every spec, and is whom a spec that acts for a user acts
	// for (ResolveActingUser). It never authorizes: whether this agent may act for
	// this user is policy's decision, made before the mint. Built by core.
	User *UserContext

	// Origin is the request that starts a mint, as the audit entry of a JWT
	// signed for it records it (see WithAssertionOrigin), or nil. It rides here
	// rather than on the request's context so that a cache hit attaches
	// nothing: the manager attaches it inside the mint.
	Origin any
}

// UserContext is the verified secondary (user) principal, as the mint pipeline
// sees it. It is not a *logical.TokenEntry: the logical package already imports
// credential (logical.Request.Credential is a *credential.Credential), so a token
// entry on a credential type would form a credential→logical→credential import
// cycle. An assertion's user level does not come from here: core builds it from
// the request's user token entry.
type UserContext struct {
	// TokenID is the user token's ID — the per-user credential-cache dimension,
	// mirroring the agent's Caller.TokenID (both principals keyed by token id, not
	// identity, so the entry is bound to the token lifecycle: revoking or
	// re-logging-in the user yields a new id and thus a fresh mint).
	TokenID string

	// TokenTTL is the user token's remaining lifetime, mirroring the agent's
	// Caller.TokenTTL. The manager bounds the chained credential's cache/lease
	// duration by it alongside the agent's TokenTTL, so revoking or expiring EITHER
	// principal evicts the entry and stops new mints. Zero means "no bound from the
	// user side".
	TokenTTL time.Duration

	// Subject is the user's principal, and MountAccessor the auth mount that
	// verified it.
	Subject       string
	MountAccessor string

	// Claims are the user's attributes as the auth mount maps them now. Requests
	// share the map: it is read, never written.
	Claims map[string]string
}

// Claim returns the named claim of the user, or "" when there is none. "sub" is
// the principal, as it is in assertion_user_claims.
func (u *UserContext) Claim(name string) string {
	if name == "sub" {
		return u.Subject
	}
	return u.Claims[name]
}

// chainDepthCtxKey carries the current secret_spec recursion depth on the context.
type chainDepthCtxKey struct{}

// withChainDepth returns a context carrying the given chain depth.
func withChainDepth(ctx context.Context, depth int) context.Context {
	return context.WithValue(ctx, chainDepthCtxKey{}, depth)
}

// chainDepth reads the current secret_spec recursion depth (0 when unset).
func chainDepth(ctx context.Context) int {
	if d, ok := ctx.Value(chainDepthCtxKey{}).(int); ok {
		return d
	}
	return 0
}
