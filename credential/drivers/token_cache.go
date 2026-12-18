package drivers

import (
	"sync"
	"time"
)

// TokenCacheEntry represents a cached token with expiry and generation
type TokenCacheEntry struct {
	Token      string
	ExpiresAt  time.Time
	Generation uint64

	// AssertionIDs names the JWTs signed to obtain Token, in the order they
	// were used: every credential obtained with Token names them too. Shared
	// with every reader, so never written after the entry is filed.
	AssertionIDs []string
}

// TokenCache provides thread-safe token caching with generation tracking
// for rotation invalidation
type TokenCache struct {
	cache      map[string]*TokenCacheEntry
	generation uint64
	mu         sync.Mutex
}

// NewTokenCache creates a new token cache
func NewTokenCache() *TokenCache {
	return &TokenCache{
		cache: make(map[string]*TokenCacheEntry),
	}
}

// Get retrieves a cached token if it's still valid
// Returns token, expiry time, and whether the token was found and valid
// refreshBuffer is the duration before expiry to consider the token expired
func (tc *TokenCache) Get(key string, refreshBuffer time.Duration) (string, time.Time, bool) {
	entry, ok := tc.Lookup(key, refreshBuffer)
	return entry.Token, entry.ExpiresAt, ok
}

// Lookup is Get returning the whole entry, with the JWTs signed to obtain the
// token. The entry is a copy; its AssertionIDs are shared and read only.
func (tc *TokenCache) Lookup(key string, refreshBuffer time.Duration) (TokenCacheEntry, bool) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	entry, ok := tc.cache[key]
	if !ok {
		return TokenCacheEntry{}, false
	}

	// Check if entry is from current generation and not expired
	if entry.Generation != tc.generation {
		return TokenCacheEntry{}, false
	}

	// Check if token will expire within the refresh buffer
	if time.Now().Add(refreshBuffer).After(entry.ExpiresAt) {
		return TokenCacheEntry{}, false
	}

	return *entry, true
}

// Set stores a token in the cache with its expiry time.
//
// Entries Get would already refuse — expired, or from a superseded generation —
// are swept first. A caller may key entries by a fingerprint of the credentials
// that minted them, in which case a retired credential's entry is never read
// again and would otherwise sit in the map for the process lifetime. Set runs
// once per token acquisition, so the sweep stays off the read path.
//
// assertionIDs names the JWTs signed to obtain token, for Lookup. The slice is
// kept as it is: the caller does not write it after.
func (tc *TokenCache) Set(key string, token string, expiresAt time.Time, assertionIDs ...string) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	tc.setLocked(key, token, expiresAt, assertionIDs)
}

// SetIfGeneration stores a token only while the cache is still on the generation the
// caller minted under, reporting whether it did.
//
// A caller that reads its source credentials, mints, then stores the result races
// rotation: the credentials can be retired while the mint is in flight, and Set stamps
// the entry with whatever generation is current when it lands — so a token minted by
// the retired credential is filed under the *new* generation and served until it
// expires of its own accord, long after rotation reported success. Reading the
// generation before the credentials and passing it here closes that window: the store
// is refused and the caller mints again against the current credentials.
//
// assertionIDs is as for Set.
func (tc *TokenCache) SetIfGeneration(key string, token string, expiresAt time.Time, generation uint64, assertionIDs ...string) bool {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	if tc.generation != generation {
		return false
	}

	tc.setLocked(key, token, expiresAt, assertionIDs)
	return true
}

// setLocked sweeps the entries Get would already refuse and files the new one.
// The caller holds mu.
func (tc *TokenCache) setLocked(key string, token string, expiresAt time.Time, assertionIDs []string) {
	now := time.Now()
	for k, entry := range tc.cache {
		if entry.Generation != tc.generation || now.After(entry.ExpiresAt) {
			delete(tc.cache, k)
		}
	}

	tc.cache[key] = &TokenCacheEntry{
		Token:        token,
		ExpiresAt:    expiresAt,
		Generation:   tc.generation,
		AssertionIDs: assertionIDs,
	}
}

// Delete removes a single cached token.
//
// Callers use this when the upstream has refused a token that has not yet
// expired: without it the cache keeps serving the dead token until its expiry,
// failing every request in between.
func (tc *TokenCache) Delete(key string) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	delete(tc.cache, key)
}

// InvalidateGeneration bumps the generation counter, effectively invalidating
// all cached tokens. Used during rotation to ensure old tokens aren't used.
func (tc *TokenCache) InvalidateGeneration() {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.generation++
}

// Clear removes all cached tokens
func (tc *TokenCache) Clear() {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.cache = make(map[string]*TokenCacheEntry)
}

// GetGeneration returns the current generation. Callers read it before the
// credentials they are about to mint with and hand it back to SetIfGeneration, so a
// rotation landing in between is visible as a change at store time.
func (tc *TokenCache) GetGeneration() uint64 {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.generation
}
