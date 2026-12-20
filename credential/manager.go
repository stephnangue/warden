package credential

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"reflect"
	"sort"
	"sync"
	"time"

	ristretto "github.com/dgraph-io/ristretto/v2"
	"github.com/google/uuid"
	"github.com/stephnangue/warden/helper/flight"
	"github.com/stephnangue/warden/internal/cachesize"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/internal/remotesign"
	"github.com/stephnangue/warden/logger"
)

// DefaultIssuanceTimeout is the default timeout for credential issuance operations
const DefaultIssuanceTimeout = 30 * time.Second

// Manager manages credential issuance with caching and type safety for all namespaces.
// It is the central coordinator between the credential subsystems: when a gateway request
// needs credentials, the core calls IssueCredential which orchestrates the full pipeline:
//
//  1. Look up the CredSpec (via SpecResolver) to determine type, source, and parameters
//  2. Resolve or lazily create the SourceDriver (via DriverCoordinator) for the referenced CredSource
//  3. Call driver.MintCredential to obtain raw credential data from the external backend
//  4. Parse and validate the raw data (via CredentialParser) through the registered credential Type handler
//  5. Cache the result keyed by {namespace-uuid}:{tokenID} using Ristretto
//  6. Optionally register the credential with an ExpirationRegistrar for timer-based revocation
//
// The manager is global (one per Warden process) and uses namespace-aware cache keys so
// credentials from different namespaces never collide. Concurrent requests for the same
// cache key are coalesced (helper/flight) to avoid redundant minting calls.
//
// Architecture: The Manager delegates to focused components for better testability:
//   - SpecResolver: Handles spec lookup from config store
//   - DriverCoordinator: Handles driver lifecycle (get/create/close)
//   - MintingService: Handles credential minting with automatic cleanup
//   - CredentialParser: Handles credential parsing and validation

type Manager struct {
	log   *logger.GatedLogger
	cache *ristretto.Cache[string, *Credential] // key: {namespace-uuid}:{tokenID} -> value: Credential
	// secretCache holds referenced secret-spec material for credential chaining,
	// opt-in per consumer via ConfigSecretCacheTTL. It is a separate instance from the
	// credential cache: its entries are keyed by (namespace, secret_spec, agent
	// identity [, user]) and TTL'd by secret_cache_ttl, not by the credential cache's
	// per-token/session lifetime. Fetched secrets are held in memory only, never
	// persisted.
	secretCache *ristretto.Cache[string, chainedSecret]

	// secretInvalidated records when each chained-secret key was last invalidated,
	// guarded by secretMu with the cache writes it orders. storeChainedSecret, the
	// only writer of secretCache, refuses a value whose fetch started before its
	// key's invalidation — so a fetch evicted for a stale secret cannot land after
	// the retry's fresh one. A marker is dropped once older than any fetch can run
	// (issuanceTimeout), so the map holds only recent invalidations, not the key
	// space, and one key's invalidations never stop another key from being cached.
	secretMu          sync.Mutex
	secretInvalidated map[string]time.Time

	// issueFlight coalesces concurrent mints for one credential cache key, and
	// secretFlight concurrent fetches of one chained secret. Both run the shared
	// work detached from the request that started it, bounded by issuanceTimeout
	// and ended by stopCtx.
	issueFlight  *flight.Group[*Credential]
	secretFlight *flight.Group[chainedSecret]

	// stopCtx ends when the manager stops, and with it any mint still in flight.
	stopCtx    context.Context
	stopCancel context.CancelFunc

	// Focused components (extracted from Manager for better testability)
	specResolver      *SpecResolver
	driverCoordinator *DriverCoordinator
	mintingService    *MintingService
	credentialParser  *CredentialParser

	// typeRegistry is retained for credential-chaining field discovery: resolving a
	// referenced credential's primary field (PrimaryFieldProvider) when no explicit
	// secret_field is set and its payload has more than one key.
	typeRegistry *TypeRegistry

	// configStore persists rotated refresh tokens back into the spec config.
	configStore ConfigStoreAccessor

	// specLocks serializes spec-config mutations (refresh-token write-back and
	// the /connect seal) per namespace+spec. Key: "{ns.UUID}:{specName}".
	specLocks sync.Map

	// sourceLocks serializes source-config mutations — operator updates and
	// deletes, and the rotation jobs that prepare and activate new source
	// credentials — per namespace+source. Key: "{ns.UUID}:{sourceName}".
	sourceLocks sync.Map

	// Optional expiration registrar for timer-based TTL enforcement
	// When set, newly issued credentials are registered for expiration
	expirationRegistrar ExpirationRegistrar

	// IssuanceTimeout is the maximum time allowed for credential issuance
	// If not set, defaults to DefaultIssuanceTimeout (30 seconds)
	issuanceTimeout time.Duration
}

// ConfigStoreAccessor defines the interface for accessing credential configuration
// This allows the Manager to retrieve specs and sources from the CredentialConfigStore
type ConfigStoreAccessor interface {
	GetSpec(ctx context.Context, name string) (*CredSpec, error)
	GetSource(ctx context.Context, name string) (*CredSource, error)
	// PersistRotatedSpec persists a spec without re-running verification, used by
	// the refresh-token write-back (re-minting would consume the rotated token).
	PersistRotatedSpec(ctx context.Context, spec *CredSpec) error
	// ReloadSpec returns the spec read from storage, bypassing the node-local
	// cache, so a refresh token another node rotated and persisted is seen.
	ReloadSpec(ctx context.Context, name string) (*CredSpec, error)
	// SpecRevision returns the spec's revision in the namespace in ctx: a counter
	// the store advances on every write that can change what the spec mints. It
	// keys the credential cache, so such a write takes effect on the next request.
	// It is read on every request, so it must be cheap and take no store lock.
	SpecRevision(ctx context.Context, name string) uint64
}

// ExpirationRegistrar defines the interface for registering credentials with an expiration manager.
// This abstraction allows the credential package to register credentials for expiration
// without creating a circular dependency on the core package.
type ExpirationRegistrar interface {
	// RegisterCredential registers a credential for timer-based expiration.
	// Called only when a new credential is issued (not on cache hits).
	// Parameters:
	//   - ctx: Context with namespace information
	//   - credentialID: Unique identifier for this credential instance (UUID)
	//   - cacheKey: Cache key for cache lookup/deletion ({namespace}:{tokenID})
	//   - ttl: Time-to-live for the credential
	//   - leaseID: Lease ID for revocation at source (separate from credentialID)
	//   - sourceName, sourceType, specName: Metadata for revocation
	//   - revocable: Whether the credential can be revoked at source
	RegisterCredential(ctx context.Context, credentialID, cacheKey string, ttl time.Duration, leaseID, sourceName, sourceType, specName string, revocable bool) error
}

// chainedSecret is the cached payload of a referenced secret-spec: the minted
// credential's Data plus its Type. Type is retained because resolveSecretField uses it
// for the PrimaryFieldProvider fallback, so a cache hit resolves the secret_field
// identically to a fresh fetch. It never contains a lease (a referenced spec that
// returns one is refused) and is held in memory only, never persisted. When the
// referenced credential has a lifetime of its own, the entry is bounded by it.
type chainedSecret struct {
	Data map[string]string
	Type string
	// IssuedAt is when the referenced credential was issued, which is when it was
	// fetched. ExpiresAt bounds when it is valid, zero when it reported no lifetime.
	// They travel with a cached entry so a hit knows how much lifetime is left, not
	// how much there was when it was fetched, and how old the entry is: consumers of
	// one secret share an entry but may each set a different secret_cache_ttl.
	IssuedAt  time.Time
	ExpiresAt time.Time
	// AssertionIDs are the ids of the JWTs signed to fetch it. A consumer notes
	// them on its own scope, whether it fetched the secret or the cache served it.
	AssertionIDs []string
}

// live reports whether the secret is still valid, with the same margin before its
// end as a credential (ExpiresWithin). The cache entry's own TTL runs from when it
// was stored, a moment after ExpiresAt was computed, so an entry can briefly outlive
// the secret; a hit on it is treated as a miss and fetched fresh rather than handed
// to a consumer that would be refused for minting from an expired secret.
func (cs chainedSecret) live() bool {
	return cs.ExpiresAt.IsZero() || !ExpiresWithin(cs.IssuedAt, cs.ExpiresAt.Sub(cs.IssuedAt))
}

// fresh reports whether a cached secret may be served to a consumer whose
// secret_cache_ttl is ttl: still live, and fetched no longer than ttl ago. The entry
// itself lives for the TTL of whichever consumer fetched it, so a consumer with a
// longer ttl than that one refetches sooner than it asked; that is accepted.
func (cs chainedSecret) fresh(ttl time.Duration) bool {
	return cs.live() && time.Since(cs.IssuedAt) < ttl
}

// newChainedSecret captures a fetched referenced credential for the consumer.
func newChainedSecret(credB *Credential) chainedSecret {
	issued := credB.IssuedAt
	if issued.IsZero() {
		issued = time.Now()
	}
	cs := chainedSecret{Data: credB.Data, Type: credB.Type, IssuedAt: issued, AssertionIDs: credB.AssertionIDs}
	if credB.LeaseTTL > 0 {
		cs.ExpiresAt = issued.Add(credB.LeaseTTL)
	}
	return cs
}

// defaultCacheMaxBytes is the memory budget of the credential cache: about
// 40,000 cloud credentials with session tokens (~1.7 KB each), or 90,000
// static API keys (~700 B each).
const defaultCacheMaxBytes = 64 << 20

// secretCacheMaxEntries is how many chained secrets the secret cache holds.
const secretCacheMaxEntries = 10_000

// credentialStructBytes is the size of a Credential itself, before the strings
// and maps it points to.
var credentialStructBytes = int64(reflect.TypeFor[Credential]().Size())

// actingUserBytes is the size of an ActingUser itself.
var actingUserBytes = int64(reflect.TypeFor[ActingUser]().Size())

// stringHeaderBytes is the size of a string itself, before its bytes: what each
// element of a slice of strings holds.
var stringHeaderBytes = int64(reflect.TypeFor[string]().Size())

// credentialCost is the credential cache cost of cred: its approximate size in
// memory, the struct, its strings, its data and metadata maps, the user it
// acts for and the ids of the JWTs signed for it, so the cache's budget is
// bytes it really holds. It runs once per mint, before the credential is
// shared, and allocates nothing.
func credentialCost(cred *Credential) int64 {
	cost := credentialStructBytes + int64(len(cred.CredentialID)+len(cred.Type)+len(cred.Category)+
		len(cred.LeaseID)+len(cred.TokenID)+len(cred.SourceName)+len(cred.SourceType)+len(cred.SpecName)) +
		cachesize.StringMapBytes(cred.Data) + cachesize.StringMapBytes(cred.Metadata)
	if u := cred.ActingFor; u != nil {
		cost += actingUserBytes + int64(len(u.Claim)+len(u.Value)+len(u.MountAccessor))
	}
	if len(cred.AssertionIDs) > 0 {
		cost += int64(len(cred.AssertionIDs)) * stringHeaderBytes
		for _, id := range cred.AssertionIDs {
			cost += int64(len(id))
		}
	}
	return cost
}

// ManagerOption tunes a Manager when it is created.
type ManagerOption func(*managerOptions)

type managerOptions struct {
	cacheMaxBytes    int64
	cacheNumCounters int64
}

// WithCacheMaxBytes sets the memory budget of the credential cache, in bytes
// (default defaultCacheMaxBytes); 0 keeps the default. A credential evicted
// from a full cache is minted again on its next use, and the evicted one's
// lease stays live at its source until it expires.
func WithCacheMaxBytes(n int64) ManagerOption {
	return func(o *managerOptions) {
		if n > 0 {
			o.cacheMaxBytes = n
		}
	}
}

// WithCacheNumCounters overrides the number of keys the credential cache tracks
// to decide what to evict once full, derived by default from the most
// credentials its budget holds. The counters are allocated up front, a few
// bytes per key, whatever the cache holds.
func WithCacheNumCounters(n int64) ManagerOption {
	return func(o *managerOptions) { o.cacheNumCounters = n }
}

// NewManager creates a new global credential manager
func NewManager(
	typeRegistry *TypeRegistry,
	driverRegistry *DriverRegistry,
	configStore ConfigStoreAccessor,
	logger *logger.GatedLogger,
	opts ...ManagerOption,
) (*Manager, error) {
	o := managerOptions{cacheMaxBytes: defaultCacheMaxBytes}
	for _, opt := range opts {
		opt(&o)
	}

	// Create focused components for better testability
	specResolver := NewSpecResolver(configStore, logger.WithSubsystem("spec-resolver"))
	driverCoordinator := NewDriverCoordinator(driverRegistry, configStore, logger.WithSubsystem("driver-coordinator"))
	mintingService := NewMintingService(logger.WithSubsystem("minting-service"))
	credentialParser := NewCredentialParser(typeRegistry, logger.WithSubsystem("credential-parser"))

	m := &Manager{
		log:               logger,
		specResolver:      specResolver,
		driverCoordinator: driverCoordinator,
		mintingService:    mintingService,
		credentialParser:  credentialParser,
		configStore:       configStore,
		typeRegistry:      typeRegistry,
		issuanceTimeout:   DefaultIssuanceTimeout,
	}
	m.stopCtx, m.stopCancel = context.WithCancel(context.Background())
	m.buildFlights()

	// The credential cache is bounded in bytes, each credential charged its
	// size (credentialCost).
	cacheConfig := cachesize.Bytes[string, *Credential](o.cacheMaxBytes, credentialStructBytes)
	if o.cacheNumCounters > 0 {
		cacheConfig.NumCounters = o.cacheNumCounters
	}
	cache, err := ristretto.NewCache(cacheConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create cache: %w", err)
	}

	m.cache = cache

	// Separate cache for credential-chaining secret material (opt-in via
	// ConfigSecretCacheTTL). Entries are (namespace, secret_spec, agent identity [,
	// user]) tuples — far fewer than issued credentials — each charged 1, so the
	// cache holds secretCacheMaxEntries of them.
	secretCache, err := ristretto.NewCache(cachesize.Entries[string, chainedSecret](secretCacheMaxEntries))
	if err != nil {
		return nil, fmt.Errorf("failed to create secret cache: %w", err)
	}
	m.secretCache = secretCache

	return m, nil
}

// IssueCredential issues a credential for the given spec on behalf of a caller.
// Credentials are cached in memory but not persisted to storage.
// On cache miss, a new credential is issued from the source.
//
// Parameters:
//   - ctx: Context with namespace information
//   - caller: The requesting principal — its TokenID binds and caches the
//     credential, its TokenTTL bounds the cache duration, and its ResolveInputs is
//     used by credential chaining to mint a referenced secret-spec as this caller.
//   - specName: The name of the credential spec to use
//   - inputs: Optional caller-derived token-exchange inputs. When non-nil they
//     are folded into the cache key so distinct exchange inputs cannot share a
//     cached credential. When inputs.ResolveSubjectToken and/or
//     inputs.ResolveActorToken is set, that token is materialized only on a cache
//     miss (inside the coalesced mint), so a cache hit incurs no mint cost; the two
//     resolve independently (an eager user_identity subject can pair with a lazy actor).
//
// Returns the issued credential or an error
func (m *Manager) IssueCredential(ctx context.Context, caller Caller, specName string, inputs *ExchangeInputs) (*Credential, error) {
	// Apply issuance timeout to prevent slow drivers from blocking indefinitely
	ctx, cancel := context.WithTimeout(ctx, m.issuanceTimeout)
	defer cancel()

	// Extract namespace from context
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get namespace from context: %w", err)
	}

	// Build namespace-aware cache key: {namespace-uuid}:{tokenID}:{specName}:r{revision}
	// Including specName allows access backends to mint different specs for the same
	// token. The spec's revision makes an edit to the spec, or to its source, miss
	// every credential minted under the old config; those entries age out on their
	// own TTL.
	cacheKey := fmt.Sprintf("%s:%s:%s:r%d", ns.ID, caller.TokenID, specName, m.configStore.SpecRevision(ctx, specName))

	// When the request carries token-exchange inputs, fold their fingerprint into
	// the key so two callers sharing one session token (e.g. an opaque service
	// token) each supplying a different subject token get distinct cached
	// credentials instead of leaking one caller's credential to the other. The
	// non-exchange path (inputs == nil) keeps the key byte-identical.
	if inputs != nil {
		cacheKey += ":x:" + inputs.Fingerprint()
	}

	// Scope the entry to the secondary (user) principal when present, mirroring the
	// outer key's use of the AGENT's token id (caller.TokenID): both principals are
	// keyed by token id, not identity, so the entry is bound to the token lifecycle
	// — revoking or re-logging-in the user yields a new token id and thus a fresh
	// mint. This dimension is independent of the exchange fingerprint, so it applies
	// whether or not the consumer requested exchange: a plain chained consumer (no
	// ":x:" fragment) and a chained token-exchange consumer (which does carry ":x:")
	// both get per-user isolation. Byte-identical when caller.User == nil.
	if caller.User != nil {
		cacheKey += ":u:" + caller.User.TokenID
	}

	// Scope the entry to the caller's entity. The token id hashes the native
	// credential, so it survives that identity moving to another entity, while
	// what the mint may read ({{agent.entity_id}}, the entity's subject) does not.
	// Byte-identical for a caller no entity claims.
	if caller.EntityID != "" {
		cacheKey += ":e:" + caller.EntityID
	}

	// Check cache first. A cached credential that has outlived its lease is
	// treated as a miss and re-minted: the cache carries no read-time expiry of
	// its own, and non-revocable credentials (e.g. exchanged bearer tokens) are
	// not tracked by the expiration manager, so IsExpired is the guard that keeps
	// a stale token from being served past its lifetime.
	// So is one that acts for another user than the caller's.
	if cred, found := m.cache.Get(cacheKey); found && !cred.IsExpired() && cred.servesUser(caller.User) {
		return cred, nil
	}

	// One mint per cacheKey: every caller coalesced onto the key shares its outcome.
	// issueFlight runs it detached from the request that started it, bounded by the
	// issuance timeout and ended when the manager stops, so the first caller giving
	// up does not fail the others; each caller waits on its own ctx.
	cred, err := m.issueFlight.Do(ctx, cacheKey, func(ctx context.Context) (*Credential, error) {
		// Double-check cache in case another goroutine just added it
		if cred, found := m.cache.Get(cacheKey); found && !cred.IsExpired() && cred.servesUser(caller.User) {
			return cred, nil
		}

		// Every JWT this mint signs is recorded as signed for the request that
		// started it, including once that request has stopped waiting, and noted
		// on this mint's scope, so that the credential names them.
		ctx = WithAssertionOrigin(ctx, caller.Origin)
		ctx, scope := WithAssertionScope(ctx, specName)

		// Materialize a lazily-resolved subject token (e.g. a Warden-minted
		// identity assertion) only now — after both cache checks have confirmed a
		// real miss — so cache hits never pay for the mint. Concurrent requests for
		// this cacheKey are coalesced, so a burst of N simultaneous misses runs this
		// once and the other N-1 share the resulting credential. inputs belongs to
		// the request that started the mint, and nothing reads its SubjectToken or
		// ActorToken but this function and the mint it runs, so writing them here is
		// race-free even after that request has stopped waiting.
		if inputs != nil && inputs.ResolveSubjectToken != nil && inputs.SubjectToken == "" {
			tok, rerr := inputs.ResolveSubjectToken(ctx)
			if rerr != nil {
				return nil, fmt.Errorf("failed to resolve subject token: %w", rerr)
			}
			inputs.SubjectToken = tok
		}

		// Materialize a lazily-resolved actor token the same way and for the same
		// reason as the subject above. It is a separate block because the two slots
		// are independent: a spec can pair an eager user_identity subject with a lazy
		// warden_identity actor, so the actor may need minting even when the subject
		// did not. The Fingerprint keyed this entry via ActorCacheIdentity, so the
		// (not-yet-minted) actor bytes never entered the cache key.
		if inputs != nil && inputs.ResolveActorToken != nil && inputs.ActorToken == "" {
			tok, rerr := inputs.ResolveActorToken(ctx)
			if rerr != nil {
				return nil, fmt.Errorf("failed to resolve actor token: %w", rerr)
			}
			inputs.ActorToken = tok
		}

		// Issue a new credential
		cred, err := m.issueCredential(ctx, caller, specName, inputs)
		if err != nil {
			return nil, err
		}

		// Generate unique credential ID (UUID) for this credential instance
		cred.CredentialID = uuid.New().String()

		// Bind credential to token and spec
		cred.TokenID = caller.TokenID
		cred.SpecName = specName

		// Published with the credential: the starter, the requests that joined
		// this mint and every cache hit after it read the same ids.
		cred.AssertionIDs = scope.IDs()

		// sessionTTL bounds the cached credential's lifetime by the requesting
		// principals' token lifetimes: the agent (caller.TokenTTL) always caps it,
		// and for per-user chaining the user (caller.User.TokenTTL) caps it too, so a
		// cached credential is never served past EITHER principal's expiry. (A
		// principal revoked mid-session drives no new mint regardless — the request
		// presenting it fails auth before the cache is consulted.) Zero means "no
		// session bound" (internal/non-request callers).
		sessionTTL := caller.TokenTTL
		if caller.User != nil && caller.User.TokenTTL > 0 && (sessionTTL <= 0 || caller.User.TokenTTL < sessionTTL) {
			sessionTTL = caller.User.TokenTTL
		}

		// The credential is served for the shortest of its lease, the session and the
		// spec's max_ttl (MaxServe), and ends at whichever comes first; the IsExpired
		// guard on the read path is the correctness backstop for the lease. A static
		// credential has no lease, but is still bound to the session, so it
		// self-evicts at session end, and to max_ttl, so a rotated upstream secret is
		// re-read at most that much later. Zero is left only when none applies
		// (internal/non-request callers with no max_ttl).
		ttl := smallestPositive(cred.LeaseTTL, sessionTTL, cred.MaxServe)

		// A revocable credential is registered before it is cached, for the same span:
		// its lease is revoked when the entry stops being served, not when the session
		// ends, and one the expiration manager does not hold is never served. This
		// runs inside the coalesced mint, so only a NEW credential is registered.
		if err := m.registerExpiration(ctx, cred, cacheKey, ttl); err != nil {
			m.revokeOrphan(ctx, cred)
			return nil, err
		}

		if ttl > 0 {
			m.cache.SetWithTTL(cacheKey, cred, credentialCost(cred), ttl)
		} else {
			m.cache.Set(cacheKey, cred, credentialCost(cred))
		}

		// Wait for value to be processed (Ristretto is async)
		m.cache.Wait()

		return cred, nil
	})
	if err == nil && !cred.servesUser(caller.User) {
		// The mint this caller joined was started for the same user token when its
		// claims named someone else.
		return nil, fmt.Errorf("spec %q: %w", specName, ErrUserClaimsChanged)
	}
	return cred, err
}

// issueCredential performs the actual credential issuance from the source. It runs
// on a real cache miss (or, for a chained secret-spec, on the non-caching path so
// the fetched secret is never cached).
func (m *Manager) issueCredential(ctx context.Context, caller Caller, specName string, inputs *ExchangeInputs) (*Credential, error) {
	// Step 1: Resolve the spec and the source it binds to, once. Everything below
	// reads that one pair rather than asking the store again per helper.
	bound, err := m.resolveBound(ctx, specName)
	if err != nil {
		return nil, err
	}
	return m.issueBound(ctx, caller, bound, inputs)
}

// issueBound is issueCredential for a spec and source already resolved, so a caller
// that read them to decide something — the chained-secret cache key — mints from the
// very pair it decided on.
func (m *Manager) issueBound(ctx context.Context, caller Caller, bound boundSpec, inputs *ExchangeInputs) (*Credential, error) {
	spec := bound.spec
	specName := spec.Name

	// Credential chaining: when the spec (or its source) references another cred
	// spec as its secret source, mint that referenced spec as the same caller and
	// mint this credential from the fetched material. Spec-level reference wins.
	secretRef, err := bound.secretSpecRef()
	if err != nil {
		return nil, err
	}
	if secretRef != "" {
		// When the chained consumer is ITSELF an exchange spec (it requested exchange, so
		// inputs != nil), it needs both its own subject/actor inputs AND a fetched
		// client-auth secret — route to the exchange-aware chaining path. Otherwise the
		// plain chaining path (mint directly from the fetched material) applies.
		if inputs != nil {
			return m.issueChainedExchange(ctx, caller, bound, secretRef, inputs)
		}
		return m.issueChained(ctx, caller, bound, secretRef)
	}

	// Step 2: Get or create source driver using DriverCoordinator
	driver, err := m.driverCoordinator.GetOrCreateDriver(ctx, spec.Source)
	if err != nil {
		return nil, err
	}

	// A spec with a sealed refresh token (OAuth2 authorization_code) mints by
	// exchanging that single-use token: serialize per spec, persist a rotated
	// token, and retry once if the provider rejects it. Other specs use the
	// simple mint path unchanged.
	if needsRefreshTokenWriteBack(spec) {
		return m.issueWithWriteBack(ctx, caller, specName, driver, inputs)
	}

	return m.mintAndParse(ctx, caller, spec, driver, MintWith{Exchange: inputs}, nil)
}

// mintAndParse mints a credential and parses it, with orphaned-lease cleanup on
// failure. Every mint for a request ends here. beforeParse, when set, sees the raw
// data first, and may take keys out of it.
func (m *Manager) mintAndParse(ctx context.Context, caller Caller, spec *CredSpec, driver SourceDriver, with MintWith, beforeParse func(rawData map[string]interface{})) (*Credential, error) {
	var cred *Credential
	actingFor, err := m.mintingService.MintWithCleanup(ctx, driver, spec, caller.User, with, func(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) error {
		if beforeParse != nil {
			beforeParse(rawData)
		}
		var parseErr error
		cred, parseErr = m.credentialParser.ParseAndValidate(ctx, spec, rawData, metadata, leaseTTL, leaseID, driver)
		return parseErr
	})
	if err != nil {
		return nil, err
	}
	cred.ActingFor = actingFor
	return cred, nil
}

// boundSpec is a spec together with the source it binds to, resolved once at the top
// of an issuance and threaded down.
//
// Resolving per helper was not merely redundant work. The config store's cache has
// no TTL, discards the return of its Set, and may reject or evict an entry at any
// time, so two reads of one source name within a single request could hand back two
// different objects with no rotation running at all. Everything downstream now reads
// one pair.
//
// sourceErr is carried rather than returned at resolve time. A spec that names its
// own secret_spec never needed its source, so failing the issuance early would break
// specs that work today.
type boundSpec struct {
	spec      *CredSpec
	source    *CredSource
	sourceErr error
}

// resolveBound reads the spec and its source once.
func (m *Manager) resolveBound(ctx context.Context, specName string) (boundSpec, error) {
	spec, err := m.specResolver.ResolveSpec(ctx, specName)
	if err != nil {
		return boundSpec{}, err
	}
	source, srcErr := m.configStore.GetSource(ctx, spec.Source)
	return boundSpec{spec: spec, source: source, sourceErr: srcErr}, nil
}

// secretSpecRef returns the referenced secret-spec name for credential chaining:
// spec-level (ConfigSecretSpec on the spec) wins over source-level (on the source).
// Returns "" when the spec is not chained. A source-read failure is reported rather
// than swallowed, so a transient error can't silently route a chained spec down the
// direct (non-chained) mint path.
func (b boundSpec) secretSpecRef() (string, error) {
	if ref := b.spec.Config.Get(ConfigSecretSpec); ref != "" {
		return ref, nil
	}
	if b.sourceErr != nil {
		return "", fmt.Errorf("failed to resolve source %q for credential chaining: %w", b.spec.Source, b.sourceErr)
	}
	return b.source.Config.Get(ConfigSecretSpec), nil
}

// issueChained mints a consuming credential whose secret comes from a referenced
// cred spec. It mints the referenced spec AS the caller (fresh assertion), extracts
// the secret material, and hands it to the consuming driver. By default the fetched
// secret is not cached (re-minted on every consuming-credential miss); a consumer may
// opt into source-scoped caching via secret_cache_ttl (see resolveChainedSecretData).
func (m *Manager) issueChained(ctx context.Context, caller Caller, bound boundSpec, secretRef string) (*Credential, error) {
	spec := bound.spec
	ctx, inputsB, err := m.chainPreamble(ctx, caller, spec, secretRef)
	if err != nil {
		return nil, err
	}

	return m.resolveAndMintChained(ctx, caller, bound, secretRef, inputsB,
		func(ctx context.Context, spec *CredSpec, material SecretMaterial) (*Credential, error) {
			driver, err := m.driverCoordinator.GetOrCreateDriver(ctx, spec.Source)
			if err != nil {
				return nil, err
			}
			return m.mintAndParse(ctx, caller, spec, driver, MintWith{Secret: &material}, nil)
		})
}

// issueChainedExchange mints a consuming credential that is ITSELF a token-exchange spec
// AND sources its client-auth secret via chaining. It resolves the referenced secret
// (cached per secret_cache_ttl) and performs the exchange using the consuming spec's own
// exchange inputs plus the fetched material. Reuses resolveAndMintChained, so caching,
// per-agent/per-user isolation, and evict-and-retry are inherited from the generic path.
func (m *Manager) issueChainedExchange(ctx context.Context, caller Caller, bound boundSpec, secretRef string, inputs *ExchangeInputs) (*Credential, error) {
	spec := bound.spec
	ctx, inputsB, err := m.chainPreamble(ctx, caller, spec, secretRef)
	if err != nil {
		return nil, err
	}

	return m.resolveAndMintChained(ctx, caller, bound, secretRef, inputsB,
		func(ctx context.Context, spec *CredSpec, material SecretMaterial) (*Credential, error) {
			driver, err := m.driverCoordinator.GetOrCreateDriver(ctx, spec.Source)
			if err != nil {
				return nil, err
			}
			return m.mintAndParse(ctx, caller, spec, driver, MintWith{Exchange: inputs, Secret: &material}, nil)
		})
}

// chainPreamble enforces the one-hop depth guard and builds the referenced secret-spec's
// exchange inputs as the caller. It returns a context carrying the incremented chain
// depth (used by the recursive referenced mint), shared by both the plain and
// exchange-aware chaining paths.
func (m *Manager) chainPreamble(ctx context.Context, caller Caller, spec *CredSpec, secretRef string) (context.Context, *ExchangeInputs, error) {
	// Bound the chain to a single hop (a referenced secret-spec may not itself chain).
	// This also breaks any config-drift reference cycle rather than recursing unboundedly.
	depth := chainDepth(ctx)
	if depth+1 > MaxSecretChainDepth {
		return nil, nil, fmt.Errorf("credential chaining for spec %q exceeds max depth %d (referenced secret_spec %q)", spec.Name, MaxSecretChainDepth, secretRef)
	}
	ctx = withChainDepth(ctx, depth+1)

	// Build exchange inputs for the referenced secret-spec, as the caller.
	if caller.ResolveInputs == nil {
		return nil, nil, fmt.Errorf("credential chaining for spec %q requires a request caller context", spec.Name)
	}
	inputsB, err := caller.ResolveInputs(ctx, secretRef)
	if err != nil {
		return nil, nil, fmt.Errorf("secret_spec %q: %w", secretRef, err)
	}
	// A referenced spec is minted as the caller (the store refuses one that is not,
	// and refuses an edit that would stop it being so), so no inputs means config
	// drift. Minted without them, the secret would be fetched and cached with no
	// caller identity at all — one entry for every agent in the namespace.
	if inputsB == nil {
		return nil, nil, fmt.Errorf("secret_spec %q is not minted as the caller (no subject_token_source); refusing to chain from it", secretRef)
	}
	return ctx, inputsB, nil
}

// resolveAndMintChained resolves the referenced secret material (through the opt-in
// source-scoped cache) and mints the consuming credential via mintFn. When the material
// came from the cache and the downstream rejects it, the cached value may be stale
// (rotated at the source): it evicts the entry and retries once with a fresh fetch. It
// does not retry a freshly fetched secret — that would just re-fetch identical data.
//
// ErrRefreshTokenRejected is kept in the retry set defensively: no chained minter
// returns it today (the oauth2 driver's chained path mints from a client credential, not
// a refresh token), but a driver chaining a refresh grant would want the same eviction.
//
// It is shared by issueChained and (with an exchange-aware mintFn) the token_exchange
// chaining path, so caching and rejection-retry cover every ChainedSecretMinter driver.
func (m *Manager) resolveAndMintChained(
	ctx context.Context,
	caller Caller,
	bound boundSpec,
	secretRef string,
	inputsB *ExchangeInputs,
	mintFn func(ctx context.Context, spec *CredSpec, material SecretMaterial) (*Credential, error),
) (*Credential, error) {
	spec := bound.spec
	// The JWTs the secret was fetched with and those the consumer's mint signs
	// are the credential's, unless the attempt is retried: the retry rewinds to
	// here, and what the rejected attempt used obtained nothing.
	scope := AssertionScopeFrom(ctx)
	mark := scope.Mark()
	cs, fromCache, key, err := m.resolveChainedSecretData(ctx, caller, bound, secretRef, inputsB)
	if err != nil {
		return nil, err
	}
	NoteAssertions(ctx, cs.AssertionIDs...)
	material := m.buildSecretMaterial(bound, cs.Data, cs.Type)

	cred, err := mintFn(ctx, spec, material)
	if err != nil && fromCache && (errors.Is(err, ErrChainedSecretRejected) || errors.Is(err, ErrRefreshTokenRejected) || errors.Is(err, ErrChainedSecretIncomplete)) {
		// A cached secret was rejected downstream, or turned out to be missing
		// something the driver needs — evict it and retry once with a fresh fetch, in
		// case it was rotated or completed at the source after we cached it.
		m.invalidateChainedSecret(key)
		scope.Rewind(mark)
		var rerr error
		cs, _, _, rerr = m.resolveChainedSecretData(ctx, caller, bound, secretRef, inputsB)
		if rerr != nil {
			return nil, rerr
		}
		NoteAssertions(ctx, cs.AssertionIDs...)
		cred, err = mintFn(ctx, spec, m.buildSecretMaterial(bound, cs.Data, cs.Type))
	}
	if err != nil {
		return nil, err
	}
	// A signing capability is spent the moment the consumer is minted: what it signed
	// was a client assertion, and the token the authorization server issued for it
	// lives by its own expiry, not the capability's. Bounding the consumer by the
	// capability would only make every caller re-sign and re-exchange each time a
	// short-lived capability lapsed. The cache entry above is still bounded by it, so
	// a lapsed capability is never handed to a driver.
	if isSigningCapability(cs.Data) {
		return cred, nil
	}
	if err := capToSecretLifetime(cred, cs.ExpiresAt, secretRef); err != nil {
		return nil, err
	}
	return cred, nil
}

// isSigningCapability reports whether fetched material is a signing capability rather
// than a secret: permission to sign with a key, which a consumer spends while it is
// being minted and never again.
func isSigningCapability(data map[string]string) bool {
	return data[remotesign.CapabilityBackendKey] != ""
}

// capToSecretLifetime bounds a consuming credential by the lifetime of the secret it
// was minted from. The consumer's own cache entry is bounded by its lifetime and the
// session, and neither knows about the referenced secret: a secret that expires
// mid-session would otherwise keep being vended, inside the consumer, until the
// session ends. Capping LeaseTTL bounds that entry and makes IsExpired refuse it.
func capToSecretLifetime(cred *Credential, expiresAt time.Time, secretRef string) error {
	if cred == nil || expiresAt.IsZero() {
		return nil
	}
	issued := cred.IssuedAt
	if issued.IsZero() {
		issued = time.Now()
		cred.IssuedAt = issued
	}
	remaining := expiresAt.Sub(issued)
	if remaining <= 0 {
		return fmt.Errorf("secret_spec %q: the referenced secret expired before the consuming credential was issued", secretRef)
	}
	if cred.LeaseTTL == 0 || cred.LeaseTTL > remaining {
		cred.LeaseTTL = remaining
	}
	return nil
}

// buildSecretMaterial resolves the secret_field for the consuming spec and wraps the
// fetched data as SecretMaterial. The field is resolved per-consumer (not cached),
// using a synthetic Credential so resolveSecretField's type-based fallback still works.
func (m *Manager) buildSecretMaterial(bound boundSpec, data map[string]string, typ string) SecretMaterial {
	field := m.resolveSecretField(bound, &Credential{Data: data, Type: typ})
	return SecretMaterial{Data: data, Field: field}
}

// fetchChainedSecret mints the referenced secret-spec AS the caller and returns its
// credential. The caller owns the one-hop depth guard and building inputsB (via
// caller.ResolveInputs), and resolves boundB, the referenced spec and its source;
// this function materializes any lazily-minted subject/actor tokens, mints via the
// non-caching internal path (so the fetched secret is never cached), and enforces
// that the referenced credential holds no lease.
func (m *Manager) fetchChainedSecret(ctx context.Context, caller Caller, secretRef string, boundB boundSpec, inputsB *ExchangeInputs) (*Credential, error) {
	// The JWTs signed to fetch the secret are noted on a scope of its own: the
	// fetch may run in a flight that other consumers join, and its ids travel
	// with the secret to each of them.
	ctx, scope := WithAssertionScope(ctx, secretRef)

	// Materialize any lazily-minted subject/actor tokens here: the referenced spec is
	// minted via the non-caching internal path, which — unlike the caching wrapper —
	// does not run ResolveSubjectToken/ResolveActorToken, so a warden_identity subject
	// or actor would otherwise be forwarded empty (the driver would fail closed on the
	// subject; a delegation actor would be silently dropped). inputsB is never nil:
	// chainPreamble refuses that.
	if inputsB.ResolveSubjectToken != nil && inputsB.SubjectToken == "" {
		tok, rerr := inputsB.ResolveSubjectToken(ctx)
		if rerr != nil {
			return nil, fmt.Errorf("secret_spec %q: failed to resolve subject token: %w", secretRef, rerr)
		}
		inputsB.SubjectToken = tok
	}
	if inputsB.ResolveActorToken != nil && inputsB.ActorToken == "" {
		tok, rerr := inputsB.ResolveActorToken(ctx)
		if rerr != nil {
			return nil, fmt.Errorf("secret_spec %q: failed to resolve actor token: %w", secretRef, rerr)
		}
		inputsB.ActorToken = tok
	}

	// Mint the secret AS the caller via the non-caching path — never cached; it
	// lives only for this mint and is discarded after material extraction by the caller.
	credB, err := m.issueBound(ctx, caller, boundB, inputsB)
	if err != nil {
		return nil, fmt.Errorf("secret_spec %q: %w", secretRef, err)
	}

	// A referenced secret-spec must hold no lease: this path skips expiration
	// registration, so a leased credential would orphan its lease. A lifetime WITHOUT a
	// lease id orphans nothing — nothing downstream has to be told to release it, the
	// material simply stops being valid — so it is allowed through, and the caller
	// bounds any cache entry to it. The create-time guard forbids a lease; fail closed
	// (best-effort revoke) if config drift produced one anyway.
	if credB.LeaseID != "" {
		m.revokeOrphan(ctx, credB)
		return nil, fmt.Errorf("secret_spec %q must reference a leaseless credential, but it returned a lease", secretRef)
	}

	credB.AssertionIDs = scope.IDs()
	return credB, nil
}

// resolveChainedSecretData returns the referenced secret-spec's material (Data + Type),
// using the source-scoped secret cache when the consumer opts in via secret_cache_ttl.
// fromCache is true only when the value came from a pre-existing cache entry (so the
// caller retries on a downstream rejection only when a stale cached value could be the
// cause). key is the cache key (empty when caching is disabled), for invalidation on
// retry. A ttl <= 0, or a context without a namespace, disables caching and fetches
// directly — the behaviour-preserving default. An entry never outlives the referenced
// credential: a lifetime reported by the fetch caps the configured ttl.
func (m *Manager) resolveChainedSecretData(ctx context.Context, caller Caller, bound boundSpec, secretRef string, inputsB *ExchangeInputs) (cs chainedSecret, fromCache bool, key string, err error) {
	ttl := bound.secretCacheTTL()
	if ttl <= 0 {
		return m.fetchUncached(ctx, caller, secretRef, inputsB)
	}

	ns, nerr := namespace.FromContext(ctx)
	if nerr != nil {
		// No namespace to scope the cache key (internal/non-request path): fall back to
		// a direct, uncached fetch rather than risk a cross-namespace key collision.
		return m.fetchUncached(ctx, caller, secretRef, inputsB)
	}

	// The referenced spec's own config decides which secret is fetched and from where,
	// so it has to key the entry that answers for it — resolve it before keying. Both
	// reads are served from the config store's cache, which this request has already
	// populated (resolveExchangeInputs read the same spec to build inputsB). If either
	// cannot be resolved, decline to cache rather than key on an identity we could not
	// establish; the fetch below reports the real error.
	specB, serr := m.specResolver.ResolveSpec(ctx, secretRef)
	if serr != nil {
		return m.fetchUncached(ctx, caller, secretRef, inputsB)
	}
	srcB, serr := m.configStore.GetSource(ctx, specB.Source)
	if serr != nil {
		return m.fetchUncached(ctx, caller, secretRef, inputsB)
	}

	key = chainedSecretCacheKey(ns.ID, secretRef, chainedSpecFingerprint(specB, srcB), caller, inputsB)
	if key == "" {
		// Caching refused for safety (user-scoped fetch without a user principal): fetch
		// directly, uncached.
		return m.fetchUncached(ctx, caller, secretRef, inputsB)
	}

	missedAt := time.Now()
	if hit, ok := m.secretCache.Get(key); ok && hit.fresh(ttl) {
		hit.Data = copyStringMap(hit.Data)
		return hit, true, key, nil
	}

	// Miss: coalesce concurrent fetches for this key. A followed (non-leader) request
	// receives the leader's freshly fetched value, so fromCache stays false for the
	// whole group — the value is fresh this round, not a pre-existing cached entry.
	//
	// The key spans an agent's sessions, so the caller that starts the fetch and
	// those that join it can be different requests with different deadlines;
	// secretFlight runs it detached from all of them. Called from inside a mint,
	// the fetch can outlive that mint by up to the issuance timeout, and still
	// populates the cache for the next one.
	boundB := boundSpec{spec: specB, source: srcB}
	fetched, ferr := m.secretFlight.Do(ctx, key, func(ctx context.Context) (chainedSecret, error) {
		startedAt := time.Now()
		// Another fetch may have stored the secret since this caller missed. Only an
		// entry fetched after that moment is taken: it is fresh for every consumer that
		// joins this flight, whatever its secret_cache_ttl, where an older one passed
		// over at the miss would be handed to them all.
		if cs, ok := m.secretCache.Get(key); ok && cs.live() && !cs.IssuedAt.Before(missedAt) {
			return cs, nil
		}
		credB, e := m.fetchChainedSecret(ctx, caller, secretRef, boundB, inputsB)
		if e != nil {
			return chainedSecret{}, e
		}
		cs := newChainedSecret(credB)
		// A referenced credential carrying its own lifetime bounds the entry. Holding it
		// for the full secret_cache_ttl would keep vending material that already stopped
		// being valid, and the consumer would not discover that until the downstream
		// refused it — one failed mint per entry, for the rest of the window.
		entryTTL := ttl
		if credB.LeaseTTL > 0 && credB.LeaseTTL < entryTTL {
			entryTTL = credB.LeaseTTL
		}
		m.storeChainedSecret(key, startedAt, cs, entryTTL)
		return cs, nil
	})
	if ferr != nil {
		return chainedSecret{}, false, key, ferr
	}
	fetched.Data = copyStringMap(fetched.Data)
	return fetched, false, key, nil
}

// fetchUncached performs the referenced fetch without consulting or populating the
// cache, for every path that declines to cache. It reports fromCache=false and an empty
// key, so the caller neither retries on a rejection nor tries to invalidate.
func (m *Manager) fetchUncached(ctx context.Context, caller Caller, secretRef string, inputsB *ExchangeInputs) (chainedSecret, bool, string, error) {
	boundB, err := m.resolveBound(ctx, secretRef)
	if err != nil {
		return chainedSecret{}, false, "", fmt.Errorf("secret_spec %q: %w", secretRef, err)
	}
	credB, err := m.fetchChainedSecret(ctx, caller, secretRef, boundB, inputsB)
	if err != nil {
		return chainedSecret{}, false, "", err
	}
	return newChainedSecret(credB), false, "", nil
}

// secretCacheTTL resolves ConfigSecretCacheTTL spec-then-source. Returns 0 (no
// caching) when unset. A spec-level value is authoritative by PRESENCE, so an
// explicit spec-level "0" opts out of a source-level TTL (e.g. a rotation-sensitive
// consumer under a source that caches).
//
// The source-level value does NOT apply when the spec overrode a reference the
// source had of its own: see sourceModifiersApply. A caching policy is chosen for
// one secret's rotation profile, so inheriting it across a different reference
// caches one payload under a policy picked for another, silently opting the spec
// into caching it never asked for.
func (b boundSpec) secretCacheTTL() time.Duration {
	if _, ok := b.spec.Config.Lookup(ConfigSecretCacheTTL); ok {
		return GetDuration(b.spec.Config, ConfigSecretCacheTTL, 0)
	}
	if b.sourceErr == nil && b.source != nil {
		if !sourceModifiersApply(b.spec, b.source) {
			return 0
		}
		return GetDuration(b.source.Config, ConfigSecretCacheTTL, 0)
	}
	return 0
}

// sourceModifiersApply reports whether a source's secret_field / secret_cache_ttl
// describe the payload actually being fetched for this spec.
//
// Two separate questions decide a chained fetch: which payload is fetched (whoever
// set secret_spec, spec-level winning — see secretSpecRef) and how to read and cache
// it. The modifiers only mean anything against the payload they were written for.
//
// A source that sets no secret_spec of its own has no payload of its own, so its
// modifiers can only be defaults for whatever its specs reference — apply them. A
// spec that restates the source's reference names the same payload, so they still
// describe it — apply them there too, rather than punishing a redundant but
// truthful config.
//
// What is left is the case they cannot survive: the source names a reference AND
// the spec overrides it with a DIFFERENT one. Then the source's field names a key
// the spec's payload does not contain, which consuming drivers report as
// "secret_field %q is empty or absent" citing a field the spec's operator never
// set, and its TTL caches a secret whose owner never opted in.
func sourceModifiersApply(spec *CredSpec, src *CredSource) bool {
	return spec.Config.Get(ConfigSecretSpec) == "" ||
		src.Config.Get(ConfigSecretSpec) == "" ||
		spec.Config.Get(ConfigSecretSpec) == src.Config.Get(ConfigSecretSpec)
}

// invalidateChainedSecret evicts a cached secret and any in-flight fetch for its key,
// so an immediate retry re-fetches rather than joining a stale fetch. The marker it
// leaves keeps the evicted fetch, should it finish later, from storing what it got.
func (m *Manager) invalidateChainedSecret(key string) {
	if key == "" {
		return
	}
	now := time.Now()
	m.secretMu.Lock()
	if m.secretInvalidated == nil {
		m.secretInvalidated = make(map[string]time.Time)
	}
	// No fetch runs longer than issuanceTimeout, so an older marker can no longer
	// refuse anything.
	for k, at := range m.secretInvalidated {
		if now.Sub(at) > m.issuanceTimeout {
			delete(m.secretInvalidated, k)
		}
	}
	m.secretInvalidated[key] = now
	m.secretCache.Del(key)
	m.secretMu.Unlock()
	m.secretFlight.Evict(key)
}

// storeChainedSecret caches a fetched secret for ttl, unless its key was
// invalidated after the fetch started at startedAt. It is the only writer of
// secretCache.
func (m *Manager) storeChainedSecret(key string, startedAt time.Time, cs chainedSecret, ttl time.Duration) {
	m.secretMu.Lock()
	invalidatedAt, marked := m.secretInvalidated[key]
	stored := !marked || invalidatedAt.Before(startedAt)
	if stored {
		m.secretCache.SetWithTTL(key, cs, 1, ttl)
	}
	m.secretMu.Unlock()
	if stored {
		m.secretCache.Wait() // Ristretto sets are async; make the value visible before returning it.
	}
}

// chainedSecretCacheKey scopes a cached secret to (namespace, secret_spec, what that
// spec fetches, agent identity). inputsB.Fingerprint keys on SubjectCacheIdentity — stable across an agent's
// sessions — so the store's per-agent authorization is honoured (agent B is never served
// agent A's fetched secret).
//
// "Agent identity" has to mean everything the store was shown, since sharing a fetch
// across sessions means never asking it again. Where an assertion is minted, that is
// what SubjectCacheIdentity carries: subject, audience, role, resource and the projected
// metadata — every claim a store may bind. Where the agent's own token is forwarded
// instead, the store reads that token and the fingerprint hashes its bytes, so the only
// inputs left to cover are the claims a templated path resolves from, which the agent
// dimension below carries. When the referenced fetch is user-scoped (the referenced
// spec sets assertion_user_claims, so inputsB.UserClaims is populated), the user token id
// and a fingerprint of those claims are folded in — the first so one user's per-user
// secret is never served to another, the second so a user whose claims have changed
// under a stable token id is not served what the old ones fetched; a source-global
// fetch (no user claims) omits both and is shared across users under the agent.
// inputsB is never nil: chainPreamble refuses a referenced spec not minted as the
// caller.
//
// refFP is chainedSpecFingerprint over the referenced spec and its source: the spec name
// says which entry to look under, and refFP says what that name resolved to when the
// entry was filled, so an operator repointing the name does not inherit the old answer.
//
// It returns "" — meaning "do not cache" — for a user-scoped fetch that lacks the user
// principal to key on, or a referenced spec that could not be resolved. That combination cannot arise from the current request path, but
// refusing to cache is the safe failure mode: it never shares one user's secret
// namespace-wide.
func chainedSecretCacheKey(nsID, secretRef, refFP string, caller Caller, inputsB *ExchangeInputs) string {
	// No fingerprint means the referenced spec could not be resolved, so there is no
	// identity to key on. Refuse to cache rather than share an entry across whatever
	// the name points at now.
	if refFP == "" {
		return ""
	}

	fp := inputsB.Fingerprint()

	// The agent's claims can select which secret is fetched — a templated path
	// resolves from them — so they must key the entry that answers for it. The
	// fingerprint alone does not cover them: where the subject is the agent's raw
	// token, it hashes the token bytes, while the claims are derived from those
	// bytes AND the auth role's own mapping (which claim names the principal, which
	// become metadata). One token presented under two roles therefore resolves two
	// sets of claims behind one fingerprint, and editing a role's mapping changes
	// them under a fingerprint that does not move at all.
	agent := ""
	if len(inputsB.AgentClaims) > 0 {
		agent = ":a:" + claimsFingerprint(inputsB.AgentClaims)
	}
	// The entity keys the entry on its own, not only through the claims it may
	// show up in, so no entry answers for two entities however the claims and
	// the subject are composed.
	if caller.EntityID != "" {
		agent += ":e:" + caller.EntityID
	}

	// The user's claims select a path the same way the agent's do, so they key the
	// entry the same way. The user token id alone is a proxy, not a cover: it hashes
	// the presented credential, the mount and the role name, but not the role's
	// mapping. Re-authenticating after an operator edits that mapping returns the
	// identical token id carrying different claims, which renders a different path
	// under a key that never moved. The token id stays because it is what binds the
	// entry to a principal's lifecycle; the fingerprint is what tracks what the
	// store was actually shown.
	if len(inputsB.UserClaims) > 0 {
		if caller.User == nil {
			return ""
		}
		return "chainsecret:" + nsID + ":" + secretRef + ":s:" + refFP + ":" + fp + agent +
			":u:" + caller.User.TokenID + ":uc:" + claimsFingerprint(inputsB.UserClaims)
	}
	return "chainsecret:" + nsID + ":" + secretRef + ":s:" + refFP + ":" + fp + agent
}

// claimsFingerprint hashes a claim map stably: keys sorted so map order cannot
// change the result, and each field length-prefixed so no two maps can collide by
// running their bytes together differently.
func claimsFingerprint(claims map[string]string) string {
	h := sha256.New()
	hashStringMap(h, claims, nil)
	return hex.EncodeToString(h.Sum(nil))
}

// writeHashField writes s into h length-prefixed, so no two sequences of fields can
// collide by running their bytes together differently.
func writeHashField(h hash.Hash, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	h.Write(lenBuf[:])
	h.Write([]byte(s))
}

// hashStringMap folds a map into h with its keys sorted, so iteration order cannot
// change the result. Keys present in exclude are skipped.
//
// The entry count is written first: without it the fields run together with whatever
// surrounds them, so a config key named like an adjacent literal could move a pair across
// that boundary without changing the digest.
// hashConfig is hashStringMap over a Config.
func hashConfig(h hash.Hash, c Config, exclude map[string]struct{}) {
	hashStringMap(h, c.Map(), exclude)
}

func hashStringMap(h hash.Hash, m map[string]string, exclude map[string]struct{}) {
	keys := make([]string, 0, len(m))
	for k := range m {
		if _, skip := exclude[k]; skip {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(keys)))
	h.Write(countBuf[:])

	for _, k := range keys {
		writeHashField(h, k)
		writeHashField(h, m[k])
	}
}

// rotatedSourceProofFields are SOURCE config keys carrying proof of an identity rather
// than naming what is fetched or where it lives. Every one is written back by some
// driver's PrepareRotation while the source goes on reaching the same secret in the same
// place, so hashing them would dump every secret cached under a source each time that
// source rotated, buying nothing: the Rotatable contract is that a rotation replaces an
// authenticator, never the identity it authenticates.
//
// This set applies to the SOURCE side only. Key names do not mean the same thing on both
// sides — on the spec side several of these ARE the fetch coordinate or the vended
// material itself (see perMintSpecFields), and excluding them there would serve an
// operator the value they had just replaced.
//
// Drift is safe in the direction it drifts: a rotating field missing from this set is
// fingerprinted, which costs cache churn, never a stale secret.
var rotatedSourceProofFields = map[string]struct{}{
	"secret_id":             {}, // vault approle, azure client secret id
	"secret_id_accessor":    {}, // vault approle
	"client_secret":         {}, // azure
	"access_key_id":         {}, // aws, alicloud — rotated in lockstep with its secret
	"secret_access_key":     {}, // aws
	"access_key_secret":     {}, // alicloud
	"api_key":               {}, // elastic, ibm
	"api_key_id":            {}, // elastic
	"service_account_key":   {}, // gcp
	"application_secret":    {}, // gitlab oauth application
	"personal_access_token": {}, // gitlab
	"management_access_key": {}, // scaleway
	"management_secret_key": {}, // scaleway
}

// perMintSpecFields are the only SPEC config keys excluded from the fingerprint, and they
// are excluded because the refresh-token write-back rewrites them on every single mint
// (persistRotatedRefreshToken). Hashing them would move the key on each fetch, so no entry
// would ever be read once and caching would be silently dead for exactly the specs that
// ask for it — worse than the churn the source-side set avoids.
//
// Nothing else is excluded on this side. A spec's config is frequently the fetch
// coordinate (a Secrets Manager secret_id, a templated secret_path) or the vended material
// itself (a static api_key, a PAT under "token", anything at all for the local driver,
// which returns spec.Config wholesale), so an exclusion here means an operator replacing a
// leaked credential keeps handing out the leaked one until the entry expires. Scheduled
// spec rotation (SpecRotatable) does move the key, which is correct rather than churn:
// rotated spec material is genuinely different material being vended.
//
// The residual: reconnecting a spec to a DIFFERENT account changes only the refresh token,
// so the key does not move and the previous account's material is served for the rest of
// the TTL. Keying cannot close that — it needs eviction on the write-back, or a stable
// grant identifier captured at connect time.
var perMintSpecFields = map[string]struct{}{
	"refresh_token":            {},
	"refresh_token_expires_at": {},
}

// chainedSpecFingerprint hashes what the referenced spec and its source say about which
// secret is fetched and where it lives: the spec's type, the source it names, and both
// configs — the spec's entire, the source's minus the credentials rotation rewrites.
//
// The spec NAME alone cannot stand for this. A name is a label an operator can point
// somewhere else — editing secret_path, swapping the mount, repointing the spec at
// another source, or moving the source to a different address all change what a fetch
// returns while the name stays put, and the entry filled before the edit would go on
// answering for it. Deriving the key from the content instead makes every such edit
// self-correcting, on every node, with no invalidation to coordinate — the same standard
// the driver-level token caches are held to.
//
// Config values are only ever hashed, never placed in the key in the clear.
func chainedSpecFingerprint(spec *CredSpec, src *CredSource) string {
	h := sha256.New()
	writeHashField(h, "chained-spec-v1")

	if spec != nil {
		writeHashField(h, "spec")
		writeHashField(h, spec.Type)
		writeHashField(h, spec.Source)
		hashConfig(h, spec.Config, perMintSpecFields)
	}
	if src != nil {
		writeHashField(h, "src")
		writeHashField(h, src.Type)
		hashConfig(h, src.Config, rotatedSourceProofFields)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// copyStringMap returns a shallow copy so a cached secret's Data map is never shared
// with (and mutated by) a consumer. Returns nil for a nil input.
func copyStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// resolveSecretField selects which key of the referenced credential's Data carries
// the single secret: an explicit secret_field (spec-level, then source-level when the
// source's modifiers still describe the payload in play), else a single-key payload,
// else the referenced type's primary field. Returns "" when it cannot determine one —
// a multi-secret consumer reads Data directly and ignores it; a single-secret consumer
// surfaces the "set secret_field" error at use.
//
// A spec refining the field for a source-level reference is the coherent case and
// still works: both concern the same payload. See sourceModifiersApply for the one
// case that does not.
func (m *Manager) resolveSecretField(bound boundSpec, credB *Credential) string {
	if f := bound.spec.Config.Get(ConfigSecretField); f != "" {
		return f
	}
	if bound.sourceErr == nil && bound.source != nil && sourceModifiersApply(bound.spec, bound.source) {
		if f := bound.source.Config.Get(ConfigSecretField); f != "" {
			return f
		}
	}
	if len(credB.Data) == 1 {
		for k := range credB.Data {
			return k
		}
	}
	if m.typeRegistry != nil {
		if ct, err := m.typeRegistry.GetByName(credB.Type); err == nil {
			if pfp, ok := ct.(PrimaryFieldProvider); ok {
				if pf := pfp.PrimaryField(); pf != "" {
					return pf
				}
			}
		}
	}
	return ""
}

// issueWithWriteBack mints a refresh-token-backed credential under the per-spec
// lock. It persists a rotated refresh token surfaced by the driver, and on a
// rejection (the sealed token was already used — typically a rotation on
// another node) it reloads the spec straight from storage, bypassing this
// node's cache, and retries exactly once.
func (m *Manager) issueWithWriteBack(ctx context.Context, caller Caller, specName string, driver SourceDriver, inputs *ExchangeInputs) (*Credential, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get namespace from context: %w", err)
	}
	unlock, err := m.LockSpec(ctx, ns.UUID, specName)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var cred *Credential
	// reload bypasses the node-local spec cache so a token another node rotated
	// and persisted to shared storage is actually seen on the retry.
	attempt := func(reload bool) error {
		var spec *CredSpec
		if reload {
			spec, err = m.configStore.ReloadSpec(ctx, specName)
		} else {
			spec, err = m.specResolver.ResolveSpec(ctx, specName)
		}
		if err != nil {
			return err
		}
		cred, err = m.mintAndParse(ctx, caller, spec, driver, MintWith{Exchange: inputs}, func(rawData map[string]interface{}) {
			m.consumeRotatedRefreshToken(ctx, spec, rawData)
		})
		return err
	}

	// What the rejected attempt signed obtained nothing: the retry rewinds to here.
	scope := AssertionScopeFrom(ctx)
	mark := scope.Mark()
	err = attempt(false)
	if err != nil && errors.Is(err, ErrRefreshTokenRejected) {
		// The token was rejected as already-used. Reload from storage (another
		// node may have rotated+persisted a fresh token this node hasn't cached)
		// and retry exactly once.
		m.log.Info("oauth2 refresh token rejected; reloading spec from storage and retrying once",
			logger.String("spec", specName))
		scope.Rewind(mark)
		err = attempt(true)
	}
	if err != nil {
		return nil, err
	}
	return cred, nil
}

// consumeRotatedRefreshToken strips the reserved rotated-token keys from rawData
// (so they never reach the credential Data map) and persists the new refresh
// token — and its refreshed expiry, when the provider surfaced one — into the
// spec config. Must run before ParseAndValidate.
//
// A persist failure does not fail this issuance — the access token just minted
// is valid and is returned. But it is logged at error level because the old
// refresh token is now dead at the provider: on this node the rotated token is
// lost and future mints will fail with invalid_grant until the spec is
// reconnected (or another node's copy is reloaded from storage).
func (m *Manager) consumeRotatedRefreshToken(ctx context.Context, spec *CredSpec, rawData map[string]interface{}) {
	rotated, ok := rawData[RawRotatedRefreshTokenKey]
	if !ok {
		return
	}
	delete(rawData, RawRotatedRefreshTokenKey)
	// The rotated expiry travels under its own reserved key; strip it unconditionally
	// so it never lands in the credential Data, and apply it below if present.
	rotatedExpiry, hasExpiry := rawData[RawRotatedRefreshTokenExpiresAtKey]
	delete(rawData, RawRotatedRefreshTokenExpiresAtKey)
	newToken, isString := rotated.(string)
	if !isString || newToken == "" {
		// The only producer sets a non-empty string; a different shape means a
		// rotated token would be silently dropped, so make it visible.
		m.log.Warn("ignoring rotated refresh token with unexpected value",
			logger.String("spec", spec.Name))
		return
	}
	// Copy the spec (GetSpec returns a shared cached pointer) before mutating.
	updated := &CredSpec{
		Name:           spec.Name,
		Type:           spec.Type,
		Source:         spec.Source,
		MinTTL:         spec.MinTTL,
		MaxTTL:         spec.MaxTTL,
		RotationPeriod: spec.RotationPeriod,
	}
	updated.Config = spec.Config.With("refresh_token", newToken)
	// Keep refresh_token_expires_at in step with the rotated token when the provider
	// returned a fresh expiry. If it rotated the token without one, leave the prior
	// value untouched rather than assert an expiry we no longer know.
	if exp, isStr := rotatedExpiry.(string); hasExpiry && isStr && exp != "" {
		updated.Config = updated.Config.With("refresh_token_expires_at", exp)
	}
	if err := m.configStore.PersistRotatedSpec(ctx, updated); err != nil {
		m.log.Error("failed to persist rotated refresh token; spec must be reconnected if mints start failing",
			logger.String("spec", spec.Name), logger.Err(err))
	}
}

// needsRefreshTokenWriteBack reports whether a spec mints by exchanging a sealed
// refresh token. The rotated-token reserved key can only appear for such specs.
// Gating on the sealed token is robust to where auth_method is set; a spec that
// retains a stale refresh_token after switching to client_credentials takes this
// path harmlessly (the write-back is a no-op since no reserved key is surfaced).
func needsRefreshTokenWriteBack(spec *CredSpec) bool {
	return spec.Config.Get("refresh_token") != ""
}

// LockSpec serializes spec-config mutations (refresh-token write-back and the
// /connect seal) for one namespace+spec. It is context-aware: a waiter whose
// context is cancelled or times out returns an error rather than blocking past
// its deadline. The key MUST use ns.UUID to match the persistence layer's spec
// keying.
//
// Note: the lock map is not pruned on spec/namespace deletion. Each tiny entry
// (a key string + a buffered channel) persists for the process lifetime; safe
// pruning would require reference counting and is deferred.
func (m *Manager) LockSpec(ctx context.Context, nsUUID, specName string) (unlock func(), err error) {
	key := nsUUID + ":" + specName
	v, _ := m.specLocks.LoadOrStore(key, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// LockSource serializes source-config mutations for one namespace+source: an
// operator update or delete, and a rotation job preparing or activating new
// credentials. Without it a rotation could write back a config snapshot taken
// before an operator's edit, or an operator's stale read could overwrite a
// rotation that had just deleted the key the read still held.
//
// It is never taken on the mint path. Like LockSpec it is context-aware and its
// map is not pruned. Callers that also take spec locks take every LockSpec
// first, in name order, then LockSource.
func (m *Manager) LockSource(ctx context.Context, nsUUID, sourceName string) (unlock func(), err error) {
	key := nsUUID + ":" + sourceName
	v, _ := m.sourceLocks.LoadOrStore(key, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SetExpirationRegistrar sets the expiration registrar for timer-based TTL enforcement.
// This is called after manager creation since the expiration manager may be created later.
func (m *Manager) SetExpirationRegistrar(registrar ExpirationRegistrar) {
	m.expirationRegistrar = registrar
}

// SetIssuanceTimeout sets the maximum time allowed for credential issuance.
// If timeout is <= 0, it resets to DefaultIssuanceTimeout.
func (m *Manager) SetIssuanceTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = DefaultIssuanceTimeout
	}
	m.issuanceTimeout = timeout
	m.buildFlights()
}

// buildFlights builds the coalescing groups from issuanceTimeout. It is
// configuration, like SetIssuanceTimeout: done before the manager serves requests,
// never while mints are in flight.
func (m *Manager) buildFlights() {
	lifetime := flight.WithLifetime(func() context.Context { return m.stopCtx })
	m.issueFlight = flight.New[*Credential]("credential mint", m.issuanceTimeout, m.log, lifetime)
	m.secretFlight = flight.New[chainedSecret]("chained secret fetch", m.issuanceTimeout, m.log, lifetime)
}

// Stop gracefully shuts down the manager
func (m *Manager) Stop() {
	// First, so a mint still in flight cannot build a driver after the registry's
	// instances are closed, and the mint itself ends rather than running on.
	m.driverCoordinator.Stop()
	m.stopCancel()
	m.cache.Close()
	if m.secretCache != nil {
		m.secretCache.Close()
	}
	m.log.Trace("credential manager cache closed")
}

// RevokeByExpiration revokes a credential by its expiration entry data.
// This is called by the expiration manager when a credential expires.
// It handles both the source revocation (if revocable) and cache cleanup.
//
// Parameters:
//   - credentialID: Unique identifier for the credential instance (UUID)
//   - cacheKey: Cache key for cache lookup/deletion
//   - leaseID: Lease ID for revocation at source
//   - sourceName: Name of the credential source for driver lookup
//   - revocable: Whether the credential can be revoked at source
func (m *Manager) RevokeByExpiration(ctx context.Context, credentialID, cacheKey, leaseID, sourceName string, revocable bool) error {

	// Step 1: Delete from cache first to prevent serving a revoked credential
	// Only delete if this credential is still the active one
	// A newer credential with a different CredentialID may have replaced it
	cached, found := m.cache.Get(cacheKey)
	switch {
	case !found:
		// Already evicted by TTL or not cached - nothing to do
	case cached.CredentialID != credentialID:
		// A newer credential replaced it - don't touch cache
		m.log.Trace("skipping cache delete - newer credential in cache",
			logger.String("expiring_credential_id", credentialID),
			logger.String("cached_credential_id", cached.CredentialID))
	default:
		// This is still the active credential - delete it
		m.cache.Del(cacheKey)
	}

	// Step 2: Revoke the lease at the source if revocable
	if err := m.revokeLeaseAtSource(ctx, revocable, leaseID, sourceName); err != nil {
		return err
	}

	m.log.Debug("credential expired",
		logger.String("credential_id", credentialID),
		logger.String("lease_id", leaseID))

	return nil
}

// registerExpiration hands a revocable credential to the expiration manager, which
// revokes its lease after ttl. A failure is returned: a lease nothing tracks would
// outlive every bound Warden sets on it.
//
// A ttl of zero has no end to schedule. The expiration manager would hold such an
// entry in memory only, losing it on restart, so it is not registered at all; only
// internal callers with no session and no max_ttl reach this.
func (m *Manager) registerExpiration(ctx context.Context, cred *Credential, cacheKey string, ttl time.Duration) error {
	if m.expirationRegistrar == nil || !cred.Revocable {
		return nil
	}
	if ttl <= 0 {
		m.log.Debug("revocable credential has no lifetime to schedule; not registered for expiration",
			logger.String("credential_id", cred.CredentialID),
			logger.String("spec", cred.SpecName))
		return nil
	}
	if err := m.expirationRegistrar.RegisterCredential(
		ctx,               // Context with namespace
		cred.CredentialID, // Unique ID for this credential instance (UUID)
		cacheKey,          // Cache key for cache lookup/deletion
		ttl,
		cred.LeaseID,
		cred.SourceName,
		cred.SourceType,
		cred.SpecName,
		cred.Revocable,
	); err != nil {
		return fmt.Errorf("failed to register credential for expiration: %w", err)
	}
	return nil
}

// revokeOrphan revokes the lease of a credential that will be neither served nor
// tracked. Best effort: nothing else knows the lease exists, so a failure is
// logged and the lease lives until its own expiry.
func (m *Manager) revokeOrphan(ctx context.Context, cred *Credential) {
	// The lookup may rebuild the driver; neither it nor the revoke may die with the
	// request that minted the lease.
	ctx = context.WithoutCancel(ctx)
	driver, err := m.driverCoordinator.GetOrCreateDriver(ctx, cred.SourceName)
	if err != nil {
		m.log.Warn("failed to get driver to revoke an orphaned lease; it lives until it expires",
			logger.String("lease_id", cred.LeaseID),
			logger.String("source", cred.SourceName),
			logger.Err(err))
		return
	}
	m.mintingService.revokeOrphanedLease(ctx, driver, cred.LeaseID, cred.SourceName)
}

// revokeLeaseAtSource attempts to revoke a lease at the source if applicable.
// Returns an error only if revocation fails and should be retried.
func (m *Manager) revokeLeaseAtSource(ctx context.Context, revocable bool, leaseID, sourceName string) error {
	if !revocable || leaseID == "" || sourceName == "" {
		return nil
	}

	// Get or create driver - it may not exist after server restart
	// Delegate to DriverCoordinator for lifecycle management
	driver, err := m.driverCoordinator.GetOrCreateDriver(ctx, sourceName)
	if err != nil {
		m.log.Warn("failed to get driver for credential revocation",
			logger.String("source_name", sourceName),
			logger.Err(err))
		return err // Return error to trigger retry
	}

	gone, err := RevokeLease(ctx, driver, leaseID)
	if err != nil {
		m.log.Warn("failed to revoke credential lease",
			logger.String("lease_id", leaseID),
			logger.Err(err))
		return err // Return error to trigger retry
	}
	if gone {
		m.log.Debug("credential lease was already gone at the source",
			logger.String("lease_id", leaseID),
			logger.String("source_name", sourceName))
	}

	return nil
}

// SpecExists checks if a credential spec exists and is valid.
// Returns true if the spec exists and can be retrieved without error.
func (m *Manager) SpecExists(ctx context.Context, specName string) bool {
	return m.specResolver.SpecExists(ctx, specName)
}

// GetOrCreateDriver retrieves an existing driver or creates one if it doesn't exist.
// This is needed during revocation after server restart when drivers aren't cached yet.
// Delegates to DriverCoordinator for lifecycle management.
func (m *Manager) GetOrCreateDriver(ctx context.Context, sourceName string) (SourceDriver, error) {
	return m.driverCoordinator.GetOrCreateDriver(ctx, sourceName)
}

// CloseDriver closes and removes a driver instance by source name.
// This should be called when a source is deleted or updated to prevent resource leaks.
// Delegates to DriverCoordinator for lifecycle management.
func (m *Manager) CloseDriver(ctx context.Context, sourceName string) error {
	return m.driverCoordinator.CloseDriver(ctx, sourceName)
}

// CloseAllDriversForNamespace closes and removes all driver instances for a given namespace.
// This should be called when a namespace is deleted to prevent resource leaks.
// Delegates to DriverCoordinator for lifecycle management.
func (m *Manager) CloseAllDriversForNamespace(ctx context.Context) (int, error) {
	return m.driverCoordinator.CloseAllForNamespace(ctx)
}
