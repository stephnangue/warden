package credential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/cachesize"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issueForTest adapts the pre-chaining IssueCredential calling convention
// (tokenID + tokenTTL scalars) to the Caller-based signature, so existing tests
// read unchanged.
func issueForTest(m *Manager, ctx context.Context, tokenID, specName string, tokenTTL time.Duration, inputs *ExchangeInputs) (*Credential, error) {
	return m.IssueCredential(ctx, Caller{TokenID: tokenID, TokenTTL: tokenTTL}, specName, inputs)
}

// ============================================================================
// Mock Implementations
// ============================================================================

// mockConfigStore implements ConfigStoreAccessor for testing. It models the two
// layers of the real store separately: a node-local "cache" (read by GetSpec)
// and shared "storage" (read by ReloadSpec, written by PersistRotatedSpec). This
// lets tests reproduce the cross-node staleness the real Ristretto-backed store
// has: a remote node's persist updates storage but not this node's cache.
type mockConfigStore struct {
	mu        sync.Mutex
	cache     map[string]*CredSpec // read by GetSpec (node-local)
	storage   map[string]*CredSpec // read by ReloadSpec (shared)
	sources   map[string]*CredSource
	persisted []*CredSpec // specs captured by PersistRotatedSpec, in order
	persistFn func(spec *CredSpec) error

	// getSourceHook, when set, runs after GetSource has read a source and before
	// it returns. See GetSource.
	getSourceHook func()

	// sourceReads counts GetSource calls per name, so a test can assert an issuance
	// resolves each source exactly once.
	sourceReads map[string]int

	// revisions is what SpecRevision answers, per spec (name → *atomic.Uint64);
	// bumpRevision advances one. Lock-free like the real store's, so a benchmark
	// of the hit path does not measure this mock's mutex.
	revisions sync.Map
}

func (m *mockConfigStore) SpecRevision(_ context.Context, name string) uint64 {
	if rev, ok := m.revisions.Load(name); ok {
		return rev.(*atomic.Uint64).Load()
	}
	return 0
}

func (m *mockConfigStore) bumpRevision(name string) {
	rev, _ := m.revisions.LoadOrStore(name, new(atomic.Uint64))
	rev.(*atomic.Uint64).Add(1)
}

func newMockConfigStore() *mockConfigStore {
	return &mockConfigStore{
		cache:       make(map[string]*CredSpec),
		storage:     make(map[string]*CredSpec),
		sources:     make(map[string]*CredSource),
		sourceReads: make(map[string]int),
	}
}

// sourceReadCount reports how many times a source name was resolved.
func (m *mockConfigStore) sourceReadCount(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sourceReads[name]
}

// resetSourceReads zeroes the counters so a test can measure one issuance.
func (m *mockConfigStore) resetSourceReads() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sourceReads = make(map[string]int)
}

func (m *mockConfigStore) GetSpec(ctx context.Context, name string) (*CredSpec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	spec, ok := m.cache[name]
	if !ok {
		return nil, errors.New("spec not found")
	}
	return spec, nil
}

func (m *mockConfigStore) ReloadSpec(ctx context.Context, name string) (*CredSpec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	spec, ok := m.storage[name]
	if !ok {
		return nil, errors.New("spec not found")
	}
	m.cache[name] = spec // re-reading from storage refreshes the local cache
	return spec, nil
}

func (m *mockConfigStore) GetSource(ctx context.Context, name string) (*CredSource, error) {
	m.mu.Lock()
	source, ok := m.sources[name]
	hook := m.getSourceHook
	if m.sourceReads == nil {
		m.sourceReads = make(map[string]int)
	}
	m.sourceReads[name]++
	m.mu.Unlock()

	if !ok {
		return nil, errors.New("source not found")
	}
	// Runs after the source has been read and before it reaches the caller, so a
	// test can land a config update in exactly the window a caller sits in between
	// reading a source and installing the driver built from it.
	if hook != nil {
		hook()
	}
	return source, nil
}

func (m *mockConfigStore) PersistRotatedSpec(ctx context.Context, spec *CredSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.persistFn != nil {
		if err := m.persistFn(spec); err != nil {
			return err
		}
	}
	m.persisted = append(m.persisted, spec)
	// A same-node persist updates both storage and this node's cache.
	m.storage[spec.Name] = spec
	m.cache[spec.Name] = spec
	return nil
}

func (m *mockConfigStore) AddSpec(spec *CredSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[spec.Name] = spec
	m.storage[spec.Name] = spec
}

func (m *mockConfigStore) AddSource(source *CredSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sources[source.Name] = source
}

// rotateOnOtherNode simulates another HA node rotating+persisting a refresh
// token: shared storage advances, but this node's cache stays stale.
func (m *mockConfigStore) rotateOnOtherNode(name, refreshToken string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.storage[name]
	updated := &CredSpec{
		Name:   cur.Name,
		Type:   cur.Type,
		Source: cur.Source,
		Config: cur.Config.With("refresh_token", refreshToken),
	}
	m.storage[name] = updated // cache intentionally left stale
}

// mockSourceDriver implements SourceDriver for testing
type mockSourceDriver struct {
	driverType   string
	mintFunc     func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)
	revokeFunc   func(ctx context.Context, leaseID string) error
	revokeCalls  atomic.Int32
	mintCalls    atomic.Int32
	lastRevokeID string
	lastRevokeMu sync.Mutex
}

func newMockSourceDriver(driverType string) *mockSourceDriver {
	return &mockSourceDriver{
		driverType: driverType,
		mintFunc: func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
			return map[string]interface{}{
				"username": "test-user",
				"password": "test-pass",
			}, nil, time.Hour, "lease-123", nil
		},
		revokeFunc: func(ctx context.Context, leaseID string) error {
			return nil
		},
	}
}

func (d *mockSourceDriver) MintCredential(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mintCalls.Add(1)
	return d.mintFunc(ctx, spec)
}

// Revoke counts the call last, after revokeFunc has returned, so a test that
// waits for the count sees everything the call recorded.
func (d *mockSourceDriver) Revoke(ctx context.Context, leaseID string) error {
	defer d.revokeCalls.Add(1)
	d.lastRevokeMu.Lock()
	d.lastRevokeID = leaseID
	d.lastRevokeMu.Unlock()
	return d.revokeFunc(ctx, leaseID)
}

func (d *mockSourceDriver) Type() string {
	return d.driverType
}

func (d *mockSourceDriver) Cleanup(ctx context.Context) error {
	return nil
}

// mockSourceDriverFactory implements SourceDriverFactory for testing
type mockSourceDriverFactory struct {
	driverType string
	driver     *mockSourceDriver
}

func newMockSourceDriverFactory(driverType string) *mockSourceDriverFactory {
	return &mockSourceDriverFactory{
		driverType: driverType,
		driver:     newMockSourceDriver(driverType),
	}
}

func (f *mockSourceDriverFactory) Type() string {
	return f.driverType
}

func (f *mockSourceDriverFactory) Create(config Config, logger *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}

func (f *mockSourceDriverFactory) ValidateConfig(config Config) error {
	return nil
}

func (f *mockSourceDriverFactory) SensitiveConfigFields() []string {
	return []string{"password", "secret"}
}
func (f *mockSourceDriverFactory) StoredSecrets(Config) []string { return nil }

func (f *mockSourceDriverFactory) InferCredentialType(_ Config) (string, error) {
	return "", fmt.Errorf("mock driver cannot infer type")
}

// mockCredentialType implements Type for testing
type mockCredentialType struct {
	name     string
	category string
}

func newMockCredentialType(name, category string) *mockCredentialType {
	return &mockCredentialType{name: name, category: category}
}

func (t *mockCredentialType) Metadata() TypeMetadata {
	return TypeMetadata{
		Name:        t.name,
		Category:    t.category,
		Description: "Mock credential type for testing",
		DefaultTTL:  time.Hour,
	}
}

func (t *mockCredentialType) ConfigSchema() []*FieldValidator {
	return nil // No schema required for mock
}

func (t *mockCredentialType) ValidateConfig(config Config, sourceType string) error {
	return nil
}

func (t *mockCredentialType) Parse(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) (*Credential, error) {
	data := make(map[string]string)
	for k, v := range rawData {
		if s, ok := v.(string); ok {
			data[k] = s
		}
	}
	return &Credential{
		Type:      t.name,
		Category:  t.category,
		LeaseTTL:  leaseTTL,
		LeaseID:   leaseID,
		IssuedAt:  time.Now(),
		Data:      data,
		Revocable: leaseID != "",
	}, nil
}

func (t *mockCredentialType) Validate(cred *Credential) error {
	return nil
}

func (t *mockCredentialType) Revoke(ctx context.Context, cred *Credential, driver SourceDriver) error {
	if cred.LeaseID != "" {
		return driver.Revoke(ctx, cred.LeaseID)
	}
	return nil
}

func (t *mockCredentialType) RequiresSpecRotation() bool {
	return false
}

func (t *mockCredentialType) SensitiveConfigFields() []string { return nil }
func (t *mockCredentialType) StoredSecrets(Config) []string   { return nil }

func (t *mockCredentialType) FieldSchemas() map[string]*CredentialFieldSchema {
	return map[string]*CredentialFieldSchema{
		"username": {Description: "Username", Sensitive: false},
		"password": {Description: "Password", Sensitive: true},
	}
}

// ============================================================================
// Test Helpers
// ============================================================================

func createTestManager(t testing.TB, opts ...ManagerOption) (*Manager, *mockConfigStore, *mockSourceDriverFactory) {
	t.Helper()

	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	// Create registries
	typeRegistry := NewTypeRegistry()
	driverRegistry := NewDriverRegistry(nil)
	configStore := newMockConfigStore()

	// Register mock credential type
	mockType := newMockCredentialType(TypeVaultToken, CategoryAPI)
	err := typeRegistry.Register(mockType)
	require.NoError(t, err)

	// Register mock driver factory
	factory := newMockSourceDriverFactory(SourceTypeLocal)
	err = driverRegistry.RegisterFactory(factory)
	require.NoError(t, err)

	// Create manager (credentials are cache-only, no storage needed)
	manager, err := NewManager(typeRegistry, driverRegistry, configStore, log, opts...)
	require.NoError(t, err)

	return manager, configStore, factory
}

func createNamespaceContext() context.Context {
	ns := &namespace.Namespace{
		ID:   "test-namespace-id",
		Path: "test/",
	}
	return namespace.ContextWithNamespace(context.Background(), ns)
}

// ============================================================================
// Manager Tests
// ============================================================================

func TestNewManager(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	typeRegistry := NewTypeRegistry()
	driverRegistry := NewDriverRegistry(nil)
	configStore := newMockConfigStore()

	manager, err := NewManager(typeRegistry, driverRegistry, configStore, log)
	require.NoError(t, err)
	require.NotNil(t, manager)

	// Verify cache is created
	assert.NotNil(t, manager.cache)

	manager.Stop()
}

// The secret cache holds secretCacheMaxEntries chained secrets. Charged 1 plus
// ristretto's per-entry record against a cost limit of 10,000, it used to
// hold 175, and every further consumer refetched its secret upstream.
func TestNewManager_SecretCacheHoldsItsEntries(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	assert.Equal(t, int64(secretCacheMaxEntries), manager.secretCache.MaxCost())
	for i := range secretCacheMaxEntries {
		manager.secretCache.SetWithTTL(strconv.Itoa(i), chainedSecret{}, 1, time.Hour)
	}
	manager.secretCache.Wait()
	kept := 0
	for i := range secretCacheMaxEntries {
		if _, ok := manager.secretCache.Get(strconv.Itoa(i)); ok {
			kept++
		}
	}
	assert.Equal(t, secretCacheMaxEntries, kept)
}

// The credential cache is bounded in bytes: 64 MiB unless the manager is
// given another budget.
func TestNewManager_CredentialCacheBudget(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	budget := func(opts ...ManagerOption) int64 {
		m, err := NewManager(NewTypeRegistry(), NewDriverRegistry(nil), newMockConfigStore(), log, opts...)
		require.NoError(t, err)
		defer m.Stop()
		return m.cache.MaxCost()
	}
	assert.Equal(t, int64(64<<20), budget())
	assert.Equal(t, int64(8<<20), budget(WithCacheMaxBytes(8<<20)))
	assert.Equal(t, int64(64<<20), budget(WithCacheMaxBytes(0)), "0 keeps the default")
}

// A credential is charged its approximate size: the struct, its strings and
// its data and metadata maps.
func TestCredentialCost(t *testing.T) {
	assert.Equal(t, credentialStructBytes, credentialCost(&Credential{}))
	assert.InDelta(t, 192, credentialStructBytes, 32, "measured, not assumed")

	cred := &Credential{
		CredentialID: "id",        // 2
		Type:         "aws_keys",  // 8
		SourceName:   "aws-prod",  // 8
		SpecName:     "s3-reader", // 9
		Data:         map[string]string{"access_key_id": "AKIA0000", "session_token": "token"},
		Metadata:     map[string]string{"region": "eu-west-1"},
	}
	want := credentialStructBytes + 2 + 8 + 8 + 9 +
		cachesize.StringMapBytes(cred.Data) + cachesize.StringMapBytes(cred.Metadata)
	assert.Equal(t, want, credentialCost(cred))

	bigger := *cred
	bigger.Data = map[string]string{"access_key_id": "AKIA0000", "session_token": strings.Repeat("t", 1000)}
	assert.Equal(t, credentialCost(cred)+995, credentialCost(&bigger), "a longer session token costs its bytes")

	acting := *cred
	acting.ActingFor = &ActingUser{Claim: "sub", Value: "alice", MountAccessor: "auth_jwt_users"}
	assert.Equal(t, credentialCost(cred)+actingUserBytes+3+5+14, credentialCost(&acting), "so does the user it acts for")

	signed := acting
	signed.AssertionIDs = []string{"jti-1", "jti-22"}
	assert.Equal(t, credentialCost(&acting)+2*stringHeaderBytes+5+6, credentialCost(&signed), "and the ids of the JWTs signed for it")

	// It runs once per mint, inside the coalesced issue: it allocates nothing.
	assert.Zero(t, testing.AllocsPerRun(1000, func() { _ = credentialCost(&signed) }))
}

// A full cache may reject or evict the credentials it is handed. Every mint
// still returns its credential and registers its lease, and revoking one the
// cache no longer holds still reaches the source.
func TestManager_IssueCredential_FullCache(t *testing.T) {
	// 8 KiB: room for about three of these 2 KB credentials.
	manager, configStore, factory := createTestManager(t, WithCacheMaxBytes(8<<10))
	defer manager.Stop()
	registrar := &recordingRegistrar{}
	manager.SetExpirationRegistrar(registrar)
	factory.driver.mintFunc = func(context.Context, *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"username": "test-user", "password": strings.Repeat("p", 2000)},
			nil, time.Hour, "lease-123", nil
	}
	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	const n = 40
	var first *Credential
	for i := range n {
		cred, err := issueForTest(manager, ctx, "token-"+strconv.Itoa(i), "test-spec", time.Hour, nil)
		require.NoError(t, err)
		require.NotNil(t, cred)
		assert.Len(t, cred.Data["password"], 2000)
		if first == nil {
			first = cred
		}
	}
	assert.Equal(t, int32(n), factory.driver.mintCalls.Load(), "each caller minted its own")
	assert.Len(t, registrar.registered(), n, "every lease is registered, cached or not")

	// The cache did fill: asked again, the callers it did not keep mint anew.
	for i := range n {
		_, err := issueForTest(manager, ctx, "token-"+strconv.Itoa(i), "test-spec", time.Hour, nil)
		require.NoError(t, err)
	}
	assert.Greater(t, factory.driver.mintCalls.Load(), int32(n+n/2), "most no longer cached")
	assert.Len(t, registrar.registered(), int(factory.driver.mintCalls.Load()), "and each new mint is registered")

	err := manager.RevokeByExpiration(ctx, first.CredentialID, "test-namespace-id:token-0", first.LeaseID, "test-source", true)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.revokeCalls.Load(), "the source revokes the lease")
}

func TestManager_IssueCredential_Success(t *testing.T) {
	manager, configStore, _ := createTestManager(t)
	defer manager.Stop()

	// Setup spec and source
	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()
	tokenID := "token-123"
	tokenTTL := time.Hour

	cred, err := issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	require.NotNil(t, cred)

	assert.Equal(t, TypeVaultToken, cred.Type)
	assert.Equal(t, CategoryAPI, cred.Category)
	assert.Equal(t, tokenID, cred.TokenID)
	assert.Equal(t, "test-spec", cred.SpecName)
	assert.Equal(t, "test-user", cred.Data["username"])
	assert.Equal(t, "test-pass", cred.Data["password"])
}

func TestManager_IssueCredential_CacheHit(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	// Setup spec and source
	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()
	tokenID := "token-123"
	tokenTTL := time.Hour

	// First call - should mint
	cred1, err := issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)

	// Second call - should use cache
	cred2, err := issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)

	// Should be the same credential
	assert.Equal(t, cred1.TokenID, cred2.TokenID)
	assert.Equal(t, cred1.IssuedAt, cred2.IssuedAt)

	// Driver should only be called once
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load())
}

func TestManager_IssueCredential_ExpiredNotServed(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	// A short-lived, non-revocable credential (LeaseTTL>0, no leaseID) — the shape
	// of an exchanged bearer token. It must not be served from cache once its lease
	// has elapsed; the manager must re-mint.
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"username": "u", "password": "p"}, nil, 40 * time.Millisecond, "", nil
	}

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	tokenID := "token-expiry"
	tokenTTL := time.Hour

	_, err := issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load())

	// Within the lease: cache hit, no re-mint.
	_, err = issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load(), "should serve from cache before expiry")

	// After the lease elapses: the expired entry is not served — re-mint.
	time.Sleep(80 * time.Millisecond)
	_, err = issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), factory.driver.mintCalls.Load(), "expired credential must be re-minted, not served stale")
}

// A write to the spec or its source advances the spec's revision, and the next
// request misses the credential minted under the old config. An unchanged
// revision keeps serving the cached one.
func TestManager_IssueCredential_SpecRevisionKeysTheCache(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	_, err := issueForTest(manager, ctx, "token-rev", "test-spec", time.Hour, nil)
	require.NoError(t, err)
	_, err = issueForTest(manager, ctx, "token-rev", "test-spec", time.Hour, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load(), "an unchanged revision is a hit")

	configStore.bumpRevision("test-spec")
	_, err = issueForTest(manager, ctx, "token-rev", "test-spec", time.Hour, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), factory.driver.mintCalls.Load(), "a new revision mints again")

	_, err = issueForTest(manager, ctx, "token-rev", "test-spec", time.Hour, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), factory.driver.mintCalls.Load(), "and is cached in turn")
}

// A static credential keeps LeaseTTL 0, so it never reads as expired; the spec's
// max_ttl still bounds how long its cache entry serves it.
func TestManager_IssueCredential_StaticServedNoLongerThanMaxTTL(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"username": "u", "password": "p"}, nil, 0, "", nil
	}

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", MaxTTL: 40 * time.Millisecond, Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	tokenID := "token-static"
	tokenTTL := time.Hour

	cred, err := issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, time.Duration(0), cred.LeaseTTL, "a static credential stays static")

	_, err = issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load(), "should serve from cache within max_ttl")

	time.Sleep(80 * time.Millisecond)
	_, err = issueForTest(manager, ctx, tokenID, "test-spec", tokenTTL, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), factory.driver.mintCalls.Load(), "a static credential must be read again after max_ttl")
}

func TestManager_IssueCredential_SpecNotFound(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()

	_, err := issueForTest(manager, ctx, "token-123", "nonexistent-spec", time.Hour, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestManager_IssueCredential_SourceNotFound(t *testing.T) {
	manager, configStore, _ := createTestManager(t)
	defer manager.Stop()

	// Add spec without corresponding source
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "nonexistent-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()

	_, err := issueForTest(manager, ctx, "token-123", "test-spec", time.Hour, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "source")
	assert.Contains(t, err.Error(), "not found")
}

func TestManager_IssueCredential_NoNamespace(t *testing.T) {
	manager, configStore, _ := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	// Context without namespace
	ctx := context.Background()

	_, err := issueForTest(manager, ctx, "token-123", "test-spec", time.Hour, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "namespace")
}

func TestManager_RevokeByExpiration_Success(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()

	// Issue a credential first
	cred, err := issueForTest(manager, ctx, "token-revoke", "test-spec", time.Hour, nil)
	require.NoError(t, err)

	// Driver is automatically created during IssueCredential, no need to manually create it
	// The GetOrCreateDriver call in RevokeByExpiration will find it

	// Revoke by expiration
	credentialID := cred.CredentialID
	cacheKey := "test-namespace-id:token-revoke"
	err = manager.RevokeByExpiration(ctx, credentialID, cacheKey, cred.LeaseID, "test-source", true)
	require.NoError(t, err)

	// Verify driver revoke was called
	assert.Equal(t, int32(1), factory.driver.revokeCalls.Load())
}

func TestManager_RevokeByExpiration_NonRevocable(t *testing.T) {
	manager, _, factory := createTestManager(t)
	defer manager.Stop()

	ctx := context.Background()

	// Revoke non-revocable credential
	err := manager.RevokeByExpiration(ctx, "cred-uuid-123", "ns:token", "", "", false)
	require.NoError(t, err)

	// Driver revoke should not be called
	assert.Equal(t, int32(0), factory.driver.revokeCalls.Load())
}

func TestManager_RevokeByExpiration_SourceNotFound(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()

	// Revoke with non-existent source - should return error to trigger retry
	err := manager.RevokeByExpiration(ctx, "cred-uuid-123", "ns:token", "lease-123", "nonexistent-source", true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestManager_RevokeByExpiration_CreatesDriverIfNeeded(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	// Add source to config store but DON'T pre-create the driver
	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()

	// Driver doesn't exist yet, but revocation should create it and succeed
	err := manager.RevokeByExpiration(ctx, "cred-uuid-123", "ns:token", "lease-123", "test-source", true)
	require.NoError(t, err)

	// Driver should have been created and revoke called
	assert.Equal(t, int32(1), factory.driver.revokeCalls.Load())
}

func TestManager_RevokeByExpiration_RevokeFails(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})

	// Configure driver to fail revocation
	factory.driver.revokeFunc = func(ctx context.Context, leaseID string) error {
		return errors.New("revoke failed")
	}

	ctx := createNamespaceContext()

	// Revoke should return error to trigger retry (driver will be auto-created)
	err := manager.RevokeByExpiration(ctx, "cred-uuid-123", "ns:token", "lease-123", "test-source", true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "revoke failed")
}

// A lease the source reports gone is revoked as far as anyone can tell: no error,
// so the expiration manager does not retry it into the irrevocable tier.
func TestManager_RevokeByExpiration_LeaseGoneCountsAsRevoked(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	factory.driver.revokeFunc = func(ctx context.Context, leaseID string) error {
		return fmt.Errorf("token accessor %s: %w", leaseID, ErrLeaseGone)
	}

	err := manager.RevokeByExpiration(createNamespaceContext(), "cred-uuid-123", "ns:token", "lease-123", "test-source", true)
	require.NoError(t, err)
	assert.Equal(t, int32(1), factory.driver.revokeCalls.Load())
}

// recordingRegistrar is an ExpirationRegistrar that records the TTL of each
// registration and fails every one when err is set.
type recordingRegistrar struct {
	mu   sync.Mutex
	ttls []time.Duration
	err  error
}

func (r *recordingRegistrar) RegisterCredential(_ context.Context, _, _ string, ttl time.Duration, _, _, _, _ string, _ bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.ttls = append(r.ttls, ttl)
	return nil
}

func (r *recordingRegistrar) registered() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.ttls...)
}

// A lease the expiration manager does not hold would outlive every bound Warden
// sets on it. A failed registration revokes the lease and fails the mint, and
// nothing is cached.
func TestManager_IssueCredential_FailedRegistrationRevokesAndFails(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	manager.SetExpirationRegistrar(&recordingRegistrar{err: errors.New("storage sealed")})

	// The orphan revoke keeps the namespace and is not cut short by the request.
	var revokeNamespaced, revokeLive atomic.Bool
	factory.driver.revokeFunc = func(ctx context.Context, leaseID string) error {
		_, err := namespace.FromContext(ctx)
		revokeNamespaced.Store(err == nil)
		revokeLive.Store(ctx.Err() == nil)
		return nil
	}

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx, cancel := context.WithCancel(createNamespaceContext())
	defer cancel()
	factory.driver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		cancel() // the request gives up while the mint is in flight
		return map[string]interface{}{"username": "u", "password": "p"}, nil, time.Hour, "lease-123", nil
	}
	_, err := issueForTest(manager, ctx, "token-unregistered", "test-spec", time.Hour, nil)
	require.Error(t, err)

	// The request stopped waiting, so its error may be its own cancellation; the
	// flight still ran to its end, so give it a moment to finish revoking.
	require.Eventually(t, func() bool { return factory.driver.revokeCalls.Load() == 1 }, 5*time.Second, 5*time.Millisecond,
		"the minted lease must be revoked")
	assert.True(t, revokeNamespaced.Load(), "the revoke must carry the namespace")
	assert.True(t, revokeLive.Load(), "the revoke must not run on a cancelled context")
	factory.driver.lastRevokeMu.Lock()
	assert.Equal(t, "lease-123", factory.driver.lastRevokeID)
	factory.driver.lastRevokeMu.Unlock()

	// Nothing was cached: once registration works, the same caller mints afresh.
	// Until the failed flight has returned, a new request joins it and shares its
	// error, so retry until one runs on its own.
	manager.SetExpirationRegistrar(&recordingRegistrar{})
	require.Eventually(t, func() bool {
		_, err := issueForTest(manager, createNamespaceContext(), "token-unregistered", "test-spec", time.Hour, nil)
		return err == nil
	}, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, int32(2), factory.driver.mintCalls.Load(), "a credential nothing tracks must not be served")
}

// A revocable credential is registered for the span it is served: the shortest
// positive of its lease, the session and max_ttl. With none of them there is no
// end to schedule, and it is not registered.
func TestManager_IssueCredential_RegistrationTTL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lease   time.Duration
		session time.Duration
		maxTTL  time.Duration
		want    []time.Duration
	}{
		{"lease shorter than the session", 30 * time.Minute, time.Hour, 0, []time.Duration{30 * time.Minute}},
		{"session shorter than the lease", 2 * time.Hour, time.Hour, 0, []time.Duration{time.Hour}},
		{"static credential takes the session", 0, time.Hour, 0, []time.Duration{time.Hour}},
		{"lease with no session", 30 * time.Minute, 0, 0, []time.Duration{30 * time.Minute}},
		{"static credential bounded by max_ttl", 0, time.Hour, 20 * time.Minute, []time.Duration{20 * time.Minute}},
		{"nothing to schedule", 0, 0, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, configStore, factory := createTestManager(t)
			defer manager.Stop()
			registrar := &recordingRegistrar{}
			manager.SetExpirationRegistrar(registrar)

			factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
				return map[string]interface{}{"username": "u", "password": "p"}, nil, tc.lease, "lease-123", nil
			}
			configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
			configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", MaxTTL: tc.maxTTL, Config: NewConfig(map[string]string{})})

			_, err := issueForTest(manager, createNamespaceContext(), "token-ttl", "test-spec", tc.session, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, registrar.registered())
			assert.Equal(t, int32(0), factory.driver.revokeCalls.Load())
		})
	}
}

func TestManager_IssueCredential_Concurrent(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()
	tokenID := "concurrent-token"

	// Concurrent requests for the same token
	var wg sync.WaitGroup
	numRequests := 10
	results := make([]*Credential, numRequests)
	errs := make([]error, numRequests)

	for i := 0; i < numRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cred, err := issueForTest(manager, ctx, tokenID, "test-spec", time.Hour, nil)
			results[idx] = cred
			errs[idx] = err
		}(i)
	}

	wg.Wait()

	// All should succeed
	for i := 0; i < numRequests; i++ {
		require.NoError(t, errs[i])
		require.NotNil(t, results[i])
	}

	// All should have the same IssuedAt (same credential due to singleflight)
	issuedAt := results[0].IssuedAt
	for i := 1; i < numRequests; i++ {
		assert.Equal(t, issuedAt, results[i].IssuedAt)
	}

	// Driver should only be called once (singleflight dedup)
	assert.Equal(t, int32(1), factory.driver.mintCalls.Load())
}

func TestManager_Stop(t *testing.T) {
	manager, _, _ := createTestManager(t)

	// Should not panic
	manager.Stop()
}

func TestManager_IssueCredential_Timeout(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	// Set a very short timeout
	manager.SetIssuanceTimeout(50 * time.Millisecond)

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	// Configure driver to block longer than timeout
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		select {
		case <-ctx.Done():
			return nil, nil, 0, "", ctx.Err()
		case <-time.After(200 * time.Millisecond):
			return map[string]interface{}{
				"username": "test-user",
				"password": "test-pass",
			}, nil, time.Hour, "lease-123", nil
		}
	}

	ctx := createNamespaceContext()

	_, err := issueForTest(manager, ctx, "token-timeout", "test-spec", time.Hour, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "context deadline exceeded")
}

func TestManager_IssueCredential_ErrorNotCached(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{
		Name:   "test-source",
		Type:   SourceTypeLocal,
		Config: NewConfig(map[string]string{}),
	})
	configStore.AddSpec(&CredSpec{
		Name:   "test-spec",
		Type:   TypeVaultToken,
		Source: "test-source",
		Config: NewConfig(map[string]string{}),
	})

	ctx := createNamespaceContext()
	tokenID := "token-error-retry"

	// First call fails
	callCount := 0
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		callCount++
		if callCount == 1 {
			return nil, nil, 0, "", errors.New("transient error")
		}
		return map[string]interface{}{
			"username": "test-user",
			"password": "test-pass",
		}, nil, time.Hour, "lease-123", nil
	}

	// First request should fail
	_, err := issueForTest(manager, ctx, tokenID, "test-spec", time.Hour, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "transient error")

	// Second request should succeed (error not cached)
	cred, err := issueForTest(manager, ctx, tokenID, "test-spec", time.Hour, nil)
	require.NoError(t, err)
	require.NotNil(t, cred)

	// Driver should have been called twice (error not cached, retry worked)
	assert.Equal(t, 2, callCount)
}

func TestManager_SetIssuanceTimeout(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	// Default timeout should be set
	assert.Equal(t, DefaultIssuanceTimeout, manager.issuanceTimeout)

	// Set custom timeout
	manager.SetIssuanceTimeout(10 * time.Second)
	assert.Equal(t, 10*time.Second, manager.issuanceTimeout)

	// Setting zero resets to default
	manager.SetIssuanceTimeout(0)
	assert.Equal(t, DefaultIssuanceTimeout, manager.issuanceTimeout)

	// Setting negative resets to default
	manager.SetIssuanceTimeout(-5 * time.Second)
	assert.Equal(t, DefaultIssuanceTimeout, manager.issuanceTimeout)
}

// ============================================================================
// Security Fix Tests - SpecExists
// ============================================================================

func TestManager_SpecExists(t *testing.T) {
	manager, configStore, _ := createTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()

	t.Run("spec exists", func(t *testing.T) {
		configStore.AddSpec(&CredSpec{
			Name:   "existing-spec",
			Type:   TypeVaultToken,
			Source: "test-source",
			Config: NewConfig(map[string]string{}),
		})

		exists := manager.SpecExists(ctx, "existing-spec")
		assert.True(t, exists, "should return true for existing spec")
	})

	t.Run("spec does not exist", func(t *testing.T) {
		exists := manager.SpecExists(ctx, "nonexistent-spec")
		assert.False(t, exists, "should return false for nonexistent spec")
	})

	t.Run("nil config store", func(t *testing.T) {
		// Create manager with nil config store
		log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
		typeRegistry := NewTypeRegistry()
		driverRegistry := NewDriverRegistry(nil)

		managerWithNilStore, err := NewManager(typeRegistry, driverRegistry, nil, log)
		require.NoError(t, err)
		defer managerWithNilStore.Stop()

		// configStore is nil (passed to NewManager), so SpecResolver will handle nil gracefully
		exists := managerWithNilStore.SpecExists(ctx, "any-spec")
		assert.False(t, exists, "should return false when config store is nil")
	})
}

// ============================================================================
// Refresh-token write-back
// ============================================================================

func addRefreshSpecAndSource(configStore *mockConfigStore, refreshToken string) {
	configStore.AddSource(&CredSource{Name: "src", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "gh", Type: TypeVaultToken, Source: "src", Config: NewConfig(map[string]string{
		"auth_method": "authorization_code", "refresh_token": refreshToken,
	})})
}

func TestManager_WriteBack_StripsReservedKeyAndPersists(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	addRefreshSpecAndSource(configStore, "rt-old")

	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{
			"api_key":                          "at-new",
			RawRotatedRefreshTokenKey:          "rt-new",
			RawRotatedRefreshTokenExpiresAtKey: "2030-01-01T00:00:00Z",
		}, nil, time.Hour, "", nil
	}

	cred, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.NoError(t, err)

	// The reserved rotated-token keys must be stripped before parsing.
	_, leaked := cred.Data[RawRotatedRefreshTokenKey]
	assert.False(t, leaked, "reserved rotated-token key must not reach credential Data")
	_, leakedExp := cred.Data[RawRotatedRefreshTokenExpiresAtKey]
	assert.False(t, leakedExp, "reserved rotated-expiry key must not reach credential Data")
	assert.Equal(t, "at-new", cred.Data["api_key"])

	// The rotated token and its refreshed expiry are persisted into a fresh spec copy.
	require.Len(t, configStore.persisted, 1)
	assert.Equal(t, "rt-new", configStore.persisted[0].Config.Get("refresh_token"))
	assert.Equal(t, "2030-01-01T00:00:00Z", configStore.persisted[0].Config.Get("refresh_token_expires_at"))
}

func TestManager_WriteBack_RotatingWithoutExpiry_KeepsPriorExpiry(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	configStore.AddSource(&CredSource{Name: "src", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "gh", Type: TypeVaultToken, Source: "src", Config: NewConfig(map[string]string{
		"auth_method": "authorization_code", "refresh_token": "rt-old", "refresh_token_expires_at": "2027-01-01T00:00:00Z",
	})})

	// Rotates the token but surfaces no new expiry.
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"api_key": "at-new", RawRotatedRefreshTokenKey: "rt-new"}, nil, time.Hour, "", nil
	}

	_, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.NoError(t, err)

	require.Len(t, configStore.persisted, 1)
	assert.Equal(t, "rt-new", configStore.persisted[0].Config.Get("refresh_token"))
	// The prior expiry is left untouched rather than dropped or overwritten.
	assert.Equal(t, "2027-01-01T00:00:00Z", configStore.persisted[0].Config.Get("refresh_token_expires_at"))
}

func TestManager_WriteBack_NonRotating_NoPersist(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	addRefreshSpecAndSource(configStore, "rt-stable")

	// No reserved key → stable token, no write-back.
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"api_key": "at-1"}, nil, time.Hour, "", nil
	}

	_, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.NoError(t, err)
	assert.Empty(t, configStore.persisted, "non-rotating mint must not persist")
}

func TestManager_InvalidGrant_RetriesOnceWithReloadedSpec(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	addRefreshSpecAndSource(configStore, "rt-stale")

	// Cross-node rotation: attempt 1 reads this node's stale cache (rt-stale) and
	// is rejected; meanwhile another node rotated+persisted rt-fresh to shared
	// storage WITHOUT touching this node's cache. The retry must reload from
	// storage (not the cache) to pick up rt-fresh.
	var attempts int32
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		n := atomic.AddInt32(&attempts, 1)
		// Each attempt authenticates with a JWT of its own, as Release notes it.
		NoteAssertions(ctx, fmt.Sprintf("client-assertion-%d", n))
		if n == 1 {
			assert.Equal(t, "rt-stale", spec.Config.Get("refresh_token"))
			configStore.rotateOnOtherNode("gh", "rt-fresh") // storage advances; cache stays stale
			return nil, nil, 0, "", ErrRefreshTokenRejected
		}
		assert.Equal(t, "rt-fresh", spec.Config.Get("refresh_token"), "retry must reload from storage, bypassing the stale cache")
		return map[string]interface{}{"api_key": "at-ok"}, nil, time.Hour, "", nil
	}

	cred, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.NoError(t, err)
	assert.Equal(t, "at-ok", cred.Data["api_key"])
	assert.Equal(t, int32(2), atomic.LoadInt32(&attempts), "must mint exactly twice (one retry)")
	assert.Equal(t, []string{"client-assertion-2"}, cred.AssertionIDs, "the rejected attempt's JWT obtained nothing")
}

func TestManager_InvalidGrant_RetryFailsOnce_SurfacesError(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	addRefreshSpecAndSource(configStore, "rt-dead")

	var attempts int32
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		atomic.AddInt32(&attempts, 1)
		return nil, nil, 0, "", ErrRefreshTokenRejected // never recovers
	}

	_, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrRefreshTokenRejected))
	assert.Equal(t, int32(2), atomic.LoadInt32(&attempts), "retry is bounded to exactly one extra attempt")
}

func TestManager_WriteBack_PersistError_DoesNotFailIssuance(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()
	addRefreshSpecAndSource(configStore, "rt-old")

	configStore.persistFn = func(spec *CredSpec) error { return errors.New("storage down") }
	factory.driver.mintFunc = func(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"api_key": "at-new", RawRotatedRefreshTokenKey: "rt-new"}, nil, time.Hour, "", nil
	}

	// A persist failure must not fail issuance — the access token is still valid.
	cred, err := issueForTest(manager, createNamespaceContext(), "tok-1", "gh", time.Hour, nil)
	require.NoError(t, err)
	assert.Equal(t, "at-new", cred.Data["api_key"])
}

func TestManager_LockSpec_Mutex(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	unlock, err := manager.LockSpec(context.Background(), "ns-uuid", "gh")
	require.NoError(t, err)

	// A second lock for the same key blocks until unlock.
	locked := make(chan struct{})
	go func() {
		u2, e := manager.LockSpec(context.Background(), "ns-uuid", "gh")
		if e == nil {
			close(locked)
			u2()
		}
	}()
	select {
	case <-locked:
		t.Fatal("second LockSpec acquired while the first was held")
	case <-time.After(50 * time.Millisecond):
	}

	// A different key does not block.
	u3, err := manager.LockSpec(context.Background(), "ns-uuid", "other")
	require.NoError(t, err)
	u3()

	unlock()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("second LockSpec did not acquire after unlock")
	}
}

func TestManager_LockSpec_ContextCancel(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	unlock, err := manager.LockSpec(context.Background(), "ns-uuid", "gh")
	require.NoError(t, err)
	defer unlock()

	// A waiter whose context is cancelled must return an error, not block forever.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = manager.LockSpec(ctx, "ns-uuid", "gh")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestManager_LockSource(t *testing.T) {
	manager, _, _ := createTestManager(t)
	defer manager.Stop()

	unlock, err := manager.LockSource(context.Background(), "ns-uuid", "aws")
	require.NoError(t, err)

	// A second lock for the same source blocks until unlock.
	locked := make(chan struct{})
	go func() {
		u2, e := manager.LockSource(context.Background(), "ns-uuid", "aws")
		if e == nil {
			close(locked)
			u2()
		}
	}()
	select {
	case <-locked:
		t.Fatal("second LockSource acquired while the first was held")
	case <-time.After(50 * time.Millisecond):
	}

	// A spec lock of the same name is a different lock.
	u3, err := manager.LockSpec(context.Background(), "ns-uuid", "aws")
	require.NoError(t, err)
	u3()

	// A waiter whose context ends returns an error rather than blocking.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = manager.LockSource(ctx, "ns-uuid", "aws")
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	unlock()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("second LockSource did not acquire after unlock")
	}
}

// ============================================================================
// Token-exchange input tests
// ============================================================================

// exchangeDriverFactory builds a single exchangeDriver instance (defined in
// minting_service_test.go) so tests can observe its call count across issuances.
type exchangeDriverFactory struct {
	driver *exchangeDriver
}

func (f *exchangeDriverFactory) Type() string { return "exchange_src" }
func (f *exchangeDriverFactory) Create(config Config, log *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}
func (f *exchangeDriverFactory) ValidateConfig(config Config) error { return nil }
func (f *exchangeDriverFactory) SensitiveConfigFields() []string    { return nil }
func (f *exchangeDriverFactory) StoredSecrets(Config) []string      { return nil }
func (f *exchangeDriverFactory) InferCredentialType(_ Config) (string, error) {
	return "", fmt.Errorf("mock exchange driver cannot infer type")
}

// createExchangeTestManager builds a manager whose source driver implements
// ExchangeMinter, plus an exchange-enabled spec.
func createExchangeTestManager(t *testing.T) (*Manager, *exchangeDriverFactory) {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	typeRegistry := NewTypeRegistry()
	require.NoError(t, typeRegistry.Register(newMockCredentialType(TypeVaultToken, CategoryAPI)))

	driverRegistry := NewDriverRegistry(nil)
	factory := &exchangeDriverFactory{driver: &exchangeDriver{}}
	require.NoError(t, driverRegistry.RegisterFactory(factory))

	configStore := newMockConfigStore()
	configStore.AddSource(&CredSource{Name: "ex-source", Type: "exchange_src", Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{
		Name:   "ex-spec",
		Type:   TypeVaultToken,
		Source: "ex-source",
		Config: NewConfig(map[string]string{ConfigSubjectTokenSource: SourceUserIdentity}),
	})

	manager, err := NewManager(typeRegistry, driverRegistry, configStore, log)
	require.NoError(t, err)
	return manager, factory
}

func exchangeInputsFor(subject string) *ExchangeInputs {
	return &ExchangeInputs{
		SubjectToken:     subject,
		SubjectTokenType: TokenTypeJWT,
	}
}

// Two callers sharing one session token but supplying different subject tokens
// must get distinct credentials (no cross-caller leak), while a repeat of the
// same inputs is served from cache.
func TestManager_IssueCredential_ExchangeInputs_DistinctCache(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	const sharedToken = "shared-session-token"
	inA := exchangeInputsFor("subject-A")
	inB := exchangeInputsFor("subject-B")

	credA1, err := issueForTest(manager, ctx, sharedToken, "ex-spec", time.Hour, inA)
	require.NoError(t, err)
	credA2, err := issueForTest(manager, ctx, sharedToken, "ex-spec", time.Hour, inA)
	require.NoError(t, err)
	credB, err := issueForTest(manager, ctx, sharedToken, "ex-spec", time.Hour, inB)
	require.NoError(t, err)

	// Same inputs → cached (one mint); different inputs → separate credential.
	assert.Equal(t, credA1.CredentialID, credA2.CredentialID, "identical inputs should hit cache")
	assert.NotEqual(t, credA1.CredentialID, credB.CredentialID, "distinct inputs must not share a credential")
	assert.Equal(t, "subject-A", credA1.Data["username"])
	assert.Equal(t, "subject-B", credB.Data["username"])
	assert.Equal(t, int32(2), factory.driver.exchangeCount.Load(), "expected exactly two mints (A once, B once)")
}

// A spec that carries exchange inputs but whose driver is not an ExchangeMinter
// must fail closed, and nothing may be cached (a retry still errors).
func TestManager_IssueCredential_ExchangeInputs_NonExchangeDriver(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	_, err := issueForTest(manager, ctx, "tok", "test-spec", time.Hour, exchangeInputsFor("s"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not accept token-exchange inputs")

	// Nothing should have been cached; a retry must error again (not serve a stale entry).
	_, err = issueForTest(manager, ctx, "tok", "test-spec", time.Hour, exchangeInputsFor("s"))
	require.Error(t, err)
	assert.Equal(t, int32(0), factory.driver.mintCalls.Load(), "plain mint must never run for exchange inputs")
}

// lazyExchangeInputsFor builds exchange inputs whose subject token is minted
// lazily (as warden_identity does), incrementing mintCount each time the closure
// actually runs. Each call returns a fresh struct, mirroring per-request
// construction, while sharing the counter.
func lazyExchangeInputsFor(cacheIdentity, token string, mintCount *atomic.Int32) *ExchangeInputs {
	return &ExchangeInputs{
		SubjectTokenType:     TokenTypeJWT,
		SubjectCacheIdentity: cacheIdentity,
		ResolveSubjectToken: func(context.Context) (string, error) {
			mintCount.Add(1)
			return token, nil
		},
	}
}

// A lazily-resolved subject token is minted exactly once on a cache miss and the
// resolved bytes reach the driver; a subsequent request for the same identity is
// served from cache with ZERO further mints or exchanges. This is the whole point
// of deferring the mint.
func TestManager_IssueCredential_LazySubject_MintOnMissZeroOnHit(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	var mintCount atomic.Int32

	cred1, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour,
		lazyExchangeInputsFor("id-alice", "assertion-1", &mintCount))
	require.NoError(t, err)
	assert.Equal(t, int32(1), mintCount.Load(), "a cache miss must mint exactly once")
	assert.Equal(t, "assertion-1", cred1.Data["username"], "the resolved token must reach the driver")

	// Fresh inputs (per-request), same identity → cache hit.
	cred2, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour,
		lazyExchangeInputsFor("id-alice", "assertion-2", &mintCount))
	require.NoError(t, err)
	assert.Equal(t, cred1.CredentialID, cred2.CredentialID, "same identity must hit cache")
	assert.Equal(t, int32(1), mintCount.Load(), "a cache HIT must not mint")
	assert.Equal(t, int32(1), factory.driver.exchangeCount.Load(), "a cache HIT must not exchange")
}

// A lazily-resolved ACTOR token (warden_identity delegation) is minted exactly
// once on a cache miss, the resolved bytes reach the driver alongside the eager
// user_identity subject, and a subsequent request for the same identity is served from
// cache with no further actor mint or exchange.
func TestManager_IssueCredential_LazyActor_MintOnMissZeroOnHit(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	var actorMint atomic.Int32
	makeInputs := func(actorTok string) *ExchangeInputs {
		return &ExchangeInputs{
			// Eager user_identity subject paired with a lazy warden_identity actor.
			SubjectToken:       "eyJ.user",
			SubjectTokenType:   TokenTypeJWT,
			ActorTokenType:     TokenTypeJWT,
			ActorCacheIdentity: "wid:agent\x00aud",
			ResolveActorToken: func(context.Context) (string, error) {
				actorMint.Add(1)
				return actorTok, nil
			},
		}
	}

	cred1, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, makeInputs("actor-1"))
	require.NoError(t, err)
	assert.Equal(t, int32(1), actorMint.Load(), "a cache miss must mint the actor exactly once")
	assert.Equal(t, "actor-1", factory.driver.gotInputs.ActorToken, "the resolved actor token must reach the driver")
	assert.Equal(t, "eyJ.user", cred1.Data["username"], "the eager subject reaches the driver unchanged")

	// Fresh inputs (per-request), same identity → cache hit, no further work.
	cred2, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, makeInputs("actor-2"))
	require.NoError(t, err)
	assert.Equal(t, cred1.CredentialID, cred2.CredentialID, "same identity must hit cache")
	assert.Equal(t, int32(1), actorMint.Load(), "a cache HIT must not mint the actor")
	assert.Equal(t, int32(1), factory.driver.exchangeCount.Load(), "a cache HIT must not exchange")
}

// Distinct identities must not share a cached credential, and each mints once.
func TestManager_IssueCredential_LazySubject_DistinctIdentities(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	var mintCount atomic.Int32

	credA, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour,
		lazyExchangeInputsFor("id-alice", "assertion-A", &mintCount))
	require.NoError(t, err)
	credB, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour,
		lazyExchangeInputsFor("id-bob", "assertion-B", &mintCount))
	require.NoError(t, err)

	assert.NotEqual(t, credA.CredentialID, credB.CredentialID, "distinct identities must not share a credential")
	assert.Equal(t, int32(2), mintCount.Load(), "each distinct identity mints once")
	assert.Equal(t, int32(2), factory.driver.exchangeCount.Load())
}

// A burst of N concurrent misses for the same identity is coalesced by
// singleflight into a SINGLE mint and a single exchange; all callers share one
// credential.
func TestManager_IssueCredential_LazySubject_SingleflightCoalesces(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	var mintCount atomic.Int32

	const N = 10
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]*Credential, N)
	errs := make([]error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			in := &ExchangeInputs{
				SubjectTokenType:     TokenTypeJWT,
				SubjectCacheIdentity: "id-shared",
				ResolveSubjectToken: func(context.Context) (string, error) {
					mintCount.Add(1)
					time.Sleep(20 * time.Millisecond) // widen the singleflight window
					return "assertion-shared", nil
				},
			}
			<-start
			results[i], errs[i] = issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, in)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < N; i++ {
		require.NoError(t, errs[i])
	}
	id0 := results[0].CredentialID
	for i := 1; i < N; i++ {
		assert.Equal(t, id0, results[i].CredentialID, "all coalesced callers must share one credential")
	}
	assert.Equal(t, int32(1), mintCount.Load(), "N concurrent misses must mint once")
	assert.Equal(t, int32(1), factory.driver.exchangeCount.Load(), "N concurrent misses must exchange once")
}

// blockingSubjectInputs resolves its subject only once release is closed, and fails
// as a real resolver would if the context it was given is done by then.
func blockingSubjectInputs(entered chan<- struct{}, release <-chan struct{}, mints *atomic.Int32) *ExchangeInputs {
	return &ExchangeInputs{
		SubjectTokenType:     TokenTypeJWT,
		SubjectCacheIdentity: "id-shared",
		ResolveSubjectToken: func(ctx context.Context) (string, error) {
			mints.Add(1)
			entered <- struct{}{}
			<-release
			if err := ctx.Err(); err != nil {
				return "", err
			}
			return "assertion-shared", nil
		},
	}
}

// within waits for ch, failing the test instead of hanging when a caller that
// should have returned is still stuck.
func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// releaser closes release once, from the test or its cleanup, so a goroutine left
// blocked by a failing assertion is freed rather than leaked into later tests.
func releaser(t *testing.T) (chan struct{}, func()) {
	release := make(chan struct{})
	var once sync.Once
	closeRelease := func() { once.Do(func() { close(release) }) }
	t.Cleanup(closeRelease)
	return release, closeRelease
}

// Coalesced callers share one mint, so the caller that happened to start it must
// not decide the outcome for the rest: its client going away fails only itself.
// The mint completes, the waiting caller gets the credential, and it is cached.
func TestManager_IssueCredential_LeaderCancellationDoesNotFailFollowers(t *testing.T) {
	manager, _ := createExchangeTestManager(t)
	defer manager.Stop()
	ctx := createNamespaceContext()

	var mints atomic.Int32
	entered := make(chan struct{}, 2)
	release, closeRelease := releaser(t)

	leaderCtx, cancelLeader := context.WithCancel(ctx)
	leaderErr := make(chan error, 1)
	go func() {
		_, err := issueForTest(manager, leaderCtx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
		leaderErr <- err
	}()
	within(t, entered, "the leader to start the mint")

	follower := make(chan *Credential, 1)
	go func() {
		cred, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
		assert.NoError(t, err)
		follower <- cred
	}()
	time.Sleep(50 * time.Millisecond) // let the follower join the flight

	cancelLeader()
	assert.ErrorIs(t, within(t, leaderErr, "the cancelled leader to return"), context.Canceled,
		"the leader stops waiting when its own context ends")
	closeRelease()

	cred := within(t, follower, "the follower's credential")
	require.NotNil(t, cred, "the follower must get the credential the shared mint produced")
	assert.EqualValues(t, 1, mints.Load(), "one mint served both")

	again, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
	require.NoError(t, err)
	assert.Equal(t, cred.CredentialID, again.CredentialID, "the shared mint's credential was cached")
}

// A mint runs detached from every request waiting on it, so it is the manager
// stopping — at seal or step-down — that has to end it.
func TestManager_IssueCredential_StopEndsAMintInFlight(t *testing.T) {
	manager, _ := createExchangeTestManager(t)
	ctx := createNamespaceContext()

	var mints atomic.Int32
	entered := make(chan struct{}, 1)
	release, closeRelease := releaser(t)
	result := make(chan error, 1)
	go func() {
		_, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
		result <- err
	}()
	within(t, entered, "the mint to start")

	manager.Stop()
	closeRelease()
	assert.ErrorIs(t, within(t, result, "the stopped mint to end"), context.Canceled)
}

// A caller that gives up stops waiting at once, and the mint it joined carries on
// for the caller that started it.
func TestManager_IssueCredential_FollowerCancellationReturnsPromptly(t *testing.T) {
	manager, _ := createExchangeTestManager(t)
	defer manager.Stop()
	ctx := createNamespaceContext()

	var mints atomic.Int32
	entered := make(chan struct{}, 2)
	release, closeRelease := releaser(t)

	leader := make(chan error, 1)
	go func() {
		_, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
		leader <- err
	}()
	within(t, entered, "the leader to start the mint")

	followerCtx, cancelFollower := context.WithCancel(ctx)
	cancelFollower()
	followerErr := make(chan error, 1)
	go func() {
		_, err := issueForTest(manager, followerCtx, "tok", "ex-spec", time.Hour, blockingSubjectInputs(entered, release, &mints))
		followerErr <- err
	}()
	assert.ErrorIs(t, within(t, followerErr, "the cancelled follower to return"), context.Canceled)

	closeRelease()
	require.NoError(t, within(t, leader, "the leader's mint"))
	assert.EqualValues(t, 1, mints.Load())
}

// A JWT a mint signs is recorded as signed for the request that started the
// mint: its origin reaches the mint's context, whoever waits on the mint and
// whether or not the starter still does. A caller with no origin signs for no
// request.
func TestManager_IssueCredential_MintCarriesTheStartersOrigin(t *testing.T) {
	manager, _ := createExchangeTestManager(t)
	defer manager.Stop()
	ctx := createNamespaceContext()

	type request struct{ id string }
	starter, waiter := &request{"starter"}, &request{"waiter"}

	entered := make(chan struct{}, 2)
	release, closeRelease := releaser(t)
	seen := make(chan any, 2)
	inputs := func() *ExchangeInputs {
		return &ExchangeInputs{
			SubjectTokenType:     TokenTypeJWT,
			SubjectCacheIdentity: "id-shared",
			ResolveSubjectToken: func(ctx context.Context) (string, error) {
				entered <- struct{}{}
				<-release
				seen <- AssertionOrigin(ctx)
				return "assertion", nil
			},
		}
	}

	starterCtx, starterGone := context.WithCancel(ctx)
	go func() {
		_, _ = manager.IssueCredential(starterCtx, Caller{TokenID: "tok", TokenTTL: time.Hour, Origin: starter}, "ex-spec", inputs())
	}()
	within(t, entered, "the starter to start the mint")

	waited := make(chan error, 1)
	go func() {
		_, err := manager.IssueCredential(ctx, Caller{TokenID: "tok", TokenTTL: time.Hour, Origin: waiter}, "ex-spec", inputs())
		waited <- err
	}()
	time.Sleep(50 * time.Millisecond) // let the waiter join the flight

	starterGone()
	closeRelease()
	require.NoError(t, within(t, waited, "the waiter's credential"))
	assert.Same(t, starter, within(t, seen, "the mint's origin"), "the starter's request, after it stopped waiting")

	_, err := manager.IssueCredential(ctx, Caller{TokenID: "other", TokenTTL: time.Hour}, "ex-spec", inputs())
	require.NoError(t, err)
	assert.Nil(t, within(t, seen, "the mint's origin"), "a caller with no origin signs for no request")
}

// A credential names the JWTs signed to obtain it, and every caller it serves
// reads the same names: the request that started the mint, those that joined
// it, and the cache hits after. Mints for different callers, run at once, name
// their own JWTs only, and a mint that failed leaves nothing to the next.
func TestManager_IssueCredential_NamesTheAssertionsItSigned(t *testing.T) {
	manager, _ := createExchangeTestManager(t)
	defer manager.Stop()
	ctx := createNamespaceContext()

	// signs signs a JWT whose id is id, noted as Release notes it.
	signs := func(id string) func(context.Context) (string, error) {
		return func(ctx context.Context) (string, error) {
			NoteAssertions(ctx, id)
			return "jwt-" + id, nil
		}
	}

	t.Run("the starter, the callers that joined and the cache hits", func(t *testing.T) {
		// In a bubble, synctest.Wait returns only once the other caller waits on
		// the mint: it joined, rather than arriving after and hitting the cache.
		synctest.Test(t, func(t *testing.T) {
			manager, _ := createExchangeTestManager(t)
			defer manager.Stop()
			var mints atomic.Int32
			release := make(chan struct{})
			inputs := func() *ExchangeInputs {
				return &ExchangeInputs{
					SubjectTokenType:     TokenTypeJWT,
					SubjectCacheIdentity: "id-shared",
					ResolveSubjectToken: func(ctx context.Context) (string, error) {
						mints.Add(1)
						<-release
						return signs("jti-shared")(ctx)
					},
				}
			}
			caller := Caller{TokenID: "tok-shared", TokenTTL: time.Hour}
			served := make(chan *Credential, 2)
			for range 2 {
				go func() {
					cred, err := manager.IssueCredential(ctx, caller, "ex-spec", inputs())
					assert.NoError(t, err)
					served <- cred
				}()
			}
			synctest.Wait()
			require.Equal(t, int32(1), mints.Load(), "precondition: one mint, the other caller joined it")
			close(release)

			starter, joined := <-served, <-served
			require.NotNil(t, starter)
			require.NotNil(t, joined)
			require.Equal(t, []string{"jti-shared"}, starter.AssertionIDs)
			assert.Same(t, &starter.AssertionIDs[0], &joined.AssertionIDs[0], "one list, shared")

			hit, err := manager.IssueCredential(ctx, caller, "ex-spec", inputs())
			require.NoError(t, err)
			require.Equal(t, int32(1), mints.Load(), "precondition: the cache served it")
			require.Equal(t, []string{"jti-shared"}, hit.AssertionIDs)
			assert.Same(t, &starter.AssertionIDs[0], &hit.AssertionIDs[0], "a cache hit reads the same list")
		})
	})

	t.Run("mints run at once", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id := fmt.Sprintf("jti-%d", i)
				cred, err := manager.IssueCredential(ctx, Caller{TokenID: "tok-" + id, TokenTTL: time.Hour}, "ex-spec",
					&ExchangeInputs{SubjectTokenType: TokenTypeJWT, SubjectCacheIdentity: id, ResolveSubjectToken: signs(id)})
				if assert.NoError(t, err) {
					assert.Equal(t, []string{id}, cred.AssertionIDs)
				}
			}()
		}
		wg.Wait()
	})

	t.Run("a failed mint", func(t *testing.T) {
		var actors atomic.Int32
		inputs := func(id string) *ExchangeInputs {
			return &ExchangeInputs{
				SubjectTokenType:     TokenTypeJWT,
				SubjectCacheIdentity: "id-retried",
				ResolveSubjectToken:  signs(id),
				ActorTokenType:       TokenTypeJWT,
				ActorCacheIdentity:   "actor-retried",
				ResolveActorToken: func(context.Context) (string, error) {
					if actors.Add(1) == 1 {
						return "", errors.New("actor unavailable")
					}
					return "actor", nil
				},
			}
		}
		caller := Caller{TokenID: "tok-retried", TokenTTL: time.Hour}
		_, err := manager.IssueCredential(ctx, caller, "ex-spec", inputs("jti-lost"))
		require.Error(t, err)
		cred, err := manager.IssueCredential(ctx, caller, "ex-spec", inputs("jti-kept"))
		require.NoError(t, err)
		assert.Equal(t, []string{"jti-kept"}, cred.AssertionIDs)
	})
}

// assertionRecorder records what it is handed, and the namespace it is handed
// it in, or refuses it with err. With unbuilt, it refuses it as a recorder
// that could not build the entry: with no id.
type assertionRecorder struct {
	err        error
	unbuilt    bool
	got        []*SignedAssertion
	namespaces []*namespace.Namespace
}

func (r *assertionRecorder) RecordAssertion(ctx context.Context, a *SignedAssertion) (string, error) {
	r.got = append(r.got, a)
	ns, _ := namespace.FromContext(ctx)
	r.namespaces = append(r.namespaces, ns)
	if r.unbuilt {
		return "", r.err
	}
	return "assertion-id", r.err
}

// Release hands a JWT out once its entry is recorded. One whose entry no device
// took is withheld, unless it was signed with no request under a named
// trigger: that one is sent all the same, with a warning and a count. A gate
// nobody built hands out nothing.
func TestAssertionGate_Release(t *testing.T) {
	type request struct{ id string }
	origin := &request{"req-1"}
	deviceDown := errors.New("device down")

	cases := []struct {
		name       string
		recordErr  error
		origin     any
		trigger    string
		wantJWT    string
		wantErr    bool
		wantTrig   string
		wantCounts []string
	}{
		{name: "recorded for a request", origin: origin, wantJWT: "signed.jwt.value"},
		{name: "recorded with no request", trigger: TriggerRotation, wantJWT: "signed.jwt.value", wantTrig: TriggerRotation},
		{name: "a request outranks a trigger", origin: origin, trigger: TriggerRotation, wantJWT: "signed.jwt.value"},
		{name: "unrecorded for a request", recordErr: deviceDown, origin: origin, wantErr: true},
		{name: "unrecorded with no request", recordErr: deviceDown, trigger: TriggerRotation, wantJWT: "signed.jwt.value",
			wantTrig: TriggerRotation, wantCounts: []string{TriggerRotation}},
		{name: "unrecorded with neither a request nor a trigger", recordErr: deviceDown, wantErr: true},
		{name: "unrecorded for a request, under a trigger", recordErr: deviceDown, origin: origin, trigger: TriggerRotation, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
				logger.GatedWriterConfig{InitialState: logger.GateOpen})
			rec := &assertionRecorder{err: tc.recordErr}
			gate := NewAssertionGate(rec, log)
			var counts []string
			gate.countUnrecorded = func(trigger string) { counts = append(counts, trigger) }

			a := &SignedAssertion{Kind: AssertionKindClient, SourceName: "idp", JWT: opaque.New("signed.jwt.value")}
			ctx := WithAssertionTrigger(WithAssertionOrigin(context.Background(), tc.origin), tc.trigger)
			ctx, scope := WithAssertionScope(ctx, "idp-spec")
			jwt, err := gate.Release(ctx, a)

			assert.Equal(t, tc.wantJWT, jwt)
			if tc.wantErr {
				assert.ErrorIs(t, err, ErrAssertionNotRecorded)
				assert.ErrorIs(t, err, deviceDown)
				assert.Nil(t, scope.IDs(), "a JWT withheld is noted nowhere")
			} else {
				assert.NoError(t, err)
				assert.Equal(t, []string{"assertion-id"}, scope.IDs(), "a JWT handed out is noted on its scope")
			}
			require.Len(t, rec.got, 1)
			assert.Equal(t, tc.origin, rec.got[0].Origin, "the recorder sees the request the JWT is signed for")
			assert.Equal(t, tc.wantTrig, rec.got[0].Trigger)
			assert.Equal(t, "idp-spec", rec.got[0].SpecName, "signed for the spec of its scope")
			assert.Equal(t, tc.wantCounts, counts)
			if tc.wantCounts != nil {
				assert.Contains(t, logs.String(), "no audit device recorded it")
				assert.Contains(t, logs.String(), "assertion-id")
				assert.NotContains(t, logs.String(), "signed.jwt.value")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}

	t.Run("an entry that could not be built", func(t *testing.T) {
		gate := NewAssertionGate(&assertionRecorder{err: errors.New("bad claims"), unbuilt: true}, nil)
		gate.countUnrecorded = func(string) {}
		ctx, scope := WithAssertionScope(WithAssertionTrigger(context.Background(), TriggerRotation), "")
		jwt, err := gate.Release(ctx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("signed.jwt.value")})
		require.NoError(t, err)
		assert.Equal(t, "signed.jwt.value", jwt, "sent all the same: it was signed with no request")
		assert.Nil(t, scope.IDs(), "no id to name")
	})

	t.Run("no gate", func(t *testing.T) {
		for _, gate := range []*AssertionGate{nil, NewAssertionGate(nil, nil)} {
			jwt, err := gate.Release(context.Background(), &SignedAssertion{JWT: opaque.New("signed.jwt.value")})
			assert.Empty(t, jwt)
			assert.ErrorIs(t, err, ErrAssertionNotRecorded)
		}
	})
}

// A gate bound to a source records what a driver of that source signs as signed
// for it, and for the spec of the scope it is signed in, unless the signer named
// others. A driver built with no gate signs nothing.
func TestBoundGate_Release(t *testing.T) {
	rec := &assertionRecorder{}
	gate := NewAssertionGate(rec, nil).Bind("idp", nil)
	ctx, scope := WithAssertionScope(WithAssertionOrigin(context.Background(), "req-1"), "as-agent")

	jwt, err := gate.Release(ctx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("client.jwt")})
	require.NoError(t, err)
	assert.Equal(t, "client.jwt", jwt)
	_, err = gate.Release(ctx, &SignedAssertion{Kind: AssertionKindClient, SpecName: "own-spec", SourceName: "own-source", JWT: opaque.New("other.jwt")})
	require.NoError(t, err)

	require.Len(t, rec.got, 2)
	assert.Equal(t, "idp", rec.got[0].SourceName)
	assert.Equal(t, "as-agent", rec.got[0].SpecName)
	assert.Equal(t, "req-1", rec.got[0].Origin)
	assert.Equal(t, "own-source", rec.got[1].SourceName, "the signer's own names stand")
	assert.Equal(t, "own-spec", rec.got[1].SpecName)
	assert.Equal(t, []string{"assertion-id", "assertion-id"}, scope.IDs())

	var unbound *BoundGate
	jwt, err = unbound.Release(ctx, &SignedAssertion{JWT: opaque.New("client.jwt")})
	assert.Empty(t, jwt)
	assert.ErrorIs(t, err, ErrAssertionNotRecorded)
	assert.Nil(t, (*AssertionGate)(nil).Bind("idp", nil), "a registry with no gate binds none")
}

// A JWT a driver signs with no namespace on its context, as a check that takes
// no context does, is signed in the namespace of the driver's source. A
// namespace on the context stands.
func TestBoundGate_ReleaseInTheSourceNamespace(t *testing.T) {
	teamA := &namespace.Namespace{ID: "ns-team-a", Path: "team-a/"}
	teamB := &namespace.Namespace{ID: "ns-team-b", Path: "team-b/"}
	rec := &assertionRecorder{}
	gate := NewAssertionGate(rec, nil).Bind("idp", teamA)
	bare := WithAssertionTrigger(context.Background(), TriggerRotation)

	_, err := gate.Release(bare, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("a.jwt")})
	require.NoError(t, err)
	_, err = gate.Release(namespace.ContextWithNamespace(bare, teamB), &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("b.jwt")})
	require.NoError(t, err)
	_, err = NewAssertionGate(rec, nil).Bind("idp", nil).Release(bare, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("c.jwt")})
	require.NoError(t, err)

	require.Len(t, rec.namespaces, 3)
	assert.Same(t, teamA, rec.namespaces[0])
	assert.Same(t, teamB, rec.namespaces[1])
	assert.Nil(t, rec.namespaces[2], "a gate bound in no namespace adds none")
}

// A flight that signs is shared among callers whose signing is audited alike:
// those with a request, or those with none, whatever their trigger.
func TestSigningClass(t *testing.T) {
	rotation := WithAssertionTrigger(context.Background(), TriggerRotation)
	request := WithAssertionOrigin(rotation, "req-1")

	assert.Equal(t, "request", SigningClass(request))
	assert.Equal(t, "background", SigningClass(rotation))
	assert.Equal(t, "background", SigningClass(context.Background()))
	assert.Equal(t, "background", SigningClass(withoutAssertionOrigin(request)), "a driver build is done for no request")
}

// A scope collects the ids noted under its context, in order. A scope opened
// under it takes what is noted there instead. What IDs returned never changes
// after, whatever is noted or rewound. With no scope, nothing is collected.
func TestAssertionScope(t *testing.T) {
	NoteAssertions(context.Background(), "nowhere") // no scope: nothing to note on

	ctx, outer := WithAssertionScope(context.Background(), "consumer")
	assert.Nil(t, outer.IDs(), "no id yet")
	NoteAssertions(ctx, "a")
	NoteAssertions(ctx) // nothing to note

	inner, scope := WithAssertionScope(ctx, "secret")
	NoteAssertions(inner, "inner")
	assert.Same(t, scope, AssertionScopeFrom(inner))
	assert.Equal(t, "secret", scope.Spec())
	assert.Equal(t, "consumer", AssertionScopeFrom(ctx).Spec(), "the scope a context carries is left as it was")
	assert.Equal(t, []string{"inner"}, scope.IDs())

	mark := outer.Mark()
	NoteAssertions(ctx, "b", "c")
	published := outer.IDs()
	assert.Equal(t, []string{"a", "b", "c"}, published)

	outer.Rewind(mark)
	NoteAssertions(ctx, "d")
	assert.Equal(t, []string{"a", "d"}, outer.IDs(), "a retried attempt's ids are forgotten")
	assert.Equal(t, []string{"a", "b", "c"}, published, "ids returned before are left as they were")

	outer.Rewind(10) // past the end: nothing to forget
	assert.Equal(t, []string{"a", "d"}, outer.IDs())

	var none *AssertionScope
	assert.Nil(t, none.IDs())
	assert.Zero(t, none.Mark())
	assert.Empty(t, none.Spec())
	none.Rewind(0)
	assert.Nil(t, AssertionScopeFrom(context.Background()))

	// A flight's work signs for its starter's spec, on a scope of its own.
	flightCtx, child := WithChildScope(ctx)
	NoteAssertions(flightCtx, "flight")
	assert.Equal(t, "consumer", child.Spec())
	assert.Equal(t, []string{"flight"}, child.IDs())
	assert.Equal(t, []string{"a", "d"}, outer.IDs(), "the flight wrote into its starter's scope")
	_, orphan := WithChildScope(context.Background())
	assert.Empty(t, orphan.Spec())
}

// A signed assertion, printed or encoded any way a log line or a failing test
// would, never shows its JWT or its claims.
func TestSignedAssertion_NeverPrintsItsJWT(t *testing.T) {
	a := &SignedAssertion{
		Kind:   AssertionKindIdentity,
		JWT:    opaque.New("SECRET-JWT"),
		Claims: opaque.New(map[string]any{"warden_metadata": map[string]string{"team": "SECRET-CLAIM"}}),
	}
	enc, err := json.Marshal(a)
	require.NoError(t, err)
	for _, out := range []string{
		fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a), fmt.Sprintf("%#v", a),
		fmt.Sprintf("%v", *a), fmt.Sprintf("%+v", []any{a}), string(enc),
	} {
		assert.NotContains(t, out, "SECRET")
	}
}

// A failure inside the lazy mint must surface as an error, must NOT invoke the
// driver, and must NOT be cached — the next request retries cleanly.
func TestManager_IssueCredential_LazySubject_ResolveErrorNotCached(t *testing.T) {
	manager, factory := createExchangeTestManager(t)
	defer manager.Stop()

	ctx := createNamespaceContext()
	var calls atomic.Int32
	makeInputs := func() *ExchangeInputs {
		return &ExchangeInputs{
			SubjectTokenType:     TokenTypeJWT,
			SubjectCacheIdentity: "id-alice",
			ResolveSubjectToken: func(context.Context) (string, error) {
				if calls.Add(1) == 1 {
					return "", fmt.Errorf("mint boom")
				}
				return "assertion-ok", nil
			},
		}
	}

	_, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, makeInputs())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to resolve subject token")
	assert.Equal(t, int32(0), factory.driver.exchangeCount.Load(), "driver must not run when the mint fails")

	// The error was not cached: a retry re-runs the closure and succeeds.
	cred, err := issueForTest(manager, ctx, "tok", "ex-spec", time.Hour, makeInputs())
	require.NoError(t, err)
	assert.Equal(t, "assertion-ok", cred.Data["username"])
	assert.Equal(t, int32(1), factory.driver.exchangeCount.Load())
}

// TestManager_IssueCredential_PerUserCacheDimension verifies the ":u:" cache
// dimension: two users sharing one agent session token get isolated credentials,
// the same user hits cache, and a no-user caller keys distinctly (byte-identical
// to the pre-feature key).
func TestManager_IssueCredential_PerUserCacheDimension(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	const agentTok = "shared-agent-token"
	callerA := Caller{TokenID: agentTok, TokenTTL: time.Hour, User: &UserContext{TokenID: "user-A-tok", TokenTTL: time.Hour}}
	callerB := Caller{TokenID: agentTok, TokenTTL: time.Hour, User: &UserContext{TokenID: "user-B-tok", TokenTTL: time.Hour}}

	// Same user token → cache hit (one mint).
	credA1, err := manager.IssueCredential(ctx, callerA, "test-spec", nil)
	require.NoError(t, err)
	credA2, err := manager.IssueCredential(ctx, callerA, "test-spec", nil)
	require.NoError(t, err)
	assert.Equal(t, credA1.CredentialID, credA2.CredentialID, "same user token should hit cache")

	// Different user token on the SAME agent token → isolated credential.
	credB, err := manager.IssueCredential(ctx, callerB, "test-spec", nil)
	require.NoError(t, err)
	assert.NotEqual(t, credA1.CredentialID, credB.CredentialID, "distinct user token must not share a credential")

	// No user principal → keyed without the ":u:" dimension, distinct again.
	credNoUser, err := manager.IssueCredential(ctx, Caller{TokenID: agentTok, TokenTTL: time.Hour}, "test-spec", nil)
	require.NoError(t, err)
	assert.NotEqual(t, credA1.CredentialID, credNoUser.CredentialID, "a no-user caller must not reuse a user-scoped entry")

	assert.Equal(t, int32(3), factory.driver.mintCalls.Load(), "three distinct cache keys → three mints")
}

// TestManager_IssueCredential_EntityCacheDimension verifies the ":e:" cache
// dimension. A native identity moved from entity A to entity B keeps its token id,
// so without it B would be served what was minted as A — for a spec templated on
// {{agent.entity_id}}, A's secret. The same entity hits cache, and a caller no
// entity claims keys distinctly again.
func TestManager_IssueCredential_EntityCacheDimension(t *testing.T) {
	manager, configStore, factory := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "test-source", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "test-spec", Type: TypeVaultToken, Source: "test-source", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	const nativeTok = "one-native-identity"
	asA := Caller{TokenID: nativeTok, TokenTTL: time.Hour, EntityID: "entity-a"}
	asB := Caller{TokenID: nativeTok, TokenTTL: time.Hour, EntityID: "entity-b"}

	credA1, err := manager.IssueCredential(ctx, asA, "test-spec", nil)
	require.NoError(t, err)
	credA2, err := manager.IssueCredential(ctx, asA, "test-spec", nil)
	require.NoError(t, err)
	assert.Equal(t, credA1.CredentialID, credA2.CredentialID, "the same entity should hit cache")

	credB, err := manager.IssueCredential(ctx, asB, "test-spec", nil)
	require.NoError(t, err)
	assert.NotEqual(t, credA1.CredentialID, credB.CredentialID, "a moved identity must not reuse the previous entity's credential")

	credUnclaimed, err := manager.IssueCredential(ctx, Caller{TokenID: nativeTok, TokenTTL: time.Hour}, "test-spec", nil)
	require.NoError(t, err)
	assert.NotEqual(t, credA1.CredentialID, credUnclaimed.CredentialID, "an unclaimed caller must not reuse an entity-scoped entry")

	assert.Equal(t, int32(3), factory.driver.mintCalls.Load(), "three distinct cache keys → three mints")
}

// TestChainedSecretCacheKey_AgentClaimsDimension pins the invariant the templating
// feature depends on: anything that can select which secret is fetched has to key
// the entry that answers for it.
//
// The fingerprint alone does not cover the agent's claims. Where the subject is the
// agent's raw token it hashes the token bytes, but the claims are derived from those
// bytes AND the auth role's mapping — so one token under two roles yields two claim
// sets behind one fingerprint. Without the ":a:" dimension those two share an entry
// and one is served the other's secret.
func TestChainedSecretCacheKey_AgentClaimsDimension(t *testing.T) {
	caller := Caller{TokenID: "agent-token"}
	base := func(agentClaims map[string]string) *ExchangeInputs {
		return &ExchangeInputs{
			SubjectToken:     "the.same.jwt",
			SubjectTokenType: TokenTypeJWT,
			AgentClaims:      agentClaims,
		}
	}

	t.Run("same token, different resolved claims, different keys", func(t *testing.T) {
		viaRoleA := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "build-runner"}))
		viaRoleB := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "deploy-bot"}))

		require.NotEmpty(t, viaRoleA)
		assert.NotEqual(t, viaRoleA, viaRoleB,
			"one token presented under two roles resolves two principals; sharing a key would serve one the other's secret")
	})

	t.Run("same claims give the same key", func(t *testing.T) {
		first := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "a", "team": "platform"}))
		second := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"team": "platform", "sub": "a"}))
		assert.Equal(t, first, second, "map iteration order must not change the key")
	})

	t.Run("a metadata claim changing moves the key", func(t *testing.T) {
		before := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "a", "team": "platform"}))
		after := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "a", "team": "infra"}))
		assert.NotEqual(t, before, after)
	})

	t.Run("no agent claims keeps the key byte-identical", func(t *testing.T) {
		withNone := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(nil))
		legacy := "chainsecret:ns:ref:s:" + testRefFP + ":" + base(nil).Fingerprint()
		assert.Equal(t, legacy, withNone,
			"a spec not carrying agent claims must not have its cache key perturbed")
	})
}

// A native identity moved from one entity to another keeps its token and its
// subject, so only the entity tells the two apart: the chained entry is keyed on
// it, with or without agent claims, and a caller no entity claims keeps the key
// it had before entities keyed anything.
func TestChainedSecretCacheKey_EntityDimension(t *testing.T) {
	inputs := func(claims map[string]string) *ExchangeInputs {
		return &ExchangeInputs{SubjectToken: "the.same.jwt", SubjectTokenType: TokenTypeJWT, AgentClaims: claims}
	}
	claims := map[string]string{"sub": "build-runner"}

	asA := chainedSecretCacheKey("ns", "ref", testRefFP, Caller{TokenID: "t", EntityID: "entity-a"}, inputs(claims))
	asB := chainedSecretCacheKey("ns", "ref", testRefFP, Caller{TokenID: "t", EntityID: "entity-b"}, inputs(claims))
	require.NotEmpty(t, asA)
	assert.NotEqual(t, asA, asB, "one native identity under two entities must not share an entry")

	noClaimsA := chainedSecretCacheKey("ns", "ref", testRefFP, Caller{TokenID: "t", EntityID: "entity-a"}, inputs(nil))
	noClaimsB := chainedSecretCacheKey("ns", "ref", testRefFP, Caller{TokenID: "t", EntityID: "entity-b"}, inputs(nil))
	assert.NotEqual(t, noClaimsA, noClaimsB, "the entity keys the entry even with no agent claims")

	unclaimed := chainedSecretCacheKey("ns", "ref", testRefFP, Caller{TokenID: "t"}, inputs(claims))
	assert.Equal(t, "chainsecret:ns:ref:s:"+testRefFP+":"+inputs(claims).Fingerprint()+":a:"+claimsFingerprint(claims), unclaimed,
		"a caller no entity claims keeps its key byte-identical")
}

// The agent and user dimensions are independent: a per-user chained fetch under two
// agents must still separate by agent.
func TestChainedSecretCacheKey_AgentAndUserDimensionsCompose(t *testing.T) {
	caller := Caller{TokenID: "agent-token", User: &UserContext{TokenID: "user-token"}}
	key := func(sub string) string {
		return chainedSecretCacheKey("ns", "ref", testRefFP, caller, &ExchangeInputs{
			SubjectToken:     "the.same.jwt",
			SubjectTokenType: TokenTypeJWT,
			AgentClaims:      map[string]string{"sub": sub},
			UserClaims:       map[string]string{"sub": "alice"},
		})
	}
	a, b := key("build-runner"), key("deploy-bot")
	require.Contains(t, a, ":u:user-token")
	assert.NotEqual(t, a, b)
}

// TestChainedSecretCacheKey_UserClaimsDimension is the user-side mirror of
// TestChainedSecretCacheKey_AgentClaimsDimension, and it closes the same hole.
//
// The user token id looks like it already covers this, but it hashes the presented
// credential, the mount and the role *name* — not the role's claim mapping. An operator
// editing that mapping leaves every token id untouched while changing what the claims
// resolve to, so a templated path renders somewhere new under a key that never moved,
// and the previous location's secret keeps being served for the rest of the cache TTL.
// Unlike the consumer credential cache, the chained-secret TTL is not bounded by either
// principal's token lifetime, so nothing else closes the window.
func TestChainedSecretCacheKey_UserClaimsDimension(t *testing.T) {
	caller := Caller{TokenID: "agent-token", User: &UserContext{TokenID: "user-token"}}
	base := func(userClaims map[string]string) *ExchangeInputs {
		return &ExchangeInputs{
			SubjectToken:     "the.same.jwt",
			SubjectTokenType: TokenTypeJWT,
			UserClaims:       userClaims,
		}
	}

	t.Run("same user token, remapped claims, different keys", func(t *testing.T) {
		beforeEdit := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "alice", "team": "platform"}))
		afterEdit := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "alice", "team": "infra"}))

		require.NotEmpty(t, beforeEdit)
		assert.NotEqual(t, beforeEdit, afterEdit,
			"the same user token resolving a different team must not read the old team's secret")
	})

	t.Run("same claims give the same key", func(t *testing.T) {
		first := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "alice", "team": "platform"}))
		second := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"team": "platform", "sub": "alice"}))
		assert.Equal(t, first, second, "map iteration order must not change the key")
	})

	t.Run("two users still separate", func(t *testing.T) {
		other := Caller{TokenID: "agent-token", User: &UserContext{TokenID: "other-user-token"}}
		mine := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(map[string]string{"sub": "alice"}))
		theirs := chainedSecretCacheKey("ns", "ref", testRefFP, other, base(map[string]string{"sub": "alice"}))
		assert.NotEqual(t, mine, theirs,
			"the token id still binds the entry to a principal even when claims coincide")
	})

	t.Run("no user claims keeps the key byte-identical", func(t *testing.T) {
		withNone := chainedSecretCacheKey("ns", "ref", testRefFP, caller, base(nil))
		legacy := "chainsecret:ns:ref:s:" + testRefFP + ":" + base(nil).Fingerprint()
		assert.Equal(t, legacy, withNone,
			"a source-global fetch must not have its cache key perturbed")
	})

	t.Run("a user-scoped fetch with no user principal refuses to cache", func(t *testing.T) {
		agentOnly := Caller{TokenID: "agent-token"}
		assert.Empty(t, chainedSecretCacheKey("ns", "ref", testRefFP, agentOnly, base(map[string]string{"sub": "alice"})),
			"sharing a user-scoped fetch namespace-wide is never the safe failure mode")
	})
}

// testRefFP stands in for chainedSpecFingerprint in the subtests above, which pin the
// agent and user dimensions and must be unaffected by the referenced-spec one.
const testRefFP = "0000000000000000000000000000000000000000000000000000000000000000"

// TestChainedSpecFingerprint pins what the referenced spec contributes to the key. The
// spec NAME is a label an operator can repoint; the fingerprint is what the name
// resolved to when the entry was filled, so an edit cannot inherit the old answer.
func TestChainedSpecFingerprint(t *testing.T) {
	spec := func(cfg map[string]string) *CredSpec {
		return &CredSpec{Name: "ref", Type: TypeVaultToken, Source: "vault-main", Config: NewConfig(cfg)}
	}
	src := func(cfg map[string]string) *CredSource {
		return &CredSource{Name: "vault-main", Type: "vault", Config: NewConfig(cfg)}
	}
	basePath := map[string]string{"kv2_mount": "kv", "secret_path": "teams/{{user.team}}/db"}
	baseSrc := map[string]string{"vault_address": "https://vault.internal:8200", "approle_mount": "approle"}

	t.Run("editing the templated path moves the fingerprint", func(t *testing.T) {
		before := chainedSpecFingerprint(spec(basePath), src(baseSrc))
		after := chainedSpecFingerprint(spec(map[string]string{
			"kv2_mount": "kv", "secret_path": "prod-teams/{{user.team}}/db",
		}), src(baseSrc))
		assert.NotEqual(t, before, after,
			"the fetch moved to a different location, so the entry filled from the old one must not answer for it")
	})

	t.Run("repointing the spec at another source moves it", func(t *testing.T) {
		other := &CredSpec{Name: "ref", Type: TypeVaultToken, Source: "vault-other", Config: NewConfig(basePath)}
		assert.NotEqual(t, chainedSpecFingerprint(spec(basePath), src(baseSrc)),
			chainedSpecFingerprint(other, src(baseSrc)))
	})

	t.Run("moving the source itself moves it", func(t *testing.T) {
		moved := src(map[string]string{"vault_address": "https://vault-dr.internal:8200", "approle_mount": "approle"})
		assert.NotEqual(t, chainedSpecFingerprint(spec(basePath), src(baseSrc)),
			chainedSpecFingerprint(spec(basePath), moved))
	})

	t.Run("an arbitrary spec config key moves it", func(t *testing.T) {
		// The named cases below are the ones we thought of. This is the general rule:
		// anything an operator can put in a referenced spec's config can change what the
		// fetch returns, so a regression to an allow-list of known fields fails here.
		assert.NotEqual(t,
			chainedSpecFingerprint(spec(map[string]string{"anything": "1"}), src(baseSrc)),
			chainedSpecFingerprint(spec(map[string]string{"anything": "2"}), src(baseSrc)))
	})

	t.Run("an arbitrary source config key moves it", func(t *testing.T) {
		assert.NotEqual(t,
			chainedSpecFingerprint(spec(basePath), src(map[string]string{"anything": "1"})),
			chainedSpecFingerprint(spec(basePath), src(map[string]string{"anything": "2"})))
	})

	t.Run("the spec type moves it", func(t *testing.T) {
		other := &CredSpec{Name: "ref", Type: TypeAPIKey, Source: "vault-main", Config: NewConfig(basePath)}
		assert.NotEqual(t, chainedSpecFingerprint(spec(basePath), src(baseSrc)),
			chainedSpecFingerprint(other, src(baseSrc)))
	})

	// Several names are proof material on the source side and the fetch coordinate — or
	// the vended credential itself — on the spec side. Excluding them from the spec's
	// config would serve an operator the value they had just replaced.
	t.Run("spec-side names that are content are not excluded", func(t *testing.T) {
		for _, field := range []string{
			"secret_id", // names which AWS Secrets Manager secret to fetch
			"api_key",   // IS the credential a static_apikey spec vends
			"token",     // IS the credential a github PAT-mode spec vends
			"anything",  // the local driver returns spec.Config wholesale
		} {
			assert.NotEqual(t,
				chainedSpecFingerprint(spec(map[string]string{field: "old"}), src(baseSrc)),
				chainedSpecFingerprint(spec(map[string]string{field: "new"}), src(baseSrc)),
				"replacing a spec's %q must not keep serving the old value", field)
		}
	})

	t.Run("rotating the source credential does not move it", func(t *testing.T) {
		before := chainedSpecFingerprint(spec(basePath), src(map[string]string{
			"vault_address": "https://vault.internal:8200", "approle_mount": "approle",
			"secret_id": "sid-1", "secret_id_accessor": "acc-1",
		}))
		after := chainedSpecFingerprint(spec(basePath), src(map[string]string{
			"vault_address": "https://vault.internal:8200", "approle_mount": "approle",
			"secret_id": "sid-2", "secret_id_accessor": "acc-2",
		}))
		assert.Equal(t, before, after,
			"a rotation replaces an authenticator, not the identity it authenticates — dumping the cache buys nothing")
	})

	t.Run("the per-mint refresh fields do not move it", func(t *testing.T) {
		// Not merely churn: both are rewritten on every use by the refresh-token
		// write-back, so a moving key would mean no entry is ever read once and caching
		// is silently dead. They must be excluded together — one alone still moves it.
		withRT := func(rt, exp string) *CredSpec {
			return spec(map[string]string{
				"oauth2_mount": "oauth2", "credential_name": "cred",
				"refresh_token": rt, "refresh_token_expires_at": exp,
			})
		}
		assert.Equal(t,
			chainedSpecFingerprint(withRT("rt-1", "2030-01-01T00:00:00Z"), src(baseSrc)),
			chainedSpecFingerprint(withRT("rt-2", "2031-01-01T00:00:00Z"), src(baseSrc)))
	})

	t.Run("a pinned digest, so nondeterminism cannot creep in", func(t *testing.T) {
		// The iteration-order subtest compares two calls in one process, which a
		// per-process-seeded hash would satisfy. This pins the bytes themselves.
		fp := chainedSpecFingerprint(
			&CredSpec{Name: "ref", Type: "vault_token", Source: "vault-main",
				Config: NewConfig(map[string]string{"kv2_mount": "kv", "secret_path": "teams/a/db"})},
			&CredSource{Name: "vault-main", Type: "vault",
				Config: NewConfig(map[string]string{"vault_address": "https://vault.internal:8200"})})
		assert.Equal(t, "858b2859308fc79fa46a539f40e6110c56ed111994f7e08c8867ced2a63116b0", fp)
	})

	t.Run("stable across map iteration order", func(t *testing.T) {
		a := chainedSpecFingerprint(spec(map[string]string{"kv2_mount": "kv", "secret_path": "p"}), src(baseSrc))
		b := chainedSpecFingerprint(spec(map[string]string{"secret_path": "p", "kv2_mount": "kv"}), src(baseSrc))
		assert.Equal(t, a, b)
	})

	t.Run("config values never appear in the clear", func(t *testing.T) {
		fp := chainedSpecFingerprint(
			spec(map[string]string{"secret_path": "teams/SECRETPATH/db"}),
			src(map[string]string{"vault_address": "https://SECRETHOST:8200"}))
		assert.NotContains(t, fp, "SECRETPATH")
		assert.NotContains(t, fp, "SECRETHOST")
	})

	t.Run("no concatenation collisions across sections", func(t *testing.T) {
		// The same k/v moved between the spec's config and the source's must not
		// produce the same digest.
		inSpec := chainedSpecFingerprint(spec(map[string]string{"mount": "kv"}), src(nil))
		inSrc := chainedSpecFingerprint(spec(nil), src(map[string]string{"mount": "kv"}))
		assert.NotEqual(t, inSpec, inSrc)

		// Nor may a value bleed into the neighbouring field.
		assert.NotEqual(t,
			chainedSpecFingerprint(&CredSpec{Type: "ab", Source: "c", Config: Config{}}, nil),
			chainedSpecFingerprint(&CredSpec{Type: "a", Source: "bc", Config: Config{}}, nil))
	})
}

// An unresolvable referenced spec has no identity to key on, so the key function must
// refuse to cache rather than let whatever the name points at now share one entry.
func TestChainedSecretCacheKey_NoFingerprintRefusesToCache(t *testing.T) {
	caller := Caller{TokenID: "agent-token"}
	assert.Empty(t, chainedSecretCacheKey("ns", "ref", "", caller,
		&ExchangeInputs{SubjectToken: "jwt", SubjectTokenType: TokenTypeJWT}))
}

// claimsFingerprint must not let two different maps collide by running their bytes
// together differently.
func TestClaimsFingerprint_NoConcatenationCollisions(t *testing.T) {
	assert.NotEqual(t,
		claimsFingerprint(map[string]string{"ab": "c"}),
		claimsFingerprint(map[string]string{"a": "bc"}))
	assert.NotEqual(t,
		claimsFingerprint(map[string]string{"a": "b", "c": "d"}),
		claimsFingerprint(map[string]string{"a": "bcd"}))
	assert.NotContains(t, claimsFingerprint(map[string]string{"sub": "SECRETVALUE"}), "SECRETVALUE")
}

// TestManager_IssuanceResolvesEachSourceOnce pins the read count of a plain
// issuance.
//
// Unlike the chained case — see TestChaining_ResolvesEachSourceOnce, which is where
// the repeated reads actually were — a plain issuance always resolved its source
// once, so this test does not reproduce a past defect. It guards against a future
// one: the helpers that want a source-level value now take the pair they are given,
// and the count must not start growing again as more of them appear.
func TestManager_IssuanceResolvesEachSourceOnce(t *testing.T) {
	manager, configStore, _ := createTestManager(t)
	defer manager.Stop()

	configStore.AddSource(&CredSource{Name: "src", Type: SourceTypeLocal, Config: NewConfig(map[string]string{})})
	configStore.AddSpec(&CredSpec{Name: "spec", Type: TypeVaultToken, Source: "src", Config: NewConfig(map[string]string{})})

	ctx := createNamespaceContext()
	configStore.resetSourceReads()

	_, err := manager.IssueCredential(ctx, Caller{TokenID: "tok", TokenTTL: time.Hour}, "spec", nil)
	require.NoError(t, err)

	// Two, and both are load-bearing: the request's own snapshot, and the read the
	// driver coordinator pairs with a generation so it can refuse to install a driver
	// built from config that went stale mid-build. Handing the coordinator the
	// request's already-read source would collapse this to one and undo that check.
	// What this asserts is that the number does not grow with the number of helpers
	// that want a source-level value.
	assert.Equal(t, 2, configStore.sourceReadCount("src"),
		"a plain issuance resolves its source once for the request and once to build the driver")

	// The driver is cached now, so a second issuance takes only the request snapshot.
	configStore.resetSourceReads()
	_, err = manager.IssueCredential(ctx, Caller{TokenID: "tok2", TokenTTL: time.Hour}, "spec", nil)
	require.NoError(t, err)
	assert.Equal(t, 1, configStore.sourceReadCount("src"),
		"with the driver already built, an issuance resolves its source exactly once")
}

// ============================================================================
// Specs that act for a user
// ============================================================================

// userDriverFactory hands every source of type "user_src" the one driver.
type userDriverFactory struct {
	*mockSourceDriverFactory
	driver SourceDriver
}

func (f *userDriverFactory) Create(Config, *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}

// createUserTestManager builds a manager over driver, with actingSpec stored as
// "as-user".
func createUserTestManager(t testing.TB, driver SourceDriver) (*Manager, *mockConfigStore) {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	typeRegistry := NewTypeRegistry()
	require.NoError(t, typeRegistry.Register(newMockCredentialType(TypeVaultToken, CategoryAPI)))
	driverRegistry := NewDriverRegistry(nil)
	require.NoError(t, driverRegistry.RegisterFactory(&userDriverFactory{newMockSourceDriverFactory("user_src"), driver}))
	configStore := newMockConfigStore()
	configStore.AddSource(&CredSource{Name: "src", Type: "user_src"})
	configStore.AddSpec(actingSpec())
	manager, err := NewManager(typeRegistry, driverRegistry, configStore, log)
	require.NoError(t, err)
	t.Cleanup(manager.Stop)
	return manager, configStore
}

func callerFor(user *UserContext) Caller {
	return Caller{TokenID: "agent-tok", TokenTTL: time.Hour, User: user}
}

// Many requests of a few users cost one mint per user, and each gets the
// credential of its own.
func TestManager_ActsForUser_ConcurrentUsers(t *testing.T) {
	driver := &userMintDriver{}
	manager, _ := createUserTestManager(t, driver)
	ctx := createNamespaceContext()

	const users, requests = 5, 50
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subject := "user-" + strconv.Itoa(i%users)
			cred, err := manager.IssueCredential(ctx, callerFor(userNamed(subject)), "as-user", nil)
			if assert.NoError(t, err) {
				assert.Equal(t, subject, cred.Data["username"])
				assert.Equal(t, subject, cred.ActingFor.Value)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(users), driver.userCalled.Load())
}

// Without a user, or with one the spec does not act for, nothing is minted.
func TestManager_ActsForUser_Refusals(t *testing.T) {
	driver := &userMintDriver{}
	manager, _ := createUserTestManager(t, driver)
	ctx := createNamespaceContext()

	_, err := manager.IssueCredential(ctx, callerFor(nil), "as-user", nil)
	assert.ErrorIs(t, err, ErrUserRequired)

	elsewhere := userNamed("alice")
	elsewhere.MountAccessor = "auth_jwt_other"
	_, err = manager.IssueCredential(ctx, callerFor(elsewhere), "as-user", nil)
	assert.ErrorIs(t, err, ErrUserNotAllowed)

	_, err = manager.IssueCredential(ctx, callerFor(userNamed("")), "as-user", nil)
	assert.ErrorIs(t, err, ErrUserNotAllowed)

	assert.Zero(t, driver.userCalled.Load())
	assert.False(t, driver.mintCalled)
}

// Every path to a driver decides whom it acts for: a spec that acts for a user is
// never minted as anything else, whichever path its config leads to.
func TestManager_ActsForUser_EveryPath(t *testing.T) {
	alice := callerFor(userNamed("alice"))

	t.Run("a driver that cannot", func(t *testing.T) {
		driver := newMockSourceDriver("user_src")
		manager, _ := createUserTestManager(t, driver)
		_, err := manager.IssueCredential(createNamespaceContext(), alice, "as-user", nil)
		assert.ErrorContains(t, err, "does not mint credentials that act for a user")
		assert.Zero(t, driver.mintCalls.Load())
	})

	t.Run("exchange inputs", func(t *testing.T) {
		driver := &userMintDriver{}
		manager, _ := createUserTestManager(t, driver)
		_, err := manager.IssueCredential(createNamespaceContext(), alice, "as-user", validExchangeInputs())
		assert.ErrorContains(t, err, "neither token exchange nor secret_spec")
		assert.False(t, driver.exchangeCalled)
	})

	t.Run("a fetched secret", func(t *testing.T) {
		driver := &userMintDriver{}
		manager, configStore := createUserTestManager(t, driver)
		spec := actingSpec()
		spec.Config = spec.Config.With(ConfigSecretSpec, "secret")
		configStore.AddSpec(spec)
		configStore.AddSpec(&CredSpec{Name: "secret", Type: TypeVaultToken, Source: "src",
			Config: NewConfig(map[string]string{ConfigSubjectTokenSource: SourceWardenIdentity})})
		caller := alice
		caller.ResolveInputs = func(context.Context, string) (*ExchangeInputs, error) { return validExchangeInputs(), nil }
		_, err := manager.IssueCredential(createNamespaceContext(), caller, "as-user", nil)
		assert.ErrorContains(t, err, "neither token exchange nor secret_spec")
		assert.True(t, driver.exchangeCalled, "the secret itself is fetched as usual")
		assert.False(t, driver.mintCalled)
		assert.Zero(t, driver.userCalled.Load())
	})

	// The write-back path reads the spec again under its lock, and mints from what
	// it read.
	t.Run("the spec the write-back path reads again", func(t *testing.T) {
		driver := &userMintDriver{}
		manager, configStore := createUserTestManager(t, driver)
		spec := actingSpec()
		spec.Config = spec.Config.With("refresh_token", "rt")
		configStore.AddSpec(spec)

		cred, err := manager.IssueCredential(createNamespaceContext(), alice, "as-user", nil)
		require.NoError(t, err)
		assert.Equal(t, "alice", cred.ActingFor.Value)
		assert.False(t, driver.mintCalled)

		_, err = manager.IssueCredential(createNamespaceContext(), callerFor(nil), "as-user", nil)
		assert.ErrorIs(t, err, ErrUserRequired)
	})
}

// A user token keeps its id, and so its cache key, when the auth mount maps its
// claims differently. What was minted for the former claim is not served for the
// new one.
func TestManager_ActsForUser_ClaimChange(t *testing.T) {
	claimed := func(uid string) Caller {
		user := userNamed("alice")
		user.Claims = map[string]string{"uid": uid}
		return callerFor(user)
	}
	byUID := func(configStore *mockConfigStore) {
		spec := actingSpec()
		spec.Config = spec.Config.With(DelegatedUserClaimKey, "uid")
		configStore.AddSpec(spec)
	}

	t.Run("between requests", func(t *testing.T) {
		driver := &userMintDriver{}
		manager, configStore := createUserTestManager(t, driver)
		byUID(configStore)
		ctx := createNamespaceContext()
		for _, uid := range []string{"1", "1", "2", "2"} {
			cred, err := manager.IssueCredential(ctx, claimed(uid), "as-user", nil)
			require.NoError(t, err)
			assert.Equal(t, uid, cred.Data["username"])
		}
		assert.Equal(t, int32(2), driver.userCalled.Load())
	})

	// The caller's claim changes while the mint runs, so what comes back is for the
	// former one, as it is for a caller that joined a mint started before the
	// change. The caller waits for the mint, so the write does not race with its
	// reads.
	t.Run("during a mint", func(t *testing.T) {
		driver := &userMintDriver{}
		manager, configStore := createUserTestManager(t, driver)
		byUID(configStore)
		ctx, caller := createNamespaceContext(), claimed("1")
		driver.onUserMint = func(*ActingUser) { caller.User.Claims["uid"] = "2" }

		cred, err := manager.IssueCredential(ctx, caller, "as-user", nil)
		assert.ErrorIs(t, err, ErrUserClaimsChanged)
		assert.Nil(t, cred)

		cred, err = manager.IssueCredential(ctx, caller, "as-user", nil)
		require.NoError(t, err)
		assert.Equal(t, "2", cred.Data["username"], "the next request is served for the new claim")
		assert.Equal(t, int32(2), driver.userCalled.Load())
	})
}
