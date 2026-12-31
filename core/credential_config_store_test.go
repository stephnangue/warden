package core

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/drivers"
	"github.com/stephnangue/warden/credential/profiles"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupTestCredentialConfigStore creates a test credential config store with in-memory storage
func setupTestCredentialConfigStore(t *testing.T) (*CredentialConfigStore, context.Context) {
	t.Helper()

	// Create test logger
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	// Create in-memory physical storage
	physical, _ := inmem.NewInmem(nil, nil)

	// Create barrier
	barrier, err := NewAESGCMBarrier(physical)
	if err != nil {
		t.Fatalf("failed to create barrier: %v", err)
	}

	// Initialize barrier with a test key
	testKey, _ := barrier.GenerateKey(rand.Reader)
	if err := barrier.Initialize(context.Background(), testKey, nil, rand.Reader); err != nil {
		t.Fatalf("failed to initialize barrier: %v", err)
	}

	// Unseal barrier
	if err := barrier.Unseal(context.Background(), testKey); err != nil {
		t.Fatalf("failed to unseal barrier: %v", err)
	}

	// Create storage view
	storage := NewBarrierView(barrier, credentialConfigStorePath)

	// Create minimal Core for testing. rawConfig must be non-nil even with nothing
	// stored in it: any validation path that checks rotation-period bounds loads it,
	// and a nil pointer there panics rather than falling back to the defaults.
	//
	// The assertion-profile registry IS populated, unlike the type/driver registries
	// this minimal Core leaves nil: an unknown assertion_profile must be rejected at
	// spec-create, and a nil registry deliberately skips that check. Tests that want
	// the nil-registry path exercise it explicitly against a bare &Core{}.
	core := &Core{
		barrier:                  barrier,
		logger:                   log,
		rawConfig:                new(atomic.Value),
		assertionProfileRegistry: credential.NewAssertionProfileRegistry(),
	}
	if err := profiles.RegisterBuiltinProfiles(core.assertionProfileRegistry); err != nil {
		t.Fatalf("failed to register builtin assertion profiles: %v", err)
	}

	// Create credential config store
	config := DefaultCredConfigStoreConfig()
	store, err := NewCredentialConfigStore(core, config)
	if err != nil {
		t.Fatalf("failed to create credential config store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.storage = storage

	// Create test namespace context
	rootNS := &namespace.Namespace{
		ID:   namespace.RootNamespaceID,
		Path: "",
		UUID: "root-uuid",
	}
	ctx := namespace.ContextWithNamespace(context.Background(), rootNS)

	return store, ctx
}

// The spec and source caches each hold CacheMaxEntries entries, charged 1
// each: ristretto's per-entry record is not counted against the limit.
func TestCredentialConfigStore_CachesHoldTheirEntries(t *testing.T) {
	store, _ := setupTestCredentialConfigStore(t)
	const n = 100_000
	assert.Equal(t, int64(n), store.config.CacheMaxEntries, "the default")
	assert.Equal(t, int64(n), store.specsByID.MaxCost())
	assert.Equal(t, int64(n), store.sourcesByID.MaxCost())

	// Ristretto drops Sets past its 32K-deep buffer: wait every 10,000.
	for i := range n {
		store.specsByID.Set(strconv.Itoa(i), &credential.CredSpec{}, 1)
		store.sourcesByID.Set(strconv.Itoa(i), &credential.CredSource{}, 1)
		if i%10_000 == 9_999 {
			store.specsByID.Wait()
			store.sourcesByID.Wait()
		}
	}
	specs, sources := 0, 0
	for i := range n {
		if _, ok := store.specsByID.Get(strconv.Itoa(i)); ok {
			specs++
		}
		if _, ok := store.sourcesByID.Get(strconv.Itoa(i)); ok {
			sources++
		}
	}
	assert.Equal(t, n, specs)
	assert.Equal(t, n, sources)
}

// TestCredentialConfigStore_CreateSpec tests creating a credential spec
func TestCredentialConfigStore_CreateSpec(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "vault_token",
		Source: "test-source",
		MinTTL: time.Hour,
		MaxTTL: 24 * time.Hour,
	}

	// Create spec
	err := store.CreateSpec(ctx, spec)
	if err != nil {
		t.Fatalf("failed to create spec: %v", err)
	}

	// Verify spec exists in cache
	cacheKey := store.buildSpecCacheKey("root-uuid", "test-spec")
	if _, found := store.specsByID.Get(cacheKey); !found {
		t.Error("spec not found in cache")
	}

	// Retrieve spec
	retrieved, err := store.GetSpec(ctx, "test-spec")
	if err != nil {
		t.Fatalf("failed to get spec: %v", err)
	}

	// Verify spec data
	if retrieved.Name != spec.Name {
		t.Errorf("expected name %s, got %s", spec.Name, retrieved.Name)
	}
	if retrieved.Type != spec.Type {
		t.Errorf("expected type %s, got %s", spec.Type, retrieved.Type)
	}
	if retrieved.Source != spec.Source {
		t.Errorf("expected source name %s, got %s", spec.Source, retrieved.Source)
	}
}

// TestCredentialConfigStore_CreateSpecDuplicate tests creating duplicate spec
func TestCredentialConfigStore_CreateSpecDuplicate(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "vault_token",
		Source: "test-source",
	}

	// Create first spec
	err := store.CreateSpec(ctx, spec)
	if err != nil {
		t.Fatalf("failed to create spec: %v", err)
	}

	// Try to create duplicate (same name, different type/source)
	spec2 := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "aws_access_keys",
		Source: "test-source", // Use same source
	}

	err = store.CreateSpec(ctx, spec2)
	if err != ErrSpecAlreadyExists {
		t.Errorf("expected ErrSpecAlreadyExists, got %v", err)
	}
}

// TestCredentialConfigStore_UpdateSpec tests updating a spec
func TestCredentialConfigStore_UpdateSpec(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "vault_token",
		Source: "test-source",
		MinTTL: time.Hour,
		MaxTTL: 24 * time.Hour,
	}

	// Create spec
	if err := store.CreateSpec(ctx, spec); err != nil {
		t.Fatalf("failed to create spec: %v", err)
	}

	// Update spec
	spec.MinTTL = 2 * time.Hour
	spec.MaxTTL = 48 * time.Hour
	err := store.UpdateSpec(ctx, spec)
	if err != nil {
		t.Fatalf("failed to update spec: %v", err)
	}

	// Retrieve and verify
	retrieved, err := store.GetSpec(ctx, "test-spec")
	if err != nil {
		t.Fatalf("failed to get spec: %v", err)
	}

	if retrieved.MinTTL != 2*time.Hour {
		t.Errorf("expected MinTTL 2h, got %v", retrieved.MinTTL)
	}
	if retrieved.MaxTTL != 48*time.Hour {
		t.Errorf("expected MaxTTL 48h, got %v", retrieved.MaxTTL)
	}
}

// TestCredentialConfigStore_DeleteSpec tests deleting a spec
func TestCredentialConfigStore_DeleteSpec(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "vault_token",
		Source: "test-source",
	}

	// Create spec
	if err := store.CreateSpec(ctx, spec); err != nil {
		t.Fatalf("failed to create spec: %v", err)
	}

	// Delete spec
	err := store.DeleteSpec(ctx, "test-spec")
	if err != nil {
		t.Fatalf("failed to delete spec: %v", err)
	}

	// Verify spec is gone
	_, err = store.GetSpec(ctx, "test-spec")
	if err != ErrSpecNotFound {
		t.Errorf("expected ErrSpecNotFound, got %v", err)
	}

	// Verify cache is cleared
	cacheKey := store.buildSpecCacheKey("root-uuid", "test-spec")
	if _, found := store.specsByID.Get(cacheKey); found {
		t.Error("spec still in cache after deletion")
	}
}

// TestCredentialConfigStore_ListSpecs tests listing specs
func TestCredentialConfigStore_ListSpecs(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Empty list
	specs, err := store.ListSpecs(ctx)
	if err != nil {
		t.Fatalf("failed to list specs: %v", err)
	}
	if len(specs) != 0 {
		t.Errorf("expected 0 specs, got %d", len(specs))
	}

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	// Create multiple specs
	for i := 1; i <= 3; i++ {
		spec := &credential.CredSpec{
			Name:   "spec-" + string(rune('0'+i)),
			Type:   "vault_token",
			Source: "test-source",
		}
		if err := store.CreateSpec(ctx, spec); err != nil {
			t.Fatalf("failed to create spec %d: %v", i, err)
		}
	}

	// List specs
	specs, err = store.ListSpecs(ctx)
	if err != nil {
		t.Fatalf("failed to list specs: %v", err)
	}
	if len(specs) != 3 {
		t.Errorf("expected 3 specs, got %d", len(specs))
	}

	// Verify all specs are present
	names := make(map[string]bool)
	for _, spec := range specs {
		names[spec.Name] = true
	}

	for i := 1; i <= 3; i++ {
		expected := "spec-" + string(rune('0'+i))
		if !names[expected] {
			t.Errorf("expected spec %s in list", expected)
		}
	}
}

// TestCredentialConfigStore_CreateSource tests creating a credential source
func TestCredentialConfigStore_CreateSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
		Config: credential.NewConfig(map[string]string{
			"path": "/secrets",
		}),
	}

	// Create source
	err := store.CreateSource(ctx, source)
	if err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	// Verify source exists in cache
	cacheKey := store.buildSourceCacheKey("root-uuid", "test-source")
	if _, found := store.sourcesByID.Get(cacheKey); !found {
		t.Error("source not found in cache")
	}

	// Retrieve source
	retrieved, err := store.GetSource(ctx, "test-source")
	if err != nil {
		t.Fatalf("failed to get source: %v", err)
	}

	// Verify source data
	if retrieved.Name != source.Name {
		t.Errorf("expected name %s, got %s", source.Name, retrieved.Name)
	}
	if retrieved.Type != source.Type {
		t.Errorf("expected type %s, got %s", source.Type, retrieved.Type)
	}
	if retrieved.Config.Get("path") != "/secrets" {
		t.Errorf("expected path /secrets, got %s", retrieved.Config.Get("path"))
	}
}

// TestCredentialConfigStore_DeleteSource tests deleting a source
func TestCredentialConfigStore_DeleteSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}

	// Create source
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	// Delete source
	err := store.DeleteSource(ctx, "test-source")
	if err != nil {
		t.Fatalf("failed to delete source: %v", err)
	}

	// Verify source is gone
	_, err = store.GetSource(ctx, "test-source")
	if err != ErrSourceNotFound {
		t.Errorf("expected ErrSourceNotFound, got %v", err)
	}
}

// TestCredentialConfigStore_SecretSpecReference covers credential chaining guards:
// a referenced secret-spec cannot be deleted while a consumer points at it, and
// the reference is validated at create time (must exist, one hop, request exchange).
func TestCredentialConfigStore_SecretSpecReference(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	// Referencing a non-existent secret-spec is rejected.
	badConsumer := &credential.CredSpec{
		Name: "bad", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "missing"}),
	}
	err := store.CreateSpec(ctx, badConsumer)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")

	// A secret-spec that does not request exchange is rejected as a reference.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "plain-secret", Type: "vault_token", Source: "src", Config: credential.NewConfig(map[string]string{}),
	}))
	err = store.CreateSpec(ctx, &credential.CredSpec{
		Name: "bad2", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "plain-secret"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "subject_token_source")

	// A valid referenced secret-spec requests exchange (minted as the caller).
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "secret-spec", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{
			"subject_token_source": "warden_identity",
			"assertion_audience":   "test-aud",
		}),
	}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "consumer", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "secret-spec"}),
	}))

	// Deleting the referenced secret-spec is blocked while a consumer points at it.
	err = store.DeleteSpec(ctx, "secret-spec")
	require.ErrorIs(t, err, ErrSpecInUse)

	// After removing the consumer, the secret-spec can be deleted.
	require.NoError(t, store.DeleteSpec(ctx, "consumer"))
	require.NoError(t, store.DeleteSpec(ctx, "secret-spec"))
}

// TestCredentialConfigStore_SecretSpecReference_Restrictions covers the security
// restrictions on a chained reference: the referenced spec must use a session-pinned
// subject (not user_identity), and a chained consumer must not carry its own exchange config.
func TestCredentialConfigStore_SecretSpecReference_Restrictions(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))

	// A user_identity referenced spec is per-request/per-user, not session-pinned →
	// rejected as a reference.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "user-secret", Type: "vault_token", Source: "sts-src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "user_identity"}),
	}))
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "consumer-user", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "user-secret"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "minted as the calling identity")

	// A valid warden_identity referenced spec.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "wid-secret", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "aud"}),
	}))
	// A chained consumer that ALSO sets its own exchange config is rejected.
	err = store.CreateSpec(ctx, &credential.CredSpec{
		Name: "consumer-dbl", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSecretSpec: "wid-secret",
			"subject_token_source":      "warden_identity",
			"assertion_audience":        "aud",
		}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not also set")
}

// TestCredentialConfigStore_SecretCacheTTLValidation: an unparsable secret_cache_ttl on
// a chained consumer is rejected at create (so a typo can't silently disable caching).
func TestCredentialConfigStore_SecretCacheTTLValidation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "secret-spec", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "aud"}),
	}))

	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "bad-ttl", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "secret-spec", credential.ConfigSecretCacheTTL: "30min"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a valid duration")

	// A valid duration (and "0" to opt out) are accepted.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "ok-ttl", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "secret-spec", credential.ConfigSecretCacheTTL: "30m"}),
	}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "optout-ttl", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "secret-spec", credential.ConfigSecretCacheTTL: "0"}),
	}))
}

// TestCredentialConfigStore_ChainedExchangeAccepted: a token_exchange consumer may set
// BOTH secret_spec (chained client secret) AND its own subject_token_source — the combo
// that is rejected for any other source type (see consumer-dbl).
func TestCredentialConfigStore_ChainedExchangeAccepted(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	// Referenced secret-spec: session-pinned (warden_identity), as required. Must exist
	// before the source that references it.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "wid-secret", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		// No client_id: a chained source holds neither half of the client credential,
		// so both come from the referenced spec's payload.
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693", credential.ConfigSecretSpec: "wid-secret"}),
	}))

	// A token_exchange consumer with secret_spec (source-level) + its own subject source
	// is accepted (unlike consumer-dbl on a non-exchange source).
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "internal-api", Type: "oauth_bearer_token", Source: "sts-src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "user_identity", "audience": "https://api.internal.example.com"}),
	}))
}

// TestCredentialConfigStore_CheckSourceReferences tests checking source references
func TestCredentialConfigStore_CheckSourceReferences(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create sources
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	otherSource := &credential.CredSource{
		Name: "other-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, otherSource); err != nil {
		t.Fatalf("failed to create other source: %v", err)
	}

	// Create specs referencing the source
	for i := 1; i <= 2; i++ {
		spec := &credential.CredSpec{
			Name:   "spec-" + string(rune('0'+i)),
			Type:   "vault_token",
			Source: "test-source",
		}
		if err := store.CreateSpec(ctx, spec); err != nil {
			t.Fatalf("failed to create spec %d: %v", i, err)
		}
	}

	// Create spec NOT referencing the source
	otherSpec := &credential.CredSpec{
		Name:   "other-spec",
		Type:   "vault_token",
		Source: "other-source",
	}
	if err := store.CreateSpec(ctx, otherSpec); err != nil {
		t.Fatalf("failed to create other spec: %v", err)
	}

	// Check references
	refs, err := store.CheckSourceReferences(ctx, "test-source")
	if err != nil {
		t.Fatalf("failed to check source references: %v", err)
	}

	if len(refs) != 2 {
		t.Errorf("expected 2 references, got %d", len(refs))
	}

	// Verify reference names
	for _, ref := range refs {
		if ref.Source != "test-source" {
			t.Errorf("expected source name test-source, got %s", ref.Source)
		}
	}
}

// TestCredentialConfigStore_NamespaceIsolation tests namespace isolation
func TestCredentialConfigStore_NamespaceIsolation(t *testing.T) {
	store, _ := setupTestCredentialConfigStore(t)

	// Create two namespace contexts
	ns1 := &namespace.Namespace{
		ID:   "ns1",
		Path: "ns1",
		UUID: "ns1-uuid",
	}
	ctx1 := namespace.ContextWithNamespace(context.Background(), ns1)

	ns2 := &namespace.Namespace{
		ID:   "ns2",
		Path: "ns2",
		UUID: "ns2-uuid",
	}
	ctx2 := namespace.ContextWithNamespace(context.Background(), ns2)

	// Create sources in both namespaces
	source1 := &credential.CredSource{
		Name: "source1",
		Type: "local",
	}
	if err := store.CreateSource(ctx1, source1); err != nil {
		t.Fatalf("failed to create source in ns1: %v", err)
	}

	source2 := &credential.CredSource{
		Name: "source2",
		Type: "local",
	}
	if err := store.CreateSource(ctx2, source2); err != nil {
		t.Fatalf("failed to create source in ns2: %v", err)
	}

	// Create spec in namespace 1
	spec1 := &credential.CredSpec{
		Name:   "shared-name",
		Type:   "vault_token",
		Source: "source1",
	}
	if err := store.CreateSpec(ctx1, spec1); err != nil {
		t.Fatalf("failed to create spec in ns1: %v", err)
	}

	// Create spec with same name in namespace 2
	spec2 := &credential.CredSpec{
		Name:   "shared-name",
		Type:   "aws_access_keys",
		Source: "source2",
	}
	if err := store.CreateSpec(ctx2, spec2); err != nil {
		t.Fatalf("failed to create spec in ns2: %v", err)
	}

	// Retrieve from namespace 1
	retrieved1, err := store.GetSpec(ctx1, "shared-name")
	if err != nil {
		t.Fatalf("failed to get spec from ns1: %v", err)
	}
	if retrieved1.Type != "vault_token" {
		t.Errorf("expected type database_userpass in ns1, got %s", retrieved1.Type)
	}

	// Retrieve from namespace 2
	retrieved2, err := store.GetSpec(ctx2, "shared-name")
	if err != nil {
		t.Fatalf("failed to get spec from ns2: %v", err)
	}
	if retrieved2.Type != "aws_access_keys" {
		t.Errorf("expected type aws_access_keys in ns2, got %s", retrieved2.Type)
	}
}

// TestCredentialConfigStore_LoadFromStorage tests loading from storage
func TestCredentialConfigStore_LoadFromStorage(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	// Create spec
	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   "vault_token",
		Source: "test-source",
	}
	if err := store.CreateSpec(ctx, spec); err != nil {
		t.Fatalf("failed to create spec: %v", err)
	}

	// Clear cache
	store.UnloadFromCache()

	// Verify cache is empty
	specKey := store.buildSpecCacheKey("root-uuid", "test-spec")
	if _, found := store.specsByID.Get(specKey); found {
		t.Error("spec still in cache after unload")
	}
	sourceKey := store.buildSourceCacheKey("root-uuid", "test-source")
	if _, found := store.sourcesByID.Get(sourceKey); found {
		t.Error("source still in cache after unload")
	}

	// Load from storage
	if err := store.LoadFromStorage(context.Background()); err != nil {
		t.Fatalf("failed to load from storage: %v", err)
	}

	// Verify data is back in cache
	retrieved, err := store.GetSpec(ctx, "test-spec")
	if err != nil {
		t.Fatalf("failed to get spec after reload: %v", err)
	}
	if retrieved.Name != "test-spec" {
		t.Errorf("expected spec name test-spec, got %s", retrieved.Name)
	}

	retrievedSource, err := store.GetSource(ctx, "test-source")
	if err != nil {
		t.Fatalf("failed to get source after reload: %v", err)
	}
	if retrievedSource.Name != "test-source" {
		t.Errorf("expected source name test-source, got %s", retrievedSource.Name)
	}
}

// TestCredentialConfigStore_CacheEviction tests cache behavior under load
func TestCredentialConfigStore_CacheEviction(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	// Create many specs to potentially trigger eviction
	// (depends on cache configuration)
	for i := 0; i < 100; i++ {
		spec := &credential.CredSpec{
			Name:   "spec-" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			Type:   "vault_token",
			Source: "test-source",
		}
		if err := store.CreateSpec(ctx, spec); err != nil {
			t.Fatalf("failed to create spec %d: %v", i, err)
		}
	}

	// All specs should still be retrievable from storage
	// even if evicted from cache
	spec, err := store.GetSpec(ctx, "spec-a0")
	if err != nil {
		t.Fatalf("failed to get spec after many creates: %v", err)
	}
	if spec.Name != "spec-a0" {
		t.Errorf("expected spec-a0, got %s", spec.Name)
	}
}

// TestCredentialConfigStore_ValidateSource_DriverValidation tests driver factory validation
func TestCredentialConfigStore_ValidateSource_DriverValidation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Initialize driver registry with built-in drivers
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)

	// Register a test factory
	testFactory := &testDriverFactory{driverType: "test_driver"}
	if err := store.core.credentialDriverRegistry.RegisterFactory(testFactory); err != nil {
		t.Fatalf("failed to register test driver: %v", err)
	}

	tests := []struct {
		name        string
		source      *credential.CredSource
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid driver type",
			source: &credential.CredSource{
				Name: "valid-source",
				Type: "test_driver",
			},
			expectError: false,
		},
		{
			name: "invalid driver type",
			source: &credential.CredSource{
				Name: "invalid-source",
				Type: "nonexistent_driver",
			},
			expectError: true,
			errorMsg:    "unknown source type",
		},
		{
			name: "empty driver type",
			source: &credential.CredSource{
				Name: "empty-type-source",
				Type: "",
			},
			expectError: true,
			errorMsg:    "source type cannot be empty",
		},
		{
			name: "empty name",
			source: &credential.CredSource{
				Name: "",
				Type: "test_driver",
			},
			expectError: true,
			errorMsg:    "source name cannot be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSource(ctx, tt.source)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errorMsg)
				} else if tt.errorMsg != "" && !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

// testDriverFactory is a minimal driver factory for testing
type testDriverFactory struct {
	driverType string
}

func (f *testDriverFactory) Type() string {
	return f.driverType
}

func (f *testDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &testDriver{}, nil
}

func (f *testDriverFactory) ValidateConfig(config credential.Config) error {
	return nil
}

func (f *testDriverFactory) SensitiveConfigFields() []string {
	return []string{}
}
func (f *testDriverFactory) StoredSecrets(credential.Config) []string { return nil }

func (f *testDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return "", fmt.Errorf("test driver cannot infer type")
}

// testDriver is a minimal driver for testing
type testDriver struct{}

func (d *testDriver) Type() string {
	return "test_driver"
}

func (d *testDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", nil
}

func (d *testDriver) Revoke(ctx context.Context, leaseID string) error {
	return nil
}

func (d *testDriver) Cleanup(ctx context.Context) error {
	return nil
}

// contains checks if a string contains a substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && stringContains(s, substr)))
}

func stringContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// TestCredentialConfigStore_ValidateSpec_TypeValidation tests credential type validation
func TestCredentialConfigStore_ValidateSpec_TypeValidation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Initialize type registry
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()

	// Register a test type
	testType := &testCredentialType{typeName: "test_cred_type"}
	if err := store.core.credentialTypeRegistry.Register(testType); err != nil {
		t.Fatalf("failed to register test type: %v", err)
	}

	// Create a source first (required for spec validation)
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	// Don't validate source for this test
	store.core.credentialDriverRegistry = nil
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	tests := []struct {
		name        string
		spec        *credential.CredSpec
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid credential type",
			spec: &credential.CredSpec{
				Name:   "valid-spec",
				Type:   "test_cred_type",
				Source: "test-source",
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: false,
		},
		{
			name: "invalid credential type",
			spec: &credential.CredSpec{
				Name:   "invalid-spec",
				Type:   "nonexistent_type",
				Source: "test-source",
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: true,
			errorMsg:    "unknown credential type",
		},
		{
			name: "empty credential type",
			spec: &credential.CredSpec{
				Name:   "empty-type-spec",
				Type:   "",
				Source: "test-source",
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: true,
			errorMsg:    "spec type cannot be empty",
		},
		{
			name: "invalid source reference",
			spec: &credential.CredSpec{
				Name:   "bad-source-spec",
				Type:   "test_cred_type",
				Source: "nonexistent-source",
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: true,
			errorMsg:    "source 'nonexistent-source' not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errorMsg)
				} else if tt.errorMsg != "" && !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

// TestCredentialConfigStore_ValidateSpec_ExchangeRotation covers the rotation_period
// rules around token-exchange (keyless federation) specs: a rotating type still
// requires rotation_period normally, an exchange spec is exempt from that requirement,
// and an exchange spec must NOT carry a rotation_period (it mints fresh per request and
// enrolling it would schedule a rotation that can never persist).
func TestCredentialConfigStore_ValidateSpec_ExchangeRotation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()

	rotType := &testCredentialType{typeName: "rotating_type", requiresRotation: true}
	if err := store.core.credentialTypeRegistry.Register(rotType); err != nil {
		t.Fatalf("failed to register type: %v", err)
	}

	// Local source: the test-mint block is skipped, so no driver is needed.
	store.core.credentialDriverRegistry = nil
	if err := store.CreateSource(ctx, &credential.CredSource{Name: "local-src", Type: "local"}); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	exchangeCfg := map[string]string{
		"subject_token_source": "warden_identity",
		"assertion_audience":   "api://AzureADTokenExchange",
	}

	tests := []struct {
		name        string
		spec        *credential.CredSpec
		expectError bool
		errorMsg    string
	}{
		{
			name: "rotating type without rotation_period is rejected",
			spec: &credential.CredSpec{
				Name: "needs-rotation", Type: "rotating_type", Source: "local-src",
				MinTTL: time.Minute, MaxTTL: time.Hour,
			},
			expectError: true,
			errorMsg:    "rotation_period is required",
		},
		{
			name: "exchange spec is exempt from the rotation_period requirement",
			spec: &credential.CredSpec{
				Name: "exchange-no-rotation", Type: "rotating_type", Source: "local-src",
				Config: credential.NewConfig(exchangeCfg), MinTTL: time.Minute, MaxTTL: time.Hour,
			},
			expectError: false,
		},
		{
			name: "exchange spec must not set rotation_period",
			spec: &credential.CredSpec{
				Name: "exchange-with-rotation", Type: "rotating_type", Source: "local-src",
				Config: credential.NewConfig(exchangeCfg), RotationPeriod: 24 * time.Hour, MinTTL: time.Minute, MaxTTL: time.Hour,
			},
			expectError: true,
			errorMsg:    "not supported",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.expectError {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errorMsg)
				} else if tt.errorMsg != "" && !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestCredentialConfigStore_ValidateSpec_ActorWardenIdentity covers the two
// source-aware gates for actor_token_source=warden_identity: it must bind to a
// token_exchange source (only that driver consumes an actor token) and it must
// have a resolvable assertion audience.
func TestCredentialConfigStore_ValidateSpec_ActorWardenIdentity(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = nil // skip the test-mint block
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "jwtbearer-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "jwt_bearer"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "local-src", Type: "local"}))

	spec := func(name, source string, cfg map[string]string) *credential.CredSpec {
		full := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
			credential.ConfigActorTokenSource:   credential.SourceWardenIdentity,
		}
		for k, v := range cfg {
			full[k] = v
		}
		return &credential.CredSpec{Name: name, Type: "vault_token", Source: source, Config: credential.NewConfig(full)}
	}

	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{
			name: "accepted on token_exchange with explicit audience",
			spec: spec("obo-ok", "sts-src", map[string]string{
				credential.ConfigAssertionAudience: "https://sts.example/aud",
			}),
		},
		{
			name: "rejected on a non-token_exchange source",
			spec: spec("obo-bad-source", "local-src", map[string]string{
				credential.ConfigAssertionAudience: "https://sts.example/aud",
			}),
			errorMsg: "requires a 'token_exchange' source",
		},
		{
			name:     "rejected when audience missing and not derivable",
			spec:     spec("obo-no-aud", "sts-src", map[string]string{}),
			errorMsg: "is required when the subject or actor is",
		},
		{
			name: "rejected on a jwt_bearer grant (no actor slot)",
			spec: spec("obo-jwtbearer", "jwtbearer-src", map[string]string{
				credential.ConfigAssertionAudience: "https://sts.example/aud",
			}),
			errorMsg: "grant=jwt_bearer",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			if !contains(err.Error(), tt.errorMsg) {
				t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
			}
		})
	}
}

// TestCredentialConfigStore_ValidateSpec_IDJAGSubject: the subject of an ID-JAG request
// is an identity assertion the IdP issued, so a spec on an id_jag source names its type
// as id_token (the default), saml2 or refresh_token, and never has Warden sign it. Other
// grants are unaffected, and a source switched to id_jag under a spec that breaks
// these rules is refused until the spec is fixed.
func TestCredentialConfigStore_ValidateSpec_IDJAGSubject(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = nil // skip the test-mint block
	idJAG := map[string]string{
		"token_url": "https://idp.example/token", "resource_token_url": "https://as.example/token",
		"grant": "id_jag", "client_id": "c", "client_secret": "s",
	}
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "xaa", Type: credential.SourceTypeTokenExchange, Config: credential.NewConfig(idJAG),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))

	spec := func(name, source string, cfg map[string]string) *credential.CredSpec {
		full := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
			"audience":                          "https://as.example",
		}
		for k, v := range cfg {
			full[k] = v
		}
		return &credential.CredSpec{Name: name, Type: credential.TypeOAuthBearerToken, Source: source, Config: credential.NewConfig(full)}
	}

	for _, tt := range []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{name: "type left out", spec: spec("xaa-default", "xaa", nil)},
		{name: "id_token", spec: spec("xaa-id", "xaa", map[string]string{credential.ConfigSubjectTokenType: "id_token"})},
		{name: "saml2", spec: spec("xaa-saml", "xaa", map[string]string{credential.ConfigSubjectTokenType: "saml2"})},
		{name: "refresh_token", spec: spec("xaa-refresh", "xaa", map[string]string{credential.ConfigSubjectTokenType: "refresh_token"})},
		{name: "the URN of an allowed type", spec: spec("xaa-urn", "xaa", map[string]string{credential.ConfigSubjectTokenType: credential.TokenTypeIDToken})},
		{
			name:     "jwt",
			spec:     spec("xaa-jwt", "xaa", map[string]string{credential.ConfigSubjectTokenType: "jwt"}),
			errorMsg: `subject_token_type "jwt" cannot be used with grant=id_jag`,
		},
		{
			name:     "an access token",
			spec:     spec("xaa-at", "xaa", map[string]string{credential.ConfigSubjectTokenType: credential.TokenTypeAccessToken}),
			errorMsg: "cannot be used with grant=id_jag",
		},
		{
			name: "a subject Warden signs",
			spec: spec("xaa-wid", "xaa", map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				credential.ConfigAssertionAudience:  "https://idp.example",
			}),
			errorMsg: "subject_token_source=warden_identity cannot be used with grant=id_jag",
		},
		{
			name: "a subject Warden signs for the entity",
			spec: spec("xaa-wfe", "xaa", map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
				credential.ConfigAssertionAudience:  "https://idp.example",
			}),
			errorMsg: "subject_token_source=warden_entity cannot be used with grant=id_jag",
		},
		{name: "another grant is unaffected", spec: spec("sts-jwt", "sts-src", map[string]string{credential.ConfigSubjectTokenType: credential.TokenTypeJWT})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
		})
	}

	t.Run("a delegation with a Warden-signed actor stays allowed", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, spec("xaa-obo", "xaa", map[string]string{
			credential.ConfigActorTokenSource:  credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience: "https://idp.example",
		})))
		require.NoError(t, store.CreateSpec(ctx, spec("xaa-obo-entity", "xaa", map[string]string{
			credential.ConfigActorTokenSource:  credential.SourceWardenEntity,
			credential.ConfigAssertionAudience: "https://idp.example",
		})), "the entity may act, as the native identity may")
	})

	t.Run("a spec updated to a jwt subject", func(t *testing.T) {
		err := store.UpdateSpec(ctx, spec("xaa-id", "xaa", map[string]string{credential.ConfigSubjectTokenType: "jwt"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cannot be used with grant=id_jag")
	})

	t.Run("a conforming id_jag source updates", func(t *testing.T) {
		updated := maps.Clone(idJAG)
		updated["client_secret"] = "s2"
		require.NoError(t, store.UpdateSource(ctx, &credential.CredSource{
			Name: "xaa", Type: credential.SourceTypeTokenExchange, Config: credential.NewConfig(updated),
		}))
	})

	t.Run("a source switched to id_jag under a jwt subject", func(t *testing.T) {
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "to-id-jag", Type: credential.SourceTypeTokenExchange,
			Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
		}))
		require.NoError(t, store.CreateSpec(ctx, spec("to-id-jag-jwt", "to-id-jag", map[string]string{credential.ConfigSubjectTokenType: "jwt"})))

		err := store.UpdateSource(ctx, &credential.CredSource{
			Name: "to-id-jag", Type: credential.SourceTypeTokenExchange, Config: credential.NewConfig(idJAG),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `spec "to-id-jag-jwt"`)
		assert.Contains(t, err.Error(), "cannot be used with grant=id_jag")
		assert.Contains(t, err.Error(), "update the spec first")
	})

	t.Run("a source switched from id_jag keeps its specs", func(t *testing.T) {
		// A short name means the same type under every grant, so nothing is stranded.
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "from-id-jag", Type: credential.SourceTypeTokenExchange, Config: credential.NewConfig(idJAG),
		}))
		require.NoError(t, store.CreateSpec(ctx, spec("from-id-jag-spec", "from-id-jag", map[string]string{credential.ConfigSubjectTokenType: "id_token"})))
		require.NoError(t, store.UpdateSource(ctx, &credential.CredSource{
			Name: "from-id-jag", Type: credential.SourceTypeTokenExchange,
			Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
		}))
	})
}

// TestCredentialConfigStore_ValidateSpec_UserIdentitySubjectRequiresTokenExchange
// isolates the subject pin that makes retiring the federation-driver origin guards
// safe: subject_token_source=user_identity forwards the raw user credential as the
// RFC 8693 subject, so it must bind ONLY to a token_exchange source — a federation
// driver (vault/gcp/aws/azure) must never be handed the user's raw JWT as its own
// login token. Tested with NO actor, so the separate actor pin cannot mask it.
func TestCredentialConfigStore_ValidateSpec_UserIdentitySubjectRequiresTokenExchange(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = nil // skip the test-mint block
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "local-src", Type: "local"}))

	// Accepted on a token_exchange source (no actor, no assertion → no audience).
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "user-subj-ok", Type: "vault_token", Source: "sts-src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSubjectTokenSource: credential.SourceUserIdentity}),
	}))

	// Rejected on a non-token_exchange (federation) source — the subject pin fires
	// on its own, no actor present to mask it.
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "user-subj-bad", Type: "vault_token", Source: "local-src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSubjectTokenSource: credential.SourceUserIdentity}),
	})
	require.Error(t, err)
	if !contains(err.Error(), "user_identity") || !contains(err.Error(), "token_exchange") {
		t.Errorf("expected the subject pin to name user_identity + token_exchange, got %q", err.Error())
	}
}

// A public-client token_exchange source presents no client credential, so a spec that
// chains one in must be refused at create rather than fail every mint. The general
// token_exchange rule (client authentication is a source concern) already does it;
// this pins it for client_auth=none, whose source refuses secret_spec too.
func TestCredentialConfigStore_ValidateSpec_PublicClientRefusesChainedSecret(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = nil // skip the test-mint block
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "public-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://as.example/token", "client_auth": "none"}),
	}))

	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "public-ok", Type: "oauth_bearer_token", Source: "public-src",
		Config: credential.NewConfig(map[string]string{credential.ConfigSubjectTokenSource: credential.SourceUserIdentity}),
	}))

	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "public-chained", Type: "oauth_bearer_token", Source: "public-src",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
			credential.ConfigSecretSpec:         "some-client-secret",
		}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set secret_spec on the source")
}

// TestCredentialConfigStore_ValidateSpec_ActorSourceRequiresTokenExchange locks
// in that ANY actor token source — not just warden_identity — is pinned to a
// token_exchange source, since only that driver consumes an actor token; every
// other driver would silently drop it.
func TestCredentialConfigStore_ValidateSpec_ActorSourceRequiresTokenExchange(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = nil // skip the test-mint block
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "local-src", Type: "local"}))

	tests := []struct {
		name     string
		source   string
		actorSrc string
		errorMsg string // empty => expect success
	}{
		{"agent_identity actor on local source rejected", "local-src", credential.SourceAgentIdentity, "requires a 'token_exchange' source"},
		{"warden_identity actor on local source rejected", "local-src", credential.SourceWardenIdentity, "requires a 'token_exchange' source"},
		{"agent_identity actor on token_exchange accepted", "sts-src", credential.SourceAgentIdentity, ""},
		{"warden_identity actor on token_exchange accepted", "sts-src", credential.SourceWardenIdentity, ""},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// subject=user_identity so the actor pairing is valid regardless of actor source.
			err := store.CreateSpec(ctx, &credential.CredSpec{
				Name: fmt.Sprintf("actor-spec-%d", i), Type: "vault_token", Source: tt.source,
				Config: credential.NewConfig(map[string]string{
					credential.ConfigSubjectTokenSource: credential.SourceUserIdentity,
					credential.ConfigActorTokenSource:   tt.actorSrc,
					credential.ConfigAssertionAudience:  "https://sts.example/aud",
				}),
			})
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			if !contains(err.Error(), tt.errorMsg) {
				t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
			}
		})
	}
}

// testCredentialType is a minimal credential type for testing
type testCredentialType struct {
	typeName         string
	requiresRotation bool
}

func (t *testCredentialType) Metadata() credential.TypeMetadata {
	return credential.TypeMetadata{
		Name:        t.typeName,
		Category:    "test",
		Description: "Test credential type",
		DefaultTTL:  1 * time.Hour,
	}
}

func (t *testCredentialType) ConfigSchema() []*credential.FieldValidator {
	return nil // No schema required for test type
}

func (t *testCredentialType) ValidateConfig(config credential.Config, sourceName string) error {
	// No validation required for test type
	return nil
}

func (t *testCredentialType) Parse(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) (*credential.Credential, error) {
	// Convert map[string]interface{} to map[string]string for Data field
	dataStr := make(map[string]string)
	for k, v := range rawData {
		if str, ok := v.(string); ok {
			dataStr[k] = str
		}
	}

	return &credential.Credential{
		Type:     t.typeName,
		Category: "test",
		Data:     dataStr,
		LeaseTTL: leaseTTL,
		LeaseID:  leaseID,
	}, nil
}

func (t *testCredentialType) Validate(cred *credential.Credential) error {
	return nil
}

func (t *testCredentialType) Revoke(ctx context.Context, cred *credential.Credential, driver credential.SourceDriver) error {
	return nil
}

func (t *testCredentialType) RequiresSpecRotation() bool {
	return t.requiresRotation
}

func (t *testCredentialType) SensitiveConfigFields() []string          { return nil }
func (t *testCredentialType) StoredSecrets(credential.Config) []string { return nil }

func (t *testCredentialType) FieldSchemas() map[string]*credential.CredentialFieldSchema {
	return map[string]*credential.CredentialFieldSchema{}
}

// TestCredentialConfigStore_ValidateSource_ConfigValidation tests source config validation
func TestCredentialConfigStore_ValidateSource_ConfigValidation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Initialize driver registry
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)

	// Register a factory that validates config
	validatingFactory := &validatingDriverFactory{}
	if err := store.core.credentialDriverRegistry.RegisterFactory(validatingFactory); err != nil {
		t.Fatalf("failed to register validating driver: %v", err)
	}

	tests := []struct {
		name        string
		source      *credential.CredSource
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid config",
			source: &credential.CredSource{
				Name: "valid-config-source",
				Type: "validating_driver",
				Config: credential.NewConfig(map[string]string{
					"required_param": "value",
				}),
			},
			expectError: false,
		},
		{
			name: "missing required config",
			source: &credential.CredSource{
				Name:   "missing-config-source",
				Type:   "validating_driver",
				Config: credential.NewConfig(map[string]string{}),
			},
			expectError: true,
			errorMsg:    "invalid config for source type 'validating_driver'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSource(ctx, tt.source)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errorMsg)
				} else if tt.errorMsg != "" && !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

// validatingDriverFactory validates config during creation
type validatingDriverFactory struct{}

func (f *validatingDriverFactory) Type() string {
	return "validating_driver"
}

func (f *validatingDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &testDriver{}, nil
}

func (f *validatingDriverFactory) ValidateConfig(config credential.Config) error {
	if err := credential.ValidateRequired(config, "required_param"); err != nil {
		return err
	}
	return nil
}

func (f *validatingDriverFactory) SensitiveConfigFields() []string {
	return []string{}
}
func (f *validatingDriverFactory) StoredSecrets(credential.Config) []string { return nil }

func (f *validatingDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return "", fmt.Errorf("validating driver cannot infer type")
}

// TestCredentialConfigStore_ValidateSpec_SourceParamsValidation tests source params validation
func TestCredentialConfigStore_ValidateSpec_SourceParamsValidation(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Initialize type registry
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()

	// Register a type that validates source params
	validatingType := &validatingCredentialType{}
	if err := store.core.credentialTypeRegistry.Register(validatingType); err != nil {
		t.Fatalf("failed to register validating type: %v", err)
	}

	// Create a source first
	source := &credential.CredSource{
		Name: "test-source",
		Type: "local",
	}
	store.core.credentialDriverRegistry = nil
	if err := store.CreateSource(ctx, source); err != nil {
		t.Fatalf("failed to create source: %v", err)
	}

	tests := []struct {
		name        string
		spec        *credential.CredSpec
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid source params",
			spec: &credential.CredSpec{
				Name:   "valid-params-spec",
				Type:   "validating_type",
				Source: "test-source",
				Config: credential.NewConfig(map[string]string{
					"required_field": "value",
				}),
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: false,
		},
		{
			name: "missing required params",
			spec: &credential.CredSpec{
				Name:   "missing-params-spec",
				Type:   "validating_type",
				Source: "test-source",
				Config: credential.NewConfig(map[string]string{}),
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
			},
			expectError: true,
			errorMsg:    "invalid config for type 'validating_type'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errorMsg)
				} else if tt.errorMsg != "" && !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

// validatingCredentialType validates source params
type validatingCredentialType struct{}

func (t *validatingCredentialType) Metadata() credential.TypeMetadata {
	return credential.TypeMetadata{
		Name:        "validating_type",
		Category:    "test",
		Description: "Validating credential type",
		DefaultTTL:  1 * time.Hour,
	}
}

func (t *validatingCredentialType) ConfigSchema() []*credential.FieldValidator {
	return nil // No schema required for test type
}

func (t *validatingCredentialType) ValidateConfig(config credential.Config, sourceName string) error {
	if err := credential.ValidateRequired(config, "required_field"); err != nil {
		return err
	}
	return nil
}

func (t *validatingCredentialType) Parse(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) (*credential.Credential, error) {
	dataStr := make(map[string]string)
	for k, v := range rawData {
		if str, ok := v.(string); ok {
			dataStr[k] = str
		}
	}

	return &credential.Credential{
		Type:     "validating_type",
		Category: "test",
		Data:     dataStr,
		LeaseTTL: leaseTTL,
		LeaseID:  leaseID,
	}, nil
}

func (t *validatingCredentialType) Validate(cred *credential.Credential) error {
	return nil
}

func (t *validatingCredentialType) Revoke(ctx context.Context, cred *credential.Credential, driver credential.SourceDriver) error {
	return nil
}

func (t *validatingCredentialType) RequiresSpecRotation() bool {
	return false
}

func (t *validatingCredentialType) SensitiveConfigFields() []string          { return nil }
func (t *validatingCredentialType) StoredSecrets(credential.Config) []string { return nil }

func (t *validatingCredentialType) FieldSchemas() map[string]*credential.CredentialFieldSchema {
	return map[string]*credential.CredentialFieldSchema{}
}

// TestCredentialConfigStore_BuiltinLocalSource tests the built-in local source
func TestCredentialConfigStore_BuiltinLocalSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	t.Run("GetSource returns local source", func(t *testing.T) {
		source, err := store.GetSource(ctx, "local")
		if err != nil {
			t.Fatalf("failed to get local source: %v", err)
		}

		if source.Name != "local" {
			t.Errorf("expected source name 'local', got '%s'", source.Name)
		}

		if source.Type != "local" {
			t.Errorf("expected source type 'local', got '%s'", source.Type)
		}
	})

	t.Run("ListSources includes local source", func(t *testing.T) {
		// Create a custom source
		customSource := &credential.CredSource{
			Name: "custom-source",
			Type: "local",
		}
		if err := store.CreateSource(ctx, customSource); err != nil {
			t.Fatalf("failed to create custom source: %v", err)
		}

		sources, err := store.ListSources(ctx)
		if err != nil {
			t.Fatalf("failed to list sources: %v", err)
		}

		// Should have 2 sources: built-in local + custom
		if len(sources) != 2 {
			t.Errorf("expected 2 sources, got %d", len(sources))
		}

		// Built-in local should be first
		if sources[0].Name != "local" {
			t.Errorf("expected first source to be 'local', got '%s'", sources[0].Name)
		}
	})

	t.Run("Cannot create source named 'local'", func(t *testing.T) {
		localSource := &credential.CredSource{
			Name: "local",
			Type: "local",
		}

		err := store.CreateSource(ctx, localSource)
		if err == nil {
			t.Fatal("expected error when creating source named 'local', got nil")
		}

		expectedMsg := "cannot create source with reserved name 'local' (built-in source)"
		if err.Error() != expectedMsg {
			t.Errorf("expected error message '%s', got '%s'", expectedMsg, err.Error())
		}
	})

	t.Run("Cannot update built-in local source", func(t *testing.T) {
		localSource := &credential.CredSource{
			Name:   "local",
			Type:   "local",
			Config: credential.NewConfig(map[string]string{"some": "config"}),
		}

		err := store.UpdateSource(ctx, localSource)
		if err == nil {
			t.Fatal("expected error when updating built-in local source, got nil")
		}

		expectedMsg := "cannot update built-in source 'local'"
		if err.Error() != expectedMsg {
			t.Errorf("expected error message '%s', got '%s'", expectedMsg, err.Error())
		}
	})

	t.Run("Cannot delete built-in local source", func(t *testing.T) {
		err := store.DeleteSource(ctx, "local")
		if err == nil {
			t.Fatal("expected error when deleting built-in local source, got nil")
		}

		expectedMsg := "cannot delete built-in source 'local'"
		if err.Error() != expectedMsg {
			t.Errorf("expected error message '%s', got '%s'", expectedMsg, err.Error())
		}
	})

	t.Run("Can create spec using built-in local source", func(t *testing.T) {
		spec := &credential.CredSpec{
			Name:   "test-local-spec",
			Type:   "vault_token",
			Source: "local",
			Config: credential.NewConfig(map[string]string{
				"kv2_mount":   "secret",
				"secret_path": "db/creds",
			}),
			MinTTL: time.Hour,
			MaxTTL: 24 * time.Hour,
		}

		err := store.CreateSpec(ctx, spec)
		if err != nil {
			t.Fatalf("failed to create spec with local source: %v", err)
		}

		// Verify spec was created
		retrieved, err := store.GetSpec(ctx, "test-local-spec")
		if err != nil {
			t.Fatalf("failed to get spec: %v", err)
		}

		if retrieved.Source != "local" {
			t.Errorf("expected source name 'local', got '%s'", retrieved.Source)
		}
	})
}

// TestCredentialConfigStore_ClearNamespace tests clearing all specs and sources for a namespace
func TestCredentialConfigStore_ClearNamespace(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	// Create sources
	for _, name := range []string{"src-a", "src-b"} {
		err := store.CreateSource(ctx, &credential.CredSource{
			Name: name,
			Type: "local",
		})
		require.NoError(t, err)
	}

	// Create specs referencing the sources
	for _, name := range []string{"spec-a", "spec-b"} {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name:   name,
			Type:   "vault_token",
			Source: "src-a",
			MinTTL: 1 * time.Minute,
			MaxTTL: 1 * time.Hour,
		})
		require.NoError(t, err)
	}

	// Verify resources exist
	specs, err := store.ListSpecs(ctx)
	require.NoError(t, err)
	assert.Len(t, specs, 2)

	sources, err := store.ListSources(ctx)
	require.NoError(t, err)
	// ListSources includes the built-in "local" source
	assert.GreaterOrEqual(t, len(sources), 3)

	// Clear namespace
	err = store.ClearNamespace(ctx)
	require.NoError(t, err)

	// Verify specs are gone
	specs, err = store.ListSpecs(ctx)
	require.NoError(t, err)
	assert.Len(t, specs, 0)

	// Verify user sources are gone (built-in "local" is virtual, not in storage)
	sources, err = store.ListSources(ctx)
	require.NoError(t, err)
	// Only the built-in local source should remain
	assert.Len(t, sources, 1)
	assert.Equal(t, "local", sources[0].Name)
}

// TestCredentialConfigStore_ClearNamespace_Empty tests clearing an empty namespace
func TestCredentialConfigStore_ClearNamespace_Empty(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	err := store.ClearNamespace(ctx)
	require.NoError(t, err)
}

// TestCredentialConfigStore_ClearNamespace_Isolation tests that clearing one namespace
// doesn't affect another
func TestCredentialConfigStore_ClearNamespace_Isolation(t *testing.T) {
	store, _ := setupTestCredentialConfigStore(t)

	// Create two namespace contexts
	ns1 := &namespace.Namespace{ID: "ns1", Path: "ns1/", UUID: "ns1-uuid"}
	ns2 := &namespace.Namespace{ID: "ns2", Path: "ns2/", UUID: "ns2-uuid"}
	ctx1 := namespace.ContextWithNamespace(context.Background(), ns1)
	ctx2 := namespace.ContextWithNamespace(context.Background(), ns2)

	// Create source and spec in ns1
	require.NoError(t, store.CreateSource(ctx1, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx1, &credential.CredSpec{
		Name: "spec", Type: "vault_token", Source: "src", MinTTL: time.Minute, MaxTTL: time.Hour,
	}))

	// Create source and spec in ns2
	require.NoError(t, store.CreateSource(ctx2, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx2, &credential.CredSpec{
		Name: "spec", Type: "vault_token", Source: "src", MinTTL: time.Minute, MaxTTL: time.Hour,
	}))

	// Clear ns1
	require.NoError(t, store.ClearNamespace(ctx1))

	// ns1 should be empty
	specs1, err := store.ListSpecs(ctx1)
	require.NoError(t, err)
	assert.Len(t, specs1, 0)

	// ns2 should still have its resources
	specs2, err := store.ListSpecs(ctx2)
	require.NoError(t, err)
	assert.Len(t, specs2, 1)
}

// connectGatedDriver mints into an error so tests can detect whether the
// validation test-mint ran; connect-gating itself is a credential-type property
// (connectGatedCredType), not a driver one.
type connectGatedDriverFactory struct{}

func (f *connectGatedDriverFactory) Type() string { return "connect_driver" }
func (f *connectGatedDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &connectGatedDriver{}, nil
}
func (f *connectGatedDriverFactory) ValidateConfig(config credential.Config) error { return nil }
func (f *connectGatedDriverFactory) SensitiveConfigFields() []string               { return nil }
func (f *connectGatedDriverFactory) StoredSecrets(credential.Config) []string      { return nil }
func (f *connectGatedDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return "connect_cred", nil
}

type connectGatedDriver struct{}

func (d *connectGatedDriver) Type() string { return "connect_driver" }
func (d *connectGatedDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", fmt.Errorf("mint must not run for an unconnected spec")
}
func (d *connectGatedDriver) Revoke(ctx context.Context, leaseID string) error { return nil }
func (d *connectGatedDriver) Cleanup(ctx context.Context) error                { return nil }

// connectGatedCredType implements credential.ConnectGated: authorization_code
// specs require connecting, and count as connected once a token is sealed.
type connectGatedCredType struct {
	testCredentialType
}

func (t *connectGatedCredType) RequiresConnect(config credential.Config) bool {
	return config.Get("auth_method") == "authorization_code"
}
func (t *connectGatedCredType) IsConnected(config credential.Config) bool {
	return config.Get("refresh_token") != "" || config.Get("access_token") != ""
}

func TestCredentialConfigStore_ValidateSpec_ConnectGating(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
	require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(&connectGatedDriverFactory{}))
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, store.core.credentialTypeRegistry.Register(&connectGatedCredType{testCredentialType{typeName: "connect_cred"}}))

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "gh-src", Type: "connect_driver"}))

	// (a) An unconnected authorization_code spec creates: the test-mint is skipped
	// even though MintCredential would error.
	unconnected := &credential.CredSpec{
		Name: "gh", Type: "connect_cred", Source: "gh-src",
		Config: credential.NewConfig(map[string]string{"auth_method": "authorization_code"}),
	}
	require.NoError(t, store.CreateSpec(ctx, unconnected),
		"unconnected authcode spec should create with the test-mint skipped")

	// (b) rotation_period is rejected for a connect-gated spec.
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gh-rot", Type: "connect_cred", Source: "gh-src",
		Config:         credential.NewConfig(map[string]string{"auth_method": "authorization_code"}),
		RotationPeriod: time.Hour,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation_period is not supported")

	// (c) A connected spec runs the test-mint (which errors with this mock) — both
	// the refresh-token and the static access-token connected states.
	for _, connectedCfg := range []map[string]string{
		{"auth_method": "authorization_code", "refresh_token": "rt"},
		{"auth_method": "authorization_code", "access_token": "static"},
	} {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "gh-conn-" + connectedCfg["refresh_token"] + connectedCfg["access_token"],
			Type: "connect_cred", Source: "gh-src", Config: credential.NewConfig(connectedCfg),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential test failed")
	}

	// (d) Updating the unconnected spec to a connected config runs the test-mint
	// (fails) — unless SkipVerification is set, which the connect seal / write-back use.
	unconnected.Config = unconnected.Config.With("refresh_token", "rt")
	err = store.UpdateSpec(ctx, unconnected)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential test failed")

	require.NoError(t, store.UpdateSpec(ctx, unconnected, UpdateSpecOptions{SkipVerification: true}),
		"UpdateSpec with SkipVerification should skip the test-mint")
}

// fakeHvaultFactory registers under the hvault source type with no-op create/validate,
// so tests can exercise the hvault-specific rotation_period rule without a live OpenBao.
type fakeHvaultFactory struct{}

func (f *fakeHvaultFactory) Type() string { return credential.SourceTypeVault }
func (f *fakeHvaultFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &testDriver{}, nil
}
func (f *fakeHvaultFactory) ValidateConfig(config credential.Config) error { return nil }
func (f *fakeHvaultFactory) SensitiveConfigFields() []string               { return nil }
func (f *fakeHvaultFactory) StoredSecrets(credential.Config) []string      { return nil }
func (f *fakeHvaultFactory) InferCredentialType(_ credential.Config) (string, error) {
	return credential.TypeVaultToken, nil
}

// TestCredentialConfigStore_ValidateSource_HvaultRotationPeriod verifies that a keyless
// hvault federation source may omit rotation_period, while the rotatable approle/token
// path still requires it.
func TestCredentialConfigStore_ValidateSource_HvaultRotationPeriod(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
	if err := store.core.credentialDriverRegistry.RegisterFactory(&fakeHvaultFactory{}); err != nil {
		t.Fatalf("register fake hvault factory: %v", err)
	}

	tests := []struct {
		name        string
		config      credential.Config
		expectError bool
		errorMsg    string
	}{
		{
			name:        "oidc_federation without rotation_period is allowed",
			config:      credential.NewConfig(map[string]string{"auth_method": "oidc_federation", "jwt_role": "warden-agents"}),
			expectError: false,
		},
		{
			name:        "approle without rotation_period is rejected",
			config:      credential.NewConfig(map[string]string{"auth_method": "approle"}),
			expectError: true,
			errorMsg:    "rotation_period is required",
		},
		{
			name:        "empty auth_method without rotation_period is rejected",
			config:      credential.NewConfig(map[string]string{}),
			expectError: true,
			errorMsg:    "rotation_period is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := &credential.CredSource{Name: "src", Type: credential.SourceTypeVault, Config: tt.config}
			err := store.ValidateSource(ctx, src)
			if tt.expectError {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.errorMsg)
				}
				if !contains(err.Error(), tt.errorMsg) {
					t.Errorf("expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// fakeFederationFactory registers under an arbitrary source type with no-op
// create/validate, so the cross-type federation rule can be exercised without a
// live provider behind any of them.
type fakeFederationFactory struct{ sourceType string }

func (f *fakeFederationFactory) Type() string { return f.sourceType }
func (f *fakeFederationFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &testDriver{}, nil
}
func (f *fakeFederationFactory) ValidateConfig(config credential.Config) error { return nil }
func (f *fakeFederationFactory) SensitiveConfigFields() []string               { return nil }
func (f *fakeFederationFactory) StoredSecrets(credential.Config) []string      { return nil }
func (f *fakeFederationFactory) InferCredentialType(_ credential.Config) (string, error) {
	return credential.TypeAPIKey, nil
}

// TestCredentialConfigStore_FederationSourceRejectsRotationPeriod covers the rule
// across every federation-capable source type, not just the one that prompted it.
//
// A federated source holds no secret, so the driver reports SupportsRotation false
// and the manager can never complete a cycle: it retries, parks the entry as
// failed, and comes back an hour later, forever. Rejecting at create is what keeps
// that entry from existing.
func TestCredentialConfigStore_FederationSourceRejectsRotationPeriod(t *testing.T) {
	federationTypes := []string{
		credential.SourceTypeAWS,
		credential.SourceTypeAzure,
		credential.SourceTypeGCP,
		credential.SourceTypeVault,
		credential.SourceTypeKubernetes,
		credential.SourceTypeAlicloud,
		credential.SourceTypeAnthropic,
		credential.SourceTypeOpenAI,
	}

	for _, sourceType := range federationTypes {
		t.Run(sourceType, func(t *testing.T) {
			store, ctx := setupTestCredentialConfigStore(t)
			store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
			require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(
				&fakeFederationFactory{sourceType: sourceType}))

			err := store.CreateSource(ctx, &credential.CredSource{
				Name:           "fed-src",
				Type:           sourceType,
				Config:         credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
				RotationPeriod: 48 * time.Hour,
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "rotation_period does not apply to a federated credential source")

			// Without the period the same source is fine, and is not enrolled.
			require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
				Name:   "fed-src",
				Type:   sourceType,
				Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
			}))
		})
	}
}

// TestCredentialConfigStore_FederationRotationGateRunsOnUpdate pins that the rule
// is in the shared validator, so an edit cannot slip a rotation_period onto a
// federated source that create would have refused.
func TestCredentialConfigStore_FederationRotationGateRunsOnUpdate(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
	require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(
		&fakeFederationFactory{sourceType: credential.SourceTypeAWS}))

	// The update path presents the whole record, carrying rotation_period over from
	// the stored entry — so this is the shape every edit of such a source takes.
	updated := &credential.CredSource{
		Name:           "fed-src",
		Type:           credential.SourceTypeAWS,
		Config:         credential.NewConfig(map[string]string{"auth_method": "oidc_federation", "region": "us-east-1"}),
		RotationPeriod: 48 * time.Hour,
	}

	err := store.validateSource(ctx, updated, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation_period does not apply to a federated credential source")

	// Clearing the period is what makes the record editable again.
	updated.RotationPeriod = 0
	require.NoError(t, store.validateSource(ctx, updated, false))
}

// unrotatableFactory opts in to RotationConfigValidator and refuses unless the
// config names a management user, mirroring how a real driver reports that it has
// nothing to rotate with.
type unrotatableFactory struct{ sourceType string }

func (f *unrotatableFactory) Type() string { return f.sourceType }
func (f *unrotatableFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &testDriver{}, nil
}
func (f *unrotatableFactory) ValidateConfig(config credential.Config) error { return nil }
func (f *unrotatableFactory) SensitiveConfigFields() []string               { return nil }
func (f *unrotatableFactory) StoredSecrets(credential.Config) []string      { return nil }
func (f *unrotatableFactory) InferCredentialType(_ credential.Config) (string, error) {
	return credential.TypeAPIKey, nil
}
func (f *unrotatableFactory) ValidateRotationConfig(config credential.Config) error {
	if config.Get("management_user_name") == "" {
		return fmt.Errorf("management_user_name is required")
	}
	return nil
}

// A rotation_period the driver can never honour is refused at write time.
//
// Accepted, it produces no error an operator ever sees: the manager finds
// SupportsRotation false, retries to MaxRotateAttempts, parks the entry as failed,
// returns after FailedMinAge and repeats for the life of the source, entirely in
// the server log.
//
// The check is opt-in per factory, because SupportsRotation cannot be consulted at
// config time — some implementations probe the upstream to answer, and others
// answer false for configurations that are required to carry a rotation_period
// anyway.
func TestCredentialConfigStore_UnrotatableSourceRejectsRotationPeriod(t *testing.T) {
	newStore := func(t *testing.T) (*CredentialConfigStore, context.Context) {
		store, ctx := setupTestCredentialConfigStore(t)
		store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
		require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(
			&unrotatableFactory{sourceType: credential.SourceTypeAlicloud}))
		return store, ctx
	}

	t.Run("refused when the config cannot rotate", func(t *testing.T) {
		store, ctx := newStore(t)
		err := store.CreateSource(ctx, &credential.CredSource{
			Name:           "unrotatable",
			Type:           credential.SourceTypeAlicloud,
			Config:         credential.NewConfig(map[string]string{"access_key_id": "LTAI-mgmt"}),
			RotationPeriod: 48 * time.Hour,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period cannot be honoured")
		assert.Contains(t, err.Error(), "management_user_name")
	})

	t.Run("allowed once the config can rotate", func(t *testing.T) {
		store, ctx := newStore(t)
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "rotatable",
			Type: credential.SourceTypeAlicloud,
			Config: credential.NewConfig(map[string]string{
				"access_key_id":        "LTAI-mgmt",
				"management_user_name": "warden-management",
			}),
			RotationPeriod: 48 * time.Hour,
		}))
	})

	t.Run("not consulted without a rotation_period", func(t *testing.T) {
		store, ctx := newStore(t)
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name:   "no-rotation",
			Type:   credential.SourceTypeAlicloud,
			Config: credential.NewConfig(map[string]string{"access_key_id": "LTAI-mgmt"}),
		}))
	})

	// The gate lives in the shared validator, so an edit cannot slip a
	// rotation_period past what create would have refused.
	t.Run("runs on update too", func(t *testing.T) {
		store, ctx := newStore(t)
		err := store.validateSource(ctx, &credential.CredSource{
			Name:           "unrotatable",
			Type:           credential.SourceTypeAlicloud,
			Config:         credential.NewConfig(map[string]string{"access_key_id": "LTAI-mgmt"}),
			RotationPeriod: 48 * time.Hour,
		}, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period cannot be honoured")
	})
}

// TestCredentialConfigStore_ChainedSpecRejectsRotationPeriod covers the spec half
// of the same rule.
//
// A chained source was already refused a rotation_period; a chained *spec* was not,
// though it embeds no secret either — its material is fetched per request from the
// spec it references. Such a spec was accepted and enrolled, then failed every
// cycle because its driver is not a SpecRotatable.
//
// Both places a spec can be chained are covered: on the spec itself, and inherited
// from its source. They resolve spec-over-source, matching the minting path.
func TestCredentialConfigStore_ChainedSpecRejectsRotationPeriod(t *testing.T) {
	setup := func(t *testing.T) (*CredentialConfigStore, context.Context) {
		t.Helper()
		store, ctx := setupTestCredentialConfigStore(t)
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
		// Session-pinned, as validateSecretSpecRef requires of a referenced spec.
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ref-secret", Type: "vault_token", Source: "src",
			Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
		}))
		return store, ctx
	}

	t.Run("chained on the spec", func(t *testing.T) {
		store, ctx := setup(t)
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "apikey-src", Type: credential.SourceTypeAPIKey, Config: credential.NewConfig(map[string]string{}),
		}))

		chained := &credential.CredSpec{
			Name: "chained-rotating", Type: credential.TypeAPIKey, Source: "apikey-src",
			Config: credential.NewConfig(map[string]string{
				credential.ConfigSecretSpec:  "ref-secret",
				credential.ConfigSecretField: "api_key",
			}),
			RotationPeriod: 24 * time.Hour,
		}
		err := store.CreateSpec(ctx, chained)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a chained credential spec")

		// Without the period the same spec is fine.
		chained.RotationPeriod = 0
		require.NoError(t, store.CreateSpec(ctx, chained))

		// And the rule is in the shared validator, so an edit cannot add one back.
		chained.RotationPeriod = 24 * time.Hour
		err = store.validateSpec(ctx, chained, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a chained credential spec")
	})

	t.Run("chained on the source", func(t *testing.T) {
		store, ctx := setup(t)
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "apikey-chained-src", Type: credential.SourceTypeAPIKey,
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "ref-secret"}),
		}))

		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "inherits-chaining", Type: credential.TypeAPIKey, Source: "apikey-chained-src",
			Config:         credential.NewConfig(map[string]string{credential.ConfigSecretField: "api_key"}),
			RotationPeriod: 24 * time.Hour,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a chained credential spec")
	})
}

// TestCredentialConfigStore_GitLabChaining covers the two gitlab-specific chaining
// guards: chaining is a source concern (never spec-level), and a chained source
// owns no secret so it has nothing to rotate.
func TestCredentialConfigStore_GitLabChaining(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	// Referenced secret-spec: session-pinned, as validateSecretSpecRef requires.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gl-pat", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
	}))

	gitlabSource := func(name string, extra map[string]string) *credential.CredSource {
		cfg := map[string]string{
			"gitlab_address":            "https://gitlab.example.com",
			"auth_method":               "pat",
			credential.ConfigSecretSpec: "gl-pat",
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return &credential.CredSource{Name: name, Type: credential.SourceTypeGitLab, Config: credential.NewConfig(cfg)}
	}

	// A chained gitlab source carries no inline token and is accepted.
	require.NoError(t, store.CreateSource(ctx, gitlabSource("gl-keyless", nil)))

	// Rotation belongs to whoever owns the referenced secret, not to this source.
	rotating := gitlabSource("gl-rotating", nil)
	rotating.RotationPeriod = 24 * time.Hour
	err := store.CreateSource(ctx, rotating)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation_period does not apply to a chained source")

	specConfig := func(extra map[string]string) map[string]string {
		cfg := map[string]string{
			"mint_method":  "project_access_token",
			"project_id":   "42",
			"token_name":   "warden-minted",
			"scopes":       "api",
			"access_level": "30",
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return cfg
	}

	// An ordinary spec on a chained source is unchanged — it inherits the chain from
	// the source and needs no chaining config of its own.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gl-backend", Type: credential.TypeGitLabAccessToken, Source: "gl-keyless",
		Config: credential.NewConfig(specConfig(nil)),
	}))

	// Spec-level secret_spec would leave the source's inline token as dead config
	// and slip past the source-level auth_method gate, so it is rejected with
	// guidance rather than silently accepted.
	err = store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gl-spec-level", Type: credential.TypeGitLabAccessToken, Source: "gl-keyless",
		Config: credential.NewConfig(specConfig(map[string]string{credential.ConfigSecretSpec: "gl-pat"})),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set secret_spec on the source")
}

// A fine-grained gitlab token needs a source that authenticates as a user, and a
// short ttl on one that cannot revoke it. Both the write of the spec and that of
// its source can break the rule, so both are checked.
func TestCredentialConfigStore_GitLabFineGrained(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gl-pat", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
	}))

	source := func(name string, extra map[string]string) *credential.CredSource {
		return &credential.CredSource{Name: name, Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{"gitlab_address": "https://gitlab.example.com"}).WithAll(extra)}
	}
	inline := map[string]string{"auth_method": "pat", "personal_access_token": "glpat-x"}
	chained := map[string]string{"auth_method": "pat", "secret_spec": "gl-pat"}
	oauth2 := map[string]string{"auth_method": "oauth2", "application_id": "app", "application_secret": "s"}
	require.NoError(t, store.CreateSource(ctx, source("gl-inline", inline)))
	require.NoError(t, store.CreateSource(ctx, source("gl-chained", chained)))
	require.NoError(t, store.CreateSource(ctx, source("gl-oauth2", oauth2)))

	spec := func(name, source, ttl string) *credential.CredSpec {
		return &credential.CredSpec{Name: name, Type: credential.TypeGitLabAccessToken, Source: source,
			Config: credential.NewConfig(map[string]string{
				"mint_method": "personal_access_token", "project_ids": "6", "permissions": "read_job", "ttl": ttl,
			})}
	}
	require.NoError(t, store.CreateSpec(ctx, spec("long", "gl-inline", "720h")))
	require.NoError(t, store.CreateSpec(ctx, spec("short", "gl-chained", "24h")))

	const ceiling, needsPAT = "exceeds the 24h0m0s ceiling", "requires a gitlab source with auth_method=pat"
	assert.ErrorContains(t, store.CreateSpec(ctx, spec("long-chained", "gl-chained", "25h")), ceiling)
	assert.ErrorContains(t, store.CreateSpec(ctx, spec("on-oauth2", "gl-oauth2", "1h")), needsPAT)
	assert.ErrorContains(t, store.UpdateSpec(ctx, spec("short", "gl-chained", "25h")), ceiling)

	err := store.UpdateSource(ctx, source("gl-inline", chained))
	assert.ErrorContains(t, err, ceiling)
	assert.ErrorContains(t, err, `spec "long"`)
	assert.ErrorContains(t, store.UpdateSource(ctx, source("gl-inline", oauth2)), needsPAT)

	require.NoError(t, store.UpdateSpec(ctx, spec("long", "gl-inline", "1h")))
	assert.NoError(t, store.UpdateSource(ctx, source("gl-inline", chained)))
}

// TestCredentialConfigStore_ScalewayChaining covers a source type where the two mint
// methods chain different secrets at different levels: dynamic_keys chains the
// management key on the SOURCE (it authenticates the source's IAM calls), while
// static_keys chains the credential pair on the SPEC (it is that spec's credential
// and authenticates nothing of the source's).
func TestCredentialConfigStore_ScalewayChaining(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	for _, name := range []string{"scw-mgmt", "scw-pair"} {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: name, Type: "vault_token", Source: "src",
			Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
		}))
	}

	// A chained scaleway source carries no management key of its own.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "scw-keyless", Type: credential.SourceTypeScaleway,
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "scw-mgmt"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "scw-inline", Type: credential.SourceTypeScaleway,
		Config: credential.NewConfig(map[string]string{"management_secret_key": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"}),
	}))

	// dynamic_keys inherits the source's chain and needs no config of its own.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "scw-dynamic", Type: credential.TypeScalewayKeys, Source: "scw-keyless",
		Config: credential.NewConfig(map[string]string{"mint_method": "dynamic_keys", "application_id": "app-1"}),
	}))

	// A static_keys spec names its own reference, and may sit on the same source.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "scw-static", Type: credential.TypeScalewayKeys, Source: "scw-keyless",
		Config: credential.NewConfig(map[string]string{"mint_method": "static_keys", credential.ConfigSecretSpec: "scw-pair"}),
	}))

	// Source-level routing would hand a static_keys spec the management payload,
	// which is not its credential.
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "scw-static-inheriting", Type: credential.TypeScalewayKeys, Source: "scw-keyless",
		Config: credential.NewConfig(map[string]string{
			"mint_method": "static_keys",
			"access_key":  "SCWXXXXXXXXXXXXXXXXX",
			"secret_key":  "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
		}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must set its own secret_spec")

	// The rest of the matrix — a spec-level secret_spec on dynamic_keys, an inline
	// pair or a secret_field alongside a chained static_keys spec — is owned by
	// ScalewayKeysCredType.ValidateConfig, which sees everything it needs in spec
	// config. It is covered in credential/types/scaleway_keys_test.go, and cannot be
	// exercised here: this harness builds a Core with no credentialTypeRegistry, so
	// the type validator never runs.

	// Rotation belongs to whoever owns the referenced secret.
	rotating := &credential.CredSource{
		Name: "scw-rotating", Type: credential.SourceTypeScaleway,
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "scw-mgmt"}),
	}
	rotating.RotationPeriod = 24 * time.Hour
	err = store.CreateSource(ctx, rotating)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation_period does not apply to a chained source")

	// A source that reads as keyless must not still store the key chaining removes.
	// That rule belongs to the driver factory, which this harness has no registry
	// for; it is covered by TestScalewayDriverFactory_ValidateConfig_Chaining.
}

// TestCredentialConfigStore_OAuth2Chaining covers the guards on an oauth2 source that
// fetches its whole client credential per mint: chaining is a source concern, the pair
// must not be half-configured, and the consent flow cannot reach chained material.
func TestCredentialConfigStore_OAuth2Chaining(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	// Referenced secret-spec: session-pinned, as validateSecretSpecRef requires.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "idp-client-credential", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
	}))

	// The keyless source stores neither half of the client credential.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "oauth-keyless", Type: credential.SourceTypeOAuth2,
		Config: credential.NewConfig(map[string]string{
			"token_url":                  "https://identity.example.com/oauth/token",
			credential.ConfigSecretSpec:  "idp-client-credential",
			credential.ConfigSecretField: "client_secret",
		}),
	}))

	// Rotation belongs to whoever owns the referenced secret, not to this source.
	rotating := &credential.CredSource{
		Name: "oauth-rotating", Type: credential.SourceTypeOAuth2,
		Config: credential.NewConfig(map[string]string{
			"token_url":                 "https://identity.example.com/oauth/token",
			credential.ConfigSecretSpec: "idp-client-credential",
		}),
		RotationPeriod: 24 * time.Hour,
	}
	err := store.CreateSource(ctx, rotating)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation_period does not apply to a chained source")

	// An ordinary spec on a chained source inherits the chain and needs no chaining
	// config of its own.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "api", Type: credential.TypeOAuthBearerToken, Source: "oauth-keyless",
		Config: credential.NewConfig(map[string]string{"scope": "read"}),
	}))

	// Spec-level secret_spec would shadow the source's and leave the mint with no
	// client credential.
	err = store.CreateSpec(ctx, &credential.CredSpec{
		Name: "spec-level", Type: credential.TypeOAuthBearerToken, Source: "oauth-keyless",
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "idp-client-credential"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "for an oauth2 source, set secret_spec on the source")

	// The consent steps run on the system backend with no caller, so they have no
	// identity to fetch the chained pair as.
	err = store.CreateSpec(ctx, &credential.CredSpec{
		Name: "consent", Type: credential.TypeOAuthBearerToken, Source: "oauth-keyless",
		Config: credential.NewConfig(map[string]string{"auth_method": "authorization_code"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "supports auth_method=client_credentials only")

	// client_id/client_secret resolve spec-over-source, so a half left on the spec
	// would be presented against the other half fetched from the chain.
	for _, key := range []string{"client_id", "client_secret"} {
		err = store.CreateSpec(ctx, &credential.CredSpec{
			Name: "inline-" + key, Type: credential.TypeOAuthBearerToken, Source: "oauth-keyless",
			Config: credential.NewConfig(map[string]string{key: "inline-value"}),
		})
		require.Error(t, err, key)
		assert.Contains(t, err.Error(), key+" must be omitted when the source sets secret_spec")
	}

	// The same holds for a key and the kid stored beside it: on a chained
	// private_key_jwt source both come from the payload, together.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "oauth-keyless-jwt", Type: credential.SourceTypeOAuth2,
		Config: credential.NewConfig(map[string]string{
			"token_url":                 "https://identity.example.com/oauth/token",
			"client_auth":               "private_key_jwt",
			credential.ConfigSecretSpec: "idp-client-credential",
		}),
	}))
	for _, key := range []string{"client_id", "private_key", "client_assertion_kid"} {
		err = store.CreateSpec(ctx, &credential.CredSpec{
			Name: "inline-jwt-" + key, Type: credential.TypeOAuthBearerToken, Source: "oauth-keyless-jwt",
			Config: credential.NewConfig(map[string]string{key: "inline-value"}),
		})
		require.Error(t, err, key)
		assert.Contains(t, err.Error(), key+" must be omitted when the source sets secret_spec")
	}

	// A kms source sends a kid — the capability's — so a spec's is refused for the real
	// reason, that the payload supplies the whole credential, not as a half the method
	// never sends.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "oauth-kms", Type: credential.SourceTypeOAuth2,
		Config: credential.NewConfig(map[string]string{
			"token_url":                 "https://identity.example.com/oauth/token",
			"client_auth":               "kms_private_key_jwt",
			credential.ConfigSecretSpec: "idp-client-credential",
		}),
	}))
	for _, key := range []string{"client_id", "client_secret", "private_key", "client_assertion_kid"} {
		err = store.CreateSpec(ctx, &credential.CredSpec{
			Name: "inline-kms-" + key, Type: credential.TypeOAuthBearerToken, Source: "oauth-kms",
			Config: credential.NewConfig(map[string]string{key: "inline-value"}),
		})
		require.Error(t, err, key)
		assert.Contains(t, err.Error(), key+" must be omitted when the source sets secret_spec")
	}
}

// TestCredentialConfigStore_OAuth2ClientAuthMismatch: a spec's client credential is
// presented with its source's client_auth, so a spec may hold only the half that method
// sends. Anything else would be stored, and reported as stored, while never sent.
func TestCredentialConfigStore_OAuth2ClientAuthMismatch(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	for name, clientAuth := range map[string]string{"oauth-post": "", "oauth-basic": "client_secret_basic", "oauth-jwt": "private_key_jwt"} {
		cfg := map[string]string{"token_url": "https://identity.example.com/oauth/token"}
		if clientAuth != "" {
			cfg["client_auth"] = clientAuth
		}
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: name, Type: credential.SourceTypeOAuth2, Config: credential.NewConfig(cfg),
		}))
	}

	cases := []struct {
		source string
		config map[string]string
		errMsg string
	}{
		{"oauth-post", map[string]string{"auth_method": "authorization_code", "client_id": "c", "client_secret": "s"}, ""},
		{"oauth-post", map[string]string{"auth_method": "authorization_code", "client_id": "c", "private_key": "PEM"}, "private_key must be omitted from a spec on an oauth2 source with client_auth=client_secret_post"},
		{"oauth-basic", map[string]string{"auth_method": "authorization_code", "client_id": "c", "client_assertion_kid": "k"}, "client_assertion_kid must be omitted from a spec on an oauth2 source with client_auth=client_secret_basic"},
		{"oauth-jwt", map[string]string{"auth_method": "authorization_code", "client_id": "c", "private_key": "PEM", "client_assertion_kid": "k"}, ""},
		{"oauth-jwt", map[string]string{"auth_method": "authorization_code", "client_id": "c", "client_secret": "s"}, "client_secret must be omitted from a spec on an oauth2 source with client_auth=private_key_jwt"},
		// A kid names the key stored beside it; with no key of its own the spec signs
		// with the source's, under the source's kid, and its own would be ignored.
		{"oauth-jwt", map[string]string{"client_id": "c", "client_assertion_kid": "k"}, "client_assertion_kid names the key stored beside it, and this spec has none"},
		// A client id of its own with the source's key is an ordinary override.
		{"oauth-jwt", map[string]string{"auth_method": "authorization_code", "client_id": "other-client"}, ""},
	}
	for i, tc := range cases {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: fmt.Sprintf("spec-%d", i), Type: credential.TypeOAuthBearerToken, Source: tc.source,
			Config: credential.NewConfig(tc.config),
		})
		if tc.errMsg == "" {
			assert.NoError(t, err, "case %d", i)
			continue
		}
		require.Error(t, err, "case %d", i)
		assert.Contains(t, err.Error(), tc.errMsg, "case %d", i)
	}
}

// TestCredentialConfigStore_OAuth2ClientAuthChangeStrandsNoSpec: changing a source's
// client_auth changes which half of each bound spec's client credential is sent. A
// spec still holding the other half would keep reporting a stored secret while every
// mint failed, so the source edit is refused until the spec is fixed.
func TestCredentialConfigStore_OAuth2ClientAuthChangeStrandsNoSpec(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	cfg := map[string]string{
		"token_url": "https://identity.example.com/oauth/token",
		"auth_url":  "https://identity.example.com/oauth/authorize",
	}
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "oauth", Type: credential.SourceTypeOAuth2, Config: credential.NewConfig(cfg),
	}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "alice", Type: credential.TypeOAuthBearerToken, Source: "oauth",
		Config: credential.NewConfig(map[string]string{"auth_method": "authorization_code", "client_id": "c", "client_secret": "s"}),
	}))

	jwtCfg := map[string]string{"client_auth": "private_key_jwt"}
	for k, v := range cfg {
		jwtCfg[k] = v
	}
	err := store.UpdateSource(ctx, &credential.CredSource{
		Name: "oauth", Type: credential.SourceTypeOAuth2, Config: credential.NewConfig(jwtCfg),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `spec "alice"`)
	assert.Contains(t, err.Error(), "client_secret must be omitted from a spec on an oauth2 source with client_auth=private_key_jwt")

	// Basic sends the same half as post, so that change strands nothing.
	basicCfg := map[string]string{"client_auth": "client_secret_basic"}
	for k, v := range cfg {
		basicCfg[k] = v
	}
	require.NoError(t, store.UpdateSource(ctx, &credential.CredSource{
		Name: "oauth", Type: credential.SourceTypeOAuth2, Config: credential.NewConfig(basicCfg),
	}))
}

// leasingDriver mints a credential that carries a lease, so tests can observe
// what becomes of the credential a spec's validation test-mint creates at the
// source. The factory keeps the record because Create hands out a fresh driver.
type leasingDriverFactory struct {
	leaseID   string
	mintErr   error
	verifyErr error
	revoked   []string
}

func (f *leasingDriverFactory) Type() string { return "leasing_driver" }
func (f *leasingDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return &leasingDriver{factory: f}, nil
}
func (f *leasingDriverFactory) ValidateConfig(config credential.Config) error { return nil }
func (f *leasingDriverFactory) SensitiveConfigFields() []string               { return nil }
func (f *leasingDriverFactory) StoredSecrets(credential.Config) []string      { return nil }
func (f *leasingDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return "leasing_cred", nil
}

type leasingDriver struct{ factory *leasingDriverFactory }

func (d *leasingDriver) Type() string { return "leasing_driver" }
func (d *leasingDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return map[string]interface{}{"token": "minted"}, nil, time.Hour, d.factory.leaseID, d.factory.mintErr
}
func (d *leasingDriver) Revoke(ctx context.Context, leaseID string) error {
	d.factory.revoked = append(d.factory.revoked, leaseID)
	return nil
}
func (d *leasingDriver) Cleanup(ctx context.Context) error { return nil }
func (d *leasingDriver) VerifySpec(ctx context.Context, spec *credential.CredSpec) error {
	return d.factory.verifyErr
}

// TestCredentialConfigStore_ValidateSpec_ReleasesTestMintLease covers the
// credential a spec write creates at the source just to prove the spec works.
// Nothing downstream knows that lease exists — it is never cached and never
// registered with the expiration manager — so validation is its only chance to go
// back. A source whose credentials carry no expiry of their own would otherwise
// accumulate one live, fully privileged credential per spec write.
func TestCredentialConfigStore_ValidateSpec_ReleasesTestMintLease(t *testing.T) {
	setup := func(t *testing.T, factory *leasingDriverFactory) (*CredentialConfigStore, context.Context) {
		t.Helper()
		store, ctx := setupTestCredentialConfigStore(t)
		store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
		require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(factory))
		store.core.credentialTypeRegistry = credential.NewTypeRegistry()
		require.NoError(t, store.core.credentialTypeRegistry.Register(&testCredentialType{typeName: "leasing_cred"}))
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "leasing-src", Type: "leasing_driver"}))
		return store, ctx
	}

	spec := func(name string) *credential.CredSpec {
		return &credential.CredSpec{Name: name, Type: "leasing_cred", Source: "leasing-src"}
	}

	t.Run("released after the spec validates", func(t *testing.T) {
		factory := &leasingDriverFactory{leaseID: "lease-validate"}
		store, ctx := setup(t, factory)

		require.NoError(t, store.CreateSpec(ctx, spec("ok")))
		assert.Equal(t, []string{"lease-validate"}, factory.revoked)
	})

	t.Run("released when verification fails after the mint", func(t *testing.T) {
		factory := &leasingDriverFactory{leaseID: "lease-verify", verifyErr: fmt.Errorf("upstream says no")}
		store, ctx := setup(t, factory)

		err := store.CreateSpec(ctx, spec("bad"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential verification failed")
		// The spec is refused, but the credential it minted still exists at the
		// source — the failure is exactly when abandoning it would be easiest.
		assert.Equal(t, []string{"lease-verify"}, factory.revoked)
	})

	t.Run("released again on every update", func(t *testing.T) {
		factory := &leasingDriverFactory{leaseID: "lease-update"}
		store, ctx := setup(t, factory)

		s := spec("churn")
		require.NoError(t, store.CreateSpec(ctx, s))
		s.Config = credential.NewConfig(map[string]string{"changed": "yes"})
		require.NoError(t, store.UpdateSpec(ctx, s))
		assert.Equal(t, []string{"lease-update", "lease-update"}, factory.revoked,
			"a spec edit test-mints again, so it must release again")
	})

	t.Run("released when the mint reports a lease and then fails", func(t *testing.T) {
		// A driver that created the credential and then failed still leaves it at
		// the source. Reading the lease before the error is what makes that
		// recoverable, so the order is deliberate rather than incidental.
		factory := &leasingDriverFactory{leaseID: "lease-partial", mintErr: fmt.Errorf("upstream hung up mid-mint")}
		store, ctx := setup(t, factory)

		err := store.CreateSpec(ctx, spec("partial"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential test failed")
		assert.Equal(t, []string{"lease-partial"}, factory.revoked)
	})

	t.Run("nothing to release when the mint issues no lease", func(t *testing.T) {
		factory := &leasingDriverFactory{leaseID: ""}
		store, ctx := setup(t, factory)

		require.NoError(t, store.CreateSpec(ctx, spec("leaseless")))
		assert.Empty(t, factory.revoked)
	})
}

// An OVH source and its specs chain at different levels, and the level is what
// says which secret is meant. The source's reference, when it has one, describes
// the service account it performs the grant with; an access_keys spec's reference
// describes the object-storage pair that IS its credential. Getting that wrong
// would serve a caller the wrong secret entirely, so the placement is enforced
// rather than inferred.
func TestCredentialConfigStore_OVHChaining(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	for _, name := range []string{"ovh-client-cred", "ovh-pair"} {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: name, Type: "vault_token", Source: "src",
			Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
		}))
	}

	// A source that only ever serves access_keys specs performs no grant, so it
	// needs no service account and no chain of its own.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "ovh-src", Type: credential.SourceTypeOVH,
		Config: credential.NewConfig(map[string]string{"ovh_endpoint": "ovh-eu"}),
	}))

	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "ovh-s3", Type: credential.TypeOVHKeys, Source: "ovh-src",
		Config: credential.NewConfig(map[string]string{"mint_method": "access_keys", credential.ConfigSecretSpec: "ovh-pair"}),
	}))

	// The referenced spec is now load-bearing for a live spec and cannot be
	// deleted out from under it.
	require.ErrorIs(t, store.DeleteSpec(ctx, "ovh-pair"), ErrSpecInUse)

	t.Run("an access_keys spec may not ride a source-level reference", func(t *testing.T) {
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "ovh-keyless", Type: credential.SourceTypeOVH,
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "ovh-client-cred"}),
		}))

		// Inheriting the source's chain would hand this spec the client credential,
		// which is not the pair it describes.
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ovh-s3-inheriting", Type: credential.TypeOVHKeys, Source: "ovh-keyless",
			Config: credential.NewConfig(map[string]string{"mint_method": "access_keys"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must set its own secret_spec")

		// Naming its own reference is fine on the very same source.
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ovh-s3-own", Type: credential.TypeOVHKeys, Source: "ovh-keyless",
			Config: credential.NewConfig(map[string]string{"mint_method": "access_keys", credential.ConfigSecretSpec: "ovh-pair"}),
		}))
	})

	t.Run("an oauth2_token spec may not carry a reference of its own", func(t *testing.T) {
		// The grant runs with the source's service account, so a reference here
		// would describe a secret this spec never spends — and would slip past the
		// source-level checks that gate which sources may chain at all.
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ovh-token-chained", Type: credential.TypeOVHKeys, Source: "ovh-src",
			Config: credential.NewConfig(map[string]string{"mint_method": "oauth2_token", credential.ConfigSecretSpec: "ovh-client-cred"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "set secret_spec on the source")
	})

	t.Run("a chained spec cannot also carry a rotation period", func(t *testing.T) {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ovh-s3-rotating", Type: credential.TypeOVHKeys, Source: "ovh-src",
			Config:         credential.NewConfig(map[string]string{"mint_method": "access_keys", credential.ConfigSecretSpec: "ovh-pair"}),
			RotationPeriod: time.Hour,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period")
	})
}

// The same placement rule on an ibm source, whose access_keys spec serves a COS
// HMAC pair. This is the layer that holds when the type registry is unavailable
// and credType is nil, which is why the store's own test exercises it.
func TestCredentialConfigStore_IBMAccessKeysNeedsItsOwnReference(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))

	for _, name := range []string{"ibm-api-key", "ibm-cos-pair"} {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: name, Type: "vault_token", Source: "src",
			Config: credential.NewConfig(map[string]string{"subject_token_source": "warden_identity", "assertion_audience": "vault"}),
		}))
	}

	// A source whose own secret is chained: its reference describes the api key
	// the IAM token grant is made with, not any spec's credential.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "ibm-src", Type: credential.SourceTypeIBM,
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "ibm-api-key"}),
	}))

	// Inheriting that reference would hand this spec the api key, which is not the
	// pair it describes — it would mint from the wrong secret entirely.
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "ibm-cos-inheriting", Type: credential.TypeIBMCloudKeys, Source: "ibm-src",
		Config: credential.NewConfig(map[string]string{"mint_method": "access_keys"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must set its own secret_spec")

	// Naming its own reference is fine on the very same source.
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "ibm-cos-own", Type: credential.TypeIBMCloudKeys, Source: "ibm-src",
		Config: credential.NewConfig(map[string]string{"mint_method": "access_keys", credential.ConfigSecretSpec: "ibm-cos-pair"}),
	}))

	// The other direction: a bearer spec's api key is a source concern, so a
	// reference parked on the spec describes a secret it never spends.
	t.Run("a bearer spec may not carry a reference of its own", func(t *testing.T) {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "ibm-bearer-chained", Type: credential.TypeIBMCloudKeys, Source: "ibm-src",
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "ibm-api-key"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "set secret_spec on the source")
	})

	// A chained source holds no secret of its own to rotate; that passes to whoever
	// owns the referenced spec.
	t.Run("a chained source may not carry a rotation period", func(t *testing.T) {
		err := store.CreateSource(ctx, &credential.CredSource{
			Name: "ibm-rotating", Type: credential.SourceTypeIBM,
			Config:         credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "ibm-api-key"}),
			RotationPeriod: time.Hour,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period")
	})
}

// A driver is built from its source's Config and nothing else — Name keys it, Type
// is immutable, and RotationPeriod belongs to the manager. So an update that leaves
// Config alone must leave the instance alone: rebuilding it would discard cached
// tokens, discovered identity and pooled connections to produce something
// identical. This matters now that a rotation period can be updated on its own.
func TestCredentialConfigStore_UpdateSourceClosesDriverOnlyOnConfigChange(t *testing.T) {
	core := createTestCore(t)
	store := core.credConfigStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	src := &credential.CredSource{
		Name: "driver-src", Type: "local",
		Config:         credential.NewConfig(map[string]string{"key": "v1"}),
		RotationPeriod: 48 * time.Hour,
	}
	require.NoError(t, store.CreateSource(ctx, src))

	first, err := core.credentialManager.GetOrCreateDriver(ctx, "driver-src")
	require.NoError(t, err)
	require.NotNil(t, first)

	// Rotation period only: same config, so the instance must survive.
	src.RotationPeriod = 26 * time.Hour
	require.NoError(t, store.UpdateSource(ctx, src))

	afterPeriodChange, err := core.credentialManager.GetOrCreateDriver(ctx, "driver-src")
	require.NoError(t, err)
	assert.Same(t, first, afterPeriodChange,
		"an update that changes no driver input must not tear the driver down")

	// Config changed: the instance must be rebuilt from it.
	src.Config = credential.NewConfig(map[string]string{"key": "v2"})
	require.NoError(t, store.UpdateSource(ctx, src))

	afterConfigChange, err := core.credentialManager.GetOrCreateDriver(ctx, "driver-src")
	require.NoError(t, err)
	assert.NotSame(t, first, afterConfigChange,
		"a changed config must produce a driver built from it")
}

// The rotation manager used to learn about a source or spec only at create and
// delete. A period changed in place therefore kept firing on the old schedule, and
// a period cleared in place kept firing at all — the stored config said one thing
// and the manager did another, with nothing to surface the disagreement.
func TestCredentialConfigStore_RotationScheduleFollowsUpdates(t *testing.T) {
	// The lighter store harness builds a Core with no credential manager, and
	// UpdateSource closes the source's driver — so this needs the full one.
	core := createTestCore(t)
	store := core.credConfigStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	rm := NewRotationManager(core, core.logger.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()
	store.rotationManager = rm

	ns, err := store.getNamespaceFromContext(ctx)
	require.NoError(t, err)

	t.Run("source", func(t *testing.T) {
		src := &credential.CredSource{
			Name: "rot-src", Type: "local",
			Config:         credential.NewConfig(map[string]string{"key": "v"}),
			RotationPeriod: 48 * time.Hour,
		}
		require.NoError(t, store.CreateSource(ctx, src))

		entry := rm.GetEntry(ns.UUID, "rot-src")
		require.NotNil(t, entry, "create must enrol a source that carries a period")
		require.Equal(t, 48*time.Hour, entry.RotationPeriod)
		firstAction := entry.NextAction

		// Shortening must bring the next rotation forward rather than waiting out
		// the period the entry was created with.
		src.RotationPeriod = 26 * time.Hour
		require.NoError(t, store.UpdateSource(ctx, src))

		entry = rm.GetEntry(ns.UUID, "rot-src")
		require.NotNil(t, entry)
		assert.Equal(t, 26*time.Hour, entry.RotationPeriod)
		assert.True(t, entry.NextAction.Before(firstAction),
			"a shortened period must reschedule from now")

		// Clearing it must remove the entry, not leave one firing on a period the
		// source no longer carries.
		src.RotationPeriod = 0
		require.NoError(t, store.UpdateSource(ctx, src))
		assert.Nil(t, rm.GetEntry(ns.UUID, "rot-src"),
			"a source with no rotation period must not stay enrolled")

		// And setting one again must re-enrol it.
		src.RotationPeriod = 30 * time.Hour
		require.NoError(t, store.UpdateSource(ctx, src))
		assert.NotNil(t, rm.GetEntry(ns.UUID, "rot-src"))
	})

	// Specs reached this state through the API long before sources could: the spec
	// update handler has always carried rotation_period.
	t.Run("spec", func(t *testing.T) {
		specEntry := func() *RotationEntry {
			if v, ok := rm.entries.Load(buildSpecKey(ns.UUID, "rot-spec")); ok {
				return v.(*RotationEntry)
			}
			return nil
		}

		spec := &credential.CredSpec{
			Name: "rot-spec", Type: credential.TypeAPIKey, Source: "rot-src",
			Config:         credential.NewConfig(map[string]string{"api_key": "v"}),
			RotationPeriod: 48 * time.Hour,
		}
		require.NoError(t, store.CreateSpec(ctx, spec))
		require.NotNil(t, specEntry(), "create must enrol a spec that carries a period")

		spec.RotationPeriod = 26 * time.Hour
		require.NoError(t, store.UpdateSpec(ctx, spec))
		require.NotNil(t, specEntry())
		assert.Equal(t, 26*time.Hour, specEntry().RotationPeriod)

		spec.RotationPeriod = 0
		require.NoError(t, store.UpdateSpec(ctx, spec))
		assert.Nil(t, specEntry(), "a spec with no rotation period must not stay enrolled")
	})
}

// TestCredentialConfigStore_ValidateSpec_UpstreamMintingSources covers the
// sources that create their credential at the upstream rather than holding one:
// elastic and grafana. Their factories infer the api_key credential type, and
// nothing else accepts their source type, so a gap in that type's source
// allowlist made every spec written against them impossible to create — the
// documented flow for both failed at write time with no other route to reach
// the driver.
//
// The driver registry is left nil so the create-time test mint is skipped: what
// is under test is the validation chain, which needs no cluster.
func TestCredentialConfigStore_ValidateSpec_UpstreamMintingSources(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	for _, tc := range []struct {
		sourceType string
		// grafana mints on an account the operator provisioned, so its spec must
		// name one; the others create the credential's container themselves.
		specConfig credential.Config
	}{
		{sourceType: credential.SourceTypeElastic, specConfig: credential.NewConfig(map[string]string{})},
		{sourceType: credential.SourceTypeGrafana, specConfig: credential.NewConfig(map[string]string{"service_account_id": "42"})},
	} {
		t.Run(tc.sourceType, func(t *testing.T) {
			source := &credential.CredSource{Name: tc.sourceType + "-src", Type: tc.sourceType}
			require.NoError(t, store.CreateSource(ctx, source))

			spec := &credential.CredSpec{
				Name:   tc.sourceType + "-spec",
				Type:   credential.TypeAPIKey,
				Source: source.Name,
				MinTTL: 5 * time.Minute,
				MaxTTL: 1 * time.Hour,
				Config: tc.specConfig,
			}
			require.NoError(t, store.CreateSpec(ctx, spec),
				"a spec against a %s source must be creatable", tc.sourceType)
		})
	}
}

// A grafana spec mints tokens on a provisioned service account, so it must name
// one — its own, or the source's default. Only this layer sees both configs: the
// credential type is handed the source's TYPE but never its config, so it can
// check the value's shape and not whether a value exists at all.
func TestCredentialConfigStore_ValidateSpec_GrafanaNeedsAServiceAccount(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "g-bare", Type: credential.SourceTypeGrafana,
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "g-default", Type: credential.SourceTypeGrafana,
		Config: credential.NewConfig(map[string]string{"service_account_id": "7"}),
	}))

	newSpec := func(name, source string, config map[string]string) *credential.CredSpec {
		return &credential.CredSpec{
			Name: name, Type: credential.TypeAPIKey, Source: source,
			MinTTL: 5 * time.Minute, MaxTTL: time.Hour, Config: credential.NewConfig(config),
		}
	}

	t.Run("neither level names an account", func(t *testing.T) {
		err := store.CreateSpec(ctx, newSpec("g1", "g-bare", map[string]string{}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "service_account_id is required")
	})

	t.Run("the spec names one", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, newSpec("g2", "g-bare",
			map[string]string{"service_account_id": "42"})))
	})

	t.Run("the source's default covers a silent spec", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, newSpec("g3", "g-default", map[string]string{})))
	})
}

// An elastic spec naming the key to create must be accepted. key_name is also a
// credential field on an apikey source, and the adjunct check rejects credential
// fields on a source that cannot carry them — so without an exemption this
// documented mint parameter is refused, and the error tells the operator to
// switch to an apikey source, which would not mint anything at all.
func TestCredentialConfigStore_ValidateSpec_ElasticKeyNameIsAMintParameter(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "es-src", Type: credential.SourceTypeElastic,
	}))

	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name:   "es-scoped",
		Type:   credential.TypeAPIKey,
		Source: "es-src",
		MinTTL: 5 * time.Minute,
		MaxTTL: 1 * time.Hour,
		Config: credential.NewConfig(map[string]string{
			"key_name":         "ingest-writer",
			"expiration":       "24h",
			"role_descriptors": `{"reader":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}`,
		}),
	}))

	// The same key on an apikey source is a credential field, and is still held
	// to the declaration rule.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "ak-src", Type: credential.SourceTypeAPIKey,
	}))
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name:   "ak-spec",
		Type:   credential.TypeAPIKey,
		Source: "ak-src",
		MinTTL: 5 * time.Minute,
		MaxTTL: 1 * time.Hour,
		Config: credential.NewConfig(map[string]string{"api_key": "sk-test", "key_name": "prod"}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential_fields")
}

// A workspace the source will not carry must be refused when the spec is
// written. Left to mint, the credential arrives without it, the anthropic mount
// injects no workspace header, and the request runs in the key's default
// workspace — billed there, and sharing that workspace's prompt cache — while the
// mount reads back as healthy. Both refusals have to name the field and say what
// to change, since the two failures have different fixes.
func TestCredentialConfigStore_ValidateSpec_WorkspaceIDMustBeCarried(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	spec := func(name, source string) *credential.CredSpec {
		return &credential.CredSpec{
			Name:   name,
			Type:   credential.TypeAPIKey,
			Source: source,
			MinTTL: 5 * time.Minute,
			MaxTTL: 1 * time.Hour,
			Config: credential.NewConfig(map[string]string{
				"api_key":      "sk-ant-api03-test",
				"workspace_id": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ",
			}),
		}
	}

	// An apikey source that has not declared the field: fixable where it stands,
	// by naming it.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "undeclared", Type: credential.SourceTypeAPIKey,
	}))
	err := store.CreateSpec(ctx, spec("undeclared-spec", "undeclared"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "workspace_id")
	assert.Contains(t, err.Error(), "credential_fields")

	// Declared: carried, so accepted.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name:   "declared",
		Type:   credential.SourceTypeAPIKey,
		Config: credential.NewConfig(map[string]string{"credential_fields": "workspace_id"}),
	}))
	require.NoError(t, store.CreateSpec(ctx, spec("declared-spec", "declared")))

	// A source with no declaration mechanism cannot carry it however it is
	// configured, so the guidance must point at a different source type rather
	// than at a key that would change nothing.
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "local-src", Type: credential.SourceTypeLocal,
	}))
	err = store.CreateSpec(ctx, spec("local-spec", "local-src"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "workspace_id")
	assert.Contains(t, err.Error(), "use an apikey source")
}

// An elastic source chains the cluster key that authenticates its own Security
// API calls, so the reference belongs on the source. A spec-level one would
// leave the source's own setting unused at mint, so it is refused with guidance
// rather than accepted and quietly ignored.
//
// The api_key type refuses this first and says the same thing; this is the
// layer that holds when the type registry is unavailable, so the registry is
// deliberately left unset here — which is also the only way to reach this arm.
func TestCredentialConfigStore_ValidateSpec_ElasticChainsAtTheSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "es-cluster-key", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{
			"subject_token_source": "warden_identity",
			"assertion_audience":   "test-aud",
		}),
	}))

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "es-chained", Type: credential.SourceTypeElastic,
		Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "es-cluster-key"}),
	}))

	t.Run("a spec on a chained source needs no reference of its own", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "es-chained-spec", Type: credential.TypeAPIKey, Source: "es-chained",
			Config: credential.NewConfig(map[string]string{"expiration": "1h"}),
		}))
	})

	t.Run("a spec-level reference is refused with guidance", func(t *testing.T) {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "es-spec-level", Type: credential.TypeAPIKey, Source: "es-chained",
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "es-cluster-key"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "set secret_spec on the source")
	})
}

// Dropping a grafana source's service_account_id default strands every spec that
// relied on it: source validation accepts the edit on its own (the key is
// optional there), and the spec-level guard runs only when a spec is written.
func TestCredentialConfigStore_UpdateSource_GrafanaDefaultAccountIsLoadBearing(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "gf-default", Type: credential.SourceTypeGrafana,
		Config: credential.NewConfig(map[string]string{"admin_token": "glsa_x", "service_account_id": "42"}),
	}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gf-silent", Type: credential.TypeAPIKey, Source: "gf-default",
		MinTTL: 5 * time.Minute, MaxTTL: time.Hour, Config: credential.NewConfig(map[string]string{}),
	}))

	t.Run("removing the default a silent spec relies on is refused", func(t *testing.T) {
		err := store.UpdateSource(ctx, &credential.CredSource{
			Name: "gf-default", Type: credential.SourceTypeGrafana,
			Config: credential.NewConfig(map[string]string{"admin_token": "glsa_x"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "relies on this source's service_account_id default")
	})

	// The accepting half is not reachable here: a config change that passes
	// validation goes on to tear the cached driver down through
	// core.credentialManager, which this harness does not build. The e2e suite
	// covers a spec naming its own account.
	t.Run("a spec naming its own account does not rely on the default", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "gf-explicit", Type: credential.TypeAPIKey, Source: "gf-default",
			MinTTL: 5 * time.Minute, MaxTTL: time.Hour,
			Config: credential.NewConfig(map[string]string{"service_account_id": "57"}),
		}))
		err := store.UpdateSource(ctx, &credential.CredSource{
			Name: "gf-default", Type: credential.SourceTypeGrafana,
			Config: credential.NewConfig(map[string]string{"admin_token": "glsa_x"}),
		})
		// Still refused, but for gf-silent — never for gf-explicit.
		require.Error(t, err)
		assert.Contains(t, err.Error(), "gf-silent")
		assert.NotContains(t, err.Error(), "gf-explicit")
	})
}

// A grafana source chains the privileged token that authenticates its own
// service-account calls, so the reference belongs on the source — the same shape
// as elastic above, and refused at this layer for the same reason: the api_key
// type says it first, and this is what holds when the type registry is
// unavailable and credType is nil.
func TestCredentialConfigStore_ValidateSpec_GrafanaChainsAtTheSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "grafana-admin-token", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{
			"subject_token_source": "warden_identity",
			"assertion_audience":   "test-aud",
		}),
	}))

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "grafana-chained", Type: credential.SourceTypeGrafana,
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSecretSpec: "grafana-admin-token",
			"service_account_id":        "42",
		}),
	}))

	t.Run("a spec on a chained source needs no reference of its own", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "grafana-chained-spec", Type: credential.TypeAPIKey, Source: "grafana-chained",
			Config: credential.NewConfig(map[string]string{"token_expiry": "1h"}),
		}))
	})

	t.Run("a spec-level reference is refused with guidance", func(t *testing.T) {
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "grafana-spec-level", Type: credential.TypeAPIKey, Source: "grafana-chained",
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "grafana-admin-token"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "set secret_spec on the source")
	})

	// A chained source holds no privileged token to rotate; the referenced spec's
	// owner rotates it at the source of truth.
	t.Run("rotation_period on a chained source is refused", func(t *testing.T) {
		err := store.CreateSource(ctx, &credential.CredSource{
			Name: "grafana-chained-rotating", Type: credential.SourceTypeGrafana,
			RotationPeriod: time.Hour,
			Config:         credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "grafana-admin-token"}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a chained source")
	})

	// The account still has to be named: chaining supplies the token that manages
	// tokens, not the account they are minted on.
	t.Run("a chained source still needs a service account", func(t *testing.T) {
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
			Name: "grafana-chained-bare", Type: credential.SourceTypeGrafana,
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "grafana-admin-token"}),
		}))
		err := store.CreateSpec(ctx, &credential.CredSpec{
			Name: "grafana-no-account", Type: credential.TypeAPIKey, Source: "grafana-chained-bare",
			Config: credential.NewConfig(map[string]string{}),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "service_account_id is required")
	})
}

// A chained grafana source cannot revoke, so a token it mints stays live until
// its own expiry however the lease ended. The driver refuses an over-long one at
// mint; this is the same rule at the write that introduces it, and only this
// layer can apply it — the credential type is handed the source's TYPE but never
// its config, so it cannot tell a chained source from an inline one.
func TestCredentialConfigStore_ValidateSpec_GrafanaChainedTokenExpiryIsCapped(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "gf-token", Type: "vault_token", Source: "src",
		Config: credential.NewConfig(map[string]string{
			"subject_token_source": "warden_identity",
			"assertion_audience":   "test-aud",
		}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "gf-chained", Type: credential.SourceTypeGrafana,
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSecretSpec: "gf-token",
			"service_account_id":        "42",
		}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "gf-inline", Type: credential.SourceTypeGrafana,
		Config: credential.NewConfig(map[string]string{"admin_token": "glsa_x", "service_account_id": "42"}),
	}))

	spec := func(name, source, expiry string) *credential.CredSpec {
		return &credential.CredSpec{
			Name: name, Type: credential.TypeAPIKey, Source: source,
			MinTTL: 5 * time.Minute, MaxTTL: time.Hour,
			Config: credential.NewConfig(map[string]string{"token_expiry": expiry}),
		}
	}

	t.Run("an over-long lifetime on a chained source is refused", func(t *testing.T) {
		err := store.CreateSpec(ctx, spec("gf-long", "gf-chained", "720h"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ceiling for a chained grafana source")
	})

	t.Run("the same lifetime is fine inline, where revocation is precise", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, spec("gf-long-inline", "gf-inline", "720h")))
	})

	t.Run("a lifetime within the ceiling is accepted", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, spec("gf-short", "gf-chained", "1h")))
	})
}

// An aws source can now be a chaining source, which means a key_value spec reading
// a stored secret must survive the whole write-time chain — the type's own
// validation, the stored-secret selection keys, and the reference check that runs
// when a consumer names it. Each layer is unit-tested on its own; only here do they
// run in the order and combination a real write uses.
//
// The driver registry is left nil so the create-time test mint is skipped: what is
// under test is validation, which needs no account.
func TestCredentialConfigStore_ValidateSpec_AWSKeyValueChainingSource(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)

	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	store.core.credentialDriverRegistry = nil

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation", "region": "eu-west-1"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "datadog-src", Type: credential.SourceTypeAPIKey,
		Config: credential.NewConfig(map[string]string{"credential_fields": "application_key"}),
	}))

	referenced := func(name string, extra map[string]string) *credential.CredSpec {
		cfg := map[string]string{
			"mint_method":          "secret_read",
			"secret_id":            "prod/datadog/keys",
			"role_arn":             "arn:aws:iam::123456789012:role/WardenSecretsReader",
			"subject_token_source": "warden_identity",
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return &credential.CredSpec{
			Name: name, Type: credential.TypeKeyValue, Source: "aws-fed",
			MinTTL: 5 * time.Minute, MaxTTL: time.Hour, Config: credential.NewConfig(cfg),
		}
	}

	t.Run("the referenced spec is writable", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, referenced("datadog-keys-in-aws", nil)))
	})

	t.Run("a consumer may chain off it", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
			Name: "datadog-cred", Type: credential.TypeAPIKey, Source: "datadog-src",
			MinTTL: 5 * time.Minute, MaxTTL: time.Hour,
			Config: credential.NewConfig(map[string]string{
				credential.ConfigSecretSpec:  "datadog-keys-in-aws",
				credential.ConfigSecretField: "api_key",
			}),
		}))
	})

	t.Run("and cannot be deleted while it is consumed", func(t *testing.T) {
		err := store.DeleteSpec(ctx, "datadog-keys-in-aws")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "referenced")
	})

	// The selection keys are owned by a validator outside the type, so a spec that
	// reaches for the wrong one has to be refused here rather than by key_value.
	t.Run("a numbered revision is refused, since this store does not spell one", func(t *testing.T) {
		err := store.CreateSpec(ctx, referenced("pinned-by-number", map[string]string{"secret_version": "3"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "'secret_version' pins a revision")
	})

	t.Run("a field selection is accepted, since the payload is a document", func(t *testing.T) {
		require.NoError(t, store.CreateSpec(ctx,
			referenced("projected", map[string]string{"json_key_map": "api_key=api_key"})))
	})

	t.Run("a locator belonging to the other store is refused", func(t *testing.T) {
		err := store.CreateSpec(ctx, referenced("wrong-store", map[string]string{"kv2_mount": "secret"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "'kv2_mount' does not apply to mint_method=secret_read")
	})
}

// newAnthropicTestStore is a config store with the real anthropic factory and the
// real credential types wired in. Both registries matter: without the type
// registry the store skips type validation entirely, and every spec rule below
// would pass for want of being checked.
func newAnthropicTestStore(t *testing.T) (*CredentialConfigStore, context.Context) {
	t.Helper()
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
	require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(&drivers.AnthropicDriverFactory{}))
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	return store, ctx
}

// anthropicStoreSource is a valid anthropic source with overrides applied; an
// override set to "" removes the key.
func anthropicStoreSource(name string, overrides map[string]string) *credential.CredSource {
	cfg := map[string]string{
		"auth_method":     "oidc_federation",
		"organization_id": "00000000-0000-0000-0000-000000000000",
	}
	applyConfigOverrides(cfg, overrides)
	return &credential.CredSource{Name: name, Type: credential.SourceTypeAnthropic, Config: credential.NewConfig(cfg)}
}

// anthropicStoreSpec is a valid anthropic spec with overrides applied; an override
// set to "" removes the key.
func anthropicStoreSpec(name, source string, overrides map[string]string) *credential.CredSpec {
	cfg := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		"federation_rule_id":                "fdrl_01ExampleRule",
		"service_account_id":                "svac_01ExampleAccount",
	}
	applyConfigOverrides(cfg, overrides)
	return &credential.CredSpec{Name: name, Type: credential.TypeOAuthBearerToken, Source: source, Config: credential.NewConfig(cfg)}
}

// applyConfigOverrides sets each override on cfg, deleting a key whose override is "".
func applyConfigOverrides(cfg, overrides map[string]string) {
	for k, v := range overrides {
		if v == "" {
			delete(cfg, k)
			continue
		}
		cfg[k] = v
	}
}

// TestCredentialConfigStore_AnthropicSource drives the real anthropic factory
// through source creation.
func TestCredentialConfigStore_AnthropicSource(t *testing.T) {
	t.Run("a federated source is accepted", func(t *testing.T) {
		store, ctx := newAnthropicTestStore(t)
		require.NoError(t, store.CreateSource(ctx, anthropicStoreSource("anthropic-wif",
			map[string]string{"audience": "https://warden.example.com/anthropic"})))
	})

	t.Run("a rotation_period is refused", func(t *testing.T) {
		store, ctx := newAnthropicTestStore(t)
		source := anthropicStoreSource("anthropic-wif", nil)
		source.RotationPeriod = 24 * time.Hour

		err := store.CreateSource(ctx, source)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a federated credential source")
	})

	t.Run("omitting auth_method cannot slip a rotation_period through", func(t *testing.T) {
		// The store recognises a federated source by auth_method being written out.
		// Had the driver defaulted the key, this source would pass as unfederated and
		// be enrolled for a rotation its driver can never complete.
		store, ctx := newAnthropicTestStore(t)
		source := anthropicStoreSource("anthropic-wif", map[string]string{"auth_method": ""})
		source.RotationPeriod = 24 * time.Hour

		err := store.CreateSource(ctx, source)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "field 'auth_method' is required")
	})
}

// TestCredentialConfigStore_AnthropicSpec drives spec creation, where every rule an
// anthropic spec carries is enforced. An anthropic spec is always an exchange spec,
// which the store neither test-mints nor hands to a SpecVerifier, so these writes
// are the only point its target is checked before a live request.
func TestCredentialConfigStore_AnthropicSpec(t *testing.T) {
	store, ctx := newAnthropicTestStore(t)
	require.NoError(t, store.CreateSource(ctx, anthropicStoreSource("with-aud",
		map[string]string{"audience": "https://warden.example.com/anthropic"})))
	require.NoError(t, store.CreateSource(ctx, anthropicStoreSource("no-aud", nil)))

	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{
			name: "audience is derived from the source",
			spec: anthropicStoreSpec("derived", "with-aud", nil),
		},
		{
			name: "a spec audience stands in for the source's",
			spec: anthropicStoreSpec("explicit", "no-aud",
				map[string]string{credential.ConfigAssertionAudience: "https://warden.example.com/anthropic"}),
		},
		{
			name: "a workspace may be named",
			spec: anthropicStoreSpec("workspace", "with-aud",
				map[string]string{"workspace_id": "wrkspc_01ExampleWorkspace"}),
		},
		{
			name:     "no audience anywhere is refused",
			spec:     anthropicStoreSpec("no-aud-spec", "no-aud", nil),
			errorMsg: "is required when the subject or actor is",
		},
		{
			name:     "subject_token_source is required",
			spec:     anthropicStoreSpec("no-subject", "with-aud", map[string]string{credential.ConfigSubjectTokenSource: ""}),
			errorMsg: "is required for an anthropic source",
		},
		{
			name: "another identity is refused",
			spec: anthropicStoreSpec("agent-subject", "with-aud",
				map[string]string{credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity}),
			errorMsg: "must be 'warden_identity' or 'warden_entity' for an anthropic source",
		},
		{
			name:     "the federation rule is required",
			spec:     anthropicStoreSpec("no-rule", "with-aud", map[string]string{"federation_rule_id": ""}),
			errorMsg: "'federation_rule_id' is required for an anthropic source",
		},
		{
			name:     "an id in the wrong field is refused",
			spec:     anthropicStoreSpec("swapped", "with-aud", map[string]string{"service_account_id": "fdrl_01ExampleRule"}),
			errorMsg: `must be an Anthropic id starting with "svac_"`,
		},
		{
			name: "the organization belongs on the source",
			spec: anthropicStoreSpec("org-on-spec", "with-aud",
				map[string]string{"organization_id": "00000000-0000-0000-0000-000000000000"}),
			errorMsg: "'organization_id' belongs on the anthropic source",
		},
		{
			// Without the refusal this spec is accepted and mints for the source's
			// audience, not the one it appears to set.
			name: "the source's audience key is refused on a spec",
			spec: anthropicStoreSpec("aud-on-spec", "with-aud",
				map[string]string{"audience": "https://other.example.com"}),
			errorMsg: "overrides with 'assertion_audience'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
		})
	}
}

// newOpenAITestStore is a config store with the real openai factory and the real
// credential types wired in, for the same reason as newAnthropicTestStore.
func newOpenAITestStore(t *testing.T) (*CredentialConfigStore, context.Context) {
	t.Helper()
	store, ctx := setupTestCredentialConfigStore(t)
	store.core.credentialDriverRegistry = credential.NewDriverRegistry(nil)
	require.NoError(t, store.core.credentialDriverRegistry.RegisterFactory(&drivers.OpenAIDriverFactory{}))
	store.core.credentialTypeRegistry = credential.NewTypeRegistry()
	require.NoError(t, types.RegisterBuiltinTypes(store.core.credentialTypeRegistry))
	return store, ctx
}

// openaiStoreSource is a valid openai source with overrides applied; an override
// set to "" removes the key.
func openaiStoreSource(name string, overrides map[string]string) *credential.CredSource {
	cfg := map[string]string{
		"auth_method":          "oidc_federation",
		"identity_provider_id": "example-identity-provider",
	}
	applyConfigOverrides(cfg, overrides)
	return &credential.CredSource{Name: name, Type: credential.SourceTypeOpenAI, Config: credential.NewConfig(cfg)}
}

// openaiStoreSpec is a valid openai spec with overrides applied; an override set
// to "" removes the key.
func openaiStoreSpec(name, source string, overrides map[string]string) *credential.CredSpec {
	cfg := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		"service_account_id":                "example-service-account",
	}
	applyConfigOverrides(cfg, overrides)
	return &credential.CredSpec{Name: name, Type: credential.TypeOAuthBearerToken, Source: source, Config: credential.NewConfig(cfg)}
}

// TestCredentialConfigStore_OpenAISource drives the real openai factory through
// source creation.
func TestCredentialConfigStore_OpenAISource(t *testing.T) {
	t.Run("a federated source is accepted", func(t *testing.T) {
		store, ctx := newOpenAITestStore(t)
		require.NoError(t, store.CreateSource(ctx, openaiStoreSource("openai-wif",
			map[string]string{"audience": "https://warden.example.com/openai"})))
	})

	t.Run("a rotation_period is refused", func(t *testing.T) {
		store, ctx := newOpenAITestStore(t)
		source := openaiStoreSource("openai-wif", nil)
		source.RotationPeriod = 24 * time.Hour

		err := store.CreateSource(ctx, source)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotation_period does not apply to a federated credential source")
	})

	t.Run("omitting auth_method cannot slip a rotation_period through", func(t *testing.T) {
		store, ctx := newOpenAITestStore(t)
		source := openaiStoreSource("openai-wif", map[string]string{"auth_method": ""})
		source.RotationPeriod = 24 * time.Hour

		err := store.CreateSource(ctx, source)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "field 'auth_method' is required")
	})

	t.Run("the service account belongs on the spec", func(t *testing.T) {
		store, ctx := newOpenAITestStore(t)
		err := store.CreateSource(ctx, openaiStoreSource("openai-wif",
			map[string]string{"service_account_id": "example-service-account"}))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "service_account_id belongs on the spec")
	})
}

// TestCredentialConfigStore_OpenAISpec drives spec creation, where every rule an
// openai spec carries is enforced. An openai spec is always an exchange spec, which
// the store neither test-mints nor hands to a SpecVerifier, so these writes are the
// only point its target is checked before a live request.
func TestCredentialConfigStore_OpenAISpec(t *testing.T) {
	store, ctx := newOpenAITestStore(t)
	require.NoError(t, store.CreateSource(ctx, openaiStoreSource("with-aud",
		map[string]string{"audience": "https://warden.example.com/openai"})))
	require.NoError(t, store.CreateSource(ctx, openaiStoreSource("no-aud", nil)))

	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{
			name: "audience is derived from the source",
			spec: openaiStoreSpec("derived", "with-aud", nil),
		},
		{
			name: "a spec audience stands in for the source's",
			spec: openaiStoreSpec("explicit", "no-aud",
				map[string]string{credential.ConfigAssertionAudience: "https://warden.example.com/openai"}),
		},
		{
			// Registered claims only: a mapping on sub/iss/aud alone still matches.
			name: "the minimal profile is accepted",
			spec: openaiStoreSpec("minimal", "with-aud",
				map[string]string{credential.ConfigAssertionProfile: profiles.MinimalProfileName}),
		},
		{
			name:     "no audience anywhere is refused",
			spec:     openaiStoreSpec("no-aud-spec", "no-aud", nil),
			errorMsg: "is required when the subject or actor is",
		},
		{
			name:     "subject_token_source is required",
			spec:     openaiStoreSpec("no-subject", "with-aud", map[string]string{credential.ConfigSubjectTokenSource: ""}),
			errorMsg: "is required for an openai source",
		},
		{
			name: "another identity is refused",
			spec: openaiStoreSpec("agent-subject", "with-aud",
				map[string]string{credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity}),
			errorMsg: "must be 'warden_identity' or 'warden_entity' for an openai source",
		},
		{
			name:     "the service account is required",
			spec:     openaiStoreSpec("no-account", "with-aud", map[string]string{"service_account_id": ""}),
			errorMsg: "'service_account_id' is required for an openai source",
		},
		{
			name: "the identity provider belongs on the source",
			spec: openaiStoreSpec("idp-on-spec", "with-aud",
				map[string]string{"identity_provider_id": "example-identity-provider"}),
			errorMsg: "'identity_provider_id' belongs on the openai source",
		},
		{
			// Without the refusal this spec is accepted and mints for the source's
			// audience, not the one it appears to set.
			name: "the source's audience key is refused on a spec",
			spec: openaiStoreSpec("aud-on-spec", "with-aud",
				map[string]string{"audience": "https://other.example.com"}),
			errorMsg: "overrides with 'assertion_audience'",
		},
		{
			// The aws profile is pinned to AWS sources.
			name: "the aws profile is refused",
			spec: openaiStoreSpec("aws-profile", "with-aud",
				map[string]string{credential.ConfigAssertionProfile: profiles.AWSProfileName}),
			errorMsg: "requires a source of type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
		})
	}

	// OpenAI's service account mappings can match any claim, so an openai spec is
	// not narrowed at create: no profile is written, and it mints the default shape.
	stored, err := store.GetSpec(ctx, "derived")
	require.NoError(t, err)
	assert.Empty(t, stored.Config.Get(credential.ConfigAssertionProfile),
		"a new openai spec gets no create-time assertion profile")
}

// wardenAssertionSpec is a valid warden_assertion spec with overrides applied; an
// override set to "" removes the key.
func wardenAssertionSpec(name string, overrides map[string]string) *credential.CredSpec {
	cfg := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "https://forge.example.com/warden",
	}
	applyConfigOverrides(cfg, overrides)
	return &credential.CredSpec{Name: name, Type: credential.TypeOAuthBearerToken, Source: "signed", Config: credential.NewConfig(cfg)}
}

// A warden_assertion source takes no config and no rotation_period.
func TestCredentialConfigStore_WardenAssertionSource(t *testing.T) {
	store, ctx := createTestCore(t).credConfigStore, rootCtx()

	err := store.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion,
		Config: credential.NewConfig(map[string]string{"audience": "https://forge.example.com"})})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a warden_assertion source takes no config")

	err = store.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion, RotationPeriod: 24 * time.Hour})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "it holds no secret to rotate")

	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion}))
	err = store.UpdateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion,
		Config: credential.NewConfig(map[string]string{"audience": "https://forge.example.com"})})
	require.Error(t, err, "nor does an update give it one")
	assert.Contains(t, err.Error(), "a warden_assertion source takes no config")
}

// The rules a warden_assertion spec carries hold through the store, and none of
// its specs can stand as another's secret_spec.
func TestCredentialConfigStore_WardenAssertionSpec(t *testing.T) {
	store, ctx := createTestCore(t).credConfigStore, rootCtx()
	store.core.assertionProfileRegistry = credential.NewAssertionProfileRegistry()
	require.NoError(t, profiles.RegisterBuiltinProfiles(store.core.assertionProfileRegistry))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "signed", Type: credential.SourceTypeWardenAssertion}))

	rotated := wardenAssertionSpec("rotated", nil)
	rotated.RotationPeriod = 24 * time.Hour
	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{name: "native identity", spec: wardenAssertionSpec("native", nil)},
		{name: "entity", spec: wardenAssertionSpec("entity",
			map[string]string{credential.ConfigSubjectTokenSource: credential.SourceWardenEntity})},
		{name: "minimal profile", spec: wardenAssertionSpec("minimal",
			map[string]string{credential.ConfigAssertionProfile: profiles.MinimalProfileName})},
		{name: "no audience", spec: wardenAssertionSpec("no-aud",
			map[string]string{credential.ConfigAssertionAudience: ""}), errorMsg: credential.ConfigAssertionAudience},
		{name: "the caller's own token", spec: wardenAssertionSpec("own",
			map[string]string{credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity}), errorMsg: "for a warden_assertion source"},
		{name: "the aws profile", spec: wardenAssertionSpec("aws",
			map[string]string{credential.ConfigAssertionProfile: profiles.AWSProfileName}), errorMsg: "requires a source of type"},
		{name: "rotation_period", spec: rotated, errorMsg: "rotation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
		})
	}

	// A valid spec can't be updated into one that would be refused at create.
	for key, value := range map[string]string{
		credential.ConfigAssertionAudience:   "",
		credential.ConfigAssertionUserClaims: "sub",
		credential.ConfigSubjectTokenSource:  credential.SourceAgentIdentity,
		"client_secret":                      "x",
	} {
		t.Run("update of "+key, func(t *testing.T) {
			err := store.UpdateSpec(ctx, wardenAssertionSpec("native", map[string]string{key: value}))
			require.Error(t, err)
			assert.Contains(t, err.Error(), key)
			stored, err := store.GetSpec(ctx, "native")
			require.NoError(t, err)
			assert.Equal(t, wardenAssertionSpec("native", nil).Config.Map(), stored.Config.Map())
		})
	}

	t.Run("not a secret_spec of a spec", func(t *testing.T) {
		require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "keys", Type: credential.SourceTypeAPIKey}))
		err := store.CreateSpec(ctx, &credential.CredSpec{Name: "chained", Type: credential.TypeAPIKey, Source: "keys",
			Config: credential.NewConfig(map[string]string{credential.ConfigSecretSpec: "native"})})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a secret to mint from")
		assertBadRequest(t, err)
	})

	t.Run("not a secret_spec of a source", func(t *testing.T) {
		err := store.CreateSource(ctx, &credential.CredSource{Name: "chained", Type: credential.SourceTypeOAuth2,
			Config: credential.NewConfig(map[string]string{
				"token_url": "https://idp.example.com/token", "client_id": "warden", credential.ConfigSecretSpec: "native",
			})})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a secret to mint from")
		assertBadRequest(t, err)
	})
}

// assertBadRequest asserts the error carries HTTP 400, so an operator's bad value
// is reported as their mistake rather than as a server fault.
func assertBadRequest(t *testing.T, err error) {
	t.Helper()
	var coded *logical.CodedError
	require.ErrorAs(t, err, &coded, "want a *logical.CodedError, got %T: %v", err, err)
	assert.Equal(t, http.StatusBadRequest, coded.Code())
}

// pinnedTestProfile is a source-pinned profile for the spec-create pin test.
type pinnedTestProfile struct{}

func (pinnedTestProfile) Name() string                         { return "pinned_shape" }
func (pinnedTestProfile) Typ() string                          { return "JWT" }
func (pinnedTestProfile) ValidateSpec(credential.Config) error { return nil }
func (pinnedTestProfile) SourceTypes() []string                { return []string{credential.SourceTypeAWS} }
func (pinnedTestProfile) Claims(credential.AssertionRequest) (map[string]any, error) {
	return nil, nil
}

// TestCredentialConfigStore_ValidateSpec_AssertionProfile is the check that does not
// exist for any other spec-config value: nothing in the tree rejects an unknown
// VALUE on its own (ValidateSchema walks only declared validators), so without the
// explicit call in validateSpec an assertion_profile typo would be stored happily
// and fail only at mint, on every request the spec ever served.
func TestCredentialConfigStore_ValidateSpec_AssertionProfile(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "vault-src", Type: credential.SourceTypeVault,
		Config: credential.NewConfig(map[string]string{
			"address": "https://vault.example", "auth_method": "oidc_federation",
		}),
	}))
	require.NoError(t, store.core.assertionProfileRegistry.Register(pinnedTestProfile{}))

	spec := func(name, source, profile string) *credential.CredSpec {
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}
		if profile != "" {
			cfg[credential.ConfigAssertionProfile] = profile
		}
		return &credential.CredSpec{
			Name: name, Type: "vault_token", Source: source, Config: credential.NewConfig(cfg),
		}
	}

	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{
			name: "unset is accepted (means default)",
			spec: spec("prof-unset", "aws-fed", ""),
		},
		{
			name: "explicit default is accepted",
			spec: spec("prof-default", "aws-fed", credential.DefaultAssertionProfileName),
		},
		{
			name:     "a typo is rejected at create, not at mint",
			spec:     spec("prof-typo", "aws-fed", "nope"),
			errorMsg: "unknown assertion profile: nope",
		},
		{
			name: "a source-pinned profile is accepted on a matching source",
			spec: spec("prof-pinned-ok", "aws-fed", "pinned_shape"),
		},
		{
			name:     "a source-pinned profile is rejected on the wrong source",
			spec:     spec("prof-pinned-bad", "vault-src", "pinned_shape"),
			errorMsg: "requires a source of type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
			// It must surface as a 400, not a 500: the operator's value is wrong.
			assertBadRequest(t, err)
		})
	}
}

// Validation runs on UPDATE as well as create — the update handler merges config and
// calls UpdateSpec → validateSpec — so a good spec cannot be edited into a bad one.
func TestCredentialConfigStore_ValidateSpec_AssertionProfileOnUpdate(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))

	base := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "sts.amazonaws.com",
		"mint_method":                       "secrets_manager",
		"secret_id":                         "prod/db",
	}
	require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{
		Name: "prof-upd", Type: "vault_token", Source: "aws-fed",
		Config: credential.NewConfig(base),
	}))

	// Editing in a good profile is fine.
	good := map[string]string{}
	for k, v := range base {
		good[k] = v
	}
	good[credential.ConfigAssertionProfile] = credential.DefaultAssertionProfileName
	require.NoError(t, store.UpdateSpec(ctx, &credential.CredSpec{
		Name: "prof-upd", Type: "vault_token", Source: "aws-fed",
		Config: credential.NewConfig(good),
	}))

	// Editing in a bad one is rejected.
	bad := map[string]string{}
	for k, v := range base {
		bad[k] = v
	}
	bad[credential.ConfigAssertionProfile] = "nope"
	err := store.UpdateSpec(ctx, &credential.CredSpec{
		Name: "prof-upd", Type: "vault_token", Source: "aws-fed",
		Config: credential.NewConfig(bad),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown assertion profile: nope")
	assertBadRequest(t, err)
}

// The key is gated on warden_identity by the structural validator, so a spec that
// mints no assertion cannot carry it at all — the same rule as its four siblings.
// createSpecAsLegacy stores spec exactly as a build predating the create-time
// assertion-profile default would have: with no assertion_profile written into its
// config. It hides the registry for the duration of the create, which skips the
// default (and the registry-backed profile check, which a nil registry passes).
func createSpecAsLegacy(t *testing.T, store *CredentialConfigStore, ctx context.Context, spec *credential.CredSpec) {
	t.Helper()
	reg := store.core.assertionProfileRegistry
	store.core.assertionProfileRegistry = nil
	defer func() { store.core.assertionProfileRegistry = reg }()
	require.NoError(t, store.CreateSpec(ctx, spec))
	require.Empty(t, spec.Config.Get(credential.ConfigAssertionProfile), "a legacy spec carries no assertion_profile")
}

// TestCredentialConfigStore_CreateSpec_DefaultsAWSProfile pins the create-time
// default: a NEW spec that mints a Warden assertion on an AWS source and names no
// assertion_profile is stored with assertion_profile=aws — explicitly, so spec read
// shows it — while an explicit choice, a spec that mints nothing, and a non-AWS
// source are left alone.
func TestCredentialConfigStore_CreateSpec_DefaultsAWSProfile(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "vault-fed", Type: credential.SourceTypeVault,
		Config: credential.NewConfig(map[string]string{
			"address": "https://vault.example", "auth_method": "oidc_federation",
		}),
	}))

	federated := func(extra map[string]string) credential.Config {
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return credential.NewConfig(cfg)
	}
	create := func(name, source string, cfg credential.Config) string {
		t.Helper()
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{Name: name, Type: "vault_token", Source: source, Config: cfg}))
		stored, err := store.GetSpec(ctx, name)
		require.NoError(t, err)
		return stored.Config.Get(credential.ConfigAssertionProfile)
	}

	assert.Equal(t, profiles.AWSProfileName, create("aws-unset", "aws-fed", federated(nil)),
		"a new AWS federated spec naming no profile is stored with aws")
	assert.Equal(t, credential.DefaultAssertionProfileName,
		create("aws-optout", "aws-fed", federated(map[string]string{credential.ConfigAssertionProfile: "default"})),
		"an explicit default is the opt-out, and is kept")
	assert.Equal(t, profiles.AWSProfileName,
		create("aws-explicit", "aws-fed", federated(map[string]string{credential.ConfigAssertionProfile: "aws"})))
	assert.Empty(t, create("vault-unset", "vault-fed", federated(nil)),
		"no default exists for a non-AWS source, so nothing is written")
	assert.Empty(t, create("aws-static", "aws-fed", credential.NewConfig(map[string]string{
		"mint_method": "secrets_manager",
		"secret_id":   "prod/db",
	})), "an AWS spec that mints no Warden assertion gets no profile — it could not use one")
}

// warden_entity is a minting source to every spec-write rule a warden_identity
// spec meets — the create-time profile default, the audience requirement, the
// chaining allow-list — and meets one of its own: no login metadata, in either slot.
func TestCredentialConfigStore_WardenEntitySpecs(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{Name: "src", Type: "local"}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "sts-src", Type: credential.SourceTypeTokenExchange,
		Config: credential.NewConfig(map[string]string{"token_url": "https://sts.example/token", "grant": "rfc8693"}),
	}))
	create := func(name, source string, cfg map[string]string) error {
		return store.CreateSpec(ctx, &credential.CredSpec{Name: name, Type: "vault_token", Source: source, Config: credential.NewConfig(cfg)})
	}

	require.NoError(t, create("aws-entity", "aws-fed", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "sts.amazonaws.com",
		"mint_method":                       "secrets_manager",
		"secret_id":                         "prod/db",
	}))
	stored, err := store.GetSpec(ctx, "aws-entity")
	require.NoError(t, err)
	assert.Equal(t, profiles.AWSProfileName, stored.Config.Get(credential.ConfigAssertionProfile),
		"a new AWS spec minting the entity's assertion gets the aws profile, as a warden_identity one does")

	err = create("no-aud", "src", map[string]string{credential.ConfigSubjectTokenSource: credential.SourceWardenEntity})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "assertion_audience")

	err = create("subject-md", "src", map[string]string{
		credential.ConfigSubjectTokenSource:      credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:       "kv.example.com",
		credential.ConfigAssertionMetadataClaims: "team",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "assertion_metadata_claims': is not available with 'warden_entity'")
	err = create("actor-md", "sts-src", map[string]string{
		credential.ConfigSubjectTokenSource:      credential.SourceUserIdentity,
		credential.ConfigActorTokenSource:        credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:       "https://sts.example/aud",
		credential.ConfigAssertionMetadataClaims: "team",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not available with 'warden_entity'", "the entity acting carries no metadata either")

	require.NoError(t, create("user-claims", "src", map[string]string{
		credential.ConfigSubjectTokenSource:  credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:   "kv.example.com",
		credential.ConfigAssertionUserClaims: "email",
	}), "the user's claims are the user's IdP facts, so they stay available")

	require.NoError(t, create("entity-secret", "src", map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenEntity,
		credential.ConfigAssertionAudience:  "kv.example.com",
	}))
	require.NoError(t, create("consumer", "src", map[string]string{credential.ConfigSecretSpec: "entity-secret"}),
		"a chained secret minted as the caller's entity is pinned to the calling identity")
}

// A spec valid under default but not under the aws profile it would be defaulted to
// is refused at create — with an error that says the profile was DEFAULTED and how to
// opt out, rather than one about a profile the operator never wrote. Nothing is stored.
func TestCredentialConfigStore_CreateSpec_DefaultedProfileRejectionExplains(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))

	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "aws-res", Type: "vault_token", Source: "aws-fed",
		Config: credential.NewConfig(map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			credential.ConfigAssertionResource:  "aws-iam:arn:aws:iam::1:role/R",
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}),
	})
	require.Error(t, err)
	assertBadRequest(t, err)
	assert.Contains(t, err.Error(), "never emits warden_resource")
	assert.Contains(t, err.Error(), "assertion_profile defaulted to 'aws'")
	assert.Contains(t, err.Error(), "e.g. to 'default'", "the error must say how to opt out")

	_, getErr := store.GetSpec(ctx, "aws-res")
	assert.Error(t, getErr, "a refused spec must not be stored")
}

// TestCredentialConfigStore_CreateSpec_DefaultsAzureMinimal pins the Azure create-time
// default: a NEW spec that mints a Warden assertion on an Azure source and names no
// assertion_profile is stored with assertion_profile=minimal, since Entra binds only
// iss/sub/aud. A spec that forwards the agent's own token mints no assertion and is
// left alone, as is an explicit choice.
func TestCredentialConfigStore_CreateSpec_DefaultsAzureMinimal(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "azure-fed", Type: credential.SourceTypeAzure,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))

	spec := func(subject string, extra map[string]string) credential.Config {
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: subject,
			"mint_method":                       "bearer_token",
			"tenant_id":                         "00000000-0000-0000-0000-000000000001",
			"client_id":                         "11111111-1111-1111-1111-111111111111",
		}
		if subject == credential.SourceWardenIdentity {
			cfg[credential.ConfigAssertionAudience] = "api://AzureADTokenExchange"
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return credential.NewConfig(cfg)
	}
	create := func(name string, cfg credential.Config) string {
		t.Helper()
		require.NoError(t, store.CreateSpec(ctx, &credential.CredSpec{Name: name, Type: "vault_token", Source: "azure-fed", Config: cfg}))
		stored, err := store.GetSpec(ctx, name)
		require.NoError(t, err)
		return stored.Config.Get(credential.ConfigAssertionProfile)
	}

	assert.Equal(t, profiles.MinimalProfileName, create("az-unset", spec(credential.SourceWardenIdentity, nil)),
		"a new Azure federated spec naming no profile is stored with minimal")
	assert.Equal(t, credential.DefaultAssertionProfileName,
		create("az-optout", spec(credential.SourceWardenIdentity, map[string]string{credential.ConfigAssertionProfile: "default"})),
		"an explicit default is the opt-out, and is kept")
	assert.Empty(t, create("az-forwarded", spec(credential.SourceAgentIdentity, nil)),
		"a spec that forwards the agent's token mints no Warden assertion, so gets no profile")

	// Claim projection keys are still accepted under the defaulted profile: minimal
	// never renders the user, but the keys also drive {{user.*}} templating, and
	// Entra could not have conditioned on the projected claims anyway — it matches
	// iss/sub/aud and reads nothing else.
	assert.Equal(t, profiles.MinimalProfileName,
		create("az-userclaims", spec(credential.SourceWardenIdentity, map[string]string{
			credential.ConfigAssertionUserClaims: "sub,email",
		})), "user-claim projection is accepted and the spec still defaults to minimal")

	// An explicit resource is valid under default but has no effect under the
	// defaulted minimal profile, so the refusal must say the profile was defaulted.
	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "az-res", Type: "vault_token", Source: "azure-fed",
		Config: spec(credential.SourceWardenIdentity, map[string]string{
			credential.ConfigAssertionResource: "azure:https://management.azure.com/",
		}),
	})
	require.Error(t, err)
	assertBadRequest(t, err)
	assert.Contains(t, err.Error(), "assertion_profile defaulted to 'minimal'")
	assert.Contains(t, err.Error(), "e.g. to 'default'")
}

// A legacy Azure federated spec (stored before the default existed) keeps minting the
// default shape through an update — its Entra trust was written against that subject,
// and the upgrade must not change what it presents.
func TestCredentialConfigStore_LegacyAzureSpecIsNeverDefaulted(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "azure-fed", Type: credential.SourceTypeAzure,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	cfg := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "api://AzureADTokenExchange",
		"mint_method":                       "bearer_token",
		"tenant_id":                         "00000000-0000-0000-0000-000000000001",
		"client_id":                         "11111111-1111-1111-1111-111111111111",
	}
	createSpecAsLegacy(t, store, ctx, &credential.CredSpec{
		Name: "legacy-az", Type: "vault_token", Source: "azure-fed", Config: credential.NewConfig(cfg),
	})

	cfg["resource_uri"] = "https://vault.azure.net/"
	require.NoError(t, store.UpdateSpec(ctx, &credential.CredSpec{
		Name: "legacy-az", Type: "vault_token", Source: "azure-fed", Config: credential.NewConfig(cfg),
	}))

	stored, err := store.GetSpec(ctx, "legacy-az")
	require.NoError(t, err)
	assert.Equal(t, "https://vault.azure.net/", stored.Config.Get("resource_uri"), "precondition: the update landed")
	assert.Empty(t, stored.Config.Get(credential.ConfigAssertionProfile),
		"an update must never write the create-time default into a legacy spec")
}

// TestCredentialConfigStore_LegacyAWSSpecIsNeverDefaulted is the upgrade guarantee at
// the write path: an AWS federated spec stored before the create-time default existed
// (no assertion_profile) keeps no key through an UPDATE — the default runs at create
// only, never from validateSpec, which updates and the rotation/connect write-backs
// share. Were it applied there, the spec would silently switch to the session-tag
// shape on its next write, and every trust policy without sts:TagSession would start
// refusing its tokens.
func TestCredentialConfigStore_LegacyAWSSpecIsNeverDefaulted(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	cfg := map[string]string{
		credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
		credential.ConfigAssertionAudience:  "sts.amazonaws.com",
		"mint_method":                       "secrets_manager",
		"secret_id":                         "prod/db",
	}
	createSpecAsLegacy(t, store, ctx, &credential.CredSpec{
		Name: "legacy", Type: "vault_token", Source: "aws-fed", Config: credential.NewConfig(cfg),
	})

	// An ordinary edit, with the registry (and so the default) live again.
	cfg["secret_id"] = "prod/db-v2"
	require.NoError(t, store.UpdateSpec(ctx, &credential.CredSpec{
		Name: "legacy", Type: "vault_token", Source: "aws-fed", Config: credential.NewConfig(cfg),
	}))

	stored, err := store.GetSpec(ctx, "legacy")
	require.NoError(t, err)
	assert.Equal(t, "prod/db-v2", stored.Config.Get("secret_id"), "precondition: the update landed")
	assert.Empty(t, stored.Config.Get(credential.ConfigAssertionProfile),
		"an update must never write the create-time default into a legacy spec")
}

// TestCredentialConfigStore_ValidateSpec_AWSProfile drives the real builtin aws
// profile through spec-create: its source pin, and the checks its ValidateSpec owns
// (metadata keys must be valid AWS session-tag keys; an explicit assertion_resource
// is refused because the profile never emits it). Each rejection is a 400.
func TestCredentialConfigStore_ValidateSpec_AWSProfile(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "aws-fed", Type: credential.SourceTypeAWS,
		Config: credential.NewConfig(map[string]string{"auth_method": "oidc_federation"}),
	}))
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "vault-fed", Type: credential.SourceTypeVault,
		Config: credential.NewConfig(map[string]string{
			"address": "https://vault.example", "auth_method": "oidc_federation",
		}),
	}))

	spec := func(name, source string, extra map[string]string) *credential.CredSpec {
		cfg := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "sts.amazonaws.com",
			credential.ConfigAssertionProfile:   profiles.AWSProfileName,
			"mint_method":                       "secrets_manager",
			"secret_id":                         "prod/db",
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return &credential.CredSpec{Name: name, Type: "vault_token", Source: source, Config: credential.NewConfig(cfg)}
	}

	tests := []struct {
		name     string
		spec     *credential.CredSpec
		errorMsg string // empty => expect success
	}{
		{
			name: "accepted on an aws source",
			spec: spec("aws-ok", "aws-fed", map[string]string{
				credential.ConfigAssertionMetadataClaims: "team,env",
			}),
		},
		{
			name: "accepted with assertion_resource=none",
			spec: spec("aws-none", "aws-fed", map[string]string{
				credential.ConfigAssertionResource: credential.AssertionResourceNone,
			}),
		},
		{
			name:     "rejected on a non-aws source (source pin)",
			spec:     spec("aws-on-vault", "vault-fed", nil),
			errorMsg: "requires a source of type [aws]",
		},
		{
			name: "rejected: explicit assertion_resource the profile never emits",
			spec: spec("aws-res", "aws-fed", map[string]string{
				credential.ConfigAssertionResource: "aws-iam:arn:aws:iam::1:role/R",
			}),
			errorMsg: "never emits warden_resource",
		},
		{
			name: "rejected: metadata keys that collide case-insensitively as tags",
			spec: spec("aws-dup", "aws-fed", map[string]string{
				credential.ConfigAssertionMetadataClaims: "Team,team",
			}),
			errorMsg: "AWS session tag keys are case-insensitive",
		},
		{
			name: "rejected: a metadata key that is not a valid tag key",
			spec: spec("aws-badkey", "aws-fed", map[string]string{
				credential.ConfigAssertionMetadataClaims: "team;env",
			}),
			errorMsg: "is not a valid AWS session tag key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.CreateSpec(ctx, tt.spec)
			if tt.errorMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorMsg)
			assertBadRequest(t, err)
		})
	}
}

func TestCredentialConfigStore_ValidateSpec_AssertionProfileNeedsWardenIdentity(t *testing.T) {
	store, ctx := setupTestCredentialConfigStore(t)
	require.NoError(t, store.CreateSource(ctx, &credential.CredSource{
		Name: "vault-kv", Type: credential.SourceTypeVault,
		Config: credential.NewConfig(map[string]string{
			"address": "https://vault.example", "auth_method": "oidc_federation",
		}),
	}))

	err := store.CreateSpec(ctx, &credential.CredSpec{
		Name: "static-key", Type: "api_key", Source: "vault-kv",
		Config: credential.NewConfig(map[string]string{
			"mint_method":                     "static_apikey",
			"kv2_mount":                       "secret",
			"secret_path":                     "apis/orders",
			credential.ConfigAssertionProfile: credential.DefaultAssertionProfileName,
		}),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), credential.ConfigAssertionProfile)
	assert.Contains(t, err.Error(), credential.SourceWardenIdentity)
}
