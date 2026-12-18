// Copyright (c) Warden Authors
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestNamespaceContext creates a context with a test namespace for expiration tests
func createTestNamespaceContext(nsID string) context.Context {
	ns := &namespace.Namespace{
		ID:   nsID,
		Path: nsID + "/",
	}
	return namespace.ContextWithNamespace(context.Background(), ns)
}

// createTestExpirationManager creates a started ExpirationManager for testing.
// Core is nil for unit tests - revocation will be skipped but registration/expiration works.
func createTestExpirationManager(t *testing.T) *ExpirationManager {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	// No Core and no storage for basic tests
	m := NewExpirationManager(nil, log, nil)
	m.Start()
	return m
}

func TestExpirationManager_NewAndStop(t *testing.T) {
	m := createTestExpirationManager(t)
	require.NotNil(t, m)

	// Verify initial state
	assert.Equal(t, int64(0), m.GetPendingCount())
	assert.Equal(t, int64(0), m.GetNonexpiringCount())
	assert.Equal(t, int64(0), m.GetIrrevocableCount())

	// Stop should not panic
	m.Stop()
}

func TestExpirationManager_RegisterToken(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")
	err := m.RegisterToken(ctx, "token-123", 10*time.Minute, true)
	require.NoError(t, err)

	assert.Equal(t, int64(1), m.GetPendingCount())
}

func TestExpirationManager_RegisterCredential(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")
	err := m.RegisterCredential(
		ctx,
		"cred-uuid-123",  // Credential ID (UUID)
		"ns-1:token-123", // Cache key
		5*time.Minute,
		"lease-abc",
		"vault-source",
		"hvault",
		"db-spec",
		true,
	)
	require.NoError(t, err)

	assert.Equal(t, int64(1), m.GetPendingCount())
}

func TestExpirationManager_RegisterNonExpiring(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Zero TTL should go to nonexpiring tier
	ctx := createTestNamespaceContext("root")
	err := m.RegisterToken(ctx, "root-token", 0, true)
	require.NoError(t, err)

	assert.Equal(t, int64(0), m.GetPendingCount())
	assert.Equal(t, int64(1), m.GetNonexpiringCount())
}

func TestExpirationManager_Unregister(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Register and then unregister
	ctx := createTestNamespaceContext("ns-1")
	err := m.RegisterToken(ctx, "token-123", 10*time.Minute, true)
	require.NoError(t, err)
	assert.Equal(t, int64(1), m.GetPendingCount())

	m.Unregister(ExpirationTypeToken, "token-123")
	assert.Equal(t, int64(0), m.GetPendingCount())
}

func TestExpirationManager_UnregisterNonExpiring(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Register nonexpiring and then unregister
	ctx := createTestNamespaceContext("root")
	err := m.RegisterToken(ctx, "root-token", 0, true)
	require.NoError(t, err)
	assert.Equal(t, int64(1), m.GetNonexpiringCount())

	m.Unregister(ExpirationTypeToken, "root-token")
	assert.Equal(t, int64(0), m.GetNonexpiringCount())
}

func TestExpirationManager_TimerExpiration(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Register with short TTL
	ctx := createTestNamespaceContext("ns-1")
	err := m.RegisterToken(ctx, "token-expiring", 50*time.Millisecond, true)
	require.NoError(t, err)
	assert.Equal(t, int64(1), m.GetPendingCount())

	// Wait for the revocation signal (timer fired and job processed)
	// Note: Without Core, revocation will fail but the signal is still sent
	select {
	case <-m.revocationDoneCh:
		// Timer fired and job was processed
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for timer expiration")
	}
}

// A manager revokes nothing until Start: an entry that expires before then
// only queues its revocation, which runs once the manager starts. The unseal
// starts it after the audit devices load, since revoking can sign a JWT.
func TestExpirationManager_RevokesOnlyOnceStarted(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(nil, log, nil)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")
	require.NoError(t, m.RegisterToken(ctx, "token-expiring", 10*time.Millisecond, true))
	select {
	case <-m.revocationDoneCh:
		t.Fatal("revoked before the manager started")
	case <-time.After(200 * time.Millisecond):
	}
	assert.Equal(t, int64(1), m.GetPendingCount())

	m.Start()
	select {
	case <-m.revocationDoneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("the queued revocation did not run once the manager started")
	}
	assert.Equal(t, int64(0), m.GetPendingCount())
}

// revokingSigner signs a client assertion through its gate to revoke a lease,
// as a driver that authenticates to its upstream to revoke would.
type revokingSigner struct{ signingDriver }

func (d *revokingSigner) Revoke(ctx context.Context, _ string) error {
	_, err := signClientAssertionFor(ctx, d.gate)
	return err
}

// revokingFactory builds revokingSigners with the gate the registry hands it.
type revokingFactory struct{ signingFactory }

func (f revokingFactory) CreateWithGate(_ context.Context, _ credential.Config, _ *logger.GatedLogger, gate *credential.BoundGate) (credential.SourceDriver, error) {
	return &revokingSigner{signingDriver{typ: f.Type(), gate: gate}}, nil
}

// What a driver signs to revoke an expired credential is recorded for no
// request, as signed for the revocation, in the credential's namespace. One no
// audit device takes is sent all the same: the revocation completes.
func TestExpirationManager_RecordsWhatRevocationSigns(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"recorded", nil},
		{"no device took it", errors.New("device down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := createTestCore(t)
			require.NoError(t, c.credentialDriverRegistry.RegisterFactory(revokingFactory{newSigningFactory("revoking", false, false)}))
			require.NoError(t, c.credConfigStore.CreateSource(rootCtx(), &credential.CredSource{Name: "revoker", Type: "revoking"}))
			rec := &assertionAudit{ok: tc.err == nil, err: tc.err}
			c.auditManager = rec

			log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
			m := NewExpirationManager(c, log, nil)
			m.Start()
			defer m.Stop()
			require.NoError(t, m.RegisterCredential(rootCtx(), "cred-1", "root:cred-1", 10*time.Millisecond,
				"lease-1", "revoker", "revoking", "api", true))
			select {
			case <-m.revocationDoneCh:
			case <-time.After(5 * time.Second):
				t.Fatal("the expired credential was not revoked")
			}

			entries := rec.recorded()
			require.Len(t, entries, 1)
			assert.Nil(t, entries[0].Request)
			assert.Equal(t, credential.TriggerRevocation, entries[0].Assertion.Trigger)
			assert.Equal(t, "revoker", entries[0].Assertion.SourceName)
			assert.Equal(t, namespace.RootNamespace.ID, entries[0].Assertion.NamespaceID)
		})
	}
}

// An unseal that fails stops a manager it never started: Stop returns, and
// the revocation queued meanwhile never runs.
func TestExpirationManager_StopBeforeStart(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(nil, log, nil)

	ctx := createTestNamespaceContext("ns-1")
	require.NoError(t, m.RegisterToken(ctx, "token-expiring", time.Millisecond, true))
	time.Sleep(50 * time.Millisecond) // the timer fires and queues the revocation

	stopped := make(chan struct{})
	go func() {
		m.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return for a manager never started")
	}
	select {
	case <-m.revocationDoneCh:
		t.Fatal("a revocation ran on a manager never started")
	default:
	}
}

func TestExpirationManager_MultipleEntries(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register multiple entries
	for i := 0; i < 10; i++ {
		err := m.RegisterToken(ctx, "token-"+string(rune('a'+i)), 10*time.Minute, true)
		require.NoError(t, err)
	}

	assert.Equal(t, int64(10), m.GetPendingCount())

	// Unregister half
	for i := 0; i < 5; i++ {
		m.Unregister(ExpirationTypeToken, "token-"+string(rune('a'+i)))
	}

	assert.Equal(t, int64(5), m.GetPendingCount())
}

func TestExpirationManager_ReplaceEntry(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register same ID twice - should replace
	err := m.RegisterToken(ctx, "token-123", 10*time.Minute, true)
	require.NoError(t, err)

	err = m.RegisterToken(ctx, "token-123", 5*time.Minute, true)
	require.NoError(t, err)

	// Should still be only 1
	assert.Equal(t, int64(1), m.GetPendingCount())
}

func TestExpirationManager_ConcurrentRegistrations(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")
	var wg sync.WaitGroup
	numGoroutines := 100

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "token-" + string(rune('A'+(idx%26))) + string(rune('0'+(idx/26)))
			err := m.RegisterToken(ctx, id, 10*time.Minute, true)
			assert.NoError(t, err)
		}(i)
	}

	wg.Wait()

	// All should be registered
	assert.Equal(t, int64(numGoroutines), m.GetPendingCount())
}

func TestBuildKey(t *testing.T) {
	tests := []struct {
		entryType ExpirationType
		id        string
		expected  string
	}{
		{ExpirationTypeToken, "abc123", "token:abc123"},
		{ExpirationTypeCredential, "cred-xyz", "credential:cred-xyz"},
	}

	for _, tt := range tests {
		result := buildKey(tt.entryType, tt.id)
		assert.Equal(t, tt.expected, result)
	}
}

func TestTruncateError(t *testing.T) {
	tests := []struct {
		err      error
		maxLen   int
		expected string
	}{
		{nil, 10, ""},
		{errors.New("short"), 10, "short"},
		{errors.New("this is a very long error message"), 10, "this is a "},
	}

	for _, tt := range tests {
		result := truncateError(tt.err, tt.maxLen)
		assert.Equal(t, tt.expected, result)
	}
}

func TestExpirationManager_NilCore(t *testing.T) {
	// Test that expiration works gracefully when Core is nil (unit test scenario)
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register entry - Core is nil so revocation will be skipped
	err := m.RegisterToken(ctx, "token-nil-core", 50*time.Millisecond, true)
	require.NoError(t, err)

	// Wait for the revocation signal (timer fired and job was processed)
	select {
	case <-m.revocationDoneCh:
		// Timer fired, job processed, entry cleaned up
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for timer expiration")
	}

	// Entry should be cleaned up even though Core is nil
	assert.Equal(t, int64(0), m.GetPendingCount())
}

// A stopped manager never fires a timer, so a registration after Stop is refused
// and nothing is persisted: the caller revokes the lease instead of leaving it for
// the next unseal.
func TestExpirationManager_RegisterAfterStopIsRefused(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	storage := &sdklogical.InmemStorage{}
	m := NewExpirationManager(nil, log, storage)
	m.Stop()

	ctx := createTestNamespaceContext("ns-1")
	err := m.RegisterCredential(ctx, "cred-uuid-123", "ns-1:token-123", 5*time.Minute,
		"lease-abc", "vault-source", "hvault", "db-spec", true)
	require.ErrorIs(t, err, ErrExpirationManagerStopped)
	require.ErrorIs(t, m.RegisterToken(ctx, "token-123", 5*time.Minute, true), ErrExpirationManagerStopped)

	assert.Equal(t, int64(0), m.GetPendingCount())
	persisted, err := storage.List(context.Background(), expirationPendingPath)
	require.NoError(t, err)
	assert.Empty(t, persisted)
}

func TestExpirationManager_StopCancelsTimers(t *testing.T) {
	m := createTestExpirationManager(t)

	ctx := createTestNamespaceContext("ns-1")

	// Register entries with long TTL
	for i := 0; i < 5; i++ {
		err := m.RegisterToken(ctx, "token-"+string(rune('a'+i)), 1*time.Hour, true)
		require.NoError(t, err)
	}

	assert.Equal(t, int64(5), m.GetPendingCount())

	// Stop should cancel all timers
	m.Stop()

	// Pending map should be cleared
	count := 0
	m.pending.Range(func(key, value any) bool {
		count++
		return true
	})
	assert.Equal(t, 0, count)
}

func TestExpirationManager_UniqueCredentialIDs(t *testing.T) {
	// This test verifies that credentials with unique IDs (UUIDs) are tracked independently.
	// Even if they have the same cache key, each has its own expiration entry.
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register first credential with unique ID
	err := m.RegisterCredential(
		ctx,
		"cred-uuid-1",       // Unique credential ID (UUID)
		"ns-1:jwt-token-id", // Cache key (same for both)
		10*time.Minute,
		"lease-1",
		"vault-source",
		"hvault",
		"db-spec",
		true,
	)
	require.NoError(t, err)
	assert.Equal(t, int64(1), m.GetPendingCount())

	// Register second credential with different unique ID but same cache key
	// This simulates a new credential being issued for the same token
	err = m.RegisterCredential(
		ctx,
		"cred-uuid-2",       // Different credential ID (UUID)
		"ns-1:jwt-token-id", // Same cache key
		10*time.Minute,
		"lease-2",
		"vault-source",
		"hvault",
		"db-spec",
		true,
	)
	require.NoError(t, err)

	// Both credentials should be tracked independently (different UUIDs = different entries)
	assert.Equal(t, int64(2), m.GetPendingCount())
}

func TestExpirationManager_CredentialEntryHasCacheKey(t *testing.T) {
	// This test verifies that ExpirationEntry stores both ID (UUID) and CacheKey
	// We test by accessing the pending map directly since Core is nil in unit tests
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register credential with all metadata
	err := m.RegisterCredential(
		ctx,
		"cred-uuid-123",  // Credential ID (UUID)
		"ns-1:token-456", // Cache key
		10*time.Minute,   // Long TTL so it stays in pending
		"lease-abc",
		"vault-source",
		"hvault",
		"db-spec",
		true,
	)
	require.NoError(t, err)

	// Verify entry is stored with correct metadata by checking the pending map
	key := buildKey(ExpirationTypeCredential, "cred-uuid-123")
	val, ok := m.pending.Load(key)
	require.True(t, ok, "entry should be in pending map")

	pi := val.(*pendingInfo)
	entry := pi.entry

	assert.Equal(t, "cred-uuid-123", entry.ID, "ID should be the credential UUID")
	assert.Equal(t, "ns-1:token-456", entry.CacheKey, "CacheKey should be stored for cache operations")
	assert.Equal(t, "lease-abc", entry.LeaseID, "LeaseID should be stored for source revocation")
	assert.Equal(t, "vault-source", entry.SourceName)
	assert.Equal(t, "hvault", entry.SourceType)
	assert.Equal(t, "db-spec", entry.SpecName)
	assert.True(t, entry.Revocable)
}

func TestExpirationManager_ReplaceTokenEntry(t *testing.T) {
	// This test verifies that tokens (which use tokenID as ID) can still be replaced
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Register same token ID twice - should replace
	err := m.RegisterToken(ctx, "token-123", 10*time.Minute, true)
	require.NoError(t, err)

	err = m.RegisterToken(ctx, "token-123", 5*time.Minute, true)
	require.NoError(t, err)

	// Should still be only 1 (tokens use same ID so they replace)
	assert.Equal(t, int64(1), m.GetPendingCount())
}

// BenchmarkExpirationManager_Register benchmarks registration performance
func BenchmarkExpirationManager_Register(b *testing.B) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(nil, log, nil)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := "token-" + string(rune('A'+(i%26))) + string(rune('0'+((i/26)%10)))
		m.RegisterToken(ctx, id, 10*time.Minute, true)
	}
}

// BenchmarkExpirationManager_Unregister benchmarks unregistration performance
func BenchmarkExpirationManager_Unregister(b *testing.B) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	m := NewExpirationManager(nil, log, nil)
	defer m.Stop()

	ctx := createTestNamespaceContext("ns-1")

	// Pre-register entries
	for i := 0; i < b.N; i++ {
		id := "token-" + string(rune('A'+(i%26))) + string(rune('0'+((i/26)%10)))
		m.RegisterToken(ctx, id, 10*time.Minute, true)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := "token-" + string(rune('A'+(i%26))) + string(rune('0'+((i/26)%10)))
		m.Unregister(ExpirationTypeToken, id)
	}
}

// ============================================================================
// Security Fix Tests - Irrevocable Callback and Metrics
// ============================================================================

func TestExpirationManager_IrrevocableCallback(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Track callback invocations
	var callbackInvoked bool
	var callbackEntry *ExpirationEntry
	var callbackMu sync.Mutex
	callbackDone := make(chan struct{})

	m.SetIrrevocableCallback(func(entry *ExpirationEntry) {
		callbackMu.Lock()
		callbackInvoked = true
		callbackEntry = entry
		callbackMu.Unlock()
		close(callbackDone)
	})

	// Create an entry and mark it irrevocable directly
	entry := &ExpirationEntry{
		ID:        "test-irrevocable",
		EntryType: ExpirationTypeToken,
		Namespace: "root",
	}

	// Store in pending first (markIrrevocable moves from pending)
	key := buildKey(ExpirationTypeToken, "test-irrevocable")
	m.pending.Store(key, &pendingInfo{entry: entry})
	m.pendingCount = 1
	m.pendingTokenCount = 1

	// Mark as irrevocable
	m.markIrrevocable(key, entry, errors.New("test error"))

	// Wait for callback with timeout
	select {
	case <-callbackDone:
		// Callback was invoked
	case <-time.After(1 * time.Second):
		t.Fatal("callback was not invoked within timeout")
	}

	callbackMu.Lock()
	assert.True(t, callbackInvoked, "callback should have been invoked")
	assert.NotNil(t, callbackEntry, "callback should receive the entry")
	assert.Equal(t, "test-irrevocable", callbackEntry.ID)
	callbackMu.Unlock()
}

func TestExpirationManager_IrrevocableEventsTotal(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Initial count should be zero
	assert.Equal(t, int64(0), m.GetIrrevocableEventsTotal())

	// Create entries and mark them irrevocable
	for i := 0; i < 3; i++ {
		entry := &ExpirationEntry{
			ID:        "test-" + string(rune('a'+i)),
			EntryType: ExpirationTypeToken,
			Namespace: "root",
		}
		key := buildKey(ExpirationTypeToken, entry.ID)
		m.pending.Store(key, &pendingInfo{entry: entry})
		m.pendingCount++
		m.pendingTokenCount++
		m.markIrrevocable(key, entry, errors.New("test error"))
	}

	// Counter should reflect all events
	assert.Equal(t, int64(3), m.GetIrrevocableEventsTotal())
}

func TestExpirationManager_CallbackPanicRecovery(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	panicDone := make(chan struct{})

	// Set a callback that panics
	m.SetIrrevocableCallback(func(entry *ExpirationEntry) {
		defer close(panicDone)
		panic("intentional test panic")
	})

	entry := &ExpirationEntry{
		ID:        "test-panic",
		EntryType: ExpirationTypeToken,
		Namespace: "root",
	}
	key := buildKey(ExpirationTypeToken, "test-panic")
	m.pending.Store(key, &pendingInfo{entry: entry})
	m.pendingCount = 1
	m.pendingTokenCount = 1

	// This should not panic the main goroutine
	m.markIrrevocable(key, entry, errors.New("test error"))

	// Wait for panic to be caught
	select {
	case <-panicDone:
		// Panic was caught and recovered
	case <-time.After(1 * time.Second):
		t.Fatal("callback panic was not handled within timeout")
	}

	// Entry should still be marked irrevocable
	assert.Equal(t, int64(1), m.GetIrrevocableCount())
}

func TestExpirationManager_UnregisterByNamespace(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx1 := createTestNamespaceContext("ns-1")
	ctx2 := createTestNamespaceContext("ns-2")

	// Register tokens and credentials in both namespaces
	require.NoError(t, m.RegisterToken(ctx1, "token-1a", 10*time.Minute, false))
	require.NoError(t, m.RegisterToken(ctx1, "token-1b", 10*time.Minute, false))
	require.NoError(t, m.RegisterCredential(ctx1, "cred-1a", "ns-1:tok", 5*time.Minute, "lease-1", "src", "vault", "spec", true))
	require.NoError(t, m.RegisterToken(ctx2, "token-2a", 10*time.Minute, false))

	assert.Equal(t, int64(4), m.GetPendingCount())

	// Unregister all entries for ns-1
	m.UnregisterByNamespace("ns-1")

	// ns-1 entries should be gone
	assert.Equal(t, int64(1), m.GetPendingCount())
	assert.Equal(t, int64(1), m.GetPendingTokenCount())
	assert.Equal(t, int64(0), m.GetPendingCredentialCount())
}

func TestExpirationManager_UnregisterByNamespace_NonExpiring(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	ctx1 := createTestNamespaceContext("ns-1")
	ctx2 := createTestNamespaceContext("ns-2")

	// Register non-expiring tokens (TTL=0)
	require.NoError(t, m.RegisterToken(ctx1, "token-noexp-1", 0, false))
	require.NoError(t, m.RegisterToken(ctx2, "token-noexp-2", 0, false))

	assert.Equal(t, int64(2), m.GetNonexpiringCount())

	m.UnregisterByNamespace("ns-1")

	assert.Equal(t, int64(1), m.GetNonexpiringCount())
}

func TestExpirationManager_UnregisterByNamespace_Empty(t *testing.T) {
	m := createTestExpirationManager(t)
	defer m.Stop()

	// Should not panic on empty namespace
	m.UnregisterByNamespace("nonexistent")
	assert.Equal(t, int64(0), m.GetPendingCount())
}
