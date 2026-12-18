package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockRotatableDriver implements both SourceDriver and Rotatable (three-phase) for testing
type mockRotatableDriver struct {
	supportsRotation   bool
	prepareCount       int32
	commitCount        int32
	cleanupCount       int32
	prepareError       error
	commitError        error
	cleanupError       error
	preparedConfig     map[string]string
	cleanupConfig      map[string]string
	activateAfter      time.Duration // >0 triggers slow path
	failUntilAttempt   int32         // fail PrepareRotation until this many calls
	driverCleanupCount int32         // times Cleanup() ran on the driver instance
}

func (d *mockRotatableDriver) MintCredential(ctx context.Context, spec *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return map[string]interface{}{"key": "value"}, nil, time.Hour, "lease-123", nil
}

func (d *mockRotatableDriver) Revoke(ctx context.Context, leaseID string) error {
	return nil
}

func (d *mockRotatableDriver) Type() string {
	return "mock"
}

func (d *mockRotatableDriver) Cleanup(ctx context.Context) error {
	atomic.AddInt32(&d.driverCleanupCount, 1)
	return nil
}

// GetDriverCleanupCount reports how many times the driver instance itself was torn
// down, as distinct from cleanupCount, which counts rotation's cleanup stage.
func (d *mockRotatableDriver) GetDriverCleanupCount() int {
	return int(atomic.LoadInt32(&d.driverCleanupCount))
}

func (d *mockRotatableDriver) SupportsRotation() bool {
	return d.supportsRotation
}

func (d *mockRotatableDriver) PrepareRotation(ctx context.Context) (map[string]string, map[string]string, time.Duration, error) {
	count := atomic.AddInt32(&d.prepareCount, 1)
	// Fail until we reach the configured attempt threshold
	if d.failUntilAttempt > 0 && count <= d.failUntilAttempt {
		return nil, nil, 0, fmt.Errorf("simulated prepare failure (attempt %d)", count)
	}
	if d.prepareError != nil {
		return nil, nil, 0, d.prepareError
	}
	newConfig := d.preparedConfig
	if newConfig == nil {
		newConfig = map[string]string{"secret_id": "new-secret-id", "secret_id_accessor": "new-accessor"}
	}
	cleanup := d.cleanupConfig
	if cleanup == nil {
		cleanup = map[string]string{"secret_id_accessor": "old-accessor"}
	}
	return newConfig, cleanup, d.activateAfter, nil
}

func (d *mockRotatableDriver) CommitRotation(ctx context.Context, newConfig map[string]string) error {
	atomic.AddInt32(&d.commitCount, 1)
	return d.commitError
}

func (d *mockRotatableDriver) CleanupRotation(ctx context.Context, cleanupConfig map[string]string) error {
	atomic.AddInt32(&d.cleanupCount, 1)
	return d.cleanupError
}

func (d *mockRotatableDriver) GetPrepareCount() int {
	return int(atomic.LoadInt32(&d.prepareCount))
}

func (d *mockRotatableDriver) GetCommitCount() int {
	return int(atomic.LoadInt32(&d.commitCount))
}

func (d *mockRotatableDriver) GetCleanupCount() int {
	return int(atomic.LoadInt32(&d.cleanupCount))
}

func TestRotationEntry_JSON(t *testing.T) {
	entry := &RotationEntry{
		SourceName:     "test-source",
		SourceType:     "vault",
		Namespace:      "root",
		RotationPeriod: 24 * time.Hour,
		NextAction:     time.Now().Add(24 * time.Hour),
		LastRotation:   time.Now(),
		State:          StateIdle,
		LastError:      "",
		Attempts:       0,
	}

	// Test that all fields are present
	assert.Equal(t, "test-source", entry.SourceName)
	assert.Equal(t, "vault", entry.SourceType)
	assert.Equal(t, "root", entry.Namespace)
	assert.Equal(t, 24*time.Hour, entry.RotationPeriod)
	assert.Equal(t, StateIdle, entry.State)
	assert.Empty(t, entry.LastError)
	assert.Equal(t, 0, entry.Attempts)
}

func TestNewRotationManager(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	require.NotNil(t, rm)

	// Verify initial state
	assert.NotNil(t, rm.log)
	assert.Nil(t, rm.core)
	assert.Nil(t, rm.storage)

	// Clean up
	rm.Stop()
}

func TestRotationManager_RegisterUnregister(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	// Create context with namespace
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register a source
	err := rm.RegisterSource(ctx, "test-source", "vault", 1*time.Hour)
	require.NoError(t, err)

	// Verify it's registered
	key := buildRotationKey(namespace.RootNamespace.UUID, "test-source")
	val, loaded := rm.entries.Load(key)
	assert.True(t, loaded, "source should be registered")
	entry := val.(*RotationEntry)
	assert.Equal(t, StateIdle, entry.State)

	// Unregister
	err = rm.UnregisterSource(ctx, "test-source")
	require.NoError(t, err)

	// Verify it's unregistered
	_, loaded = rm.entries.Load(key)
	assert.False(t, loaded, "source should be unregistered")
}

func TestRotationManager_RegisterDuplicate(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register first time
	err := rm.RegisterSource(ctx, "test-source", "vault", 1*time.Hour)
	require.NoError(t, err)

	// Register again with different period - should replace
	err = rm.RegisterSource(ctx, "test-source", "vault", 2*time.Hour)
	require.NoError(t, err)

	// Verify the new period is stored
	key := buildRotationKey(namespace.RootNamespace.UUID, "test-source")
	val, loaded := rm.entries.Load(key)
	require.True(t, loaded)
	entry := val.(*RotationEntry)
	assert.Equal(t, 2*time.Hour, entry.RotationPeriod)
}

func TestRotationManager_UpdateRotationPeriod(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register source
	err := rm.RegisterSource(ctx, "test-source", "vault", 1*time.Hour)
	require.NoError(t, err)

	// Update period
	err = rm.UpdateRotationPeriod(ctx, "test-source", 30*time.Minute)
	require.NoError(t, err)

	// Verify new period
	key := buildRotationKey(namespace.RootNamespace.UUID, "test-source")
	val, _ := rm.entries.Load(key)
	entry := val.(*RotationEntry)
	assert.Equal(t, 30*time.Minute, entry.RotationPeriod)
}

func TestRotationManager_UpdateNonExistent(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Try to update non-existent source
	err := rm.UpdateRotationPeriod(ctx, "non-existent", 1*time.Hour)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not registered for rotation")
}

func TestRotationManager_UnregisterNonExistent(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Unregister non-existent source - should not error
	err := rm.UnregisterSource(ctx, "non-existent")
	require.NoError(t, err)
}

func TestRotationManager_NamespaceIsolation(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	// Create two different namespace contexts
	ns1 := &namespace.Namespace{UUID: "ns-uuid-1", ID: "ns1", Path: "ns1/"}
	ns2 := &namespace.Namespace{UUID: "ns-uuid-2", ID: "ns2", Path: "ns2/"}

	ctx1 := namespace.ContextWithNamespace(context.Background(), ns1)
	ctx2 := namespace.ContextWithNamespace(context.Background(), ns2)

	// Register same source name in both namespaces
	err := rm.RegisterSource(ctx1, "shared-source", "vault", 1*time.Hour)
	require.NoError(t, err)

	err = rm.RegisterSource(ctx2, "shared-source", "vault", 2*time.Hour)
	require.NoError(t, err)

	// Verify both are registered with different keys
	key1 := buildRotationKey(ns1.UUID, "shared-source")
	key2 := buildRotationKey(ns2.UUID, "shared-source")

	val1, loaded1 := rm.entries.Load(key1)
	val2, loaded2 := rm.entries.Load(key2)

	assert.True(t, loaded1, "source in ns1 should be registered")
	assert.True(t, loaded2, "source in ns2 should be registered")

	// Verify they have different periods
	entry1 := val1.(*RotationEntry)
	entry2 := val2.(*RotationEntry)
	assert.Equal(t, 1*time.Hour, entry1.RotationPeriod)
	assert.Equal(t, 2*time.Hour, entry2.RotationPeriod)

	// Unregister from ns1 should not affect ns2
	err = rm.UnregisterSource(ctx1, "shared-source")
	require.NoError(t, err)

	_, loaded1 = rm.entries.Load(key1)
	_, loaded2 = rm.entries.Load(key2)
	assert.False(t, loaded1, "source in ns1 should be unregistered")
	assert.True(t, loaded2, "source in ns2 should still be registered")
}

func TestRotationManager_UnregisterByNamespace(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ns1 := &namespace.Namespace{UUID: "ns-uuid-1", ID: "ns1", Path: "ns1/"}
	ns2 := &namespace.Namespace{UUID: "ns-uuid-2", ID: "ns2", Path: "ns2/"}

	ctx1 := namespace.ContextWithNamespace(context.Background(), ns1)
	ctx2 := namespace.ContextWithNamespace(context.Background(), ns2)

	// Register sources and specs in both namespaces
	require.NoError(t, rm.RegisterSource(ctx1, "source-a", "vault", 1*time.Hour))
	require.NoError(t, rm.RegisterSource(ctx1, "source-b", "aws", 2*time.Hour))
	require.NoError(t, rm.RegisterSpec(ctx1, "spec-a", "source-a", 30*time.Minute))
	require.NoError(t, rm.RegisterSource(ctx2, "source-a", "vault", 1*time.Hour))

	assert.Equal(t, int64(4), atomic.LoadInt64(&rm.entryCount))

	// Unregister all entries for ns1
	err := rm.UnregisterByNamespace(ns1.UUID)
	require.NoError(t, err)

	// ns1 entries should be gone
	_, loaded := rm.entries.Load(buildRotationKey(ns1.UUID, "source-a"))
	assert.False(t, loaded, "ns1 source-a should be gone")
	_, loaded = rm.entries.Load(buildRotationKey(ns1.UUID, "source-b"))
	assert.False(t, loaded, "ns1 source-b should be gone")
	_, loaded = rm.entries.Load(buildSpecKey(ns1.UUID, "spec-a"))
	assert.False(t, loaded, "ns1 spec-a should be gone")

	// ns2 entries should remain
	_, loaded = rm.entries.Load(buildRotationKey(ns2.UUID, "source-a"))
	assert.True(t, loaded, "ns2 source-a should still be registered")

	assert.Equal(t, int64(1), atomic.LoadInt64(&rm.entryCount))
}

func TestRotationManager_UnregisterByNamespace_Empty(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	// Should not error on empty namespace
	err := rm.UnregisterByNamespace("nonexistent-uuid")
	require.NoError(t, err)
	assert.Equal(t, int64(0), atomic.LoadInt64(&rm.entryCount))
}

func TestBuildRotationKey(t *testing.T) {
	tests := []struct {
		namespace  string
		sourceName string
		expected   string
	}{
		{"root", "vault-source", "root:source:vault-source"},
		{"ns-uuid-123", "my-source", "ns-uuid-123:source:my-source"},
		{"", "source", ":source:source"},
	}

	for _, tc := range tests {
		result := buildRotationKey(tc.namespace, tc.sourceName)
		assert.Equal(t, tc.expected, result)
	}
}

func TestRotationManager_Stop(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register some sources
	for i := 0; i < 5; i++ {
		err := rm.RegisterSource(ctx, "source-"+string(rune('a'+i)), "vault", 1*time.Hour)
		require.NoError(t, err)
	}

	// Stop the manager
	rm.Stop()

	// Double stop should also not panic
	rm.Stop()
}

func TestRotationManager_ExponentialBackoff(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	// Test backoff calculation at different attempt levels
	tests := []struct {
		attempts    int
		expectedMin time.Duration
		expectedMax time.Duration
	}{
		{0, 10 * time.Second, 12 * time.Second},   // 10s + up to 20% jitter
		{1, 20 * time.Second, 24 * time.Second},   // 20s + jitter
		{2, 40 * time.Second, 48 * time.Second},   // 40s + jitter
		{3, 80 * time.Second, 96 * time.Second},   // 80s + jitter
		{4, 160 * time.Second, 192 * time.Second}, // 160s + jitter
		{5, 300 * time.Second, 360 * time.Second}, // capped at 5m + jitter
		{6, 300 * time.Second, 360 * time.Second}, // still capped
	}

	for _, tc := range tests {
		backoff := rm.calculateBackoff(tc.attempts)
		assert.GreaterOrEqual(t, backoff, tc.expectedMin, "attempts=%d", tc.attempts)
		assert.LessOrEqual(t, backoff, tc.expectedMax, "attempts=%d", tc.attempts)
	}
}

// ============================================================================
// Spec Rotation Tests
// ============================================================================

// mockSpecRotatableDriver implements SpecRotatable for testing spec rotation
type mockSpecRotatableDriver struct {
	mockRotatableDriver
	supportsSpecRotation bool
	prepareSpecCount     int32
	commitSpecCount      int32
	cleanupSpecCount     int32
	prepareSpecError     error
	commitSpecError      error
	cleanupSpecError     error
	preparedSpecConfig   map[string]string
	cleanupSpecConfig    map[string]string
}

func (d *mockSpecRotatableDriver) SupportsSpecRotation() bool {
	return d.supportsSpecRotation
}

func (d *mockSpecRotatableDriver) PrepareSpecRotation(ctx context.Context, spec *credential.CredSpec) (map[string]string, map[string]string, time.Duration, error) {
	atomic.AddInt32(&d.prepareSpecCount, 1)
	if d.prepareSpecError != nil {
		return nil, nil, 0, d.prepareSpecError
	}
	newConfig := d.preparedSpecConfig
	if newConfig == nil {
		newConfig = map[string]string{"client_secret": "new-secret", "secret_id": "new-secret-id"}
	}
	cleanup := d.cleanupSpecConfig
	if cleanup == nil {
		cleanup = map[string]string{"old_secret_id": "old-secret-id", "client_id": "test-client"}
	}
	// Return 0 activateAfter for immediate activation
	return newConfig, cleanup, 0, nil
}

func (d *mockSpecRotatableDriver) CommitSpecRotation(ctx context.Context, spec *credential.CredSpec, newConfig map[string]string) error {
	atomic.AddInt32(&d.commitSpecCount, 1)
	return d.commitSpecError
}

func (d *mockSpecRotatableDriver) CleanupSpecRotation(ctx context.Context, cleanupConfig map[string]string) error {
	atomic.AddInt32(&d.cleanupSpecCount, 1)
	return d.cleanupSpecError
}

func (d *mockSpecRotatableDriver) GetPrepareSpecCount() int {
	return int(atomic.LoadInt32(&d.prepareSpecCount))
}

func (d *mockSpecRotatableDriver) GetCommitSpecCount() int {
	return int(atomic.LoadInt32(&d.commitSpecCount))
}

func (d *mockSpecRotatableDriver) GetCleanupSpecCount() int {
	return int(atomic.LoadInt32(&d.cleanupSpecCount))
}

func TestRotationManager_RegisterSpec(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	// Create context with namespace
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register a spec
	err := rm.RegisterSpec(ctx, "test-spec", "azure-source", 1*time.Hour)
	require.NoError(t, err)

	// Verify it's registered with the correct key format
	key := buildSpecKey(namespace.RootNamespace.UUID, "test-spec")
	val, loaded := rm.entries.Load(key)
	assert.True(t, loaded, "spec should be registered")

	// Verify entry type and spec name
	entry := val.(*RotationEntry)
	assert.Equal(t, EntryTypeSpec, entry.EntryType)
	assert.Equal(t, "test-spec", entry.SpecName)
	assert.Equal(t, "azure-source", entry.SourceName)

	// Verify pending count
	assert.Equal(t, int64(1), rm.GetPendingCount())
}

func TestRotationManager_RegisterSpecAndSource(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register both a source and a spec with the same name - they should have different keys
	err := rm.RegisterSource(ctx, "shared-name", "vault", 1*time.Hour)
	require.NoError(t, err)

	err = rm.RegisterSpec(ctx, "shared-name", "azure-source", 2*time.Hour)
	require.NoError(t, err)

	// Both should be registered
	assert.Equal(t, int64(2), rm.GetPendingCount())

	// Verify they have different keys
	sourceKey := buildRotationKey(namespace.RootNamespace.UUID, "shared-name")
	specKey := buildSpecKey(namespace.RootNamespace.UUID, "shared-name")

	_, sourceLoaded := rm.entries.Load(sourceKey)
	_, specLoaded := rm.entries.Load(specKey)

	assert.True(t, sourceLoaded, "source should be registered")
	assert.True(t, specLoaded, "spec should be registered")
}

func TestRotationEntry_EntryType(t *testing.T) {
	// Test source entry
	sourceEntry := &RotationEntry{
		EntryType:      EntryTypeSource,
		SourceName:     "test-source",
		SourceType:     "vault",
		Namespace:      "root",
		RotationPeriod: 24 * time.Hour,
	}
	assert.Equal(t, EntryTypeSource, sourceEntry.EntryType)
	assert.Empty(t, sourceEntry.SpecName)

	// Test spec entry
	specEntry := &RotationEntry{
		EntryType:      EntryTypeSpec,
		SpecName:       "test-spec",
		SourceName:     "azure-source",
		Namespace:      "root",
		RotationPeriod: 12 * time.Hour,
	}
	assert.Equal(t, EntryTypeSpec, specEntry.EntryType)
	assert.Equal(t, "test-spec", specEntry.SpecName)
}

// mockDriverFactory implements credential.SourceDriverFactory for testing
type mockDriverFactory struct {
	driver credential.SourceDriver

	// rejectConfigKey makes ValidateConfig fail for any config carrying this key,
	// which is how a test forces the persist stage of a rotation to fail.
	rejectConfigKey string

	// sourceManaged and specManaged are what RotationManagedFields declares.
	sourceManaged, specManaged []string
}

func (f *mockDriverFactory) RotationManagedFields() (source, spec []string) {
	return f.sourceManaged, f.specManaged
}

func (f *mockDriverFactory) Type() string { return "mock" }
func (f *mockDriverFactory) ValidateConfig(config credential.Config) error {
	if f.rejectConfigKey != "" {
		if _, ok := config.Lookup(f.rejectConfigKey); ok {
			return fmt.Errorf("simulated validation failure for key %q", f.rejectConfigKey)
		}
	}
	return nil
}
func (f *mockDriverFactory) SensitiveConfigFields() []string          { return nil }
func (f *mockDriverFactory) StoredSecrets(credential.Config) []string { return nil }
func (f *mockDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return "", fmt.Errorf("mock driver cannot infer type")
}
func (f *mockDriverFactory) Create(config credential.Config, log *logger.GatedLogger) (credential.SourceDriver, error) {
	return f.driver, nil
}

// createTestRotationManager creates a fully wired RotationManager for integration tests.
// Returns the manager, context, mock driver, and a cleanup function.
func createTestRotationManager(t *testing.T, driver *mockRotatableDriver) (*RotationManager, context.Context, func()) {
	t.Helper()
	rm, ctx, _, cleanup := createTestRotationManagerWithFactory(t, &mockDriverFactory{driver: driver})
	return rm, ctx, cleanup
}

// createTestRotationManagerWithFactory is createTestRotationManager for tests that
// need to configure the factory itself (e.g. to fail config validation). It also
// returns the core, so a test can reach the config store directly.
func createTestRotationManagerWithFactory(t *testing.T, factory *mockDriverFactory) (*RotationManager, context.Context, *Core, func()) {
	t.Helper()
	return createTestRotationManagerLogging(t, factory, nil)
}

// createTestRotationManagerLogging is createTestRotationManagerWithFactory whose
// rotation manager, when logs is set, writes its warnings and errors to it. The
// factory builds the drivers of the source "test-source", of type "mock".
func createTestRotationManagerLogging(t *testing.T, factory credential.SourceDriverFactory, logs io.Writer) (*RotationManager, context.Context, *Core, func()) {
	t.Helper()

	core := createTestCore(t)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Register mock driver factory in the core's existing driver registry
	// (createTestCore already initializes the registry with builtin drivers)
	err := core.credentialDriverRegistry.RegisterFactory(factory)
	require.NoError(t, err)

	// Re-setup credential manager to use the updated registry with mock driver
	log := core.logger
	credManager, err := credential.NewManager(core.credentialTypeRegistry, core.credentialDriverRegistry, core.credConfigStore, log)
	require.NoError(t, err)
	core.credentialManager.Stop()
	core.credentialManager = credManager

	// Create source in config store
	source := &credential.CredSource{
		Name:   "test-source",
		Type:   "mock",
		Config: credential.NewConfig(map[string]string{"key": "value"}),
	}
	err = core.credConfigStore.CreateSource(ctx, source)
	require.NoError(t, err)

	// Create rotation manager with storage
	storage := NewBarrierView(core.barrier, rotationStoragePath)
	rmLog := log.WithSubsystem("rotation")
	if logs != nil {
		rmLog, _ = logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
			logger.GatedWriterConfig{InitialState: logger.GateOpen})
	}
	rm := NewRotationManager(core, rmLog, storage)
	rm.backoffScale = 0.001                 // Scale down backoffs for fast tests (10s -> 10ms)
	rm.tickInterval = 50 * time.Millisecond // Fast ticks for tests
	rm.Start()

	cleanup := func() {
		rm.Stop()
	}

	return rm, ctx, core, cleanup
}

func TestBuildEntryKey(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	tests := []struct {
		name        string
		entry       *RotationEntry
		expectedKey string
	}{
		{
			name: "source entry",
			entry: &RotationEntry{
				EntryType:  EntryTypeSource,
				SourceName: "my-source",
				Namespace:  "ns-uuid",
			},
			expectedKey: "ns-uuid:source:my-source",
		},
		{
			name: "spec entry",
			entry: &RotationEntry{
				EntryType:  EntryTypeSpec,
				SpecName:   "my-spec",
				SourceName: "source",
				Namespace:  "ns-uuid",
			},
			expectedKey: "ns-uuid:spec:my-spec",
		},
		{
			name: "empty entry type defaults to source behavior",
			entry: &RotationEntry{
				EntryType:  "",
				SourceName: "legacy-source",
				Namespace:  "ns-uuid",
			},
			expectedKey: "ns-uuid:source:legacy-source",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := rm.buildEntryKey(tc.entry)
			assert.Equal(t, tc.expectedKey, key)
		})
	}
}

// ============================================================================
// Integration Tests
// ============================================================================

// waitForRotation waits for a rotation completion signal or times out.
func waitForRotation(t *testing.T, rm *RotationManager, timeout time.Duration) {
	t.Helper()
	select {
	case <-rm.rotationDoneCh:
	case <-time.After(timeout):
		t.Fatal("timed out waiting for rotation completion")
	}
}

// Once register stores an entry, the first job writes its schedule under the
// entry's lock, so register's log must not read it off the entry. Under -race,
// this test's warn-level logger is what exposes such a read: at trace level,
// as the other tests log, writing the debug line takes a lock that orders it
// before the job's write.
func TestRotation_RegisterDoesNotRaceFirstJob(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, ctx, _, cleanup := createTestRotationManagerLogging(t, &mockDriverFactory{driver: driver}, io.Discard)
	defer cleanup()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond))
	waitForRotation(t, rm, 5*time.Second)
	assert.Equal(t, 1, driver.GetPrepareCount())
}

func TestRotation_FastPath(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	// Register with short period
	err := rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond)
	require.NoError(t, err)

	// Wait for rotation to complete (fast path: prepare + commit + cleanup inline)
	waitForRotation(t, rm, 5*time.Second)

	// Verify all three phases executed
	assert.Equal(t, 1, driver.GetPrepareCount(), "prepare should be called once")
	assert.Equal(t, 1, driver.GetCommitCount(), "commit should be called once")
	assert.Equal(t, 1, driver.GetCleanupCount(), "cleanup should be called once")

	// Verify entry was updated
	entry := rm.GetEntry(namespace.RootNamespace.UUID, "test-source")
	require.NotNil(t, entry)
	assert.Equal(t, StateIdle, entry.GetState())
	assert.Empty(t, entry.GetLastError())
}

// A manager rotates nothing until Start: the unseal restores its entries
// first and starts it once the audit devices load, since a rotation can sign
// a JWT.
func TestRotation_RotatesOnlyOnceStarted(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	_, ctx, core, stopHelper := createTestRotationManagerWithFactory(t, &mockDriverFactory{driver: driver})
	stopHelper() // the helper's manager is started; this test needs one that is not
	rm := NewRotationManager(core, core.logger.WithSubsystem("rotation"), NewBarrierView(core.barrier, rotationStoragePath))
	rm.backoffScale = 0.001
	rm.tickInterval = 50 * time.Millisecond
	defer rm.Stop()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond))
	select {
	case <-rm.rotationDoneCh:
		t.Fatal("rotated before the manager started")
	case <-time.After(300 * time.Millisecond):
	}
	assert.Equal(t, 0, driver.GetPrepareCount())

	rm.Start()
	waitForRotation(t, rm, 5*time.Second)
	assert.Equal(t, 1, driver.GetPrepareCount())
}

// signingSpecRotator signs a client assertion through its gate when it prepares
// a spec's rotation and when it cleans up after one or discards one, as the
// Azure driver does to reach Graph. Its rotations activate after
// activateAfter, at once when it is zero.
type signingSpecRotator struct {
	mockSpecRotatableDriver
	gate          *credential.BoundGate
	activateAfter time.Duration
}

func (d *signingSpecRotator) PrepareSpecRotation(ctx context.Context, spec *credential.CredSpec) (map[string]string, map[string]string, time.Duration, error) {
	if _, err := signClientAssertionFor(ctx, d.gate); err != nil {
		return nil, nil, 0, err
	}
	newConfig, cleanupConfig, _, err := d.mockSpecRotatableDriver.PrepareSpecRotation(ctx, spec)
	return newConfig, cleanupConfig, d.activateAfter, err
}

func (d *signingSpecRotator) StagedSpecCleanupConfig(_ context.Context, newConfig map[string]string) (map[string]string, error) {
	return map[string]string{"discard": newConfig["secret_id"]}, nil
}

func (d *signingSpecRotator) CleanupSpecRotation(ctx context.Context, cleanupConfig map[string]string) error {
	if _, err := signClientAssertionFor(ctx, d.gate); err != nil {
		return err
	}
	return d.mockSpecRotatableDriver.CleanupSpecRotation(ctx, cleanupConfig)
}

// gatingFactory builds its driver with the gate the registry hands it.
type gatingFactory struct {
	*mockDriverFactory
	driver *signingSpecRotator
}

func (f gatingFactory) CreateWithGate(_ context.Context, _ credential.Config, _ *logger.GatedLogger, gate *credential.BoundGate) (credential.SourceDriver, error) {
	f.driver.gate = gate
	return f.driver, nil
}

// newSigningSpecRotation returns a rotation manager whose driver is d, and a
// spec "rot-spec" on "test-source" in ns, registered for rotation in ns and
// due now. Its core audits through rec.
func newSigningSpecRotation(t *testing.T, d *signingSpecRotator, rec *assertionAudit, ns *namespace.Namespace) (*RotationManager, *RotationEntry, context.Context, func()) {
	t.Helper()
	rm, ctx, core, cleanup := createTestRotationManagerLogging(t, gatingFactory{&mockDriverFactory{}, d}, nil)
	core.auditManager = rec
	if ns != namespace.RootNamespace {
		require.NoError(t, core.namespaceStore.SetNamespace(rootCtx(), ns))
		ctx = namespace.ContextWithNamespace(context.Background(), ns)
		require.NoError(t, core.credConfigStore.CreateSource(ctx, &credential.CredSource{
			Name: "test-source", Type: "mock", Config: credential.NewConfig(map[string]string{"key": "value"}),
		}))
	}
	require.NoError(t, core.credentialTypeRegistry.Register(&testCredentialType{typeName: "rotated_type"}))
	require.NoError(t, core.credConfigStore.CreateSpec(ctx, &credential.CredSpec{
		Name: "rot-spec", Type: "rotated_type", Source: "test-source",
		Config: credential.NewConfig(map[string]string{"key": "value"}),
	}))

	// Due now, and not again before the test ends.
	require.NoError(t, rm.RegisterSpec(ctx, "rot-spec", "test-source", time.Hour))
	v, ok := rm.entries.Load(buildSpecKey(ns.UUID, "rot-spec"))
	require.True(t, ok)
	entry := v.(*RotationEntry)
	entry.mu.Lock()
	entry.NextAction = time.Now()
	entry.mu.Unlock()
	return rm, entry, ctx, cleanup
}

// What a rotation signs is recorded for no request, as signed for the rotation,
// for the spec it rotates, in that spec's namespace; what its cleanup signs
// too. One no audit device takes is sent all the same: the rotation completes.
func TestRotation_RecordsWhatItSigns(t *testing.T) {
	for _, tc := range []struct {
		name string
		ns   *namespace.Namespace
		err  error
	}{
		{"recorded", namespace.RootNamespace, nil},
		{"no device took it", namespace.RootNamespace, errors.New("device down")},
		{"in a child namespace", &namespace.Namespace{Path: "team-a/"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driver := &signingSpecRotator{mockSpecRotatableDriver: mockSpecRotatableDriver{supportsSpecRotation: true}}
			rec := &assertionAudit{ok: tc.err == nil, err: tc.err}
			rm, entry, _, cleanup := newSigningSpecRotation(t, driver, rec, tc.ns)
			defer cleanup()
			waitForRotation(t, rm, 5*time.Second)

			assert.Equal(t, 1, driver.GetCommitSpecCount(), "the rotation did not complete")
			assert.Equal(t, 1, driver.GetCleanupSpecCount())
			assert.Empty(t, entry.GetLastError())
			entries := rec.recorded()
			require.Len(t, entries, 2, "the prepare's and the cleanup's")
			require.NotEmpty(t, tc.ns.ID)
			for i, e := range entries {
				assert.Nil(t, e.Request, "entry %d", i)
				assert.Equal(t, credential.TriggerRotation, e.Assertion.Trigger, "entry %d", i)
				assert.Equal(t, "rot-spec", e.Assertion.SpecName, "entry %d", i)
				assert.Equal(t, "test-source", e.Assertion.SourceName, "entry %d", i)
				assert.Equal(t, tc.ns.ID, e.Assertion.NamespaceID, "entry %d", i)
			}
		})
	}
}

// What deleting a staged rotation's credential signs is recorded for the spec
// it was staged for: here for the operator's request that removes the spec.
func TestRotation_DiscardRecordsWhatItSigns(t *testing.T) {
	driver := &signingSpecRotator{
		mockSpecRotatableDriver: mockSpecRotatableDriver{supportsSpecRotation: true},
		activateAfter:           time.Hour,
	}
	rec := &assertionAudit{ok: true}
	rm, entry, ctx, cleanup := newSigningSpecRotation(t, driver, rec, namespace.RootNamespace)
	defer cleanup()
	waitFor(t, "a staged spec rotation", func() bool { return entry.GetState() == StateStaged })

	removal := &audit.LogEntry{Request: &audit.Request{ID: "req-1", Path: "sys/cred/specs/rot-spec"}}
	require.NoError(t, rm.UnregisterSpec(credential.WithAssertionOrigin(ctx, removal), "rot-spec"))

	assert.Equal(t, 1, driver.GetCleanupSpecCount(), "the staged credential was not discarded")
	entries := rec.recorded()
	require.Len(t, entries, 2, "the prepare's and the discard's")
	assert.Same(t, removal.Request, entries[1].Request)
	assert.Equal(t, "rot-spec", entries[1].Assertion.SpecName)
	assert.Equal(t, "test-source", entries[1].Assertion.SourceName)
}

// A pending cleanup whose namespace no longer exists is dropped at its first
// retry, not skipped until it ages out.
func TestRotation_RetriedCleanupOfAGoneNamespaceIsAbandoned(t *testing.T) {
	driver := &signingSpecRotator{mockSpecRotatableDriver: mockSpecRotatableDriver{supportsSpecRotation: true}}
	rm, ctx, _, cleanup := createTestRotationManagerLogging(t, gatingFactory{&mockDriverFactory{}, driver}, nil)
	defer cleanup()

	const gone = "11111111-2222-3333-4444-555555555555"
	rm.persistFailedCleanup(&RotationEntry{
		EntryType: EntryTypeSpec, SpecName: "rot-spec", SourceName: "test-source", Namespace: gone,
	}, cleanupKindCleanup, map[string]string{"old_secret_id": "old"}, "")
	pending, err := rm.storage.List(ctx, rotationCleanupPath+gone+"/")
	require.NoError(t, err)
	require.Len(t, pending, 1)

	rm.retryFailedCleanups()

	assert.Zero(t, driver.GetCleanupSpecCount())
	pending, err = rm.storage.List(ctx, rotationCleanupPath+gone+"/")
	require.NoError(t, err)
	assert.Empty(t, pending, "the cleanup of a namespace that is gone is kept for retries")
}

// A spec's cleanup retried daily signs as the rotation that left it did: for
// the spec, in its namespace, which the retry knows only by UUID.
func TestRotation_RetriedCleanupRecordsWhatItSigns(t *testing.T) {
	driver := &signingSpecRotator{mockSpecRotatableDriver: mockSpecRotatableDriver{supportsSpecRotation: true}}
	rm, _, core, cleanup := createTestRotationManagerLogging(t, gatingFactory{&mockDriverFactory{}, driver}, nil)
	defer cleanup()
	rec := &assertionAudit{ok: true}
	core.auditManager = rec

	rm.persistFailedCleanup(&RotationEntry{
		EntryType: EntryTypeSpec, SpecName: "rot-spec", SourceName: "test-source", Namespace: namespace.RootNamespace.UUID,
	}, cleanupKindCleanup, map[string]string{"old_secret_id": "old"}, "")
	rm.retryFailedCleanups()

	assert.Equal(t, 1, driver.GetCleanupSpecCount())
	entries := rec.recorded()
	require.Len(t, entries, 1)
	assert.Equal(t, credential.TriggerRotation, entries[0].Assertion.Trigger)
	assert.Equal(t, "rot-spec", entries[0].Assertion.SpecName)
	assert.Equal(t, namespace.RootNamespace.ID, entries[0].Assertion.NamespaceID)
}

// A rotation that changes a key its driver doesn't declare rotation managed is
// stored all the same, its new credential already existing upstream, and the
// key is named in a warning. The declared keys it rewrote are not.
func TestRotation_UndeclaredKeysAreStoredAndLogged(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true, preparedConfig: map[string]string{
		"key": "value", "secret_id": "new-secret-id", "region": "rotated-region"}}
	logs := &lockedBuffer{}
	rm, ctx, core, cleanup := createTestRotationManagerLogging(t,
		&mockDriverFactory{driver: driver, sourceManaged: []string{"secret_id", "secret_id_accessor"}}, logs)
	defer cleanup()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond))
	waitForRotation(t, rm, 5*time.Second)

	stored, err := core.credConfigStore.GetSource(ctx, "test-source")
	require.NoError(t, err)
	assert.Equal(t, "rotated-region", stored.Config.Get("region"), "stored all the same")
	assert.Equal(t, "new-secret-id", stored.Config.Get("secret_id"))
	assert.Contains(t, logs.String(), "does not declare rotation managed")
	assert.Contains(t, logs.String(), "region")
	assert.NotContains(t, logs.String(), "secret_id", "a declared key is not named")
}

// A spec's rotation is judged against the list its source's driver declares
// for specs, a source's against the one for sources: with lists that differ,
// each names the other's key.
func TestRotation_UndeclaredKeysByKind(t *testing.T) {
	logs := &lockedBuffer{}
	rm, _, _, cleanup := createTestRotationManagerLogging(t,
		&mockDriverFactory{driver: &mockRotatableDriver{}, sourceManaged: []string{"secret_id"}, specManaged: []string{"client_secret"}}, logs)
	defer cleanup()

	before := credential.NewConfig(map[string]string{"secret_id": "old", "client_secret": "old"})
	after := map[string]string{"secret_id": "new", "client_secret": "new"}

	rm.logUndeclaredRotationKeys("spec", "test-spec", "mock", before, after)
	rm.logUndeclaredRotationKeys("source", "test-source", "mock", before, after)

	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 2, logs.String())
	assert.Contains(t, lines[0], "test-spec")
	assert.Contains(t, lines[0], "secret_id", "the spec list doesn't declare secret_id")
	assert.NotContains(t, lines[0], "client_secret")
	assert.Contains(t, lines[1], "test-source")
	assert.Contains(t, lines[1], "client_secret", "the source list doesn't declare client_secret")
	assert.NotContains(t, lines[1], "secret_id")
}

// undeclaredRotationKeys names, sorted, each key set, rewritten or removed that
// the list doesn't declare; an unchanged key is never named.
func TestUndeclaredRotationKeys(t *testing.T) {
	before := credential.NewConfig(map[string]string{"kept": "a", "declared": "old", "rewritten": "old", "removed": "x"})
	after := map[string]string{"kept": "a", "declared": "new", "rewritten": "new", "added": "y"}
	assert.Equal(t, []string{"added", "removed", "rewritten"}, undeclaredRotationKeys(before, after, []string{"declared"}))
	assert.Nil(t, undeclaredRotationKeys(before, before.Map(), nil), "nothing changed")
}

func TestRotation_SlowPath(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		activateAfter:    200 * time.Millisecond, // triggers staged activation
	}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	err := rm.RegisterSource(ctx, "test-source", "mock", 500*time.Millisecond)
	require.NoError(t, err)

	// Wait for PREPARE to complete (first signal)
	waitForRotation(t, rm, 5*time.Second)

	// Verify staged entry
	entry := rm.GetEntry(namespace.RootNamespace.UUID, "test-source")
	require.NotNil(t, entry)
	assert.Equal(t, StateStaged, entry.GetState(), "should be in staged state")
	assert.Equal(t, 1, driver.GetPrepareCount(), "prepare should be called once")
	assert.Equal(t, 0, driver.GetCommitCount(), "commit should not be called yet")

	// Wait for ACTIVATE to complete (second signal, after activateAfter delay)
	waitForRotation(t, rm, 5*time.Second)

	// Verify activation completed
	assert.Equal(t, StateIdle, entry.GetState(), "should be back to idle")
	assert.Equal(t, 1, driver.GetCommitCount(), "commit should be called once")
	assert.Equal(t, 1, driver.GetCleanupCount(), "cleanup should be called once")
	assert.Nil(t, entry.GetNewConfig(), "staged fields should be cleared")
}

func TestRotation_RetryOnFailure(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		failUntilAttempt: 3, // fail 3 times, succeed on 4th
	}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	err := rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond)
	require.NoError(t, err)

	// Wait for the eventual success (after 3 failures + 1 success)
	waitForRotation(t, rm, 30*time.Second)

	// Verify prepare was called 4 times (3 failures + 1 success)
	assert.Equal(t, 4, driver.GetPrepareCount(), "prepare should be called 4 times")
	assert.Equal(t, 1, driver.GetCommitCount(), "commit should succeed once")
}

func TestRotation_MaxRetriesExceeded(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		prepareError:     fmt.Errorf("permanent failure"),
	}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	err := rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond)
	require.NoError(t, err)

	// Wait for all attempts to exhaust (MaxRotateAttempts = 6)
	require.Eventually(t, func() bool {
		return rm.GetFailedCount() == 1
	}, 30*time.Second, 50*time.Millisecond, "entry should move to failed state")

	assert.Equal(t, int64(0), rm.GetPendingCount(), "pending should be empty")
	assert.Equal(t, int64(1), rm.GetFailedCount(), "failed should have 1 entry")

	// Verify error is recorded
	key := buildRotationKey(namespace.RootNamespace.UUID, "test-source")
	val, ok := rm.entries.Load(key)
	require.True(t, ok)
	entry := val.(*RotationEntry)
	assert.Contains(t, entry.GetLastError(), "permanent failure")
	assert.Equal(t, MaxRotateAttempts, entry.GetAttempts())
	assert.Equal(t, StateFailed, entry.GetState())
}

func TestRotation_FailedRetry(t *testing.T) {
	// Set up a manager with a working driver
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, _, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	// Manually place an entry in the failed state with NextAction in the past
	entry := &RotationEntry{
		EntryType:      EntryTypeSource,
		SourceName:     "test-source",
		SourceType:     "mock",
		Namespace:      namespace.RootNamespace.UUID,
		RotationPeriod: 1 * time.Hour,
		NextAction:     time.Now().Add(-1 * time.Second), // past due
		State:          StateFailed,
		Attempts:       MaxRotateAttempts,
		LastError:      "previous failure",
	}
	key := buildRotationKey(namespace.RootNamespace.UUID, "test-source")
	rm.entries.Store(key, entry)
	atomic.AddInt64(&rm.entryCount, 1)
	atomic.AddInt64(&rm.failedCount, 1)

	// The tick loop will pick it up, reset to idle, and queue a prepare job
	// Wait for the rotation to complete
	waitForRotation(t, rm, 5*time.Second)

	// Entry should have been retried and succeeded
	assert.Equal(t, int64(0), rm.GetFailedCount(), "failed should be empty after retry")
	assert.Equal(t, 1, driver.GetPrepareCount(), "prepare should be called once during retry")
	assert.Equal(t, StateIdle, entry.GetState(), "should be back to idle")
}

func TestRotation_CleanupRetryAndPersist(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		cleanupError:     fmt.Errorf("cleanup failed"),
	}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	err := rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond)
	require.NoError(t, err)

	// Wait for rotation to complete (prepare + commit succeed, cleanup fails)
	waitForRotation(t, rm, 5*time.Second)

	assert.Equal(t, 1, driver.GetPrepareCount())
	assert.Equal(t, 1, driver.GetCommitCount())
	assert.Equal(t, 3, driver.GetCleanupCount(), "cleanup should be retried 3 times")

	// Verify cleanup was persisted to storage, keyed by the credential it names
	path := cleanupStoragePath(namespace.RootNamespace.UUID, "test-source", cleanupKindCleanup,
		map[string]string{"secret_id_accessor": "old-accessor"})
	raw, err := rm.storage.Get(context.Background(), path)
	require.NoError(t, err)
	require.NotNil(t, raw, "cleanup should be persisted to storage")

	var pending PendingCleanup
	err = json.Unmarshal(raw.Value, &pending)
	require.NoError(t, err)
	assert.Equal(t, 3, pending.Attempts)
	assert.Equal(t, "test-source", pending.SourceName)
}

func TestRotation_PersistAndRestore(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, ctx, cleanup := createTestRotationManager(t, driver)

	// Register 3 sources
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("source-%d", i)
		source := &credential.CredSource{
			Name:   name,
			Type:   "mock",
			Config: credential.NewConfig(map[string]string{"key": "value"}),
		}
		err := rm.core.credConfigStore.CreateSource(ctx, source)
		require.NoError(t, err)
		err = rm.RegisterSource(ctx, name, "mock", 1*time.Hour) // long period so no rotation fires
		require.NoError(t, err)
	}

	assert.Equal(t, int64(3), rm.GetPendingCount())

	// Keep reference to storage before stopping
	storage := rm.storage

	// Stop manager
	cleanup()

	// Create new manager with same storage
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm2 := NewRotationManager(nil, log.WithSubsystem("rotation"), storage)
	rm2.Start()
	defer rm2.Stop()

	// Restore from storage
	err := rm2.Restore(context.Background())
	require.NoError(t, err)

	assert.Equal(t, int64(3), rm2.GetPendingCount(), "all 3 entries should be restored")
}

func TestRotation_UnregisterDuringStagedActivation(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		activateAfter:    2 * time.Second, // long enough to unregister during wait
	}
	rm, ctx, cleanup := createTestRotationManager(t, driver)
	defer cleanup()

	err := rm.RegisterSource(ctx, "test-source", "mock", 500*time.Millisecond)
	require.NoError(t, err)

	// Wait for PREPARE to complete
	waitForRotation(t, rm, 5*time.Second)

	// Verify entry is staged
	entry := rm.GetEntry(namespace.RootNamespace.UUID, "test-source")
	require.NotNil(t, entry)
	assert.Equal(t, StateStaged, entry.GetState())

	// Unregister while activation is pending
	err = rm.UnregisterSource(ctx, "test-source")
	require.NoError(t, err)

	// Entry should be removed
	assert.Equal(t, int64(0), rm.GetPendingCount(), "pending should be empty")
	entry = rm.GetEntry(namespace.RootNamespace.UUID, "test-source")
	assert.Nil(t, entry, "entry should be removed")
}

func TestRotation_StopWithInflightJobs(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, ctx, cleanup := createTestRotationManager(t, driver)

	// Register several sources with very short periods
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("source-%d", i)
		source := &credential.CredSource{
			Name:   name,
			Type:   "mock",
			Config: credential.NewConfig(map[string]string{"key": "value"}),
		}
		_ = rm.core.credConfigStore.CreateSource(ctx, source)
		_ = rm.RegisterSource(ctx, name, "mock", 10*time.Millisecond)
	}

	// Stop immediately — should not panic
	cleanup()

	// Double stop should also not panic
	rm.Stop()
}

func TestRotation_FailedStateHasNextAction(t *testing.T) {
	// Verify that when an entry moves to failed, NextAction is set for future retry
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	entry := &RotationEntry{
		EntryType:      EntryTypeSource,
		SourceName:     "test",
		Namespace:      "ns",
		RotationPeriod: 1 * time.Hour,
		NextAction:     time.Now().Add(24 * time.Hour), // far in the future
		State:          StateIdle,
		Attempts:       0,
	}

	// Simulate what OnFailure does when max attempts exceeded
	entry.Attempts = MaxRotateAttempts
	entry.State = StateFailed
	before := time.Now()
	entry.NextAction = before.Add(FailedMinAge)

	// NextAction should be ~FailedMinAge from now
	assert.True(t, entry.NextAction.After(before),
		"NextAction should be in the future for failed entry")
	assert.Equal(t, StateFailed, entry.State)
}

// An entry is shared: worker goroutines mutate its state while the tick loop reads
// it and persistEntry marshals every field. UpdateRotationPeriod used to write
// RotationPeriod and NextAction, then marshal the whole struct, holding no lock at
// all. Run under -race: this reports on the unguarded version and is quiet on the
// guarded one.
func TestRotationManager_UpdateRotationPeriodIsRaceFree(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	rm := NewRotationManager(nil, log.WithSubsystem("rotation"), nil)
	rm.Start()
	defer rm.Stop()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	require.NoError(t, rm.RegisterSource(ctx, "racy-source", "vault", 1*time.Hour))

	key := buildRotationKey(namespace.RootNamespace.UUID, "racy-source")
	val, _ := rm.entries.Load(key)
	entry := val.(*RotationEntry)

	var wg sync.WaitGroup

	// Writer: the config path an operator drives by updating a source.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			assert.NoError(t, rm.UpdateRotationPeriod(ctx, "racy-source", time.Duration(i+1)*time.Minute))
		}
	}()

	// Writers: what a rotation job does to the same entry as it completes.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				entry.mu.Lock()
				entry.State = StateStaged
				entry.Attempts++
				entry.applyStaged(&stagedRotation{
					NewConfig:       map[string]string{"access_key_id": "rotated"},
					CleanupConfig:   map[string]string{"access_key_id": "old"},
					ActivationDelay: time.Minute,
					PreparedAt:      time.Now(),
				})
				entry.clearStagedFields()
				entry.State = StateIdle
				entry.mu.Unlock()
			}
		}()
	}

	// Readers: what the tick loop does on every pass.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = entry.GetState()
				_ = entry.GetNextAction()
				_ = entry.GetAttempts()
				_ = entry.GetNewConfig()
			}
		}()
	}

	wg.Wait()
}

// expiringRotatableDriver records the lifetime each prepare was asked for.
type expiringRotatableDriver struct {
	mockRotatableDriver
	minLifetimes chan time.Duration
}

func (d *expiringRotatableDriver) PrepareRotationLasting(ctx context.Context, minLifetime time.Duration) (map[string]string, map[string]string, time.Duration, error) {
	select {
	case d.minLifetimes <- minLifetime:
	default:
	}
	return d.PrepareRotation(ctx)
}

// A driver whose rotated credential expires is told the longest the next rotation
// may be away: the period and its jitter.
func TestRotation_ExpiringCredentialOutlastsThePeriod(t *testing.T) {
	driver := &expiringRotatableDriver{
		mockRotatableDriver: mockRotatableDriver{supportsRotation: true},
		minLifetimes:        make(chan time.Duration, 1),
	}
	rm, ctx, _, cleanup := createTestRotationManagerWithFactory(t, &mockDriverFactory{driver: driver})
	defer cleanup()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 100*time.Millisecond))

	select {
	case got := <-driver.minLifetimes:
		assert.Equal(t, 105*time.Millisecond, got)
	case <-time.After(10 * time.Second):
		t.Fatal("the source was not rotated")
	}
}

// TestRotation_FailedPersistLeavesCachedSourceUntouched asserts that a rotation whose
// persist fails does not change what the config store hands out.
//
// The store returns the pointer it caches, so assigning the rotated config onto the
// source fetched from it published new credentials before they were written. When the
// write then failed, every later mint on this node used material that had never reached
// storage — and a restart silently reverted to the old credential, which cleanup may
// already have destroyed upstream.
func TestRotation_FailedPersistLeavesCachedSourceUntouched(t *testing.T) {
	driver := &mockRotatableDriver{
		supportsRotation: true,
		// The rotated config carries the key the factory rejects, so activation's
		// persist stage fails validation.
		preparedConfig: map[string]string{"key": "rotated", "reject-me": "1"},
	}
	factory := &mockDriverFactory{driver: driver, rejectConfigKey: "reject-me"}
	rm, ctx, core, cleanup := createTestRotationManagerWithFactory(t, factory)
	defer cleanup()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond))

	require.Eventually(t, func() bool {
		return rm.GetFailedCount() >= 1
	}, 30*time.Second, 25*time.Millisecond, "rotation should have failed at persist")

	src, err := core.credConfigStore.GetSource(ctx, "test-source")
	require.NoError(t, err)
	assert.Equal(t, "value", src.Config.Get("key"),
		"a failed persist must leave the cached source carrying its original config")
	assert.NotContains(t, src.Config.Map(), "reject-me",
		"config that was never persisted must not be visible to readers")
	assert.Equal(t, 0, driver.GetCommitCount(),
		"commit must not run once persist has failed")
}

// TestRotation_ActivateIsRaceFreeWithConcurrentReaders drives rotations while readers
// pull the source from the config store and read its config, which is what every mint
// does.
//
// Run under -race: this reports on the version that assigned the rotated config onto the
// shared cached object, and is quiet on the version that publishes a copy. Nothing here
// asserts ordering — the race detector is the assertion.
func TestRotation_ActivateIsRaceFreeWithConcurrentReaders(t *testing.T) {
	driver := &mockRotatableDriver{supportsRotation: true}
	rm, ctx, core, cleanup := createTestRotationManagerWithFactory(t, &mockDriverFactory{driver: driver})
	defer cleanup()

	require.NoError(t, rm.RegisterSource(ctx, "test-source", "mock", 50*time.Millisecond))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				src, err := core.credConfigStore.GetSource(ctx, "test-source")
				if err != nil || src == nil {
					continue
				}
				// Read exactly as a driver does on the mint path.
				_ = credential.GetString(src.Config, "key", "")
				_ = src.Config.Len()
			}
		}()
	}

	// Let two full rotation cycles land while the readers run.
	waitForRotation(t, rm, 10*time.Second)
	waitForRotation(t, rm, 10*time.Second)

	close(stop)
	wg.Wait()
}
