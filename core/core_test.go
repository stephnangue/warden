package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core/seal"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/physical/pebbledb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// newConfiguredCore builds a core from raw, the server config.
func newConfiguredCore(t *testing.T, raw *config.Config) *Core {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	phys, err := inmem.NewInmem(nil, nil)
	require.NoError(t, err)
	c, err := NewCore(&CoreConfig{
		RawConfig:    raw,
		Physical:     phys,
		Logger:       log,
		AuditDevices: map[string]audit.Factory{"file": &mockAuditFactory{}},
	})
	require.NoError(t, err)
	t.Cleanup(c.closeStores)
	return c
}

// The token cache budget of the server config reaches the token store, and the
// credential cache budget is read for setupCredentialManager, which hands it
// to the manager (credential.WithCacheMaxBytes, tested in its package); unset,
// the built-in defaults hold.
func TestNewCore_CacheBudgetsFromConfig(t *testing.T) {
	c := newConfiguredCore(t, &config.Config{TokenCacheMegabytes: 2, CredentialCacheMegabytes: 3})
	assert.Equal(t, int64(2<<20), c.tokenStore.byID.MaxCost())
	assert.Equal(t, int64(3<<20), c.credentialCacheMaxBytes())

	c = newConfiguredCore(t, &config.Config{})
	assert.Equal(t, DefaultTokenStoreConfig().CacheMaxCost, c.tokenStore.byID.MaxCost(), "the default")
	assert.Zero(t, c.credentialCacheMaxBytes(), "0 keeps the credential manager's default")
}

// autoSealCore builds a core on phys (ha nil for none) sealed by a test
// auto-unseal seal, the same key for every core of a test, whose config holds
// an empty bootstrap block: it initializes itself. setErr makes the seal fail,
// nil to recover. log nil keeps the default logger.
func autoSealCore(t *testing.T, phys physical.Backend, ha physical.HABackend, addr string, log *logger.GatedLogger) (*Core, func(error)) {
	t.Helper()
	access, wrapper := NewTestSeal(&TestSealOpts{Secret: []byte("bootstrap-test-seal")})
	as, err := NewAutoSeal(access)
	require.NoError(t, err)
	c := createHACoreWith(t, phys, ha, addr, func(conf *CoreConfig) {
		conf.Seal = as
		conf.Bootstrap = &config.BootstrapBlock{}
		if log != nil {
			conf.Logger = log
		}
	})
	t.Cleanup(func() { _ = c.Shutdown() })
	return c, wrapper.SetError
}

// Initialized with SkipRootToken, a core has no root token, in its result or
// its token store. The first boot's pass initializes uninitialized storage so
// and unseals the node; sealed again, the next pass unseals the storage it
// initialized and leaves it as it is.
func TestAutoInit_FirstBoot(t *testing.T) {
	ctx := context.Background()
	phys, _ := newInmemHABackends(t)
	c, _ := autoSealCore(t, phys, nil, "http://node1:8400", nil)
	result, err := c.Initialize(ctx, &InitParams{BarrierConfig: &SealConfig{SecretShares: 1, SecretThreshold: 1},
		RecoveryConfig: &SealConfig{}, SkipRootToken: true})
	require.NoError(t, err)
	assert.Empty(t, result.RootToken)
	assert.False(t, c.tokenStore.rootTokenManager.Has())

	phys, _ = newInmemHABackends(t)
	c, _ = autoSealCore(t, phys, nil, "http://node1:8400", nil)
	require.NoError(t, c.NewAutoInit().Pass(ctx))
	assert.False(t, c.Sealed())
	assert.False(t, c.tokenStore.rootTokenManager.Has(), "no root token")
	require.NoError(t, c.barrier.Put(ctx, &sdklogical.StorageEntry{Key: "test/marker", Value: []byte("kept")}))

	require.NoError(t, c.Seal())
	require.NoError(t, c.NewAutoInit().Pass(ctx))
	assert.False(t, c.Sealed())
	e, err := c.barrier.Get(ctx, "test/marker")
	require.NoError(t, err)
	require.NotNil(t, e, "the storage it initialized, left as it is")
	assert.Equal(t, "kept", string(e.Value))
}

// A core on a pebbledb directory finds what the one before it left there: it
// unseals with the same key, and has its mounts, its namespaces and its data.
func TestCore_RestartOnPebbleDB(t *testing.T) {
	ctx := rootCtx()
	dir := t.TempDir()
	accessors := func(c *Core) (all []string) {
		for _, entry := range c.mounts.Entries {
			all = append(all, entry.Accessor)
		}
		return all
	}
	start := func() (*Core, func()) {
		phys, err := pebbledb.NewBackend(map[string]string{"path": dir}, nil)
		require.NoError(t, err)
		c := createHACoreWith(t, phys, nil, "http://node1:8400", func(conf *CoreConfig) { conf.StorageType = "pebbledb" })
		return c, func() {
			require.NoError(t, c.Shutdown())
			require.NoError(t, phys.(io.Closer).Close())
		}
	}

	c, stop := start()
	_, sealKey := initAndUnsealCore(t, c)
	ns, err := c.namespaceStore.ModifyNamespaceByPath(ctx, "team", nil)
	require.NoError(t, err)
	mounts := accessors(c)
	require.NotEmpty(t, mounts)
	require.NoError(t, NamespaceView(c.barrier, ns).Put(ctx, &sdklogical.StorageEntry{Key: "test/marker", Value: []byte("kept")}))
	stop()

	c, stop = start()
	defer stop()
	require.True(t, c.Sealed())
	unsealCore(t, c, sealKey)
	assert.ElementsMatch(t, mounts, accessors(c))
	found, err := c.namespaceStore.GetNamespaceByPath(ctx, "team")
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.Equal(t, ns.UUID, found.UUID)
	entry, err := NamespaceView(c.barrier, found).Get(ctx, "test/marker")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, "kept", string(entry.Value))
}

// A seal that can't encrypt fails the init before anything is written: the
// storage holds no keyring, and a later pass, the seal back, initializes.
func TestAutoInit_SealFailsBeforeAnyWrite(t *testing.T) {
	ctx := context.Background()
	phys, _ := newInmemHABackends(t)
	c, setErr := autoSealCore(t, phys, nil, "http://node1:8400", nil)
	setErr(errors.New("kms unreachable"))
	a := c.NewAutoInit()
	assert.ErrorContains(t, a.Pass(ctx), "the seal can't encrypt, so nothing was written")
	init, err := c.barrier.Initialized(ctx)
	require.NoError(t, err)
	assert.False(t, init, "no keyring")

	setErr(nil)
	require.NoError(t, a.Pass(ctx))
	assert.False(t, c.Sealed())
}

// Storage a first boot left between the keyring and the stored key never
// unseals, and is reported once, as an error, once it has lasted: a keyring
// alone, and a keyring with its seal config and no stored key. Shorter, it
// is another node's init passing through, and nothing is reported.
func TestAutoInit_HalfInitialized(t *testing.T) {
	ctx := context.Background()
	logs := &lockedBuffer{}
	log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.ErrorLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	phys, _ := newInmemHABackends(t)
	c, _ := autoSealCore(t, phys, nil, "http://node1:8400", log)
	key, err := c.barrier.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, c.barrier.Initialize(ctx, key, nil, rand.Reader))

	a := c.NewAutoInit()
	a.halfAfter = 0
	for range 3 {
		require.Error(t, a.Pass(ctx))
	}
	assert.True(t, c.Sealed())
	assert.Equal(t, 1, strings.Count(logs.String(), "storage is half-initialized: an earlier first boot stopped or failed between "+
		"writing the keyring and the unseal key. Nothing else was written. Wipe the storage and start again."), "once")

	require.NoError(t, c.seal.SetBarrierConfig(ctx, &SealConfig{SecretShares: 1, SecretThreshold: 1, StoredShares: 1}))
	a = c.NewAutoInit()
	assert.ErrorContains(t, a.Pass(ctx), "holds no stored unseal key yet")
	assert.Equal(t, 1, strings.Count(logs.String(), "storage is half-initialized"), "not yet a minute: not reported")
	a.halfAfter = 0
	require.Error(t, a.Pass(ctx))
	assert.Equal(t, 2, strings.Count(logs.String(), "storage is half-initialized"))
	assert.True(t, c.Sealed())
}

// Three nodes started together on one storage each run their first boot:
// exactly one initializes, whatever error the others get, and all end up
// unsealed, with no root token anywhere.
func TestAutoInit_ThreeNodesTogether(t *testing.T) {
	ctx := context.Background()
	logs := &lockedBuffer{}
	log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.InfoLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	phys, ha := newInmemHABackends(t)
	cores := make([]*Core, 3)
	for i := range cores {
		cores[i], _ = autoSealCore(t, phys, ha, fmt.Sprintf("http://node%d:8400", i+1), log)
	}
	var wg sync.WaitGroup
	for _, c := range cores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := c.NewAutoInit()
			for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
				if a.Pass(ctx) == nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	for i, c := range cores {
		assert.False(t, c.Sealed(), "node %d", i+1)
		assert.False(t, c.tokenStore.rootTokenManager.Has(), "node %d", i+1)
	}
	require.NotNil(t, waitForActiveNode(t, cores, 5*time.Second))
	assert.Equal(t, 1, strings.Count(logs.String(), "initialized from the bootstrap block"), "one node initialized")
}

// setInitLockWait shortens how long a node waits for the HA init lock, for
// the length of the test.
func setInitLockWait(t *testing.T, d time.Duration) {
	t.Helper()
	prev := initLockWait
	initLockWait = d
	t.Cleanup(func() { initLockWait = prev })
}

// holdInitLock takes the HA init lock on ha as another node's init would, and
// returns the function that lets it go.
func holdInitLock(t *testing.T, ha physical.HABackend) func() {
	t.Helper()
	lock, err := ha.LockWith(CoreInitLockPath, "an init in progress")
	require.NoError(t, err)
	held, err := lock.Lock(nil)
	require.NoError(t, err)
	require.NotNil(t, held)
	return func() { require.NoError(t, lock.Unlock()) }
}

// A node whose storage another node is initializing waits for that init to
// end before it unseals: the storage looks initialized from the moment the
// stored key is written, while the init still writes the first mount tables,
// and a node unsealed then could become active beside it. It stays sealed
// while the init lock is held, and unseals once it is free.
func TestAutoInit_WaitsForAnInitInProgress(t *testing.T) {
	ctx := context.Background()
	phys, ha := newInmemHABackends(t)
	// Both built before either unseals: a logger built while another core
	// becomes active trips the race detector (zerolog's global stack
	// marshaler, set by every logger).
	first, _ := autoSealCore(t, phys, ha, "http://node1:8400", nil)
	second, _ := autoSealCore(t, phys, ha, "http://node2:8400", nil)
	require.NoError(t, first.NewAutoInit().Pass(ctx))

	release := holdInitLock(t, ha)
	assert.ErrorContains(t, second.NewAutoInit().Pass(ctx), "another node is initializing the storage")
	assert.True(t, second.Sealed())

	release()
	start := time.Now()
	require.NoError(t, second.NewAutoInit().Pass(ctx))
	assert.False(t, second.Sealed())
	assert.Less(t, time.Since(start), initLockWait, "the lock is read, not taken: a free one costs no wait")
}

// An init that can't take the HA init lock in time gives up with
// ErrParallelInit and writes nothing: a lock whose wait was stopped is not a
// lock taken.
func TestInitialize_InitLockNotTaken(t *testing.T) {
	ctx := context.Background()
	phys, ha := newInmemHABackends(t)
	c, _ := autoSealCore(t, phys, ha, "http://node1:8400", nil)
	setInitLockWait(t, 100*time.Millisecond)
	release := holdInitLock(t, ha)
	defer release()

	_, err := c.Initialize(ctx, &InitParams{BarrierConfig: &SealConfig{SecretShares: 1, SecretThreshold: 1, StoredShares: 1},
		RecoveryConfig: &SealConfig{}, SkipRootToken: true})
	assert.ErrorIs(t, err, ErrParallelInit)
	init, err := c.Initialized(ctx)
	require.NoError(t, err)
	assert.False(t, init, "nothing written")
}

// Two inits queued on the HA init lock: the first initializes, the second
// finds the storage initialized once it has the lock, and lets it go, so the
// next node to read it (every node's unseal, refuseWhileInitializing) finds
// it free.
func TestInitialize_InitLockReleasedWhenAlreadyInitialized(t *testing.T) {
	ctx := context.Background()
	phys, ha := newInmemHABackends(t)
	cores := make([]*Core, 2)
	for i := range cores {
		cores[i], _ = autoSealCore(t, phys, ha, fmt.Sprintf("http://node%d:8400", i+1), nil)
	}
	release := holdInitLock(t, ha)
	errs := make([]error, len(cores))
	var wg sync.WaitGroup
	for i, c := range cores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = c.Initialize(ctx, &InitParams{BarrierConfig: &SealConfig{SecretShares: 1, SecretThreshold: 1, StoredShares: 1},
				RecoveryConfig: &SealConfig{}, SkipRootToken: true})
		}()
	}
	// Both have checked the storage, uninitialized while the lock is held,
	// and wait for the lock.
	time.Sleep(200 * time.Millisecond)
	release()
	wg.Wait()
	succeeded, already := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrAlreadyInit):
			already++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	assert.Equal(t, 1, succeeded)
	assert.Equal(t, 1, already)

	assert.NoError(t, cores[0].refuseWhileInitializing(), "the init lock is free")
}

// rotatingSealCore builds a core on storage of its own, sealed by a seal
// whose first key has the ID "k1" and whose config holds an empty bootstrap
// block, as autoSealCore does. log nil keeps the default logger.
func rotatingSealCore(t *testing.T, log *logger.GatedLogger) (*Core, *RotatingTestWrapper) {
	t.Helper()
	w := NewRotatingTestWrapper("k1")
	as, err := NewAutoSeal(seal.NewAccess(w))
	require.NoError(t, err)
	phys, _ := newInmemHABackends(t)
	c := createHACoreWith(t, phys, nil, "http://node1:8400", func(conf *CoreConfig) {
		conf.Seal = as
		conf.Bootstrap = &config.BootstrapBlock{}
		if log != nil {
			conf.Logger = log
		}
	})
	t.Cleanup(func() { _ = c.Shutdown() })
	return c, w
}

// storedKeyID returns the ID of the seal key the entry at path is encrypted
// under.
func storedKeyID(t *testing.T, c *Core, path string) string {
	t.Helper()
	pe, err := c.physical.Get(context.Background(), path)
	require.NoError(t, err)
	require.NotNil(t, pe, path)
	blob := &wrapping.BlobInfo{}
	require.NoError(t, proto.Unmarshal(pe.Value, blob))
	require.NotNil(t, blob.KeyInfo, path)
	return blob.KeyInfo.KeyId
}

// A cluster that initialized itself has no recovery key. When the seal's key
// rotates, the next activation re-encrypts its stored keys under the new key,
// with no warning, so the node still unseals once the old key is destroyed.
func TestAutoInit_StoredKeysFollowTheSealKey(t *testing.T) {
	ctx := context.Background()
	logs := &lockedBuffer{}
	log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	c, w := rotatingSealCore(t, log)
	require.NoError(t, c.NewAutoInit().Pass(ctx))
	require.False(t, c.Sealed())
	assert.Equal(t, "k1", storedKeyID(t, c, StoredBarrierKeysPath))

	w.Rotate("k2")
	require.NoError(t, c.Seal())
	require.NoError(t, c.NewAutoInit().Pass(ctx), "unsealed under k1, which still decrypts")
	assert.Equal(t, "k2", storedKeyID(t, c, StoredBarrierKeysPath), "re-encrypted at activation")
	assert.NotContains(t, logs.String(), "upgrade seal keys failed")

	w.Drop("k1")
	require.NoError(t, c.Seal())
	require.NoError(t, c.NewAutoInit().Pass(ctx))
	assert.False(t, c.Sealed(), "unsealed with k1 destroyed")
}

// initWithRecoveryKey initializes c by hand with one recovery share, as
// sys/init does, and unseals it.
func initWithRecoveryKey(t *testing.T, c *Core) {
	t.Helper()
	ctx := context.Background()
	_, err := c.Initialize(ctx, &InitParams{BarrierConfig: &SealConfig{SecretShares: 1, SecretThreshold: 1, StoredShares: 1},
		RecoveryConfig: &SealConfig{SecretShares: 1, SecretThreshold: 1}, SkipRootToken: true})
	require.NoError(t, err)
	require.NoError(t, c.UnsealWithStoredKeys(ctx))
}

// A cluster initialized by hand with a recovery key re-encrypts both its
// stored keys and its recovery key when the seal's key rotates, with no
// warning.
func TestUpgradeKeys_RecoveryKeyFollowsTheSealKey(t *testing.T) {
	ctx := context.Background()
	logs := &lockedBuffer{}
	log, _ := logger.NewGatedLogger(&logger.Config{Level: logger.WarnLevel, Outputs: []io.Writer{logs}},
		logger.GatedWriterConfig{InitialState: logger.GateOpen})
	c, w := rotatingSealCore(t, log)
	initWithRecoveryKey(t, c)
	assert.Equal(t, "k1", storedKeyID(t, c, recoveryKeyPath))

	w.Rotate("k2")
	require.NoError(t, c.Seal())
	require.NoError(t, c.UnsealWithStoredKeys(ctx))
	assert.Equal(t, "k2", storedKeyID(t, c, StoredBarrierKeysPath))
	assert.Equal(t, "k2", storedKeyID(t, c, recoveryKeyPath))
	assert.NotContains(t, logs.String(), "upgrade seal keys failed")
}

// A recovery key that can't be upgraded is reported, and the stored keys are
// re-encrypted anyway: they are what unseals the node.
func TestUpgradeKeys_RecoveryKeyFailureKeepsStoredKeysMoving(t *testing.T) {
	ctx := context.Background()
	c, w := rotatingSealCore(t, nil)
	initWithRecoveryKey(t, c)
	require.NoError(t, c.physical.Put(ctx, &physical.Entry{Key: recoveryKeyPath, Value: []byte{0xff}}))

	w.Rotate("k2")
	as, ok := c.seal.(*autoSeal)
	require.True(t, ok)
	assert.ErrorContains(t, as.UpgradeKeys(ctx), "recovery key")
	assert.Equal(t, "k2", storedKeyID(t, c, StoredBarrierKeysPath))
}

// The OIDC issuer's first publish signs a JWT when its publisher
// authenticates (here a GCS service-account grant), so an unseal publishes
// only once its audit devices are loaded, and one whose devices fail to load
// publishes nothing.
func TestUnseal_IssuerPublishesAfterAuditDevices(t *testing.T) {
	var loaded, failLoad atomic.Bool
	factory := &mockAuditFactory{createFunc: func(_ context.Context, mountPath, _, _ string, _ map[string]any) (audit.Device, error) {
		if failLoad.Load() {
			return nil, errors.New("audit device unavailable")
		}
		loaded.Store(true)
		return newMockAuditDevice(mountPath), nil
	}}
	var grants, grantsBeforeAudit atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		grants.Add(1)
		if !loaded.Load() {
			grantsBeforeAudit.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
	}))
	defer tokenSrv.Close()
	stg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer stg.Close()

	phys, _ := newInmemHABackends(t)
	c := createHACoreWith(t, phys, nil, "http://node1:8400", func(conf *CoreConfig) {
		conf.AuditDevices = map[string]audit.Factory{"file": factory}
		conf.DeclarativeAuditDevices = []*MountEntry{{Type: "file", Path: "trail", Declarative: true}}
	})
	t.Cleanup(func() { _ = c.Shutdown() })
	_, sealKey := initAndUnsealCore(t, c)

	ctx := context.Background()
	require.NoError(t, saveIssuerConfig(ctx, NewBarrierView(c.barrier, oidcIssuerStorePrefix), &issuerConfig{
		Enabled:   true,
		IssuerURL: "https://iss.example",
		Publisher: publisherConfig{Type: "gcs", Bucket: "b", Endpoint: stg.URL,
			CredentialsJSON: genTestSAKeyJSON(t, tokenSrv.URL, "proj", "sa@proj", "K1")},
	}))
	unseal := func() error {
		shamir, err := c.seal.GetShamirWrapper()
		require.NoError(t, err)
		require.NoError(t, shamir.SetAesGcmKeyBytes(sealKey))
		keys, err := c.seal.GetStoredKeys(ctx)
		require.NoError(t, err)
		c.stateLock.Lock()
		defer c.stateLock.Unlock()
		return c.unsealInternal(ctx, keys[0])
	}

	require.NoError(t, c.Seal())
	loaded.Store(false)
	failLoad.Store(true)
	require.Error(t, unseal(), "the audit device fails to load")
	assert.Zero(t, grants.Load(), "an unseal whose audit devices did not load signs nothing")

	failLoad.Store(false)
	require.NoError(t, unseal())
	assert.NotZero(t, grants.Load(), "the unseal publishes")
	assert.Zero(t, grantsBeforeAudit.Load(), "nothing is signed before the audit devices load")
}
