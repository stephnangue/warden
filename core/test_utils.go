package core

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/hashicorp/go-uuid"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/drivers"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/internal/locking"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	phy "github.com/stephnangue/warden/physical"
)

// mockAuditDevice implements audit.Device for testing
type mockAuditDevice struct {
	name              string
	deviceType        string
	deviceClass       string
	description       string
	accessor          string
	enabled           bool
	logRequestErr     error
	logResponseErr    error
	logAssertionErr   error
	logRequestCalls   int
	logResponseCalls  int
	logAssertionCalls int
	closeCalls        int
	lastEntry         *audit.LogEntry
	mu                sync.Mutex
}

func newMockAuditDevice(name string) *mockAuditDevice {
	return &mockAuditDevice{
		name:        name,
		deviceType:  "mock",
		deviceClass: "audit",
		enabled:     true,
	}
}

func (d *mockAuditDevice) LogRequest(ctx context.Context, entry *audit.LogEntry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logRequestCalls++
	d.lastEntry = entry
	return d.logRequestErr
}

func (d *mockAuditDevice) LogResponse(ctx context.Context, entry *audit.LogEntry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logResponseCalls++
	d.lastEntry = entry
	return d.logResponseErr
}

func (d *mockAuditDevice) LogAssertion(ctx context.Context, entry *audit.LogEntry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logAssertionCalls++
	d.lastEntry = entry
	return d.logAssertionErr
}

func (d *mockAuditDevice) LogTestRequest(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logRequestCalls++
	return d.logRequestErr
}

func (d *mockAuditDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeCalls++
	return nil
}

func (d *mockAuditDevice) Name() string {
	return d.name
}

func (d *mockAuditDevice) Enabled() bool {
	return d.enabled
}

func (d *mockAuditDevice) SetEnabled(enabled bool) {
	d.enabled = enabled
}

// logical.Backend interface methods
func (d *mockAuditDevice) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	return nil, nil
}

func (d *mockAuditDevice) GetType() string {
	return d.deviceType
}

func (d *mockAuditDevice) GetClass() string {
	return d.deviceClass
}

func (d *mockAuditDevice) GetDescription() string {
	return d.description
}

func (d *mockAuditDevice) GetAccessor() string {
	return d.accessor
}

func (d *mockAuditDevice) Cleanup(ctx context.Context) {
}

func (m *mockAuditDevice) Setup(ctx context.Context, conf *logical.BackendConfig) error {
	return nil
}

func (m *mockAuditDevice) Initialize(ctx context.Context) error {
	return nil
}

func (m *mockAuditDevice) Config() map[string]any {
	return map[string]any{}
}

func (m *mockAuditDevice) Type() string {
	return m.deviceType
}

func (m *mockAuditDevice) Class() logical.BackendClass {
	return logical.ClassUnknown
}

func (m *mockAuditDevice) HandleExistenceCheck(ctx context.Context, req *logical.Request) (bool, bool, error) {
	return false, false, nil
}

func (m *mockAuditDevice) SpecialPaths() *logical.Paths {
	return nil
}

func (m *mockAuditDevice) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	return "", ""
}

// mockAuditFactory implements audit.Factory for testing
type mockAuditFactory struct {
	createFunc func(ctx context.Context, mountPath, description, accessor string, config map[string]any) (audit.Device, error)
	device     audit.Device
	createErr  error
	initErr    error
}

func (f *mockAuditFactory) Type() string {
	return "mock"
}

func (f *mockAuditFactory) Class() string {
	return "audit"
}

func (f *mockAuditFactory) Create(ctx context.Context, mountPath, description, accessor string, config map[string]any) (audit.Device, error) {
	if f.createFunc != nil {
		return f.createFunc(ctx, mountPath, description, accessor, config)
	}
	if f.createErr != nil {
		return nil, f.createErr
	}
	if f.device != nil {
		return f.device, nil
	}
	return newMockAuditDevice(mountPath), nil
}

func (f *mockAuditFactory) Initialize(logger *logger.GatedLogger) error {
	return f.initErr
}

// mockAuditManagerFull implements audit.AuditManager for testing with full functionality
type mockAuditManagerFull struct {
	devices            map[string]audit.Device
	logRequestErr      error
	logResponseErr     error
	logAssertionErr    error
	logRequestResult   bool
	logResponseResult  bool
	logAssertionResult bool
	mu                 sync.RWMutex
}

func newMockAuditManagerFull() *mockAuditManagerFull {
	return &mockAuditManagerFull{
		devices:            make(map[string]audit.Device),
		logRequestResult:   true,
		logResponseResult:  true,
		logAssertionResult: true,
	}
}

func (m *mockAuditManagerFull) Reset(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.devices = nil

	return nil
}

func (m *mockAuditManagerFull) Resume() {}

func (m *mockAuditManagerFull) RegisterDevice(name string, device audit.Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.devices[name]; exists {
		return fmt.Errorf("device %q already registered", name)
	}
	m.devices[name] = device
	return nil
}

func (m *mockAuditManagerFull) UnregisterDevice(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.devices[name]; !exists {
		return fmt.Errorf("device %q not found", name)
	}
	delete(m.devices, name)
	return nil
}

func (m *mockAuditManagerFull) GetDevice(name string) (audit.Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	device, exists := m.devices[name]
	if !exists {
		return nil, fmt.Errorf("device %q not found", name)
	}
	return device, nil
}

func (m *mockAuditManagerFull) ListDevices() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.devices))
	for name := range m.devices {
		names = append(names, name)
	}
	return names
}

func (m *mockAuditManagerFull) LogRequest(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return m.logRequestResult, m.logRequestErr
}

func (m *mockAuditManagerFull) LogResponse(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return m.logResponseResult, m.logResponseErr
}

func (m *mockAuditManagerFull) LogAssertion(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return m.logAssertionResult, m.logAssertionErr
}

func (m *mockAuditManagerFull) Close() error {
	return nil
}

// mockAuditManager is a simple mock that implements the minimum audit.Manager interface
type mockAuditManager struct{}

func (m *mockAuditManager) RegisterDevice(name string, device audit.Device) error {
	return nil
}

func (m *mockAuditManager) UnregisterDevice(name string) error {
	return nil
}

func (m *mockAuditManager) GetDevice(name string) (audit.Device, error) {
	return nil, nil
}

func (m *mockAuditManager) ListDevices() []string {
	return nil
}

func (m *mockAuditManager) LogRequest(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return true, nil
}

func (m *mockAuditManager) LogResponse(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return true, nil
}

func (m *mockAuditManager) LogAssertion(ctx context.Context, entry *audit.LogEntry) (bool, error) {
	return true, nil
}

func (m *mockAuditManager) Close() error {
	return nil
}

func (m *mockAuditManager) Reset(ctx context.Context) error {
	return nil
}

func (m *mockAuditManager) Resume() {}

// mockTokenStore implements token store methods for testing
type mockTokenStore struct{}

func (m *mockTokenStore) GenerateToken(ctx context.Context, tokenType string, authData *logical.AuthData) (*logical.TokenEntry, error) {
	return nil, nil
}

func (m *mockTokenStore) ResolveToken(ctx context.Context, tokenValue string) (string, error) {
	return "", nil
}

func (m *mockTokenStore) GetToken(tokenValue string) *logical.TokenEntry {
	return nil
}

func (m *mockTokenStore) GetMetrics() map[string]int64 {
	return nil
}

func (m *mockTokenStore) Close() {}

func (m *mockTokenStore) GenerateRootToken() (string, error) {
	return "", nil
}

func (m *mockTokenStore) RevokeRootToken() (int, error) {
	return 0, nil
}

// mockAuthMethod implements logical.Backend for testing (used as auth method)
type mockAuthMethod struct {
	config map[string]any
	mu     sync.RWMutex
	router *chi.Mux
}

func (m *mockAuthMethod) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	return nil, nil
}

func (p *mockAuthMethod) setupRouter() {
	r := chi.NewRouter()

	r.Route("/", func(traffic chi.Router) {
		traffic.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		traffic.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})

	p.router = r
}

func (m *mockAuthMethod) GetType() string {
	return "mock"
}

func (m *mockAuthMethod) GetClass() string {
	return "auth"
}

func (m *mockAuthMethod) GetDescription() string {
	return "Mock auth method"
}

func (m *mockAuthMethod) GetAccessor() string {
	return "mock_accessor"
}

func (m *mockAuthMethod) Cleanup(ctx context.Context) {}

func (m *mockAuthMethod) Setup(ctx context.Context, conf *logical.BackendConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = make(map[string]any)
	if conf != nil && conf.Config != nil {
		maps.Copy(m.config, conf.Config)
	}
	return nil
}

func (m *mockAuthMethod) Initialize(ctx context.Context) error {
	return nil
}

func (m *mockAuthMethod) Config() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	config := make(map[string]any)
	maps.Copy(config, m.config)
	return config
}

func (m *mockAuthMethod) Type() string {
	return "mock"
}

func (m *mockAuthMethod) Class() logical.BackendClass {
	return logical.ClassAuth
}

func (m *mockAuthMethod) HandleExistenceCheck(ctx context.Context, req *logical.Request) (bool, bool, error) {
	return false, false, nil
}

func (m *mockAuthMethod) SpecialPaths() *logical.Paths {
	return nil
}

func (m *mockAuthMethod) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	return "", ""
}

func newMockAuthMethod() *mockAuthMethod {
	return &mockAuthMethod{}
}

// MockProviderFactory is a logical.Factory for creating mock providers in tests
func MockProviderFactory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	backend := newMockProvider()
	if err := backend.Setup(ctx, conf); err != nil {
		return nil, err
	}
	backend.setupRouter()
	return backend, nil
}

// mockProvider implements logical.Backend for testing (used as provider)
type mockProvider struct {
	config map[string]any
	mu     sync.RWMutex
	router *chi.Mux
}

func (m *mockProvider) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	return nil, nil
}

func (p *mockProvider) setupRouter() {
	r := chi.NewRouter()

	r.Route("/", func(traffic chi.Router) {
		traffic.HandleFunc("/gateway*", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		traffic.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})

	p.router = r
}

func (m *mockProvider) GetType() string {
	return "mock"
}

func (m *mockProvider) GetClass() string {
	return "provider"
}

func (m *mockProvider) GetDescription() string {
	return "Mock provider"
}

func (m *mockProvider) GetAccessor() string {
	return "mock_accessor"
}

func (m *mockProvider) Cleanup(ctx context.Context) {}

func (m *mockProvider) Setup(ctx context.Context, conf *logical.BackendConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = make(map[string]any)
	if conf != nil && conf.Config != nil {
		maps.Copy(m.config, conf.Config)
	}
	return nil
}

func (m *mockProvider) Initialize(ctx context.Context) error {
	return nil
}

func (m *mockProvider) Config() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	config := make(map[string]any)
	maps.Copy(config, m.config)
	return config
}

func (m *mockProvider) Type() string {
	return "mock"
}

func (m *mockProvider) Class() logical.BackendClass {
	return logical.ClassProvider
}

func (m *mockProvider) HandleExistenceCheck(ctx context.Context, req *logical.Request) (bool, bool, error) {
	return false, false, nil
}

func (m *mockProvider) SpecialPaths() *logical.Paths {
	return nil
}

func (m *mockProvider) ExtractTokens(r *http.Request, userLeg bool) (agent, user string) {
	return "", ""
}

func newMockProvider() *mockProvider {
	return &mockProvider{}
}

// testCacheNumCounters is the number of keys a test core's caches track.
const testCacheNumCounters = 10_000

// Helper function to create a test core with all dependencies
func createTestCore(t testing.TB) *Core {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	router := NewRouter(log)

	// Create in-memory physical backend
	physicalBackend, _ := inmem.NewInmem(nil, nil)

	// Create physical cache wrapping the backend
	cacheLogger := log.WithSystem("storage.cache")
	physicalCache := phy.NewCache(physicalBackend, 0, cacheLogger, nil)

	// Create and initialize barrier
	barrier, _ := NewAESGCMBarrier(physicalCache)
	key, _ := barrier.GenerateKey(rand.Reader)
	barrier.Initialize(context.Background(), key, nil, rand.Reader)
	barrier.Unseal(context.Background(), key)

	core := &Core{
		logger:        log,
		router:        router,
		mounts:        NewMountTable(),
		mountsLock:    locking.DeadlockRWMutex{},
		auth:          NewMountTable(),
		authLock:      locking.DeadlockRWMutex{},
		authMethods:   make(map[string]logical.Factory),
		providers:     make(map[string]logical.Factory),
		auditManager:  &mockAuditManager{},
		physical:      physicalCache,
		physicalCache: physicalCache.(physical.ToggleablePurgemonster),
		barrier:       barrier,
		activeContext: context.Background(),
		sealed:        new(uint32), // Initialize sealed flag (0 = unsealed)
		standby:       atomic.Bool{},
		stateLock:     &locking.SyncRWMutex{},
		rawConfig:     new(atomic.Value),
	}
	core.transparentAuthFlight = newTransparentAuthFlight(core)

	// Initialize namespace store
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	core.namespaceStore, _ = NewNamespaceStore(ctx, core, log)

	// Initialize token store. The caches keep their production cost limits but
	// track far fewer keys: their frequency counters are allocated up front
	// (some 100 MB at the defaults), and they decide only which entry to evict
	// from a full cache, which no test fills.
	tokenConfig := DefaultTokenStoreConfig()
	tokenConfig.CacheNumCounters = testCacheNumCounters
	core.tokenStore, _ = NewTokenStore(core, tokenConfig)

	// Initialize credential config store
	credStorage := NewBarrierView(barrier, credentialConfigStorePath)
	credConfig := DefaultCredConfigStoreConfig()
	credConfig.CacheNumCounters = testCacheNumCounters
	credConfig.SkipSpecVerification = true // Skip verification in tests (no real Vault/AWS/etc servers)
	core.credConfigStore, _ = NewCredentialConfigStore(core, credConfig)
	core.credConfigStore.storage = credStorage

	// Initialize global credential type and driver registries
	core.credentialTypeRegistry = credential.NewTypeRegistry()
	core.assertionGate = credential.NewAssertionGate(core, log)
	core.credentialDriverRegistry = credential.NewDriverRegistry(log.WithSystem("credential.driver"))
	core.credentialDriverRegistry.SetAssertionGate(core.assertionGate)

	// Register builtin credential types and drivers
	_ = types.RegisterBuiltinTypes(core.credentialTypeRegistry)
	_ = drivers.RegisterBuiltinDrivers(core.credentialDriverRegistry)

	// Initialize credential manager (required for source/spec operations),
	// its cache tracking as few keys as the stores'.
	_ = core.setupCredentialManager(ctx, credential.WithCacheNumCounters(testCacheNumCounters))

	// The core is never sealed, so release its caches when the test ends:
	// each runs goroutines that would keep it, and some hundred MB of cache
	// bookkeeping, alive for the rest of the run.
	t.Cleanup(func() {
		core.cancelNamespaceDeletion()
		_ = core.teardownCredentialManager()
		core.closeStores()
	})

	// Initialize skill store
	core.skillStore = NewSkillStore(core)
	core.skillStore.storage = NewBarrierView(barrier, skillStorePath)

	// Initialize policy store
	core.policyStore, _ = NewPolicyStore(ctx, core, log)

	// Create and mount the system backend
	requiredMounts, _ := core.requiredMountTable(ctx)
	core.mounts = requiredMounts

	// Setup the mounts (this will create and mount the system backend)
	_ = core.setupMounts(ctx)

	// Seed the built-in policies, as the active node does at unseal.
	if err := core.seedNamespacePolicies(ctx); err != nil {
		t.Fatalf("seed built-in policies: %v", err)
	}

	// Initialize and load the role store, as the active node does at unseal.
	core.roleStore = NewRoleStore(core)
	_ = core.setupRoleStore(ctx, false)
	core.identityStore = NewIdentityStore(core)
	_ = core.setupIdentityStore(ctx, false)

	return core
}

// stubCredentialFormats is the credential format each transparent auth method
// type reports, for stub mounts of that type.
var stubCredentialFormats = map[string]logical.CredentialFormat{
	"jwt":        logical.CredentialFormatJWT,
	"kubernetes": logical.CredentialFormatKubernetesJWT,
	"cert":       logical.CredentialFormatCert,
	"spiffe":     logical.CredentialFormatSPIFFE,
}

// stubTransparentAuth is the backend of a stub mount of a transparent auth
// method type: it reports that type's credential format, as the real auth
// method does, and handles no request (a login against it fails as a mount
// without a backend does).
type stubTransparentAuth struct {
	*mockAuthMethod
	format logical.CredentialFormat
}

func (s *stubTransparentAuth) CredentialFormat() logical.CredentialFormat { return s.format }

func (s *stubTransparentAuth) HandleRequest(_ context.Context, req *logical.Request) (*logical.Response, error) {
	return logical.ErrorResponse(logical.ErrNotFoundf("no handler for route %q: stub auth mount", req.Path)), fmt.Errorf("stub auth mount handles no request")
}

// mountStubAuthMethod registers a stub auth mount at the given mountPath
// (e.g. "jwt/") with the given mountType (e.g. "jwt", "cert") in the root
// namespace. See mountStubAuthMethodInNamespace for non-root mounts.
//
// The mount's backend does nothing but report the credential format of a
// transparent auth method type (none for any other type) — the mount exists
// only so router lookups succeed and tests can exercise code paths that
// need a real MountEntry (mount accessor, entry.Type) without spinning
// up the full auth-method factory. Returns the created MountEntry.
//
// The router path becomes authRoutePrefix + mountPath ("auth/jwt/"). Pass
// the same value to tests that drive performImplicitAuth via autoAuthPath.
func mountStubAuthMethod(t *testing.T, c *Core, mountPath, mountType string) *MountEntry {
	t.Helper()
	return mountStubAuthMethodInNamespace(t, c, mountPath, mountType, namespace.RootNamespace)
}

// mountStubAuthMethodInNamespace is the namespace-aware variant of
// mountStubAuthMethod. The router prefix becomes ns.Path + "auth/" + mountPath
// so MatchingMountEntry called with a request context in the same namespace
// will resolve it.
func mountStubAuthMethodInNamespace(t *testing.T, c *Core, mountPath, mountType string, ns *namespace.Namespace) *MountEntry {
	t.Helper()

	accessor, err := c.generateMountAccessor(mountClassAuth, mountType)
	require.NoError(t, err)
	backendUUID, err := uuid.GenerateUUID()
	require.NoError(t, err)
	mountUUID, err := uuid.GenerateUUID()
	require.NoError(t, err)

	entry := &MountEntry{
		Class:            mountClassAuth,
		Path:             mountPath,
		Type:             mountType,
		UUID:             mountUUID,
		Accessor:         accessor,
		BackendAwareUUID: backendUUID,
		NamespaceID:      ns.ID,
		namespace:        ns,
	}

	var backend logical.Backend
	if format, ok := stubCredentialFormats[mountType]; ok {
		backend = &stubTransparentAuth{mockAuthMethod: newMockAuthMethod(), format: format}
	}

	view := NewBarrierView(c.barrier, "auth/"+entry.UUID+"/")
	require.NoError(t, c.router.Mount(authRoutePrefix+mountPath, backend, entry, view))

	// Post-split: auth-class entries live in c.auth, NOT c.mounts.
	c.authLock.Lock()
	c.auth.Entries = append(c.auth.Entries, entry)
	c.authLock.Unlock()

	return entry
}
