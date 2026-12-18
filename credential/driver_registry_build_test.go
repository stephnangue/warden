package credential

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockingFactory builds a driver the way a factory that logs in does: it holds
// until the test releases it. entered receives once per Create, on entry.
type blockingFactory struct {
	recordingFactory
	entered chan struct{}
	release chan struct{}
	creates atomic.Int32
	fail    error
	panics  bool

	mu    sync.Mutex
	built []*cleanupCountingDriver
}

func newBlockingFactory() *blockingFactory {
	return &blockingFactory{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (f *blockingFactory) Type() string { return "blocking" }
func (f *blockingFactory) Create(config Config, _ *logger.GatedLogger) (SourceDriver, error) {
	f.creates.Add(1)
	f.entered <- struct{}{}
	<-f.release
	if f.panics {
		panic("factory blew up")
	}
	if f.fail != nil {
		return nil, f.fail
	}
	d := &cleanupCountingDriver{recordingDriver: recordingDriver{config: config}}
	f.mu.Lock()
	f.built = append(f.built, d)
	f.mu.Unlock()
	return d, nil
}

type cleanupCountingDriver struct {
	recordingDriver
	cleanups atomic.Int32
}

func (d *cleanupCountingDriver) Cleanup(context.Context) error {
	d.cleanups.Add(1)
	return nil
}

type buildEnv struct {
	registry    *DriverRegistry
	coordinator *DriverCoordinator
	factory     *blockingFactory
	ctx         context.Context
}

func newBuildEnv(t *testing.T) *buildEnv {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	registry := NewDriverRegistry(log)
	factory := newBlockingFactory()
	require.NoError(t, registry.RegisterFactory(factory))
	require.NoError(t, registry.RegisterFactory(&recordingFactory{}))

	store := newMockConfigStore()
	store.sources["slow"] = &CredSource{Name: "slow", Type: "blocking", Config: NewConfig(map[string]string{"version": "v1"})}
	store.sources["fast"] = &CredSource{Name: "fast", Type: "recording", Config: NewConfig(map[string]string{"version": "v1"})}

	return &buildEnv{
		registry:    registry,
		coordinator: NewDriverCoordinator(registry, store, log),
		factory:     factory,
		ctx:         namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace),
	}
}

func (e *buildEnv) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-e.factory.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the factory was never entered")
	}
}

type gotDriver struct {
	driver SourceDriver
	err    error
}

// getAsync runs GetOrCreateDriver on its own goroutine. Assertions stay on the test
// goroutine: a FailNow from here would only end this goroutine and hang the test.
func (e *buildEnv) getAsync(source string) <-chan gotDriver {
	out := make(chan gotDriver, 1)
	go func() {
		d, err := e.coordinator.GetOrCreateDriver(e.ctx, source)
		out <- gotDriver{d, err}
	}()
	return out
}

func (e *buildEnv) receive(t *testing.T, ch <-chan gotDriver) gotDriver {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("GetOrCreateDriver did not return")
		return gotDriver{}
	}
}

func (e *buildEnv) buildingCount() int {
	e.registry.mu.RLock()
	defer e.registry.mu.RUnlock()
	return len(e.registry.building)
}

// A factory that logs in runs without the registry lock: one slow upstream must
// not stall drivers, or lookups, for any other source.
func TestCreateDriver_SlowBuildDoesNotBlockOtherSources(t *testing.T) {
	e := newBuildEnv(t)
	go func() { _, _ = e.coordinator.GetOrCreateDriver(e.ctx, "slow") }()
	e.waitEntered(t)
	defer close(e.factory.release)

	done := make(chan error, 1)
	go func() {
		_, err := e.coordinator.GetOrCreateDriver(e.ctx, "fast")
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("another source's driver waited on the slow build")
	}

	_, ok := e.registry.GetDriver(e.ctx, "fast")
	assert.True(t, ok)
}

// Concurrent misses on one source share a single build and a single instance.
func TestCreateDriver_ConcurrentCallersShareOneBuild(t *testing.T) {
	e := newBuildEnv(t)
	const callers = 16
	drivers := make([]SourceDriver, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d, err := e.coordinator.GetOrCreateDriver(e.ctx, "slow")
			if err != nil {
				t.Errorf("caller %d: %v", idx, err)
				return
			}
			drivers[idx] = d
		}(i)
	}
	e.waitEntered(t)
	// Give the other callers time to find the build in flight before it settles.
	time.Sleep(50 * time.Millisecond)
	close(e.factory.release)
	wg.Wait()

	assert.EqualValues(t, 1, e.factory.creates.Load(), "the driver must be built exactly once")
	for i := 1; i < callers; i++ {
		assert.Same(t, drivers[0], drivers[i], "all callers must share one instance")
	}
	assert.Zero(t, e.buildingCount())
}

// A source invalidated while its driver is being built must not get that driver
// installed: it was built from the superseded config. It is cleaned up, and the
// caller builds again from the current one.
func TestCreateDriver_InvalidatedBuildIsCleanedUpAndRebuilt(t *testing.T) {
	e := newBuildEnv(t)
	result := e.getAsync("slow")
	e.waitEntered(t)

	require.NoError(t, e.registry.CloseDriver(e.ctx, "slow"))
	close(e.factory.release) // the first build settles stale; the retry is not held

	got := e.receive(t, result)
	require.NoError(t, got.err)
	installed := got.driver
	assert.EqualValues(t, 2, e.factory.creates.Load(), "the stale build is refused and the driver rebuilt")
	cached, ok := e.registry.GetDriver(e.ctx, "slow")
	require.True(t, ok)
	assert.Same(t, installed, cached)
	assert.Zero(t, installed.(*cleanupCountingDriver).cleanups.Load(), "the installed driver is live")
	e.factory.mu.Lock()
	stale := e.factory.built[0]
	e.factory.mu.Unlock()
	assert.NotSame(t, stale, installed)
	assert.EqualValues(t, 1, stale.cleanups.Load(), "the driver built from stale config must be cleaned up")
	assert.Zero(t, e.buildingCount())
}

// A caller that gives up stops waiting at once; the build it was waiting on still
// completes and installs its driver.
func TestCreateDriver_WaiterCancellationDoesNotAbortTheBuild(t *testing.T) {
	e := newBuildEnv(t)
	go func() { _, _ = e.coordinator.GetOrCreateDriver(e.ctx, "slow") }()
	e.waitEntered(t)

	gen, err := e.registry.Generation(e.ctx, "slow")
	require.NoError(t, err)
	waiterCtx, cancel := context.WithCancel(e.ctx)
	cancel()
	_, _, err = e.registry.CreateDriver(waiterCtx, "slow",
		&CredSource{Name: "slow", Type: "blocking", Config: NewConfig(nil)}, gen)
	assert.ErrorIs(t, err, context.Canceled)

	close(e.factory.release)
	assert.Eventually(t, func() bool {
		_, ok := e.registry.GetDriver(e.ctx, "slow")
		return ok
	}, 5*time.Second, 10*time.Millisecond)
	assert.EqualValues(t, 1, e.factory.creates.Load())
}

// A failed build hands its error to every caller waiting on it and leaves nothing
// in flight, so the next miss builds afresh.
func TestCreateDriver_FailedBuildReleasesItsWaiters(t *testing.T) {
	e := newBuildEnv(t)
	e.factory.fail = errors.New("login refused")

	callers := []<-chan gotDriver{e.getAsync("slow"), e.getAsync("slow")}
	e.waitEntered(t)
	time.Sleep(50 * time.Millisecond)
	close(e.factory.release)

	for _, c := range callers {
		assert.ErrorIs(t, e.receive(t, c).err, ErrDriverCreationFailed)
	}
	assert.Zero(t, e.buildingCount())
	_, ok := e.registry.GetDriver(e.ctx, "slow")
	assert.False(t, ok)
}

// A factory that panics still releases its waiters and leaves nothing in flight.
func TestCreateDriver_PanickingFactoryReleasesItsWaiters(t *testing.T) {
	e := newBuildEnv(t)
	e.factory.panics = true

	go func() {
		defer func() { _ = recover() }()
		_, _ = e.coordinator.GetOrCreateDriver(e.ctx, "slow")
	}()
	e.waitEntered(t)

	waiter := make(chan error, 1)
	go func() {
		// Should it run late and start a build of its own, that build panics too:
		// recovered, so the test reports it rather than the process dying.
		defer func() { _ = recover() }()
		gen, _ := e.registry.Generation(e.ctx, "slow")
		_, _, err := e.registry.CreateDriver(e.ctx, "slow",
			&CredSource{Name: "slow", Type: "blocking", Config: NewConfig(nil)}, gen)
		waiter <- err
	}()
	time.Sleep(50 * time.Millisecond)
	close(e.factory.release)

	select {
	case err := <-waiter:
		assert.ErrorIs(t, err, ErrDriverCreationFailed)
	case <-time.After(5 * time.Second):
		t.Fatal("a waiter was left hanging by a panicking factory")
	}
	assert.EqualValues(t, 1, e.factory.creates.Load(), "the waiter must have shared the panicking build")
	assert.Eventually(t, func() bool { return e.buildingCount() == 0 }, 5*time.Second, 10*time.Millisecond)
}

// A caller that joins a build which is then refused gets the refusal, not the
// stale driver, and re-reads through the coordinator.
func TestCreateDriver_WaiterOnARefusedBuildIsRefused(t *testing.T) {
	e := newBuildEnv(t)
	leader := e.getAsync("slow")
	e.waitEntered(t)

	gen, err := e.registry.Generation(e.ctx, "slow")
	require.NoError(t, err)
	waiter := make(chan error, 1)
	go func() {
		_, _, err := e.registry.CreateDriver(e.ctx, "slow",
			&CredSource{Name: "slow", Type: "blocking", Config: NewConfig(nil)}, gen)
		waiter <- err
	}()
	time.Sleep(50 * time.Millisecond) // let it join the build in flight

	// Invalidates the build; the waiter's own observed generation goes stale too.
	require.NoError(t, e.registry.CloseDriver(e.ctx, "slow"))
	close(e.factory.release)

	select {
	case err := <-waiter:
		assert.ErrorIs(t, err, ErrDriverConfigChanged)
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not return")
	}
	require.NoError(t, e.receive(t, leader).err, "the coordinator rebuilds from the current config")
}

// When the node stops being active the manager stops first, then the registry is
// closed. A build running across both is refused at install and must not be
// retried: the retry would install a driver the next promotion serves.
func TestCreateDriver_BuildAcrossStepDownIsNotRetried(t *testing.T) {
	e := newBuildEnv(t)
	result := e.getAsync("slow")
	e.waitEntered(t)

	e.coordinator.Stop()
	e.registry.CloseAll(e.ctx)
	close(e.factory.release)

	got := e.receive(t, result)
	assert.ErrorIs(t, got.err, ErrCredentialManagerStopped)
	assert.EqualValues(t, 1, e.factory.creates.Load(), "the refused build was retried")
	_, ok := e.registry.GetDriver(e.ctx, "slow")
	assert.False(t, ok, "a driver was installed after the registry was closed")
}

// Deleting a namespace while one of its drivers is being built must not leave that
// driver installed.
func TestCreateDriver_BuildAcrossNamespaceDeletionIsNotInstalled(t *testing.T) {
	e := newBuildEnv(t)
	gen, err := e.registry.Generation(e.ctx, "slow")
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() {
		_, _, err := e.registry.CreateDriver(e.ctx, "slow",
			&CredSource{Name: "slow", Type: "blocking", Config: NewConfig(nil)}, gen)
		result <- err
	}()
	e.waitEntered(t)

	_, err = e.registry.CloseAllForNamespace(e.ctx)
	require.NoError(t, err)
	close(e.factory.release)

	select {
	case err := <-result:
		assert.ErrorIs(t, err, ErrDriverConfigChanged)
	case <-time.After(5 * time.Second):
		t.Fatal("the build did not settle")
	}
	_, ok := e.registry.GetDriver(e.ctx, "slow")
	assert.False(t, ok, "a driver was installed into the deleted namespace")
	e.factory.mu.Lock()
	defer e.factory.mu.Unlock()
	require.Len(t, e.factory.built, 1)
	assert.EqualValues(t, 1, e.factory.built[0].cleanups.Load(), "the refused driver was cleaned up")
}

// gatedFactory builds drivers that sign: it keeps the context and the gate
// each build hands it.
type gatedFactory struct {
	recordingFactory

	seenMu sync.Mutex
	ctxs   []context.Context
	gates  []*BoundGate
}

func (f *gatedFactory) Type() string { return "gated" }
func (f *gatedFactory) Create(Config, *logger.GatedLogger) (SourceDriver, error) {
	return nil, errors.New("a factory whose drivers sign was built without its gate")
}
func (f *gatedFactory) CreateWithGate(ctx context.Context, config Config, _ *logger.GatedLogger, gate *BoundGate) (SourceDriver, error) {
	f.seenMu.Lock()
	f.ctxs = append(f.ctxs, ctx)
	f.gates = append(f.gates, gate)
	f.seenMu.Unlock()
	return &recordingDriver{config: config}, nil
}

// built returns the context and the gate of the only build.
func (f *gatedFactory) built(t *testing.T) (context.Context, *BoundGate) {
	t.Helper()
	f.seenMu.Lock()
	defer f.seenMu.Unlock()
	require.Len(t, f.ctxs, 1, "builds")
	return f.ctxs[0], f.gates[0]
}

// newGatedRegistry returns a registry that builds "gated" drivers and gives
// them a gate to rec, or no gate when rec is nil.
func newGatedRegistry(t *testing.T, rec AssertionRecorder) (*DriverRegistry, *gatedFactory) {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	registry := NewDriverRegistry(log)
	if rec != nil {
		registry.SetAssertionGate(NewAssertionGate(rec, log))
	}
	factory := &gatedFactory{}
	require.NoError(t, registry.RegisterFactory(factory))
	return registry, factory
}

// A driver built on demand serves every mint after it, not the one that asked
// for it: what its build signs is recorded as signed for its source, under
// driver_build and for no request, and is not listed on the asking mint's
// credential. The build outlives the asking request.
func TestCreateDriver_DriverThatSignsIsBuiltForNoRequest(t *testing.T) {
	type request struct{ id string }
	rec := &assertionRecorder{}
	registry, factory := newGatedRegistry(t, rec)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	ctx = WithAssertionOrigin(ctx, &request{"req-1"})
	ctx, asking := WithAssertionScope(ctx, "consumer-spec")
	ctx, cancel := context.WithCancel(ctx)
	gen, err := registry.Generation(ctx, "signer")
	require.NoError(t, err)

	_, created, err := registry.CreateDriver(ctx, "signer",
		&CredSource{Name: "signer", Type: "gated", Config: NewConfig(nil)}, gen)
	require.NoError(t, err)
	assert.True(t, created)

	buildCtx, gate := factory.built(t)
	cancel()
	assert.NoError(t, buildCtx.Err(), "the build was canceled with the request that asked for it")
	_, err = namespace.FromContext(buildCtx)
	assert.NoError(t, err, "the build lost the namespace")
	assert.NotSame(t, asking, AssertionScopeFrom(buildCtx), "the build writes the asking mint's scope")

	jwt, err := gate.Release(buildCtx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("probe.jwt")})
	require.NoError(t, err)
	assert.Equal(t, "probe.jwt", jwt)
	require.Len(t, rec.got, 1)
	assert.Nil(t, rec.got[0].Origin, "recorded as signed for the request that asked for the driver")
	assert.Equal(t, TriggerDriverBuild, rec.got[0].Trigger)
	assert.Equal(t, "signer", rec.got[0].SourceName)
	assert.Empty(t, rec.got[0].SpecName, "recorded as signed for the asking mint's spec")
	assert.Empty(t, asking.IDs(), "the build's JWT is listed on the asking mint's credential")

	// Later, a check the driver runs with no context signs in the source's
	// namespace all the same.
	_, err = gate.Release(WithAssertionTrigger(context.Background(), TriggerRotation),
		&SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("check.jwt")})
	require.NoError(t, err)
	require.Len(t, rec.namespaces, 2)
	assert.Same(t, namespace.RootNamespace, rec.namespaces[1], "signed in no namespace")
}

// A driver built to check a source being written signs for that write: what
// it signs is recorded under the write's request, for the source. It is not
// installed.
func TestBuildDriver_SignsForTheWrite(t *testing.T) {
	type request struct{ id string }
	write := &request{"write-1"}
	rec := &assertionRecorder{}
	registry, factory := newGatedRegistry(t, rec)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	ctx = WithAssertionOrigin(ctx, write)
	ctx, writing := WithAssertionScope(ctx, "")
	ctx, cancel := context.WithCancel(ctx)

	driver, err := registry.BuildDriver(ctx, "signer",
		&CredSource{Name: "signer", Type: "gated", Config: NewConfig(nil)}, registry.log)
	require.NoError(t, err)
	require.NotNil(t, driver)
	_, installed := registry.GetDriver(ctx, "signer")
	assert.False(t, installed, "a driver built to check a write was installed")

	buildCtx, gate := factory.built(t)
	cancel()
	assert.NoError(t, buildCtx.Err(), "the check was canceled with the write")
	assert.NotSame(t, writing, AssertionScopeFrom(buildCtx))

	_, err = gate.Release(buildCtx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("probe.jwt")})
	require.NoError(t, err)
	require.Len(t, rec.got, 1)
	assert.Same(t, write, rec.got[0].Origin, "not recorded as signed for the write")
	assert.Empty(t, rec.got[0].Trigger)
	assert.Equal(t, "signer", rec.got[0].SourceName)

	t.Run("with no request", func(t *testing.T) {
		rec := &assertionRecorder{}
		registry, factory := newGatedRegistry(t, rec)
		ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

		_, err := registry.BuildDriver(ctx, "signer",
			&CredSource{Name: "signer", Type: "gated", Config: NewConfig(nil)}, registry.log)
		require.NoError(t, err)
		buildCtx, gate := factory.built(t)
		_, err = gate.Release(buildCtx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("probe.jwt")})
		require.NoError(t, err)
		require.Len(t, rec.got, 1)
		assert.Nil(t, rec.got[0].Origin)
		assert.Equal(t, TriggerDriverBuild, rec.got[0].Trigger)
	})
}

// A factory with no gate to hand builds drivers that sign nothing.
func TestCreateDriver_NoGateSignsNothing(t *testing.T) {
	registry, factory := newGatedRegistry(t, nil)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	gen, err := registry.Generation(ctx, "signer")
	require.NoError(t, err)

	_, _, err = registry.CreateDriver(ctx, "signer",
		&CredSource{Name: "signer", Type: "gated", Config: NewConfig(nil)}, gen)
	require.NoError(t, err)

	buildCtx, gate := factory.built(t)
	assert.Nil(t, gate)
	jwt, err := gate.Release(buildCtx, &SignedAssertion{Kind: AssertionKindClient, JWT: opaque.New("probe.jwt")})
	assert.ErrorIs(t, err, ErrAssertionNotRecorded)
	assert.Empty(t, jwt)
}
