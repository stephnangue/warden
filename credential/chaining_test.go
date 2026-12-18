package credential

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockChainedDriver implements SourceDriver + ChainedSecretMinter. It records the
// material handed to MintFromSecret and echoes the selected secret into a token.
type mockChainedDriver struct {
	driverType    string
	mintFromCalls atomic.Int32
	// mu guards the write of lastMaterial by consumers minting at once; tests
	// read it once their mints have returned.
	mu           sync.Mutex
	lastMaterial SecretMaterial
	// rejectIf, when set and returning true for the handed material, makes MintFromSecret
	// fail with ErrChainedSecretRejected (simulating a downstream rejecting a stale secret).
	rejectIf func(SecretMaterial) bool
	// signs, when set, runs at the start of each MintFromSecret, as a driver that
	// signs a JWT for its exchange would.
	signs func(ctx context.Context)
}

func (d *mockChainedDriver) MintCredential(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", fmt.Errorf("mockChainedDriver: direct mint not supported")
}

func (d *mockChainedDriver) MintFromSecret(ctx context.Context, _ *CredSpec, material SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mintFromCalls.Add(1)
	d.mu.Lock()
	d.lastMaterial = material
	d.mu.Unlock()
	if d.signs != nil {
		d.signs(ctx)
	}
	if d.rejectIf != nil && d.rejectIf(material) {
		return nil, nil, 0, "", fmt.Errorf("downstream rejected the secret: %w", ErrChainedSecretRejected)
	}
	return map[string]interface{}{"token": "consumer-token:" + material.Secret()}, nil, 0, "", nil
}

func (d *mockChainedDriver) Revoke(_ context.Context, _ string) error { return nil }
func (d *mockChainedDriver) Type() string                             { return d.driverType }
func (d *mockChainedDriver) Cleanup(_ context.Context) error          { return nil }

type mockChainedFactory struct{ driver *mockChainedDriver }

func (f *mockChainedFactory) Type() string { return f.driver.driverType }
func (f *mockChainedFactory) Create(_ Config, _ *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}
func (f *mockChainedFactory) ValidateConfig(_ Config) error   { return nil }
func (f *mockChainedFactory) SensitiveConfigFields() []string { return nil }
func (f *mockChainedFactory) StoredSecrets(Config) []string   { return nil }
func (f *mockChainedFactory) InferCredentialType(_ Config) (string, error) {
	return "", fmt.Errorf("n/a")
}

// mockExchangeSecretDriver is a referenced-spec driver that consumes exchange inputs
// (ExchangeMinter). It records the subject/actor tokens it received so a test can
// assert they were materialized before the referenced mint.
type mockExchangeSecretDriver struct {
	driverType string
	gotSubject string
	gotActor   string
	mintCalls  atomic.Int32
}

func (d *mockExchangeSecretDriver) MintCredential(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", fmt.Errorf("mockExchangeSecretDriver: exchange required")
}
func (d *mockExchangeSecretDriver) MintCredentialWithExchange(_ context.Context, _ *CredSpec, inputs *ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mintCalls.Add(1)
	d.gotSubject = inputs.SubjectToken
	d.gotActor = inputs.ActorToken
	return map[string]interface{}{"token": "SECRET-" + inputs.SubjectToken}, nil, 0, "", nil
}
func (d *mockExchangeSecretDriver) Revoke(_ context.Context, _ string) error { return nil }
func (d *mockExchangeSecretDriver) Type() string                             { return d.driverType }
func (d *mockExchangeSecretDriver) Cleanup(_ context.Context) error          { return nil }

type mockExchangeSecretFactory struct{ driver *mockExchangeSecretDriver }

func (f *mockExchangeSecretFactory) Type() string { return f.driver.driverType }
func (f *mockExchangeSecretFactory) Create(_ Config, _ *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}
func (f *mockExchangeSecretFactory) ValidateConfig(_ Config) error   { return nil }
func (f *mockExchangeSecretFactory) SensitiveConfigFields() []string { return nil }
func (f *mockExchangeSecretFactory) StoredSecrets(Config) []string   { return nil }
func (f *mockExchangeSecretFactory) InferCredentialType(_ Config) (string, error) {
	return "", fmt.Errorf("n/a")
}

// mockChainedExchangeDriver implements SourceDriver + ChainedExchangeMinter: it performs
// an "exchange" using BOTH the caller's exchange inputs and the fetched secret material.
type mockChainedExchangeDriver struct {
	driverType   string
	calls        atomic.Int32
	gotSubject   string
	lastMaterial SecretMaterial
	// rejectIf, when set and returning true for the handed material, fails with
	// ErrChainedSecretRejected (simulating an upstream invalid_client on a stale secret).
	rejectIf func(SecretMaterial) bool
	// incompleteIf, when set and returning true, fails with ErrChainedSecretIncomplete
	// before anything is sent (simulating a payload missing a half of a credential).
	incompleteIf func(SecretMaterial) bool
}

func (d *mockChainedExchangeDriver) MintCredential(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", fmt.Errorf("mockChainedExchangeDriver: exchange required")
}
func (d *mockChainedExchangeDriver) MintCredentialWithExchangeFromSecret(_ context.Context, _ *CredSpec, inputs *ExchangeInputs, material SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.calls.Add(1)
	d.gotSubject = inputs.SubjectToken
	d.lastMaterial = material
	if d.rejectIf != nil && d.rejectIf(material) {
		return nil, nil, 0, "", fmt.Errorf("upstream rejected client auth: %w", ErrChainedSecretRejected)
	}
	if d.incompleteIf != nil && d.incompleteIf(material) {
		return nil, nil, 0, "", fmt.Errorf("payload missing a half: %w", ErrChainedSecretIncomplete)
	}
	return map[string]interface{}{"token": "exch:" + inputs.SubjectToken + ":" + material.Secret()}, nil, 0, "", nil
}
func (d *mockChainedExchangeDriver) Revoke(_ context.Context, _ string) error { return nil }
func (d *mockChainedExchangeDriver) Type() string                             { return d.driverType }
func (d *mockChainedExchangeDriver) Cleanup(_ context.Context) error          { return nil }

type mockChainedExchangeFactory struct{ driver *mockChainedExchangeDriver }

func (f *mockChainedExchangeFactory) Type() string { return f.driver.driverType }
func (f *mockChainedExchangeFactory) Create(_ Config, _ *logger.GatedLogger) (SourceDriver, error) {
	return f.driver, nil
}
func (f *mockChainedExchangeFactory) ValidateConfig(_ Config) error   { return nil }
func (f *mockChainedExchangeFactory) SensitiveConfigFields() []string { return nil }
func (f *mockChainedExchangeFactory) StoredSecrets(Config) []string   { return nil }
func (f *mockChainedExchangeFactory) InferCredentialType(_ Config) (string, error) {
	return "", fmt.Errorf("n/a")
}

// chainingEnv wires a secret source (leaseless, returns {token: THE-SECRET}) and a
// consumer source that implements ChainedSecretMinter.
type chainingEnv struct {
	manager                *Manager
	store                  *mockConfigStore
	secretDriver           *mockSourceDriver
	consumerDriver         *mockChainedDriver
	exchangeDriver         *mockExchangeSecretDriver
	exchangeConsumerDriver *mockChainedExchangeDriver
}

func newChainingEnv(t *testing.T) *chainingEnv {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})

	typeRegistry := NewTypeRegistry()
	require.NoError(t, typeRegistry.Register(newMockCredentialType(TypeVaultToken, CategoryAPI)))

	driverRegistry := NewDriverRegistry(nil)

	secretFactory := newMockSourceDriverFactory("secretsrc")
	// Leaseless secret material (kv-read shape): no lease, static.
	secretFactory.driver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, 0, "", nil
	}
	require.NoError(t, driverRegistry.RegisterFactory(exchangingSecretFactory{secretFactory}))

	consumer := &mockChainedDriver{driverType: "consumersrc"}
	require.NoError(t, driverRegistry.RegisterFactory(&mockChainedFactory{driver: consumer}))

	exchange := &mockExchangeSecretDriver{driverType: "exchangesrc"}
	require.NoError(t, driverRegistry.RegisterFactory(&mockExchangeSecretFactory{driver: exchange}))

	exchangeConsumer := &mockChainedExchangeDriver{driverType: "exchangeconsumersrc"}
	require.NoError(t, driverRegistry.RegisterFactory(&mockChainedExchangeFactory{driver: exchangeConsumer}))

	store := newMockConfigStore()
	manager, err := NewManager(typeRegistry, driverRegistry, store, log)
	require.NoError(t, err)

	// Secret source + spec.
	store.AddSource(&CredSource{Name: "secretsource", Type: "secretsrc", Config: NewConfig(map[string]string{})})
	store.AddSpec(&CredSpec{Name: "secret-spec", Type: TypeVaultToken, Source: "secretsource", Config: NewConfig(map[string]string{})})
	// Consumer source.
	store.AddSource(&CredSource{Name: "consumersource", Type: "consumersrc", Config: NewConfig(map[string]string{})})
	// Exchange-consuming secret source (for materialization tests).
	store.AddSource(&CredSource{Name: "exchangesource", Type: "exchangesrc", Config: NewConfig(map[string]string{})})
	// Consumer source whose driver is a ChainedExchangeMinter (token_exchange-shaped).
	store.AddSource(&CredSource{Name: "exchangeconsumersource", Type: "exchangeconsumersrc", Config: NewConfig(map[string]string{})})

	return &chainingEnv{manager: manager, store: store, secretDriver: secretFactory.driver, consumerDriver: consumer, exchangeDriver: exchange, exchangeConsumerDriver: exchangeConsumer}
}

// chainInputs is what chainCaller resolves for the referenced spec: one agent,
// whatever the session, as a referenced spec is always minted as the caller.
func chainInputs() *ExchangeInputs {
	return &ExchangeInputs{SubjectToken: "chain-agent-subject"}
}

// chainCaller is a session of the one agent chainInputs names.
func chainCaller(tokenID string) Caller {
	return Caller{
		TokenID:  tokenID,
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
			return chainInputs(), nil
		},
	}
}

// exchangingSecretDriver lets the referenced spec take the caller's exchange
// inputs, as a referenced spec's driver must; it mints through the wrapped mock,
// which the tests program and count.
type exchangingSecretDriver struct{ *mockSourceDriver }

func (d exchangingSecretDriver) MintCredentialWithExchange(ctx context.Context, spec *CredSpec, _ *ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return d.MintCredential(ctx, spec)
}

type exchangingSecretFactory struct{ *mockSourceDriverFactory }

func (f exchangingSecretFactory) Create(Config, *logger.GatedLogger) (SourceDriver, error) {
	return exchangingSecretDriver{f.driver}, nil
}

func TestChaining_MaterialFlowsToConsumer(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	cred, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)

	assert.Equal(t, "THE-SECRET", env.consumerDriver.lastMaterial.Secret(), "consumer received the fetched secret")
	assert.Equal(t, "consumer-token:THE-SECRET", cred.Data["token"], "consumer minted from the material")
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "secret fetched once")
}

// TestChaining_SecretNotCached proves the fetched secret is not cached: a second
// consumer spec referencing the SAME secret-spec triggers a fresh secret fetch
// (its own outer-cache miss), rather than reusing a cached secret.
func TestChaining_SecretNotCached(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	// Same caller + same outer spec: outer cache hit, no new secret fetch.
	_, err = env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "outer cache hit: secret not re-fetched")

	// Different outer spec, same secret-spec: outer miss re-fetches the secret,
	// proving the secret itself was never cached/shared.
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(), "secret re-read on a separate outer miss")
}

// TestChaining_PerCaller proves per-caller isolation: a different caller re-fetches
// the secret (its own outer key), never reusing another caller's fetch.
func TestChaining_PerCaller(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, chainCaller("tokB"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(), "each caller fetches its own secret")
}

func TestChaining_DepthGuard(t *testing.T) {
	env := newChainingEnv(t)
	// secret-spec-2 is the terminal secret; secret-spec-1 illegally chains to it.
	env.store.AddSpec(&CredSpec{Name: "secret-spec-2", Type: TypeVaultToken, Source: "secretsource", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "secret-spec-1", Type: TypeVaultToken, Source: "secretsource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec-2"})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec-1"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "max depth")
}

// TestChaining_FailsClosedNonChainedDriver: a consumer whose driver does not
// implement ChainedSecretMinter fails closed.
func TestChaining_FailsClosedNonChainedDriver(t *testing.T) {
	env := newChainingEnv(t)
	// "secretsource" driver (mockSourceDriver) does not implement ChainedSecretMinter.
	env.store.AddSpec(&CredSpec{Name: "bad-consumer", Type: TypeVaultToken, Source: "secretsource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "bad-consumer", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not support secret_spec chaining")
}

// TestChaining_LeaselessBackstop: a referenced secret-spec that returns a lease is
// rejected (config-drift backstop).
func TestChaining_LeaselessBackstop(t *testing.T) {
	env := newChainingEnv(t)
	// Make the secret driver return a lease.
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, time.Hour, "lease-xyz", nil
	}
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "leaseless")
}

// TestChaining_TTLWithoutLeaseAccepted: a referenced secret-spec may report a lifetime of
// its own so long as it holds no lease. The backstop above exists because the chaining
// path skips expiration registration and would orphan a lease; a lifetime WITHOUT a lease
// id has nothing to orphan — nothing downstream must be told to release it, the material
// just stops being valid — so refusing it would rule out an entire class of referenced
// spec for no benefit.
func TestChaining_TTLWithoutLeaseAccepted(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, time.Hour, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	cred, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, "consumer-token:THE-SECRET", cred.Data["token"])
}

// TestChaining_ConsumerBoundedByReferencedLifetime: the consuming credential never
// outlives the secret it was minted from. Its own cache entry is bounded by the
// session, which knows nothing about the referenced secret; without the cap, a
// secret expiring mid-session would keep being served inside the consumer until the
// session ended — with no secret_cache_ttl involved at all.
func TestChaining_ConsumerBoundedByReferencedLifetime(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, time.Second, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA") // an hour-long session

	cred, err := env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.NoError(t, err)
	assert.Greater(t, cred.LeaseTTL, time.Duration(0))
	assert.LessOrEqual(t, cred.LeaseTTL, time.Second, "the consumer carries the secret's lifetime")

	time.Sleep(1500 * time.Millisecond)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"past the secret's expiry the consumer is re-minted from a fresh fetch, not served from the session-long cache")
}

// TestChaining_ConsumerOutlivesSigningCapability: a signing capability is spent while
// the consumer is minted, so the consumer keeps its own lifetime rather than the
// capability's. Capping it would make every caller re-sign and re-exchange each time a
// short-lived capability lapsed, for a token the authorization server still honours.
func TestChaining_ConsumerOutlivesSigningCapability(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"kms_backend": "transit", "token": "hvs.capability"}, nil, time.Second, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	cred, err := env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.NoError(t, err)
	assert.Zero(t, cred.LeaseTTL, "the consumer keeps its own lifetime, not the capability's")

	time.Sleep(1500 * time.Millisecond)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(),
		"past the capability's expiry the consumer is still served from its cache")
	assert.Equal(t, int32(1), env.consumerDriver.mintFromCalls.Load())
}

// TestChaining_CachedCapabilityIsNotServedPastItsExpiry: the consumer outlives the
// capability, but a cached capability does not outlive itself. A second consumer
// minted after the capability lapsed fetches a fresh one rather than being handed one
// it would sign with in vain.
func TestChaining_CachedCapabilityIsNotServedPastItsExpiry(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"kms_backend": "transit", "token": "hvs.capability"}, nil, time.Second, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)

	time.Sleep(1500 * time.Millisecond)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"a lapsed cached capability is fetched fresh, not handed to the consumer")
}

// TestChaining_CachedSecretCarriesRemainingLifetime: a consumer minted from a cached
// secret is capped by what is left of the secret's lifetime, not by the lifetime it
// had when it was fetched.
func TestChaining_CachedSecretCarriesRemainingLifetime(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, 2 * time.Second, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)

	time.Sleep(500 * time.Millisecond)
	cred, err := env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "precondition: the second consumer used the cached secret")
	assert.Less(t, cred.LeaseTTL, 1600*time.Millisecond, "the cap is the lifetime left, not the lifetime fetched")
}

// A cached secret that has expired, though its cache entry has not yet been evicted,
// is fetched fresh rather than handed to the consumer — which would refuse to mint
// from it and fail the request at every expiry boundary.
func TestChaining_ExpiredCachedSecretIsRefetched(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, time.Hour, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)

	// Age the cached entry past its secret's expiry without evicting it — the window
	// between the entry's TTL, which runs from when it was stored, and the secret's,
	// which runs from when it was issued.
	specB, err := env.store.GetSpec(ctx, "secret-spec")
	require.NoError(t, err)
	srcB, err := env.store.GetSource(ctx, "secretsource")
	require.NoError(t, err)
	key := chainedSecretCacheKey("test-namespace-id", "secret-spec", chainedSpecFingerprint(specB, srcB), caller, chainInputs())
	cs, ok := env.manager.secretCache.Get(key)
	require.True(t, ok, "precondition: the secret is cached under the key the manager computes")
	cs.ExpiresAt = time.Now().Add(-time.Second)
	env.manager.secretCache.SetWithTTL(key, cs, 1, time.Hour)
	env.manager.secretCache.Wait()

	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err, "an expired cached secret must be refetched, not fail the request")
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load())
}

// TestChaining_CacheEntryClampedToReferencedTTL: a cached payload never outlives the
// credential it was minted from. Holding it for the full secret_cache_ttl would keep
// vending material that already stopped being valid, and the consumer would not find out
// until the downstream refused it — one failed mint per entry for the rest of the window.
func TestChaining_CacheEntryClampedToReferencedTTL(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, 100 * time.Millisecond, "", nil
	}
	// A cache TTL far longer than the referenced credential's own lifetime.
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load())

	// Past the referenced credential's lifetime but far inside secret_cache_ttl: the
	// entry is gone, so the second consumer re-fetches instead of being served a
	// payload the source has already expired.
	time.Sleep(200 * time.Millisecond)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"entry expired with the referenced credential, not with secret_cache_ttl")
}

// TestChaining_CacheEntryKeepsShorterConfiguredTTL is the other direction: the clamp
// takes the SHORTER of the two, so a long-lived referenced credential does not pin the
// entry to its own lifetime and override a shorter secret_cache_ttl.
//
// The configured TTL is the short one here and the entry is read after it has passed, so
// the row fails if the clamp ever took the max — or the referenced lifetime — instead.
// Asserting a hit at t=0 would have passed under all three.
func TestChaining_CacheEntryKeepsShorterConfiguredTTL(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": "THE-SECRET"}, nil, time.Hour, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "100ms"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load())

	// Past the configured TTL but far inside the referenced credential's own hour.
	time.Sleep(200 * time.Millisecond)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"the shorter configured TTL governs; a long referenced lifetime must not extend the entry")
}

// TestChaining_SecretFieldSelection covers multi-key payloads: an explicit
// secret_field selects the value; a single-key payload auto-detects.
func TestChaining_SecretFieldSelection(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"alpha": "A", "beta": "B"}, nil, 0, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretField: "beta"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, "B", env.consumerDriver.lastMaterial.Secret(), "secret_field selects the value")
	assert.Equal(t, "A", env.consumerDriver.lastMaterial.Data["alpha"], "full payload available for multi-secret drivers")
}

// TestChaining_MaterializesSubjectAndActor proves issueChained materializes BOTH the
// lazy subject and actor tokens before the referenced (exchange) mint — otherwise the
// driver would see empty tokens (subject fails closed; actor silently dropped).
func TestChaining_MaterializesSubjectAndActor(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "exchange-secret"})})

	caller := Caller{
		TokenID:  "tokA",
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, specName string) (*ExchangeInputs, error) {
			// Inputs for the referenced spec, with lazy subject + actor resolvers
			// (as core would build for warden_identity subject + actor).
			return &ExchangeInputs{
				SubjectCacheIdentity: "id:" + specName,
				ResolveSubjectToken:  func(_ context.Context) (string, error) { return "resolved-subject", nil },
				ActorCacheIdentity:   "actor:" + specName,
				ResolveActorToken:    func(_ context.Context) (string, error) { return "resolved-actor", nil },
			}, nil
		},
	}

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, "resolved-subject", env.exchangeDriver.gotSubject, "subject token materialized before referenced mint")
	assert.Equal(t, "resolved-actor", env.exchangeDriver.gotActor, "actor token materialized before referenced mint")
	assert.Equal(t, "SECRET-resolved-subject", env.consumerDriver.lastMaterial.Secret())
}

// A JWT signed for a chained fetch is signed for the request that started the
// consumer's mint: the fetch runs in a flight of its own, and the starter's
// origin reaches it. One no audit device took fails the consumer's mint, and
// the referenced spec is not minted with it.
func TestChaining_SignedAssertionCarriesTheStartersOrigin(t *testing.T) {
	type request struct{ id string }
	origin := &request{"req-1"}

	for _, tc := range []struct {
		name      string
		recordErr error
	}{
		{name: "recorded"},
		{name: "no device took it", recordErr: errors.New("device down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newChainingEnv(t)
			env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
			env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
				Config: NewConfig(map[string]string{ConfigSecretSpec: "exchange-secret"})})

			rec := &assertionRecorder{err: tc.recordErr}
			gate := NewAssertionGate(rec, nil)
			caller := Caller{
				TokenID:  "tokA",
				TokenTTL: time.Hour,
				Origin:   origin,
				ResolveInputs: func(_ context.Context, specName string) (*ExchangeInputs, error) {
					return &ExchangeInputs{
						SubjectCacheIdentity: "id:" + specName,
						ResolveSubjectToken: func(ctx context.Context) (string, error) {
							return gate.Release(ctx, &SignedAssertion{Kind: AssertionKindIdentity, JWT: opaque.New("signed-jwt")})
						},
					}, nil
				},
			}

			_, err := env.manager.IssueCredential(createNamespaceContext(), caller, "consumer", nil)
			require.Len(t, rec.got, 1)
			assert.Same(t, origin, rec.got[0].Origin, "signed for the request that started the consumer's mint")
			if tc.recordErr == nil {
				require.NoError(t, err)
				assert.Equal(t, "signed-jwt", env.exchangeDriver.gotSubject)
				return
			}
			assert.ErrorIs(t, err, ErrAssertionNotRecorded)
			assert.ErrorIs(t, err, tc.recordErr)
			assert.Zero(t, env.exchangeDriver.mintCalls.Load(), "the referenced spec is not minted with an unrecorded JWT")
		})
	}
}

// signingAgent is a caller whose referenced spec is minted with a JWT signed
// for it: each fetch of the secret signs one more, noted as inner-1, inner-2…,
// and the secret it obtains names that JWT. Every session of the agent shares
// one cached secret.
func signingAgent(tokenID string, signed *atomic.Int32) Caller {
	return Caller{
		TokenID:  tokenID,
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
			return &ExchangeInputs{
				SubjectCacheIdentity: "wid:ns1:auth_jwt_1:agent-7",
				ResolveSubjectToken: func(ctx context.Context) (string, error) {
					id := fmt.Sprintf("inner-%d", signed.Add(1))
					NoteAssertions(ctx, id)
					return id, nil
				},
			}, nil
		},
	}
}

// A consumer's credential names the JWTs signed to fetch its secret: fetched
// for it with no secret cache, fetched for another consumer and served from
// the secret cache, or fetched by another consumer whose fetch it joined.
func TestChaining_CredentialNamesTheAssertionsItsSecretWasFetchedWith(t *testing.T) {
	// withConsumers adds the referenced spec and two consumers of it with cfg.
	withConsumers := func(env *chainingEnv, cfg map[string]string) {
		cfg[ConfigSecretSpec] = "exchange-secret"
		env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
		env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
		env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	}
	ctx := createNamespaceContext()

	t.Run("no secret cache", func(t *testing.T) {
		env := newChainingEnv(t)
		withConsumers(env, map[string]string{})
		var signed atomic.Int32
		for i, consumer := range []string{"consumer1", "consumer2"} {
			cred, err := env.manager.IssueCredential(ctx, signingAgent("session-a", &signed), consumer, nil)
			require.NoError(t, err)
			assert.Equal(t, []string{fmt.Sprintf("inner-%d", i+1)}, cred.AssertionIDs, "fetched for this mint alone")
		}
	})

	t.Run("served from the secret cache", func(t *testing.T) {
		env := newChainingEnv(t)
		withConsumers(env, map[string]string{ConfigSecretCacheTTL: "30m"})
		var signed atomic.Int32
		fresh, err := env.manager.IssueCredential(ctx, signingAgent("session-a", &signed), "consumer1", nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"inner-1"}, fresh.AssertionIDs, "fetched for this mint")
		env.manager.secretCache.Wait()

		cached, err := env.manager.IssueCredential(ctx, signingAgent("session-b", &signed), "consumer2", nil)
		require.NoError(t, err)
		require.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load(), "precondition: the secret cache served the second consumer")
		assert.Equal(t, int32(1), signed.Load(), "nothing signed for a cached secret")
		assert.Equal(t, []string{"inner-1"}, cached.AssertionIDs, "the cached secret names the JWT it was fetched with")
	})

	t.Run("joined another consumer's fetch", func(t *testing.T) {
		// In a bubble, synctest.Wait returns only once the second consumer waits
		// on the first one's fetch: it joined, rather than arriving after and
		// reading the secret cache.
		synctest.Test(t, func(t *testing.T) {
			env := newChainingEnv(t)
			defer env.manager.Stop()
			withConsumers(env, map[string]string{ConfigSecretCacheTTL: "30m"})
			release := make(chan struct{})
			var signed atomic.Int32
			agent := func(tokenID string) Caller {
				c := signingAgent(tokenID, &signed)
				resolve := c.ResolveInputs
				c.ResolveInputs = func(ctx context.Context, spec string) (*ExchangeInputs, error) {
					in, err := resolve(ctx, spec)
					if err != nil {
						return nil, err
					}
					sign := in.ResolveSubjectToken
					in.ResolveSubjectToken = func(ctx context.Context) (string, error) {
						<-release
						return sign(ctx)
					}
					return in, nil
				}
				return c
			}

			served := make(chan *Credential, 2)
			for i, consumer := range []string{"consumer1", "consumer2"} {
				go func() {
					cred, err := env.manager.IssueCredential(ctx, agent(fmt.Sprintf("session-%d", i)), consumer, nil)
					assert.NoError(t, err)
					served <- cred
				}()
			}
			synctest.Wait()
			close(release)

			for range 2 {
				cred := <-served
				require.NotNil(t, cred)
				assert.Equal(t, []string{"inner-1"}, cred.AssertionIDs)
			}
			assert.Equal(t, int32(1), signed.Load(), "precondition: one fetch, the other consumer joined it")
			assert.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load())
		})
	})
}

// A cached secret the consumer's upstream rejects obtained nothing: neither
// the JWTs it was fetched with nor the one the rejected attempt signed are
// the credential's. Only the refetch and the attempt that succeeded are.
func TestChaining_RetryDropsTheStaleSecretsAssertions(t *testing.T) {
	env := newChainingEnv(t)
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	var signed atomic.Int32
	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, signingAgent("session-a", &signed), "consumer1", nil)
	require.NoError(t, err)
	env.manager.secretCache.Wait()

	// The secret fetched with inner-1 is now stale upstream.
	var attempts atomic.Int32
	env.consumerDriver.signs = func(ctx context.Context) {
		NoteAssertions(ctx, fmt.Sprintf("consumer-attempt-%d", attempts.Add(1)))
	}
	env.consumerDriver.rejectIf = func(m SecretMaterial) bool { return m.Secret() == "SECRET-inner-1" }

	cred, err := env.manager.IssueCredential(ctx, signingAgent("session-b", &signed), "consumer2", nil)
	require.NoError(t, err)
	require.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(), "precondition: the stale secret was refetched")
	assert.Equal(t, "consumer-token:SECRET-inner-2", cred.Data["token"])
	assert.Equal(t, []string{"inner-2", "consumer-attempt-2"}, cred.AssertionIDs)
}

// TestChaining_RefusedInputsNeverReachSharedCache pins the ordering an assertion
// profile's per-request refusal relies on (AssertionProfileIdentityChecker, run while
// the caller's inputs are resolved). The chained-secret cache is keyed on identity,
// not session, so two sessions of one agent share an entry by design. A session whose
// inputs are refused must therefore be refused even after another session of the
// same agent filled that entry — which holds only because chainPreamble resolves the
// inputs before resolveAndMintChained computes a key or reads the cache.
func TestChaining_RefusedInputsNeverReachSharedCache(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"})})

	// Every session of the agent resolves the same identity, so they share one entry.
	sameAgent := func(tokenID string) Caller {
		return Caller{
			TokenID:  tokenID,
			TokenTTL: time.Hour,
			ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
				return &ExchangeInputs{
					SubjectCacheIdentity: "wid:ns1:auth_jwt_1:agent-checkout-7",
					ResolveSubjectToken:  func(_ context.Context) (string, error) { return "assertion", nil },
				}, nil
			},
		}
	}
	errRefused := errors.New("the agent token carries an RFC 8693 act chain")
	refused := Caller{
		TokenID:  "session-b",
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
			return nil, errRefused
		},
	}

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, sameAgent("session-a"), "consumer", nil)
	require.NoError(t, err)
	env.manager.secretCache.Wait()
	require.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load(), "precondition: session A fetched the secret")

	_, err = env.manager.IssueCredential(ctx, refused, "consumer", nil)
	require.ErrorIs(t, err, errRefused, "a refused session is refused, not served the shared entry")

	// The entry WAS warm and shared: a third session of the same agent is served
	// from it without a fetch. So the refusal above came before the cache, not
	// from a miss.
	_, err = env.manager.IssueCredential(ctx, sameAgent("session-c"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load(), "session C was served the entry session A cached")
}

// TestChaining_EntitySharedAcrossNativeIdentities: a referenced spec minted as the
// caller's entity resolves the same inputs whichever native identity the agent
// presented — core heads the identity with the entity's subject and templates the
// entity alone — so two native identities of one agent share one fetch. A second
// entity, with the same claims shape, does not share it.
func TestChaining_EntitySharedAcrossNativeIdentities(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "entity-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "entity-secret", ConfigSecretCacheTTL: "30m"})})

	asEntity := func(tokenID, entityID string) Caller {
		return Caller{
			TokenID:  tokenID,
			TokenTTL: time.Hour,
			EntityID: entityID,
			ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
				return &ExchangeInputs{
					SubjectCacheIdentity: "wfe:k3Rb9Q:" + entityID + "\x00kv.example.com\x00role=billing",
					ResolveSubjectToken:  func(_ context.Context) (string, error) { return "assertion", nil },
					AgentClaims:          map[string]string{"entity_id": entityID},
				}, nil
			},
		}
	}

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, asEntity("ci-token", "entity-a"), "consumer", nil)
	require.NoError(t, err)
	env.manager.secretCache.Wait()
	_, err = env.manager.IssueCredential(ctx, asEntity("k8s-token", "entity-a"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load(),
		"two native identities of one entity are served one fetch")

	_, err = env.manager.IssueCredential(ctx, asEntity("other-token", "entity-b"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(), "another entity fetches its own")
}

// TestChaining_RequiresCallerContext: a nil ResolveInputs (non-request path) fails
// closed rather than minting the referenced spec without a caller.
func TestChaining_RequiresCallerContext(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := Caller{TokenID: "tokA", TokenTTL: time.Hour} // ResolveInputs nil
	_, err := env.manager.IssueCredential(ctx, caller, "consumer", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires a request caller context")
}

// TestChaining_ExchangeConsumerRoutes: a chained consumer that ITSELF requests exchange
// (inputs != nil) routes to issueChainedExchange — the fetched secret becomes the mint
// material AND the consumer's own subject token drives the exchange.
func TestChaining_ExchangeConsumerRoutes(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exch-consumer", Type: TypeVaultToken, Source: "exchangeconsumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	inputs := &ExchangeInputs{SubjectToken: "subj-user", SubjectTokenType: TokenTypeJWT}
	cred, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "exch-consumer", inputs)
	require.NoError(t, err)

	assert.Equal(t, int32(1), env.exchangeConsumerDriver.calls.Load(), "routed to the exchange-chaining mint")
	assert.Equal(t, "THE-SECRET", env.exchangeConsumerDriver.lastMaterial.Secret(), "fetched secret handed to the driver")
	assert.Equal(t, "subj-user", env.exchangeConsumerDriver.gotSubject, "consumer's own subject drove the exchange")
	assert.Equal(t, "exch:subj-user:THE-SECRET", cred.Data["token"])
}

// TestChaining_ExchangeConsumerFailsClosed: a chained consumer that requests exchange but
// whose driver is only a ChainedSecretMinter (not ChainedExchangeMinter) fails closed.
func TestChaining_ExchangeConsumerFailsClosed(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "bad-exch", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	inputs := &ExchangeInputs{SubjectToken: "s", SubjectTokenType: TokenTypeJWT}
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "bad-exch", inputs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not support secret_spec chaining with token exchange")
}

// TestChaining_ExchangeConsumerRetriesOnRejection: the exchange path inherits PR2's
// evict-and-retry — a cached client secret rejected upstream (invalid_client) is evicted
// and the exchange retries once with a fresh fetch.
func TestChaining_ExchangeConsumerRetriesOnRejection(t *testing.T) {
	env := newChainingEnv(t)
	// Secret driver returns "v1" then "v2" (a rotation at the source).
	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		val := "v1"
		if fetches.Add(1) > 1 {
			val = "v2"
		}
		return map[string]interface{}{"token": val}, nil, 0, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "exch1", Type: TypeVaultToken, Source: "exchangeconsumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "exch2", Type: TypeVaultToken, Source: "exchangeconsumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	inputs1 := &ExchangeInputs{SubjectToken: "s", SubjectTokenType: TokenTypeJWT}

	// Prime the cache with "v1".
	_, err := env.manager.IssueCredential(ctx, caller, "exch1", inputs1)
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// "v1" now stale: reject it. A second exchange consumer hits the cached "v1", is
	// rejected, evicts + re-fetches "v2", and succeeds.
	env.exchangeConsumerDriver.rejectIf = func(m SecretMaterial) bool { return m.Secret() == "v1" }
	inputs2 := &ExchangeInputs{SubjectToken: "s2", SubjectTokenType: TokenTypeJWT}
	cred, err := env.manager.IssueCredential(ctx, caller, "exch2", inputs2)
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load(), "stale client secret evicted and re-fetched once")
	assert.Equal(t, "exch:s2:v2", cred.Data["token"], "exchange retried with the fresh secret")
}

// TestChaining_ExchangeConsumerRetriesOnIncompletePayload covers the migration case a
// rejection cannot: a cached payload that is missing a key the driver has since come to
// need. Nothing downstream refuses it — it never reaches a request — so without its own
// sentinel the entry would sit in the cache failing every mint for the whole TTL, and
// completing the secret at the source would have no effect until it expired.
func TestChaining_ExchangeConsumerRetriesOnIncompletePayload(t *testing.T) {
	env := newChainingEnv(t)
	// The referenced spec yields the old payload first, the completed one after.
	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		val := "old"
		if fetches.Add(1) > 1 {
			val = "completed"
		}
		return map[string]interface{}{"token": val}, nil, 0, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "exch1", Type: TypeVaultToken, Source: "exchangeconsumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "exch2", Type: TypeVaultToken, Source: "exchangeconsumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	// Prime the cache with the old payload.
	_, err := env.manager.IssueCredential(ctx, caller, "exch1", &ExchangeInputs{SubjectToken: "s", SubjectTokenType: TokenTypeJWT})
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// The driver now needs something the cached payload lacks. The second consumer hits
	// that entry, reports it incomplete, and the manager refetches once.
	env.exchangeConsumerDriver.incompleteIf = func(m SecretMaterial) bool { return m.Secret() == "old" }
	cred, err := env.manager.IssueCredential(ctx, caller, "exch2", &ExchangeInputs{SubjectToken: "s2", SubjectTokenType: TokenTypeJWT})
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load(), "incomplete cached payload evicted and re-fetched once")
	assert.Equal(t, "exch:s2:completed", cred.Data["token"])
}

// TestChaining_IncompleteFreshPayloadIsNotRetried pins the other half of the contract:
// only a CACHED payload is worth refetching. Re-reading one just fetched would cost a
// second read to be told the same thing.
func TestChaining_IncompleteFreshPayloadIsNotRetried(t *testing.T) {
	env := newChainingEnv(t)
	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		fetches.Add(1)
		return map[string]interface{}{"token": "always-incomplete"}, nil, 0, "", nil
	}
	// No secret_cache_ttl: every mint fetches, so the material is never "from cache".
	env.store.AddSpec(&CredSpec{Name: "exch1", Type: TypeVaultToken, Source: "exchangeconsumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})
	env.exchangeConsumerDriver.incompleteIf = func(SecretMaterial) bool { return true }

	_, err := env.manager.IssueCredential(createNamespaceContext(), chainCaller("tokA"), "exch1",
		&ExchangeInputs{SubjectToken: "s", SubjectTokenType: TokenTypeJWT})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrChainedSecretIncomplete)
	assert.Equal(t, int32(1), fetches.Load(), "a freshly fetched payload is not re-fetched")
}

// exchangeChainCaller builds a Caller whose referenced-spec inputs carry a per-agent
// SubjectCacheIdentity (so the secret-cache key is per agent identity) and optionally a
// user principal + UserClaims (so a user-scoped referenced fetch keys per user).
func exchangeChainCaller(agentToken, agentIdentity, userToken string, userClaims map[string]string) Caller {
	c := Caller{
		TokenID:  agentToken,
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, specName string) (*ExchangeInputs, error) {
			return &ExchangeInputs{
				SubjectCacheIdentity: agentIdentity,
				ResolveSubjectToken:  func(_ context.Context) (string, error) { return "subj-" + agentIdentity, nil },
				UserClaims:           userClaims,
			}, nil
		},
	}
	if userToken != "" {
		c.User = &UserContext{TokenID: userToken, TokenTTL: time.Hour}
	}
	return c
}

// TestChaining_CacheSharesAcrossConsumers: with secret_cache_ttl set, two consumer specs
// referencing the same secret-spec under one caller fetch the secret only ONCE (shared
// via the secret cache) — versus TestChaining_SecretNotCached's two fetches without a
// TTL.
func TestChaining_CacheSharesAcrossConsumers(t *testing.T) {
	env := newChainingEnv(t)
	ttl := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(ttl)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(ttl)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "secret_cache_ttl shares the fetched secret across consumers")
}

// TestChaining_CacheIsolatesPerAgent: even with caching on, two distinct agent
// identities never share a cached secret (the per-agent Fingerprint dimension). Two
// consumer specs referencing the same secret-spec would collapse to one fetch if the
// cache were agent-blind; keyed per agent they fetch twice.
func TestChaining_CacheIsolatesPerAgent(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, exchangeChainCaller("tokA", "agentA", "", nil), "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, exchangeChainCaller("tokB", "agentB", "", nil), "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(), "distinct agents do not share a cached secret")
}

// TestChaining_CacheIsolatesPerUser (P0 regression): a user-scoped referenced fetch
// (UserClaims populated) is cached per user. The same user shares across consumer specs;
// a different user never receives the first user's secret.
func TestChaining_CacheIsolatesPerUser(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	claims := map[string]string{"sub": "alice"}

	// User A, two consumer specs, one agent -> shared within the user (one fetch).
	_, err := env.manager.IssueCredential(ctx, exchangeChainCaller("agentTok", "agentA", "userA", claims), "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, exchangeChainCaller("agentTok", "agentA", "userA", claims), "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load(), "same user shares the cached secret across consumers")

	// User B, same agent + secret-spec -> its own fetch (never served user A's secret).
	_, err = env.manager.IssueCredential(ctx, exchangeChainCaller("agentTok", "agentA", "userB", map[string]string{"sub": "bob"}), "consumer1", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(), "a different user fetches its own secret (no cross-user leak)")
}

// TestChaining_CacheIsolatesPerUserClaims covers what the token id cannot: the same
// user, the same token id, different claims.
//
// TestChaining_CacheIsolatesPerUser above proves two *users* never share an entry, and
// the token id is what proves it. But a token id hashes the presented credential, the
// mount and the role name — not the role's claim mapping. When an operator edits that
// mapping, a user re-authenticating gets the identical token id while their claims, and
// so the path a templated fetch renders, have moved. Keyed on the token id alone the
// entry the old claims filled would keep answering for the new ones.
func TestChaining_CacheIsolatesPerUserClaims(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()

	// Alice, on the platform team, fills the cache.
	_, err := env.manager.IssueCredential(ctx,
		exchangeChainCaller("agentTok", "agentA", "userA", map[string]string{"sub": "alice", "team": "platform"}),
		"consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load())

	// The role is remapped to infra. Same user, same token id, different claims.
	_, err = env.manager.IssueCredential(ctx,
		exchangeChainCaller("agentTok", "agentA", "userA", map[string]string{"sub": "alice", "team": "infra"}),
		"consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(),
		"remapped claims resolve a different secret, so the entry the old ones filled must not answer for them")
}

// agentClaimsChainCaller pins the agent's cache identity while varying the claims a
// templated path resolves from — the one token, two roles case, which the fingerprint
// alone cannot tell apart.
func agentClaimsChainCaller(agentToken, agentIdentity string, agentClaims map[string]string) Caller {
	return Caller{
		TokenID:  agentToken,
		TokenTTL: time.Hour,
		ResolveInputs: func(_ context.Context, _ string) (*ExchangeInputs, error) {
			return &ExchangeInputs{
				SubjectCacheIdentity: agentIdentity,
				ResolveSubjectToken:  func(_ context.Context) (string, error) { return "subj-" + agentIdentity, nil },
				AgentClaims:          agentClaims,
			}, nil
		},
	}
}

// TestChaining_CacheIsolatesPerAgentClaims drives the agent dimension through
// IssueCredential rather than asserting on the key function. The unit tests pin what
// chainedSecretCacheKey computes; this pins that the manager actually keys the fetch on
// it, so dropping the dimension is caught here even where the key literal is not read.
func TestChaining_CacheIsolatesPerAgentClaims(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()

	// Identical cache identity — so an identical fingerprint — but the claims behind it
	// name two different principals, as one token presented under two roles does.
	_, err := env.manager.IssueCredential(ctx,
		agentClaimsChainCaller("agentTok", "agentA", map[string]string{"sub": "build-runner"}), "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.exchangeDriver.mintCalls.Load())

	_, err = env.manager.IssueCredential(ctx,
		agentClaimsChainCaller("agentTok", "agentA", map[string]string{"sub": "deploy-bot"}), "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(),
		"two principals behind one fingerprint must not share a fetch")
}

// TestChaining_EditingTheReferencedSpecInvalidates drives the referenced-spec dimension
// through IssueCredential. The spec name is a label: editing what it points at — here a
// templated secret_path — must move the key, or the entry filled from the old location
// keeps answering under a name that did not change.
func TestChaining_EditingTheReferencedSpecInvalidates(t *testing.T) {
	env := newChainingEnv(t)
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	for _, name := range []string{"consumer1", "consumer2", "consumer3"} {
		env.store.AddSpec(&CredSpec{Name: name, Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	}

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	// Distinct consumer specs throughout: one consumer asked twice is answered by the
	// consumer credential cache and never reaches the chained fetch at all.
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load())

	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "unchanged config still shares the entry")

	// The operator repoints the referenced spec at a different location.
	env.store.AddSpec(&CredSpec{Name: "secret-spec", Type: TypeVaultToken, Source: "secretsource",
		Config: NewConfig(map[string]string{"secret_path": "prod-teams/{{user.team}}/db"})})

	_, err = env.manager.IssueCredential(ctx, caller, "consumer3", nil)
	require.NoError(t, err)
	require.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"the fetch now resolves elsewhere, so the previous location's material must not answer for it")

	// The new key must itself be shared, or the test above would also pass with caching
	// simply switched off — every path that declines to cache mints every time.
	env.store.AddSpec(&CredSpec{Name: "consumer4", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	_, err = env.manager.IssueCredential(ctx, caller, "consumer4", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"the edit moved the key to a new entry, it did not stop the cache working")
}

// The same holds one level out: moving the source the referenced spec names changes
// where the fetch lands even when the spec itself is untouched.
func TestChaining_EditingTheReferencedSourceInvalidates(t *testing.T) {
	env := newChainingEnv(t)
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load())

	env.store.AddSource(&CredSource{Name: "secretsource", Type: "secretsrc",
		Config: NewConfig(map[string]string{"vault_address": "https://vault-dr.internal:8200"})})

	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	require.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"a source pointed somewhere else is a different fetch")

	env.store.AddSpec(&CredSpec{Name: "consumer3", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	_, err = env.manager.IssueCredential(ctx, caller, "consumer3", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"the edit moved the key to a new entry, it did not stop the cache working")
}

// TestChaining_RotatingTheSourceCredentialDoesNotInvalidate is the other half, and the
// reason the fingerprint excludes proof material rather than hashing the config
// wholesale. Rotation replaces an authenticator, not the identity it authenticates, so
// dumping every secret cached under the source would be pure churn.
func TestChaining_RotatingTheSourceCredentialDoesNotInvalidate(t *testing.T) {
	env := newChainingEnv(t)
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSource(&CredSource{Name: "secretsource", Type: "secretsrc",
		Config: NewConfig(map[string]string{"vault_address": "https://vault.internal:8200", "secret_id": "sid-1"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), env.secretDriver.mintCalls.Load())

	// A routine source rotation: same address, new proof.
	env.store.AddSource(&CredSource{Name: "secretsource", Type: "secretsrc",
		Config: NewConfig(map[string]string{"vault_address": "https://vault.internal:8200", "secret_id": "sid-2"})})

	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(),
		"rotating the source's own credential reaches the same secret in the same place")
}

// TestChaining_EditingPassThroughSpecMaterialInvalidates is the sharpest form of the
// defect. Several drivers vend the referenced spec's config as the credential itself —
// the local driver returns spec.Config wholesale, a static api-key spec returns its
// api_key, a github PAT spec its token. Replacing a leaked value there changes what the
// fetch returns, so the key has to move: nothing downstream will reject the old value
// (these drivers validate nothing), so no retry can rescue it and the leaked credential
// would be handed out for the rest of the TTL.
func TestChaining_EditingPassThroughSpecMaterialInvalidates(t *testing.T) {
	env := newChainingEnv(t)
	// The referenced spec's own config carries the material, under the conventional name.
	env.secretDriver.mintFunc = func(_ context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": spec.Config.Get("api_key")}, nil, 0, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "secret-spec", Type: TypeVaultToken, Source: "secretsource",
		Config: NewConfig(map[string]string{"api_key": "key-v1"})})

	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	cred, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, "consumer-token:key-v1", cred.Data["token"])

	// The key leaks; the operator replaces it in place.
	env.store.AddSpec(&CredSpec{Name: "secret-spec", Type: TypeVaultToken, Source: "secretsource",
		Config: NewConfig(map[string]string{"api_key": "key-v2"})})

	cred, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, "consumer-token:key-v2", cred.Data["token"],
		"the replaced credential must be the one vended, not the leaked one it replaced")
}

// TestChaining_RetryEvictsStaleCachedSecret: when a cached secret is rejected downstream
// (ErrChainedSecretRejected), the manager evicts it and retries once with a fresh fetch.
func TestChaining_RetryEvictsStaleCachedSecret(t *testing.T) {
	env := newChainingEnv(t)
	// Secret driver returns "v1" first, "v2" after (a rotation at the source).
	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		n := fetches.Add(1)
		val := "v1"
		if n > 1 {
			val = "v2"
		}
		return map[string]interface{}{"token": val}, nil, 0, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")

	// Prime the cache with "v1".
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// Now "v1" is stale: reject it downstream. A second consumer (outer miss) hits the
	// cached "v1", is rejected, evicts + re-fetches "v2", and succeeds.
	env.consumerDriver.rejectIf = func(m SecretMaterial) bool { return m.Secret() == "v1" }
	cred, err := env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load(), "stale cached secret evicted and re-fetched once")
	assert.Equal(t, "consumer-token:v2", cred.Data["token"], "retry minted from the fresh secret")
}

// TestChaining_NoRetryWhenSecretFresh: with caching off (ttl<=0) a downstream rejection
// is NOT retried — the just-fetched secret can't be stale, so re-fetching is pointless.
func TestChaining_NoRetryWhenSecretFresh(t *testing.T) {
	env := newChainingEnv(t)
	env.consumerDriver.rejectIf = func(SecretMaterial) bool { return true } // always reject
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})}) // no secret_cache_ttl

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrChainedSecretRejected)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "no cache -> no retry (secret fetched once)")
	assert.Equal(t, int32(1), env.consumerDriver.mintFromCalls.Load(), "mint attempted once, not retried")
}

// TestChaining_NoRetryOnFreshFetchWithTTL: even with caching ON, a rejection of a
// freshly fetched secret (a cache MISS, fromCache=false) is not retried — only a cached
// (potentially stale) secret is. Guards the fromCache gate.
func TestChaining_NoRetryOnFreshFetchWithTTL(t *testing.T) {
	env := newChainingEnv(t)
	env.consumerDriver.rejectIf = func(SecretMaterial) bool { return true }
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrChainedSecretRejected)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "fresh (miss) secret not retried, even with ttl>0")
	assert.Equal(t, int32(1), env.consumerDriver.mintFromCalls.Load(), "mint attempted once")
}

// TestChaining_CacheTTLSourceLevel: a source-level secret_cache_ttl enables caching for
// its consumer specs (no spec-level TTL), resolved spec-then-source.
func TestChaining_CacheTTLSourceLevel(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSource(&CredSource{Name: "consumersource-cached", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretCacheTTL: "30m"})})
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource-cached",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource-cached",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "source-level secret_cache_ttl caches")
}

// TestChaining_CacheTTLSpecOptOut: a spec-level secret_cache_ttl "0" opts OUT of a
// source-level TTL (presence wins), so the secret is fetched every time.
func TestChaining_CacheTTLSpecOptOut(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSource(&CredSource{Name: "consumersource-cached", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretCacheTTL: "30m"})})
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource-cached",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "0"})})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource-cached",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "0"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(), "spec-level 0 opts out of source TTL")
}

// --- Source modifiers describe the source's own reference ---
//
// secret_field and secret_cache_ttl are not peers of secret_spec: they say how to
// read and cache one payload. A source that chains a secret of its own has written
// them for THAT payload, so a spec that overrides the reference must not inherit
// them — the field would name a key its payload lacks, and the TTL would cache a
// secret whose owner never opted in.

func TestChaining_SourceSecretFieldNotInheritedAcrossReferences(t *testing.T) {
	env := newChainingEnv(t)

	// A second secret spec, with a differently-shaped payload from the source's.
	env.store.AddSource(&CredSource{Name: "secretsource2", Type: "secretsrc", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "other-secret-spec", Type: TypeVaultToken, Source: "secretsource2",
		Config: NewConfig(map[string]string{})})
	env.secretDriver.mintFunc = func(_ context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		if spec.Name == "other-secret-spec" {
			return map[string]interface{}{"token": "OTHER-SECRET"}, nil, 0, "", nil
		}
		return map[string]interface{}{"private_key": "PEM", "app_id": "42"}, nil, 0, "", nil
	}

	// The source chains a multi-key payload and needs secret_field to pick from it.
	env.store.AddSource(&CredSource{Name: "consumersource-chained", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretField: "private_key"})})
	// The spec overrides the reference with a payload that has no private_key.
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "other-secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)

	assert.NotEqual(t, "private_key", env.consumerDriver.lastMaterial.Field,
		"the source's field describes the source's payload, not this spec's")
	assert.Equal(t, "OTHER-SECRET", env.consumerDriver.lastMaterial.Secret(),
		"resolution falls through to single-key auto-detect on the spec's own payload")
}

// TestChaining_InheritedFieldOnMultiKeyPayloadIsTheReportedSymptom covers the shape
// operators actually hit: the spec's payload has several keys, so auto-detect cannot
// rescue an inherited field that names none of them. Before the fix the consumer was
// handed Field="private_key" against a payload without it — the "secret_field is
// empty or absent" report, citing a field the spec's operator never set.
func TestChaining_InheritedFieldOnMultiKeyPayloadIsTheReportedSymptom(t *testing.T) {
	env := newChainingEnv(t)

	env.store.AddSource(&CredSource{Name: "secretsource2", Type: "secretsrc", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "other-secret-spec", Type: TypeVaultToken, Source: "secretsource2",
		Config: NewConfig(map[string]string{})})
	env.secretDriver.mintFunc = func(_ context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		if spec.Name == "other-secret-spec" {
			return map[string]interface{}{"token": "T", "expires": "later"}, nil, 0, "", nil
		}
		return map[string]interface{}{"private_key": "PEM", "app_id": "42"}, nil, 0, "", nil
	}

	env.store.AddSource(&CredSource{Name: "consumersource-chained", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretField: "private_key"})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "other-secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)

	assert.Empty(t, env.consumerDriver.lastMaterial.Field,
		"no field resolves: the source's names another payload's key, and a multi-key payload cannot auto-detect")
	assert.Equal(t, "T", env.consumerDriver.lastMaterial.Data["token"],
		"the whole payload still reaches the consumer to read by name")
}

// TestChaining_SourceModifiersApplyWhenSpecRestatesTheReference: restating the
// source's reference names the same payload, so the source's modifiers still
// describe it. A redundant but truthful config must not lose them.
func TestChaining_SourceModifiersApplyWhenSpecRestatesTheReference(t *testing.T) {
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"alpha": "A", "beta": "B"}, nil, 0, "", nil
	}
	env.store.AddSource(&CredSource{Name: "consumersource-chained", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretField: "beta", ConfigSecretCacheTTL: "30m"})})
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	assert.Equal(t, "B", env.consumerDriver.lastMaterial.Secret(), "the source's field still selects")

	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), env.secretDriver.mintCalls.Load(), "the source's TTL still caches")
}

func TestChaining_SourceSecretFieldStillInheritedAsADefault(t *testing.T) {
	// A source with no reference of its own has no rival payload: its secret_field
	// can only be a default for whatever its specs reference, so it still applies.
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"alpha": "A", "beta": "B"}, nil, 0, "", nil
	}
	env.store.AddSource(&CredSource{Name: "consumersource-field", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretField: "beta"})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource-field",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, "B", env.consumerDriver.lastMaterial.Secret())
}

func TestChaining_SourceCacheTTLNotInheritedAcrossReferences(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSource(&CredSource{Name: "secretsource2", Type: "secretsrc", Config: NewConfig(map[string]string{})})
	env.store.AddSpec(&CredSpec{Name: "other-secret-spec", Type: TypeVaultToken, Source: "secretsource2",
		Config: NewConfig(map[string]string{})})

	// The source caches its own chained secret for 30m. Two specs override the
	// reference; their payload must not inherit that policy.
	env.store.AddSource(&CredSource{Name: "consumersource-chained", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"})})
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "other-secret-spec"})})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "other-secret-spec"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, caller, "consumer2", nil)
	require.NoError(t, err)

	assert.Equal(t, int32(2), env.secretDriver.mintCalls.Load(),
		"the spec's payload is fetched per mint — the documented default — not cached under the source's policy")
}

func TestChaining_SpecFieldStillOverridesForASourceReference(t *testing.T) {
	// The coherent case: the source names the payload, the spec refines which key to
	// read out of it. Both concern the same payload, so this keeps working.
	env := newChainingEnv(t)
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"alpha": "A", "beta": "B"}, nil, 0, "", nil
	}
	env.store.AddSource(&CredSource{Name: "consumersource-chained", Type: "consumersrc",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretField: "alpha"})})
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource-chained",
		Config: NewConfig(map[string]string{ConfigSecretField: "beta"})})

	ctx := createNamespaceContext()
	_, err := env.manager.IssueCredential(ctx, chainCaller("tokA"), "consumer", nil)
	require.NoError(t, err)
	assert.Equal(t, "B", env.consumerDriver.lastMaterial.Secret())
}

// TestChaining_CacheIsolatesPerRole: one principal authenticating under two roles
// must not share a cached secret, even though everything else about its identity
// matches.
//
// This is the cache that shares a fetch across an agent's sessions rather than
// asking the store again, so "agent identity" has to mean everything the store was
// shown. The assertion asserts warden_role and a downstream is invited to authorize
// on it, so the answer can differ per role — and the second role would otherwise
// receive a secret fetched under the first's authorization without the store ever
// being asked. Core folds the role into the cache identity for exactly this; here
// that shows up as the differing identity the two callers carry.
func TestChaining_CacheIsolatesPerRole(t *testing.T) {
	env := newChainingEnv(t)
	env.store.AddSpec(&CredSpec{Name: "exchange-secret", Type: TypeVaultToken, Source: "exchangesource", Config: NewConfig(map[string]string{})})
	cfg := map[string]string{ConfigSecretSpec: "exchange-secret", ConfigSecretCacheTTL: "30m"}
	env.store.AddSpec(&CredSpec{Name: "consumer1", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	env.store.AddSpec(&CredSpec{Name: "consumer2", Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})

	ctx := createNamespaceContext()

	// The identities differ only by the role fragment core appends — same subject,
	// same audience, same everything else.
	const subject = "wid:ns1:auth_jwt_1:bot\x00https://sts.example/aud"
	reader := exchangeChainCaller("tokReader", subject+"\x00role=reader", "", nil)
	writer := exchangeChainCaller("tokWriter", subject+"\x00role=writer", "", nil)

	_, err := env.manager.IssueCredential(ctx, reader, "consumer1", nil)
	require.NoError(t, err)
	_, err = env.manager.IssueCredential(ctx, writer, "consumer2", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(),
		"a second role must fetch its own secret, not inherit the first role's")

	// The same role across sessions still shares — dropping that would trade this
	// bug for the loss of the cross-session sharing the cache exists to provide.
	_, err = env.manager.IssueCredential(ctx, exchangeChainCaller("tokReader2", subject+"\x00role=reader", "", nil), "consumer1", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), env.exchangeDriver.mintCalls.Load(),
		"one role across two sessions must still share its cached secret")
}

// TestChaining_ResolvesEachSourceOnce asserts that a chained issuance reads each
// source it needs exactly once.
//
// Every helper that wanted a source-level value used to ask the store again: the
// chaining reference, then the cache TTL, then the secret field. Three reads of the
// consuming source per issuance. That was not just repeated work — the store's cache
// has no TTL, discards the return of its Set, and may reject or evict at any moment,
// so those reads could return different objects with no rotation running, and a spec
// could be routed as chained against one generation of its source while its cache
// policy and secret field came from another.
func TestChaining_ResolvesEachSourceOnce(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()

	env.store.AddSpec(&CredSpec{
		Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec"}),
	})

	ctx := createNamespaceContext()
	env.store.resetSourceReads()

	cred, err := env.manager.IssueCredential(ctx, chainCaller("tok"), "consumer", nil)
	require.NoError(t, err)
	require.NotNil(t, cred)

	// One for the consuming pair, one for the referenced pair — the two the issuance
	// genuinely needs — plus the read each driver build pairs with a generation so it
	// can refuse to install a driver built from config that went stale mid-build.
	assert.LessOrEqual(t, env.store.sourceReadCount("consumersource"), 2,
		"the consuming source must be resolved once for the request, not once per helper")
	assert.LessOrEqual(t, env.store.sourceReadCount("secretsource"), 2,
		"the referenced spec's source must be resolved once for the request")
}

// With the secret cache on, the referenced pair is read to key the entry, and the
// fetch mints from that same pair rather than reading it again.
func TestChaining_CachedFetchResolvesTheReferencedSourceOnce(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()

	env.store.AddSpec(&CredSpec{
		Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}),
	})

	ctx := createNamespaceContext()
	env.store.resetSourceReads()

	_, err := env.manager.IssueCredential(ctx, chainCaller("tok"), "consumer", nil)
	require.NoError(t, err)

	// One to key the entry, plus the driver build's generation read.
	assert.LessOrEqual(t, env.store.sourceReadCount("secretsource"), 2,
		"the fetch must mint from the pair that keyed the entry, not resolve it again")
}

// secretCacheKeyFor is the chained-secret cache key a plain (non-exchange) consumer
// of secret-spec uses for caller.
func secretCacheKeyFor(t *testing.T, env *chainingEnv, caller Caller) string {
	t.Helper()
	ctx := createNamespaceContext()
	specB, err := env.store.GetSpec(ctx, "secret-spec")
	require.NoError(t, err)
	srcB, err := env.store.GetSource(ctx, specB.Source)
	require.NoError(t, err)
	key := chainedSecretCacheKey("test-namespace-id", "secret-spec", chainedSpecFingerprint(specB, srcB), caller, chainInputs())
	require.NotEmpty(t, key)
	return key
}

// Consumers of one secret share its entry but may each set their own
// secret_cache_ttl. An entry older than a consumer's ttl is not served to it — not
// at the hit, and not by the flight it then starts, which finds the same entry.
// A consumer whose ttl it is within still gets it.
func TestChaining_CachedSecretIsFreshPerConsumer(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()
	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		return map[string]interface{}{"token": fmt.Sprintf("v%d", fetches.Add(1))}, nil, 0, "", nil
	}
	env.store.AddSpec(&CredSpec{Name: "patient", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"})})
	env.store.AddSpec(&CredSpec{Name: "strict", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "5m"})})

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	_, err := env.manager.IssueCredential(ctx, caller, "patient", nil)
	require.NoError(t, err)
	require.Equal(t, int32(1), fetches.Load())

	// Age the entry ten minutes: inside patient's 30m, past strict's 5m.
	key := secretCacheKeyFor(t, env, caller)
	cs, ok := env.manager.secretCache.Get(key)
	require.True(t, ok)
	cs.IssuedAt = cs.IssuedAt.Add(-10 * time.Minute)
	env.manager.secretCache.SetWithTTL(key, cs, 1, time.Hour)
	env.manager.secretCache.Wait()

	cred, err := env.manager.IssueCredential(ctx, caller, "strict", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load(), "an entry older than the consumer's ttl is fetched again")
	assert.Equal(t, "consumer-token:v2", cred.Data["token"])

	// patient's own credential is cached; a new session of it reads the entry, now v2.
	cred, err = env.manager.IssueCredential(ctx, chainCaller("tokA-2"), "patient", nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), fetches.Load(), "an entry within the consumer's ttl is served")
	assert.Equal(t, "consumer-token:v2", cred.Data["token"])
}

// A referenced spec resolving no exchange inputs is not minted as the caller —
// config drift past the store's rules. Its secret would be fetched and cached with
// no caller identity, so the chain fails before anything is minted.
func TestChaining_NoCallerInputsFailsClosed(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()
	env.store.AddSpec(&CredSpec{Name: "consumer", Type: TypeVaultToken, Source: "consumersource",
		Config: NewConfig(map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"})})

	caller := Caller{
		TokenID:  "tok",
		TokenTTL: time.Hour,
		ResolveInputs: func(context.Context, string) (*ExchangeInputs, error) {
			return nil, nil
		},
	}
	_, err := env.manager.IssueCredential(createNamespaceContext(), caller, "consumer", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not minted as the caller")
	assert.Equal(t, int32(0), env.secretDriver.mintCalls.Load(), "the secret is not fetched")
	assert.Equal(t, int32(0), env.consumerDriver.mintFromCalls.Load(), "the consumer is not minted")
}

// An invalidation refuses only the fetches of its own key that started before it,
// and its marker is dropped once no fetch could still be running.
func TestChaining_InvalidationIsPerKey(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()
	m := env.manager
	cs := chainedSecret{Data: map[string]string{"token": "x"}, IssuedAt: time.Now()}
	cached := func(key string) bool { _, ok := m.secretCache.Get(key); return ok }

	startedAt := time.Now()
	m.invalidateChainedSecret("stale")

	m.storeChainedSecret("other", startedAt, cs, time.Hour)
	assert.True(t, cached("other"), "another key's invalidation must not stop this one being cached")

	m.storeChainedSecret("stale", startedAt, cs, time.Hour)
	assert.False(t, cached("stale"), "a fetch that started before the invalidation must not be stored")

	m.storeChainedSecret("stale", time.Now(), cs, time.Hour)
	assert.True(t, cached("stale"), "a fetch that started after it is stored")

	// A marker older than any fetch can run is dropped on the next invalidation.
	m.secretMu.Lock()
	m.secretInvalidated["ancient"] = time.Now().Add(-2 * m.issuanceTimeout)
	m.secretMu.Unlock()
	m.invalidateChainedSecret("stale")
	m.secretMu.Lock()
	_, kept := m.secretInvalidated["ancient"]
	m.secretMu.Unlock()
	assert.False(t, kept)
}

// A fetch evicted for a stale secret can still finish after the retry has stored
// the fresh value. It must not overwrite it.
func TestChaining_EvictedFetchDoesNotOverwriteTheRetry(t *testing.T) {
	env := newChainingEnv(t)
	defer env.manager.Stop()

	arrived := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	openGate := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(openGate)

	var fetches atomic.Int32
	env.secretDriver.mintFunc = func(_ context.Context, _ *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
		if fetches.Add(1) == 1 {
			close(arrived)
			<-release
			return map[string]interface{}{"token": "stale"}, nil, 0, "", nil
		}
		return map[string]interface{}{"token": "fresh"}, nil, 0, "", nil
	}
	cfg := map[string]string{ConfigSecretSpec: "secret-spec", ConfigSecretCacheTTL: "30m"}
	for _, name := range []string{"first", "retry", "later"} {
		env.store.AddSpec(&CredSpec{Name: name, Type: TypeVaultToken, Source: "consumersource", Config: NewConfig(cfg)})
	}

	ctx := createNamespaceContext()
	caller := chainCaller("tokA")
	firstDone := make(chan error, 1)
	go func() {
		_, err := env.manager.IssueCredential(ctx, caller, "first", nil)
		firstDone <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the first fetch")
	}

	// The secret is found stale while the first fetch is still out: evict, and let a
	// retry fetch and store the fresh value.
	env.manager.invalidateChainedSecret(secretCacheKeyFor(t, env, caller))
	cred, err := env.manager.IssueCredential(ctx, caller, "retry", nil)
	require.NoError(t, err)
	require.Equal(t, "consumer-token:fresh", cred.Data["token"])

	// Now the evicted fetch finishes.
	openGate()
	select {
	case err := <-firstDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the first issuance")
	}

	cred, err = env.manager.IssueCredential(ctx, caller, "later", nil)
	require.NoError(t, err)
	assert.Equal(t, "consumer-token:fresh", cred.Data["token"], "the evicted fetch must not overwrite the retry's value")
	assert.Equal(t, int32(2), fetches.Load())
}
