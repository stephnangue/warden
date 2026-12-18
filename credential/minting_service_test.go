package credential

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plainMintDriver implements SourceDriver only.
type plainMintDriver struct {
	mintCalled   bool
	revokeCalled bool
	leaseID      string
}

func (d *plainMintDriver) MintCredential(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mintCalled = true
	return map[string]interface{}{"k": "v"}, nil, time.Hour, d.leaseID, nil
}
func (d *plainMintDriver) Revoke(ctx context.Context, leaseID string) error {
	d.revokeCalled = true
	return nil
}
func (d *plainMintDriver) Type() string                      { return "plain" }
func (d *plainMintDriver) Cleanup(ctx context.Context) error { return nil }

// exchangeDriver implements SourceDriver and ExchangeMinter.
type exchangeDriver struct {
	plainMintDriver
	exchangeCount atomic.Int32

	// mu orders the writes of mints run at once; a test reads the fields once
	// its mints have returned.
	mu             sync.Mutex
	exchangeCalled bool
	gotInputs      *ExchangeInputs
}

func (d *exchangeDriver) MintCredentialWithExchange(ctx context.Context, spec *CredSpec, inputs *ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mu.Lock()
	d.exchangeCalled = true
	d.gotInputs = inputs
	d.mu.Unlock()
	d.exchangeCount.Add(1)
	// Return a value derived from the subject token so distinct inputs yield
	// distinguishable credential data.
	return map[string]interface{}{"username": inputs.SubjectToken, "password": "x"}, nil, time.Hour, "", nil
}

var _ ExchangeMinter = (*exchangeDriver)(nil)

func newTestMintingService() *MintingService {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	return NewMintingService(log)
}

func validExchangeInputs() *ExchangeInputs {
	return &ExchangeInputs{
		SubjectToken:     "eyJ.sub",
		SubjectTokenType: TokenTypeJWT,
	}
}

func TestMintWithCleanup_NilInputs_UsesPlainMint(t *testing.T) {
	s := newTestMintingService()
	d := &exchangeDriver{} // implements ExchangeMinter, but nil inputs must skip it
	spec := &CredSpec{Name: "s", Source: "src"}

	_, err := s.MintWithCleanup(context.Background(), d, spec, nil, MintWith{}, func(rawData, metadata map[string]interface{}, ttl time.Duration, leaseID string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !d.mintCalled {
		t.Error("expected MintCredential to be called")
	}
	if d.exchangeCalled {
		t.Error("MintCredentialWithExchange must not be called when inputs are nil")
	}
}

func TestMintWithCleanup_Inputs_UsesExchangeMint(t *testing.T) {
	s := newTestMintingService()
	d := &exchangeDriver{}
	spec := &CredSpec{Name: "s", Source: "src"}
	inputs := validExchangeInputs()

	var gotRaw map[string]interface{}
	_, err := s.MintWithCleanup(context.Background(), d, spec, nil, MintWith{Exchange: inputs}, func(rawData, metadata map[string]interface{}, ttl time.Duration, leaseID string) error {
		gotRaw = rawData
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !d.exchangeCalled {
		t.Error("expected MintCredentialWithExchange to be called")
	}
	if d.mintCalled {
		t.Error("plain MintCredential must not be called when inputs are present")
	}
	if d.gotInputs != inputs {
		t.Error("exchange inputs were not forwarded to the driver")
	}
	if gotRaw["username"] != inputs.SubjectToken {
		t.Errorf("onSuccess did not receive the exchange mint output: %v", gotRaw)
	}
}

func TestMintWithCleanup_Inputs_PlainDriver_FailsClosed(t *testing.T) {
	s := newTestMintingService()
	d := &plainMintDriver{leaseID: "lease-x"} // NOT an ExchangeMinter
	spec := &CredSpec{Name: "s", Source: "src"}

	onSuccessCalled := false
	_, err := s.MintWithCleanup(context.Background(), d, spec, nil, MintWith{Exchange: validExchangeInputs()}, func(rawData, metadata map[string]interface{}, ttl time.Duration, leaseID string) error {
		onSuccessCalled = true
		return nil
	})
	if err == nil {
		t.Fatal("expected fail-closed error for a non-ExchangeMinter driver")
	}
	if !strings.Contains(err.Error(), "does not accept token-exchange inputs") {
		t.Errorf("unexpected error text: %v", err)
	}
	if d.mintCalled {
		t.Error("plain mint must not run when inputs are present but unsupported")
	}
	if onSuccessCalled {
		t.Error("onSuccess must not run when the dispatch fails closed")
	}
	if d.revokeCalled {
		t.Error("no lease was minted, so no orphaned-lease revoke should occur")
	}
}

// userMintDriver implements SourceDriver and UserMinter, and the exchange and
// chaining interfaces too, so that a test can see which one was called.
type userMintDriver struct {
	exchangeDriver
	gotUser    atomic.Pointer[ActingUser]
	userLease  string
	userErr    error
	userCalled atomic.Int32
	onUserMint func(*ActingUser) // runs before the mint answers, when set
}

func (d *userMintDriver) MintCredentialForUser(_ context.Context, _ *CredSpec, user *ActingUser) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.userCalled.Add(1)
	d.gotUser.Store(user)
	if d.onUserMint != nil {
		d.onUserMint(user)
	}
	return map[string]interface{}{"username": user.Value}, nil, time.Hour, d.userLease, d.userErr
}

func (d *userMintDriver) MintFromSecret(context.Context, *CredSpec, SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	d.mintCalled = true
	return map[string]interface{}{"k": "v"}, nil, time.Hour, "", nil
}

var (
	_ UserMinter          = (*userMintDriver)(nil)
	_ ChainedSecretMinter = (*userMintDriver)(nil)
)

// actingSpec is a spec that acts for the user whose sub auth_jwt_users verified.
func actingSpec() *CredSpec {
	return &CredSpec{Name: "as-user", Type: TypeVaultToken, Source: "src", Config: NewConfig(map[string]string{
		DelegatedUserAuthMountKey: "auth_jwt_users",
		DelegatedUserClaimKey:     "sub",
	})}
}

func userNamed(subject string) *UserContext {
	return &UserContext{TokenID: "tok-" + subject, TokenTTL: time.Hour, Subject: subject, MountAccessor: "auth_jwt_users"}
}

// A spec that acts for a user is minted through UserMinter, with the verified
// user, and through nothing else.
func TestMintWithCleanup_ActsForUser(t *testing.T) {
	ok := func(_, _ map[string]interface{}, _ time.Duration, _ string) error { return nil }

	t.Run("the driver gets the user", func(t *testing.T) {
		d := &userMintDriver{}
		got, err := newTestMintingService().MintWithCleanup(context.Background(), d, actingSpec(), userNamed("alice"), MintWith{}, ok)
		require.NoError(t, err)
		assert.Equal(t, &ActingUser{Claim: "sub", Value: "alice", MountAccessor: "auth_jwt_users"}, got)
		assert.Same(t, got, d.gotUser.Load())
		assert.False(t, d.mintCalled)
	})

	t.Run("a spec that acts for no one ignores the user", func(t *testing.T) {
		d := &userMintDriver{}
		got, err := newTestMintingService().MintWithCleanup(context.Background(), d, &CredSpec{Name: "s"}, userNamed("alice"), MintWith{}, ok)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, d.mintCalled)
		assert.Zero(t, d.userCalled.Load())
	})

	t.Run("a driver that cannot act for a user", func(t *testing.T) {
		d := &exchangeDriver{}
		_, err := newTestMintingService().MintWithCleanup(context.Background(), d, actingSpec(), userNamed("alice"), MintWith{}, ok)
		require.ErrorContains(t, err, "does not mint credentials that act for a user")
		assert.False(t, d.mintCalled)
	})

	for name, with := range map[string]MintWith{
		"exchange": {Exchange: validExchangeInputs()},
		"secret":   {Secret: &SecretMaterial{}},
		"both":     {Exchange: validExchangeInputs(), Secret: &SecretMaterial{}},
	} {
		t.Run("refused with "+name, func(t *testing.T) {
			d := &userMintDriver{}
			_, err := newTestMintingService().MintWithCleanup(context.Background(), d, actingSpec(), userNamed("alice"), with, ok)
			require.ErrorContains(t, err, "neither token exchange nor secret_spec")
			assert.False(t, d.mintCalled)
			assert.False(t, d.exchangeCalled)
			assert.Zero(t, d.userCalled.Load())
		})
	}

	t.Run("a lease is revoked when the result is not usable", func(t *testing.T) {
		d := &userMintDriver{userLease: "lease-1"}
		got, err := newTestMintingService().MintWithCleanup(context.Background(), d, actingSpec(), userNamed("alice"), MintWith{},
			func(_, _ map[string]interface{}, _ time.Duration, _ string) error { return errors.New("unusable") })
		require.ErrorContains(t, err, "unusable")
		assert.Nil(t, got)
		assert.True(t, d.revokeCalled)
	})

	t.Run("the driver's refusal keeps its meaning", func(t *testing.T) {
		d := &userMintDriver{userErr: fmt.Errorf("no such user: %w", ErrUserNotAllowed)}
		_, err := newTestMintingService().MintWithCleanup(context.Background(), d, actingSpec(), userNamed("alice"), MintWith{}, ok)
		assert.ErrorIs(t, err, ErrUserNotAllowed)
	})
}

// Who a spec acts for is the verified user's claim, or nobody. A refusal never
// repeats the claim's value.
func TestResolveActingUser(t *testing.T) {
	byClaim := func(claim string) *CredSpec {
		spec := actingSpec()
		spec.Config = spec.Config.With(DelegatedUserClaimKey, claim)
		return spec
	}
	withClaims := func(subject, mount string, claims map[string]string) *UserContext {
		return &UserContext{Subject: subject, MountAccessor: mount, Claims: claims}
	}

	tests := []struct {
		name    string
		spec    *CredSpec
		user    *UserContext
		want    string
		wantErr error
	}{
		{"its principal", actingSpec(), userNamed("alice"), "alice", nil},
		{"a claim", byClaim("uid"), withClaims("alice", "auth_jwt_users", map[string]string{"uid": "42"}), "42", nil},
		{"sub is the principal, whatever a claim says", actingSpec(), withClaims("alice", "auth_jwt_users", map[string]string{"sub": "bob"}), "alice", nil},
		{"no user", actingSpec(), nil, "", ErrUserRequired},
		{"another mount", actingSpec(), withClaims("alice", "auth_jwt_other", nil), "", ErrUserNotAllowed},
		{"a mount whose accessor starts the same", actingSpec(), withClaims("alice", "auth_jwt_users2", nil), "", ErrUserNotAllowed},
		{"no mount", actingSpec(), withClaims("alice", "", nil), "", ErrUserNotAllowed},
		{"no such claim", byClaim("uid"), withClaims("alice", "auth_jwt_users", nil), "", ErrUserNotAllowed},
		{"an empty claim", byClaim("uid"), withClaims("alice", "auth_jwt_users", map[string]string{"uid": ""}), "", ErrUserNotAllowed},
		{"no principal", actingSpec(), withClaims("", "auth_jwt_users", nil), "", ErrUserNotAllowed},
		{"no claim named", byClaim(""), userNamed("alice"), "", ErrUserNotAllowed},
		{"an agent's subject", byClaim("uid"), withClaims(WardenSubjectPrefix+"x", "auth_jwt_users", map[string]string{"uid": "42"}), "", ErrReservedPrincipal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveActingUser(tt.spec, tt.user)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, got)
				assert.NotContains(t, err.Error(), "alice")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.Value)
			assert.True(t, got.Matches(tt.user))
		})
	}

	got, err := ResolveActingUser(&CredSpec{Name: "s", Config: NewConfig(map[string]string{DelegatedUserClaimKey: "email"})}, nil)
	assert.NoError(t, err)
	assert.Nil(t, got, "the claim alone declares nothing: another kind of spec uses the key too")
}

// stubUserFactory is a driver factory whose specs act for a user when their
// mint_method says so.
type stubUserFactory struct{ *mockSourceDriverFactory }

func (stubUserFactory) ActsForUser(specConfig Config) bool {
	return specConfig.Get("mint_method") == "as_user"
}

// What a spec declares and what its source's driver would do must agree, and a
// spec that acts for a user takes neither a fetched secret nor an exchange.
func TestValidateActingUserSpec(t *testing.T) {
	factory := stubUserFactory{newMockSourceDriverFactory("stub")}
	good := map[string]string{
		"mint_method":             "as_user",
		DelegatedUserAuthMountKey: "auth_jwt_users",
		DelegatedUserClaimKey:     "sub",
	}
	with := func(k, v string) Config { return NewConfig(good).With(k, v) }

	tests := []struct {
		name    string
		factory SourceDriverFactory
		spec    Config
		source  Config
		wantErr string
	}{
		{"agree", factory, NewConfig(good), Config{}, ""},
		{"neither", factory, NewConfig(map[string]string{"mint_method": "plain"}), Config{}, ""},
		{"neither, factory unknown", nil, Config{}, Config{}, ""},
		{"the claim without the mount is another kind of spec's", factory, NewConfig(map[string]string{DelegatedUserClaimKey: "email"}), Config{}, ""},
		{"declared, the method does not", factory, with("mint_method", "plain"), Config{}, "is not supported by this source type and mint_method"},
		{"declared, no driver does", factory.mockSourceDriverFactory, NewConfig(good), Config{}, "is not supported by this source type and mint_method"},
		{"declared, factory unknown", nil, NewConfig(good), Config{}, "is not supported by this source type and mint_method"},
		{"not declared, the method does", factory, with(DelegatedUserAuthMountKey, ""), Config{}, "'delegated_user_auth_mount' is required"},
		{"no claim", factory, with(DelegatedUserClaimKey, ""), Config{}, "'delegated_user_claim' is required"},
		{"two claims", factory, with(DelegatedUserClaimKey, "sub,email"), Config{}, "names one claim"},
		{"secret_spec on the spec", factory, with(ConfigSecretSpec, "s"), Config{}, "does not combine with 'secret_spec'"},
		{"secret_spec on the source", factory, NewConfig(good), NewConfig(map[string]string{ConfigSecretSpec: "s"}), "does not combine with 'secret_spec'"},
		{"exchange", factory, with(ConfigSubjectTokenSource, SourceWardenIdentity), Config{}, "does not combine with 'subject_token_source'"},
		{"subject none", factory, with(ConfigSubjectTokenSource, SourceNone), Config{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateActingUserSpec(tt.factory, tt.spec, tt.source)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}
