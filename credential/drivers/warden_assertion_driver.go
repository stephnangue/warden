package drivers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logger"
)

// Compile-time interface assertions
var _ credential.SourceDriver = (*WardenAssertionDriver)(nil)
var _ credential.ExchangeMinter = (*WardenAssertionDriver)(nil)
var _ credential.RotationConfigValidator = (*WardenAssertionDriverFactory)(nil)

// WardenAssertionDriver serves the JWT Warden signs for the caller as the
// credential itself, for an upstream that verifies such a JWT on its own. It
// exchanges nothing, so it makes no network call. It has no fields: concurrent
// mints share nothing.
type WardenAssertionDriver struct{}

// WardenAssertionDriverFactory creates WardenAssertionDriver instances.
type WardenAssertionDriverFactory struct{}

// Type returns the source type this factory builds drivers for.
func (f *WardenAssertionDriverFactory) Type() string {
	return credential.SourceTypeWardenAssertion
}

// ValidateConfig refuses any key. The source holds nothing, so a key set on it
// would be read by nothing, an audience above all: each spec names its own.
func (f *WardenAssertionDriverFactory) ValidateConfig(config credential.Config) error {
	var set []string
	for key, value := range config.All() {
		if value != "" {
			set = append(set, key)
		}
	}
	if len(set) == 0 {
		return nil
	}
	slices.Sort(set)
	return fmt.Errorf("a warden_assertion source takes no config: it holds nothing, and each spec names its own '%s' (got %s)",
		credential.ConfigAssertionAudience, strings.Join(set, ", "))
}

// ValidateRotationConfig refuses a rotation_period on any config.
func (f *WardenAssertionDriverFactory) ValidateRotationConfig(_ credential.Config) error {
	return errors.New("it holds no secret to rotate")
}

// SensitiveConfigFields returns nothing: the source takes no config.
func (f *WardenAssertionDriverFactory) SensitiveConfigFields() []string {
	return nil
}

// StoredSecrets reports nothing: the source takes no config.
func (f *WardenAssertionDriverFactory) StoredSecrets(_ credential.Config) []string {
	return nil
}

// InferCredentialType returns oauth_bearer_token, the only type the source yields.
func (f *WardenAssertionDriverFactory) InferCredentialType(_ credential.Config) (string, error) {
	return credential.TypeOAuthBearerToken, nil
}

// Create instantiates a new WardenAssertionDriver.
func (f *WardenAssertionDriverFactory) Create(_ credential.Config, _ *logger.GatedLogger) (credential.SourceDriver, error) {
	return &WardenAssertionDriver{}, nil
}

// Type returns the driver type.
func (d *WardenAssertionDriver) Type() string {
	return credential.SourceTypeWardenAssertion
}

// MintCredential always fails: there is no JWT to serve without a caller to sign
// it for. Every spec on this source sets subject_token_source, which routes it
// through MintCredentialWithExchange, so reaching here means one did not.
func (d *WardenAssertionDriver) MintCredential(_ context.Context, _ *credential.CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	return nil, nil, 0, "", fmt.Errorf("warden_assertion: a JWT is signed for a caller only; set %s=%s on the spec",
		credential.ConfigSubjectTokenSource, credential.SourceWardenIdentity)
}

// MintCredentialWithExchange returns the JWT Warden just signed for the caller,
// on a lease that ends when the JWT expires. The credential cache drops an entry
// a little before its lease ends, so no request is sent with an expired one.
//
// The caller's own token is refused here too, and not only when the spec is
// written: only a JWT Warden signs comes with a SubjectCacheIdentity.
func (d *WardenAssertionDriver) MintCredentialWithExchange(_ context.Context, _ *credential.CredSpec, inputs *credential.ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if inputs == nil || inputs.SubjectToken == "" {
		return nil, nil, 0, "", errors.New("warden_assertion: no signed JWT in the exchange inputs")
	}
	if inputs.SubjectCacheIdentity == "" || inputs.ActorToken != "" {
		return nil, nil, 0, "", errors.New("warden_assertion: only a JWT Warden signs is served, alone: the exchange inputs hold another token")
	}
	claims := unverifiedJWTClaims(inputs.SubjectToken)
	expiry, ok := jwtExpiry(claims)
	lease := time.Until(expiry)
	if !ok || lease <= 0 {
		return nil, nil, 0, "", errors.New("warden_assertion: the signed JWT carries no usable exp")
	}

	metadata := map[string]interface{}{
		"expiration": expiry.UTC().Format(time.RFC3339),
	}
	for name, claim := range map[string]string{"subject": "sub", "audience": "aud"} {
		if v, ok := claims[claim].(string); ok && v != "" {
			metadata[name] = v
		}
	}
	return map[string]interface{}{"api_key": inputs.SubjectToken}, metadata, lease, "", nil
}

// jwtExpiry returns the time in claims' exp, and false when there is none or it
// is no whole number of seconds a float64 holds exactly.
func jwtExpiry(claims map[string]interface{}) (time.Time, bool) {
	exp, ok := claims["exp"].(float64)
	if !ok || exp <= 0 || exp > 1<<53 {
		return time.Time{}, false
	}
	return time.Unix(int64(exp), 0), true
}

// Revoke is a no-op: a signed JWT is good until it expires, and none is issued
// with a lease ID.
func (d *WardenAssertionDriver) Revoke(_ context.Context, _ string) error {
	return nil
}

// Cleanup has nothing to release.
func (d *WardenAssertionDriver) Cleanup(_ context.Context) error {
	return nil
}
