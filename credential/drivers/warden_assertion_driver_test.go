package drivers

import (
	"context"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWardenAssertionDriverFactory_ValidateConfig(t *testing.T) {
	f := &WardenAssertionDriverFactory{}
	require.NoError(t, f.ValidateConfig(credential.NewConfig(nil)))
	require.NoError(t, f.ValidateConfig(credential.NewConfig(map[string]string{"audience": ""})), "a cleared key holds nothing")

	err := f.ValidateConfig(credential.NewConfig(map[string]string{"secret_spec": "x", "audience": "y"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "takes no config")
	assert.Contains(t, err.Error(), "each spec names its own 'assertion_audience' (got audience, secret_spec)")
	assert.NotContains(t, err.Error(), "\"y\"", "a value is not repeated")
}

func TestWardenAssertionDriverFactory_HoldsNothing(t *testing.T) {
	f := &WardenAssertionDriverFactory{}
	assert.EqualError(t, f.ValidateRotationConfig(credential.Config{}), "it holds no secret to rotate")
	assert.Empty(t, f.SensitiveConfigFields())
	assert.Empty(t, f.StoredSecrets(credential.Config{}))

	typ, err := f.InferCredentialType(credential.Config{})
	require.NoError(t, err)
	assert.Equal(t, credential.TypeOAuthBearerToken, typ)
}

// signedInputs are the inputs core makes for a JWT Warden signs.
func signedInputs(jwt string) *credential.ExchangeInputs {
	inputs := subjectInputs(jwt)
	inputs.SubjectCacheIdentity = "agent-1"
	return inputs
}

// The credential is the JWT, byte for byte, and its lease ends when it expires.
func TestWardenAssertionDriver_ServesTheJWT(t *testing.T) {
	expiry := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	jwt := makeUnsignedJWT(map[string]interface{}{
		"iss": "https://warden.example.com",
		"sub": "wid:root:auth_jwt_1:agent-1",
		"aud": "https://billing.example.com",
		"exp": expiry.Unix(),
	})

	data, metadata, lease, leaseID, err := (&WardenAssertionDriver{}).MintCredentialWithExchange(
		context.Background(), &credential.CredSpec{Name: "billing"}, signedInputs(jwt))
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"api_key": jwt}, data)
	assert.Empty(t, leaseID, "a signed JWT can't be revoked")
	assert.LessOrEqual(t, lease, 5*time.Minute)
	assert.Greater(t, lease, 5*time.Minute-5*time.Second)
	assert.False(t, time.Now().Add(lease).After(expiry.Add(time.Second)), "the lease never outlives the JWT")
	assert.Equal(t, map[string]interface{}{
		"subject":    "wid:root:auth_jwt_1:agent-1",
		"audience":   "https://billing.example.com",
		"expiration": expiry.UTC().Format(time.RFC3339),
	}, metadata, "the metadata never holds the JWT")
}

func TestWardenAssertionDriver_RefusesAnUnusableJWT(t *testing.T) {
	d := &WardenAssertionDriver{}
	valid := makeUnsignedJWT(map[string]interface{}{"exp": time.Now().Add(time.Minute).Unix()})
	withActor := signedInputs(valid)
	withActor.ActorToken = valid
	for name, inputs := range map[string]*credential.ExchangeInputs{
		"no inputs":              nil,
		"no JWT":                 signedInputs(""),
		"not a JWT":              signedInputs("opaque"),
		"no exp":                 signedInputs(makeUnsignedJWT(map[string]interface{}{"sub": "a"})),
		"expired":                signedInputs(makeUnsignedJWT(map[string]interface{}{"exp": time.Now().Add(-time.Second).Unix()})),
		"text exp":               signedInputs(makeUnsignedJWT(map[string]interface{}{"exp": "tomorrow"})),
		"huge exp":               signedInputs(makeUnsignedJWT(map[string]interface{}{"exp": 1e300})),
		"the caller's own token": subjectInputs(valid),
		"an actor beside it":     withActor,
	} {
		t.Run(name, func(t *testing.T) {
			data, _, _, _, err := d.MintCredentialWithExchange(context.Background(), &credential.CredSpec{}, inputs)
			require.Error(t, err)
			assert.Nil(t, data)
		})
	}

	_, _, _, _, err := d.MintCredential(context.Background(), &credential.CredSpec{})
	require.Error(t, err, "there is no JWT to serve without a caller")
	assert.Contains(t, err.Error(), "subject_token_source=warden_identity")
}
