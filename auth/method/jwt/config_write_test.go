package jwt

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
)

// failingStorage refuses every write.
type failingStorage struct{ *inmemStorage }

func (failingStorage) Put(context.Context, *sdklogical.StorageEntry) error {
	return errors.New("storage unavailable")
}

func writeConfig(b *jwtAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

// replaceConfig is writeConfig with Replace set, as the bootstrap's writes are.
func replaceConfig(b *jwtAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{Replace: true},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

func readConfig(t *testing.T, b *jwtAuthBackend) map[string]any {
	t.Helper()
	resp, err := b.handleConfigRead(context.Background(), &logical.Request{},
		&framework.FieldData{Raw: map[string]any{}, Schema: b.pathConfig().Fields})
	require.NoError(t, err)
	return resp.Data
}

// A replace write starts from an empty config: the mount reads as a fresh
// mount given the same write, whatever the earlier write set. A write without
// Replace still merges onto the stored config.
func TestConfigWrite_Replace(t *testing.T) {
	_, pemStr := genTestPubKeyPEM(t, "RSA")
	all := map[string]any{
		"jwt_validation_pubkeys": []string{pemStr}, "bound_issuer": "https://issuer.example.com",
		"bound_audiences": []string{"warden"}, "bound_subject": "repo:acme/x", "bound_claims": map[string]any{"env": "prod"},
		"user_claim": "email", "token_ttl": "30m", "max_age": "10m",
		"facts": map[string]any{"repository": "repo"}, "alias_name_source": "repo",
	}
	subset := map[string]any{"jwt_validation_pubkeys": []string{pemStr}, "bound_audiences": []string{"warden"}}

	b, _ := createTestBackendWithStorage(t)
	require.Equal(t, http.StatusOK, writeConfig(b, all).StatusCode)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"bound_subject": "repo:acme/y"}).StatusCode)
	assert.Equal(t, "https://issuer.example.com", readConfig(t, b)["bound_issuer"], "a write without Replace merges")

	require.Equal(t, http.StatusOK, replaceConfig(b, subset).StatusCode)
	fresh, _ := createTestBackendWithStorage(t)
	require.Equal(t, http.StatusOK, writeConfig(fresh, subset).StatusCode)
	assert.Equal(t, readConfig(t, fresh), readConfig(t, b))
}

// The description agrees with the backend: its config fields are the live
// config path's, its sensitive fields what the backend masks, its alias
// policy and built-in facts the ones its facts compile under, its pin fields
// fields of its config, and its stored config key where a write stores it.
func TestDescription(t *testing.T) {
	b, ctx := createTestBackendWithStorage(t)
	d := Description()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(b.pathConfig().Fields)), slices.Collect(maps.Keys(d.ConfigFields)))
	assert.Empty(t, d.SensitiveFields)
	assert.Equal(t, d.SensitiveFields, b.SensitiveConfigFields())
	assert.Equal(t, jwtAliasPolicy, d.AliasPolicy)
	assert.Equal(t, jwtBuiltinFacts(), d.BuiltinFacts)
	_, raw := any(b).(logical.CredentialFormatProvider)
	assert.True(t, raw)
	assert.Equal(t, raw, d.TakesRawCredential)
	assert.ElementsMatch(t, []string{"bound_issuer", "bound_audiences", "max_age", "token_ttl"}, d.PinFields)
	for _, f := range d.PinFields {
		assert.Contains(t, d.ConfigFields, f)
	}
	assert.Equal(t, []string{"sub"}, d.SingleWorkloadAliases)
	assert.False(t, d.PeopleOnly)
	assert.True(t, d.ConfigDecidesAdmission)
	assert.False(t, d.ProvesKey, "a bearer token proves no key")

	_, pemStr := genTestPubKeyPEM(t, "RSA")
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
		"jwt_validation_pubkeys": []string{pemStr}, "bound_audiences": []string{"warden"},
	}).StatusCode)
	entry, err := b.storageView.Get(ctx, d.StoredConfigKey)
	require.NoError(t, err)
	assert.NotNil(t, entry, "the config write stores its config at StoredConfigKey")
}

// A write that cannot be persisted is not installed either: tokens keep being
// validated against what storage holds. Before, the new config — bound
// issuer, key set and all — was live by the time the storage write failed.
func TestConfigWrite_UnpersistedWriteNotApplied(t *testing.T) {
	_, pemStr := genTestPubKeyPEM(t, "RSA")
	b, _ := createTestBackendWithStorage(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
		"jwt_validation_pubkeys": []string{pemStr}, "bound_issuer": "https://issuer.example.com",
		"bound_audiences": []string{"warden"},
	}).StatusCode)
	before := b.config
	b.storageView = failingStorage{newInmemStorage()}

	resp := writeConfig(b, map[string]any{"bound_issuer": "https://other.example.com"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Same(t, before, b.config, "an unpersisted write must not have been installed")
}

// Two partial writes racing each merge onto the configuration the other left,
// so neither loses the other's key. Before, both could merge onto the same
// snapshot and the second to install undid the first.
func TestConfigWrite_ConcurrentPartialWritesKeepEveryKey(t *testing.T) {
	_, pemStr := genTestPubKeyPEM(t, "RSA")
	for i := 0; i < 50; i++ {
		b, _ := createTestBackendWithStorage(t)
		require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
			"jwt_validation_pubkeys": []string{pemStr},
			"bound_audiences":        []string{"warden"},
		}).StatusCode)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"user_claim": "email"})
		}()
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"bound_issuer": "https://issuer.example.com"})
		}()
		close(start)
		wg.Wait()

		require.Equal(t, "email", b.config.UserClaim, "iteration %d lost the user_claim write", i)
		require.Equal(t, "https://issuer.example.com", b.config.BoundIssuer, "iteration %d lost the bound_issuer write", i)
	}
}
