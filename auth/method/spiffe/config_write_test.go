package spiffe

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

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

func writeConfig(b *spiffeAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

// replaceConfig is writeConfig with Replace set, as the bootstrap's writes are.
func replaceConfig(b *spiffeAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{Replace: true},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

func readConfig(t *testing.T, b *spiffeAuthBackend) map[string]any {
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
	all := map[string]any{"token_ttl": "30m", "bound_audiences": "warden,other", "max_age": "10m",
		"facts": map[string]any{"trust_domain": "domain"}}
	subset := map[string]any{"bound_audiences": "warden"}

	b, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, all).StatusCode)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"token_ttl": "20m"}).StatusCode)
	assert.Equal(t, "10m0s", readConfig(t, b)["max_age"], "a write without Replace merges")

	require.Equal(t, http.StatusOK, replaceConfig(b, subset).StatusCode)
	fresh, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(fresh, subset).StatusCode)
	assert.Equal(t, readConfig(t, fresh), readConfig(t, b))
}

// The description agrees with the backend: its config fields are the live
// config path's, it masks nothing, its alias policy (fixed to the SPIFFE ID)
// and built-in facts are the ones its facts compile under, and the config
// alone doesn't decide whom it admits: its trust domains live elsewhere.
func TestDescription(t *testing.T) {
	b, ctx := createTestBackend(t)
	d := Description()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(b.pathConfig().Fields)), slices.Collect(maps.Keys(d.ConfigFields)))
	assert.Empty(t, d.SensitiveFields)
	assert.Equal(t, d.SensitiveFields, b.SensitiveConfigFields())
	assert.Equal(t, spiffeAliasPolicy, d.AliasPolicy)
	assert.Equal(t, spiffeBuiltinFacts(), d.BuiltinFacts)
	_, raw := any(b).(logical.CredentialFormatProvider)
	assert.True(t, raw)
	assert.Equal(t, raw, d.TakesRawCredential)
	assert.False(t, d.ConfigDecidesAdmission)
	assert.False(t, d.PeopleOnly)
	assert.True(t, d.ProvesKey, "an X.509-SVID from the TLS handshake proves its key")
	assert.Equal(t, []string{factSPIFFEID}, d.SingleWorkloadAliases)

	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"bound_audiences": "warden"}).StatusCode)
	entry, err := b.storageView.Get(ctx, d.StoredConfigKey)
	require.NoError(t, err)
	assert.NotNil(t, entry, "the config write stores its config at StoredConfigKey")
}

// An SVID's alias is always its SPIFFE ID: a mount with no config names it,
// and a write setting alias_name_source is refused, whatever it names.
func TestConfigWrite_AliasNameSourceFixed(t *testing.T) {
	b, _ := createTestBackend(t)
	assert.Equal(t, factSPIFFEID, b.mountFacts.Load().AliasSource, "an unconfigured mount")
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"bound_audiences": "warden"}).StatusCode)
	assert.Equal(t, factSPIFFEID, b.mountFacts.Load().AliasSource)

	for _, v := range []string{"spiffe_id", "path"} {
		resp := writeConfig(b, map[string]any{"alias_name_source": v})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, v)
		assert.Contains(t, resp.Err.Error(), `alias_name_source: cannot be set on this mount: the alias is always "spiffe_id"`)
	}
}

// A write that cannot be persisted is not installed either. Before, the new
// config was live by the time the storage write failed.
func TestConfigWrite_UnpersistedWriteNotApplied(t *testing.T) {
	b, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"token_ttl": 600, "bound_audiences": "warden"}).StatusCode)
	before := b.config
	b.storageView = failingStorage{newInmemStorage()}

	resp := writeConfig(b, map[string]any{"token_ttl": 900})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Same(t, before, b.config, "an unpersisted write must not have been installed")
}

// Two partial writes racing each merge onto the configuration the other left,
// so neither loses the other's key. Before, both could merge onto the same
// snapshot and the second to install undid the first.
func TestConfigWrite_ConcurrentPartialWritesKeepEveryKey(t *testing.T) {
	for i := 0; i < 50; i++ {
		b, _ := createTestBackend(t)
		require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"bound_audiences": "warden"}).StatusCode)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"max_age": 300})
		}()
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"token_ttl": 600})
		}()
		close(start)
		wg.Wait()

		require.Equal(t, 5*time.Minute, b.config.MaxAge, "iteration %d lost the max_age write", i)
		require.Equal(t, 10*time.Minute, b.config.TokenTTL, "iteration %d lost the token_ttl write", i)
	}
}
