package cert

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

func writeConfig(b *certAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

// replaceConfig is writeConfig with Replace set, as the bootstrap's writes are.
func replaceConfig(b *certAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{Replace: true},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

func readConfig(t *testing.T, b *certAuthBackend) map[string]any {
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
	_, _, caPEM := testCA(t)
	all := map[string]any{
		"trusted_ca_pem": caPEM, "principal_claim": "uri_san", "token_ttl": "30m", "revocation_mode": "crl",
		"crl_cache_ttl": "30m", "ocsp_timeout": "3s", "alias_name_source": "serial",
	}
	subset := map[string]any{"trusted_ca_pem": caPEM}

	b, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, all).StatusCode)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"token_ttl": "20m"}).StatusCode)
	assert.Equal(t, "crl", readConfig(t, b)["revocation_mode"], "a write without Replace merges")

	require.Equal(t, http.StatusOK, replaceConfig(b, subset).StatusCode)
	fresh, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(fresh, subset).StatusCode)
	assert.Equal(t, readConfig(t, fresh), readConfig(t, b))
}

// The description agrees with the backend: its config fields are the live
// config path's, it masks nothing (trusted_ca_pem holds public
// certificates), its alias policy and built-in facts are the ones its facts
// compile under, and its stored config key is where a write stores it.
func TestDescription(t *testing.T) {
	b, ctx := createTestBackend(t)
	d := Description()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(b.pathConfig().Fields)), slices.Collect(maps.Keys(d.ConfigFields)))
	assert.Empty(t, d.SensitiveFields)
	assert.Equal(t, d.SensitiveFields, b.SensitiveConfigFields())
	assert.Equal(t, certAliasPolicy, d.AliasPolicy)
	assert.Equal(t, certBuiltinFacts(), d.BuiltinFacts)
	_, raw := any(b).(logical.CredentialFormatProvider)
	assert.True(t, raw)
	assert.Equal(t, raw, d.TakesRawCredential)
	assert.Equal(t, []string{"trusted_ca_pem"}, d.PinFields, "without anchors a mount admits nobody")
	assert.Equal(t, []string{"cn", "uri_san", "serial"}, d.SingleWorkloadAliases)
	assert.False(t, d.PeopleOnly)
	assert.True(t, d.ConfigDecidesAdmission)
	assert.True(t, d.ProvesKey, "a certificate from the TLS handshake proves its key")

	_, _, caPEM := testCA(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"trusted_ca_pem": caPEM}).StatusCode)
	entry, err := b.storageView.Get(ctx, d.StoredConfigKey)
	require.NoError(t, err)
	assert.NotNil(t, entry, "the config write stores its config at StoredConfigKey")
}

// A write that cannot be persisted is not installed either: logins keep being
// judged by what storage holds. Before, the new config was live by the time
// the storage write failed.
func TestConfigWrite_UnpersistedWriteNotApplied(t *testing.T) {
	_, _, caPEM := testCA(t)
	b, _ := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
		"trusted_ca_pem": caPEM, "ocsp_timeout": "3s",
	}).StatusCode)
	before := b.config
	b.storageView = failingStorage{newInmemStorage()}

	resp := writeConfig(b, map[string]any{"ocsp_timeout": "4s", "revocation_mode": "crl"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Same(t, before, b.config, "an unpersisted write must not have been installed")
	assert.Nil(t, b.config.revocationChecker)
}

// Two partial writes racing each merge onto the configuration the other left,
// so neither loses the other's key. Before, both could merge onto the same
// snapshot and the second to install undid the first.
func TestConfigWrite_ConcurrentPartialWritesKeepEveryKey(t *testing.T) {
	_, _, caPEM := testCA(t)
	for i := 0; i < 50; i++ {
		b, _ := createTestBackend(t)
		require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"trusted_ca_pem": caPEM}).StatusCode)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"ocsp_timeout": "3s"})
		}()
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"principal_claim": "dns_san"})
		}()
		close(start)
		wg.Wait()

		require.Equal(t, "3s", b.config.OCSPTimeout, "iteration %d lost the ocsp_timeout write", i)
		require.Equal(t, "dns_san", b.config.PrincipalClaim, "iteration %d lost the principal_claim write", i)
	}
}

// Logins run while config writes switch revocation checking on and off; run
// under -race. Before, the revocation checker was replaced outside the lock
// that logins read it under.
func TestLogin_ConcurrentWithConfigWrites(t *testing.T) {
	caCert, caKey, caPEM := testCA(t)
	clientCert := testClientCert(t, caCert, caKey, "test-agent")
	b, ctx := createTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"trusted_ca_pem": caPEM}).StatusCode)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			mode := "none"
			if i%2 == 0 {
				mode = "crl"
			}
			writeConfig(b, map[string]any{"revocation_mode": mode})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, err := b.handleLogin(ctx,
				&logical.Request{HTTPRequest: newCertHTTPRequest(t, clientCert)},
				&framework.FieldData{Raw: map[string]any{}, Schema: b.pathLogin().Fields})
			assert.NoError(t, err)
		}
	}()
	wg.Wait()
}
