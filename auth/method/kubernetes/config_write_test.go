package kubernetes

import (
	"context"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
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

func writeConfig(b *kubernetesAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

// replaceConfig is writeConfig with Replace set, as the bootstrap's writes are.
func replaceConfig(b *kubernetesAuthBackend, raw map[string]any) *logical.Response {
	resp, _ := b.handleConfigWrite(context.Background(), &logical.Request{Replace: true},
		&framework.FieldData{Raw: raw, Schema: b.pathConfig().Fields})
	return resp
}

func readConfig(t *testing.T, b *kubernetesAuthBackend) map[string]any {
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
	all := map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true, "token_reviewer_jwt": "reviewer",
		"issuer": "https://kubernetes.default.svc", "disable_iss_validation": true, "token_ttl": "30m",
		"bound_audiences": "warden", "max_age": "10m", "alias_name_source": "service_account_uid",
	}
	subset := map[string]any{"kubernetes_host": "https://10.0.0.2:6443", "tls_skip_verify": true, "bound_audiences": "warden"}

	b, _ := newTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, all).StatusCode)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"token_ttl": "20m"}).StatusCode)
	assert.Equal(t, "https://kubernetes.default.svc", readConfig(t, b)["issuer"], "a write without Replace merges")

	require.Equal(t, http.StatusOK, replaceConfig(b, subset).StatusCode)
	fresh, _ := newTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(fresh, subset).StatusCode)
	assert.Equal(t, readConfig(t, fresh), readConfig(t, b))
}

// The description agrees with the backend: its config fields are the live
// config path's, its sensitive fields what the backend masks, its alias
// policy and built-in facts the ones its facts compile under, its pin fields
// fields of its config, and its stored config key where a write stores it.
func TestDescription(t *testing.T) {
	b, ctx := newTestBackend(t)
	d := Description()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(b.pathConfig().Fields)), slices.Collect(maps.Keys(d.ConfigFields)))
	assert.Equal(t, []string{"token_reviewer_jwt"}, d.SensitiveFields)
	assert.Equal(t, d.SensitiveFields, b.SensitiveConfigFields())
	assert.Equal(t, kubernetesAliasPolicy, d.AliasPolicy)
	assert.Equal(t, kubernetesBuiltinFacts(), d.BuiltinFacts)
	_, raw := any(b).(logical.CredentialFormatProvider)
	assert.True(t, raw)
	assert.Equal(t, raw, d.TakesRawCredential)
	assert.ElementsMatch(t, []string{"bound_audiences", "max_age", "token_ttl"}, d.PinFields)
	for _, f := range d.PinFields {
		assert.Contains(t, d.ConfigFields, f)
	}
	assert.Equal(t, []string{"username", "service_account_uid"}, d.SingleWorkloadAliases)
	assert.False(t, d.PeopleOnly)
	assert.True(t, d.ConfigDecidesAdmission)
	assert.False(t, d.ProvesKey, "a service-account token is a bearer")

	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true, "bound_audiences": "warden",
	}).StatusCode)
	entry, err := b.storageView.Get(ctx, d.StoredConfigKey)
	require.NoError(t, err)
	assert.NotNil(t, entry, "the config write stores its config at StoredConfigKey")
}

// alias_name_source on a kubernetes mount is the service account's username by
// default, or its UID; any other field is refused.
func TestConfigWrite_AliasNameSource(t *testing.T) {
	b, _ := newTestBackend(t)
	resp := writeConfig(b, map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true,
		"bound_audiences": "warden",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, factUsername, b.mountFacts.Load().AliasSource, "username by default")

	resp = writeConfig(b, map[string]any{"alias_name_source": "service_account_uid"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, factServiceAccountUID, b.mountFacts.Load().AliasSource)

	for _, bad := range []string{"service_account_name", "groups", "aud"} {
		resp = writeConfig(b, map[string]any{"alias_name_source": bad})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad)
		assert.Contains(t, resp.Err.Error(), "is not one of username, service_account_uid", bad)
	}
	assert.Equal(t, factServiceAccountUID, b.mountFacts.Load().AliasSource)
}

// PinningGaps names what a kubernetes mount's config leaves unpinned for
// holding an operator role with no key proof: the audiences, a max_age with
// token_ttl inside it, and a TokenReview channel that is authenticated. Its
// aliases always name one service account (the method refuses any other
// source), and a rule pins the alias alone.
func TestPinningGaps(t *testing.T) {
	b, _ := newTestBackend(t)
	assert.Equal(t, []string{"the mount is not configured"}, b.PinningGaps())

	resp := writeConfig(b, map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true,
		"bound_audiences": "warden",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, []string{"max_age is not set", "tls_skip_verify is on"}, b.PinningGaps())

	apiServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(apiServer.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: apiServer.Certificate().Raw}))
	resp = writeConfig(b, map[string]any{"tls_skip_verify": false, "kubernetes_ca_cert": caPEM, "max_age": "10m"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", resp.Err)
	assert.Equal(t, []string{"token_ttl (1h0m0s) is longer than max_age (10m0s)"}, b.PinningGaps())

	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{"token_ttl": "10m", "alias_name_source": "service_account_uid"}).StatusCode)
	assert.Empty(t, b.PinningGaps(), "pinned, with the UID as alias")
	assert.Nil(t, b.PinnedRuleFacts())
}

// A write that cannot be persisted is not installed either: TokenReviews keep
// going to the cluster that storage names. Before, the new config — host, TLS
// client and all — was live by the time the storage write failed.
func TestConfigWrite_UnpersistedWriteNotApplied(t *testing.T) {
	b, _ := newTestBackend(t)
	require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
		"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true,
	}).StatusCode)
	before := b.config
	b.storageView = failingStorage{newInmemStorage()}

	resp := writeConfig(b, map[string]any{"kubernetes_host": "https://10.9.9.9:6443"})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Same(t, before, b.config, "an unpersisted write must not have been installed")
}

// Two partial writes racing each merge onto the configuration the other left,
// so neither loses the other's key. Before, both could merge onto the same
// snapshot and the second to install undid the first.
func TestConfigWrite_ConcurrentPartialWritesKeepEveryKey(t *testing.T) {
	for i := 0; i < 50; i++ {
		b, _ := newTestBackend(t)
		require.Equal(t, http.StatusOK, writeConfig(b, map[string]any{
			"kubernetes_host": "https://10.0.0.1:6443", "tls_skip_verify": true,
		}).StatusCode)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"token_ttl": 1800})
		}()
		go func() {
			defer wg.Done()
			<-start
			writeConfig(b, map[string]any{"issuer": "https://kubernetes.default.svc"})
		}()
		close(start)
		wg.Wait()

		require.Equal(t, 30*time.Minute, b.config.TokenTTL, "iteration %d lost the token_ttl write", i)
		require.Equal(t, "https://kubernetes.default.svc", b.config.Issuer, "iteration %d lost the issuer write", i)
	}
}
