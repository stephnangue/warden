package oidc

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/logical"
)

func TestConfigWrite_Refusals(t *testing.T) {
	e := newEnv(t)
	_, keyPEM, certPEM := rsaKey(t)
	_, _, otherCert := rsaKey(t)
	cases := map[string]struct {
		over map[string]any
		want string
	}{
		"agent kind":           {map[string]any{"entity_kind": "agent"}, "admits people only"},
		"unknown alg":          {map[string]any{"supported_algs": []string{"HS256"}}, "not a supported signing algorithm"},
		"session too long":     {map[string]any{"session_ttl": "9h"}, "at most 8h"},
		"no redirect":          {map[string]any{"allowed_redirect_uris": nil}, "allowed_redirect_uris is required"},
		"bad redirect":         {map[string]any{"allowed_redirect_uris": []string{"/cb"}}, "absolute http(s) URL"},
		"no client id":         {map[string]any{"client_id": nil}, "client_id is required"},
		"no discovery url":     {map[string]any{"oidc_discovery_url": nil}, "oidc_discovery_url is required"},
		"no secret":            {map[string]any{"client_secret": nil}, "client_secret is required"},
		"key without key auth": {map[string]any{"private_key": keyPEM}, "set only when client_auth is private_key_jwt"},
		"key auth without key": {map[string]any{"client_auth": "private_key_jwt", "client_secret": nil}, "private_key is required"},
		"bad key":              {map[string]any{"client_auth": "private_key_jwt", "client_secret": nil, "private_key": "x"}, "private_key"},
		"certificate of another key": {map[string]any{"client_auth": "private_key_jwt", "client_secret": nil, "private_key": keyPEM,
			"client_certificate": otherCert}, "does not certify private_key"},
		"none with secret":    {map[string]any{"client_auth": "none"}, "neither"},
		"unknown client auth": {map[string]any{"client_auth": "basic"}, "client_auth must be"},
		"no openid scope":     {map[string]any{"scopes": []string{"profile"}}, `must include "openid"`},
		"alias not published": {map[string]any{"alias_name_source": "email"}, "alias_name_source"},
		"33 mapped facts":     {map[string]any{"facts": manyFacts(33)}, "at most 32"},
	}
	for name, tc := range cases {
		resp := e.configure(tc.over)
		require.Error(t, resp.Err, name)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
		assert.ErrorContains(t, resp.Err, tc.want, name)
	}

	e.mustConfigure(map[string]any{"facts": manyFacts(32), "alias_name_source": nil})
	e.mustConfigure(map[string]any{"facts": map[string]any{"sub": "sub", "oid": "oid"}})
	e.mustConfigure(map[string]any{"client_auth": "private_key_jwt", "client_secret": nil, "private_key": keyPEM,
		"client_certificate": certPEM})
}

// A provider that can't be reached answers 502, which a caller retries: a
// refused connection, the request's deadline, a 5xx from discovery. A wrong
// URL (a 404) or a document that doesn't parse stays 400. Either way the
// stored config is unchanged.
func TestConfigWrite_IdPUnreachable(t *testing.T) {
	e := newEnv(t)
	e.mustConfigure(nil)
	stored := func() []byte {
		entry, err := e.storage.Get(e.ctx, "config")
		require.NoError(t, err)
		return entry.Value
	}
	before := stored()
	serve := func(status int, body string) (string, string) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	}

	for name, over := range map[string]map[string]any{
		"refused": {"oidc_discovery_url": "https://127.0.0.1:1"},
		"5xx":     nil,
	} {
		if over == nil {
			u, ca := serve(http.StatusServiceUnavailable, "")
			over = map[string]any{"oidc_discovery_url": u, "oidc_discovery_ca_pem": ca}
		}
		resp := e.configure(over)
		require.Error(t, resp.Err, name)
		assert.Equal(t, http.StatusBadGateway, resp.StatusCode, name)
		assert.ErrorContains(t, resp.Err, "discovery at", name)
		assert.ErrorIs(t, resp.Err, helper.ErrIdPUnreachable, name)
	}

	data := e.baseConfig()
	ctx, cancel := context.WithDeadline(e.ctx, time.Now().Add(-time.Second))
	defer cancel()
	resp, err := e.b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "config", Data: data})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadGateway, resp.StatusCode, "the request's deadline")

	notFound, notFoundCA := serve(http.StatusNotFound, "")
	garbled, garbledCA := serve(http.StatusOK, "not a discovery document")
	for name, over := range map[string]map[string]any{
		"404":     {"oidc_discovery_url": notFound, "oidc_discovery_ca_pem": notFoundCA},
		"garbled": {"oidc_discovery_url": garbled, "oidc_discovery_ca_pem": garbledCA},
		"bad url": {"oidc_discovery_url": "ftp://login.example.com"},
		"bad ca":  {"oidc_discovery_ca_pem": "not a pem"},
	} {
		resp := e.configure(over)
		require.Error(t, resp.Err, name)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
	}
	assert.Equal(t, before, stored(), "nothing was written")
}

// A replace write starts from an empty config: a field it leaves out reads
// as on a fresh mount configured with the same write, so dpop_enabled is
// true again and mfa_options is gone. A write without Replace still merges.
func TestConfigWrite_Replace(t *testing.T) {
	e := newEnv(t)
	all := map[string]any{"dpop_enabled": false, "session_ttl": "2h", "scopes": []string{"openid", "groups"},
		"facts": mfaFacts(e), "mfa_options": map[string]any{"reauthenticate_after": "15m"}}
	e.mustConfigure(all)
	write := func(b *oidcAuthBackend, data map[string]any, replace bool) {
		t.Helper()
		resp, err := b.HandleRequest(e.ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "config",
			Data: data, Replace: replace, MountAccessor: testAccessor, MountPoint: testMountPoint})
		require.NoError(t, err)
		require.NoError(t, resp.Err)
	}
	read := func(b *oidcAuthBackend) map[string]any {
		t.Helper()
		r, err := b.HandleRequest(e.ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config"})
		require.NoError(t, err)
		return r.Data
	}

	write(e.b, map[string]any{"session_ttl": "1h"}, false)
	assert.Equal(t, false, read(e.b)["dpop_enabled"], "a write without Replace merges")

	subset := e.baseConfig()
	write(e.b, subset, true)
	got := read(e.b)
	assert.Equal(t, true, got["dpop_enabled"], "the default, not the stored false")
	assert.Equal(t, map[string]any{}, got["mfa_options"], "gone")

	fresh := newEnv(t)
	write(fresh.b, fresh.baseConfig(), false)
	want := read(fresh.b)
	for _, k := range []string{"oidc_discovery_url", "oidc_discovery_ca_pem"} {
		delete(got, k)
		delete(want, k)
	}
	assert.Equal(t, want, got, "what a fresh mount holds after the same write")
}

// The description agrees with the backend: its config fields are the live
// config path's, its sensitive fields what the backend masks, its alias
// policy the one its facts compile under, and it is the one method that
// admits people only and takes no raw credential.
func TestDescription(t *testing.T) {
	e := newEnv(t)
	d := Description()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(e.b.pathConfig().Fields)), slices.Collect(maps.Keys(d.ConfigFields)))
	assert.Equal(t, []string{"client_secret", "private_key"}, d.SensitiveFields)
	assert.Equal(t, d.SensitiveFields, e.b.SensitiveConfigFields())
	assert.Equal(t, aliasPolicy, d.AliasPolicy)
	assert.Equal(t, builtinFacts(), d.BuiltinFacts)
	assert.True(t, d.PeopleOnly)
	assert.True(t, d.ConfigDecidesAdmission)
	assert.True(t, d.ProvesKey, "a ticket bound to a key")
	_, raw := any(e.b).(logical.CredentialFormatProvider)
	assert.Equal(t, raw, d.TakesRawCredential)
	assert.False(t, d.TakesRawCredential)
	assert.Empty(t, d.PinFields)

	e.mustConfigure(nil)
	entry, err := e.storage.Get(e.ctx, d.StoredConfigKey)
	require.NoError(t, err)
	assert.NotNil(t, entry, "the config write stores its config at StoredConfigKey")
}

// A discovery document whose issuer is not the URL it is served at is
// refused, as a multi-tenant authority's templated issuer is: no
// provider-specific check is needed.
func TestConfigWrite_IssuerMismatch(t *testing.T) {
	e := newEnv(t)
	client := e.tp.HTTPClient()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := client.Get(e.tp.Addr() + r.URL.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	resp := e.configure(map[string]any{"oidc_discovery_url": proxy.URL, "oidc_discovery_ca_pem": nil})
	require.Error(t, resp.Err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.ErrorContains(t, resp.Err, "issuer did not match")
}

func TestConfigRead_NoSecrets(t *testing.T) {
	e := newEnv(t)
	e.mustConfigure(nil)
	read, err := e.b.HandleRequest(e.ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config"})
	require.NoError(t, err)
	assert.Equal(t, []string{e.alg()}, read.Data["supported_algs"])
	assert.Equal(t, "1h0m0s", read.Data["session_ttl"])
	assert.Equal(t, "human", read.Data["entity_kind"])
	assert.Equal(t, "client_secret", read.Data["client_auth"])
	assert.Equal(t, []string{"openid", "profile"}, read.Data["scopes"])
	for _, k := range []string{"client_secret", "private_key"} {
		_, has := read.Data[k]
		assert.False(t, has, "%s is never read back", k)
	}
	b, _ := json.Marshal(read.Data)
	assert.NotContains(t, string(b), testSecret)
}

// A write merges onto the stored config: a secret not sent is kept, a change
// of client_auth drops the other method's credentials, 0 restores the
// session_ttl default, and an empty facts map clears the mapping.
func TestConfigWrite_Merge(t *testing.T) {
	e := newEnv(t)
	e.mustConfigure(map[string]any{"session_ttl": "2h"})

	resp := e.call(e.b, "config", map[string]any{"scopes": []string{"openid", "email"}})
	require.NoError(t, resp.Err)
	cfg, _ := e.liveConfig(e.b)
	assert.Equal(t, testSecret, cfg.ClientSecret, "a secret not sent is kept")
	assert.Equal(t, 2*time.Hour, cfg.SessionTTL)
	assert.Equal(t, []string{"openid", "email"}, cfg.Scopes)

	_, keyPEM, certPEM := rsaKey(t)
	resp = e.call(e.b, "config", map[string]any{"client_auth": "private_key_jwt", "private_key": keyPEM,
		"client_certificate": certPEM, "client_assertion_kid": "kid-1"})
	require.NoError(t, resp.Err)
	cfg, _ = e.liveConfig(e.b)
	assert.Empty(t, cfg.ClientSecret, "changing client_auth drops the client secret")
	assert.NotEmpty(t, cfg.x5tS256)

	resp = e.call(e.b, "config", map[string]any{"client_auth": "none"})
	require.NoError(t, resp.Err)
	cfg, _ = e.liveConfig(e.b)
	assert.Empty(t, cfg.PrivateKey)
	assert.Empty(t, cfg.ClientCertificate)
	assert.Equal(t, "kid-1", cfg.ClientAssertionKID, "an unrelated key is kept")

	resp = e.call(e.b, "config", map[string]any{"session_ttl": 0})
	require.NoError(t, resp.Err)
	cfg, _ = e.liveConfig(e.b)
	assert.Equal(t, time.Hour, cfg.SessionTTL, "0 restores the default")

	// Clearing the mapping leaves alias_name_source naming a fact that is
	// gone: refused, the stored config unchanged.
	resp = e.call(e.b, "config", map[string]any{"facts": map[string]any{}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.ErrorContains(t, resp.Err, "alias_name_source")
	resp = e.call(e.b, "config", map[string]any{"facts": map[string]any{}, "alias_name_source": ""})
	require.NoError(t, resp.Err)
	assert.Equal(t, "sub", e.b.mountFacts.Load().AliasSource)
}

// What core reads before a config write (logical.KeyProofProvider): the mount
// binds its tickets to a key until dpop_enabled is set false, unconfigured
// included, and a write turns that off only when it sends false, in any
// spelling, while the mount binds.
func TestKeyProofProvider(t *testing.T) {
	e := newEnv(t)
	assert.True(t, e.b.BindsKey(), "not configured: on by default")
	for _, off := range []any{false, "false", "0"} {
		assert.True(t, e.b.KeyProofTurnedOff(map[string]any{"dpop_enabled": off}), "%v", off)
	}
	assert.False(t, e.b.KeyProofTurnedOff(map[string]any{"dpop_enabled": true}))
	assert.False(t, e.b.KeyProofTurnedOff(map[string]any{"session_ttl": "2h"}), "not sent")
	assert.False(t, e.b.KeyProofTurnedOff(map[string]any{"dpop_enabled": "maybe"}), "the config path refuses it")

	require.NoError(t, e.configure(map[string]any{"dpop_enabled": false}).Err)
	assert.False(t, e.b.BindsKey())
	assert.False(t, e.b.KeyProofTurnedOff(map[string]any{"dpop_enabled": false}), "already off")
}

// dpop_enabled is on unless set false: by default, for a configuration stored
// before the key existed, and across a write that does not send it. Turning
// it off warns that sessions already issued stay bound; nothing else does.
func TestConfigWrite_DPoPEnabled(t *testing.T) {
	e := newEnv(t)
	resp := e.configure(nil)
	require.NoError(t, resp.Err)
	assert.Nil(t, resp.Data["warnings"])
	read := func(b *oidcAuthBackend) any {
		r, err := b.HandleRequest(e.ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config"})
		require.NoError(t, err)
		return r.Data["dpop_enabled"]
	}
	assert.Equal(t, true, read(e.b), "on by default")

	// The warning rides the data, which the HTTP layer writes, and Warnings,
	// which the audit records.
	resp = e.call(e.b, "config", map[string]any{"dpop_enabled": false})
	require.NoError(t, resp.Err)
	warnings, _ := resp.Data["warnings"].([]string)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "already issued stay bound")
	assert.Equal(t, warnings, resp.Warnings)

	resp = e.call(e.b, "config", map[string]any{"session_ttl": "2h"})
	require.NoError(t, resp.Err)
	assert.Nil(t, resp.Data["warnings"], "no warning when it stays off")
	assert.Equal(t, false, read(e.b), "a write that does not send it keeps it off")
	assert.Equal(t, false, read(e.newBackend(testAccessor)), "a stored false survives a reload")

	resp = e.call(e.b, "config", map[string]any{"dpop_enabled": true})
	require.NoError(t, resp.Err)
	assert.Nil(t, resp.Data["warnings"], "turning it on warns of nothing")

	// A configuration stored before the key existed reads as on.
	entry, err := e.storage.Get(e.ctx, "config")
	require.NoError(t, err)
	var stored map[string]any
	require.NoError(t, json.Unmarshal(entry.Value, &stored))
	delete(stored, "dpop_enabled")
	entry.Value, err = json.Marshal(stored)
	require.NoError(t, err)
	require.NoError(t, e.storage.Put(e.ctx, entry))
	assert.Equal(t, true, read(e.newBackend(testAccessor)))
}

// mfa_options: a sent block replaces the stored one whole, an empty one clears
// it, a write without it keeps it, and a read returns what was written. A
// floor naming a fact the mount does not publish is refused, a facts write
// that would drop one too, and a write that drops the floor is warned.
func TestConfigWrite_MFAOptions(t *testing.T) {
	e := newEnv(t)
	readMFA := func() any {
		t.Helper()
		r, err := e.b.HandleRequest(e.ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config"})
		require.NoError(t, err)
		return r.Data["mfa_options"]
	}
	warnings := func(resp *logical.Response) []string {
		t.Helper()
		require.NoError(t, resp.Err)
		w, _ := resp.Data["warnings"].([]string)
		assert.Equal(t, w, resp.Warnings, "in the data and in Warnings alike")
		return w
	}

	resp := e.configure(nil)
	assert.Empty(t, warnings(resp))
	assert.Equal(t, map[string]any{}, readMFA(), "unset reads as an empty object")
	assert.Nil(t, e.b.mountFacts.Load().MFA)

	resp = e.configure(map[string]any{"facts": mfaFacts(e), "mfa_options": map[string]any{
		"require":              map[string]any{"acr": []any{"phr", "phrh"}},
		"reauthenticate_after": "15m",
	}})
	assert.Empty(t, warnings(resp))
	assert.Equal(t, map[string]any{
		"require":              map[string][]string{"acr": {"phr", "phrh"}},
		"reauthenticate_after": "15m0s",
	}, readMFA())
	n := e.b.mountFacts.Load()
	require.NotNil(t, n.MFA, "the published naming carries the requirement")
	assert.Equal(t, []string{"acr"}, n.MFA.Rule.Names())
	assert.Equal(t, 15*time.Minute, n.MFA.ReauthenticateAfter)

	assert.Empty(t, warnings(e.call(e.b, "config", map[string]any{"session_ttl": "2h"})))
	assert.NotEmpty(t, readMFA().(map[string]any)["require"], "a write without mfa_options keeps them")

	// A facts write that would leave the floor naming a fact the mount no
	// longer publishes is refused; the stored config is unchanged.
	n = e.b.mountFacts.Load()
	resp = e.call(e.b, "config", map[string]any{"facts": e.baseConfig()["facts"]})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.ErrorContains(t, resp.Err, `mfa_options.require: "acr" is not a fact this mount publishes`)
	assert.Same(t, n, e.b.mountFacts.Load())

	// A sent block replaces the stored one whole: require is dropped, with a
	// warning.
	w := warnings(e.call(e.b, "config", map[string]any{"mfa_options": map[string]any{"reauthenticate_after": "1h"}}))
	require.Len(t, w, 1)
	assert.Contains(t, w[0], "mfa_options.require is removed")
	assert.Equal(t, map[string]any{"reauthenticate_after": "1h0m0s"}, readMFA())
	assert.Nil(t, e.b.mountFacts.Load().MFA.Rule)

	// Only an empty object clears them: null and a list are refused, so a
	// client sending null for a field it leaves unset does not turn MFA off.
	for name, v := range map[string]any{"null": nil, "a list": []any{}} {
		resp := e.call(e.b, "config", map[string]any{"mfa_options": v})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
		assert.ErrorContains(t, resp.Err, "({} clears it)", name)
	}
	assert.NotNil(t, e.b.mountFacts.Load().MFA, "still set")

	w = warnings(e.call(e.b, "config", map[string]any{"mfa_options": map[string]any{}}))
	require.Len(t, w, 1, "clearing a bound warns that it is gone")
	assert.Contains(t, w[0], "mfa_options.reauthenticate_after is removed")
	assert.Equal(t, map[string]any{}, readMFA())
	assert.Nil(t, e.b.mountFacts.Load().MFA, "an empty object clears them")
	assert.Equal(t, map[string]any{}, mfaOptionsData(nil))
	assert.Empty(t, warnings(e.call(e.b, "config", map[string]any{"mfa_options": map[string]any{}})),
		"clearing nothing warns of nothing")

	// A pattern is warned of by the write that sends it, not by every write.
	w = warnings(e.call(e.b, "config", map[string]any{"mfa_options": map[string]any{
		"require": map[string]any{"acr": "urn:okta:loa:*", "amr": "mfa"},
	}}))
	require.Len(t, w, 1)
	assert.Contains(t, w[0], `"urn:okta:loa:*" (fact "acr") is a pattern`)
	assert.Empty(t, warnings(e.call(e.b, "config", map[string]any{"session_ttl": "1h"})))

	for name, mfa := range map[string]map[string]any{
		"an unmapped fact":    {"require": map[string]any{"groups_mfa": "x"}},
		"a bound too short":   {"reauthenticate_after": "1m"},
		"a bound too long":    {"reauthenticate_after": "9h"},
		"an unknown key":      {"max_age": "1h"},
		"an empty floor":      {"require": map[string]any{}},
		"a non-string value":  {"require": map[string]any{"acr": []any{2}}},
		"a value that is bad": {"require": map[string]any{"acr": ""}},
	} {
		resp := e.call(e.b, "config", map[string]any{"mfa_options": mfa})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, name)
		assert.ErrorContains(t, resp.Err, "mfa_options", name)
	}
}

func manyFacts(n int) map[string]any {
	f := make(map[string]any, n)
	for i := range n {
		f[fmt.Sprintf("c%d", i)] = fmt.Sprintf("f%d", i)
	}
	return f
}
