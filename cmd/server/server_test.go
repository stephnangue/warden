package server

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"testing"

	"github.com/hashicorp/go-hclog"
	phy "github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/config"
	wardenlogical "github.com/stephnangue/warden/logical"
)

// The storage backend is built with connection_url resolved when it is a
// reference, and any other value byte for byte. A reference that doesn't
// resolve stops the start before the backend is built, so before any
// connection, even when WARDEN_PG_CONNECTION_URL would override the field.
func TestBuildStorage_ConnectionURLReference(t *testing.T) {
	var got []map[string]string
	storageBackends["capture"] = func(conf map[string]string, _ hclog.Logger) (phy.Backend, error) {
		got = append(got, conf)
		return nil, nil
	}
	t.Cleanup(func() { delete(storageBackends, "capture") })
	logger := buildGatedLogger(&config.Config{})
	conf := &config.Config{Storage: &config.StorageBlock{Type: "capture"}}

	t.Setenv("WARDEN_TEST_PG_URL", "postgres://u:pw@db:5432/warden\n")
	conf.Storage.ConnectionUrl = "env://WARDEN_TEST_PG_URL"
	_, err := buildStorage(conf, logger)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "postgres://u:pw@db:5432/warden", got[0]["connection_url"])

	conf.Storage.ConnectionUrl = "host=db user=u password=p%w:x dbname=warden"
	_, err = buildStorage(conf, logger)
	require.NoError(t, err)
	assert.Equal(t, "host=db user=u password=p%w:x dbname=warden", got[1]["connection_url"], "byte for byte")

	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://override")
	conf.Storage.ConnectionUrl = "env://WARDEN_TEST_PG_UNSET"
	_, err = buildStorage(conf, logger)
	require.Error(t, err)
	assert.Equal(t, "storage.connection_url: env WARDEN_TEST_PG_UNSET: not set", err.Error())
	assert.Len(t, got, 2, "the backend is not built")
}

// Every registered auth method describes itself, and nothing else does. Only
// oidc admits people only, and takes no raw credential. A credential proves
// its holder's key only when it is a ticket bound to a key or a certificate
// from the TLS handshake.
func TestAuthMethodDescriptions(t *testing.T) {
	assert.ElementsMatch(t, slices.Collect(maps.Keys(authMethods)), slices.Collect(maps.Keys(authMethodDescriptions)))
	provesKey := map[string]bool{"oidc": true, "cert": true, "spiffe": true, "jwt": false, "kubernetes": false}
	for typ, describe := range authMethodDescriptions {
		d := describe()
		assert.NotEmpty(t, d.ConfigFields, typ)
		assert.Equal(t, "config", d.StoredConfigKey, typ)
		assert.Equal(t, typ == "oidc", d.PeopleOnly, "%s: people only", typ)
		assert.Equal(t, typ != "oidc", d.TakesRawCredential, "%s: takes a raw credential", typ)
		assert.Equal(t, provesKey[typ], d.ProvesKey, "%s: proves a key", typ)
		for _, f := range append(slices.Clone(d.SensitiveFields), d.PinFields...) {
			assert.Contains(t, d.ConfigFields, f, typ)
		}
	}
}

func TestResolveDevSpiffeTLS(t *testing.T) {
	tests := []struct {
		name        string
		dev         bool
		spiffe      bool
		socket      string
		devTLS      bool
		certFile    string
		keyFile     string
		caFile      string
		wantEnabled bool
		wantErr     string
	}{
		{name: "not requested", dev: true},
		{name: "flag with -dev — enabled", dev: true, spiffe: true, wantEnabled: true},
		{name: "socket implies flag", dev: true, socket: "unix:///run/spire/agent.sock", wantEnabled: true},
		{name: "flag without -dev — error", spiffe: true, wantErr: "can only be used with -dev"},
		{name: "socket without -dev — error", socket: "unix:///x.sock", wantErr: "can only be used with -dev"},
		{name: "spiffe + dev-tls — error", dev: true, spiffe: true, devTLS: true, wantErr: "mutually exclusive"},
		{name: "spiffe + cert file — error", dev: true, spiffe: true, certFile: "/c.pem", wantErr: "mutually exclusive"},
		{name: "spiffe + ca file — error", dev: true, spiffe: true, caFile: "/ca.pem", wantErr: "mutually exclusive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveDevSpiffeTLS(tt.dev, tt.spiffe, tt.socket, tt.devTLS, tt.certFile, tt.keyFile, tt.caFile)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.False(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantEnabled, got)
		})
	}
}

func TestResolveDevListenAddress(t *testing.T) {
	tests := []struct {
		name     string
		dev      bool
		flagAddr string
		envAddr  string
		want     string
		wantErr  string
	}{
		{name: "neither set keeps the default", dev: true},
		{name: "flag", dev: true, flagAddr: "0.0.0.0:8400", want: "0.0.0.0:8400"},
		{name: "env", dev: true, envAddr: "0.0.0.0:8400", want: "0.0.0.0:8400"},
		{name: "flag overrides env", dev: true, flagAddr: "127.0.0.1:9400", envAddr: "0.0.0.0:8400", want: "127.0.0.1:9400"},
		{name: "empty host binds all interfaces", dev: true, flagAddr: ":8400", want: ":8400"},
		{name: "ipv6", dev: true, flagAddr: "[::]:8400", want: "[::]:8400"},
		{name: "env ignored outside dev", envAddr: "0.0.0.0:8400"},
		{name: "invalid env ignored outside dev", envAddr: "nonsense"},
		{name: "flag without -dev — error", flagAddr: "0.0.0.0:8400", wantErr: "can only be used with -dev"},
		{name: "missing port — error", dev: true, flagAddr: "0.0.0.0", wantErr: "invalid -dev-listen-address"},
		{name: "non-numeric port — error", dev: true, flagAddr: "0.0.0.0:http", wantErr: "port must be a number"},
		{name: "port out of range — error", dev: true, flagAddr: "0.0.0.0:70000", wantErr: "port must be a number"},
		{name: "port zero — error", dev: true, flagAddr: "0.0.0.0:0", wantErr: "port must be a number"},
		{name: "invalid env names the env var", dev: true, envAddr: "0.0.0.0", wantErr: "invalid " + envDevListenAddress},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveDevListenAddress(tt.dev, tt.flagAddr, tt.envAddr)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuildSpiffeSources_NoSpiffeListeners(t *testing.T) {
	conf := &config.Config{
		Listeners: []config.ListenerBlock{
			{Type: "tcp", Address: ":8400", TLSDisable: true},
			{Type: "tcp", Address: ":8410", TLSCertFile: "/c.pem", TLSKeyFile: "/k.pem"},
		},
	}
	sources, closeFn, err := buildSpiffeSources(context.Background(), conf)
	require.NoError(t, err)
	assert.Empty(t, sources)
	require.NotNil(t, closeFn)
	closeFn() // must be safe on an empty set
}

func TestBuildSpiffeSources_FailClosed(t *testing.T) {
	// A tls_spiffe listener pointing at an unreachable socket must fail closed
	// (rather than start without an identity), within the short startup budget.
	conf := &config.Config{
		Listeners: []config.ListenerBlock{
			{
				Type:                    "tcp",
				Address:                 ":8400",
				TLSSPIFFE:               true,
				TLSSPIFFESocket:         "unix:///nonexistent/warden-cmdtest.sock",
				TLSSPIFFEStartupTimeout: "300ms",
			},
		},
	}
	sources, closeFn, err := buildSpiffeSources(context.Background(), conf)
	require.Error(t, err)
	assert.Nil(t, sources)
	assert.Nil(t, closeFn)
	assert.Contains(t, err.Error(), "SPIFFE serving identity")
}

// Every shipped provider skill must be named after its provider type under
// the Agent Skills naming rule, or SeedProviderSkill rejects it on mount.
func TestProviderSkills_NamedForProviderType(t *testing.T) {
	nameLine := regexp.MustCompile(`(?m)^name:\s*(\S+)\s*$`)
	for typ, md := range providerSkills {
		m := nameLine.FindStringSubmatch(md)
		if m == nil {
			t.Errorf("%s: skill.md has no name field", typ)
			continue
		}
		if want := wardenlogical.SkillNameForProvider(typ); m[1] != want {
			t.Errorf("%s: skill.md name = %q, want %q", typ, m[1], want)
		}
		if !wardenlogical.ValidSkillName(m[1]) {
			t.Errorf("%s: skill.md name %q is not a valid skill name", typ, m[1])
		}
	}
}
