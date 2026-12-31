package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
	aead "github.com/openbao/go-kms-wrapping/v2/aead"
	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	phy "github.com/openbao/openbao/sdk/v2/physical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authhelper "github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stephnangue/warden/config"
	"github.com/stephnangue/warden/core"
	"github.com/stephnangue/warden/internal/badge"
	"github.com/stephnangue/warden/internal/configutil"
	log "github.com/stephnangue/warden/logger"
	wardenlogical "github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/physical"
)

// The storage backend is built with connection_url resolved when it is a
// reference, and any other value byte for byte. A reference that doesn't
// resolve stops the start before the backend is built, so before any
// connection, even when WARDEN_PG_CONNECTION_URL would override the field.
func TestBuildStorage_ConnectionURLReference(t *testing.T) {
	var got []map[string]string
	storageBackends["capture"] = func(conf map[string]string, logger hclog.Logger, opts physical.Options) (phy.Backend, error) {
		assert.Nil(t, opts.Login, "the storage names no badge")
		got = append(got, conf)
		return storageBackends["inmem"](nil, logger, opts)
	}
	t.Cleanup(func() { delete(storageBackends, "capture") })
	logger := buildGatedLogger(&config.Config{})
	conf := &config.Config{Storage: &config.StorageBlock{Type: "capture"}}

	t.Setenv("WARDEN_TEST_PG_URL", "postgres://u:pw@db:5432/warden\n")
	conf.Storage.ConnectionUrl = "env://WARDEN_TEST_PG_URL"
	_, err := buildStorage(conf, nil, logger)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "postgres://u:pw@db:5432/warden", got[0]["connection_url"])

	conf.Storage.ConnectionUrl = "host=db user=u password=p%w:x dbname=warden"
	_, err = buildStorage(conf, nil, logger)
	require.NoError(t, err)
	assert.Equal(t, "host=db user=u password=p%w:x dbname=warden", got[1]["connection_url"], "byte for byte")

	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://override")
	conf.Storage.ConnectionUrl = "env://WARDEN_TEST_PG_UNSET"
	_, err = buildStorage(conf, nil, logger)
	require.Error(t, err)
	assert.Equal(t, "storage.connection_url: env WARDEN_TEST_PG_UNSET: not set", err.Error())
	assert.Len(t, got, 2, "the backend is not built")
}

// The core can't load its mounts without transactions, so a storage that has
// none is refused when it is built. Both in-memory types have them.
func TestBuildStorage_RequiresTransactions(t *testing.T) {
	storageBackends["plain"] = func(_ map[string]string, logger hclog.Logger, opts physical.Options) (phy.Backend, error) {
		return storageBackends["inmem"](map[string]string{"disable_transactions": "true"}, logger, opts)
	}
	t.Cleanup(func() { delete(storageBackends, "plain") })
	logger := buildGatedLogger(&config.Config{})

	_, err := buildStorage(&config.Config{Storage: &config.StorageBlock{Type: "plain"}}, nil, logger)
	require.EqualError(t, err, "storage of type plain does not support transactions")

	for _, storageType := range []string{"inmem", "inmem_ha"} {
		storage, err := buildStorage(&config.Config{Storage: &config.StorageBlock{Type: storageType}}, nil, logger)
		require.NoError(t, err, storageType)
		ha, ok := storage.(phy.HABackend)
		assert.Equal(t, storageType == "inmem_ha", ok && ha.HAEnabled(), storageType)
	}
}

// A pebbledb storage is built from its config, without HA, and what it doesn't
// support stops the start. Closed, its directory can be opened again.
func TestBuildStorage_PebbleDB(t *testing.T) {
	logger := buildGatedLogger(&config.Config{})
	dir := filepath.Join(t.TempDir(), "data")
	build := func(block config.StorageBlock) (phy.Backend, error) {
		block.Type = "pebbledb"
		return buildStorage(&config.Config{Storage: &block}, nil, logger)
	}

	for want, block := range map[string]config.StorageBlock{
		"missing or empty parameter 'path'":                       {},
		"pebbledb does not support high availability":             {Path: dir, HAEnabled: "true"},
		`unknown parameter "connection_url" for pebbledb storage`: {Path: dir, ConnectionUrl: "postgres://db"},
	} {
		_, err := build(block)
		require.ErrorContains(t, err, "error initializing storage of type pebbledb: "+want)
	}

	var out bytes.Buffer
	storage, err := build(config.StorageBlock{Path: dir})
	require.NoError(t, err)
	_, ha := storage.(phy.HABackend)
	assert.False(t, ha)
	_, err = build(config.StorageBlock{Path: dir})
	require.ErrorContains(t, err, "is another process using it?")

	closeStorage(storage, &out)
	storage, err = build(config.StorageBlock{Path: dir})
	require.NoError(t, err)
	closeStorage(storage, &out)
	assert.Empty(t, out.String())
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

// Each listener is handed its trusted proxies' certificate header and format,
// and the start-up summary names what it reads. The format given is not the
// one the header would infer, so it shows only if it reached the listener.
func TestInitListeners_ProxyClientCertHeader(t *testing.T) {
	logger, _ := log.NewGatedLogger(log.DefaultConfig(), log.GatedWriterConfig{})
	conf := &config.Config{
		Listeners: []config.ListenerBlock{
			{
				Type: "tcp", Address: "127.0.0.1:0", TLSDisable: true,
				TrustedProxies:               []string{"10.0.0.0/8"},
				TrustedProxyClientCertHeader: "X-Forwarded-Client-Cert",
				TrustedProxyClientCertFormat: "urlencoded-pem",
			},
			{Type: "tcp", Address: "127.0.0.1:0", TLSDisable: true, TrustedProxies: []string{"10.0.0.0/8"}},
			{Type: "tcp", Address: "127.0.0.1:0", TLSDisable: true},
		},
	}
	var keys []string
	info := map[string]string{}
	lns, err := initListeners(http.NotFoundHandler(), http.NotFoundHandler(), nil, conf, logger, &keys, &info, nil)
	require.NoError(t, err)
	require.Len(t, lns, 3)

	assert.Equal(t, `tcp (addr: "127.0.0.1:0", proxy client cert header: x-forwarded-client-cert (urlencoded-pem))`, info["listener 1"])
	assert.Equal(t, `tcp (addr: "127.0.0.1:0", proxy client cert header: none)`, info["listener 2"])
	assert.Equal(t, `tcp (addr: "127.0.0.1:0")`, info["listener 3"])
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

// --- Preflight of the bootstrap block ---

// preflightBase is the rest of a config that preflight tests: storage, one
// listener with TLS off, and an audit device.
const preflightBase = `
storage "inmem" {}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}

audit "file" "file" {
  options = { file_path = "/dev/null" }
}
`

// Blocks of a bootstrap block: an oidc mount, and the config fields that pin
// a jwt and a kubernetes mount.
const (
	pfOIDC = `auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.example.com"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost:8251/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }
  group "platform-admins" {
    roles = ["warden-admin"]
    rules = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }`
	pfJWTPins = `jwks_url        = "https://issuer.example.com/keys"
      bound_issuer    = "https://issuer.example.com"
      bound_audiences = ["warden"]
      max_age         = "10m"
      token_ttl       = "10m"`
	pfK8sPins = `kubernetes_host = "https://10.0.0.1:6443"
      kubernetes_ca_cert = "-----BEGIN CERTIFICATE-----"
      bound_audiences = ["warden"]
      max_age         = "10m"
      token_ttl       = "10m"`
	pfSub = "repo:acme/infra:ref:refs/heads/main"
)

// pfJWT is a block whose auto_auth_path is a jwt mount at ci/ configured with
// config, and a group granting role through rule, beside the oidc mount.
func pfJWT(config, role, rule string) string {
	return fmt.Sprintf(`bootstrap {
  auto_auth_path = "auth/ci/"
  %s
  auth "jwt" "ci" {
    config = {
      %s
    }
  }
  group "terraform" {
    roles = [%q]
    rules = [%s]
  }
}
`, pfOIDC, config, role, rule)
}

// pfLoad loads preflightBase with extra and runs preflight on its block.
func pfLoad(t *testing.T, extra string, validateOnly bool) *core.BootstrapPreflight {
	t.Helper()
	path := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(path, []byte(preflightBase+extra), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	return preflightBootstrap(conf, false, validateOnly, false)
}

// pfMessages returns the errors and the warnings of pf, as their messages.
func pfMessages(pf *core.BootstrapPreflight) (errs, warnings []string) {
	for _, f := range pf.Findings {
		if f.Warning {
			warnings = append(warnings, f.Message)
		} else {
			errs = append(errs, f.Message)
		}
	}
	return errs, warnings
}

// pfCA writes a CA certificate to a file and returns its path, its PEM and
// its SHA-256 fingerprint, as the cert method's ca fact names it.
func pfCA(t *testing.T, name string) (path, pemText, fingerprint string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	pemText = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	path = filepath.Join(t.TempDir(), name+".pem")
	require.NoError(t, os.WriteFile(path, []byte(pemText), 0o600))
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return path, pemText, authhelper.CertFingerprint(cert)
}

// A block every check passes: a pinned jwt mount as auto_auth_path, with an
// exact sub, granting warden-admin (token_ttl equal to max_age). Its one
// warning is the API's for an operator role through a mount admitting
// agents.
func TestPreflight_Passes(t *testing.T) {
	pf := pfLoad(t, pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`), false)
	errs, warnings := pfMessages(pf)
	assert.Empty(t, errs)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], `mount "auth/ci/" admits agents; an unclaimed agent would hold the operator role "warden-admin"`)
	require.NotNil(t, pf.Checked)
	require.NoError(t, pf.Err())

	// Plain http to loopback is no network: a sidecar, a test's IdP.
	errs, _ = pfMessages(pfLoad(t, pfJWT(strings.Replace(pfJWTPins, `"https://issuer.example.com/keys"`, `"http://127.0.0.1:4444/keys"`, 1),
		"warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`), false))
	assert.Empty(t, errs, "loopback")
}

// Each error, alone in a block that otherwise passes.
func TestPreflight_Errors(t *testing.T) {
	jwtRule := `{ mount = ["auth/ci/"], sub = ["` + pfSub + `"] }`
	pinsWithout := func(field string) string {
		var lines []string
		for _, l := range strings.Split(pfJWTPins, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), field+" ") {
				lines = append(lines, l)
			}
		}
		return strings.Join(lines, "\n")
	}
	_, twoCAs, _ := pfCA(t, "one")
	_, other, _ := pfCA(t, "two")
	twoAnchors := strings.ReplaceAll(twoCAs+other, "\n", `\n`)
	groups := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "group \"g%d\" {\n roles = [\"warden-viewer\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n}\n", i)
		}
		return b.String()
	}

	for name, tc := range map[string]struct{ block, want string }{
		"an unknown auth type": {`bootstrap {
  auth "nope" "x" { config = {} }
}`, `bootstrap: auth "x": "nope" is not a registered auth method`},
		"a dot segment": {"bootstrap {\n auth \"jwt\" \"a/../b\" { config = {} }\n}", `bootstrap: auth "a/../b": each segment of a path holds letters`},
		"a single dot":  {"bootstrap {\n auth \"jwt\" \".\" { config = {} }\n}", `bootstrap: auth ".": each segment of a path holds letters`},
		"a path holding *": {`bootstrap {
  auth "jwt" "c*" { config = {} }
}`, `bootstrap: auth "c*": each segment of a path holds letters`},
		"auth0":     {"bootstrap {\n auth \"jwt\" \"auth0\" { config = {} }\n}", `bootstrap: auth "auth0": path cannot start with reserved prefix: auth`},
		"system":    {"bootstrap {\n auth \"jwt\" \"system\" { config = {} }\n}", `bootstrap: auth "system": path cannot start with reserved prefix: sys`},
		"_x":        {"bootstrap {\n auth \"jwt\" \"_x\" { config = {} }\n}", `bootstrap: auth "_x": path cannot start with hyphen or underscore`},
		"ci/tune":   {"bootstrap {\n auth \"jwt\" \"ci/tune\" { config = {} }\n}", `bootstrap: auth "ci/tune": an auth method can't be enabled at ci/tune/: its last segment is "tune"`},
		"a prefix":  {"bootstrap {\n auth \"jwt\" \"ci\" { config = {} }\n auth \"jwt\" \"ci/sub\" { config = {} }\n}", `bootstrap: auth "ci/sub": its path is under the declared path "ci"`},
		"33 groups": {"bootstrap {\n" + pfOIDC + "\n" + groups(32) + "}", "bootstrap: 33 group blocks; a bootstrap block holds at most 32"},
		// 17 groups of 16 rules of 2 selectors, beside platform-admins: 546.
		"513 selectors": {"bootstrap {\n" + pfOIDC + "\n" + func() string {
			var b strings.Builder
			for i := range 17 {
				fmt.Fprintf(&b, "group \"wide%d\" {\n roles = [\"warden-viewer\"]\n rules = [%s]\n}\n", i,
					strings.Repeat(`{ mount = ["auth/operators/"], idp_groups = ["x"] },`, 16))
			}
			return b.String()
		}() + "}", "546 selectors across the groups' rules; a bootstrap block holds at most 512"},
		"a spiffe mount":          {"bootstrap {\n auth \"spiffe\" \"svid\" { config = {} }\n}", `bootstrap: auth "svid": a spiffe mount admits through paths the block can't declare`},
		"an unknown config field": {pfJWT(pfJWTPins+"\n      jwks_uri = \"x\"", "warden-admin", jwtRule), `bootstrap: auth "ci": config.jwks_uri: the jwt method has no such field`},
		"a value that doesn't convert": {pfJWT(strings.Replace(pfJWTPins, `max_age         = "10m"`, `max_age = "forever"`, 1), "warden-admin", jwtRule),
			`bootstrap: auth "ci": config.max_age: the value doesn't convert to a`},
		"a non-built-in role":    {pfJWT(pfJWTPins, "deploy", jwtRule), `bootstrap: group "terraform": roles: "deploy" is not a built-in role`},
		"a rule without mount":   {pfJWT(pfJWTPins, "warden-admin", `{ sub = ["`+pfSub+`"] }`), `rules[0]: a rule names the mounts it trusts in "mount"`},
		"a rule with only mount": {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"] }`), `rules[0]: the rule grants its roles to everyone the mount admits`},
		"an oidc rule on aud alone": {"bootstrap {\n" + strings.Replace(pfOIDC, `idp_groups = ["platform"]`, `aud = ["warden"]`, 1) + "\n}",
			`bootstrap: group "platform-admins": rules[0]: the rule grants its roles to everyone the mount admits`},
		"an oidc rule on iss alone": {"bootstrap {\n" + strings.Replace(pfOIDC, `idp_groups = ["platform"]`, `iss = ["https://login.example.com"]`, 1) + "\n}",
			`bootstrap: group "platform-admins": rules[0]: the rule grants its roles to everyone the mount admits`},
		"an oidc rule on a wildcard": {"bootstrap {\n" + strings.Replace(pfOIDC, `idp_groups = ["platform"]`, `sub = ["*"]`, 1) + "\n}",
			`bootstrap: group "platform-admins": rules[0]: the rule grants its roles to everyone the mount admits`},
		"a wildcard among an oidc rule's values": {"bootstrap {\n" + strings.Replace(pfOIDC, `idp_groups = ["platform"]`, `idp_groups = ["platform", "?*"]`, 1) + "\n}",
			`bootstrap: group "platform-admins": rules[0]: the rule grants its roles to everyone the mount admits`},
		"an oidc discovery url over plain http": {"bootstrap {\n" + strings.Replace(pfOIDC, `"https://login.example.com"`, `"http://login.example.com"`, 1) + "\n}",
			`bootstrap: auth "operators": a group trusts this mount, and oidc_discovery_url is plain http to a host that isn't loopback`},
		"a jwks_url over plain http": {pfJWT(strings.Replace(pfJWTPins, `"https://issuer.example.com/keys"`, `"http://issuer.example.com/keys"`, 1), "warden-admin", jwtRule),
			`bootstrap: auth "ci": a group trusts this mount, and jwks_url is plain http to a host that isn't loopback`},
		"a jwt mount with no key source": {pfJWT(pinsWithout("jwks_url"), "warden-admin", jwtRule),
			`bootstrap: auth "ci": config: set exactly one of oidc_discovery_url, jwks_url, jwt_validation_pubkeys, its key source (0 set)`},
		"a jwt mount with two key sources": {pfJWT(pfJWTPins+"\n      oidc_discovery_url = \"https://issuer.example.com\"", "warden-admin", jwtRule),
			`config: set exactly one of oidc_discovery_url, jwks_url, jwt_validation_pubkeys, its key source (2 set)`},
		"a cert mount without trusted_ca_pem": {strings.Replace(pfJWT(`alias_name_source = "serial"`, "warden-admin", `{ mount = ["auth/ci/"], serial = ["1"] }`), `auth "jwt" "ci"`, `auth "cert" "ci"`, 1),
			`config.trusted_ca_pem: a group trusts this mount, so it sets trusted_ca_pem`},
		"a glob in mount":         {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/*/"], sub = ["`+pfSub+`"] }`), `rules[0].mount: "auth/*/" is not exactly auth/<path>/ of an auth block`},
		"an undeclared mount":     {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/nope/"], sub = ["`+pfSub+`"] }`), `rules[0].mount: "auth/nope/" is not exactly auth/<path>/`},
		"a fact not published":    {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"], repository = ["acme/infra"] }`), `rules[0].repository: no mount the rule trusts publishes the fact "repository"`},
		"an empty selector value": {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = [""] }`), `rules[0]: selector "sub": empty value`},
		"a bad valid_until": {"bootstrap {\n" + pfOIDC + "\n group \"g\" {\n roles = [\"warden-viewer\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n valid_until = \"tomorrow\"\n }\n}",
			`bootstrap: group "g": valid_until: not an RFC 3339 instant`},
		"warden-root with no valid_until": {"bootstrap {\n" + pfOIDC + "\n group \"g\" {\n roles = [\"warden-root\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n }\n}",
			`bootstrap: group "g": valid_until: a group granting warden-root ends on its own`},
		"warden-root more than 7 days ahead": {"bootstrap {\n" + pfOIDC + "\n group \"g\" {\n roles = [\"warden-root\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n valid_until = \"" +
			time.Now().Add(8*24*time.Hour).UTC().Format(time.RFC3339) + "\"\n }\n}", `is more than 7 days after this node's time`},

		"entity_kind human on a jwt mount": {pfJWT(pfJWTPins+"\n      entity_kind = \"human\"", "warden-admin", jwtRule), `config.entity_kind: "human" on a jwt mount removes its controls`},
		"auto_auth_path naming oidc": {strings.Replace(pfJWT(pfJWTPins, "warden-viewer", `{ mount = ["auth/operators/"], idp_groups = ["x"] }`), `"auth/ci/"`, `"auth/operators/"`, 1),
			`bootstrap: auto_auth_path: the oidc mount "auth/operators/" takes no raw credential`},
		"auto_auth_path undeclared": {strings.Replace(pfJWT(pfJWTPins, "warden-admin", jwtRule), `auto_auth_path = "auth/ci/"`, `auto_auth_path = "auth/nope/"`, 1),
			`bootstrap: auto_auth_path: "auth/nope/" is not exactly auth/<path>/`},
		"auto_auth_path without its slash": {strings.Replace(pfJWT(pfJWTPins, "warden-admin", jwtRule), `auto_auth_path = "auth/ci/"`, `auto_auth_path = "auth/ci"`, 1),
			`bootstrap: auto_auth_path: "auth/ci" is not exactly auth/<path>/`},
		"a jwt mount auto_auth_path doesn't name": {strings.Replace(pfJWT(pfJWTPins, "warden-admin", jwtRule), `auto_auth_path = "auth/ci/"`, ``, 1),
			`rules[0].mount: auth/ci/ takes a raw credential, which reaches control paths only through auto_auth_path`},
		"warden-admin through oidc without dpop": {strings.Replace(pfJWT(pfJWTPins, "warden-admin", jwtRule), `client_auth           = "none"`, "client_auth = \"none\"\n      dpop_enabled = false", 1),
			`bootstrap: group "platform-admins": rules[0]: "warden-admin" is granted through the oidc mount auth/operators/ with dpop_enabled = false`},
		"warden-root through jwt": {strings.Replace(pfJWT(pfJWTPins, "warden-root", jwtRule), `rules = [{ mount = ["auth/ci/"]`, `valid_until = "`+time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+`"
    rules = [{ mount = ["auth/ci/"]`, 1), `warden-root is granted through the jwt mount auth/ci/, whose credential is a bearer token and never proves a key`},
		"a jwt rule without sub":              {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], iss = ["https://issuer.example.com"] }`), `a rule through the jwt mount auth/ci/ selects its alias fact "sub" with exact values`},
		"a jwt rule with a glob in sub":       {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["repo:org/*"] }`), `rules[0].sub: a glob in a rule through a workload mount names a class`},
		"a glob in another selector":          {pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"], iss = ["https://*"] }`), `rules[0].iss: a glob in a rule through a workload mount`},
		"a jwt mount without bound_issuer":    {pfJWT(pinsWithout("bound_issuer"), "warden-admin", jwtRule), `config.bound_issuer: a group trusts this mount, so it sets bound_issuer`},
		"a jwt mount without bound_audiences": {pfJWT(pinsWithout("bound_audiences"), "warden-admin", jwtRule), `config.bound_audiences: a group trusts this mount, so it sets bound_audiences`},
		"a jwt mount without max_age":         {pfJWT(pinsWithout("max_age"), "warden-admin", jwtRule), `config.max_age: a group trusts this mount, so it sets max_age`},
		"a jwt mount without token_ttl":       {pfJWT(pinsWithout("token_ttl"), "warden-admin", jwtRule), `config.token_ttl: a group trusts this mount, so it sets token_ttl`},
		"token_ttl longer than max_age":       {pfJWT(strings.Replace(pfJWTPins, `token_ttl       = "10m"`, `token_ttl = "1h"`, 1), "warden-admin", jwtRule), `config.token_ttl: longer than max_age`},
		"a jwt alias from a mapped claim": {pfJWT(pfJWTPins+"\n      facts = { repository = \"repo\" }\n      alias_name_source = \"repo\"", "warden-admin", `{ mount = ["auth/ci/"], repo = ["acme/infra"] }`),
			`config.alias_name_source: "repo" can name more than one workload`},
		"a cert mount with two anchors and a rule without ca": {strings.Replace(pfJWT(`trusted_ca_pem = "`+twoAnchors+`"
      alias_name_source = "serial"`, "warden-admin", `{ mount = ["auth/ci/"], serial = ["1"] }`), `auth "jwt" "ci"`, `auth "cert" "ci"`, 1),
			`the cert mount auth/ci/ holds 2 anchors; a rule through it pins ca`},
		"a cert mount with two anchors and a cn alias": {strings.Replace(pfJWT(`trusted_ca_pem = "`+twoAnchors+`"`, "warden-admin", `{ mount = ["auth/ci/"], cn = ["terraform"], ca = ["x"] }`), `auth "jwt" "ci"`, `auth "cert" "ci"`, 1),
			`config.alias_name_source: "cn" on a mount with 2 anchors`},
		"a ca matching no anchor": {strings.Replace(pfJWT(`trusted_ca_pem = "`+twoAnchors+`"
      alias_name_source = "serial"`, "warden-admin", `{ mount = ["auth/ci/"], serial = ["1"], ca = ["abc"] }`), `auth "jwt" "ci"`, `auth "cert" "ci"`, 1),
			`rules[0].ca: "abc" is the SHA-256 of no anchor in auth/ci/'s trusted_ca_pem`},
	} {
		errs, _ := pfMessages(pfLoad(t, tc.block, false))
		assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, tc.want) }),
			"%s: want an error containing %q, got %q", name, tc.want, errs)
	}
}

// kubernetes: an alias that names one workload, exact, with its pins.
func TestPreflight_Kubernetes(t *testing.T) {
	block := func(config, rule string) string {
		return strings.Replace(pfJWT(config, "warden-admin", rule), `auth "jwt" "ci"`, `auth "kubernetes" "ci"`, 1)
	}
	errs, _ := pfMessages(pfLoad(t, block(pfK8sPins+"\n      alias_name_source = \"service_account_uid\"",
		`{ mount = ["auth/ci/"], service_account_uid = ["1f0e"] }`), false))
	assert.Empty(t, errs, "an alias from service_account_uid")

	for name, tc := range map[string]struct{ config, rule, want string }{
		"no exact username": {pfK8sPins, `{ mount = ["auth/ci/"], service_account_namespace = ["ci"] }`,
			`selects its alias fact "username" with exact values`},
		"an alias from service_account_name": {pfK8sPins + "\n      facts = { service_account_name = \"sa\" }\n      alias_name_source = \"sa\"",
			`{ mount = ["auth/ci/"], sa = ["terraform"] }`, `config.alias_name_source: "sa" can name more than one workload`},
		"no bound_audiences": {strings.Replace(pfK8sPins, `bound_audiences = ["warden"]`, ``, 1), `{ mount = ["auth/ci/"], username = ["system:serviceaccount:ci:tf"] }`,
			`config.bound_audiences: a group trusts this mount, so it sets bound_audiences`},
		"tls_skip_verify": {pfK8sPins + "\n      tls_skip_verify = true", `{ mount = ["auth/ci/"], username = ["system:serviceaccount:ci:tf"] }`,
			`bootstrap: auth "ci": a group trusts this mount, and tls_skip_verify is on: whoever answers in that server's place is admitted`},
		"a host over plain http": {strings.Replace(pfK8sPins, `"https://10.0.0.1:6443"`, `"http://10.0.0.1:6443"`, 1),
			`{ mount = ["auth/ci/"], username = ["system:serviceaccount:ci:tf"] }`, `kubernetes_host is plain http to a host that isn't loopback`},
	} {
		errs, _ := pfMessages(pfLoad(t, block(tc.config, tc.rule), false))
		assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, tc.want) }),
			"%s: want an error containing %q, got %q", name, tc.want, errs)
	}
	root := strings.Replace(strings.Replace(pfJWT(pfK8sPins, "warden-root", `{ mount = ["auth/ci/"], username = ["system:serviceaccount:ci:tf"] }`),
		`auth "jwt" "ci"`, `auth "kubernetes" "ci"`, 1), `rules = [{ mount = ["auth/ci/"]`,
		`valid_until = "`+time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339)+`"
    rules = [{ mount = ["auth/ci/"]`, 1)
	errs, _ = pfMessages(pfLoad(t, root, false))
	assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, "whose credential is a bearer token") }), "%q", errs)
}

// warden-root through the auto_auth_path cert mount needs a listener that
// hands over the certificate in the TLS handshake and holds its anchor,
// compared by content: two paths to one file pass. Without warden-root, a
// certificate that proves no key is a warning.
func TestPreflight_CertHandshake(t *testing.T) {
	caPath, _, _ := pfCA(t, "terraform-ca")
	link := filepath.Join(t.TempDir(), "same.pem")
	require.NoError(t, os.Symlink(caPath, link))
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	block := func(role string) string {
		return fmt.Sprintf(`bootstrap {
  auto_auth_path = "auth/terraform/"
  %s
  auth "cert" "terraform" {
    config = {
      trusted_ca_pem    = "file://%s"
      alias_name_source = "serial"
    }
  }
  group "break-glass" {
    roles       = [%q]
    valid_until = %q
    rules       = [{ mount = ["auth/terraform/"], serial = ["42"] }]
  }
}
`, pfOIDC, caPath, role, until)
	}
	listener := func(attrs string) string {
		return fmt.Sprintf("listener \"tcp\" {\n  address = \":8443\"\n  tls_cert_file = \"/c\"\n  tls_key_file = \"/k\"\n  %s\n}\n", attrs)
	}
	errsOf := func(extra string) ([]string, []string) { return pfMessages(pfLoad(t, extra, false)) }

	errs, _ := errsOf(block("warden-root"))
	assert.True(t, slices.ContainsFunc(errs, func(e string) bool {
		return strings.Contains(e, "no listener hands over a certificate in the TLS handshake")
	}), "%q", errs)

	_, otherPEMPath, _ := func() (string, string, string) { p, _, f := pfCA(t, "other"); return "", p, f }()
	errs, _ = errsOf(listener(`tls_client_ca_file = "`+otherPEMPath+`"`) + block("warden-root"))
	assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, "is in no listener's tls_client_ca_file") }), "%q", errs)

	errs, _ = errsOf(listener(`tls_client_ca_file = "`+link+`"`) + block("warden-root"))
	assert.Empty(t, errs, "the listener names the anchor's file by another path")

	// Without warden-root, a certificate no handshake takes reaches Warden
	// only in the header a trusted proxy forwards it in: with no listener
	// naming one, in no way.
	has := func(ws []string, want string) bool {
		return slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, want) })
	}
	const viaHeader, noWay = "the certificate proves no key", "the certificate reaches Warden in no way"
	proxied := func(attrs string) string {
		return listener(`trusted_proxies = ["10.0.0.0/8"]` + "\n  tls_disable = true\n  " + attrs)
	}
	for name, tc := range map[string]struct{ listeners, want, not string }{
		"a header":  {proxied(`trusted_proxy_client_cert_header = "x-ssl-client-cert"`), viaHeader, noWay},
		"no header": {proxied(""), noWay, viaHeader},
		"none":      {proxied(`trusted_proxy_client_cert_header = "none"`), noWay, viaHeader},
		"no anchor": {listener(`tls_client_ca_file = "`+otherPEMPath+`"`) + proxied(""), noWay, viaHeader},
		"no anchor, a header": {listener(`tls_client_ca_file = "`+otherPEMPath+`"`) +
			proxied(`trusted_proxy_client_cert_header = "x-ssl-client-cert"`), viaHeader, noWay},
	} {
		errs, warnings := errsOf(tc.listeners + block("warden-admin"))
		assert.Empty(t, errs, name)
		assert.True(t, has(warnings, tc.want), "%s: %q", name, warnings)
		assert.False(t, has(warnings, tc.not), "%s: %q", name, warnings)
	}
	_, warnings := errsOf(listener(`tls_client_ca_file = "`+link+`"`) + block("warden-admin"))
	assert.False(t, has(warnings, viaHeader) || has(warnings, noWay), "a listener takes it in the handshake: %q", warnings)

	// -validate-config, in a CI job without the listener's files: whether
	// the anchor is in them waits for the start.
	missingFile := listener(`tls_client_ca_file = "` + filepath.Join(t.TempDir(), "not-here.pem") + `"`)
	errs, warnings = pfMessages(pfLoad(t, missingFile+block("warden-root"), true))
	assert.Empty(t, errs)
	assert.True(t, slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "can't be read here") }), "%q", warnings)
	errs, _ = errsOf(missingFile + block("warden-root"))
	assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, "is in no listener's tls_client_ca_file") }),
		"at start, still an error: %q", errs)
}

// The warnings: no oidc mount, listeners that all require a client
// certificate, no warden-admin, no audit device, a mount no group trusts, a
// valid_until in the past.
func TestPreflight_Warnings(t *testing.T) {
	has := func(ws []string, want string) bool {
		return slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, want) })
	}
	_, warnings := pfMessages(pfLoad(t, pfJWT(pfJWTPins, "warden-viewer", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`), false))
	assert.False(t, has(warnings, "no oidc mount"))

	noOIDC := strings.Replace(pfJWT(pfJWTPins, "warden-viewer", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`), pfOIDC, "", 1)
	_, warnings = pfMessages(pfLoad(t, noOIDC, false))
	assert.True(t, has(warnings, "bootstrap: no oidc mount is declared"), "%q", warnings)
	assert.True(t, has(warnings, "bootstrap: no group grants warden-admin"), "%q", warnings)

	caPath, _, _ := pfCA(t, "clients")
	mtlsOnly := strings.Replace(preflightBase, "tls_disable = true", `tls_cert_file = "/c"
  tls_key_file = "/k"
  tls_client_ca_file = "`+caPath+`"`, 1)
	path := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(mtlsOnly, `audit "file"`, `audit_x "file"`, 1)+
		pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`)+
		"\n"), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	_, warnings = pfMessages(preflightBootstrap(conf, false, false, false))
	assert.True(t, has(warnings, `bootstrap: auth "operators": every listener requires a client certificate`), "%q", warnings)
	assert.True(t, has(warnings, "bootstrap: no audit device is declared"), "%q", warnings)

	unused := strings.Replace(pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`), `group "terraform"`,
		"auth \"jwt\" \"spare\" { config = {} }\n  group \"terraform\"", 1)
	_, warnings = pfMessages(pfLoad(t, unused, false))
	assert.True(t, has(warnings, `bootstrap: auth "spare": no group trusts it`), "%q", warnings)

	past := "bootstrap {\n" + pfOIDC + "\n group \"old\" {\n roles = [\"warden-viewer\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n valid_until = \"2020-01-01T00:00:00Z\"\n }\n}"
	_, warnings = pfMessages(pfLoad(t, past, false))
	assert.True(t, has(warnings, `bootstrap: group "old": valid_until is in the past`), "%q", warnings)
}

// References: a sensitive field takes one only, and the finding never holds
// the literal; any other value may take one, resolved, and is what the
// checks see and what is kept; a sensitive one is kept as written. A
// reference that doesn't resolve, or resolves to nothing, names the field
// and the reference. A reference in a label is an invalid name.
func TestPreflight_References(t *testing.T) {
	has := func(xs []string, want string) bool {
		return slices.ContainsFunc(xs, func(x string) bool { return strings.Contains(x, want) })
	}
	secret := func(v string) string {
		return strings.Replace(pfJWT(pfJWTPins, "warden-viewer", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`),
			`client_auth           = "none"`, `client_auth = "client_secret"
      client_secret = "`+v+`"`, 1)
	}
	t.Setenv("PF_SECRET", "p%ssw0rd")
	for _, literal := range []string{"p%ss", "env:secret", `{{ env "PF_SECRET" }}`} {
		pf := pfLoad(t, secret(literal), false)
		errs, _ := pfMessages(pf)
		assert.True(t, has(errs, `bootstrap: auth "operators": config.client_secret: a secret is given by reference only`), "%s: %q", literal, errs)
		for _, f := range pf.Findings {
			assert.NotContains(t, f.String(), "p%ss", "the finding never holds the literal")
			assert.NotContains(t, f.String(), "env:secret")
		}
	}

	pf := pfLoad(t, secret("env://PF_SECRET"), false)
	errs, _ := pfMessages(pf)
	assert.Empty(t, errs)
	require.NotNil(t, pf.Checked)
	assert.Equal(t, "env://PF_SECRET", pf.Checked.Auths[0].Config["client_secret"], "a sensitive value is kept as its reference")
	for _, f := range pf.Findings {
		assert.NotContains(t, f.String(), "p%ssw0rd")
	}

	// A non-sensitive reference is resolved, checked and kept.
	t.Setenv("PF_SUB", pfSub)
	t.Setenv("PF_AUDIENCES", "warden,other")
	pf = pfLoad(t, pfJWT(strings.Replace(pfJWTPins, `bound_audiences = ["warden"]`, `bound_audiences = "env://PF_AUDIENCES"`, 1),
		"warden-admin", `{ mount = ["auth/ci/"], sub = ["env://PF_SUB"] }`), false)
	errs, _ = pfMessages(pf)
	assert.Empty(t, errs)
	require.NotNil(t, pf.Checked)
	assert.Equal(t, []string{pfSub}, pf.Checked.Groups[1].Rules[0]["sub"])
	assert.Equal(t, "warden,other", pf.Checked.Auths[1].Config["bound_audiences"], "a comma list, parsed by the method")

	t.Setenv("PF_FALSE", "false")
	errs, _ = pfMessages(pfLoad(t, strings.Replace(pfJWT(pfJWTPins, "warden-admin", `{ mount = ["auth/ci/"], sub = ["`+pfSub+`"] }`),
		`client_auth           = "none"`, "client_auth = \"none\"\n      dpop_enabled = \"env://PF_FALSE\"", 1), false))
	assert.True(t, has(errs, "with dpop_enabled = false"), "a referenced bool is read as the method reads it: %q", errs)

	t.Setenv("PF_UNTIL", time.Now().Add(8*24*time.Hour).UTC().Format(time.RFC3339))
	errs, _ = pfMessages(pfLoad(t, "bootstrap {\n"+pfOIDC+"\n group \"root\" {\n roles = [\"warden-root\"]\n rules = [{ mount = [\"auth/operators/\"], idp_groups = [\"x\"] }]\n valid_until = \"env://PF_UNTIL\"\n }\n}", false))
	assert.True(t, has(errs, "is more than 7 days after this node's time"), "a referenced valid_until is held to the cap: %q", errs)

	caPath, caPEM, _ := pfCA(t, "kept")
	pf = pfLoad(t, fmt.Sprintf(`bootstrap {
  %s
  auth "cert" "pki" {
    config = { trusted_ca_pem = "file://%s" }
  }
}
`, pfOIDC, caPath), false)
	require.NotNil(t, pf.Checked, "%v", pf.Err())
	assert.Equal(t, strings.TrimSpace(caPEM), pf.Checked.Auths[1].Config["trusted_ca_pem"], "a file:// CA is resolved and kept")

	// Unresolved, empty, missing: errors naming the field and the reference.
	t.Setenv("PF_EMPTY", "  ")
	for ref, want := range map[string]string{
		"env://PF_UNSET":                       `config.client_secret: env PF_UNSET: not set`,
		"env://PF_EMPTY":                       `config.client_secret: env PF_EMPTY: empty`,
		"file://" + filepath.Join(caPath, "x"): `config.client_secret: file ` + filepath.Join(caPath, "x") + `: `,
		"env://":                               `config.client_secret: a reference names nothing after its prefix`,
	} {
		errs, _ := pfMessages(pfLoad(t, secret(ref), false))
		assert.True(t, has(errs, want), "%s: %q", ref, errs)
	}

	// A label is never a reference: it is an invalid name.
	errs, _ = pfMessages(pfLoad(t, "bootstrap {\n auth \"jwt\" \"env://X\" { config = {} }\n group \"env://Y\" {\n roles = [\"warden-viewer\"]\n rules = [{ mount = [\"auth/x/\"], a = [\"b\"] }]\n }\n}", false))
	assert.True(t, has(errs, `bootstrap: auth "env://X": each segment of a path`), "%q", errs)
	assert.True(t, has(errs, `bootstrap: group "env://Y": invalid group name`), "%q", errs)
}

// Under -validate-config a reference that doesn't resolve is a warning, and
// the exit status is 0; one malformed or empty is still an error. A Shamir
// seal, read from the config, is an error.
func TestPreflight_ValidateConfig(t *testing.T) {
	block := strings.Replace(pfJWT(pfJWTPins, "warden-viewer", `{ mount = ["auth/ci/"], sub = ["env://PF_NOT_IN_CI"] }`),
		`client_auth           = "none"`, `client_auth = "client_secret"
      client_secret = "file:///run/secrets/oidc"`, 1)
	errs, warnings := pfMessages(pfLoad(t, block, true))
	assert.Empty(t, errs)
	assert.Contains(t, strings.Join(warnings, "\n"), "env PF_NOT_IN_CI: not set; the checks that need it are skipped")
	assert.Contains(t, strings.Join(warnings, "\n"), "file /run/secrets/oidc: no such file; the checks that need it are skipped")

	// An unresolved value skips only the checks that read it: the mount the
	// rule trusts is still held to its pins, every finding in one pass.
	errs, _ = pfMessages(pfLoad(t, strings.Replace(block, `bound_issuer    = "https://issuer.example.com"`, ``, 1), true))
	assert.True(t, slices.ContainsFunc(errs, func(e string) bool {
		return strings.Contains(e, "config.bound_issuer: a group trusts this mount, so it sets bound_issuer")
	}), "%q", errs)

	path := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(path, []byte(preflightBase+`seal "static" {
  current_key_id = "k1"
  current_key    = "file:///k"
}
`+block), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, validateConfig(conf, &out), "exit status 0")
	assert.Contains(t, out.String(), "warning: ")
	assert.Contains(t, out.String(), "the config is valid")

	t.Setenv("PF_BLANK", " ")
	for name, ref := range map[string]string{"malformed": "env://", "empty": "env://PF_BLANK", "relative": "file://secrets/x"} {
		errs, _ := pfMessages(pfLoad(t, strings.Replace(block, "env://PF_NOT_IN_CI", ref, 1), true))
		assert.NotEmpty(t, errs, name)
	}

	conf.Seals = nil
	out.Reset()
	err = validateConfig(conf, &out)
	require.Error(t, err)
	assert.Equal(t, "the config is not valid: 1 errors, printed above", err.Error(), "the findings are printed once")
	assert.Equal(t, 1, strings.Count(out.String(), "bootstrap: the seal in use is Shamir"))
	assert.Equal(t, 1, strings.Count(out.String(), "warning: no seal block: the server uses the Shamir seal, which is deprecated"))

	// Shamir with no bootstrap block: deprecated, still a valid config.
	bootstrap := conf.Bootstrap
	conf.Bootstrap = nil
	out.Reset()
	require.NoError(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), "warning: no seal block: the server uses the Shamir seal, which is deprecated")
	assert.Contains(t, out.String(), "the config is valid")
	conf.Bootstrap = bootstrap

	// The storage's connection_url reference: unresolved here, a warning;
	// empty, an error.
	conf.Seals = []config.KMS{{Type: "static"}}
	conf.Storage = &config.StorageBlock{Type: "postgres", ConnectionUrl: "env://PF_DB_NOT_IN_CI"}
	out.Reset()
	require.NoError(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), "warning: storage.connection_url: env PF_DB_NOT_IN_CI: not set; it is resolved at start")
	conf.Storage.ConnectionUrl = "env://PF_BLANK"
	out.Reset()
	require.Error(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), "error: storage.connection_url: env PF_BLANK: empty")

	// A seal's and the signer's references, as the storage's; one that names
	// a reference of the seal library's own is an error too.
	conf.Storage = nil
	conf.Seals = []config.KMS{{Type: "transit", Token: "env://PF_SEAL_NOT_IN_CI"}}
	out.Reset()
	require.NoError(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), `warning: seal "transit": token: env PF_SEAL_NOT_IN_CI: not set; it is resolved at start`)
	conf.Seals[0].Token = "env://PF_BLANK"
	out.Reset()
	require.Error(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), `error: seal "transit": token: env PF_BLANK: empty`)
	// A relative path resolves nowhere: an error, as the start says.
	conf.Seals[0].Token = "file://secrets/token"
	out.Reset()
	require.Error(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), `error: seal "transit": token: file secrets/token: not an absolute path`)
	t.Setenv("PF_SEAL_REF", "env:OTHER")
	conf.Seals[0].Token = "env://PF_SEAL_REF"
	out.Reset()
	require.Error(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), "itself a reference")
	conf.Seals[0].Token = "s.literal"
	conf.Signer = &config.SignerBlock{Type: "transit", Token: "env://PF_SIGNER_NOT_IN_CI"}
	out.Reset()
	require.NoError(t, validateConfig(conf, &out))
	assert.Contains(t, out.String(), `warning: signer "transit": token: env PF_SIGNER_NOT_IN_CI: not set; it is resolved at start`)
}

// testCustodian is a custodian type that issues token and database badges, and
// whose local checks fail with checkErr when it is set.
type testCustodian struct{ checkErr error }

func (c testCustodian) Issues() []badge.Type {
	return []badge.Type{badge.TypeToken, badge.TypeDatabase}
}
func (c testCustodian) Describe() string { return "https://vault.example.com" }
func (c testCustodian) NewCustodian(map[string]string, badge.Options) (badge.Custodian, error) {
	return c, nil
}
func (c testCustodian) Check(context.Context) ([]string, error) {
	return []string{"its key lives long"}, c.checkErr
}
func (c testCustodian) NewBadge(typ badge.Type, name string, _ map[string]string) (badge.Badge, error) {
	return testBadge{typ: typ, name: name}, nil
}

// testBadge has the methods of a token badge, which no test calls, and those
// of a database badge.
type testBadge struct {
	badge.TokenSession
	typ  badge.Type
	name string
}

func (b testBadge) Type() badge.Type                         { return b.typ }
func (b testBadge) Name() string                             { return b.name }
func (b testBadge) Describe() string                         { return "auth role: " + b.name }
func (b testBadge) SignIn(context.Context) ([]string, error) { return nil, nil }
func (b testBadge) Forget()                                  {}

func (b testBadge) Login(context.Context) (badge.Login, error) {
	return badge.Login{User: b.name, Password: "pw-1"}, nil
}

func (b testBadge) LoginRefused(_ context.Context, refused badge.Login) (badge.Login, error) {
	return badge.Login{User: refused.User, Password: "after " + refused.Password}, nil
}

// loadStorage loads a config with that storage block and custodian "test",
// which holds a database badge and a token badge.
func loadStorage(t *testing.T, storage string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(preflightBase, `storage "inmem" {}`, storage, 1)+`
seal "static" {
  current_key_id = "k1"
  current_key    = "file:///k"
}
custodian "test" {
  badge "database" "warden-storage" {}
  badge "token" "warden-seal" {}
}
`), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	return conf
}

// The storage signs in with the badge it names: the backend is given its
// logins, and never the badge's name.
func TestBuildStorage_Badge(t *testing.T) {
	savedTypes, savedPostgres := custodianTypes, storageBackends["postgres"]
	t.Cleanup(func() { custodianTypes, storageBackends["postgres"] = savedTypes, savedPostgres })
	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	var got physical.Options
	storageBackends["postgres"] = func(conf map[string]string, logger hclog.Logger, opts physical.Options) (phy.Backend, error) {
		got = opts
		assert.NotContains(t, conf, "badge")
		return storageBackends["inmem"](nil, logger, opts)
	}

	conf := loadStorage(t, `storage "postgres" {
  badge          = "warden-storage"
  connection_url = "postgres://db.example.com/warden"
}`)
	logger := buildGatedLogger(conf)
	badges, err := buildBadges(conf, logger)
	require.NoError(t, err)
	_, err = buildStorage(conf, badges, logger)
	require.NoError(t, err)
	require.NotNil(t, got.Login)
	login, err := got.Login(t.Context(), nil)
	require.NoError(t, err)
	assert.Equal(t, physical.Login{User: "warden-storage", Password: "pw-1"}, login)
	login, err = got.Login(t.Context(), &login)
	require.NoError(t, err)
	assert.Equal(t, physical.Login{User: "warden-storage", Password: "after pw-1"}, login)

	info := map[string]string{}
	keys := badgeInfo(badges, info)
	assert.Equal(t, []string{"custodian test", "custodian test badge 1", "custodian test badge 2"}, keys)
	assert.Equal(t, map[string]string{
		"custodian test":         "https://vault.example.com",
		"custodian test badge 1": `database "warden-storage" (auth role: warden-storage, used by: storage "postgres")`,
		"custodian test badge 2": `token "warden-seal" (auth role: warden-seal, used by: nothing in this config)`,
	}, info)
}

// -validate-config checks the badge a storage names, and that its URL leaves
// the password to it.
func TestValidateConfig_StorageBadge(t *testing.T) {
	saved := custodianTypes
	t.Cleanup(func() { custodianTypes = saved })
	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	t.Setenv("PF_PG_URL", "postgres://warden:s3cret@db/warden")

	for name, tc := range map[string]struct {
		storage string
		want    string // "" when it is valid
	}{
		"good": {`storage "postgres" {
  badge                = "warden-storage"
  connection_url       = "postgres://warden@db/warden"
  max_idle_connections = 10
}`, ""},
		"no such badge":     {`storage "postgres" { badge = "nope" }`, `storage "postgres": no badge named "nope" in this server's config; declared: warden-seal, warden-storage`},
		"a token badge":     {`storage "postgres" { badge = "warden-seal" }`, `storage "postgres": badge "warden-seal" is a token badge; this storage takes a database badge`},
		"a storage without": {`storage "inmem" { badge = "warden-storage" }`, `storage "inmem" takes no badge`},
		"a password": {`storage "postgres" {
  badge          = "warden-storage"
  connection_url = "postgres://warden:s3cret@db/warden"
}`, `storage "postgres": connection_url holds a password, and the storage's badge gives it one; take it out of the URL`},
		"a password behind a reference": {`storage "postgres" {
  badge          = "warden-storage"
  connection_url = "env://PF_PG_URL"
}`, `storage "postgres": connection_url holds a password, and the storage's badge gives it one; take it out of the URL`},
	} {
		var out bytes.Buffer
		err := validateConfig(loadStorage(t, tc.storage), &out)
		assert.NotContains(t, out.String(), "s3cret", name)
		if tc.want == "" {
			require.NoError(t, err, "%s: %s", name, out.String())
			assert.NotContains(t, out.String(), "max_idle_connections", name)
			assert.NotContains(t, out.String(), `"warden-storage": nothing names it`, name)
			continue
		}
		require.Error(t, err, name)
		assert.Regexp(t, `error: \S+warden\.hcl:2,1-\d+: `+regexp.QuoteMeta(tc.want), out.String(), name)
		assert.Equal(t, 1, strings.Count(out.String(), "error: "), "%s: %s", name, out.String())
	}

	// A small pool, and a badge no storage names, are warnings.
	var out bytes.Buffer
	require.NoError(t, validateConfig(loadStorage(t, `storage "postgres" { badge = "warden-storage" }`), &out))
	assert.Contains(t, out.String(), `storage "postgres": max_idle_connections is not set, so 2 connections are kept open`)
	out.Reset()
	require.NoError(t, validateConfig(loadStorage(t, `storage "postgres" { connection_url = "postgres://warden:s3cret@db/warden" }`), &out))
	assert.Contains(t, out.String(), `badge "database" "warden-storage": nothing names it`)
	assert.NotContains(t, out.String(), "max_idle_connections")
}

// loadSealAndSigner loads a config with those blocks and custodian "test",
// which holds the token badges warden-seal and warden-signer and a database
// badge.
func loadSealAndSigner(t *testing.T, blocks string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "warden.hcl")
	require.NoError(t, os.WriteFile(path, []byte(preflightBase+blocks+`
custodian "test" {
  badge "token" "warden-seal" {}
  badge "token" "warden-signer" {}
  badge "database" "warden-storage" {}
}
`), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	return conf
}

// -validate-config checks the badges a seal and a signer name, and that they
// leave to the custodian what is its own.
func TestValidateConfig_SealAndSignerBadges(t *testing.T) {
	saved := custodianTypes
	t.Cleanup(func() { custodianTypes = saved })
	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	seal := func(typ, attrs string) string {
		return fmt.Sprintf("seal %q {\n  key_name = \"k\"\n%s\n}\n", typ, attrs)
	}
	signer := func(attrs string) string {
		return "signer \"transit\" {\n  mount_path = \"transit\"\n" + attrs + "\n}\n"
	}
	const named, signerNamed = `badge = "warden-seal"`, `badge = "warden-signer"`

	for name, tc := range map[string]struct {
		blocks   string
		sealType string // WARDEN_SEAL_TYPE
		want     []string
	}{
		"good": {seal("transit", named) + signer(signerNamed), "", nil},
		// The old seal and the new one, on one KMS, are one consumer.
		"two seals": {seal("transit", named) + seal("transit", named) + signer(signerNamed), "", nil},
		"one badge for both": {seal("transit", named) + signer(named), "",
			[]string{`signer "transit": badge "warden-seal" is already named by seal "transit" at `}},
		"a database badge": {seal("transit", `badge = "warden-storage"`), "",
			[]string{`seal "transit": badge "warden-storage" is a database badge; this seal takes a token badge`}},
		"another seal type":             {seal("awskms", named), "", []string{`seal "awskms" takes no badge`}},
		"another type by the variable":  {seal("transit", named), "awskms", []string{`seal "awskms" takes no badge`}},
		"transit by the variable alone": {seal("awskms", named), "transit", nil},
		"what the custodian has": {seal("transit", named+"\ntoken = \"s.x\"\naddress = \"https://kms\"") + signer(signerNamed+"\ntls_skip_verify = \"true\""), "",
			[]string{
				`seal "transit": token, address can't be set beside badge: the custodian says how to reach the server and signs in to it`,
				`signer "transit": tls_skip_verify can't be set beside badge: the custodian says how to reach the server and signs in to it`,
			}},
	} {
		t.Setenv("WARDEN_SEAL_TYPE", tc.sealType)
		var out bytes.Buffer
		err := validateConfig(loadSealAndSigner(t, tc.blocks), &out)
		if tc.want == nil {
			require.NoError(t, err, "%s: %s", name, out.String())
			assert.NotContains(t, out.String(), `badge "token" "warden-seal": nothing names it`, name)
			continue
		}
		require.Error(t, err, name)
		assert.Equal(t, len(tc.want), strings.Count(out.String(), "error: "), "%s: %s", name, out.String())
		for _, want := range tc.want {
			assert.Regexp(t, `error: \S+warden\.hcl:\d+,1-\d+: `+regexp.QuoteMeta(want), out.String(), name)
		}
	}
}

// The seal is built with the badge it names, and the signer is given its own.
func TestSetSeal_Badge(t *testing.T) {
	savedTypes, savedWrapper := custodianTypes, configutil.ConfigureWrapper
	t.Cleanup(func() { custodianTypes, configutil.ConfigureWrapper = savedTypes, savedWrapper })
	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	var got []string
	configutil.ConfigureWrapper = func(_ context.Context, kms *config.KMS, session badge.TokenSession, _ *[]string, _ *map[string]string, _ *log.GatedLogger, _ ...wrapping.Option) (wrapping.Wrapper, error) {
		name := "none"
		if session != nil {
			name = session.(badge.Badge).Name()
		}
		got = append(got, kms.Type+" "+name)
		return aead.NewWrapper(), nil
	}
	conf := loadSealAndSigner(t, `
seal "static" {}
seal "transit" {
  badge = "warden-seal"
}
signer "transit" {
  badge      = "warden-signer"
  mount_path = "transit"
}
`)
	logger := buildGatedLogger(conf)
	badges, err := buildBadges(conf, logger)
	require.NoError(t, err)
	var keys []string
	_, _, _, _, _, err = setSeal(t.Context(), conf, badges, logger, &keys, map[string]string{})
	require.NoError(t, err)
	assert.Equal(t, []string{"static none", "transit warden-seal"}, got)

	b, err := lookupToken(badges, conf.Signer.Badge, kindSigner, conf.Signer.Type)
	require.NoError(t, err)
	assert.Equal(t, "warden-signer", b.Name())
	b, err = lookupToken(badges, "", kindSigner, "transit")
	require.NoError(t, err)
	assert.Nil(t, b)
	_, err = lookupToken(badges, "warden-seal", kindSigner, "transit")
	assert.ErrorContains(t, err, "already named by seal")
}

// -validate-config checks the custodians and their badges: each finding is an
// error of its own, and what is only on the server a warning.
func TestValidateConfig_Custodians(t *testing.T) {
	savedTypes, savedConsumers := custodianTypes, badgeConsumers
	t.Cleanup(func() { custodianTypes, badgeConsumers = savedTypes, savedConsumers })

	validate := func(blocks string) (string, error) {
		path := filepath.Join(t.TempDir(), "warden.hcl")
		require.NoError(t, os.WriteFile(path, []byte(preflightBase+`seal "static" {
  current_key_id = "k1"
  current_key    = "file:///k"
}
`+blocks), 0o600))
		conf, err := config.LoadConfig(path)
		require.NoError(t, err)
		var out bytes.Buffer
		err = validateConfig(conf, &out)
		return out.String(), err
	}

	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	out, err := validate("custodian \"aws\" {}\ncustodian \"tset\" {}\n")
	require.EqualError(t, err, "the config is not valid: 2 errors, printed above")
	assert.Contains(t, out, `custodian "aws": this custodian type is reserved for a later release; this release has: test`)
	assert.Contains(t, out, `custodian "tset": unknown custodian type; this release has: test`)
	assert.Equal(t, 2, strings.Count(out, "error: "))

	const block = "custodian \"test\" {\n  badge \"token\" \"warden-seal\" {}\n}\n"
	badgeConsumers = nil
	out, err = validate(block)
	require.NoError(t, err)
	assert.NotContains(t, out, "nothing names it", "no block of the config takes a token badge")

	badgeConsumers = savedConsumers
	custodianTypes["test"] = testCustodian{checkErr: errors.New("token_file: no such file")}
	out, err = validate(block)
	require.NoError(t, err, "CI holds no token file")
	assert.Contains(t, out, `custodian "test": badge "token" "warden-seal": nothing names it`)
	assert.Contains(t, out, `custodian "test": token_file: no such file; it is checked again at start`)
	assert.Contains(t, out, `custodian "test": its key lives long`)
	assert.Equal(t, 0, strings.Count(out, "error: "))

	// The vault type is registered.
	custodianTypes = savedTypes
	out, err = validate(`custodian "vault" {
  auth_method = "token_file"
  address     = "https://vault.example.com:8200"
  audience    = "https://vault.example.com:8200"
  auth_mount  = "kubernetes"
  token_file  = "/no/such/token"
  badge "token" "warden-seal" { auth_role = "warden-seal" }
}
`)
	require.NoError(t, err)
	assert.Contains(t, out, `custodian "vault": token_file /no/such/token: no such file; it is checked again at start`)
}

// A custodian's server that is down stops the start, with a hint about this
// server's own config: the CLI's is for a client of Warden's.
func TestHintUnreachable(t *testing.T) {
	enc := base64.RawURLEncoding
	claims := fmt.Sprintf(`{"aud":"warden","exp":%d}`, time.Now().Add(time.Hour).Unix())
	dir := t.TempDir()
	token, path := filepath.Join(dir, "token"), filepath.Join(dir, "warden.hcl")
	require.NoError(t, os.WriteFile(token, []byte(enc.EncodeToString([]byte(`{"alg":"RS256"}`))+"."+enc.EncodeToString([]byte(claims))+".c2ln"), 0o600))
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `%s
seal "transit" {
  badge      = "warden-seal"
  key_name   = "k"
  mount_path = "transit/"
}
custodian "vault" {
  auth_method = "token_file"
  address     = "http://127.0.0.1:1"
  audience    = "warden"
  auth_mount  = "kubernetes"
  token_file  = %q
  badge "token" "warden-seal" { auth_role = "warden-seal" }
}
`, preflightBase, token), 0o600))
	conf, err := config.LoadConfig(path)
	require.NoError(t, err)
	badges, err := buildBadges(conf, buildGatedLogger(conf))
	require.NoError(t, err)
	_, err = badges.SignIn(t.Context(), kindSeal, kindStorage)
	require.ErrorContains(t, err, "sign-in failed")

	var out bytes.Buffer
	helpers.SetErrorWriter(&out)
	t.Cleanup(func() { helpers.SetErrorWriter(os.Stderr) })
	assert.Equal(t, helpers.ExitNetwork, helpers.RenderError(hintUnreachable(err)))
	assert.Contains(t, out.String(), "what the server's config names: a custodian, a seal, the storage")
	assert.NotContains(t, out.String(), "WARDEN_ADDR")

	assert.NoError(t, hintUnreachable(nil))
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	_, inUse := net.Listen("tcp", taken.Addr().String())
	require.Error(t, inUse)
	for _, other := range []error{errors.New("tls_ca_cert /ca.pem: no such file"), inUse} {
		assert.Equal(t, other, hintUnreachable(other))
	}
}

// The seal -validate-config reads is the one setSeal would build: Shamir
// with no seal block, with only a disabled one, or when WARDEN_SEAL_TYPE
// says so.
func TestConfigSealShamir(t *testing.T) {
	assert.True(t, configSealShamir(&config.Config{}))
	static := config.KMS{Type: "static"}
	assert.False(t, configSealShamir(&config.Config{Seals: []config.KMS{static}}))
	// Disabled holds the seal-migration sentinel (TestKMS_IsDisabled).
	disabled := config.KMS{Type: "static", Disabled: "awskms"}
	assert.True(t, configSealShamir(&config.Config{Seals: []config.KMS{disabled}}))
	t.Setenv("WARDEN_SEAL_TYPE", "shamir")
	assert.True(t, configSealShamir(&config.Config{Seals: []config.KMS{static}}))

	// WARDEN_SEAL_TYPE names an auto-unseal seal: what setSeal builds with
	// no seal block too, but not over a migration's disabled first seal.
	t.Setenv("WARDEN_SEAL_TYPE", "awskms")
	assert.False(t, configSealShamir(&config.Config{}))
	assert.True(t, configSealShamir(&config.Config{Seals: []config.KMS{disabled}}))
}

// Shamir is deprecated: a warning names it, and says so when no seal block
// was written; an auto-unseal seal draws none.
func TestShamirDeprecation(t *testing.T) {
	assert.Empty(t, shamirDeprecation(nil, false), "no seal block, WARDEN_SEAL_TYPE names an auto-unseal seal")
	assert.Empty(t, shamirDeprecation([]config.KMS{{Type: "static"}}, false))

	noBlock := shamirDeprecation(nil, true)
	assert.Equal(t, "no seal block: the server uses the Shamir seal, which is deprecated; "+
		"the next release refuses to start without a seal block. Declare an auto-unseal seal", noBlock)

	written := shamirDeprecation([]config.KMS{{Type: "shamir"}}, true)
	assert.Equal(t, "the Shamir seal is deprecated and goes in the next release. Declare an auto-unseal seal", written)
	// A migration to Shamir, and WARDEN_SEAL_TYPE=shamir over a written seal.
	assert.Equal(t, written, shamirDeprecation([]config.KMS{{Type: "static", Disabled: "awskms"}}, true))
	assert.Equal(t, written, shamirDeprecation([]config.KMS{{Type: "static"}}, true))
}

// A static secret that a badge would replace is a warning that says where it is,
// in the order the clients look, and never what it is. Level off has none, and
// no level makes the config invalid.
func TestValidateConfig_StaticSecrets(t *testing.T) {
	saved := custodianTypes
	t.Cleanup(func() { custodianTypes = saved })
	custodianTypes = map[string]badge.CustodianType{"test": testCustodian{}}
	variables := []string{"WARDEN_PG_CONNECTION_URL", "PGPASSWORD", "TRANSIT_WRAPPER_TOKEN", "VAULT_TRANSIT_SEAL_TOKEN", "BAO_TOKEN", "VAULT_TOKEN", "WARDEN_SEAL_TYPE"}
	const (
		postgres = "storage \"postgres\" { connection_url = \"postgres://warden:s3cret@db/warden\" }\n"
		pgURL    = "storage \"postgres\" { connection_url = \"postgres://warden@db/warden\" }\n"
		inmem    = "storage \"inmem\" {}\n"
		static   = "seal \"static\" {\n  current_key_id = \"k1\"\n  current_key = \"file:///k\"\n}\n"
		database = `storage "postgres" signs in with the static password that %q holds; a database badge takes its place (keyless_enforcement_level = "off" silences this)`
		sealed   = `seal "transit" signs in with the static token that %q holds; a token badge takes its place (keyless_enforcement_level = "off" silences this)`
		signed   = `signer "transit" signs in with the static token that %q holds; a token badge takes its place (keyless_enforcement_level = "off" silences this)`
	)
	seal := func(attrs string) string { return "seal \"transit\" {\n  key_name = \"k\"\n" + attrs + "\n}\n" }
	signer := func(attrs string) string {
		if !strings.Contains(attrs, "badge") {
			attrs += "\naddress = \"https://kms\"" // the custodian has it otherwise
		}
		return "signer \"transit\" {\n  mount_path = \"transit\"\n" + attrs + "\n}\n"
	}
	in := fmt.Sprintf
	const token = `token = "s3cret"`

	for name, tc := range map[string]struct {
		blocks string
		env    map[string]string
		want   []string
	}{
		"none": {inmem + static, map[string]string{"BAO_TOKEN": "s3cret", "PGPASSWORD": "s3cret"}, nil},
		"all three": {postgres + seal(token) + signer(token), nil,
			[]string{in(database, "connection_url"), in(sealed, "token"), in(signed, "token")}},
		"badges": {`storage "postgres" { badge = "warden-storage" }` + "\n" + seal(`badge = "warden-seal"`) + signer(`badge = "warden-signer"`),
			map[string]string{"BAO_TOKEN": "s3cret", "PGPASSWORD": "s3cret", "TRANSIT_WRAPPER_TOKEN": "s3cret"}, nil},
		"a URL behind a reference": {"storage \"postgres\" { connection_url = \"env://PF_PG_URL\" }\n" + static,
			map[string]string{"PF_PG_URL": "postgres://warden:s3cret@db/warden"}, []string{in(database, "connection_url")}},
		"a URL that doesn't resolve": {"storage \"postgres\" { connection_url = \"env://PF_NOT_HERE\" }\n" + static, nil, nil},
		"a URL in the variable": {pgURL + static,
			map[string]string{"WARDEN_PG_CONNECTION_URL": "postgres://warden:s3cret@db/warden"}, []string{in(database, "WARDEN_PG_CONNECTION_URL")}},
		"the driver's variable":       {pgURL + static, map[string]string{"PGPASSWORD": "s3cret"}, []string{in(database, "PGPASSWORD")}},
		"no password":                 {pgURL + static, nil, nil},
		"no token":                    {inmem + seal("") + signer(""), nil, nil},
		"the clients' variable":       {inmem + seal("") + signer(""), map[string]string{"VAULT_TOKEN": "s3cret"}, []string{in(sealed, "VAULT_TOKEN"), in(signed, "VAULT_TOKEN")}},
		"the first set, though empty": {inmem + static + signer(""), map[string]string{"BAO_TOKEN": "", "VAULT_TOKEN": "s3cret"}, nil},
		"the seal's variable first": {inmem + seal(token) + signer(token), map[string]string{"VAULT_TRANSIT_SEAL_TOKEN": "s3cret", "BAO_TOKEN": "s3cret"},
			[]string{in(sealed, "VAULT_TRANSIT_SEAL_TOKEN"), in(signed, "token")}},
		"the first of the seal's two": {inmem + seal(token), map[string]string{"TRANSIT_WRAPPER_TOKEN": "s3cret", "VAULT_TRANSIT_SEAL_TOKEN": "s3cret"},
			[]string{in(sealed, "TRANSIT_WRAPPER_TOKEN")}},
		"another seal by the variable": {inmem + seal(token), map[string]string{"WARDEN_SEAL_TYPE": "awskms"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range variables {
				t.Setenv(v, "") // so that its value is restored
				require.NoError(t, os.Unsetenv(v))
			}
			for v, value := range tc.env {
				t.Setenv(v, value)
			}
			for _, level := range []string{"", "warn", "enforce", "off"} {
				setting := ""
				if level != "" {
					setting = fmt.Sprintf("keyless_enforcement_level = %q\n", level)
				}
				path := filepath.Join(t.TempDir(), "warden.hcl")
				require.NoError(t, os.WriteFile(path, []byte(setting+strings.Replace(preflightBase, "storage \"inmem\" {}", "", 1)+tc.blocks+`
custodian "test" {
  badge "database" "warden-storage" {}
  badge "token" "warden-seal" {}
  badge "token" "warden-signer" {}
}
`), 0o600))
				conf, err := config.LoadConfig(path)
				require.NoError(t, err)
				var out bytes.Buffer
				require.NoError(t, validateConfig(conf, &out), out.String())
				assert.NotContains(t, out.String(), "s3cret")
				want := tc.want
				if level == "off" {
					want = nil
				}
				assert.Equal(t, len(want), strings.Count(out.String(), "signs in with the static"), "%q: %s", level, out.String())
				for _, w := range want {
					assert.Regexp(t, `warning: \S+warden\.hcl:\d+,1-\d+: `+regexp.QuoteMeta(w), out.String(), level)
				}
			}
		})
	}
}

// Every finding is reported in one pass.
func TestPreflight_OnePass(t *testing.T) {
	errs, _ := pfMessages(pfLoad(t, `bootstrap {
  auth "nope" "a" { config = {} }
  auth "jwt" "_b" { config = {} }
  group "g" {
    roles = ["deploy"]
    rules = [{ mount = ["auth/missing/"], x = [""] }]
  }
}
`, false))
	for _, want := range []string{`"nope" is not a registered auth method`, `path cannot start with hyphen or underscore`,
		`"deploy" is not a built-in role`, `"auth/missing/" is not exactly`, `rules[0]: selector "x": empty value`} {
		assert.True(t, slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, want) }), "%s in %q", want, errs)
	}
}

// With a bootstrap block in the config, an empty one included, the unseal
// loop initializes uninitialized storage itself and unseals the node: no one
// calls sys/init, which is closed.
func TestRunUnseal_InitializesWithABootstrapBlock(t *testing.T) {
	access, _ := core.NewTestSeal(&core.TestSealOpts{Secret: []byte("bootstrap-test-seal")})
	as, err := core.NewAutoSeal(access)
	require.NoError(t, err)
	phys, err := storageBackends["inmem"](nil, nil, physical.Options{})
	require.NoError(t, err)
	logger, _ := log.NewGatedLogger(log.DefaultConfig(), log.GatedWriterConfig{})
	c, err := core.NewCore(&core.CoreConfig{Physical: phys, Seal: as, Logger: logger, Bootstrap: &config.BootstrapBlock{}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Shutdown() })
	require.True(t, c.BootstrapConfigured())

	done := make(chan struct{})
	go func() {
		runUnseal(context.Background(), c, context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the unseal loop never ended")
	}
	assert.False(t, c.Sealed())
	init, err := c.Initialized(context.Background())
	require.NoError(t, err)
	assert.True(t, init)
}

// A provider that lets git's first request through without a credential carries
// Git, so its pushes must reach the git policies: it says which requests are
// pushes, and refuses what a host could take for one.
func TestProviders_GitPushesAreJudged(t *testing.T) {
	logger, _ := log.NewGatedLogger(log.DefaultConfig(), log.GatedWriterConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // so that nothing is sent, whatever a provider does
	request := func(method, path string) *wardenlogical.Request {
		w := httptest.NewRecorder()
		return &wardenlogical.Request{
			Path: path, HTTPRequest: httptest.NewRequest(method, "/v1/m/"+path, http.NoBody),
			ResponseWriter: w, Streamed: true,
		}
	}
	var carryGit []string
	for typ, factory := range providers {
		b, err := factory(context.Background(), &wardenlogical.BackendConfig{Logger: logger, StorageView: &sdklogical.InmemStorage{}})
		require.NoError(t, err, typ)
		probe := request("GET", "gateway/o/r.git/info/refs")
		stream, ok := b.(interface {
			IsUnauthenticatedPath(r *http.Request, path string) bool
		})
		if !ok || !stream.IsUnauthenticatedPath(probe.HTTPRequest, probe.Path) {
			continue
		}
		carryGit = append(carryGit, typ)

		git, ok := b.(wardenlogical.GitPushEnforced)
		require.True(t, ok, typ)
		_, push := git.GitPush(request("POST", "gateway/o/r.git/git-receive-pack").HTTPRequest)
		assert.True(t, push, "%s: a push is not judged", typ)

		misplaced := request("POST", "gateway/o/r/git-receive-pack")
		_, _ = b.HandleRequest(ctx, misplaced)
		answer := misplaced.ResponseWriter.(*httptest.ResponseRecorder)
		assert.Equal(t, http.StatusBadRequest, answer.Code, "%s: %s", typ, answer.Body)
		assert.Contains(t, answer.Body.String(), "git-receive-pack only", typ)

		// A refused push is answered in a form git shows.
		renderer, ok := b.(wardenlogical.GatewayErrorRenderer)
		require.True(t, ok, typ)
		refused := request("POST", "gateway/o/r.git/git-receive-pack")
		refused.GitPush = &wardenlogical.GitPushDescriptor{}
		resp := renderer.RenderGatewayError(refused, &wardenlogical.GatewayFailure{
			Class: wardenlogical.GatewayFailureDenied, Status: http.StatusForbidden, Err: sdklogical.ErrPermissionDenied,
			Authenticated: true,
		})
		if assert.NotNil(t, resp, "%s: a refused push is not answered as git reads it", typ) {
			assert.Equal(t, http.StatusOK, resp.StatusCode, typ)
		}
	}
	slices.Sort(carryGit)
	assert.Equal(t, []string{"forgejo", "github", "gitlab"}, carryGit)
}
