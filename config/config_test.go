package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestInterpolateEnv(t *testing.T) {
	t.Setenv("WARDEN_TEST_HOST", "warden-0.warden-headless.warden.svc")
	t.Setenv("WARDEN_TEST_EMPTY", "")

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "simple substitution",
			in:   `api_addr = "https://{{ env "WARDEN_TEST_HOST" }}:8400"`,
			want: `api_addr = "https://warden-0.warden-headless.warden.svc:8400"`,
		},
		{
			name: "missing var expands to empty",
			in:   `x = "{{ env "WARDEN_TEST_NOT_SET" }}"`,
			want: `x = ""`,
		},
		{
			name: "empty var expands to empty",
			in:   `x = "{{ env "WARDEN_TEST_EMPTY" }}"`,
			want: `x = ""`,
		},
		{
			name: "HCL-native ${...} is left untouched",
			in:   `path = "${some_hcl_ref}"`,
			want: `path = "${some_hcl_ref}"`,
		},
		{
			name: "no interpolation needed",
			in:   `log_level = "trace"`,
			want: `log_level = "trace"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := InterpolateEnv([]byte(tt.in))
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(got))
		})
	}
}

func TestLoadConfig_EnvInterpolation(t *testing.T) {
	t.Setenv("WARDEN_TEST_API_ADDR", "https://node1.warden.svc:8400")
	t.Setenv("WARDEN_TEST_CLUSTER_ADDR", "https://node1.warden.svc:8401")

	dir := t.TempDir()
	hcl := `
api_addr     = "{{ env "WARDEN_TEST_API_ADDR" }}"
cluster_addr = "{{ env "WARDEN_TEST_CLUSTER_ADDR" }}"

storage "postgres" {
  connection_url = "postgres://x:y@host:5432/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`
	p := writeFile(t, dir, "warden.hcl", hcl)

	cfg, err := LoadConfig(p)
	require.NoError(t, err)
	assert.Equal(t, "https://node1.warden.svc:8400", cfg.APIAddr)
	assert.Equal(t, "https://node1.warden.svc:8401", cfg.ClusterAddr)
}

func TestLoadConfigDir_LexicalMergeOrder(t *testing.T) {
	dir := t.TempDir()

	// Base file: full HCL with placeholder values that the overlay will replace.
	writeFile(t, dir, "00-base.hcl", `
log_level    = "info"
log_format   = "json"
api_addr     = "https://placeholder:8400"
cluster_addr = "https://placeholder:8401"

storage "postgres" {
  connection_url = "postgres://placeholder/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`)

	// Overlay file: only overrides log_level, api_addr, and the storage block
	// (mirrors the ConfigMap+Secret split where the Secret owns the storage block).
	writeFile(t, dir, "10-overlay.hcl", `
log_level = "debug"
api_addr  = "https://final:8400"

storage "postgres" {
  connection_url = "postgres://real-user:real-password@db:5432/warden"
}
`)

	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	assert.Equal(t, "debug", cfg.LogLevel, "overlay should override log_level")
	assert.Equal(t, "json", cfg.LogFormat, "log_format should be preserved from base")
	assert.Equal(t, "https://final:8400", cfg.APIAddr, "overlay should override api_addr")
	assert.Equal(t, "https://placeholder:8401", cfg.ClusterAddr, "cluster_addr should be preserved from base")
	require.NotNil(t, cfg.Storage)
	assert.Equal(t, "postgres://real-user:real-password@db:5432/warden", cfg.Storage.ConnectionUrl, "overlay should replace storage block")
	require.Len(t, cfg.Listeners, 1)
	assert.Equal(t, ":8400", cfg.Listeners[0].Address, "listener should be preserved from base")
}

func TestLoadConfigDir_EnvInterpolation(t *testing.T) {
	t.Setenv("WARDEN_TEST_DB_URL", "postgres://prod-user:prod-pw@db:5432/warden")
	t.Setenv("WARDEN_TEST_API_HOST", "node1.warden.svc")

	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", `
api_addr = "https://{{ env "WARDEN_TEST_API_HOST" }}:8400"

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`)
	writeFile(t, dir, "10-secrets.hcl", `
storage "postgres" {
  connection_url = "{{ env "WARDEN_TEST_DB_URL" }}"
}
`)

	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	assert.Equal(t, "https://node1.warden.svc:8400", cfg.APIAddr)
	require.NotNil(t, cfg.Storage)
	assert.Equal(t, "postgres://prod-user:prod-pw@db:5432/warden", cfg.Storage.ConnectionUrl)
}

func TestLoadConfigDir_IgnoresNonHCLFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", `
log_level = "info"

storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`)
	writeFile(t, dir, "README.md", "not a config file")
	writeFile(t, dir, "warden.hcl.bak", "log_level = \"this should be ignored\"")

	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	assert.Equal(t, "info", cfg.LogLevel)
}

func TestLoadConfigDir_EmptyDirIsAnError(t *testing.T) {
	dir := t.TempDir()
	_, err := LoadConfigDir(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no .hcl files")
}

func TestLoadConfigDir_MissingDirIsAnError(t *testing.T) {
	_, err := LoadConfigDir(filepath.Join(t.TempDir(), "does-not-exist"))
	require.Error(t, err)
}

func TestLoadConfigDir_PropagatesParseErrors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "broken.hcl", `this is not valid hcl {{{`)
	_, err := LoadConfigDir(dir)
	require.Error(t, err)
}

func TestLoadConfigDir_ValidatesMergedResult(t *testing.T) {
	dir := t.TempDir()
	// Base has an invalid ip_binding_policy that the overlay corrects.
	// Validation must run on the merged result, not per file, otherwise
	// the base would be rejected even though the final config is fine.
	writeFile(t, dir, "00-base.hcl", `
ip_binding_policy = "bogus"

storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`)
	writeFile(t, dir, "10-overlay.hcl", `
ip_binding_policy = "optional"
`)
	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	assert.Equal(t, "optional", cfg.IPBindingPolicy)
}

func TestLoadConfigDir_RejectsInvalidMergedResult(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", `
ip_binding_policy = "bogus"

storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`)
	_, err := LoadConfigDir(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ip_binding_policy")
}

// TestLoadConfig_AuditBlock exercises the two-label audit block syntax:
// `audit "TYPE" "PATH" { options = { ... } }`. The block flows through
// HCL decode → validateConfig → Config.Audits, and the Options map is
// preserved verbatim for the audit factory to consume.
func TestLoadConfig_AuditBlock(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", `
ip_binding_policy = "optional"

storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}

audit "file" "default" {
  description = "primary file audit"
  options = {
    file_path = "/var/log/warden/audit.log"
  }
}

audit "file" "stdout" {
  options = {
    file_path = "/dev/stdout"
  }
}
`)
	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Audits, 2)

	assert.Equal(t, "file", cfg.Audits[0].Type)
	assert.Equal(t, "default", cfg.Audits[0].Path)
	assert.Equal(t, "primary file audit", cfg.Audits[0].Description)
	assert.Equal(t, "/var/log/warden/audit.log", cfg.Audits[0].Options["file_path"])

	assert.Equal(t, "stdout", cfg.Audits[1].Path)
	assert.Equal(t, "/dev/stdout", cfg.Audits[1].Options["file_path"])

	// .Config() returns the options as map[string]any (the shape Core consumes)
	cfgMap := cfg.Audits[0].Config()
	assert.Equal(t, "/var/log/warden/audit.log", cfgMap["file_path"])
}

func TestValidateConfig_AuditBlock(t *testing.T) {
	base := `
ip_binding_policy = "optional"
storage "postgres" { connection_url = "postgres://x/db" }
listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`

	t.Run("duplicate type+path rejected", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "00.hcl", base+`
audit "file" "default" { options = { file_path = "/a" } }
audit "file" "default" { options = { file_path = "/b" } }
`)
		_, err := LoadConfigDir(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate")
	})

	t.Run("path containing slash rejected", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "00.hcl", base+`
audit "file" "nested/path" { options = { file_path = "/a" } }
`)
		_, err := LoadConfigDir(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not contain slashes")
	})
}

// TestMergeConfig_Audits verifies the same "last-file-wins, block
// replaced wholesale" semantics already used for Seals/Listeners.
func TestMergeConfig_Audits(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", `
storage "postgres" { connection_url = "postgres://x/db" }
listener "tcp" {
  address     = ":8400"
  tls_disable = true
}

audit "file" "from-base" { options = { file_path = "/base" } }
`)
	writeFile(t, dir, "10-override.hcl", `
audit "file" "from-override" { options = { file_path = "/override" } }
`)
	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Audits, 1, "override file should replace audit block wholesale")
	assert.Equal(t, "from-override", cfg.Audits[0].Path)
}

// Dev mode deliberately ships zero audit declarations. The broker
// fail-opens at zero, so `warden server -dev` runs unaudited (audit
// noise isn't useful for local hacking) and the operator can still
// `warden audit enable file ...` to opt in.
func TestDevConfig_HasNoAudit(t *testing.T) {
	cfg := DevConfig()
	assert.Empty(t, cfg.Audits)
}

// collectingWarner captures warnings for assertion. Implements Warner.
type collectingWarner struct{ msgs []string }

func (c *collectingWarner) Warn(msg string) { c.msgs = append(c.msgs, msg) }

// TestLoadConfig_IgnoresUnknownStanzas verifies that warden parses a
// foreign-style HCL config — unknown top-level attributes and blocks
// (e.g. `ui`, `cluster_name`, `service_registration`), and unknown attrs
// inside a known block — without erroring. Each removal is reported
// through the Warner so operators can diagnose stale or typo'd keys.
func TestLoadConfig_IgnoresUnknownStanzas(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "warden.hcl", `
ui            = true
cluster_name  = "some-cluster"
log_level     = "info"

storage "postgres" {
  connection_url = "postgres://u:p@db:5432/warden"
  unknown_attr   = "ignored"
}

listener "tcp" {
  address          = ":8400"
  tls_disable      = true
  tls_min_version  = "tls13"
}

seal "static" {
  current_key_id  = "k1"
  current_key     = "file:///k"
  bogus_seal_attr = "x"
}

service_registration "consul" {
  address = "127.0.0.1:8500"
}
`)
	w := &collectingWarner{}
	cfg, err := LoadConfigWithLogger(p, w)
	require.NoError(t, err)
	assert.Equal(t, "info", cfg.LogLevel)
	require.NotNil(t, cfg.Storage)
	assert.Equal(t, "postgres://u:p@db:5432/warden", cfg.Storage.ConnectionUrl)
	require.Len(t, cfg.Listeners, 1)
	assert.True(t, cfg.Listeners[0].TLSDisable)

	require.Len(t, cfg.Seals, 1)
	assert.Equal(t, "static", cfg.Seals[0].Type)
	assert.Equal(t, "k1", cfg.Seals[0].CurrentKeyID)

	joined := strings.Join(w.msgs, "\n")
	for _, want := range []string{
		`unknown attribute "ui"`,
		`unknown attribute "cluster_name"`,
		`unknown attribute "unknown_attr"`,
		`unknown attribute "tls_min_version"`,
		`unknown attribute "bogus_seal_attr"`,
		`unknown block "service_registration"`,
	} {
		assert.Contains(t, joined, want, "expected warning for %s", want)
	}
}

// TestDecodeConfig_PKCS11SealAttributesPruned verifies that a leftover
// pkcs11 seal stanza still parses, but its HSM attributes — the PIN among
// them — are dropped with a warning rather than kept on the seal.
func TestDecodeConfig_PKCS11SealAttributesPruned(t *testing.T) {
	w := &collectingWarner{}
	cfg, err := decodeConfig("warden.hcl", []byte(`
seal "pkcs11" {
  lib   = "/usr/lib/softhsm/libsofthsm2.so"
  slot  = "0"
  pin   = "1234"
  key_label = "warden"
}
`), w)
	require.NoError(t, err)
	require.Len(t, cfg.Seals, 1)
	assert.Equal(t, "pkcs11", cfg.Seals[0].Type)
	assert.Equal(t, map[string]string{"type": "pkcs11"}, cfg.Seals[0].Config())

	joined := strings.Join(w.msgs, "\n")
	for _, attr := range []string{"lib", "slot", "pin", "key_label"} {
		assert.Contains(t, joined, `unknown attribute "`+attr+`"`)
	}
}

func TestLoadConfigDir_KeylessEnforcementLevel(t *testing.T) {
	base := `
storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`
	t.Run("absent defaults to empty", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "00-base.hcl", base)
		cfg, err := LoadConfigDir(dir)
		require.NoError(t, err)
		assert.Equal(t, "", cfg.KeylessEnforcementLevel, "core reads an empty level as warn")
	})

	for _, level := range []string{"off", "warn", "enforce"} {
		t.Run(level, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "00-base.hcl", base+"\nkeyless_enforcement_level = \""+level+"\"\n")
			cfg, err := LoadConfigDir(dir)
			require.NoError(t, err)
			assert.Equal(t, level, cfg.KeylessEnforcementLevel)
		})
	}

	t.Run("invalid", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "00-base.hcl", base+"\nkeyless_enforcement_level = \"strict\"\n")
		_, err := LoadConfigDir(dir)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "keyless_enforcement_level")
	})

	t.Run("last file wins", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "00-base.hcl", base+"\nkeyless_enforcement_level = \"warn\"\n")
		writeFile(t, dir, "10-overlay.hcl", "keyless_enforcement_level = \"enforce\"\n")
		cfg, err := LoadConfigDir(dir)
		require.NoError(t, err)
		assert.Equal(t, "enforce", cfg.KeylessEnforcementLevel)
	})
}

// A reference is resolved, trimmed; a missing or empty one is an error naming
// the field, the scheme and the variable or the file, and never a value or an
// error text of the operating system. A value that is not exactly a
// reference is returned untouched.
func TestResolveValue(t *testing.T) {
	dir := t.TempDir()
	secret := writeFile(t, dir, "secret", "  s3cr3t-value\n")
	blank := writeFile(t, dir, "blank", " \n\t\n")
	bom := writeFile(t, dir, "bom", "\xef\xbb\xbfbom-value\n")
	large := writeFile(t, dir, "large", strings.Repeat("x", 1<<20+1))
	t.Setenv("WARDEN_TEST_REF", "\tenv-value \n")
	t.Setenv("WARDEN_TEST_EMPTY", "")

	for value, want := range map[string]string{
		"file://" + secret:      "s3cr3t-value",
		"file://" + bom:         "bom-value",
		"env://WARDEN_TEST_REF": "env-value",
	} {
		got, ok, err := ResolveValue("f", value)
		require.NoError(t, err, value)
		assert.True(t, ok, value)
		assert.Equal(t, want, got, value)
	}

	for value, want := range map[string]string{
		"env://WARDEN_TEST_UNSET":    "bootstrap: auth \"operators\": client_secret: env WARDEN_TEST_UNSET: not set",
		"env://WARDEN_TEST_EMPTY":    "bootstrap: auth \"operators\": client_secret: env WARDEN_TEST_EMPTY: empty",
		"file://" + dir + "/missing": "bootstrap: auth \"operators\": client_secret: file " + dir + "/missing: no such file",
		"file://" + blank:            "bootstrap: auth \"operators\": client_secret: file " + blank + ": empty",
		"file://" + dir:              "bootstrap: auth \"operators\": client_secret: file " + dir + ": not a regular file",
		"file://" + large:            "bootstrap: auth \"operators\": client_secret: file " + large + ": larger than 1 MiB",
		"file://run/secrets/x":       "bootstrap: auth \"operators\": client_secret: file run/secrets/x: not an absolute path",
	} {
		got, ok, err := ResolveValue(`bootstrap: auth "operators": client_secret`, value)
		require.Error(t, err, value)
		assert.True(t, ok, value)
		assert.Empty(t, got, value)
		assert.Equal(t, want, err.Error(), "the whole message: no value, no library text")
	}

	for _, value := range []string{"env:WARDEN_TEST_REF", "ENV://WARDEN_TEST_REF", "string://x", "file://", "env://",
		"postgres://u:p%zz@db/w", "  file://" + secret} {
		got, ok, err := ResolveValue("f", value)
		require.NoError(t, err, value)
		assert.False(t, ok, "%q is not a reference", value)
		assert.Equal(t, value, got, "returned untouched")
		assert.False(t, IsReference(value), value)
	}
	assert.True(t, IsBareReference("file://"))
	assert.True(t, IsBareReference("env://"))
	assert.False(t, IsBareReference("env://X"))
}

const bootstrapBase = `
storage "postgres" {
  connection_url = "postgres://x/db"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`

func loadBootstrap(t *testing.T, block string) (*Config, error) {
	t.Helper()
	return LoadConfig(writeFile(t, t.TempDir(), "warden.hcl", bootstrapBase+block))
}

// The block decodes: root's auto_auth_path, an auth block's config in the
// shapes a handler takes from a JSON body, and a group block's attributes. A
// config without the block has none; an empty block is an empty block.
func TestLoadConfig_Bootstrap(t *testing.T) {
	cfg, err := loadBootstrap(t, `
bootstrap {
  auto_auth_path = "auth/terraform/"

  auth "oidc" "operators" {
    config = {
      oidc_discovery_url = "https://login.example.com"
      scopes             = ["openid", "groups"]
      dpop_enabled       = true
      session_ttl        = 3600
      facts              = { groups = "idp_groups" }
      mfa_options        = {}
      template           = "$${literal}"
      client_secret      = "env://WARDEN_OIDC_SECRET"
    }
  }

  auth "cert" "terraform" {
    config = {
      trusted_ca_pem = "file:///etc/warden/tls/ca.pem"
    }
  }

  group "platform-admins" {
    description = "The platform team"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
    valid_until = "2026-12-01T00:00:00Z"
    metadata    = { team = "platform" }
  }
}
`)
	require.NoError(t, err)
	b := cfg.Bootstrap
	require.NotNil(t, b)
	assert.Equal(t, "auth/terraform/", b.AutoAuthPath)
	require.Len(t, b.Auths, 2)
	assert.Equal(t, "oidc", b.Auths[0].Type)
	assert.Equal(t, "operators", b.Auths[0].Path)
	assert.Equal(t, map[string]any{
		"oidc_discovery_url": "https://login.example.com",
		"scopes":             []any{"openid", "groups"},
		"dpop_enabled":       true,
		"session_ttl":        float64(3600),
		"facts":              map[string]any{"groups": "idp_groups"},
		"mfa_options":        map[string]any{},
		"template":           "${literal}",
		"client_secret":      "env://WARDEN_OIDC_SECRET",
	}, b.Auths[0].Config, "references are kept as written")
	assert.Equal(t, "cert", b.Auths[1].Type)
	require.Len(t, b.Groups, 1)
	g := b.Groups[0]
	assert.Equal(t, "platform-admins", g.Name)
	assert.Equal(t, "The platform team", g.Description)
	assert.Equal(t, []string{"warden-admin"}, g.Roles)
	assert.Equal(t, []map[string][]string{{"mount": {"auth/operators/"}, "idp_groups": {"platform"}}}, g.Rules)
	assert.Equal(t, "2026-12-01T00:00:00Z", g.ValidUntil)
	assert.Equal(t, map[string]string{"team": "platform"}, g.Metadata)
	assert.Contains(t, b.DefRange.String(), "warden.hcl:", "positions are kept for findings")
	assert.Contains(t, b.Auths[0].Attrs, "config")

	cfg, err = loadBootstrap(t, `
bootstrap {
  group "g" {
    roles = ["warden-viewer"]
    rules = [{ mount = ["auth/operators/"], idp_groups = ["x"] }]
  }
}
`)
	require.NoError(t, err)
	assert.Empty(t, cfg.Bootstrap.AutoAuthPath, "a block without auto_auth_path differs from one that sets it")

	cfg, err = loadBootstrap(t, "")
	require.NoError(t, err)
	assert.Nil(t, cfg.Bootstrap, "no block")

	cfg, err = loadBootstrap(t, "bootstrap {}\n")
	require.NoError(t, err)
	require.NotNil(t, cfg.Bootstrap, "an empty block")
	assert.Empty(t, cfg.Bootstrap.Auths)
	assert.Empty(t, cfg.Bootstrap.Groups)
}

// The block is strict where the rest of the config only warns: an unknown
// attribute or block, a missing label or required attribute, a second block,
// a null, a template expression and a value of the wrong shape are errors.
func TestLoadConfig_BootstrapStrict(t *testing.T) {
	for name, tc := range map[string]struct{ block, want string }{
		"an unknown attribute":       {"bootstrap {\n  root_token = true\n}\n", `An argument named "root_token" is not expected here`},
		"an unknown block":           {"bootstrap {\n  policy \"x\" {}\n}\n", `Blocks of type "policy" are not expected here`},
		"description in an auth":     {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = {}\n    description = \"x\"\n  }\n}\n", `An argument named "description" is not expected here`},
		"an auth without config":     {"bootstrap {\n  auth \"oidc\" \"o\" {}\n}\n", `The argument "config" is required`},
		"an auth with one label":     {"bootstrap {\n  auth \"oidc\" {\n    config = {}\n  }\n}\n", `Missing path for auth`},
		"a group without a label":    {"bootstrap {\n  group {\n    roles = []\n    rules = []\n  }\n}\n", `Missing name for group`},
		"a label on the block":       {"bootstrap \"x\" {}\n", "A bootstrap block takes no label"},
		"two blocks in one file":     {"bootstrap {}\nbootstrap {}\n", "A config holds one bootstrap block; the first is at"},
		"a null in a config":         {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = { client_id = null }\n  }\n}\n", `bootstrap: auth "o": config.client_id: want a value: null is not allowed; an empty list or map clears a field.`},
		"a null in a list":           {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = { scopes = [\"openid\", null] }\n  }\n}\n", `config.scopes[1]: want a value: null is not allowed`},
		"a template expression":      {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = { client_id = \"${x}\" }\n  }\n}\n", "Variables not allowed"},
		"a function call":            {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = { client_id = upper(\"x\") }\n  }\n}\n", "Functions may not be called here"},
		"a config that isn't a map":  {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = [\"x\"]\n  }\n}\n", `bootstrap: auth "o": config: want an object of the mount's config fields.`},
		"a role that isn't a string": {"bootstrap {\n  group \"g\" {\n    roles = [1]\n    rules = []\n  }\n}\n", `bootstrap: group "g": roles: want a list of strings.`},
		"a selector that is a string": {"bootstrap {\n  group \"g\" {\n    roles = [\"warden-viewer\"]\n    rules = [{ mount = \"auth/o/\" }]\n  }\n}\n",
			`bootstrap: group "g": rules[0].mount: want a list of strings.`},
		"a metadata value that isn't a string": {"bootstrap {\n  group \"g\" {\n    roles = []\n    rules = []\n    metadata = { n = 1 }\n  }\n}\n",
			`bootstrap: group "g": metadata.n: want a string.`},
		"auto_auth_path that isn't a string": {"bootstrap {\n  auto_auth_path = [\"auth/x/\"]\n}\n", "bootstrap: auto_auth_path: want a string."},
		"a config key given twice": {"bootstrap {\n  auth \"oidc\" \"o\" {\n    config = { dpop_enabled = true, \"dpop_enabled\" = false }\n  }\n}\n",
			`bootstrap: auth "o": config: the key "dpop_enabled" is given twice in one object`},
		"a selector given twice in a rule": {"bootstrap {\n  group \"g\" {\n    roles = [\"warden-viewer\"]\n    rules = [{ mount = [\"auth/a/\"], mount = [\"auth/b/\"] }]\n  }\n}\n",
			`the key "mount" is given twice in one object`},
	} {
		_, err := loadBootstrap(t, tc.block)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
	}

	// The same unknown attribute outside the block is still only a warning.
	w := &collectingWarner{}
	_, err := LoadConfigWithLogger(writeFile(t, t.TempDir(), "warden.hcl", bootstrapBase+"root_token = true\n"), w)
	require.NoError(t, err)
	assert.Contains(t, strings.Join(w.msgs, "\n"), `unknown attribute "root_token"`)
}

// A near-miss of the block's name is an error, where any other unknown block
// is dropped with a warning.
func TestLoadConfig_BootstrapNearMiss(t *testing.T) {
	for _, name := range []string{"bootstap", "boostrap", "Bootstrap", "bootstrapp"} {
		_, err := loadBootstrap(t, name+" {}\n")
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), fmt.Sprintf(`Unknown block %q`, name), name)
		assert.Contains(t, err.Error(), `Did you mean "bootstrap"?`, name)
	}
	// Written as an attribute, the block would be dropped as well.
	for _, name := range []string{"bootstrap", "bootstap"} {
		_, err := loadBootstrap(t, name+" = { auto_auth_path = \"auth/ci/\" }\n")
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), fmt.Sprintf(`Unknown attribute %q`, name), name)
		assert.Contains(t, err.Error(), `Did you mean the block bootstrap { ... }, with no "="?`, name)
	}
	w := &collectingWarner{}
	_, err := LoadConfigWithLogger(writeFile(t, t.TempDir(), "warden.hcl", bootstrapBase+"telemetry {}\n"), w)
	require.NoError(t, err)
	assert.Contains(t, strings.Join(w.msgs, "\n"), `unknown block "telemetry"`)
}

// In a config directory a second bootstrap block, in another file, is an
// error: unlike other blocks, it does not replace the first. One block in
// one file of the directory is kept.
func TestLoadConfigDir_Bootstrap(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", bootstrapBase)
	writeFile(t, dir, "10-bootstrap.hcl", "bootstrap {\n  auto_auth_path = \"auth/terraform/\"\n}\n")
	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	require.NotNil(t, cfg.Bootstrap)
	assert.Equal(t, "auth/terraform/", cfg.Bootstrap.AutoAuthPath)

	writeFile(t, dir, "20-more.hcl", "bootstrap {}\n")
	_, err = LoadConfigDir(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "20-more.hcl:1")
	assert.Contains(t, err.Error(), "a second bootstrap block; a config directory holds one, and the first is at")
	assert.Contains(t, err.Error(), "10-bootstrap.hcl:1")
}

// The custodian block decodes: its type, its attributes as written, and its
// badges with their two labels. Which attributes a type takes isn't checked
// here, and a {{ env }} template is expanded before the block is read.
func TestLoadConfig_Custodian(t *testing.T) {
	t.Setenv("WARDEN_TEST_REGION", "eu")
	cfg, err := loadBootstrap(t, `
custodian "vault" {
  auth_method = "token_file"
  address     = "https://vault.{{ env "WARDEN_TEST_REGION" }}.example.com"

  badge "database" "warden-storage" {
    auth_role = "warden-storage"
  }
  badge "token" "warden-seal" {}
}

custodian "other" {}
`)
	require.NoError(t, err)
	require.Len(t, cfg.Custodians, 2)
	c := cfg.Custodians[0]
	assert.Equal(t, "vault", c.Type)
	assert.Equal(t, map[string]string{"auth_method": "token_file", "address": "https://vault.eu.example.com"}, c.Attrs)
	assert.Contains(t, c.DefRange.String(), "warden.hcl:", "positions are kept for findings")
	require.Len(t, c.Badges, 2)
	assert.Equal(t, "database", c.Badges[0].Type)
	assert.Equal(t, "warden-storage", c.Badges[0].Name)
	assert.Equal(t, map[string]string{"auth_role": "warden-storage"}, c.Badges[0].Attrs)
	assert.Equal(t, "warden-seal", c.Badges[1].Name)
	assert.Empty(t, c.Badges[1].Attrs)
	assert.Equal(t, "other", cfg.Custodians[1].Type)

	cfg, err = loadBootstrap(t, "")
	require.NoError(t, err)
	assert.Empty(t, cfg.Custodians, "no block")
}

// The block is strict, as the bootstrap block is: what the rest of the config
// would drop with a warning is an error here.
func TestLoadConfig_CustodianStrict(t *testing.T) {
	custodian := func(body string) string { return "custodian \"vault\" {\n" + body + "\n}\n" }
	badge := func(name string) string { return custodian(fmt.Sprintf("badge \"token\" %q {}", name)) }
	const reference = "want the value itself: the block holds no secret, and takes no file:// or env:// reference."
	for name, tc := range map[string]struct{ block, want string }{
		"a custodian without a type":  {"custodian {}\n", `A custodian block takes one label, its type`},
		"a custodian with two labels": {"custodian \"vault\" \"main\" {}\n", `A custodian block takes one label, its type`},
		"a badge without a name":      {custodian(`badge "token" {}`), `A badge block takes two labels, its type and its name`},
		"a badge with three labels":   {custodian(`badge "token" "a" "b" {}`), `A badge block takes two labels, its type and its name`},
		"a badge at the top level":    {"badge \"token\" \"warden-seal\" {}\n", "A badge block goes inside the custodian block that issues it."},
		"another block in a custodian": {custodian(`bagde "token" "x" {}`),
			`custodian "vault": a "bagde" block is not expected here; it holds badge blocks only.`},
		"a block in a badge": {custodian("badge \"token\" \"x\" {\n  tls {}\n}"),
			`custodian "vault": badge "token" "x": a "tls" block is not expected here; it holds no block.`},
		"a number":                {custodian(`address = 1`), `custodian "vault": address: want a string.`},
		"a null":                  {custodian(`address = null`), `custodian "vault": address: want a string.`},
		"a list in a badge":       {custodian("badge \"token\" \"x\" {\n  auth_role = [\"a\"]\n}"), `custodian "vault": badge "token" "x": auth_role: want a string.`},
		"a template expression":   {custodian(`address = "${x}"`), "Variables not allowed"},
		"a function call":         {custodian(`address = upper("x")`), "Functions may not be called here"},
		"an env reference":        {custodian(`address = "env://VAULT_ADDR"`), `custodian "vault": address: ` + reference},
		"a file reference":        {custodian("badge \"token\" \"x\" {\n  auth_role = \"file:///role\"\n}"), `badge "token" "x": auth_role: ` + reference},
		"an empty badge name":     {badge(""), "a badge's name is lower-case letters"},
		"an upper-case name":      {badge("Warden"), "a badge's name is lower-case letters"},
		"an underscore in a name": {badge("warden_seal"), "a badge's name is lower-case letters"},
		"a double hyphen":         {badge("warden--seal"), "a badge's name is lower-case letters"},
		"a trailing hyphen":       {badge("warden-"), "a badge's name is lower-case letters"},
		"a name with a newline":   {badge("warden\n"), "a badge's name is lower-case letters"},
		"a name too long":         {badge(strings.Repeat("a", 64)), "at most 63 characters"},
		"two custodians of a type": {"custodian \"vault\" {}\ncustodian \"vault\" {}\n",
			`custodian "vault": declared twice, at `},
		"two badges of a name": {custodian("badge \"token\" \"x\" {}\nbadge \"kv\" \"x\" {}"),
			`two badges are named "x", at `},
		"a badge name in two custodians": {custodian(`badge "token" "x" {}`) + "custodian \"other\" {\n  badge \"token\" \"x\" {}\n}\n",
			`two badges are named "x", at `},
	} {
		_, err := loadBootstrap(t, tc.block)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
	}

	_, err := loadBootstrap(t, badge(strings.Repeat("a", 63)))
	require.NoError(t, err, "the longest name")
}

// A near-miss of the block's name, or the block written as an attribute, is an
// error, as for the bootstrap block.
func TestLoadConfig_CustodianNearMiss(t *testing.T) {
	for _, name := range []string{"custodain", "custodan", "Custodian", "custodians"} {
		_, err := loadBootstrap(t, name+" \"vault\" {}\n")
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), fmt.Sprintf(`Unknown block %q`, name), name)
		assert.Contains(t, err.Error(), `Did you mean "custodian"?`, name)
	}
	_, err := loadBootstrap(t, "custodian = { address = \"x\" }\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `Unknown attribute "custodian"`)
	assert.Contains(t, err.Error(), `Did you mean the block custodian "<type>" { ... }, with no "="?`)
}

// In a config directory a custodian doesn't replace an earlier file's: two of
// one type are an error, and so is a badge name used in two files. Custodians
// of two types are both kept.
func TestLoadConfigDir_Custodian(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "00-base.hcl", bootstrapBase)
	writeFile(t, dir, "10-custodian.hcl", "custodian \"vault\" {\n  badge \"token\" \"warden-seal\" {}\n}\n")
	writeFile(t, dir, "20-other.hcl", "custodian \"other\" {}\n")
	cfg, err := LoadConfigDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Custodians, 2)
	assert.Equal(t, "vault", cfg.Custodians[0].Type)
	assert.Equal(t, "other", cfg.Custodians[1].Type)

	writeFile(t, dir, "20-other.hcl", "custodian \"other\" {\n  badge \"kv\" \"warden-seal\" {}\n}\n")
	_, err = LoadConfigDir(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `two badges are named "warden-seal"`)
	assert.Contains(t, err.Error(), "10-custodian.hcl:2")
	assert.Contains(t, err.Error(), "20-other.hcl:2")

	writeFile(t, dir, "20-other.hcl", "custodian \"vault\" {}\n")
	_, err = LoadConfigDir(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `custodian "vault": declared twice`)
	assert.Contains(t, err.Error(), "10-custodian.hcl:1")
	assert.Contains(t, err.Error(), "20-other.hcl:1")
}

// The storage URL may be a reference, resolved when the backend's config is
// built; any other value reaches the backend byte for byte, and no error
// holds the URL.
func TestStorageBlock_ResolvedConfig(t *testing.T) {
	t.Setenv("WARDEN_TEST_PG_URL", " postgres://u:pw@db:5432/warden \n")
	s := &StorageBlock{Type: "postgres", ConnectionUrl: "env://WARDEN_TEST_PG_URL", Table: "kv"}
	conf, err := s.ResolvedConfig()
	require.NoError(t, err)
	assert.Equal(t, "postgres://u:pw@db:5432/warden", conf["connection_url"])
	assert.Equal(t, "kv", conf["table"])

	for _, literal := range []string{
		"postgres://u:p%zz@db/warden",               // a raw %
		"postgres://u:p w@db/warden",                // a space
		"host=db user=u password=p:w dbname=warden", // a keyword DSN, a colon in the password
	} {
		s.ConnectionUrl = literal
		conf, err := s.ResolvedConfig()
		require.NoError(t, err, literal)
		assert.Equal(t, literal, conf["connection_url"])
	}

	s.ConnectionUrl = "env://WARDEN_TEST_PG_UNSET"
	_, err = s.ResolvedConfig()
	require.Error(t, err)
	assert.Equal(t, "storage.connection_url: env WARDEN_TEST_PG_UNSET: not set", err.Error())
}

// The badge a storage names is kept with the block's position, for findings,
// and isn't part of what the backend is given.
func TestStorageBlock_Badge(t *testing.T) {
	conf, err := LoadConfig(writeFile(t, t.TempDir(), "warden.hcl",
		"\nstorage \"postgres\" {\n  badge = \"warden-storage\"\n}\n"))
	require.NoError(t, err)
	assert.Equal(t, "warden-storage", conf.Storage.Badge)
	assert.Contains(t, conf.Storage.DefRange.String(), "warden.hcl:2,1-")
	assert.Equal(t, map[string]string{"type": "postgres"}, conf.Storage.Config())
}

// So is the one a seal or a signer names, and each knows which of its
// attributes the badge replaces.
func TestSealAndSigner_Badge(t *testing.T) {
	t.Setenv("VAULT_ADDR", "")
	const replaced = `  address         = "https://kms.example.com"
  token           = "s.x"
  namespace       = "team"
  disable_renewal = "true"
  tls_ca_cert     = "/ca.pem"
  tls_ca_path     = "/cas"
  tls_client_cert = "/tls.crt"
  tls_client_key  = "/tls.key"
  tls_server_name = "kms"
  tls_skip_verify = "true"
`
	load := func(attrs string) *Config {
		conf, err := LoadConfig(writeFile(t, t.TempDir(), "warden.hcl", `
seal "transit" {
  badge         = "warden-seal"
  key_name      = "unseal"
  mount_path    = "transit"
  key_id_prefix = "a/"
`+attrs+`}
signer "transit" {
  badge           = "warden-signer"
  mount_path      = "transit"
  key_name_prefix = "oidc"
  request_timeout = "5s"
`+attrs+`}
storage "inmem" {}
`))
		require.NoError(t, err)
		return conf
	}
	conf := load("")
	seal, signer := &conf.Seals[0], conf.Signer
	assert.Equal(t, "warden-seal", seal.Badge)
	assert.Equal(t, "warden-signer", signer.Badge)
	assert.Contains(t, seal.DefRange.String(), "warden.hcl:2,1-")
	assert.Contains(t, signer.DefRange.String(), "warden.hcl:8,1-")
	assert.NotContains(t, seal.Config(), "badge")
	assert.Empty(t, seal.ReplacedByBadge())
	assert.Empty(t, signer.ReplacedByBadge())

	conf = load(replaced)
	want := []string{"token", "address", "namespace", "disable_renewal", "tls_ca_cert", "tls_ca_path",
		"tls_client_cert", "tls_client_key", "tls_server_name", "tls_skip_verify"}
	assert.Equal(t, want, conf.Seals[0].ReplacedByBadge())
	assert.Equal(t, want, conf.Signer.ReplacedByBadge())
}

// A seal's single-line credentials are resolved and trimmed, as every other
// reference Warden reads; the seal's library would keep a token file's
// trailing newline. A static key, a TLS key and a literal reach the seal as
// written. An error names the seal and the field, never the value.
func TestKMS_ResolvedConfig(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("s.from-file\n"), 0o600))
	conf, err := (&KMS{Type: "transit", Token: "file://" + tokenFile, Address: "https://kms.example.com",
		TlsClientKey: "file:///etc/warden/client.key"}).ResolvedConfig()
	require.NoError(t, err)
	assert.Equal(t, "s.from-file", conf["token"])
	assert.Equal(t, "https://kms.example.com", conf["address"])
	assert.Equal(t, "file:///etc/warden/client.key", conf["tls_client_key"], "a path, left to the library")

	t.Setenv("WARDEN_TEST_SEAL_SECRET", " secret-from-env \n")
	ref := "env://WARDEN_TEST_SEAL_SECRET"
	for _, k := range []*KMS{
		{Type: "awskms", AccessKey: ref, SecretKey: ref, SessionToken: ref},
		{Type: "azurekeyvault", TenantID: ref, ClientID: ref, ClientSecret: ref},
		{Type: "alicloudkms", AccessKey: ref, SecretKey: ref},
	} {
		conf, err := k.ResolvedConfig()
		require.NoError(t, err, k.Type)
		for _, field := range kmsCredentialFields[k.Type] {
			assert.Equal(t, "secret-from-env", conf[field], "%s %s", k.Type, field)
		}
	}

	// A raw static key may end in any byte, whitespace included: its
	// reference is the library's, which reads the file byte for byte.
	keyFile := filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(keyFile, append(bytes.Repeat([]byte{'k'}, 31), '\n'), 0o600))
	conf, err = (&KMS{Type: "static", CurrentKey: "file://" + keyFile}).ResolvedConfig()
	require.NoError(t, err)
	assert.Equal(t, "file://"+keyFile, conf["current_key"])

	conf, err = (&KMS{Type: "transit", Token: "s.literal "}).ResolvedConfig()
	require.NoError(t, err)
	assert.Equal(t, "s.literal ", conf["token"], "a literal, byte for byte")

	_, err = (&KMS{Type: "transit", Token: "env://WARDEN_TEST_SEAL_UNSET"}).ResolvedConfig()
	require.Error(t, err)
	assert.Equal(t, `seal "transit": token: env WARDEN_TEST_SEAL_UNSET: not set`, err.Error())

	_, err = (&KMS{Type: "transit", Token: "file://" + filepath.Join(dir, "missing")}).ResolvedConfig()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such file")

	t.Setenv("WARDEN_TEST_SEAL_BLANK", " \n")
	_, err = (&KMS{Type: "transit", Token: "env://WARDEN_TEST_SEAL_BLANK"}).ResolvedConfig()
	assert.ErrorIs(t, err, ErrReferenceEmpty)

	// A value the seal's library would read as a reference of its own: its
	// scheme in any case, with or without "//", or its literal escape.
	for _, v := range []string{"env:abc", "ENV://FOO", "File:///etc/x", "string://x"} {
		t.Setenv("WARDEN_TEST_SEAL_REF", v)
		_, err := (&KMS{Type: "transit", Token: "env://WARDEN_TEST_SEAL_REF"}).ResolvedConfig()
		require.ErrorIs(t, err, ErrReferenceToReference, v)
		assert.NotContains(t, err.Error(), v, "the value never appears")
	}
}
