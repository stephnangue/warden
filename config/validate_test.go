package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// minimalConfigHCL is a valid HCL config used as the base for tests that
// then write one additional offending field. Lets each test focus on the
// invariant being checked instead of restating boilerplate. The listener
// sets tls_disable = true so a cert/key is not required.
const minimalConfigHCL = `
storage "postgres" {
  connection_url = "postgres://u:p@db:5432/warden"
}

listener "tcp" {
  address     = ":8400"
  tls_disable = true
}
`

func loadFromHCL(t *testing.T, body string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "warden.hcl")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return LoadConfig(p)
}

// TestLoadConfig_BaselineParses establishes that minimalConfigHCL on its
// own loads cleanly; otherwise every other validation test would be
// suspect.
func TestLoadConfig_BaselineParses(t *testing.T) {
	cfg, err := loadFromHCL(t, minimalConfigHCL)
	require.NoError(t, err)
	require.NotNil(t, cfg.Storage)
	require.Len(t, cfg.Listeners, 1)
}

func TestLoadConfig_IPBindingPolicy(t *testing.T) {
	tests := []struct {
		policy  string
		wantErr bool
	}{
		{"", false}, // unset is fine; downstream picks default
		{"disabled", false},
		{"optional", false},
		{"required", false},
		{"bogus", true},
		{"OPTIONAL", true}, // case-sensitive
	}
	for _, tt := range tests {
		t.Run(tt.policy, func(t *testing.T) {
			body := minimalConfigHCL
			if tt.policy != "" {
				body += "\nip_binding_policy = \"" + tt.policy + "\"\n"
			}
			_, err := loadFromHCL(t, body)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "ip_binding_policy")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestLoadConfig_CacheBudgets(t *testing.T) {
	cfg, err := loadFromHCL(t, minimalConfigHCL+"\ntoken_cache_megabytes = 256\ncredential_cache_megabytes = 128\n")
	require.NoError(t, err)
	assert.Equal(t, 256, cfg.TokenCacheMegabytes)
	assert.Equal(t, 128, cfg.CredentialCacheMegabytes)

	cfg, err = loadFromHCL(t, minimalConfigHCL)
	require.NoError(t, err)
	assert.Zero(t, cfg.TokenCacheMegabytes, "unset: the built-in default")
	assert.Zero(t, cfg.CredentialCacheMegabytes)

	for _, body := range []string{
		"token_cache_megabytes = -1",
		"credential_cache_megabytes = -64",
		"token_cache_megabytes = 1048577",
	} {
		_, err := loadFromHCL(t, minimalConfigHCL+"\n"+body+"\n")
		require.Error(t, err, body)
		assert.Contains(t, err.Error(), "must be 0 (the default) or between 1 and 1048576", body)
	}
}

func TestLoadConfig_RotationPeriodBounds(t *testing.T) {
	tests := []struct {
		name    string
		minStr  string
		maxStr  string
		wantErr string // empty → no error expected
	}{
		{"both unset", "", "", ""},
		{"min only valid", "5m", "", ""},
		{"max only valid", "", "10m", ""},
		{"valid range", "5m", "1h", ""},
		{"min equals max", "10m", "10m", ""},
		{"min greater than max", "1h", "5m", "must be <="},
		{"unparseable min", "not-a-duration", "", "invalid min_cred_source_rotation_period"},
		{"unparseable max", "", "still-not-a-duration", "invalid max_cred_source_rotation_period"},
		{"negative min", "-5m", "", "must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := minimalConfigHCL
			if tt.minStr != "" {
				body += "\nmin_cred_source_rotation_period = \"" + tt.minStr + "\"\n"
			}
			if tt.maxStr != "" {
				body += "\nmax_cred_source_rotation_period = \"" + tt.maxStr + "\"\n"
			}
			_, err := loadFromHCL(t, body)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestLoadConfig_SpecRotationPeriodBounds(t *testing.T) {
	// Same shape as source bounds — keep one focused case to confirm the
	// spec variant is wired up too.
	body := minimalConfigHCL + `
min_cred_spec_rotation_period = "1h"
max_cred_spec_rotation_period = "5m"
`
	_, err := loadFromHCL(t, body)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "min_cred_spec_rotation_period")
	assert.Contains(t, err.Error(), "must be <=")
}

func TestLoadConfig_ListenerTLSRequiresCertAndKey(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantErr bool
	}{
		{
			name: "tls disabled, no cert/key — ok",
			extra: `
listener "tcp" {
  address     = ":8410"
  tls_disable = true
}
`,
			wantErr: false,
		},
		{
			name: "tls on (default) with both cert and key — ok",
			extra: `
listener "tcp" {
  address       = ":8420"
  tls_cert_file = "/c.pem"
  tls_key_file  = "/k.pem"
}
`,
			wantErr: false,
		},
		{
			name: "tls on (default), no cert/key — error",
			extra: `
listener "tcp" {
  address = ":8425"
}
`,
			wantErr: true,
		},
		{
			name: "tls on, missing cert — error",
			extra: `
listener "tcp" {
  address      = ":8430"
  tls_key_file = "/k.pem"
}
`,
			wantErr: true,
		},
		{
			name: "tls on, missing key — error",
			extra: `
listener "tcp" {
  address       = ":8440"
  tls_cert_file = "/c.pem"
}
`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromHCL(t, minimalConfigHCL+tt.extra)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "tls_disable")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestLoadConfig_ListenerSPIFFE(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantErr string // substring; "" means expect success
	}{
		{
			name: "tls_spiffe alone — ok",
			extra: `
listener "tcp" {
  address    = ":8500"
  tls_spiffe = true
}
`,
		},
		{
			name: "tls_spiffe with socket + timeout — ok",
			extra: `
listener "tcp" {
  address                    = ":8501"
  tls_spiffe                 = true
  tls_spiffe_socket          = "unix:///run/spire/agent.sock"
  tls_spiffe_startup_timeout = "15s"
}
`,
		},
		{
			name: "tls_spiffe + tls_cert_file — mutually exclusive",
			extra: `
listener "tcp" {
  address       = ":8502"
  tls_spiffe    = true
  tls_cert_file = "/c.pem"
  tls_key_file  = "/k.pem"
}
`,
			wantErr: "mutually exclusive",
		},
		{
			name: "tls_spiffe + tls_client_ca_file — mutually exclusive",
			extra: `
listener "tcp" {
  address             = ":8503"
  tls_spiffe          = true
  tls_client_ca_file  = "/ca.pem"
}
`,
			wantErr: "mutually exclusive",
		},
		{
			name: "tls_spiffe + tls_require_client_cert — error",
			extra: `
listener "tcp" {
  address                 = ":8508"
  tls_spiffe              = true
  tls_require_client_cert = true
}
`,
			wantErr: "tls_require_client_cert is not used with tls_spiffe",
		},
		{
			name: "tls_spiffe + tls_disable — error",
			extra: `
listener "tcp" {
  address     = ":8504"
  tls_spiffe  = true
  tls_disable = true
}
`,
			wantErr: "tls_disable",
		},
		{
			name: "invalid startup timeout — error",
			extra: `
listener "tcp" {
  address                    = ":8505"
  tls_spiffe                 = true
  tls_spiffe_startup_timeout = "soon"
}
`,
			wantErr: "tls_spiffe_startup_timeout",
		},
		{
			name: "non-positive startup timeout — error",
			extra: `
listener "tcp" {
  address                    = ":8506"
  tls_spiffe                 = true
  tls_spiffe_startup_timeout = "0s"
}
`,
			wantErr: "must be positive",
		},
		{
			name: "orphan SPIFFE sub-key without tls_spiffe — error",
			extra: `
listener "tcp" {
  address                    = ":8507"
  tls_cert_file              = "/c.pem"
  tls_key_file               = "/k.pem"
  tls_spiffe_startup_timeout = "5s"
}
`,
			wantErr: "require tls_spiffe = true",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromHCL(t, minimalConfigHCL+tt.extra)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// TestLoadConfig_ListenerSPIFFEDecode guards the HCL tag names: all three SPIFFE
// keys must decode into the right ListenerBlock fields.
func TestLoadConfig_ListenerSPIFFEDecode(t *testing.T) {
	body := `
storage "postgres" {
  connection_url = "postgres://u:p@db:5432/warden"
}

listener "tcp" {
  address                    = ":8510"
  tls_spiffe                 = true
  tls_spiffe_socket          = "unix:///run/spire/agent.sock"
  tls_spiffe_startup_timeout = "20s"
}
`
	cfg, err := loadFromHCL(t, body)
	require.NoError(t, err)
	require.Len(t, cfg.Listeners, 1)
	ln := cfg.Listeners[0]
	assert.True(t, ln.TLSSPIFFE)
	assert.Equal(t, "unix:///run/spire/agent.sock", ln.TLSSPIFFESocket)
	assert.Equal(t, "20s", ln.TLSSPIFFEStartupTimeout)
}

func TestLoadConfig_ListenerHTTPTimeouts(t *testing.T) {
	tests := []struct {
		name    string
		extra   string
		wantErr string // substring; "" means expect success
	}{
		{
			name: "all three set — ok",
			extra: `
listener "tcp" {
  address            = ":8520"
  tls_disable        = true
  http_read_timeout  = "10s"
  http_write_timeout = "30s"
  http_idle_timeout  = "2m"
}
`,
		},
		{
			name: "unset — ok, listener applies its defaults",
			extra: `
listener "tcp" {
  address     = ":8521"
  tls_disable = true
}
`,
		},
		{
			name: "unparseable write timeout — error",
			extra: `
listener "tcp" {
  address            = ":8522"
  tls_disable        = true
  http_write_timeout = "soon"
}
`,
			wantErr: "invalid http_write_timeout",
		},
		{
			// Zero is net/http's "no deadline at all", which is never what an
			// operator writing an explicit value is asking for.
			name: "zero read timeout — error",
			extra: `
listener "tcp" {
  address           = ":8523"
  tls_disable       = true
  http_read_timeout = "0s"
}
`,
			wantErr: "http_read_timeout must be positive",
		},
		{
			name: "negative idle timeout — error",
			extra: `
listener "tcp" {
  address           = ":8524"
  tls_disable       = true
  http_idle_timeout = "-1m"
}
`,
			wantErr: "http_idle_timeout must be positive",
		},
		{
			// The deadlines are independent of the TLS mode, so they must be
			// validated on a SPIFFE listener too — not only in the default arm.
			name: "invalid timeout on a SPIFFE listener — still rejected",
			extra: `
listener "tcp" {
  address           = ":8525"
  tls_spiffe        = true
  http_idle_timeout = "later"
}
`,
			wantErr: "invalid http_idle_timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromHCL(t, minimalConfigHCL+tt.extra)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// TestLoadConfig_ListenerHTTPTimeoutsDecode guards the HCL tag names and the
// accessor initListeners uses: an empty field must yield zero, which the
// listener reads as "use the built-in default".
func TestLoadConfig_ListenerHTTPTimeoutsDecode(t *testing.T) {
	body := `
storage "postgres" {
  connection_url = "postgres://u:p@db:5432/warden"
}

listener "tcp" {
  address            = ":8530"
  tls_disable        = true
  http_read_timeout  = "10s"
  http_write_timeout = "30s"
}
`
	cfg, err := loadFromHCL(t, body)
	require.NoError(t, err)
	require.Len(t, cfg.Listeners, 1)
	ln := cfg.Listeners[0]
	assert.Equal(t, "10s", ln.HTTPReadTimeout)
	assert.Equal(t, "30s", ln.HTTPWriteTimeout)
	assert.Empty(t, ln.HTTPIdleTimeout)

	read, write, idle := ln.HTTPTimeouts()
	assert.Equal(t, 10*time.Second, read)
	assert.Equal(t, 30*time.Second, write)
	assert.Zero(t, idle, "an unset field must not manufacture a deadline")
}

// trusted_proxies entries are checked at load, with the rule the listener
// applies at start: so -validate-config refuses what would not start.
func TestLoadConfig_ListenerTrustedProxies(t *testing.T) {
	listenerWith := func(proxies string) string {
		return minimalConfigHCL + `
listener "tcp" {
  address         = ":8540"
  tls_disable     = true
  trusted_proxies = ` + proxies + `
}
`
	}
	tests := []struct {
		name    string
		proxies string
		wantErr string // "" means expect success
	}{
		{name: "CIDR ranges", proxies: `["10.0.0.0/8", "172.16.0.0/12"]`},
		{name: "bare addresses", proxies: `["127.0.0.1", "2001:db8::7"]`},
		{name: "an IPv4-mapped address", proxies: `["::ffff:10.0.0.5"]`},
		{name: "empty", proxies: `[]`},
		{name: "a bogus entry", proxies: `["10.42.0.0/24", "bogus"]`, wantErr: "listener[1]: invalid trusted_proxies entries: [bogus]"},
		{name: "an empty string", proxies: `[""]`, wantErr: "listener[1]: invalid trusted_proxies entries: []"},
		{name: "several bogus entries", proxies: `["foo", "10.0.0.0/8", "bar"]`, wantErr: "listener[1]: invalid trusted_proxies entries: [foo bar]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromHCL(t, listenerWith(tt.proxies))
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// The header a listener's trusted proxies forward the client certificate in
// is checked at load, with the same rules the listener applies.
func TestLoadConfig_ListenerTrustedProxyClientCertHeader(t *testing.T) {
	listenerWith := func(lines string) string {
		return minimalConfigHCL + `
listener "tcp" {
  address     = ":8540"
  tls_disable = true
` + lines + `
}
`
	}
	const proxies = `  trusted_proxies = ["10.0.0.0/8"]` + "\n"
	tests := []struct {
		name    string
		lines   string
		wantErr string // substring; "" means expect success
	}{
		{name: "unset", lines: proxies},
		{name: "none", lines: proxies + `  trusted_proxy_client_cert_header = "none"`},
		{name: "XFCC, format inferred", lines: proxies + `  trusted_proxy_client_cert_header = "x-forwarded-client-cert"`},
		{name: "X-SSL-Client-Cert, format inferred", lines: proxies + `  trusted_proxy_client_cert_header = "X-SSL-Client-Cert"`},
		{name: "a known header with another format", lines: proxies + `  trusted_proxy_client_cert_header = "x-forwarded-client-cert"
  trusted_proxy_client_cert_format = "urlencoded-pem"`},
		{name: "another header with its format", lines: proxies + `  trusted_proxy_client_cert_header = "x-client-cert"
  trusted_proxy_client_cert_format = "urlencoded-pem"`},
		{
			name:    "a header without trusted_proxies",
			lines:   `  trusted_proxy_client_cert_header = "x-ssl-client-cert"`,
			wantErr: "listener[1]: trusted_proxy_client_cert_header requires trusted_proxies",
		},
		{
			name:    "a format without trusted_proxies",
			lines:   `  trusted_proxy_client_cert_format = "xfcc"`,
			wantErr: "listener[1]: trusted_proxy_client_cert_format requires trusted_proxies",
		},
		{
			name:    "another header without its format",
			lines:   proxies + `  trusted_proxy_client_cert_header = "x-client-cert"`,
			wantErr: `listener[1]: trusted_proxy_client_cert_header "x-client-cert" needs trusted_proxy_client_cert_format: one of: xfcc, urlencoded-pem`,
		},
		{
			name: "an unknown format",
			lines: proxies + `  trusted_proxy_client_cert_header = "x-client-cert"
  trusted_proxy_client_cert_format = "pem"`,
			wantErr: `listener[1]: invalid trusted_proxy_client_cert_format "pem": must be one of: xfcc, urlencoded-pem`,
		},
		{
			name:    "a format without a header",
			lines:   proxies + `  trusted_proxy_client_cert_format = "xfcc"`,
			wantErr: "listener[1]: trusted_proxy_client_cert_format requires trusted_proxy_client_cert_header",
		},
		{
			name: "a format with none",
			lines: proxies + `  trusted_proxy_client_cert_header = "none"
  trusted_proxy_client_cert_format = "xfcc"`,
			wantErr: `listener[1]: trusted_proxy_client_cert_format cannot be set when trusted_proxy_client_cert_header = "none"`,
		},
		{
			name:    "not a header name",
			lines:   proxies + `  trusted_proxy_client_cert_header = "x ssl cert"`,
			wantErr: `listener[1]: invalid trusted_proxy_client_cert_header "x ssl cert": not a header name`,
		},
		{
			name:    "a header Warden reads for something else",
			lines:   proxies + `  trusted_proxy_client_cert_header = "x-forwarded-for"`,
			wantErr: `listener[1]: trusted_proxy_client_cert_header "x-forwarded-for": Warden reads that header for something else`,
		},
		{
			name:    "an X-Warden- header",
			lines:   proxies + `  trusted_proxy_client_cert_header = "X-Warden-Token"`,
			wantErr: "Warden reads that header for something else",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromHCL(t, listenerWith(tt.lines))
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}

	// The keys reach the listener block under their HCL names.
	cfg, err := loadFromHCL(t, listenerWith(proxies+`  trusted_proxy_client_cert_header = "x-client-cert"
  trusted_proxy_client_cert_format = "urlencoded-pem"`))
	require.NoError(t, err)
	assert.Equal(t, "x-client-cert", cfg.Listeners[1].TrustedProxyClientCertHeader)
	assert.Equal(t, "urlencoded-pem", cfg.Listeners[1].TrustedProxyClientCertFormat)
}

func TestLoadConfig_ClusterAddrValidation(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr string
	}{
		{"unset", "", ""},
		{"valid https", "https://node1.warden.svc:8401", ""},
		{"http scheme rejected", "http://node1.warden.svc:8401", "https://"},
		{"no scheme rejected", "node1.warden.svc:8401", "https://"},
		{"no host rejected", "https://", "must include a host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := minimalConfigHCL
			if tt.addr != "" {
				body += "\ncluster_addr = \"" + tt.addr + "\"\n"
			}
			_, err := loadFromHCL(t, body)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestLoadConfig_ClusterDurationFields(t *testing.T) {
	tests := []struct {
		field   string
		value   string
		wantErr bool
	}{
		{"goroutine_shutdown_timeout", "30s", false},
		{"goroutine_shutdown_timeout", "1h", false},
		{"goroutine_shutdown_timeout", "0", false}, // zero is allowed (means "use default" semantically)
		{"goroutine_shutdown_timeout", "not-a-duration", true},
		{"goroutine_shutdown_timeout", "-30s", true},
		{"lock_acquisition_timeout", "5m", false},
		{"leader_lookup_timeout", "10s", false},
		{"forwarding_timeout", "1m", false},
	}
	for _, tt := range tests {
		t.Run(tt.field+"="+tt.value, func(t *testing.T) {
			body := minimalConfigHCL + "\n" + tt.field + " = \"" + tt.value + "\"\n"
			_, err := loadFromHCL(t, body)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.field)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDevConfig_Defaults(t *testing.T) {
	cfg := DevConfig()
	assert.Equal(t, "trace", cfg.LogLevel)
	require.NotNil(t, cfg.Storage)
	assert.Equal(t, "inmem", cfg.Storage.Type)
	require.Len(t, cfg.Listeners, 1)
	assert.Equal(t, "tcp", cfg.Listeners[0].Type)
	assert.Equal(t, "127.0.0.1:8400", cfg.Listeners[0].Address)
	assert.True(t, cfg.Listeners[0].TLSDisable)
	assert.Equal(t, "disabled", cfg.IPBindingPolicy)
}

func TestGetListenerByType(t *testing.T) {
	cfg := &Config{
		Listeners: []ListenerBlock{
			{Type: "tcp", Address: ":8400"},
			{Type: "unix", Address: "/var/run/warden.sock"},
		},
	}
	tcp, err := cfg.GetTCPListener()
	require.NoError(t, err)
	assert.Equal(t, ":8400", tcp.Address)

	unix, err := cfg.GetUnixListener()
	require.NoError(t, err)
	assert.Equal(t, "/var/run/warden.sock", unix.Address)

	_, err = cfg.GetListenerByType("missing")
	require.Error(t, err)
}

func TestStorageBlock_Config(t *testing.T) {
	t.Run("postgres with all fields", func(t *testing.T) {
		s := &StorageBlock{
			Type:               "postgres",
			ConnectionUrl:      "postgres://u:p@db:5432/warden",
			Table:              "kv_store",
			MaxIdleConnections: 5,
			MaxParallel:        "128",
			HAEnabled:          "true",
			HATable:            "ha_locks",
			SkipCreateTable:    "false",
			MaxConnectRetries:  "10",
		}
		got := s.Config()
		assert.Equal(t, "postgres", got["type"])
		assert.Equal(t, "postgres://u:p@db:5432/warden", got["connection_url"])
		assert.Equal(t, "kv_store", got["table"])
		assert.Equal(t, "5", got["max_idle_connections"])
		assert.Equal(t, "128", got["max_parallel"])
		assert.Equal(t, "true", got["ha_enabled"])
		assert.Equal(t, "ha_locks", got["ha_table"])
		assert.Equal(t, "false", got["skip_create_table"])
		assert.Equal(t, "10", got["max_connect_retries"])
	})

	t.Run("inmem with no extra fields", func(t *testing.T) {
		s := &StorageBlock{Type: "inmem"}
		got := s.Config()
		assert.Equal(t, "inmem", got["type"])
		_, hasURL := got["connection_url"]
		assert.False(t, hasURL, "empty fields should not appear in the map")
		_, hasTable := got["table"]
		assert.False(t, hasTable)
	})

	t.Run("pebbledb uses path", func(t *testing.T) {
		s := &StorageBlock{Type: "pebbledb", Path: "/var/lib/warden/data"}
		assert.Equal(t, map[string]string{"type": "pebbledb", "path": "/var/lib/warden/data"}, s.Config())
	})

	t.Run("zero MaxIdleConnections omitted", func(t *testing.T) {
		s := &StorageBlock{Type: "postgres", ConnectionUrl: "postgres://x"}
		got := s.Config()
		_, has := got["max_idle_connections"]
		assert.False(t, has, "zero int should be omitted, not serialized as \"0\"")
	})
}

func TestKMS_Config(t *testing.T) {
	t.Run("static seal", func(t *testing.T) {
		k := &KMS{
			Type:         "static",
			CurrentKeyID: "2026-05-15",
			CurrentKey:   "file:///seal/key",
		}
		got := k.Config()
		assert.Equal(t, "static", got["type"])
		assert.Equal(t, "2026-05-15", got["current_key_id"])
		assert.Equal(t, "file:///seal/key", got["current_key"])
	})

	t.Run("transit seal", func(t *testing.T) {
		k := &KMS{
			Type:      "transit",
			Address:   "https://vault.example.com:8200",
			Token:     "s.abc123",
			KeyName:   "warden-unseal",
			MountPath: "transit/",
			Namespace: "ops",
		}
		got := k.Config()
		assert.Equal(t, "transit", got["type"])
		assert.Equal(t, "https://vault.example.com:8200", got["address"])
		assert.Equal(t, "s.abc123", got["token"])
		assert.Equal(t, "warden-unseal", got["key_name"])
		assert.Equal(t, "transit/", got["mount_path"])
		assert.Equal(t, "ops", got["namespace"])
	})

	t.Run("aws kms seal", func(t *testing.T) {
		k := &KMS{
			Type:      "awskms",
			Region:    "us-east-1",
			AccessKey: "AKIA...",
			SecretKey: "secret",
			KmsKeyID:  "arn:aws:kms:us-east-1:111:key/abc",
		}
		got := k.Config()
		assert.Equal(t, "awskms", got["type"])
		assert.Equal(t, "us-east-1", got["region"])
		assert.Equal(t, "AKIA...", got["access_key"])
		assert.Equal(t, "arn:aws:kms:us-east-1:111:key/abc", got["kms_key_id"])
	})

	t.Run("purpose list expanded", func(t *testing.T) {
		k := &KMS{Type: "static", Purpose: []string{"keyring", "recovery"}}
		got := k.Config()
		assert.Equal(t, "keyring", got["purpose_0"])
		assert.Equal(t, "recovery", got["purpose_1"])
	})

	t.Run("empty optional fields omitted", func(t *testing.T) {
		k := &KMS{Type: "static"}
		got := k.Config()
		assert.Equal(t, "static", got["type"])
		_, has := got["current_key_id"]
		assert.False(t, has)
		_, has = got["address"]
		assert.False(t, has)
	})
}

func TestKMS_IsDisabled(t *testing.T) {
	// Pins the current — counterintuitive — semantics of KMS.IsDisabled():
	// returns true iff Disabled is non-empty AND not literally "true". This
	// matches the underlying Vault/OpenBao convention where the Disabled
	// field carries a seal-type-name sentinel during seal migration, and an
	// empty value or the literal string "true" both mean "not migrating".
	tests := []struct {
		disabled string
		want     bool
	}{
		{"", false},
		{"true", false},
		{"false", true},
		{"yes", true},
		{"awskms", true},
	}
	for _, tt := range tests {
		t.Run(tt.disabled, func(t *testing.T) {
			k := &KMS{Disabled: tt.disabled}
			assert.Equal(t, tt.want, k.IsDisabled())
		})
	}
}

func TestMergeConfig(t *testing.T) {
	t.Run("scalar fields take overlay non-zero values", func(t *testing.T) {
		base := &Config{LogLevel: "info", APIAddr: "https://base:8400"}
		overlay := &Config{LogLevel: "debug"}
		mergeConfig(base, overlay)
		assert.Equal(t, "debug", base.LogLevel, "overlay overrides")
		assert.Equal(t, "https://base:8400", base.APIAddr, "unset overlay field leaves base intact")
	})

	t.Run("storage pointer replaces wholesale", func(t *testing.T) {
		base := &Config{Storage: &StorageBlock{Type: "postgres", ConnectionUrl: "postgres://base"}}
		overlay := &Config{Storage: &StorageBlock{Type: "postgres", ConnectionUrl: "postgres://overlay"}}
		mergeConfig(base, overlay)
		require.NotNil(t, base.Storage)
		assert.Equal(t, "postgres://overlay", base.Storage.ConnectionUrl)
	})

	t.Run("nil storage in overlay preserves base", func(t *testing.T) {
		base := &Config{Storage: &StorageBlock{Type: "postgres", ConnectionUrl: "postgres://base"}}
		overlay := &Config{}
		mergeConfig(base, overlay)
		require.NotNil(t, base.Storage)
		assert.Equal(t, "postgres://base", base.Storage.ConnectionUrl)
	})

	t.Run("listeners slice replaces wholesale", func(t *testing.T) {
		base := &Config{Listeners: []ListenerBlock{{Type: "tcp", Address: ":8400"}}}
		overlay := &Config{Listeners: []ListenerBlock{{Type: "tcp", Address: ":9999"}, {Type: "unix", Address: "/sock"}}}
		mergeConfig(base, overlay)
		require.Len(t, base.Listeners, 2)
		assert.Equal(t, ":9999", base.Listeners[0].Address)
	})

	t.Run("empty listeners in overlay preserves base", func(t *testing.T) {
		base := &Config{Listeners: []ListenerBlock{{Type: "tcp", Address: ":8400"}}}
		overlay := &Config{}
		mergeConfig(base, overlay)
		require.Len(t, base.Listeners, 1)
		assert.Equal(t, ":8400", base.Listeners[0].Address)
	})

	t.Run("custodians of both are kept", func(t *testing.T) {
		base := &Config{Custodians: []CustodianBlock{{Type: "vault"}}}
		mergeConfig(base, &Config{Custodians: []CustodianBlock{{Type: "vault"}, {Type: "other"}}})
		assert.Len(t, base.Custodians, 3, "validateConfig refuses the second of a type")
		assert.Error(t, validateCustodians(base.Custodians))
	})

	t.Run("seals slice replaces wholesale", func(t *testing.T) {
		base := &Config{Seals: []KMS{{Type: "static"}}}
		overlay := &Config{Seals: []KMS{{Type: "transit"}, {Type: "static"}}}
		mergeConfig(base, overlay)
		require.Len(t, base.Seals, 2)
		assert.Equal(t, "transit", base.Seals[0].Type)
	})

	t.Run("bool fields can be set true but not turned off", func(t *testing.T) {
		base := &Config{DisableClustering: true}
		overlay := &Config{DisableClustering: false}
		mergeConfig(base, overlay)
		assert.True(t, base.DisableClustering, "overlay false does not turn off — documented limitation")

		base2 := &Config{}
		overlay2 := &Config{DisableClustering: true}
		mergeConfig(base2, overlay2)
		assert.True(t, base2.DisableClustering)
	})

	t.Run("int fields take overlay non-zero", func(t *testing.T) {
		base := &Config{LogRotateMegabytes: 100}
		overlay := &Config{LogRotateMegabytes: 500}
		mergeConfig(base, overlay)
		assert.Equal(t, 500, base.LogRotateMegabytes)

		base = &Config{TokenCacheMegabytes: 100, CredentialCacheMegabytes: 64}
		mergeConfig(base, &Config{TokenCacheMegabytes: 256})
		assert.Equal(t, 256, base.TokenCacheMegabytes)
		assert.Equal(t, 64, base.CredentialCacheMegabytes, "an unset overlay keeps the base")
	})
}
