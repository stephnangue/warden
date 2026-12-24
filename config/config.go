package config

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/hashicorp/hcl/v2"

	"github.com/stephnangue/warden/listener"
)

// Config is the configuration for warden server.
type Config struct {
	LogLevel           string `hcl:"log_level,optional"`
	LogFormat          string `hcl:"log_format,optional"`
	LogFile            string `hcl:"log_file,optional"`
	LogRotationPeriod  int    `hcl:"log_rotation_period,optional"`
	LogRotateMegabytes int    `hcl:"log_rotate_megabytes,optional"`
	LogRotateMaxFiles  int    `hcl:"log_rotate_max_files,optional"`

	Listeners []ListenerBlock `hcl:"listener,block"`
	Storage   *StorageBlock   `hcl:"storage,block"`
	Seals     []KMS           `hcl:"seal,block"`
	Audits    []AuditBlock    `hcl:"audit,block"`
	Signer    *SignerBlock    `hcl:"signer,block"`

	// Bootstrap is the bootstrap block, nil when the config has none. It is
	// decoded apart from the rest (decodeConfig), and strictly.
	Bootstrap *BootstrapBlock

	// Custodians are the custodian blocks, one of each type at most. They are
	// decoded apart from the rest too, and strictly.
	Custodians []CustodianBlock

	// APIAddr is the address advertised to clients for API requests.
	// In HA mode, standby nodes redirect clients to this address on the active node.
	APIAddr string `hcl:"api_addr,optional"`

	// ClusterAddr is the address used for inter-node cluster communication.
	// A dedicated cluster listener is started on this address with
	// auto-generated mTLS certificates. Required when HA is enabled.
	ClusterAddr string `hcl:"cluster_addr,optional"`

	// DisableClustering disables HA clustering even if the storage backend supports it.
	DisableClustering bool `hcl:"disable_clustering,optional"`

	// Whether read requests are disabled on standby nodes.
	DisableStandbyReads bool `hcl:"disable_standby_reads,optional"`

	// Rotation period bounds for credential sources.
	// Values must be valid Go duration strings (e.g., "24h", "720h").
	MinCredSourceRotationPeriod string `hcl:"min_cred_source_rotation_period,optional"`
	MaxCredSourceRotationPeriod string `hcl:"max_cred_source_rotation_period,optional"`

	// Rotation period bounds for credential specs that embed rotatable credentials.
	// Values must be valid Go duration strings (e.g., "1h", "720h").
	MinCredSpecRotationPeriod string `hcl:"min_cred_spec_rotation_period,optional"`
	MaxCredSpecRotationPeriod string `hcl:"max_cred_spec_rotation_period,optional"`

	// IPBindingPolicy controls how IP binding is enforced for tokens.
	// Valid values: "disabled", "optional", "required"
	// Defaults to "optional" if not specified.
	IPBindingPolicy string `hcl:"ip_binding_policy,optional"`

	// TokenCacheMegabytes is the memory budget of the in-memory token cache, in
	// MiB. 0 means the built-in default (100). A token evicted from a full
	// cache is read from storage, or its caller authenticates again, on its
	// next use. Takes effect on restart.
	TokenCacheMegabytes int `hcl:"token_cache_megabytes,optional"`

	// CredentialCacheMegabytes is the memory budget of the in-memory credential
	// cache, in MiB. 0 means the built-in default (64). A credential evicted
	// from a full cache is minted again on its next use. Takes effect on
	// restart.
	CredentialCacheMegabytes int `hcl:"credential_cache_megabytes,optional"`

	// KeylessEnforcementLevel controls operator writes to credential sources and
	// specs, and to the OIDC issuer's publisher, that would leave a long-lived
	// secret stored on the server. Valid values: "off" (accept), "warn" (accept
	// with a warning), "enforce" (refuse). Defaults to "warn". What is stored
	// already keeps serving at every level. A start warns, but for "off", of a
	// static secret that the storage, a transit seal or the signer signs in with
	// and a badge would replace; it is refused at no level.
	KeylessEnforcementLevel string `hcl:"keyless_enforcement_level,optional"`

	// HA cluster tuning — all values are Go duration strings (e.g., "30s", "1h").
	// Omitted values use built-in defaults from core.DefaultClusterConfig().

	GoroutineShutdownTimeout    string `hcl:"goroutine_shutdown_timeout,optional"`
	LockAcquisitionTimeout      string `hcl:"lock_acquisition_timeout,optional"`
	LeaderCleanupInterval       string `hcl:"leader_cleanup_interval,optional"`
	StepDownStateLockTimeout    string `hcl:"step_down_state_lock_timeout,optional"`
	LeaderLookupTimeout         string `hcl:"leader_lookup_timeout,optional"`
	ClockSkewGrace              string `hcl:"clock_skew_grace,optional"`
	ClusterListenerReadTimeout  string `hcl:"cluster_listener_read_timeout,optional"`
	ClusterListenerWriteTimeout string `hcl:"cluster_listener_write_timeout,optional"`
	ForwardingTimeout           string `hcl:"forwarding_timeout,optional"`
}

// SignerBlock configures an external signer for the OIDC issuer's signing keys,
// so the private key is held in a KMS and never enters Warden (remote signing).
// The type label selects the backend; only "transit" is supported today. Omit the
// block entirely for the default in-process keys. This is node-local
// infrastructure (like the seal stanza); the issuer's runtime config
// (issuer_url, TTLs, rotation period) is managed separately via the API.
type SignerBlock struct {
	Type string `hcl:"type,label"`

	// config for the transit signer
	Address        string `hcl:"address,optional"`
	Token          string `hcl:"token,optional"` // optional; falls back to VAULT_TOKEN
	MountPath      string `hcl:"mount_path,optional"`
	KeyNamePrefix  string `hcl:"key_name_prefix,optional"` // default "warden-oidc" (applied by core)
	Namespace      string `hcl:"namespace,optional"`
	RequestTimeout string `hcl:"request_timeout,optional"` // Go duration; per-KMS-call timeout
	DisableRenewal string `hcl:"disable_renewal,optional"`

	TlsCaCert     string `hcl:"tls_ca_cert,optional"`
	TlsCaPath     string `hcl:"tls_ca_path,optional"`
	TlsClientCert string `hcl:"tls_client_cert,optional"`
	TlsClientKey  string `hcl:"tls_client_key,optional"`
	TlsServerName string `hcl:"tls_server_name,optional"`
	TlsSkipVerify string `hcl:"tls_skip_verify,optional"`

	// Badge names the badge the signer signs in to its KMS with, in place of
	// the attributes ReplacedByBadge knows.
	Badge string `hcl:"badge,optional"`

	DefRange hcl.Range `hcl:",def_range"`
}

// ReplacedByBadge returns the names of the attributes set that a badge
// replaces: how the KMS is reached and signed in to, which its custodian has.
func (s *SignerBlock) ReplacedByBadge() []string {
	return namesSet(
		"token", s.Token,
		"address", s.Address,
		"namespace", s.Namespace,
		"disable_renewal", s.DisableRenewal,
		"tls_ca_cert", s.TlsCaCert,
		"tls_ca_path", s.TlsCaPath,
		"tls_client_cert", s.TlsClientCert,
		"tls_client_key", s.TlsClientKey,
		"tls_server_name", s.TlsServerName,
		"tls_skip_verify", s.TlsSkipVerify,
	)
}

// namesSet returns the names in pairs, a name then its value, whose value
// isn't empty.
func namesSet(pairs ...string) []string {
	var names []string
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			names = append(names, pairs[i])
		}
	}
	return names
}

// ResolvedToken returns the signer's token, resolved and trimmed when it is a
// reference ("env://X" or "file:///path"); the transit client would otherwise
// send the reference itself as the token. An empty token stays empty: the
// client then falls back to VAULT_TOKEN. An error names the signer and the
// variable or the file, never the token.
func (s *SignerBlock) ResolvedToken() (string, error) {
	token, _, err := ResolveValue(fmt.Sprintf("signer %q: token", s.Type), s.Token)
	return token, err
}

type KMS struct {
	Type       string   `hcl:"type,label"`
	UnusedKeys []string `hcl:"unused_keys,optional"`
	// Purpose can be used to allow a string-based specification of what this
	// KMS is designated for, in situations where we want to allow more than
	// one KMS to be specified
	Purpose  []string `hcl:"purpose,optional"`
	Disabled string   `hcl:"disabled,optional"`

	// Keys read by more than one seal type. Each HCL key must be declared on
	// exactly one field: the decoder maps a key to a single field, so a
	// second declaration silently steals the value from the first.
	KeyName   string `hcl:"key_name,optional"`   // transit, azurekeyvault
	KeyID     string `hcl:"key_id,optional"`     // ocikms
	KmsKeyID  string `hcl:"kms_key_id,optional"` // awskms, kmip, alicloudkms
	Region    string `hcl:"region,optional"`     // awskms, gcpkms, alicloudkms
	Endpoint  string `hcl:"endpoint,optional"`   // awskms, kmip
	AccessKey string `hcl:"access_key,optional"` // awskms, alicloudkms
	SecretKey string `hcl:"secret_key,optional"` // awskms, alicloudkms

	// config for static seal
	CurrentKeyID  string `hcl:"current_key_id,optional"`
	CurrentKey    string `hcl:"current_key,optional"`
	PreviousKeyID string `hcl:"previous_key_id,optional"`
	PreviousKey   string `hcl:"previous_key,optional"`

	// config for transit seal
	Address        string `hcl:"address,optional"`
	Token          string `hcl:"token,optional"`
	MountPath      string `hcl:"mount_path,optional"`
	Namespace      string `hcl:"namespace,optional"`
	DisableRenewal string `hcl:"disable_renewal,optional"`
	KeyIDPrefix    string `hcl:"key_id_prefix,optional"`
	TlsCaCert      string `hcl:"tls_ca_cert,optional"`
	TlsCaPath      string `hcl:"tls_ca_path,optional"`
	TlsClientCert  string `hcl:"tls_client_cert,optional"`
	TlsClientKey   string `hcl:"tls_client_key,optional"`
	TlsServerName  string `hcl:"tls_server_name,optional"`
	TlsSkipVerify  string `hcl:"tls_skip_verify,optional"`

	// config for ocikms seal
	CryptoEndpoint     string `hcl:"crypto_endpoint,optional"`
	ManagementEndpoint string `hcl:"management_endpoint,optional"`
	AuthTypeApiKey     bool   `hcl:"auth_type_api_key,optional"`

	// config for kmip seal
	ClientCert  string `hcl:"client_cert,optional"`
	ClientKey   string `hcl:"client_key,optional"`
	CaCert      string `hcl:"ca_cert,optional"`
	ServerName  string `hcl:"server_name,optional"`
	Timeout     int    `hcl:"timeout,optional"`
	EncryptAlg  string `hcl:"encrypt_alg,optional"`
	Tls2Ciphers string `hcl:"tls12_ciphers,optional"`

	// config for gcpkms seal
	Credentials string `hcl:"credentials,optional"`
	Project     string `hcl:"project,optional"`
	KeyRing     string `hcl:"key_ring,optional"`
	CryptoKey   string `hcl:"crypto_key,optional"`

	// config for azurekeyvault seal
	TenantID     string `hcl:"tenant_id,optional"`
	ClientID     string `hcl:"client_id,optional"`
	ClientSecret string `hcl:"client_secret,optional"`
	Env          string `hcl:"environment,optional"`
	VaultName    string `hcl:"vault_name,optional"`
	Resource     string `hcl:"resource,optional"` // DNS suffix of the vault endpoint, e.g. vault.azure.net

	// config for awskms seal
	SessionToken string `hcl:"session_token,optional"`

	// config for alicloudkms seal
	Domain string `hcl:"domain,optional"`

	// Badge names the badge the seal signs in to its KMS with, in place of the
	// attributes ReplacedByBadge knows. It isn't in Config: the server looks it
	// up, not the seal.
	Badge string `hcl:"badge,optional"`

	DefRange hcl.Range `hcl:",def_range"`
}

// ReplacedByBadge returns the names of the attributes set that a badge
// replaces: how the KMS is reached and signed in to, which its custodian has.
func (k *KMS) ReplacedByBadge() []string {
	return namesSet(
		"token", k.Token,
		"address", k.Address,
		"namespace", k.Namespace,
		"disable_renewal", k.DisableRenewal,
		"tls_ca_cert", k.TlsCaCert,
		"tls_ca_path", k.TlsCaPath,
		"tls_client_cert", k.TlsClientCert,
		"tls_client_key", k.TlsClientKey,
		"tls_server_name", k.TlsServerName,
		"tls_skip_verify", k.TlsSkipVerify,
	)
}

// Config returns the KMS configuration as a map
func (k *KMS) Config() map[string]string {
	config := make(map[string]string)

	// Add type (always present)
	config["type"] = k.Type

	// Add purpose if present
	if len(k.Purpose) > 0 {
		for i, p := range k.Purpose {
			config[fmt.Sprintf("purpose_%d", i)] = p
		}
	}

	// Add disabled flag if present
	if k.Disabled != "" {
		config["disabled"] = k.Disabled
	}

	// Keys shared across seal types, under the names the wrappers read
	if k.KeyName != "" {
		config["key_name"] = k.KeyName
	}
	if k.KeyID != "" {
		config["key_id"] = k.KeyID
	}
	if k.KmsKeyID != "" {
		config["kms_key_id"] = k.KmsKeyID
	}
	if k.Region != "" {
		config["region"] = k.Region
	}
	if k.Endpoint != "" {
		config["endpoint"] = k.Endpoint
	}
	if k.AccessKey != "" {
		config["access_key"] = k.AccessKey
	}
	if k.SecretKey != "" {
		config["secret_key"] = k.SecretKey
	}

	// Static seal config
	if k.CurrentKeyID != "" {
		config["current_key_id"] = k.CurrentKeyID
	}
	if k.CurrentKey != "" {
		config["current_key"] = k.CurrentKey
	}
	if k.PreviousKeyID != "" {
		config["previous_key_id"] = k.PreviousKeyID
	}
	if k.PreviousKey != "" {
		config["previous_key"] = k.PreviousKey
	}

	// Transit seal config
	if k.Address != "" {
		config["address"] = k.Address
	}
	if k.Token != "" {
		config["token"] = k.Token
	}
	if k.MountPath != "" {
		config["mount_path"] = k.MountPath
	}
	if k.Namespace != "" {
		config["namespace"] = k.Namespace
	}
	if k.DisableRenewal != "" {
		config["disable_renewal"] = k.DisableRenewal
	}
	if k.KeyIDPrefix != "" {
		config["key_id_prefix"] = k.KeyIDPrefix
	}
	if k.TlsCaCert != "" {
		config["tls_ca_cert"] = k.TlsCaCert
	}
	if k.TlsCaPath != "" {
		config["tls_ca_path"] = k.TlsCaPath
	}
	if k.TlsClientCert != "" {
		config["tls_client_cert"] = k.TlsClientCert
	}
	if k.TlsClientKey != "" {
		config["tls_client_key"] = k.TlsClientKey
	}
	if k.TlsServerName != "" {
		config["tls_server_name"] = k.TlsServerName
	}
	if k.TlsSkipVerify != "" {
		config["tls_skip_verify"] = k.TlsSkipVerify
	}

	// OCI KMS seal config
	if k.CryptoEndpoint != "" {
		config["crypto_endpoint"] = k.CryptoEndpoint
	}
	if k.ManagementEndpoint != "" {
		config["management_endpoint"] = k.ManagementEndpoint
	}
	if k.AuthTypeApiKey {
		config["auth_type_api_key"] = "true"
	}

	// KMIP seal config
	if k.ClientCert != "" {
		config["client_cert"] = k.ClientCert
	}
	if k.ClientKey != "" {
		config["client_key"] = k.ClientKey
	}
	if k.CaCert != "" {
		config["ca_cert"] = k.CaCert
	}
	if k.ServerName != "" {
		config["server_name"] = k.ServerName
	}
	if k.Timeout != 0 {
		config["timeout"] = fmt.Sprintf("%d", k.Timeout)
	}
	if k.EncryptAlg != "" {
		config["encrypt_alg"] = k.EncryptAlg
	}
	if k.Tls2Ciphers != "" {
		config["tls12_ciphers"] = k.Tls2Ciphers
	}

	// GCP KMS seal config
	if k.Credentials != "" {
		config["credentials"] = k.Credentials
	}
	if k.Project != "" {
		config["project"] = k.Project
	}
	if k.KeyRing != "" {
		config["key_ring"] = k.KeyRing
	}
	if k.CryptoKey != "" {
		config["crypto_key"] = k.CryptoKey
	}

	// Azure KeyVault seal config
	if k.TenantID != "" {
		config["tenant_id"] = k.TenantID
	}
	if k.ClientID != "" {
		config["client_id"] = k.ClientID
	}
	if k.ClientSecret != "" {
		config["client_secret"] = k.ClientSecret
	}
	if k.Env != "" {
		config["environment"] = k.Env
	}
	if k.VaultName != "" {
		config["vault_name"] = k.VaultName
	}
	if k.Resource != "" {
		config["resource"] = k.Resource
	}

	// AWS KMS seal config
	if k.SessionToken != "" {
		config["session_token"] = k.SessionToken
	}

	// AliCloud KMS seal config
	if k.Domain != "" {
		config["domain"] = k.Domain
	}

	return config
}

// kmsCredentialFields are, per seal type, the single-line credentials the
// seal's library resolves as references itself, keeping their whitespace
// (go-kms-wrapping's ParsePaths): a token file ending in a newline would stop
// the start. Warden resolves them first, trimmed, as it does every reference.
// Never a field whose whitespace can matter or that isn't a single line:
// static's keys (raw bytes), a TLS key, gcpckms's credentials (paths).
var kmsCredentialFields = map[string][]string{
	"transit":       {"token"},
	"awskms":        {"access_key", "secret_key", "session_token"},
	"azurekeyvault": {"tenant_id", "client_id", "client_secret"},
	"alicloudkms":   {"access_key", "secret_key"},
}

// ResolvedConfig is Config with the seal's single-line credentials resolved
// when they are references ("env://X" or "file:///path"), trimmed. Any other
// value reaches the seal exactly as it is written. An error names the seal,
// the field and the variable or the file, never the value.
func (k *KMS) ResolvedConfig() (map[string]string, error) {
	conf := k.Config()
	for _, field := range kmsCredentialFields[k.Type] {
		v, ok := conf[field]
		if !ok {
			continue
		}
		name := fmt.Sprintf("seal %q: %s", k.Type, field)
		resolved, isRef, err := ResolveValue(name, v)
		if err != nil {
			return nil, err
		}
		if !isRef {
			continue
		}
		if sealLibraryReference(resolved) {
			return nil, fmt.Errorf("%s: %s %w", name, v, ErrReferenceToReference)
		}
		conf[field] = resolved
	}
	return conf, nil
}

// sealLibraryReference reports whether the seal's library would read v as a
// reference of its own and resolve it: it goes by the URL scheme, in any case
// and with no "//" needed (parseutil.ParsePath), so "env:X" and "ENV://X" are
// its references, and "string://x" its escape for a literal.
func sealLibraryReference(v string) bool {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "file", "env", "string":
		return true
	}
	return false
}

func (k *KMS) IsDisabled() bool {
	return k.Disabled != "" && k.Disabled != "true"
}

type StorageBlock struct {
	Type string `hcl:"type,label"` // "inmem", "inmem_ha", "pebbledb", or "postgres"

	// PebbleDB storage specific config
	Path string `hcl:"path,optional"` // The database's directory, or ":memory:"

	// PostgreSQL storage specific config
	ConnectionUrl      string `hcl:"connection_url,optional"`
	Table              string `hcl:"table,optional"`                // Table where data will be stored
	MaxIdleConnections int    `hcl:"max_idle_connections,optional"` // The maximum number of connections in the idle connection pool
	MaxParallel        string `hcl:"max_parallel,optional"`         // The maximum number of concurrent requests to PostgreSQL
	HAEnabled          string `hcl:"ha_enabled,optional"`
	HATable            string `hcl:"ha_table,optional"` // The name of the table to use for storing High Availability information
	SkipCreateTable    string `hcl:"skip_create_table,optional"`
	MaxConnectRetries  string `hcl:"max_connect_retries,optional"` // The maximum number of retries to perform when waiting for the database to be active

	// Badge names the badge the storage signs in to its database with, in
	// place of a user and a password in ConnectionUrl. It isn't in Config: the
	// server looks it up, not the backend.
	Badge string `hcl:"badge,optional"`

	DefRange hcl.Range `hcl:",def_range"`
}

// Config returns the storage configuration as a map
func (s *StorageBlock) Config() map[string]string {
	config := make(map[string]string)

	// Add type (always present)
	config["type"] = s.Type

	// Add PebbleDB config if present
	if s.Path != "" {
		config["path"] = s.Path
	}

	// Add PostgreSQL config if present
	if s.ConnectionUrl != "" {
		config["connection_url"] = s.ConnectionUrl
	}
	if s.Table != "" {
		config["table"] = s.Table
	}
	if s.MaxIdleConnections != 0 {
		config["max_idle_connections"] = fmt.Sprintf("%d", s.MaxIdleConnections)
	}
	if s.MaxParallel != "" {
		config["max_parallel"] = s.MaxParallel
	}
	if s.HAEnabled != "" {
		config["ha_enabled"] = s.HAEnabled
	}
	if s.HATable != "" {
		config["ha_table"] = s.HATable
	}
	if s.SkipCreateTable != "" {
		config["skip_create_table"] = s.SkipCreateTable
	}
	if s.MaxConnectRetries != "" {
		config["max_connect_retries"] = s.MaxConnectRetries
	}

	return config
}

// ResolvedConfig is Config with connection_url resolved when it is a
// reference ("env://X" or "file:///path"), so the database password need not
// be written in the file. Any other value reaches the backend exactly as it
// is written. An error names storage.connection_url and the variable or the
// file, never the URL.
func (s *StorageBlock) ResolvedConfig() (map[string]string, error) {
	conf := s.Config()
	if v, ok := conf["connection_url"]; ok {
		resolved, isRef, err := ResolveValue("storage.connection_url", v)
		if err != nil {
			return nil, err
		}
		if isRef {
			conf["connection_url"] = resolved
		}
	}
	return conf, nil
}

type AuditBlock struct {
	Type        string            `hcl:"type,label"`
	Path        string            `hcl:"path,label"`
	Description string            `hcl:"description,optional"`
	Options     map[string]string `hcl:"options,optional"`
}

func (a *AuditBlock) Config() map[string]any {
	out := make(map[string]any, len(a.Options))
	for k, v := range a.Options {
		out[k] = v
	}
	return out
}

type ListenerBlock struct {
	Type                 string   `hcl:"type,label"` // "tcp", "unix", etc.
	Address              string   `hcl:"address"`
	TLSCertFile          string   `hcl:"tls_cert_file,optional"`
	TLSKeyFile           string   `hcl:"tls_key_file,optional"`
	TLSClientCAFile      string   `hcl:"tls_client_ca_file,optional"`
	TLSDisable           bool     `hcl:"tls_disable,optional"`             // default false => TLS on; requires tls_cert_file + tls_key_file
	TLSRequireClientCert *bool    `hcl:"tls_require_client_cert,optional"` // nil = default (true when tls_client_ca_file set)
	TrustedProxies       []string `hcl:"trusted_proxies,optional"`         // proxies whose forwarding headers are believed (see listener.NewTrustedProxies)

	// The header the trusted proxies forward the client certificate in, and
	// its format: xfcc or urlencoded-pem, inferred for
	// X-Forwarded-Client-Cert and X-SSL-Client-Cert. Unset or "none" reads
	// no header.
	TrustedProxyClientCertHeader string `hcl:"trusted_proxy_client_cert_header,optional"`
	TrustedProxyClientCertFormat string `hcl:"trusted_proxy_client_cert_format,optional"`

	// SPIFFE serving identity. When TLSSPIFFE is set, the listener sources its
	// serving cert from the SPIFFE Workload API (auto-rotating, never on disk)
	// instead of tls_cert_file/tls_key_file (which are mutually exclusive with it).
	// The listener always requests (and captures, but never verifies) the client
	// cert so the SPIFFE/cert auth method can authenticate the peer.
	TLSSPIFFE               bool   `hcl:"tls_spiffe,optional"`
	TLSSPIFFESocket         string `hcl:"tls_spiffe_socket,optional"`          // Workload API endpoint; empty => SPIFFE_ENDPOINT_SOCKET
	TLSSPIFFEStartupTimeout string `hcl:"tls_spiffe_startup_timeout,optional"` // max wait/retry for the first SVID at boot (duration; default 10s)

	// HTTP server deadlines. Empty means the listener's built-in default,
	// which is the value each carried before they became configurable.
	//
	// These govern the control plane only. The read and write deadlines are
	// absolute from the moment request headers are read, so they bound a
	// handler's whole execution rather than merely the write of its
	// response; proxied gateway traffic therefore clears both per-connection
	// and answers to the mount's own timeout instead.
	HTTPReadTimeout  string `hcl:"http_read_timeout,optional"`  // duration; default 5s
	HTTPWriteTimeout string `hcl:"http_write_timeout,optional"` // duration; default 10s
	HTTPIdleTimeout  string `hcl:"http_idle_timeout,optional"`  // duration; default 1m
}

// HTTPTimeouts parses the listener's HTTP deadline fields. validateConfig
// rejects an unparseable or non-positive value at load, so a zero returned
// here means the field was left empty and the listener applies its
// built-in default.
func (l ListenerBlock) HTTPTimeouts() (read, write, idle time.Duration) {
	read, _ = time.ParseDuration(l.HTTPReadTimeout)
	write, _ = time.ParseDuration(l.HTTPWriteTimeout)
	idle, _ = time.ParseDuration(l.HTTPIdleTimeout)
	return read, write, idle
}

// LoadConfig reads a single HCL config file and returns a validated *Config.
// File contents are pre-processed through a Go-template pass with an `env`
// function (see InterpolateEnv) so configs may reference environment
// variables via {{ env "VAR_NAME" }} placeholders. Unknown HCL attributes
// and blocks are silently dropped; use LoadConfigWithLogger to surface
// them as warnings.
func LoadConfig(configFile string) (*Config, error) {
	return LoadConfigWithLogger(configFile, nil)
}

// LoadConfigWithLogger is LoadConfig with a logger for warnings about
// unknown HCL attributes and blocks. nil disables warnings.
func LoadConfigWithLogger(configFile string, warner Warner) (*Config, error) {
	cfg, err := loadConfigFile(configFile, warner)
	if err != nil {
		return nil, err
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadConfigDir reads every *.hcl file at the top level of dir in lexical
// order (no recursion into subdirectories), merges them (later files
// override earlier ones, slice/pointer blocks are replaced wholesale; a
// second bootstrap block, or custodian of one type, is an error),
// and returns a validated *Config. This lets operators split config
// across multiple sources — e.g. a Kubernetes ConfigMap with non-secret
// blocks plus a Secret containing the storage credentials and seal
// block — without losing single-file simplicity. Unknown HCL attributes
// and blocks are silently dropped; use LoadConfigDirWithLogger to surface
// them as warnings.
func LoadConfigDir(dir string) (*Config, error) {
	return LoadConfigDirWithLogger(dir, nil)
}

// LoadConfigDirWithLogger is LoadConfigDir with a logger for warnings
// about unknown HCL attributes and blocks. nil disables warnings.
func LoadConfigDirWithLogger(dir string, warner Warner) (*Config, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("config dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("config dir %q is not a directory", dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read config dir %q: %w", dir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".hcl") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("config dir %q contains no .hcl files", dir)
	}
	sort.Strings(files)

	merged := &Config{}
	for _, f := range files {
		cfg, err := loadConfigFile(f, warner)
		if err != nil {
			return nil, err
		}
		// Unlike every other block, a second bootstrap block does not replace
		// the first: a later file must never silently drop an admin grant.
		if cfg.Bootstrap != nil && merged.Bootstrap != nil {
			return nil, fmt.Errorf("%s: a second bootstrap block; a config directory holds one, and the first is at %s",
				cfg.Bootstrap.DefRange, merged.Bootstrap.DefRange)
		}
		mergeConfig(merged, cfg)
	}
	if err := validateConfig(merged); err != nil {
		return nil, err
	}
	return merged, nil
}

// loadConfigFile reads a single HCL file, runs the env-var template pass,
// and decodes into a *Config without running validation. Unknown HCL
// attributes and blocks are dropped; if warner is non-nil it receives one
// Warn() call per removal with source position.
func loadConfigFile(configFile string, warner Warner) (*Config, error) {
	src, err := os.ReadFile(configFile)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", configFile, err)
	}
	rendered, err := InterpolateEnv(src)
	if err != nil {
		return nil, fmt.Errorf("interpolate env vars in %q: %w", configFile, err)
	}
	return decodeConfig(configFile, rendered, warner)
}

// InterpolateEnv runs the given config bytes through a Go-template pass
// exposing a single `env` function that returns os.Getenv. The template
// syntax ({{ env "VAR" }}) is used in preference to ${VAR} so it does not
// collide with HCL's native ${...} interpolation. Missing env vars expand
// to the empty string, matching shell semantics.
func InterpolateEnv(src []byte) ([]byte, error) {
	tmpl, err := template.New("warden-config").
		Funcs(template.FuncMap{"env": os.Getenv}).
		Parse(string(src))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, nil); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// maxCacheMegabytes bounds token_cache_megabytes and credential_cache_megabytes:
// 1 TiB, far above any node, and far below what overflows a byte count.
const maxCacheMegabytes = 1 << 20

// validateConfig checks the cross-field invariants on a Config. Split out
// of LoadConfig so LoadConfigDir can validate the merged result once,
// rather than validating each partial file independently.
func validateConfig(config *Config) error {
	if err := validateCustodians(config.Custodians); err != nil {
		return err
	}

	// Validate rotation period bounds if set
	var minDur, maxDur time.Duration
	var err error
	if config.MinCredSourceRotationPeriod != "" {
		minDur, err = time.ParseDuration(config.MinCredSourceRotationPeriod)
		if err != nil {
			return fmt.Errorf("invalid min_cred_source_rotation_period %q: %w", config.MinCredSourceRotationPeriod, err)
		}
		if minDur <= 0 {
			return fmt.Errorf("min_cred_source_rotation_period must be positive, got %s", minDur)
		}
	}
	if config.MaxCredSourceRotationPeriod != "" {
		maxDur, err = time.ParseDuration(config.MaxCredSourceRotationPeriod)
		if err != nil {
			return fmt.Errorf("invalid max_cred_source_rotation_period %q: %w", config.MaxCredSourceRotationPeriod, err)
		}
		if maxDur <= 0 {
			return fmt.Errorf("max_cred_source_rotation_period must be positive, got %s", maxDur)
		}
	}
	if minDur > 0 && maxDur > 0 && minDur > maxDur {
		return fmt.Errorf("min_cred_source_rotation_period (%s) must be <= max_cred_source_rotation_period (%s)", minDur, maxDur)
	}

	// Validate spec rotation period bounds if set
	var minSpecDur, maxSpecDur time.Duration
	if config.MinCredSpecRotationPeriod != "" {
		minSpecDur, err = time.ParseDuration(config.MinCredSpecRotationPeriod)
		if err != nil {
			return fmt.Errorf("invalid min_cred_spec_rotation_period %q: %w", config.MinCredSpecRotationPeriod, err)
		}
		if minSpecDur <= 0 {
			return fmt.Errorf("min_cred_spec_rotation_period must be positive, got %s", minSpecDur)
		}
	}
	if config.MaxCredSpecRotationPeriod != "" {
		maxSpecDur, err = time.ParseDuration(config.MaxCredSpecRotationPeriod)
		if err != nil {
			return fmt.Errorf("invalid max_cred_spec_rotation_period %q: %w", config.MaxCredSpecRotationPeriod, err)
		}
		if maxSpecDur <= 0 {
			return fmt.Errorf("max_cred_spec_rotation_period must be positive, got %s", maxSpecDur)
		}
	}
	if minSpecDur > 0 && maxSpecDur > 0 && minSpecDur > maxSpecDur {
		return fmt.Errorf("min_cred_spec_rotation_period (%s) must be <= max_cred_spec_rotation_period (%s)", minSpecDur, maxSpecDur)
	}

	// Validate ip_binding_policy if set
	if config.IPBindingPolicy != "" {
		switch config.IPBindingPolicy {
		case "disabled", "optional", "required":
			// valid
		default:
			return fmt.Errorf("invalid ip_binding_policy %q: must be one of: disabled, optional, required", config.IPBindingPolicy)
		}
	}

	// Validate the cache budgets if set
	for _, budget := range []struct {
		key string
		mib int
	}{
		{"token_cache_megabytes", config.TokenCacheMegabytes},
		{"credential_cache_megabytes", config.CredentialCacheMegabytes},
	} {
		if budget.mib < 0 || budget.mib > maxCacheMegabytes {
			return fmt.Errorf("%s must be 0 (the default) or between 1 and %d, got %d", budget.key, maxCacheMegabytes, budget.mib)
		}
	}

	// Validate keyless_enforcement_level if set
	if config.KeylessEnforcementLevel != "" {
		switch config.KeylessEnforcementLevel {
		case "off", "warn", "enforce":
			// valid
		default:
			return fmt.Errorf("invalid keyless_enforcement_level %q: must be one of: off, warn, enforce", config.KeylessEnforcementLevel)
		}
	}

	// Validate listener TLS config. TLS is on by default; opt out with tls_disable.
	// SPIFFE serving is an alternative TLS mode, mutually exclusive with the
	// file-based cert/key fields.
	for i, ln := range config.Listeners {
		// HTTP deadlines apply in every TLS mode, so they are checked before
		// the mode switch. Zero is not accepted: net/http reads it as "no
		// deadline at all", which an operator setting an explicit value is
		// never asking for — leave the key out to get the default.
		for _, f := range []struct{ name, value string }{
			{"http_read_timeout", ln.HTTPReadTimeout},
			{"http_write_timeout", ln.HTTPWriteTimeout},
			{"http_idle_timeout", ln.HTTPIdleTimeout},
		} {
			if f.value == "" {
				continue
			}
			d, err := time.ParseDuration(f.value)
			if err != nil {
				return fmt.Errorf("listener[%d]: invalid %s %q: %w", i, f.name, f.value, err)
			}
			if d <= 0 {
				return fmt.Errorf("listener[%d]: %s must be positive, got %s", i, f.name, d)
			}
		}

		if _, err := listener.NewTrustedProxies(ln.TrustedProxies); err != nil {
			return fmt.Errorf("listener[%d]: %w", i, err)
		}
		if err := listener.CertHeadersNeedProxies(ln.TrustedProxies, ln.TrustedProxyClientCertHeader, ln.TrustedProxyClientCertFormat); err != nil {
			return fmt.Errorf("listener[%d]: %w", i, err)
		}
		if _, err := listener.NewCertHeaders(ln.TrustedProxyClientCertHeader, ln.TrustedProxyClientCertFormat); err != nil {
			return fmt.Errorf("listener[%d]: %w", i, err)
		}

		spiffeSubKeySet := ln.TLSSPIFFESocket != "" || ln.TLSSPIFFEStartupTimeout != ""
		switch {
		case ln.TLSDisable:
			if ln.TLSSPIFFE || spiffeSubKeySet {
				return fmt.Errorf("listener[%d]: tls_spiffe* cannot be set when tls_disable = true", i)
			}
		case ln.TLSSPIFFE:
			if ln.TLSCertFile != "" || ln.TLSKeyFile != "" || ln.TLSClientCAFile != "" {
				return fmt.Errorf("listener[%d]: tls_spiffe is mutually exclusive with tls_cert_file/tls_key_file/tls_client_ca_file", i)
			}
			if ln.TLSRequireClientCert != nil {
				return fmt.Errorf("listener[%d]: tls_require_client_cert is not used with tls_spiffe; the peer cert is always captured (never verified) and the auth method authenticates it", i)
			}
			if ln.TLSSPIFFEStartupTimeout != "" {
				d, err := time.ParseDuration(ln.TLSSPIFFEStartupTimeout)
				if err != nil {
					return fmt.Errorf("listener[%d]: invalid tls_spiffe_startup_timeout %q: %w", i, ln.TLSSPIFFEStartupTimeout, err)
				}
				if d <= 0 {
					return fmt.Errorf("listener[%d]: tls_spiffe_startup_timeout must be positive, got %s", i, d)
				}
			}
		default:
			// File-based TLS. Reject orphan SPIFFE sub-keys set without tls_spiffe.
			if spiffeSubKeySet {
				return fmt.Errorf("listener[%d]: tls_spiffe_socket/tls_spiffe_startup_timeout require tls_spiffe = true", i)
			}
			if ln.TLSCertFile == "" || ln.TLSKeyFile == "" {
				return fmt.Errorf("listener[%d]: TLS is on by default; set tls_disable = true or provide both tls_cert_file and tls_key_file", i)
			}
		}
	}

	// Validate cluster tuning durations if set
	clusterDurationFields := []struct {
		name  string
		value string
	}{
		{"goroutine_shutdown_timeout", config.GoroutineShutdownTimeout},
		{"lock_acquisition_timeout", config.LockAcquisitionTimeout},
		{"leader_cleanup_interval", config.LeaderCleanupInterval},
		{"step_down_state_lock_timeout", config.StepDownStateLockTimeout},
		{"leader_lookup_timeout", config.LeaderLookupTimeout},
		{"clock_skew_grace", config.ClockSkewGrace},
		{"cluster_listener_read_timeout", config.ClusterListenerReadTimeout},
		{"cluster_listener_write_timeout", config.ClusterListenerWriteTimeout},
		{"forwarding_timeout", config.ForwardingTimeout},
	}
	for _, f := range clusterDurationFields {
		if f.value == "" {
			continue
		}
		d, err := time.ParseDuration(f.value)
		if err != nil {
			return fmt.Errorf("invalid %s %q: %w", f.name, f.value, err)
		}
		if d < 0 {
			return fmt.Errorf("%s must not be negative, got %s", f.name, d)
		}
	}

	// Validate audit blocks
	auditSeen := make(map[string]int, len(config.Audits))
	for i, a := range config.Audits {
		if a.Type == "" {
			return fmt.Errorf("audit[%d]: type label is required", i)
		}
		if a.Path == "" {
			return fmt.Errorf("audit[%d]: path label is required", i)
		}
		if strings.ContainsAny(a.Path, "/ ") {
			return fmt.Errorf("audit[%d]: path %q must not contain slashes or spaces", i, a.Path)
		}
		key := a.Type + "/" + a.Path
		if prev, ok := auditSeen[key]; ok {
			return fmt.Errorf("audit[%d]: duplicate (type=%q, path=%q) already declared at audit[%d]", i, a.Type, a.Path, prev)
		}
		auditSeen[key] = i
	}

	// Validate the OIDC issuer external signer stanza if present. Only transit is
	// supported today; the rest are shape checks so a misconfiguration fails at
	// load time rather than at first mint.
	if s := config.Signer; s != nil {
		if s.Type != "transit" {
			return fmt.Errorf("signer: unsupported type %q; only \"transit\" is supported", s.Type)
		}
		if s.MountPath == "" {
			return fmt.Errorf("signer %q: mount_path is required", s.Type)
		}
		// With a badge, its custodian has the address.
		if s.Badge == "" && s.Address == "" && os.Getenv("VAULT_ADDR") == "" {
			return fmt.Errorf("signer %q: address is required (or set VAULT_ADDR)", s.Type)
		}
		if strings.Contains(s.KeyNamePrefix, "/") {
			return fmt.Errorf("signer %q: key_name_prefix %q must not contain '/'", s.Type, s.KeyNamePrefix)
		}
		if s.RequestTimeout != "" {
			d, err := time.ParseDuration(s.RequestTimeout)
			if err != nil {
				return fmt.Errorf("signer %q: invalid request_timeout %q: %w", s.Type, s.RequestTimeout, err)
			}
			if d <= 0 {
				return fmt.Errorf("signer %q: request_timeout must be positive, got %s", s.Type, d)
			}
		}
	}

	// Validate cluster_addr format if set
	if config.ClusterAddr != "" {
		u, err := url.Parse(config.ClusterAddr)
		if err != nil {
			return fmt.Errorf("invalid cluster_addr %q: %w", config.ClusterAddr, err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("cluster_addr must use https:// scheme, got %q", config.ClusterAddr)
		}
		if u.Host == "" {
			return fmt.Errorf("cluster_addr must include a host, got %q", config.ClusterAddr)
		}
	}

	return nil
}

// DevConfig returns a default configuration suitable for dev mode.
// It uses in-memory storage and a TCP listener on 127.0.0.1:8400 with
// TLS disabled so the loopback API is reachable without certificates.
func DevConfig() *Config {
	return &Config{
		LogLevel: "trace",
		Storage: &StorageBlock{
			Type: "inmem",
		},
		Listeners: []ListenerBlock{
			{
				Type:       "tcp",
				Address:    "127.0.0.1:8400",
				TLSDisable: true,
			},
		},
		IPBindingPolicy: "disabled",
	}
}

// GetListenerByType returns a listener by its type (label)
func (c *Config) GetListenerByType(listenerType string) (*ListenerBlock, error) {
	for _, listener := range c.Listeners {
		if listener.Type == listenerType {
			return &listener, nil
		}
	}
	return nil, fmt.Errorf("listener of type '%s' not found", listenerType)
}

// GetTCPListener is a convenience method to get a TCP listener
func (c *Config) GetTCPListener() (*ListenerBlock, error) {
	return c.GetListenerByType("tcp")
}

// GetUnixListener is a convenience method to get a Unix socket listener
func (c *Config) GetUnixListener() (*ListenerBlock, error) {
	return c.GetListenerByType("unix")
}
