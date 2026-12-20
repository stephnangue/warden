log_format  = "standard"
log_level   = "trace"

# A source floor low enough that a test can watch a rotation complete rather than
# infer it from configuration. The scheduler ticks every 5s, so a 15s-period
# source rotates within about 25s of being created.
min_cred_source_rotation_period = "10s"
min_cred_spec_rotation_period   = "5m"

ip_binding_policy = "disabled"

# SetKeylessEnforcementLevel rewrites it in the rendered config (.configs/) for
# the enforcement test, never here; every other
# suite creates keyed sources, so the shared default must not refuse them.
keyless_enforcement_level = "warn"

api_addr     = "https://127.0.0.1:8520"
cluster_addr = "https://127.0.0.1:8521"

seal "static" {
  current_key_id = "20251221-1"
  current_key = "file://./seal.key"
}

storage "postgres" {
  connection_url = "postgres://warden:wardenpassword@localhost:5433/warden?sslmode=disable"
  table          = "e2e_kv_store"
  ha_enabled     = "true"
  ha_table       = "e2e_ha_locks"
}

listener "tcp" {
    address                 = "0.0.0.0:8520"
    tls_cert_file           = "../.certs/server.crt"
    tls_key_file            = "../.certs/server.key"
    tls_client_ca_file      = "../.certs/client-ca.crt"
    tls_require_client_cert = false
    trusted_proxies         = ["127.0.0.1/32", "172.16.0.0/12", "192.168.0.0/16"]
    # nginx sets this one; every other certificate header is removed unread.
    trusted_proxy_client_cert_header = "x-ssl-client-cert"
}

# Direct and passthrough clients: no trusted_proxies, so a certificate from
# the TLS handshake proves its key, and nobody here speaks for the client
# through headers.
listener "tcp" {
    address                 = "0.0.0.0:8523"
    tls_cert_file           = "../.certs/server.crt"
    tls_key_file            = "../.certs/server.key"
    tls_client_ca_file      = "../.certs/client-ca.crt"
    tls_require_client_cert = false
}

audit "file" "default" {
  description = "e2e node 3 file audit"
  options = {
    file_path = "../.logs/node3-audit.log"
  }
}

# OIDC issuer signing keys held in Vault transit (remote signing). Inert until the
# issuer is enabled via the API; then the private key is created in transit and
# never leaves it. The e2e vault is a throwaway dev server, so the node uses its
# root token directly (production uses a least-privilege token — see the
# signer block in deploy/config/warden.hcl).
signer "transit" {
  address         = "http://127.0.0.1:8200"
  token           = "e2e-vault-root-token"
  mount_path      = "transit"
  key_name_prefix = "warden-oidc"
  request_timeout = "10s"
}
