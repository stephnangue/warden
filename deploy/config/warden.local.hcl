# A local server for work on Warden, started from the repository's root:
#
#   ./scripts/generate-certs.sh          # its certificates, once a year
#   openssl rand -out seal.key 32        # its seal key, once
#   make deps-up
#   ./warden server -config=./deploy/config/warden.local.hcl

log_format  = "standard"
log_level   = "trace"

min_cred_source_rotation_period = "5m"
min_cred_spec_rotation_period   = "5m"

ip_binding_policy = "optional"

api_addr     = "https://127.0.0.1:8400"
cluster_addr = "https://127.0.0.1:8401"

seal "static" {
  current_key_id = "20251221-1"
  current_key = "file://./seal.key"
}

storage "postgres" {
  connection_url = "postgres://warden:wardenpassword@localhost:5433/warden?sslmode=disable"
  ha_enabled     = "true"
}

# Or, with no database server and no HA:
#
# storage "pebbledb" {
#   path = "./warden-data"
# }

# Who may operate this server: the client certificate generate-certs.sh issues,
# CN local-admin, holds warden-admin. The server initializes itself and mints no
# root token. From the repository's root:
#
#   export WARDEN_ADDR=https://127.0.0.1:8400 WARDEN_CACERT=$PWD/certs/ca.pem
#   export WARDEN_CLIENT_CERT=$PWD/certs/admin/local-admin.pem
#   export WARDEN_CLIENT_KEY=$PWD/certs/admin/local-admin.key
#   export WARDEN_ROLE=warden-admin
#   ./warden read sys/bootstrap
#
# Only for this machine: whoever holds certs/ca-key.pem can issue such a
# certificate. Run generate-certs.sh so that the key is yours, and not the one
# in the repository.
bootstrap {
  auto_auth_path = "auth/local-admin/"

  auth "cert" "local-admin" {
    config = { trusted_ca_pem = "file://{{ env "PWD" }}/certs/ca.pem" }
  }

  group "local-admins" {
    roles = ["warden-admin"]
    rules = [{ mount = ["auth/local-admin/"], cn = ["local-admin"] }]
  }
}

listener "tcp" {
    address                 = "127.0.0.1:8400"
    tls_cert_file           = "./certs/warden/warden-cert.pem"
    tls_key_file            = "./certs/warden/warden-key.pem"
    tls_client_ca_file      = "./certs/warden/ca.pem"
    tls_require_client_cert = false
}

listener "tcp" {
    address     = "127.0.0.1:8500"
    tls_disable = true
}

# Audit "TYPE" "NAME" — registered at startup, before the listener accepts
# traffic. Uncomment for a local file sink, or leave off and let the broker
# fail-open (zero declared = no audit; `warden audit enable file ...`
# bootstraps one over the API).

# audit "file" "local" {
#   description = "local-dev file audit"
#   options = {
#     file_path = "./warden-audit.log"
#   }
# }

