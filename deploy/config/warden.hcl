log_format  = "standard"
log_level   = "trace"

# Config values may reference environment variables using Go template syntax,
# e.g. {{ env "POD_NAME" }}. Missing variables expand to the empty string.
# This is useful in Kubernetes where each pod advertises a unique address:
#
#   api_addr     = "https://{{ env "POD_NAME" }}.warden-headless.{{ env "POD_NAMESPACE" }}.svc.cluster.local:8400"
#   cluster_addr = "https://{{ env "POD_NAME" }}.warden-headless.{{ env "POD_NAMESPACE" }}.svc.cluster.local:8401"
#
# HCL's own ${...} interpolation syntax is left untouched.

# api_addr is the address advertised to clients for API requests.
# Required when ha_enabled = "true".
# api_addr = "https://warden.example.com:8400"

# cluster_addr is the address used for inter-node cluster communication.
# A dedicated cluster listener is started on this address with
# auto-generated mTLS certificates (no external certs needed).
# Required when ha_enabled = "true".
# cluster_addr = "https://warden.example.com:8401"

# The seal encrypts the keys that protect the storage, and unseals the server by
# itself after every start. Choose it before the first start: the seal of an
# existing cluster can't be changed. Without a seal block the server uses the
# Shamir seal, which is deprecated and goes in the next release.
#
# static takes its key from the environment, or from a file ("file:///path/key").
# Create one with `openssl rand -hex 32` and keep it: without it, the storage
# can't be read. A key file must not end with a newline: write it with
# `openssl rand -out <file> 32`.
seal "static" {
  current_key_id = "1"
  current_key    = "env://WARDEN_STATIC_SEAL_KEY"
}

# In production, prefer a key that stays in a KMS (transit, awskms,
# azurekeyvault, gcpckms and others):
#
# seal "awskms" {
#   region     = "eu-west-1"
#   kms_key_id = "alias/warden-seal"
# }

# connection_url can also be a reference, "file:///secrets/postgres-url" or
# "env://WARDEN_POSTGRES_URL", so that no password is kept here.
storage "postgres" {
  connection_url = "postgres://hydra:hydrapassword@postgres-hydra:5432/hydra?sslmode=disable"
}

# A single node can do without a database server. pebbledb keeps the data in a
# local directory, which one server uses at a time, and has no HA.
#
# storage "pebbledb" {
#   path = "/var/lib/warden/data"
# }

# --- Who may operate Warden --------------------------------------------------
#
# With a bootstrap block, a new cluster initializes itself and mints no root
# token. The active node applies the block each time it takes over, and the API
# refuses to change what the block declares. Without one, a new cluster waits
# for `warden operator init`, which is deprecated.
#
# Check the file before a start: warden server -config=<file> -validate-config
#
# Here the people whose identity provider puts them in "platform" hold
# warden-admin: `warden login -path=operators -role=warden-admin`. On a cluster
# that already runs, use a mount path of its own: the block never takes over a
# mount made through the API.
#
# bootstrap {
#   auth "oidc" "operators" {
#     config = {
#       oidc_discovery_url    = "https://login.example.com"
#       client_id             = "warden"
#       client_secret         = "env://WARDEN_OIDC_CLIENT_SECRET"
#       allowed_redirect_uris = ["http://localhost:8251/oidc/callback"]
#       facts                 = { groups = "idp_groups" }
#     }
#   }
#
#   group "platform-admins" {
#     roles = ["warden-admin"]
#     rules = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
#   }
# }

listener "tcp" {
    address            = ":8400"
    tls_cert_file      = "/certs/warden-cert.pem"
    tls_key_file       = "/certs/warden-key.pem"
    tls_client_ca_file = "/certs/ca.pem"
    tls_require_client_cert = false
}

# --- SPIFFE serving identity (alternative to file-based TLS) -----------------
#
# Instead of tls_cert_file/tls_key_file, a listener can source its serving
# certificate from the SPIFFE Workload API (a local SPIRE agent). The X509-SVID
# is kept in memory and fetched fresh on every TLS handshake, so it rotates
# transparently and no key or cert is ever written to disk.
#
# tls_spiffe is mutually exclusive with tls_cert_file / tls_key_file /
# tls_client_ca_file / tls_require_client_cert. The listener always requests and
# captures the client's certificate but never verifies it at the TLS layer —
# the SPIFFE/cert auth method authenticates the peer SVID against its configured
# trust domains. RequestClientCert only *requests* a cert, so clients that
# authenticate by token (or present no cert) connect normally.
#
# Note: the server presents a SPIFFE SVID (a spiffe:// URI SAN, no DNS SAN), so
# clients must be SPIFFE-aware (trust the SPIRE bundle and skip hostname
# verification). Plain/browser clients cannot use a SPIFFE listener — run a
# separate file-based listener on another port for those.
#
# listener "tcp" {
#   address    = ":8400"
#   tls_spiffe = true
#
#   # Workload API endpoint. Omit to use the SPIFFE_ENDPOINT_SOCKET env var.
#   # tls_spiffe_socket = "unix:///run/spire/agent/sockets/agent.sock"
#
#   # Max time to wait (and retry) for the first SVID at startup before failing
#   # closed. Tolerates a brief agent-not-ready window at boot. Default "10s".
#   # tls_spiffe_startup_timeout = "10s"
# }

# Audit devices are declared with the two-label syntax:
#   audit "TYPE" "NAME" { description = "..." options = { ... } }
#
# Devices declared here are registered at startup BEFORE the API
# listener accepts traffic. A misconfigured sink (unwritable path,
# missing parent directory, permission denied) fails startup instead
# of leaving a half-initialized cluster.
#
# Declared and API-enabled (via sys/audit/{path}) devices coexist at
# different paths. A device declared here cannot be modified or
# deleted via the API — edit this file and restart instead.
#
# With zero audit devices the broker fail-opens (so a fresh cluster
# can serve sys/audit/{path} long enough to bootstrap one), but ≥ 2
# devices are recommended in production to avoid lockout if a single
# sink wedges.
#
# All values inside `options = { ... }` are strings (HCL limitation
# in this version). Non-string knobs like rotate_size and rotate_daily
# should be tuned through the sys/audit/{path} API for now.

# audit "file" "default" {
#   description = "primary file audit"
#   options = {
#     file_path = "/var/log/warden/audit.log"
#   }
# }

# IP binding policy controls how client IP validation is enforced for tokens.
# Options:
#   - "disabled": No IP binding checks
#   - "optional": Check only if both creation and request IPs are present (default)
#   - "required": Reject tokens without IP binding or requests without client IP
# ip_binding_policy = "optional"

# In-memory cache budgets, in MiB. A token pushed out of a full cache is read
# from storage, or its caller authenticates again, on its next use; a
# credential is minted again. Read at startup.
# token_cache_megabytes      = 100
# credential_cache_megabytes = 64

# HA cluster tuning
# All values are Go duration strings (e.g., "30s", "5m", "1h").
# Omitted values use built-in defaults.

# Max time to wait for background goroutines to exit during step-down.
# goroutine_shutdown_timeout = "30s"

# Max time to wait when acquiring the HA lock. "0" means wait indefinitely.
# lock_acquisition_timeout = "0"

# How often the active node cleans stale leader advertisements from storage.
# leader_cleanup_interval = "1h"

# Max time to acquire the state lock during step-down before forcing teardown.
# step_down_state_lock_timeout = "30s"

# Deadline for barrier reads when looking up the leader advertisement.
# leader_lookup_timeout = "10s"

# Backwards offset on cluster certificate NotBefore to tolerate clock drift.
# clock_skew_grace = "1m"

# HTTP read timeout for the cluster listener (inter-node forwarding).
# cluster_listener_read_timeout = "30s"

# HTTP write timeout for the cluster listener.
# cluster_listener_write_timeout = "1m"

# Max time for a forwarded request from standby to active node.
# forwarding_timeout = "1m"

# --- OIDC issuer external signer (optional) ---------------------------------
# Hold the OIDC issuer signing key in an external KMS so the private key never
# leaves the KMS (remote signing). Omit this block entirely to use the default
# in-process keys. Only the "transit" backend (OpenBao/Vault) is supported today.
# Every node must carry the SAME signer block, since any node may become active.
#
# The transit token needs only these capabilities (least privilege):
#   path "transit/keys/warden-oidc-*"        { capabilities = ["create","read","update"] }
#   path "transit/keys/warden-oidc-*/rotate" { capabilities = ["update"] }
#   path "transit/sign/warden-oidc-*"        { capabilities = ["update"] }
# The signing keys are created non-exportable; Warden refuses an exportable key.
# Never raise the transit key's min_encryption_version above its active version.
#
# signer "transit" {
#   address         = "https://openbao.example.com:8200"
#   token           = "{{ env "WARDEN_OIDC_KMS_TOKEN" }}"  # optional; falls back to VAULT_TOKEN
#   mount_path      = "transit"
#   key_name_prefix = "warden-oidc"        # keys: warden-oidc-rs256, warden-oidc-es256
#   namespace       = ""                   # optional
#   request_timeout = "10s"                # per-signing-call timeout
#   tls_ca_cert     = "/etc/warden/tls/kms-ca.pem"
# }
