#!/bin/sh
# What smoke-custodian-values.yaml's badges need on the vault server, run
# inside its pod:
#
#   - a kubernetes auth method that takes the token of the ServiceAccount
#     <service-account> of <warden-namespace>, issued for <audience>;
#   - a transit key, and an auth role that can only encrypt and decrypt with it;
#   - an auth role that can only make the OIDC issuer's keys and sign with them;
#   - a static role that owns the password of the database user warden_storage,
#     and an auth role that can only read it.
#
# Usage: kubectl exec -i deploy/vault -- sh -s -- \
#   <warden-namespace> <service-account> <audience> < vault-setup.sh
set -eu

NS="${1:?warden namespace required}"
SERVICE_ACCOUNT="${2:?service account required}"
AUDIENCE="${3:?audience required}"

export BAO_ADDR=http://127.0.0.1:8200
export BAO_TOKEN=root

bao auth enable kubernetes
bao write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc

bao secrets enable transit
bao write -f transit/keys/warden-unseal
bao policy write warden-unseal - <<'EOF'
path "transit/encrypt/warden-unseal" {
  capabilities = ["update"]
}
path "transit/decrypt/warden-unseal" {
  capabilities = ["update"]
}
EOF

# Warden makes these keys itself, once its OIDC issuer is enabled.
bao policy write warden-signer - <<'EOF'
path "transit/keys/warden-oidc-*" {
  capabilities = ["create", "read", "update"]
}
path "transit/sign/warden-oidc-*" {
  capabilities = ["update"]
}
EOF

# postgres.yaml's superuser sets warden_storage's password; Warden never
# sees the superuser's.
bao secrets enable database
# This write connects to the database. Its Service can refuse connections for a
# moment after its pod is Ready, until the node routes to the pod.
tries=1
until bao write database/config/warden \
  plugin_name=postgresql-database-plugin \
  allowed_roles=warden-storage \
  connection_url="postgresql://{{username}}:{{password}}@warden-postgres.${NS}.svc:5432/warden?sslmode=disable" \
  username=warden \
  password=smoke-password
do
  [ "$tries" -lt 30 ] || { echo "the database took no connection in $tries tries" >&2; exit 1; }
  tries=$((tries + 1))
  sleep 1
done
bao write database/static-roles/warden-storage \
  db_name=warden \
  username=warden_storage \
  rotation_period=24h
bao policy write warden-storage - <<'EOF'
path "database/static-creds/warden-storage" {
  capabilities = ["read"]
}
EOF

for role in warden-unseal warden-signer warden-storage; do
  bao write "auth/kubernetes/role/$role" \
    bound_service_account_names="$SERVICE_ACCOUNT" \
    bound_service_account_namespaces="$NS" \
    audience="$AUDIENCE" \
    token_policies="$role" \
    token_ttl=1h
done
