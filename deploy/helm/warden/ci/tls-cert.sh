#!/usr/bin/env bash
# The helm-smoke job's TLS material: deploy/helm/dev-certs.sh, valid one day,
# which creates the Secret warden-tls the chart's tls.existingSecret path
# expects. Given a client directory, it also issues the smoke client
# certificate (CN=smoke) from the same CA into it, as smoke.crt and
# smoke.key, and creates the Secret warden-smoke-client-ca holding the CA,
# which the smoke bootstrap block's cert mount trusts.
#
# Usage: bash tls-cert.sh <namespace> <release-name> [client-dir]
set -euo pipefail

NS="${1:?namespace required}"
RELEASE="${2:?release name required (e.g. warden)}"
CLIENT_DIR="${3:-}"
DEV_CERTS="$(cd "$(dirname "$0")/../.." && pwd)/dev-certs.sh"

bash "$DEV_CERTS" "$NS" "$RELEASE" "$CLIENT_DIR" smoke 1

if [ -n "$CLIENT_DIR" ]; then
  kubectl -n "$NS" create secret generic warden-smoke-client-ca \
    --from-file=ca.crt="$CLIENT_DIR/ca.crt" \
    --dry-run=client -o yaml | kubectl apply -f -
fi
