#!/usr/bin/env bash
# Issue the TLS material a Warden release needs on a dev cluster, and a
# client certificate from the same CA:
#
#   - the Secret warden-tls in <namespace>: the API listener's certificate,
#     its key, and the CA as ca.crt, which the chart also makes the
#     listener's client CA;
#   - given <out-dir>: ca.crt, to trust the listener, and <client-cn>.crt and
#     <client-cn>.key, a client certificate the CA signed.
#
# values-dev.yaml's bootstrap block trusts that CA and grants warden-admin to
# CN dev-admin, the default: the certificate is the way in, and no root token
# exists. Self-signed and valid <days> days (default 30): for dev clusters
# only. A second run makes a new CA: restart the pods to load it, and use the
# new client certificate.
#
# The certificate names the chart's Services, which carry the release's full
# name: the release name when it contains "warden", else <release>-warden.
# With fullnameOverride set, pass it as FULLNAME.
#
# Usage: [FULLNAME=<name>] bash deploy/helm/dev-certs.sh <namespace> <release> [out-dir] [client-cn] [days]
set -euo pipefail

NS="${1:?namespace required}"
RELEASE="${2:?release name required (e.g. warden)}"
OUT_DIR="${3:-}"
CLIENT_CN="${4:-dev-admin}"
DAYS="${5:-30}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# The chart's warden.fullname, with no override.
if [ -z "${FULLNAME:-}" ]; then
  case "$RELEASE" in
    *warden*) FULLNAME="$RELEASE" ;;
    *) FULLNAME="${RELEASE}-warden" ;;
  esac
fi

# The in-cluster names of the API Service and the StatefulSet's headless
# Service, and 127.0.0.1 and localhost for a port-forward.
SAN="subjectAltName=DNS:${FULLNAME},DNS:${FULLNAME}.${NS}.svc,DNS:${FULLNAME}.${NS}.svc.cluster.local,DNS:${FULLNAME}-headless,DNS:${FULLNAME}-headless.${NS}.svc,DNS:${FULLNAME}-headless.${NS}.svc.cluster.local,DNS:*.${FULLNAME}-headless.${NS}.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

# ossl runs openssl quietly, and prints what it said when it fails.
ossl() {
  local out
  if ! out="$(openssl "$@" 2>&1)"; then
    echo "openssl $1 failed:" >&2
    echo "$out" >&2
    return 1
  fi
}

# -sha256 everywhere: LibreSSL (macOS) signs with SHA-1 by default, which Go
# refuses when it verifies a client certificate.
ossl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/ca.key"
ossl req -x509 -new -key "$TMPDIR/ca.key" -out "$TMPDIR/ca.crt" -sha256 \
  -days "$DAYS" -subj "/CN=warden-dev-ca/O=Warden Dev" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# The listener's certificate, signed by the CA.
ossl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/tls.key"
ossl req -new -key "$TMPDIR/tls.key" -out "$TMPDIR/tls.csr" -subj "/CN=${FULLNAME}/O=Warden Dev"
ossl x509 -req -in "$TMPDIR/tls.csr" \
  -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -CAserial "$TMPDIR/ca.srl" -sha256 \
  -out "$TMPDIR/tls.crt" -days "$DAYS" \
  -extfile <(printf '%s' "$SAN")

# The client certificate, issued before the Secret is applied, so a failure
# leaves the cluster's CA and the one on disk matched: the listener verifies
# it in the handshake, and a cert mount trusting the CA admits it.
if [ -n "$OUT_DIR" ]; then
  ossl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/client.key"
  ossl req -new -key "$TMPDIR/client.key" -out "$TMPDIR/client.csr" -subj "/CN=${CLIENT_CN}/O=Warden Dev"
  ossl x509 -req -in "$TMPDIR/client.csr" \
    -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -CAserial "$TMPDIR/ca.srl" -sha256 \
    -out "$TMPDIR/client.crt" -days "$DAYS" \
    -extfile <(printf 'extendedKeyUsage=clientAuth')
fi

kubectl -n "$NS" create secret generic warden-tls \
  --from-file=tls.crt="$TMPDIR/tls.crt" \
  --from-file=tls.key="$TMPDIR/tls.key" \
  --from-file=ca.crt="$TMPDIR/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  # install sets the mode of a file a former run left, which cp would keep.
  install -m 644 "$TMPDIR/ca.crt" "$OUT_DIR/ca.crt"
  install -m 644 "$TMPDIR/client.crt" "$OUT_DIR/${CLIENT_CN}.crt"
  (umask 077 && install -m 600 "$TMPDIR/client.key" "$OUT_DIR/${CLIENT_CN}.key")
  echo "Wrote $OUT_DIR/ca.crt, $OUT_DIR/${CLIENT_CN}.crt and $OUT_DIR/${CLIENT_CN}.key"
fi
