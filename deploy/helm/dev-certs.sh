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
# Usage: bash deploy/helm/dev-certs.sh <namespace> <release> [out-dir] [client-cn] [days]
set -euo pipefail

NS="${1:?namespace required}"
RELEASE="${2:?release name required (e.g. warden)}"
OUT_DIR="${3:-}"
CLIENT_CN="${4:-dev-admin}"
DAYS="${5:-30}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# The in-cluster service names the StatefulSet uses, and 127.0.0.1 and
# localhost for a port-forward and the `kubectl exec` health-check poll.
SAN="subjectAltName=DNS:${RELEASE},DNS:${RELEASE}.${NS}.svc,DNS:${RELEASE}.${NS}.svc.cluster.local,DNS:${RELEASE}-headless,DNS:${RELEASE}-headless.${NS}.svc,DNS:${RELEASE}-headless.${NS}.svc.cluster.local,DNS:*.${RELEASE}-headless.${NS}.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

# -sha256 everywhere: LibreSSL (macOS) signs with SHA-1 by default, which Go
# refuses when it verifies a client certificate.
openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/ca.key" 2>/dev/null
openssl req -x509 -new -key "$TMPDIR/ca.key" -out "$TMPDIR/ca.crt" -sha256 \
  -days "$DAYS" -subj "/CN=warden-dev-ca/O=Warden Dev" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# The listener's certificate, signed by the CA.
openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/tls.key" 2>/dev/null
openssl req -new -key "$TMPDIR/tls.key" -out "$TMPDIR/tls.csr" \
  -subj "/CN=${RELEASE}/O=Warden Dev" 2>/dev/null
openssl x509 -req -in "$TMPDIR/tls.csr" \
  -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -CAserial "$TMPDIR/ca.srl" -sha256 \
  -out "$TMPDIR/tls.crt" -days "$DAYS" \
  -extfile <(printf '%s' "$SAN") 2>/dev/null

kubectl -n "$NS" create secret generic warden-tls \
  --from-file=tls.crt="$TMPDIR/tls.crt" \
  --from-file=tls.key="$TMPDIR/tls.key" \
  --from-file=ca.crt="$TMPDIR/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -

if [ -n "$OUT_DIR" ]; then
  # The client certificate: the listener verifies it in the handshake, and a
  # cert mount trusting the CA admits it.
  openssl ecparam -genkey -name prime256v1 -noout -out "$TMPDIR/client.key" 2>/dev/null
  openssl req -new -key "$TMPDIR/client.key" -out "$TMPDIR/client.csr" \
    -subj "/CN=${CLIENT_CN}/O=Warden Dev" 2>/dev/null
  openssl x509 -req -in "$TMPDIR/client.csr" \
    -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" -CAcreateserial -CAserial "$TMPDIR/ca.srl" -sha256 \
    -out "$TMPDIR/client.crt" -days "$DAYS" \
    -extfile <(printf 'extendedKeyUsage=clientAuth') 2>/dev/null
  mkdir -p "$OUT_DIR"
  cp "$TMPDIR/ca.crt" "$OUT_DIR/ca.crt"
  cp "$TMPDIR/client.crt" "$OUT_DIR/${CLIENT_CN}.crt"
  (umask 077 && cp "$TMPDIR/client.key" "$OUT_DIR/${CLIENT_CN}.key")
  echo "Wrote $OUT_DIR/ca.crt, $OUT_DIR/${CLIENT_CN}.crt and $OUT_DIR/${CLIENT_CN}.key"
fi
